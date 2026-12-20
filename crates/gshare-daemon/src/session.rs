//! Quick Share session engine (Incoming Receiver + Outgoing Sender) with
//! full Nearby Connections Bandwidth Upgrade (`WIFI_LAN`, `WIFI_HOTSPOT`, `WIFI_DIRECT`).

use std::collections::HashMap;
use std::path::{Path, PathBuf};
use std::sync::Arc;
use std::time::{Duration, Instant};

use anyhow::{Context, Result, anyhow, bail};
use bluer::AddressType;
use gshare_proto::wire::offline::{
    BandwidthUpgradeNegotiationFrame, BwuEventType, CHUNK_FLAG_LAST, ConnectionRequestFrame,
    ControlEventType, FrameType as OfflineFrameType, Medium, MediumMetadata, MediumRole,
    OfflineFrame, PacketType, PayloadChunk, PayloadHeader, PayloadTransferFrame, PayloadType,
    ResponseStatus as OfflineResponseStatus, UpgradePathInfo,
};
use gshare_proto::wire::sharing::{
    FileMetadata, FileType, Frame as SharingFrame, FrameType as SharingFrameType,
    IntroductionFrame, PairedKeyResultStatus, ResponseStatus as SharingResponseStatus,
    SharingUseCase, TextMetadata, TextType,
};
use gshare_proto::{EndpointInfo, Ukey2Handshake, token_to_four_digit_pin};
use prost::Message;
use rand::{Rng, RngCore};
use tokio::fs::{self, File};
use tokio::io::{AsyncReadExt, AsyncWriteExt};
use tokio::net::TcpStream;
use tokio::sync::{oneshot, watch};
use tracing::{debug, info, warn};
use uuid::Uuid;

use crate::l2cap;
use crate::mdns::collect_real_lan_ipv4s;
use crate::state::{
    DaemonEvent, DaemonState, PeerInfo, PendingBwuSocket, TransferDirection, TransferFileInfo,
    TransferRecord, TransferStatus, now_unix,
};
use crate::transport::{
    AsyncStream, EncryptedChannel, read_plain_offline_frame, read_raw_frame,
    write_plain_offline_frame, write_raw_frame,
};
use crate::wifi_upgrade::{self, WifiHotspotGuard};

const FILE_CHUNK_SIZE: usize = 256 * 1024; // 256 KiB per PayloadChunk
const APPROVAL_TIMEOUT: Duration = Duration::from_secs(60);
const WIFI_LAN_BWU_TIMEOUT: Duration = Duration::from_millis(2500);
/// Minimum transfer size before triggering a Wi-Fi Hotspot role switch (which temporarily
/// disconnects home Wi-Fi for ~4-6s). Small text/snippets finish faster directly over BLE.
const HOTSPOT_UPGRADE_MIN_BYTES: u64 = 128 * 1024;

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum InitialMedium {
    WifiLan,
    BleL2cap,
}

impl InitialMedium {
    pub fn as_str(&self) -> &'static str {
        match self {
            Self::WifiLan => "wifi_lan",
            Self::BleL2cap => "ble_l2cap",
        }
    }
}

/// Per-session Bandwidth Upgrade tracking & RAII Wi-Fi hotspot cleanup guard.
struct BwuContext {
    initial_medium: InitialMedium,
    transfer_id: Option<String>,
    peer_endpoint_id: Option<String>,
    peer_mediums: Vec<i32>,
    total_bytes: u64,
    upgraded: bool,
    hotspot_requested: bool,
    saw_peer_last_write: bool,
    pending_rx: Option<oneshot::Receiver<PendingBwuSocket>>,
    lan_deadline: Option<tokio::time::Instant>,
    wifi_guard: Option<WifiHotspotGuard>,
    state: Arc<DaemonState>,
}

impl BwuContext {
    fn new(
        initial_medium: InitialMedium,
        peer_endpoint_id: Option<String>,
        peer_mediums: Vec<i32>,
        state: Arc<DaemonState>,
    ) -> Self {
        Self {
            initial_medium,
            transfer_id: None,
            peer_endpoint_id,
            peer_mediums,
            total_bytes: 0,
            upgraded: false,
            hotspot_requested: false,
            saw_peer_last_write: false,
            pending_rx: None,
            lan_deadline: None,
            wifi_guard: None,
            state,
        }
    }

    fn peer_supports(&self, medium: Medium) -> bool {
        self.peer_mediums.is_empty() || self.peer_mediums.contains(&(medium as i32))
    }

    fn peer_supports_hotspot_or_direct(&self) -> bool {
        self.peer_mediums.contains(&(Medium::WifiHotspot as i32))
            || self.peer_mediums.contains(&(Medium::WifiDirect as i32))
    }

    async fn update_medium_label(&self, label: &str) {
        if let Some(tid) = &self.transfer_id {
            let label = label.to_string();
            self.state
                .update_transfer(tid, |t| {
                    t.medium = label;
                })
                .await;
        }
    }

    /// Initiates a Bandwidth Upgrade on an incoming BLE session right after the user accepts:
    /// 1. Tries `WIFI_LAN` first (instant, zero Wi-Fi disruption) whenever we have a real LAN IPv4
    ///    — even if Android omitted `WIFI_LAN(5)` from `ConnectionRequest.mediums`.
    /// 2. Falls back immediately on `UPGRADE_FAILURE` (or 2.5s timeout) to
    ///    `UPGRADE_PATH_REQUEST(WIFI_HOTSPOT)` (phone hosts 5 GHz WPA2 AP) if payload >= 128 KiB.
    async fn maybe_initiate_incoming_upgrade(&mut self, chan: &mut EncryptedChannel) {
        if self.initial_medium != InitialMedium::BleL2cap || self.upgraded {
            return;
        }
        let Some(peer_eid) = self.peer_endpoint_id.clone() else {
            return;
        };

        let lan_ips = collect_real_lan_ipv4s();
        if self.peer_supports(Medium::WifiLan) && !lan_ips.is_empty() && self.state.listen_port > 0
        {
            let rx = self.state.register_pending_bwu(&peer_eid).await;
            let frame = OfflineFrame::bwu_wifi_lan_path_available(&lan_ips, self.state.listen_port);
            match chan.write_offline_frame(&frame).await {
                Ok(()) => {
                    info!(
                        peer_eid = %peer_eid,
                        ips = ?lan_ips,
                        port = self.state.listen_port,
                        "BWU: offered WIFI_LAN upgrade path to BLE sender"
                    );
                    self.pending_rx = Some(rx);
                    self.lan_deadline = Some(tokio::time::Instant::now() + WIFI_LAN_BWU_TIMEOUT);
                    return;
                }
                Err(err) => {
                    warn!(error = %err, "BWU: failed to send WIFI_LAN UPGRADE_PATH_AVAILABLE");
                    self.state.remove_pending_bwu(&peer_eid).await;
                }
            }
        }

        // Not on LAN: request phone hotspot role-switch
        self.maybe_request_hotspot_role_switch(chan).await;
    }

    async fn maybe_request_hotspot_role_switch(&mut self, chan: &mut EncryptedChannel) {
        if self.upgraded || self.hotspot_requested {
            return;
        }
        if self.total_bytes < HOTSPOT_UPGRADE_MIN_BYTES {
            debug!(
                total_bytes = self.total_bytes,
                "BWU: skipping hotspot role-switch for small payload"
            );
            return;
        }
        if !self.peer_supports_hotspot_or_direct() {
            debug!(
                peer_mediums = ?self.peer_mediums,
                "BWU: peer did not advertise WIFI_HOTSPOT or WIFI_DIRECT"
            );
            return;
        }
        if !wifi_upgrade::has_wifi_interface().await {
            debug!("BWU: no local Wi-Fi interface available for hotspot upgrade");
            return;
        }

        self.hotspot_requested = true;
        let req = OfflineFrame::bwu_upgrade_path_request(
            Medium::WifiHotspot,
            &[Medium::WifiHotspot, Medium::WifiDirect],
            true,
        );
        match chan.write_offline_frame(&req).await {
            Ok(()) => {
                info!(
                    total_bytes = self.total_bytes,
                    "BWU: sent UPGRADE_PATH_REQUEST(WIFI_HOTSPOT) to phone"
                );
            }
            Err(err) => {
                warn!(error = %err, "BWU: failed to send UPGRADE_PATH_REQUEST");
            }
        }
    }

    async fn on_incoming_tcp_upgrade(
        &mut self,
        chan: &mut EncryptedChannel,
        sock: PendingBwuSocket,
    ) {
        self.pending_rx = None;
        self.lan_deadline = None;
        if self.upgraded {
            return;
        }
        let enable_encryption = !sock.supports_disabling_encryption;
        match chan
            .drain_and_migrate(sock.stream, enable_encryption, self.saw_peer_last_write)
            .await
        {
            Ok(()) => {
                self.upgraded = true;
                self.saw_peer_last_write = false;
                let label = format!("{} -> wifi_lan", self.initial_medium.as_str());
                info!(medium = %label, "BWU: upgraded incoming session to WIFI_LAN");
                self.update_medium_label(&label).await;
            }
            Err(err) => {
                warn!(error = %err, "BWU: WIFI_LAN channel migration failed");
            }
        }
    }

    async fn on_lan_upgrade_timeout(&mut self, chan: &mut EncryptedChannel) {
        self.lan_deadline = None;
        self.pending_rx = None;
        if let Some(peer_eid) = &self.peer_endpoint_id {
            self.state.remove_pending_bwu(peer_eid).await;
        }
        if !self.upgraded {
            info!("BWU: WIFI_LAN upgrade timed out; attempting WIFI_HOTSPOT fallback");
            self.maybe_request_hotspot_role_switch(chan).await;
        }
    }

    async fn handle_bwu_frame(
        &mut self,
        chan: &mut EncryptedChannel,
        bwu: &BandwidthUpgradeNegotiationFrame,
    ) -> Result<()> {
        match bwu.event_type {
            Some(e) if e == BwuEventType::UpgradePathAvailable as i32 => {
                let Some(info) = bwu.upgrade_path_info.clone() else {
                    return Ok(());
                };
                self.handle_upgrade_path_available(chan, info).await?;
            }
            Some(e) if e == BwuEventType::UpgradeFailure as i32 => {
                let medium = bwu
                    .upgrade_path_info
                    .as_ref()
                    .and_then(|i| i.medium);
                info!(medium = ?medium, "BWU: peer reported UPGRADE_FAILURE");
                let was_waiting_lan = self.pending_rx.take().is_some();
                self.lan_deadline = None;
                if let Some(peer_eid) = &self.peer_endpoint_id {
                    self.state.remove_pending_bwu(peer_eid).await;
                }
                if was_waiting_lan && !self.upgraded {
                    self.maybe_request_hotspot_role_switch(chan).await;
                }
            }
            Some(e) if e == BwuEventType::LastWriteToPriorChannel as i32 => {
                debug!("BWU: received LAST_WRITE_TO_PRIOR_CHANNEL ahead of migration");
                self.saw_peer_last_write = true;
            }
            Some(e) if e == BwuEventType::SafeToClosePriorChannel as i32 => {
                debug!("BWU: received SAFE_TO_CLOSE_PRIOR_CHANNEL");
            }
            other => {
                debug!(event_type = ?other, "BWU: ignoring unhandled event type");
            }
        }
        Ok(())
    }

    async fn handle_upgrade_path_available(
        &mut self,
        chan: &mut EncryptedChannel,
        info: UpgradePathInfo,
    ) -> Result<()> {
        if self.upgraded {
            debug!("BWU: already upgraded; ignoring duplicate UPGRADE_PATH_AVAILABLE");
            return Ok(());
        }

        let medium_val = info.medium.unwrap_or(Medium::UnknownMedium as i32);
        let needs_ack = info.supports_client_introduction_ack.unwrap_or(false);

        let connect_result: Result<(TcpStream, Option<WifiHotspotGuard>, &'static str)> =
            match medium_val {
                m if m == Medium::WifiLan as i32 => {
                    let addrs = wifi_upgrade::extract_upgrade_addrs(&info);
                    info!(addrs = ?addrs, "BWU: connecting to peer WIFI_LAN upgrade path");
                    wifi_upgrade::dial_upgrade_tcp(&addrs)
                        .await
                        .map(|s| (s, None, "wifi_lan"))
                }
                m if m == Medium::WifiHotspot as i32 => {
                    let Some(hs) = &info.wifi_hotspot_credentials else {
                        let _ = chan
                            .write_offline_frame(&OfflineFrame::bwu_upgrade_failure(info))
                            .await;
                        return Ok(());
                    };
                    let ssid = hs.ssid.as_deref().unwrap_or_default();
                    let pass = hs.password.as_deref().unwrap_or_default();
                    let addrs = wifi_upgrade::extract_upgrade_addrs(&info);
                    info!(
                        ssid = %ssid,
                        freq = ?hs.frequency,
                        addrs = ?addrs,
                        "BWU: joining peer WIFI_HOTSPOT upgrade path"
                    );
                    match WifiHotspotGuard::connect(ssid, pass, hs.frequency).await {
                        Ok(mut guard) => match wifi_upgrade::dial_upgrade_tcp(&addrs).await {
                            Ok(stream) => Ok((stream, Some(guard), "wifi_hotspot")),
                            Err(err) => {
                                guard.restore().await;
                                Err(err)
                            }
                        },
                        Err(err) => Err(err),
                    }
                }
                m if m == Medium::WifiDirect as i32 => {
                    let Some(wd) = &info.wifi_direct_credentials else {
                        let _ = chan
                            .write_offline_frame(&OfflineFrame::bwu_upgrade_failure(info))
                            .await;
                        return Ok(());
                    };
                    let ssid = wd.ssid.as_deref().unwrap_or_default();
                    let pass = wd.password.as_deref().unwrap_or_default();
                    let addrs = wifi_upgrade::extract_upgrade_addrs(&info);
                    if ssid.is_empty() || pass.is_empty() {
                        Err(anyhow!(
                            "WIFI_DIRECT credentials missing SSID/password (WPS P2P not used)"
                        ))
                    } else {
                        info!(
                            ssid = %ssid,
                            freq = ?wd.frequency,
                            addrs = ?addrs,
                            "BWU: joining peer WIFI_DIRECT GO upgrade path"
                        );
                        match WifiHotspotGuard::connect(ssid, pass, wd.frequency).await {
                            Ok(mut guard) => match wifi_upgrade::dial_upgrade_tcp(&addrs).await {
                                Ok(stream) => Ok((stream, Some(guard), "wifi_direct")),
                                Err(err) => {
                                    guard.restore().await;
                                    Err(err)
                                }
                            },
                            Err(err) => Err(err),
                        }
                    }
                }
                other => Err(anyhow!("unsupported BWU medium {other}")),
            };

        let (mut new_tcp, mut guard_opt, medium_name) = match connect_result {
            Ok(ok) => ok,
            Err(err) => {
                warn!(error = %err, medium = medium_val, "BWU: failed to establish upgraded path; falling back to current channel");
                let _ = chan
                    .write_offline_frame(&OfflineFrame::bwu_upgrade_failure(info))
                    .await;
                return Ok(());
            }
        };

        // Honor `UpgradePathInfo.supports_disabling_encryption` (Android disables SecureMessage
        // encryption on WPA2 WIFI_HOTSPOT / WIFI_DIRECT links for maximum throughput).
        let disable_encryption = info.supports_disabling_encryption.unwrap_or(false);
        let enable_encryption = !disable_encryption;
        info!(
            medium = %medium_name,
            supports_disabling_encryption = disable_encryption,
            needs_ack = needs_ack,
            "BWU: sending CLIENT_INTRODUCTION on upgraded socket"
        );
        let intro_res: Result<()> = async {
            write_plain_offline_frame(
                &mut new_tcp,
                &OfflineFrame::bwu_client_introduction(
                    &self.state.endpoint_id,
                    disable_encryption,
                ),
            )
            .await
            .context("failed to send CLIENT_INTRODUCTION")?;

            if needs_ack {
                let ack = tokio::time::timeout(
                    Duration::from_secs(5),
                    read_plain_offline_frame(&mut new_tcp),
                )
                .await
                .context("timed out waiting for CLIENT_INTRODUCTION_ACK")??;
                let is_ack = ack
                    .v1
                    .and_then(|v| v.bandwidth_upgrade_negotiation)
                    .and_then(|b| b.event_type)
                    == Some(BwuEventType::ClientIntroductionAck as i32);
                if !is_ack {
                    bail!("expected CLIENT_INTRODUCTION_ACK on upgraded socket");
                }
            }
            Ok(())
        }
        .await;

        if let Err(err) = intro_res {
            warn!(error = %err, "BWU: CLIENT_INTRODUCTION handshake failed; falling back to prior channel");
            if let Some(mut g) = guard_opt.take() {
                g.restore().await;
            }
            let _ = chan
                .write_offline_frame(&OfflineFrame::bwu_upgrade_failure(info))
                .await;
            return Ok(());
        }

        // Drain prior channel and switch live session onto `new_tcp`!
        match chan
            .drain_and_migrate(new_tcp, enable_encryption, self.saw_peer_last_write)
            .await
        {
            Ok(()) => {
                self.upgraded = true;
                self.saw_peer_last_write = false;
                self.wifi_guard = guard_opt;
                let label = format!("{} -> {medium_name}", self.initial_medium.as_str());
                info!(medium = %label, "BWU: session migrated to upgraded medium");
                self.update_medium_label(&label).await;
            }
            Err(err) => {
                if let Some(mut g) = guard_opt.take() {
                    g.restore().await;
                }
                return Err(err);
            }
        }
        Ok(())
    }

    async fn cleanup(&mut self) {
        self.pending_rx = None;
        self.lan_deadline = None;
        if let Some(peer_eid) = &self.peer_endpoint_id {
            self.state.remove_pending_bwu(peer_eid).await;
        }
        if let Some(mut guard) = self.wifi_guard.take() {
            guard.restore().await;
        }
    }
}

// ============================================================================
// Incoming Receiver Session (Server Role)
// ============================================================================

pub async fn handle_incoming_stream<S>(
    mut stream: S,
    peer_label: String,
    initial_medium: InitialMedium,
    state: Arc<DaemonState>,
) -> Result<()>
where
    S: AsyncStream + 'static,
{
    info!(peer = %peer_label, medium = %initial_medium.as_str(), "incoming Quick Share connection");

    // 1. Plaintext ConnectionRequest
    let req_frame = read_plain_offline_frame(&mut stream).await?;
    let conn_req = req_frame
        .v1
        .and_then(|v1| v1.connection_request)
        .ok_or_else(|| anyhow!("first frame was not ConnectionRequest"))?;

    handle_incoming_with_conn_req(stream, peer_label, initial_medium, conn_req, state).await
}

pub async fn handle_incoming_with_conn_req<S>(
    mut stream: S,
    peer_label: String,
    initial_medium: InitialMedium,
    conn_req: ConnectionRequestFrame,
    state: Arc<DaemonState>,
) -> Result<()>
where
    S: AsyncStream + 'static,
{
    let peer_name = conn_req
        .endpoint_info
        .as_deref()
        .and_then(|b| EndpointInfo::from_bytes(b).ok())
        .and_then(|info| info.device_name)
        .or(conn_req.endpoint_name.clone())
        .filter(|s| !s.is_empty())
        .unwrap_or_else(|| peer_label.clone());

    info!(
        peer_name = %peer_name,
        endpoint_id = ?conn_req.endpoint_id,
        medium = %initial_medium.as_str(),
        peer_mediums = ?conn_req.mediums,
        "received ConnectionRequest"
    );

    // 2. UKEY2 Server Handshake
    let mut ukey = Ukey2Handshake::for_server();
    let msg1 = read_raw_frame(&mut stream).await?;
    ukey.server_handle_client_init(&msg1)
        .context("UKEY2 ClientInit failed")?;

    let msg2 = ukey.server_init()?;
    write_raw_frame(&mut stream, &msg2).await?;

    let msg3 = read_raw_frame(&mut stream).await?;
    ukey.server_handle_client_finish(&msg3)
        .context("UKEY2 ClientFinish failed")?;

    let (d2d_ctx, auth_token) = ukey.into_connection_context()?;
    let pin = token_to_four_digit_pin(&auth_token);
    debug!(peer_name = %peer_name, pin = %pin, "UKEY2 handshake completed");

    // 3. Plaintext ConnectionResponse (both sides send ACCEPT before enabling encryption)
    write_plain_offline_frame(&mut stream, &OfflineFrame::connection_response_accept()).await?;
    let peer_resp = read_plain_offline_frame(&mut stream).await?;
    let accepted = peer_resp
        .v1
        .and_then(|v1| v1.connection_response)
        .map(|r| {
            r.response == Some(OfflineResponseStatus::Accept as i32) || r.status == Some(0)
        })
        .unwrap_or(false);
    if !accepted {
        bail!("peer rejected Nearby Connections handshake");
    }

    // 4. Switch to migratable encrypted channel
    let mut chan = EncryptedChannel::new(stream, d2d_ctx);
    let mut bytes_bufs: HashMap<i64, Vec<u8>> = HashMap::new();
    let mut bwu = BwuContext::new(
        initial_medium,
        conn_req.endpoint_id.clone(),
        conn_req.mediums.clone(),
        state.clone(),
    );

    let res = handle_incoming_encrypted(
        &mut chan,
        &mut bytes_bufs,
        &mut bwu,
        peer_name,
        pin,
        initial_medium,
        &state,
    )
    .await;

    bwu.cleanup().await;
    res
}

async fn handle_incoming_encrypted(
    chan: &mut EncryptedChannel,
    bytes_bufs: &mut HashMap<i64, Vec<u8>>,
    bwu: &mut BwuContext,
    peer_name: String,
    pin: String,
    initial_medium: InitialMedium,
    state: &Arc<DaemonState>,
) -> Result<()> {
    // 5. Exchange PairedKeyEncryption
    send_paired_key_encryption(chan).await?;
    let peer_pke = read_next_sharing_frame(chan, bytes_bufs, bwu).await?;
    debug!(frame_type = ?peer_pke.v1.as_ref().and_then(|v| v.frame_type), "received peer PairedKeyEncryption");

    // 6. Exchange PairedKeyResult (UNABLE since we have no Google contact certificates)
    send_sharing_frame(
        chan,
        &SharingFrame::paired_key_result(PairedKeyResultStatus::Unable),
    )
    .await?;
    let peer_pkr = read_next_sharing_frame(chan, bytes_bufs, bwu).await?;
    debug!(frame_type = ?peer_pkr.v1.as_ref().and_then(|v| v.frame_type), "received peer PairedKeyResult");

    // 7. Read IntroductionFrame (tolerating any interleaved extra frames newer Pixels send)
    let intro = loop {
        let sf = read_next_sharing_frame(chan, bytes_bufs, bwu).await?;
        let Some(v1) = sf.v1 else { continue };
        if v1.frame_type == Some(SharingFrameType::Cancel as i32) {
            bail!("sender cancelled before sending IntroductionFrame");
        }
        if let Some(intro) = v1.introduction {
            break intro;
        }
        debug!(frame_type = ?v1.frame_type, "ignoring interleaved SharingFrame while awaiting Introduction");
    };
    info!(
        peer_name = %peer_name,
        pin = %pin,
        files = intro.file_metadata.len(),
        texts = intro.text_metadata.len(),
        "received IntroductionFrame"
    );

    let transfer_id = Uuid::new_v4().to_string();
    let mut expected_files: HashMap<i64, FileMetadata> = HashMap::new();
    let mut expected_texts: HashMap<i64, String> = HashMap::new();
    let mut files_info = Vec::new();
    let mut total_bytes: u64 = 0;

    for fm in &intro.file_metadata {
        let size = fm.size.unwrap_or(0).max(0) as u64;
        total_bytes += size;
        let name = fm.name.clone().unwrap_or_else(|| "file".to_string());
        let mime_type = fm
            .mime_type
            .clone()
            .unwrap_or_else(|| "application/octet-stream".to_string());
        if let Some(pid) = fm.payload_id {
            expected_files.insert(pid, fm.clone());
        }
        files_info.push(TransferFileInfo {
            name,
            size,
            mime_type,
            saved_path: None,
        });
    }

    for tm in &intro.text_metadata {
        let size = tm.size.unwrap_or(0).max(0) as u64;
        total_bytes += size;
        let text_badge = gshare_i18n::tr(gshare_i18n::Msg::TextBadge);
        let title = tm
            .text_title
            .clone()
            .unwrap_or_else(|| text_badge.to_string());
        if let Some(pid) = tm.payload_id {
            expected_texts.insert(pid, title.clone());
        }
        files_info.push(TransferFileInfo {
            name: format!("[{text_badge}] {title}"),
            size,
            mime_type: "text/plain".to_string(),
            saved_path: None,
        });
    }

    if expected_files.is_empty() && expected_texts.is_empty() {
        send_sharing_frame(
            chan,
            &SharingFrame::response(SharingResponseStatus::UnsupportedAttachmentType),
        )
        .await?;
        bail!("incoming introduction had no supported file or text attachments");
    }

    bwu.transfer_id = Some(transfer_id.clone());
    bwu.total_bytes = total_bytes;

    let auto_trusted = state.config.read().await.is_trusted(&peer_name);

    let record = TransferRecord {
        id: transfer_id.clone(),
        direction: TransferDirection::Incoming,
        peer_name: peer_name.clone(),
        pin: pin.clone(),
        status: if auto_trusted {
            TransferStatus::Transferring
        } else {
            TransferStatus::AwaitingApproval
        },
        medium: initial_medium.as_str().to_string(),
        files: files_info,
        text_content: None,
        bytes_transferred: 0,
        total_bytes,
        error: None,
        created_unix: now_unix(),
    };
    state.upsert_transfer(record).await;

    let mut cancel_rx = state.register_cancel(&transfer_id).await;

    if auto_trusted {
        info!(
            transfer_id = %transfer_id,
            peer = %peer_name,
            total_bytes = total_bytes,
            "auto-accepting incoming transfer from trusted device"
        );
        // Brief pacing so Android finishes its IntroductionFrame send state transition
        // before receiving SharingResponse::Accept + BWU frames.
        tokio::time::sleep(Duration::from_millis(250)).await;
    } else {
        let mut approval_rx = state.register_approval(&transfer_id).await;

        // 8. Wait for user approval while still answering KeepAlives/BWU or handling sender Cancel
        let approved = wait_for_approval_with_keepalive(
            chan,
            bytes_bufs,
            bwu,
            &mut approval_rx,
            &mut cancel_rx,
            APPROVAL_TIMEOUT,
        )
        .await;

        let approved = match approved {
            Ok(Some(v)) => v,
            Ok(None) => {
                state
                    .update_transfer(&transfer_id, |t| {
                        t.status = TransferStatus::Cancelled;
                    })
                    .await;
                let _ = send_sharing_frame(
                    chan,
                    &SharingFrame::response(SharingResponseStatus::TimedOut),
                )
                .await;
                state.cleanup_transfer_handles(&transfer_id).await;
                return Ok(());
            }
            Err(err) => {
                state
                    .update_transfer(&transfer_id, |t| {
                        t.status = TransferStatus::Failed;
                        t.error = Some(err.to_string());
                    })
                    .await;
                state.cleanup_transfer_handles(&transfer_id).await;
                return Err(err);
            }
        };

        if !approved {
            info!(transfer_id = %transfer_id, "user rejected incoming transfer");
            let _ = send_sharing_frame(
                chan,
                &SharingFrame::response(SharingResponseStatus::Reject),
            )
            .await;
            state
                .update_transfer(&transfer_id, |t| {
                    t.status = TransferStatus::Rejected;
                })
                .await;
            state.cleanup_transfer_handles(&transfer_id).await;
            return Ok(());
        }

        info!(transfer_id = %transfer_id, "user accepted incoming transfer");
    }

    // 9. Accept, kick off Bandwidth Upgrade if over BLE, and receive payloads
    send_sharing_frame(
        chan,
        &SharingFrame::response(SharingResponseStatus::Accept),
    )
    .await?;

    state
        .update_transfer(&transfer_id, |t| {
            t.status = TransferStatus::Transferring;
        })
        .await;

    // Initiate BLE -> WIFI_LAN (or WIFI_HOTSPOT fallback) upgrade seamlessly
    tokio::time::sleep(Duration::from_millis(100)).await;
    bwu.maybe_initiate_incoming_upgrade(chan).await;

    let download_dir = state.config.read().await.download_dir.clone();
    fs::create_dir_all(&download_dir)
        .await
        .with_context(|| format!("failed to create download dir {}", download_dir.display()))?;

    let receive_result = receive_all_payloads(
        chan,
        bwu,
        &transfer_id,
        &download_dir,
        &mut expected_files,
        &mut expected_texts,
        bytes_bufs,
        &mut cancel_rx,
        state,
    )
    .await;

    state.cleanup_transfer_handles(&transfer_id).await;

    match receive_result {
        Ok(()) => {
            let _ = chan
                .write_offline_frame(&OfflineFrame::disconnection(false, false))
                .await;
            state
                .update_transfer(&transfer_id, |t| {
                    t.status = TransferStatus::Completed;
                    t.bytes_transferred = t.total_bytes;
                })
                .await;
            info!(transfer_id = %transfer_id, "incoming transfer completed");
            Ok(())
        }
        Err(err) => {
            let is_cancelled = *cancel_rx.borrow();
            if is_cancelled {
                let _ = send_sharing_frame(chan, &SharingFrame::cancel()).await;
            }
            state
                .update_transfer(&transfer_id, |t| {
                    if is_cancelled {
                        t.status = TransferStatus::Cancelled;
                    } else {
                        t.status = TransferStatus::Failed;
                        t.error = Some(err.to_string());
                    }
                })
                .await;
            Err(err)
        }
    }
}

async fn wait_for_approval_with_keepalive(
    chan: &mut EncryptedChannel,
    bytes_bufs: &mut HashMap<i64, Vec<u8>>,
    bwu: &mut BwuContext,
    approval_rx: &mut oneshot::Receiver<bool>,
    cancel_rx: &mut watch::Receiver<bool>,
    timeout: Duration,
) -> Result<Option<bool>> {
    let deadline = tokio::time::sleep(timeout);
    tokio::pin!(deadline);

    loop {
        tokio::select! {
            res = &mut *approval_rx => {
                return Ok(Some(res.unwrap_or(false)));
            }
            _ = cancel_rx.changed() => {
                if *cancel_rx.borrow() {
                    return Ok(None);
                }
            }
            _ = &mut deadline => {
                return Ok(None);
            }
            frame_res = chan.read_offline_frame() => {
                let frame = frame_res?;
                if handle_control_frame_inline(chan, &frame, bwu).await? {
                    continue;
                }
                if let Some(pt) = frame.v1.and_then(|v1| v1.payload_transfer) {
                    if let Some(completed) = accumulate_bytes_payload(bytes_bufs, pt) {
                        if let Ok(sf) = SharingFrame::decode(completed.as_slice()) {
                            if sf.v1.and_then(|v| v.frame_type) == Some(SharingFrameType::Cancel as i32) {
                                return Ok(None);
                            }
                        }
                    }
                }
            }
        }
    }
}

struct OpenIncomingFile {
    file: File,
    part_path: PathBuf,
    final_path: PathBuf,
    display_name: String,
}

#[allow(clippy::too_many_arguments)]
async fn receive_all_payloads(
    chan: &mut EncryptedChannel,
    bwu: &mut BwuContext,
    transfer_id: &str,
    download_dir: &Path,
    expected_files: &mut HashMap<i64, FileMetadata>,
    expected_texts: &mut HashMap<i64, String>,
    bytes_bufs: &mut HashMap<i64, Vec<u8>>,
    cancel_rx: &mut watch::Receiver<bool>,
    state: &Arc<DaemonState>,
) -> Result<()> {
    let mut open_files: HashMap<i64, OpenIncomingFile> = HashMap::new();
    let mut received_bytes: u64 = 0;
    let mut last_progress_emit = Instant::now();

    while !expected_files.is_empty() || !expected_texts.is_empty() {
        let frame = loop {
            let lan_timer = async {
                match bwu.lan_deadline {
                    Some(dl) => tokio::time::sleep_until(dl).await,
                    None => std::future::pending().await,
                }
            };
            let bwu_accept = async {
                match bwu.pending_rx.as_mut() {
                    Some(rx) => rx.await,
                    None => std::future::pending().await,
                }
            };

            tokio::select! {
                biased;
                bwu_res = bwu_accept => {
                    match bwu_res {
                        Ok(sock) => {
                            bwu.on_incoming_tcp_upgrade(chan, sock).await;
                        }
                        Err(_) => {
                            bwu.pending_rx = None;
                        }
                    }
                    continue;
                }
                _ = lan_timer => {
                    bwu.on_lan_upgrade_timeout(chan).await;
                    continue;
                }
                _ = cancel_rx.changed() => {
                    if *cancel_rx.borrow() {
                        cleanup_part_files(open_files).await;
                        bail!("transfer cancelled by user");
                    }
                    continue;
                }
                res = chan.read_offline_frame() => {
                    match res {
                        Ok(f) => break f,
                        Err(err) => {
                            cleanup_part_files(open_files).await;
                            return Err(err);
                        }
                    }
                }
            }
        };

        if handle_control_frame_inline(chan, &frame, bwu).await? {
            continue;
        }

        let Some(v1) = frame.v1 else { continue };
        if v1.frame_type == Some(OfflineFrameType::Disconnection as i32) {
            break;
        }
        let Some(pt) = v1.payload_transfer else {
            continue;
        };

        if pt.packet_type == Some(PacketType::Control as i32) {
            if let Some(ctrl) = pt.control_message {
                if ctrl.event == Some(ControlEventType::PayloadCanceled as i32)
                    || ctrl.event == Some(ControlEventType::PayloadError as i32)
                {
                    cleanup_part_files(open_files).await;
                    bail!("sender cancelled or errored payload");
                }
            }
            continue;
        }

        let Some(header) = pt.payload_header else {
            continue;
        };
        let Some(pid) = header.id else { continue };
        let Some(chunk) = pt.payload_chunk else {
            continue;
        };
        let is_last = (chunk.flags.unwrap_or(0) & CHUNK_FLAG_LAST) != 0;
        let body = chunk.body.unwrap_or_default();

        match header.payload_type {
            Some(t) if t == PayloadType::File as i32 => {
                if !expected_files.contains_key(&pid) {
                    continue;
                }
                if !open_files.contains_key(&pid) {
                    let meta = expected_files.get(&pid).unwrap();
                    let raw_name = meta
                        .name
                        .as_deref()
                        .or(header.file_name.as_deref())
                        .unwrap_or("file");
                    let safe_name = sanitize_filename(raw_name);
                    let final_path = unique_destination_path(download_dir, &safe_name);
                    let part_path = final_path.with_extension(format!(
                        "{}gshare.part",
                        final_path
                            .extension()
                            .and_then(|e| e.to_str())
                            .map(|e| format!("{e}."))
                            .unwrap_or_default()
                    ));
                    let file = File::create(&part_path)
                        .await
                        .with_context(|| format!("failed to create {}", part_path.display()))?;
                    open_files.insert(
                        pid,
                        OpenIncomingFile {
                            file,
                            part_path,
                            final_path,
                            display_name: meta.name.clone().unwrap_or(safe_name),
                        },
                    );
                }

                if !body.is_empty() {
                    if let Some(entry) = open_files.get_mut(&pid) {
                        entry.file.write_all(&body).await?;
                        received_bytes += body.len() as u64;
                    }
                }

                if is_last {
                    if let Some(mut entry) = open_files.remove(&pid) {
                        entry.file.flush().await?;
                        drop(entry.file);
                        fs::rename(&entry.part_path, &entry.final_path).await?;
                        info!(path = %entry.final_path.display(), "saved incoming file");
                        let saved = entry.final_path.clone();
                        let display = entry.display_name.clone();
                        state
                            .update_transfer(transfer_id, |t| {
                                t.bytes_transferred = received_bytes;
                                if let Some(f) = t
                                    .files
                                    .iter_mut()
                                    .find(|f| f.name == display && f.saved_path.is_none())
                                {
                                    f.saved_path = Some(saved);
                                }
                            })
                            .await;
                    }
                    expected_files.remove(&pid);
                } else if last_progress_emit.elapsed() >= Duration::from_millis(150) {
                    last_progress_emit = Instant::now();
                    state
                        .update_transfer(transfer_id, |t| {
                            t.bytes_transferred = received_bytes;
                        })
                        .await;
                }
            }
            Some(t) if t == PayloadType::Bytes as i32 => {
                let entry = bytes_bufs.entry(pid).or_default();
                entry.extend_from_slice(&body);
                if expected_texts.contains_key(&pid) {
                    received_bytes += body.len() as u64;
                }
                if is_last {
                    let completed = bytes_bufs.remove(&pid).unwrap_or_default();
                    if expected_texts.remove(&pid).is_some() {
                        let text = String::from_utf8_lossy(&completed).to_string();
                        state
                            .update_transfer(transfer_id, |t| {
                                t.bytes_transferred = received_bytes;
                                t.text_content = Some(text);
                            })
                            .await;
                    } else if let Ok(sf) = SharingFrame::decode(completed.as_slice()) {
                        if sf.v1.and_then(|v| v.frame_type)
                            == Some(SharingFrameType::Cancel as i32)
                        {
                            cleanup_part_files(open_files).await;
                            bail!("sender cancelled transfer");
                        }
                    }
                }
            }
            _ => {}
        }
    }

    Ok(())
}

async fn cleanup_part_files(open_files: HashMap<i64, OpenIncomingFile>) {
    for (_, entry) in open_files {
        drop(entry.file);
        let _ = fs::remove_file(&entry.part_path).await;
    }
}

// ============================================================================
// Outgoing Sender Session (Client Role)
// ============================================================================

pub enum OutgoingPayload {
    Files(Vec<PathBuf>),
    Text(String),
}

enum PreparedOutgoing {
    Files(Vec<(PathBuf, FileMetadata)>),
    Text { text: String, meta: TextMetadata },
}

pub async fn run_outgoing_transfer(
    transfer_id: String,
    peer: PeerInfo,
    file_paths: Vec<PathBuf>,
    state: Arc<DaemonState>,
) -> Result<()> {
    run_outgoing_payload(transfer_id, peer, OutgoingPayload::Files(file_paths), state).await
}

pub async fn run_outgoing_text_transfer(
    transfer_id: String,
    peer: PeerInfo,
    text: String,
    state: Arc<DaemonState>,
) -> Result<()> {
    run_outgoing_payload(transfer_id, peer, OutgoingPayload::Text(text), state).await
}

async fn run_outgoing_payload(
    transfer_id: String,
    peer: PeerInfo,
    payload: OutgoingPayload,
    state: Arc<DaemonState>,
) -> Result<()> {
    if peer.transport == "ble_l2cap" {
        // Stop any active on-demand BLE scan before dialing (Mouse-Safe + cleaner radio)
        let _ = state.events.send(DaemonEvent::BleScanRequested(None));
        tokio::time::sleep(Duration::from_millis(150)).await;

        let local_bt = state
            .local_bt_addr
            .read()
            .await
            .ok_or_else(|| anyhow!("local Bluetooth adapter unavailable"))?;
        let remote_str = peer
            .bt_addr
            .as_deref()
            .ok_or_else(|| anyhow!("BLE peer missing Bluetooth address"))?;
        let remote_bt: bluer::Address = remote_str
            .parse()
            .with_context(|| format!("invalid peer Bluetooth address {remote_str}"))?;
        let remote_type = match peer.bt_addr_type.as_deref() {
            Some("public") => AddressType::LePublic,
            _ => AddressType::LeRandom,
        };
        let psm = peer
            .l2cap_psm
            .ok_or_else(|| anyhow!("BLE peer missing L2CAP PSM"))?;

        let stream = match l2cap::connect_l2cap_client(local_bt, remote_bt, remote_type, psm).await
        {
            Ok(s) => s,
            Err(err) => {
                state
                    .update_transfer(&transfer_id, |t| {
                        t.status = TransferStatus::Failed;
                        t.error = Some(err.to_string());
                    })
                    .await;
                return Err(err);
            }
        };

        return run_outgoing_payload_on_stream(
            stream,
            transfer_id,
            peer.name,
            InitialMedium::BleL2cap,
            payload,
            state,
        )
        .await;
    }

    let stream = match TcpStream::connect((peer.ip, peer.port)).await {
        Ok(s) => {
            let _ = s.set_nodelay(true);
            s
        }
        Err(err) => {
            let wrapped = anyhow!("failed to connect to {}:{}: {err}", peer.ip, peer.port);
            state
                .update_transfer(&transfer_id, |t| {
                    t.status = TransferStatus::Failed;
                    t.error = Some(wrapped.to_string());
                })
                .await;
            return Err(wrapped);
        }
    };
    run_outgoing_payload_on_stream(
        stream,
        transfer_id,
        peer.name,
        InitialMedium::WifiLan,
        payload,
        state,
    )
    .await
}

#[allow(dead_code)]
pub async fn run_outgoing_on_stream<S>(
    stream: S,
    transfer_id: String,
    peer_name: String,
    initial_medium: InitialMedium,
    file_paths: Vec<PathBuf>,
    state: Arc<DaemonState>,
) -> Result<()>
where
    S: AsyncStream + 'static,
{
    run_outgoing_payload_on_stream(
        stream,
        transfer_id,
        peer_name,
        initial_medium,
        OutgoingPayload::Files(file_paths),
        state,
    )
    .await
}

pub async fn run_outgoing_payload_on_stream<S>(
    stream: S,
    transfer_id: String,
    peer_name: String,
    initial_medium: InitialMedium,
    payload: OutgoingPayload,
    state: Arc<DaemonState>,
) -> Result<()>
where
    S: AsyncStream + 'static,
{
    let mut cancel_rx = state.register_cancel(&transfer_id).await;
    let res = run_outgoing_inner(
        stream,
        &transfer_id,
        &peer_name,
        initial_medium,
        payload,
        &mut cancel_rx,
        &state,
    )
    .await;

    state.cleanup_transfer_handles(&transfer_id).await;

    match res {
        Ok(()) => Ok(()),
        Err(err) => {
            let is_cancelled = *cancel_rx.borrow();
            state
                .update_transfer(&transfer_id, |t| {
                    if t.status != TransferStatus::Rejected && t.status != TransferStatus::Cancelled
                    {
                        if is_cancelled {
                            t.status = TransferStatus::Cancelled;
                        } else {
                            t.status = TransferStatus::Failed;
                            t.error = Some(err.to_string());
                        }
                    }
                })
                .await;
            Err(err)
        }
    }
}

async fn run_outgoing_inner<S>(
    mut stream: S,
    transfer_id: &str,
    peer_name: &str,
    initial_medium: InitialMedium,
    payload: OutgoingPayload,
    cancel_rx: &mut watch::Receiver<bool>,
    state: &Arc<DaemonState>,
) -> Result<()>
where
    S: AsyncStream + 'static,
{
    let (prepared, total_bytes) = match payload {
        OutgoingPayload::Files(file_paths) => {
            if file_paths.is_empty() {
                bail!("no files provided to send");
            }
            let mut prepared_files: Vec<(PathBuf, FileMetadata)> =
                Vec::with_capacity(file_paths.len());
            let mut total: u64 = 0;
            for path in file_paths {
                let meta = fs::metadata(&path)
                    .await
                    .with_context(|| format!("cannot stat {}", path.display()))?;
                if !meta.is_file() {
                    bail!("{} is not a regular file", path.display());
                }
                let name = path
                    .file_name()
                    .and_then(|n| n.to_str())
                    .unwrap_or("file")
                    .to_string();
                let mime = mime_guess::from_path(&path)
                    .first_or_octet_stream()
                    .essence_str()
                    .to_string();
                let ftype = classify_file_type(&mime);
                let payload_id = rand::thread_rng().gen_range(1..=i64::MAX / 2);
                let attach_id = rand::thread_rng().gen_range(1..=i64::MAX / 2);
                total += meta.len();

                prepared_files.push((
                    path,
                    FileMetadata {
                        name: Some(name),
                        file_type: Some(ftype as i32),
                        payload_id: Some(payload_id),
                        size: Some(meta.len() as i64),
                        mime_type: Some(mime),
                        id: Some(attach_id),
                        parent_folder: Some(String::new()),
                        attachment_hash: None,
                        is_sensitive_content: Some(false),
                    },
                ));
            }
            (PreparedOutgoing::Files(prepared_files), total)
        }
        OutgoingPayload::Text(text) => {
            if text.is_empty() {
                bail!("text cannot be empty");
            }
            let size = text.len() as u64;
            let (text_type, title) = classify_text_and_title(&text);
            let payload_id = rand::thread_rng().gen_range(1..=i64::MAX / 2);
            let attach_id = rand::thread_rng().gen_range(1..=i64::MAX / 2);
            let meta = TextMetadata {
                text_title: Some(title),
                text_type: Some(text_type as i32),
                payload_id: Some(payload_id),
                size: Some(size as i64),
                id: Some(attach_id),
                is_sensitive_text: Some(false),
            };
            (PreparedOutgoing::Text { text, meta }, size)
        }
    };

    let device_name = state.config.read().await.device_name.clone();
    let endpoint_info = state.endpoint_info(&device_name);

    // 1. Plaintext ConnectionRequest (advertise WIFI_LAN, WIFI_HOTSPOT, WIFI_DIRECT, BLE support)
    let supported_mediums = vec![
        Medium::WifiLan as i32,
        Medium::WifiHotspot as i32,
        Medium::WifiDirect as i32,
        Medium::Ble as i32,
    ];
    let conn_req = ConnectionRequestFrame {
        endpoint_id: Some(state.endpoint_id.clone()),
        endpoint_name: Some(device_name),
        handshake_data: None,
        nonce: Some(rand::thread_rng().r#gen()),
        mediums: supported_mediums,
        endpoint_info: Some(endpoint_info.to_bytes()),
        medium_metadata: Some(MediumMetadata {
            supports_5_ghz: Some(true),
            medium_role: Some(MediumRole {
                support_wifi_direct_group_owner: Some(false),
                support_wifi_direct_group_client: Some(true),
                support_wifi_hotspot_host: Some(false),
                support_wifi_hotspot_client: Some(true),
                support_wifi_aware_publisher: Some(false),
                support_wifi_aware_subscriber: Some(false),
            }),
            ..Default::default()
        }),
        keep_alive_interval_millis: Some(5000),
        keep_alive_timeout_millis: Some(30000),
    };
    write_plain_offline_frame(&mut stream, &OfflineFrame::connection_request(conn_req)).await?;

    // 2. UKEY2 Client Handshake
    let mut ukey = Ukey2Handshake::for_client();
    let msg1 = ukey.client_init()?;
    write_raw_frame(&mut stream, &msg1).await?;

    let msg2 = read_raw_frame(&mut stream).await?;
    let msg3 = ukey
        .client_handle_server_init(&msg2)
        .context("UKEY2 ServerInit failed")?;
    write_raw_frame(&mut stream, &msg3).await?;

    let (d2d_ctx, auth_token) = ukey.into_connection_context()?;
    let pin = token_to_four_digit_pin(&auth_token);
    info!(
        transfer_id = %transfer_id,
        peer = %peer_name,
        medium = %initial_medium.as_str(),
        pin = %pin,
        "outgoing UKEY2 handshake completed"
    );

    // 3. Plaintext ConnectionResponse
    write_plain_offline_frame(&mut stream, &OfflineFrame::connection_response_accept()).await?;
    let peer_resp = read_plain_offline_frame(&mut stream).await?;
    let accepted = peer_resp
        .v1
        .and_then(|v1| v1.connection_response)
        .map(|r| {
            r.response == Some(OfflineResponseStatus::Accept as i32) || r.status == Some(0)
        })
        .unwrap_or(false);
    if !accepted {
        bail!("peer rejected Nearby Connections handshake");
    }

    // 4. Switch to migratable encrypted channel
    let mut chan = EncryptedChannel::new(stream, d2d_ctx);
    let mut bytes_bufs: HashMap<i64, Vec<u8>> = HashMap::new();
    let mut bwu = BwuContext::new(initial_medium, None, Vec::new(), state.clone());
    bwu.transfer_id = Some(transfer_id.to_string());
    bwu.total_bytes = total_bytes;

    let res = run_outgoing_encrypted(
        &mut chan,
        &mut bytes_bufs,
        &mut bwu,
        transfer_id,
        pin,
        &prepared,
        cancel_rx,
        state,
    )
    .await;

    bwu.cleanup().await;
    res
}

#[allow(clippy::too_many_arguments)]
async fn run_outgoing_encrypted(
    chan: &mut EncryptedChannel,
    bytes_bufs: &mut HashMap<i64, Vec<u8>>,
    bwu: &mut BwuContext,
    transfer_id: &str,
    pin: String,
    prepared: &PreparedOutgoing,
    cancel_rx: &mut watch::Receiver<bool>,
    state: &Arc<DaemonState>,
) -> Result<()> {
    // 5. PairedKeyEncryption & PairedKeyResult
    send_paired_key_encryption(chan).await?;
    let _ = read_next_sharing_frame(chan, bytes_bufs, bwu).await?;

    send_sharing_frame(
        chan,
        &SharingFrame::paired_key_result(PairedKeyResultStatus::Unable),
    )
    .await?;
    let _ = read_next_sharing_frame(chan, bytes_bufs, bwu).await?;

    // 6. Send IntroductionFrame (files or text/URL)
    let intro = match prepared {
        PreparedOutgoing::Files(files) => IntroductionFrame {
            file_metadata: files.iter().map(|(_, m)| m.clone()).collect(),
            text_metadata: Vec::new(),
            required_package: None,
            wifi_credentials_metadata: Vec::new(),
            start_transfer: Some(true),
            use_case: Some(SharingUseCase::NearbyShare as i32),
        },
        PreparedOutgoing::Text { meta, .. } => IntroductionFrame {
            file_metadata: Vec::new(),
            text_metadata: vec![meta.clone()],
            required_package: None,
            wifi_credentials_metadata: Vec::new(),
            start_transfer: Some(true),
            use_case: Some(SharingUseCase::NearbyShare as i32),
        },
    };
    send_sharing_frame(chan, &SharingFrame::introduction(intro)).await?;

    state
        .update_transfer(transfer_id, |t| {
            t.pin = pin.clone();
            t.status = TransferStatus::AwaitingApproval;
        })
        .await;

    // 7. Wait for receiver Response (handling KeepAlive + BWU + local cancel)
    let response_frame = loop {
        tokio::select! {
            _ = cancel_rx.changed() => {
                if *cancel_rx.borrow() {
                    let _ = send_sharing_frame(chan, &SharingFrame::cancel()).await;
                    bail!("cancelled by user");
                }
            }
            res = read_next_sharing_frame(chan, bytes_bufs, bwu) => {
                let sf = res?;
                if sf.v1.as_ref().and_then(|v| v.frame_type) == Some(SharingFrameType::Response as i32) {
                    break sf;
                }
                if sf.v1.as_ref().and_then(|v| v.frame_type) == Some(SharingFrameType::Cancel as i32) {
                    state.update_transfer(transfer_id, |t| t.status = TransferStatus::Cancelled).await;
                    return Ok(());
                }
            }
        }
    };

    let status = response_frame
        .v1
        .and_then(|v| v.connection_response)
        .and_then(|r| r.status)
        .unwrap_or(SharingResponseStatus::Unknown as i32);

    if status != SharingResponseStatus::Accept as i32 {
        info!(transfer_id = %transfer_id, status = status, "receiver did not accept transfer");
        state
            .update_transfer(transfer_id, |t| {
                t.status = TransferStatus::Rejected;
            })
            .await;
        return Ok(());
    }

    state
        .update_transfer(transfer_id, |t| {
            t.status = TransferStatus::Transferring;
        })
        .await;

    // If starting over BLE, give the receiver a brief cancel-safe window to send
    // UPGRADE_PATH_AVAILABLE (WIFI_LAN / WIFI_HOTSPOT) right after Accept.
    if bwu.initial_medium == InitialMedium::BleL2cap && !bwu.upgraded {
        let upgrade_wait_end = Instant::now() + Duration::from_millis(800);
        while !bwu.upgraded && Instant::now() < upgrade_wait_end {
            let rem = upgrade_wait_end.saturating_duration_since(Instant::now());
            match chan.try_read_offline_frame_timeout(rem).await? {
                Some(frame) => {
                    let _ = handle_control_frame_inline(chan, &frame, bwu).await?;
                }
                None => break,
            }
        }
    }

    // 8. Stream all files or UTF-8 text payload
    let mut total_sent: u64 = 0;
    match prepared {
        PreparedOutgoing::Files(prepared_files) => {
            let mut last_progress_emit = Instant::now();
            let mut chunk_buf = vec![0u8; FILE_CHUNK_SIZE];

            for (path, meta) in prepared_files {
                let mut file = File::open(path).await?;
                let mtime_millis = fs::metadata(path)
                    .await
                    .ok()
                    .and_then(|m| m.modified().ok())
                    .and_then(|t| t.duration_since(std::time::UNIX_EPOCH).ok())
                    .map(|d| d.as_millis() as i64)
                    .unwrap_or_else(|| (now_unix() as i64) * 1000);
                let payload_id = meta.payload_id.unwrap();
                let file_size = meta.size.unwrap_or(0);
                let header = PayloadHeader {
                    id: Some(payload_id),
                    payload_type: Some(PayloadType::File as i32),
                    total_size: Some(file_size),
                    is_sensitive: Some(false),
                    file_name: meta.name.clone(),
                    parent_folder: Some(String::new()),
                    last_modified_timestamp_millis: Some(mtime_millis),
                };

                let mut offset: i64 = 0;
                let mut chunk_index: i32 = 0;
                loop {
                    if *cancel_rx.borrow() {
                        let _ = send_sharing_frame(chan, &SharingFrame::cancel()).await;
                        bail!("cancelled by user");
                    }

                    // While still on BLE, opportunistically poll for mid-transfer BWU/KeepAlive
                    if bwu.initial_medium == InitialMedium::BleL2cap && !bwu.upgraded {
                        if let Ok(Some(ctrl_frame)) = chan
                            .try_read_offline_frame_timeout(Duration::from_millis(2))
                            .await
                        {
                            let _ = handle_control_frame_inline(chan, &ctrl_frame, bwu).await?;
                        }
                    }

                    let n = file.read(&mut chunk_buf).await?;
                    if n == 0 {
                        break;
                    }
                    let frame = OfflineFrame::payload_transfer(PayloadTransferFrame {
                        packet_type: Some(PacketType::Data as i32),
                        payload_header: Some(header.clone()),
                        payload_chunk: Some(PayloadChunk {
                            flags: Some(0),
                            offset: Some(offset),
                            body: Some(chunk_buf[..n].to_vec()),
                            index: Some(chunk_index),
                        }),
                        control_message: None,
                    });
                    chan.write_offline_frame(&frame).await?;
                    offset += n as i64;
                    chunk_index += 1;
                    total_sent += n as u64;

                    if last_progress_emit.elapsed() >= Duration::from_millis(150) {
                        last_progress_emit = Instant::now();
                        state
                            .update_transfer(transfer_id, |t| {
                                t.bytes_transferred = total_sent;
                            })
                            .await;
                    }
                }

                // Send terminating empty LAST_CHUNK frame (body omitted, matching Nearby Connections)
                let last_frame = OfflineFrame::payload_transfer(PayloadTransferFrame {
                    packet_type: Some(PacketType::Data as i32),
                    payload_header: Some(header),
                    payload_chunk: Some(PayloadChunk {
                        flags: Some(CHUNK_FLAG_LAST),
                        offset: Some(offset),
                        body: None,
                        index: Some(chunk_index),
                    }),
                    control_message: None,
                });
                chan.write_offline_frame(&last_frame).await?;
                info!(
                    transfer_id = %transfer_id,
                    payload_id = payload_id,
                    bytes = offset,
                    chunks = chunk_index + 1,
                    "sent FILE payload + LAST_CHUNK"
                );
            }
        }
        PreparedOutgoing::Text { text, meta } => {
            let bytes = text.as_bytes();
            let payload_id = meta.payload_id.unwrap();
            let header = PayloadHeader {
                id: Some(payload_id),
                payload_type: Some(PayloadType::Bytes as i32),
                total_size: Some(bytes.len() as i64),
                is_sensitive: Some(false),
                file_name: None,
                parent_folder: None,
                last_modified_timestamp_millis: None,
            };

            let data_frame = OfflineFrame::payload_transfer(PayloadTransferFrame {
                packet_type: Some(PacketType::Data as i32),
                payload_header: Some(header.clone()),
                payload_chunk: Some(PayloadChunk {
                    flags: Some(0),
                    offset: Some(0),
                    body: Some(bytes.to_vec()),
                    index: Some(0),
                }),
                control_message: None,
            });
            chan.write_offline_frame(&data_frame).await?;

            let last_frame = OfflineFrame::payload_transfer(PayloadTransferFrame {
                packet_type: Some(PacketType::Data as i32),
                payload_header: Some(header),
                payload_chunk: Some(PayloadChunk {
                    flags: Some(CHUNK_FLAG_LAST),
                    offset: Some(bytes.len() as i64),
                    body: None,
                    index: Some(1),
                }),
                control_message: None,
            });
            chan.write_offline_frame(&last_frame).await?;
            total_sent = bytes.len() as u64;
            info!(
                transfer_id = %transfer_id,
                payload_id = payload_id,
                bytes = total_sent,
                "sent TEXT payload + LAST_CHUNK"
            );
        }
    }

    state
        .update_transfer(transfer_id, |t| {
            t.bytes_transferred = total_sent;
        })
        .await;

    // 9. DelayComplete: wait for receiver to finalize & disconnect
    wait_for_receiver_completion(chan, bytes_bufs, bwu, transfer_id).await?;

    state
        .update_transfer(transfer_id, |t| {
            t.status = TransferStatus::Completed;
            t.bytes_transferred = t.total_bytes;
        })
        .await;
    info!(transfer_id = %transfer_id, "outgoing transfer completed");
    Ok(())
}

async fn wait_for_receiver_completion(
    chan: &mut EncryptedChannel,
    bytes_bufs: &mut HashMap<i64, Vec<u8>>,
    bwu: &mut BwuContext,
    transfer_id: &str,
) -> Result<()> {
    let deadline = tokio::time::sleep(Duration::from_secs(15));
    tokio::pin!(deadline);

    loop {
        tokio::select! {
            _ = &mut deadline => {
                info!(transfer_id = %transfer_id, "receiver disconnect wait timed out; sending Disconnection");
                let _ = chan
                    .write_offline_frame(&OfflineFrame::disconnection(false, false))
                    .await;
                return Ok(());
            }
            res = chan.read_offline_frame() => {
                let frame = match res {
                    Ok(f) => f,
                    Err(err) => {
                        info!(transfer_id = %transfer_id, reason = %err, "receiver closed connection after transfer");
                        return Ok(());
                    }
                };
                if handle_control_frame_inline(chan, &frame, bwu).await? {
                    continue;
                }
                let Some(v1) = frame.v1 else { continue };
                match v1.frame_type {
                    Some(t) if t == OfflineFrameType::Disconnection as i32 => {
                        let req_safe = v1
                            .disconnection
                            .as_ref()
                            .and_then(|d| d.request_safe_to_disconnect)
                            .unwrap_or(false);
                        info!(transfer_id = %transfer_id, req_safe = req_safe, "receiver sent Disconnection");
                        if req_safe {
                            let _ = chan
                                .write_offline_frame(&OfflineFrame::disconnection(false, true))
                                .await;
                        }
                        return Ok(());
                    }
                    Some(t) if t == OfflineFrameType::PayloadTransfer as i32 => {
                        if let Some(pt) = v1.payload_transfer {
                            if pt.packet_type == Some(PacketType::PayloadAck as i32) {
                                debug!(transfer_id = %transfer_id, payload_id = ?pt.payload_header.as_ref().and_then(|h| h.id), "received PAYLOAD_ACK from receiver");
                            } else if pt.packet_type == Some(PacketType::Control as i32) {
                                if let Some(ctrl) = &pt.control_message {
                                    warn!(transfer_id = %transfer_id, event = ?ctrl.event, offset = ?ctrl.offset, "receiver sent PayloadTransfer CONTROL");
                                    if ctrl.event == Some(ControlEventType::PayloadError as i32) {
                                        bail!("receiver reported PAYLOAD_ERROR");
                                    }
                                    if ctrl.event == Some(ControlEventType::PayloadCanceled as i32) {
                                        bail!("receiver reported PAYLOAD_CANCELED");
                                    }
                                }
                            } else if let Some(completed) = accumulate_bytes_payload(bytes_bufs, pt) {
                                if let Ok(sf) = SharingFrame::decode(completed.as_slice()) {
                                    debug!(transfer_id = %transfer_id, frame_type = ?sf.v1.as_ref().and_then(|v| v.frame_type), "received post-transfer SharingFrame");
                                    if sf.v1.and_then(|v| v.frame_type) == Some(SharingFrameType::Cancel as i32) {
                                        bail!("receiver sent Sharing CANCEL");
                                    }
                                }
                            }
                        }
                    }
                    other => {
                        debug!(transfer_id = %transfer_id, frame_type = ?other, "received post-transfer frame");
                    }
                }
            }
        }
    }
}

// ============================================================================
// Helpers
// ============================================================================

async fn send_paired_key_encryption(chan: &mut EncryptedChannel) -> Result<()> {
    let mut signed_data = vec![0u8; 72];
    let mut secret_id_hash = vec![0u8; 6];
    rand::thread_rng().fill_bytes(&mut signed_data);
    rand::thread_rng().fill_bytes(&mut secret_id_hash);
    send_sharing_frame(
        chan,
        &SharingFrame::paired_key_encryption(signed_data, secret_id_hash),
    )
    .await
}

async fn send_sharing_frame(chan: &mut EncryptedChannel, frame: &SharingFrame) -> Result<()> {
    let data = frame.encode_to_vec();
    let payload_id: i64 = rand::thread_rng().gen_range(1..=i64::MAX / 2);
    let header = PayloadHeader {
        id: Some(payload_id),
        payload_type: Some(PayloadType::Bytes as i32),
        total_size: Some(data.len() as i64),
        is_sensitive: Some(false),
        file_name: None,
        parent_folder: None,
        last_modified_timestamp_millis: None,
    };

    let data_frame = OfflineFrame::payload_transfer(PayloadTransferFrame {
        packet_type: Some(PacketType::Data as i32),
        payload_header: Some(header.clone()),
        payload_chunk: Some(PayloadChunk {
            flags: Some(0),
            offset: Some(0),
            body: Some(data.clone()),
            index: Some(0),
        }),
        control_message: None,
    });
    chan.write_offline_frame(&data_frame).await?;

    let end_frame = OfflineFrame::payload_transfer(PayloadTransferFrame {
        packet_type: Some(PacketType::Data as i32),
        payload_header: Some(header),
        payload_chunk: Some(PayloadChunk {
            flags: Some(CHUNK_FLAG_LAST),
            offset: Some(data.len() as i64),
            body: None,
            index: Some(1),
        }),
        control_message: None,
    });
    chan.write_offline_frame(&end_frame).await
}

async fn read_next_sharing_frame(
    chan: &mut EncryptedChannel,
    bytes_bufs: &mut HashMap<i64, Vec<u8>>,
    bwu: &mut BwuContext,
) -> Result<SharingFrame> {
    loop {
        let frame = chan.read_offline_frame().await?;
        if handle_control_frame_inline(chan, &frame, bwu).await? {
            continue;
        }
        let Some(v1) = frame.v1 else { continue };
        if v1.frame_type == Some(OfflineFrameType::Disconnection as i32) {
            bail!("peer disconnected before completing Sharing handshake");
        }
        if let Some(pt) = v1.payload_transfer {
            if let Some(completed) = accumulate_bytes_payload(bytes_bufs, pt) {
                return SharingFrame::decode(completed.as_slice())
                    .context("failed to decode SharingFrame");
            }
        }
    }
}

/// Handles `KeepAlive` and `BandwidthUpgradeNegotiation` inline. Returns `true` if handled.
async fn handle_control_frame_inline(
    chan: &mut EncryptedChannel,
    frame: &OfflineFrame,
    bwu: &mut BwuContext,
) -> Result<bool> {
    let Some(v1) = &frame.v1 else {
        return Ok(false);
    };
    match v1.frame_type {
        Some(t) if t == OfflineFrameType::KeepAlive as i32 => {
            if let Some(ka) = &v1.keep_alive {
                if !ka.ack.unwrap_or(false) {
                    chan.write_offline_frame(&OfflineFrame::keep_alive(true, ka.seq_num))
                        .await?;
                }
            }
            Ok(true)
        }
        Some(t) if t == OfflineFrameType::BandwidthUpgradeNegotiation as i32 => {
            if let Some(bwu_frame) = &v1.bandwidth_upgrade_negotiation {
                bwu.handle_bwu_frame(chan, bwu_frame).await?;
            }
            Ok(true)
        }
        _ => Ok(false),
    }
}

fn accumulate_bytes_payload(
    bytes_bufs: &mut HashMap<i64, Vec<u8>>,
    pt: PayloadTransferFrame,
) -> Option<Vec<u8>> {
    if pt.packet_type != Some(PacketType::Data as i32) {
        return None;
    }
    let header = pt.payload_header?;
    if header.payload_type != Some(PayloadType::Bytes as i32) {
        return None;
    }
    let pid = header.id?;
    let chunk = pt.payload_chunk?;
    let is_last = (chunk.flags.unwrap_or(0) & CHUNK_FLAG_LAST) != 0;
    let body = chunk.body.unwrap_or_default();

    let buf = bytes_bufs.entry(pid).or_default();
    buf.extend_from_slice(&body);
    if is_last {
        bytes_bufs.remove(&pid)
    } else {
        None
    }
}

fn classify_text_and_title(raw: &str) -> (TextType, String) {
    let trimmed = raw.trim();
    if !trimmed.contains('\n')
        && !trimmed.contains(' ')
        && (trimmed.starts_with("https://") || trimmed.starts_with("http://"))
    {
        let title: String = trimmed.chars().take(64).collect();
        return (TextType::Url, title);
    }
    let digit_count = trimmed.chars().filter(|c| c.is_ascii_digit()).count();
    let looks_like_phone = digit_count >= 7
        && trimmed.len() <= 22
        && trimmed
            .chars()
            .all(|c| c.is_ascii_digit() || matches!(c, '+' | '-' | ' ' | '(' | ')'));
    if looks_like_phone {
        return (TextType::PhoneNumber, trimmed.to_string());
    }
    let text_badge = gshare_i18n::tr(gshare_i18n::Msg::TextBadge);
    let first_line = trimmed.lines().next().unwrap_or(text_badge).trim();
    let mut title: String = first_line.chars().take(48).collect();
    if first_line.chars().count() > 48 {
        title.push('…');
    }
    if title.is_empty() {
        title = text_badge.to_string();
    }
    (TextType::Text, title)
}

fn classify_file_type(mime: &str) -> FileType {
    if mime.starts_with("image/") {
        FileType::Image
    } else if mime.starts_with("video/") {
        FileType::Video
    } else if mime.starts_with("audio/") {
        FileType::Audio
    } else if mime == "application/vnd.android.package-archive" {
        FileType::AndroidApp
    } else if mime.starts_with("text/") || mime == "application/pdf" {
        FileType::Document
    } else {
        FileType::Unknown
    }
}

fn sanitize_filename(raw: &str) -> String {
    let base = Path::new(raw)
        .file_name()
        .and_then(|n| n.to_str())
        .unwrap_or("file");
    let cleaned: String = base
        .chars()
        .map(|c| match c {
            '/' | '\\' | '\0' => '_',
            _ => c,
        })
        .collect();
    let trimmed = cleaned.trim().trim_start_matches('.');
    if trimmed.is_empty() {
        "file".to_string()
    } else {
        trimmed.to_string()
    }
}

fn unique_destination_path(dir: &Path, filename: &str) -> PathBuf {
    let candidate = dir.join(filename);
    if !candidate.exists() {
        return candidate;
    }
    let stem = Path::new(filename)
        .file_stem()
        .and_then(|s| s.to_str())
        .unwrap_or(filename);
    let ext = Path::new(filename)
        .extension()
        .and_then(|e| e.to_str());
    for i in 1..10_000 {
        let name = match ext {
            Some(e) => format!("{stem} ({i}).{e}"),
            None => format!("{stem} ({i})"),
        };
        let path = dir.join(name);
        if !path.exists() {
            return path;
        }
    }
    dir.join(format!("{}-{filename}", Uuid::new_v4()))
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::config::DaemonConfig;
    use tokio::net::TcpListener;

    #[tokio::test]
    async fn full_loopback_file_transfer_sender_to_receiver() {
        let temp_dir = std::env::temp_dir().join(format!("gshare-test-{}", Uuid::new_v4()));
        let recv_dir = temp_dir.join("downloads");
        fs::create_dir_all(&recv_dir).await.unwrap();

        let src_path = temp_dir.join("hello.txt");
        let payload_bytes = b"Ciao Android! Questo e' un test Quick Share end-to-end su loopback.\n"
            .repeat(500);
        fs::write(&src_path, &payload_bytes).await.unwrap();

        let mut recv_cfg = DaemonConfig::default();
        recv_cfg.device_name = "Receiver PC".into();
        recv_cfg.download_dir = recv_dir.clone();
        let recv_state = DaemonState::new("RCV1".into(), 0, recv_cfg);

        let mut send_cfg = DaemonConfig::default();
        send_cfg.device_name = "Sender PC".into();
        let send_state = DaemonState::new("SND1".into(), 0, send_cfg);

        let (client_stream, server_stream) = tokio::io::duplex(64 * 1024);

        let recv_state_approver = recv_state.clone();
        let mut recv_events = recv_state.events.subscribe();
        let approver = tokio::spawn(async move {
            while let Ok(ev) = recv_events.recv().await {
                if let DaemonEvent::TransferUpdated(id) = ev {
                    let is_waiting = recv_state_approver
                        .transfers
                        .read()
                        .await
                        .get(&id)
                        .is_some_and(|t| t.status == TransferStatus::AwaitingApproval);
                    if is_waiting {
                        recv_state_approver.resolve_approval(&id, true).await;
                        break;
                    }
                }
            }
        });

        let transfer_id = Uuid::new_v4().to_string();
        send_state
            .upsert_transfer(TransferRecord {
                id: transfer_id.clone(),
                direction: TransferDirection::Outgoing,
                peer_name: "Receiver PC".into(),
                pin: String::new(),
                status: TransferStatus::Connecting,
                medium: "wifi_lan".into(),
                files: vec![TransferFileInfo {
                    name: "hello.txt".into(),
                    size: payload_bytes.len() as u64,
                    mime_type: "text/plain".into(),
                    saved_path: None,
                }],
                text_content: None,
                bytes_transferred: 0,
                total_bytes: payload_bytes.len() as u64,
                error: None,
                created_unix: now_unix(),
            })
            .await;

        let recv_state_clone = recv_state.clone();
        let server_task = tokio::spawn(async move {
            handle_incoming_stream(
                server_stream,
                "127.0.0.1".into(),
                InitialMedium::WifiLan,
                recv_state_clone,
            )
            .await
        });

        let send_state_clone = send_state.clone();
        let tid_clone = transfer_id.clone();
        let src_clone = src_path.clone();
        let client_task = tokio::spawn(async move {
            run_outgoing_on_stream(
                client_stream,
                tid_clone,
                "Receiver PC".into(),
                InitialMedium::WifiLan,
                vec![src_clone],
                send_state_clone,
            )
            .await
        });

        let (s_res, c_res) = tokio::join!(server_task, client_task);
        approver.abort();
        s_res.unwrap().unwrap();
        c_res.unwrap().unwrap();

        let send_rec = send_state
            .transfers
            .read()
            .await
            .get(&transfer_id)
            .cloned()
            .unwrap();
        let recv_rec = recv_state
            .transfers
            .read()
            .await
            .values()
            .next()
            .cloned()
            .unwrap();
        assert_eq!(send_rec.status, TransferStatus::Completed);
        assert_eq!(recv_rec.status, TransferStatus::Completed);
        assert_eq!(send_rec.pin, recv_rec.pin);
        assert_eq!(send_rec.pin.len(), 4);

        let saved_path = recv_rec.files[0].saved_path.as_ref().unwrap();
        let saved_bytes = fs::read(saved_path).await.unwrap();
        assert_eq!(saved_bytes, payload_bytes);

        let _ = fs::remove_dir_all(&temp_dir).await;
    }

    #[tokio::test]
    async fn ble_to_wifi_lan_bandwidth_upgrade_loopback() {
        let temp_dir = std::env::temp_dir().join(format!("gshare-bwu-test-{}", Uuid::new_v4()));
        let recv_dir = temp_dir.join("downloads");
        fs::create_dir_all(&recv_dir).await.unwrap();

        let src_path = temp_dir.join("large_upgrade.bin");
        let payload_bytes = b"BANDWIDTH-UPGRADE-VERIFICATION-BLOCK-0123456789\n".repeat(12_000);
        fs::write(&src_path, &payload_bytes).await.unwrap();

        // Bind a real TCP listener for the receiver's upgraded WIFI_LAN socket
        let tcp_listener = TcpListener::bind("0.0.0.0:0").await.unwrap();
        let tcp_port = tcp_listener.local_addr().unwrap().port();

        let mut recv_cfg = DaemonConfig::default();
        recv_cfg.device_name = "Receiver PC".into();
        recv_cfg.download_dir = recv_dir.clone();
        let recv_state = DaemonState::new("RCV2".into(), tcp_port, recv_cfg);

        // Route incoming BWU CLIENT_INTRODUCTION on `tcp_listener` into `recv_state.pending_bwu`
        let bwu_router_state = recv_state.clone();
        let bwu_router = tokio::spawn(async move {
            if let Ok((mut tcp_stream, _)) = tcp_listener.accept().await {
                let first = read_plain_offline_frame(&mut tcp_stream).await.unwrap();
                let intro = first
                    .v1
                    .and_then(|v| v.bandwidth_upgrade_negotiation)
                    .and_then(|b| b.client_introduction)
                    .expect("expected CLIENT_INTRODUCTION");
                write_plain_offline_frame(
                    &mut tcp_stream,
                    &OfflineFrame::bwu_client_introduction_ack(),
                )
                .await
                .unwrap();
                let delivered = bwu_router_state
                    .deliver_pending_bwu(
                        intro.endpoint_id.as_deref().unwrap_or(""),
                        intro.last_endpoint_id.as_deref(),
                        PendingBwuSocket {
                            stream: tcp_stream,
                            supports_disabling_encryption: intro
                                .supports_disabling_encryption
                                .unwrap_or(false),
                        },
                    )
                    .await;
                assert!(delivered, "pending BWU receiver should be registered");
            }
        });

        let mut send_cfg = DaemonConfig::default();
        send_cfg.device_name = "Sender Phone".into();
        let send_state = DaemonState::new("SND2".into(), 0, send_cfg);

        // Initial "BLE" channel simulated by an in-memory duplex
        let (ble_client, ble_server) = tokio::io::duplex(64 * 1024);

        // Auto-approve incoming transfer
        let recv_state_approver = recv_state.clone();
        let mut recv_events = recv_state.events.subscribe();
        let approver = tokio::spawn(async move {
            while let Ok(ev) = recv_events.recv().await {
                if let DaemonEvent::TransferUpdated(id) = ev {
                    let is_waiting = recv_state_approver
                        .transfers
                        .read()
                        .await
                        .get(&id)
                        .is_some_and(|t| t.status == TransferStatus::AwaitingApproval);
                    if is_waiting {
                        recv_state_approver.resolve_approval(&id, true).await;
                        break;
                    }
                }
            }
        });

        let transfer_id = Uuid::new_v4().to_string();
        send_state
            .upsert_transfer(TransferRecord {
                id: transfer_id.clone(),
                direction: TransferDirection::Outgoing,
                peer_name: "Receiver PC".into(),
                pin: String::new(),
                status: TransferStatus::Connecting,
                medium: "ble_l2cap".into(),
                files: vec![TransferFileInfo {
                    name: "large_upgrade.bin".into(),
                    size: payload_bytes.len() as u64,
                    mime_type: "application/octet-stream".into(),
                    saved_path: None,
                }],
                text_content: None,
                bytes_transferred: 0,
                total_bytes: payload_bytes.len() as u64,
                error: None,
                created_unix: now_unix(),
            })
            .await;

        let recv_state_clone = recv_state.clone();
        let server_task = tokio::spawn(async move {
            handle_incoming_stream(
                ble_server,
                "BLE(AA:BB:CC:DD:EE:FF)".into(),
                InitialMedium::BleL2cap,
                recv_state_clone,
            )
            .await
        });

        let send_state_clone = send_state.clone();
        let tid_clone = transfer_id.clone();
        let src_clone = src_path.clone();
        let client_task = tokio::spawn(async move {
            run_outgoing_on_stream(
                ble_client,
                tid_clone,
                "Receiver PC".into(),
                InitialMedium::BleL2cap,
                vec![src_clone],
                send_state_clone,
            )
            .await
        });

        let (s_res, c_res) = tokio::join!(server_task, client_task);
        approver.abort();
        bwu_router.abort();
        s_res.unwrap().unwrap();
        c_res.unwrap().unwrap();

        let send_rec = send_state
            .transfers
            .read()
            .await
            .get(&transfer_id)
            .cloned()
            .unwrap();
        let recv_rec = recv_state
            .transfers
            .read()
            .await
            .values()
            .next()
            .cloned()
            .unwrap();
        assert_eq!(send_rec.status, TransferStatus::Completed);
        assert_eq!(recv_rec.status, TransferStatus::Completed);

        // If host has a real LAN IPv4 (normal desktop/CI), verify both sides upgraded to wifi_lan!
        if !collect_real_lan_ipv4s().is_empty() {
            assert_eq!(recv_rec.medium, "ble_l2cap -> wifi_lan");
            assert_eq!(send_rec.medium, "ble_l2cap -> wifi_lan");
        }

        let saved_path = recv_rec.files[0].saved_path.as_ref().unwrap();
        let saved_bytes = fs::read(saved_path).await.unwrap();
        assert_eq!(saved_bytes, payload_bytes);

        let _ = fs::remove_dir_all(&temp_dir).await;
    }

    #[tokio::test]
    async fn full_loopback_text_and_trusted_auto_accept() {
        let mut recv_cfg = DaemonConfig::default();
        recv_cfg.device_name = "Receiver PC".into();
        // Mark "Pixel Test Phone" as trusted -> must auto-accept without manual approval!
        recv_cfg.add_trusted_device("Pixel Test Phone");
        let recv_state = DaemonState::new("RCV3".into(), 0, recv_cfg);

        let mut send_cfg = DaemonConfig::default();
        send_cfg.device_name = "Pixel Test Phone".into();
        let send_state = DaemonState::new("SND3".into(), 0, send_cfg);

        let (client_stream, server_stream) = tokio::io::duplex(64 * 1024);

        let shared_url = "https://fedoraproject.org/workstation/".to_string();
        assert_eq!(classify_text_and_title(&shared_url).0, TextType::Url);
        assert_eq!(classify_text_and_title("+39 333 1234567").0, TextType::PhoneNumber);
        assert_eq!(classify_text_and_title("Ciao da Fedora!").0, TextType::Text);

        let transfer_id = Uuid::new_v4().to_string();
        send_state
            .upsert_transfer(TransferRecord {
                id: transfer_id.clone(),
                direction: TransferDirection::Outgoing,
                peer_name: "Receiver PC".into(),
                pin: String::new(),
                status: TransferStatus::Connecting,
                medium: "wifi_lan".into(),
                files: vec![TransferFileInfo {
                    name: format!(
                        "[{}] https://fedoraproject.org/workstation/",
                        gshare_i18n::tr(gshare_i18n::Msg::TextBadge)
                    ),
                    size: shared_url.len() as u64,
                    mime_type: "text/plain".into(),
                    saved_path: None,
                }],
                text_content: Some(shared_url.clone()),
                bytes_transferred: 0,
                total_bytes: shared_url.len() as u64,
                error: None,
                created_unix: now_unix(),
            })
            .await;

        let recv_state_clone = recv_state.clone();
        let server_task = tokio::spawn(async move {
            handle_incoming_stream(
                server_stream,
                "127.0.0.1".into(),
                InitialMedium::WifiLan,
                recv_state_clone,
            )
            .await
        });

        let send_state_clone = send_state.clone();
        let tid_clone = transfer_id.clone();
        let url_clone = shared_url.clone();
        let client_task = tokio::spawn(async move {
            run_outgoing_payload_on_stream(
                client_stream,
                tid_clone,
                "Receiver PC".into(),
                InitialMedium::WifiLan,
                OutgoingPayload::Text(url_clone),
                send_state_clone,
            )
            .await
        });

        let (s_res, c_res) = tokio::join!(server_task, client_task);
        s_res.unwrap().unwrap();
        c_res.unwrap().unwrap();

        let send_rec = send_state
            .transfers
            .read()
            .await
            .get(&transfer_id)
            .cloned()
            .unwrap();
        let recv_rec = recv_state
            .transfers
            .read()
            .await
            .values()
            .next()
            .cloned()
            .unwrap();
        assert_eq!(send_rec.status, TransferStatus::Completed);
        assert_eq!(recv_rec.status, TransferStatus::Completed);
        assert_eq!(recv_rec.text_content.as_deref(), Some(shared_url.as_str()));
    }
}
