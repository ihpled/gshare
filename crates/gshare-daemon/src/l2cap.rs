//! BLE L2CAP CoC (Connection-Oriented Channel) server & client for Nearby Connections `BLE_L2CAP`.
//!
//! - **Server**: Modern Android Quick Share (e.g. Pixel 10) sees our L2CAP PSM inside the
//!   `0xFEF3` BLE advertisement and connects directly here (skipping slow GATT discovery).
//! - **Client**: When sending files to a peer discovered via on-demand BLE scan (e.g. when
//!   phone and PC are not on the same Wi-Fi), dials the phone's `BLE_L2CAP` PSM directly.
//!
//! Both directions speak GmsCore's BLE-socket framing (`INTRODUCTION`, `PACKET_ACK`,
//! `[u32 len][fc 9f 5e][entry]`) and bridge via `tokio::io::duplex` into our standard
//! `session` engine (which can then Bandwidth Upgrade to Wi-Fi LAN / Hotspot!).

use std::sync::Arc;
use std::time::Duration;

use anyhow::{Context, Result, bail};
use bluer::AddressType;
use bluer::l2cap::{Security, SecurityLevel, Socket, SocketAddr, Stream, StreamListener};
use gshare_proto::nearby_sharing_service_id_hash;
use tokio::io::{AsyncReadExt, AsyncWriteExt, DuplexStream};
use tokio::sync::{Notify, RwLock};
use tracing::{debug, info, warn};

use crate::session::{InitialMedium, handle_incoming_stream};
use crate::state::DaemonState;

const RECV_MTU: u16 = 4096;

// BleL2capPacket commands
const CMD_REQUEST_ADVERTISEMENT: u8 = 1;
const CMD_REQUEST_ADVERTISEMENT_FINISH: u8 = 2;
const CMD_REQUEST_DATA_CONNECTION: u8 = 3;
const CMD_RESPONSE_ADVERTISEMENT: u8 = 21;
const CMD_RESPONSE_SERVICE_ID_NOT_FOUND: u8 = 22;
const CMD_RESPONSE_DATA_CONNECTION_READY: u8 = 23;

// BLE-socket control frame types
const SOCKET_CTRL_INTRODUCTION: u8 = 1;
const SOCKET_CTRL_DISCONNECTION: u8 = 2;
const SOCKET_CTRL_PACKET_ACK: u8 = 3;

// ============================================================================
// Server (Incoming BLE L2CAP CoC)
// ============================================================================

pub struct L2capServer {
    listener: StreamListener,
    psm: u16,
}

impl L2capServer {
    /// Binds an insecure LE CoC server socket on the given Bluetooth adapter address
    /// with a kernel-assigned dynamic PSM.
    pub fn bind(local_bt_addr: bluer::Address) -> Result<Self> {
        let socket =
            Socket::<Stream>::new_stream().context("failed to create L2CAP stream socket")?;
        // Android connects via unbonded/insecure BLE L2CAP CoC
        socket
            .set_security(Security {
                level: SecurityLevel::Low,
                key_size: 0,
            })
            .context("failed to set L2CAP SecurityLevel::Low")?;
        socket
            .bind(SocketAddr::new(local_bt_addr, AddressType::LePublic, 0))
            .context("failed to bind L2CAP CoC socket")?;
        // Must be called AFTER bind(LePublic) so bluer sets SOL_BLUETOOTH/BT_RCVMTU
        // instead of the BR/EDR L2CAP_OPTIONS imtu.
        socket
            .set_recv_mtu(RECV_MTU)
            .context("failed to set L2CAP RECV_MTU")?;

        let listener = socket
            .listen(2)
            .context("failed to listen on L2CAP CoC socket")?;
        let psm = listener.as_ref().local_addr()?.psm;
        info!(psm = psm, addr = %local_bt_addr, "BLE L2CAP CoC server listening");

        Ok(Self { listener, psm })
    }

    pub fn psm(&self) -> u16 {
        self.psm
    }

    pub fn spawn(
        self,
        state: Arc<DaemonState>,
        current_advert: Arc<RwLock<Vec<u8>>>,
        cycle_adv: Arc<Notify>,
    ) {
        tokio::spawn(async move {
            loop {
                match self.listener.accept().await {
                    Ok((stream, peer)) => {
                        let recv_mtu = stream.as_ref().recv_mtu().ok();
                        let send_mtu = stream.as_ref().send_mtu().ok();
                        let sec = stream.as_ref().security().ok();
                        info!(
                            peer = %peer.addr,
                            psm = self.psm,
                            recv_mtu = ?recv_mtu,
                            send_mtu = ?send_mtu,
                            security = ?sec,
                            "incoming BLE L2CAP CoC connection"
                        );
                        let st = state.clone();
                        let adv = current_advert.clone();
                        let cycle = cycle_adv.clone();
                        tokio::spawn(async move {
                            let vis = st.config.read().await.visibility;
                            if !vis.is_advertising_ble() {
                                warn!(peer = %peer.addr, "ignoring BLE L2CAP connection because BLE visibility is off");
                                return;
                            }
                            if let Err(err) =
                                serve_l2cap_connection(stream, peer.addr.to_string(), st, adv).await
                            {
                                warn!(peer = %peer.addr, error = %err, "BLE L2CAP server link ended with error");
                            }
                            // Connectable advertising instance is consumed by the LE link;
                            // wait briefly for the LE link to close, then re-advertise cleanly.
                            tokio::time::sleep(Duration::from_millis(800)).await;
                            cycle.notify_one();
                        });
                    }
                    Err(err) => {
                        warn!(error = %err, "BLE L2CAP accept error");
                        tokio::time::sleep(Duration::from_secs(1)).await;
                    }
                }
            }
        });
    }
}

async fn serve_l2cap_connection(
    mut stream: Stream,
    peer_label: String,
    state: Arc<DaemonState>,
    current_advert: Arc<RwLock<Vec<u8>>>,
) -> Result<()> {
    let mut head = [0u8; 4];
    stream.read_exact(&mut head).await?;
    debug!(head = %hex_preview(&head), "L2CAP: initial 4 bytes");
    let mut leftover = head.to_vec();

    if head[0] == 0x00 && head[1] == 0x00 {
        serve_u32_ble_socket(stream, leftover, peer_label, state, current_advert).await
    } else {
        // Fallback: u16-prefixed or bare BleL2capPacket command handshake
        let length_prefixed = head[0] == 0x00;
        serve_command_handshake(
            &mut stream,
            &mut leftover,
            length_prefixed,
            &current_advert,
        )
        .await?;
        serve_weave_bridge(stream, leftover, None, peer_label, state).await
    }
}

async fn serve_u32_ble_socket(
    mut stream: Stream,
    mut leftover: Vec<u8>,
    peer_label: String,
    state: Arc<DaemonState>,
    current_advert: Arc<RwLock<Vec<u8>>>,
) -> Result<()> {
    let svc_hash = nearby_sharing_service_id_hash();
    loop {
        let Some(msg) = read_u32_frame(&mut stream, &mut leftover).await? else {
            debug!(peer = %peer_label, "L2CAP: clean EOF in command loop");
            return Ok(());
        };
        debug!(len = msg.len(), preview = %hex_preview(&msg), "L2CAP: rx u32 frame");

        // Direct weave-style message: [00 00 00 | svc_hash][data]
        if msg.len() >= 3 && (msg[..3] == [0, 0, 0] || msg[..3] == svc_hash) {
            return serve_weave_bridge(stream, leftover, Some(msg), peer_label, state).await;
        }

        // u32-framed BleL2capPacket command
        match msg.first().copied() {
            Some(CMD_REQUEST_ADVERTISEMENT) => {
                let req_hash = msg.get(3..).unwrap_or_default();
                if req_hash.get(..3) == Some(&svc_hash[..]) {
                    let advert = current_advert.read().await.clone();
                    debug!(bytes = advert.len(), "L2CAP: serving advertisement");
                    let mut pkt = Vec::with_capacity(3 + advert.len());
                    pkt.push(CMD_RESPONSE_ADVERTISEMENT);
                    pkt.extend_from_slice(&(advert.len() as u16).to_be_bytes());
                    pkt.extend_from_slice(&advert);
                    write_u32_frame(&mut stream, &pkt).await?;
                } else {
                    write_u32_frame(&mut stream, &[CMD_RESPONSE_SERVICE_ID_NOT_FOUND]).await?;
                }
            }
            Some(CMD_REQUEST_ADVERTISEMENT_FINISH) => {
                debug!("L2CAP: advertisement fetch finished");
            }
            Some(CMD_REQUEST_DATA_CONNECTION) => {
                info!(peer = %peer_label, "L2CAP: data connection requested");
                write_u32_frame(&mut stream, &[CMD_RESPONSE_DATA_CONNECTION_READY]).await?;
                return serve_weave_bridge(stream, leftover, None, peer_label, state).await;
            }
            other => bail!("unsupported L2CAP command {other:?}"),
        }
    }
}

async fn serve_command_handshake(
    stream: &mut Stream,
    leftover: &mut Vec<u8>,
    length_prefixed: bool,
    current_advert: &Arc<RwLock<Vec<u8>>>,
) -> Result<()> {
    let svc_hash = nearby_sharing_service_id_hash();
    loop {
        let cmd_byte = if length_prefixed {
            let mut lb = [0u8; 2];
            read_exact_lo(stream, leftover, &mut lb).await?;
            let len = u16::from_be_bytes(lb) as usize;
            if len == 0 || len > 512 {
                bail!("implausible L2CAP command len {len}");
            }
            let mut pkt = vec![0u8; len];
            read_exact_lo(stream, leftover, &mut pkt).await?;
            pkt[0]
        } else {
            let mut c = [0u8; 1];
            read_exact_lo(stream, leftover, &mut c).await?;
            c[0]
        };

        match cmd_byte {
            CMD_REQUEST_ADVERTISEMENT => {
                if !length_prefixed {
                    let mut lb = [0u8; 2];
                    read_exact_lo(stream, leftover, &mut lb).await?;
                    let len = u16::from_be_bytes(lb) as usize;
                    let mut hash = vec![0u8; len];
                    read_exact_lo(stream, leftover, &mut hash).await?;
                }
                let advert = current_advert.read().await.clone();
                let mut pkt = Vec::with_capacity(3 + advert.len());
                pkt.push(CMD_RESPONSE_ADVERTISEMENT);
                pkt.extend_from_slice(&(advert.len() as u16).to_be_bytes());
                pkt.extend_from_slice(&advert);
                if length_prefixed {
                    let mut framed = Vec::with_capacity(2 + pkt.len());
                    framed.extend_from_slice(&(pkt.len() as u16).to_be_bytes());
                    framed.extend_from_slice(&pkt);
                    stream.write_all(&framed).await?;
                } else {
                    stream.write_all(&pkt).await?;
                }
                stream.flush().await?;
            }
            CMD_REQUEST_ADVERTISEMENT_FINISH => {}
            CMD_REQUEST_DATA_CONNECTION => {
                let _ = svc_hash;
                if length_prefixed {
                    stream
                        .write_all(&[0, 1, CMD_RESPONSE_DATA_CONNECTION_READY])
                        .await?;
                } else {
                    stream.write_all(&[CMD_RESPONSE_DATA_CONNECTION_READY]).await?;
                }
                stream.flush().await?;
                return Ok(());
            }
            other => bail!("unsupported bare L2CAP command {other}"),
        }
    }
}

async fn serve_weave_bridge(
    stream: Stream,
    leftover: Vec<u8>,
    first_msg: Option<Vec<u8>>,
    peer_label: String,
    state: Arc<DaemonState>,
) -> Result<()> {
    let (inbound_side, local_side) = tokio::io::duplex(1024 * 1024);

    let peer_for_session = format!("BLE({peer_label})");
    let session_task = tokio::spawn(async move {
        if let Err(err) = handle_incoming_stream(
            inbound_side,
            peer_for_session,
            InitialMedium::BleL2cap,
            state,
        )
        .await
        {
            warn!(error = %err, "incoming BLE L2CAP Quick Share session ended with error");
        }
    });

    run_weave_bridge_loop(stream, leftover, first_msg, local_side, &peer_label, false).await?;

    // Note: if the session migrated to Wi-Fi LAN / Hotspot via BWU, `local_side` closes
    // immediately while `session_task` continues streaming on TCP! Do not abort it.
    drop(session_task);
    info!(peer = %peer_label, "BLE L2CAP bridge closed");
    Ok(())
}

// ============================================================================
// Client (Outgoing BLE L2CAP CoC for offline / different-Wi-Fi sends)
// ============================================================================

/// Connects an outgoing BLE L2CAP CoC channel to an Android Quick Share receiver
/// discovered via on-demand BLE scan, completes the `CMD_REQUEST_DATA_CONNECTION`
/// and BLE-socket `INTRODUCTION` handshake, and returns a bridged `DuplexStream`
/// ready for `session::run_outgoing_on_stream`.
pub async fn connect_l2cap_client(
    local_bt_addr: bluer::Address,
    remote_addr: bluer::Address,
    remote_addr_type: AddressType,
    psm: u16,
) -> Result<DuplexStream> {
    let socket = Socket::<Stream>::new_stream().context("failed to create L2CAP client socket")?;
    socket
        .set_security(Security {
            level: SecurityLevel::Low,
            key_size: 0,
        })
        .context("failed to set client L2CAP SecurityLevel::Low")?;
    socket
        .bind(SocketAddr::new(local_bt_addr, AddressType::LePublic, 0))
        .context("failed to bind local L2CAP client socket")?;
    socket
        .set_recv_mtu(RECV_MTU)
        .context("failed to set client L2CAP RECV_MTU")?;

    let target = SocketAddr::new(remote_addr, remote_addr_type, psm);
    info!(peer = %remote_addr, addr_type = ?remote_addr_type, psm = psm, "dialing BLE L2CAP CoC peer");
    let mut stream = tokio::time::timeout(Duration::from_secs(12), socket.connect(target))
        .await
        .context("timed out dialing BLE L2CAP CoC peer")?
        .with_context(|| format!("failed to connect BLE L2CAP CoC to {remote_addr} psm={psm}"))?;
    info!(
        peer = %remote_addr,
        psm = psm,
        recv_mtu = ?stream.as_ref().recv_mtu().ok(),
        send_mtu = ?stream.as_ref().send_mtu().ok(),
        "L2CAP client: socket connected"
    );

    let svc_hash = nearby_sharing_service_id_hash();

    // 1. Request BLE L2CAP data connection
    write_u32_frame(&mut stream, &[CMD_REQUEST_DATA_CONNECTION])
        .await
        .context("failed to write L2CAP CMD_REQUEST_DATA_CONNECTION")?;
    let mut leftover = Vec::new();
    let resp = tokio::time::timeout(
        Duration::from_secs(8),
        read_u32_frame(&mut stream, &mut leftover),
    )
    .await
    .context("timed out waiting for L2CAP DATA_CONNECTION_READY")?
    .context("failed to read L2CAP DATA_CONNECTION_READY")?
    .ok_or_else(|| anyhow::anyhow!("EOF waiting for L2CAP DATA_CONNECTION_READY"))?;

    if resp.first().copied() != Some(CMD_RESPONSE_DATA_CONNECTION_READY) {
        bail!(
            "unexpected L2CAP data connection response: {}",
            hex_preview(&resp)
        );
    }
    info!(peer = %remote_addr, "L2CAP client: received DATA_CONNECTION_READY");

    // 2. Send BLE-socket INTRODUCTION (do NOT block waiting for a peer INTRODUCTION
    //    because Nearby's ConnectOverL2cap2 starts sending ConnectionRequest right away
    //    and absorbs any peer INTRODUCTION asynchronously inside the weave loop).
    stream
        .write_all(&build_intro_frame(&svc_hash))
        .await
        .context("failed to write BLE-socket INTRODUCTION")?;
    stream.flush().await?;
    info!(peer = %remote_addr, "L2CAP client: sent BLE-socket INTRODUCTION; starting weave bridge");

    let (session_side, bridge_side) = tokio::io::duplex(1024 * 1024);
    let peer_label = remote_addr.to_string();
    tokio::spawn(async move {
        if let Err(err) =
            run_weave_bridge_loop(stream, leftover, None, bridge_side, &peer_label, true).await
        {
            warn!(peer = %peer_label, error = %err, "outgoing BLE L2CAP bridge ended with error");
        } else {
            info!(peer = %peer_label, "outgoing BLE L2CAP bridge closed cleanly");
        }
    });

    Ok(session_side)
}

// ============================================================================
// Shared Weave Bridge Loop
// ============================================================================

async fn run_weave_bridge_loop(
    mut stream: Stream,
    leftover: Vec<u8>,
    first_msg: Option<Vec<u8>>,
    local_side: DuplexStream,
    peer_label: &str,
    mut intro_sent: bool,
) -> Result<()> {
    let svc_hash = nearby_sharing_service_id_hash();
    let (mut local_rd, mut local_wr) = tokio::io::split(local_side);
    let mut in_buf: Vec<u8> = leftover;
    let mut out_buf: Vec<u8> = Vec::new();
    let mut in_chunk = [0u8; 4096];
    let mut rbuf = [0u8; 4096];
    let mut pending_msg = first_msg;

    loop {
        // Drain any complete `[u32 len][msg]` frames already buffered in `in_buf`
        if pending_msg.is_none() && in_buf.len() >= 4 {
            let len = u32::from_be_bytes(in_buf[..4].try_into().unwrap()) as usize;
            if len == 0 || len > 1 << 20 {
                bail!(
                    "implausible BLE L2CAP frame length {len} (head={})",
                    hex_preview(&in_buf)
                );
            }
            if in_buf.len() >= 4 + len {
                in_buf.drain(..4);
                pending_msg = Some(in_buf.drain(..len).collect());
            }
        }

        if let Some(msg) = pending_msg.take() {
            debug!(len = msg.len(), preview = %hex_preview(&msg), "L2CAP weave: rx frame");
            if msg.len() < 3 {
                continue;
            }
            if msg[..3] == [0, 0, 0] {
                let ctrl = if msg.len() >= 5 && msg[3] == 0x08 {
                    msg[4]
                } else {
                    0
                };
                match ctrl {
                    SOCKET_CTRL_INTRODUCTION => {
                        debug!("L2CAP: received BLE-socket INTRODUCTION");
                        if !intro_sent {
                            intro_sent = true;
                            let intro = build_intro_frame(&svc_hash);
                            debug!(len = intro.len(), "L2CAP: replying with BLE-socket INTRODUCTION");
                            stream.write_all(&intro).await?;
                            stream.flush().await?;
                        }
                    }
                    SOCKET_CTRL_DISCONNECTION => {
                        debug!("L2CAP: received BLE-socket DISCONNECTION");
                        break;
                    }
                    SOCKET_CTRL_PACKET_ACK => {
                        debug!("L2CAP: received BLE-socket PACKET_ACK");
                    }
                    _ => debug!(len = msg.len(), preview = %hex_preview(&msg), "L2CAP: control frame"),
                }
            } else if msg[..3] == svc_hash {
                let payload = &msg[3..];
                if local_wr.write_all(payload).await.is_err() {
                    break;
                }
                // Flow-control ACK: Android counts the full BLE frame length including
                // the 3-byte service_id_hash (`msg.len()`), otherwise every packet stalls
                // for Android's 2-second PACKET_ACK timeout!
                stream
                    .write_all(&build_ack_frame(&svc_hash, msg.len()))
                    .await?;
                stream.flush().await?;
            } else {
                warn!(len = msg.len(), preview = %hex_preview(&msg), "L2CAP weave: unexpected service hash");
            }
            continue;
        }

        // Both branches (`stream.read` and `local_rd.read`) are 100% cancel-safe!
        tokio::select! {
            r = stream.read(&mut in_chunk) => {
                match r {
                    Ok(0) => {
                        debug!(peer = %peer_label, "L2CAP weave: clean EOF from peer");
                        break;
                    }
                    Ok(n) => {
                        in_buf.extend_from_slice(&in_chunk[..n]);
                    }
                    Err(e) => return Err(e.into()),
                }
            }
            r = local_rd.read(&mut rbuf) => {
                match r {
                    Ok(0) => {
                        // Flush any remaining framed bytes in `out_buf`, then keep the BLE L2CAP
                        // socket alive briefly so the HCI controller finishes transmitting our
                        // final BWU `SAFE_TO_CLOSE_PRIOR_CHANNEL` / `Disconnection` over the air
                        // before closing the L2CAP channel!
                        let _ = stream.flush().await;
                        let grace_end = tokio::time::Instant::now() + Duration::from_millis(500);
                        while tokio::time::Instant::now() < grace_end {
                            let rem = grace_end.saturating_duration_since(tokio::time::Instant::now());
                            match tokio::time::timeout(rem, stream.read(&mut in_chunk)).await {
                                Ok(Ok(0)) | Ok(Err(_)) | Err(_) => break,
                                Ok(Ok(_)) => continue,
                            }
                        }
                        break;
                    }
                    Ok(n) => {
                        out_buf.extend_from_slice(&rbuf[..n]);
                        loop {
                            if out_buf.len() < 4 {
                                break;
                            }
                            let len = u32::from_be_bytes(out_buf[..4].try_into().unwrap()) as usize;
                            if out_buf.len() < 4 + len {
                                break;
                            }
                            let entry: Vec<u8> = out_buf.drain(0..4 + len).collect();
                            let mut frame = Vec::with_capacity(4 + 3 + entry.len());
                            frame.extend_from_slice(&((3 + entry.len()) as u32).to_be_bytes());
                            frame.extend_from_slice(&svc_hash);
                            frame.extend_from_slice(&entry);
                            stream.write_all(&frame).await?;
                            stream.flush().await?;
                        }
                    }
                    Err(_) => break,
                }
            }
        }
    }

    drop(local_wr);
    Ok(())
}

async fn read_exact_lo(stream: &mut Stream, leftover: &mut Vec<u8>, buf: &mut [u8]) -> Result<()> {
    let take = leftover.len().min(buf.len());
    if take > 0 {
        buf[..take].copy_from_slice(&leftover[..take]);
        leftover.drain(..take);
    }
    if take < buf.len() {
        stream.read_exact(&mut buf[take..]).await?;
    }
    Ok(())
}

async fn read_u32_frame(stream: &mut Stream, leftover: &mut Vec<u8>) -> Result<Option<Vec<u8>>> {
    let mut len_bytes = [0u8; 4];
    if leftover.is_empty() {
        match stream.read_exact(&mut len_bytes).await {
            Ok(_) => {}
            Err(e) if e.kind() == std::io::ErrorKind::UnexpectedEof => return Ok(None),
            Err(e) => return Err(e.into()),
        }
    } else {
        read_exact_lo(stream, leftover, &mut len_bytes).await?;
    }
    let len = u32::from_be_bytes(len_bytes) as usize;
    if len == 0 || len > 1 << 20 {
        bail!("implausible BLE L2CAP frame length {len}");
    }
    let mut msg = vec![0u8; len];
    read_exact_lo(stream, leftover, &mut msg).await?;
    Ok(Some(msg))
}

async fn write_u32_frame(stream: &mut Stream, pkt: &[u8]) -> Result<()> {
    let mut framed = Vec::with_capacity(4 + pkt.len());
    framed.extend_from_slice(&(pkt.len() as u32).to_be_bytes());
    framed.extend_from_slice(pkt);
    stream.write_all(&framed).await?;
    stream.flush().await?;
    Ok(())
}

fn build_intro_frame(svc_hash: &[u8; 3]) -> Vec<u8> {
    let mut msg = vec![
        0u8,
        0,
        0,
        0x08,
        SOCKET_CTRL_INTRODUCTION,
        0x12,
        0x07,
        0x0a,
        0x03,
    ];
    msg.extend_from_slice(svc_hash);
    msg.extend_from_slice(&[0x10, 0x02]);
    let mut frame = Vec::with_capacity(4 + msg.len());
    frame.extend_from_slice(&(msg.len() as u32).to_be_bytes());
    frame.extend_from_slice(&msg);
    frame
}

fn build_ack_frame(svc_hash: &[u8; 3], acked: usize) -> Vec<u8> {
    let mut varint = Vec::new();
    let mut v = acked as u64;
    loop {
        let byte = (v & 0x7f) as u8;
        v >>= 7;
        if v != 0 {
            varint.push(byte | 0x80);
        } else {
            varint.push(byte);
            break;
        }
    }
    let sub_len = 5 + 1 + varint.len();
    let mut msg = vec![
        0u8,
        0,
        0,
        0x08,
        SOCKET_CTRL_PACKET_ACK,
        0x22,
        sub_len as u8,
        0x0a,
        0x03,
    ];
    msg.extend_from_slice(svc_hash);
    msg.push(0x10);
    msg.extend_from_slice(&varint);
    let mut frame = Vec::with_capacity(4 + msg.len());
    frame.extend_from_slice(&(msg.len() as u32).to_be_bytes());
    frame.extend_from_slice(&msg);
    frame
}

fn hex_preview(bytes: &[u8]) -> String {
    bytes
        .iter()
        .take(32)
        .map(|b| format!("{b:02x}"))
        .collect::<Vec<_>>()
        .join(" ")
}
