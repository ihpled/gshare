mod ble;
mod config;
mod dbus;
mod l2cap;
mod mdns;
mod notify;
mod session;
mod state;
mod transport;
mod wifi_upgrade;

use std::net::SocketAddr;
use std::sync::Arc;

use anyhow::{Context, Result};
use gshare_proto::generate_endpoint_id;
use gshare_proto::wire::offline::{BwuEventType, FrameType as OfflineFrameType, OfflineFrame};
use tokio::net::{TcpListener, TcpStream};
use tracing::{debug, info, warn};
use tracing_subscriber::EnvFilter;
use zbus::connection;

use crate::config::DaemonConfig;
use crate::dbus::{DBUS_NAME, DBUS_PATH, GShareDbus, spawn_signal_forwarder};
use crate::mdns::{MdnsManager, spawn_mdns_event_sync};
use crate::session::{InitialMedium, handle_incoming_with_conn_req};
use crate::state::{DaemonState, PendingBwuSocket};
use crate::transport::{read_plain_offline_frame, write_plain_offline_frame};

#[tokio::main]
async fn main() -> Result<()> {
    tracing_subscriber::fmt()
        .with_env_filter(
            EnvFilter::try_from_default_env().unwrap_or_else(|_| EnvFilter::new("info")),
        )
        .init();

    let cfg = DaemonConfig::load();
    let endpoint_id = generate_endpoint_id();

    let bind_addr = format!("0.0.0.0:{}", cfg.listen_port);
    let listener = match TcpListener::bind(&bind_addr).await {
        Ok(l) => l,
        Err(err) if cfg.listen_port != 0 => {
            warn!(
                port = cfg.listen_port,
                error = %err,
                "configured TCP port unavailable; falling back to ephemeral port"
            );
            TcpListener::bind("0.0.0.0:0")
                .await
                .context("failed to bind fallback ephemeral TCP listener")?
        }
        Err(err) => {
            return Err(err).with_context(|| format!("failed to bind TCP listener on {bind_addr}"));
        }
    };
    let listen_port = listener.local_addr()?.port();

    info!(
        endpoint_id = %endpoint_id,
        device_name = %cfg.device_name,
        listen_port = listen_port,
        visibility = %cfg.visibility.as_str(),
        download_dir = %cfg.download_dir.display(),
        "starting gshared"
    );

    let state = DaemonState::new(endpoint_id, listen_port, cfg);

    // Start Wi-Fi LAN mDNS browse + advertise (filtering out virtual interfaces)
    let mdns = MdnsManager::start(state.clone())?;
    spawn_mdns_event_sync(mdns, state.clone());

    // Start Mouse-Safe BLE advertiser + on-demand LE scanner + PrepareForSleep guard
    ble::spawn_ble_manager(state.clone());

    // Start session D-Bus service
    let dbus_conn = connection::Builder::session()?
        .name(DBUS_NAME)?
        .serve_at(DBUS_PATH, GShareDbus::new(state.clone()))?
        .build()
        .await
        .context("failed to register org.gshare.Daemon on session D-Bus")?;
    info!(name = DBUS_NAME, path = DBUS_PATH, "D-Bus service active");
    spawn_signal_forwarder(dbus_conn.clone(), state.clone());
    notify::spawn_notification_manager(dbus_conn, state.clone());

    // Accept incoming TCP connections (both fresh Wi-Fi LAN sessions and BWU upgrades)
    loop {
        tokio::select! {
            _ = tokio::signal::ctrl_c() => {
                info!("received Ctrl-C, shutting down gshared");
                break;
            }
            accept_res = listener.accept() => {
                match accept_res {
                    Ok((stream, addr)) => {
                        let _ = stream.set_nodelay(true);
                        let st = state.clone();
                        tokio::spawn(async move {
                            handle_incoming_tcp(stream, addr, st).await;
                        });
                    }
                    Err(err) => {
                        warn!(error = %err, "TCP accept error");
                    }
                }
            }
        }
    }

    Ok(())
}

async fn handle_incoming_tcp(mut stream: TcpStream, addr: SocketAddr, state: Arc<DaemonState>) {
    let first_frame = match read_plain_offline_frame(&mut stream).await {
        Ok(f) => f,
        Err(err) => {
            if addr.ip().is_loopback() {
                debug!(peer = %addr, error = %err, "ignored non-QuickShare loopback probe");
            } else {
                warn!(peer = %addr, error = %err, "failed to read initial TCP OfflineFrame");
            }
            return;
        }
    };

    let Some(v1) = first_frame.v1 else {
        warn!(peer = %addr, "incoming TCP frame missing v1 payload");
        return;
    };

    match v1.frame_type {
        Some(t) if t == OfflineFrameType::BandwidthUpgradeNegotiation as i32 => {
            let Some(bwu) = v1.bandwidth_upgrade_negotiation else {
                warn!(peer = %addr, "BWU TCP frame missing bandwidth_upgrade_negotiation");
                return;
            };
            if bwu.event_type != Some(BwuEventType::ClientIntroduction as i32) {
                warn!(peer = %addr, event = ?bwu.event_type, "unexpected BWU event on new TCP socket");
                return;
            }
            let Some(intro) = bwu.client_introduction else {
                warn!(peer = %addr, "CLIENT_INTRODUCTION missing payload");
                return;
            };
            let peer_eid = intro.endpoint_id.unwrap_or_default();
            let last_eid = intro.last_endpoint_id;
            let supports_disable_enc = intro.supports_disabling_encryption.unwrap_or(false);

            info!(
                peer = %addr,
                endpoint_id = %peer_eid,
                "BWU: received TCP CLIENT_INTRODUCTION; sending ACK"
            );
            if let Err(err) =
                write_plain_offline_frame(&mut stream, &OfflineFrame::bwu_client_introduction_ack())
                    .await
            {
                warn!(peer = %addr, error = %err, "BWU: failed to send CLIENT_INTRODUCTION_ACK");
                return;
            }

            let delivered = state
                .deliver_pending_bwu(
                    &peer_eid,
                    last_eid.as_deref(),
                    PendingBwuSocket {
                        stream,
                        supports_disabling_encryption: supports_disable_enc,
                    },
                )
                .await;
            if !delivered {
                warn!(
                    peer = %addr,
                    endpoint_id = %peer_eid,
                    "BWU: no waiting session found for CLIENT_INTRODUCTION"
                );
            }
        }
        Some(t) if t == OfflineFrameType::ConnectionRequest as i32 => {
            let vis = state.config.read().await.visibility;
            if !vis.is_advertising_lan() {
                warn!(peer = %addr, "ignoring incoming LAN connection because visibility is off");
                return;
            }
            let Some(conn_req) = v1.connection_request else {
                warn!(peer = %addr, "ConnectionRequest frame missing body");
                return;
            };
            if let Err(err) = handle_incoming_with_conn_req(
                stream,
                addr.to_string(),
                InitialMedium::WifiLan,
                conn_req,
                state,
            )
            .await
            {
                warn!(peer = %addr, error = %err, "incoming Quick Share session ended with error");
            }
        }
        other => {
            warn!(peer = %addr, frame_type = ?other, "unexpected initial TCP OfflineFrame type");
        }
    }
}
