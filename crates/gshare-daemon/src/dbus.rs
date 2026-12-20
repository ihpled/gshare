//! Session D-Bus interface (`org.gshare.Daemon` at `/org/gshare/Daemon`).

use std::path::PathBuf;
use std::sync::Arc;

use tracing::warn;
use uuid::Uuid;
use zbus::object_server::SignalEmitter;
use zbus::{Connection, fdo, interface};

use crate::config::VisibilityMode;
use crate::session::{run_outgoing_text_transfer, run_outgoing_transfer};
use crate::state::{
    DaemonEvent, DaemonState, TransferDirection, TransferFileInfo, TransferRecord, TransferStatus,
    now_unix,
};

pub const DBUS_NAME: &str = "org.gshare.Daemon";
pub const DBUS_PATH: &str = "/org/gshare/Daemon";

/// Tuple representation of a peer over D-Bus:
/// `(id, name, device_type, addr, port, transport)`.
pub type PeerTuple = (String, String, String, String, u16, String);

/// Tuple representation of a transfer over D-Bus:
/// `(id, direction, peer_name, pin, status, medium, bytes_transferred, total_bytes, files_summary, text_content, error)`.
pub type TransferTuple = (
    String,
    String,
    String,
    String,
    String,
    String,
    u64,
    u64,
    String,
    String,
    String,
);

pub struct GShareDbus {
    state: Arc<DaemonState>,
}

impl GShareDbus {
    pub fn new(state: Arc<DaemonState>) -> Self {
        Self { state }
    }
}

#[interface(name = "org.gshare.Daemon")]
impl GShareDbus {
    /// Returns `(visibility, device_name, download_dir, listen_port, endpoint_id, ble_active, ble_scanning)`.
    async fn get_status(&self) -> (String, String, String, u16, String, bool, bool) {
        let cfg = self.state.config.read().await;
        let ble_active = *self.state.ble_active.read().await;
        let ble_scanning = *self.state.ble_scanning.read().await;
        (
            cfg.visibility.as_str().to_string(),
            cfg.device_name.clone(),
            cfg.download_dir.to_string_lossy().to_string(),
            self.state.listen_port,
            self.state.endpoint_id.clone(),
            ble_active,
            ble_scanning,
        )
    }

    async fn set_visibility(&self, mode: &str) -> fdo::Result<()> {
        let parsed = VisibilityMode::from_str_name(mode)
            .ok_or_else(|| fdo::Error::InvalidArgs(format!("unknown visibility mode: {mode}")))?;
        {
            let mut cfg = self.state.config.write().await;
            cfg.visibility = parsed;
            if let Err(err) = cfg.save() {
                warn!(error = %err, "failed to save config");
            }
        }
        let _ = self.state.events.send(DaemonEvent::VisibilityChanged(parsed));
        let _ = self.state.events.send(DaemonEvent::StatusChanged);
        Ok(())
    }

    async fn set_device_name(&self, name: &str) -> fdo::Result<()> {
        let trimmed = name.trim();
        if trimmed.is_empty() {
            return Err(fdo::Error::InvalidArgs(
                "device name cannot be empty".into(),
            ));
        }
        {
            let mut cfg = self.state.config.write().await;
            cfg.device_name = trimmed.to_string();
            if let Err(err) = cfg.save() {
                warn!(error = %err, "failed to save config");
            }
        }
        let _ = self
            .state
            .events
            .send(DaemonEvent::DeviceNameChanged(trimmed.to_string()));
        let _ = self.state.events.send(DaemonEvent::StatusChanged);
        Ok(())
    }

    async fn set_download_dir(&self, path: &str) -> fdo::Result<()> {
        let pb = PathBuf::from(path);
        if path.trim().is_empty() {
            return Err(fdo::Error::InvalidArgs(
                "download_dir cannot be empty".into(),
            ));
        }
        {
            let mut cfg = self.state.config.write().await;
            cfg.download_dir = pb;
            if let Err(err) = cfg.save() {
                warn!(error = %err, "failed to save config");
            }
        }
        let _ = self.state.events.send(DaemonEvent::StatusChanged);
        Ok(())
    }

    /// Starts a bounded, mouse-safe LE-only BLE scan for Quick Share receivers (5..=30s).
    async fn start_ble_scan(&self, duration_secs: u32) -> fdo::Result<()> {
        let secs = if duration_secs == 0 { 15 } else { duration_secs };
        let _ = self
            .state
            .events
            .send(DaemonEvent::BleScanRequested(Some(secs)));
        Ok(())
    }

    /// Immediately stops any active on-demand BLE scan.
    async fn stop_ble_scan(&self) -> fdo::Result<()> {
        let _ = self.state.events.send(DaemonEvent::BleScanRequested(None));
        Ok(())
    }

    async fn list_peers(&self) -> Vec<PeerTuple> {
        let peers = self.state.peers.read().await;
        let mut list: Vec<PeerTuple> = peers
            .values()
            .map(|p| {
                let addr = if p.transport == "ble_l2cap" {
                    p.bt_addr.clone().unwrap_or_else(|| "BLE".to_string())
                } else {
                    p.ip.to_string()
                };
                (
                    p.id.clone(),
                    p.name.clone(),
                    p.device_type.clone(),
                    addr,
                    p.port,
                    p.transport.clone(),
                )
            })
            .collect();
        list.sort_by(|a, b| a.1.cmp(&b.1));
        list
    }

    async fn list_transfers(&self) -> Vec<TransferTuple> {
        let transfers = self.state.transfers.read().await;
        let mut records: Vec<&TransferRecord> = transfers.values().collect();
        records.sort_by(|a, b| b.created_unix.cmp(&a.created_unix));
        records
            .into_iter()
            .map(|t| {
                let files_summary = t
                    .files
                    .iter()
                    .map(|f| f.name.as_str())
                    .collect::<Vec<_>>()
                    .join(", ");
                (
                    t.id.clone(),
                    t.direction.as_str().to_string(),
                    t.peer_name.clone(),
                    t.pin.clone(),
                    t.status.as_str().to_string(),
                    t.medium.clone(),
                    t.bytes_transferred,
                    t.total_bytes,
                    files_summary,
                    t.text_content.clone().unwrap_or_default(),
                    t.error.clone().unwrap_or_default(),
                )
            })
            .collect()
    }

    async fn send_files(&self, peer_id: &str, file_paths: Vec<String>) -> fdo::Result<String> {
        if file_paths.is_empty() {
            return Err(fdo::Error::InvalidArgs("file_paths cannot be empty".into()));
        }
        let peer = self
            .state
            .peers
            .read()
            .await
            .get(peer_id)
            .cloned()
            .ok_or_else(|| fdo::Error::Failed(format!("peer not found: {peer_id}")))?;

        let mut paths = Vec::with_capacity(file_paths.len());
        let mut files_info = Vec::with_capacity(file_paths.len());
        let mut total_bytes: u64 = 0;

        for raw in file_paths {
            let p = PathBuf::from(&raw);
            let meta = tokio::fs::metadata(&p)
                .await
                .map_err(|e| fdo::Error::Failed(format!("cannot read file {raw}: {e}")))?;
            if !meta.is_file() {
                return Err(fdo::Error::InvalidArgs(format!(
                    "not a regular file: {raw}"
                )));
            }
            let name = p
                .file_name()
                .and_then(|n| n.to_str())
                .unwrap_or("file")
                .to_string();
            let mime = mime_guess::from_path(&p)
                .first_or_octet_stream()
                .essence_str()
                .to_string();
            total_bytes += meta.len();
            files_info.push(TransferFileInfo {
                name,
                size: meta.len(),
                mime_type: mime,
                saved_path: None,
            });
            paths.push(p);
        }

        let transfer_id = Uuid::new_v4().to_string();
        self.state
            .upsert_transfer(TransferRecord {
                id: transfer_id.clone(),
                direction: TransferDirection::Outgoing,
                peer_name: peer.name.clone(),
                pin: String::new(),
                status: TransferStatus::Connecting,
                medium: peer.transport.clone(),
                files: files_info,
                text_content: None,
                bytes_transferred: 0,
                total_bytes,
                error: None,
                created_unix: now_unix(),
            })
            .await;

        let state = self.state.clone();
        let tid = transfer_id.clone();
        tokio::spawn(async move {
            if let Err(err) = run_outgoing_transfer(tid.clone(), peer, paths, state).await {
                warn!(transfer_id = %tid, error = %err, "outgoing transfer failed");
            }
        });

        Ok(transfer_id)
    }

    async fn send_text(&self, peer_id: &str, text: &str) -> fdo::Result<String> {
        let trimmed = text.trim();
        if trimmed.is_empty() {
            return Err(fdo::Error::InvalidArgs("text cannot be empty".into()));
        }
        let peer = self
            .state
            .peers
            .read()
            .await
            .get(peer_id)
            .cloned()
            .ok_or_else(|| fdo::Error::Failed(format!("peer not found: {peer_id}")))?;

        let text_badge = gshare_i18n::tr(gshare_i18n::Msg::TextBadge);
        let preview: String = trimmed
            .lines()
            .next()
            .unwrap_or(text_badge)
            .chars()
            .take(48)
            .collect();
        let transfer_id = Uuid::new_v4().to_string();
        let text_owned = text.to_string();
        let total_bytes = text_owned.len() as u64;

        self.state
            .upsert_transfer(TransferRecord {
                id: transfer_id.clone(),
                direction: TransferDirection::Outgoing,
                peer_name: peer.name.clone(),
                pin: String::new(),
                status: TransferStatus::Connecting,
                medium: peer.transport.clone(),
                files: vec![TransferFileInfo {
                    name: format!("[{text_badge}] {preview}"),
                    size: total_bytes,
                    mime_type: "text/plain".into(),
                    saved_path: None,
                }],
                text_content: Some(text_owned.clone()),
                bytes_transferred: 0,
                total_bytes,
                error: None,
                created_unix: now_unix(),
            })
            .await;

        let state = self.state.clone();
        let tid = transfer_id.clone();
        tokio::spawn(async move {
            if let Err(err) = run_outgoing_text_transfer(tid.clone(), peer, text_owned, state).await
            {
                warn!(transfer_id = %tid, error = %err, "outgoing text transfer failed");
            }
        });

        Ok(transfer_id)
    }

    async fn list_trusted_devices(&self) -> Vec<String> {
        self.state.config.read().await.trusted_devices.clone()
    }

    async fn add_trusted_device(&self, device_name: &str) -> fdo::Result<bool> {
        let trimmed = device_name.trim();
        if trimmed.is_empty() {
            return Err(fdo::Error::InvalidArgs(
                "device_name cannot be empty".into(),
            ));
        }
        let added = {
            let mut cfg = self.state.config.write().await;
            let added = cfg.add_trusted_device(trimmed);
            if added {
                if let Err(err) = cfg.save() {
                    warn!(error = %err, "failed to save trusted_devices");
                }
            }
            added
        };
        if added {
            let _ = self.state.events.send(DaemonEvent::StatusChanged);
        }
        Ok(added)
    }

    async fn remove_trusted_device(&self, device_name: &str) -> fdo::Result<bool> {
        let removed = {
            let mut cfg = self.state.config.write().await;
            let removed = cfg.remove_trusted_device(device_name);
            if removed {
                if let Err(err) = cfg.save() {
                    warn!(error = %err, "failed to save trusted_devices");
                }
            }
            removed
        };
        if removed {
            let _ = self.state.events.send(DaemonEvent::StatusChanged);
        }
        Ok(removed)
    }

    async fn accept_and_trust_transfer(&self, transfer_id: &str) -> bool {
        let peer_name = self
            .state
            .transfers
            .read()
            .await
            .get(transfer_id)
            .map(|t| t.peer_name.clone());
        if let Some(name) = peer_name {
            let mut cfg = self.state.config.write().await;
            if cfg.add_trusted_device(&name) {
                if let Err(err) = cfg.save() {
                    warn!(error = %err, "failed to save trusted_devices");
                }
                drop(cfg);
                let _ = self.state.events.send(DaemonEvent::StatusChanged);
            }
        }
        self.state.resolve_approval(transfer_id, true).await
    }

    async fn accept_transfer(&self, transfer_id: &str) -> bool {
        self.state.resolve_approval(transfer_id, true).await
    }

    async fn reject_transfer(&self, transfer_id: &str) -> bool {
        self.state.resolve_approval(transfer_id, false).await
    }

    async fn cancel_transfer(&self, transfer_id: &str) -> bool {
        self.state.trigger_cancel(transfer_id).await
    }

    #[zbus(signal)]
    async fn peers_changed(emitter: &SignalEmitter<'_>) -> zbus::Result<()>;

    #[zbus(signal)]
    async fn transfer_updated(emitter: &SignalEmitter<'_>, transfer_id: &str) -> zbus::Result<()>;

    #[zbus(signal)]
    async fn status_changed(emitter: &SignalEmitter<'_>) -> zbus::Result<()>;
}

pub fn spawn_signal_forwarder(conn: Connection, state: Arc<DaemonState>) {
    tokio::spawn(async move {
        let mut rx = state.events.subscribe();
        while let Ok(ev) = rx.recv().await {
            let Ok(iface_ref) = conn.object_server().interface::<_, GShareDbus>(DBUS_PATH).await
            else {
                continue;
            };
            let emitter = iface_ref.signal_emitter();
            match ev {
                DaemonEvent::PeersChanged => {
                    let _ = GShareDbus::peers_changed(emitter).await;
                }
                DaemonEvent::TransferUpdated(id) => {
                    let _ = GShareDbus::transfer_updated(emitter, &id).await;
                }
                DaemonEvent::StatusChanged => {
                    let _ = GShareDbus::status_changed(emitter).await;
                }
                _ => {}
            }
        }
    });
}
