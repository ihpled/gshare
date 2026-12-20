use std::collections::HashMap;
use std::net::{IpAddr, Ipv4Addr};
use std::path::PathBuf;
use std::sync::Arc;
use std::time::{SystemTime, UNIX_EPOCH};

use gshare_proto::{DeviceType, EndpointInfo};
use rand::RngCore;
use serde::{Deserialize, Serialize};
use tokio::net::TcpStream;
use tokio::sync::{RwLock, broadcast, oneshot, watch};

use crate::config::{DaemonConfig, VisibilityMode};

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct PeerInfo {
    pub id: String,
    pub name: String,
    pub device_type: String,
    pub ip: IpAddr,
    pub port: u16,
    pub transport: String,
    pub bt_addr: Option<String>,
    pub bt_addr_type: Option<String>,
    pub l2cap_psm: Option<u16>,
    pub last_seen_unix: u64,
}

impl PeerInfo {
    pub fn new_lan(
        id: String,
        name: String,
        device_type: DeviceType,
        ip: IpAddr,
        port: u16,
    ) -> Self {
        Self {
            id,
            name,
            device_type: device_type.as_str().to_string(),
            ip,
            port,
            transport: "wifi_lan".to_string(),
            bt_addr: None,
            bt_addr_type: None,
            l2cap_psm: None,
            last_seen_unix: now_unix(),
        }
    }

    pub fn new_ble(
        id: String,
        name: String,
        device_type: DeviceType,
        bt_addr: String,
        bt_addr_type: String,
        l2cap_psm: u16,
    ) -> Self {
        Self {
            id,
            name,
            device_type: device_type.as_str().to_string(),
            ip: IpAddr::V4(Ipv4Addr::UNSPECIFIED),
            port: l2cap_psm,
            transport: "ble_l2cap".to_string(),
            bt_addr: Some(bt_addr),
            bt_addr_type: Some(bt_addr_type),
            l2cap_psm: Some(l2cap_psm),
            last_seen_unix: now_unix(),
        }
    }
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum TransferDirection {
    Incoming,
    Outgoing,
}

impl TransferDirection {
    pub fn as_str(&self) -> &'static str {
        match self {
            Self::Incoming => "incoming",
            Self::Outgoing => "outgoing",
        }
    }
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum TransferStatus {
    Connecting,
    AwaitingApproval,
    Transferring,
    Completed,
    Rejected,
    Cancelled,
    Failed,
}

impl TransferStatus {
    pub fn as_str(&self) -> &'static str {
        match self {
            Self::Connecting => "connecting",
            Self::AwaitingApproval => "awaiting_approval",
            Self::Transferring => "transferring",
            Self::Completed => "completed",
            Self::Rejected => "rejected",
            Self::Cancelled => "cancelled",
            Self::Failed => "failed",
        }
    }
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct TransferFileInfo {
    pub name: String,
    pub size: u64,
    pub mime_type: String,
    pub saved_path: Option<PathBuf>,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct TransferRecord {
    pub id: String,
    pub direction: TransferDirection,
    pub peer_name: String,
    pub pin: String,
    pub status: TransferStatus,
    pub medium: String,
    pub files: Vec<TransferFileInfo>,
    pub text_content: Option<String>,
    pub bytes_transferred: u64,
    pub total_bytes: u64,
    pub error: Option<String>,
    pub created_unix: u64,
}

/// Incoming upgraded TCP socket routed from `main.rs` via `CLIENT_INTRODUCTION`.
pub struct PendingBwuSocket {
    pub stream: TcpStream,
    pub supports_disabling_encryption: bool,
}

#[derive(Debug, Clone)]
pub enum DaemonEvent {
    PeersChanged,
    TransferUpdated(String),
    StatusChanged,
    VisibilityChanged(VisibilityMode),
    DeviceNameChanged(String),
    /// `Some(secs)` starts a bounded on-demand LE scan; `None` stops it immediately.
    BleScanRequested(Option<u32>),
}

pub struct DaemonState {
    pub endpoint_id: String,
    pub endpoint_salt: [u8; 2],
    pub endpoint_metadata_key: [u8; 14],
    pub listen_port: u16,
    pub ble_active: RwLock<bool>,
    pub ble_scanning: RwLock<bool>,
    pub local_bt_addr: RwLock<Option<bluer::Address>>,
    pub config: RwLock<DaemonConfig>,
    pub peers: RwLock<HashMap<String, PeerInfo>>,
    pub transfers: RwLock<HashMap<String, TransferRecord>>,
    pub approvals: RwLock<HashMap<String, oneshot::Sender<bool>>>,
    pub cancels: RwLock<HashMap<String, watch::Sender<bool>>>,
    pub pending_bwu: RwLock<HashMap<String, oneshot::Sender<PendingBwuSocket>>>,
    pub events: broadcast::Sender<DaemonEvent>,
}

impl DaemonState {
    pub fn new(endpoint_id: String, listen_port: u16, config: DaemonConfig) -> Arc<Self> {
        let (events, _) = broadcast::channel(128);
        let mut endpoint_salt = [0u8; 2];
        let mut endpoint_metadata_key = [0u8; 14];
        rand::thread_rng().fill_bytes(&mut endpoint_salt);
        rand::thread_rng().fill_bytes(&mut endpoint_metadata_key);
        Arc::new(Self {
            endpoint_id,
            endpoint_salt,
            endpoint_metadata_key,
            listen_port,
            ble_active: RwLock::new(false),
            ble_scanning: RwLock::new(false),
            local_bt_addr: RwLock::new(None),
            config: RwLock::new(config),
            peers: RwLock::new(HashMap::new()),
            transfers: RwLock::new(HashMap::new()),
            approvals: RwLock::new(HashMap::new()),
            cancels: RwLock::new(HashMap::new()),
            pending_bwu: RwLock::new(HashMap::new()),
            events,
        })
    }

    /// Builds a consistent `EndpointInfo` shared across mDNS (`n` TXT record) and BLE (`0xFEF3`),
    /// ensuring Android merges both discovery paths into one target.
    pub fn endpoint_info(&self, device_name: &str) -> EndpointInfo {
        EndpointInfo::with_identity(
            device_name,
            DeviceType::Laptop,
            self.endpoint_salt,
            self.endpoint_metadata_key,
        )
    }

    pub fn endpoint_id_bytes(&self) -> [u8; 4] {
        let mut out = [b'0'; 4];
        for (dst, src) in out.iter_mut().zip(self.endpoint_id.as_bytes().iter()) {
            *dst = *src;
        }
        out
    }

    pub async fn set_ble_active(&self, active: bool) {
        let mut guard = self.ble_active.write().await;
        if *guard != active {
            *guard = active;
            drop(guard);
            let _ = self.events.send(DaemonEvent::StatusChanged);
        }
    }

    pub async fn set_ble_scanning(&self, scanning: bool) {
        let mut guard = self.ble_scanning.write().await;
        if *guard != scanning {
            *guard = scanning;
            drop(guard);
            let _ = self.events.send(DaemonEvent::StatusChanged);
        }
    }

    pub async fn set_local_bt_addr(&self, addr: bluer::Address) {
        *self.local_bt_addr.write().await = Some(addr);
    }

    /// Inserts or updates a peer (always preferring `wifi_lan` over `ble_l2cap` for the same ID).
    /// Returns `true` if the peer is new or its visible metadata changed (avoiding redundant UI redraws).
    pub async fn upsert_peer(&self, mut peer: PeerInfo) -> bool {
        let mut peers = self.peers.write().await;
        if let Some(existing) = peers.get(&peer.id) {
            if peer.transport == "wifi_lan" {
                if peer.bt_addr.is_none() {
                    peer.bt_addr = existing.bt_addr.clone();
                    peer.bt_addr_type = existing.bt_addr_type.clone();
                    peer.l2cap_psm = existing.l2cap_psm;
                }
                let unchanged = existing.transport == peer.transport
                    && existing.name == peer.name
                    && existing.ip == peer.ip
                    && existing.port == peer.port;
                peers.insert(peer.id.clone(), peer);
                drop(peers);
                if !unchanged {
                    let _ = self.events.send(DaemonEvent::PeersChanged);
                }
                return !unchanged;
            } else if existing.transport == "wifi_lan" {
                let unchanged = existing.bt_addr == peer.bt_addr
                    && existing.bt_addr_type == peer.bt_addr_type
                    && existing.l2cap_psm == peer.l2cap_psm;
                let mut merged = existing.clone();
                merged.bt_addr = peer.bt_addr;
                merged.bt_addr_type = peer.bt_addr_type;
                merged.l2cap_psm = peer.l2cap_psm;
                merged.last_seen_unix = now_unix();
                peers.insert(merged.id.clone(), merged);
                drop(peers);
                return !unchanged;
            } else {
                let unchanged = existing.name == peer.name
                    && existing.bt_addr == peer.bt_addr
                    && existing.bt_addr_type == peer.bt_addr_type
                    && existing.l2cap_psm == peer.l2cap_psm;
                peers.insert(peer.id.clone(), peer);
                drop(peers);
                if !unchanged {
                    let _ = self.events.send(DaemonEvent::PeersChanged);
                }
                return !unchanged;
            }
        }
        peers.insert(peer.id.clone(), peer);
        drop(peers);
        let _ = self.events.send(DaemonEvent::PeersChanged);
        true
    }

    pub async fn remove_peer(&self, id: &str) {
        if self.peers.write().await.remove(id).is_some() {
            let _ = self.events.send(DaemonEvent::PeersChanged);
        }
    }

    pub async fn remove_stale_ble_peers(&self, max_age_secs: u64) {
        let cutoff = now_unix().saturating_sub(max_age_secs);
        let mut peers = self.peers.write().await;
        let before = peers.len();
        peers.retain(|_, p| !(p.transport == "ble_l2cap" && p.last_seen_unix < cutoff));
        let changed = peers.len() != before;
        drop(peers);
        if changed {
            let _ = self.events.send(DaemonEvent::PeersChanged);
        }
    }

    pub async fn upsert_transfer(&self, record: TransferRecord) {
        let id = record.id.clone();
        self.transfers.write().await.insert(id.clone(), record);
        let _ = self.events.send(DaemonEvent::TransferUpdated(id));
    }

    pub async fn update_transfer<F>(&self, id: &str, f: F)
    where
        F: FnOnce(&mut TransferRecord),
    {
        let mut guard = self.transfers.write().await;
        if let Some(rec) = guard.get_mut(id) {
            f(rec);
            drop(guard);
            let _ = self.events.send(DaemonEvent::TransferUpdated(id.to_string()));
        }
    }

    pub async fn register_approval(&self, id: &str) -> oneshot::Receiver<bool> {
        let (tx, rx) = oneshot::channel();
        self.approvals.write().await.insert(id.to_string(), tx);
        rx
    }

    pub async fn resolve_approval(&self, id: &str, accepted: bool) -> bool {
        if let Some(tx) = self.approvals.write().await.remove(id) {
            let _ = tx.send(accepted);
            true
        } else {
            false
        }
    }

    pub async fn register_cancel(&self, id: &str) -> watch::Receiver<bool> {
        let (tx, rx) = watch::channel(false);
        self.cancels.write().await.insert(id.to_string(), tx);
        rx
    }

    pub async fn trigger_cancel(&self, id: &str) -> bool {
        // If awaiting approval, reject it too.
        let _ = self.resolve_approval(id, false).await;
        if let Some(tx) = self.cancels.read().await.get(id) {
            let _ = tx.send(true);
            true
        } else {
            false
        }
    }

    pub async fn cleanup_transfer_handles(&self, id: &str) {
        self.approvals.write().await.remove(id);
        self.cancels.write().await.remove(id);
    }

    pub async fn register_pending_bwu(
        &self,
        peer_endpoint_id: &str,
    ) -> oneshot::Receiver<PendingBwuSocket> {
        let (tx, rx) = oneshot::channel();
        self.pending_bwu
            .write()
            .await
            .insert(peer_endpoint_id.to_string(), tx);
        rx
    }

    pub async fn deliver_pending_bwu(
        &self,
        peer_endpoint_id: &str,
        last_endpoint_id: Option<&str>,
        sock: PendingBwuSocket,
    ) -> bool {
        let mut map = self.pending_bwu.write().await;
        let tx = map
            .remove(peer_endpoint_id)
            .or_else(|| last_endpoint_id.and_then(|last| map.remove(last)));
        drop(map);
        if let Some(tx) = tx {
            tx.send(sock).is_ok()
        } else {
            false
        }
    }

    pub async fn remove_pending_bwu(&self, peer_endpoint_id: &str) {
        self.pending_bwu.write().await.remove(peer_endpoint_id);
    }
}

pub fn now_unix() -> u64 {
    SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .map(|d| d.as_secs())
        .unwrap_or(0)
}
