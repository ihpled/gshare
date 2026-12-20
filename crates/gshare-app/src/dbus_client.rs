use std::path::PathBuf;
use std::process::{Command, Stdio};
use std::time::Duration;

use futures_util::StreamExt;
use gshare_i18n::{
    Msg, fmt_err_accept, fmt_err_ble_scan, fmt_err_cancel, fmt_err_dbus, fmt_err_device_name,
    fmt_err_download_dir, fmt_err_reject, fmt_err_remove_trusted, fmt_err_send_files,
    fmt_err_send_text, fmt_err_start_daemon, fmt_err_stop_scan, fmt_err_trusted,
    fmt_err_visibility, fmt_trusted_added, fmt_trusted_exists, fmt_trusted_removed, tr,
};
use tracing::{info, warn};
use zbus::{Connection, proxy};

#[proxy(
    interface = "org.gshare.Daemon",
    default_service = "org.gshare.Daemon",
    default_path = "/org/gshare/Daemon"
)]
trait GShareDaemon {
    async fn get_status(
        &self,
    ) -> zbus::Result<(String, String, String, u16, String, bool, bool)>;
    async fn set_visibility(&self, mode: &str) -> zbus::Result<()>;
    async fn set_device_name(&self, name: &str) -> zbus::Result<()>;
    async fn set_download_dir(&self, path: &str) -> zbus::Result<()>;
    async fn start_ble_scan(&self, duration_secs: u32) -> zbus::Result<()>;
    async fn stop_ble_scan(&self) -> zbus::Result<()>;
    async fn list_peers(
        &self,
    ) -> zbus::Result<Vec<(String, String, String, String, u16, String)>>;
    async fn list_transfers(
        &self,
    ) -> zbus::Result<
        Vec<(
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
        )>,
    >;
    async fn send_files(&self, peer_id: &str, file_paths: Vec<String>) -> zbus::Result<String>;
    async fn send_text(&self, peer_id: &str, text: &str) -> zbus::Result<String>;
    async fn list_trusted_devices(&self) -> zbus::Result<Vec<String>>;
    async fn add_trusted_device(&self, device_name: &str) -> zbus::Result<bool>;
    async fn remove_trusted_device(&self, device_name: &str) -> zbus::Result<bool>;
    async fn accept_and_trust_transfer(&self, transfer_id: &str) -> zbus::Result<bool>;
    async fn accept_transfer(&self, transfer_id: &str) -> zbus::Result<bool>;
    async fn reject_transfer(&self, transfer_id: &str) -> zbus::Result<bool>;
    async fn cancel_transfer(&self, transfer_id: &str) -> zbus::Result<bool>;

    #[zbus(signal)]
    async fn peers_changed(&self) -> zbus::Result<()>;

    #[zbus(signal)]
    async fn transfer_updated(&self, transfer_id: String) -> zbus::Result<()>;

    #[zbus(signal)]
    async fn status_changed(&self) -> zbus::Result<()>;
}

#[derive(Debug, Clone)]
pub struct DaemonStatus {
    pub visibility: String,
    pub device_name: String,
    pub download_dir: String,
    pub listen_port: u16,
    #[allow(dead_code)]
    pub endpoint_id: String,
    pub ble_active: bool,
    pub ble_scanning: bool,
}

#[derive(Debug, Clone)]
pub struct PeerItem {
    pub id: String,
    pub name: String,
    pub device_type: String,
    pub ip: String,
    pub port: u16,
    pub transport: String,
}

#[derive(Debug, Clone)]
pub struct TransferItem {
    pub id: String,
    pub direction: String,
    pub peer_name: String,
    pub pin: String,
    pub status: String,
    pub medium: String,
    pub bytes_transferred: u64,
    pub total_bytes: u64,
    pub files_summary: String,
    pub text_content: String,
    pub error: String,
}

#[derive(Debug, Clone)]
pub struct DaemonSnapshot {
    pub connected: bool,
    pub status: Option<DaemonStatus>,
    pub trusted_devices: Vec<String>,
    pub peers: Vec<PeerItem>,
    pub transfers: Vec<TransferItem>,
    pub notice: Option<String>,
}

#[derive(Debug)]
pub enum UiCommand {
    StartDaemon,
    SetVisibility(String),
    SetDeviceName(String),
    SetDownloadDir(String),
    StartBleScan(u32),
    StopBleScan,
    SendFiles {
        peer_id: String,
        paths: Vec<PathBuf>,
    },
    SendText {
        peer_id: String,
        text: String,
    },
    AcceptTransfer(String),
    AcceptAndTrustTransfer(String),
    RejectTransfer(String),
    CancelTransfer(String),
    AddTrustedDevice(String),
    RemoveTrustedDevice(String),
}

pub fn spawn_backend_bridge(
    cmd_rx: async_channel::Receiver<UiCommand>,
    snap_tx: async_channel::Sender<DaemonSnapshot>,
) {
    std::thread::spawn(move || {
        let rt = tokio::runtime::Builder::new_multi_thread()
            .worker_threads(2)
            .enable_all()
            .build()
            .expect("tokio runtime");

        rt.block_on(async move {
            backend_loop(cmd_rx, snap_tx).await;
        });
    });
}

async fn backend_loop(
    cmd_rx: async_channel::Receiver<UiCommand>,
    snap_tx: async_channel::Sender<DaemonSnapshot>,
) {
    let conn = match Connection::session().await {
        Ok(c) => c,
        Err(err) => {
            let _ = snap_tx
                .send(DaemonSnapshot {
                    connected: false,
                    status: None,
                    trusted_devices: Vec::new(),
                    peers: Vec::new(),
                    transfers: Vec::new(),
                    notice: Some(fmt_err_dbus(&err.to_string())),
                })
                .await;
            return;
        }
    };

    let Ok(proxy) = GShareDaemonProxy::new(&conn).await else {
        return;
    };

    let mut peers_sig = proxy.receive_peers_changed().await.ok();
    let mut tx_sig = proxy.receive_transfer_updated().await.ok();
    let mut status_sig = proxy.receive_status_changed().await.ok();
    let mut poll_interval = tokio::time::interval(Duration::from_secs(3));

    // Initial fetch
    push_snapshot(&proxy, &snap_tx, None).await;

    loop {
        tokio::select! {
            cmd = cmd_rx.recv() => {
                let Ok(cmd) = cmd else { break };
                let notice = handle_command(&proxy, cmd).await;
                push_snapshot(&proxy, &snap_tx, notice).await;
            }
            Some(_) = async {
                match peers_sig.as_mut() {
                    Some(s) => s.next().await,
                    None => std::future::pending().await,
                }
            } => {
                push_snapshot(&proxy, &snap_tx, None).await;
            }
            Some(_) = async {
                match tx_sig.as_mut() {
                    Some(s) => s.next().await,
                    None => std::future::pending().await,
                }
            } => {
                push_snapshot(&proxy, &snap_tx, None).await;
            }
            Some(_) = async {
                match status_sig.as_mut() {
                    Some(s) => s.next().await,
                    None => std::future::pending().await,
                }
            } => {
                push_snapshot(&proxy, &snap_tx, None).await;
            }
            _ = poll_interval.tick() => {
                // Lightweight periodic sync in case daemon was restarted externally
                push_snapshot(&proxy, &snap_tx, None).await;
            }
        }
    }
}

async fn handle_command(proxy: &GShareDaemonProxy<'_>, cmd: UiCommand) -> Option<String> {
    match cmd {
        UiCommand::StartDaemon => match spawn_local_daemon() {
            Ok(()) => {
                tokio::time::sleep(Duration::from_millis(600)).await;
                Some(tr(Msg::DaemonStarted).to_string())
            }
            Err(err) => Some(fmt_err_start_daemon(&err)),
        },
        UiCommand::SetVisibility(mode) => proxy
            .set_visibility(&mode)
            .await
            .err()
            .map(|e| fmt_err_visibility(&e.to_string())),
        UiCommand::SetDeviceName(name) => proxy
            .set_device_name(&name)
            .await
            .err()
            .map(|e| fmt_err_device_name(&e.to_string())),
        UiCommand::SetDownloadDir(dir) => proxy
            .set_download_dir(&dir)
            .await
            .err()
            .map(|e| fmt_err_download_dir(&e.to_string())),
        UiCommand::StartBleScan(secs) => proxy
            .start_ble_scan(secs)
            .await
            .err()
            .map(|e| fmt_err_ble_scan(&e.to_string())),
        UiCommand::StopBleScan => proxy
            .stop_ble_scan()
            .await
            .err()
            .map(|e| fmt_err_stop_scan(&e.to_string())),
        UiCommand::SendFiles { peer_id, paths } => {
            let str_paths: Vec<String> = paths
                .into_iter()
                .map(|p| p.to_string_lossy().to_string())
                .collect();
            match proxy.send_files(&peer_id, str_paths).await {
                Ok(_) => None,
                Err(e) => Some(fmt_err_send_files(&e.to_string())),
            }
        }
        UiCommand::SendText { peer_id, text } => match proxy.send_text(&peer_id, &text).await {
            Ok(_) => None,
            Err(e) => Some(fmt_err_send_text(&e.to_string())),
        },
        UiCommand::AcceptTransfer(id) => proxy
            .accept_transfer(&id)
            .await
            .err()
            .map(|e| fmt_err_accept(&e.to_string())),
        UiCommand::AcceptAndTrustTransfer(id) => match proxy.accept_and_trust_transfer(&id).await {
            Ok(_) => Some(tr(Msg::TrustedAddedNotice).to_string()),
            Err(e) => Some(fmt_err_accept(&e.to_string())),
        },
        UiCommand::RejectTransfer(id) => proxy
            .reject_transfer(&id)
            .await
            .err()
            .map(|e| fmt_err_reject(&e.to_string())),
        UiCommand::CancelTransfer(id) => proxy
            .cancel_transfer(&id)
            .await
            .err()
            .map(|e| fmt_err_cancel(&e.to_string())),
        UiCommand::AddTrustedDevice(name) => match proxy.add_trusted_device(&name).await {
            Ok(true) => Some(fmt_trusted_added(&name)),
            Ok(false) => Some(fmt_trusted_exists(&name)),
            Err(e) => Some(fmt_err_trusted(&e.to_string())),
        },
        UiCommand::RemoveTrustedDevice(name) => match proxy.remove_trusted_device(&name).await {
            Ok(_) => Some(fmt_trusted_removed(&name)),
            Err(e) => Some(fmt_err_remove_trusted(&e.to_string())),
        },
    }
}

async fn push_snapshot(
    proxy: &GShareDaemonProxy<'_>,
    snap_tx: &async_channel::Sender<DaemonSnapshot>,
    notice: Option<String>,
) {
    match proxy.get_status().await {
        Ok((
            visibility,
            device_name,
            download_dir,
            listen_port,
            endpoint_id,
            ble_active,
            ble_scanning,
        )) => {
            let trusted_devices = proxy.list_trusted_devices().await.unwrap_or_default();
            let peers = proxy
                .list_peers()
                .await
                .unwrap_or_default()
                .into_iter()
                .map(|(id, name, device_type, ip, port, transport)| PeerItem {
                    id,
                    name,
                    device_type,
                    ip,
                    port,
                    transport,
                })
                .collect();
            let transfers = proxy
                .list_transfers()
                .await
                .unwrap_or_default()
                .into_iter()
                .map(
                    |(
                        id,
                        direction,
                        peer_name,
                        pin,
                        status,
                        medium,
                        bytes_transferred,
                        total_bytes,
                        files_summary,
                        text_content,
                        error,
                    )| TransferItem {
                        id,
                        direction,
                        peer_name,
                        pin,
                        status,
                        medium,
                        bytes_transferred,
                        total_bytes,
                        files_summary,
                        text_content,
                        error,
                    },
                )
                .collect();

            let _ = snap_tx
                .send(DaemonSnapshot {
                    connected: true,
                    status: Some(DaemonStatus {
                        visibility,
                        device_name,
                        download_dir,
                        listen_port,
                        endpoint_id,
                        ble_active,
                        ble_scanning,
                    }),
                    trusted_devices,
                    peers,
                    transfers,
                    notice,
                })
                .await;
        }
        Err(_) => {
            let _ = snap_tx
                .send(DaemonSnapshot {
                    connected: false,
                    status: None,
                    trusted_devices: Vec::new(),
                    peers: Vec::new(),
                    transfers: Vec::new(),
                    notice,
                })
                .await;
        }
    }
}

fn spawn_local_daemon() -> Result<(), String> {
    let sibling = std::env::current_exe()
        .ok()
        .and_then(|exe| exe.parent().map(|p| p.join("gshared")))
        .filter(|p| p.exists());

    let program = sibling.unwrap_or_else(|| PathBuf::from("gshared"));
    info!(daemon = %program.display(), "spawning gshared");
    Command::new(&program)
        .stdin(Stdio::null())
        .stdout(Stdio::null())
        .stderr(Stdio::null())
        .spawn()
        .map(|_| ())
        .map_err(|e| {
            warn!(error = %e, "failed to spawn gshared");
            e.to_string()
        })
}
