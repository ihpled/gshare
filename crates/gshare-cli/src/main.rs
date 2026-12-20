use std::path::PathBuf;

use anyhow::{Context, Result};
use clap::{Parser, Subcommand};
use futures_util::StreamExt;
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
}

#[derive(Parser)]
#[command(name = "gshare-cli", about = "CLI client for gshared Quick Share daemon")]
struct Cli {
    #[command(subcommand)]
    command: Command,
}

#[derive(Subcommand)]
enum Command {
    /// Show daemon status
    Status,
    /// Set visibility mode (off | lan_only | everyone_10m | everyone)
    Visibility { mode: String },
    /// Set advertised device name
    Name { name: String },
    /// List discovered nearby peers
    Peers,
    /// Run a bounded, mouse-safe on-demand BLE scan (5..=30s)
    Scan {
        #[arg(default_value_t = 15)]
        seconds: u32,
    },
    /// Stop an active on-demand BLE scan
    StopScan,
    /// List active and recent transfers
    Transfers,
    /// Send one or more files to a peer ID
    Send {
        peer_id: String,
        #[arg(required = true)]
        files: Vec<PathBuf>,
    },
    /// Send text or a URL to a peer ID
    SendText {
        peer_id: String,
        text: String,
    },
    /// List trusted devices (auto-accepted on receive)
    Trusted,
    /// Add a device name to the trusted auto-accept list
    Trust { device_name: String },
    /// Remove a device name from the trusted auto-accept list
    Untrust { device_name: String },
    /// Accept a pending incoming transfer
    Accept { transfer_id: String },
    /// Reject a pending incoming transfer
    Reject { transfer_id: String },
    /// Cancel a transfer
    Cancel { transfer_id: String },
    /// Watch live peer and transfer events
    Watch,
}

#[tokio::main]
async fn main() -> Result<()> {
    let cli = Cli::parse();
    let conn = Connection::session()
        .await
        .context("failed to connect to session D-Bus")?;
    let proxy = GShareDaemonProxy::new(&conn)
        .await
        .context("failed to create org.gshare.Daemon proxy (is gshared running?)")?;

    match cli.command {
        Command::Status => {
            let (vis, name, dir, port, eid, ble, scanning) = proxy.get_status().await?;
            println!("Device:       {name}");
            println!("Endpoint ID:  {eid}");
            println!("Visibility:   {vis}");
            println!(
                "BLE 0xFEF3:   {}",
                if ble { "active (mouse-safe)" } else { "off" }
            );
            println!(
                "BLE Scan:     {}",
                if scanning { "scanning (on-demand)" } else { "idle" }
            );
            println!("TCP Port:     {port}");
            println!("Download Dir: {dir}");
        }
        Command::Visibility { mode } => {
            proxy.set_visibility(&mode).await?;
            println!("Visibility set to {mode}");
        }
        Command::Name { name } => {
            proxy.set_device_name(&name).await?;
            println!("Device name set to {name}");
        }
        Command::Peers => {
            let peers = proxy.list_peers().await?;
            if peers.is_empty() {
                println!("No peers discovered yet.");
            } else {
                for (id, name, dtype, addr, port, transport) in peers {
                    if transport == "ble_l2cap" {
                        println!("{id}  {name}  ({dtype})  BLE {addr} psm={port}  [{transport}]");
                    } else {
                        println!("{id}  {name}  ({dtype})  {addr}:{port}  [{transport}]");
                    }
                }
            }
        }
        Command::Scan { seconds } => {
            proxy.start_ble_scan(seconds).await?;
            println!("Started mouse-safe BLE scan for {}s", seconds.clamp(5, 30));
        }
        Command::StopScan => {
            proxy.stop_ble_scan().await?;
            println!("Stopped BLE scan");
        }
        Command::Transfers => {
            let transfers = proxy.list_transfers().await?;
            if transfers.is_empty() {
                println!("No transfers.");
            } else {
                for (id, dir, peer, pin, status, medium, done, total, files, text, err) in transfers
                {
                    let pct = if total > 0 {
                        (done as f64 / total as f64 * 100.0) as u32
                    } else {
                        0
                    };
                    println!(
                        "{id}  [{dir}] {peer}  status={status}  medium={medium}  pin={pin}  {done}/{total} ({pct}%)  files={files}"
                    );
                    if !text.is_empty() {
                        println!("  text: {text}");
                    }
                    if !err.is_empty() {
                        println!("  error: {err}");
                    }
                }
            }
        }
        Command::Send { peer_id, files } => {
            let abs: Vec<String> = files
                .into_iter()
                .map(|p| {
                    std::fs::canonicalize(&p)
                        .unwrap_or(p)
                        .to_string_lossy()
                        .to_string()
                })
                .collect();
            let tid = proxy.send_files(&peer_id, abs).await?;
            println!("Started outgoing transfer {tid}");
        }
        Command::SendText { peer_id, text } => {
            let tid = proxy.send_text(&peer_id, &text).await?;
            println!("Started outgoing text transfer {tid}");
        }
        Command::Trusted => {
            let list = proxy.list_trusted_devices().await?;
            if list.is_empty() {
                println!("No trusted devices configured.");
            } else {
                for dev in list {
                    println!("- {dev}");
                }
            }
        }
        Command::Trust { device_name } => {
            let added = proxy.add_trusted_device(&device_name).await?;
            println!(
                "{}",
                if added {
                    format!("Added '{device_name}' to trusted devices")
                } else {
                    format!("'{device_name}' is already trusted")
                }
            );
        }
        Command::Untrust { device_name } => {
            let removed = proxy.remove_trusted_device(&device_name).await?;
            println!(
                "{}",
                if removed {
                    format!("Removed '{device_name}' from trusted devices")
                } else {
                    format!("'{device_name}' was not in trusted devices")
                }
            );
        }
        Command::Accept { transfer_id } => {
            let ok = proxy.accept_transfer(&transfer_id).await?;
            println!("Accepted: {ok}");
        }
        Command::Reject { transfer_id } => {
            let ok = proxy.reject_transfer(&transfer_id).await?;
            println!("Rejected: {ok}");
        }
        Command::Cancel { transfer_id } => {
            let ok = proxy.cancel_transfer(&transfer_id).await?;
            println!("Cancelled: {ok}");
        }
        Command::Watch => {
            println!("Watching gshared events (Ctrl-C to exit)...");
            let mut peers_stream = proxy.receive_peers_changed().await?;
            let mut tx_stream = proxy.receive_transfer_updated().await?;
            loop {
                tokio::select! {
                    Some(_) = peers_stream.next() => {
                        let peers = proxy.list_peers().await.unwrap_or_default();
                        println!("[peers_changed] {} peer(s)", peers.len());
                        for (id, name, dtype, addr, port, transport) in peers {
                            println!("  - {id}: {name} ({dtype}) @ {addr}:{port} [{transport}]");
                        }
                    }
                    Some(sig) = tx_stream.next() => {
                        if let Ok(args) = sig.args() {
                            let tid = args.transfer_id;
                            let transfers = proxy.list_transfers().await.unwrap_or_default();
                            if let Some((_, dir, peer, pin, status, medium, done, total, files, _, err)) =
                                transfers.into_iter().find(|t| t.0 == tid)
                            {
                                println!(
                                    "[transfer] {tid} ({dir}) {peer} status={status} medium={medium} pin={pin} {done}/{total} files={files} err={err}"
                                );
                            }
                        }
                    }
                    _ = tokio::signal::ctrl_c() => break,
                }
            }
        }
    }

    Ok(())
}
