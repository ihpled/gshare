//! Interactive GNOME desktop notifications via `org.freedesktop.Notifications`.
//!
//! Allows the user to **Accept** or **Reject** incoming Quick Share transfers
//! (showing the 4-digit UKEY2 PIN) directly from the GNOME notification banner
//! even when the `gshare` window is closed, and notifies on completion with
//! quick actions (*Apri cartella* / *Copia testo*).

use std::collections::HashMap;
use std::path::PathBuf;
use std::process::Stdio;
use std::sync::Arc;

use futures_util::StreamExt;
use gshare_i18n::{
    Msg, fmt_files_and_more, fmt_notif_failed, fmt_notif_incoming_from, fmt_notif_received_from,
    fmt_notif_sent_to, fmt_notif_text_from, tr,
};
use tokio::io::AsyncWriteExt;
use tokio::process::Command;
use tracing::{debug, info, warn};
use zbus::zvariant::Value;
use zbus::{Connection, proxy};

use crate::state::{DaemonEvent, DaemonState, TransferDirection, TransferRecord, TransferStatus};

const APP_DESKTOP_ID: &str = "org.gshare.App";

#[proxy(
    interface = "org.freedesktop.Notifications",
    default_service = "org.freedesktop.Notifications",
    default_path = "/org/freedesktop/Notifications"
)]
trait DesktopNotifications {
    #[allow(clippy::too_many_arguments)]
    async fn notify(
        &self,
        app_name: &str,
        replaces_id: u32,
        app_icon: &str,
        summary: &str,
        body: &str,
        actions: &[&str],
        hints: HashMap<&str, Value<'_>>,
        expire_timeout: i32,
    ) -> zbus::Result<u32>;

    async fn close_notification(&self, id: u32) -> zbus::Result<()>;

    #[zbus(signal)]
    async fn action_invoked(&self, id: u32, action_key: String) -> zbus::Result<()>;

    #[zbus(signal)]
    async fn notification_closed(&self, id: u32, reason: u32) -> zbus::Result<()>;
}

#[derive(Debug, Clone)]
enum NotifTarget {
    Approval {
        transfer_id: String,
        peer_name: String,
    },
    CompletedFiles { folder: PathBuf },
    CompletedText { text: String },
}

pub fn spawn_notification_manager(conn: Connection, state: Arc<DaemonState>) {
    tokio::spawn(async move {
        if let Err(err) = run_notification_manager(conn, state).await {
            warn!(error = %err, "desktop notification manager exited");
        }
    });
}

async fn run_notification_manager(conn: Connection, state: Arc<DaemonState>) -> anyhow::Result<()> {
    let proxy = DesktopNotificationsProxy::new(&conn).await?;
    let mut actions_stream = proxy.receive_action_invoked().await?;
    let mut closed_stream = proxy.receive_notification_closed().await?;
    let mut events = state.events.subscribe();

    // notif_id -> action target
    let mut active_by_notif: HashMap<u32, NotifTarget> = HashMap::new();
    // transfer_id -> approval notif_id (so we auto-dismiss if handled in GUI)
    let mut approval_notif_by_tid: HashMap<String, u32> = HashMap::new();
    // transfer_id -> last status we already notified for (avoid duplicate popups)
    let mut last_notified_status: HashMap<String, TransferStatus> = HashMap::new();

    info!("interactive GNOME notifications active (org.freedesktop.Notifications)");

    loop {
        tokio::select! {
            ev = events.recv() => {
                match ev {
                    Ok(DaemonEvent::TransferUpdated(tid)) => {
                        let rec = state.transfers.read().await.get(&tid).cloned();
                        let Some(rec) = rec else { continue };
                        handle_transfer_update(
                            &proxy,
                            &state,
                            &rec,
                            &mut active_by_notif,
                            &mut approval_notif_by_tid,
                            &mut last_notified_status,
                        )
                        .await;
                    }
                    Err(tokio::sync::broadcast::error::RecvError::Closed) => break,
                    _ => {}
                }
            }
            Some(sig) = actions_stream.next() => {
                if let Ok(args) = sig.args() {
                    if let Some(target) = active_by_notif.remove(&args.id) {
                        handle_notification_action(&state, target, &args.action_key).await;
                    }
                }
            }
            Some(sig) = closed_stream.next() => {
                if let Ok(args) = sig.args() {
                    if let Some(NotifTarget::Approval { transfer_id, .. }) = active_by_notif.remove(&args.id) {
                        approval_notif_by_tid.remove(&transfer_id);
                    }
                }
            }
        }
    }

    Ok(())
}

async fn handle_transfer_update(
    proxy: &DesktopNotificationsProxy<'_>,
    state: &Arc<DaemonState>,
    rec: &TransferRecord,
    active_by_notif: &mut HashMap<u32, NotifTarget>,
    approval_notif_by_tid: &mut HashMap<String, u32>,
    last_notified_status: &mut HashMap<String, TransferStatus>,
) {
    // Auto-close any open approval banner once the transfer leaves AwaitingApproval
    if rec.status != TransferStatus::AwaitingApproval {
        if let Some(nid) = approval_notif_by_tid.remove(&rec.id) {
            active_by_notif.remove(&nid);
            let _ = proxy.close_notification(nid).await;
        }
    }

    if last_notified_status.get(&rec.id) == Some(&rec.status) {
        return;
    }

    match (rec.direction, rec.status) {
        (TransferDirection::Incoming, TransferStatus::AwaitingApproval) => {
            last_notified_status.insert(rec.id.clone(), rec.status);
            let files_str = summarize_files(rec);
            let summary = fmt_notif_incoming_from(&rec.peer_name);
            let body = format!(
                "{} ({})\nPIN: {}",
                files_str,
                format_bytes(rec.total_bytes),
                rec.pin
            );
            let mut hints = base_hints();
            hints.insert("category", Value::from("transfer"));
            hints.insert("urgency", Value::from(1u8));

            match proxy
                .notify(
                    "GShare",
                    0,
                    APP_DESKTOP_ID,
                    &summary,
                    &body,
                    &[
                        "accept",
                        tr(Msg::Accept),
                        "accept_always",
                        tr(Msg::AcceptAlways),
                        "reject",
                        tr(Msg::Reject),
                    ],
                    hints,
                    60_000,
                )
                .await
            {
                Ok(nid) => {
                    approval_notif_by_tid.insert(rec.id.clone(), nid);
                    active_by_notif.insert(
                        nid,
                        NotifTarget::Approval {
                            transfer_id: rec.id.clone(),
                            peer_name: rec.peer_name.clone(),
                        },
                    );
                    debug!(transfer_id = %rec.id, notif_id = nid, "posted incoming approval notification");
                }
                Err(err) => {
                    warn!(error = %err, "failed to send incoming approval notification");
                }
            }
        }
        (TransferDirection::Incoming, TransferStatus::Completed) => {
            last_notified_status.insert(rec.id.clone(), rec.status);
            let mut hints = base_hints();
            hints.insert("category", Value::from("transfer.complete"));

            if let Some(text) = &rec.text_content {
                let preview = truncate_preview(text, 140);
                let summary = fmt_notif_text_from(&rec.peer_name);
                if let Ok(nid) = proxy
                    .notify(
                        "GShare",
                        0,
                        APP_DESKTOP_ID,
                        &summary,
                        &preview,
                        &["copy_text", tr(Msg::CopyText)],
                        hints,
                        10_000,
                    )
                    .await
                {
                    active_by_notif.insert(nid, NotifTarget::CompletedText { text: text.clone() });
                }
            } else {
                let folder = state.config.read().await.download_dir.clone();
                let summary = fmt_notif_received_from(&rec.peer_name);
                let body = format!(
                    "{} ({})",
                    summarize_files(rec),
                    format_bytes(rec.total_bytes)
                );
                if let Ok(nid) = proxy
                    .notify(
                        "GShare",
                        0,
                        APP_DESKTOP_ID,
                        &summary,
                        &body,
                        &["open_folder", tr(Msg::OpenFolder)],
                        hints,
                        10_000,
                    )
                    .await
                {
                    active_by_notif.insert(nid, NotifTarget::CompletedFiles { folder });
                }
            }
        }
        (TransferDirection::Outgoing, TransferStatus::Completed) => {
            last_notified_status.insert(rec.id.clone(), rec.status);
            let mut hints = base_hints();
            hints.insert("category", Value::from("transfer.complete"));
            let summary = fmt_notif_sent_to(&rec.peer_name);
            let body = format!(
                "{} ({})",
                summarize_files(rec),
                format_bytes(rec.total_bytes)
            );
            let _ = proxy
                .notify("GShare", 0, APP_DESKTOP_ID, &summary, &body, &[], hints, 6_000)
                .await;
        }
        (_, TransferStatus::Failed) => {
            last_notified_status.insert(rec.id.clone(), rec.status);
            let mut hints = base_hints();
            hints.insert("category", Value::from("transfer.error"));
            let summary = fmt_notif_failed(&rec.peer_name);
            let body = rec
                .error
                .clone()
                .unwrap_or_else(|| tr(Msg::ConnectionError).to_string());
            let _ = proxy
                .notify("GShare", 0, APP_DESKTOP_ID, &summary, &body, &[], hints, 8_000)
                .await;
        }
        _ => {}
    }
}

async fn handle_notification_action(state: &Arc<DaemonState>, target: NotifTarget, action_key: &str) {
    match (target, action_key) {
        (NotifTarget::Approval { transfer_id, .. }, "accept") => {
            info!(transfer_id = %transfer_id, "user accepted transfer via GNOME notification");
            state.resolve_approval(&transfer_id, true).await;
        }
        (
            NotifTarget::Approval {
                transfer_id,
                peer_name,
            },
            "accept_always",
        ) => {
            info!(
                transfer_id = %transfer_id,
                peer = %peer_name,
                "user accepted and trusted device via GNOME notification"
            );
            {
                let mut cfg = state.config.write().await;
                if cfg.add_trusted_device(&peer_name) {
                    if let Err(err) = cfg.save() {
                        warn!(error = %err, "failed to save trusted_devices");
                    }
                    drop(cfg);
                    let _ = state.events.send(DaemonEvent::StatusChanged);
                }
            }
            state.resolve_approval(&transfer_id, true).await;
        }
        (NotifTarget::Approval { transfer_id, .. }, "reject") => {
            info!(transfer_id = %transfer_id, "user rejected transfer via GNOME notification");
            state.resolve_approval(&transfer_id, false).await;
        }
        (NotifTarget::CompletedFiles { folder }, "open_folder") => {
            debug!(folder = %folder.display(), "opening download folder from notification");
            let _ = Command::new("xdg-open")
                .arg(&folder)
                .stdin(Stdio::null())
                .stdout(Stdio::null())
                .stderr(Stdio::null())
                .spawn();
        }
        (NotifTarget::CompletedText { text }, "copy_text") => {
            debug!("copying received text to clipboard from notification");
            if let Ok(mut child) = Command::new("wl-copy")
                .stdin(Stdio::piped())
                .stdout(Stdio::null())
                .stderr(Stdio::null())
                .spawn()
            {
                if let Some(mut stdin) = child.stdin.take() {
                    let _ = stdin.write_all(text.as_bytes()).await;
                }
            }
        }
        _ => {}
    }
}

fn base_hints<'a>() -> HashMap<&'a str, Value<'a>> {
    let mut hints = HashMap::new();
    hints.insert("desktop-entry", Value::from(APP_DESKTOP_ID));
    hints
}

fn summarize_files(rec: &TransferRecord) -> String {
    if rec.files.is_empty() {
        return tr(Msg::FallbackFile).to_string();
    }
    if rec.files.len() == 1 {
        return rec.files[0].name.clone();
    }
    fmt_files_and_more(&rec.files[0].name, rec.files.len() - 1)
}

fn truncate_preview(text: &str, max_chars: usize) -> String {
    let mut out: String = text.chars().take(max_chars).collect();
    if text.chars().count() > max_chars {
        out.push('…');
    }
    out
}

fn format_bytes(bytes: u64) -> String {
    const KB: f64 = 1024.0;
    const MB: f64 = KB * 1024.0;
    const GB: f64 = MB * 1024.0;
    let b = bytes as f64;
    if b >= GB {
        format!("{:.2} GB", b / GB)
    } else if b >= MB {
        format!("{:.1} MB", b / MB)
    } else if b >= KB {
        format!("{:.1} KB", b / KB)
    } else {
        format!("{bytes} B")
    }
}
