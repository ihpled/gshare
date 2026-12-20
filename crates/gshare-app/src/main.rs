mod dbus_client;

use std::cell::RefCell;
use std::path::PathBuf;
use std::rc::Rc;

use gshare_i18n::{Msg, fmt_files_ready, fmt_from_peer, fmt_header_subtitle, tr};
use gtk4::gdk;
use gtk4::gio;
use gtk4::glib;
use gtk4::prelude::*;
use libadwaita as adw;
use libadwaita::prelude::*;
use tracing_subscriber::EnvFilter;

use crate::dbus_client::{
    DaemonSnapshot, DaemonStatus, PeerItem, TransferItem, UiCommand, spawn_backend_bridge,
};

const APP_ID: &str = "org.gshare.App";
const VISIBILITY_CODES: [&str; 3] = ["off", "everyone_10m", "everyone"];

#[derive(Clone)]
struct UiState {
    selected_files: Rc<RefCell<Vec<PathBuf>>>,
    text_to_send: Rc<RefCell<String>>,
    last_status: Rc<RefCell<Option<DaemonStatus>>>,
    last_peers: Rc<RefCell<Vec<PeerItem>>>,
    trusted_devices: Rc<RefCell<Vec<String>>>,
    syncing_visibility: Rc<RefCell<bool>>,
    cmd_tx: async_channel::Sender<UiCommand>,
}

#[derive(Clone)]
struct AppHandle {
    window: adw::ApplicationWindow,
    ui_state: UiState,
    files_list: gtk4::ListBox,
    clear_btn: gtk4::Button,
    peers_list: gtk4::ListBox,
    toast_overlay: adw::ToastOverlay,
}

fn main() -> glib::ExitCode {
    tracing_subscriber::fmt()
        .with_env_filter(
            EnvFilter::try_from_default_env().unwrap_or_else(|_| EnvFilter::new("info")),
        )
        .init();

    let app = adw::Application::builder()
        .application_id(APP_ID)
        .flags(gio::ApplicationFlags::HANDLES_OPEN)
        .build();

    let handle_slot: Rc<RefCell<Option<AppHandle>>> = Rc::new(RefCell::new(None));

    {
        let slot = handle_slot.clone();
        app.connect_activate(move |app| {
            let h = ensure_window(app, &slot);
            h.window.present();
        });
    }

    {
        let slot = handle_slot.clone();
        app.connect_open(move |app, files, _hint| {
            let h = ensure_window(app, &slot);
            let mut added = 0usize;
            {
                let mut selected = h.ui_state.selected_files.borrow_mut();
                for f in files {
                    if let Some(p) = f.path() {
                        if p.is_file() && !selected.contains(&p) {
                            selected.push(p);
                            added += 1;
                        }
                    }
                }
            }
            render_selected_files(&h.files_list, &h.clear_btn, &h.ui_state, &h.peers_list);
            let peers_snap = h.ui_state.last_peers.borrow().clone();
            render_peers(&h.peers_list, &peers_snap, &h.ui_state);
            if added > 0 {
                let msg = fmt_files_ready(added);
                h.toast_overlay.add_toast(adw::Toast::new(&msg));
            }
            h.window.present();
        });
    }

    app.run()
}

fn ensure_window(app: &adw::Application, slot: &Rc<RefCell<Option<AppHandle>>>) -> AppHandle {
    if let Some(existing) = slot.borrow().as_ref() {
        return existing.clone();
    }
    let handle = build_ui(app, slot.clone());
    *slot.borrow_mut() = Some(handle.clone());
    handle
}

fn build_ui(app: &adw::Application, slot: Rc<RefCell<Option<AppHandle>>>) -> AppHandle {
    let (cmd_tx, cmd_rx) = async_channel::unbounded::<UiCommand>();
    let (snap_tx, snap_rx) = async_channel::unbounded::<DaemonSnapshot>();
    spawn_backend_bridge(cmd_rx, snap_tx);

    let ui_state = UiState {
        selected_files: Rc::new(RefCell::new(Vec::new())),
        text_to_send: Rc::new(RefCell::new(String::new())),
        last_status: Rc::new(RefCell::new(None)),
        last_peers: Rc::new(RefCell::new(Vec::new())),
        trusted_devices: Rc::new(RefCell::new(Vec::new())),
        syncing_visibility: Rc::new(RefCell::new(false)),
        cmd_tx: cmd_tx.clone(),
    };

    // Header bar
    let window_title = adw::WindowTitle::new("GShare", tr(Msg::AppSubtitle));
    let visibility_labels = [tr(Msg::VisOff), tr(Msg::Vis10m), tr(Msg::VisAlways)];
    let visibility_dropdown = gtk4::DropDown::from_strings(&visibility_labels);
    visibility_dropdown.set_tooltip_text(Some(tr(Msg::VisTooltip)));

    let settings_btn = gtk4::Button::from_icon_name("preferences-system-symbolic");
    settings_btn.set_tooltip_text(Some(tr(Msg::Settings)));

    let header = adw::HeaderBar::builder()
        .title_widget(&window_title)
        .build();
    header.pack_start(&visibility_dropdown);
    header.pack_end(&settings_btn);

    // Daemon offline banner
    let daemon_banner = adw::Banner::new(tr(Msg::DaemonNotRunning));
    daemon_banner.set_button_label(Some(tr(Msg::StartService)));
    daemon_banner.set_revealed(false);
    {
        let tx = cmd_tx.clone();
        daemon_banner.connect_button_clicked(move |_| {
            let _ = tx.send_blocking(UiCommand::StartDaemon);
        });
    }

    // Toast overlay
    let toast_overlay = adw::ToastOverlay::new();

    // Main content page
    let page = adw::PreferencesPage::new();

    // 1. Incoming approval group (visible only when a transfer awaits approval)
    let incoming_group = adw::PreferencesGroup::builder()
        .title(tr(Msg::IncomingTitle))
        .description(tr(Msg::IncomingDesc))
        .visible(false)
        .build();
    let incoming_list = gtk4::ListBox::builder()
        .selection_mode(gtk4::SelectionMode::None)
        .css_classes(["boxed-list"])
        .build();
    incoming_group.add(&incoming_list);
    page.add(&incoming_group);

    // 2. Send files group (with drag & drop + file picker)
    let send_group = adw::PreferencesGroup::builder()
        .title(tr(Msg::FilesTitle))
        .description(tr(Msg::FilesDesc))
        .build();

    let pick_btn = gtk4::Button::builder()
        .label(tr(Msg::ChooseFiles))
        .css_classes(["suggested-action"])
        .build();
    let clear_btn = gtk4::Button::builder()
        .label(tr(Msg::Clear))
        .sensitive(false)
        .build();
    let send_header_box = gtk4::Box::new(gtk4::Orientation::Horizontal, 6);
    send_header_box.append(&clear_btn);
    send_header_box.append(&pick_btn);
    send_group.set_header_suffix(Some(&send_header_box));

    let files_list = gtk4::ListBox::builder()
        .selection_mode(gtk4::SelectionMode::None)
        .css_classes(["boxed-list"])
        .build();
    send_group.add(&files_list);
    page.add(&send_group);

    // 2b. Send text or clipboard group
    let text_group = adw::PreferencesGroup::builder()
        .title(tr(Msg::TextTitle))
        .description(tr(Msg::TextDesc))
        .build();
    let text_entry = adw::EntryRow::builder()
        .title(tr(Msg::TextPlaceholder))
        .build();
    let paste_btn = gtk4::Button::builder()
        .icon_name("edit-paste-symbolic")
        .valign(gtk4::Align::Center)
        .css_classes(["flat"])
        .tooltip_text(tr(Msg::PasteClipboard))
        .build();
    let clear_text_btn = gtk4::Button::builder()
        .icon_name("edit-clear-symbolic")
        .valign(gtk4::Align::Center)
        .css_classes(["flat"])
        .tooltip_text(tr(Msg::ClearText))
        .visible(false)
        .build();
    text_entry.add_suffix(&clear_text_btn);
    text_entry.add_suffix(&paste_btn);
    text_group.add(&text_entry);
    page.add(&text_group);

    // 3. Nearby peers group
    let peers_group = adw::PreferencesGroup::builder()
        .title(tr(Msg::PeersTitle))
        .description(tr(Msg::PeersDesc))
        .build();
    let ble_scan_spinner = gtk4::Spinner::builder()
        .valign(gtk4::Align::Center)
        .visible(false)
        .build();
    let ble_scan_btn = gtk4::Button::builder()
        .label(tr(Msg::ScanBluetooth))
        .tooltip_text(tr(Msg::ScanBluetoothTooltip))
        .build();
    let peers_header_box = gtk4::Box::new(gtk4::Orientation::Horizontal, 6);
    peers_header_box.append(&ble_scan_spinner);
    peers_header_box.append(&ble_scan_btn);
    peers_group.set_header_suffix(Some(&peers_header_box));

    let peers_list = gtk4::ListBox::builder()
        .selection_mode(gtk4::SelectionMode::None)
        .css_classes(["boxed-list"])
        .build();
    peers_group.add(&peers_list);
    page.add(&peers_group);

    // 4. Transfers history / progress group
    let transfers_group = adw::PreferencesGroup::builder()
        .title(tr(Msg::TransfersTitle))
        .build();
    let transfers_list = gtk4::ListBox::builder()
        .selection_mode(gtk4::SelectionMode::None)
        .css_classes(["boxed-list"])
        .build();
    transfers_group.add(&transfers_list);
    page.add(&transfers_group);

    let scrolled = gtk4::ScrolledWindow::builder()
        .hscrollbar_policy(gtk4::PolicyType::Never)
        .vexpand(true)
        .child(&page)
        .build();

    let root_box = gtk4::Box::new(gtk4::Orientation::Vertical, 0);
    root_box.append(&daemon_banner);
    root_box.append(&scrolled);
    toast_overlay.set_child(Some(&root_box));

    let toolbar_view = adw::ToolbarView::new();
    toolbar_view.add_top_bar(&header);
    toolbar_view.set_content(Some(&toast_overlay));

    let window = adw::ApplicationWindow::builder()
        .application(app)
        .title("GShare")
        .default_width(640)
        .default_height(740)
        .content(&toolbar_view)
        .build();

    // Render initial empty files list
    render_selected_files(&files_list, &clear_btn, &ui_state, &peers_list);

    // Text / clipboard entry handlers
    {
        let state = ui_state.clone();
        let peers_list_c = peers_list.clone();
        let clear_text_c = clear_text_btn.clone();
        text_entry.connect_changed(move |entry| {
            let txt = entry.text().to_string();
            clear_text_c.set_visible(!txt.trim().is_empty());
            *state.text_to_send.borrow_mut() = txt;
            let peers = state.last_peers.borrow().clone();
            render_peers(&peers_list_c, &peers, &state);
        });
    }
    {
        let entry_c = text_entry.clone();
        clear_text_btn.connect_clicked(move |_| {
            entry_c.set_text("");
        });
    }
    {
        let entry_c = text_entry.clone();
        let win_weak = window.downgrade();
        let toast_c = toast_overlay.clone();
        paste_btn.connect_clicked(move |_| {
            let Some(win) = win_weak.upgrade() else {
                return;
            };
            let clipboard = WidgetExt::display(&win).clipboard();
            let entry2 = entry_c.clone();
            let toast2 = toast_c.clone();
            clipboard.read_text_async(gio::Cancellable::NONE, move |res| match res {
                Ok(Some(text)) if !text.trim().is_empty() => {
                    entry2.set_text(&text);
                }
                _ => {
                    toast2.add_toast(adw::Toast::new(tr(Msg::ClipboardEmpty)));
                }
            });
        });
    }

    // Visibility dropdown change handler
    {
        let state = ui_state.clone();
        visibility_dropdown.connect_selected_notify(move |dd| {
            if *state.syncing_visibility.borrow() {
                return;
            }
            let idx = dd.selected() as usize;
            if let Some(code) = VISIBILITY_CODES.get(idx) {
                let _ = state
                    .cmd_tx
                    .send_blocking(UiCommand::SetVisibility((*code).to_string()));
            }
        });
    }

    // On-demand mouse-safe BLE scan button
    {
        let state = ui_state.clone();
        ble_scan_btn.connect_clicked(move |_| {
            let is_scanning = state
                .last_status
                .borrow()
                .as_ref()
                .map(|s| s.ble_scanning)
                .unwrap_or(false);
            if is_scanning {
                let _ = state.cmd_tx.send_blocking(UiCommand::StopBleScan);
            } else {
                let _ = state.cmd_tx.send_blocking(UiCommand::StartBleScan(15));
            }
        });
    }

    // Settings dialog
    {
        let state = ui_state.clone();
        let win_weak = window.downgrade();
        settings_btn.connect_clicked(move |_| {
            if let Some(win) = win_weak.upgrade() {
                open_settings_dialog(&win, &state);
            }
        });
    }

    // File chooser
    {
        let state = ui_state.clone();
        let files_list_c = files_list.clone();
        let clear_btn_c = clear_btn.clone();
        let peers_list_c = peers_list.clone();
        let win_weak = window.downgrade();
        pick_btn.connect_clicked(move |_| {
            let Some(win) = win_weak.upgrade() else {
                return;
            };
            let dialog = gtk4::FileDialog::builder()
                .title(tr(Msg::SelectFilesDialogTitle))
                .build();
            let state2 = state.clone();
            let fl = files_list_c.clone();
            let cb = clear_btn_c.clone();
            let pl = peers_list_c.clone();
            dialog.open_multiple(Some(&win), gio::Cancellable::NONE, move |res| {
                if let Ok(list_model) = res {
                    let mut paths = state2.selected_files.borrow_mut();
                    for i in 0..list_model.n_items() {
                        if let Some(obj) = list_model.item(i) {
                            if let Ok(file) = obj.downcast::<gio::File>() {
                                if let Some(p) = file.path() {
                                    if !paths.contains(&p) {
                                        paths.push(p);
                                    }
                                }
                            }
                        }
                    }
                    drop(paths);
                    render_selected_files(&fl, &cb, &state2, &pl);
                    let peers = state2.last_peers.borrow().clone();
                    render_peers(&pl, &peers, &state2);
                }
            });
        });
    }

    // Clear selected files
    {
        let state = ui_state.clone();
        let files_list_c = files_list.clone();
        let clear_btn_c = clear_btn.clone();
        let peers_list_c = peers_list.clone();
        clear_btn.connect_clicked(move |_| {
            state.selected_files.borrow_mut().clear();
            render_selected_files(&files_list_c, &clear_btn_c, &state, &peers_list_c);
            let peers = state.last_peers.borrow().clone();
            render_peers(&peers_list_c, &peers, &state);
        });
    }

    // Drag & Drop support on the whole window
    let drop_target = gtk4::DropTarget::new(gdk::FileList::static_type(), gdk::DragAction::COPY);
    {
        let state = ui_state.clone();
        let files_list_c = files_list.clone();
        let clear_btn_c = clear_btn.clone();
        let peers_list_c = peers_list.clone();
        drop_target.connect_drop(move |_, value, _, _| {
            if let Ok(file_list) = value.get::<gdk::FileList>() {
                let mut added = false;
                {
                    let mut paths = state.selected_files.borrow_mut();
                    for f in file_list.files() {
                        if let Some(p) = f.path() {
                            if p.is_file() && !paths.contains(&p) {
                                paths.push(p);
                                added = true;
                            }
                        }
                    }
                }
                if added {
                    render_selected_files(&files_list_c, &clear_btn_c, &state, &peers_list_c);
                    let peers = state.last_peers.borrow().clone();
                    render_peers(&peers_list_c, &peers, &state);
                }
                return added;
            }
            false
        });
    }
    window.add_controller(drop_target);

    // Subscribe to backend snapshots on the GTK main loop
    {
        let state = ui_state.clone();
        let win_weak = window.downgrade();
        let toast_overlay_c = toast_overlay.clone();
        let peers_list_c = peers_list.clone();
        glib::spawn_future_local(async move {
            while let Ok(snap) = snap_rx.recv().await {
                if let Some(notice) = &snap.notice {
                    toast_overlay_c.add_toast(adw::Toast::new(notice));
                }

                daemon_banner.set_revealed(!snap.connected);
                visibility_dropdown.set_sensitive(snap.connected);
                settings_btn.set_sensitive(snap.connected);
                ble_scan_btn.set_sensitive(snap.connected);

                if let Some(status) = &snap.status {
                    *state.last_status.borrow_mut() = Some(status.clone());
                    let radio = if status.ble_active {
                        "BLE + LAN"
                    } else if status.visibility == "off" {
                        tr(Msg::VisOff)
                    } else {
                        tr(Msg::RadioLanOnly)
                    };
                    window_title.set_subtitle(&fmt_header_subtitle(
                        &status.device_name,
                        status.listen_port,
                        radio,
                    ));
                    ble_scan_spinner.set_visible(status.ble_scanning);
                    ble_scan_spinner.set_spinning(status.ble_scanning);
                    ble_scan_btn.set_label(if status.ble_scanning {
                        tr(Msg::StopScan)
                    } else {
                        tr(Msg::ScanBluetooth)
                    });
                    let pos = VISIBILITY_CODES
                        .iter()
                        .position(|&c| c == status.visibility)
                        .unwrap_or(0);
                    *state.syncing_visibility.borrow_mut() = true;
                    visibility_dropdown.set_selected(pos as u32);
                    *state.syncing_visibility.borrow_mut() = false;
                } else {
                    window_title.set_subtitle(tr(Msg::ServiceDisconnected));
                    ble_scan_spinner.set_visible(false);
                    ble_scan_spinner.set_spinning(false);
                    ble_scan_btn.set_label(tr(Msg::ScanBluetooth));
                }

                *state.trusted_devices.borrow_mut() = snap.trusted_devices.clone();
                *state.last_peers.borrow_mut() = snap.peers.clone();

                render_incoming_requests(&incoming_group, &incoming_list, &snap.transfers, &state);
                render_peers(&peers_list_c, &snap.peers, &state);
                render_transfers(
                    &transfers_list,
                    &snap.transfers,
                    &state,
                    win_weak.upgrade().as_ref(),
                );
            }
        });
    }

    {
        let slot_close = slot;
        window.connect_close_request(move |_| {
            *slot_close.borrow_mut() = None;
            glib::Propagation::Proceed
        });
    }

    AppHandle {
        window,
        ui_state,
        files_list,
        clear_btn,
        peers_list,
        toast_overlay,
    }
}

fn render_selected_files(
    list: &gtk4::ListBox,
    clear_btn: &gtk4::Button,
    state: &UiState,
    peers_list: &gtk4::ListBox,
) {
    clear_listbox(list);
    let files = state.selected_files.borrow();
    clear_btn.set_sensitive(!files.is_empty());

    if files.is_empty() {
        let row = adw::ActionRow::builder()
            .title(tr(Msg::NoFilesSelected))
            .subtitle(tr(Msg::NoFilesSubtitle))
            .build();
        row.add_prefix(&gtk4::Image::from_icon_name("document-send-symbolic"));
        list.append(&row);
        return;
    }

    for path in files.iter() {
        let name = path
            .file_name()
            .and_then(|n| n.to_str())
            .unwrap_or("file");
        let size_str = std::fs::metadata(path)
            .map(|m| format_bytes(m.len()))
            .unwrap_or_else(|_| "?".to_string());
        let row = adw::ActionRow::builder()
            .title(name)
            .subtitle(&size_str)
            .build();
        row.add_prefix(&gtk4::Image::from_icon_name("text-x-generic-symbolic"));

        let remove_btn = gtk4::Button::builder()
            .icon_name("user-trash-symbolic")
            .valign(gtk4::Align::Center)
            .css_classes(["flat"])
            .tooltip_text(tr(Msg::Remove))
            .build();
        let path_clone = path.clone();
        let state_clone = state.clone();
        let list_clone = list.clone();
        let clear_clone = clear_btn.clone();
        let peers_clone = peers_list.clone();
        remove_btn.connect_clicked(move |_| {
            state_clone
                .selected_files
                .borrow_mut()
                .retain(|p| p != &path_clone);
            render_selected_files(&list_clone, &clear_clone, &state_clone, &peers_clone);
            let peers = state_clone.last_peers.borrow().clone();
            render_peers(&peers_clone, &peers, &state_clone);
        });
        row.add_suffix(&remove_btn);
        list.append(&row);
    }
}

fn render_incoming_requests(
    group: &adw::PreferencesGroup,
    list: &gtk4::ListBox,
    transfers: &[TransferItem],
    state: &UiState,
) {
    clear_listbox(list);
    let pending: Vec<&TransferItem> = transfers
        .iter()
        .filter(|t| t.direction == "incoming" && t.status == "awaiting_approval")
        .collect();

    group.set_visible(!pending.is_empty());
    for t in pending {
        let subtitle = format!(
            "{} ({}) — PIN: {}",
            t.files_summary,
            format_bytes(t.total_bytes),
            t.pin
        );
        let row = adw::ActionRow::builder()
            .title(fmt_from_peer(&t.peer_name))
            .subtitle(&subtitle)
            .build();
        row.add_prefix(&gtk4::Image::from_icon_name("folder-download-symbolic"));

        let pin_label = gtk4::Label::builder()
            .label(&t.pin)
            .css_classes(["title-2", "numeric"])
            .margin_end(8)
            .build();

        let reject_btn = gtk4::Button::builder()
            .label(tr(Msg::Reject))
            .valign(gtk4::Align::Center)
            .css_classes(["destructive-action"])
            .build();
        let trust_btn = gtk4::Button::builder()
            .label(tr(Msg::AcceptAlways))
            .valign(gtk4::Align::Center)
            .tooltip_text(tr(Msg::AcceptAlwaysTooltip))
            .build();
        let accept_btn = gtk4::Button::builder()
            .label(tr(Msg::Accept))
            .valign(gtk4::Align::Center)
            .css_classes(["suggested-action"])
            .build();

        let tid_rej = t.id.clone();
        let tx_rej = state.cmd_tx.clone();
        reject_btn.connect_clicked(move |_| {
            let _ = tx_rej.send_blocking(UiCommand::RejectTransfer(tid_rej.clone()));
        });

        let tid_trust = t.id.clone();
        let tx_trust = state.cmd_tx.clone();
        trust_btn.connect_clicked(move |_| {
            let _ = tx_trust.send_blocking(UiCommand::AcceptAndTrustTransfer(tid_trust.clone()));
        });

        let tid_acc = t.id.clone();
        let tx_acc = state.cmd_tx.clone();
        accept_btn.connect_clicked(move |_| {
            let _ = tx_acc.send_blocking(UiCommand::AcceptTransfer(tid_acc.clone()));
        });

        let actions = gtk4::Box::new(gtk4::Orientation::Horizontal, 6);
        actions.set_valign(gtk4::Align::Center);
        actions.append(&pin_label);
        actions.append(&reject_btn);
        actions.append(&trust_btn);
        actions.append(&accept_btn);
        row.add_suffix(&actions);
        list.append(&row);
    }
}

fn render_peers(list: &gtk4::ListBox, peers: &[PeerItem], state: &UiState) {
    clear_listbox(list);
    let has_files = !state.selected_files.borrow().is_empty();
    let has_text = !state.text_to_send.borrow().trim().is_empty();

    if peers.is_empty() {
        let row = adw::ActionRow::builder()
            .title(tr(Msg::NoPeersTitle))
            .subtitle(tr(Msg::NoPeersSubtitle))
            .build();
        row.add_prefix(&gtk4::Image::from_icon_name("network-wireless-symbolic"));
        list.append(&row);
        return;
    }

    for peer in peers {
        let icon = match peer.device_type.as_str() {
            "phone" => "phone-symbolic",
            "tablet" => "tablet-symbolic",
            "laptop" => "computer-symbolic",
            _ => "network-workgroup-symbolic",
        };
        let peer_subtitle = if peer.transport == "ble_l2cap" {
            format!("Bluetooth BLE ({} · PSM {})", peer.ip, peer.port)
        } else {
            format!("Wi-Fi LAN ({}:{})", peer.ip, peer.port)
        };
        let row = adw::ActionRow::builder()
            .title(&peer.name)
            .subtitle(peer_subtitle)
            .build();
        row.add_prefix(&gtk4::Image::from_icon_name(icon));

        let actions = gtk4::Box::new(gtk4::Orientation::Horizontal, 6);
        actions.set_valign(gtk4::Align::Center);

        if has_text {
            let send_text_btn = gtk4::Button::builder()
                .label(if has_files {
                    tr(Msg::ShortText)
                } else {
                    tr(Msg::SendText)
                })
                .valign(gtk4::Align::Center)
                .build();
            if !has_files {
                send_text_btn.add_css_class("suggested-action");
            }
            let peer_id = peer.id.clone();
            let st = state.clone();
            send_text_btn.connect_clicked(move |_| {
                let text = st.text_to_send.borrow().clone();
                if !text.trim().is_empty() {
                    let _ = st.cmd_tx.send_blocking(UiCommand::SendText {
                        peer_id: peer_id.clone(),
                        text,
                    });
                }
            });
            actions.append(&send_text_btn);
        }

        if has_files || !has_text {
            let send_btn = gtk4::Button::builder()
                .label(if has_text {
                    tr(Msg::ShortFiles)
                } else {
                    tr(Msg::Send)
                })
                .valign(gtk4::Align::Center)
                .sensitive(has_files)
                .css_classes(["suggested-action"])
                .build();

            let peer_id = peer.id.clone();
            let st = state.clone();
            send_btn.connect_clicked(move |_| {
                let paths = st.selected_files.borrow().clone();
                if !paths.is_empty() {
                    let _ = st.cmd_tx.send_blocking(UiCommand::SendFiles {
                        peer_id: peer_id.clone(),
                        paths,
                    });
                }
            });
            actions.append(&send_btn);
        }

        row.add_suffix(&actions);
        list.append(&row);
    }
}

fn render_transfers(
    list: &gtk4::ListBox,
    transfers: &[TransferItem],
    state: &UiState,
    window: Option<&adw::ApplicationWindow>,
) {
    clear_listbox(list);
    if transfers.is_empty() {
        let row = adw::ActionRow::builder()
            .title(tr(Msg::NoTransfers))
            .build();
        row.add_prefix(&gtk4::Image::from_icon_name("org.gshare.App-symbolic"));
        list.append(&row);
        return;
    }

    for t in transfers {
        let arrow = if t.direction == "incoming" {
            "↓"
        } else {
            "↑"
        };
        let status_label = match t.status.as_str() {
            "connecting" => tr(Msg::StatusConnecting),
            "awaiting_approval" => tr(Msg::StatusAwaitingApproval),
            "transferring" => tr(Msg::StatusTransferring),
            "completed" => tr(Msg::StatusCompleted),
            "rejected" => tr(Msg::StatusRejected),
            "cancelled" => tr(Msg::StatusCancelled),
            "failed" => tr(Msg::StatusFailed),
            other => other,
        };

        let medium_label = format_medium(&t.medium);
        let mut subtitle = format!("{status_label} · {medium_label} · {}", t.files_summary);
        if !t.pin.is_empty() && t.status == "awaiting_approval" {
            subtitle.push_str(&format!(" · PIN {}", t.pin));
        }
        if t.total_bytes > 0 && (t.status == "transferring" || t.status == "completed") {
            subtitle.push_str(&format!(
                " ({} / {})",
                format_bytes(t.bytes_transferred),
                format_bytes(t.total_bytes)
            ));
        }
        if !t.error.is_empty() {
            subtitle.push_str(&format!(" — {}", t.error));
        }

        let row = adw::ActionRow::builder()
            .title(format!("{arrow} {}", t.peer_name))
            .subtitle(&subtitle)
            .build();

        if t.status == "transferring" {
            let pb = gtk4::ProgressBar::new();
            let frac = if t.total_bytes > 0 {
                (t.bytes_transferred as f64 / t.total_bytes as f64).clamp(0.0, 1.0)
            } else {
                0.0
            };
            pb.set_fraction(frac);
            pb.set_valign(gtk4::Align::Center);
            pb.set_width_request(110);
            row.add_suffix(&pb);
        }

        if matches!(
            t.status.as_str(),
            "connecting" | "awaiting_approval" | "transferring"
        ) {
            let cancel_btn = gtk4::Button::builder()
                .icon_name("process-stop-symbolic")
                .valign(gtk4::Align::Center)
                .css_classes(["flat"])
                .tooltip_text(tr(Msg::Cancel))
                .build();
            let tid = t.id.clone();
            let tx = state.cmd_tx.clone();
            cancel_btn.connect_clicked(move |_| {
                let _ = tx.send_blocking(UiCommand::CancelTransfer(tid.clone()));
            });
            row.add_suffix(&cancel_btn);
        } else if t.status == "completed" && t.direction == "incoming" {
            if !t.text_content.is_empty() {
                let copy_btn = gtk4::Button::builder()
                    .label(tr(Msg::CopyText))
                    .valign(gtk4::Align::Center)
                    .build();
                let text = t.text_content.clone();
                if let Some(win) = window {
                    let display = WidgetExt::display(win);
                    copy_btn.connect_clicked(move |_| {
                        display.clipboard().set_text(&text);
                    });
                }
                row.add_suffix(&copy_btn);
            } else if let Some(st) = state.last_status.borrow().clone() {
                let open_btn = gtk4::Button::builder()
                    .icon_name("folder-open-symbolic")
                    .valign(gtk4::Align::Center)
                    .css_classes(["flat"])
                    .tooltip_text(tr(Msg::OpenDownloadFolder))
                    .build();
                let dir = st.download_dir;
                let win_opt = window.cloned();
                open_btn.connect_clicked(move |_| {
                    let file = gio::File::for_path(&dir);
                    let launcher = gtk4::FileLauncher::new(Some(&file));
                    launcher.launch(win_opt.as_ref(), gio::Cancellable::NONE, |_| {});
                });
                row.add_suffix(&open_btn);
            }
        }

        list.append(&row);
    }
}

fn open_settings_dialog(parent: &adw::ApplicationWindow, state: &UiState) {
    let dialog = adw::PreferencesDialog::builder()
        .title(tr(Msg::SettingsTitle))
        .build();
    let page = adw::PreferencesPage::new();
    let group = adw::PreferencesGroup::builder()
        .title(tr(Msg::General))
        .build();

    let current = state.last_status.borrow().clone();
    let name_row = adw::EntryRow::builder()
        .title(tr(Msg::DeviceName))
        .show_apply_button(true)
        .text(
            current
                .as_ref()
                .map(|s| s.device_name.as_str())
                .unwrap_or("GNOME PC"),
        )
        .build();
    {
        let tx = state.cmd_tx.clone();
        name_row.connect_apply(move |entry| {
            let text = entry.text().to_string();
            let _ = tx.send_blocking(UiCommand::SetDeviceName(text));
        });
    }
    group.add(&name_row);

    let dir_row = adw::ActionRow::builder()
        .title(tr(Msg::DownloadFolder))
        .subtitle(
            current
                .as_ref()
                .map(|s| s.download_dir.as_str())
                .unwrap_or("~/Downloads"),
        )
        .build();
    let choose_dir_btn = gtk4::Button::builder()
        .label(tr(Msg::Change))
        .valign(gtk4::Align::Center)
        .build();
    {
        let tx = state.cmd_tx.clone();
        let dir_row_c = dir_row.clone();
        let win_weak = parent.downgrade();
        choose_dir_btn.connect_clicked(move |_| {
            let Some(win) = win_weak.upgrade() else {
                return;
            };
            let fd = gtk4::FileDialog::builder()
                .title(tr(Msg::SelectDownloadFolderTitle))
                .build();
            let tx2 = tx.clone();
            let row2 = dir_row_c.clone();
            fd.select_folder(Some(&win), gio::Cancellable::NONE, move |res| {
                if let Ok(folder) = res {
                    if let Some(p) = folder.path() {
                        let s = p.to_string_lossy().to_string();
                        row2.set_subtitle(&s);
                        let _ = tx2.send_blocking(UiCommand::SetDownloadDir(s));
                    }
                }
            });
        });
    }
    dir_row.add_suffix(&choose_dir_btn);
    group.add(&dir_row);

    page.add(&group);

    // Trusted devices group (auto-accept incoming transfers without PIN prompt)
    let trusted_group = adw::PreferencesGroup::builder()
        .title(tr(Msg::TrustedDevices))
        .description(tr(Msg::TrustedDevicesDesc))
        .build();

    let trusted_list = gtk4::ListBox::builder()
        .selection_mode(gtk4::SelectionMode::None)
        .css_classes(["boxed-list"])
        .build();
    render_trusted_devices_list(&trusted_list, state);

    let add_trusted_row = adw::EntryRow::builder()
        .title(tr(Msg::AddDeviceNamePlaceholder))
        .show_apply_button(true)
        .build();
    {
        let st = state.clone();
        let list_c = trusted_list.clone();
        add_trusted_row.connect_apply(move |entry| {
            let text = entry.text().trim().to_string();
            if !text.is_empty() {
                entry.set_text("");
                {
                    let mut devs = st.trusted_devices.borrow_mut();
                    if !devs.iter().any(|d| d.eq_ignore_ascii_case(&text)) {
                        devs.push(text.clone());
                        devs.sort_by_key(|s| s.to_lowercase());
                    }
                }
                let _ = st.cmd_tx.send_blocking(UiCommand::AddTrustedDevice(text));
                render_trusted_devices_list(&list_c, &st);
            }
        });
    }

    trusted_group.add(&add_trusted_row);
    trusted_group.add(&trusted_list);
    page.add(&trusted_group);

    dialog.add(&page);
    dialog.present(Some(parent));
}

fn render_trusted_devices_list(list: &gtk4::ListBox, state: &UiState) {
    clear_listbox(list);
    let devices = state.trusted_devices.borrow().clone();
    if devices.is_empty() {
        let row = adw::ActionRow::builder()
            .title(tr(Msg::NoTrustedDevices))
            .subtitle(tr(Msg::NoTrustedDevicesDesc))
            .build();
        row.add_prefix(&gtk4::Image::from_icon_name("security-high-symbolic"));
        list.append(&row);
        return;
    }

    for dev in devices {
        let row = adw::ActionRow::builder()
            .title(&dev)
            .subtitle(tr(Msg::AutoAcceptActive))
            .build();
        row.add_prefix(&gtk4::Image::from_icon_name("phone-symbolic"));

        let del_btn = gtk4::Button::builder()
            .icon_name("user-trash-symbolic")
            .valign(gtk4::Align::Center)
            .css_classes(["flat"])
            .tooltip_text(tr(Msg::RemoveTrustedTooltip))
            .build();
        let dev_c = dev.clone();
        let st = state.clone();
        let list_c = list.clone();
        del_btn.connect_clicked(move |_| {
            st.trusted_devices
                .borrow_mut()
                .retain(|d| !d.eq_ignore_ascii_case(&dev_c));
            let _ = st
                .cmd_tx
                .send_blocking(UiCommand::RemoveTrustedDevice(dev_c.clone()));
            render_trusted_devices_list(&list_c, &st);
        });
        row.add_suffix(&del_btn);
        list.append(&row);
    }
}

fn clear_listbox(list: &gtk4::ListBox) {
    while let Some(child) = list.first_child() {
        list.remove(&child);
    }
}

fn format_medium(medium: &str) -> &str {
    match medium {
        "wifi_lan" => "Wi-Fi LAN",
        "ble_l2cap" => "Bluetooth BLE",
        "ble_l2cap -> wifi_lan" => "BLE → Wi-Fi LAN",
        "ble_l2cap -> wifi_hotspot" => tr(Msg::MediumBleToHotspot),
        "ble_l2cap -> wifi_direct" => "BLE → Wi-Fi Direct",
        "wifi_lan -> wifi_hotspot" => tr(Msg::MediumHotspot),
        other if !other.is_empty() => other,
        _ => "Quick Share",
    }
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
