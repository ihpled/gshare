//! Mouse-Safe BlueZ BLE Advertiser (`0xFEF3` Quick Share receiver),
//! bounded on-demand LE scanner (`StartBleScan` / `StopBleScan`), and
//! `systemd-logind` `PrepareForSleep` power-management hook.
//!
//! Design invariants to protect Bluetooth peripherals (e.g. Logitech MX Anywhere 3S):
//! 1. NEVER calls `org.bluez.Adapter1.StartDiscovery()` in background.
//! 2. Receiver advertising uses pure `LEAdvertisingManager1.RegisterAdvertisement`.
//! 3. On-demand LE discovery ONLY runs when explicitly requested by the user, uses
//!    `Transport="le"`, is strictly time-bounded (max 30s), and stops immediately
//!    on completion, before dialing, or on `PrepareForSleep(true)`.
//! 4. Immediately unregisters all advertisements & stops any scan on `PrepareForSleep(true)`.
//! 5. Waits a 4-second grace period after `PrepareForSleep(false)` so BLE mice/keyboards
//!    reconnect first before Quick Share advertising resumes.

use std::collections::HashMap;
use std::sync::Arc;
use std::time::Duration;

use anyhow::{Context, Result};
use futures_util::StreamExt;
use gshare_proto::{
    QUICK_SHARE_BLE_UUID, build_receiver_header, build_receiver_service_data,
    parse_receiver_service_data,
};
use rand::RngCore;
use tokio::sync::{Notify, RwLock};
use tracing::{debug, info, warn};
use zbus::zvariant::{ObjectPath, OwnedObjectPath, OwnedValue, Value};
use zbus::{Connection, MatchRule, MessageStream, interface, proxy};

use crate::l2cap::L2capServer;
use crate::state::{DaemonEvent, DaemonState, PeerInfo};

const ADV_PATH_FULL: &str = "/org/gshare/BleAdv/Full";
const ADV_PATH_HEADER: &str = "/org/gshare/BleAdv/Header";

/// Grace period after waking from suspend so BLE mice/keyboards reconnect undisturbed.
const MOUSE_WAKE_GRACE: Duration = Duration::from_secs(4);
/// Short pause between unregister and re-register to avoid racing bluetoothd.
const CYCLE_GRACE: Duration = Duration::from_millis(400);
/// Periodic health check of `ActiveInstances` and stale BLE peer expiry.
const WATCHDOG_INTERVAL: Duration = Duration::from_secs(30);
/// Maximum allowed duration for a single on-demand LE discovery burst.
const MAX_BLE_SCAN_SECS: u32 = 30;
/// Expire BLE-only peers after this many seconds without being seen again.
const BLE_PEER_TTL_SECS: u64 = 90;

#[proxy(interface = "org.bluez.Adapter1", default_service = "org.bluez")]
trait BluezAdapter {
    #[zbus(property)]
    fn address(&self) -> zbus::Result<String>;

    async fn set_discovery_filter(&self, properties: HashMap<&str, Value<'_>>) -> zbus::Result<()>;

    async fn start_discovery(&self) -> zbus::Result<()>;

    async fn stop_discovery(&self) -> zbus::Result<()>;
}

#[proxy(
    interface = "org.bluez.LEAdvertisingManager1",
    default_service = "org.bluez"
)]
trait LEAdvertisingManager {
    async fn register_advertisement(
        &self,
        advertisement: &ObjectPath<'_>,
        options: HashMap<&str, Value<'_>>,
    ) -> zbus::Result<()>;

    async fn unregister_advertisement(&self, service: &ObjectPath<'_>) -> zbus::Result<()>;

    #[zbus(property)]
    fn active_instances(&self) -> zbus::Result<u8>;
}

#[proxy(
    interface = "org.freedesktop.login1.Manager",
    default_service = "org.freedesktop.login1",
    default_path = "/org/freedesktop/login1"
)]
trait Login1Manager {
    #[zbus(signal)]
    async fn prepare_for_sleep(&self, start: bool) -> zbus::Result<()>;
}

struct BleAdvertisementObj {
    service_data: Vec<u8>,
    released: Arc<Notify>,
}

#[interface(name = "org.bluez.LEAdvertisement1")]
impl BleAdvertisementObj {
    async fn release(&self) {
        debug!("BlueZ released LEAdvertisement1");
        self.released.notify_one();
    }

    #[zbus(property)]
    async fn r#type(&self) -> &str {
        "peripheral"
    }

    #[zbus(property)]
    async fn service_data(&self) -> HashMap<String, OwnedValue> {
        let mut map = HashMap::new();
        if let Ok(val) = OwnedValue::try_from(Value::from(self.service_data.clone())) {
            map.insert(QUICK_SHARE_BLE_UUID.to_string(), val);
        }
        map
    }

    #[zbus(property)]
    async fn discoverable(&self) -> bool {
        true
    }
}

pub fn spawn_ble_manager(state: Arc<DaemonState>) {
    tokio::spawn(async move {
        if let Err(err) = run_ble_manager(state.clone()).await {
            warn!(error = %err, "BLE manager exited (continuing in Wi-Fi LAN mode)");
            state.set_ble_active(false).await;
            state.set_ble_scanning(false).await;
        }
    });
}

async fn run_ble_manager(state: Arc<DaemonState>) -> Result<()> {
    let sys_conn = Connection::system()
        .await
        .context("failed to connect to system D-Bus for BlueZ/logind")?;

    let adapter_path = find_bluez_adapter(&sys_conn)
        .await
        .unwrap_or_else(|| "/org/bluez/hci0".to_string());
    info!(adapter = %adapter_path, "BLE mouse-safe advertiser initialized");

    let adv_mgr = LEAdvertisingManagerProxy::builder(&sys_conn)
        .path(adapter_path.clone())?
        .build()
        .await
        .context("failed to build LEAdvertisingManager1 proxy")?;

    let adapter_proxy = BluezAdapterProxy::builder(&sys_conn)
        .path(adapter_path.clone())?
        .build()
        .await
        .ok();

    // Subscribe to systemd-logind PrepareForSleep signal
    let mut sleep_stream = match Login1ManagerProxy::new(&sys_conn).await {
        Ok(login1) => match login1.receive_prepare_for_sleep().await {
            Ok(stream) => {
                info!("subscribed to systemd-logind PrepareForSleep (mouse-safe suspend guard)");
                Some(stream)
            }
            Err(err) => {
                warn!(error = %err, "failed to subscribe to PrepareForSleep");
                None
            }
        },
        Err(err) => {
            warn!(error = %err, "failed to connect to org.freedesktop.login1");
            None
        }
    };

    let mut device_token = [0u8; 2];
    rand::thread_rng().fill_bytes(&mut device_token);

    let released = Arc::new(Notify::new());
    let current_advert: Arc<RwLock<Vec<u8>>> = Arc::new(RwLock::new(Vec::new()));

    // Bind BLE L2CAP CoC server so Pixel/Android can connect straight via PSM
    let l2cap_psm = if let Some(ref adapter) = adapter_proxy {
        match adapter.address().await {
            Ok(addr_str) => match addr_str.parse::<bluer::Address>() {
                Ok(bt_addr) => {
                    state.set_local_bt_addr(bt_addr).await;
                    match L2capServer::bind(bt_addr) {
                        Ok(server) => {
                            let psm = server.psm();
                            server.spawn(state.clone(), current_advert.clone(), released.clone());
                            Some(psm)
                        }
                        Err(err) => {
                            warn!(error = %err, "failed to bind BLE L2CAP CoC server");
                            None
                        }
                    }
                }
                Err(err) => {
                    warn!(addr = %addr_str, error = %err, "failed to parse BlueZ adapter address");
                    None
                }
            },
            Err(err) => {
                warn!(error = %err, "failed to read BlueZ adapter address");
                None
            }
        }
    } else {
        None
    };

    let mut events = state.events.subscribe();
    let mut active_paths: Vec<&'static str> = Vec::new();
    let mut suspended = false;
    let mut wake_resume_at: Option<tokio::time::Instant> = None;

    // On-demand LE scan state (strictly OFF unless user explicitly triggers StartBleScan)
    let mut scan_deadline: Option<tokio::time::Instant> = None;
    let mut scan_watcher: Option<tokio::task::JoinHandle<()>> = None;

    // Initial sync
    sync_advertisements(
        &sys_conn,
        &adv_mgr,
        &state,
        device_token,
        l2cap_psm,
        &current_advert,
        &released,
        &mut active_paths,
        false,
    )
    .await;

    let mut watchdog = tokio::time::interval(WATCHDOG_INTERVAL);
    watchdog.set_missed_tick_behavior(tokio::time::MissedTickBehavior::Delay);

    loop {
        let wake_sleep = async {
            match wake_resume_at {
                Some(deadline) => tokio::time::sleep_until(deadline).await,
                None => std::future::pending().await,
            }
        };
        let scan_sleep = async {
            match scan_deadline {
                Some(deadline) => tokio::time::sleep_until(deadline).await,
                None => std::future::pending().await,
            }
        };

        tokio::select! {
            _ = wake_sleep => {
                wake_resume_at = None;
                if !suspended {
                    info!("post-wake mouse grace period elapsed; syncing BLE advertisement");
                    sync_advertisements(
                        &sys_conn,
                        &adv_mgr,
                        &state,
                        device_token,
                        l2cap_psm,
                        &current_advert,
                        &released,
                        &mut active_paths,
                        false,
                    ).await;
                }
            }
            _ = scan_sleep => {
                info!("on-demand BLE scan window finished; stopping BlueZ discovery");
                stop_ble_scan(adapter_proxy.as_ref(), &mut scan_deadline, &mut scan_watcher, &state).await;
            }
            Some(sig) = async {
                match sleep_stream.as_mut() {
                    Some(s) => s.next().await,
                    None => std::future::pending().await,
                }
            } => {
                if let Ok(args) = sig.args() {
                    if args.start {
                        info!("PrepareForSleep(true): releasing all BLE state before suspend");
                        suspended = true;
                        wake_resume_at = None;
                        stop_ble_scan(adapter_proxy.as_ref(), &mut scan_deadline, &mut scan_watcher, &state).await;
                        unregister_all(&sys_conn, &adv_mgr, &mut active_paths, &state).await;
                    } else {
                        info!(
                            grace_secs = MOUSE_WAKE_GRACE.as_secs(),
                            "PrepareForSleep(false): waking up; delaying BLE resume so Bluetooth mouse reconnects first"
                        );
                        suspended = false;
                        wake_resume_at = Some(tokio::time::Instant::now() + MOUSE_WAKE_GRACE);
                    }
                }
            }
            ev = events.recv() => {
                match ev {
                    Ok(DaemonEvent::VisibilityChanged(_)) | Ok(DaemonEvent::DeviceNameChanged(_)) => {
                        if !suspended && wake_resume_at.is_none() {
                            sync_advertisements(
                                &sys_conn,
                                &adv_mgr,
                                &state,
                                device_token,
                                l2cap_psm,
                                &current_advert,
                                &released,
                                &mut active_paths,
                                true,
                            ).await;
                        }
                    }
                    Ok(DaemonEvent::BleScanRequested(Some(secs))) => {
                        if suspended || wake_resume_at.is_some() {
                            warn!("ignoring BLE scan request during suspend/wake grace period");
                        } else if let Some(ref adapter) = adapter_proxy {
                            let bounded = secs.clamp(5, MAX_BLE_SCAN_SECS);
                            start_ble_scan(
                                &sys_conn,
                                adapter,
                                &adapter_path,
                                bounded,
                                &mut scan_deadline,
                                &mut scan_watcher,
                                &state,
                            ).await;
                        }
                    }
                    Ok(DaemonEvent::BleScanRequested(None)) => {
                        stop_ble_scan(adapter_proxy.as_ref(), &mut scan_deadline, &mut scan_watcher, &state).await;
                    }
                    Err(tokio::sync::broadcast::error::RecvError::Closed) => break,
                    _ => {}
                }
            }
            _ = released.notified() => {
                if !suspended && wake_resume_at.is_none() {
                    debug!("re-registering BLE advertisement after BlueZ Release or L2CAP session end");
                    tokio::time::sleep(CYCLE_GRACE).await;
                    sync_advertisements(
                        &sys_conn,
                        &adv_mgr,
                        &state,
                        device_token,
                        l2cap_psm,
                        &current_advert,
                        &released,
                        &mut active_paths,
                        true,
                    ).await;
                }
            }
            _ = watchdog.tick() => {
                if scan_deadline.is_none() {
                    state.remove_stale_ble_peers(BLE_PEER_TTL_SECS).await;
                }
                if !suspended && wake_resume_at.is_none() && !active_paths.is_empty() {
                    let live = adv_mgr.active_instances().await.unwrap_or(0) as usize;
                    if live == 0 {
                        warn!("BLE watchdog saw 0 active instances on adapter; re-registering");
                        sync_advertisements(
                            &sys_conn,
                            &adv_mgr,
                            &state,
                            device_token,
                            l2cap_psm,
                            &current_advert,
                            &released,
                            &mut active_paths,
                            true,
                        ).await;
                    }
                }
            }
        }
    }

    stop_ble_scan(
        adapter_proxy.as_ref(),
        &mut scan_deadline,
        &mut scan_watcher,
        &state,
    )
    .await;
    unregister_all(&sys_conn, &adv_mgr, &mut active_paths, &state).await;
    Ok(())
}

// ============================================================================
// On-Demand Mouse-Safe LE Scanner
// ============================================================================

async fn start_ble_scan(
    sys_conn: &Connection,
    adapter: &BluezAdapterProxy<'_>,
    adapter_path: &str,
    duration_secs: u32,
    scan_deadline: &mut Option<tokio::time::Instant>,
    scan_watcher: &mut Option<tokio::task::JoinHandle<()>>,
    state: &Arc<DaemonState>,
) {
    // If already scanning, just extend the deadline
    if scan_watcher.is_some() {
        *scan_deadline = Some(tokio::time::Instant::now() + Duration::from_secs(duration_secs as u64));
        return;
    }

    let mut filter: HashMap<&str, Value<'_>> = HashMap::new();
    filter.insert("Transport", Value::from("le"));
    filter.insert("DuplicateData", Value::from(true));

    if let Err(err) = adapter.set_discovery_filter(filter).await {
        warn!(error = %err, "failed to set LE-only BlueZ discovery filter");
    }

    if let Err(err) = adapter.start_discovery().await {
        let msg = err.to_string();
        if !msg.contains("InProgress") {
            warn!(error = %err, "failed to start on-demand BLE scan");
            state.set_ble_scanning(false).await;
            return;
        }
    }

    info!(
        duration_secs = duration_secs,
        "started bounded on-demand BLE LE-only scan (mouse-safe)"
    );
    state.set_ble_scanning(true).await;
    *scan_deadline = Some(tokio::time::Instant::now() + Duration::from_secs(duration_secs as u64));

    let conn_clone = sys_conn.clone();
    let state_clone = state.clone();
    let prefix = format!("{adapter_path}/dev_");
    *scan_watcher = Some(tokio::spawn(async move {
        if let Err(err) = watch_ble_devices(conn_clone, prefix, state_clone).await {
            debug!(error = %err, "BLE device watcher ended");
        }
    }));
}

async fn stop_ble_scan(
    adapter: Option<&BluezAdapterProxy<'_>>,
    scan_deadline: &mut Option<tokio::time::Instant>,
    scan_watcher: &mut Option<tokio::task::JoinHandle<()>>,
    state: &Arc<DaemonState>,
) {
    let was_active = scan_deadline.take().is_some() || scan_watcher.is_some();
    if let Some(handle) = scan_watcher.take() {
        handle.abort();
    }
    if was_active {
        if let Some(adapter) = adapter {
            if let Err(err) = adapter.stop_discovery().await {
                debug!(error = %err, "BlueZ StopDiscovery returned error (already stopped?)");
            }
        }
        state.set_ble_scanning(false).await;
        info!("stopped on-demand BLE scan");
    }
}

async fn watch_ble_devices(
    sys_conn: Connection,
    dev_prefix: String,
    state: Arc<DaemonState>,
) -> Result<()> {
    // 1. Inspect currently cached BlueZ Device1 objects
    if let Ok(om) = zbus::fdo::ObjectManagerProxy::builder(&sys_conn)
        .destination("org.bluez")?
        .path("/")?
        .build()
        .await
    {
        if let Ok(objects) = om.get_managed_objects().await {
            for (path, ifaces) in objects {
                if path.as_str().starts_with(&dev_prefix) {
                    if let Some(props) = ifaces.get("org.bluez.Device1") {
                        inspect_device_props(props, &state).await;
                    }
                }
            }
        }
    }

    // 2. Subscribe to live PropertiesChanged + InterfacesAdded from org.bluez
    let prop_rule = MatchRule::builder()
        .msg_type(zbus::message::Type::Signal)
        .sender("org.bluez")?
        .interface("org.freedesktop.DBus.Properties")?
        .member("PropertiesChanged")?
        .build();
    let iface_rule = MatchRule::builder()
        .msg_type(zbus::message::Type::Signal)
        .sender("org.bluez")?
        .interface("org.freedesktop.DBus.ObjectManager")?
        .member("InterfacesAdded")?
        .build();

    let mut prop_stream = MessageStream::for_match_rule(prop_rule, &sys_conn, Some(64)).await?;
    let mut iface_stream = MessageStream::for_match_rule(iface_rule, &sys_conn, Some(64)).await?;

    // Track known address & address_type per device object path because PropertiesChanged
    // only delivers the changed subset (e.g., ServiceData without Address).
    let mut path_meta: HashMap<String, (String, String)> = HashMap::new();

    loop {
        tokio::select! {
            Some(Ok(msg)) = iface_stream.next() => {
                if let Ok((obj_path, ifaces)) = msg.body().deserialize::<(
                    OwnedObjectPath,
                    HashMap<String, HashMap<String, OwnedValue>>,
                )>() {
                    if obj_path.as_str().starts_with(&dev_prefix) {
                        if let Some(props) = ifaces.get("org.bluez.Device1") {
                            if let Some((addr, atype)) = extract_bt_identity(props) {
                                path_meta.insert(obj_path.as_str().to_string(), (addr, atype));
                            }
                            inspect_device_props(props, &state).await;
                        }
                    }
                }
            }
            Some(Ok(msg)) = prop_stream.next() => {
                let hdr = msg.header();
                let Some(path) = hdr.path() else { continue };
                let path_str = path.as_str();
                if !path_str.starts_with(&dev_prefix) {
                    continue;
                }
                if let Ok((iface, changed, _invalidated)) = msg.body().deserialize::<(
                    String,
                    HashMap<String, OwnedValue>,
                    Vec<String>,
                )>() {
                    if iface != "org.bluez.Device1" {
                        continue;
                    }
                    if let Some((addr, atype)) = extract_bt_identity(&changed) {
                        path_meta.insert(path_str.to_string(), (addr, atype));
                    }
                    if changed.contains_key("ServiceData") {
                        let (addr, atype) = match path_meta.get(path_str).cloned() {
                            Some(v) => v,
                            None => {
                                let fetched = fetch_device_identity(&sys_conn, path_str).await;
                                if let Some(v) = fetched {
                                    path_meta.insert(path_str.to_string(), v.clone());
                                    v
                                } else {
                                    continue;
                                }
                            }
                        };
                        inspect_service_data(&changed, &addr, &atype, &state).await;
                    }
                }
            }
            else => break,
        }
    }

    Ok(())
}

fn extract_bt_identity(props: &HashMap<String, OwnedValue>) -> Option<(String, String)> {
    let addr = props
        .get("Address")
        .and_then(|v| <&str>::try_from(v).ok())
        .map(str::to_string)?;
    let addr_type = props
        .get("AddressType")
        .and_then(|v| <&str>::try_from(v).ok())
        .unwrap_or("random")
        .to_string();
    Some((addr, addr_type))
}

async fn fetch_device_identity(sys_conn: &Connection, path: &str) -> Option<(String, String)> {
    let proxy = zbus::fdo::PropertiesProxy::builder(sys_conn)
        .destination("org.bluez")
        .ok()?
        .path(path)
        .ok()?
        .build()
        .await
        .ok()?;
    let iface = zbus::names::InterfaceName::try_from("org.bluez.Device1").ok()?;
    let all = proxy.get_all(iface).await.ok()?;
    extract_bt_identity(&all)
}

async fn inspect_device_props(props: &HashMap<String, OwnedValue>, state: &Arc<DaemonState>) {
    let Some((addr, atype)) = extract_bt_identity(props) else {
        return;
    };
    inspect_service_data(props, &addr, &atype, state).await;
}

async fn inspect_service_data(
    props: &HashMap<String, OwnedValue>,
    bt_addr: &str,
    bt_addr_type: &str,
    state: &Arc<DaemonState>,
) {
    let Some(sd_val) = props.get("ServiceData") else {
        return;
    };
    let Ok(sd_map) = <HashMap<String, OwnedValue>>::try_from(sd_val.clone()) else {
        return;
    };
    let Some(fef3_val) = sd_map
        .iter()
        .find(|(k, _)| k.eq_ignore_ascii_case(QUICK_SHARE_BLE_UUID))
        .map(|(_, v)| v)
    else {
        return;
    };
    let Ok(bytes) = <Vec<u8>>::try_from(fef3_val.clone()) else {
        return;
    };

    let Some(parsed) = parse_receiver_service_data(&bytes) else {
        return;
    };
    if parsed.endpoint_id == state.endpoint_id {
        return;
    }
    let Some(psm) = parsed.l2cap_psm else {
        debug!(
            id = %parsed.endpoint_id,
            addr = %bt_addr,
            "saw Quick Share BLE peer without L2CAP PSM"
        );
        return;
    };

    let name = parsed
        .endpoint_info
        .device_name
        .filter(|s| !s.is_empty())
        .unwrap_or_else(|| format!("Android ({})", parsed.endpoint_id));

    let is_new = state
        .upsert_peer(PeerInfo::new_ble(
            parsed.endpoint_id.clone(),
            name.clone(),
            parsed.endpoint_info.device_type,
            bt_addr.to_string(),
            bt_addr_type.to_string(),
            psm,
        ))
        .await;
    if is_new {
        info!(
            id = %parsed.endpoint_id,
            name = %name,
            bt_addr = %bt_addr,
            bt_addr_type = %bt_addr_type,
            psm = psm,
            "discovered Quick Share BLE peer"
        );
    }
}

// ============================================================================
// Mouse-Safe Receiver Advertising (`0xFEF3`)
// ============================================================================

#[allow(clippy::too_many_arguments)]
async fn sync_advertisements(
    sys_conn: &Connection,
    adv_mgr: &LEAdvertisingManagerProxy<'_>,
    state: &Arc<DaemonState>,
    device_token: [u8; 2],
    l2cap_psm: Option<u16>,
    current_advert: &Arc<RwLock<Vec<u8>>>,
    released: &Arc<Notify>,
    active_paths: &mut Vec<&'static str>,
    force_refresh: bool,
) {
    let cfg = state.config.read().await.clone();
    if !cfg.visibility.is_advertising_ble() {
        if !active_paths.is_empty() {
            info!("visibility does not use BLE; stopping BLE advertising");
            unregister_all(sys_conn, adv_mgr, active_paths, state).await;
        }
        return;
    }

    if !active_paths.is_empty() && !force_refresh {
        return;
    }

    if !active_paths.is_empty() {
        unregister_all(sys_conn, adv_mgr, active_paths, state).await;
        tokio::time::sleep(CYCLE_GRACE).await;
    }

    let einfo = state.endpoint_info(&cfg.device_name);
    let einfo_bytes = einfo.to_bytes();
    let eid = state.endpoint_id_bytes();

    let full_data = build_receiver_service_data(&eid, &einfo_bytes, device_token, l2cap_psm);
    *current_advert.write().await = full_data.clone();

    // Register only the extended full advertisement (single RPA MAC on air -> avoids
    // Pixel listing a duplicate "fedora" from a second advertising set). Fall back to
    // the legacy 15-byte header only on BT 4.x controllers that reject extended adverts.
    if let Err(err) = register_one(
        sys_conn,
        adv_mgr,
        ADV_PATH_FULL,
        full_data.clone(),
        released.clone(),
    )
    .await
    {
        warn!(error = %err, "extended BLE 0xFEF3 advertisement failed; falling back to legacy header");
        let legacy_header = build_receiver_header(&full_data, false, l2cap_psm);
        if let Err(err2) = register_one(
            sys_conn,
            adv_mgr,
            ADV_PATH_HEADER,
            legacy_header,
            released.clone(),
        )
        .await
        {
            warn!(error = %err2, "failed to register legacy header BLE 0xFEF3 advertisement");
        } else {
            active_paths.push(ADV_PATH_HEADER);
        }
    } else {
        active_paths.push(ADV_PATH_FULL);
    }

    let is_up = !active_paths.is_empty();
    state.set_ble_active(is_up).await;
    if is_up {
        info!(
            instances = active_paths.len(),
            full_bytes = full_data.len(),
            l2cap_psm = ?l2cap_psm,
            device_name = %cfg.device_name,
            "BLE 0xFEF3 receiver advertising active (zero StartDiscovery)"
        );
    }
}

async fn register_one(
    sys_conn: &Connection,
    adv_mgr: &LEAdvertisingManagerProxy<'_>,
    path: &'static str,
    service_data: Vec<u8>,
    released: Arc<Notify>,
) -> Result<()> {
    let obj_path = ObjectPath::try_from(path)?;
    let _ = sys_conn
        .object_server()
        .remove::<BleAdvertisementObj, _>(&obj_path)
        .await;
    sys_conn
        .object_server()
        .at(
            &obj_path,
            BleAdvertisementObj {
                service_data,
                released,
            },
        )
        .await
        .with_context(|| format!("failed to serve LEAdvertisement1 at {path}"))?;

    if let Err(err) = adv_mgr
        .register_advertisement(&obj_path, HashMap::new())
        .await
    {
        let _ = sys_conn
            .object_server()
            .remove::<BleAdvertisementObj, _>(&obj_path)
            .await;
        return Err(err.into());
    }
    Ok(())
}

async fn unregister_all(
    sys_conn: &Connection,
    adv_mgr: &LEAdvertisingManagerProxy<'_>,
    active_paths: &mut Vec<&'static str>,
    state: &Arc<DaemonState>,
) {
    for path in active_paths.drain(..) {
        if let Ok(obj_path) = ObjectPath::try_from(path) {
            let _ = adv_mgr.unregister_advertisement(&obj_path).await;
            let _ = sys_conn
                .object_server()
                .remove::<BleAdvertisementObj, _>(&obj_path)
                .await;
        }
    }
    state.set_ble_active(false).await;
}

async fn find_bluez_adapter(sys_conn: &Connection) -> Option<String> {
    let om = zbus::fdo::ObjectManagerProxy::builder(sys_conn)
        .destination("org.bluez")
        .ok()?
        .path("/")
        .ok()?
        .build()
        .await
        .ok()?;
    let objects = om.get_managed_objects().await.ok()?;
    for (path, ifaces) in objects {
        if ifaces
            .keys()
            .any(|k| k.as_str() == "org.bluez.LEAdvertisingManager1")
        {
            return Some(path.to_string());
        }
    }
    None
}

#[cfg(test)]
mod tests {
    use super::*;
    use zbus::object_server::Interface;

    #[test]
    fn le_advertisement_dbus_introspection_matches_bluez() {
        let obj = BleAdvertisementObj {
            service_data: vec![0x48, 0xfc, 0x9f, 0x5e],
            released: Arc::new(Notify::new()),
        };
        let mut xml = String::new();
        obj.introspect_to_writer(&mut xml, 0);
        assert!(
            xml.contains(r#"interface name="org.bluez.LEAdvertisement1""#),
            "{xml}"
        );
        assert!(xml.contains(r#"method name="Release""#), "{xml}");
        assert!(xml.contains(r#"property name="Type" type="s""#), "{xml}");
        assert!(
            xml.contains(r#"property name="ServiceData" type="a{sv}""#),
            "{xml}"
        );
        assert!(
            xml.contains(r#"property name="Discoverable" type="b""#),
            "{xml}"
        );
    }
}
