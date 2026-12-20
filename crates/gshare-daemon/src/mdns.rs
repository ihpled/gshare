//! Wi-Fi LAN mDNS discovery and advertising for `_FC9F5ED42C8A._tcp.local.`.
//!
//! Explicitly filters out virtual interfaces (`vmnet*`, `docker*`, `virbr*`,
//! `veth*`, `br-*`, VPNs) so Android receives only real LAN IPv4 addresses.

use std::collections::HashMap;
use std::net::{IpAddr, Ipv4Addr};
use std::sync::Arc;

use anyhow::{Context, Result};
use gshare_proto::{EndpointInfo, MDNS_SERVICE_TYPE, WifiLanServiceInfo};
use mdns_sd::{IfKind, ServiceDaemon, ServiceEvent, ServiceInfo};
use tracing::{debug, info, warn};

use crate::config::VisibilityMode;
use crate::state::{DaemonEvent, DaemonState, PeerInfo};

const VIRTUAL_IF_PREFIXES: &[&str] = &[
    "vmnet",
    "docker",
    "virbr",
    "veth",
    "br-",
    "tailscale",
    "wg",
    "tun",
    "tap",
    "cni",
    "flannel",
    "podman",
    "lxc",
    "lxd",
    "vboxnet",
    "zt",
];

pub struct MdnsManager {
    daemon: ServiceDaemon,
    current_fullname: Option<String>,
}

impl MdnsManager {
    pub fn start(state: Arc<DaemonState>) -> Result<Self> {
        let daemon = ServiceDaemon::new().context("failed to start mDNS-SD daemon")?;

        // Disable virtual interfaces on the mDNS daemon so we don't pollute LAN responses
        if let Ok(ifaces) = if_addrs::get_if_addrs() {
            for iface in ifaces {
                if is_virtual_interface(&iface.name) {
                    let _ = daemon.disable_interface(IfKind::Name(iface.name));
                }
            }
        }

        let receiver = daemon
            .browse(MDNS_SERVICE_TYPE)
            .context("failed to start mDNS browse")?;

        let browse_state = state.clone();
        tokio::spawn(async move {
            let mut fullname_to_id: HashMap<String, String> = HashMap::new();
            loop {
                match receiver.recv_async().await {
                    Ok(ServiceEvent::ServiceResolved(info)) => {
                        let fullname = info.get_fullname().to_string();
                        if let Some(peer) = parse_resolved_service(&info, &browse_state.endpoint_id)
                        {
                            info!(
                                id = %peer.id,
                                name = %peer.name,
                                ip = %peer.ip,
                                port = peer.port,
                                "discovered Quick Share LAN peer"
                            );
                            fullname_to_id.insert(fullname, peer.id.clone());
                            browse_state.upsert_peer(peer).await;
                        }
                    }
                    Ok(ServiceEvent::ServiceRemoved(_, fullname)) => {
                        if let Some(id) = fullname_to_id.remove(&fullname) {
                            info!(id = %id, "Quick Share LAN peer disappeared");
                            browse_state.remove_peer(&id).await;
                        }
                    }
                    Ok(ServiceEvent::SearchStarted(st)) => {
                        debug!(service_type = %st, "mDNS browse started");
                    }
                    Ok(_) => {}
                    Err(err) => {
                        warn!(error = %err, "mDNS browse channel closed");
                        break;
                    }
                }
            }
        });

        Ok(Self {
            daemon,
            current_fullname: None,
        })
    }

    pub fn update_advertisement(
        &mut self,
        endpoint_id: &str,
        endpoint_info: EndpointInfo,
        device_name: &str,
        port: u16,
        visibility: VisibilityMode,
    ) -> Result<()> {
        if let Some(old) = self.current_fullname.take() {
            if let Err(err) = self.daemon.unregister(&old) {
                warn!(error = %err, fullname = %old, "failed to unregister previous mDNS service");
            }
        }

        if !visibility.is_advertising_lan() {
            info!("mDNS LAN advertising disabled (visibility = off)");
            return Ok(());
        }

        let svc_info = WifiLanServiceInfo::new(endpoint_id, endpoint_info);
        let instance_name = svc_info.encode_instance_name()?;
        let txt_n = svc_info.encode_txt_n();

        // Unique hostname avoids conflicting with avahi-daemon's `<hostname>.local.`
        let host_name = format!("gshare-{}.local.", endpoint_id.to_ascii_lowercase());

        let lan_ips = collect_real_lan_ipv4s();
        let mut props = HashMap::new();
        props.insert("n".to_string(), txt_n);
        if let Some(primary_ip) = lan_ips.first() {
            props.insert("IPv4".to_string(), primary_ip.to_string());
        }

        let info = if lan_ips.is_empty() {
            warn!("no physical LAN IPv4 found; falling back to auto mDNS addresses");
            ServiceInfo::new(
                MDNS_SERVICE_TYPE,
                &instance_name,
                &host_name,
                (),
                port,
                props,
            )
            .context("failed to build mDNS ServiceInfo")?
            .enable_addr_auto()
        } else {
            let ip_addrs: Vec<IpAddr> = lan_ips.iter().copied().map(IpAddr::V4).collect();
            ServiceInfo::new(
                MDNS_SERVICE_TYPE,
                &instance_name,
                &host_name,
                ip_addrs.as_slice(),
                port,
                props,
            )
            .context("failed to build mDNS ServiceInfo")?
        };

        let fullname = info.get_fullname().to_string();
        self.daemon
            .register(info)
            .context("failed to register mDNS Quick Share service")?;
        info!(
            fullname = %fullname,
            host = %host_name,
            ips = ?lan_ips,
            port = port,
            device_name = %device_name,
            visibility = %visibility.as_str(),
            "advertising Quick Share via mDNS"
        );
        self.current_fullname = Some(fullname);
        Ok(())
    }
}

pub fn spawn_mdns_event_sync(mut mdns: MdnsManager, state: Arc<DaemonState>) {
    tokio::spawn(async move {
        let mut rx = state.events.subscribe();
        let mut timer_handle: Option<tokio::task::JoinHandle<()>> = None;

        // Initial registration + start 10-minute timer if starting in Everyone10m
        {
            let cfg = state.config.read().await.clone();
            let einfo = state.endpoint_info(&cfg.device_name);
            if let Err(err) = mdns.update_advertisement(
                &state.endpoint_id,
                einfo,
                &cfg.device_name,
                state.listen_port,
                cfg.visibility,
            ) {
                warn!(error = %err, "initial mDNS advertisement failed");
            }
            if cfg.visibility == VisibilityMode::Everyone10m {
                timer_handle = Some(spawn_10m_timer(state.clone()));
            }
        }

        while let Ok(ev) = rx.recv().await {
            match ev {
                DaemonEvent::VisibilityChanged(mode) => {
                    if let Some(h) = timer_handle.take() {
                        h.abort();
                    }
                    let cfg = state.config.read().await.clone();
                    let einfo = state.endpoint_info(&cfg.device_name);
                    if let Err(err) = mdns.update_advertisement(
                        &state.endpoint_id,
                        einfo,
                        &cfg.device_name,
                        state.listen_port,
                        mode,
                    ) {
                        warn!(error = %err, "failed to update mDNS visibility");
                    }
                    if mode == VisibilityMode::Everyone10m {
                        timer_handle = Some(spawn_10m_timer(state.clone()));
                    }
                }
                DaemonEvent::DeviceNameChanged(new_name) => {
                    let vis = state.config.read().await.visibility;
                    let einfo = state.endpoint_info(&new_name);
                    if let Err(err) = mdns.update_advertisement(
                        &state.endpoint_id,
                        einfo,
                        &new_name,
                        state.listen_port,
                        vis,
                    ) {
                        warn!(error = %err, "failed to update mDNS device name");
                    }
                }
                _ => {}
            }
        }
    });
}

fn spawn_10m_timer(state: Arc<DaemonState>) -> tokio::task::JoinHandle<()> {
    tokio::spawn(async move {
        tokio::time::sleep(std::time::Duration::from_secs(10 * 60)).await;
        let mut cfg = state.config.write().await;
        if cfg.visibility == VisibilityMode::Everyone10m {
            cfg.visibility = VisibilityMode::Off;
            let _ = cfg.save();
            drop(cfg);
            let _ = state
                .events
                .send(DaemonEvent::VisibilityChanged(VisibilityMode::Off));
            let _ = state.events.send(DaemonEvent::StatusChanged);
            info!("10-minute visibility timer expired; switched to off");
        }
    })
}

fn is_virtual_interface(name: &str) -> bool {
    name == "lo"
        || VIRTUAL_IF_PREFIXES
            .iter()
            .any(|prefix| name.starts_with(prefix))
}

pub fn collect_real_lan_ipv4s() -> Vec<Ipv4Addr> {
    let mut ips = Vec::new();
    let Ok(ifaces) = if_addrs::get_if_addrs() else {
        return ips;
    };
    for iface in ifaces {
        if iface.is_loopback() || is_virtual_interface(&iface.name) {
            continue;
        }
        if let IpAddr::V4(v4) = iface.ip() {
            if !v4.is_loopback() && !v4.is_link_local() && !v4.is_unspecified() && !ips.contains(&v4)
            {
                ips.push(v4);
            }
        }
    }
    ips
}

fn parse_resolved_service(info: &ServiceInfo, our_endpoint_id: &str) -> Option<PeerInfo> {
    let fullname = info.get_fullname();
    let instance = fullname
        .strip_suffix(&format!(".{MDNS_SERVICE_TYPE}"))
        .or_else(|| fullname.split('.').next())?;
    let txt_n = info.get_property_val_str("n")?;

    let decoded = match WifiLanServiceInfo::decode(instance, txt_n) {
        Ok(d) => d,
        Err(err) => {
            debug!(fullname = %fullname, error = %err, "ignoring unparseable Quick Share mDNS service");
            return None;
        }
    };

    if decoded.endpoint_id == our_endpoint_id {
        return None;
    }

    let ip = select_best_ip(info)?;
    let fallback_name = info
        .get_hostname()
        .trim_end_matches('.')
        .trim_end_matches(".local")
        .to_string();
    let name = decoded
        .endpoint_info
        .device_name
        .filter(|s| !s.is_empty())
        .unwrap_or_else(|| {
            if fallback_name.is_empty() {
                format!("Android ({})", decoded.endpoint_id)
            } else {
                fallback_name
            }
        });

    Some(PeerInfo::new_lan(
        decoded.endpoint_id,
        name,
        decoded.endpoint_info.device_type,
        ip,
        info.get_port(),
    ))
}

fn select_best_ip(info: &ServiceInfo) -> Option<IpAddr> {
    let mut ipv6_fallback = None;
    for &ip in info.get_addresses() {
        if ip.is_loopback() {
            continue;
        }
        match ip {
            IpAddr::V4(v4) if !v4.is_link_local() => return Some(IpAddr::V4(v4)),
            IpAddr::V6(v6) if !v6.is_unicast_link_local() => {
                if ipv6_fallback.is_none() {
                    ipv6_fallback = Some(IpAddr::V6(v6));
                }
            }
            _ => {}
        }
    }
    ipv6_fallback
}
