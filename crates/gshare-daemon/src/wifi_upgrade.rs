//! NetworkManager (`nmcli`) helper for Quick Share Bandwidth Upgrade over
//! `WIFI_HOTSPOT` / `WIFI_DIRECT` (phone-hosted 5 GHz WPA2 AP).
//!
//! Uses a user-owned temporary NetworkManager profile (`connection.permissions user:<USER>`,
//! `wifi.hidden yes`, `connection.autoconnect no`) so NetworkManager 1.58+ on Fedora
//! connects without requiring root/polkit prompts and without failing on scan cache.
//!
//! [`WifiHotspotGuard`] guarantees the temporary profile is deleted and the user's
//! original Wi-Fi connection is restored when the transfer ends or fails.

use std::net::{IpAddr, Ipv4Addr, Ipv6Addr, SocketAddr};
use std::time::Duration;

use anyhow::{Context, Result, anyhow, bail};
use gshare_proto::wire::offline::{Medium, ServiceAddress, UpgradePathInfo};
use tokio::net::TcpStream;
use tokio::process::Command;
use tracing::{debug, info, warn};
use uuid::Uuid;

const HOTSPOT_CONNECT_RETRIES: usize = 3;
const IP_WAIT_TIMEOUT: Duration = Duration::from_secs(12);
const TCP_DIAL_TIMEOUT: Duration = Duration::from_secs(10);

/// RAII guard for a temporary NetworkManager Wi-Fi hotspot connection.
/// Always call [`WifiHotspotGuard::restore`] at the end of a transfer; the `Drop`
/// impl acts as a best-effort safety net if a task is aborted or returns early.
pub struct WifiHotspotGuard {
    wifi_dev: String,
    temp_profile: String,
    previous_connection: Option<String>,
    restored: bool,
}

impl WifiHotspotGuard {
    /// Connects the local Wi-Fi interface to a temporary Quick Share WPA2 hotspot
    /// hosted by Android (`WIFI_HOTSPOT` or `WIFI_DIRECT` GO with SSID/password).
    pub async fn connect(ssid: &str, password: &str, frequency_mhz: Option<i32>) -> Result<Self> {
        let (wifi_dev, previous_connection) = detect_wifi_device_and_active_conn().await?;
        let temp_profile = format!("gshare-bwu-{}", &Uuid::new_v4().simple().to_string()[..8]);
        let current_user = std::env::var("USER").unwrap_or_default();

        info!(
            dev = %wifi_dev,
            ssid = %ssid,
            freq = ?frequency_mhz,
            prev = ?previous_connection,
            profile = %temp_profile,
            "BWU: connecting to phone Wi-Fi hotspot via NetworkManager"
        );

        let mut add_args: Vec<String> = vec![
            "connection".into(),
            "add".into(),
            "type".into(),
            "wifi".into(),
            "ifname".into(),
            wifi_dev.clone(),
            "con-name".into(),
            temp_profile.clone(),
            "ssid".into(),
            ssid.to_string(),
            "autoconnect".into(),
            "no".into(),
            "wifi.hidden".into(),
            "yes".into(),
            "wifi-sec.key-mgmt".into(),
            "wpa-psk".into(),
            "wifi-sec.psk".into(),
            password.to_string(),
        ];
        if !current_user.is_empty() {
            // User-owned profile uses `settings.modify.own` (no root/polkit prompt on Fedora)
            add_args.push("connection.permissions".into());
            add_args.push(format!("user:{current_user}"));
        }
        if let Some(freq) = frequency_mhz {
            if freq >= 5000 {
                add_args.push("802-11-wireless.band".into());
                add_args.push("a".into());
            } else if freq >= 2400 {
                add_args.push("802-11-wireless.band".into());
                add_args.push("bg".into());
            }
        }

        run_nmcli(&add_args)
            .await
            .context("nmcli connection add failed for Quick Share hotspot")?;

        let mut guard = Self {
            wifi_dev,
            temp_profile,
            previous_connection,
            restored: false,
        };

        // Bring up the temporary profile directly first (with `wifi.hidden yes`, wpa_supplicant
        // probes the SSID immediately without a slow 6+ second full-band rescan). Only trigger
        // an explicit `rescan` if the first attempt fails while the phone AP is still coming up.
        let mut last_err = None;
        for attempt in 1..=HOTSPOT_CONNECT_RETRIES {
            if attempt > 1 {
                let _ = run_nmcli(&["device", "wifi", "rescan", "ifname", &guard.wifi_dev]).await;
            }
            match run_nmcli(&[
                "--wait",
                "12",
                "connection",
                "up",
                "id",
                &guard.temp_profile,
            ])
            .await
            {
                Ok(_) => {
                    last_err = None;
                    break;
                }
                Err(err) => {
                    warn!(
                        attempt = attempt,
                        error = %err,
                        "BWU: nmcli connection up attempt failed; retrying"
                    );
                    last_err = Some(err);
                    tokio::time::sleep(Duration::from_millis(800)).await;
                }
            }
        }

        if let Some(err) = last_err {
            guard.restore().await;
            return Err(err).context("failed to associate with phone Wi-Fi hotspot");
        }

        if let Err(err) = wait_for_ipv4_on_device(&guard.wifi_dev, IP_WAIT_TIMEOUT).await {
            guard.restore().await;
            return Err(err);
        }

        info!(dev = %guard.wifi_dev, ssid = %ssid, "BWU: associated with phone Wi-Fi hotspot");
        Ok(guard)
    }

    /// Tears down the temporary hotspot profile and reconnects the previous Wi-Fi network.
    pub async fn restore(&mut self) {
        if self.restored {
            return;
        }
        self.restored = true;
        info!(
            profile = %self.temp_profile,
            prev = ?self.previous_connection,
            "BWU: tearing down temporary hotspot and restoring Wi-Fi"
        );
        let _ = run_nmcli(&["connection", "delete", "id", &self.temp_profile]).await;
        if let Some(prev) = &self.previous_connection {
            if let Err(err) = run_nmcli(&["--wait", "10", "connection", "up", "uuid", prev]).await
            {
                // Fallback by name if `prev` was not a UUID
                let _ = run_nmcli(&["--wait", "10", "connection", "up", "id", prev]).await;
                debug!(prev = %prev, error = %err, "BWU: uuid restore fallback used");
            }
        }
    }
}

impl Drop for WifiHotspotGuard {
    fn drop(&mut self) {
        if self.restored {
            return;
        }
        self.restored = true;
        let temp_profile = self.temp_profile.clone();
        let previous = self.previous_connection.clone();
        // Best-effort non-blocking cleanup if dropped without `.restore().await`
        let _ = std::thread::spawn(move || {
            let _ = std::process::Command::new("nmcli")
                .args(["connection", "delete", "id", &temp_profile])
                .output();
            if let Some(prev) = previous {
                let status = std::process::Command::new("nmcli")
                    .args(["connection", "up", "uuid", &prev])
                    .output();
                if status.map(|o| !o.status.success()).unwrap_or(true) {
                    let _ = std::process::Command::new("nmcli")
                        .args(["connection", "up", "id", &prev])
                        .output();
                }
            }
        });
    }
}

/// Checks if a local Wi-Fi device managed by NetworkManager is available for hotspot client join.
pub async fn has_wifi_interface() -> bool {
    detect_wifi_device_and_active_conn().await.is_ok()
}

/// Detects the primary Wi-Fi interface (e.g. `wlo1`) and its currently active connection UUID (if any).
async fn detect_wifi_device_and_active_conn() -> Result<(String, Option<String>)> {
    let out = run_nmcli(&["-t", "-f", "DEVICE,TYPE,STATE", "device", "status"]).await?;
    let mut wifi_dev = None;
    for line in out.lines() {
        let mut parts = line.split(':');
        let dev = parts.next().unwrap_or("");
        let kind = parts.next().unwrap_or("");
        let state = parts.next().unwrap_or("");
        if kind == "wifi" && state != "unmanaged" && state != "unavailable" {
            wifi_dev = Some(dev.to_string());
            break;
        }
    }
    let dev = wifi_dev.ok_or_else(|| anyhow!("no available Wi-Fi interface found via nmcli"))?;

    // Find active connection UUID currently bound to this Wi-Fi interface
    let active_out = run_nmcli(&["-t", "-f", "UUID,DEVICE", "connection", "show", "--active"])
        .await
        .unwrap_or_default();
    let prev_uuid = active_out.lines().find_map(|line| {
        let (uuid, d) = line.rsplit_once(':')?;
        if d == dev && !uuid.is_empty() {
            Some(uuid.to_string())
        } else {
            None
        }
    });

    Ok((dev, prev_uuid))
}

async fn wait_for_ipv4_on_device(dev: &str, timeout: Duration) -> Result<Ipv4Addr> {
    let deadline = tokio::time::Instant::now() + timeout;
    loop {
        if let Ok(ifaces) = if_addrs::get_if_addrs() {
            for iface in ifaces {
                if iface.name == dev {
                    if let IpAddr::V4(v4) = iface.ip() {
                        if !v4.is_loopback() && !v4.is_link_local() && !v4.is_unspecified() {
                            return Ok(v4);
                        }
                    }
                }
            }
        }
        if tokio::time::Instant::now() >= deadline {
            bail!("timed out waiting for DHCP IPv4 on {dev}");
        }
        tokio::time::sleep(Duration::from_millis(250)).await;
    }
}

async fn run_nmcli<S: AsRef<str>>(args: &[S]) -> Result<String> {
    let str_args: Vec<&str> = args.iter().map(|s| s.as_ref()).collect();
    let out = Command::new("nmcli")
        .args(&str_args)
        .output()
        .await
        .context("failed to execute nmcli")?;
    if !out.status.success() {
        let stderr = String::from_utf8_lossy(&out.stderr).trim().to_string();
        bail!("nmcli {:?} failed: {stderr}", str_args);
    }
    Ok(String::from_utf8_lossy(&out.stdout).to_string())
}

/// Extracts ordered TCP socket address candidates from an `UpgradePathInfo` frame
/// (`WIFI_LAN`, `WIFI_HOTSPOT`, or `WIFI_DIRECT`), preferring IPv4 first for reliable
/// routing over newly associated hotspot interfaces.
pub fn extract_upgrade_addrs(info: &UpgradePathInfo) -> Vec<SocketAddr> {
    let mut ipv4s = Vec::new();
    let mut ipv6s = Vec::new();

    let mut push_sa = |sa: &ServiceAddress| {
        let Some(port) = sa.port.and_then(|p| u16::try_from(p).ok()) else {
            return;
        };
        if port == 0 {
            return;
        }
        let Some(bytes) = sa.ip_address.as_deref() else {
            return;
        };
        match bytes.len() {
            4 => {
                let ip = Ipv4Addr::new(bytes[0], bytes[1], bytes[2], bytes[3]);
                if !ip.is_unspecified() && !ip.is_loopback() {
                    let addr = SocketAddr::new(IpAddr::V4(ip), port);
                    if !ipv4s.contains(&addr) {
                        ipv4s.push(addr);
                    }
                }
            }
            16 => {
                let arr: [u8; 16] = bytes.try_into().unwrap();
                let ip = Ipv6Addr::from(arr);
                if !ip.is_unspecified() && !ip.is_loopback() && !ip.is_unicast_link_local() {
                    let addr = SocketAddr::new(IpAddr::V6(ip), port);
                    if !ipv6s.contains(&addr) {
                        ipv6s.push(addr);
                    }
                }
            }
            _ => {}
        }
    };

    match info.medium {
        Some(m) if m == Medium::WifiLan as i32 => {
            if let Some(lan) = &info.wifi_lan_socket {
                for cand in &lan.address_candidates {
                    push_sa(cand);
                }
                if let (Some(ip_bytes), Some(port)) = (
                    lan.ip_address.as_deref(),
                    lan.wifi_port.and_then(|p| u16::try_from(p).ok()),
                ) {
                    push_sa(&ServiceAddress {
                        ip_address: Some(ip_bytes.to_vec()),
                        port: Some(port as i32),
                    });
                }
            }
        }
        Some(m) if m == Medium::WifiHotspot as i32 => {
            if let Some(hs) = &info.wifi_hotspot_credentials {
                for cand in &hs.address_candidates {
                    push_sa(cand);
                }
                if let (Some(gw), Some(port)) = (
                    hs.gateway.as_deref(),
                    hs.port.and_then(|p| u16::try_from(p).ok()),
                ) {
                    if let Ok(ip) = gw.parse::<IpAddr>() {
                        if !ip.is_unspecified() {
                            let addr = SocketAddr::new(ip, port);
                            if !ipv4s.contains(&addr) && !ipv6s.contains(&addr) {
                                match ip {
                                    IpAddr::V4(_) => ipv4s.push(addr),
                                    IpAddr::V6(_) => ipv6s.push(addr),
                                }
                            }
                        }
                    }
                }
            }
        }
        Some(m) if m == Medium::WifiDirect as i32 => {
            if let Some(wd) = &info.wifi_direct_credentials {
                if let (Some(gw), Some(port)) = (
                    wd.gateway.as_deref(),
                    wd.port.and_then(|p| u16::try_from(p).ok()),
                ) {
                    if let Ok(ip) = gw.parse::<IpAddr>() {
                        if !ip.is_unspecified() {
                            let addr = SocketAddr::new(ip, port);
                            match ip {
                                IpAddr::V4(_) => ipv4s.push(addr),
                                IpAddr::V6(_) => ipv6s.push(addr),
                            }
                        }
                    }
                }
            }
        }
        _ => {}
    }

    ipv4s.extend(ipv6s);
    ipv4s
}

/// Dials the first reachable TCP address from `addrs`, retrying briefly while a newly
/// started phone hotspot or LAN server finishes binding.
pub async fn dial_upgrade_tcp(addrs: &[SocketAddr]) -> Result<TcpStream> {
    if addrs.is_empty() {
        bail!("no usable TCP address candidates in UpgradePathInfo");
    }

    let deadline = tokio::time::Instant::now() + TCP_DIAL_TIMEOUT;
    let mut last_err = None;

    while tokio::time::Instant::now() < deadline {
        for &addr in addrs {
            match tokio::time::timeout(Duration::from_secs(2), TcpStream::connect(addr)).await {
                Ok(Ok(stream)) => {
                    let _ = stream.set_nodelay(true);
                    info!(addr = %addr, "BWU: connected upgraded TCP socket");
                    return Ok(stream);
                }
                Ok(Err(err)) => {
                    debug!(addr = %addr, error = %err, "BWU: TCP connect attempt failed");
                    last_err = Some(err.to_string());
                }
                Err(_) => {
                    debug!(addr = %addr, "BWU: TCP connect attempt timed out");
                    last_err = Some("timeout".to_string());
                }
            }
        }
        tokio::time::sleep(Duration::from_millis(350)).await;
    }

    bail!(
        "failed to connect upgraded TCP socket ({:?}): {}",
        addrs,
        last_err.unwrap_or_else(|| "timeout".into())
    )
}
