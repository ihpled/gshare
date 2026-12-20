use std::fs;
use std::path::PathBuf;

use anyhow::{Context, Result};
use serde::{Deserialize, Serialize};

#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum VisibilityMode {
    Off,
    LanOnly,
    Everyone10m,
    Everyone,
}

impl VisibilityMode {
    pub fn as_str(&self) -> &'static str {
        match self {
            Self::Off => "off",
            Self::LanOnly => "lan_only",
            Self::Everyone10m => "everyone_10m",
            Self::Everyone => "everyone",
        }
    }

    pub fn from_str_name(s: &str) -> Option<Self> {
        match s {
            "off" => Some(Self::Off),
            "lan_only" => Some(Self::LanOnly),
            "everyone_10m" => Some(Self::Everyone10m),
            "everyone" => Some(Self::Everyone),
            _ => None,
        }
    }

    pub fn is_advertising_lan(&self) -> bool {
        !matches!(self, Self::Off)
    }

    pub fn is_advertising_ble(&self) -> bool {
        matches!(self, Self::Everyone10m | Self::Everyone)
    }
}

pub const DEFAULT_LISTEN_PORT: u16 = 9300;

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct DaemonConfig {
    pub device_name: String,
    pub download_dir: PathBuf,
    pub visibility: VisibilityMode,
    /// Preferred TCP port (`9300` by default to match common Fedora firewalld rules;
    /// falls back to an ephemeral port if already in use).
    pub listen_port: u16,
    /// Device names whose incoming Quick Share transfers are automatically accepted.
    #[serde(default)]
    pub trusted_devices: Vec<String>,
}

impl Default for DaemonConfig {
    fn default() -> Self {
        let device_name = detect_hostname().unwrap_or_else(|| "GNOME PC".to_string());
        let download_dir = dirs::download_dir()
            .or_else(|| dirs::home_dir().map(|h| h.join("Downloads")))
            .unwrap_or_else(|| PathBuf::from("/tmp"));
        Self {
            device_name,
            download_dir,
            visibility: VisibilityMode::Everyone10m,
            listen_port: DEFAULT_LISTEN_PORT,
            trusted_devices: Vec::new(),
        }
    }
}

impl DaemonConfig {
    pub fn config_path() -> PathBuf {
        dirs::config_dir()
            .unwrap_or_else(|| PathBuf::from("."))
            .join("gshare")
            .join("config.toml")
    }

    pub fn load() -> Self {
        let path = Self::config_path();
        match fs::read_to_string(&path) {
            Ok(content) => toml::from_str(&content).unwrap_or_default(),
            Err(_) => Self::default(),
        }
    }

    pub fn save(&self) -> Result<()> {
        let path = Self::config_path();
        if let Some(parent) = path.parent() {
            fs::create_dir_all(parent)
                .with_context(|| format!("failed to create config dir {}", parent.display()))?;
        }
        let body = toml::to_string_pretty(self)?;
        fs::write(&path, body)
            .with_context(|| format!("failed to write config {}", path.display()))?;
        Ok(())
    }

    pub fn is_trusted(&self, device_name: &str) -> bool {
        let needle = device_name.trim();
        !needle.is_empty()
            && self
                .trusted_devices
                .iter()
                .any(|d| d.eq_ignore_ascii_case(needle))
    }

    pub fn add_trusted_device(&mut self, device_name: &str) -> bool {
        let trimmed = device_name.trim();
        if trimmed.is_empty() || self.is_trusted(trimmed) {
            return false;
        }
        self.trusted_devices.push(trimmed.to_string());
        self.trusted_devices.sort_by_key(|s| s.to_lowercase());
        true
    }

    pub fn remove_trusted_device(&mut self, device_name: &str) -> bool {
        let needle = device_name.trim();
        let before = self.trusted_devices.len();
        self.trusted_devices
            .retain(|d| !d.eq_ignore_ascii_case(needle));
        self.trusted_devices.len() != before
    }
}

fn detect_hostname() -> Option<String> {
    fs::read_to_string("/etc/hostname")
        .ok()
        .map(|s| s.trim().to_string())
        .filter(|s| !s.is_empty())
        .or_else(|| std::env::var("HOSTNAME").ok().filter(|s| !s.is_empty()))
        .map(|h| h.split('.').next().unwrap_or(&h).to_string())
        .filter(|s| !s.is_empty())
}
