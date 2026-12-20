//! Quick Share / Nearby Connections mDNS service info and EndpointInfo
//! binary encoding matching `wifi_lan_service_info.cc` and `advertisement.cc`.

use base64::Engine;
use base64::engine::general_purpose::{URL_SAFE, URL_SAFE_NO_PAD};
use rand::Rng;
use sha2::{Digest, Sha256};

use crate::error::{ProtoError, Result};

pub const NEARBY_SHARING_SERVICE_ID: &str = "NearbySharing";
pub const MDNS_SERVICE_TYPE: &str = "_FC9F5ED42C8A._tcp.local.";
pub const MDNS_TXT_ENDPOINT_INFO_KEY: &str = "n";

const VERSION_V1: u8 = 1;
const PCP_P2P_POINT_TO_POINT: u8 = 3;
const SALT_LEN: usize = 2;
const ENCRYPTED_METADATA_KEY_LEN: usize = 14;
const ENDPOINT_INFO_MIN_LEN: usize = 1 + SALT_LEN + ENCRYPTED_METADATA_KEY_LEN;

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum DeviceType {
    Unknown = 0,
    Phone = 1,
    Tablet = 2,
    Laptop = 3,
}

impl DeviceType {
    pub fn from_u8(v: u8) -> Self {
        match v {
            1 => Self::Phone,
            2 => Self::Tablet,
            3 => Self::Laptop,
            _ => Self::Unknown,
        }
    }

    pub fn as_str(&self) -> &'static str {
        match self {
            Self::Unknown => "unknown",
            Self::Phone => "phone",
            Self::Tablet => "tablet",
            Self::Laptop => "laptop",
        }
    }
}

/// Decoded Quick Share `endpoint_info` payload carried in the mDNS TXT `n` record
/// and inside `ConnectionRequestFrame.endpoint_info`.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct EndpointInfo {
    pub version: u8,
    pub device_type: DeviceType,
    pub salt: [u8; SALT_LEN],
    pub encrypted_metadata_key: [u8; ENCRYPTED_METADATA_KEY_LEN],
    pub device_name: Option<String>,
}

impl EndpointInfo {
    pub fn new_public(device_name: impl Into<String>, device_type: DeviceType) -> Self {
        let mut rng = rand::thread_rng();
        let mut salt = [0u8; SALT_LEN];
        let mut encrypted_metadata_key = [0u8; ENCRYPTED_METADATA_KEY_LEN];
        rng.fill(&mut salt);
        rng.fill(&mut encrypted_metadata_key);
        Self::with_identity(device_name, device_type, salt, encrypted_metadata_key)
    }

    pub fn with_identity(
        device_name: impl Into<String>,
        device_type: DeviceType,
        salt: [u8; SALT_LEN],
        encrypted_metadata_key: [u8; ENCRYPTED_METADATA_KEY_LEN],
    ) -> Self {
        Self {
            version: 0,
            device_type,
            salt,
            encrypted_metadata_key,
            device_name: Some(device_name.into()),
        }
    }

    pub fn to_bytes(&self) -> Vec<u8> {
        let has_name = self.device_name.as_ref().is_some_and(|n| !n.is_empty());
        let visibility_bit: u8 = if has_name { 0 } else { 1 };
        let header = ((self.version & 0b111) << 5)
            | ((visibility_bit & 0b1) << 4)
            | (((self.device_type as u8) & 0b111) << 1);

        let mut out = Vec::with_capacity(
            ENDPOINT_INFO_MIN_LEN + self.device_name.as_ref().map_or(0, |s| 1 + s.len()),
        );
        out.push(header);
        out.extend_from_slice(&self.salt);
        out.extend_from_slice(&self.encrypted_metadata_key);
        if let Some(name) = &self.device_name {
            if !name.is_empty() {
                let bytes = name.as_bytes();
                let len = bytes.len().min(u8::MAX as usize);
                out.push(len as u8);
                out.extend_from_slice(&bytes[..len]);
            }
        }
        out
    }

    pub fn from_bytes(bytes: &[u8]) -> Result<Self> {
        if bytes.len() < ENDPOINT_INFO_MIN_LEN {
            return Err(ProtoError::InvalidAdvertisement(format!(
                "endpoint_info too short: {} bytes (min {})",
                bytes.len(),
                ENDPOINT_INFO_MIN_LEN
            )));
        }
        let header = bytes[0];
        let version = (header >> 5) & 0b111;
        let has_name_flag = ((header >> 4) & 0b1) == 0;
        let device_type = DeviceType::from_u8((header >> 1) & 0b111);

        let mut salt = [0u8; SALT_LEN];
        salt.copy_from_slice(&bytes[1..1 + SALT_LEN]);

        let mut encrypted_metadata_key = [0u8; ENCRYPTED_METADATA_KEY_LEN];
        encrypted_metadata_key.copy_from_slice(&bytes[1 + SALT_LEN..ENDPOINT_INFO_MIN_LEN]);

        let device_name = if has_name_flag && bytes.len() > ENDPOINT_INFO_MIN_LEN {
            let name_len = bytes[ENDPOINT_INFO_MIN_LEN] as usize;
            let start = ENDPOINT_INFO_MIN_LEN + 1;
            let end = start.saturating_add(name_len);
            if end <= bytes.len() && name_len > 0 {
                String::from_utf8(bytes[start..end].to_vec()).ok()
            } else {
                None
            }
        } else {
            None
        };

        Ok(Self {
            version,
            device_type,
            salt,
            encrypted_metadata_key,
            device_name,
        })
    }

    pub fn to_base64(&self) -> String {
        URL_SAFE_NO_PAD.encode(self.to_bytes())
    }

    pub fn from_base64(encoded: &str) -> Result<Self> {
        let raw = decode_base64_lenient(encoded)?;
        Self::from_bytes(&raw)
    }
}

/// First 3 bytes of `SHA-256("NearbySharing")`: `[0xFC, 0x9F, 0x5E]`.
pub fn nearby_sharing_service_id_hash() -> [u8; 3] {
    let digest = Sha256::digest(NEARBY_SHARING_SERVICE_ID.as_bytes());
    [digest[0], digest[1], digest[2]]
}

/// Generates a random 4-character alphanumeric endpoint ID (matching Nearby Connections).
pub fn generate_endpoint_id() -> String {
    const ALPHABET: &[u8] = b"ABCDEFGHIJKLMNOPQRSTUVWXYZ0123456789";
    let mut rng = rand::thread_rng();
    (0..4)
        .map(|_| ALPHABET[rng.gen_range(0..ALPHABET.len())] as char)
        .collect()
}

/// Nearby Connections Wi-Fi LAN mDNS service name & TXT payload.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct WifiLanServiceInfo {
    pub pcp: u8,
    pub endpoint_id: String,
    pub service_id_hash: [u8; 3],
    pub endpoint_info: EndpointInfo,
}

impl WifiLanServiceInfo {
    pub fn new(endpoint_id: impl Into<String>, endpoint_info: EndpointInfo) -> Self {
        Self {
            pcp: PCP_P2P_POINT_TO_POINT,
            endpoint_id: endpoint_id.into(),
            service_id_hash: nearby_sharing_service_id_hash(),
            endpoint_info,
        }
    }

    /// Encodes the mDNS instance name (without the `._FC9F5ED42C8A._tcp.local.` suffix).
    pub fn encode_instance_name(&self) -> Result<String> {
        if self.endpoint_id.len() != 4 {
            return Err(ProtoError::InvalidAdvertisement(format!(
                "endpoint_id must be 4 ASCII bytes, got {:?}",
                self.endpoint_id
            )));
        }
        let version_and_pcp = ((VERSION_V1 & 0b111) << 5) | (self.pcp & 0b1_1111);
        let mut raw = Vec::with_capacity(10);
        raw.push(version_and_pcp);
        raw.extend_from_slice(self.endpoint_id.as_bytes());
        raw.extend_from_slice(&self.service_id_hash);
        // UWB address length (0) + WebRTC extra field (0 = unconnectable)
        raw.push(0);
        raw.push(0);
        Ok(URL_SAFE_NO_PAD.encode(raw))
    }

    pub fn encode_txt_n(&self) -> String {
        self.endpoint_info.to_base64()
    }

    /// Decodes a discovered mDNS instance name + `n` TXT record.
    pub fn decode(instance_name: &str, txt_n: &str) -> Result<Self> {
        let raw = decode_base64_lenient(instance_name)?;
        if raw.len() < 8 {
            return Err(ProtoError::InvalidAdvertisement(format!(
                "mDNS instance name decoded to {} bytes (min 8)",
                raw.len()
            )));
        }
        let version = (raw[0] >> 5) & 0b111;
        if version != VERSION_V1 {
            return Err(ProtoError::InvalidAdvertisement(format!(
                "unsupported WifiLanServiceInfo version {}",
                version
            )));
        }
        let pcp = raw[0] & 0b1_1111;
        let endpoint_id = String::from_utf8(raw[1..5].to_vec()).map_err(|_| {
            ProtoError::InvalidAdvertisement("non-UTF8 endpoint_id in mDNS name".into())
        })?;
        let mut service_id_hash = [0u8; 3];
        service_id_hash.copy_from_slice(&raw[5..8]);

        let endpoint_info = EndpointInfo::from_base64(txt_n)?;
        Ok(Self {
            pcp,
            endpoint_id,
            service_id_hash,
            endpoint_info,
        })
    }
}

fn decode_base64_lenient(input: &str) -> Result<Vec<u8>> {
    let trimmed = input.trim_end_matches('=');
    URL_SAFE_NO_PAD
        .decode(trimmed)
        .or_else(|_| URL_SAFE.decode(input))
        .or_else(|_| base64::engine::general_purpose::STANDARD_NO_PAD.decode(trimmed))
        .map_err(ProtoError::from)
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn service_id_hash_matches_fc9f5e() {
        assert_eq!(nearby_sharing_service_id_hash(), [0xFC, 0x9F, 0x5E]);
    }

    #[test]
    fn endpoint_info_roundtrip() {
        let info = EndpointInfo::new_public("Fedora Laptop", DeviceType::Laptop);
        let bytes = info.to_bytes();
        // header byte: version=0, has_name=0, device_type=3 -> 0b0000_0110 = 0x06
        assert_eq!(bytes[0], 0x06);
        let parsed = EndpointInfo::from_bytes(&bytes).unwrap();
        assert_eq!(parsed, info);
    }

    #[test]
    fn wifi_lan_service_info_roundtrip() {
        let info = EndpointInfo::new_public("GNOME Desktop", DeviceType::Laptop);
        let svc = WifiLanServiceInfo::new("AB12", info);
        let instance = svc.encode_instance_name().unwrap();
        let txt_n = svc.encode_txt_n();

        let decoded = WifiLanServiceInfo::decode(&instance, &txt_n).unwrap();
        assert_eq!(decoded, svc);
    }
}
