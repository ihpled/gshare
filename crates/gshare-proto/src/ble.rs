//! Quick Share / Nearby Connections BLE advertisement payload builders:
//! - `0xFEF3` Nearby Connections BLE v2 Receiver advertisement (full + legacy header)
//! - `0xFE2C` Fast Initiation beacon (wake-up pulse)

use rand::RngCore;
use sha2::{Digest, Sha256};

use crate::advertisement::{EndpointInfo, NEARBY_SHARING_SERVICE_ID, nearby_sharing_service_id_hash};

/// Bluetooth SIG 16-bit UUID for Nearby Connections / Quick Share (`0xFEF3`).
pub const QUICK_SHARE_BLE_UUID: &str = "0000fef3-0000-1000-8000-00805f9b34fb";

/// Bluetooth SIG 16-bit UUID for Google Fast Pair / Fast Initiation (`0xFE2C`).
pub const FAST_INIT_BLE_UUID: &str = "0000fe2c-0000-1000-8000-00805f9b34fb";

/// Fast Initiation "Notify" service data payload (`0xFC 0x12 0x8E` model ID + v1 notify).
pub const FAST_INIT_NOTIFY_DATA: [u8; 24] = [
    0xFC, 0x12, 0x8E, 0x01, 0x42, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0xBF,
    0x2D, 0x5B, 0xA0, 0xE1, 0xD8, 0x75, 0x24, 0xCA, 0x00,
];

const PCP_V1_POINT_TO_POINT: u8 = 0x23;
const BLE_V2_SOCKET_V2_NORMAL: u8 = 0x48; // version=2(<<5) | socket_v2(<<2) | fast=0 | rsv=0
const ALL_ZERO_MAC_TRAILER: [u8; 8] = [0u8; 8];

const HEADER_VERSION_BYTE: u8 = (2 << 5) | 1; // version=kV2, num_slots=1
const HEADER_EXTENDED_BIT: u8 = 0x10;
const BLOOM_FILTER_BYTES: usize = 10;
const ADVERTISEMENT_HASH_BYTES: usize = 4;

/// Builds the full Nearby Connections BLE v2 receiver advertisement (`0xFEF3` service data).
///
/// `endpoint_id` MUST match the 4-byte endpoint ID advertised on mDNS, and
/// `endpoint_info_bytes` MUST be byte-identical to the decoded mDNS `n` TXT record
/// so Android merges BLE + Wi-Fi LAN into one share target and transfers over Wi-Fi LAN.
pub fn build_receiver_service_data(
    endpoint_id: &[u8; 4],
    endpoint_info_bytes: &[u8],
    device_token: [u8; 2],
    l2cap_psm: Option<u16>,
) -> Vec<u8> {
    let svc_hash = nearby_sharing_service_id_hash();

    // Inner Nearby Connections offline BLE advertisement
    let einfo_len = endpoint_info_bytes.len().min(u8::MAX as usize);
    let mut inner = Vec::with_capacity(1 + 3 + 4 + 1 + einfo_len + 8);
    inner.push(PCP_V1_POINT_TO_POINT);
    inner.extend_from_slice(&svc_hash);
    inner.extend_from_slice(endpoint_id);
    inner.push(einfo_len as u8);
    inner.extend_from_slice(&endpoint_info_bytes[..einfo_len]);
    // All-zero BR/EDR MAC tells Android to skip Classic Bluetooth RFCOMM and use Wi-Fi LAN / BLE
    inner.extend_from_slice(&ALL_ZERO_MAC_TRAILER);

    // Outer Mediums BLE v2 advertisement wrapper
    let mut out = Vec::with_capacity(1 + 3 + 4 + inner.len() + 2 + 3);
    out.push(BLE_V2_SOCKET_V2_NORMAL);
    out.extend_from_slice(&svc_hash);
    out.extend_from_slice(&(inner.len() as u32).to_be_bytes());
    out.extend_from_slice(&inner);
    out.extend_from_slice(&device_token);
    match l2cap_psm {
        Some(psm) => {
            out.push(0x01); // extra fields bit 0: PSM present
            out.extend_from_slice(&psm.to_be_bytes());
        }
        None => out.push(0x00),
    }
    out
}

/// Parsed Nearby Connections Quick Share `0xFEF3` BLE v2 advertisement.
#[derive(Debug, Clone)]
pub struct ParsedBleAdvert {
    pub endpoint_id: String,
    pub endpoint_info: EndpointInfo,
    pub l2cap_psm: Option<u16>,
}

/// Parses an extended Nearby Connections `0xFEF3` BLE v2 advertisement payload
/// (matching the layout produced by [`build_receiver_service_data`] and Android GmsCore).
///
/// Returns `None` for legacy 15-byte Bloom headers or non-Quick Share advertisements.
pub fn parse_receiver_service_data(data: &[u8]) -> Option<ParsedBleAdvert> {
    let svc_hash = nearby_sharing_service_id_hash();
    if data.len() < 12 {
        return None;
    }

    let b0 = data[0];
    let version = b0 >> 5;
    if version != 2 {
        return None;
    }

    let is_fast = (b0 & 0x02) != 0;
    if is_fast {
        // BLE v2 Fast Advertisement:
        // [b0(1)][data_len(1)][inner(data_len)][device_token(2)][extra_fields...]
        let inner_len = data[1] as usize;
        if inner_len < 9 || 2 + inner_len > data.len() {
            return None;
        }
        let inner = &data[2..2 + inner_len];
        let (endpoint_id, endpoint_info) = parse_inner_offline_advert(inner, &svc_hash)?;
        let trailer = &data[2 + inner_len..];
        let l2cap_psm = parse_extra_psm(trailer);
        return Some(ParsedBleAdvert {
            endpoint_id,
            endpoint_info,
            l2cap_psm,
        });
    }

    // Normal/extended BLE v2 Advertisement:
    // [b0(1)][svc_hash(3)][inner_len(4 BE)][inner(inner_len)][device_token(2)][extra_fields...]
    if &data[1..4] != &svc_hash {
        return None;
    }
    let inner_len = u32::from_be_bytes(data[4..8].try_into().ok()?) as usize;
    if inner_len < 9 || 8 + inner_len > data.len() {
        return None;
    }
    let inner = &data[8..8 + inner_len];
    let (endpoint_id, endpoint_info) = parse_inner_offline_advert(inner, &svc_hash)?;
    let trailer = &data[8 + inner_len..];
    let l2cap_psm = parse_extra_psm(trailer);

    Some(ParsedBleAdvert {
        endpoint_id,
        endpoint_info,
        l2cap_psm,
    })
}

fn parse_inner_offline_advert(
    inner: &[u8],
    expected_svc_hash: &[u8; 3],
) -> Option<(String, EndpointInfo)> {
    // [pcp(1)][svc_hash(3)][endpoint_id(4)][einfo_len(1)][einfo(einfo_len)][optional mac...]
    if inner.len() < 9 {
        return None;
    }
    if &inner[1..4] != expected_svc_hash {
        return None;
    }
    let endpoint_id = std::str::from_utf8(&inner[4..8]).ok()?.to_string();
    if !endpoint_id.chars().all(|c| c.is_ascii_alphanumeric()) {
        return None;
    }
    let einfo_len = inner[8] as usize;
    if 9 + einfo_len > inner.len() {
        return None;
    }
    let einfo = EndpointInfo::from_bytes(&inner[9..9 + einfo_len]).ok()?;
    Some((endpoint_id, einfo))
}

fn parse_extra_psm(trailer: &[u8]) -> Option<u16> {
    // trailer: [device_token(2)][extra_flags(1)][if flags&1: psm(2 BE)]
    if trailer.len() >= 5 && (trailer[2] & 0x01) != 0 {
        let psm = u16::from_be_bytes([trailer[3], trailer[4]]);
        if psm != 0 {
            return Some(psm);
        }
    }
    None
}

/// Builds the 15-byte legacy BLE advertisement header (`0xFEF3` service data)
/// containing the 10-byte Bloom filter for `"NearbySharing"` and 4-byte dedup hash.
pub fn build_receiver_header(
    full_advert: &[u8],
    extended_on_air: bool,
    l2cap_psm: Option<u16>,
) -> Vec<u8> {
    let mut dummy = [0u8; 128];
    rand::thread_rng().fill_bytes(&mut dummy);

    let bloom = build_bloom_filter(&[&dummy, NEARBY_SHARING_SERVICE_ID.as_bytes()]);
    let hash = chained_advertisement_hash(&dummy, &[full_advert]);

    let mut header = Vec::with_capacity(1 + BLOOM_FILTER_BYTES + ADVERTISEMENT_HASH_BYTES + 2);
    let mut version_byte = HEADER_VERSION_BYTE;
    if extended_on_air {
        version_byte |= HEADER_EXTENDED_BIT;
    }
    header.push(version_byte);
    header.extend_from_slice(&bloom);
    header.extend_from_slice(&hash);
    if let Some(psm) = l2cap_psm {
        header.extend_from_slice(&psm.to_be_bytes());
    }
    header
}

fn chained_advertisement_hash(dummy: &[u8], slots: &[&[u8]]) -> [u8; ADVERTISEMENT_HASH_BYTES] {
    let mut hash: [u8; 4] = Sha256::digest(dummy)[..4].try_into().unwrap();
    for slot in slots {
        let mut hasher = Sha256::new();
        hasher.update(hash);
        hasher.update(slot);
        hash = hasher.finalize()[..4].try_into().unwrap();
    }
    hash
}

fn build_bloom_filter(elements: &[&[u8]]) -> [u8; BLOOM_FILTER_BYTES] {
    let nbits = BLOOM_FILTER_BYTES * 8;
    let mut bytes = [0u8; BLOOM_FILTER_BYTES];
    for elem in elements {
        for pos in bloom_positions(elem, nbits) {
            bytes[pos / 8] |= 1 << (pos % 8);
        }
    }
    bytes
}

fn bloom_positions(element: &[u8], nbits: usize) -> [usize; 5] {
    let low = murmur3_x64_128_low(element);
    let hash1 = (low & 0xffff_ffff) as u32 as i32;
    let hash2 = ((low >> 32) & 0xffff_ffff) as u32 as i32;
    let mut out = [0usize; 5];
    for (idx, slot) in out.iter_mut().enumerate() {
        let i = (idx + 1) as i32;
        let mut combined = hash1.wrapping_add(i.wrapping_mul(hash2));
        if combined < 0 {
            combined = !combined;
        }
        *slot = (combined as usize) % nbits;
    }
    out
}

/// Canonical MurmurHash3 x64_128 (low 64-bit lane, seed = 0) matching Nearby's BloomFilter.
fn murmur3_x64_128_low(data: &[u8]) -> u64 {
    const C1: u64 = 0x87c3_7b91_1142_53d5;
    const C2: u64 = 0x4cf5_ad43_2745_937f;

    let mut h1: u64 = 0;
    let mut h2: u64 = 0;

    let nblocks = data.len() / 16;
    for i in 0..nblocks {
        let off = i * 16;
        let mut k1 = u64::from_le_bytes(data[off..off + 8].try_into().unwrap());
        let mut k2 = u64::from_le_bytes(data[off + 8..off + 16].try_into().unwrap());

        k1 = k1.wrapping_mul(C1).rotate_left(31).wrapping_mul(C2);
        h1 ^= k1;
        h1 = h1
            .rotate_left(27)
            .wrapping_add(h2)
            .wrapping_mul(5)
            .wrapping_add(0x52dc_e729);

        k2 = k2.wrapping_mul(C2).rotate_left(33).wrapping_mul(C1);
        h2 ^= k2;
        h2 = h2
            .rotate_left(31)
            .wrapping_add(h1)
            .wrapping_mul(5)
            .wrapping_add(0x3849_5ab5);
    }

    let tail = &data[nblocks * 16..];
    let mut k1: u64 = 0;
    let mut k2: u64 = 0;
    for idx in (8..tail.len()).rev() {
        k2 = (k2 << 8) | (tail[idx] as u64);
    }
    if tail.len() > 8 {
        k2 = k2.wrapping_mul(C2).rotate_left(33).wrapping_mul(C1);
        h2 ^= k2;
    }
    for idx in (0..tail.len().min(8)).rev() {
        k1 = (k1 << 8) | (tail[idx] as u64);
    }
    if !tail.is_empty() {
        k1 = k1.wrapping_mul(C1).rotate_left(31).wrapping_mul(C2);
        h1 ^= k1;
    }

    let len = data.len() as u64;
    h1 ^= len;
    h2 ^= len;
    h1 = h1.wrapping_add(h2);
    h2 = h2.wrapping_add(h1);
    h1 = fmix64(h1);
    h2 = fmix64(h2);
    h1.wrapping_add(h2)
}

fn fmix64(mut k: u64) -> u64 {
    k ^= k >> 33;
    k = k.wrapping_mul(0xff51_afd7_ed55_8ccd);
    k ^= k >> 33;
    k = k.wrapping_mul(0xc4ce_b9fe_1a85_ec53);
    k ^= k >> 33;
    k
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::advertisement::{DeviceType, EndpointInfo};

    #[test]
    fn receiver_service_data_embeds_endpoint_id_and_hash() {
        let info = EndpointInfo::new_public("fedora", DeviceType::Laptop);
        let einfo_bytes = info.to_bytes();
        let sd = build_receiver_service_data(b"YVQI", &einfo_bytes, [0x12, 0x34], None);

        assert_eq!(sd[0], 0x48);
        assert_eq!(&sd[1..4], &[0xFC, 0x9F, 0x5E]);
        assert_eq!(sd[8], 0x23);
        assert_eq!(&sd[9..12], &[0xFC, 0x9F, 0x5E]);
        assert_eq!(&sd[12..16], b"YVQI");
        assert_eq!(sd[16] as usize, einfo_bytes.len());
        assert_eq!(&sd[17..17 + einfo_bytes.len()], einfo_bytes.as_slice());

        let header = build_receiver_header(&sd, true, None);
        assert_eq!(header.len(), 15);
        assert_eq!(header[0], 0x51); // version=2(0x40) | extended(0x10) | slots=1(0x01)
    }

    #[test]
    fn receiver_service_data_roundtrips_through_parser() {
        let info = EndpointInfo::new_public("Pixel 10 Pro XL", DeviceType::Phone);
        let einfo_bytes = info.to_bytes();
        let sd = build_receiver_service_data(b"PX10", &einfo_bytes, [0xAB, 0xCD], Some(192));

        let parsed = parse_receiver_service_data(&sd).expect("valid BLE advert");
        assert_eq!(parsed.endpoint_id, "PX10");
        assert_eq!(parsed.endpoint_info.device_name.as_deref(), Some("Pixel 10 Pro XL"));
        assert_eq!(parsed.endpoint_info.device_type, DeviceType::Phone);
        assert_eq!(parsed.l2cap_psm, Some(192));

        // Legacy 15-byte header should cleanly return None
        let header = build_receiver_header(&sd, true, Some(192));
        assert!(parse_receiver_service_data(&header).is_none());
    }

    #[test]
    fn bloom_filter_contains_nearby_sharing() {
        let bloom = build_bloom_filter(&[NEARBY_SHARING_SERVICE_ID.as_bytes()]);
        for pos in bloom_positions(NEARBY_SHARING_SERVICE_ID.as_bytes(), 80) {
            assert_ne!(bloom[pos / 8] & (1 << (pos % 8)), 0);
        }
    }
}
