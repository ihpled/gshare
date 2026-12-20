//! Wire-format Protocol Buffer definitions matching Google's official Nearby
//! Connections, Nearby Sharing (Quick Share), UKEY2, and SecureMessage schemas.

use prost::Message;

// ============================================================================
// UKEY2 (proto/ukey.proto)
// ============================================================================

pub mod ukey {
    use super::*;

    #[derive(Clone, Copy, Debug, PartialEq, Eq, prost::Enumeration)]
    #[repr(i32)]
    pub enum MessageType {
        UnknownDoNotUse = 0,
        Alert = 1,
        ClientInit = 2,
        ServerInit = 3,
        ClientFinish = 4,
    }

    #[derive(Clone, Copy, Debug, PartialEq, Eq, prost::Enumeration)]
    #[repr(i32)]
    pub enum HandshakeCipher {
        Reserved = 0,
        P256Sha512 = 100,
        Curve25519Sha512 = 200,
    }

    #[derive(Clone, PartialEq, Message)]
    pub struct Ukey2Message {
        #[prost(enumeration = "MessageType", optional, tag = "1")]
        pub message_type: Option<i32>,
        #[prost(bytes = "vec", optional, tag = "2")]
        pub message_data: Option<Vec<u8>>,
    }

    #[derive(Clone, PartialEq, Message)]
    pub struct Ukey2Alert {
        #[prost(int32, optional, tag = "1")]
        pub alert_type: Option<i32>,
        #[prost(string, optional, tag = "2")]
        pub error_message: Option<String>,
    }

    #[derive(Clone, PartialEq, Message)]
    pub struct CipherCommitment {
        #[prost(enumeration = "HandshakeCipher", optional, tag = "1")]
        pub handshake_cipher: Option<i32>,
        #[prost(bytes = "vec", optional, tag = "2")]
        pub commitment: Option<Vec<u8>>,
    }

    #[derive(Clone, PartialEq, Message)]
    pub struct Ukey2ClientInit {
        #[prost(int32, optional, tag = "1")]
        pub version: Option<i32>,
        #[prost(bytes = "vec", optional, tag = "2")]
        pub random: Option<Vec<u8>>,
        #[prost(message, repeated, tag = "3")]
        pub cipher_commitments: Vec<CipherCommitment>,
        #[prost(string, optional, tag = "4")]
        pub next_protocol: Option<String>,
    }

    #[derive(Clone, PartialEq, Message)]
    pub struct Ukey2ServerInit {
        #[prost(int32, optional, tag = "1")]
        pub version: Option<i32>,
        #[prost(bytes = "vec", optional, tag = "2")]
        pub random: Option<Vec<u8>>,
        #[prost(enumeration = "HandshakeCipher", optional, tag = "3")]
        pub handshake_cipher: Option<i32>,
        #[prost(bytes = "vec", optional, tag = "4")]
        pub public_key: Option<Vec<u8>>,
    }

    #[derive(Clone, PartialEq, Message)]
    pub struct Ukey2ClientFinished {
        #[prost(bytes = "vec", optional, tag = "1")]
        pub public_key: Option<Vec<u8>>,
    }
}

// ============================================================================
// SecureMessage & SecureGCM (proto/securemessage.proto, securegcm.proto,
// device_to_device_messages.proto)
// ============================================================================

pub mod securemessage {
    use super::*;

    #[derive(Clone, Copy, Debug, PartialEq, Eq, prost::Enumeration)]
    #[repr(i32)]
    pub enum SigScheme {
        HmacSha256 = 1,
        EcdsaP256Sha256 = 2,
        Rsa2048Sha256 = 3,
    }

    #[derive(Clone, Copy, Debug, PartialEq, Eq, prost::Enumeration)]
    #[repr(i32)]
    pub enum EncScheme {
        None = 1,
        Aes256Cbc = 2,
    }

    #[derive(Clone, Copy, Debug, PartialEq, Eq, prost::Enumeration)]
    #[repr(i32)]
    pub enum PublicKeyType {
        EcP256 = 1,
        Rsa2048 = 2,
        Dh2048Modp = 3,
    }

    #[derive(Clone, Copy, Debug, PartialEq, Eq, prost::Enumeration)]
    #[repr(i32)]
    pub enum GcmMessageType {
        Enrollment = 0,
        DeviceToDeviceResponderHelloPayload = 12,
        DeviceToDeviceMessage = 13,
    }

    #[derive(Clone, PartialEq, Message)]
    pub struct SecureMessage {
        #[prost(bytes = "vec", required, tag = "1")]
        pub header_and_body: Vec<u8>,
        #[prost(bytes = "vec", required, tag = "2")]
        pub signature: Vec<u8>,
    }

    #[derive(Clone, PartialEq, Message)]
    pub struct Header {
        #[prost(enumeration = "SigScheme", required, tag = "1")]
        pub signature_scheme: i32,
        #[prost(enumeration = "EncScheme", required, tag = "2")]
        pub encryption_scheme: i32,
        #[prost(bytes = "vec", optional, tag = "3")]
        pub verification_key_id: Option<Vec<u8>>,
        #[prost(bytes = "vec", optional, tag = "4")]
        pub decryption_key_id: Option<Vec<u8>>,
        #[prost(bytes = "vec", optional, tag = "5")]
        pub iv: Option<Vec<u8>>,
        #[prost(bytes = "vec", optional, tag = "6")]
        pub public_metadata: Option<Vec<u8>>,
        #[prost(uint32, optional, tag = "7")]
        pub associated_data_length: Option<u32>,
    }

    #[derive(Clone, PartialEq, Message)]
    pub struct HeaderAndBodyInternal {
        #[prost(bytes = "vec", required, tag = "1")]
        pub header: Vec<u8>,
        #[prost(bytes = "vec", required, tag = "2")]
        pub body: Vec<u8>,
    }

    #[derive(Clone, PartialEq, Message)]
    pub struct EcP256PublicKey {
        #[prost(bytes = "vec", required, tag = "1")]
        pub x: Vec<u8>,
        #[prost(bytes = "vec", required, tag = "2")]
        pub y: Vec<u8>,
    }

    #[derive(Clone, PartialEq, Message)]
    pub struct GenericPublicKey {
        #[prost(enumeration = "PublicKeyType", required, tag = "1")]
        pub key_type: i32,
        #[prost(message, optional, tag = "2")]
        pub ec_p256_public_key: Option<EcP256PublicKey>,
    }

    #[derive(Clone, PartialEq, Message)]
    pub struct GcmMetadata {
        #[prost(enumeration = "GcmMessageType", required, tag = "1")]
        pub message_type: i32,
        #[prost(int32, optional, tag = "2")]
        pub version: Option<i32>,
    }

    #[derive(Clone, PartialEq, Message)]
    pub struct DeviceToDeviceMessage {
        #[prost(bytes = "vec", optional, tag = "1")]
        pub message: Option<Vec<u8>>,
        #[prost(int32, optional, tag = "2")]
        pub sequence_number: Option<i32>,
    }
}

// ============================================================================
// Nearby Connections Offline Wire Formats (proto/offline_wire_formats.proto)
// ============================================================================

pub mod offline {
    use super::*;

    #[derive(Clone, Copy, Debug, PartialEq, Eq, prost::Enumeration)]
    #[repr(i32)]
    pub enum Version {
        UnknownVersion = 0,
        V1 = 1,
    }

    #[derive(Clone, Copy, Debug, PartialEq, Eq, prost::Enumeration)]
    #[repr(i32)]
    pub enum FrameType {
        UnknownFrameType = 0,
        ConnectionRequest = 1,
        ConnectionResponse = 2,
        PayloadTransfer = 3,
        BandwidthUpgradeNegotiation = 4,
        KeepAlive = 5,
        Disconnection = 6,
        PairedKeyEncryption = 7,
        AuthenticationMessage = 8,
        AuthenticationResult = 9,
        AutoResume = 10,
        AutoReconnect = 11,
        BandwidthUpgradeRetry = 12,
    }

    #[derive(Clone, Copy, Debug, PartialEq, Eq, prost::Enumeration)]
    #[repr(i32)]
    pub enum Medium {
        UnknownMedium = 0,
        Mdns = 1,
        Bluetooth = 2,
        WifiHotspot = 3,
        Ble = 4,
        WifiLan = 5,
        WifiAware = 6,
        Nfc = 7,
        WifiDirect = 8,
        WebRtc = 9,
        BleL2cap = 10,
        Usb = 11,
        WebRtcNonCellular = 12,
        Awdl = 13,
        WifiAwareR4 = 14,
    }

    #[derive(Clone, Copy, Debug, PartialEq, Eq, prost::Enumeration)]
    #[repr(i32)]
    pub enum ResponseStatus {
        UnknownResponseStatus = 0,
        Accept = 1,
        Reject = 2,
    }

    #[derive(Clone, Copy, Debug, PartialEq, Eq, prost::Enumeration)]
    #[repr(i32)]
    pub enum PacketType {
        UnknownPacketType = 0,
        Data = 1,
        Control = 2,
        PayloadAck = 3,
    }

    #[derive(Clone, Copy, Debug, PartialEq, Eq, prost::Enumeration)]
    #[repr(i32)]
    pub enum PayloadType {
        UnknownPayloadType = 0,
        Bytes = 1,
        File = 2,
        Stream = 3,
    }

    #[derive(Clone, Copy, Debug, PartialEq, Eq, prost::Enumeration)]
    #[repr(i32)]
    pub enum ControlEventType {
        UnknownEventType = 0,
        PayloadError = 1,
        PayloadCanceled = 2,
        PayloadReceivedAck = 3,
    }

    #[derive(Clone, Copy, Debug, PartialEq, Eq, prost::Enumeration)]
    #[repr(i32)]
    pub enum BwuEventType {
        UnknownEventType = 0,
        UpgradePathAvailable = 1,
        LastWriteToPriorChannel = 2,
        SafeToClosePriorChannel = 3,
        ClientIntroduction = 4,
        UpgradeFailure = 5,
        ClientIntroductionAck = 6,
        UpgradePathRequest = 7,
    }

    pub const CHUNK_FLAG_LAST: i32 = 0x1;

    #[derive(Clone, PartialEq, Message)]
    pub struct OfflineFrame {
        #[prost(enumeration = "Version", optional, tag = "1")]
        pub version: Option<i32>,
        #[prost(message, optional, tag = "2")]
        pub v1: Option<V1Frame>,
    }

    #[derive(Clone, PartialEq, Message)]
    pub struct V1Frame {
        #[prost(enumeration = "FrameType", optional, tag = "1")]
        pub frame_type: Option<i32>,
        #[prost(message, optional, tag = "2")]
        pub connection_request: Option<ConnectionRequestFrame>,
        #[prost(message, optional, tag = "3")]
        pub connection_response: Option<ConnectionResponseFrame>,
        #[prost(message, optional, tag = "4")]
        pub payload_transfer: Option<PayloadTransferFrame>,
        #[prost(message, optional, tag = "5")]
        pub bandwidth_upgrade_negotiation: Option<BandwidthUpgradeNegotiationFrame>,
        #[prost(message, optional, tag = "6")]
        pub keep_alive: Option<KeepAliveFrame>,
        #[prost(message, optional, tag = "7")]
        pub disconnection: Option<DisconnectionFrame>,
    }

    #[derive(Clone, PartialEq, Message)]
    pub struct MediumRole {
        #[prost(bool, optional, tag = "1")]
        pub support_wifi_direct_group_owner: Option<bool>,
        #[prost(bool, optional, tag = "2")]
        pub support_wifi_direct_group_client: Option<bool>,
        #[prost(bool, optional, tag = "3")]
        pub support_wifi_hotspot_host: Option<bool>,
        #[prost(bool, optional, tag = "4")]
        pub support_wifi_hotspot_client: Option<bool>,
        #[prost(bool, optional, tag = "5")]
        pub support_wifi_aware_publisher: Option<bool>,
        #[prost(bool, optional, tag = "6")]
        pub support_wifi_aware_subscriber: Option<bool>,
    }

    #[derive(Clone, PartialEq, Message)]
    pub struct MediumMetadata {
        #[prost(bool, optional, tag = "1")]
        pub supports_5_ghz: Option<bool>,
        #[prost(string, optional, tag = "2")]
        pub bssid: Option<String>,
        #[prost(bytes = "vec", optional, tag = "3")]
        pub ip_address: Option<Vec<u8>>,
        #[prost(bool, optional, tag = "4")]
        pub supports_6_ghz: Option<bool>,
        #[prost(bool, optional, tag = "5")]
        pub mobile_radio: Option<bool>,
        #[prost(int32, optional, tag = "6")]
        pub ap_frequency: Option<i32>,
        #[prost(message, optional, tag = "12")]
        pub medium_role: Option<MediumRole>,
    }

    #[derive(Clone, PartialEq, Message)]
    pub struct ConnectionRequestFrame {
        #[prost(string, optional, tag = "1")]
        pub endpoint_id: Option<String>,
        #[prost(string, optional, tag = "2")]
        pub endpoint_name: Option<String>,
        #[prost(bytes = "vec", optional, tag = "3")]
        pub handshake_data: Option<Vec<u8>>,
        #[prost(int32, optional, tag = "4")]
        pub nonce: Option<i32>,
        #[prost(enumeration = "Medium", repeated, packed = "false", tag = "5")]
        pub mediums: Vec<i32>,
        #[prost(bytes = "vec", optional, tag = "6")]
        pub endpoint_info: Option<Vec<u8>>,
        #[prost(message, optional, tag = "7")]
        pub medium_metadata: Option<MediumMetadata>,
        #[prost(int32, optional, tag = "8")]
        pub keep_alive_interval_millis: Option<i32>,
        #[prost(int32, optional, tag = "9")]
        pub keep_alive_timeout_millis: Option<i32>,
    }

    #[derive(Clone, Copy, Debug, PartialEq, Eq, prost::Enumeration)]
    #[repr(i32)]
    pub enum OsInfoType {
        UnknownOsType = 0,
        Android = 1,
        ChromeOs = 2,
        Windows = 3,
        Apple = 4,
        Linux = 100,
    }

    #[derive(Clone, PartialEq, Message)]
    pub struct OsInfo {
        #[prost(enumeration = "OsInfoType", optional, tag = "1")]
        pub os_type: Option<i32>,
    }

    #[derive(Clone, PartialEq, Message)]
    pub struct ConnectionResponseFrame {
        #[prost(int32, optional, tag = "1")]
        pub status: Option<i32>,
        #[prost(bytes = "vec", optional, tag = "2")]
        pub handshake_data: Option<Vec<u8>>,
        #[prost(enumeration = "ResponseStatus", optional, tag = "3")]
        pub response: Option<i32>,
        #[prost(message, optional, tag = "4")]
        pub os_info: Option<OsInfo>,
        #[prost(int32, optional, tag = "9")]
        pub keep_alive_timeout_millis: Option<i32>,
        #[prost(string, optional, tag = "10")]
        pub wifi_direct_device_name: Option<String>,
    }

    #[derive(Clone, PartialEq, Message)]
    pub struct PayloadHeader {
        #[prost(int64, optional, tag = "1")]
        pub id: Option<i64>,
        #[prost(enumeration = "PayloadType", optional, tag = "2")]
        pub payload_type: Option<i32>,
        #[prost(int64, optional, tag = "3")]
        pub total_size: Option<i64>,
        #[prost(bool, optional, tag = "4")]
        pub is_sensitive: Option<bool>,
        #[prost(string, optional, tag = "5")]
        pub file_name: Option<String>,
        #[prost(string, optional, tag = "6")]
        pub parent_folder: Option<String>,
        #[prost(int64, optional, tag = "7")]
        pub last_modified_timestamp_millis: Option<i64>,
    }

    #[derive(Clone, PartialEq, Message)]
    pub struct PayloadChunk {
        #[prost(int32, optional, tag = "1")]
        pub flags: Option<i32>,
        #[prost(int64, optional, tag = "2")]
        pub offset: Option<i64>,
        #[prost(bytes = "vec", optional, tag = "3")]
        pub body: Option<Vec<u8>>,
        #[prost(int32, optional, tag = "4")]
        pub index: Option<i32>,
    }

    #[derive(Clone, PartialEq, Message)]
    pub struct ControlMessage {
        #[prost(enumeration = "ControlEventType", optional, tag = "1")]
        pub event: Option<i32>,
        #[prost(int64, optional, tag = "2")]
        pub offset: Option<i64>,
    }

    #[derive(Clone, PartialEq, Message)]
    pub struct PayloadTransferFrame {
        #[prost(enumeration = "PacketType", optional, tag = "1")]
        pub packet_type: Option<i32>,
        #[prost(message, optional, tag = "2")]
        pub payload_header: Option<PayloadHeader>,
        #[prost(message, optional, tag = "3")]
        pub payload_chunk: Option<PayloadChunk>,
        #[prost(message, optional, tag = "4")]
        pub control_message: Option<ControlMessage>,
    }

    #[derive(Clone, PartialEq, Message)]
    pub struct ServiceAddress {
        #[prost(bytes = "vec", optional, tag = "1")]
        pub ip_address: Option<Vec<u8>>,
        #[prost(int32, optional, tag = "2")]
        pub port: Option<i32>,
    }

    #[derive(Clone, PartialEq, Message)]
    pub struct WifiHotspotCredentials {
        #[prost(string, optional, tag = "1")]
        pub ssid: Option<String>,
        #[prost(string, optional, tag = "2")]
        pub password: Option<String>,
        #[prost(int32, optional, tag = "3")]
        pub port: Option<i32>,
        #[prost(string, optional, tag = "4")]
        pub gateway: Option<String>,
        #[prost(int32, optional, tag = "5")]
        pub frequency: Option<i32>,
        #[prost(message, repeated, tag = "6")]
        pub address_candidates: Vec<ServiceAddress>,
    }

    #[derive(Clone, PartialEq, Message)]
    pub struct WifiLanSocket {
        #[prost(bytes = "vec", optional, tag = "1")]
        pub ip_address: Option<Vec<u8>>,
        #[prost(int32, optional, tag = "2")]
        pub wifi_port: Option<i32>,
        #[prost(message, repeated, tag = "3")]
        pub address_candidates: Vec<ServiceAddress>,
    }

    #[derive(Clone, PartialEq, Message)]
    pub struct WifiDirectCredentials {
        #[prost(string, optional, tag = "1")]
        pub ssid: Option<String>,
        #[prost(string, optional, tag = "2")]
        pub password: Option<String>,
        #[prost(int32, optional, tag = "3")]
        pub port: Option<i32>,
        #[prost(int32, optional, tag = "4")]
        pub frequency: Option<i32>,
        #[prost(string, optional, tag = "5")]
        pub gateway: Option<String>,
        #[prost(bytes = "vec", optional, tag = "6")]
        pub ip_v6_address: Option<Vec<u8>>,
        #[prost(string, optional, tag = "8")]
        pub pin: Option<String>,
        #[prost(string, optional, tag = "9")]
        pub device_name: Option<String>,
    }

    #[derive(Clone, PartialEq, Message)]
    pub struct UpgradePathRequest {
        #[prost(enumeration = "Medium", repeated, packed = "true", tag = "1")]
        pub mediums: Vec<i32>,
        #[prost(message, optional, tag = "2")]
        pub medium_meta_data: Option<MediumMetadata>,
    }

    #[derive(Clone, PartialEq, Message)]
    pub struct UpgradePathInfo {
        #[prost(enumeration = "Medium", optional, tag = "1")]
        pub medium: Option<i32>,
        #[prost(message, optional, tag = "2")]
        pub wifi_hotspot_credentials: Option<WifiHotspotCredentials>,
        #[prost(message, optional, tag = "3")]
        pub wifi_lan_socket: Option<WifiLanSocket>,
        #[prost(message, optional, tag = "6")]
        pub wifi_direct_credentials: Option<WifiDirectCredentials>,
        #[prost(bool, optional, tag = "7")]
        pub supports_disabling_encryption: Option<bool>,
        #[prost(bool, optional, tag = "9")]
        pub supports_client_introduction_ack: Option<bool>,
        #[prost(message, optional, tag = "10")]
        pub upgrade_path_request: Option<UpgradePathRequest>,
    }

    #[derive(Clone, PartialEq, Message)]
    pub struct ClientIntroduction {
        #[prost(string, optional, tag = "1")]
        pub endpoint_id: Option<String>,
        #[prost(bool, optional, tag = "2")]
        pub supports_disabling_encryption: Option<bool>,
        #[prost(string, optional, tag = "3")]
        pub last_endpoint_id: Option<String>,
    }

    #[derive(Clone, PartialEq, Message)]
    pub struct ClientIntroductionAck {}

    #[derive(Clone, PartialEq, Message)]
    pub struct SafeToClosePriorChannel {
        #[prost(int32, optional, tag = "1")]
        pub sta_frequency: Option<i32>,
    }

    #[derive(Clone, PartialEq, Message)]
    pub struct BandwidthUpgradeNegotiationFrame {
        #[prost(enumeration = "BwuEventType", optional, tag = "1")]
        pub event_type: Option<i32>,
        #[prost(message, optional, tag = "2")]
        pub upgrade_path_info: Option<UpgradePathInfo>,
        #[prost(message, optional, tag = "3")]
        pub client_introduction: Option<ClientIntroduction>,
        #[prost(message, optional, tag = "4")]
        pub client_introduction_ack: Option<ClientIntroductionAck>,
        #[prost(message, optional, tag = "5")]
        pub safe_to_close_prior_channel: Option<SafeToClosePriorChannel>,
    }

    #[derive(Clone, PartialEq, Message)]
    pub struct KeepAliveFrame {
        #[prost(bool, optional, tag = "1")]
        pub ack: Option<bool>,
        #[prost(uint32, optional, tag = "2")]
        pub seq_num: Option<u32>,
    }

    #[derive(Clone, PartialEq, Message)]
    pub struct DisconnectionFrame {
        #[prost(bool, optional, tag = "1")]
        pub request_safe_to_disconnect: Option<bool>,
        #[prost(bool, optional, tag = "2")]
        pub ack_safe_to_disconnect: Option<bool>,
    }

    impl OfflineFrame {
        pub fn connection_request(req: ConnectionRequestFrame) -> Self {
            Self {
                version: Some(Version::V1 as i32),
                v1: Some(V1Frame {
                    frame_type: Some(FrameType::ConnectionRequest as i32),
                    connection_request: Some(req),
                    ..Default::default()
                }),
            }
        }

        pub fn connection_response_accept() -> Self {
            Self {
                version: Some(Version::V1 as i32),
                v1: Some(V1Frame {
                    frame_type: Some(FrameType::ConnectionResponse as i32),
                    connection_response: Some(ConnectionResponseFrame {
                        status: Some(0),
                        response: Some(ResponseStatus::Accept as i32),
                        os_info: Some(OsInfo {
                            os_type: Some(OsInfoType::Windows as i32),
                        }),
                        ..Default::default()
                    }),
                    ..Default::default()
                }),
            }
        }

        pub fn payload_transfer(pt: PayloadTransferFrame) -> Self {
            Self {
                version: Some(Version::V1 as i32),
                v1: Some(V1Frame {
                    frame_type: Some(FrameType::PayloadTransfer as i32),
                    payload_transfer: Some(pt),
                    ..Default::default()
                }),
            }
        }

        pub fn keep_alive(ack: bool, seq_num: Option<u32>) -> Self {
            Self {
                version: Some(Version::V1 as i32),
                v1: Some(V1Frame {
                    frame_type: Some(FrameType::KeepAlive as i32),
                    keep_alive: Some(KeepAliveFrame {
                        ack: Some(ack),
                        seq_num,
                    }),
                    ..Default::default()
                }),
            }
        }

        pub fn disconnection(request_safe: bool, ack_safe: bool) -> Self {
            Self {
                version: Some(Version::V1 as i32),
                v1: Some(V1Frame {
                    frame_type: Some(FrameType::Disconnection as i32),
                    disconnection: Some(DisconnectionFrame {
                        request_safe_to_disconnect: Some(request_safe),
                        ack_safe_to_disconnect: Some(ack_safe),
                    }),
                    ..Default::default()
                }),
            }
        }

        pub fn bwu(frame: BandwidthUpgradeNegotiationFrame) -> Self {
            Self {
                version: Some(Version::V1 as i32),
                v1: Some(V1Frame {
                    frame_type: Some(FrameType::BandwidthUpgradeNegotiation as i32),
                    bandwidth_upgrade_negotiation: Some(frame),
                    ..Default::default()
                }),
            }
        }

        pub fn bwu_wifi_lan_path_available(ips: &[std::net::Ipv4Addr], port: u16) -> Self {
            let candidates: Vec<ServiceAddress> = ips
                .iter()
                .map(|ip| ServiceAddress {
                    ip_address: Some(ip.octets().to_vec()),
                    port: Some(port as i32),
                })
                .collect();
            let primary = ips.first().map(|ip| ip.octets().to_vec());
            Self::bwu(BandwidthUpgradeNegotiationFrame {
                event_type: Some(BwuEventType::UpgradePathAvailable as i32),
                upgrade_path_info: Some(UpgradePathInfo {
                    medium: Some(Medium::WifiLan as i32),
                    wifi_lan_socket: Some(WifiLanSocket {
                        ip_address: primary,
                        wifi_port: Some(port as i32),
                        address_candidates: candidates,
                    }),
                    supports_disabling_encryption: Some(false),
                    supports_client_introduction_ack: Some(true),
                    ..Default::default()
                }),
                ..Default::default()
            })
        }

        pub fn bwu_upgrade_path_request(
            preferred: Medium,
            mediums: &[Medium],
            supports_5_ghz: bool,
        ) -> Self {
            Self::bwu(BandwidthUpgradeNegotiationFrame {
                event_type: Some(BwuEventType::UpgradePathRequest as i32),
                upgrade_path_info: Some(UpgradePathInfo {
                    medium: Some(preferred as i32),
                    upgrade_path_request: Some(UpgradePathRequest {
                        mediums: mediums.iter().map(|m| *m as i32).collect(),
                        medium_meta_data: Some(MediumMetadata {
                            supports_5_ghz: Some(supports_5_ghz),
                            medium_role: Some(MediumRole {
                                support_wifi_direct_group_owner: Some(false),
                                support_wifi_direct_group_client: Some(true),
                                support_wifi_hotspot_host: Some(false),
                                support_wifi_hotspot_client: Some(true),
                                support_wifi_aware_publisher: Some(false),
                                support_wifi_aware_subscriber: Some(false),
                            }),
                            ..Default::default()
                        }),
                    }),
                    ..Default::default()
                }),
                ..Default::default()
            })
        }

        pub fn bwu_client_introduction(
            endpoint_id: &str,
            supports_disabling_encryption: bool,
        ) -> Self {
            Self::bwu(BandwidthUpgradeNegotiationFrame {
                event_type: Some(BwuEventType::ClientIntroduction as i32),
                client_introduction: Some(ClientIntroduction {
                    endpoint_id: Some(endpoint_id.to_string()),
                    supports_disabling_encryption: Some(supports_disabling_encryption),
                    last_endpoint_id: None,
                }),
                ..Default::default()
            })
        }

        pub fn bwu_client_introduction_ack() -> Self {
            Self::bwu(BandwidthUpgradeNegotiationFrame {
                event_type: Some(BwuEventType::ClientIntroductionAck as i32),
                client_introduction_ack: Some(ClientIntroductionAck {}),
                ..Default::default()
            })
        }

        pub fn bwu_last_write_to_prior_channel() -> Self {
            Self::bwu(BandwidthUpgradeNegotiationFrame {
                event_type: Some(BwuEventType::LastWriteToPriorChannel as i32),
                ..Default::default()
            })
        }

        pub fn bwu_safe_to_close_prior_channel() -> Self {
            Self::bwu(BandwidthUpgradeNegotiationFrame {
                event_type: Some(BwuEventType::SafeToClosePriorChannel as i32),
                ..Default::default()
            })
        }

        pub fn bwu_upgrade_failure(info: UpgradePathInfo) -> Self {
            Self::bwu(BandwidthUpgradeNegotiationFrame {
                event_type: Some(BwuEventType::UpgradeFailure as i32),
                upgrade_path_info: Some(info),
                ..Default::default()
            })
        }
    }
}

// ============================================================================
// Nearby Sharing / Quick Share Wire Format (proto/wire_format.proto)
// ============================================================================

pub mod sharing {
    use super::*;

    #[derive(Clone, Copy, Debug, PartialEq, Eq, prost::Enumeration)]
    #[repr(i32)]
    pub enum Version {
        UnknownVersion = 0,
        V1 = 1,
    }

    #[derive(Clone, Copy, Debug, PartialEq, Eq, prost::Enumeration)]
    #[repr(i32)]
    pub enum FrameType {
        UnknownFrameType = 0,
        Introduction = 1,
        Response = 2,
        PairedKeyEncryption = 3,
        PairedKeyResult = 4,
        CertificateInfo = 5,
        Cancel = 6,
        ProgressUpdate = 7,
        Bindings = 8,
    }

    #[derive(Clone, Copy, Debug, PartialEq, Eq, prost::Enumeration)]
    #[repr(i32)]
    pub enum FileType {
        Unknown = 0,
        Image = 1,
        Video = 2,
        AndroidApp = 3,
        Audio = 4,
        Document = 5,
        ContactCard = 6,
    }

    #[derive(Clone, Copy, Debug, PartialEq, Eq, prost::Enumeration)]
    #[repr(i32)]
    pub enum TextType {
        Unknown = 0,
        Text = 1,
        Url = 2,
        Address = 3,
        PhoneNumber = 4,
    }

    #[derive(Clone, Copy, Debug, PartialEq, Eq, prost::Enumeration)]
    #[repr(i32)]
    pub enum SharingUseCase {
        Unknown = 0,
        NearbyShare = 1,
        RemoteCopy = 2,
        TapToShare = 9,
        FileSync = 10,
    }

    #[derive(Clone, Copy, Debug, PartialEq, Eq, prost::Enumeration)]
    #[repr(i32)]
    pub enum ResponseStatus {
        Unknown = 0,
        Accept = 1,
        Reject = 2,
        NotEnoughSpace = 3,
        UnsupportedAttachmentType = 4,
        TimedOut = 5,
    }

    #[derive(Clone, Copy, Debug, PartialEq, Eq, prost::Enumeration)]
    #[repr(i32)]
    pub enum PairedKeyResultStatus {
        Unknown = 0,
        Success = 1,
        Fail = 2,
        Unable = 3,
        ShouldProvision = 4,
    }

    #[derive(Clone, Copy, Debug, PartialEq, Eq, prost::Enumeration)]
    #[repr(i32)]
    pub enum OsType {
        UnknownOsType = 0,
        Android = 1,
        ChromeOs = 2,
        Ios = 3,
        Windows = 4,
        MacOs = 5,
    }

    #[derive(Clone, PartialEq, Message)]
    pub struct FileMetadata {
        #[prost(string, optional, tag = "1")]
        pub name: Option<String>,
        #[prost(enumeration = "FileType", optional, tag = "2")]
        pub file_type: Option<i32>,
        #[prost(int64, optional, tag = "3")]
        pub payload_id: Option<i64>,
        #[prost(int64, optional, tag = "4")]
        pub size: Option<i64>,
        #[prost(string, optional, tag = "5")]
        pub mime_type: Option<String>,
        #[prost(int64, optional, tag = "6")]
        pub id: Option<i64>,
        #[prost(string, optional, tag = "7")]
        pub parent_folder: Option<String>,
        #[prost(int64, optional, tag = "8")]
        pub attachment_hash: Option<i64>,
        #[prost(bool, optional, tag = "9")]
        pub is_sensitive_content: Option<bool>,
    }

    #[derive(Clone, PartialEq, Message)]
    pub struct TextMetadata {
        #[prost(string, optional, tag = "2")]
        pub text_title: Option<String>,
        #[prost(enumeration = "TextType", optional, tag = "3")]
        pub text_type: Option<i32>,
        #[prost(int64, optional, tag = "4")]
        pub payload_id: Option<i64>,
        #[prost(int64, optional, tag = "5")]
        pub size: Option<i64>,
        #[prost(int64, optional, tag = "6")]
        pub id: Option<i64>,
        #[prost(bool, optional, tag = "7")]
        pub is_sensitive_text: Option<bool>,
    }

    #[derive(Clone, PartialEq, Message)]
    pub struct WifiCredentialsMetadata {
        #[prost(string, optional, tag = "2")]
        pub ssid: Option<String>,
        #[prost(int32, optional, tag = "3")]
        pub security_type: Option<i32>,
        #[prost(int64, optional, tag = "4")]
        pub payload_id: Option<i64>,
        #[prost(int64, optional, tag = "5")]
        pub id: Option<i64>,
    }

    #[derive(Clone, PartialEq, Message)]
    pub struct Frame {
        #[prost(enumeration = "Version", optional, tag = "1")]
        pub version: Option<i32>,
        #[prost(message, optional, tag = "2")]
        pub v1: Option<V1Frame>,
    }

    #[derive(Clone, PartialEq, Message)]
    pub struct V1Frame {
        #[prost(enumeration = "FrameType", optional, tag = "1")]
        pub frame_type: Option<i32>,
        #[prost(message, optional, tag = "2")]
        pub introduction: Option<IntroductionFrame>,
        #[prost(message, optional, tag = "3")]
        pub connection_response: Option<ConnectionResponseFrame>,
        #[prost(message, optional, tag = "4")]
        pub paired_key_encryption: Option<PairedKeyEncryptionFrame>,
        #[prost(message, optional, tag = "5")]
        pub paired_key_result: Option<PairedKeyResultFrame>,
    }

    #[derive(Clone, PartialEq, Message)]
    pub struct IntroductionFrame {
        #[prost(message, repeated, tag = "1")]
        pub file_metadata: Vec<FileMetadata>,
        #[prost(message, repeated, tag = "2")]
        pub text_metadata: Vec<TextMetadata>,
        #[prost(string, optional, tag = "3")]
        pub required_package: Option<String>,
        #[prost(message, repeated, tag = "4")]
        pub wifi_credentials_metadata: Vec<WifiCredentialsMetadata>,
        #[prost(bool, optional, tag = "6")]
        pub start_transfer: Option<bool>,
        #[prost(enumeration = "SharingUseCase", optional, tag = "8")]
        pub use_case: Option<i32>,
    }

    #[derive(Clone, PartialEq, Message)]
    pub struct ConnectionResponseFrame {
        #[prost(enumeration = "ResponseStatus", optional, tag = "1")]
        pub status: Option<i32>,
    }

    #[derive(Clone, PartialEq, Message)]
    pub struct PairedKeyEncryptionFrame {
        #[prost(bytes = "vec", optional, tag = "1")]
        pub signed_data: Option<Vec<u8>>,
        #[prost(bytes = "vec", optional, tag = "2")]
        pub secret_id_hash: Option<Vec<u8>>,
        #[prost(bytes = "vec", optional, tag = "3")]
        pub optional_signed_data: Option<Vec<u8>>,
        #[prost(bytes = "vec", optional, tag = "4")]
        pub qr_code_handshake_data: Option<Vec<u8>>,
        #[prost(bool, optional, tag = "5")]
        pub supports_provisioning: Option<bool>,
    }

    #[derive(Clone, PartialEq, Message)]
    pub struct PairedKeyResultFrame {
        #[prost(enumeration = "PairedKeyResultStatus", optional, tag = "1")]
        pub status: Option<i32>,
        #[prost(enumeration = "OsType", optional, tag = "2")]
        pub os_type: Option<i32>,
    }

    impl Frame {
        pub fn paired_key_encryption(signed_data: Vec<u8>, secret_id_hash: Vec<u8>) -> Self {
            Self {
                version: Some(Version::V1 as i32),
                v1: Some(V1Frame {
                    frame_type: Some(FrameType::PairedKeyEncryption as i32),
                    paired_key_encryption: Some(PairedKeyEncryptionFrame {
                        signed_data: Some(signed_data),
                        secret_id_hash: Some(secret_id_hash),
                        ..Default::default()
                    }),
                    ..Default::default()
                }),
            }
        }

        pub fn paired_key_result(status: PairedKeyResultStatus) -> Self {
            Self {
                version: Some(Version::V1 as i32),
                v1: Some(V1Frame {
                    frame_type: Some(FrameType::PairedKeyResult as i32),
                    paired_key_result: Some(PairedKeyResultFrame {
                        status: Some(status as i32),
                        os_type: None,
                    }),
                    ..Default::default()
                }),
            }
        }

        pub fn introduction(intro: IntroductionFrame) -> Self {
            Self {
                version: Some(Version::V1 as i32),
                v1: Some(V1Frame {
                    frame_type: Some(FrameType::Introduction as i32),
                    introduction: Some(intro),
                    ..Default::default()
                }),
            }
        }

        pub fn response(status: ResponseStatus) -> Self {
            Self {
                version: Some(Version::V1 as i32),
                v1: Some(V1Frame {
                    frame_type: Some(FrameType::Response as i32),
                    connection_response: Some(ConnectionResponseFrame {
                        status: Some(status as i32),
                    }),
                    ..Default::default()
                }),
            }
        }

        pub fn cancel() -> Self {
            Self {
                version: Some(Version::V1 as i32),
                v1: Some(V1Frame {
                    frame_type: Some(FrameType::Cancel as i32),
                    ..Default::default()
                }),
            }
        }
    }
}
