use thiserror::Error;

pub type Result<T> = std::result::Result<T, ProtoError>;

#[derive(Debug, Error)]
pub enum ProtoError {
    #[error("protobuf decode error: {0}")]
    Decode(#[from] prost::DecodeError),

    #[error("base64 decode error: {0}")]
    Base64(#[from] base64::DecodeError),

    #[error("invalid advertisement or endpoint info: {0}")]
    InvalidAdvertisement(String),

    #[error("invalid UKEY2 handshake state: {0}")]
    InvalidState(String),

    #[error("UKEY2 alert received (type={alert_type:?}): {message}")]
    Ukey2Alert { alert_type: i32, message: String },

    #[error("UKEY2 handshake verification failed: {0}")]
    HandshakeFailed(String),

    #[error("invalid public key: {0}")]
    InvalidPublicKey(String),

    #[error("cryptographic error: {0}")]
    Crypto(String),

    #[error("invalid sequence number: expected {expected}, got {actual}")]
    SequenceMismatch { expected: i32, actual: i32 },
}
