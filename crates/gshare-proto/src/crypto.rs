//! UKEY2 authenticated Diffie-Hellman handshake, PIN derivation, and
//! `D2DConnectionContextV1` (`SecureMessage` AES-256-CBC + HMAC-SHA256).

use aes::Aes256;
use cbc::cipher::block_padding::Pkcs7;
use cbc::cipher::{BlockDecryptMut, BlockEncryptMut, KeyIvInit};
use hkdf::Hkdf;
use hmac::{Hmac, Mac};
use p256::elliptic_curve::sec1::ToEncodedPoint;
use p256::{PublicKey, SecretKey};
use prost::Message;
use rand::RngCore;
use sha2::{Digest, Sha256, Sha512};
use subtle::ConstantTimeEq;

use crate::error::{ProtoError, Result};
use crate::wire::securemessage::{
    DeviceToDeviceMessage, EcP256PublicKey, EncScheme, GcmMessageType, GcmMetadata,
    GenericPublicKey, Header, HeaderAndBodyInternal, PublicKeyType, SecureMessage, SigScheme,
};
use crate::wire::ukey::{
    CipherCommitment, HandshakeCipher, MessageType, Ukey2Alert, Ukey2ClientFinished,
    Ukey2ClientInit, Ukey2Message, Ukey2ServerInit,
};

type Aes256CbcEnc = cbc::Encryptor<Aes256>;
type Aes256CbcDec = cbc::Decryptor<Aes256>;
type HmacSha256 = Hmac<Sha256>;

const UKEY2_VERSION: i32 = 1;
const NONCE_LEN: usize = 32;
const NEXT_PROTOCOL: &str = "AES_256_CBC-HMAC_SHA256";
const SECURE_GCM_VERSION: i32 = 1;

/// `SHA-256("D2D")` — exact salt from `D2DCryptoOps.java`.
const D2D_SALT: [u8; 32] = [
    0x82, 0xAA, 0x55, 0xA0, 0xD3, 0x97, 0xF8, 0x83, 0x46, 0xCA, 0x1C, 0xEE, 0x8D, 0x39, 0x09,
    0xB9, 0x5F, 0x13, 0xFA, 0x7D, 0xEB, 0x1D, 0x4A, 0xB3, 0x83, 0x76, 0xB8, 0x25, 0x6D, 0xA8,
    0x55, 0x10,
];

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Ukey2Role {
    Client,
    Server,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum InternalState {
    ClientStart,
    ClientWaitingForServerInit,
    ClientReadyForFinish,
    ServerStart,
    ServerReadyForServerInit,
    ServerWaitingForClientFinish,
    VerificationReady,
    Completed,
}

/// UKEY2 handshake state machine (P256_SHA512 + AES_256_CBC-HMAC_SHA256).
pub struct Ukey2Handshake {
    role: Ukey2Role,
    state: InternalState,
    secret_key: SecretKey,
    peer_public_key: Option<PublicKey>,
    their_commitment: Option<Vec<u8>>,
    raw_message1: Option<Vec<u8>>,
    raw_message2: Option<Vec<u8>>,
    raw_message3: Option<Vec<u8>>,
    derived_secret_key: Option<[u8; 32]>,
}

impl Ukey2Handshake {
    pub fn for_client() -> Self {
        let secret_key = SecretKey::random(&mut rand::thread_rng());
        Self {
            role: Ukey2Role::Client,
            state: InternalState::ClientStart,
            secret_key,
            peer_public_key: None,
            their_commitment: None,
            raw_message1: None,
            raw_message2: None,
            raw_message3: None,
            derived_secret_key: None,
        }
    }

    pub fn for_server() -> Self {
        let secret_key = SecretKey::random(&mut rand::thread_rng());
        Self {
            role: Ukey2Role::Server,
            state: InternalState::ServerStart,
            secret_key,
            peer_public_key: None,
            their_commitment: None,
            raw_message1: None,
            raw_message2: None,
            raw_message3: None,
            derived_secret_key: None,
        }
    }

    /// Client step 1: produces `Ukey2Message(CLIENT_INIT)` bytes.
    pub fn client_init(&mut self) -> Result<Vec<u8>> {
        if self.state != InternalState::ClientStart {
            return Err(ProtoError::InvalidState(format!(
                "client_init called in state {:?}",
                self.state
            )));
        }

        // Precompute message 3 (`Ukey2Message(CLIENT_FINISH)`) so we can commit to its SHA-512.
        let pub_key_proto = encode_p256_public_key(&self.secret_key.public_key());
        let client_finished = Ukey2ClientFinished {
            public_key: Some(pub_key_proto.encode_to_vec()),
        };
        let msg3 = Ukey2Message {
            message_type: Some(MessageType::ClientFinish as i32),
            message_data: Some(client_finished.encode_to_vec()),
        };
        let raw_msg3 = msg3.encode_to_vec();
        let commitment = Sha512::digest(&raw_msg3).to_vec();

        let mut random = vec![0u8; NONCE_LEN];
        rand::thread_rng().fill_bytes(&mut random);

        let client_init = Ukey2ClientInit {
            version: Some(UKEY2_VERSION),
            random: Some(random),
            cipher_commitments: vec![CipherCommitment {
                handshake_cipher: Some(HandshakeCipher::P256Sha512 as i32),
                commitment: Some(commitment),
            }],
            next_protocol: Some(NEXT_PROTOCOL.to_string()),
        };
        let msg1 = Ukey2Message {
            message_type: Some(MessageType::ClientInit as i32),
            message_data: Some(client_init.encode_to_vec()),
        };
        let raw_msg1 = msg1.encode_to_vec();

        self.raw_message1 = Some(raw_msg1.clone());
        self.raw_message3 = Some(raw_msg3);
        self.state = InternalState::ClientWaitingForServerInit;
        Ok(raw_msg1)
    }

    /// Server step 1: parses `Ukey2Message(CLIENT_INIT)` from client.
    pub fn server_handle_client_init(&mut self, raw_msg1: &[u8]) -> Result<()> {
        if self.state != InternalState::ServerStart {
            return Err(ProtoError::InvalidState(format!(
                "server_handle_client_init called in state {:?}",
                self.state
            )));
        }
        let msg = Ukey2Message::decode(raw_msg1)?;
        check_not_alert(&msg)?;
        if msg.message_type != Some(MessageType::ClientInit as i32) {
            return Err(ProtoError::HandshakeFailed(format!(
                "expected CLIENT_INIT, got {:?}",
                msg.message_type
            )));
        }
        let data = msg
            .message_data
            .as_deref()
            .ok_or_else(|| ProtoError::HandshakeFailed("missing ClientInit message_data".into()))?;
        let client_init = Ukey2ClientInit::decode(data)?;

        if client_init.version != Some(UKEY2_VERSION) {
            return Err(ProtoError::HandshakeFailed(format!(
                "unsupported UKEY2 version {:?}",
                client_init.version
            )));
        }
        if client_init.random.as_deref().map(len_is_32) != Some(true) {
            return Err(ProtoError::HandshakeFailed(
                "invalid ClientInit random length".into(),
            ));
        }
        if client_init.next_protocol.as_deref() != Some(NEXT_PROTOCOL) {
            return Err(ProtoError::HandshakeFailed(format!(
                "unsupported next_protocol {:?}",
                client_init.next_protocol
            )));
        }

        let commitment = client_init
            .cipher_commitments
            .into_iter()
            .find(|c| c.handshake_cipher == Some(HandshakeCipher::P256Sha512 as i32))
            .and_then(|c| c.commitment)
            .ok_or_else(|| {
                ProtoError::HandshakeFailed("no P256_SHA512 commitment in ClientInit".into())
            })?;

        self.raw_message1 = Some(raw_msg1.to_vec());
        self.their_commitment = Some(commitment);
        self.state = InternalState::ServerReadyForServerInit;
        Ok(())
    }

    /// Server step 2: produces `Ukey2Message(SERVER_INIT)` bytes.
    pub fn server_init(&mut self) -> Result<Vec<u8>> {
        if self.state != InternalState::ServerReadyForServerInit {
            return Err(ProtoError::InvalidState(format!(
                "server_init called in state {:?}",
                self.state
            )));
        }
        let mut random = vec![0u8; NONCE_LEN];
        rand::thread_rng().fill_bytes(&mut random);

        let pub_key_proto = encode_p256_public_key(&self.secret_key.public_key());
        let server_init = Ukey2ServerInit {
            version: Some(UKEY2_VERSION),
            random: Some(random),
            handshake_cipher: Some(HandshakeCipher::P256Sha512 as i32),
            public_key: Some(pub_key_proto.encode_to_vec()),
        };
        let msg2 = Ukey2Message {
            message_type: Some(MessageType::ServerInit as i32),
            message_data: Some(server_init.encode_to_vec()),
        };
        let raw_msg2 = msg2.encode_to_vec();

        self.raw_message2 = Some(raw_msg2.clone());
        self.state = InternalState::ServerWaitingForClientFinish;
        Ok(raw_msg2)
    }

    /// Client step 2: parses `Ukey2Message(SERVER_INIT)` and returns `Ukey2Message(CLIENT_FINISH)`.
    pub fn client_handle_server_init(&mut self, raw_msg2: &[u8]) -> Result<Vec<u8>> {
        if self.state != InternalState::ClientWaitingForServerInit {
            return Err(ProtoError::InvalidState(format!(
                "client_handle_server_init called in state {:?}",
                self.state
            )));
        }
        let msg = Ukey2Message::decode(raw_msg2)?;
        check_not_alert(&msg)?;
        if msg.message_type != Some(MessageType::ServerInit as i32) {
            return Err(ProtoError::HandshakeFailed(format!(
                "expected SERVER_INIT, got {:?}",
                msg.message_type
            )));
        }
        let data = msg
            .message_data
            .as_deref()
            .ok_or_else(|| ProtoError::HandshakeFailed("missing ServerInit message_data".into()))?;
        let server_init = Ukey2ServerInit::decode(data)?;

        if server_init.version != Some(UKEY2_VERSION) {
            return Err(ProtoError::HandshakeFailed(format!(
                "unsupported ServerInit version {:?}",
                server_init.version
            )));
        }
        if server_init.random.as_deref().map(len_is_32) != Some(true) {
            return Err(ProtoError::HandshakeFailed(
                "invalid ServerInit random length".into(),
            ));
        }
        if server_init.handshake_cipher != Some(HandshakeCipher::P256Sha512 as i32) {
            return Err(ProtoError::HandshakeFailed(format!(
                "unexpected handshake cipher {:?}",
                server_init.handshake_cipher
            )));
        }
        let pub_bytes = server_init
            .public_key
            .as_deref()
            .ok_or_else(|| ProtoError::HandshakeFailed("missing ServerInit public_key".into()))?;
        let generic_pk = GenericPublicKey::decode(pub_bytes)?;
        let peer_pk = decode_p256_public_key(&generic_pk)?;

        self.peer_public_key = Some(peer_pk);
        self.raw_message2 = Some(raw_msg2.to_vec());
        self.state = InternalState::ClientReadyForFinish;

        let raw_msg3 = self
            .raw_message3
            .clone()
            .ok_or_else(|| ProtoError::InvalidState("missing precomputed ClientFinish".into()))?;
        self.compute_shared_secret()?;
        self.state = InternalState::VerificationReady;
        Ok(raw_msg3)
    }

    /// Server step 3: validates `Ukey2Message(CLIENT_FINISH)` against commitment.
    pub fn server_handle_client_finish(&mut self, raw_msg3: &[u8]) -> Result<()> {
        if self.state != InternalState::ServerWaitingForClientFinish {
            return Err(ProtoError::InvalidState(format!(
                "server_handle_client_finish called in state {:?}",
                self.state
            )));
        }
        let expected_commitment = self
            .their_commitment
            .as_deref()
            .ok_or_else(|| ProtoError::InvalidState("missing stored commitment".into()))?;
        let actual_commitment = Sha512::digest(raw_msg3);
        if expected_commitment.ct_eq(actual_commitment.as_slice()).unwrap_u8() != 1 {
            return Err(ProtoError::HandshakeFailed(
                "ClientFinish SHA-512 commitment mismatch".into(),
            ));
        }

        let msg = Ukey2Message::decode(raw_msg3)?;
        check_not_alert(&msg)?;
        if msg.message_type != Some(MessageType::ClientFinish as i32) {
            return Err(ProtoError::HandshakeFailed(format!(
                "expected CLIENT_FINISH, got {:?}",
                msg.message_type
            )));
        }
        let data = msg.message_data.as_deref().ok_or_else(|| {
            ProtoError::HandshakeFailed("missing ClientFinish message_data".into())
        })?;
        let finished = Ukey2ClientFinished::decode(data)?;
        let pub_bytes = finished.public_key.as_deref().ok_or_else(|| {
            ProtoError::HandshakeFailed("missing ClientFinish public_key".into())
        })?;
        let generic_pk = GenericPublicKey::decode(pub_bytes)?;
        let peer_pk = decode_p256_public_key(&generic_pk)?;

        self.peer_public_key = Some(peer_pk);
        self.raw_message3 = Some(raw_msg3.to_vec());
        self.compute_shared_secret()?;
        self.state = InternalState::VerificationReady;
        Ok(())
    }

    /// Returns the 32-byte UKEY2 authentication token (for PIN derivation / verification).
    pub fn auth_token(&self) -> Result<[u8; 32]> {
        if self.state != InternalState::VerificationReady && self.state != InternalState::Completed
        {
            return Err(ProtoError::InvalidState(format!(
                "auth_token called in state {:?}",
                self.state
            )));
        }
        let derived = self
            .derived_secret_key
            .ok_or_else(|| ProtoError::InvalidState("missing derived secret".into()))?;
        let info = self.transcript_info()?;
        hkdf_sha256_32(&derived, b"UKEY2 v1 auth", &info)
    }

    /// Finalizes the handshake into a bidirectional `D2DConnectionContext`.
    pub fn into_connection_context(mut self) -> Result<(D2DConnectionContext, [u8; 32])> {
        if self.state != InternalState::VerificationReady {
            return Err(ProtoError::InvalidState(format!(
                "into_connection_context called in state {:?}",
                self.state
            )));
        }
        let auth_token = self.auth_token()?;
        let derived = self
            .derived_secret_key
            .ok_or_else(|| ProtoError::InvalidState("missing derived secret".into()))?;
        let info = self.transcript_info()?;

        let next_protocol_key = hkdf_sha256_32(&derived, b"UKEY2 v1 next", &info)?;
        let client_key = hkdf_sha256_32(&next_protocol_key, &D2D_SALT, b"client")?;
        let server_key = hkdf_sha256_32(&next_protocol_key, &D2D_SALT, b"server")?;

        let (encode_master, decode_master) = match self.role {
            Ukey2Role::Client => (client_key, server_key),
            Ukey2Role::Server => (server_key, client_key),
        };
        self.state = InternalState::Completed;

        let ctx = D2DConnectionContext::new(encode_master, decode_master)?;
        Ok((ctx, auth_token))
    }

    fn compute_shared_secret(&mut self) -> Result<()> {
        let peer = self
            .peer_public_key
            .ok_or_else(|| ProtoError::InvalidState("missing peer public key".into()))?;
        let shared =
            p256::ecdh::diffie_hellman(self.secret_key.to_nonzero_scalar(), peer.as_affine());
        let hashed = Sha256::digest(shared.raw_secret_bytes().as_slice());
        let mut key = [0u8; 32];
        key.copy_from_slice(&hashed);
        self.derived_secret_key = Some(key);
        Ok(())
    }

    fn transcript_info(&self) -> Result<Vec<u8>> {
        let m1 = self
            .raw_message1
            .as_deref()
            .ok_or_else(|| ProtoError::InvalidState("missing raw_message1".into()))?;
        let m2 = self
            .raw_message2
            .as_deref()
            .ok_or_else(|| ProtoError::InvalidState("missing raw_message2".into()))?;
        let mut info = Vec::with_capacity(m1.len() + m2.len());
        info.extend_from_slice(m1);
        info.extend_from_slice(m2);
        Ok(info)
    }
}

/// Converts a 32-byte raw UKEY2 authentication token into the exact 4-digit PIN
/// displayed by Android Quick Share (`TokenToFourDigitString` in `share_session.cc`).
pub fn token_to_four_digit_pin(auth_token: &[u8]) -> String {
    const HASH_MODULO: i32 = 9973;
    const HASH_BASE_MULTIPLIER: i32 = 31;

    let mut hash: i32 = 0;
    let mut multiplier: i32 = 1;
    for &byte in auth_token {
        let signed = byte as i8 as i32;
        hash = (hash + signed * multiplier) % HASH_MODULO;
        multiplier = (multiplier * HASH_BASE_MULTIPLIER) % HASH_MODULO;
    }
    format!("{:04}", hash.abs())
}

/// Bidirectional encrypted channel (`D2DConnectionContextV1` over `SecureMessage`).
pub struct D2DConnectionContext {
    encode_enc_key: [u8; 32],
    encode_sig_key: [u8; 32],
    decode_enc_key: [u8; 32],
    decode_sig_key: [u8; 32],
    encode_seq: i32,
    decode_seq: i32,
}

impl D2DConnectionContext {
    fn new(encode_master: [u8; 32], decode_master: [u8; 32]) -> Result<Self> {
        let sm_salt = Sha256::digest(b"SecureMessage");
        let enc_purpose = format!("ENC:{}", EncScheme::Aes256Cbc as i32);
        let sig_purpose = format!("SIG:{}", SigScheme::HmacSha256 as i32);

        Ok(Self {
            encode_enc_key: hkdf_sha256_32(&encode_master, &sm_salt, enc_purpose.as_bytes())?,
            encode_sig_key: hkdf_sha256_32(&encode_master, &sm_salt, sig_purpose.as_bytes())?,
            decode_enc_key: hkdf_sha256_32(&decode_master, &sm_salt, enc_purpose.as_bytes())?,
            decode_sig_key: hkdf_sha256_32(&decode_master, &sm_salt, sig_purpose.as_bytes())?,
            encode_seq: 0,
            decode_seq: 0,
        })
    }

    /// Encrypts and MAC-authenticates a payload into a serialized `SecureMessage`.
    pub fn encode_message(&mut self, plaintext: &[u8]) -> Result<Vec<u8>> {
        self.encode_seq += 1;
        let d2d = DeviceToDeviceMessage {
            message: Some(plaintext.to_vec()),
            sequence_number: Some(self.encode_seq),
        };
        let d2d_bytes = d2d.encode_to_vec();

        let mut iv = [0u8; 16];
        rand::thread_rng().fill_bytes(&mut iv);

        let ciphertext = Aes256CbcEnc::new(&self.encode_enc_key.into(), &iv.into())
            .encrypt_padded_vec_mut::<Pkcs7>(&d2d_bytes);

        let gcm_meta = GcmMetadata {
            message_type: GcmMessageType::DeviceToDeviceMessage as i32,
            version: Some(SECURE_GCM_VERSION),
        };
        let header = Header {
            signature_scheme: SigScheme::HmacSha256 as i32,
            encryption_scheme: EncScheme::Aes256Cbc as i32,
            verification_key_id: None,
            decryption_key_id: None,
            iv: Some(iv.to_vec()),
            public_metadata: Some(gcm_meta.encode_to_vec()),
            associated_data_length: None,
        };
        let header_and_body = HeaderAndBodyInternal {
            header: header.encode_to_vec(),
            body: ciphertext,
        }
        .encode_to_vec();

        let mut mac = <HmacSha256 as Mac>::new_from_slice(&self.encode_sig_key)
            .map_err(|e| ProtoError::Crypto(format!("HMAC init failed: {e}")))?;
        mac.update(&header_and_body);
        let signature = mac.finalize().into_bytes().to_vec();

        let secure_msg = SecureMessage {
            header_and_body,
            signature,
        };
        Ok(secure_msg.encode_to_vec())
    }

    /// Verifies and decrypts a serialized `SecureMessage`, returning the inner payload.
    pub fn decode_message(&mut self, secure_msg_bytes: &[u8]) -> Result<Vec<u8>> {
        let secure_msg = SecureMessage::decode(secure_msg_bytes)?;

        let mut mac = <HmacSha256 as Mac>::new_from_slice(&self.decode_sig_key)
            .map_err(|e| ProtoError::Crypto(format!("HMAC init failed: {e}")))?;
        mac.update(&secure_msg.header_and_body);
        let expected_sig = mac.finalize().into_bytes();
        if expected_sig
            .as_slice()
            .ct_eq(&secure_msg.signature)
            .unwrap_u8()
            != 1
        {
            return Err(ProtoError::Crypto("SecureMessage HMAC mismatch".into()));
        }

        let hab = HeaderAndBodyInternal::decode(secure_msg.header_and_body.as_slice())?;
        let header = Header::decode(hab.header.as_slice())?;

        if header.signature_scheme != SigScheme::HmacSha256 as i32
            || header.encryption_scheme != EncScheme::Aes256Cbc as i32
        {
            return Err(ProtoError::Crypto(format!(
                "unsupported SecureMessage schemes sig={} enc={}",
                header.signature_scheme, header.encryption_scheme
            )));
        }

        let meta_bytes = header
            .public_metadata
            .as_deref()
            .ok_or_else(|| ProtoError::Crypto("missing public_metadata in SecureMessage".into()))?;
        let meta = GcmMetadata::decode(meta_bytes)?;
        if meta.message_type != GcmMessageType::DeviceToDeviceMessage as i32 {
            return Err(ProtoError::Crypto(format!(
                "unexpected GcmMetadata type {}",
                meta.message_type
            )));
        }
        if meta.version.unwrap_or(0) > SECURE_GCM_VERSION {
            return Err(ProtoError::Crypto(format!(
                "unsupported GcmMetadata version {:?}",
                meta.version
            )));
        }

        let iv_bytes = header
            .iv
            .as_deref()
            .ok_or_else(|| ProtoError::Crypto("missing IV in SecureMessage".into()))?;
        let iv: [u8; 16] = iv_bytes
            .try_into()
            .map_err(|_| ProtoError::Crypto(format!("invalid IV length {}", iv_bytes.len())))?;

        let decrypted = Aes256CbcDec::new(&self.decode_enc_key.into(), &iv.into())
            .decrypt_padded_vec_mut::<Pkcs7>(&hab.body)
            .map_err(|e| ProtoError::Crypto(format!("AES-256-CBC decrypt failed: {e}")))?;

        let d2d = DeviceToDeviceMessage::decode(decrypted.as_slice())?;
        self.decode_seq += 1;
        let actual_seq = d2d.sequence_number.unwrap_or(0);
        if actual_seq != self.decode_seq {
            return Err(ProtoError::SequenceMismatch {
                expected: self.decode_seq,
                actual: actual_seq,
            });
        }
        Ok(d2d.message.unwrap_or_default())
    }
}

fn len_is_32(b: &[u8]) -> bool {
    b.len() == NONCE_LEN
}

fn check_not_alert(msg: &Ukey2Message) -> Result<()> {
    if msg.message_type == Some(MessageType::Alert as i32) {
        let alert = msg
            .message_data
            .as_deref()
            .and_then(|d| Ukey2Alert::decode(d).ok())
            .unwrap_or_default();
        return Err(ProtoError::Ukey2Alert {
            alert_type: alert.alert_type.unwrap_or(0),
            message: alert.error_message.unwrap_or_default(),
        });
    }
    Ok(())
}

fn hkdf_sha256_32(ikm: &[u8], salt: &[u8], info: &[u8]) -> Result<[u8; 32]> {
    let hk = Hkdf::<Sha256>::new(Some(salt), ikm);
    let mut okm = [0u8; 32];
    hk.expand(info, &mut okm)
        .map_err(|e| ProtoError::Crypto(format!("HKDF expand failed: {e}")))?;
    Ok(okm)
}

fn encode_p256_public_key(pk: &PublicKey) -> GenericPublicKey {
    let encoded = pk.to_encoded_point(false);
    let x = to_twos_complement_be(encoded.x().expect("uncompressed point has x").as_slice());
    let y = to_twos_complement_be(encoded.y().expect("uncompressed point has y").as_slice());
    GenericPublicKey {
        key_type: PublicKeyType::EcP256 as i32,
        ec_p256_public_key: Some(EcP256PublicKey { x, y }),
    }
}

fn decode_p256_public_key(gpk: &GenericPublicKey) -> Result<PublicKey> {
    if gpk.key_type != PublicKeyType::EcP256 as i32 {
        return Err(ProtoError::InvalidPublicKey(format!(
            "expected EC_P256 key type, got {}",
            gpk.key_type
        )));
    }
    let ec = gpk
        .ec_p256_public_key
        .as_ref()
        .ok_or_else(|| ProtoError::InvalidPublicKey("missing ec_p256_public_key".into()))?;
    let x = from_twos_complement_be_32(&ec.x)?;
    let y = from_twos_complement_be_32(&ec.y)?;

    let mut sec1 = [0u8; 65];
    sec1[0] = 0x04;
    sec1[1..33].copy_from_slice(&x);
    sec1[33..65].copy_from_slice(&y);
    PublicKey::from_sec1_bytes(&sec1)
        .map_err(|e| ProtoError::InvalidPublicKey(format!("invalid P-256 point: {e}")))
}

/// Converts an unsigned big-endian integer into signed big-endian two's complement
/// (matching Java `BigInteger(1, bytes).toByteArray()`).
fn to_twos_complement_be(unsigned: &[u8]) -> Vec<u8> {
    let first_nonzero = unsigned
        .iter()
        .position(|&b| b != 0)
        .unwrap_or(unsigned.len().saturating_sub(1));
    let trimmed = &unsigned[first_nonzero..];
    if trimmed[0] & 0x80 != 0 {
        let mut out = Vec::with_capacity(trimmed.len() + 1);
        out.push(0x00);
        out.extend_from_slice(trimmed);
        out
    } else {
        trimmed.to_vec()
    }
}

/// Converts a two's-complement big-endian coordinate (up to 33 bytes with leading 0x00)
/// into a fixed 32-byte unsigned big-endian array.
fn from_twos_complement_be_32(bytes: &[u8]) -> Result<[u8; 32]> {
    if bytes.is_empty() {
        return Err(ProtoError::InvalidPublicKey("empty coordinate".into()));
    }
    let first_nonzero = bytes
        .iter()
        .position(|&b| b != 0)
        .unwrap_or(bytes.len());
    let trimmed = &bytes[first_nonzero..];
    if trimmed.len() > 32 {
        return Err(ProtoError::InvalidPublicKey(format!(
            "P-256 coordinate too large: {} bytes",
            trimmed.len()
        )));
    }
    let mut out = [0u8; 32];
    let offset = 32 - trimmed.len();
    out[offset..].copy_from_slice(trimmed);
    Ok(out)
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn ukey2_client_server_roundtrip_and_encryption() {
        let mut client = Ukey2Handshake::for_client();
        let mut server = Ukey2Handshake::for_server();

        let msg1 = client.client_init().unwrap();
        server.server_handle_client_init(&msg1).unwrap();

        let msg2 = server.server_init().unwrap();
        let msg3 = client.client_handle_server_init(&msg2).unwrap();
        server.server_handle_client_finish(&msg3).unwrap();

        let client_token = client.auth_token().unwrap();
        let server_token = server.auth_token().unwrap();
        assert_eq!(client_token, server_token);
        assert_eq!(
            token_to_four_digit_pin(&client_token),
            token_to_four_digit_pin(&server_token)
        );
        assert_eq!(token_to_four_digit_pin(&client_token).len(), 4);

        let (mut client_ctx, _) = client.into_connection_context().unwrap();
        let (mut server_ctx, _) = server.into_connection_context().unwrap();

        // Client -> Server
        let ct1 = client_ctx.encode_message(b"hello android").unwrap();
        let pt1 = server_ctx.decode_message(&ct1).unwrap();
        assert_eq!(pt1, b"hello android");

        // Server -> Client
        let ct2 = server_ctx.encode_message(b"hello gnome").unwrap();
        let pt2 = client_ctx.decode_message(&ct2).unwrap();
        assert_eq!(pt2, b"hello gnome");

        // Replay must fail with SequenceMismatch
        assert!(matches!(
            server_ctx.decode_message(&ct1),
            Err(ProtoError::SequenceMismatch {
                expected: 2,
                actual: 1
            })
        ));
    }

    #[test]
    fn d2d_salt_matches_sha256_d2d() {
        let digest = Sha256::digest(b"D2D");
        assert_eq!(digest.as_slice(), &D2D_SALT);
    }

    #[test]
    fn twos_complement_p256_edge_cases() {
        let mut high_bit = [0u8; 32];
        high_bit[0] = 0x80;
        high_bit[31] = 0x01;
        let enc = to_twos_complement_be(&high_bit);
        assert_eq!(enc.len(), 33);
        assert_eq!(enc[0], 0x00);
        assert_eq!(from_twos_complement_be_32(&enc).unwrap(), high_bit);

        let mut leading_zeros = [0u8; 32];
        leading_zeros[2] = 0x42;
        let enc2 = to_twos_complement_be(&leading_zeros);
        assert_eq!(enc2.len(), 30);
        assert_eq!(from_twos_complement_be_32(&enc2).unwrap(), leading_zeros);
    }
}
