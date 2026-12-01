//! Bounded `DTLS` 1.2 certificate inventory.

use std::io;
use std::net::{SocketAddr, UdpSocket};
use std::time::Duration;

use sk3w3r_core::bytes::Reader;
use sk3w3r_core::crypto::aes::{Aes128, Aes256};
use sk3w3r_core::crypto::chacha20::chacha20_block;
use sk3w3r_core::crypto::dh::{MAX_DH_BYTES, dh_public, dh_shared};
use sk3w3r_core::crypto::hmac::{hmac_sha256, hmac_sha384};
use sk3w3r_core::crypto::x25519::x25519;
use sk3w3r_core::error::Error as CoreError;
use sk3w3r_core::wire::tls::certificate::CertificateMessage;
use sk3w3r_core::wire::tls::server_hello::ServerHello;
use sk3w3r_core::wire::tls::server_key_exchange::{KeyExchangeParams, ServerKeyExchange};
use sk3w3r_core::wire::tls::tls13::{
    HandshakeKeys, TrafficKeys, decrypt_record_with_aad, encrypt_record_with_aad, verify_finished,
};
use sk3w3r_core::wire::tls::tls13_certificate::Tls13CertificateMessage;
use sk3w3r_core::x509::cert::Certificate;

use crate::endpoint::Target;
use crate::entropy::Entropy;
use crate::net::https::HttpsError;
use crate::net::proxy::ProxyConfig;
use crate::net::resolve::{ResolveError, resolve_target};
use crate::net::stream::Deadline;
use crate::net::tls12::{
    EcdhCurve, HashKind, KexKind, RecordKeys, ServerKex, Transcript, cipher_info,
    decrypt_record_version, derive_ecdh, derive_keys, encrypt_record_version, prf,
};
use crate::pki::{TrustStore, verify_tls13_signature};
use crate::probe::{CertificateSummary, ProbeError, summarize_certificate_chain_ders};

const CONTENT_HANDSHAKE: u8 = 22;
const CONTENT_ALERT: u8 = 21;

const HANDSHAKE_CLIENT_HELLO: u8 = 1;
const HANDSHAKE_SERVER_HELLO: u8 = 2;
const HANDSHAKE_HELLO_VERIFY_REQUEST: u8 = 3;
const HANDSHAKE_CERTIFICATE: u8 = 11;
const HANDSHAKE_SERVER_KEY_EXCHANGE: u8 = 12;
const HANDSHAKE_CERTIFICATE_REQUEST: u8 = 13;
const HANDSHAKE_SERVER_HELLO_DONE: u8 = 14;
const HANDSHAKE_CLIENT_KEY_EXCHANGE: u8 = 16;
const HANDSHAKE_FINISHED: u8 = 20;
const CONTENT_CHANGE_CIPHER_SPEC: u8 = 20;

const VERSION_DTLS_1_0: u16 = 0xfeff;
const VERSION_DTLS_1_2: u16 = 0xfefd;

const RECORD_HEADER_BYTES: usize = 13;
const HANDSHAKE_HEADER_BYTES: usize = 12;
const MAX_DATAGRAM_BYTES: usize = 65_535;
const MAX_HANDSHAKE_BYTES: usize = 131_072;
const MAX_HANDSHAKE_MESSAGES: usize = 16;
const MAX_RECORDS: usize = 64;
const MAX_CERTIFICATES: usize = 16;
const MAX_COOKIE_BYTES: usize = 255;
const MAX_COOKIE_RETRIES: usize = 2;
const MAX_EXTENSIONS: usize = 32;

const EXTENSION_ALPN: u16 = 0x0010;
const EXTENSION_SUPPORTED_GROUPS: u16 = 0x000a;
const EXTENSION_SIGNATURE_ALGORITHMS: u16 = 0x000d;
const EXTENSION_EC_POINT_FORMATS: u16 = 0x000b;
const EXTENSION_EXTENDED_MASTER_SECRET: u16 = 0x0017;

const SUPPORTED_GROUPS: [u16; 3] = [0x001d, 0x0017, 0x0018];
const SIGNATURE_ALGORITHMS: [u16; 6] = [0x0804, 0x0805, 0x0403, 0x0503, 0x0807, 0x0401];
const CIPHER_SUITES: [u16; 15] = [
    0xc02b, 0xc02f, 0xc02c, 0xc030, 0xcca9, 0xcca8, 0x009e, 0x009f, 0xccaa, 0xc023, 0xc024, 0xc027,
    0xc028, 0x0067, 0x006b,
];

/// One `DTLS` alert.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
#[non_exhaustive]
pub struct DtlsAlert {
    level: u8,
    description: u8,
}

impl DtlsAlert {
    /// Returns the alert level.
    #[inline]
    #[must_use]
    pub const fn level(&self) -> u8 {
        self.level
    }

    /// Returns the alert description.
    #[inline]
    #[must_use]
    pub const fn description(&self) -> u8 {
        self.description
    }
}

/// Parsed `DTLS` handshake inventory.
#[allow(clippy::struct_excessive_bools)] // Independent protocol flags are part of the report contract.
#[derive(Debug)]
#[non_exhaustive]
pub struct DtlsOutcome {
    version: u16,
    cipher_suite: u16,
    compression: u8,
    session_id: Vec<u8>,
    alpn: Option<String>,
    certificates: Vec<CertificateSummary>,
    server_key_exchange: bool,
    server_key_exchange_valid: Option<bool>,
    cookie_challenged: bool,
    server_hello_done: bool,
    extended_master_secret: bool,
    finished_verified: bool,
    client_finished_sent: bool,
    alert: Option<DtlsAlert>,
}

impl DtlsOutcome {
    /// Returns the negotiated `DTLS` version.
    #[inline]
    #[must_use]
    pub const fn version(&self) -> u16 {
        self.version
    }

    /// Returns the selected cipher suite.
    #[inline]
    #[must_use]
    pub const fn cipher_suite(&self) -> u16 {
        self.cipher_suite
    }

    /// Returns the selected compression method.
    #[inline]
    #[must_use]
    pub const fn compression(&self) -> u8 {
        self.compression
    }

    /// Returns the echoed session identifier.
    #[inline]
    #[must_use]
    pub fn session_id(&self) -> &[u8] {
        &self.session_id
    }

    /// Returns the negotiated ALPN protocol.
    #[inline]
    #[must_use]
    pub fn alpn(&self) -> Option<&str> {
        self.alpn.as_deref()
    }

    /// Returns the certificate chain summaries.
    #[inline]
    #[must_use]
    pub fn certificates(&self) -> &[CertificateSummary] {
        &self.certificates
    }

    /// Returns whether a `ServerKeyExchange` message was received.
    #[inline]
    #[must_use]
    pub const fn server_key_exchange(&self) -> bool {
        self.server_key_exchange
    }

    /// Returns the `ServerKeyExchange` signature result when checked.
    #[inline]
    #[must_use]
    pub const fn server_key_exchange_valid(&self) -> Option<bool> {
        self.server_key_exchange_valid
    }

    /// Returns whether the server issued a cookie challenge.
    #[inline]
    #[must_use]
    pub const fn cookie_challenged(&self) -> bool {
        self.cookie_challenged
    }

    /// Returns whether `ServerHelloDone` was received.
    #[inline]
    #[must_use]
    pub const fn server_hello_done(&self) -> bool {
        self.server_hello_done
    }

    /// Returns whether extended master secret was negotiated.
    #[inline]
    #[must_use]
    pub const fn extended_master_secret(&self) -> bool {
        self.extended_master_secret
    }

    /// Returns whether the server `Finished` message was verified.
    #[inline]
    #[must_use]
    pub const fn finished_verified(&self) -> bool {
        self.finished_verified
    }

    /// Returns whether the client `Finished` was sent.
    #[inline]
    #[must_use]
    pub const fn client_finished_sent(&self) -> bool {
        self.client_finished_sent
    }

    /// Returns the alert when the server sent one.
    #[inline]
    #[must_use]
    pub const fn alert(&self) -> Option<DtlsAlert> {
        self.alert
    }
}

/// Completed `DTLS` probe of one target.
#[derive(Debug)]
#[non_exhaustive]
pub struct DtlsProbeResult {
    target: Target,
    address: SocketAddr,
    outcome: DtlsOutcome,
    trusted: Option<bool>,
}

impl DtlsProbeResult {
    /// Returns the target.
    #[inline]
    #[must_use]
    pub const fn target(&self) -> &Target {
        &self.target
    }

    /// Returns the responder address.
    #[inline]
    #[must_use]
    pub const fn address(&self) -> SocketAddr {
        self.address
    }

    /// Returns the parsed handshake inventory.
    #[inline]
    #[must_use]
    pub const fn outcome(&self) -> &DtlsOutcome {
        &self.outcome
    }

    /// Returns the trust and hostname policy result when a trust store was supplied.
    #[inline]
    #[must_use]
    pub const fn trusted(&self) -> Option<bool> {
        self.trusted
    }
}

/// `DTLS` probing errors.
#[derive(Debug)]
#[non_exhaustive]
pub enum DtlsError {
    /// Resolution or address policy failed.
    Resolve(ResolveError),
    /// Socket I/O failed.
    Io(io::Error),
    /// The deadline expired.
    Deadline,
    /// The response was malformed.
    Invalid,
    /// A response or payload exceeded a cap.
    TooLarge,
    /// UDP probes cannot use the configured TCP proxy.
    ProxyUnsupported,
    /// Entropy was unavailable.
    Entropy,
    /// A certificate chain was invalid.
    Certificate(ProbeError),
    /// Server `Finished` verification failed.
    AuthenticationFailed,
    /// The negotiated parameters are not implemented.
    Unsupported,
    /// Every address failed.
    AllAddressesFailed,
}

impl std::fmt::Display for DtlsError {
    #[inline]
    fn fmt(&self, formatter: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        match self {
            Self::Resolve(error) => write!(formatter, "DTLS resolution failed: {error}"),
            Self::Io(error) => write!(formatter, "DTLS I/O failed: {error}"),
            Self::Deadline => formatter.write_str("DTLS deadline expired"),
            Self::Invalid => formatter.write_str("invalid DTLS response"),
            Self::TooLarge => formatter.write_str("DTLS response exceeds a size cap"),
            Self::ProxyUnsupported => formatter.write_str("DTLS cannot use a TCP proxy"),
            Self::Entropy => formatter.write_str("DTLS entropy unavailable"),
            Self::Certificate(error) => write!(formatter, "DTLS certificate error: {error}"),
            Self::AuthenticationFailed => formatter.write_str("DTLS Finished verification failed"),
            Self::Unsupported => formatter.write_str("unsupported DTLS parameters"),
            Self::AllAddressesFailed => formatter.write_str("all DTLS addresses failed"),
        }
    }
}

impl std::error::Error for DtlsError {
    #[inline]
    fn source(&self) -> Option<&(dyn std::error::Error + 'static)> {
        match self {
            Self::Resolve(error) => Some(error),
            Self::Io(error) => Some(error),
            Self::Certificate(error) => Some(error),
            _ => None,
        }
    }
}

impl From<ResolveError> for DtlsError {
    #[inline]
    fn from(error: ResolveError) -> Self {
        Self::Resolve(error)
    }
}

impl From<io::Error> for DtlsError {
    #[inline]
    fn from(error: io::Error) -> Self {
        Self::Io(error)
    }
}

impl From<CoreError> for DtlsError {
    #[inline]
    fn from(error: CoreError) -> Self {
        match error {
            CoreError::LimitExceeded => Self::TooLarge,
            _ => Self::Invalid,
        }
    }
}

/// Resolves, sends one `DTLS` `ClientHello`, and inventories the response.
///
/// # Errors
///
/// Returns [`DtlsError`] for resolution, I/O, deadline, entropy, proxy, or
/// malformed-response failures.
#[inline]
#[must_use = "the result must be handled"]
pub fn probe_dtls_target(
    target: &Target,
    trust_store: Option<&TrustStore>,
    proxy: Option<&ProxyConfig>,
    allow_private: bool,
    timeout: Duration,
    dtls13: bool,
) -> Result<DtlsProbeResult, DtlsError> {
    if proxy.is_some() {
        return Err(DtlsError::ProxyUnsupported);
    }
    let addresses = resolve_target(target, allow_private)?;
    let deadline = Deadline::after(timeout).ok_or(DtlsError::Deadline)?;
    let mut entropy = Entropy::open().map_err(|_| DtlsError::Entropy)?;
    let random: [u8; 32] = entropy.random_array().map_err(|_| DtlsError::Entropy)?;
    let client_secret: [u8; 66] = entropy.random_array().map_err(|_| DtlsError::Entropy)?;
    let server_name = if target.is_ip_literal() {
        None
    } else {
        Some(target.host())
    };

    let mut last_error = None;
    for address in addresses {
        let result = if dtls13 {
            probe_dtls13_address(address, deadline, &random, server_name, &mut entropy)
        } else {
            probe_address(address, deadline, &random, &client_secret, server_name)
        };
        match result {
            Ok(outcome) => {
                let trusted = trust_store.map(|store| {
                    let chain: Vec<&[u8]> = outcome
                        .certificates()
                        .iter()
                        .map(CertificateSummary::der)
                        .collect();
                    outcome.certificates().first().is_some_and(|leaf| {
                        store.is_trusted(&chain)
                            && crate::pki::chain_constraints_permitted(outcome.certificates())
                            && crate::net::https::hostname_matches(target.host(), leaf)
                    })
                });
                return Ok(DtlsProbeResult {
                    target: target.clone(),
                    address,
                    outcome,
                    trusted,
                });
            }
            Err(error) => last_error = Some(error),
        }
    }
    last_error.map_or(Err(DtlsError::AllAddressesFailed), Err)
}

fn probe_address(
    address: SocketAddr,
    deadline: Deadline,
    random: &[u8; 32],
    client_secret: &[u8; 66],
    server_name: Option<&str>,
) -> Result<DtlsOutcome, DtlsError> {
    let bind = if address.is_ipv4() {
        "0.0.0.0:0"
    } else {
        "[::]:0"
    };
    let socket = UdpSocket::bind(bind)?;
    socket.connect(address)?;
    let mut cookie = Vec::new();
    let mut challenged = false;
    for attempt in 0..=MAX_COOKIE_RETRIES {
        let sequence = u64::try_from(attempt).map_err(|_| DtlsError::TooLarge)?;
        let request = build_client_hello(random, &cookie, sequence, server_name)?;
        let handshake = request
            .get(RECORD_HEADER_BYTES..)
            .ok_or(DtlsError::Invalid)?
            .to_vec();
        let mut transcript = Transcript::new();
        transcript.update(&handshake);
        socket.send(&request)?;
        match receive(
            &socket,
            deadline,
            random,
            client_secret,
            &mut transcript,
            sequence.saturating_add(1),
        )? {
            Reply::Cookie(value) => {
                if attempt == MAX_COOKIE_RETRIES {
                    return Err(DtlsError::Invalid);
                }
                if value.is_empty() || value.len() > MAX_COOKIE_BYTES {
                    return Err(DtlsError::Invalid);
                }
                cookie = value;
                challenged = true;
            }
            Reply::Handshake(mut outcome) => {
                outcome.cookie_challenged = challenged;
                return Ok(outcome);
            }
        }
    }
    Err(DtlsError::Invalid)
}

const DTLS13_VERSION: u16 = 0xfefc;
const DTLS13_LEGACY_VERSION: u16 = 0xfefd;
const DTLS13_HANDSHAKE_HEADER: usize = 12;
const DTLS13_MAX_HANDSHAKES: usize = 32;
const DTLS13_MAX_FRAGMENT: usize = 65_535;
const DTLS13_EPOCH_HANDSHAKE: u16 = 2;
const DTLS13_CONTENT_ACK: u8 = 26;
const DTLS13_CIPHER_AES_128_GCM: u16 = 0x1301;
const DTLS13_CIPHER_AES_256_GCM: u16 = 0x1302;
const DTLS13_CIPHER_CHACHA20: u16 = 0x1303;
const X25519_BASE: [u8; 32] = [
    9, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0,
];

#[derive(Debug, Clone, Copy)]
struct Dtls13Record<'a> {
    content_type: u8,
    epoch: u16,
    sequence_offset: usize,
    sequence_bytes: usize,
    aad: &'a [u8],
    payload: &'a [u8],
}

#[allow(clippy::arithmetic_side_effects, clippy::too_many_lines)] // Bounded linear record parsing.
fn parse_dtls13_records(data: &[u8]) -> Result<Vec<Dtls13Record<'_>>, DtlsError> {
    let mut records = Vec::new();
    let mut offset = 0_usize;
    while offset < data.len() {
        if records.len() >= MAX_RECORDS {
            return Err(DtlsError::TooLarge);
        }
        let first = *data.get(offset).ok_or(DtlsError::Invalid)?;
        if matches!(first, 20 | 21 | 22 | DTLS13_CONTENT_ACK) {
            let header_end = offset.checked_add(13).ok_or(DtlsError::TooLarge)?;
            if header_end > data.len() {
                return Err(DtlsError::Invalid);
            }
            let version = u16::from_be_bytes([
                *data.get(offset + 1).ok_or(DtlsError::Invalid)?,
                *data.get(offset + 2).ok_or(DtlsError::Invalid)?,
            ]);
            if version != DTLS13_LEGACY_VERSION && version != VERSION_DTLS_1_0 {
                return Err(DtlsError::Invalid);
            }
            let epoch = u16::from_be_bytes([
                *data.get(offset + 3).ok_or(DtlsError::Invalid)?,
                *data.get(offset + 4).ok_or(DtlsError::Invalid)?,
            ]);
            let mut sequence = 0_u64;
            for byte in data
                .get(offset + 5..offset + 11)
                .ok_or(DtlsError::Invalid)?
            {
                sequence = (sequence << 8) | u64::from(*byte);
            }
            let length = usize::from(u16::from_be_bytes([
                *data.get(offset + 11).ok_or(DtlsError::Invalid)?,
                *data.get(offset + 12).ok_or(DtlsError::Invalid)?,
            ]));
            let payload_start = header_end;
            let payload_end = payload_start
                .checked_add(length)
                .ok_or(DtlsError::TooLarge)?;
            if payload_end > data.len() {
                return Err(DtlsError::Invalid);
            }
            records.push(Dtls13Record {
                content_type: first,
                epoch,
                sequence_offset: 5,
                sequence_bytes: 6,
                aad: data.get(offset..header_end).ok_or(DtlsError::Invalid)?,
                payload: data
                    .get(payload_start..payload_end)
                    .ok_or(DtlsError::Invalid)?,
            });
            offset = payload_end;
            continue;
        }
        if first & 0xe0 != 0x20 {
            return Err(DtlsError::Invalid);
        }
        let flags = first;
        if flags & 0x10 != 0 {
            return Err(DtlsError::Unsupported);
        }
        let epoch = u16::from(flags & 0x03);
        let sequence_bytes = if flags & 0x08 != 0 { 2_usize } else { 1_usize };
        let mut cursor = offset.checked_add(1).ok_or(DtlsError::TooLarge)?;
        let sequence_start = cursor;
        cursor = cursor
            .checked_add(sequence_bytes)
            .ok_or(DtlsError::TooLarge)?;
        if cursor > data.len() {
            return Err(DtlsError::Invalid);
        }
        let mut sequence = 0_u64;
        for byte in data.get(sequence_start..cursor).ok_or(DtlsError::Invalid)? {
            sequence = (sequence << 8) | u64::from(*byte);
        }
        let length = if flags & 0x04 != 0 {
            let length_end = cursor.checked_add(2).ok_or(DtlsError::TooLarge)?;
            if length_end > data.len() {
                return Err(DtlsError::Invalid);
            }
            let value = usize::from(u16::from_be_bytes([
                *data.get(cursor).ok_or(DtlsError::Invalid)?,
                *data.get(cursor + 1).ok_or(DtlsError::Invalid)?,
            ]));
            cursor = length_end;
            value
        } else {
            data.len().saturating_sub(cursor)
        };
        let payload_end = cursor.checked_add(length).ok_or(DtlsError::TooLarge)?;
        if payload_end > data.len() {
            return Err(DtlsError::Invalid);
        }
        records.push(Dtls13Record {
            content_type: 0,
            epoch,
            sequence_offset: 1,
            sequence_bytes,
            aad: data.get(offset..cursor).ok_or(DtlsError::Invalid)?,
            payload: data.get(cursor..payload_end).ok_or(DtlsError::Invalid)?,
        });
        offset = payload_end;
    }
    Ok(records)
}

fn dtls13_plaintext_record(
    content_type: u8,
    epoch: u16,
    sequence: u64,
    payload: &[u8],
) -> Result<Vec<u8>, DtlsError> {
    let length = u16::try_from(payload.len()).map_err(|_| DtlsError::TooLarge)?;
    let mut output = Vec::with_capacity(13_usize.saturating_add(payload.len()));
    output.push(content_type);
    output.extend_from_slice(&DTLS13_LEGACY_VERSION.to_be_bytes());
    output.extend_from_slice(&epoch.to_be_bytes());
    output.extend_from_slice(&sequence.to_be_bytes()[2..]);
    output.extend_from_slice(&length.to_be_bytes());
    output.extend_from_slice(payload);
    Ok(output)
}

fn dtls13_mask(keys: &TrafficKeys, ciphertext: &[u8]) -> Result<[u8; 16], DtlsError> {
    let first = ciphertext.get(..16).ok_or(DtlsError::Invalid)?;
    let block = match keys.cipher_suite() {
        DTLS13_CIPHER_AES_128_GCM => {
            let key: [u8; 16] = keys
                .sn_key()
                .get(..16)
                .and_then(|value| value.try_into().ok())
                .ok_or(DtlsError::Invalid)?;
            Aes128::new(&key).encrypt_block(first.try_into().map_err(|_| DtlsError::Invalid)?)
        }
        DTLS13_CIPHER_AES_256_GCM => {
            let key: [u8; 32] = *keys.sn_key();
            Aes256::new(&key).encrypt_block(first.try_into().map_err(|_| DtlsError::Invalid)?)
        }
        DTLS13_CIPHER_CHACHA20 => {
            let counter = u32::from_be_bytes([
                *first.first().ok_or(DtlsError::Invalid)?,
                *first.get(1).ok_or(DtlsError::Invalid)?,
                *first.get(2).ok_or(DtlsError::Invalid)?,
                *first.get(3).ok_or(DtlsError::Invalid)?,
            ]);
            let nonce: [u8; 12] = first
                .get(4..16)
                .and_then(|value| value.try_into().ok())
                .ok_or(DtlsError::Invalid)?;
            let block = chacha20_block(keys.sn_key(), &nonce, counter);
            let mut mask = [0_u8; 16];
            mask.copy_from_slice(&block[..16]);
            mask
        }
        _ => return Err(DtlsError::Unsupported),
    };
    let mut mask = [0_u8; 16];
    mask.copy_from_slice(block.get(..16).ok_or(DtlsError::Invalid)?);
    Ok(mask)
}

fn dtls13_encrypted_record(
    keys: &TrafficKeys,
    epoch: u16,
    sequence: u64,
    content_type: u8,
    plaintext: &[u8],
) -> Result<Vec<u8>, DtlsError> {
    let mut inner = Vec::with_capacity(plaintext.len().saturating_add(1));
    inner.extend_from_slice(plaintext);
    inner.push(content_type);
    let ciphertext_length = inner.len().checked_add(16).ok_or(DtlsError::TooLarge)?;
    let ciphertext_length = u16::try_from(ciphertext_length).map_err(|_| DtlsError::TooLarge)?;
    let sequence_bytes = u16::try_from(sequence & 0xffff).map_err(|_| DtlsError::TooLarge)?;
    let mut header = Vec::with_capacity(5);
    header.push(0x20 | 0x08 | 0x04 | u8::try_from(epoch & 0x03).map_err(|_| DtlsError::Invalid)?);
    header.extend_from_slice(&sequence_bytes.to_be_bytes());
    header.extend_from_slice(&ciphertext_length.to_be_bytes());
    let mut ciphertext = vec![0_u8; inner.len().saturating_add(16)];
    encrypt_record_with_aad(keys, sequence, &header, &inner, &mut ciphertext)?;
    let mask = dtls13_mask(keys, &ciphertext)?;
    for (index, byte) in header.iter_mut().skip(1).take(2).enumerate() {
        *byte ^= *mask.get(index).ok_or(DtlsError::Invalid)?;
    }
    let mut output = Vec::with_capacity(header.len().saturating_add(ciphertext.len()));
    output.extend_from_slice(&header);
    output.extend_from_slice(&ciphertext);
    Ok(output)
}

fn dtls13_handshake(sequence: u16, kind: u8, body: &[u8]) -> Result<Vec<u8>, DtlsError> {
    let length = u32::try_from(body.len()).map_err(|_| DtlsError::TooLarge)?;
    if length > 0x00ff_ffff {
        return Err(DtlsError::TooLarge);
    }
    let mut output = Vec::with_capacity(DTLS13_HANDSHAKE_HEADER.saturating_add(body.len()));
    output.push(kind);
    output.extend_from_slice(&length.to_be_bytes()[1..]);
    output.extend_from_slice(&sequence.to_be_bytes());
    output.extend_from_slice(&[0, 0, 0]);
    output.extend_from_slice(&length.to_be_bytes()[1..]);
    output.extend_from_slice(body);
    Ok(output)
}

fn tls13_handshake(kind: u8, body: &[u8]) -> Result<Vec<u8>, DtlsError> {
    let length = u32::try_from(body.len()).map_err(|_| DtlsError::TooLarge)?;
    if length > 0x00ff_ffff {
        return Err(DtlsError::TooLarge);
    }
    let mut output = Vec::with_capacity(4_usize.saturating_add(body.len()));
    output.push(kind);
    output.extend_from_slice(&length.to_be_bytes()[1..]);
    output.extend_from_slice(body);
    Ok(output)
}

fn dtls13_extension(kind: u16, data: &[u8]) -> Result<Vec<u8>, DtlsError> {
    let length = u16::try_from(data.len()).map_err(|_| DtlsError::TooLarge)?;
    let mut output = Vec::with_capacity(4_usize.saturating_add(data.len()));
    output.extend_from_slice(&kind.to_be_bytes());
    output.extend_from_slice(&length.to_be_bytes());
    output.extend_from_slice(data);
    Ok(output)
}

fn build_dtls13_client_hello(
    random: &[u8; 32],
    public: &[u8; 32],
    server_name: Option<&str>,
    cookie: Option<&[u8]>,
    message_sequence: u16,
) -> Result<(Vec<u8>, Vec<u8>), DtlsError> {
    let mut extensions = Vec::new();
    if let Some(name) = server_name {
        let name_length = u16::try_from(name.len()).map_err(|_| DtlsError::TooLarge)?;
        let mut sni = Vec::with_capacity(3_usize.saturating_add(name.len()));
        sni.extend_from_slice(
            &u16::try_from(name.len().saturating_add(3))
                .map_err(|_| DtlsError::TooLarge)?
                .to_be_bytes(),
        );
        sni.push(0);
        sni.extend_from_slice(&name_length.to_be_bytes());
        sni.extend_from_slice(name.as_bytes());
        extensions.extend_from_slice(&dtls13_extension(0x0000, &sni)?);
    }
    let supported_groups = [0x00, 0x04, 0x00, 0x1d, 0x00, 0x17];
    extensions.extend_from_slice(&dtls13_extension(0x000a, &supported_groups)?);
    let signature_schemes = [0x00, 0x08, 0x04, 0x03, 0x08, 0x04, 0x08, 0x07, 0x05, 0x03];
    extensions.extend_from_slice(&dtls13_extension(0x000d, &signature_schemes)?);
    extensions.extend_from_slice(&dtls13_extension(0x002b, &[2, 0xfe, 0xfc])?);
    if let Some(cookie) = cookie {
        let length = u16::try_from(cookie.len()).map_err(|_| DtlsError::TooLarge)?;
        let mut value = Vec::with_capacity(2_usize.saturating_add(cookie.len()));
        value.extend_from_slice(&length.to_be_bytes());
        value.extend_from_slice(cookie);
        extensions.extend_from_slice(&dtls13_extension(0x002c, &value)?);
    }
    let mut key_share = Vec::with_capacity(36);
    key_share.extend_from_slice(&36_u16.to_be_bytes());
    key_share.extend_from_slice(&0x001d_u16.to_be_bytes());
    key_share.extend_from_slice(&32_u16.to_be_bytes());
    key_share.extend_from_slice(public);
    extensions.extend_from_slice(&dtls13_extension(0x0033, &key_share)?);

    let mut body = Vec::with_capacity(128_usize.saturating_add(extensions.len()));
    body.extend_from_slice(&DTLS13_LEGACY_VERSION.to_be_bytes());
    body.extend_from_slice(random);
    body.push(0);
    body.push(0);
    body.extend_from_slice(&6_u16.to_be_bytes());
    body.extend_from_slice(&DTLS13_CIPHER_AES_128_GCM.to_be_bytes());
    body.extend_from_slice(&DTLS13_CIPHER_AES_256_GCM.to_be_bytes());
    body.extend_from_slice(&DTLS13_CIPHER_CHACHA20.to_be_bytes());
    body.push(1);
    body.push(0);
    body.extend_from_slice(
        &u16::try_from(extensions.len())
            .map_err(|_| DtlsError::TooLarge)?
            .to_be_bytes(),
    );
    body.extend_from_slice(&extensions);
    let handshake = dtls13_handshake(message_sequence, HANDSHAKE_CLIENT_HELLO2, &body)?;
    let record = dtls13_plaintext_record(
        CONTENT_HANDSHAKE,
        0,
        u64::from(message_sequence),
        &handshake,
    )?;
    Ok((record, handshake))
}

const HANDSHAKE_CLIENT_HELLO2: u8 = 1;
const HANDSHAKE_SERVER_HELLO2: u8 = 2;
const HANDSHAKE_ENCRYPTED_EXTENSIONS: u8 = 8;
const HANDSHAKE_CERTIFICATE2: u8 = 11;
const HANDSHAKE_CERTIFICATE_VERIFY: u8 = 15;
const HANDSHAKE_FINISHED2: u8 = 20;

struct Dtls13Fragment {
    kind: u8,
    total: usize,
    data: Vec<u8>,
    seen: Vec<bool>,
    remaining: usize,
}

#[derive(Default)]
struct Dtls13Reassembly {
    slots: Vec<Option<Dtls13Fragment>>,
    next: u16,
}

impl Dtls13Reassembly {
    fn push(
        &mut self,
        message: &[u8],
        complete: &mut Vec<(u16, u8, Vec<u8>)>,
    ) -> Result<(), DtlsError> {
        if message.len() < DTLS13_HANDSHAKE_HEADER {
            return Err(DtlsError::Invalid);
        }
        let kind = *message.first().ok_or(DtlsError::Invalid)?;
        let length = read_u24(message.get(1..4).ok_or(DtlsError::Invalid)?)?;
        let sequence = u16::from_be_bytes([
            *message.get(4).ok_or(DtlsError::Invalid)?,
            *message.get(5).ok_or(DtlsError::Invalid)?,
        ]);
        let offset = read_u24(message.get(6..9).ok_or(DtlsError::Invalid)?)?;
        let fragment_length = read_u24(message.get(9..12).ok_or(DtlsError::Invalid)?)?;
        if length > DTLS13_MAX_FRAGMENT
            || fragment_length == 0
            || offset
                .checked_add(fragment_length)
                .is_none_or(|value| value > length)
            || message.len() != DTLS13_HANDSHAKE_HEADER.saturating_add(fragment_length)
        {
            return Err(DtlsError::Invalid);
        }
        if usize::from(sequence) >= DTLS13_MAX_HANDSHAKES {
            return Err(DtlsError::TooLarge);
        }
        let slot = usize::from(sequence);
        if self.slots.len() <= slot {
            self.slots.resize_with(slot.saturating_add(1), || None);
        }
        let fragment = self.slots.get_mut(slot).ok_or(DtlsError::Invalid)?;
        if fragment.is_none() {
            *fragment = Some(Dtls13Fragment {
                kind,
                total: length,
                data: vec![0_u8; length],
                seen: vec![false; length],
                remaining: length,
            });
        }
        let Some(fragment) = fragment.as_mut() else {
            return Err(DtlsError::Invalid);
        };
        if fragment.kind != kind || fragment.total != length {
            return Err(DtlsError::Invalid);
        }
        let body = message
            .get(DTLS13_HANDSHAKE_HEADER..)
            .ok_or(DtlsError::Invalid)?;
        for (index, byte) in body.iter().enumerate() {
            let position = offset.checked_add(index).ok_or(DtlsError::TooLarge)?;
            let seen = fragment.seen.get_mut(position).ok_or(DtlsError::Invalid)?;
            if !*seen {
                *seen = true;
                *fragment.data.get_mut(position).ok_or(DtlsError::Invalid)? = *byte;
                fragment.remaining = fragment.remaining.saturating_sub(1);
            }
        }
        self.drain(complete)
    }

    fn drain(&mut self, complete: &mut Vec<(u16, u8, Vec<u8>)>) -> Result<(), DtlsError> {
        loop {
            let slot = usize::from(self.next);
            let Some(Some(fragment)) = self.slots.get_mut(slot) else {
                break;
            };
            if fragment.remaining != 0 {
                break;
            }
            let body = std::mem::take(&mut fragment.data);
            let kind = fragment.kind;
            let sequence = self.next;
            self.next = self.next.checked_add(1).ok_or(DtlsError::TooLarge)?;
            complete.push((sequence, kind, body));
        }
        Ok(())
    }
}

const fn dtls13_hash_kind(cipher_suite: u16) -> HashKind {
    if cipher_suite == DTLS13_CIPHER_AES_256_GCM {
        HashKind::Sha384
    } else {
        HashKind::Sha256
    }
}

#[allow(clippy::arithmetic_side_effects, clippy::too_many_lines)] // One bounded DTLS 1.3 client handshake.
fn probe_dtls13_address(
    address: SocketAddr,
    deadline: Deadline,
    random: &[u8; 32],
    server_name: Option<&str>,
    entropy: &mut Entropy,
) -> Result<DtlsOutcome, DtlsError> {
    let bind = if address.is_ipv4() {
        "0.0.0.0:0"
    } else {
        "[::]:0"
    };
    let socket = UdpSocket::bind(bind)?;
    socket.connect(address)?;
    let secret: [u8; 32] = entropy.random_array().map_err(|_| DtlsError::Entropy)?;
    let public = x25519(&secret, &X25519_BASE);
    let (request, client_hello) = build_dtls13_client_hello(random, &public, server_name, None, 0)?;
    socket.send(&request)?;
    let mut transcript = Transcript::new();
    transcript.update(&tls13_handshake(
        HANDSHAKE_CLIENT_HELLO2,
        client_hello
            .get(DTLS13_HANDSHAKE_HEADER..)
            .ok_or(DtlsError::Invalid)?,
    )?);
    let mut keys: Option<HandshakeKeys> = None;
    let mut selected_cipher = 0_u16;
    let mut hello_retry = false;
    let mut client_sequence = 1_u16;
    let mut certificates = Vec::new();
    let mut certificate_der = Vec::new();
    let mut cert_verify_seen = false;
    let mut server_finished = false;
    let mut client_finished_sent = false;
    let mut alert = None;
    let mut reassembly = Dtls13Reassembly::default();
    let mut server_epoch_sequence = 0_u64;
    let mut server_sequence_seen = false;

    while !client_finished_sent {
        let remaining = deadline.remaining().ok_or(DtlsError::Deadline)?;
        socket.set_read_timeout(Some(remaining))?;
        let mut buffer = vec![0_u8; MAX_DATAGRAM_BYTES];
        let length = match socket.recv(&mut buffer) {
            Ok(length) => length,
            Err(error)
                if matches!(
                    error.kind(),
                    io::ErrorKind::WouldBlock | io::ErrorKind::TimedOut
                ) =>
            {
                return Err(DtlsError::Deadline);
            }
            Err(error) => return Err(DtlsError::Io(error)),
        };
        let datagram = buffer.get(..length).ok_or(DtlsError::Invalid)?;
        let records = parse_dtls13_records(datagram)?;
        let mut complete = Vec::new();
        for record in records {
            if record.content_type == DTLS13_CONTENT_ACK {
                continue;
            }
            if record.content_type == CONTENT_ALERT && record.epoch == 0 {
                alert = Some(parse_dtls13_alert(record.payload));
                break;
            }
            if record.content_type == CONTENT_HANDSHAKE && record.epoch == 0 {
                if keys.is_some() {
                    return Err(DtlsError::Invalid);
                }
                let hello = ServerHello::parse(
                    record
                        .payload
                        .get(DTLS13_HANDSHAKE_HEADER..)
                        .ok_or(DtlsError::Invalid)?,
                )?;
                if hello.selected_version().as_u16() != DTLS13_VERSION {
                    return Err(DtlsError::Unsupported);
                }
                if hello.is_hello_retry_request() {
                    if hello_retry {
                        return Err(DtlsError::Invalid);
                    }
                    let cookie = hello.cookie().ok_or(DtlsError::Invalid)?;
                    if cookie.is_empty() || cookie.len() > MAX_COOKIE_BYTES {
                        return Err(DtlsError::Invalid);
                    }
                    let hash = transcript.hash(dtls13_hash_kind(hello.cipher_suite()));
                    let message_hash = tls13_handshake(254, &hash)?;
                    let hrr =
                        tls13_handshake(HANDSHAKE_SERVER_HELLO2, hello_body(record.payload)?)?;
                    let (retry_request, retry_hello) =
                        build_dtls13_client_hello(random, &public, server_name, Some(cookie), 1)?;
                    socket.send(&retry_request)?;
                    let mut retry_transcript = Transcript::new();
                    retry_transcript.update(&message_hash);
                    retry_transcript.update(&hrr);
                    retry_transcript.update(&tls13_handshake(
                        HANDSHAKE_CLIENT_HELLO2,
                        retry_hello
                            .get(DTLS13_HANDSHAKE_HEADER..)
                            .ok_or(DtlsError::Invalid)?,
                    )?);
                    transcript = retry_transcript;
                    hello_retry = true;
                    client_sequence = 2;
                    continue;
                }
                let server_sequence = u16::from_be_bytes([
                    *record.payload.get(4).ok_or(DtlsError::Invalid)?,
                    *record.payload.get(5).ok_or(DtlsError::Invalid)?,
                ]);
                reassembly.next = server_sequence.checked_add(1).ok_or(DtlsError::Invalid)?;
                let cipher_suite = hello.cipher_suite();
                selected_cipher = cipher_suite;
                if !matches!(
                    cipher_suite,
                    DTLS13_CIPHER_AES_128_GCM | DTLS13_CIPHER_AES_256_GCM | DTLS13_CIPHER_CHACHA20
                ) {
                    return Err(DtlsError::Unsupported);
                }
                let share = hello.key_share().ok_or(DtlsError::Invalid)?;
                if share.group() != 0x001d || share.key_exchange().len() != 32 {
                    return Err(DtlsError::Unsupported);
                }
                let peer: [u8; 32] = share
                    .key_exchange()
                    .try_into()
                    .map_err(|_| DtlsError::Invalid)?;
                let shared = x25519(&secret, &peer);
                transcript.update(&tls13_handshake(
                    HANDSHAKE_SERVER_HELLO2,
                    hello_body(record.payload)?,
                )?);
                let hash = transcript.hash(dtls13_hash_kind(cipher_suite));
                let derived = sk3w3r_core::wire::tls::tls13::derive_handshake_keys_with_prefix(
                    cipher_suite,
                    &shared,
                    &hash,
                    b"dtls13",
                )?;
                keys = Some(derived);
                continue;
            }
            if record.content_type == 0 && record.epoch == DTLS13_EPOCH_HANDSHAKE {
                let Some(handshake_keys) = keys.as_ref() else {
                    return Err(DtlsError::Invalid);
                };
                let mut aad = record.aad.to_vec();
                let mask = dtls13_mask(handshake_keys.server(), record.payload)?;
                for index in 0..record.sequence_bytes {
                    let position = record.sequence_offset.saturating_add(index);
                    let byte = aad.get_mut(position).ok_or(DtlsError::Invalid)?;
                    *byte ^= *mask.get(index).ok_or(DtlsError::Invalid)?;
                }
                let mut sequence = 0_u64;
                for byte in aad
                    .get(
                        record.sequence_offset
                            ..record.sequence_offset.saturating_add(record.sequence_bytes),
                    )
                    .ok_or(DtlsError::Invalid)?
                {
                    sequence = (sequence << 8) | u64::from(*byte);
                }
                if sequence < server_epoch_sequence && server_sequence_seen {
                    continue;
                }
                server_sequence_seen = true;
                server_epoch_sequence = sequence.saturating_add(1);
                let mut plaintext = vec![0_u8; record.payload.len().saturating_sub(16)];
                decrypt_record_with_aad(
                    handshake_keys.server(),
                    sequence,
                    &aad,
                    record.payload,
                    &mut plaintext,
                )?;
                let (inner_type, content) = split_dtls13_inner(&plaintext)?;
                if inner_type == CONTENT_ALERT {
                    alert = Some(parse_dtls13_alert(content));
                    break;
                }
                if inner_type != CONTENT_HANDSHAKE {
                    continue;
                }
                let mut offset = 0_usize;
                while offset < content.len() {
                    let header_end = offset
                        .checked_add(DTLS13_HANDSHAKE_HEADER)
                        .ok_or(DtlsError::TooLarge)?;
                    if header_end > content.len() {
                        return Err(DtlsError::Invalid);
                    }
                    let fragment_length = read_u24(
                        content
                            .get(offset + 9..offset + 12)
                            .ok_or(DtlsError::Invalid)?,
                    )?;
                    let end = header_end
                        .checked_add(fragment_length)
                        .ok_or(DtlsError::TooLarge)?;
                    if end > content.len() {
                        return Err(DtlsError::Invalid);
                    }
                    reassembly.push(
                        content.get(offset..end).ok_or(DtlsError::Invalid)?,
                        &mut complete,
                    )?;
                    offset = end;
                }
                for (_, kind, body) in std::mem::take(&mut complete) {
                    match kind {
                        HANDSHAKE_ENCRYPTED_EXTENSIONS => {
                            transcript.update(&tls13_handshake(kind, &body)?);
                        }
                        HANDSHAKE_CERTIFICATE2 => {
                            let mut message = Tls13CertificateMessage::parse(&body)?;
                            certificate_der.clear();
                            while let Some(certificate) = message.next_certificate()? {
                                certificate_der.push(certificate.to_vec());
                            }
                            let refs: Vec<&[u8]> =
                                certificate_der.iter().map(Vec::as_slice).collect();
                            certificates = summarize_certificate_chain_ders(&refs)
                                .map_err(DtlsError::Certificate)?;
                            transcript.update(&tls13_handshake(kind, &body)?);
                        }
                        HANDSHAKE_CERTIFICATE_VERIFY => {
                            cert_verify_seen = true;
                            let scheme = u16::from_be_bytes([
                                *body.first().ok_or(DtlsError::Invalid)?,
                                *body.get(1).ok_or(DtlsError::Invalid)?,
                            ]);
                            let signature_length = usize::from(u16::from_be_bytes([
                                *body.get(2).ok_or(DtlsError::Invalid)?,
                                *body.get(3).ok_or(DtlsError::Invalid)?,
                            ]));
                            let signature = body
                                .get(4..4_usize.saturating_add(signature_length))
                                .ok_or(DtlsError::Invalid)?;
                            let leaf = certificate_der.first().ok_or(DtlsError::Invalid)?;
                            let certificate =
                                Certificate::parse(leaf).map_err(|_| DtlsError::Invalid)?;
                            let hash = transcript.hash(dtls13_hash_kind(selected_cipher));
                            let mut signed = vec![0x20_u8; 64];
                            signed.extend_from_slice(b"TLS 1.3, server CertificateVerify");
                            signed.push(0);
                            signed.extend_from_slice(&hash);
                            let valid = verify_tls13_signature(
                                scheme,
                                &signed,
                                signature,
                                &certificate.tbs().subject_public_key_info(),
                            );
                            if valid != Some(true) {
                                return Err(DtlsError::AuthenticationFailed);
                            }
                            transcript.update(&tls13_handshake(kind, &body)?);
                        }
                        HANDSHAKE_FINISHED2 => {
                            let hash = transcript.hash(dtls13_hash_kind(selected_cipher));
                            if !verify_finished(handshake_keys.server_finished(), &hash, &body) {
                                return Err(DtlsError::AuthenticationFailed);
                            }
                            transcript.update(&tls13_handshake(kind, &body)?);
                            server_finished = true;
                            let hash = transcript.hash(dtls13_hash_kind(selected_cipher));
                            let mut verify_data = vec![0_u8; handshake_keys.hash_length()];
                            hmac_finished(
                                handshake_keys.client_finished(),
                                &hash,
                                &mut verify_data,
                            )?;
                            let finished = dtls13_handshake(
                                client_sequence,
                                HANDSHAKE_FINISHED2,
                                &verify_data,
                            )?;
                            let finished_record = dtls13_encrypted_record(
                                handshake_keys.client(),
                                DTLS13_EPOCH_HANDSHAKE,
                                0,
                                CONTENT_HANDSHAKE,
                                &finished,
                            )?;
                            socket.send(&finished_record)?;
                            client_finished_sent = true;
                        }
                        _ => {}
                    }
                }
            }
        }
        if let Some(alert) = alert {
            return Ok(DtlsOutcome {
                version: DTLS13_VERSION,
                cipher_suite: selected_cipher,
                compression: 0,
                session_id: Vec::new(),
                alpn: None,
                certificates,
                server_key_exchange: false,
                server_key_exchange_valid: None,
                cookie_challenged: hello_retry,
                server_hello_done: false,
                extended_master_secret: false,
                finished_verified: false,
                client_finished_sent: false,
                alert: Some(alert),
            });
        }
    }
    keys.ok_or(DtlsError::Invalid)?;
    if !cert_verify_seen || !server_finished {
        return Err(DtlsError::AuthenticationFailed);
    }
    Ok(DtlsOutcome {
        version: DTLS13_VERSION,
        cipher_suite: selected_cipher,
        compression: 0,
        session_id: Vec::new(),
        alpn: None,
        certificates,
        server_key_exchange: false,
        server_key_exchange_valid: None,
        cookie_challenged: hello_retry,
        server_hello_done: false,
        extended_master_secret: false,
        finished_verified: true,
        client_finished_sent: true,
        alert: None,
    })
}

fn hello_body(record: &[u8]) -> Result<&[u8], DtlsError> {
    record
        .get(DTLS13_HANDSHAKE_HEADER..)
        .ok_or(DtlsError::Invalid)
}

fn parse_dtls13_alert(data: &[u8]) -> DtlsAlert {
    DtlsAlert {
        level: data.first().copied().unwrap_or(2),
        description: data.get(1).copied().unwrap_or(0),
    }
}

fn split_dtls13_inner(plaintext: &[u8]) -> Result<(u8, &[u8]), DtlsError> {
    let end = plaintext
        .iter()
        .rposition(|byte| *byte != 0)
        .ok_or(DtlsError::Invalid)?;
    let content_type = *plaintext.get(end).ok_or(DtlsError::Invalid)?;
    Ok((
        content_type,
        plaintext.get(..end).ok_or(DtlsError::Invalid)?,
    ))
}

fn hmac_finished(key: &[u8], data: &[u8], output: &mut [u8]) -> Result<(), DtlsError> {
    let expected_length = output.len();
    let digest = if key.len() == 32 && data.len() == 32 {
        hmac_sha256(key, data).to_vec()
    } else if key.len() == 48 && data.len() == 48 {
        hmac_sha384(key, data).to_vec()
    } else {
        return Err(DtlsError::Invalid);
    };
    if digest.len() != expected_length {
        return Err(DtlsError::Invalid);
    }
    output.copy_from_slice(&digest);
    Ok(())
}

enum Reply {
    Cookie(Vec<u8>),
    Handshake(DtlsOutcome),
}

struct HelloData {
    version: u16,
    cipher_suite: u16,
    compression: u8,
    session_id: Vec<u8>,
    alpn: Option<String>,
    random: [u8; 32],
    extended_master_secret: bool,
}

struct Fragment {
    kind: u8,
    total: usize,
    data: Vec<u8>,
    seen: Vec<bool>,
    count: usize,
}

#[derive(Default)]
struct Reassembly {
    slots: Vec<Option<Fragment>>,
}

impl Reassembly {
    fn add(
        &mut self,
        sequence: u16,
        kind: u8,
        total: usize,
        offset: usize,
        fragment: &[u8],
    ) -> Result<bool, DtlsError> {
        let end = offset
            .checked_add(fragment.len())
            .ok_or(DtlsError::TooLarge)?;
        if total > MAX_HANDSHAKE_BYTES || end > total {
            return Err(DtlsError::Invalid);
        }
        let index = usize::from(sequence);
        if index >= MAX_HANDSHAKE_MESSAGES {
            return Err(DtlsError::TooLarge);
        }
        if self.slots.len() <= index {
            self.slots.resize_with(index.saturating_add(1), || None);
        }
        let slot = self.slots.get_mut(index).ok_or(DtlsError::Invalid)?;
        if slot.is_none() {
            *slot = Some(Fragment {
                kind,
                total,
                data: vec![0_u8; total],
                seen: vec![false; total],
                count: 0,
            });
        }
        let state = slot.as_mut().ok_or(DtlsError::Invalid)?;
        if state.kind != kind || state.total != total {
            return Err(DtlsError::Invalid);
        }
        for (step, byte) in fragment.iter().enumerate() {
            let position = offset.checked_add(step).ok_or(DtlsError::TooLarge)?;
            let seen = state.seen.get_mut(position).ok_or(DtlsError::Invalid)?;
            if !*seen {
                *seen = true;
                state.count = state.count.checked_add(1).ok_or(DtlsError::TooLarge)?;
                let target = state.data.get_mut(position).ok_or(DtlsError::Invalid)?;
                *target = *byte;
            }
        }
        Ok(state.count == state.total)
    }

    fn is_complete(&self, sequence: u16) -> bool {
        self.slots
            .get(usize::from(sequence))
            .and_then(Option::as_ref)
            .is_some_and(|fragment| fragment.count == fragment.total)
    }

    fn take(&mut self, sequence: u16) -> Option<(u8, Vec<u8>)> {
        let slot = self.slots.get_mut(usize::from(sequence))?;
        let fragment = slot.take()?;
        Some((fragment.kind, fragment.data))
    }
}

#[allow(clippy::too_many_lines)] // One bounded record/fragment dispatch loop.
#[allow(clippy::too_many_arguments)] // Explicit bounded receive state.
fn receive(
    socket: &UdpSocket,
    deadline: Deadline,
    client_random: &[u8; 32],
    client_secret: &[u8; 66],
    transcript: &mut Transcript,
    mut epoch0_sequence: u64,
) -> Result<Reply, DtlsError> {
    let mut assembly = Reassembly::default();
    let mut next_server_sequence = 0_u16;
    let mut hello = None;
    let mut certificates = Vec::new();
    let mut certificate_ders: Vec<Vec<u8>> = Vec::new();
    let mut server_key_exchange = false;
    let mut server_key_exchange_valid = None;
    let mut server_key: Option<ServerKex> = None;
    let mut server_hello_done = false;
    let mut client_auth_requested = false;
    let mut alert = None;
    let mut keys: Option<RecordKeys> = None;
    let mut master = [0_u8; 48];
    let mut negotiated = None;
    let mut server_cipher_active = false;
    let mut finished_verified = false;

    'datagrams: loop {
        let remaining = deadline.remaining().ok_or(DtlsError::Deadline)?;
        socket.set_read_timeout(Some(remaining))?;
        let mut buffer = vec![0_u8; MAX_DATAGRAM_BYTES];
        let length = match socket.recv(&mut buffer) {
            Ok(length) => length,
            Err(error)
                if matches!(
                    error.kind(),
                    io::ErrorKind::WouldBlock | io::ErrorKind::TimedOut
                ) =>
            {
                return Err(DtlsError::Deadline);
            }
            Err(error) => return Err(DtlsError::Io(error)),
        };
        let datagram = buffer.get(..length).ok_or(DtlsError::Invalid)?;
        let mut position = 0_usize;
        let mut records = 0_usize;
        while position < datagram.len() {
            records = records.checked_add(1).ok_or(DtlsError::TooLarge)?;
            if records > MAX_RECORDS {
                return Err(DtlsError::TooLarge);
            }
            let header = datagram
                .get(position..position.saturating_add(RECORD_HEADER_BYTES))
                .ok_or(DtlsError::Invalid)?;
            let content_type = *header.first().ok_or(DtlsError::Invalid)?;
            let version = u16::from_be_bytes(
                header
                    .get(1..3)
                    .ok_or(DtlsError::Invalid)?
                    .try_into()
                    .map_err(|_| DtlsError::Invalid)?,
            );
            let epoch = u16::from_be_bytes(
                header
                    .get(3..5)
                    .ok_or(DtlsError::Invalid)?
                    .try_into()
                    .map_err(|_| DtlsError::Invalid)?,
            );
            let mut sequence_bytes = [0_u8; 8];
            sequence_bytes
                .get_mut(2..8)
                .ok_or(DtlsError::Invalid)?
                .copy_from_slice(header.get(5..11).ok_or(DtlsError::Invalid)?);
            let record_sequence = u64::from_be_bytes(sequence_bytes);
            let record_length = usize::from(u16::from_be_bytes(
                header
                    .get(11..13)
                    .ok_or(DtlsError::Invalid)?
                    .try_into()
                    .map_err(|_| DtlsError::Invalid)?,
            ));
            let body_start = position
                .checked_add(RECORD_HEADER_BYTES)
                .ok_or(DtlsError::TooLarge)?;
            let body_end = body_start
                .checked_add(record_length)
                .ok_or(DtlsError::TooLarge)?;
            let body = datagram
                .get(body_start..body_end)
                .ok_or(DtlsError::Invalid)?;
            position = body_end;

            match content_type {
                CONTENT_ALERT => {
                    let payload = if epoch == 0 {
                        body.to_vec()
                    } else {
                        let Some(active) = keys.as_ref() else {
                            return Err(DtlsError::Invalid);
                        };
                        decrypt_record_version(
                            active.server,
                            dtls_sequence(epoch, record_sequence),
                            CONTENT_ALERT,
                            body,
                            version,
                        )
                        .map_err(map_https)?
                    };
                    let level = *payload.first().ok_or(DtlsError::Invalid)?;
                    let description = *payload.get(1).ok_or(DtlsError::Invalid)?;
                    alert = Some(DtlsAlert { level, description });
                    break 'datagrams;
                }
                CONTENT_CHANGE_CIPHER_SPEC if epoch == 0 => {
                    if body != [1] {
                        return Err(DtlsError::Invalid);
                    }
                    server_cipher_active = true;
                }
                CONTENT_HANDSHAKE if epoch == 0 => {
                    let mut offset = 0_usize;
                    while offset < body.len() {
                        let fragment_header = body
                            .get(offset..offset.saturating_add(HANDSHAKE_HEADER_BYTES))
                            .ok_or(DtlsError::Invalid)?;
                        let kind = *fragment_header.first().ok_or(DtlsError::Invalid)?;
                        let total = read_u24(fragment_header.get(1..4).ok_or(DtlsError::Invalid)?)?;
                        let sequence = u16::from_be_bytes(
                            fragment_header
                                .get(4..6)
                                .ok_or(DtlsError::Invalid)?
                                .try_into()
                                .map_err(|_| DtlsError::Invalid)?,
                        );
                        let fragment_offset =
                            read_u24(fragment_header.get(6..9).ok_or(DtlsError::Invalid)?)?;
                        let fragment_length =
                            read_u24(fragment_header.get(9..12).ok_or(DtlsError::Invalid)?)?;
                        let start = offset
                            .checked_add(HANDSHAKE_HEADER_BYTES)
                            .ok_or(DtlsError::TooLarge)?;
                        let end = start
                            .checked_add(fragment_length)
                            .ok_or(DtlsError::TooLarge)?;
                        let fragment = body.get(start..end).ok_or(DtlsError::Invalid)?;
                        offset = end;
                        assembly.add(sequence, kind, total, fragment_offset, fragment)?;
                    }

                    while assembly.is_complete(next_server_sequence) {
                        let (kind, message) = assembly
                            .take(next_server_sequence)
                            .ok_or(DtlsError::Invalid)?;
                        if kind == HANDSHAKE_HELLO_VERIFY_REQUEST {
                            return Ok(Reply::Cookie(parse_cookie(&message)?));
                        }
                        transcript.update(&dtls_handshake(kind, next_server_sequence, &message)?);
                        match kind {
                            HANDSHAKE_SERVER_HELLO => {
                                if hello.is_some() {
                                    return Err(DtlsError::Invalid);
                                }
                                let parsed =
                                    ServerHello::parse(&message).map_err(|_| DtlsError::Invalid)?;
                                let (alpn, extended_master_secret) =
                                    parse_hello_extensions(&message)?;
                                hello = Some(HelloData {
                                    version: parsed.selected_version().as_u16(),
                                    cipher_suite: parsed.cipher_suite(),
                                    compression: parsed.compression(),
                                    session_id: parsed.session_id().to_vec(),
                                    alpn,
                                    random: parsed
                                        .random()
                                        .try_into()
                                        .map_err(|_| DtlsError::Invalid)?,
                                    extended_master_secret,
                                });
                            }
                            HANDSHAKE_CERTIFICATE => {
                                (certificates, certificate_ders) = parse_certificates(&message)?;
                            }
                            HANDSHAKE_SERVER_KEY_EXCHANGE => {
                                server_key_exchange = true;
                                if let Some(hello) = hello.as_ref() {
                                    server_key_exchange_valid = verify_key_exchange(
                                        &message,
                                        hello.cipher_suite,
                                        client_random,
                                        &hello.random,
                                        certificate_ders.first().map_or(&[][..], Vec::as_slice),
                                    );
                                    if server_key_exchange_valid == Some(true) {
                                        server_key =
                                            parse_server_key(&message, hello.cipher_suite).ok();
                                    }
                                }
                            }
                            HANDSHAKE_CERTIFICATE_REQUEST => client_auth_requested = true,
                            HANDSHAKE_SERVER_HELLO_DONE => server_hello_done = true,
                            _ => {}
                        }
                        next_server_sequence = next_server_sequence
                            .checked_add(1)
                            .ok_or(DtlsError::TooLarge)?;
                        if server_hello_done {
                            break;
                        }
                    }

                    if server_hello_done && keys.is_none() {
                        let Some(current) = hello.as_ref() else {
                            return Err(DtlsError::Invalid);
                        };
                        let Some(info) = cipher_info(current.cipher_suite) else {
                            return Err(DtlsError::Unsupported);
                        };
                        let can_authenticate = current.version == VERSION_DTLS_1_2
                            && current.compression == 0
                            && server_key_exchange_valid == Some(true)
                            && server_key.is_some()
                            && !certificate_ders.is_empty();
                        if !can_authenticate {
                            break 'datagrams;
                        }
                        let Some(key) = server_key.as_ref() else {
                            return Err(DtlsError::Invalid);
                        };
                        let (premaster, client_key_exchange) = match (key, info.kex) {
                            (ServerKex::Ecdhe { curve, public }, KexKind::Ecdhe) => {
                                let (client_public, shared) =
                                    derive_ecdh(*curve, client_secret, public)
                                        .map_err(map_https)?;
                                let mut body =
                                    Vec::with_capacity(client_public.len().saturating_add(1));
                                body.push(
                                    u8::try_from(client_public.len())
                                        .map_err(|_| DtlsError::TooLarge)?,
                                );
                                body.extend_from_slice(&client_public);
                                (shared, body)
                            }
                            (
                                ServerKex::Dhe {
                                    prime,
                                    generator,
                                    public,
                                },
                                KexKind::Dhe,
                            ) => {
                                let secret = client_secret.get(..32).ok_or(DtlsError::Invalid)?;
                                let mut client_public = [0_u8; MAX_DH_BYTES];
                                let public_length =
                                    dh_public(prime, generator, secret, &mut client_public)?;
                                let mut premaster_buffer = [0_u8; MAX_DH_BYTES];
                                let premaster_length =
                                    dh_shared(prime, public, secret, &mut premaster_buffer)?;
                                let mut body = Vec::with_capacity(public_length.saturating_add(2));
                                body.extend_from_slice(
                                    &u16::try_from(public_length)
                                        .map_err(|_| DtlsError::TooLarge)?
                                        .to_be_bytes(),
                                );
                                body.extend_from_slice(
                                    client_public
                                        .get(..public_length)
                                        .ok_or(DtlsError::Invalid)?,
                                );
                                (
                                    premaster_buffer
                                        .get(..premaster_length)
                                        .ok_or(DtlsError::Invalid)?
                                        .to_vec(),
                                    body,
                                )
                            }
                            _ => return Err(DtlsError::Unsupported),
                        };

                        let mut client_sequence = 1_u16;
                        if client_auth_requested {
                            let certificate =
                                dtls_handshake(HANDSHAKE_CERTIFICATE, client_sequence, &[0, 0, 0])?;
                            transcript.update(&certificate);
                            send_record(
                                socket,
                                CONTENT_HANDSHAKE,
                                current.version,
                                0,
                                epoch0_sequence,
                                &certificate,
                            )?;
                            epoch0_sequence = epoch0_sequence.saturating_add(1);
                            client_sequence =
                                client_sequence.checked_add(1).ok_or(DtlsError::TooLarge)?;
                        }
                        let key_exchange = dtls_handshake(
                            HANDSHAKE_CLIENT_KEY_EXCHANGE,
                            client_sequence,
                            &client_key_exchange,
                        )?;
                        transcript.update(&key_exchange);
                        send_record(
                            socket,
                            CONTENT_HANDSHAKE,
                            current.version,
                            0,
                            epoch0_sequence,
                            &key_exchange,
                        )?;
                        epoch0_sequence = epoch0_sequence.saturating_add(1);
                        client_sequence =
                            client_sequence.checked_add(1).ok_or(DtlsError::TooLarge)?;

                        let secret = if current.extended_master_secret {
                            let session_hash = transcript.hash(info.hash);
                            let mut secret = [0_u8; 48];
                            prf(
                                info.hash,
                                &premaster,
                                b"extended master secret",
                                &session_hash,
                                &mut secret,
                            )
                            .map_err(map_https)?;
                            secret
                        } else {
                            let mut seed = Vec::with_capacity(64);
                            seed.extend_from_slice(client_random);
                            seed.extend_from_slice(&current.random);
                            let mut secret = [0_u8; 48];
                            prf(info.hash, &premaster, b"master secret", &seed, &mut secret)
                                .map_err(map_https)?;
                            secret
                        };
                        let record_keys =
                            derive_keys(info, &secret, &current.random, client_random)
                                .map_err(map_https)?;

                        let finished_hash = transcript.hash(info.hash);
                        let mut verify_data = [0_u8; 12];
                        prf(
                            info.hash,
                            &secret,
                            b"client finished",
                            &finished_hash,
                            &mut verify_data,
                        )
                        .map_err(map_https)?;
                        let finished =
                            dtls_handshake(HANDSHAKE_FINISHED, client_sequence, &verify_data)?;
                        transcript.update(&finished);

                        send_record(
                            socket,
                            CONTENT_CHANGE_CIPHER_SPEC,
                            current.version,
                            0,
                            epoch0_sequence,
                            &[1],
                        )?;
                        epoch0_sequence = epoch0_sequence.saturating_add(1);
                        let ciphertext = encrypt_record_version(
                            record_keys.client,
                            dtls_sequence(1, 0),
                            CONTENT_HANDSHAKE,
                            &finished,
                            current.version,
                        )
                        .map_err(map_https)?;
                        send_record(
                            socket,
                            CONTENT_HANDSHAKE,
                            current.version,
                            1,
                            0,
                            &ciphertext,
                        )?;
                        keys = Some(record_keys);
                        master = secret;
                        negotiated = Some(info);
                    }
                }
                CONTENT_HANDSHAKE if epoch >= 1 => {
                    let Some(active) = keys.as_ref() else {
                        return Err(DtlsError::Invalid);
                    };
                    if !server_cipher_active {
                        return Err(DtlsError::Invalid);
                    }
                    let plaintext = decrypt_record_version(
                        active.server,
                        dtls_sequence(epoch, record_sequence),
                        CONTENT_HANDSHAKE,
                        body,
                        version,
                    )
                    .map_err(map_https)?;
                    let (kind, sequence, message) = parse_dtls_handshake(&plaintext)?;
                    if kind != HANDSHAKE_FINISHED || sequence != next_server_sequence {
                        return Err(DtlsError::Invalid);
                    }
                    let Some(info) = negotiated else {
                        return Err(DtlsError::Invalid);
                    };
                    if !verify_server_finished(info, &master, transcript, &message)? {
                        return Err(DtlsError::AuthenticationFailed);
                    }
                    transcript.update(&dtls_handshake(kind, sequence, &message)?);
                    finished_verified = true;
                    break 'datagrams;
                }
                _ => {}
            }
        }
    }

    if let Some(hello) = hello {
        return Ok(Reply::Handshake(DtlsOutcome {
            version: hello.version,
            cipher_suite: hello.cipher_suite,
            compression: hello.compression,
            session_id: hello.session_id,
            alpn: hello.alpn,
            certificates,
            server_key_exchange,
            server_key_exchange_valid,
            cookie_challenged: false,
            server_hello_done,
            extended_master_secret: hello.extended_master_secret,
            finished_verified,
            client_finished_sent: finished_verified,
            alert,
        }));
    }
    if alert.is_some() {
        return Ok(Reply::Handshake(DtlsOutcome {
            version: 0,
            cipher_suite: 0,
            compression: 0,
            session_id: Vec::new(),
            alpn: None,
            certificates,
            server_key_exchange,
            server_key_exchange_valid,
            cookie_challenged: false,
            server_hello_done,
            extended_master_secret: false,
            finished_verified: false,
            client_finished_sent: false,
            alert,
        }));
    }
    Err(DtlsError::Invalid)
}

fn dtls_sequence(epoch: u16, sequence: u64) -> u64 {
    (u64::from(epoch) << 48) | (sequence & 0x0000_ffff_ffff_ffff)
}

fn send_record(
    socket: &UdpSocket,
    content_type: u8,
    version: u16,
    epoch: u16,
    sequence: u64,
    payload: &[u8],
) -> Result<(), DtlsError> {
    let length = u16::try_from(payload.len()).map_err(|_| DtlsError::TooLarge)?;
    let mut record = Vec::with_capacity(payload.len().saturating_add(RECORD_HEADER_BYTES));
    record.push(content_type);
    record.extend_from_slice(&version.to_be_bytes());
    record.extend_from_slice(&epoch.to_be_bytes());
    record.extend_from_slice(sequence.to_be_bytes().get(2..8).ok_or(DtlsError::Invalid)?);
    record.extend_from_slice(&length.to_be_bytes());
    record.extend_from_slice(payload);
    socket.send(&record)?;
    Ok(())
}

fn dtls_handshake(kind: u8, sequence: u16, body: &[u8]) -> Result<Vec<u8>, DtlsError> {
    let length = u24(body.len())?;
    let mut message = Vec::with_capacity(body.len().saturating_add(HANDSHAKE_HEADER_BYTES));
    message.push(kind);
    message.extend_from_slice(&length);
    message.extend_from_slice(&sequence.to_be_bytes());
    message.extend_from_slice(&u24(0)?);
    message.extend_from_slice(&length);
    message.extend_from_slice(body);
    Ok(message)
}

fn parse_dtls_handshake(data: &[u8]) -> Result<(u8, u16, Vec<u8>), DtlsError> {
    let header = data
        .get(..HANDSHAKE_HEADER_BYTES)
        .ok_or(DtlsError::Invalid)?;
    let kind = *header.first().ok_or(DtlsError::Invalid)?;
    let total = read_u24(header.get(1..4).ok_or(DtlsError::Invalid)?)?;
    let sequence = u16::from_be_bytes(
        header
            .get(4..6)
            .ok_or(DtlsError::Invalid)?
            .try_into()
            .map_err(|_| DtlsError::Invalid)?,
    );
    let offset = read_u24(header.get(6..9).ok_or(DtlsError::Invalid)?)?;
    let fragment_length = read_u24(header.get(9..12).ok_or(DtlsError::Invalid)?)?;
    if offset != 0 || fragment_length != total || data.len() != total.saturating_add(12) {
        return Err(DtlsError::Invalid);
    }
    Ok((
        kind,
        sequence,
        data.get(HANDSHAKE_HEADER_BYTES..)
            .ok_or(DtlsError::Invalid)?
            .to_vec(),
    ))
}

fn parse_server_key(body: &[u8], cipher_suite: u16) -> Result<ServerKex, DtlsError> {
    let exchange = ServerKeyExchange::parse(body, cipher_suite)?;
    match exchange.params() {
        KeyExchangeParams::Ecdhe { group, point } => {
            let curve = EcdhCurve::from_code(group).ok_or(DtlsError::Unsupported)?;
            if point.len() != curve.public_len() {
                return Err(DtlsError::Invalid);
            }
            Ok(ServerKex::Ecdhe {
                curve,
                public: point.to_vec(),
            })
        }
        KeyExchangeParams::Dhe {
            prime,
            generator,
            public,
        } => {
            if exchange.dh_prime_bits().is_none_or(|bits| bits < 2_048)
                || prime.len() > MAX_DH_BYTES
            {
                return Err(DtlsError::Unsupported);
            }
            Ok(ServerKex::Dhe {
                prime: prime.to_vec(),
                generator: generator.to_vec(),
                public: public.to_vec(),
            })
        }
        _ => Err(DtlsError::Unsupported),
    }
}

#[allow(clippy::needless_pass_by_value)] // `map_err` supplies the owned error.
fn map_https(error: HttpsError) -> DtlsError {
    match error {
        HttpsError::AuthenticationFailed => DtlsError::AuthenticationFailed,
        HttpsError::Unsupported(_) => DtlsError::Unsupported,
        HttpsError::TooLarge => DtlsError::TooLarge,
        _ => DtlsError::Invalid,
    }
}

fn verify_server_finished(
    info: crate::net::tls12::CipherInfo,
    master: &[u8; 48],
    transcript: &Transcript,
    message: &[u8],
) -> Result<bool, DtlsError> {
    let transcript_hash = transcript.hash(info.hash);
    let mut expected = [0_u8; 12];
    prf(
        info.hash,
        master,
        b"server finished",
        &transcript_hash,
        &mut expected,
    )
    .map_err(map_https)?;
    Ok(constant_time_equal(message, &expected))
}

fn constant_time_equal(left: &[u8], right: &[u8]) -> bool {
    if left.len() != right.len() {
        return false;
    }
    let mut difference = 0_u8;
    for (left, right) in left.iter().zip(right.iter()) {
        difference |= left ^ right;
    }
    difference == 0
}

fn read_u24(bytes: &[u8]) -> Result<usize, DtlsError> {
    let high = usize::from(*bytes.first().ok_or(DtlsError::Invalid)?);
    let middle = usize::from(*bytes.get(1).ok_or(DtlsError::Invalid)?);
    let low = usize::from(*bytes.get(2).ok_or(DtlsError::Invalid)?);
    high.checked_mul(65_536)
        .and_then(|value| value.checked_add(middle.checked_mul(256)?))
        .and_then(|value| value.checked_add(low))
        .ok_or(DtlsError::TooLarge)
}

fn parse_cookie(body: &[u8]) -> Result<Vec<u8>, DtlsError> {
    let mut reader = Reader::new(body);
    let _version = reader.read_u16_be()?;
    let length = usize::from(reader.read_u8()?);
    if length == 0 || length > MAX_COOKIE_BYTES {
        return Err(DtlsError::Invalid);
    }
    let cookie = reader.read_bytes(length)?;
    if !reader.is_empty() {
        return Err(DtlsError::Invalid);
    }
    Ok(cookie.to_vec())
}

fn parse_hello_extensions(body: &[u8]) -> Result<(Option<String>, bool), DtlsError> {
    let mut reader = Reader::new(body);
    let _version = reader.read_u16_be()?;
    let _random = reader.read_bytes(32)?;
    let session_length = usize::from(reader.read_u8()?);
    let _session = reader.read_bytes(session_length)?;
    let _cipher = reader.read_u16_be()?;
    let _compression = reader.read_u8()?;
    if reader.is_empty() {
        return Ok((None, false));
    }
    let extensions_length = usize::from(reader.read_u16_be()?);
    let extensions = reader.read_bytes(extensions_length)?;
    if !reader.is_empty() {
        return Err(DtlsError::Invalid);
    }
    let mut reader = Reader::new(extensions);
    let mut count = 0_usize;
    let mut extended_master_secret = false;
    let mut alpn = None;
    while !reader.is_empty() {
        count = count.checked_add(1).ok_or(DtlsError::TooLarge)?;
        if count > MAX_EXTENSIONS {
            return Err(DtlsError::TooLarge);
        }
        let extension_type = reader.read_u16_be()?;
        let length = usize::from(reader.read_u16_be()?);
        let data = reader.read_bytes(length)?;
        if extension_type == EXTENSION_EXTENDED_MASTER_SECRET {
            if !data.is_empty() {
                return Err(DtlsError::Invalid);
            }
            extended_master_secret = true;
            continue;
        }
        if extension_type != EXTENSION_ALPN {
            continue;
        }
        let mut list = Reader::new(data);
        let list_length = usize::from(list.read_u16_be()?);
        let names = list.read_bytes(list_length)?;
        if !list.is_empty() {
            return Err(DtlsError::Invalid);
        }
        let mut protocols = Reader::new(names);
        let name_length = usize::from(protocols.read_u8()?);
        let name = protocols.read_bytes(name_length)?;
        if !protocols.is_empty() {
            return Err(DtlsError::Invalid);
        }
        alpn = Some(
            std::str::from_utf8(name)
                .map_err(|_| DtlsError::Invalid)?
                .to_owned(),
        );
    }
    Ok((alpn, extended_master_secret))
}

fn parse_certificates(body: &[u8]) -> Result<(Vec<CertificateSummary>, Vec<Vec<u8>>), DtlsError> {
    let mut message = CertificateMessage::parse(body).map_err(|_| DtlsError::Invalid)?;
    let mut chain = Vec::new();
    while let Some(certificate) = message.next_certificate()? {
        if chain.len() >= MAX_CERTIFICATES {
            return Err(DtlsError::TooLarge);
        }
        chain.push(certificate);
    }
    let ders = chain
        .iter()
        .map(|certificate| certificate.to_vec())
        .collect();
    let summaries = summarize_certificate_chain_ders(&chain).map_err(DtlsError::Certificate)?;
    Ok((summaries, ders))
}

fn verify_key_exchange(
    body: &[u8],
    cipher_suite: u16,
    client_random: &[u8; 32],
    server_random: &[u8; 32],
    leaf_der: &[u8],
) -> Option<bool> {
    let exchange = ServerKeyExchange::parse(body, cipher_suite).ok()?;
    let scheme = exchange.signature_algorithm();
    if !scheme_supported(scheme) {
        return None;
    }
    let mut signed = Vec::with_capacity(64_usize.saturating_add(exchange.params_der().len()));
    signed.extend_from_slice(client_random);
    signed.extend_from_slice(server_random);
    signed.extend_from_slice(exchange.params_der());
    let leaf = Certificate::parse(leaf_der).ok()?;
    verify_tls13_signature(
        scheme,
        &signed,
        exchange.signature(),
        &leaf.tbs().subject_public_key_info(),
    )
}

const fn scheme_supported(scheme: u16) -> bool {
    matches!(
        scheme,
        0x0401 | 0x0501 | 0x0601 | 0x0403 | 0x0503 | 0x0603 | 0x0804 | 0x0805 | 0x0806 | 0x0807
    )
}

fn build_client_hello(
    random: &[u8; 32],
    cookie: &[u8],
    record_sequence: u64,
    server_name: Option<&str>,
) -> Result<Vec<u8>, DtlsError> {
    let mut body = Vec::new();
    body.extend_from_slice(&VERSION_DTLS_1_2.to_be_bytes());
    body.extend_from_slice(random);
    body.push(0);
    body.push(u8::try_from(cookie.len()).map_err(|_| DtlsError::TooLarge)?);
    body.extend_from_slice(cookie);

    let suites_length =
        u16::try_from(CIPHER_SUITES.len().saturating_mul(2)).map_err(|_| DtlsError::TooLarge)?;
    body.extend_from_slice(&suites_length.to_be_bytes());
    for suite in CIPHER_SUITES {
        body.extend_from_slice(&suite.to_be_bytes());
    }
    body.push(1);
    body.push(0);

    let mut extensions = Vec::new();
    if let Some(name) = server_name {
        if name.is_empty() || name.len() > 253 {
            return Err(DtlsError::Invalid);
        }
        let name_length = u16::try_from(name.len()).map_err(|_| DtlsError::TooLarge)?;
        let list_length = name_length.checked_add(3).ok_or(DtlsError::TooLarge)?;
        let mut value = Vec::with_capacity(usize::from(list_length).saturating_add(2));
        value.extend_from_slice(&list_length.to_be_bytes());
        value.push(0);
        value.extend_from_slice(&name_length.to_be_bytes());
        value.extend_from_slice(name.as_bytes());
        append_extension(&mut extensions, 0, &value)?;
    }
    let groups_length =
        u16::try_from(SUPPORTED_GROUPS.len().saturating_mul(2)).map_err(|_| DtlsError::TooLarge)?;
    append_extension(&mut extensions, EXTENSION_SUPPORTED_GROUPS, &{
        let mut data = Vec::new();
        data.extend_from_slice(&groups_length.to_be_bytes());
        for group in SUPPORTED_GROUPS {
            data.extend_from_slice(&group.to_be_bytes());
        }
        data
    })?;
    let schemes_length = u16::try_from(SIGNATURE_ALGORITHMS.len().saturating_mul(2))
        .map_err(|_| DtlsError::TooLarge)?;
    append_extension(&mut extensions, EXTENSION_SIGNATURE_ALGORITHMS, &{
        let mut data = Vec::new();
        data.extend_from_slice(&schemes_length.to_be_bytes());
        for scheme in SIGNATURE_ALGORITHMS {
            data.extend_from_slice(&scheme.to_be_bytes());
        }
        data
    })?;
    append_extension(&mut extensions, EXTENSION_EC_POINT_FORMATS, &[1, 0])?;
    let mut alpn = Vec::new();
    let mut alpn_names = Vec::new();
    for name in ["coap", "c-webrtc"] {
        alpn_names.push(u8::try_from(name.len()).map_err(|_| DtlsError::TooLarge)?);
        alpn_names.extend_from_slice(name.as_bytes());
    }
    alpn.extend_from_slice(
        &u16::try_from(alpn_names.len())
            .map_err(|_| DtlsError::TooLarge)?
            .to_be_bytes(),
    );
    alpn.extend_from_slice(&alpn_names);
    append_extension(&mut extensions, EXTENSION_ALPN, &alpn)?;
    append_extension(&mut extensions, EXTENSION_EXTENDED_MASTER_SECRET, &[])?;
    let extensions_length = u16::try_from(extensions.len()).map_err(|_| DtlsError::TooLarge)?;
    body.extend_from_slice(&extensions_length.to_be_bytes());
    body.extend_from_slice(&extensions);

    let mut handshake = Vec::new();
    handshake.push(HANDSHAKE_CLIENT_HELLO);
    handshake.extend_from_slice(&u24(body.len())?);
    handshake.extend_from_slice(&0_u16.to_be_bytes());
    handshake.extend_from_slice(&u24(0)?);
    handshake.extend_from_slice(&u24(body.len())?);
    handshake.extend_from_slice(&body);

    let mut record = Vec::new();
    record.push(CONTENT_HANDSHAKE);
    // The initial ClientHello record uses the DTLS 1.0 version for
    // interoperability, while the handshake body negotiates DTLS 1.2.
    record.extend_from_slice(&VERSION_DTLS_1_0.to_be_bytes());
    record.extend_from_slice(&0_u16.to_be_bytes());
    let sequence = record_sequence.to_be_bytes();
    record.extend_from_slice(sequence.get(2..8).ok_or(DtlsError::Invalid)?);
    let record_length = u16::try_from(handshake.len()).map_err(|_| DtlsError::TooLarge)?;
    record.extend_from_slice(&record_length.to_be_bytes());
    record.extend_from_slice(&handshake);
    Ok(record)
}

fn append_extension(
    output: &mut Vec<u8>,
    extension_type: u16,
    data: &[u8],
) -> Result<(), DtlsError> {
    output.extend_from_slice(&extension_type.to_be_bytes());
    output.extend_from_slice(
        &u16::try_from(data.len())
            .map_err(|_| DtlsError::TooLarge)?
            .to_be_bytes(),
    );
    output.extend_from_slice(data);
    Ok(())
}

fn u24(value: usize) -> Result<[u8; 3], DtlsError> {
    if value > 0x00ff_ffff {
        return Err(DtlsError::TooLarge);
    }
    let high = u8::try_from(value >> 16).map_err(|_| DtlsError::TooLarge)?;
    let middle = u8::try_from((value >> 8) & 0xff).map_err(|_| DtlsError::TooLarge)?;
    let low = u8::try_from(value & 0xff).map_err(|_| DtlsError::TooLarge)?;
    Ok([high, middle, low])
}

/// Returns `true` for the documented `DTLS` 1.0 version identifier.
#[inline]
#[must_use]
pub const fn is_dtls_1_0(version: u16) -> bool {
    version == VERSION_DTLS_1_0
}

/// Returns `true` for the documented `DTLS` 1.2 version identifier.
#[inline]
#[must_use]
pub const fn is_dtls_1_3(version: u16) -> bool {
    version == DTLS13_VERSION
}

/// Returns `true` for DTLS 1.2.
#[inline]
#[must_use]
pub const fn is_dtls_1_2(version: u16) -> bool {
    version == VERSION_DTLS_1_2
}

#[cfg(test)]
mod tests {
    #![allow(
        clippy::arithmetic_side_effects,
        clippy::expect_used,
        clippy::float_arithmetic,
        clippy::indexing_slicing,
        clippy::panic,
        clippy::unwrap_used
    )]

    use std::net::UdpSocket;
    use std::thread;
    use std::time::Duration;

    use super::{
        Reply, build_client_hello, dtls_handshake, dtls_sequence, parse_dtls_handshake,
        parse_hello_extensions, receive, u24, verify_server_finished,
    };
    use crate::endpoint::{Protocol, Target};
    use crate::net::tls12::{
        Transcript, cipher_info, decrypt_record_version, derive_keys, encrypt_record_version, prf,
    };
    use sk3w3r_core::crypto::x25519::x25519;
    use sk3w3r_core::wire::tls::tls13::{
        CIPHER_AES_128_GCM_SHA256, decrypt_record_with_aad, derive_handshake_keys_with_prefix,
    };

    fn record_epoch(content_type: u8, epoch: u16, sequence: u64, body: &[u8]) -> Vec<u8> {
        let mut output = vec![content_type, 0xfe, 0xfd];
        output.extend_from_slice(&epoch.to_be_bytes());
        let number = sequence.to_be_bytes();
        output.extend_from_slice(&number[2..8]);
        output.extend_from_slice(
            &u16::try_from(body.len())
                .expect("record length")
                .to_be_bytes(),
        );
        output.extend_from_slice(body);
        output
    }

    fn record(content_type: u8, sequence: u64, body: &[u8]) -> Vec<u8> {
        record_epoch(content_type, 0, sequence, body)
    }

    fn handshake(kind: u8, sequence: u16, body: &[u8]) -> Vec<u8> {
        let mut output = vec![kind];
        output.extend_from_slice(&u24(body.len()).expect("handshake length"));
        output.extend_from_slice(&sequence.to_be_bytes());
        output.extend_from_slice(&[0, 0, 0]);
        output.extend_from_slice(&u24(body.len()).expect("fragment length"));
        output.extend_from_slice(body);
        output
    }

    fn server_hello() -> Vec<u8> {
        let mut body = vec![0xfe, 0xfd];
        body.extend_from_slice(&[0x11; 32]);
        body.push(0);
        body.extend_from_slice(&0xc02f_u16.to_be_bytes());
        body.push(0);
        body.extend_from_slice(&[0, 0]);
        body
    }

    fn certificate_message() -> Vec<u8> {
        let leaf = include_bytes!("../../tests/fixtures/leaf.der");
        let mut body = Vec::new();
        body.extend_from_slice(&u24(3 + leaf.len()).expect("chain length"));
        body.extend_from_slice(&u24(leaf.len()).expect("certificate length"));
        body.extend_from_slice(leaf);
        body
    }

    #[test]
    fn builds_client_hello_with_cookie() {
        let request =
            build_client_hello(&[0x22; 32], &[0x33; 16], 1, Some("example.com")).expect("request");
        assert_eq!(request.first(), Some(&22));
        assert_eq!(request.get(1..3), Some(&[0xfe, 0xff][..]));
        assert_eq!(request.get(13), Some(&1));
        assert_eq!(request.get(17..19), Some(&[0, 0][..]));
        let cookie_offset = 13 + 12 + 2 + 32 + 1;
        assert_eq!(request.get(cookie_offset), Some(&16));
        assert_eq!(
            request.get(cookie_offset + 1..cookie_offset + 17),
            Some(&[0x33; 16][..])
        );
        assert!(build_client_hello(&[0; 32], &[0; 256], 0, None).is_err());
    }

    #[test]
    fn parses_alpn_from_server_hello() {
        let mut body = vec![0xfe, 0xfd];
        body.extend_from_slice(&[0x44; 32]);
        body.push(0);
        body.extend_from_slice(&0xc02f_u16.to_be_bytes());
        body.push(0);
        let extension = [
            0x00, 0x10, 0x00, 0x07, 0x00, 0x05, 0x04, b'c', b'o', b'a', b'p',
        ];
        body.extend_from_slice(
            &u16::try_from(extension.len())
                .expect("length")
                .to_be_bytes(),
        );
        body.extend_from_slice(&extension);
        let (alpn, extended_master_secret) = parse_hello_extensions(&body).expect("extensions");
        assert_eq!(alpn.as_deref(), Some("coap"));
        assert!(!extended_master_secret);
        assert!(parse_hello_extensions(&body[..body.len() - 1]).is_err());
    }

    #[test]
    fn rejects_invalid_server_key_exchange_signature() {
        let leaf = include_bytes!("../../tests/fixtures/leaf.der");
        let mut body = vec![3, 0x00, 0x17, 65, 4];
        body.extend_from_slice(&[0x11; 64]);
        body.extend_from_slice(&[0x04, 0x01, 0x01, 0x00]);
        body.extend_from_slice(&[0x22; 256]);
        assert_eq!(
            super::verify_key_exchange(&body, 0xc02f, &[0x33; 32], &[0x44; 32], leaf),
            Some(false)
        );
    }

    fn server_hello_ecdsa_ems() -> Vec<u8> {
        let mut body = vec![0xfe, 0xfd];
        body.extend_from_slice(&[0x44; 32]);
        body.push(0);
        body.extend_from_slice(&0xc02b_u16.to_be_bytes());
        body.push(0);
        let extension = [0x00, 0x17, 0x00, 0x00];
        body.extend_from_slice(
            &u16::try_from(extension.len())
                .expect("extension length")
                .to_be_bytes(),
        );
        body.extend_from_slice(&extension);
        body
    }

    fn certificate_message_with(leaf: &[u8]) -> Vec<u8> {
        let mut body = Vec::new();
        body.extend_from_slice(&u24(3 + leaf.len()).expect("chain length"));
        body.extend_from_slice(&u24(leaf.len()).expect("certificate length"));
        body.extend_from_slice(leaf);
        body
    }

    // Fixtures generated with OpenSSL 3.5.9: an ECDSA P-256 certificate and a
    // ServerKeyExchange signature over client_random=0x11*32,
    // server_random=0x44*32, and the fixed X25519 parameters.
    #[test]
    #[allow(clippy::too_many_lines)] // The mock server mirrors the full handshake.
    fn completes_authenticated_handshake_against_mock_server() {
        let socket = UdpSocket::bind("127.0.0.1:0").expect("server socket");
        let server_address = socket.local_addr().expect("server address");
        let client_socket = UdpSocket::bind("127.0.0.1:0").expect("client socket");
        let client_address = client_socket.local_addr().expect("client address");
        client_socket.connect(server_address).expect("connect");
        let client_random = [0x11_u8; 32];
        let server_random = [0x44_u8; 32];
        let server_secret = [0x33_u8; 32];
        let client_secret = [0x22_u8; 66];
        let leaf = include_bytes!("../../tests/fixtures/dtls_ecdsa_cert.der");
        let ske = include_bytes!("../../tests/fixtures/dtls_ske_ecdsa.bin");

        let server = thread::spawn(move || {
            let server_hello = server_hello_ecdsa_ems();
            let certificate = certificate_message_with(leaf);
            let server_done = Vec::new();
            let mut flight = record(22, 0, &handshake(2, 0, &server_hello));
            flight.extend_from_slice(&record(22, 1, &handshake(11, 1, &certificate)));
            flight.extend_from_slice(&record(22, 2, &handshake(12, 2, ske)));
            flight.extend_from_slice(&record(22, 3, &handshake(14, 3, &server_done)));
            socket
                .send_to(&flight, client_address)
                .expect("server flight");

            let mut buffer = vec![0_u8; 65_535];
            let mut client_key_exchange = None;
            let mut client_finished = None;
            while client_finished.is_none() {
                let (length, _peer) = socket.recv_from(&mut buffer).expect("client flight");
                let datagram = buffer.get(..length).expect("datagram");
                let mut position = 0_usize;
                while position < datagram.len() {
                    let header = datagram.get(position..position + 13).expect("header");
                    let content_type = header[0];
                    let epoch = u16::from_be_bytes([header[3], header[4]]);
                    let sequence = u64::from_be_bytes([
                        0, 0, header[5], header[6], header[7], header[8], header[9], header[10],
                    ]);
                    let record_length = usize::from(u16::from_be_bytes([header[11], header[12]]));
                    let body = datagram
                        .get(position + 13..position + 13 + record_length)
                        .expect("record body");
                    position += 13 + record_length;
                    if epoch == 0 && content_type == 22 {
                        let (kind, _sequence, message) =
                            parse_dtls_handshake(body).expect("handshake");
                        if kind == 16 {
                            client_key_exchange = Some(message);
                        }
                    } else if epoch == 1 && content_type == 22 {
                        let info = cipher_info(0xc02b).expect("cipher");
                        let mut transcript = Transcript::new();
                        transcript
                            .update(&dtls_handshake(1, 0, b"mock-client-hello").expect("hello"));
                        transcript.update(
                            &dtls_handshake(2, 0, &server_hello_ecdsa_ems()).expect("server hello"),
                        );
                        transcript.update(
                            &dtls_handshake(11, 1, &certificate_message_with(leaf))
                                .expect("certificate"),
                        );
                        transcript
                            .update(&dtls_handshake(12, 2, ske).expect("server key exchange"));
                        transcript.update(&dtls_handshake(14, 3, &[]).expect("server done"));
                        let key_exchange =
                            client_key_exchange.as_ref().expect("client key exchange");
                        let mut client_public = [0_u8; 32];
                        client_public
                            .copy_from_slice(key_exchange.get(1..33).expect("client public"));
                        let shared = x25519(&server_secret, &client_public);
                        transcript.update(
                            &dtls_handshake(16, 1, key_exchange).expect("client key exchange"),
                        );
                        let session_hash = transcript.hash(info.hash);
                        let mut master = [0_u8; 48];
                        prf(
                            info.hash,
                            &shared,
                            b"extended master secret",
                            &session_hash,
                            &mut master,
                        )
                        .expect("master");
                        let keys = derive_keys(info, &master, &server_random, &client_random)
                            .expect("keys");
                        let plaintext = decrypt_record_version(
                            keys.client,
                            dtls_sequence(1, sequence),
                            content_type,
                            body,
                            0xfefd,
                        )
                        .expect("client finished");
                        let (kind, _sequence, verify_data) =
                            parse_dtls_handshake(&plaintext).expect("finished");
                        assert_eq!(kind, 20);
                        transcript
                            .update(&dtls_handshake(20, 2, &verify_data).expect("client finished"));
                        client_finished = Some((keys, master, transcript));
                    }
                }
            }

            let (keys, master, transcript) = client_finished.expect("finished");
            let transcript_hash = transcript.hash(cipher_info(0xc02b).expect("info").hash);
            let mut verify_data = [0_u8; 12];
            prf(
                cipher_info(0xc02b).expect("info").hash,
                &master,
                b"server finished",
                &transcript_hash,
                &mut verify_data,
            )
            .expect("server finished");
            let finished = dtls_handshake(20, 4, &verify_data).expect("finished");
            let ciphertext =
                encrypt_record_version(keys.server, dtls_sequence(1, 0), 22, &finished, 0xfefd)
                    .expect("encrypt");
            let mut response = record(20, 4, &[1]);
            response.extend_from_slice(&record_epoch(22, 1, 0, &ciphertext));
            socket
                .send_to(&response, client_address)
                .expect("server finished");
        });

        let mut transcript = Transcript::new();
        transcript.update(&dtls_handshake(1, 0, b"mock-client-hello").expect("hello"));
        let reply = receive(
            &client_socket,
            crate::net::stream::Deadline::after(std::time::Duration::from_secs(5))
                .expect("deadline"),
            &client_random,
            &client_secret,
            &mut transcript,
            1,
        )
        .expect("receive");
        let Reply::Handshake(outcome) = reply else {
            panic!("expected handshake");
        };
        assert!(outcome.finished_verified());
        assert!(outcome.extended_master_secret());
        assert_eq!(outcome.cipher_suite(), 0xc02b);
        assert!(outcome.server_hello_done());
        server.join().expect("server");
    }

    #[test]
    fn rejects_modified_server_finished() {
        let info = cipher_info(0xc02b).expect("cipher");
        let mut transcript = Transcript::new();
        transcript.update(&dtls_handshake(1, 0, b"mock-client-hello").expect("hello"));
        let master = [0x55_u8; 48];
        let transcript_hash = transcript.hash(info.hash);
        let mut verify_data = [0_u8; 12];
        prf(
            info.hash,
            &master,
            b"server finished",
            &transcript_hash,
            &mut verify_data,
        )
        .expect("finished");
        assert!(verify_server_finished(info, &master, &transcript, &verify_data).expect("verify"));
        verify_data[0] ^= 0x80;
        assert!(!verify_server_finished(info, &master, &transcript, &verify_data).expect("verify"));
    }

    #[test]
    fn dtls13_record_roundtrip_masks_sequence() {
        let keys = derive_handshake_keys_with_prefix(
            CIPHER_AES_128_GCM_SHA256,
            &[0x42; 32],
            &[0x33; 32],
            b"dtls13",
        )
        .expect("keys");
        let record = super::dtls13_encrypted_record(
            keys.server(),
            super::DTLS13_EPOCH_HANDSHAKE,
            7,
            22,
            b"hello",
        )
        .expect("record");
        let records = super::parse_dtls13_records(&record).expect("parse");
        let parsed = records.first().expect("record");
        assert_eq!(parsed.epoch, super::DTLS13_EPOCH_HANDSHAKE);
        let mask = super::dtls13_mask(keys.server(), parsed.payload).expect("mask");
        let mut aad = parsed.aad.to_vec();
        for index in 0..parsed.sequence_bytes {
            aad[parsed.sequence_offset + index] ^= mask[index];
        }
        let mut sequence = 0_u64;
        for byte in &aad[parsed.sequence_offset..parsed.sequence_offset + parsed.sequence_bytes] {
            sequence = (sequence << 8) | u64::from(*byte);
        }
        assert_eq!(sequence, 7);
        let mut plaintext = vec![0_u8; parsed.payload.len() - 16];
        decrypt_record_with_aad(
            keys.server(),
            sequence,
            &aad,
            parsed.payload,
            &mut plaintext,
        )
        .expect("decrypt");
        assert_eq!(
            super::split_dtls13_inner(&plaintext).expect("inner"),
            (22, b"hello".as_slice())
        );
    }

    #[test]
    fn dtls13_client_hello_carries_cookie_and_sequence() {
        let cookie = [0x11_u8; 20];
        let (record, handshake) = super::build_dtls13_client_hello(
            &[0x22; 32],
            &[0x33; 32],
            Some("example.com"),
            Some(&cookie),
            1,
        )
        .expect("client hello");
        assert_eq!(record.first(), Some(&22));
        assert_eq!(record.get(1..3), Some(&[0xfe, 0xfd][..]));
        assert_eq!(record.get(5..11), Some(&[0, 0, 0, 0, 0, 1][..]));
        assert_eq!(handshake.first(), Some(&1));
        assert_eq!(handshake.get(4..6), Some(&[0, 1][..]));
        assert!(record.windows(2).any(|window| window == [0x00, 0x2c]));
        assert!(record.windows(cookie.len()).any(|window| window == cookie));
    }

    #[test]
    fn dtls13_reassembly_accepts_out_of_order_fragments() {
        let body = [0xaa_u8; 12];
        let first = dtls13_fragment(2, 8, body.len(), 0, &body[..4]);
        let second = dtls13_fragment(2, 8, body.len(), 4, &body[4..9]);
        let third = dtls13_fragment(2, 8, body.len(), 9, &body[9..]);
        let mut reassembly = super::Dtls13Reassembly {
            next: 2,
            ..super::Dtls13Reassembly::default()
        };
        let mut complete = Vec::new();
        reassembly.push(&second, &mut complete).expect("second");
        reassembly.push(&third, &mut complete).expect("third");
        assert_eq!(complete.len(), 0);
        reassembly.push(&first, &mut complete).expect("first");
        assert_eq!(complete.len(), 1);
        let (sequence, kind, message) = complete.first().expect("complete");
        assert_eq!((*sequence, *kind), (2, 8));
        assert_eq!(message, &body);
    }

    fn dtls13_fragment(
        sequence: u16,
        kind: u8,
        total: usize,
        offset: usize,
        body: &[u8],
    ) -> Vec<u8> {
        let mut output = Vec::new();
        output.push(kind);
        output.extend_from_slice(&u24(total).expect("total"));
        output.extend_from_slice(&sequence.to_be_bytes());
        output.extend_from_slice(&u24(offset).expect("offset"));
        output.extend_from_slice(&u24(body.len()).expect("fragment"));
        output.extend_from_slice(body);
        output
    }

    #[test]
    fn probes_local_dtls_endpoint() {
        let socket = UdpSocket::bind("127.0.0.1:0").expect("socket");
        let address = socket.local_addr().expect("address");
        let server = thread::spawn(move || {
            let mut buffer = vec![0_u8; 65_535];
            let (length, peer) = socket.recv_from(&mut buffer).expect("client hello");
            assert!(length > 0);
            let mut hello_verify = vec![0xfe, 0xfd, 16];
            hello_verify.extend_from_slice(&[0x5a; 16]);
            let notify = record(22, 0, &handshake(3, 0, &hello_verify));
            socket.send_to(&notify, peer).expect("hello verify");

            let (length, peer_retry) = socket.recv_from(&mut buffer).expect("retry");
            assert_eq!(peer, peer_retry);
            let retry = buffer.get(..length).expect("retry bytes");
            assert!(retry.windows(16).any(|window| window == [0x5a; 16]));

            let mut flight = record(22, 1, &handshake(2, 0, &server_hello()));
            flight.extend_from_slice(&record(22, 2, &handshake(11, 1, &certificate_message())));
            flight.extend_from_slice(&record(22, 3, &handshake(12, 2, &[0x03, 0x00, 0x1d])));
            flight.extend_from_slice(&record(22, 4, &handshake(14, 3, &[])));
            socket.send_to(&flight, peer).expect("flight");
        });

        let target = Target::parse(&format!("127.0.0.1:{}", address.port()))
            .expect("target")
            .with_protocol(Protocol::Dtls);
        let result =
            super::probe_dtls_target(&target, None, None, true, Duration::from_secs(2), false)
                .expect("dtls probe");

        let outcome = result.outcome();
        assert_eq!(outcome.version(), 0xfefd);
        assert_eq!(outcome.cipher_suite(), 0xc02f);
        assert_eq!(outcome.certificates().len(), 1);
        assert!(outcome.cookie_challenged());
        assert!(outcome.server_key_exchange());
        assert!(outcome.server_hello_done());
        assert!(!outcome.finished_verified());
        assert!(result.trusted().is_none());
        assert!(outcome.alert().is_none());
        server.join().expect("server");
    }
}
