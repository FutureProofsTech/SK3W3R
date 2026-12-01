//! Minimal TLS 1.3 client for HTTPS artifact fetches, with TLS 1.2 fallback.
//!
//! The client offers only `http/1.1` ALPN, X25519 key exchange, and the three
//! mandatory TLS 1.3 cipher suites. It verifies the server certificate chain,
//! hostname, `CertificateVerify`, and `Finished` before sending any HTTP data.

use std::io::{self, Read, Write};
use std::net::IpAddr;
use std::time::{SystemTime, UNIX_EPOCH};

use sk3w3r_core::bytes::Reader;
use sk3w3r_core::crypto::ecdsa::{
    ecdh_public_p256, ecdh_public_p384, ecdh_public_p521, ecdh_shared_p256, ecdh_shared_p384,
    ecdh_shared_p521,
};
use sk3w3r_core::crypto::hmac::{hmac_sha256, hmac_sha384};
use sk3w3r_core::crypto::sha256::Sha256;
use sk3w3r_core::crypto::sha512::Sha384;
use sk3w3r_core::crypto::x25519::x25519;
use sk3w3r_core::error::Error as CoreError;
use sk3w3r_core::limits::{MAX_HANDSHAKE_BYTES, MAX_TLS_RECORD_PAYLOAD};
use sk3w3r_core::wire::tls::certificate_request::Tls13CertificateRequest;
use sk3w3r_core::wire::tls::client_auth::{
    write_client_certificate, write_client_certificate_verify,
};
use sk3w3r_core::wire::tls::client_hello::{
    KeyShareInput, write_tls13_client_hello_alpn, write_tls13_client_hello_hrr_alpn,
};
use sk3w3r_core::wire::tls::handshake::{Handshake, HandshakeType};
use sk3w3r_core::wire::tls::reassembly::HandshakeBuffer;
use sk3w3r_core::wire::tls::record::{ContentType, Record};
use sk3w3r_core::wire::tls::server_hello::ServerHello;
use sk3w3r_core::wire::tls::tls13::{
    CIPHER_AES_128_GCM_SHA256, CIPHER_AES_256_GCM_SHA384, CIPHER_CHACHA20_POLY1305_SHA256,
    HandshakeKeys, TrafficKeys, decrypt_record, derive_application_keys, derive_handshake_keys,
    encrypt_record, verify_finished,
};
use sk3w3r_core::wire::tls::tls13_certificate::Tls13CertificateMessage;
use sk3w3r_core::x509::cert::Certificate;

use crate::entropy::Entropy;
use crate::mtls::ClientAuth;
use crate::net::h2::{self, H2Io};
use crate::net::proxy::{ProxyConfig, ProxyError};
use crate::net::resolve::{ResolveError, resolve_host};
use crate::net::stream::{Deadline, DeadlineStream, NetError};
use crate::pki::{TrustStore, tls13_scheme_supported, verify_tls13_signature};
use crate::probe::{CertificateSummary, X25519_BASE_POINT, parse_alpn, split_inner_plaintext};
use crate::risk::dns_name_matches;

const MAX_TLS_BYTES: usize = 16 * 1024 * 1024;
const MAX_RECORDS: usize = 256;
const MAX_HANDSHAKES: usize = 64;
const MAX_REQUEST_BYTES: usize = 64 * 1024;
const SERVER_CERTIFICATE_VERIFY_CONTEXT: &[u8] = b"TLS 1.3, server CertificateVerify";

/// Errors raised by the HTTPS client.
#[derive(Debug)]
#[non_exhaustive]
pub enum HttpsError {
    /// Entropy could not be read.
    Entropy(io::Error),
    /// DNS resolution or address policy failed.
    Resolve(ResolveError),
    /// TCP connection setup failed.
    Connect(NetError),
    /// Socket I/O failed.
    Io(io::Error),
    /// The deadline expired.
    Deadline,
    /// A TLS parser rejected the peer data.
    Tls(CoreError),
    /// The server certificate chain did not reach a trust anchor.
    Untrusted,
    /// The server certificate does not cover the requested host.
    HostnameMismatch,
    /// A required signature or Finished check failed.
    AuthenticationFailed,
    /// The server selected TLS 1.2; the caller may retry with TLS 1.2.
    Tls12Required,
    /// The server selected an unsupported option.
    Unsupported(&'static str),
    /// A size or record cap was exceeded.
    TooLarge,
    /// The HTTP or TLS framing was malformed.
    InvalidResponse,
    /// The HTTP response used a status other than 200.
    HttpStatus(u16),
    /// The server sent an alert.
    Alert(u8, u8),
    /// Proxy tunneling failed.
    Proxy(ProxyError),
    /// mTLS client credential loading or signing failed.
    Mtls(crate::mtls::MtlsError),
}

impl std::fmt::Display for HttpsError {
    #[inline]
    fn fmt(&self, formatter: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        match self {
            Self::Entropy(error) => write!(formatter, "entropy unavailable: {error}"),
            Self::Resolve(error) => write!(formatter, "HTTPS host resolution failed: {error}"),
            Self::Connect(error) => write!(formatter, "HTTPS connection failed: {error}"),
            Self::Io(error) => write!(formatter, "HTTPS I/O failed: {error}"),
            Self::Deadline => formatter.write_str("HTTPS deadline expired"),
            Self::Tls(error) => write!(formatter, "HTTPS TLS error: {error}"),
            Self::Untrusted => formatter.write_str("HTTPS server certificate is untrusted"),
            Self::HostnameMismatch => {
                formatter.write_str("HTTPS certificate does not cover the host")
            }
            Self::AuthenticationFailed => formatter.write_str("HTTPS server authentication failed"),
            Self::Tls12Required => formatter.write_str("server selected TLS 1.2"),
            Self::Unsupported(what) => write!(formatter, "HTTPS unsupported: {what}"),
            Self::TooLarge => formatter.write_str("HTTPS response exceeds a size cap"),
            Self::InvalidResponse => formatter.write_str("malformed HTTPS response"),
            Self::HttpStatus(status) => write!(formatter, "HTTPS status {status}"),
            Self::Alert(level, description) => {
                write!(
                    formatter,
                    "HTTPS alert level={level} description={description}"
                )
            }
            Self::Proxy(error) => write!(formatter, "HTTPS proxy failed: {error}"),
            Self::Mtls(error) => write!(formatter, "HTTPS mTLS failed: {error}"),
        }
    }
}

impl std::error::Error for HttpsError {
    #[inline]
    fn source(&self) -> Option<&(dyn std::error::Error + 'static)> {
        match self {
            Self::Entropy(error) | Self::Io(error) => Some(error),
            Self::Resolve(error) => Some(error),
            Self::Connect(error) => Some(error),
            Self::Tls(error) => Some(error),
            Self::Proxy(error) => Some(error),
            Self::Mtls(error) => Some(error),
            _ => None,
        }
    }
}

impl From<io::Error> for HttpsError {
    #[inline]
    fn from(error: io::Error) -> Self {
        if matches!(
            error.kind(),
            io::ErrorKind::TimedOut | io::ErrorKind::WouldBlock
        ) {
            Self::Deadline
        } else {
            Self::Io(error)
        }
    }
}

impl From<CoreError> for HttpsError {
    #[inline]
    fn from(error: CoreError) -> Self {
        Self::Tls(error)
    }
}

impl From<ProxyError> for HttpsError {
    #[inline]
    fn from(error: ProxyError) -> Self {
        Self::Proxy(error)
    }
}

impl From<crate::mtls::MtlsError> for HttpsError {
    #[inline]
    fn from(error: crate::mtls::MtlsError) -> Self {
        Self::Mtls(error)
    }
}

impl From<ResolveError> for HttpsError {
    #[inline]
    fn from(error: ResolveError) -> Self {
        Self::Resolve(error)
    }
}

/// Performs one HTTPS exchange and returns the bounded HTTP response body.
///
/// The host is resolved once, pinned, and filtered by the shared address
/// policy. The TLS chain and hostname are verified before the request is sent.
///
/// # Errors
///
/// Returns [`HttpsError`] for entropy, resolution, connection, TLS
/// authentication, deadline, framing, or size failures.
#[inline]
#[must_use = "the result must be handled"]
#[allow(clippy::too_many_arguments)]
pub(crate) fn exchange(
    host: &str,
    port: u16,
    request: &[u8],
    spec: &crate::net::http::RequestSpec<'_>,
    trust_store: &TrustStore,
    proxy: Option<&ProxyConfig>,
    allow_private: bool,
    deadline: Deadline,
    client_auth: Option<&ClientAuth>,
) -> Result<Vec<u8>, HttpsError> {
    if request.is_empty() || request.len() > MAX_REQUEST_BYTES {
        return Err(HttpsError::TooLarge);
    }
    let addresses = resolve_host(host, port, allow_private)?;
    let mut last_error = None;
    for address in addresses {
        if deadline.is_expired() {
            return Err(HttpsError::Deadline);
        }
        let mut stream = match proxy {
            Some(proxy) => match proxy.tunnel(address, deadline) {
                Ok(stream) => stream,
                Err(error) => {
                    last_error = Some(HttpsError::Proxy(error));
                    continue;
                }
            },
            None => match DeadlineStream::connect(address, deadline) {
                Ok(stream) => stream,
                Err(error) => {
                    last_error = Some(HttpsError::Connect(error));
                    continue;
                }
            },
        };
        match run_exchange(&mut stream, host, request, spec, trust_store, client_auth) {
            Ok(response) => return Ok(response),
            Err(HttpsError::Tls12Required | HttpsError::Alert(2, 70)) => {
                let mut fallback = match proxy {
                    Some(proxy) => match proxy.tunnel(address, deadline) {
                        Ok(stream) => stream,
                        Err(error) => {
                            last_error = Some(HttpsError::Proxy(error));
                            continue;
                        }
                    },
                    None => match DeadlineStream::connect(address, deadline) {
                        Ok(stream) => stream,
                        Err(error) => {
                            last_error = Some(HttpsError::Connect(error));
                            continue;
                        }
                    },
                };
                match crate::net::tls12::exchange_with_client_auth(
                    &mut fallback,
                    host,
                    request,
                    spec,
                    trust_store,
                    client_auth,
                ) {
                    Ok(response) => return Ok(response),
                    Err(error) => last_error = Some(error),
                }
            }
            Err(error) => last_error = Some(error),
        }
    }
    last_error.map_or(Err(HttpsError::Deadline), Err)
}

fn run_exchange(
    stream: &mut DeadlineStream,
    host: &str,
    request: &[u8],
    spec: &crate::net::http::RequestSpec<'_>,
    trust_store: &TrustStore,
    client_auth: Option<&ClientAuth>,
) -> Result<Vec<u8>, HttpsError> {
    let mut session =
        tls13_session_alpn_with_client_auth(stream, host, trust_store, HTTPS_ALPN, client_auth)?;
    if session.alpn.as_deref() == Some("h2") {
        return h2::exchange(&mut session, spec);
    }
    session.write_all(request)?;
    match crate::net::http::read_response(&mut session) {
        Ok(body) => Ok(body),
        Err(
            crate::net::http::HttpError::Status(status)
            | crate::net::http::HttpError::Redirect(status),
        ) => Err(HttpsError::HttpStatus(status)),
        Err(_error) => Err(HttpsError::InvalidResponse),
    }
}

const HTTPS_ALPN: &[&[u8]] = &[b"h2", b"http/1.1"];

pub(crate) fn tls13_session<'a>(
    stream: &'a mut DeadlineStream,
    host: &str,
    trust_store: &TrustStore,
) -> Result<Tls13Session<'a>, HttpsError> {
    tls13_session_alpn(stream, host, trust_store, HTTPS_ALPN)
}

pub(crate) fn tls13_session_alpn<'a>(
    stream: &'a mut DeadlineStream,
    host: &str,
    trust_store: &TrustStore,
    alpn: &[&[u8]],
) -> Result<Tls13Session<'a>, HttpsError> {
    tls13_session_alpn_with_client_auth(stream, host, trust_store, alpn, None)
}

pub(crate) fn tls13_session_alpn_with_client_auth<'a>(
    stream: &'a mut DeadlineStream,
    host: &str,
    trust_store: &TrustStore,
    alpn: &[&[u8]],
    client_auth: Option<&ClientAuth>,
) -> Result<Tls13Session<'a>, HttpsError> {
    let mut entropy = Entropy::open().map_err(HttpsError::Entropy)?;
    let random: [u8; 32] = entropy.random_array().map_err(HttpsError::Entropy)?;
    let client_auth_salt: [u8; 64] = entropy.random_array().map_err(HttpsError::Entropy)?;
    let secrets = ClientSecrets {
        x25519: entropy.random_array().map_err(HttpsError::Entropy)?,
        p256: entropy.random_array().map_err(HttpsError::Entropy)?,
        p384: entropy.random_array().map_err(HttpsError::Entropy)?,
        p521: entropy.random_array().map_err(HttpsError::Entropy)?,
    };
    let publics = ClientPublics {
        x25519: x25519(&secrets.x25519, &X25519_BASE_POINT),
        p256: ecdh_public_p256(&secrets.p256)?,
        p384: ecdh_public_p384(&secrets.p384)?,
        p521: ecdh_public_p521(&secrets.p521)?,
    };
    // Common groups are sent up front; P-384/P-521 use HelloRetryRequest.
    let shares = [
        KeyShareInput::new(0x001d, &publics.x25519),
        KeyShareInput::new(0x0017, &publics.p256),
    ];
    let server_name = if host.parse::<IpAddr>().is_ok() {
        None
    } else {
        Some(host)
    };
    let mut hello = [0_u8; 8_192];
    let hello_len = write_tls13_client_hello_alpn(server_name, &random, &shares, alpn, &mut hello)?;
    let hello_bytes = hello.get(..hello_len).ok_or(HttpsError::InvalidResponse)?;
    stream.write_all(hello_bytes)?;
    let handshake_bytes = hello_bytes.get(5..).ok_or(HttpsError::InvalidResponse)?;

    let mut transcript = Transcript::new();
    transcript.update(handshake_bytes);
    let mut handshake_data = vec![0_u8; MAX_HANDSHAKE_BYTES];
    let mut reassembler = HandshakeBuffer::new(&mut handshake_data);
    let mut state = HandshakeState::new(
        secrets,
        publics,
        random,
        server_name.map(str::to_owned),
        alpn.iter().map(|protocol| protocol.to_vec()).collect(),
        client_auth_salt,
    );
    state.run_handshake(stream, &mut reassembler, &mut transcript, host, trust_store)?;
    let application = derive_application_keys(
        state.cipher_suite,
        &state.shared,
        &transcript.hash(state.cipher_suite),
    )?;
    state.send_client_finished(stream, &mut transcript, client_auth)?;
    Ok(Tls13Session {
        stream,
        client: *application.client(),
        server: *application.server(),
        client_sequence: 0,
        server_sequence: 0,
        buffer: Vec::new(),
        eof: false,
        alpn: state.alpn,
    })
}

struct ClientSecrets {
    x25519: [u8; 32],
    p256: [u8; 32],
    p384: [u8; 48],
    p521: [u8; 66],
}

struct ClientPublics {
    x25519: [u8; 32],
    p256: [u8; 65],
    p384: [u8; 97],
    p521: [u8; 133],
}

struct HandshakeState {
    secrets: ClientSecrets,
    publics: ClientPublics,
    client_random: [u8; 32],
    server_name: Option<String>,
    alpn_protocols: Vec<Vec<u8>>,
    hrr_seen: bool,
    shared: Vec<u8>,
    keys: Option<HandshakeKeys>,
    cipher_suite: u16,
    server_sequence: u64,
    client_sequence: u64,
    certificates: Vec<Vec<u8>>,
    certificates_verified: bool,
    certificate_verify_valid: bool,
    alpn: Option<String>,
    client_auth_request: Option<(Vec<u8>, Vec<u16>)>,
    client_auth_salt: [u8; 64],
}

impl HandshakeState {
    const fn new(
        secrets: ClientSecrets,
        publics: ClientPublics,
        client_random: [u8; 32],
        server_name: Option<String>,
        alpn_protocols: Vec<Vec<u8>>,
        client_auth_salt: [u8; 64],
    ) -> Self {
        Self {
            secrets,
            publics,
            client_random,
            server_name,
            alpn_protocols,
            hrr_seen: false,
            shared: Vec::new(),
            keys: None,
            cipher_suite: 0,
            server_sequence: 0,
            client_sequence: 0,
            certificates: Vec::new(),
            certificates_verified: false,
            certificate_verify_valid: false,
            alpn: None,
            client_auth_request: None,
            client_auth_salt,
        }
    }

    #[allow(clippy::too_many_lines)] // One linear handshake state machine.
    fn run_handshake(
        &mut self,
        stream: &mut DeadlineStream,
        reassembler: &mut HandshakeBuffer<'_>,
        transcript: &mut Transcript,
        host: &str,
        trust_store: &TrustStore,
    ) -> Result<(), HttpsError> {
        let mut total = 0_usize;
        let mut records = 0_usize;
        let mut handshakes = 0_usize;
        let mut finished = false;

        while !finished {
            if records >= MAX_RECORDS {
                return Err(HttpsError::TooLarge);
            }
            let Some(record_bytes) = read_record(stream, &mut total)? else {
                return Err(HttpsError::InvalidResponse);
            };
            records = records.saturating_add(1);
            let record = parse_record(&record_bytes)?;

            match record.content_type() {
                ContentType::Handshake if self.keys.is_none() => {
                    reassembler.push_record(record)?;
                }
                ContentType::Handshake => {
                    return Err(HttpsError::Unsupported(
                        "plaintext handshake after key derivation",
                    ));
                }
                ContentType::ApplicationData => {
                    let keys = self.keys.as_ref().ok_or(HttpsError::Unsupported(
                        "encrypted record before key derivation",
                    ))?;
                    let plaintext = decrypt_record_bytes(
                        keys.server(),
                        self.server_sequence,
                        &record_bytes,
                        &record,
                    )?;
                    self.server_sequence = self.server_sequence.saturating_add(1);
                    let (inner, content) = split_inner_plaintext(&plaintext)
                        .map_err(|_error| HttpsError::InvalidResponse)?;
                    match ContentType::from_u8(inner) {
                        Some(ContentType::Handshake) => reassembler.push_bytes(content)?,
                        Some(ContentType::Alert) => return Err(parse_alert_error(content)),
                        _ => continue,
                    }
                }
                ContentType::Alert => return Err(parse_alert_error(record.payload())),
                _ => continue,
            }

            while let Some(raw) = reassembler.message_bytes()? {
                if handshakes >= MAX_HANDSHAKES {
                    return Err(HttpsError::TooLarge);
                }
                handshakes = handshakes.saturating_add(1);
                let raw_length = raw.len();
                let mut reader = Reader::new(raw);
                let handshake = Handshake::read(&mut reader, MAX_HANDSHAKE_BYTES)?;
                finished =
                    self.process_handshake(stream, handshake, raw, transcript, host, trust_store)?;
                reassembler.consume(raw_length)?;
            }
        }
        Ok(())
    }

    #[allow(clippy::too_many_lines)] // One linear handshake message dispatch.
    fn process_handshake(
        &mut self,
        stream: &mut DeadlineStream,
        handshake: Handshake<'_>,
        raw: &[u8],
        transcript: &mut Transcript,
        host: &str,
        trust_store: &TrustStore,
    ) -> Result<bool, HttpsError> {
        match handshake.message_type() {
            HandshakeType::ServerHello => {
                if self.keys.is_some() {
                    return Err(HttpsError::Unsupported("duplicate ServerHello"));
                }
                let hello = ServerHello::from_handshake(handshake)?;
                if hello.is_hello_retry_request() {
                    if self.hrr_seen {
                        return Err(HttpsError::Unsupported("duplicate HelloRetryRequest"));
                    }
                    self.hrr_seen = true;
                    let group = hello
                        .key_share()
                        .ok_or(HttpsError::Unsupported("HRR without selected group"))?
                        .group();
                    let share = match group {
                        0x001d => KeyShareInput::new(group, &self.publics.x25519),
                        0x0017 => KeyShareInput::new(group, &self.publics.p256),
                        0x0018 => KeyShareInput::new(group, &self.publics.p384),
                        0x0019 => KeyShareInput::new(group, &self.publics.p521),
                        _ => return Err(HttpsError::Unsupported("HRR selected group")),
                    };
                    let mut hello_buffer = [0_u8; 8_192];
                    let protocols: Vec<&[u8]> =
                        self.alpn_protocols.iter().map(Vec::as_slice).collect();
                    let hello_length = write_tls13_client_hello_hrr_alpn(
                        self.server_name.as_deref(),
                        &self.client_random,
                        &[share],
                        hello.cookie(),
                        &protocols,
                        &mut hello_buffer,
                    )?;
                    let hello_bytes = hello_buffer
                        .get(..hello_length)
                        .ok_or(HttpsError::InvalidResponse)?;
                    stream.write_all(hello_bytes)?;
                    let handshake_bytes =
                        hello_bytes.get(5..).ok_or(HttpsError::InvalidResponse)?;
                    let hash = transcript.hash(hello.cipher_suite());
                    let mut message_hash = Vec::with_capacity(hash.len().saturating_add(4));
                    message_hash.push(254);
                    let length = u32::try_from(hash.len())
                        .map_err(|_error| HttpsError::TooLarge)?
                        .to_be_bytes();
                    if let Some(tail) = length.get(1..) {
                        message_hash.extend_from_slice(tail);
                    }
                    message_hash.extend_from_slice(&hash);
                    *transcript = Transcript::new();
                    transcript.update(&message_hash);
                    transcript.update(raw);
                    transcript.update(handshake_bytes);
                } else {
                    transcript.update(raw);
                    self.select_parameters(&hello, transcript)?;
                }
            }
            HandshakeType::EncryptedExtensions => {
                transcript.update(raw);
                self.alpn =
                    parse_alpn(handshake.body()).map_err(|_error| HttpsError::InvalidResponse)?;
                if self.alpn.as_ref().is_some_and(|value| {
                    !self
                        .alpn_protocols
                        .iter()
                        .any(|protocol| protocol.as_slice() == value.as_bytes())
                }) {
                    return Err(HttpsError::Unsupported("unsupported ALPN protocol"));
                }
            }
            HandshakeType::CertificateRequest => {
                transcript.update(raw);
                if self.client_auth_request.is_some() {
                    return Err(HttpsError::Unsupported("duplicate CertificateRequest"));
                }
                let request = Tls13CertificateRequest::parse(handshake.body())?;
                let mut schemes = Vec::new();
                for chunk in request.signature_values().chunks_exact(2) {
                    if let [high, low] = chunk {
                        schemes.push(u16::from_be_bytes([*high, *low]));
                    }
                }
                self.client_auth_request = Some((request.context().to_vec(), schemes));
            }
            HandshakeType::Certificate => {
                transcript.update(raw);
                self.certificates = parse_certificate_chain(handshake.body())?;
                self.verify_chain(host, trust_store)?;
                self.certificates_verified = true;
            }
            HandshakeType::CertificateVerify => {
                self.verify_certificate_verify(handshake.body(), transcript)?;
                self.certificate_verify_valid = true;
                transcript.update(raw);
            }
            HandshakeType::Finished => {
                if !self.certificates_verified || !self.certificate_verify_valid {
                    return Err(HttpsError::AuthenticationFailed);
                }
                let keys = self.keys.as_ref().ok_or(HttpsError::InvalidResponse)?;
                if !verify_finished(
                    keys.server_finished(),
                    &transcript.hash(self.cipher_suite),
                    handshake.body(),
                ) {
                    return Err(HttpsError::AuthenticationFailed);
                }
                transcript.update(raw);
                return Ok(true);
            }
            _ => transcript.update(raw),
        }
        Ok(false)
    }

    fn select_parameters(
        &mut self,
        hello: &ServerHello<'_>,
        transcript: &Transcript,
    ) -> Result<(), HttpsError> {
        if hello.is_hello_retry_request() {
            return Err(HttpsError::Unsupported("HelloRetryRequest"));
        }
        if !hello.selected_version().is_tls_1_3() {
            return Err(HttpsError::Tls12Required);
        }
        if !matches!(
            hello.cipher_suite(),
            CIPHER_AES_128_GCM_SHA256 | CIPHER_AES_256_GCM_SHA384 | CIPHER_CHACHA20_POLY1305_SHA256
        ) {
            return Err(HttpsError::Unsupported("unsupported cipher suite"));
        }
        let share = hello
            .key_share()
            .ok_or(HttpsError::Unsupported("missing key share"))?;
        let peer = share.key_exchange();
        self.shared = match share.group() {
            0x001d => {
                let peer: [u8; 32] = peer
                    .try_into()
                    .map_err(|_error| HttpsError::Unsupported("invalid X25519 share"))?;
                x25519(&self.secrets.x25519, &peer).to_vec()
            }
            0x0017 => ecdh_shared_p256(&self.secrets.p256, peer)
                .map_err(|_error| HttpsError::Unsupported("invalid P-256 share"))?
                .to_vec(),
            0x0018 => ecdh_shared_p384(&self.secrets.p384, peer)
                .map_err(|_error| HttpsError::Unsupported("invalid P-384 share"))?
                .to_vec(),
            0x0019 => ecdh_shared_p521(&self.secrets.p521, peer)
                .map_err(|_error| HttpsError::Unsupported("invalid P-521 share"))?
                .to_vec(),
            _ => return Err(HttpsError::Unsupported("unsupported key share group")),
        };
        self.cipher_suite = hello.cipher_suite();
        let hash = transcript.hash(self.cipher_suite);
        self.keys = Some(derive_handshake_keys(
            self.cipher_suite,
            &self.shared,
            &hash,
        )?);
        Ok(())
    }

    fn verify_chain(&self, host: &str, trust_store: &TrustStore) -> Result<(), HttpsError> {
        verify_peer_certificates(&self.certificates, host, trust_store)
    }
    fn verify_certificate_verify(
        &self,
        body: &[u8],
        transcript: &Transcript,
    ) -> Result<(), HttpsError> {
        let mut reader = Reader::new(body);
        let scheme = reader.read_u16_be()?;
        let length = usize::from(reader.read_u16_be()?);
        let signature = reader.read_bytes(length)?;
        if !reader.is_empty() || !tls13_scheme_supported(scheme) {
            return Err(HttpsError::Unsupported("unsupported CertificateVerify"));
        }
        let leaf_der = self.certificates.first().ok_or(HttpsError::Untrusted)?;
        let leaf = Certificate::parse(leaf_der)?;
        let hash = transcript.hash(self.cipher_suite);
        let mut signed = Vec::new();
        signed.extend_from_slice(&[0x20_u8; 64]);
        signed.extend_from_slice(SERVER_CERTIFICATE_VERIFY_CONTEXT);
        signed.push(0);
        signed.extend_from_slice(&hash);
        if verify_tls13_signature(
            scheme,
            &signed,
            signature,
            &leaf.tbs().subject_public_key_info(),
        ) != Some(true)
        {
            return Err(HttpsError::AuthenticationFailed);
        }
        Ok(())
    }

    fn send_client_finished(
        &mut self,
        stream: &mut DeadlineStream,
        transcript: &mut Transcript,
        client_auth: Option<&ClientAuth>,
    ) -> Result<(), HttpsError> {
        let keys = self.keys.as_ref().ok_or(HttpsError::InvalidResponse)?;
        if let (Some((context, schemes)), Some(auth)) =
            (self.client_auth_request.as_ref(), client_auth)
        {
            let scheme = auth.select_scheme(schemes).ok_or(HttpsError::Unsupported(
                "no supported mTLS signature scheme",
            ))?;
            let chain: Vec<&[u8]> = auth.certificates().iter().map(Vec::as_slice).collect();
            let mut certificate = std::vec![0_u8; MAX_TLS_RECORD_PAYLOAD];
            let certificate_length = write_client_certificate(context, &chain, &mut certificate)?;
            send_handshake(
                stream,
                keys.client(),
                &mut self.client_sequence,
                11,
                certificate
                    .get(..certificate_length)
                    .ok_or(HttpsError::InvalidResponse)?,
                transcript,
            )?;

            let hash = transcript.hash(self.cipher_suite);
            let mut signature = std::vec![0_u8; auth.signature_size(scheme)];
            let salt_length = match scheme {
                0x0804 => 32_usize,
                0x0805 => 48_usize,
                0x0806 => 64_usize,
                _ => 0_usize,
            };
            let salt = self
                .client_auth_salt
                .get(..salt_length)
                .ok_or(HttpsError::InvalidResponse)?;
            let signature_length = auth.sign_tls13(scheme, &hash, salt, &mut signature)?;
            let mut verify = std::vec![0_u8; 2_048];
            let verify_length = write_client_certificate_verify(
                scheme,
                signature
                    .get(..signature_length)
                    .ok_or(HttpsError::InvalidResponse)?,
                &mut verify,
            )?;
            send_handshake(
                stream,
                keys.client(),
                &mut self.client_sequence,
                15,
                verify
                    .get(..verify_length)
                    .ok_or(HttpsError::InvalidResponse)?,
                transcript,
            )?;
        }
        let hash = transcript.hash(self.cipher_suite);
        let verify_data = if hash.len() == 32 {
            hmac_sha256(keys.client_finished(), &hash).to_vec()
        } else if hash.len() == 48 {
            hmac_sha384(keys.client_finished(), &hash).to_vec()
        } else {
            return Err(HttpsError::InvalidResponse);
        };
        let length = u8::try_from(verify_data.len()).map_err(|_error| HttpsError::TooLarge)?;
        let mut finished = Vec::with_capacity(verify_data.len().saturating_add(4));
        finished.push(20);
        finished.extend_from_slice(&[0, 0, length]);
        finished.extend_from_slice(&verify_data);
        send_inner(
            stream,
            keys.client(),
            &mut self.client_sequence,
            22,
            &finished,
        )
    }
}

fn send_handshake(
    stream: &mut DeadlineStream,
    keys: &TrafficKeys,
    sequence: &mut u64,
    message_type: u8,
    body: &[u8],
    transcript: &mut Transcript,
) -> Result<(), HttpsError> {
    let length = u32::try_from(body.len()).map_err(|_error| HttpsError::TooLarge)?;
    let length_bytes = length.to_be_bytes();
    let mut message = Vec::with_capacity(body.len().saturating_add(4));
    message.push(message_type);
    message.extend_from_slice(length_bytes.get(1..).ok_or(HttpsError::InvalidResponse)?);
    message.extend_from_slice(body);
    send_inner(stream, keys, sequence, 22, &message)?;
    transcript.update(&message);
    Ok(())
}

pub(crate) fn send_inner(
    stream: &mut DeadlineStream,
    keys: &TrafficKeys,
    sequence: &mut u64,
    inner_type: u8,
    content: &[u8],
) -> Result<(), HttpsError> {
    let plaintext_length = content.len().saturating_add(1);
    let record_length = plaintext_length
        .checked_add(16)
        .ok_or(HttpsError::TooLarge)?;
    if record_length > MAX_TLS_RECORD_PAYLOAD {
        return Err(HttpsError::TooLarge);
    }
    let record_length = u16::try_from(record_length).map_err(|_error| HttpsError::TooLarge)?;
    let length_bytes = record_length.to_be_bytes();
    let header = [
        23,
        3,
        3,
        *length_bytes.first().ok_or(HttpsError::InvalidResponse)?,
        *length_bytes.get(1).ok_or(HttpsError::InvalidResponse)?,
    ];
    let mut plaintext = Vec::with_capacity(plaintext_length);
    plaintext.extend_from_slice(content);
    plaintext.push(inner_type);
    let mut ciphertext = vec![0_u8; usize::from(record_length)];
    encrypt_record(keys, *sequence, &header, &plaintext, &mut ciphertext)?;
    *sequence = sequence.saturating_add(1);
    stream.write_all(&header)?;
    stream.write_all(&ciphertext)?;
    Ok(())
}

fn parse_certificate_chain(body: &[u8]) -> Result<Vec<Vec<u8>>, HttpsError> {
    let mut message = Tls13CertificateMessage::parse(body)?;
    let mut certificates = Vec::new();
    while let Some((der, _extensions)) = message.next_entry()? {
        certificates.push(der.to_vec());
    }
    Ok(certificates)
}

pub(crate) fn hostname_matches(host: &str, leaf: &CertificateSummary) -> bool {
    if let Ok(address) = host.parse::<IpAddr>() {
        let expected = match address {
            IpAddr::V4(address) => address.octets().to_vec(),
            IpAddr::V6(address) => address.octets().to_vec(),
        };
        return leaf.san_ip().iter().any(|candidate| candidate == &expected);
    }
    if leaf.san_present() {
        return leaf
            .san_dns()
            .iter()
            .any(|name| dns_name_matches(name, host));
    }
    leaf.subject_cn()
        .is_some_and(|name| dns_name_matches(name, host))
}

pub(crate) fn read_record<S: Read>(
    stream: &mut S,
    total: &mut usize,
) -> Result<Option<Vec<u8>>, HttpsError> {
    let mut first = [0_u8; 1];
    if stream.read(&mut first)? == 0 {
        return Ok(None);
    }
    let mut header = [0_u8; 5];
    let first_slot = header.first_mut().ok_or(HttpsError::InvalidResponse)?;
    *first_slot = first.first().copied().ok_or(HttpsError::InvalidResponse)?;
    stream.read_exact(header.get_mut(1..).ok_or(HttpsError::InvalidResponse)?)?;

    let mut reader = Reader::new(&header);
    let _content_type = reader.read_u8()?;
    let _version = reader.read_u16_be()?;
    let length = usize::from(reader.read_u16_be()?);
    if length > MAX_TLS_RECORD_PAYLOAD {
        return Err(HttpsError::TooLarge);
    }
    *total = total.saturating_add(length.saturating_add(5));
    if *total > MAX_TLS_BYTES {
        return Err(HttpsError::TooLarge);
    }
    let mut payload = vec![0_u8; length];
    stream.read_exact(&mut payload)?;
    let mut record = Vec::with_capacity(length.saturating_add(5));
    record.extend_from_slice(&header);
    record.extend_from_slice(&payload);
    Ok(Some(record))
}

pub(crate) fn parse_record(bytes: &[u8]) -> Result<Record<'_>, HttpsError> {
    let mut reader = Reader::new(bytes);
    Ok(Record::read(&mut reader, MAX_TLS_RECORD_PAYLOAD)?)
}

pub(crate) fn decrypt_record_bytes(
    keys: &TrafficKeys,
    sequence: u64,
    record_bytes: &[u8],
    record: &Record<'_>,
) -> Result<Vec<u8>, HttpsError> {
    let header: [u8; 5] = record_bytes
        .get(..5)
        .and_then(|bytes| bytes.try_into().ok())
        .ok_or(HttpsError::InvalidResponse)?;
    let ciphertext = record.payload();
    let plaintext_length = ciphertext
        .len()
        .checked_sub(16)
        .ok_or(HttpsError::InvalidResponse)?;
    let mut plaintext = vec![0_u8; plaintext_length];
    decrypt_record(keys, sequence, &header, ciphertext, &mut plaintext)?;
    Ok(plaintext)
}

fn parse_alert(payload: &[u8]) -> (u8, u8) {
    (
        payload.first().copied().unwrap_or(2),
        payload.get(1).copied().unwrap_or(0),
    )
}

fn parse_alert_error(payload: &[u8]) -> HttpsError {
    let (level, description) = parse_alert(payload);
    HttpsError::Alert(level, description)
}

pub(crate) fn verify_peer_certificates(
    certificates: &[Vec<u8>],
    host: &str,
    trust_store: &TrustStore,
) -> Result<(), HttpsError> {
    if certificates.is_empty() {
        return Err(HttpsError::Untrusted);
    }
    let mut summaries = Vec::with_capacity(certificates.len());
    for der in certificates {
        summaries
            .push(CertificateSummary::from_der(der).map_err(|_error| HttpsError::InvalidResponse)?);
    }
    let now = current_unix_seconds();
    let certificate_bytes: Vec<Vec<u8>> = certificates.to_vec();
    if crate::path::validate_paths(&certificate_bytes, &[], trust_store, now, &[]).is_empty() {
        return Err(HttpsError::Untrusted);
    }
    let leaf = summaries.first().ok_or(HttpsError::Untrusted)?;
    if leaf
        .extended_key_usage()
        .is_some_and(|usage| !usage.server_auth() && !usage.any())
    {
        return Err(HttpsError::Untrusted);
    }
    if !hostname_matches(host, leaf) {
        return Err(HttpsError::HostnameMismatch);
    }
    Ok(())
}

fn current_unix_seconds() -> i64 {
    SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .map_or(0, |duration| {
            i64::try_from(duration.as_secs()).unwrap_or(i64::MAX)
        })
}

#[derive(Debug, Clone)]
struct Transcript {
    sha256: Sha256,
    sha384: Sha384,
}

impl Transcript {
    const fn new() -> Self {
        Self {
            sha256: Sha256::new(),
            sha384: Sha384::new(),
        }
    }

    fn update(&mut self, data: &[u8]) {
        self.sha256.update(data);
        self.sha384.update(data);
    }

    fn hash(&self, cipher_suite: u16) -> Vec<u8> {
        if cipher_suite == CIPHER_AES_256_GCM_SHA384 {
            self.sha384.clone().finalize().to_vec()
        } else {
            self.sha256.clone().finalize().to_vec()
        }
    }
}

pub(crate) struct Tls13Session<'a> {
    stream: &'a mut DeadlineStream,
    client: TrafficKeys,
    server: TrafficKeys,
    client_sequence: u64,
    server_sequence: u64,
    buffer: Vec<u8>,
    eof: bool,
    alpn: Option<String>,
}

impl Tls13Session<'_> {
    fn receive_inner(&mut self) -> Result<Option<Vec<u8>>, HttpsError> {
        let mut total = 0_usize;
        loop {
            let Some(record_bytes) = read_record(self.stream, &mut total)? else {
                return Ok(None);
            };
            let record = parse_record(&record_bytes)?;
            match record.content_type() {
                ContentType::ApplicationData => {
                    let plaintext = decrypt_record_bytes(
                        &self.server,
                        self.server_sequence,
                        &record_bytes,
                        &record,
                    )?;
                    self.server_sequence = self.server_sequence.saturating_add(1);
                    let (inner, content) = split_inner_plaintext(&plaintext)
                        .map_err(|_error| HttpsError::InvalidResponse)?;
                    match ContentType::from_u8(inner) {
                        Some(ContentType::ApplicationData) => return Ok(Some(content.to_vec())),
                        Some(ContentType::Alert) => {
                            let (level, description) = parse_alert(content);
                            if description == 0 {
                                return Ok(None);
                            }
                            return Err(HttpsError::Alert(level, description));
                        }
                        _ => {}
                    }
                }
                ContentType::Alert => {
                    let (level, description) = parse_alert(record.payload());
                    if description == 0 {
                        return Ok(None);
                    }
                    return Err(HttpsError::Alert(level, description));
                }
                _ => {}
            }
        }
    }
}

impl std::io::Read for Tls13Session<'_> {
    fn read(&mut self, output: &mut [u8]) -> std::io::Result<usize> {
        if self.buffer.is_empty() && !self.eof {
            match self.receive_inner() {
                Ok(Some(data)) => self.buffer = data,
                Ok(None) | Err(HttpsError::Alert(_, _)) => self.eof = true,
                Err(error) => {
                    return Err(std::io::Error::new(
                        std::io::ErrorKind::InvalidData,
                        error.to_string(),
                    ));
                }
            }
        }
        if self.buffer.is_empty() {
            return Ok(0);
        }
        let take = output.len().min(self.buffer.len());
        if let (Some(target), Some(source)) = (output.get_mut(..take), self.buffer.get(..take)) {
            target.copy_from_slice(source);
        }
        self.buffer.drain(..take);
        Ok(take)
    }
}

impl std::io::Write for Tls13Session<'_> {
    fn write(&mut self, input: &[u8]) -> std::io::Result<usize> {
        let chunk_size = MAX_TLS_RECORD_PAYLOAD.saturating_sub(32);
        for chunk in input.chunks(chunk_size) {
            send_inner(
                self.stream,
                &self.client,
                &mut self.client_sequence,
                23,
                chunk,
            )
            .map_err(|error| {
                std::io::Error::new(std::io::ErrorKind::InvalidData, error.to_string())
            })?;
        }
        Ok(input.len())
    }

    fn flush(&mut self) -> std::io::Result<()> {
        self.stream.flush()
    }
}

impl H2Io for Tls13Session<'_> {
    fn send(&mut self, data: &[u8]) -> Result<(), HttpsError> {
        self.write_all(data)?;
        Ok(())
    }

    fn receive(&mut self) -> Result<Option<Vec<u8>>, HttpsError> {
        self.receive_inner()
    }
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

    use super::hostname_matches;
    use crate::probe::CertificateSummary;

    #[test]
    fn matches_dns_and_rejects_other_hosts() {
        let leaf = CertificateSummary::from_der(include_bytes!("../../tests/fixtures/leaf.der"))
            .expect("leaf");
        assert!(hostname_matches("fixture.example", &leaf));
        assert!(hostname_matches("FIXTURE.EXAMPLE", &leaf));
        assert!(!hostname_matches("other.example", &leaf));
        assert!(!hostname_matches("127.0.0.1", &leaf));
    }
}
