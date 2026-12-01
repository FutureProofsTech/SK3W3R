//! Minimal TLS 1.2 client for HTTPS artifact fetches.
//!
//! Supports X25519, P-256, P-384, and P-521 ECDHE with AES-128/256-GCM and
//! ChaCha20-Poly1305, extended master secret, HTTP/1.1/HTTP/2 ALPN, and full
//! certificate/hostname verification.

use std::io::{Read, Write};
use std::net::IpAddr;

use sk3w3r_core::bytes::Reader;
use sk3w3r_core::crypto::cbc;
use sk3w3r_core::crypto::chacha20poly1305;
use sk3w3r_core::crypto::dh::{MAX_DH_BYTES, dh_public, dh_shared};
use sk3w3r_core::crypto::ecdsa::{
    ecdh_public_p256, ecdh_public_p384, ecdh_public_p521, ecdh_shared_p256, ecdh_shared_p384,
    ecdh_shared_p521,
};
use sk3w3r_core::crypto::gcm;
use sk3w3r_core::crypto::hmac::{hmac_sha256, hmac_sha384};
use sk3w3r_core::crypto::sha256::Sha256;
use sk3w3r_core::crypto::sha512::Sha384;
use sk3w3r_core::crypto::x25519::x25519;
use sk3w3r_core::limits::{MAX_HANDSHAKE_BYTES, MAX_TLS_RECORD_PAYLOAD};
use sk3w3r_core::wire::tls::certificate::CertificateMessage;
use sk3w3r_core::wire::tls::certificate_request::Tls12CertificateRequest;
use sk3w3r_core::wire::tls::handshake::{Handshake, HandshakeType};
use sk3w3r_core::wire::tls::reassembly::HandshakeBuffer;
use sk3w3r_core::wire::tls::server_key_exchange::{
    KeyExchangeParams, ServerKeyExchange as TlsServerKeyExchange,
};
use sk3w3r_core::x509::cert::Certificate;

use crate::entropy::Entropy;
use crate::mtls::ClientAuth;
use crate::net::h2::{self, H2Io};
use crate::net::https::{HttpsError, parse_record, read_record, verify_peer_certificates};
use crate::net::stream::DeadlineStream;
use crate::pki::verify_tls13_signature;
use crate::probe::X25519_BASE_POINT;

const VERSION_TLS12: u16 = 0x0303;
const MAX_RECORDS: usize = 256;
const MAX_HANDSHAKES: usize = 64;
const MAX_REQUEST_BYTES: usize = 64 * 1024;

const CIPHER_ECDHE_RSA_AES_128_GCM_SHA256: u16 = 0xc02f;
const CIPHER_ECDHE_RSA_AES_256_GCM_SHA384: u16 = 0xc030;
const CIPHER_ECDHE_ECDSA_AES_128_GCM_SHA256: u16 = 0xc02b;
const CIPHER_ECDHE_ECDSA_AES_256_GCM_SHA384: u16 = 0xc02c;
const CIPHER_ECDHE_RSA_CHACHA20_POLY1305_SHA256: u16 = 0xcca8;
const CIPHER_ECDHE_ECDSA_CHACHA20_POLY1305_SHA256: u16 = 0xcca9;
const CIPHER_DHE_RSA_AES_128_GCM_SHA256: u16 = 0x009e;
const CIPHER_DHE_RSA_AES_256_GCM_SHA384: u16 = 0x009f;
const CIPHER_DHE_RSA_CHACHA20_POLY1305_SHA256: u16 = 0xccaa;
const CIPHER_ECDHE_ECDSA_AES_128_CBC_SHA256: u16 = 0xc023;
const CIPHER_ECDHE_ECDSA_AES_256_CBC_SHA384: u16 = 0xc024;
const CIPHER_ECDHE_RSA_AES_128_CBC_SHA256: u16 = 0xc027;
const CIPHER_ECDHE_RSA_AES_256_CBC_SHA384: u16 = 0xc028;
const CIPHER_DHE_RSA_AES_128_CBC_SHA256: u16 = 0x0067;
const CIPHER_DHE_RSA_AES_256_CBC_SHA256: u16 = 0x006b;

const CIPHERS: [u16; 15] = [
    CIPHER_ECDHE_ECDSA_AES_128_GCM_SHA256,
    CIPHER_ECDHE_RSA_AES_128_GCM_SHA256,
    CIPHER_ECDHE_ECDSA_AES_256_GCM_SHA384,
    CIPHER_ECDHE_RSA_AES_256_GCM_SHA384,
    CIPHER_ECDHE_ECDSA_CHACHA20_POLY1305_SHA256,
    CIPHER_ECDHE_RSA_CHACHA20_POLY1305_SHA256,
    CIPHER_DHE_RSA_AES_128_GCM_SHA256,
    CIPHER_DHE_RSA_AES_256_GCM_SHA384,
    CIPHER_DHE_RSA_CHACHA20_POLY1305_SHA256,
    CIPHER_ECDHE_ECDSA_AES_128_CBC_SHA256,
    CIPHER_ECDHE_RSA_AES_128_CBC_SHA256,
    CIPHER_ECDHE_ECDSA_AES_256_CBC_SHA384,
    CIPHER_ECDHE_RSA_AES_256_CBC_SHA384,
    CIPHER_DHE_RSA_AES_128_CBC_SHA256,
    CIPHER_DHE_RSA_AES_256_CBC_SHA256,
];

const SIGNATURE_SCHEMES: [u16; 10] = [
    0x0401, 0x0501, 0x0601, 0x0403, 0x0503, 0x0603, 0x0804, 0x0805, 0x0806, 0x0807,
];

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(crate) enum EcdhCurve {
    X25519,
    P256,
    P384,
    P521,
}

impl EcdhCurve {
    pub(crate) const fn from_code(code: u16) -> Option<Self> {
        match code {
            0x001d => Some(Self::X25519),
            0x0017 => Some(Self::P256),
            0x0018 => Some(Self::P384),
            0x0019 => Some(Self::P521),
            _ => None,
        }
    }

    pub(crate) const fn public_len(self) -> usize {
        match self {
            Self::X25519 => 32,
            Self::P256 => 65,
            Self::P384 => 97,
            Self::P521 => 133,
        }
    }

    const fn secret_len(self) -> usize {
        match self {
            Self::X25519 | Self::P256 => 32,
            Self::P384 => 48,
            Self::P521 => 66,
        }
    }
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(crate) enum HashKind {
    Sha256,
    Sha384,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(crate) enum AeadKind {
    Aes128Gcm,
    Aes256Gcm,
    ChaCha20Poly1305,
    Aes128Cbc,
    Aes256Cbc,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(crate) enum KexKind {
    Ecdhe,
    Dhe,
}

#[derive(Debug, Clone, Copy)]
pub(crate) struct CipherInfo {
    pub(crate) hash: HashKind,
    pub(crate) aead: AeadKind,
    pub(crate) kex: KexKind,
    pub(crate) key_len: usize,
    pub(crate) iv_len: usize,
    pub(crate) mac_len: usize,
}

pub(crate) const fn cipher_info(suite: u16) -> Option<CipherInfo> {
    match suite {
        CIPHER_ECDHE_RSA_AES_128_GCM_SHA256 | CIPHER_ECDHE_ECDSA_AES_128_GCM_SHA256 => {
            Some(CipherInfo {
                hash: HashKind::Sha256,
                aead: AeadKind::Aes128Gcm,
                kex: KexKind::Ecdhe,
                key_len: 16,
                iv_len: 4,
                mac_len: 0,
            })
        }
        CIPHER_ECDHE_RSA_AES_256_GCM_SHA384 | CIPHER_ECDHE_ECDSA_AES_256_GCM_SHA384 => {
            Some(CipherInfo {
                hash: HashKind::Sha384,
                aead: AeadKind::Aes256Gcm,
                kex: KexKind::Ecdhe,
                key_len: 32,
                iv_len: 4,
                mac_len: 0,
            })
        }
        CIPHER_ECDHE_RSA_CHACHA20_POLY1305_SHA256 | CIPHER_ECDHE_ECDSA_CHACHA20_POLY1305_SHA256 => {
            Some(CipherInfo {
                hash: HashKind::Sha256,
                aead: AeadKind::ChaCha20Poly1305,
                kex: KexKind::Ecdhe,
                key_len: 32,
                iv_len: 12,
                mac_len: 0,
            })
        }
        CIPHER_DHE_RSA_AES_128_GCM_SHA256 => Some(CipherInfo {
            hash: HashKind::Sha256,
            aead: AeadKind::Aes128Gcm,
            kex: KexKind::Dhe,
            key_len: 16,
            iv_len: 4,
            mac_len: 0,
        }),
        CIPHER_DHE_RSA_AES_256_GCM_SHA384 => Some(CipherInfo {
            hash: HashKind::Sha384,
            aead: AeadKind::Aes256Gcm,
            kex: KexKind::Dhe,
            key_len: 32,
            iv_len: 4,
            mac_len: 0,
        }),
        CIPHER_DHE_RSA_CHACHA20_POLY1305_SHA256 => Some(CipherInfo {
            hash: HashKind::Sha256,
            aead: AeadKind::ChaCha20Poly1305,
            kex: KexKind::Dhe,
            key_len: 32,
            iv_len: 12,
            mac_len: 0,
        }),
        CIPHER_ECDHE_ECDSA_AES_128_CBC_SHA256
        | CIPHER_ECDHE_RSA_AES_128_CBC_SHA256
        | CIPHER_DHE_RSA_AES_128_CBC_SHA256 => Some(CipherInfo {
            hash: HashKind::Sha256,
            aead: AeadKind::Aes128Cbc,
            kex: if suite == CIPHER_DHE_RSA_AES_128_CBC_SHA256 {
                KexKind::Dhe
            } else {
                KexKind::Ecdhe
            },
            key_len: 16,
            iv_len: 0,
            mac_len: 32,
        }),
        CIPHER_ECDHE_ECDSA_AES_256_CBC_SHA384 | CIPHER_ECDHE_RSA_AES_256_CBC_SHA384 => {
            Some(CipherInfo {
                hash: HashKind::Sha384,
                aead: AeadKind::Aes256Cbc,
                kex: KexKind::Ecdhe,
                key_len: 32,
                iv_len: 0,
                mac_len: 48,
            })
        }
        CIPHER_DHE_RSA_AES_256_CBC_SHA256 => Some(CipherInfo {
            hash: HashKind::Sha256,
            aead: AeadKind::Aes256Cbc,
            kex: KexKind::Dhe,
            key_len: 32,
            iv_len: 0,
            mac_len: 32,
        }),
        _ => None,
    }
}

#[derive(Debug, Clone, Copy)]
pub(crate) struct AeadKey {
    key: [u8; 32],
    mac: [u8; 48],
    mac_len: usize,
    mac_hash: HashKind,
    iv: [u8; 12],
    iv_len: usize,
    aead: AeadKind,
}

#[derive(Debug, Clone, Copy)]
pub(crate) struct RecordKeys {
    pub(crate) client: AeadKey,
    pub(crate) server: AeadKey,
}

/// Establishes one TLS 1.2 session and returns an encrypted byte stream.
#[allow(clippy::too_many_lines)] // One linear handshake state machine.
const HTTPS_ALPN: &[&[u8]] = &[b"h2", b"http/1.1"];

pub(crate) fn tls12_session<'a>(
    stream: &'a mut DeadlineStream,
    host: &str,
    trust_store: &crate::pki::TrustStore,
) -> Result<Tls12Session<'a, DeadlineStream>, HttpsError> {
    tls12_session_alpn(stream, host, trust_store, HTTPS_ALPN)
}

pub(crate) fn tls12_session_alpn<'a>(
    stream: &'a mut DeadlineStream,
    host: &str,
    trust_store: &crate::pki::TrustStore,
    alpn: &[&[u8]],
) -> Result<Tls12Session<'a, DeadlineStream>, HttpsError> {
    tls12_session_alpn_with_client_auth(stream, host, trust_store, alpn, None)
}

#[allow(clippy::too_many_lines)] // One linear handshake state machine.
pub(crate) fn tls12_session_alpn_with_client_auth<'a, S: Read + Write>(
    stream: &'a mut S,
    host: &str,
    trust_store: &crate::pki::TrustStore,
    alpn: &[&[u8]],
    client_auth: Option<&ClientAuth>,
) -> Result<Tls12Session<'a, S>, HttpsError> {
    let mut entropy = Entropy::open().map_err(HttpsError::Entropy)?;
    let random: [u8; 32] = entropy.random_array().map_err(HttpsError::Entropy)?;
    let client_secret: [u8; 66] = entropy.random_array().map_err(HttpsError::Entropy)?;

    let hello = build_client_hello(host, &random, alpn);
    let handshake = hello.get(5..).ok_or(HttpsError::InvalidResponse)?;
    let mut transcript = Transcript::new();
    transcript.update(handshake);
    stream.write_all(&hello)?;

    let mut handshake_data = vec![0_u8; MAX_HANDSHAKE_BYTES];
    let mut reassembler = HandshakeBuffer::new(&mut handshake_data);
    let mut certificates = Vec::new();
    let mut server_random = [0_u8; 32];
    let mut server_cipher = 0_u16;
    let mut extended_master_secret = false;
    let mut server_alpn = None;
    let mut server_key: Option<ServerKex> = None;
    let mut server_done = false;
    let mut client_auth_schemes: Option<Vec<u16>> = None;
    let mut client_authenticated = false;
    let mut total = 0_usize;
    let mut records = 0_usize;
    let mut handshakes = 0_usize;

    while !server_done {
        if records >= MAX_RECORDS {
            return Err(HttpsError::TooLarge);
        }
        let Some(record_bytes) = read_record(stream, &mut total)? else {
            return Err(HttpsError::InvalidResponse);
        };
        records = records.saturating_add(1);
        let record = parse_record(&record_bytes)?;
        match record.content_type() {
            sk3w3r_core::wire::tls::record::ContentType::Handshake => {
                reassembler.push_record(record)?;
            }
            sk3w3r_core::wire::tls::record::ContentType::Alert => {
                return Err(alert_error(record.payload()));
            }
            _ => continue,
        }
        while let Some(raw) = reassembler.message_bytes()? {
            if handshakes >= MAX_HANDSHAKES {
                return Err(HttpsError::TooLarge);
            }
            handshakes = handshakes.saturating_add(1);
            let raw_bytes = raw.to_vec();
            let raw_length = raw.len();
            reassembler.consume(raw_length)?;
            let mut reader = Reader::new(&raw_bytes);
            let message = Handshake::read(&mut reader, MAX_HANDSHAKE_BYTES)?;
            match message.message_type() {
                HandshakeType::ServerHello => {
                    let hello = parse_server_hello(message.body(), alpn)?;
                    server_random = hello.random;
                    server_cipher = hello.cipher_suite;
                    extended_master_secret = hello.extended_master_secret;
                    server_alpn.clone_from(&hello.alpn);
                    transcript.update(&raw_bytes);
                }
                HandshakeType::Certificate => {
                    certificates = parse_certificate_chain(message.body())?;
                    verify_peer_certificates(&certificates, host, trust_store)?;
                    transcript.update(&raw_bytes);
                }
                HandshakeType::ServerKeyExchange => {
                    server_key = Some(verify_server_key_exchange(
                        message.body(),
                        &random,
                        &server_random,
                        &certificates,
                        server_cipher,
                    )?);
                    transcript.update(&raw_bytes);
                }
                HandshakeType::CertificateRequest => {
                    let request = Tls12CertificateRequest::parse(message.body())?;
                    let mut schemes = Vec::new();
                    for chunk in request.schemes().chunks_exact(2) {
                        if let [high, low] = chunk {
                            schemes.push(u16::from_be_bytes([*high, *low]));
                        }
                    }
                    client_auth_schemes = Some(schemes);
                    transcript.update(&raw_bytes);
                }
                HandshakeType::ServerHelloDone => {
                    transcript.update(&raw_bytes);
                    server_done = true;
                }
                _ => transcript.update(&raw_bytes),
            }
        }
    }

    let Some(server_key) = server_key else {
        return Err(HttpsError::AuthenticationFailed);
    };
    if certificates.is_empty() {
        return Err(HttpsError::AuthenticationFailed);
    }
    let info = cipher_info(server_cipher)
        .ok_or(HttpsError::Unsupported("unsupported TLS 1.2 cipher suite"))?;
    let client_auth_scheme = match (client_auth, client_auth_schemes.as_ref()) {
        (Some(auth), Some(schemes)) => Some(auth.select_tls12_scheme(schemes).ok_or(
            HttpsError::Unsupported("no supported TLS 1.2 mTLS signature scheme"),
        )?),
        _ => None,
    };
    if let (Some(auth), Some(_scheme)) = (client_auth, client_auth_scheme) {
        let message = client_certificate_message(auth.certificates())?;
        send_plain(stream, 22, &message)?;
        transcript.update(&message);
    }
    let (shared, client_key_exchange) = match (&server_key, info.kex) {
        (ServerKex::Ecdhe { curve, public }, KexKind::Ecdhe) => {
            let (client_public, shared) = derive_ecdh(*curve, &client_secret, public)?;
            let mut body = Vec::with_capacity(client_public.len().saturating_add(1));
            body.push(u8::try_from(client_public.len()).map_err(|_| HttpsError::TooLarge)?);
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
            let secret = client_secret.get(..32).ok_or(HttpsError::InvalidResponse)?;
            let mut client_public = [0_u8; MAX_DH_BYTES];
            let public_length = dh_public(prime, generator, secret, &mut client_public)?;
            let mut premaster = [0_u8; MAX_DH_BYTES];
            let shared_length = dh_shared(prime, public, secret, &mut premaster)?;
            let mut body = Vec::with_capacity(public_length.saturating_add(2));
            body.extend_from_slice(
                &u16::try_from(public_length)
                    .map_err(|_| HttpsError::TooLarge)?
                    .to_be_bytes(),
            );
            body.extend_from_slice(
                client_public
                    .get(..public_length)
                    .ok_or(HttpsError::InvalidResponse)?,
            );
            let shared = premaster
                .get(..shared_length)
                .ok_or(HttpsError::InvalidResponse)?
                .to_vec();
            (shared, body)
        }
        _ => {
            return Err(HttpsError::Unsupported(
                "key exchange does not match cipher",
            ));
        }
    };
    let client_key_message = handshake_message(16, &client_key_exchange);
    send_plain(stream, 22, &client_key_message)?;
    transcript.update(&client_key_message);

    let session_hash = transcript.hash(info.hash);
    let master = if extended_master_secret {
        let mut master = [0_u8; 48];
        prf(
            info.hash,
            &shared,
            b"extended master secret",
            &session_hash,
            &mut master,
        )?;
        master
    } else {
        let mut seed = Vec::with_capacity(64);
        seed.extend_from_slice(&random);
        seed.extend_from_slice(&server_random);
        let mut master = [0_u8; 48];
        prf(info.hash, &shared, b"master secret", &seed, &mut master)?;
        master
    };
    let keys = derive_keys(info, &master, &server_random, &random)?;

    if let (Some(auth), Some(scheme)) = (client_auth, client_auth_scheme) {
        let mut signature = std::vec![0_u8; auth.signature_size(scheme)];
        let length = auth.sign_tls12(scheme, &transcript.bytes, &mut signature)?;
        let mut body = Vec::with_capacity(length.saturating_add(4));
        body.push(u8::try_from(scheme >> 8).map_err(|_error| HttpsError::TooLarge)?);
        body.push(u8::try_from(scheme & 0xff).map_err(|_error| HttpsError::TooLarge)?);
        body.extend_from_slice(&u16_bytes(
            u16::try_from(length).map_err(|_error| HttpsError::TooLarge)?,
        ));
        body.extend_from_slice(signature.get(..length).ok_or(HttpsError::InvalidResponse)?);
        let message = handshake_message(15, &body);
        send_plain(stream, 22, &message)?;
        transcript.update(&message);
        client_authenticated = true;
    }

    let finished_hash = transcript.hash(info.hash);
    let mut verify_data = [0_u8; 12];
    prf(
        info.hash,
        &master,
        b"client finished",
        &finished_hash,
        &mut verify_data,
    )?;
    let client_finished = handshake_message(20, &verify_data);
    transcript.update(&client_finished);

    send_plain(stream, 20, &[1])?;
    let mut client_sequence = 0_u64;
    send_encrypted(
        stream,
        keys.client,
        &mut client_sequence,
        22,
        &client_finished,
    )?;

    let mut server_sequence = 0_u64;
    let mut server_cipher_active = false;
    let mut server_finished = false;
    while !server_finished {
        let Some(record_bytes) = read_record(stream, &mut total)? else {
            return Err(HttpsError::InvalidResponse);
        };
        let record = parse_record(&record_bytes)?;
        match record.content_type() {
            sk3w3r_core::wire::tls::record::ContentType::ChangeCipherSpec => {
                server_cipher_active = true;
            }
            sk3w3r_core::wire::tls::record::ContentType::Alert if server_cipher_active => {
                let plaintext = decrypt_record(keys.server, server_sequence, 21, record.payload())?;
                return Err(alert_error(&plaintext));
            }
            sk3w3r_core::wire::tls::record::ContentType::Alert => {
                return Err(alert_error(record.payload()));
            }
            sk3w3r_core::wire::tls::record::ContentType::Handshake if server_cipher_active => {
                let plaintext = decrypt_record(keys.server, server_sequence, 22, record.payload())?;
                server_sequence = server_sequence.saturating_add(1);
                let mut reader = Reader::new(&plaintext);
                let message = Handshake::read(&mut reader, MAX_HANDSHAKE_BYTES)?;
                if message.message_type() != HandshakeType::Finished {
                    return Err(HttpsError::InvalidResponse);
                }
                let expected_hash = transcript.hash(info.hash);
                let mut expected = [0_u8; 12];
                prf(
                    info.hash,
                    &master,
                    b"server finished",
                    &expected_hash,
                    &mut expected,
                )?;
                if message.body() != expected {
                    return Err(HttpsError::AuthenticationFailed);
                }
                transcript.update(&plaintext);
                server_finished = true;
            }
            _ => return Err(HttpsError::InvalidResponse),
        }
    }

    Ok(Tls12Session {
        stream,
        client: keys.client,
        server: keys.server,
        client_sequence: 1,
        server_sequence: 1,
        buffer: Vec::new(),
        eof: false,
        alpn: server_alpn,
        master,
        client_random: random,
        server_random,
        hash: info.hash,
        client_authenticated,
    })
}

/// Performs one TLS 1.2 HTTPS exchange and returns the HTTP response body.
pub(crate) fn exchange_with_client_auth(
    stream: &mut DeadlineStream,
    host: &str,
    request: &[u8],
    spec: &crate::net::http::RequestSpec<'_>,
    trust_store: &crate::pki::TrustStore,
    client_auth: Option<&ClientAuth>,
) -> Result<Vec<u8>, HttpsError> {
    if request.is_empty() || request.len() > MAX_REQUEST_BYTES {
        return Err(HttpsError::TooLarge);
    }
    let mut session =
        tls12_session_alpn_with_client_auth(stream, host, trust_store, HTTPS_ALPN, client_auth)?;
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

fn build_client_hello(host: &str, random: &[u8; 32], alpn: &[&[u8]]) -> Vec<u8> {
    let mut extensions = Vec::new();
    if host.parse::<IpAddr>().is_err() {
        let mut sni = Vec::new();
        let list_length = host.len().saturating_add(3);
        sni.extend_from_slice(&u16_bytes(u16::try_from(list_length).unwrap_or(u16::MAX)));
        sni.push(0);
        sni.extend_from_slice(&u16_bytes(u16::try_from(host.len()).unwrap_or(u16::MAX)));
        sni.extend_from_slice(host.as_bytes());
        push_extension(&mut extensions, 0, &sni);
    }

    let mut groups = Vec::new();
    groups.extend_from_slice(&u16_bytes(8));
    for group in [0x001d_u16, 0x0017, 0x0018, 0x0019] {
        groups.extend_from_slice(&group.to_be_bytes());
    }
    push_extension(&mut extensions, 10, &groups);
    push_extension(&mut extensions, 11, &[1, 0]);

    let mut schemes = Vec::new();
    schemes.extend_from_slice(&u16_bytes(
        u16::try_from(SIGNATURE_SCHEMES.len().saturating_mul(2)).unwrap_or(u16::MAX),
    ));
    for scheme in SIGNATURE_SCHEMES {
        schemes.extend_from_slice(&scheme.to_be_bytes());
    }
    push_extension(&mut extensions, 13, &schemes);

    if !alpn.is_empty() {
        let mut list = Vec::new();
        for protocol in alpn {
            list.push(u8::try_from(protocol.len()).unwrap_or(u8::MAX));
            list.extend_from_slice(protocol);
        }
        let mut encoded = u16_bytes(u16::try_from(list.len()).unwrap_or(u16::MAX)).to_vec();
        encoded.extend_from_slice(&list);
        push_extension(&mut extensions, 16, &encoded);
    }
    push_extension(&mut extensions, 23, &[]);
    push_extension(&mut extensions, 0xff01, &[0]);

    let mut body = Vec::new();
    body.extend_from_slice(&VERSION_TLS12.to_be_bytes());
    body.extend_from_slice(random);
    body.push(0);
    let cipher_len = u16::try_from(CIPHERS.len().saturating_mul(2)).unwrap_or(u16::MAX);
    body.extend_from_slice(&u16_bytes(cipher_len));
    for cipher in CIPHERS {
        body.extend_from_slice(&cipher.to_be_bytes());
    }
    body.push(1);
    body.push(0);
    body.extend_from_slice(&u16_bytes(
        u16::try_from(extensions.len()).unwrap_or(u16::MAX),
    ));
    body.extend_from_slice(&extensions);

    let handshake = handshake_message(1, &body);
    let mut record = Vec::with_capacity(handshake.len().saturating_add(5));
    record.push(22);
    record.extend_from_slice(&[0x03, 0x01]);
    record.extend_from_slice(&u16_bytes(
        u16::try_from(handshake.len()).unwrap_or(u16::MAX),
    ));
    record.extend_from_slice(&handshake);
    record
}

#[derive(Debug, Clone)]
struct ServerHelloInfo {
    random: [u8; 32],
    cipher_suite: u16,
    extended_master_secret: bool,
    alpn: Option<String>,
}

fn parse_server_hello(
    body: &[u8],
    alpn_protocols: &[&[u8]],
) -> Result<ServerHelloInfo, HttpsError> {
    let mut reader = Reader::new(body);
    let version = reader.read_u16_be()?;
    if version != VERSION_TLS12 {
        return Err(HttpsError::Tls12Required);
    }
    let random: [u8; 32] = reader
        .read_bytes(32)?
        .try_into()
        .map_err(|_| HttpsError::InvalidResponse)?;
    let session_length = usize::from(reader.read_u8()?);
    let _session = reader.read_bytes(session_length)?;
    let cipher_suite = reader.read_u16_be()?;
    if reader.read_u8()? != 0 || cipher_info(cipher_suite).is_none() {
        return Err(HttpsError::Unsupported("unsupported TLS 1.2 parameters"));
    }
    let mut extended_master_secret = false;
    let mut alpn = None;
    if !reader.is_empty() {
        let length = usize::from(reader.read_u16_be()?);
        let mut extensions = Reader::new(reader.read_bytes(length)?);
        if !reader.is_empty() {
            return Err(HttpsError::InvalidResponse);
        }
        while !extensions.is_empty() {
            let kind = extensions.read_u16_be()?;
            let length = usize::from(extensions.read_u16_be()?);
            let value = extensions.read_bytes(length)?;
            match kind {
                23 => extended_master_secret = true,
                16 => {
                    alpn = parse_alpn(value)?;
                    if alpn
                        .as_ref()
                        .is_some_and(|name| !alpn_protocols.contains(&name.as_bytes()))
                    {
                        return Err(HttpsError::Unsupported("unsupported ALPN"));
                    }
                }
                _ => {}
            }
        }
    }
    Ok(ServerHelloInfo {
        random,
        cipher_suite,
        extended_master_secret,
        alpn,
    })
}

fn parse_alpn(value: &[u8]) -> Result<Option<String>, HttpsError> {
    let mut reader = Reader::new(value);
    let length = usize::from(reader.read_u16_be()?);
    let list = reader.read_bytes(length)?;
    if !reader.is_empty() || list.is_empty() {
        return Err(HttpsError::InvalidResponse);
    }
    let mut list = Reader::new(list);
    let protocol_length = usize::from(list.read_u8()?);
    let protocol = list.read_bytes(protocol_length)?;
    std::str::from_utf8(protocol)
        .map(|name| Some(name.to_owned()))
        .map_err(|_| HttpsError::InvalidResponse)
}

fn parse_certificate_chain(body: &[u8]) -> Result<Vec<Vec<u8>>, HttpsError> {
    let mut message = CertificateMessage::parse(body)?;
    let mut certificates = Vec::new();
    while let Some(der) = message.next_certificate()? {
        certificates.push(der.to_vec());
    }
    Ok(certificates)
}

#[derive(Debug)]
pub(crate) enum ServerKex {
    Ecdhe {
        curve: EcdhCurve,
        public: Vec<u8>,
    },
    Dhe {
        prime: Vec<u8>,
        generator: Vec<u8>,
        public: Vec<u8>,
    },
}

pub(crate) fn verify_server_key_exchange(
    body: &[u8],
    client_random: &[u8; 32],
    server_random: &[u8; 32],
    certificates: &[Vec<u8>],
    cipher_suite: u16,
) -> Result<ServerKex, HttpsError> {
    let exchange = TlsServerKeyExchange::parse(body, cipher_suite)
        .map_err(|_error| HttpsError::Unsupported("malformed ServerKeyExchange"))?;
    let scheme = exchange.signature_algorithm();
    if !tls12_scheme_supported(scheme) {
        return Err(HttpsError::Unsupported(
            "unsupported ServerKeyExchange signature",
        ));
    }
    let mut signed = Vec::with_capacity(64_usize.saturating_add(exchange.params_der().len()));
    signed.extend_from_slice(client_random);
    signed.extend_from_slice(server_random);
    signed.extend_from_slice(exchange.params_der());
    let leaf_der = certificates.first().ok_or(HttpsError::Untrusted)?;
    let leaf = Certificate::parse(leaf_der)?;
    if verify_tls13_signature(
        scheme,
        &signed,
        exchange.signature(),
        &leaf.tbs().subject_public_key_info(),
    ) != Some(true)
    {
        return Err(HttpsError::AuthenticationFailed);
    }
    match exchange.params() {
        KeyExchangeParams::Ecdhe { group, point } => {
            let curve = EcdhCurve::from_code(group)
                .ok_or(HttpsError::Unsupported("unsupported ECDHE curve"))?;
            if point.len() != curve.public_len()
                || (curve != EcdhCurve::X25519 && point.first().copied() != Some(4))
            {
                return Err(HttpsError::Unsupported("invalid ECDHE public key"));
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
                return Err(HttpsError::Unsupported("weak or oversized DH prime"));
            }
            Ok(ServerKex::Dhe {
                prime: prime.to_vec(),
                generator: generator.to_vec(),
                public: public.to_vec(),
            })
        }
        _ => Err(HttpsError::Unsupported(
            "unsupported key exchange parameters",
        )),
    }
}

pub(crate) fn derive_ecdh(
    curve: EcdhCurve,
    secret: &[u8; 66],
    peer: &[u8],
) -> Result<(Vec<u8>, Vec<u8>), HttpsError> {
    let secret = secret
        .get(..curve.secret_len())
        .ok_or(HttpsError::InvalidResponse)?;
    match curve {
        EcdhCurve::X25519 => {
            let scalar: [u8; 32] = secret.try_into().map_err(|_| HttpsError::InvalidResponse)?;
            let public = x25519(&scalar, &X25519_BASE_POINT);
            let peer: [u8; 32] = peer
                .try_into()
                .map_err(|_| HttpsError::Unsupported("invalid X25519 peer key"))?;
            let shared = x25519(&scalar, &peer);
            Ok((public.to_vec(), shared.to_vec()))
        }
        EcdhCurve::P256 => {
            let public = ecdh_public_p256(secret)?;
            let shared = ecdh_shared_p256(secret, peer)?;
            Ok((public.to_vec(), shared.to_vec()))
        }
        EcdhCurve::P384 => {
            let public = ecdh_public_p384(secret)?;
            let shared = ecdh_shared_p384(secret, peer)?;
            Ok((public.to_vec(), shared.to_vec()))
        }
        EcdhCurve::P521 => {
            let public = ecdh_public_p521(secret)?;
            let shared = ecdh_shared_p521(secret, peer)?;
            Ok((public.to_vec(), shared.to_vec()))
        }
    }
}

pub(crate) const fn tls12_scheme_supported(scheme: u16) -> bool {
    matches!(
        scheme,
        0x0401 | 0x0501 | 0x0601 | 0x0403 | 0x0503 | 0x0603 | 0x0804 | 0x0805 | 0x0806 | 0x0807
    )
}

pub(crate) fn derive_keys(
    info: CipherInfo,
    master: &[u8; 48],
    server_random: &[u8; 32],
    client_random: &[u8; 32],
) -> Result<RecordKeys, HttpsError> {
    let length = info
        .mac_len
        .saturating_mul(2)
        .saturating_add(info.key_len.saturating_mul(2))
        .saturating_add(info.iv_len.saturating_mul(2));
    let mut key_block = vec![0_u8; length];
    let mut seed = Vec::with_capacity(64);
    seed.extend_from_slice(server_random);
    seed.extend_from_slice(client_random);
    prf(info.hash, master, b"key expansion", &seed, &mut key_block)?;

    let mut offset = 0_usize;
    let client_mac = take_mac(&key_block, &mut offset, info.mac_len)?;
    let server_mac = take_mac(&key_block, &mut offset, info.mac_len)?;
    let client_key = take_key(&key_block, &mut offset, info.key_len)?;
    let server_key = take_key(&key_block, &mut offset, info.key_len)?;
    let client_iv = take_iv(&key_block, &mut offset, info.iv_len)?;
    let server_iv = take_iv(&key_block, &mut offset, info.iv_len)?;
    Ok(RecordKeys {
        client: AeadKey {
            key: client_key,
            mac: client_mac,
            mac_len: info.mac_len,
            mac_hash: info.hash,
            iv: client_iv,
            iv_len: info.iv_len,
            aead: info.aead,
        },
        server: AeadKey {
            key: server_key,
            mac: server_mac,
            mac_len: info.mac_len,
            mac_hash: info.hash,
            iv: server_iv,
            iv_len: info.iv_len,
            aead: info.aead,
        },
    })
}

fn take_key(block: &[u8], offset: &mut usize, length: usize) -> Result<[u8; 32], HttpsError> {
    let start = *offset;
    let end = start.checked_add(length).ok_or(HttpsError::TooLarge)?;
    let slice = block.get(start..end).ok_or(HttpsError::InvalidResponse)?;
    let mut key = [0_u8; 32];
    let target = key.get_mut(..length).ok_or(HttpsError::TooLarge)?;
    target.copy_from_slice(slice);
    *offset = end;
    Ok(key)
}

fn take_mac(block: &[u8], offset: &mut usize, length: usize) -> Result<[u8; 48], HttpsError> {
    let start = *offset;
    let end = start.checked_add(length).ok_or(HttpsError::TooLarge)?;
    let slice = block.get(start..end).ok_or(HttpsError::InvalidResponse)?;
    let mut mac = [0_u8; 48];
    let target = mac.get_mut(..length).ok_or(HttpsError::TooLarge)?;
    target.copy_from_slice(slice);
    *offset = end;
    Ok(mac)
}

fn take_iv(block: &[u8], offset: &mut usize, length: usize) -> Result<[u8; 12], HttpsError> {
    let start = *offset;
    let end = start.checked_add(length).ok_or(HttpsError::TooLarge)?;
    let slice = block.get(start..end).ok_or(HttpsError::InvalidResponse)?;
    let mut iv = [0_u8; 12];
    let target = iv.get_mut(..length).ok_or(HttpsError::TooLarge)?;
    target.copy_from_slice(slice);
    *offset = end;
    Ok(iv)
}

pub(crate) fn prf(
    hash: HashKind,
    secret: &[u8],
    label: &[u8],
    seed: &[u8],
    output: &mut [u8],
) -> Result<(), HttpsError> {
    let mut input = Vec::with_capacity(label.len().saturating_add(seed.len()));
    input.extend_from_slice(label);
    input.extend_from_slice(seed);
    let mut offset = 0_usize;
    let mut a = hmac(hash, secret, &input);
    while offset < output.len() {
        let mut block_input = Vec::with_capacity(a.len().saturating_add(input.len()));
        block_input.extend_from_slice(&a);
        block_input.extend_from_slice(&input);
        let block = hmac(hash, secret, &block_input);
        let take = output.len().saturating_sub(offset).min(block.len());
        let target = output
            .get_mut(offset..offset.saturating_add(take))
            .ok_or(HttpsError::TooLarge)?;
        target.copy_from_slice(block.get(..take).ok_or(HttpsError::InvalidResponse)?);
        offset = offset.saturating_add(take);
        a = hmac(hash, secret, &a);
    }
    Ok(())
}

fn hmac(hash: HashKind, secret: &[u8], data: &[u8]) -> Vec<u8> {
    match hash {
        HashKind::Sha256 => hmac_sha256(secret, data).to_vec(),
        HashKind::Sha384 => hmac_sha384(secret, data).to_vec(),
    }
}

fn send_plain<S: Write>(
    stream: &mut S,
    content_type: u8,
    payload: &[u8],
) -> Result<(), HttpsError> {
    let length = u16::try_from(payload.len()).map_err(|_| HttpsError::TooLarge)?;
    let mut record = Vec::with_capacity(payload.len().saturating_add(5));
    record.push(content_type);
    record.extend_from_slice(&VERSION_TLS12.to_be_bytes());
    record.extend_from_slice(&length.to_be_bytes());
    record.extend_from_slice(payload);
    stream.write_all(&record)?;
    Ok(())
}

pub(crate) fn send_encrypted<S: Write>(
    stream: &mut S,
    keys: AeadKey,
    sequence: &mut u64,
    content_type: u8,
    plaintext: &[u8],
) -> Result<(), HttpsError> {
    let payload = encrypt_record(keys, *sequence, content_type, plaintext)?;
    *sequence = sequence.saturating_add(1);
    send_plain(stream, content_type, &payload)
}

fn encrypt_record(
    keys: AeadKey,
    sequence: u64,
    content_type: u8,
    plaintext: &[u8],
) -> Result<Vec<u8>, HttpsError> {
    encrypt_record_version(keys, sequence, content_type, plaintext, VERSION_TLS12)
}

pub(crate) fn encrypt_record_version(
    keys: AeadKey,
    sequence: u64,
    content_type: u8,
    plaintext: &[u8],
    version: u16,
) -> Result<Vec<u8>, HttpsError> {
    let aad = record_aad(sequence, content_type, plaintext.len(), version);
    match keys.aead {
        AeadKind::Aes128Gcm => {
            let nonce = gcm_nonce(keys, sequence);
            let mut ciphertext = vec![0_u8; plaintext.len()];
            let key: &[u8; 16] = keys
                .key
                .get(..16)
                .and_then(|value| value.try_into().ok())
                .ok_or(HttpsError::InvalidResponse)?;
            let tag = gcm::seal(key, &nonce, &aad, plaintext, &mut ciphertext)?;
            let explicit = sequence.to_be_bytes();
            let mut output = Vec::with_capacity(plaintext.len().saturating_add(24));
            output.extend_from_slice(&explicit);
            output.extend_from_slice(&ciphertext);
            output.extend_from_slice(&tag);
            Ok(output)
        }
        AeadKind::Aes256Gcm => {
            let nonce = gcm_nonce(keys, sequence);
            let mut ciphertext = vec![0_u8; plaintext.len()];
            let tag = gcm::seal_256(&keys.key, &nonce, &aad, plaintext, &mut ciphertext)?;
            let explicit = sequence.to_be_bytes();
            let mut output = Vec::with_capacity(plaintext.len().saturating_add(24));
            output.extend_from_slice(&explicit);
            output.extend_from_slice(&ciphertext);
            output.extend_from_slice(&tag);
            Ok(output)
        }
        AeadKind::ChaCha20Poly1305 => {
            let nonce = chacha_nonce(keys, sequence);
            let mut ciphertext = vec![0_u8; plaintext.len()];
            let tag = chacha20poly1305::seal(&keys.key, &nonce, &aad, plaintext, &mut ciphertext)?;
            ciphertext.extend_from_slice(&tag);
            Ok(ciphertext)
        }
        AeadKind::Aes128Cbc => encrypt_cbc(keys, sequence, content_type, plaintext, false, version),
        AeadKind::Aes256Cbc => encrypt_cbc(keys, sequence, content_type, plaintext, true, version),
    }
}

pub(crate) fn decrypt_record(
    keys: AeadKey,
    sequence: u64,
    content_type: u8,
    payload: &[u8],
) -> Result<Vec<u8>, HttpsError> {
    decrypt_record_version(keys, sequence, content_type, payload, VERSION_TLS12)
}

pub(crate) fn decrypt_record_version(
    keys: AeadKey,
    sequence: u64,
    content_type: u8,
    payload: &[u8],
    version: u16,
) -> Result<Vec<u8>, HttpsError> {
    match keys.aead {
        AeadKind::Aes128Gcm => decrypt_gcm(keys, sequence, content_type, payload, false, version),
        AeadKind::Aes256Gcm => decrypt_gcm(keys, sequence, content_type, payload, true, version),
        AeadKind::Aes128Cbc => decrypt_cbc(keys, sequence, content_type, payload, false, version),
        AeadKind::Aes256Cbc => decrypt_cbc(keys, sequence, content_type, payload, true, version),
        AeadKind::ChaCha20Poly1305 => {
            let body_length = payload
                .len()
                .checked_sub(16)
                .ok_or(HttpsError::InvalidResponse)?;
            let body = payload
                .get(..body_length)
                .ok_or(HttpsError::InvalidResponse)?;
            let tag: [u8; 16] = payload
                .get(body_length..)
                .and_then(|value| value.try_into().ok())
                .ok_or(HttpsError::InvalidResponse)?;
            let aad = record_aad(sequence, content_type, body.len(), version);
            let nonce = chacha_nonce(keys, sequence);
            let mut plaintext = vec![0_u8; body.len()];
            chacha20poly1305::open(&keys.key, &nonce, &aad, body, &tag, &mut plaintext)?;
            Ok(plaintext)
        }
    }
}

fn decrypt_gcm(
    keys: AeadKey,
    sequence: u64,
    content_type: u8,
    payload: &[u8],
    aes256: bool,
    version: u16,
) -> Result<Vec<u8>, HttpsError> {
    if payload.len() < 24 {
        return Err(HttpsError::InvalidResponse);
    }
    let explicit = payload.get(..8).ok_or(HttpsError::InvalidResponse)?;
    let body_length = payload.len().saturating_sub(24);
    let body = payload
        .get(8..8_usize.saturating_add(body_length))
        .ok_or(HttpsError::InvalidResponse)?;
    let tag: [u8; 16] = payload
        .get(8_usize.saturating_add(body_length)..)
        .and_then(|value| value.try_into().ok())
        .ok_or(HttpsError::InvalidResponse)?;
    let mut nonce = [0_u8; 12];
    let iv = keys.iv.get(..4).ok_or(HttpsError::InvalidResponse)?;
    nonce
        .get_mut(..4)
        .ok_or(HttpsError::InvalidResponse)?
        .copy_from_slice(iv);
    nonce
        .get_mut(4..)
        .ok_or(HttpsError::InvalidResponse)?
        .copy_from_slice(explicit);
    let aad = record_aad(sequence, content_type, body.len(), version);
    let mut plaintext = vec![0_u8; body.len()];
    if aes256 {
        gcm::open_256(&keys.key, &nonce, &aad, body, &tag, &mut plaintext)?;
    } else {
        let key: &[u8; 16] = keys
            .key
            .get(..16)
            .and_then(|value| value.try_into().ok())
            .ok_or(HttpsError::InvalidResponse)?;
        gcm::open(key, &nonce, &aad, body, &tag, &mut plaintext)?;
    }
    Ok(plaintext)
}

fn encrypt_cbc(
    keys: AeadKey,
    sequence: u64,
    content_type: u8,
    plaintext: &[u8],
    aes256: bool,
    version: u16,
) -> Result<Vec<u8>, HttpsError> {
    let mac = cbc_mac(
        keys,
        sequence,
        content_type,
        plaintext.len(),
        plaintext,
        version,
    )?;
    let content_length = plaintext
        .len()
        .checked_add(mac.len())
        .ok_or(HttpsError::TooLarge)?;
    let padding_length = 15_usize.saturating_sub(content_length % 16);
    let total = content_length
        .checked_add(padding_length)
        .and_then(|length| length.checked_add(1))
        .ok_or(HttpsError::TooLarge)?;
    let mut content = Vec::with_capacity(total);
    content.extend_from_slice(plaintext);
    content.extend_from_slice(&mac);
    content.resize(
        total,
        u8::try_from(padding_length).map_err(|_| HttpsError::TooLarge)?,
    );
    let iv = cbc_iv(keys, sequence);
    if aes256 {
        cbc::encrypt_aes256(&keys.key, &iv, &mut content)?;
    } else {
        let key: &[u8; 16] = keys
            .key
            .get(..16)
            .and_then(|value| value.try_into().ok())
            .ok_or(HttpsError::InvalidResponse)?;
        cbc::encrypt_aes128(key, &iv, &mut content)?;
    }
    let mut output = Vec::with_capacity(content.len().saturating_add(16));
    output.extend_from_slice(&iv);
    output.extend_from_slice(&content);
    Ok(output)
}

fn decrypt_cbc(
    keys: AeadKey,
    sequence: u64,
    content_type: u8,
    payload: &[u8],
    aes256: bool,
    version: u16,
) -> Result<Vec<u8>, HttpsError> {
    let ciphertext = payload.get(16..).ok_or(HttpsError::InvalidResponse)?;
    if ciphertext.is_empty() || ciphertext.len() % 16 != 0 {
        return Err(HttpsError::InvalidResponse);
    }
    let iv: [u8; 16] = payload
        .get(..16)
        .and_then(|value| value.try_into().ok())
        .ok_or(HttpsError::InvalidResponse)?;
    let mut plaintext = ciphertext.to_vec();
    if aes256 {
        cbc::decrypt_aes256(&keys.key, &iv, &mut plaintext)?;
    } else {
        let key: &[u8; 16] = keys
            .key
            .get(..16)
            .and_then(|value| value.try_into().ok())
            .ok_or(HttpsError::InvalidResponse)?;
        cbc::decrypt_aes128(key, &iv, &mut plaintext)?;
    }
    if keys.mac_len == 0 || keys.mac_len > 64 {
        return Err(HttpsError::InvalidResponse);
    }
    let padding = plaintext
        .last()
        .copied()
        .ok_or(HttpsError::InvalidResponse)?;
    let padding_length = usize::from(padding).saturating_add(1);
    let data_length = plaintext.len().saturating_sub(padding_length);
    let valid_length = data_length >= keys.mac_len;
    let mut padding_bad = u8::from(!valid_length);
    for (index, byte) in plaintext.iter().enumerate() {
        let mask = u8::from(index >= data_length).wrapping_neg();
        padding_bad |= (*byte ^ padding) & mask;
    }
    // Compute both the actual MAC and a dummy maximum-length MAC on every
    // record. Padding validity therefore does not select a MAC length: all
    // failure paths perform the same HMAC work for a given padding length.
    let (maximum_content_length, actual_content_length) =
        cbc_mac_lengths(plaintext.len(), keys.mac_len, data_length);
    let actual_content = plaintext
        .get(..actual_content_length)
        .ok_or(HttpsError::InvalidResponse)?;
    let maximum_content = plaintext
        .get(..maximum_content_length)
        .ok_or(HttpsError::InvalidResponse)?;
    let _dummy_maximum_mac = cbc_mac(
        keys,
        sequence,
        content_type,
        maximum_content_length,
        maximum_content,
        version,
    )?;
    let expected = cbc_mac(
        keys,
        sequence,
        content_type,
        actual_content_length,
        actual_content,
        version,
    )?;
    let mut actual = [0_u8; 64];
    let mut mac_bad = u8::from(!valid_length);
    if let Some(mac) = plaintext.get(actual_content_length..data_length) {
        if mac.len() == keys.mac_len {
            if let Some(target) = actual.get_mut(..keys.mac_len) {
                target.copy_from_slice(mac);
            } else {
                mac_bad = 1;
            }
        } else {
            mac_bad = 1;
        }
    } else {
        mac_bad = 1;
    }
    let expected = expected
        .get(..keys.mac_len)
        .ok_or(HttpsError::InvalidResponse)?;
    let actual = actual
        .get(..keys.mac_len)
        .ok_or(HttpsError::InvalidResponse)?;
    if padding_bad != 0 || mac_bad != 0 || !constant_time_equal(expected, actual) {
        return Err(HttpsError::InvalidResponse);
    }
    Ok(actual_content.to_vec())
}

const fn cbc_mac_lengths(
    plaintext_len: usize,
    mac_len: usize,
    data_length: usize,
) -> (usize, usize) {
    (
        plaintext_len.saturating_sub(mac_len),
        data_length.saturating_sub(mac_len),
    )
}

fn cbc_mac(
    keys: AeadKey,
    sequence: u64,
    content_type: u8,
    length: usize,
    content: &[u8],
    version: u16,
) -> Result<Vec<u8>, HttpsError> {
    if keys.mac_len == 0 || keys.mac_len > keys.mac.len() {
        return Err(HttpsError::InvalidResponse);
    }
    let length = u16::try_from(length).map_err(|_| HttpsError::TooLarge)?;
    let mut data = Vec::with_capacity(content.len().saturating_add(13));
    data.extend_from_slice(&sequence.to_be_bytes());
    data.push(content_type);
    data.extend_from_slice(&version.to_be_bytes());
    data.extend_from_slice(&length.to_be_bytes());
    data.extend_from_slice(content);
    let mac_key = keys
        .mac
        .get(..keys.mac_len)
        .ok_or(HttpsError::InvalidResponse)?;
    Ok(hmac(keys.mac_hash, mac_key, &data))
}

fn cbc_iv(keys: AeadKey, sequence: u64) -> [u8; 16] {
    let mut seed = Vec::with_capacity(30);
    seed.extend_from_slice(b"sk3w3r tls1.2 cbc iv");
    seed.extend_from_slice(&sequence.to_be_bytes());
    let mac_key = keys.mac.get(..keys.mac_len).unwrap_or(&[]);
    let digest = hmac(keys.mac_hash, mac_key, &seed);
    let mut iv = [0_u8; 16];
    if let (Some(target), Some(source)) = (iv.get_mut(..16), digest.get(..16)) {
        target.copy_from_slice(source);
    }
    iv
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

fn gcm_nonce(keys: AeadKey, sequence: u64) -> [u8; 12] {
    let mut nonce = [0_u8; 12];
    if let (Some(target), Some(source)) = (nonce.get_mut(..4), keys.iv.get(..4)) {
        target.copy_from_slice(source);
    }
    if let Some(target) = nonce.get_mut(4..) {
        target.copy_from_slice(&sequence.to_be_bytes());
    }
    nonce
}

fn chacha_nonce(keys: AeadKey, sequence: u64) -> [u8; 12] {
    let mut nonce = [0_u8; 12];
    if let Some(target) = nonce.get_mut(..keys.iv_len.min(12)) {
        if let Some(source) = keys.iv.get(..target.len()) {
            target.copy_from_slice(source);
        }
    }
    let sequence = sequence.to_be_bytes();
    let start = 12_usize.saturating_sub(sequence.len());
    if let Some(target) = nonce.get_mut(start..) {
        for (destination, byte) in target.iter_mut().zip(sequence) {
            *destination ^= byte;
        }
    }
    nonce
}

fn record_aad(sequence: u64, content_type: u8, length: usize, version: u16) -> [u8; 13] {
    let mut aad = [0_u8; 13];
    if let Some(target) = aad.get_mut(..8) {
        target.copy_from_slice(&sequence.to_be_bytes());
    }
    if let Some(target) = aad.get_mut(8) {
        *target = content_type;
    }
    if let Some(target) = aad.get_mut(9..11) {
        target.copy_from_slice(&version.to_be_bytes());
    }
    if let Some(target) = aad.get_mut(11..13) {
        target.copy_from_slice(&u16::try_from(length).unwrap_or(u16::MAX).to_be_bytes());
    }
    aad
}

fn alert_error(payload: &[u8]) -> HttpsError {
    let (level, description) = parse_alert(payload);
    HttpsError::Alert(level, description)
}

fn parse_alert(payload: &[u8]) -> (u8, u8) {
    (
        payload.first().copied().unwrap_or(2),
        payload.get(1).copied().unwrap_or(0),
    )
}

fn client_certificate_message(chain: &[Vec<u8>]) -> Result<Vec<u8>, HttpsError> {
    let mut list = Vec::new();
    for certificate in chain {
        let length = u32::try_from(certificate.len()).map_err(|_error| HttpsError::TooLarge)?;
        list.extend_from_slice(&length.to_be_bytes()[1..]);
        list.extend_from_slice(certificate);
    }
    let list_length = u32::try_from(list.len()).map_err(|_error| HttpsError::TooLarge)?;
    let mut body = Vec::with_capacity(list.len().saturating_add(3));
    body.extend_from_slice(&list_length.to_be_bytes()[1..]);
    body.extend_from_slice(&list);
    Ok(handshake_message(11, &body))
}

fn handshake_message(kind: u8, body: &[u8]) -> Vec<u8> {
    let mut output = Vec::with_capacity(body.len().saturating_add(4));
    output.push(kind);
    let length = u32::try_from(body.len()).unwrap_or(0).to_be_bytes();
    if let Some(rest) = length.get(1..) {
        output.extend_from_slice(rest);
    }
    output.extend_from_slice(body);
    output
}

fn push_extension(output: &mut Vec<u8>, kind: u16, value: &[u8]) {
    output.extend_from_slice(&kind.to_be_bytes());
    output.extend_from_slice(&u16_bytes(u16::try_from(value.len()).unwrap_or(u16::MAX)));
    output.extend_from_slice(value);
}

const fn u16_bytes(value: u16) -> [u8; 2] {
    value.to_be_bytes()
}

pub(crate) struct Tls12Session<'a, S: Read + Write> {
    stream: &'a mut S,
    client: AeadKey,
    server: AeadKey,
    client_sequence: u64,
    server_sequence: u64,
    buffer: Vec<u8>,
    eof: bool,
    alpn: Option<String>,
    master: [u8; 48],
    client_random: [u8; 32],
    server_random: [u8; 32],
    hash: HashKind,
    client_authenticated: bool,
}

impl<S: Read + Write> Tls12Session<'_, S> {
    /// Returns whether the client certificate was requested and sent.
    #[inline]
    #[must_use]
    pub(crate) const fn client_authenticated(&self) -> bool {
        self.client_authenticated
    }

    /// Exports keying material with the RFC 5705 TLS 1.2 exporter.
    ///
    /// # Errors
    ///
    /// Returns [`HttpsError::TooLarge`] when the context exceeds 65535 bytes
    /// or [`HttpsError`] if the PRF fails.
    #[inline]
    pub(crate) fn export_keying_material(
        &self,
        label: &[u8],
        context: &[u8],
        output: &mut [u8],
    ) -> Result<(), HttpsError> {
        let mut seed = Vec::with_capacity(64_usize.saturating_add(context.len()).saturating_add(2));
        seed.extend_from_slice(&self.client_random);
        seed.extend_from_slice(&self.server_random);
        if !context.is_empty() {
            let length = u16::try_from(context.len()).map_err(|_| HttpsError::TooLarge)?;
            seed.extend_from_slice(&length.to_be_bytes());
            seed.extend_from_slice(context);
        }
        prf(self.hash, &self.master, label, &seed, output)
    }

    fn receive_inner(&mut self) -> Result<Option<Vec<u8>>, HttpsError> {
        let mut total = 0_usize;
        loop {
            let Some(record_bytes) = read_record(self.stream, &mut total)? else {
                return Ok(None);
            };
            let record = parse_record(&record_bytes)?;
            match record.content_type() {
                sk3w3r_core::wire::tls::record::ContentType::ApplicationData => {
                    let plaintext =
                        decrypt_record(self.server, self.server_sequence, 23, record.payload())?;
                    self.server_sequence = self.server_sequence.saturating_add(1);
                    return Ok(Some(plaintext));
                }
                sk3w3r_core::wire::tls::record::ContentType::Handshake => {
                    let _ =
                        decrypt_record(self.server, self.server_sequence, 22, record.payload())?;
                    self.server_sequence = self.server_sequence.saturating_add(1);
                }
                sk3w3r_core::wire::tls::record::ContentType::Alert => {
                    let plaintext =
                        decrypt_record(self.server, self.server_sequence, 21, record.payload())?;
                    let (level, description) = parse_alert(&plaintext);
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

impl<S: Read + Write> std::io::Read for Tls12Session<'_, S> {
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

impl<S: Read + Write> std::io::Write for Tls12Session<'_, S> {
    fn write(&mut self, input: &[u8]) -> std::io::Result<usize> {
        let chunk_size = MAX_TLS_RECORD_PAYLOAD.saturating_sub(64);
        for chunk in input.chunks(chunk_size) {
            send_encrypted(
                self.stream,
                self.client,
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

impl<S: Read + Write> H2Io for Tls12Session<'_, S> {
    fn send(&mut self, data: &[u8]) -> Result<(), HttpsError> {
        self.write_all(data)?;
        Ok(())
    }

    fn receive(&mut self) -> Result<Option<Vec<u8>>, HttpsError> {
        self.receive_inner()
    }
}

#[derive(Debug, Clone)]
pub(crate) struct Transcript {
    sha256: Sha256,
    sha384: Sha384,
    pub(crate) bytes: Vec<u8>,
}

impl Transcript {
    pub(crate) const fn new() -> Self {
        Self {
            sha256: Sha256::new(),
            sha384: Sha384::new(),
            bytes: Vec::new(),
        }
    }

    pub(crate) fn update(&mut self, data: &[u8]) {
        self.sha256.update(data);
        self.sha384.update(data);
        self.bytes.extend_from_slice(data);
    }

    pub(crate) fn hash(&self, hash: HashKind) -> Vec<u8> {
        match hash {
            HashKind::Sha256 => self.sha256.clone().finalize().to_vec(),
            HashKind::Sha384 => self.sha384.clone().finalize().to_vec(),
        }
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

    use super::{
        AeadKey, AeadKind, HashKind, Tls12Session, cbc_iv, cbc_mac_lengths, decrypt_record,
        encrypt_record,
    };
    use sk3w3r_core::crypto::cbc;
    use std::time::Instant;

    fn key(aead: AeadKind) -> AeadKey {
        AeadKey {
            key: [0x11; 32],
            mac: [0x22; 48],
            mac_len: if matches!(aead, AeadKind::Aes128Cbc) {
                32
            } else {
                48
            },
            mac_hash: if matches!(aead, AeadKind::Aes256Cbc) {
                HashKind::Sha384
            } else {
                HashKind::Sha256
            },
            iv: [0; 12],
            iv_len: 0,
            aead,
        }
    }

    fn exporter_session(
        hash: HashKind,
        stream: &mut std::io::Cursor<Vec<u8>>,
    ) -> Tls12Session<'_, std::io::Cursor<Vec<u8>>> {
        let master = std::array::from_fn(|index| u8::try_from(index).expect("master"));
        let client_random = std::array::from_fn(|index| u8::try_from(index).expect("client"));
        let server_random =
            std::array::from_fn(|index| u8::try_from(index.saturating_add(32)).expect("server"));
        Tls12Session {
            stream,
            client: key(AeadKind::Aes128Gcm),
            server: key(AeadKind::Aes128Gcm),
            client_sequence: 1,
            server_sequence: 1,
            buffer: Vec::new(),
            eof: false,
            alpn: None,
            master,
            client_random,
            server_random,
            hash,
            client_authenticated: true,
        }
    }

    fn hex(bytes: &[u8]) -> String {
        use std::fmt::Write as _;
        let mut output = String::with_capacity(bytes.len().saturating_mul(2));
        for byte in bytes {
            let _ = write!(output, "{byte:02x}");
        }
        output
    }

    #[test]
    fn tls12_exporter_matches_rfc5705_vector() {
        let label = b"EXPORTER_EAP_TLS_Key_Material";
        let expected = concat!(
            "eef27a2db14cbecee5f9c73a542bd03d2d0faaa1d956f5e721dd8a01c81d84b5",
            "31a0cde6e232f89ba3d6538a3d6de8de8b8b27b902353f8e5c5465611f250fe0",
            "a085c73a02193a25c543895dbffdf3611bf01b7056a4c3f7bb5965b218444c09",
            "1137ce507dc9a2d846630f919f4f14d7f378bfa1604225e95b696d834fbc40d2"
        );
        let mut stream = std::io::Cursor::new(Vec::new());
        let session = exporter_session(HashKind::Sha256, &mut stream);
        let mut output = [0_u8; 128];
        session
            .export_keying_material(label, &[], &mut output)
            .expect("exporter");
        assert_eq!(hex(&output), expected);
        let mut context_output = [0_u8; 32];
        session
            .export_keying_material(label, b"ctx", &mut context_output)
            .expect("context exporter");
        assert_eq!(
            hex(&context_output),
            "2b2dd32c5bb136d75d193774bc3183533517891696a5fb38cea9a36e34256e7a"
        );
    }

    #[test]
    fn tls12_exporter_handles_sha384() {
        let expected = concat!(
            "b7376f5c708ca79f2b0dfd001b7cd01c0345150f3867dcd427bb7f6281c316c0",
            "511895c9bce822b87d035974e9112ce83438630cd1887f20bb2ee6c34e811cad",
            "0593de7ba8fcf1f05b6cad9fdb99935314997ddcd6e183fa47352a1fd09ab478",
            "13af132c90144b4792009d4de22db8e5b1fb3b52f8a557b6efec24092253f57f"
        );
        let mut stream = std::io::Cursor::new(Vec::new());
        let session = exporter_session(HashKind::Sha384, &mut stream);
        let mut output = [0_u8; 128];
        session
            .export_keying_material(b"EXPORTER_EAP_TLS_Key_Material", &[], &mut output)
            .expect("exporter");
        assert_eq!(hex(&output), expected);
    }

    #[test]
    fn tls12_exporter_matches_rfc5216_eap_msk_vector() {
        let expected = concat!(
            "46c24a4f8bdd3f709ccd6141473c85f8db012cbf595b04bc1d2620e12b2e7604",
            "4fa9aef1078b442c2f4da71029dc6c8d2aaa9850f8b8f12718551015a06a20e1",
            "959ea6766ec21e364f865c25fe269432966bb278ecc599f1822f32e05d75e1ce",
            "327879956b20e95cc9b51ff9e0a59bcf4800efbb2668df97557ce658cdc84844"
        );
        let mut stream = std::io::Cursor::new(Vec::new());
        let session = exporter_session(HashKind::Sha256, &mut stream);
        let mut output = [0_u8; 128];
        session
            .export_keying_material(b"client EAP encryption", &[], &mut output)
            .expect("exporter");
        assert_eq!(hex(&output), expected);
        assert_eq!(output.get(..64).expect("msk").len(), 64);
    }

    #[test]
    fn failure_mac_lengths_are_independent_of_padding_validity() {
        assert_eq!(cbc_mac_lengths(64, 32, 48), (32, 16));
        assert_eq!(cbc_mac_lengths(64, 32, 0), (32, 0));
        assert_eq!(cbc_mac_lengths(64, 32, 64), (32, 32));
    }

    #[test]
    #[ignore = "manual Lucky13 timing analysis"]
    fn cbc_failure_timing_smoke() {
        let keys = key(AeadKind::Aes128Cbc);
        let sequence = 1_u64;
        let iv = cbc_iv(keys, sequence);
        let key: [u8; 16] = keys.key.get(..16).expect("key").try_into().expect("key");
        let mut invalid_padding = vec![0xaa_u8; 64];
        for byte in invalid_padding.get_mut(48..63).expect("padding") {
            *byte = 0x0e;
        }
        if let Some(last) = invalid_padding.last_mut() {
            *last = 0x0f;
        }
        let mut bad_mac = vec![0_u8; 64];
        for byte in bad_mac.get_mut(48..63).expect("padding") {
            *byte = 0x0f;
        }
        if let Some(last) = bad_mac.last_mut() {
            *last = 0x0f;
        }
        let encrypt = |plaintext: &mut [u8]| {
            cbc::encrypt_aes128(&key, &iv, plaintext).expect("encrypt");
            let mut record = iv.to_vec();
            record.extend_from_slice(plaintext);
            record
        };
        let invalid = encrypt(&mut invalid_padding);
        let bad = encrypt(&mut bad_mac);
        assert!(decrypt_record(keys, sequence, 23, &invalid).is_err());
        assert!(decrypt_record(keys, sequence, 23, &bad).is_err());
        let iterations = 2_000_usize;
        let mut invalid_total = 0.0_f64;
        let mut bad_total = 0.0_f64;
        for _ in 0..iterations {
            let start = Instant::now();
            let _ = decrypt_record(keys, sequence, 23, &invalid);
            invalid_total +=
                f64::from(u32::try_from(start.elapsed().as_nanos()).unwrap_or(u32::MAX));
            let start = Instant::now();
            let _ = decrypt_record(keys, sequence, 23, &bad);
            bad_total += f64::from(u32::try_from(start.elapsed().as_nanos()).unwrap_or(u32::MAX));
        }
        let slower = invalid_total.max(bad_total);
        let faster = invalid_total.min(bad_total);
        let ratio = if faster > 0.0 { slower / faster } else { 1.0 };
        println!(
            "CBC failure timing: invalid-padding-bytes={invalid_total:.0}ns bad-mac={bad_total:.0}ns ratio={ratio:.2}"
        );
        assert!(ratio < 2.0, "CBC failure timing ratio {ratio:.2}");
    }

    #[test]
    fn round_trips_tls12_cbc_records() {
        for aead in [AeadKind::Aes128Cbc, AeadKind::Aes256Cbc] {
            let keys = key(aead);
            let plaintext = b"GET /crl HTTP/1.1\r\n\r\n";
            let encrypted = encrypt_record(keys, 7, 23, plaintext).expect("encrypt");
            let decrypted = decrypt_record(keys, 7, 23, &encrypted).expect("decrypt");
            assert_eq!(decrypted, plaintext);

            let mut tampered = encrypted.clone();
            if let Some(byte) = tampered.last_mut() {
                *byte ^= 1;
            }
            assert!(decrypt_record(keys, 7, 23, &tampered).is_err());
            assert!(decrypt_record(keys, 8, 23, &encrypted).is_err());
            assert!(decrypt_record(keys, 7, 22, &encrypted).is_err());
        }
    }
}
