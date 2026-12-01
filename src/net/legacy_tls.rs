//! Full TLS 1.0 and TLS 1.1 handshakes for legacy probes.
//!
//! Supports RSA key exchange with 3DES-CBC-SHA, AES-128-CBC-SHA, and
//! AES-256-CBC-SHA, including RFC 7627 extended master secret. The client sends
//! `ClientKeyExchange`, `ChangeCipherSpec`, and `Finished`, then verifies the
//! server `Finished`.

#![allow(clippy::arithmetic_side_effects)] // Fixed-size TLS record/padding arithmetic.
#![allow(clippy::indexing_slicing)] // Bounded record and key-block slices.

use std::io::{self, Read, Write};

use sk3w3r_core::bytes::Reader;
use sk3w3r_core::crypto::aes::{Aes128, Aes256};
use sk3w3r_core::crypto::des::TripleDes;
use sk3w3r_core::crypto::hmac::{hmac_md5, hmac_sha1};
use sk3w3r_core::crypto::md5::md5;
use sk3w3r_core::crypto::rsa::encrypt_pkcs1_v1_5;
use sk3w3r_core::crypto::sha1::sha1;
use sk3w3r_core::error::Error as CoreError;
use sk3w3r_core::limits::{MAX_HANDSHAKE_BYTES, MAX_TLS_RECORD_PAYLOAD};
use sk3w3r_core::wire::tls::handshake::{Handshake, HandshakeType};
use sk3w3r_core::x509::cert::Certificate;
use sk3w3r_core::x509::keys::RsaPublicKey;

use crate::entropy::Entropy;

const SSL3: u16 = 0x0300;
const TLS10: u16 = 0x0301;
const TLS11: u16 = 0x0302;
const MAX_RECORDS: usize = 128;
const MAX_HANDSHAKES: usize = 64;
const MAX_TOTAL_BYTES: usize = 4 * 1024 * 1024;

/// Legacy handshake failure.
#[derive(Debug)]
#[non_exhaustive]
pub enum LegacyError {
    /// Socket I/O failed.
    Io(io::Error),
    /// A TLS parser rejected the input.
    Tls(CoreError),
    /// Unsupported version, cipher, extension, or message.
    Unsupported(&'static str),
    /// Finished or record MAC verification failed.
    AuthenticationFailed,
    /// A size cap was exceeded.
    TooLarge,
}

impl std::fmt::Display for LegacyError {
    #[inline]
    fn fmt(&self, formatter: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        match self {
            Self::Io(error) => write!(formatter, "legacy TLS I/O failed: {error}"),
            Self::Tls(error) => write!(formatter, "legacy TLS error: {error}"),
            Self::Unsupported(reason) => write!(formatter, "unsupported legacy TLS: {reason}"),
            Self::AuthenticationFailed => formatter.write_str("legacy TLS authentication failed"),
            Self::TooLarge => formatter.write_str("legacy TLS handshake exceeds a size cap"),
        }
    }
}

impl std::error::Error for LegacyError {
    #[inline]
    fn source(&self) -> Option<&(dyn std::error::Error + 'static)> {
        match self {
            Self::Io(error) => Some(error),
            Self::Tls(error) => Some(error),
            _ => None,
        }
    }
}

impl From<io::Error> for LegacyError {
    #[inline]
    fn from(error: io::Error) -> Self {
        Self::Io(error)
    }
}

impl From<CoreError> for LegacyError {
    #[inline]
    fn from(error: CoreError) -> Self {
        Self::Tls(error)
    }
}

/// Completed legacy handshake evidence.
#[derive(Debug, Clone)]
#[non_exhaustive]
pub struct LegacyOutcome {
    server_hello: Vec<u8>,
    certificates: Vec<Vec<u8>>,
    version: u16,
    cipher_suite: u16,
    extended_master_secret: bool,
    finished_verified: bool,
    records: usize,
    handshakes: usize,
}

impl LegacyOutcome {
    /// Returns the raw `ServerHello` handshake message.
    #[inline]
    #[must_use]
    pub fn server_hello(&self) -> &[u8] {
        &self.server_hello
    }

    /// Returns the DER certificate chain.
    #[inline]
    #[must_use]
    pub fn certificates(&self) -> &[Vec<u8>] {
        &self.certificates
    }

    /// Returns the negotiated protocol version.
    #[inline]
    #[must_use]
    pub const fn version(&self) -> u16 {
        self.version
    }

    /// Returns the negotiated cipher suite.
    #[inline]
    #[must_use]
    pub const fn cipher_suite(&self) -> u16 {
        self.cipher_suite
    }

    /// Returns `true` when extended master secret was negotiated.
    #[inline]
    #[must_use]
    pub const fn extended_master_secret(&self) -> bool {
        self.extended_master_secret
    }

    /// Returns `true` when the server `Finished` was verified.
    #[inline]
    #[must_use]
    pub const fn finished_verified(&self) -> bool {
        self.finished_verified
    }

    /// Returns the number of TLS records consumed.
    #[inline]
    #[must_use]
    pub const fn records(&self) -> usize {
        self.records
    }

    /// Returns the number of handshake messages consumed.
    #[inline]
    #[must_use]
    pub const fn handshakes(&self) -> usize {
        self.handshakes
    }
}

#[derive(Clone, Copy)]
enum CipherKind {
    Aes128,
    Aes256,
    TripleDes,
}

struct Cipher {
    kind: CipherKind,
    key_len: usize,
    block_len: usize,
    mac_len: usize,
    iv_len: usize,
}

const fn cipher(suite: u16) -> Option<Cipher> {
    match suite {
        0x000a => Some(Cipher {
            kind: CipherKind::TripleDes,
            key_len: 24,
            block_len: 8,
            mac_len: 20,
            iv_len: 8,
        }),
        0x002f => Some(Cipher {
            kind: CipherKind::Aes128,
            key_len: 16,
            block_len: 16,
            mac_len: 20,
            iv_len: 16,
        }),
        0x0035 => Some(Cipher {
            kind: CipherKind::Aes256,
            key_len: 32,
            block_len: 16,
            mac_len: 20,
            iv_len: 16,
        }),
        _ => None,
    }
}

/// Runs a full TLS 1.0 or 1.1 handshake after the `ClientHello`.
///
/// # Errors
///
/// Returns [`LegacyError`] for I/O, parser, version, cipher, or Finished
/// failures.
#[inline]
#[allow(clippy::too_many_lines)] // One linear legacy handshake state machine.
pub fn run<S>(
    stream: &mut S,
    client_hello_handshake: &[u8],
    client_random: &[u8; 32],
    expected_version: u16,
) -> Result<LegacyOutcome, LegacyError>
where
    S: Read + Write,
{
    if !matches!(expected_version, SSL3 | TLS10 | TLS11) {
        return Err(LegacyError::Unsupported("legacy version"));
    }
    let mut transcript = Vec::new();
    transcript.extend_from_slice(client_hello_handshake);
    let mut total = 0_usize;
    let mut records = 0_usize;
    let mut handshakes = 0_usize;
    let mut buffer = Vec::new();
    let mut server_hello_raw = Vec::new();
    let mut server_random = [0_u8; 32];
    let mut version = 0_u16;
    let mut cipher_suite = 0_u16;
    let mut certificates = Vec::new();
    let mut extended_master_secret = false;
    let mut server_done = false;

    while !server_done {
        if records >= MAX_RECORDS || handshakes >= MAX_HANDSHAKES {
            return Err(LegacyError::TooLarge);
        }
        let record = read_record(stream, &mut total)?.ok_or(LegacyError::Unsupported(
            "peer closed before ServerHelloDone",
        ))?;
        records = records.saturating_add(1);
        match record.content_type {
            22 => buffer.extend_from_slice(&record.payload),
            21 => return Err(LegacyError::Unsupported("server alert")),
            20 => return Err(LegacyError::Unsupported("unexpected ChangeCipherSpec")),
            _ => continue,
        }
        while let Some((message_type, body, raw)) = next_handshake(&mut buffer)? {
            handshakes = handshakes.saturating_add(1);
            if handshakes > MAX_HANDSHAKES {
                return Err(LegacyError::TooLarge);
            }
            transcript.extend_from_slice(&raw);
            match message_type {
                2 => {
                    let hello = parse_server_hello(&body)?;
                    if hello.version != expected_version {
                        return Err(LegacyError::Unsupported("server version"));
                    }
                    if hello.compression != 0 || cipher(hello.cipher_suite).is_none() {
                        return Err(LegacyError::Unsupported("server parameters"));
                    }
                    version = hello.version;
                    cipher_suite = hello.cipher_suite;
                    server_random = hello.random;
                    extended_master_secret = hello.extended_master_secret;
                    server_hello_raw = raw;
                }
                11 => certificates = parse_certificates(&body)?,
                12 => return Err(LegacyError::Unsupported("server key exchange")),
                13 => return Err(LegacyError::Unsupported("client certificate request")),
                14 => server_done = true,
                _ => {}
            }
        }
    }

    if version == 0 || cipher_suite == 0 {
        return Err(LegacyError::Unsupported("missing ServerHello"));
    }
    let info = cipher(cipher_suite).ok_or(LegacyError::Unsupported("cipher suite"))?;
    let leaf = certificates
        .first()
        .ok_or(LegacyError::Unsupported("missing server certificate"))?;
    let certificate = Certificate::parse(leaf)?;
    let spki = certificate.tbs().subject_public_key_info();
    let key = RsaPublicKey::parse(spki.algorithm().oid(), spki.key().bytes())
        .map_err(|_error| LegacyError::Unsupported("non-RSA server certificate"))?;

    let mut entropy = Entropy::open()?;
    let mut premaster = [0_u8; 48];
    premaster[..2].copy_from_slice(&version.to_be_bytes());
    entropy.fill(&mut premaster[2..]).map_err(LegacyError::Io)?;
    let mut padding_seed = [0_u8; 32];
    entropy.fill(&mut padding_seed).map_err(LegacyError::Io)?;
    let mut encrypted_premaster = vec![0_u8; key.modulus().len()];
    encrypt_pkcs1_v1_5(
        key.modulus(),
        key.exponent(),
        &premaster,
        &padding_seed,
        &mut encrypted_premaster,
    )?;
    let mut key_exchange = Vec::with_capacity(encrypted_premaster.len().saturating_add(2));
    key_exchange.extend_from_slice(
        &u16::try_from(encrypted_premaster.len())
            .map_err(|_error| LegacyError::TooLarge)?
            .to_be_bytes(),
    );
    key_exchange.extend_from_slice(&encrypted_premaster);
    let client_key_message = handshake_message(16, &key_exchange);
    write_plain(stream, 22, version, &client_key_message)?;
    transcript.extend_from_slice(&client_key_message);

    let mut master = [0_u8; 48];
    if expected_version == SSL3 {
        let mut randoms = Vec::with_capacity(64);
        randoms.extend_from_slice(client_random);
        randoms.extend_from_slice(&server_random);
        let expanded = ssl3_expand(&premaster, &randoms, 48)?;
        master.copy_from_slice(&expanded);
    } else if extended_master_secret {
        let session_hash = legacy_transcript_hash(&transcript);
        legacy_prf(
            &premaster,
            b"extended master secret",
            &session_hash,
            &mut master,
        )?;
    } else {
        let mut seed = Vec::with_capacity(64);
        seed.extend_from_slice(client_random);
        seed.extend_from_slice(&server_random);
        legacy_prf(&premaster, b"master secret", &seed, &mut master)?;
    }

    let key_block_len = info
        .mac_len
        .saturating_add(info.key_len)
        .saturating_add(info.iv_len)
        .saturating_mul(2);
    let key_block = if expected_version == SSL3 {
        let mut randoms = Vec::with_capacity(64);
        randoms.extend_from_slice(&server_random);
        randoms.extend_from_slice(client_random);
        ssl3_expand(&master, &randoms, key_block_len)?
    } else {
        let mut expand_seed = Vec::with_capacity(64);
        expand_seed.extend_from_slice(&server_random);
        expand_seed.extend_from_slice(client_random);
        let mut block = vec![0_u8; key_block_len];
        legacy_prf(&master, b"key expansion", &expand_seed, &mut block)?;
        block
    };

    let mut offset = 0_usize;
    let client_mac = take(&key_block, &mut offset, info.mac_len)?;
    let server_mac = take(&key_block, &mut offset, info.mac_len)?;
    let client_key = take(&key_block, &mut offset, info.key_len)?;
    let server_key = take(&key_block, &mut offset, info.key_len)?;
    let mut client_iv = take(&key_block, &mut offset, info.iv_len)?;
    let mut server_iv = take(&key_block, &mut offset, info.iv_len)?;

    let client_verify = if expected_version == SSL3 {
        ssl3_finished(&transcript, *b"CLNT", &master)
    } else {
        let client_hash = legacy_transcript_hash(&transcript);
        let mut verify = [0_u8; 12];
        legacy_prf(&master, b"client finished", &client_hash, &mut verify)?;
        verify.to_vec()
    };
    let client_finished = handshake_message(20, &client_verify);
    let client_record = encrypt_record(
        &info,
        &client_key,
        &client_mac,
        &mut client_iv,
        0,
        22,
        version,
        &client_finished,
        version == TLS11,
        &mut entropy,
    )?;
    write_plain(stream, 20, version, &[1])?;
    write_record(stream, 22, version, &client_record)?;
    transcript.extend_from_slice(&client_finished);

    let expected_server_verify = if expected_version == SSL3 {
        ssl3_finished(&transcript, *b"SRVR", &master)
    } else {
        let server_hash = legacy_transcript_hash(&transcript);
        let mut verify = [0_u8; 12];
        legacy_prf(&master, b"server finished", &server_hash, &mut verify)?;
        verify.to_vec()
    };

    let mut change_cipher = false;
    let mut server_sequence = 0_u64;
    let mut finished_verified = false;
    while !finished_verified {
        if records >= MAX_RECORDS {
            return Err(LegacyError::TooLarge);
        }
        let record = read_record(stream, &mut total)?.ok_or(LegacyError::Unsupported(
            "peer closed before server Finished",
        ))?;
        records = records.saturating_add(1);
        match record.content_type {
            20 => {
                if record.payload != [1] {
                    return Err(LegacyError::Unsupported("ChangeCipherSpec value"));
                }
                change_cipher = true;
            }
            21 => return Err(LegacyError::Unsupported("server alert")),
            22 if change_cipher => {
                let plaintext = decrypt_record(
                    &info,
                    &server_key,
                    &server_mac,
                    &mut server_iv,
                    server_sequence,
                    22,
                    version,
                    &record.payload,
                    version == TLS11,
                )?;
                server_sequence = server_sequence.saturating_add(1);
                let mut reader = Reader::new(&plaintext);
                let handshake = Handshake::read(&mut reader, MAX_HANDSHAKE_BYTES)?;
                if !reader.is_empty() || handshake.message_type() != HandshakeType::Finished {
                    return Err(LegacyError::Unsupported("expected server Finished"));
                }
                if !constant_time_equal(handshake.body(), &expected_server_verify) {
                    return Err(LegacyError::AuthenticationFailed);
                }
                finished_verified = true;
            }
            _ => {}
        }
    }

    Ok(LegacyOutcome {
        server_hello: server_hello_raw,
        certificates,
        version,
        cipher_suite,
        extended_master_secret,
        finished_verified,
        records,
        handshakes,
    })
}

struct Record {
    content_type: u8,
    payload: Vec<u8>,
}

fn read_record<S: Read>(stream: &mut S, total: &mut usize) -> Result<Option<Record>, LegacyError> {
    let mut header = [0_u8; 5];
    match stream.read(&mut header[..1])? {
        0 => return Ok(None),
        1 => {}
        _ => return Err(LegacyError::Unsupported("short record header")),
    }
    stream.read_exact(&mut header[1..])?;
    let length = usize::from(u16::from_be_bytes([header[3], header[4]]));
    if length > MAX_TLS_RECORD_PAYLOAD {
        return Err(LegacyError::TooLarge);
    }
    *total = total.saturating_add(length.saturating_add(5));
    if *total > MAX_TOTAL_BYTES {
        return Err(LegacyError::TooLarge);
    }
    let mut payload = vec![0_u8; length];
    stream.read_exact(&mut payload)?;
    Ok(Some(Record {
        content_type: header[0],
        payload,
    }))
}

type HandshakeMessage = (u8, Vec<u8>, Vec<u8>);

fn next_handshake(buffer: &mut Vec<u8>) -> Result<Option<HandshakeMessage>, LegacyError> {
    if buffer.len() < 4 {
        return Ok(None);
    }
    let length_bytes: [u8; 3] = buffer[1..4].try_into().map_err(|_| LegacyError::TooLarge)?;
    let length = usize::try_from(u32::from_be_bytes([
        0,
        length_bytes[0],
        length_bytes[1],
        length_bytes[2],
    ]))
    .map_err(|_error| LegacyError::TooLarge)?;
    if length > MAX_HANDSHAKE_BYTES {
        return Err(LegacyError::TooLarge);
    }
    let total = length.saturating_add(4);
    if buffer.len() < total {
        return Ok(None);
    }
    let raw: Vec<u8> = buffer.drain(..total).collect();
    let message_type = raw[0];
    let body = raw[4..].to_vec();
    Ok(Some((message_type, body, raw)))
}

struct ServerHello {
    version: u16,
    random: [u8; 32],
    cipher_suite: u16,
    compression: u8,
    extended_master_secret: bool,
}

fn parse_server_hello(body: &[u8]) -> Result<ServerHello, LegacyError> {
    let mut reader = Reader::new(body);
    let version = reader.read_u16_be()?;
    let random: [u8; 32] = reader
        .read_bytes(32)?
        .try_into()
        .map_err(|_error| LegacyError::Unsupported("server random"))?;
    let session_length = usize::from(reader.read_u8()?);
    let _session = reader.read_bytes(session_length)?;
    let cipher_suite = reader.read_u16_be()?;
    let compression = reader.read_u8()?;
    let mut extended_master_secret = false;
    if !reader.is_empty() {
        let extensions_length = usize::from(reader.read_u16_be()?);
        let extensions = reader.read_bytes(extensions_length)?;
        if !reader.is_empty() {
            return Err(LegacyError::Unsupported("ServerHello extensions"));
        }
        let mut extensions = Reader::new(extensions);
        while !extensions.is_empty() {
            let extension_type = extensions.read_u16_be()?;
            let length = usize::from(extensions.read_u16_be()?);
            let value = extensions.read_bytes(length)?;
            if extension_type == 23 {
                if !value.is_empty() {
                    return Err(LegacyError::Unsupported("extended master secret value"));
                }
                extended_master_secret = true;
            }
        }
    }
    Ok(ServerHello {
        version,
        random,
        cipher_suite,
        compression,
        extended_master_secret,
    })
}

fn parse_certificates(body: &[u8]) -> Result<Vec<Vec<u8>>, LegacyError> {
    let mut reader = Reader::new(body);
    let list_length =
        usize::try_from(reader.read_u24_be()?).map_err(|_error| LegacyError::TooLarge)?;
    let list = reader.read_bytes(list_length)?;
    if !reader.is_empty() {
        return Err(LegacyError::Unsupported("certificate framing"));
    }
    let mut certificates = Vec::new();
    let mut list = Reader::new(list);
    while !list.is_empty() {
        let length =
            usize::try_from(list.read_u24_be()?).map_err(|_error| LegacyError::TooLarge)?;
        let der = list.read_bytes(length)?;
        if der.is_empty() {
            return Err(LegacyError::Unsupported("empty certificate"));
        }
        certificates.push(der.to_vec());
        if certificates.len() > 64 {
            return Err(LegacyError::TooLarge);
        }
    }
    Ok(certificates)
}

fn handshake_message(kind: u8, body: &[u8]) -> Vec<u8> {
    let mut output = Vec::with_capacity(body.len().saturating_add(4));
    output.push(kind);
    output.extend_from_slice(&u32::try_from(body.len()).unwrap_or(0).to_be_bytes()[1..]);
    output.extend_from_slice(body);
    output
}

fn write_plain<S: Write>(
    stream: &mut S,
    content_type: u8,
    version: u16,
    payload: &[u8],
) -> Result<(), LegacyError> {
    write_record(stream, content_type, version, payload)
}

fn write_record<S: Write>(
    stream: &mut S,
    content_type: u8,
    version: u16,
    payload: &[u8],
) -> Result<(), LegacyError> {
    let length = u16::try_from(payload.len()).map_err(|_error| LegacyError::TooLarge)?;
    let mut header = [0_u8; 5];
    header[0] = content_type;
    header[1..3].copy_from_slice(&version.to_be_bytes());
    header[3..5].copy_from_slice(&length.to_be_bytes());
    stream.write_all(&header)?;
    stream.write_all(payload)?;
    Ok(())
}

fn take(block: &[u8], offset: &mut usize, length: usize) -> Result<Vec<u8>, LegacyError> {
    let end = offset.checked_add(length).ok_or(LegacyError::TooLarge)?;
    let value = block
        .get(*offset..end)
        .ok_or(LegacyError::TooLarge)?
        .to_vec();
    *offset = end;
    Ok(value)
}

fn ssl3_expand(secret: &[u8], randoms: &[u8], length: usize) -> Result<Vec<u8>, LegacyError> {
    let mut output = Vec::with_capacity(length);
    let mut counter = 1_usize;
    while output.len() < length {
        let mut input = Vec::with_capacity(
            counter
                .saturating_add(secret.len())
                .saturating_add(randoms.len()),
        );
        let label = b'A'.saturating_add(u8::try_from(counter.saturating_sub(1)).unwrap_or(25));
        input.resize(counter, label);
        input.extend_from_slice(secret);
        input.extend_from_slice(randoms);
        let inner = sha1(&input);
        let mut md5_input = Vec::with_capacity(secret.len().saturating_add(inner.len()));
        md5_input.extend_from_slice(secret);
        md5_input.extend_from_slice(&inner);
        output.extend_from_slice(&md5(&md5_input));
        counter = counter.checked_add(1).ok_or(LegacyError::TooLarge)?;
        if counter > 16 {
            return Err(LegacyError::TooLarge);
        }
    }
    output.truncate(length);
    Ok(output)
}

fn ssl3_finished(transcript: &[u8], sender: [u8; 4], master: &[u8]) -> Vec<u8> {
    let mut md5_input = Vec::with_capacity(
        transcript
            .len()
            .saturating_add(sender.len())
            .saturating_add(master.len())
            .saturating_add(48),
    );
    md5_input.extend_from_slice(transcript);
    md5_input.extend_from_slice(&sender);
    md5_input.extend_from_slice(master);
    md5_input.extend_from_slice(&[0x36_u8; 48]);
    let md5_hash = md5(&md5_input);
    let mut sha1_input = Vec::with_capacity(
        transcript
            .len()
            .saturating_add(sender.len())
            .saturating_add(master.len())
            .saturating_add(48),
    );
    sha1_input.extend_from_slice(transcript);
    sha1_input.extend_from_slice(&sender);
    sha1_input.extend_from_slice(master);
    sha1_input.extend_from_slice(&[0x5c_u8; 48]);
    let sha1_hash = sha1(&sha1_input);
    let mut output = Vec::with_capacity(36);
    output.extend_from_slice(&md5_hash);
    output.extend_from_slice(&sha1_hash);
    output
}

#[allow(clippy::unnecessary_wraps)]
fn legacy_prf(
    secret: &[u8],
    label: &[u8],
    seed: &[u8],
    output: &mut [u8],
) -> Result<(), LegacyError> {
    let mut combined = Vec::with_capacity(label.len().saturating_add(seed.len()));
    combined.extend_from_slice(label);
    combined.extend_from_slice(seed);
    let split = secret.len().saturating_add(1) / 2;
    let (md5_secret, sha1_secret) = secret.split_at(split);
    let md5_stream = p_hash_md5(md5_secret, &combined, output.len());
    let sha1_stream = p_hash_sha1(sha1_secret, &combined, output.len());
    for ((slot, md5_byte), sha1_byte) in output.iter_mut().zip(md5_stream).zip(sha1_stream) {
        *slot = md5_byte ^ sha1_byte;
    }
    Ok(())
}

fn p_hash_md5(secret: &[u8], seed: &[u8], length: usize) -> Vec<u8> {
    let mut output = Vec::with_capacity(length);
    let mut a = hmac_md5(secret, seed);
    while output.len() < length {
        let mut input = Vec::with_capacity(a.len().saturating_add(seed.len()));
        input.extend_from_slice(&a);
        input.extend_from_slice(seed);
        output.extend_from_slice(&hmac_md5(secret, &input));
        a = hmac_md5(secret, &a);
    }
    output.truncate(length);
    output
}

fn p_hash_sha1(secret: &[u8], seed: &[u8], length: usize) -> Vec<u8> {
    let mut output = Vec::with_capacity(length);
    let mut a = hmac_sha1(secret, seed);
    while output.len() < length {
        let mut input = Vec::with_capacity(a.len().saturating_add(seed.len()));
        input.extend_from_slice(&a);
        input.extend_from_slice(seed);
        output.extend_from_slice(&hmac_sha1(secret, &input));
        a = hmac_sha1(secret, &a);
    }
    output.truncate(length);
    output
}

fn legacy_transcript_hash(transcript: &[u8]) -> Vec<u8> {
    let mut hash = Vec::with_capacity(36);
    hash.extend_from_slice(&md5(transcript));
    hash.extend_from_slice(&sha1(transcript));
    hash
}

fn record_mac(
    key: &[u8],
    sequence: u64,
    content_type: u8,
    version: u16,
    plaintext: &[u8],
) -> Result<[u8; 20], LegacyError> {
    if version == SSL3 {
        let mut inner = Vec::with_capacity(plaintext.len().saturating_add(64));
        inner.extend_from_slice(key);
        inner.extend_from_slice(&[0x36_u8; 40]);
        inner.extend_from_slice(&sequence.to_be_bytes());
        inner.push(content_type);
        inner.extend_from_slice(
            &u16::try_from(plaintext.len())
                .map_err(|_error| LegacyError::TooLarge)?
                .to_be_bytes(),
        );
        inner.extend_from_slice(plaintext);
        let inner_hash = sha1(&inner);
        let mut outer = Vec::with_capacity(key.len().saturating_add(64));
        outer.extend_from_slice(key);
        outer.extend_from_slice(&[0x5c_u8; 40]);
        outer.extend_from_slice(&inner_hash);
        return Ok(sha1(&outer));
    }
    let mut input = Vec::with_capacity(plaintext.len().saturating_add(13));
    input.extend_from_slice(&sequence.to_be_bytes());
    input.push(content_type);
    input.extend_from_slice(&version.to_be_bytes());
    input.extend_from_slice(
        &u16::try_from(plaintext.len())
            .map_err(|_error| LegacyError::TooLarge)?
            .to_be_bytes(),
    );
    input.extend_from_slice(plaintext);
    Ok(hmac_sha1(key, &input))
}

#[allow(clippy::too_many_arguments)]
fn encrypt_record(
    info: &Cipher,
    key: &[u8],
    mac_key: &[u8],
    state_iv: &mut Vec<u8>,
    sequence: u64,
    content_type: u8,
    version: u16,
    plaintext: &[u8],
    explicit_iv: bool,
    entropy: &mut Entropy,
) -> Result<Vec<u8>, LegacyError> {
    let mac = record_mac(mac_key, sequence, content_type, version, plaintext)?;
    let mut fragment = Vec::with_capacity(
        plaintext
            .len()
            .saturating_add(mac.len())
            .saturating_add(info.block_len),
    );
    fragment.extend_from_slice(plaintext);
    fragment.extend_from_slice(&mac);
    let padding_length =
        (info.block_len - (fragment.len().saturating_add(1)) % info.block_len) % info.block_len;
    fragment.resize(
        fragment
            .len()
            .saturating_add(padding_length)
            .saturating_add(1),
        u8::try_from(padding_length).unwrap_or(0),
    );
    let mut iv = if explicit_iv {
        let mut value = vec![0_u8; info.iv_len];
        entropy.fill(&mut value).map_err(LegacyError::Io)?;
        value
    } else {
        state_iv.clone()
    };
    encrypt_cbc(info, key, &iv, &mut fragment)?;
    if !explicit_iv {
        *state_iv = fragment[fragment.len().saturating_sub(info.iv_len)..].to_vec();
    }
    if explicit_iv {
        let mut output = Vec::with_capacity(iv.len().saturating_add(fragment.len()));
        output.append(&mut iv);
        output.extend_from_slice(&fragment);
        Ok(output)
    } else {
        Ok(fragment)
    }
}

#[allow(clippy::too_many_arguments)]
fn decrypt_record(
    info: &Cipher,
    key: &[u8],
    mac_key: &[u8],
    state_iv: &mut Vec<u8>,
    sequence: u64,
    content_type: u8,
    version: u16,
    payload: &[u8],
    explicit_iv: bool,
) -> Result<Vec<u8>, LegacyError> {
    let (iv, ciphertext) = if explicit_iv {
        let iv = payload
            .get(..info.iv_len)
            .ok_or(LegacyError::TooLarge)?
            .to_vec();
        (iv, payload.get(info.iv_len..).ok_or(LegacyError::TooLarge)?)
    } else {
        (state_iv.clone(), payload)
    };
    if ciphertext.is_empty() || ciphertext.len() % info.block_len != 0 {
        return Err(LegacyError::Unsupported("record length"));
    }
    let mut fragment = ciphertext.to_vec();
    decrypt_cbc(info, key, &iv, &mut fragment)?;
    if !explicit_iv {
        *state_iv = payload[payload.len().saturating_sub(info.iv_len)..].to_vec();
    }
    let padding = *fragment.last().ok_or(LegacyError::TooLarge)?;
    let padding_total = usize::from(padding).saturating_add(1);
    if padding_total > fragment.len()
        || fragment[fragment.len().saturating_sub(padding_total)..]
            .iter()
            .any(|byte| *byte != padding)
    {
        return Err(LegacyError::AuthenticationFailed);
    }
    fragment.truncate(fragment.len().saturating_sub(padding_total));
    if fragment.len() < info.mac_len {
        return Err(LegacyError::AuthenticationFailed);
    }
    let mac_offset = fragment.len().saturating_sub(info.mac_len);
    let received_mac = fragment[mac_offset..].to_vec();
    fragment.truncate(mac_offset);
    let expected_mac = record_mac(mac_key, sequence, content_type, version, &fragment)?;
    if !constant_time_equal(&received_mac, &expected_mac) {
        return Err(LegacyError::AuthenticationFailed);
    }
    Ok(fragment)
}

fn encrypt_cbc(info: &Cipher, key: &[u8], iv: &[u8], data: &mut [u8]) -> Result<(), LegacyError> {
    match info.kind {
        CipherKind::Aes128 => {
            let key: [u8; 16] = key
                .try_into()
                .map_err(|_| LegacyError::Unsupported("AES key"))?;
            let iv: [u8; 16] = iv
                .try_into()
                .map_err(|_| LegacyError::Unsupported("AES IV"))?;
            let cipher = Aes128::new(&key);
            cbc_encrypt_16(|block| cipher.encrypt_block(block), &iv, data)
        }
        CipherKind::Aes256 => {
            let key: [u8; 32] = key
                .try_into()
                .map_err(|_| LegacyError::Unsupported("AES key"))?;
            let iv: [u8; 16] = iv
                .try_into()
                .map_err(|_| LegacyError::Unsupported("AES IV"))?;
            let cipher = Aes256::new(&key);
            cbc_encrypt_16(|block| cipher.encrypt_block(block), &iv, data)
        }
        CipherKind::TripleDes => {
            let key: [u8; 24] = key
                .try_into()
                .map_err(|_| LegacyError::Unsupported("3DES key"))?;
            let iv: [u8; 8] = iv
                .try_into()
                .map_err(|_| LegacyError::Unsupported("3DES IV"))?;
            let cipher = TripleDes::new_ede3(&key);
            cbc_encrypt_8(|block| cipher.encrypt_block(block), &iv, data)
        }
    }
}

fn decrypt_cbc(info: &Cipher, key: &[u8], iv: &[u8], data: &mut [u8]) -> Result<(), LegacyError> {
    match info.kind {
        CipherKind::Aes128 => {
            let key: [u8; 16] = key
                .try_into()
                .map_err(|_| LegacyError::Unsupported("AES key"))?;
            let iv: [u8; 16] = iv
                .try_into()
                .map_err(|_| LegacyError::Unsupported("AES IV"))?;
            let cipher = Aes128::new(&key);
            cbc_decrypt_16(|block| cipher.decrypt_block(block), &iv, data)
        }
        CipherKind::Aes256 => {
            let key: [u8; 32] = key
                .try_into()
                .map_err(|_| LegacyError::Unsupported("AES key"))?;
            let iv: [u8; 16] = iv
                .try_into()
                .map_err(|_| LegacyError::Unsupported("AES IV"))?;
            let cipher = Aes256::new(&key);
            cbc_decrypt_16(|block| cipher.decrypt_block(block), &iv, data)
        }
        CipherKind::TripleDes => {
            let key: [u8; 24] = key
                .try_into()
                .map_err(|_| LegacyError::Unsupported("3DES key"))?;
            let iv: [u8; 8] = iv
                .try_into()
                .map_err(|_| LegacyError::Unsupported("3DES IV"))?;
            let cipher = TripleDes::new_ede3(&key);
            cbc_decrypt_8(|block| cipher.decrypt_block(block), &iv, data)
        }
    }
}

fn cbc_encrypt_16<F>(encrypt: F, iv: &[u8; 16], data: &mut [u8]) -> Result<(), LegacyError>
where
    F: Fn(&[u8; 16]) -> [u8; 16],
{
    if data.is_empty() || data.len() % 16 != 0 {
        return Err(LegacyError::Unsupported("CBC block size"));
    }
    let mut previous = *iv;
    for chunk in data.chunks_exact_mut(16) {
        let mut value: [u8; 16] = chunk.try_into().map_err(|_| LegacyError::TooLarge)?;
        for (byte, mask) in value.iter_mut().zip(previous.iter()) {
            *byte ^= mask;
        }
        let encrypted = encrypt(&value);
        chunk.copy_from_slice(&encrypted);
        previous = encrypted;
    }
    Ok(())
}

fn cbc_decrypt_16<F>(decrypt: F, iv: &[u8; 16], data: &mut [u8]) -> Result<(), LegacyError>
where
    F: Fn(&[u8; 16]) -> [u8; 16],
{
    if data.is_empty() || data.len() % 16 != 0 {
        return Err(LegacyError::Unsupported("CBC block size"));
    }
    let mut previous = *iv;
    for chunk in data.chunks_exact_mut(16) {
        let ciphertext: [u8; 16] = chunk.try_into().map_err(|_| LegacyError::TooLarge)?;
        let mut decrypted = decrypt(&ciphertext);
        for (byte, mask) in decrypted.iter_mut().zip(previous.iter()) {
            *byte ^= mask;
        }
        chunk.copy_from_slice(&decrypted);
        previous = ciphertext;
    }
    Ok(())
}

#[allow(clippy::trivially_copy_pass_by_ref)]
fn cbc_encrypt_8<F>(encrypt: F, iv: &[u8; 8], data: &mut [u8]) -> Result<(), LegacyError>
where
    F: Fn(&[u8; 8]) -> [u8; 8],
{
    if data.is_empty() || data.len() % 8 != 0 {
        return Err(LegacyError::Unsupported("CBC block size"));
    }
    let mut previous = *iv;
    for chunk in data.chunks_exact_mut(8) {
        let mut value: [u8; 8] = chunk.try_into().map_err(|_| LegacyError::TooLarge)?;
        for (byte, mask) in value.iter_mut().zip(previous.iter()) {
            *byte ^= mask;
        }
        let encrypted = encrypt(&value);
        chunk.copy_from_slice(&encrypted);
        previous = encrypted;
    }
    Ok(())
}

#[allow(clippy::trivially_copy_pass_by_ref)]
fn cbc_decrypt_8<F>(decrypt: F, iv: &[u8; 8], data: &mut [u8]) -> Result<(), LegacyError>
where
    F: Fn(&[u8; 8]) -> [u8; 8],
{
    if data.is_empty() || data.len() % 8 != 0 {
        return Err(LegacyError::Unsupported("CBC block size"));
    }
    let mut previous = *iv;
    for chunk in data.chunks_exact_mut(8) {
        let ciphertext: [u8; 8] = chunk.try_into().map_err(|_| LegacyError::TooLarge)?;
        let mut decrypted = decrypt(&ciphertext);
        for (byte, mask) in decrypted.iter_mut().zip(previous.iter()) {
            *byte ^= mask;
        }
        chunk.copy_from_slice(&decrypted);
        previous = ciphertext;
    }
    Ok(())
}

fn constant_time_equal(left: &[u8], right: &[u8]) -> bool {
    if left.len() != right.len() {
        return false;
    }
    let mut difference = 0_u8;
    for (a, b) in left.iter().zip(right) {
        difference |= a ^ b;
    }
    difference == 0
}

#[cfg(test)]
mod tests {
    #![allow(clippy::expect_used)]

    use super::ssl3_expand;

    #[test]
    fn ssl3_prf_matches_interop_vector() {
        let premaster = {
            let mut value = [0_u8; 48];
            value[..2].copy_from_slice(&[0x03, 0x00]);
            value[2..].fill(0x11);
            value
        };
        let client_random = [0x22_u8; 32];
        let server_random = [0x33_u8; 32];
        let mut randoms = Vec::new();
        randoms.extend_from_slice(&client_random);
        randoms.extend_from_slice(&server_random);
        let master = ssl3_expand(&premaster, &randoms, 48).expect("master");
        assert_eq!(
            master,
            [
                0xc9, 0x3d, 0xe6, 0x1b, 0xc3, 0x3f, 0xdd, 0x6b, 0x97, 0xa5, 0x33, 0x8f, 0xc5, 0x40,
                0xb9, 0x2a, 0x9a, 0xe6, 0x6e, 0x14, 0x7c, 0x2e, 0xe0, 0xe9, 0x5c, 0x2a, 0x15, 0xed,
                0x8d, 0xa7, 0xb6, 0x61, 0x11, 0x0d, 0xed, 0x24, 0x97, 0x2b, 0xa0, 0x2c, 0x7e, 0xf9,
                0xb4, 0x49, 0x6c, 0x9f, 0xc5, 0x3c
            ]
        );
        let mut key_randoms = Vec::new();
        key_randoms.extend_from_slice(&server_random);
        key_randoms.extend_from_slice(&client_random);
        let key_block: [u8; 8] = ssl3_expand(&master, &key_randoms, 8)
            .expect("key block")
            .try_into()
            .expect("length");
        assert_eq!(key_block, [0x71, 0x46, 0xae, 0xf5, 0x92, 0xf5, 0xc2, 0x98]);
    }
}
