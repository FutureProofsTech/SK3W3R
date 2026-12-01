//! TLS 1.3 key schedule and record protection (RFC 8446).
//!
//! Supports the three mandatory cipher suites: `TLS_AES_128_GCM_SHA256`,
//! `TLS_AES_256_GCM_SHA384`, and `TLS_CHACHA20_POLY1305_SHA256`. The key
//! schedule follows the full 1-RTT no-PSK path: early secret, derived secret,
//! handshake secret, and the client/server handshake traffic secrets.

use crate::crypto::chacha20poly1305::{self, TAG_BYTES};
use crate::crypto::gcm;
use crate::crypto::hkdf::{hkdf_expand, hkdf_expand_sha384, hkdf_extract, hkdf_extract_sha384};
use crate::crypto::hmac::{hmac_sha256, hmac_sha384};
use crate::crypto::sha256::sha256;
use crate::crypto::sha512::sha384;
use crate::error::Error;
use crate::wire::writer::Writer;

/// `TLS_AES_128_GCM_SHA256`.
pub const CIPHER_AES_128_GCM_SHA256: u16 = 0x1301;

/// `TLS_AES_256_GCM_SHA384`.
pub const CIPHER_AES_256_GCM_SHA384: u16 = 0x1302;

/// `TLS_CHACHA20_POLY1305_SHA256`.
pub const CIPHER_CHACHA20_POLY1305_SHA256: u16 = 0x1303;

/// AEAD key for one traffic direction.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
#[non_exhaustive]
pub struct TrafficKeys {
    key: [u8; 32],
    iv: [u8; 12],
    sn_key: [u8; 32],
    cipher_suite: u16,
}

impl TrafficKeys {
    /// Returns the 32-byte key buffer. Only [`Self::key_len`] bytes are used.
    #[inline]
    #[must_use]
    pub const fn key(&self) -> &[u8; 32] {
        &self.key
    }

    /// Returns the number of significant key bytes.
    #[inline]
    #[must_use]
    pub const fn key_len(&self) -> usize {
        if self.cipher_suite == CIPHER_AES_128_GCM_SHA256 {
            16
        } else {
            32
        }
    }

    /// Returns the 12-byte record IV.
    #[inline]
    #[must_use]
    pub const fn iv(&self) -> &[u8; 12] {
        &self.iv
    }

    /// Returns the record-sequence masking key buffer. Only [`Self::key_len`]
    /// bytes are used.
    #[inline]
    #[must_use]
    pub const fn sn_key(&self) -> &[u8; 32] {
        &self.sn_key
    }

    /// Returns the negotiated cipher suite.
    #[inline]
    #[must_use]
    pub const fn cipher_suite(&self) -> u16 {
        self.cipher_suite
    }
}

/// Derived TLS 1.3 handshake keys.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
#[non_exhaustive]
pub struct HandshakeKeys {
    client: TrafficKeys,
    server: TrafficKeys,
    client_finished: [u8; 48],
    server_finished: [u8; 48],
    hash_length: usize,
}

impl HandshakeKeys {
    /// Returns the client handshake traffic keys.
    #[inline]
    #[must_use]
    pub const fn client(&self) -> &TrafficKeys {
        &self.client
    }

    /// Returns the server handshake traffic keys.
    #[inline]
    #[must_use]
    pub const fn server(&self) -> &TrafficKeys {
        &self.server
    }

    /// Returns the client `Finished` key for the negotiated hash.
    #[inline]
    #[must_use]
    pub fn client_finished(&self) -> &[u8] {
        self.client_finished.get(..self.hash_length).unwrap_or(&[])
    }

    /// Returns the server `Finished` key for the negotiated hash.
    #[inline]
    #[must_use]
    pub fn server_finished(&self) -> &[u8] {
        self.server_finished.get(..self.hash_length).unwrap_or(&[])
    }

    /// Returns the transcript hash length for the negotiated suite.
    #[inline]
    #[must_use]
    pub const fn hash_length(&self) -> usize {
        self.hash_length
    }
}

/// Derived TLS 1.3 application traffic keys.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
#[non_exhaustive]
pub struct ApplicationKeys {
    client: TrafficKeys,
    server: TrafficKeys,
}

impl ApplicationKeys {
    /// Returns the client application traffic keys.
    #[inline]
    #[must_use]
    pub const fn client(&self) -> &TrafficKeys {
        &self.client
    }

    /// Returns the server application traffic keys.
    #[inline]
    #[must_use]
    pub const fn server(&self) -> &TrafficKeys {
        &self.server
    }
}

/// Derives the TLS 1.3 application traffic keys.
///
/// `transcript_hash` must cover the handshake through the server `Finished`.
///
/// # Errors
///
/// Returns key-schedule expansion errors, [`Error::Invariant`] for a transcript
/// hash of the wrong length, or [`Error::UnsupportedCipherSuite`].
#[inline]
#[must_use = "the result must be handled"]
pub fn derive_application_keys(
    cipher_suite: u16,
    shared_secret: &[u8],
    transcript_hash: &[u8],
) -> Result<ApplicationKeys, Error> {
    let hash_length = match cipher_suite {
        CIPHER_AES_128_GCM_SHA256 | CIPHER_CHACHA20_POLY1305_SHA256 => 32,
        CIPHER_AES_256_GCM_SHA384 => 48,
        _ => return Err(Error::UnsupportedCipherSuite),
    };
    if transcript_hash.len() != hash_length {
        return Err(Error::Invariant);
    }

    let mut empty_hash = [0_u8; 48];
    if cipher_suite == CIPHER_AES_256_GCM_SHA384 {
        let digest = sha384(b"");
        if let Some(target) = empty_hash.get_mut(..48) {
            for (destination, &byte) in target.iter_mut().zip(digest.iter()) {
                *destination = byte;
            }
        }
    } else {
        let digest = sha256(b"");
        if let Some(target) = empty_hash.get_mut(..32) {
            for (destination, &byte) in target.iter_mut().zip(digest.iter()) {
                *destination = byte;
            }
        }
    }
    let empty_hash = empty_hash.get(..hash_length).ok_or(Error::Invariant)?;
    let zeros = [0_u8; 48];
    let zero_slice = zeros.get(..hash_length).ok_or(Error::Invariant)?;

    let early_secret = extract(cipher_suite, zero_slice, zero_slice)?;
    let early_slice = early_secret.get(..hash_length).ok_or(Error::Invariant)?;
    let mut derived = [0_u8; 48];
    expand_label_with(
        cipher_suite,
        early_slice,
        b"derived",
        empty_hash,
        derived.get_mut(..hash_length).ok_or(Error::Invariant)?,
    )?;
    let handshake_secret = extract(
        cipher_suite,
        derived.get(..hash_length).ok_or(Error::Invariant)?,
        shared_secret,
    )?;
    let handshake_slice = handshake_secret
        .get(..hash_length)
        .ok_or(Error::Invariant)?;

    let mut master_derived = [0_u8; 48];
    expand_label_with(
        cipher_suite,
        handshake_slice,
        b"derived",
        empty_hash,
        master_derived
            .get_mut(..hash_length)
            .ok_or(Error::Invariant)?,
    )?;
    let master_secret = extract(
        cipher_suite,
        master_derived.get(..hash_length).ok_or(Error::Invariant)?,
        zero_slice,
    )?;
    let master_slice = master_secret.get(..hash_length).ok_or(Error::Invariant)?;

    let mut client_secret = [0_u8; 48];
    expand_label_with(
        cipher_suite,
        master_slice,
        b"c ap traffic",
        transcript_hash,
        client_secret
            .get_mut(..hash_length)
            .ok_or(Error::Invariant)?,
    )?;
    let mut server_secret = [0_u8; 48];
    expand_label_with(
        cipher_suite,
        master_slice,
        b"s ap traffic",
        transcript_hash,
        server_secret
            .get_mut(..hash_length)
            .ok_or(Error::Invariant)?,
    )?;

    Ok(ApplicationKeys {
        client: traffic_keys(
            client_secret.get(..hash_length).ok_or(Error::Invariant)?,
            cipher_suite,
            b"tls13 ",
        )?,
        server: traffic_keys(
            server_secret.get(..hash_length).ok_or(Error::Invariant)?,
            cipher_suite,
            b"tls13 ",
        )?,
    })
}

/// HKDF-Expand-Label with SHA-256.
///
/// # Errors
///
/// Returns [`Error::LimitExceeded`] when the label or context is too large for
/// the bounded `HkdfLabel` buffer, or an HKDF expansion error.
#[inline]
#[must_use = "the result must be handled"]
pub fn expand_label(
    secret: &[u8],
    label: &[u8],
    context: &[u8],
    output: &mut [u8],
) -> Result<(), Error> {
    expand_label_with(CIPHER_AES_128_GCM_SHA256, secret, label, context, output)
}

/// HKDF-Expand-Label with SHA-384.
///
/// # Errors
///
/// Returns [`Error::LimitExceeded`] when the label or context is too large for
/// the bounded `HkdfLabel` buffer, or an HKDF expansion error.
#[inline]
#[must_use = "the result must be handled"]
pub fn expand_label_sha384(
    secret: &[u8],
    label: &[u8],
    context: &[u8],
    output: &mut [u8],
) -> Result<(), Error> {
    expand_label_with(CIPHER_AES_256_GCM_SHA384, secret, label, context, output)
}

fn expand_label_with(
    cipher_suite: u16,
    secret: &[u8],
    label: &[u8],
    context: &[u8],
    output: &mut [u8],
) -> Result<(), Error> {
    expand_label_with_prefix(cipher_suite, secret, b"tls13 ", label, context, output)
}

fn expand_label_with_prefix(
    cipher_suite: u16,
    secret: &[u8],
    prefix: &[u8],
    label: &[u8],
    context: &[u8],
    output: &mut [u8],
) -> Result<(), Error> {
    let mut storage = [0_u8; 256];
    let mut writer = Writer::new(&mut storage);

    writer.write_u16(u16::try_from(output.len()).map_err(|_error| Error::LengthOverflow)?)?;
    let label_length = prefix
        .len()
        .checked_add(label.len())
        .ok_or(Error::LengthOverflow)?;
    writer.write_u8(u8::try_from(label_length).map_err(|_error| Error::LengthOverflow)?)?;
    writer.write_bytes(prefix)?;
    writer.write_bytes(label)?;
    writer.write_u8(u8::try_from(context.len()).map_err(|_error| Error::LengthOverflow)?)?;
    writer.write_bytes(context)?;
    let info_length = writer.position();
    let info = storage.get(..info_length).ok_or(Error::Invariant)?;

    match cipher_suite {
        CIPHER_AES_128_GCM_SHA256 | CIPHER_CHACHA20_POLY1305_SHA256 => {
            hkdf_expand(secret, info, output)
        }
        CIPHER_AES_256_GCM_SHA384 => hkdf_expand_sha384(secret, info, output),
        _ => Err(Error::UnsupportedCipherSuite),
    }
}

/// Derive-Secret with a completed SHA-256 transcript hash.
///
/// # Errors
///
/// Returns an [`expand_label`] error.
#[inline]
#[must_use = "the result must be handled"]
pub fn derive_secret(
    secret: &[u8],
    label: &[u8],
    transcript_hash: &[u8],
) -> Result<[u8; 32], Error> {
    let mut output = [0_u8; 32];
    expand_label(secret, label, transcript_hash, &mut output)?;
    Ok(output)
}

/// Derives the TLS 1.3 handshake traffic keys.
///
/// `cipher_suite` selects the AEAD, key length, and transcript hash. The
/// transcript hash is SHA-256 for `AES-128-GCM`/`ChaCha20-Poly1305` and
/// SHA-384 for `AES-256-GCM`.
///
/// # Errors
///
/// Returns key-schedule expansion errors, [`Error::Invariant`] for a transcript
/// hash of the wrong length, or [`Error::UnsupportedCipherSuite`].
#[inline]
#[must_use = "the result must be handled"]
pub fn derive_handshake_keys(
    cipher_suite: u16,
    shared_secret: &[u8],
    transcript_hash: &[u8],
) -> Result<HandshakeKeys, Error> {
    derive_handshake_keys_with_prefix(cipher_suite, shared_secret, transcript_hash, b"tls13 ")
}

/// Derives TLS/DTLS 1.3 handshake traffic keys with an explicit label prefix.
///
/// DTLS 1.3 uses `dtls13`; TLS 1.3 uses `tls13 `.
///
/// # Errors
///
/// Returns the same errors as [`derive_handshake_keys`].
#[inline]
#[allow(clippy::too_many_lines)] // The bounded TLS/DTLS key schedule is kept together.
#[must_use = "the result must be handled"]
pub fn derive_handshake_keys_with_prefix(
    cipher_suite: u16,
    shared_secret: &[u8],
    transcript_hash: &[u8],
    prefix: &[u8],
) -> Result<HandshakeKeys, Error> {
    let hash_length = match cipher_suite {
        CIPHER_AES_128_GCM_SHA256 | CIPHER_CHACHA20_POLY1305_SHA256 => 32,
        CIPHER_AES_256_GCM_SHA384 => 48,
        _ => return Err(Error::UnsupportedCipherSuite),
    };
    if transcript_hash.len() != hash_length {
        return Err(Error::Invariant);
    }

    let mut empty_hash = [0_u8; 48];
    if cipher_suite == CIPHER_AES_256_GCM_SHA384 {
        let digest = sha384(b"");
        if let Some(target) = empty_hash.get_mut(..48) {
            for (destination, &byte) in target.iter_mut().zip(digest.iter()) {
                *destination = byte;
            }
        }
    } else {
        let digest = sha256(b"");
        if let Some(target) = empty_hash.get_mut(..32) {
            for (destination, &byte) in target.iter_mut().zip(digest.iter()) {
                *destination = byte;
            }
        }
    }
    let empty_hash = empty_hash.get(..hash_length).ok_or(Error::Invariant)?;

    let zeros = [0_u8; 48];
    let zero_slice = zeros.get(..hash_length).ok_or(Error::Invariant)?;

    let early_secret = extract(cipher_suite, zero_slice, zero_slice)?;
    let early_slice = early_secret.get(..hash_length).ok_or(Error::Invariant)?;
    let mut derived = [0_u8; 48];
    let derived_output = derived.get_mut(..hash_length).ok_or(Error::Invariant)?;
    expand_label_with_prefix(
        cipher_suite,
        early_slice,
        prefix,
        b"derived",
        empty_hash,
        derived_output,
    )?;
    let derived_slice = derived.get(..hash_length).ok_or(Error::Invariant)?;

    let handshake_secret = extract(cipher_suite, derived_slice, shared_secret)?;
    let handshake_slice = handshake_secret
        .get(..hash_length)
        .ok_or(Error::Invariant)?;

    let mut client_secret = [0_u8; 48];
    let client_output = client_secret
        .get_mut(..hash_length)
        .ok_or(Error::Invariant)?;
    expand_label_with_prefix(
        cipher_suite,
        handshake_slice,
        prefix,
        b"c hs traffic",
        transcript_hash,
        client_output,
    )?;
    let mut server_secret = [0_u8; 48];
    let server_output = server_secret
        .get_mut(..hash_length)
        .ok_or(Error::Invariant)?;
    expand_label_with_prefix(
        cipher_suite,
        handshake_slice,
        prefix,
        b"s hs traffic",
        transcript_hash,
        server_output,
    )?;

    let client_slice = client_secret.get(..hash_length).ok_or(Error::Invariant)?;
    let server_slice = server_secret.get(..hash_length).ok_or(Error::Invariant)?;
    let client = traffic_keys(client_slice, cipher_suite, prefix)?;
    let server = traffic_keys(server_slice, cipher_suite, prefix)?;

    let mut client_finished = [0_u8; 48];
    let finished_output = client_finished
        .get_mut(..hash_length)
        .ok_or(Error::Invariant)?;
    expand_label_with_prefix(
        cipher_suite,
        client_slice,
        prefix,
        b"finished",
        b"",
        finished_output,
    )?;
    let mut server_finished = [0_u8; 48];
    let finished_output = server_finished
        .get_mut(..hash_length)
        .ok_or(Error::Invariant)?;
    expand_label_with_prefix(
        cipher_suite,
        server_slice,
        prefix,
        b"finished",
        b"",
        finished_output,
    )?;

    Ok(HandshakeKeys {
        client,
        server,
        client_finished,
        server_finished,
        hash_length,
    })
}

fn extract(cipher_suite: u16, salt: &[u8], input: &[u8]) -> Result<[u8; 48], Error> {
    let mut output = [0_u8; 48];
    match cipher_suite {
        CIPHER_AES_128_GCM_SHA256 | CIPHER_CHACHA20_POLY1305_SHA256 => {
            let digest = hkdf_extract(salt, input);
            if let Some(target) = output.get_mut(..32) {
                for (destination, &byte) in target.iter_mut().zip(digest.iter()) {
                    *destination = byte;
                }
            }
        }
        CIPHER_AES_256_GCM_SHA384 => {
            let digest = hkdf_extract_sha384(salt, input);
            for (destination, &byte) in output.iter_mut().zip(digest.iter()) {
                *destination = byte;
            }
        }
        _ => return Err(Error::UnsupportedCipherSuite),
    }
    Ok(output)
}

fn traffic_keys(secret: &[u8], cipher_suite: u16, prefix: &[u8]) -> Result<TrafficKeys, Error> {
    let key_length = match cipher_suite {
        CIPHER_AES_128_GCM_SHA256 => 16,
        CIPHER_AES_256_GCM_SHA384 | CIPHER_CHACHA20_POLY1305_SHA256 => 32,
        _ => return Err(Error::UnsupportedCipherSuite),
    };
    let mut key = [0_u8; 32];
    let key_output = key.get_mut(..key_length).ok_or(Error::Invariant)?;
    expand_label_with_prefix(cipher_suite, secret, prefix, b"key", b"", key_output)?;
    let mut iv = [0_u8; 12];
    expand_label_with_prefix(cipher_suite, secret, prefix, b"iv", b"", &mut iv)?;
    let mut sn_key = [0_u8; 32];
    expand_label_with_prefix(
        cipher_suite,
        secret,
        prefix,
        b"sn",
        b"",
        sn_key.get_mut(..key_length).ok_or(Error::Invariant)?,
    )?;
    Ok(TrafficKeys {
        key,
        iv,
        sn_key,
        cipher_suite,
    })
}

/// Builds the per-record nonce by combining the IV with the sequence number.
#[inline]
#[must_use]
pub fn record_nonce(iv: &[u8; 12], sequence: u64) -> [u8; 12] {
    let mut nonce = *iv;
    let sequence_bytes = sequence.to_be_bytes();
    for (destination, byte) in nonce.iter_mut().skip(4).zip(sequence_bytes.iter()) {
        *destination ^= byte;
    }
    nonce
}

/// Decrypts one TLS 1.3 `TLSCiphertext` payload.
///
/// `header` is the complete five-byte record header, used as AEAD associated
/// data. `ciphertext` includes the 16-byte authentication tag. `plaintext`
/// must be exactly 16 bytes shorter than `ciphertext`.
///
/// # Errors
///
/// Returns [`Error::Truncated`] for a short payload,
/// [`Error::OutputTooSmall`] for a mismatched output buffer,
/// [`Error::AuthenticationFailed`] when the tag is invalid, or a length error.
#[inline]
#[must_use = "the result must be handled"]
pub fn decrypt_record(
    keys: &TrafficKeys,
    sequence: u64,
    header: &[u8; 5],
    ciphertext: &[u8],
    plaintext: &mut [u8],
) -> Result<(), Error> {
    decrypt_record_with_aad(keys, sequence, header, ciphertext, plaintext)
}

/// Decrypts one TLS 1.3 or DTLS 1.3 payload with an explicit associated-data
/// buffer.
///
/// # Errors
///
/// Returns the same errors as [`decrypt_record`].
#[inline]
#[must_use = "the result must be handled"]
pub fn decrypt_record_with_aad(
    keys: &TrafficKeys,
    sequence: u64,
    aad: &[u8],
    ciphertext: &[u8],
    plaintext: &mut [u8],
) -> Result<(), Error> {
    let tag_offset = ciphertext
        .len()
        .checked_sub(TAG_BYTES)
        .ok_or(Error::Truncated)?;
    let body = ciphertext.get(..tag_offset).ok_or(Error::Truncated)?;
    let tag_slice = ciphertext.get(tag_offset..).ok_or(Error::Truncated)?;
    let tag: [u8; TAG_BYTES] = tag_slice.try_into().map_err(|_error| Error::Truncated)?;
    if body.len() != plaintext.len() {
        return Err(Error::OutputTooSmall);
    }

    let nonce = record_nonce(&keys.iv, sequence);
    match keys.cipher_suite {
        CIPHER_CHACHA20_POLY1305_SHA256 => {
            chacha20poly1305::open(&keys.key, &nonce, aad, body, &tag, plaintext)
        }
        CIPHER_AES_128_GCM_SHA256 => {
            let key: &[u8; 16] = keys
                .key
                .get(..16)
                .and_then(|value| value.try_into().ok())
                .ok_or(Error::Invariant)?;
            gcm::open(key, &nonce, aad, body, &tag, plaintext)
        }
        CIPHER_AES_256_GCM_SHA384 => gcm::open_256(&keys.key, &nonce, aad, body, &tag, plaintext),
        _ => Err(Error::UnsupportedCipherSuite),
    }
}

/// Encrypts one TLS 1.3 `TLSCiphertext` payload.
///
/// `output` includes room for the 16-byte authentication tag and must be
/// exactly 16 bytes longer than `plaintext`.
///
/// # Errors
///
/// Returns [`Error::OutputTooSmall`] for a mismatched output buffer, or a
/// length error.
#[inline]
#[must_use = "the result must be handled"]
pub fn encrypt_record(
    keys: &TrafficKeys,
    sequence: u64,
    header: &[u8; 5],
    plaintext: &[u8],
    output: &mut [u8],
) -> Result<(), Error> {
    encrypt_record_with_aad(keys, sequence, header, plaintext, output)
}

/// Encrypts one TLS 1.3 or DTLS 1.3 payload with an explicit associated-data
/// buffer.
///
/// # Errors
///
/// Returns the same errors as [`encrypt_record`].
#[inline]
#[must_use = "the result must be handled"]
pub fn encrypt_record_with_aad(
    keys: &TrafficKeys,
    sequence: u64,
    aad: &[u8],
    plaintext: &[u8],
    output: &mut [u8],
) -> Result<(), Error> {
    let expected = plaintext
        .len()
        .checked_add(TAG_BYTES)
        .ok_or(Error::LengthOverflow)?;
    if output.len() != expected {
        return Err(Error::OutputTooSmall);
    }
    let tag_offset = plaintext.len();
    let body = output.get_mut(..tag_offset).ok_or(Error::Invariant)?;
    let nonce = record_nonce(&keys.iv, sequence);
    let tag = match keys.cipher_suite {
        CIPHER_CHACHA20_POLY1305_SHA256 => {
            chacha20poly1305::seal(&keys.key, &nonce, aad, plaintext, body)?
        }
        CIPHER_AES_128_GCM_SHA256 => {
            let key: &[u8; 16] = keys
                .key
                .get(..16)
                .and_then(|value| value.try_into().ok())
                .ok_or(Error::Invariant)?;
            gcm::seal(key, &nonce, aad, plaintext, body)?
        }
        CIPHER_AES_256_GCM_SHA384 => gcm::seal_256(&keys.key, &nonce, aad, plaintext, body)?,
        _ => return Err(Error::UnsupportedCipherSuite),
    };
    let tag_slice = output.get_mut(tag_offset..).ok_or(Error::Invariant)?;
    for (destination, byte) in tag_slice.iter_mut().zip(tag.iter()) {
        *destination = *byte;
    }
    Ok(())
}

/// Verifies a TLS 1.3 `Finished` message.
///
/// The hash is selected by the finished-key length: 32 bytes for SHA-256 and
/// 48 bytes for SHA-384.
#[inline]
#[must_use]
pub fn verify_finished(finished_key: &[u8], transcript_hash: &[u8], verify_data: &[u8]) -> bool {
    if finished_key.len() == 32 && transcript_hash.len() == 32 {
        let expected = hmac_sha256(finished_key, transcript_hash);
        return constant_time_equal(&expected, verify_data);
    }
    if finished_key.len() == 48 && transcript_hash.len() == 48 {
        let expected = hmac_sha384(finished_key, transcript_hash);
        return constant_time_equal(&expected, verify_data);
    }
    false
}

fn constant_time_equal(expected: &[u8], supplied: &[u8]) -> bool {
    if supplied.len() != expected.len() {
        return false;
    }
    let mut difference = 0_u8;
    for (left, right) in expected.iter().zip(supplied.iter()) {
        difference |= left ^ right;
    }
    difference == 0
}

#[cfg(test)]
mod tests {
    #![allow(
        clippy::arithmetic_side_effects,
        clippy::expect_used,
        clippy::float_arithmetic,
        clippy::indexing_slicing,
        clippy::panic,
        clippy::std_instead_of_alloc,
        clippy::unwrap_used
    )]

    use super::{
        HandshakeKeys, TrafficKeys, decrypt_record, derive_application_keys, derive_handshake_keys,
        derive_handshake_keys_with_prefix, encrypt_record, expand_label, record_nonce,
        verify_finished,
    };
    use crate::crypto::sha256::sha256;
    use crate::error::Error;
    use core::fmt::Write as _;
    use std::string::String;

    fn unhex(input: &str) -> std::vec::Vec<u8> {
        let mut output = std::vec![0_u8; input.len() / 2];
        let written = crate::encoding::decode_hex_into(input.as_bytes(), &mut output).expect("hex");
        output.truncate(written);
        output
    }

    fn hex(bytes: &[u8]) -> String {
        let mut output = String::new();
        for byte in bytes {
            let _ = write!(output, "{byte:02x}");
        }
        output
    }

    fn keys() -> HandshakeKeys {
        derive_handshake_keys(
            super::CIPHER_CHACHA20_POLY1305_SHA256,
            &[0x42; 32],
            &sha256(b"transcript"),
        )
        .expect("keys")
    }

    #[test]
    fn expands_labels_to_distinct_outputs() {
        let mut first = [0_u8; 32];
        let mut second = [0_u8; 32];
        expand_label(&[0x11; 32], b"key", b"", &mut first).expect("first");
        expand_label(&[0x11; 32], b"iv", b"", &mut second).expect("second");
        assert_ne!(first, second);
        assert_eq!(hex(&first).len(), 64);
    }

    #[test]
    fn nonce_xors_sequence_into_last_eight_bytes() {
        let iv = [0xaa; 12];
        let nonce = record_nonce(&iv, 0x0102_0304_0506_0708);
        assert_eq!(&nonce[..4], &[0xaa; 4]);
        assert_eq!(
            &nonce[4..],
            &[0xab, 0xa8, 0xa9, 0xae, 0xaf, 0xac, 0xad, 0xa2]
        );
    }

    #[test]
    fn encrypts_and_decrypts_records() {
        let keys = keys();
        let header = [23, 0x03, 0x03, 0x00, 0x23];
        let plaintext = b"hello TLS 1.3 record layer";
        let mut ciphertext = [0_u8; 42];
        encrypt_record(keys.server(), 7, &header, plaintext, &mut ciphertext).expect("encrypt");

        let mut recovered = [0_u8; 26];
        decrypt_record(keys.server(), 7, &header, &ciphertext, &mut recovered).expect("decrypt");
        assert_eq!(&recovered, plaintext);
    }

    #[test]
    fn rejects_wrong_sequence_and_tag() {
        let keys = keys();
        let header = [23, 0x03, 0x03, 0x00, 0x23];
        let plaintext = b"authenticated";
        let mut ciphertext = [0_u8; 29];
        encrypt_record(keys.server(), 1, &header, plaintext, &mut ciphertext).expect("encrypt");

        let mut recovered = [0_u8; 13];
        assert_eq!(
            decrypt_record(keys.server(), 2, &header, &ciphertext, &mut recovered),
            Err(Error::AuthenticationFailed)
        );

        ciphertext[0] ^= 1;
        assert_eq!(
            decrypt_record(keys.server(), 1, &header, &ciphertext, &mut recovered),
            Err(Error::AuthenticationFailed)
        );
    }

    #[test]
    fn verifies_finished_mac() {
        let keys = keys();
        let transcript = sha256(b"handshake so far");
        let expected = {
            let mut mac = crate::crypto::hmac::HmacSha256::new(keys.server_finished());
            mac.update(&transcript);
            mac.finalize()
        };
        assert!(verify_finished(
            keys.server_finished(),
            &transcript,
            &expected
        ));
        let mut wrong = expected;
        wrong[0] ^= 1;
        assert!(!verify_finished(
            keys.server_finished(),
            &transcript,
            &wrong
        ));
    }

    #[test]
    fn derives_aes_128_key_material() {
        let keys = derive_handshake_keys(
            super::CIPHER_AES_128_GCM_SHA256,
            &[0x42; 32],
            &sha256(b"transcript"),
        )
        .expect("keys");

        assert_eq!(keys.client().key_len(), 16);
        assert_eq!(keys.server().key_len(), 16);
        assert_eq!(
            keys.client().key().get(..16),
            Some(
                &[
                    0x35, 0xe7, 0xaa, 0xfb, 0xad, 0x0c, 0x06, 0x75, 0x8e, 0xe7, 0x31, 0x4e, 0xc8,
                    0x4c, 0x7f, 0x78
                ][..]
            )
        );
        assert_eq!(
            keys.server().key().get(..16),
            Some(
                &[
                    0xaf, 0xa6, 0x5d, 0x27, 0xd3, 0xdd, 0x91, 0x7e, 0xef, 0xe0, 0x4e, 0x24, 0x21,
                    0xf1, 0x51, 0xbb
                ][..]
            )
        );
        assert_eq!(
            keys.client().iv(),
            &[
                0xd4, 0xcf, 0x1d, 0x22, 0x3f, 0xda, 0x89, 0x6d, 0x98, 0x3d, 0x31, 0x8e
            ]
        );
    }

    #[test]
    fn derives_aes_256_key_material() {
        let transcript_hash = crate::crypto::sha512::sha384(b"transcript");
        let keys = derive_handshake_keys(
            super::CIPHER_AES_256_GCM_SHA384,
            &[0x42; 32],
            &transcript_hash,
        )
        .expect("keys");

        assert_eq!(keys.hash_length(), 48);
        assert_eq!(keys.client().key_len(), 32);
        assert_eq!(keys.client_finished().len(), 48);
        assert_eq!(
            keys.client().key(),
            &[
                0x9d, 0xb1, 0x93, 0x8f, 0x5e, 0x4b, 0x86, 0x31, 0x1f, 0x01, 0xf1, 0xd1, 0xb0, 0x84,
                0x2f, 0x79, 0xf0, 0x3c, 0xe8, 0x82, 0xc6, 0xfd, 0x46, 0x90, 0x00, 0xe9, 0xd7, 0xc8,
                0x95, 0xb9, 0xb0, 0xcc
            ]
        );
        assert_eq!(
            keys.client().iv(),
            &[
                0x9e, 0xfc, 0x6e, 0x0b, 0xf0, 0xe3, 0x43, 0x2f, 0x18, 0x9e, 0xad, 0xc5
            ]
        );
        assert_eq!(
            keys.client_finished(),
            &[
                0xcb, 0xc0, 0xda, 0xc6, 0x81, 0xa6, 0xb2, 0xf8, 0xce, 0x5e, 0x19, 0x9a, 0xeb, 0xaa,
                0xf1, 0x49, 0x62, 0x03, 0x18, 0x34, 0x26, 0xaa, 0x78, 0x1a, 0xb3, 0x62, 0x45, 0x47,
                0x3c, 0xec, 0x81, 0xde, 0xb8, 0x6f, 0x1a, 0x13, 0xa2, 0xc2, 0x9c, 0xd0, 0xa5, 0x2a,
                0x5b, 0x01, 0xa8, 0xcd, 0xe8, 0x00
            ]
        );
    }

    #[test]
    fn rejects_wrong_transcript_length() {
        assert_eq!(
            derive_handshake_keys(super::CIPHER_AES_256_GCM_SHA384, &[0x42; 32], &[0x33; 32]),
            Err(Error::Invariant)
        );
    }

    #[test]
    fn dtls13_key_schedule_matches_reference_vector() {
        let shared = unhex("c4612684c08bcbce211abbcb5beeda26b21219c56606f11389371ca08869885b");
        let hash = unhex("9c61ac35acc1bef12b664ed6c3c23ca173d05f4718efbb6fa94aaaadd89bec90");
        let keys = derive_handshake_keys_with_prefix(
            super::CIPHER_AES_128_GCM_SHA256,
            &shared,
            &hash,
            b"dtls13",
        )
        .expect("keys");
        assert_eq!(
            keys.server().key().get(..16),
            Some(unhex("fece4cc1f6da8275759d020d5f35bd14").as_slice())
        );
        assert_eq!(
            keys.server().iv(),
            unhex("e9d7fbdfaf6bd5721136e05e").as_slice()
        );
        assert_eq!(
            keys.server().sn_key().get(..16),
            Some(unhex("7079de5568cfe39e755349b91614e3ee").as_slice())
        );
    }

    #[test]
    fn derives_application_keys() {
        let keys =
            derive_application_keys(super::CIPHER_AES_128_GCM_SHA256, &[0x33; 32], &[0x44; 32])
                .expect("application keys");
        assert_ne!(keys.client(), keys.server());
        assert_eq!(keys.client().key_len(), 16);
        assert_eq!(keys.server().key_len(), 16);
    }

    #[test]
    fn traffic_keys_are_direction_separated() {
        let keys = keys();
        assert_ne!(keys.client().key(), keys.server().key());
        assert_ne!(keys.client().iv(), keys.server().iv());
        assert_ne!(keys.client_finished(), keys.server_finished());
    }

    #[test]
    fn rejects_short_and_mismatched_buffers() {
        let keys = TrafficKeys {
            key: [0x11; 32],
            iv: [0x22; 12],
            sn_key: [0x33; 32],
            cipher_suite: super::CIPHER_CHACHA20_POLY1305_SHA256,
        };
        let header = [23, 0x03, 0x03, 0x00, 0x00];
        let mut plaintext = [0_u8; 4];
        assert_eq!(
            decrypt_record(&keys, 0, &header, &[0_u8; 15], &mut plaintext),
            Err(Error::Truncated)
        );
        assert_eq!(
            encrypt_record(&keys, 0, &header, b"abcd", &mut [0_u8; 3]),
            Err(Error::OutputTooSmall)
        );
    }
}
