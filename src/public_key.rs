//! Offline standalone public-key audit.

use sk3w3r_core::encoding::base64;
use sk3w3r_core::error::Error as CoreError;
use sk3w3r_core::x509::cert::SubjectPublicKeyInfo;

use crate::probe::{SpkiSummary, summarize_spki};
use crate::risk::{TargetRisk, evaluate_public_key};

/// Maximum public-key file size accepted by the CLI.
pub const MAX_PUBLIC_KEY_FILE_BYTES: u64 = 16 * 1024 * 1024;
/// Maximum public-key blocks accepted in one file.
pub const MAX_PUBLIC_KEYS_PER_FILE: usize = 256;
/// Maximum DER bytes accepted in one public key.
pub const MAX_PUBLIC_KEY_DER_BYTES: usize = 16_384;

const BEGIN_MARKER: &[u8] = b"-----BEGIN PUBLIC KEY-----";
const END_MARKER: &[u8] = b"-----END PUBLIC KEY-----";

/// Public-key audit failure.
#[derive(Debug)]
#[non_exhaustive]
pub enum PublicKeyError {
    /// The DER was malformed.
    Core(CoreError),
    /// A PEM block was malformed.
    InvalidPem,
    /// A retention cap was exceeded.
    LimitExceeded(&'static str),
}

impl std::fmt::Display for PublicKeyError {
    #[inline]
    fn fmt(&self, formatter: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        match self {
            Self::Core(error) => write!(formatter, "public-key error: {error}"),
            Self::InvalidPem => formatter.write_str("invalid public-key PEM block"),
            Self::LimitExceeded(what) => write!(formatter, "{what} limit exceeded"),
        }
    }
}

impl std::error::Error for PublicKeyError {
    #[inline]
    fn source(&self) -> Option<&(dyn std::error::Error + 'static)> {
        match self {
            Self::Core(error) => Some(error),
            _ => None,
        }
    }
}

impl From<CoreError> for PublicKeyError {
    #[inline]
    fn from(error: CoreError) -> Self {
        Self::Core(error)
    }
}

/// One audited public key.
#[derive(Debug)]
#[non_exhaustive]
pub struct PublicKeyEntry {
    der_len: usize,
    key: SpkiSummary,
    risk: TargetRisk,
}

impl PublicKeyEntry {
    /// Returns the DER length.
    #[inline]
    #[must_use]
    pub const fn der_len(&self) -> usize {
        self.der_len
    }

    /// Returns the key summary.
    #[inline]
    #[must_use]
    pub const fn key(&self) -> &SpkiSummary {
        &self.key
    }

    /// Returns key risk findings.
    #[inline]
    #[must_use]
    pub const fn risk(&self) -> &TargetRisk {
        &self.risk
    }
}

/// Parses and audits every public key in one file.
///
/// # Errors
///
/// Returns [`PublicKeyError`] for malformed PEM/DER, unsupported framing, or a
/// per-file key/cap violation.
#[inline]
#[must_use = "the result must be handled"]
pub fn audit_public_key_file(data: &[u8]) -> Result<Vec<PublicKeyEntry>, PublicKeyError> {
    if data.len() > usize::try_from(MAX_PUBLIC_KEY_FILE_BYTES).unwrap_or(usize::MAX) {
        return Err(PublicKeyError::LimitExceeded("public-key file"));
    }
    let ders = parse_public_key_ders(data)?;
    let mut entries = Vec::new();
    for der in ders {
        let spki = SubjectPublicKeyInfo::from_der(&der)?;
        let key = summarize_spki(&spki);
        let risk = evaluate_public_key(&key);
        entries.push(PublicKeyEntry {
            der_len: der.len(),
            key,
            risk,
        });
    }
    Ok(entries)
}

/// Parses one or more SPKI public keys from PEM or DER framing.
///
/// # Errors
///
/// Returns [`PublicKeyError`] for malformed PEM/DER framing or a cap
/// violation.
#[inline]
#[must_use = "the result must be handled"]
pub fn parse_public_key_ders(data: &[u8]) -> Result<Vec<Vec<u8>>, PublicKeyError> {
    if data.is_empty() {
        return Err(PublicKeyError::InvalidPem);
    }
    let mut ders = Vec::new();
    let mut remaining = data;
    let mut found_pem = false;
    while let Some(begin) = find(remaining, BEGIN_MARKER) {
        found_pem = true;
        let after_begin = begin
            .checked_add(BEGIN_MARKER.len())
            .ok_or(PublicKeyError::LimitExceeded("public-key"))?;
        let tail = remaining
            .get(after_begin..)
            .ok_or(PublicKeyError::InvalidPem)?;
        let end = find(tail, END_MARKER).ok_or(PublicKeyError::InvalidPem)?;
        let encoded = tail.get(..end).ok_or(PublicKeyError::InvalidPem)?;
        let capacity = encoded
            .len()
            .checked_mul(3)
            .and_then(|value| value.checked_div(4))
            .and_then(|value| value.checked_add(3))
            .ok_or(PublicKeyError::LimitExceeded("public-key"))?;
        if capacity > MAX_PUBLIC_KEY_DER_BYTES {
            return Err(PublicKeyError::LimitExceeded("public-key DER"));
        }
        let mut der = vec![0_u8; capacity];
        let length = base64::decode_into(encoded, &mut der).map_err(PublicKeyError::Core)?;
        der.truncate(length);
        if der.is_empty() {
            return Err(PublicKeyError::InvalidPem);
        }
        ders.push(der);
        if ders.len() > MAX_PUBLIC_KEYS_PER_FILE {
            return Err(PublicKeyError::LimitExceeded("public-key count"));
        }
        remaining = tail
            .get(
                end.checked_add(END_MARKER.len())
                    .ok_or(PublicKeyError::InvalidPem)?..,
            )
            .ok_or(PublicKeyError::InvalidPem)?;
    }
    if found_pem {
        if ders.is_empty() {
            return Err(PublicKeyError::InvalidPem);
        }
        return Ok(ders);
    }
    if data.len() > MAX_PUBLIC_KEY_DER_BYTES {
        return Err(PublicKeyError::LimitExceeded("public-key DER"));
    }
    if SubjectPublicKeyInfo::from_der(data).is_err() {
        return Err(PublicKeyError::InvalidPem);
    }
    Ok(vec![data.to_vec()])
}

fn find(haystack: &[u8], needle: &[u8]) -> Option<usize> {
    if needle.is_empty() || haystack.len() < needle.len() {
        return None;
    }
    haystack
        .windows(needle.len())
        .position(|window| window == needle)
}

#[cfg(test)]
mod tests {
    #![allow(
        clippy::arithmetic_side_effects,
        clippy::expect_used,
        clippy::indexing_slicing,
        clippy::panic,
        clippy::unwrap_used
    )]

    use super::audit_public_key_file;

    #[test]
    fn audits_rsa_and_ed25519_public_keys() {
        let rsa = audit_public_key_file(include_bytes!("../tests/fixtures/public_rsa.spki.pem"))
            .expect("rsa key");
        assert_eq!(rsa.len(), 1);
        assert_eq!(rsa[0].key().algorithm(), Some("rsaEncryption"));
        assert_eq!(rsa[0].key().key_bits(), Some(2048));

        let ed = audit_public_key_file(include_bytes!("../tests/fixtures/public_ed25519.spki.der"))
            .expect("ed key");
        assert_eq!(ed.len(), 1);
        assert_eq!(ed[0].key().algorithm(), Some("Ed25519"));
        assert_eq!(ed[0].key().curve(), Some("Ed25519"));
    }

    #[test]
    fn flags_small_rsa_keys_and_rejects_garbage() {
        let weak =
            audit_public_key_file(include_bytes!("../tests/fixtures/public_weak_rsa.spki.pem"))
                .expect("weak key");
        assert!(weak[0].key().key_bits().is_some_and(|bits| bits < 2_048));
        assert!(
            weak[0]
                .risk()
                .findings()
                .iter()
                .any(|finding| finding.code() == "public_key_small_rsa")
        );
        assert!(audit_public_key_file(b"not a key").is_err());
    }
}
