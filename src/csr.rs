//! Offline PKCS#10 certification request audit.

use std::str;

use sk3w3r_core::encoding::base64;
use sk3w3r_core::error::Error as CoreError;
use sk3w3r_core::x509::csr::CertificationRequest;
use sk3w3r_core::x509::oid;

use crate::pki::verify_public_key_signature;
use crate::probe::{SpkiSummary, summarize_spki};
use crate::risk::{TargetRisk, evaluate_csr};

/// Maximum CSR file size accepted by the CLI.
pub const MAX_CSR_FILE_BYTES: u64 = 16 * 1024 * 1024;
/// Maximum CSR blocks accepted in one file.
pub const MAX_CSRS_PER_FILE: usize = 256;
/// Maximum DER bytes accepted in one CSR.
pub const MAX_CSR_DER_BYTES: usize = 65_536;

const BEGIN_MARKERS: &[&[u8]] = &[
    b"-----BEGIN CERTIFICATE REQUEST-----",
    b"-----BEGIN NEW CERTIFICATE REQUEST-----",
];
const END_MARKERS: &[&[u8]] = &[
    b"-----END CERTIFICATE REQUEST-----",
    b"-----END NEW CERTIFICATE REQUEST-----",
];

/// CSR audit failure.
#[derive(Debug)]
#[non_exhaustive]
pub enum CsrError {
    /// The CSR DER was malformed.
    Core(CoreError),
    /// A PEM block was malformed.
    InvalidPem,
    /// A retention cap was exceeded.
    LimitExceeded(&'static str),
}

impl std::fmt::Display for CsrError {
    #[inline]
    fn fmt(&self, formatter: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        match self {
            Self::Core(error) => write!(formatter, "CSR error: {error}"),
            Self::InvalidPem => formatter.write_str("invalid CSR PEM block"),
            Self::LimitExceeded(what) => write!(formatter, "{what} limit exceeded"),
        }
    }
}

impl std::error::Error for CsrError {
    #[inline]
    fn source(&self) -> Option<&(dyn std::error::Error + 'static)> {
        match self {
            Self::Core(error) => Some(error),
            _ => None,
        }
    }
}

impl From<CoreError> for CsrError {
    #[inline]
    fn from(error: CoreError) -> Self {
        Self::Core(error)
    }
}

/// One audited certification request.
#[derive(Debug)]
#[non_exhaustive]
pub struct CsrEntry {
    der_len: usize,
    subject_cn: Option<String>,
    key: SpkiSummary,
    signature_algorithm: Option<&'static str>,
    signature_valid: Option<bool>,
    risk: TargetRisk,
}

impl CsrEntry {
    /// Returns the DER length.
    #[inline]
    #[must_use]
    pub const fn der_len(&self) -> usize {
        self.der_len
    }

    /// Returns the subject common name.
    #[inline]
    #[must_use]
    pub fn subject_cn(&self) -> Option<&str> {
        self.subject_cn.as_deref()
    }

    /// Returns the requested public key summary.
    #[inline]
    #[must_use]
    pub const fn key(&self) -> &SpkiSummary {
        &self.key
    }

    /// Returns the signature algorithm name.
    #[inline]
    #[must_use]
    pub const fn signature_algorithm(&self) -> Option<&'static str> {
        self.signature_algorithm
    }

    /// Returns the self-signature verification result.
    #[inline]
    #[must_use]
    pub const fn signature_valid(&self) -> Option<bool> {
        self.signature_valid
    }

    /// Returns CSR risk findings.
    #[inline]
    #[must_use]
    pub const fn risk(&self) -> &TargetRisk {
        &self.risk
    }
}

/// Parses and audits every CSR in one file.
///
/// # Errors
///
/// Returns [`CsrError`] for malformed PEM/DER, unsupported framing, or a
/// per-file CSR/cap violation.
#[inline]
#[must_use = "the result must be handled"]
pub fn audit_csr_file(data: &[u8]) -> Result<Vec<CsrEntry>, CsrError> {
    if data.len() > usize::try_from(MAX_CSR_FILE_BYTES).unwrap_or(usize::MAX) {
        return Err(CsrError::LimitExceeded("CSR file"));
    }
    let ders = parse_csr_bundle(data)?;
    let mut entries = Vec::new();
    for der in ders {
        let request = CertificationRequest::parse(&der)?;
        let key = summarize_spki(request.info().subject_public_key_info());
        let signature_algorithm = oid::known_name(request.signature_algorithm().oid());
        let signature_valid = verify_public_key_signature(
            request.signature_algorithm(),
            request.info().der(),
            request.signature(),
            request.info().subject_public_key_info(),
        );
        let risk = evaluate_csr(&key, signature_algorithm, signature_valid);
        entries.push(CsrEntry {
            der_len: der.len(),
            subject_cn: common_name(request.info().subject()),
            key,
            signature_algorithm,
            signature_valid,
            risk,
        });
    }
    Ok(entries)
}

fn parse_csr_bundle(data: &[u8]) -> Result<Vec<Vec<u8>>, CsrError> {
    if data.is_empty() {
        return Err(CsrError::InvalidPem);
    }
    let mut ders = Vec::new();
    let mut remaining = data;
    let mut found_pem = false;
    while let Some((begin, begin_marker)) = find_marker(remaining, BEGIN_MARKERS) {
        found_pem = true;
        let after_begin = begin
            .checked_add(begin_marker.len())
            .ok_or(CsrError::LimitExceeded("CSR"))?;
        let tail = remaining.get(after_begin..).ok_or(CsrError::InvalidPem)?;
        let (end, end_marker) = find_marker(tail, END_MARKERS).ok_or(CsrError::InvalidPem)?;
        let encoded = tail.get(..end).ok_or(CsrError::InvalidPem)?;
        let capacity = encoded
            .len()
            .checked_mul(3)
            .and_then(|value| value.checked_div(4))
            .and_then(|value| value.checked_add(3))
            .ok_or(CsrError::LimitExceeded("CSR"))?;
        if capacity > MAX_CSR_DER_BYTES {
            return Err(CsrError::LimitExceeded("CSR DER"));
        }
        let mut der = vec![0_u8; capacity];
        let length = base64::decode_into(encoded, &mut der).map_err(CsrError::Core)?;
        der.truncate(length);
        if der.is_empty() {
            return Err(CsrError::InvalidPem);
        }
        ders.push(der);
        if ders.len() > MAX_CSRS_PER_FILE {
            return Err(CsrError::LimitExceeded("CSR count"));
        }
        remaining = tail
            .get(
                end.checked_add(end_marker.len())
                    .ok_or(CsrError::InvalidPem)?..,
            )
            .ok_or(CsrError::InvalidPem)?;
    }
    if found_pem {
        if ders.is_empty() {
            return Err(CsrError::InvalidPem);
        }
        return Ok(ders);
    }
    if data.len() > MAX_CSR_DER_BYTES {
        return Err(CsrError::LimitExceeded("CSR DER"));
    }
    if CertificationRequest::parse(data).is_err() {
        return Err(CsrError::InvalidPem);
    }
    Ok(vec![data.to_vec()])
}

fn find_marker<'a>(data: &'a [u8], markers: &[&'a [u8]]) -> Option<(usize, &'a [u8])> {
    markers
        .iter()
        .filter_map(|marker| {
            data.windows(marker.len())
                .position(|window| window == *marker)
                .map(|position| (position, *marker))
        })
        .min_by_key(|(position, _marker)| *position)
}

fn common_name(name: &sk3w3r_core::x509::name::Name<'_>) -> Option<String> {
    for attribute in name.attributes() {
        if attribute.oid() == oid::COMMON_NAME {
            if let Ok(text) = str::from_utf8(attribute.value()) {
                return Some(text.to_owned());
            }
        }
    }
    None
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

    use super::{MAX_CSRS_PER_FILE, audit_csr_file};

    #[test]
    fn audits_rsa_and_ed25519_csrs() {
        let rsa = audit_csr_file(include_bytes!("../tests/fixtures/request_rsa.csr.pem"))
            .expect("rsa csr");
        assert_eq!(rsa.len(), 1);
        assert_eq!(rsa[0].subject_cn(), Some("csr.example"));
        assert_eq!(rsa[0].signature_valid(), Some(true));
        assert_eq!(rsa[0].key().algorithm(), Some("rsaEncryption"));
        assert_eq!(rsa[0].key().key_bits(), Some(2048));

        let ed = audit_csr_file(include_bytes!("../tests/fixtures/request_ed25519.csr.der"))
            .expect("ed csr");
        assert_eq!(ed.len(), 1);
        assert_eq!(ed[0].signature_valid(), Some(true));
        assert_eq!(ed[0].key().algorithm(), Some("Ed25519"));
    }

    #[test]
    fn detects_tampered_signature_and_rejects_garbage() {
        let mut der = include_bytes!("../tests/fixtures/request_rsa.csr.der").to_vec();
        let last = der.len() - 1;
        der[last] ^= 0x01;
        let entries = audit_csr_file(&der).expect("tampered csr");
        assert_eq!(entries[0].signature_valid(), Some(false));
        assert!(
            entries[0]
                .risk()
                .findings()
                .iter()
                .any(|finding| finding.code() == "csr_signature_invalid")
        );
        assert!(audit_csr_file(b"not a csr").is_err());
        let too_many =
            "-----BEGIN CERTIFICATE REQUEST-----\nAA==\n-----END CERTIFICATE REQUEST-----\n"
                .repeat(MAX_CSRS_PER_FILE + 1);
        assert!(audit_csr_file(too_many.as_bytes()).is_err());
    }
}
