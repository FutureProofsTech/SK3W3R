//! Bounded TPM 2.0 quote-signature verification.
//!
//! Verifies a `TPMT_SIGNATURE` over a `TPMS_ATTEST` quote structure against a
//! supplied `TPM2B_PUBLIC` attestation key. Attestation-key trust and nonce
//! freshness policy remain caller decisions.

use sk3w3r_core::bytes::Reader;
use sk3w3r_core::crypto::ecdsa::{verify_p256, verify_p384, verify_p521};
use sk3w3r_core::crypto::rsa::{Digest, verify_pkcs1_v1_5, verify_pss};

use crate::risk::Severity;
use crate::tpm::{TpmError, TpmKeyType, TpmPublic, parse_tpm_public};
use crate::tpm_attest::{TpmAttestError, TpmAttestation, parse_tpm_attest};

/// Maximum signature file size.
pub const MAX_TPM_SIGNATURE_BYTES: usize = 16 * 1024;
/// Maximum public-area file size.
pub const MAX_TPM_QUOTE_PUBLIC_BYTES: usize = 16 * 1024 * 1024;

const TPM_ALG_RSASSA: u16 = 0x0014;
const TPM_ALG_RSAPSS: u16 = 0x0016;
const TPM_ALG_ECDSA: u16 = 0x0018;
const TPM_ALG_SHA256: u16 = 0x000b;
const TPM_ALG_SHA384: u16 = 0x000c;
const TPM_ALG_SHA512: u16 = 0x000d;

/// Quote signature verification result.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
#[non_exhaustive]
pub enum TpmQuoteVerification {
    /// Signature is valid for the supplied public area.
    Verified,
    /// Signature is invalid.
    Failed,
    /// Signature or key algorithm is unsupported.
    Unsupported,
}

impl TpmQuoteVerification {
    /// Returns the stable name.
    #[inline]
    #[must_use]
    pub const fn as_str(self) -> &'static str {
        match self {
            Self::Verified => "verified",
            Self::Failed => "failed",
            Self::Unsupported => "unsupported",
        }
    }
}

/// One TPM quote finding.
#[derive(Debug, Clone, PartialEq, Eq)]
#[non_exhaustive]
pub struct TpmQuoteFinding {
    code: &'static str,
    title: &'static str,
    severity: Severity,
    detail: String,
}

impl TpmQuoteFinding {
    /// Returns the stable code.
    #[inline]
    #[must_use]
    pub const fn code(&self) -> &'static str {
        self.code
    }

    /// Returns the title.
    #[inline]
    #[must_use]
    pub const fn title(&self) -> &'static str {
        self.title
    }

    /// Returns the severity.
    #[inline]
    #[must_use]
    pub const fn severity(&self) -> Severity {
        self.severity
    }

    /// Returns the detail.
    #[inline]
    #[must_use]
    pub fn detail(&self) -> &str {
        &self.detail
    }
}

/// Verified TPM quote.
#[derive(Debug)]
#[non_exhaustive]
pub struct TpmQuoteAudit {
    attestation: TpmAttestation,
    public: TpmPublic,
    signature_algorithm: u16,
    hash_algorithm: u16,
    verification: TpmQuoteVerification,
    findings: Vec<TpmQuoteFinding>,
}

impl TpmQuoteAudit {
    /// Returns the parsed attestation.
    #[inline]
    #[must_use]
    pub const fn attestation(&self) -> &TpmAttestation {
        &self.attestation
    }

    /// Returns the parsed public area.
    #[inline]
    #[must_use]
    pub const fn public(&self) -> &TpmPublic {
        &self.public
    }

    /// Returns the signature algorithm.
    #[inline]
    #[must_use]
    pub const fn signature_algorithm(&self) -> u16 {
        self.signature_algorithm
    }

    /// Returns the signature hash algorithm.
    #[inline]
    #[must_use]
    pub const fn hash_algorithm(&self) -> u16 {
        self.hash_algorithm
    }

    /// Returns the verification result.
    #[inline]
    #[must_use]
    pub const fn verification(&self) -> TpmQuoteVerification {
        self.verification
    }

    /// Returns findings.
    #[inline]
    #[must_use]
    pub fn findings(&self) -> &[TpmQuoteFinding] {
        &self.findings
    }
}

/// TPM quote failure.
#[derive(Debug)]
#[non_exhaustive]
pub enum TpmQuoteError {
    /// The attestation is malformed.
    Attest(TpmAttestError),
    /// The public area is malformed.
    Public(TpmError),
    /// The signature structure is malformed.
    Invalid(&'static str),
    /// A cap was exceeded.
    LimitExceeded(&'static str),
}

impl std::fmt::Display for TpmQuoteError {
    #[inline]
    fn fmt(&self, formatter: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        match self {
            Self::Attest(error) => write!(formatter, "TPM quote attestation: {error}"),
            Self::Public(error) => write!(formatter, "TPM quote public area: {error}"),
            Self::Invalid(field) => write!(formatter, "invalid TPM quote signature: {field}"),
            Self::LimitExceeded(what) => write!(formatter, "{what} limit exceeded"),
        }
    }
}

impl std::error::Error for TpmQuoteError {
    #[inline]
    fn source(&self) -> Option<&(dyn std::error::Error + 'static)> {
        match self {
            Self::Attest(error) => Some(error),
            Self::Public(error) => Some(error),
            _ => None,
        }
    }
}

impl From<TpmAttestError> for TpmQuoteError {
    #[inline]
    fn from(error: TpmAttestError) -> Self {
        Self::Attest(error)
    }
}

impl From<TpmError> for TpmQuoteError {
    #[inline]
    fn from(error: TpmError) -> Self {
        Self::Public(error)
    }
}

enum ParsedSignature {
    Rsa { hash: u16, signature: Vec<u8> },
    Ecdsa { hash: u16, r: Vec<u8>, s: Vec<u8> },
    Unsupported,
}

/// Verifies a TPM 2.0 quote signature.
///
/// # Errors
///
/// Returns [`TpmQuoteError`] for malformed attestation/public/signature data or
/// cap violations.
#[inline]
#[must_use = "the result must be handled"]
pub fn verify_tpm_quote(
    attestation_data: &[u8],
    signature_data: &[u8],
    public_data: &[u8],
) -> Result<TpmQuoteAudit, TpmQuoteError> {
    if signature_data.len() > MAX_TPM_SIGNATURE_BYTES {
        return Err(TpmQuoteError::LimitExceeded("TPM signature"));
    }
    if public_data.len() > MAX_TPM_QUOTE_PUBLIC_BYTES {
        return Err(TpmQuoteError::LimitExceeded("TPM public area"));
    }
    let attestation = parse_tpm_attest(attestation_data)?;
    let public = parse_tpm_public(public_data)?;
    let mut reader = Reader::new(signature_data);
    let signature_algorithm = reader
        .read_u16_be()
        .map_err(|_error| TpmQuoteError::Invalid("signature algorithm"))?;
    let (hash_algorithm, parsed) = match signature_algorithm {
        TPM_ALG_RSASSA | TPM_ALG_RSAPSS => {
            let hash = reader
                .read_u16_be()
                .map_err(|_error| TpmQuoteError::Invalid("hash"))?;
            let length = usize::from(
                reader
                    .read_u16_be()
                    .map_err(|_error| TpmQuoteError::Invalid("signature length"))?,
            );
            let signature = reader
                .read_bytes(length)
                .map_err(|_error| TpmQuoteError::Invalid("signature"))?
                .to_vec();
            (hash, ParsedSignature::Rsa { hash, signature })
        }
        TPM_ALG_ECDSA => {
            let hash = reader
                .read_u16_be()
                .map_err(|_error| TpmQuoteError::Invalid("hash"))?;
            let r = read_tpm2b(&mut reader)?;
            let s = read_tpm2b(&mut reader)?;
            (hash, ParsedSignature::Ecdsa { hash, r, s })
        }
        _ => (0, ParsedSignature::Unsupported),
    };
    if !reader.is_empty() {
        return Err(TpmQuoteError::Invalid("trailing signature bytes"));
    }
    let verification = match parsed {
        ParsedSignature::Rsa { hash, signature } => verify_rsa(
            &public,
            hash,
            attestation_data,
            &signature,
            signature_algorithm,
        ),
        ParsedSignature::Ecdsa { hash, r, s } => {
            verify_ecdsa(&public, hash, attestation_data, &r, &s)
        }
        ParsedSignature::Unsupported => TpmQuoteVerification::Unsupported,
    };
    let mut findings = Vec::new();
    match verification {
        TpmQuoteVerification::Verified => {}
        TpmQuoteVerification::Failed => findings.push(finding(
            "tpm_quote_signature_invalid",
            "TPM quote signature is invalid",
            Severity::High,
            "the signature did not verify over the attestation structure".to_owned(),
        )),
        TpmQuoteVerification::Unsupported => findings.push(finding(
            "tpm_quote_signature_unsupported",
            "TPM quote signature algorithm is unsupported",
            Severity::Medium,
            "supported algorithms are RSASSA/RSAPSS-SHA256/384/512 and ECDSA P-256/P-384/P-521"
                .to_owned(),
        )),
    }
    Ok(TpmQuoteAudit {
        attestation,
        public,
        signature_algorithm,
        hash_algorithm,
        verification,
        findings,
    })
}

fn read_tpm2b(reader: &mut Reader<'_>) -> Result<Vec<u8>, TpmQuoteError> {
    let length = usize::from(
        reader
            .read_u16_be()
            .map_err(|_error| TpmQuoteError::Invalid("TPM2B length"))?,
    );
    if length > MAX_TPM_SIGNATURE_BYTES {
        return Err(TpmQuoteError::LimitExceeded("TPM signature component"));
    }
    Ok(reader
        .read_bytes(length)
        .map_err(|_error| TpmQuoteError::Invalid("TPM2B value"))?
        .to_vec())
}

const fn tpm_digest(hash: u16) -> Option<Digest> {
    match hash {
        TPM_ALG_SHA256 => Some(Digest::Sha256),
        TPM_ALG_SHA384 => Some(Digest::Sha384),
        TPM_ALG_SHA512 => Some(Digest::Sha512),
        _ => None,
    }
}

fn verify_rsa(
    public: &TpmPublic,
    hash: u16,
    message: &[u8],
    signature: &[u8],
    scheme: u16,
) -> TpmQuoteVerification {
    if public.key_type() != TpmKeyType::Rsa {
        return TpmQuoteVerification::Unsupported;
    }
    let Some(modulus) = public.rsa_modulus() else {
        return TpmQuoteVerification::Unsupported;
    };
    let Some(digest) = tpm_digest(hash) else {
        return TpmQuoteVerification::Unsupported;
    };
    let exponent = public.exponent().unwrap_or(65_537).to_be_bytes();
    let exponent = exponent
        .iter()
        .position(|byte| *byte != 0)
        .and_then(|index| exponent.get(index..))
        .unwrap_or(&[0x01]);
    let result = if scheme == TPM_ALG_RSAPSS {
        verify_pss(modulus, exponent, digest, digest, 32, message, signature)
    } else {
        verify_pkcs1_v1_5(modulus, exponent, digest, message, signature)
    };
    match result {
        Ok(true) => TpmQuoteVerification::Verified,
        Ok(false) | Err(_) => TpmQuoteVerification::Failed,
    }
}

fn verify_ecdsa(
    public: &TpmPublic,
    hash: u16,
    message: &[u8],
    r: &[u8],
    s: &[u8],
) -> TpmQuoteVerification {
    if public.key_type() != TpmKeyType::Ecc {
        return TpmQuoteVerification::Unsupported;
    }
    let Some(x) = public.ecc_x() else {
        return TpmQuoteVerification::Unsupported;
    };
    let Some(y) = public.ecc_y() else {
        return TpmQuoteVerification::Unsupported;
    };
    let mut point = Vec::with_capacity(x.len().saturating_add(y.len()).saturating_add(1));
    point.push(0x04);
    point.extend_from_slice(x);
    point.extend_from_slice(y);
    let result = match public.curve() {
        Some(0x0003) => verify_p256(message, r, s, &point),
        Some(0x0004) => verify_p384(message, r, s, &point),
        Some(0x0005) => verify_p521(message, r, s, &point),
        _ => return TpmQuoteVerification::Unsupported,
    };
    match result {
        Ok(true) => TpmQuoteVerification::Verified,
        Ok(false) | Err(_) => TpmQuoteVerification::Failed,
    }
    .tap_hash(hash)
}

trait HashCheck {
    fn tap_hash(self, hash: u16) -> Self;
}

impl HashCheck for TpmQuoteVerification {
    fn tap_hash(self, hash: u16) -> Self {
        if matches!(hash, TPM_ALG_SHA256 | TPM_ALG_SHA384 | TPM_ALG_SHA512) {
            self
        } else {
            Self::Unsupported
        }
    }
}

const fn finding(
    code: &'static str,
    title: &'static str,
    severity: Severity,
    detail: String,
) -> TpmQuoteFinding {
    TpmQuoteFinding {
        code,
        title,
        severity,
        detail,
    }
}

#[cfg(test)]
mod tests {
    #![allow(clippy::expect_used, clippy::panic, clippy::unwrap_used)]

    use super::{TpmQuoteVerification, verify_tpm_quote};

    #[test]
    fn verifies_rsa_quote_fixture() {
        let audit = verify_tpm_quote(
            include_bytes!("../tests/fixtures/tpm_quote.bin"),
            include_bytes!("../tests/fixtures/tpm_quote_sig.bin"),
            include_bytes!("../tests/fixtures/tpm_quote_pub.bin"),
        )
        .expect("quote");
        assert_eq!(audit.verification(), TpmQuoteVerification::Verified);
        assert_eq!(audit.findings(), []);
    }

    #[test]
    fn rejects_tampered_quote() {
        let mut attestation = include_bytes!("../tests/fixtures/tpm_quote.bin").to_vec();
        if let Some(byte) = attestation.last_mut() {
            *byte ^= 1;
        }
        let audit = verify_tpm_quote(
            &attestation,
            include_bytes!("../tests/fixtures/tpm_quote_sig.bin"),
            include_bytes!("../tests/fixtures/tpm_quote_pub.bin"),
        )
        .expect("quote");
        assert_eq!(audit.verification(), TpmQuoteVerification::Failed);
    }
}
