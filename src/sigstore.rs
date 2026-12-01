//! Bounded Sigstore bundle signature verification.
//!
//! Supports bundles carrying a certificate plus a raw `messageSignature` over
//! a message digest. DSSE envelopes, Rekor inclusion proofs, transparency-log
//! identity, and certificate-chain trust are not evaluated.

use sk3w3r_core::crypto::ecdsa::{verify_p256_digest, verify_p384_digest, verify_p521_digest};
use sk3w3r_core::crypto::ed25519::verify_ed25519;
use sk3w3r_core::crypto::sha256::sha256;
use sk3w3r_core::crypto::sha512::{sha384, sha512};
use sk3w3r_core::encoding::base64;
use sk3w3r_core::x509::EcdsaSignature;
use sk3w3r_core::x509::cert::Certificate;
use sk3w3r_core::x509::oid;

use crate::imports::json::{JsonError, JsonValue, parse};
use crate::probe::CertificateSummary;
use crate::risk::Severity;

/// Maximum bundle size.
pub const MAX_SIGSTORE_BUNDLE_BYTES: usize = 16 * 1024 * 1024;
/// Maximum artifact size.
pub const MAX_SIGSTORE_ARTIFACT_BYTES: u64 = 256 * 1024 * 1024;

/// Sigstore failure.
#[derive(Debug)]
#[non_exhaustive]
pub enum SigstoreError {
    /// Bundle JSON is malformed.
    Json(JsonError),
    /// Required fields are missing or malformed.
    Invalid(&'static str),
    /// The signature or certificate algorithm is unsupported.
    Unsupported(&'static str),
    /// A cap was exceeded.
    LimitExceeded(&'static str),
}

impl std::fmt::Display for SigstoreError {
    #[inline]
    fn fmt(&self, formatter: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        match self {
            Self::Json(error) => write!(formatter, "Sigstore JSON error: {error}"),
            Self::Invalid(field) => write!(formatter, "invalid Sigstore bundle: {field}"),
            Self::Unsupported(what) => write!(formatter, "unsupported Sigstore {what}"),
            Self::LimitExceeded(what) => write!(formatter, "{what} limit exceeded"),
        }
    }
}

impl std::error::Error for SigstoreError {
    #[inline]
    fn source(&self) -> Option<&(dyn std::error::Error + 'static)> {
        match self {
            Self::Json(error) => Some(error),
            _ => None,
        }
    }
}

impl From<JsonError> for SigstoreError {
    #[inline]
    fn from(error: JsonError) -> Self {
        Self::Json(error)
    }
}

/// Signature verification result.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
#[non_exhaustive]
pub enum SigstoreVerification {
    /// Signature is valid for the embedded certificate.
    Verified,
    /// Signature is invalid.
    Failed,
    /// Signature algorithm is unsupported.
    Unsupported,
}

impl SigstoreVerification {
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

/// One Sigstore finding.
#[derive(Debug, Clone, PartialEq, Eq)]
#[non_exhaustive]
pub struct SigstoreFinding {
    code: &'static str,
    title: &'static str,
    severity: Severity,
    detail: String,
}

impl SigstoreFinding {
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

/// Parsed and verified Sigstore bundle.
#[derive(Debug)]
#[non_exhaustive]
pub struct SigstoreAudit {
    media_type: Option<String>,
    payload_type: Option<String>,
    digest_algorithm: String,
    digest_len: usize,
    digest_match: Option<bool>,
    signature: SigstoreVerification,
    certificate: Option<CertificateSummary>,
    findings: Vec<SigstoreFinding>,
}

impl SigstoreAudit {
    /// Returns the bundle media type.
    #[inline]
    #[must_use]
    pub fn media_type(&self) -> Option<&str> {
        self.media_type.as_deref()
    }

    /// Returns the DSSE payload type.
    #[inline]
    #[must_use]
    pub fn payload_type(&self) -> Option<&str> {
        self.payload_type.as_deref()
    }

    /// Returns the digest algorithm name.
    #[inline]
    #[must_use]
    pub fn digest_algorithm(&self) -> &str {
        &self.digest_algorithm
    }

    /// Returns the digest length.
    #[inline]
    #[must_use]
    pub const fn digest_len(&self) -> usize {
        self.digest_len
    }

    /// Returns whether a supplied artifact matched the digest.
    #[inline]
    #[must_use]
    pub const fn digest_match(&self) -> Option<bool> {
        self.digest_match
    }

    /// Returns the signature verification result.
    #[inline]
    #[must_use]
    pub const fn signature(&self) -> SigstoreVerification {
        self.signature
    }

    /// Returns the embedded certificate summary.
    #[inline]
    #[must_use]
    pub const fn certificate(&self) -> Option<&CertificateSummary> {
        self.certificate.as_ref()
    }

    /// Returns findings.
    #[inline]
    #[must_use]
    pub fn findings(&self) -> &[SigstoreFinding] {
        &self.findings
    }
}

/// Verifies one Sigstore `messageSignature` bundle, optionally binding an
/// artifact to the embedded digest.
///
/// # Errors
///
/// Returns [`SigstoreError`] for malformed JSON/base64, missing fields,
/// unsupported algorithms, or cap violations.
#[inline]
#[allow(clippy::too_many_lines)] // JSON extraction and scheme selection.
#[must_use = "the result must be handled"]
pub fn verify_sigstore_bundle(
    bundle: &[u8],
    artifact: Option<&[u8]>,
) -> Result<SigstoreAudit, SigstoreError> {
    if bundle.len() > MAX_SIGSTORE_BUNDLE_BYTES {
        return Err(SigstoreError::LimitExceeded("Sigstore bundle"));
    }
    if artifact.is_some_and(|data| {
        u64::try_from(data.len()).unwrap_or(u64::MAX) > MAX_SIGSTORE_ARTIFACT_BYTES
    }) {
        return Err(SigstoreError::LimitExceeded("Sigstore artifact"));
    }
    let document = parse(bundle)?;
    let media_type = document
        .get("mediaType")
        .and_then(JsonValue::as_str)
        .map(ToOwned::to_owned);
    let material = document
        .get("verificationMaterial")
        .ok_or(SigstoreError::Invalid("verificationMaterial"))?;
    let certificate_bytes = material
        .get("certificate")
        .and_then(|certificate| certificate.get("rawBytes"))
        .and_then(JsonValue::as_str)
        .or_else(|| {
            material
                .get("x509CertificateChain")
                .and_then(|chain| chain.get("certificates"))
                .and_then(JsonValue::as_array)
                .and_then(|certificates| certificates.first())
                .and_then(|certificate| certificate.get("rawBytes"))
                .and_then(JsonValue::as_str)
        })
        .ok_or(SigstoreError::Invalid("certificate.rawBytes"))?;
    let certificate_der = decode_base64(certificate_bytes, "certificate")?;
    let certificate = Certificate::parse(&certificate_der)
        .map_err(|_error| SigstoreError::Invalid("certificate DER"))?;
    let summary = CertificateSummary::from_der(&certificate_der)
        .map_err(|_error| SigstoreError::Invalid("certificate summary"))?;
    let (digest_algorithm, digest_len, digest_match, signature, payload_type) =
        if let Some(message) = document.get("messageSignature") {
            let digest_object = message
                .get("messageDigest")
                .ok_or(SigstoreError::Invalid("messageDigest"))?;
            let algorithm = digest_object
                .get("algorithm")
                .and_then(JsonValue::as_str)
                .ok_or(SigstoreError::Invalid("messageDigest.algorithm"))?;
            let digest = decode_base64(
                digest_object
                    .get("digest")
                    .and_then(JsonValue::as_str)
                    .ok_or(SigstoreError::Invalid("messageDigest.digest"))?,
                "digest",
            )?;
            let signature = decode_base64(
                message
                    .get("signature")
                    .and_then(JsonValue::as_str)
                    .ok_or(SigstoreError::Invalid("messageSignature.signature"))?,
                "signature",
            )?;
            let digest_match = artifact
                .map(|data| digest_for(algorithm, data).is_some_and(|value| value == digest));
            (
                algorithm.to_owned(),
                digest.len(),
                digest_match,
                verify_signature(&certificate, &digest, &signature),
                None,
            )
        } else if let Some(dsse) = document.get("dsseEnvelope") {
            let payload_type = dsse
                .get("payloadType")
                .and_then(JsonValue::as_str)
                .ok_or(SigstoreError::Invalid("dsseEnvelope.payloadType"))?;
            let payload = decode_base64(
                dsse.get("payload")
                    .and_then(JsonValue::as_str)
                    .ok_or(SigstoreError::Invalid("dsseEnvelope.payload"))?,
                "payload",
            )?;
            let signature_value = dsse
                .get("signatures")
                .and_then(JsonValue::as_array)
                .and_then(|signatures| signatures.first())
                .and_then(|signature| signature.get("sig"))
                .and_then(JsonValue::as_str)
                .ok_or(SigstoreError::Invalid("dsseEnvelope.signatures"))?;
            let signature = decode_base64(signature_value, "signature")?;
            let pae = dsse_pae(payload_type.as_bytes(), &payload);
            let pae_digest = sha256(&pae);
            let digest_match = artifact.and_then(|data| dsse_artifact_match(&payload, data));
            (
                "DSSE".to_owned(),
                payload.len(),
                digest_match,
                verify_signature(&certificate, &pae_digest, &signature),
                Some(payload_type.to_owned()),
            )
        } else {
            return Err(SigstoreError::Unsupported("bundle signature"));
        };
    let mut findings = Vec::new();
    if digest_match == Some(false) {
        findings.push(finding(
            "sigstore_digest_mismatch",
            "Sigstore artifact digest does not match the bundle",
            Severity::High,
            "the supplied artifact digest differs from the bundle digest or subject".to_owned(),
        ));
    }
    match signature {
        SigstoreVerification::Failed => findings.push(finding(
            "sigstore_signature_invalid",
            "Sigstore message signature is invalid",
            Severity::High,
            "the signature did not verify against the embedded certificate".to_owned(),
        )),
        SigstoreVerification::Unsupported => findings.push(finding(
            "sigstore_signature_unsupported",
            "Sigstore signature algorithm is unsupported",
            Severity::Medium,
            "RSA, ECDSA P-256/P-384/P-521, and Ed25519 are supported".to_owned(),
        )),
        SigstoreVerification::Verified => {}
    }
    Ok(SigstoreAudit {
        media_type,
        payload_type,
        digest_algorithm,
        digest_len,
        digest_match,
        signature,
        certificate: Some(summary),
        findings,
    })
}

fn decode_base64(value: &str, field: &'static str) -> Result<Vec<u8>, SigstoreError> {
    if value.is_empty() {
        return Err(SigstoreError::Invalid(field));
    }
    let capacity = value
        .len()
        .checked_mul(3)
        .and_then(|value| value.checked_div(4))
        .and_then(|value| value.checked_add(3))
        .ok_or(SigstoreError::LimitExceeded("Sigstore base64"))?;
    let mut output = vec![0_u8; capacity];
    let length = base64::decode_into(value.as_bytes(), &mut output)
        .map_err(|_error| SigstoreError::Invalid(field))?;
    output.truncate(length);
    Ok(output)
}

fn digest_for(algorithm: &str, data: &[u8]) -> Option<Vec<u8>> {
    match algorithm {
        "SHA2_256" | "SHA256" => Some(sha256(data).to_vec()),
        "SHA2_384" | "SHA384" => Some(sha384(data).to_vec()),
        "SHA2_512" | "SHA512" => Some(sha512(data).to_vec()),
        _ => None,
    }
}

/// Checks whether a bundle digest or DSSE subject matches a SHA-256 hex digest.
///
/// Returns `None` when the bundle has no SHA-256 digest or the algorithm is not
/// SHA-256.
///
/// # Errors
///
/// Returns [`SigstoreError`] for malformed JSON/base64, missing fields, or cap
/// violations.
#[inline]
pub fn sigstore_matches_digest(
    bundle: &[u8],
    digest_hex: &str,
) -> Result<Option<bool>, SigstoreError> {
    let document = parse(bundle)?;
    if let Some(message) = document.get("messageSignature") {
        let digest_object = message
            .get("messageDigest")
            .ok_or(SigstoreError::Invalid("messageDigest"))?;
        let algorithm = digest_object
            .get("algorithm")
            .and_then(JsonValue::as_str)
            .ok_or(SigstoreError::Invalid("messageDigest.algorithm"))?;
        if !matches!(algorithm, "SHA2_256" | "SHA256") {
            return Ok(None);
        }
        let digest = decode_base64(
            digest_object
                .get("digest")
                .and_then(JsonValue::as_str)
                .ok_or(SigstoreError::Invalid("messageDigest.digest"))?,
            "digest",
        )?;
        return Ok(Some(digest_hex.eq_ignore_ascii_case(&hex_lower(&digest))));
    }
    if let Some(dsse) = document.get("dsseEnvelope") {
        let payload = decode_base64(
            dsse.get("payload")
                .and_then(JsonValue::as_str)
                .ok_or(SigstoreError::Invalid("dsseEnvelope.payload"))?,
            "payload",
        )?;
        let document = parse(&payload)?;
        let Some(subjects) = document.get("subject").and_then(JsonValue::as_array) else {
            return Ok(None);
        };
        let mut saw_digest = false;
        for subject in subjects {
            if let Some(value) = subject
                .get("digest")
                .and_then(|digest| digest.get("sha256"))
                .and_then(JsonValue::as_str)
            {
                saw_digest = true;
                if value.eq_ignore_ascii_case(digest_hex) {
                    return Ok(Some(true));
                }
            }
        }
        return Ok(if saw_digest { Some(false) } else { None });
    }
    Ok(None)
}

fn dsse_pae(payload_type: &[u8], payload: &[u8]) -> Vec<u8> {
    let mut output = Vec::new();
    output.extend_from_slice(b"DSSEv1 ");
    output.extend_from_slice(payload_type.len().to_string().as_bytes());
    output.push(b' ');
    output.extend_from_slice(payload_type);
    output.push(b' ');
    output.extend_from_slice(payload.len().to_string().as_bytes());
    output.push(b' ');
    output.extend_from_slice(payload);
    output
}

fn dsse_artifact_match(payload: &[u8], artifact: &[u8]) -> Option<bool> {
    let document = parse(payload).ok()?;
    let subjects = document.get("subject").and_then(JsonValue::as_array)?;
    if subjects.is_empty() {
        return None;
    }
    let expected = hex_lower(&sha256(artifact));
    let mut saw_digest = false;
    for subject in subjects {
        let Some(digest) = subject
            .get("digest")
            .and_then(|digest| digest.get("sha256"))
            .and_then(JsonValue::as_str)
        else {
            continue;
        };
        saw_digest = true;
        if digest.eq_ignore_ascii_case(&expected) {
            return Some(true);
        }
    }
    if saw_digest { Some(false) } else { None }
}

fn hex_lower(bytes: &[u8]) -> String {
    let mut output = String::with_capacity(bytes.len().saturating_mul(2));
    for byte in bytes {
        let _ = core::fmt::Write::write_fmt(&mut output, format_args!("{byte:02x}"));
    }
    output
}

fn verify_signature(
    certificate: &Certificate<'_>,
    digest: &[u8],
    signature: &[u8],
) -> SigstoreVerification {
    let spki = certificate.tbs().subject_public_key_info();
    let algorithm = spki.algorithm();
    let oid_value = algorithm.oid();
    if oid_value == oid::EC_PUBLIC_KEY {
        let Some(parameters) = algorithm.parameters() else {
            return SigstoreVerification::Unsupported;
        };
        let curve = parameters.value();
        let Ok(signature) = EcdsaSignature::parse(signature) else {
            return SigstoreVerification::Failed;
        };
        let key = spki.key().bytes();
        let result = if curve == oid::P256 {
            verify_p256_digest(digest, signature.r(), signature.s(), key)
        } else if curve == oid::P384 {
            verify_p384_digest(digest, signature.r(), signature.s(), key)
        } else if curve == oid::P521 {
            verify_p521_digest(digest, signature.r(), signature.s(), key)
        } else {
            return SigstoreVerification::Unsupported;
        };
        return match result {
            Ok(true) => SigstoreVerification::Verified,
            Ok(false) | Err(_) => SigstoreVerification::Failed,
        };
    }
    if oid_value == oid::ED25519 {
        return match verify_ed25519(digest, signature, spki.key().bytes()) {
            Ok(true) => SigstoreVerification::Verified,
            Ok(false) | Err(_) => SigstoreVerification::Failed,
        };
    }
    if oid_value == oid::RSA_ENCRYPTION || oid_value == oid::RSASSA_PSS {
        for scheme in [0x0401_u16, 0x0501, 0x0601] {
            if crate::pki::verify_tls13_signature(scheme, digest, signature, &spki) == Some(true) {
                return SigstoreVerification::Verified;
            }
        }
        return SigstoreVerification::Failed;
    }
    SigstoreVerification::Unsupported
}

const fn finding(
    code: &'static str,
    title: &'static str,
    severity: Severity,
    detail: String,
) -> SigstoreFinding {
    SigstoreFinding {
        code,
        title,
        severity,
        detail,
    }
}

#[cfg(test)]
mod tests {
    #![allow(clippy::expect_used, clippy::panic, clippy::unwrap_used)]

    use super::{SigstoreError, verify_sigstore_bundle};

    #[test]
    fn rejects_malformed_bundles() {
        assert!(matches!(
            verify_sigstore_bundle(b"not json", None),
            Err(SigstoreError::Json(_))
        ));
        assert!(matches!(
            verify_sigstore_bundle(br#"{"verificationMaterial":{}}"#, None),
            Err(SigstoreError::Invalid(_))
        ));
    }
}
