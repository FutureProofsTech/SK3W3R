//! Bounded RPM header-signature verification.
//!
//! Verifies the RPM signature header's RSA signature and SHA-256 payload digest
//! using an `OpenPGP` RSA public key. Package-manager database trust and key
//! revocation are not evaluated.

use sk3w3r_core::crypto::rsa::{Digest, verify_pkcs1_v1_5};
use sk3w3r_core::crypto::sha256::sha256;
use sk3w3r_core::crypto::sha512::{sha384, sha512};

use crate::openpgp::{OpenPgpError, audit_openpgp};
use crate::risk::Severity;

/// Maximum RPM file size.
pub const MAX_RPM_FILE_BYTES: usize = 256 * 1024 * 1024;

/// RPM verification failure.
#[derive(Debug)]
#[non_exhaustive]
pub enum RpmSignatureError {
    /// RPM header framing is malformed.
    Invalid,
    /// The `OpenPGP` key could not be parsed.
    Key(OpenPgpError),
    /// A cap was exceeded.
    LimitExceeded(&'static str),
}

impl std::fmt::Display for RpmSignatureError {
    #[inline]
    fn fmt(&self, formatter: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        match self {
            Self::Invalid => formatter.write_str("invalid RPM signature"),
            Self::Key(error) => write!(formatter, "RPM key error: {error}"),
            Self::LimitExceeded(what) => write!(formatter, "{what} limit exceeded"),
        }
    }
}

impl std::error::Error for RpmSignatureError {
    #[inline]
    fn source(&self) -> Option<&(dyn std::error::Error + 'static)> {
        match self {
            Self::Key(error) => Some(error),
            _ => None,
        }
    }
}

impl From<OpenPgpError> for RpmSignatureError {
    #[inline]
    fn from(error: OpenPgpError) -> Self {
        Self::Key(error)
    }
}

/// RPM signature verification result.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
#[non_exhaustive]
pub enum RpmVerification {
    /// Signature and payload digest are valid.
    Verified,
    /// Signature, digest, or key material is invalid.
    Failed,
    /// No supported RSA signature or key was available.
    Unsupported,
}

impl RpmVerification {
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

/// One RPM-signature finding.
#[derive(Debug, Clone, PartialEq, Eq)]
#[non_exhaustive]
pub struct RpmSignatureFinding {
    code: &'static str,
    title: &'static str,
    severity: Severity,
    detail: String,
}

impl RpmSignatureFinding {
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

/// Parsed RPM-signature result.
#[derive(Debug)]
#[non_exhaustive]
pub struct RpmSignatureAudit {
    payload_bytes: usize,
    header_digest_match: bool,
    payload_digest_algorithm: Option<&'static str>,
    payload_digest_match: Option<bool>,
    signature: RpmVerification,
    signer_key_id: Option<String>,
    findings: Vec<RpmSignatureFinding>,
}

impl RpmSignatureAudit {
    /// Returns the payload size.
    #[inline]
    #[must_use]
    pub const fn payload_bytes(&self) -> usize {
        self.payload_bytes
    }

    /// Returns whether the signed header SHA-256 digest matched.
    #[inline]
    #[must_use]
    pub const fn header_digest_match(&self) -> bool {
        self.header_digest_match
    }

    /// Returns the payload digest algorithm, when supported.
    #[inline]
    #[must_use]
    pub const fn payload_digest_algorithm(&self) -> Option<&'static str> {
        self.payload_digest_algorithm
    }

    /// Returns whether the payload digest matched, when present and supported.
    #[inline]
    #[must_use]
    pub const fn payload_digest_match(&self) -> Option<bool> {
        self.payload_digest_match
    }

    /// Returns the signature result.
    #[inline]
    #[must_use]
    pub const fn signature(&self) -> RpmVerification {
        self.signature
    }

    /// Returns the matching signer key ID.
    #[inline]
    #[must_use]
    pub fn signer_key_id(&self) -> Option<&str> {
        self.signer_key_id.as_deref()
    }

    /// Returns findings.
    #[inline]
    #[must_use]
    pub fn findings(&self) -> &[RpmSignatureFinding] {
        &self.findings
    }
}

/// Verifies one RPM signature header against an `OpenPGP` RSA key block.
///
/// # Errors
///
/// Returns [`RpmSignatureError`] for malformed RPM/key data or cap violations.
#[inline]
#[must_use = "the result must be handled"]
pub fn verify_rpm_signature(
    rpm: &[u8],
    key_data: &[u8],
) -> Result<RpmSignatureAudit, RpmSignatureError> {
    if rpm.len() > MAX_RPM_FILE_BYTES {
        return Err(RpmSignatureError::LimitExceeded("RPM file"));
    }
    if rpm.len() < 96 + 16 || !rpm.starts_with(&[0xed, 0xab, 0xee, 0xdb]) {
        return Err(RpmSignatureError::Invalid);
    }
    let key_doc = audit_openpgp(key_data)?;
    let (signature, digest_hex) = parse_signature_header(rpm)?;
    let (header_start, header_end) = main_header_range(rpm)?;
    let header = rpm
        .get(header_start..header_end)
        .ok_or(RpmSignatureError::Invalid)?;
    let payload = rpm.get(header_end..).ok_or(RpmSignatureError::Invalid)?;
    let header_digest_match = hex_lower(&sha256(header)).eq_ignore_ascii_case(&digest_hex);
    let payload_digest = main_header_payload_digest(rpm, header_start)?;
    let (payload_digest_algorithm, payload_digest_match) = match &payload_digest {
        Some((algorithm, expected)) => {
            let actual = match *algorithm {
                "SHA-256" => hex_lower(&sha256(payload)),
                "SHA-384" => hex_lower(&sha384(payload)),
                "SHA-512" => hex_lower(&sha512(payload)),
                _ => return Err(RpmSignatureError::Invalid),
            };
            (
                Some(*algorithm),
                Some(actual.eq_ignore_ascii_case(expected.as_str())),
            )
        }
        None => (None, None),
    };
    let signer = key_doc
        .keys()
        .iter()
        .find(|key| key.rsa_material().is_some());
    let signature_result =
        match signer.and_then(|key| key.rsa_material().map(|material| (key, material))) {
            Some((_key, (modulus, exponent))) => {
                match verify_pkcs1_v1_5(modulus, exponent, Digest::Sha256, header, &signature) {
                    Ok(true) => RpmVerification::Verified,
                    Ok(false) | Err(_) => RpmVerification::Failed,
                }
            }
            None => RpmVerification::Unsupported,
        };
    let mut findings = Vec::new();
    if !header_digest_match {
        findings.push(finding(
            "rpm_header_digest_mismatch",
            "RPM header digest does not match",
            Severity::High,
            "the signature header SHA-256 digest differs from the main header".to_owned(),
        ));
    }
    if payload_digest_match == Some(false) {
        findings.push(finding(
            "rpm_payload_digest_mismatch",
            "RPM payload digest does not match",
            Severity::High,
            "the signed main-header payload digest differs from the payload".to_owned(),
        ));
    }
    if payload_digest.is_none() {
        findings.push(finding(
            "rpm_payload_digest_missing",
            "RPM payload digest is absent or unsupported",
            Severity::Medium,
            "no supported SHA-256/384/512 payload digest is present in the signed header"
                .to_owned(),
        ));
    }
    if signature_result == RpmVerification::Failed {
        findings.push(finding(
            "rpm_signature_invalid",
            "RPM RSA signature is invalid",
            Severity::High,
            "the RSA signature did not verify against the supplied key".to_owned(),
        ));
    }
    if signature_result == RpmVerification::Unsupported {
        findings.push(finding(
            "rpm_signature_unsupported",
            "RPM signature key is unsupported",
            Severity::Medium,
            "an OpenPGP RSA public key is required".to_owned(),
        ));
    }
    Ok(RpmSignatureAudit {
        payload_bytes: payload.len(),
        header_digest_match,
        payload_digest_algorithm,
        payload_digest_match,
        signature: signature_result,
        signer_key_id: signer.map(|key| key.key_id().to_owned()),
        findings,
    })
}

fn main_header_payload_digest(
    rpm: &[u8],
    header_start: usize,
) -> Result<Option<(&'static str, String)>, RpmSignatureError> {
    let (entries, data, _data_end) = header_at(rpm, header_start)?;
    let algorithm = entries
        .iter()
        .find(|(tag, _typ, _offset, _count)| *tag == 5093)
        .and_then(|(_tag, _typ, offset, _count)| data.get(*offset..offset.saturating_add(4)))
        .and_then(|bytes| <[u8; 4]>::try_from(bytes).ok())
        .map(u32::from_be_bytes);
    let Some(algorithm) = algorithm else {
        return Ok(None);
    };
    let digest = entries
        .iter()
        .find(|(tag, _typ, _offset, _count)| *tag == 5092)
        .and_then(|(_tag, _typ, offset, _count)| {
            let rest = data.get(*offset..)?;
            let end = rest
                .iter()
                .position(|byte| *byte == 0)
                .unwrap_or(rest.len());
            rest.get(..end)
        })
        .and_then(|bytes| std::str::from_utf8(bytes).ok());
    let Some(digest) = digest else {
        return Ok(None);
    };
    let name = match algorithm {
        8 => "SHA-256",
        9 => "SHA-384",
        10 => "SHA-512",
        _ => return Ok(None),
    };
    Ok(Some((name, digest.to_owned())))
}

fn parse_signature_header(rpm: &[u8]) -> Result<(Vec<u8>, String), RpmSignatureError> {
    let (entries, data, _data_end) = signature_header(rpm, 96)?;
    let signature = entries
        .iter()
        .find(|(tag, _typ, _offset, _count)| *tag == 268)
        .and_then(|(_tag, _typ, offset, count)| data.get(*offset..offset.saturating_add(*count)))
        .ok_or(RpmSignatureError::Invalid)?;
    let digest = entries
        .iter()
        .find(|(tag, _typ, _offset, _count)| *tag == 273)
        .and_then(|(_tag, typ, offset, count)| {
            let rest = data.get(*offset..)?;
            if *typ == 6 {
                let end = rest
                    .iter()
                    .position(|byte| *byte == 0)
                    .unwrap_or(rest.len());
                rest.get(..end)
            } else {
                rest.get(..*count)
            }
        })
        .and_then(|bytes| std::str::from_utf8(bytes).ok())
        .ok_or(RpmSignatureError::Invalid)?;
    Ok((signature.to_vec(), digest.trim_end_matches('\0').to_owned()))
}

fn main_header_range(rpm: &[u8]) -> Result<(usize, usize), RpmSignatureError> {
    let (_entries, _data, data_end) = signature_header(rpm, 96)?;
    let offset = data_end
        .checked_add(7)
        .and_then(|value| value.checked_div(8))
        .and_then(|value| value.checked_mul(8))
        .ok_or(RpmSignatureError::Invalid)?;
    if rpm.get(offset..offset.saturating_add(4)) != Some(&[0x8e, 0xad, 0xe8, 0x01]) {
        return Err(RpmSignatureError::Invalid);
    }
    let count = usize::try_from(read_u32_be(
        rpm,
        offset.checked_add(8).ok_or(RpmSignatureError::Invalid)?,
    )?)
    .map_err(|_error| RpmSignatureError::Invalid)?;
    let data_size = usize::try_from(read_u32_be(
        rpm,
        offset.checked_add(12).ok_or(RpmSignatureError::Invalid)?,
    )?)
    .map_err(|_error| RpmSignatureError::Invalid)?;
    if count > 65_536 {
        return Err(RpmSignatureError::LimitExceeded("RPM header index"));
    }
    let end = offset
        .checked_add(16)
        .and_then(|value| value.checked_add(count.checked_mul(16)?))
        .and_then(|value| value.checked_add(data_size))
        .ok_or(RpmSignatureError::Invalid)?;
    if end > rpm.len() {
        return Err(RpmSignatureError::Invalid);
    }
    Ok((offset, end))
}

type HeaderEntries<'a> = (Vec<(u32, u32, usize, usize)>, &'a [u8], usize);

fn header_at(rpm: &[u8], offset: usize) -> Result<HeaderEntries<'_>, RpmSignatureError> {
    if rpm.get(offset..offset.saturating_add(4)) != Some(&[0x8e, 0xad, 0xe8, 0x01]) {
        return Err(RpmSignatureError::Invalid);
    }
    let count = usize::try_from(read_u32_be(
        rpm,
        offset.checked_add(8).ok_or(RpmSignatureError::Invalid)?,
    )?)
    .map_err(|_error| RpmSignatureError::Invalid)?;
    let data_size = usize::try_from(read_u32_be(
        rpm,
        offset.checked_add(12).ok_or(RpmSignatureError::Invalid)?,
    )?)
    .map_err(|_error| RpmSignatureError::Invalid)?;
    if count > 65_536 {
        return Err(RpmSignatureError::LimitExceeded("RPM header index"));
    }
    let data_start = offset
        .checked_add(16)
        .and_then(|value| value.checked_add(count.checked_mul(16)?))
        .ok_or(RpmSignatureError::Invalid)?;
    let data_end = data_start
        .checked_add(data_size)
        .ok_or(RpmSignatureError::Invalid)?;
    let data = rpm
        .get(data_start..data_end)
        .ok_or(RpmSignatureError::Invalid)?;
    let mut entries = Vec::new();
    for index in 0..count {
        let entry = offset
            .checked_add(16)
            .and_then(|value| value.checked_add(index.checked_mul(16)?))
            .ok_or(RpmSignatureError::Invalid)?;
        entries.push((
            read_u32_be(rpm, entry)?,
            read_u32_be(rpm, entry.checked_add(4).ok_or(RpmSignatureError::Invalid)?)?,
            usize::try_from(read_u32_be(
                rpm,
                entry.checked_add(8).ok_or(RpmSignatureError::Invalid)?,
            )?)
            .map_err(|_error| RpmSignatureError::Invalid)?,
            usize::try_from(read_u32_be(
                rpm,
                entry.checked_add(12).ok_or(RpmSignatureError::Invalid)?,
            )?)
            .map_err(|_error| RpmSignatureError::Invalid)?,
        ));
    }
    Ok((entries, data, data_end))
}

fn signature_header(rpm: &[u8], offset: usize) -> Result<HeaderEntries<'_>, RpmSignatureError> {
    header_at(rpm, offset)
}

fn hex_lower(bytes: &[u8]) -> String {
    let mut output = String::with_capacity(bytes.len().saturating_mul(2));
    for byte in bytes {
        let _ = core::fmt::Write::write_fmt(&mut output, format_args!("{byte:02x}"));
    }
    output
}

fn read_u32_be(data: &[u8], offset: usize) -> Result<u32, RpmSignatureError> {
    let bytes = data
        .get(offset..offset.checked_add(4).ok_or(RpmSignatureError::Invalid)?)
        .ok_or(RpmSignatureError::Invalid)?;
    let bytes: [u8; 4] = bytes
        .try_into()
        .map_err(|_error| RpmSignatureError::Invalid)?;
    Ok(u32::from_be_bytes(bytes))
}

const fn finding(
    code: &'static str,
    title: &'static str,
    severity: Severity,
    detail: String,
) -> RpmSignatureFinding {
    RpmSignatureFinding {
        code,
        title,
        severity,
        detail,
    }
}

#[cfg(test)]
mod tests {
    #![allow(clippy::expect_used, clippy::panic, clippy::unwrap_used)]

    use super::{RpmSignatureError, RpmVerification, verify_rpm_signature};

    #[test]
    fn verifies_signed_rpm_fixture() {
        let audit = verify_rpm_signature(
            include_bytes!("../tests/fixtures/package_test_signed.rpm"),
            include_bytes!("../tests/fixtures/rpm_signer.pub.pgp"),
        )
        .expect("rpm");
        assert!(audit.header_digest_match());
        assert_eq!(audit.payload_digest_algorithm(), Some("SHA-256"));
        assert_eq!(audit.payload_digest_match(), Some(true));
        assert_eq!(audit.signature(), RpmVerification::Verified);
        assert_eq!(audit.findings(), []);
    }

    #[test]
    fn rejects_unsigned_and_tampered_rpm() {
        assert!(matches!(
            verify_rpm_signature(
                include_bytes!("../tests/fixtures/package_test.rpm"),
                include_bytes!("../tests/fixtures/rpm_signer.pub.pgp"),
            ),
            Err(RpmSignatureError::Invalid)
        ));
        let mut tampered = include_bytes!("../tests/fixtures/package_test_signed.rpm").to_vec();
        if let Some(byte) = tampered.last_mut() {
            *byte ^= 1;
        }
        let audit = verify_rpm_signature(
            &tampered,
            include_bytes!("../tests/fixtures/rpm_signer.pub.pgp"),
        )
        .expect("tampered");
        assert!(audit.header_digest_match());
        assert_eq!(audit.payload_digest_match(), Some(false));
        assert!(
            audit
                .findings()
                .iter()
                .any(|finding| finding.code() == "rpm_payload_digest_mismatch")
        );
    }
}
