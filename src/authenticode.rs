//! Bounded Authenticode (PE PKCS#7) signature and image-digest verification.
//!
//! Verifies the embedded CMS signer and the `SpcIndirectDataContent` image digest.
//! Certificate-chain trust, timestamping, and revocation are not evaluated.

use sk3w3r_core::bytes::Reader;
use sk3w3r_core::crypto::sha256::sha256;
use sk3w3r_core::crypto::sha512::{sha384, sha512};
use sk3w3r_core::x509::der::{TagClass, read_tlv};
use sk3w3r_core::x509::oid;

use crate::cms::{CmsError, CmsVerification, cms_encapsulated_content, verify_cms_detached};
use crate::risk::Severity;

/// Maximum PE file size.
pub const MAX_AUTHENTICODE_FILE_BYTES: usize = 256 * 1024 * 1024;
/// Maximum CMS blob size.
pub const MAX_AUTHENTICODE_CMS_BYTES: usize = 16 * 1024 * 1024;

/// Authenticode failure.
#[derive(Debug)]
#[non_exhaustive]
pub enum AuthenticodeError {
    /// PE or certificate-table framing is invalid.
    Invalid,
    /// CMS parsing or verification failed.
    Cms(CmsError),
    /// A cap was exceeded.
    LimitExceeded(&'static str),
}

impl std::fmt::Display for AuthenticodeError {
    #[inline]
    fn fmt(&self, formatter: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        match self {
            Self::Invalid => formatter.write_str("invalid Authenticode PE"),
            Self::Cms(error) => write!(formatter, "Authenticode CMS: {error}"),
            Self::LimitExceeded(what) => write!(formatter, "{what} limit exceeded"),
        }
    }
}

impl std::error::Error for AuthenticodeError {
    #[inline]
    fn source(&self) -> Option<&(dyn std::error::Error + 'static)> {
        match self {
            Self::Cms(error) => Some(error),
            _ => None,
        }
    }
}

impl From<CmsError> for AuthenticodeError {
    #[inline]
    fn from(error: CmsError) -> Self {
        Self::Cms(error)
    }
}

/// One Authenticode finding.
#[derive(Debug, Clone, PartialEq, Eq)]
#[non_exhaustive]
pub struct AuthenticodeFinding {
    code: &'static str,
    title: &'static str,
    severity: Severity,
    detail: String,
}

impl AuthenticodeFinding {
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

/// Parsed Authenticode result.
#[derive(Debug)]
#[non_exhaustive]
pub struct AuthenticodeAudit {
    digest_algorithm: &'static str,
    digest_match: bool,
    signature: CmsVerification,
    signer_count: usize,
    certificate_count: usize,
    findings: Vec<AuthenticodeFinding>,
}

impl AuthenticodeAudit {
    /// Returns the image-digest algorithm.
    #[inline]
    #[must_use]
    pub const fn digest_algorithm(&self) -> &'static str {
        self.digest_algorithm
    }

    /// Returns whether the Spc image digest matches the PE image.
    #[inline]
    #[must_use]
    pub const fn digest_match(&self) -> bool {
        self.digest_match
    }

    /// Returns the CMS signature result.
    #[inline]
    #[must_use]
    pub const fn signature(&self) -> CmsVerification {
        self.signature
    }

    /// Returns the signer count.
    #[inline]
    #[must_use]
    pub const fn signer_count(&self) -> usize {
        self.signer_count
    }

    /// Returns the certificate count.
    #[inline]
    #[must_use]
    pub const fn certificate_count(&self) -> usize {
        self.certificate_count
    }

    /// Returns findings.
    #[inline]
    #[must_use]
    pub fn findings(&self) -> &[AuthenticodeFinding] {
        &self.findings
    }
}

/// Verifies one Authenticode-signed PE image.
///
/// # Errors
///
/// Returns [`AuthenticodeError`] for malformed PE/CMS data or cap violations.
#[inline]
#[allow(clippy::too_many_lines)] // PE/CMS/Spc field traversal.
#[must_use = "the result must be handled"]
pub fn verify_authenticode(pe: &[u8]) -> Result<AuthenticodeAudit, AuthenticodeError> {
    if pe.len() > MAX_AUTHENTICODE_FILE_BYTES {
        return Err(AuthenticodeError::LimitExceeded("Authenticode PE"));
    }
    if pe.len() < 0x40 || !pe.starts_with(b"MZ") {
        return Err(AuthenticodeError::Invalid);
    }
    let pe_offset =
        usize::try_from(read_u32_le(pe, 0x3c)?).map_err(|_error| AuthenticodeError::Invalid)?;
    if pe.get(pe_offset..pe_offset.saturating_add(4)) != Some(b"PE\0\0") {
        return Err(AuthenticodeError::Invalid);
    }
    let optional_size = usize::from(read_u16_le(
        pe,
        pe_offset
            .checked_add(20)
            .ok_or(AuthenticodeError::Invalid)?,
    )?);
    let optional = pe_offset
        .checked_add(24)
        .ok_or(AuthenticodeError::Invalid)?;
    let magic = read_u16_le(pe, optional)?;
    let directory = match magic {
        0x10b => optional.checked_add(96).ok_or(AuthenticodeError::Invalid)?,
        0x20b => optional
            .checked_add(112)
            .ok_or(AuthenticodeError::Invalid)?,
        _ => return Err(AuthenticodeError::Invalid),
    };
    let optional_end = optional
        .checked_add(optional_size)
        .ok_or(AuthenticodeError::Invalid)?;
    if directory
        .checked_add(40)
        .is_none_or(|end| end > optional_end)
    {
        return Err(AuthenticodeError::Invalid);
    }
    let checksum = optional.checked_add(64).ok_or(AuthenticodeError::Invalid)?;
    let security = directory
        .checked_add(32)
        .ok_or(AuthenticodeError::Invalid)?;
    let certificate_offset =
        usize::try_from(read_u32_le(pe, security)?).map_err(|_error| AuthenticodeError::Invalid)?;
    let certificate_size = usize::try_from(read_u32_le(
        pe,
        security.checked_add(4).ok_or(AuthenticodeError::Invalid)?,
    )?)
    .map_err(|_error| AuthenticodeError::Invalid)?;
    if certificate_offset == 0 || certificate_size < 8 || certificate_offset >= pe.len() {
        return Err(AuthenticodeError::Invalid);
    }
    let certificate_end = certificate_offset
        .checked_add(certificate_size)
        .ok_or(AuthenticodeError::Invalid)?;
    if certificate_end > pe.len() {
        return Err(AuthenticodeError::Invalid);
    }
    let win_length = usize::try_from(read_u32_le(pe, certificate_offset)?)
        .map_err(|_error| AuthenticodeError::Invalid)?;
    let win_type = read_u16_le(
        pe,
        certificate_offset
            .checked_add(6)
            .ok_or(AuthenticodeError::Invalid)?,
    )?;
    if win_type != 0x0002 || win_length < 8 {
        return Err(AuthenticodeError::Invalid);
    }
    let cms_start = certificate_offset
        .checked_add(8)
        .ok_or(AuthenticodeError::Invalid)?;
    let cms_end = certificate_offset
        .checked_add(win_length)
        .ok_or(AuthenticodeError::Invalid)?;
    let cms = pe
        .get(cms_start..cms_end)
        .ok_or(AuthenticodeError::Invalid)?;
    if cms.len() > MAX_AUTHENTICODE_CMS_BYTES {
        return Err(AuthenticodeError::LimitExceeded("Authenticode CMS"));
    }
    let spc = cms_encapsulated_content(cms)?.ok_or(AuthenticodeError::Invalid)?;
    let (algorithm, expected_digest) = parse_spc_digest(&spc)?;
    let actual_digest = image_digest(pe, certificate_offset, checksum, security, algorithm)?;
    let digest_match = actual_digest == expected_digest;
    let cms_audit = verify_cms_detached(cms, &spc)?;
    let mut findings = Vec::new();
    if cms_audit.verification() == CmsVerification::Failed {
        findings.push(finding(
            "authenticode_signature_invalid",
            "Authenticode CMS signature is invalid",
            Severity::High,
            "the embedded PKCS#7 signer did not verify over SpcIndirectDataContent".to_owned(),
        ));
    }
    if cms_audit.verification() == CmsVerification::Unsupported {
        findings.push(finding(
            "authenticode_signature_unsupported",
            "Authenticode CMS algorithm is unsupported",
            Severity::Medium,
            "RSA/ECDSA/Ed25519 CMS signers are supported".to_owned(),
        ));
    }
    if !digest_match {
        findings.push(finding(
            "authenticode_digest_mismatch",
            "Authenticode image digest does not match",
            Severity::High,
            "SpcIndirectDataContent does not match the PE image".to_owned(),
        ));
    }
    if algorithm == "SHA-1" {
        findings.push(finding(
            "authenticode_sha1_digest",
            "Authenticode uses a SHA-1 image digest",
            Severity::Medium,
            "the SpcIndirectDataContent digest algorithm is SHA-1".to_owned(),
        ));
    }
    Ok(AuthenticodeAudit {
        digest_algorithm: algorithm,
        digest_match,
        signature: cms_audit.verification(),
        signer_count: cms_audit.signers(),
        certificate_count: cms_audit.certificates(),
        findings,
    })
}

fn parse_spc_digest(spc: &[u8]) -> Result<(&'static str, Vec<u8>), AuthenticodeError> {
    let mut reader = Reader::new(spc);
    let outer = read_tlv(&mut reader).map_err(|_error| AuthenticodeError::Invalid)?;
    if !reader.is_empty()
        || outer.tag().class() != TagClass::Universal
        || outer.tag().number() != 16
    {
        return Err(AuthenticodeError::Invalid);
    }
    let mut content = Reader::new(outer.value());
    let _data = read_tlv(&mut content).map_err(|_error| AuthenticodeError::Invalid)?;
    let digest_info = read_tlv(&mut content).map_err(|_error| AuthenticodeError::Invalid)?;
    if !content.is_empty()
        || digest_info.tag().class() != TagClass::Universal
        || digest_info.tag().number() != 16
    {
        return Err(AuthenticodeError::Invalid);
    }
    let mut digest_reader = Reader::new(digest_info.value());
    let algorithm = read_tlv(&mut digest_reader).map_err(|_error| AuthenticodeError::Invalid)?;
    let digest = read_tlv(&mut digest_reader).map_err(|_error| AuthenticodeError::Invalid)?;
    if !digest_reader.is_empty()
        || algorithm.tag().class() != TagClass::Universal
        || algorithm.tag().number() != 16
        || digest.tag().class() != TagClass::Universal
        || digest.tag().number() != 4
    {
        return Err(AuthenticodeError::Invalid);
    }
    let mut algorithm_reader = Reader::new(algorithm.value());
    let oid = read_tlv(&mut algorithm_reader).map_err(|_error| AuthenticodeError::Invalid)?;
    if oid.tag().class() != TagClass::Universal || oid.tag().number() != 6 {
        return Err(AuthenticodeError::Invalid);
    }
    let name = if oid.value() == oid::SHA256 {
        "SHA-256"
    } else if oid.value() == oid::SHA384 {
        "SHA-384"
    } else if oid.value() == oid::SHA512 {
        "SHA-512"
    } else if oid.value() == [0x2b, 0x0e, 0x03, 0x02, 0x1a] {
        "SHA-1"
    } else {
        return Err(AuthenticodeError::Invalid);
    };
    Ok((name, digest.value().to_vec()))
}

fn image_digest(
    pe: &[u8],
    certificate_offset: usize,
    checksum: usize,
    security: usize,
    algorithm: &'static str,
) -> Result<Vec<u8>, AuthenticodeError> {
    if checksum
        .checked_add(4)
        .is_none_or(|end| end > certificate_offset)
        || security
            .checked_add(8)
            .is_none_or(|end| end > certificate_offset)
    {
        return Err(AuthenticodeError::Invalid);
    }
    let mut image = pe
        .get(..certificate_offset)
        .ok_or(AuthenticodeError::Invalid)?
        .to_vec();
    if let Some(slot) = image.get_mut(checksum..checksum.saturating_add(4)) {
        slot.fill(0);
    }
    if let Some(slot) = image.get_mut(security..security.saturating_add(8)) {
        slot.fill(0);
    }
    Ok(match algorithm {
        "SHA-256" => sha256(&image).to_vec(),
        "SHA-384" => sha384(&image).to_vec(),
        "SHA-512" => sha512(&image).to_vec(),
        "SHA-1" => sk3w3r_core::crypto::sha1::sha1(&image).to_vec(),
        _ => return Err(AuthenticodeError::Invalid),
    })
}

fn read_u16_le(data: &[u8], offset: usize) -> Result<u16, AuthenticodeError> {
    let bytes = data
        .get(offset..offset.checked_add(2).ok_or(AuthenticodeError::Invalid)?)
        .ok_or(AuthenticodeError::Invalid)?;
    let bytes: [u8; 2] = bytes
        .try_into()
        .map_err(|_error| AuthenticodeError::Invalid)?;
    Ok(u16::from_le_bytes(bytes))
}

fn read_u32_le(data: &[u8], offset: usize) -> Result<u32, AuthenticodeError> {
    let bytes = data
        .get(offset..offset.checked_add(4).ok_or(AuthenticodeError::Invalid)?)
        .ok_or(AuthenticodeError::Invalid)?;
    let bytes: [u8; 4] = bytes
        .try_into()
        .map_err(|_error| AuthenticodeError::Invalid)?;
    Ok(u32::from_le_bytes(bytes))
}

const fn finding(
    code: &'static str,
    title: &'static str,
    severity: Severity,
    detail: String,
) -> AuthenticodeFinding {
    AuthenticodeFinding {
        code,
        title,
        severity,
        detail,
    }
}

#[cfg(test)]
mod tests {
    #![allow(clippy::expect_used, clippy::panic, clippy::unwrap_used)]

    use super::{AuthenticodeError, verify_authenticode};

    #[test]
    fn verifies_signed_pe_fixture() {
        let audit =
            verify_authenticode(include_bytes!("../tests/fixtures/authenticode_signed.exe"))
                .expect("authenticode");
        assert!(audit.digest_match());
        assert_eq!(audit.digest_algorithm(), "SHA-256");
        assert_eq!(audit.signature(), crate::cms::CmsVerification::Verified);
        assert_eq!(audit.findings(), []);
    }

    #[test]
    fn rejects_unsigned_and_tampered_pe() {
        assert!(matches!(
            verify_authenticode(include_bytes!("../tests/fixtures/binary_test.exe")),
            Err(AuthenticodeError::Invalid)
        ));
        let mut tampered = include_bytes!("../tests/fixtures/authenticode_signed.exe").to_vec();
        if let Some(byte) = tampered.get_mut(0x40) {
            *byte ^= 1;
        }
        let audit = verify_authenticode(&tampered).expect("tampered");
        assert!(!audit.digest_match());
        assert!(
            audit
                .findings()
                .iter()
                .any(|finding| finding.code() == "authenticode_digest_mismatch")
        );
    }
}
