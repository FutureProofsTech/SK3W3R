//! Bounded Mach-O Apple code-signature verification.
//!
//! Verifies the embedded CMS signature over the `CodeDirectory` and the
//! `CodeDirectory` page hashes. Certificate-chain trust and notarization are not
//! evaluated.

use sk3w3r_core::crypto::sha1::sha1;
use sk3w3r_core::crypto::sha256::sha256;
use sk3w3r_core::crypto::sha512::{sha384, sha512};

use crate::cms::{CmsError, CmsVerification, cms_encapsulated_content, verify_cms_detached};
use crate::risk::Severity;

/// Maximum Mach-O size.
pub const MAX_APPLE_FILE_BYTES: usize = 256 * 1024 * 1024;
/// Maximum `CodeDirectory` slots.
pub const MAX_APPLE_CODE_SLOTS: usize = 1_000_000;

const CSMAGIC_EMBEDDED_SIGNATURE: u32 = 0xfade_0cc0;
const CSMAGIC_CODEDIRECTORY: u32 = 0xfade_0c02;
const CSSLOT_CODEDIRECTORY: u32 = 0;
const CSSLOT_CMS_SIGNATURE: u32 = 0x0001_0000;

/// Apple-signature failure.
#[derive(Debug)]
#[non_exhaustive]
pub enum AppleError {
    /// Mach-O or code-signature framing is malformed.
    Invalid,
    /// CMS parsing or verification failed.
    Cms(CmsError),
    /// A cap was exceeded.
    LimitExceeded(&'static str),
}

impl std::fmt::Display for AppleError {
    #[inline]
    fn fmt(&self, formatter: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        match self {
            Self::Invalid => formatter.write_str("invalid Apple code signature"),
            Self::Cms(error) => write!(formatter, "Apple CMS: {error}"),
            Self::LimitExceeded(what) => write!(formatter, "{what} limit exceeded"),
        }
    }
}

impl std::error::Error for AppleError {
    #[inline]
    fn source(&self) -> Option<&(dyn std::error::Error + 'static)> {
        match self {
            Self::Cms(error) => Some(error),
            _ => None,
        }
    }
}

impl From<CmsError> for AppleError {
    #[inline]
    fn from(error: CmsError) -> Self {
        Self::Cms(error)
    }
}

/// One Apple-signature finding.
#[derive(Debug, Clone, PartialEq, Eq)]
#[non_exhaustive]
pub struct AppleFinding {
    code: &'static str,
    title: &'static str,
    severity: Severity,
    detail: String,
}

impl AppleFinding {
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

/// Parsed Apple-signature result.
#[derive(Debug)]
#[non_exhaustive]
pub struct AppleAudit {
    hash_algorithm: &'static str,
    code_slots: usize,
    page_hashes_match: bool,
    cms_content_match: bool,
    signature: CmsVerification,
    signer_count: usize,
    certificate_count: usize,
    findings: Vec<AppleFinding>,
}

impl AppleAudit {
    /// Returns the `CodeDirectory` hash algorithm.
    #[inline]
    #[must_use]
    pub const fn hash_algorithm(&self) -> &'static str {
        self.hash_algorithm
    }

    /// Returns the code-slot count.
    #[inline]
    #[must_use]
    pub const fn code_slots(&self) -> usize {
        self.code_slots
    }

    /// Returns whether page hashes matched.
    #[inline]
    #[must_use]
    pub const fn page_hashes_match(&self) -> bool {
        self.page_hashes_match
    }

    /// Returns whether the CMS encapsulated content equals the `CodeDirectory`.
    #[inline]
    #[must_use]
    pub const fn cms_content_match(&self) -> bool {
        self.cms_content_match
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
    pub fn findings(&self) -> &[AppleFinding] {
        &self.findings
    }
}

/// Verifies one Apple-signed Mach-O image.
///
/// # Errors
///
/// Returns [`AppleError`] for malformed Mach-O/signature data or cap violations.
#[inline]
#[allow(clippy::too_many_lines)] // Mach-O/superblob/CodeDirectory traversal.
#[must_use = "the result must be handled"]
pub fn verify_apple_signature(macho: &[u8]) -> Result<AppleAudit, AppleError> {
    if macho.len() > MAX_APPLE_FILE_BYTES {
        return Err(AppleError::LimitExceeded("Apple Mach-O"));
    }
    let (command_count, command_start, bits) = match macho.get(..4) {
        Some([0xcf, 0xfa, 0xed, 0xfe]) => (
            usize::try_from(read_u32_le(macho, 16)?).map_err(|_error| AppleError::Invalid)?,
            32_usize,
            64_u8,
        ),
        Some([0xce, 0xfa, 0xed, 0xfe]) => (
            usize::try_from(read_u32_le(macho, 16)?).map_err(|_error| AppleError::Invalid)?,
            28_usize,
            32_u8,
        ),
        _ => return Err(AppleError::Invalid),
    };
    if bits == 64 && macho.len() < 32 || bits == 32 && macho.len() < 28 {
        return Err(AppleError::Invalid);
    }
    let mut position = command_start;
    let mut signature_range = None;
    for _ in 0..command_count {
        let command = read_u32_le(macho, position)?;
        let size = usize::try_from(read_u32_le(
            macho,
            position.checked_add(4).ok_or(AppleError::Invalid)?,
        )?)
        .map_err(|_error| AppleError::Invalid)?;
        if size < 8 {
            return Err(AppleError::Invalid);
        }
        if command == 0x1d {
            let offset = usize::try_from(read_u32_le(
                macho,
                position.checked_add(8).ok_or(AppleError::Invalid)?,
            )?)
            .map_err(|_error| AppleError::Invalid)?;
            let length = usize::try_from(read_u32_le(
                macho,
                position.checked_add(12).ok_or(AppleError::Invalid)?,
            )?)
            .map_err(|_error| AppleError::Invalid)?;
            signature_range = Some((offset, length));
        }
        position = position.checked_add(size).ok_or(AppleError::Invalid)?;
    }
    let (signature_offset, signature_length) = signature_range.ok_or(AppleError::Invalid)?;
    let signature_end = signature_offset
        .checked_add(signature_length)
        .ok_or(AppleError::Invalid)?;
    let signature = macho
        .get(signature_offset..signature_end)
        .ok_or(AppleError::Invalid)?;
    if signature.len() < 12 || read_u32_be(signature, 0)? != CSMAGIC_EMBEDDED_SIGNATURE {
        return Err(AppleError::Invalid);
    }
    let count =
        usize::try_from(read_u32_be(signature, 8)?).map_err(|_error| AppleError::Invalid)?;
    if count == 0 || count > 64 {
        return Err(AppleError::LimitExceeded("Apple signature slot"));
    }
    let mut code_directory = None;
    let mut cms = None;
    for index in 0..count {
        let entry = 12_usize
            .checked_add(index.checked_mul(8).ok_or(AppleError::Invalid)?)
            .ok_or(AppleError::Invalid)?;
        let kind = read_u32_be(signature, entry)?;
        let offset = usize::try_from(read_u32_be(
            signature,
            entry.checked_add(4).ok_or(AppleError::Invalid)?,
        )?)
        .map_err(|_error| AppleError::Invalid)?;
        let blob = signature.get(offset..).ok_or(AppleError::Invalid)?;
        if blob.len() < 8 {
            return Err(AppleError::Invalid);
        }
        let length =
            usize::try_from(read_u32_be(blob, 4)?).map_err(|_error| AppleError::Invalid)?;
        let blob = blob.get(..length).ok_or(AppleError::Invalid)?;
        if kind == CSSLOT_CODEDIRECTORY {
            code_directory = Some(blob);
        } else if kind == CSSLOT_CMS_SIGNATURE {
            cms = Some(blob);
        }
    }
    eprintln!(
        "apple cd {:?} cms {:?}",
        code_directory.map(<[u8]>::len),
        cms.map(<[u8]>::len)
    );
    let code_directory = code_directory.ok_or(AppleError::Invalid)?;
    let cms_blob = cms.ok_or(AppleError::Invalid)?;
    if cms_blob.len() < 8 || read_u32_be(cms_blob, 0)? != 0xfade_0b01 {
        return Err(AppleError::Invalid);
    }
    let cms = cms_blob.get(8..).ok_or(AppleError::Invalid)?;
    let (hash_algorithm, hash_size, slots, code_limit, page_size, hash_offset) =
        parse_code_directory(code_directory)?;
    eprintln!(
        "apple parsed {hash_algorithm} {hash_size} {slots} {code_limit} {page_size} {hash_offset}"
    );
    let cms_audit = verify_cms_detached(cms, code_directory)?;
    let cms_content_match =
        cms_encapsulated_content(cms)?.is_some_and(|content| content == code_directory);
    let mut page_hashes_match = true;
    let page_size = if page_size == 0 {
        code_limit
    } else {
        1_usize.checked_shl(page_size).ok_or(AppleError::Invalid)?
    };
    if slots > MAX_APPLE_CODE_SLOTS {
        return Err(AppleError::LimitExceeded("Apple code slot"));
    }
    for index in 0..slots {
        let start = index.checked_mul(page_size).ok_or(AppleError::Invalid)?;
        let end = start
            .checked_add(page_size)
            .unwrap_or(code_limit)
            .min(code_limit);
        let page = macho.get(start..end).ok_or(AppleError::Invalid)?;
        let actual = hash_page(hash_algorithm, page)?;
        let slot_start = hash_offset
            .checked_add(index.checked_mul(hash_size).ok_or(AppleError::Invalid)?)
            .ok_or(AppleError::Invalid)?;
        let slot_end = slot_start
            .checked_add(hash_size)
            .ok_or(AppleError::Invalid)?;
        let expected = code_directory
            .get(slot_start..slot_end)
            .ok_or(AppleError::Invalid)?;
        if actual.as_slice() != expected {
            page_hashes_match = false;
        }
    }
    let mut findings = Vec::new();
    if cms_audit.verification() == CmsVerification::Failed {
        findings.push(finding(
            "apple_signature_invalid",
            "Apple CMS signature is invalid",
            Severity::High,
            "the embedded PKCS#7 signer did not verify over CodeDirectory".to_owned(),
        ));
    }
    if cms_audit.verification() == CmsVerification::Unsupported {
        findings.push(finding(
            "apple_signature_unsupported",
            "Apple CMS algorithm is unsupported",
            Severity::Medium,
            "RSA/ECDSA/Ed25519 CMS signers are supported".to_owned(),
        ));
    }
    if !cms_content_match {
        findings.push(finding(
            "apple_cms_content_mismatch",
            "Apple CMS content is not the CodeDirectory",
            Severity::High,
            "the CMS encapsulated content differs from the embedded CodeDirectory".to_owned(),
        ));
    }
    if !page_hashes_match {
        findings.push(finding(
            "apple_page_hash_mismatch",
            "Apple CodeDirectory page hash mismatch",
            Severity::High,
            "a Mach-O page does not match its CodeDirectory slot".to_owned(),
        ));
    }
    Ok(AppleAudit {
        hash_algorithm,
        code_slots: slots,
        page_hashes_match,
        cms_content_match,
        signature: cms_audit.verification(),
        signer_count: cms_audit.signers(),
        certificate_count: cms_audit.certificates(),
        findings,
    })
}

fn parse_code_directory(
    cd: &[u8],
) -> Result<(&'static str, usize, usize, usize, u32, usize), AppleError> {
    if cd.len() < 56 || read_u32_be(cd, 0)? != CSMAGIC_CODEDIRECTORY {
        return Err(AppleError::Invalid);
    }
    let length = usize::try_from(read_u32_be(cd, 4)?).map_err(|_error| AppleError::Invalid)?;
    if length > cd.len() {
        return Err(AppleError::Invalid);
    }
    let hash_offset =
        usize::try_from(read_u32_be(cd, 16)?).map_err(|_error| AppleError::Invalid)?;
    let slots = usize::try_from(read_u32_be(cd, 28)?).map_err(|_error| AppleError::Invalid)?;
    let code_limit = usize::try_from(read_u32_be(cd, 32)?).map_err(|_error| AppleError::Invalid)?;
    let hash_size = usize::try_from(read_u32_be(cd, 36)?).map_err(|_error| AppleError::Invalid)?;
    let hash_type = read_u32_be(cd, 40)?;
    let page_size = read_u32_be(cd, 48)?;
    let (name, expected_size) = match hash_type {
        1 => ("SHA-1", 20),
        2 => ("SHA-256", 32),
        3 => ("SHA-256-truncated", 20),
        4 => ("SHA-384", 48),
        _ => return Err(AppleError::Invalid),
    };
    if hash_size != expected_size {
        return Err(AppleError::Invalid);
    }
    if hash_offset
        .checked_add(slots.checked_mul(hash_size).ok_or(AppleError::Invalid)?)
        .is_none_or(|end| end > length || end > cd.len())
    {
        return Err(AppleError::Invalid);
    }
    if code_limit == 0 {
        return Err(AppleError::Invalid);
    }
    Ok((name, hash_size, slots, code_limit, page_size, hash_offset))
}

fn hash_page(algorithm: &'static str, page: &[u8]) -> Result<Vec<u8>, AppleError> {
    match algorithm {
        "SHA-1" => Ok(sha1(page).to_vec()),
        "SHA-256" => Ok(sha256(page).to_vec()),
        "SHA-256-truncated" => Ok(sha256(page).get(..20).ok_or(AppleError::Invalid)?.to_vec()),
        "SHA-384" => Ok(sha384(page).to_vec()),
        "SHA-512" => Ok(sha512(page).to_vec()),
        _ => Err(AppleError::Invalid),
    }
}

fn read_u32_le(data: &[u8], offset: usize) -> Result<u32, AppleError> {
    let bytes = data
        .get(offset..offset.checked_add(4).ok_or(AppleError::Invalid)?)
        .ok_or(AppleError::Invalid)?;
    let bytes: [u8; 4] = bytes.try_into().map_err(|_error| AppleError::Invalid)?;
    Ok(u32::from_le_bytes(bytes))
}

fn read_u32_be(data: &[u8], offset: usize) -> Result<u32, AppleError> {
    let bytes = data
        .get(offset..offset.checked_add(4).ok_or(AppleError::Invalid)?)
        .ok_or(AppleError::Invalid)?;
    let bytes: [u8; 4] = bytes.try_into().map_err(|_error| AppleError::Invalid)?;
    Ok(u32::from_be_bytes(bytes))
}

const fn finding(
    code: &'static str,
    title: &'static str,
    severity: Severity,
    detail: String,
) -> AppleFinding {
    AppleFinding {
        code,
        title,
        severity,
        detail,
    }
}

#[cfg(test)]
mod tests {
    #![allow(clippy::expect_used, clippy::panic, clippy::unwrap_used)]

    use super::{AppleError, verify_apple_signature};

    #[test]
    fn verifies_signed_macho_fixture() {
        let audit = verify_apple_signature(include_bytes!("../tests/fixtures/apple_signed.macho"))
            .expect("apple");
        assert!(audit.page_hashes_match());
        assert!(audit.cms_content_match());
        assert_eq!(audit.signature(), crate::cms::CmsVerification::Verified);
        assert_eq!(audit.hash_algorithm(), "SHA-256");
        assert_eq!(audit.findings(), []);
    }

    #[test]
    fn rejects_unsigned_and_tampered_macho() {
        assert!(matches!(
            verify_apple_signature(include_bytes!("../tests/fixtures/binary_test.macho")),
            Err(AppleError::Invalid)
        ));
        let mut tampered = include_bytes!("../tests/fixtures/apple_signed.macho").to_vec();
        if let Some(byte) = tampered.get_mut(0x60) {
            *byte ^= 1;
        }
        let audit = verify_apple_signature(&tampered).expect("tampered");
        assert!(!audit.page_hashes_match());
        assert!(
            audit
                .findings()
                .iter()
                .any(|finding| finding.code() == "apple_page_hash_mismatch")
        );
    }
}
