//! Bounded Debian package `_gpgorigin` signature verification.
//!
//! Verifies the detached `OpenPGP` signature carried in the ar member
//! `_gpgorigin` over the concatenated `debian-binary`, control, and data member
//! bodies. Maintainer/archive signature roles and key trust are not evaluated.

use crate::openpgp::{OpenPgpError, OpenPgpVerification, audit_openpgp, verify_openpgp_detached};
use crate::risk::Severity;

/// Maximum DEB file size.
pub const MAX_DEB_FILE_BYTES: usize = 256 * 1024 * 1024;
/// Maximum ar members.
pub const MAX_DEB_MEMBERS: usize = 64;

/// DEB signature failure.
#[derive(Debug)]
#[non_exhaustive]
pub enum DebSignatureError {
    /// ar framing or member metadata is malformed.
    Invalid,
    /// The `OpenPGP` key could not be parsed.
    Key(OpenPgpError),
    /// A cap was exceeded.
    LimitExceeded(&'static str),
    /// A signature shape or `OpenPGP` verification could not be parsed.
    OpenPgp(OpenPgpError),
}

impl std::fmt::Display for DebSignatureError {
    #[inline]
    fn fmt(&self, formatter: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        match self {
            Self::Invalid => formatter.write_str("invalid DEB signature"),
            Self::Key(error) => write!(formatter, "DEB key error: {error}"),
            Self::LimitExceeded(what) => write!(formatter, "{what} limit exceeded"),
            Self::OpenPgp(error) => write!(formatter, "DEB signature error: {error}"),
        }
    }
}

impl std::error::Error for DebSignatureError {
    #[inline]
    fn source(&self) -> Option<&(dyn std::error::Error + 'static)> {
        match self {
            Self::Key(error) | Self::OpenPgp(error) => Some(error),
            _ => None,
        }
    }
}

impl From<OpenPgpError> for DebSignatureError {
    #[inline]
    fn from(error: OpenPgpError) -> Self {
        Self::Key(error)
    }
}

/// DEB signature verification result.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
#[non_exhaustive]
pub enum DebVerification {
    /// The origin signature is valid over the package members.
    Verified,
    /// The origin signature did not verify.
    Failed,
    /// No origin signature or supported key was present.
    Unsupported,
}

impl DebVerification {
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

/// One DEB-signature finding.
#[derive(Debug, Clone, PartialEq, Eq)]
#[non_exhaustive]
pub struct DebSignatureFinding {
    code: &'static str,
    title: &'static str,
    severity: Severity,
    detail: String,
}

impl DebSignatureFinding {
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

/// Parsed DEB-signature result.
#[derive(Debug)]
#[non_exhaustive]
pub struct DebSignatureAudit {
    member_count: usize,
    signed_members: usize,
    signature: DebVerification,
    findings: Vec<DebSignatureFinding>,
}

impl DebSignatureAudit {
    /// Returns the ar member count.
    #[inline]
    #[must_use]
    pub const fn member_count(&self) -> usize {
        self.member_count
    }

    /// Returns the number of member bodies covered by the signature.
    #[inline]
    #[must_use]
    pub const fn signed_members(&self) -> usize {
        self.signed_members
    }

    /// Returns the signature result.
    #[inline]
    #[must_use]
    pub const fn signature(&self) -> DebVerification {
        self.signature
    }

    /// Returns findings.
    #[inline]
    #[must_use]
    pub fn findings(&self) -> &[DebSignatureFinding] {
        &self.findings
    }
}

/// Verifies a Debian package's `_gpgorigin` signature.
///
/// # Errors
///
/// Returns [`DebSignatureError`] for malformed ar/`OpenPGP` data or cap
/// violations.
#[inline]
#[must_use = "the result must be handled"]
pub fn verify_deb_signature(
    deb: &[u8],
    key_data: &[u8],
) -> Result<DebSignatureAudit, DebSignatureError> {
    if deb.len() > MAX_DEB_FILE_BYTES {
        return Err(DebSignatureError::LimitExceeded("DEB file"));
    }
    if !deb.starts_with(b"!<arch>\n") {
        return Err(DebSignatureError::Invalid);
    }
    let members = parse_members(deb)?;
    let mut findings = Vec::new();
    let mut origin = None;
    let mut other_roles = 0_usize;
    for (index, member) in members.iter().enumerate() {
        if member.name == "_gpgorigin" && origin.is_none() {
            origin = Some(index);
        } else if member.name.starts_with("_gpg") {
            other_roles = other_roles.saturating_add(1);
        }
    }
    let Some(origin_index) = origin else {
        findings.push(finding(
            "deb_signature_missing",
            "DEB origin signature is missing",
            Severity::Medium,
            "no _gpgorigin ar member was found".to_owned(),
        ));
        return Ok(DebSignatureAudit {
            member_count: members.len(),
            signed_members: 0,
            signature: DebVerification::Unsupported,
            findings,
        });
    };
    if other_roles > 0 {
        findings.push(finding(
            "deb_signature_role_unsupported",
            "DEB has additional signature roles",
            Severity::Medium,
            "only the _gpgorigin role is verified".to_owned(),
        ));
    }
    let mut signed = Vec::new();
    let mut signed_members = 0_usize;
    for member in members
        .get(..origin_index)
        .ok_or(DebSignatureError::Invalid)?
    {
        if member.name.starts_with("_gpg") {
            continue;
        }
        signed.extend_from_slice(member.body);
        signed_members = signed_members.saturating_add(1);
    }
    let key_document = audit_openpgp(key_data)?;
    let signature = members
        .get(origin_index)
        .ok_or(DebSignatureError::Invalid)?
        .body;
    let verification = verify_openpgp_detached(&key_document, signature, &signed)
        .map_err(DebSignatureError::OpenPgp)?;
    if verification == OpenPgpVerification::Failed {
        findings.push(finding(
            "deb_signature_invalid",
            "DEB origin signature is invalid",
            Severity::High,
            "the _gpgorigin OpenPGP signature did not verify over the package members".to_owned(),
        ));
    }
    if verification == OpenPgpVerification::Unsupported {
        findings.push(finding(
            "deb_signature_unsupported",
            "DEB origin signature is unsupported",
            Severity::Medium,
            "the signature algorithm or key material is unsupported".to_owned(),
        ));
    }
    let signature_result = match verification {
        OpenPgpVerification::Verified => DebVerification::Verified,
        OpenPgpVerification::Failed => DebVerification::Failed,
        OpenPgpVerification::Unsupported => DebVerification::Unsupported,
    };
    Ok(DebSignatureAudit {
        member_count: members.len(),
        signed_members,
        signature: signature_result,
        findings,
    })
}

struct Member<'a> {
    name: String,
    body: &'a [u8],
}

fn parse_members(data: &[u8]) -> Result<Vec<Member<'_>>, DebSignatureError> {
    let mut position = 8_usize;
    let mut members = Vec::new();
    while position < data.len() {
        if members.len() >= MAX_DEB_MEMBERS {
            return Err(DebSignatureError::LimitExceeded("DEB member"));
        }
        let header = data
            .get(position..position.checked_add(60).ok_or(DebSignatureError::Invalid)?)
            .ok_or(DebSignatureError::Invalid)?;
        if header.get(58..60) != Some(b"`\n") {
            return Err(DebSignatureError::Invalid);
        }
        let name_field = header.get(..16).ok_or(DebSignatureError::Invalid)?;
        let name = name_field
            .split(|byte| *byte == b'/' || *byte == 0)
            .next()
            .unwrap_or_default();
        let name = std::str::from_utf8(name)
            .map_err(|_error| DebSignatureError::Invalid)?
            .trim();
        if name.is_empty() || name == "/" || name.starts_with('/') {
            return Err(DebSignatureError::Invalid);
        }
        let size = std::str::from_utf8(header.get(48..58).ok_or(DebSignatureError::Invalid)?)
            .map_err(|_error| DebSignatureError::Invalid)?
            .trim()
            .parse::<usize>()
            .map_err(|_error| DebSignatureError::Invalid)?;
        let body_start = position.checked_add(60).ok_or(DebSignatureError::Invalid)?;
        let body_end = body_start
            .checked_add(size)
            .ok_or(DebSignatureError::Invalid)?;
        let body = data
            .get(body_start..body_end)
            .ok_or(DebSignatureError::Invalid)?;
        members.push(Member {
            name: name.to_owned(),
            body,
        });
        let padded = size
            .checked_add(size & 1)
            .ok_or(DebSignatureError::Invalid)?;
        position = body_start
            .checked_add(padded)
            .ok_or(DebSignatureError::Invalid)?;
        if position > data.len() {
            return Err(DebSignatureError::Invalid);
        }
    }
    Ok(members)
}

const fn finding(
    code: &'static str,
    title: &'static str,
    severity: Severity,
    detail: String,
) -> DebSignatureFinding {
    DebSignatureFinding {
        code,
        title,
        severity,
        detail,
    }
}

#[cfg(test)]
mod tests {
    #![allow(clippy::expect_used, clippy::panic, clippy::unwrap_used)]

    use super::{DebVerification, verify_deb_signature};

    #[test]
    fn verifies_signed_deb_fixture() {
        let audit = verify_deb_signature(
            include_bytes!("../tests/fixtures/package_test_signed.deb"),
            include_bytes!("../tests/fixtures/deb_signer.pub.pgp"),
        )
        .expect("deb");
        assert_eq!(audit.signature(), DebVerification::Verified);
        assert_eq!(audit.member_count(), 4);
        assert_eq!(audit.signed_members(), 3);
        assert_eq!(audit.findings(), []);
    }

    #[test]
    fn rejects_unsigned_and_tampered_deb() {
        let unsigned = verify_deb_signature(
            include_bytes!("../tests/fixtures/package_test.deb"),
            include_bytes!("../tests/fixtures/deb_signer.pub.pgp"),
        )
        .expect("unsigned");
        assert_eq!(unsigned.signature(), DebVerification::Unsupported);
        assert!(
            unsigned
                .findings()
                .iter()
                .any(|finding| finding.code() == "deb_signature_missing")
        );
        let mut tampered = include_bytes!("../tests/fixtures/package_test_signed.deb").to_vec();
        if let Some(byte) = tampered.get_mut(68) {
            *byte ^= 1;
        }
        let audit = verify_deb_signature(
            &tampered,
            include_bytes!("../tests/fixtures/deb_signer.pub.pgp"),
        )
        .expect("tampered");
        assert_eq!(audit.signature(), DebVerification::Failed);
        assert!(
            audit
                .findings()
                .iter()
                .any(|finding| finding.code() == "deb_signature_invalid")
        );
    }
}
