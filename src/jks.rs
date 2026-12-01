//! Bounded Java JKS keystore certificate audit.
//!
//! JKS private-key blobs are counted but never decrypted or emitted. JCEKS
//! files are detected and rejected because their key-entry encoding differs.

use sk3w3r_core::bytes::Reader;
use sk3w3r_core::error::Error as CoreError;

use crate::pki::TrustStore;
use crate::probe::{CertificateSummary, summarize_certificate_chain_ders};
use crate::revocation::{RevocationStatus, RevocationStore};
use crate::risk::{RiskPolicy, Severity, TargetRisk, evaluate_local_certificates};

/// Maximum JKS file size accepted by the CLI.
pub const MAX_JKS_FILE_BYTES: usize = 64 * 1024 * 1024;
/// Maximum entries accepted from one keystore.
pub const MAX_JKS_ENTRIES: usize = 4_096;
/// Maximum alias bytes retained.
pub const MAX_JKS_ALIAS_BYTES: usize = 4_096;
/// Maximum encrypted private-key blob bytes accepted.
pub const MAX_JKS_KEY_BYTES: usize = 1024 * 1024;
/// Maximum certificate bytes accepted per entry.
pub const MAX_JKS_CERT_BYTES: usize = 1024 * 1024;
/// Maximum certificate-chain length accepted per entry.
pub const MAX_JKS_CHAIN: usize = 64;

const JKS_MAGIC: u32 = 0xfeed_feed;
const JCEKS_MAGIC: u32 = 0xcece_cece;

/// JKS audit failure.
#[derive(Debug)]
#[non_exhaustive]
pub enum JksError {
    /// The binary framing is malformed.
    Core(CoreError),
    /// The keystore structure is invalid.
    Invalid,
    /// A keystore variant is not supported.
    Unsupported(&'static str),
    /// A retention cap was exceeded.
    LimitExceeded(&'static str),
}

impl std::fmt::Display for JksError {
    #[inline]
    fn fmt(&self, formatter: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        match self {
            Self::Core(error) => write!(formatter, "JKS read error: {error}"),
            Self::Invalid => formatter.write_str("invalid JKS keystore"),
            Self::Unsupported(what) => write!(formatter, "unsupported JKS variant: {what}"),
            Self::LimitExceeded(what) => write!(formatter, "{what} limit exceeded"),
        }
    }
}

impl std::error::Error for JksError {
    #[inline]
    fn source(&self) -> Option<&(dyn std::error::Error + 'static)> {
        match self {
            Self::Core(error) => Some(error),
            _ => None,
        }
    }
}

impl From<CoreError> for JksError {
    #[inline]
    fn from(error: CoreError) -> Self {
        Self::Core(error)
    }
}

/// JKS entry kind.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
#[non_exhaustive]
pub enum JksEntryKind {
    /// Private-key entry with an encrypted key blob and optional chain.
    PrivateKey,
    /// Trusted certificate entry.
    TrustedCertificate,
}

impl JksEntryKind {
    /// Returns the stable name.
    #[inline]
    #[must_use]
    pub const fn as_str(self) -> &'static str {
        match self {
            Self::PrivateKey => "private-key",
            Self::TrustedCertificate => "trusted-certificate",
        }
    }
}

/// One JKS-specific finding.
#[derive(Debug, Clone, PartialEq, Eq)]
#[non_exhaustive]
pub struct JksFinding {
    code: &'static str,
    title: &'static str,
    severity: Severity,
    detail: String,
}

impl JksFinding {
    /// Returns the stable finding code.
    #[inline]
    #[must_use]
    pub const fn code(&self) -> &'static str {
        self.code
    }

    /// Returns the short title.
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

    /// Returns the finding detail.
    #[inline]
    #[must_use]
    pub fn detail(&self) -> &str {
        &self.detail
    }
}

/// One parsed JKS entry.
#[derive(Debug)]
#[non_exhaustive]
pub struct JksEntry {
    alias: String,
    kind: JksEntryKind,
    timestamp: u64,
    key_len: Option<usize>,
    certificates: Vec<CertificateSummary>,
    trusted: Option<bool>,
    revocation: RevocationStatus,
    risk: TargetRisk,
    findings: Vec<JksFinding>,
}

impl JksEntry {
    /// Returns the entry alias.
    #[inline]
    #[must_use]
    pub fn alias(&self) -> &str {
        &self.alias
    }

    /// Returns the entry kind.
    #[inline]
    #[must_use]
    pub const fn kind(&self) -> JksEntryKind {
        self.kind
    }

    /// Returns the entry timestamp in milliseconds since the Unix epoch.
    #[inline]
    #[must_use]
    pub const fn timestamp(&self) -> u64 {
        self.timestamp
    }

    /// Returns the encrypted private-key blob length.
    #[inline]
    #[must_use]
    pub const fn key_len(&self) -> Option<usize> {
        self.key_len
    }

    /// Returns summarized certificates.
    #[inline]
    #[must_use]
    pub fn certificates(&self) -> &[CertificateSummary] {
        &self.certificates
    }

    /// Returns the offline trust result.
    #[inline]
    #[must_use]
    pub const fn trusted(&self) -> Option<bool> {
        self.trusted
    }

    /// Returns the revocation result.
    #[inline]
    #[must_use]
    pub const fn revocation(&self) -> RevocationStatus {
        self.revocation
    }

    /// Returns certificate risk findings.
    #[inline]
    #[must_use]
    pub const fn risk(&self) -> &TargetRisk {
        &self.risk
    }

    /// Returns JKS-specific findings.
    #[inline]
    #[must_use]
    pub fn findings(&self) -> &[JksFinding] {
        &self.findings
    }
}

/// Complete JKS audit.
#[derive(Debug)]
#[non_exhaustive]
pub struct JksAudit {
    version: u32,
    entries: Vec<JksEntry>,
    warnings: Vec<String>,
}

impl JksAudit {
    /// Returns the JKS format version.
    #[inline]
    #[must_use]
    pub const fn version(&self) -> u32 {
        self.version
    }

    /// Returns parsed entries.
    #[inline]
    #[must_use]
    pub fn entries(&self) -> &[JksEntry] {
        &self.entries
    }

    /// Returns non-fatal warnings.
    #[inline]
    #[must_use]
    pub fn warnings(&self) -> &[String] {
        &self.warnings
    }
}

/// Audits one JKS keystore.
///
/// # Errors
///
/// Returns [`JksError`] for malformed framing, JCEKS, unsupported versions or
/// tags, or a cap violation.
#[inline]
#[must_use = "the result must be handled"]
#[allow(clippy::too_many_arguments, clippy::too_many_lines)] // Explicit JKS framing.
pub fn audit_jks(
    data: &[u8],
    policy: RiskPolicy,
    year: u32,
    trust_store: Option<&TrustStore>,
    revocation_store: Option<&RevocationStore>,
    required_policies: &[Vec<u8>],
) -> Result<JksAudit, JksError> {
    if data.len() > MAX_JKS_FILE_BYTES {
        return Err(JksError::LimitExceeded("JKS file"));
    }
    let mut reader = Reader::new(data);
    let magic = reader.read_u32_be()?;
    if magic == JCEKS_MAGIC {
        return Err(JksError::Unsupported("JCEKS"));
    }
    if magic != JKS_MAGIC {
        return Err(JksError::Invalid);
    }
    let version = reader.read_u32_be()?;
    if version != 1 && version != 2 {
        return Err(JksError::Unsupported("JKS version"));
    }
    let count = usize::try_from(reader.read_u32_be()?).map_err(|_error| JksError::Invalid)?;
    if count > MAX_JKS_ENTRIES {
        return Err(JksError::LimitExceeded("JKS entry"));
    }
    let mut audit = JksAudit {
        version,
        entries: Vec::new(),
        warnings: Vec::new(),
    };
    for _ in 0..count {
        let entry = parse_entry(
            &mut reader,
            version,
            policy,
            year,
            trust_store,
            revocation_store,
            required_policies,
            &mut audit.warnings,
        )?;
        audit.entries.push(entry);
    }
    if reader.remaining() != 20 {
        return Err(JksError::Invalid);
    }
    Ok(audit)
}

#[allow(clippy::too_many_arguments)]
fn parse_entry(
    reader: &mut Reader<'_>,
    version: u32,
    policy: RiskPolicy,
    year: u32,
    trust_store: Option<&TrustStore>,
    revocation_store: Option<&RevocationStore>,
    required_policies: &[Vec<u8>],
    warnings: &mut Vec<String>,
) -> Result<JksEntry, JksError> {
    let tag = reader.read_u32_be()?;
    let alias = read_utf(reader, MAX_JKS_ALIAS_BYTES)?;
    if alias.is_empty() {
        return Err(JksError::Invalid);
    }
    let timestamp = reader.read_u64_be()?;
    let (kind, key_len, certificates, findings) = match tag {
        1 => {
            let key_len = usize::try_from(reader.read_u32_be()?)
                .map_err(|_error| JksError::LimitExceeded("JKS key"))?;
            if key_len > MAX_JKS_KEY_BYTES {
                return Err(JksError::LimitExceeded("JKS key"));
            }
            reader.skip(key_len)?;
            let chain_len = usize::try_from(reader.read_u32_be()?)
                .map_err(|_error| JksError::LimitExceeded("JKS chain"))?;
            if chain_len > MAX_JKS_CHAIN {
                return Err(JksError::LimitExceeded("JKS chain"));
            }
            let mut ders = Vec::new();
            for _ in 0..chain_len {
                if let Some(der) = read_certificate(reader, version, warnings)? {
                    ders.push(der);
                }
            }
            let certificates = summarize(&ders, warnings);
            let mut findings = Vec::new();
            if chain_len == 0 {
                findings.push(finding(
                    "jks_empty_chain",
                    "JKS private-key entry has no certificate chain",
                    Severity::Medium,
                    "the private-key entry does not include a certificate chain",
                ));
            } else if certificates.is_empty() {
                findings.push(finding(
                    "jks_invalid_chain",
                    "JKS private-key entry has no valid certificates",
                    Severity::High,
                    "the certificate chain could not be parsed",
                ));
            }
            (
                JksEntryKind::PrivateKey,
                Some(key_len),
                certificates,
                findings,
            )
        }
        2 => {
            let mut ders = Vec::new();
            if let Some(der) = read_certificate(reader, version, warnings)? {
                ders.push(der);
            }
            let certificates = summarize(&ders, warnings);
            let mut findings = Vec::new();
            if certificates.is_empty() {
                findings.push(finding(
                    "jks_no_certificate",
                    "JKS trusted-certificate entry is empty",
                    Severity::High,
                    "the trusted-certificate entry has no parseable certificate",
                ));
            }
            (
                JksEntryKind::TrustedCertificate,
                None,
                certificates,
                findings,
            )
        }
        _ => return Err(JksError::Unsupported("JKS entry tag")),
    };
    let revocation = revocation_store.map_or(RevocationStatus::NotConfigured, |store| {
        store.check(&certificates)
    });
    let trusted = trust_store
        .filter(|_store| !certificates.is_empty())
        .map(|store| {
            let chain: Vec<&[u8]> = certificates.iter().map(CertificateSummary::der).collect();
            store.is_trusted(&chain)
        });
    let risk = evaluate_local_certificates(&certificates, policy, year, required_policies)
        .with_revocation(revocation)
        .with_trust(trusted);
    Ok(JksEntry {
        alias,
        kind,
        timestamp,
        key_len,
        certificates,
        trusted,
        revocation,
        risk,
        findings,
    })
}

fn read_certificate(
    reader: &mut Reader<'_>,
    version: u32,
    warnings: &mut Vec<String>,
) -> Result<Option<Vec<u8>>, JksError> {
    let cert_type = if version == 2 {
        Some(read_utf(reader, MAX_JKS_ALIAS_BYTES)?)
    } else {
        None
    };
    let length = usize::try_from(reader.read_u32_be()?)
        .map_err(|_error| JksError::LimitExceeded("JKS certificate"))?;
    if length > MAX_JKS_CERT_BYTES {
        return Err(JksError::LimitExceeded("JKS certificate"));
    }
    let bytes = reader.read_bytes(length)?;
    if let Some(cert_type) = cert_type {
        if cert_type != "X.509" {
            push_warning(
                warnings,
                format!("unsupported JKS certificate type: {cert_type}"),
            );
            return Ok(None);
        }
    }
    Ok(Some(bytes.to_vec()))
}

fn summarize(ders: &[Vec<u8>], warnings: &mut Vec<String>) -> Vec<CertificateSummary> {
    if ders.is_empty() {
        return Vec::new();
    }
    let references: Vec<&[u8]> = ders.iter().map(Vec::as_slice).collect();
    match summarize_certificate_chain_ders(&references) {
        Ok(certificates) => certificates,
        Err(_error) => {
            push_warning(
                warnings,
                "JKS certificate chain could not be parsed".to_owned(),
            );
            Vec::new()
        }
    }
}

fn read_utf(reader: &mut Reader<'_>, max: usize) -> Result<String, JksError> {
    let length = usize::from(reader.read_u16_be()?);
    if length > max {
        return Err(JksError::LimitExceeded("JKS string"));
    }
    let bytes = reader.read_bytes(length)?;
    Ok(String::from_utf8_lossy(bytes).into_owned())
}

fn push_warning(warnings: &mut Vec<String>, warning: String) {
    if warnings.len() < 64 {
        warnings.push(warning);
    }
}

fn finding(
    code: &'static str,
    title: &'static str,
    severity: Severity,
    detail: impl Into<String>,
) -> JksFinding {
    JksFinding {
        code,
        title,
        severity,
        detail: detail.into(),
    }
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

    use super::{JksEntryKind, JksError, audit_jks};
    use crate::risk::RiskPolicy;

    fn push_u16(output: &mut Vec<u8>, value: usize) {
        output.extend_from_slice(&u16::try_from(value).expect("u16").to_be_bytes());
    }

    fn push_u32(output: &mut Vec<u8>, value: usize) {
        output.extend_from_slice(&u32::try_from(value).expect("u32").to_be_bytes());
    }

    fn push_utf(output: &mut Vec<u8>, value: &str) {
        push_u16(output, value.len());
        output.extend_from_slice(value.as_bytes());
    }

    fn jks(entries: &[Vec<u8>]) -> Vec<u8> {
        let mut output = Vec::new();
        output.extend_from_slice(&0xfeed_feed_u32.to_be_bytes());
        output.extend_from_slice(&2_u32.to_be_bytes());
        push_u32(&mut output, entries.len());
        for entry in entries {
            output.extend_from_slice(entry);
        }
        output.extend_from_slice(&[0_u8; 20]);
        output
    }

    fn trusted_certificate(der: &[u8]) -> Vec<u8> {
        let mut output = Vec::new();
        output.extend_from_slice(&2_u32.to_be_bytes());
        push_utf(&mut output, "trusted");
        output.extend_from_slice(&0_u64.to_be_bytes());
        push_utf(&mut output, "X.509");
        push_u32(&mut output, der.len());
        output.extend_from_slice(der);
        output
    }

    #[test]
    fn parses_trusted_certificate_entry() {
        let data = jks(&[trusted_certificate(include_bytes!(
            "../tests/fixtures/leaf.der"
        ))]);
        let audit = audit_jks(&data, RiskPolicy::default(), 2026, None, None, &[]).expect("jks");
        assert_eq!(audit.entries().len(), 1);
        let entry = &audit.entries()[0];
        assert_eq!(entry.alias(), "trusted");
        assert_eq!(entry.kind(), JksEntryKind::TrustedCertificate);
        assert_eq!(entry.certificates().len(), 1);
    }

    #[test]
    fn parses_private_key_entry_with_chain() {
        let der = include_bytes!("../tests/fixtures/leaf.der");
        let mut entry = Vec::new();
        entry.extend_from_slice(&1_u32.to_be_bytes());
        push_utf(&mut entry, "key");
        entry.extend_from_slice(&0_u64.to_be_bytes());
        push_u32(&mut entry, 9);
        entry.extend_from_slice(b"encrypted");
        push_u32(&mut entry, 1);
        push_utf(&mut entry, "X.509");
        push_u32(&mut entry, der.len());
        entry.extend_from_slice(der);
        let data = jks(&[entry]);
        let audit = audit_jks(&data, RiskPolicy::default(), 2026, None, None, &[]).expect("jks");
        let entry = &audit.entries()[0];
        assert_eq!(entry.kind(), JksEntryKind::PrivateKey);
        assert_eq!(entry.key_len(), Some(9));
        assert_eq!(entry.certificates().len(), 1);
    }

    #[test]
    fn rejects_jceks_and_malformed_files() {
        let mut jceks = 0xcece_cece_u32.to_be_bytes().to_vec();
        jceks.extend_from_slice(&[0_u8; 16]);
        assert!(matches!(
            audit_jks(&jceks, RiskPolicy::default(), 2026, None, None, &[]),
            Err(JksError::Unsupported("JCEKS"))
        ));
        assert!(audit_jks(b"not jks", RiskPolicy::default(), 2026, None, None, &[]).is_err());
    }
}
