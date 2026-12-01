//! Bounded OS trust-store discovery and certificate inventory.
//!
//! The audit reads explicit paths or common platform bundle locations. It does
//! not modify the trust store and does not treat discovered certificates as
//! remotely validated.

use std::collections::BTreeMap;
use std::fs;
use std::path::{Path, PathBuf};
use std::time::{SystemTime, UNIX_EPOCH};

use sk3w3r_core::crypto::sha256::sha256;

use crate::pki::{TrustError, parse_certificate_bundle};
use crate::probe::summarize_certificate_chain_ders;
use crate::risk::Severity;

/// Maximum trust-store file size accepted.
pub const MAX_TRUST_FILE_BYTES: u64 = 128 * 1024 * 1024;
/// Maximum files in one directory.
pub const MAX_TRUST_DIR_ENTRIES: usize = 10_000;
/// Maximum certificates retained.
pub const MAX_TRUST_CERTIFICATES: usize = 100_000;

/// Trust-store audit failure.
#[derive(Debug)]
#[non_exhaustive]
pub enum TrustStoreAuditError {
    /// A path could not be read.
    Io(std::io::Error),
    /// A bundle could not be parsed.
    Trust(TrustError),
    /// A cap was exceeded.
    LimitExceeded(&'static str),
}

impl std::fmt::Display for TrustStoreAuditError {
    #[inline]
    fn fmt(&self, formatter: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        match self {
            Self::Io(error) => write!(formatter, "trust-store I/O error: {error}"),
            Self::Trust(error) => write!(formatter, "trust-store parse error: {error}"),
            Self::LimitExceeded(what) => write!(formatter, "{what} limit exceeded"),
        }
    }
}

impl std::error::Error for TrustStoreAuditError {
    #[inline]
    fn source(&self) -> Option<&(dyn std::error::Error + 'static)> {
        match self {
            Self::Io(error) => Some(error),
            Self::Trust(error) => Some(error),
            _ => None,
        }
    }
}

impl From<std::io::Error> for TrustStoreAuditError {
    #[inline]
    fn from(error: std::io::Error) -> Self {
        Self::Io(error)
    }
}

impl From<TrustError> for TrustStoreAuditError {
    #[inline]
    fn from(error: TrustError) -> Self {
        Self::Trust(error)
    }
}

/// One trust-store finding.
#[derive(Debug, Clone, PartialEq, Eq)]
#[non_exhaustive]
pub struct TrustStoreFinding {
    code: &'static str,
    title: &'static str,
    severity: Severity,
    detail: String,
}

impl TrustStoreFinding {
    /// Returns the stable code.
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

    /// Returns the detail.
    #[inline]
    #[must_use]
    pub fn detail(&self) -> &str {
        &self.detail
    }
}

/// One audited trust-store file.
#[derive(Debug)]
#[non_exhaustive]
pub struct TrustStoreFile {
    path: PathBuf,
    certificates: usize,
    expired: usize,
    weak: usize,
    parse_error: bool,
    findings: Vec<TrustStoreFinding>,
}

impl TrustStoreFile {
    /// Returns the path.
    #[inline]
    #[must_use]
    pub fn path(&self) -> &Path {
        &self.path
    }

    /// Returns the certificate count.
    #[inline]
    #[must_use]
    pub const fn certificates(&self) -> usize {
        self.certificates
    }

    /// Returns the expired certificate count.
    #[inline]
    #[must_use]
    pub const fn expired(&self) -> usize {
        self.expired
    }

    /// Returns the weak-key certificate count.
    #[inline]
    #[must_use]
    pub const fn weak(&self) -> usize {
        self.weak
    }

    /// Returns whether parsing failed.
    #[inline]
    #[must_use]
    pub const fn parse_error(&self) -> bool {
        self.parse_error
    }

    /// Returns findings.
    #[inline]
    #[must_use]
    pub fn findings(&self) -> &[TrustStoreFinding] {
        &self.findings
    }
}

/// Complete trust-store audit.
#[derive(Debug)]
#[non_exhaustive]
pub struct TrustStoreAudit {
    files: Vec<TrustStoreFile>,
    total_certificates: usize,
    expired: usize,
    weak: usize,
    duplicates: usize,
    findings: Vec<TrustStoreFinding>,
    warnings: Vec<String>,
}

impl TrustStoreAudit {
    /// Returns audited files.
    #[inline]
    #[must_use]
    pub fn files(&self) -> &[TrustStoreFile] {
        &self.files
    }

    /// Returns the total certificate count.
    #[inline]
    #[must_use]
    pub const fn total_certificates(&self) -> usize {
        self.total_certificates
    }

    /// Returns the expired certificate count.
    #[inline]
    #[must_use]
    pub const fn expired(&self) -> usize {
        self.expired
    }

    /// Returns the weak-key certificate count.
    #[inline]
    #[must_use]
    pub const fn weak(&self) -> usize {
        self.weak
    }

    /// Returns the duplicate certificate count.
    #[inline]
    #[must_use]
    pub const fn duplicates(&self) -> usize {
        self.duplicates
    }

    /// Returns aggregate findings.
    #[inline]
    #[must_use]
    pub fn findings(&self) -> &[TrustStoreFinding] {
        &self.findings
    }

    /// Returns non-fatal warnings.
    #[inline]
    #[must_use]
    pub fn warnings(&self) -> &[String] {
        &self.warnings
    }
}

/// Returns common discovered trust-store paths that exist.
#[inline]
#[must_use]
pub fn default_trust_paths() -> Vec<PathBuf> {
    let mut paths = Vec::new();
    if let Ok(value) = std::env::var("SSL_CERT_FILE") {
        if !value.is_empty() {
            paths.push(PathBuf::from(value));
        }
    }
    if let Ok(value) = std::env::var("SSL_CERT_DIR") {
        if !value.is_empty() {
            paths.push(PathBuf::from(value));
        }
    }
    for candidate in [
        "/etc/ssl/certs/ca-certificates.crt",
        "/etc/pki/tls/certs/ca-bundle.crt",
        "/etc/ssl/cert.pem",
        "/etc/ssl/certs",
        "/usr/local/share/ca-certificates",
    ] {
        let path = PathBuf::from(candidate);
        if path.exists() && !paths.iter().any(|existing| existing == &path) {
            paths.push(path);
        }
    }
    paths
}

/// Audits trust-store files or directories.
///
/// # Errors
///
/// Returns [`TrustStoreAuditError`] for unreadable paths, malformed bundles, or
/// a cap violation.
#[inline]
#[must_use = "the result must be handled"]
pub fn audit_trust_stores(paths: &[PathBuf]) -> Result<TrustStoreAudit, TrustStoreAuditError> {
    if paths.is_empty() {
        return Err(TrustStoreAuditError::LimitExceeded("trust-store path"));
    }
    let now = SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .ok()
        .and_then(|duration| i64::try_from(duration.as_secs()).ok())
        .unwrap_or(0);
    let mut files = Vec::new();
    let mut total_certificates = 0_usize;
    let mut expired_total = 0_usize;
    let mut weak_total = 0_usize;
    let mut duplicates = 0_usize;
    let mut fingerprints: BTreeMap<[u8; 32], usize> = BTreeMap::new();
    let mut warnings = Vec::new();
    for path in paths {
        let metadata = fs::symlink_metadata(path)?;
        if metadata.file_type().is_dir() {
            let entries = fs::read_dir(path)?;
            let mut count = 0_usize;
            for entry in entries {
                let entry = entry?;
                count = count.saturating_add(1);
                if count > MAX_TRUST_DIR_ENTRIES {
                    return Err(TrustStoreAuditError::LimitExceeded("trust-store directory"));
                }
                let entry_path = entry.path();
                if entry.file_type()?.is_file() && is_certificate_extension(&entry_path) {
                    audit_file(
                        &entry_path,
                        now,
                        &mut files,
                        &mut total_certificates,
                        &mut expired_total,
                        &mut weak_total,
                        &mut duplicates,
                        &mut fingerprints,
                        &mut warnings,
                    )?;
                }
            }
        } else if metadata.file_type().is_file() {
            audit_file(
                path,
                now,
                &mut files,
                &mut total_certificates,
                &mut expired_total,
                &mut weak_total,
                &mut duplicates,
                &mut fingerprints,
                &mut warnings,
            )?;
        }
    }
    let mut findings = Vec::new();
    if expired_total > 0 {
        findings.push(finding(
            "trust_store_expired",
            "Expired trust-store certificates",
            Severity::High,
            format!("{expired_total} certificate(s) are expired"),
        ));
    }
    if weak_total > 0 {
        findings.push(finding(
            "trust_store_weak_key",
            "Weak trust-store keys",
            Severity::High,
            format!("{weak_total} certificate(s) have keys below 2048 bits"),
        ));
    }
    if duplicates > 0 {
        findings.push(finding(
            "trust_store_duplicate",
            "Duplicate trust-store certificates",
            Severity::Low,
            format!("{duplicates} duplicate certificate(s) found"),
        ));
    }
    if total_certificates == 0 {
        findings.push(finding(
            "trust_store_empty",
            "Trust store contains no certificates",
            Severity::High,
            "no parseable certificates were found in the selected paths".to_owned(),
        ));
    }
    Ok(TrustStoreAudit {
        files,
        total_certificates,
        expired: expired_total,
        weak: weak_total,
        duplicates,
        findings,
        warnings,
    })
}

#[allow(clippy::too_many_arguments)]
fn audit_file(
    path: &Path,
    now: i64,
    files: &mut Vec<TrustStoreFile>,
    total: &mut usize,
    expired_total: &mut usize,
    weak_total: &mut usize,
    duplicates: &mut usize,
    fingerprints: &mut BTreeMap<[u8; 32], usize>,
    warnings: &mut Vec<String>,
) -> Result<(), TrustStoreAuditError> {
    if files.len() >= MAX_TRUST_DIR_ENTRIES {
        return Err(TrustStoreAuditError::LimitExceeded("trust-store file"));
    }
    let metadata = fs::metadata(path)?;
    if metadata.len() > MAX_TRUST_FILE_BYTES {
        return Err(TrustStoreAuditError::LimitExceeded("trust-store file"));
    }
    let data = fs::read(path)?;
    let ders = match parse_certificate_bundle(&data) {
        Ok(ders) => ders,
        Err(_error) => {
            if warnings.len() < 64 {
                warnings.push(format!(
                    "{}: certificate bundle could not be parsed",
                    path.display()
                ));
            }
            files.push(TrustStoreFile {
                path: path.to_path_buf(),
                certificates: 0,
                expired: 0,
                weak: 0,
                parse_error: true,
                findings: Vec::new(),
            });
            return Ok(());
        }
    };
    let references: Vec<&[u8]> = ders.iter().map(Vec::as_slice).collect();
    let summaries = summarize_certificate_chain_ders(&references).unwrap_or_default();
    if total.saturating_add(summaries.len()) > MAX_TRUST_CERTIFICATES {
        return Err(TrustStoreAuditError::LimitExceeded(
            "trust-store certificate",
        ));
    }
    let mut expired = 0_usize;
    let mut weak = 0_usize;
    let mut file_findings = Vec::new();
    for certificate in &summaries {
        *total = total.saturating_add(1);
        if certificate.not_after_unix().is_some_and(|end| end < now) {
            expired = expired.saturating_add(1);
            *expired_total = expired_total.saturating_add(1);
        }
        if certificate.spki_key_bits().is_some_and(|bits| bits < 2_048) {
            weak = weak.saturating_add(1);
            *weak_total = weak_total.saturating_add(1);
        }
        let fingerprint = sha256(certificate.der());
        if fingerprints.insert(fingerprint, 1).is_some() {
            *duplicates = duplicates.saturating_add(1);
        }
    }
    if expired > 0 {
        file_findings.push(finding(
            "trust_store_file_expired",
            "Expired certificates in trust store",
            Severity::High,
            format!("{expired} certificate(s) are expired"),
        ));
    }
    if weak > 0 {
        file_findings.push(finding(
            "trust_store_file_weak",
            "Weak keys in trust store",
            Severity::High,
            format!("{weak} certificate(s) have weak keys"),
        ));
    }
    files.push(TrustStoreFile {
        path: path.to_path_buf(),
        certificates: summaries.len(),
        expired,
        weak,
        parse_error: false,
        findings: file_findings,
    });
    Ok(())
}

fn is_certificate_extension(path: &Path) -> bool {
    path.extension()
        .and_then(std::ffi::OsStr::to_str)
        .is_some_and(|extension| {
            matches!(
                extension.to_ascii_lowercase().as_str(),
                "pem" | "crt" | "cer" | "der"
            )
        })
}

fn finding(
    code: &'static str,
    title: &'static str,
    severity: Severity,
    detail: impl Into<String>,
) -> TrustStoreFinding {
    TrustStoreFinding {
        code,
        title,
        severity,
        detail: detail.into(),
    }
}

#[cfg(test)]
mod tests {
    #![allow(
        clippy::expect_used,
        clippy::indexing_slicing,
        clippy::panic,
        clippy::unwrap_used
    )]

    use super::{TrustStoreAuditError, audit_trust_stores};
    use std::path::PathBuf;

    #[test]
    fn audits_fixture_trust_store() {
        let path = PathBuf::from(env!("CARGO_MANIFEST_DIR")).join("tests/fixtures/leaf.pem");
        let audit = audit_trust_stores(&[path]).expect("trust store");
        assert_eq!(audit.total_certificates(), 1);
        assert_eq!(audit.files().len(), 1);
        assert!(!audit.files()[0].parse_error());
    }

    #[test]
    fn rejects_empty_paths() {
        assert!(matches!(
            audit_trust_stores(&[]),
            Err(TrustStoreAuditError::LimitExceeded("trust-store path"))
        ));
    }
}
