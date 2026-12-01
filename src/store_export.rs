//! Bounded Windows/macOS certificate-store export directory inventory.
//!
//! Accepts PEM/DER certificate bundles and PKCS#12 exports produced by platform
//! tools. Private-key material is counted but never decrypted into the report.

use std::fs;
use std::path::{Path, PathBuf};

use crate::host_audit::{HostCertificateFile, analyze_certificate_bundle};
use crate::pkcs12::audit_pkcs12;
use crate::pki::{TrustStore, parse_certificate_bundle};
use crate::revocation::RevocationStore;
use crate::risk::{RiskPolicy, Severity};

/// Maximum directory depth.
pub const MAX_STORE_EXPORT_DEPTH: usize = 8;
/// Maximum files examined.
pub const MAX_STORE_EXPORT_FILES: usize = 10_000;
/// Maximum bytes read from one file.
pub const MAX_STORE_EXPORT_FILE_BYTES: u64 = 64 * 1024 * 1024;
/// Maximum bytes read across one export.
pub const MAX_STORE_EXPORT_TOTAL_BYTES: u64 = 512 * 1024 * 1024;
/// Maximum certificates retained.
pub const MAX_STORE_EXPORT_CERTIFICATES: usize = 4_096;

/// Platform label for an export directory.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
#[non_exhaustive]
pub enum StorePlatform {
    /// Windows certificate-store export.
    Windows,
    /// macOS keychain export.
    MacOs,
    /// Platform-neutral export.
    Generic,
}

impl StorePlatform {
    /// Parses a platform name.
    #[inline]
    #[must_use]
    pub fn parse(value: &str) -> Option<Self> {
        match value.to_ascii_lowercase().as_str() {
            "windows" => Some(Self::Windows),
            "macos" | "mac" => Some(Self::MacOs),
            "generic" => Some(Self::Generic),
            _ => None,
        }
    }

    /// Returns the stable name.
    #[inline]
    #[must_use]
    pub const fn as_str(self) -> &'static str {
        match self {
            Self::Windows => "windows",
            Self::MacOs => "macos",
            Self::Generic => "generic",
        }
    }
}

/// Store-export failure.
#[derive(Debug)]
#[non_exhaustive]
pub enum StoreExportError {
    /// Directory traversal or file I/O failed.
    Io(std::io::Error),
    /// A cap was exceeded.
    LimitExceeded(&'static str),
}

impl std::fmt::Display for StoreExportError {
    #[inline]
    fn fmt(&self, formatter: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        match self {
            Self::Io(error) => write!(formatter, "store-export I/O error: {error}"),
            Self::LimitExceeded(what) => write!(formatter, "{what} limit exceeded"),
        }
    }
}

impl std::error::Error for StoreExportError {
    #[inline]
    fn source(&self) -> Option<&(dyn std::error::Error + 'static)> {
        match self {
            Self::Io(error) => Some(error),
            _ => None,
        }
    }
}

impl From<std::io::Error> for StoreExportError {
    #[inline]
    fn from(error: std::io::Error) -> Self {
        Self::Io(error)
    }
}

/// One store-export finding.
#[derive(Debug, Clone, PartialEq, Eq)]
#[non_exhaustive]
pub struct StoreExportFinding {
    code: &'static str,
    title: &'static str,
    severity: Severity,
    detail: String,
}

impl StoreExportFinding {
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

/// Parsed store export.
#[derive(Debug)]
#[non_exhaustive]
pub struct StoreExportAudit {
    platform: StorePlatform,
    root: PathBuf,
    files: usize,
    bytes: u64,
    skipped_symlinks: usize,
    skipped_large: usize,
    certificates: usize,
    private_key_files: usize,
    private_key_bags: usize,
    certificate_files: Vec<HostCertificateFile>,
    findings: Vec<StoreExportFinding>,
}

impl StoreExportAudit {
    /// Returns the platform label.
    #[inline]
    #[must_use]
    pub const fn platform(&self) -> StorePlatform {
        self.platform
    }

    /// Returns the root path.
    #[inline]
    #[must_use]
    pub fn root(&self) -> &Path {
        &self.root
    }

    /// Returns files examined.
    #[inline]
    #[must_use]
    pub const fn files(&self) -> usize {
        self.files
    }

    /// Returns bytes read.
    #[inline]
    #[must_use]
    pub const fn bytes(&self) -> u64 {
        self.bytes
    }

    /// Returns symlinks skipped.
    #[inline]
    #[must_use]
    pub const fn skipped_symlinks(&self) -> usize {
        self.skipped_symlinks
    }

    /// Returns oversized files skipped.
    #[inline]
    #[must_use]
    pub const fn skipped_large(&self) -> usize {
        self.skipped_large
    }

    /// Returns certificate count.
    #[inline]
    #[must_use]
    pub const fn certificates(&self) -> usize {
        self.certificates
    }

    /// Returns private-key file count.
    #[inline]
    #[must_use]
    pub const fn private_key_files(&self) -> usize {
        self.private_key_files
    }

    /// Returns PKCS#12 private-key bag count.
    #[inline]
    #[must_use]
    pub const fn private_key_bags(&self) -> usize {
        self.private_key_bags
    }

    /// Returns certificate files.
    #[inline]
    #[must_use]
    pub fn certificate_files(&self) -> &[HostCertificateFile] {
        &self.certificate_files
    }

    /// Returns findings.
    #[inline]
    #[must_use]
    pub fn findings(&self) -> &[StoreExportFinding] {
        &self.findings
    }
}

/// Audits one certificate-store export directory.
///
/// # Errors
///
/// Returns [`StoreExportError`] for I/O or cap violations.
#[inline]
#[allow(clippy::too_many_arguments)] // Mirrors archive/local-host audit context.
#[must_use = "the result must be handled"]
pub fn audit_store_export(
    root: &Path,
    platform: StorePlatform,
    password: &[u8],
    policy: RiskPolicy,
    year: u32,
    trust_store: Option<&TrustStore>,
    revocation_store: Option<&RevocationStore>,
    required_policies: &[Vec<u8>],
) -> Result<StoreExportAudit, StoreExportError> {
    let mut audit = StoreExportAudit {
        platform,
        root: root.to_path_buf(),
        files: 0,
        bytes: 0,
        skipped_symlinks: 0,
        skipped_large: 0,
        certificates: 0,
        private_key_files: 0,
        private_key_bags: 0,
        certificate_files: Vec::new(),
        findings: Vec::new(),
    };
    walk(
        root,
        0,
        password,
        policy,
        year,
        trust_store,
        revocation_store,
        required_policies,
        &mut audit,
    )?;
    if audit.certificates == 0 {
        audit.findings.push(finding(
            "store_export_no_certificates",
            "Store export contains no certificates",
            Severity::Medium,
            "no PEM/DER/PKCS#12 certificate was found".to_owned(),
        ));
    }
    if audit.certificates > MAX_STORE_EXPORT_CERTIFICATES {
        return Err(StoreExportError::LimitExceeded("store-export certificate"));
    }
    Ok(audit)
}

#[allow(clippy::too_many_arguments)] // Shared audit context.
#[allow(clippy::too_many_lines)] // Directory walk and format detection.
fn walk(
    directory: &Path,
    depth: usize,
    password: &[u8],
    policy: RiskPolicy,
    year: u32,
    trust_store: Option<&TrustStore>,
    revocation_store: Option<&RevocationStore>,
    required_policies: &[Vec<u8>],
    audit: &mut StoreExportAudit,
) -> Result<(), StoreExportError> {
    if depth > MAX_STORE_EXPORT_DEPTH {
        return Err(StoreExportError::LimitExceeded("store-export depth"));
    }
    let mut entries: Vec<_> = fs::read_dir(directory)?.filter_map(Result::ok).collect();
    entries.sort_by_key(std::fs::DirEntry::file_name);
    for entry in entries {
        let path = entry.path();
        let metadata = fs::symlink_metadata(&path)?;
        if metadata.file_type().is_symlink() {
            audit.skipped_symlinks = audit.skipped_symlinks.saturating_add(1);
            continue;
        }
        if metadata.file_type().is_dir() {
            walk(
                &path,
                depth.saturating_add(1),
                password,
                policy,
                year,
                trust_store,
                revocation_store,
                required_policies,
                audit,
            )?;
            continue;
        }
        if !metadata.file_type().is_file() {
            continue;
        }
        audit.files = audit.files.saturating_add(1);
        if audit.files > MAX_STORE_EXPORT_FILES {
            return Err(StoreExportError::LimitExceeded("store-export file"));
        }
        if metadata.len() > MAX_STORE_EXPORT_FILE_BYTES {
            audit.skipped_large = audit.skipped_large.saturating_add(1);
            continue;
        }
        let remaining = MAX_STORE_EXPORT_TOTAL_BYTES.saturating_sub(audit.bytes);
        if metadata.len() > remaining {
            return Err(StoreExportError::LimitExceeded("store-export bytes"));
        }
        let data = fs::read(&path)?;
        audit.bytes = audit.bytes.saturating_add(metadata.len());
        if let Ok(ders) = parse_certificate_bundle(&data) {
            if !ders.is_empty() {
                add_certificate_file(
                    &path,
                    &ders,
                    policy,
                    year,
                    trust_store,
                    revocation_store,
                    required_policies,
                    audit,
                );
                continue;
            }
        }
        if let Ok(pkcs12) = audit_pkcs12(&data, password) {
            if !pkcs12.certificates().is_empty() || !pkcs12.key_bags().is_empty() {
                let ders: Vec<Vec<u8>> = pkcs12
                    .certificates()
                    .iter()
                    .map(|certificate| certificate.der().to_vec())
                    .collect();
                audit.private_key_bags = audit
                    .private_key_bags
                    .saturating_add(pkcs12.key_bags().len());
                if pkcs12.mac_present() && !pkcs12.mac_verified() {
                    audit.findings.push(finding(
                        "store_export_pkcs12_mac_invalid",
                        "PKCS#12 integrity MAC did not verify",
                        Severity::High,
                        format!("{}: MAC present but not verified", path.display()),
                    ));
                }
                if !pkcs12.key_bags().is_empty() {
                    audit.findings.push(finding(
                        "store_export_pkcs12_private_keys",
                        "PKCS#12 export contains private-key bags",
                        Severity::Medium,
                        format!(
                            "{}: {} key bag(s); private-key bytes are not emitted",
                            path.display(),
                            pkcs12.key_bags().len()
                        ),
                    ));
                }
                if !ders.is_empty() {
                    add_certificate_file(
                        &path,
                        &ders,
                        policy,
                        year,
                        trust_store,
                        revocation_store,
                        required_policies,
                        audit,
                    );
                }
                continue;
            }
        }
        if data.windows(13).any(|window| window == b"PRIVATE KEY--") {
            audit.private_key_files = audit.private_key_files.saturating_add(1);
            audit.findings.push(finding(
                "store_export_private_key_file",
                "Store export contains private-key material",
                Severity::High,
                format!("{}: private-key marker found", path.display()),
            ));
        }
    }
    Ok(())
}

#[allow(clippy::too_many_arguments)] // Shared audit context.
fn add_certificate_file(
    path: &Path,
    ders: &[Vec<u8>],
    policy: RiskPolicy,
    year: u32,
    trust_store: Option<&TrustStore>,
    revocation_store: Option<&RevocationStore>,
    required_policies: &[Vec<u8>],
    audit: &mut StoreExportAudit,
) {
    audit.certificates = audit.certificates.saturating_add(ders.len());
    if audit.certificates > MAX_STORE_EXPORT_CERTIFICATES {
        return;
    }
    audit.certificate_files.push(analyze_certificate_bundle(
        path,
        ders,
        policy,
        year,
        trust_store,
        revocation_store,
        required_policies,
    ));
}

const fn finding(
    code: &'static str,
    title: &'static str,
    severity: Severity,
    detail: String,
) -> StoreExportFinding {
    StoreExportFinding {
        code,
        title,
        severity,
        detail,
    }
}

#[cfg(test)]
mod tests {
    #![allow(clippy::expect_used, clippy::panic, clippy::unwrap_used)]

    use super::{StorePlatform, audit_store_export};
    use crate::risk::RiskPolicy;
    use std::fs;
    use std::path::PathBuf;
    use std::time::{SystemTime, UNIX_EPOCH};

    fn temp_dir() -> PathBuf {
        let stamp = SystemTime::now()
            .duration_since(UNIX_EPOCH)
            .unwrap()
            .as_nanos();
        let path = std::env::temp_dir().join(format!("sk3w3r-store-export-{stamp}"));
        fs::create_dir(&path).unwrap();
        path
    }

    #[test]
    fn inventories_pem_and_pkcs12_exports() {
        let root = temp_dir();
        fs::write(
            root.join("leaf.pem"),
            include_bytes!("../tests/fixtures/leaf.pem"),
        )
        .unwrap();
        fs::write(
            root.join("store.p12"),
            include_bytes!("../tests/fixtures/test_pbes2.p12"),
        )
        .unwrap();
        fs::write(
            root.join("private.pem"),
            b"-----BEGIN PRIVATE KEY-----\nAAAA\n-----END PRIVATE KEY-----\n",
        )
        .unwrap();
        let audit = audit_store_export(
            &root,
            StorePlatform::Windows,
            b"testpassword",
            RiskPolicy::default(),
            2026,
            None,
            None,
            &[],
        )
        .expect("store export");
        assert_eq!(audit.files(), 3);
        assert_eq!(audit.certificate_files().len(), 2);
        assert!(audit.certificates() >= 2);
        assert_eq!(audit.private_key_files(), 1);
        assert_eq!(audit.private_key_bags(), 1);
        assert!(
            audit
                .findings()
                .iter()
                .any(|finding| finding.code() == "store_export_private_key_file")
        );
        fs::remove_dir_all(root).unwrap();
    }
}
