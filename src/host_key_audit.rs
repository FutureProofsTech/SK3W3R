//! Bounded host key-material inventory.
//!
//! The walker records key/keystore presence and encryption state but never
//! retains or emits private key bytes.

use std::fs;
use std::path::{Path, PathBuf};

use crate::risk::Severity;

/// Maximum directory depth.
pub const MAX_HOST_KEY_DEPTH: usize = 32;
/// Maximum files examined.
pub const MAX_HOST_KEY_FILES: usize = 100_000;
/// Maximum bytes read from one file.
pub const MAX_HOST_KEY_FILE_BYTES: u64 = 8 * 1024 * 1024;

/// Detected key-material kind.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
#[non_exhaustive]
pub enum HostKeyKind {
    /// PEM private key.
    PemPrivateKey,
    /// OpenSSH private key.
    OpenSshPrivateKey,
    /// `OpenPGP` private key block.
    OpenPgpPrivateKey,
    /// Java JKS keystore.
    JksKeystore,
    /// PKCS#12/PFX keystore.
    Pkcs12Keystore,
    /// `WireGuard` configuration with a private key.
    WireGuardPrivateKey,
}

impl HostKeyKind {
    /// Returns the stable name.
    #[inline]
    #[must_use]
    pub const fn as_str(self) -> &'static str {
        match self {
            Self::PemPrivateKey => "pem-private-key",
            Self::OpenSshPrivateKey => "openssh-private-key",
            Self::OpenPgpPrivateKey => "openpgp-private-key",
            Self::JksKeystore => "jks-keystore",
            Self::Pkcs12Keystore => "pkcs12-keystore",
            Self::WireGuardPrivateKey => "wireguard-private-key",
        }
    }
}

/// One key-material finding.
#[derive(Debug, Clone, PartialEq, Eq)]
#[non_exhaustive]
pub struct HostKeyFinding {
    code: &'static str,
    title: &'static str,
    severity: Severity,
    detail: String,
}

impl HostKeyFinding {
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

/// One discovered key file.
#[derive(Debug)]
#[non_exhaustive]
pub struct HostKeyFile {
    path: PathBuf,
    kind: HostKeyKind,
    encrypted: bool,
    size: u64,
    findings: Vec<HostKeyFinding>,
}

impl HostKeyFile {
    /// Returns the path.
    #[inline]
    #[must_use]
    pub fn path(&self) -> &Path {
        &self.path
    }

    /// Returns the kind.
    #[inline]
    #[must_use]
    pub const fn kind(&self) -> HostKeyKind {
        self.kind
    }

    /// Returns whether the key material is encrypted/opaque.
    #[inline]
    #[must_use]
    pub const fn encrypted(&self) -> bool {
        self.encrypted
    }

    /// Returns the file size.
    #[inline]
    #[must_use]
    pub const fn size(&self) -> u64 {
        self.size
    }

    /// Returns findings.
    #[inline]
    #[must_use]
    pub fn findings(&self) -> &[HostKeyFinding] {
        &self.findings
    }
}

/// Complete host key-material audit.
#[derive(Debug)]
#[non_exhaustive]
pub struct HostKeyAudit {
    root: PathBuf,
    files: usize,
    key_files: Vec<HostKeyFile>,
    skipped_symlinks: usize,
    skipped_large: usize,
    warnings: Vec<String>,
}

impl HostKeyAudit {
    /// Returns the root.
    #[inline]
    #[must_use]
    pub fn root(&self) -> &Path {
        &self.root
    }

    /// Returns the number of regular files examined.
    #[inline]
    #[must_use]
    pub const fn files(&self) -> usize {
        self.files
    }

    /// Returns discovered key files.
    #[inline]
    #[must_use]
    pub fn key_files(&self) -> &[HostKeyFile] {
        &self.key_files
    }

    /// Returns skipped symlink count.
    #[inline]
    #[must_use]
    pub const fn skipped_symlinks(&self) -> usize {
        self.skipped_symlinks
    }

    /// Returns skipped oversized file count.
    #[inline]
    #[must_use]
    pub const fn skipped_large(&self) -> usize {
        self.skipped_large
    }

    /// Returns warnings.
    #[inline]
    #[must_use]
    pub fn warnings(&self) -> &[String] {
        &self.warnings
    }
}

/// Audits one host root for key material.
///
/// # Errors
///
/// Returns [`HostKeyError`] for I/O or cap violations.
#[inline]
#[must_use = "the result must be handled"]
pub fn audit_host_keys(root: &Path) -> Result<HostKeyAudit, HostKeyError> {
    let mut audit = HostKeyAudit {
        root: root.to_path_buf(),
        files: 0,
        key_files: Vec::new(),
        skipped_symlinks: 0,
        skipped_large: 0,
        warnings: Vec::new(),
    };
    walk(root, 0, &mut audit)?;
    Ok(audit)
}

fn walk(directory: &Path, depth: usize, audit: &mut HostKeyAudit) -> Result<(), HostKeyError> {
    if depth > MAX_HOST_KEY_DEPTH {
        return Err(HostKeyError::LimitExceeded("host-key depth"));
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
            walk(&path, depth.saturating_add(1), audit)?;
            continue;
        }
        if !metadata.file_type().is_file() {
            continue;
        }
        audit.files = audit.files.saturating_add(1);
        if audit.files > MAX_HOST_KEY_FILES {
            return Err(HostKeyError::LimitExceeded("host-key file"));
        }
        if metadata.len() > MAX_HOST_KEY_FILE_BYTES {
            audit.skipped_large = audit.skipped_large.saturating_add(1);
            continue;
        }
        let data = fs::read(&path)?;
        if let Some((kind, encrypted)) = classify(&path, &data) {
            let findings = findings_for(kind, encrypted);
            audit.key_files.push(HostKeyFile {
                path,
                kind,
                encrypted,
                size: metadata.len(),
                findings,
            });
        }
    }
    Ok(())
}

fn classify(path: &Path, data: &[u8]) -> Option<(HostKeyKind, bool)> {
    if data.starts_with(&[0xfe, 0xed, 0xfe, 0xed]) {
        return Some((HostKeyKind::JksKeystore, true));
    }
    let extension = path
        .extension()
        .and_then(std::ffi::OsStr::to_str)
        .unwrap_or("")
        .to_ascii_lowercase();
    if extension == "p12" || extension == "pfx" {
        return Some((HostKeyKind::Pkcs12Keystore, true));
    }
    let text = String::from_utf8_lossy(data);
    if text.contains("-----BEGIN OPENSSH PRIVATE KEY-----") {
        return Some((HostKeyKind::OpenSshPrivateKey, false));
    }
    if text.contains("-----BEGIN PGP PRIVATE KEY BLOCK-----") {
        return Some((HostKeyKind::OpenPgpPrivateKey, false));
    }
    if text.contains("-----BEGIN ENCRYPTED PRIVATE KEY-----") {
        return Some((HostKeyKind::PemPrivateKey, true));
    }
    for marker in [
        "-----BEGIN PRIVATE KEY-----",
        "-----BEGIN RSA PRIVATE KEY-----",
        "-----BEGIN EC PRIVATE KEY-----",
        "-----BEGIN DSA PRIVATE KEY-----",
    ] {
        if text.contains(marker) {
            let encrypted = text.contains("Proc-Type: 4,ENCRYPTED") || text.contains("DEK-Info:");
            return Some((HostKeyKind::PemPrivateKey, encrypted));
        }
    }
    if extension == "conf"
        && text
            .lines()
            .any(|line| line.trim().starts_with("PrivateKey"))
    {
        return Some((HostKeyKind::WireGuardPrivateKey, false));
    }
    None
}

fn findings_for(kind: HostKeyKind, encrypted: bool) -> Vec<HostKeyFinding> {
    let mut findings = Vec::new();
    match kind {
        HostKeyKind::JksKeystore | HostKeyKind::Pkcs12Keystore => findings.push(finding(
            "host_keystore_private_material",
            "Host keystore may contain private material",
            Severity::Medium,
            "keystore/file may contain encrypted or opaque private keys".to_owned(),
        )),
        HostKeyKind::WireGuardPrivateKey => findings.push(finding(
            "host_wireguard_private_key",
            "WireGuard private key on host",
            Severity::High,
            "WireGuard configuration contains a PrivateKey value".to_owned(),
        )),
        HostKeyKind::OpenPgpPrivateKey => findings.push(finding(
            "host_openpgp_private_key",
            "OpenPGP private key on host",
            Severity::High,
            "OpenPGP private-key block detected".to_owned(),
        )),
        _ if encrypted => findings.push(finding(
            "host_private_key_encrypted",
            "Encrypted private key on host",
            Severity::Info,
            "encrypted private-key container detected".to_owned(),
        )),
        _ => findings.push(finding(
            "host_private_key_unencrypted",
            "Unencrypted private key on host",
            Severity::High,
            "private-key material is stored without an encryption envelope".to_owned(),
        )),
    }
    findings
}

const fn finding(
    code: &'static str,
    title: &'static str,
    severity: Severity,
    detail: String,
) -> HostKeyFinding {
    HostKeyFinding {
        code,
        title,
        severity,
        detail,
    }
}

/// Host key-audit failure.
#[derive(Debug)]
#[non_exhaustive]
pub enum HostKeyError {
    /// I/O failed.
    Io(std::io::Error),
    /// A cap was exceeded.
    LimitExceeded(&'static str),
}

impl std::fmt::Display for HostKeyError {
    #[inline]
    fn fmt(&self, formatter: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        match self {
            Self::Io(error) => write!(formatter, "host-key audit I/O error: {error}"),
            Self::LimitExceeded(what) => write!(formatter, "{what} limit exceeded"),
        }
    }
}

impl std::error::Error for HostKeyError {
    #[inline]
    fn source(&self) -> Option<&(dyn std::error::Error + 'static)> {
        match self {
            Self::Io(error) => Some(error),
            _ => None,
        }
    }
}

impl From<std::io::Error> for HostKeyError {
    #[inline]
    fn from(error: std::io::Error) -> Self {
        Self::Io(error)
    }
}

#[cfg(test)]
mod tests {
    #![allow(clippy::expect_used, clippy::panic, clippy::unwrap_used)]

    use super::{HostKeyKind, audit_host_keys};
    use std::fs;
    use std::path::PathBuf;
    use std::time::{SystemTime, UNIX_EPOCH};

    fn temp_dir() -> PathBuf {
        let stamp = SystemTime::now()
            .duration_since(UNIX_EPOCH)
            .unwrap()
            .as_nanos();
        let path = std::env::temp_dir().join(format!("sk3w3r-host-key-{stamp}"));
        fs::create_dir(&path).unwrap();
        path
    }

    #[test]
    fn discovers_private_keys_without_reading_secrets_into_report() {
        let root = temp_dir();
        fs::write(
            root.join("id_rsa"),
            b"-----BEGIN OPENSSH PRIVATE KEY-----\nAAAA\n-----END OPENSSH PRIVATE KEY-----\n",
        )
        .unwrap();
        fs::write(
            root.join("wg0.conf"),
            b"[Interface]\nPrivateKey = AAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAA=\n",
        )
        .unwrap();
        let audit = audit_host_keys(&root).expect("host keys");
        assert_eq!(audit.files(), 2);
        assert_eq!(audit.key_files().len(), 2);
        assert_eq!(
            audit.key_files().first().map(super::HostKeyFile::kind),
            Some(HostKeyKind::OpenSshPrivateKey)
        );
        assert!(
            audit
                .key_files()
                .iter()
                .any(|file| file.kind() == HostKeyKind::WireGuardPrivateKey)
        );
        fs::remove_dir_all(root).unwrap();
    }
}
