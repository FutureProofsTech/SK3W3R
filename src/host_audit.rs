//! Bounded local-host cryptographic posture audit.
//!
//! The walker never follows symlinks, reads only regular files, and caps depth,
//! entries, files, per-file size, and total bytes. Certificate bundles are
//! summarized with the existing offline PKIX rules; configuration files are
//! inventoried for SSH, OpenSSL, and Java crypto directives.

use std::fs;
use std::io;
use std::path::{Path, PathBuf};

use crate::pki::{TrustStore, parse_certificate_bundle};
use crate::probe::{CertificateSummary, summarize_certificate_chain_ders};
use crate::revocation::{RevocationStatus, RevocationStore};
use crate::risk::{RiskPolicy, Severity, TargetRisk, evaluate_local_certificates};

/// Maximum directory nesting followed by the walker.
pub const MAX_HOST_DEPTH: usize = 32;
/// Maximum directory entries visited.
pub const MAX_HOST_ENTRIES: usize = 200_000;
/// Maximum regular files examined.
pub const MAX_HOST_FILES: usize = 100_000;
/// Maximum bytes read from one file.
pub const MAX_HOST_FILE_BYTES: u64 = 8 * 1024 * 1024;
/// Maximum bytes read across one audit.
pub const MAX_HOST_TOTAL_BYTES: u64 = 512 * 1024 * 1024;
/// Maximum configuration lines examined per file.
pub const MAX_HOST_CONFIG_LINES: usize = 20_000;
/// Maximum recognized crypto directives retained per file.
pub const MAX_HOST_DIRECTIVES: usize = 256;
/// Maximum findings retained per configuration file.
pub const MAX_HOST_FINDINGS: usize = 64;

/// Host-audit failure.
#[derive(Debug)]
#[non_exhaustive]
pub enum HostAuditError {
    /// A root path could not be inspected.
    Io(io::Error),
    /// A processing cap was exceeded.
    LimitExceeded(&'static str),
}

impl std::fmt::Display for HostAuditError {
    #[inline]
    fn fmt(&self, formatter: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        match self {
            Self::Io(error) => write!(formatter, "host audit I/O error: {error}"),
            Self::LimitExceeded(what) => write!(formatter, "{what} limit exceeded"),
        }
    }
}

impl std::error::Error for HostAuditError {
    #[inline]
    fn source(&self) -> Option<&(dyn std::error::Error + 'static)> {
        match self {
            Self::Io(error) => Some(error),
            Self::LimitExceeded(_) => None,
        }
    }
}

impl From<io::Error> for HostAuditError {
    #[inline]
    fn from(error: io::Error) -> Self {
        Self::Io(error)
    }
}

/// One finding from a local configuration directive.
#[derive(Debug, Clone, PartialEq, Eq)]
#[non_exhaustive]
pub struct HostFinding {
    code: &'static str,
    title: &'static str,
    severity: Severity,
    detail: String,
}

impl HostFinding {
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

/// One recognized crypto-related configuration directive.
#[derive(Debug)]
#[non_exhaustive]
pub struct HostDirective {
    name: String,
    value: String,
    line: usize,
}

impl HostDirective {
    /// Returns the directive name as written.
    #[inline]
    #[must_use]
    pub fn name(&self) -> &str {
        &self.name
    }

    /// Returns the directive value.
    #[inline]
    #[must_use]
    pub fn value(&self) -> &str {
        &self.value
    }

    /// Returns the one-based source line.
    #[inline]
    #[must_use]
    pub const fn line(&self) -> usize {
        self.line
    }
}

/// One configuration file with recognized directives.
#[derive(Debug)]
#[non_exhaustive]
pub struct HostConfigFile {
    path: PathBuf,
    directives: Vec<HostDirective>,
    findings: Vec<HostFinding>,
}

impl HostConfigFile {
    /// Returns the source path.
    #[inline]
    #[must_use]
    pub fn path(&self) -> &Path {
        &self.path
    }

    /// Returns recognized directives.
    #[inline]
    #[must_use]
    pub fn directives(&self) -> &[HostDirective] {
        &self.directives
    }

    /// Returns configuration findings.
    #[inline]
    #[must_use]
    pub fn findings(&self) -> &[HostFinding] {
        &self.findings
    }
}

/// One certificate file discovered on the host.
#[derive(Debug)]
#[non_exhaustive]
pub struct HostCertificateFile {
    path: PathBuf,
    certificates: Vec<CertificateSummary>,
    risk: TargetRisk,
    revocation: RevocationStatus,
    trusted: Option<bool>,
    parse_error: bool,
}

impl HostCertificateFile {
    /// Returns the source path.
    #[inline]
    #[must_use]
    pub fn path(&self) -> &Path {
        &self.path
    }

    /// Returns the summarized certificate chain.
    #[inline]
    #[must_use]
    pub fn certificates(&self) -> &[CertificateSummary] {
        &self.certificates
    }

    /// Returns certificate risk findings.
    #[inline]
    #[must_use]
    pub const fn risk(&self) -> &TargetRisk {
        &self.risk
    }

    /// Returns the revocation result.
    #[inline]
    #[must_use]
    pub const fn revocation(&self) -> RevocationStatus {
        self.revocation
    }

    /// Returns the trust decision.
    #[inline]
    #[must_use]
    pub const fn trusted(&self) -> Option<bool> {
        self.trusted
    }

    /// Returns `true` when the bundle could not be summarized.
    #[inline]
    #[must_use]
    pub const fn parse_error(&self) -> bool {
        self.parse_error
    }
}

/// Complete host-audit result.
#[derive(Debug)]
#[non_exhaustive]
pub struct HostAudit {
    files_scanned: u64,
    bytes_scanned: u64,
    directories_visited: u64,
    skipped_symlinks: u64,
    skipped_large: u64,
    unreadable: u64,
    limit_reached: bool,
    certificate_files: Vec<HostCertificateFile>,
    configs: Vec<HostConfigFile>,
}

impl HostAudit {
    /// Returns the number of regular files examined.
    #[inline]
    #[must_use]
    pub const fn files_scanned(&self) -> u64 {
        self.files_scanned
    }

    /// Returns the number of bytes read.
    #[inline]
    #[must_use]
    pub const fn bytes_scanned(&self) -> u64 {
        self.bytes_scanned
    }

    /// Returns the number of directories visited.
    #[inline]
    #[must_use]
    pub const fn directories_visited(&self) -> u64 {
        self.directories_visited
    }

    /// Returns the number of symlinks skipped.
    #[inline]
    #[must_use]
    pub const fn skipped_symlinks(&self) -> u64 {
        self.skipped_symlinks
    }

    /// Returns the number of oversized files skipped.
    #[inline]
    #[must_use]
    pub const fn skipped_large(&self) -> u64 {
        self.skipped_large
    }

    /// Returns the number of unreadable paths.
    #[inline]
    #[must_use]
    pub const fn unreadable(&self) -> u64 {
        self.unreadable
    }

    /// Returns `true` when a retention or traversal cap stopped the audit.
    #[inline]
    #[must_use]
    pub const fn limit_reached(&self) -> bool {
        self.limit_reached
    }

    /// Returns certificate files.
    #[inline]
    #[must_use]
    pub fn certificate_files(&self) -> &[HostCertificateFile] {
        &self.certificate_files
    }

    /// Returns configuration files.
    #[inline]
    #[must_use]
    pub fn configs(&self) -> &[HostConfigFile] {
        &self.configs
    }
}

/// Audits one or more local paths.
///
/// # Errors
///
/// Returns [`HostAuditError::Io`] when a root cannot be inspected. Errors under
/// a root are counted and skipped. Cap violations stop the walk with a
/// `limit_reached` result rather than silently truncating evidence.
#[inline]
#[must_use = "the result must be handled"]
pub fn audit_paths(
    roots: &[PathBuf],
    policy: RiskPolicy,
    year: u32,
    trust_store: Option<&TrustStore>,
    revocation_store: Option<&RevocationStore>,
    required_policies: &[Vec<u8>],
) -> Result<HostAudit, HostAuditError> {
    let mut walker = Walker {
        audit: HostAudit {
            files_scanned: 0,
            bytes_scanned: 0,
            directories_visited: 0,
            skipped_symlinks: 0,
            skipped_large: 0,
            unreadable: 0,
            limit_reached: false,
            certificate_files: Vec::new(),
            configs: Vec::new(),
        },
        policy,
        year,
        trust_store,
        revocation_store,
        required_policies,
        total_bytes: 0,
    };

    for root in roots {
        let metadata = fs::symlink_metadata(root)?;
        if metadata.file_type().is_symlink() {
            walker.audit.skipped_symlinks = walker.audit.skipped_symlinks.saturating_add(1);
            continue;
        }
        walker.walk(root, 0);
    }

    Ok(walker.audit)
}

struct Walker<'a> {
    audit: HostAudit,
    policy: RiskPolicy,
    year: u32,
    trust_store: Option<&'a TrustStore>,
    revocation_store: Option<&'a RevocationStore>,
    required_policies: &'a [Vec<u8>],
    total_bytes: u64,
}

impl Walker<'_> {
    fn walk(&mut self, path: &Path, depth: usize) {
        if self.audit.limit_reached {
            return;
        }
        if depth > MAX_HOST_DEPTH {
            self.audit.limit_reached = true;
            return;
        }
        let Ok(metadata) = fs::symlink_metadata(path) else {
            self.audit.unreadable = self.audit.unreadable.saturating_add(1);
            return;
        };
        if metadata.file_type().is_symlink() {
            self.audit.skipped_symlinks = self.audit.skipped_symlinks.saturating_add(1);
            return;
        }
        if metadata.is_dir() {
            self.audit.directories_visited = self.audit.directories_visited.saturating_add(1);
            let Ok(entries) = fs::read_dir(path) else {
                self.audit.unreadable = self.audit.unreadable.saturating_add(1);
                return;
            };
            let mut paths = Vec::new();
            for entry in entries {
                if self.audit.limit_reached {
                    return;
                }
                match entry {
                    Ok(entry) => {
                        if paths.len() >= MAX_HOST_ENTRIES {
                            self.audit.limit_reached = true;
                            return;
                        }
                        paths.push(entry.path());
                    }
                    Err(_error) => {
                        self.audit.unreadable = self.audit.unreadable.saturating_add(1);
                    }
                }
            }
            paths.sort();
            for child in paths {
                self.walk(&child, depth.saturating_add(1));
            }
        } else if metadata.is_file() {
            self.visit_file(path, &metadata);
        }
    }

    fn visit_file(&mut self, path: &Path, metadata: &fs::Metadata) {
        if self.audit.files_scanned >= u64::try_from(MAX_HOST_FILES).unwrap_or(u64::MAX) {
            self.audit.limit_reached = true;
            return;
        }
        let length = metadata.len();
        if length > MAX_HOST_FILE_BYTES {
            self.audit.skipped_large = self.audit.skipped_large.saturating_add(1);
            return;
        }
        let Some(total) = self.total_bytes.checked_add(length) else {
            self.audit.limit_reached = true;
            return;
        };
        if total > MAX_HOST_TOTAL_BYTES {
            self.audit.limit_reached = true;
            self.audit.skipped_large = self.audit.skipped_large.saturating_add(1);
            return;
        }
        let Ok(data) = fs::read(path) else {
            self.audit.unreadable = self.audit.unreadable.saturating_add(1);
            return;
        };
        self.total_bytes = total;
        self.audit.files_scanned = self.audit.files_scanned.saturating_add(1);
        self.audit.bytes_scanned = self
            .audit
            .bytes_scanned
            .saturating_add(u64::try_from(data.len()).unwrap_or(u64::MAX));

        if let Ok(ders) = parse_certificate_bundle(&data) {
            self.process_certificate_file(path, &ders);
            return;
        }
        if let Ok(text) = std::str::from_utf8(&data) {
            if let Some(config) = parse_config_file(path, text) {
                if self.audit.configs.len() >= MAX_HOST_FILES {
                    self.audit.limit_reached = true;
                } else {
                    self.audit.configs.push(config);
                }
            }
        }
    }

    fn process_certificate_file(&mut self, path: &Path, ders: &[Vec<u8>]) {
        self.audit
            .certificate_files
            .push(analyze_certificate_bundle(
                path,
                ders,
                self.policy,
                self.year,
                self.trust_store,
                self.revocation_store,
                self.required_policies,
            ));
    }
}

pub(crate) fn analyze_certificate_bundle(
    path: &Path,
    ders: &[Vec<u8>],
    policy: RiskPolicy,
    year: u32,
    trust_store: Option<&TrustStore>,
    revocation_store: Option<&RevocationStore>,
    required_policies: &[Vec<u8>],
) -> HostCertificateFile {
    let references: Vec<&[u8]> = ders.iter().map(Vec::as_slice).collect();
    let (certificates, parse_error) = summarize_certificate_chain_ders(&references)
        .map_or_else(|_| (Vec::new(), true), |certificates| (certificates, false));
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
    HostCertificateFile {
        path: path.to_path_buf(),
        certificates,
        risk,
        revocation,
        trusted,
        parse_error,
    }
}
pub(crate) fn parse_config_file(path: &Path, text: &str) -> Option<HostConfigFile> {
    let mut directives = Vec::new();
    let mut findings = Vec::new();
    for (index, raw_line) in text.lines().take(MAX_HOST_CONFIG_LINES).enumerate() {
        let line = raw_line.trim();
        if line.is_empty() || line.starts_with('#') || line.starts_with(';') {
            continue;
        }
        let Some((name, value)) = split_directive(line) else {
            continue;
        };
        let lower = name.to_ascii_lowercase();
        if !is_crypto_directive(&lower) {
            continue;
        }
        if directives.len() >= MAX_HOST_DIRECTIVES {
            break;
        }
        let line_number = index.saturating_add(1);
        directives.push(HostDirective {
            name: name.to_owned(),
            value: value.to_owned(),
            line: line_number,
        });
        evaluate_directive(&lower, value, line_number, &mut findings);
    }
    if directives.is_empty() {
        None
    } else {
        Some(HostConfigFile {
            path: path.to_path_buf(),
            directives,
            findings,
        })
    }
}

fn split_directive(line: &str) -> Option<(&str, &str)> {
    let split = line
        .find(|character: char| character == '=' || character.is_ascii_whitespace())
        .unwrap_or(line.len());
    let name = line.get(..split)?;
    let value = line
        .get(split..)?
        .trim_start_matches(|character: char| character == '=' || character.is_ascii_whitespace())
        .trim_end_matches(['#', ';'])
        .trim();
    if name.is_empty() {
        None
    } else {
        Some((name, value))
    }
}

fn is_crypto_directive(name: &str) -> bool {
    matches!(
        name,
        "ciphers"
            | "macs"
            | "kexalgorithms"
            | "hostkeyalgorithms"
            | "pubkeyacceptedalgorithms"
            | "casignaturealgorithms"
            | "cipherstring"
            | "ciphersuites"
            | "minprotocol"
            | "maxprotocol"
            | "groups"
            | "curves"
            | "signaturealgorithms"
            | "jdk.tls.disabledalgorithms"
            | "jdk.certpath.disabledalgorithms"
            | "ssl_protocols"
            | "sslprotocol"
            | "tlsprotocol"
            | "tls_version"
            | "tls-versions"
            | "ssl_min_protocol_version"
            | "ssl_max_protocol_version"
            | "ssl-min-ver"
            | "ssl-max-ver"
            | "ssl_ciphers"
            | "sslciphersuite"
            | "ssl_cipher"
            | "tls-ciphers"
            | "tls-ciphersuites"
            | "ssl-default-bind-ciphers"
            | "ssl-default-bind-ciphersuites"
            | "ssl_prefer_server_ciphers"
            | "sslhonorcipherorder"
            | "ssl_ecdh_curve"
            | "tlsverify"
            | "ssl-default-bind-options"
            | "ssl-min-version"
            | "ssl-max-version"
    )
}

#[allow(clippy::too_many_lines)] // Explicit directive table with evidence messages.
fn evaluate_directive(name: &str, value: &str, line: usize, findings: &mut Vec<HostFinding>) {
    let lower = value.to_ascii_lowercase();
    match name {
        "ciphers" => {
            if contains_any(
                &lower,
                &["3des", "arcfour", "rc4", "blowfish", "cast128", "none"],
            ) {
                add_finding(
                    findings,
                    "host_weak_ssh_cipher",
                    "Weak SSH cipher configured",
                    Severity::Critical,
                    format!("line {line} configures a legacy SSH cipher: {value}"),
                );
            } else if lower.contains("-cbc") {
                add_finding(
                    findings,
                    "host_ssh_cbc",
                    "SSH CBC cipher configured",
                    Severity::Medium,
                    format!("line {line} configures a CBC SSH cipher: {value}"),
                );
            }
        }
        "macs" => {
            if contains_any(&lower, &["hmac-md5", "hmac-sha1", "umac-64"]) {
                add_finding(
                    findings,
                    "host_weak_ssh_mac",
                    "Weak SSH MAC configured",
                    Severity::High,
                    format!("line {line} configures a weak SSH MAC: {value}"),
                );
            }
        }
        "kexalgorithms" => {
            if contains_any(&lower, &["group1", "-sha1", "gss-group1"]) {
                add_finding(
                    findings,
                    "host_weak_ssh_kex",
                    "Weak SSH key exchange configured",
                    Severity::High,
                    format!("line {line} configures a weak KEX algorithm: {value}"),
                );
            }
        }
        "hostkeyalgorithms" | "pubkeyacceptedalgorithms" | "casignaturealgorithms" => {
            if contains_any(&lower, &["ssh-rsa", "ssh-dss", "-sha1"]) {
                add_finding(
                    findings,
                    "host_weak_ssh_host_key",
                    "Weak SSH signature algorithm configured",
                    Severity::High,
                    format!("line {line} configures a weak SSH host-key algorithm: {value}"),
                );
            }
        }
        "minprotocol" => {
            if matches!(
                lower.trim(),
                "sslv3"
                    | "tlsv1"
                    | "tlsv1.0"
                    | "tlsv1_0"
                    | "tlsv1.1"
                    | "tlsv1_1"
                    | "tls1"
                    | "tls1.0"
                    | "tls1_0"
                    | "tls1.1"
                    | "tls1_1"
            ) {
                add_finding(
                    findings,
                    "host_weak_tls_min",
                    "Legacy TLS minimum version configured",
                    Severity::High,
                    format!("line {line} allows a legacy TLS minimum: {value}"),
                );
            }
        }
        "cipherstring" => {
            if contains_any(
                &lower,
                &["3des", "rc4", "null", "export", "des", "@seclevel=0"],
            ) {
                add_finding(
                    findings,
                    "host_weak_openssl_cipher",
                    "Weak OpenSSL cipher policy configured",
                    Severity::High,
                    format!("line {line} configures a weak OpenSSL cipher string: {value}"),
                );
            }
        }
        "ciphersuites" => {
            if contains_any(&lower, &["null", "export", "rc4", "3des"]) {
                add_finding(
                    findings,
                    "host_weak_tls13_cipher",
                    "Legacy TLS 1.3 cipher configured",
                    Severity::Medium,
                    format!("line {line} configures an unexpected TLS 1.3 cipher: {value}"),
                );
            }
        }
        "groups" | "curves" | "ssl_ecdh_curve" => {
            if contains_any(&lower, &["secp192", "sect163", "sect233", "secp160"]) {
                add_finding(
                    findings,
                    "host_weak_group",
                    "Weak elliptic-curve group configured",
                    Severity::High,
                    format!("line {line} configures a weak group: {value}"),
                );
            }
        }
        "signaturealgorithms" if lower.contains("sha1") || lower.contains("sha-1") => {
            add_finding(
                findings,
                "host_weak_signature",
                "SHA-1 signature algorithm configured",
                Severity::High,
                format!("line {line} permits a SHA-1 signature algorithm: {value}"),
            );
        }
        "ssl_protocols"
        | "sslprotocol"
        | "tlsprotocol"
        | "tls_version"
        | "tls-versions"
        | "ssl_min_protocol_version"
        | "ssl_max_protocol_version"
        | "ssl-min-ver"
        | "ssl-max-ver"
        | "ssl-min-version"
        | "ssl-max-version" => {
            if has_legacy_tls_token(&lower) {
                add_finding(
                    findings,
                    "host_weak_tls_min",
                    "Legacy TLS version configured",
                    Severity::High,
                    format!("line {line} permits a legacy TLS version: {value}"),
                );
            }
        }
        "ssl_ciphers"
        | "sslcipherSuite"
        | "ssl_cipher"
        | "tls-ciphers"
        | "tls-ciphersuites"
        | "ssl-default-bind-ciphers"
        | "ssl-default-bind-ciphersuites" => {
            if contains_any(
                &lower,
                &["3des", "rc4", "null", "export", "des", "md5", "sha1"],
            ) {
                add_finding(
                    findings,
                    "host_weak_openssl_cipher",
                    "Weak TLS cipher policy configured",
                    Severity::High,
                    format!("line {line} configures a weak cipher policy: {value}"),
                );
            }
        }
        "ssl_prefer_server_ciphers" | "sslhonorcipherorder" => {
            if matches!(lower.trim(), "off" | "no" | "false" | "0") {
                add_finding(
                    findings,
                    "host_no_server_cipher_preference",
                    "Server cipher preference disabled",
                    Severity::Medium,
                    format!("line {line} disables server-side cipher preference: {value}"),
                );
            }
        }
        "tlsverify" => {
            if matches!(lower.trim(), "no" | "false" | "0") {
                add_finding(
                    findings,
                    "host_tls_verify_disabled",
                    "TLS peer verification disabled",
                    Severity::High,
                    format!("line {line} disables TLS peer verification: {value}"),
                );
            }
        }
        "ssl-default-bind-options"
            if contains_any(&lower, &["force-sslv3", "force-tlsv10", "force-tlsv11"]) =>
        {
            add_finding(
                findings,
                "host_forced_legacy_tls",
                "Forced legacy TLS version configured",
                Severity::High,
                format!("line {line} forces a legacy TLS version: {value}"),
            );
        }
        _ => {}
    }
}

fn contains_any(value: &str, needles: &[&str]) -> bool {
    needles.iter().any(|needle| value.contains(needle))
}

fn has_legacy_tls_token(value: &str) -> bool {
    value
        .split(|character: char| {
            character.is_ascii_whitespace() || character == ',' || character == ';'
        })
        .map(|token| token.trim_start_matches(['+', '-']))
        .any(|token| {
            matches!(
                token,
                "sslv3"
                    | "sslv2"
                    | "tlsv1"
                    | "tlsv1.0"
                    | "tlsv1_0"
                    | "tlsv1.1"
                    | "tlsv1_1"
                    | "tls1"
                    | "tls1.0"
                    | "tls1_0"
                    | "tls1.1"
                    | "tls1_1"
            )
        })
}

fn add_finding(
    findings: &mut Vec<HostFinding>,
    code: &'static str,
    title: &'static str,
    severity: Severity,
    detail: String,
) {
    if findings.len() >= MAX_HOST_FINDINGS || findings.iter().any(|finding| finding.code == code) {
        return;
    }
    findings.push(HostFinding {
        code,
        title,
        severity,
        detail,
    });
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

    use super::{MAX_HOST_FILE_BYTES, audit_paths, parse_config_file};
    use crate::risk::RiskPolicy;
    use std::fs;
    use std::path::PathBuf;
    use std::time::{SystemTime, UNIX_EPOCH};

    fn temp_dir() -> PathBuf {
        let stamp = SystemTime::now()
            .duration_since(UNIX_EPOCH)
            .unwrap()
            .as_nanos();
        let path = std::env::temp_dir().join(format!("sk3w3r-host-{stamp}"));
        fs::create_dir(&path).unwrap();
        path
    }

    #[test]
    fn parses_ssh_and_openssl_directives() {
        let text =
            "Ciphers 3des-cbc,aes256-gcm@openssh.com\nMACs hmac-sha1\nMinProtocol = TLSv1.1\n";
        let config = parse_config_file(&PathBuf::from("sshd_config"), text).unwrap();
        assert_eq!(config.directives().len(), 3);
        assert_eq!(config.findings().len(), 3);
        assert!(
            config
                .findings()
                .iter()
                .any(|finding| finding.code() == "host_weak_ssh_cipher")
        );
        assert!(
            config
                .findings()
                .iter()
                .any(|finding| finding.code() == "host_weak_tls_min")
        );
    }

    #[test]
    fn accepts_modern_tls_minimum_versions() {
        let config = parse_config_file(
            &PathBuf::from("openssl.cnf"),
            "MinProtocol = TLSv1.3\nMinProtocol = TLSv1.2\nMinProtocol = TLSv1.1\n",
        )
        .unwrap();
        assert_eq!(config.directives().len(), 3);
        assert_eq!(config.findings().len(), 1);
        assert_eq!(config.findings()[0].code(), "host_weak_tls_min");
    }

    #[test]
    fn parses_nginx_apache_haproxy_and_systemd_tls_directives() {
        let text = "\
ssl_protocols TLSv1 TLSv1.2;
ssl_ciphers HIGH:RC4:!aNULL;
ssl_prefer_server_ciphers off;
SSLProtocol all -SSLv3 -TLSv1 -TLSv1.1
SSLCipherSuite 3DES
ssl-min-ver TLSv1.1
TLSVerify=no
ssl-default-bind-options force-tlsv10
";
        let config = parse_config_file(&PathBuf::from("gateway.conf"), text).unwrap();
        assert_eq!(config.directives().len(), 8);
        for code in [
            "host_weak_tls_min",
            "host_weak_openssl_cipher",
            "host_no_server_cipher_preference",
            "host_tls_verify_disabled",
            "host_forced_legacy_tls",
        ] {
            assert!(
                config
                    .findings()
                    .iter()
                    .any(|finding| finding.code() == code),
                "missing {code}: {:?}",
                config.findings()
            );
        }
    }

    #[test]
    fn audits_certificate_and_config_files_without_following_symlinks() {
        let root = temp_dir();
        fs::write(
            root.join("chain.pem"),
            include_bytes!("../tests/fixtures/leaf.pem"),
        )
        .unwrap();
        fs::write(root.join("sshd_config"), "Ciphers aes256-gcm@openssh.com\n").unwrap();
        let audit = audit_paths(
            std::slice::from_ref(&root),
            RiskPolicy::default(),
            2026,
            None,
            None,
            &[],
        )
        .unwrap();
        assert_eq!(audit.files_scanned(), 2);
        assert_eq!(audit.certificate_files().len(), 1);
        assert_eq!(audit.configs().len(), 1);
        fs::remove_dir_all(root).unwrap();
    }

    #[test]
    fn skips_large_files_and_counts_them() {
        let root = temp_dir();
        let path = root.join("large.bin");
        let handle = fs::File::create(&path).unwrap();
        handle.set_len(MAX_HOST_FILE_BYTES + 1).unwrap();
        let audit = audit_paths(
            std::slice::from_ref(&root),
            RiskPolicy::default(),
            2026,
            None,
            None,
            &[],
        )
        .unwrap();
        assert_eq!(audit.skipped_large(), 1);
        fs::remove_dir_all(root).unwrap();
    }
}
