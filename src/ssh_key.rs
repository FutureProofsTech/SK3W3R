//! Offline OpenSSH public-key and certificate inventory.

use sk3w3r_core::bytes::Reader;
use sk3w3r_core::crypto::sha256::sha256;
use sk3w3r_core::encoding::base64;
use sk3w3r_core::error::Error as CoreError;

use crate::risk::Severity;

/// Maximum SSH key file size accepted by the CLI.
pub const MAX_SSH_KEY_FILE_BYTES: u64 = 16 * 1024 * 1024;
/// Maximum keys accepted from one file.
pub const MAX_SSH_KEYS_PER_FILE: usize = 4_096;
/// Maximum decoded key blob size.
pub const MAX_SSH_KEY_BLOB_BYTES: usize = 65_536;
/// Maximum retained comment bytes.
pub const MAX_SSH_COMMENT_BYTES: usize = 512;

/// SSH key audit failure.
#[derive(Debug)]
#[non_exhaustive]
pub enum SshKeyError {
    /// Core reader error.
    Core(CoreError),
    /// The key format is malformed.
    InvalidKey,
    /// A retention cap was exceeded.
    LimitExceeded(&'static str),
}

impl std::fmt::Display for SshKeyError {
    #[inline]
    fn fmt(&self, formatter: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        match self {
            Self::Core(error) => write!(formatter, "SSH key error: {error}"),
            Self::InvalidKey => formatter.write_str("invalid OpenSSH public key"),
            Self::LimitExceeded(what) => write!(formatter, "{what} limit exceeded"),
        }
    }
}

impl std::error::Error for SshKeyError {
    #[inline]
    fn source(&self) -> Option<&(dyn std::error::Error + 'static)> {
        match self {
            Self::Core(error) => Some(error),
            _ => None,
        }
    }
}

impl From<CoreError> for SshKeyError {
    #[inline]
    fn from(error: CoreError) -> Self {
        Self::Core(error)
    }
}

/// One SSH key finding.
#[derive(Debug, Clone, PartialEq, Eq)]
#[non_exhaustive]
pub struct SshKeyFinding {
    code: &'static str,
    title: &'static str,
    severity: Severity,
    detail: String,
}

impl SshKeyFinding {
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

/// One audited OpenSSH public key.
#[derive(Debug)]
#[non_exhaustive]
pub struct SshPublicKeyEntry {
    key_type: String,
    key_algorithm: String,
    key_bits: Option<usize>,
    curve: Option<String>,
    comment: Option<String>,
    fingerprint: String,
    certificate: bool,
    findings: Vec<SshKeyFinding>,
}

impl SshPublicKeyEntry {
    /// Returns the declared key type.
    #[inline]
    #[must_use]
    pub fn key_type(&self) -> &str {
        &self.key_type
    }

    /// Returns the underlying key algorithm.
    #[inline]
    #[must_use]
    pub fn key_algorithm(&self) -> &str {
        &self.key_algorithm
    }

    /// Returns the key size in bits.
    #[inline]
    #[must_use]
    pub const fn key_bits(&self) -> Option<usize> {
        self.key_bits
    }

    /// Returns the named curve.
    #[inline]
    #[must_use]
    pub fn curve(&self) -> Option<&str> {
        self.curve.as_deref()
    }

    /// Returns the key comment.
    #[inline]
    #[must_use]
    pub fn comment(&self) -> Option<&str> {
        self.comment.as_deref()
    }

    /// Returns the OpenSSH SHA-256 fingerprint.
    #[inline]
    #[must_use]
    pub fn fingerprint(&self) -> &str {
        &self.fingerprint
    }

    /// Returns `true` for an OpenSSH certificate.
    #[inline]
    #[must_use]
    pub const fn certificate(&self) -> bool {
        self.certificate
    }

    /// Returns key findings.
    #[inline]
    #[must_use]
    pub fn findings(&self) -> &[SshKeyFinding] {
        &self.findings
    }
}

/// Parsed SSH key file.
#[derive(Debug)]
#[non_exhaustive]
pub struct SshKeyFile {
    keys: Vec<SshPublicKeyEntry>,
    warnings: Vec<String>,
}

impl SshKeyFile {
    /// Returns audited keys.
    #[inline]
    #[must_use]
    pub fn keys(&self) -> &[SshPublicKeyEntry] {
        &self.keys
    }

    /// Returns non-fatal line warnings.
    #[inline]
    #[must_use]
    pub fn warnings(&self) -> &[String] {
        &self.warnings
    }
}

/// Parses and audits one OpenSSH public-key file.
///
/// # Errors
///
/// Returns [`SshKeyError`] for a cap violation. Invalid lines become bounded
/// warnings.
#[inline]
#[must_use = "the result must be handled"]
pub fn audit_ssh_key_file(data: &[u8]) -> Result<SshKeyFile, SshKeyError> {
    if data.len() > usize::try_from(MAX_SSH_KEY_FILE_BYTES).unwrap_or(usize::MAX) {
        return Err(SshKeyError::LimitExceeded("SSH key file"));
    }
    let text = std::str::from_utf8(data).map_err(|_error| SshKeyError::InvalidKey)?;
    let mut keys = Vec::new();
    let mut warnings = Vec::new();
    for (index, raw) in text.lines().enumerate() {
        let line = raw.trim();
        if line.is_empty() || line.starts_with('#') {
            continue;
        }
        if line.len() > MAX_SSH_KEY_BLOB_BYTES.saturating_add(MAX_SSH_COMMENT_BYTES) {
            warnings.push(format!(
                "line {} was skipped: key line too large",
                index.checked_add(1).unwrap_or(index)
            ));
            continue;
        }
        match audit_line(line) {
            Ok(key) => {
                keys.push(key);
                if keys.len() > MAX_SSH_KEYS_PER_FILE {
                    return Err(SshKeyError::LimitExceeded("SSH key count"));
                }
            }
            Err(error) => warnings.push(format!(
                "line {} was skipped: {error}",
                index.checked_add(1).unwrap_or(index)
            )),
        }
    }
    Ok(SshKeyFile { keys, warnings })
}

fn audit_line(line: &str) -> Result<SshPublicKeyEntry, SshKeyError> {
    let mut fields = line.split_whitespace();
    let key_type = fields.next().ok_or(SshKeyError::InvalidKey)?;
    let encoded = fields.next().ok_or(SshKeyError::InvalidKey)?;
    let comment = fields.next().map(|comment| {
        comment
            .chars()
            .take(MAX_SSH_COMMENT_BYTES)
            .collect::<String>()
    });
    let capacity = encoded
        .len()
        .checked_mul(3)
        .and_then(|value| value.checked_div(4))
        .and_then(|value| value.checked_add(3))
        .ok_or(SshKeyError::LimitExceeded("SSH key blob"))?;
    if capacity > MAX_SSH_KEY_BLOB_BYTES {
        return Err(SshKeyError::LimitExceeded("SSH key blob"));
    }
    let mut blob = vec![0_u8; capacity];
    let length = base64::decode_into(encoded.as_bytes(), &mut blob)
        .map_err(|_error| SshKeyError::InvalidKey)?;
    blob.truncate(length);
    if blob.is_empty() {
        return Err(SshKeyError::InvalidKey);
    }
    let fingerprint = fingerprint(&blob)?;
    let certificate = key_type.contains("-cert-v01@openssh.com");
    let algorithm = key_type
        .strip_suffix("-cert-v01@openssh.com")
        .unwrap_or(key_type);
    let parsed = parse_key_blob(&blob, certificate)?;
    if parsed.key_type != key_type {
        return Err(SshKeyError::InvalidKey);
    }
    let mut findings = Vec::new();
    if algorithm == "ssh-dss" {
        add_finding(
            &mut findings,
            "ssh_dsa_key",
            "DSA SSH key",
            Severity::Critical,
            "DSA keys are deprecated and disabled by modern OpenSSH".to_owned(),
        );
    }
    if let Some(bits) = parsed.key_bits {
        if algorithm == "ssh-rsa" && bits < 2_048 {
            add_finding(
                &mut findings,
                "ssh_small_rsa_key",
                "Small RSA SSH key",
                Severity::High,
                format!("{bits}-bit RSA key"),
            );
        }
    }
    if certificate {
        add_finding(
            &mut findings,
            "ssh_certificate_key",
            "OpenSSH certificate public key",
            Severity::Info,
            "certificate metadata is inventoried; CA signature and principal checks are not performed in this mode"
                .to_owned(),
        );
    }
    Ok(SshPublicKeyEntry {
        key_type: key_type.to_owned(),
        key_algorithm: algorithm.to_owned(),
        key_bits: parsed.key_bits,
        curve: parsed.curve,
        comment,
        fingerprint,
        certificate,
        findings,
    })
}

struct ParsedKey {
    key_type: String,
    key_bits: Option<usize>,
    curve: Option<String>,
}

fn parse_key_blob(blob: &[u8], certificate: bool) -> Result<ParsedKey, SshKeyError> {
    let mut reader = Reader::new(blob);
    let key_type = read_string(&mut reader)?;
    let key_type = std::str::from_utf8(key_type).map_err(|_| SshKeyError::InvalidKey)?;
    if certificate {
        read_string(&mut reader)?;
    }
    let lower = key_type.to_ascii_lowercase();
    if lower.starts_with("ssh-rsa") {
        read_string(&mut reader)?;
        let modulus = read_string(&mut reader)?;
        return Ok(ParsedKey {
            key_type: key_type.to_owned(),
            key_bits: mpint_bits(modulus),
            curve: None,
        });
    }
    if lower.starts_with("ssh-ed25519") || lower.starts_with("sk-ssh-ed25519") {
        let key = read_string(&mut reader)?;
        if key.len() != 32 {
            return Err(SshKeyError::InvalidKey);
        }
        if lower.starts_with("sk-ssh-ed25519") {
            read_string(&mut reader)?;
        }
        return Ok(ParsedKey {
            key_type: key_type.to_owned(),
            key_bits: Some(256),
            curve: Some("Ed25519".to_owned()),
        });
    }
    if lower.starts_with("ecdsa-sha2-") || lower.starts_with("sk-ecdsa-sha2-") {
        let curve = read_string(&mut reader)?;
        let curve = std::str::from_utf8(curve).map_err(|_| SshKeyError::InvalidKey)?;
        read_string(&mut reader)?;
        if lower.starts_with("sk-ecdsa-sha2-") {
            read_string(&mut reader)?;
        }
        return Ok(ParsedKey {
            key_type: key_type.to_owned(),
            key_bits: match curve {
                "nistp256" => Some(256),
                "nistp384" => Some(384),
                "nistp521" => Some(521),
                _ => None,
            },
            curve: Some(curve.to_owned()),
        });
    }
    if lower.starts_with("ssh-dss") {
        let p = read_string(&mut reader)?;
        read_string(&mut reader)?;
        read_string(&mut reader)?;
        read_string(&mut reader)?;
        return Ok(ParsedKey {
            key_type: key_type.to_owned(),
            key_bits: mpint_bits(p),
            curve: None,
        });
    }
    Ok(ParsedKey {
        key_type: key_type.to_owned(),
        key_bits: None,
        curve: None,
    })
}

fn read_string<'a>(reader: &mut Reader<'a>) -> Result<&'a [u8], SshKeyError> {
    let length = usize::try_from(reader.read_u32_be()?)
        .map_err(|_error| SshKeyError::LimitExceeded("SSH string"))?;
    if length > MAX_SSH_KEY_BLOB_BYTES {
        return Err(SshKeyError::LimitExceeded("SSH string"));
    }
    reader.read_bytes(length).map_err(SshKeyError::Core)
}

fn mpint_bits(bytes: &[u8]) -> Option<usize> {
    let bytes = match bytes.first() {
        Some(0) => bytes.get(1..)?,
        Some(_) => bytes,
        None => return None,
    };
    let first = *bytes.first()?;
    let full = bytes.len().checked_mul(8)?;
    let leading = usize::try_from(first.leading_zeros()).ok()?;
    full.checked_sub(leading)
}

fn fingerprint(blob: &[u8]) -> Result<String, SshKeyError> {
    let digest = sha256(blob);
    let mut encoded = [0_u8; 64];
    let length =
        base64::encode_into(&digest, &mut encoded).map_err(|_error| SshKeyError::InvalidKey)?;
    let encoded = std::str::from_utf8(encoded.get(..length).ok_or(SshKeyError::InvalidKey)?)
        .map_err(|_| SshKeyError::InvalidKey)?;
    Ok(format!("SHA256:{}", encoded.trim_end_matches('=')))
}

fn add_finding(
    findings: &mut Vec<SshKeyFinding>,
    code: &'static str,
    title: &'static str,
    severity: Severity,
    detail: String,
) {
    if findings.iter().any(|finding| finding.code == code) {
        return;
    }
    findings.push(SshKeyFinding {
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

    use super::audit_ssh_key_file;

    #[test]
    fn audits_ed25519_key_and_certificate() {
        let file =
            audit_ssh_key_file(include_bytes!("../tests/fixtures/ssh_ca.pub")).expect("ssh key");
        assert_eq!(file.keys().len(), 1);
        assert_eq!(file.keys()[0].key_algorithm(), "ssh-ed25519");
        assert_eq!(file.keys()[0].key_bits(), Some(256));
        assert!(file.keys()[0].fingerprint().starts_with("SHA256:"));
        assert!(!file.keys()[0].certificate());

        let cert = audit_ssh_key_file(include_bytes!("../tests/fixtures/ssh_host_cert.pub"))
            .expect("ssh cert");
        assert_eq!(cert.keys().len(), 1);
        assert!(cert.keys()[0].certificate());
        assert_eq!(cert.keys()[0].key_bits(), Some(256));
    }

    #[test]
    fn rejects_malformed_lines_as_warnings() {
        let file = audit_ssh_key_file(b"ssh-rsa not-base64\n").expect("file");
        assert!(file.keys().is_empty());
        assert_eq!(file.warnings().len(), 1);
    }
}
