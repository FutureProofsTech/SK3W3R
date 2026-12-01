//! Bounded PEM block classifier.
//!
//! This mode identifies PEM framing and block labels. It does not parse
//! certificates, keys, or CMS payloads; dedicated modes perform those audits.
//! Private-key bytes are decoded only to measure length and are never reported.

use sk3w3r_core::encoding::base64;

use crate::risk::Severity;

/// Maximum PEM file size accepted by the CLI.
pub const MAX_PEM_FILE_BYTES: usize = 16 * 1024 * 1024;
/// Maximum blocks accepted from one file.
pub const MAX_PEM_BLOCKS: usize = 1_024;
/// Maximum decoded bytes accepted in one block.
pub const MAX_PEM_BLOCK_BYTES: usize = 1024 * 1024;
/// Maximum PEM label bytes accepted.
pub const MAX_PEM_LABEL_BYTES: usize = 128;

/// PEM block classification.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
#[non_exhaustive]
pub enum PemKind {
    /// X.509 certificate.
    Certificate,
    /// OpenSSL trusted certificate with auxiliary data.
    TrustedCertificate,
    /// X.509 certificate revocation list.
    Crl,
    /// PKCS#10 certification request.
    Csr,
    /// `SubjectPublicKeyInfo` public key.
    PublicKey,
    /// PKCS#1 RSA public key.
    RsaPublicKey,
    /// PKCS#8 private key.
    PrivateKey,
    /// PKCS#8 encrypted private key.
    EncryptedPrivateKey,
    /// PKCS#1 RSA private key.
    RsaPrivateKey,
    /// SEC1 EC private key.
    EcPrivateKey,
    /// DSA private key.
    DsaPrivateKey,
    /// OpenSSH private key.
    OpenSshPrivateKey,
    /// PKCS#7/CMS signed data.
    Pkcs7,
    /// X.509 attribute certificate.
    AttributeCertificate,
    /// `OpenPGP` public-key block.
    OpenPgpPublic,
    /// `OpenPGP` private-key block.
    OpenPgpPrivate,
    /// Cryptographic parameters.
    Parameters,
    /// Unrecognized PEM label.
    Other,
}

impl PemKind {
    /// Returns the stable name.
    #[inline]
    #[must_use]
    pub const fn as_str(self) -> &'static str {
        match self {
            Self::Certificate => "certificate",
            Self::TrustedCertificate => "trusted-certificate",
            Self::Crl => "crl",
            Self::Csr => "csr",
            Self::PublicKey => "public-key",
            Self::RsaPublicKey => "rsa-public-key",
            Self::PrivateKey => "private-key",
            Self::EncryptedPrivateKey => "encrypted-private-key",
            Self::RsaPrivateKey => "rsa-private-key",
            Self::EcPrivateKey => "ec-private-key",
            Self::DsaPrivateKey => "dsa-private-key",
            Self::OpenSshPrivateKey => "openssh-private-key",
            Self::Pkcs7 => "pkcs7",
            Self::AttributeCertificate => "attribute-certificate",
            Self::OpenPgpPublic => "openpgp-public-key",
            Self::OpenPgpPrivate => "openpgp-private-key",
            Self::Parameters => "parameters",
            Self::Other => "other",
        }
    }

    /// Returns `true` for unencrypted private-key blocks.
    #[inline]
    #[must_use]
    pub const fn is_private_key(self) -> bool {
        matches!(
            self,
            Self::PrivateKey
                | Self::RsaPrivateKey
                | Self::EcPrivateKey
                | Self::DsaPrivateKey
                | Self::OpenSshPrivateKey
                | Self::OpenPgpPrivate
        )
    }

    /// Returns `true` for encrypted private-key blocks.
    #[inline]
    #[must_use]
    pub const fn is_encrypted_private_key(self) -> bool {
        matches!(self, Self::EncryptedPrivateKey)
    }
}

/// One PEM classification finding.
#[derive(Debug, Clone, PartialEq, Eq)]
#[non_exhaustive]
pub struct PemFinding {
    code: &'static str,
    title: &'static str,
    severity: Severity,
    detail: String,
}

impl PemFinding {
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

/// One classified PEM block.
#[derive(Debug)]
#[non_exhaustive]
pub struct PemBlock {
    label: String,
    kind: PemKind,
    line: usize,
    der_len: usize,
    encrypted: bool,
    findings: Vec<PemFinding>,
}

impl PemBlock {
    /// Returns the original label.
    #[inline]
    #[must_use]
    pub fn label(&self) -> &str {
        &self.label
    }

    /// Returns the classification.
    #[inline]
    #[must_use]
    pub const fn kind(&self) -> PemKind {
        self.kind
    }

    /// Returns the 1-based line number of the BEGIN marker.
    #[inline]
    #[must_use]
    pub const fn line(&self) -> usize {
        self.line
    }

    /// Returns the decoded DER or binary length.
    #[inline]
    #[must_use]
    pub const fn der_len(&self) -> usize {
        self.der_len
    }

    /// Returns `true` when the block declares legacy encryption headers.
    #[inline]
    #[must_use]
    pub const fn encrypted(&self) -> bool {
        self.encrypted
    }

    /// Returns block findings.
    #[inline]
    #[must_use]
    pub fn findings(&self) -> &[PemFinding] {
        &self.findings
    }
}

/// Result of one PEM file classification.
#[derive(Debug)]
#[non_exhaustive]
pub struct PemAudit {
    blocks: Vec<PemBlock>,
    warnings: Vec<String>,
}

impl PemAudit {
    /// Returns classified blocks.
    #[inline]
    #[must_use]
    pub fn blocks(&self) -> &[PemBlock] {
        &self.blocks
    }

    /// Returns non-fatal warnings.
    #[inline]
    #[must_use]
    pub fn warnings(&self) -> &[String] {
        &self.warnings
    }
}

/// Classifies every PEM block in a file.
///
/// # Errors
///
/// Returns [`PemError`] for non-UTF-8 input, malformed BEGIN/END framing,
/// invalid base64, no blocks, or a cap violation.
#[inline]
#[must_use = "the result must be handled"]
pub fn audit_pem(data: &[u8]) -> Result<PemAudit, PemError> {
    if data.len() > MAX_PEM_FILE_BYTES {
        return Err(PemError::LimitExceeded("PEM file"));
    }
    let text = std::str::from_utf8(data).map_err(|_error| PemError::Invalid)?;
    let mut blocks = Vec::new();
    let mut warnings = Vec::new();
    let lines: Vec<&str> = text.lines().collect();
    let mut index = 0_usize;
    while index < lines.len() {
        let line = lines.get(index).copied().unwrap_or("").trim();
        let Some(label) = begin_label(line) else {
            index = index.saturating_add(1);
            continue;
        };
        if blocks.len() >= MAX_PEM_BLOCKS {
            return Err(PemError::LimitExceeded("PEM block"));
        }
        let begin = index;
        let mut encrypted = false;
        let mut body = String::new();
        index = index.saturating_add(1);
        let mut ended = false;
        while let Some(raw) = lines.get(index) {
            let line = raw.trim();
            if line == format!("-----END {label}-----") {
                ended = true;
                index = index.saturating_add(1);
                break;
            }
            if line.starts_with("Proc-Type:") || line.starts_with("DEK-Info:") {
                encrypted = true;
                index = index.saturating_add(1);
                continue;
            }
            if line.contains(':') {
                push_warning(
                    &mut warnings,
                    format!("line {}: unknown header skipped", index.saturating_add(1)),
                );
                index = index.saturating_add(1);
                continue;
            }
            let next = body
                .len()
                .checked_add(line.len())
                .and_then(|value| value.checked_add(1))
                .ok_or(PemError::LimitExceeded("PEM body"))?;
            if next > MAX_PEM_BLOCK_BYTES.saturating_mul(2) {
                return Err(PemError::LimitExceeded("PEM body"));
            }
            body.push_str(line);
            body.push('\n');
            index = index.saturating_add(1);
        }
        if !ended {
            return Err(PemError::Invalid);
        }
        let der = decode_body(&body)?;
        let kind = classify(&label);
        let mut findings = Vec::new();
        if kind.is_private_key() && !encrypted {
            findings.push(finding(
                "pem_private_key",
                "Unencrypted private key in PEM",
                Severity::Medium,
                "the block contains an unencrypted private key; bytes are not reported",
            ));
        }
        if kind.is_encrypted_private_key() || (encrypted && kind.is_private_key()) {
            findings.push(finding(
                "pem_encrypted_private_key",
                "Encrypted private key in PEM",
                Severity::Info,
                "the block declares an encrypted private-key container",
            ));
        }
        if kind == PemKind::Other {
            findings.push(finding(
                "pem_unknown_label",
                "Unknown PEM block label",
                Severity::Low,
                format!("unrecognized PEM label: {label}"),
            ));
        }
        blocks.push(PemBlock {
            label,
            kind,
            line: begin.saturating_add(1),
            der_len: der.len(),
            encrypted: encrypted || kind.is_encrypted_private_key(),
            findings,
        });
    }
    if blocks.is_empty() {
        return Err(PemError::Invalid);
    }
    Ok(PemAudit { blocks, warnings })
}

fn begin_label(line: &str) -> Option<String> {
    let rest = line.strip_prefix("-----BEGIN ")?;
    let label = rest.strip_suffix("-----")?;
    if label.is_empty()
        || label.len() > MAX_PEM_LABEL_BYTES
        || label.contains("-----")
        || label
            .chars()
            .any(|character| character == '\r' || character == '\n')
    {
        return None;
    }
    Some(label.to_owned())
}

fn decode_body(body: &str) -> Result<Vec<u8>, PemError> {
    let capacity = body
        .len()
        .checked_mul(3)
        .and_then(|value| value.checked_div(4))
        .and_then(|value| value.checked_add(3))
        .ok_or(PemError::LimitExceeded("PEM body"))?;
    if capacity > MAX_PEM_BLOCK_BYTES {
        return Err(PemError::LimitExceeded("PEM block"));
    }
    let mut output = vec![0_u8; capacity];
    let written =
        base64::decode_into(body.as_bytes(), &mut output).map_err(|_error| PemError::Invalid)?;
    if written > MAX_PEM_BLOCK_BYTES {
        return Err(PemError::LimitExceeded("PEM block"));
    }
    output.truncate(written);
    Ok(output)
}

fn classify(label: &str) -> PemKind {
    match label {
        "CERTIFICATE" => PemKind::Certificate,
        "TRUSTED CERTIFICATE" => PemKind::TrustedCertificate,
        "X509 CRL" => PemKind::Crl,
        "CERTIFICATE REQUEST" | "NEW CERTIFICATE REQUEST" => PemKind::Csr,
        "PUBLIC KEY" => PemKind::PublicKey,
        "RSA PUBLIC KEY" => PemKind::RsaPublicKey,
        "PRIVATE KEY" => PemKind::PrivateKey,
        "ENCRYPTED PRIVATE KEY" => PemKind::EncryptedPrivateKey,
        "RSA PRIVATE KEY" => PemKind::RsaPrivateKey,
        "EC PRIVATE KEY" => PemKind::EcPrivateKey,
        "DSA PRIVATE KEY" => PemKind::DsaPrivateKey,
        "OPENSSH PRIVATE KEY" => PemKind::OpenSshPrivateKey,
        "PKCS7" | "CMS" => PemKind::Pkcs7,
        "ATTRIBUTE CERTIFICATE" => PemKind::AttributeCertificate,
        "OPENPGP PUBLIC KEY BLOCK" => PemKind::OpenPgpPublic,
        "OPENPGP PRIVATE KEY BLOCK" => PemKind::OpenPgpPrivate,
        "DH PARAMETERS" | "EC PARAMETERS" | "DSA PARAMETERS" => PemKind::Parameters,
        _ => PemKind::Other,
    }
}

fn finding(
    code: &'static str,
    title: &'static str,
    severity: Severity,
    detail: impl Into<String>,
) -> PemFinding {
    PemFinding {
        code,
        title,
        severity,
        detail: detail.into(),
    }
}

fn push_warning(warnings: &mut Vec<String>, warning: String) {
    if warnings.len() < 64 {
        warnings.push(warning);
    }
}

/// PEM classification failure.
#[derive(Debug)]
#[non_exhaustive]
pub enum PemError {
    /// The PEM framing or base64 body is invalid.
    Invalid,
    /// A size, block, or label cap was exceeded.
    LimitExceeded(&'static str),
}

impl std::fmt::Display for PemError {
    #[inline]
    fn fmt(&self, formatter: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        match self {
            Self::Invalid => formatter.write_str("invalid PEM framing"),
            Self::LimitExceeded(what) => write!(formatter, "{what} limit exceeded"),
        }
    }
}

impl std::error::Error for PemError {}

#[cfg(test)]
mod tests {
    #![allow(
        clippy::arithmetic_side_effects,
        clippy::expect_used,
        clippy::indexing_slicing,
        clippy::panic,
        clippy::unwrap_used
    )]

    use super::{PemError, PemKind, audit_pem};

    fn block(label: &str, bytes: &[u8]) -> String {
        let mut encoded = vec![0_u8; bytes.len().saturating_mul(2).saturating_add(8)];
        let written =
            sk3w3r_core::encoding::base64::encode_into(bytes, &mut encoded).expect("base64");
        encoded.truncate(written);
        format!(
            "-----BEGIN {label}-----\n{}\n-----END {label}-----\n",
            String::from_utf8(encoded).expect("utf8")
        )
    }

    #[test]
    fn classifies_known_and_unknown_blocks() {
        let mut data = block("CERTIFICATE", &[1, 2, 3]);
        data.push_str(&block("PRIVATE KEY", &[4, 5, 6]));
        data.push_str(&block("SOMETHING ELSE", &[7]));
        let audit = audit_pem(data.as_bytes()).expect("pem");
        assert_eq!(audit.blocks().len(), 3);
        assert_eq!(audit.blocks()[0].kind(), PemKind::Certificate);
        assert_eq!(audit.blocks()[1].kind(), PemKind::PrivateKey);
        assert_eq!(audit.blocks()[1].findings()[0].code(), "pem_private_key");
        assert_eq!(audit.blocks()[2].kind(), PemKind::Other);
        assert_eq!(audit.blocks()[2].findings()[0].code(), "pem_unknown_label");
    }

    #[test]
    fn handles_legacy_encryption_headers() {
        let mut data = block("RSA PRIVATE KEY", &[9, 9, 9]);
        data = data.replace(
            "-----BEGIN RSA PRIVATE KEY-----\n",
            "-----BEGIN RSA PRIVATE KEY-----\nProc-Type: 4,ENCRYPTED\nDEK-Info: AES-256-CBC,00112233445566778899AABBCCDDEEFF\n\n",
        );
        let audit = audit_pem(data.as_bytes()).expect("pem");
        assert!(audit.blocks()[0].encrypted());
        assert!(
            audit.blocks()[0]
                .findings()
                .iter()
                .any(|finding| finding.code() == "pem_encrypted_private_key")
        );
    }

    #[test]
    fn rejects_malformed_and_empty_files() {
        assert!(matches!(audit_pem(b"not pem"), Err(PemError::Invalid)));
        assert!(matches!(
            audit_pem(b"-----BEGIN CERTIFICATE-----\nAAAA\n"),
            Err(PemError::Invalid)
        ));
        assert!(
            audit_pem(b"-----BEGIN CERTIFICATE-----\n!!!!\n-----END CERTIFICATE-----\n").is_err()
        );
    }
}
