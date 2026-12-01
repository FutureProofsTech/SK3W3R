//! Bounded serial-capture text inventory.
//!
//! This adapter counts text/hexdump bytes and recognizes PEM/OpenPGP markers.
//! It never opens a serial port or decodes a device protocol.

use crate::risk::Severity;

/// Maximum serial capture size accepted by the CLI.
pub const MAX_SERIAL_FILE_BYTES: usize = 256 * 1024 * 1024;
/// Maximum lines accepted from one capture.
pub const MAX_SERIAL_LINES: usize = 2_000_000;
/// Maximum length of one retained line.
pub const MAX_SERIAL_LINE_BYTES: usize = 1024 * 1024;

/// Serial capture failure.
#[derive(Debug)]
#[non_exhaustive]
pub enum SerialError {
    /// The capture is not valid text or is empty.
    Invalid,
    /// A size/line cap was exceeded.
    LimitExceeded(&'static str),
}

impl std::fmt::Display for SerialError {
    #[inline]
    fn fmt(&self, formatter: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        match self {
            Self::Invalid => formatter.write_str("invalid serial capture"),
            Self::LimitExceeded(what) => write!(formatter, "{what} limit exceeded"),
        }
    }
}

impl std::error::Error for SerialError {}

/// One serial-specific finding.
#[derive(Debug, Clone, PartialEq, Eq)]
#[non_exhaustive]
pub struct SerialFinding {
    code: &'static str,
    title: &'static str,
    severity: Severity,
    detail: String,
}

impl SerialFinding {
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

/// Parsed serial capture.
#[derive(Debug)]
#[non_exhaustive]
pub struct SerialAudit {
    lines: usize,
    bytes: usize,
    printable: usize,
    non_printable: usize,
    hex_bytes: usize,
    text_bytes: usize,
    longest_line: usize,
    certificate_markers: usize,
    private_key_markers: usize,
    openpgp_markers: usize,
    findings: Vec<SerialFinding>,
    warnings: Vec<String>,
}

impl SerialAudit {
    /// Returns the line count.
    #[inline]
    #[must_use]
    pub const fn lines(&self) -> usize {
        self.lines
    }

    /// Returns the total captured bytes.
    #[inline]
    #[must_use]
    pub const fn bytes(&self) -> usize {
        self.bytes
    }

    /// Returns printable text bytes.
    #[inline]
    #[must_use]
    pub const fn printable(&self) -> usize {
        self.printable
    }

    /// Returns non-printable text bytes.
    #[inline]
    #[must_use]
    pub const fn non_printable(&self) -> usize {
        self.non_printable
    }

    /// Returns bytes decoded from hexdump lines.
    #[inline]
    #[must_use]
    pub const fn hex_bytes(&self) -> usize {
        self.hex_bytes
    }

    /// Returns bytes counted from text lines.
    #[inline]
    #[must_use]
    pub const fn text_bytes(&self) -> usize {
        self.text_bytes
    }

    /// Returns the longest line length.
    #[inline]
    #[must_use]
    pub const fn longest_line(&self) -> usize {
        self.longest_line
    }

    /// Returns certificate BEGIN markers.
    #[inline]
    #[must_use]
    pub const fn certificate_markers(&self) -> usize {
        self.certificate_markers
    }

    /// Returns private-key BEGIN markers.
    #[inline]
    #[must_use]
    pub const fn private_key_markers(&self) -> usize {
        self.private_key_markers
    }

    /// Returns `OpenPGP` BEGIN markers.
    #[inline]
    #[must_use]
    pub const fn openpgp_markers(&self) -> usize {
        self.openpgp_markers
    }

    /// Returns findings.
    #[inline]
    #[must_use]
    pub fn findings(&self) -> &[SerialFinding] {
        &self.findings
    }

    /// Returns non-fatal warnings.
    #[inline]
    #[must_use]
    pub fn warnings(&self) -> &[String] {
        &self.warnings
    }
}

/// Parses a text serial capture.
///
/// Hexdump lines such as `0000  48 45 4c 4c 4f` are counted as hex bytes;
/// other lines are counted as text. PEM/OpenPGP markers are inventoried.
///
/// # Errors
///
/// Returns [`SerialError`] for non-UTF-8 input, an empty capture, or a cap
/// violation.
#[inline]
#[must_use = "the result must be handled"]
pub fn audit_serial_capture(data: &[u8]) -> Result<SerialAudit, SerialError> {
    if data.len() > MAX_SERIAL_FILE_BYTES {
        return Err(SerialError::LimitExceeded("serial capture"));
    }
    let text = std::str::from_utf8(data).map_err(|_error| SerialError::Invalid)?;
    let mut audit = SerialAudit {
        lines: 0,
        bytes: 0,
        printable: 0,
        non_printable: 0,
        hex_bytes: 0,
        text_bytes: 0,
        longest_line: 0,
        certificate_markers: 0,
        private_key_markers: 0,
        openpgp_markers: 0,
        findings: Vec::new(),
        warnings: Vec::new(),
    };
    for (index, raw) in text.lines().enumerate() {
        if index >= MAX_SERIAL_LINES {
            return Err(SerialError::LimitExceeded("serial line"));
        }
        let line = raw.trim_end_matches('\r');
        if line.len() > MAX_SERIAL_LINE_BYTES {
            return Err(SerialError::LimitExceeded("serial line"));
        }
        audit.lines = audit.lines.saturating_add(1);
        audit.bytes = audit.bytes.saturating_add(line.len());
        audit.longest_line = audit.longest_line.max(line.len());
        if let Some(hex) = hexdump_bytes(line) {
            audit.hex_bytes = audit.hex_bytes.saturating_add(hex);
        } else {
            audit.text_bytes = audit.text_bytes.saturating_add(line.len());
            for byte in line.bytes() {
                if byte.is_ascii_graphic() || byte == b' ' || byte == b'\t' {
                    audit.printable = audit.printable.saturating_add(1);
                } else {
                    audit.non_printable = audit.non_printable.saturating_add(1);
                }
            }
        }
        if line.contains("-----BEGIN CERTIFICATE-----") {
            audit.certificate_markers = audit.certificate_markers.saturating_add(1);
        }
        if line.contains("-----BEGIN PRIVATE KEY-----")
            || line.contains("-----BEGIN RSA PRIVATE KEY-----")
            || line.contains("-----BEGIN EC PRIVATE KEY-----")
            || line.contains("-----BEGIN OPENSSH PRIVATE KEY-----")
            || line.contains("-----BEGIN ENCRYPTED PRIVATE KEY-----")
        {
            audit.private_key_markers = audit.private_key_markers.saturating_add(1);
            if !audit
                .findings
                .iter()
                .any(|finding| finding.code == "serial_private_key_material")
            {
                audit.findings.push(finding(
                    "serial_private_key_material",
                    "Private key material in serial capture",
                    Severity::High,
                    format!(
                        "line {} contains a private-key BEGIN marker",
                        index.saturating_add(1)
                    ),
                ));
            }
        }
        if line.contains("-----BEGIN PGP ") {
            audit.openpgp_markers = audit.openpgp_markers.saturating_add(1);
        }
    }
    if audit.lines == 0 {
        return Err(SerialError::Invalid);
    }
    if audit.non_printable > 0 {
        audit.warnings.push(format!(
            "{} non-printable text bytes counted",
            audit.non_printable
        ));
    }
    Ok(audit)
}

fn hexdump_bytes(line: &str) -> Option<usize> {
    let mut tokens = line.split_whitespace();
    let first = tokens.next()?;
    if !first.bytes().all(|byte| byte.is_ascii_hexdigit()) {
        return None;
    }
    let mut count = 0_usize;
    let mut saw_byte = false;
    for token in tokens {
        if token.len() != 2 || !token.bytes().all(|byte| byte.is_ascii_hexdigit()) {
            return None;
        }
        count = count.saturating_add(1);
        saw_byte = true;
    }
    if saw_byte { Some(count) } else { None }
}

fn finding(
    code: &'static str,
    title: &'static str,
    severity: Severity,
    detail: impl Into<String>,
) -> SerialFinding {
    SerialFinding {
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

    use super::{SerialError, audit_serial_capture};

    const SAMPLE: &str = "\
RX: -----BEGIN CERTIFICATE-----
0000  30 82 01 0a 00 01 02 03
-----BEGIN PRIVATE KEY-----
-----BEGIN PGP PUBLIC KEY BLOCK-----
";

    #[test]
    fn inventories_text_hex_and_markers() {
        let audit = audit_serial_capture(SAMPLE.as_bytes()).expect("serial");
        assert_eq!(audit.lines(), 4);
        assert_eq!(audit.certificate_markers(), 1);
        assert_eq!(audit.private_key_markers(), 1);
        assert_eq!(audit.openpgp_markers(), 1);
        assert_eq!(audit.hex_bytes(), 8);
        assert!(
            audit
                .findings()
                .iter()
                .any(|finding| finding.code() == "serial_private_key_material")
        );
    }

    #[test]
    fn rejects_empty_and_non_utf8_captures() {
        assert!(matches!(
            audit_serial_capture(b""),
            Err(SerialError::Invalid)
        ));
        assert!(matches!(
            audit_serial_capture(&[0xff, 0xfe]),
            Err(SerialError::Invalid)
        ));
    }
}
