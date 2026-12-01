//! Bounded NFC/APDU text-log inventory.
//!
//! This adapter reads text APDU traces. It never opens an NFC reader or
//! interprets card applications.

use crate::risk::Severity;

/// Maximum NFC log size.
pub const MAX_NFC_FILE_BYTES: usize = 256 * 1024 * 1024;
/// Maximum lines.
pub const MAX_NFC_LINES: usize = 2_000_000;
/// Maximum UIDs/AIDs retained.
pub const MAX_NFC_IDENTIFIERS: usize = 1_024;

/// NFC log failure.
#[derive(Debug)]
#[non_exhaustive]
pub enum NfcError {
    /// The log is not UTF-8 or has no recognized records.
    Invalid,
    /// A cap was exceeded.
    LimitExceeded(&'static str),
}

impl std::fmt::Display for NfcError {
    #[inline]
    fn fmt(&self, formatter: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        match self {
            Self::Invalid => formatter.write_str("invalid NFC capture"),
            Self::LimitExceeded(what) => write!(formatter, "{what} limit exceeded"),
        }
    }
}

impl std::error::Error for NfcError {}

/// One NFC-specific finding.
#[derive(Debug, Clone, PartialEq, Eq)]
#[non_exhaustive]
pub struct NfcFinding {
    code: &'static str,
    title: &'static str,
    severity: Severity,
    detail: String,
}

impl NfcFinding {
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

/// Parsed NFC trace.
#[derive(Debug)]
#[non_exhaustive]
pub struct NfcAudit {
    lines: usize,
    apdus: usize,
    successful: usize,
    failed: usize,
    uids: Vec<String>,
    aids: Vec<String>,
    findings: Vec<NfcFinding>,
}

impl NfcAudit {
    /// Returns line count.
    #[inline]
    #[must_use]
    pub const fn lines(&self) -> usize {
        self.lines
    }

    /// Returns APDU count.
    #[inline]
    #[must_use]
    pub const fn apdus(&self) -> usize {
        self.apdus
    }

    /// Returns successful status words.
    #[inline]
    #[must_use]
    pub const fn successful(&self) -> usize {
        self.successful
    }

    /// Returns failed status words.
    #[inline]
    #[must_use]
    pub const fn failed(&self) -> usize {
        self.failed
    }

    /// Returns unique UIDs.
    #[inline]
    #[must_use]
    pub fn uids(&self) -> &[String] {
        &self.uids
    }

    /// Returns unique AIDs.
    #[inline]
    #[must_use]
    pub fn aids(&self) -> &[String] {
        &self.aids
    }

    /// Returns findings.
    #[inline]
    #[must_use]
    pub fn findings(&self) -> &[NfcFinding] {
        &self.findings
    }
}

/// Parses a text NFC/APDU log.
///
/// # Errors
///
/// Returns [`NfcError`] for non-UTF-8 input, no recognized records, or a cap
/// violation.
#[inline]
#[must_use = "the result must be handled"]
pub fn audit_nfc_capture(data: &[u8]) -> Result<NfcAudit, NfcError> {
    if data.len() > MAX_NFC_FILE_BYTES {
        return Err(NfcError::LimitExceeded("NFC capture"));
    }
    let text = std::str::from_utf8(data).map_err(|_error| NfcError::Invalid)?;
    let mut audit = NfcAudit {
        lines: 0,
        apdus: 0,
        successful: 0,
        failed: 0,
        uids: Vec::new(),
        aids: Vec::new(),
        findings: Vec::new(),
    };
    let mut recognized = 0_usize;
    for (index, raw) in text.lines().enumerate() {
        if index >= MAX_NFC_LINES {
            return Err(NfcError::LimitExceeded("NFC line"));
        }
        let line = raw.trim();
        if line.is_empty() || line.starts_with('#') || line.starts_with("//") {
            continue;
        }
        audit.lines = audit.lines.saturating_add(1);
        let lower = line.to_ascii_lowercase();
        if lower.contains("apdu")
            || lower.starts_with("tx:")
            || lower.starts_with("rx:")
            || lower.starts_with("-->")
            || lower.starts_with("<--")
        {
            audit.apdus = audit.apdus.saturating_add(1);
            recognized = recognized.saturating_add(1);
        }
        if lower.contains("sw")
            || lower.contains("status")
            || lower.contains("9000")
            || lower.contains("6a")
            || lower.contains("6d")
        {
            if lower.contains("9000") || lower.contains("90 00") {
                audit.successful = audit.successful.saturating_add(1);
            } else if has_status_word(&lower) {
                audit.failed = audit.failed.saturating_add(1);
            }
            recognized = recognized.saturating_add(1);
        }
        if let Some(value) = identifier(line, "uid") {
            push_identifier(&mut audit.uids, value)?;
            recognized = recognized.saturating_add(1);
        }
        if let Some(value) = identifier(line, "aid") {
            push_identifier(&mut audit.aids, value)?;
            recognized = recognized.saturating_add(1);
        }
    }
    if recognized == 0 {
        return Err(NfcError::Invalid);
    }
    if audit.failed > 0 {
        audit.findings.push(finding(
            "nfc_status_failure",
            "NFC status-word failures observed",
            Severity::Low,
            format!("{} APDU status word(s) were not 9000", audit.failed),
        ));
    }
    Ok(audit)
}

fn has_status_word(lower: &str) -> bool {
    lower
        .split_whitespace()
        .any(|token| token.len() == 4 && token.bytes().all(|byte| byte.is_ascii_hexdigit()))
}

fn identifier(line: &str, key: &str) -> Option<String> {
    let lower = line.to_ascii_lowercase();
    let index = lower.find(key)?;
    let tail = line.get(index.saturating_add(key.len())..)?;
    let digits: String = tail.chars().filter(char::is_ascii_hexdigit).collect();
    if digits.len() < 4 || digits.len() & 1 != 0 {
        return None;
    }
    Some(digits.to_ascii_uppercase())
}

fn push_identifier(values: &mut Vec<String>, value: String) -> Result<(), NfcError> {
    if !values.iter().any(|existing| existing == &value) {
        if values.len() >= MAX_NFC_IDENTIFIERS {
            return Err(NfcError::LimitExceeded("NFC identifier"));
        }
        values.push(value);
    }
    Ok(())
}

const fn finding(
    code: &'static str,
    title: &'static str,
    severity: Severity,
    detail: String,
) -> NfcFinding {
    NfcFinding {
        code,
        title,
        severity,
        detail,
    }
}

#[cfg(test)]
mod tests {
    #![allow(clippy::expect_used, clippy::panic, clippy::unwrap_used)]

    use super::{NfcError, audit_nfc_capture};

    const SAMPLE: &str = "\
APDU: 00 A4 04 00 07 A0 00 00 03 08 00 00
SW: 9000
UID: 04 12 34 56 78 9A 80
AID: A0 00 00 03 08 00 00
APDU: 00 84 00 00 08
SW: 6A82
";

    #[test]
    fn inventories_apdus_status_and_identifiers() {
        let audit = audit_nfc_capture(SAMPLE.as_bytes()).expect("nfc");
        assert_eq!(audit.apdus(), 2);
        assert_eq!(audit.successful(), 1);
        assert_eq!(audit.failed(), 1);
        assert_eq!(audit.uids().len(), 1);
        assert_eq!(audit.aids().len(), 1);
        assert_eq!(
            audit.findings().first().map(super::NfcFinding::code),
            Some("nfc_status_failure")
        );
    }

    #[test]
    fn rejects_empty_logs() {
        assert!(matches!(audit_nfc_capture(b""), Err(NfcError::Invalid)));
        assert!(matches!(
            audit_nfc_capture(b"nothing"),
            Err(NfcError::Invalid)
        ));
    }
}
