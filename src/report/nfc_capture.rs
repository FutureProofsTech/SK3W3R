//! NFC/APDU capture reports.

use std::fmt::Write as _;
use std::path::{Path, PathBuf};

use crate::nfc_capture::{NfcAudit, NfcFinding};
use crate::report::json::{JsonValue, render as render_json};
use crate::sanitize::strip_terminal_controls;

/// One NFC log and its inventory.
#[derive(Debug)]
#[non_exhaustive]
pub struct NfcFileResult {
    path: PathBuf,
    audit: NfcAudit,
}

impl NfcFileResult {
    /// Creates an NFC result.
    #[inline]
    #[must_use]
    pub const fn new(path: PathBuf, audit: NfcAudit) -> Self {
        Self { path, audit }
    }

    /// Returns the source path.
    #[inline]
    #[must_use]
    pub fn path(&self) -> &Path {
        &self.path
    }

    /// Returns the audit.
    #[inline]
    #[must_use]
    pub const fn audit(&self) -> &NfcAudit {
        &self.audit
    }
}

/// Renders NFC inventories as terminal text.
#[inline]
#[must_use]
pub fn render_text(results: &[NfcFileResult]) -> String {
    let mut output = String::new();
    for result in results {
        let path = clean(&result.path.display().to_string());
        let audit = result.audit();
        let _ = writeln!(
            output,
            "{path} lines={} apdus={} success={} failed={} uids={} aids={} findings={}",
            audit.lines(),
            audit.apdus(),
            audit.successful(),
            audit.failed(),
            audit.uids().join(","),
            audit.aids().join(","),
            audit.findings().len()
        );
        for finding in audit.findings() {
            let _ = writeln!(
                output,
                "  [{}] {}: {}",
                finding.severity().as_str(),
                clean(finding.code()),
                clean(finding.detail())
            );
        }
    }
    output
}

/// Renders NFC inventories as JSON.
#[inline]
#[must_use]
pub fn render_json_report(results: &[NfcFileResult]) -> String {
    let entries = results
        .iter()
        .map(|result| {
            let audit = result.audit();
            JsonValue::Object(vec![
                (
                    "path".to_owned(),
                    string(&result.path.display().to_string()),
                ),
                ("lines".to_owned(), number(audit.lines())),
                ("apdus".to_owned(), number(audit.apdus())),
                ("success".to_owned(), number(audit.successful())),
                ("failed".to_owned(), number(audit.failed())),
                (
                    "uids".to_owned(),
                    JsonValue::Array(audit.uids().iter().map(|value| string(value)).collect()),
                ),
                (
                    "aids".to_owned(),
                    JsonValue::Array(audit.aids().iter().map(|value| string(value)).collect()),
                ),
                (
                    "findings".to_owned(),
                    JsonValue::Array(audit.findings().iter().map(finding_json).collect()),
                ),
            ])
        })
        .collect();
    render_json(&JsonValue::Array(entries))
}

fn finding_json(finding: &NfcFinding) -> JsonValue {
    JsonValue::Object(vec![
        ("code".to_owned(), string(finding.code())),
        ("title".to_owned(), string(finding.title())),
        ("severity".to_owned(), string(finding.severity().as_str())),
        ("detail".to_owned(), string(finding.detail())),
    ])
}

fn number(value: usize) -> JsonValue {
    JsonValue::Number(u64::try_from(value).unwrap_or(u64::MAX))
}

fn clean(value: &str) -> String {
    strip_terminal_controls(value)
}

fn string(value: &str) -> JsonValue {
    JsonValue::String(value.to_owned())
}

#[cfg(test)]
mod tests {
    #![allow(clippy::expect_used, clippy::panic, clippy::unwrap_used)]

    use super::{NfcFileResult, render_text};
    use crate::nfc_capture::audit_nfc_capture;

    #[test]
    fn renders_nfc_inventory() {
        let audit = audit_nfc_capture(b"APDU: 00 A4 04 00\nSW: 9000\n").expect("nfc");
        let result = NfcFileResult::new("nfc.log".into(), audit);
        let text = render_text(&[result]);
        assert!(text.contains("apdus=1"), "{text}");
        assert!(text.contains("success=1"), "{text}");
    }
}
