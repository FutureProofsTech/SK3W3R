//! Serial capture inventory reports.

use std::fmt::Write as _;
use std::path::{Path, PathBuf};

use crate::report::json::{JsonValue, render as render_json};
use crate::sanitize::strip_terminal_controls;
use crate::serial_capture::{SerialAudit, SerialFinding};

/// One serial capture and its inventory.
#[derive(Debug)]
#[non_exhaustive]
pub struct SerialFileResult {
    path: PathBuf,
    audit: SerialAudit,
}

impl SerialFileResult {
    /// Creates a serial result.
    #[inline]
    #[must_use]
    pub const fn new(path: PathBuf, audit: SerialAudit) -> Self {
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
    pub const fn audit(&self) -> &SerialAudit {
        &self.audit
    }
}

/// Renders serial inventories as terminal text.
#[inline]
#[must_use]
pub fn render_text(results: &[SerialFileResult]) -> String {
    let mut output = String::new();
    for result in results {
        let path = clean(&result.path.display().to_string());
        let audit = result.audit();
        let _ = writeln!(
            output,
            "{path} lines={} bytes={} text={} hex={} printable={} non_printable={} longest={} cert_markers={} key_markers={} openpgp_markers={} findings={} warnings={}",
            audit.lines(),
            audit.bytes(),
            audit.text_bytes(),
            audit.hex_bytes(),
            audit.printable(),
            audit.non_printable(),
            audit.longest_line(),
            audit.certificate_markers(),
            audit.private_key_markers(),
            audit.openpgp_markers(),
            audit.findings().len(),
            audit.warnings().len()
        );
        for warning in audit.warnings() {
            let _ = writeln!(output, "  warning: {}", clean(warning));
        }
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

/// Renders serial inventories as JSON.
#[inline]
#[must_use]
pub fn render_json_report(results: &[SerialFileResult]) -> String {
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
                ("bytes".to_owned(), number(audit.bytes())),
                ("text_bytes".to_owned(), number(audit.text_bytes())),
                ("hex_bytes".to_owned(), number(audit.hex_bytes())),
                ("printable".to_owned(), number(audit.printable())),
                ("non_printable".to_owned(), number(audit.non_printable())),
                ("longest_line".to_owned(), number(audit.longest_line())),
                (
                    "certificate_markers".to_owned(),
                    number(audit.certificate_markers()),
                ),
                (
                    "private_key_markers".to_owned(),
                    number(audit.private_key_markers()),
                ),
                (
                    "openpgp_markers".to_owned(),
                    number(audit.openpgp_markers()),
                ),
                (
                    "findings".to_owned(),
                    JsonValue::Array(audit.findings().iter().map(finding_json).collect()),
                ),
                (
                    "warnings".to_owned(),
                    JsonValue::Array(
                        audit
                            .warnings()
                            .iter()
                            .map(|warning| string(warning))
                            .collect(),
                    ),
                ),
            ])
        })
        .collect();

    render_json(&JsonValue::Array(entries))
}

fn finding_json(finding: &SerialFinding) -> JsonValue {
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

    use super::{SerialFileResult, render_json_report, render_text};
    use crate::serial_capture::audit_serial_capture;

    #[test]
    fn renders_serial_inventory() {
        let audit =
            audit_serial_capture(b"0000  30 82 01\n-----BEGIN PRIVATE KEY-----\n").expect("serial");
        let results = vec![SerialFileResult::new("serial.log".into(), audit)];
        let text = render_text(&results);
        assert!(text.starts_with("serial.log lines=2"), "{text}");
        assert!(text.contains("key_markers=1"), "{text}");
        assert!(text.contains("serial_private_key_material"), "{text}");
        let json = render_json_report(&results);
        assert!(json.starts_with("[{\"path\":\"serial.log\""), "{json}");
        assert!(
            json.contains("\"key_markers\":1") || json.contains("\"private_key_markers\":1"),
            "{json}"
        );
    }
}
