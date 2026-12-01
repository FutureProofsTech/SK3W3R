//! Zigbee/IEEE 802.15.4 capture reports.

use std::fmt::Write as _;
use std::path::{Path, PathBuf};

use crate::report::json::{JsonValue, render as render_json};
use crate::sanitize::strip_terminal_controls;
use crate::zigbee_capture::{ZigbeeAudit, ZigbeeFinding};

/// One Zigbee log and its inventory.
#[derive(Debug)]
#[non_exhaustive]
pub struct ZigbeeFileResult {
    path: PathBuf,
    audit: ZigbeeAudit,
}

impl ZigbeeFileResult {
    /// Creates a Zigbee result.
    #[inline]
    #[must_use]
    pub const fn new(path: PathBuf, audit: ZigbeeAudit) -> Self {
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
    pub const fn audit(&self) -> &ZigbeeAudit {
        &self.audit
    }
}

/// Renders Zigbee inventories as terminal text.
#[inline]
#[must_use]
pub fn render_text(results: &[ZigbeeFileResult]) -> String {
    let mut output = String::new();
    for result in results {
        let path = clean(&result.path.display().to_string());
        let audit = result.audit();
        let pans = audit
            .pan_ids()
            .iter()
            .map(|value| format!("0x{value:04x}"))
            .collect::<Vec<_>>()
            .join(",");
        let shorts = audit
            .short_addresses()
            .iter()
            .map(|value| format!("0x{value:04x}"))
            .collect::<Vec<_>>()
            .join(",");
        let _ = writeln!(
            output,
            "{path} lines={} frames={} pan_ids={} short_addresses={} extended_addresses={} broadcasts={} max_payload={} findings={}",
            audit.lines(),
            audit.frames(),
            if pans.is_empty() { "-" } else { &pans },
            if shorts.is_empty() { "-" } else { &shorts },
            audit.extended_addresses().len(),
            audit.broadcasts(),
            audit.max_payload(),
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

/// Renders Zigbee inventories as JSON.
#[inline]
#[must_use]
pub fn render_json_report(results: &[ZigbeeFileResult]) -> String {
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
                ("frames".to_owned(), number(audit.frames())),
                (
                    "pan_ids".to_owned(),
                    JsonValue::Array(
                        audit
                            .pan_ids()
                            .iter()
                            .map(|value| JsonValue::Number(u64::from(*value)))
                            .collect(),
                    ),
                ),
                (
                    "short_addresses".to_owned(),
                    JsonValue::Array(
                        audit
                            .short_addresses()
                            .iter()
                            .map(|value| JsonValue::Number(u64::from(*value)))
                            .collect(),
                    ),
                ),
                (
                    "extended_addresses".to_owned(),
                    JsonValue::Array(
                        audit
                            .extended_addresses()
                            .iter()
                            .map(|value| string(value))
                            .collect(),
                    ),
                ),
                ("broadcasts".to_owned(), number(audit.broadcasts())),
                ("max_payload".to_owned(), number(audit.max_payload())),
                (
                    "findings".to_owned(),
                    JsonValue::Array(audit.findings().iter().map(finding_json).collect()),
                ),
            ])
        })
        .collect();
    render_json(&JsonValue::Array(entries))
}

fn finding_json(finding: &ZigbeeFinding) -> JsonValue {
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

    use super::{ZigbeeFileResult, render_text};
    use crate::zigbee_capture::audit_zigbee_capture;

    #[test]
    fn renders_zigbee_inventory() {
        let audit =
            audit_zigbee_capture(b"PAN: 0x1a2b SRC: 0x1234 DST: 0xffff LEN: 12\n").expect("zigbee");
        let result = ZigbeeFileResult::new("zigbee.log".into(), audit);
        let text = render_text(&[result]);
        assert!(text.contains("frames=1"), "{text}");
        assert!(text.contains("pan_ids=0x1a2b"), "{text}");
        assert!(text.contains("broadcasts=1"), "{text}");
    }
}
