//! BLE/HCI capture reports.

use std::fmt::Write as _;
use std::path::{Path, PathBuf};

use crate::ble_capture::{BleAudit, BleFinding};
use crate::report::json::{JsonValue, render as render_json};
use crate::sanitize::strip_terminal_controls;

/// One BLE log and its inventory.
#[derive(Debug)]
#[non_exhaustive]
pub struct BleFileResult {
    path: PathBuf,
    audit: BleAudit,
}

impl BleFileResult {
    /// Creates a BLE result.
    #[inline]
    #[must_use]
    pub const fn new(path: PathBuf, audit: BleAudit) -> Self {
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
    pub const fn audit(&self) -> &BleAudit {
        &self.audit
    }
}

/// Renders BLE inventories as terminal text.
#[inline]
#[must_use]
pub fn render_text(results: &[BleFileResult]) -> String {
    let mut output = String::new();
    for result in results {
        let path = clean(&result.path.display().to_string());
        let audit = result.audit();
        let addresses = audit.addresses().join(",");
        let opcodes = audit
            .opcodes()
            .iter()
            .map(|value| format!("0x{value:04x}"))
            .collect::<Vec<_>>()
            .join(",");
        let _ = writeln!(
            output,
            "{path} lines={} commands={} events={} acl={} sco={} addresses={} opcodes={} findings={}",
            audit.lines(),
            audit.commands(),
            audit.events(),
            audit.acl_packets(),
            audit.sco_packets(),
            if addresses.is_empty() {
                "-"
            } else {
                &addresses
            },
            if opcodes.is_empty() { "-" } else { &opcodes },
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

/// Renders BLE inventories as JSON.
#[inline]
#[must_use]
pub fn render_json_report(results: &[BleFileResult]) -> String {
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
                ("commands".to_owned(), number(audit.commands())),
                ("events".to_owned(), number(audit.events())),
                ("acl_packets".to_owned(), number(audit.acl_packets())),
                ("sco_packets".to_owned(), number(audit.sco_packets())),
                (
                    "addresses".to_owned(),
                    JsonValue::Array(
                        audit
                            .addresses()
                            .iter()
                            .map(|value| string(value))
                            .collect(),
                    ),
                ),
                (
                    "opcodes".to_owned(),
                    JsonValue::Array(
                        audit
                            .opcodes()
                            .iter()
                            .map(|value| JsonValue::Number(u64::from(*value)))
                            .collect(),
                    ),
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

fn finding_json(finding: &BleFinding) -> JsonValue {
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

    use super::{BleFileResult, render_text};
    use crate::ble_capture::audit_ble_capture;

    #[test]
    fn renders_ble_inventory() {
        let audit = audit_ble_capture(
            b"> HCI Command: LE Set Scan Parameters (0x08|0x000b)\nbdaddr AA:BB:CC:DD:EE:FF\n",
        )
        .expect("ble");
        let result = BleFileResult::new("ble.log".into(), audit);
        let text = render_text(&[result]);
        assert!(text.contains("commands=1"), "{text}");
        assert!(text.contains("opcodes=0x000b"), "{text}");
    }
}
