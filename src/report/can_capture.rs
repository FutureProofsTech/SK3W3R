//! CAN capture inventory reports.

use std::fmt::Write as _;
use std::path::{Path, PathBuf};

use crate::can_capture::{CanAudit, CanIdSummary};
use crate::report::json::{JsonValue, render as render_json};
use crate::sanitize::strip_terminal_controls;

/// One CAN capture and its inventory.
#[derive(Debug)]
#[non_exhaustive]
pub struct CanFileResult {
    path: PathBuf,
    audit: CanAudit,
}

impl CanFileResult {
    /// Creates a CAN result.
    #[inline]
    #[must_use]
    pub const fn new(path: PathBuf, audit: CanAudit) -> Self {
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
    pub const fn audit(&self) -> &CanAudit {
        &self.audit
    }
}

/// Renders CAN inventories as terminal text.
#[inline]
#[must_use]
pub fn render_text(results: &[CanFileResult]) -> String {
    let mut output = String::new();
    for result in results {
        let path = clean(&result.path.display().to_string());
        let audit = result.audit();
        let interfaces = audit
            .interfaces()
            .iter()
            .map(|value| clean(value))
            .collect::<Vec<_>>()
            .join(",");
        let _ = writeln!(
            output,
            "{path} frames={} bytes={} interfaces={} extended={} remote={} error={} max_payload={} ids={} warnings={}",
            audit.frames(),
            audit.bytes(),
            if interfaces.is_empty() {
                "-"
            } else {
                &interfaces
            },
            audit.extended_frames(),
            audit.remote_frames(),
            audit.error_frames(),
            audit.max_payload(),
            audit.ids().len(),
            audit.warnings().len()
        );
        for warning in audit.warnings() {
            let _ = writeln!(output, "  warning: {}", clean(warning));
        }
        for id in audit.ids() {
            let _ = writeln!(
                output,
                "  id=0x{:08X} frames={} bytes={} max_payload={}",
                id.id(),
                id.frames(),
                id.bytes(),
                id.max_payload()
            );
        }
    }
    output
}

/// Renders CAN inventories as JSON.
#[inline]
#[must_use]
pub fn render_json_report(results: &[CanFileResult]) -> String {
    let entries = results
        .iter()
        .map(|result| {
            let audit = result.audit();
            JsonValue::Object(vec![
                (
                    "path".to_owned(),
                    string(&result.path.display().to_string()),
                ),
                (
                    "interfaces".to_owned(),
                    JsonValue::Array(
                        audit
                            .interfaces()
                            .iter()
                            .map(|value| string(value))
                            .collect(),
                    ),
                ),
                (
                    "frames".to_owned(),
                    JsonValue::Number(u64::try_from(audit.frames()).unwrap_or(u64::MAX)),
                ),
                (
                    "bytes".to_owned(),
                    JsonValue::Number(u64::try_from(audit.bytes()).unwrap_or(u64::MAX)),
                ),
                (
                    "extended_frames".to_owned(),
                    JsonValue::Number(u64::try_from(audit.extended_frames()).unwrap_or(u64::MAX)),
                ),
                (
                    "remote_frames".to_owned(),
                    JsonValue::Number(u64::try_from(audit.remote_frames()).unwrap_or(u64::MAX)),
                ),
                (
                    "error_frames".to_owned(),
                    JsonValue::Number(u64::try_from(audit.error_frames()).unwrap_or(u64::MAX)),
                ),
                (
                    "max_payload".to_owned(),
                    JsonValue::Number(u64::try_from(audit.max_payload()).unwrap_or(u64::MAX)),
                ),
                (
                    "ids".to_owned(),
                    JsonValue::Array(audit.ids().iter().map(id_json).collect()),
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

fn id_json(id: &CanIdSummary) -> JsonValue {
    JsonValue::Object(vec![
        ("id".to_owned(), string(&format!("0x{:08X}", id.id()))),
        (
            "frames".to_owned(),
            JsonValue::Number(u64::try_from(id.frames()).unwrap_or(u64::MAX)),
        ),
        (
            "bytes".to_owned(),
            JsonValue::Number(u64::try_from(id.bytes()).unwrap_or(u64::MAX)),
        ),
        (
            "max_payload".to_owned(),
            JsonValue::Number(u64::try_from(id.max_payload()).unwrap_or(u64::MAX)),
        ),
    ])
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

    use super::{CanFileResult, render_json_report, render_text};
    use crate::can_capture::audit_can_capture;

    #[test]
    fn renders_can_inventory() {
        let audit = audit_can_capture(b"can0 123#DEADBEEF\ncan0 124#AABB\n").expect("can");
        let results = vec![CanFileResult::new("can.log".into(), audit)];
        let text = render_text(&results);
        assert!(text.starts_with("can.log frames=2"), "{text}");
        assert!(text.contains("id=0x00000123"), "{text}");
        let json = render_json_report(&results);
        assert!(json.starts_with("[{\"path\":\"can.log\""), "{json}");
        assert!(json.contains("\"frames\":2"), "{json}");
    }
}
