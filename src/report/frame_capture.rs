//! Generic non-IP/proprietary frame capture reports.

use std::fmt::Write as _;
use std::path::{Path, PathBuf};

use crate::frame_capture::{FrameAudit, FrameFinding};
use crate::report::json::{JsonValue, render as render_json};
use crate::sanitize::strip_terminal_controls;

/// One frame log and its inventory.
#[derive(Debug)]
#[non_exhaustive]
pub struct FrameFileResult {
    path: PathBuf,
    audit: FrameAudit,
}

impl FrameFileResult {
    /// Creates a result.
    #[inline]
    #[must_use]
    pub const fn new(path: PathBuf, audit: FrameAudit) -> Self {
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
    pub const fn audit(&self) -> &FrameAudit {
        &self.audit
    }
}

/// Renders frame inventories as terminal text.
#[inline]
#[must_use]
pub fn render_text(results: &[FrameFileResult]) -> String {
    let mut output = String::new();
    for result in results {
        let audit = result.audit();
        let path = clean(&result.path.display().to_string());
        let _ = writeln!(
            output,
            "{path} lines={} frames={} bytes={} buses={} ids={} max_payload={} empty={} malformed={} oversized={} ids_truncated={} findings={}",
            audit.lines(),
            audit.frames(),
            audit.bytes(),
            audit.buses().join(","),
            audit.ids().len(),
            audit.max_payload(),
            audit.empty_frames(),
            audit.malformed(),
            audit.oversized_frames(),
            if audit.ids_truncated() { "yes" } else { "no" },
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

/// Renders frame inventories as JSON.
#[inline]
#[must_use]
pub fn render_json_report(results: &[FrameFileResult]) -> String {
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
                ("bytes".to_owned(), JsonValue::Number(audit.bytes())),
                (
                    "buses".to_owned(),
                    JsonValue::Array(audit.buses().iter().map(|value| string(value)).collect()),
                ),
                (
                    "ids".to_owned(),
                    JsonValue::Array(audit.ids().iter().map(|value| string(value)).collect()),
                ),
                (
                    "ids_truncated".to_owned(),
                    JsonValue::Bool(audit.ids_truncated()),
                ),
                ("max_payload".to_owned(), number(audit.max_payload())),
                ("empty_frames".to_owned(), number(audit.empty_frames())),
                ("malformed".to_owned(), number(audit.malformed())),
                (
                    "oversized_frames".to_owned(),
                    number(audit.oversized_frames()),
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

fn finding_json(finding: &FrameFinding) -> JsonValue {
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

    use super::{FrameFileResult, render_text};
    use crate::frame_capture::audit_frames;

    #[test]
    fn renders_frame_inventory() {
        let audit = audit_frames(b"bus=vcan0 id=1A data=0102\n").expect("frames");
        let text = render_text(&[FrameFileResult::new("frames.log".into(), audit)]);
        assert!(text.contains("frames=1"), "{text}");
        assert!(text.contains("buses=vcan0"), "{text}");
        assert!(text.contains("bytes=2"), "{text}");
    }
}
