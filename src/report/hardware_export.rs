//! HSM/smart-card export reports.

use std::fmt::Write as _;
use std::path::{Path, PathBuf};

use crate::hardware_export::{HardwareAudit, HardwareFinding, HardwareObject};
use crate::report::json::{JsonValue, render as render_json};
use crate::sanitize::strip_terminal_controls;

/// One hardware export and its inventory.
#[derive(Debug)]
#[non_exhaustive]
pub struct HardwareFileResult {
    path: PathBuf,
    audit: HardwareAudit,
}

impl HardwareFileResult {
    /// Creates a result.
    #[inline]
    #[must_use]
    pub const fn new(path: PathBuf, audit: HardwareAudit) -> Self {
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
    pub const fn audit(&self) -> &HardwareAudit {
        &self.audit
    }
}

/// Renders hardware inventories as terminal text.
#[inline]
#[must_use]
pub fn render_text(results: &[HardwareFileResult]) -> String {
    let mut output = String::new();
    for result in results {
        let audit = result.audit();
        let _ = writeln!(
            output,
            "{} format={} tokens={} objects={} private_keys={} certificates={} labels={} findings={}",
            clean(&result.path.display().to_string()),
            audit.format().as_str(),
            audit.tokens(),
            audit.objects().len(),
            audit.private_keys(),
            audit.certificates(),
            audit.labels().len(),
            audit.findings().len()
        );
        for object in audit.objects() {
            let _ = writeln!(
                output,
                "  object kind={} label={} bits={}",
                object.kind().as_str(),
                clean(object.label().unwrap_or("-")),
                object
                    .key_bits()
                    .map_or_else(|| "-".to_owned(), |bits| bits.to_string())
            );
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

/// Renders hardware inventories as JSON.
#[inline]
#[must_use]
pub fn render_json_report(results: &[HardwareFileResult]) -> String {
    let entries = results
        .iter()
        .map(|result| {
            let audit = result.audit();
            JsonValue::Object(vec![
                (
                    "path".to_owned(),
                    string(&result.path.display().to_string()),
                ),
                ("format".to_owned(), string(audit.format().as_str())),
                (
                    "tokens".to_owned(),
                    JsonValue::Number(u64::try_from(audit.tokens()).unwrap_or(u64::MAX)),
                ),
                (
                    "objects".to_owned(),
                    JsonValue::Array(audit.objects().iter().map(object_json).collect()),
                ),
                (
                    "private_keys".to_owned(),
                    JsonValue::Number(u64::try_from(audit.private_keys()).unwrap_or(u64::MAX)),
                ),
                (
                    "certificates".to_owned(),
                    JsonValue::Number(u64::try_from(audit.certificates()).unwrap_or(u64::MAX)),
                ),
                (
                    "labels".to_owned(),
                    JsonValue::Array(audit.labels().iter().map(|value| string(value)).collect()),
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

fn object_json(object: &HardwareObject) -> JsonValue {
    JsonValue::Object(vec![
        ("kind".to_owned(), string(object.kind().as_str())),
        (
            "label".to_owned(),
            object.label().map_or(JsonValue::Null, string),
        ),
        (
            "key_bits".to_owned(),
            object.key_bits().map_or(JsonValue::Null, |bits| {
                JsonValue::Number(u64::try_from(bits).unwrap_or(u64::MAX))
            }),
        ),
    ])
}

fn finding_json(finding: &HardwareFinding) -> JsonValue {
    JsonValue::Object(vec![
        ("code".to_owned(), string(finding.code())),
        ("title".to_owned(), string(finding.title())),
        ("severity".to_owned(), string(finding.severity().as_str())),
        ("detail".to_owned(), string(finding.detail())),
    ])
}

fn clean(value: &str) -> String {
    strip_terminal_controls(value)
}

fn string(value: &str) -> JsonValue {
    JsonValue::String(value.to_owned())
}
