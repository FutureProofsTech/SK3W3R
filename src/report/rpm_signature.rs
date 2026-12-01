//! RPM signature verification reports.

use std::fmt::Write as _;
use std::path::{Path, PathBuf};

use crate::report::json::{JsonValue, render as render_json};
use crate::rpm_signature::{RpmSignatureAudit, RpmSignatureFinding};
use crate::sanitize::strip_terminal_controls;

/// One RPM package and its signature verification.
#[derive(Debug)]
#[non_exhaustive]
pub struct RpmFileResult {
    path: PathBuf,
    audit: RpmSignatureAudit,
}

impl RpmFileResult {
    /// Creates a result.
    #[inline]
    #[must_use]
    pub const fn new(path: PathBuf, audit: RpmSignatureAudit) -> Self {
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
    pub const fn audit(&self) -> &RpmSignatureAudit {
        &self.audit
    }
}

/// Renders RPM-signature results as terminal text.
#[inline]
#[must_use]
pub fn render_text(results: &[RpmFileResult]) -> String {
    let mut output = String::new();
    for result in results {
        let audit = result.audit();
        let _ = writeln!(
            output,
            "{} signature={} header_digest={} payload_digest={} payload_bytes={} signer={} findings={}",
            clean(&result.path.display().to_string()),
            audit.signature().as_str(),
            if audit.header_digest_match() {
                "yes"
            } else {
                "no"
            },
            match (
                audit.payload_digest_algorithm(),
                audit.payload_digest_match()
            ) {
                (Some(algorithm), Some(true)) => format!("{algorithm}:yes"),
                (Some(algorithm), Some(false)) => format!("{algorithm}:no"),
                _ => "unsupported".to_owned(),
            },
            audit.payload_bytes(),
            audit.signer_key_id().unwrap_or("none"),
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

/// Renders RPM-signature results as JSON.
#[inline]
#[must_use]
pub fn render_json_report(results: &[RpmFileResult]) -> String {
    let entries = results
        .iter()
        .map(|result| {
            let audit = result.audit();
            JsonValue::Object(vec![
                (
                    "path".to_owned(),
                    string(&result.path.display().to_string()),
                ),
                ("signature".to_owned(), string(audit.signature().as_str())),
                (
                    "header_digest_match".to_owned(),
                    JsonValue::Bool(audit.header_digest_match()),
                ),
                (
                    "payload_digest_algorithm".to_owned(),
                    audit
                        .payload_digest_algorithm()
                        .map_or(JsonValue::Null, string),
                ),
                (
                    "payload_digest_match".to_owned(),
                    audit
                        .payload_digest_match()
                        .map_or(JsonValue::Null, JsonValue::Bool),
                ),
                (
                    "payload_bytes".to_owned(),
                    JsonValue::Number(u64::try_from(audit.payload_bytes()).unwrap_or(u64::MAX)),
                ),
                (
                    "signer".to_owned(),
                    audit.signer_key_id().map_or(JsonValue::Null, string),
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

fn finding_json(finding: &RpmSignatureFinding) -> JsonValue {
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
