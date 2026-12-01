//! APK signature verification reports.

use std::fmt::Write as _;
use std::path::{Path, PathBuf};

use crate::apk_signature::{ApkSignatureAudit, ApkSignatureFinding};
use crate::report::json::{JsonValue, render as render_json};
use crate::sanitize::strip_terminal_controls;

/// One APK package and its signature verification.
#[derive(Debug)]
#[non_exhaustive]
pub struct ApkFileResult {
    path: PathBuf,
    audit: ApkSignatureAudit,
}

impl ApkFileResult {
    /// Creates a result.
    #[inline]
    #[must_use]
    pub const fn new(path: PathBuf, audit: ApkSignatureAudit) -> Self {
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
    pub const fn audit(&self) -> &ApkSignatureAudit {
        &self.audit
    }
}

/// Renders APK-signature results as terminal text.
#[inline]
#[must_use]
pub fn render_text(results: &[ApkFileResult]) -> String {
    let mut output = String::new();
    for result in results {
        let audit = result.audit();
        let _ = writeln!(
            output,
            "{} scheme={} signature={} signers={} certificates={} digest={} digest_match={} key={} findings={}",
            clean(&result.path.display().to_string()),
            audit.scheme().unwrap_or("none"),
            audit.signature().as_str(),
            audit.signer_count(),
            audit.certificate_count(),
            audit.digest_algorithm().unwrap_or("none"),
            if audit.digest_match() { "yes" } else { "no" },
            audit.signer_key_sha256().unwrap_or("none"),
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

/// Renders APK-signature results as JSON.
#[inline]
#[must_use]
pub fn render_json_report(results: &[ApkFileResult]) -> String {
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
                    "scheme".to_owned(),
                    audit.scheme().map_or(JsonValue::Null, string),
                ),
                ("signature".to_owned(), string(audit.signature().as_str())),
                (
                    "signers".to_owned(),
                    JsonValue::Number(u64::try_from(audit.signer_count()).unwrap_or(u64::MAX)),
                ),
                (
                    "certificates".to_owned(),
                    JsonValue::Number(u64::try_from(audit.certificate_count()).unwrap_or(u64::MAX)),
                ),
                (
                    "digest_algorithm".to_owned(),
                    audit.digest_algorithm().map_or(JsonValue::Null, string),
                ),
                (
                    "digest_match".to_owned(),
                    JsonValue::Bool(audit.digest_match()),
                ),
                (
                    "signer_key_sha256".to_owned(),
                    audit.signer_key_sha256().map_or(JsonValue::Null, string),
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

fn finding_json(finding: &ApkSignatureFinding) -> JsonValue {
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
