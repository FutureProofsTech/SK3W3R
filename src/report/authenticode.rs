//! Authenticode verification reports.

use std::fmt::Write as _;
use std::path::{Path, PathBuf};

use crate::authenticode::{AuthenticodeAudit, AuthenticodeFinding};
use crate::report::json::{JsonValue, render as render_json};
use crate::sanitize::strip_terminal_controls;

/// One Authenticode PE and its verification.
#[derive(Debug)]
#[non_exhaustive]
pub struct AuthenticodeFileResult {
    path: PathBuf,
    audit: AuthenticodeAudit,
}

impl AuthenticodeFileResult {
    /// Creates a result.
    #[inline]
    #[must_use]
    pub const fn new(path: PathBuf, audit: AuthenticodeAudit) -> Self {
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
    pub const fn audit(&self) -> &AuthenticodeAudit {
        &self.audit
    }
}

/// Renders Authenticode results as terminal text.
#[inline]
#[must_use]
pub fn render_text(results: &[AuthenticodeFileResult]) -> String {
    let mut output = String::new();
    for result in results {
        let audit = result.audit();
        let _ = writeln!(
            output,
            "{} algorithm={} digest_match={} signature={} signers={} certificates={} findings={}",
            clean(&result.path.display().to_string()),
            audit.digest_algorithm(),
            if audit.digest_match() { "yes" } else { "no" },
            audit.signature().as_str(),
            audit.signer_count(),
            audit.certificate_count(),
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

/// Renders Authenticode results as JSON.
#[inline]
#[must_use]
pub fn render_json_report(results: &[AuthenticodeFileResult]) -> String {
    let entries = results
        .iter()
        .map(|result| {
            let audit = result.audit();
            JsonValue::Object(vec![
                (
                    "path".to_owned(),
                    string(&result.path.display().to_string()),
                ),
                ("algorithm".to_owned(), string(audit.digest_algorithm())),
                (
                    "digest_match".to_owned(),
                    JsonValue::Bool(audit.digest_match()),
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
                    "findings".to_owned(),
                    JsonValue::Array(audit.findings().iter().map(finding_json).collect()),
                ),
            ])
        })
        .collect();
    render_json(&JsonValue::Array(entries))
}

fn finding_json(finding: &AuthenticodeFinding) -> JsonValue {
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
