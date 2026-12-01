//! Debian package signature verification reports.

use std::fmt::Write as _;
use std::path::{Path, PathBuf};

use crate::deb_signature::{DebSignatureAudit, DebSignatureFinding};
use crate::report::json::{JsonValue, render as render_json};
use crate::sanitize::strip_terminal_controls;

/// One DEB package and its origin-signature verification.
#[derive(Debug)]
#[non_exhaustive]
pub struct DebFileResult {
    path: PathBuf,
    audit: DebSignatureAudit,
}

impl DebFileResult {
    /// Creates a result.
    #[inline]
    #[must_use]
    pub const fn new(path: PathBuf, audit: DebSignatureAudit) -> Self {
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
    pub const fn audit(&self) -> &DebSignatureAudit {
        &self.audit
    }
}

/// Renders DEB-signature results as terminal text.
#[inline]
#[must_use]
pub fn render_text(results: &[DebFileResult]) -> String {
    let mut output = String::new();
    for result in results {
        let audit = result.audit();
        let _ = writeln!(
            output,
            "{} signature={} members={} signed_members={} findings={}",
            clean(&result.path.display().to_string()),
            audit.signature().as_str(),
            audit.member_count(),
            audit.signed_members(),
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

/// Renders DEB-signature results as JSON.
#[inline]
#[must_use]
pub fn render_json_report(results: &[DebFileResult]) -> String {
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
                    "members".to_owned(),
                    JsonValue::Number(u64::try_from(audit.member_count()).unwrap_or(u64::MAX)),
                ),
                (
                    "signed_members".to_owned(),
                    JsonValue::Number(u64::try_from(audit.signed_members()).unwrap_or(u64::MAX)),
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

fn finding_json(finding: &DebSignatureFinding) -> JsonValue {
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
