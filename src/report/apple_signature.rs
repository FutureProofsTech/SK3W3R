//! Apple Mach-O code-signature reports.

use std::fmt::Write as _;
use std::path::{Path, PathBuf};

use crate::apple_signature::{AppleAudit, AppleFinding};
use crate::report::json::{JsonValue, render as render_json};
use crate::sanitize::strip_terminal_controls;

/// One Apple-signed Mach-O and its verification.
#[derive(Debug)]
#[non_exhaustive]
pub struct AppleFileResult {
    path: PathBuf,
    audit: AppleAudit,
}

impl AppleFileResult {
    /// Creates a result.
    #[inline]
    #[must_use]
    pub const fn new(path: PathBuf, audit: AppleAudit) -> Self {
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
    pub const fn audit(&self) -> &AppleAudit {
        &self.audit
    }
}

/// Renders Apple-signature results as terminal text.
#[inline]
#[must_use]
pub fn render_text(results: &[AppleFileResult]) -> String {
    let mut output = String::new();
    for result in results {
        let audit = result.audit();
        let _ = writeln!(
            output,
            "{} algorithm={} slots={} page_hashes={} cms_content={} signature={} signers={} certificates={} findings={}",
            clean(&result.path.display().to_string()),
            audit.hash_algorithm(),
            audit.code_slots(),
            if audit.page_hashes_match() {
                "yes"
            } else {
                "no"
            },
            if audit.cms_content_match() {
                "yes"
            } else {
                "no"
            },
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

/// Renders Apple-signature results as JSON.
#[inline]
#[must_use]
pub fn render_json_report(results: &[AppleFileResult]) -> String {
    let entries = results
        .iter()
        .map(|result| {
            let audit = result.audit();
            JsonValue::Object(vec![
                (
                    "path".to_owned(),
                    string(&result.path.display().to_string()),
                ),
                ("algorithm".to_owned(), string(audit.hash_algorithm())),
                (
                    "code_slots".to_owned(),
                    JsonValue::Number(u64::try_from(audit.code_slots()).unwrap_or(u64::MAX)),
                ),
                (
                    "page_hashes_match".to_owned(),
                    JsonValue::Bool(audit.page_hashes_match()),
                ),
                (
                    "cms_content_match".to_owned(),
                    JsonValue::Bool(audit.cms_content_match()),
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

fn finding_json(finding: &AppleFinding) -> JsonValue {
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
