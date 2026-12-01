//! OS trust-store audit reports.

use std::fmt::Write as _;
use std::path::PathBuf;

use crate::report::json::{JsonValue, render as render_json};
use crate::sanitize::strip_terminal_controls;
use crate::trust_store_audit::{TrustStoreAudit, TrustStoreFile, TrustStoreFinding};

/// One trust-store audit.
#[derive(Debug)]
#[non_exhaustive]
pub struct TrustStoreResult {
    paths: Vec<PathBuf>,
    audit: TrustStoreAudit,
}

impl TrustStoreResult {
    /// Creates a trust-store result.
    #[inline]
    #[must_use]
    pub const fn new(paths: Vec<PathBuf>, audit: TrustStoreAudit) -> Self {
        Self { paths, audit }
    }

    /// Returns the selected paths.
    #[inline]
    #[must_use]
    pub fn paths(&self) -> &[PathBuf] {
        &self.paths
    }

    /// Returns the audit.
    #[inline]
    #[must_use]
    pub const fn audit(&self) -> &TrustStoreAudit {
        &self.audit
    }
}

/// Renders trust-store audits as terminal text.
#[inline]
#[must_use]
pub fn render_text(result: &TrustStoreResult) -> String {
    let audit = result.audit();
    let mut output = format!(
        "trust-store files={} certificates={} expired={} weak={} duplicates={} findings={} warnings={}\n",
        audit.files().len(),
        audit.total_certificates(),
        audit.expired(),
        audit.weak(),
        audit.duplicates(),
        audit.findings().len(),
        audit.warnings().len()
    );
    for path in result.paths() {
        let _ = writeln!(output, "  path={}", clean(&path.display().to_string()));
    }
    for warning in audit.warnings() {
        let _ = writeln!(output, "  warning: {}", clean(warning));
    }
    for finding in audit.findings() {
        write_finding(&mut output, finding);
    }
    for file in audit.files() {
        let _ = writeln!(
            output,
            "  file={} certificates={} expired={} weak={} parse_error={}",
            clean(&file.path().display().to_string()),
            file.certificates(),
            file.expired(),
            file.weak(),
            file.parse_error()
        );
        for finding in file.findings() {
            write_finding(&mut output, finding);
        }
    }
    output
}

fn write_finding(output: &mut String, finding: &TrustStoreFinding) {
    let _ = writeln!(
        output,
        "    [{}] {}: {}",
        finding.severity().as_str(),
        clean(finding.code()),
        clean(finding.detail())
    );
}

/// Renders trust-store audits as JSON.
#[inline]
#[must_use]
pub fn render_json_report(result: &TrustStoreResult) -> String {
    let audit = result.audit();
    render_json(&JsonValue::Object(vec![
        (
            "paths".to_owned(),
            JsonValue::Array(
                result
                    .paths()
                    .iter()
                    .map(|path| string(&path.display().to_string()))
                    .collect(),
            ),
        ),
        (
            "files".to_owned(),
            JsonValue::Array(audit.files().iter().map(file_json).collect()),
        ),
        (
            "total_certificates".to_owned(),
            JsonValue::Number(u64::try_from(audit.total_certificates()).unwrap_or(u64::MAX)),
        ),
        (
            "expired".to_owned(),
            JsonValue::Number(u64::try_from(audit.expired()).unwrap_or(u64::MAX)),
        ),
        (
            "weak".to_owned(),
            JsonValue::Number(u64::try_from(audit.weak()).unwrap_or(u64::MAX)),
        ),
        (
            "duplicates".to_owned(),
            JsonValue::Number(u64::try_from(audit.duplicates()).unwrap_or(u64::MAX)),
        ),
        (
            "findings".to_owned(),
            JsonValue::Array(audit.findings().iter().map(finding_json).collect()),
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
    ]))
}

fn file_json(file: &TrustStoreFile) -> JsonValue {
    JsonValue::Object(vec![
        (
            "path".to_owned(),
            string(&file.path().display().to_string()),
        ),
        (
            "certificates".to_owned(),
            JsonValue::Number(u64::try_from(file.certificates()).unwrap_or(u64::MAX)),
        ),
        (
            "expired".to_owned(),
            JsonValue::Number(u64::try_from(file.expired()).unwrap_or(u64::MAX)),
        ),
        (
            "weak".to_owned(),
            JsonValue::Number(u64::try_from(file.weak()).unwrap_or(u64::MAX)),
        ),
        (
            "parse_error".to_owned(),
            JsonValue::Bool(file.parse_error()),
        ),
        (
            "findings".to_owned(),
            JsonValue::Array(file.findings().iter().map(finding_json).collect()),
        ),
    ])
}

fn finding_json(finding: &TrustStoreFinding) -> JsonValue {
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

#[cfg(test)]
mod tests {
    #![allow(clippy::expect_used, clippy::panic, clippy::unwrap_used)]

    use super::{TrustStoreResult, render_json_report, render_text};
    use crate::trust_store_audit::audit_trust_stores;
    use std::path::PathBuf;

    #[test]
    fn renders_trust_store_audit() {
        let path = PathBuf::from(env!("CARGO_MANIFEST_DIR")).join("tests/fixtures/leaf.pem");
        let audit = audit_trust_stores(std::slice::from_ref(&path)).expect("trust store");
        let result = TrustStoreResult::new(vec![path], audit);
        let text = render_text(&result);
        assert!(text.starts_with("trust-store files=1"), "{text}");
        assert!(text.contains("certificates=1"), "{text}");
        let json = render_json_report(&result);
        assert!(json.starts_with("{\"paths\":"), "{json}");
        assert!(json.contains("\"total_certificates\":1"), "{json}");
    }
}
