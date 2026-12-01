//! IaC/cloud policy reports.

use std::fmt::Write as _;
use std::path::{Path, PathBuf};

use crate::iac::{IacAudit, IacFinding};
use crate::report::json::{JsonValue, render as render_json};
use crate::sanitize::strip_terminal_controls;

/// One `IaC` file and its findings.
#[derive(Debug)]
#[non_exhaustive]
pub struct IacFileResult {
    path: PathBuf,
    audit: IacAudit,
}

impl IacFileResult {
    /// Creates an `IaC` result.
    #[inline]
    #[must_use]
    pub const fn new(path: PathBuf, audit: IacAudit) -> Self {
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
    pub const fn audit(&self) -> &IacAudit {
        &self.audit
    }
}

/// Renders `IaC` results as terminal text.
#[inline]
#[must_use]
pub fn render_text(results: &[IacFileResult]) -> String {
    let mut output = String::new();
    for result in results {
        let path = clean(&result.path.display().to_string());
        let audit = result.audit();
        let _ = writeln!(
            output,
            "{path} format={} lines={} findings={} warnings={}",
            audit.format().as_str(),
            audit.lines(),
            audit.findings().len(),
            audit.warnings().len()
        );
        for warning in audit.warnings() {
            let _ = writeln!(output, "  warning: {}", clean(warning));
        }
        for finding in audit.findings() {
            let _ = writeln!(output, "  {}", finding_line(finding));
        }
    }
    output
}

/// Renders `IaC` results as JSON.
#[inline]
#[must_use]
pub fn render_json_report(results: &[IacFileResult]) -> String {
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
                    "lines".to_owned(),
                    JsonValue::Number(u64::try_from(audit.lines()).unwrap_or(u64::MAX)),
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
            ])
        })
        .collect();

    render_json(&JsonValue::Array(entries))
}

fn finding_line(finding: &IacFinding) -> String {
    format!(
        "[{}] {} line={}: {}",
        finding.severity().as_str(),
        clean(finding.code()),
        finding.line(),
        clean(finding.detail())
    )
}

fn finding_json(finding: &IacFinding) -> JsonValue {
    JsonValue::Object(vec![
        ("code".to_owned(), string(finding.code())),
        ("title".to_owned(), string(finding.title())),
        ("severity".to_owned(), string(finding.severity().as_str())),
        (
            "line".to_owned(),
            JsonValue::Number(u64::try_from(finding.line()).unwrap_or(u64::MAX)),
        ),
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

    use super::{IacFileResult, render_json_report, render_text};
    use crate::iac::audit_iac;
    use std::path::Path;

    #[test]
    fn renders_iac_findings() {
        let audit = audit_iac(
            Path::new("main.tf"),
            b"ssl_policy = \"ELBSecurityPolicy-2015-05\"\ntls_version = \"TLSv1\"\n",
        )
        .expect("iac");
        let results = vec![IacFileResult::new("main.tf".into(), audit)];
        let text = render_text(&results);
        assert!(text.starts_with("main.tf format=terraform"), "{text}");
        assert!(text.contains("iac_legacy_tls"), "{text}");
        let json = render_json_report(&results);
        assert!(json.starts_with("[{\"path\":\"main.tf\""), "{json}");
        assert!(json.contains("\"severity\":\"high\""), "{json}");
    }
}
