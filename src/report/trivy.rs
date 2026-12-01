//! Trivy JSON import reports.

use std::fmt::Write as _;
use std::path::{Path, PathBuf};

use crate::imports::trivy::{TrivyDocument, TrivyFinding};
use crate::report::json::{JsonValue, render as render_json};
use crate::sanitize::strip_terminal_controls;

/// One Trivy file and its normalized document.
#[derive(Debug)]
#[non_exhaustive]
pub struct TrivyFileResult {
    path: PathBuf,
    document: TrivyDocument,
}

impl TrivyFileResult {
    /// Creates a result.
    #[inline]
    #[must_use]
    pub const fn new(path: PathBuf, document: TrivyDocument) -> Self {
        Self { path, document }
    }

    /// Returns the source path.
    #[inline]
    #[must_use]
    pub fn path(&self) -> &Path {
        &self.path
    }

    /// Returns the document.
    #[inline]
    #[must_use]
    pub const fn document(&self) -> &TrivyDocument {
        &self.document
    }
}

/// Renders Trivy imports as terminal text.
#[inline]
#[must_use]
pub fn render_text(results: &[TrivyFileResult]) -> String {
    let mut output = String::new();
    for result in results {
        let document = result.document();
        let _ = writeln!(
            output,
            "{} targets={} findings={} warnings={}",
            clean(&result.path.display().to_string()),
            document.targets().len(),
            document.findings().len(),
            document.warnings().len()
        );
        for finding in document.findings() {
            let _ = writeln!(
                output,
                "  [{}] {} {}: {} target={} package={}",
                finding.severity().as_str(),
                finding.kind().as_str(),
                clean(finding.code()),
                clean(finding.title()),
                clean(finding.target().unwrap_or("-")),
                clean(finding.package().unwrap_or("-"))
            );
        }
        for warning in document.warnings() {
            let _ = writeln!(output, "  warning: {}", clean(warning));
        }
    }
    output
}

/// Renders Trivy imports as JSON.
#[inline]
#[must_use]
pub fn render_json_report(results: &[TrivyFileResult]) -> String {
    let entries = results
        .iter()
        .map(|result| {
            let document = result.document();
            JsonValue::Object(vec![
                (
                    "path".to_owned(),
                    string(&result.path.display().to_string()),
                ),
                (
                    "targets".to_owned(),
                    JsonValue::Array(
                        document
                            .targets()
                            .iter()
                            .map(|value| string(value))
                            .collect(),
                    ),
                ),
                (
                    "findings".to_owned(),
                    JsonValue::Array(document.findings().iter().map(finding_json).collect()),
                ),
                (
                    "warnings".to_owned(),
                    JsonValue::Array(
                        document
                            .warnings()
                            .iter()
                            .map(|value| string(value))
                            .collect(),
                    ),
                ),
            ])
        })
        .collect();
    render_json(&JsonValue::Array(entries))
}

fn finding_json(finding: &TrivyFinding) -> JsonValue {
    JsonValue::Object(vec![
        ("kind".to_owned(), string(finding.kind().as_str())),
        ("code".to_owned(), string(finding.code())),
        ("title".to_owned(), string(finding.title())),
        ("severity".to_owned(), string(finding.severity().as_str())),
        ("target".to_owned(), optional_string(finding.target())),
        ("package".to_owned(), optional_string(finding.package())),
        (
            "installed_version".to_owned(),
            optional_string(finding.installed_version()),
        ),
        (
            "fixed_version".to_owned(),
            optional_string(finding.fixed_version()),
        ),
        ("detail".to_owned(), optional_string(finding.detail())),
    ])
}

fn optional_string(value: Option<&str>) -> JsonValue {
    value.map_or(JsonValue::Null, string)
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

    use super::{TrivyFileResult, render_text};
    use crate::imports::trivy::parse_trivy;

    #[test]
    fn renders_trivy_findings() {
        let document = parse_trivy(
            br#"{"Results":[{"Target":"image","Vulnerabilities":[{"VulnerabilityID":"CVE-1","PkgName":"openssl","Severity":"HIGH","Title":"issue"}]}]}"#,
        )
        .expect("trivy");
        let text = render_text(&[TrivyFileResult::new("trivy.json".into(), document)]);
        assert!(text.contains("findings=1"), "{text}");
        assert!(text.contains("[high] vulnerability CVE-1"), "{text}");
        assert!(text.contains("package=openssl"), "{text}");
    }
}
