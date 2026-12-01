//! Generic vendor JSON finding reports.

use std::fmt::Write as _;
use std::path::{Path, PathBuf};

use crate::imports::generic_json::{GenericFinding, GenericJsonDocument};
use crate::report::json::{JsonValue, render as render_json};
use crate::sanitize::strip_terminal_controls;

/// One generic JSON import.
#[derive(Debug)]
#[non_exhaustive]
pub struct GenericJsonFileResult {
    path: PathBuf,
    document: GenericJsonDocument,
}

impl GenericJsonFileResult {
    /// Creates a generic JSON result.
    #[inline]
    #[must_use]
    pub const fn new(path: PathBuf, document: GenericJsonDocument) -> Self {
        Self { path, document }
    }

    /// Returns the source path.
    #[inline]
    #[must_use]
    pub fn path(&self) -> &Path {
        &self.path
    }

    /// Returns the parsed document.
    #[inline]
    #[must_use]
    pub const fn document(&self) -> &GenericJsonDocument {
        &self.document
    }
}

/// Renders generic JSON imports as terminal text.
#[inline]
#[must_use]
pub fn render_text(results: &[GenericJsonFileResult]) -> String {
    let mut output = String::new();
    for result in results {
        let path = clean(&result.path.display().to_string());
        let document = result.document();
        let _ = writeln!(
            output,
            "{path} findings={} warnings={}",
            document.findings().len(),
            document.warnings().len()
        );
        for warning in document.warnings() {
            let _ = writeln!(output, "  warning: {}", clean(warning));
        }
        for finding in document.findings() {
            let _ = writeln!(
                output,
                "  [{}] {} target={} location={} line={} title={}",
                finding.severity().as_str(),
                clean(finding.code()),
                clean(finding.target().unwrap_or("-")),
                clean(finding.location().unwrap_or("-")),
                finding
                    .line()
                    .map_or_else(|| "-".to_owned(), |line| line.to_string()),
                clean(finding.title())
            );
            if let Some(detail) = finding.detail() {
                let _ = writeln!(output, "    {}", clean(detail));
            }
        }
    }
    output
}

/// Renders generic JSON imports as JSON.
#[inline]
#[must_use]
pub fn render_json_report(results: &[GenericJsonFileResult]) -> String {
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
                    "findings".to_owned(),
                    JsonValue::Array(document.findings().iter().map(finding_json).collect()),
                ),
                (
                    "warnings".to_owned(),
                    JsonValue::Array(
                        document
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

fn finding_json(finding: &GenericFinding) -> JsonValue {
    JsonValue::Object(vec![
        ("code".to_owned(), string(finding.code())),
        ("title".to_owned(), string(finding.title())),
        ("severity".to_owned(), string(finding.severity().as_str())),
        (
            "target".to_owned(),
            finding.target().map_or(JsonValue::Null, string),
        ),
        (
            "location".to_owned(),
            finding.location().map_or(JsonValue::Null, string),
        ),
        (
            "line".to_owned(),
            finding.line().map_or(JsonValue::Null, JsonValue::Number),
        ),
        (
            "detail".to_owned(),
            finding.detail().map_or(JsonValue::Null, string),
        ),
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

    use super::{GenericJsonFileResult, render_json_report, render_text};
    use crate::imports::generic_json::audit_generic_json;

    #[test]
    fn renders_generic_findings() {
        let document = audit_generic_json(
            br#"[{"code":"X","severity":"high","target":"example.com","message":"bad"}]"#,
        )
        .expect("json");
        let results = vec![GenericJsonFileResult::new("vendor.json".into(), document)];
        let text = render_text(&results);
        assert!(text.starts_with("vendor.json findings=1"), "{text}");
        assert!(text.contains("[high] X"), "{text}");
        let json = render_json_report(&results);
        assert!(json.starts_with("[{\"path\":\"vendor.json\""), "{json}");
        assert!(json.contains("\"severity\":\"high\""), "{json}");
    }
}
