//! Imported SARIF reports.

use std::fmt::Write as _;
use std::path::{Path, PathBuf};

use crate::imports::sarif::{SarifDocument, SarifResult};
use crate::report::json::{JsonValue, render as render_json};
use crate::sanitize::strip_terminal_controls;

/// One SARIF file and its imported results.
#[derive(Debug)]
#[non_exhaustive]
pub struct SarifFileResult {
    path: PathBuf,
    document: SarifDocument,
}

impl SarifFileResult {
    /// Creates a SARIF result.
    #[inline]
    #[must_use]
    pub const fn new(path: PathBuf, document: SarifDocument) -> Self {
        Self { path, document }
    }

    /// Returns the source path.
    #[inline]
    #[must_use]
    pub fn path(&self) -> &Path {
        &self.path
    }

    /// Returns the imported document.
    #[inline]
    #[must_use]
    pub const fn document(&self) -> &SarifDocument {
        &self.document
    }
}

/// Renders SARIF imports as terminal text.
#[inline]
#[must_use]
pub fn render_text(results: &[SarifFileResult]) -> String {
    let mut output = String::new();
    for result in results {
        let path = clean(&result.path.display().to_string());
        let document = result.document();
        let findings: usize = document.runs().iter().map(|run| run.results().len()).sum();
        let _ = writeln!(
            output,
            "{path} sarif_version={} runs={} results={findings}",
            clean(document.version()),
            document.runs().len()
        );
        for run in document.runs() {
            let _ = writeln!(
                output,
                "  run tool={} results={}",
                clean(run.tool().unwrap_or("-")),
                run.results().len()
            );
            for finding in run.results() {
                let _ = writeln!(output, "    {}", result_line(finding));
            }
        }
    }
    output
}

/// Renders SARIF imports as JSON.
#[inline]
#[must_use]
pub fn render_json_report(results: &[SarifFileResult]) -> String {
    let entries = results
        .iter()
        .map(|result| {
            let document = result.document();
            let runs = document
                .runs()
                .iter()
                .map(|run| {
                    JsonValue::Object(vec![
                        ("tool".to_owned(), string(run.tool().unwrap_or("-"))),
                        (
                            "results".to_owned(),
                            JsonValue::Array(run.results().iter().map(result_json).collect()),
                        ),
                    ])
                })
                .collect();
            JsonValue::Object(vec![
                (
                    "path".to_owned(),
                    string(&result.path.display().to_string()),
                ),
                ("version".to_owned(), string(document.version())),
                ("runs".to_owned(), JsonValue::Array(runs)),
            ])
        })
        .collect();

    render_json(&JsonValue::Array(entries))
}

fn result_line(finding: &SarifResult) -> String {
    let location = finding.uri().map_or_else(
        || "-".to_owned(),
        |uri| match (finding.line(), finding.column()) {
            (Some(line), Some(column)) => format!("{}:{line}:{column}", clean(uri)),
            (Some(line), None) => format!("{}:{line}", clean(uri)),
            _ => clean(uri),
        },
    );
    format!(
        "[{}] {} {}: {}",
        clean(finding.level()),
        clean(finding.rule_id().unwrap_or("-")),
        location,
        clean(finding.message())
    )
}

fn result_json(finding: &SarifResult) -> JsonValue {
    JsonValue::Object(vec![
        (
            "rule_id".to_owned(),
            string(finding.rule_id().unwrap_or("-")),
        ),
        ("level".to_owned(), string(finding.level())),
        ("message".to_owned(), string(finding.message())),
        ("uri".to_owned(), string(finding.uri().unwrap_or("-"))),
        (
            "line".to_owned(),
            finding.line().map_or(JsonValue::Null, JsonValue::Number),
        ),
        (
            "column".to_owned(),
            finding.column().map_or(JsonValue::Null, JsonValue::Number),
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
    #![allow(
        clippy::arithmetic_side_effects,
        clippy::expect_used,
        clippy::indexing_slicing,
        clippy::panic,
        clippy::unwrap_used
    )]

    use super::{SarifFileResult, render_json_report, render_text};
    use crate::imports::sarif::parse_sarif;

    const SAMPLE: &str = r#"{"version":"2.1.0","runs":[{"tool":{"driver":{"name":"scanner"}},
      "results":[{"ruleId":"R1","level":"error","message":{"text":"weak hash"},
      "locations":[{"physicalLocation":{"artifactLocation":{"uri":"a.rs"},"region":{"startLine":3}}}]}]}]}"#;

    #[test]
    fn renders_sarif_results() {
        let document = parse_sarif(SAMPLE.as_bytes()).expect("sarif");
        let results = vec![SarifFileResult::new("in.sarif".into(), document)];
        let text = render_text(&results);
        assert!(text.starts_with("in.sarif sarif_version=2.1.0"));
        assert!(text.contains("weak hash"));
        let json = render_json_report(&results);
        assert!(json.starts_with("[{\"path\":\"in.sarif\""));
        assert!(json.contains("\"rule_id\":\"R1\""));
    }
}
