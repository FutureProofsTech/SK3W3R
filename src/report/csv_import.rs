//! Imported CSV scan-summary reports.

use std::fmt::Write as _;
use std::path::{Path, PathBuf};

use crate::imports::csv::{CsvDocument, CsvFinding, CsvScanRow};
use crate::report::json::{JsonValue, render as render_json};
use crate::sanitize::strip_terminal_controls;

/// One imported CSV file and its parsed summary.
#[derive(Debug)]
#[non_exhaustive]
pub struct CsvFileResult {
    path: PathBuf,
    document: CsvDocument,
}

impl CsvFileResult {
    /// Creates a CSV import result.
    #[inline]
    #[must_use]
    pub const fn new(path: PathBuf, document: CsvDocument) -> Self {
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
    pub const fn document(&self) -> &CsvDocument {
        &self.document
    }
}

/// Renders CSV imports as terminal text.
#[inline]
#[must_use]
pub fn render_text(results: &[CsvFileResult]) -> String {
    let mut output = String::new();
    for result in results {
        let path = clean(&result.path.display().to_string());
        let _ = writeln!(
            output,
            "{path} rows={} warnings={}",
            result.document().rows().len(),
            result.document().warnings().len()
        );
        for row in result.document().rows() {
            let _ = writeln!(
                output,
                "  target={} status={} protocol={} address={} findings={}",
                clean(row.target()),
                clean(row.status()),
                clean(row.protocol().unwrap_or("-")),
                clean(row.address().unwrap_or("-")),
                row.findings().len()
            );
            for finding in row.findings() {
                let _ = writeln!(
                    output,
                    "    [{}] {}",
                    finding.severity().as_str(),
                    clean(finding.code())
                );
            }
        }
        for warning in result.document().warnings() {
            let _ = writeln!(output, "  warning: {}", clean(warning));
        }
    }
    output
}

/// Renders CSV imports as JSON.
#[inline]
#[must_use]
pub fn render_json_report(results: &[CsvFileResult]) -> String {
    let entries = results
        .iter()
        .map(|result| {
            JsonValue::Object(vec![
                (
                    "path".to_owned(),
                    string(&result.path.display().to_string()),
                ),
                (
                    "rows".to_owned(),
                    JsonValue::Array(result.document().rows().iter().map(row_json).collect()),
                ),
                (
                    "warnings".to_owned(),
                    JsonValue::Array(
                        result
                            .document()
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

fn row_json(row: &CsvScanRow) -> JsonValue {
    JsonValue::Object(vec![
        ("target".to_owned(), string(row.target())),
        (
            "address".to_owned(),
            row.address().map_or(JsonValue::Null, string),
        ),
        (
            "protocol".to_owned(),
            row.protocol().map_or(JsonValue::Null, string),
        ),
        ("status".to_owned(), string(row.status())),
        (
            "tls_version".to_owned(),
            row.tls_version().map_or(JsonValue::Null, string),
        ),
        (
            "cipher".to_owned(),
            row.cipher().map_or(JsonValue::Null, string),
        ),
        (
            "trust".to_owned(),
            row.trust().map_or(JsonValue::Null, string),
        ),
        (
            "revocation".to_owned(),
            row.revocation().map_or(JsonValue::Null, string),
        ),
        (
            "policy".to_owned(),
            row.policy().map_or(JsonValue::Null, string),
        ),
        (
            "findings".to_owned(),
            JsonValue::Array(row.findings().iter().map(finding_json).collect()),
        ),
        (
            "error".to_owned(),
            row.error().map_or(JsonValue::Null, string),
        ),
    ])
}

fn finding_json(finding: &CsvFinding) -> JsonValue {
    JsonValue::Object(vec![
        ("severity".to_owned(), string(finding.severity().as_str())),
        ("code".to_owned(), string(finding.code())),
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

    use super::{CsvFileResult, render_json_report, render_text};
    use crate::imports::csv::parse_csv;

    const SAMPLE: &str = "\
target,status,protocol,findings,error
example.com,ok,tls,medium:weak_cipher,
example.net,error,,,connection refused
";

    #[test]
    fn renders_csv_import_metadata() {
        let document = parse_csv(SAMPLE.as_bytes()).expect("csv");
        let results = vec![CsvFileResult::new("scan.csv".into(), document)];
        let text = render_text(&results);
        assert!(text.starts_with("scan.csv rows=2"), "{text}");
        assert!(text.contains("target=example.com"), "{text}");
        assert!(text.contains("[medium] weak_cipher"), "{text}");
        let json = render_json_report(&results);
        assert!(json.starts_with("[{\"path\":\"scan.csv\""), "{json}");
        assert!(json.contains("\"severity\":\"medium\""), "{json}");
    }
}
