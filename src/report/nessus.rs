//! Nessus XML import reports.

use std::fmt::Write as _;
use std::path::{Path, PathBuf};

use crate::imports::nessus::{NessusDocument, NessusFinding};
use crate::report::json::{JsonValue, render as render_json};
use crate::sanitize::strip_terminal_controls;

/// One Nessus file and its normalized document.
#[derive(Debug)]
#[non_exhaustive]
pub struct NessusFileResult {
    path: PathBuf,
    document: NessusDocument,
}

impl NessusFileResult {
    /// Creates a result.
    #[inline]
    #[must_use]
    pub const fn new(path: PathBuf, document: NessusDocument) -> Self {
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
    pub const fn document(&self) -> &NessusDocument {
        &self.document
    }
}

/// Renders Nessus imports as terminal text.
#[inline]
#[must_use]
pub fn render_text(results: &[NessusFileResult]) -> String {
    let mut output = String::new();
    for result in results {
        let document = result.document();
        let _ = writeln!(
            output,
            "{} report={} findings={} warnings={}",
            clean(&result.path.display().to_string()),
            clean(document.report_name().unwrap_or("-")),
            document.findings().len(),
            document.warnings().len()
        );
        for finding in document.findings() {
            let _ = writeln!(
                output,
                "  [{}] nessus-{} {} target={} addr={} port={} service={}",
                finding.severity().as_str(),
                clean(finding.plugin_id()),
                clean(finding.title()),
                clean(finding.target()),
                clean(finding.address().unwrap_or("-")),
                clean(finding.port().unwrap_or("-")),
                clean(finding.service().unwrap_or("-"))
            );
        }
        for warning in document.warnings() {
            let _ = writeln!(output, "  warning: {}", clean(warning));
        }
    }
    output
}

/// Renders Nessus imports as JSON.
#[inline]
#[must_use]
pub fn render_json_report(results: &[NessusFileResult]) -> String {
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
                    "report_name".to_owned(),
                    document.report_name().map_or(JsonValue::Null, string),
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

fn finding_json(finding: &NessusFinding) -> JsonValue {
    JsonValue::Object(vec![
        ("plugin_id".to_owned(), string(finding.plugin_id())),
        ("title".to_owned(), string(finding.title())),
        ("severity".to_owned(), string(finding.severity().as_str())),
        ("target".to_owned(), string(finding.target())),
        ("address".to_owned(), optional_string(finding.address())),
        ("port".to_owned(), optional_string(finding.port())),
        ("service".to_owned(), optional_string(finding.service())),
        ("protocol".to_owned(), optional_string(finding.protocol())),
        ("family".to_owned(), optional_string(finding.family())),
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
