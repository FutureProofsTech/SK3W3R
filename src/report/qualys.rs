//! Qualys VM JSON import reports.

use std::fmt::Write as _;
use std::path::{Path, PathBuf};

use crate::imports::qualys::{QualysDocument, QualysFinding};
use crate::report::json::{JsonValue, render as render_json};
use crate::sanitize::strip_terminal_controls;

/// One Qualys file and its normalized document.
#[derive(Debug)]
#[non_exhaustive]
pub struct QualysFileResult {
    path: PathBuf,
    document: QualysDocument,
}

impl QualysFileResult {
    /// Creates a result.
    #[inline]
    #[must_use]
    pub const fn new(path: PathBuf, document: QualysDocument) -> Self {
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
    pub const fn document(&self) -> &QualysDocument {
        &self.document
    }
}

/// Renders Qualys imports as terminal text.
#[inline]
#[must_use]
pub fn render_text(results: &[QualysFileResult]) -> String {
    let mut output = String::new();
    for result in results {
        let document = result.document();
        let _ = writeln!(
            output,
            "{} findings={}",
            clean(&result.path.display().to_string()),
            document.findings().len()
        );
        for finding in document.findings() {
            let _ = writeln!(
                output,
                "  [{}] qid={} {} target={} addr={} port={} service={}",
                finding.severity().as_str(),
                clean(finding.qid()),
                clean(finding.title()),
                clean(finding.target()),
                clean(finding.address().unwrap_or("-")),
                clean(finding.port().unwrap_or("-")),
                clean(finding.service().unwrap_or("-"))
            );
        }
    }
    output
}

/// Renders Qualys imports as JSON.
#[inline]
#[must_use]
pub fn render_json_report(results: &[QualysFileResult]) -> String {
    let entries = results
        .iter()
        .map(|result| {
            JsonValue::Object(vec![
                (
                    "path".to_owned(),
                    string(&result.path.display().to_string()),
                ),
                (
                    "findings".to_owned(),
                    JsonValue::Array(
                        result
                            .document()
                            .findings()
                            .iter()
                            .map(finding_json)
                            .collect(),
                    ),
                ),
            ])
        })
        .collect();
    render_json(&JsonValue::Array(entries))
}

fn finding_json(finding: &QualysFinding) -> JsonValue {
    JsonValue::Object(vec![
        ("qid".to_owned(), string(finding.qid())),
        ("title".to_owned(), string(finding.title())),
        ("severity".to_owned(), string(finding.severity().as_str())),
        ("target".to_owned(), string(finding.target())),
        (
            "address".to_owned(),
            finding.address().map_or(JsonValue::Null, string),
        ),
        (
            "port".to_owned(),
            finding.port().map_or(JsonValue::Null, string),
        ),
        (
            "protocol".to_owned(),
            finding.protocol().map_or(JsonValue::Null, string),
        ),
        (
            "service".to_owned(),
            finding.service().map_or(JsonValue::Null, string),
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
