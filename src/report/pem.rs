//! PEM block classification reports.

use std::fmt::Write as _;
use std::path::{Path, PathBuf};

use crate::pem::{PemAudit, PemBlock, PemFinding};
use crate::report::json::{JsonValue, render as render_json};
use crate::sanitize::strip_terminal_controls;

/// One PEM file and its classification.
#[derive(Debug)]
#[non_exhaustive]
pub struct PemFileResult {
    path: PathBuf,
    audit: PemAudit,
}

impl PemFileResult {
    /// Creates a PEM result.
    #[inline]
    #[must_use]
    pub const fn new(path: PathBuf, audit: PemAudit) -> Self {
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
    pub const fn audit(&self) -> &PemAudit {
        &self.audit
    }
}

/// Renders PEM results as terminal text.
#[inline]
#[must_use]
pub fn render_text(results: &[PemFileResult]) -> String {
    let mut output = String::new();
    for result in results {
        let path = clean(&result.path.display().to_string());
        let _ = writeln!(
            output,
            "{path} blocks={} warnings={}",
            result.audit().blocks().len(),
            result.audit().warnings().len()
        );
        for warning in result.audit().warnings() {
            let _ = writeln!(output, "  warning: {}", clean(warning));
        }
        for block in result.audit().blocks() {
            let _ = writeln!(
                output,
                "  line={} label={} kind={} der_len={} encrypted={} findings={}",
                block.line(),
                clean(block.label()),
                block.kind().as_str(),
                block.der_len(),
                block.encrypted(),
                block.findings().len()
            );
            for finding in block.findings() {
                let _ = writeln!(
                    output,
                    "    [{}] {}: {}",
                    finding.severity().as_str(),
                    clean(finding.code()),
                    clean(finding.detail())
                );
            }
        }
    }
    output
}

/// Renders PEM results as JSON.
#[inline]
#[must_use]
pub fn render_json_report(results: &[PemFileResult]) -> String {
    let entries = results
        .iter()
        .map(|result| {
            JsonValue::Object(vec![
                (
                    "path".to_owned(),
                    string(&result.path.display().to_string()),
                ),
                (
                    "blocks".to_owned(),
                    JsonValue::Array(result.audit().blocks().iter().map(block_json).collect()),
                ),
                (
                    "warnings".to_owned(),
                    JsonValue::Array(
                        result
                            .audit()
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

fn block_json(block: &PemBlock) -> JsonValue {
    JsonValue::Object(vec![
        (
            "line".to_owned(),
            JsonValue::Number(u64::try_from(block.line()).unwrap_or(u64::MAX)),
        ),
        ("label".to_owned(), string(block.label())),
        ("kind".to_owned(), string(block.kind().as_str())),
        (
            "der_len".to_owned(),
            JsonValue::Number(u64::try_from(block.der_len()).unwrap_or(u64::MAX)),
        ),
        ("encrypted".to_owned(), JsonValue::Bool(block.encrypted())),
        (
            "findings".to_owned(),
            JsonValue::Array(block.findings().iter().map(finding_json).collect()),
        ),
    ])
}

fn finding_json(finding: &PemFinding) -> JsonValue {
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
    #![allow(
        clippy::arithmetic_side_effects,
        clippy::expect_used,
        clippy::indexing_slicing,
        clippy::panic,
        clippy::unwrap_used
    )]

    use super::{PemFileResult, render_json_report, render_text};
    use crate::pem::audit_pem;

    const SAMPLE: &str = "\
-----BEGIN CERTIFICATE-----
AQID
-----END CERTIFICATE-----
-----BEGIN PRIVATE KEY-----
BAUG
-----END PRIVATE KEY-----
";

    #[test]
    fn renders_pem_blocks() {
        let audit = audit_pem(SAMPLE.as_bytes()).expect("pem");
        let results = vec![PemFileResult::new("bundle.pem".into(), audit)];
        let text = render_text(&results);
        assert!(text.starts_with("bundle.pem blocks=2"), "{text}");
        assert!(text.contains("kind=certificate"), "{text}");
        assert!(text.contains("kind=private-key"), "{text}");
        let json = render_json_report(&results);
        assert!(json.starts_with("[{\"path\":\"bundle.pem\""), "{json}");
        assert!(json.contains("\"kind\":\"private-key\""), "{json}");
    }
}
