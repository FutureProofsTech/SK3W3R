//! Offline CSR reports.

use std::fmt::Write as _;
use std::path::{Path, PathBuf};

use crate::csr::CsrEntry;
use crate::report::json::{JsonValue, render as render_json};
use crate::sanitize::strip_terminal_controls;

/// One CSR file and its audited entries.
#[derive(Debug)]
#[non_exhaustive]
pub struct CsrFileResult {
    path: PathBuf,
    entries: Vec<CsrEntry>,
}

impl CsrFileResult {
    /// Creates a CSR result.
    #[inline]
    #[must_use]
    pub const fn new(path: PathBuf, entries: Vec<CsrEntry>) -> Self {
        Self { path, entries }
    }

    /// Returns the source path.
    #[inline]
    #[must_use]
    pub fn path(&self) -> &Path {
        &self.path
    }

    /// Returns audited entries.
    #[inline]
    #[must_use]
    pub fn entries(&self) -> &[CsrEntry] {
        &self.entries
    }
}

/// Renders CSR results as terminal text.
#[inline]
#[must_use]
pub fn render_text(results: &[CsrFileResult]) -> String {
    let mut output = String::new();
    for result in results {
        let path = clean(&result.path.display().to_string());
        let _ = writeln!(output, "{path} requests={}", result.entries.len());
        for entry in result.entries() {
            let cn = entry.subject_cn().map_or_else(|| "-".to_owned(), clean);
            let key = entry.key().algorithm().unwrap_or("-");
            let bits = entry
                .key()
                .key_bits()
                .map_or_else(|| "-".to_owned(), |bits| bits.to_string());
            let curve = entry.key().curve().unwrap_or("-");
            let signature = entry.signature_algorithm().unwrap_or("-");
            let _ = writeln!(
                output,
                "  csr cn={cn} key={key} bits={bits} curve={curve} sig={signature} sig_valid={} der_len={}",
                entry
                    .signature_valid()
                    .map_or("-", |valid| if valid { "yes" } else { "no" }),
                entry.der_len()
            );
            for finding in entry.risk().findings() {
                let _ = writeln!(
                    output,
                    "    [{}] {}: {}",
                    finding.severity().as_str(),
                    finding.code(),
                    clean(finding.detail())
                );
            }
        }
    }
    output
}

/// Renders CSR results as JSON.
#[inline]
#[must_use]
pub fn render_json_report(results: &[CsrFileResult]) -> String {
    let entries = results
        .iter()
        .map(|result| {
            JsonValue::Object(vec![
                (
                    "path".to_owned(),
                    string(&result.path.display().to_string()),
                ),
                (
                    "requests".to_owned(),
                    JsonValue::Array(
                        result
                            .entries()
                            .iter()
                            .map(|entry| {
                                let findings = entry
                                    .risk()
                                    .findings()
                                    .iter()
                                    .map(|finding| {
                                        JsonValue::Object(vec![
                                            ("code".to_owned(), string(finding.code())),
                                            (
                                                "severity".to_owned(),
                                                string(finding.severity().as_str()),
                                            ),
                                            ("title".to_owned(), string(finding.title())),
                                            ("detail".to_owned(), string(finding.detail())),
                                        ])
                                    })
                                    .collect();
                                JsonValue::Object(vec![
                                    (
                                        "subject_cn".to_owned(),
                                        string(entry.subject_cn().unwrap_or("-")),
                                    ),
                                    (
                                        "key_algorithm".to_owned(),
                                        string(entry.key().algorithm().unwrap_or("-")),
                                    ),
                                    (
                                        "key_bits".to_owned(),
                                        entry.key().key_bits().map_or(JsonValue::Null, |bits| {
                                            JsonValue::Number(
                                                u64::try_from(bits).unwrap_or(u64::MAX),
                                            )
                                        }),
                                    ),
                                    (
                                        "curve".to_owned(),
                                        string(entry.key().curve().unwrap_or("-")),
                                    ),
                                    (
                                        "signature_algorithm".to_owned(),
                                        string(entry.signature_algorithm().unwrap_or("-")),
                                    ),
                                    (
                                        "signature_valid".to_owned(),
                                        entry.signature_valid().map_or(JsonValue::Null, |valid| {
                                            JsonValue::Bool(valid)
                                        }),
                                    ),
                                    (
                                        "der_len".to_owned(),
                                        JsonValue::Number(
                                            u64::try_from(entry.der_len()).unwrap_or(u64::MAX),
                                        ),
                                    ),
                                    ("findings".to_owned(), JsonValue::Array(findings)),
                                ])
                            })
                            .collect(),
                    ),
                ),
            ])
        })
        .collect();

    render_json(&JsonValue::Array(entries))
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

    use super::{CsrFileResult, render_json_report, render_text};
    use crate::csr::audit_csr_file;

    #[test]
    fn renders_csr_results() {
        let entries = audit_csr_file(include_bytes!("../../tests/fixtures/request_rsa.csr.pem"))
            .expect("csr");
        let results = vec![CsrFileResult::new("request.csr.pem".into(), entries)];
        let text = render_text(&results);
        assert!(text.starts_with("request.csr.pem requests=1"));
        assert!(text.contains("cn=csr.example"));
        assert!(text.contains("sig_valid=yes"));
        let json = render_json_report(&results);
        assert!(json.starts_with("[{\"path\":\"request.csr.pem\""));
        assert!(json.contains("\"signature_valid\":true"));
    }
}
