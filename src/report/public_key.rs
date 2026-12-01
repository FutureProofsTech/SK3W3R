//! Offline public-key reports.

use std::fmt::Write as _;
use std::path::{Path, PathBuf};

use crate::public_key::PublicKeyEntry;
use crate::report::json::{JsonValue, render as render_json};
use crate::sanitize::strip_terminal_controls;

/// One public-key file and its audited entries.
#[derive(Debug)]
#[non_exhaustive]
pub struct PublicKeyFileResult {
    path: PathBuf,
    entries: Vec<PublicKeyEntry>,
}

impl PublicKeyFileResult {
    /// Creates a public-key result.
    #[inline]
    #[must_use]
    pub const fn new(path: PathBuf, entries: Vec<PublicKeyEntry>) -> Self {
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
    pub fn entries(&self) -> &[PublicKeyEntry] {
        &self.entries
    }
}

/// Renders public-key results as terminal text.
#[inline]
#[must_use]
pub fn render_text(results: &[PublicKeyFileResult]) -> String {
    let mut output = String::new();
    for result in results {
        let path = clean(&result.path.display().to_string());
        let _ = writeln!(output, "{path} keys={}", result.entries.len());
        for entry in result.entries() {
            let algorithm = entry.key().algorithm().unwrap_or("-");
            let bits = entry
                .key()
                .key_bits()
                .map_or_else(|| "-".to_owned(), |bits| bits.to_string());
            let curve = entry.key().curve().unwrap_or("-");
            let exponent = entry
                .key()
                .rsa_exponent()
                .map_or_else(|| "-".to_owned(), |exponent| exponent.to_string());
            let _ = writeln!(
                output,
                "  key algorithm={algorithm} bits={bits} curve={curve} exponent={exponent} der_len={}",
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

/// Renders public-key results as JSON.
#[inline]
#[must_use]
pub fn render_json_report(results: &[PublicKeyFileResult]) -> String {
    let entries = results
        .iter()
        .map(|result| {
            JsonValue::Object(vec![
                (
                    "path".to_owned(),
                    string(&result.path.display().to_string()),
                ),
                (
                    "keys".to_owned(),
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
                                        "algorithm".to_owned(),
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
                                        "rsa_exponent".to_owned(),
                                        entry
                                            .key()
                                            .rsa_exponent()
                                            .map_or(JsonValue::Null, |exponent| {
                                                JsonValue::Number(u64::from(exponent))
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

    use super::{PublicKeyFileResult, render_json_report, render_text};
    use crate::public_key::audit_public_key_file;

    #[test]
    fn renders_public_key_results() {
        let entries =
            audit_public_key_file(include_bytes!("../../tests/fixtures/public_rsa.spki.pem"))
                .expect("key");
        let results = vec![PublicKeyFileResult::new("public.pem".into(), entries)];
        let text = render_text(&results);
        assert!(text.starts_with("public.pem keys=1"));
        assert!(text.contains("algorithm=rsaEncryption"));
        let json = render_json_report(&results);
        assert!(json.starts_with("[{\"path\":\"public.pem\""));
        assert!(json.contains("\"key_bits\":2048"));
    }
}
