//! TPM 2.0 public-area reports.

use std::fmt::Write as _;
use std::path::{Path, PathBuf};

use crate::report::json::{JsonValue, render as render_json};
use crate::sanitize::strip_terminal_controls;
use crate::tpm::{TpmFinding, TpmPublic};

/// One TPM public area and its audit.
#[derive(Debug)]
#[non_exhaustive]
pub struct TpmFileResult {
    path: PathBuf,
    public: TpmPublic,
}

impl TpmFileResult {
    /// Creates a TPM result.
    #[inline]
    #[must_use]
    pub const fn new(path: PathBuf, public: TpmPublic) -> Self {
        Self { path, public }
    }

    /// Returns the source path.
    #[inline]
    #[must_use]
    pub fn path(&self) -> &Path {
        &self.path
    }

    /// Returns the parsed public area.
    #[inline]
    #[must_use]
    pub const fn public(&self) -> &TpmPublic {
        &self.public
    }
}

/// Renders TPM results as terminal text.
#[inline]
#[must_use]
pub fn render_text(results: &[TpmFileResult]) -> String {
    let mut output = String::new();
    for result in results {
        let path = clean(&result.path.display().to_string());
        let public = result.public();
        let _ = writeln!(
            output,
            "{path} type={} name_alg={} attrs=0x{:08x} policy={} bits={} exponent={} curve={} scheme={} scheme_hash={} unique={} sign={} decrypt={} restricted={} fixed_tpm={} fixed_parent={} findings={}",
            public.key_type().as_str(),
            public.name_algorithm_name(),
            public.object_attributes(),
            public.auth_policy_len(),
            public
                .key_bits()
                .map_or_else(|| "-".to_owned(), |bits| bits.to_string()),
            public
                .exponent()
                .map_or_else(|| "-".to_owned(), |value| value.to_string()),
            public.curve().map_or("-", |_| public.curve_name()),
            public.scheme_name(),
            public
                .scheme_hash()
                .map_or_else(|| "-".to_owned(), |value| format!("0x{value:04x}")),
            public.unique_len(),
            if public.can_sign() { "yes" } else { "no" },
            if public.can_decrypt() { "yes" } else { "no" },
            if public.restricted() { "yes" } else { "no" },
            if public.fixed_tpm() { "yes" } else { "no" },
            if public.fixed_parent() { "yes" } else { "no" },
            public.findings().len()
        );
        for finding in public.findings() {
            let _ = writeln!(
                output,
                "    [{}] {}: {}",
                finding.severity().as_str(),
                clean(finding.code()),
                clean(finding.detail())
            );
        }
    }
    output
}

/// Renders TPM results as JSON.
#[inline]
#[must_use]
pub fn render_json_report(results: &[TpmFileResult]) -> String {
    let entries = results
        .iter()
        .map(|result| {
            let public = result.public();
            JsonValue::Object(vec![
                (
                    "path".to_owned(),
                    string(&result.path.display().to_string()),
                ),
                ("type".to_owned(), string(public.key_type().as_str())),
                (
                    "name_algorithm".to_owned(),
                    JsonValue::Number(u64::from(public.name_algorithm())),
                ),
                (
                    "name_algorithm_name".to_owned(),
                    string(public.name_algorithm_name()),
                ),
                (
                    "object_attributes".to_owned(),
                    string(&format!("0x{:08x}", public.object_attributes())),
                ),
                (
                    "auth_policy_len".to_owned(),
                    JsonValue::Number(u64::try_from(public.auth_policy_len()).unwrap_or(u64::MAX)),
                ),
                (
                    "key_bits".to_owned(),
                    public.key_bits().map_or(JsonValue::Null, |bits| {
                        JsonValue::Number(u64::try_from(bits).unwrap_or(u64::MAX))
                    }),
                ),
                (
                    "exponent".to_owned(),
                    public
                        .exponent()
                        .map_or(JsonValue::Null, |value| JsonValue::Number(u64::from(value))),
                ),
                (
                    "curve".to_owned(),
                    public
                        .curve()
                        .map_or(JsonValue::Null, |value| JsonValue::Number(u64::from(value))),
                ),
                ("curve_name".to_owned(), string(public.curve_name())),
                ("scheme".to_owned(), string(public.scheme_name())),
                (
                    "scheme_hash".to_owned(),
                    public
                        .scheme_hash()
                        .map_or(JsonValue::Null, |value| JsonValue::Number(u64::from(value))),
                ),
                (
                    "unique_len".to_owned(),
                    JsonValue::Number(u64::try_from(public.unique_len()).unwrap_or(u64::MAX)),
                ),
                ("sign".to_owned(), JsonValue::Bool(public.can_sign())),
                ("decrypt".to_owned(), JsonValue::Bool(public.can_decrypt())),
                (
                    "restricted".to_owned(),
                    JsonValue::Bool(public.restricted()),
                ),
                ("fixed_tpm".to_owned(), JsonValue::Bool(public.fixed_tpm())),
                (
                    "fixed_parent".to_owned(),
                    JsonValue::Bool(public.fixed_parent()),
                ),
                (
                    "findings".to_owned(),
                    JsonValue::Array(public.findings().iter().map(finding_json).collect()),
                ),
            ])
        })
        .collect();

    render_json(&JsonValue::Array(entries))
}

fn finding_json(finding: &TpmFinding) -> JsonValue {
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

    use super::{TpmFileResult, render_json_report, render_text};
    use crate::tpm::parse_tpm_public;

    #[test]
    fn renders_tpm_public_area() {
        let public = parse_tpm_public(include_bytes!("../../tests/fixtures/tpm_rsa_public.bin"))
            .expect("tpm");
        let results = vec![TpmFileResult::new("tpm.bin".into(), public)];
        let text = render_text(&results);
        assert!(text.starts_with("tpm.bin type=rsa"), "{text}");
        assert!(text.contains("name_alg=SHA-256"), "{text}");
        assert!(text.contains("bits=2048"), "{text}");
        let json = render_json_report(&results);
        assert!(json.starts_with("[{\"path\":\"tpm.bin\""), "{json}");
        assert!(json.contains("\"type\":\"rsa\""), "{json}");
    }
}
