//! JWK/JWKS reports.

use std::fmt::Write as _;
use std::path::{Path, PathBuf};

use crate::jwk::{JwkFinding, JwkSet};
use crate::report::json::{JsonValue, render as render_json};
use crate::sanitize::strip_terminal_controls;

/// One JWK/JWKS file and its audited keys.
#[derive(Debug)]
#[non_exhaustive]
pub struct JwkFileResult {
    path: PathBuf,
    set: JwkSet,
}

impl JwkFileResult {
    /// Creates a JWK result.
    #[inline]
    #[must_use]
    pub const fn new(path: PathBuf, set: JwkSet) -> Self {
        Self { path, set }
    }

    /// Returns the source path.
    #[inline]
    #[must_use]
    pub fn path(&self) -> &Path {
        &self.path
    }

    /// Returns the audited key set.
    #[inline]
    #[must_use]
    pub const fn set(&self) -> &JwkSet {
        &self.set
    }
}

/// Renders JWK results as terminal text.
#[inline]
#[must_use]
pub fn render_text(results: &[JwkFileResult]) -> String {
    let mut output = String::new();
    for result in results {
        let path = clean(&result.path.display().to_string());
        let _ = writeln!(
            output,
            "{path} keys={} warnings={}",
            result.set().keys().len(),
            result.set().warnings().len()
        );
        for warning in result.set().warnings() {
            let _ = writeln!(output, "  warning: {}", clean(warning));
        }
        for key in result.set().keys() {
            let _ = writeln!(
                output,
                "  jwk kid={} kty={} crv={} alg={} use={} bits={} x5c={} private={}",
                clean(key.kid().unwrap_or("-")),
                clean(key.kty()),
                clean(key.crv().unwrap_or("-")),
                clean(key.alg().unwrap_or("-")),
                clean(key.use_().unwrap_or("-")),
                key.key_bits()
                    .map_or_else(|| "-".to_owned(), |bits| bits.to_string()),
                key.x5c_count(),
                if key.has_private_material() {
                    "yes"
                } else {
                    "no"
                }
            );
            for finding in key.findings() {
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

/// Renders JWK results as JSON.
#[inline]
#[must_use]
pub fn render_json_report(results: &[JwkFileResult]) -> String {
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
                            .set()
                            .keys()
                            .iter()
                            .map(|key| {
                                JsonValue::Object(vec![
                                    ("kid".to_owned(), string(key.kid().unwrap_or("-"))),
                                    ("kty".to_owned(), string(key.kty())),
                                    ("crv".to_owned(), string(key.crv().unwrap_or("-"))),
                                    ("alg".to_owned(), string(key.alg().unwrap_or("-"))),
                                    ("use".to_owned(), string(key.use_().unwrap_or("-"))),
                                    (
                                        "key_ops".to_owned(),
                                        JsonValue::Array(
                                            key.key_ops()
                                                .iter()
                                                .map(|operation| string(operation))
                                                .collect(),
                                        ),
                                    ),
                                    (
                                        "key_bits".to_owned(),
                                        key.key_bits().map_or(JsonValue::Null, |bits| {
                                            JsonValue::Number(
                                                u64::try_from(bits).unwrap_or(u64::MAX),
                                            )
                                        }),
                                    ),
                                    (
                                        "x5c_count".to_owned(),
                                        JsonValue::Number(
                                            u64::try_from(key.x5c_count()).unwrap_or(u64::MAX),
                                        ),
                                    ),
                                    (
                                        "private_material".to_owned(),
                                        JsonValue::Bool(key.has_private_material()),
                                    ),
                                    (
                                        "findings".to_owned(),
                                        JsonValue::Array(
                                            key.findings().iter().map(finding_json).collect(),
                                        ),
                                    ),
                                ])
                            })
                            .collect(),
                    ),
                ),
                (
                    "warnings".to_owned(),
                    JsonValue::Array(
                        result
                            .set()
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

fn finding_json(finding: &JwkFinding) -> JsonValue {
    JsonValue::Object(vec![
        ("code".to_owned(), string(finding.code())),
        ("severity".to_owned(), string(finding.severity().as_str())),
        ("title".to_owned(), string(finding.title())),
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

    use super::{JwkFileResult, render_json_report, render_text};
    use crate::jwk::parse_jwk_set;

    #[test]
    fn renders_jwk_results() {
        let set = parse_jwk_set(br#"{"kty":"EC","kid":"ec-1","crv":"P-256","x":"AA","y":"AA"}"#)
            .expect("jwk");
        let results = vec![JwkFileResult::new("key.jwk.json".into(), set)];
        let text = render_text(&results);
        assert!(text.starts_with("key.jwk.json keys=1"));
        assert!(text.contains("kid=ec-1"));
        assert!(text.contains("bits=256"));
        let json = render_json_report(&results);
        assert!(json.starts_with("[{\"path\":\"key.jwk.json\""));
        assert!(json.contains("\"key_bits\":256"));
    }
}
