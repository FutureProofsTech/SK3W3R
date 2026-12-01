//! JWT/JWS/JWE reports.

use std::fmt::Write as _;
use std::path::{Path, PathBuf};

use crate::jwt::{JwtFile, JwtFinding, JwtVerification};
use crate::report::json::{JsonValue, render as render_json};
use crate::sanitize::strip_terminal_controls;

/// One JWT file and its audited tokens.
#[derive(Debug)]
#[non_exhaustive]
pub struct JwtFileResult {
    path: PathBuf,
    file: JwtFile,
    verifications: Option<Vec<JwtVerification>>,
}

impl JwtFileResult {
    /// Creates a JWT result.
    #[inline]
    #[must_use]
    pub const fn new(path: PathBuf, file: JwtFile) -> Self {
        Self {
            path,
            file,
            verifications: None,
        }
    }

    /// Creates a JWT result with per-token signature verification outcomes.
    #[inline]
    #[must_use]
    pub const fn with_verifications(
        path: PathBuf,
        file: JwtFile,
        verifications: Vec<JwtVerification>,
    ) -> Self {
        Self {
            path,
            file,
            verifications: Some(verifications),
        }
    }

    /// Returns the source path.
    #[inline]
    #[must_use]
    pub fn path(&self) -> &Path {
        &self.path
    }

    /// Returns the audited file.
    #[inline]
    #[must_use]
    pub const fn file(&self) -> &JwtFile {
        &self.file
    }

    /// Returns per-token verification outcomes when verification was requested.
    #[inline]
    #[must_use]
    pub fn verifications(&self) -> Option<&[JwtVerification]> {
        self.verifications.as_deref()
    }
}

/// Renders JWT results as terminal text.
#[inline]
#[must_use]
pub fn render_text(results: &[JwtFileResult]) -> String {
    let mut output = String::new();
    for result in results {
        let path = clean(&result.path.display().to_string());
        let _ = writeln!(
            output,
            "{path} tokens={} warnings={}",
            result.file().tokens().len(),
            result.file().warnings().len()
        );
        for warning in result.file().warnings() {
            let _ = writeln!(output, "  warning: {}", clean(warning));
        }
        for (index, token) in result.file().tokens().iter().enumerate() {
            let header = token.header();
            let claims = token.claims();
            let verification = result
                .verifications()
                .and_then(|values| values.get(index))
                .map_or("-", |value| value.as_str());
            let _ = writeln!(
                output,
                "  jwt kind={} alg={} typ={} kid={} enc={} sig_len={} payload_bytes={} verify={} sub={} iss={} aud={} exp={}",
                token.kind().as_str(),
                clean(header.alg().unwrap_or("-")),
                clean(header.typ().unwrap_or("-")),
                clean(header.kid().unwrap_or("-")),
                clean(header.enc().unwrap_or("-")),
                token.signature_len(),
                token.payload_bytes(),
                verification,
                clean(claims.and_then(|claims| claims.sub()).unwrap_or("-")),
                clean(claims.and_then(|claims| claims.iss()).unwrap_or("-")),
                clean(&claims.map_or_else(String::new, |claims| claims.aud().join(","))),
                claims
                    .and_then(crate::jwt::JwtClaims::exp)
                    .map_or_else(|| "-".to_owned(), |exp| exp.to_string())
            );
            for finding in token.findings() {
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

/// Renders JWT results as JSON.
#[inline]
#[must_use]
pub fn render_json_report(results: &[JwtFileResult]) -> String {
    let entries = results
        .iter()
        .map(|result| {
            JsonValue::Object(vec![
                (
                    "path".to_owned(),
                    string(&result.path.display().to_string()),
                ),
                (
                    "tokens".to_owned(),
                    JsonValue::Array(
                        result
                            .file()
                            .tokens()
                            .iter()
                            .enumerate()
                            .map(|(index, token)| {
                                let header = token.header();
                                let claims = token.claims();
                                let verification = result
                                    .verifications()
                                    .and_then(|values| values.get(index))
                                    .map_or(JsonValue::Null, |value| string(value.as_str()));
                                JsonValue::Object(vec![
                                    ("kind".to_owned(), string(token.kind().as_str())),
                                    ("alg".to_owned(), string(header.alg().unwrap_or("-"))),
                                    ("typ".to_owned(), string(header.typ().unwrap_or("-"))),
                                    ("kid".to_owned(), string(header.kid().unwrap_or("-"))),
                                    ("enc".to_owned(), string(header.enc().unwrap_or("-"))),
                                    (
                                        "crit".to_owned(),
                                        JsonValue::Array(
                                            header
                                                .crit()
                                                .iter()
                                                .map(|value| string(value))
                                                .collect(),
                                        ),
                                    ),
                                    ("jku".to_owned(), string(header.jku().unwrap_or("-"))),
                                    ("x5u".to_owned(), string(header.x5u().unwrap_or("-"))),
                                    (
                                        "x5c_count".to_owned(),
                                        JsonValue::Number(
                                            u64::try_from(header.x5c_count()).unwrap_or(u64::MAX),
                                        ),
                                    ),
                                    (
                                        "signature_len".to_owned(),
                                        JsonValue::Number(
                                            u64::try_from(token.signature_len())
                                                .unwrap_or(u64::MAX),
                                        ),
                                    ),
                                    (
                                        "payload_bytes".to_owned(),
                                        JsonValue::Number(
                                            u64::try_from(token.payload_bytes())
                                                .unwrap_or(u64::MAX),
                                        ),
                                    ),
                                    ("verification".to_owned(), verification),
                                    (
                                        "claims".to_owned(),
                                        claims.map_or(JsonValue::Null, claims_json),
                                    ),
                                    (
                                        "findings".to_owned(),
                                        JsonValue::Array(
                                            token.findings().iter().map(finding_json).collect(),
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
                            .file()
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

fn claims_json(claims: &crate::jwt::JwtClaims) -> JsonValue {
    JsonValue::Object(vec![
        ("iss".to_owned(), string(claims.iss().unwrap_or("-"))),
        ("sub".to_owned(), string(claims.sub().unwrap_or("-"))),
        (
            "aud".to_owned(),
            JsonValue::Array(claims.aud().iter().map(|value| string(value)).collect()),
        ),
        (
            "exp".to_owned(),
            claims.exp().map_or(JsonValue::Null, JsonValue::Number),
        ),
        (
            "nbf".to_owned(),
            claims.nbf().map_or(JsonValue::Null, JsonValue::Number),
        ),
        (
            "iat".to_owned(),
            claims.iat().map_or(JsonValue::Null, JsonValue::Number),
        ),
        ("jti".to_owned(), string(claims.jti().unwrap_or("-"))),
    ])
}

fn finding_json(finding: &JwtFinding) -> JsonValue {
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

    use super::{JwtFileResult, render_json_report, render_text};
    use crate::jwt::audit_jwt_file;

    #[test]
    fn renders_jwt_results() {
        let file = audit_jwt_file(b"eyJhbGciOiJub25lIn0.eyJzdWIiOiJhbGljZSJ9.").expect("jwt");
        let results = vec![JwtFileResult::new("token.jwt".into(), file)];
        let text = render_text(&results);
        assert!(text.starts_with("token.jwt tokens=1"));
        assert!(text.contains("alg=none"));
        assert!(text.contains("jwt_alg_none"));
        let json = render_json_report(&results);
        assert!(json.starts_with("[{\"path\":\"token.jwt\""));
        assert!(json.contains("\"alg\":\"none\""));
    }
}
