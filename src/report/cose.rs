//! COSE artifact reports.

use std::fmt::Write as _;
use std::path::{Path, PathBuf};

use crate::cose::{CoseArtifact, CoseFinding, CoseKey, CoseVerification};
use crate::report::json::{JsonValue, render as render_json};
use crate::sanitize::strip_terminal_controls;

/// One COSE file and its audit.
#[derive(Debug)]
#[non_exhaustive]
pub struct CoseFileResult {
    path: PathBuf,
    artifact: CoseArtifact,
    verification: Option<CoseVerification>,
}

impl CoseFileResult {
    /// Creates a COSE result.
    #[inline]
    #[must_use]
    pub const fn new(path: PathBuf, artifact: CoseArtifact) -> Self {
        Self {
            path,
            artifact,
            verification: None,
        }
    }

    /// Creates a COSE result with a verification outcome.
    #[inline]
    #[must_use]
    pub const fn with_verification(
        path: PathBuf,
        artifact: CoseArtifact,
        verification: CoseVerification,
    ) -> Self {
        Self {
            path,
            artifact,
            verification: Some(verification),
        }
    }

    /// Returns the source path.
    #[inline]
    #[must_use]
    pub fn path(&self) -> &Path {
        &self.path
    }

    /// Returns the parsed artifact.
    #[inline]
    #[must_use]
    pub const fn artifact(&self) -> &CoseArtifact {
        &self.artifact
    }

    /// Returns the verification outcome when a key was supplied.
    #[inline]
    #[must_use]
    pub const fn verification(&self) -> Option<CoseVerification> {
        self.verification
    }
}

/// Renders COSE results as terminal text.
#[inline]
#[must_use]
pub fn render_text(results: &[CoseFileResult]) -> String {
    let mut output = String::new();
    for result in results {
        let path = clean(&result.path.display().to_string());
        let artifact = result.artifact();
        let _ = writeln!(
            output,
            "{path} kind={} alg={} kid_len={} payload={} signature={} ciphertext={} keys={} verify={} findings={}",
            artifact.kind().as_str(),
            artifact.algorithm_name(),
            artifact
                .kid_len()
                .map_or_else(|| "-".to_owned(), |len| len.to_string()),
            artifact
                .payload_len()
                .map_or_else(|| "-".to_owned(), |len| len.to_string()),
            artifact
                .signature_len()
                .map_or_else(|| "-".to_owned(), |len| len.to_string()),
            artifact
                .ciphertext_len()
                .map_or_else(|| "-".to_owned(), |len| len.to_string()),
            artifact.keys().len(),
            result
                .verification()
                .map_or("-", |verification| verification.as_str()),
            artifact.findings().len()
        );
        for key in artifact.keys() {
            let _ = writeln!(
                output,
                "  key kty={} alg={} curve={} bits={} kid_len={} private={}",
                key.kty()
                    .map_or_else(|| "-".to_owned(), |value| value.to_string()),
                key.algorithm_name(),
                key.curve_name(),
                key.key_bits()
                    .map_or_else(|| "-".to_owned(), |bits| bits.to_string()),
                key.kid_len()
                    .map_or_else(|| "-".to_owned(), |len| len.to_string()),
                if key.has_private_material() {
                    "yes"
                } else {
                    "no"
                }
            );
            for finding in key.findings() {
                let _ = writeln!(output, "    {}", finding_line(finding));
            }
        }
        for finding in artifact.findings() {
            let _ = writeln!(output, "    {}", finding_line(finding));
        }
    }
    output
}

/// Renders COSE results as JSON.
#[inline]
#[must_use]
pub fn render_json_report(results: &[CoseFileResult]) -> String {
    let entries = results
        .iter()
        .map(|result| {
            let artifact = result.artifact();
            JsonValue::Object(vec![
                (
                    "path".to_owned(),
                    string(&result.path.display().to_string()),
                ),
                ("kind".to_owned(), string(artifact.kind().as_str())),
                ("algorithm".to_owned(), string(artifact.algorithm_name())),
                (
                    "algorithm_id".to_owned(),
                    artifact.algorithm().map_or(JsonValue::Null, |value| {
                        JsonValue::String(value.to_string())
                    }),
                ),
                (
                    "kid_len".to_owned(),
                    artifact.kid_len().map_or(JsonValue::Null, |len| {
                        JsonValue::Number(u64::try_from(len).unwrap_or(u64::MAX))
                    }),
                ),
                (
                    "payload_len".to_owned(),
                    artifact.payload_len().map_or(JsonValue::Null, |len| {
                        JsonValue::Number(u64::try_from(len).unwrap_or(u64::MAX))
                    }),
                ),
                (
                    "signature_len".to_owned(),
                    artifact.signature_len().map_or(JsonValue::Null, |len| {
                        JsonValue::Number(u64::try_from(len).unwrap_or(u64::MAX))
                    }),
                ),
                (
                    "ciphertext_len".to_owned(),
                    artifact.ciphertext_len().map_or(JsonValue::Null, |len| {
                        JsonValue::Number(u64::try_from(len).unwrap_or(u64::MAX))
                    }),
                ),
                (
                    "keys".to_owned(),
                    JsonValue::Array(artifact.keys().iter().map(key_json).collect()),
                ),
                (
                    "verification".to_owned(),
                    result
                        .verification()
                        .map_or(JsonValue::Null, |verification| {
                            string(verification.as_str())
                        }),
                ),
                (
                    "findings".to_owned(),
                    JsonValue::Array(artifact.findings().iter().map(finding_json).collect()),
                ),
            ])
        })
        .collect();

    render_json(&JsonValue::Array(entries))
}

fn key_json(key: &CoseKey) -> JsonValue {
    JsonValue::Object(vec![
        (
            "kty".to_owned(),
            key.kty().map_or(JsonValue::Null, |value| {
                JsonValue::Number(u64::try_from(value).unwrap_or(0))
            }),
        ),
        ("algorithm".to_owned(), string(key.algorithm_name())),
        ("curve".to_owned(), string(key.curve_name())),
        (
            "key_bits".to_owned(),
            key.key_bits().map_or(JsonValue::Null, |bits| {
                JsonValue::Number(u64::try_from(bits).unwrap_or(u64::MAX))
            }),
        ),
        (
            "kid_len".to_owned(),
            key.kid_len().map_or(JsonValue::Null, |len| {
                JsonValue::Number(u64::try_from(len).unwrap_or(u64::MAX))
            }),
        ),
        (
            "private_material".to_owned(),
            JsonValue::Bool(key.has_private_material()),
        ),
        (
            "findings".to_owned(),
            JsonValue::Array(key.findings().iter().map(finding_json).collect()),
        ),
    ])
}

fn finding_json(finding: &CoseFinding) -> JsonValue {
    JsonValue::Object(vec![
        ("code".to_owned(), string(finding.code())),
        ("title".to_owned(), string(finding.title())),
        ("severity".to_owned(), string(finding.severity().as_str())),
        ("detail".to_owned(), string(finding.detail())),
    ])
}

fn finding_line(finding: &CoseFinding) -> String {
    format!(
        "[{}] {}: {}",
        finding.severity().as_str(),
        clean(finding.code()),
        clean(finding.detail())
    )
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

    use super::{CoseFileResult, render_json_report, render_text};
    use crate::cose::audit_cose;

    #[test]
    fn renders_cose_key() {
        let mut data = vec![0xa4, 0x01, 0x01, 0x03, 0x27, 0x20, 0x06, 0x21, 0x58, 0x20];
        data.extend_from_slice(&[0_u8; 32]);
        let artifact = audit_cose(&data).expect("cose");
        let results = vec![CoseFileResult::new("key.cose".into(), artifact)];
        let text = render_text(&results);
        assert!(text.starts_with("key.cose kind=key"));
        assert!(text.contains("curve=Ed25519"));
        let json = render_json_report(&results);
        assert!(json.starts_with("[{\"path\":\"key.cose\""));
        assert!(json.contains("\"kind\":\"key\""));
    }
}
