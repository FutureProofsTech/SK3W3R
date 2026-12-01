//! TPM attestation reports.

use std::fmt::Write as _;
use std::path::{Path, PathBuf};

use crate::report::json::{JsonValue, render as render_json};
use crate::sanitize::strip_terminal_controls;
use crate::tpm_attest::{TpmAttestFinding, TpmAttestation, TpmPcrSelection};

/// One TPM attestation and its audit.
#[derive(Debug)]
#[non_exhaustive]
pub struct TpmAttestFileResult {
    path: PathBuf,
    attestation: TpmAttestation,
}

impl TpmAttestFileResult {
    /// Creates a result.
    #[inline]
    #[must_use]
    pub const fn new(path: PathBuf, attestation: TpmAttestation) -> Self {
        Self { path, attestation }
    }

    /// Returns the path.
    #[inline]
    #[must_use]
    pub fn path(&self) -> &Path {
        &self.path
    }

    /// Returns the attestation.
    #[inline]
    #[must_use]
    pub const fn attestation(&self) -> &TpmAttestation {
        &self.attestation
    }
}

/// Renders TPM attestations as terminal text.
#[inline]
#[must_use]
pub fn render_text(results: &[TpmAttestFileResult]) -> String {
    let mut output = String::new();
    for result in results {
        let path = clean(&result.path.display().to_string());
        let attestation = result.attestation();
        let _ = writeln!(
            output,
            "{path} kind={} signer_len={} extra_len={} clock={} reset={} restart={} safe={} firmware=0x{:016x} digest_len={} pcr_selections={} findings={}",
            attestation.kind().as_str(),
            attestation.qualified_signer_len(),
            attestation.extra_data_len(),
            attestation.clock(),
            attestation.reset_count(),
            attestation.restart_count(),
            attestation.safe(),
            attestation.firmware_version(),
            attestation
                .attest_digest_len()
                .map_or_else(|| "-".to_owned(), |value| value.to_string()),
            attestation.pcr_selections().len(),
            attestation.findings().len()
        );
        for selection in attestation.pcr_selections() {
            let _ = writeln!(
                output,
                "  pcr hash=0x{:04x} select_len={}",
                selection.hash_algorithm(),
                selection.select_len()
            );
        }
        for finding in attestation.findings() {
            let _ = writeln!(output, "  {}", finding_line(finding));
        }
    }
    output
}

/// Renders TPM attestations as JSON.
#[inline]
#[must_use]
pub fn render_json_report(results: &[TpmAttestFileResult]) -> String {
    let entries = results
        .iter()
        .map(|result| {
            let attestation = result.attestation();
            JsonValue::Object(vec![
                (
                    "path".to_owned(),
                    string(&result.path.display().to_string()),
                ),
                ("kind".to_owned(), string(attestation.kind().as_str())),
                (
                    "qualified_signer_len".to_owned(),
                    JsonValue::Number(
                        u64::try_from(attestation.qualified_signer_len()).unwrap_or(u64::MAX),
                    ),
                ),
                (
                    "extra_data_len".to_owned(),
                    JsonValue::Number(
                        u64::try_from(attestation.extra_data_len()).unwrap_or(u64::MAX),
                    ),
                ),
                ("clock".to_owned(), JsonValue::Number(attestation.clock())),
                (
                    "reset_count".to_owned(),
                    JsonValue::Number(u64::from(attestation.reset_count())),
                ),
                (
                    "restart_count".to_owned(),
                    JsonValue::Number(u64::from(attestation.restart_count())),
                ),
                ("safe".to_owned(), JsonValue::Bool(attestation.safe())),
                (
                    "firmware_version".to_owned(),
                    JsonValue::Number(attestation.firmware_version()),
                ),
                (
                    "attest_digest_len".to_owned(),
                    attestation
                        .attest_digest_len()
                        .map_or(JsonValue::Null, |value| {
                            JsonValue::Number(u64::try_from(value).unwrap_or(u64::MAX))
                        }),
                ),
                (
                    "pcr_selections".to_owned(),
                    JsonValue::Array(
                        attestation
                            .pcr_selections()
                            .iter()
                            .map(selection_json)
                            .collect(),
                    ),
                ),
                (
                    "findings".to_owned(),
                    JsonValue::Array(attestation.findings().iter().map(finding_json).collect()),
                ),
            ])
        })
        .collect();
    render_json(&JsonValue::Array(entries))
}

fn selection_json(selection: &TpmPcrSelection) -> JsonValue {
    JsonValue::Object(vec![
        (
            "hash_algorithm".to_owned(),
            JsonValue::Number(u64::from(selection.hash_algorithm())),
        ),
        (
            "select_len".to_owned(),
            JsonValue::Number(u64::try_from(selection.select_len()).unwrap_or(u64::MAX)),
        ),
    ])
}

fn finding_json(finding: &TpmAttestFinding) -> JsonValue {
    JsonValue::Object(vec![
        ("code".to_owned(), string(finding.code())),
        ("title".to_owned(), string(finding.title())),
        ("severity".to_owned(), string(finding.severity().as_str())),
        ("detail".to_owned(), string(finding.detail())),
    ])
}

fn finding_line(finding: &TpmAttestFinding) -> String {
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
    #![allow(clippy::expect_used, clippy::panic, clippy::unwrap_used)]

    use super::{TpmAttestFileResult, render_text};
    use crate::tpm_attest::parse_tpm_attest;

    fn quote() -> Vec<u8> {
        let mut data = Vec::new();
        data.extend_from_slice(&0xff54_4347_u32.to_be_bytes());
        data.extend_from_slice(&0x8018_u16.to_be_bytes());
        data.extend_from_slice(&0_u16.to_be_bytes());
        data.extend_from_slice(&5_u16.to_be_bytes());
        data.extend_from_slice(b"nonce");
        data.extend_from_slice(&0_u64.to_be_bytes());
        data.extend_from_slice(&0_u32.to_be_bytes());
        data.extend_from_slice(&0_u32.to_be_bytes());
        data.push(1);
        data.extend_from_slice(&0_u64.to_be_bytes());
        data.extend_from_slice(&1_u32.to_be_bytes());
        data.extend_from_slice(&0x000b_u16.to_be_bytes());
        data.push(3);
        data.extend_from_slice(&[1, 0, 0]);
        data.extend_from_slice(&32_u16.to_be_bytes());
        data.extend(std::iter::repeat_n(0_u8, 32));
        data
    }

    #[test]
    fn renders_tpm_quote() {
        let attestation = parse_tpm_attest(&quote()).expect("quote");
        let result = TpmAttestFileResult::new("quote.bin".into(), attestation);
        let text = render_text(&[result]);
        assert!(text.contains("kind=quote"), "{text}");
        assert!(text.contains("pcr hash=0x000b"), "{text}");
    }
}
