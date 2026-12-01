//! TPM 2.0 quote verification reports.

use std::fmt::Write as _;
use std::path::{Path, PathBuf};

use crate::report::json::{JsonValue, render as render_json};
use crate::sanitize::strip_terminal_controls;
use crate::tpm_quote::{TpmQuoteAudit, TpmQuoteFinding};

/// One TPM quote and its files.
#[derive(Debug)]
#[non_exhaustive]
pub struct TpmQuoteResult {
    attestation: PathBuf,
    signature: PathBuf,
    public: PathBuf,
    audit: TpmQuoteAudit,
}

impl TpmQuoteResult {
    /// Creates a result.
    #[inline]
    #[must_use]
    pub const fn new(
        attestation: PathBuf,
        signature: PathBuf,
        public: PathBuf,
        audit: TpmQuoteAudit,
    ) -> Self {
        Self {
            attestation,
            signature,
            public,
            audit,
        }
    }

    /// Returns the attestation path.
    #[inline]
    #[must_use]
    pub fn attestation(&self) -> &Path {
        &self.attestation
    }

    /// Returns the signature path.
    #[inline]
    #[must_use]
    pub fn signature_path(&self) -> &Path {
        &self.signature
    }

    /// Returns the public-area path.
    #[inline]
    #[must_use]
    pub fn public_path(&self) -> &Path {
        &self.public
    }

    /// Returns the audit.
    #[inline]
    #[must_use]
    pub const fn audit(&self) -> &TpmQuoteAudit {
        &self.audit
    }
}

/// Renders a TPM quote result as terminal text.
#[inline]
#[must_use]
pub fn render_text(result: &TpmQuoteResult) -> String {
    let audit = result.audit();
    let mut output = format!(
        "tpm-quote attestation={} signature={} public={} kind={} sig_alg=0x{:04x} hash_alg=0x{:04x} verification={} key={} findings={}\n",
        clean(&result.attestation().display().to_string()),
        clean(&result.signature_path().display().to_string()),
        clean(&result.public_path().display().to_string()),
        audit.attestation().kind().as_str(),
        audit.signature_algorithm(),
        audit.hash_algorithm(),
        audit.verification().as_str(),
        audit.public().key_type().as_str(),
        audit.findings().len()
    );
    let attestation = audit.attestation();
    let _ = writeln!(
        output,
        "  clock={} reset={} restart={} safe={} extra_len={} pcr_selections={} digest_len={}",
        attestation.clock(),
        attestation.reset_count(),
        attestation.restart_count(),
        attestation.safe(),
        attestation.extra_data_len(),
        attestation.pcr_selections().len(),
        attestation
            .attest_digest_len()
            .map_or_else(|| "-".to_owned(), |value| value.to_string())
    );
    for finding in audit.findings() {
        let _ = writeln!(
            output,
            "  [{}] {}: {}",
            finding.severity().as_str(),
            clean(finding.code()),
            clean(finding.detail())
        );
    }
    output
}

/// Renders a TPM quote result as JSON.
#[inline]
#[must_use]
pub fn render_json_report(result: &TpmQuoteResult) -> String {
    let audit = result.audit();
    let attestation = audit.attestation();
    render_json(&JsonValue::Object(vec![
        (
            "attestation".to_owned(),
            string(&result.attestation().display().to_string()),
        ),
        (
            "signature".to_owned(),
            string(&result.signature_path().display().to_string()),
        ),
        (
            "public".to_owned(),
            string(&result.public_path().display().to_string()),
        ),
        ("kind".to_owned(), string(attestation.kind().as_str())),
        (
            "signature_algorithm".to_owned(),
            JsonValue::Number(u64::from(audit.signature_algorithm())),
        ),
        (
            "hash_algorithm".to_owned(),
            JsonValue::Number(u64::from(audit.hash_algorithm())),
        ),
        (
            "verification".to_owned(),
            string(audit.verification().as_str()),
        ),
        (
            "key_type".to_owned(),
            string(audit.public().key_type().as_str()),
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
            "extra_data_len".to_owned(),
            JsonValue::Number(u64::try_from(attestation.extra_data_len()).unwrap_or(u64::MAX)),
        ),
        (
            "pcr_selections".to_owned(),
            JsonValue::Number(
                u64::try_from(attestation.pcr_selections().len()).unwrap_or(u64::MAX),
            ),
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
            "findings".to_owned(),
            JsonValue::Array(audit.findings().iter().map(finding_json).collect()),
        ),
    ]))
}

fn finding_json(finding: &TpmQuoteFinding) -> JsonValue {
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
