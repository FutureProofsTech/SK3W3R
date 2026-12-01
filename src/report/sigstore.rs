//! Sigstore bundle verification reports.

use std::fmt::Write as _;
use std::path::{Path, PathBuf};

use crate::report::json::{JsonValue, render as render_json};
use crate::sanitize::strip_terminal_controls;
use crate::sigstore::{SigstoreAudit, SigstoreFinding};

/// One Sigstore bundle and its verification.
#[derive(Debug)]
#[non_exhaustive]
pub struct SigstoreResult {
    bundle: PathBuf,
    artifact: Option<PathBuf>,
    audit: SigstoreAudit,
}

impl SigstoreResult {
    /// Creates a result.
    #[inline]
    #[must_use]
    pub const fn new(bundle: PathBuf, artifact: Option<PathBuf>, audit: SigstoreAudit) -> Self {
        Self {
            bundle,
            artifact,
            audit,
        }
    }

    /// Returns the bundle path.
    #[inline]
    #[must_use]
    pub fn bundle(&self) -> &Path {
        &self.bundle
    }

    /// Returns the artifact path.
    #[inline]
    #[must_use]
    pub fn artifact(&self) -> Option<&Path> {
        self.artifact.as_deref()
    }

    /// Returns the audit.
    #[inline]
    #[must_use]
    pub const fn audit(&self) -> &SigstoreAudit {
        &self.audit
    }
}

/// Renders Sigstore results as terminal text.
#[inline]
#[must_use]
pub fn render_text(result: &SigstoreResult) -> String {
    let audit = result.audit();
    let mut output = format!(
        "sigstore bundle={} artifact={} media={} payload={} digest={} len={} artifact_match={} signature={} cert={}\n",
        clean(&result.bundle.display().to_string()),
        result
            .artifact()
            .map_or_else(|| "-".to_owned(), |path| clean(&path.display().to_string())),
        clean(audit.media_type().unwrap_or("-")),
        clean(audit.payload_type().unwrap_or("-")),
        clean(audit.digest_algorithm()),
        audit.digest_len(),
        audit
            .digest_match()
            .map_or("-", |matched| if matched { "yes" } else { "no" }),
        audit.signature().as_str(),
        audit
            .certificate()
            .and_then(|certificate| certificate.subject_cn())
            .map_or_else(|| "-".to_owned(), clean)
    );
    if let Some(certificate) = audit.certificate() {
        let _ = writeln!(
            output,
            "  certificate cn={} issuer={} der_len={} not_after={} key={} bits={}",
            clean(certificate.subject_cn().unwrap_or("-")),
            clean(certificate.issuer_cn().unwrap_or("-")),
            certificate.der_len(),
            clean(certificate.not_after_raw().unwrap_or("-")),
            clean(certificate.spki_algorithm().unwrap_or("-")),
            certificate
                .spki_key_bits()
                .map_or_else(|| "-".to_owned(), |bits| bits.to_string())
        );
    }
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

/// Renders Sigstore results as JSON.
#[inline]
#[must_use]
pub fn render_json_report(result: &SigstoreResult) -> String {
    let audit = result.audit();
    render_json(&JsonValue::Object(vec![
        (
            "bundle".to_owned(),
            string(&result.bundle.display().to_string()),
        ),
        (
            "artifact".to_owned(),
            result
                .artifact()
                .map_or(JsonValue::Null, |path| string(&path.display().to_string())),
        ),
        (
            "media_type".to_owned(),
            audit.media_type().map_or(JsonValue::Null, string),
        ),
        (
            "payload_type".to_owned(),
            audit.payload_type().map_or(JsonValue::Null, string),
        ),
        (
            "digest_algorithm".to_owned(),
            string(audit.digest_algorithm()),
        ),
        (
            "digest_len".to_owned(),
            JsonValue::Number(u64::try_from(audit.digest_len()).unwrap_or(u64::MAX)),
        ),
        (
            "artifact_match".to_owned(),
            audit
                .digest_match()
                .map_or(JsonValue::Null, JsonValue::Bool),
        ),
        ("signature".to_owned(), string(audit.signature().as_str())),
        (
            "certificate".to_owned(),
            audit.certificate().map_or(JsonValue::Null, |certificate| {
                JsonValue::Object(vec![
                    (
                        "subject_cn".to_owned(),
                        certificate.subject_cn().map_or(JsonValue::Null, string),
                    ),
                    (
                        "issuer_cn".to_owned(),
                        certificate.issuer_cn().map_or(JsonValue::Null, string),
                    ),
                    (
                        "der_len".to_owned(),
                        JsonValue::Number(u64::try_from(certificate.der_len()).unwrap_or(u64::MAX)),
                    ),
                    (
                        "not_before".to_owned(),
                        certificate.not_before_raw().map_or(JsonValue::Null, string),
                    ),
                    (
                        "not_after".to_owned(),
                        certificate.not_after_raw().map_or(JsonValue::Null, string),
                    ),
                    (
                        "public_key_algorithm".to_owned(),
                        certificate.spki_algorithm().map_or(JsonValue::Null, string),
                    ),
                    (
                        "public_key_bits".to_owned(),
                        certificate.spki_key_bits().map_or(JsonValue::Null, |bits| {
                            JsonValue::Number(u64::try_from(bits).unwrap_or(u64::MAX))
                        }),
                    ),
                ])
            }),
        ),
        (
            "findings".to_owned(),
            JsonValue::Array(audit.findings().iter().map(finding_json).collect()),
        ),
    ]))
}

fn finding_json(finding: &SigstoreFinding) -> JsonValue {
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
