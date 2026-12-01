//! S/MIME audit reports.

use std::fmt::Write as _;
use std::path::{Path, PathBuf};

use crate::probe::CertificateSummary;
use crate::report::json::{JsonValue, render as render_json};
use crate::revocation::RevocationStatus;
use crate::risk::TargetRisk;
use crate::sanitize::strip_terminal_controls;
use crate::smime::SmimeAudit;

/// One S/MIME message and its audit.
#[derive(Debug)]
#[non_exhaustive]
pub struct SmimeFileResult {
    path: PathBuf,
    audit: SmimeAudit,
    risk: TargetRisk,
    revocation: RevocationStatus,
    trusted: Option<bool>,
}

impl SmimeFileResult {
    /// Creates an S/MIME result.
    #[inline]
    #[must_use]
    pub const fn new(
        path: PathBuf,
        audit: SmimeAudit,
        risk: TargetRisk,
        revocation: RevocationStatus,
        trusted: Option<bool>,
    ) -> Self {
        Self {
            path,
            audit,
            risk,
            revocation,
            trusted,
        }
    }

    /// Returns the source path.
    #[inline]
    #[must_use]
    pub fn path(&self) -> &Path {
        &self.path
    }

    /// Returns the parsed message.
    #[inline]
    #[must_use]
    pub const fn audit(&self) -> &SmimeAudit {
        &self.audit
    }

    /// Returns certificate risk findings.
    #[inline]
    #[must_use]
    pub const fn risk(&self) -> &TargetRisk {
        &self.risk
    }
}

/// Renders S/MIME results as terminal text.
#[inline]
#[must_use]
pub fn render_text(results: &[SmimeFileResult]) -> String {
    let mut output = String::new();
    for result in results {
        let path = clean(&result.path.display().to_string());
        let audit = result.audit();
        let leaf = audit.certificates().first();
        let common_name = leaf
            .and_then(CertificateSummary::subject_cn)
            .map_or_else(|| "-".to_owned(), clean);
        let _ = writeln!(
            output,
            "{path} type={} protocol={} smime_type={} multipart={} encrypted={} signature={} parts={} certs={} cn={common_name} rev={} trust={}",
            clean(audit.media_type()),
            clean(audit.protocol().unwrap_or("-")),
            clean(audit.smime_type().unwrap_or("-")),
            audit.multipart(),
            audit.encrypted(),
            audit.signature_present(),
            audit.parts(),
            audit.certificates().len(),
            result.revocation.as_str(),
            result
                .trusted
                .map_or("-", |trusted| if trusted { "yes" } else { "no" })
        );
        for warning in audit.warnings() {
            let _ = writeln!(output, "  warning: {}", clean(warning));
        }
        for finding in result.risk.findings() {
            let _ = writeln!(
                output,
                "    [{}] {}: {}",
                finding.severity().as_str(),
                finding.code(),
                clean(finding.detail())
            );
        }
    }
    output
}

/// Renders S/MIME results as JSON.
#[inline]
#[must_use]
pub fn render_json_report(results: &[SmimeFileResult]) -> String {
    let entries = results
        .iter()
        .map(|result| {
            let audit = result.audit();
            let certificates = audit
                .certificates()
                .iter()
                .map(|certificate| {
                    JsonValue::Object(vec![
                        (
                            "subject_cn".to_owned(),
                            string(certificate.subject_cn().unwrap_or("-")),
                        ),
                        (
                            "issuer_cn".to_owned(),
                            string(certificate.issuer_cn().unwrap_or("-")),
                        ),
                        (
                            "key_algorithm".to_owned(),
                            string(certificate.spki_algorithm().unwrap_or("-")),
                        ),
                        (
                            "key_bits".to_owned(),
                            certificate.spki_key_bits().map_or(JsonValue::Null, |bits| {
                                JsonValue::Number(u64::try_from(bits).unwrap_or(u64::MAX))
                            }),
                        ),
                    ])
                })
                .collect();
            let findings = result
                .risk
                .findings()
                .iter()
                .map(|finding| {
                    JsonValue::Object(vec![
                        ("code".to_owned(), string(finding.code())),
                        ("severity".to_owned(), string(finding.severity().as_str())),
                        ("title".to_owned(), string(finding.title())),
                        ("detail".to_owned(), string(finding.detail())),
                    ])
                })
                .collect();
            JsonValue::Object(vec![
                (
                    "path".to_owned(),
                    string(&result.path.display().to_string()),
                ),
                ("media_type".to_owned(), string(audit.media_type())),
                (
                    "protocol".to_owned(),
                    string(audit.protocol().unwrap_or("-")),
                ),
                (
                    "smime_type".to_owned(),
                    string(audit.smime_type().unwrap_or("-")),
                ),
                ("multipart".to_owned(), JsonValue::Bool(audit.multipart())),
                ("encrypted".to_owned(), JsonValue::Bool(audit.encrypted())),
                (
                    "signature_present".to_owned(),
                    JsonValue::Bool(audit.signature_present()),
                ),
                (
                    "parts".to_owned(),
                    JsonValue::Number(u64::try_from(audit.parts()).unwrap_or(u64::MAX)),
                ),
                ("certificates".to_owned(), JsonValue::Array(certificates)),
                ("revocation".to_owned(), string(result.revocation.as_str())),
                (
                    "trusted".to_owned(),
                    string(
                        result
                            .trusted
                            .map_or("-", |trusted| if trusted { "yes" } else { "no" }),
                    ),
                ),
                (
                    "warnings".to_owned(),
                    JsonValue::Array(
                        audit
                            .warnings()
                            .iter()
                            .map(|warning| string(warning))
                            .collect(),
                    ),
                ),
                ("findings".to_owned(), JsonValue::Array(findings)),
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

    use super::{SmimeFileResult, render_json_report, render_text};
    use crate::revocation::RevocationStatus;
    use crate::risk::{RiskPolicy, evaluate_local_certificates};
    use crate::smime::audit_smime;

    #[test]
    fn renders_smime_results() {
        let audit = audit_smime(include_bytes!("../../tests/fixtures/signed.eml")).expect("smime");
        let risk =
            evaluate_local_certificates(audit.certificates(), RiskPolicy::default(), 2026, &[]);
        let results = vec![SmimeFileResult::new(
            "signed.eml".into(),
            audit,
            risk,
            RevocationStatus::NotConfigured,
            None,
        )];
        let text = render_text(&results);
        assert!(text.starts_with("signed.eml type=multipart/signed"));
        assert!(text.contains("certs=1"));
        let json = render_json_report(&results);
        assert!(json.starts_with("[{\"path\":\"signed.eml\""));
        assert!(json.contains("\"signature_present\":true"));
    }
}
