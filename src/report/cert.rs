//! Offline certificate-artifact reports.

use std::fmt::Write as _;
use std::path::{Path, PathBuf};

use crate::probe::CertificateSummary;
use crate::report::json::{JsonValue, render as render_json};
use crate::revocation::RevocationStatus;
use crate::risk::TargetRisk;
use crate::sanitize::strip_terminal_controls;

/// One parsed local certificate chain and its risk findings.
#[derive(Debug)]
#[non_exhaustive]
pub struct LocalCertificateResult {
    path: PathBuf,
    certificates: Vec<CertificateSummary>,
    risk: TargetRisk,
    revocation: RevocationStatus,
    trusted: Option<bool>,
}

impl LocalCertificateResult {
    /// Creates a local certificate result.
    #[inline]
    #[must_use]
    pub const fn new(
        path: PathBuf,
        certificates: Vec<CertificateSummary>,
        risk: TargetRisk,
        revocation: RevocationStatus,
        trusted: Option<bool>,
    ) -> Self {
        Self {
            path,
            certificates,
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

    /// Returns the parsed chain.
    #[inline]
    #[must_use]
    pub fn certificates(&self) -> &[CertificateSummary] {
        &self.certificates
    }

    /// Returns the risk findings.
    #[inline]
    #[must_use]
    pub const fn risk(&self) -> &TargetRisk {
        &self.risk
    }
}

/// Renders local certificate results as terminal text.
#[inline]
#[must_use]
pub fn render_text(results: &[LocalCertificateResult]) -> String {
    let mut output = String::new();
    for result in results {
        let path = clean(&result.path.display().to_string());
        let leaf = result.certificates.first();
        let common_name = leaf
            .and_then(CertificateSummary::subject_cn)
            .map_or_else(|| "-".to_owned(), clean);
        let issuer = leaf
            .and_then(CertificateSummary::issuer_cn)
            .map_or_else(|| "-".to_owned(), clean);
        let key = leaf
            .and_then(CertificateSummary::spki_algorithm)
            .unwrap_or("-");
        let bits = leaf
            .and_then(CertificateSummary::spki_key_bits)
            .map_or_else(|| "-".to_owned(), |bits| bits.to_string());
        let signature = leaf
            .and_then(CertificateSummary::signature_algorithm)
            .unwrap_or("-");
        let not_before = leaf
            .and_then(CertificateSummary::not_before_raw)
            .unwrap_or("-");
        let not_after = leaf
            .and_then(CertificateSummary::not_after_raw)
            .unwrap_or("-");
        let scts = leaf.map_or(0, CertificateSummary::sct_count);
        let _ = writeln!(
            output,
            "{path} certs={} cn={common_name} issuer={issuer} key={key} bits={bits} sig={signature} not_before={not_before} not_after={not_after} scts={scts} trust={} rev={}",
            result.certificates.len(),
            result
                .trusted
                .map_or("-", |value| if value { "yes" } else { "no" }),
            result.revocation.as_str()
        );
        for finding in result.risk.findings() {
            let _ = writeln!(
                output,
                "  [{}] {}: {}",
                finding.severity().as_str(),
                finding.code(),
                clean(finding.detail())
            );
        }
    }
    output
}

/// Renders local certificate results as JSON.
#[inline]
#[must_use]
pub fn render_json_report(results: &[LocalCertificateResult]) -> String {
    let mut entries = Vec::new();
    for result in results {
        let certificates = result
            .certificates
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
                        number(
                            certificate
                                .spki_key_bits()
                                .map_or(0, |bits| u64::try_from(bits).unwrap_or(0)),
                        ),
                    ),
                    (
                        "signature_algorithm".to_owned(),
                        string(certificate.signature_algorithm().unwrap_or("-")),
                    ),
                    (
                        "signature_valid".to_owned(),
                        string(&format!("{:?}", certificate.signature_valid())),
                    ),
                    (
                        "not_before".to_owned(),
                        string(certificate.not_before_raw().unwrap_or("-")),
                    ),
                    (
                        "not_after".to_owned(),
                        string(certificate.not_after_raw().unwrap_or("-")),
                    ),
                    (
                        "sct_count".to_owned(),
                        number(u64::try_from(certificate.sct_count()).unwrap_or(0)),
                    ),
                ])
            })
            .collect::<Vec<_>>();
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
            .collect::<Vec<_>>();
        entries.push(JsonValue::Object(vec![
            (
                "path".to_owned(),
                string(&result.path.display().to_string()),
            ),
            ("certificates".to_owned(), JsonValue::Array(certificates)),
            ("findings".to_owned(), JsonValue::Array(findings)),
            ("revocation".to_owned(), string(result.revocation.as_str())),
            (
                "trusted".to_owned(),
                string(
                    result
                        .trusted
                        .map_or("-", |value| if value { "yes" } else { "no" }),
                ),
            ),
        ]));
    }
    render_json(&JsonValue::Array(entries))
}

fn clean(value: &str) -> String {
    strip_terminal_controls(value)
}

fn string(value: &str) -> JsonValue {
    JsonValue::String(value.to_owned())
}

const fn number(value: u64) -> JsonValue {
    JsonValue::Number(value)
}

#[cfg(test)]
mod tests {
    #![allow(
        clippy::assert_is_empty,
        clippy::expect_used,
        clippy::panic,
        clippy::unwrap_used
    )]

    use super::{LocalCertificateResult, render_json_report, render_text};
    use crate::revocation::RevocationStatus;
    use crate::risk::{RiskPolicy, evaluate_local_certificates};

    fn empty_result() -> LocalCertificateResult {
        let certificates = Vec::new();
        let risk = evaluate_local_certificates(&certificates, RiskPolicy::default(), 2026, &[]);
        LocalCertificateResult::new(
            "empty.pem".into(),
            certificates,
            risk,
            RevocationStatus::NotConfigured,
            None,
        )
    }

    #[test]
    fn evaluates_fixture_certificate_chain() {
        let data = include_bytes!("../../tests/fixtures/leaf.pem");
        let ders = crate::pki::parse_certificate_bundle(data).expect("bundle");
        let references: Vec<&[u8]> = ders.iter().map(Vec::as_slice).collect();
        let certificates =
            crate::probe::summarize_certificate_chain_ders(&references).expect("chain");
        let risk = evaluate_local_certificates(&certificates, RiskPolicy::default(), 2026, &[]);
        let result = LocalCertificateResult::new(
            "leaf.pem".into(),
            certificates,
            risk,
            RevocationStatus::NotConfigured,
            None,
        );
        let text = render_text(&[result]);
        assert!(text.contains("fixture.example"));
        assert!(text.contains("certificate_transparency") || text.contains("ct_absent"));
    }

    #[test]
    fn parses_pkcs7_certificate_bundles() {
        let data = include_bytes!("../../tests/fixtures/aia_bundle.p7b");
        let ders = crate::pki::parse_certificate_bundle(data).expect("pkcs7 bundle");
        assert!(!ders.is_empty());
    }

    #[test]
    fn renders_empty_artifact_reports() {
        let results = vec![empty_result()];
        let text = render_text(&results);
        assert!(text.starts_with("empty.pem certs=0"));
        let json = render_json_report(&results);
        assert!(json.starts_with("[{\"path\":\"empty.pem\""));
        assert!(json.contains("\"findings\":["));
    }

    #[test]
    fn applies_required_policies_to_local_artifacts() {
        const LEAF: &[u8] = include_bytes!("../../tests/fixtures/policy_leaf.der");
        let certificates = crate::probe::summarize_certificate_chain_ders(&[LEAF]).expect("chain");
        let present = evaluate_local_certificates(
            &certificates,
            RiskPolicy::default(),
            2026,
            &[vec![0x2a, 0x03, 0x05]],
        );
        assert!(
            present
                .findings()
                .iter()
                .any(|finding| finding.code() == "required_policy_present")
        );
        let missing = evaluate_local_certificates(
            &certificates,
            RiskPolicy::default(),
            2026,
            &[vec![0x2a, 0x03, 0x06]],
        );
        assert!(
            missing
                .findings()
                .iter()
                .any(|finding| finding.code() == "required_policy_missing")
        );
    }
}
