//! PKCS#12 audit reports.

use std::fmt::Write as _;
use std::path::{Path, PathBuf};

use crate::pkcs12::Pkcs12Audit;
use crate::probe::CertificateSummary;
use crate::report::json::{JsonValue, render as render_json};
use crate::revocation::RevocationStatus;
use crate::risk::TargetRisk;
use crate::sanitize::strip_terminal_controls;

/// One PKCS#12 file and its audit.
#[derive(Debug)]
#[non_exhaustive]
pub struct Pkcs12FileResult {
    path: PathBuf,
    audit: Pkcs12Audit,
    risk: TargetRisk,
    revocation: RevocationStatus,
    trusted: Option<bool>,
}

impl Pkcs12FileResult {
    /// Creates a PKCS#12 result.
    #[inline]
    #[must_use]
    pub const fn new(
        path: PathBuf,
        audit: Pkcs12Audit,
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

    /// Returns the parsed container.
    #[inline]
    #[must_use]
    pub const fn audit(&self) -> &Pkcs12Audit {
        &self.audit
    }

    /// Returns certificate risk findings.
    #[inline]
    #[must_use]
    pub const fn risk(&self) -> &TargetRisk {
        &self.risk
    }
}

/// Renders PKCS#12 results as terminal text.
#[inline]
#[must_use]
pub fn render_text(results: &[Pkcs12FileResult]) -> String {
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
            "{path} version={} certs={} cn={common_name} key_bags={} shrouded_key_bags={} safe_bags={} encrypted_safe_contents={} mac={} mac_verified={} rev={} trust={}",
            audit.version(),
            audit.certificates().len(),
            audit.key_bags().len(),
            audit.key_bags().iter().filter(|bag| bag.shrouded()).count(),
            audit.safe_bags(),
            audit.encrypted_safe_contents(),
            if audit.mac_present() {
                "present"
            } else {
                "absent"
            },
            if audit.mac_verified() { "yes" } else { "no" },
            result.revocation.as_str(),
            result
                .trusted
                .map_or("-", |trusted| if trusted { "yes" } else { "no" })
        );
        for bag in audit.key_bags() {
            let _ = writeln!(
                output,
                "  key-bag algorithm={} shrouded={}",
                bag.algorithm().unwrap_or("-"),
                if bag.shrouded() { "yes" } else { "no" }
            );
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

/// Renders PKCS#12 results as JSON.
#[inline]
#[must_use]
pub fn render_json_report(results: &[Pkcs12FileResult]) -> String {
    let entries = results
        .iter()
        .map(|result| {
            let audit = result.audit();
            let certificates = audit.certificates().iter().map(certificate_json).collect();
            let key_bags = audit
                .key_bags()
                .iter()
                .map(|bag| {
                    JsonValue::Object(vec![
                        (
                            "algorithm".to_owned(),
                            string(bag.algorithm().unwrap_or("-")),
                        ),
                        ("shrouded".to_owned(), JsonValue::Bool(bag.shrouded())),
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
                ("version".to_owned(), JsonValue::Number(audit.version())),
                ("certificates".to_owned(), JsonValue::Array(certificates)),
                ("key_bags".to_owned(), JsonValue::Array(key_bags)),
                (
                    "safe_bags".to_owned(),
                    JsonValue::Number(u64::try_from(audit.safe_bags()).unwrap_or(u64::MAX)),
                ),
                (
                    "encrypted_safe_contents".to_owned(),
                    JsonValue::Number(
                        u64::try_from(audit.encrypted_safe_contents()).unwrap_or(u64::MAX),
                    ),
                ),
                (
                    "mac_present".to_owned(),
                    JsonValue::Bool(audit.mac_present()),
                ),
                (
                    "mac_verified".to_owned(),
                    JsonValue::Bool(audit.mac_verified()),
                ),
                ("revocation".to_owned(), string(result.revocation.as_str())),
                (
                    "trusted".to_owned(),
                    string(
                        result
                            .trusted
                            .map_or("-", |trusted| if trusted { "yes" } else { "no" }),
                    ),
                ),
                ("findings".to_owned(), JsonValue::Array(findings)),
            ])
        })
        .collect();

    render_json(&JsonValue::Array(entries))
}

fn certificate_json(certificate: &CertificateSummary) -> JsonValue {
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
        (
            "signature_algorithm".to_owned(),
            string(certificate.signature_algorithm().unwrap_or("-")),
        ),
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

    use super::{Pkcs12FileResult, render_json_report, render_text};
    use crate::pkcs12::audit_pkcs12;
    use crate::revocation::RevocationStatus;
    use crate::risk::{RiskPolicy, evaluate_local_certificates};

    #[test]
    fn renders_pkcs12_results() {
        let audit = audit_pkcs12(
            include_bytes!("../../tests/fixtures/test_pbes2.p12"),
            b"testpassword",
        )
        .expect("p12");
        let risk =
            evaluate_local_certificates(audit.certificates(), RiskPolicy::default(), 2026, &[]);
        let results = vec![Pkcs12FileResult::new(
            "store.p12".into(),
            audit,
            risk,
            RevocationStatus::NotConfigured,
            None,
        )];
        let text = render_text(&results);
        assert!(text.starts_with("store.p12 version=3"));
        assert!(text.contains("key-bag"));
        let json = render_json_report(&results);
        assert!(json.starts_with("[{\"path\":\"store.p12\""));
        assert!(json.contains("\"mac_present\":true"));
    }
}
