//! Java JKS keystore reports.

use std::fmt::Write as _;
use std::path::{Path, PathBuf};

use crate::jks::{JksAudit, JksEntry, JksFinding};
use crate::probe::CertificateSummary;
use crate::report::json::{JsonValue, render as render_json};
use crate::sanitize::strip_terminal_controls;

/// One JKS file and its audit.
#[derive(Debug)]
#[non_exhaustive]
pub struct JksFileResult {
    path: PathBuf,
    audit: JksAudit,
}

impl JksFileResult {
    /// Creates a JKS result.
    #[inline]
    #[must_use]
    pub const fn new(path: PathBuf, audit: JksAudit) -> Self {
        Self { path, audit }
    }

    /// Returns the source path.
    #[inline]
    #[must_use]
    pub fn path(&self) -> &Path {
        &self.path
    }

    /// Returns the audit.
    #[inline]
    #[must_use]
    pub const fn audit(&self) -> &JksAudit {
        &self.audit
    }
}

/// Renders JKS results as terminal text.
#[inline]
#[must_use]
pub fn render_text(results: &[JksFileResult]) -> String {
    let mut output = String::new();
    for result in results {
        let path = clean(&result.path.display().to_string());
        let _ = writeln!(
            output,
            "{path} version={} entries={} warnings={}",
            result.audit().version(),
            result.audit().entries().len(),
            result.audit().warnings().len()
        );
        for warning in result.audit().warnings() {
            let _ = writeln!(output, "  warning: {}", clean(warning));
        }
        for entry in result.audit().entries() {
            let _ = writeln!(
                output,
                "  alias={} kind={} timestamp={} key_len={} certs={} trust={} rev={} findings={}",
                clean(entry.alias()),
                entry.kind().as_str(),
                entry.timestamp(),
                entry
                    .key_len()
                    .map_or_else(|| "-".to_owned(), |len| len.to_string()),
                entry.certificates().len(),
                entry
                    .trusted()
                    .map_or_else(|| "-".to_owned(), |trusted| trusted.to_string()),
                entry.revocation().as_str(),
                entry
                    .findings()
                    .len()
                    .saturating_add(entry.risk().findings().len())
            );
            for (index, certificate) in entry.certificates().iter().enumerate() {
                let _ = writeln!(
                    output,
                    "    cert[{index}] subject={} issuer={} serial={} not_after={} key={} bits={} curve={}",
                    clean(certificate.subject_cn().unwrap_or("-")),
                    clean(certificate.issuer_cn().unwrap_or("-")),
                    clean(certificate.serial_hex()),
                    clean(certificate.not_after_raw().unwrap_or("-")),
                    certificate.spki_algorithm().unwrap_or("-"),
                    certificate
                        .spki_key_bits()
                        .map_or_else(|| "-".to_owned(), |bits| bits.to_string()),
                    certificate.spki_curve().unwrap_or("-")
                );
            }
            for finding in entry.findings() {
                let _ = writeln!(
                    output,
                    "    [{}] {}: {}",
                    finding.severity().as_str(),
                    clean(finding.code()),
                    clean(finding.detail())
                );
            }
            for finding in entry.risk().findings() {
                let _ = writeln!(
                    output,
                    "    [{}] {}: {}",
                    finding.severity().as_str(),
                    clean(finding.code()),
                    clean(finding.detail())
                );
            }
        }
    }
    output
}

/// Renders JKS results as JSON.
#[inline]
#[must_use]
pub fn render_json_report(results: &[JksFileResult]) -> String {
    let entries = results
        .iter()
        .map(|result| {
            JsonValue::Object(vec![
                (
                    "path".to_owned(),
                    string(&result.path.display().to_string()),
                ),
                (
                    "version".to_owned(),
                    JsonValue::Number(u64::from(result.audit().version())),
                ),
                (
                    "entries".to_owned(),
                    JsonValue::Array(result.audit().entries().iter().map(entry_json).collect()),
                ),
                (
                    "warnings".to_owned(),
                    JsonValue::Array(
                        result
                            .audit()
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

fn entry_json(entry: &JksEntry) -> JsonValue {
    let certificates = entry.certificates().iter().map(certificate_json).collect();
    let findings = entry
        .findings()
        .iter()
        .map(finding_json)
        .chain(entry.risk().findings().iter().map(|finding| {
            JsonValue::Object(vec![
                ("code".to_owned(), string(finding.code())),
                ("title".to_owned(), string(finding.title())),
                ("severity".to_owned(), string(finding.severity().as_str())),
                ("detail".to_owned(), string(finding.detail())),
            ])
        }))
        .collect();
    JsonValue::Object(vec![
        ("alias".to_owned(), string(entry.alias())),
        ("kind".to_owned(), string(entry.kind().as_str())),
        ("timestamp".to_owned(), JsonValue::Number(entry.timestamp())),
        (
            "key_len".to_owned(),
            entry.key_len().map_or(JsonValue::Null, |len| {
                JsonValue::Number(u64::try_from(len).unwrap_or(u64::MAX))
            }),
        ),
        (
            "trust".to_owned(),
            entry.trusted().map_or(JsonValue::Null, JsonValue::Bool),
        ),
        ("revocation".to_owned(), string(entry.revocation().as_str())),
        ("certificates".to_owned(), JsonValue::Array(certificates)),
        ("findings".to_owned(), JsonValue::Array(findings)),
    ])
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
        ("serial".to_owned(), string(certificate.serial_hex())),
        (
            "not_after".to_owned(),
            string(certificate.not_after_raw().unwrap_or("-")),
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
            "curve".to_owned(),
            string(certificate.spki_curve().unwrap_or("-")),
        ),
    ])
}

fn finding_json(finding: &JksFinding) -> JsonValue {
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

    use super::{JksFileResult, render_json_report, render_text};
    use crate::jks::audit_jks;
    use crate::risk::RiskPolicy;

    fn sample() -> Vec<u8> {
        let der = include_bytes!("../../tests/fixtures/leaf.der");
        let mut entry = Vec::new();
        entry.extend_from_slice(&2_u32.to_be_bytes());
        entry.extend_from_slice(&5_u16.to_be_bytes());
        entry.extend_from_slice(b"trust");
        entry.extend_from_slice(&0_u64.to_be_bytes());
        entry.extend_from_slice(&5_u16.to_be_bytes());
        entry.extend_from_slice(b"X.509");
        entry.extend_from_slice(&u32::try_from(der.len()).expect("len").to_be_bytes());
        entry.extend_from_slice(der);
        let mut output = Vec::new();
        output.extend_from_slice(&0xfeed_feed_u32.to_be_bytes());
        output.extend_from_slice(&2_u32.to_be_bytes());
        output.extend_from_slice(&1_u32.to_be_bytes());
        output.extend_from_slice(&entry);
        output.extend_from_slice(&[0_u8; 20]);
        output
    }

    #[test]
    fn renders_jks_metadata() {
        let audit =
            audit_jks(&sample(), RiskPolicy::default(), 2026, None, None, &[]).expect("jks");
        let results = vec![JksFileResult::new("store.jks".into(), audit)];
        let text = render_text(&results);
        assert!(text.starts_with("store.jks version=2 entries=1"), "{text}");
        assert!(text.contains("alias=trust"), "{text}");
        let json = render_json_report(&results);
        assert!(json.starts_with("[{\"path\":\"store.jks\""), "{json}");
        assert!(json.contains("\"kind\":\"trusted-certificate\""), "{json}");
    }
}
