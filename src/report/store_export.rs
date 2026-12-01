//! Windows/macOS store-export inventory reports.

use std::fmt::Write as _;
use std::path::{Path, PathBuf};

use crate::probe::CertificateSummary;
use crate::report::json::{JsonValue, render as render_json};
use crate::sanitize::strip_terminal_controls;
use crate::store_export::{StoreExportAudit, StoreExportFinding};

/// One store export and its inventory.
#[derive(Debug)]
#[non_exhaustive]
pub struct StoreExportResult {
    path: PathBuf,
    audit: StoreExportAudit,
}

impl StoreExportResult {
    /// Creates a result.
    #[inline]
    #[must_use]
    pub const fn new(path: PathBuf, audit: StoreExportAudit) -> Self {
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
    pub const fn audit(&self) -> &StoreExportAudit {
        &self.audit
    }
}

/// Renders store exports as terminal text.
#[inline]
#[allow(clippy::too_many_lines)] // File and certificate composition.
#[must_use]
pub fn render_text(results: &[StoreExportResult]) -> String {
    let mut output = String::new();
    for result in results {
        let audit = result.audit();
        let _ = writeln!(
            output,
            "{} platform={} files={} bytes={} cert_files={} certificates={} private_keys={} key_bags={} symlinks={} large={} findings={}",
            clean(&result.path.display().to_string()),
            audit.platform().as_str(),
            audit.files(),
            audit.bytes(),
            audit.certificate_files().len(),
            audit.certificates(),
            audit.private_key_files(),
            audit.private_key_bags(),
            audit.skipped_symlinks(),
            audit.skipped_large(),
            audit.findings().len()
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
        for file in audit.certificate_files() {
            let common_name = file
                .certificates()
                .first()
                .and_then(CertificateSummary::subject_cn)
                .map_or_else(|| "-".to_owned(), clean);
            let _ = writeln!(
                output,
                "  cert file={} certs={} cn={} trust={} parse_error={}",
                clean(&file.path().display().to_string()),
                file.certificates().len(),
                common_name,
                file.trusted()
                    .map_or("-", |trusted| if trusted { "yes" } else { "no" }),
                if file.parse_error() { "yes" } else { "no" }
            );
            for finding in file.risk().findings() {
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

/// Renders store exports as JSON.
#[inline]
#[must_use]
pub fn render_json_report(results: &[StoreExportResult]) -> String {
    let entries = results
        .iter()
        .map(|result| {
            let audit = result.audit();
            JsonValue::Object(vec![
                (
                    "path".to_owned(),
                    string(&result.path.display().to_string()),
                ),
                ("platform".to_owned(), string(audit.platform().as_str())),
                (
                    "files".to_owned(),
                    JsonValue::Number(u64::try_from(audit.files()).unwrap_or(u64::MAX)),
                ),
                ("bytes".to_owned(), JsonValue::Number(audit.bytes())),
                (
                    "certificate_files".to_owned(),
                    JsonValue::Array(
                        audit
                            .certificate_files()
                            .iter()
                            .map(|file| {
                                JsonValue::Object(vec![
                                    (
                                        "path".to_owned(),
                                        string(&file.path().display().to_string()),
                                    ),
                                    (
                                        "certificates".to_owned(),
                                        JsonValue::Array(
                                            file.certificates()
                                                .iter()
                                                .map(certificate_json)
                                                .collect(),
                                        ),
                                    ),
                                    (
                                        "trusted".to_owned(),
                                        file.trusted().map_or(JsonValue::Null, JsonValue::Bool),
                                    ),
                                    (
                                        "parse_error".to_owned(),
                                        JsonValue::Bool(file.parse_error()),
                                    ),
                                    (
                                        "findings".to_owned(),
                                        JsonValue::Array(
                                            file.risk()
                                                .findings()
                                                .iter()
                                                .map(|finding| {
                                                    JsonValue::Object(vec![
                                                        ("code".to_owned(), string(finding.code())),
                                                        (
                                                            "severity".to_owned(),
                                                            string(finding.severity().as_str()),
                                                        ),
                                                        (
                                                            "title".to_owned(),
                                                            string(finding.title()),
                                                        ),
                                                        (
                                                            "detail".to_owned(),
                                                            string(finding.detail()),
                                                        ),
                                                    ])
                                                })
                                                .collect(),
                                        ),
                                    ),
                                ])
                            })
                            .collect(),
                    ),
                ),
                (
                    "certificates".to_owned(),
                    JsonValue::Number(u64::try_from(audit.certificates()).unwrap_or(u64::MAX)),
                ),
                (
                    "private_keys".to_owned(),
                    JsonValue::Number(u64::try_from(audit.private_key_files()).unwrap_or(u64::MAX)),
                ),
                (
                    "private_key_bags".to_owned(),
                    JsonValue::Number(u64::try_from(audit.private_key_bags()).unwrap_or(u64::MAX)),
                ),
                (
                    "findings".to_owned(),
                    JsonValue::Array(audit.findings().iter().map(finding_json).collect()),
                ),
            ])
        })
        .collect();
    render_json(&JsonValue::Array(entries))
}

fn certificate_json(certificate: &CertificateSummary) -> JsonValue {
    JsonValue::Object(vec![
        (
            "subject_cn".to_owned(),
            optional_string(certificate.subject_cn()),
        ),
        (
            "issuer_cn".to_owned(),
            optional_string(certificate.issuer_cn()),
        ),
        ("serial".to_owned(), string(certificate.serial_hex())),
        (
            "not_after".to_owned(),
            optional_string(certificate.not_after_raw()),
        ),
        (
            "public_key_algorithm".to_owned(),
            optional_string(certificate.spki_algorithm()),
        ),
        (
            "public_key_bits".to_owned(),
            certificate.spki_key_bits().map_or(JsonValue::Null, |bits| {
                JsonValue::Number(u64::try_from(bits).unwrap_or(u64::MAX))
            }),
        ),
        (
            "signature_algorithm".to_owned(),
            optional_string(certificate.signature_algorithm()),
        ),
    ])
}

fn finding_json(finding: &StoreExportFinding) -> JsonValue {
    JsonValue::Object(vec![
        ("code".to_owned(), string(finding.code())),
        ("title".to_owned(), string(finding.title())),
        ("severity".to_owned(), string(finding.severity().as_str())),
        ("detail".to_owned(), string(finding.detail())),
    ])
}

fn optional_string(value: Option<&str>) -> JsonValue {
    value.map_or(JsonValue::Null, string)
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

    use super::{StoreExportResult, render_text};
    use crate::risk::RiskPolicy;
    use crate::store_export::{StorePlatform, audit_store_export};
    use std::fs;
    use std::path::PathBuf;
    use std::time::{SystemTime, UNIX_EPOCH};

    #[test]
    fn renders_store_export() {
        let stamp = SystemTime::now()
            .duration_since(UNIX_EPOCH)
            .unwrap()
            .as_nanos();
        let root: PathBuf = std::env::temp_dir().join(format!("sk3w3r-store-report-{stamp}"));
        fs::create_dir(&root).unwrap();
        fs::write(
            root.join("leaf.pem"),
            include_bytes!("../../tests/fixtures/leaf.pem"),
        )
        .unwrap();
        let audit = audit_store_export(
            &root,
            StorePlatform::MacOs,
            b"",
            RiskPolicy::default(),
            2026,
            None,
            None,
            &[],
        )
        .expect("store");
        let text = render_text(&[StoreExportResult::new(root.clone(), audit)]);
        assert!(text.contains("platform=macos"), "{text}");
        assert!(text.contains("certificates=1"), "{text}");
        fs::remove_dir_all(root).unwrap();
    }
}
