//! NSS `cert9.db`/`key4.db` inventory reports.

use std::fmt::Write as _;
use std::path::{Path, PathBuf};

use crate::nss_store::{NssFinding, NssStoreAudit};
use crate::report::json::{JsonValue, render as render_json};
use crate::sanitize::strip_terminal_controls;

/// One NSS store and its inventory.
#[derive(Debug)]
#[non_exhaustive]
pub struct NssStoreResult {
    path: PathBuf,
    audit: NssStoreAudit,
}

impl NssStoreResult {
    /// Creates a result.
    #[inline]
    #[must_use]
    pub const fn new(path: PathBuf, audit: NssStoreAudit) -> Self {
        Self { path, audit }
    }

    /// Returns the source path override.
    #[inline]
    #[must_use]
    pub fn path(&self) -> &Path {
        &self.path
    }

    /// Returns the audit.
    #[inline]
    #[must_use]
    pub const fn audit(&self) -> &NssStoreAudit {
        &self.audit
    }
}

/// Renders NSS store inventories as terminal text.
#[inline]
#[must_use]
pub fn render_text(results: &[NssStoreResult]) -> String {
    let mut output = String::new();
    for result in results {
        let audit = result.audit();
        let path = clean(&result.path.display().to_string());
        let _ = writeln!(
            output,
            "{path} kind={} page_size={} pages={} tables={} records={} public={} private={} cert_files={} findings={} warnings={}",
            audit.kind().as_str(),
            audit.page_size(),
            audit.pages(),
            audit.tables().len(),
            audit.records(),
            audit.public_objects(),
            audit.private_objects(),
            audit.certificate_files().len(),
            audit.findings().len(),
            audit.warnings().len()
        );
        for finding in audit.findings() {
            let _ = writeln!(output, "  {}", finding_line(finding));
        }
        for file in audit.certificate_files() {
            let common_name = file
                .certificates()
                .first()
                .and_then(|certificate| certificate.subject_cn())
                .map_or_else(|| "-".to_owned(), clean);
            let _ = writeln!(
                output,
                "  cert file={} certs={} cn={} rev={} trust={} parse_error={}",
                clean(&file.path().display().to_string()),
                file.certificates().len(),
                common_name,
                file.revocation().as_str(),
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
        for warning in audit.warnings() {
            let _ = writeln!(output, "  warning: {}", clean(warning));
        }
    }
    output
}

/// Renders NSS store inventories as JSON.
#[inline]
#[must_use]
pub fn render_json_report(results: &[NssStoreResult]) -> String {
    let entries = results
        .iter()
        .map(|result| {
            let audit = result.audit();
            JsonValue::Object(vec![
                (
                    "path".to_owned(),
                    string(&result.path.display().to_string()),
                ),
                ("kind".to_owned(), string(audit.kind().as_str())),
                (
                    "page_size".to_owned(),
                    JsonValue::Number(u64::try_from(audit.page_size()).unwrap_or(u64::MAX)),
                ),
                (
                    "pages".to_owned(),
                    JsonValue::Number(u64::try_from(audit.pages()).unwrap_or(u64::MAX)),
                ),
                (
                    "tables".to_owned(),
                    JsonValue::Array(audit.tables().iter().map(|value| string(value)).collect()),
                ),
                (
                    "records".to_owned(),
                    JsonValue::Number(u64::try_from(audit.records()).unwrap_or(u64::MAX)),
                ),
                (
                    "public_objects".to_owned(),
                    JsonValue::Number(u64::try_from(audit.public_objects()).unwrap_or(u64::MAX)),
                ),
                (
                    "private_objects".to_owned(),
                    JsonValue::Number(u64::try_from(audit.private_objects()).unwrap_or(u64::MAX)),
                ),
                (
                    "certificate_files".to_owned(),
                    JsonValue::Array(
                        audit
                            .certificate_files()
                            .iter()
                            .map(certificate_file_json)
                            .collect(),
                    ),
                ),
                (
                    "findings".to_owned(),
                    JsonValue::Array(audit.findings().iter().map(finding_json).collect()),
                ),
                (
                    "warnings".to_owned(),
                    JsonValue::Array(audit.warnings().iter().map(|value| string(value)).collect()),
                ),
            ])
        })
        .collect();
    render_json(&JsonValue::Array(entries))
}

fn certificate_file_json(file: &crate::host_audit::HostCertificateFile) -> JsonValue {
    JsonValue::Object(vec![
        (
            "path".to_owned(),
            string(&file.path().display().to_string()),
        ),
        (
            "certificates".to_owned(),
            JsonValue::Array(file.certificates().iter().map(certificate_json).collect()),
        ),
        ("revocation".to_owned(), string(file.revocation().as_str())),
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
                            ("severity".to_owned(), string(finding.severity().as_str())),
                            ("title".to_owned(), string(finding.title())),
                            ("detail".to_owned(), string(finding.detail())),
                        ])
                    })
                    .collect(),
            ),
        ),
    ])
}

fn certificate_json(certificate: &crate::probe::CertificateSummary) -> JsonValue {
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
            "not_before".to_owned(),
            optional_string(certificate.not_before_raw()),
        ),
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
        (
            "der_len".to_owned(),
            JsonValue::Number(u64::try_from(certificate.der_len()).unwrap_or(u64::MAX)),
        ),
    ])
}

fn finding_json(finding: &NssFinding) -> JsonValue {
    JsonValue::Object(vec![
        ("code".to_owned(), string(finding.code())),
        ("title".to_owned(), string(finding.title())),
        ("severity".to_owned(), string(finding.severity().as_str())),
        ("detail".to_owned(), string(finding.detail())),
    ])
}

fn finding_line(finding: &NssFinding) -> String {
    format!(
        "[{}] {}: {}",
        finding.severity().as_str(),
        clean(finding.code()),
        clean(finding.detail())
    )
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

    use super::{NssStoreResult, render_text};
    use crate::nss_store::audit_nss_store;
    use crate::risk::RiskPolicy;
    use std::path::Path;

    #[test]
    fn renders_cert9_inventory() {
        let audit = audit_nss_store(
            Path::new("cert9.db"),
            include_bytes!("../../tests/fixtures/nss_cert9.db"),
            RiskPolicy::default(),
            2026,
            None,
            None,
            &[],
        )
        .expect("cert9");
        let text = render_text(&[NssStoreResult::new("cert9.db".into(), audit)]);
        assert!(text.contains("kind=cert9"), "{text}");
        assert!(text.contains("public=2"), "{text}");
        assert!(text.contains("cn=NSS Test"), "{text}");
    }
}
