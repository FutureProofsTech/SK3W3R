//! Local-host audit reports.

use std::fmt::Write as _;
use std::path::PathBuf;

use crate::host_audit::{HostAudit, HostConfigFile, HostFinding};
use crate::probe::CertificateSummary;
use crate::report::json::{JsonValue, render as render_json};
use crate::sanitize::strip_terminal_controls;

/// One host audit and its roots.
#[derive(Debug)]
#[non_exhaustive]
pub struct HostAuditResult {
    roots: Vec<PathBuf>,
    audit: HostAudit,
}

impl HostAuditResult {
    /// Creates a host-audit result.
    #[inline]
    #[must_use]
    pub const fn new(roots: Vec<PathBuf>, audit: HostAudit) -> Self {
        Self { roots, audit }
    }

    /// Returns the audited roots.
    #[inline]
    #[must_use]
    pub fn roots(&self) -> &[PathBuf] {
        &self.roots
    }

    /// Returns the audit.
    #[inline]
    #[must_use]
    pub const fn audit(&self) -> &HostAudit {
        &self.audit
    }
}

/// Renders host audits as terminal text.
#[inline]
#[must_use]
pub fn render_text(results: &[HostAuditResult]) -> String {
    let mut output = String::new();
    for result in results {
        let audit = result.audit();
        let roots = result
            .roots()
            .iter()
            .map(|root| clean(&root.display().to_string()))
            .collect::<Vec<_>>()
            .join(",");
        let _ = writeln!(
            output,
            "host-audit roots={roots} files={} bytes={} dirs={} cert_files={} configs={} symlinks={} large={} unreadable={} limit={}",
            audit.files_scanned(),
            audit.bytes_scanned(),
            audit.directories_visited(),
            audit.certificate_files().len(),
            audit.configs().len(),
            audit.skipped_symlinks(),
            audit.skipped_large(),
            audit.unreadable(),
            if audit.limit_reached() { "yes" } else { "no" }
        );
        for certificate_file in audit.certificate_files() {
            let path = clean(&certificate_file.path().display().to_string());
            let leaf = certificate_file.certificates().first();
            let common_name = leaf
                .and_then(CertificateSummary::subject_cn)
                .map_or_else(|| "-".to_owned(), clean);
            let key = leaf
                .and_then(CertificateSummary::spki_algorithm)
                .unwrap_or("-");
            let bits = leaf
                .and_then(CertificateSummary::spki_key_bits)
                .map_or_else(|| "-".to_owned(), |bits| bits.to_string());
            let _ = writeln!(
                output,
                "  cert {path} certs={} cn={common_name} key={key} bits={bits} rev={} trust={} parse_error={}",
                certificate_file.certificates().len(),
                certificate_file.revocation().as_str(),
                certificate_file
                    .trusted()
                    .map_or("-", |trusted| if trusted { "yes" } else { "no" }),
                if certificate_file.parse_error() {
                    "yes"
                } else {
                    "no"
                }
            );
            for finding in certificate_file.risk().findings() {
                let _ = writeln!(
                    output,
                    "    [{}] {}: {}",
                    finding.severity().as_str(),
                    finding.code(),
                    clean(finding.detail())
                );
            }
        }
        for config in audit.configs() {
            let path = clean(&config.path().display().to_string());
            let _ = writeln!(
                output,
                "  config {path} directives={} findings={}",
                config.directives().len(),
                config.findings().len()
            );
            for finding in config.findings() {
                let _ = writeln!(
                    output,
                    "    [{}] {}: {}",
                    finding.severity().as_str(),
                    finding.code(),
                    clean(finding.detail())
                );
            }
        }
    }
    output
}

/// Renders host audits as JSON.
#[inline]
#[must_use]
pub fn render_json_report(results: &[HostAuditResult]) -> String {
    let entries = results
        .iter()
        .map(|result| {
            let audit = result.audit();
            JsonValue::Object(vec![
                (
                    "roots".to_owned(),
                    JsonValue::Array(
                        result
                            .roots()
                            .iter()
                            .map(|root| string(&root.display().to_string()))
                            .collect(),
                    ),
                ),
                ("files_scanned".to_owned(), number(audit.files_scanned())),
                ("bytes_scanned".to_owned(), number(audit.bytes_scanned())),
                (
                    "directories_visited".to_owned(),
                    number(audit.directories_visited()),
                ),
                (
                    "skipped_symlinks".to_owned(),
                    number(audit.skipped_symlinks()),
                ),
                ("skipped_large".to_owned(), number(audit.skipped_large())),
                ("unreadable".to_owned(), number(audit.unreadable())),
                (
                    "limit_reached".to_owned(),
                    JsonValue::Bool(audit.limit_reached()),
                ),
                (
                    "certificate_files".to_owned(),
                    JsonValue::Array(
                        audit
                            .certificate_files()
                            .iter()
                            .map(|file| {
                                let certificates =
                                    file.certificates().iter().map(certificate_json).collect();
                                let findings = file
                                    .risk()
                                    .findings()
                                    .iter()
                                    .map(|finding| {
                                        object(vec![
                                            ("code", string(finding.code())),
                                            ("severity", string(finding.severity().as_str())),
                                            ("title", string(finding.title())),
                                            ("detail", string(finding.detail())),
                                        ])
                                    })
                                    .collect();
                                object(vec![
                                    ("path", string(&file.path().display().to_string())),
                                    ("certificates", JsonValue::Array(certificates)),
                                    ("findings", JsonValue::Array(findings)),
                                    ("revocation", string(file.revocation().as_str())),
                                    (
                                        "trusted",
                                        string(file.trusted().map_or("-", |trusted| {
                                            if trusted { "yes" } else { "no" }
                                        })),
                                    ),
                                    ("parse_error", JsonValue::Bool(file.parse_error())),
                                ])
                            })
                            .collect(),
                    ),
                ),
                (
                    "configs".to_owned(),
                    JsonValue::Array(audit.configs().iter().map(config_json).collect()),
                ),
            ])
        })
        .collect();

    render_json(&JsonValue::Array(entries))
}

fn certificate_json(certificate: &CertificateSummary) -> JsonValue {
    object(vec![
        (
            "subject_cn",
            string(certificate.subject_cn().unwrap_or("-")),
        ),
        ("issuer_cn", string(certificate.issuer_cn().unwrap_or("-"))),
        (
            "key_algorithm",
            string(certificate.spki_algorithm().unwrap_or("-")),
        ),
        (
            "key_bits",
            number(
                certificate
                    .spki_key_bits()
                    .map_or(0, |bits| u64::try_from(bits).unwrap_or(0)),
            ),
        ),
        (
            "signature_algorithm",
            string(certificate.signature_algorithm().unwrap_or("-")),
        ),
        (
            "signature_valid",
            string(&format!("{:?}", certificate.signature_valid())),
        ),
        (
            "not_before",
            string(certificate.not_before_raw().unwrap_or("-")),
        ),
        (
            "not_after",
            string(certificate.not_after_raw().unwrap_or("-")),
        ),
        (
            "sct_count",
            number(u64::try_from(certificate.sct_count()).unwrap_or(0)),
        ),
    ])
}

fn config_json(config: &HostConfigFile) -> JsonValue {
    object(vec![
        ("path", string(&config.path().display().to_string())),
        (
            "directives",
            JsonValue::Array(
                config
                    .directives()
                    .iter()
                    .map(|directive| {
                        object(vec![
                            ("name", string(directive.name())),
                            ("value", string(directive.value())),
                            (
                                "line",
                                JsonValue::Number(
                                    u64::try_from(directive.line()).unwrap_or(u64::MAX),
                                ),
                            ),
                        ])
                    })
                    .collect(),
            ),
        ),
        (
            "findings",
            JsonValue::Array(config.findings().iter().map(finding_json).collect()),
        ),
    ])
}

fn finding_json(finding: &HostFinding) -> JsonValue {
    object(vec![
        ("code", string(finding.code())),
        ("severity", string(finding.severity().as_str())),
        ("title", string(finding.title())),
        ("detail", string(finding.detail())),
    ])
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

fn object(entries: Vec<(&str, JsonValue)>) -> JsonValue {
    JsonValue::Object(
        entries
            .into_iter()
            .map(|(key, value)| (key.to_owned(), value))
            .collect(),
    )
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

    use super::{HostAuditResult, render_json_report, render_text};
    use crate::host_audit::audit_paths;
    use crate::risk::RiskPolicy;
    use std::fs;
    use std::path::PathBuf;
    use std::time::{SystemTime, UNIX_EPOCH};

    fn temp_dir() -> PathBuf {
        let stamp = SystemTime::now()
            .duration_since(UNIX_EPOCH)
            .unwrap()
            .as_nanos();
        let path = std::env::temp_dir().join(format!("sk3w3r-host-report-{stamp}"));
        fs::create_dir(&path).unwrap();
        path
    }

    #[test]
    fn renders_host_audit_results() {
        let root = temp_dir();
        fs::write(root.join("sshd_config"), "Ciphers 3des-cbc\n").unwrap();
        let audit = audit_paths(
            std::slice::from_ref(&root),
            RiskPolicy::default(),
            2026,
            None,
            None,
            &[],
        )
        .unwrap();
        let results = vec![HostAuditResult::new(vec![root.clone()], audit)];
        let text = render_text(&results);
        assert!(text.starts_with("host-audit roots="));
        assert!(text.contains("host_weak_ssh_cipher"));
        let json = render_json_report(&results);
        assert!(json.starts_with("[{\"roots\":["));
        assert!(json.contains("host_weak_ssh_cipher"));
        fs::remove_dir_all(root).unwrap();
    }
}
