//! Archive evidence reports.

use std::fmt::Write as _;
use std::path::{Path, PathBuf};

use crate::archive::ArchiveAudit;
use crate::probe::CertificateSummary;
use crate::report::json::{JsonValue, render as render_json};
use crate::sanitize::strip_terminal_controls;

/// One archive file and its audit.
#[derive(Debug)]
#[non_exhaustive]
pub struct ArchiveFileResult {
    path: PathBuf,
    audit: ArchiveAudit,
}

impl ArchiveFileResult {
    /// Creates an archive result.
    #[inline]
    #[must_use]
    pub const fn new(path: PathBuf, audit: ArchiveAudit) -> Self {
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
    pub const fn audit(&self) -> &ArchiveAudit {
        &self.audit
    }
}

/// Renders archive results as terminal text.
#[inline]
#[must_use]
pub fn render_text(results: &[ArchiveFileResult]) -> String {
    let mut output = String::new();
    for result in results {
        let path = clean(&result.path.display().to_string());
        let audit = result.audit();
        let format = audit.format().as_str();
        let _ = writeln!(
            output,
            "{path} format={format} entries={} files={} bytes={} cert_files={} configs={} symlinks={} large={} encrypted={} limit={}",
            audit.entries(),
            audit.regular_files(),
            audit.bytes(),
            audit.certificate_files().len(),
            audit.configs().len(),
            audit.skipped_symlinks(),
            audit.skipped_large(),
            audit.encrypted_entries(),
            if audit.limit_reached() { "yes" } else { "no" }
        );
        for certificate_file in audit.certificate_files() {
            let path = clean(&certificate_file.path().display().to_string());
            let leaf = certificate_file.certificates().first();
            let common_name = leaf
                .and_then(CertificateSummary::subject_cn)
                .map_or_else(|| "-".to_owned(), clean);
            let _ = writeln!(
                output,
                "  cert {path} certs={} cn={common_name} rev={} trust={} parse_error={}",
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
        for warning in audit.warnings() {
            let _ = writeln!(output, "  warning: {}", clean(warning));
        }
    }
    output
}

/// Renders archive results as JSON.
#[inline]
#[must_use]
#[allow(clippy::too_many_lines)] // One complete archive JSON projection.
pub fn render_json_report(results: &[ArchiveFileResult]) -> String {
    let entries = results
        .iter()
        .map(|result| {
            let audit = result.audit();
            let certificate_files = audit
                .certificate_files()
                .iter()
                .map(|file| {
                    let certificates = file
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
                    let findings = file
                        .risk()
                        .findings()
                        .iter()
                        .map(|finding| {
                            JsonValue::Object(vec![
                                ("code".to_owned(), string(finding.code())),
                                ("severity".to_owned(), string(finding.severity().as_str())),
                                ("detail".to_owned(), string(finding.detail())),
                            ])
                        })
                        .collect();
                    JsonValue::Object(vec![
                        (
                            "path".to_owned(),
                            string(&file.path().display().to_string()),
                        ),
                        ("certificates".to_owned(), JsonValue::Array(certificates)),
                        ("findings".to_owned(), JsonValue::Array(findings)),
                        ("revocation".to_owned(), string(file.revocation().as_str())),
                        (
                            "trusted".to_owned(),
                            string(file.trusted().map_or(
                                "-",
                                |trusted| {
                                    if trusted { "yes" } else { "no" }
                                },
                            )),
                        ),
                        (
                            "parse_error".to_owned(),
                            JsonValue::Bool(file.parse_error()),
                        ),
                    ])
                })
                .collect();
            let configs = audit
                .configs()
                .iter()
                .map(|config| {
                    let findings = config
                        .findings()
                        .iter()
                        .map(|finding| {
                            JsonValue::Object(vec![
                                ("code".to_owned(), string(finding.code())),
                                ("severity".to_owned(), string(finding.severity().as_str())),
                                ("detail".to_owned(), string(finding.detail())),
                            ])
                        })
                        .collect();
                    JsonValue::Object(vec![
                        (
                            "path".to_owned(),
                            string(&config.path().display().to_string()),
                        ),
                        (
                            "directives".to_owned(),
                            JsonValue::Number(
                                u64::try_from(config.directives().len()).unwrap_or(u64::MAX),
                            ),
                        ),
                        ("findings".to_owned(), JsonValue::Array(findings)),
                    ])
                })
                .collect();
            JsonValue::Object(vec![
                (
                    "path".to_owned(),
                    string(&result.path.display().to_string()),
                ),
                ("format".to_owned(), string(audit.format().as_str())),
                (
                    "entries".to_owned(),
                    JsonValue::Number(u64::try_from(audit.entries()).unwrap_or(u64::MAX)),
                ),
                (
                    "files".to_owned(),
                    JsonValue::Number(u64::try_from(audit.regular_files()).unwrap_or(u64::MAX)),
                ),
                ("bytes".to_owned(), JsonValue::Number(audit.bytes())),
                (
                    "certificate_files".to_owned(),
                    JsonValue::Array(certificate_files),
                ),
                ("configs".to_owned(), JsonValue::Array(configs)),
                (
                    "skipped_symlinks".to_owned(),
                    JsonValue::Number(u64::try_from(audit.skipped_symlinks()).unwrap_or(u64::MAX)),
                ),
                (
                    "skipped_large".to_owned(),
                    JsonValue::Number(u64::try_from(audit.skipped_large()).unwrap_or(u64::MAX)),
                ),
                (
                    "encrypted_entries".to_owned(),
                    JsonValue::Number(u64::try_from(audit.encrypted_entries()).unwrap_or(u64::MAX)),
                ),
                (
                    "limit_reached".to_owned(),
                    JsonValue::Bool(audit.limit_reached()),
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

    use super::{ArchiveFileResult, render_json_report, render_text};
    use crate::archive::audit_tar_archive;
    use crate::risk::RiskPolicy;
    use std::path::Path;

    #[test]
    fn renders_archive_results() {
        let audit = audit_tar_archive(
            include_bytes!("../../tests/fixtures/evidence.tar"),
            Path::new("evidence.tar"),
            RiskPolicy::default(),
            2026,
            None,
            None,
            &[],
        )
        .expect("archive");
        let results = vec![ArchiveFileResult::new("evidence.tar".into(), audit)];
        let text = render_text(&results);
        assert!(text.starts_with("evidence.tar format=tar"));
        assert!(text.contains("host_weak_ssh_cipher"));
        let json = render_json_report(&results);
        assert!(json.starts_with("[{\"path\":\"evidence.tar\""));
        assert!(json.contains("\"format\":\"tar\""));
    }
}
