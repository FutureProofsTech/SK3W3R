//! OCI image-layout reports.

use std::fmt::Write as _;
use std::path::{Path, PathBuf};

use crate::archive::ArchiveAudit;
use crate::container::ContainerAudit;
use crate::oci::{OciAudit, OciFinding, OciLayerResult, OciManifestResult};
use crate::report::json::{JsonValue, render as render_json};
use crate::sanitize::strip_terminal_controls;

/// One OCI layout and its audit.
#[derive(Debug)]
#[non_exhaustive]
pub struct OciLayoutResult {
    path: PathBuf,
    audit: OciAudit,
}

impl OciLayoutResult {
    /// Creates an OCI result.
    #[inline]
    #[must_use]
    pub const fn new(path: PathBuf, audit: OciAudit) -> Self {
        Self { path, audit }
    }

    /// Returns the layout path.
    #[inline]
    #[must_use]
    pub fn path(&self) -> &Path {
        &self.path
    }

    /// Returns the audit.
    #[inline]
    #[must_use]
    pub const fn audit(&self) -> &OciAudit {
        &self.audit
    }
}

/// Renders OCI results as terminal text.
#[inline]
#[must_use]
#[allow(clippy::too_many_lines)] // One OCI layout text projection.
pub fn render_text(results: &[OciLayoutResult]) -> String {
    let mut output = String::new();
    for result in results {
        let path = clean(&result.path.display().to_string());
        let audit = result.audit();
        let _ = writeln!(
            output,
            "{path} version={} manifests={} findings={} warnings={}",
            clean(audit.layout_version().unwrap_or("-")),
            audit.manifests().len(),
            audit.findings().len(),
            audit.warnings().len()
        );
        for warning in audit.warnings() {
            let _ = writeln!(output, "  warning: {}", clean(warning));
        }
        for finding in audit.findings() {
            write_finding(&mut output, finding);
        }
        for manifest in audit.manifests() {
            let config = manifest.config();
            let _ = writeln!(
                output,
                "  manifest digest={} platform={} media={} config={} config_match={} config_arch={} config_os={} layers={} findings={}",
                clean(manifest.digest()),
                clean(manifest.platform().unwrap_or("-")),
                clean(manifest.media_type().unwrap_or("-")),
                clean(manifest.config_digest().unwrap_or("-")),
                if manifest.config_match() { "yes" } else { "no" },
                config.and_then(ContainerAudit::architecture).unwrap_or("-"),
                config.and_then(ContainerAudit::os).unwrap_or("-"),
                manifest.layers().len(),
                manifest.findings().len()
            );
            for warning in manifest.warnings() {
                let _ = writeln!(output, "    warning: {}", clean(warning));
            }
            for finding in manifest.findings() {
                write_finding(&mut output, finding);
            }
            for layer in manifest.layers() {
                let archive = layer.archive();
                let _ = writeln!(
                    output,
                    "    layer digest={} size={} media={} match={} archive={} entries={} certs={} configs={} warnings={}",
                    clean(layer.digest()),
                    layer
                        .size()
                        .map_or_else(|| "-".to_owned(), |size| size.to_string()),
                    clean(layer.media_type().unwrap_or("-")),
                    if layer.digest_match() { "yes" } else { "no" },
                    archive.map_or("-", |audit| audit.format().as_str()),
                    archive.map_or(0, ArchiveAudit::entries),
                    archive.map_or(0, |audit| audit.certificate_files().len()),
                    archive.map_or(0, |audit| audit.configs().len()),
                    layer.warnings().len()
                );
                for warning in layer.warnings() {
                    let _ = writeln!(output, "      warning: {}", clean(warning));
                }
                if let Some(archive) = archive {
                    for certificate in archive.certificate_files() {
                        let leaf = certificate.certificates().first();
                        let _ = writeln!(
                            output,
                            "      cert path={} certs={} cn={} trust={} rev={}",
                            clean(&certificate.path().display().to_string()),
                            certificate.certificates().len(),
                            clean(
                                leaf.and_then(crate::probe::CertificateSummary::subject_cn)
                                    .unwrap_or("-")
                            ),
                            certificate.trusted().map_or("-", |trusted| if trusted {
                                "yes"
                            } else {
                                "no"
                            }),
                            certificate.revocation().as_str()
                        );
                        for finding in certificate.risk().findings() {
                            let _ = writeln!(
                                output,
                                "        [{}] {}: {}",
                                finding.severity().as_str(),
                                clean(finding.code()),
                                clean(finding.detail())
                            );
                        }
                    }
                    for config in archive.configs() {
                        let _ = writeln!(
                            output,
                            "      config path={} directives={} findings={}",
                            clean(&config.path().display().to_string()),
                            config.directives().len(),
                            config.findings().len()
                        );
                        for finding in config.findings() {
                            let _ = writeln!(
                                output,
                                "        [{}] {}: {}",
                                finding.severity().as_str(),
                                clean(finding.code()),
                                clean(finding.detail())
                            );
                        }
                    }
                }
            }
        }
    }
    output
}

fn write_finding(output: &mut String, finding: &OciFinding) {
    let _ = writeln!(
        output,
        "    [{}] {}: {}",
        finding.severity().as_str(),
        clean(finding.code()),
        clean(finding.detail())
    );
}

/// Renders OCI results as JSON.
#[inline]
#[must_use]
pub fn render_json_report(results: &[OciLayoutResult]) -> String {
    let entries = results
        .iter()
        .map(|result| {
            let audit = result.audit();
            JsonValue::Object(vec![
                (
                    "path".to_owned(),
                    string(&result.path.display().to_string()),
                ),
                (
                    "layout_version".to_owned(),
                    audit.layout_version().map_or(JsonValue::Null, string),
                ),
                (
                    "manifests".to_owned(),
                    JsonValue::Array(audit.manifests().iter().map(manifest_json).collect()),
                ),
                (
                    "findings".to_owned(),
                    JsonValue::Array(audit.findings().iter().map(finding_json).collect()),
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

fn manifest_json(manifest: &OciManifestResult) -> JsonValue {
    let config = manifest.config();
    JsonValue::Object(vec![
        ("digest".to_owned(), string(manifest.digest())),
        (
            "media_type".to_owned(),
            manifest.media_type().map_or(JsonValue::Null, string),
        ),
        (
            "platform".to_owned(),
            manifest.platform().map_or(JsonValue::Null, string),
        ),
        (
            "config_digest".to_owned(),
            manifest.config_digest().map_or(JsonValue::Null, string),
        ),
        (
            "config_match".to_owned(),
            JsonValue::Bool(manifest.config_match()),
        ),
        (
            "config_archive".to_owned(),
            config.map_or(JsonValue::Null, |config| {
                JsonValue::Object(vec![
                    (
                        "architecture".to_owned(),
                        config.architecture().map_or(JsonValue::Null, string),
                    ),
                    ("os".to_owned(), config.os().map_or(JsonValue::Null, string)),
                    (
                        "env".to_owned(),
                        JsonValue::Number(
                            u64::try_from(config.env_names().len()).unwrap_or(u64::MAX),
                        ),
                    ),
                    (
                        "labels".to_owned(),
                        JsonValue::Number(
                            u64::try_from(config.label_names().len()).unwrap_or(u64::MAX),
                        ),
                    ),
                    (
                        "findings".to_owned(),
                        JsonValue::Number(
                            u64::try_from(config.findings().len()).unwrap_or(u64::MAX),
                        ),
                    ),
                ])
            }),
        ),
        (
            "layers".to_owned(),
            JsonValue::Array(manifest.layers().iter().map(layer_json).collect()),
        ),
        (
            "findings".to_owned(),
            JsonValue::Array(manifest.findings().iter().map(finding_json).collect()),
        ),
        (
            "warnings".to_owned(),
            JsonValue::Array(
                manifest
                    .warnings()
                    .iter()
                    .map(|warning| string(warning))
                    .collect(),
            ),
        ),
    ])
}

fn layer_json(layer: &OciLayerResult) -> JsonValue {
    JsonValue::Object(vec![
        ("digest".to_owned(), string(layer.digest())),
        (
            "size".to_owned(),
            layer.size().map_or(JsonValue::Null, JsonValue::Number),
        ),
        (
            "media_type".to_owned(),
            layer.media_type().map_or(JsonValue::Null, string),
        ),
        (
            "digest_match".to_owned(),
            JsonValue::Bool(layer.digest_match()),
        ),
        (
            "archive".to_owned(),
            layer.archive().map_or(JsonValue::Null, archive_json),
        ),
        (
            "warnings".to_owned(),
            JsonValue::Array(
                layer
                    .warnings()
                    .iter()
                    .map(|warning| string(warning))
                    .collect(),
            ),
        ),
    ])
}

fn archive_json(audit: &ArchiveAudit) -> JsonValue {
    JsonValue::Object(vec![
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
            JsonValue::Number(u64::try_from(audit.certificate_files().len()).unwrap_or(u64::MAX)),
        ),
        (
            "configs".to_owned(),
            JsonValue::Number(u64::try_from(audit.configs().len()).unwrap_or(u64::MAX)),
        ),
        (
            "warnings".to_owned(),
            JsonValue::Number(u64::try_from(audit.warnings().len()).unwrap_or(u64::MAX)),
        ),
    ])
}

fn finding_json(finding: &OciFinding) -> JsonValue {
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
        clippy::expect_used,
        clippy::indexing_slicing,
        clippy::panic,
        clippy::unwrap_used
    )]

    use super::{OciLayoutResult, render_json_report, render_text};
    use crate::oci::audit_oci_layout;
    use crate::risk::RiskPolicy;

    #[test]
    fn renders_oci_layout() {
        let path =
            std::path::Path::new(env!("CARGO_MANIFEST_DIR")).join("tests/fixtures/oci-layout");
        let audit =
            audit_oci_layout(&path, RiskPolicy::default(), 2026, None, None, &[]).expect("oci");
        let results = vec![OciLayoutResult::new(path, audit)];
        let text = render_text(&results);
        assert!(text.contains("version=1.0.0"), "{text}");
        assert!(text.contains("manifests=1"), "{text}");
        assert!(text.contains("layer digest=sha256:"), "{text}");
        let json = render_json_report(&results);
        assert!(json.starts_with("[{\"path\":"), "{json}");
        assert!(json.contains("\"config_match\":true"), "{json}");
    }
}
