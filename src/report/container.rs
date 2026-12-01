//! Container metadata reports.

use std::fmt::Write as _;
use std::path::{Path, PathBuf};

use crate::container::{ContainerAudit, ContainerFinding};
use crate::report::json::{JsonValue, render as render_json};
use crate::sanitize::strip_terminal_controls;

/// One container metadata file and its audit.
#[derive(Debug)]
#[non_exhaustive]
pub struct ContainerFileResult {
    path: PathBuf,
    audit: ContainerAudit,
}

impl ContainerFileResult {
    /// Creates a container result.
    #[inline]
    #[must_use]
    pub const fn new(path: PathBuf, audit: ContainerAudit) -> Self {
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
    pub const fn audit(&self) -> &ContainerAudit {
        &self.audit
    }
}

/// Renders container results as terminal text.
#[inline]
#[must_use]
pub fn render_text(results: &[ContainerFileResult]) -> String {
    let mut output = String::new();
    for result in results {
        let path = clean(&result.path.display().to_string());
        let audit = result.audit();
        let _ = writeln!(
            output,
            "{path} kind={} media={} schema={} arch={} os={} variant={} user={} layers={} manifests={} tags={} env={} labels={} ports={} diff_ids={} history={} findings={}",
            audit.kind().as_str(),
            clean(audit.media_type().unwrap_or("-")),
            audit
                .schema_version()
                .map_or_else(|| "-".to_owned(), |version| version.to_string()),
            clean(audit.architecture().unwrap_or("-")),
            clean(audit.os().unwrap_or("-")),
            clean(audit.variant().unwrap_or("-")),
            clean(audit.user().unwrap_or("-")),
            audit.layers().len(),
            audit.manifests().len(),
            audit.tags().len(),
            audit.env_names().len(),
            audit.label_names().len(),
            audit.exposed_ports().len(),
            audit.diff_ids().len(),
            audit.history_count(),
            audit.findings().len()
        );
        for layer in audit.layers() {
            let _ = writeln!(
                output,
                "  layer digest={} size={} media={}",
                clean(layer.digest().unwrap_or("-")),
                layer
                    .size()
                    .map_or_else(|| "-".to_owned(), |size| size.to_string()),
                clean(layer.media_type().unwrap_or("-"))
            );
        }
        for manifest in audit.manifests() {
            let _ = writeln!(
                output,
                "  manifest digest={} arch={} os={} variant={} media={}",
                clean(manifest.digest().unwrap_or("-")),
                clean(manifest.architecture().unwrap_or("-")),
                clean(manifest.os().unwrap_or("-")),
                clean(manifest.variant().unwrap_or("-")),
                clean(manifest.media_type().unwrap_or("-"))
            );
        }
        for warning in audit.warnings() {
            let _ = writeln!(output, "  warning: {}", clean(warning));
        }
        for finding in audit.findings() {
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

/// Renders container results as JSON.
#[inline]
#[must_use]
#[allow(clippy::too_many_lines)] // One complete container JSON projection.
pub fn render_json_report(results: &[ContainerFileResult]) -> String {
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
                    "media_type".to_owned(),
                    string(audit.media_type().unwrap_or("-")),
                ),
                (
                    "schema_version".to_owned(),
                    audit
                        .schema_version()
                        .map_or(JsonValue::Null, JsonValue::Number),
                ),
                (
                    "architecture".to_owned(),
                    string(audit.architecture().unwrap_or("-")),
                ),
                ("os".to_owned(), string(audit.os().unwrap_or("-"))),
                ("variant".to_owned(), string(audit.variant().unwrap_or("-"))),
                ("user".to_owned(), string(audit.user().unwrap_or("-"))),
                (
                    "config_digests".to_owned(),
                    JsonValue::Array(
                        audit
                            .config_digests()
                            .iter()
                            .map(|digest| string(digest))
                            .collect(),
                    ),
                ),
                (
                    "tags".to_owned(),
                    JsonValue::Array(audit.tags().iter().map(|tag| string(tag)).collect()),
                ),
                (
                    "layers".to_owned(),
                    JsonValue::Array(
                        audit
                            .layers()
                            .iter()
                            .map(|layer| {
                                JsonValue::Object(vec![
                                    ("digest".to_owned(), string(layer.digest().unwrap_or("-"))),
                                    (
                                        "size".to_owned(),
                                        layer.size().map_or(JsonValue::Null, JsonValue::Number),
                                    ),
                                    (
                                        "media_type".to_owned(),
                                        string(layer.media_type().unwrap_or("-")),
                                    ),
                                ])
                            })
                            .collect(),
                    ),
                ),
                (
                    "manifests".to_owned(),
                    JsonValue::Array(
                        audit
                            .manifests()
                            .iter()
                            .map(|manifest| {
                                JsonValue::Object(vec![
                                    (
                                        "digest".to_owned(),
                                        string(manifest.digest().unwrap_or("-")),
                                    ),
                                    (
                                        "architecture".to_owned(),
                                        string(manifest.architecture().unwrap_or("-")),
                                    ),
                                    ("os".to_owned(), string(manifest.os().unwrap_or("-"))),
                                    (
                                        "variant".to_owned(),
                                        string(manifest.variant().unwrap_or("-")),
                                    ),
                                    (
                                        "media_type".to_owned(),
                                        string(manifest.media_type().unwrap_or("-")),
                                    ),
                                ])
                            })
                            .collect(),
                    ),
                ),
                (
                    "env_names".to_owned(),
                    JsonValue::Array(audit.env_names().iter().map(|name| string(name)).collect()),
                ),
                (
                    "label_names".to_owned(),
                    JsonValue::Array(
                        audit
                            .label_names()
                            .iter()
                            .map(|name| string(name))
                            .collect(),
                    ),
                ),
                (
                    "exposed_ports".to_owned(),
                    JsonValue::Array(
                        audit
                            .exposed_ports()
                            .iter()
                            .map(|port| string(port))
                            .collect(),
                    ),
                ),
                (
                    "diff_ids".to_owned(),
                    JsonValue::Array(
                        audit
                            .diff_ids()
                            .iter()
                            .map(|diff_id| string(diff_id))
                            .collect(),
                    ),
                ),
                (
                    "history_count".to_owned(),
                    JsonValue::Number(u64::try_from(audit.history_count()).unwrap_or(u64::MAX)),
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

fn finding_json(finding: &ContainerFinding) -> JsonValue {
    JsonValue::Object(vec![
        ("code".to_owned(), string(finding.code())),
        ("severity".to_owned(), string(finding.severity().as_str())),
        ("title".to_owned(), string(finding.title())),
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

    use super::{ContainerFileResult, render_json_report, render_text};
    use crate::container::audit_container;

    const CONFIG: &str = r#"{
      "architecture": "amd64", "os": "linux",
      "config": {"User": "root", "Env": ["DB_PASSWORD=x"], "ExposedPorts": {"443/tcp": {}}},
      "rootfs": {"diff_ids": ["sha256:cccccccccccccccccccccccccccccccccccccccccccccccccccccccccccccccc"]},
      "history": [{}]
    }"#;

    #[test]
    fn renders_container_results() {
        let audit = audit_container(CONFIG.as_bytes()).expect("config");
        let results = vec![ContainerFileResult::new("config.json".into(), audit)];
        let text = render_text(&results);
        assert!(text.starts_with("config.json kind=config"));
        assert!(text.contains("container_secret_env"));
        let json = render_json_report(&results);
        assert!(json.starts_with("[{\"path\":\"config.json\""));
        assert!(json.contains("\"kind\":\"config\""));
    }
}
