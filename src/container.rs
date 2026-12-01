//! OCI/Docker image manifest and config inventory.
//!
//! This reads manifest, manifest-index, Docker save `manifest.json`, and OCI
//! image-config JSON. It never pulls, extracts, or executes image content.

use crate::imports::json::{JsonError, JsonValue, parse};
use crate::risk::Severity;

/// Maximum container metadata file size accepted by the CLI.
pub const MAX_CONTAINER_FILE_BYTES: u64 = 4 * 1024 * 1024;
/// Maximum layers retained.
pub const MAX_CONTAINER_LAYERS: usize = 1_024;
/// Maximum index entries retained.
pub const MAX_CONTAINER_MANIFESTS: usize = 1_024;
/// Maximum environment names retained.
pub const MAX_CONTAINER_ENV: usize = 512;
/// Maximum labels/exposed ports retained.
pub const MAX_CONTAINER_LABELS: usize = 256;
/// Maximum history/diff-ID entries retained.
pub const MAX_CONTAINER_HISTORY: usize = 2_048;

/// Container metadata audit failure.
#[derive(Debug)]
#[non_exhaustive]
pub enum ContainerError {
    /// JSON parsing failed.
    Json(JsonError),
    /// The document shape is unsupported.
    Unsupported,
    /// A retention cap was exceeded.
    LimitExceeded(&'static str),
}

impl std::fmt::Display for ContainerError {
    #[inline]
    fn fmt(&self, formatter: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        match self {
            Self::Json(error) => write!(formatter, "JSON error: {error}"),
            Self::Unsupported => formatter.write_str("unsupported container metadata"),
            Self::LimitExceeded(what) => write!(formatter, "{what} limit exceeded"),
        }
    }
}

impl std::error::Error for ContainerError {
    #[inline]
    fn source(&self) -> Option<&(dyn std::error::Error + 'static)> {
        match self {
            Self::Json(error) => Some(error),
            _ => None,
        }
    }
}

impl From<JsonError> for ContainerError {
    #[inline]
    fn from(error: JsonError) -> Self {
        Self::Json(error)
    }
}

/// Container metadata kind.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
#[non_exhaustive]
pub enum ContainerKind {
    /// Single image manifest.
    Manifest,
    /// Manifest list / OCI index.
    Index,
    /// Docker save `manifest.json`.
    DockerSave,
    /// OCI/Docker image config.
    Config,
}

impl ContainerKind {
    /// Returns the stable name.
    #[inline]
    #[must_use]
    pub const fn as_str(self) -> &'static str {
        match self {
            Self::Manifest => "manifest",
            Self::Index => "index",
            Self::DockerSave => "docker-save",
            Self::Config => "config",
        }
    }
}

/// One container finding.
#[derive(Debug, Clone, PartialEq, Eq)]
#[non_exhaustive]
pub struct ContainerFinding {
    code: &'static str,
    title: &'static str,
    severity: Severity,
    detail: String,
}

impl ContainerFinding {
    /// Returns the stable finding code.
    #[inline]
    #[must_use]
    pub const fn code(&self) -> &'static str {
        self.code
    }

    /// Returns the short title.
    #[inline]
    #[must_use]
    pub const fn title(&self) -> &'static str {
        self.title
    }

    /// Returns the severity.
    #[inline]
    #[must_use]
    pub const fn severity(&self) -> Severity {
        self.severity
    }

    /// Returns the finding detail.
    #[inline]
    #[must_use]
    pub fn detail(&self) -> &str {
        &self.detail
    }
}

/// One image layer reference.
#[derive(Debug, Clone, PartialEq, Eq)]
#[non_exhaustive]
pub struct ContainerLayer {
    digest: Option<String>,
    size: Option<u64>,
    media_type: Option<String>,
}

impl ContainerLayer {
    /// Returns the layer digest.
    #[inline]
    #[must_use]
    pub fn digest(&self) -> Option<&str> {
        self.digest.as_deref()
    }

    /// Returns the layer size.
    #[inline]
    #[must_use]
    pub const fn size(&self) -> Option<u64> {
        self.size
    }

    /// Returns the layer media type.
    #[inline]
    #[must_use]
    pub fn media_type(&self) -> Option<&str> {
        self.media_type.as_deref()
    }
}

/// One manifest/index reference.
#[derive(Debug, Clone, PartialEq, Eq)]
#[non_exhaustive]
pub struct ContainerManifestRef {
    digest: Option<String>,
    media_type: Option<String>,
    architecture: Option<String>,
    os: Option<String>,
    variant: Option<String>,
}

impl ContainerManifestRef {
    /// Returns the manifest digest.
    #[inline]
    #[must_use]
    pub fn digest(&self) -> Option<&str> {
        self.digest.as_deref()
    }

    /// Returns the manifest media type.
    #[inline]
    #[must_use]
    pub fn media_type(&self) -> Option<&str> {
        self.media_type.as_deref()
    }

    /// Returns the platform architecture.
    #[inline]
    #[must_use]
    pub fn architecture(&self) -> Option<&str> {
        self.architecture.as_deref()
    }

    /// Returns the platform OS.
    #[inline]
    #[must_use]
    pub fn os(&self) -> Option<&str> {
        self.os.as_deref()
    }

    /// Returns the platform variant.
    #[inline]
    #[must_use]
    pub fn variant(&self) -> Option<&str> {
        self.variant.as_deref()
    }
}

/// Parsed container metadata.
#[derive(Debug)]
#[non_exhaustive]
pub struct ContainerAudit {
    kind: ContainerKind,
    media_type: Option<String>,
    schema_version: Option<u64>,
    architecture: Option<String>,
    os: Option<String>,
    variant: Option<String>,
    user: Option<String>,
    config_digests: Vec<String>,
    tags: Vec<String>,
    layers: Vec<ContainerLayer>,
    manifests: Vec<ContainerManifestRef>,
    env_names: Vec<String>,
    label_names: Vec<String>,
    exposed_ports: Vec<String>,
    diff_ids: Vec<String>,
    history_count: usize,
    findings: Vec<ContainerFinding>,
    warnings: Vec<String>,
}

impl ContainerAudit {
    /// Returns the metadata kind.
    #[inline]
    #[must_use]
    pub const fn kind(&self) -> ContainerKind {
        self.kind
    }

    /// Returns the media type.
    #[inline]
    #[must_use]
    pub fn media_type(&self) -> Option<&str> {
        self.media_type.as_deref()
    }

    /// Returns the schema version.
    #[inline]
    #[must_use]
    pub const fn schema_version(&self) -> Option<u64> {
        self.schema_version
    }

    /// Returns the platform architecture.
    #[inline]
    #[must_use]
    pub fn architecture(&self) -> Option<&str> {
        self.architecture.as_deref()
    }

    /// Returns the platform OS.
    #[inline]
    #[must_use]
    pub fn os(&self) -> Option<&str> {
        self.os.as_deref()
    }

    /// Returns the platform variant.
    #[inline]
    #[must_use]
    pub fn variant(&self) -> Option<&str> {
        self.variant.as_deref()
    }

    /// Returns the configured user.
    #[inline]
    #[must_use]
    pub fn user(&self) -> Option<&str> {
        self.user.as_deref()
    }

    /// Returns config digests.
    #[inline]
    #[must_use]
    pub fn config_digests(&self) -> &[String] {
        &self.config_digests
    }

    /// Returns repository tags.
    #[inline]
    #[must_use]
    pub fn tags(&self) -> &[String] {
        &self.tags
    }

    /// Returns layers.
    #[inline]
    #[must_use]
    pub fn layers(&self) -> &[ContainerLayer] {
        &self.layers
    }

    /// Returns index manifest references.
    #[inline]
    #[must_use]
    pub fn manifests(&self) -> &[ContainerManifestRef] {
        &self.manifests
    }

    /// Returns environment variable names only.
    #[inline]
    #[must_use]
    pub fn env_names(&self) -> &[String] {
        &self.env_names
    }

    /// Returns label names only.
    #[inline]
    #[must_use]
    pub fn label_names(&self) -> &[String] {
        &self.label_names
    }

    /// Returns exposed port keys.
    #[inline]
    #[must_use]
    pub fn exposed_ports(&self) -> &[String] {
        &self.exposed_ports
    }

    /// Returns rootfs diff IDs.
    #[inline]
    #[must_use]
    pub fn diff_ids(&self) -> &[String] {
        &self.diff_ids
    }

    /// Returns the history entry count.
    #[inline]
    #[must_use]
    pub const fn history_count(&self) -> usize {
        self.history_count
    }

    /// Returns findings.
    #[inline]
    #[must_use]
    pub fn findings(&self) -> &[ContainerFinding] {
        &self.findings
    }

    /// Returns non-fatal warnings.
    #[inline]
    #[must_use]
    pub fn warnings(&self) -> &[String] {
        &self.warnings
    }
}

/// Parses and audits one container metadata JSON document.
///
/// # Errors
///
/// Returns [`ContainerError`] for invalid JSON, unsupported shapes, or cap
/// violations.
#[inline]
#[must_use = "the result must be handled"]
pub fn audit_container(data: &[u8]) -> Result<ContainerAudit, ContainerError> {
    if data.len() > usize::try_from(MAX_CONTAINER_FILE_BYTES).unwrap_or(usize::MAX) {
        return Err(ContainerError::LimitExceeded("container metadata"));
    }
    let document = parse(data)?;
    match &document {
        JsonValue::Array(entries) => parse_docker_save(entries),
        JsonValue::Object(_) => {
            if document.get("manifests").is_some() {
                parse_index(&document)
            } else if document.get("layers").is_some() {
                parse_manifest(&document)
            } else if document.get("rootfs").is_some()
                || document.get("architecture").is_some()
                || document.get("os").is_some()
            {
                parse_config(&document)
            } else {
                Err(ContainerError::Unsupported)
            }
        }
        _ => Err(ContainerError::Unsupported),
    }
}

const fn base_audit(kind: ContainerKind) -> ContainerAudit {
    ContainerAudit {
        kind,
        media_type: None,
        schema_version: None,
        architecture: None,
        os: None,
        variant: None,
        user: None,
        config_digests: Vec::new(),
        tags: Vec::new(),
        layers: Vec::new(),
        manifests: Vec::new(),
        env_names: Vec::new(),
        label_names: Vec::new(),
        exposed_ports: Vec::new(),
        diff_ids: Vec::new(),
        history_count: 0,
        findings: Vec::new(),
        warnings: Vec::new(),
    }
}

fn parse_manifest(document: &JsonValue) -> Result<ContainerAudit, ContainerError> {
    let mut audit = base_audit(ContainerKind::Manifest);
    audit.media_type = string_field(document, "mediaType");
    audit.schema_version = document.get("schemaVersion").and_then(JsonValue::as_u64);
    if let Some(config) = document.get("config").and_then(JsonValue::as_object) {
        if let Some(digest) = member(config, "digest").and_then(JsonValue::as_str) {
            audit.config_digests.push(digest.to_owned());
        }
    }
    parse_layers(document.get("layers"), &mut audit)?;
    if audit.layers.is_empty() {
        add_finding(
            &mut audit.findings,
            "container_no_layers",
            "Container manifest has no layers",
            Severity::Low,
            "the manifest contains no layer descriptors".to_owned(),
        );
    }
    Ok(audit)
}

fn parse_index(document: &JsonValue) -> Result<ContainerAudit, ContainerError> {
    let mut audit = base_audit(ContainerKind::Index);
    audit.media_type = string_field(document, "mediaType");
    audit.schema_version = document.get("schemaVersion").and_then(JsonValue::as_u64);
    let Some(entries) = document.get("manifests").and_then(JsonValue::as_array) else {
        return Err(ContainerError::Unsupported);
    };
    if entries.len() > MAX_CONTAINER_MANIFESTS {
        return Err(ContainerError::LimitExceeded("container manifest"));
    }
    for entry in entries {
        let Some(object) = entry.as_object() else {
            continue;
        };
        let platform = member(object, "platform").and_then(JsonValue::as_object);
        let reference = ContainerManifestRef {
            digest: member(object, "digest")
                .and_then(JsonValue::as_str)
                .map(ToOwned::to_owned),
            media_type: member(object, "mediaType")
                .and_then(JsonValue::as_str)
                .map(ToOwned::to_owned),
            architecture: platform
                .and_then(|platform| member(platform, "architecture"))
                .and_then(JsonValue::as_str)
                .map(ToOwned::to_owned),
            os: platform
                .and_then(|platform| member(platform, "os"))
                .and_then(JsonValue::as_str)
                .map(ToOwned::to_owned),
            variant: platform
                .and_then(|platform| member(platform, "variant"))
                .and_then(JsonValue::as_str)
                .map(ToOwned::to_owned),
        };
        if reference
            .digest
            .as_deref()
            .is_none_or(|digest| !valid_digest(digest))
        {
            add_finding(
                &mut audit.findings,
                "container_invalid_manifest_digest",
                "Container manifest digest is invalid",
                Severity::Medium,
                "an index entry has a missing or malformed digest".to_owned(),
            );
        }
        audit.manifests.push(reference);
    }
    if audit.manifests.is_empty() {
        add_finding(
            &mut audit.findings,
            "container_empty_index",
            "Container index is empty",
            Severity::Low,
            "the index contains no manifests".to_owned(),
        );
    }
    Ok(audit)
}

fn parse_docker_save(entries: &[JsonValue]) -> Result<ContainerAudit, ContainerError> {
    let mut audit = base_audit(ContainerKind::DockerSave);
    for entry in entries {
        let Some(object) = entry.as_object() else {
            continue;
        };
        if let Some(config) = member(object, "Config").and_then(JsonValue::as_str) {
            audit.config_digests.push(config.to_owned());
        }
        if let Some(tags) = member(object, "RepoTags").and_then(JsonValue::as_array) {
            for tag in tags {
                if audit.tags.len() >= MAX_CONTAINER_LABELS {
                    break;
                }
                if let Some(tag) = tag.as_str() {
                    audit.tags.push(tag.to_owned());
                }
            }
        }
        if let Some(layers) = member(object, "Layers").and_then(JsonValue::as_array) {
            for layer in layers {
                if audit.layers.len() >= MAX_CONTAINER_LAYERS {
                    return Err(ContainerError::LimitExceeded("container layer"));
                }
                if let Some(digest) = layer.as_str() {
                    audit.layers.push(ContainerLayer {
                        digest: Some(digest.to_owned()),
                        size: None,
                        media_type: None,
                    });
                }
            }
        }
    }
    Ok(audit)
}

fn parse_config(document: &JsonValue) -> Result<ContainerAudit, ContainerError> {
    let mut audit = base_audit(ContainerKind::Config);
    audit.architecture = string_field(document, "architecture");
    audit.os = string_field(document, "os");
    audit.variant = string_field(document, "variant");
    if let Some(config) = document.get("config").and_then(JsonValue::as_object) {
        if let Some(user) = member(config, "User").and_then(JsonValue::as_str) {
            if user.is_empty() || user == "0" || user.eq_ignore_ascii_case("root") {
                add_finding(
                    &mut audit.findings,
                    "container_root_user",
                    "Container image runs as root",
                    Severity::Medium,
                    "the image config has an empty or root User".to_owned(),
                );
            }
            audit.user = Some(user.to_owned());
        }
        if let Some(env) = member(config, "Env").and_then(JsonValue::as_array) {
            for entry in env {
                if audit.env_names.len() >= MAX_CONTAINER_ENV {
                    break;
                }
                if let Some(entry) = entry.as_str() {
                    let name = entry.split('=').next().unwrap_or(entry);
                    if secret_name(name) {
                        add_finding(
                            &mut audit.findings,
                            "container_secret_env",
                            "Container environment names a secret",
                            Severity::High,
                            format!("environment variable {name} looks secret-bearing"),
                        );
                    }
                    audit.env_names.push(name.to_owned());
                }
            }
        }
        if let Some(labels) = member(config, "Labels").and_then(JsonValue::as_object) {
            for (name, _value) in labels {
                if audit.label_names.len() >= MAX_CONTAINER_LABELS {
                    break;
                }
                audit.label_names.push(name.clone());
            }
        }
        if let Some(ports) = member(config, "ExposedPorts").and_then(JsonValue::as_object) {
            for (name, _value) in ports {
                if audit.exposed_ports.len() >= MAX_CONTAINER_LABELS {
                    break;
                }
                audit.exposed_ports.push(name.clone());
            }
        }
    }
    if let Some(rootfs) = document.get("rootfs").and_then(JsonValue::as_object) {
        if let Some(diff_ids) = member(rootfs, "diff_ids").and_then(JsonValue::as_array) {
            if diff_ids.len() > MAX_CONTAINER_HISTORY {
                return Err(ContainerError::LimitExceeded("container diff ID"));
            }
            for diff_id in diff_ids {
                if let Some(diff_id) = diff_id.as_str() {
                    audit.diff_ids.push(diff_id.to_owned());
                }
            }
        }
    }
    if let Some(history) = document.get("history").and_then(JsonValue::as_array) {
        if history.len() > MAX_CONTAINER_HISTORY {
            return Err(ContainerError::LimitExceeded("container history"));
        }
        audit.history_count = history.len();
    }
    Ok(audit)
}

fn parse_layers(
    layers: Option<&JsonValue>,
    audit: &mut ContainerAudit,
) -> Result<(), ContainerError> {
    let Some(layers) = layers.and_then(JsonValue::as_array) else {
        return Ok(());
    };
    if layers.len() > MAX_CONTAINER_LAYERS {
        return Err(ContainerError::LimitExceeded("container layer"));
    }
    for layer in layers {
        let Some(object) = layer.as_object() else {
            continue;
        };
        let digest = member(object, "digest")
            .and_then(JsonValue::as_str)
            .map(ToOwned::to_owned);
        if digest.as_deref().is_none_or(|digest| !valid_digest(digest)) {
            add_finding(
                &mut audit.findings,
                "container_invalid_layer_digest",
                "Container layer digest is invalid",
                Severity::Medium,
                "a layer descriptor has a missing or malformed digest".to_owned(),
            );
        }
        audit.layers.push(ContainerLayer {
            digest,
            size: member(object, "size").and_then(JsonValue::as_u64),
            media_type: member(object, "mediaType")
                .and_then(JsonValue::as_str)
                .map(ToOwned::to_owned),
        });
    }
    if audit.layers.len() > 1 {
        let mut seen = Vec::new();
        for layer in &audit.layers {
            if let Some(digest) = layer.digest.as_deref() {
                if seen.contains(&digest) {
                    add_finding(
                        &mut audit.findings,
                        "container_duplicate_layer",
                        "Container manifest repeats a layer",
                        Severity::Low,
                        format!("layer {digest} appears more than once"),
                    );
                    break;
                }
                seen.push(digest);
            }
        }
    }
    Ok(())
}

fn valid_digest(value: &str) -> bool {
    let Some((algorithm, hex)) = value.split_once(':') else {
        return false;
    };
    if algorithm.is_empty()
        || !algorithm
            .bytes()
            .all(|byte| byte.is_ascii_alphanumeric() || matches!(byte, b'_' | b'+' | b'.' | b'-'))
        || hex.len() < 32
        || hex.len() > 128
    {
        return false;
    }
    hex.bytes().all(|byte| byte.is_ascii_hexdigit())
}

fn secret_name(name: &str) -> bool {
    let upper = name.to_ascii_uppercase();
    [
        "PASSWORD",
        "PASSWD",
        "SECRET",
        "TOKEN",
        "PRIVATE_KEY",
        "ACCESS_KEY",
        "API_KEY",
        "CREDENTIAL",
    ]
    .iter()
    .any(|needle| upper.contains(needle))
}

fn string_field(document: &JsonValue, name: &str) -> Option<String> {
    document
        .get(name)
        .and_then(JsonValue::as_str)
        .map(ToOwned::to_owned)
}

fn member<'a>(object: &'a [(String, JsonValue)], key: &str) -> Option<&'a JsonValue> {
    object
        .iter()
        .find(|(name, _value)| name == key)
        .map(|(_name, value)| value)
}

fn add_finding(
    findings: &mut Vec<ContainerFinding>,
    code: &'static str,
    title: &'static str,
    severity: Severity,
    detail: String,
) {
    if findings.iter().any(|finding| finding.code == code) {
        return;
    }
    findings.push(ContainerFinding {
        code,
        title,
        severity,
        detail,
    });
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

    use super::{ContainerKind, audit_container};

    const MANIFEST: &str = r#"{
      "schemaVersion": 2,
      "mediaType": "application/vnd.oci.image.manifest.v1+json",
      "config": {"mediaType": "application/vnd.oci.image.config.v1+json",
                 "digest": "sha256:aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa",
                 "size": 123},
      "layers": [
        {"mediaType": "application/vnd.oci.image.layer.v1.tar+gzip",
         "digest": "sha256:bbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbb",
         "size": 456}
      ]
    }"#;

    const CONFIG: &str = r#"{
      "architecture": "amd64", "os": "linux",
      "config": {
        "User": "root",
        "Env": ["PATH=/usr/bin", "DB_PASSWORD=hidden"],
        "Labels": {"org.opencontainers.image.source": "https://example.test"},
        "ExposedPorts": {"443/tcp": {}}
      },
      "rootfs": {"type": "layers", "diff_ids": ["sha256:cccccccccccccccccccccccccccccccccccccccccccccccccccccccccccccccc"]},
      "history": [{}, {}]
    }"#;

    #[test]
    fn inventories_manifest_and_config() {
        let manifest = audit_container(MANIFEST.as_bytes()).expect("manifest");
        assert_eq!(manifest.kind(), ContainerKind::Manifest);
        assert_eq!(manifest.layers().len(), 1);
        assert_eq!(manifest.config_digests().len(), 1);

        let config = audit_container(CONFIG.as_bytes()).expect("config");
        assert_eq!(config.kind(), ContainerKind::Config);
        assert_eq!(config.architecture(), Some("amd64"));
        assert_eq!(config.env_names().len(), 2);
        assert_eq!(config.history_count(), 2);
        assert!(
            config
                .findings()
                .iter()
                .any(|finding| finding.code() == "container_secret_env")
        );
        assert!(
            config
                .findings()
                .iter()
                .any(|finding| finding.code() == "container_root_user")
        );
    }

    #[test]
    fn rejects_unknown_documents() {
        assert!(audit_container(br#"{"hello":"world"}"#).is_err());
        assert!(audit_container(b"not json").is_err());
    }
}
