//! Bounded OCI image-layout scanning.
//!
//! The scanner reads `index.json`, manifests, configs, and layer blobs from a
//! local OCI layout. Layer contents are audited in memory with the existing
//! archive classifier; nothing is extracted or executed.

use std::fs;
use std::path::{Path, PathBuf};

use sk3w3r_core::crypto::sha256::sha256;

use crate::archive::{ArchiveAudit, ArchiveError, MAX_ARCHIVE_FILE_BYTES, audit_archive};
use crate::container::{ContainerAudit, ContainerError, ContainerKind, audit_container};
use crate::imports::json::{JsonError, JsonValue, parse};
use crate::pki::TrustStore;
use crate::revocation::RevocationStore;
use crate::risk::{RiskPolicy, Severity};

/// Maximum manifests scanned from one layout.
pub const MAX_OCI_MANIFESTS: usize = 64;
/// Maximum layers scanned per manifest.
pub const MAX_OCI_LAYERS: usize = 1_024;
/// Maximum bytes accepted across all blobs in one layout.
pub const MAX_OCI_TOTAL_BYTES: u64 = 1024 * 1024 * 1024;
/// Maximum `index.json` bytes.
pub const MAX_OCI_INDEX_BYTES: u64 = 4 * 1024 * 1024;
/// Maximum manifest blob bytes.
pub const MAX_OCI_MANIFEST_BYTES: u64 = 4 * 1024 * 1024;
/// Maximum config blob bytes.
pub const MAX_OCI_CONFIG_BYTES: u64 = 4 * 1024 * 1024;

/// OCI layout scan failure.
#[derive(Debug)]
#[non_exhaustive]
pub enum OciError {
    /// A layout file or blob could not be read.
    Io(std::io::Error),
    /// JSON parsing failed.
    Json(JsonError),
    /// Container metadata parsing failed.
    Container(ContainerError),
    /// Archive parsing failed.
    Archive(ArchiveError),
    /// The layout shape is invalid.
    Invalid,
    /// A size/count cap was exceeded.
    LimitExceeded(&'static str),
}

impl std::fmt::Display for OciError {
    #[inline]
    fn fmt(&self, formatter: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        match self {
            Self::Io(error) => write!(formatter, "OCI layout I/O error: {error}"),
            Self::Json(error) => write!(formatter, "OCI layout JSON error: {error}"),
            Self::Container(error) => write!(formatter, "OCI container metadata error: {error}"),
            Self::Archive(error) => write!(formatter, "OCI layer archive error: {error}"),
            Self::Invalid => formatter.write_str("invalid OCI layout"),
            Self::LimitExceeded(what) => write!(formatter, "{what} limit exceeded"),
        }
    }
}

impl std::error::Error for OciError {
    #[inline]
    fn source(&self) -> Option<&(dyn std::error::Error + 'static)> {
        match self {
            Self::Io(error) => Some(error),
            Self::Json(error) => Some(error),
            Self::Container(error) => Some(error),
            Self::Archive(error) => Some(error),
            _ => None,
        }
    }
}

impl From<std::io::Error> for OciError {
    #[inline]
    fn from(error: std::io::Error) -> Self {
        Self::Io(error)
    }
}

impl From<JsonError> for OciError {
    #[inline]
    fn from(error: JsonError) -> Self {
        Self::Json(error)
    }
}

impl From<ContainerError> for OciError {
    #[inline]
    fn from(error: ContainerError) -> Self {
        Self::Container(error)
    }
}

impl From<ArchiveError> for OciError {
    #[inline]
    fn from(error: ArchiveError) -> Self {
        Self::Archive(error)
    }
}

/// One OCI finding.
#[derive(Debug, Clone, PartialEq, Eq)]
#[non_exhaustive]
pub struct OciFinding {
    code: &'static str,
    title: &'static str,
    severity: Severity,
    detail: String,
}

impl OciFinding {
    /// Returns the stable code.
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

    /// Returns the detail.
    #[inline]
    #[must_use]
    pub fn detail(&self) -> &str {
        &self.detail
    }
}

/// One audited layer.
#[derive(Debug)]
#[non_exhaustive]
pub struct OciLayerResult {
    digest: String,
    size: Option<u64>,
    media_type: Option<String>,
    digest_match: bool,
    archive: Option<ArchiveAudit>,
    warnings: Vec<String>,
}

impl OciLayerResult {
    /// Returns the layer digest.
    #[inline]
    #[must_use]
    pub fn digest(&self) -> &str {
        &self.digest
    }

    /// Returns the declared layer size.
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

    /// Returns whether the blob hash matched the digest.
    #[inline]
    #[must_use]
    pub const fn digest_match(&self) -> bool {
        self.digest_match
    }

    /// Returns the parsed archive evidence, when the layer is supported.
    #[inline]
    #[must_use]
    pub const fn archive(&self) -> Option<&ArchiveAudit> {
        self.archive.as_ref()
    }

    /// Returns non-fatal layer warnings.
    #[inline]
    #[must_use]
    pub fn warnings(&self) -> &[String] {
        &self.warnings
    }
}

/// One audited image manifest.
#[derive(Debug)]
#[non_exhaustive]
pub struct OciManifestResult {
    digest: String,
    media_type: Option<String>,
    platform: Option<String>,
    config_digest: Option<String>,
    config_match: bool,
    config: Option<ContainerAudit>,
    layers: Vec<OciLayerResult>,
    findings: Vec<OciFinding>,
    warnings: Vec<String>,
}

impl OciManifestResult {
    /// Returns the manifest digest.
    #[inline]
    #[must_use]
    pub fn digest(&self) -> &str {
        &self.digest
    }

    /// Returns the manifest media type.
    #[inline]
    #[must_use]
    pub fn media_type(&self) -> Option<&str> {
        self.media_type.as_deref()
    }

    /// Returns the platform string.
    #[inline]
    #[must_use]
    pub fn platform(&self) -> Option<&str> {
        self.platform.as_deref()
    }

    /// Returns the config digest.
    #[inline]
    #[must_use]
    pub fn config_digest(&self) -> Option<&str> {
        self.config_digest.as_deref()
    }

    /// Returns whether the config blob hash matched.
    #[inline]
    #[must_use]
    pub const fn config_match(&self) -> bool {
        self.config_match
    }

    /// Returns the parsed config.
    #[inline]
    #[must_use]
    pub const fn config(&self) -> Option<&ContainerAudit> {
        self.config.as_ref()
    }

    /// Returns layers.
    #[inline]
    #[must_use]
    pub fn layers(&self) -> &[OciLayerResult] {
        &self.layers
    }

    /// Returns manifest findings.
    #[inline]
    #[must_use]
    pub fn findings(&self) -> &[OciFinding] {
        &self.findings
    }

    /// Returns manifest warnings.
    #[inline]
    #[must_use]
    pub fn warnings(&self) -> &[String] {
        &self.warnings
    }
}

/// Parsed OCI layout.
#[derive(Debug)]
#[non_exhaustive]
pub struct OciAudit {
    layout_version: Option<String>,
    manifests: Vec<OciManifestResult>,
    findings: Vec<OciFinding>,
    warnings: Vec<String>,
}

impl OciAudit {
    /// Returns the declared layout version.
    #[inline]
    #[must_use]
    pub fn layout_version(&self) -> Option<&str> {
        self.layout_version.as_deref()
    }

    /// Returns manifests.
    #[inline]
    #[must_use]
    pub fn manifests(&self) -> &[OciManifestResult] {
        &self.manifests
    }

    /// Returns layout findings.
    #[inline]
    #[must_use]
    pub fn findings(&self) -> &[OciFinding] {
        &self.findings
    }

    /// Returns layout warnings.
    #[inline]
    #[must_use]
    pub fn warnings(&self) -> &[String] {
        &self.warnings
    }
}

/// Scans one local OCI image layout.
///
/// # Errors
///
/// Returns [`OciError`] for missing/invalid layout files, malformed metadata,
/// digest/path violations, or a size/count cap.
#[inline]
#[must_use = "the result must be handled"]
#[allow(clippy::too_many_arguments, clippy::too_many_lines)] // One layout walk.
pub fn audit_oci_layout(
    root: &Path,
    policy: RiskPolicy,
    year: u32,
    trust_store: Option<&TrustStore>,
    revocation_store: Option<&RevocationStore>,
    required_policies: &[Vec<u8>],
) -> Result<OciAudit, OciError> {
    let mut warnings = Vec::new();
    let mut findings = Vec::new();
    let layout_version = if let Ok(data) = read_layout_file(root, "oci-layout", 4096) {
        let document = parse(&data)?;
        let version = document
            .get("imageLayoutVersion")
            .and_then(JsonValue::as_str)
            .map(ToOwned::to_owned);
        if version.as_deref() != Some("1.0.0") {
            warnings.push("OCI layout version is not 1.0.0".to_owned());
        }
        version
    } else {
        warnings.push("oci-layout file is missing or unreadable".to_owned());
        None
    };
    let index_data = read_layout_file(root, "index.json", MAX_OCI_INDEX_BYTES)?;
    let index = audit_container(&index_data)?;
    if index.kind() != ContainerKind::Index {
        return Err(OciError::Invalid);
    }
    if index.manifests().len() > MAX_OCI_MANIFESTS {
        return Err(OciError::LimitExceeded("OCI manifest"));
    }
    let mut manifests = Vec::new();
    let mut total_bytes = u64::try_from(index_data.len()).unwrap_or(u64::MAX);
    for reference in index.manifests() {
        let Some(digest) = reference.digest() else {
            warnings.push("index entry has no digest".to_owned());
            continue;
        };
        let (manifest_data, manifest_match) =
            read_blob(root, digest, MAX_OCI_MANIFEST_BYTES, &mut total_bytes)?;
        let mut manifest_findings = Vec::new();
        if !manifest_match {
            manifest_findings.push(finding(
                "oci_digest_mismatch",
                "OCI manifest digest mismatch",
                Severity::High,
                format!("manifest blob does not match {digest}"),
            ));
        }
        let manifest = audit_container(&manifest_data)?;
        if manifest.kind() != ContainerKind::Manifest {
            warnings.push(format!("index entry {digest} is not an image manifest"));
            continue;
        }
        let config_digest = manifest.config_digests().first().cloned();
        let (config_match, config) = if let Some(config_digest) = config_digest.as_deref() {
            let (data, matched) =
                read_blob(root, config_digest, MAX_OCI_CONFIG_BYTES, &mut total_bytes)?;
            if !matched {
                manifest_findings.push(finding(
                    "oci_digest_mismatch",
                    "OCI config digest mismatch",
                    Severity::High,
                    format!("config blob does not match {config_digest}"),
                ));
            }
            match audit_container(&data) {
                Ok(audit) => (matched, Some(audit)),
                Err(_error) => {
                    warnings.push(format!("config {config_digest} could not be parsed"));
                    (matched, None)
                }
            }
        } else {
            manifest_findings.push(finding(
                "oci_missing_config",
                "OCI manifest has no config",
                Severity::High,
                "the image manifest does not declare a config descriptor".to_owned(),
            ));
            (false, None)
        };
        if manifest.layers().len() > MAX_OCI_LAYERS {
            return Err(OciError::LimitExceeded("OCI layer"));
        }
        let mut layers = Vec::new();
        for layer in manifest.layers() {
            let Some(digest) = layer.digest() else {
                warnings.push("layer has no digest".to_owned());
                continue;
            };
            let (data, matched) =
                read_blob(root, digest, MAX_ARCHIVE_FILE_BYTES, &mut total_bytes)?;
            let mut layer_warnings = Vec::new();
            if !matched {
                manifest_findings.push(finding(
                    "oci_digest_mismatch",
                    "OCI layer digest mismatch",
                    Severity::High,
                    format!("layer blob does not match {digest}"),
                ));
            }
            let archive = if layer
                .media_type()
                .is_some_and(|media_type| media_type.contains("zstd"))
            {
                layer_warnings.push("zstd-compressed layer is not decoded".to_owned());
                None
            } else {
                match audit_archive(
                    &data,
                    Path::new(&format!("{}!layer:{digest}", root.display())),
                    policy,
                    year,
                    trust_store,
                    revocation_store,
                    required_policies,
                ) {
                    Ok(audit) => Some(audit),
                    Err(error) => {
                        layer_warnings.push(format!("layer archive not classified: {error}"));
                        None
                    }
                }
            };
            layers.push(OciLayerResult {
                digest: digest.to_owned(),
                size: layer.size(),
                media_type: layer.media_type().map(ToOwned::to_owned),
                digest_match: matched,
                archive,
                warnings: layer_warnings,
            });
        }
        manifests.push(OciManifestResult {
            digest: digest.to_owned(),
            media_type: reference.media_type().map(ToOwned::to_owned),
            platform: reference.architecture().map(|architecture| {
                format!("{architecture}/{}", reference.os().unwrap_or("unknown"))
            }),
            config_digest,
            config_match,
            config,
            layers,
            findings: manifest_findings,
            warnings: manifest.warnings().to_vec(),
        });
    }
    if manifests.is_empty() {
        findings.push(finding(
            "oci_no_manifests",
            "OCI layout contains no image manifests",
            Severity::High,
            "index.json has no usable manifest entries".to_owned(),
        ));
    }
    Ok(OciAudit {
        layout_version,
        manifests,
        findings,
        warnings,
    })
}

fn read_layout_file(root: &Path, name: &str, max: u64) -> Result<Vec<u8>, OciError> {
    let path: PathBuf = root.join(name);
    read_regular_file(&path, max)
}

fn read_blob(
    root: &Path,
    digest: &str,
    max: u64,
    total: &mut u64,
) -> Result<(Vec<u8>, bool), OciError> {
    let hex = digest
        .strip_prefix("sha256:")
        .filter(|hex| hex.len() == 64 && hex.bytes().all(|byte| byte.is_ascii_hexdigit()))
        .ok_or(OciError::Invalid)?;
    let path = root.join("blobs").join("sha256").join(hex);
    let data = read_regular_file(&path, max)?;
    *total = total
        .checked_add(u64::try_from(data.len()).unwrap_or(u64::MAX))
        .ok_or(OciError::LimitExceeded("OCI total bytes"))?;
    if *total > MAX_OCI_TOTAL_BYTES {
        return Err(OciError::LimitExceeded("OCI total bytes"));
    }
    let expected = hex.to_ascii_lowercase();
    let actual = hex_lower(&sha256(&data));
    Ok((data, actual == expected))
}

fn read_regular_file(path: &Path, max: u64) -> Result<Vec<u8>, OciError> {
    let metadata = fs::symlink_metadata(path)?;
    if metadata.file_type().is_symlink() || !metadata.file_type().is_file() {
        return Err(OciError::Invalid);
    }
    if metadata.len() > max {
        return Err(OciError::LimitExceeded("OCI blob"));
    }
    Ok(fs::read(path)?)
}

fn hex_lower(bytes: &[u8]) -> String {
    let mut output = String::with_capacity(bytes.len().saturating_mul(2));
    for byte in bytes {
        let _ = core::fmt::Write::write_fmt(&mut output, format_args!("{byte:02x}"));
    }
    output
}

fn finding(
    code: &'static str,
    title: &'static str,
    severity: Severity,
    detail: impl Into<String>,
) -> OciFinding {
    OciFinding {
        code,
        title,
        severity,
        detail: detail.into(),
    }
}

#[cfg(test)]
mod tests {
    #![allow(
        clippy::expect_used,
        clippy::indexing_slicing,
        clippy::panic,
        clippy::unwrap_used
    )]

    use super::{MAX_OCI_MANIFESTS, audit_oci_layout};
    use crate::risk::RiskPolicy;
    use std::path::Path;

    #[test]
    fn scans_oci_fixture_layout() {
        let path = Path::new(env!("CARGO_MANIFEST_DIR")).join("tests/fixtures/oci-layout");
        let audit = audit_oci_layout(&path, RiskPolicy::default(), 2026, None, None, &[])
            .expect("oci layout");
        assert_eq!(audit.layout_version(), Some("1.0.0"));
        assert_eq!(audit.manifests().len(), 1);
        assert!(audit.manifests().len() < MAX_OCI_MANIFESTS);
        let manifest = &audit.manifests()[0];
        assert_eq!(manifest.layers().len(), 1);
        assert!(manifest.config_match());
        assert_eq!(
            manifest.config().and_then(|config| config.architecture()),
            Some("amd64")
        );
        let layer = &manifest.layers()[0];
        assert!(layer.digest_match());
        assert_eq!(
            layer
                .archive()
                .map(|archive| archive.certificate_files().len()),
            Some(1)
        );
    }
}
