//! Bounded signed evidence-bundle creation and verification.
//!
//! A bundle manifest records relative paths, sizes, and SHA-256 hashes. A
//! detached CMS/OpenPGP signature over the manifest is optional and verified
//! with the existing detached verifiers.

use std::fs;
use std::path::{Component, Path, PathBuf};

use sk3w3r_core::crypto::sha256::sha256;

use crate::cms::{CmsVerification, verify_cms_detached};
use crate::imports::json::{JsonError, JsonValue, parse};
use crate::report::json::{JsonValue as OutValue, render as render_json};
use crate::risk::Severity;

/// Maximum files in one bundle.
pub const MAX_BUNDLE_FILES: usize = 100_000;
/// Maximum total bytes in one bundle.
pub const MAX_BUNDLE_BYTES: u64 = 4 * 1024 * 1024 * 1024;
/// Maximum manifest size.
pub const MAX_BUNDLE_MANIFEST_BYTES: u64 = 16 * 1024 * 1024;
/// Maximum traversal depth.
pub const MAX_BUNDLE_DEPTH: usize = 32;

const BUNDLE_FORMAT: &str = "sk3w3r-evidence-bundle-v1";

/// Bundle failure.
#[derive(Debug)]
#[non_exhaustive]
pub enum BundleError {
    /// I/O failed.
    Io(std::io::Error),
    /// Manifest JSON failed.
    Json(JsonError),
    /// The manifest shape is invalid.
    Invalid,
    /// A path escaped or was not a regular file.
    Path,
    /// A cap was exceeded.
    LimitExceeded(&'static str),
}

impl std::fmt::Display for BundleError {
    #[inline]
    fn fmt(&self, formatter: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        match self {
            Self::Io(error) => write!(formatter, "bundle I/O error: {error}"),
            Self::Json(error) => write!(formatter, "bundle JSON error: {error}"),
            Self::Invalid => formatter.write_str("invalid evidence bundle"),
            Self::Path => formatter.write_str("invalid bundle path"),
            Self::LimitExceeded(what) => write!(formatter, "{what} limit exceeded"),
        }
    }
}

impl std::error::Error for BundleError {
    #[inline]
    fn source(&self) -> Option<&(dyn std::error::Error + 'static)> {
        match self {
            Self::Io(error) => Some(error),
            Self::Json(error) => Some(error),
            _ => None,
        }
    }
}

impl From<std::io::Error> for BundleError {
    #[inline]
    fn from(error: std::io::Error) -> Self {
        Self::Io(error)
    }
}

impl From<JsonError> for BundleError {
    #[inline]
    fn from(error: JsonError) -> Self {
        Self::Json(error)
    }
}

/// One manifest file entry.
#[derive(Debug, Clone, PartialEq, Eq)]
#[non_exhaustive]
pub struct BundleFile {
    path: String,
    size: u64,
    sha256: String,
}

impl BundleFile {
    /// Returns the relative path.
    #[inline]
    #[must_use]
    pub fn path(&self) -> &str {
        &self.path
    }

    /// Returns the file size.
    #[inline]
    #[must_use]
    pub const fn size(&self) -> u64 {
        self.size
    }

    /// Returns the lowercase SHA-256.
    #[inline]
    #[must_use]
    pub fn sha256(&self) -> &str {
        &self.sha256
    }
}

/// Created bundle manifest.
#[derive(Debug)]
#[non_exhaustive]
pub struct BundleManifest {
    files: Vec<BundleFile>,
    bytes: u64,
    created_unix: Option<u64>,
    retention_days: Option<u32>,
    retain_until_unix: Option<u64>,
}

impl BundleManifest {
    /// Returns the files.
    #[inline]
    #[must_use]
    pub fn files(&self) -> &[BundleFile] {
        &self.files
    }

    /// Returns the total size.
    #[inline]
    #[must_use]
    pub const fn bytes(&self) -> u64 {
        self.bytes
    }

    /// Returns the manifest creation time, when retention is set.
    #[inline]
    #[must_use]
    pub const fn created_unix(&self) -> Option<u64> {
        self.created_unix
    }

    /// Returns the retention period in days, when set.
    #[inline]
    #[must_use]
    pub const fn retention_days(&self) -> Option<u32> {
        self.retention_days
    }

    /// Returns the retention expiry time, when set.
    #[inline]
    #[must_use]
    pub const fn retain_until_unix(&self) -> Option<u64> {
        self.retain_until_unix
    }
}

/// One verification finding.
#[derive(Debug, Clone, PartialEq, Eq)]
#[non_exhaustive]
pub struct BundleFinding {
    code: &'static str,
    title: &'static str,
    severity: Severity,
    detail: String,
}

impl BundleFinding {
    /// Returns the stable code.
    #[inline]
    #[must_use]
    pub const fn code(&self) -> &'static str {
        self.code
    }

    /// Returns the title.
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

/// Verification result.
#[derive(Debug)]
#[non_exhaustive]
pub struct BundleVerification {
    files: usize,
    matched: usize,
    missing: usize,
    mismatched: usize,
    signature: Option<CmsVerification>,
    findings: Vec<BundleFinding>,
}

impl BundleVerification {
    /// Returns the manifest file count.
    #[inline]
    #[must_use]
    pub const fn files(&self) -> usize {
        self.files
    }

    /// Returns matched files.
    #[inline]
    #[must_use]
    pub const fn matched(&self) -> usize {
        self.matched
    }

    /// Returns missing files.
    #[inline]
    #[must_use]
    pub const fn missing(&self) -> usize {
        self.missing
    }

    /// Returns size/hash mismatches.
    #[inline]
    #[must_use]
    pub const fn mismatched(&self) -> usize {
        self.mismatched
    }

    /// Returns the CMS signature result, when supplied.
    #[inline]
    #[must_use]
    pub const fn signature(&self) -> Option<CmsVerification> {
        self.signature
    }

    /// Returns findings.
    #[inline]
    #[must_use]
    pub fn findings(&self) -> &[BundleFinding] {
        &self.findings
    }

    /// Returns `true` when all files and the optional signature matched.
    #[inline]
    #[must_use]
    pub fn ok(&self) -> bool {
        self.missing == 0
            && self.mismatched == 0
            && self
                .signature
                .is_none_or(|value| value == CmsVerification::Verified)
    }
}

/// Creates a manifest for a directory tree.
///
/// # Errors
///
/// Returns [`BundleError`] for I/O, unsafe paths, symlinks, or cap violations.
#[inline]
#[must_use = "the result must be handled"]
pub fn create_bundle(root: &Path, manifest_path: &Path) -> Result<BundleManifest, BundleError> {
    create_bundle_with_retention(root, manifest_path, None)
}

/// Creates a manifest with an optional retention period.
///
/// # Errors
///
/// Returns [`BundleError`] for I/O, unsafe paths, cap violations, or an invalid
/// retention period.
#[inline]
#[must_use = "the result must be handled"]
pub fn create_bundle_with_retention(
    root: &Path,
    manifest_path: &Path,
    retention_days: Option<u32>,
) -> Result<BundleManifest, BundleError> {
    if retention_days.is_some_and(|days| !(1..=36_500).contains(&days)) {
        return Err(BundleError::Invalid);
    }
    let mut files = Vec::new();
    let mut bytes = 0_u64;
    collect_files(root, root, 0, manifest_path, &mut files, &mut bytes)?;
    files.sort_by(|left, right| left.path.cmp(&right.path));
    let (created_unix, retain_until_unix) = retention_days.map_or((None, None), |days| {
        let created = now_unix();
        let seconds = u64::from(days).saturating_mul(86_400);
        (Some(created), Some(created.saturating_add(seconds)))
    });
    let manifest = BundleManifest {
        files,
        bytes,
        created_unix,
        retention_days,
        retain_until_unix,
    };
    let json = render_manifest(&manifest);
    fs::write(manifest_path, json)?;
    Ok(manifest)
}

fn now_unix() -> u64 {
    std::time::SystemTime::now()
        .duration_since(std::time::UNIX_EPOCH)
        .map_or(0, |duration| duration.as_secs())
}

fn collect_files(
    root: &Path,
    current: &Path,
    depth: usize,
    manifest_path: &Path,
    files: &mut Vec<BundleFile>,
    bytes: &mut u64,
) -> Result<(), BundleError> {
    if depth > MAX_BUNDLE_DEPTH {
        return Err(BundleError::LimitExceeded("bundle depth"));
    }
    for entry in fs::read_dir(current)? {
        let entry = entry?;
        let path = entry.path();
        let metadata = fs::symlink_metadata(&path)?;
        if metadata.file_type().is_symlink() {
            continue;
        }
        if metadata.file_type().is_dir() {
            collect_files(
                root,
                &path,
                depth.saturating_add(1),
                manifest_path,
                files,
                bytes,
            )?;
        } else if metadata.file_type().is_file() && path != manifest_path {
            if files.len() >= MAX_BUNDLE_FILES {
                return Err(BundleError::LimitExceeded("bundle file"));
            }
            *bytes = bytes
                .checked_add(metadata.len())
                .ok_or(BundleError::LimitExceeded("bundle bytes"))?;
            if *bytes > MAX_BUNDLE_BYTES {
                return Err(BundleError::LimitExceeded("bundle bytes"));
            }
            let data = fs::read(&path)?;
            files.push(BundleFile {
                path: relative_path(root, &path)?,
                size: metadata.len(),
                sha256: hex_lower(&sha256(&data)),
            });
        }
    }
    Ok(())
}

fn relative_path(root: &Path, path: &Path) -> Result<String, BundleError> {
    let relative = path
        .strip_prefix(root)
        .map_err(|_error| BundleError::Path)?;
    let mut output = String::new();
    for component in relative.components() {
        let Component::Normal(part) = component else {
            return Err(BundleError::Path);
        };
        let part = part.to_str().ok_or(BundleError::Path)?;
        if !output.is_empty() {
            output.push('/');
        }
        output.push_str(part);
    }
    if output.is_empty() {
        return Err(BundleError::Path);
    }
    Ok(output)
}

fn render_manifest(manifest: &BundleManifest) -> String {
    let files = manifest
        .files
        .iter()
        .map(|file| {
            OutValue::Object(vec![
                ("path".to_owned(), OutValue::String(file.path.clone())),
                ("size".to_owned(), OutValue::Number(file.size)),
                ("sha256".to_owned(), OutValue::String(file.sha256.clone())),
            ])
        })
        .collect();
    let mut members = vec![
        (
            "format".to_owned(),
            OutValue::String(BUNDLE_FORMAT.to_owned()),
        ),
        ("files".to_owned(), OutValue::Array(files)),
    ];
    if let Some(created) = manifest.created_unix {
        members.push(("created_unix".to_owned(), OutValue::Number(created)));
    }
    if let Some(days) = manifest.retention_days {
        members.push((
            "retention_days".to_owned(),
            OutValue::Number(u64::from(days)),
        ));
    }
    if let Some(until) = manifest.retain_until_unix {
        members.push(("retain_until_unix".to_owned(), OutValue::Number(until)));
    }
    render_json(&OutValue::Object(members))
}

/// Verifies a manifest and optional detached CMS signature.
///
/// # Errors
///
/// Returns [`BundleError`] for malformed manifests, unsafe paths, or a cap
/// violation. Individual missing/mismatched files are findings.
#[inline]
#[allow(clippy::too_many_lines)] // Manifest, file, retention, and signature verification.
#[must_use = "the result must be handled"]
pub fn verify_bundle(
    manifest_path: &Path,
    root: &Path,
    signature_path: Option<&Path>,
) -> Result<BundleVerification, BundleError> {
    let manifest_data = read_bounded(manifest_path, MAX_BUNDLE_MANIFEST_BYTES)?;
    let document = parse(&manifest_data)?;
    let object = document.as_object().ok_or(BundleError::Invalid)?;
    let format = member(object, "format")
        .and_then(JsonValue::as_str)
        .ok_or(BundleError::Invalid)?;
    if format != BUNDLE_FORMAT {
        return Err(BundleError::Invalid);
    }
    let entries = member(object, "files")
        .and_then(JsonValue::as_array)
        .ok_or(BundleError::Invalid)?;
    if entries.len() > MAX_BUNDLE_FILES {
        return Err(BundleError::LimitExceeded("bundle file"));
    }
    let created = member(object, "created_unix").and_then(JsonValue::as_u64);
    let retention = member(object, "retention_days").and_then(JsonValue::as_u64);
    let retain_until = member(object, "retain_until_unix").and_then(JsonValue::as_u64);
    let retention_state = match (created, retention, retain_until) {
        (None, None, None) => None,
        (Some(created), Some(days), Some(until)) if (1..=36_500).contains(&days) => {
            let expected = created
                .checked_add(days.checked_mul(86_400).ok_or(BundleError::Invalid)?)
                .ok_or(BundleError::Invalid)?;
            if expected != until {
                return Err(BundleError::Invalid);
            }
            Some((created, days, until))
        }
        _ => return Err(BundleError::Invalid),
    };
    let mut findings = Vec::new();
    if let Some((created, days, until)) = retention_state {
        if until < created || now_unix() > until {
            findings.push(finding(
                "bundle_retention_expired",
                "Evidence bundle retention period has expired",
                Severity::High,
                format!("retention_days={days} created_unix={created} retain_until_unix={until}"),
            ));
        }
    }
    let mut matched = 0_usize;
    let mut missing = 0_usize;
    let mut mismatched = 0_usize;
    for entry in entries {
        let Some(entry) = entry.as_object() else {
            return Err(BundleError::Invalid);
        };
        let relative = member(entry, "path")
            .and_then(JsonValue::as_str)
            .ok_or(BundleError::Invalid)?;
        let expected_size = member(entry, "size")
            .and_then(JsonValue::as_u64)
            .ok_or(BundleError::Invalid)?;
        let expected_hash = member(entry, "sha256")
            .and_then(JsonValue::as_str)
            .ok_or(BundleError::Invalid)?;
        let path = safe_join(root, relative)?;
        let metadata = match fs::symlink_metadata(&path) {
            Ok(metadata) if metadata.file_type().is_file() => metadata,
            Ok(_) | Err(_) => {
                missing = missing.saturating_add(1);
                findings.push(finding(
                    "bundle_missing",
                    "Bundle file is missing",
                    Severity::High,
                    format!("{relative} is missing or not a regular file"),
                ));
                continue;
            }
        };
        let data = fs::read(&path)?;
        let actual_hash = hex_lower(&sha256(&data));
        if metadata.len() != expected_size || actual_hash != expected_hash {
            mismatched = mismatched.saturating_add(1);
            findings.push(finding(
                "bundle_mismatch",
                "Bundle file hash/size mismatch",
                Severity::High,
                format!("{relative} does not match the manifest"),
            ));
        } else {
            matched = matched.saturating_add(1);
        }
    }
    let signature = if let Some(signature_path) = signature_path {
        let signature_data = read_bounded(signature_path, MAX_BUNDLE_MANIFEST_BYTES)?;
        let audit = verify_cms_detached(&signature_data, &manifest_data)
            .map_err(|_error| BundleError::Invalid)?;
        let verification = audit.verification();
        if verification != CmsVerification::Verified {
            findings.push(finding(
                "bundle_signature_failed",
                "Bundle signature did not verify",
                Severity::High,
                format!("CMS verification result: {}", verification.as_str()),
            ));
        }
        Some(verification)
    } else {
        None
    };
    Ok(BundleVerification {
        files: entries.len(),
        matched,
        missing,
        mismatched,
        signature,
        findings,
    })
}

fn safe_join(root: &Path, relative: &str) -> Result<PathBuf, BundleError> {
    let path = Path::new(relative);
    if path.is_absolute() {
        return Err(BundleError::Path);
    }
    for component in path.components() {
        if !matches!(component, Component::Normal(_)) {
            return Err(BundleError::Path);
        }
    }
    Ok(root.join(path))
}

fn read_bounded(path: &Path, max: u64) -> Result<Vec<u8>, BundleError> {
    let metadata = fs::metadata(path)?;
    if metadata.len() > max {
        return Err(BundleError::LimitExceeded("bundle manifest"));
    }
    Ok(fs::read(path)?)
}

fn member<'a>(object: &'a [(String, JsonValue)], key: &str) -> Option<&'a JsonValue> {
    object
        .iter()
        .find(|(name, _value)| name == key)
        .map(|(_name, value)| value)
}

fn hex_lower(bytes: &[u8]) -> String {
    let mut output = String::with_capacity(bytes.len().saturating_mul(2));
    for byte in bytes {
        let _ = core::fmt::Write::write_fmt(&mut output, format_args!("{byte:02x}"));
    }
    output
}

const fn finding(
    code: &'static str,
    title: &'static str,
    severity: Severity,
    detail: String,
) -> BundleFinding {
    BundleFinding {
        code,
        title,
        severity,
        detail,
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

    use super::{create_bundle, create_bundle_with_retention, verify_bundle};
    use std::fs;
    use std::path::PathBuf;
    use std::time::{SystemTime, UNIX_EPOCH};

    fn temp_dir() -> PathBuf {
        let stamp = SystemTime::now()
            .duration_since(UNIX_EPOCH)
            .unwrap()
            .as_nanos();
        let path = std::env::temp_dir().join(format!("sk3w3r-bundle-{stamp}"));
        fs::create_dir(&path).unwrap();
        path
    }

    #[test]
    fn creates_and_verifies_bundle() {
        let root = temp_dir();
        fs::write(root.join("report.json"), b"{}").unwrap();
        fs::write(root.join("notes.txt"), b"hello").unwrap();
        let manifest = root.with_extension("json");
        let created = create_bundle(&root, &manifest).expect("create");
        assert_eq!(created.files().len(), 2);
        let verified = verify_bundle(&manifest, &root, None).expect("verify");
        assert!(verified.ok());
        assert_eq!(verified.matched(), 2);
        fs::remove_dir_all(root).unwrap();
        let _ = fs::remove_file(manifest);
    }

    #[test]
    fn enforces_retention_periods() {
        let root = temp_dir();
        fs::write(root.join("report.json"), b"{}").unwrap();
        let manifest = root.with_extension("json");
        let created = create_bundle_with_retention(&root, &manifest, Some(30)).expect("create");
        assert_eq!(created.retention_days(), Some(30));
        let created_unix = created.created_unix().expect("created");
        let until = created.retain_until_unix().expect("until");
        assert_eq!(until, created_unix + 30 * 86_400);
        let verified = verify_bundle(&manifest, &root, None).expect("verify");
        assert!(verified.ok());
        let text = fs::read_to_string(&manifest).expect("manifest");
        let old_created = 1_u64;
        let old_until = old_created + 30 * 86_400;
        let text = text
            .replace(
                &format!("\"created_unix\":{created_unix}"),
                &format!("\"created_unix\":{old_created}"),
            )
            .replace(
                &format!("\"retain_until_unix\":{until}"),
                &format!("\"retain_until_unix\":{old_until}"),
            );
        fs::write(&manifest, text).expect("rewrite");
        let verified = verify_bundle(&manifest, &root, None).expect("verify expired");
        assert!(
            verified
                .findings()
                .iter()
                .any(|finding| finding.code() == "bundle_retention_expired")
        );
        assert!(create_bundle_with_retention(&root, &manifest, Some(0)).is_err());
        fs::remove_dir_all(root).unwrap();
        let _ = fs::remove_file(manifest);
    }

    #[test]
    fn detects_tampering() {
        let root = temp_dir();
        fs::write(root.join("report.json"), b"{}").unwrap();
        let manifest = root.with_extension("json");
        create_bundle(&root, &manifest).expect("create");
        fs::write(root.join("report.json"), b"tampered").unwrap();
        let verified = verify_bundle(&manifest, &root, None).expect("verify");
        assert!(!verified.ok());
        assert_eq!(verified.mismatched(), 1);
        fs::remove_dir_all(root).unwrap();
        let _ = fs::remove_file(manifest);
    }
}
