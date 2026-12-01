//! Evidence-bundle reports.

use std::fmt::Write as _;
use std::path::{Path, PathBuf};

use crate::bundle::{BundleFinding, BundleManifest, BundleVerification};
use crate::report::json::{JsonValue, render as render_json};
use crate::sanitize::strip_terminal_controls;

/// One bundle creation result.
#[derive(Debug)]
#[non_exhaustive]
pub struct BundleCreateResult {
    root: PathBuf,
    manifest_path: PathBuf,
    manifest: BundleManifest,
}

impl BundleCreateResult {
    /// Creates a result.
    #[inline]
    #[must_use]
    pub const fn new(root: PathBuf, manifest_path: PathBuf, manifest: BundleManifest) -> Self {
        Self {
            root,
            manifest_path,
            manifest,
        }
    }

    /// Returns the bundle root.
    #[inline]
    #[must_use]
    pub fn root(&self) -> &Path {
        &self.root
    }

    /// Returns the manifest path.
    #[inline]
    #[must_use]
    pub fn manifest_path(&self) -> &Path {
        &self.manifest_path
    }

    /// Returns the manifest.
    #[inline]
    #[must_use]
    pub const fn manifest(&self) -> &BundleManifest {
        &self.manifest
    }
}

/// One bundle verification result.
#[derive(Debug)]
#[non_exhaustive]
pub struct BundleVerifyResult {
    manifest_path: PathBuf,
    root: PathBuf,
    verification: BundleVerification,
}

impl BundleVerifyResult {
    /// Creates a result.
    #[inline]
    #[must_use]
    pub const fn new(
        manifest_path: PathBuf,
        root: PathBuf,
        verification: BundleVerification,
    ) -> Self {
        Self {
            manifest_path,
            root,
            verification,
        }
    }

    /// Returns the manifest path.
    #[inline]
    #[must_use]
    pub fn manifest_path(&self) -> &Path {
        &self.manifest_path
    }

    /// Returns the bundle root.
    #[inline]
    #[must_use]
    pub fn root(&self) -> &Path {
        &self.root
    }

    /// Returns the verification.
    #[inline]
    #[must_use]
    pub const fn verification(&self) -> &BundleVerification {
        &self.verification
    }
}

/// Renders bundle creation as terminal text.
#[inline]
#[must_use]
pub fn render_create_text(result: &BundleCreateResult) -> String {
    let retention = result
        .manifest()
        .retention_days()
        .map_or_else(|| "-".to_owned(), |days| days.to_string());
    format!(
        "bundle-create root={} manifest={} files={} bytes={} retention_days={} retain_until_unix={}\n",
        clean(&result.root.display().to_string()),
        clean(&result.manifest_path.display().to_string()),
        result.manifest().files().len(),
        result.manifest().bytes(),
        retention,
        result
            .manifest()
            .retain_until_unix()
            .map_or_else(|| "-".to_owned(), |value| value.to_string())
    )
}

/// Renders bundle creation as JSON.
#[inline]
#[must_use]
pub fn render_create_json(result: &BundleCreateResult) -> String {
    render_json(&JsonValue::Object(vec![
        (
            "root".to_owned(),
            string(&result.root.display().to_string()),
        ),
        (
            "manifest".to_owned(),
            string(&result.manifest_path.display().to_string()),
        ),
        (
            "retention_days".to_owned(),
            result
                .manifest()
                .retention_days()
                .map_or(JsonValue::Null, |days| JsonValue::Number(u64::from(days))),
        ),
        (
            "retain_until_unix".to_owned(),
            result
                .manifest()
                .retain_until_unix()
                .map_or(JsonValue::Null, JsonValue::Number),
        ),
        (
            "files".to_owned(),
            JsonValue::Array(
                result
                    .manifest()
                    .files()
                    .iter()
                    .map(|file| {
                        JsonValue::Object(vec![
                            ("path".to_owned(), string(file.path())),
                            ("size".to_owned(), JsonValue::Number(file.size())),
                            ("sha256".to_owned(), string(file.sha256())),
                        ])
                    })
                    .collect(),
            ),
        ),
        (
            "bytes".to_owned(),
            JsonValue::Number(result.manifest().bytes()),
        ),
    ]))
}

/// Renders bundle verification as terminal text.
#[inline]
#[must_use]
pub fn render_verify_text(result: &BundleVerifyResult) -> String {
    let verification = result.verification();
    let mut output = format!(
        "bundle-verify manifest={} root={} files={} matched={} missing={} mismatched={} signature={} ok={} findings={}\n",
        clean(&result.manifest_path.display().to_string()),
        clean(&result.root.display().to_string()),
        verification.files(),
        verification.matched(),
        verification.missing(),
        verification.mismatched(),
        verification.signature().map_or("-", |value| value.as_str()),
        verification.ok(),
        verification.findings().len()
    );
    for finding in verification.findings() {
        let _ = writeln!(output, "  {}", finding_line(finding));
    }
    output
}

/// Renders bundle verification as JSON.
#[inline]
#[must_use]
pub fn render_verify_json(result: &BundleVerifyResult) -> String {
    let verification = result.verification();
    render_json(&JsonValue::Object(vec![
        (
            "manifest".to_owned(),
            string(&result.manifest_path.display().to_string()),
        ),
        (
            "root".to_owned(),
            string(&result.root.display().to_string()),
        ),
        (
            "files".to_owned(),
            JsonValue::Number(u64::try_from(verification.files()).unwrap_or(u64::MAX)),
        ),
        (
            "matched".to_owned(),
            JsonValue::Number(u64::try_from(verification.matched()).unwrap_or(u64::MAX)),
        ),
        (
            "missing".to_owned(),
            JsonValue::Number(u64::try_from(verification.missing()).unwrap_or(u64::MAX)),
        ),
        (
            "mismatched".to_owned(),
            JsonValue::Number(u64::try_from(verification.mismatched()).unwrap_or(u64::MAX)),
        ),
        (
            "signature".to_owned(),
            verification
                .signature()
                .map_or(JsonValue::Null, |value| string(value.as_str())),
        ),
        ("ok".to_owned(), JsonValue::Bool(verification.ok())),
        (
            "findings".to_owned(),
            JsonValue::Array(verification.findings().iter().map(finding_json).collect()),
        ),
    ]))
}

fn finding_line(finding: &BundleFinding) -> String {
    format!(
        "[{}] {}: {}",
        finding.severity().as_str(),
        clean(finding.code()),
        clean(finding.detail())
    )
}

fn finding_json(finding: &BundleFinding) -> JsonValue {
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

    use super::{BundleCreateResult, BundleVerifyResult, render_create_text, render_verify_text};
    use crate::bundle::{create_bundle, verify_bundle};
    use std::fs;
    use std::path::PathBuf;
    use std::time::{SystemTime, UNIX_EPOCH};

    fn temp_dir() -> PathBuf {
        let stamp = SystemTime::now()
            .duration_since(UNIX_EPOCH)
            .unwrap()
            .as_nanos();
        let path = std::env::temp_dir().join(format!("sk3w3r-bundle-report-{stamp}"));
        fs::create_dir(&path).unwrap();
        path
    }

    #[test]
    fn renders_bundle_create_and_verify() {
        let root = temp_dir();
        fs::write(root.join("report.json"), b"{}").unwrap();
        let manifest_path = root.with_extension("json");
        let manifest = create_bundle(&root, &manifest_path).expect("create");
        let created = BundleCreateResult::new(root.clone(), manifest_path.clone(), manifest);
        let text = render_create_text(&created);
        assert!(text.starts_with("bundle-create"), "{text}");
        let verification = verify_bundle(&manifest_path, &root, None).expect("verify");
        let verified = BundleVerifyResult::new(manifest_path.clone(), root.clone(), verification);
        let text = render_verify_text(&verified);
        assert!(text.contains("ok=true"), "{text}");
        fs::remove_dir_all(root).unwrap();
        let _ = fs::remove_file(manifest_path);
    }
}
