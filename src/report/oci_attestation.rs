//! OCI image/attestation digest-binding reports.

use std::fmt::Write as _;
use std::path::{Path, PathBuf};

use crate::report::json::{JsonValue, render as render_json};
use crate::sanitize::strip_terminal_controls;
use crate::sigstore::SigstoreVerification;

/// One manifest digest and its attestation binding.
#[derive(Debug, Clone, PartialEq, Eq)]
#[non_exhaustive]
pub struct OciManifestBinding {
    digest: String,
    matches: Option<bool>,
}

impl OciManifestBinding {
    /// Creates a binding.
    #[inline]
    #[must_use]
    pub const fn new(digest: String, matches: Option<bool>) -> Self {
        Self { digest, matches }
    }

    /// Returns the manifest digest.
    #[inline]
    #[must_use]
    pub fn digest(&self) -> &str {
        &self.digest
    }

    /// Returns whether the attestation subject matches.
    #[inline]
    #[must_use]
    pub const fn matches(&self) -> Option<bool> {
        self.matches
    }
}

/// One OCI attestation check.
#[derive(Debug)]
#[non_exhaustive]
pub struct OciAttestationResult {
    layout: PathBuf,
    bundle: PathBuf,
    signature: SigstoreVerification,
    manifests: Vec<OciManifestBinding>,
}

impl OciAttestationResult {
    /// Creates a result.
    #[inline]
    #[must_use]
    pub const fn new(
        layout: PathBuf,
        bundle: PathBuf,
        signature: SigstoreVerification,
        manifests: Vec<OciManifestBinding>,
    ) -> Self {
        Self {
            layout,
            bundle,
            signature,
            manifests,
        }
    }

    /// Returns the layout path.
    #[inline]
    #[must_use]
    pub fn layout(&self) -> &Path {
        &self.layout
    }

    /// Returns the bundle path.
    #[inline]
    #[must_use]
    pub fn bundle(&self) -> &Path {
        &self.bundle
    }

    /// Returns the signature status.
    #[inline]
    #[must_use]
    pub const fn signature(&self) -> SigstoreVerification {
        self.signature
    }

    /// Returns manifest bindings.
    #[inline]
    #[must_use]
    pub fn manifests(&self) -> &[OciManifestBinding] {
        &self.manifests
    }

    /// Returns the number of matched manifests.
    #[inline]
    #[must_use]
    pub fn matched(&self) -> usize {
        self.manifests
            .iter()
            .filter(|binding| binding.matches == Some(true))
            .count()
    }
}

/// Renders an OCI attestation check as terminal text.
#[inline]
#[must_use]
pub fn render_text(result: &OciAttestationResult) -> String {
    let mut output = format!(
        "oci-attestation layout={} bundle={} signature={} manifests={} matched={}\n",
        clean(&result.layout.display().to_string()),
        clean(&result.bundle.display().to_string()),
        result.signature().as_str(),
        result.manifests().len(),
        result.matched()
    );
    for binding in result.manifests() {
        let _ = writeln!(
            output,
            "  manifest digest={} match={}",
            clean(binding.digest()),
            binding
                .matches()
                .map_or("-", |matches| if matches { "yes" } else { "no" })
        );
    }
    output
}

/// Renders an OCI attestation check as JSON.
#[inline]
#[must_use]
pub fn render_json_report(result: &OciAttestationResult) -> String {
    render_json(&JsonValue::Object(vec![
        (
            "layout".to_owned(),
            string(&result.layout.display().to_string()),
        ),
        (
            "bundle".to_owned(),
            string(&result.bundle.display().to_string()),
        ),
        ("signature".to_owned(), string(result.signature().as_str())),
        (
            "matched".to_owned(),
            JsonValue::Number(u64::try_from(result.matched()).unwrap_or(u64::MAX)),
        ),
        (
            "manifests".to_owned(),
            JsonValue::Array(
                result
                    .manifests()
                    .iter()
                    .map(|binding| {
                        JsonValue::Object(vec![
                            ("digest".to_owned(), string(binding.digest())),
                            (
                                "match".to_owned(),
                                binding.matches().map_or(JsonValue::Null, JsonValue::Bool),
                            ),
                        ])
                    })
                    .collect(),
            ),
        ),
    ]))
}

fn clean(value: &str) -> String {
    strip_terminal_controls(value)
}

fn string(value: &str) -> JsonValue {
    JsonValue::String(value.to_owned())
}
