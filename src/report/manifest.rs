//! Package-manifest inventory reports.

use std::fmt::Write as _;
use std::path::{Path, PathBuf};

use crate::manifest::{ManifestAudit, ManifestFinding, ManifestPackage};
use crate::report::json::{JsonValue, render as render_json};
use crate::sanitize::strip_terminal_controls;

/// One manifest and its inventory.
#[derive(Debug)]
#[non_exhaustive]
pub struct ManifestFileResult {
    path: PathBuf,
    audit: ManifestAudit,
}

impl ManifestFileResult {
    /// Creates a manifest result.
    #[inline]
    #[must_use]
    pub const fn new(path: PathBuf, audit: ManifestAudit) -> Self {
        Self { path, audit }
    }

    /// Returns the source path.
    #[inline]
    #[must_use]
    pub fn path(&self) -> &Path {
        &self.path
    }

    /// Returns the parsed audit.
    #[inline]
    #[must_use]
    pub const fn audit(&self) -> &ManifestAudit {
        &self.audit
    }
}

/// Renders manifest inventories as terminal text.
#[inline]
#[must_use]
pub fn render_text(results: &[ManifestFileResult]) -> String {
    let mut output = String::new();
    for result in results {
        let path = clean(&result.path.display().to_string());
        let audit = result.audit();
        let _ = writeln!(
            output,
            "{path} format={} packages={} crypto={} warnings={}",
            audit.format().as_str(),
            audit.packages().len(),
            audit.crypto_packages().len(),
            audit.warnings().len()
        );
        for warning in audit.warnings() {
            let _ = writeln!(output, "  warning: {}", clean(warning));
        }
        for package in audit.packages() {
            let _ = writeln!(
                output,
                "  package name={} version={} crypto={}",
                clean(package.name()),
                clean(package.version().unwrap_or("-")),
                if package.crypto_related() {
                    "yes"
                } else {
                    "no"
                }
            );
            for finding in package.findings() {
                let _ = writeln!(
                    output,
                    "    [{}] {}: {}",
                    finding.severity().as_str(),
                    clean(finding.code()),
                    clean(finding.detail())
                );
            }
        }
    }
    output
}

/// Renders manifest inventories as JSON.
#[inline]
#[must_use]
pub fn render_json_report(results: &[ManifestFileResult]) -> String {
    let entries = results
        .iter()
        .map(|result| {
            let audit = result.audit();
            JsonValue::Object(vec![
                (
                    "path".to_owned(),
                    string(&result.path.display().to_string()),
                ),
                ("format".to_owned(), string(audit.format().as_str())),
                (
                    "packages".to_owned(),
                    JsonValue::Array(audit.packages().iter().map(package_json).collect()),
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

fn package_json(package: &ManifestPackage) -> JsonValue {
    JsonValue::Object(vec![
        ("name".to_owned(), string(package.name())),
        (
            "version".to_owned(),
            package.version().map_or(JsonValue::Null, string),
        ),
        (
            "crypto_related".to_owned(),
            JsonValue::Bool(package.crypto_related()),
        ),
        (
            "findings".to_owned(),
            JsonValue::Array(package.findings().iter().map(finding_json).collect()),
        ),
    ])
}

fn finding_json(finding: &ManifestFinding) -> JsonValue {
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

    use super::{ManifestFileResult, render_json_report, render_text};
    use crate::manifest::audit_manifest;

    #[test]
    fn renders_manifest_inventory() {
        let audit = audit_manifest(
            std::path::Path::new("Cargo.lock"),
            b"[[package]]\nname = \"ring\"\nversion = \"0.17.8\"\n",
        )
        .expect("manifest");
        let results = vec![ManifestFileResult::new("Cargo.lock".into(), audit)];
        let text = render_text(&results);
        assert!(text.starts_with("Cargo.lock format=cargo-lock"), "{text}");
        assert!(text.contains("name=ring"), "{text}");
        assert!(text.contains("crypto=yes"), "{text}");
        let json = render_json_report(&results);
        assert!(json.starts_with("[{\"path\":\"Cargo.lock\""), "{json}");
        assert!(json.contains("\"crypto_related\":true"), "{json}");
    }
}
