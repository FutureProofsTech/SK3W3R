//! Package archive inventory reports.

use std::fmt::Write as _;
use std::path::{Path, PathBuf};

use crate::package_archive::{PackageAudit, PackageFinding};
use crate::report::json::{JsonValue, render as render_json};
use crate::sanitize::strip_terminal_controls;

/// One package archive and its inventory.
#[derive(Debug)]
#[non_exhaustive]
pub struct PackageFileResult {
    path: PathBuf,
    audit: PackageAudit,
}

impl PackageFileResult {
    /// Creates a result.
    #[inline]
    #[must_use]
    pub const fn new(path: PathBuf, audit: PackageAudit) -> Self {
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
    pub const fn audit(&self) -> &PackageAudit {
        &self.audit
    }
}

/// Renders package inventories as terminal text.
#[inline]
#[must_use]
pub fn render_text(results: &[PackageFileResult]) -> String {
    let mut output = String::new();
    for result in results {
        let audit = result.audit();
        let path = clean(&result.path.display().to_string());
        let _ = writeln!(
            output,
            "{path} kind={} entries={} inspected={} bytes={} classes={} signatures={} crypto_entries={} metadata={} dependencies={} findings={} warnings={}",
            audit.kind().as_str(),
            audit.entries(),
            audit.extracted_entries(),
            audit.extracted_bytes(),
            audit.classes(),
            audit.signature_files().len(),
            audit.crypto_entries().len(),
            audit.metadata().len(),
            audit.dependencies().len(),
            audit.findings().len(),
            audit.warnings().len()
        );
        for (key, value) in audit.metadata() {
            let _ = writeln!(output, "  meta {}: {}", clean(key), clean(value));
        }
        for dependency in audit.dependencies() {
            let _ = writeln!(output, "  dependency {}", clean(dependency));
        }
        for signature in audit.signature_files() {
            let _ = writeln!(output, "  signature {}", clean(signature));
        }
        for entry in audit.crypto_entries() {
            let _ = writeln!(output, "  crypto-entry {}", clean(entry));
        }
        for finding in audit.findings() {
            let _ = writeln!(output, "  {}", finding_line(finding));
        }
        for warning in audit.warnings() {
            let _ = writeln!(output, "  warning: {}", clean(warning));
        }
    }
    output
}

/// Renders package inventories as JSON.
#[inline]
#[must_use]
pub fn render_json_report(results: &[PackageFileResult]) -> String {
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
                ("entries".to_owned(), number(audit.entries())),
                (
                    "inspected_entries".to_owned(),
                    number(audit.extracted_entries()),
                ),
                (
                    "inspected_bytes".to_owned(),
                    number(audit.extracted_bytes()),
                ),
                ("classes".to_owned(), number(audit.classes())),
                (
                    "signature_files".to_owned(),
                    JsonValue::Array(
                        audit
                            .signature_files()
                            .iter()
                            .map(|value| string(value))
                            .collect(),
                    ),
                ),
                (
                    "crypto_entries".to_owned(),
                    JsonValue::Array(
                        audit
                            .crypto_entries()
                            .iter()
                            .map(|value| string(value))
                            .collect(),
                    ),
                ),
                (
                    "metadata".to_owned(),
                    JsonValue::Array(
                        audit
                            .metadata()
                            .iter()
                            .map(|(key, value)| {
                                JsonValue::Object(vec![
                                    ("key".to_owned(), string(key)),
                                    ("value".to_owned(), string(value)),
                                ])
                            })
                            .collect(),
                    ),
                ),
                (
                    "dependencies".to_owned(),
                    JsonValue::Array(
                        audit
                            .dependencies()
                            .iter()
                            .map(|value| string(value))
                            .collect(),
                    ),
                ),
                (
                    "findings".to_owned(),
                    JsonValue::Array(audit.findings().iter().map(finding_json).collect()),
                ),
                (
                    "warnings".to_owned(),
                    JsonValue::Array(audit.warnings().iter().map(|value| string(value)).collect()),
                ),
            ])
        })
        .collect();
    render_json(&JsonValue::Array(entries))
}

fn finding_json(finding: &PackageFinding) -> JsonValue {
    JsonValue::Object(vec![
        ("code".to_owned(), string(finding.code())),
        ("title".to_owned(), string(finding.title())),
        ("severity".to_owned(), string(finding.severity().as_str())),
        ("detail".to_owned(), string(finding.detail())),
    ])
}

fn finding_line(finding: &PackageFinding) -> String {
    format!(
        "[{}] {}: {}",
        finding.severity().as_str(),
        clean(finding.code()),
        clean(finding.detail())
    )
}

fn number(value: usize) -> JsonValue {
    JsonValue::Number(u64::try_from(value).unwrap_or(u64::MAX))
}

fn clean(value: &str) -> String {
    strip_terminal_controls(value)
}

fn string(value: &str) -> JsonValue {
    JsonValue::String(value.to_owned())
}

#[cfg(test)]
mod tests {
    #![allow(clippy::expect_used, clippy::panic, clippy::unwrap_used)]

    use super::{PackageFileResult, render_text};
    use crate::package_archive::audit_package;

    #[test]
    fn renders_package_inventory() {
        let audit =
            audit_package(include_bytes!("../../tests/fixtures/package_test.jar")).expect("jar");
        let text = render_text(&[PackageFileResult::new("demo.jar".into(), audit)]);
        assert!(text.contains("kind=jar"), "{text}");
        assert!(
            text.contains("meta Implementation-Title: Crypto Demo"),
            "{text}"
        );
        assert!(text.contains("package_jar_unsigned"), "{text}");
    }
}
