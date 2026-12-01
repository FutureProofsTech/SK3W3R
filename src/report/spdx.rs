//! SPDX package inventory reports.

use std::fmt::Write as _;
use std::path::{Path, PathBuf};

use crate::imports::spdx::SpdxDocument;
use crate::report::json::{JsonValue, render as render_json};
use crate::sanitize::strip_terminal_controls;

/// One imported SPDX document and its source path.
#[derive(Debug)]
#[non_exhaustive]
pub struct SpdxFileResult {
    path: PathBuf,
    document: SpdxDocument,
}

impl SpdxFileResult {
    /// Creates an SPDX result.
    #[inline]
    #[must_use]
    pub const fn new(path: PathBuf, document: SpdxDocument) -> Self {
        Self { path, document }
    }

    /// Returns the source path.
    #[inline]
    #[must_use]
    pub fn path(&self) -> &Path {
        &self.path
    }

    /// Returns the imported document.
    #[inline]
    #[must_use]
    pub const fn document(&self) -> &SpdxDocument {
        &self.document
    }
}

/// Renders SPDX imports as terminal text.
#[inline]
#[must_use]
pub fn render_text(results: &[SpdxFileResult]) -> String {
    let mut output = String::new();
    for result in results {
        let path = clean(&result.path.display().to_string());
        let document = result.document();
        let _ = writeln!(
            output,
            "{path} version={} name={} namespace={} packages={}",
            clean(document.spdx_version()),
            clean(document.name()),
            clean(document.namespace().unwrap_or("-")),
            document.packages().len()
        );
        for package in document.packages() {
            let _ = writeln!(
                output,
                "  package id={} name={} version={} supplier={} license={} checksums={} refs={}",
                clean(package.spdx_id().unwrap_or("-")),
                clean(package.name()),
                clean(package.version().unwrap_or("-")),
                clean(package.supplier().unwrap_or("-")),
                clean(package.license_concluded().unwrap_or("-")),
                package.checksums().len(),
                package.references().len()
            );
        }
    }
    output
}

/// Renders SPDX imports as JSON.
#[inline]
#[must_use]
#[allow(clippy::too_many_lines)] // One complete SPDX JSON projection.
pub fn render_json_report(results: &[SpdxFileResult]) -> String {
    let entries = results
        .iter()
        .map(|result| {
            let document = result.document();
            JsonValue::Object(vec![
                (
                    "path".to_owned(),
                    string(&result.path.display().to_string()),
                ),
                ("spdx_version".to_owned(), string(document.spdx_version())),
                ("name".to_owned(), string(document.name())),
                (
                    "namespace".to_owned(),
                    string(document.namespace().unwrap_or("-")),
                ),
                (
                    "packages".to_owned(),
                    JsonValue::Array(
                        document
                            .packages()
                            .iter()
                            .map(|package| {
                                JsonValue::Object(vec![
                                    (
                                        "spdx_id".to_owned(),
                                        string(package.spdx_id().unwrap_or("-")),
                                    ),
                                    ("name".to_owned(), string(package.name())),
                                    (
                                        "version".to_owned(),
                                        string(package.version().unwrap_or("-")),
                                    ),
                                    (
                                        "supplier".to_owned(),
                                        string(package.supplier().unwrap_or("-")),
                                    ),
                                    (
                                        "originator".to_owned(),
                                        string(package.originator().unwrap_or("-")),
                                    ),
                                    (
                                        "download_location".to_owned(),
                                        string(package.download_location().unwrap_or("-")),
                                    ),
                                    (
                                        "license_concluded".to_owned(),
                                        string(package.license_concluded().unwrap_or("-")),
                                    ),
                                    (
                                        "license_declared".to_owned(),
                                        string(package.license_declared().unwrap_or("-")),
                                    ),
                                    (
                                        "checksums".to_owned(),
                                        JsonValue::Array(
                                            package
                                                .checksums()
                                                .iter()
                                                .map(|checksum| {
                                                    JsonValue::Object(vec![
                                                        (
                                                            "algorithm".to_owned(),
                                                            string(checksum.algorithm()),
                                                        ),
                                                        (
                                                            "value".to_owned(),
                                                            string(checksum.value()),
                                                        ),
                                                    ])
                                                })
                                                .collect(),
                                        ),
                                    ),
                                    (
                                        "references".to_owned(),
                                        JsonValue::Array(
                                            package
                                                .references()
                                                .iter()
                                                .map(|reference| {
                                                    JsonValue::Object(vec![
                                                        (
                                                            "category".to_owned(),
                                                            string(
                                                                reference.category().unwrap_or("-"),
                                                            ),
                                                        ),
                                                        (
                                                            "type".to_owned(),
                                                            string(
                                                                reference
                                                                    .reference_type()
                                                                    .unwrap_or("-"),
                                                            ),
                                                        ),
                                                        (
                                                            "locator".to_owned(),
                                                            string(
                                                                reference.locator().unwrap_or("-"),
                                                            ),
                                                        ),
                                                    ])
                                                })
                                                .collect(),
                                        ),
                                    ),
                                ])
                            })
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

    use super::{SpdxFileResult, render_json_report, render_text};
    use crate::imports::spdx::parse_spdx;

    const SAMPLE: &str = r#"{
      "spdxVersion": "SPDX-2.3",
      "name": "example",
      "documentNamespace": "https://example.test/spdx",
      "packages": [
        {"name": "openssl", "SPDXID": "SPDXRef-Package", "versionInfo": "3.5.0",
         "checksums": [{"algorithm": "SHA256", "checksumValue": "abc"}]}
      ]
    }"#;

    #[test]
    fn renders_spdx_packages() {
        let document = parse_spdx(SAMPLE.as_bytes()).expect("spdx");
        let results = vec![SpdxFileResult::new("sbom.spdx.json".into(), document)];
        let text = render_text(&results);
        assert!(text.starts_with("sbom.spdx.json version=SPDX-2.3"));
        assert!(text.contains("name=openssl"));
        let json = render_json_report(&results);
        assert!(json.starts_with("[{\"path\":\"sbom.spdx.json\""));
        assert!(json.contains("\"version\":\"3.5.0\""));
    }
}
