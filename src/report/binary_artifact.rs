//! ELF/PE/Mach-O binary inventory reports.

use std::fmt::Write as _;
use std::path::{Path, PathBuf};

use crate::binary_artifact::{BinaryAudit, BinaryFinding};
use crate::report::json::{JsonValue, render as render_json};
use crate::sanitize::strip_terminal_controls;

/// One binary and its inventory.
#[derive(Debug)]
#[non_exhaustive]
pub struct BinaryFileResult {
    path: PathBuf,
    audit: BinaryAudit,
}

impl BinaryFileResult {
    /// Creates a result.
    #[inline]
    #[must_use]
    pub const fn new(path: PathBuf, audit: BinaryAudit) -> Self {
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
    pub const fn audit(&self) -> &BinaryAudit {
        &self.audit
    }
}

/// Renders binary inventories as terminal text.
#[inline]
#[must_use]
pub fn render_text(results: &[BinaryFileResult]) -> String {
    let mut output = String::new();
    for result in results {
        let audit = result.audit();
        let path = clean(&result.path.display().to_string());
        let _ = writeln!(
            output,
            "{path} kind={} arch={} endian={} sections={} signed={} exec_stack={} crypto_libs={} crypto_symbols={} legacy_markers={} findings={}",
            audit.kind().as_str(),
            clean(audit.arch()),
            audit.endian(),
            audit.sections().len(),
            audit
                .signed()
                .map_or("-", |signed| if signed { "present" } else { "absent" }),
            audit
                .exec_stack()
                .map_or("-", |exec| if exec { "yes" } else { "no" }),
            audit.crypto_libraries().join(","),
            audit.crypto_symbols().join(","),
            audit.legacy_markers().join(","),
            audit.findings().len()
        );
        for section in audit.sections() {
            let _ = writeln!(output, "  section {}", clean(section));
        }
        for finding in audit.findings() {
            let _ = writeln!(
                output,
                "  [{}] {}: {}",
                finding.severity().as_str(),
                clean(finding.code()),
                clean(finding.detail())
            );
        }
    }
    output
}

/// Renders binary inventories as JSON.
#[inline]
#[must_use]
pub fn render_json_report(results: &[BinaryFileResult]) -> String {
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
                ("arch".to_owned(), string(audit.arch())),
                (
                    "bits".to_owned(),
                    audit
                        .kind()
                        .bits()
                        .map_or(JsonValue::Null, |bits| JsonValue::Number(u64::from(bits))),
                ),
                ("endian".to_owned(), string(audit.endian())),
                (
                    "sections".to_owned(),
                    JsonValue::Array(audit.sections().iter().map(|value| string(value)).collect()),
                ),
                (
                    "signed".to_owned(),
                    audit.signed().map_or(JsonValue::Null, JsonValue::Bool),
                ),
                (
                    "exec_stack".to_owned(),
                    audit.exec_stack().map_or(JsonValue::Null, JsonValue::Bool),
                ),
                (
                    "crypto_libraries".to_owned(),
                    JsonValue::Array(
                        audit
                            .crypto_libraries()
                            .iter()
                            .map(|value| string(value))
                            .collect(),
                    ),
                ),
                (
                    "crypto_symbols".to_owned(),
                    JsonValue::Array(
                        audit
                            .crypto_symbols()
                            .iter()
                            .map(|value| string(value))
                            .collect(),
                    ),
                ),
                (
                    "legacy_markers".to_owned(),
                    JsonValue::Array(
                        audit
                            .legacy_markers()
                            .iter()
                            .map(|value| string(value))
                            .collect(),
                    ),
                ),
                (
                    "findings".to_owned(),
                    JsonValue::Array(audit.findings().iter().map(finding_json).collect()),
                ),
            ])
        })
        .collect();
    render_json(&JsonValue::Array(entries))
}

fn finding_json(finding: &BinaryFinding) -> JsonValue {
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
    #![allow(clippy::expect_used, clippy::panic, clippy::unwrap_used)]

    use super::{BinaryFileResult, render_text};
    use crate::binary_artifact::audit_binary;

    #[test]
    fn renders_binary_inventory() {
        let audit =
            audit_binary(include_bytes!("../../tests/fixtures/binary_test.elf")).expect("elf");
        let text = render_text(&[BinaryFileResult::new("demo.elf".into(), audit)]);
        assert!(text.contains("kind=elf"), "{text}");
        assert!(text.contains("arch=x86_64-64"), "{text}");
        assert!(text.contains("crypto_libs=libcrypto"), "{text}");
        assert!(text.contains("elf_executable_stack"), "{text}");
    }
}
