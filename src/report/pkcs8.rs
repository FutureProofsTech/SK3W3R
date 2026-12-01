//! PKCS#8 private-key metadata reports.

use std::fmt::Write as _;
use std::path::{Path, PathBuf};

use crate::pkcs8::{Pkcs8Audit, Pkcs8Entry, Pkcs8Finding};
use crate::report::json::{JsonValue, render as render_json};
use crate::sanitize::strip_terminal_controls;

/// One PKCS#8 file and its audit.
#[derive(Debug)]
#[non_exhaustive]
pub struct Pkcs8FileResult {
    path: PathBuf,
    audit: Pkcs8Audit,
}

impl Pkcs8FileResult {
    /// Creates a PKCS#8 result.
    #[inline]
    #[must_use]
    pub const fn new(path: PathBuf, audit: Pkcs8Audit) -> Self {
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
    pub const fn audit(&self) -> &Pkcs8Audit {
        &self.audit
    }
}

/// Renders PKCS#8 results as terminal text.
#[inline]
#[must_use]
pub fn render_text(results: &[Pkcs8FileResult]) -> String {
    let mut output = String::new();
    for result in results {
        let path = clean(&result.path.display().to_string());
        for entry in result.audit().entries() {
            let _ = writeln!(
                output,
                "{path} kind={} alg={} bits={} curve={} cipher={} material={} der={} findings={}",
                entry.kind().as_str(),
                entry.algorithm().unwrap_or("-"),
                entry
                    .key_bits()
                    .map_or_else(|| "-".to_owned(), |bits| bits.to_string()),
                entry.curve().unwrap_or("-"),
                entry.cipher().unwrap_or("-"),
                entry.material_len(),
                entry.der_len(),
                entry.findings().len()
            );
            for finding in entry.findings() {
                let _ = writeln!(output, "  {}", finding_line(finding));
            }
        }
    }
    output
}

/// Renders PKCS#8 results as JSON.
#[inline]
#[must_use]
pub fn render_json_report(results: &[Pkcs8FileResult]) -> String {
    let entries = results
        .iter()
        .map(|result| {
            JsonValue::Object(vec![
                (
                    "path".to_owned(),
                    string(&result.path.display().to_string()),
                ),
                (
                    "entries".to_owned(),
                    JsonValue::Array(result.audit().entries().iter().map(entry_json).collect()),
                ),
            ])
        })
        .collect();

    render_json(&JsonValue::Array(entries))
}

fn entry_json(entry: &Pkcs8Entry) -> JsonValue {
    JsonValue::Object(vec![
        ("kind".to_owned(), string(entry.kind().as_str())),
        (
            "algorithm".to_owned(),
            entry.algorithm().map_or(JsonValue::Null, string),
        ),
        (
            "key_bits".to_owned(),
            entry.key_bits().map_or(JsonValue::Null, |bits| {
                JsonValue::Number(u64::try_from(bits).unwrap_or(u64::MAX))
            }),
        ),
        (
            "curve".to_owned(),
            entry.curve().map_or(JsonValue::Null, string),
        ),
        (
            "cipher".to_owned(),
            entry.cipher().map_or(JsonValue::Null, string),
        ),
        (
            "material_len".to_owned(),
            JsonValue::Number(u64::try_from(entry.material_len()).unwrap_or(u64::MAX)),
        ),
        (
            "der_len".to_owned(),
            JsonValue::Number(u64::try_from(entry.der_len()).unwrap_or(u64::MAX)),
        ),
        (
            "findings".to_owned(),
            JsonValue::Array(entry.findings().iter().map(finding_json).collect()),
        ),
    ])
}

fn finding_json(finding: &Pkcs8Finding) -> JsonValue {
    JsonValue::Object(vec![
        ("code".to_owned(), string(finding.code())),
        ("title".to_owned(), string(finding.title())),
        ("severity".to_owned(), string(finding.severity().as_str())),
        ("detail".to_owned(), string(finding.detail())),
    ])
}

fn finding_line(finding: &Pkcs8Finding) -> String {
    format!(
        "[{}] {}: {}",
        finding.severity().as_str(),
        clean(finding.code()),
        clean(finding.detail())
    )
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

    use super::{Pkcs8FileResult, render_json_report, render_text};
    use crate::pkcs8::audit_pkcs8;

    const UNKNOWN_KEY: &[u8] = &[
        0x30, 0x0c, 0x02, 0x01, 0x00, 0x30, 0x05, 0x06, 0x03, 0x2a, 0x03, 0x04, 0x04, 0x00,
    ];

    #[test]
    fn renders_pkcs8_metadata() {
        let audit = audit_pkcs8(UNKNOWN_KEY).expect("pkcs8");
        let results = vec![Pkcs8FileResult::new("key.pem".into(), audit)];
        let text = render_text(&results);
        assert!(text.starts_with("key.pem kind=private-key"), "{text}");
        assert!(text.contains("material=0"), "{text}");
        let json = render_json_report(&results);
        assert!(json.starts_with("[{\"path\":\"key.pem\""), "{json}");
        assert!(json.contains("\"kind\":\"private-key\""), "{json}");
    }
}
