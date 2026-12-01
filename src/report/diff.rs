//! Imported-BOM drift reports.

use std::fmt::Write as _;
use std::path::{Path, PathBuf};

use crate::imports::diff::BomDiff;
use crate::report::json::{JsonValue, render as render_json};
use crate::sanitize::strip_terminal_controls;

/// One comparison of two imported BOMs.
#[derive(Debug)]
#[non_exhaustive]
pub struct BomDiffResult {
    old_path: PathBuf,
    new_path: PathBuf,
    diff: BomDiff,
}

impl BomDiffResult {
    /// Creates a BOM comparison result.
    #[inline]
    #[must_use]
    pub const fn new(old_path: PathBuf, new_path: PathBuf, diff: BomDiff) -> Self {
        Self {
            old_path,
            new_path,
            diff,
        }
    }

    /// Returns the old path.
    #[inline]
    #[must_use]
    pub fn old_path(&self) -> &Path {
        &self.old_path
    }

    /// Returns the new path.
    #[inline]
    #[must_use]
    pub fn new_path(&self) -> &Path {
        &self.new_path
    }

    /// Returns the comparison.
    #[inline]
    #[must_use]
    pub const fn diff(&self) -> &BomDiff {
        &self.diff
    }
}

/// Renders BOM comparisons as terminal text.
#[inline]
#[must_use]
pub fn render_text(results: &[BomDiffResult]) -> String {
    let mut output = String::new();
    for result in results {
        let old = clean(&result.old_path.display().to_string());
        let new = clean(&result.new_path.display().to_string());
        let diff = result.diff();
        let _ = writeln!(
            output,
            "{old} -> {new} added={} removed={} changed={} unchanged={} metadata={}",
            diff.added().len(),
            diff.removed().len(),
            diff.changed().len(),
            diff.unchanged(),
            diff.metadata().len()
        );
        for change in diff.metadata() {
            let _ = writeln!(
                output,
                "  metadata {}: {} -> {}",
                clean(change.field()),
                clean(change.old().unwrap_or("-")),
                clean(change.new_value().unwrap_or("-"))
            );
        }
        for component in diff.added() {
            let _ = writeln!(output, "  + {}", component_line(component));
        }
        for component in diff.removed() {
            let _ = writeln!(output, "  - {}", component_line(component));
        }
        for component in diff.changed() {
            let _ = writeln!(
                output,
                "  ~ key={} name={}",
                clean(component.key()),
                clean(component.name())
            );
            for field in component.fields() {
                let _ = writeln!(
                    output,
                    "    {}: {} -> {}",
                    clean(field.field()),
                    clean(field.old().unwrap_or("-")),
                    clean(field.new_value().unwrap_or("-"))
                );
            }
        }
    }
    output
}

/// Renders BOM comparisons as JSON.
#[inline]
#[must_use]
#[allow(clippy::too_many_lines)] // One complete drift JSON projection.
pub fn render_json_report(results: &[BomDiffResult]) -> String {
    let entries = results
        .iter()
        .map(|result| {
            let diff = result.diff();
            JsonValue::Object(vec![
                (
                    "old_path".to_owned(),
                    string(&result.old_path.display().to_string()),
                ),
                (
                    "new_path".to_owned(),
                    string(&result.new_path.display().to_string()),
                ),
                (
                    "old_spec_version".to_owned(),
                    string(diff.old_spec_version()),
                ),
                (
                    "new_spec_version".to_owned(),
                    string(diff.new_spec_version()),
                ),
                (
                    "old_serial_number".to_owned(),
                    string(diff.old_serial_number().unwrap_or("-")),
                ),
                (
                    "new_serial_number".to_owned(),
                    string(diff.new_serial_number().unwrap_or("-")),
                ),
                (
                    "old_version".to_owned(),
                    diff.old_version()
                        .map_or(JsonValue::Null, JsonValue::Number),
                ),
                (
                    "new_version".to_owned(),
                    diff.new_version()
                        .map_or(JsonValue::Null, JsonValue::Number),
                ),
                (
                    "metadata".to_owned(),
                    JsonValue::Array(diff.metadata().iter().map(field_json).collect()),
                ),
                (
                    "added".to_owned(),
                    JsonValue::Array(
                        diff.added()
                            .iter()
                            .map(|component| {
                                object(vec![
                                    ("key", string(component.key())),
                                    ("name", string(component.name())),
                                    (
                                        "component_type",
                                        string(component.component_type().unwrap_or("-")),
                                    ),
                                    ("asset_type", string(component.asset_type().unwrap_or("-"))),
                                ])
                            })
                            .collect(),
                    ),
                ),
                (
                    "removed".to_owned(),
                    JsonValue::Array(
                        diff.removed()
                            .iter()
                            .map(|component| {
                                object(vec![
                                    ("key", string(component.key())),
                                    ("name", string(component.name())),
                                    (
                                        "component_type",
                                        string(component.component_type().unwrap_or("-")),
                                    ),
                                    ("asset_type", string(component.asset_type().unwrap_or("-"))),
                                ])
                            })
                            .collect(),
                    ),
                ),
                (
                    "changed".to_owned(),
                    JsonValue::Array(
                        diff.changed()
                            .iter()
                            .map(|component| {
                                object(vec![
                                    ("key", string(component.key())),
                                    ("name", string(component.name())),
                                    (
                                        "fields",
                                        JsonValue::Array(
                                            component.fields().iter().map(field_json).collect(),
                                        ),
                                    ),
                                ])
                            })
                            .collect(),
                    ),
                ),
                (
                    "unchanged".to_owned(),
                    JsonValue::Number(u64::try_from(diff.unchanged()).unwrap_or(u64::MAX)),
                ),
            ])
        })
        .collect();

    render_json(&JsonValue::Array(entries))
}

fn component_line(component: &crate::imports::diff::DiffComponent) -> String {
    format!(
        "key={} name={} type={} asset={}",
        clean(component.key()),
        clean(component.name()),
        clean(component.component_type().unwrap_or("-")),
        clean(component.asset_type().unwrap_or("-"))
    )
}

fn field_json(field: &crate::imports::diff::FieldChange) -> JsonValue {
    object(vec![
        ("field", string(field.field())),
        ("old", string(field.old().unwrap_or("-"))),
        ("new", string(field.new_value().unwrap_or("-"))),
    ])
}

fn clean(value: &str) -> String {
    strip_terminal_controls(value)
}

fn string(value: &str) -> JsonValue {
    JsonValue::String(value.to_owned())
}

fn object(entries: Vec<(&str, JsonValue)>) -> JsonValue {
    JsonValue::Object(
        entries
            .into_iter()
            .map(|(key, value)| (key.to_owned(), value))
            .collect(),
    )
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

    use super::{BomDiffResult, render_json_report, render_text};
    use crate::imports::cyclonedx::parse_bom;
    use crate::imports::diff::diff_boms;

    #[test]
    fn renders_drift_details() {
        let old = parse_bom(
            br#"{"bomFormat":"CycloneDX","specVersion":"1.6","version":1,"components":[
              {"type":"cryptographic-asset","bom-ref":"a","name":"AES",
               "cryptoProperties":{"assetType":"algorithm",
                 "algorithmProperties":{"primitive":"ae","parameterSetIdentifier":"128"}}}]}"#,
        )
        .expect("old");
        let new = parse_bom(
            br#"{"bomFormat":"CycloneDX","specVersion":"1.6","version":2,"components":[
              {"type":"cryptographic-asset","bom-ref":"a","name":"AES",
               "cryptoProperties":{"assetType":"algorithm",
                 "algorithmProperties":{"primitive":"ae","parameterSetIdentifier":"256"}}}]}"#,
        )
        .expect("new");
        let diff = diff_boms(&old, &new);
        let result = BomDiffResult::new("old.json".into(), "new.json".into(), diff);
        let text = render_text(&[result]);
        assert!(text.starts_with("old.json -> new.json added=0"));
        assert!(text.contains("algorithm.parameter_set: 128 -> 256"));
        assert!(text.contains("metadata version: 1 -> 2"));
        let result =
            BomDiffResult::new("old.json".into(), "new.json".into(), diff_boms(&old, &new));
        let json = render_json_report(&[result]);
        assert!(json.starts_with("[{\"old_path\":\"old.json\""));
        assert!(json.contains("\"unchanged\":0"));
    }
}
