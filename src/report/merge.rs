//! Normalized CBOM/SBOM merge reports.

use std::fmt::Write as _;
use std::path::PathBuf;

use crate::imports::cyclonedx::{ImportedComponent, MergedBom};
use crate::report::json::{JsonValue, render as render_json};
use crate::sanitize::strip_terminal_controls;

/// One merge operation and its normalized result.
#[derive(Debug)]
#[non_exhaustive]
pub struct MergeFileResult {
    paths: Vec<PathBuf>,
    merged: MergedBom,
}

impl MergeFileResult {
    /// Creates a merge result.
    #[inline]
    #[must_use]
    pub const fn new(paths: Vec<PathBuf>, merged: MergedBom) -> Self {
        Self { paths, merged }
    }

    /// Returns input paths.
    #[inline]
    #[must_use]
    pub fn paths(&self) -> &[PathBuf] {
        &self.paths
    }

    /// Returns the normalized merge.
    #[inline]
    #[must_use]
    pub const fn merged(&self) -> &MergedBom {
        &self.merged
    }
}

/// Renders merge results as terminal text.
#[inline]
#[must_use]
pub fn render_text(results: &[MergeFileResult]) -> String {
    let mut output = String::new();
    for result in results {
        let merged = result.merged();
        let _ = writeln!(
            output,
            "merged inputs={} components={} input_components={} duplicates={} conflicts={} confidence_high={} confidence_medium={} confidence_low={}",
            merged.sources(),
            merged.bom().components().len(),
            merged.input_components(),
            merged.duplicates(),
            merged.conflicts(),
            merged.high_confidence(),
            merged.medium_confidence(),
            merged.low_confidence()
        );
        for path in result.paths() {
            let _ = writeln!(output, "  source={}", clean(&path.display().to_string()));
        }
        for warning in merged.bom().warnings() {
            let _ = writeln!(output, "  warning: {}", clean(warning));
        }
        for component in merged.bom().components() {
            let sources = source_labels(component).join(",");
            let _ = writeln!(
                output,
                "  component ref={} name={} type={} asset={} sources={}",
                clean(component.bom_ref().unwrap_or("-")),
                clean(component.name()),
                clean(component.component_type().unwrap_or("-")),
                clean(component.asset_type().unwrap_or("-")),
                clean(if sources.is_empty() { "-" } else { &sources })
            );
        }
    }
    output
}

/// Renders merge results as JSON.
#[inline]
#[must_use]
pub fn render_json_report(results: &[MergeFileResult]) -> String {
    let entries = results
        .iter()
        .map(|result| {
            let merged = result.merged();
            JsonValue::Object(vec![
                (
                    "sources".to_owned(),
                    JsonValue::Array(
                        result
                            .paths()
                            .iter()
                            .map(|path| string(&path.display().to_string()))
                            .collect(),
                    ),
                ),
                (
                    "input_components".to_owned(),
                    JsonValue::Number(u64::try_from(merged.input_components()).unwrap_or(u64::MAX)),
                ),
                (
                    "duplicates".to_owned(),
                    JsonValue::Number(u64::try_from(merged.duplicates()).unwrap_or(u64::MAX)),
                ),
                (
                    "conflicts".to_owned(),
                    JsonValue::Number(u64::try_from(merged.conflicts()).unwrap_or(u64::MAX)),
                ),
                (
                    "confidence_high".to_owned(),
                    JsonValue::Number(u64::try_from(merged.high_confidence()).unwrap_or(u64::MAX)),
                ),
                (
                    "confidence_medium".to_owned(),
                    JsonValue::Number(
                        u64::try_from(merged.medium_confidence()).unwrap_or(u64::MAX),
                    ),
                ),
                (
                    "confidence_low".to_owned(),
                    JsonValue::Number(u64::try_from(merged.low_confidence()).unwrap_or(u64::MAX)),
                ),
                (
                    "components".to_owned(),
                    JsonValue::Array(
                        merged
                            .bom()
                            .components()
                            .iter()
                            .map(component_json)
                            .collect(),
                    ),
                ),
                (
                    "warnings".to_owned(),
                    JsonValue::Array(
                        merged
                            .bom()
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

fn component_json(component: &ImportedComponent) -> JsonValue {
    JsonValue::Object(vec![
        (
            "bom_ref".to_owned(),
            component.bom_ref().map_or(JsonValue::Null, string),
        ),
        ("name".to_owned(), string(component.name())),
        (
            "type".to_owned(),
            component.component_type().map_or(JsonValue::Null, string),
        ),
        (
            "asset_type".to_owned(),
            component.asset_type().map_or(JsonValue::Null, string),
        ),
        (
            "sources".to_owned(),
            JsonValue::Array(
                source_labels(component)
                    .iter()
                    .map(|source| string(source))
                    .collect(),
            ),
        ),
    ])
}

fn source_labels(component: &ImportedComponent) -> Vec<&str> {
    component
        .properties()
        .iter()
        .filter(|property| property.name() == "sk3w3r:source")
        .map(crate::imports::cyclonedx::ImportedProperty::value)
        .collect()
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

    use super::{MergeFileResult, render_json_report, render_text};
    use crate::imports::cyclonedx::{MergeInput, merge_boms, parse_bom};

    #[test]
    fn renders_merge_summary() {
        let first = parse_bom(
            br#"{"bomFormat":"CycloneDX","specVersion":"1.6","components":[
              {"type":"library","bom-ref":"x","name":"one"}]}"#,
        )
        .expect("first");
        let second = parse_bom(
            br#"{"bomFormat":"CycloneDX","specVersion":"1.7","components":[
              {"type":"library","bom-ref":"x","name":"one"},
              {"type":"library","bom-ref":"y","name":"two"}]}"#,
        )
        .expect("second");
        let merged = merge_boms(&[
            MergeInput::new("first.json", &first),
            MergeInput::new("second.json", &second),
        ]);
        let results = vec![MergeFileResult::new(
            vec!["first.json".into(), "second.json".into()],
            merged,
        )];
        let text = render_text(&results);
        assert!(text.starts_with("merged inputs=2 components=2"), "{text}");
        assert!(text.contains("duplicates=1"), "{text}");
        assert!(text.contains("sources=first.json,second.json"), "{text}");
        let json = render_json_report(&results);
        assert!(json.starts_with("[{\"sources\":"), "{json}");
        assert!(json.contains("\"conflicts\":0"), "{json}");
    }
}
