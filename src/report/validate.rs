//! Bounded structural validation for emitted report profiles.
//!
//! This validates the SARIF, `CycloneDX`, CSV, and generic JSON shapes emitted by
//! SK3W3R. It is not a complete external-schema validator.

use std::collections::BTreeSet;
use std::fmt::Write as _;
use std::path::PathBuf;

use crate::imports::json::{JsonError, JsonValue, parse};

/// Maximum validation errors retained per file.
pub const MAX_VALIDATION_ERRORS: usize = 64;
/// Maximum report nodes retained during JSON validation.
pub const MAX_VALIDATION_NODES: usize = 2_000_000;

/// Report profile to validate.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
#[non_exhaustive]
pub enum ReportKind {
    /// Detect from content.
    Auto,
    /// SARIF 2.1.0.
    Sarif,
    /// CSV scan summary.
    Csv,
    /// `CycloneDX` CBOM.
    CycloneDx,
    /// Generic JSON.
    Json,
}

impl ReportKind {
    /// Parses a CLI profile name.
    #[inline]
    #[must_use]
    pub fn parse(value: &str) -> Option<Self> {
        match value {
            "auto" => Some(Self::Auto),
            "sarif" => Some(Self::Sarif),
            "csv" => Some(Self::Csv),
            "cyclonedx" => Some(Self::CycloneDx),
            "json" => Some(Self::Json),
            _ => None,
        }
    }

    /// Returns the stable name.
    #[inline]
    #[must_use]
    pub const fn as_str(self) -> &'static str {
        match self {
            Self::Auto => "auto",
            Self::Sarif => "sarif",
            Self::Csv => "csv",
            Self::CycloneDx => "cyclonedx",
            Self::Json => "json",
        }
    }
}

/// One validation problem.
#[derive(Debug, Clone, PartialEq, Eq)]
#[non_exhaustive]
pub struct ValidationError {
    path: String,
    message: String,
}

impl ValidationError {
    /// Creates a validation error.
    #[inline]
    #[must_use]
    pub fn new(path: &str, message: &str) -> Self {
        Self {
            path: path.to_owned(),
            message: message.to_owned(),
        }
    }

    /// Returns the JSON/CSV path.
    #[inline]
    #[must_use]
    pub fn path(&self) -> &str {
        &self.path
    }

    /// Returns the problem description.
    #[inline]
    #[must_use]
    pub fn message(&self) -> &str {
        &self.message
    }
}

/// Validation result for one report.
#[derive(Debug, Clone)]
#[non_exhaustive]
pub struct ValidationReport {
    path: PathBuf,
    kind: ReportKind,
    errors: Vec<ValidationError>,
}

impl ValidationReport {
    /// Creates a validation result.
    #[inline]
    #[must_use]
    pub const fn new(path: PathBuf, kind: ReportKind, errors: Vec<ValidationError>) -> Self {
        Self { path, kind, errors }
    }

    /// Returns the source path.
    #[inline]
    #[must_use]
    pub fn path(&self) -> &std::path::Path {
        &self.path
    }

    /// Returns the validated profile.
    #[inline]
    #[must_use]
    pub const fn kind(&self) -> ReportKind {
        self.kind
    }

    /// Returns validation errors.
    #[inline]
    #[must_use]
    pub fn errors(&self) -> &[ValidationError] {
        &self.errors
    }

    /// Returns `true` when the report is valid.
    #[inline]
    #[must_use]
    pub fn valid(&self) -> bool {
        self.errors.is_empty()
    }
}

/// Validates one report body.
#[inline]
#[must_use]
pub fn validate(requested: ReportKind, data: &[u8]) -> (ReportKind, Vec<ValidationError>) {
    let mut errors = Vec::new();
    let kind = if requested == ReportKind::Auto {
        detect(data)
    } else {
        requested
    };
    match kind {
        ReportKind::Sarif => validate_sarif(data, &mut errors),
        ReportKind::Csv => validate_csv(data, &mut errors),
        ReportKind::CycloneDx => validate_cyclonedx(data, &mut errors),
        ReportKind::Json => validate_generic_json(data, &mut errors),
        ReportKind::Auto => errors.push(ValidationError::new(
            "$",
            "could not detect a supported report profile",
        )),
    }
    errors.truncate(MAX_VALIDATION_ERRORS);
    (kind, errors)
}

/// Detects the report profile from content.
#[inline]
#[must_use]
pub fn detect(data: &[u8]) -> ReportKind {
    let trimmed = data
        .iter()
        .position(|byte| !byte.is_ascii_whitespace())
        .and_then(|start| data.get(start..))
        .unwrap_or(data);
    if trimmed.starts_with(b"{") || trimmed.starts_with(b"[") {
        if let Ok(value) = parse(trimmed) {
            if value
                .get("bomFormat")
                .and_then(JsonValue::as_str)
                .is_some_and(|format| format == "CycloneDX")
            {
                return ReportKind::CycloneDx;
            }
            if value
                .get("version")
                .and_then(JsonValue::as_str)
                .is_some_and(|version| version == "2.1.0")
                && value.get("runs").and_then(JsonValue::as_array).is_some()
            {
                return ReportKind::Sarif;
            }
            return ReportKind::Json;
        }
        return ReportKind::Json;
    }
    ReportKind::Csv
}

fn validate_sarif(data: &[u8], errors: &mut Vec<ValidationError>) {
    let Some(value) = parse_json(data, errors) else {
        return;
    };
    validate_json_shape(&value, "$", errors, &mut 0);
    if value.get("version").and_then(JsonValue::as_str) != Some("2.1.0") {
        push(errors, "$.version", "expected 2.1.0");
    }
    let Some(runs) = value.get("runs").and_then(JsonValue::as_array) else {
        push(errors, "$.runs", "expected array");
        return;
    };
    if runs.is_empty() {
        push(errors, "$.runs", "expected at least one run");
    }
    for (index, run) in runs.iter().enumerate() {
        let path = format!("$.runs[{index}]");
        let driver = run
            .get("tool")
            .and_then(|tool| tool.get("driver"))
            .and_then(|driver| driver.get("name"))
            .and_then(JsonValue::as_str);
        if driver.is_none_or(str::is_empty) {
            push(
                errors,
                &format!("{path}.tool.driver.name"),
                "expected non-empty string",
            );
        }
        let Some(results) = run.get("results").and_then(JsonValue::as_array) else {
            push(errors, &format!("{path}.results"), "expected array");
            continue;
        };
        for (result_index, result) in results.iter().enumerate() {
            let result_path = format!("{path}.results[{result_index}]");
            if result
                .get("ruleId")
                .and_then(JsonValue::as_str)
                .is_none_or(str::is_empty)
            {
                push(
                    errors,
                    &format!("{result_path}.ruleId"),
                    "expected non-empty string",
                );
            }
            let level = result.get("level").and_then(JsonValue::as_str);
            if !matches!(level, Some("error" | "warning" | "note" | "none")) {
                push(
                    errors,
                    &format!("{result_path}.level"),
                    "expected SARIF level",
                );
            }
            if result
                .get("message")
                .and_then(|message| message.get("text"))
                .and_then(JsonValue::as_str)
                .is_none_or(str::is_empty)
            {
                push(
                    errors,
                    &format!("{result_path}.message.text"),
                    "expected non-empty string",
                );
            }
            let locations = result.get("locations").and_then(JsonValue::as_array);
            if locations.is_none_or(<[JsonValue]>::is_empty) {
                push(
                    errors,
                    &format!("{result_path}.locations"),
                    "expected non-empty array",
                );
            }
        }
    }
}

fn validate_cyclonedx(data: &[u8], errors: &mut Vec<ValidationError>) {
    let Some(value) = parse_json(data, errors) else {
        return;
    };
    validate_json_shape(&value, "$", errors, &mut 0);
    if value.get("bomFormat").and_then(JsonValue::as_str) != Some("CycloneDX") {
        push(errors, "$.bomFormat", "expected CycloneDX");
    }
    if !matches!(
        value.get("specVersion").and_then(JsonValue::as_str),
        Some("1.6" | "1.7")
    ) {
        push(errors, "$.specVersion", "expected 1.6 or 1.7");
    }
    if value
        .get("version")
        .and_then(JsonValue::as_u64)
        .is_none_or(|version| version == 0)
    {
        push(errors, "$.version", "expected positive integer");
    }
    let serial = value.get("serialNumber").and_then(JsonValue::as_str);
    if serial.is_none_or(|serial| !serial.starts_with("urn:uuid:") || serial.len() != 45) {
        push(errors, "$.serialNumber", "expected urn:uuid serial");
    }
    if value
        .get("metadata")
        .and_then(JsonValue::as_object)
        .is_none()
    {
        push(errors, "$.metadata", "expected object");
    }
    let Some(components) = value.get("components").and_then(JsonValue::as_array) else {
        push(errors, "$.components", "expected array");
        return;
    };
    let mut refs = BTreeSet::new();
    for (index, component) in components.iter().enumerate() {
        let path = format!("$.components[{index}]");
        if component
            .get("type")
            .and_then(JsonValue::as_str)
            .is_none_or(str::is_empty)
        {
            push(errors, &format!("{path}.type"), "expected non-empty string");
        }
        if component
            .get("name")
            .and_then(JsonValue::as_str)
            .is_none_or(str::is_empty)
        {
            push(errors, &format!("{path}.name"), "expected non-empty string");
        }
        if let Some(reference) = component.get("bom-ref").and_then(JsonValue::as_str) {
            if reference.is_empty() {
                push(
                    errors,
                    &format!("{path}.bom-ref"),
                    "expected non-empty string",
                );
            } else if !refs.insert(reference.to_owned()) {
                push(errors, &format!("{path}.bom-ref"), "duplicate bom-ref");
            }
        }
        if let Some(properties) = component.get("cryptoProperties") {
            if properties
                .get("assetType")
                .and_then(JsonValue::as_str)
                .is_none_or(str::is_empty)
            {
                push(
                    errors,
                    &format!("{path}.cryptoProperties.assetType"),
                    "expected non-empty string",
                );
            }
        }
    }
}

fn validate_csv(data: &[u8], errors: &mut Vec<ValidationError>) {
    let Ok(text) = std::str::from_utf8(data) else {
        push(errors, "$", "CSV is not UTF-8");
        return;
    };
    let records = crate::report::siem::parse_records(text);
    let Some(header) = records.first() else {
        push(errors, "$", "CSV is empty");
        return;
    };
    for required in [
        "target", "protocol", "status", "findings", "error", "event_id",
    ] {
        if !header.iter().any(|field| field == required) {
            push(errors, "$.header", &format!("missing {required}"));
        }
    }
    let width = header.len();
    for (index, row) in records.iter().skip(1).enumerate() {
        let path = format!("$.rows[{index}]");
        if row.len() != width {
            push(errors, &path, "row width differs from header");
        }
        for field in row {
            if field.contains('\0') || field.len() > 1_048_576 {
                push(errors, &path, "invalid CSV field");
                break;
            }
        }
    }
}

fn validate_generic_json(data: &[u8], errors: &mut Vec<ValidationError>) {
    if let Some(value) = parse_json(data, errors) {
        validate_json_shape(&value, "$", errors, &mut 0);
    }
}

fn parse_json(data: &[u8], errors: &mut Vec<ValidationError>) -> Option<JsonValue> {
    match parse(data) {
        Ok(value) => Some(value),
        Err(error) => {
            push(errors, "$", &format!("JSON error: {}", json_error(error)));
            None
        }
    }
}

fn validate_json_shape(
    value: &JsonValue,
    path: &str,
    errors: &mut Vec<ValidationError>,
    nodes: &mut usize,
) {
    *nodes = nodes.saturating_add(1);
    if *nodes > MAX_VALIDATION_NODES {
        push(errors, path, "node limit exceeded");
        return;
    }
    match value {
        JsonValue::String(text) => {
            if text.len() > 1_048_576 {
                push(errors, path, "string exceeds 1 MiB");
            }
            if text.contains('\0') {
                push(errors, path, "string contains NUL");
            }
        }
        JsonValue::Array(values) => {
            for (index, item) in values.iter().enumerate() {
                validate_json_shape(item, &format!("{path}[{index}]"), errors, nodes);
            }
        }
        JsonValue::Object(entries) => {
            let mut keys = BTreeSet::new();
            for (key, item) in entries {
                if !keys.insert(key.as_str()) {
                    push(errors, path, "duplicate object key");
                }
                validate_json_shape(item, &format!("{path}.{key}"), errors, nodes);
            }
        }
        JsonValue::Null | JsonValue::Bool(_) | JsonValue::Number(_) => {}
    }
}

const fn json_error(error: JsonError) -> &'static str {
    match error {
        JsonError::UnexpectedEnd => "unexpected end",
        JsonError::InvalidSyntax => "invalid syntax",
        JsonError::InvalidString => "invalid string",
        JsonError::InvalidUnicode => "invalid unicode",
        JsonError::InvalidNumber => "invalid number",
        JsonError::DepthLimit => "depth limit",
        JsonError::NodeLimit => "node limit",
        JsonError::StringLimit => "string limit",
        JsonError::TrailingData => "trailing data",
    }
}

fn push(errors: &mut Vec<ValidationError>, path: &str, message: &str) {
    if errors.len() < MAX_VALIDATION_ERRORS {
        errors.push(ValidationError::new(path, message));
    }
}

/// Renders validation results as text.
#[inline]
#[must_use]
pub fn render_text(results: &[ValidationReport]) -> String {
    let mut output = String::new();
    for result in results {
        let _ = writeln!(
            output,
            "{} profile={} valid={} errors={}",
            result.path.display(),
            result.kind.as_str(),
            if result.valid() { "yes" } else { "no" },
            result.errors().len()
        );
        for error in result.errors() {
            let _ = writeln!(output, "  {}: {}", error.path(), error.message());
        }
    }
    output
}

/// Renders validation results as JSON.
#[inline]
#[must_use]
pub fn render_json(result: &[ValidationReport]) -> String {
    let entries = result
        .iter()
        .map(|report| {
            crate::report::json::JsonValue::Object(vec![
                (
                    "path".to_owned(),
                    crate::report::json::JsonValue::String(report.path.display().to_string()),
                ),
                (
                    "profile".to_owned(),
                    crate::report::json::JsonValue::String(report.kind.as_str().to_owned()),
                ),
                (
                    "valid".to_owned(),
                    crate::report::json::JsonValue::Bool(report.valid()),
                ),
                (
                    "errors".to_owned(),
                    crate::report::json::JsonValue::Array(
                        report
                            .errors()
                            .iter()
                            .map(|error| {
                                crate::report::json::JsonValue::Object(vec![
                                    (
                                        "path".to_owned(),
                                        crate::report::json::JsonValue::String(
                                            error.path().to_owned(),
                                        ),
                                    ),
                                    (
                                        "message".to_owned(),
                                        crate::report::json::JsonValue::String(
                                            error.message().to_owned(),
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
    crate::report::json::render(&crate::report::json::JsonValue::Array(entries))
}

#[cfg(test)]
mod tests {
    #![allow(clippy::expect_used, clippy::panic, clippy::unwrap_used)]

    use super::{ReportKind, detect, validate};

    #[test]
    fn validates_cyclonedx_and_rejects_duplicate_refs() {
        let valid = br#"{"bomFormat":"CycloneDX","specVersion":"1.7","serialNumber":"urn:uuid:00000000-0000-4000-8000-000000000000","version":1,"metadata":{},"components":[{"type":"cryptographic-asset","name":"AES","bom-ref":"a"}]}"#;
        let (kind, errors) = validate(ReportKind::Auto, valid);
        assert_eq!(kind, ReportKind::CycloneDx);
        assert!(errors.is_empty(), "{errors:?}");
        let duplicate = br#"{"bomFormat":"CycloneDX","specVersion":"1.6","serialNumber":"urn:uuid:00000000-0000-4000-8000-000000000000","version":1,"metadata":{},"components":[{"type":"cryptographic-asset","name":"A","bom-ref":"a"},{"type":"cryptographic-asset","name":"B","bom-ref":"a"}]}"#;
        let (_kind, errors) = validate(ReportKind::CycloneDx, duplicate);
        assert!(
            errors
                .iter()
                .any(|error| error.message().contains("duplicate bom-ref"))
        );
    }

    #[test]
    fn validates_sarif_and_rejects_bad_shapes() {
        let valid = br#"{"version":"2.1.0","runs":[{"tool":{"driver":{"name":"sk3w3r"}},"results":[{"ruleId":"x","level":"error","message":{"text":"m"},"locations":[{"logicalLocations":[{"name":"t"}]}]}]}]}"#;
        let (kind, errors) = validate(ReportKind::Auto, valid);
        assert_eq!(kind, ReportKind::Sarif);
        assert!(errors.is_empty(), "{errors:?}");
        let bad = br#"{"version":"2.0.0","runs":[]}"#;
        let (_kind, errors) = validate(ReportKind::Sarif, bad);
        assert_ne!(errors.len(), 0);
    }

    #[test]
    fn validates_csv_and_rejects_width_mismatch() {
        let valid = b"target,address,protocol,status,tls_version,cipher,trust,revocation,policy,findings,error,event_id\n\"a\",\"\",\"tls\",\"ok\",\"\",\"\",\"\",\"\",\"\",\"\",\"\",\"0123456789abcdef0123456789abcdef\"\n";
        let (kind, errors) = validate(ReportKind::Auto, valid);
        assert_eq!(kind, ReportKind::Csv);
        assert!(errors.is_empty(), "{errors:?}");
        let bad = b"target,protocol,status,findings,error,event_id\n\"a\",\"tls\"\n";
        let (_kind, errors) = validate(ReportKind::Csv, bad);
        assert!(errors.iter().any(|error| error.message().contains("width")));
    }

    #[test]
    fn rejects_hostile_json_and_nul_strings() {
        let mut nested = String::new();
        for _ in 0..64 {
            nested.push('[');
        }
        nested.push('0');
        for _ in 0..64 {
            nested.push(']');
        }
        let (kind, errors) = validate(ReportKind::Auto, nested.as_bytes());
        assert_eq!(kind, ReportKind::Json);
        assert!(errors.iter().any(|error| error.message().contains("depth")));
        let (kind, errors) = validate(ReportKind::Json, b"{\"x\":\"a\0b\"}");
        assert_eq!(kind, ReportKind::Json);
        assert!(!errors.is_empty(), "hostile NUL input was accepted");
    }

    #[test]
    fn validates_emitted_empty_profiles() {
        let cbom = crate::report::cyclonedx::render(&[]);
        let (kind, errors) = validate(ReportKind::Auto, cbom.as_bytes());
        assert_eq!(kind, ReportKind::CycloneDx);
        assert!(errors.is_empty(), "{errors:?}");
        let sarif = crate::report::sarif::render(&[], crate::risk::RiskPolicy::default(), 2026);
        let (kind, errors) = validate(ReportKind::Auto, sarif.as_bytes());
        assert_eq!(kind, ReportKind::Sarif);
        assert!(errors.is_empty(), "{errors:?}");
        let csv = crate::report::csv::render(&[], crate::risk::RiskPolicy::default(), 2026);
        let (kind, errors) = validate(ReportKind::Auto, csv.as_bytes());
        assert_eq!(kind, ReportKind::Csv);
        assert!(errors.is_empty(), "{errors:?}");
    }

    #[test]
    fn detects_csv_by_default() {
        assert_eq!(detect(b"target,protocol\n"), ReportKind::Csv);
    }
}
