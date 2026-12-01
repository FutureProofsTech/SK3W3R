//! Generic JSON vendor/scan-result import.
//!
//! The importer accepts a top-level array or an object containing `findings`,
//! `results`, or `components`. It preserves a bounded set of common fields and
//! does not execute or verify vendor claims.

use crate::imports::json::{JsonError, JsonValue, parse};
use crate::risk::Severity;

/// Maximum generic JSON file size.
pub const MAX_GENERIC_JSON_FILE_BYTES: usize = 64 * 1024 * 1024;
/// Maximum imported findings.
pub const MAX_GENERIC_JSON_FINDINGS: usize = 100_000;
/// Maximum warnings retained.
pub const MAX_GENERIC_JSON_WARNINGS: usize = 64;

/// Generic JSON import failure.
#[derive(Debug)]
#[non_exhaustive]
pub enum GenericJsonError {
    /// JSON parsing failed.
    Json(JsonError),
    /// No findings/results/components array was found.
    Invalid,
    /// A cap was exceeded.
    LimitExceeded(&'static str),
}

impl std::fmt::Display for GenericJsonError {
    #[inline]
    fn fmt(&self, formatter: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        match self {
            Self::Json(error) => write!(formatter, "JSON error: {error}"),
            Self::Invalid => formatter.write_str("invalid generic JSON document"),
            Self::LimitExceeded(what) => write!(formatter, "{what} limit exceeded"),
        }
    }
}

impl std::error::Error for GenericJsonError {
    #[inline]
    fn source(&self) -> Option<&(dyn std::error::Error + 'static)> {
        match self {
            Self::Json(error) => Some(error),
            _ => None,
        }
    }
}

impl From<JsonError> for GenericJsonError {
    #[inline]
    fn from(error: JsonError) -> Self {
        Self::Json(error)
    }
}

/// One imported finding.
#[derive(Debug, Clone, PartialEq, Eq)]
#[non_exhaustive]
pub struct GenericFinding {
    code: String,
    title: String,
    severity: Severity,
    target: Option<String>,
    location: Option<String>,
    line: Option<u64>,
    detail: Option<String>,
}

impl GenericFinding {
    /// Returns the finding code.
    #[inline]
    #[must_use]
    pub fn code(&self) -> &str {
        &self.code
    }

    /// Returns the title.
    #[inline]
    #[must_use]
    pub fn title(&self) -> &str {
        &self.title
    }

    /// Returns the severity.
    #[inline]
    #[must_use]
    pub const fn severity(&self) -> Severity {
        self.severity
    }

    /// Returns the target.
    #[inline]
    #[must_use]
    pub fn target(&self) -> Option<&str> {
        self.target.as_deref()
    }

    /// Returns the location.
    #[inline]
    #[must_use]
    pub fn location(&self) -> Option<&str> {
        self.location.as_deref()
    }

    /// Returns the line number.
    #[inline]
    #[must_use]
    pub const fn line(&self) -> Option<u64> {
        self.line
    }

    /// Returns the detail.
    #[inline]
    #[must_use]
    pub fn detail(&self) -> Option<&str> {
        self.detail.as_deref()
    }
}

/// Parsed generic JSON import.
#[derive(Debug)]
#[non_exhaustive]
pub struct GenericJsonDocument {
    findings: Vec<GenericFinding>,
    warnings: Vec<String>,
}

impl GenericJsonDocument {
    /// Returns findings.
    #[inline]
    #[must_use]
    pub fn findings(&self) -> &[GenericFinding] {
        &self.findings
    }

    /// Returns warnings.
    #[inline]
    #[must_use]
    pub fn warnings(&self) -> &[String] {
        &self.warnings
    }
}

/// Parses a generic vendor JSON document.
///
/// # Errors
///
/// Returns [`GenericJsonError`] for invalid JSON, no findings array, or a cap
/// violation.
#[inline]
#[must_use = "the result must be handled"]
pub fn audit_generic_json(data: &[u8]) -> Result<GenericJsonDocument, GenericJsonError> {
    if data.len() > MAX_GENERIC_JSON_FILE_BYTES {
        return Err(GenericJsonError::LimitExceeded("generic JSON file"));
    }
    let document = parse(data)?;
    let entries = collect_entries(&document)?;
    let mut findings = Vec::new();
    let mut warnings = Vec::new();
    for value in entries {
        if findings.len() >= MAX_GENERIC_JSON_FINDINGS {
            return Err(GenericJsonError::LimitExceeded("generic JSON finding"));
        }
        let Some(object) = value.as_object() else {
            if warnings.len() < MAX_GENERIC_JSON_WARNINGS {
                warnings.push("non-object finding skipped".to_owned());
            }
            continue;
        };
        findings.push(parse_finding(object));
    }
    if findings.is_empty() {
        return Err(GenericJsonError::Invalid);
    }
    Ok(GenericJsonDocument { findings, warnings })
}

fn collect_entries(document: &JsonValue) -> Result<&[JsonValue], GenericJsonError> {
    if let Some(array) = document.as_array() {
        return Ok(array);
    }
    let object = document.as_object().ok_or(GenericJsonError::Invalid)?;
    for key in ["findings", "results", "components", "issues"] {
        if let Some(array) = member(object, key).and_then(JsonValue::as_array) {
            return Ok(array);
        }
    }
    if member(object, "id").is_some()
        || member(object, "code").is_some()
        || member(object, "ruleId").is_some()
    {
        return Ok(std::slice::from_ref(document));
    }
    Err(GenericJsonError::Invalid)
}

fn parse_finding(object: &[(String, JsonValue)]) -> GenericFinding {
    let code = first_string(object, &["id", "code", "ruleId", "rule", "check"])
        .unwrap_or("generic_finding")
        .to_owned();
    let title = first_string(object, &["title", "name", "message", "description"])
        .unwrap_or(&code)
        .to_owned();
    let severity = first_value(object, &["severity", "level", "risk"])
        .map_or(Severity::Medium, parse_severity);
    let target = first_string(object, &["target", "host", "asset", "resource", "endpoint"])
        .map(ToOwned::to_owned);
    let location =
        first_string(object, &["file", "path", "location", "uri", "url"]).map(ToOwned::to_owned);
    let line =
        first_value(object, &["line", "lineNumber", "startLine"]).and_then(JsonValue::as_u64);
    let detail = first_string(object, &["detail", "message", "description", "remediation"])
        .map(ToOwned::to_owned);
    GenericFinding {
        code,
        title,
        severity,
        target,
        location,
        line,
        detail,
    }
}

fn parse_severity(value: &JsonValue) -> Severity {
    if let Some(text) = value.as_str() {
        return match text.to_ascii_lowercase().as_str() {
            "critical" | "crit" => Severity::Critical,
            "high" | "error" => Severity::High,
            "low" | "note" => Severity::Low,
            "info" | "informational" => Severity::Info,
            _ => Severity::Medium,
        };
    }
    if let Some(number) = value.as_u64() {
        return if number >= 9 {
            Severity::Critical
        } else if number >= 7 {
            Severity::High
        } else if number >= 4 {
            Severity::Medium
        } else if number > 0 {
            Severity::Low
        } else {
            Severity::Info
        };
    }
    Severity::Medium
}

fn first_string<'a>(object: &'a [(String, JsonValue)], keys: &[&str]) -> Option<&'a str> {
    keys.iter()
        .find_map(|key| member(object, key).and_then(JsonValue::as_str))
}

fn first_value<'a>(object: &'a [(String, JsonValue)], keys: &[&str]) -> Option<&'a JsonValue> {
    keys.iter().find_map(|key| member(object, key))
}

fn member<'a>(object: &'a [(String, JsonValue)], key: &str) -> Option<&'a JsonValue> {
    object
        .iter()
        .find(|(name, _value)| name == key)
        .map(|(_name, value)| value)
}

#[cfg(test)]
mod tests {
    #![allow(
        clippy::expect_used,
        clippy::indexing_slicing,
        clippy::panic,
        clippy::unwrap_used
    )]

    use super::{GenericJsonError, audit_generic_json};

    const SAMPLE: &str = r#"{
      "findings": [
        {"id":"CVE-1","title":"Weak TLS","severity":"high","target":"example.com","file":"a.c","line":7,"detail":"TLS 1.0"},
        {"ruleId":"R2","message":"Weak key","level":"warning","host":"example.net"}
      ]
    }"#;

    #[test]
    fn imports_vendor_findings() {
        let document = audit_generic_json(SAMPLE.as_bytes()).expect("json");
        assert_eq!(document.findings().len(), 2);
        assert_eq!(document.findings()[0].code(), "CVE-1");
        assert_eq!(document.findings()[0].severity().as_str(), "high");
        assert_eq!(document.findings()[0].target(), Some("example.com"));
        assert_eq!(document.findings()[0].line(), Some(7));
        assert_eq!(document.findings()[1].severity().as_str(), "medium");
    }

    #[test]
    fn accepts_top_level_array_and_rejects_bad_shapes() {
        let document = audit_generic_json(br#"[{"code":"X","severity":9}]"#).expect("array");
        assert_eq!(document.findings()[0].severity().as_str(), "critical");
        assert!(matches!(
            audit_generic_json(br#"{"other":[]}"#),
            Err(GenericJsonError::Invalid)
        ));
    }
}
