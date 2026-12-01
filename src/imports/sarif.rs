//! SARIF 2.1.0 import for third-party static-analysis evidence.

use crate::imports::json::{JsonError, JsonValue, parse};

/// Maximum SARIF file size accepted by the CLI.
pub const MAX_SARIF_FILE_BYTES: u64 = 64 * 1024 * 1024;
/// Maximum imported SARIF findings.
pub const MAX_SARIF_RESULTS: usize = 100_000;
/// Maximum SARIF runs.
pub const MAX_SARIF_RUNS: usize = 1_024;

/// SARIF import failure.
#[derive(Debug)]
#[non_exhaustive]
pub enum SarifImportError {
    /// JSON parsing failed.
    Json(JsonError),
    /// The document is not SARIF 2.1.x.
    NotSarif,
    /// A required field has the wrong shape.
    InvalidDocument,
    /// A retention cap was exceeded.
    LimitExceeded(&'static str),
}

impl std::fmt::Display for SarifImportError {
    #[inline]
    fn fmt(&self, formatter: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        match self {
            Self::Json(error) => write!(formatter, "JSON error: {error}"),
            Self::NotSarif => formatter.write_str("not a SARIF 2.1 document"),
            Self::InvalidDocument => formatter.write_str("invalid SARIF document"),
            Self::LimitExceeded(what) => write!(formatter, "{what} limit exceeded"),
        }
    }
}

impl std::error::Error for SarifImportError {
    #[inline]
    fn source(&self) -> Option<&(dyn std::error::Error + 'static)> {
        match self {
            Self::Json(error) => Some(error),
            _ => None,
        }
    }
}

impl From<JsonError> for SarifImportError {
    #[inline]
    fn from(error: JsonError) -> Self {
        Self::Json(error)
    }
}

/// One imported SARIF result.
#[derive(Debug)]
#[non_exhaustive]
pub struct SarifResult {
    rule_id: Option<String>,
    level: String,
    message: String,
    uri: Option<String>,
    line: Option<u64>,
    column: Option<u64>,
}

impl SarifResult {
    /// Returns the rule identifier.
    #[inline]
    #[must_use]
    pub fn rule_id(&self) -> Option<&str> {
        self.rule_id.as_deref()
    }

    /// Returns the severity level.
    #[inline]
    #[must_use]
    pub fn level(&self) -> &str {
        &self.level
    }

    /// Returns the result message.
    #[inline]
    #[must_use]
    pub fn message(&self) -> &str {
        &self.message
    }

    /// Returns the artifact URI.
    #[inline]
    #[must_use]
    pub fn uri(&self) -> Option<&str> {
        self.uri.as_deref()
    }

    /// Returns the start line.
    #[inline]
    #[must_use]
    pub const fn line(&self) -> Option<u64> {
        self.line
    }

    /// Returns the start column.
    #[inline]
    #[must_use]
    pub const fn column(&self) -> Option<u64> {
        self.column
    }
}

/// One imported SARIF run.
#[derive(Debug)]
#[non_exhaustive]
pub struct SarifRun {
    tool: Option<String>,
    results: Vec<SarifResult>,
}

impl SarifRun {
    /// Returns the tool driver name.
    #[inline]
    #[must_use]
    pub fn tool(&self) -> Option<&str> {
        self.tool.as_deref()
    }

    /// Returns imported results.
    #[inline]
    #[must_use]
    pub fn results(&self) -> &[SarifResult] {
        &self.results
    }
}

/// Imported SARIF document.
#[derive(Debug)]
#[non_exhaustive]
pub struct SarifDocument {
    version: String,
    runs: Vec<SarifRun>,
}

impl SarifDocument {
    /// Returns the SARIF version.
    #[inline]
    #[must_use]
    pub fn version(&self) -> &str {
        &self.version
    }

    /// Returns imported runs.
    #[inline]
    #[must_use]
    pub fn runs(&self) -> &[SarifRun] {
        &self.runs
    }
}

/// Parses one SARIF 2.1 JSON document.
///
/// # Errors
///
/// Returns [`SarifImportError`] for invalid JSON, a non-2.1 document, invalid
/// top-level shapes, or a cap violation.
#[inline]
#[must_use = "the result must be handled"]
pub fn parse_sarif(data: &[u8]) -> Result<SarifDocument, SarifImportError> {
    let document = parse(data)?;
    let version = document
        .get("version")
        .and_then(JsonValue::as_str)
        .ok_or(SarifImportError::NotSarif)?;
    if !version.starts_with("2.1.") {
        return Err(SarifImportError::NotSarif);
    }
    let runs = document
        .get("runs")
        .and_then(JsonValue::as_array)
        .ok_or(SarifImportError::InvalidDocument)?;
    if runs.len() > MAX_SARIF_RUNS {
        return Err(SarifImportError::LimitExceeded("SARIF run"));
    }
    let mut imported = Vec::new();
    let mut total = 0_usize;
    for run in runs {
        let Some(object) = run.as_object() else {
            continue;
        };
        let tool = member(object, "tool")
            .and_then(JsonValue::as_object)
            .and_then(|tool| member(tool, "driver"))
            .and_then(JsonValue::as_object)
            .and_then(|driver| member(driver, "name"))
            .and_then(JsonValue::as_str)
            .map(ToOwned::to_owned);
        let results = member(object, "results")
            .and_then(JsonValue::as_array)
            .map_or(&[][..], |results| results);
        total = total.saturating_add(results.len());
        if total > MAX_SARIF_RESULTS {
            return Err(SarifImportError::LimitExceeded("SARIF result"));
        }
        let mut parsed_results = Vec::with_capacity(results.len());
        for result in results {
            let Some(result) = result.as_object() else {
                continue;
            };
            let message = member(result, "message")
                .and_then(JsonValue::as_object)
                .and_then(|message| member(message, "text"))
                .and_then(JsonValue::as_str)
                .unwrap_or("")
                .to_owned();
            let location = member(result, "locations")
                .and_then(JsonValue::as_array)
                .and_then(|locations| locations.first())
                .and_then(JsonValue::as_object)
                .and_then(|location| member(location, "physicalLocation"))
                .and_then(JsonValue::as_object);
            let artifact = location
                .and_then(|location| member(location, "artifactLocation"))
                .and_then(JsonValue::as_object);
            let region = location
                .and_then(|location| member(location, "region"))
                .and_then(JsonValue::as_object);
            parsed_results.push(SarifResult {
                rule_id: member(result, "ruleId")
                    .and_then(JsonValue::as_str)
                    .map(ToOwned::to_owned),
                level: member(result, "level")
                    .and_then(JsonValue::as_str)
                    .unwrap_or("none")
                    .to_owned(),
                message,
                uri: artifact
                    .and_then(|artifact| member(artifact, "uri"))
                    .and_then(JsonValue::as_str)
                    .map(ToOwned::to_owned),
                line: region
                    .and_then(|region| member(region, "startLine"))
                    .and_then(JsonValue::as_u64),
                column: region
                    .and_then(|region| member(region, "startColumn"))
                    .and_then(JsonValue::as_u64),
            });
        }
        imported.push(SarifRun {
            tool,
            results: parsed_results,
        });
    }
    Ok(SarifDocument {
        version: version.to_owned(),
        runs: imported,
    })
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
        clippy::arithmetic_side_effects,
        clippy::expect_used,
        clippy::indexing_slicing,
        clippy::panic,
        clippy::unwrap_used
    )]

    use super::{SarifImportError, parse_sarif};

    const SAMPLE: &str = r#"{
      "version": "2.1.0",
      "runs": [{
        "tool": {"driver": {"name": "example-scanner"}},
        "results": [{
          "ruleId": "CWE-327",
          "level": "error",
          "message": {"text": "weak hash"},
          "locations": [{"physicalLocation": {
            "artifactLocation": {"uri": "src/lib.rs"},
            "region": {"startLine": 12, "startColumn": 4}
          }}]
        }]
      }]
    }"#;

    #[test]
    fn imports_results() {
        let document = parse_sarif(SAMPLE.as_bytes()).expect("sarif");
        assert_eq!(document.version(), "2.1.0");
        assert_eq!(document.runs().len(), 1);
        assert_eq!(document.runs()[0].tool(), Some("example-scanner"));
        let result = &document.runs()[0].results()[0];
        assert_eq!(result.rule_id(), Some("CWE-327"));
        assert_eq!(result.line(), Some(12));
        assert_eq!(result.uri(), Some("src/lib.rs"));
    }

    #[test]
    fn rejects_non_sarif_and_bad_shapes() {
        assert!(matches!(
            parse_sarif(br#"{"version":"1.0","runs":[]}"#),
            Err(SarifImportError::NotSarif)
        ));
        assert!(matches!(
            parse_sarif(br#"{"version":"2.1.0","runs":{}}"#),
            Err(SarifImportError::InvalidDocument)
        ));
    }
}
