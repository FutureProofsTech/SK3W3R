//! Bounded Trivy JSON scan-result import.
//!
//! Trivy results are normalized to findings. The importer never executes the
//! scanner, follows URLs, or trusts package/vulnerability claims.

use crate::imports::json::{JsonError, JsonValue, parse};
use crate::risk::Severity;

/// Maximum Trivy JSON file size.
pub const MAX_TRIVY_FILE_BYTES: u64 = 64 * 1024 * 1024;
/// Maximum normalized findings.
pub const MAX_TRIVY_FINDINGS: usize = 100_000;
/// Maximum result targets retained.
pub const MAX_TRIVY_TARGETS: usize = 4_096;
/// Maximum warnings retained.
pub const MAX_TRIVY_WARNINGS: usize = 64;

/// Trivy import failure.
#[derive(Debug)]
#[non_exhaustive]
pub enum TrivyError {
    /// JSON parsing failed.
    Json(JsonError),
    /// No recognized Trivy result array was found.
    Invalid,
    /// A cap was exceeded.
    LimitExceeded(&'static str),
}

impl std::fmt::Display for TrivyError {
    #[inline]
    fn fmt(&self, formatter: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        match self {
            Self::Json(error) => write!(formatter, "Trivy JSON error: {error}"),
            Self::Invalid => formatter.write_str("invalid Trivy JSON document"),
            Self::LimitExceeded(what) => write!(formatter, "{what} limit exceeded"),
        }
    }
}

impl std::error::Error for TrivyError {
    #[inline]
    fn source(&self) -> Option<&(dyn std::error::Error + 'static)> {
        match self {
            Self::Json(error) => Some(error),
            _ => None,
        }
    }
}

impl From<JsonError> for TrivyError {
    #[inline]
    fn from(error: JsonError) -> Self {
        Self::Json(error)
    }
}

/// Normalized Trivy finding.
#[derive(Debug, Clone, PartialEq, Eq)]
#[non_exhaustive]
pub struct TrivyFinding {
    kind: TrivyFindingKind,
    code: String,
    title: String,
    severity: Severity,
    target: Option<String>,
    package: Option<String>,
    installed_version: Option<String>,
    fixed_version: Option<String>,
    detail: Option<String>,
}

impl TrivyFinding {
    /// Returns the finding kind.
    #[inline]
    #[must_use]
    pub const fn kind(&self) -> TrivyFindingKind {
        self.kind
    }

    /// Returns the scanner code or rule ID.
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

    /// Returns the normalized severity.
    #[inline]
    #[must_use]
    pub const fn severity(&self) -> Severity {
        self.severity
    }

    /// Returns the scan target.
    #[inline]
    #[must_use]
    pub fn target(&self) -> Option<&str> {
        self.target.as_deref()
    }

    /// Returns the package name.
    #[inline]
    #[must_use]
    pub fn package(&self) -> Option<&str> {
        self.package.as_deref()
    }

    /// Returns the installed version.
    #[inline]
    #[must_use]
    pub fn installed_version(&self) -> Option<&str> {
        self.installed_version.as_deref()
    }

    /// Returns the fixed version.
    #[inline]
    #[must_use]
    pub fn fixed_version(&self) -> Option<&str> {
        self.fixed_version.as_deref()
    }

    /// Returns the detail text.
    #[inline]
    #[must_use]
    pub fn detail(&self) -> Option<&str> {
        self.detail.as_deref()
    }
}

/// Kind of normalized Trivy result.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
#[non_exhaustive]
pub enum TrivyFindingKind {
    /// Package vulnerability.
    Vulnerability,
    /// Configuration misconfiguration.
    Misconfiguration,
    /// Secret detection.
    Secret,
    /// License finding.
    License,
    /// Other recognized scanner row.
    Other,
}

impl TrivyFindingKind {
    /// Returns the stable name.
    #[inline]
    #[must_use]
    pub const fn as_str(self) -> &'static str {
        match self {
            Self::Vulnerability => "vulnerability",
            Self::Misconfiguration => "misconfiguration",
            Self::Secret => "secret",
            Self::License => "license",
            Self::Other => "other",
        }
    }
}

/// Parsed Trivy document.
#[derive(Debug)]
#[non_exhaustive]
pub struct TrivyDocument {
    findings: Vec<TrivyFinding>,
    targets: Vec<String>,
    warnings: Vec<String>,
}

impl TrivyDocument {
    /// Returns normalized findings.
    #[inline]
    #[must_use]
    pub fn findings(&self) -> &[TrivyFinding] {
        &self.findings
    }

    /// Returns unique result targets.
    #[inline]
    #[must_use]
    pub fn targets(&self) -> &[String] {
        &self.targets
    }

    /// Returns non-fatal warnings.
    #[inline]
    #[must_use]
    pub fn warnings(&self) -> &[String] {
        &self.warnings
    }
}

/// Parses a Trivy JSON report.
///
/// # Errors
///
/// Returns [`TrivyError`] for malformed JSON, no `Results` array, or cap
/// violations.
#[inline]
#[must_use = "the result must be handled"]
pub fn parse_trivy(data: &[u8]) -> Result<TrivyDocument, TrivyError> {
    if data.len() > usize::try_from(MAX_TRIVY_FILE_BYTES).unwrap_or(usize::MAX) {
        return Err(TrivyError::LimitExceeded("Trivy file"));
    }
    let document = parse(data)?;
    let Some(results) = document.get("Results").and_then(JsonValue::as_array) else {
        return Err(TrivyError::Invalid);
    };
    let mut findings = Vec::new();
    let mut targets = Vec::new();
    let mut warnings = Vec::new();
    for result in results {
        let target = result
            .get("Target")
            .and_then(JsonValue::as_str)
            .map(ToOwned::to_owned);
        if let Some(target) = target.as_deref() {
            if !targets.iter().any(|value| value == target) {
                if targets.len() >= MAX_TRIVY_TARGETS {
                    return Err(TrivyError::LimitExceeded("Trivy target"));
                }
                targets.push(target.to_owned());
            }
        }
        for (section, kind) in [
            ("Vulnerabilities", TrivyFindingKind::Vulnerability),
            ("Misconfigurations", TrivyFindingKind::Misconfiguration),
            ("Secrets", TrivyFindingKind::Secret),
            ("Licenses", TrivyFindingKind::License),
        ] {
            let Some(rows) = result.get(section).and_then(JsonValue::as_array) else {
                continue;
            };
            for row in rows {
                if findings.len() >= MAX_TRIVY_FINDINGS {
                    return Err(TrivyError::LimitExceeded("Trivy finding"));
                }
                let Some(finding) = normalize(row, kind, target.as_deref()) else {
                    if warnings.len() < MAX_TRIVY_WARNINGS {
                        warnings.push(format!("{section} row skipped"));
                    }
                    continue;
                };
                findings.push(finding);
            }
        }
    }
    Ok(TrivyDocument {
        findings,
        targets,
        warnings,
    })
}

fn normalize(
    row: &JsonValue,
    kind: TrivyFindingKind,
    target: Option<&str>,
) -> Option<TrivyFinding> {
    let code = match kind {
        TrivyFindingKind::Vulnerability => text(row, &["VulnerabilityID", "ID"]),
        TrivyFindingKind::Misconfiguration => text(row, &["ID", "AVDID"]),
        TrivyFindingKind::Secret => text(row, &["RuleID", "ID"]),
        TrivyFindingKind::License => text(row, &["Name", "ID"]),
        TrivyFindingKind::Other => text(row, &["ID", "Code"]),
    }?;
    let title = text(row, &["Title", "Message", "Name"]).unwrap_or_else(|| code.clone());
    let severity = severity(text(row, &["Severity"]).as_deref());
    let package = text(row, &["PkgName", "Package"]);
    let installed_version = text(row, &["InstalledVersion", "Version"]);
    let fixed_version = text(row, &["FixedVersion"]);
    let detail = text(row, &["Description", "Message", "Resolution", "Match"]).or_else(|| {
        match (
            package.as_deref(),
            installed_version.as_deref(),
            fixed_version.as_deref(),
        ) {
            (Some(package), Some(installed), Some(fixed)) => {
                Some(format!("{package} {installed} -> {fixed}"))
            }
            (Some(package), Some(installed), None) => Some(format!("{package} {installed}")),
            _ => None,
        }
    });
    Some(TrivyFinding {
        kind,
        code,
        title,
        severity,
        target: target.map(ToOwned::to_owned),
        package,
        installed_version,
        fixed_version,
        detail,
    })
}

fn text(row: &JsonValue, keys: &[&str]) -> Option<String> {
    keys.iter().find_map(|key| {
        row.get(key)
            .and_then(JsonValue::as_str)
            .filter(|value| !value.is_empty())
            .map(ToOwned::to_owned)
    })
}

fn severity(value: Option<&str>) -> Severity {
    match value.map(str::to_ascii_uppercase).as_deref() {
        Some("CRITICAL") => Severity::Critical,
        Some("HIGH") => Severity::High,
        Some("MEDIUM" | "MODERATE") => Severity::Medium,
        Some("LOW") => Severity::Low,
        _ => Severity::Info,
    }
}

#[cfg(test)]
mod tests {
    #![allow(
        clippy::expect_used,
        clippy::indexing_slicing,
        clippy::panic,
        clippy::unwrap_used
    )]

    use super::{TrivyError, TrivyFindingKind, parse_trivy};

    const SAMPLE: &str = r#"{
      "Results": [
        {"Target":"image (alpine 3.19)","Vulnerabilities":[
          {"VulnerabilityID":"CVE-2024-0001","PkgName":"openssl","InstalledVersion":"3.0.0","FixedVersion":"3.0.1","Severity":"HIGH","Title":"OpenSSL issue"}
        ],"Misconfigurations":[
          {"ID":"AVD-DS-0001","Title":"Root user","Severity":"MEDIUM","Message":"runs as root"}
        ],"Secrets":[
          {"RuleID":"aws-access-key-id","Title":"AWS key","Severity":"CRITICAL","Match":"AKIA..."}
        ]}
      ]
    }"#;

    #[test]
    fn normalizes_vulnerabilities_misconfigurations_and_secrets() {
        let document = parse_trivy(SAMPLE.as_bytes()).expect("trivy");
        assert_eq!(document.targets(), &["image (alpine 3.19)".to_owned()]);
        assert_eq!(document.findings().len(), 3);
        assert_eq!(
            document.findings()[0].kind(),
            TrivyFindingKind::Vulnerability
        );
        assert_eq!(
            document.findings()[0].severity(),
            crate::risk::Severity::High
        );
        assert_eq!(document.findings()[0].package(), Some("openssl"));
        assert_eq!(
            document.findings()[1].kind(),
            TrivyFindingKind::Misconfiguration
        );
        assert_eq!(document.findings()[2].kind(), TrivyFindingKind::Secret);
    }

    #[test]
    fn rejects_non_trivy_documents() {
        assert!(matches!(
            parse_trivy(br#"{"findings":[]}"#),
            Err(TrivyError::Invalid)
        ));
    }
}
