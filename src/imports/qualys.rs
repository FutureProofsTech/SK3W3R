//! Bounded Qualys VM JSON scan-result import.
//!
//! Accepts the common `vulnerabilityList` shape produced by Qualys VM exports.
//! Imported claims are normalized but not verified.

use crate::imports::json::{JsonError, JsonValue, parse};
use crate::risk::Severity;

/// Maximum Qualys JSON size.
pub const MAX_QUALYS_FILE_BYTES: u64 = 64 * 1024 * 1024;
/// Maximum normalized findings.
pub const MAX_QUALYS_FINDINGS: usize = 100_000;

/// Qualys import failure.
#[derive(Debug)]
#[non_exhaustive]
pub enum QualysError {
    /// JSON parsing failed.
    Json(JsonError),
    /// No recognized host/vulnerability list was found.
    Invalid,
    /// A cap was exceeded.
    LimitExceeded(&'static str),
}

impl std::fmt::Display for QualysError {
    #[inline]
    fn fmt(&self, formatter: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        match self {
            Self::Json(error) => write!(formatter, "Qualys JSON error: {error}"),
            Self::Invalid => formatter.write_str("invalid Qualys JSON document"),
            Self::LimitExceeded(what) => write!(formatter, "{what} limit exceeded"),
        }
    }
}

impl std::error::Error for QualysError {
    #[inline]
    fn source(&self) -> Option<&(dyn std::error::Error + 'static)> {
        match self {
            Self::Json(error) => Some(error),
            _ => None,
        }
    }
}

impl From<JsonError> for QualysError {
    #[inline]
    fn from(error: JsonError) -> Self {
        Self::Json(error)
    }
}

/// Normalized Qualys finding.
#[derive(Debug, Clone, PartialEq, Eq)]
#[non_exhaustive]
pub struct QualysFinding {
    qid: String,
    title: String,
    severity: Severity,
    target: String,
    address: Option<String>,
    port: Option<String>,
    protocol: Option<String>,
    service: Option<String>,
    detail: Option<String>,
}

impl QualysFinding {
    /// Returns the QID.
    #[inline]
    #[must_use]
    pub fn qid(&self) -> &str {
        &self.qid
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

    /// Returns the host name.
    #[inline]
    #[must_use]
    pub fn target(&self) -> &str {
        &self.target
    }

    /// Returns the host IP.
    #[inline]
    #[must_use]
    pub fn address(&self) -> Option<&str> {
        self.address.as_deref()
    }

    /// Returns the port.
    #[inline]
    #[must_use]
    pub fn port(&self) -> Option<&str> {
        self.port.as_deref()
    }

    /// Returns the protocol.
    #[inline]
    #[must_use]
    pub fn protocol(&self) -> Option<&str> {
        self.protocol.as_deref()
    }

    /// Returns the service.
    #[inline]
    #[must_use]
    pub fn service(&self) -> Option<&str> {
        self.service.as_deref()
    }

    /// Returns the detail text.
    #[inline]
    #[must_use]
    pub fn detail(&self) -> Option<&str> {
        self.detail.as_deref()
    }
}

/// Parsed Qualys document.
#[derive(Debug)]
#[non_exhaustive]
pub struct QualysDocument {
    findings: Vec<QualysFinding>,
}

impl QualysDocument {
    /// Returns normalized findings.
    #[inline]
    #[must_use]
    pub fn findings(&self) -> &[QualysFinding] {
        &self.findings
    }
}

/// Parses a Qualys VM JSON export.
///
/// # Errors
///
/// Returns [`QualysError`] for malformed JSON, no recognized host list, or cap
/// violations.
#[inline]
#[must_use = "the result must be handled"]
pub fn parse_qualys(data: &[u8]) -> Result<QualysDocument, QualysError> {
    if data.len() > usize::try_from(MAX_QUALYS_FILE_BYTES).unwrap_or(usize::MAX) {
        return Err(QualysError::LimitExceeded("Qualys file"));
    }
    let document = parse(data)?;
    let hosts = document
        .get("vulnerabilityList")
        .and_then(JsonValue::as_array)
        .or_else(|| document.get("HostList").and_then(JsonValue::as_array))
        .ok_or(QualysError::Invalid)?;
    let mut findings = Vec::new();
    for host in hosts {
        let target = text(host, &["host", "dnsName", "hostname", "name"]).unwrap_or_default();
        let address = text(host, &["ip", "ipAddress", "address"]);
        let rows = host
            .get("vulnList")
            .and_then(JsonValue::as_array)
            .or_else(|| host.get("Vulnerabilities").and_then(JsonValue::as_array))
            .or_else(|| host.get("vulns").and_then(JsonValue::as_array));
        let Some(rows) = rows else {
            continue;
        };
        for row in rows {
            if findings.len() >= MAX_QUALYS_FINDINGS {
                return Err(QualysError::LimitExceeded("Qualys finding"));
            }
            let Some(qid) = text(row, &["qid", "QID", "id"]) else {
                continue;
            };
            let title = text(row, &["title", "name", "vulnTitle"]).unwrap_or_else(|| qid.clone());
            let severity = text(row, &["severity", "sev"])
                .map_or(Severity::Info, |value| severity_value(&value));
            findings.push(QualysFinding {
                qid,
                title,
                severity,
                target: if target.is_empty() {
                    address.clone().unwrap_or_else(|| "-".to_owned())
                } else {
                    target.clone()
                },
                address: address.clone(),
                port: text(row, &["port"]),
                protocol: text(row, &["protocol"]),
                service: text(row, &["service", "fqdn"]),
                detail: text(row, &["diagnosis", "threat", "result", "solution"]),
            });
        }
    }
    if findings.is_empty() {
        return Err(QualysError::Invalid);
    }
    Ok(QualysDocument { findings })
}

fn severity_value(value: &str) -> Severity {
    match value.trim() {
        "5" | "CRITICAL" => Severity::Critical,
        "4" | "HIGH" => Severity::High,
        "3" | "MEDIUM" | "MODERATE" => Severity::Medium,
        "2" | "LOW" => Severity::Low,
        _ => Severity::Info,
    }
}

fn text(row: &JsonValue, keys: &[&str]) -> Option<String> {
    keys.iter().find_map(|key| {
        row.get(key)
            .and_then(JsonValue::as_str)
            .filter(|value| !value.is_empty())
            .map(ToOwned::to_owned)
    })
}

#[cfg(test)]
mod tests {
    #![allow(
        clippy::expect_used,
        clippy::indexing_slicing,
        clippy::panic,
        clippy::unwrap_used
    )]

    use super::{QualysError, parse_qualys};

    const SAMPLE: &str = r#"{"vulnerabilityList":[
      {"host":"web1.example","ip":"192.0.2.20","vulnList":[
        {"qid":"38601","title":"SSL weak cipher","severity":"4","port":"443","protocol":"TCP","diagnosis":"RC4 enabled"},
        {"qid":"86002","title":"TLS 1.0","severity":"3","port":"443","protocol":"TCP"}
      ]}
    ]}"#;

    #[test]
    fn normalizes_qualys_findings() {
        let document = parse_qualys(SAMPLE.as_bytes()).expect("qualys");
        assert_eq!(document.findings().len(), 2);
        assert_eq!(document.findings()[0].qid(), "38601");
        assert_eq!(
            document.findings()[0].severity(),
            crate::risk::Severity::High
        );
        assert_eq!(document.findings()[0].address(), Some("192.0.2.20"));
        assert_eq!(document.findings()[0].port(), Some("443"));
    }

    #[test]
    fn rejects_non_qualys_documents() {
        assert!(matches!(
            parse_qualys(br#"{"Results":[]}"#),
            Err(QualysError::Invalid)
        ));
    }
}
