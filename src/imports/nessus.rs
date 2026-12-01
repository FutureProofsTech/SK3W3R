//! Bounded Nessus XML scan-result import.
//!
//! Only host names, report-item attributes, and selected text fields are
//! retained. External entities, DTDs, and narrative blocks are not resolved.

use crate::risk::Severity;

/// Maximum Nessus XML file size.
pub const MAX_NESSUS_FILE_BYTES: u64 = 64 * 1024 * 1024;
/// Maximum normalized findings.
pub const MAX_NESSUS_FINDINGS: usize = 100_000;
/// Maximum warnings retained.
pub const MAX_NESSUS_WARNINGS: usize = 64;

/// Nessus import failure.
#[derive(Debug)]
#[non_exhaustive]
pub enum NessusError {
    /// The XML is not UTF-8 or has no recognized report items.
    Invalid,
    /// A cap was exceeded.
    LimitExceeded(&'static str),
}

impl std::fmt::Display for NessusError {
    #[inline]
    fn fmt(&self, formatter: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        match self {
            Self::Invalid => formatter.write_str("invalid Nessus XML document"),
            Self::LimitExceeded(what) => write!(formatter, "{what} limit exceeded"),
        }
    }
}

impl std::error::Error for NessusError {}

/// Normalized Nessus finding.
#[derive(Debug, Clone, PartialEq, Eq)]
#[non_exhaustive]
pub struct NessusFinding {
    plugin_id: String,
    title: String,
    severity: Severity,
    target: String,
    address: Option<String>,
    port: Option<String>,
    service: Option<String>,
    protocol: Option<String>,
    family: Option<String>,
    detail: Option<String>,
}

impl NessusFinding {
    /// Returns the plugin ID.
    #[inline]
    #[must_use]
    pub fn plugin_id(&self) -> &str {
        &self.plugin_id
    }

    /// Returns the plugin title.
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

    /// Returns the report host name.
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

    /// Returns the service name.
    #[inline]
    #[must_use]
    pub fn service(&self) -> Option<&str> {
        self.service.as_deref()
    }

    /// Returns the protocol.
    #[inline]
    #[must_use]
    pub fn protocol(&self) -> Option<&str> {
        self.protocol.as_deref()
    }

    /// Returns the plugin family.
    #[inline]
    #[must_use]
    pub fn family(&self) -> Option<&str> {
        self.family.as_deref()
    }

    /// Returns the detail text.
    #[inline]
    #[must_use]
    pub fn detail(&self) -> Option<&str> {
        self.detail.as_deref()
    }
}

/// Parsed Nessus document.
#[derive(Debug)]
#[non_exhaustive]
pub struct NessusDocument {
    report_name: Option<String>,
    findings: Vec<NessusFinding>,
    warnings: Vec<String>,
}

impl NessusDocument {
    /// Returns the report name.
    #[inline]
    #[must_use]
    pub fn report_name(&self) -> Option<&str> {
        self.report_name.as_deref()
    }

    /// Returns normalized findings.
    #[inline]
    #[must_use]
    pub fn findings(&self) -> &[NessusFinding] {
        &self.findings
    }

    /// Returns non-fatal warnings.
    #[inline]
    #[must_use]
    pub fn warnings(&self) -> &[String] {
        &self.warnings
    }
}

/// Parses a Nessus XML report.
///
/// # Errors
///
/// Returns [`NessusError`] for non-UTF-8 input, no `ReportHost`/`ReportItem`
/// records, or cap violations.
#[inline]
#[must_use = "the result must be handled"]
pub fn parse_nessus(data: &[u8]) -> Result<NessusDocument, NessusError> {
    if data.len() > usize::try_from(MAX_NESSUS_FILE_BYTES).unwrap_or(usize::MAX) {
        return Err(NessusError::LimitExceeded("Nessus file"));
    }
    let text = std::str::from_utf8(data).map_err(|_error| NessusError::Invalid)?;
    let report_name = attribute_of(text, "<Report ", "name");
    let mut findings = Vec::new();
    let mut warnings = Vec::new();
    let mut position = 0_usize;
    while let Some(start) = text
        .get(position..)
        .and_then(|tail| tail.find("<ReportHost "))
        .map(|index| position.saturating_add(index))
    {
        let Some(open_end) = text.get(start..).and_then(|tail| tail.find('>')) else {
            break;
        };
        let open_end = start.saturating_add(open_end).saturating_add(1);
        let open = text.get(start..open_end).ok_or(NessusError::Invalid)?;
        let target = attribute_of(open, "<ReportHost ", "name").unwrap_or_else(|| "-".to_owned());
        let Some(close) = text
            .get(open_end..)
            .and_then(|tail| tail.find("</ReportHost>"))
        else {
            break;
        };
        let close = open_end.saturating_add(close);
        let block = text.get(open_end..close).ok_or(NessusError::Invalid)?;
        let address = host_property(block, "host-ip");
        let mut cursor = 0_usize;
        while let Some(relative) = block
            .get(cursor..)
            .and_then(|tail| tail.find("<ReportItem "))
        {
            let item_start = cursor.saturating_add(relative);
            let Some(item_open_end) = block.get(item_start..).and_then(|tail| tail.find('>'))
            else {
                break;
            };
            let item_open_end = item_start.saturating_add(item_open_end).saturating_add(1);
            let item_open = block
                .get(item_start..item_open_end)
                .ok_or(NessusError::Invalid)?;
            let Some(item_close_relative) = block
                .get(item_open_end..)
                .and_then(|tail| tail.find("</ReportItem>"))
            else {
                break;
            };
            let item_close = item_open_end.saturating_add(item_close_relative);
            let item = block
                .get(item_open_end..item_close)
                .ok_or(NessusError::Invalid)?;
            if findings.len() >= MAX_NESSUS_FINDINGS {
                return Err(NessusError::LimitExceeded("Nessus finding"));
            }
            match normalize(item_open, item, &target, address.as_deref()) {
                Some(finding) => findings.push(finding),
                None => {
                    if warnings.len() < MAX_NESSUS_WARNINGS {
                        warnings.push("ReportItem skipped: missing plugin ID".to_owned());
                    }
                }
            }
            cursor = item_close.saturating_add("</ReportItem>".len());
        }
        position = close.saturating_add("</ReportHost>".len());
    }
    if findings.is_empty() {
        return Err(NessusError::Invalid);
    }
    Ok(NessusDocument {
        report_name,
        findings,
        warnings,
    })
}

fn normalize(open: &str, body: &str, target: &str, address: Option<&str>) -> Option<NessusFinding> {
    let plugin_id =
        attribute_of(open, "<ReportItem ", "pluginID").or_else(|| child_text(body, "pluginID"))?;
    if plugin_id.is_empty() {
        return None;
    }
    let title = attribute_of(open, "<ReportItem ", "pluginName")
        .or_else(|| child_text(body, "pluginName"))
        .unwrap_or_else(|| format!("Nessus plugin {plugin_id}"));
    let severity = attribute_of(open, "<ReportItem ", "severity")
        .or_else(|| child_text(body, "severity"))
        .and_then(|value| value.parse::<u8>().ok())
        .map_or_else(
            || {
                child_text(body, "risk_factor")
                    .as_deref()
                    .map_or(Severity::Info, severity_from_text)
            },
            severity_from_number,
        );
    let detail = child_text(body, "description")
        .or_else(|| child_text(body, "synopsis"))
        .or_else(|| child_text(body, "solution"));
    Some(NessusFinding {
        plugin_id,
        title,
        severity,
        target: target.to_owned(),
        address: address.map(ToOwned::to_owned),
        port: attribute_of(open, "<ReportItem ", "port"),
        service: attribute_of(open, "<ReportItem ", "svc_name"),
        protocol: attribute_of(open, "<ReportItem ", "protocol"),
        family: attribute_of(open, "<ReportItem ", "pluginFamily"),
        detail,
    })
}

const fn severity_from_number(value: u8) -> Severity {
    match value {
        4 => Severity::Critical,
        3 => Severity::High,
        2 => Severity::Medium,
        1 => Severity::Low,
        _ => Severity::Info,
    }
}

fn severity_from_text(value: &str) -> Severity {
    match value.to_ascii_lowercase().as_str() {
        "critical" => Severity::Critical,
        "high" => Severity::High,
        "medium" => Severity::Medium,
        "low" => Severity::Low,
        _ => Severity::Info,
    }
}

fn host_property(block: &str, name: &str) -> Option<String> {
    let needle = format!("<tag name=\"{name}\">");
    let start = block.find(&needle)?.checked_add(needle.len())?;
    let end = block.get(start..)?.find("</tag>")?.checked_add(start)?;
    Some(block.get(start..end)?.trim().to_owned())
}

fn child_text(body: &str, tag: &str) -> Option<String> {
    let open = format!("<{tag}>");
    let close = format!("</{tag}>");
    let start = body.find(&open)?.checked_add(open.len())?;
    let end = body.get(start..)?.find(&close)?.checked_add(start)?;
    let text = body.get(start..end)?.trim();
    if text.is_empty() {
        None
    } else {
        Some(text.to_owned())
    }
}

fn attribute_of(tag: &str, prefix: &str, name: &str) -> Option<String> {
    let start = tag.find(prefix)?;
    let tag = tag.get(start..)?;
    for quote in ['"', '\''] {
        let needle = format!("{name}={quote}");
        if let Some(index) = tag.find(&needle) {
            let value_start = index.checked_add(needle.len())?;
            let end = tag
                .get(value_start..)?
                .find(quote)?
                .checked_add(value_start)?;
            return Some(tag.get(value_start..end)?.to_owned());
        }
    }
    None
}

#[cfg(test)]
mod tests {
    #![allow(
        clippy::expect_used,
        clippy::indexing_slicing,
        clippy::panic,
        clippy::unwrap_used
    )]

    use super::{NessusError, parse_nessus};

    const SAMPLE: &str = r#"<?xml version="1.0"?>
<NessusClientData_v2><Report name="demo">
<ReportHost name="host1"><HostProperties>
<tag name="host-ip">192.0.2.10</tag>
</HostProperties>
<ReportItem port="443" svc_name="www" protocol="tcp" severity="3" pluginID="12345" pluginName="TLS 1.0" pluginFamily="Service detection">
<description>TLS 1.0 is enabled.</description>
</ReportItem>
<ReportItem port="0" svc_name="general" protocol="tcp" severity="2" pluginID="12346" pluginName="Certificate issue" pluginFamily="General">
<description>Certificate expires soon.</description>
</ReportItem>
</ReportHost></Report>
</NessusClientData_v2>"#;

    #[test]
    fn normalizes_report_items() {
        let document = parse_nessus(SAMPLE.as_bytes()).expect("nessus");
        assert_eq!(document.report_name(), Some("demo"));
        assert_eq!(document.findings().len(), 2);
        assert_eq!(document.findings()[0].plugin_id(), "12345");
        assert_eq!(
            document.findings()[0].severity(),
            crate::risk::Severity::High
        );
        assert_eq!(document.findings()[0].target(), "host1");
        assert_eq!(document.findings()[0].address(), Some("192.0.2.10"));
        assert_eq!(document.findings()[0].port(), Some("443"));
    }

    #[test]
    fn rejects_non_nessus_documents() {
        assert!(matches!(
            parse_nessus(b"<html></html>"),
            Err(NessusError::Invalid)
        ));
    }
}
