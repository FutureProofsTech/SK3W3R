//! Bounded CSV scan-summary import.
//!
//! The accepted schema matches the summary emitted by `--format csv`. The
//! importer preserves only the documented columns and never executes or
//! fetches anything referenced by a row.

use crate::risk::Severity;

/// Maximum CSV file size accepted by the CLI.
pub const MAX_CSV_FILE_BYTES: u64 = 64 * 1024 * 1024;
/// Maximum data rows accepted from one CSV file.
pub const MAX_CSV_ROWS: usize = 100_000;
/// Maximum columns accepted in one CSV record.
pub const MAX_CSV_COLUMNS: usize = 64;
/// Maximum bytes accepted in one CSV field.
pub const MAX_CSV_FIELD_BYTES: usize = 1024 * 1024;
/// Maximum warnings retained from one import.
pub const MAX_CSV_WARNINGS: usize = 64;

/// CSV import failure.
#[derive(Debug)]
#[non_exhaustive]
pub enum CsvError {
    /// The CSV framing or required header is invalid.
    Invalid,
    /// A size, row, column, or field cap was exceeded.
    LimitExceeded(&'static str),
}

impl std::fmt::Display for CsvError {
    #[inline]
    fn fmt(&self, formatter: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        match self {
            Self::Invalid => formatter.write_str("invalid CSV scan summary"),
            Self::LimitExceeded(what) => write!(formatter, "{what} limit exceeded"),
        }
    }
}

impl std::error::Error for CsvError {}

/// One imported finding.
#[derive(Debug, Clone, PartialEq, Eq)]
#[non_exhaustive]
pub struct CsvFinding {
    severity: Severity,
    code: String,
}

impl CsvFinding {
    /// Returns the severity.
    #[inline]
    #[must_use]
    pub const fn severity(&self) -> Severity {
        self.severity
    }

    /// Returns the finding code.
    #[inline]
    #[must_use]
    pub fn code(&self) -> &str {
        &self.code
    }
}

/// One imported scan-summary row.
#[derive(Debug)]
#[non_exhaustive]
pub struct CsvScanRow {
    target: String,
    address: Option<String>,
    protocol: Option<String>,
    status: String,
    tls_version: Option<String>,
    cipher: Option<String>,
    trust: Option<String>,
    revocation: Option<String>,
    policy: Option<String>,
    findings: Vec<CsvFinding>,
    error: Option<String>,
}

impl CsvScanRow {
    /// Returns the target.
    #[inline]
    #[must_use]
    pub fn target(&self) -> &str {
        &self.target
    }

    /// Returns the resolved address.
    #[inline]
    #[must_use]
    pub fn address(&self) -> Option<&str> {
        self.address.as_deref()
    }

    /// Returns the protocol.
    #[inline]
    #[must_use]
    pub fn protocol(&self) -> Option<&str> {
        self.protocol.as_deref()
    }

    /// Returns the status.
    #[inline]
    #[must_use]
    pub fn status(&self) -> &str {
        &self.status
    }

    /// Returns the TLS version or protocol version field.
    #[inline]
    #[must_use]
    pub fn tls_version(&self) -> Option<&str> {
        self.tls_version.as_deref()
    }

    /// Returns the cipher or negotiated primitive field.
    #[inline]
    #[must_use]
    pub fn cipher(&self) -> Option<&str> {
        self.cipher.as_deref()
    }

    /// Returns the trust field.
    #[inline]
    #[must_use]
    pub fn trust(&self) -> Option<&str> {
        self.trust.as_deref()
    }

    /// Returns the revocation field.
    #[inline]
    #[must_use]
    pub fn revocation(&self) -> Option<&str> {
        self.revocation.as_deref()
    }

    /// Returns the policy field.
    #[inline]
    #[must_use]
    pub fn policy(&self) -> Option<&str> {
        self.policy.as_deref()
    }

    /// Returns imported findings.
    #[inline]
    #[must_use]
    pub fn findings(&self) -> &[CsvFinding] {
        &self.findings
    }

    /// Returns the error field.
    #[inline]
    #[must_use]
    pub fn error(&self) -> Option<&str> {
        self.error.as_deref()
    }
}

/// Parsed CSV scan summary.
#[derive(Debug)]
#[non_exhaustive]
pub struct CsvDocument {
    rows: Vec<CsvScanRow>,
    warnings: Vec<String>,
}

impl CsvDocument {
    /// Returns imported rows.
    #[inline]
    #[must_use]
    pub fn rows(&self) -> &[CsvScanRow] {
        &self.rows
    }

    /// Returns non-fatal import warnings.
    #[inline]
    #[must_use]
    pub fn warnings(&self) -> &[String] {
        &self.warnings
    }
}

/// Parses a CSV scan summary.
///
/// Required columns are `target` and `status`. The remaining columns emitted by
/// `--format csv` are optional. Unknown columns are ignored.
///
/// # Errors
///
/// Returns [`CsvError`] for malformed quoting, a missing required header,
/// empty targets, or a size/row/column/field cap violation.
#[inline]
#[must_use = "the result must be handled"]
pub fn parse_csv(data: &[u8]) -> Result<CsvDocument, CsvError> {
    if u64::try_from(data.len()).unwrap_or(u64::MAX) > MAX_CSV_FILE_BYTES {
        return Err(CsvError::LimitExceeded("CSV file"));
    }
    let text = std::str::from_utf8(data).map_err(|_error| CsvError::Invalid)?;
    let records = parse_records(text)?;
    let Some(header) = records.first() else {
        return Err(CsvError::Invalid);
    };
    let columns = Columns::new(header)?;
    let mut rows = Vec::new();
    let mut warnings = Vec::new();
    for (index, record) in records.iter().enumerate().skip(1) {
        if record.iter().all(String::is_empty) {
            continue;
        }
        let target = columns
            .value(record, "target")
            .filter(|value| !value.is_empty())
            .ok_or(CsvError::Invalid)?;
        let status = columns
            .value(record, "status")
            .filter(|value| !value.is_empty())
            .ok_or(CsvError::Invalid)?;
        let findings = columns
            .value(record, "findings")
            .map_or_else(Vec::new, |value| {
                parse_findings(value, index, &mut warnings)
            });
        rows.push(CsvScanRow {
            target: target.to_owned(),
            address: columns.owned(record, "address"),
            protocol: columns.owned(record, "protocol"),
            status: status.to_owned(),
            tls_version: columns.owned(record, "tls_version"),
            cipher: columns.owned(record, "cipher"),
            trust: columns.owned(record, "trust"),
            revocation: columns.owned(record, "revocation"),
            policy: columns.owned(record, "policy"),
            findings,
            error: columns.owned(record, "error"),
        });
        if rows.len() > MAX_CSV_ROWS {
            return Err(CsvError::LimitExceeded("CSV row"));
        }
    }
    Ok(CsvDocument { rows, warnings })
}

fn parse_records(text: &str) -> Result<Vec<Vec<String>>, CsvError> {
    let mut records = Vec::new();
    let mut record = Vec::new();
    let mut field = String::new();
    let mut in_quotes = false;
    let mut chars = text.chars().peekable();
    while let Some(character) = chars.next() {
        if in_quotes {
            if character == '"' {
                if chars.peek() == Some(&'"') {
                    push_char(&mut field, '"')?;
                    chars.next();
                } else {
                    in_quotes = false;
                }
            } else {
                push_char(&mut field, character)?;
            }
            continue;
        }
        match character {
            '"' if field.is_empty() => in_quotes = true,
            ',' => {
                record.push(field);
                field = String::new();
                if record.len() > MAX_CSV_COLUMNS {
                    return Err(CsvError::LimitExceeded("CSV column"));
                }
            }
            '\r' => {
                if chars.peek() == Some(&'\n') {
                    chars.next();
                }
                end_record(&mut records, &mut record, &mut field)?;
            }
            '\n' => end_record(&mut records, &mut record, &mut field)?,
            _ => push_char(&mut field, character)?,
        }
    }
    if in_quotes {
        return Err(CsvError::Invalid);
    }
    if !field.is_empty() || !record.is_empty() {
        end_record(&mut records, &mut record, &mut field)?;
    }
    Ok(records)
}

fn push_char(field: &mut String, character: char) -> Result<(), CsvError> {
    let next = field
        .len()
        .checked_add(character.len_utf8())
        .ok_or(CsvError::LimitExceeded("CSV field"))?;
    if next > MAX_CSV_FIELD_BYTES {
        return Err(CsvError::LimitExceeded("CSV field"));
    }
    field.push(character);
    Ok(())
}

fn end_record(
    records: &mut Vec<Vec<String>>,
    record: &mut Vec<String>,
    field: &mut String,
) -> Result<(), CsvError> {
    record.push(std::mem::take(field));
    if record.len() > MAX_CSV_COLUMNS {
        return Err(CsvError::LimitExceeded("CSV column"));
    }
    if record.len() == 1 && record.first().is_some_and(String::is_empty) {
        record.clear();
    } else {
        if records.len() >= MAX_CSV_ROWS.saturating_add(1) {
            return Err(CsvError::LimitExceeded("CSV row"));
        }
        records.push(std::mem::take(record));
    }
    Ok(())
}

#[derive(Debug)]
struct Columns {
    names: Vec<String>,
}

impl Columns {
    fn new(header: &[String]) -> Result<Self, CsvError> {
        if header.len() > MAX_CSV_COLUMNS {
            return Err(CsvError::LimitExceeded("CSV column"));
        }
        let names = header.iter().map(|name| name.trim().to_owned()).collect();
        let columns = Self { names };
        if columns.index("target").is_none() || columns.index("status").is_none() {
            return Err(CsvError::Invalid);
        }
        Ok(columns)
    }

    fn index(&self, name: &str) -> Option<usize> {
        self.names
            .iter()
            .position(|value| value.eq_ignore_ascii_case(name))
    }

    fn value<'a>(&self, record: &'a [String], name: &str) -> Option<&'a str> {
        self.index(name)
            .and_then(|index| record.get(index))
            .map(String::as_str)
    }

    fn owned(&self, record: &[String], name: &str) -> Option<String> {
        self.value(record, name)
            .filter(|value| !value.is_empty())
            .map(ToOwned::to_owned)
    }
}

fn parse_findings(value: &str, row: usize, warnings: &mut Vec<String>) -> Vec<CsvFinding> {
    let mut findings = Vec::new();
    for item in value.split(';') {
        let item = item.trim();
        if item.is_empty() {
            continue;
        }
        let Some((severity, code)) = item.split_once(':') else {
            push_warning(warnings, format!("row {row}: malformed finding skipped"));
            continue;
        };
        let Some(severity) = parse_severity(severity.trim()) else {
            push_warning(
                warnings,
                format!("row {row}: unknown finding severity skipped"),
            );
            continue;
        };
        findings.push(CsvFinding {
            severity,
            code: code.trim().to_owned(),
        });
    }
    findings
}

fn parse_severity(value: &str) -> Option<Severity> {
    match value {
        "critical" => Some(Severity::Critical),
        "high" => Some(Severity::High),
        "medium" => Some(Severity::Medium),
        "low" => Some(Severity::Low),
        "info" => Some(Severity::Info),
        _ => None,
    }
}

fn push_warning(warnings: &mut Vec<String>, warning: String) {
    if warnings.len() < MAX_CSV_WARNINGS {
        warnings.push(warning);
    }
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

    use super::{CsvError, parse_csv};

    const SAMPLE: &str = "\
target,address,protocol,status,tls_version,cipher,trust,revocation,policy,findings,error
\"example.com:443\",\"203.0.113.10\",\"tls\",\"ok\",\"0x0304\",\"0x1301\",\"true\",\"good\",\"ok\",\"medium:weak_cipher;high:bad_trust\",\"\"
\"example.net:443\",\"203.0.113.11\",\"tls\",\"error\",\"\",\"\",\"\",\"\",\"\",\"\",\"connection refused\"
";

    #[test]
    fn imports_scan_rows_and_findings() {
        let document = parse_csv(SAMPLE.as_bytes()).expect("csv");
        assert_eq!(document.rows().len(), 2);
        let row = &document.rows()[0];
        assert_eq!(row.target(), "example.com:443");
        assert_eq!(row.address(), Some("203.0.113.10"));
        assert_eq!(row.protocol(), Some("tls"));
        assert_eq!(row.findings().len(), 2);
        assert_eq!(row.findings()[0].severity().as_str(), "medium");
        assert_eq!(row.findings()[0].code(), "weak_cipher");
        assert_eq!(document.rows()[1].status(), "error");
    }

    #[test]
    fn accepts_crlf_quoted_newlines_and_unknown_columns() {
        let data = "target,status,extra\r\n\"a,b\",\"ok\",\"line\nbreak\"\r\n";
        let document = parse_csv(data.as_bytes()).expect("csv");
        assert_eq!(document.rows().len(), 1);
        assert_eq!(document.rows()[0].target(), "a,b");
    }

    #[test]
    fn rejects_missing_headers_and_bad_quoting() {
        assert!(matches!(
            parse_csv(b"target,address\nexample.com,127.0.0.1\n"),
            Err(CsvError::Invalid)
        ));
        assert!(matches!(
            parse_csv(b"target,status\n\"unterminated,ok\n"),
            Err(CsvError::Invalid)
        ));
    }

    #[test]
    fn warns_on_malformed_findings() {
        let document =
            parse_csv(b"target,status,findings\nexample.com,ok,bad;bogus:code;high:good\n")
                .expect("csv");
        assert_eq!(document.rows()[0].findings().len(), 1);
        assert_eq!(document.warnings().len(), 2);
    }
}
