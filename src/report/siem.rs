//! SIEM/SOAR JSON event export.
//!
//! Events are derived from the normalized scan-summary rows so that CSV and
//! SIEM consumers see the same protocol coverage and finding identifiers.

use crate::report::json::{JsonValue, render as render_json};
use crate::risk::RiskPolicy;
use crate::scan::TargetScanResult;

/// Renders normalized scan summary events as a JSON array.
#[inline]
#[must_use]
pub fn render(results: &[TargetScanResult], policy: RiskPolicy, current_year: u32) -> String {
    let csv = crate::report::csv::render(results, policy, current_year);
    let records = parse_records(&csv);
    let Some(header) = records.first() else {
        return render_json(&JsonValue::Array(Vec::new()));
    };
    let events = records
        .iter()
        .skip(1)
        .map(|row| row_event(header, row))
        .collect();
    render_json(&JsonValue::Array(events))
}

fn row_event(header: &[String], row: &[String]) -> JsonValue {
    let value = |name: &str| -> Option<&str> {
        header
            .iter()
            .position(|field| field == name)
            .and_then(|index| row.get(index))
            .map(String::as_str)
    };
    let findings = value("findings").map(parse_findings).unwrap_or_default();
    JsonValue::Object(vec![
        ("schema".to_owned(), string("sk3w3r.siem.v1")),
        ("event_id".to_owned(), optional_string(value("event_id"))),
        ("event_type".to_owned(), string("scan.summary")),
        ("source".to_owned(), string("sk3w3r")),
        ("target".to_owned(), optional_string(value("target"))),
        ("address".to_owned(), optional_string(value("address"))),
        ("protocol".to_owned(), optional_string(value("protocol"))),
        ("status".to_owned(), optional_string(value("status"))),
        (
            "tls_version".to_owned(),
            optional_string(value("tls_version")),
        ),
        ("cipher".to_owned(), optional_string(value("cipher"))),
        ("trust".to_owned(), optional_string(value("trust"))),
        (
            "revocation".to_owned(),
            optional_string(value("revocation")),
        ),
        ("policy".to_owned(), optional_string(value("policy"))),
        ("findings".to_owned(), JsonValue::Array(findings)),
        ("error".to_owned(), optional_string(value("error"))),
    ])
}

fn parse_findings(value: &str) -> Vec<JsonValue> {
    value
        .split(';')
        .filter(|entry| !entry.is_empty())
        .filter_map(|entry| {
            let (severity, code) = entry.split_once(':')?;
            Some(JsonValue::Object(vec![
                ("severity".to_owned(), string(severity)),
                ("code".to_owned(), string(code)),
            ]))
        })
        .collect()
}

pub(crate) fn parse_records(input: &str) -> Vec<Vec<String>> {
    let mut records = Vec::new();
    let mut record = Vec::new();
    let mut field = String::new();
    let mut quoted = false;
    let mut characters = input.chars().peekable();
    while let Some(character) = characters.next() {
        if quoted {
            if character == '"' {
                if characters.peek() == Some(&'"') {
                    let _ = characters.next();
                    field.push('"');
                } else {
                    quoted = false;
                }
            } else {
                field.push(character);
            }
            continue;
        }
        match character {
            '"' => quoted = true,
            ',' => {
                record.push(std::mem::take(&mut field));
            }
            '\n' => {
                record.push(std::mem::take(&mut field));
                records.push(std::mem::take(&mut record));
            }
            '\r' => {}
            _ => field.push(character),
        }
    }
    if !field.is_empty() || !record.is_empty() {
        record.push(field);
        records.push(record);
    }
    records
}

fn optional_string(value: Option<&str>) -> JsonValue {
    value.map_or(JsonValue::Null, string)
}

fn string(value: &str) -> JsonValue {
    JsonValue::String(value.to_owned())
}

#[cfg(test)]
mod tests {
    #![allow(
        clippy::expect_used,
        clippy::indexing_slicing,
        clippy::panic,
        clippy::unwrap_used
    )]

    use super::parse_records;

    #[test]
    fn parses_quoted_csv_records() {
        let records = parse_records("\"a,b\",\"quote\"\"x\"\n\"c\",\"d\"\n");
        assert_eq!(records.len(), 2);
        assert_eq!(records[0], vec!["a,b".to_owned(), "quote\"x".to_owned()]);
        assert_eq!(records[1], vec!["c".to_owned(), "d".to_owned()]);
    }
}
