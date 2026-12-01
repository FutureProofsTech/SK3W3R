//! SARIF 2.1.0 rendering for CI consumers.

use crate::report::id::stable_id;
use crate::report::json::{JsonValue, render as render_json};
use crate::risk::{self, Finding, RiskPolicy, Severity};
use crate::scan::{ScanObservation, TargetScanResult};

/// Renders scan findings as a SARIF 2.1.0 document.
#[inline]
#[allow(clippy::too_many_lines)] // One report assembly path.
#[must_use]
pub fn render(results: &[TargetScanResult], policy: RiskPolicy, current_year: u32) -> String {
    let mut rows = Vec::new();
    let mut rules: Vec<&'static str> = Vec::new();
    for result in results {
        let target = result.target().to_string();
        match result.result() {
            Ok(ScanObservation::Tls(probe)) => {
                let findings = risk::evaluate(probe, policy, current_year)
                    .findings()
                    .to_vec();
                append_results(&mut rows, &mut rules, &target, &findings);
            }
            Ok(ScanObservation::Ssh(probe)) => {
                let findings = risk::evaluate_ssh(probe, policy, current_year)
                    .findings()
                    .to_vec();
                append_results(&mut rows, &mut rules, &target, &findings);
            }
            Ok(ScanObservation::Dns(probe)) => {
                let findings = risk::evaluate_dns(probe, policy, current_year)
                    .findings()
                    .to_vec();
                append_results(&mut rows, &mut rules, &target, &findings);
            }
            Ok(ScanObservation::Ike(probe)) => {
                let findings = risk::evaluate_ike(probe, policy, current_year)
                    .findings()
                    .to_vec();
                append_results(&mut rows, &mut rules, &target, &findings);
            }
            Ok(ScanObservation::Dtls(probe)) => {
                let findings = risk::evaluate_dtls(probe, policy, current_year)
                    .findings()
                    .to_vec();
                append_results(&mut rows, &mut rules, &target, &findings);
            }
            Ok(ScanObservation::Quic(probe)) => {
                let findings = risk::evaluate_quic(probe, policy, current_year)
                    .findings()
                    .to_vec();
                append_results(&mut rows, &mut rules, &target, &findings);
            }
            Ok(ScanObservation::Service(probe)) => {
                let findings = risk::evaluate_service(probe, policy, current_year)
                    .findings()
                    .to_vec();
                append_results(&mut rows, &mut rules, &target, &findings);
            }
            Err(error) => {
                rules.push("scan_error");
                let detail = error.to_string();
                rows.push(object(vec![
                    ("ruleId", string("scan_error")),
                    ("level", string("error")),
                    ("message", object(vec![("text", string(detail.clone()))])),
                    ("locations", locations(&target)),
                    (
                        "partialFingerprints",
                        object(vec![(
                            "sk3w3rFinding/v1",
                            string(stable_id(&[&target, "scan_error", &detail])),
                        )]),
                    ),
                    ("properties", object(vec![("severity", string("error"))])),
                ]));
            }
        }
    }

    let rule_values = rules
        .into_iter()
        .map(|rule| {
            object(vec![
                ("id", string(rule)),
                ("name", string(rule)),
                ("shortDescription", object(vec![("text", string(rule))])),
            ])
        })
        .collect::<Vec<_>>();

    let automation_seed = render_json(&JsonValue::Array(rows.clone()));
    let automation_id = format!("sk3w3r/{}", stable_id(&[&automation_seed]));
    let driver = object(vec![
        ("name", string("sk3w3r")),
        ("version", string(env!("CARGO_PKG_VERSION"))),
        ("rules", JsonValue::Array(rule_values)),
    ]);
    let run = object(vec![
        ("tool", object(vec![("driver", driver)])),
        (
            "automationDetails",
            object(vec![("id", string(automation_id))]),
        ),
        ("results", JsonValue::Array(rows)),
    ]);
    let document = object(vec![
        (
            "$schema",
            string("https://json.schemastore.org/sarif-2.1.0.json"),
        ),
        ("version", string("2.1.0")),
        ("runs", JsonValue::Array(vec![run])),
    ]);
    render_json(&document)
}

fn append_results(
    rows: &mut Vec<JsonValue>,
    rules: &mut Vec<&'static str>,
    target: &str,
    findings: &[Finding],
) {
    for finding in findings {
        if !rules.contains(&finding.code()) {
            rules.push(finding.code());
        }
        rows.push(object(vec![
            ("ruleId", string(finding.code())),
            ("level", string(level(finding.severity()))),
            (
                "message",
                object(vec![(
                    "text",
                    string(format!("{}: {}", finding.title(), finding.detail())),
                )]),
            ),
            ("locations", locations(target)),
            (
                "partialFingerprints",
                object(vec![(
                    "sk3w3rFinding/v1",
                    string(stable_id(&[target, finding.code(), finding.detail()])),
                )]),
            ),
            (
                "properties",
                object(vec![("severity", string(finding.severity().as_str()))]),
            ),
        ]));
    }
}

const fn level(severity: Severity) -> &'static str {
    match severity {
        Severity::Critical | Severity::High => "error",
        Severity::Medium => "warning",
        Severity::Low | Severity::Info => "note",
    }
}

fn locations(target: &str) -> JsonValue {
    JsonValue::Array(vec![object(vec![(
        "logicalLocations",
        JsonValue::Array(vec![object(vec![
            ("name", string(target)),
            ("kind", string("resource")),
        ])]),
    )])])
}

fn string(value: impl Into<String>) -> JsonValue {
    JsonValue::String(value.into())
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
    #![allow(clippy::expect_used, clippy::panic, clippy::unwrap_used)]

    use super::render;
    use crate::risk::RiskPolicy;

    #[test]
    fn renders_empty_sarif_document() {
        let output = render(&[], RiskPolicy::default(), 2026);
        assert!(output.contains("\"version\":\"2.1.0\""));
        assert!(output.contains("\"runs\":["));
        assert!(output.contains("\"results\":[]"));
        assert!(output.contains("\"automationDetails\""));
        assert_eq!(output, render(&[], RiskPolicy::default(), 2026));
    }
}
