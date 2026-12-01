//! CSV report rendering.

use crate::report::id::stable_id;
use crate::risk::{self, Finding, RiskPolicy};
use crate::sanitize::strip_terminal_controls;
use crate::scan::{ScanObservation, TargetScanResult};

/// Renders one summary row per target as CSV.
#[inline]
#[allow(clippy::too_many_lines)] // One protocol-dispatch render path.
#[must_use]
pub fn render(results: &[TargetScanResult], policy: RiskPolicy, current_year: u32) -> String {
    let mut output = String::from(
        "target,address,protocol,status,tls_version,cipher,trust,revocation,policy,findings,error,event_id\n",
    );
    for result in results {
        let target = result.target().to_string();
        match result.result() {
            Ok(ScanObservation::Tls(probe)) => {
                let finding_list = findings(risk::evaluate(probe, policy, current_year).findings());
                let hello = probe.outcome().server_hello();
                let version = hello.map_or_else(String::new, |hello| {
                    format!("0x{:04x}", hello.selected_version().as_u16())
                });
                let cipher = hello.map_or_else(String::new, |hello| {
                    format!("0x{:04x}", hello.cipher_suite())
                });
                let trust = probe
                    .trusted()
                    .map_or_else(String::new, |trusted| trusted.to_string());
                let policy_status = if probe.policy().ok() { "ok" } else { "fail" };
                push_row(
                    &mut output,
                    &[
                        &target,
                        &probe.address().to_string(),
                        "tls",
                        "ok",
                        &version,
                        &cipher,
                        &trust,
                        probe.revocation().as_str(),
                        policy_status,
                        &finding_list,
                        "",
                    ],
                );
            }
            Ok(ScanObservation::Ssh(probe)) => {
                let finding_list =
                    findings(risk::evaluate_ssh(probe, policy, current_year).findings());
                let address = probe.address().to_string();
                let host_key = probe.outcome().host_key().map_or_else(String::new, |key| {
                    format!("{} {}", key.algorithm(), key.fingerprint())
                });
                push_row(
                    &mut output,
                    &[
                        &target,
                        &address,
                        "ssh",
                        "ok",
                        "",
                        &host_key,
                        "",
                        "",
                        "",
                        &finding_list,
                        "",
                    ],
                );
            }
            Ok(ScanObservation::Dns(probe)) => {
                let finding_list =
                    findings(risk::evaluate_dns(probe, policy, current_year).findings());
                let address = probe
                    .address()
                    .map_or_else(String::new, |address| address.to_string());
                let transport = probe.outcome().transport().as_str();
                push_row(
                    &mut output,
                    &[
                        &target,
                        &address,
                        "dns",
                        "ok",
                        transport,
                        "",
                        "",
                        "",
                        "",
                        &finding_list,
                        "",
                    ],
                );
            }
            Ok(ScanObservation::Ike(probe)) => {
                let finding_list =
                    findings(risk::evaluate_ike(probe, policy, current_year).findings());
                let address = probe.address().to_string();
                let outcome = probe.outcome();
                let version = format!("v{}.{}", outcome.major_version(), outcome.minor_version());
                let notify = outcome
                    .notify()
                    .map_or_else(String::new, |notify| notify.to_string());
                push_row(
                    &mut output,
                    &[
                        &target,
                        &address,
                        "ike",
                        "ok",
                        &version,
                        &notify,
                        "",
                        "",
                        "",
                        &finding_list,
                        "",
                    ],
                );
            }
            Ok(ScanObservation::Dtls(probe)) => {
                let finding_list =
                    findings(risk::evaluate_dtls(probe, policy, current_year).findings());
                let address = probe.address().to_string();
                let outcome = probe.outcome();
                let version = format!("0x{:04x}", outcome.version());
                let cipher = format!("0x{:04x}", outcome.cipher_suite());
                let alpn = outcome.alpn().unwrap_or("-");
                push_row(
                    &mut output,
                    &[
                        &target,
                        &address,
                        "dtls",
                        "ok",
                        &version,
                        &cipher,
                        "",
                        "",
                        alpn,
                        &finding_list,
                        "",
                    ],
                );
            }
            Ok(ScanObservation::Quic(probe)) => {
                let finding_list =
                    findings(risk::evaluate_quic(probe, policy, current_year).findings());
                let address = probe.address().to_string();
                let versions = probe
                    .outcome()
                    .versions()
                    .iter()
                    .map(|version| {
                        format!(
                            "{} (0x{version:08x})",
                            crate::net::quic::version_name(*version)
                        )
                    })
                    .collect::<Vec<_>>()
                    .join(",");
                let protocol = if probe.http3().is_some() {
                    "h3"
                } else {
                    "quic"
                };
                push_row(
                    &mut output,
                    &[
                        &target,
                        &address,
                        protocol,
                        "ok",
                        "",
                        &versions,
                        "",
                        "",
                        "",
                        &finding_list,
                        "",
                    ],
                );
            }
            Ok(ScanObservation::Service(probe)) => {
                let finding_list =
                    findings(risk::evaluate_service(probe, policy, current_year).findings());
                let address = probe.address().to_string();
                let outcome = probe.outcome();
                let protocol = outcome.protocol().unwrap_or_default();
                let code = outcome
                    .code()
                    .map_or_else(String::new, |code| code.to_string());
                push_row(
                    &mut output,
                    &[
                        &target,
                        &address,
                        outcome.service(),
                        "ok",
                        outcome.transport().as_str(),
                        &protocol,
                        "",
                        "",
                        &code,
                        &finding_list,
                        "",
                    ],
                );
            }
            Err(error) => push_row(
                &mut output,
                &[
                    &target,
                    "",
                    "",
                    "error",
                    "",
                    "",
                    "",
                    "",
                    "",
                    "",
                    &error.to_string(),
                ],
            ),
        }
    }
    output
}

fn findings(findings: &[Finding]) -> String {
    findings
        .iter()
        .map(|finding| format!("{}:{}", finding.severity().as_str(), finding.code()))
        .collect::<Vec<_>>()
        .join(";")
}

fn push_row(output: &mut String, fields: &[&str]) {
    for field in fields {
        write_field(output, field);
        output.push(',');
    }
    write_field(output, &stable_id(fields));
    output.push('\n');
}

fn write_field(output: &mut String, field: &str) {
    output.push('"');
    let spaced: String = field
        .chars()
        .map(|character| {
            if character == '\r' || character == '\n' {
                ' '
            } else {
                character
            }
        })
        .collect();
    let cleaned = strip_terminal_controls(&spaced);
    if cleaned
        .chars()
        .next()
        .is_some_and(|character| matches!(character, '=' | '+' | '-' | '@' | '\t'))
    {
        output.push('\'');
    }
    for character in cleaned.chars() {
        if character == '"' {
            output.push('"');
        }
        output.push(character);
    }
    output.push('"');
}

#[cfg(test)]
mod tests {
    #![allow(clippy::expect_used, clippy::panic, clippy::unwrap_used)]

    use super::{findings, push_row};
    use crate::risk::RiskPolicy;

    #[test]
    fn renders_empty_csv_header() {
        let output = super::render(&[], RiskPolicy::default(), 2026);
        assert!(output.starts_with("target,address,protocol,status"));
        assert_eq!(output.lines().count(), 1);
    }

    #[test]
    fn escapes_csv_fields() {
        let mut output = String::new();
        push_row(&mut output, &["a,b", "quote\"", "line\nbreak"]);
        let row = output.trim_end_matches('\n');
        assert!(
            row.starts_with("\"a,b\",\"quote\"\"\",\"line break\",\""),
            "{row}"
        );
        assert!(row.ends_with('"'), "{row}");
        let id = row.rsplit(',').next().unwrap_or_default().trim_matches('"');
        assert_eq!(id.len(), 32, "{row}");
        assert!(id.bytes().all(|byte| byte.is_ascii_hexdigit()), "{row}");
        assert_eq!(findings(&[]), "");
    }
}
