//! Self-contained HTML report rendering.

use std::fmt::Write as _;

use crate::risk::{self, RiskPolicy, Severity};
use crate::sanitize::{escape_html, strip_terminal_controls};
use crate::scan::{ScanObservation, TargetScanResult};

/// Renders scan results as a self-contained HTML document.
///
/// The report uses embedded CSS and SVG, no JavaScript, no external assets,
/// and a restrictive Content-Security-Policy.
#[inline]
#[allow(clippy::too_many_lines)] // One protocol-dispatch render path.
#[must_use]
pub fn render(results: &[TargetScanResult], policy: RiskPolicy, current_year: u32) -> String {
    let mut findings = [0_u32; 5];
    let mut rows = String::new();
    let mut target_count = 0_u32;
    let mut failure_count = 0_u32;

    for result in results {
        target_count = target_count.saturating_add(1);
        let target = clean(result.target().to_string());

        match result.result() {
            Ok(ScanObservation::Tls(probe)) => {
                let target_risk = risk::evaluate(probe, policy, current_year);
                for finding in target_risk.findings() {
                    bump(&mut findings, finding.severity());
                }

                let outcome = probe.outcome();
                let hello = outcome.server_hello();
                let version = hello.map_or_else(
                    || "-".to_owned(),
                    |hello_value| format!("0x{:04x}", hello_value.selected_version().as_u16()),
                );
                let cipher = hello.map_or_else(
                    || "-".to_owned(),
                    |hello_value| format!("0x{:04x}", hello_value.cipher_suite()),
                );
                let pqc = if target_risk.pqc_key_exchange() {
                    "yes"
                } else {
                    "no"
                };
                let common_name = outcome
                    .certificates()
                    .first()
                    .and_then(|certificate| certificate.subject_cn())
                    .map_or_else(|| "-".to_owned(), clean);
                let finding_list = risk_list(target_risk.findings());

                let _ = writeln!(
                    rows,
                    "<tr><td>{target}</td><td>{}</td><td>{version}</td><td>{cipher}</td><td>{pqc}</td><td>{}</td><td>{common_name}</td><td>{finding_list}</td></tr>",
                    clean(probe.address().to_string()),
                    outcome.certificates().len()
                );
            }
            Ok(ScanObservation::Ssh(probe)) => {
                let target_risk = risk::evaluate_ssh(probe, policy, current_year);
                for finding in target_risk.findings() {
                    bump(&mut findings, finding.severity());
                }
                let pqc = if target_risk.pqc_key_exchange() {
                    "yes"
                } else {
                    "no"
                };
                let finding_list = risk_list(target_risk.findings());
                let banner = clean(probe.outcome().banner());

                let _ = writeln!(
                    rows,
                    "<tr><td>{target}</td><td>{}</td><td>SSH</td><td>{banner}</td><td>{pqc}</td><td>0</td><td>-</td><td>{finding_list}</td></tr>",
                    clean(probe.address().to_string())
                );
            }
            Ok(ScanObservation::Dns(probe)) => {
                let target_risk = risk::evaluate_dns(probe, policy, current_year);
                for finding in target_risk.findings() {
                    bump(&mut findings, finding.severity());
                }
                let finding_list = risk_list(target_risk.findings());
                let outcome = probe.outcome();
                let status = format!(
                    "rcode={} aa={} ad={} {} dnssec={}",
                    outcome.rcode(),
                    outcome.authoritative(),
                    outcome.authenticated_data(),
                    outcome.transport().as_str(),
                    outcome.validation().status().as_str()
                );
                let qname = clean(outcome.qname());
                let _ = writeln!(
                    rows,
                    "<tr><td>{target}</td><td>{}</td><td>DNS</td><td>{status}</td><td>no</td><td>0</td><td>{qname}</td><td>{finding_list}</td></tr>",
                    clean(
                        probe
                            .address()
                            .map_or_else(|| "-".to_owned(), |address| address.to_string())
                    )
                );
            }
            Ok(ScanObservation::Ike(probe)) => {
                let target_risk = risk::evaluate_ike(probe, policy, current_year);
                for finding in target_risk.findings() {
                    bump(&mut findings, finding.severity());
                }
                let finding_list = risk_list(target_risk.findings());
                let outcome = probe.outcome();
                let status = format!(
                    "v{}.{} exchange={} proposals={}",
                    outcome.major_version(),
                    outcome.minor_version(),
                    outcome.exchange(),
                    outcome.proposals().len()
                );
                let notify = outcome
                    .notify()
                    .map_or_else(|| "-".to_owned(), |notify| notify.to_string());
                let _ = writeln!(
                    rows,
                    "<tr><td>{target}</td><td>{}</td><td>IKE</td><td>{status}</td><td>no</td><td>0</td><td>{notify}</td><td>{finding_list}</td></tr>",
                    clean(probe.address().to_string())
                );
            }
            Ok(ScanObservation::Dtls(probe)) => {
                let target_risk = risk::evaluate_dtls(probe, policy, current_year);
                for finding in target_risk.findings() {
                    bump(&mut findings, finding.severity());
                }
                let finding_list = risk_list(target_risk.findings());
                let outcome = probe.outcome();
                let status = format!(
                    "version=0x{:04x} cipher=0x{:04x} certs={}",
                    outcome.version(),
                    outcome.cipher_suite(),
                    outcome.certificates().len()
                );
                let alpn = outcome.alpn().unwrap_or("-");
                let _ = writeln!(
                    rows,
                    "<tr><td>{target}</td><td>{}</td><td>DTLS</td><td>{status}</td><td>no</td><td>0</td><td>{}</td><td>{finding_list}</td></tr>",
                    clean(probe.address().to_string()),
                    clean(alpn)
                );
            }
            Ok(ScanObservation::Quic(probe)) => {
                let target_risk = risk::evaluate_quic(probe, policy, current_year);
                for finding in target_risk.findings() {
                    bump(&mut findings, finding.severity());
                }
                let finding_list = risk_list(target_risk.findings());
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
                let h3 = probe
                    .http3()
                    .map_or_else(String::new, |http3| format!(" h3={}", http3.status()));
                let _ = writeln!(
                    rows,
                    "<tr><td>{target}</td><td>{}</td><td>QUIC</td><td>{versions}{h3}</td><td>no</td><td>0</td><td>-</td><td>{finding_list}</td></tr>",
                    clean(probe.address().to_string())
                );
            }
            Ok(ScanObservation::Service(probe)) => {
                let target_risk = risk::evaluate_service(probe, policy, current_year);
                for finding in target_risk.findings() {
                    bump(&mut findings, finding.severity());
                }
                let finding_list = risk_list(target_risk.findings());
                let outcome = probe.outcome();
                let status = format!(
                    "{} transport={} {}",
                    outcome.service(),
                    outcome.transport().as_str(),
                    outcome.summary()
                );
                let _ = writeln!(
                    rows,
                    "<tr><td>{target}</td><td>{}</td><td>SERVICE</td><td>{status}</td><td>no</td><td>0</td><td>-</td><td>{finding_list}</td></tr>",
                    clean(probe.address().to_string())
                );
            }
            Err(error) => {
                failure_count = failure_count.saturating_add(1);
                let _ = writeln!(
                    rows,
                    "<tr class=\"error\"><td>{target}</td><td colspan=\"7\">{}</td></tr>",
                    clean(error.to_string())
                );
            }
        }
    }

    let labels = ["critical", "high", "medium", "low", "info"];
    let colors = ["#b42318", "#d92d20", "#dc6803", "#667085", "#175cd3"];
    let mut chart = String::new();
    for (index, label) in labels.iter().enumerate() {
        let count = findings.get(index).copied().unwrap_or(0);
        let y = 18_u32
            .checked_add(u32::try_from(index).unwrap_or(0).saturating_mul(28))
            .unwrap_or(18);
        let width = count.saturating_mul(30);
        let color = colors.get(index).copied().unwrap_or("#667085");
        let _ = writeln!(
            chart,
            "<text x=\"0\" y=\"{}\" class=\"chart-label\">{label}</text><rect x=\"90\" y=\"{}\" width=\"{}\" height=\"18\" rx=\"3\" fill=\"{color}\"></rect><text x=\"{}\" y=\"{}\" class=\"chart-value\">{count}</text>",
            y.saturating_add(14),
            y,
            width,
            width.saturating_add(100),
            y.saturating_add(14)
        );
    }

    let report_id = crate::report::id::stable_id(&[
        &rows,
        &chart,
        &target_count.to_string(),
        &failure_count.to_string(),
    ]);
    format!(
        "<!DOCTYPE html>\n<html lang=\"en\">\n<head>\n<meta charset=\"utf-8\">\n<meta name=\"viewport\" content=\"width=device-width, initial-scale=1\">\n<meta http-equiv=\"Content-Security-Policy\" content=\"default-src 'none'; style-src 'unsafe-inline'; img-src data:\">\n<meta name=\"sk3w3r-report-id\" content=\"{report_id}\">\n<title>SK3W3R Cryptographic Posture Report</title>\n<style>\nbody{{font-family:system-ui,sans-serif;margin:2rem;color:#101828;background:#fff}}\nh1{{font-size:1.6rem}} table{{border-collapse:collapse;width:100%;font-size:.9rem}} th,td{{border:1px solid #d0d5dd;padding:.45rem;text-align:left;vertical-align:top}} th{{background:#f9fafb}} tr.error td{{color:#b42318}} .muted{{color:#475467}} .chart-label{{font-size:12px;fill:#344054}} .chart-value{{font-size:12px;fill:#344054}} .finding{{display:block;margin:2px 0}} .sev-critical{{color:#b42318;font-weight:600}} .sev-high{{color:#d92d20;font-weight:600}} .sev-medium{{color:#dc6803}} .sev-low{{color:#667085}} .sev-info{{color:#175cd3}} code{{font-size:.85em}}\n</style>\n</head>\n<body>\n<h1>SK3W3R Cryptographic Posture Report</h1>\n<p class=\"muted\">Targets: {target_count} · failures: {failure_count} · Mosca assumptions: X={} years, Y={} years, CRQC={}</p>\n<h2>Findings by severity</h2>\n<svg width=\"420\" height=\"160\" role=\"img\" aria-label=\"Findings by severity\">\n{chart}</svg>\n<h2>Targets</h2>\n<table>\n<thead><tr><th>Target</th><th>Address</th><th>TLS</th><th>Cipher</th><th>PQC KEX</th><th>Certificates</th><th>Subject CN</th><th>Findings</th></tr></thead>\n<tbody>\n{rows}</tbody>\n</table>\n<p class=\"muted\">Generated by SK3W3R {}. This report contains observations, not full PKIX validation.</p>\n</body>\n</html>\n",
        policy.data_shelf_life_years(),
        policy.migration_years(),
        policy.crqc_year(),
        env!("CARGO_PKG_VERSION")
    )
}

fn bump(counts: &mut [u32; 5], severity: Severity) {
    let index = match severity {
        Severity::Critical => 0,
        Severity::High => 1,
        Severity::Medium => 2,
        Severity::Low => 3,
        Severity::Info => 4,
    };
    if let Some(slot) = counts.get_mut(index) {
        *slot = slot.saturating_add(1);
    }
}

fn risk_list(findings: &[crate::risk::Finding]) -> String {
    if findings.is_empty() {
        return "-".to_owned();
    }

    let mut output = String::new();
    for finding in findings {
        let _ = write!(
            output,
            "<span class=\"finding sev-{}\">[{}] {}</span>",
            finding.severity().as_str(),
            finding.severity().as_str(),
            escape_html(finding.code())
        );
    }
    output
}

fn clean(value: impl std::fmt::Display) -> String {
    escape_html(&strip_terminal_controls(&value.to_string()))
}

#[cfg(test)]
mod tests {
    #![allow(
        clippy::arithmetic_side_effects,
        clippy::float_arithmetic,
        clippy::panic,
        clippy::unwrap_used
    )]

    use super::{clean, render};
    use crate::risk::RiskPolicy;

    #[test]
    fn renders_empty_report_with_csp_and_svg() {
        let output = render(&[], RiskPolicy::default(), 2026);

        assert!(output.starts_with("<!DOCTYPE html>"));
        assert!(output.contains("Content-Security-Policy"));
        assert!(output.contains("sk3w3r-report-id"));
        assert!(output.contains("<svg"));
        assert!(output.contains("</html>"));
        assert!(!output.contains("<script"));
    }

    #[test]
    fn clean_escapes_markup_and_controls() {
        assert_eq!(clean("<script>"), "&lt;script&gt;");
        assert_eq!(clean("a\u{1b}[2Jb"), "a[2Jb");
    }
}
