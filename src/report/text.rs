//! Terminal report rendering.

use std::fmt::Write as _;

use sk3w3r_core::wire::tls::client_hello::Probe;

use crate::probe::CertificateSummary;
use crate::report::id::stable_id;
use crate::revocation::RevocationStatus;
use crate::risk::{self, RiskPolicy};
use crate::sanitize::strip_terminal_controls;
use crate::scan::{ScanObservation, TargetScanResult};

fn ech_label(ech: Option<&crate::ech::EchOutcome>) -> String {
    ech.map_or_else(
        || "-".to_owned(),
        |ech| {
            let base = ech.public_name().map_or_else(
                || ech.status().as_str().to_owned(),
                |name| format!("{}:{name}", ech.status().as_str()),
            );
            if ech.retries() > 0 {
                format!("{base}:retry{}", ech.retries())
            } else {
                base
            }
        },
    )
}

/// Renders scan results as control-stripped terminal text.
#[inline]
#[allow(clippy::too_many_lines)] // One protocol-dispatch render path.
#[must_use]
pub fn render(results: &[TargetScanResult], policy: RiskPolicy, current_year: u32) -> String {
    let mut output = String::new();

    for result in results {
        match result.result() {
            Ok(ScanObservation::Tls(probe)) => {
                let target = clean(result.target().to_string());
                let outcome = probe.outcome();
                let Some(hello) = outcome.server_hello() else {
                    if let Some(alert) = outcome.alert() {
                        let _ = writeln!(
                            output,
                            "{target} [{}] alert level={} description={}",
                            clean(probe.address().to_string()),
                            alert.level(),
                            alert.description()
                        );
                    } else {
                        let _ = writeln!(
                            output,
                            "{target} [{}] no ServerHello",
                            clean(probe.address().to_string())
                        );
                    }
                    continue;
                };

                let common_name = outcome
                    .certificates()
                    .first()
                    .and_then(|certificate| certificate.subject_cn())
                    .map_or_else(|| "-".to_owned(), clean);
                let signature = outcome
                    .certificates()
                    .first()
                    .and_then(CertificateSummary::signature_valid)
                    .map_or("-", |valid| if valid { "valid" } else { "invalid" });
                let trust = probe
                    .trusted()
                    .map_or("-", |trusted| if trusted { "yes" } else { "no" });
                let revocation = probe.revocation().as_str();
                let sct_count = outcome
                    .certificates()
                    .first()
                    .map_or(0, CertificateSummary::sct_count);
                let ct_inclusion = probe.ct_inclusion().map_or("-", |inclusion| {
                    if inclusion.verified() {
                        "verified"
                    } else {
                        "failed"
                    }
                });
                let alpn = outcome.alpn().unwrap_or("-");
                let ocsp = stapled_ocsp_label(outcome);
                let crls = crl_fetch_label(probe);
                let aia = aia_fetch_label(probe);
                let ocspa = active_ocsp_label(probe);
                let policy_status = policy_label(probe);
                let dane = probe.dane().map_or("-", |dane| dane.status().as_str());
                let ech = ech_label(outcome.ech());
                let _ = writeln!(
                    output,
                    "{target} [{}] tls=0x{:04x} cipher=0x{:04x} hrr={} alpn={alpn} ocsp={ocsp} ocspa={ocspa} certs={} sig={signature} trust={trust} rev={revocation} policy={policy_status} crls={crls} aia={aia} scts={sct_count} cti={ct_inclusion} dane={dane} ech={ech} cn={common_name}",
                    clean(probe.address().to_string()),
                    hello.selected_version().as_u16(),
                    hello.cipher_suite(),
                    outcome.hello_retry(),
                    outcome.certificates().len()
                );
                if matches!(
                    outcome.probe(),
                    Probe::Tls13Certificate | Probe::PqcHybrid | Probe::Ech
                ) {
                    let _ = writeln!(
                        output,
                        "  tls13_finished_verified={}",
                        outcome.finished_verified()
                    );
                }
                if matches!(outcome.probe(), Probe::Legacy | Probe::Tls11) {
                    let _ = writeln!(
                        output,
                        "  legacy_finished_verified={}",
                        outcome.finished_verified()
                    );
                }

                let target_risk = risk::evaluate(probe, policy, current_year);
                append_findings(&mut output, target_risk.findings());
            }
            Ok(ScanObservation::Ssh(probe)) => {
                let target = clean(result.target().to_string());
                let outcome = probe.outcome();
                let banner = clean(outcome.banner());
                let pqc = if outcome.has_pqc_kex() { "yes" } else { "no" };
                let selected_kex = outcome.kex_algorithm().unwrap_or("-");
                let _ = writeln!(
                    output,
                    "{target} [{}] ssh banner={banner} kex={} selected={} hostkeys={} pqc={pqc}",
                    clean(probe.address().to_string()),
                    outcome.kex_algorithms().len(),
                    clean(selected_kex),
                    outcome.host_key_algorithms().len()
                );

                let service = outcome.service().unwrap_or("-");
                let _ = writeln!(
                    output,
                    "  ssh_transport={} service={}",
                    outcome.transport_established(),
                    clean(service)
                );

                if let Some(host_key) = outcome.host_key() {
                    let _ = writeln!(
                        output,
                        "  ssh_host_key alg={} type={} bits={} fingerprint={} sig={}",
                        clean(host_key.algorithm()),
                        clean(host_key.key_type()),
                        host_key.key_bits(),
                        clean(host_key.fingerprint()),
                        host_key.signature_valid()
                    );
                    if let Some(certificate) = host_key.certificate() {
                        let _ = writeln!(
                            output,
                            "  ssh_cert key_id={} type={} serial={} ca={} ca_fp={} ca_sig={} principals={}",
                            clean(certificate.key_id()),
                            certificate.cert_type(),
                            certificate.serial(),
                            clean(certificate.ca_key_type()),
                            clean(certificate.ca_fingerprint()),
                            certificate.ca_signature_valid(),
                            clean(certificate.principals().join(","))
                        );
                    }
                }

                let target_risk = risk::evaluate_ssh(probe, policy, current_year);
                append_findings(&mut output, target_risk.findings());
            }
            Ok(ScanObservation::Dns(probe)) => {
                let target = clean(result.target().to_string());
                let outcome = probe.outcome();
                let _ = writeln!(
                    output,
                    "{target} [{}] dns qname={} rcode={} aa={} ad={} transport={} answers={} dnssec={} dnssec_local={} caa={}",
                    clean(
                        probe
                            .address()
                            .map_or_else(|| "-".to_owned(), |address| address.to_string())
                    ),
                    clean(outcome.qname()),
                    outcome.rcode(),
                    outcome.authoritative(),
                    outcome.authenticated_data(),
                    outcome.transport().as_str(),
                    outcome.answer_count(),
                    dnssec_label(outcome),
                    outcome.validation().status().as_str(),
                    caa_label(outcome)
                );
                if !outcome.addresses().is_empty() {
                    let _ = writeln!(
                        output,
                        "  addresses={}",
                        clean(outcome.addresses().join(","))
                    );
                }
                for caa in outcome.caa() {
                    let _ = writeln!(output, "  caa[{}]={}", clean(caa.tag()), clean(caa.value()));
                }
                let target_risk = risk::evaluate_dns(probe, policy, current_year);
                append_findings(&mut output, target_risk.findings());
            }
            Ok(ScanObservation::Ike(probe)) => {
                let target = clean(result.target().to_string());
                let outcome = probe.outcome();
                let transforms = outcome
                    .proposals()
                    .iter()
                    .map(|proposal| proposal.transforms().len())
                    .sum::<usize>();
                let notify = outcome
                    .notify()
                    .map_or_else(|| "-".to_owned(), |notify| notify.to_string());
                let auth_notify = outcome
                    .auth_notify()
                    .map_or_else(|| "-".to_owned(), |notify| notify.to_string());
                let auth = if !outcome.auth_attempted() {
                    "-"
                } else if outcome.authenticated() {
                    "verified"
                } else {
                    "failed"
                };
                let auth_method = outcome.auth_method_name().unwrap_or("-");
                let phase2 = if !outcome.phase2_attempted() {
                    "-"
                } else if outcome.phase2_authenticated() {
                    "verified"
                } else {
                    "failed"
                };
                let responder = if outcome.responder_id().is_empty() {
                    "-".to_owned()
                } else {
                    clean(outcome.responder_id_display())
                };
                let _ = writeln!(
                    output,
                    "{target} [{}] ike v{}.{} exchange={} proposals={} transforms={transforms} notify={notify} auth={auth} method={auth_method} phase2={phase2} idr={responder} auth_notify={auth_notify}",
                    clean(probe.address().to_string()),
                    outcome.major_version(),
                    outcome.minor_version(),
                    outcome.exchange(),
                    outcome.proposals().len()
                );
                if let Some(configuration) = outcome.configuration() {
                    let _ = writeln!(
                        output,
                        "  ike_cp kind={} address={} dns={} app={}",
                        configuration.kind(),
                        clean(configuration.addresses().join(",")),
                        clean(configuration.dns().join(",")),
                        clean(configuration.application_version().unwrap_or("-"))
                    );
                }
                if let Some((encoding, certificate)) = outcome.certificate() {
                    let _ = writeln!(
                        output,
                        "  ike_cert encoding={encoding} bytes={}",
                        certificate.len()
                    );
                }
                if let Some((code, method)) = outcome.eap() {
                    let _ = writeln!(output, "  ike_eap code={code} method={method}");
                }

                for (index, proposal) in outcome.child_proposals().iter().enumerate() {
                    let _ = writeln!(
                        output,
                        "  ike_child[{index}] proto={} spi={} {}",
                        proposal.protocol(),
                        clean(proposal.spi_display()),
                        clean(proposal.algorithm_summary())
                    );
                }
                for (index, proposal) in outcome.proposals().iter().enumerate() {
                    let _ = writeln!(
                        output,
                        "  ike_proposal[{index}] proto={} {}",
                        proposal.protocol(),
                        clean(proposal.algorithm_summary())
                    );
                }
                let target_risk = risk::evaluate_ike(probe, policy, current_year);
                append_findings(&mut output, target_risk.findings());
            }
            Ok(ScanObservation::Dtls(probe)) => {
                let target = clean(result.target().to_string());
                let outcome = probe.outcome();
                let alpn = outcome.alpn().unwrap_or("-");
                let alert = outcome.alert().map_or_else(
                    || "-".to_owned(),
                    |alert| format!("{}/{}", alert.level(), alert.description()),
                );
                let _ = writeln!(
                    output,
                    "{target} [{}] dtls version=0x{:04x} cipher=0x{:04x} certs={} alpn={alpn} trust={} cookie={} ske={} done={} ems={} finished={} client_finished={} alert={alert}",
                    clean(probe.address().to_string()),
                    outcome.version(),
                    outcome.cipher_suite(),
                    outcome.certificates().len(),
                    probe
                        .trusted()
                        .map_or("-", |trusted| if trusted { "yes" } else { "no" }),
                    outcome.cookie_challenged(),
                    outcome.server_key_exchange(),
                    outcome.server_hello_done(),
                    outcome.extended_master_secret(),
                    outcome.finished_verified(),
                    outcome.client_finished_sent()
                );
                if let Some(certificate) = outcome.certificates().first() {
                    let _ = writeln!(
                        output,
                        "  dtls_certificate cn={} key={} bits={} sig={}",
                        clean(certificate.subject_cn().unwrap_or("-")),
                        clean(certificate.spki_algorithm().unwrap_or("-")),
                        certificate
                            .spki_key_bits()
                            .map_or_else(|| "-".to_owned(), |bits| bits.to_string()),
                        clean(certificate.signature_algorithm().unwrap_or("-"))
                    );
                }
                let target_risk = risk::evaluate_dtls(probe, policy, current_year);
                append_findings(&mut output, target_risk.findings());
            }
            Ok(ScanObservation::Quic(probe)) => {
                let target = clean(result.target().to_string());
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
                let handshake = probe.outcome().handshake().map_or_else(
                    || "no".to_owned(),
                    |handshake| {
                        let ech = ech_label(handshake.ech());
                        format!(
                            "tls=0x{:04x} cipher=0x{:04x} kex={} certs={} alpn={} cv={} fin={} hc={} ech={ech}",
                            handshake.tls_version(),
                            handshake.cipher_suite(),
                            handshake
                                .key_exchange_group()
                                .map_or_else(|| "-".to_owned(), |group| format!("0x{group:04x}")),
                            handshake.certificates().len(),
                            handshake.alpn().unwrap_or("-"),
                            handshake.certificate_verified(),
                            handshake.finished_verified(),
                            handshake.handshake_complete()
                        )
                    },
                );
                let crls = probe.crl_fetch().map_or_else(
                    || "-".to_owned(),
                    |summary| format!("{}/{}", summary.fetched(), summary.attempted()),
                );
                let ocspa = probe.ocsp_active().map_or("-", |ocsp| match ocsp.status() {
                    crate::probe::OcspStatus::Good => "good",
                    crate::probe::OcspStatus::Revoked => "revoked",
                    crate::probe::OcspStatus::Unknown => "unknown",
                    crate::probe::OcspStatus::Error(_) => "error",
                });
                let h3 = probe.http3().map_or_else(String::new, |http3| {
                    format!(
                        " h3=status:{} bytes:{} headers:{}",
                        http3.status(),
                        http3.body_bytes(),
                        http3.headers().len()
                    )
                });
                let _ = writeln!(
                    output,
                    "{target} [{}] quic versions={versions} handshake={handshake} trust={} hostname={} scts={} cti={} rev={} crls={crls} ocspa={ocspa}{h3}",
                    clean(probe.address().to_string()),
                    probe
                        .trusted()
                        .map_or("-", |trusted| if trusted { "yes" } else { "no" }),
                    probe
                        .hostname_valid()
                        .map_or("-", |valid| if valid { "yes" } else { "no" }),
                    probe.ct_verification().map_or_else(
                        || "-".to_owned(),
                        |(verified, total)| format!("{verified}/{total}")
                    ),
                    probe.ct_inclusion().map_or("-", |inclusion| {
                        if inclusion.verified() {
                            "verified"
                        } else {
                            "failed"
                        }
                    }),
                    probe.revocation().map_or("-", RevocationStatus::as_str)
                );
                if let Some(http3) = probe.http3() {
                    let _ = writeln!(
                        output,
                        "  h3 server={} content-type={}",
                        clean(http3.header("server").unwrap_or("-")),
                        clean(http3.header("content-type").unwrap_or("-"))
                    );
                }
                let target_risk = risk::evaluate_quic(probe, policy, current_year);
                append_findings(&mut output, target_risk.findings());
            }
            Ok(ScanObservation::Service(probe)) => {
                let target = clean(result.target().to_string());
                let outcome = probe.outcome();
                let _ = writeln!(
                    output,
                    "{target} [{}] service={} transport={} {}",
                    clean(probe.address().to_string()),
                    clean(outcome.service()),
                    outcome.transport().as_str(),
                    clean(outcome.summary())
                );
                let target_risk = risk::evaluate_service(probe, policy, current_year);
                append_findings(&mut output, target_risk.findings());
            }
            Err(error) => {
                let _ = writeln!(
                    output,
                    "{}: {}",
                    clean(result.target().to_string()),
                    clean(error.to_string())
                );
            }
        }
    }

    if output.is_empty() {
        return output;
    }
    let id = stable_id(&[&output]);
    format!("report id={id}\n{output}")
}

fn dnssec_label(outcome: &crate::net::dns_target::DnsOutcome) -> String {
    let dnssec = outcome.dnssec();
    let mut labels = Vec::new();
    if dnssec.rrsig() > 0 {
        labels.push("rrsig");
    }
    if dnssec.dnskey() > 0 {
        labels.push("dnskey");
    }
    if dnssec.ds() > 0 {
        labels.push("ds");
    }
    if dnssec.nsec() > 0 {
        labels.push("nsec");
    }
    if dnssec.nsec3() > 0 {
        labels.push("nsec3");
    }
    if labels.is_empty() {
        "-".to_owned()
    } else {
        labels.join(",")
    }
}

fn caa_label(outcome: &crate::net::dns_target::DnsOutcome) -> String {
    if outcome.caa_checked() {
        outcome.caa().len().to_string()
    } else {
        "-".to_owned()
    }
}

fn crl_fetch_label(probe: &crate::net::target_probe::TargetProbeResult) -> String {
    probe.crl_fetch().map_or_else(
        || "-".to_owned(),
        |summary| format!("{}/{}", summary.fetched(), summary.attempted()),
    )
}

fn aia_fetch_label(probe: &crate::net::target_probe::TargetProbeResult) -> String {
    probe.aia_fetch().map_or_else(
        || "-".to_owned(),
        |summary| format!("{}/{}", summary.added(), summary.attempted()),
    )
}

fn stapled_ocsp_label(outcome: &crate::probe::ProbeOutcome) -> &'static str {
    match outcome.ocsp() {
        Some(summary) => match summary.status() {
            crate::probe::OcspStatus::Good => "good",
            crate::probe::OcspStatus::Revoked => "revoked",
            crate::probe::OcspStatus::Unknown => "unknown",
            crate::probe::OcspStatus::Error(_) => "error",
        },
        None if outcome.ocsp_response().is_some() => "captured",
        None => "no",
    }
}

const fn active_ocsp_label(probe: &crate::net::target_probe::TargetProbeResult) -> &'static str {
    match (probe.ocsp_active(), probe.ocsp_fetch()) {
        (Some(summary), _) => match summary.status() {
            crate::probe::OcspStatus::Good => "good",
            crate::probe::OcspStatus::Revoked => "revoked",
            crate::probe::OcspStatus::Unknown => "unknown",
            crate::probe::OcspStatus::Error(_) => "error",
        },
        (None, Some(summary)) if summary.attempted() == 0 && summary.failed() == 0 => {
            if summary.skipped() > 0 {
                "skipped"
            } else {
                "-"
            }
        }
        (None, Some(_)) => "failed",
        (None, None) => "-",
    }
}

fn policy_label(probe: &crate::net::target_probe::TargetProbeResult) -> &'static str {
    let policy = probe.policy();
    if !policy.has_policy_data() {
        "-"
    } else if policy.ok() {
        "ok"
    } else {
        "fail"
    }
}

fn append_findings(output: &mut String, findings: &[crate::risk::Finding]) {
    for finding in findings {
        let _ = writeln!(
            output,
            "  [{}] {}: {}",
            finding.severity().as_str(),
            finding.code(),
            clean(finding.detail())
        );
    }
}

fn clean(value: impl std::fmt::Display) -> String {
    strip_terminal_controls(&value.to_string())
}

#[cfg(test)]
mod tests {
    #![allow(
        clippy::arithmetic_side_effects,
        clippy::float_arithmetic,
        clippy::panic,
        clippy::unwrap_used
    )]

    use super::render;
    use crate::risk::RiskPolicy;

    #[test]
    fn empty_report_is_empty() {
        assert_eq!(render(&[], RiskPolicy::default(), 2026), "");
    }
}
