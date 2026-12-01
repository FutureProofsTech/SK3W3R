//! `CycloneDX` 1.6/1.7 CBOM rendering.

use std::net::SocketAddr;

use sk3w3r_core::wire::tls::version::ProtocolVersion;

use crate::endpoint::Target;
use crate::net::dns_target::DnsOutcome;
use crate::net::dtls::DtlsOutcome;
use crate::net::ike::IkeOutcome;
use crate::net::quic::QuicProbeResult;
use crate::probe::{CertificateSummary, ServerHelloSummary};
use crate::report::id::stable_uuid;
use crate::report::json::{JsonValue, render as render_json};
use crate::scan::{ScanObservation, TargetScanResult};
use crate::ssh::SshOutcome;

/// Default `CycloneDX` specification version.
pub const DEFAULT_SPEC_VERSION: &str = "1.6";

/// Renders the scan results as a `CycloneDX` 1.6 CBOM JSON document.
#[inline]
#[must_use]
pub fn render(results: &[TargetScanResult]) -> String {
    render_with_version(results, DEFAULT_SPEC_VERSION)
}

/// Renders the scan results as a `CycloneDX` CBOM JSON document.
///
/// `version` is `"1.6"` or `"1.7"`; any other value falls back to `"1.6"`.
#[inline]
#[must_use]
pub fn render_with_version(results: &[TargetScanResult], version: &str) -> String {
    let spec_version = if version == "1.7" { "1.7" } else { "1.6" };
    let mut components = Vec::new();

    for result in results {
        match result.result() {
            Ok(ScanObservation::Tls(probe)) => {
                let outcome = probe.outcome();
                let Some(hello) = outcome.server_hello() else {
                    continue;
                };

                components.push(protocol_component(
                    result.target(),
                    probe.address(),
                    hello,
                    probe.outcome().hello_retry(),
                    probe.outcome().client_auth().is_some(),
                    probe.outcome().client_auth_presented(),
                    probe.dane(),
                    outcome.ech(),
                ));

                for (index, certificate) in outcome.certificates().iter().enumerate() {
                    components.push(certificate_component(result.target(), index, certificate));
                }
            }
            Ok(ScanObservation::Ssh(probe)) => {
                components.push(ssh_component(
                    result.target(),
                    probe.address(),
                    probe.outcome(),
                ));
            }
            Ok(ScanObservation::Dns(probe)) => {
                components.push(dns_component(
                    result.target(),
                    probe.address(),
                    probe.outcome(),
                ));
            }
            Ok(ScanObservation::Ike(probe)) => {
                components.push(ike_component(
                    result.target(),
                    probe.address(),
                    probe.outcome(),
                ));
            }
            Ok(ScanObservation::Dtls(probe)) => {
                components.push(dtls_component(
                    result.target(),
                    probe.address(),
                    probe.outcome(),
                    probe.trusted(),
                ));
            }
            Ok(ScanObservation::Quic(probe)) => {
                components.push(quic_component(probe));
            }
            Ok(ScanObservation::Service(probe)) => {
                components.push(service_component(
                    result.target(),
                    probe.address(),
                    probe.outcome(),
                ));
            }
            Err(_) => {}
        }
    }

    let tool = object(vec![
        ("type", string("application")),
        ("name", string("sk3w3r")),
        ("version", string(env!("CARGO_PKG_VERSION"))),
        ("vendor", string("SK3W3R")),
    ]);
    let metadata = object(vec![(
        "tools",
        object(vec![("components", array(vec![tool]))]),
    )]);

    let serial_seed = render_json(&JsonValue::Array(components.clone()));
    let serial = format!(
        "urn:uuid:{}",
        stable_uuid(&[
            "cyclonedx",
            spec_version,
            env!("CARGO_PKG_VERSION"),
            &serial_seed
        ])
    );
    render_json(&object(vec![
        ("bomFormat", string("CycloneDX")),
        ("specVersion", string(spec_version)),
        ("serialNumber", string(serial)),
        ("version", JsonValue::Number(1)),
        ("metadata", metadata),
        ("components", array(components)),
    ]))
}

#[allow(clippy::too_many_lines)] // One component property table.
#[allow(clippy::too_many_arguments)] // Protocol component context is explicit.
fn protocol_component(
    target: &Target,
    address: SocketAddr,
    hello: &ServerHelloSummary,
    hello_retry: bool,
    client_auth: bool,
    client_auth_presented: bool,
    dane: Option<&crate::net::dane::DaneOutcome>,
    ech: Option<&crate::ech::EchOutcome>,
) -> JsonValue {
    let key_share_group = hello
        .key_share_group()
        .map_or_else(|| "none".to_owned(), |group| format!("0x{group:04x}"));
    let mut properties = vec![
        property("sk3w3r:target", target.to_string()),
        property("sk3w3r:address", address.to_string()),
        property(
            "sk3w3r:cipher_suite",
            format!("0x{:04x}", hello.cipher_suite()),
        ),
        property(
            "sk3w3r:hello_retry_request",
            if hello_retry {
                "true".to_owned()
            } else {
                "false".to_owned()
            },
        ),
        property("sk3w3r:key_share_group", key_share_group),
        property("sk3w3r:key_share_len", hello.key_share_len().to_string()),
        property(
            "sk3w3r:client_auth_requested",
            if client_auth { "true" } else { "false" }.to_owned(),
        ),
        property(
            "sk3w3r:client_auth_presented",
            if client_auth_presented {
                "true"
            } else {
                "false"
            }
            .to_owned(),
        ),
    ];
    if let Some(dane) = dane {
        properties.push(property(
            "sk3w3r:dane_status",
            dane.status().as_str().to_owned(),
        ));
        properties.push(property("sk3w3r:dane_owner", dane.owner().to_owned()));
        if let Some(validation) = dane.validation() {
            properties.push(property(
                "sk3w3r:dane_dnssec",
                validation.status().as_str().to_owned(),
            ));
            properties.push(property(
                "sk3w3r:dane_signer",
                validation.signer().unwrap_or("-").to_owned(),
            ));
        }
        if let Some(record) = dane
            .matched_record()
            .and_then(|index| dane.records().get(index))
        {
            properties.push(property(
                "sk3w3r:dane_usage",
                record.usage_name().to_owned(),
            ));
            properties.push(property(
                "sk3w3r:dane_selector",
                record.selector_name().to_owned(),
            ));
            properties.push(property(
                "sk3w3r:dane_matching",
                record.matching_name().to_owned(),
            ));
        }
        if let Some(index) = dane.matched_certificate() {
            properties.push(property(
                "sk3w3r:dane_matched_certificate",
                index.to_string(),
            ));
        }
    }
    if let Some(ech) = ech {
        properties.push(property(
            "sk3w3r:ech_status",
            ech.status().as_str().to_owned(),
        ));
        if let Some(public_name) = ech.public_name() {
            properties.push(property("sk3w3r:ech_public_name", public_name.to_owned()));
        }
        if let Some(config_id) = ech.config_id() {
            properties.push(property("sk3w3r:ech_config_id", config_id.to_string()));
        }
        properties.push(property(
            "sk3w3r:ech_retry_configs",
            ech.retry_configs().to_string(),
        ));
        properties.push(property("sk3w3r:ech_retries", ech.retries().to_string()));
    }
    object(vec![
        ("type", string("cryptographic-asset")),
        ("bom-ref", string(format!("protocol:{target}"))),
        ("name", string(format!("TLS endpoint {target}"))),
        (
            "cryptoProperties",
            object(vec![
                ("assetType", string("protocol")),
                (
                    "protocolProperties",
                    object(vec![
                        ("type", string("tls")),
                        ("version", string(version_name(hello.selected_version()))),
                    ]),
                ),
            ]),
        ),
        ("properties", array(properties)),
    ])
}

fn certificate_component(
    target: &Target,
    index: usize,
    certificate: &CertificateSummary,
) -> JsonValue {
    let subject = certificate.subject_cn().unwrap_or("unknown");
    let issuer = certificate.issuer_cn().unwrap_or("unknown");
    let spki = certificate.spki_algorithm().unwrap_or("unknown");
    let signature = certificate.signature_algorithm().unwrap_or("unknown");
    let san_dns = certificate.san_dns().join(",");
    let key_bits = certificate
        .spki_key_bits()
        .map_or_else(|| "unknown".to_owned(), |bits| bits.to_string());
    let curve = certificate.spki_curve().unwrap_or("unknown");
    let exponent = certificate
        .rsa_exponent()
        .map_or_else(|| "unknown".to_owned(), |value| value.to_string());

    object(vec![
        ("type", string("cryptographic-asset")),
        ("bom-ref", string(format!("certificate:{target}:{index}"))),
        ("name", string(subject)),
        (
            "cryptoProperties",
            object(vec![
                ("assetType", string("certificate")),
                (
                    "certificateProperties",
                    object(vec![
                        ("subjectName", string(subject)),
                        ("issuerName", string(issuer)),
                        ("certificateFormat", string("X.509")),
                        ("certificateExtension", string("der")),
                    ]),
                ),
            ]),
        ),
        (
            "properties",
            array(vec![
                property("sk3w3r:serial_hex", certificate.serial_hex().to_owned()),
                property("sk3w3r:signature_algorithm", signature.to_owned()),
                property("sk3w3r:spki_algorithm", spki.to_owned()),
                property("sk3w3r:spki_key_bits", key_bits),
                property("sk3w3r:spki_curve", curve.to_owned()),
                property("sk3w3r:rsa_exponent", exponent),
                property("sk3w3r:der_len", certificate.der_len().to_string()),
                property("sk3w3r:san_dns", san_dns),
            ]),
        ),
    ])
}

fn string(value: impl Into<String>) -> JsonValue {
    JsonValue::String(value.into())
}

fn dns_component(target: &Target, address: Option<SocketAddr>, outcome: &DnsOutcome) -> JsonValue {
    let dnssec = outcome.dnssec();
    let algorithms = dnssec
        .algorithms()
        .iter()
        .map(u8::to_string)
        .collect::<Vec<_>>()
        .join(",");
    let caa = outcome
        .caa()
        .iter()
        .map(|record| format!("{}={}", record.tag(), record.value()))
        .collect::<Vec<_>>()
        .join(",");
    let addresses = outcome.addresses().join(",");
    object(vec![
        ("type", string("cryptographic-asset")),
        ("bom-ref", string(format!("protocol:{target}"))),
        ("name", string(format!("DNS endpoint {target}"))),
        (
            "cryptoProperties",
            object(vec![
                ("assetType", string("protocol")),
                (
                    "protocolProperties",
                    object(vec![
                        ("type", string("dns")),
                        ("version", string(outcome.transport().as_str())),
                    ]),
                ),
            ]),
        ),
        (
            "properties",
            array(vec![
                property("sk3w3r:target", target.to_string()),
                property(
                    "sk3w3r:address",
                    address.map_or_else(|| "-".to_owned(), |address| address.to_string()),
                ),
                property("sk3w3r:dns_name", outcome.qname().to_owned()),
                property("sk3w3r:dns_rcode", outcome.rcode().to_string()),
                property(
                    "sk3w3r:dns_authoritative",
                    outcome.authoritative().to_string(),
                ),
                property(
                    "sk3w3r:dns_authenticated_data",
                    outcome.authenticated_data().to_string(),
                ),
                property(
                    "sk3w3r:dns_transport",
                    outcome.transport().as_str().to_owned(),
                ),
                property(
                    "sk3w3r:dnssec_validation",
                    outcome.validation().status().as_str().to_owned(),
                ),
                property(
                    "sk3w3r:dnssec_signer",
                    outcome.validation().signer().unwrap_or("-").to_owned(),
                ),
                property("sk3w3r:dns_addresses", addresses),
                property("sk3w3r:dnssec_algorithms", algorithms),
                property("sk3w3r:dns_rrsig", dnssec.rrsig().to_string()),
                property("sk3w3r:dns_dnskey", dnssec.dnskey().to_string()),
                property("sk3w3r:dns_ds", dnssec.ds().to_string()),
                property("sk3w3r:dns_nsec", dnssec.nsec().to_string()),
                property("sk3w3r:dns_nsec3", dnssec.nsec3().to_string()),
                property("sk3w3r:dns_caa", caa),
            ]),
        ),
    ])
}

#[allow(clippy::too_many_lines)] // One component property table.
fn quic_component(probe: &QuicProbeResult) -> JsonValue {
    let target = probe.target();
    let address = probe.address();
    let outcome = probe.outcome();
    let versions = outcome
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
    let mut properties = vec![
        property("sk3w3r:target", target.to_string()),
        property("sk3w3r:address", address.to_string()),
        property(
            "sk3w3r:quic_certificates",
            outcome
                .handshake()
                .map_or(0, |handshake| handshake.certificates().len())
                .to_string(),
        ),
        property(
            "sk3w3r:quic_key_exchange_group",
            outcome
                .handshake()
                .and_then(crate::net::quic::QuicHandshakeSummary::key_exchange_group)
                .map_or_else(|| "-".to_owned(), |group| format!("0x{group:04x}")),
        ),
        property(
            "sk3w3r:quic_pqc_key_exchange",
            outcome
                .handshake()
                .is_some_and(crate::net::quic::QuicHandshakeSummary::has_pqc_key_exchange)
                .to_string(),
        ),
        property(
            "sk3w3r:quic_ech_status",
            outcome
                .handshake()
                .and_then(crate::net::quic::QuicHandshakeSummary::ech)
                .map_or_else(|| "-".to_owned(), |ech| ech.status().as_str().to_owned()),
        ),
        property(
            "sk3w3r:quic_ech_public_name",
            outcome
                .handshake()
                .and_then(crate::net::quic::QuicHandshakeSummary::ech)
                .and_then(crate::ech::EchOutcome::public_name)
                .unwrap_or("-")
                .to_owned(),
        ),
        property(
            "sk3w3r:quic_ech_retries",
            outcome
                .handshake()
                .and_then(crate::net::quic::QuicHandshakeSummary::ech)
                .map_or_else(|| "0".to_owned(), |ech| ech.retries().to_string()),
        ),
        property(
            "sk3w3r:quic_ech_retry_configs",
            outcome
                .handshake()
                .and_then(crate::net::quic::QuicHandshakeSummary::ech)
                .map_or_else(|| "0".to_owned(), |ech| ech.retry_configs().to_string()),
        ),
        property(
            "sk3w3r:quic_alpn",
            outcome
                .handshake()
                .and_then(crate::net::quic::QuicHandshakeSummary::alpn)
                .unwrap_or("-")
                .to_owned(),
        ),
        property(
            "sk3w3r:quic_certificate_verified",
            outcome
                .handshake()
                .is_some_and(crate::net::quic::QuicHandshakeSummary::certificate_verified)
                .to_string(),
        ),
        property(
            "sk3w3r:quic_finished_verified",
            outcome
                .handshake()
                .is_some_and(crate::net::quic::QuicHandshakeSummary::finished_verified)
                .to_string(),
        ),
    ];
    if let Some(http3) = probe.http3() {
        properties.push(property("sk3w3r:h3_status", http3.status().to_string()));
        properties.push(property(
            "sk3w3r:h3_body_bytes",
            http3.body_bytes().to_string(),
        ));
        properties.push(property(
            "sk3w3r:h3_headers",
            http3.headers().len().to_string(),
        ));
        properties.push(property("sk3w3r:h3_complete", http3.complete().to_string()));
        properties.push(property(
            "sk3w3r:h3_server_settings",
            http3.server_settings().to_string(),
        ));
        if let Some(server) = http3.header("server") {
            properties.push(property("sk3w3r:h3_server", server.to_owned()));
        }
        if let Some(content_type) = http3.header("content-type") {
            properties.push(property("sk3w3r:h3_content_type", content_type.to_owned()));
        }
    }
    object(vec![
        ("type", string("cryptographic-asset")),
        ("bom-ref", string(format!("protocol:{target}"))),
        ("name", string(format!("QUIC endpoint {target}"))),
        (
            "cryptoProperties",
            object(vec![
                ("assetType", string("protocol")),
                (
                    "protocolProperties",
                    object(vec![
                        ("type", string("quic")),
                        ("version", string(versions)),
                    ]),
                ),
            ]),
        ),
        ("properties", array(properties)),
    ])
}

fn dtls_component(
    target: &Target,
    address: SocketAddr,
    outcome: &DtlsOutcome,
    trusted: Option<bool>,
) -> JsonValue {
    let alpn = outcome.alpn().unwrap_or("-");
    let certificate = outcome.certificates().first().map_or_else(
        || "-".to_owned(),
        |certificate| {
            format!(
                "cn={} key={} bits={}",
                certificate.subject_cn().unwrap_or("-"),
                certificate.spki_algorithm().unwrap_or("-"),
                certificate
                    .spki_key_bits()
                    .map_or_else(|| "-".to_owned(), |bits| bits.to_string())
            )
        },
    );
    object(vec![
        ("type", string("cryptographic-asset")),
        ("bom-ref", string(format!("protocol:{target}"))),
        ("name", string(format!("DTLS endpoint {target}"))),
        (
            "cryptoProperties",
            object(vec![
                ("assetType", string("protocol")),
                (
                    "protocolProperties",
                    object(vec![
                        ("type", string("dtls")),
                        ("version", string(format!("0x{:04x}", outcome.version()))),
                    ]),
                ),
            ]),
        ),
        (
            "properties",
            array(vec![
                property("sk3w3r:target", target.to_string()),
                property("sk3w3r:address", address.to_string()),
                property(
                    "sk3w3r:cipher_suite",
                    format!("0x{:04x}", outcome.cipher_suite()),
                ),
                property("sk3w3r:alpn", alpn.to_owned()),
                property(
                    "sk3w3r:cookie_challenged",
                    outcome.cookie_challenged().to_string(),
                ),
                property(
                    "sk3w3r:extended_master_secret",
                    outcome.extended_master_secret().to_string(),
                ),
                property(
                    "sk3w3r:finished_verified",
                    outcome.finished_verified().to_string(),
                ),
                property(
                    "sk3w3r:trusted",
                    trusted.map_or_else(|| "-".to_owned(), |value| value.to_string()),
                ),
                property("sk3w3r:certificate", certificate),
            ]),
        ),
    ])
}

fn ike_component(target: &Target, address: SocketAddr, outcome: &IkeOutcome) -> JsonValue {
    let proposals = outcome
        .proposals()
        .iter()
        .map(|proposal| format!("{}:{}", proposal.protocol(), proposal.algorithm_summary()))
        .collect::<Vec<_>>()
        .join(",");
    object(vec![
        ("type", string("cryptographic-asset")),
        ("bom-ref", string(format!("protocol:{target}"))),
        ("name", string(format!("IKEv2 endpoint {target}"))),
        (
            "cryptoProperties",
            object(vec![
                ("assetType", string("protocol")),
                (
                    "protocolProperties",
                    object(vec![
                        ("type", string("ikev2")),
                        (
                            "version",
                            string(format!(
                                "{}.{}",
                                outcome.major_version(),
                                outcome.minor_version()
                            )),
                        ),
                    ]),
                ),
            ]),
        ),
        (
            "properties",
            array(vec![
                property("sk3w3r:target", target.to_string()),
                property("sk3w3r:address", address.to_string()),
                property("sk3w3r:ike_exchange", outcome.exchange().to_string()),
                property(
                    "sk3w3r:ike_notify",
                    outcome
                        .notify()
                        .map_or_else(|| "-".to_owned(), |notify| notify.to_string()),
                ),
                property("sk3w3r:ike_proposals", proposals),
                property(
                    "sk3w3r:ike_child_proposals",
                    outcome
                        .child_proposals()
                        .iter()
                        .map(|proposal| {
                            format!("{}:{}", proposal.protocol(), proposal.algorithm_summary())
                        })
                        .collect::<Vec<_>>()
                        .join(","),
                ),
                property(
                    "sk3w3r:ike_auth_attempted",
                    outcome.auth_attempted().to_string(),
                ),
                property(
                    "sk3w3r:ike_authenticated",
                    outcome.authenticated().to_string(),
                ),
                property(
                    "sk3w3r:ike_auth_method",
                    outcome.auth_method_name().unwrap_or("-").to_owned(),
                ),
                property("sk3w3r:ike_responder_id", outcome.responder_id_display()),
                property(
                    "sk3w3r:ike_auth_notify",
                    outcome
                        .auth_notify()
                        .map_or_else(|| "-".to_owned(), |notify| notify.to_string()),
                ),
            ]),
        ),
    ])
}

fn service_component(
    target: &Target,
    address: SocketAddr,
    outcome: &crate::net::service::ServiceOutcome,
) -> JsonValue {
    object(vec![
        ("type", string("cryptographic-asset")),
        ("bom-ref", string(format!("service:{target}"))),
        (
            "name",
            string(format!("{} endpoint {target}", outcome.service())),
        ),
        (
            "cryptoProperties",
            object(vec![
                ("assetType", string("protocol")),
                (
                    "protocolProperties",
                    object(vec![
                        ("type", string(outcome.service())),
                        (
                            "version",
                            string(outcome.protocol().unwrap_or_else(|| "-".to_owned())),
                        ),
                    ]),
                ),
            ]),
        ),
        (
            "properties",
            array(vec![
                property("sk3w3r:target", target.to_string()),
                property("sk3w3r:address", address.to_string()),
                property("sk3w3r:transport", outcome.transport().as_str().to_owned()),
                property(
                    "sk3w3r:service_code",
                    outcome
                        .code()
                        .map_or_else(|| "-".to_owned(), |code| code.to_string()),
                ),
                property("sk3w3r:service_accepted", outcome.accepted().to_string()),
                property("sk3w3r:service_summary", outcome.summary()),
            ]),
        ),
    ])
}

fn ssh_component(target: &Target, address: SocketAddr, outcome: &SshOutcome) -> JsonValue {
    let kex = outcome.kex_algorithms().join(",");
    let host_keys = outcome.host_key_algorithms().join(",");
    let encryption = outcome.encryption_client_to_server().join(",");
    let mac = outcome.mac_client_to_server().join(",");
    let compression = outcome.compression_client_to_server().join(",");
    let pqc = if outcome.has_pqc_kex() {
        "true"
    } else {
        "false"
    };

    object(vec![
        ("type", string("cryptographic-asset")),
        ("bom-ref", string(format!("protocol:{target}"))),
        ("name", string(format!("SSH endpoint {target}"))),
        (
            "cryptoProperties",
            object(vec![
                ("assetType", string("protocol")),
                (
                    "protocolProperties",
                    object(vec![("type", string("ssh")), ("version", string("2.0"))]),
                ),
            ]),
        ),
        (
            "properties",
            array(vec![
                property("sk3w3r:target", target.to_string()),
                property("sk3w3r:address", address.to_string()),
                property("sk3w3r:banner", outcome.banner().to_owned()),
                property("sk3w3r:kex_algorithms", kex),
                property(
                    "sk3w3r:ssh_selected_kex",
                    outcome.kex_algorithm().unwrap_or("-").to_owned(),
                ),
                property("sk3w3r:host_key_algorithms", host_keys),
                property("sk3w3r:encryption_algorithms", encryption),
                property("sk3w3r:mac_algorithms", mac),
                property("sk3w3r:compression_algorithms", compression),
                property("sk3w3r:pqc_kex", pqc.to_owned()),
                property(
                    "sk3w3r:host_key",
                    outcome.host_key().map_or_else(
                        || "-".to_owned(),
                        |host_key| {
                            format!(
                                "{} {} bits {} signature={}",
                                host_key.algorithm(),
                                host_key.key_bits(),
                                host_key.fingerprint(),
                                host_key.signature_valid()
                            )
                        },
                    ),
                ),
            ]),
        ),
    ])
}

const fn array(items: Vec<JsonValue>) -> JsonValue {
    JsonValue::Array(items)
}

fn object(entries: Vec<(&str, JsonValue)>) -> JsonValue {
    JsonValue::Object(
        entries
            .into_iter()
            .map(|(key, value)| (key.to_owned(), value))
            .collect(),
    )
}

fn property(name: &str, value: String) -> JsonValue {
    object(vec![("name", string(name)), ("value", string(value))])
}

fn version_name(version: ProtocolVersion) -> String {
    match version.as_u16() {
        0x0304 => "TLS 1.3".to_owned(),
        0x0303 => "TLS 1.2".to_owned(),
        0x0302 => "TLS 1.1".to_owned(),
        0x0301 => "TLS 1.0".to_owned(),
        0x0300 => "SSL 3.0".to_owned(),
        other => format!("0x{other:04x}"),
    }
}

#[cfg(test)]
mod tests {
    #![allow(
        clippy::arithmetic_side_effects,
        clippy::float_arithmetic,
        clippy::panic,
        clippy::unwrap_used
    )]

    use super::{render, render_with_version};

    #[test]
    fn renders_empty_cbom() {
        let output = render(&[]);

        assert!(output.starts_with("{\"bomFormat\":\"CycloneDX\""));
        assert!(output.contains("\"specVersion\":\"1.6\""));
        assert!(output.contains("\"serialNumber\":\"urn:uuid:"));
        assert!(output.contains("\"components\":[]"));
        assert!(output.contains("\"name\":\"sk3w3r\""));
    }

    #[test]
    fn renders_cyclonedx_17() {
        let output = render_with_version(&[], "1.7");
        assert!(output.contains("\"specVersion\":\"1.7\""));
        let output = render_with_version(&[], "unknown");
        assert!(output.contains("\"specVersion\":\"1.6\""));
        assert_eq!(output, render_with_version(&[], "1.6"));
        assert!(output.contains("\"serialNumber\":\"urn:uuid:"));
    }
}
