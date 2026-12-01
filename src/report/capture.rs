//! Offline capture-report rendering.

use std::fmt::Write as _;
use std::path::{Path, PathBuf};

use crate::capture::{CaptureAnalysis, CapturedDnsMessage, CapturedTlsSession};
use crate::probe::CertificateSummary;
use crate::report::json::{JsonValue, render as render_json};
use crate::sanitize::strip_terminal_controls;

/// One capture file and its extracted evidence.
#[derive(Debug)]
#[non_exhaustive]
pub struct CaptureFileResult {
    path: PathBuf,
    analysis: CaptureAnalysis,
}

impl CaptureFileResult {
    /// Creates a capture result.
    #[inline]
    #[must_use]
    pub const fn new(path: PathBuf, analysis: CaptureAnalysis) -> Self {
        Self { path, analysis }
    }

    /// Returns the source path.
    #[inline]
    #[must_use]
    pub fn path(&self) -> &Path {
        &self.path
    }

    /// Returns the capture analysis.
    #[inline]
    #[must_use]
    pub const fn analysis(&self) -> &CaptureAnalysis {
        &self.analysis
    }
}

/// Renders capture results as terminal text.
#[inline]
#[must_use]
pub fn render_text(results: &[CaptureFileResult]) -> String {
    let mut output = String::new();
    for result in results {
        let path = clean(&result.path.display().to_string());
        let analysis = result.analysis();
        let _ = writeln!(
            output,
            "{path} format={} packets={} decoded={} malformed={} truncated={} skipped={} limit={} tls={} dns={} ssh={}",
            analysis.format().as_str(),
            analysis.packets(),
            analysis.decoded_packets(),
            analysis.malformed_packets(),
            analysis.truncated_packets(),
            analysis.skipped_packets(),
            if analysis.limit_reached() {
                "yes"
            } else {
                "no"
            },
            analysis.sessions().len(),
            analysis.dns().len(),
            analysis.ssh().len()
        );
        for session in analysis.sessions() {
            let sni = session.sni().map_or_else(|| "-".to_owned(), clean);
            let version = session.version().map_or_else(
                || "-".to_owned(),
                |version| version_name(version).to_owned(),
            );
            let record = session
                .record_version()
                .map_or_else(|| "-".to_owned(), |version| format!("0x{version:04x}"));
            let cipher = session
                .cipher_suite()
                .map_or_else(|| "-".to_owned(), |cipher| format!("0x{cipher:04x}"));
            let _ = writeln!(
                output,
                "  tls client={} server={} sni={sni} version={version} record={record} cipher={cipher} certs={} encrypted={} certerror={} parse_error={} trust={}",
                clean(session.client()),
                clean(session.server()),
                session.certificates().len(),
                if session.certificates_encrypted() {
                    "yes"
                } else {
                    "no"
                },
                if session.certificate_error() {
                    "yes"
                } else {
                    "no"
                },
                if session.parse_error() { "yes" } else { "no" },
                session
                    .trusted()
                    .map_or("-", |trusted| if trusted { "yes" } else { "no" })
            );
            for finding in session.risk().findings() {
                let _ = writeln!(
                    output,
                    "    [{}] {}: {}",
                    finding.severity().as_str(),
                    finding.code(),
                    clean(finding.detail())
                );
            }
        }
        for message in analysis.dns() {
            let _ = writeln!(
                output,
                "  dns {} client={} server={} qname={} qtype={} response={} rcode={} ad={} dnssec={}",
                message.transport(),
                clean(message.client()),
                clean(message.server()),
                clean(message.qname()),
                message.qtype(),
                message.response(),
                message.rcode(),
                message.authenticated_data(),
                message.dnssec_records()
            );
        }
        for banner in analysis.ssh() {
            let _ = writeln!(
                output,
                "  ssh source={} destination={} banner={}",
                clean(banner.source()),
                clean(banner.destination()),
                clean(banner.banner())
            );
        }
    }
    output
}

/// Renders capture results as JSON.
#[inline]
#[must_use]
pub fn render_json_report(results: &[CaptureFileResult]) -> String {
    let entries = results
        .iter()
        .map(|result| {
            let analysis = result.analysis();
            JsonValue::Object(vec![
                (
                    "path".to_owned(),
                    string(&result.path.display().to_string()),
                ),
                ("format".to_owned(), string(analysis.format().as_str())),
                ("packets".to_owned(), number(analysis.packets())),
                (
                    "decoded_packets".to_owned(),
                    number(analysis.decoded_packets()),
                ),
                (
                    "malformed_packets".to_owned(),
                    number(analysis.malformed_packets()),
                ),
                (
                    "truncated_packets".to_owned(),
                    number(analysis.truncated_packets()),
                ),
                (
                    "skipped_packets".to_owned(),
                    number(analysis.skipped_packets()),
                ),
                (
                    "limit_reached".to_owned(),
                    JsonValue::Bool(analysis.limit_reached()),
                ),
                (
                    "tls".to_owned(),
                    JsonValue::Array(analysis.sessions().iter().map(tls_json).collect()),
                ),
                (
                    "dns".to_owned(),
                    JsonValue::Array(analysis.dns().iter().map(dns_json).collect()),
                ),
                (
                    "ssh".to_owned(),
                    JsonValue::Array(
                        analysis
                            .ssh()
                            .iter()
                            .map(|banner| {
                                object(vec![
                                    ("source", string(banner.source())),
                                    ("destination", string(banner.destination())),
                                    ("banner", string(banner.banner())),
                                ])
                            })
                            .collect(),
                    ),
                ),
            ])
        })
        .collect();

    render_json(&JsonValue::Array(entries))
}

fn tls_json(session: &CapturedTlsSession) -> JsonValue {
    let certificates = session
        .certificates()
        .iter()
        .map(certificate_json)
        .collect();
    let findings = session
        .risk()
        .findings()
        .iter()
        .map(|finding| {
            object(vec![
                ("code", string(finding.code())),
                ("severity", string(finding.severity().as_str())),
                ("title", string(finding.title())),
                ("detail", string(finding.detail())),
            ])
        })
        .collect();
    object(vec![
        ("client", string(session.client())),
        ("server", string(session.server())),
        (
            "sni",
            JsonValue::String(session.sni().unwrap_or("-").to_owned()),
        ),
        (
            "version",
            JsonValue::String(session.version().map_or_else(
                || "-".to_owned(),
                |version| version_name(version).to_owned(),
            )),
        ),
        (
            "version_id",
            JsonValue::String(
                session
                    .version()
                    .map_or_else(|| "-".to_owned(), |version| format!("0x{version:04x}")),
            ),
        ),
        (
            "record_version",
            JsonValue::String(
                session
                    .record_version()
                    .map_or_else(|| "-".to_owned(), |version| format!("0x{version:04x}")),
            ),
        ),
        (
            "cipher_suite",
            JsonValue::String(
                session
                    .cipher_suite()
                    .map_or_else(|| "-".to_owned(), |cipher| format!("0x{cipher:04x}")),
            ),
        ),
        ("hello_retry", JsonValue::Bool(session.hello_retry())),
        (
            "certificates_encrypted",
            JsonValue::Bool(session.certificates_encrypted()),
        ),
        (
            "certificate_error",
            JsonValue::Bool(session.certificate_error()),
        ),
        ("parse_error", JsonValue::Bool(session.parse_error())),
        (
            "trusted",
            JsonValue::String(
                session
                    .trusted()
                    .map_or("-", |trusted| if trusted { "yes" } else { "no" })
                    .to_owned(),
            ),
        ),
        ("certificates", JsonValue::Array(certificates)),
        ("findings", JsonValue::Array(findings)),
    ])
}

fn certificate_json(certificate: &CertificateSummary) -> JsonValue {
    object(vec![
        (
            "subject_cn",
            string(certificate.subject_cn().unwrap_or("-")),
        ),
        ("issuer_cn", string(certificate.issuer_cn().unwrap_or("-"))),
        (
            "key_algorithm",
            string(certificate.spki_algorithm().unwrap_or("-")),
        ),
        (
            "key_bits",
            number(
                certificate
                    .spki_key_bits()
                    .map_or(0, |bits| u64::try_from(bits).unwrap_or(0)),
            ),
        ),
        (
            "signature_algorithm",
            string(certificate.signature_algorithm().unwrap_or("-")),
        ),
        (
            "signature_valid",
            string(&format!("{:?}", certificate.signature_valid())),
        ),
        (
            "not_before",
            string(certificate.not_before_raw().unwrap_or("-")),
        ),
        (
            "not_after",
            string(certificate.not_after_raw().unwrap_or("-")),
        ),
        (
            "sct_count",
            number(u64::try_from(certificate.sct_count()).unwrap_or(0)),
        ),
        (
            "der_len",
            number(u64::try_from(certificate.der_len()).unwrap_or(0)),
        ),
        ("san_dns", string(&certificate.san_dns().join(","))),
    ])
}

fn dns_json(message: &CapturedDnsMessage) -> JsonValue {
    object(vec![
        ("transport", string(message.transport())),
        ("client", string(message.client())),
        ("server", string(message.server())),
        ("qname", string(message.qname())),
        ("qtype", number(u64::from(message.qtype()))),
        ("response", JsonValue::Bool(message.response())),
        ("rcode", number(u64::from(message.rcode()))),
        ("authoritative", JsonValue::Bool(message.authoritative())),
        (
            "authenticated_data",
            JsonValue::Bool(message.authenticated_data()),
        ),
        ("dnssec_records", JsonValue::Bool(message.dnssec_records())),
    ])
}

fn clean(value: &str) -> String {
    strip_terminal_controls(value)
}

fn string(value: &str) -> JsonValue {
    JsonValue::String(value.to_owned())
}

const fn number(value: u64) -> JsonValue {
    JsonValue::Number(value)
}

fn object(entries: Vec<(&str, JsonValue)>) -> JsonValue {
    JsonValue::Object(
        entries
            .into_iter()
            .map(|(key, value)| (key.to_owned(), value))
            .collect(),
    )
}

const fn version_name(version: u16) -> &'static str {
    match version {
        0x0300 => "SSL 3.0",
        0x0301 => "TLS 1.0",
        0x0302 => "TLS 1.1",
        0x0303 => "TLS 1.2",
        0x0304 => "TLS 1.3",
        _ => "unknown",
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

    use super::{CaptureFileResult, render_json_report, render_text, version_name};
    use crate::capture::analyze_capture;
    use crate::risk::RiskPolicy;

    #[test]
    fn names_known_versions() {
        assert_eq!(version_name(0x0303), "TLS 1.2");
        assert_eq!(version_name(0x0304), "TLS 1.3");
        assert_eq!(version_name(0x1234), "unknown");
    }

    #[test]
    fn renders_empty_captures() {
        let data = minimal_pcap(&[]);
        let analysis = analyze_capture(&data, RiskPolicy::default(), 2026, None, &[]).unwrap();
        let results = vec![CaptureFileResult::new("empty.pcap".into(), analysis)];
        let text = render_text(&results);
        assert!(text.starts_with("empty.pcap format=pcap packets=0"));
        let json = render_json_report(&results);
        assert!(json.starts_with("[{\"path\":\"empty.pcap\""));
        assert!(json.contains("\"tls\":[]"));
        assert!(json.contains("\"limit_reached\":false"));
    }

    fn minimal_pcap(packet: &[u8]) -> Vec<u8> {
        let mut data = Vec::new();
        data.extend_from_slice(&0xa1b2_c3d4_u32.to_be_bytes());
        data.extend_from_slice(&2_u16.to_be_bytes());
        data.extend_from_slice(&4_u16.to_be_bytes());
        data.extend_from_slice(&0_i32.to_be_bytes());
        data.extend_from_slice(&0_u32.to_be_bytes());
        data.extend_from_slice(&65_535_u32.to_be_bytes());
        data.extend_from_slice(&1_u32.to_be_bytes());
        if !packet.is_empty() {
            data.extend_from_slice(&0_u32.to_be_bytes());
            data.extend_from_slice(&0_u32.to_be_bytes());
            data.extend_from_slice(&u32::try_from(packet.len()).unwrap().to_be_bytes());
            data.extend_from_slice(&u32::try_from(packet.len()).unwrap().to_be_bytes());
            data.extend_from_slice(packet);
        }
        data
    }
}
