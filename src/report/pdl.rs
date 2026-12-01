//! PDL probe reports.

use std::fmt::Write as _;

use crate::pdl::{PdlDescriptor, PdlProbeResult, PdlSecurity};
use crate::report::json::{JsonValue, render as render_json};
use crate::sanitize::strip_terminal_controls;

/// One PDL descriptor and its probe results.
#[derive(Debug)]
#[non_exhaustive]
pub struct PdlReport {
    descriptor: PdlDescriptor,
    results: Vec<PdlProbeResult>,
}

impl PdlReport {
    /// Creates a PDL report.
    #[inline]
    #[must_use]
    pub const fn new(descriptor: PdlDescriptor, results: Vec<PdlProbeResult>) -> Self {
        Self {
            descriptor,
            results,
        }
    }

    /// Returns the descriptor.
    #[inline]
    #[must_use]
    pub const fn descriptor(&self) -> &PdlDescriptor {
        &self.descriptor
    }

    /// Returns probe results.
    #[inline]
    #[must_use]
    pub fn results(&self) -> &[PdlProbeResult] {
        &self.results
    }
}

/// Renders PDL results as terminal text.
#[inline]
#[allow(clippy::too_many_lines)] // Descriptor and result text composition.
#[must_use]
pub fn render_text(report: &PdlReport) -> String {
    let mut output = format!(
        "pdl id={} name={} transport={} security={} state={} targets={} framing={} tlv={} algorithms={}\n",
        clean(report.descriptor().id()),
        clean(report.descriptor().name()),
        report.descriptor().transport().as_str(),
        report.descriptor().security().map_or_else(
            || "-".to_owned(),
            |security| match security {
                PdlSecurity::Tls => "tls".to_owned(),
                PdlSecurity::StartTls(protocol) => format!("starttls:{}", protocol.as_str()),
            }
        ),
        clean(report.descriptor().initial_state().unwrap_or("-")),
        report.results().len(),
        report.descriptor().framing().map_or_else(
            || "-".to_owned(),
            |framing| format!(
                "length-prefix:{}:{}",
                framing.length_bytes(),
                if framing.big_endian() {
                    "big"
                } else {
                    "little"
                }
            )
        ),
        report.descriptor().tlv().map_or_else(
            || "-".to_owned(),
            |tlv| format!(
                "{}:{}:{}",
                tlv.tag_bytes(),
                tlv.length_bytes(),
                if tlv.big_endian() { "big" } else { "little" }
            )
        ),
        report.descriptor().algorithms().len()
    );
    for algorithm in report.descriptor().algorithms() {
        let _ = writeln!(
            output,
            "  algorithm id={} family={} status={}",
            clean(algorithm.id()),
            clean(algorithm.family()),
            algorithm.status().as_str()
        );
    }
    for result in report.results() {
        let target = clean(&result.target().to_string());
        let _ = writeln!(
            output,
            "  target={target} address={} steps={} bytes={} fields={} mapped={} tlv={} certs={} findings={}",
            result.address(),
            result.steps(),
            result.response_bytes(),
            result.fields().len(),
            result.mapped_fields().len(),
            result.tlv_fields().len(),
            result.certificates().len(),
            result.findings().len()
        );
        for field in result.fields() {
            let _ = writeln!(
                output,
                "    {}={} ({})",
                clean(field.name()),
                clean(field.value()),
                field.kind().as_str()
            );
        }
        for field in result.mapped_fields() {
            let _ = writeln!(
                output,
                "    mapped {}={} ({})",
                clean(field.name()),
                clean(field.value()),
                field.kind().as_str()
            );
        }
        for field in result.tlv_fields() {
            let _ = writeln!(
                output,
                "    tlv tag=0x{:x} length={} value={}",
                field.tag(),
                field.length(),
                clean(field.value())
            );
        }
        for certificate in result.certificates() {
            let _ = writeln!(
                output,
                "    cert cn={} issuer={} der_len={} not_after={} key={} bits={}",
                clean(certificate.subject_cn().unwrap_or("-")),
                clean(certificate.issuer_cn().unwrap_or("-")),
                certificate.der_len(),
                clean(certificate.not_after().unwrap_or("-")),
                clean(certificate.spki_algorithm().unwrap_or("-")),
                certificate
                    .spki_key_bits()
                    .map_or_else(|| "-".to_owned(), |bits| bits.to_string())
            );
        }
        for finding in result.findings() {
            let _ = writeln!(
                output,
                "    [{}] {}: {}",
                finding.severity().as_str(),
                clean(finding.code()),
                clean(finding.detail())
            );
        }
    }
    output
}

/// Renders PDL results as JSON.
#[inline]
#[allow(clippy::too_many_lines)] // Descriptor/result JSON composition.
#[must_use]
pub fn render_json_report(report: &PdlReport) -> String {
    let descriptor = report.descriptor();
    let results = report
        .results()
        .iter()
        .map(|result| {
            let fields = result
                .fields()
                .iter()
                .map(|field| {
                    JsonValue::Object(vec![
                        ("name".to_owned(), string(field.name())),
                        ("kind".to_owned(), string(field.kind().as_str())),
                        ("value".to_owned(), string(field.value())),
                    ])
                })
                .collect();
            let findings = result
                .findings()
                .iter()
                .map(|finding| {
                    JsonValue::Object(vec![
                        ("code".to_owned(), string(finding.code())),
                        ("title".to_owned(), string(finding.title())),
                        ("severity".to_owned(), string(finding.severity().as_str())),
                        ("detail".to_owned(), string(finding.detail())),
                    ])
                })
                .collect();
            JsonValue::Object(vec![
                ("target".to_owned(), string(&result.target().to_string())),
                ("address".to_owned(), string(&result.address().to_string())),
                (
                    "steps".to_owned(),
                    JsonValue::Number(u64::try_from(result.steps()).unwrap_or(u64::MAX)),
                ),
                (
                    "response_bytes".to_owned(),
                    JsonValue::Number(u64::try_from(result.response_bytes()).unwrap_or(u64::MAX)),
                ),
                ("fields".to_owned(), JsonValue::Array(fields)),
                (
                    "mapped_fields".to_owned(),
                    JsonValue::Array(result.mapped_fields().iter().map(field_json).collect()),
                ),
                (
                    "tlv_fields".to_owned(),
                    JsonValue::Array(
                        result
                            .tlv_fields()
                            .iter()
                            .map(|field| {
                                JsonValue::Object(vec![
                                    ("tag".to_owned(), JsonValue::Number(u64::from(field.tag()))),
                                    (
                                        "length".to_owned(),
                                        JsonValue::Number(
                                            u64::try_from(field.length()).unwrap_or(u64::MAX),
                                        ),
                                    ),
                                    ("value".to_owned(), string(field.value())),
                                ])
                            })
                            .collect(),
                    ),
                ),
                (
                    "certificates".to_owned(),
                    JsonValue::Array(
                        result
                            .certificates()
                            .iter()
                            .map(|certificate| {
                                JsonValue::Object(vec![
                                    (
                                        "der_len".to_owned(),
                                        JsonValue::Number(
                                            u64::try_from(certificate.der_len())
                                                .unwrap_or(u64::MAX),
                                        ),
                                    ),
                                    (
                                        "subject_cn".to_owned(),
                                        optional_string(certificate.subject_cn()),
                                    ),
                                    (
                                        "issuer_cn".to_owned(),
                                        optional_string(certificate.issuer_cn()),
                                    ),
                                    (
                                        "not_before".to_owned(),
                                        optional_string(certificate.not_before()),
                                    ),
                                    (
                                        "not_after".to_owned(),
                                        optional_string(certificate.not_after()),
                                    ),
                                    (
                                        "public_key_algorithm".to_owned(),
                                        optional_string(certificate.spki_algorithm()),
                                    ),
                                    (
                                        "public_key_bits".to_owned(),
                                        certificate.spki_key_bits().map_or(
                                            JsonValue::Null,
                                            |bits| {
                                                JsonValue::Number(
                                                    u64::try_from(bits).unwrap_or(u64::MAX),
                                                )
                                            },
                                        ),
                                    ),
                                    (
                                        "signature_algorithm".to_owned(),
                                        optional_string(certificate.signature_algorithm()),
                                    ),
                                ])
                            })
                            .collect(),
                    ),
                ),
                ("findings".to_owned(), JsonValue::Array(findings)),
            ])
        })
        .collect();

    render_json(&JsonValue::Object(vec![
        ("id".to_owned(), string(descriptor.id())),
        ("name".to_owned(), string(descriptor.name())),
        (
            "transport".to_owned(),
            string(descriptor.transport().as_str()),
        ),
        (
            "security".to_owned(),
            descriptor
                .security()
                .map_or(JsonValue::Null, |security| match security {
                    PdlSecurity::Tls => string("tls"),
                    PdlSecurity::StartTls(protocol) => JsonValue::Object(vec![
                        ("type".to_owned(), string("starttls")),
                        ("protocol".to_owned(), string(protocol.as_str())),
                    ]),
                }),
        ),
        (
            "framing".to_owned(),
            descriptor.framing().map_or(JsonValue::Null, |framing| {
                JsonValue::Object(vec![
                    ("type".to_owned(), string("length-prefix")),
                    (
                        "length_bytes".to_owned(),
                        JsonValue::Number(
                            u64::try_from(framing.length_bytes()).unwrap_or(u64::MAX),
                        ),
                    ),
                    (
                        "endian".to_owned(),
                        string(if framing.big_endian() {
                            "big"
                        } else {
                            "little"
                        }),
                    ),
                    (
                        "includes_length".to_owned(),
                        JsonValue::Bool(framing.includes_length()),
                    ),
                    (
                        "max_frame_bytes".to_owned(),
                        JsonValue::Number(
                            u64::try_from(framing.max_frame_bytes()).unwrap_or(u64::MAX),
                        ),
                    ),
                ])
            }),
        ),
        (
            "tlv".to_owned(),
            descriptor.tlv().map_or(JsonValue::Null, |tlv| {
                JsonValue::Object(vec![
                    (
                        "tag_bytes".to_owned(),
                        JsonValue::Number(u64::try_from(tlv.tag_bytes()).unwrap_or(u64::MAX)),
                    ),
                    (
                        "length_bytes".to_owned(),
                        JsonValue::Number(u64::try_from(tlv.length_bytes()).unwrap_or(u64::MAX)),
                    ),
                    (
                        "endian".to_owned(),
                        string(if tlv.big_endian() { "big" } else { "little" }),
                    ),
                    (
                        "includes_length".to_owned(),
                        JsonValue::Bool(tlv.includes_length()),
                    ),
                    (
                        "max_fields".to_owned(),
                        JsonValue::Number(u64::try_from(tlv.max_fields()).unwrap_or(u64::MAX)),
                    ),
                    (
                        "max_value_bytes".to_owned(),
                        JsonValue::Number(u64::try_from(tlv.max_value_bytes()).unwrap_or(u64::MAX)),
                    ),
                ])
            }),
        ),
        (
            "algorithms".to_owned(),
            JsonValue::Array(
                descriptor
                    .algorithms()
                    .iter()
                    .map(|algorithm| {
                        JsonValue::Object(vec![
                            ("id".to_owned(), string(algorithm.id())),
                            ("name".to_owned(), string(algorithm.name())),
                            ("family".to_owned(), string(algorithm.family())),
                            ("status".to_owned(), string(algorithm.status().as_str())),
                            ("note".to_owned(), string(algorithm.note())),
                        ])
                    })
                    .collect(),
            ),
        ),
        (
            "certificates".to_owned(),
            JsonValue::Bool(descriptor.certificates()),
        ),
        (
            "field_maps".to_owned(),
            JsonValue::Array(
                descriptor
                    .field_maps()
                    .iter()
                    .map(|map| {
                        JsonValue::Object(vec![
                            ("name".to_owned(), string(map.name())),
                            (
                                "offset".to_owned(),
                                JsonValue::Number(u64::try_from(map.offset()).unwrap_or(u64::MAX)),
                            ),
                            (
                                "length".to_owned(),
                                JsonValue::Number(u64::try_from(map.length()).unwrap_or(u64::MAX)),
                            ),
                            ("kind".to_owned(), string(map.kind().as_str())),
                        ])
                    })
                    .collect(),
            ),
        ),
        (
            "description".to_owned(),
            string(descriptor.description().unwrap_or("-")),
        ),
        (
            "initial_state".to_owned(),
            descriptor.initial_state().map_or(JsonValue::Null, string),
        ),
        (
            "max_transitions".to_owned(),
            JsonValue::Number(u64::try_from(descriptor.max_transitions()).unwrap_or(u64::MAX)),
        ),
        (
            "default_port".to_owned(),
            descriptor
                .default_port()
                .map_or(JsonValue::Null, |port| JsonValue::Number(u64::from(port))),
        ),
        ("results".to_owned(), JsonValue::Array(results)),
    ]))
}

fn optional_string(value: Option<&str>) -> JsonValue {
    value.map_or(JsonValue::Null, string)
}

fn field_json(field: &crate::pdl::PdlField) -> JsonValue {
    JsonValue::Object(vec![
        ("name".to_owned(), string(field.name())),
        ("kind".to_owned(), string(field.kind().as_str())),
        ("value".to_owned(), string(field.value())),
    ])
}

fn clean(value: &str) -> String {
    strip_terminal_controls(value)
}

fn string(value: &str) -> JsonValue {
    JsonValue::String(value.to_owned())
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

    use super::{PdlReport, render_json_report, render_text};
    use crate::pdl::PdlDescriptor;

    #[test]
    fn renders_empty_results() {
        let descriptor =
            PdlDescriptor::parse(br#"{"id":"demo","name":"Demo","steps":[{"send":{"text":"x"}}]}"#)
                .expect("descriptor");
        let report = PdlReport::new(descriptor, Vec::new());
        let text = render_text(&report);
        assert!(
            text.starts_with("pdl id=demo name=Demo transport=tcp security=- state=- targets=0")
        );
        let json = render_json_report(&report);
        assert!(json.starts_with("{\"id\":\"demo\""));
        assert!(json.contains("\"results\":[]"));
    }
}
