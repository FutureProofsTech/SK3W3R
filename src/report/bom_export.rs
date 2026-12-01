//! Normalized `CycloneDX` CBOM export for merge round-trips.

use crate::imports::cyclonedx::{
    ImportedAlgorithm, ImportedBom, ImportedCertificate, ImportedComponent, ImportedProtocol,
    ImportedRelatedMaterial,
};
use crate::report::json::{JsonValue, render as render_json};

/// Renders a normalized imported BOM as SPDX 2.3 tag-value.
#[inline]
#[must_use]
pub fn render_spdx(bom: &ImportedBom) -> String {
    use std::fmt::Write as _;
    let mut output =
        String::from("SPDXVersion: SPDX-2.3\nDataLicense: CC0-1.0\nSPDXID: SPDXRef-DOCUMENT\n");
    let _ = writeln!(output, "DocumentName: sk3w3r-merge");
    let _ = writeln!(
        output,
        "DocumentNamespace: https://sk3w3r.invalid/spdx/{}",
        bom.components().len()
    );
    output.push_str("Creator: Tool: sk3w3r\n");
    for (index, component) in bom.components().iter().enumerate() {
        let _ = writeln!(output, "PackageName: {}", component.name());
        let reference = component
            .bom_ref()
            .filter(|value| !value.is_empty())
            .map_or_else(
                || format!("component-{index}"),
                |value| {
                    value
                        .chars()
                        .map(|character| {
                            if character.is_ascii_alphanumeric() || matches!(character, '.' | '-') {
                                character
                            } else {
                                '-'
                            }
                        })
                        .collect()
                },
            );
        let _ = writeln!(output, "SPDXID: SPDXRef-{reference}");
        output.push_str("PackageDownloadLocation: NOASSERTION\n");
        output.push_str("PackageLicenseConcluded: NOASSERTION\n");
        output.push_str("PackageLicenseDeclared: NOASSERTION\n");
    }
    output
}

/// Renders a normalized imported BOM as `CycloneDX` 1.7 JSON.
#[inline]
#[must_use]
pub fn render_bom(bom: &ImportedBom) -> String {
    let components = bom.components().iter().map(component_json).collect();
    render_json(&JsonValue::Object(vec![
        ("bomFormat".to_owned(), string("CycloneDX")),
        (
            "specVersion".to_owned(),
            string(if bom.spec_version() == "1.7" {
                "1.7"
            } else {
                "1.6"
            }),
        ),
        ("version".to_owned(), JsonValue::Number(1)),
        ("components".to_owned(), JsonValue::Array(components)),
    ]))
}

fn component_json(component: &ImportedComponent) -> JsonValue {
    let mut object = vec![
        (
            "type".to_owned(),
            string(component.component_type().unwrap_or("library")),
        ),
        ("name".to_owned(), string(component.name())),
    ];
    if let Some(reference) = component.bom_ref() {
        object.push(("bom-ref".to_owned(), string(reference)));
    }
    if let Some(crypto) = crypto_properties(component) {
        object.push(("cryptoProperties".to_owned(), crypto));
    }
    if !component.properties().is_empty() {
        object.push((
            "properties".to_owned(),
            JsonValue::Array(
                component
                    .properties()
                    .iter()
                    .map(|property| {
                        JsonValue::Object(vec![
                            ("name".to_owned(), string(property.name())),
                            ("value".to_owned(), string(property.value())),
                        ])
                    })
                    .collect(),
            ),
        ));
    }
    JsonValue::Object(object)
}

fn crypto_properties(component: &ImportedComponent) -> Option<JsonValue> {
    let mut properties = Vec::new();
    if let Some(asset_type) = component.asset_type() {
        properties.push(("assetType".to_owned(), string(asset_type)));
    }
    if let Some(oid) = component.oid() {
        properties.push(("oid".to_owned(), string(oid)));
    }
    if let Some(algorithm) = component.algorithm() {
        properties.push(("algorithmProperties".to_owned(), algorithm_json(algorithm)));
    }
    if let Some(protocol) = component.protocol() {
        properties.push(("protocolProperties".to_owned(), protocol_json(protocol)));
    }
    if let Some(certificate) = component.certificate() {
        properties.push((
            "certificateProperties".to_owned(),
            certificate_json(certificate),
        ));
    }
    if let Some(material) = component.related_material() {
        properties.push((
            "relatedCryptoMaterialProperties".to_owned(),
            material_json(material),
        ));
    }
    if properties.is_empty() {
        None
    } else {
        Some(JsonValue::Object(properties))
    }
}

fn algorithm_json(algorithm: &ImportedAlgorithm) -> JsonValue {
    let mut fields = Vec::new();
    for (name, value) in [
        ("primitive", algorithm.primitive()),
        ("parameterSetIdentifier", algorithm.parameter_set()),
        ("curve", algorithm.curve()),
        ("mode", algorithm.mode()),
        ("padding", algorithm.padding()),
    ] {
        if let Some(value) = value {
            fields.push((name.to_owned(), string(value)));
        }
    }
    if !algorithm.crypto_functions().is_empty() {
        fields.push((
            "cryptoFunctions".to_owned(),
            JsonValue::Array(
                algorithm
                    .crypto_functions()
                    .iter()
                    .map(|value| string(value))
                    .collect(),
            ),
        ));
    }
    if let Some(level) = algorithm.classical_security_level() {
        fields.push((
            "classicalSecurityLevel".to_owned(),
            JsonValue::Number(level),
        ));
    }
    if let Some(level) = algorithm.quantum_security_level() {
        fields.push((
            "nistQuantumSecurityLevel".to_owned(),
            JsonValue::Number(level),
        ));
    }
    JsonValue::Object(fields)
}

fn protocol_json(protocol: &ImportedProtocol) -> JsonValue {
    let mut fields = Vec::new();
    if let Some(kind) = protocol.protocol_type() {
        fields.push(("type".to_owned(), string(kind)));
    }
    if let Some(version) = protocol.version() {
        fields.push(("version".to_owned(), string(version)));
    }
    if !protocol.cipher_suites().is_empty() {
        fields.push((
            "cipherSuites".to_owned(),
            JsonValue::Array(
                protocol
                    .cipher_suites()
                    .iter()
                    .map(|value| JsonValue::Object(vec![("name".to_owned(), string(value))]))
                    .collect(),
            ),
        ));
    }
    JsonValue::Object(fields)
}

fn certificate_json(certificate: &ImportedCertificate) -> JsonValue {
    let mut fields = Vec::new();
    for (name, value) in [
        ("subjectName", certificate.subject()),
        ("issuerName", certificate.issuer()),
        ("certificateFormat", certificate.format()),
        ("certificateExtension", certificate.extension()),
        ("signatureAlgorithmRef", certificate.signature_algorithm()),
        ("subjectPublicKeyRef", certificate.subject_public_key()),
    ] {
        if let Some(value) = value {
            fields.push((name.to_owned(), string(value)));
        }
    }
    JsonValue::Object(fields)
}

fn material_json(material: &ImportedRelatedMaterial) -> JsonValue {
    let mut fields = Vec::new();
    for (name, value) in [
        ("type", material.material_type()),
        ("id", material.id()),
        ("algorithmRef", material.algorithm_reference()),
    ] {
        if let Some(value) = value {
            fields.push((name.to_owned(), string(value)));
        }
    }
    if let Some(size) = material.size() {
        fields.push(("size".to_owned(), JsonValue::Number(size)));
    }
    JsonValue::Object(fields)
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

    use super::render_bom;
    use crate::imports::cyclonedx::parse_bom;

    #[test]
    fn exports_reimportable_cyclonedx() {
        let bom = parse_bom(
            br#"{"bomFormat":"CycloneDX","specVersion":"1.7","components":[
              {"type":"cryptographic-asset","bom-ref":"a","name":"AES",
               "cryptoProperties":{"assetType":"algorithm","algorithmProperties":{"primitive":"ae","mode":"gcm"}}}]}"#,
        )
        .expect("bom");
        let exported = render_bom(&bom);
        let reparsed = parse_bom(exported.as_bytes()).expect("reimport");
        assert_eq!(reparsed.components().len(), 1);
        assert_eq!(reparsed.components()[0].name(), "AES");
        assert_eq!(
            reparsed.components()[0]
                .algorithm()
                .and_then(|algorithm| algorithm.mode()),
            Some("gcm")
        );
    }
}
