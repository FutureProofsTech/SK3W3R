//! Imported CBOM/SBOM reporting.

use std::fmt::Write as _;
use std::path::{Path, PathBuf};

use crate::imports::cyclonedx::{ImportedBom, ImportedComponent};
use crate::report::json::{JsonValue, render as render_json};
use crate::sanitize::strip_terminal_controls;

/// One imported BOM and its source path.
#[derive(Debug)]
#[non_exhaustive]
pub struct BomFileResult {
    path: PathBuf,
    bom: ImportedBom,
}

impl BomFileResult {
    /// Creates an imported-BOM result.
    #[inline]
    #[must_use]
    pub const fn new(path: PathBuf, bom: ImportedBom) -> Self {
        Self { path, bom }
    }

    /// Returns the source path.
    #[inline]
    #[must_use]
    pub fn path(&self) -> &Path {
        &self.path
    }

    /// Returns the imported BOM.
    #[inline]
    #[must_use]
    pub const fn bom(&self) -> &ImportedBom {
        &self.bom
    }
}

/// Renders imported BOMs as terminal text.
#[inline]
#[must_use]
pub fn render_text(results: &[BomFileResult]) -> String {
    let mut output = String::new();
    for result in results {
        let path = clean(&result.path.display().to_string());
        let bom = result.bom();
        let algorithms = join_counts(&bom.algorithm_counts());
        let protocols = join_counts(&bom.protocol_counts());
        let _ = writeln!(
            output,
            "{path} spec={} serial={} version={} components={} crypto={} algorithms={} protocols={} warnings={}",
            clean(bom.spec_version()),
            bom.serial_number().map_or_else(|| "-".to_owned(), clean),
            bom.version()
                .map_or_else(|| "-".to_owned(), |version| version.to_string()),
            bom.components().len(),
            bom.crypto_asset_count(),
            if algorithms.is_empty() {
                "-"
            } else {
                &algorithms
            },
            if protocols.is_empty() {
                "-"
            } else {
                &protocols
            },
            bom.warnings().len()
        );
        for warning in bom.warnings() {
            let _ = writeln!(output, "  warning: {}", clean(warning));
        }
        for component in bom.components() {
            let _ = writeln!(output, "  {}", component_text(component));
        }
    }
    output
}

/// Renders imported BOMs as JSON.
#[inline]
#[must_use]
pub fn render_json_report(results: &[BomFileResult]) -> String {
    let entries = results
        .iter()
        .map(|result| {
            let bom = result.bom();
            JsonValue::Object(vec![
                (
                    "path".to_owned(),
                    string(&result.path.display().to_string()),
                ),
                ("spec_version".to_owned(), string(bom.spec_version())),
                (
                    "serial_number".to_owned(),
                    string(bom.serial_number().unwrap_or("-")),
                ),
                (
                    "version".to_owned(),
                    bom.version().map_or(JsonValue::Null, JsonValue::Number),
                ),
                (
                    "components".to_owned(),
                    JsonValue::Array(bom.components().iter().map(component_json).collect()),
                ),
                (
                    "algorithm_counts".to_owned(),
                    counts_json(&bom.algorithm_counts()),
                ),
                (
                    "protocol_counts".to_owned(),
                    counts_json(&bom.protocol_counts()),
                ),
                (
                    "warnings".to_owned(),
                    JsonValue::Array(
                        bom.warnings()
                            .iter()
                            .map(|warning| string(warning))
                            .collect(),
                    ),
                ),
            ])
        })
        .collect();

    render_json(&JsonValue::Array(entries))
}

fn component_text(component: &ImportedComponent) -> String {
    let mut output = format!(
        "component ref={} type={} name={} asset={}",
        clean(component.bom_ref().unwrap_or("-")),
        clean(component.component_type().unwrap_or("-")),
        clean(component.name()),
        clean(component.asset_type().unwrap_or("-"))
    );
    if let Some(algorithm) = component.algorithm() {
        let _ = write!(
            output,
            " primitive={} parameter_set={} curve={} mode={} padding={} classical={} quantum={} functions={}",
            clean(algorithm.primitive().unwrap_or("-")),
            clean(algorithm.parameter_set().unwrap_or("-")),
            clean(algorithm.curve().unwrap_or("-")),
            clean(algorithm.mode().unwrap_or("-")),
            clean(algorithm.padding().unwrap_or("-")),
            algorithm
                .classical_security_level()
                .map_or_else(|| "-".to_owned(), |level| level.to_string()),
            algorithm
                .quantum_security_level()
                .map_or_else(|| "-".to_owned(), |level| level.to_string()),
            clean(&algorithm.crypto_functions().join(","))
        );
    }
    if let Some(protocol) = component.protocol() {
        let _ = write!(
            output,
            " protocol_type={} protocol_version={} cipher_suites={}",
            clean(protocol.protocol_type().unwrap_or("-")),
            clean(protocol.version().unwrap_or("-")),
            clean(&protocol.cipher_suites().join(","))
        );
    }
    if let Some(certificate) = component.certificate() {
        let _ = write!(
            output,
            " subject={} issuer={} format={} extension={} sig_alg={} spki={}",
            clean(certificate.subject().unwrap_or("-")),
            clean(certificate.issuer().unwrap_or("-")),
            clean(certificate.format().unwrap_or("-")),
            clean(certificate.extension().unwrap_or("-")),
            clean(certificate.signature_algorithm().unwrap_or("-")),
            clean(certificate.subject_public_key().unwrap_or("-"))
        );
    }
    if let Some(material) = component.related_material() {
        let _ = write!(
            output,
            " material_type={} material_id={} material_size={} algorithm_ref={}",
            clean(material.material_type().unwrap_or("-")),
            clean(material.id().unwrap_or("-")),
            material
                .size()
                .map_or_else(|| "-".to_owned(), |size| size.to_string()),
            clean(material.algorithm_reference().unwrap_or("-"))
        );
    }
    if let Some(oid) = component.oid() {
        let _ = write!(output, " oid={}", clean(oid));
    }
    if !component.properties().is_empty() {
        let _ = write!(output, " properties={}", component.properties().len());
    }
    output
}

#[allow(clippy::too_many_lines)] // One complete component projection.
fn component_json(component: &ImportedComponent) -> JsonValue {
    let mut entries = vec![
        (
            "bom_ref".to_owned(),
            string(component.bom_ref().unwrap_or("-")),
        ),
        (
            "component_type".to_owned(),
            string(component.component_type().unwrap_or("-")),
        ),
        ("name".to_owned(), string(component.name())),
        (
            "asset_type".to_owned(),
            string(component.asset_type().unwrap_or("-")),
        ),
        ("oid".to_owned(), string(component.oid().unwrap_or("-"))),
    ];
    if let Some(algorithm) = component.algorithm() {
        entries.push((
            "algorithm".to_owned(),
            JsonValue::Object(vec![
                (
                    "primitive".to_owned(),
                    string(algorithm.primitive().unwrap_or("-")),
                ),
                (
                    "parameter_set".to_owned(),
                    string(algorithm.parameter_set().unwrap_or("-")),
                ),
                ("curve".to_owned(), string(algorithm.curve().unwrap_or("-"))),
                ("mode".to_owned(), string(algorithm.mode().unwrap_or("-"))),
                (
                    "padding".to_owned(),
                    string(algorithm.padding().unwrap_or("-")),
                ),
                (
                    "crypto_functions".to_owned(),
                    JsonValue::Array(
                        algorithm
                            .crypto_functions()
                            .iter()
                            .map(|function| string(function))
                            .collect(),
                    ),
                ),
                (
                    "classical_security_level".to_owned(),
                    algorithm
                        .classical_security_level()
                        .map_or(JsonValue::Null, JsonValue::Number),
                ),
                (
                    "quantum_security_level".to_owned(),
                    algorithm
                        .quantum_security_level()
                        .map_or(JsonValue::Null, JsonValue::Number),
                ),
            ]),
        ));
    }
    if let Some(protocol) = component.protocol() {
        entries.push((
            "protocol".to_owned(),
            JsonValue::Object(vec![
                (
                    "protocol_type".to_owned(),
                    string(protocol.protocol_type().unwrap_or("-")),
                ),
                (
                    "version".to_owned(),
                    string(protocol.version().unwrap_or("-")),
                ),
                (
                    "cipher_suites".to_owned(),
                    JsonValue::Array(
                        protocol
                            .cipher_suites()
                            .iter()
                            .map(|suite| string(suite))
                            .collect(),
                    ),
                ),
            ]),
        ));
    }
    if let Some(certificate) = component.certificate() {
        entries.push((
            "certificate".to_owned(),
            JsonValue::Object(vec![
                (
                    "subject".to_owned(),
                    string(certificate.subject().unwrap_or("-")),
                ),
                (
                    "issuer".to_owned(),
                    string(certificate.issuer().unwrap_or("-")),
                ),
                (
                    "format".to_owned(),
                    string(certificate.format().unwrap_or("-")),
                ),
                (
                    "extension".to_owned(),
                    string(certificate.extension().unwrap_or("-")),
                ),
                (
                    "signature_algorithm".to_owned(),
                    string(certificate.signature_algorithm().unwrap_or("-")),
                ),
                (
                    "subject_public_key".to_owned(),
                    string(certificate.subject_public_key().unwrap_or("-")),
                ),
            ]),
        ));
    }
    if let Some(material) = component.related_material() {
        entries.push((
            "related_material".to_owned(),
            JsonValue::Object(vec![
                (
                    "type".to_owned(),
                    string(material.material_type().unwrap_or("-")),
                ),
                ("id".to_owned(), string(material.id().unwrap_or("-"))),
                (
                    "size".to_owned(),
                    material.size().map_or(JsonValue::Null, JsonValue::Number),
                ),
                (
                    "algorithm_ref".to_owned(),
                    string(material.algorithm_reference().unwrap_or("-")),
                ),
            ]),
        ));
    }
    if !component.properties().is_empty() {
        entries.push((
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
    JsonValue::Object(entries)
}

fn counts_json(counts: &[(String, usize)]) -> JsonValue {
    JsonValue::Array(
        counts
            .iter()
            .map(|(name, count)| {
                JsonValue::Object(vec![
                    ("name".to_owned(), string(name)),
                    (
                        "count".to_owned(),
                        JsonValue::Number(u64::try_from(*count).unwrap_or(u64::MAX)),
                    ),
                ])
            })
            .collect(),
    )
}

fn join_counts(counts: &[(String, usize)]) -> String {
    counts
        .iter()
        .map(|(name, count)| format!("{}={count}", clean(name)))
        .collect::<Vec<_>>()
        .join(",")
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

    use super::{BomFileResult, render_json_report, render_text};
    use crate::imports::cyclonedx::parse_bom;

    const SAMPLE: &str = r#"{
      "bomFormat": "CycloneDX",
      "specVersion": "1.6",
      "version": 1,
      "components": [
        {
          "type": "cryptographic-asset",
          "bom-ref": "algorithm:a",
          "name": "AES-128-GCM",
          "cryptoProperties": {
            "assetType": "algorithm",
            "algorithmProperties": {
              "primitive": "ae",
              "parameterSetIdentifier": "128",
              "mode": "gcm"
            }
          },
          "properties": [{"name": "sk3w3r:x", "value": "y"}]
        },
        {
          "type": "library",
          "bom-ref": "lib:crypto",
          "name": "crypto-lib"
        }
      ]
    }"#;

    #[test]
    fn renders_imported_boms() {
        let bom = parse_bom(SAMPLE.as_bytes()).expect("bom");
        let results = vec![BomFileResult::new("import.cbom.json".into(), bom)];
        let text = render_text(&results);
        assert!(text.starts_with("import.cbom.json spec=1.6"));
        assert!(text.contains("algorithm:a"));
        assert!(text.contains("primitive=ae"));
        let json = render_json_report(&results);
        assert!(json.starts_with("[{\"path\":\"import.cbom.json\""));
        assert!(json.contains("\"algorithm_counts\":[{\"name\":\"ae\",\"count\":1}]"));
    }

    #[test]
    fn strips_terminal_controls_from_imported_summaries() {
        let json = r#"{
          "bomFormat": "CycloneDX",
          "specVersion": "1.6",
          "components": [{
            "type": "cryptographic-asset",
            "name": "a",
            "cryptoProperties": {
              "assetType": "algorithm",
              "algorithmProperties": {
                "primitive": "a\u001b[2Jb"
              }
            }
          }]
        }"#;
        let bom = parse_bom(json.as_bytes()).expect("bom");
        let text = render_text(&[BomFileResult::new("evil.json".into(), bom)]);
        assert!(!text.contains('\u{1b}'));
    }
}
