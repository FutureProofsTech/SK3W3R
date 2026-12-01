//! `CycloneDX` CBOM/SBOM import and normalization.
//!
//! This adapter reads the cryptographic properties needed for inventory and
//! reporting. It does not validate component signatures, trust, or provenance
//! beyond labeling the whole document as imported evidence.

use std::collections::BTreeMap;

use crate::imports::json::{JsonError, JsonValue, parse};

/// Maximum CBOM/SBOM file size accepted by the CLI.
pub const MAX_IMPORT_FILE_BYTES: u64 = 64 * 1024 * 1024;
/// Maximum components accepted from one document.
pub const MAX_IMPORT_COMPONENTS: usize = 100_000;
/// Maximum `cryptoProperties.properties` entries per component.
pub const MAX_IMPORT_PROPERTIES: usize = 256;
/// Maximum crypto functions or cipher suites retained per component.
pub const MAX_IMPORT_LISTS: usize = 256;
/// Maximum import warnings retained per document.
pub const MAX_IMPORT_WARNINGS: usize = 64;

/// `CycloneDX` import failure.
#[derive(Debug)]
#[non_exhaustive]
pub enum ImportError {
    /// JSON parsing failed.
    Json(JsonError),
    /// The document is not a `CycloneDX` BOM.
    NotCycloneDx,
    /// A required top-level field has the wrong shape.
    InvalidDocument,
    /// A retention cap was exceeded.
    LimitExceeded(&'static str),
}

impl std::fmt::Display for ImportError {
    #[inline]
    fn fmt(&self, formatter: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        match self {
            Self::Json(error) => write!(formatter, "JSON error: {error}"),
            Self::NotCycloneDx => formatter.write_str("not a CycloneDX BOM"),
            Self::InvalidDocument => formatter.write_str("invalid CycloneDX document"),
            Self::LimitExceeded(what) => write!(formatter, "{what} limit exceeded"),
        }
    }
}

impl std::error::Error for ImportError {
    #[inline]
    fn source(&self) -> Option<&(dyn std::error::Error + 'static)> {
        match self {
            Self::Json(error) => Some(error),
            _ => None,
        }
    }
}

impl From<JsonError> for ImportError {
    #[inline]
    fn from(error: JsonError) -> Self {
        Self::Json(error)
    }
}

/// One imported component.
#[derive(Debug, Clone)]
#[non_exhaustive]
pub struct ImportedComponent {
    bom_ref: Option<String>,
    component_type: Option<String>,
    name: String,
    asset_type: Option<String>,
    oid: Option<String>,
    algorithm: Option<ImportedAlgorithm>,
    protocol: Option<ImportedProtocol>,
    certificate: Option<ImportedCertificate>,
    related_material: Option<ImportedRelatedMaterial>,
    properties: Vec<ImportedProperty>,
}

impl ImportedComponent {
    /// Returns the `bom-ref` when present.
    #[inline]
    #[must_use]
    pub fn bom_ref(&self) -> Option<&str> {
        self.bom_ref.as_deref()
    }

    /// Returns the component type.
    #[inline]
    #[must_use]
    pub fn component_type(&self) -> Option<&str> {
        self.component_type.as_deref()
    }

    /// Returns the component name.
    #[inline]
    #[must_use]
    pub fn name(&self) -> &str {
        &self.name
    }

    /// Returns the cryptographic asset type.
    #[inline]
    #[must_use]
    pub fn asset_type(&self) -> Option<&str> {
        self.asset_type.as_deref()
    }

    /// Returns the algorithm OID when present.
    #[inline]
    #[must_use]
    pub fn oid(&self) -> Option<&str> {
        self.oid.as_deref()
    }

    /// Returns algorithm properties.
    #[inline]
    #[must_use]
    pub const fn algorithm(&self) -> Option<&ImportedAlgorithm> {
        self.algorithm.as_ref()
    }

    /// Returns protocol properties.
    #[inline]
    #[must_use]
    pub const fn protocol(&self) -> Option<&ImportedProtocol> {
        self.protocol.as_ref()
    }

    /// Returns certificate properties.
    #[inline]
    #[must_use]
    pub const fn certificate(&self) -> Option<&ImportedCertificate> {
        self.certificate.as_ref()
    }

    /// Returns related-crypto-material properties.
    #[inline]
    #[must_use]
    pub const fn related_material(&self) -> Option<&ImportedRelatedMaterial> {
        self.related_material.as_ref()
    }

    /// Returns imported component properties.
    #[inline]
    #[must_use]
    pub fn properties(&self) -> &[ImportedProperty] {
        &self.properties
    }
}

/// Imported algorithm properties.
#[derive(Debug, Clone)]
#[non_exhaustive]
pub struct ImportedAlgorithm {
    primitive: Option<String>,
    parameter_set: Option<String>,
    curve: Option<String>,
    mode: Option<String>,
    padding: Option<String>,
    crypto_functions: Vec<String>,
    classical_security_level: Option<u64>,
    quantum_security_level: Option<u64>,
}

impl ImportedAlgorithm {
    /// Returns the primitive name.
    #[inline]
    #[must_use]
    pub fn primitive(&self) -> Option<&str> {
        self.primitive.as_deref()
    }

    /// Returns the parameter-set identifier.
    #[inline]
    #[must_use]
    pub fn parameter_set(&self) -> Option<&str> {
        self.parameter_set.as_deref()
    }

    /// Returns the named curve.
    #[inline]
    #[must_use]
    pub fn curve(&self) -> Option<&str> {
        self.curve.as_deref()
    }

    /// Returns the mode of operation.
    #[inline]
    #[must_use]
    pub fn mode(&self) -> Option<&str> {
        self.mode.as_deref()
    }

    /// Returns the padding scheme.
    #[inline]
    #[must_use]
    pub fn padding(&self) -> Option<&str> {
        self.padding.as_deref()
    }

    /// Returns the declared crypto functions.
    #[inline]
    #[must_use]
    pub fn crypto_functions(&self) -> &[String] {
        &self.crypto_functions
    }

    /// Returns the declared classical security level.
    #[inline]
    #[must_use]
    pub const fn classical_security_level(&self) -> Option<u64> {
        self.classical_security_level
    }

    /// Returns the declared NIST quantum security level.
    #[inline]
    #[must_use]
    pub const fn quantum_security_level(&self) -> Option<u64> {
        self.quantum_security_level
    }
}

/// Imported protocol properties.
#[derive(Debug, Clone)]
#[non_exhaustive]
pub struct ImportedProtocol {
    protocol_type: Option<String>,
    version: Option<String>,
    cipher_suites: Vec<String>,
}

impl ImportedProtocol {
    /// Returns the protocol type.
    #[inline]
    #[must_use]
    pub fn protocol_type(&self) -> Option<&str> {
        self.protocol_type.as_deref()
    }

    /// Returns the protocol version.
    #[inline]
    #[must_use]
    pub fn version(&self) -> Option<&str> {
        self.version.as_deref()
    }

    /// Returns declared cipher-suite names.
    #[inline]
    #[must_use]
    pub fn cipher_suites(&self) -> &[String] {
        &self.cipher_suites
    }
}

/// Imported certificate properties.
#[derive(Debug, Clone)]
#[non_exhaustive]
pub struct ImportedCertificate {
    subject: Option<String>,
    issuer: Option<String>,
    format: Option<String>,
    extension: Option<String>,
    signature_algorithm: Option<String>,
    subject_public_key: Option<String>,
}

impl ImportedCertificate {
    /// Returns the certificate subject name.
    #[inline]
    #[must_use]
    pub fn subject(&self) -> Option<&str> {
        self.subject.as_deref()
    }

    /// Returns the certificate issuer name.
    #[inline]
    #[must_use]
    pub fn issuer(&self) -> Option<&str> {
        self.issuer.as_deref()
    }

    /// Returns the certificate format.
    #[inline]
    #[must_use]
    pub fn format(&self) -> Option<&str> {
        self.format.as_deref()
    }

    /// Returns the certificate extension.
    #[inline]
    #[must_use]
    pub fn extension(&self) -> Option<&str> {
        self.extension.as_deref()
    }

    /// Returns the signature-algorithm reference.
    #[inline]
    #[must_use]
    pub fn signature_algorithm(&self) -> Option<&str> {
        self.signature_algorithm.as_deref()
    }

    /// Returns the subject-public-key reference.
    #[inline]
    #[must_use]
    pub fn subject_public_key(&self) -> Option<&str> {
        self.subject_public_key.as_deref()
    }
}

/// Imported related cryptographic material properties.
#[derive(Debug, Clone)]
#[non_exhaustive]
pub struct ImportedRelatedMaterial {
    material_type: Option<String>,
    id: Option<String>,
    size: Option<u64>,
    algorithm_reference: Option<String>,
}

impl ImportedRelatedMaterial {
    /// Returns the related-material type.
    #[inline]
    #[must_use]
    pub fn material_type(&self) -> Option<&str> {
        self.material_type.as_deref()
    }

    /// Returns the related-material identifier.
    #[inline]
    #[must_use]
    pub fn id(&self) -> Option<&str> {
        self.id.as_deref()
    }

    /// Returns the declared size in bits.
    #[inline]
    #[must_use]
    pub const fn size(&self) -> Option<u64> {
        self.size
    }

    /// Returns the referenced algorithm.
    #[inline]
    #[must_use]
    pub fn algorithm_reference(&self) -> Option<&str> {
        self.algorithm_reference.as_deref()
    }
}

/// One imported `name`/`value` property.
#[derive(Debug, Clone)]
#[non_exhaustive]
pub struct ImportedProperty {
    name: String,
    value: String,
}

impl ImportedProperty {
    /// Returns the property name.
    #[inline]
    #[must_use]
    pub fn name(&self) -> &str {
        &self.name
    }

    /// Returns the property value.
    #[inline]
    #[must_use]
    pub fn value(&self) -> &str {
        &self.value
    }
}

/// One imported `CycloneDX` document.
#[derive(Debug, Clone)]
#[non_exhaustive]
pub struct ImportedBom {
    spec_version: String,
    serial_number: Option<String>,
    version: Option<u64>,
    components: Vec<ImportedComponent>,
    warnings: Vec<String>,
}

impl ImportedBom {
    /// Returns the declared `CycloneDX` specification version.
    #[inline]
    #[must_use]
    pub fn spec_version(&self) -> &str {
        &self.spec_version
    }

    /// Returns the BOM serial number.
    #[inline]
    #[must_use]
    pub fn serial_number(&self) -> Option<&str> {
        self.serial_number.as_deref()
    }

    /// Returns the BOM version.
    #[inline]
    #[must_use]
    pub const fn version(&self) -> Option<u64> {
        self.version
    }

    /// Returns imported components.
    #[inline]
    #[must_use]
    pub fn components(&self) -> &[ImportedComponent] {
        &self.components
    }

    /// Returns non-fatal normalization warnings.
    #[inline]
    #[must_use]
    pub fn warnings(&self) -> &[String] {
        &self.warnings
    }

    /// Returns the number of cryptographic assets.
    #[inline]
    #[must_use]
    pub fn crypto_asset_count(&self) -> usize {
        self.components
            .iter()
            .filter(|component| component.asset_type.is_some())
            .count()
    }

    /// Returns aligned algorithm name counts.
    #[inline]
    #[must_use]
    pub fn algorithm_counts(&self) -> Vec<(String, usize)> {
        count_by(&self.components, |component| {
            component
                .algorithm
                .as_ref()
                .and_then(|algorithm| algorithm.primitive.as_deref())
        })
    }

    /// Returns aligned protocol name counts.
    #[inline]
    #[must_use]
    pub fn protocol_counts(&self) -> Vec<(String, usize)> {
        count_by(&self.components, |component| {
            component
                .protocol
                .as_ref()
                .and_then(|protocol| protocol.protocol_type.as_deref())
        })
    }
}

/// Parses one `CycloneDX` JSON BOM.
///
/// # Errors
///
/// Returns [`ImportError`] for invalid JSON, a non-CycloneDX document,
/// invalid top-level fields, or a component-count cap violation.
#[inline]
#[must_use = "the result must be handled"]
pub fn parse_bom(data: &[u8]) -> Result<ImportedBom, ImportError> {
    let document = parse(data)?;
    if document.get("bomFormat").and_then(JsonValue::as_str) != Some("CycloneDX") {
        return Err(ImportError::NotCycloneDx);
    }
    let spec_version = document
        .get("specVersion")
        .and_then(JsonValue::as_str)
        .ok_or(ImportError::InvalidDocument)?
        .to_owned();
    if !matches!(spec_version.as_str(), "1.6" | "1.7") {
        return Err(ImportError::InvalidDocument);
    }
    let serial_number = document
        .get("serialNumber")
        .and_then(JsonValue::as_str)
        .map(ToOwned::to_owned);
    let version = document.get("version").and_then(JsonValue::as_u64);
    let components: &[JsonValue] = match document.get("components") {
        None => &[],
        Some(value) => value.as_array().ok_or(ImportError::InvalidDocument)?,
    };
    if components.len() > MAX_IMPORT_COMPONENTS {
        return Err(ImportError::LimitExceeded("component"));
    }

    let mut imported = Vec::new();
    let mut warnings = Vec::new();
    for (index, component) in components.iter().enumerate() {
        match parse_component(component) {
            Ok(component) => imported.push(component),
            Err(ImportError::LimitExceeded(limit)) => {
                return Err(ImportError::LimitExceeded(limit));
            }
            Err(_error) => {
                if warnings.len() < MAX_IMPORT_WARNINGS {
                    warnings.push(format!("component {index} was skipped: invalid shape"));
                }
            }
        }
    }

    Ok(ImportedBom {
        spec_version,
        serial_number,
        version,
        components: imported,
        warnings,
    })
}

fn parse_component(value: &JsonValue) -> Result<ImportedComponent, ImportError> {
    let object = value.as_object().ok_or(ImportError::InvalidDocument)?;
    let name = member(object, "name")
        .and_then(JsonValue::as_str)
        .unwrap_or("-")
        .to_owned();
    let bom_ref = member(object, "bom-ref")
        .and_then(JsonValue::as_str)
        .map(ToOwned::to_owned);
    let component_type = member(object, "type")
        .and_then(JsonValue::as_str)
        .map(ToOwned::to_owned);
    let crypto = member(object, "cryptoProperties").and_then(JsonValue::as_object);
    let asset_type = crypto
        .and_then(|properties| member(properties, "assetType"))
        .and_then(JsonValue::as_str)
        .map(ToOwned::to_owned);
    let oid = crypto
        .and_then(|properties| member(properties, "oid"))
        .and_then(JsonValue::as_str)
        .map(ToOwned::to_owned);
    let algorithm = crypto
        .and_then(|properties| member(properties, "algorithmProperties"))
        .and_then(JsonValue::as_object)
        .map(parse_algorithm)
        .transpose()?;
    let protocol = crypto
        .and_then(|properties| member(properties, "protocolProperties"))
        .and_then(JsonValue::as_object)
        .map(parse_protocol)
        .transpose()?;
    let certificate = crypto
        .and_then(|properties| member(properties, "certificateProperties"))
        .and_then(JsonValue::as_object)
        .map(parse_certificate);
    let related_material = crypto
        .and_then(|properties| member(properties, "relatedCryptoMaterialProperties"))
        .and_then(JsonValue::as_object)
        .map(parse_related_material);
    let properties = object
        .iter()
        .find(|(key, _value)| key == "properties")
        .and_then(|(_key, value)| value.as_array())
        .map(parse_properties)
        .transpose()?
        .unwrap_or_default();

    Ok(ImportedComponent {
        bom_ref,
        component_type,
        name,
        asset_type,
        oid,
        algorithm,
        protocol,
        certificate,
        related_material,
        properties,
    })
}

fn parse_algorithm(object: &[(String, JsonValue)]) -> Result<ImportedAlgorithm, ImportError> {
    Ok(ImportedAlgorithm {
        primitive: member(object, "primitive")
            .and_then(JsonValue::as_str)
            .map(ToOwned::to_owned),
        parameter_set: member(object, "parameterSetIdentifier")
            .and_then(JsonValue::as_str)
            .map(ToOwned::to_owned),
        curve: member(object, "curve")
            .and_then(JsonValue::as_str)
            .map(ToOwned::to_owned),
        mode: member(object, "mode")
            .and_then(JsonValue::as_str)
            .map(ToOwned::to_owned),
        padding: member(object, "padding")
            .and_then(JsonValue::as_str)
            .map(ToOwned::to_owned),
        crypto_functions: string_list(member(object, "cryptoFunctions"))?,
        classical_security_level: member(object, "classicalSecurityLevel")
            .and_then(JsonValue::as_u64),
        quantum_security_level: member(object, "nistQuantumSecurityLevel")
            .and_then(JsonValue::as_u64),
    })
}

fn parse_protocol(object: &[(String, JsonValue)]) -> Result<ImportedProtocol, ImportError> {
    let mut cipher_suites = Vec::new();
    if let Some(suites) = member(object, "cipherSuites").and_then(JsonValue::as_array) {
        if suites.len() > MAX_IMPORT_LISTS {
            return Err(ImportError::LimitExceeded("cipher-suite"));
        }
        for suite in suites {
            if let Some(name) = suite
                .as_object()
                .and_then(|values| member(values, "name"))
                .and_then(JsonValue::as_str)
            {
                cipher_suites.push(name.to_owned());
            }
        }
    }
    Ok(ImportedProtocol {
        protocol_type: member(object, "type")
            .and_then(JsonValue::as_str)
            .map(ToOwned::to_owned),
        version: member(object, "version")
            .and_then(JsonValue::as_str)
            .map(ToOwned::to_owned),
        cipher_suites,
    })
}

fn parse_certificate(object: &[(String, JsonValue)]) -> ImportedCertificate {
    ImportedCertificate {
        subject: member(object, "subjectName")
            .and_then(JsonValue::as_str)
            .map(ToOwned::to_owned),
        issuer: member(object, "issuerName")
            .and_then(JsonValue::as_str)
            .map(ToOwned::to_owned),
        format: member(object, "certificateFormat")
            .and_then(JsonValue::as_str)
            .map(ToOwned::to_owned),
        extension: member(object, "certificateExtension")
            .and_then(JsonValue::as_str)
            .map(ToOwned::to_owned),
        signature_algorithm: member(object, "signatureAlgorithmRef")
            .and_then(JsonValue::as_str)
            .map(ToOwned::to_owned),
        subject_public_key: member(object, "subjectPublicKeyRef")
            .and_then(JsonValue::as_str)
            .map(ToOwned::to_owned),
    }
}

fn parse_related_material(object: &[(String, JsonValue)]) -> ImportedRelatedMaterial {
    ImportedRelatedMaterial {
        material_type: member(object, "type")
            .and_then(JsonValue::as_str)
            .map(ToOwned::to_owned),
        id: member(object, "id")
            .and_then(JsonValue::as_str)
            .map(ToOwned::to_owned),
        size: member(object, "size").and_then(JsonValue::as_u64),
        algorithm_reference: member(object, "algorithmRef")
            .and_then(JsonValue::as_str)
            .map(ToOwned::to_owned),
    }
}

fn parse_properties(values: &[JsonValue]) -> Result<Vec<ImportedProperty>, ImportError> {
    if values.len() > MAX_IMPORT_PROPERTIES {
        return Err(ImportError::LimitExceeded("property"));
    }
    let mut properties = Vec::new();
    for value in values {
        let Some(object) = value.as_object() else {
            continue;
        };
        let Some(name) = member(object, "name").and_then(JsonValue::as_str) else {
            continue;
        };
        let Some(value) = member(object, "value").and_then(JsonValue::as_str) else {
            continue;
        };
        properties.push(ImportedProperty {
            name: name.to_owned(),
            value: value.to_owned(),
        });
    }
    Ok(properties)
}

fn string_list(value: Option<&JsonValue>) -> Result<Vec<String>, ImportError> {
    let Some(values) = value.and_then(JsonValue::as_array) else {
        return Ok(Vec::new());
    };
    if values.len() > MAX_IMPORT_LISTS {
        return Err(ImportError::LimitExceeded("crypto-function"));
    }
    Ok(values
        .iter()
        .filter_map(JsonValue::as_str)
        .map(ToOwned::to_owned)
        .collect())
}

fn member<'a>(object: &'a [(String, JsonValue)], key: &str) -> Option<&'a JsonValue> {
    object
        .iter()
        .find(|(name, _value)| name == key)
        .map(|(_name, value)| value)
}

fn count_by(
    components: &[ImportedComponent],
    value: impl Fn(&ImportedComponent) -> Option<&str>,
) -> Vec<(String, usize)> {
    let mut counts = BTreeMap::new();
    for component in components {
        if let Some(value) = value(component) {
            let count = counts.entry(value.to_owned()).or_insert(0_usize);
            *count = count.saturating_add(1);
        }
    }
    counts.into_iter().collect()
}

/// One source document in a merge.
#[derive(Debug, Clone, Copy)]
#[non_exhaustive]
pub struct MergeInput<'a> {
    source: &'a str,
    bom: &'a ImportedBom,
}

impl<'a> MergeInput<'a> {
    /// Creates a merge input with a source label.
    #[inline]
    #[must_use]
    pub const fn new(source: &'a str, bom: &'a ImportedBom) -> Self {
        Self { source, bom }
    }

    /// Returns the source label.
    #[inline]
    #[must_use]
    pub const fn source(&self) -> &'a str {
        self.source
    }

    /// Returns the imported BOM.
    #[inline]
    #[must_use]
    pub const fn bom(&self) -> &'a ImportedBom {
        self.bom
    }
}

/// Normalized result of merging multiple BOMs.
#[derive(Debug)]
#[non_exhaustive]
pub struct MergedBom {
    bom: ImportedBom,
    sources: usize,
    input_components: usize,
    duplicates: usize,
    conflicts: usize,
}

impl MergedBom {
    /// Returns the normalized BOM.
    #[inline]
    #[must_use]
    pub const fn bom(&self) -> &ImportedBom {
        &self.bom
    }

    /// Returns the number of input documents.
    #[inline]
    #[must_use]
    pub const fn sources(&self) -> usize {
        self.sources
    }

    /// Returns the number of components seen across all inputs.
    #[inline]
    #[must_use]
    pub const fn input_components(&self) -> usize {
        self.input_components
    }

    /// Returns the number of duplicate components removed.
    #[inline]
    #[must_use]
    pub const fn duplicates(&self) -> usize {
        self.duplicates
    }

    /// Returns the number of duplicate keys with differing fields.
    #[inline]
    #[must_use]
    pub const fn conflicts(&self) -> usize {
        self.conflicts
    }

    /// Returns the number of high-confidence components.
    #[inline]
    #[must_use]
    pub fn high_confidence(&self) -> usize {
        self.bom
            .components()
            .iter()
            .filter(|component| confidence(component) == Some("high"))
            .count()
    }

    /// Returns the number of medium-confidence components.
    #[inline]
    #[must_use]
    pub fn medium_confidence(&self) -> usize {
        self.bom
            .components()
            .iter()
            .filter(|component| confidence(component) == Some("medium"))
            .count()
    }

    /// Returns the number of low-confidence components.
    #[inline]
    #[must_use]
    pub fn low_confidence(&self) -> usize {
        self.bom
            .components()
            .iter()
            .filter(|component| confidence(component) == Some("low"))
            .count()
    }
}

/// Merges BOMs by `bom-ref` or component name/type/asset identity.
///
/// The first component for a key is retained and its fields are not overwritten.
/// A `sk3w3r:source` property records every source document that contained the
/// key. Duplicate keys with different fields are counted as conflicts.
#[inline]
#[must_use]
pub fn merge_boms(inputs: &[MergeInput<'_>]) -> MergedBom {
    let spec_version = if inputs.iter().any(|input| input.bom.spec_version() == "1.7") {
        "1.7"
    } else {
        inputs
            .first()
            .map_or("1.6", |input| input.bom.spec_version())
    };
    let mut indexed: BTreeMap<String, ImportedComponent> = BTreeMap::new();
    let mut input_components = 0_usize;
    let mut duplicates = 0_usize;
    let mut conflicts = 0_usize;
    for input in inputs {
        for component in input.bom.components() {
            input_components = input_components.saturating_add(1);
            let key = merge_key(component);
            if let Some(existing) = indexed.get_mut(&key) {
                duplicates = duplicates.saturating_add(1);
                let conflict = component_signature(existing) != component_signature(component);
                if conflict {
                    conflicts = conflicts.saturating_add(1);
                }
                let next_confidence = if conflict || confidence(existing) == Some("low") {
                    "low"
                } else {
                    "high"
                };
                set_confidence(existing, next_confidence);
                if existing.properties.len() < MAX_IMPORT_PROPERTIES
                    && !existing.properties.iter().any(|property| {
                        property.name == "sk3w3r:source" && property.value == input.source
                    })
                {
                    existing.properties.push(ImportedProperty {
                        name: "sk3w3r:source".to_owned(),
                        value: input.source.to_owned(),
                    });
                }
            } else {
                let mut component = component.clone();
                set_confidence(&mut component, "medium");
                if component.properties.len() < MAX_IMPORT_PROPERTIES {
                    component.properties.push(ImportedProperty {
                        name: "sk3w3r:source".to_owned(),
                        value: input.source.to_owned(),
                    });
                }
                indexed.insert(key, component);
            }
        }
    }
    let mut warnings = Vec::new();
    if conflicts > 0 {
        warnings.push(format!(
            "{conflicts} duplicate component keys had conflicting fields; first values were retained"
        ));
    }
    MergedBom {
        bom: ImportedBom {
            spec_version: spec_version.to_owned(),
            serial_number: None,
            version: None,
            components: indexed.into_values().collect(),
            warnings,
        },
        sources: inputs.len(),
        input_components,
        duplicates,
        conflicts,
    }
}

fn confidence(component: &ImportedComponent) -> Option<&str> {
    component
        .properties()
        .iter()
        .find(|property| property.name() == "sk3w3r:confidence")
        .map(ImportedProperty::value)
}

fn set_confidence(component: &mut ImportedComponent, value: &str) {
    if let Some(property) = component
        .properties
        .iter_mut()
        .find(|property| property.name == "sk3w3r:confidence")
    {
        value.clone_into(&mut property.value);
        return;
    }
    if component.properties.len() < MAX_IMPORT_PROPERTIES {
        component.properties.push(ImportedProperty {
            name: "sk3w3r:confidence".to_owned(),
            value: value.to_owned(),
        });
    }
}

fn merge_key(component: &ImportedComponent) -> String {
    if let Some(reference) = component
        .bom_ref()
        .filter(|reference| !reference.is_empty())
    {
        return format!("ref:{reference}");
    }
    format!(
        "name:{}|type:{}|asset:{}",
        component.name(),
        component.component_type().unwrap_or("-"),
        component.asset_type().unwrap_or("-")
    )
}

fn component_signature(component: &ImportedComponent) -> String {
    let algorithm = component.algorithm().map_or_else(String::new, |algorithm| {
        format!(
            "{}|{}|{}|{}|{}|{}|{:?}|{:?}",
            algorithm.primitive().unwrap_or("-"),
            algorithm.parameter_set().unwrap_or("-"),
            algorithm.curve().unwrap_or("-"),
            algorithm.mode().unwrap_or("-"),
            algorithm.padding().unwrap_or("-"),
            algorithm.crypto_functions().join(","),
            algorithm.classical_security_level(),
            algorithm.quantum_security_level()
        )
    });
    let protocol = component.protocol().map_or_else(String::new, |protocol| {
        format!(
            "{}|{}|{}",
            protocol.protocol_type().unwrap_or("-"),
            protocol.version().unwrap_or("-"),
            protocol.cipher_suites().join(",")
        )
    });
    let certificate = component
        .certificate()
        .map_or_else(String::new, |certificate| {
            format!(
                "{}|{}|{}|{}|{}|{}",
                certificate.subject().unwrap_or("-"),
                certificate.issuer().unwrap_or("-"),
                certificate.format().unwrap_or("-"),
                certificate.extension().unwrap_or("-"),
                certificate.signature_algorithm().unwrap_or("-"),
                certificate.subject_public_key().unwrap_or("-")
            )
        });
    format!(
        "{}|{}|{}|{}|{}|{}|{}",
        component.name(),
        component.component_type().unwrap_or("-"),
        component.asset_type().unwrap_or("-"),
        component.oid().unwrap_or("-"),
        algorithm,
        protocol,
        certificate
    )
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

    use super::{ImportError, MergeInput, merge_boms, parse_bom};

    const SAMPLE: &str = r#"{
      "bomFormat": "CycloneDX",
      "specVersion": "1.6",
      "serialNumber": "urn:uuid:1234",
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
              "mode": "gcm",
              "cryptoFunctions": ["encrypt", "decrypt"],
              "classicalSecurityLevel": 128
            },
            "oid": "2.16.840.1.101.3.4.1.6"
          },
          "properties": [{"name": "sk3w3r:x", "value": "y"}]
        },
        {
          "type": "cryptographic-asset",
          "bom-ref": "protocol:tls",
          "name": "TLS",
          "cryptoProperties": {
            "assetType": "protocol",
            "protocolProperties": {
              "type": "tls",
              "version": "1.3",
              "cipherSuites": [{"name": "TLS_AES_128_GCM_SHA256"}]
            }
          }
        },
        {
          "type": "cryptographic-asset",
          "bom-ref": "cert:c",
          "name": "example",
          "cryptoProperties": {
            "assetType": "certificate",
            "certificateProperties": {
              "subjectName": "CN=example",
              "issuerName": "CN=root",
              "certificateFormat": "X.509"
            }
          }
        },
        {"type": "library", "bom-ref": "lib:crypto", "name": "crypto-lib"}
      ]
    }"#;

    #[test]
    fn imports_crypto_components_and_counts() {
        let bom = parse_bom(SAMPLE.as_bytes()).expect("bom");
        assert_eq!(bom.spec_version(), "1.6");
        assert_eq!(bom.version(), Some(1));
        assert_eq!(bom.components().len(), 4);
        assert_eq!(bom.crypto_asset_count(), 3);
        assert_eq!(bom.algorithm_counts(), vec![("ae".to_owned(), 1)]);
        assert_eq!(bom.protocol_counts(), vec![("tls".to_owned(), 1)]);
        assert_eq!(
            bom.components()[0]
                .algorithm()
                .and_then(|algorithm| algorithm.parameter_set()),
            Some("128")
        );
        assert_eq!(
            bom.components()[1]
                .protocol()
                .and_then(|protocol| protocol.version()),
            Some("1.3")
        );
        assert_eq!(
            bom.components()[2]
                .certificate()
                .and_then(|certificate| certificate.subject()),
            Some("CN=example")
        );
        assert_eq!(bom.components()[0].properties().len(), 1);
    }

    #[test]
    fn merges_duplicate_keys_and_flags_conflicts() {
        let first = parse_bom(
            br#"{"bomFormat":"CycloneDX","specVersion":"1.6","components":[
              {"type":"library","bom-ref":"x","name":"one"}]}"#,
        )
        .expect("first");
        let second = parse_bom(
            br#"{"bomFormat":"CycloneDX","specVersion":"1.7","components":[
              {"type":"library","bom-ref":"x","name":"one"},
              {"type":"library","bom-ref":"y","name":"two"}]}"#,
        )
        .expect("second");
        let merged = merge_boms(&[
            MergeInput::new("first.json", &first),
            MergeInput::new("second.json", &second),
        ]);
        assert_eq!(merged.sources(), 2);
        assert_eq!(merged.input_components(), 3);
        assert_eq!(merged.duplicates(), 1);
        assert_eq!(merged.conflicts(), 0);
        assert_eq!(merged.bom().spec_version(), "1.7");
        assert_eq!(merged.bom().components().len(), 2);
        let sources: Vec<&str> = merged.bom().components()[0]
            .properties()
            .iter()
            .filter(|property| property.name() == "sk3w3r:source")
            .map(super::ImportedProperty::value)
            .collect();
        assert_eq!(sources, vec!["first.json", "second.json"]);
        assert_eq!(merged.high_confidence(), 1);
        assert_eq!(merged.medium_confidence(), 1);
        assert_eq!(merged.low_confidence(), 0);

        let conflicting = parse_bom(
            br#"{"bomFormat":"CycloneDX","specVersion":"1.6","components":[
              {"type":"library","bom-ref":"x","name":"different"}]}"#,
        )
        .expect("conflict");
        let merged = merge_boms(&[
            MergeInput::new("first.json", &first),
            MergeInput::new("conflict.json", &conflicting),
        ]);
        assert_eq!(merged.conflicts(), 1);
        assert_eq!(merged.bom().components()[0].name(), "one");
        assert_eq!(merged.low_confidence(), 1);
    }

    #[test]
    fn rejects_non_cyclonedx_and_bad_shapes() {
        assert!(matches!(
            parse_bom(br#"{"bomFormat":"SPDX","specVersion":"1.6"}"#),
            Err(ImportError::NotCycloneDx)
        ));
        assert!(matches!(
            parse_bom(br#"{"bomFormat":"CycloneDX","specVersion":"2.0"}"#),
            Err(ImportError::InvalidDocument)
        ));
        assert!(matches!(
            parse_bom(br#"{"bomFormat":"CycloneDX","specVersion":"1.6","components":{}}"#),
            Err(ImportError::InvalidDocument)
        ));
    }
}
