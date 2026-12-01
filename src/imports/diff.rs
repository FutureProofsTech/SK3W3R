//! Deterministic CBOM/SBOM drift comparison.

use std::collections::{BTreeMap, BTreeSet};

use crate::imports::cyclonedx::{ImportedBom, ImportedComponent};

/// One component present on only one side of a comparison.
#[derive(Debug, Clone, PartialEq, Eq)]
#[non_exhaustive]
pub struct DiffComponent {
    key: String,
    name: String,
    component_type: Option<String>,
    asset_type: Option<String>,
}

impl DiffComponent {
    /// Returns the stable comparison key.
    #[inline]
    #[must_use]
    pub fn key(&self) -> &str {
        &self.key
    }

    /// Returns the component name.
    #[inline]
    #[must_use]
    pub fn name(&self) -> &str {
        &self.name
    }

    /// Returns the component type.
    #[inline]
    #[must_use]
    pub fn component_type(&self) -> Option<&str> {
        self.component_type.as_deref()
    }

    /// Returns the cryptographic asset type.
    #[inline]
    #[must_use]
    pub fn asset_type(&self) -> Option<&str> {
        self.asset_type.as_deref()
    }
}

/// One changed field in a component.
#[derive(Debug, Clone, PartialEq, Eq)]
#[non_exhaustive]
pub struct FieldChange {
    field: String,
    old: Option<String>,
    new: Option<String>,
}

impl FieldChange {
    /// Returns the field path.
    #[inline]
    #[must_use]
    pub fn field(&self) -> &str {
        &self.field
    }

    /// Returns the old value.
    #[inline]
    #[must_use]
    pub fn old(&self) -> Option<&str> {
        self.old.as_deref()
    }

    /// Returns the new value.
    #[inline]
    #[must_use]
    pub fn new_value(&self) -> Option<&str> {
        self.new.as_deref()
    }
}

/// One changed component.
#[derive(Debug, Clone, PartialEq, Eq)]
#[non_exhaustive]
pub struct ComponentChange {
    key: String,
    name: String,
    fields: Vec<FieldChange>,
}

impl ComponentChange {
    /// Returns the stable comparison key.
    #[inline]
    #[must_use]
    pub fn key(&self) -> &str {
        &self.key
    }

    /// Returns the component name.
    #[inline]
    #[must_use]
    pub fn name(&self) -> &str {
        &self.name
    }

    /// Returns changed fields.
    #[inline]
    #[must_use]
    pub fn fields(&self) -> &[FieldChange] {
        &self.fields
    }
}

/// Complete drift result between two BOMs.
#[derive(Debug)]
#[non_exhaustive]
pub struct BomDiff {
    old_spec_version: String,
    new_spec_version: String,
    old_serial_number: Option<String>,
    new_serial_number: Option<String>,
    old_version: Option<u64>,
    new_version: Option<u64>,
    metadata: Vec<FieldChange>,
    added: Vec<DiffComponent>,
    removed: Vec<DiffComponent>,
    changed: Vec<ComponentChange>,
    unchanged: usize,
}

impl BomDiff {
    /// Returns the old specification version.
    #[inline]
    #[must_use]
    pub fn old_spec_version(&self) -> &str {
        &self.old_spec_version
    }

    /// Returns the new specification version.
    #[inline]
    #[must_use]
    pub fn new_spec_version(&self) -> &str {
        &self.new_spec_version
    }

    /// Returns the old serial number.
    #[inline]
    #[must_use]
    pub fn old_serial_number(&self) -> Option<&str> {
        self.old_serial_number.as_deref()
    }

    /// Returns the new serial number.
    #[inline]
    #[must_use]
    pub fn new_serial_number(&self) -> Option<&str> {
        self.new_serial_number.as_deref()
    }

    /// Returns the old BOM version.
    #[inline]
    #[must_use]
    pub const fn old_version(&self) -> Option<u64> {
        self.old_version
    }

    /// Returns the new BOM version.
    #[inline]
    #[must_use]
    pub const fn new_version(&self) -> Option<u64> {
        self.new_version
    }

    /// Returns metadata changes.
    #[inline]
    #[must_use]
    pub fn metadata(&self) -> &[FieldChange] {
        &self.metadata
    }

    /// Returns components added by the new BOM.
    #[inline]
    #[must_use]
    pub fn added(&self) -> &[DiffComponent] {
        &self.added
    }

    /// Returns components removed by the new BOM.
    #[inline]
    #[must_use]
    pub fn removed(&self) -> &[DiffComponent] {
        &self.removed
    }

    /// Returns components with changed fields.
    #[inline]
    #[must_use]
    pub fn changed(&self) -> &[ComponentChange] {
        &self.changed
    }

    /// Returns the number of unchanged components.
    #[inline]
    #[must_use]
    pub const fn unchanged(&self) -> usize {
        self.unchanged
    }

    /// Returns `true` when no metadata or component difference was found.
    #[inline]
    #[must_use]
    pub fn is_empty(&self) -> bool {
        self.metadata.is_empty()
            && self.added.is_empty()
            && self.removed.is_empty()
            && self.changed.is_empty()
    }
}

/// Compares two imported BOMs.
///
/// Components are matched by `bom-ref` when present, otherwise by component
/// name, type, and asset type. Duplicate keys receive a stable ordinal suffix.
#[inline]
#[must_use]
pub fn diff_boms(old: &ImportedBom, new: &ImportedBom) -> BomDiff {
    let old_components = index_components(old);
    let new_components = index_components(new);
    let keys: BTreeSet<&String> = old_components.keys().chain(new_components.keys()).collect();

    let mut added = Vec::new();
    let mut removed = Vec::new();
    let mut changed = Vec::new();
    let mut unchanged = 0_usize;
    for key in keys {
        match (old_components.get(key), new_components.get(key)) {
            (None, Some(component)) => added.push(snapshot(key, component)),
            (Some(component), None) => removed.push(snapshot(key, component)),
            (Some(old_component), Some(new_component)) => {
                let fields = component_changes(old_component, new_component);
                if fields.is_empty() {
                    unchanged = unchanged.saturating_add(1);
                } else {
                    changed.push(ComponentChange {
                        key: key.clone(),
                        name: new_component.name().to_owned(),
                        fields,
                    });
                }
            }
            (None, None) => {}
        }
    }

    let metadata = metadata_changes(old, new);
    BomDiff {
        old_spec_version: old.spec_version().to_owned(),
        new_spec_version: new.spec_version().to_owned(),
        old_serial_number: old.serial_number().map(ToOwned::to_owned),
        new_serial_number: new.serial_number().map(ToOwned::to_owned),
        old_version: old.version(),
        new_version: new.version(),
        metadata,
        added,
        removed,
        changed,
        unchanged,
    }
}

fn index_components(bom: &ImportedBom) -> BTreeMap<String, &ImportedComponent> {
    let mut counts: BTreeMap<String, usize> = BTreeMap::new();
    let mut indexed = BTreeMap::new();
    for component in bom.components() {
        let base = component_key(component);
        let count = counts.entry(base.clone()).or_insert(0_usize);
        *count = count.saturating_add(1);
        let key = if *count == 1 {
            base
        } else {
            format!("{base}#{count}")
        };
        indexed.insert(key, component);
    }
    indexed
}

fn component_key(component: &ImportedComponent) -> String {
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

fn snapshot(key: &str, component: &ImportedComponent) -> DiffComponent {
    DiffComponent {
        key: key.to_owned(),
        name: component.name().to_owned(),
        component_type: component.component_type().map(ToOwned::to_owned),
        asset_type: component.asset_type().map(ToOwned::to_owned),
    }
}

fn metadata_changes(old: &ImportedBom, new: &ImportedBom) -> Vec<FieldChange> {
    let mut changes = Vec::new();
    push_change(
        &mut changes,
        "spec_version",
        Some(old.spec_version()),
        Some(new.spec_version()),
    );
    push_change(
        &mut changes,
        "serial_number",
        old.serial_number(),
        new.serial_number(),
    );
    let old_version = old.version().map(|value| value.to_string());
    let new_version = new.version().map(|value| value.to_string());
    push_change(
        &mut changes,
        "version",
        old_version.as_deref(),
        new_version.as_deref(),
    );
    changes
}

fn component_changes(old: &ImportedComponent, new: &ImportedComponent) -> Vec<FieldChange> {
    let old_fields = component_fields(old);
    let new_fields = component_fields(new);
    let keys: BTreeSet<&String> = old_fields.keys().chain(new_fields.keys()).collect();
    let mut changes = Vec::new();
    for key in keys {
        push_change(
            &mut changes,
            key,
            old_fields.get(key).and_then(|value| value.as_deref()),
            new_fields.get(key).and_then(|value| value.as_deref()),
        );
    }
    changes
}

#[allow(clippy::too_many_lines)] // One complete component field projection.
fn component_fields(component: &ImportedComponent) -> BTreeMap<String, Option<String>> {
    let mut fields = BTreeMap::new();
    fields.insert("name".to_owned(), Some(component.name().to_owned()));
    fields.insert(
        "component_type".to_owned(),
        component.component_type().map(ToOwned::to_owned),
    );
    fields.insert(
        "asset_type".to_owned(),
        component.asset_type().map(ToOwned::to_owned),
    );
    fields.insert("oid".to_owned(), component.oid().map(ToOwned::to_owned));
    if let Some(algorithm) = component.algorithm() {
        fields.insert(
            "algorithm.primitive".to_owned(),
            algorithm.primitive().map(ToOwned::to_owned),
        );
        fields.insert(
            "algorithm.parameter_set".to_owned(),
            algorithm.parameter_set().map(ToOwned::to_owned),
        );
        fields.insert(
            "algorithm.curve".to_owned(),
            algorithm.curve().map(ToOwned::to_owned),
        );
        fields.insert(
            "algorithm.mode".to_owned(),
            algorithm.mode().map(ToOwned::to_owned),
        );
        fields.insert(
            "algorithm.padding".to_owned(),
            algorithm.padding().map(ToOwned::to_owned),
        );
        fields.insert(
            "algorithm.crypto_functions".to_owned(),
            Some(algorithm.crypto_functions().join(",")),
        );
        fields.insert(
            "algorithm.classical_security_level".to_owned(),
            algorithm
                .classical_security_level()
                .map(|value| value.to_string()),
        );
        fields.insert(
            "algorithm.quantum_security_level".to_owned(),
            algorithm
                .quantum_security_level()
                .map(|value| value.to_string()),
        );
    }
    if let Some(protocol) = component.protocol() {
        fields.insert(
            "protocol.type".to_owned(),
            protocol.protocol_type().map(ToOwned::to_owned),
        );
        fields.insert(
            "protocol.version".to_owned(),
            protocol.version().map(ToOwned::to_owned),
        );
        fields.insert(
            "protocol.cipher_suites".to_owned(),
            Some(protocol.cipher_suites().join(",")),
        );
    }
    if let Some(certificate) = component.certificate() {
        fields.insert(
            "certificate.subject".to_owned(),
            certificate.subject().map(ToOwned::to_owned),
        );
        fields.insert(
            "certificate.issuer".to_owned(),
            certificate.issuer().map(ToOwned::to_owned),
        );
        fields.insert(
            "certificate.format".to_owned(),
            certificate.format().map(ToOwned::to_owned),
        );
        fields.insert(
            "certificate.extension".to_owned(),
            certificate.extension().map(ToOwned::to_owned),
        );
        fields.insert(
            "certificate.signature_algorithm".to_owned(),
            certificate.signature_algorithm().map(ToOwned::to_owned),
        );
        fields.insert(
            "certificate.subject_public_key".to_owned(),
            certificate.subject_public_key().map(ToOwned::to_owned),
        );
    }
    if let Some(material) = component.related_material() {
        fields.insert(
            "related_material.type".to_owned(),
            material.material_type().map(ToOwned::to_owned),
        );
        fields.insert(
            "related_material.id".to_owned(),
            material.id().map(ToOwned::to_owned),
        );
        fields.insert(
            "related_material.size".to_owned(),
            material.size().map(|value| value.to_string()),
        );
        fields.insert(
            "related_material.algorithm_ref".to_owned(),
            material.algorithm_reference().map(ToOwned::to_owned),
        );
    }
    for property in component.properties() {
        fields.insert(
            format!("property.{}", property.name()),
            Some(property.value().to_owned()),
        );
    }
    fields
}

fn push_change(changes: &mut Vec<FieldChange>, field: &str, old: Option<&str>, new: Option<&str>) {
    if old != new {
        changes.push(FieldChange {
            field: field.to_owned(),
            old: old.map(ToOwned::to_owned),
            new: new.map(ToOwned::to_owned),
        });
    }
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

    use super::diff_boms;
    use crate::imports::cyclonedx::parse_bom;

    const OLD: &str = r#"{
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
          }
        },
        {
          "type": "cryptographic-asset",
          "bom-ref": "protocol:tls",
          "name": "TLS",
          "cryptoProperties": {
            "assetType": "protocol",
            "protocolProperties": {"type": "tls", "version": "1.2"}
          }
        }
      ]
    }"#;

    const NEW: &str = r#"{
      "bomFormat": "CycloneDX",
      "specVersion": "1.6",
      "version": 2,
      "components": [
        {
          "type": "cryptographic-asset",
          "bom-ref": "algorithm:a",
          "name": "AES-128-GCM",
          "cryptoProperties": {
            "assetType": "algorithm",
            "algorithmProperties": {
              "primitive": "ae",
              "parameterSetIdentifier": "256",
              "mode": "gcm"
            }
          }
        },
        {
          "type": "cryptographic-asset",
          "bom-ref": "algorithm:b",
          "name": "ML-KEM-768",
          "cryptoProperties": {
            "assetType": "algorithm",
            "algorithmProperties": {"primitive": "kem"}
          }
        }
      ]
    }"#;

    #[test]
    fn detects_added_removed_and_changed_components() {
        let old = parse_bom(OLD.as_bytes()).expect("old");
        let new = parse_bom(NEW.as_bytes()).expect("new");
        let diff = diff_boms(&old, &new);
        assert!(!diff.is_empty());
        assert_eq!(diff.added().len(), 1);
        assert_eq!(diff.added()[0].key(), "ref:algorithm:b");
        assert_eq!(diff.removed().len(), 1);
        assert_eq!(diff.removed()[0].key(), "ref:protocol:tls");
        assert_eq!(diff.changed().len(), 1);
        assert_eq!(diff.changed()[0].key(), "ref:algorithm:a");
        let fields = diff.changed()[0].fields();
        assert!(fields.iter().any(|field| {
            field.field() == "algorithm.parameter_set"
                && field.old() == Some("128")
                && field.new_value() == Some("256")
        }));
        assert!(
            diff.metadata()
                .iter()
                .any(|field| field.field() == "version")
        );
    }

    #[test]
    fn identical_boms_are_empty() {
        let bom = parse_bom(OLD.as_bytes()).expect("bom");
        assert!(diff_boms(&bom, &bom).is_empty());
    }
}
