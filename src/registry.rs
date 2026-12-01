//! Embedded, versioned project registries.
//!
//! The six registries are data, not executable policy. They record the current
//! coverage vocabulary and status for protocols, standards, surfaces,
//! languages, scenarios, and integrations.

use crate::imports::json::{JsonError, JsonValue, parse};

/// Current registry data version.
pub const REGISTRY_VERSION: &str = "0.1.0";
/// Maximum rows in one registry.
pub const MAX_REGISTRY_ROWS: usize = 256;

const PROTOCOLS: &str = include_str!("../registries/protocols.json");
const STANDARDS: &str = include_str!("../registries/standards.json");
const SURFACES: &str = include_str!("../registries/surfaces.json");
const LANGUAGES: &str = include_str!("../registries/languages.json");
const SCENARIOS: &str = include_str!("../registries/scenarios.json");
const INTEGRATIONS: &str = include_str!("../registries/integrations.json");

/// Coverage status vocabulary.
#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord)]
#[non_exhaustive]
pub enum RegistryStatus {
    /// Implemented but not fully tested.
    Implemented,
    /// Implemented and tested.
    Tested,
    /// Implemented, tested, and independently verified.
    Verified,
    /// Partially implemented.
    Partial,
    /// Not implemented.
    Missing,
    /// Requires operator-supplied credentials.
    RequiresCredentials,
    /// Not applicable or impossible under the standard.
    UnsupportedByStandard,
}

impl RegistryStatus {
    /// Returns the stable lowercase name.
    #[inline]
    #[must_use]
    pub const fn as_str(self) -> &'static str {
        match self {
            Self::Implemented => "implemented",
            Self::Tested => "tested",
            Self::Verified => "verified",
            Self::Partial => "partial",
            Self::Missing => "missing",
            Self::RequiresCredentials => "requires-credentials",
            Self::UnsupportedByStandard => "unsupported-by-standard",
        }
    }

    /// Parses a registry status.
    #[inline]
    #[must_use]
    pub fn parse(value: &str) -> Option<Self> {
        match value {
            "implemented" => Some(Self::Implemented),
            "tested" => Some(Self::Tested),
            "verified" => Some(Self::Verified),
            "partial" => Some(Self::Partial),
            "missing" => Some(Self::Missing),
            "requires-credentials" => Some(Self::RequiresCredentials),
            "unsupported-by-standard" => Some(Self::UnsupportedByStandard),
            _ => None,
        }
    }

    /// Returns `true` when this row still needs implementation work.
    #[inline]
    #[must_use]
    pub const fn is_open(self) -> bool {
        matches!(self, Self::Partial | Self::Missing)
    }
}

/// One registry row.
#[derive(Debug)]
#[non_exhaustive]
pub struct RegistryRow {
    id: String,
    name: String,
    coverage: Option<String>,
    status: RegistryStatus,
    capabilities: Vec<String>,
    note: Option<String>,
}

impl RegistryRow {
    /// Returns the stable row identifier.
    #[inline]
    #[must_use]
    pub fn id(&self) -> &str {
        &self.id
    }

    /// Returns the human-readable name.
    #[inline]
    #[must_use]
    pub fn name(&self) -> &str {
        &self.name
    }

    /// Returns the coverage description.
    #[inline]
    #[must_use]
    pub fn coverage(&self) -> Option<&str> {
        self.coverage.as_deref()
    }

    /// Returns the coverage status.
    #[inline]
    #[must_use]
    pub const fn status(&self) -> RegistryStatus {
        self.status
    }

    /// Returns declared capabilities.
    #[inline]
    #[must_use]
    pub fn capabilities(&self) -> &[String] {
        &self.capabilities
    }

    /// Returns the coverage note.
    #[inline]
    #[must_use]
    pub fn note(&self) -> Option<&str> {
        self.note.as_deref()
    }
}

/// One versioned registry.
#[derive(Debug)]
#[non_exhaustive]
pub struct Registry {
    id: String,
    version: String,
    updated: String,
    rows: Vec<RegistryRow>,
}

impl Registry {
    /// Returns the registry identifier.
    #[inline]
    #[must_use]
    pub fn id(&self) -> &str {
        &self.id
    }

    /// Returns the registry data version.
    #[inline]
    #[must_use]
    pub fn version(&self) -> &str {
        &self.version
    }

    /// Returns the last update date.
    #[inline]
    #[must_use]
    pub fn updated(&self) -> &str {
        &self.updated
    }

    /// Returns registry rows.
    #[inline]
    #[must_use]
    pub fn rows(&self) -> &[RegistryRow] {
        &self.rows
    }

    /// Returns counts per status.
    #[inline]
    #[must_use]
    pub fn status_counts(&self) -> Vec<(RegistryStatus, usize)> {
        let mut counts = Vec::new();
        for status in [
            RegistryStatus::Implemented,
            RegistryStatus::Tested,
            RegistryStatus::Verified,
            RegistryStatus::Partial,
            RegistryStatus::Missing,
            RegistryStatus::RequiresCredentials,
            RegistryStatus::UnsupportedByStandard,
        ] {
            let count = self.rows.iter().filter(|row| row.status == status).count();
            if count > 0 {
                counts.push((status, count));
            }
        }
        counts
    }
}

/// All six registries.
#[derive(Debug)]
#[non_exhaustive]
pub struct RegistrySet {
    registries: Vec<Registry>,
}

impl RegistrySet {
    /// Loads the embedded registry set.
    ///
    /// # Errors
    ///
    /// Returns [`RegistryError`] if embedded data is invalid.
    #[inline]
    #[must_use = "the result must be handled"]
    pub fn load() -> Result<Self, RegistryError> {
        let set = Self {
            registries: vec![
                load_registry(PROTOCOLS)?,
                load_registry(STANDARDS)?,
                load_registry(SURFACES)?,
                load_registry(LANGUAGES)?,
                load_registry(SCENARIOS)?,
                load_registry(INTEGRATIONS)?,
            ],
        };
        set.validate()?;
        Ok(set)
    }

    /// Validates registry identity, version, row identity, and coverage values.
    ///
    /// # Errors
    ///
    /// Returns [`RegistryError`] when an embedded registry violates the
    /// extension contract.
    #[inline]
    #[must_use = "the result must be handled"]
    pub fn validate(&self) -> Result<(), RegistryError> {
        const EXPECTED: [&str; 6] = [
            "protocols",
            "standards",
            "surfaces",
            "languages",
            "scenarios",
            "integrations",
        ];
        if self.registries.len() != EXPECTED.len() {
            return Err(RegistryError::Invalid("registry count"));
        }
        for (index, expected) in EXPECTED.iter().enumerate() {
            let Some(registry) = self.registries.get(index) else {
                return Err(RegistryError::Invalid("registry order"));
            };
            if registry.id != *expected {
                return Err(RegistryError::Invalid("registry order"));
            }
            if registry.version != REGISTRY_VERSION {
                return Err(RegistryError::Invalid("registry version"));
            }
            if registry.rows.is_empty() {
                return Err(RegistryError::Invalid("registry rows"));
            }
            let mut seen = Vec::with_capacity(registry.rows.len());
            for row in &registry.rows {
                if row.id.is_empty() || row.name.is_empty() {
                    return Err(RegistryError::Invalid("row identity"));
                }
                if seen.contains(&row.id.as_str()) {
                    return Err(RegistryError::Invalid("duplicate row id"));
                }
                seen.push(row.id.as_str());
                for capability in &row.capabilities {
                    if !matches!(capability.as_str(), "D" | "I" | "H" | "C" | "V") {
                        return Err(RegistryError::Invalid("row capability"));
                    }
                }
            }
        }
        Ok(())
    }

    /// Returns all registries.
    #[inline]
    #[must_use]
    pub fn registries(&self) -> &[Registry] {
        &self.registries
    }

    /// Returns total open rows.
    #[inline]
    #[must_use]
    pub fn open_rows(&self) -> usize {
        self.registries
            .iter()
            .flat_map(|registry| registry.rows.iter())
            .filter(|row| row.status.is_open())
            .count()
    }

    /// Returns total rows.
    #[inline]
    #[must_use]
    pub fn total_rows(&self) -> usize {
        self.registries
            .iter()
            .map(|registry| registry.rows.len())
            .sum()
    }
}

/// Registry loading failure.
#[derive(Debug)]
#[non_exhaustive]
pub enum RegistryError {
    /// Embedded JSON failed to parse.
    Json(JsonError),
    /// A registry field is invalid.
    Invalid(&'static str),
    /// A cap was exceeded.
    LimitExceeded(&'static str),
}

impl std::fmt::Display for RegistryError {
    #[inline]
    fn fmt(&self, formatter: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        match self {
            Self::Json(error) => write!(formatter, "registry JSON error: {error}"),
            Self::Invalid(field) => write!(formatter, "invalid registry field: {field}"),
            Self::LimitExceeded(field) => write!(formatter, "registry limit exceeded: {field}"),
        }
    }
}

impl std::error::Error for RegistryError {
    #[inline]
    fn source(&self) -> Option<&(dyn std::error::Error + 'static)> {
        match self {
            Self::Json(error) => Some(error),
            _ => None,
        }
    }
}

impl From<JsonError> for RegistryError {
    #[inline]
    fn from(error: JsonError) -> Self {
        Self::Json(error)
    }
}

fn load_registry(data: &str) -> Result<Registry, RegistryError> {
    let document = parse(data.as_bytes())?;
    let id = required_string(&document, "id")?;
    let version = required_string(&document, "version")?;
    if version != REGISTRY_VERSION {
        return Err(RegistryError::Invalid("version"));
    }
    let updated = required_string(&document, "updated")?;
    let rows = document
        .get("rows")
        .and_then(JsonValue::as_array)
        .ok_or(RegistryError::Invalid("rows"))?;
    if rows.len() > MAX_REGISTRY_ROWS {
        return Err(RegistryError::LimitExceeded("rows"));
    }
    let mut parsed = Vec::with_capacity(rows.len());
    for row in rows {
        let Some(object) = row.as_object() else {
            return Err(RegistryError::Invalid("row"));
        };
        let row_id = member(object, "id")
            .and_then(JsonValue::as_str)
            .ok_or(RegistryError::Invalid("row.id"))?;
        let name = member(object, "name")
            .and_then(JsonValue::as_str)
            .ok_or(RegistryError::Invalid("row.name"))?;
        let status = member(object, "status")
            .and_then(JsonValue::as_str)
            .and_then(RegistryStatus::parse)
            .ok_or(RegistryError::Invalid("row.status"))?;
        let capabilities = member(object, "capabilities")
            .and_then(JsonValue::as_array)
            .map(|values| {
                values
                    .iter()
                    .filter_map(JsonValue::as_str)
                    .map(ToOwned::to_owned)
                    .collect()
            })
            .unwrap_or_default();
        parsed.push(RegistryRow {
            id: row_id.to_owned(),
            name: name.to_owned(),
            coverage: member(object, "coverage")
                .and_then(JsonValue::as_str)
                .map(ToOwned::to_owned),
            status,
            capabilities,
            note: member(object, "note")
                .and_then(JsonValue::as_str)
                .map(ToOwned::to_owned),
        });
    }
    Ok(Registry {
        id,
        version,
        updated,
        rows: parsed,
    })
}

fn required_string(document: &JsonValue, key: &'static str) -> Result<String, RegistryError> {
    document
        .get(key)
        .and_then(JsonValue::as_str)
        .map(ToOwned::to_owned)
        .ok_or(RegistryError::Invalid(key))
}

fn member<'a>(object: &'a [(String, JsonValue)], key: &str) -> Option<&'a JsonValue> {
    object
        .iter()
        .find(|(name, _value)| name == key)
        .map(|(_name, value)| value)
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

    use super::{RegistrySet, RegistryStatus};
    use std::collections::BTreeSet;

    #[test]
    fn loads_all_six_registries() {
        let set = RegistrySet::load().expect("registries");
        assert_eq!(set.registries().len(), 6);
        assert!(set.total_rows() >= 80);
        assert!(set.open_rows() > 0);
        let ids: BTreeSet<&str> = set.registries().iter().map(super::Registry::id).collect();
        for expected in [
            "protocols",
            "standards",
            "surfaces",
            "languages",
            "scenarios",
            "integrations",
        ] {
            assert!(ids.contains(expected), "missing registry {expected}");
        }
    }

    #[test]
    fn status_vocabulary_is_stable() {
        for status in [
            RegistryStatus::Implemented,
            RegistryStatus::Tested,
            RegistryStatus::Verified,
            RegistryStatus::Partial,
            RegistryStatus::Missing,
            RegistryStatus::RequiresCredentials,
            RegistryStatus::UnsupportedByStandard,
        ] {
            assert_eq!(RegistryStatus::parse(status.as_str()), Some(status));
        }
        assert_eq!(RegistryStatus::parse("unknown"), None);
    }

    #[test]
    fn registry_rows_have_unique_ids_per_registry() {
        let set = RegistrySet::load().expect("registries");
        for registry in set.registries() {
            let ids: BTreeSet<&str> = registry.rows().iter().map(super::RegistryRow::id).collect();
            assert_eq!(ids.len(), registry.rows().len(), "{}", registry.id());
        }
    }
}
