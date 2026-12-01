//! Embedded PDL descriptor registry.
//!
//! The registry ships bounded descriptor documents with stable IDs. It is data,
//! not executable policy, and every descriptor is parsed with the same limits as
//! a user-supplied `--pdl-file`.

use crate::imports::json::{JsonValue, parse};
use crate::pdl::{PdlDescriptor, PdlError};

/// Maximum registry descriptors.
pub const MAX_PDL_REGISTRY_DESCRIPTORS: usize = 64;
/// Maximum registry bytes.
pub const MAX_PDL_REGISTRY_BYTES: usize = 256 * 1024;

const REGISTRY: &str = include_str!("../registries/pdl.json");

/// One registry descriptor.
#[derive(Debug)]
#[non_exhaustive]
pub struct PdlRegistryEntry {
    id: String,
    name: String,
    description: Option<String>,
    default_port: Option<u16>,
    descriptor: PdlDescriptor,
}

impl PdlRegistryEntry {
    /// Returns the stable identifier.
    #[inline]
    #[must_use]
    pub fn id(&self) -> &str {
        &self.id
    }

    /// Returns the display name.
    #[inline]
    #[must_use]
    pub fn name(&self) -> &str {
        &self.name
    }

    /// Returns the description.
    #[inline]
    #[must_use]
    pub fn description(&self) -> Option<&str> {
        self.description.as_deref()
    }

    /// Returns the default port.
    #[inline]
    #[must_use]
    pub const fn default_port(&self) -> Option<u16> {
        self.default_port
    }

    /// Returns the parsed descriptor.
    #[inline]
    #[must_use]
    pub const fn descriptor(&self) -> &PdlDescriptor {
        &self.descriptor
    }
}

/// Embedded descriptor registry.
#[derive(Debug)]
#[non_exhaustive]
pub struct PdlRegistry {
    entries: Vec<PdlRegistryEntry>,
}

impl PdlRegistry {
    /// Loads and validates the embedded registry.
    ///
    /// # Errors
    ///
    /// Returns [`PdlError`] for malformed registry JSON, duplicate IDs, or
    /// descriptor cap violations.
    #[inline]
    #[must_use = "the result must be handled"]
    pub fn load() -> Result<Self, PdlError> {
        if REGISTRY.len() > MAX_PDL_REGISTRY_BYTES {
            return Err(PdlError::LimitExceeded("PDL registry"));
        }
        let document = parse(REGISTRY.as_bytes())?;
        let Some(rows) = document.get("descriptors").and_then(JsonValue::as_array) else {
            return Err(PdlError::Invalid("PDL registry descriptors"));
        };
        if rows.is_empty() || rows.len() > MAX_PDL_REGISTRY_DESCRIPTORS {
            return Err(PdlError::LimitExceeded("PDL registry descriptor"));
        }
        let mut entries = Vec::new();
        for row in rows {
            let id = row
                .get("id")
                .and_then(JsonValue::as_str)
                .ok_or(PdlError::Invalid("PDL registry id"))?;
            if entries
                .iter()
                .any(|entry: &PdlRegistryEntry| entry.id == id)
            {
                return Err(PdlError::Invalid("PDL registry duplicate id"));
            }
            let descriptor = PdlDescriptor::parse_value(
                row.get("descriptor")
                    .ok_or(PdlError::Invalid("PDL registry descriptor"))?,
            )?;
            let name = row.get("name").and_then(JsonValue::as_str).unwrap_or(id);
            let description = row
                .get("description")
                .and_then(JsonValue::as_str)
                .map(ToOwned::to_owned);
            let default_port = row
                .get("default_port")
                .and_then(JsonValue::as_u64)
                .map(u16::try_from)
                .transpose()
                .map_err(|_error| PdlError::Invalid("PDL registry port"))?;
            entries.push(PdlRegistryEntry {
                id: id.to_owned(),
                name: name.to_owned(),
                description,
                default_port,
                descriptor,
            });
        }
        Ok(Self { entries })
    }

    /// Returns registry entries.
    #[inline]
    #[must_use]
    pub fn entries(&self) -> &[PdlRegistryEntry] {
        &self.entries
    }

    /// Looks up a descriptor by ID.
    #[inline]
    #[must_use]
    pub fn get(&self, id: &str) -> Option<&PdlRegistryEntry> {
        self.entries.iter().find(|entry| entry.id == id)
    }
}

/// Renders the registry as terminal text.
#[inline]
#[must_use]
pub fn render_registry_text(registry: &PdlRegistry) -> String {
    use std::fmt::Write as _;
    let mut output = format!("pdl-registry entries={}\n", registry.entries().len());
    for entry in registry.entries() {
        let _ = writeln!(
            output,
            "  {} name={} transport={} port={} steps={} description={}",
            entry.id(),
            entry.name(),
            entry.descriptor().transport().as_str(),
            entry
                .default_port()
                .map_or_else(|| "-".to_owned(), |port| port.to_string()),
            entry.descriptor().steps().len(),
            entry.description().unwrap_or("-")
        );
    }
    output
}

/// Renders the registry as JSON.
#[inline]
#[must_use]
pub fn render_registry_json(registry: &PdlRegistry) -> String {
    use crate::report::json::{JsonValue, render as render_json};
    let entries = registry
        .entries()
        .iter()
        .map(|entry| {
            JsonValue::Object(vec![
                ("id".to_owned(), JsonValue::String(entry.id().to_owned())),
                (
                    "name".to_owned(),
                    JsonValue::String(entry.name().to_owned()),
                ),
                (
                    "description".to_owned(),
                    entry
                        .description()
                        .map_or(JsonValue::Null, |value| JsonValue::String(value.to_owned())),
                ),
                (
                    "transport".to_owned(),
                    JsonValue::String(entry.descriptor().transport().as_str().to_owned()),
                ),
                (
                    "default_port".to_owned(),
                    entry
                        .default_port()
                        .map_or(JsonValue::Null, |port| JsonValue::Number(u64::from(port))),
                ),
                (
                    "steps".to_owned(),
                    JsonValue::Number(
                        u64::try_from(entry.descriptor().steps().len()).unwrap_or(u64::MAX),
                    ),
                ),
            ])
        })
        .collect();
    render_json(&JsonValue::Object(vec![
        ("id".to_owned(), JsonValue::String("pdl".to_owned())),
        (
            "version".to_owned(),
            JsonValue::String(env!("CARGO_PKG_VERSION").to_owned()),
        ),
        ("descriptors".to_owned(), JsonValue::Array(entries)),
    ]))
}

#[cfg(test)]
mod tests {
    #![allow(clippy::expect_used, clippy::panic, clippy::unwrap_used)]

    use super::PdlRegistry;

    #[test]
    fn loads_unique_descriptors() {
        let registry = PdlRegistry::load().expect("registry");
        assert!(!registry.entries().is_empty());
        assert!(registry.get("smtp-banner").is_some());
        assert_eq!(
            registry
                .get("smtp-banner")
                .expect("smtp")
                .descriptor()
                .transport()
                .as_str(),
            "tcp"
        );
    }
}
