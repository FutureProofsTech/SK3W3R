//! Embedded algorithm-reference registry.
//!
//! Descriptors can reference stable algorithm IDs. The registry supplies a
//! name, family, lifecycle status, and note; it is not a policy decision.

use crate::imports::json::{JsonValue, parse};

/// Maximum algorithm rows.
pub const MAX_ALGORITHM_ROWS: usize = 128;
/// Maximum registry bytes.
pub const MAX_ALGORITHM_BYTES: usize = 128 * 1024;

const ALGORITHMS: &str = include_str!("../registries/algorithms.json");

/// Algorithm lifecycle status.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
#[non_exhaustive]
pub enum AlgorithmStatus {
    /// Current recommended algorithm.
    Modern,
    /// Legacy but still encountered.
    Legacy,
    /// Deprecated or prohibited in modern profiles.
    Deprecated,
}

impl AlgorithmStatus {
    /// Returns the stable name.
    #[inline]
    #[must_use]
    pub const fn as_str(self) -> &'static str {
        match self {
            Self::Modern => "modern",
            Self::Legacy => "legacy",
            Self::Deprecated => "deprecated",
        }
    }
}

/// One algorithm registry row.
#[derive(Debug, Clone, PartialEq, Eq)]
#[non_exhaustive]
pub struct AlgorithmEntry {
    id: String,
    name: String,
    family: String,
    status: AlgorithmStatus,
    note: String,
}

impl AlgorithmEntry {
    /// Returns the stable ID.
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

    /// Returns the algorithm family.
    #[inline]
    #[must_use]
    pub fn family(&self) -> &str {
        &self.family
    }

    /// Returns the lifecycle status.
    #[inline]
    #[must_use]
    pub const fn status(&self) -> AlgorithmStatus {
        self.status
    }

    /// Returns the operator note.
    #[inline]
    #[must_use]
    pub fn note(&self) -> &str {
        &self.note
    }
}

/// Embedded algorithm registry.
#[derive(Debug)]
#[non_exhaustive]
pub struct AlgorithmRegistry {
    entries: Vec<AlgorithmEntry>,
}

impl AlgorithmRegistry {
    /// Loads and validates the embedded registry.
    ///
    /// # Errors
    ///
    /// Returns an error string for malformed rows, duplicate IDs, or caps.
    #[inline]
    #[must_use = "the result must be handled"]
    pub fn load() -> Result<Self, &'static str> {
        if ALGORITHMS.len() > MAX_ALGORITHM_BYTES {
            return Err("algorithm registry is too large");
        }
        let document =
            parse(ALGORITHMS.as_bytes()).map_err(|_error| "invalid algorithm registry")?;
        let Some(rows) = document.get("algorithms").and_then(JsonValue::as_array) else {
            return Err("algorithm registry rows missing");
        };
        if rows.is_empty() || rows.len() > MAX_ALGORITHM_ROWS {
            return Err("algorithm registry row cap");
        }
        let mut entries = Vec::new();
        for row in rows {
            let id = row
                .get("id")
                .and_then(JsonValue::as_str)
                .ok_or("algorithm id missing")?;
            if entries.iter().any(|entry: &AlgorithmEntry| entry.id == id) {
                return Err("duplicate algorithm id");
            }
            let name = row
                .get("name")
                .and_then(JsonValue::as_str)
                .ok_or("algorithm name missing")?;
            let family = row
                .get("family")
                .and_then(JsonValue::as_str)
                .ok_or("algorithm family missing")?;
            let status = match row
                .get("status")
                .and_then(JsonValue::as_str)
                .ok_or("algorithm status missing")?
            {
                "modern" => AlgorithmStatus::Modern,
                "legacy" => AlgorithmStatus::Legacy,
                "deprecated" => AlgorithmStatus::Deprecated,
                _ => return Err("algorithm status invalid"),
            };
            let note = row.get("note").and_then(JsonValue::as_str).unwrap_or("");
            entries.push(AlgorithmEntry {
                id: id.to_owned(),
                name: name.to_owned(),
                family: family.to_owned(),
                status,
                note: note.to_owned(),
            });
        }
        Ok(Self { entries })
    }

    /// Returns all entries.
    #[inline]
    #[must_use]
    pub fn entries(&self) -> &[AlgorithmEntry] {
        &self.entries
    }

    /// Looks up an algorithm by ID.
    #[inline]
    #[must_use]
    pub fn get(&self, id: &str) -> Option<&AlgorithmEntry> {
        self.entries.iter().find(|entry| entry.id == id)
    }
}

#[cfg(test)]
mod tests {
    #![allow(clippy::expect_used, clippy::panic, clippy::unwrap_used)]

    use super::{AlgorithmRegistry, AlgorithmStatus};

    #[test]
    fn loads_algorithm_references() {
        let registry = AlgorithmRegistry::load().expect("registry");
        assert!(registry.get("sha1").is_some());
        assert_eq!(
            registry.get("sha1").expect("sha1").status(),
            AlgorithmStatus::Deprecated
        );
        assert_eq!(
            registry.get("tls1.3").expect("tls13").status(),
            AlgorithmStatus::Modern
        );
    }
}
