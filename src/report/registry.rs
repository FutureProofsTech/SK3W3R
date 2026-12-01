//! Registry coverage reports.

use std::fmt::Write as _;

use crate::registry::{RegistrySet, RegistryStatus};
use crate::report::json::{JsonValue, render as render_json};
use crate::sanitize::strip_terminal_controls;

/// Renders the registry set as terminal text.
#[inline]
#[must_use]
pub fn render_text(set: &RegistrySet) -> String {
    let mut output = String::new();
    let _ = writeln!(
        output,
        "registries version={} registries={} rows={} open={}",
        crate::registry::REGISTRY_VERSION,
        set.registries().len(),
        set.total_rows(),
        set.open_rows()
    );
    for registry in set.registries() {
        let counts = registry
            .status_counts()
            .iter()
            .map(|(status, count)| format!("{}={count}", status.as_str()))
            .collect::<Vec<_>>()
            .join(",");
        let _ = writeln!(
            output,
            "{} version={} updated={} rows={} {counts}",
            clean(registry.id()),
            clean(registry.version()),
            clean(registry.updated()),
            registry.rows().len()
        );
        for row in registry.rows() {
            let capabilities = row.capabilities().join(",");
            let _ = writeln!(
                output,
                "  [{}] {} {} coverage={} caps={} note={}",
                row.status().as_str(),
                clean(row.id()),
                clean(row.name()),
                clean(row.coverage().unwrap_or("-")),
                clean(if capabilities.is_empty() {
                    "-"
                } else {
                    &capabilities
                }),
                clean(row.note().unwrap_or("-"))
            );
        }
    }
    output
}

/// Renders the registry set as JSON.
#[inline]
#[must_use]
pub fn render_json_report(set: &RegistrySet) -> String {
    let registries = set
        .registries()
        .iter()
        .map(|registry| {
            let rows = registry
                .rows()
                .iter()
                .map(|row| {
                    JsonValue::Object(vec![
                        ("id".to_owned(), string(row.id())),
                        ("name".to_owned(), string(row.name())),
                        ("coverage".to_owned(), string(row.coverage().unwrap_or("-"))),
                        ("status".to_owned(), string(row.status().as_str())),
                        (
                            "capabilities".to_owned(),
                            JsonValue::Array(
                                row.capabilities()
                                    .iter()
                                    .map(|capability| string(capability))
                                    .collect(),
                            ),
                        ),
                        ("note".to_owned(), string(row.note().unwrap_or("-"))),
                    ])
                })
                .collect();
            JsonValue::Object(vec![
                ("id".to_owned(), string(registry.id())),
                ("version".to_owned(), string(registry.version())),
                ("updated".to_owned(), string(registry.updated())),
                ("rows".to_owned(), JsonValue::Array(rows)),
            ])
        })
        .collect();

    render_json(&JsonValue::Object(vec![
        (
            "version".to_owned(),
            string(crate::registry::REGISTRY_VERSION),
        ),
        (
            "total_rows".to_owned(),
            JsonValue::Number(u64::try_from(set.total_rows()).unwrap_or(u64::MAX)),
        ),
        (
            "open_rows".to_owned(),
            JsonValue::Number(u64::try_from(set.open_rows()).unwrap_or(u64::MAX)),
        ),
        ("registries".to_owned(), JsonValue::Array(registries)),
    ]))
}

fn clean(value: &str) -> String {
    strip_terminal_controls(value)
}

fn string(value: &str) -> JsonValue {
    JsonValue::String(value.to_owned())
}

/// Returns the status label for an optional status.
#[inline]
#[must_use]
pub const fn status_label(status: RegistryStatus) -> &'static str {
    status.as_str()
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

    use super::{render_json_report, render_text};
    use crate::registry::RegistrySet;

    #[test]
    fn renders_registry_summary_and_json() {
        let set = RegistrySet::load().expect("registries");
        let text = render_text(&set);
        assert!(text.starts_with("registries version=0.1.0"));
        assert!(text.contains("protocols version=0.1.0"));
        let json = render_json_report(&set);
        assert!(json.starts_with("{\"version\":\"0.1.0\""));
        assert!(json.contains("\"id\":\"protocols\""));
    }
}
