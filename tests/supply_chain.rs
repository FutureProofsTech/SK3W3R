//! Supply-chain guardrails for the release workspace.
//!
//! This test fails if the lockfile gains a registry/git source, if the host
//! manifest adds a non-local dependency, or if the core manifest declares any
//! dependency at all.

#![allow(
    clippy::arithmetic_side_effects,
    clippy::expect_used,
    clippy::float_arithmetic,
    clippy::indexing_slicing,
    clippy::panic,
    clippy::unwrap_used
)]

const ROOT_MANIFEST: &str = include_str!("../Cargo.toml");
const CORE_MANIFEST: &str = include_str!("../core/Cargo.toml");
const LOCKFILE: &str = include_str!("../Cargo.lock");

fn dependency_entries(manifest: &str) -> Vec<&str> {
    let Some(after_header) = manifest.split("[dependencies]").nth(1) else {
        return Vec::new();
    };

    after_header
        .lines()
        .take_while(|line| !line.trim_start().starts_with('['))
        .map(str::trim)
        .filter(|line| !line.is_empty() && !line.starts_with('#'))
        .collect()
}

#[test]
fn lockfile_contains_only_local_packages() {
    assert!(!LOCKFILE.contains("source = \"registry+"));
    assert!(!LOCKFILE.contains("source = \"git+"));

    let mut names: Vec<&str> = LOCKFILE
        .lines()
        .filter_map(|line| line.strip_prefix("name = \""))
        .filter_map(|rest| rest.strip_suffix('"'))
        .collect();
    names.sort_unstable();

    assert_eq!(names, ["sk3w3r", "sk3w3r-core"]);
}

#[test]
fn host_dependencies_are_local_only() {
    let entries = dependency_entries(ROOT_MANIFEST);

    assert_eq!(entries.len(), 1);
    assert!(entries[0].starts_with("sk3w3r-core"));
    assert!(entries[0].contains("path = \"core\""));
    assert!(!ROOT_MANIFEST.contains("[build-dependencies]"));
}

#[test]
fn core_has_no_dependencies() {
    let entries = dependency_entries(CORE_MANIFEST);

    assert_eq!(entries, Vec::<&str>::new());
    assert!(!CORE_MANIFEST.contains("[build-dependencies]"));
}
