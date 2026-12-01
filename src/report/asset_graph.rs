//! Asset-graph diff and merge reports.

use std::fmt::Write as _;
use std::path::PathBuf;

use crate::asset_graph::{AssetGraph, Edge, GraphDiff, MergedGraph, Node, NodeChange};
use crate::report::json::{JsonValue, render as render_json};
use crate::sanitize::strip_terminal_controls;

/// One asset-graph comparison.
#[derive(Debug)]
#[non_exhaustive]
pub struct GraphDiffResult {
    old_path: PathBuf,
    new_path: PathBuf,
    diff: GraphDiff,
}

impl GraphDiffResult {
    /// Creates a graph comparison.
    #[inline]
    #[must_use]
    pub const fn new(old_path: PathBuf, new_path: PathBuf, diff: GraphDiff) -> Self {
        Self {
            old_path,
            new_path,
            diff,
        }
    }

    /// Returns the old path.
    #[inline]
    #[must_use]
    pub fn old_path(&self) -> &std::path::Path {
        &self.old_path
    }

    /// Returns the new path.
    #[inline]
    #[must_use]
    pub fn new_path(&self) -> &std::path::Path {
        &self.new_path
    }

    /// Returns the comparison.
    #[inline]
    #[must_use]
    pub const fn diff(&self) -> &GraphDiff {
        &self.diff
    }
}

/// One asset-graph merge.
#[derive(Debug)]
#[non_exhaustive]
pub struct GraphMergeResult {
    paths: Vec<PathBuf>,
    merged: MergedGraph,
}

impl GraphMergeResult {
    /// Creates a graph merge.
    #[inline]
    #[must_use]
    pub const fn new(paths: Vec<PathBuf>, merged: MergedGraph) -> Self {
        Self { paths, merged }
    }

    /// Returns input paths.
    #[inline]
    #[must_use]
    pub fn paths(&self) -> &[PathBuf] {
        &self.paths
    }

    /// Returns the merge.
    #[inline]
    #[must_use]
    pub const fn merged(&self) -> &MergedGraph {
        &self.merged
    }
}

/// Renders graph comparisons as text.
#[inline]
#[must_use]
pub fn render_diff_text(results: &[GraphDiffResult]) -> String {
    let mut output = String::new();
    for result in results {
        let diff = result.diff();
        let _ = writeln!(
            output,
            "{} -> {} nodes_added={} nodes_removed={} nodes_changed={} nodes_unchanged={} edges_added={} edges_removed={} edges_unchanged={}",
            clean(&result.old_path.display().to_string()),
            clean(&result.new_path.display().to_string()),
            diff.added_nodes().len(),
            diff.removed_nodes().len(),
            diff.changed_nodes().len(),
            diff.unchanged_nodes(),
            diff.added_edges().len(),
            diff.removed_edges().len(),
            diff.unchanged_edges()
        );
        for node in diff.added_nodes() {
            let _ = writeln!(output, "  + {} {}", clean(node.id()), clean(node.label()));
        }
        for node in diff.removed_nodes() {
            let _ = writeln!(output, "  - {} {}", clean(node.id()), clean(node.label()));
        }
        for change in diff.changed_nodes() {
            let _ = writeln!(output, "  ~ {}", clean(change.id()));
            for field in change.fields() {
                let _ = writeln!(
                    output,
                    "    {}: {} -> {}",
                    clean(field.field()),
                    clean(field.old().unwrap_or("-")),
                    clean(field.new_value().unwrap_or("-"))
                );
            }
        }
        for edge in diff.added_edges() {
            let _ = writeln!(
                output,
                "  + edge {} -[{}]-> {}",
                clean(edge.from()),
                clean(edge.relation()),
                clean(edge.to())
            );
        }
        for edge in diff.removed_edges() {
            let _ = writeln!(
                output,
                "  - edge {} -[{}]-> {}",
                clean(edge.from()),
                clean(edge.relation()),
                clean(edge.to())
            );
        }
    }
    output
}

/// Renders graph comparisons as JSON.
#[inline]
#[must_use]
pub fn render_diff_json(results: &[GraphDiffResult]) -> String {
    let entries = results
        .iter()
        .map(|result| {
            let diff = result.diff();
            JsonValue::Object(vec![
                (
                    "old_path".to_owned(),
                    string(&result.old_path.display().to_string()),
                ),
                (
                    "new_path".to_owned(),
                    string(&result.new_path.display().to_string()),
                ),
                (
                    "added_nodes".to_owned(),
                    JsonValue::Array(diff.added_nodes().iter().map(node_json).collect()),
                ),
                (
                    "removed_nodes".to_owned(),
                    JsonValue::Array(diff.removed_nodes().iter().map(node_json).collect()),
                ),
                (
                    "changed_nodes".to_owned(),
                    JsonValue::Array(diff.changed_nodes().iter().map(change_json).collect()),
                ),
                (
                    "added_edges".to_owned(),
                    JsonValue::Array(diff.added_edges().iter().map(edge_json).collect()),
                ),
                (
                    "removed_edges".to_owned(),
                    JsonValue::Array(diff.removed_edges().iter().map(edge_json).collect()),
                ),
                (
                    "unchanged_nodes".to_owned(),
                    JsonValue::Number(u64::try_from(diff.unchanged_nodes()).unwrap_or(u64::MAX)),
                ),
                (
                    "unchanged_edges".to_owned(),
                    JsonValue::Number(u64::try_from(diff.unchanged_edges()).unwrap_or(u64::MAX)),
                ),
            ])
        })
        .collect();
    render_json(&JsonValue::Array(entries))
}

/// Renders graph merges as text.
#[inline]
#[must_use]
pub fn render_merge_text(results: &[GraphMergeResult]) -> String {
    let mut output = String::new();
    for result in results {
        let merged = result.merged();
        let _ = writeln!(
            output,
            "graph-merge inputs={} nodes={} edges={} duplicate_nodes={} duplicate_edges={} conflicts={}",
            merged.inputs(),
            merged.graph().nodes().len(),
            merged.graph().edges().len(),
            merged.duplicate_nodes(),
            merged.duplicate_edges(),
            merged.conflicts()
        );
        for path in result.paths() {
            let _ = writeln!(output, "  source={}", clean(&path.display().to_string()));
        }
        for warning in merged.warnings() {
            let _ = writeln!(output, "  warning: {}", clean(warning));
        }
    }
    output
}

/// Renders graph merges as JSON.
#[inline]
#[must_use]
pub fn render_merge_json(results: &[GraphMergeResult]) -> String {
    let entries = results
        .iter()
        .map(|result| {
            let merged = result.merged();
            JsonValue::Object(vec![
                (
                    "sources".to_owned(),
                    JsonValue::Array(
                        result
                            .paths()
                            .iter()
                            .map(|path| string(&path.display().to_string()))
                            .collect(),
                    ),
                ),
                (
                    "nodes".to_owned(),
                    JsonValue::Number(
                        u64::try_from(merged.graph().nodes().len()).unwrap_or(u64::MAX),
                    ),
                ),
                (
                    "edges".to_owned(),
                    JsonValue::Number(
                        u64::try_from(merged.graph().edges().len()).unwrap_or(u64::MAX),
                    ),
                ),
                (
                    "duplicate_nodes".to_owned(),
                    JsonValue::Number(u64::try_from(merged.duplicate_nodes()).unwrap_or(u64::MAX)),
                ),
                (
                    "duplicate_edges".to_owned(),
                    JsonValue::Number(u64::try_from(merged.duplicate_edges()).unwrap_or(u64::MAX)),
                ),
                (
                    "conflicts".to_owned(),
                    JsonValue::Number(u64::try_from(merged.conflicts()).unwrap_or(u64::MAX)),
                ),
                (
                    "warnings".to_owned(),
                    JsonValue::Array(
                        merged
                            .warnings()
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

/// Renders a graph summary as text.
#[inline]
#[must_use]
pub fn render_graph_summary(graph: &AssetGraph) -> String {
    let mut output = String::new();
    let _ = writeln!(
        output,
        "asset-graph nodes={} edges={}",
        graph.nodes().len(),
        graph.edges().len()
    );
    output
}

fn node_json(node: &Node) -> JsonValue {
    JsonValue::Object(vec![
        ("id".to_owned(), string(node.id())),
        ("kind".to_owned(), string(node.kind())),
        ("label".to_owned(), string(node.label())),
        (
            "attributes".to_owned(),
            JsonValue::Array(
                node.attributes()
                    .iter()
                    .map(|(name, value)| {
                        JsonValue::Object(vec![
                            ("name".to_owned(), string(name)),
                            ("value".to_owned(), string(value)),
                        ])
                    })
                    .collect(),
            ),
        ),
    ])
}

fn change_json(change: &NodeChange) -> JsonValue {
    JsonValue::Object(vec![
        ("id".to_owned(), string(change.id())),
        ("old_label".to_owned(), string(change.old_label())),
        ("new_label".to_owned(), string(change.new_label())),
        (
            "fields".to_owned(),
            JsonValue::Array(
                change
                    .fields()
                    .iter()
                    .map(|field| {
                        JsonValue::Object(vec![
                            ("field".to_owned(), string(field.field())),
                            (
                                "old".to_owned(),
                                field.old().map_or(JsonValue::Null, string),
                            ),
                            (
                                "new".to_owned(),
                                field.new_value().map_or(JsonValue::Null, string),
                            ),
                        ])
                    })
                    .collect(),
            ),
        ),
    ])
}

fn edge_json(edge: &Edge) -> JsonValue {
    JsonValue::Object(vec![
        ("from".to_owned(), string(edge.from())),
        ("to".to_owned(), string(edge.to())),
        ("relation".to_owned(), string(edge.relation())),
    ])
}

fn clean(value: &str) -> String {
    strip_terminal_controls(value)
}

fn string(value: &str) -> JsonValue {
    JsonValue::String(value.to_owned())
}
