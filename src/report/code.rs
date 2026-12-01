//! Source-code crypto inventory reports.

use std::collections::BTreeMap;
use std::fmt::Write as _;
use std::path::PathBuf;

use crate::code_audit::{CodeAudit, CodeFinding};
use crate::report::json::{JsonValue, render as render_json};
use crate::sanitize::strip_terminal_controls;

/// One source audit and its roots.
#[derive(Debug)]
#[non_exhaustive]
pub struct CodeAuditResult {
    roots: Vec<PathBuf>,
    audit: CodeAudit,
}

impl CodeAuditResult {
    /// Creates a source-audit result.
    #[inline]
    #[must_use]
    pub const fn new(roots: Vec<PathBuf>, audit: CodeAudit) -> Self {
        Self { roots, audit }
    }

    /// Returns the audited roots.
    #[inline]
    #[must_use]
    pub fn roots(&self) -> &[PathBuf] {
        &self.roots
    }

    /// Returns the audit.
    #[inline]
    #[must_use]
    pub const fn audit(&self) -> &CodeAudit {
        &self.audit
    }
}

/// Renders source audits as terminal text.
#[inline]
#[must_use]
pub fn render_text(results: &[CodeAuditResult]) -> String {
    let mut output = String::new();
    for result in results {
        let roots = result
            .roots()
            .iter()
            .map(|root| clean(&root.display().to_string()))
            .collect::<Vec<_>>()
            .join(",");
        let audit = result.audit();
        let summary = summarize(audit);
        let _ = writeln!(
            output,
            "code-audit roots={roots} files={} bytes={} dirs={} symlinks={} large={} unreadable={} limit={} weak_matches={} pqc_matches={} semantic_matches={} confidence_high={} confidence_medium={} confidence_low={}",
            audit.files(),
            audit.bytes(),
            audit.directories(),
            audit.skipped_symlinks(),
            audit.skipped_large(),
            audit.unreadable(),
            if audit.limit_reached() { "yes" } else { "no" },
            summary.weak,
            summary.pqc,
            summary.semantic,
            summary.confidence_high,
            summary.confidence_medium,
            summary.confidence_low
        );
        if !summary.algorithm_counts.is_empty() {
            let counts = summary
                .algorithm_counts
                .iter()
                .map(|(algorithm, count)| format!("{algorithm}={count}"))
                .collect::<Vec<_>>()
                .join(",");
            let _ = writeln!(output, "  algorithms {counts}");
        }
        for file in audit.file_results() {
            let path = clean(&file.path().display().to_string());
            let _ = writeln!(
                output,
                "  file {path} language={} matches={} semantic={} findings={}",
                file.language().as_str(),
                file.matches().len(),
                file.matches()
                    .iter()
                    .filter(|entry| entry.semantic())
                    .count(),
                file.findings().len()
            );
            for finding in file.findings() {
                let _ = writeln!(
                    output,
                    "    [{}] {}: {}",
                    finding.severity().as_str(),
                    finding.code(),
                    clean(finding.detail())
                );
            }
            for entry in file.matches().iter().filter(|entry| entry.semantic()) {
                let _ = writeln!(
                    output,
                    "    semantic {} at line {} via {} ({})",
                    entry.algorithm(),
                    entry.line(),
                    entry.resolved_variable().unwrap_or("none"),
                    clean(entry.pattern())
                );
            }
            for entry in file.matches().iter().filter(|entry| entry.pqc()) {
                let _ = writeln!(
                    output,
                    "    pqc {} at line {} ({})",
                    entry.algorithm(),
                    entry.line(),
                    clean(entry.pattern())
                );
            }
        }
    }
    output
}

/// Renders source audits as JSON.
#[inline]
#[must_use]
#[allow(clippy::too_many_lines)] // One complete source-audit JSON projection.
pub fn render_json_report(results: &[CodeAuditResult]) -> String {
    let entries = results
        .iter()
        .map(|result| {
            let audit = result.audit();
            let summary = summarize(audit);
            let files = audit
                .file_results()
                .iter()
                .map(|file| {
                    JsonValue::Object(vec![
                        (
                            "path".to_owned(),
                            string(&file.path().display().to_string()),
                        ),
                        ("language".to_owned(), string(file.language().as_str())),
                        ("bytes".to_owned(), JsonValue::Number(file.bytes())),
                        (
                            "matches".to_owned(),
                            JsonValue::Array(
                                file.matches()
                                    .iter()
                                    .map(|entry| {
                                        JsonValue::Object(vec![
                                            ("algorithm".to_owned(), string(entry.algorithm())),
                                            ("pattern".to_owned(), string(entry.pattern())),
                                            (
                                                "line".to_owned(),
                                                JsonValue::Number(
                                                    u64::try_from(entry.line()).unwrap_or(u64::MAX),
                                                ),
                                            ),
                                            ("weak".to_owned(), JsonValue::Bool(entry.weak())),
                                            ("pqc".to_owned(), JsonValue::Bool(entry.pqc())),
                                            (
                                                "confidence".to_owned(),
                                                string(entry.confidence().as_str()),
                                            ),
                                            (
                                                "semantic".to_owned(),
                                                JsonValue::Bool(entry.semantic()),
                                            ),
                                            (
                                                "resolved_variable".to_owned(),
                                                entry
                                                    .resolved_variable()
                                                    .map_or(JsonValue::Null, string),
                                            ),
                                        ])
                                    })
                                    .collect(),
                            ),
                        ),
                        (
                            "findings".to_owned(),
                            JsonValue::Array(file.findings().iter().map(finding_json).collect()),
                        ),
                    ])
                })
                .collect();
            JsonValue::Object(vec![
                (
                    "roots".to_owned(),
                    JsonValue::Array(
                        result
                            .roots()
                            .iter()
                            .map(|root| string(&root.display().to_string()))
                            .collect(),
                    ),
                ),
                (
                    "files".to_owned(),
                    JsonValue::Number(u64::try_from(audit.files()).unwrap_or(u64::MAX)),
                ),
                ("bytes".to_owned(), JsonValue::Number(audit.bytes())),
                (
                    "directories".to_owned(),
                    JsonValue::Number(u64::try_from(audit.directories()).unwrap_or(u64::MAX)),
                ),
                (
                    "skipped_symlinks".to_owned(),
                    JsonValue::Number(u64::try_from(audit.skipped_symlinks()).unwrap_or(u64::MAX)),
                ),
                (
                    "skipped_large".to_owned(),
                    JsonValue::Number(u64::try_from(audit.skipped_large()).unwrap_or(u64::MAX)),
                ),
                (
                    "unreadable".to_owned(),
                    JsonValue::Number(u64::try_from(audit.unreadable()).unwrap_or(u64::MAX)),
                ),
                (
                    "limit_reached".to_owned(),
                    JsonValue::Bool(audit.limit_reached()),
                ),
                (
                    "weak_matches".to_owned(),
                    JsonValue::Number(u64::try_from(summary.weak).unwrap_or(u64::MAX)),
                ),
                (
                    "pqc_matches".to_owned(),
                    JsonValue::Number(u64::try_from(summary.pqc).unwrap_or(u64::MAX)),
                ),
                (
                    "semantic_matches".to_owned(),
                    JsonValue::Number(u64::try_from(summary.semantic).unwrap_or(u64::MAX)),
                ),
                (
                    "confidence_high".to_owned(),
                    JsonValue::Number(u64::try_from(summary.confidence_high).unwrap_or(u64::MAX)),
                ),
                (
                    "confidence_medium".to_owned(),
                    JsonValue::Number(u64::try_from(summary.confidence_medium).unwrap_or(u64::MAX)),
                ),
                (
                    "confidence_low".to_owned(),
                    JsonValue::Number(u64::try_from(summary.confidence_low).unwrap_or(u64::MAX)),
                ),
                (
                    "algorithm_counts".to_owned(),
                    JsonValue::Array(
                        summary
                            .algorithm_counts
                            .iter()
                            .map(|(algorithm, count)| {
                                JsonValue::Object(vec![
                                    ("algorithm".to_owned(), string(algorithm)),
                                    (
                                        "count".to_owned(),
                                        JsonValue::Number(
                                            u64::try_from(*count).unwrap_or(u64::MAX),
                                        ),
                                    ),
                                ])
                            })
                            .collect(),
                    ),
                ),
                ("file_results".to_owned(), JsonValue::Array(files)),
            ])
        })
        .collect();

    render_json(&JsonValue::Array(entries))
}

struct Summary {
    algorithm_counts: Vec<(String, usize)>,
    weak: usize,
    pqc: usize,
    semantic: usize,
    confidence_high: usize,
    confidence_medium: usize,
    confidence_low: usize,
}

fn summarize(audit: &CodeAudit) -> Summary {
    let mut counts = BTreeMap::new();
    let mut summary = Summary {
        algorithm_counts: Vec::new(),
        weak: 0,
        pqc: 0,
        semantic: 0,
        confidence_high: 0,
        confidence_medium: 0,
        confidence_low: 0,
    };
    for file in audit.file_results() {
        for entry in file.matches() {
            if entry.weak() {
                summary.weak = summary.weak.saturating_add(1);
            }
            if entry.pqc() {
                summary.pqc = summary.pqc.saturating_add(1);
            }
            if entry.semantic() {
                summary.semantic = summary.semantic.saturating_add(1);
            }
            match entry.confidence() {
                crate::code_audit::Confidence::High => {
                    summary.confidence_high = summary.confidence_high.saturating_add(1);
                }
                crate::code_audit::Confidence::Medium => {
                    summary.confidence_medium = summary.confidence_medium.saturating_add(1);
                }
                crate::code_audit::Confidence::Low => {
                    summary.confidence_low = summary.confidence_low.saturating_add(1);
                }
            }
            let count = counts
                .entry(entry.algorithm().to_owned())
                .or_insert(0_usize);
            *count = count.saturating_add(1);
        }
    }
    summary.algorithm_counts = counts.into_iter().collect();
    summary
}

fn finding_json(finding: &CodeFinding) -> JsonValue {
    JsonValue::Object(vec![
        ("code".to_owned(), string(finding.code())),
        ("severity".to_owned(), string(finding.severity().as_str())),
        ("title".to_owned(), string(finding.title())),
        ("detail".to_owned(), string(finding.detail())),
    ])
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

    use super::{CodeAuditResult, render_json_report, render_text};
    use crate::code_audit::audit_source_paths;
    use std::fs;
    use std::path::PathBuf;
    use std::time::{SystemTime, UNIX_EPOCH};

    fn temp_dir() -> PathBuf {
        let stamp = SystemTime::now()
            .duration_since(UNIX_EPOCH)
            .unwrap()
            .as_nanos();
        let path = std::env::temp_dir().join(format!("sk3w3r-code-report-{stamp}"));
        fs::create_dir(&path).unwrap();
        path
    }

    #[test]
    fn renders_source_audit_results() {
        let root = temp_dir();
        fs::write(
            root.join("a.rs"),
            "use sha1::Sha1;\nlet k = ml_kem::keygen();\n",
        )
        .unwrap();
        let audit = audit_source_paths(std::slice::from_ref(&root)).unwrap();
        let results = vec![CodeAuditResult::new(vec![root.clone()], audit)];
        let text = render_text(&results);
        assert!(text.starts_with("code-audit roots="));
        assert!(text.contains("source_sha1"));
        let json = render_json_report(&results);
        assert!(json.starts_with("[{\"roots\":["));
        assert!(json.contains("\"pqc_matches\":1"));
        fs::remove_dir_all(root).unwrap();
    }
}
