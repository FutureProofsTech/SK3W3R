//! Host key-material inventory reports.

use std::fmt::Write as _;

use crate::host_key_audit::{HostKeyAudit, HostKeyFile, HostKeyFinding};
use crate::report::json::{JsonValue, render as render_json};
use crate::sanitize::strip_terminal_controls;

/// One host key-material audit.
#[derive(Debug)]
#[non_exhaustive]
pub struct HostKeyResult {
    audit: HostKeyAudit,
}

impl HostKeyResult {
    /// Creates a result.
    #[inline]
    #[must_use]
    pub const fn new(audit: HostKeyAudit) -> Self {
        Self { audit }
    }

    /// Returns the audit.
    #[inline]
    #[must_use]
    pub const fn audit(&self) -> &HostKeyAudit {
        &self.audit
    }
}

/// Renders host key inventories as terminal text.
#[inline]
#[must_use]
pub fn render_text(result: &HostKeyResult) -> String {
    let audit = result.audit();
    let mut output = format!(
        "host-key root={} files={} key_files={} symlinks={} large={} warnings={}\n",
        clean(&audit.root().display().to_string()),
        audit.files(),
        audit.key_files().len(),
        audit.skipped_symlinks(),
        audit.skipped_large(),
        audit.warnings().len()
    );
    for warning in audit.warnings() {
        let _ = writeln!(output, "  warning: {}", clean(warning));
    }
    for file in audit.key_files() {
        let _ = writeln!(
            output,
            "  key path={} kind={} encrypted={} size={} findings={}",
            clean(&file.path().display().to_string()),
            file.kind().as_str(),
            file.encrypted(),
            file.size(),
            file.findings().len()
        );
        for finding in file.findings() {
            let _ = writeln!(
                output,
                "    [{}] {}: {}",
                finding.severity().as_str(),
                clean(finding.code()),
                clean(finding.detail())
            );
        }
    }
    output
}

/// Renders host key inventories as JSON.
#[inline]
#[must_use]
pub fn render_json_report(result: &HostKeyResult) -> String {
    let audit = result.audit();
    render_json(&JsonValue::Object(vec![
        (
            "root".to_owned(),
            string(&audit.root().display().to_string()),
        ),
        (
            "files".to_owned(),
            JsonValue::Number(u64::try_from(audit.files()).unwrap_or(u64::MAX)),
        ),
        (
            "key_files".to_owned(),
            JsonValue::Array(audit.key_files().iter().map(file_json).collect()),
        ),
        (
            "symlinks".to_owned(),
            JsonValue::Number(u64::try_from(audit.skipped_symlinks()).unwrap_or(u64::MAX)),
        ),
        (
            "large".to_owned(),
            JsonValue::Number(u64::try_from(audit.skipped_large()).unwrap_or(u64::MAX)),
        ),
        (
            "warnings".to_owned(),
            JsonValue::Array(
                audit
                    .warnings()
                    .iter()
                    .map(|warning| string(warning))
                    .collect(),
            ),
        ),
    ]))
}

fn file_json(file: &HostKeyFile) -> JsonValue {
    JsonValue::Object(vec![
        (
            "path".to_owned(),
            string(&file.path().display().to_string()),
        ),
        ("kind".to_owned(), string(file.kind().as_str())),
        ("encrypted".to_owned(), JsonValue::Bool(file.encrypted())),
        ("size".to_owned(), JsonValue::Number(file.size())),
        (
            "findings".to_owned(),
            JsonValue::Array(file.findings().iter().map(finding_json).collect()),
        ),
    ])
}

fn finding_json(finding: &HostKeyFinding) -> JsonValue {
    JsonValue::Object(vec![
        ("code".to_owned(), string(finding.code())),
        ("title".to_owned(), string(finding.title())),
        ("severity".to_owned(), string(finding.severity().as_str())),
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
    #![allow(clippy::expect_used, clippy::panic, clippy::unwrap_used)]

    use super::{HostKeyResult, render_text};
    use crate::host_key_audit::audit_host_keys;
    use std::fs;
    use std::path::PathBuf;
    use std::time::{SystemTime, UNIX_EPOCH};

    #[test]
    fn renders_host_key_inventory() {
        let stamp = SystemTime::now()
            .duration_since(UNIX_EPOCH)
            .unwrap()
            .as_nanos();
        let root: PathBuf = std::env::temp_dir().join(format!("sk3w3r-hk-report-{stamp}"));
        fs::create_dir(&root).unwrap();
        fs::write(
            root.join("id_ed25519"),
            b"-----BEGIN OPENSSH PRIVATE KEY-----\nAAAA\n-----END OPENSSH PRIVATE KEY-----\n",
        )
        .unwrap();
        let audit = audit_host_keys(&root).expect("host keys");
        let result = HostKeyResult::new(audit);
        let text = render_text(&result);
        assert!(text.contains("key_files=1"), "{text}");
        assert!(text.contains("kind=openssh-private-key"), "{text}");
        fs::remove_dir_all(root).unwrap();
    }
}
