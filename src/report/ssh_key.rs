//! OpenSSH public-key reports.

use std::fmt::Write as _;
use std::path::{Path, PathBuf};

use crate::report::json::{JsonValue, render as render_json};
use crate::sanitize::strip_terminal_controls;
use crate::ssh_key::SshKeyFile;

/// One SSH key file and its audited keys.
#[derive(Debug)]
#[non_exhaustive]
pub struct SshKeyFileResult {
    path: PathBuf,
    file: SshKeyFile,
}

impl SshKeyFileResult {
    /// Creates an SSH-key result.
    #[inline]
    #[must_use]
    pub const fn new(path: PathBuf, file: SshKeyFile) -> Self {
        Self { path, file }
    }

    /// Returns the source path.
    #[inline]
    #[must_use]
    pub fn path(&self) -> &Path {
        &self.path
    }

    /// Returns the audited file.
    #[inline]
    #[must_use]
    pub const fn file(&self) -> &SshKeyFile {
        &self.file
    }
}

/// Renders SSH-key results as terminal text.
#[inline]
#[must_use]
pub fn render_text(results: &[SshKeyFileResult]) -> String {
    let mut output = String::new();
    for result in results {
        let path = clean(&result.path.display().to_string());
        let _ = writeln!(
            output,
            "{path} keys={} warnings={}",
            result.file().keys().len(),
            result.file().warnings().len()
        );
        for warning in result.file().warnings() {
            let _ = writeln!(output, "  warning: {}", clean(warning));
        }
        for key in result.file().keys() {
            let bits = key
                .key_bits()
                .map_or_else(|| "-".to_owned(), |bits| bits.to_string());
            let _ = writeln!(
                output,
                "  ssh-key type={} algorithm={} bits={bits} curve={} cert={} fingerprint={} comment={}",
                clean(key.key_type()),
                clean(key.key_algorithm()),
                clean(key.curve().unwrap_or("-")),
                if key.certificate() { "yes" } else { "no" },
                clean(key.fingerprint()),
                clean(key.comment().unwrap_or("-"))
            );
            for finding in key.findings() {
                let _ = writeln!(
                    output,
                    "    [{}] {}: {}",
                    finding.severity().as_str(),
                    finding.code(),
                    clean(finding.detail())
                );
            }
        }
    }
    output
}

/// Renders SSH-key results as JSON.
#[inline]
#[must_use]
pub fn render_json_report(results: &[SshKeyFileResult]) -> String {
    let entries = results
        .iter()
        .map(|result| {
            JsonValue::Object(vec![
                (
                    "path".to_owned(),
                    string(&result.path.display().to_string()),
                ),
                (
                    "keys".to_owned(),
                    JsonValue::Array(
                        result
                            .file()
                            .keys()
                            .iter()
                            .map(|key| {
                                JsonValue::Object(vec![
                                    ("key_type".to_owned(), string(key.key_type())),
                                    ("key_algorithm".to_owned(), string(key.key_algorithm())),
                                    (
                                        "key_bits".to_owned(),
                                        key.key_bits().map_or(JsonValue::Null, |bits| {
                                            JsonValue::Number(
                                                u64::try_from(bits).unwrap_or(u64::MAX),
                                            )
                                        }),
                                    ),
                                    ("curve".to_owned(), string(key.curve().unwrap_or("-"))),
                                    ("certificate".to_owned(), JsonValue::Bool(key.certificate())),
                                    ("fingerprint".to_owned(), string(key.fingerprint())),
                                    ("comment".to_owned(), string(key.comment().unwrap_or("-"))),
                                    (
                                        "findings".to_owned(),
                                        JsonValue::Array(
                                            key.findings()
                                                .iter()
                                                .map(|finding| {
                                                    JsonValue::Object(vec![
                                                        ("code".to_owned(), string(finding.code())),
                                                        (
                                                            "severity".to_owned(),
                                                            string(finding.severity().as_str()),
                                                        ),
                                                        (
                                                            "title".to_owned(),
                                                            string(finding.title()),
                                                        ),
                                                        (
                                                            "detail".to_owned(),
                                                            string(finding.detail()),
                                                        ),
                                                    ])
                                                })
                                                .collect(),
                                        ),
                                    ),
                                ])
                            })
                            .collect(),
                    ),
                ),
                (
                    "warnings".to_owned(),
                    JsonValue::Array(
                        result
                            .file()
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

    use super::{SshKeyFileResult, render_json_report, render_text};
    use crate::ssh_key::audit_ssh_key_file;

    #[test]
    fn renders_ssh_key_results() {
        let file =
            audit_ssh_key_file(include_bytes!("../../tests/fixtures/ssh_ca.pub")).expect("ssh key");
        let results = vec![SshKeyFileResult::new("authorized_keys".into(), file)];
        let text = render_text(&results);
        assert!(text.starts_with("authorized_keys keys=1"));
        assert!(text.contains("algorithm=ssh-ed25519"));
        let json = render_json_report(&results);
        assert!(json.starts_with("[{\"path\":\"authorized_keys\""));
        assert!(json.contains("\"key_bits\":256"));
    }
}
