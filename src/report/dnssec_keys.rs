//! DNSSEC key-file reports.

use std::fmt::Write as _;
use std::path::{Path, PathBuf};

use crate::dnssec_keys::{DnskeyRecord, DnssecKeyAudit, DnssecKeyFinding, DsKeyRecord};
use crate::report::json::{JsonValue, render as render_json};
use crate::sanitize::strip_terminal_controls;

/// One DNSSEC key file and its inventory.
#[derive(Debug)]
#[non_exhaustive]
pub struct DnssecKeyFileResult {
    path: PathBuf,
    audit: DnssecKeyAudit,
}

impl DnssecKeyFileResult {
    /// Creates a DNSSEC key-file result.
    #[inline]
    #[must_use]
    pub const fn new(path: PathBuf, audit: DnssecKeyAudit) -> Self {
        Self { path, audit }
    }

    /// Returns the source path.
    #[inline]
    #[must_use]
    pub fn path(&self) -> &Path {
        &self.path
    }

    /// Returns the parsed audit.
    #[inline]
    #[must_use]
    pub const fn audit(&self) -> &DnssecKeyAudit {
        &self.audit
    }
}

/// Renders DNSSEC key-file results as terminal text.
#[inline]
#[must_use]
pub fn render_text(results: &[DnssecKeyFileResult]) -> String {
    let mut output = String::new();
    for result in results {
        let path = clean(&result.path.display().to_string());
        let _ = writeln!(
            output,
            "{path} dnskeys={} ds={} warnings={}",
            result.audit().dnskeys().len(),
            result.audit().ds().len(),
            result.audit().warnings().len()
        );
        for warning in result.audit().warnings() {
            let _ = writeln!(output, "  warning: {}", clean(warning));
        }
        for key in result.audit().dnskeys() {
            let _ = writeln!(
                output,
                "  dnskey owner={} flags={} protocol={} alg={} key_tag={} key_len={} bits={} findings={}",
                clean(key.owner()),
                key.flags(),
                key.protocol(),
                key.algorithm(),
                key.key_tag(),
                key.key_len(),
                key.key_bits()
                    .map_or_else(|| "-".to_owned(), |bits| bits.to_string()),
                key.findings().len()
            );
            write_findings(&mut output, key.findings());
        }
        for ds in result.audit().ds() {
            let _ = writeln!(
                output,
                "  ds owner={} key_tag={} alg={} digest_type={} digest_len={} findings={}",
                clean(ds.owner()),
                ds.key_tag(),
                ds.algorithm(),
                ds.digest_type(),
                ds.digest_len(),
                ds.findings().len()
            );
            write_findings(&mut output, ds.findings());
        }
    }
    output
}

fn write_findings(output: &mut String, findings: &[DnssecKeyFinding]) {
    for finding in findings {
        let _ = writeln!(
            output,
            "    [{}] {}: {}",
            finding.severity().as_str(),
            clean(finding.code()),
            clean(finding.detail())
        );
    }
}

/// Renders DNSSEC key-file results as JSON.
#[inline]
#[must_use]
pub fn render_json_report(results: &[DnssecKeyFileResult]) -> String {
    let entries = results
        .iter()
        .map(|result| {
            JsonValue::Object(vec![
                (
                    "path".to_owned(),
                    string(&result.path.display().to_string()),
                ),
                (
                    "dnskeys".to_owned(),
                    JsonValue::Array(result.audit().dnskeys().iter().map(dnskey_json).collect()),
                ),
                (
                    "ds".to_owned(),
                    JsonValue::Array(result.audit().ds().iter().map(ds_json).collect()),
                ),
                (
                    "warnings".to_owned(),
                    JsonValue::Array(
                        result
                            .audit()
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

fn dnskey_json(key: &DnskeyRecord) -> JsonValue {
    JsonValue::Object(vec![
        ("owner".to_owned(), string(key.owner())),
        (
            "flags".to_owned(),
            JsonValue::Number(u64::from(key.flags())),
        ),
        (
            "protocol".to_owned(),
            JsonValue::Number(u64::from(key.protocol())),
        ),
        (
            "algorithm".to_owned(),
            JsonValue::Number(u64::from(key.algorithm())),
        ),
        ("algorithm_name".to_owned(), string(key.algorithm_name())),
        (
            "key_tag".to_owned(),
            JsonValue::Number(u64::from(key.key_tag())),
        ),
        (
            "key_len".to_owned(),
            JsonValue::Number(u64::try_from(key.key_len()).unwrap_or(u64::MAX)),
        ),
        (
            "key_bits".to_owned(),
            key.key_bits().map_or(JsonValue::Null, |bits| {
                JsonValue::Number(u64::try_from(bits).unwrap_or(u64::MAX))
            }),
        ),
        (
            "findings".to_owned(),
            JsonValue::Array(key.findings().iter().map(finding_json).collect()),
        ),
    ])
}

fn ds_json(ds: &DsKeyRecord) -> JsonValue {
    JsonValue::Object(vec![
        ("owner".to_owned(), string(ds.owner())),
        (
            "key_tag".to_owned(),
            JsonValue::Number(u64::from(ds.key_tag())),
        ),
        (
            "algorithm".to_owned(),
            JsonValue::Number(u64::from(ds.algorithm())),
        ),
        ("algorithm_name".to_owned(), string(ds.algorithm_name())),
        (
            "digest_type".to_owned(),
            JsonValue::Number(u64::from(ds.digest_type())),
        ),
        ("digest_type_name".to_owned(), string(ds.digest_type_name())),
        (
            "digest_len".to_owned(),
            JsonValue::Number(u64::try_from(ds.digest_len()).unwrap_or(u64::MAX)),
        ),
        (
            "findings".to_owned(),
            JsonValue::Array(ds.findings().iter().map(finding_json).collect()),
        ),
    ])
}

fn finding_json(finding: &DnssecKeyFinding) -> JsonValue {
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
    #![allow(
        clippy::arithmetic_side_effects,
        clippy::expect_used,
        clippy::indexing_slicing,
        clippy::panic,
        clippy::unwrap_used
    )]

    use super::{DnssecKeyFileResult, render_json_report, render_text};
    use crate::dnssec_keys::audit_dnssec_key_file;

    const SAMPLE: &str = "\
. 3600 IN DNSKEY 257 3 15 AAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAA=
. 3600 IN DS 12345 15 2 AAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAA
";

    #[test]
    fn renders_dnssec_key_inventory() {
        let audit = audit_dnssec_key_file(SAMPLE.as_bytes()).expect("dnssec");
        let results = vec![DnssecKeyFileResult::new("keys.zone".into(), audit)];
        let text = render_text(&results);
        assert!(text.starts_with("keys.zone dnskeys=1 ds=1"), "{text}");
        assert!(text.contains("alg=15"), "{text}");
        assert!(text.contains("digest_type=2"), "{text}");
        let json = render_json_report(&results);
        assert!(json.starts_with("[{\"path\":\"keys.zone\""), "{json}");
        assert!(json.contains("\"algorithm_name\":\"ED25519\""), "{json}");
    }
}
