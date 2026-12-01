//! `OpenPGP` public-key inventory reports.

use std::fmt::Write as _;
use std::path::{Path, PathBuf};

use crate::openpgp::{OpenPgpDocument, OpenPgpFinding, OpenPgpIntroduction, OpenPgpVerification};
use crate::report::json::{JsonValue, render as render_json};
use crate::sanitize::strip_terminal_controls;

/// One `OpenPGP` file and its audit.
#[derive(Debug)]
#[non_exhaustive]
pub struct OpenPgpFileResult {
    path: PathBuf,
    document: OpenPgpDocument,
    verification: Option<OpenPgpVerification>,
    introductions: Vec<OpenPgpIntroduction>,
}

impl OpenPgpFileResult {
    /// Creates an `OpenPGP` result.
    #[inline]
    #[must_use]
    pub const fn new(path: PathBuf, document: OpenPgpDocument) -> Self {
        Self {
            path,
            document,
            verification: None,
            introductions: Vec::new(),
        }
    }

    /// Creates an `OpenPGP` result with detached-signature verification.
    #[inline]
    #[must_use]
    pub const fn with_verification(
        path: PathBuf,
        document: OpenPgpDocument,
        verification: OpenPgpVerification,
    ) -> Self {
        Self {
            path,
            document,
            verification: Some(verification),
            introductions: Vec::new(),
        }
    }

    /// Creates an `OpenPGP` result with trusted-introducer certifications.
    #[inline]
    #[must_use]
    pub const fn new_with_introductions(
        path: PathBuf,
        document: OpenPgpDocument,
        introductions: Vec<OpenPgpIntroduction>,
    ) -> Self {
        Self {
            path,
            document,
            verification: None,
            introductions,
        }
    }

    /// Returns the source path.
    #[inline]
    #[must_use]
    pub fn path(&self) -> &Path {
        &self.path
    }

    /// Returns the parsed document.
    #[inline]
    #[must_use]
    pub const fn document(&self) -> &OpenPgpDocument {
        &self.document
    }

    /// Returns the detached-signature result when verification was requested.
    #[inline]
    #[must_use]
    pub const fn verification(&self) -> Option<OpenPgpVerification> {
        self.verification
    }

    /// Returns verified direct introducer certifications.
    #[inline]
    #[must_use]
    pub fn introductions(&self) -> &[OpenPgpIntroduction] {
        &self.introductions
    }

    /// Attaches verified introducer certifications.
    #[inline]
    #[must_use]
    pub fn with_introductions(mut self, introductions: Vec<OpenPgpIntroduction>) -> Self {
        self.introductions = introductions;
        self
    }
}

/// Renders `OpenPGP` results as terminal text.
#[inline]
#[must_use]
pub fn render_text(results: &[OpenPgpFileResult]) -> String {
    let mut output = String::new();
    for result in results {
        let path = clean(&result.path.display().to_string());
        let document = result.document();
        let _ = writeln!(
            output,
            "{path} keys={} subkeys={} user_ids={} signatures={} verified_signatures={} revoked_keys={} introductions={} warnings={} verify={}",
            document.keys().iter().filter(|key| !key.subkey()).count(),
            document.keys().iter().filter(|key| key.subkey()).count(),
            document.user_ids().len(),
            document.signature_packets(),
            document.verified_signatures(),
            document.keys().iter().filter(|key| key.revoked()).count(),
            result.introductions().len(),
            document.warnings().len(),
            result
                .verification()
                .map_or("-", |verification| verification.as_str())
        );
        for user_id in document.user_ids() {
            let _ = writeln!(output, "  uid {}", clean(user_id));
        }
        for key in document.keys() {
            let _ = writeln!(
                output,
                "  key version={} algorithm={} bits={} curve={} created={} expires={} subkey={} secret={} revoked={} revocation={} self_signed={} id={} fingerprint={}",
                key.version(),
                key.algorithm_name(),
                key.key_bits()
                    .map_or_else(|| "-".to_owned(), |bits| bits.to_string()),
                clean(key.curve().unwrap_or("-")),
                key.created(),
                key.expires()
                    .map_or_else(|| "-".to_owned(), |value| value.to_string()),
                if key.subkey() { "yes" } else { "no" },
                if key.secret() { "yes" } else { "no" },
                if key.revoked() { "yes" } else { "no" },
                key.revocation_status()
                    .map_or("-", crate::openpgp::OpenPgpSignatureStatus::as_str),
                if key.self_signed() { "yes" } else { "no" },
                key.key_id(),
                key.fingerprint()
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
        for signature in document.revocation_signatures() {
            let _ = writeln!(
                output,
                "  revocation type=0x{:02x} issuer={} status={} reason={}",
                signature.signature_type(),
                clean(signature.issuer().unwrap_or("-")),
                signature.status().as_str(),
                signature
                    .revocation_reason()
                    .map_or_else(|| "-".to_owned(), |reason| reason.to_string())
            );
        }
        for introduction in result.introductions() {
            let _ = writeln!(
                output,
                "  introduced uid={} by={} fingerprint={} depth={} path={}",
                clean(introduction.user_id()),
                clean(introduction.signer_key_id()),
                introduction.signer_fingerprint(),
                introduction.depth(),
                introduction.path().join(",")
            );
        }
        for warning in document.warnings() {
            let _ = writeln!(output, "  warning: {}", clean(warning));
        }
    }
    output
}

/// Renders `OpenPGP` results as JSON.
#[inline]
#[allow(clippy::too_many_lines)] // Complete OpenPGP JSON projection.
#[must_use]
pub fn render_json_report(results: &[OpenPgpFileResult]) -> String {
    let entries = results
        .iter()
        .map(|result| {
            let document = result.document();
            JsonValue::Object(vec![
                (
                    "path".to_owned(),
                    string(&result.path.display().to_string()),
                ),
                (
                    "user_ids".to_owned(),
                    JsonValue::Array(
                        document
                            .user_ids()
                            .iter()
                            .map(|user_id| string(user_id))
                            .collect(),
                    ),
                ),
                (
                    "signature_packets".to_owned(),
                    JsonValue::Number(
                        u64::try_from(document.signature_packets()).unwrap_or(u64::MAX),
                    ),
                ),
                (
                    "verification".to_owned(),
                    result
                        .verification()
                        .map_or(JsonValue::Null, |verification| {
                            string(verification.as_str())
                        }),
                ),
                (
                    "verified_signatures".to_owned(),
                    JsonValue::Number(
                        u64::try_from(document.verified_signatures()).unwrap_or(u64::MAX),
                    ),
                ),
                (
                    "introductions".to_owned(),
                    JsonValue::Array(
                        result
                            .introductions()
                            .iter()
                            .map(|introduction| {
                                JsonValue::Object(vec![
                                    ("user_id".to_owned(), string(introduction.user_id())),
                                    (
                                        "signer_key_id".to_owned(),
                                        string(introduction.signer_key_id()),
                                    ),
                                    (
                                        "signer_fingerprint".to_owned(),
                                        string(introduction.signer_fingerprint()),
                                    ),
                                    (
                                        "depth".to_owned(),
                                        JsonValue::Number(
                                            u64::try_from(introduction.depth()).unwrap_or(u64::MAX),
                                        ),
                                    ),
                                    (
                                        "path".to_owned(),
                                        JsonValue::Array(
                                            introduction
                                                .path()
                                                .iter()
                                                .map(|value| string(value))
                                                .collect(),
                                        ),
                                    ),
                                ])
                            })
                            .collect(),
                    ),
                ),
                (
                    "revocations".to_owned(),
                    JsonValue::Array(
                        document
                            .revocation_signatures()
                            .map(signature_json)
                            .collect(),
                    ),
                ),
                (
                    "keys".to_owned(),
                    JsonValue::Array(document.keys().iter().map(key_json).collect()),
                ),
                (
                    "warnings".to_owned(),
                    JsonValue::Array(
                        document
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

fn key_json(key: &crate::openpgp::OpenPgpKey) -> JsonValue {
    JsonValue::Object(vec![
        (
            "version".to_owned(),
            JsonValue::Number(u64::from(key.version())),
        ),
        (
            "algorithm".to_owned(),
            JsonValue::Number(u64::from(key.algorithm())),
        ),
        ("algorithm_name".to_owned(), string(key.algorithm_name())),
        (
            "key_bits".to_owned(),
            key.key_bits().map_or(JsonValue::Null, |bits| {
                JsonValue::Number(u64::try_from(bits).unwrap_or(u64::MAX))
            }),
        ),
        ("curve".to_owned(), string(key.curve().unwrap_or("-"))),
        (
            "created".to_owned(),
            JsonValue::Number(u64::from(key.created())),
        ),
        (
            "expires".to_owned(),
            key.expires()
                .map_or(JsonValue::Null, |value| JsonValue::Number(u64::from(value))),
        ),
        ("subkey".to_owned(), JsonValue::Bool(key.subkey())),
        ("secret".to_owned(), JsonValue::Bool(key.secret())),
        ("revoked".to_owned(), JsonValue::Bool(key.revoked())),
        (
            "revocation".to_owned(),
            key.revocation_status()
                .map_or(JsonValue::Null, |status| string(status.as_str())),
        ),
        ("self_signed".to_owned(), JsonValue::Bool(key.self_signed())),
        ("key_id".to_owned(), string(key.key_id())),
        ("fingerprint".to_owned(), string(key.fingerprint())),
        (
            "findings".to_owned(),
            JsonValue::Array(key.findings().iter().map(finding_json).collect()),
        ),
    ])
}

fn signature_json(signature: &crate::openpgp::OpenPgpSignature) -> JsonValue {
    JsonValue::Object(vec![
        (
            "type".to_owned(),
            JsonValue::Number(u64::from(signature.signature_type())),
        ),
        (
            "issuer".to_owned(),
            signature.issuer().map_or(JsonValue::Null, string),
        ),
        ("status".to_owned(), string(signature.status().as_str())),
        (
            "created".to_owned(),
            signature
                .created()
                .map_or(JsonValue::Null, |value| JsonValue::Number(u64::from(value))),
        ),
        (
            "reason".to_owned(),
            signature
                .revocation_reason()
                .map_or(JsonValue::Null, |value| JsonValue::Number(u64::from(value))),
        ),
    ])
}

fn finding_json(finding: &OpenPgpFinding) -> JsonValue {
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

    use super::{OpenPgpFileResult, render_json_report, render_text};
    use crate::openpgp::audit_openpgp;

    #[test]
    fn renders_openpgp_results() {
        let document =
            audit_openpgp(include_bytes!("../../tests/fixtures/openpgp_rsa.asc")).expect("openpgp");
        let results = vec![OpenPgpFileResult::new("pubkey.asc".into(), document)];
        let text = render_text(&results);
        assert!(text.starts_with("pubkey.asc keys=1"));
        assert!(text.contains("algorithm=RSA"));
        assert!(text.contains("uid SK3W3R Test"));
        let json = render_json_report(&results);
        assert!(json.starts_with("[{\"path\":\"pubkey.asc\""));
        assert!(json.contains("\"fingerprint\":"));
        assert!(json.contains("\"self_signed\":true"));
    }

    #[test]
    fn renders_verified_revocation() {
        let document = audit_openpgp(include_bytes!(
            "../../tests/fixtures/openpgp_revoked.pub.asc"
        ))
        .expect("openpgp");
        let results = vec![OpenPgpFileResult::new("revoked.asc".into(), document)];
        let text = render_text(&results);
        assert!(text.contains("revoked=yes"), "{text}");
        assert!(text.contains("revocation type=0x20"), "{text}");
        assert!(text.contains("openpgp_key_revoked"), "{text}");
        let json = render_json_report(&results);
        assert!(json.contains("\"revoked\":true"), "{json}");
        assert!(json.contains("\"status\":\"verified\""), "{json}");
    }
}
