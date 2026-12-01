//! Detached CMS/S/MIME signature reports.

use std::fmt::Write as _;
use std::path::{Path, PathBuf};

use crate::cms::{CmsAudit, CmsVerification};
use crate::report::json::{JsonValue, render as render_json};
use crate::sanitize::strip_terminal_controls;

/// One CMS verification result.
#[derive(Debug)]
#[non_exhaustive]
pub struct CmsFileResult {
    signature_path: PathBuf,
    data_path: PathBuf,
    audit: CmsAudit,
}

impl CmsFileResult {
    /// Creates a CMS result.
    #[inline]
    #[must_use]
    pub const fn new(signature_path: PathBuf, data_path: PathBuf, audit: CmsAudit) -> Self {
        Self {
            signature_path,
            data_path,
            audit,
        }
    }

    /// Returns the signature path.
    #[inline]
    #[must_use]
    pub fn signature_path(&self) -> &Path {
        &self.signature_path
    }

    /// Returns the signed-data path.
    #[inline]
    #[must_use]
    pub fn data_path(&self) -> &Path {
        &self.data_path
    }

    /// Returns the verification audit.
    #[inline]
    #[must_use]
    pub const fn audit(&self) -> &CmsAudit {
        &self.audit
    }
}

/// Renders CMS results as terminal text.
#[inline]
#[must_use]
pub fn render_text(results: &[CmsFileResult]) -> String {
    let mut output = String::new();
    for result in results {
        let signature = clean(&result.signature_path.display().to_string());
        let data = clean(&result.data_path.display().to_string());
        let audit = result.audit();
        let _ = writeln!(
            output,
            "{signature} data={data} signers={} certificates={} verify={} warnings={}",
            audit.signers(),
            audit.certificates(),
            audit.verification().as_str(),
            audit.warnings().len()
        );
        for warning in audit.warnings() {
            let _ = writeln!(output, "  warning: {}", clean(warning));
        }
    }
    output
}

/// Renders CMS results as JSON.
#[inline]
#[must_use]
pub fn render_json_report(results: &[CmsFileResult]) -> String {
    let entries = results
        .iter()
        .map(|result| {
            let audit = result.audit();
            JsonValue::Object(vec![
                (
                    "signature".to_owned(),
                    string(&result.signature_path.display().to_string()),
                ),
                (
                    "data".to_owned(),
                    string(&result.data_path.display().to_string()),
                ),
                (
                    "signers".to_owned(),
                    JsonValue::Number(u64::try_from(audit.signers()).unwrap_or(u64::MAX)),
                ),
                (
                    "certificates".to_owned(),
                    JsonValue::Number(u64::try_from(audit.certificates()).unwrap_or(u64::MAX)),
                ),
                (
                    "verification".to_owned(),
                    string(audit.verification().as_str()),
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

/// Returns a verification label for a result.
#[inline]
#[must_use]
pub const fn verification_label(verification: CmsVerification) -> &'static str {
    verification.as_str()
}

#[cfg(test)]
mod tests {
    #![allow(clippy::expect_used, clippy::panic, clippy::unwrap_used)]

    use super::{CmsFileResult, render_json_report, render_text};
    use crate::cms::verify_cms_detached;

    #[test]
    fn renders_cms_result() {
        let audit = verify_cms_detached(
            include_bytes!("../../tests/fixtures/cms_rsa_sig.der"),
            include_bytes!("../../tests/fixtures/cms_data.txt"),
        )
        .expect("cms");
        let results = vec![CmsFileResult::new(
            "sig.der".into(),
            "data.txt".into(),
            audit,
        )];
        let text = render_text(&results);
        assert!(text.contains("verify=verified"), "{text}");
        let json = render_json_report(&results);
        assert!(json.starts_with("[{\"signature\":\"sig.der\""), "{json}");
        assert!(json.contains("\"verification\":\"verified\""), "{json}");
    }
}
