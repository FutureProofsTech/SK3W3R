//! Bounded IaC/cloud crypto-policy inventory.
//!
//! This adapter scans Terraform, Kubernetes/Helm, `CloudFormation`, and JSON
//! templates for explicit TLS/cipher/verification settings. It does not
//! evaluate the `IaC` language or apply cloud-provider policy.

use crate::risk::Severity;

/// Maximum `IaC` file size accepted by the CLI.
pub const MAX_IAC_FILE_BYTES: usize = 64 * 1024 * 1024;
/// Maximum lines examined per file.
pub const MAX_IAC_LINES: usize = 200_000;
/// Maximum findings retained per file.
pub const MAX_IAC_FINDINGS: usize = 64;

/// Detected `IaC` format.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
#[non_exhaustive]
pub enum IacFormat {
    /// Terraform HCL.
    Terraform,
    /// Kubernetes YAML.
    Kubernetes,
    /// Helm template.
    Helm,
    /// `CloudFormation` YAML/JSON.
    CloudFormation,
    /// Generic JSON configuration.
    Json,
    /// AWS service configuration export.
    AwsService,
    /// GCP service configuration export.
    GcpService,
    /// Azure service configuration export.
    AzureService,
}

impl IacFormat {
    /// Returns the stable name.
    #[inline]
    #[must_use]
    pub const fn as_str(self) -> &'static str {
        match self {
            Self::Terraform => "terraform",
            Self::Kubernetes => "kubernetes",
            Self::Helm => "helm",
            Self::CloudFormation => "cloudformation",
            Self::Json => "json",
            Self::AwsService => "aws",
            Self::GcpService => "gcp",
            Self::AzureService => "azure",
        }
    }
}

/// One `IaC` finding.
#[derive(Debug, Clone, PartialEq, Eq)]
#[non_exhaustive]
pub struct IacFinding {
    code: &'static str,
    title: &'static str,
    severity: Severity,
    line: usize,
    detail: String,
}

impl IacFinding {
    /// Returns the stable code.
    #[inline]
    #[must_use]
    pub const fn code(&self) -> &'static str {
        self.code
    }

    /// Returns the short title.
    #[inline]
    #[must_use]
    pub const fn title(&self) -> &'static str {
        self.title
    }

    /// Returns the severity.
    #[inline]
    #[must_use]
    pub const fn severity(&self) -> Severity {
        self.severity
    }

    /// Returns the 1-based line number.
    #[inline]
    #[must_use]
    pub const fn line(&self) -> usize {
        self.line
    }

    /// Returns the detail.
    #[inline]
    #[must_use]
    pub fn detail(&self) -> &str {
        &self.detail
    }
}

/// Parsed `IaC` configuration.
#[derive(Debug)]
#[non_exhaustive]
pub struct IacAudit {
    format: IacFormat,
    lines: usize,
    findings: Vec<IacFinding>,
    warnings: Vec<String>,
}

impl IacAudit {
    /// Returns the detected format.
    #[inline]
    #[must_use]
    pub const fn format(&self) -> IacFormat {
        self.format
    }

    /// Returns the number of lines scanned.
    #[inline]
    #[must_use]
    pub const fn lines(&self) -> usize {
        self.lines
    }

    /// Returns findings.
    #[inline]
    #[must_use]
    pub fn findings(&self) -> &[IacFinding] {
        &self.findings
    }

    /// Returns non-fatal warnings.
    #[inline]
    #[must_use]
    pub fn warnings(&self) -> &[String] {
        &self.warnings
    }
}

/// Audits one IaC/cloud configuration file.
///
/// # Errors
///
/// Returns [`IacError`] for non-UTF-8 input, unknown formats, or a cap
/// violation.
#[inline]
#[must_use = "the result must be handled"]
pub fn audit_iac(path: &std::path::Path, data: &[u8]) -> Result<IacAudit, IacError> {
    if data.len() > MAX_IAC_FILE_BYTES {
        return Err(IacError::LimitExceeded("IaC file"));
    }
    let text = std::str::from_utf8(data).map_err(|_error| IacError::Invalid)?;
    let format = detect_format(path, text)?;
    let mut findings = Vec::new();
    let warnings = Vec::new();
    let mut lines = 0_usize;
    for (index, raw) in text.lines().enumerate() {
        if index >= MAX_IAC_LINES {
            return Err(IacError::LimitExceeded("IaC line"));
        }
        lines = lines.saturating_add(1);
        let line = raw.trim();
        if line.is_empty() || line.starts_with('#') || line.starts_with("//") {
            continue;
        }
        evaluate_line(line, index.saturating_add(1), &mut findings);
    }
    if findings.is_empty() && lines == 0 {
        return Err(IacError::Invalid);
    }
    Ok(IacAudit {
        format,
        lines,
        findings,
        warnings,
    })
}

#[allow(clippy::case_sensitive_file_extension_comparisons)]
fn detect_format(path: &std::path::Path, text: &str) -> Result<IacFormat, IacError> {
    let name = path
        .file_name()
        .and_then(std::ffi::OsStr::to_str)
        .unwrap_or("")
        .to_ascii_lowercase();
    let lower = text.to_ascii_lowercase();
    let format = if name.ends_with(".tf") || name.ends_with(".tfvars") {
        IacFormat::Terraform
    } else if name.ends_with(".json")
        || name.ends_with(".yaml")
        || name.ends_with(".yml")
        || name.ends_with(".template")
        || name.ends_with(".cfn")
    {
        if lower.contains("awstemplateformatversion") || lower.contains("aws::") {
            IacFormat::CloudFormation
        } else if lower.contains("googleapis.com")
            || lower.contains("google_compute")
            || lower.contains("\"gcp\"")
        {
            IacFormat::GcpService
        } else if lower.contains("microsoft.network")
            || lower.contains("management.azure.com")
            || lower.contains("\"azure\"")
        {
            IacFormat::AzureService
        } else if lower.contains("cloudfront")
            || lower.contains("amazonaws.com")
            || lower.contains("\"aws\"")
        {
            IacFormat::AwsService
        } else if name.ends_with(".yaml") || name.ends_with(".yml") {
            if lower.contains("{{") && lower.contains("}}") {
                IacFormat::Helm
            } else {
                IacFormat::Kubernetes
            }
        } else {
            IacFormat::Json
        }
    } else {
        return Err(IacError::Unsupported);
    };
    Ok(format)
}

fn evaluate_line(line: &str, line_number: usize, findings: &mut Vec<IacFinding>) {
    let lower = line.to_ascii_lowercase();
    if mentions_tls_version(&lower) && has_legacy_tls_token(&lower) {
        add_finding(
            findings,
            "iac_legacy_tls",
            "Legacy TLS version configured in IaC",
            Severity::High,
            line_number,
            format!("line {line_number} permits a legacy TLS version"),
        );
    }
    if (lower.contains("httpsonly")
        || lower.contains("enablehttpstrafficonly")
        || lower.contains("require_ssl")
        || lower.contains("force_ssl")
        || lower.contains("\"encrypted\""))
        && contains_any(&lower, &["false", ": 0"])
    {
        add_finding(
            findings,
            "iac_encryption_disabled",
            "Cloud service encryption disabled",
            Severity::High,
            line_number,
            format!("line {line_number} disables a transport or storage encryption control"),
        );
    }
    if mentions_cipher(&lower) && contains_any(&lower, &["3des", "rc4", "null", "export", "des"]) {
        add_finding(
            findings,
            "iac_weak_cipher",
            "Weak cipher configured in IaC",
            Severity::High,
            line_number,
            format!("line {line_number} configures a weak cipher policy"),
        );
    }
    if lower.contains("insecure_skip_verify") && contains_any(&lower, &["true", "1"]) {
        add_finding(
            findings,
            "iac_tls_verify_disabled",
            "TLS verification disabled in IaC",
            Severity::High,
            line_number,
            format!("line {line_number} disables TLS peer verification"),
        );
    }
    if (lower.contains("verify_ssl")
        || lower.contains("ssl_verify")
        || lower.contains("verify_tls")
        || lower.contains("verify_certificate"))
        && contains_any(&lower, &["false", "0"])
    {
        add_finding(
            findings,
            "iac_tls_verify_disabled",
            "TLS verification disabled in IaC",
            Severity::High,
            line_number,
            format!("line {line_number} disables TLS peer verification"),
        );
    }
    if (lower.contains("ssl_policy")
        || lower.contains("sslpolicy")
        || lower.contains("security_policy")
        || lower.contains("securitypolicy"))
        && contains_any(
            &lower,
            &[
                "elbsecuritypolicy-2015",
                "elbsecuritypolicy-2014",
                "elbsecuritypolicy-2016",
                "tls-1-0",
                "tls-1-1",
                "tlsv1",
                "tlsv1_0",
                "tlsv1_1",
            ],
        )
    {
        add_finding(
            findings,
            "iac_legacy_tls_policy",
            "Legacy managed TLS policy configured",
            Severity::High,
            line_number,
            format!("line {line_number} selects a legacy TLS policy"),
        );
    }
}

fn mentions_tls_version(line: &str) -> bool {
    line.contains("tls_version")
        || line.contains("min_tls")
        || line.contains("minimumtlsversion")
        || line.contains("minimum_tls_version")
        || line.contains("mintlsversion")
        || line.contains("minimumprotocolversion")
        || line.contains("minimum_protocol_version")
        || line.contains("minimum_protocol")
        || line.contains("ssl_protocols")
        || line.contains("ssl_protocol")
        || line.contains("tls-protocol")
        || line.contains("tls_protocols")
        || line.contains("ssl-policy")
}

fn mentions_cipher(line: &str) -> bool {
    line.contains("cipher") || line.contains("ciphers") || line.contains("ssl_policy")
}

fn has_legacy_tls_token(value: &str) -> bool {
    value
        .split(|character: char| {
            character.is_ascii_whitespace()
                || character == ','
                || character == ';'
                || character == '['
                || character == ']'
                || character == '"'
                || character == '\''
        })
        .map(|token| token.trim_start_matches(['+', '-']))
        .any(|token| {
            matches!(
                token,
                "sslv3"
                    | "sslv2"
                    | "tlsv1"
                    | "tlsv1.0"
                    | "tlsv1_0"
                    | "tlsv1.1"
                    | "tlsv1_1"
                    | "tls1"
                    | "tls1.0"
                    | "tls1_0"
                    | "tls1.1"
                    | "tls1_1"
                    | "tls-1-0"
                    | "tls-1-1"
                    | "tls_1_0"
                    | "tls_1_1"
                    | "tls10"
                    | "tls11"
            )
        })
}

fn contains_any(value: &str, needles: &[&str]) -> bool {
    needles.iter().any(|needle| value.contains(needle))
}

fn add_finding(
    findings: &mut Vec<IacFinding>,
    code: &'static str,
    title: &'static str,
    severity: Severity,
    line: usize,
    detail: String,
) {
    if findings.len() >= MAX_IAC_FINDINGS || findings.iter().any(|finding| finding.code == code) {
        return;
    }
    findings.push(IacFinding {
        code,
        title,
        severity,
        line,
        detail,
    });
}

/// `IaC` scan failure.
#[derive(Debug)]
#[non_exhaustive]
pub enum IacError {
    /// The file is not valid UTF-8/text.
    Invalid,
    /// The file extension/format is unsupported.
    Unsupported,
    /// A size or line cap was exceeded.
    LimitExceeded(&'static str),
}

impl std::fmt::Display for IacError {
    #[inline]
    fn fmt(&self, formatter: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        match self {
            Self::Invalid => formatter.write_str("invalid IaC file"),
            Self::Unsupported => formatter.write_str("unsupported IaC format"),
            Self::LimitExceeded(what) => write!(formatter, "{what} limit exceeded"),
        }
    }
}

impl std::error::Error for IacError {}

#[cfg(test)]
mod tests {
    #![allow(
        clippy::expect_used,
        clippy::indexing_slicing,
        clippy::panic,
        clippy::unwrap_used
    )]

    use super::{IacError, IacFormat, audit_iac};
    use std::path::Path;

    #[test]
    fn scans_terraform_and_cloudformation() {
        let terraform = b"resource \"aws_lb_listener\" \"x\" {\n  ssl_policy = \"ELBSecurityPolicy-2015-05\"\n  tls_version = \"TLSv1\"\n}\n";
        let audit = audit_iac(Path::new("main.tf"), terraform).expect("terraform");
        assert_eq!(audit.format(), IacFormat::Terraform);
        assert!(
            audit
                .findings()
                .iter()
                .any(|finding| finding.code() == "iac_legacy_tls")
        );
        assert!(
            audit
                .findings()
                .iter()
                .any(|finding| finding.code() == "iac_legacy_tls_policy")
        );

        let cfn = br#"{"AWSTemplateFormatVersion":"2010-09-09","Resources":{"Listener":{"Properties":{"SslPolicy":"ELBSecurityPolicy-2015-05"}}}}"#;
        let audit = audit_iac(Path::new("template.json"), cfn).expect("cfn");
        assert_eq!(audit.format(), IacFormat::CloudFormation);
        assert!(
            audit
                .findings()
                .iter()
                .any(|finding| finding.code() == "iac_legacy_tls_policy")
        );
    }

    #[test]
    fn scans_kubernetes_verification_disable() {
        let data = b"apiVersion: v1\nkind: ConfigMap\ndata:\n  insecure_skip_verify: \"true\"\n  verify_ssl: \"false\"\n";
        let audit = audit_iac(Path::new("config.yaml"), data).expect("k8s");
        assert_eq!(audit.format(), IacFormat::Kubernetes);
        assert!(
            audit
                .findings()
                .iter()
                .any(|finding| finding.code() == "iac_tls_verify_disabled")
        );
    }

    #[test]
    fn inventories_cloud_service_exports() {
        let aws = audit_iac(
            Path::new("aws.json"),
            br#"{"Service":"cloudfront","MinimumProtocolVersion":"TLSv1","SslPolicy":"ELBSecurityPolicy-2015-05"}"#,
        )
        .expect("aws");
        assert_eq!(aws.format(), super::IacFormat::AwsService);
        assert!(
            aws.findings()
                .iter()
                .any(|finding| finding.code() == "iac_legacy_tls")
        );
        assert!(
            aws.findings()
                .iter()
                .any(|finding| finding.code() == "iac_legacy_tls_policy")
        );

        let gcp = audit_iac(
            Path::new("gcp.json"),
            br#"{"service":"googleapis.com","minTlsVersion":"TLS_1_0"}"#,
        )
        .expect("gcp");
        assert_eq!(gcp.format(), super::IacFormat::GcpService);
        assert!(
            gcp.findings()
                .iter()
                .any(|finding| finding.code() == "iac_legacy_tls")
        );

        let azure = audit_iac(
            Path::new("azure.json"),
            br#"{"service":"Microsoft.Network","minTlsVersion":"TLS1_0","httpsOnly":false}"#,
        )
        .expect("azure");
        assert_eq!(azure.format(), super::IacFormat::AzureService);
        assert!(
            azure
                .findings()
                .iter()
                .any(|finding| finding.code() == "iac_encryption_disabled")
        );

        let benign = audit_iac(
            Path::new("good.json"),
            br#"{"service":"googleapis.com","minTlsVersion":"TLS_1_3","httpsOnly":true}"#,
        )
        .expect("benign");
        assert_eq!(benign.findings(), []);
    }

    #[test]
    fn rejects_unknown_formats() {
        assert!(matches!(
            audit_iac(Path::new("README.md"), b"hello"),
            Err(IacError::Unsupported)
        ));
    }
}
