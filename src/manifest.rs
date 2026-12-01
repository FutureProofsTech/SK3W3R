//! Bounded package-manifest and lockfile inventory.
//!
//! This adapter inventories package names/versions and marks names that look
//! crypto-related. It does not resolve dependencies, fetch packages, verify
//! checksums, or claim vulnerability status.

use std::path::Path;

use crate::imports::json::{JsonError, JsonValue, parse};
use crate::risk::Severity;

/// Maximum manifest file size accepted by the CLI.
pub const MAX_MANIFEST_FILE_BYTES: usize = 64 * 1024 * 1024;
/// Maximum packages accepted from one manifest.
pub const MAX_MANIFEST_PACKAGES: usize = 100_000;
/// Maximum warnings retained from one manifest.
pub const MAX_MANIFEST_WARNINGS: usize = 64;

/// Manifest/lockfile format.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
#[non_exhaustive]
pub enum ManifestFormat {
    /// Cargo `Cargo.lock`.
    CargoLock,
    /// npm `package-lock.json`.
    PackageLock,
    /// Pipenv `Pipfile.lock`.
    PipfileLock,
    /// Composer `composer.lock`.
    ComposerLock,
    /// Python `requirements.txt`.
    Requirements,
    /// Go `go.mod`.
    GoMod,
    /// Ruby `Gemfile.lock`.
    GemfileLock,
}

impl ManifestFormat {
    /// Returns the stable name.
    #[inline]
    #[must_use]
    pub const fn as_str(self) -> &'static str {
        match self {
            Self::CargoLock => "cargo-lock",
            Self::PackageLock => "package-lock",
            Self::PipfileLock => "pipfile-lock",
            Self::ComposerLock => "composer-lock",
            Self::Requirements => "requirements",
            Self::GoMod => "go-mod",
            Self::GemfileLock => "gemfile-lock",
        }
    }
}

/// Manifest inventory failure.
#[derive(Debug)]
#[non_exhaustive]
pub enum ManifestError {
    /// JSON parsing failed.
    Json(JsonError),
    /// The manifest shape is invalid.
    Invalid,
    /// The format is not recognized.
    Unsupported,
    /// A retention cap was exceeded.
    LimitExceeded(&'static str),
}

impl std::fmt::Display for ManifestError {
    #[inline]
    fn fmt(&self, formatter: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        match self {
            Self::Json(error) => write!(formatter, "JSON error: {error}"),
            Self::Invalid => formatter.write_str("invalid package manifest"),
            Self::Unsupported => formatter.write_str("unsupported package manifest format"),
            Self::LimitExceeded(what) => write!(formatter, "{what} limit exceeded"),
        }
    }
}

impl std::error::Error for ManifestError {
    #[inline]
    fn source(&self) -> Option<&(dyn std::error::Error + 'static)> {
        match self {
            Self::Json(error) => Some(error),
            _ => None,
        }
    }
}

impl From<JsonError> for ManifestError {
    #[inline]
    fn from(error: JsonError) -> Self {
        Self::Json(error)
    }
}

/// One manifest finding.
#[derive(Debug, Clone, PartialEq, Eq)]
#[non_exhaustive]
pub struct ManifestFinding {
    code: &'static str,
    title: &'static str,
    severity: Severity,
    detail: String,
}

impl ManifestFinding {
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

    /// Returns the detail.
    #[inline]
    #[must_use]
    pub fn detail(&self) -> &str {
        &self.detail
    }
}

/// One package inventory row.
#[derive(Debug)]
#[non_exhaustive]
pub struct ManifestPackage {
    name: String,
    version: Option<String>,
    crypto_related: bool,
    findings: Vec<ManifestFinding>,
}

impl ManifestPackage {
    /// Returns the package name.
    #[inline]
    #[must_use]
    pub fn name(&self) -> &str {
        &self.name
    }

    /// Returns the package version.
    #[inline]
    #[must_use]
    pub fn version(&self) -> Option<&str> {
        self.version.as_deref()
    }

    /// Returns `true` when the name looks crypto-related.
    #[inline]
    #[must_use]
    pub const fn crypto_related(&self) -> bool {
        self.crypto_related
    }

    /// Returns package findings.
    #[inline]
    #[must_use]
    pub fn findings(&self) -> &[ManifestFinding] {
        &self.findings
    }
}

/// Parsed package manifest.
#[derive(Debug)]
#[non_exhaustive]
pub struct ManifestAudit {
    format: ManifestFormat,
    packages: Vec<ManifestPackage>,
    warnings: Vec<String>,
}

impl ManifestAudit {
    /// Returns the detected format.
    #[inline]
    #[must_use]
    pub const fn format(&self) -> ManifestFormat {
        self.format
    }

    /// Returns package rows.
    #[inline]
    #[must_use]
    pub fn packages(&self) -> &[ManifestPackage] {
        &self.packages
    }

    /// Returns non-fatal warnings.
    #[inline]
    #[must_use]
    pub fn warnings(&self) -> &[String] {
        &self.warnings
    }

    /// Returns crypto-related package rows.
    #[inline]
    #[must_use]
    pub fn crypto_packages(&self) -> Vec<&ManifestPackage> {
        self.packages
            .iter()
            .filter(|package| package.crypto_related)
            .collect()
    }
}

/// Audits one package manifest or lockfile.
///
/// # Errors
///
/// Returns [`ManifestError`] for an unknown format, malformed recognized
/// content, JSON errors, or a cap violation.
#[inline]
#[must_use = "the result must be handled"]
pub fn audit_manifest(path: &Path, data: &[u8]) -> Result<ManifestAudit, ManifestError> {
    if data.len() > MAX_MANIFEST_FILE_BYTES {
        return Err(ManifestError::LimitExceeded("manifest file"));
    }
    let format = detect_format(path, data)?;
    let text = std::str::from_utf8(data).map_err(|_error| ManifestError::Invalid)?;
    let mut packages = Vec::new();
    let mut warnings = Vec::new();
    match format {
        ManifestFormat::CargoLock => parse_cargo_lock(text, &mut packages, &mut warnings)?,
        ManifestFormat::PackageLock => parse_package_lock(data, &mut packages, &mut warnings)?,
        ManifestFormat::PipfileLock => parse_pipfile_lock(data, &mut packages, &mut warnings)?,
        ManifestFormat::ComposerLock => parse_composer_lock(data, &mut packages, &mut warnings)?,
        ManifestFormat::Requirements => parse_requirements(text, &mut packages, &mut warnings)?,
        ManifestFormat::GoMod => parse_go_mod(text, &mut packages, &mut warnings)?,
        ManifestFormat::GemfileLock => parse_gemfile_lock(text, &mut packages, &mut warnings)?,
    }
    if packages.is_empty() {
        return Err(ManifestError::Invalid);
    }
    Ok(ManifestAudit {
        format,
        packages,
        warnings,
    })
}

fn detect_format(path: &Path, data: &[u8]) -> Result<ManifestFormat, ManifestError> {
    let name = path
        .file_name()
        .and_then(std::ffi::OsStr::to_str)
        .unwrap_or("")
        .to_ascii_lowercase();
    let format = if name == "cargo.lock" || contains(data, b"[[package]]") {
        ManifestFormat::CargoLock
    } else if name.ends_with("package-lock.json") || name == "npm-shrinkwrap.json" {
        ManifestFormat::PackageLock
    } else if name.ends_with("pipfile.lock") {
        ManifestFormat::PipfileLock
    } else if name.ends_with("composer.lock") {
        ManifestFormat::ComposerLock
    } else if name == "go.mod" || contains(data, b"\nmodule ") {
        ManifestFormat::GoMod
    } else if name.ends_with("gemfile.lock") {
        ManifestFormat::GemfileLock
    } else if name.ends_with("requirements.txt") || name == "requirements.txt" {
        ManifestFormat::Requirements
    } else {
        return Err(ManifestError::Unsupported);
    };
    Ok(format)
}

fn contains(haystack: &[u8], needle: &[u8]) -> bool {
    if needle.is_empty() || haystack.len() < needle.len() {
        return false;
    }
    haystack
        .windows(needle.len())
        .any(|window| window == needle)
}

fn parse_cargo_lock(
    text: &str,
    packages: &mut Vec<ManifestPackage>,
    warnings: &mut Vec<String>,
) -> Result<(), ManifestError> {
    let mut name = None;
    let mut version = None;
    let mut in_package = false;
    for line in text.lines() {
        let line = line.trim();
        if line == "[[package]]" {
            if let Some(current) = name.take() {
                push_package(packages, current, version.take(), warnings)?;
            }
            in_package = true;
            continue;
        }
        if !in_package {
            continue;
        }
        if let Some(value) = line.strip_prefix("name = ") {
            name = Some(unquote(value));
        } else if let Some(value) = line.strip_prefix("version = ") {
            version = Some(unquote(value));
        }
    }
    if let Some(current) = name {
        push_package(packages, current, version, warnings)?;
    }
    Ok(())
}

fn parse_package_lock(
    data: &[u8],
    packages: &mut Vec<ManifestPackage>,
    _warnings: &mut Vec<String>,
) -> Result<(), ManifestError> {
    let document = parse(data)?;
    let mut found = false;
    if let Some(entries) = document.get("packages").and_then(JsonValue::as_object) {
        for (key, value) in entries {
            let Some(object) = value.as_object() else {
                continue;
            };
            let name = member(object, "name")
                .and_then(JsonValue::as_str)
                .map(ToOwned::to_owned)
                .or_else(|| key.rsplit("node_modules/").next().map(ToOwned::to_owned))
                .unwrap_or_default();
            if name.is_empty() {
                continue;
            }
            let version = member(object, "version")
                .and_then(JsonValue::as_str)
                .map(ToOwned::to_owned);
            push_package(packages, name, version, &mut Vec::new())?;
            found = true;
        }
    }
    if !found {
        if let Some(entries) = document.get("dependencies").and_then(JsonValue::as_object) {
            for (name, value) in entries {
                let version = value
                    .as_object()
                    .and_then(|object| member(object, "version"))
                    .and_then(JsonValue::as_str)
                    .map(ToOwned::to_owned);
                push_package(packages, name.clone(), version, &mut Vec::new())?;
            }
        }
    }
    Ok(())
}

fn parse_pipfile_lock(
    data: &[u8],
    packages: &mut Vec<ManifestPackage>,
    _warnings: &mut Vec<String>,
) -> Result<(), ManifestError> {
    let document = parse(data)?;
    for section in ["default", "develop"] {
        let Some(entries) = document.get(section).and_then(JsonValue::as_object) else {
            continue;
        };
        for (name, value) in entries {
            let version = value
                .as_object()
                .and_then(|object| member(object, "version"))
                .and_then(JsonValue::as_str)
                .map(|value| value.trim_start_matches('=').to_owned());
            push_package(packages, name.clone(), version, &mut Vec::new())?;
        }
    }
    Ok(())
}

fn parse_composer_lock(
    data: &[u8],
    packages: &mut Vec<ManifestPackage>,
    _warnings: &mut Vec<String>,
) -> Result<(), ManifestError> {
    let document = parse(data)?;
    for section in ["packages", "packages-dev"] {
        let Some(entries) = document.get(section).and_then(JsonValue::as_array) else {
            continue;
        };
        for value in entries {
            let Some(object) = value.as_object() else {
                continue;
            };
            let name = member(object, "name")
                .and_then(JsonValue::as_str)
                .unwrap_or("")
                .to_owned();
            if name.is_empty() {
                continue;
            }
            let version = member(object, "version")
                .and_then(JsonValue::as_str)
                .map(ToOwned::to_owned);
            push_package(packages, name, version, &mut Vec::new())?;
        }
    }
    Ok(())
}

fn parse_requirements(
    text: &str,
    packages: &mut Vec<ManifestPackage>,
    warnings: &mut Vec<String>,
) -> Result<(), ManifestError> {
    for line in text.lines() {
        let line = line.split('#').next().unwrap_or("").trim();
        if line.is_empty() || line.starts_with('-') {
            continue;
        }
        let line = line.split(';').next().unwrap_or(line).trim();
        let (name, version) = split_requirement(line);
        if name.is_empty() {
            continue;
        }
        push_package(
            packages,
            name.to_owned(),
            version.map(ToOwned::to_owned),
            warnings,
        )?;
    }
    Ok(())
}

fn split_requirement(value: &str) -> (&str, Option<&str>) {
    let name_end = value
        .find(['[', '<', '>', '=', '!', '~', ' '])
        .unwrap_or(value.len());
    let name = value.get(..name_end).unwrap_or("").trim();
    let rest = value
        .get(name_end..)
        .unwrap_or("")
        .trim_start_matches(['[', ']']);
    let rest = rest.trim_start_matches(|character: char| {
        character == '<'
            || character == '>'
            || character == '='
            || character == '!'
            || character == '~'
    });
    let version = rest.trim();
    (
        name,
        if version.is_empty() {
            None
        } else {
            Some(version)
        },
    )
}

fn parse_go_mod(
    text: &str,
    packages: &mut Vec<ManifestPackage>,
    warnings: &mut Vec<String>,
) -> Result<(), ManifestError> {
    let mut in_require = false;
    for line in text.lines() {
        let line = line.split("//").next().unwrap_or("").trim();
        if line == "require (" {
            in_require = true;
            continue;
        }
        if in_require && line == ")" {
            in_require = false;
            continue;
        }
        let candidate = line.strip_prefix("require ").map_or_else(
            || if in_require { Some(line) } else { None },
            |rest| Some(rest.trim()),
        );
        let Some(candidate) = candidate else {
            continue;
        };
        let mut parts = candidate.split_whitespace();
        let Some(name) = parts.next() else {
            continue;
        };
        let version = parts.next().map(ToOwned::to_owned);
        push_package(packages, name.to_owned(), version, warnings)?;
    }
    Ok(())
}

fn parse_gemfile_lock(
    text: &str,
    packages: &mut Vec<ManifestPackage>,
    warnings: &mut Vec<String>,
) -> Result<(), ManifestError> {
    let mut in_specs = false;
    for line in text.lines() {
        let trimmed = line.trim();
        if trimmed == "specs:" {
            in_specs = true;
            continue;
        }
        if !line.starts_with(' ') {
            in_specs = false;
            continue;
        }
        if !in_specs || !line.starts_with("    ") {
            continue;
        }
        let Some((name, version)) = line.trim().split_once(" (") else {
            continue;
        };
        let version = version.trim_end_matches(')').to_owned();
        push_package(packages, name.to_owned(), Some(version), warnings)?;
    }
    Ok(())
}

fn push_package(
    packages: &mut Vec<ManifestPackage>,
    name: String,
    version: Option<String>,
    warnings: &mut Vec<String>,
) -> Result<(), ManifestError> {
    if packages.len() >= MAX_MANIFEST_PACKAGES {
        return Err(ManifestError::LimitExceeded("manifest package"));
    }
    if name.is_empty() || name.len() > 512 {
        if warnings.len() < MAX_MANIFEST_WARNINGS {
            warnings.push("invalid package name skipped".to_owned());
        }
        return Ok(());
    }
    let crypto_related = is_crypto_related(&name);
    let mut findings = Vec::new();
    if crypto_related {
        findings.push(find());
    }
    packages.push(ManifestPackage {
        name,
        version,
        crypto_related,
        findings,
    });
    Ok(())
}

fn is_crypto_related(name: &str) -> bool {
    let lower = name.to_ascii_lowercase();
    [
        "openssl",
        "rustls",
        "ring",
        "crypto",
        "cryptography",
        "pycryptodome",
        "cryptodome",
        "bouncycastle",
        "bcprov",
        "libsodium",
        "sodium",
        "nettle",
        "gnutls",
        "mbedtls",
        "wolfssl",
        "boringssl",
        "tink",
        "jose",
        "jsonwebtoken",
        "aes",
        "rsa",
        "ecdsa",
        "ed25519",
        "x25519",
        "ml-kem",
        "mlkem",
        "kyber",
        "dilithium",
        "sphincs",
        "openssh",
        "ssh2",
        "tls",
    ]
    .iter()
    .any(|needle| lower.contains(needle))
}

fn member<'a>(object: &'a [(String, JsonValue)], key: &str) -> Option<&'a JsonValue> {
    object
        .iter()
        .find(|(name, _value)| name == key)
        .map(|(_name, value)| value)
}

fn unquote(value: &str) -> String {
    value.trim().trim_matches('"').to_owned()
}

fn find() -> ManifestFinding {
    ManifestFinding {
        code: "manifest_crypto_dependency",
        title: "Crypto-related package dependency",
        severity: Severity::Info,
        detail: "the package name looks crypto-related; no vulnerability or usage claim is made"
            .to_owned(),
    }
}

#[cfg(test)]
mod tests {
    #![allow(
        clippy::expect_used,
        clippy::indexing_slicing,
        clippy::panic,
        clippy::unwrap_used
    )]

    use super::{ManifestFormat, ManifestPackage, audit_manifest};
    use std::path::Path;

    fn package_names(packages: &[ManifestPackage]) -> Vec<&str> {
        packages.iter().map(ManifestPackage::name).collect()
    }

    #[test]
    fn parses_cargo_lock() {
        let text = "\
[[package]]
name = \"ring\"
version = \"0.17.8\"

[[package]]
name = \"serde\"
version = \"1.0.0\"
";
        let audit = audit_manifest(Path::new("Cargo.lock"), text.as_bytes()).expect("cargo");
        assert_eq!(audit.format(), ManifestFormat::CargoLock);
        assert_eq!(package_names(audit.packages()), vec!["ring", "serde"]);
        assert_eq!(audit.crypto_packages().len(), 1);
    }

    #[test]
    fn parses_package_lock_and_pipfile() {
        let package_lock = br#"{"packages":{"node_modules/openssl":{"version":"1.0.0"},"node_modules/left-pad":{"version":"1.0.0"}}}"#;
        let audit = audit_manifest(Path::new("package-lock.json"), package_lock).expect("package");
        assert_eq!(audit.format(), ManifestFormat::PackageLock);
        assert_eq!(audit.packages().len(), 2);
        let pipfile = br#"{"default":{"cryptography":{"version":"==42.0"}}}"#;
        let audit = audit_manifest(Path::new("Pipfile.lock"), pipfile).expect("pipfile");
        assert_eq!(audit.format(), ManifestFormat::PipfileLock);
        assert_eq!(audit.packages()[0].version(), Some("42.0"));
    }

    #[test]
    fn parses_requirements_go_and_gemfile() {
        let audit = audit_manifest(
            Path::new("requirements.txt"),
            b"cryptography==42.0\nrequests>=2.0 # http\n",
        )
        .expect("requirements");
        assert_eq!(audit.format(), ManifestFormat::Requirements);
        assert_eq!(audit.packages().len(), 2);
        assert_eq!(audit.packages()[0].version(), Some("42.0"));

        let audit = audit_manifest(
            Path::new("go.mod"),
            b"module example.test/app\n\ngo 1.22\n\nrequire (\n  github.com/cloudflare/circl v1.3.0\n)\n",
        )
        .expect("go.mod");
        assert_eq!(audit.format(), ManifestFormat::GoMod);
        assert_eq!(audit.packages()[0].name(), "github.com/cloudflare/circl");

        let audit = audit_manifest(
            Path::new("Gemfile.lock"),
            b"GEM\n  specs:\n    openssl (3.0.0)\n    rake (13.0.0)\n\nDEPENDENCIES\n  openssl\n",
        )
        .expect("gemfile");
        assert_eq!(audit.format(), ManifestFormat::GemfileLock);
        assert_eq!(audit.packages().len(), 2);
    }

    #[test]
    fn rejects_unknown_formats() {
        assert!(audit_manifest(Path::new("README.md"), b"hello").is_err());
    }
}
