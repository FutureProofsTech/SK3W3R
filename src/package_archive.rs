//! Bounded JAR/WAR, wheel, `NuGet`, npm, Go module, and Rust crate inventory.
//!
//! Archives are read in memory. Entry contents are inspected only for bounded
//! metadata and private-key marker detection; nothing is extracted to disk.

#![allow(clippy::case_sensitive_file_extension_comparisons)] // Names are lowercased.

use sk3w3r_core::crypto::sha256::sha256;

use crate::gzip::{gunzip, inflate};
use crate::imports::json;
use crate::risk::Severity;

/// Maximum package archive size.
pub const MAX_PACKAGE_FILE_BYTES: usize = 256 * 1024 * 1024;
/// Maximum archive entries traversed.
pub const MAX_PACKAGE_ENTRIES: usize = 200_000;
/// Maximum bytes extracted from one entry.
pub const MAX_PACKAGE_ENTRY_BYTES: usize = 4 * 1024 * 1024;
/// Maximum bytes extracted across one package.
pub const MAX_PACKAGE_TOTAL_BYTES: usize = 64 * 1024 * 1024;
/// Maximum metadata entries retained.
pub const MAX_PACKAGE_METADATA: usize = 64;
/// Maximum dependencies retained.
pub const MAX_PACKAGE_DEPENDENCIES: usize = 64;
/// Maximum crypto-related entry names retained.
pub const MAX_PACKAGE_CRYPTO_ENTRIES: usize = 256;
/// Maximum decompressed tar bytes.
pub const MAX_PACKAGE_TAR_BYTES: usize = 256 * 1024 * 1024;

const ZIP_LOCAL: u32 = 0x0403_4b50;
const ZIP_CENTRAL: u32 = 0x0201_4b50;
const ZIP_EOCD: u32 = 0x0605_4b50;
const ZIP64_EOCD: u32 = 0x0606_4b50;
const ZIP64_LOCATOR: u32 = 0x0706_4b50;

/// Package inventory failure.
#[derive(Debug)]
#[non_exhaustive]
pub enum PackageError {
    /// The archive framing is malformed.
    Invalid,
    /// The archive uses an unsupported encoding.
    Unsupported(&'static str),
    /// A cap was exceeded.
    LimitExceeded(&'static str),
}

impl std::fmt::Display for PackageError {
    #[inline]
    fn fmt(&self, formatter: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        match self {
            Self::Invalid => formatter.write_str("invalid package archive"),
            Self::Unsupported(what) => write!(formatter, "unsupported package archive: {what}"),
            Self::LimitExceeded(what) => write!(formatter, "{what} limit exceeded"),
        }
    }
}

impl std::error::Error for PackageError {}

/// Detected package kind.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
#[non_exhaustive]
pub enum PackageKind {
    /// Java JAR.
    Jar,
    /// Java WAR.
    War,
    /// Python wheel.
    Wheel,
    /// `NuGet` package.
    Nupkg,
    /// npm package tarball.
    Npm,
    /// Go module zip.
    GoModule,
    /// Rust crate tarball.
    Crate,
    /// Debian binary package.
    Deb,
    /// Alpine apk package.
    Apk,
    /// Maven POM descriptor.
    Maven,
    /// RPM binary package.
    Rpm,
    /// ZIP or tar without recognized package metadata.
    Other,
}

impl PackageKind {
    /// Returns the stable name.
    #[inline]
    #[must_use]
    pub const fn as_str(self) -> &'static str {
        match self {
            Self::Jar => "jar",
            Self::War => "war",
            Self::Wheel => "wheel",
            Self::Nupkg => "nupkg",
            Self::Npm => "npm",
            Self::GoModule => "go-module",
            Self::Crate => "crate",
            Self::Deb => "deb",
            Self::Apk => "apk",
            Self::Maven => "maven",
            Self::Rpm => "rpm",
            Self::Other => "other",
        }
    }
}

/// One package-specific finding.
#[derive(Debug, Clone, PartialEq, Eq)]
#[non_exhaustive]
pub struct PackageFinding {
    code: &'static str,
    title: &'static str,
    severity: Severity,
    detail: String,
}

impl PackageFinding {
    /// Returns the stable code.
    #[inline]
    #[must_use]
    pub const fn code(&self) -> &'static str {
        self.code
    }

    /// Returns the title.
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

/// Parsed package inventory.
#[derive(Debug)]
#[non_exhaustive]
pub struct PackageAudit {
    kind: PackageKind,
    entries: usize,
    extracted_entries: usize,
    extracted_bytes: usize,
    classes: usize,
    signature_files: Vec<String>,
    crypto_entries: Vec<String>,
    metadata: Vec<(String, String)>,
    dependencies: Vec<String>,
    findings: Vec<PackageFinding>,
    warnings: Vec<String>,
}

impl PackageAudit {
    /// Returns the package kind.
    #[inline]
    #[must_use]
    pub const fn kind(&self) -> PackageKind {
        self.kind
    }

    /// Returns archive entry count.
    #[inline]
    #[must_use]
    pub const fn entries(&self) -> usize {
        self.entries
    }

    /// Returns inspected entry count.
    #[inline]
    #[must_use]
    pub const fn extracted_entries(&self) -> usize {
        self.extracted_entries
    }

    /// Returns inspected bytes.
    #[inline]
    #[must_use]
    pub const fn extracted_bytes(&self) -> usize {
        self.extracted_bytes
    }

    /// Returns `.class` entry count.
    #[inline]
    #[must_use]
    pub const fn classes(&self) -> usize {
        self.classes
    }

    /// Returns JAR signature file names.
    #[inline]
    #[must_use]
    pub fn signature_files(&self) -> &[String] {
        &self.signature_files
    }

    /// Returns crypto-related entry names.
    #[inline]
    #[must_use]
    pub fn crypto_entries(&self) -> &[String] {
        &self.crypto_entries
    }

    /// Returns selected metadata fields.
    #[inline]
    #[must_use]
    pub fn metadata(&self) -> &[(String, String)] {
        &self.metadata
    }

    /// Returns discovered dependencies.
    #[inline]
    #[must_use]
    pub fn dependencies(&self) -> &[String] {
        &self.dependencies
    }

    /// Returns findings.
    #[inline]
    #[must_use]
    pub fn findings(&self) -> &[PackageFinding] {
        &self.findings
    }

    /// Returns warnings.
    #[inline]
    #[must_use]
    pub fn warnings(&self) -> &[String] {
        &self.warnings
    }
}

struct Entries {
    kind: PackageKind,
    names: Vec<String>,
    inspected: Vec<Entry>,
}

struct Entry {
    name: String,
    data: Vec<u8>,
}

/// Inventories one package archive.
///
/// # Errors
///
/// Returns [`PackageError`] for malformed ZIP/tar framing, unsupported
/// compression, or a cap violation.
#[inline]
#[allow(clippy::too_many_lines)] // Format dispatch and extraction policy.
#[must_use = "the result must be handled"]
pub fn audit_package(data: &[u8]) -> Result<PackageAudit, PackageError> {
    if data.len() > MAX_PACKAGE_FILE_BYTES {
        return Err(PackageError::LimitExceeded("package archive"));
    }
    let entries = if data.starts_with(&[0x1f, 0x8b]) {
        audit_tar_package(data)?
    } else if data.starts_with(b"PK\x03\x04") || data.starts_with(b"PK\x05\x06") {
        audit_zip_package(data)?
    } else if data.starts_with(b"!<arch>\n") {
        audit_deb_package(data)?
    } else if data.starts_with(b"<?xml") || data.starts_with(b"<project") {
        audit_maven_package(data)?
    } else if data.starts_with(&[0xed, 0xab, 0xee, 0xdb]) {
        audit_rpm_package(data)?
    } else {
        return Err(PackageError::Invalid);
    };
    let mut audit = PackageAudit {
        kind: entries.kind,
        entries: entries.names.len(),
        extracted_entries: 0,
        extracted_bytes: 0,
        classes: entries
            .names
            .iter()
            .filter(|name| name.ends_with(".class"))
            .count(),
        signature_files: Vec::new(),
        crypto_entries: Vec::new(),
        metadata: Vec::new(),
        dependencies: Vec::new(),
        findings: Vec::new(),
        warnings: Vec::new(),
    };
    let mut seen_signature = false;
    for name in &entries.names {
        let upper = name.to_ascii_uppercase();
        if upper.starts_with("META-INF/")
            && (upper.ends_with(".SF")
                || upper.ends_with(".RSA")
                || upper.ends_with(".DSA")
                || upper.ends_with(".EC"))
        {
            seen_signature = true;
            if audit.signature_files.len() < MAX_PACKAGE_METADATA {
                audit.signature_files.push(name.clone());
            }
        }
        if is_crypto_name(name) && audit.crypto_entries.len() < MAX_PACKAGE_CRYPTO_ENTRIES {
            audit.crypto_entries.push(name.clone());
        }
    }
    if audit.kind == PackageKind::Apk && !seen_signature {
        audit.findings.push(finding(
            "package_apk_unsigned",
            "APK has no signature entry",
            Severity::Medium,
            "no .SIGN.* entry was found; signature presence is not verification".to_owned(),
        ));
    }
    if matches!(audit.kind, PackageKind::Jar | PackageKind::War) {
        if audit.classes > 0 && !seen_signature {
            audit.findings.push(finding(
                "package_jar_unsigned",
                "JAR/WAR has classes but no signature files",
                Severity::Medium,
                "no META-INF/*.SF, *.RSA, *.DSA, or *.EC signature block was found".to_owned(),
            ));
        }
        if seen_signature {
            audit.findings.push(finding(
                "package_jar_signature_present",
                "JAR/WAR contains signature files",
                Severity::Info,
                "signature presence is inventory only; the signer chain is not verified".to_owned(),
            ));
        }
    }
    for entry in entries.inspected {
        if !is_inspectable(&entry.name) {
            continue;
        }
        if audit.extracted_entries >= 512 || audit.extracted_bytes >= MAX_PACKAGE_TOTAL_BYTES {
            audit
                .warnings
                .push("entry inspection cap reached".to_owned());
            break;
        }
        audit.extracted_entries = audit.extracted_entries.saturating_add(1);
        audit.extracted_bytes = audit.extracted_bytes.saturating_add(entry.data.len());
        if let Ok(text) = std::str::from_utf8(&entry.data) {
            if text.contains("-----BEGIN ") && text.contains("PRIVATE KEY-----") {
                audit.findings.push(finding(
                    "package_private_key_material",
                    "Package contains private-key material",
                    Severity::High,
                    format!("PEM private-key marker found in {}", entry.name),
                ));
            }
            parse_entry_metadata(&entry.name, text, &mut audit);
        }
    }
    if audit.metadata.is_empty() && audit.kind == PackageKind::Other {
        audit.findings.push(finding(
            "package_metadata_missing",
            "Package metadata not recognized",
            Severity::Low,
            "no JAR manifest, wheel METADATA, nuspec, package.json, Cargo.toml, or go.mod was found"
                .to_owned(),
        ));
    }
    Ok(audit)
}

fn audit_zip_package(data: &[u8]) -> Result<Entries, PackageError> {
    let entries = read_zip_entries(data)?;
    let names: Vec<String> = entries.iter().map(|entry| entry.name.clone()).collect();
    let kind = if names.iter().any(|name| name == "META-INF/MANIFEST.MF") {
        if names.iter().any(|name| name.starts_with("WEB-INF/")) {
            PackageKind::War
        } else {
            PackageKind::Jar
        }
    } else if names.iter().any(|name| name.ends_with(".nuspec")) {
        PackageKind::Nupkg
    } else if names
        .iter()
        .any(|name| name.contains(".dist-info/METADATA"))
    {
        PackageKind::Wheel
    } else if names
        .iter()
        .any(|name| name.ends_with("/go.mod") && name.contains("@v"))
    {
        PackageKind::GoModule
    } else {
        PackageKind::Other
    };
    let mut output = Vec::new();
    let mut total = 0_usize;
    for entry in entries {
        if !is_inspectable(&entry.name) {
            continue;
        }
        if output.len() >= 512 || total >= MAX_PACKAGE_TOTAL_BYTES {
            break;
        }
        let Some(bytes) = extract_zip_entry(data, &entry)? else {
            continue;
        };
        if bytes.len() > MAX_PACKAGE_ENTRY_BYTES {
            continue;
        }
        total = total.saturating_add(bytes.len());
        output.push(Entry {
            name: entry.name,
            data: bytes,
        });
    }
    Ok(Entries {
        kind,
        names,
        inspected: output,
    })
}

fn audit_deb_package(data: &[u8]) -> Result<Entries, PackageError> {
    let mut position = 8_usize;
    let mut control: Option<Vec<u8>> = None;
    while position
        .checked_add(60)
        .is_some_and(|end| end <= data.len())
    {
        let header = data
            .get(position..position.checked_add(60).ok_or(PackageError::Invalid)?)
            .ok_or(PackageError::Invalid)?;
        let name = header
            .get(..16)
            .ok_or(PackageError::Invalid)?
            .split(|byte| *byte == b'/' || *byte == 0)
            .next()
            .unwrap_or_default();
        let name = std::str::from_utf8(name)
            .map_err(|_error| PackageError::Invalid)?
            .trim();
        let size = std::str::from_utf8(header.get(48..58).ok_or(PackageError::Invalid)?)
            .map_err(|_error| PackageError::Invalid)?
            .trim();
        let size = size
            .parse::<usize>()
            .map_err(|_error| PackageError::Invalid)?;
        let body_start = position.checked_add(60).ok_or(PackageError::Invalid)?;
        let body_end = body_start.checked_add(size).ok_or(PackageError::Invalid)?;
        let body = data
            .get(body_start..body_end)
            .ok_or(PackageError::Invalid)?;
        if name == "control.tar.gz" {
            control = Some(body.to_vec());
        }
        if name.starts_with("control.tar") && name != "control.tar.gz" {
            return Err(PackageError::Unsupported("deb control compression"));
        }
        let padded = size.checked_add(size & 1).ok_or(PackageError::Invalid)?;
        position = body_start
            .checked_add(padded)
            .ok_or(PackageError::Invalid)?;
    }
    let Some(control) = control else {
        return Err(PackageError::Invalid);
    };
    let entries = audit_tar_package(&control)?;
    let mut inspected = Vec::new();
    for entry in entries.inspected {
        if entry.name == "control" || entry.name.ends_with("/control") {
            inspected.push(entry);
        }
    }
    if inspected.is_empty() {
        return Err(PackageError::Invalid);
    }
    Ok(Entries {
        kind: PackageKind::Deb,
        names: inspected.iter().map(|entry| entry.name.clone()).collect(),
        inspected,
    })
}

#[allow(clippy::too_many_lines)] // RPM header tag extraction.
fn audit_rpm_package(data: &[u8]) -> Result<Entries, PackageError> {
    if data.len() < 96 + 16 || !data.starts_with(&[0xed, 0xab, 0xee, 0xdb]) {
        return Err(PackageError::Invalid);
    }
    let signature_size = rpm_header_size(data, 96)?;
    let signature_end = 96_usize
        .checked_add(signature_size)
        .ok_or(PackageError::Invalid)?;
    let main_offset = signature_end
        .checked_add(7)
        .and_then(|value| value.checked_div(8))
        .and_then(|value| value.checked_mul(8))
        .ok_or(PackageError::Invalid)?;
    let (index_count, data_start, data_end) = rpm_header_layout(data, main_offset)?;
    let index_start = main_offset.checked_add(16).ok_or(PackageError::Invalid)?;
    let mut name = None;
    let mut version = None;
    let mut release = None;
    let mut arch = None;
    let mut summary = None;
    let mut license = None;
    let mut requires = Vec::new();
    for index in 0..index_count {
        let entry = index_start
            .checked_add(index.checked_mul(16).ok_or(PackageError::Invalid)?)
            .ok_or(PackageError::Invalid)?;
        let tag = read_u32_be(data, entry)?;
        let kind = read_u32_be(data, entry.checked_add(4).ok_or(PackageError::Invalid)?)?;
        let offset = usize::try_from(read_u32_be(
            data,
            entry.checked_add(8).ok_or(PackageError::Invalid)?,
        )?)
        .map_err(|_error| PackageError::Invalid)?;
        let count = usize::try_from(read_u32_be(
            data,
            entry.checked_add(12).ok_or(PackageError::Invalid)?,
        )?)
        .map_err(|_error| PackageError::Invalid)?;
        let start = data_start
            .checked_add(offset)
            .ok_or(PackageError::Invalid)?;
        if start > data_end {
            return Err(PackageError::Invalid);
        }
        match tag {
            1000 => name = rpm_string(data, start, data_end),
            1001 => version = rpm_string(data, start, data_end),
            1002 => release = rpm_string(data, start, data_end),
            1004 => summary = rpm_string(data, start, data_end),
            1014 => license = rpm_string(data, start, data_end),
            1022 => arch = rpm_string(data, start, data_end),
            1049 if kind == 8 => {
                let mut cursor = start;
                for _ in 0..count.min(MAX_PACKAGE_DEPENDENCIES) {
                    let Some(value) = rpm_string(data, cursor, data_end) else {
                        break;
                    };
                    cursor = cursor
                        .checked_add(value.len())
                        .and_then(|value| value.checked_add(1))
                        .ok_or(PackageError::Invalid)?;
                    requires.push(value);
                }
            }
            _ => {}
        }
    }
    let name = name.ok_or(PackageError::Invalid)?;
    let version = version.ok_or(PackageError::Invalid)?;
    let release = release.unwrap_or_default();
    let mut text = String::new();
    text.push_str("Package: ");
    text.push_str(&name);
    text.push('\n');
    text.push_str("Version: ");
    text.push_str(&version);
    if !release.is_empty() {
        text.push('-');
        text.push_str(&release);
    }
    text.push('\n');
    if let Some(arch) = arch {
        text.push_str("Architecture: ");
        text.push_str(&arch);
        text.push('\n');
    }
    if let Some(summary) = summary {
        text.push_str("Summary: ");
        text.push_str(&summary);
        text.push('\n');
    }
    if let Some(license) = license {
        text.push_str("License: ");
        text.push_str(&license);
        text.push('\n');
    }
    if !requires.is_empty() {
        text.push_str("Depends: ");
        text.push_str(&requires.join(", "));
        text.push('\n');
    }
    Ok(Entries {
        kind: PackageKind::Rpm,
        names: vec!["RPM".to_owned()],
        inspected: vec![Entry {
            name: "RPM".to_owned(),
            data: text.into_bytes(),
        }],
    })
}

fn rpm_header_size(data: &[u8], offset: usize) -> Result<usize, PackageError> {
    let (_index_count, _data_start, data_end) = rpm_header_layout(data, offset)?;
    let header_end = data_end;
    header_end.checked_sub(offset).ok_or(PackageError::Invalid)
}

fn rpm_header_layout(data: &[u8], offset: usize) -> Result<(usize, usize, usize), PackageError> {
    if data.get(offset..offset.checked_add(4).ok_or(PackageError::Invalid)?)
        != Some(&[0x8e, 0xad, 0xe8, 0x01])
    {
        return Err(PackageError::Invalid);
    }
    let index_count = usize::try_from(read_u32_be(
        data,
        offset.checked_add(8).ok_or(PackageError::Invalid)?,
    )?)
    .map_err(|_error| PackageError::Invalid)?;
    if index_count > 65_536 {
        return Err(PackageError::LimitExceeded("RPM header index"));
    }
    let data_len = usize::try_from(read_u32_be(
        data,
        offset.checked_add(12).ok_or(PackageError::Invalid)?,
    )?)
    .map_err(|_error| PackageError::Invalid)?;
    let data_start = offset
        .checked_add(16)
        .and_then(|value| value.checked_add(index_count.checked_mul(16)?))
        .ok_or(PackageError::Invalid)?;
    let data_end = data_start
        .checked_add(data_len)
        .ok_or(PackageError::Invalid)?;
    if data_end > data.len() {
        return Err(PackageError::Invalid);
    }
    Ok((index_count, data_start, data_end))
}

fn rpm_string(data: &[u8], start: usize, end: usize) -> Option<String> {
    let tail = data.get(start..end)?;
    let length = tail.iter().position(|byte| *byte == 0)?;
    Some(String::from_utf8_lossy(tail.get(..length)?).into_owned())
}

fn read_u32_be(data: &[u8], offset: usize) -> Result<u32, PackageError> {
    let bytes = data
        .get(offset..offset.checked_add(4).ok_or(PackageError::Invalid)?)
        .ok_or(PackageError::Invalid)?;
    let bytes: [u8; 4] = bytes.try_into().map_err(|_error| PackageError::Invalid)?;
    Ok(u32::from_be_bytes(bytes))
}

fn audit_maven_package(data: &[u8]) -> Result<Entries, PackageError> {
    let text = std::str::from_utf8(data).map_err(|_error| PackageError::Invalid)?;
    if !text.contains("<project") {
        return Err(PackageError::Invalid);
    }
    Ok(Entries {
        kind: PackageKind::Maven,
        names: vec!["pom.xml".to_owned()],
        inspected: vec![Entry {
            name: "pom.xml".to_owned(),
            data: data.to_vec(),
        }],
    })
}

fn audit_tar_package(data: &[u8]) -> Result<Entries, PackageError> {
    let tar = gunzip(data, MAX_PACKAGE_TAR_BYTES).map_err(|_error| PackageError::Invalid)?;
    let mut names = Vec::new();
    let mut output = Vec::new();
    let mut offset = 0_usize;
    let mut total = 0_usize;
    while offset < tar.len() {
        let header = tar
            .get(offset..offset.checked_add(512).ok_or(PackageError::Invalid)?)
            .ok_or(PackageError::Invalid)?;
        if header.iter().all(|byte| *byte == 0) {
            break;
        }
        let name = tar_name(header)?;
        let size = tar_size(header)?;
        let typeflag = header.get(156).copied().unwrap_or(b'0');
        if names.len() >= MAX_PACKAGE_ENTRIES {
            return Err(PackageError::LimitExceeded("package entry"));
        }
        names.push(name.clone());
        let body_start = offset.checked_add(512).ok_or(PackageError::Invalid)?;
        let body_end = body_start.checked_add(size).ok_or(PackageError::Invalid)?;
        let body = tar.get(body_start..body_end).ok_or(PackageError::Invalid)?;
        if typeflag == b'0' && is_inspectable(&name) && output.len() < 512 {
            if body.len() > MAX_PACKAGE_ENTRY_BYTES {
                continue;
            }
            if total
                .checked_add(body.len())
                .is_some_and(|value| value <= MAX_PACKAGE_TOTAL_BYTES)
            {
                total = total.saturating_add(body.len());
                output.push(Entry {
                    name: name.clone(),
                    data: body.to_vec(),
                });
            }
        }
        let padded = size
            .checked_add(511)
            .and_then(|value| value.checked_div(512))
            .and_then(|value| value.checked_mul(512))
            .ok_or(PackageError::Invalid)?;
        offset = body_start
            .checked_add(padded)
            .ok_or(PackageError::Invalid)?;
    }
    let kind = if names
        .iter()
        .any(|name| name.ends_with("package/package.json"))
    {
        PackageKind::Npm
    } else if names.iter().any(|name| name.ends_with("/Cargo.toml")) {
        PackageKind::Crate
    } else if names.iter().any(|name| name.ends_with(".PKGINFO")) {
        PackageKind::Apk
    } else {
        PackageKind::Other
    };
    Ok(Entries {
        kind,
        names,
        inspected: output,
    })
}

fn parse_entry_metadata(name: &str, text: &str, audit: &mut PackageAudit) {
    if name.ends_with("MANIFEST.MF") || name.ends_with("METADATA") {
        parse_key_value_metadata(text, audit);
    } else if name.ends_with(".nuspec") {
        parse_xml_metadata(text, audit);
    } else if name.ends_with("package.json") {
        parse_npm_metadata(text, audit);
    } else if name.ends_with("Cargo.toml") {
        parse_cargo_metadata(text, audit);
    } else if name.ends_with("go.mod") {
        parse_go_mod(text, audit);
    } else if name.ends_with(".PKGINFO") {
        parse_pkginfo(text, audit);
    } else if name == "control" || name.ends_with("/control") || name == "RPM" {
        parse_deb_control(text, audit);
    } else if name.ends_with("pom.xml") {
        parse_maven_metadata(text, audit);
    }
}

fn parse_pkginfo(text: &str, audit: &mut PackageAudit) {
    for line in text.lines().take(500) {
        let Some((key, value)) = line.split_once('=') else {
            continue;
        };
        let key = key.trim();
        let value = value.trim();
        if matches!(
            key,
            "pkgname" | "pkgver" | "arch" | "license" | "origin" | "pkgdesc"
        ) && audit.metadata.len() < MAX_PACKAGE_METADATA
        {
            audit.metadata.push((key.to_owned(), value.to_owned()));
        }
        if key == "depend" && audit.dependencies.len() < MAX_PACKAGE_DEPENDENCIES {
            let name = value
                .split(['=', '<', '>', '~'])
                .next()
                .unwrap_or(value)
                .trim_start_matches("so:")
                .to_owned();
            if !name.is_empty() && !audit.dependencies.iter().any(|existing| existing == &name) {
                audit.dependencies.push(name);
            }
        }
    }
}

fn parse_deb_control(text: &str, audit: &mut PackageAudit) {
    for line in text.lines().take(500) {
        if line.starts_with(' ') {
            continue;
        }
        let Some((key, value)) = line.split_once(':') else {
            continue;
        };
        let key = key.trim();
        let value = value.trim();
        let keep = matches!(
            key,
            "Package"
                | "Version"
                | "Architecture"
                | "Maintainer"
                | "Section"
                | "Priority"
                | "Summary"
                | "License"
        );
        if keep && audit.metadata.len() < MAX_PACKAGE_METADATA {
            audit.metadata.push((key.to_owned(), value.to_owned()));
        }
        if matches!(key, "Depends" | "Pre-Depends") {
            for dependency in value.split(',') {
                let name = dependency
                    .split([' ', '(', '|'])
                    .find(|part| !part.is_empty())
                    .unwrap_or("");
                if !name.is_empty() && audit.dependencies.len() < MAX_PACKAGE_DEPENDENCIES {
                    audit.dependencies.push(name.to_owned());
                }
            }
        }
    }
}

fn parse_maven_metadata(text: &str, audit: &mut PackageAudit) {
    let mut properties = Vec::new();
    for key in ["groupId", "artifactId", "version", "packaging"] {
        if let Some(value) = xml_text(text, key) {
            properties.push((key.to_owned(), value));
        }
    }
    // Remove dependency-level groupId/artifactId duplicates after the project block.
    if let Some(position) = text.find("<dependencies") {
        if let Some(project) = text.get(..position) {
            properties.clear();
            for key in ["groupId", "artifactId", "version", "packaging"] {
                if let Some(value) = xml_text(project, key) {
                    properties.push((key.to_owned(), value));
                }
            }
        }
        let dependencies = text.get(position..).unwrap_or("");
        let mut cursor = 0_usize;
        while let Some(start) = dependencies
            .get(cursor..)
            .and_then(|tail| tail.find("<dependency>"))
        {
            let start = cursor.saturating_add(start);
            let Some(block) = dependencies.get(start..) else {
                break;
            };
            let Some(end) = block.find("</dependency>") else {
                break;
            };
            if let Some(block) = block.get(..end) {
                if let Some(name) = xml_text(block, "artifactId") {
                    if audit.dependencies.len() < MAX_PACKAGE_DEPENDENCIES {
                        audit.dependencies.push(name);
                    }
                }
            }
            cursor = start.saturating_add(end).saturating_add(13);
        }
    }
    for (key, value) in properties {
        if audit.metadata.len() < MAX_PACKAGE_METADATA {
            audit.metadata.push((key, value));
        }
    }
}

fn parse_key_value_metadata(text: &str, audit: &mut PackageAudit) {
    let mut last_key: Option<String> = None;
    for line in text.lines().take(500) {
        if line.starts_with(' ') {
            if let Some(key) = last_key.as_deref() {
                if let Some((index, value)) = audit
                    .metadata
                    .iter()
                    .enumerate()
                    .find(|(_index, entry)| entry.0 == key)
                {
                    let combined = format!("{}{}", value.1, line.trim());
                    if let Some(slot) = audit.metadata.get_mut(index) {
                        slot.1 = combined;
                    }
                }
            }
            continue;
        }
        let Some((key, value)) = line.split_once(':') else {
            last_key = None;
            continue;
        };
        let key = key.trim();
        let value = value.trim();
        let keep = matches!(
            key,
            "Name"
                | "Version"
                | "Implementation-Title"
                | "Implementation-Version"
                | "Bundle-Name"
                | "Bundle-Version"
                | "Created-By"
                | "Main-Class"
                | "Requires-Dist"
                | "Requires-Python"
        ) || key.starts_with("Requires-Dist");
        if keep {
            if key == "Requires-Dist" {
                if audit.dependencies.len() < MAX_PACKAGE_DEPENDENCIES {
                    audit.dependencies.push(value.to_owned());
                }
            } else if audit.metadata.len() < MAX_PACKAGE_METADATA {
                audit.metadata.push((key.to_owned(), value.to_owned()));
            }
        }
        last_key = Some(key.to_owned());
    }
}

fn parse_xml_metadata(text: &str, audit: &mut PackageAudit) {
    for key in ["id", "version", "authors", "description"] {
        if let Some(value) = xml_text(text, key) {
            if audit.metadata.len() < MAX_PACKAGE_METADATA {
                audit.metadata.push((key.to_owned(), value));
            }
        }
    }
    let mut position = 0_usize;
    while let Some(index) = text
        .get(position..)
        .and_then(|tail| tail.find("<dependency"))
    {
        let start = position.saturating_add(index);
        let Some(tail) = text.get(start..) else {
            break;
        };
        let Some(end) = tail.find('>') else {
            break;
        };
        let tag = tail.get(..end).unwrap_or("");
        if let Some(id) = attribute(tag, "id") {
            if audit.dependencies.len() < MAX_PACKAGE_DEPENDENCIES {
                audit.dependencies.push(id);
            }
        }
        position = start.saturating_add(end).saturating_add(1);
    }
}

fn parse_npm_metadata(text: &str, audit: &mut PackageAudit) {
    let Ok(value) = json::parse(text.as_bytes()) else {
        return;
    };
    for key in ["name", "version", "description", "license"] {
        if let Some(field) = value.get(key).and_then(json::JsonValue::as_str) {
            if audit.metadata.len() < MAX_PACKAGE_METADATA {
                audit.metadata.push((key.to_owned(), field.to_owned()));
            }
        }
    }
    for section in ["dependencies", "devDependencies", "optionalDependencies"] {
        if let Some(object) = value.get(section).and_then(json::JsonValue::as_object) {
            for (name, _version) in object {
                if audit.dependencies.len() >= MAX_PACKAGE_DEPENDENCIES {
                    return;
                }
                audit.dependencies.push(name.clone());
            }
        }
    }
}

fn parse_cargo_metadata(text: &str, audit: &mut PackageAudit) {
    let mut section = String::new();
    for line in text.lines().take(500) {
        let line = line.trim();
        if line.starts_with('[') && line.ends_with(']') {
            line.trim_matches(&['[', ']'][..]).clone_into(&mut section);
            continue;
        }
        let Some((key, value)) = line.split_once('=') else {
            continue;
        };
        let key = key.trim().trim_matches('"');
        let value = value.trim().trim_matches('"').trim_matches('\'');
        if key == "name" || key == "version" {
            if audit.metadata.len() < MAX_PACKAGE_METADATA {
                audit.metadata.push((key.to_owned(), value.to_owned()));
            }
        } else if section.contains("dependencies")
            && !key.is_empty()
            && audit.dependencies.len() < MAX_PACKAGE_DEPENDENCIES
        {
            audit.dependencies.push(key.to_owned());
        }
    }
}

fn parse_go_mod(text: &str, audit: &mut PackageAudit) {
    for line in text.lines().take(500) {
        let line = line.trim();
        for (prefix, key) in [("module ", "module"), ("go ", "go")] {
            if let Some(value) = line.strip_prefix(prefix) {
                if audit.metadata.len() < MAX_PACKAGE_METADATA {
                    audit.metadata.push((key.to_owned(), value.to_owned()));
                }
            }
        }
        if line.starts_with("require ") {
            let mut parts = line.split_whitespace();
            let _ = parts.next();
            if let Some(module) = parts.next() {
                if audit.dependencies.len() < MAX_PACKAGE_DEPENDENCIES {
                    audit.dependencies.push(module.to_owned());
                }
            }
        }
    }
}

fn xml_text(text: &str, tag: &str) -> Option<String> {
    let open = format!("<{tag}>");
    let close = format!("</{tag}>");
    let start = text.find(&open)?.checked_add(open.len())?;
    let end = text.get(start..)?.find(&close)?.checked_add(start)?;
    Some(text.get(start..end)?.trim().to_owned())
}

fn attribute(tag: &str, name: &str) -> Option<String> {
    for quote in ['"', '\''] {
        let needle = format!("{name}={quote}");
        if let Some(start) = tag.find(&needle) {
            let value_start = start.checked_add(needle.len())?;
            let end = tag
                .get(value_start..)?
                .find(quote)?
                .checked_add(value_start)?;
            return Some(tag.get(value_start..end)?.to_owned());
        }
    }
    None
}

fn is_inspectable(name: &str) -> bool {
    let lower = name.to_ascii_lowercase();
    lower.ends_with("manifest.mf")
        || lower.ends_with("metadata")
        || lower.ends_with(".nuspec")
        || lower.ends_with("package.json")
        || lower.ends_with("cargo.toml")
        || lower.ends_with("go.mod")
        || lower.ends_with(".pem")
        || lower.ends_with(".key")
        || lower.ends_with(".json")
        || lower.ends_with(".toml")
        || lower.ends_with(".xml")
        || lower.ends_with(".properties")
        || lower.ends_with(".yaml")
        || lower.ends_with(".yml")
        || lower.ends_with(".conf")
        || lower.ends_with(".rs")
        || lower.ends_with(".py")
        || lower.ends_with(".js")
        || lower.ends_with(".ts")
        || lower.ends_with(".txt")
        || lower.ends_with(".pkginfo")
        || lower == "control"
        || lower.ends_with("/control")
        || lower.ends_with("pom.xml")
        || lower == "rpm"
}

fn is_crypto_name(name: &str) -> bool {
    let lower = name.to_ascii_lowercase();
    [
        "crypto",
        "openssl",
        "bouncycastle",
        "bcprov",
        "rustls",
        "ring",
        "cryptography",
        "pycryptodome",
        "rsa",
        "ecdsa",
        "ed25519",
        "aes",
        "sha1",
        "sha256",
        "md5",
        "tls",
        "ssl",
        "jwt",
    ]
    .iter()
    .any(|marker| lower.contains(marker))
}

struct ZipEntry {
    name: String,
    flags: u16,
    method: u16,
    compressed_size: u64,
    uncompressed_size: u64,
    local_offset: u64,
}

#[allow(clippy::too_many_lines)] // Central-directory and ZIP64 fields.
fn read_zip_entries(data: &[u8]) -> Result<Vec<ZipEntry>, PackageError> {
    let eocd = find_zip_eocd(data)?;
    let disk = read_u16_le(data, eocd.checked_add(4).ok_or(PackageError::Invalid)?)?;
    let central_disk = read_u16_le(data, eocd.checked_add(6).ok_or(PackageError::Invalid)?)?;
    let entries_disk = read_u16_le(data, eocd.checked_add(8).ok_or(PackageError::Invalid)?)?;
    let entries_total = read_u16_le(data, eocd.checked_add(10).ok_or(PackageError::Invalid)?)?;
    let central_size = read_u32_le(data, eocd.checked_add(12).ok_or(PackageError::Invalid)?)?;
    let central_offset = read_u32_le(data, eocd.checked_add(16).ok_or(PackageError::Invalid)?)?;
    let mut zip64 = None;
    if let Some(locator) = eocd.checked_sub(20) {
        if read_u32_le(data, locator).ok() == Some(ZIP64_LOCATOR) {
            let offset = read_u64_le(data, locator.checked_add(8).ok_or(PackageError::Invalid)?)?;
            zip64 = Some(usize::try_from(offset).map_err(|_error| PackageError::Invalid)?);
        }
    }
    let (entries, central_size, central_offset, central_limit) = if let Some(offset) = zip64 {
        if read_u32_le(data, offset)? != ZIP64_EOCD {
            return Err(PackageError::Invalid);
        }
        let record_size = read_u64_le(data, offset.checked_add(4).ok_or(PackageError::Invalid)?)?;
        let record_end = offset
            .checked_add(12)
            .and_then(|value| value.checked_add(usize::try_from(record_size).ok()?))
            .ok_or(PackageError::Invalid)?;
        if record_size < 44 || record_end > data.len() {
            return Err(PackageError::Invalid);
        }
        let entries = read_u64_le(data, offset.checked_add(32).ok_or(PackageError::Invalid)?)?;
        let size = read_u64_le(data, offset.checked_add(40).ok_or(PackageError::Invalid)?)?;
        let central = read_u64_le(data, offset.checked_add(48).ok_or(PackageError::Invalid)?)?;
        (entries, size, central, offset)
    } else {
        if disk != 0
            || central_disk != 0
            || entries_disk != entries_total
            || entries_total == u16::MAX
            || central_size == u32::MAX
            || central_offset == u32::MAX
        {
            return Err(PackageError::Unsupported(
                "multi-disk or ZIP64 central directory",
            ));
        }
        (
            u64::from(entries_total),
            u64::from(central_size),
            u64::from(central_offset),
            eocd,
        )
    };
    let entries = usize::try_from(entries).map_err(|_error| PackageError::Invalid)?;
    if entries > MAX_PACKAGE_ENTRIES {
        return Err(PackageError::LimitExceeded("package entry"));
    }
    let central_start = usize::try_from(central_offset).map_err(|_error| PackageError::Invalid)?;
    let central_len = usize::try_from(central_size).map_err(|_error| PackageError::Invalid)?;
    let central_end = central_start
        .checked_add(central_len)
        .ok_or(PackageError::Invalid)?;
    if central_end > central_limit || central_end > data.len() {
        return Err(PackageError::Invalid);
    }
    let mut output = Vec::new();
    let mut position = central_start;
    for _ in 0..entries {
        if read_u32_le(data, position)? != ZIP_CENTRAL {
            return Err(PackageError::Invalid);
        }
        let flags = read_u16_le(data, position.checked_add(8).ok_or(PackageError::Invalid)?)?;
        let method = read_u16_le(data, position.checked_add(10).ok_or(PackageError::Invalid)?)?;
        let compressed = read_u32_le(data, position.checked_add(20).ok_or(PackageError::Invalid)?)?;
        let uncompressed =
            read_u32_le(data, position.checked_add(24).ok_or(PackageError::Invalid)?)?;
        let name_len = usize::from(read_u16_le(
            data,
            position.checked_add(28).ok_or(PackageError::Invalid)?,
        )?);
        let extra_len = usize::from(read_u16_le(
            data,
            position.checked_add(30).ok_or(PackageError::Invalid)?,
        )?);
        let comment_len = usize::from(read_u16_le(
            data,
            position.checked_add(32).ok_or(PackageError::Invalid)?,
        )?);
        let local_offset =
            read_u32_le(data, position.checked_add(42).ok_or(PackageError::Invalid)?)?;
        let name_start = position.checked_add(46).ok_or(PackageError::Invalid)?;
        let name_end = name_start
            .checked_add(name_len)
            .ok_or(PackageError::Invalid)?;
        let extra_end = name_end
            .checked_add(extra_len)
            .ok_or(PackageError::Invalid)?;
        let next = extra_end
            .checked_add(comment_len)
            .ok_or(PackageError::Invalid)?;
        if next > central_end {
            return Err(PackageError::Invalid);
        }
        let name = data
            .get(name_start..name_end)
            .ok_or(PackageError::Invalid)?;
        let name = String::from_utf8_lossy(name).replace('\\', "/");
        let (compressed_size, uncompressed_size, local_offset) = resolve_zip64(
            data,
            name_end,
            extra_end,
            compressed,
            uncompressed,
            local_offset,
        )?;
        position = next;
        if name.ends_with('/') {
            continue;
        }
        output.push(ZipEntry {
            name,
            flags,
            method,
            compressed_size,
            uncompressed_size,
            local_offset,
        });
    }
    Ok(output)
}

fn extract_zip_entry(data: &[u8], entry: &ZipEntry) -> Result<Option<Vec<u8>>, PackageError> {
    if entry.flags & 0x0001 != 0 {
        return Ok(None);
    }
    let local = usize::try_from(entry.local_offset).map_err(|_error| PackageError::Invalid)?;
    if read_u32_le(data, local)? != ZIP_LOCAL {
        return Err(PackageError::Invalid);
    }
    let name_len = usize::from(read_u16_le(
        data,
        local.checked_add(26).ok_or(PackageError::Invalid)?,
    )?);
    let extra_len = usize::from(read_u16_le(
        data,
        local.checked_add(28).ok_or(PackageError::Invalid)?,
    )?);
    let start = local
        .checked_add(30)
        .and_then(|value| value.checked_add(name_len))
        .and_then(|value| value.checked_add(extra_len))
        .ok_or(PackageError::Invalid)?;
    let compressed_size =
        usize::try_from(entry.compressed_size).map_err(|_error| PackageError::Invalid)?;
    let end = start
        .checked_add(compressed_size)
        .ok_or(PackageError::Invalid)?;
    let compressed = data.get(start..end).ok_or(PackageError::Invalid)?;
    match entry.method {
        0 => Ok(Some(compressed.to_vec())),
        8 => {
            let cap = usize::try_from(entry.uncompressed_size)
                .unwrap_or(MAX_PACKAGE_ENTRY_BYTES)
                .min(MAX_PACKAGE_ENTRY_BYTES);
            let (output, _consumed) =
                inflate(compressed, cap).map_err(|_error| PackageError::Invalid)?;
            Ok(Some(output))
        }
        _ => Err(PackageError::Unsupported("ZIP compression method")),
    }
}

fn resolve_zip64(
    data: &[u8],
    extra_start: usize,
    extra_end: usize,
    compressed: u32,
    uncompressed: u32,
    local_offset: u32,
) -> Result<(u64, u64, u64), PackageError> {
    if compressed != u32::MAX && uncompressed != u32::MAX && local_offset != u32::MAX {
        return Ok((
            u64::from(compressed),
            u64::from(uncompressed),
            u64::from(local_offset),
        ));
    }
    let mut position = extra_start;
    while position.checked_add(4).is_some_and(|end| end <= extra_end) {
        let id = read_u16_le(data, position)?;
        let size = usize::from(read_u16_le(
            data,
            position.checked_add(2).ok_or(PackageError::Invalid)?,
        )?);
        let body_start = position.checked_add(4).ok_or(PackageError::Invalid)?;
        let body_end = body_start.checked_add(size).ok_or(PackageError::Invalid)?;
        if body_end > extra_end {
            return Err(PackageError::Invalid);
        }
        if id == 0x0001 {
            let mut cursor = body_start;
            let mut uncompressed64 = u64::from(uncompressed);
            let mut compressed64 = u64::from(compressed);
            let mut offset64 = u64::from(local_offset);
            if uncompressed == u32::MAX {
                uncompressed64 = read_u64_le(data, cursor)?;
                cursor = cursor.checked_add(8).ok_or(PackageError::Invalid)?;
            }
            if compressed == u32::MAX {
                compressed64 = read_u64_le(data, cursor)?;
                cursor = cursor.checked_add(8).ok_or(PackageError::Invalid)?;
            }
            if local_offset == u32::MAX {
                offset64 = read_u64_le(data, cursor)?;
                cursor = cursor.checked_add(8).ok_or(PackageError::Invalid)?;
            }
            if cursor > body_end {
                return Err(PackageError::Invalid);
            }
            return Ok((compressed64, uncompressed64, offset64));
        }
        position = body_end;
    }
    Err(PackageError::Invalid)
}

fn find_zip_eocd(data: &[u8]) -> Result<usize, PackageError> {
    let minimum = 22_usize;
    if data.len() < minimum {
        return Err(PackageError::Invalid);
    }
    let mut offset = data.len().saturating_sub(minimum);
    loop {
        if read_u32_le(data, offset).ok() == Some(ZIP_EOCD) {
            let comment = usize::from(read_u16_le(
                data,
                offset.checked_add(20).ok_or(PackageError::Invalid)?,
            )?);
            if offset
                .checked_add(minimum)
                .and_then(|value| value.checked_add(comment))
                .is_some_and(|end| end <= data.len())
            {
                return Ok(offset);
            }
        }
        if offset == 0 {
            break;
        }
        offset = offset.saturating_sub(1);
    }
    Err(PackageError::Invalid)
}

fn tar_name(header: &[u8]) -> Result<String, PackageError> {
    let name = header.get(..100).ok_or(PackageError::Invalid)?;
    let name = name.split(|byte| *byte == 0).next().unwrap_or(name);
    let prefix = header.get(345..500).ok_or(PackageError::Invalid)?;
    let prefix = prefix.split(|byte| *byte == 0).next().unwrap_or(prefix);
    let mut output = String::new();
    if !prefix.is_empty() {
        output.push_str(&String::from_utf8_lossy(prefix));
        output.push('/');
    }
    output.push_str(&String::from_utf8_lossy(name));
    Ok(output)
}

fn tar_size(header: &[u8]) -> Result<usize, PackageError> {
    let field = header.get(124..136).ok_or(PackageError::Invalid)?;
    let text = std::str::from_utf8(field).map_err(|_error| PackageError::Invalid)?;
    let text = text.trim_matches(|character: char| character == '\0' || character == ' ');
    if text.is_empty() {
        return Ok(0);
    }
    usize::from_str_radix(text, 8).map_err(|_error| PackageError::Invalid)
}

fn read_u16_le(data: &[u8], offset: usize) -> Result<u16, PackageError> {
    let bytes = data
        .get(offset..offset.checked_add(2).ok_or(PackageError::Invalid)?)
        .ok_or(PackageError::Invalid)?;
    let bytes: [u8; 2] = bytes.try_into().map_err(|_error| PackageError::Invalid)?;
    Ok(u16::from_le_bytes(bytes))
}

fn read_u32_le(data: &[u8], offset: usize) -> Result<u32, PackageError> {
    let bytes = data
        .get(offset..offset.checked_add(4).ok_or(PackageError::Invalid)?)
        .ok_or(PackageError::Invalid)?;
    let bytes: [u8; 4] = bytes.try_into().map_err(|_error| PackageError::Invalid)?;
    Ok(u32::from_le_bytes(bytes))
}

fn read_u64_le(data: &[u8], offset: usize) -> Result<u64, PackageError> {
    let bytes = data
        .get(offset..offset.checked_add(8).ok_or(PackageError::Invalid)?)
        .ok_or(PackageError::Invalid)?;
    let bytes: [u8; 8] = bytes.try_into().map_err(|_error| PackageError::Invalid)?;
    Ok(u64::from_le_bytes(bytes))
}

const fn finding(
    code: &'static str,
    title: &'static str,
    severity: Severity,
    detail: String,
) -> PackageFinding {
    PackageFinding {
        code,
        title,
        severity,
        detail,
    }
}

/// Returns a deterministic package fingerprint for provenance reports.
#[inline]
#[must_use]
pub fn package_fingerprint(data: &[u8]) -> String {
    let digest = sha256(data);
    let mut output = String::with_capacity(64);
    for byte in digest {
        let _ = core::fmt::Write::write_fmt(&mut output, format_args!("{byte:02x}"));
    }
    output
}

#[cfg(test)]
mod tests {
    #![allow(clippy::expect_used, clippy::panic, clippy::unwrap_used)]

    use super::{PackageError, PackageKind, audit_package};

    #[test]
    fn inventories_jar_manifest_and_signature_status() {
        let audit =
            audit_package(include_bytes!("../tests/fixtures/package_test.jar")).expect("jar");
        assert_eq!(audit.kind(), PackageKind::Jar);
        assert_eq!(audit.classes(), 1);
        assert!(
            audit
                .metadata()
                .iter()
                .any(|(key, value)| key == "Implementation-Title" && value == "Crypto Demo")
        );
        assert!(
            audit
                .findings()
                .iter()
                .any(|finding| finding.code() == "package_jar_unsigned")
        );
        assert!(
            audit
                .findings()
                .iter()
                .any(|finding| finding.code() == "package_private_key_material")
        );
    }

    #[test]
    fn inventories_wheel_nupkg_npm_and_crate() {
        let wheel =
            audit_package(include_bytes!("../tests/fixtures/package_test.whl")).expect("wheel");
        assert_eq!(wheel.kind(), PackageKind::Wheel);
        assert!(
            wheel
                .metadata()
                .iter()
                .any(|(key, value)| key == "Name" && value == "demo-wheel")
        );

        let nupkg =
            audit_package(include_bytes!("../tests/fixtures/package_test.nupkg")).expect("nupkg");
        assert_eq!(nupkg.kind(), PackageKind::Nupkg);
        assert!(
            nupkg
                .metadata()
                .iter()
                .any(|(key, value)| key == "id" && value == "Demo.NuGet")
        );

        let npm = audit_package(include_bytes!("../tests/fixtures/package_test.tgz")).expect("npm");
        assert_eq!(npm.kind(), PackageKind::Npm);
        assert!(
            npm.metadata()
                .iter()
                .any(|(key, value)| key == "name" && value == "demo-npm")
        );

        let krate =
            audit_package(include_bytes!("../tests/fixtures/package_test.crate")).expect("crate");
        assert_eq!(krate.kind(), PackageKind::Crate);
        assert!(
            krate
                .metadata()
                .iter()
                .any(|(key, value)| key == "name" && value == "demo-crate")
        );
    }

    #[test]
    fn inventories_real_rpm_package() {
        let audit =
            audit_package(include_bytes!("../tests/fixtures/package_test.rpm")).expect("rpm");
        assert_eq!(audit.kind(), PackageKind::Rpm);
        assert!(
            audit
                .metadata()
                .iter()
                .any(|(key, value)| key == "Package" && value == "demo-rpm")
        );
        assert!(audit.dependencies().iter().any(|name| name == "openssl"));
    }

    #[test]
    fn rejects_unrecognized_input() {
        assert!(matches!(
            audit_package(b"not a package"),
            Err(PackageError::Invalid)
        ));
    }
}
