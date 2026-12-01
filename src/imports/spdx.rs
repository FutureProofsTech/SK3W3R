//! SPDX 2.3 JSON and tag-value package inventory import.

use crate::imports::json::{JsonError, JsonValue, parse};

/// Maximum SPDX file size accepted by the CLI.
pub const MAX_SPDX_FILE_BYTES: u64 = 64 * 1024 * 1024;
/// Maximum packages accepted from one SPDX document.
pub const MAX_SPDX_PACKAGES: usize = 100_000;
/// Maximum checksums retained per package.
pub const MAX_SPDX_CHECKSUMS: usize = 32;
/// Maximum external references retained per package.
pub const MAX_SPDX_REFERENCES: usize = 32;
/// Maximum bytes accepted in one tag-value field.
pub const MAX_SPDX_TAG_VALUE_FIELD: usize = 1024 * 1024;

/// SPDX import failure.
#[derive(Debug)]
#[non_exhaustive]
pub enum SpdxError {
    /// JSON parsing failed.
    Json(JsonError),
    /// The document is not SPDX JSON.
    NotSpdx,
    /// A required top-level field has the wrong shape.
    InvalidDocument,
    /// A retention cap was exceeded.
    LimitExceeded(&'static str),
}

impl std::fmt::Display for SpdxError {
    #[inline]
    fn fmt(&self, formatter: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        match self {
            Self::Json(error) => write!(formatter, "JSON error: {error}"),
            Self::NotSpdx => formatter.write_str("not an SPDX document"),
            Self::InvalidDocument => formatter.write_str("invalid SPDX document"),
            Self::LimitExceeded(what) => write!(formatter, "{what} limit exceeded"),
        }
    }
}

impl std::error::Error for SpdxError {
    #[inline]
    fn source(&self) -> Option<&(dyn std::error::Error + 'static)> {
        match self {
            Self::Json(error) => Some(error),
            _ => None,
        }
    }
}

impl From<JsonError> for SpdxError {
    #[inline]
    fn from(error: JsonError) -> Self {
        Self::Json(error)
    }
}

/// One SPDX package entry.
#[derive(Debug)]
#[non_exhaustive]
pub struct SpdxPackage {
    name: String,
    spdx_id: Option<String>,
    version: Option<String>,
    supplier: Option<String>,
    originator: Option<String>,
    download_location: Option<String>,
    license_concluded: Option<String>,
    license_declared: Option<String>,
    checksums: Vec<SpdxChecksum>,
    references: Vec<SpdxReference>,
}

impl SpdxPackage {
    /// Returns the package name.
    #[inline]
    #[must_use]
    pub fn name(&self) -> &str {
        &self.name
    }

    /// Returns the SPDX package identifier.
    #[inline]
    #[must_use]
    pub fn spdx_id(&self) -> Option<&str> {
        self.spdx_id.as_deref()
    }

    /// Returns the package version.
    #[inline]
    #[must_use]
    pub fn version(&self) -> Option<&str> {
        self.version.as_deref()
    }

    /// Returns the supplier.
    #[inline]
    #[must_use]
    pub fn supplier(&self) -> Option<&str> {
        self.supplier.as_deref()
    }

    /// Returns the originator.
    #[inline]
    #[must_use]
    pub fn originator(&self) -> Option<&str> {
        self.originator.as_deref()
    }

    /// Returns the download location.
    #[inline]
    #[must_use]
    pub fn download_location(&self) -> Option<&str> {
        self.download_location.as_deref()
    }

    /// Returns the concluded license.
    #[inline]
    #[must_use]
    pub fn license_concluded(&self) -> Option<&str> {
        self.license_concluded.as_deref()
    }

    /// Returns the declared license.
    #[inline]
    #[must_use]
    pub fn license_declared(&self) -> Option<&str> {
        self.license_declared.as_deref()
    }

    /// Returns package checksums.
    #[inline]
    #[must_use]
    pub fn checksums(&self) -> &[SpdxChecksum] {
        &self.checksums
    }

    /// Returns package external references.
    #[inline]
    #[must_use]
    pub fn references(&self) -> &[SpdxReference] {
        &self.references
    }
}

/// One SPDX checksum.
#[derive(Debug)]
#[non_exhaustive]
pub struct SpdxChecksum {
    algorithm: String,
    value: String,
}

impl SpdxChecksum {
    /// Returns the checksum algorithm.
    #[inline]
    #[must_use]
    pub fn algorithm(&self) -> &str {
        &self.algorithm
    }

    /// Returns the checksum value.
    #[inline]
    #[must_use]
    pub fn value(&self) -> &str {
        &self.value
    }
}

/// One SPDX external reference.
#[derive(Debug)]
#[non_exhaustive]
pub struct SpdxReference {
    category: Option<String>,
    reference_type: Option<String>,
    locator: Option<String>,
}

impl SpdxReference {
    /// Returns the reference category.
    #[inline]
    #[must_use]
    pub fn category(&self) -> Option<&str> {
        self.category.as_deref()
    }

    /// Returns the reference type.
    #[inline]
    #[must_use]
    pub fn reference_type(&self) -> Option<&str> {
        self.reference_type.as_deref()
    }

    /// Returns the reference locator.
    #[inline]
    #[must_use]
    pub fn locator(&self) -> Option<&str> {
        self.locator.as_deref()
    }
}

/// One imported SPDX document.
#[derive(Debug)]
#[non_exhaustive]
pub struct SpdxDocument {
    spdx_version: String,
    name: String,
    namespace: Option<String>,
    packages: Vec<SpdxPackage>,
}

impl SpdxDocument {
    /// Returns the SPDX version.
    #[inline]
    #[must_use]
    pub fn spdx_version(&self) -> &str {
        &self.spdx_version
    }

    /// Returns the document name.
    #[inline]
    #[must_use]
    pub fn name(&self) -> &str {
        &self.name
    }

    /// Returns the document namespace.
    #[inline]
    #[must_use]
    pub fn namespace(&self) -> Option<&str> {
        self.namespace.as_deref()
    }

    /// Returns imported packages.
    #[inline]
    #[must_use]
    pub fn packages(&self) -> &[SpdxPackage] {
        &self.packages
    }
}

/// Parses one SPDX 2.3 JSON document.
///
/// # Errors
///
/// Returns [`SpdxError`] for invalid JSON, a non-SPDX document, invalid
/// top-level fields, or a package/checksum/reference cap violation.
#[inline]
#[must_use = "the result must be handled"]
pub fn parse_spdx(data: &[u8]) -> Result<SpdxDocument, SpdxError> {
    let document = parse(data)?;
    let spdx_version = document
        .get("spdxVersion")
        .and_then(JsonValue::as_str)
        .ok_or(SpdxError::NotSpdx)?;
    if !spdx_version.starts_with("SPDX-2.") {
        return Err(SpdxError::NotSpdx);
    }
    let name = document
        .get("name")
        .and_then(JsonValue::as_str)
        .ok_or(SpdxError::InvalidDocument)?
        .to_owned();
    let namespace = document
        .get("documentNamespace")
        .and_then(JsonValue::as_str)
        .map(ToOwned::to_owned);
    let packages: &[JsonValue] = match document.get("packages") {
        None => &[],
        Some(value) => value.as_array().ok_or(SpdxError::InvalidDocument)?,
    };
    if packages.len() > MAX_SPDX_PACKAGES {
        return Err(SpdxError::LimitExceeded("package"));
    }

    let mut imported = Vec::new();
    for value in packages {
        let Some(object) = value.as_object() else {
            continue;
        };
        let Some(name) = member(object, "name").and_then(JsonValue::as_str) else {
            continue;
        };
        let checksums = parse_checksums(member(object, "checksums"))?;
        let references = parse_references(member(object, "externalRefs"))?;
        imported.push(SpdxPackage {
            name: name.to_owned(),
            spdx_id: member(object, "SPDXID")
                .and_then(JsonValue::as_str)
                .map(ToOwned::to_owned),
            version: member(object, "versionInfo")
                .and_then(JsonValue::as_str)
                .map(ToOwned::to_owned),
            supplier: member(object, "supplier")
                .and_then(JsonValue::as_str)
                .map(ToOwned::to_owned),
            originator: member(object, "originator")
                .and_then(JsonValue::as_str)
                .map(ToOwned::to_owned),
            download_location: member(object, "downloadLocation")
                .and_then(JsonValue::as_str)
                .map(ToOwned::to_owned),
            license_concluded: member(object, "licenseConcluded")
                .and_then(JsonValue::as_str)
                .map(ToOwned::to_owned),
            license_declared: member(object, "licenseDeclared")
                .and_then(JsonValue::as_str)
                .map(ToOwned::to_owned),
            checksums,
            references,
        });
    }

    Ok(SpdxDocument {
        spdx_version: spdx_version.to_owned(),
        name,
        namespace,
        packages: imported,
    })
}

/// Parses an SPDX document in JSON or tag-value form.
///
/// # Errors
///
/// Returns [`SpdxError`] for invalid JSON, malformed tag-value input, a
/// non-SPDX document, invalid fields, or a cap violation.
#[inline]
#[must_use = "the result must be handled"]
pub fn parse_spdx_auto(data: &[u8]) -> Result<SpdxDocument, SpdxError> {
    let trimmed = skip_prefix_whitespace(data);
    if trimmed.starts_with(b"SPDXVersion:") || trimmed.starts_with(b"#") {
        parse_spdx_tag_value(data)
    } else {
        parse_spdx(data)
    }
}

fn skip_prefix_whitespace(data: &[u8]) -> &[u8] {
    let mut offset = 0_usize;
    while let Some(byte) = data.get(offset) {
        if !byte.is_ascii_whitespace() {
            break;
        }
        offset = offset.saturating_add(1);
    }
    data.get(offset..).unwrap_or_default()
}

/// Parses one SPDX 2.3 tag-value document.
///
/// Supported document tags are `SPDXVersion`, `DocumentName`, and
/// `DocumentNamespace`. Supported package tags are `PackageName`, `SPDXID`,
/// `PackageVersion`, `PackageSupplier`, `PackageOriginator`,
/// `PackageDownloadLocation`, `PackageLicenseConcluded`,
/// `PackageLicenseDeclared`, `PackageChecksum`, and `ExternalRef`. Unknown tags
/// are ignored. Multi-line `<text>` values are not expanded.
///
/// # Errors
///
/// Returns [`SpdxError`] for non-UTF-8 input, a non-SPDX document, a missing
/// document name, malformed package fields, or a cap violation.
#[inline]
#[must_use = "the result must be handled"]
pub fn parse_spdx_tag_value(data: &[u8]) -> Result<SpdxDocument, SpdxError> {
    if u64::try_from(data.len()).unwrap_or(u64::MAX) > MAX_SPDX_FILE_BYTES {
        return Err(SpdxError::LimitExceeded("SPDX file"));
    }
    let text = std::str::from_utf8(data).map_err(|_error| SpdxError::InvalidDocument)?;
    let mut version = None;
    let mut name = None;
    let mut namespace = None;
    let mut package: Option<PackageBuilder> = None;
    let mut packages = Vec::new();

    for raw in text.lines() {
        let line = raw.trim_end_matches('\r').trim();
        if line.is_empty() || line.starts_with('#') {
            continue;
        }
        let Some((tag, value)) = line.split_once(':') else {
            continue;
        };
        let tag = tag.trim();
        let value = value.trim();
        if value.len() > MAX_SPDX_TAG_VALUE_FIELD {
            return Err(SpdxError::LimitExceeded("SPDX tag-value field"));
        }
        match tag {
            "SPDXVersion" => version = Some(value.to_owned()),
            "DocumentName" => name = Some(value.to_owned()),
            "DocumentNamespace" => namespace = Some(value.to_owned()),
            "PackageName" => {
                if let Some(builder) = package.take() {
                    packages.push(builder.finish()?);
                }
                if packages.len() >= MAX_SPDX_PACKAGES {
                    return Err(SpdxError::LimitExceeded("package"));
                }
                package = Some(PackageBuilder {
                    name: value.to_owned(),
                    ..PackageBuilder::default()
                });
            }
            "SPDXID" => {
                if let Some(builder) = package.as_mut() {
                    builder.spdx_id = Some(value.to_owned());
                }
            }
            "PackageVersion" => set_package_field(&mut package, |builder| {
                builder.version = Some(value.to_owned());
            }),
            "PackageSupplier" => set_package_field(&mut package, |builder| {
                builder.supplier = Some(value.to_owned());
            }),
            "PackageOriginator" => set_package_field(&mut package, |builder| {
                builder.originator = Some(value.to_owned());
            }),
            "PackageDownloadLocation" => set_package_field(&mut package, |builder| {
                builder.download_location = Some(value.to_owned());
            }),
            "PackageLicenseConcluded" => set_package_field(&mut package, |builder| {
                builder.license_concluded = Some(value.to_owned());
            }),
            "PackageLicenseDeclared" => set_package_field(&mut package, |builder| {
                builder.license_declared = Some(value.to_owned());
            }),
            "PackageChecksum" => {
                if let Some(builder) = package.as_mut() {
                    builder.checksums.push(parse_tag_checksum(value)?);
                }
            }
            "ExternalRef" => {
                if let Some(builder) = package.as_mut() {
                    builder.references.push(parse_tag_reference(value)?);
                }
            }
            _ => {}
        }
    }
    if let Some(builder) = package {
        packages.push(builder.finish()?);
    }

    let spdx_version = version.ok_or(SpdxError::NotSpdx)?;
    if !spdx_version.starts_with("SPDX-2.") {
        return Err(SpdxError::NotSpdx);
    }
    let name = name.ok_or(SpdxError::InvalidDocument)?;
    Ok(SpdxDocument {
        spdx_version,
        name,
        namespace,
        packages,
    })
}

fn set_package_field(package: &mut Option<PackageBuilder>, set: impl FnOnce(&mut PackageBuilder)) {
    if let Some(builder) = package.as_mut() {
        set(builder);
    }
}

fn parse_tag_checksum(value: &str) -> Result<SpdxChecksum, SpdxError> {
    let (algorithm, checksum) = value.split_once(':').ok_or(SpdxError::InvalidDocument)?;
    let algorithm = algorithm.trim();
    let checksum = checksum.trim();
    if algorithm.is_empty() || checksum.is_empty() {
        return Err(SpdxError::InvalidDocument);
    }
    Ok(SpdxChecksum {
        algorithm: algorithm.to_owned(),
        value: checksum.to_owned(),
    })
}

fn parse_tag_reference(value: &str) -> Result<SpdxReference, SpdxError> {
    let mut parts = value.split_whitespace();
    let category = parts.next().ok_or(SpdxError::InvalidDocument)?;
    let reference_type = parts.next().ok_or(SpdxError::InvalidDocument)?;
    let locator = parts.next().ok_or(SpdxError::InvalidDocument)?;
    Ok(SpdxReference {
        category: Some(category.to_owned()),
        reference_type: Some(reference_type.to_owned()),
        locator: Some(locator.to_owned()),
    })
}

#[derive(Debug, Default)]
struct PackageBuilder {
    name: String,
    spdx_id: Option<String>,
    version: Option<String>,
    supplier: Option<String>,
    originator: Option<String>,
    download_location: Option<String>,
    license_concluded: Option<String>,
    license_declared: Option<String>,
    checksums: Vec<SpdxChecksum>,
    references: Vec<SpdxReference>,
}

impl PackageBuilder {
    fn finish(self) -> Result<SpdxPackage, SpdxError> {
        if self.name.is_empty() {
            return Err(SpdxError::InvalidDocument);
        }
        if self.checksums.len() > MAX_SPDX_CHECKSUMS {
            return Err(SpdxError::LimitExceeded("checksum"));
        }
        if self.references.len() > MAX_SPDX_REFERENCES {
            return Err(SpdxError::LimitExceeded("external-reference"));
        }
        Ok(SpdxPackage {
            name: self.name,
            spdx_id: self.spdx_id,
            version: self.version,
            supplier: self.supplier,
            originator: self.originator,
            download_location: self.download_location,
            license_concluded: self.license_concluded,
            license_declared: self.license_declared,
            checksums: self.checksums,
            references: self.references,
        })
    }
}

fn parse_checksums(value: Option<&JsonValue>) -> Result<Vec<SpdxChecksum>, SpdxError> {
    let Some(values) = value.and_then(JsonValue::as_array) else {
        return Ok(Vec::new());
    };
    if values.len() > MAX_SPDX_CHECKSUMS {
        return Err(SpdxError::LimitExceeded("checksum"));
    }
    let mut checksums = Vec::new();
    for value in values {
        let Some(object) = value.as_object() else {
            continue;
        };
        let Some(algorithm) = member(object, "algorithm").and_then(JsonValue::as_str) else {
            continue;
        };
        let Some(checksum) = member(object, "checksumValue").and_then(JsonValue::as_str) else {
            continue;
        };
        checksums.push(SpdxChecksum {
            algorithm: algorithm.to_owned(),
            value: checksum.to_owned(),
        });
    }
    Ok(checksums)
}

fn parse_references(value: Option<&JsonValue>) -> Result<Vec<SpdxReference>, SpdxError> {
    let Some(values) = value.and_then(JsonValue::as_array) else {
        return Ok(Vec::new());
    };
    if values.len() > MAX_SPDX_REFERENCES {
        return Err(SpdxError::LimitExceeded("external-reference"));
    }
    let mut references = Vec::new();
    for value in values {
        let Some(object) = value.as_object() else {
            continue;
        };
        references.push(SpdxReference {
            category: member(object, "referenceCategory")
                .and_then(JsonValue::as_str)
                .map(ToOwned::to_owned),
            reference_type: member(object, "referenceType")
                .and_then(JsonValue::as_str)
                .map(ToOwned::to_owned),
            locator: member(object, "referenceLocator")
                .and_then(JsonValue::as_str)
                .map(ToOwned::to_owned),
        });
    }
    Ok(references)
}

fn member<'a>(object: &'a [(String, JsonValue)], key: &str) -> Option<&'a JsonValue> {
    object
        .iter()
        .find(|(name, _value)| name == key)
        .map(|(_name, value)| value)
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

    use super::{SpdxError, parse_spdx, parse_spdx_auto, parse_spdx_tag_value};

    const SAMPLE: &str = r#"{
      "spdxVersion": "SPDX-2.3",
      "dataLicense": "CC0-1.0",
      "SPDXID": "SPDXRef-DOCUMENT",
      "name": "example-sbom",
      "documentNamespace": "https://example.test/spdx",
      "packages": [
        {
          "name": "openssl",
          "SPDXID": "SPDXRef-Package-openssl",
          "versionInfo": "3.5.0",
          "supplier": "Organization: OpenSSL",
          "downloadLocation": "https://example.test/openssl",
          "licenseConcluded": "Apache-2.0",
          "checksums": [{"algorithm": "SHA256", "checksumValue": "abc"}],
          "externalRefs": [{
            "referenceCategory": "PACKAGE-MANAGER",
            "referenceType": "purl",
            "referenceLocator": "pkg:generic/openssl@3.5.0"
          }]
        }
      ]
    }"#;

    #[test]
    fn imports_packages_and_evidence() {
        let document = parse_spdx(SAMPLE.as_bytes()).expect("spdx");
        assert_eq!(document.spdx_version(), "SPDX-2.3");
        assert_eq!(document.name(), "example-sbom");
        assert_eq!(document.packages().len(), 1);
        let package = &document.packages()[0];
        assert_eq!(package.name(), "openssl");
        assert_eq!(package.version(), Some("3.5.0"));
        assert_eq!(package.checksums()[0].algorithm(), "SHA256");
        assert_eq!(
            package.references()[0].locator(),
            Some("pkg:generic/openssl@3.5.0")
        );
    }

    const TAG_VALUE: &str = "\
# sample SPDX tag-value document
SPDXVersion: SPDX-2.3
DataLicense: CC0-1.0
DocumentName: example-sbom
DocumentNamespace: https://example.test/spdx

PackageName: openssl
SPDXID: SPDXRef-Package-openssl
PackageVersion: 3.5.0
PackageSupplier: Organization: OpenSSL
PackageDownloadLocation: https://example.test/openssl
PackageLicenseConcluded: Apache-2.0
PackageChecksum: SHA256: abc
ExternalRef: PACKAGE-MANAGER purl pkg:generic/openssl@3.5.0

PackageName: libcrypto
PackageVersion: 3.5.0
";

    #[test]
    fn imports_tag_value_packages_and_evidence() {
        let document = parse_spdx_tag_value(TAG_VALUE.as_bytes()).expect("spdx tag-value");
        assert_eq!(document.spdx_version(), "SPDX-2.3");
        assert_eq!(document.name(), "example-sbom");
        assert_eq!(document.namespace(), Some("https://example.test/spdx"));
        assert_eq!(document.packages().len(), 2);
        let package = &document.packages()[0];
        assert_eq!(package.name(), "openssl");
        assert_eq!(package.version(), Some("3.5.0"));
        assert_eq!(package.supplier(), Some("Organization: OpenSSL"));
        assert_eq!(package.checksums()[0].algorithm(), "SHA256");
        assert_eq!(
            package.references()[0].locator(),
            Some("pkg:generic/openssl@3.5.0")
        );
        assert_eq!(document.packages()[1].name(), "libcrypto");
    }

    #[test]
    fn auto_detects_tag_value_and_json() {
        assert_eq!(
            parse_spdx_auto(TAG_VALUE.as_bytes())
                .expect("tag-value")
                .packages()
                .len(),
            2
        );
        assert_eq!(
            parse_spdx_auto(SAMPLE.as_bytes())
                .expect("json")
                .packages()
                .len(),
            1
        );
    }

    #[test]
    fn rejects_malformed_tag_value() {
        assert!(matches!(
            parse_spdx_tag_value(b"PackageName: openssl\n"),
            Err(SpdxError::NotSpdx)
        ));
        assert!(matches!(
            parse_spdx_tag_value(
                b"SPDXVersion: SPDX-2.3\nPackageName: openssl\nPackageChecksum: bad\n"
            ),
            Err(SpdxError::InvalidDocument)
        ));
    }

    #[test]
    fn rejects_non_spdx_documents() {
        assert!(matches!(
            parse_spdx(br#"{"bomFormat":"CycloneDX"}"#),
            Err(SpdxError::NotSpdx)
        ));
        assert!(matches!(
            parse_spdx(br#"{"spdxVersion":"SPDX-2.3","packages":{}}"#),
            Err(SpdxError::InvalidDocument)
        ));
    }
}
