//! Bounded TPM 2.0 public-area parsing.
//!
//! Only `TPM2B_PUBLIC` blobs are accepted. Private areas, seeds, and
//! attestation signatures are not parsed or emitted.

use sk3w3r_core::bytes::Reader;
use sk3w3r_core::error::Error as CoreError;

use crate::risk::Severity;

/// Maximum TPM file size accepted by the CLI.
pub const MAX_TPM_FILE_BYTES: usize = 16 * 1024 * 1024;
/// Maximum `TPM2B_PUBLIC` bytes accepted in one blob.
pub const MAX_TPM_PUBLIC_BYTES: usize = 1024 * 1024;
/// Maximum authorization-policy bytes retained.
pub const MAX_TPM_POLICY_BYTES: usize = 64 * 1024;

const TPM_ALG_RSA: u16 = 0x0001;
const TPM_ALG_SHA1: u16 = 0x0004;
const TPM_ALG_SHA256: u16 = 0x000B;
const TPM_ALG_SHA384: u16 = 0x000C;
const TPM_ALG_SHA512: u16 = 0x000D;
const TPM_ALG_NULL: u16 = 0x0010;
const TPM_ALG_ECC: u16 = 0x0023;

/// TPM public-area failure.
#[derive(Debug)]
#[non_exhaustive]
pub enum TpmError {
    /// The binary framing is malformed.
    Core(CoreError),
    /// The public area is invalid.
    Invalid,
    /// The key type or curve is unsupported.
    Unsupported(&'static str),
    /// A retention cap was exceeded.
    LimitExceeded(&'static str),
}

impl std::fmt::Display for TpmError {
    #[inline]
    fn fmt(&self, formatter: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        match self {
            Self::Core(error) => write!(formatter, "TPM read error: {error}"),
            Self::Invalid => formatter.write_str("invalid TPM public area"),
            Self::Unsupported(what) => write!(formatter, "unsupported TPM {what}"),
            Self::LimitExceeded(what) => write!(formatter, "{what} limit exceeded"),
        }
    }
}

impl std::error::Error for TpmError {
    #[inline]
    fn source(&self) -> Option<&(dyn std::error::Error + 'static)> {
        match self {
            Self::Core(error) => Some(error),
            _ => None,
        }
    }
}

impl From<CoreError> for TpmError {
    #[inline]
    fn from(error: CoreError) -> Self {
        Self::Core(error)
    }
}

/// TPM public key type.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
#[non_exhaustive]
pub enum TpmKeyType {
    /// RSA public area.
    Rsa,
    /// ECC public area.
    Ecc,
}

impl TpmKeyType {
    /// Returns the stable name.
    #[inline]
    #[must_use]
    pub const fn as_str(self) -> &'static str {
        match self {
            Self::Rsa => "rsa",
            Self::Ecc => "ecc",
        }
    }
}

/// One TPM-specific finding.
#[derive(Debug, Clone, PartialEq, Eq)]
#[non_exhaustive]
pub struct TpmFinding {
    code: &'static str,
    title: &'static str,
    severity: Severity,
    detail: String,
}

impl TpmFinding {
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

/// Parsed `TPM2B_PUBLIC`.
#[derive(Debug)]
#[non_exhaustive]
pub struct TpmPublic {
    encoded_len: usize,
    public_len: usize,
    key_type: TpmKeyType,
    name_algorithm: u16,
    name_algorithm_name: &'static str,
    object_attributes: u32,
    auth_policy_len: usize,
    symmetric_algorithm: Option<u16>,
    scheme: Option<u16>,
    scheme_name: &'static str,
    scheme_hash: Option<u16>,
    key_bits: Option<usize>,
    exponent: Option<u32>,
    curve: Option<u16>,
    curve_name: &'static str,
    modulus: Vec<u8>,
    ecc_x: Vec<u8>,
    ecc_y: Vec<u8>,
    unique_len: usize,
    findings: Vec<TpmFinding>,
}

impl TpmPublic {
    /// Returns the total encoded `TPM2B_PUBLIC` length.
    #[inline]
    #[must_use]
    pub const fn encoded_len(&self) -> usize {
        self.encoded_len
    }

    /// Returns the declared public-area length.
    #[inline]
    #[must_use]
    pub const fn public_len(&self) -> usize {
        self.public_len
    }

    /// Returns the key type.
    #[inline]
    #[must_use]
    pub const fn key_type(&self) -> TpmKeyType {
        self.key_type
    }

    /// Returns the name algorithm identifier.
    #[inline]
    #[must_use]
    pub const fn name_algorithm(&self) -> u16 {
        self.name_algorithm
    }

    /// Returns the name algorithm name.
    #[inline]
    #[must_use]
    pub const fn name_algorithm_name(&self) -> &'static str {
        self.name_algorithm_name
    }

    /// Returns the raw object attributes.
    #[inline]
    #[must_use]
    pub const fn object_attributes(&self) -> u32 {
        self.object_attributes
    }

    /// Returns the authorization-policy length.
    #[inline]
    #[must_use]
    pub const fn auth_policy_len(&self) -> usize {
        self.auth_policy_len
    }

    /// Returns the symmetric algorithm, when present.
    #[inline]
    #[must_use]
    pub const fn symmetric_algorithm(&self) -> Option<u16> {
        self.symmetric_algorithm
    }

    /// Returns the scheme identifier.
    #[inline]
    #[must_use]
    pub const fn scheme(&self) -> Option<u16> {
        self.scheme
    }

    /// Returns the scheme name.
    #[inline]
    #[must_use]
    pub const fn scheme_name(&self) -> &'static str {
        self.scheme_name
    }

    /// Returns the scheme hash algorithm.
    #[inline]
    #[must_use]
    pub const fn scheme_hash(&self) -> Option<u16> {
        self.scheme_hash
    }

    /// Returns the RSA key size.
    #[inline]
    #[must_use]
    pub const fn key_bits(&self) -> Option<usize> {
        self.key_bits
    }

    /// Returns the RSA public exponent.
    #[inline]
    #[must_use]
    pub const fn exponent(&self) -> Option<u32> {
        self.exponent
    }

    /// Returns the ECC curve identifier.
    #[inline]
    #[must_use]
    pub const fn curve(&self) -> Option<u16> {
        self.curve
    }

    /// Returns the ECC curve name.
    #[inline]
    #[must_use]
    pub const fn curve_name(&self) -> &'static str {
        self.curve_name
    }

    /// Returns the RSA modulus, when present.
    #[inline]
    #[must_use]
    pub fn rsa_modulus(&self) -> Option<&[u8]> {
        if self.key_type == TpmKeyType::Rsa {
            Some(&self.modulus)
        } else {
            None
        }
    }

    /// Returns the ECC X coordinate, when present.
    #[inline]
    #[must_use]
    pub fn ecc_x(&self) -> Option<&[u8]> {
        if self.key_type == TpmKeyType::Ecc {
            Some(&self.ecc_x)
        } else {
            None
        }
    }

    /// Returns the ECC Y coordinate, when present.
    #[inline]
    #[must_use]
    pub fn ecc_y(&self) -> Option<&[u8]> {
        if self.key_type == TpmKeyType::Ecc {
            Some(&self.ecc_y)
        } else {
            None
        }
    }

    /// Returns the unique-field length.
    #[inline]
    #[must_use]
    pub const fn unique_len(&self) -> usize {
        self.unique_len
    }

    /// Returns whether the sign attribute is set.
    #[inline]
    #[must_use]
    pub const fn can_sign(&self) -> bool {
        self.object_attributes & 0x0004_0000 != 0
    }

    /// Returns whether the decrypt attribute is set.
    #[inline]
    #[must_use]
    pub const fn can_decrypt(&self) -> bool {
        self.object_attributes & 0x0002_0000 != 0
    }

    /// Returns whether the restricted attribute is set.
    #[inline]
    #[must_use]
    pub const fn restricted(&self) -> bool {
        self.object_attributes & 0x0001_0000 != 0
    }

    /// Returns whether the fixedTPM attribute is set.
    #[inline]
    #[must_use]
    pub const fn fixed_tpm(&self) -> bool {
        self.object_attributes & 0x0000_0002 != 0
    }

    /// Returns whether the fixedParent attribute is set.
    #[inline]
    #[must_use]
    pub const fn fixed_parent(&self) -> bool {
        self.object_attributes & 0x0000_0010 != 0
    }

    /// Returns findings.
    #[inline]
    #[must_use]
    pub fn findings(&self) -> &[TpmFinding] {
        &self.findings
    }
}

/// Parses one `TPM2B_PUBLIC` blob.
///
/// # Errors
///
/// Returns [`TpmError`] for malformed framing, unsupported key types, or a cap
/// violation.
#[inline]
#[must_use = "the result must be handled"]
pub fn parse_tpm_public(data: &[u8]) -> Result<TpmPublic, TpmError> {
    if data.len() > MAX_TPM_FILE_BYTES {
        return Err(TpmError::LimitExceeded("TPM file"));
    }
    let mut reader = Reader::new(data);
    let public_len = usize::from(reader.read_u16_be()?);
    if public_len > MAX_TPM_PUBLIC_BYTES {
        return Err(TpmError::LimitExceeded("TPM public area"));
    }
    let body = reader.read_bytes(public_len)?;
    if !reader.is_empty() {
        return Err(TpmError::Invalid);
    }
    parse_public_area(body, public_len.saturating_add(2))
}

#[allow(clippy::too_many_lines)] // Explicit TPMT_PUBLIC union.
fn parse_public_area(body: &[u8], encoded_len: usize) -> Result<TpmPublic, TpmError> {
    let mut reader = Reader::new(body);
    let key_type_id = reader.read_u16_be()?;
    let key_type = match key_type_id {
        TPM_ALG_RSA => TpmKeyType::Rsa,
        TPM_ALG_ECC => TpmKeyType::Ecc,
        _ => return Err(TpmError::Unsupported("key type")),
    };
    let name_algorithm = reader.read_u16_be()?;
    let object_attributes = reader.read_u32_be()?;
    let auth_policy_len = usize::from(reader.read_u16_be()?);
    if auth_policy_len > MAX_TPM_POLICY_BYTES {
        return Err(TpmError::LimitExceeded("TPM policy"));
    }
    reader.skip(auth_policy_len)?;
    let symmetric_algorithm = read_symmetric(&mut reader)?;
    let (scheme, scheme_hash) = read_scheme(&mut reader)?;
    let mut modulus = Vec::new();
    let mut ecc_x = Vec::new();
    let mut ecc_y = Vec::new();
    let (key_bits, exponent, curve, unique_len) = match key_type {
        TpmKeyType::Rsa => {
            let bits = usize::from(reader.read_u16_be()?);
            let exp = reader.read_u32_be()?;
            if bits == 0 {
                return Err(TpmError::Invalid);
            }
            modulus = read_tpm2b_bytes(&mut reader)?;
            (Some(bits), Some(exp), None, modulus.len())
        }
        TpmKeyType::Ecc => {
            let curve_id = reader.read_u16_be()?;
            let _kdf = read_scheme(&mut reader)?;
            ecc_x = read_tpm2b_bytes(&mut reader)?;
            ecc_y = read_tpm2b_bytes(&mut reader)?;
            (
                curve_bits(curve_id),
                None,
                Some(curve_id),
                ecc_x.len().saturating_add(ecc_y.len()).saturating_add(4),
            )
        }
    };
    if !reader.is_empty() {
        return Err(TpmError::Invalid);
    }
    let mut findings = Vec::new();
    if name_algorithm == TPM_ALG_SHA1 {
        findings.push(finding(
            "tpm_weak_name_algorithm",
            "TPM object uses SHA-1 name algorithm",
            Severity::High,
            "replace SHA-1 object names with SHA-256 or stronger",
        ));
    } else if !matches!(
        name_algorithm,
        TPM_ALG_SHA256 | TPM_ALG_SHA384 | TPM_ALG_SHA512
    ) {
        findings.push(finding(
            "tpm_unknown_name_algorithm",
            "Unknown TPM name algorithm",
            Severity::Medium,
            format!("name algorithm 0x{name_algorithm:04x} is not recognized"),
        ));
    }
    if key_type == TpmKeyType::Rsa {
        if key_bits.is_some_and(|bits| bits < 2_048) {
            findings.push(finding(
                "tpm_small_rsa_key",
                "Small TPM RSA key",
                Severity::High,
                format!("RSA key is {} bits", key_bits.unwrap_or(0)),
            ));
        }
        if exponent != Some(65_537) {
            findings.push(finding(
                "tpm_unusual_rsa_exponent",
                "Unusual TPM RSA exponent",
                Severity::Low,
                format!("RSA exponent is {}", exponent.unwrap_or(0)),
            ));
        }
    } else if curve_bits(curve.unwrap_or(0)).is_none() {
        findings.push(finding(
            "tpm_unknown_curve",
            "Unknown TPM ECC curve",
            Severity::Medium,
            format!("curve 0x{:04x} is not recognized", curve.unwrap_or(0)),
        ));
    }
    Ok(TpmPublic {
        encoded_len,
        public_len: body.len(),
        key_type,
        name_algorithm,
        name_algorithm_name: name_algorithm_name(name_algorithm),
        object_attributes,
        auth_policy_len,
        symmetric_algorithm,
        scheme,
        scheme_name: scheme_name(scheme),
        scheme_hash,
        key_bits,
        exponent,
        curve,
        curve_name: curve_name(curve.unwrap_or(0)),
        modulus,
        ecc_x,
        ecc_y,
        unique_len,
        findings,
    })
}

fn read_symmetric(reader: &mut Reader<'_>) -> Result<Option<u16>, TpmError> {
    let algorithm = reader.read_u16_be()?;
    if algorithm == TPM_ALG_NULL {
        return Ok(None);
    }
    let _key_bits = reader.read_u16_be()?;
    let _mode = reader.read_u16_be()?;
    Ok(Some(algorithm))
}

fn read_scheme(reader: &mut Reader<'_>) -> Result<(Option<u16>, Option<u16>), TpmError> {
    let scheme = reader.read_u16_be()?;
    if scheme == TPM_ALG_NULL {
        return Ok((None, None));
    }
    let hash = reader.read_u16_be()?;
    Ok((Some(scheme), Some(hash)))
}

fn read_tpm2b_bytes(reader: &mut Reader<'_>) -> Result<Vec<u8>, TpmError> {
    let length = usize::from(reader.read_u16_be()?);
    if length > MAX_TPM_PUBLIC_BYTES {
        return Err(TpmError::LimitExceeded("TPM public blob"));
    }
    Ok(reader.read_bytes(length)?.to_vec())
}

const fn name_algorithm_name(algorithm: u16) -> &'static str {
    match algorithm {
        TPM_ALG_SHA1 => "SHA-1",
        TPM_ALG_SHA256 => "SHA-256",
        TPM_ALG_SHA384 => "SHA-384",
        TPM_ALG_SHA512 => "SHA-512",
        _ => "unknown",
    }
}

const fn scheme_name(scheme: Option<u16>) -> &'static str {
    match scheme {
        None => "null",
        Some(0x0014) => "rsassa",
        Some(0x0015) => "rsaes",
        Some(0x0016) => "rsapss",
        Some(0x0017) => "oaep",
        Some(0x0018) => "ecdsa",
        Some(0x0019) => "ecdh",
        Some(0x001a) => "ecdaa",
        Some(0x001b) => "sm2",
        Some(0x001c) => "ecschnorr",
        Some(0x001d) => "ecmqv",
        _ => "unknown",
    }
}

const fn curve_name(curve: u16) -> &'static str {
    match curve {
        0x0003 => "NIST P-256",
        0x0004 => "NIST P-384",
        0x0005 => "NIST P-521",
        0x0010 => "BN P-256",
        0x0011 => "BN P-638",
        0x0020 => "SM2 P-256",
        _ => "unknown",
    }
}

const fn curve_bits(curve: u16) -> Option<usize> {
    match curve {
        0x0003 | 0x0010 | 0x0020 => Some(256),
        0x0004 => Some(384),
        0x0005 => Some(521),
        0x0011 => Some(638),
        _ => None,
    }
}

fn finding(
    code: &'static str,
    title: &'static str,
    severity: Severity,
    detail: impl Into<String>,
) -> TpmFinding {
    TpmFinding {
        code,
        title,
        severity,
        detail: detail.into(),
    }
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

    use super::{TpmError, TpmKeyType, parse_tpm_public};

    fn tpm2b(public: &[u8]) -> Vec<u8> {
        let mut output = u16::try_from(public.len())
            .expect("u16")
            .to_be_bytes()
            .to_vec();
        output.extend_from_slice(public);
        output
    }

    fn rsa_public(bits: u16) -> Vec<u8> {
        let mut public = Vec::new();
        public.extend_from_slice(&0x0001_u16.to_be_bytes());
        public.extend_from_slice(&0x000b_u16.to_be_bytes());
        public.extend_from_slice(&0x0004_0072_u32.to_be_bytes());
        public.extend_from_slice(&0_u16.to_be_bytes());
        public.extend_from_slice(&0x0010_u16.to_be_bytes());
        public.extend_from_slice(&0x0014_u16.to_be_bytes());
        public.extend_from_slice(&0x000b_u16.to_be_bytes());
        public.extend_from_slice(&bits.to_be_bytes());
        public.extend_from_slice(&65_537_u32.to_be_bytes());
        let modulus_len = usize::from(bits) / 8;
        public.extend_from_slice(&u16::try_from(modulus_len).expect("modulus").to_be_bytes());
        public.extend(std::iter::repeat_n(0x80_u8, modulus_len));
        tpm2b(&public)
    }

    fn ecc_public() -> Vec<u8> {
        let mut public = Vec::new();
        public.extend_from_slice(&0x0023_u16.to_be_bytes());
        public.extend_from_slice(&0x000b_u16.to_be_bytes());
        public.extend_from_slice(&0x0004_0072_u32.to_be_bytes());
        public.extend_from_slice(&0_u16.to_be_bytes());
        public.extend_from_slice(&0x0010_u16.to_be_bytes());
        public.extend_from_slice(&0x0018_u16.to_be_bytes());
        public.extend_from_slice(&0x000b_u16.to_be_bytes());
        public.extend_from_slice(&0x0003_u16.to_be_bytes());
        public.extend_from_slice(&0x0010_u16.to_be_bytes());
        public.extend_from_slice(&32_u16.to_be_bytes());
        public.extend(std::iter::repeat_n(1_u8, 32));
        public.extend_from_slice(&32_u16.to_be_bytes());
        public.extend(std::iter::repeat_n(2_u8, 32));
        tpm2b(&public)
    }

    #[test]
    fn parses_rsa_and_ecc_public_areas() {
        let rsa = parse_tpm_public(&rsa_public(2048)).expect("rsa");
        assert_eq!(rsa.key_type(), TpmKeyType::Rsa);
        assert_eq!(rsa.name_algorithm_name(), "SHA-256");
        assert_eq!(rsa.key_bits(), Some(2048));
        assert_eq!(rsa.exponent(), Some(65_537));
        assert!(rsa.can_sign());
        assert_eq!(rsa.findings().len(), 0);

        let ecc = parse_tpm_public(&ecc_public()).expect("ecc");
        assert_eq!(ecc.key_type(), TpmKeyType::Ecc);
        assert_eq!(ecc.curve_name(), "NIST P-256");
        assert_eq!(ecc.key_bits(), Some(256));
        assert_eq!(ecc.findings().len(), 0);
    }

    #[test]
    fn flags_weak_rsa_and_name_algorithm() {
        let mut data = rsa_public(1024);
        // Change nameAlg from SHA-256 to SHA-1 (offset 2 in public area + 2 size bytes).
        data[4..6].copy_from_slice(&0x0004_u16.to_be_bytes());
        let public = parse_tpm_public(&data).expect("rsa");
        assert!(
            public
                .findings()
                .iter()
                .any(|finding| finding.code() == "tpm_weak_name_algorithm")
        );
        assert!(
            public
                .findings()
                .iter()
                .any(|finding| finding.code() == "tpm_small_rsa_key")
        );
    }

    #[test]
    fn rejects_malformed_and_unsupported_public_areas() {
        assert!(matches!(parse_tpm_public(b"\x00"), Err(TpmError::Core(_))));
        let mut data = rsa_public(2048);
        data[0..2].copy_from_slice(&u16::MAX.to_be_bytes());
        assert!(matches!(parse_tpm_public(&data), Err(TpmError::Core(_))));
        let mut unsupported = tpm2b(&[0x00, 0x99, 0x00, 0x0b, 0, 0, 0, 0, 0, 0]);
        unsupported.truncate(12);
        assert!(matches!(
            parse_tpm_public(&unsupported),
            Err(TpmError::Unsupported("key type"))
        ));
    }
}
