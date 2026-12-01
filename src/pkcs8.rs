//! Bounded PKCS#8 private-key metadata audit.
//!
//! Unencrypted `PrivateKeyInfo` and encrypted `EncryptedPrivateKeyInfo`
//! structures are parsed for algorithm, curve, key size, encryption envelope,
//! and retention length. Private-key bytes are never retained or reported.

use sk3w3r_core::bytes::Reader;
use sk3w3r_core::encoding::base64;
use sk3w3r_core::error::Error as CoreError;
use sk3w3r_core::x509::der::{TagClass, Tlv, read_tlv};
use sk3w3r_core::x509::oid;

use crate::risk::Severity;

/// Maximum PKCS#8 file size accepted by the CLI.
pub const MAX_PKCS8_FILE_BYTES: u64 = 16 * 1024 * 1024;
/// Maximum PEM or DER blocks accepted from one file.
pub const MAX_PKCS8_BLOCKS: usize = 256;
/// Maximum decoded DER bytes accepted in one block.
pub const MAX_PKCS8_DER_BYTES: usize = 1024 * 1024;

const BEGIN_PRIVATE: &[u8] = b"-----BEGIN PRIVATE KEY-----";
const END_PRIVATE: &[u8] = b"-----END PRIVATE KEY-----";
const BEGIN_ENCRYPTED: &[u8] = b"-----BEGIN ENCRYPTED PRIVATE KEY-----";
const END_ENCRYPTED: &[u8] = b"-----END ENCRYPTED PRIVATE KEY-----";

const OID_PBES2: &[u8] = &[0x2a, 0x86, 0x48, 0x86, 0xf7, 0x0d, 0x01, 0x05, 0x0d];
const OID_AES128_CBC: &[u8] = &[0x60, 0x86, 0x48, 0x01, 0x65, 0x03, 0x04, 0x01, 0x02];
const OID_AES192_CBC: &[u8] = &[0x60, 0x86, 0x48, 0x01, 0x65, 0x03, 0x04, 0x01, 0x16];
const OID_AES256_CBC: &[u8] = &[0x60, 0x86, 0x48, 0x01, 0x65, 0x03, 0x04, 0x01, 0x2a];

/// PKCS#8 audit failure.
#[derive(Debug)]
#[non_exhaustive]
pub enum Pkcs8Error {
    /// The DER structure is malformed.
    Core(CoreError),
    /// A PEM block is malformed.
    InvalidPem,
    /// The PKCS#8 structure is invalid.
    Invalid,
    /// A retention cap was exceeded.
    LimitExceeded(&'static str),
}

impl std::fmt::Display for Pkcs8Error {
    #[inline]
    fn fmt(&self, formatter: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        match self {
            Self::Core(error) => write!(formatter, "PKCS#8 DER error: {error}"),
            Self::InvalidPem => formatter.write_str("invalid PKCS#8 PEM block"),
            Self::Invalid => formatter.write_str("invalid PKCS#8 structure"),
            Self::LimitExceeded(what) => write!(formatter, "{what} limit exceeded"),
        }
    }
}

impl std::error::Error for Pkcs8Error {
    #[inline]
    fn source(&self) -> Option<&(dyn std::error::Error + 'static)> {
        match self {
            Self::Core(error) => Some(error),
            _ => None,
        }
    }
}

impl From<CoreError> for Pkcs8Error {
    #[inline]
    fn from(error: CoreError) -> Self {
        Self::Core(error)
    }
}

/// Private-key container kind.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
#[non_exhaustive]
pub enum Pkcs8Kind {
    /// Unencrypted `PrivateKeyInfo`.
    PrivateKey,
    /// `EncryptedPrivateKeyInfo`.
    EncryptedPrivateKey,
}

impl Pkcs8Kind {
    /// Returns the stable name.
    #[inline]
    #[must_use]
    pub const fn as_str(self) -> &'static str {
        match self {
            Self::PrivateKey => "private-key",
            Self::EncryptedPrivateKey => "encrypted-private-key",
        }
    }
}

/// One PKCS#8 finding.
#[derive(Debug, Clone, PartialEq, Eq)]
#[non_exhaustive]
pub struct Pkcs8Finding {
    code: &'static str,
    title: &'static str,
    severity: Severity,
    detail: String,
}

impl Pkcs8Finding {
    /// Returns the stable finding code.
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

    /// Returns the finding detail.
    #[inline]
    #[must_use]
    pub fn detail(&self) -> &str {
        &self.detail
    }
}

/// One parsed PKCS#8 block.
#[derive(Debug)]
#[non_exhaustive]
pub struct Pkcs8Entry {
    kind: Pkcs8Kind,
    algorithm: Option<&'static str>,
    key_bits: Option<usize>,
    curve: Option<&'static str>,
    cipher: Option<&'static str>,
    material_len: usize,
    der_len: usize,
    findings: Vec<Pkcs8Finding>,
}

impl Pkcs8Entry {
    /// Returns the container kind.
    #[inline]
    #[must_use]
    pub const fn kind(&self) -> Pkcs8Kind {
        self.kind
    }

    /// Returns the private-key algorithm name.
    #[inline]
    #[must_use]
    pub const fn algorithm(&self) -> Option<&'static str> {
        self.algorithm
    }

    /// Returns the inferred key size in bits.
    #[inline]
    #[must_use]
    pub const fn key_bits(&self) -> Option<usize> {
        self.key_bits
    }

    /// Returns the named curve for EC keys.
    #[inline]
    #[must_use]
    pub const fn curve(&self) -> Option<&'static str> {
        self.curve
    }

    /// Returns the encryption envelope or cipher name.
    #[inline]
    #[must_use]
    pub const fn cipher(&self) -> Option<&'static str> {
        self.cipher
    }

    /// Returns the retained private-key or ciphertext length.
    #[inline]
    #[must_use]
    pub const fn material_len(&self) -> usize {
        self.material_len
    }

    /// Returns the DER length.
    #[inline]
    #[must_use]
    pub const fn der_len(&self) -> usize {
        self.der_len
    }

    /// Returns findings for this block.
    #[inline]
    #[must_use]
    pub fn findings(&self) -> &[Pkcs8Finding] {
        &self.findings
    }
}

/// PKCS#8 file audit.
#[derive(Debug)]
#[non_exhaustive]
pub struct Pkcs8Audit {
    entries: Vec<Pkcs8Entry>,
}

impl Pkcs8Audit {
    /// Returns parsed blocks.
    #[inline]
    #[must_use]
    pub fn entries(&self) -> &[Pkcs8Entry] {
        &self.entries
    }
}

/// Audits a PKCS#8 PEM or DER file.
///
/// # Errors
///
/// Returns [`Pkcs8Error`] for malformed PEM/DER, invalid structures, or cap
/// violations.
#[inline]
#[must_use = "the result must be handled"]
pub fn audit_pkcs8(data: &[u8]) -> Result<Pkcs8Audit, Pkcs8Error> {
    if u64::try_from(data.len()).unwrap_or(u64::MAX) > MAX_PKCS8_FILE_BYTES {
        return Err(Pkcs8Error::LimitExceeded("PKCS#8 file"));
    }
    let entries = if data.starts_with(b"-----BEGIN ") {
        parse_pem(data)?
    } else {
        vec![parse_der(data)?]
    };
    if entries.is_empty() {
        return Err(Pkcs8Error::InvalidPem);
    }
    Ok(Pkcs8Audit { entries })
}

fn parse_pem(data: &[u8]) -> Result<Vec<Pkcs8Entry>, Pkcs8Error> {
    let mut entries = Vec::new();
    let mut offset = 0_usize;
    while offset < data.len() {
        offset = skip_whitespace(data, offset);
        if offset >= data.len() {
            break;
        }
        if entries.len() >= MAX_PKCS8_BLOCKS {
            return Err(Pkcs8Error::LimitExceeded("PKCS#8 block"));
        }
        let plain = find_subslice(
            data.get(offset..).ok_or(Pkcs8Error::InvalidPem)?,
            BEGIN_PRIVATE,
        );
        let encrypted = find_subslice(
            data.get(offset..).ok_or(Pkcs8Error::InvalidPem)?,
            BEGIN_ENCRYPTED,
        );
        let (relative_start, begin_marker, end_marker) = match (plain, encrypted) {
            (Some(plain), Some(encrypted)) if plain <= encrypted => {
                (plain, BEGIN_PRIVATE, END_PRIVATE)
            }
            (Some(_plain), Some(encrypted)) => (encrypted, BEGIN_ENCRYPTED, END_ENCRYPTED),
            (Some(plain), None) => (plain, BEGIN_PRIVATE, END_PRIVATE),
            (None, Some(encrypted)) => (encrypted, BEGIN_ENCRYPTED, END_ENCRYPTED),
            (None, None) => return Err(Pkcs8Error::InvalidPem),
        };
        let start = offset
            .checked_add(relative_start)
            .ok_or(Pkcs8Error::InvalidPem)?;
        let body_start = start
            .checked_add(begin_marker.len())
            .ok_or(Pkcs8Error::InvalidPem)?;
        let tail = data.get(body_start..).ok_or(Pkcs8Error::InvalidPem)?;
        let end = find_subslice(tail, end_marker).ok_or(Pkcs8Error::InvalidPem)?;
        let body = data
            .get(body_start..body_start.checked_add(end).ok_or(Pkcs8Error::InvalidPem)?)
            .ok_or(Pkcs8Error::InvalidPem)?;
        let der = decode_pem_body(body)?;
        entries.push(parse_der(&der)?);
        offset = body_start
            .checked_add(end)
            .and_then(|value| value.checked_add(end_marker.len()))
            .ok_or(Pkcs8Error::InvalidPem)?;
    }
    Ok(entries)
}

fn skip_whitespace(data: &[u8], mut offset: usize) -> usize {
    while let Some(byte) = data.get(offset) {
        if !byte.is_ascii_whitespace() {
            break;
        }
        offset = offset.saturating_add(1);
    }
    offset
}

fn find_subslice(haystack: &[u8], needle: &[u8]) -> Option<usize> {
    if needle.is_empty() || haystack.len() < needle.len() {
        return None;
    }
    haystack
        .windows(needle.len())
        .position(|window| window == needle)
}

fn decode_pem_body(body: &[u8]) -> Result<Vec<u8>, Pkcs8Error> {
    let max_encoded = MAX_PKCS8_DER_BYTES
        .checked_mul(4)
        .and_then(|value| value.checked_div(3))
        .and_then(|value| value.checked_add(8))
        .ok_or(Pkcs8Error::LimitExceeded("PKCS#8 DER"))?;
    if body.len() > max_encoded {
        return Err(Pkcs8Error::LimitExceeded("PKCS#8 DER"));
    }
    let capacity = body
        .len()
        .checked_mul(3)
        .and_then(|value| value.checked_div(4))
        .and_then(|value| value.checked_add(3))
        .ok_or(Pkcs8Error::LimitExceeded("PKCS#8 DER"))?;
    let mut output = vec![0_u8; capacity];
    let written = base64::decode_into(body, &mut output)?;
    if written > MAX_PKCS8_DER_BYTES {
        return Err(Pkcs8Error::LimitExceeded("PKCS#8 DER"));
    }
    output.truncate(written);
    Ok(output)
}

fn parse_der(der: &[u8]) -> Result<Pkcs8Entry, Pkcs8Error> {
    if der.len() > MAX_PKCS8_DER_BYTES {
        return Err(Pkcs8Error::LimitExceeded("PKCS#8 DER"));
    }
    let mut reader = Reader::new(der);
    let outer = read_tlv(&mut reader)?;
    if !reader.is_empty() {
        return Err(Pkcs8Error::Invalid);
    }
    require_sequence(outer)?;
    let mut sequence = Reader::new(outer.value());
    let first = read_tlv(&mut sequence)?;
    if is_universal(first, 2) {
        parse_private_key(sequence, first, der.len())
    } else if is_universal(first, 16) && first.tag().is_constructed() {
        parse_encrypted_key(sequence, first, der.len())
    } else {
        Err(Pkcs8Error::Invalid)
    }
}

fn parse_private_key(
    mut sequence: Reader<'_>,
    version: Tlv<'_>,
    der_len: usize,
) -> Result<Pkcs8Entry, Pkcs8Error> {
    require_universal(version, 2)?;
    let algorithm = parse_algorithm(read_tlv(&mut sequence)?)?;
    let private_key = read_tlv(&mut sequence)?;
    require_universal(private_key, 4)?;
    if !sequence.is_empty() {
        let attributes = read_tlv(&mut sequence)?;
        if !matches!(attributes.tag().class(), TagClass::ContextSpecific)
            || attributes.tag().number() != 0
            || !attributes.tag().is_constructed()
            || !sequence.is_empty()
        {
            return Err(Pkcs8Error::Invalid);
        }
    }
    let (key_bits, curve) = key_details(&algorithm, private_key.value());
    let algorithm_name = oid::known_name(algorithm.oid);
    let mut findings = Vec::new();
    if algorithm_name.is_none() {
        findings.push(finding(
            "pkcs8_unknown_algorithm",
            "Unknown PKCS#8 key algorithm",
            Severity::Low,
            "the private-key algorithm OID is not recognized",
        ));
    }
    if let Some(bits) = key_bits {
        if bits < 2_048 && algorithm.oid == oid::RSA_ENCRYPTION {
            findings.push(finding(
                "pkcs8_weak_rsa",
                "Weak RSA private key",
                Severity::High,
                format!("RSA modulus is {bits} bits; 2048 or larger is required"),
            ));
        }
    }
    findings.push(finding(
        "pkcs8_unencrypted",
        "Unencrypted PKCS#8 private key",
        Severity::Medium,
        "the private key is stored without an encryption envelope",
    ));
    Ok(Pkcs8Entry {
        kind: Pkcs8Kind::PrivateKey,
        algorithm: algorithm_name,
        key_bits,
        curve,
        cipher: None,
        material_len: private_key.value().len(),
        der_len,
        findings,
    })
}

fn parse_encrypted_key(
    mut sequence: Reader<'_>,
    algorithm: Tlv<'_>,
    der_len: usize,
) -> Result<Pkcs8Entry, Pkcs8Error> {
    let algorithm = parse_algorithm(algorithm)?;
    let encrypted = read_tlv(&mut sequence)?;
    require_universal(encrypted, 4)?;
    if !sequence.is_empty() {
        return Err(Pkcs8Error::Invalid);
    }
    let cipher = if algorithm.oid == OID_PBES2 {
        pbes2_cipher(algorithm.params)
    } else {
        oid::known_name(algorithm.oid)
    };
    let mut findings = Vec::new();
    if cipher.is_none() {
        findings.push(finding(
            "pkcs8_unknown_cipher",
            "Unknown PKCS#8 encryption algorithm",
            Severity::Low,
            "the encrypted-key cipher OID is not recognized",
        ));
    }
    Ok(Pkcs8Entry {
        kind: Pkcs8Kind::EncryptedPrivateKey,
        algorithm: None,
        key_bits: None,
        curve: None,
        cipher,
        material_len: encrypted.value().len(),
        der_len,
        findings,
    })
}

#[derive(Debug, Clone, Copy)]
struct Algorithm<'a> {
    oid: &'a [u8],
    params: Option<Tlv<'a>>,
}

fn parse_algorithm(tlv: Tlv<'_>) -> Result<Algorithm<'_>, Pkcs8Error> {
    require_sequence(tlv)?;
    let mut reader = Reader::new(tlv.value());
    let oid = read_tlv(&mut reader)?;
    require_universal(oid, 6)?;
    let params = if reader.is_empty() {
        None
    } else {
        Some(read_tlv(&mut reader)?)
    };
    if !reader.is_empty() {
        return Err(Pkcs8Error::Invalid);
    }
    Ok(Algorithm {
        oid: oid.value(),
        params,
    })
}

fn pbes2_cipher(params: Option<Tlv<'_>>) -> Option<&'static str> {
    let params = params?;
    require_sequence(params).ok()?;
    let mut reader = Reader::new(params.value());
    let _kdf = read_tlv(&mut reader).ok()?;
    let scheme = read_tlv(&mut reader).ok()?;
    let algorithm = parse_algorithm(scheme).ok()?;
    cipher_name(algorithm.oid)
}

fn cipher_name(oid_bytes: &[u8]) -> Option<&'static str> {
    if oid_bytes == OID_AES128_CBC {
        Some("AES-128-CBC")
    } else if oid_bytes == OID_AES192_CBC {
        Some("AES-192-CBC")
    } else if oid_bytes == OID_AES256_CBC {
        Some("AES-256-CBC")
    } else {
        None
    }
}

fn key_details(
    algorithm: &Algorithm<'_>,
    private_key: &[u8],
) -> (Option<usize>, Option<&'static str>) {
    if algorithm.oid == oid::RSA_ENCRYPTION || algorithm.oid == oid::RSASSA_PSS {
        return (rsa_private_bits(private_key), None);
    }
    if algorithm.oid == oid::EC_PUBLIC_KEY {
        let curve = algorithm.params.and_then(|params| {
            if is_universal(params, 6) {
                curve_name(params.value())
            } else {
                None
            }
        });
        let bits = match curve {
            Some("P-256") => Some(256),
            Some("P-384") => Some(384),
            Some("P-521") => Some(521),
            _ => None,
        };
        return (bits, curve);
    }
    if algorithm.oid == oid::ED25519 {
        return (Some(256), Some("Ed25519"));
    }
    if algorithm.oid == oid::ED448 {
        return (Some(448), Some("Ed448"));
    }
    let bits = if algorithm.oid == oid::ML_DSA_44 {
        Some(128)
    } else if algorithm.oid == oid::ML_DSA_65 {
        Some(192)
    } else if algorithm.oid == oid::ML_DSA_87 {
        Some(256)
    } else if algorithm.oid == oid::SLH_DSA_SHA2_128S
        || algorithm.oid == oid::SLH_DSA_SHA2_128F
        || algorithm.oid == oid::SLH_DSA_SHAKE_128S
        || algorithm.oid == oid::SLH_DSA_SHAKE_128F
    {
        Some(128)
    } else if algorithm.oid == oid::SLH_DSA_SHA2_192S
        || algorithm.oid == oid::SLH_DSA_SHA2_192F
        || algorithm.oid == oid::SLH_DSA_SHAKE_192S
        || algorithm.oid == oid::SLH_DSA_SHAKE_192F
    {
        Some(192)
    } else if algorithm.oid == oid::SLH_DSA_SHA2_256S
        || algorithm.oid == oid::SLH_DSA_SHA2_256F
        || algorithm.oid == oid::SLH_DSA_SHAKE_256S
        || algorithm.oid == oid::SLH_DSA_SHAKE_256F
    {
        Some(256)
    } else {
        None
    };
    (bits, None)
}

fn curve_name(oid_bytes: &[u8]) -> Option<&'static str> {
    if oid_bytes == oid::P256 {
        Some("P-256")
    } else if oid_bytes == oid::P384 {
        Some("P-384")
    } else if oid_bytes == oid::P521 {
        Some("P-521")
    } else {
        None
    }
}

fn rsa_private_bits(private_key: &[u8]) -> Option<usize> {
    let mut reader = Reader::new(private_key);
    let sequence = read_tlv(&mut reader).ok()?;
    if !sequence.tag().is_universal()
        || sequence.tag().number() != 16
        || !sequence.tag().is_constructed()
    {
        return None;
    }
    let mut sequence = Reader::new(sequence.value());
    let version = read_tlv(&mut sequence).ok()?;
    if !is_universal(version, 2) {
        return None;
    }
    let modulus = read_tlv(&mut sequence).ok()?;
    if !is_universal(modulus, 2) {
        return None;
    }
    integer_bits(modulus.value())
}

fn integer_bits(content: &[u8]) -> Option<usize> {
    let mut content = content;
    while content.first() == Some(&0) {
        content = content.get(1..)?;
    }
    let first = content.first()?;
    let full = content.len().checked_mul(8)?;
    let leading = usize::try_from(first.leading_zeros()).ok()?;
    full.checked_sub(leading)
}

fn require_sequence(tlv: Tlv<'_>) -> Result<(), Pkcs8Error> {
    require_universal(tlv, 16)?;
    if !tlv.tag().is_constructed() {
        return Err(Pkcs8Error::Invalid);
    }
    Ok(())
}

const fn require_universal(tlv: Tlv<'_>, number: u32) -> Result<(), Pkcs8Error> {
    if !is_universal(tlv, number) {
        return Err(Pkcs8Error::Invalid);
    }
    Ok(())
}

const fn is_universal(tlv: Tlv<'_>, number: u32) -> bool {
    matches!(tlv.tag().class(), TagClass::Universal) && tlv.tag().number() == number
}

fn finding(
    code: &'static str,
    title: &'static str,
    severity: Severity,
    detail: impl Into<String>,
) -> Pkcs8Finding {
    Pkcs8Finding {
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

    use super::{OID_AES256_CBC, OID_PBES2, Pkcs8Kind, audit_pkcs8};
    use sk3w3r_core::x509::oid;

    fn tlv(tag: u8, content: &[u8]) -> Vec<u8> {
        let mut output = vec![tag];
        if content.len() < 128 {
            output.push(u8::try_from(content.len()).expect("short length"));
        } else if content.len() < 256 {
            output.push(0x81);
            output.push(u8::try_from(content.len()).expect("length"));
        } else {
            output.push(0x82);
            output.push(u8::try_from(content.len() >> 8).expect("high length"));
            output.push(u8::try_from(content.len() & 0xff).expect("low length"));
        }
        output.extend_from_slice(content);
        output
    }

    fn sequence(parts: &[Vec<u8>]) -> Vec<u8> {
        let mut content = Vec::new();
        for part in parts {
            content.extend_from_slice(part);
        }
        tlv(0x30, &content)
    }

    fn integer(bytes: &[u8]) -> Vec<u8> {
        tlv(0x02, bytes)
    }

    fn oid_tlv(value: &[u8]) -> Vec<u8> {
        tlv(0x06, value)
    }

    fn rsa_private(modulus_len: usize) -> Vec<u8> {
        let mut modulus = vec![0x00];
        modulus.extend(std::iter::repeat_n(0xff_u8, modulus_len));
        let rsa = sequence(&[
            integer(&[0]),
            integer(&modulus),
            integer(&[0x01, 0x00, 0x01]),
            integer(&[0x01]),
            integer(&[0x01]),
            integer(&[0x01]),
            integer(&[0x01]),
            integer(&[0x01]),
            integer(&[0x01]),
        ]);
        let algorithm = sequence(&[oid_tlv(oid::RSA_ENCRYPTION), tlv(0x05, &[])]);
        let private_key = tlv(0x04, &rsa);
        sequence(&[integer(&[0]), algorithm, private_key])
    }

    fn ec_private() -> Vec<u8> {
        let algorithm = sequence(&[oid_tlv(oid::EC_PUBLIC_KEY), oid_tlv(oid::P256)]);
        let private_key = tlv(0x04, &[0x04; 32]);
        sequence(&[integer(&[0]), algorithm, private_key])
    }

    fn encrypted_private() -> Vec<u8> {
        let kdf = sequence(&[oid_tlv(&[
            0x2a, 0x86, 0x48, 0x86, 0xf7, 0x0d, 0x01, 0x05, 0x0c,
        ])]);
        let scheme = sequence(&[oid_tlv(OID_AES256_CBC), tlv(0x04, &[0; 16])]);
        let params = sequence(&[kdf, scheme]);
        let algorithm = sequence(&[oid_tlv(OID_PBES2), params]);
        let encrypted = tlv(0x04, &[0; 32]);
        sequence(&[algorithm, encrypted])
    }

    fn pem(der: &[u8]) -> Vec<u8> {
        let mut encoded = vec![0_u8; der.len().saturating_mul(2).saturating_add(8)];
        let written =
            sk3w3r_core::encoding::base64::encode_into(der, &mut encoded).expect("base64 encode");
        encoded.truncate(written);
        let mut output = Vec::new();
        output.extend_from_slice(b"-----BEGIN PRIVATE KEY-----\n");
        for chunk in encoded.chunks(64) {
            output.extend_from_slice(chunk);
            output.push(b'\n');
        }
        output.extend_from_slice(b"-----END PRIVATE KEY-----\n");
        output
    }

    #[test]
    fn parses_unencrypted_rsa_and_ec_keys() {
        let audit = audit_pkcs8(&rsa_private(256)).expect("rsa");
        assert_eq!(audit.entries().len(), 1);
        let entry = &audit.entries()[0];
        assert_eq!(entry.kind(), Pkcs8Kind::PrivateKey);
        assert_eq!(entry.algorithm(), Some("rsaEncryption"));
        assert_eq!(entry.key_bits(), Some(2048));
        assert_eq!(entry.findings().len(), 1);

        let audit = audit_pkcs8(&ec_private()).expect("ec");
        let entry = &audit.entries()[0];
        assert_eq!(entry.algorithm(), Some("id-ecPublicKey"));
        assert_eq!(entry.curve(), Some("P-256"));
        assert_eq!(entry.key_bits(), Some(256));
    }

    #[test]
    fn parses_pem_and_rejects_bad_lengths() {
        let audit = audit_pkcs8(&pem(&rsa_private(256))).expect("pem");
        assert_eq!(audit.entries().len(), 1);
        let mut bad = pem(&rsa_private(256));
        bad.extend_from_slice(b"garbage");
        assert!(audit_pkcs8(&bad).is_err());
        assert!(audit_pkcs8(b"not a key").is_err());
    }

    #[test]
    fn parses_encrypted_envelope() {
        let audit = audit_pkcs8(&encrypted_private()).expect("encrypted");
        let entry = &audit.entries()[0];
        assert_eq!(entry.kind(), Pkcs8Kind::EncryptedPrivateKey);
        assert_eq!(entry.cipher(), Some("AES-256-CBC"));
        assert_eq!(entry.material_len(), 32);
        assert_eq!(entry.findings().len(), 0);
    }

    #[test]
    fn flags_weak_rsa() {
        let audit = audit_pkcs8(&rsa_private(128)).expect("rsa");
        let entry = &audit.entries()[0];
        assert_eq!(entry.key_bits(), Some(1024));
        assert!(
            entry
                .findings()
                .iter()
                .any(|finding| finding.code() == "pkcs8_weak_rsa")
        );
    }
}
