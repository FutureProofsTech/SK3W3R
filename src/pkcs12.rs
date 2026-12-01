//! Offline PKCS#12/PFX certificate and key-bag audit.
//!
//! Supported encryption is PBES2 with PBKDF2 (HMAC-SHA1/SHA256/SHA384/SHA512)
//! and AES-128/256-CBC. Legacy PKCS#12 PBE, RC2, 3DES, AES-192, and unsupported
//! PRFs fail closed. Private key bytes are never retained or reported.

use sk3w3r_core::bytes::Reader;
use sk3w3r_core::crypto::cbc::{decrypt_aes128, decrypt_aes256};
use sk3w3r_core::crypto::pbkdf2::{pbkdf2_sha1, pbkdf2_sha256, pbkdf2_sha384, pbkdf2_sha512};
use sk3w3r_core::error::Error as CoreError;
use sk3w3r_core::x509::der::{TagClass, Tlv, read_tlv};
use sk3w3r_core::x509::oid;

use crate::probe::{CertificateSummary, summarize_certificate_chain_ders};

/// Maximum PKCS#12 file size accepted by the CLI.
pub const MAX_PKCS12_FILE_BYTES: u64 = 64 * 1024 * 1024;
/// Maximum certificates retained from one PKCS#12 file.
pub const MAX_PKCS12_CERTIFICATES: usize = 256;
/// Maximum key bags retained from one PKCS#12 file.
pub const MAX_PKCS12_KEY_BAGS: usize = 256;
/// Maximum safe bags traversed from one PKCS#12 file.
pub const MAX_PKCS12_SAFE_BAGS: usize = 1_024;
/// Maximum PBKDF2 iterations accepted from an encrypted bag.
pub const MAX_PKCS12_ITERATIONS: u32 = 10_000_000;
/// Maximum password bytes accepted by the CLI.
pub const MAX_PKCS12_PASSWORD_BYTES: usize = 1_024;

const OID_DATA: &[u8] = &[0x2a, 0x86, 0x48, 0x86, 0xf7, 0x0d, 0x01, 0x07, 0x01];
const OID_ENCRYPTED_DATA: &[u8] = &[0x2a, 0x86, 0x48, 0x86, 0xf7, 0x0d, 0x01, 0x07, 0x06];
const OID_PBES2: &[u8] = &[0x2a, 0x86, 0x48, 0x86, 0xf7, 0x0d, 0x01, 0x05, 0x0d];
const OID_PBKDF2: &[u8] = &[0x2a, 0x86, 0x48, 0x86, 0xf7, 0x0d, 0x01, 0x05, 0x0c];
const OID_HMAC_SHA1: &[u8] = &[0x2a, 0x86, 0x48, 0x86, 0xf7, 0x0d, 0x02, 0x07];
const OID_HMAC_SHA256: &[u8] = &[0x2a, 0x86, 0x48, 0x86, 0xf7, 0x0d, 0x02, 0x09];
const OID_HMAC_SHA384: &[u8] = &[0x2a, 0x86, 0x48, 0x86, 0xf7, 0x0d, 0x02, 0x0a];
const OID_HMAC_SHA512: &[u8] = &[0x2a, 0x86, 0x48, 0x86, 0xf7, 0x0d, 0x02, 0x0b];
const OID_AES128_CBC: &[u8] = &[0x60, 0x86, 0x48, 0x01, 0x65, 0x03, 0x04, 0x01, 0x02];
const OID_AES256_CBC: &[u8] = &[0x60, 0x86, 0x48, 0x01, 0x65, 0x03, 0x04, 0x01, 0x2a];
const OID_CERT_BAG: &[u8] = &[
    0x2a, 0x86, 0x48, 0x86, 0xf7, 0x0d, 0x01, 0x0c, 0x0a, 0x01, 0x03,
];
const OID_KEY_BAG: &[u8] = &[
    0x2a, 0x86, 0x48, 0x86, 0xf7, 0x0d, 0x01, 0x0c, 0x0a, 0x01, 0x01,
];
const OID_SHROUDED_KEY_BAG: &[u8] = &[
    0x2a, 0x86, 0x48, 0x86, 0xf7, 0x0d, 0x01, 0x0c, 0x0a, 0x01, 0x02,
];
const OID_X509_CERTIFICATE: &[u8] = &[0x2a, 0x86, 0x48, 0x86, 0xf7, 0x0d, 0x01, 0x09, 0x16, 0x01];

/// PKCS#12 audit failure.
#[derive(Debug)]
#[non_exhaustive]
pub enum Pkcs12Error {
    /// The DER structure is malformed.
    Core(CoreError),
    /// The PFX or safe-bag structure is invalid.
    Invalid,
    /// The encryption algorithm or parameter set is unsupported.
    Unsupported(&'static str),
    /// Password-based decryption failed.
    Decrypt,
    /// A retention cap was exceeded.
    LimitExceeded(&'static str),
}

impl std::fmt::Display for Pkcs12Error {
    #[inline]
    fn fmt(&self, formatter: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        match self {
            Self::Core(error) => write!(formatter, "PKCS#12 DER error: {error}"),
            Self::Invalid => formatter.write_str("invalid PKCS#12 structure"),
            Self::Unsupported(what) => write!(formatter, "unsupported PKCS#12 {what}"),
            Self::Decrypt => formatter.write_str("PKCS#12 decryption failed"),
            Self::LimitExceeded(what) => write!(formatter, "{what} limit exceeded"),
        }
    }
}

impl std::error::Error for Pkcs12Error {
    #[inline]
    fn source(&self) -> Option<&(dyn std::error::Error + 'static)> {
        match self {
            Self::Core(error) => Some(error),
            _ => None,
        }
    }
}

impl From<CoreError> for Pkcs12Error {
    #[inline]
    fn from(error: CoreError) -> Self {
        Self::Core(error)
    }
}

/// One private-key bag inventory entry.
#[derive(Debug, Clone, PartialEq, Eq)]
#[non_exhaustive]
pub struct Pkcs12KeyBag {
    algorithm: Option<&'static str>,
    shrouded: bool,
}

impl Pkcs12KeyBag {
    /// Returns the private-key algorithm name.
    #[inline]
    #[must_use]
    pub const fn algorithm(&self) -> Option<&'static str> {
        self.algorithm
    }

    /// Returns `true` for a shrouded (encrypted) key bag.
    #[inline]
    #[must_use]
    pub const fn shrouded(&self) -> bool {
        self.shrouded
    }
}

/// Parsed PKCS#12 evidence.
#[derive(Debug)]
#[non_exhaustive]
pub struct Pkcs12Audit {
    version: u64,
    certificates: Vec<CertificateSummary>,
    key_bags: Vec<Pkcs12KeyBag>,
    safe_bags: usize,
    encrypted_safe_contents: usize,
    mac_present: bool,
    mac_verified: bool,
}

impl Pkcs12Audit {
    /// Returns the PFX version.
    #[inline]
    #[must_use]
    pub const fn version(&self) -> u64 {
        self.version
    }

    /// Returns extracted certificate chains.
    #[inline]
    #[must_use]
    pub fn certificates(&self) -> &[CertificateSummary] {
        &self.certificates
    }

    /// Returns private-key bag inventory.
    #[inline]
    #[must_use]
    pub fn key_bags(&self) -> &[Pkcs12KeyBag] {
        &self.key_bags
    }

    /// Returns the number of safe bags traversed.
    #[inline]
    #[must_use]
    pub const fn safe_bags(&self) -> usize {
        self.safe_bags
    }

    /// Returns the number of encrypted safe contents decrypted.
    #[inline]
    #[must_use]
    pub const fn encrypted_safe_contents(&self) -> usize {
        self.encrypted_safe_contents
    }

    /// Returns whether an integrity MAC is present.
    #[inline]
    #[must_use]
    pub const fn mac_present(&self) -> bool {
        self.mac_present
    }

    /// Returns whether the PKCS#12 integrity MAC was verified.
    #[inline]
    #[must_use]
    pub const fn mac_verified(&self) -> bool {
        self.mac_verified
    }
}

/// Parses and decrypts one PKCS#12 container.
///
/// # Errors
///
/// Returns [`Pkcs12Error`] for malformed DER, unsupported encryption, wrong
/// passwords, or cap violations.
#[inline]
#[must_use = "the result must be handled"]
pub fn audit_pkcs12(data: &[u8], password: &[u8]) -> Result<Pkcs12Audit, Pkcs12Error> {
    if data.len() > usize::try_from(MAX_PKCS12_FILE_BYTES).unwrap_or(usize::MAX) {
        return Err(Pkcs12Error::LimitExceeded("PKCS#12 file"));
    }
    if password.len() > MAX_PKCS12_PASSWORD_BYTES {
        return Err(Pkcs12Error::LimitExceeded("PKCS#12 password"));
    }
    let mut reader = Reader::new(data);
    let outer = read_tlv(&mut reader)?;
    if !reader.is_empty() {
        return Err(Pkcs12Error::Invalid);
    }
    require_sequence(outer)?;
    let mut pfx = Reader::new(outer.value());
    let version = parse_integer(read_tlv(&mut pfx)?)?;
    let auth_safe = read_tlv(&mut pfx)?;
    let mac_present = !pfx.is_empty();
    let (content_type, auth_content) = parse_content_info(auth_safe)?;
    if content_type != OID_DATA {
        return Err(Pkcs12Error::Unsupported("authSafe content type"));
    }
    let authenticated_safe = octet_string(auth_content)?;

    let mut certificates = Vec::new();
    let mut key_bags = Vec::new();
    let mut safe_bags = 0_usize;
    let mut encrypted_safe_contents = 0_usize;
    let mut auth_reader = Reader::new(authenticated_safe);
    let auth_outer = read_tlv(&mut auth_reader)?;
    if !auth_reader.is_empty() {
        return Err(Pkcs12Error::Invalid);
    }
    require_sequence(auth_outer)?;
    let mut safe_reader = Reader::new(auth_outer.value());
    while !safe_reader.is_empty() {
        let info = read_tlv(&mut safe_reader)?;
        let (content_type, content) = parse_content_info(info)?;
        if content_type == OID_DATA {
            let safe_contents = octet_string(content)?;
            parse_safe_contents(
                safe_contents,
                &mut certificates,
                &mut key_bags,
                &mut safe_bags,
            )?;
        } else if content_type == OID_ENCRYPTED_DATA {
            let decrypted = decrypt_encrypted_data(content, password)?;
            encrypted_safe_contents = encrypted_safe_contents.saturating_add(1);
            if parse_safe_contents(&decrypted, &mut certificates, &mut key_bags, &mut safe_bags)
                .is_err()
            {
                return Err(Pkcs12Error::Decrypt);
            }
        } else {
            return Err(Pkcs12Error::Unsupported("AuthenticatedSafe content type"));
        }
    }

    let references: Vec<&[u8]> = certificates.iter().map(Vec::as_slice).collect();
    let summaries =
        summarize_certificate_chain_ders(&references).map_err(|_error| Pkcs12Error::Invalid)?;
    Ok(Pkcs12Audit {
        version,
        certificates: summaries,
        key_bags,
        safe_bags,
        encrypted_safe_contents,
        mac_present,
        mac_verified: false,
    })
}

fn parse_safe_contents(
    data: &[u8],
    certificates: &mut Vec<Vec<u8>>,
    key_bags: &mut Vec<Pkcs12KeyBag>,
    safe_bags: &mut usize,
) -> Result<(), Pkcs12Error> {
    let mut reader = Reader::new(data);
    let outer = read_tlv(&mut reader)?;
    if !reader.is_empty() {
        return Err(Pkcs12Error::Invalid);
    }
    require_sequence(outer)?;
    let mut bags = Reader::new(outer.value());
    while !bags.is_empty() {
        *safe_bags = safe_bags.checked_add(1).ok_or(Pkcs12Error::Invalid)?;
        if *safe_bags > MAX_PKCS12_SAFE_BAGS {
            return Err(Pkcs12Error::LimitExceeded("PKCS#12 safe-bag"));
        }
        let bag = read_tlv(&mut bags)?;
        parse_safe_bag(bag, certificates, key_bags)?;
    }
    Ok(())
}

fn parse_safe_bag(
    bag: Tlv<'_>,
    certificates: &mut Vec<Vec<u8>>,
    key_bags: &mut Vec<Pkcs12KeyBag>,
) -> Result<(), Pkcs12Error> {
    require_sequence(bag)?;
    let mut reader = Reader::new(bag.value());
    let bag_id = read_tlv(&mut reader)?;
    require_universal(bag_id, 6)?;
    let value = read_tlv(&mut reader)?;
    if !matches!(value.tag().class(), TagClass::ContextSpecific)
        || value.tag().number() != 0
        || !value.tag().is_constructed()
    {
        return Err(Pkcs12Error::Invalid);
    }
    let mut value_reader = Reader::new(value.value());
    let inner = read_tlv(&mut value_reader)?;
    if !value_reader.is_empty() {
        return Err(Pkcs12Error::Invalid);
    }
    if bag_id.value() == OID_CERT_BAG {
        if certificates.len() >= MAX_PKCS12_CERTIFICATES {
            return Err(Pkcs12Error::LimitExceeded("PKCS#12 certificate"));
        }
        let certificate = parse_cert_bag(inner)?;
        certificates.push(certificate.to_vec());
    } else if bag_id.value() == OID_KEY_BAG {
        if key_bags.len() >= MAX_PKCS12_KEY_BAGS {
            return Err(Pkcs12Error::LimitExceeded("PKCS#12 key bag"));
        }
        key_bags.push(Pkcs12KeyBag {
            algorithm: parse_private_key_algorithm(inner)?,
            shrouded: false,
        });
    } else if bag_id.value() == OID_SHROUDED_KEY_BAG {
        if key_bags.len() >= MAX_PKCS12_KEY_BAGS {
            return Err(Pkcs12Error::LimitExceeded("PKCS#12 key bag"));
        }
        key_bags.push(Pkcs12KeyBag {
            algorithm: None,
            shrouded: true,
        });
    }
    Ok(())
}

fn parse_cert_bag(bag: Tlv<'_>) -> Result<&[u8], Pkcs12Error> {
    require_sequence(bag)?;
    let mut reader = Reader::new(bag.value());
    let cert_id = read_tlv(&mut reader)?;
    require_universal(cert_id, 6)?;
    if cert_id.value() != OID_X509_CERTIFICATE {
        return Err(Pkcs12Error::Unsupported("certificate bag type"));
    }
    let cert_value = read_tlv(&mut reader)?;
    if !matches!(cert_value.tag().class(), TagClass::ContextSpecific)
        || cert_value.tag().number() != 0
        || !cert_value.tag().is_constructed()
    {
        return Err(Pkcs12Error::Invalid);
    }
    let mut value_reader = Reader::new(cert_value.value());
    let octets = read_tlv(&mut value_reader)?;
    require_universal(octets, 4)?;
    if !value_reader.is_empty() {
        return Err(Pkcs12Error::Invalid);
    }
    Ok(octets.value())
}

fn parse_private_key_algorithm(bag: Tlv<'_>) -> Result<Option<&'static str>, Pkcs12Error> {
    require_sequence(bag)?;
    let mut reader = Reader::new(bag.value());
    let _version = parse_integer(read_tlv(&mut reader)?)?;
    let algorithm = read_tlv(&mut reader)?;
    require_sequence(algorithm)?;
    let mut algorithm_reader = Reader::new(algorithm.value());
    let oid = read_tlv(&mut algorithm_reader)?;
    require_universal(oid, 6)?;
    Ok(oid::known_name(oid.value()))
}

fn decrypt_encrypted_data(
    content: Option<Tlv<'_>>,
    password: &[u8],
) -> Result<Vec<u8>, Pkcs12Error> {
    let content = content.ok_or(Pkcs12Error::Invalid)?;
    require_sequence(content)?;
    let mut reader = Reader::new(content.value());
    let _version = parse_integer(read_tlv(&mut reader)?)?;
    let encrypted_content_info = read_tlv(&mut reader)?;
    require_sequence(encrypted_content_info)?;
    let mut info = Reader::new(encrypted_content_info.value());
    let content_type = read_tlv(&mut info)?;
    require_universal(content_type, 6)?;
    if content_type.value() != OID_DATA {
        return Err(Pkcs12Error::Unsupported("EncryptedData content type"));
    }
    let algorithm = read_tlv(&mut info)?;
    let encrypted = read_tlv(&mut info)?;
    if !matches!(encrypted.tag().class(), TagClass::ContextSpecific)
        || encrypted.tag().number() != 0
        || encrypted.tag().is_constructed()
    {
        return Err(Pkcs12Error::Invalid);
    }
    decrypt_pbes2(algorithm, encrypted.value(), password)
}

fn decrypt_pbes2(
    algorithm: Tlv<'_>,
    ciphertext: &[u8],
    password: &[u8],
) -> Result<Vec<u8>, Pkcs12Error> {
    require_sequence(algorithm)?;
    let mut reader = Reader::new(algorithm.value());
    let oid = read_tlv(&mut reader)?;
    require_universal(oid, 6)?;
    if oid.value() != OID_PBES2 {
        return Err(Pkcs12Error::Unsupported("PBE algorithm"));
    }
    let params = read_tlv(&mut reader)?;
    require_sequence(params)?;
    let mut params_reader = Reader::new(params.value());
    let kdf = read_tlv(&mut params_reader)?;
    let encryption = read_tlv(&mut params_reader)?;
    let (prf, salt, iterations, key_length) = parse_pbkdf2(kdf)?;
    let (cipher, iv) = parse_encryption(encryption)?;
    let required = match cipher {
        Cipher::Aes128 => 16,
        Cipher::Aes256 => 32,
    };
    if key_length.is_some_and(|length| length != required) {
        return Err(Pkcs12Error::Unsupported("PBKDF2 key length"));
    }
    let mut key = [0_u8; 32];
    let key_slice = key.get_mut(..required).ok_or(Pkcs12Error::Invalid)?;
    match prf {
        Prf::Sha1 => pbkdf2_sha1(password, salt, iterations, key_slice),
        Prf::Sha256 => pbkdf2_sha256(password, salt, iterations, key_slice),
        Prf::Sha384 => pbkdf2_sha384(password, salt, iterations, key_slice),
        Prf::Sha512 => pbkdf2_sha512(password, salt, iterations, key_slice),
    }
    .map_err(Pkcs12Error::Core)?;
    let mut plaintext = ciphertext.to_vec();
    if plaintext.is_empty() || plaintext.len() % 16 != 0 {
        return Err(Pkcs12Error::Decrypt);
    }
    let decrypted = match cipher {
        Cipher::Aes128 => {
            let key: [u8; 16] = key_slice
                .try_into()
                .map_err(|_error| Pkcs12Error::Invalid)?;
            decrypt_aes128(&key, &iv, &mut plaintext)
        }
        Cipher::Aes256 => {
            let key: [u8; 32] = key_slice
                .try_into()
                .map_err(|_error| Pkcs12Error::Invalid)?;
            decrypt_aes256(&key, &iv, &mut plaintext)
        }
    };
    decrypted.map_err(|_error| Pkcs12Error::Decrypt)?;
    unpad_pkcs7(&mut plaintext)?;
    Ok(plaintext)
}

type Pbkdf2Params<'a> = (Prf, &'a [u8], u32, Option<usize>);

fn parse_pbkdf2(algorithm: Tlv<'_>) -> Result<Pbkdf2Params<'_>, Pkcs12Error> {
    require_sequence(algorithm)?;
    let mut reader = Reader::new(algorithm.value());
    let oid = read_tlv(&mut reader)?;
    require_universal(oid, 6)?;
    if oid.value() != OID_PBKDF2 {
        return Err(Pkcs12Error::Unsupported("key derivation function"));
    }
    let params = read_tlv(&mut reader)?;
    require_sequence(params)?;
    let mut values = Reader::new(params.value());
    let salt = read_tlv(&mut values)?;
    require_universal(salt, 4)?;
    let iterations = parse_integer(read_tlv(&mut values)?)?;
    let iterations = u32::try_from(iterations).map_err(|_error| Pkcs12Error::Invalid)?;
    if iterations == 0 || iterations > MAX_PKCS12_ITERATIONS {
        return Err(Pkcs12Error::LimitExceeded("PKCS#12 PBKDF2 iteration"));
    }
    let mut key_length = None;
    let mut prf = Prf::Sha1;
    while !values.is_empty() {
        let field = read_tlv(&mut values)?;
        if field.tag().is_universal() && field.tag().number() == 2 {
            key_length = Some(
                usize::try_from(parse_integer(field)?).map_err(|_error| Pkcs12Error::Invalid)?,
            );
        } else if field.tag().is_universal() && field.tag().number() == 16 {
            prf = parse_prf(field)?;
        } else {
            return Err(Pkcs12Error::Invalid);
        }
    }
    Ok((prf, salt.value(), iterations, key_length))
}

fn parse_prf(algorithm: Tlv<'_>) -> Result<Prf, Pkcs12Error> {
    require_sequence(algorithm)?;
    let mut reader = Reader::new(algorithm.value());
    let oid = read_tlv(&mut reader)?;
    require_universal(oid, 6)?;
    if oid.value() == OID_HMAC_SHA1 {
        Ok(Prf::Sha1)
    } else if oid.value() == OID_HMAC_SHA256 {
        Ok(Prf::Sha256)
    } else if oid.value() == OID_HMAC_SHA384 {
        Ok(Prf::Sha384)
    } else if oid.value() == OID_HMAC_SHA512 {
        Ok(Prf::Sha512)
    } else {
        Err(Pkcs12Error::Unsupported("PBKDF2 PRF"))
    }
}

fn parse_encryption(algorithm: Tlv<'_>) -> Result<(Cipher, [u8; 16]), Pkcs12Error> {
    require_sequence(algorithm)?;
    let mut reader = Reader::new(algorithm.value());
    let oid = read_tlv(&mut reader)?;
    require_universal(oid, 6)?;
    let cipher = if oid.value() == OID_AES128_CBC {
        Cipher::Aes128
    } else if oid.value() == OID_AES256_CBC {
        Cipher::Aes256
    } else {
        return Err(Pkcs12Error::Unsupported("content encryption algorithm"));
    };
    let params = read_tlv(&mut reader)?;
    require_universal(params, 4)?;
    let iv: [u8; 16] = params
        .value()
        .try_into()
        .map_err(|_error| Pkcs12Error::Invalid)?;
    Ok((cipher, iv))
}

fn parse_content_info(info: Tlv<'_>) -> Result<(&[u8], Option<Tlv<'_>>), Pkcs12Error> {
    require_sequence(info)?;
    let mut reader = Reader::new(info.value());
    let oid = read_tlv(&mut reader)?;
    require_universal(oid, 6)?;
    let content = read_tlv(&mut reader)?;
    if !matches!(content.tag().class(), TagClass::ContextSpecific)
        || content.tag().number() != 0
        || !content.tag().is_constructed()
    {
        return Err(Pkcs12Error::Invalid);
    }
    let mut inner = Reader::new(content.value());
    let value = read_tlv(&mut inner)?;
    if !inner.is_empty() {
        return Err(Pkcs12Error::Invalid);
    }
    Ok((oid.value(), Some(value)))
}

fn octet_string(value: Option<Tlv<'_>>) -> Result<&[u8], Pkcs12Error> {
    let value = value.ok_or(Pkcs12Error::Invalid)?;
    require_universal(value, 4)?;
    Ok(value.value())
}

fn parse_integer(value: Tlv<'_>) -> Result<u64, Pkcs12Error> {
    require_universal(value, 2)?;
    let bytes = value.value();
    if bytes.is_empty() || bytes.len() > 8 || bytes.first().is_some_and(|byte| byte & 0x80 != 0) {
        return Err(Pkcs12Error::Invalid);
    }
    let mut result = 0_u64;
    for &byte in bytes {
        result = result
            .checked_shl(8)
            .and_then(|value| value.checked_add(u64::from(byte)))
            .ok_or(Pkcs12Error::Invalid)?;
    }
    Ok(result)
}

fn unpad_pkcs7(data: &mut Vec<u8>) -> Result<(), Pkcs12Error> {
    let padding = usize::from(*data.last().ok_or(Pkcs12Error::Decrypt)?);
    if padding == 0 || padding > 16 || padding > data.len() {
        return Err(Pkcs12Error::Decrypt);
    }
    let start = data
        .len()
        .checked_sub(padding)
        .ok_or(Pkcs12Error::Decrypt)?;
    if data
        .get(start..)
        .is_none_or(|tail| !tail.iter().all(|byte| usize::from(*byte) == padding))
    {
        return Err(Pkcs12Error::Decrypt);
    }
    data.truncate(start);
    Ok(())
}

const fn require_sequence(value: Tlv<'_>) -> Result<(), Pkcs12Error> {
    require_universal(value, 16)
}

const fn require_universal(value: Tlv<'_>, number: u32) -> Result<(), Pkcs12Error> {
    let tag = value.tag();
    if !tag.is_universal() || tag.number() != number {
        return Err(Pkcs12Error::Invalid);
    }
    Ok(())
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum Prf {
    Sha1,
    Sha256,
    Sha384,
    Sha512,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum Cipher {
    Aes128,
    Aes256,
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

    use super::audit_pkcs12;

    #[test]
    fn decrypts_pbes2_certificate_and_key_bags() {
        let audit = audit_pkcs12(
            include_bytes!("../tests/fixtures/test_pbes2.p12"),
            b"testpassword",
        )
        .expect("p12");
        assert_eq!(audit.version(), 3);
        assert_eq!(audit.certificates().len(), 1);
        assert_eq!(audit.certificates()[0].subject_cn(), Some("localhost"));
        assert!(audit.key_bags().iter().any(super::Pkcs12KeyBag::shrouded));
        assert!(audit.mac_present());
    }

    #[test]
    fn wrong_password_fails() {
        assert!(
            audit_pkcs12(
                include_bytes!("../tests/fixtures/test_pbes2.p12"),
                b"wrongpassword"
            )
            .is_err()
        );
    }

    #[test]
    fn rejects_garbage_and_empty_password_limits() {
        assert!(audit_pkcs12(b"not a pfx", b"").is_err());
        assert!(audit_pkcs12(&[], b"").is_err());
        let password = vec![0_u8; super::MAX_PKCS12_PASSWORD_BYTES + 1];
        assert!(audit_pkcs12(&[], &password).is_err());
    }
}
