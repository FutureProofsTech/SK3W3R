//! X.509 public-key parsing helpers.

use crate::bytes::Reader;
use crate::error::Error;

use super::der::{TagClass, Tlv, read_tlv};
use super::oid;

/// Borrowed RSA public key from a `SubjectPublicKeyInfo`.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
#[non_exhaustive]
pub struct RsaPublicKey<'a> {
    modulus: &'a [u8],
    exponent: &'a [u8],
}

impl<'a> RsaPublicKey<'a> {
    /// Parses an RSA `SubjectPublicKeyInfo` key.
    ///
    /// # Errors
    ///
    /// Returns [`Error::InvalidCertificate`] for a non-RSA algorithm,
    /// malformed `RSAPublicKey` framing, or non-integer fields.
    #[inline]
    #[must_use = "the result must be handled"]
    pub fn parse(algorithm_oid: &[u8], key_bits: &'a [u8]) -> Result<Self, Error> {
        if algorithm_oid != oid::RSA_ENCRYPTION && algorithm_oid != oid::RSASSA_PSS {
            return Err(Error::InvalidCertificate);
        }

        let mut reader = Reader::new(key_bits);
        let sequence = read_tlv(&mut reader)?;
        require_sequence(sequence)?;
        if !reader.is_empty() {
            return Err(Error::InvalidCertificate);
        }

        let mut content = Reader::new(sequence.value());
        let modulus = read_tlv(&mut content)?;
        let exponent = read_tlv(&mut content)?;
        if !content.is_empty() {
            return Err(Error::InvalidCertificate);
        }

        Ok(Self {
            modulus: normalize_integer(modulus)?,
            exponent: normalize_integer(exponent)?,
        })
    }

    /// Returns the modulus without leading zero octets.
    #[inline]
    #[must_use]
    pub const fn modulus(&self) -> &'a [u8] {
        self.modulus
    }

    /// Returns the public exponent without leading zero octets.
    #[inline]
    #[must_use]
    pub const fn exponent(&self) -> &'a [u8] {
        self.exponent
    }
}

/// Parsed ECDSA `Signature` value (`r`, `s`).
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
#[non_exhaustive]
pub struct EcdsaSignature<'a> {
    r: &'a [u8],
    s: &'a [u8],
}

impl<'a> EcdsaSignature<'a> {
    /// Parses an ECDSA `SEQUENCE { r INTEGER, s INTEGER }`.
    ///
    /// # Errors
    ///
    /// Returns [`Error::InvalidCertificate`] for malformed or negative values.
    #[inline]
    #[must_use = "the result must be handled"]
    pub fn parse(der: &'a [u8]) -> Result<Self, Error> {
        let mut reader = Reader::new(der);
        let sequence = read_tlv(&mut reader)?;
        require_sequence(sequence)?;
        if !reader.is_empty() {
            return Err(Error::InvalidCertificate);
        }

        let mut content = Reader::new(sequence.value());
        let r = read_tlv(&mut content)?;
        let s = read_tlv(&mut content)?;
        if !content.is_empty() {
            return Err(Error::InvalidCertificate);
        }

        Ok(Self {
            r: normalize_integer(r)?,
            s: normalize_integer(s)?,
        })
    }

    /// Returns the `r` scalar without leading zero octets.
    #[inline]
    #[must_use]
    pub const fn r(&self) -> &'a [u8] {
        self.r
    }

    /// Returns the `s` scalar without leading zero octets.
    #[inline]
    #[must_use]
    pub const fn s(&self) -> &'a [u8] {
        self.s
    }
}

/// Hash algorithms accepted by the RSA-PSS parameter parser.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
#[non_exhaustive]
pub enum PssHash {
    /// SHA-256.
    Sha256,
    /// SHA-384.
    Sha384,
    /// SHA-512.
    Sha512,
}

/// Parsed `RSASSA-PSS-params` values.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
#[non_exhaustive]
pub struct PssParameters {
    hash: PssHash,
    mgf_hash: PssHash,
    salt_length: usize,
    trailer_field: usize,
}

impl PssParameters {
    /// Parses an `RSASSA-PSS-params` sequence.
    ///
    /// SHA-1 defaults and trailer fields other than 1 are rejected.
    ///
    /// # Errors
    ///
    /// Returns [`Error::InvalidCertificate`] for malformed parameters, or
    /// [`Error::UnsupportedKey`] for unsupported defaults or algorithms.
    #[inline]
    #[must_use = "the result must be handled"]
    pub fn parse(parameters: Tlv<'_>) -> Result<Self, Error> {
        require_sequence(parameters)?;
        let mut reader = Reader::new(parameters.value());
        let mut hash = None;
        let mut mgf_hash = None;
        let mut salt_length = None;
        let mut trailer_field = None;

        while !reader.is_empty() {
            let field = read_tlv(&mut reader)?;
            let tag = field.tag();
            if !tag.is_constructed() || tag.class() != TagClass::ContextSpecific {
                return Err(Error::InvalidCertificate);
            }
            match tag.number() {
                0 => hash = Some(parse_hash_algorithm(field.value())?),
                1 => mgf_hash = Some(parse_mgf_hash(field.value())?),
                2 => salt_length = Some(parse_uint32(field.value())?),
                3 => trailer_field = Some(parse_uint32(field.value())?),
                _ => return Err(Error::InvalidCertificate),
            }
        }

        let hash = hash.ok_or(Error::UnsupportedKey)?;
        let mgf_hash = mgf_hash.ok_or(Error::UnsupportedKey)?;
        let salt_length = salt_length.unwrap_or(20);
        if salt_length > 1024 {
            return Err(Error::LimitExceeded);
        }
        let trailer_field = trailer_field.unwrap_or(1);
        if trailer_field != 1 {
            return Err(Error::UnsupportedKey);
        }

        Ok(Self {
            hash,
            mgf_hash,
            salt_length,
            trailer_field,
        })
    }

    /// Returns the message digest algorithm.
    #[inline]
    #[must_use]
    pub const fn hash(&self) -> PssHash {
        self.hash
    }

    /// Returns the MGF1 hash algorithm.
    #[inline]
    #[must_use]
    pub const fn mgf_hash(&self) -> PssHash {
        self.mgf_hash
    }

    /// Returns the salt length.
    #[inline]
    #[must_use]
    pub const fn salt_length(&self) -> usize {
        self.salt_length
    }

    /// Returns the trailer field.
    #[inline]
    #[must_use]
    pub const fn trailer_field(&self) -> usize {
        self.trailer_field
    }
}

fn parse_hash_algorithm(data: &[u8]) -> Result<PssHash, Error> {
    let mut reader = Reader::new(data);
    let algorithm = read_tlv(&mut reader)?;
    if !reader.is_empty() {
        return Err(Error::InvalidCertificate);
    }
    parse_hash_algorithm_tlv(algorithm)
}

fn parse_hash_algorithm_tlv(algorithm: Tlv<'_>) -> Result<PssHash, Error> {
    require_sequence(algorithm)?;

    let mut content = Reader::new(algorithm.value());
    let oid = read_tlv(&mut content)?;
    require_universal(oid, 6, false)?;
    if !content.is_empty() {
        let parameters = read_tlv(&mut content)?;
        require_universal(parameters, 5, false)?;
        if !content.is_empty() {
            return Err(Error::InvalidCertificate);
        }
    }

    hash_from_oid(oid.value())
}

fn parse_mgf_hash(data: &[u8]) -> Result<PssHash, Error> {
    let mut reader = Reader::new(data);
    let algorithm = read_tlv(&mut reader)?;
    if !reader.is_empty() {
        return Err(Error::InvalidCertificate);
    }
    require_sequence(algorithm)?;

    let mut content = Reader::new(algorithm.value());
    let oid = read_tlv(&mut content)?;
    require_universal(oid, 6, false)?;
    if oid.value() != oid::MGF1 {
        return Err(Error::UnsupportedKey);
    }
    let parameters = read_tlv(&mut content)?;
    if !content.is_empty() {
        return Err(Error::InvalidCertificate);
    }
    parse_hash_algorithm_tlv(parameters)
}

fn parse_uint32(data: &[u8]) -> Result<usize, Error> {
    let mut reader = Reader::new(data);
    let integer = read_tlv(&mut reader)?;
    if !reader.is_empty() {
        return Err(Error::InvalidCertificate);
    }
    let value = normalize_integer(integer)?;
    let mut result = 0_usize;
    for &byte in value {
        result = result
            .checked_mul(256)
            .and_then(|result| result.checked_add(usize::from(byte)))
            .ok_or(Error::InvalidCertificate)?;
    }
    Ok(result)
}

fn hash_from_oid(value: &[u8]) -> Result<PssHash, Error> {
    if value == oid::SHA256 {
        Ok(PssHash::Sha256)
    } else if value == oid::SHA384 {
        Ok(PssHash::Sha384)
    } else if value == oid::SHA512 {
        Ok(PssHash::Sha512)
    } else {
        Err(Error::UnsupportedKey)
    }
}

fn normalize_integer(tlv: Tlv<'_>) -> Result<&[u8], Error> {
    require_universal(tlv, 2, false)?;
    let value = tlv.value();
    if value.is_empty() || value.first().is_some_and(|byte| byte & 0x80 != 0) {
        return Err(Error::InvalidCertificate);
    }

    let mut start = 0_usize;
    while start.saturating_add(1) < value.len() && value.get(start) == Some(&0) {
        start = start.saturating_add(1);
    }
    value.get(start..).ok_or(Error::InvalidCertificate)
}

const fn require_sequence(tlv: Tlv<'_>) -> Result<(), Error> {
    require_universal(tlv, 16, true)
}

const fn require_universal(tlv: Tlv<'_>, number: u32, constructed: bool) -> Result<(), Error> {
    let tag = tlv.tag();
    if !tag.is_universal() || tag.number() != number || tag.is_constructed() != constructed {
        return Err(Error::InvalidCertificate);
    }
    Ok(())
}

#[cfg(test)]
mod tests {
    #![allow(
        clippy::arithmetic_side_effects,
        clippy::expect_used,
        clippy::float_arithmetic,
        clippy::indexing_slicing,
        clippy::panic,
        clippy::std_instead_of_alloc,
        clippy::unwrap_used
    )]

    use super::{EcdsaSignature, PssHash, PssParameters, RsaPublicKey};
    use crate::bytes::Reader;
    use crate::error::Error;
    use crate::x509::der::read_tlv;
    use crate::x509::oid;
    use crate::x509::testutil::{concat, context, integer, null, oid as oid_tlv, seq};
    use std::vec::Vec;
    fn key_bytes() -> Vec<u8> {
        seq(&concat(&[
            integer(&[0x00, 0xc0, 0xff, 0xee]),
            integer(&[0x01, 0x00, 0x01]),
        ]))
    }

    #[test]
    fn parses_rsa_public_key() {
        let encoded = key_bytes();
        let key = RsaPublicKey::parse(oid::RSA_ENCRYPTION, &encoded).expect("key");
        assert_eq!(key.modulus(), &[0xc0, 0xff, 0xee]);
        assert_eq!(key.exponent(), &[0x01, 0x00, 0x01]);
    }

    #[test]
    fn parses_ecdsa_signature() {
        let der = seq(&concat(&[integer(&[0x00, 0x01]), integer(&[0x02])]));
        let signature = EcdsaSignature::parse(&der).expect("signature");
        assert_eq!(signature.r(), &[0x01]);
        assert_eq!(signature.s(), &[0x02]);

        let negative = seq(&concat(&[integer(&[0x80]), integer(&[0x02])]));
        assert_eq!(
            EcdsaSignature::parse(&negative),
            Err(Error::InvalidCertificate)
        );
    }

    #[test]
    fn parses_pss_parameters() {
        let hash = seq(&concat(&[oid_tlv(oid::SHA256), null()]));
        let mgf_hash = seq(&concat(&[oid_tlv(oid::SHA256), null()]));
        let mgf = seq(&concat(&[oid_tlv(oid::MGF1), mgf_hash]));
        let parameters = seq(&concat(&[
            context(0, true, &hash),
            context(1, true, &mgf),
            context(2, true, &integer(&[32])),
            context(3, true, &integer(&[1])),
        ]));
        let mut reader = Reader::new(&parameters);
        let parsed = PssParameters::parse(read_tlv(&mut reader).expect("tlv")).expect("pss");
        assert_eq!(parsed.hash(), PssHash::Sha256);
        assert_eq!(parsed.mgf_hash(), PssHash::Sha256);
        assert_eq!(parsed.salt_length(), 32);
        assert_eq!(parsed.trailer_field(), 1);

        let sha1 = seq(&concat(&[oid_tlv(oid::SHA1), null()]));
        let parameters = seq(&concat(&[
            context(0, true, &sha1),
            context(2, true, &integer(&[32])),
        ]));
        let mut reader = Reader::new(&parameters);
        assert_eq!(
            PssParameters::parse(read_tlv(&mut reader).expect("tlv")),
            Err(Error::UnsupportedKey)
        );
    }

    #[test]
    fn rejects_wrong_algorithm_and_negative_integers() {
        let encoded = key_bytes();
        assert_eq!(
            RsaPublicKey::parse(oid::EC_PUBLIC_KEY, &encoded),
            Err(Error::InvalidCertificate)
        );

        let negative = seq(&concat(&[integer(&[0x80]), integer(&[0x01, 0x00, 0x01])]));
        assert_eq!(
            RsaPublicKey::parse(oid::RSA_ENCRYPTION, &negative),
            Err(Error::InvalidCertificate)
        );
    }
}
