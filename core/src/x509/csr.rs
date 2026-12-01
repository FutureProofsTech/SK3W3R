//! PKCS#10 certification request parsing.
//!
//! The parser is allocation-free and borrows the request, its subject name, and
//! `SubjectPublicKeyInfo` from the input. Signature verification is performed
//! by the host layer with the shared signature dispatch.

use crate::bytes::Reader;
use crate::error::Error;

use super::cert::{AlgorithmIdentifier, BitString, SubjectPublicKeyInfo};
use super::der::{TagClass, Tlv, read_tlv};
use super::name::Name;

/// A parsed PKCS#10 `CertificationRequestInfo`.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
#[non_exhaustive]
pub struct CertificationRequestInfo<'a> {
    version: u8,
    subject: Name<'a>,
    subject_public_key_info: SubjectPublicKeyInfo<'a>,
    attributes: &'a [u8],
    der: &'a [u8],
}

impl<'a> CertificationRequestInfo<'a> {
    /// Returns the request version (`0`).
    #[inline]
    #[must_use]
    pub const fn version(&self) -> u8 {
        self.version
    }

    /// Returns the subject name.
    #[inline]
    #[must_use]
    pub const fn subject(&self) -> &Name<'a> {
        &self.subject
    }

    /// Returns the requested subject public key.
    #[inline]
    #[must_use]
    pub const fn subject_public_key_info(&self) -> &SubjectPublicKeyInfo<'a> {
        &self.subject_public_key_info
    }

    /// Returns the raw attributes content (`[0]` implicit set).
    #[inline]
    #[must_use]
    pub const fn attributes(&self) -> &'a [u8] {
        self.attributes
    }

    /// Returns the complete DER encoding of this request-info structure.
    #[inline]
    #[must_use]
    pub const fn der(&self) -> &'a [u8] {
        self.der
    }

    fn parse(tlv: Tlv<'a>) -> Result<Self, Error> {
        require_sequence(tlv)?;
        let der = tlv.raw();
        let mut cursor = Reader::new(tlv.value());

        let version_tlv = read_tlv(&mut cursor)?;
        require_universal(version_tlv, 2, false)?;
        let version = match version_tlv.value() {
            [0] => 0,
            _ => return Err(Error::InvalidCsr),
        };

        let subject_tlv = read_tlv(&mut cursor)?;
        let subject = Name::parse(subject_tlv)?;

        let spki_tlv = read_tlv(&mut cursor)?;
        let subject_public_key_info = SubjectPublicKeyInfo::from_der(spki_tlv.raw())?;

        let attributes_tlv = read_tlv(&mut cursor)?;
        let tag = attributes_tlv.tag();
        if !matches!(tag.class(), TagClass::ContextSpecific)
            || tag.number() != 0
            || !tag.is_constructed()
        {
            return Err(Error::InvalidCsr);
        }
        if !cursor.is_empty() {
            return Err(Error::InvalidCsr);
        }

        Ok(Self {
            version,
            subject,
            subject_public_key_info,
            attributes: attributes_tlv.value(),
            der,
        })
    }
}

/// A parsed PKCS#10 `CertificationRequest`.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
#[non_exhaustive]
pub struct CertificationRequest<'a> {
    info: CertificationRequestInfo<'a>,
    signature_algorithm: AlgorithmIdentifier<'a>,
    signature: BitString<'a>,
}

impl<'a> CertificationRequest<'a> {
    /// Parses one complete DER `CertificationRequest`.
    ///
    /// # Errors
    ///
    /// Returns [`Error::InvalidCsr`] for structural violations, plus the normal
    /// reader and DER errors for truncated or invalid encodings.
    #[inline]
    #[must_use = "the result must be handled"]
    pub fn parse(data: &'a [u8]) -> Result<Self, Error> {
        let mut reader = Reader::new(data);
        let outer = read_tlv(&mut reader)?;
        if !reader.is_empty() {
            return Err(Error::InvalidCsr);
        }
        require_sequence(outer)?;

        let mut cursor = Reader::new(outer.value());
        let info_tlv = read_tlv(&mut cursor)?;
        let info = CertificationRequestInfo::parse(info_tlv)?;
        let signature_algorithm = AlgorithmIdentifier::parse(read_tlv(&mut cursor)?)?;
        let signature = BitString::parse(read_tlv(&mut cursor)?)?;
        if !cursor.is_empty() || signature.bytes().is_empty() || signature.unused_bits() != 0 {
            return Err(Error::InvalidCsr);
        }

        Ok(Self {
            info,
            signature_algorithm,
            signature,
        })
    }

    /// Returns the request-info structure.
    #[inline]
    #[must_use]
    pub const fn info(&self) -> &CertificationRequestInfo<'a> {
        &self.info
    }

    /// Returns the signature algorithm identifier.
    #[inline]
    #[must_use]
    pub const fn signature_algorithm(&self) -> AlgorithmIdentifier<'a> {
        self.signature_algorithm
    }

    /// Returns the signature bytes.
    #[inline]
    #[must_use]
    pub const fn signature(&self) -> &'a [u8] {
        self.signature.bytes()
    }
}

const fn require_universal(tlv: Tlv<'_>, number: u32, constructed: bool) -> Result<(), Error> {
    let tag = tlv.tag();
    if !tag.is_universal() || tag.number() != number || tag.is_constructed() != constructed {
        return Err(Error::InvalidCsr);
    }
    Ok(())
}

const fn require_sequence(tlv: Tlv<'_>) -> Result<(), Error> {
    require_universal(tlv, 16, true)
}

#[cfg(test)]
mod tests {
    #![allow(
        clippy::arithmetic_side_effects,
        clippy::expect_used,
        clippy::float_arithmetic,
        clippy::indexing_slicing,
        clippy::panic,
        clippy::unwrap_used
    )]

    use super::CertificationRequest;
    use crate::error::Error;
    use crate::x509::oid;

    #[test]
    fn parses_rsa_csr() {
        let data = include_bytes!("../../../tests/fixtures/request_rsa.csr.der");
        let request = CertificationRequest::parse(data).expect("csr");
        assert_eq!(request.info().version(), 0);
        assert_eq!(
            request.info().subject_public_key_info().algorithm().oid(),
            oid::RSA_ENCRYPTION
        );
        assert_eq!(request.signature_algorithm().oid(), oid::SHA256_WITH_RSA);
        assert_ne!(request.signature(), []);
    }

    #[test]
    fn parses_ed25519_csr() {
        let data = include_bytes!("../../../tests/fixtures/request_ed25519.csr.der");
        let request = CertificationRequest::parse(data).expect("csr");
        assert_eq!(
            request.info().subject_public_key_info().algorithm().oid(),
            oid::ED25519
        );
        assert_eq!(request.signature_algorithm().oid(), oid::ED25519);
    }

    #[test]
    fn rejects_trailing_and_truncated_requests() {
        let data = include_bytes!("../../../tests/fixtures/request_rsa.csr.der");
        let mut extra = data.to_vec();
        extra.push(0);
        assert_eq!(CertificationRequest::parse(&extra), Err(Error::InvalidCsr));
        assert!(CertificationRequest::parse(&data[..data.len() - 1]).is_err());
        assert!(CertificationRequest::parse(&[]).is_err());
    }
}
