//! TLS `CertificateRequest` parsing for mTLS posture.

use crate::bytes::Reader;
use crate::error::Error;
use crate::limits::MAX_TLS_EXTENSIONS;

const EXT_SIGNATURE_ALGORITHMS: u16 = 13;
const EXT_CERTIFICATE_AUTHORITIES: u16 = 47;

/// Parsed TLS 1.3 `CertificateRequest`.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
#[non_exhaustive]
pub struct Tls13CertificateRequest<'a> {
    context: &'a [u8],
    extensions: &'a [u8],
    signature_schemes: usize,
    signature_values: &'a [u8],
    authorities: usize,
}

impl<'a> Tls13CertificateRequest<'a> {
    /// Parses one complete TLS 1.3 `CertificateRequest` body.
    ///
    /// # Errors
    ///
    /// Returns [`Error::InvalidHandshake`] for malformed framing,
    /// [`Error::LimitExceeded`] past the extension cap, or reader errors.
    #[inline]
    #[must_use = "the result must be handled"]
    pub fn parse(body: &'a [u8]) -> Result<Self, Error> {
        let mut reader = Reader::new(body);
        let context_length = usize::from(reader.read_u8()?);
        let context = reader.read_bytes(context_length)?;
        let extensions_length = usize::from(reader.read_u16_be()?);
        let extensions = reader.read_bytes(extensions_length)?;
        if !reader.is_empty() {
            return Err(Error::InvalidHandshake);
        }

        let mut signature_schemes = 0_usize;
        let mut signature_values = &[][..];
        let mut authorities = 0_usize;
        let mut cursor = Reader::new(extensions);
        let mut count = 0_usize;
        while !cursor.is_empty() {
            if count >= MAX_TLS_EXTENSIONS {
                return Err(Error::LimitExceeded);
            }
            count = count.checked_add(1).ok_or(Error::LengthOverflow)?;
            let extension_type = cursor.read_u16_be()?;
            let length = usize::from(cursor.read_u16_be()?);
            let value = cursor.read_bytes(length)?;
            match extension_type {
                EXT_SIGNATURE_ALGORITHMS => {
                    signature_schemes = count_u16_values(value)?;
                    signature_values = value;
                }
                EXT_CERTIFICATE_AUTHORITIES => {
                    authorities = count_authorities(value)?;
                }
                _ => {}
            }
        }

        Ok(Self {
            context,
            extensions,
            signature_schemes,
            signature_values,
            authorities,
        })
    }

    /// Returns the request context.
    #[inline]
    #[must_use]
    pub const fn context(&self) -> &'a [u8] {
        self.context
    }

    /// Returns the raw extensions block.
    #[inline]
    #[must_use]
    pub const fn extensions(&self) -> &'a [u8] {
        self.extensions
    }

    /// Returns the raw `signature_algorithms` list.
    ///
    /// The value is a sequence of big-endian `u16` schemes without the inner
    /// length prefix. It is empty when the extension is absent.
    #[inline]
    #[must_use]
    pub const fn signature_values(&self) -> &'a [u8] {
        self.signature_values
    }

    /// Returns the number of signature schemes.
    #[inline]
    #[must_use]
    pub const fn signature_scheme_count(&self) -> usize {
        self.signature_schemes
    }

    /// Returns the number of acceptable certificate authorities.
    #[inline]
    #[must_use]
    pub const fn authority_count(&self) -> usize {
        self.authorities
    }
}

/// Parsed TLS 1.2 `CertificateRequest`.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
#[non_exhaustive]
pub struct Tls12CertificateRequest<'a> {
    certificate_types: &'a [u8],
    schemes: &'a [u8],
    authorities: &'a [u8],
    authority_count: usize,
}

impl<'a> Tls12CertificateRequest<'a> {
    /// Parses one complete TLS 1.2 `CertificateRequest` body.
    ///
    /// # Errors
    ///
    /// Returns [`Error::InvalidHandshake`] for malformed framing or reader
    /// errors for truncated input.
    #[inline]
    #[must_use = "the result must be handled"]
    pub fn parse(body: &'a [u8]) -> Result<Self, Error> {
        let mut reader = Reader::new(body);
        let types_length = usize::from(reader.read_u8()?);
        if types_length == 0 {
            return Err(Error::InvalidHandshake);
        }
        let certificate_types = reader.read_bytes(types_length)?;
        let schemes_length = usize::from(reader.read_u16_be()?);
        let schemes = reader.read_bytes(schemes_length)?;
        if schemes_length % 2 != 0 {
            return Err(Error::InvalidHandshake);
        }
        let authorities_length = usize::from(reader.read_u16_be()?);
        let authorities = reader.read_bytes(authorities_length)?;
        if !reader.is_empty() {
            return Err(Error::InvalidHandshake);
        }
        let authority_count = count_authority_names(authorities)?;
        Ok(Self {
            certificate_types,
            schemes,
            authorities,
            authority_count,
        })
    }

    /// Returns the certificate-type list.
    #[inline]
    #[must_use]
    pub const fn certificate_types(&self) -> &'a [u8] {
        self.certificate_types
    }

    /// Returns the signature-scheme bytes.
    #[inline]
    #[must_use]
    pub const fn schemes(&self) -> &'a [u8] {
        self.schemes
    }

    /// Returns the number of signature schemes.
    #[inline]
    #[must_use]
    pub const fn signature_scheme_count(&self) -> usize {
        self.schemes.len() / 2
    }

    /// Returns the raw certificate-authority names block.
    #[inline]
    #[must_use]
    pub const fn authorities(&self) -> &'a [u8] {
        self.authorities
    }

    /// Returns the number of acceptable certificate authorities.
    #[inline]
    #[must_use]
    pub const fn authority_count(&self) -> usize {
        self.authority_count
    }
}

fn count_u16_values(data: &[u8]) -> Result<usize, Error> {
    let mut reader = Reader::new(data);
    let length = usize::from(reader.read_u16_be()?);
    let _values = reader.read_bytes(length)?;
    if !reader.is_empty() || length % 2 != 0 {
        return Err(Error::InvalidHandshake);
    }
    Ok(length / 2)
}

fn count_authorities(data: &[u8]) -> Result<usize, Error> {
    let mut reader = Reader::new(data);
    let length = usize::from(reader.read_u16_be()?);
    let names = reader.read_bytes(length)?;
    if !reader.is_empty() {
        return Err(Error::InvalidHandshake);
    }
    count_authority_names(names)
}

fn count_authority_names(names: &[u8]) -> Result<usize, Error> {
    let mut names = Reader::new(names);
    let mut count = 0_usize;
    while !names.is_empty() {
        let name_length = usize::from(names.read_u16_be()?);
        if name_length == 0 {
            return Err(Error::InvalidHandshake);
        }
        let _name = names.read_bytes(name_length)?;
        count = count.checked_add(1).ok_or(Error::LengthOverflow)?;
    }
    Ok(count)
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

    use super::{Tls12CertificateRequest, Tls13CertificateRequest};
    use crate::error::Error;
    use crate::x509::oid;
    use crate::x509::testutil::{concat, oid as oid_tlv, seq, set, utf8};
    use std::vec;
    use std::vec::Vec;

    fn name() -> Vec<u8> {
        seq(&set(&seq(&concat(&[
            oid_tlv(oid::COMMON_NAME),
            utf8("ca.example"),
        ]))))
    }

    fn tls13_body() -> Vec<u8> {
        let schemes = {
            let mut value = concat(&[2_u16.to_be_bytes().to_vec()]);
            value.extend_from_slice(&[0x04, 0x03]);
            value
        };
        let authorities = {
            let name = name();
            let mut value = concat(&[u16::try_from(name.len() + 2)
                .expect("len")
                .to_be_bytes()
                .to_vec()]);
            value.extend_from_slice(&u16::try_from(name.len()).expect("len").to_be_bytes());
            value.extend_from_slice(&name);
            value
        };
        let mut extensions = Vec::new();
        for (kind, value) in [(13_u16, schemes), (47_u16, authorities)] {
            extensions.extend_from_slice(&kind.to_be_bytes());
            extensions.extend_from_slice(&u16::try_from(value.len()).expect("len").to_be_bytes());
            extensions.extend_from_slice(&value);
        }
        let mut body = vec![0];
        body.extend_from_slice(&u16::try_from(extensions.len()).expect("len").to_be_bytes());
        body.extend_from_slice(&extensions);
        body
    }

    #[test]
    fn parses_tls13_certificate_request() {
        let body = tls13_body();
        let request = Tls13CertificateRequest::parse(&body).expect("request");
        assert_eq!(request.context(), []);
        assert_eq!(request.signature_scheme_count(), 1);
        assert_eq!(request.authority_count(), 1);
        assert!(request.extensions().len() > 4);
    }

    #[test]
    fn parses_tls12_certificate_request() {
        let name = name();
        let mut body = vec![2, 1, 64];
        let mut schemes = Vec::new();
        for scheme in [0x0401_u16, 0x0403] {
            schemes.extend_from_slice(&scheme.to_be_bytes());
        }
        body.extend_from_slice(&u16::try_from(schemes.len()).expect("len").to_be_bytes());
        body.extend_from_slice(&schemes);
        let mut authorities = u16::try_from(name.len() + 2)
            .expect("len")
            .to_be_bytes()
            .to_vec();
        authorities.extend_from_slice(&u16::try_from(name.len()).expect("len").to_be_bytes());
        authorities.extend_from_slice(&name);
        body.extend_from_slice(&u16::try_from(authorities.len()).expect("len").to_be_bytes());
        body.extend_from_slice(&authorities);
        let request = Tls12CertificateRequest::parse(&body).expect("request");
        assert_eq!(request.certificate_types(), &[1, 64]);
        assert_eq!(request.signature_scheme_count(), 2);
        assert_eq!(request.authority_count(), 1);
        assert_ne!(request.authorities(), []);
    }

    #[test]
    fn rejects_malformed_requests() {
        assert!(matches!(
            Tls13CertificateRequest::parse(&[]),
            Err(Error::Truncated)
        ));
        assert!(Tls13CertificateRequest::parse(&[0, 0, 1, 0x30]).is_err());
        assert!(Tls12CertificateRequest::parse(&[0]).is_err());
        assert!(Tls12CertificateRequest::parse(&[1, 1, 0, 1, 0, 0]).is_err());
        assert!(Tls12CertificateRequest::parse(&[1, 1, 0, 0, 0, 1, 0]).is_err());
    }
}
