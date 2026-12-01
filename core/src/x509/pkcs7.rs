//! Bounded PKCS#7 `SignedData` certificate extraction.

use crate::bytes::Reader;
use crate::error::Error;

use super::der::{TagClass, Tlv, read_tlv};
use super::oid;

/// Maximum certificates inspected in one PKCS#7 bundle.
pub const MAX_PKCS7_CERTIFICATES: usize = 16;

/// Iterator over certificates embedded in a PKCS#7 `SignedData`.
#[derive(Debug, Clone, Copy)]
#[non_exhaustive]
pub struct Pkcs7Certificates<'a> {
    data: &'a [u8],
    reader: Reader<'a>,
    count: usize,
}

impl<'a> Pkcs7Certificates<'a> {
    /// Parses a DER `ContentInfo` carrying `SignedData`.
    ///
    /// # Errors
    ///
    /// Returns [`Error::InvalidCertificate`] for malformed framing or a
    /// non-`SignedData` content type.
    #[inline]
    #[must_use = "the result must be handled"]
    pub fn parse(data: &'a [u8]) -> Result<Self, Error> {
        let mut outer = Reader::new(data);
        let content_info = read_tlv(&mut outer)?;
        require_sequence(content_info)?;
        if !outer.is_empty() {
            return Err(Error::InvalidCertificate);
        }

        let mut content = Reader::new(content_info.value());
        let content_type = read_tlv(&mut content)?;
        require_oid(content_type)?;
        if content_type.value() != oid::PKCS7_SIGNED_DATA {
            return Err(Error::InvalidCertificate);
        }
        let explicit = read_tlv(&mut content)?;
        if !is_context(explicit, 0, true) || !content.is_empty() {
            return Err(Error::InvalidCertificate);
        }

        let mut signed_wrapper = Reader::new(explicit.value());
        let signed_data = read_tlv(&mut signed_wrapper)?;
        require_sequence(signed_data)?;
        if !signed_wrapper.is_empty() {
            return Err(Error::InvalidCertificate);
        }

        let mut fields = Reader::new(signed_data.value());
        require_integer(read_tlv(&mut fields)?)?;
        let digest_algorithms = read_tlv(&mut fields)?;
        require_universal(digest_algorithms, 17, true)?;
        let encapsulated = read_tlv(&mut fields)?;
        require_universal(encapsulated, 16, true)?;

        let mut certificates = None;
        let mut saw_signers = false;
        while !fields.is_empty() {
            let field = read_tlv(&mut fields)?;
            if is_context(field, 0, true) && certificates.is_none() {
                certificates = Some(field.value());
            } else if is_context(field, 1, true) {
                // CRLs are not needed for issuer extraction.
            } else if is_universal(field, 17, true) {
                saw_signers = true;
                if !fields.is_empty() {
                    return Err(Error::InvalidCertificate);
                }
            } else {
                return Err(Error::InvalidCertificate);
            }
        }
        if !saw_signers {
            return Err(Error::InvalidCertificate);
        }

        let data = certificates.ok_or(Error::InvalidCertificate)?;
        Ok(Self {
            data,
            reader: Reader::new(data),
            count: 0,
        })
    }

    /// Returns the next embedded certificate DER, or `None`.
    ///
    /// Non-certificate `CertificateChoices` entries are skipped.
    ///
    /// # Errors
    ///
    /// Returns [`Error::LimitExceeded`] past [`MAX_PKCS7_CERTIFICATES`] or
    /// normal `DER` errors for malformed entries.
    #[inline]
    #[must_use = "the result must be handled"]
    pub fn next_certificate(&mut self) -> Result<Option<&'a [u8]>, Error> {
        while !self.reader.is_empty() {
            if self.count >= MAX_PKCS7_CERTIFICATES {
                return Err(Error::LimitExceeded);
            }
            let start = self.reader.position();
            let entry = read_tlv(&mut self.reader)?;
            self.count = self.count.checked_add(1).ok_or(Error::LengthOverflow)?;
            if !entry.tag().is_universal()
                || entry.tag().number() != 16
                || !entry.tag().is_constructed()
            {
                continue;
            }
            let end = start
                .checked_add(entry.total_len())
                .ok_or(Error::LengthOverflow)?;
            return self.data.get(start..end).map(Some).ok_or(Error::Invariant);
        }
        Ok(None)
    }
}

fn is_context(tlv: Tlv<'_>, number: u32, constructed: bool) -> bool {
    tlv.tag().class() == TagClass::ContextSpecific
        && tlv.tag().number() == number
        && tlv.tag().is_constructed() == constructed
}

const fn is_universal(tlv: Tlv<'_>, number: u32, constructed: bool) -> bool {
    tlv.tag().is_universal()
        && tlv.tag().number() == number
        && tlv.tag().is_constructed() == constructed
}

const fn require_sequence(tlv: Tlv<'_>) -> Result<(), Error> {
    if is_universal(tlv, 16, true) {
        Ok(())
    } else {
        Err(Error::InvalidCertificate)
    }
}

const fn require_integer(tlv: Tlv<'_>) -> Result<(), Error> {
    if is_universal(tlv, 2, false) && !tlv.value().is_empty() {
        Ok(())
    } else {
        Err(Error::InvalidCertificate)
    }
}

const fn require_oid(tlv: Tlv<'_>) -> Result<(), Error> {
    if is_universal(tlv, 6, false) && !tlv.value().is_empty() {
        Ok(())
    } else {
        Err(Error::InvalidCertificate)
    }
}

const fn require_universal(tlv: Tlv<'_>, number: u32, constructed: bool) -> Result<(), Error> {
    if is_universal(tlv, number, constructed) {
        Ok(())
    } else {
        Err(Error::InvalidCertificate)
    }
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

    use super::Pkcs7Certificates;

    #[test]
    fn extracts_certificates_from_signed_data() {
        let mut certificates =
            Pkcs7Certificates::parse(include_bytes!("../../../tests/fixtures/aia_bundle.p7b"))
                .expect("bundle");
        let certificate = certificates
            .next_certificate()
            .expect("certificate")
            .expect("one certificate");
        assert_eq!(
            certificate,
            include_bytes!("../../../tests/fixtures/policy_ca.der")
        );
        assert!(certificates.next_certificate().expect("end").is_none());
    }

    #[test]
    fn rejects_malformed_bundles() {
        assert!(Pkcs7Certificates::parse(&[]).is_err());
        assert!(Pkcs7Certificates::parse(b"not a pkcs7").is_err());
        let data = include_bytes!("../../../tests/fixtures/aia_bundle.p7b");
        assert!(Pkcs7Certificates::parse(data.get(..data.len() - 1).expect("prefix")).is_err());
    }
}
