//! TLS 1.2 `CertificateStatus` parsing.

use crate::bytes::Reader;
use crate::error::Error;

const STATUS_TYPE_OCSP: u8 = 1;

/// Parsed TLS 1.2 `CertificateStatus` message body.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
#[non_exhaustive]
pub struct CertificateStatus<'a> {
    status_type: u8,
    response: &'a [u8],
}

impl<'a> CertificateStatus<'a> {
    /// Parses one complete `CertificateStatus` body.
    ///
    /// # Errors
    ///
    /// Returns [`Error::InvalidHandshake`] for malformed lengths or trailing
    /// bytes and the normal reader errors for truncated input.
    #[inline]
    #[must_use = "the result must be handled"]
    pub fn parse(body: &'a [u8]) -> Result<Self, Error> {
        let mut reader = Reader::new(body);
        let status_type = reader.read_u8()?;
        let length =
            usize::try_from(reader.read_u24_be()?).map_err(|_error| Error::LengthOverflow)?;
        let response = reader.read_bytes(length)?;
        if !reader.is_empty() || response.is_empty() {
            return Err(Error::InvalidHandshake);
        }
        Ok(Self {
            status_type,
            response,
        })
    }

    /// Returns the status type (`1` for OCSP).
    #[inline]
    #[must_use]
    pub const fn status_type(&self) -> u8 {
        self.status_type
    }

    /// Returns the OCSP response bytes for the OCSP status type.
    #[inline]
    #[must_use]
    pub const fn ocsp_response(&self) -> Option<&'a [u8]> {
        if self.status_type == STATUS_TYPE_OCSP {
            Some(self.response)
        } else {
            None
        }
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

    use super::CertificateStatus;
    use crate::error::Error;

    #[test]
    fn parses_ocsp_status() {
        let status = CertificateStatus::parse(&[1, 0, 0, 3, 0xaa, 0xbb, 0xcc]).expect("status");
        assert_eq!(status.status_type(), 1);
        assert_eq!(status.ocsp_response(), Some(&[0xaa, 0xbb, 0xcc][..]));

        let other = CertificateStatus::parse(&[2, 0, 0, 1, 0xaa]).expect("status");
        assert_eq!(other.ocsp_response(), None);
    }

    #[test]
    fn rejects_malformed_status() {
        assert!(matches!(
            CertificateStatus::parse(&[]),
            Err(Error::Truncated)
        ));
        assert!(CertificateStatus::parse(&[1, 0, 0, 3, 0xaa]).is_err());
        assert!(CertificateStatus::parse(&[1, 0]).is_err());
        assert!(CertificateStatus::parse(&[1, 0, 0, 3, 0xaa, 0xbb, 0xcc, 0xdd]).is_err());
        assert!(CertificateStatus::parse(&[1, 0, 0, 0]).is_err());
    }
}
