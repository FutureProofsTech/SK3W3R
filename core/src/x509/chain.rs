//! Bounded framing for TLS certificate chains.

use crate::bytes::Reader;
use crate::error::Error;
use crate::limits::MAX_CERTIFICATES;

/// Iterator over the certificates in a TLS 1.2 `Certificate` message.
///
/// The input is the handshake message body: a three-byte total length followed
/// by three-byte-length-prefixed certificate blobs. Each certificate is
/// returned as a borrowed `DER` slice.
#[derive(Debug, Clone)]
#[non_exhaustive]
pub struct CertificateChain<'a> {
    reader: Reader<'a>,
    count: usize,
}

impl<'a> CertificateChain<'a> {
    /// Parses the chain header.
    ///
    /// # Errors
    ///
    /// Returns [`Error::Truncated`] for incomplete headers, or
    /// [`Error::InvalidCertificateChain`] when the declared list length does
    /// not exactly cover the input.
    #[inline]
    #[must_use = "the result must be handled"]
    pub fn parse(data: &'a [u8]) -> Result<Self, Error> {
        let mut reader = Reader::new(data);
        let list_length =
            usize::try_from(reader.read_u24_be()?).map_err(|_error| Error::LengthOverflow)?;
        let list = reader.read_bytes(list_length)?;
        if !reader.is_empty() {
            return Err(Error::InvalidCertificateChain);
        }

        Ok(Self {
            reader: Reader::new(list),
            count: 0,
        })
    }

    /// Returns the next certificate, or `None` when the chain is exhausted.
    ///
    /// # Errors
    ///
    /// Returns [`Error::LimitExceeded`] past [`MAX_CERTIFICATES`],
    /// [`Error::InvalidCertificateChain`] for a zero-length certificate, and
    /// the normal `DER`/reader errors for truncation or overflow.
    #[inline]
    #[must_use = "the result must be handled"]
    pub fn next_certificate(&mut self) -> Result<Option<&'a [u8]>, Error> {
        if self.reader.is_empty() {
            return Ok(None);
        }
        if self.count >= MAX_CERTIFICATES {
            return Err(Error::LimitExceeded);
        }

        let length =
            usize::try_from(self.reader.read_u24_be()?).map_err(|_error| Error::LengthOverflow)?;
        if length == 0 {
            return Err(Error::InvalidCertificateChain);
        }

        let certificate = self.reader.read_bytes(length)?;
        self.count = self.count.checked_add(1).ok_or(Error::LengthOverflow)?;

        Ok(Some(certificate))
    }

    /// Returns the number of certificates yielded so far.
    #[inline]
    #[must_use]
    pub const fn count(&self) -> usize {
        self.count
    }

    /// Returns `true` when no more certificate bytes remain.
    #[inline]
    #[must_use]
    pub const fn is_empty(&self) -> bool {
        self.reader.is_empty()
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

    use super::CertificateChain;
    use crate::error::Error;

    #[test]
    fn yields_one_certificate() {
        let data = [0x00, 0x00, 0x05, 0x00, 0x00, 0x02, 0x30, 0x00];
        let mut chain = CertificateChain::parse(&data).expect("valid chain");

        assert_eq!(chain.next_certificate(), Ok(Some(&[0x30, 0x00][..])));
        assert_eq!(chain.next_certificate(), Ok(None));
        assert_eq!(chain.count(), 1);
        assert!(chain.is_empty());
    }

    #[test]
    fn yields_multiple_certificates() {
        let data = [
            0x00, 0x00, 0x0a, 0x00, 0x00, 0x02, 0x30, 0x00, 0x00, 0x00, 0x02, 0x31, 0x00,
        ];
        let mut chain = CertificateChain::parse(&data).expect("valid chain");

        assert_eq!(chain.next_certificate(), Ok(Some(&[0x30, 0x00][..])));
        assert_eq!(chain.next_certificate(), Ok(Some(&[0x31, 0x00][..])));
        assert_eq!(chain.next_certificate(), Ok(None));
        assert_eq!(chain.count(), 2);
    }

    #[test]
    fn accepts_empty_chain() {
        let mut chain = CertificateChain::parse(&[0x00, 0x00, 0x00]).expect("empty chain");

        assert!(chain.is_empty());
        assert_eq!(chain.next_certificate(), Ok(None));
        assert_eq!(chain.count(), 0);
    }

    #[test]
    fn rejects_trailing_and_zero_length_frames() {
        let trailing = [0x00, 0x00, 0x00, 0x00];
        assert_eq!(
            CertificateChain::parse(&trailing).map(|_chain| ()),
            Err(Error::InvalidCertificateChain)
        );

        let zero_length = [0x00, 0x00, 0x03, 0x00, 0x00, 0x00];
        let mut chain = CertificateChain::parse(&zero_length).expect("frame header");
        assert_eq!(
            chain.next_certificate(),
            Err(Error::InvalidCertificateChain)
        );
    }

    #[test]
    fn rejects_truncated_frames() {
        assert_eq!(
            CertificateChain::parse(&[0x00, 0x00, 0x05, 0x00]).map(|_chain| ()),
            Err(Error::Truncated)
        );

        let data = [0x00, 0x00, 0x04, 0x00, 0x00, 0x03, 0x30];
        let mut chain = CertificateChain::parse(&data).expect("frame header");
        assert_eq!(chain.next_certificate(), Err(Error::Truncated));
    }
}
