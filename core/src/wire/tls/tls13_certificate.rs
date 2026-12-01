//! TLS 1.3 `Certificate` handshake message.

use crate::bytes::Reader;
use crate::error::Error;
use crate::limits::{MAX_CERTIFICATE_CHAIN_BYTES, MAX_CERTIFICATES};

/// One TLS 1.3 certificate entry: DER certificate and its extensions.
pub type CertificateEntry<'a> = (&'a [u8], &'a [u8]);

/// Parsed TLS 1.3 `Certificate` message body.
///
/// The TLS 1.3 layout wraps each certificate together with an extension block:
/// `certificate_request_context`, `certificate_list`, and per-entry extensions.
#[derive(Debug, Clone)]
#[non_exhaustive]
pub struct Tls13CertificateMessage<'a> {
    context: &'a [u8],
    entries: Reader<'a>,
    count: usize,
}

impl<'a> Tls13CertificateMessage<'a> {
    /// Parses a TLS 1.3 `Certificate` body.
    ///
    /// # Errors
    ///
    /// Returns [`Error::Truncated`] for incomplete headers,
    /// [`Error::LimitExceeded`] past the chain cap, or
    /// [`Error::InvalidCertificateChain`] for inconsistent framing.
    #[inline]
    #[must_use = "the result must be handled"]
    pub fn parse(body: &'a [u8]) -> Result<Self, Error> {
        let mut reader = Reader::new(body);
        let context_length = usize::from(reader.read_u8()?);
        let context = reader.read_bytes(context_length)?;
        let list_length =
            usize::try_from(reader.read_u24_be()?).map_err(|_error| Error::LengthOverflow)?;
        if list_length > MAX_CERTIFICATE_CHAIN_BYTES {
            return Err(Error::LimitExceeded);
        }
        let list = reader.read_bytes(list_length)?;
        if !reader.is_empty() {
            return Err(Error::InvalidCertificateChain);
        }

        Ok(Self {
            context,
            entries: Reader::new(list),
            count: 0,
        })
    }

    /// Returns the certificate request context.
    #[inline]
    #[must_use]
    pub const fn context(&self) -> &'a [u8] {
        self.context
    }

    /// Returns the next certificate DER blob, or `None` when exhausted.
    ///
    /// # Errors
    ///
    /// Returns [`Error::LimitExceeded`] past [`MAX_CERTIFICATES`],
    /// [`Error::InvalidCertificateChain`] for a zero-length certificate, or
    /// normal reader errors for truncated entries.
    #[inline]
    #[must_use = "the result must be handled"]
    pub fn next_certificate(&mut self) -> Result<Option<&'a [u8]>, Error> {
        Ok(self
            .next_entry()?
            .map(|(certificate, _extensions)| certificate))
    }

    /// Returns the next certificate and its entry extensions.
    ///
    /// # Errors
    ///
    /// Returns the same errors as [`Self::next_certificate`].
    #[inline]
    #[must_use = "the result must be handled"]
    pub fn next_entry(&mut self) -> Result<Option<CertificateEntry<'a>>, Error> {
        if self.entries.is_empty() {
            return Ok(None);
        }
        if self.count >= MAX_CERTIFICATES {
            return Err(Error::LimitExceeded);
        }

        let length =
            usize::try_from(self.entries.read_u24_be()?).map_err(|_error| Error::LengthOverflow)?;
        if length == 0 {
            return Err(Error::InvalidCertificateChain);
        }
        let certificate = self.entries.read_bytes(length)?;
        let extension_length = usize::from(self.entries.read_u16_be()?);
        let extensions = self.entries.read_bytes(extension_length)?;
        self.count = self.count.checked_add(1).ok_or(Error::LengthOverflow)?;

        Ok(Some((certificate, extensions)))
    }

    /// Returns the number of certificates yielded so far.
    #[inline]
    #[must_use]
    pub const fn count(&self) -> usize {
        self.count
    }

    /// Returns `true` when no certificate entries remain.
    #[inline]
    #[must_use]
    pub const fn is_empty(&self) -> bool {
        self.entries.is_empty()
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

    use super::Tls13CertificateMessage;
    use crate::error::Error;

    #[test]
    fn parses_one_entry_with_extensions() {
        let body = [
            0x00, // empty context
            0x00, 0x00, 0x09, // list length
            0x00, 0x00, 0x02, 0x30, 0x00, // certificate
            0x00, 0x02, 0xaa, 0xbb, // extensions
        ];
        let mut message = Tls13CertificateMessage::parse(&body).expect("parse");
        assert_eq!(message.context(), &[]);
        assert_eq!(message.next_certificate(), Ok(Some(&[0x30, 0x00][..])));
        assert_eq!(message.next_certificate(), Ok(None));
        assert_eq!(message.count(), 1);
        assert!(message.is_empty());
    }

    #[test]
    fn parses_non_empty_context_and_multiple_entries() {
        let body = [
            0x02, 0x11, 0x22, 0x00, 0x00, 0x0c, 0x00, 0x00, 0x01, 0x30, 0x00, 0x00, 0x00, 0x00,
            0x01, 0x31, 0x00, 0x00,
        ];
        let mut message = Tls13CertificateMessage::parse(&body).expect("parse");
        assert_eq!(message.context(), &[0x11, 0x22]);
        assert_eq!(message.next_certificate(), Ok(Some(&[0x30][..])));
        assert_eq!(message.next_certificate(), Ok(Some(&[0x31][..])));
        assert_eq!(message.next_certificate(), Ok(None));
    }

    #[test]
    fn rejects_bad_framing() {
        assert!(matches!(
            Tls13CertificateMessage::parse(&[0x00, 0x00, 0x00, 0x00, 0x01]),
            Err(Error::InvalidCertificateChain)
        ));
        let zero_cert = [0x00, 0x00, 0x00, 0x05, 0x00, 0x00, 0x00, 0x00, 0x00];
        let mut message = Tls13CertificateMessage::parse(&zero_cert).expect("frame");
        assert_eq!(
            message.next_certificate(),
            Err(Error::InvalidCertificateChain)
        );
    }

    #[test]
    fn rejects_truncated_entries() {
        let body = [0x00, 0x00, 0x00, 0x03, 0x00, 0x00, 0x02];
        let mut message = Tls13CertificateMessage::parse(&body).expect("frame");
        assert_eq!(message.next_certificate(), Err(Error::Truncated));
    }
}
