//! TLS 1.2 Certificate handshake message.

use crate::error::Error;
use crate::x509::chain::CertificateChain;

/// Parsed TLS 1.2 Certificate message body.
///
/// TLS 1.3 uses a different certificate message encoding and is parsed by a
/// separate layer.
#[derive(Debug, Clone)]
#[non_exhaustive]
pub struct CertificateMessage<'a> {
    chain: CertificateChain<'a>,
}

impl<'a> CertificateMessage<'a> {
    /// Parses a TLS 1.2 Certificate handshake body.
    ///
    /// # Errors
    ///
    /// Returns [`Error::Truncated`] or
    /// [`Error::InvalidCertificateChain`] for malformed chain framing.
    #[inline]
    #[must_use = "the result must be handled"]
    pub fn parse(body: &'a [u8]) -> Result<Self, Error> {
        Ok(Self {
            chain: CertificateChain::parse(body)?,
        })
    }

    /// Returns the next certificate, or `None` when exhausted.
    ///
    /// # Errors
    ///
    /// Returns certificate-chain framing and cap errors.
    #[inline]
    #[must_use = "the result must be handled"]
    pub fn next_certificate(&mut self) -> Result<Option<&'a [u8]>, Error> {
        self.chain.next_certificate()
    }

    /// Returns the number of certificates yielded so far.
    #[inline]
    #[must_use]
    pub const fn count(&self) -> usize {
        self.chain.count()
    }

    /// Returns `true` when no certificate bytes remain.
    #[inline]
    #[must_use]
    pub const fn is_empty(&self) -> bool {
        self.chain.is_empty()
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

    use super::CertificateMessage;
    use crate::error::Error;

    #[test]
    fn parses_certificate_message() {
        let body = [0x00, 0x00, 0x05, 0x00, 0x00, 0x02, 0x30, 0x00];
        let mut message = CertificateMessage::parse(&body).expect("valid message");

        assert_eq!(message.next_certificate(), Ok(Some(&[0x30, 0x00][..])));
        assert_eq!(message.next_certificate(), Ok(None));
        assert_eq!(message.count(), 1);
        assert!(message.is_empty());
    }

    #[test]
    fn accepts_empty_chain_and_rejects_bad_frames() {
        let mut message = CertificateMessage::parse(&[0, 0, 0]).expect("empty chain");
        assert_eq!(message.next_certificate(), Ok(None));

        let mut truncated = CertificateMessage::parse(&[0, 0, 1, 0]).expect("frame header");
        assert_eq!(truncated.next_certificate(), Err(Error::Truncated));

        assert!(matches!(
            CertificateMessage::parse(&[0, 0, 0, 0]),
            Err(Error::InvalidCertificateChain)
        ));
    }
}
