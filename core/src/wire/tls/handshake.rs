//! TLS handshake framing.

use crate::bytes::Reader;
use crate::error::Error;

/// TLS handshake message type.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
#[non_exhaustive]
pub enum HandshakeType {
    /// `hello_request` (0).
    HelloRequest,
    /// `client_hello` (1).
    ClientHello,
    /// `server_hello` (2).
    ServerHello,
    /// `new_session_ticket` (4).
    NewSessionTicket,
    /// `encrypted_extensions` (8).
    EncryptedExtensions,
    /// `certificate` (11).
    Certificate,
    /// `server_key_exchange` (12).
    ServerKeyExchange,
    /// `server_hello_done` (14).
    ServerHelloDone,
    /// `certificate_request` (13).
    CertificateRequest,
    /// `certificate_verify` (15).
    CertificateVerify,
    /// `client_key_exchange` (16).
    ClientKeyExchange,
    /// `certificate_status` (22).
    CertificateStatus,
    /// `finished` (20).
    Finished,
    /// `key_update` (24).
    KeyUpdate,
    /// `message_hash` (254).
    MessageHash,
    /// An unrecognized message type.
    Unknown(u8),
}

impl HandshakeType {
    /// Maps a wire byte to a message type.
    #[inline]
    #[must_use]
    pub const fn from_u8(value: u8) -> Self {
        match value {
            0 => Self::HelloRequest,
            1 => Self::ClientHello,
            2 => Self::ServerHello,
            4 => Self::NewSessionTicket,
            8 => Self::EncryptedExtensions,
            11 => Self::Certificate,
            12 => Self::ServerKeyExchange,
            13 => Self::CertificateRequest,
            14 => Self::ServerHelloDone,
            15 => Self::CertificateVerify,
            16 => Self::ClientKeyExchange,
            20 => Self::Finished,
            22 => Self::CertificateStatus,
            24 => Self::KeyUpdate,
            254 => Self::MessageHash,
            other => Self::Unknown(other),
        }
    }

    /// Returns the wire value.
    #[inline]
    #[must_use]
    pub const fn as_u8(self) -> u8 {
        match self {
            Self::HelloRequest => 0,
            Self::ClientHello => 1,
            Self::ServerHello => 2,
            Self::NewSessionTicket => 4,
            Self::EncryptedExtensions => 8,
            Self::Certificate => 11,
            Self::ServerKeyExchange => 12,
            Self::CertificateRequest => 13,
            Self::ServerHelloDone => 14,
            Self::CertificateVerify => 15,
            Self::ClientKeyExchange => 16,
            Self::Finished => 20,
            Self::CertificateStatus => 22,
            Self::KeyUpdate => 24,
            Self::MessageHash => 254,
            Self::Unknown(value) => value,
        }
    }
}

/// A handshake message body borrowed from a record.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
#[non_exhaustive]
pub struct Handshake<'a> {
    message_type: HandshakeType,
    body: &'a [u8],
}

impl<'a> Handshake<'a> {
    /// Reads one handshake message.
    ///
    /// # Errors
    ///
    /// Returns [`Error::LimitExceeded`] when the body exceeds `max_body`, or
    /// [`Error::Truncated`] for an incomplete header or body.
    #[inline]
    #[must_use = "the result must be handled"]
    pub fn read(reader: &mut Reader<'a>, max_body: usize) -> Result<Self, Error> {
        let message_type = HandshakeType::from_u8(reader.read_u8()?);
        let length =
            usize::try_from(reader.read_u24_be()?).map_err(|_error| Error::LengthOverflow)?;
        if length > max_body {
            return Err(Error::LimitExceeded);
        }
        let body = reader.read_bytes(length)?;

        Ok(Self { message_type, body })
    }

    /// Returns the message type.
    #[inline]
    #[must_use]
    pub const fn message_type(&self) -> HandshakeType {
        self.message_type
    }

    /// Returns the message body.
    #[inline]
    #[must_use]
    pub const fn body(&self) -> &'a [u8] {
        self.body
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

    use super::{Handshake, HandshakeType};
    use crate::bytes::Reader;
    use crate::error::Error;

    #[test]
    fn reads_server_hello_message() {
        let data = [0x02, 0x00, 0x00, 0x03, 0x0a, 0x0b, 0x0c];
        let mut reader = Reader::new(&data);
        let handshake = Handshake::read(&mut reader, 4_096).expect("valid handshake");

        assert_eq!(handshake.message_type(), HandshakeType::ServerHello);
        assert_eq!(handshake.body(), &[0x0a, 0x0b, 0x0c]);
        assert!(reader.is_empty());
    }

    #[test]
    fn preserves_unknown_types() {
        let data = [0x7f, 0x00, 0x00, 0x01, 0xaa];
        let mut reader = Reader::new(&data);
        let handshake = Handshake::read(&mut reader, 4_096).expect("valid handshake");

        assert_eq!(handshake.message_type(), HandshakeType::Unknown(0x7f));
        assert_eq!(handshake.message_type().as_u8(), 0x7f);
    }

    #[test]
    fn rejects_oversized_and_truncated_handshakes() {
        let data = [0x02, 0x00, 0x00, 0x05, 1, 2, 3, 4, 5];
        let mut reader = Reader::new(&data);
        assert_eq!(Handshake::read(&mut reader, 4), Err(Error::LimitExceeded));

        let data = [0x02, 0x00, 0x00, 0x05, 1, 2];
        let mut reader = Reader::new(&data);
        assert_eq!(Handshake::read(&mut reader, 4_096), Err(Error::Truncated));

        let mut reader = Reader::new(&[0x02, 0x00]);
        assert_eq!(Handshake::read(&mut reader, 4_096), Err(Error::Truncated));
    }
}
