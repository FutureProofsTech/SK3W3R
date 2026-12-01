//! TLS 1.2/1.3 `ServerHello` parsing.

use crate::bytes::Reader;
use crate::error::Error;
use crate::limits::MAX_TLS_EXTENSIONS;

use super::handshake::{Handshake, HandshakeType};
use super::version::ProtocolVersion;

const SUPPORTED_VERSIONS: u16 = 43;
const KEY_SHARE: u16 = 51;
const COOKIE: u16 = 44;
const MAX_SESSION_ID: usize = 32;

const HELLO_RETRY_REQUEST_RANDOM: &[u8] = &[
    0xcf, 0x21, 0xad, 0x74, 0xe5, 0x9a, 0x61, 0x11, 0xbe, 0x1d, 0x8c, 0x02, 0x1e, 0x65, 0xb8, 0x91,
    0xc2, 0xa2, 0x11, 0x16, 0x7a, 0xbb, 0x8c, 0x5e, 0x07, 0x9e, 0x09, 0xe2, 0xc8, 0xa8, 0x33, 0x9c,
];

/// Key share selected by a `ServerHello`.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
#[non_exhaustive]
pub struct KeyShare<'a> {
    group: u16,
    key_exchange: &'a [u8],
}

impl<'a> KeyShare<'a> {
    /// Returns the selected named group.
    #[inline]
    #[must_use]
    pub const fn group(&self) -> u16 {
        self.group
    }

    /// Returns the server key exchange bytes; empty in a
    /// `HelloRetryRequest`.
    #[inline]
    #[must_use]
    pub const fn key_exchange(&self) -> &'a [u8] {
        self.key_exchange
    }
}

/// Parsed TLS `ServerHello`.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
#[non_exhaustive]
pub struct ServerHello<'a> {
    legacy_version: ProtocolVersion,
    random: &'a [u8],
    session_id: &'a [u8],
    cipher_suite: u16,
    compression: u8,
    selected_version: ProtocolVersion,
    key_share: Option<KeyShare<'a>>,
    cookie: Option<&'a [u8]>,
    hello_retry_request: bool,
}

impl<'a> ServerHello<'a> {
    /// Parses a `ServerHello` handshake body.
    ///
    /// # Errors
    ///
    /// Returns [`Error::InvalidServerHello`] for structural violations,
    /// [`Error::LimitExceeded`] past the extension cap, and normal `DER`/
    /// reader errors for truncated input.
    #[inline]
    #[must_use = "the result must be handled"]
    pub fn parse(body: &'a [u8]) -> Result<Self, Error> {
        let mut reader = Reader::new(body);
        let legacy_version = ProtocolVersion::from_u16(reader.read_u16_be()?);
        let random = reader.read_bytes(32)?;

        let session_len = usize::from(reader.read_u8()?);
        if session_len > MAX_SESSION_ID {
            return Err(Error::InvalidServerHello);
        }
        let session_id = reader.read_bytes(session_len)?;
        let cipher_suite = reader.read_u16_be()?;
        let compression = reader.read_u8()?;
        if compression != 0 {
            return Err(Error::InvalidServerHello);
        }

        let hello_retry_request = random == HELLO_RETRY_REQUEST_RANDOM;
        let (selected_version, key_share, cookie) = if reader.is_empty() {
            (legacy_version, None, None)
        } else {
            let extensions_len = usize::from(reader.read_u16_be()?);
            let extensions = reader.read_bytes(extensions_len)?;
            if !reader.is_empty() {
                return Err(Error::InvalidServerHello);
            }
            let (selected_version, key_share, cookie) =
                parse_extensions(extensions, hello_retry_request)?;
            (
                selected_version.unwrap_or(legacy_version),
                key_share,
                cookie,
            )
        };

        if hello_retry_request && !selected_version.is_tls_1_3() && !selected_version.is_dtls_1_3()
        {
            return Err(Error::InvalidServerHello);
        }

        Ok(Self {
            legacy_version,
            random,
            session_id,
            cipher_suite,
            compression,
            selected_version,
            key_share,
            cookie,
            hello_retry_request,
        })
    }

    /// Parses a `ServerHello` from a generic handshake message.
    ///
    /// # Errors
    ///
    /// Returns [`Error::InvalidServerHello`] for the wrong message type, plus
    /// the errors from [`ServerHello::parse`].
    #[inline]
    #[must_use = "the result must be handled"]
    pub fn from_handshake(handshake: Handshake<'a>) -> Result<Self, Error> {
        if handshake.message_type() != HandshakeType::ServerHello {
            return Err(Error::InvalidServerHello);
        }

        Self::parse(handshake.body())
    }

    /// Returns the legacy version field.
    #[inline]
    #[must_use]
    pub const fn legacy_version(&self) -> ProtocolVersion {
        self.legacy_version
    }

    /// Returns the 32-byte random field.
    #[inline]
    #[must_use]
    pub const fn random(&self) -> &'a [u8] {
        self.random
    }

    /// Returns the echoed session ID.
    #[inline]
    #[must_use]
    pub const fn session_id(&self) -> &'a [u8] {
        self.session_id
    }

    /// Returns the selected cipher suite.
    #[inline]
    #[must_use]
    pub const fn cipher_suite(&self) -> u16 {
        self.cipher_suite
    }

    /// Returns the legacy compression method.
    #[inline]
    #[must_use]
    pub const fn compression(&self) -> u8 {
        self.compression
    }

    /// Returns the negotiated version, including `supported_versions`.
    #[inline]
    #[must_use]
    pub const fn selected_version(&self) -> ProtocolVersion {
        self.selected_version
    }

    /// Returns the selected key share, if present.
    #[inline]
    #[must_use]
    pub const fn key_share(&self) -> Option<KeyShare<'a>> {
        self.key_share
    }

    /// Returns `true` when this is a TLS 1.3 `HelloRetryRequest`.
    #[inline]
    #[must_use]
    pub const fn is_hello_retry_request(&self) -> bool {
        self.hello_retry_request
    }

    /// Returns the HRR cookie when present.
    #[inline]
    #[must_use]
    pub const fn cookie(&self) -> Option<&'a [u8]> {
        self.cookie
    }
}

type ParsedExtensions<'a> = (
    Option<ProtocolVersion>,
    Option<KeyShare<'a>>,
    Option<&'a [u8]>,
);

fn parse_extensions(data: &[u8], hello_retry_request: bool) -> Result<ParsedExtensions<'_>, Error> {
    let mut reader = Reader::new(data);
    let mut selected_version = None;
    let mut key_share = None;
    let mut cookie = None;
    let mut count = 0_usize;

    while !reader.is_empty() {
        if count >= MAX_TLS_EXTENSIONS {
            return Err(Error::LimitExceeded);
        }

        let extension_type = reader.read_u16_be()?;
        let length = usize::from(reader.read_u16_be()?);
        let extension_data = reader.read_bytes(length)?;

        match extension_type {
            SUPPORTED_VERSIONS => {
                if selected_version.is_some() {
                    return Err(Error::InvalidServerHello);
                }
                selected_version = Some(parse_version(extension_data)?);
            }
            KEY_SHARE => {
                if key_share.is_some() {
                    return Err(Error::InvalidServerHello);
                }
                key_share = Some(parse_key_share(extension_data, hello_retry_request)?);
            }
            COOKIE if hello_retry_request => {
                if cookie.is_some() {
                    return Err(Error::InvalidServerHello);
                }
                let mut cookie_reader = Reader::new(extension_data);
                let length = usize::from(cookie_reader.read_u16_be()?);
                let value = cookie_reader.read_bytes(length)?;
                if length == 0 || !cookie_reader.is_empty() {
                    return Err(Error::InvalidServerHello);
                }
                cookie = Some(value);
            }
            _ => {}
        }

        count = count.checked_add(1).ok_or(Error::LengthOverflow)?;
    }

    Ok((selected_version, key_share, cookie))
}

fn parse_version(data: &[u8]) -> Result<ProtocolVersion, Error> {
    let mut reader = Reader::new(data);
    let version = reader.read_u16_be()?;
    if !reader.is_empty() {
        return Err(Error::InvalidServerHello);
    }

    Ok(ProtocolVersion::from_u16(version))
}

fn parse_key_share(data: &[u8], hello_retry_request: bool) -> Result<KeyShare<'_>, Error> {
    let mut reader = Reader::new(data);
    let group = reader.read_u16_be()?;

    if hello_retry_request {
        if !reader.is_empty() {
            return Err(Error::InvalidServerHello);
        }
        return Ok(KeyShare {
            group,
            key_exchange: &[],
        });
    }

    let length = usize::from(reader.read_u16_be()?);
    if length == 0 {
        return Err(Error::InvalidServerHello);
    }
    let key_exchange = reader.read_bytes(length)?;
    if !reader.is_empty() {
        return Err(Error::InvalidServerHello);
    }

    Ok(KeyShare {
        group,
        key_exchange,
    })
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

    use super::{HELLO_RETRY_REQUEST_RANDOM, KeyShare, ServerHello};
    use crate::error::Error;
    use crate::wire::tls::handshake::Handshake;
    use crate::wire::tls::version::ProtocolVersion;
    use std::vec;
    use std::vec::Vec;

    fn extension(extension_type: u16, data: &[u8]) -> Vec<u8> {
        let mut output = Vec::new();
        output.extend_from_slice(&extension_type.to_be_bytes());
        output.extend_from_slice(
            &u16::try_from(data.len())
                .expect("extension fits u16")
                .to_be_bytes(),
        );
        output.extend_from_slice(data);
        output
    }

    fn wrap_extensions(extensions: &[Vec<u8>]) -> Vec<u8> {
        let mut content = Vec::new();
        for extension in extensions {
            content.extend_from_slice(extension);
        }

        let mut output = Vec::new();
        output.extend_from_slice(
            &u16::try_from(content.len())
                .expect("extensions fit u16")
                .to_be_bytes(),
        );
        output.extend_from_slice(&content);
        output
    }

    fn server_hello(
        legacy_version: u16,
        random: &[u8],
        session_id: &[u8],
        cipher_suite: u16,
        compression: u8,
        extensions: &[u8],
    ) -> Vec<u8> {
        let mut output = Vec::new();
        output.extend_from_slice(&legacy_version.to_be_bytes());
        output.extend_from_slice(random);
        output.push(u8::try_from(session_id.len()).expect("session id fits u8"));
        output.extend_from_slice(session_id);
        output.extend_from_slice(&cipher_suite.to_be_bytes());
        output.push(compression);
        output.extend_from_slice(extensions);
        output
    }

    fn tls13_extensions() -> Vec<u8> {
        let mut key_share = Vec::new();
        key_share.extend_from_slice(&0x001d_u16.to_be_bytes());
        key_share.extend_from_slice(&32_u16.to_be_bytes());
        key_share.extend_from_slice(&[0xaa; 32]);

        wrap_extensions(&[extension(43, &[0x03, 0x04]), extension(51, &key_share)])
    }

    #[test]
    fn parses_tls13_server_hello() {
        let body = server_hello(
            0x0303,
            &[0x11; 32],
            b"session",
            0x1301,
            0,
            &tls13_extensions(),
        );
        let hello = ServerHello::parse(&body).expect("valid server hello");

        assert_eq!(hello.legacy_version(), ProtocolVersion::TLS_1_2);
        assert_eq!(hello.selected_version(), ProtocolVersion::TLS_1_3);
        assert!(!hello.is_hello_retry_request());
        assert_eq!(hello.cipher_suite(), 0x1301);
        assert_eq!(hello.session_id(), b"session");
        assert_eq!(hello.compression(), 0);

        let key_share = hello.key_share().expect("key share");
        assert_eq!(key_share.group(), 0x001d);
        assert_eq!(key_share.key_exchange(), &[0xaa; 32]);
    }

    #[test]
    fn parses_hello_retry_request() {
        let key_share = [0x00, 0x18];
        let extensions = wrap_extensions(&[
            extension(43, &[0x03, 0x04]),
            extension(51, &key_share),
            extension(44, b"\x00\x06cookie"),
        ]);
        let body = server_hello(
            0x0303,
            HELLO_RETRY_REQUEST_RANDOM,
            &[],
            0x1301,
            0,
            &extensions,
        );
        let hello = ServerHello::parse(&body).expect("valid hrr");

        assert!(hello.is_hello_retry_request());
        assert_eq!(hello.selected_version(), ProtocolVersion::TLS_1_3);
        let key_share = hello.key_share().expect("selected group");
        assert_eq!(key_share.group(), 0x0018);
        assert_eq!(key_share.key_exchange().len(), 0);
        assert_eq!(hello.cookie(), Some(b"cookie".as_slice()));
    }

    #[test]
    fn parses_tls12_server_hello_without_extensions() {
        let body = server_hello(0x0303, &[0x22; 32], &[], 0xc02f, 0, &[]);
        let hello = ServerHello::parse(&body).expect("valid server hello");

        assert_eq!(hello.selected_version(), ProtocolVersion::TLS_1_2);
        assert!(hello.key_share().is_none());
        assert!(!hello.is_hello_retry_request());
    }

    #[test]
    fn parses_from_handshake_frame() {
        let body = server_hello(0x0303, &[0x22; 32], &[], 0x1301, 0, &[]);
        let mut frame = vec![2, 0, 0, u8::try_from(body.len()).expect("body fits u8")];
        frame.extend_from_slice(&body);

        let mut reader = crate::bytes::Reader::new(&frame);
        let handshake = Handshake::read(&mut reader, 16_384).expect("handshake");
        let hello = ServerHello::from_handshake(handshake).expect("server hello");

        assert_eq!(hello.cipher_suite(), 0x1301);
    }

    #[test]
    fn rejects_invalid_server_hello_fields() {
        let bad_compression = server_hello(0x0303, &[0x22; 32], &[], 0x1301, 1, &[]);
        assert_eq!(
            ServerHello::parse(&bad_compression),
            Err(Error::InvalidServerHello)
        );

        let long_session = [0_u8; 33];
        let bad_session = server_hello(0x0303, &[0x22; 32], &long_session, 0x1301, 0, &[]);
        assert_eq!(
            ServerHello::parse(&bad_session),
            Err(Error::InvalidServerHello)
        );

        let duplicate =
            wrap_extensions(&[extension(43, &[0x03, 0x04]), extension(43, &[0x03, 0x04])]);
        let body = server_hello(0x0303, &[0x22; 32], &[], 0x1301, 0, &duplicate);
        assert_eq!(ServerHello::parse(&body), Err(Error::InvalidServerHello));
    }

    #[test]
    fn rejects_malformed_key_share() {
        let mut key_share = Vec::new();
        key_share.extend_from_slice(&0x001d_u16.to_be_bytes());
        key_share.extend_from_slice(&33_u16.to_be_bytes());
        key_share.extend_from_slice(&[0xaa; 32]);
        let extensions =
            wrap_extensions(&[extension(43, &[0x03, 0x04]), extension(51, &key_share)]);
        let body = server_hello(0x0303, &[0x22; 32], &[], 0x1301, 0, &extensions);

        assert_eq!(ServerHello::parse(&body), Err(Error::Truncated));
    }

    #[test]
    fn rejects_hrr_with_classical_version() {
        let extensions =
            wrap_extensions(&[extension(43, &[0x03, 0x03]), extension(51, &[0x00, 0x1d])]);
        let body = server_hello(
            0x0303,
            HELLO_RETRY_REQUEST_RANDOM,
            &[],
            0x1301,
            0,
            &extensions,
        );

        assert_eq!(ServerHello::parse(&body), Err(Error::InvalidServerHello));
    }

    #[test]
    fn rejects_trailing_extension_bytes() {
        let mut extensions = wrap_extensions(&[extension(43, &[0x03, 0x04])]);
        extensions.push(0x00);
        let body = server_hello(0x0303, &[0x22; 32], &[], 0x1301, 0, &extensions);

        assert_eq!(ServerHello::parse(&body), Err(Error::InvalidServerHello));
    }

    #[test]
    fn key_share_helpers_are_stable() {
        let share = KeyShare {
            group: 29,
            key_exchange: &[1, 2, 3],
        };

        assert_eq!(share.group(), 29);
        assert_eq!(share.key_exchange(), &[1, 2, 3]);
    }
}
