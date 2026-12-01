//! TLS 1.2 `ServerKeyExchange` parsing for ECDHE and DHE suites.

use crate::bytes::Reader;
use crate::error::Error;

/// Parsed key-exchange parameters from a TLS 1.2 `ServerKeyExchange`.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
#[non_exhaustive]
pub enum KeyExchangeParams<'a> {
    /// Finite-field Diffie-Hellman parameters.
    Dhe {
        /// Prime modulus.
        prime: &'a [u8],
        /// Generator.
        generator: &'a [u8],
        /// Server public value.
        public: &'a [u8],
    },
    /// Ephemeral elliptic-curve parameters.
    Ecdhe {
        /// Named-curve identifier.
        group: u16,
        /// Uncompressed EC point.
        point: &'a [u8],
    },
}

/// Parsed TLS 1.2 `ServerKeyExchange` message body.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
#[non_exhaustive]
pub struct ServerKeyExchange<'a> {
    params: KeyExchangeParams<'a>,
    params_der: &'a [u8],
    signature_algorithm: u16,
    signature: &'a [u8],
}

impl<'a> ServerKeyExchange<'a> {
    /// Parses one complete `ServerKeyExchange` body for `cipher_suite`.
    ///
    /// # Errors
    ///
    /// Returns [`Error::InvalidHandshake`] for unsupported suites, malformed
    /// vectors, or trailing bytes, and reader errors for truncated input.
    #[inline]
    #[must_use = "the result must be handled"]
    pub fn parse(body: &'a [u8], cipher_suite: u16) -> Result<Self, Error> {
        let mut reader = Reader::new(body);
        let params = if is_dhe_suite(cipher_suite) {
            let prime = read_vector_u16(&mut reader)?;
            let generator = read_vector_u16(&mut reader)?;
            let public = read_vector_u16(&mut reader)?;
            KeyExchangeParams::Dhe {
                prime,
                generator,
                public,
            }
        } else if is_ecdhe_suite(cipher_suite) {
            let curve_type = reader.read_u8()?;
            if curve_type != 3 {
                return Err(Error::InvalidHandshake);
            }
            let group = reader.read_u16_be()?;
            let point = read_vector_u8(&mut reader)?;
            KeyExchangeParams::Ecdhe { group, point }
        } else {
            return Err(Error::InvalidHandshake);
        };
        let params_der = body.get(..reader.position()).ok_or(Error::Invariant)?;
        let signature_algorithm = reader.read_u16_be()?;
        let signature = read_vector_u16(&mut reader)?;
        if !reader.is_empty() {
            return Err(Error::InvalidHandshake);
        }
        Ok(Self {
            params,
            params_der,
            signature_algorithm,
            signature,
        })
    }

    /// Returns the parsed key-exchange parameters.
    #[inline]
    #[must_use]
    pub const fn params(&self) -> KeyExchangeParams<'a> {
        self.params
    }

    /// Returns the raw parameter bytes covered by the signature.
    #[inline]
    #[must_use]
    pub const fn params_der(&self) -> &'a [u8] {
        self.params_der
    }

    /// Returns the TLS `SignatureAndHashAlgorithm` identifier.
    #[inline]
    #[must_use]
    pub const fn signature_algorithm(&self) -> u16 {
        self.signature_algorithm
    }

    /// Returns the signature bytes.
    #[inline]
    #[must_use]
    pub const fn signature(&self) -> &'a [u8] {
        self.signature
    }

    /// Returns the finite-field prime size in bits, when DHE.
    #[inline]
    #[must_use]
    pub fn dh_prime_bits(&self) -> Option<usize> {
        match self.params {
            KeyExchangeParams::Dhe { prime, .. } => Some(bit_length(prime)),
            KeyExchangeParams::Ecdhe { .. } => None,
        }
    }

    /// Returns the named curve, when ECDHE.
    #[inline]
    #[must_use]
    pub const fn ecdhe_group(&self) -> Option<u16> {
        match self.params {
            KeyExchangeParams::Dhe { .. } => None,
            KeyExchangeParams::Ecdhe { group, .. } => Some(group),
        }
    }
}

fn read_vector_u16<'a>(reader: &mut Reader<'a>) -> Result<&'a [u8], Error> {
    let length = usize::from(reader.read_u16_be()?);
    if length == 0 {
        return Err(Error::InvalidHandshake);
    }
    reader.read_bytes(length)
}

fn read_vector_u8<'a>(reader: &mut Reader<'a>) -> Result<&'a [u8], Error> {
    let length = usize::from(reader.read_u8()?);
    if length == 0 {
        return Err(Error::InvalidHandshake);
    }
    reader.read_bytes(length)
}

fn bit_length(value: &[u8]) -> usize {
    let mut start = 0_usize;
    while start.saturating_add(1) < value.len() && value.get(start) == Some(&0) {
        start = start.saturating_add(1);
    }
    let Some(first) = value.get(start).copied() else {
        return 0;
    };
    let significant = 8_usize.saturating_sub(usize::try_from(first.leading_zeros()).unwrap_or(8));
    value
        .len()
        .saturating_sub(start)
        .saturating_sub(1)
        .saturating_mul(8)
        .saturating_add(significant)
}

const fn is_dhe_suite(cipher_suite: u16) -> bool {
    matches!(
        cipher_suite,
        0x009e | 0x009f | 0x00a2 | 0x00a3 | 0x0067 | 0x006b | 0xccaa
    )
}

const fn is_ecdhe_suite(cipher_suite: u16) -> bool {
    matches!(
        cipher_suite,
        0xc02f
            | 0xc030
            | 0xc02b
            | 0xc02c
            | 0xcca8
            | 0xcca9
            | 0xc027
            | 0xc023
            | 0xc028
            | 0xc024
            | 0xc013
            | 0xc009
            | 0xc014
            | 0xc00a
    )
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

    use super::{KeyExchangeParams, ServerKeyExchange};
    use crate::error::Error;
    use std::vec;
    use std::vec::Vec;

    fn vector_u16(value: &[u8]) -> Vec<u8> {
        let mut output = Vec::new();
        output.extend_from_slice(&u16::try_from(value.len()).expect("length").to_be_bytes());
        output.extend_from_slice(value);
        output
    }

    #[test]
    fn parses_dhe_parameters() {
        let prime = [0xff_u8; 256];
        let mut body = Vec::new();
        body.extend_from_slice(&vector_u16(&prime));
        body.extend_from_slice(&vector_u16(&[2]));
        body.extend_from_slice(&vector_u16(&[0xab; 256]));
        let params_len = body.len();
        body.extend_from_slice(&[0x04, 0x01]);
        body.extend_from_slice(&vector_u16(&[0xaa, 0xbb]));
        let exchange = ServerKeyExchange::parse(&body, 0x009e).expect("ske");
        assert_eq!(exchange.dh_prime_bits(), Some(2048));
        assert_eq!(exchange.ecdhe_group(), None);
        assert_eq!(exchange.signature_algorithm(), 0x0401);
        assert_eq!(exchange.params_der().len(), params_len);
        assert_eq!(exchange.signature(), &[0xaa, 0xbb]);
        assert!(matches!(
            exchange.params(),
            KeyExchangeParams::Dhe { generator: [2], .. }
        ));
    }

    #[test]
    fn parses_ecdhe_parameters() {
        let mut point = vec![0x04_u8];
        point.extend_from_slice(&[0x11; 64]);
        let mut body = vec![3, 0x00, 0x17, 65];
        body.extend_from_slice(&point);
        body.extend_from_slice(&[0x04, 0x03]);
        body.extend_from_slice(&vector_u16(&[0xcc, 0xdd]));
        let exchange = ServerKeyExchange::parse(&body, 0xc02f).expect("ske");
        assert_eq!(exchange.dh_prime_bits(), None);
        assert_eq!(exchange.ecdhe_group(), Some(0x0017));
        assert!(matches!(
            exchange.params(),
            KeyExchangeParams::Ecdhe { point: value, .. } if value == point
        ));
    }

    #[test]
    fn rejects_malformed_exchanges() {
        assert!(matches!(
            ServerKeyExchange::parse(&[], 0x009e),
            Err(Error::Truncated)
        ));
        assert!(ServerKeyExchange::parse(&[0, 0, 0, 0], 0x009e).is_err());
        assert!(ServerKeyExchange::parse(&[2, 0, 0, 0], 0xc02f).is_err());
        let mut body = Vec::new();
        body.extend_from_slice(&vector_u16(&[0xff; 128]));
        body.extend_from_slice(&vector_u16(&[2]));
        body.extend_from_slice(&vector_u16(&[0xab; 128]));
        body.extend_from_slice(&[0x04, 0x01, 0, 0]);
        assert!(ServerKeyExchange::parse(&body, 0x009e).is_err());
        assert!(ServerKeyExchange::parse(&body, 0x002f).is_err());
    }
}
