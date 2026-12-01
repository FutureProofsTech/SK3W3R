//! TLS protocol versions.
//!
//! The wrapper stores the raw 16-bit wire value and provides named constants.
//! Unknown or future values are preserved rather than rejected by the parser.

/// A TLS protocol version.
#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord)]
#[non_exhaustive]
pub struct ProtocolVersion(u16);

impl ProtocolVersion {
    /// SSL 3.0 (`0x0300`), legacy detection only.
    pub const SSL_3_0: Self = Self(0x0300);
    /// TLS 1.0 (`0x0301`).
    pub const TLS_1_0: Self = Self(0x0301);
    /// TLS 1.1 (`0x0302`).
    pub const TLS_1_1: Self = Self(0x0302);
    /// TLS 1.2 (`0x0303`).
    pub const TLS_1_2: Self = Self(0x0303);
    /// TLS 1.3 (`0x0304`).
    pub const TLS_1_3: Self = Self(0x0304);
    /// DTLS 1.3 (`0xfefc`).
    pub const DTLS_1_3: Self = Self(0xfefc);

    /// Creates a version from a raw wire value.
    #[inline]
    #[must_use]
    pub const fn from_u16(value: u16) -> Self {
        Self(value)
    }

    /// Returns the raw wire value.
    #[inline]
    #[must_use]
    pub const fn as_u16(self) -> u16 {
        self.0
    }

    /// Returns `true` for TLS 1.3.
    #[inline]
    #[must_use]
    pub const fn is_tls_1_3(self) -> bool {
        self.0 == Self::TLS_1_3.0
    }

    /// Returns `true` for TLS 1.2.
    #[inline]
    #[must_use]
    pub const fn is_tls_1_2(self) -> bool {
        self.0 == Self::TLS_1_2.0
    }

    /// Returns `true` for DTLS 1.3.
    #[inline]
    #[must_use]
    pub const fn is_dtls_1_3(self) -> bool {
        self.0 == Self::DTLS_1_3.0
    }
}

#[cfg(test)]
mod tests {
    #![allow(
        clippy::arithmetic_side_effects,
        clippy::float_arithmetic,
        clippy::panic
    )]

    use super::ProtocolVersion;

    #[test]
    fn preserves_wire_values() {
        assert_eq!(ProtocolVersion::TLS_1_2.as_u16(), 0x0303);
        assert_eq!(ProtocolVersion::TLS_1_3.as_u16(), 0x0304);
        assert!(ProtocolVersion::from_u16(0x0304).is_tls_1_3());
        assert!(ProtocolVersion::from_u16(0x0303).is_tls_1_2());
        assert!(!ProtocolVersion::from_u16(0x7f17).is_tls_1_3());
    }
}
