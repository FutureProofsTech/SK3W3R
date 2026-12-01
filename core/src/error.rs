//! Shared error taxonomy for bounded readers and codecs.

use core::fmt;

/// Errors returned while reading or encoding untrusted data.
///
/// The enum is intentionally small and allocation-free. Protocol layers add
/// their own context outside the core.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
#[non_exhaustive]
pub enum Error {
    /// The input ended before the requested bytes were available.
    Truncated,
    /// Offset or length arithmetic overflowed.
    LengthOverflow,
    /// A configured nesting or processing limit was exceeded.
    LimitExceeded,
    /// An internal length invariant was violated.
    Invariant,
    /// Hex input had an odd number of digits.
    OddHexLength,
    /// Hex input contained a non-hex byte.
    InvalidHexDigit,
    /// Base64 input was malformed.
    InvalidBase64,
    /// The caller-provided output buffer was too small.
    OutputTooSmall,
    /// A DER length used the forbidden indefinite form.
    IndefiniteLength,
    /// A DER length was not minimally encoded.
    NonMinimalLength,
    /// A DER tag number was not minimally encoded.
    NonMinimalTag,
    /// A DER identifier octet was invalid.
    InvalidTag,
    /// A constructed element was required but a primitive was supplied.
    ExpectedConstructed,
    /// An X.509 Name or attribute was structurally invalid.
    InvalidName,
    /// A certificate chain frame was structurally invalid.
    InvalidCertificateChain,
    /// An X.509 certificate was structurally invalid.
    InvalidCertificate,
    /// A PKCS#10 certification request was structurally invalid.
    InvalidCsr,
    /// An X.509 extension or subject alternative name was invalid.
    InvalidExtension,
    /// A TLS record was structurally invalid.
    InvalidRecord,
    /// A TLS record exceeded the configured payload cap.
    RecordTooLarge,
    /// A TLS handshake message was structurally invalid.
    InvalidHandshake,
    /// A TLS `ServerHello` was structurally invalid.
    InvalidServerHello,
    /// A `ClientHello` could not be constructed from the supplied inputs.
    InvalidClientHello,
    /// A DNS message or name was structurally invalid.
    InvalidDns,
    /// A packet capture file or record was structurally invalid.
    InvalidCapture,
    /// Cipher input was empty, non-block-sized, or invalid.
    InvalidCipherInput,
    /// The PQC probe requires a key share.
    MissingKeyShare,
    /// AEAD authentication failed.
    AuthenticationFailed,
    /// The selected cipher suite is not implemented.
    UnsupportedCipherSuite,
    /// The key algorithm, size, or encoding is not supported.
    UnsupportedKey,
    /// The application context exceeds the protocol limit.
    InvalidContext,
    /// The requested pre-hash function is not allowed for this parameter set.
    UnsupportedHash,
}

impl fmt::Display for Error {
    #[inline]
    fn fmt(&self, formatter: &mut fmt::Formatter<'_>) -> fmt::Result {
        let message = match self {
            Self::Truncated => "input truncated",
            Self::LengthOverflow => "length overflow",
            Self::LimitExceeded => "limit exceeded",
            Self::Invariant => "internal invariant violated",
            Self::OddHexLength => "odd hex length",
            Self::InvalidHexDigit => "invalid hex digit",
            Self::InvalidBase64 => "invalid base64",
            Self::OutputTooSmall => "output buffer too small",
            Self::IndefiniteLength => "indefinite DER length",
            Self::NonMinimalLength => "non-minimal DER length",
            Self::NonMinimalTag => "non-minimal DER tag",
            Self::InvalidTag => "invalid DER tag",
            Self::ExpectedConstructed => "expected constructed element",
            Self::InvalidName => "invalid X.509 name",
            Self::InvalidCertificateChain => "invalid certificate chain",
            Self::InvalidCertificate => "invalid X.509 certificate",
            Self::InvalidCsr => "invalid certification request",
            Self::InvalidExtension => "invalid X.509 extension",
            Self::InvalidRecord => "invalid TLS record",
            Self::RecordTooLarge => "TLS record too large",
            Self::InvalidHandshake => "invalid TLS handshake",
            Self::InvalidServerHello => "invalid TLS ServerHello",
            Self::InvalidClientHello => "invalid TLS ClientHello inputs",
            Self::InvalidDns => "invalid DNS message",
            Self::InvalidCapture => "invalid packet capture",
            Self::InvalidCipherInput => "invalid cipher input",
            Self::MissingKeyShare => "PQC probe requires a key share",
            Self::AuthenticationFailed => "authentication tag mismatch",
            Self::UnsupportedCipherSuite => "unsupported cipher suite",
            Self::UnsupportedKey => "unsupported key algorithm or size",
            Self::InvalidContext => "invalid application context",
            Self::UnsupportedHash => "unsupported pre-hash function or digest length",
        };

        formatter.write_str(message)
    }
}

impl core::error::Error for Error {}
