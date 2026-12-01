//! Central resource caps.
//!
//! Every parser, state machine, and decoder uses these constants. Caps are
//! intentionally conservative and must be replaced with a single source of
//! truth rather than scattered magic numbers.

/// Maximum ASN.1/DER nesting depth.
pub const MAX_ASN1_DEPTH: usize = 16;

/// Maximum bytes consumed from one handshake attempt.
pub const MAX_HANDSHAKE_BYTES: usize = 65_536;

/// Maximum bytes in one certificate chain.
pub const MAX_CERTIFICATE_CHAIN_BYTES: usize = 65_536;

/// Maximum number of name-constraint subtrees retained from one extension.
pub const MAX_NAME_CONSTRAINTS: usize = 64;

/// Maximum number of certificate policies retained from one extension.
pub const MAX_CERTIFICATE_POLICIES: usize = 32;

/// Maximum number of certificate-policy mappings retained.
pub const MAX_POLICY_MAPPINGS: usize = 32;

/// Maximum number of certificate-policy qualifiers retained.
pub const MAX_POLICY_QUALIFIERS: usize = 64;

/// Maximum number of AIA access descriptions retained.
pub const MAX_AIA_ENTRIES: usize = 16;

/// Maximum number of CRL distribution points retained.
pub const MAX_CRL_DISTRIBUTION_POINTS: usize = 16;

/// Maximum number of CRL extensions retained.
pub const MAX_CRL_EXTENSIONS: usize = 64;

/// Maximum number of SCTs retained from one certificate.
pub const MAX_SCTS: usize = 16;

/// Maximum number of certificates retained from one chain.
pub const MAX_CERTIFICATES: usize = 64;

/// Maximum number of extensions parsed from one certificate.
pub const MAX_CERTIFICATE_EXTENSIONS: usize = 256;

/// Maximum protocol state-machine transitions per target.
pub const MAX_PROTOCOL_STEPS: usize = 4_096;

/// Maximum bytes extracted for one human-readable certificate field.
pub const MAX_FIELD_BYTES: usize = 4_096;

/// Maximum attributes retained from one X.509 Name.
pub const MAX_NAME_ATTRIBUTES: usize = 16;

/// Maximum octets in an X.509 serial number.
pub const MAX_CERTIFICATE_SERIAL_BYTES: usize = 20;

/// Maximum subject alternative names retained from one SAN extension.
pub const MAX_SUBJECT_ALT_NAMES: usize = 256;

/// Maximum plaintext payload in one TLS record.
pub const MAX_TLS_RECORD_PAYLOAD: usize = 16_384;

/// Maximum extension TLVs parsed from one handshake message.
pub const MAX_TLS_EXTENSIONS: usize = 64;

/// Maximum octets in a high-tag-number DER identifier.
pub const MAX_DER_TAG_OCTETS: usize = 5;

/// Maximum octets in a DER long-form length.
pub const MAX_DER_LENGTH_OCTETS: usize = 8;
