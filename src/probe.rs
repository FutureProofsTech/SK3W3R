//! In-memory TLS probe orchestration.
//!
//! This module wires the wire-format builders and parsers to a blocking
//! `Read + Write` stream. It owns no sockets and no policy; the transport layer
//! supplies a validated, deadline-bounded stream.

use std::io::{self, Read, Write};
use std::str;

use crate::entropy::Entropy;
use crate::mtls::ClientAuth;
use sk3w3r_core::bytes::Reader;
use sk3w3r_core::crypto::ecdsa::{
    ecdh_public_p256, ecdh_public_p384, ecdh_public_p521, ecdh_shared_p256, ecdh_shared_p384,
    ecdh_shared_p521,
};
use sk3w3r_core::crypto::hmac::{hmac_sha256, hmac_sha384};
use sk3w3r_core::crypto::sha256::Sha256;
use sk3w3r_core::crypto::sha512::Sha384;
use sk3w3r_core::crypto::x25519::x25519;
use sk3w3r_core::encoding::encode_hex_into;
use sk3w3r_core::error::Error as CoreError;
use sk3w3r_core::limits::{MAX_FIELD_BYTES, MAX_HANDSHAKE_BYTES, MAX_TLS_RECORD_PAYLOAD};
use sk3w3r_core::wire::tls::certificate::CertificateMessage;
use sk3w3r_core::wire::tls::certificate_request::{
    Tls12CertificateRequest, Tls13CertificateRequest,
};
use sk3w3r_core::wire::tls::certificate_status::CertificateStatus;
use sk3w3r_core::wire::tls::client_auth::{
    write_client_certificate, write_client_certificate_verify,
};
use sk3w3r_core::wire::tls::client_hello::{
    KeyShareInput, Probe, write_client_hello, write_client_hello_hrr, write_tls13_client_hello,
    write_tls13_client_hello_hrr,
};
use sk3w3r_core::wire::tls::handshake::{Handshake, HandshakeType};
use sk3w3r_core::wire::tls::reassembly::HandshakeBuffer;
use sk3w3r_core::wire::tls::record::{ContentType, Record};
use sk3w3r_core::wire::tls::server_hello::ServerHello;
use sk3w3r_core::wire::tls::server_key_exchange::{KeyExchangeParams, ServerKeyExchange};
use sk3w3r_core::wire::tls::tls13::TrafficKeys;
use sk3w3r_core::wire::tls::tls13::{
    CIPHER_AES_128_GCM_SHA256, CIPHER_AES_256_GCM_SHA384, CIPHER_CHACHA20_POLY1305_SHA256,
    HandshakeKeys, decrypt_record, derive_handshake_keys, encrypt_record, verify_finished,
};
use sk3w3r_core::wire::tls::tls13_certificate::Tls13CertificateMessage;
use sk3w3r_core::wire::tls::version::ProtocolVersion;
use sk3w3r_core::x509::cert::{Certificate, SubjectPublicKeyInfo};
use sk3w3r_core::x509::der::DerCursor;
use sk3w3r_core::x509::extensions::{
    AuthorityInfoAccess, BasicConstraints, CertificatePolicies, CrlDistributionPoints,
    ExtendedKeyUsage, Extensions, GeneralNameKind, KeyUsage, NameConstraints, PolicyConstraints,
    PolicyMappings, SctList, SubjectAltName, parse_inhibit_any_policy,
};
use sk3w3r_core::x509::name::Name;
use sk3w3r_core::x509::ocsp::{BasicOcspResponse, OcspCertStatus, OcspResponse};
use sk3w3r_core::x509::oid;

use crate::pki::{
    names_equal, verify_certificate_signature, verify_signed_data, verify_signed_data_with_spki,
    verify_tls13_signature,
};
use crate::pqc::PqcKeys;

const MAX_CLIENT_HELLO_BYTES: usize = 8_192;
const MAX_PROBE_RECORDS: usize = 64;
const MAX_PROBE_HANDSHAKES: usize = 64;
pub(crate) const X25519_BASE_POINT: [u8; 32] = [
    9, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0,
];

/// Ephemeral secrets for TLS 1.3 key shares.
#[derive(Clone, PartialEq, Eq)]
#[non_exhaustive]
pub struct Tls13Secrets {
    /// X25519 secret.
    pub x25519: [u8; 32],
    /// P-256 secret.
    pub p256: [u8; 32],
    /// P-384 secret.
    pub p384: [u8; 48],
    /// P-521 secret.
    pub p521: [u8; 66],
    /// Optional ML-KEM key material for the PQC probe.
    pub pqc: Option<PqcKeys>,
    /// Inner `ClientHello.random` for ECH.
    pub ech_random: [u8; 32],
    /// HPKE ephemeral X25519 secret for ECH.
    pub ech_hpke: [u8; 32],
    /// Outer `ClientHello.random` for an ECH retry.
    pub ech_retry_outer: [u8; 32],
    /// Inner `ClientHello.random` for an ECH retry.
    pub ech_retry_random: [u8; 32],
    /// HPKE ephemeral X25519 secret for an ECH retry.
    pub ech_retry_hpke: [u8; 32],
}

impl std::fmt::Debug for Tls13Secrets {
    #[inline]
    fn fmt(&self, formatter: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        formatter
            .debug_struct("Tls13Secrets")
            .field("x25519", &"<redacted>")
            .field("p256", &"<redacted>")
            .field("p384", &"<redacted>")
            .field("p521", &"<redacted>")
            .field("pqc", &self.pqc)
            .field("ech_random", &"<redacted>")
            .field("ech_hpke", &"<redacted>")
            .field("ech_retry_outer", &"<redacted>")
            .field("ech_retry_random", &"<redacted>")
            .field("ech_retry_hpke", &"<redacted>")
            .finish()
    }
}

impl Tls13Secrets {
    /// Creates a secret set from independent random values.
    #[inline]
    #[must_use]
    pub const fn new(x25519: [u8; 32], p256: [u8; 32], p384: [u8; 48], p521: [u8; 66]) -> Self {
        Self {
            x25519,
            p256,
            p384,
            p521,
            pqc: None,
            ech_random: [0; 32],
            ech_hpke: [0; 32],
            ech_retry_outer: [0; 32],
            ech_retry_random: [0; 32],
            ech_retry_hpke: [0; 32],
        }
    }

    /// Attaches independent ECH inner-random and HPKE secrets.
    #[inline]
    #[must_use]
    pub const fn with_ech_secrets(mut self, ech_random: [u8; 32], ech_hpke: [u8; 32]) -> Self {
        self.ech_random = ech_random;
        self.ech_hpke = ech_hpke;
        self
    }

    /// Attaches independent randoms and HPKE secret for one ECH retry.
    #[inline]
    #[must_use]
    pub const fn with_ech_retry_secrets(
        mut self,
        outer_random: [u8; 32],
        inner_random: [u8; 32],
        hpke_secret: [u8; 32],
    ) -> Self {
        self.ech_retry_outer = outer_random;
        self.ech_retry_random = inner_random;
        self.ech_retry_hpke = hpke_secret;
        self
    }

    /// Attaches per-probe ML-KEM key material.
    #[inline]
    #[must_use]
    pub const fn with_pqc(mut self, pqc: PqcKeys) -> Self {
        self.pqc = Some(pqc);
        self
    }

    /// Returns the attached ML-KEM key material, if any.
    #[inline]
    #[must_use]
    pub const fn pqc(&self) -> Option<&PqcKeys> {
        self.pqc.as_ref()
    }
}

/// Errors raised by the probe pipeline.
#[derive(Debug)]
#[non_exhaustive]
pub enum ProbeError {
    /// A blocking stream operation failed.
    Io(io::Error),
    /// A TLS/ASN.1 parser rejected the input.
    Tls(CoreError),
    /// The peer closed before sending a `ServerHello`.
    NoServerHello,
    /// The probe exceeded its record cap.
    TooManyRecords,
    /// The probe exceeded its handshake cap.
    TooManyHandshakes,
    /// The response exceeded the total byte cap.
    ResponseTooLarge,
    /// The server selected behavior this probe cannot process.
    Unsupported(&'static str),
    /// ECH configuration discovery or construction failed.
    Ech(crate::ech::EchError),
    /// mTLS client credential loading or signing failed.
    Mtls(crate::mtls::MtlsError),
    /// A TLS 1.0/1.1 legacy handshake failed.
    Legacy(crate::net::legacy_tls::LegacyError),
}

impl std::fmt::Display for ProbeError {
    #[inline]
    fn fmt(&self, formatter: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        match self {
            Self::Io(error) => write!(formatter, "I/O error: {error}"),
            Self::Tls(error) => write!(formatter, "TLS error: {error}"),
            Self::NoServerHello => formatter.write_str("no ServerHello received"),
            Self::TooManyRecords => formatter.write_str("too many TLS records"),
            Self::TooManyHandshakes => formatter.write_str("too many handshake messages"),
            Self::ResponseTooLarge => formatter.write_str("TLS response exceeded cap"),
            Self::Unsupported(reason) => write!(formatter, "unsupported TLS behavior: {reason}"),
            Self::Ech(error) => write!(formatter, "{error}"),
            Self::Mtls(error) => write!(formatter, "mTLS error: {error}"),
            Self::Legacy(error) => write!(formatter, "legacy TLS error: {error}"),
        }
    }
}

impl std::error::Error for ProbeError {
    #[inline]
    fn source(&self) -> Option<&(dyn std::error::Error + 'static)> {
        match self {
            Self::Io(error) => Some(error),
            Self::Tls(error) => Some(error),
            Self::Ech(error) => Some(error),
            Self::Mtls(error) => Some(error),
            Self::Legacy(error) => Some(error),
            _ => None,
        }
    }
}

impl From<io::Error> for ProbeError {
    #[inline]
    fn from(error: io::Error) -> Self {
        Self::Io(error)
    }
}

impl From<CoreError> for ProbeError {
    #[inline]
    fn from(error: CoreError) -> Self {
        Self::Tls(error)
    }
}

impl From<crate::ech::EchError> for ProbeError {
    #[inline]
    fn from(error: crate::ech::EchError) -> Self {
        Self::Ech(error)
    }
}

impl From<crate::mtls::MtlsError> for ProbeError {
    #[inline]
    fn from(error: crate::mtls::MtlsError) -> Self {
        Self::Mtls(error)
    }
}

impl From<crate::net::legacy_tls::LegacyError> for ProbeError {
    #[inline]
    fn from(error: crate::net::legacy_tls::LegacyError) -> Self {
        Self::Legacy(error)
    }
}

/// Observed TLS `ServerHello` fields.
#[derive(Debug, Clone, PartialEq, Eq)]
#[non_exhaustive]
pub struct ServerHelloSummary {
    legacy_version: ProtocolVersion,
    selected_version: ProtocolVersion,
    cipher_suite: u16,
    compression: u8,
    hello_retry_request: bool,
    session_id: Vec<u8>,
    random: Vec<u8>,
    key_share_group: Option<u16>,
    key_share_len: usize,
}

impl ServerHelloSummary {
    /// Returns the legacy version field.
    #[inline]
    #[must_use]
    pub const fn legacy_version(&self) -> ProtocolVersion {
        self.legacy_version
    }

    /// Returns the negotiated version.
    #[inline]
    #[must_use]
    pub const fn selected_version(&self) -> ProtocolVersion {
        self.selected_version
    }

    /// Returns the selected cipher suite.
    #[inline]
    #[must_use]
    pub const fn cipher_suite(&self) -> u16 {
        self.cipher_suite
    }

    /// Returns the compression method.
    #[inline]
    #[must_use]
    pub const fn compression(&self) -> u8 {
        self.compression
    }

    /// Returns `true` for a `HelloRetryRequest`.
    #[inline]
    #[must_use]
    pub const fn is_hello_retry_request(&self) -> bool {
        self.hello_retry_request
    }

    /// Returns the echoed session ID.
    #[inline]
    #[must_use]
    pub fn session_id(&self) -> &[u8] {
        &self.session_id
    }

    /// Returns the server random.
    #[inline]
    #[must_use]
    pub fn random(&self) -> &[u8] {
        &self.random
    }

    /// Returns the selected key-share group, if any.
    #[inline]
    #[must_use]
    pub const fn key_share_group(&self) -> Option<u16> {
        self.key_share_group
    }

    /// Returns the key-exchange byte length.
    #[inline]
    #[must_use]
    pub const fn key_share_len(&self) -> usize {
        self.key_share_len
    }
}

impl From<ServerHello<'_>> for ServerHelloSummary {
    #[inline]
    fn from(hello: ServerHello<'_>) -> Self {
        let key_share = hello.key_share();
        Self {
            legacy_version: hello.legacy_version(),
            selected_version: hello.selected_version(),
            cipher_suite: hello.cipher_suite(),
            compression: hello.compression(),
            hello_retry_request: hello.is_hello_retry_request(),
            session_id: hello.session_id().to_vec(),
            random: hello.random().to_vec(),
            key_share_group: key_share.map(|share| share.group()),
            key_share_len: key_share.map_or(0, |share| share.key_exchange().len()),
        }
    }
}

/// One DNS or IP name-constraint entry.
#[derive(Debug, Clone, PartialEq, Eq)]
#[non_exhaustive]
pub struct NameConstraintEntry {
    kind: GeneralNameKind,
    value: Vec<u8>,
}

impl NameConstraintEntry {
    /// Returns the general-name kind.
    #[inline]
    #[must_use]
    pub const fn kind(&self) -> GeneralNameKind {
        self.kind
    }

    /// Returns the raw constraint value.
    #[inline]
    #[must_use]
    pub fn value(&self) -> &[u8] {
        &self.value
    }
}

/// Parsed name constraints retained for risk evaluation.
#[derive(Debug, Clone, PartialEq, Eq)]
#[non_exhaustive]
pub struct NameConstraintsSummary {
    permitted: Vec<NameConstraintEntry>,
    excluded: Vec<NameConstraintEntry>,
}

impl NameConstraintsSummary {
    /// Returns permitted subtrees.
    #[inline]
    #[must_use]
    pub fn permitted(&self) -> &[NameConstraintEntry] {
        &self.permitted
    }

    /// Returns excluded subtrees.
    #[inline]
    #[must_use]
    pub fn excluded(&self) -> &[NameConstraintEntry] {
        &self.excluded
    }
}

/// Parsed certificate-policy information.
#[derive(Debug, Clone, PartialEq, Eq)]
#[non_exhaustive]
pub struct CertificatePoliciesSummary {
    oids: Vec<Vec<u8>>,
    qualifiers: Vec<Vec<PolicyQualifierSummary>>,
    has_any_policy: bool,
}

/// One observed policy qualifier.
#[derive(Debug, Clone, PartialEq, Eq)]
#[non_exhaustive]
pub struct PolicyQualifierSummary {
    oid: Vec<u8>,
    value: Vec<u8>,
}

impl PolicyQualifierSummary {
    /// Returns the qualifier OID.
    #[inline]
    #[must_use]
    pub fn oid(&self) -> &[u8] {
        &self.oid
    }

    /// Returns the qualifier value content.
    #[inline]
    #[must_use]
    pub fn value(&self) -> &[u8] {
        &self.value
    }
}

impl CertificatePoliciesSummary {
    /// Returns policy OIDs.
    #[inline]
    #[must_use]
    pub fn oids(&self) -> &[Vec<u8>] {
        &self.oids
    }

    /// Returns qualifier lists parallel to [`Self::oids`].
    #[inline]
    #[must_use]
    pub fn qualifiers(&self) -> &[Vec<PolicyQualifierSummary>] {
        &self.qualifiers
    }

    /// Returns `true` when `anyPolicy` is present.
    #[inline]
    #[must_use]
    pub const fn has_any_policy(&self) -> bool {
        self.has_any_policy
    }

    /// Returns the number of policies.
    #[inline]
    #[must_use]
    pub fn len(&self) -> usize {
        self.oids.len()
    }

    /// Returns `true` when no policies are present.
    #[inline]
    #[must_use]
    pub fn is_empty(&self) -> bool {
        self.oids.is_empty()
    }
}

/// One observed policy mapping.
#[derive(Debug, Clone, PartialEq, Eq)]
#[non_exhaustive]
pub struct PolicyMappingSummary {
    issuer: Vec<u8>,
    subject: Vec<u8>,
}

impl PolicyMappingSummary {
    /// Returns the issuer domain policy OID.
    #[inline]
    #[must_use]
    pub fn issuer(&self) -> &[u8] {
        &self.issuer
    }

    /// Returns the subject domain policy OID.
    #[inline]
    #[must_use]
    pub fn subject(&self) -> &[u8] {
        &self.subject
    }
}

/// Parsed policy constraints.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
#[non_exhaustive]
pub struct PolicyConstraintsSummary {
    require_explicit_policy: Option<u32>,
    inhibit_policy_mapping: Option<u32>,
}

impl PolicyConstraintsSummary {
    /// Returns `requireExplicitPolicy`.
    #[inline]
    #[must_use]
    pub const fn require_explicit_policy(&self) -> Option<u32> {
        self.require_explicit_policy
    }

    /// Returns `inhibitPolicyMapping`.
    #[inline]
    #[must_use]
    pub const fn inhibit_policy_mapping(&self) -> Option<u32> {
        self.inhibit_policy_mapping
    }
}

/// One embedded signed certificate timestamp.
#[derive(Debug, Clone, PartialEq, Eq)]
#[non_exhaustive]
pub struct SctSummary {
    version: u8,
    log_id: [u8; 32],
    timestamp: u64,
    extensions: Vec<u8>,
    hash_algorithm: u8,
    signature_algorithm: u8,
    signature: Vec<u8>,
}

impl SctSummary {
    /// Returns the SCT version.
    #[inline]
    #[must_use]
    pub const fn version(&self) -> u8 {
        self.version
    }

    /// Returns the log ID.
    #[inline]
    #[must_use]
    pub const fn log_id(&self) -> &[u8; 32] {
        &self.log_id
    }

    /// Returns the millisecond timestamp.
    #[inline]
    #[must_use]
    pub const fn timestamp(&self) -> u64 {
        self.timestamp
    }

    /// Returns the SCT extensions.
    #[inline]
    #[must_use]
    pub fn extensions(&self) -> &[u8] {
        &self.extensions
    }

    /// Returns the signature hash algorithm.
    #[inline]
    #[must_use]
    pub const fn hash_algorithm(&self) -> u8 {
        self.hash_algorithm
    }

    /// Returns the signature algorithm.
    #[inline]
    #[must_use]
    pub const fn signature_algorithm(&self) -> u8 {
        self.signature_algorithm
    }

    /// Returns the signature bytes.
    #[inline]
    #[must_use]
    pub fn signature(&self) -> &[u8] {
        &self.signature
    }
}

/// Parsed stapled OCSP result.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
#[non_exhaustive]
pub enum OcspStatus {
    /// Certificate is good.
    Good,
    /// Certificate is revoked.
    Revoked,
    /// Certificate is unknown to the responder.
    Unknown,
    /// Responder returned an error or an unparseable response.
    Error(u8),
}

/// Summary of a stapled OCSP response.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
#[non_exhaustive]
pub struct OcspSummary {
    status: OcspStatus,
    serial_match: bool,
    signature_valid: Option<bool>,
    next_update_unix: Option<i64>,
}

impl OcspSummary {
    pub(crate) const fn from_parts(
        status: OcspStatus,
        serial_match: bool,
        signature_valid: Option<bool>,
        next_update_unix: Option<i64>,
    ) -> Self {
        Self {
            status,
            serial_match,
            signature_valid,
            next_update_unix,
        }
    }

    /// Returns the certificate status.
    #[inline]
    #[must_use]
    pub const fn status(&self) -> OcspStatus {
        self.status
    }

    /// Returns whether the response serial matches the leaf.
    #[inline]
    #[must_use]
    pub const fn serial_match(&self) -> bool {
        self.serial_match
    }

    /// Returns the signature verification result.
    #[inline]
    #[must_use]
    pub const fn signature_valid(&self) -> Option<bool> {
        self.signature_valid
    }

    /// Returns the next-update time in Unix seconds.
    #[inline]
    #[must_use]
    pub const fn next_update_unix(&self) -> Option<i64> {
        self.next_update_unix
    }
}

/// Observed certificate fields.
#[derive(Debug, Clone, PartialEq, Eq)]
#[non_exhaustive]
pub struct CertificateSummary {
    der: Vec<u8>,
    der_len: usize,
    version: u8,
    serial: Vec<u8>,
    serial_hex: String,
    subject_cn: Option<String>,
    issuer_cn: Option<String>,
    spki_algorithm: Option<&'static str>,
    spki_key_bits: Option<usize>,
    spki_curve: Option<&'static str>,
    rsa_exponent: Option<u32>,
    signature_algorithm: Option<&'static str>,
    signature_valid: Option<bool>,
    san_dns: Vec<String>,
    san_present: bool,
    san_ip: Vec<Vec<u8>>,
    name_constraints: Option<NameConstraintsSummary>,
    name_constraints_unchecked: bool,
    basic_constraints_ca: Option<bool>,
    path_length: Option<u32>,
    key_usage: Option<KeyUsage>,
    extended_key_usage: Option<ExtendedKeyUsage>,
    certificate_policies: Option<CertificatePoliciesSummary>,
    policy_constraints: Option<PolicyConstraintsSummary>,
    inhibit_any_policy: Option<u32>,
    policy_mappings: Vec<PolicyMappingSummary>,
    sct_count: usize,
    sct_log_ids: Vec<[u8; 32]>,
    sct_entries: Vec<SctSummary>,
    ocsp_urls: Vec<String>,
    ca_issuer_urls: Vec<String>,
    crl_urls: Vec<String>,
    delta_crl_urls: Vec<String>,
    self_issued: bool,
    issuer_matches_next: Option<bool>,
    not_before_unix: Option<i64>,
    not_after_unix: Option<i64>,
    not_before_raw: Option<String>,
    not_after_raw: Option<String>,
}

impl CertificateSummary {
    /// Returns the DER encoding.
    #[inline]
    #[must_use]
    pub fn der(&self) -> &[u8] {
        &self.der
    }

    /// Returns the DER length.
    #[inline]
    #[must_use]
    pub const fn der_len(&self) -> usize {
        self.der_len
    }

    /// Returns the X.509 version number.
    #[inline]
    #[must_use]
    pub const fn version(&self) -> u8 {
        self.version
    }

    /// Returns the serial number as lowercase hex.
    #[inline]
    #[must_use]
    pub fn serial_hex(&self) -> &str {
        &self.serial_hex
    }

    /// Returns the serial number bytes.
    #[inline]
    #[must_use]
    pub fn serial(&self) -> &[u8] {
        &self.serial
    }

    /// Returns the subject common name, if present.
    #[inline]
    #[must_use]
    pub fn subject_cn(&self) -> Option<&str> {
        self.subject_cn.as_deref()
    }

    /// Returns the issuer common name, if present.
    #[inline]
    #[must_use]
    pub fn issuer_cn(&self) -> Option<&str> {
        self.issuer_cn.as_deref()
    }

    /// Returns the subject public-key algorithm name.
    #[inline]
    #[must_use]
    pub const fn spki_algorithm(&self) -> Option<&'static str> {
        self.spki_algorithm
    }

    /// Returns the public-key size in bits, when recognized.
    #[inline]
    #[must_use]
    pub const fn spki_key_bits(&self) -> Option<usize> {
        self.spki_key_bits
    }

    /// Returns the named curve, when recognized.
    #[inline]
    #[must_use]
    pub const fn spki_curve(&self) -> Option<&'static str> {
        self.spki_curve
    }

    /// Returns the RSA public exponent, when recognized.
    #[inline]
    #[must_use]
    pub const fn rsa_exponent(&self) -> Option<u32> {
        self.rsa_exponent
    }

    /// Returns the certificate signature algorithm name.
    #[inline]
    #[must_use]
    pub const fn signature_algorithm(&self) -> Option<&'static str> {
        self.signature_algorithm
    }

    /// Returns the RSA signature verification result, when checked.
    #[inline]
    #[must_use]
    pub const fn signature_valid(&self) -> Option<bool> {
        self.signature_valid
    }

    /// Returns DNS subject alternative names.
    #[inline]
    #[must_use]
    pub fn san_dns(&self) -> &[String] {
        &self.san_dns
    }

    /// Returns `true` when a subject alternative name extension is present.
    #[inline]
    #[must_use]
    pub const fn san_present(&self) -> bool {
        self.san_present
    }

    /// Returns IP subject alternative names.
    #[inline]
    #[must_use]
    pub fn san_ip(&self) -> &[Vec<u8>] {
        &self.san_ip
    }

    /// Returns parsed name constraints when present.
    #[inline]
    #[must_use]
    pub const fn name_constraints(&self) -> Option<&NameConstraintsSummary> {
        self.name_constraints.as_ref()
    }

    /// Returns `true` when name constraints could not be fully evaluated.
    #[inline]
    #[must_use]
    pub const fn name_constraints_unchecked(&self) -> bool {
        self.name_constraints_unchecked
    }

    /// Returns the `basicConstraints` `cA` flag when present.
    #[inline]
    #[must_use]
    pub const fn basic_constraints_ca(&self) -> Option<bool> {
        self.basic_constraints_ca
    }

    /// Returns the `basicConstraints` path length when present.
    #[inline]
    #[must_use]
    pub const fn path_length(&self) -> Option<u32> {
        self.path_length
    }

    /// Returns the parsed `keyUsage` extension when present.
    #[inline]
    #[must_use]
    pub const fn key_usage(&self) -> Option<KeyUsage> {
        self.key_usage
    }

    /// Returns the parsed `extKeyUsage` extension when present.
    #[inline]
    #[must_use]
    pub const fn extended_key_usage(&self) -> Option<ExtendedKeyUsage> {
        self.extended_key_usage
    }

    /// Returns parsed certificate policies.
    #[inline]
    #[must_use]
    pub const fn certificate_policies(&self) -> Option<&CertificatePoliciesSummary> {
        self.certificate_policies.as_ref()
    }

    /// Returns parsed policy constraints.
    #[inline]
    #[must_use]
    pub const fn policy_constraints(&self) -> Option<PolicyConstraintsSummary> {
        self.policy_constraints
    }

    /// Returns the `inhibitAnyPolicy` skip count when present.
    #[inline]
    #[must_use]
    pub const fn inhibit_any_policy(&self) -> Option<u32> {
        self.inhibit_any_policy
    }

    /// Returns the number of policy mappings.
    #[inline]
    #[must_use]
    pub fn policy_mappings(&self) -> usize {
        self.policy_mappings.len()
    }

    /// Returns the observed policy mapping pairs.
    #[inline]
    #[must_use]
    pub fn policy_mapping_pairs(&self) -> &[PolicyMappingSummary] {
        &self.policy_mappings
    }

    /// Returns the number of embedded SCTs.
    #[inline]
    #[must_use]
    pub const fn sct_count(&self) -> usize {
        self.sct_count
    }

    /// Returns embedded SCT log IDs.
    #[inline]
    #[must_use]
    pub fn sct_log_ids(&self) -> &[[u8; 32]] {
        &self.sct_log_ids
    }

    /// Returns embedded SCT entries.
    #[inline]
    #[must_use]
    pub fn scts(&self) -> &[SctSummary] {
        &self.sct_entries
    }

    /// Returns OCSP responder URLs.
    #[inline]
    #[must_use]
    pub fn ocsp_urls(&self) -> &[String] {
        &self.ocsp_urls
    }

    /// Returns CA issuer URLs.
    #[inline]
    #[must_use]
    pub fn ca_issuer_urls(&self) -> &[String] {
        &self.ca_issuer_urls
    }

    /// Returns CRL distribution-point URLs.
    #[inline]
    #[must_use]
    pub fn crl_urls(&self) -> &[String] {
        &self.crl_urls
    }

    /// Returns freshest-delta CRL URLs.
    #[inline]
    #[must_use]
    pub fn delta_crl_urls(&self) -> &[String] {
        &self.delta_crl_urls
    }

    /// Returns `true` when the subject and issuer names are identical.
    #[inline]
    #[must_use]
    pub const fn self_issued(&self) -> bool {
        self.self_issued
    }

    /// Returns whether the issuer name matches the next certificate's subject.
    #[inline]
    #[must_use]
    pub const fn issuer_matches_next(&self) -> Option<bool> {
        self.issuer_matches_next
    }

    /// Returns the parsed not-before time in Unix seconds.
    #[inline]
    #[must_use]
    pub const fn not_before_unix(&self) -> Option<i64> {
        self.not_before_unix
    }

    /// Returns the parsed not-after time in Unix seconds.
    #[inline]
    #[must_use]
    pub const fn not_after_unix(&self) -> Option<i64> {
        self.not_after_unix
    }

    /// Returns the raw not-before `ASN.1` time.
    #[inline]
    #[must_use]
    pub fn not_before_raw(&self) -> Option<&str> {
        self.not_before_raw.as_deref()
    }

    /// Returns the raw not-after `ASN.1` time.
    #[inline]
    #[must_use]
    pub fn not_after_raw(&self) -> Option<&str> {
        self.not_after_raw.as_deref()
    }
}

/// Observed TLS alert.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
#[non_exhaustive]
pub struct AlertSummary {
    level: u8,
    description: u8,
}

impl AlertSummary {
    /// Returns the alert level.
    #[inline]
    #[must_use]
    pub const fn level(&self) -> u8 {
        self.level
    }

    /// Returns the alert description.
    #[inline]
    #[must_use]
    pub const fn description(&self) -> u8 {
        self.description
    }
}

/// TLS 1.2 key-exchange parameters observed in `ServerKeyExchange`.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
#[non_exhaustive]
pub enum Tls12KeyExchangeSummary {
    /// Finite-field Diffie-Hellman with the given prime size.
    Dhe {
        /// Prime modulus size in bits.
        prime_bits: usize,
    },
    /// Ephemeral elliptic-curve Diffie-Hellman.
    Ecdhe {
        /// Named-curve identifier.
        group: u16,
    },
}

/// Client-certificate request observed during a handshake.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
#[non_exhaustive]
pub struct ClientAuthSummary {
    context_len: usize,
    signature_schemes: usize,
    authorities: usize,
}

impl ClientAuthSummary {
    /// Returns the TLS 1.3 request context length.
    #[inline]
    #[must_use]
    pub const fn context_len(&self) -> usize {
        self.context_len
    }

    /// Returns the number of acceptable signature schemes.
    #[inline]
    #[must_use]
    pub const fn signature_schemes(&self) -> usize {
        self.signature_schemes
    }

    /// Returns the number of acceptable certificate authorities.
    #[inline]
    #[must_use]
    pub const fn authorities(&self) -> usize {
        self.authorities
    }
}

/// Typed result of one TLS probe.
#[derive(Debug, Clone)]
#[non_exhaustive]
pub struct ProbeOutcome {
    probe: Probe,
    server_hello: Option<ServerHelloSummary>,
    certificates: Vec<CertificateSummary>,
    alert: Option<AlertSummary>,
    records: usize,
    handshakes: usize,
    finished_verified: bool,
    alpn: Option<String>,
    ocsp_response: Option<Vec<u8>>,
    ocsp: Option<OcspSummary>,
    key_exchange: Option<Tls12KeyExchangeSummary>,
    key_exchange_signature_valid: Option<bool>,
    hello_retry: bool,
    client_auth: Option<ClientAuthSummary>,
    client_auth_presented: bool,
    sct_entries: Vec<SctSummary>,
    ech: Option<crate::ech::EchOutcome>,
}

impl ProbeOutcome {
    /// Returns the probe variant.
    #[inline]
    #[must_use]
    pub const fn probe(&self) -> Probe {
        self.probe
    }

    /// Returns whether a `HelloRetryRequest` preceded the final `ServerHello`.
    #[inline]
    #[must_use]
    pub const fn hello_retry(&self) -> bool {
        self.hello_retry
    }

    /// Returns a client-certificate request when one was observed.
    #[inline]
    #[must_use]
    pub const fn client_auth(&self) -> Option<ClientAuthSummary> {
        self.client_auth
    }

    /// Returns `true` when a client certificate and `CertificateVerify` were sent.
    #[inline]
    #[must_use]
    pub const fn client_auth_presented(&self) -> bool {
        self.client_auth_presented
    }

    /// Returns SCTs carried in TLS certificate-entry extensions.
    #[inline]
    #[must_use]
    pub fn sct_entries(&self) -> &[SctSummary] {
        &self.sct_entries
    }

    /// Returns the ECH result, when the ECH probe was used.
    #[inline]
    #[must_use]
    pub const fn ech(&self) -> Option<&crate::ech::EchOutcome> {
        self.ech.as_ref()
    }

    /// Attaches an ECH result for a fallback probe.
    #[inline]
    pub(crate) fn set_ech(&mut self, ech: crate::ech::EchOutcome) {
        self.ech = Some(ech);
    }

    /// Returns a mutable ECH result.
    #[inline]
    pub(crate) const fn ech_mut(&mut self) -> Option<&mut crate::ech::EchOutcome> {
        self.ech.as_mut()
    }

    /// Returns the `ServerHello` observation.
    #[inline]
    #[must_use]
    pub const fn server_hello(&self) -> Option<&ServerHelloSummary> {
        self.server_hello.as_ref()
    }

    /// Returns certificate observations.
    #[inline]
    #[must_use]
    pub fn certificates(&self) -> &[CertificateSummary] {
        &self.certificates
    }

    /// Appends one validated issuer certificate and refreshes chain links.
    #[inline]
    pub(crate) fn append_certificate(&mut self, certificate: CertificateSummary) {
        self.certificates.push(certificate);
        verify_certificate_signatures(&mut self.certificates);
    }

    /// Verifies the final certificate signature against a trust-store issuer
    /// when the presented chain stops at that certificate.
    #[inline]
    pub(crate) fn verify_chain_with_trust(&mut self, trust_store: Option<&crate::pki::TrustStore>) {
        let Some(store) = trust_store else {
            return;
        };
        let Some(last) = self.certificates.last() else {
            return;
        };
        if last.signature_valid.is_some() {
            return;
        }
        let Some(anchor_der) = store.issuer_anchor(last.der()) else {
            return;
        };
        let certificate_der = last.der().to_vec();
        let (Ok(certificate), Ok(anchor)) = (
            Certificate::parse(&certificate_der),
            Certificate::parse(anchor_der),
        ) else {
            return;
        };
        if let Some(summary) = self.certificates.last_mut() {
            summary.signature_valid = verify_certificate_signature(&certificate, &anchor);
        }
    }

    /// Returns an observed alert.
    #[inline]
    #[must_use]
    pub const fn alert(&self) -> Option<AlertSummary> {
        self.alert
    }

    /// Returns the number of records consumed.
    #[inline]
    #[must_use]
    pub const fn records(&self) -> usize {
        self.records
    }

    /// Returns the number of handshake messages consumed.
    #[inline]
    #[must_use]
    pub const fn handshakes(&self) -> usize {
        self.handshakes
    }

    /// Returns `true` when a TLS 1.3 server `Finished` MAC was verified.
    #[inline]
    #[must_use]
    pub const fn finished_verified(&self) -> bool {
        self.finished_verified
    }

    /// Returns the negotiated ALPN protocol.
    #[inline]
    #[must_use]
    pub fn alpn(&self) -> Option<&str> {
        self.alpn.as_deref()
    }

    /// Returns the raw stapled OCSP response, when present.
    #[inline]
    #[must_use]
    pub fn ocsp_response(&self) -> Option<&[u8]> {
        self.ocsp_response.as_deref()
    }

    /// Returns the parsed stapled OCSP summary.
    #[inline]
    #[must_use]
    pub const fn ocsp(&self) -> Option<OcspSummary> {
        self.ocsp
    }

    /// Returns TLS 1.2 `ServerKeyExchange` parameters when observed.
    #[inline]
    #[must_use]
    pub const fn key_exchange(&self) -> Option<Tls12KeyExchangeSummary> {
        self.key_exchange
    }

    /// Returns the `ServerKeyExchange` signature result when checked.
    #[inline]
    #[must_use]
    pub const fn key_exchange_signature_valid(&self) -> Option<bool> {
        self.key_exchange_signature_valid
    }
}

/// Runs one TLS probe over an in-memory or already-established stream.
///
/// The function writes the `ClientHello`, reads bounded TLS records, reassembles
/// handshake messages, completes encrypted TLS 1.3 capture through the server
/// `Finished` (including PQC handshakes), or stops after the plaintext
/// certificate chain for TLS 1.2 probes.
///
/// # Errors
///
/// Returns [`ProbeError`] for I/O failures, parser rejections, resource caps,
/// or a stream that closes before any `ServerHello`.
#[allow(clippy::too_many_lines)] // Probe setup and dispatch are kept together.
#[inline]
#[must_use = "the result must be handled"]
pub fn run_probe<S>(
    stream: &mut S,
    probe: Probe,
    server_name: Option<&str>,
    random: &[u8; 32],
    key_share: Option<KeyShareInput<'_>>,
    tls13_secrets: Option<&Tls13Secrets>,
) -> Result<ProbeOutcome, ProbeError>
where
    S: Read + Write,
{
    run_probe_with_client_auth(
        stream,
        probe,
        server_name,
        random,
        key_share,
        tls13_secrets,
        None,
    )
}

/// Runs one probe with optional mTLS client credentials.
///
/// # Errors
///
/// Returns the same errors as [`run_probe`].
#[inline]
#[allow(clippy::too_many_arguments, clippy::too_many_lines)] // Mirrors run_probe plus credentials.
pub fn run_probe_with_client_auth<S>(
    stream: &mut S,
    probe: Probe,
    server_name: Option<&str>,
    random: &[u8; 32],
    key_share: Option<KeyShareInput<'_>>,
    tls13_secrets: Option<&Tls13Secrets>,
    client_auth: Option<&ClientAuth>,
) -> Result<ProbeOutcome, ProbeError>
where
    S: Read + Write,
{
    if probe == Probe::Ech {
        return Err(ProbeError::Unsupported(
            "ECH requires the dedicated probe path",
        ));
    }
    let mut hello = [0_u8; MAX_CLIENT_HELLO_BYTES];
    let (hello_len, secrets) = if probe == Probe::Tls13Certificate {
        let secrets = tls13_secrets.ok_or(ProbeError::Tls(CoreError::MissingKeyShare))?;
        let public_x25519 = x25519(&secrets.x25519, &X25519_BASE_POINT);
        let public_p256 = ecdh_public_p256(&secrets.p256)?;
        let public_p384 = ecdh_public_p384(&secrets.p384)?;
        let public_p521 = ecdh_public_p521(&secrets.p521)?;
        let shares = [
            KeyShareInput::new(0x001d, &public_x25519),
            KeyShareInput::new(0x0017, &public_p256),
            KeyShareInput::new(0x0018, &public_p384),
            KeyShareInput::new(0x0019, &public_p521),
        ];
        let length = write_tls13_client_hello(server_name, random, &shares, &mut hello)?;
        (length, Some(secrets))
    } else {
        let length = write_client_hello(probe, server_name, random, key_share, &mut hello)?;
        let secrets = if probe == Probe::PqcHybrid {
            tls13_secrets
        } else {
            None
        };
        (length, secrets)
    };
    let hello_bytes = hello
        .get(..hello_len)
        .ok_or(ProbeError::Tls(CoreError::Invariant))?;
    stream.write_all(hello_bytes)?;

    let outcome = ProbeOutcome {
        probe,
        server_hello: None,
        certificates: Vec::new(),
        alert: None,
        records: 0,
        handshakes: 0,
        finished_verified: false,
        alpn: None,
        ocsp_response: None,
        ocsp: None,
        key_exchange: None,
        key_exchange_signature_valid: None,
        hello_retry: false,
        client_auth: None,
        client_auth_presented: false,
        sct_entries: Vec::new(),
        ech: None,
    };

    if matches!(probe, Probe::Tls13Certificate | Probe::PqcHybrid) {
        let secrets = secrets.ok_or(ProbeError::Tls(CoreError::MissingKeyShare))?;
        let handshake = hello_bytes
            .get(5..)
            .ok_or(ProbeError::Tls(CoreError::Invariant))?;
        return run_tls13_capture(
            stream,
            handshake,
            secrets,
            server_name,
            random,
            outcome,
            None,
            client_auth,
            None,
        );
    }

    if matches!(probe, Probe::Legacy | Probe::Tls11 | Probe::Ssl3) {
        let version = match probe {
            Probe::Legacy => 0x0301,
            Probe::Tls11 => 0x0302,
            _ => 0x0300,
        };
        let legacy = crate::net::legacy_tls::run(
            stream,
            hello_bytes
                .get(5..)
                .ok_or(ProbeError::Tls(CoreError::Invariant))?,
            random,
            version,
        )?;
        let mut reader = Reader::new(legacy.server_hello());
        let handshake = Handshake::read(&mut reader, MAX_HANDSHAKE_BYTES)?;
        let hello = ServerHello::from_handshake(handshake)?;
        let mut summary = outcome;
        summary.server_hello = Some(ServerHelloSummary::from(hello));
        let certificate_refs: Vec<&[u8]> =
            legacy.certificates().iter().map(Vec::as_slice).collect();
        summary.certificates = summarize_certificate_chain(&certificate_refs)?;
        summary.finished_verified = legacy.finished_verified();
        summary.records = legacy.records();
        summary.handshakes = legacy.handshakes();
        return Ok(summary);
    }

    let mut handshake_data = vec![0_u8; MAX_HANDSHAKE_BYTES];
    let mut reassembler = HandshakeBuffer::new(&mut handshake_data);
    let mut outcome = outcome;
    let mut bytes_read = 0_usize;

    loop {
        if outcome.records >= MAX_PROBE_RECORDS {
            return Err(ProbeError::TooManyRecords);
        }

        let Some(record_bytes) = read_record_bytes(stream, &mut bytes_read)? else {
            break;
        };
        outcome.records = outcome
            .records
            .checked_add(1)
            .ok_or(ProbeError::Tls(CoreError::LengthOverflow))?;

        let mut record_reader = Reader::new(&record_bytes);
        let record = Record::read(&mut record_reader, MAX_TLS_RECORD_PAYLOAD)?;
        match record.content_type() {
            ContentType::Handshake => reassembler.push_record(record)?,
            ContentType::Alert => {
                outcome.alert = Some(parse_alert(record.payload())?);
                break;
            }
            ContentType::ChangeCipherSpec | ContentType::Heartbeat => continue,
            ContentType::ApplicationData => break,
            _ => {}
        }

        while let Some(handshake) = reassembler.handshake()? {
            if outcome.handshakes >= MAX_PROBE_HANDSHAKES {
                return Err(ProbeError::TooManyHandshakes);
            }
            outcome.handshakes = outcome
                .handshakes
                .checked_add(1)
                .ok_or(ProbeError::Tls(CoreError::LengthOverflow))?;

            let message_type = handshake.message_type();
            let body_len = handshake.body().len();
            let consumed = 4_usize
                .checked_add(body_len)
                .ok_or(ProbeError::Tls(CoreError::LengthOverflow))?;

            match message_type {
                HandshakeType::ServerHello => {
                    let hello = ServerHello::from_handshake(handshake)?;
                    let stop = probe == Probe::PqcHybrid || hello.selected_version().is_tls_1_3();
                    outcome.server_hello = Some(ServerHelloSummary::from(hello));
                    reassembler.consume(consumed)?;
                    if stop {
                        return Ok(outcome);
                    }
                }
                HandshakeType::Certificate => {
                    let mut message = CertificateMessage::parse(handshake.body())?;
                    outcome.certificates = summarize_chain(&mut message)?;
                    reassembler.consume(consumed)?;
                }
                HandshakeType::ServerKeyExchange => {
                    let suite = outcome
                        .server_hello
                        .as_ref()
                        .map_or(0, ServerHelloSummary::cipher_suite);
                    let server_random = outcome
                        .server_hello
                        .as_ref()
                        .map(|hello| hello.random().to_vec());
                    let leaf = outcome
                        .certificates
                        .first()
                        .map(|certificate| certificate.der().to_vec());
                    let (summary, signature_valid) = summarize_server_key_exchange(
                        handshake.body(),
                        suite,
                        random,
                        server_random.as_deref(),
                        leaf.as_deref(),
                    )?;
                    outcome.key_exchange = Some(summary);
                    outcome.key_exchange_signature_valid = signature_valid;
                    reassembler.consume(consumed)?;
                }
                HandshakeType::CertificateRequest => {
                    if outcome.client_auth.is_some() {
                        return Err(ProbeError::Unsupported("duplicate CertificateRequest"));
                    }
                    let request = Tls12CertificateRequest::parse(handshake.body())?;
                    outcome.client_auth = Some(ClientAuthSummary {
                        context_len: 0,
                        signature_schemes: request.signature_scheme_count(),
                        authorities: request.authority_count(),
                    });
                    reassembler.consume(consumed)?;
                }
                HandshakeType::CertificateStatus => {
                    let status = CertificateStatus::parse(handshake.body())?;
                    if let Some(raw) = status.ocsp_response() {
                        let raw = raw.to_vec();
                        outcome.ocsp = summarize_ocsp(&raw, &outcome.certificates);
                        outcome.ocsp_response = Some(raw);
                    }
                    reassembler.consume(consumed)?;
                }
                HandshakeType::ServerHelloDone => {
                    reassembler.consume(consumed)?;
                    return Ok(outcome);
                }
                _ => reassembler.consume(consumed)?,
            }
        }
    }

    if outcome.server_hello.is_none() && outcome.alert.is_none() {
        return Err(ProbeError::NoServerHello);
    }

    Ok(outcome)
}

#[derive(Debug, Clone)]
struct Transcript {
    sha256: Sha256,
    sha384: Sha384,
}

impl Transcript {
    const fn new() -> Self {
        Self {
            sha256: Sha256::new(),
            sha384: Sha384::new(),
        }
    }

    fn update(&mut self, data: &[u8]) {
        self.sha256.update(data);
        self.sha384.update(data);
    }

    fn hash(&self, cipher_suite: u16) -> Vec<u8> {
        if cipher_suite == CIPHER_AES_256_GCM_SHA384 {
            self.sha384.clone().finalize().to_vec()
        } else {
            self.sha256.clone().finalize().to_vec()
        }
    }
}

/// Runs one TLS 1.3 Encrypted `ClientHello` probe.
///
/// The outer `ClientHello` is written first; the inner transcript is used if
/// the server's acceptance confirmation matches.
///
/// # Errors
///
/// Returns [`ProbeError`] for ECH construction, I/O, parsing, or handshake
/// failures.
#[inline]
#[must_use = "the result must be handled"]
pub(crate) fn run_ech_probe<S>(
    stream: &mut S,
    inner_name: &str,
    config: &crate::ech::EchConfig,
    secrets: &Tls13Secrets,
    random: &[u8; 32],
) -> Result<ProbeOutcome, ProbeError>
where
    S: Read + Write,
{
    run_ech_probe_with(
        stream,
        inner_name,
        config,
        secrets,
        random,
        &secrets.ech_random,
        &secrets.ech_hpke,
    )
}

struct EchRetryContext {
    config: crate::ech::EchConfig,
    inner_name: String,
    outer_random: [u8; 32],
    inner_random: [u8; 32],
    hpke_secret: [u8; 32],
}

fn ech_retry_material(
    secrets: &Tls13Secrets,
    outer_random: &[u8; 32],
    inner_random: &[u8; 32],
    hpke_secret: &[u8; 32],
) -> ([u8; 32], [u8; 32], [u8; 32]) {
    let explicit = [
        secrets.ech_retry_outer,
        secrets.ech_retry_random,
        secrets.ech_retry_hpke,
    ];
    if explicit
        .iter()
        .all(|value| value.iter().any(|byte| *byte != 0))
        && explicit[0] != *outer_random
        && explicit[1] != *inner_random
        && explicit[2] != *hpke_secret
    {
        return explicit.into();
    }
    let derive = |label: &[u8]| {
        let mut hash = Sha256::new();
        hash.update(b"sk3w3r ech retry");
        hash.update(label);
        hash.update(outer_random);
        hash.update(inner_random);
        hash.update(hpke_secret);
        hash.finalize()
    };
    (
        derive(b"outer random"),
        derive(b"inner random"),
        derive(b"hpke secret"),
    )
}

/// Runs one ECH probe with explicit outer, inner, and HPKE secrets.
///
/// # Errors
///
/// Returns [`ProbeError`] for ECH construction, I/O, parsing, or handshake
/// failures.
#[allow(clippy::too_many_arguments)] // Explicit ECH retry context.
pub(crate) fn run_ech_probe_with<S>(
    stream: &mut S,
    inner_name: &str,
    config: &crate::ech::EchConfig,
    secrets: &Tls13Secrets,
    outer_random: &[u8; 32],
    inner_random: &[u8; 32],
    hpke_secret: &[u8; 32],
) -> Result<ProbeOutcome, ProbeError>
where
    S: Read + Write,
{
    if inner_random.iter().all(|byte| *byte == 0) || hpke_secret.iter().all(|byte| *byte == 0) {
        return Err(ProbeError::Tls(CoreError::MissingKeyShare));
    }
    let public = x25519(&secrets.x25519, &X25519_BASE_POINT);
    let built = crate::ech::build(
        config,
        inner_name,
        outer_random,
        inner_random,
        &public,
        hpke_secret,
        &[b"h2", b"http/1.1"],
    )?;
    stream.write_all(&built.record()?)?;
    let (retry_outer, retry_inner, retry_hpke) =
        ech_retry_material(secrets, outer_random, inner_random, hpke_secret);
    let retry = EchRetryContext {
        config: config.clone(),
        inner_name: inner_name.to_owned(),
        outer_random: retry_outer,
        inner_random: retry_inner,
        hpke_secret: retry_hpke,
    };
    let outcome = ProbeOutcome {
        probe: Probe::Ech,
        server_hello: None,
        certificates: Vec::new(),
        alert: None,
        records: 0,
        handshakes: 0,
        finished_verified: false,
        alpn: None,
        ocsp_response: None,
        ocsp: None,
        key_exchange: None,
        key_exchange_signature_valid: None,
        hello_retry: false,
        client_auth: None,
        client_auth_presented: false,
        sct_entries: Vec::new(),
        ech: None,
    };
    run_tls13_capture(
        stream,
        built.outer_handshake(),
        secrets,
        Some(built.public_name()),
        outer_random,
        outcome,
        Some(&built),
        None,
        Some(&retry),
    )
}

#[allow(clippy::too_many_arguments, clippy::too_many_lines)] // One TLS 1.3 capture state machine.
fn run_tls13_capture<S: Read + Write>(
    stream: &mut S,
    client_hello_handshake: &[u8],
    secrets: &Tls13Secrets,
    server_name: Option<&str>,
    client_random: &[u8; 32],
    mut outcome: ProbeOutcome,
    ech: Option<&crate::ech::EchClientHello>,
    client_auth: Option<&ClientAuth>,
    ech_retry: Option<&EchRetryContext>,
) -> Result<ProbeOutcome, ProbeError> {
    let mut active_ech = ech.cloned();
    let mut transcript = Transcript::new();
    transcript.update(client_hello_handshake);
    let mut hello_retry_seen = false;
    let mut ech_inner_prefix: Option<Vec<u8>> = None;

    let mut handshake_data = vec![0_u8; MAX_HANDSHAKE_BYTES];
    let mut reassembler = HandshakeBuffer::new(&mut handshake_data);
    let mut keys: Option<HandshakeKeys> = None;
    let mut server_sequence = 0_u64;
    let mut client_sequence = 0_u64;
    let mut client_auth_request: Option<(Vec<u8>, Vec<u16>)> = None;
    let mut bytes_read = 0_usize;

    loop {
        if outcome.records >= MAX_PROBE_RECORDS {
            return Err(ProbeError::TooManyRecords);
        }

        let Some(record_bytes) = read_record_bytes(stream, &mut bytes_read)? else {
            break;
        };
        outcome.records = outcome
            .records
            .checked_add(1)
            .ok_or(ProbeError::Tls(CoreError::LengthOverflow))?;

        let mut record_reader = Reader::new(&record_bytes);
        let record = Record::read(&mut record_reader, MAX_TLS_RECORD_PAYLOAD)?;
        let mut process = false;

        match record.content_type() {
            ContentType::Handshake => {
                if keys.is_some() {
                    return Err(ProbeError::Unsupported(
                        "plaintext handshake after key derivation",
                    ));
                }
                reassembler.push_record(record)?;
                process = true;
            }
            ContentType::Alert => {
                outcome.alert = Some(parse_alert(record.payload())?);
                break;
            }
            ContentType::ChangeCipherSpec | ContentType::Heartbeat => continue,
            ContentType::ApplicationData => {
                let Some(active_keys) = keys.as_ref() else {
                    return Err(ProbeError::Unsupported(
                        "encrypted record before server key exchange",
                    ));
                };
                let header: [u8; 5] = record_bytes
                    .get(..5)
                    .and_then(|bytes| bytes.try_into().ok())
                    .ok_or(ProbeError::Tls(CoreError::InvalidRecord))?;
                let ciphertext = record.payload();
                let plaintext_length = ciphertext
                    .len()
                    .checked_sub(16)
                    .ok_or(ProbeError::Tls(CoreError::Truncated))?;
                let mut plaintext = vec![0_u8; plaintext_length];
                decrypt_record(
                    active_keys.server(),
                    server_sequence,
                    &header,
                    ciphertext,
                    &mut plaintext,
                )?;
                server_sequence = server_sequence
                    .checked_add(1)
                    .ok_or(ProbeError::Tls(CoreError::LengthOverflow))?;

                let (inner_type, content) = split_inner_plaintext(&plaintext)?;
                match ContentType::from_u8(inner_type) {
                    Some(ContentType::Handshake) => {
                        reassembler.push_bytes(content)?;
                        process = true;
                    }
                    Some(ContentType::Alert) => {
                        outcome.alert = Some(parse_alert(content)?);
                        break;
                    }
                    Some(ContentType::ApplicationData) => break,
                    _ => {}
                }
            }
            _ => {}
        }

        if process
            && process_tls13_handshakes(
                &mut reassembler,
                &mut transcript,
                &mut keys,
                &mut outcome,
                secrets,
                stream,
                server_name,
                client_random,
                &mut hello_retry_seen,
                &mut active_ech,
                ech_retry,
                &mut ech_inner_prefix,
                client_auth,
                &mut client_auth_request,
                &mut client_sequence,
            )?
        {
            return Ok(outcome);
        }
    }

    if outcome.server_hello.is_none() && outcome.alert.is_none() {
        return Err(ProbeError::NoServerHello);
    }

    Ok(outcome)
}

#[allow(clippy::too_many_arguments, clippy::too_many_lines)] // One TLS 1.3 message dispatch.
fn process_tls13_handshakes<S: Write>(
    reassembler: &mut HandshakeBuffer<'_>,
    transcript: &mut Transcript,
    keys: &mut Option<HandshakeKeys>,
    outcome: &mut ProbeOutcome,
    secrets: &Tls13Secrets,
    stream: &mut S,
    server_name: Option<&str>,
    client_random: &[u8; 32],
    hello_retry_seen: &mut bool,
    active_ech: &mut Option<crate::ech::EchClientHello>,
    ech_retry: Option<&EchRetryContext>,
    ech_inner_prefix: &mut Option<Vec<u8>>,
    client_auth: Option<&ClientAuth>,
    client_auth_request: &mut Option<(Vec<u8>, Vec<u16>)>,
    client_sequence: &mut u64,
) -> Result<bool, ProbeError> {
    while let Some(raw) = reassembler.message_bytes()? {
        let raw_length = raw.len();
        let mut reader = Reader::new(raw);
        let handshake = Handshake::read(&mut reader, MAX_HANDSHAKE_BYTES)?;

        if outcome.handshakes >= MAX_PROBE_HANDSHAKES {
            return Err(ProbeError::TooManyHandshakes);
        }
        outcome.handshakes = outcome
            .handshakes
            .checked_add(1)
            .ok_or(ProbeError::Tls(CoreError::LengthOverflow))?;

        let message_type = handshake.message_type();
        match message_type {
            HandshakeType::ServerHello => {
                if keys.is_some() {
                    return Err(ProbeError::Unsupported("duplicate ServerHello"));
                }
                let hello = ServerHello::from_handshake(handshake)?;
                if !hello.selected_version().is_tls_1_3() {
                    return Err(ProbeError::Unsupported("non-TLS 1.3 ServerHello"));
                }
                if !supported_tls13_cipher(hello.cipher_suite()) {
                    return Err(ProbeError::Unsupported(
                        "cipher suite is not AES-128-GCM, AES-256-GCM, or ChaCha20-Poly1305",
                    ));
                }
                if hello.is_hello_retry_request() {
                    if *hello_retry_seen {
                        return Err(ProbeError::Unsupported("duplicate HelloRetryRequest"));
                    }
                    *hello_retry_seen = true;
                    outcome.hello_retry = true;
                    let group = hello
                        .key_share()
                        .ok_or(ProbeError::Unsupported("HRR without selected group"))?
                        .group();
                    if active_ech.is_some() && !matches!(group, 0x001d | 0x0017) {
                        return Err(ProbeError::Unsupported(
                            "ECH HelloRetryRequest selected an unoffered group",
                        ));
                    }
                    let mut public = [0_u8; MAX_TLS13_SHARE_BYTES];
                    let public = tls13_public_for_group(secrets, group, &mut public)?;
                    let share = KeyShareInput::new(group, public);
                    let retry_handshake = if let Some(retry) = ech_retry
                        && active_ech.is_some()
                    {
                        let first_inner = active_ech
                            .as_ref()
                            .map(|client| client.inner_handshake().to_vec())
                            .ok_or(ProbeError::Tls(CoreError::Invariant))?;
                        let second = crate::ech::build_with_share(
                            &retry.config,
                            &retry.inner_name,
                            &retry.outer_random,
                            &retry.inner_random,
                            share,
                            hello.cookie(),
                            &retry.hpke_secret,
                            &[b"h2", b"http/1.1"],
                        )?;
                        let record = second.record()?;
                        stream.write_all(&record)?;
                        let handshake = second.outer_handshake().to_vec();
                        let mut inner = Transcript::new();
                        inner.update(&first_inner);
                        let inner_hash = inner.hash(hello.cipher_suite());
                        let mut prefix = tls13_message_hash(&inner_hash)?;
                        prefix.extend_from_slice(raw);
                        prefix.extend_from_slice(second.inner_handshake());
                        *ech_inner_prefix = Some(prefix);
                        *active_ech = Some(second);
                        handshake
                    } else {
                        let mut second = [0_u8; MAX_CLIENT_HELLO_BYTES];
                        let length = if outcome.probe() == Probe::PqcHybrid {
                            write_client_hello_hrr(
                                Probe::PqcHybrid,
                                server_name,
                                client_random,
                                share,
                                hello.cookie(),
                                &mut second,
                            )?
                        } else {
                            write_tls13_client_hello_hrr(
                                server_name,
                                client_random,
                                &[share],
                                hello.cookie(),
                                &mut second,
                            )?
                        };
                        let bytes = second
                            .get(..length)
                            .ok_or(ProbeError::Tls(CoreError::Invariant))?;
                        stream.write_all(bytes)?;
                        bytes
                            .get(5..)
                            .ok_or(ProbeError::Tls(CoreError::Invariant))?
                            .to_vec()
                    };
                    let hash = transcript.hash(hello.cipher_suite());
                    let message_hash = tls13_message_hash(&hash)?;
                    *transcript = Transcript::new();
                    transcript.update(&message_hash);
                    transcript.update(raw);
                    transcript.update(&retry_handshake);
                } else {
                    if let Some(client) = active_ech.as_ref() {
                        let accepted = crate::ech::accepted(
                            raw,
                            client.inner_handshake(),
                            client.inner_random(),
                        );
                        if accepted {
                            *transcript = Transcript::new();
                            if let Some(prefix) = ech_inner_prefix.as_ref() {
                                transcript.update(prefix);
                            } else {
                                transcript.update(client.inner_handshake());
                            }
                            outcome.ech = Some(crate::ech::EchOutcome::accepted(
                                client.public_name().to_owned(),
                                client.config_id(),
                            ));
                        } else {
                            outcome.ech = Some(crate::ech::EchOutcome::rejected(
                                client.public_name().to_owned(),
                                client.config_id(),
                                0,
                            ));
                        }
                    }
                    transcript.update(raw);
                    outcome.server_hello = Some(ServerHelloSummary::from(hello));
                    let share = hello
                        .key_share()
                        .ok_or(ProbeError::Unsupported("missing key share"))?;
                    let shared = tls13_shared_secret(secrets, share.group(), share.key_exchange())?;
                    let transcript_hash = transcript.hash(hello.cipher_suite());
                    *keys = Some(derive_handshake_keys(
                        hello.cipher_suite(),
                        &shared,
                        &transcript_hash,
                    )?);
                }
            }
            HandshakeType::CertificateRequest => {
                transcript.update(raw);
                if outcome.client_auth.is_some() {
                    return Err(ProbeError::Unsupported("duplicate CertificateRequest"));
                }
                let request = Tls13CertificateRequest::parse(handshake.body())?;
                let mut schemes = Vec::new();
                for chunk in request.signature_values().chunks_exact(2) {
                    if let [high, low] = chunk {
                        schemes.push(u16::from_be_bytes([*high, *low]));
                    }
                }
                *client_auth_request = Some((request.context().to_vec(), schemes));
                outcome.client_auth = Some(ClientAuthSummary {
                    context_len: request.context().len(),
                    signature_schemes: request.signature_scheme_count(),
                    authorities: request.authority_count(),
                });
            }
            HandshakeType::EncryptedExtensions => {
                transcript.update(raw);
                if let Some(alpn) = parse_alpn(handshake.body())? {
                    outcome.alpn = Some(alpn);
                }
                if active_ech.is_some() {
                    if let Some(value) = extension_value(handshake.body(), 0xfe0d)? {
                        match outcome.ech.as_ref().map(crate::ech::EchOutcome::status) {
                            Some(crate::ech::EchStatus::Accepted) => {
                                return Err(ProbeError::Unsupported(
                                    "ECH extension after acceptance",
                                ));
                            }
                            Some(crate::ech::EchStatus::Rejected) => {
                                if let Ok(list) = crate::ech::EchConfigList::parse(value) {
                                    if let Some(ech) = outcome.ech.as_mut() {
                                        ech.set_retry_configs(list);
                                    }
                                }
                            }
                            _ => {}
                        }
                    }
                }
            }
            HandshakeType::Certificate => {
                transcript.update(raw);
                let mut message = Tls13CertificateMessage::parse(handshake.body())?;
                let (certificates, ocsp_response, sct_entries) =
                    summarize_tls13_chain(&mut message)?;
                outcome.certificates = certificates;
                outcome.ocsp_response = ocsp_response;
                outcome.sct_entries = sct_entries;
                if let Some(raw) = outcome.ocsp_response.as_deref() {
                    outcome.ocsp = summarize_ocsp(raw, &outcome.certificates);
                }
            }
            HandshakeType::Finished => {
                let active_keys = keys
                    .as_ref()
                    .ok_or(ProbeError::Unsupported("Finished before handshake keys"))?;
                let transcript_hash = transcript.hash(active_keys.client().cipher_suite());
                if !verify_finished(
                    active_keys.server_finished(),
                    &transcript_hash,
                    handshake.body(),
                ) {
                    return Err(ProbeError::Tls(CoreError::AuthenticationFailed));
                }
                transcript.update(raw);
                outcome.finished_verified = true;
                if let (Some((context, schemes)), Some(auth)) =
                    (client_auth_request.as_ref(), client_auth)
                {
                    send_tls13_client_auth(
                        stream,
                        active_keys,
                        &mut *transcript,
                        auth,
                        context,
                        schemes,
                        &mut *client_sequence,
                    )?;
                    outcome.client_auth_presented = true;
                }
                reassembler.consume(raw_length)?;
                return Ok(true);
            }
            _ => transcript.update(raw),
        }

        reassembler.consume(raw_length)?;
    }

    Ok(false)
}

fn send_tls13_client_auth<S: Write>(
    stream: &mut S,
    keys: &HandshakeKeys,
    transcript: &mut Transcript,
    auth: &ClientAuth,
    context: &[u8],
    schemes: &[u16],
    sequence: &mut u64,
) -> Result<(), ProbeError> {
    let scheme = auth.select_scheme(schemes).ok_or(ProbeError::Unsupported(
        "no supported TLS 1.3 mTLS signature scheme",
    ))?;
    let chain: Vec<&[u8]> = auth.certificates().iter().map(Vec::as_slice).collect();
    let mut certificate = std::vec![0_u8; MAX_TLS_RECORD_PAYLOAD];
    let certificate_length = write_client_certificate(context, &chain, &mut certificate)?;
    send_tls13_handshake(
        stream,
        keys.client(),
        sequence,
        11,
        certificate
            .get(..certificate_length)
            .ok_or(ProbeError::Tls(CoreError::Invariant))?,
        transcript,
    )?;

    let hash = transcript.hash(keys.client().cipher_suite());
    let mut salt = [0_u8; 64];
    Entropy::open()
        .and_then(|mut entropy| entropy.fill(&mut salt))
        .map_err(ProbeError::Io)?;
    let salt_length = match scheme {
        0x0804 => 32_usize,
        0x0805 => 48_usize,
        0x0806 => 64_usize,
        _ => 0_usize,
    };
    let mut signature = std::vec![0_u8; auth.signature_size(scheme)];
    let signature_length = auth.sign_tls13(
        scheme,
        &hash,
        salt.get(..salt_length)
            .ok_or(ProbeError::Tls(CoreError::Invariant))?,
        &mut signature,
    )?;
    let mut verify = std::vec![0_u8; 2_048];
    let verify_length = write_client_certificate_verify(
        scheme,
        signature
            .get(..signature_length)
            .ok_or(ProbeError::Tls(CoreError::Invariant))?,
        &mut verify,
    )?;
    send_tls13_handshake(
        stream,
        keys.client(),
        sequence,
        15,
        verify
            .get(..verify_length)
            .ok_or(ProbeError::Tls(CoreError::Invariant))?,
        transcript,
    )?;

    let finished_hash = transcript.hash(keys.client().cipher_suite());
    let verify_data = if finished_hash.len() == 32 {
        hmac_sha256(keys.client_finished(), &finished_hash).to_vec()
    } else {
        hmac_sha384(keys.client_finished(), &finished_hash).to_vec()
    };
    send_tls13_handshake(
        stream,
        keys.client(),
        sequence,
        20,
        &verify_data,
        transcript,
    )
}

fn send_tls13_handshake<S: Write>(
    stream: &mut S,
    keys: &TrafficKeys,
    sequence: &mut u64,
    message_type: u8,
    body: &[u8],
    transcript: &mut Transcript,
) -> Result<(), ProbeError> {
    let length =
        u32::try_from(body.len()).map_err(|_error| ProbeError::Tls(CoreError::LengthOverflow))?;
    let mut message = Vec::with_capacity(body.len().saturating_add(4));
    message.push(message_type);
    message.extend_from_slice(
        length
            .to_be_bytes()
            .get(1..)
            .ok_or(ProbeError::Tls(CoreError::Invariant))?,
    );
    message.extend_from_slice(body);
    let mut plaintext = message.clone();
    plaintext.push(22);
    let record_length = plaintext
        .len()
        .checked_add(16)
        .ok_or(ProbeError::Tls(CoreError::LengthOverflow))?;
    let length_bytes = u16::try_from(record_length)
        .map_err(|_error| ProbeError::Tls(CoreError::LengthOverflow))?
        .to_be_bytes();
    let header = [
        23,
        3,
        3,
        *length_bytes
            .first()
            .ok_or(ProbeError::Tls(CoreError::Invariant))?,
        *length_bytes
            .get(1)
            .ok_or(ProbeError::Tls(CoreError::Invariant))?,
    ];
    let mut ciphertext = std::vec![0_u8; record_length];
    encrypt_record(keys, *sequence, &header, &plaintext, &mut ciphertext)?;
    *sequence = sequence.saturating_add(1);
    stream.write_all(&header)?;
    stream.write_all(&ciphertext)?;
    transcript.update(&message);
    Ok(())
}

const MAX_TLS13_SHARE_BYTES: usize = 1_568;

pub(crate) fn split_inner_plaintext(plaintext: &[u8]) -> Result<(u8, &[u8]), ProbeError> {
    let mut index = plaintext.len();
    while index > 0 {
        index = index.saturating_sub(1);
        let byte = plaintext
            .get(index)
            .copied()
            .ok_or(ProbeError::Tls(CoreError::InvalidRecord))?;
        if byte != 0 {
            let content = plaintext
                .get(..index)
                .ok_or(ProbeError::Tls(CoreError::InvalidRecord))?;
            return Ok((byte, content));
        }
    }

    Err(ProbeError::Tls(CoreError::InvalidRecord))
}

pub(crate) fn parse_alpn(body: &[u8]) -> Result<Option<String>, ProbeError> {
    let mut reader = Reader::new(body);
    let extensions_length = usize::from(reader.read_u16_be()?);
    let extensions = reader.read_bytes(extensions_length)?;
    if !reader.is_empty() {
        return Err(ProbeError::Tls(CoreError::InvalidHandshake));
    }

    let mut extensions = Reader::new(extensions);
    while !extensions.is_empty() {
        let extension_type = extensions.read_u16_be()?;
        let length = usize::from(extensions.read_u16_be()?);
        let value = extensions.read_bytes(length)?;
        if extension_type != 16 {
            continue;
        }
        let mut list = Reader::new(value);
        let list_length = usize::from(list.read_u16_be()?);
        let protocols = list.read_bytes(list_length)?;
        if !list.is_empty() {
            return Err(ProbeError::Tls(CoreError::InvalidHandshake));
        }
        let mut protocols = Reader::new(protocols);
        let protocol_length = usize::from(protocols.read_u8()?);
        let protocol = protocols.read_bytes(protocol_length)?;
        return str::from_utf8(protocol)
            .map(|value| Some(value.to_owned()))
            .map_err(|_error| ProbeError::Tls(CoreError::InvalidHandshake));
    }

    Ok(None)
}

fn extension_value(body: &[u8], extension_type: u16) -> Result<Option<&[u8]>, ProbeError> {
    let mut reader = Reader::new(body);
    let extensions_length = usize::from(reader.read_u16_be()?);
    let mut extensions = Reader::new(reader.read_bytes(extensions_length)?);
    if !reader.is_empty() {
        return Err(ProbeError::Tls(CoreError::InvalidHandshake));
    }
    while !extensions.is_empty() {
        let kind = extensions.read_u16_be()?;
        let length = usize::from(extensions.read_u16_be()?);
        let value = extensions.read_bytes(length)?;
        if kind == extension_type {
            return Ok(Some(value));
        }
    }
    Ok(None)
}

const fn supported_tls13_cipher(cipher_suite: u16) -> bool {
    matches!(
        cipher_suite,
        CIPHER_CHACHA20_POLY1305_SHA256 | CIPHER_AES_128_GCM_SHA256 | CIPHER_AES_256_GCM_SHA384
    )
}

fn tls13_public_for_group<'a>(
    secrets: &Tls13Secrets,
    group: u16,
    output: &'a mut [u8; MAX_TLS13_SHARE_BYTES],
) -> Result<&'a [u8], ProbeError> {
    match group {
        0x11eb | 0x11ec | 0x11ed | 0x0200 | 0x0201 | 0x0202 => secrets
            .pqc()
            .and_then(|keys| keys.key_share(group, output))
            .ok_or(ProbeError::Unsupported("PQC key material is unavailable")),
        0x001d => {
            let public = x25519(&secrets.x25519, &X25519_BASE_POINT);
            let slot = output
                .get_mut(..32)
                .ok_or(ProbeError::Tls(CoreError::Invariant))?;
            slot.copy_from_slice(&public);
            Ok(slot)
        }
        0x0017 => {
            let public = ecdh_public_p256(&secrets.p256)?;
            let slot = output
                .get_mut(..65)
                .ok_or(ProbeError::Tls(CoreError::Invariant))?;
            slot.copy_from_slice(&public);
            Ok(slot)
        }
        0x0018 => {
            let public = ecdh_public_p384(&secrets.p384)?;
            let slot = output
                .get_mut(..97)
                .ok_or(ProbeError::Tls(CoreError::Invariant))?;
            slot.copy_from_slice(&public);
            Ok(slot)
        }
        0x0019 => {
            let public = ecdh_public_p521(&secrets.p521)?;
            let slot = output
                .get_mut(..133)
                .ok_or(ProbeError::Tls(CoreError::Invariant))?;
            slot.copy_from_slice(&public);
            Ok(slot)
        }
        _ => Err(ProbeError::Unsupported("unsupported TLS 1.3 group")),
    }
}

fn tls13_shared_secret(
    secrets: &Tls13Secrets,
    group: u16,
    peer: &[u8],
) -> Result<Vec<u8>, ProbeError> {
    match group {
        0x11eb | 0x11ec | 0x11ed | 0x0200 | 0x0201 | 0x0202 => {
            let keys = secrets
                .pqc()
                .ok_or(ProbeError::Unsupported("PQC key material is unavailable"))?;
            let mut shared = [0_u8; 96];
            let length = keys
                .shared_secret(group, peer, &mut shared)
                .ok_or(ProbeError::Unsupported("invalid PQC server key share"))?;
            Ok(shared
                .get(..length)
                .ok_or(ProbeError::Tls(CoreError::Invariant))?
                .to_vec())
        }
        0x001d => {
            let peer: [u8; 32] = peer
                .try_into()
                .map_err(|_error| ProbeError::Unsupported("invalid X25519 key share"))?;
            Ok(x25519(&secrets.x25519, &peer).to_vec())
        }
        0x0017 => Ok(ecdh_shared_p256(&secrets.p256, peer)?.to_vec()),
        0x0018 => Ok(ecdh_shared_p384(&secrets.p384, peer)?.to_vec()),
        0x0019 => Ok(ecdh_shared_p521(&secrets.p521, peer)?.to_vec()),
        _ => Err(ProbeError::Unsupported("unsupported TLS 1.3 group")),
    }
}

fn tls13_message_hash(hash: &[u8]) -> Result<Vec<u8>, ProbeError> {
    let length =
        u32::try_from(hash.len()).map_err(|_error| ProbeError::Tls(CoreError::LengthOverflow))?;
    let mut output = Vec::with_capacity(4_usize.saturating_add(hash.len()));
    output.push(254);
    output.extend_from_slice(
        length
            .to_be_bytes()
            .get(1..)
            .ok_or(ProbeError::Tls(CoreError::Invariant))?,
    );
    output.extend_from_slice(hash);
    Ok(output)
}

fn summarize_server_key_exchange(
    body: &[u8],
    cipher_suite: u16,
    client_random: &[u8; 32],
    server_random: Option<&[u8]>,
    leaf_der: Option<&[u8]>,
) -> Result<(Tls12KeyExchangeSummary, Option<bool>), ProbeError> {
    let exchange = ServerKeyExchange::parse(body, cipher_suite)?;
    let summary = match exchange.params() {
        KeyExchangeParams::Dhe { .. } => Tls12KeyExchangeSummary::Dhe {
            prime_bits: exchange.dh_prime_bits().unwrap_or(0),
        },
        KeyExchangeParams::Ecdhe { group, .. } => Tls12KeyExchangeSummary::Ecdhe { group },
        _ => return Err(ProbeError::Unsupported("key exchange parameters")),
    };
    let (Some(server_random), Some(leaf_der)) = (server_random, leaf_der) else {
        return Ok((summary, None));
    };
    if server_random.len() != 32 {
        return Ok((summary, None));
    }
    let Ok(certificate) = Certificate::parse(leaf_der) else {
        return Ok((summary, None));
    };
    let mut signed = Vec::with_capacity(64_usize.saturating_add(exchange.params_der().len()));
    signed.extend_from_slice(client_random);
    signed.extend_from_slice(server_random);
    signed.extend_from_slice(exchange.params_der());
    let valid = verify_tls13_signature(
        exchange.signature_algorithm(),
        &signed,
        exchange.signature(),
        &certificate.tbs().subject_public_key_info(),
    );
    Ok((summary, valid))
}

#[allow(clippy::type_complexity)] // Certificate chain, stapled OCSP, and SCTs.
fn summarize_tls13_chain(
    message: &mut Tls13CertificateMessage<'_>,
) -> Result<(Vec<CertificateSummary>, Option<Vec<u8>>, Vec<SctSummary>), ProbeError> {
    let mut certificates = Vec::new();
    let mut ocsp_response = None;
    let mut sct_entries = Vec::new();
    let mut first = true;
    while let Some((der, extensions)) = message.next_entry()? {
        if first {
            let (ocsp, scts) = parse_certificate_entry_extensions(extensions)?;
            ocsp_response = ocsp;
            sct_entries = scts;
            first = false;
        }
        certificates.push(der);
    }

    Ok((
        summarize_certificate_chain(&certificates)?,
        ocsp_response,
        sct_entries,
    ))
}

fn summarize_sct_list(value: &[u8]) -> Result<Vec<SctSummary>, ProbeError> {
    let mut list = SctList::parse(value)?;
    let mut scts = Vec::new();
    while let Some(sct) = list.next_sct()? {
        let log_id: [u8; 32] = sct
            .log_id()
            .try_into()
            .map_err(|_error| CoreError::InvalidExtension)?;
        scts.push(SctSummary {
            version: sct.version(),
            log_id,
            timestamp: sct.timestamp(),
            extensions: sct.extensions().to_vec(),
            hash_algorithm: sct.hash_algorithm(),
            signature_algorithm: sct.signature_algorithm(),
            signature: sct.signature().to_vec(),
        });
    }
    Ok(scts)
}

pub(crate) fn ocsp_sct_entries(raw: &[u8]) -> Vec<SctSummary> {
    let Ok(response) = OcspResponse::parse(raw) else {
        return Vec::new();
    };
    let Some(single) = response.basic().and_then(|basic| basic.response()) else {
        return Vec::new();
    };
    let Some(list) = single.sct_list() else {
        return Vec::new();
    };
    summarize_sct_list(list).unwrap_or_default()
}

fn parse_certificate_entry_extensions(
    extensions: &[u8],
) -> Result<(Option<Vec<u8>>, Vec<SctSummary>), ProbeError> {
    let mut reader = Reader::new(extensions);
    let mut response = None;
    let mut scts = Vec::new();
    while !reader.is_empty() {
        let extension_type = reader.read_u16_be()?;
        let length = usize::from(reader.read_u16_be()?);
        let value = reader.read_bytes(length)?;
        match extension_type {
            5 => {
                if response.is_some() {
                    return Err(ProbeError::Tls(CoreError::InvalidHandshake));
                }
                let mut value_reader = Reader::new(value);
                let status_type = value_reader.read_u8()?;
                if status_type != 1 {
                    return Err(ProbeError::Tls(CoreError::InvalidHandshake));
                }
                let response_length = usize::try_from(value_reader.read_u24_be()?)
                    .map_err(|_error| CoreError::LengthOverflow)?;
                if response_length == 0 || response_length > MAX_HANDSHAKE_BYTES {
                    return Err(ProbeError::Tls(CoreError::InvalidHandshake));
                }
                let body = value_reader.read_bytes(response_length)?;
                if !value_reader.is_empty() {
                    return Err(ProbeError::Tls(CoreError::InvalidHandshake));
                }
                response = Some(body.to_vec());
            }
            18 => {
                if !scts.is_empty() {
                    return Err(ProbeError::Tls(CoreError::InvalidHandshake));
                }
                scts = summarize_sct_list(value)?;
            }
            _ => {}
        }
    }
    Ok((response, scts))
}

fn summarize_ocsp(raw: &[u8], certificates: &[CertificateSummary]) -> Option<OcspSummary> {
    let Ok(response) = OcspResponse::parse(raw) else {
        return None;
    };
    let response_status = response.response_status();
    let Some(basic) = response.basic() else {
        return Some(OcspSummary {
            status: OcspStatus::Error(response_status),
            serial_match: false,
            signature_valid: None,
            next_update_unix: None,
        });
    };
    let Some(single) = basic.response() else {
        return Some(OcspSummary {
            status: OcspStatus::Error(response_status),
            serial_match: false,
            signature_valid: None,
            next_update_unix: None,
        });
    };
    let leaf = certificates.first()?;
    let serial_match = normalize_serial(single.serial()) == normalize_serial(leaf.serial());
    let issuer = certificates
        .get(1)
        .or_else(|| if leaf.self_issued() { Some(leaf) } else { None });
    let signature_valid = issuer.and_then(|issuer| {
        let certificate = Certificate::parse(issuer.der()).ok()?;
        verify_ocsp_signature(&basic, &certificate)
    });

    let status = match single.status() {
        OcspCertStatus::Good => OcspStatus::Good,
        OcspCertStatus::Revoked { .. } => OcspStatus::Revoked,
        OcspCertStatus::Unknown => OcspStatus::Unknown,
        _ => OcspStatus::Error(response_status),
    };
    Some(OcspSummary {
        status,
        serial_match,
        signature_valid,
        next_update_unix: single.next_update().and_then(|time| time.to_unix_seconds()),
    })
}

pub(crate) fn verify_ocsp_signature(
    basic: &BasicOcspResponse<'_>,
    issuer: &Certificate<'_>,
) -> Option<bool> {
    if verify_signed_data(
        basic.signature_algorithm(),
        basic.tbs_der(),
        basic.signature().bytes(),
        issuer,
    ) == Some(true)
    {
        return Some(true);
    }

    let Some(mut responders) = basic.certificates() else {
        return Some(false);
    };
    loop {
        match responders.next_certificate() {
            Ok(Some(der)) => {
                let Ok(responder) = Certificate::parse(der) else {
                    continue;
                };
                if !responder_has_ocsp_signing(&responder) {
                    continue;
                }
                if verify_certificate_signature(&responder, issuer) != Some(true) {
                    continue;
                }
                if verify_signed_data_with_spki(
                    basic.signature_algorithm(),
                    basic.tbs_der(),
                    basic.signature().bytes(),
                    &responder.tbs().subject_public_key_info(),
                ) == Some(true)
                {
                    return Some(true);
                }
            }
            Ok(None) | Err(_) => return Some(false),
        }
    }
}

fn responder_has_ocsp_signing(certificate: &Certificate<'_>) -> bool {
    let Some(extensions) = certificate.tbs().extensions() else {
        return false;
    };
    let Ok(mut extensions) = Extensions::parse(extensions) else {
        return false;
    };
    while let Ok(Some(extension)) = extensions.next_extension() {
        if extension.oid() == oid::EXTENDED_KEY_USAGE
            && ExtendedKeyUsage::parse(extension.value())
                .is_ok_and(|usage| usage.ocsp_signing() || usage.any())
        {
            return true;
        }
    }
    false
}

pub(crate) fn normalize_serial(bytes: &[u8]) -> &[u8] {
    let mut start = 0_usize;
    while start.saturating_add(1) < bytes.len() && bytes.get(start) == Some(&0) {
        start = start.saturating_add(1);
    }
    bytes.get(start..).unwrap_or(&[])
}

fn read_record_bytes<R: Read>(
    stream: &mut R,
    bytes_read: &mut usize,
) -> Result<Option<Vec<u8>>, ProbeError> {
    let mut header = [0_u8; 5];
    if !read_header(stream, &mut header)? {
        return Ok(None);
    }

    let mut header_reader = Reader::new(&header);
    let _content_type = ContentType::from_u8(header_reader.read_u8()?)
        .ok_or(ProbeError::Tls(CoreError::InvalidRecord))?;
    let _version = header_reader.read_u16_be()?;
    let length = usize::from(header_reader.read_u16_be()?);
    if length > MAX_TLS_RECORD_PAYLOAD {
        return Err(ProbeError::Tls(CoreError::RecordTooLarge));
    }

    let total = 5_usize
        .checked_add(length)
        .ok_or(ProbeError::Tls(CoreError::LengthOverflow))?;
    let new_total = bytes_read
        .checked_add(total)
        .ok_or(ProbeError::Tls(CoreError::LengthOverflow))?;
    if new_total > MAX_HANDSHAKE_BYTES {
        return Err(ProbeError::ResponseTooLarge);
    }

    let mut payload = vec![0_u8; length];
    stream.read_exact(&mut payload)?;

    let mut record = Vec::with_capacity(total);
    record.extend_from_slice(&header);
    record.extend_from_slice(&payload);
    *bytes_read = new_total;

    Ok(Some(record))
}

fn read_header<R: Read>(stream: &mut R, header: &mut [u8; 5]) -> Result<bool, ProbeError> {
    let mut filled = 0_usize;
    while filled < header.len() {
        let target = header
            .get_mut(filled..)
            .ok_or(ProbeError::Tls(CoreError::Invariant))?;
        let count = stream.read(target)?;
        if count == 0 {
            if filled == 0 {
                return Ok(false);
            }
            return Err(ProbeError::Io(io::Error::new(
                io::ErrorKind::UnexpectedEof,
                "truncated TLS record header",
            )));
        }
        filled = filled
            .checked_add(count)
            .ok_or(ProbeError::Tls(CoreError::LengthOverflow))?;
    }

    Ok(true)
}

fn parse_alert(payload: &[u8]) -> Result<AlertSummary, ProbeError> {
    if payload.len() != 2 {
        return Err(ProbeError::Tls(CoreError::InvalidRecord));
    }
    let level = *payload
        .first()
        .ok_or(ProbeError::Tls(CoreError::InvalidRecord))?;
    let description = *payload
        .get(1)
        .ok_or(ProbeError::Tls(CoreError::InvalidRecord))?;

    Ok(AlertSummary { level, description })
}

fn summarize_chain(
    message: &mut CertificateMessage<'_>,
) -> Result<Vec<CertificateSummary>, ProbeError> {
    let mut certificates = Vec::new();
    while let Some(der) = message.next_certificate()? {
        certificates.push(der);
    }

    summarize_certificate_chain(&certificates)
}

fn summarize_certificate_chain(
    certificates: &[&[u8]],
) -> Result<Vec<CertificateSummary>, ProbeError> {
    let mut summaries = Vec::with_capacity(certificates.len());
    for der in certificates {
        let certificate = Certificate::parse(der)?;
        let mut summary = CertificateSummary::from_certificate(&certificate, der.len())?;
        summary.der = der.to_vec();
        summaries.push(summary);
    }
    verify_certificate_signatures(&mut summaries);
    Ok(summaries)
}

/// Parses and summarizes one DER certificate chain.
///
/// # Errors
///
/// Returns [`ProbeError`] for malformed certificates or chain framing.
#[inline]
#[must_use = "the result must be handled"]
pub fn summarize_certificate_chain_ders(
    certificates: &[&[u8]],
) -> Result<Vec<CertificateSummary>, ProbeError> {
    summarize_certificate_chain(certificates)
}

fn verify_certificate_signatures(summaries: &mut [CertificateSummary]) {
    let ders: Vec<Vec<u8>> = summaries
        .iter()
        .map(|summary| summary.der().to_vec())
        .collect();
    let mut parsed = Vec::with_capacity(ders.len());
    for der in &ders {
        parsed.push(Certificate::parse(der).ok());
    }

    for (index, certificate) in parsed.iter().enumerate() {
        let Some(certificate) = certificate.as_ref() else {
            continue;
        };
        if let Some(Some(next)) = parsed.get(index.saturating_add(1)) {
            if let Some(summary) = summaries.get_mut(index) {
                summary.issuer_matches_next = Some(names_equal(
                    &certificate.tbs().issuer(),
                    &next.tbs().subject(),
                ));
            }
        }
        let issuer = match parsed.get(index.saturating_add(1)) {
            Some(Some(issuer)) => Some(issuer),
            _ => {
                if names_equal(&certificate.tbs().subject(), &certificate.tbs().issuer()) {
                    Some(certificate)
                } else {
                    None
                }
            }
        };
        let Some(issuer) = issuer else {
            continue;
        };
        if let Some(summary) = summaries.get_mut(index) {
            summary.signature_valid = verify_certificate_signature(certificate, issuer);
        }
    }
}

impl CertificateSummary {
    pub(crate) fn from_der(der: &[u8]) -> Result<Self, ProbeError> {
        let certificate = Certificate::parse(der)?;
        let mut summary = Self::from_certificate(&certificate, der.len())?;
        summary.der = der.to_vec();
        Ok(summary)
    }

    fn from_certificate(certificate: &Certificate<'_>, der_len: usize) -> Result<Self, ProbeError> {
        let tbs = certificate.tbs();
        let serial = tbs.serial();
        let capacity = serial
            .len()
            .checked_mul(2)
            .ok_or(ProbeError::Tls(CoreError::LengthOverflow))?;
        let mut serial_bytes = vec![0_u8; capacity];
        let written = encode_hex_into(serial, &mut serial_bytes)?;
        serial_bytes.truncate(written);
        let serial_hex = String::from_utf8(serial_bytes)
            .map_err(|_error| ProbeError::Tls(CoreError::Invariant))?;
        let (spki_key_bits, spki_curve, rsa_exponent) = key_details(certificate);
        let validity = tbs.validity();
        let not_before = validity.not_before();
        let not_after = validity.not_after();
        let facts = extension_facts(certificate)?;

        Ok(Self {
            der: Vec::new(),
            der_len,
            version: tbs.version(),
            serial: serial.to_vec(),
            serial_hex,
            subject_cn: common_name(&tbs.subject()),
            issuer_cn: common_name(&tbs.issuer()),
            spki_algorithm: oid::known_name(tbs.subject_public_key_info().algorithm().oid()),
            spki_key_bits,
            spki_curve,
            rsa_exponent,
            signature_algorithm: oid::known_name(certificate.signature_algorithm().oid()),
            signature_valid: None,
            san_dns: facts.san_dns,
            san_present: facts.san_present,
            san_ip: facts.san_ip,
            name_constraints: facts.name_constraints,
            name_constraints_unchecked: facts.name_constraints_unchecked,
            basic_constraints_ca: facts.basic_constraints_ca,
            path_length: facts.path_length,
            key_usage: facts.key_usage,
            extended_key_usage: facts.extended_key_usage,
            certificate_policies: facts.certificate_policies,
            policy_constraints: facts.policy_constraints,
            inhibit_any_policy: facts.inhibit_any_policy,
            policy_mappings: facts.policy_mappings,
            sct_count: facts.sct_count,
            sct_log_ids: facts.sct_log_ids,
            sct_entries: facts.sct_entries,
            ocsp_urls: facts.ocsp_urls,
            ca_issuer_urls: facts.ca_issuer_urls,
            crl_urls: facts.crl_urls,
            delta_crl_urls: facts.delta_crl_urls,
            self_issued: names_equal(&tbs.subject(), &tbs.issuer()),
            issuer_matches_next: None,
            not_before_unix: not_before.to_unix_seconds(),
            not_after_unix: not_after.to_unix_seconds(),
            not_before_raw: str::from_utf8(not_before.raw()).ok().map(str::to_owned),
            not_after_raw: str::from_utf8(not_after.raw()).ok().map(str::to_owned),
        })
    }
}

/// Inventory summary for a standalone `SubjectPublicKeyInfo`.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
#[non_exhaustive]
pub struct SpkiSummary {
    algorithm: Option<&'static str>,
    key_bits: Option<usize>,
    curve: Option<&'static str>,
    rsa_exponent: Option<u32>,
}

impl SpkiSummary {
    /// Returns the public-key algorithm name.
    #[inline]
    #[must_use]
    pub const fn algorithm(&self) -> Option<&'static str> {
        self.algorithm
    }

    /// Returns the key size in bits.
    #[inline]
    #[must_use]
    pub const fn key_bits(&self) -> Option<usize> {
        self.key_bits
    }

    /// Returns the named curve for EC/EdDSA keys.
    #[inline]
    #[must_use]
    pub const fn curve(&self) -> Option<&'static str> {
        self.curve
    }

    /// Returns the RSA public exponent.
    #[inline]
    #[must_use]
    pub const fn rsa_exponent(&self) -> Option<u32> {
        self.rsa_exponent
    }
}

/// Summarizes one standalone public key.
#[inline]
#[must_use]
pub fn summarize_spki(spki: &SubjectPublicKeyInfo<'_>) -> SpkiSummary {
    let algorithm = spki.algorithm();
    let key = spki.key().bytes();
    let name = oid::known_name(algorithm.oid());

    if algorithm.oid() == oid::RSA_ENCRYPTION || algorithm.oid() == oid::RSASSA_PSS {
        if let Some((bits, exponent)) = rsa_key_details(key) {
            return SpkiSummary {
                algorithm: name,
                key_bits: Some(bits),
                curve: None,
                rsa_exponent: Some(exponent),
            };
        }
        return SpkiSummary {
            algorithm: name,
            key_bits: None,
            curve: None,
            rsa_exponent: None,
        };
    }

    let curve = if algorithm.oid() == oid::EC_PUBLIC_KEY {
        algorithm.parameters().and_then(|parameters| {
            let value = parameters.value();
            if value == oid::P256 {
                Some("P-256")
            } else if value == oid::P384 {
                Some("P-384")
            } else if value == oid::P521 {
                Some("P-521")
            } else {
                None
            }
        })
    } else if algorithm.oid() == oid::ED25519 {
        Some("Ed25519")
    } else if algorithm.oid() == oid::ED448 {
        Some("Ed448")
    } else {
        None
    };

    let key_bits = if algorithm.oid() == oid::EC_PUBLIC_KEY {
        match curve {
            Some("P-256") => Some(256),
            Some("P-384") => Some(384),
            Some("P-521") => Some(521),
            _ => None,
        }
    } else if algorithm.oid() == oid::ED25519 {
        Some(256)
    } else if algorithm.oid() == oid::ED448 {
        Some(448)
    } else if algorithm.oid() == oid::ML_DSA_44 {
        Some(128)
    } else if algorithm.oid() == oid::ML_DSA_65 {
        Some(192)
    } else if algorithm.oid() == oid::ML_DSA_87 {
        Some(256)
    } else if algorithm.oid() == oid::SLH_DSA_SHA2_128S
        || algorithm.oid() == oid::SLH_DSA_SHA2_128F
        || algorithm.oid() == oid::SLH_DSA_SHAKE_128S
        || algorithm.oid() == oid::SLH_DSA_SHAKE_128F
    {
        Some(128)
    } else if algorithm.oid() == oid::SLH_DSA_SHA2_192S
        || algorithm.oid() == oid::SLH_DSA_SHA2_192F
        || algorithm.oid() == oid::SLH_DSA_SHAKE_192S
        || algorithm.oid() == oid::SLH_DSA_SHAKE_192F
    {
        Some(192)
    } else if algorithm.oid() == oid::SLH_DSA_SHA2_256S
        || algorithm.oid() == oid::SLH_DSA_SHA2_256F
        || algorithm.oid() == oid::SLH_DSA_SHAKE_256S
        || algorithm.oid() == oid::SLH_DSA_SHAKE_256F
    {
        Some(256)
    } else {
        None
    };

    SpkiSummary {
        algorithm: name,
        key_bits,
        curve,
        rsa_exponent: None,
    }
}

fn key_details(
    certificate: &Certificate<'_>,
) -> (Option<usize>, Option<&'static str>, Option<u32>) {
    let summary = summarize_spki(&certificate.tbs().subject_public_key_info());
    (summary.key_bits, summary.curve, summary.rsa_exponent)
}

fn rsa_key_details(key: &[u8]) -> Option<(usize, u32)> {
    let mut cursor = DerCursor::new(key);
    let sequence = cursor.read_tlv().ok()?;
    if !sequence.tag().is_universal()
        || sequence.tag().number() != 16
        || !sequence.tag().is_constructed()
    {
        return None;
    }
    cursor.enter(sequence).ok()?;

    let modulus = cursor.read_tlv().ok()?;
    let exponent = cursor.read_tlv().ok()?;
    if !cursor.is_empty()
        || !modulus.tag().is_universal()
        || modulus.tag().number() != 2
        || !exponent.tag().is_universal()
        || exponent.tag().number() != 2
    {
        return None;
    }

    let bits = integer_bits(modulus.value())?;
    let exponent = integer_u32(exponent.value())?;

    Some((bits, exponent))
}

fn integer_bits(content: &[u8]) -> Option<usize> {
    let content = match content.first() {
        Some(0) => content.get(1..)?,
        Some(_) => content,
        None => return None,
    };
    let first = content.first()?;
    let full = content.len().checked_mul(8)?;
    let leading = usize::try_from(first.leading_zeros()).ok()?;

    full.checked_sub(leading)
}

fn integer_u32(content: &[u8]) -> Option<u32> {
    if content.is_empty() || content.len() > 4 {
        return None;
    }

    let mut value = 0_u32;
    for &byte in content {
        value = value.checked_shl(8)?.checked_add(u32::from(byte))?;
    }

    Some(value)
}

fn common_name(name: &Name<'_>) -> Option<String> {
    for attribute in name.attributes() {
        if attribute.oid() == oid::COMMON_NAME && attribute.value().len() <= MAX_FIELD_BYTES {
            if let Ok(text) = str::from_utf8(attribute.value()) {
                return Some(text.to_owned());
            }
        }
    }

    None
}

struct ExtensionFacts {
    san_dns: Vec<String>,
    san_present: bool,
    san_ip: Vec<Vec<u8>>,
    name_constraints: Option<NameConstraintsSummary>,
    name_constraints_unchecked: bool,
    basic_constraints_ca: Option<bool>,
    path_length: Option<u32>,
    key_usage: Option<KeyUsage>,
    extended_key_usage: Option<ExtendedKeyUsage>,
    certificate_policies: Option<CertificatePoliciesSummary>,
    policy_constraints: Option<PolicyConstraintsSummary>,
    inhibit_any_policy: Option<u32>,
    policy_mappings: Vec<PolicyMappingSummary>,
    sct_count: usize,
    sct_log_ids: Vec<[u8; 32]>,
    sct_entries: Vec<SctSummary>,
    ocsp_urls: Vec<String>,
    ca_issuer_urls: Vec<String>,
    crl_urls: Vec<String>,
    delta_crl_urls: Vec<String>,
}

#[allow(clippy::too_many_lines)] // A single extension dispatch covers the certificate inventory.
fn extension_facts(certificate: &Certificate<'_>) -> Result<ExtensionFacts, ProbeError> {
    let mut facts = ExtensionFacts {
        san_dns: Vec::new(),
        san_present: false,
        san_ip: Vec::new(),
        name_constraints: None,
        name_constraints_unchecked: false,
        basic_constraints_ca: None,
        path_length: None,
        key_usage: None,
        extended_key_usage: None,
        certificate_policies: None,
        policy_constraints: None,
        inhibit_any_policy: None,
        policy_mappings: Vec::new(),
        sct_count: 0,
        sct_log_ids: Vec::new(),
        sct_entries: Vec::new(),
        ocsp_urls: Vec::new(),
        ca_issuer_urls: Vec::new(),
        crl_urls: Vec::new(),
        delta_crl_urls: Vec::new(),
    };
    let Some(extensions_tlv) = certificate.tbs().extensions() else {
        return Ok(facts);
    };

    let mut extensions = Extensions::parse(extensions_tlv)?;
    while let Some(extension) = extensions.next_extension()? {
        match extension.oid() {
            oid::SUBJECT_ALT_NAME => {
                facts.san_present = true;
                let alt_names = SubjectAltName::parse(extension.value())?;
                for name in alt_names.names() {
                    match name.kind() {
                        GeneralNameKind::Dns if name.value().len() <= MAX_FIELD_BYTES => {
                            if let Ok(text) = str::from_utf8(name.value()) {
                                facts.san_dns.push(text.to_owned());
                            }
                        }
                        GeneralNameKind::IpAddress => {
                            facts.san_ip.push(name.value().to_vec());
                        }
                        _ => {}
                    }
                }
            }
            oid::NAME_CONSTRAINTS => match NameConstraints::parse(extension.value()) {
                Ok(constraints) => {
                    facts.name_constraints = Some(summarize_name_constraints(&constraints));
                }
                Err(CoreError::UnsupportedKey) => facts.name_constraints_unchecked = true,
                Err(error) => return Err(ProbeError::Tls(error)),
            },
            oid::BASIC_CONSTRAINTS => {
                let constraints = BasicConstraints::parse(extension.value())?;
                facts.basic_constraints_ca = Some(constraints.is_ca());
                facts.path_length = constraints.path_length();
            }
            oid::KEY_USAGE => {
                facts.key_usage = Some(KeyUsage::parse(extension.value())?);
            }
            oid::EXTENDED_KEY_USAGE => {
                facts.extended_key_usage = Some(ExtendedKeyUsage::parse(extension.value())?);
            }
            oid::CERTIFICATE_POLICIES => {
                let policies = CertificatePolicies::parse(extension.value())?;
                let mut oids = Vec::new();
                let mut qualifiers = Vec::new();
                for (index, policy) in policies.policies().iter().enumerate() {
                    oids.push(policy.to_vec());
                    let mut list = Vec::new();
                    for slot in 0..policies.qualifier_count_for(index) {
                        if let Some((oid, value)) = policies.qualifier(index, slot) {
                            list.push(PolicyQualifierSummary {
                                oid: oid.to_vec(),
                                value: value.to_vec(),
                            });
                        }
                    }
                    qualifiers.push(list);
                }
                facts.certificate_policies = Some(CertificatePoliciesSummary {
                    oids,
                    qualifiers,
                    has_any_policy: policies.has_any_policy(),
                });
            }
            oid::POLICY_CONSTRAINTS => {
                let constraints = PolicyConstraints::parse(extension.value())?;
                facts.policy_constraints = Some(PolicyConstraintsSummary {
                    require_explicit_policy: constraints.require_explicit_policy(),
                    inhibit_policy_mapping: constraints.inhibit_policy_mapping(),
                });
            }
            oid::INHIBIT_ANY_POLICY => {
                facts.inhibit_any_policy = Some(parse_inhibit_any_policy(extension.value())?);
            }
            oid::POLICY_MAPPINGS => {
                let mappings = PolicyMappings::parse(extension.value())?;
                for mapping in mappings.mappings().iter().flatten() {
                    facts.policy_mappings.push(PolicyMappingSummary {
                        issuer: mapping.issuer().to_vec(),
                        subject: mapping.subject().to_vec(),
                    });
                }
            }
            oid::SIGNED_CERTIFICATE_TIMESTAMP_LIST => {
                let mut list = SctList::parse(extension.value())?;
                while let Some(sct) = list.next_sct()? {
                    facts.sct_count = facts.sct_count.saturating_add(1);
                    if let Ok(log_id) = sct.log_id().try_into() {
                        facts.sct_log_ids.push(log_id);
                        facts.sct_entries.push(SctSummary {
                            version: sct.version(),
                            log_id,
                            timestamp: sct.timestamp(),
                            extensions: sct.extensions().to_vec(),
                            hash_algorithm: sct.hash_algorithm(),
                            signature_algorithm: sct.signature_algorithm(),
                            signature: sct.signature().to_vec(),
                        });
                    }
                }
            }
            oid::AUTHORITY_INFO_ACCESS => {
                let aia = AuthorityInfoAccess::parse(extension.value())?;
                for entry in aia.entries().iter().flatten() {
                    if entry.location().kind() != GeneralNameKind::Uri
                        || entry.location().value().len() > MAX_FIELD_BYTES
                    {
                        continue;
                    }
                    if let Ok(url) = str::from_utf8(entry.location().value()) {
                        if entry.method() == oid::ID_AD_OCSP {
                            facts.ocsp_urls.push(url.to_owned());
                        } else if entry.method() == oid::ID_AD_CA_ISSUERS {
                            facts.ca_issuer_urls.push(url.to_owned());
                        }
                    }
                }
            }
            oid::CRL_DISTRIBUTION_POINTS | oid::FRESHEST_CRL => {
                let points = CrlDistributionPoints::parse(extension.value())?;
                let urls = if extension.oid() == oid::FRESHEST_CRL {
                    &mut facts.delta_crl_urls
                } else {
                    &mut facts.crl_urls
                };
                for name in points.names() {
                    if name.kind() != GeneralNameKind::Uri || name.value().len() > MAX_FIELD_BYTES {
                        continue;
                    }
                    if let Ok(url) = str::from_utf8(name.value()) {
                        urls.push(url.to_owned());
                    }
                }
            }
            _ => {}
        }
    }

    Ok(facts)
}

fn summarize_name_constraints(constraints: &NameConstraints<'_>) -> NameConstraintsSummary {
    NameConstraintsSummary {
        permitted: constraints
            .permitted()
            .iter()
            .map(|name| NameConstraintEntry {
                kind: name.kind(),
                value: name.value().to_vec(),
            })
            .collect(),
        excluded: constraints
            .excluded()
            .iter()
            .map(|name| NameConstraintEntry {
                kind: name.kind(),
                value: name.value().to_vec(),
            })
            .collect(),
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
        clippy::too_many_lines,
        clippy::unreadable_literal,
        clippy::unwrap_used
    )]

    use super::{CertificateSummary, OcspStatus, ProbeError, Transcript, run_probe};
    use crate::entropy::Entropy;
    use crate::mtls::ClientAuth;
    use crate::pqc::PqcKeys;
    use crate::revocation::{RevocationStatus, RevocationStore};
    use sk3w3r_core::bytes::Reader;
    use sk3w3r_core::crypto::ecdsa::{
        ecdh_public_p256, ecdh_public_p384, ecdh_public_p521, ecdh_shared_p256, ecdh_shared_p384,
    };
    use sk3w3r_core::crypto::hmac::{hmac_sha256, hmac_sha384};
    use sk3w3r_core::crypto::ml_kem::{ParameterSet, encaps_internal};
    use sk3w3r_core::crypto::x25519::x25519;
    use sk3w3r_core::limits::{MAX_HANDSHAKE_BYTES, MAX_TLS_RECORD_PAYLOAD};
    use sk3w3r_core::wire::tls::client_hello::{
        KeyShareInput, Probe, write_client_hello, write_client_hello_hrr, write_tls13_client_hello,
        write_tls13_client_hello_hrr,
    };
    use sk3w3r_core::wire::tls::handshake::{Handshake, HandshakeType};
    use sk3w3r_core::wire::tls::record::Record;
    use sk3w3r_core::wire::tls::tls13::{derive_handshake_keys, encrypt_record};
    use sk3w3r_core::wire::tls::version::ProtocolVersion;
    use sk3w3r_core::x509::cert::Certificate;
    use sk3w3r_core::x509::oid;
    use std::io::{self, Cursor, Read, Write};
    use std::path::Path;
    use std::vec::Vec;

    struct Scripted {
        input: Cursor<Vec<u8>>,
        output: Vec<u8>,
    }

    impl Scripted {
        fn new(input: Vec<u8>) -> Self {
            Self {
                input: Cursor::new(input),
                output: Vec::new(),
            }
        }
    }

    impl Read for Scripted {
        fn read(&mut self, buffer: &mut [u8]) -> io::Result<usize> {
            self.input.read(buffer)
        }
    }

    impl Write for Scripted {
        fn write(&mut self, buffer: &[u8]) -> io::Result<usize> {
            self.output.extend_from_slice(buffer);
            Ok(buffer.len())
        }

        fn flush(&mut self) -> io::Result<()> {
            Ok(())
        }
    }

    fn u24(value: usize) -> [u8; 3] {
        let bytes = u32::try_from(value).expect("u24 value").to_be_bytes();
        [bytes[1], bytes[2], bytes[3]]
    }

    fn handshake(message_type: u8, body: &[u8]) -> Vec<u8> {
        let mut output = Vec::new();
        output.push(message_type);
        output.extend_from_slice(&u24(body.len()));
        output.extend_from_slice(body);
        output
    }

    fn record(content_type: u8, payload: &[u8]) -> Vec<u8> {
        let mut output = Vec::new();
        output.push(content_type);
        output.extend_from_slice(&0x0301_u16.to_be_bytes());
        output.extend_from_slice(
            &u16::try_from(payload.len())
                .expect("payload length")
                .to_be_bytes(),
        );
        output.extend_from_slice(payload);
        output
    }

    fn extension(extension_type: u16, data: &[u8]) -> Vec<u8> {
        let mut output = Vec::new();
        output.extend_from_slice(&extension_type.to_be_bytes());
        output.extend_from_slice(
            &u16::try_from(data.len())
                .expect("extension length")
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
                .expect("extensions length")
                .to_be_bytes(),
        );
        output.extend_from_slice(&content);
        output
    }

    fn tls12_server_hello() -> Vec<u8> {
        let mut body = Vec::new();
        body.extend_from_slice(&0x0303_u16.to_be_bytes());
        body.extend_from_slice(&[0x11; 32]);
        body.push(0);
        body.extend_from_slice(&0xc02f_u16.to_be_bytes());
        body.push(0);
        handshake(2, &body)
    }

    fn tls13_server_hello(random: &[u8]) -> Vec<u8> {
        let mut key_share = Vec::new();
        key_share.extend_from_slice(&0x11ec_u16.to_be_bytes());
        key_share.extend_from_slice(&32_u16.to_be_bytes());
        key_share.extend_from_slice(&[0xaa; 32]);
        let extensions =
            wrap_extensions(&[extension(43, &[0x03, 0x04]), extension(51, &key_share)]);

        let mut body = Vec::new();
        body.extend_from_slice(&0x0303_u16.to_be_bytes());
        body.extend_from_slice(random);
        body.push(0);
        body.extend_from_slice(&0x1301_u16.to_be_bytes());
        body.push(0);
        body.extend_from_slice(&extensions);
        handshake(2, &body)
    }

    fn tls13_hrr_for_p384(cookie: &[u8]) -> Vec<u8> {
        let supported_versions = extension(43, &[0x03, 0x04]);
        let key_share = extension(51, &[0x00, 0x18]);
        let cookie = {
            let mut value = Vec::with_capacity(2_usize.saturating_add(cookie.len()));
            value.extend_from_slice(
                &u16::try_from(cookie.len())
                    .expect("cookie length")
                    .to_be_bytes(),
            );
            value.extend_from_slice(cookie);
            extension(44, &value)
        };
        let extensions = wrap_extensions(&[supported_versions, key_share, cookie]);
        let mut body = Vec::new();
        body.extend_from_slice(&0x0303_u16.to_be_bytes());
        body.extend_from_slice(&[
            0xcf, 0x21, 0xad, 0x74, 0xe5, 0x9a, 0x61, 0x11, 0xbe, 0x1d, 0x8c, 0x02, 0x1e, 0x65,
            0xb8, 0x91, 0xc2, 0xa2, 0x11, 0x16, 0x7a, 0xbb, 0x8c, 0x5e, 0x07, 0x9e, 0x09, 0xe2,
            0xc8, 0xa8, 0x33, 0x9c,
        ]);
        body.push(0);
        body.extend_from_slice(&0x1301_u16.to_be_bytes());
        body.push(0);
        body.extend_from_slice(&extensions);
        handshake(2, &body)
    }

    fn tls13_server_hello_for_p384(server_public: &[u8; 97], cipher_suite: u16) -> Vec<u8> {
        let mut key_share = Vec::new();
        key_share.extend_from_slice(&0x0018_u16.to_be_bytes());
        key_share.extend_from_slice(&97_u16.to_be_bytes());
        key_share.extend_from_slice(server_public);
        let extensions =
            wrap_extensions(&[extension(43, &[0x03, 0x04]), extension(51, &key_share)]);
        let mut body = Vec::new();
        body.extend_from_slice(&0x0303_u16.to_be_bytes());
        body.extend_from_slice(&[0x66; 32]);
        body.push(0);
        body.extend_from_slice(&cipher_suite.to_be_bytes());
        body.push(0);
        body.extend_from_slice(&extensions);
        handshake(2, &body)
    }

    fn tls13_server_hello_for(server_public: &[u8; 32], cipher_suite: u16) -> Vec<u8> {
        let mut key_share = Vec::new();
        key_share.extend_from_slice(&0x001d_u16.to_be_bytes());
        key_share.extend_from_slice(&32_u16.to_be_bytes());
        key_share.extend_from_slice(server_public);
        let extensions =
            wrap_extensions(&[extension(43, &[0x03, 0x04]), extension(51, &key_share)]);

        let mut body = Vec::new();
        body.extend_from_slice(&0x0303_u16.to_be_bytes());
        body.extend_from_slice(&[0x44; 32]);
        body.push(0);
        body.extend_from_slice(&cipher_suite.to_be_bytes());
        body.push(0);
        body.extend_from_slice(&extensions);
        handshake(2, &body)
    }

    fn tls13_chacha_server_hello(server_public: &[u8; 32]) -> Vec<u8> {
        tls13_server_hello_for(server_public, 0x1303)
    }

    fn tls13_hrr_for_group(group: u16, cookie: &[u8]) -> Vec<u8> {
        let supported_versions = extension(43, &[0x03, 0x04]);
        let key_share = extension(51, &group.to_be_bytes());
        let cookie = {
            let mut value = Vec::with_capacity(2_usize.saturating_add(cookie.len()));
            value.extend_from_slice(
                &u16::try_from(cookie.len())
                    .expect("cookie length")
                    .to_be_bytes(),
            );
            value.extend_from_slice(cookie);
            extension(44, &value)
        };
        let extensions = wrap_extensions(&[supported_versions, key_share, cookie]);
        let mut body = Vec::new();
        body.extend_from_slice(&0x0303_u16.to_be_bytes());
        body.extend_from_slice(&[
            0xcf, 0x21, 0xad, 0x74, 0xe5, 0x9a, 0x61, 0x11, 0xbe, 0x1d, 0x8c, 0x02, 0x1e, 0x65,
            0xb8, 0x91, 0xc2, 0xa2, 0x11, 0x16, 0x7a, 0xbb, 0x8c, 0x5e, 0x07, 0x9e, 0x09, 0xe2,
            0xc8, 0xa8, 0x33, 0x9c,
        ]);
        body.push(0);
        body.extend_from_slice(&0x1301_u16.to_be_bytes());
        body.push(0);
        body.extend_from_slice(&extensions);
        handshake(2, &body)
    }

    fn tls13_server_hello_for_group(group: u16, server_share: &[u8], cipher_suite: u16) -> Vec<u8> {
        let mut key_share = Vec::new();
        key_share.extend_from_slice(&group.to_be_bytes());
        key_share.extend_from_slice(
            &u16::try_from(server_share.len())
                .expect("share length")
                .to_be_bytes(),
        );
        key_share.extend_from_slice(server_share);
        let extensions =
            wrap_extensions(&[extension(43, &[0x03, 0x04]), extension(51, &key_share)]);

        let mut body = Vec::new();
        body.extend_from_slice(&0x0303_u16.to_be_bytes());
        body.extend_from_slice(&[0x45; 32]);
        body.push(0);
        body.extend_from_slice(&cipher_suite.to_be_bytes());
        body.push(0);
        body.extend_from_slice(&extensions);
        handshake(2, &body)
    }

    fn encrypted_records(
        keys: &sk3w3r_core::wire::tls::tls13::HandshakeKeys,
        messages: &[Vec<u8>],
        sequence: &mut u64,
    ) -> Vec<u8> {
        let mut output = Vec::new();
        for message in messages {
            let mut inner = message.clone();
            inner.push(22);
            let length = inner.len().saturating_add(16);
            let mut header = [23_u8, 0x03, 0x03, 0, 0];
            let length_bytes = u16::try_from(length)
                .expect("encrypted length")
                .to_be_bytes();
            header[3] = length_bytes[0];
            header[4] = length_bytes[1];
            let mut ciphertext = vec![0_u8; length];
            encrypt_record(keys.server(), *sequence, &header, &inner, &mut ciphertext)
                .expect("encrypt record");
            output.extend_from_slice(&header);
            output.extend_from_slice(&ciphertext);
            *sequence = sequence.saturating_add(1);
        }
        output
    }

    fn der_length(output: &mut Vec<u8>, length: usize) {
        if length < 0x80 {
            output.push(u8::try_from(length).expect("short length"));
            return;
        }
        let bytes = length.to_be_bytes();
        let first = bytes
            .iter()
            .position(|byte| *byte != 0)
            .unwrap_or_else(|| bytes.len().saturating_sub(1));
        let significant = &bytes[first..];
        output.push(0x80 | u8::try_from(significant.len()).expect("length octets"));
        output.extend_from_slice(significant);
    }

    fn der_tlv(tag: u8, value: &[u8]) -> Vec<u8> {
        let mut output = Vec::new();
        output.push(tag);
        der_length(&mut output, value.len());
        output.extend_from_slice(value);
        output
    }

    fn der_concat(parts: &[Vec<u8>]) -> Vec<u8> {
        let mut output = Vec::new();
        for part in parts {
            output.extend_from_slice(part);
        }
        output
    }

    fn der_seq(value: &[u8]) -> Vec<u8> {
        der_tlv(0x30, value)
    }

    fn der_set(value: &[u8]) -> Vec<u8> {
        der_tlv(0x31, value)
    }

    fn der_oid(value: &[u8]) -> Vec<u8> {
        der_tlv(0x06, value)
    }

    fn der_integer(value: &[u8]) -> Vec<u8> {
        der_tlv(0x02, value)
    }

    fn der_null() -> Vec<u8> {
        der_tlv(0x05, &[])
    }

    fn der_utf8(value: &str) -> Vec<u8> {
        der_tlv(0x0c, value.as_bytes())
    }

    fn der_utc(value: &str) -> Vec<u8> {
        der_tlv(0x17, value.as_bytes())
    }

    fn der_bit_string(unused_bits: u8, value: &[u8]) -> Vec<u8> {
        let mut content = Vec::new();
        content.push(unused_bits);
        content.extend_from_slice(value);
        der_tlv(0x03, &content)
    }

    fn test_certificate() -> Vec<u8> {
        let algorithm = der_seq(&der_concat(&[der_oid(oid::SHA256_WITH_RSA), der_null()]));
        let name = der_seq(&der_set(&der_seq(&der_concat(&[
            der_oid(oid::COMMON_NAME),
            der_utf8("example.com"),
        ]))));
        let validity = der_seq(&der_concat(&[
            der_utc("250101000000Z"),
            der_utc("260101000000Z"),
        ]));
        let spki_algorithm = der_seq(&der_concat(&[der_oid(oid::RSA_ENCRYPTION), der_null()]));
        let spki = der_seq(&der_concat(&[
            spki_algorithm,
            der_bit_string(0, &[0x30, 0x00]),
        ]));
        let tbs = der_seq(&der_concat(&[
            der_integer(&[1]),
            algorithm.clone(),
            name.clone(),
            validity,
            name,
            spki,
        ]));

        der_seq(&der_concat(&[tbs, algorithm, der_bit_string(0, &[0xaa])]))
    }

    fn certificate_message() -> Vec<u8> {
        let certificate = test_certificate();
        let mut list = Vec::new();
        list.extend_from_slice(&u24(certificate.len()));
        list.extend_from_slice(&certificate);
        let mut body = Vec::new();
        body.extend_from_slice(&u24(list.len()));
        body.extend_from_slice(&list);
        handshake(11, &body)
    }

    fn certificate_probe_input() -> Vec<u8> {
        let mut input = record(22, &tls12_server_hello());
        input.extend_from_slice(&record(22, &certificate_message()));
        input
    }

    #[test]
    fn decrypts_tls13_certificate_flight() {
        for cipher_suite in [0x1301_u16, 0x1302, 0x1303] {
            let client_secret = [0x11_u8; 32];
            let mut base = [0_u8; 32];
            base[0] = 9;
            let client_public = x25519(&client_secret, &base);
            let server_secret = [0x22_u8; 32];
            let server_public = x25519(&server_secret, &base);
            let secrets =
                super::Tls13Secrets::new(client_secret, [0x44; 32], [0x44; 48], [0x44; 66]);
            let public_p256 = ecdh_public_p256(&secrets.p256).expect("p256");
            let public_p384 = ecdh_public_p384(&secrets.p384).expect("p384");
            let public_p521 = ecdh_public_p521(&secrets.p521).expect("p521");

            let mut hello_buffer = [0_u8; 2_048];
            let hello_len = write_tls13_client_hello(
                Some("example.com"),
                &[0x33; 32],
                &[
                    KeyShareInput::new(0x001d, &client_public),
                    KeyShareInput::new(0x0017, &public_p256),
                    KeyShareInput::new(0x0018, &public_p384),
                    KeyShareInput::new(0x0019, &public_p521),
                ],
                &mut hello_buffer,
            )
            .expect("client hello");
            let client_hello = hello_buffer.get(..hello_len).expect("hello bytes").to_vec();
            let server_hello = tls13_server_hello_for(&server_public, cipher_suite);

            let mut transcript = Transcript::new();
            transcript.update(client_hello.get(5..).expect("handshake bytes"));
            transcript.update(&server_hello);
            let transcript_hash = transcript.hash(cipher_suite);
            let shared = x25519(&server_secret, &client_public);
            let keys =
                derive_handshake_keys(cipher_suite, &shared, &transcript_hash).expect("keys");

            let certificate = test_certificate();
            let mut entry = Vec::new();
            entry.extend_from_slice(&u24(certificate.len()));
            entry.extend_from_slice(&certificate);
            entry.extend_from_slice(&[0, 0]);
            let mut certificate_body = Vec::new();
            certificate_body.push(0);
            certificate_body.extend_from_slice(&u24(entry.len()));
            certificate_body.extend_from_slice(&entry);

            let encrypted_extensions = handshake(8, &[0, 0]);
            let certificate_message = handshake(11, &certificate_body);
            let certificate_verify = handshake(15, &[0x08, 0x04, 0x00, 0x00]);

            transcript.update(&encrypted_extensions);
            transcript.update(&certificate_message);
            transcript.update(&certificate_verify);
            let transcript_before_finished = transcript.hash(cipher_suite);
            let finished_mac = if cipher_suite == 0x1302 {
                hmac_sha384(keys.server_finished(), &transcript_before_finished).to_vec()
            } else {
                hmac_sha256(keys.server_finished(), &transcript_before_finished).to_vec()
            };
            let finished = handshake(20, &finished_mac);

            let mut sequence = 0_u64;
            let mut input = record(22, &server_hello);
            input.extend_from_slice(&encrypted_records(
                &keys,
                &[
                    encrypted_extensions,
                    certificate_message,
                    certificate_verify,
                    finished,
                ],
                &mut sequence,
            ));

            let mut stream = Scripted::new(input);
            let outcome = run_probe(
                &mut stream,
                Probe::Tls13Certificate,
                Some("example.com"),
                &[0x33; 32],
                None,
                Some(&secrets),
            )
            .expect("probe");

            assert!(outcome.finished_verified());
            let hello = outcome.server_hello().expect("server hello");
            assert_eq!(hello.selected_version(), ProtocolVersion::TLS_1_3);
            assert_eq!(hello.cipher_suite(), cipher_suite);
            assert_eq!(outcome.certificates().len(), 1);
            assert_eq!(outcome.certificates()[0].subject_cn(), Some("example.com"));
            assert_eq!(outcome.records(), 5);
        }
    }

    #[test]
    fn tls13_rejects_modified_finished() {
        let client_secret = [0x31_u8; 32];
        let mut base = [0_u8; 32];
        base[0] = 9;
        let client_public = x25519(&client_secret, &base);
        let server_secret = [0x32_u8; 32];
        let server_public = x25519(&server_secret, &base);

        let mut hello_buffer = [0_u8; 2_048];
        let hello_len = write_client_hello(
            Probe::Tls13Certificate,
            None,
            &[0x34; 32],
            Some(KeyShareInput::new(0x001d, &client_public)),
            &mut hello_buffer,
        )
        .expect("client hello");
        let client_hello = hello_buffer.get(..hello_len).expect("hello bytes").to_vec();
        let server_hello = tls13_chacha_server_hello(&server_public);

        let mut transcript = Transcript::new();
        transcript.update(client_hello.get(5..).expect("handshake bytes"));
        transcript.update(&server_hello);
        let transcript_hash = transcript.hash(0x1303);
        let shared = x25519(&server_secret, &client_public);
        let keys = derive_handshake_keys(0x1303, &shared, &transcript_hash).expect("keys");

        let finished = handshake(20, &[0x55; 32]);
        let mut sequence = 0_u64;
        let mut input = record(22, &server_hello);
        input.extend_from_slice(&encrypted_records(&keys, &[finished], &mut sequence));

        let secrets = super::Tls13Secrets::new(client_secret, [0x55; 32], [0x55; 48], [0x55; 66]);
        let mut stream = Scripted::new(input);
        assert!(matches!(
            run_probe(
                &mut stream,
                Probe::Tls13Certificate,
                None,
                &[0x34; 32],
                None,
                Some(&secrets),
            ),
            Err(ProbeError::Tls(
                sk3w3r_core::error::Error::AuthenticationFailed
            ))
        ));
    }

    fn hex_bytes(text: &str) -> Vec<u8> {
        let mut output = vec![0_u8; text.len().saturating_div(2)];
        let written =
            sk3w3r_core::encoding::decode_hex_into(text.as_bytes(), &mut output).expect("hex");
        output.truncate(written);
        output
    }

    #[test]
    fn verifies_sct_signatures_against_log_keys() {
        use crate::ct::CtLogStore;

        let store = CtLogStore::load(Path::new("tests/fixtures/ctlog.pem")).expect("ct logs");
        let der = include_bytes!("../tests/fixtures/leaf.der");
        let certificate = Certificate::parse(der).expect("certificate");
        let mut summary =
            super::CertificateSummary::from_certificate(&certificate, der.len()).expect("summary");
        summary.der = b"sk3w3r ct test certificate der".to_vec();
        summary.sct_count = 1;
        summary.sct_log_ids = vec![[
            0x2d, 0xe4, 0x67, 0x8d, 0x26, 0xbb, 0xc7, 0x25, 0x94, 0xc1, 0xf0, 0xfd, 0x9e, 0x5f,
            0x69, 0xb5, 0x92, 0x13, 0x03, 0x2a, 0x00, 0xb8, 0x8f, 0xfd, 0xea, 0xec, 0x10, 0xe5,
            0xe5, 0x85, 0x7d, 0x5f,
        ]];
        summary.sct_entries = vec![super::SctSummary {
            version: 0,
            log_id: summary.sct_log_ids[0],
            timestamp: 1_700_000_000_123,
            extensions: Vec::new(),
            hash_algorithm: 4,
            signature_algorithm: 3,
            signature: hex_bytes(concat!(
                "3045022100a6910dcb708cc3251e76dc58b43eea7d853300c3a22a29e54ac1990a700c788b",
                "02203f0215810eb58fc89e93d7d44ef064e7cf38ad13cdb3d5c8738d85468e893083"
            )),
        }];

        assert_eq!(store.verify_scts(&summary), Some((1, 1)));
        summary.sct_entries[0].signature[0] ^= 1;
        assert_eq!(store.verify_scts(&summary), Some((0, 1)));
    }

    #[test]
    fn parses_tls_certificate_entry_scts() {
        let mut sct = Vec::new();
        sct.push(0);
        sct.extend_from_slice(&[0x11; 32]);
        sct.extend_from_slice(&1_700_000_000_123_u64.to_be_bytes());
        sct.extend_from_slice(&0_u16.to_be_bytes());
        sct.push(4);
        sct.push(3);
        sct.extend_from_slice(&3_u16.to_be_bytes());
        sct.extend_from_slice(&[0x30, 0x01, 0x00]);
        let mut list = Vec::new();
        list.extend_from_slice(
            &u16::try_from(sct.len().saturating_add(2))
                .expect("sct")
                .to_be_bytes(),
        );
        list.extend_from_slice(&u16::try_from(sct.len()).expect("sct length").to_be_bytes());
        list.extend_from_slice(&sct);
        let mut extension = Vec::new();
        extension.extend_from_slice(&18_u16.to_be_bytes());
        extension.extend_from_slice(&u16::try_from(list.len()).expect("list").to_be_bytes());
        extension.extend_from_slice(&list);
        let (_, scts) = super::parse_certificate_entry_extensions(&extension).expect("extensions");
        assert_eq!(scts.len(), 1);
        assert_eq!(scts[0].version(), 0);
        assert_eq!(scts[0].log_id(), &[0x11; 32]);
        assert_eq!(scts[0].timestamp(), 1_700_000_000_123);
        assert_eq!(scts[0].signature(), &[0x30, 0x01, 0x00]);
    }

    #[test]
    fn parses_stapled_ocsp_entry_extensions() {
        let response = vec![0x30, 0x03, 0x0a, 0x01, 0x00];
        let mut extension = Vec::new();
        extension.extend_from_slice(&5_u16.to_be_bytes());
        let length = 4_usize
            .checked_add(response.len())
            .and_then(|value| u16::try_from(value).ok())
            .expect("length");
        extension.extend_from_slice(&length.to_be_bytes());
        extension.push(1);
        let encoded = u32::try_from(response.len()).expect("response length");
        extension.extend_from_slice(&encoded.to_be_bytes()[1..]);
        extension.extend_from_slice(&response);

        assert_eq!(
            super::parse_certificate_entry_extensions(&extension)
                .expect("ocsp")
                .0,
            Some(response)
        );

        extension.push(0);
        assert!(super::parse_certificate_entry_extensions(&extension).is_err());

        let mut unsupported = extension.clone();
        *unsupported.get_mut(4).expect("status type") = 2;
        assert!(super::parse_certificate_entry_extensions(&unsupported).is_err());
    }

    #[test]
    fn checks_revocation_from_crl_fixtures() {
        const ROOT: &[u8] = include_bytes!("../tests/fixtures/crl_root.der");
        const REVOKED: &[u8] = include_bytes!("../tests/fixtures/crl_revoked_leaf.der");
        const GOOD: &[u8] = include_bytes!("../tests/fixtures/crl_good_leaf.der");

        fn summary(der: &[u8]) -> super::CertificateSummary {
            let certificate = Certificate::parse(der).expect("certificate");
            let mut summary = super::CertificateSummary::from_certificate(&certificate, der.len())
                .expect("summary");
            summary.der = der.to_vec();
            summary
        }

        let store = RevocationStore::load(Path::new("tests/fixtures/revoked.crl.pem"))
            .expect("revocation store");
        assert_eq!(
            store.check(&[summary(REVOKED), summary(ROOT)]),
            RevocationStatus::Revoked
        );
        assert_eq!(
            store.check(&[summary(GOOD), summary(ROOT)]),
            RevocationStatus::Good
        );
    }

    #[test]
    fn captures_tls12_client_certificate_request() {
        let mut input = certificate_probe_input();
        let body = vec![2, 1, 64, 0, 2, 0x04, 0x01, 0, 0];
        input.extend_from_slice(&record(22, &handshake(13, &body)));
        input.extend_from_slice(&record(22, &handshake(14, &[])));
        let mut stream = Scripted::new(input);
        let outcome = run_probe(
            &mut stream,
            Probe::CertificateRead,
            Some("example.com"),
            &[0x11; 32],
            None,
            None,
        )
        .expect("probe");
        let client_auth = outcome.client_auth().expect("client auth");
        assert_eq!(client_auth.signature_schemes(), 1);
        assert_eq!(client_auth.authorities(), 0);
    }

    #[test]
    fn parses_tls12_server_key_exchange() {
        let mut input = certificate_probe_input();
        let mut point = vec![0x04_u8];
        point.extend_from_slice(&[0x11; 64]);
        let mut body = vec![3, 0x00, 0x17, 65];
        body.extend_from_slice(&point);
        body.extend_from_slice(&[0x04, 0x01]);
        body.extend_from_slice(&[0x01, 0x00]);
        body.extend_from_slice(&[0xaa; 256]);
        input.extend_from_slice(&record(22, &handshake(12, &body)));
        input.extend_from_slice(&record(22, &handshake(14, &[])));

        let mut stream = Scripted::new(input);
        let outcome = run_probe(
            &mut stream,
            Probe::CertificateRead,
            Some("example.com"),
            &[0x11; 32],
            None,
            None,
        )
        .expect("probe");
        assert_eq!(
            outcome.key_exchange(),
            Some(super::Tls12KeyExchangeSummary::Ecdhe { group: 0x0017 })
        );
        assert_eq!(outcome.certificates().len(), 1);
    }

    #[test]
    fn builds_tls13_message_hash() {
        let hash = [0xab_u8; 48];
        let message = super::tls13_message_hash(&hash).expect("hash");
        assert_eq!(message.first(), Some(&254));
        assert_eq!(message.get(1..4), Some(&[0, 0, 48][..]));
        assert_eq!(message.get(4..), Some(&hash[..]));
    }

    #[test]
    fn verifies_tls12_server_key_exchange_signature() {
        let leaf = include_bytes!("../tests/fixtures/leaf.der");
        let mut body = vec![3, 0x00, 0x17, 65];
        body.extend_from_slice(&[0x04; 65]);
        body.extend_from_slice(&[0x04, 0x01]);
        body.extend_from_slice(&[0x01, 0x00]);
        body.extend_from_slice(&[0xaa; 256]);
        let (summary, valid) = super::summarize_server_key_exchange(
            &body,
            0xc02f,
            &[0x11; 32],
            Some(&[0x22; 32]),
            Some(leaf),
        )
        .expect("ske");
        assert_eq!(
            summary,
            super::Tls12KeyExchangeSummary::Ecdhe { group: 0x0017 }
        );
        assert_eq!(valid, Some(false));
    }

    #[test]
    fn reads_tls12_server_hello_and_certificate() {
        let mut stream = Scripted::new(certificate_probe_input());
        let outcome = run_probe(
            &mut stream,
            Probe::CertificateRead,
            Some("example.com"),
            &[0x11; 32],
            None,
            None,
        )
        .expect("probe");

        let hello = outcome.server_hello().expect("server hello");
        assert_eq!(hello.selected_version(), ProtocolVersion::TLS_1_2);
        assert_eq!(hello.cipher_suite(), 0xc02f);
        assert!(!hello.is_hello_retry_request());

        assert_eq!(outcome.certificates().len(), 1);
        let certificate = &outcome.certificates()[0];
        assert_eq!(certificate.version(), 0);
        assert_eq!(certificate.serial_hex(), "01");
        assert_eq!(certificate.subject_cn(), Some("example.com"));
        assert_eq!(certificate.issuer_cn(), Some("example.com"));
        assert_eq!(certificate.spki_algorithm(), Some("rsaEncryption"));
        assert_eq!(
            certificate.signature_algorithm(),
            Some("sha256WithRSAEncryption")
        );
        assert_eq!(certificate.san_dns().len(), 0);
        assert_eq!(certificate.der_len(), test_certificate().len());
        assert_eq!(outcome.records(), 2);
        assert_eq!(stream.output.first(), Some(&22));
    }

    #[test]
    fn decrypts_tls13_after_hello_retry_request() {
        let random = [0x33_u8; 32];
        let secrets = super::Tls13Secrets::new([0x21; 32], [0x22; 32], [0x23; 48], [0x24; 66]);
        let mut base = [0_u8; 32];
        base[0] = 9;
        let public_x25519 = x25519(&secrets.x25519, &base);
        let public_p256 = ecdh_public_p256(&secrets.p256).expect("p256");
        let public_p384 = ecdh_public_p384(&secrets.p384).expect("p384");
        let public_p521 = ecdh_public_p521(&secrets.p521).expect("p521");
        let mut hello_buffer = [0_u8; 4_096];
        let hello_len = write_tls13_client_hello(
            Some("example.com"),
            &random,
            &[
                KeyShareInput::new(0x001d, &public_x25519),
                KeyShareInput::new(0x0017, &public_p256),
                KeyShareInput::new(0x0018, &public_p384),
                KeyShareInput::new(0x0019, &public_p521),
            ],
            &mut hello_buffer,
        )
        .expect("first hello");
        let first_hello = hello_buffer.get(..hello_len).expect("hello").to_vec();

        let hrr = tls13_hrr_for_p384(b"cookie");
        let mut second_buffer = [0_u8; 4_096];
        let second_len = write_tls13_client_hello_hrr(
            Some("example.com"),
            &random,
            &[KeyShareInput::new(0x0018, &public_p384)],
            Some(b"cookie"),
            &mut second_buffer,
        )
        .expect("second hello");
        let second_hello = second_buffer.get(..second_len).expect("hello");

        let mut transcript = Transcript::new();
        transcript.update(first_hello.get(5..).expect("handshake"));
        let first_hash = transcript.hash(0x1301);
        let message_hash = super::tls13_message_hash(&first_hash).expect("message hash");
        let mut transcript = Transcript::new();
        transcript.update(&message_hash);
        transcript.update(&hrr);
        transcript.update(second_hello.get(5..).expect("handshake"));

        let server_secret = [0x77_u8; 48];
        let server_public = ecdh_public_p384(&server_secret).expect("server public");
        let final_hello = tls13_server_hello_for_p384(&server_public, 0x1301);
        transcript.update(&final_hello);
        let shared = ecdh_shared_p384(&server_secret, &public_p384).expect("shared");
        let transcript_hash = transcript.hash(0x1301);
        let keys = derive_handshake_keys(0x1301, &shared, &transcript_hash).expect("keys");
        let before_finished = transcript.hash(0x1301);
        let finished_mac = hmac_sha256(keys.server_finished(), &before_finished).to_vec();
        let finished = handshake(20, &finished_mac);

        let mut sequence = 0_u64;
        let mut input = record(22, &hrr);
        input.extend_from_slice(&record(22, &final_hello));
        input.extend_from_slice(&encrypted_records(&keys, &[finished], &mut sequence));

        let mut stream = Scripted::new(input);
        let result = run_probe(
            &mut stream,
            Probe::Tls13Certificate,
            Some("example.com"),
            &random,
            None,
            Some(&secrets),
        );
        assert_eq!(
            stream.output.get(..first_hello.len()),
            Some(first_hello.as_slice())
        );
        assert_eq!(stream.output.get(first_hello.len()..), Some(second_hello));
        let outcome = result.expect("probe");
        assert!(outcome.hello_retry());
        assert!(outcome.finished_verified());
        let hello = outcome.server_hello().expect("server hello");
        assert_eq!(hello.key_share_group(), Some(0x0018));
    }

    #[test]
    fn ech_probe_sends_second_client_hello_after_hrr() {
        let encoded = "AMD+DQA8DAAgACAzvr7/HCsCYQDCIeA787FRaAd5xp+xtwyPoQhtCMisPQAEAAEAAQANY292ZXIuZGVmby5pZQAA/g0APGkAIAAgARHhJilPZW+Aibu+0HIxDVk2xLY2LKk2Wim82jfG7RcABAABAAEADWNvdmVyLmRlZm8uaWUAAP4NADzZACAAIAZCi2HXaTCJdx3g6mKfGtUFaSs+M9AfUVQ2lXiVpgQVAAQAAQABAA1jb3Zlci5kZWZvLmllAAA=";
        let mut decoded = std::vec![0_u8; 512];
        let length = sk3w3r_core::encoding::base64::decode_into(encoded.as_bytes(), &mut decoded)
            .expect("base64");
        let list = crate::ech::EchConfigList::parse(decoded.get(..length).expect("config"))
            .expect("config list");
        let config = list.select_supported().expect("config");
        let secrets = super::Tls13Secrets::new([0x21; 32], [0x22; 32], [0x23; 48], [0x24; 66])
            .with_ech_retry_secrets([0x66; 32], [0x77; 32], [0x88; 32]);
        let hrr = tls13_hrr_for_group(0x0017, b"cookie");
        let input = record(22, &hrr);
        let mut stream = Scripted::new(input);
        let result = super::run_ech_probe_with(
            &mut stream,
            "defo.ie",
            config,
            &secrets,
            &[0x33; 32],
            &[0x44; 32],
            &[0x55; 32],
        );
        let _ = result;
        let mut offset = 0_usize;
        let mut records = 0_usize;
        while offset.saturating_add(5) <= stream.output.len() {
            let header = stream
                .output
                .get(offset..offset.saturating_add(5))
                .expect("header");
            let length = usize::from(u16::from_be_bytes([header[3], header[4]]));
            offset = offset.saturating_add(5).saturating_add(length);
            records = records.saturating_add(1);
        }
        assert_eq!(records, 2);
        assert!(
            stream
                .output
                .windows(b"cookie".len())
                .any(|window| window == b"cookie")
        );
        let payload_at = |offset: &mut usize| {
            let header = stream
                .output
                .get(*offset..offset.saturating_add(5))
                .expect("record header");
            let length = usize::from(u16::from_be_bytes([header[3], header[4]]));
            let start = offset.saturating_add(5);
            let payload = stream
                .output
                .get(start..start.saturating_add(length))
                .expect("record payload");
            *offset = start.saturating_add(length);
            payload
        };
        let mut offset = 0_usize;
        let first_payload = payload_at(&mut offset);
        let second_payload = payload_at(&mut offset);
        assert_ne!(first_payload, second_payload);
    }

    #[test]
    fn ech_retry_material_never_reuses_first_hello_secrets() {
        let configured = super::Tls13Secrets::new([0x21; 32], [0x22; 32], [0x23; 48], [0x24; 66])
            .with_ech_retry_secrets([0x66; 32], [0x77; 32], [0x88; 32]);
        assert_eq!(
            super::ech_retry_material(&configured, &[0x33; 32], &[0x44; 32], &[0x55; 32]),
            ([0x66; 32], [0x77; 32], [0x88; 32])
        );
        let repeated = super::Tls13Secrets::new([0x21; 32], [0x22; 32], [0x23; 48], [0x24; 66])
            .with_ech_retry_secrets([0x33; 32], [0x44; 32], [0x55; 32]);
        let (outer, inner, hpke) =
            super::ech_retry_material(&repeated, &[0x33; 32], &[0x44; 32], &[0x55; 32]);
        assert_ne!(outer, [0x33; 32]);
        assert_ne!(inner, [0x44; 32]);
        assert_ne!(hpke, [0x55; 32]);
        let derived = super::Tls13Secrets::new([0x21; 32], [0x22; 32], [0x23; 48], [0x24; 66]);
        let (outer, inner, hpke) =
            super::ech_retry_material(&derived, &[0x33; 32], &[0x44; 32], &[0x55; 32]);
        assert_ne!(outer, [0x33; 32]);
        assert_ne!(inner, [0x44; 32]);
        assert_ne!(hpke, [0x55; 32]);
    }

    #[test]
    fn ech_probe_rejects_hrr_group_not_offered() {
        let encoded = "AMD+DQA8DAAgACAzvr7/HCsCYQDCIeA787FRaAd5xp+xtwyPoQhtCMisPQAEAAEAAQANY292ZXIuZGVmby5pZQAA/g0APGkAIAAgARHhJilPZW+Aibu+0HIxDVk2xLY2LKk2Wim82jfG7RcABAABAAEADWNvdmVyLmRlZm8uaWUAAP4NADzZACAAIAZCi2HXaTCJdx3g6mKfGtUFaSs+M9AfUVQ2lXiVpgQVAAQAAQABAA1jb3Zlci5kZWZvLmllAAA=";
        let mut decoded = std::vec![0_u8; 512];
        let length = sk3w3r_core::encoding::base64::decode_into(encoded.as_bytes(), &mut decoded)
            .expect("base64");
        let list = crate::ech::EchConfigList::parse(decoded.get(..length).expect("config"))
            .expect("config list");
        let config = list.select_supported().expect("config");
        let secrets = super::Tls13Secrets::new([0x21; 32], [0x22; 32], [0x23; 48], [0x24; 66])
            .with_ech_secrets([0x44; 32], [0x55; 32])
            .with_ech_retry_secrets([0x66; 32], [0x77; 32], [0x88; 32]);
        let hrr = tls13_hrr_for_group(0x0018, b"cookie");
        let mut stream = Scripted::new(record(22, &hrr));
        let result = super::run_ech_probe_with(
            &mut stream,
            "defo.ie",
            config,
            &secrets,
            &[0x33; 32],
            &[0x44; 32],
            &[0x55; 32],
        );
        assert!(matches!(result, Err(ProbeError::Unsupported(_))));
    }

    #[test]
    fn ech_hrr_acceptance_verifies_finished_and_inner_transcript() {
        let encoded = "AMD+DQA8DAAgACAzvr7/HCsCYQDCIeA787FRaAd5xp+xtwyPoQhtCMisPQAEAAEAAQANY292ZXIuZGVmby5pZQAA/g0APGkAIAAgARHhJilPZW+Aibu+0HIxDVk2xLY2LKk2Wim82jfG7RcABAABAAEADWNvdmVyLmRlZm8uaWUAAP4NADzZACAAIAZCi2HXaTCJdx3g6mKfGtUFaSs+M9AfUVQ2lXiVpgQVAAQAAQABAA1jb3Zlci5kZWZvLmllAAA=";
        let mut decoded = std::vec![0_u8; 512];
        let length = sk3w3r_core::encoding::base64::decode_into(encoded.as_bytes(), &mut decoded)
            .expect("base64");
        let list = crate::ech::EchConfigList::parse(decoded.get(..length).expect("config"))
            .expect("config list");
        let config = list.select_supported().expect("config");
        let secrets = super::Tls13Secrets::new([0x21; 32], [0x22; 32], [0x23; 48], [0x24; 66])
            .with_ech_secrets([0x44; 32], [0x55; 32])
            .with_ech_retry_secrets([0x66; 32], [0x77; 32], [0x88; 32]);
        let x25519_public = x25519(&secrets.x25519, &super::X25519_BASE_POINT);
        let first = crate::ech::build(
            config,
            "defo.ie",
            &[0x33; 32],
            &[0x44; 32],
            &x25519_public,
            &[0x55; 32],
            &[b"h2", b"http/1.1"],
        )
        .expect("first hello");
        let p256_public = ecdh_public_p256(&secrets.p256).expect("p256 public");
        let second = crate::ech::build_with_share(
            config,
            "defo.ie",
            &[0x66; 32],
            &[0x77; 32],
            KeyShareInput::new(0x0017, &p256_public),
            Some(b"cookie"),
            &[0x88; 32],
            &[b"h2", b"http/1.1"],
        )
        .expect("second hello");

        let hrr = tls13_hrr_for_group(0x0017, b"cookie");
        let mut first_inner = Transcript::new();
        first_inner.update(first.inner_handshake());
        let first_hash = first_inner.hash(0x1301);
        let message_hash = super::tls13_message_hash(&first_hash).expect("message hash");
        let mut transcript = Transcript::new();
        transcript.update(&message_hash);
        transcript.update(&hrr);
        transcript.update(second.inner_handshake());

        let server_secret = [0x99_u8; 32];
        let server_public = ecdh_public_p256(&server_secret).expect("server public");
        let mut server_hello = tls13_server_hello_for_group(0x0017, &server_public, 0x1301);
        let mut modified = server_hello.clone();
        modified[30..38].fill(0);
        let mut confirmation_input = Vec::new();
        confirmation_input.extend_from_slice(second.inner_handshake());
        confirmation_input.extend_from_slice(&modified);
        let confirmation_hash = sk3w3r_core::crypto::sha256::sha256(&confirmation_input);
        let confirmation_secret =
            sk3w3r_core::crypto::hkdf::hkdf_extract(&[0_u8; 32], second.inner_random());
        let mut confirmation = [0_u8; 8];
        sk3w3r_core::wire::tls::tls13::expand_label(
            &confirmation_secret,
            b"ech accept confirmation",
            &confirmation_hash,
            &mut confirmation,
        )
        .expect("confirmation");
        server_hello[30..38].copy_from_slice(&confirmation);
        transcript.update(&server_hello);

        let shared = ecdh_shared_p256(&server_secret, &p256_public).expect("shared");
        let transcript_hash = transcript.hash(0x1301);
        let keys = derive_handshake_keys(0x1301, &shared, &transcript_hash).expect("keys");
        let finished_mac = hmac_sha256(keys.server_finished(), &transcript_hash).to_vec();
        let finished = handshake(20, &finished_mac);
        let mut sequence = 0_u64;
        let mut input = record(22, &hrr);
        input.extend_from_slice(&record(22, &server_hello));
        input.extend_from_slice(&encrypted_records(&keys, &[finished], &mut sequence));

        let mut stream = Scripted::new(input);
        let outcome = super::run_ech_probe_with(
            &mut stream,
            "defo.ie",
            config,
            &secrets,
            &[0x33; 32],
            &[0x44; 32],
            &[0x55; 32],
        )
        .expect("probe");
        assert!(outcome.hello_retry());
        assert!(outcome.finished_verified());
        let ech = outcome.ech().expect("ech outcome");
        assert_eq!(ech.status(), crate::ech::EchStatus::Accepted);
        assert_eq!(ech.config_id(), Some(0x0c));
    }

    #[test]
    fn tls13_probe_presents_client_certificate_when_requested() {
        let secrets = super::Tls13Secrets::new([0x21; 32], [0x22; 32], [0x23; 48], [0x24; 66]);
        let server_secret = [0x66_u8; 32];
        let mut base = [0_u8; 32];
        base[0] = 9;
        let server_public = x25519(&server_secret, &base);
        let client_public = x25519(&secrets.x25519, &base);
        let shared = x25519(&server_secret, &client_public);
        let random = [0x33_u8; 32];
        let server_hello = tls13_server_hello_for(&server_public, 0x1301);

        let public_p256 = ecdh_public_p256(&secrets.p256).expect("p256");
        let public_p384 = ecdh_public_p384(&secrets.p384).expect("p384");
        let public_p521 = ecdh_public_p521(&secrets.p521).expect("p521");
        let mut hello = [0_u8; 8_192];
        let hello_length = write_tls13_client_hello(
            Some("example.com"),
            &random,
            &[
                KeyShareInput::new(0x001d, &client_public),
                KeyShareInput::new(0x0017, &public_p256),
                KeyShareInput::new(0x0018, &public_p384),
                KeyShareInput::new(0x0019, &public_p521),
            ],
            &mut hello,
        )
        .expect("client hello");
        let client_hello = hello.get(..hello_length).expect("hello").to_vec();

        let mut transcript = super::Transcript::new();
        transcript.update(client_hello.get(5..).expect("handshake"));
        transcript.update(&server_hello);
        let transcript_hash = transcript.hash(0x1301);
        let keys = derive_handshake_keys(0x1301, &shared, &transcript_hash).expect("keys");

        let mut request_extensions = Vec::new();
        request_extensions.extend_from_slice(&0x000d_u16.to_be_bytes());
        request_extensions.extend_from_slice(&6_u16.to_be_bytes());
        request_extensions.extend_from_slice(&4_u16.to_be_bytes());
        request_extensions.extend_from_slice(&0x0403_u16.to_be_bytes());
        request_extensions.extend_from_slice(&0x0807_u16.to_be_bytes());
        let mut request = vec![2, 0x11, 0x22];
        request.extend_from_slice(
            &u16::try_from(request_extensions.len())
                .expect("extensions")
                .to_be_bytes(),
        );
        request.extend_from_slice(&request_extensions);
        let request = handshake(13, &request);
        let encrypted_extensions = handshake(8, &[0, 0]);
        transcript.update(&encrypted_extensions);
        transcript.update(&request);
        let finished_hash = transcript.hash(0x1301);
        let finished_mac = hmac_sha256(keys.server_finished(), &finished_hash).to_vec();
        let finished = handshake(20, &finished_mac);
        assert!(super::verify_finished(
            keys.server_finished(),
            &finished_hash,
            finished.get(4..).expect("finished body"),
        ));
        let mut server_sequence = 0_u64;
        let mut input = record(22, &server_hello);
        input.extend_from_slice(&encrypted_records(
            &keys,
            &[encrypted_extensions, request, finished],
            &mut server_sequence,
        ));

        let auth = ClientAuth::parse(
            include_bytes!("../tests/fixtures/mtls_p256_cert.der"),
            include_bytes!("../tests/fixtures/mtls_p256_key.der"),
        )
        .expect("client auth");
        let mut stream = Scripted::new(input);
        let outcome = super::run_probe_with_client_auth(
            &mut stream,
            Probe::Tls13Certificate,
            Some("example.com"),
            &random,
            None,
            Some(&secrets),
            Some(&auth),
        )
        .expect("probe");
        assert!(outcome.finished_verified());
        assert!(outcome.client_auth_presented());
        assert!(outcome.client_auth().is_some());

        let mut offset = client_hello.len();
        let mut client_sequence = 0_u64;
        let mut types = Vec::new();
        while offset < stream.output.len() {
            let record_bytes = stream.output.get(offset..).expect("record");
            let mut reader = Reader::new(record_bytes);
            let record_value = Record::read(&mut reader, MAX_TLS_RECORD_PAYLOAD).expect("record");
            let consumed = 5_usize.saturating_add(record_value.payload().len());
            let header: [u8; 5] = record_bytes
                .get(..5)
                .and_then(|bytes| bytes.try_into().ok())
                .expect("header");
            let ciphertext = record_value.payload();
            let plaintext_length = ciphertext.len().saturating_sub(16);
            let mut plaintext = vec![0_u8; plaintext_length];
            super::decrypt_record(
                keys.client(),
                client_sequence,
                &header,
                ciphertext,
                &mut plaintext,
            )
            .expect("decrypt");
            client_sequence = client_sequence.saturating_add(1);
            let (inner, content) = super::split_inner_plaintext(&plaintext).expect("inner");
            assert_eq!(inner, 22);
            let mut handshake_reader = Reader::new(content);
            let message = Handshake::read(&mut handshake_reader, MAX_HANDSHAKE_BYTES)
                .expect("client handshake");
            types.push(message.message_type());
            offset = offset.saturating_add(consumed);
        }
        assert_eq!(
            types,
            vec![
                HandshakeType::Certificate,
                HandshakeType::CertificateVerify,
                HandshakeType::Finished
            ]
        );
    }

    #[test]
    fn pqc_probe_completes_secp256r1_mlkem768() {
        let mut entropy = Entropy::open().expect("entropy");
        let keys = PqcKeys::generate(&mut entropy).expect("pqc keys");
        let secrets =
            super::Tls13Secrets::new([0x21; 32], [0x22; 32], [0x23; 48], [0x24; 66]).with_pqc(keys);
        let mut share_buffer = [0_u8; 2_048];
        let client_share = secrets
            .pqc()
            .expect("pqc")
            .key_share(0x11eb, &mut share_buffer)
            .expect("client share")
            .to_vec();
        assert_eq!(client_share.len(), 1_249);
        let client_mlkem = client_share.get(..1_184).expect("mlkem share");
        let mut ciphertext = [0_u8; 1_088];
        let mut mlkem_secret = [0_u8; 32];
        encaps_internal(
            ParameterSet::MlKem768,
            client_mlkem,
            &[0x77; 32],
            &mut mlkem_secret,
            &mut ciphertext,
        )
        .expect("encapsulate");

        let server_secret = [0x66_u8; 32];
        let server_public = ecdh_public_p256(&server_secret).expect("server p256");
        let client_p256 = client_share.get(1_184..).expect("client p256");
        let ecdh_secret = ecdh_shared_p256(&server_secret, client_p256).expect("ecdh");
        let mut server_share = Vec::new();
        server_share.extend_from_slice(&ciphertext);
        server_share.extend_from_slice(&server_public);
        assert_eq!(server_share.len(), 1_153);

        let random = [0x33_u8; 32];
        let mut hello_buffer = [0_u8; 8_192];
        let hello_len = write_client_hello(
            Probe::PqcHybrid,
            Some("example.com"),
            &random,
            Some(KeyShareInput::new(0x11eb, &client_share)),
            &mut hello_buffer,
        )
        .expect("client hello");
        let client_hello = hello_buffer.get(..hello_len).expect("hello").to_vec();
        let server_hello = tls13_server_hello_for_group(0x11eb, &server_share, 0x1301);

        let mut transcript = Transcript::new();
        transcript.update(client_hello.get(5..).expect("handshake"));
        transcript.update(&server_hello);
        let mut shared = Vec::new();
        shared.extend_from_slice(&mlkem_secret);
        shared.extend_from_slice(&ecdh_secret);
        let transcript_hash = transcript.hash(0x1301);
        let keys = derive_handshake_keys(0x1301, &shared, &transcript_hash).expect("keys");
        let finished_mac = hmac_sha256(keys.server_finished(), &transcript_hash).to_vec();
        let finished = handshake(20, &finished_mac);
        let mut sequence = 0_u64;
        let mut input = record(22, &server_hello);
        input.extend_from_slice(&encrypted_records(&keys, &[finished], &mut sequence));

        let mut stream = Scripted::new(input);
        let outcome = run_probe(
            &mut stream,
            Probe::PqcHybrid,
            Some("example.com"),
            &random,
            Some(KeyShareInput::new(0x11eb, &client_share)),
            Some(&secrets),
        )
        .expect("probe");

        let hello = outcome.server_hello().expect("server hello");
        assert_eq!(hello.key_share_group(), Some(0x11eb));
        assert_eq!(hello.key_share_len(), 1_153);
        assert!(outcome.finished_verified());
    }

    #[test]
    fn pqc_probe_decrypts_hybrid_tls13_flight() {
        let mut entropy = Entropy::open().expect("entropy");
        let keys = PqcKeys::generate(&mut entropy).expect("pqc keys");
        let secrets =
            super::Tls13Secrets::new([0x21; 32], [0x22; 32], [0x23; 48], [0x24; 66]).with_pqc(keys);
        let mut share_buffer = [0_u8; 1_216];
        let client_share = secrets
            .pqc()
            .expect("pqc")
            .key_share(0x11ec, &mut share_buffer)
            .expect("client share")
            .to_vec();
        let client_mlkem = client_share.get(..1_184).expect("mlkem share");
        let mut ciphertext = [0_u8; 1_088];
        let mut mlkem_secret = [0_u8; 32];
        encaps_internal(
            ParameterSet::MlKem768,
            client_mlkem,
            &[0x77; 32],
            &mut mlkem_secret,
            &mut ciphertext,
        )
        .expect("encapsulate");

        let mut base = [0_u8; 32];
        base[0] = 9;
        let server_secret = [0x66_u8; 32];
        let server_public = x25519(&server_secret, &base);
        let client_x25519 = client_share.get(1_184..1_216).expect("x25519 share");
        let client_x25519: [u8; 32] = client_x25519.try_into().expect("x25519 share");
        let x25519_secret = x25519(&server_secret, &client_x25519);
        let mut server_share = Vec::new();
        server_share.extend_from_slice(&ciphertext);
        server_share.extend_from_slice(&server_public);
        assert_eq!(server_share.len(), 1_120);

        let random = [0x33_u8; 32];
        let mut hello_buffer = [0_u8; 8_192];
        let hello_len = write_client_hello(
            Probe::PqcHybrid,
            Some("example.com"),
            &random,
            Some(KeyShareInput::new(0x11ec, &client_share)),
            &mut hello_buffer,
        )
        .expect("client hello");
        let client_hello = hello_buffer.get(..hello_len).expect("hello").to_vec();
        let server_hello = tls13_server_hello_for_group(0x11ec, &server_share, 0x1301);

        let mut transcript = Transcript::new();
        transcript.update(client_hello.get(5..).expect("handshake"));
        transcript.update(&server_hello);
        let mut shared = Vec::new();
        shared.extend_from_slice(&mlkem_secret);
        shared.extend_from_slice(&x25519_secret);
        let transcript_hash = transcript.hash(0x1301);
        let keys = derive_handshake_keys(0x1301, &shared, &transcript_hash).expect("keys");
        let finished_mac = hmac_sha256(keys.server_finished(), &transcript_hash).to_vec();
        let finished = handshake(20, &finished_mac);
        let mut sequence = 0_u64;
        let mut input = record(22, &server_hello);
        input.extend_from_slice(&encrypted_records(&keys, &[finished], &mut sequence));

        let mut stream = Scripted::new(input);
        let outcome = run_probe(
            &mut stream,
            Probe::PqcHybrid,
            Some("example.com"),
            &random,
            Some(KeyShareInput::new(0x11ec, &client_share)),
            Some(&secrets),
        )
        .expect("probe");

        let hello = outcome.server_hello().expect("server hello");
        assert_eq!(hello.selected_version(), ProtocolVersion::TLS_1_3);
        assert_eq!(hello.key_share_group(), Some(0x11ec));
        assert_eq!(hello.key_share_len(), 1_120);
        assert!(outcome.finished_verified());
        assert_eq!(outcome.records(), 2);
    }

    #[test]
    fn pqc_probe_decrypts_pure_mlkem_after_hello_retry() {
        let mut entropy = Entropy::open().expect("entropy");
        let keys = PqcKeys::generate(&mut entropy).expect("pqc keys");
        let secrets =
            super::Tls13Secrets::new([0x31; 32], [0x32; 32], [0x33; 48], [0x34; 66]).with_pqc(keys);
        let mut hybrid_buffer = [0_u8; 1_216];
        let hybrid_share = secrets
            .pqc()
            .expect("pqc")
            .key_share(0x11ec, &mut hybrid_buffer)
            .expect("hybrid share")
            .to_vec();
        let mut pure_buffer = [0_u8; 1_568];
        let pure_share = secrets
            .pqc()
            .expect("pqc")
            .key_share(0x0201, &mut pure_buffer)
            .expect("pure share")
            .to_vec();
        assert_eq!(pure_share.len(), 1_184);

        let random = [0x35_u8; 32];
        let mut first_buffer = [0_u8; 8_192];
        let first_len = write_client_hello(
            Probe::PqcHybrid,
            Some("example.com"),
            &random,
            Some(KeyShareInput::new(0x11ec, &hybrid_share)),
            &mut first_buffer,
        )
        .expect("first hello");
        let first_hello = first_buffer.get(..first_len).expect("first").to_vec();

        let hrr = tls13_hrr_for_group(0x0201, b"cookie");
        let mut second_buffer = [0_u8; 8_192];
        let second_len = write_client_hello_hrr(
            Probe::PqcHybrid,
            Some("example.com"),
            &random,
            KeyShareInput::new(0x0201, &pure_share),
            Some(b"cookie"),
            &mut second_buffer,
        )
        .expect("second hello");
        let second_hello = second_buffer.get(..second_len).expect("second").to_vec();

        let mut transcript = Transcript::new();
        transcript.update(first_hello.get(5..).expect("handshake"));
        let first_hash = transcript.hash(0x1301);
        let message_hash = super::tls13_message_hash(&first_hash).expect("message hash");
        let mut transcript = Transcript::new();
        transcript.update(&message_hash);
        transcript.update(&hrr);
        transcript.update(second_hello.get(5..).expect("handshake"));

        let mut ciphertext = [0_u8; 1_088];
        let mut shared = [0_u8; 32];
        encaps_internal(
            ParameterSet::MlKem768,
            &pure_share,
            &[0x36; 32],
            &mut shared,
            &mut ciphertext,
        )
        .expect("encapsulate");
        let server_hello = tls13_server_hello_for_group(0x0201, &ciphertext, 0x1301);
        transcript.update(&server_hello);
        let transcript_hash = transcript.hash(0x1301);
        let keys = derive_handshake_keys(0x1301, &shared, &transcript_hash).expect("keys");
        let finished_mac = hmac_sha256(keys.server_finished(), &transcript_hash).to_vec();
        let finished = handshake(20, &finished_mac);
        let mut sequence = 0_u64;
        let mut input = record(22, &hrr);
        input.extend_from_slice(&record(22, &server_hello));
        input.extend_from_slice(&encrypted_records(&keys, &[finished], &mut sequence));

        let mut stream = Scripted::new(input);
        let outcome = run_probe(
            &mut stream,
            Probe::PqcHybrid,
            Some("example.com"),
            &random,
            Some(KeyShareInput::new(0x11ec, &hybrid_share)),
            Some(&secrets),
        )
        .expect("probe");

        assert_eq!(
            stream.output.get(..first_hello.len()),
            Some(first_hello.as_slice())
        );
        assert_eq!(
            stream.output.get(first_hello.len()..),
            Some(second_hello.as_slice())
        );
        assert!(outcome.hello_retry());
        assert!(outcome.finished_verified());
        let hello = outcome.server_hello().expect("server hello");
        assert_eq!(hello.key_share_group(), Some(0x0201));
        assert_eq!(hello.key_share_len(), 1_088);
    }

    #[test]
    fn pqc_probe_requires_key_material_for_hybrid_secret() {
        let input = record(22, &tls13_server_hello(&[0x22; 32]));
        let mut stream = Scripted::new(input);
        let key_share = [0xaa; 1_216];
        let result = run_probe(
            &mut stream,
            Probe::PqcHybrid,
            Some("example.com"),
            &[0x33; 32],
            Some(KeyShareInput::new(0x11ec, &key_share)),
            None,
        );
        assert!(matches!(
            result,
            Err(ProbeError::Tls(sk3w3r_core::error::Error::MissingKeyShare))
        ));
    }

    #[test]
    fn reassembles_server_hello_split_across_records() {
        let frame = tls12_server_hello();
        let split = 3;
        let mut input = record(22, &frame[..split]);
        input.extend_from_slice(&record(22, &frame[split..]));
        let mut stream = Scripted::new(input);
        let outcome = run_probe(
            &mut stream,
            Probe::CertificateRead,
            None,
            &[0x44; 32],
            None,
            None,
        )
        .expect("probe");

        assert_eq!(
            outcome
                .server_hello()
                .expect("server hello")
                .selected_version(),
            ProtocolVersion::TLS_1_2
        );
        assert_eq!(outcome.records(), 2);
    }

    #[test]
    fn reports_alerts_and_empty_streams() {
        let mut stream = Scripted::new(record(21, &[2, 40]));
        let outcome = run_probe(
            &mut stream,
            Probe::CertificateRead,
            None,
            &[0x55; 32],
            None,
            None,
        )
        .expect("alert probe");
        assert_eq!(outcome.alert().map(|alert| alert.description()), Some(40));
        assert!(outcome.server_hello().is_none());

        let mut empty = Scripted::new(Vec::new());
        assert!(matches!(
            run_probe(
                &mut empty,
                Probe::CertificateRead,
                None,
                &[0x66; 32],
                None,
                None
            ),
            Err(ProbeError::NoServerHello)
        ));
    }
    #[test]
    fn verifies_ml_dsa_ocsp_signature() {
        const LEAF: &[u8] = include_bytes!("../tests/fixtures/ml_dsa_crl_leaf.der");
        const CA: &[u8] = include_bytes!("../tests/fixtures/ml_dsa_crl_ca.der");
        const OCSP: &[u8] = include_bytes!("../tests/fixtures/ml_dsa_ocsp.der");
        let certificates = [
            CertificateSummary::from_der(LEAF).expect("leaf"),
            CertificateSummary::from_der(CA).expect("ca"),
        ];
        let summary = super::summarize_ocsp(OCSP, &certificates).expect("ocsp");
        assert_eq!(summary.status(), OcspStatus::Revoked);
        assert!(summary.serial_match());
        assert_eq!(summary.signature_valid(), Some(true));
    }
    #[test]
    fn ech_acceptance_confirmation_matches_rfc9849() {
        let inner_random = [0x11_u8; 32];
        let inner_handshake = [b'\x01', 0, 0, 3, b'a', b'b', b'c'];
        let mut server_hello = Vec::new();
        server_hello.extend_from_slice(&[2, 0, 0, 40]);
        server_hello.extend_from_slice(&[0x03, 0x03]);
        server_hello.extend_from_slice(&[0x22; 32]);
        server_hello.push(0);
        server_hello.extend_from_slice(&[0x13, 0x01]);
        server_hello.push(0);
        server_hello.extend_from_slice(&[0, 0]);

        let mut modified = server_hello.clone();
        modified[30..38].fill(0);
        let mut transcript = Vec::new();
        transcript.extend_from_slice(&inner_handshake);
        transcript.extend_from_slice(&modified);
        let hash = sk3w3r_core::crypto::sha256::sha256(&transcript);
        let secret = sk3w3r_core::crypto::hkdf::hkdf_extract(&[0_u8; 32], &inner_random);
        let mut confirmation = [0_u8; 8];
        sk3w3r_core::wire::tls::tls13::expand_label(
            &secret,
            b"ech accept confirmation",
            &hash,
            &mut confirmation,
        )
        .expect("confirmation");
        server_hello[30..38].copy_from_slice(&confirmation);
        assert!(crate::ech::accepted(
            &server_hello,
            &inner_handshake,
            &inner_random
        ));
        server_hello[37] ^= 1;
        assert!(!crate::ech::accepted(
            &server_hello,
            &inner_handshake,
            &inner_random
        ));
    }
}
