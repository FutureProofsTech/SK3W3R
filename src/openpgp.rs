//! `OpenPGP` public-key packet inventory.
//!
//! This parses v4 public keys/subkeys, user IDs, key fingerprints, and secret-key
//! packet presence. Key and subkey revocation signatures and self-certifications
//! are cryptographically verified for RSA and Ed25519 keys. Web-of-trust path
//! validation is not attempted. Private key material is never emitted.

use std::collections::BTreeMap;

use sk3w3r_core::bytes::Reader;
use sk3w3r_core::crypto::ed25519::verify_ed25519;
use sk3w3r_core::crypto::rsa::{Digest, verify_pkcs1_v1_5};
use sk3w3r_core::crypto::sha1::sha1;
use sk3w3r_core::crypto::sha256::sha256;
use sk3w3r_core::crypto::sha512::{sha384, sha512};
use sk3w3r_core::encoding::base64;
use sk3w3r_core::error::Error as CoreError;

use crate::risk::Severity;

/// Maximum `OpenPGP` file size accepted by the CLI.
pub const MAX_OPENPGP_FILE_BYTES: u64 = 16 * 1024 * 1024;
/// Maximum packets traversed.
pub const MAX_OPENPGP_PACKETS: usize = 16_384;
/// Maximum packet body bytes retained for key parsing.
pub const MAX_OPENPGP_PACKET_BYTES: usize = 1024 * 1024;
/// Maximum keys retained.
pub const MAX_OPENPGP_KEYS: usize = 1_024;
/// Maximum user IDs retained.
pub const MAX_OPENPGP_USER_IDS: usize = 256;
/// Maximum signatures retained.
pub const MAX_OPENPGP_SIGNATURES: usize = 65_536;
/// Maximum signature-hash input across the file.
pub const MAX_OPENPGP_SIGNATURE_HASH_BYTES: usize = 64 * 1024 * 1024;

/// `OpenPGP` audit failure.
#[derive(Debug)]
#[non_exhaustive]
pub enum OpenPgpError {
    /// The packet framing is malformed.
    Core(CoreError),
    /// The key material is malformed.
    Invalid,
    /// A retention cap was exceeded.
    LimitExceeded(&'static str),
}

impl std::fmt::Display for OpenPgpError {
    #[inline]
    fn fmt(&self, formatter: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        match self {
            Self::Core(error) => write!(formatter, "OpenPGP error: {error}"),
            Self::Invalid => formatter.write_str("invalid OpenPGP key material"),
            Self::LimitExceeded(what) => write!(formatter, "{what} limit exceeded"),
        }
    }
}

impl std::error::Error for OpenPgpError {
    #[inline]
    fn source(&self) -> Option<&(dyn std::error::Error + 'static)> {
        match self {
            Self::Core(error) => Some(error),
            _ => None,
        }
    }
}

impl From<CoreError> for OpenPgpError {
    #[inline]
    fn from(error: CoreError) -> Self {
        Self::Core(error)
    }
}

/// One `OpenPGP` key finding.
#[derive(Debug, Clone, PartialEq, Eq)]
#[non_exhaustive]
pub struct OpenPgpFinding {
    code: &'static str,
    title: &'static str,
    severity: Severity,
    detail: String,
}

impl OpenPgpFinding {
    /// Returns the stable finding code.
    #[inline]
    #[must_use]
    pub const fn code(&self) -> &'static str {
        self.code
    }

    /// Returns the short title.
    #[inline]
    #[must_use]
    pub const fn title(&self) -> &'static str {
        self.title
    }

    /// Returns the severity.
    #[inline]
    #[must_use]
    pub const fn severity(&self) -> Severity {
        self.severity
    }

    /// Returns the finding detail.
    #[inline]
    #[must_use]
    pub fn detail(&self) -> &str {
        &self.detail
    }
}

/// Result of verifying one key self-signature or revocation signature.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
#[non_exhaustive]
pub enum OpenPgpSignatureStatus {
    /// The signature is valid for the signing key.
    Verified,
    /// The signature is invalid for the signing key.
    Invalid,
    /// The algorithm, hash, or signed context is unsupported.
    Unsupported,
}

impl OpenPgpSignatureStatus {
    /// Returns the stable name.
    #[inline]
    #[must_use]
    pub const fn as_str(self) -> &'static str {
        match self {
            Self::Verified => "verified",
            Self::Invalid => "invalid",
            Self::Unsupported => "unsupported",
        }
    }
}

/// One parsed `OpenPGP` signature packet.
#[derive(Debug, Clone, PartialEq, Eq)]
#[non_exhaustive]
pub struct OpenPgpSignature {
    signature_type: u8,
    public_algorithm: u8,
    hash_algorithm: u8,
    created: Option<u32>,
    expires: Option<u32>,
    key_expires: Option<u32>,
    issuer: Option<String>,
    primary_user_id: bool,
    revocation_reason: Option<u8>,
    status: OpenPgpSignatureStatus,
}

impl OpenPgpSignature {
    /// Returns the RFC 4880 signature type.
    #[inline]
    #[must_use]
    pub const fn signature_type(&self) -> u8 {
        self.signature_type
    }

    /// Returns the public-key algorithm.
    #[inline]
    #[must_use]
    pub const fn public_algorithm(&self) -> u8 {
        self.public_algorithm
    }

    /// Returns the hash algorithm.
    #[inline]
    #[must_use]
    pub const fn hash_algorithm(&self) -> u8 {
        self.hash_algorithm
    }

    /// Returns the signature creation time.
    #[inline]
    #[must_use]
    pub const fn created(&self) -> Option<u32> {
        self.created
    }

    /// Returns the signature expiration period in seconds.
    #[inline]
    #[must_use]
    pub const fn expires(&self) -> Option<u32> {
        self.expires
    }

    /// Returns the key expiration period in seconds.
    #[inline]
    #[must_use]
    pub const fn key_expires(&self) -> Option<u32> {
        self.key_expires
    }

    /// Returns the issuer key ID.
    #[inline]
    #[must_use]
    pub fn issuer(&self) -> Option<&str> {
        self.issuer.as_deref()
    }

    /// Returns `true` when this is the primary user ID certification.
    #[inline]
    #[must_use]
    pub const fn primary_user_id(&self) -> bool {
        self.primary_user_id
    }

    /// Returns the revocation reason code.
    #[inline]
    #[must_use]
    pub const fn revocation_reason(&self) -> Option<u8> {
        self.revocation_reason
    }

    /// Returns the verification status.
    #[inline]
    #[must_use]
    pub const fn status(&self) -> OpenPgpSignatureStatus {
        self.status
    }

    /// Returns `true` for key, subkey, or certification revocation signatures.
    #[inline]
    #[must_use]
    pub const fn is_revocation(&self) -> bool {
        matches!(self.signature_type, 0x20 | 0x28 | 0x30)
    }
}

/// One user-ID certification signature retained for trust evaluation.
#[derive(Debug, Clone)]
#[non_exhaustive]
pub struct OpenPgpCertification {
    user_id: String,
    target_fingerprint: String,
    issuer: Option<String>,
    signature: Vec<u8>,
    signed_data: Vec<u8>,
    status: OpenPgpSignatureStatus,
}

impl OpenPgpCertification {
    /// Returns the user ID.
    #[inline]
    #[must_use]
    pub fn user_id(&self) -> &str {
        &self.user_id
    }

    /// Returns the certified primary-key fingerprint.
    #[inline]
    #[must_use]
    pub fn target_fingerprint(&self) -> &str {
        &self.target_fingerprint
    }

    /// Returns the issuer key ID.
    #[inline]
    #[must_use]
    pub fn issuer(&self) -> Option<&str> {
        self.issuer.as_deref()
    }

    /// Returns the self-verification status.
    #[inline]
    #[must_use]
    pub const fn status(&self) -> OpenPgpSignatureStatus {
        self.status
    }
}

/// One verified introducer certification.
#[derive(Debug, Clone, PartialEq, Eq)]
#[non_exhaustive]
pub struct OpenPgpIntroduction {
    user_id: String,
    signer_key_id: String,
    signer_fingerprint: String,
    path: Vec<String>,
    depth: usize,
}

impl OpenPgpIntroduction {
    /// Returns the certified user ID.
    #[inline]
    #[must_use]
    pub fn user_id(&self) -> &str {
        &self.user_id
    }

    /// Returns the introducer key ID.
    #[inline]
    #[must_use]
    pub fn signer_key_id(&self) -> &str {
        &self.signer_key_id
    }

    /// Returns the introducer fingerprint.
    #[inline]
    #[must_use]
    pub fn signer_fingerprint(&self) -> &str {
        &self.signer_fingerprint
    }

    /// Returns the trust path from the certified key to a trusted root.
    #[inline]
    #[must_use]
    pub fn path(&self) -> &[String] {
        &self.path
    }

    /// Returns the trust depth.
    #[inline]
    #[must_use]
    pub const fn depth(&self) -> usize {
        self.depth
    }
}

#[derive(Debug)]
enum OpenPgpMaterial {
    Rsa { modulus: Vec<u8>, exponent: Vec<u8> },
    EdDsa { curve: Vec<u8>, point: Vec<u8> },
    Other,
}

/// One `OpenPGP` key or subkey.
#[derive(Debug)]
#[allow(clippy::struct_excessive_bools)] // key/subkey, secret, revoked, self-signed.
#[non_exhaustive]
pub struct OpenPgpKey {
    version: u8,
    algorithm: u8,
    algorithm_name: &'static str,
    key_bits: Option<usize>,
    curve: Option<String>,
    created: u32,
    fingerprint: String,
    key_id: String,
    subkey: bool,
    secret: bool,
    public_body: Vec<u8>,
    material: OpenPgpMaterial,
    revoked: bool,
    revocation_status: Option<OpenPgpSignatureStatus>,
    expires: Option<u32>,
    self_signed: bool,
    findings: Vec<OpenPgpFinding>,
}

impl OpenPgpKey {
    /// Returns the key packet version.
    #[inline]
    #[must_use]
    pub const fn version(&self) -> u8 {
        self.version
    }

    /// Returns the numeric public-key algorithm.
    #[inline]
    #[must_use]
    pub const fn algorithm(&self) -> u8 {
        self.algorithm
    }

    /// Returns the public-key algorithm name.
    #[inline]
    #[must_use]
    pub const fn algorithm_name(&self) -> &'static str {
        self.algorithm_name
    }

    /// Returns the key size in bits.
    #[inline]
    #[must_use]
    pub const fn key_bits(&self) -> Option<usize> {
        self.key_bits
    }

    /// Returns RSA modulus and exponent bytes, when present.
    #[inline]
    #[must_use]
    pub fn rsa_material(&self) -> Option<(&[u8], &[u8])> {
        match &self.material {
            OpenPgpMaterial::Rsa { modulus, exponent } => Some((modulus, exponent)),
            _ => None,
        }
    }

    /// Returns the curve name for ECC keys.
    #[inline]
    #[must_use]
    pub fn curve(&self) -> Option<&str> {
        self.curve.as_deref()
    }

    /// Returns the key creation time as a Unix timestamp.
    #[inline]
    #[must_use]
    pub const fn created(&self) -> u32 {
        self.created
    }

    /// Returns the uppercase hexadecimal fingerprint.
    #[inline]
    #[must_use]
    pub fn fingerprint(&self) -> &str {
        &self.fingerprint
    }

    /// Returns the uppercase hexadecimal key ID.
    #[inline]
    #[must_use]
    pub fn key_id(&self) -> &str {
        &self.key_id
    }

    /// Returns `true` for a subkey packet.
    #[inline]
    #[must_use]
    pub const fn subkey(&self) -> bool {
        self.subkey
    }

    /// Returns `true` when a secret-key packet was observed.
    #[inline]
    #[must_use]
    pub const fn secret(&self) -> bool {
        self.secret
    }

    /// Returns `true` when a verified key or subkey revocation exists.
    #[inline]
    #[must_use]
    pub const fn revoked(&self) -> bool {
        self.revoked
    }

    /// Returns the revocation-signature verification status.
    #[inline]
    #[must_use]
    pub const fn revocation_status(&self) -> Option<OpenPgpSignatureStatus> {
        self.revocation_status
    }

    /// Returns the key expiration time, when a verified self-signature sets it.
    #[inline]
    #[must_use]
    pub const fn expires(&self) -> Option<u32> {
        self.expires
    }

    /// Returns `true` when a verified self-signature covers this key.
    #[inline]
    #[must_use]
    pub const fn self_signed(&self) -> bool {
        self.self_signed
    }

    /// Returns key findings.
    #[inline]
    #[must_use]
    pub fn findings(&self) -> &[OpenPgpFinding] {
        &self.findings
    }
}

/// Parsed `OpenPGP` public key block.
#[derive(Debug)]
#[non_exhaustive]
pub struct OpenPgpDocument {
    keys: Vec<OpenPgpKey>,
    user_ids: Vec<String>,
    certifications: Vec<OpenPgpCertification>,
    signatures: Vec<OpenPgpSignature>,
    signature_packets: usize,
    warnings: Vec<String>,
}

impl OpenPgpDocument {
    /// Returns parsed keys and subkeys.
    #[inline]
    #[must_use]
    pub fn keys(&self) -> &[OpenPgpKey] {
        &self.keys
    }

    /// Returns user IDs.
    #[inline]
    #[must_use]
    pub fn user_ids(&self) -> &[String] {
        &self.user_ids
    }

    /// Returns parsed signatures.
    #[inline]
    #[must_use]
    pub fn signatures(&self) -> &[OpenPgpSignature] {
        &self.signatures
    }

    /// Returns retained certification signatures.
    #[inline]
    #[must_use]
    pub fn certifications(&self) -> &[OpenPgpCertification] {
        &self.certifications
    }

    /// Returns the number of signature packets observed.
    #[inline]
    #[must_use]
    pub const fn signature_packets(&self) -> usize {
        self.signature_packets
    }

    /// Returns the number of cryptographically verified signatures.
    #[inline]
    #[must_use]
    pub fn verified_signatures(&self) -> usize {
        self.signatures
            .iter()
            .filter(|signature| signature.status == OpenPgpSignatureStatus::Verified)
            .count()
    }

    /// Returns revocation signatures.
    #[inline]
    pub fn revocation_signatures(&self) -> impl Iterator<Item = &OpenPgpSignature> {
        self.signatures
            .iter()
            .filter(|signature| signature.is_revocation())
    }

    /// Returns non-fatal packet warnings.
    #[inline]
    #[must_use]
    pub fn warnings(&self) -> &[String] {
        &self.warnings
    }
}

/// Result of one detached `OpenPGP` signature verification.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
#[non_exhaustive]
pub enum OpenPgpVerification {
    /// The detached signature is valid for one of the supplied keys.
    Verified,
    /// The signature is invalid for the supplied keys.
    Failed,
    /// The signature type, hash, key algorithm, or key material is unsupported.
    Unsupported,
}

impl OpenPgpVerification {
    /// Returns the stable name.
    #[inline]
    #[must_use]
    pub const fn as_str(self) -> &'static str {
        match self {
            Self::Verified => "verified",
            Self::Failed => "failed",
            Self::Unsupported => "unsupported",
        }
    }
}

#[derive(Debug)]
struct ParsedSignature {
    signature_type: u8,
    public_algorithm: u8,
    hash_algorithm: u8,
    prefix: Vec<u8>,
    issuer: Option<String>,
    created: Option<u32>,
    expires: Option<u32>,
    key_expires: Option<u32>,
    primary_user_id: bool,
    revocation_reason: Option<u8>,
    mpis: Vec<Vec<u8>>,
}

#[derive(Debug, Default)]
struct SignatureContext {
    issuer: Option<String>,
    created: Option<u32>,
    expires: Option<u32>,
    key_expires: Option<u32>,
    primary_user_id: bool,
    revocation_reason: Option<u8>,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum KeyVerification {
    Verified,
    Invalid,
    Unsupported,
}

/// Verifies one detached v4 `OpenPGP` signature over binary or canonical text.
///
/// Supported key algorithms are RSA and Ed25519. Supported hashes are SHA-256,
/// SHA-384, and SHA-512 (plus SHA-1 for Ed25519). ECDSA, SHA-1 RSA, cleartext
/// signatures, and inline signatures return [`OpenPgpVerification::Unsupported`].
///
/// # Errors
///
/// Returns [`OpenPgpError`] for malformed signature framing or cap violations.
#[inline]
#[must_use = "the result must be handled"]
pub fn verify_openpgp_detached(
    document: &OpenPgpDocument,
    signature_data: &[u8],
    signed_data: &[u8],
) -> Result<OpenPgpVerification, OpenPgpError> {
    let binary = if find(signature_data, b"-----BEGIN PGP SIGNATURE-----").is_some() {
        decode_signature_armor(signature_data)?
    } else {
        signature_data.to_vec()
    };
    let mut reader = Reader::new(&binary);
    while !reader.is_empty() {
        let (tag, body) = read_packet(&mut reader)?;
        if tag == 2 {
            let signature = parse_signature(body)?;
            return verify_signature(document, &signature, signed_data);
        }
    }
    Err(OpenPgpError::Invalid)
}

fn parse_signature(body: &[u8]) -> Result<ParsedSignature, OpenPgpError> {
    let mut reader = Reader::new(body);
    let version = reader.read_u8()?;
    if version != 4 {
        return Err(OpenPgpError::Invalid);
    }
    let signature_type = reader.read_u8()?;
    let public_algorithm = reader.read_u8()?;
    let hash_algorithm = reader.read_u8()?;
    let hashed_length = usize::from(reader.read_u16_be()?);
    let hashed = reader.read_bytes(hashed_length)?;
    let prefix_end = reader.position();
    let prefix = body
        .get(..prefix_end)
        .ok_or(OpenPgpError::Invalid)?
        .to_vec();
    let unhashed_length = usize::from(reader.read_u16_be()?);
    let unhashed = reader.read_bytes(unhashed_length)?;
    let _left_hash = reader.read_bytes(2)?;
    let mut mpis = Vec::new();
    while !reader.is_empty() {
        mpis.push(read_mpi(&mut reader)?.to_vec());
    }
    let mut context = SignatureContext::default();
    signature_subpackets(hashed, &mut context);
    signature_subpackets(unhashed, &mut context);
    Ok(ParsedSignature {
        signature_type,
        public_algorithm,
        hash_algorithm,
        prefix,
        issuer: context.issuer,
        created: context.created,
        expires: context.expires,
        key_expires: context.key_expires,
        primary_user_id: context.primary_user_id,
        revocation_reason: context.revocation_reason,
        mpis,
    })
}

fn signature_subpackets(data: &[u8], context: &mut SignatureContext) {
    let mut position = 0_usize;
    while position < data.len() {
        let Some(length) = subpacket_length(data, &mut position) else {
            return;
        };
        if length == 0 {
            return;
        }
        let Some(end) = position.checked_add(length) else {
            return;
        };
        let Some(type_byte) = data.get(position).copied() else {
            return;
        };
        let Some(body) = data.get(position.saturating_add(1)..end) else {
            return;
        };
        match type_byte & 0x7f {
            2 => {
                if let Some(value) = read_u32(body) {
                    context.created = Some(value);
                }
            }
            3 => {
                if let Some(value) = read_u32(body) {
                    context.expires = Some(value);
                }
            }
            9 => {
                if let Some(value) = read_u32(body) {
                    context.key_expires = Some(value);
                }
            }
            16 if body.len() == 8 => {
                context.issuer = Some(hex_upper(body));
            }
            25 => {
                context.primary_user_id = body.first().is_some_and(|value| *value != 0);
            }
            29 => {
                context.revocation_reason = body.first().copied();
            }
            33 if body.len() >= 9 => {
                if let Some(fingerprint) = body.get(1..) {
                    context.issuer = Some(hex_upper(
                        fingerprint
                            .get(fingerprint.len().saturating_sub(8)..)
                            .unwrap_or(fingerprint),
                    ));
                }
            }
            _ => {}
        }
        position = end;
    }
}

fn read_u32(body: &[u8]) -> Option<u32> {
    let bytes: [u8; 4] = body.try_into().ok()?;
    Some(u32::from_be_bytes(bytes))
}

fn subpacket_length(data: &[u8], position: &mut usize) -> Option<usize> {
    let first = *data.get(*position)?;
    *position = position.checked_add(1)?;
    if first < 192 {
        Some(usize::from(first))
    } else if first < 255 {
        let second = usize::from(*data.get(*position)?);
        *position = position.checked_add(1)?;
        usize::from(first)
            .checked_sub(192)?
            .checked_mul(256)?
            .checked_add(second)?
            .checked_add(192)
    } else {
        let bytes = data.get(*position..position.checked_add(4)?)?;
        *position = position.checked_add(4)?;
        usize::try_from(u32::from_be_bytes(bytes.try_into().ok()?)).ok()
    }
}

fn verify_signature(
    document: &OpenPgpDocument,
    signature: &ParsedSignature,
    signed_data: &[u8],
) -> Result<OpenPgpVerification, OpenPgpError> {
    let data = match signature.signature_type {
        0x00 => signed_data.to_vec(),
        0x01 => canonical_text(signed_data),
        _ => return Ok(OpenPgpVerification::Unsupported),
    };
    let candidates: Vec<&OpenPgpKey> = signature.issuer.as_deref().map_or_else(
        || document.keys().iter().collect(),
        |issuer| {
            document
                .keys()
                .iter()
                .filter(|key| key.key_id.eq_ignore_ascii_case(issuer))
                .collect()
        },
    );
    let mut tried = false;
    let mut unsupported = false;
    for key in candidates {
        match verify_signature_over(key, signature, &data)? {
            KeyVerification::Verified => return Ok(OpenPgpVerification::Verified),
            KeyVerification::Invalid => tried = true,
            KeyVerification::Unsupported => unsupported = true,
        }
    }
    if tried {
        Ok(OpenPgpVerification::Failed)
    } else if unsupported {
        Ok(OpenPgpVerification::Unsupported)
    } else {
        Ok(OpenPgpVerification::Failed)
    }
}

fn verify_signature_over(
    key: &OpenPgpKey,
    signature: &ParsedSignature,
    data: &[u8],
) -> Result<KeyVerification, OpenPgpError> {
    let mut hash_input = data.to_vec();
    hash_input.extend_from_slice(&signature.prefix);
    hash_input.extend_from_slice(&[0x04, 0xff]);
    let prefix_length = u32::try_from(signature.prefix.len())
        .map_err(|_error| OpenPgpError::LimitExceeded("OpenPGP signature"))?;
    hash_input.extend_from_slice(&prefix_length.to_be_bytes());

    match &key.material {
        OpenPgpMaterial::Rsa { modulus, exponent } => {
            let Some(digest) = rsa_digest(signature.hash_algorithm) else {
                return Ok(KeyVerification::Unsupported);
            };
            let Some(signature_mpi) = signature.mpis.first() else {
                return Ok(KeyVerification::Invalid);
            };
            let modulus = strip_leading_zeros(modulus);
            let signature_bytes = left_pad(signature_mpi, modulus.len());
            if verify_pkcs1_v1_5(modulus, exponent, digest, &hash_input, &signature_bytes)
                .unwrap_or(false)
            {
                Ok(KeyVerification::Verified)
            } else {
                Ok(KeyVerification::Invalid)
            }
        }
        OpenPgpMaterial::EdDsa { curve, point } => {
            let point = if point.len() == 33 && point.first() == Some(&0x40) {
                point.get(1..).unwrap_or_default()
            } else {
                point.as_slice()
            };
            if !is_ed25519_curve(curve) || point.len() != 32 {
                return Ok(KeyVerification::Unsupported);
            }
            let Some(digest) = hash_bytes(signature.hash_algorithm, &hash_input) else {
                return Ok(KeyVerification::Unsupported);
            };
            if signature.mpis.len() != 2 {
                return Ok(KeyVerification::Invalid);
            }
            let first = signature.mpis.first().ok_or(OpenPgpError::Invalid)?;
            let second = signature.mpis.get(1).ok_or(OpenPgpError::Invalid)?;
            let mut signature_bytes = Vec::with_capacity(64);
            signature_bytes.extend_from_slice(&left_pad(first, 32));
            signature_bytes.extend_from_slice(&left_pad(second, 32));
            if verify_ed25519(&digest, &signature_bytes, point).unwrap_or(false) {
                Ok(KeyVerification::Verified)
            } else {
                Ok(KeyVerification::Invalid)
            }
        }
        OpenPgpMaterial::Other => Ok(KeyVerification::Unsupported),
    }
}

const fn rsa_digest(hash_algorithm: u8) -> Option<Digest> {
    match hash_algorithm {
        8 => Some(Digest::Sha256),
        9 => Some(Digest::Sha384),
        10 => Some(Digest::Sha512),
        _ => None,
    }
}

fn hash_bytes(hash_algorithm: u8, data: &[u8]) -> Option<Vec<u8>> {
    match hash_algorithm {
        2 => Some(sha1(data).to_vec()),
        8 => Some(sha256(data).to_vec()),
        9 => Some(sha384(data).to_vec()),
        10 => Some(sha512(data).to_vec()),
        _ => None,
    }
}

const fn is_ed25519_curve(oid: &[u8]) -> bool {
    matches!(
        oid,
        [0x2b, 0x65, 0x70] | [0x2b, 0x06, 0x01, 0x04, 0x01, 0xda, 0x47, 0x0f, 0x01]
    )
}

fn strip_leading_zeros(bytes: &[u8]) -> &[u8] {
    let first = bytes
        .iter()
        .position(|byte| *byte != 0)
        .unwrap_or(bytes.len());
    bytes.get(first..).unwrap_or(bytes)
}

fn left_pad(bytes: &[u8], length: usize) -> Vec<u8> {
    if bytes.len() >= length {
        return bytes
            .get(bytes.len().saturating_sub(length)..)
            .unwrap_or_default()
            .to_vec();
    }
    let mut output = vec![0_u8; length];
    let start = length.saturating_sub(bytes.len());
    if let Some(slot) = output.get_mut(start..) {
        slot.copy_from_slice(bytes);
    }
    output
}

fn canonical_text(data: &[u8]) -> Vec<u8> {
    let mut output = Vec::with_capacity(data.len().saturating_add(data.len() / 16));
    let mut index = 0_usize;
    while let Some(byte) = data.get(index) {
        if *byte == b'\r' {
            output.push(b'\r');
            output.push(b'\n');
            index = if data.get(index.saturating_add(1)) == Some(&b'\n') {
                index.saturating_add(2)
            } else {
                index.saturating_add(1)
            };
        } else if *byte == b'\n' {
            output.push(b'\r');
            output.push(b'\n');
            index = index.saturating_add(1);
        } else {
            output.push(*byte);
            index = index.saturating_add(1);
        }
    }
    output
}

fn decode_signature_armor(data: &[u8]) -> Result<Vec<u8>, OpenPgpError> {
    let begin = find(data, b"-----BEGIN PGP SIGNATURE-----").ok_or(OpenPgpError::Invalid)?;
    let after = begin
        .checked_add(b"-----BEGIN PGP SIGNATURE-----".len())
        .ok_or(OpenPgpError::Invalid)?;
    let tail = data.get(after..).ok_or(OpenPgpError::Invalid)?;
    let end = find(tail, b"-----END PGP SIGNATURE-----").ok_or(OpenPgpError::Invalid)?;
    let body = tail.get(..end).ok_or(OpenPgpError::Invalid)?;
    let mut encoded = Vec::new();
    for line in body.split(|byte| *byte == b'\n') {
        let line = line.strip_suffix(b"\r").unwrap_or(line);
        if line.is_empty()
            || line.starts_with(b"=")
            || line.starts_with(b"-")
            || !line
                .iter()
                .all(|byte| byte.is_ascii_alphanumeric() || matches!(byte, b'+' | b'/' | b'='))
        {
            continue;
        }
        encoded.extend_from_slice(line);
    }
    let capacity = encoded
        .len()
        .checked_mul(3)
        .and_then(|value| value.checked_div(4))
        .and_then(|value| value.checked_add(3))
        .ok_or(OpenPgpError::LimitExceeded("OpenPGP signature"))?;
    let mut output = vec![0_u8; capacity];
    let length = base64::decode_into(&encoded, &mut output).map_err(OpenPgpError::Core)?;
    output.truncate(length);
    Ok(output)
}

/// Parses and audits one `OpenPGP` public-key block.
///
/// # Errors
///
/// Returns [`OpenPgpError`] for malformed packet framing, invalid key material,
/// or a cap violation.
#[inline]
#[allow(clippy::too_many_lines)] // Packet state machine and signature contexts.
#[must_use = "the result must be handled"]
pub fn audit_openpgp(data: &[u8]) -> Result<OpenPgpDocument, OpenPgpError> {
    if data.len() > usize::try_from(MAX_OPENPGP_FILE_BYTES).unwrap_or(usize::MAX) {
        return Err(OpenPgpError::LimitExceeded("OpenPGP file"));
    }
    let binary = if find(data, b"-----BEGIN PGP PUBLIC KEY BLOCK-----").is_some() {
        decode_armor(data)?
    } else {
        data.to_vec()
    };
    let mut reader = Reader::new(&binary);
    let mut keys: Vec<OpenPgpKey> = Vec::new();
    let mut user_ids = Vec::new();
    let mut certifications = Vec::new();
    let mut signatures = Vec::new();
    let mut signature_packets = 0_usize;
    let mut warnings = Vec::new();
    let mut packets = 0_usize;
    let mut primary: Option<usize> = None;
    let mut current: Option<usize> = None;
    let mut last_uid: Option<Vec<u8>> = None;
    let mut hash_bytes = 0_usize;
    while !reader.is_empty() {
        packets = packets.saturating_add(1);
        if packets > MAX_OPENPGP_PACKETS {
            return Err(OpenPgpError::LimitExceeded("OpenPGP packet"));
        }
        let (tag, body) = read_packet(&mut reader)?;
        match tag {
            2 | 24 => {
                signature_packets = signature_packets.saturating_add(1);
                let parsed = match parse_signature(body) {
                    Ok(parsed) => parsed,
                    Err(error) => {
                        if warnings.len() < MAX_OPENPGP_KEYS {
                            warnings.push(format!("signature packet skipped: {error}"));
                        }
                        continue;
                    }
                };
                if signatures.len() >= MAX_OPENPGP_SIGNATURES {
                    return Err(OpenPgpError::LimitExceeded("OpenPGP signature"));
                }
                let mut signed_data = Vec::new();
                let mut target = None;
                match parsed.signature_type {
                    0x1f | 0x20 => {
                        if let Some(index) = current {
                            if let Some(key) = keys.get(index) {
                                append_key_packet(&mut signed_data, &key.public_body)?;
                                target = Some(index);
                            }
                        }
                    }
                    0x18 | 0x28 => {
                        if let (Some(primary), Some(subkey)) = (primary, current) {
                            if let (Some(primary_key), Some(subkey_key)) =
                                (keys.get(primary), keys.get(subkey))
                            {
                                append_key_packet(&mut signed_data, &primary_key.public_body)?;
                                append_key_packet(&mut signed_data, &subkey_key.public_body)?;
                                target = Some(subkey);
                            }
                        }
                    }
                    0x10..=0x13 | 0x30 => {
                        if let (Some(primary), Some(user_id)) = (primary, last_uid.as_deref()) {
                            if let Some(key) = keys.get(primary) {
                                append_key_packet(&mut signed_data, &key.public_body)?;
                                append_user_id_packet(&mut signed_data, user_id)?;
                                target = Some(primary);
                            }
                        }
                    }
                    _ => {}
                }
                let status = if signed_data.is_empty() {
                    OpenPgpSignatureStatus::Unsupported
                } else {
                    hash_bytes = hash_bytes
                        .checked_add(signed_data.len())
                        .ok_or(OpenPgpError::LimitExceeded("OpenPGP signature hash"))?;
                    if hash_bytes > MAX_OPENPGP_SIGNATURE_HASH_BYTES {
                        return Err(OpenPgpError::LimitExceeded("OpenPGP signature hash"));
                    }
                    let signer = parsed
                        .issuer
                        .as_deref()
                        .and_then(|issuer| {
                            keys.iter()
                                .position(|key| key.key_id.eq_ignore_ascii_case(issuer))
                        })
                        .or(primary);
                    if let Some(signer) = signer {
                        match verify_signature_over(
                            keys.get(signer).ok_or(OpenPgpError::Invalid)?,
                            &parsed,
                            &signed_data,
                        )? {
                            KeyVerification::Verified => OpenPgpSignatureStatus::Verified,
                            KeyVerification::Invalid => OpenPgpSignatureStatus::Invalid,
                            KeyVerification::Unsupported => OpenPgpSignatureStatus::Unsupported,
                        }
                    } else {
                        OpenPgpSignatureStatus::Unsupported
                    }
                };
                if let Some(target) = target {
                    let target_fingerprint = keys
                        .get(target)
                        .map_or_else(String::new, |key| key.fingerprint().to_owned());
                    if let Some(key) = keys.get_mut(target) {
                        match parsed.signature_type {
                            0x20 | 0x28 => {
                                key.revocation_status = Some(status);
                                key.revoked = status == OpenPgpSignatureStatus::Verified;
                                if status == OpenPgpSignatureStatus::Verified {
                                    add_finding(
                                        &mut key.findings,
                                        "openpgp_key_revoked",
                                        "OpenPGP key is revoked",
                                        Severity::High,
                                        "a verified revocation signature covers this key"
                                            .to_owned(),
                                    );
                                } else if status == OpenPgpSignatureStatus::Invalid {
                                    add_finding(
                                        &mut key.findings,
                                        "openpgp_revocation_invalid",
                                        "OpenPGP revocation signature is invalid",
                                        Severity::High,
                                        "a revocation signature did not verify against the primary key"
                                            .to_owned(),
                                    );
                                }
                            }
                            0x10..=0x13 | 0x1f => {
                                if matches!(parsed.signature_type, 0x10..=0x13) {
                                    if let Some(user_id) = last_uid.as_deref() {
                                        if let Ok(user_id) = std::str::from_utf8(user_id) {
                                            certifications.push(OpenPgpCertification {
                                                user_id: user_id.to_owned(),
                                                target_fingerprint: target_fingerprint.clone(),
                                                issuer: parsed.issuer.clone(),
                                                signature: body.to_vec(),
                                                signed_data: signed_data.clone(),
                                                status,
                                            });
                                        }
                                    }
                                }
                                if status == OpenPgpSignatureStatus::Verified {
                                    key.self_signed = true;
                                    if let Some(seconds) = parsed.key_expires {
                                        if seconds > 0 {
                                            key.expires = key.created.checked_add(seconds);
                                        }
                                    }
                                }
                                if parsed.hash_algorithm == 2
                                    && status == OpenPgpSignatureStatus::Verified
                                {
                                    add_finding(
                                        &mut key.findings,
                                        "openpgp_sha1_self_signature",
                                        "OpenPGP self-signature uses SHA-1",
                                        Severity::Medium,
                                        "a verified self-signature uses the SHA-1 hash".to_owned(),
                                    );
                                }
                            }
                            _ => {}
                        }
                    }
                }
                signatures.push(OpenPgpSignature {
                    signature_type: parsed.signature_type,
                    public_algorithm: parsed.public_algorithm,
                    hash_algorithm: parsed.hash_algorithm,
                    created: parsed.created,
                    expires: parsed.expires,
                    key_expires: parsed.key_expires,
                    issuer: parsed.issuer,
                    primary_user_id: parsed.primary_user_id,
                    revocation_reason: parsed.revocation_reason,
                    status,
                });
            }
            5 | 7 | 6 | 14 => {
                let subkey = tag == 14 || tag == 7;
                let secret = matches!(tag, 5 | 7);
                if keys.len() >= MAX_OPENPGP_KEYS {
                    return Err(OpenPgpError::LimitExceeded("OpenPGP key"));
                }
                match parse_key(body, subkey, secret) {
                    Ok(key) => {
                        let index = keys.len();
                        keys.push(key);
                        current = Some(index);
                        if !subkey {
                            primary = Some(index);
                            last_uid = None;
                        }
                    }
                    Err(error) => {
                        if warnings.len() < MAX_OPENPGP_KEYS {
                            warnings.push(format!("key packet skipped: {error}"));
                        }
                    }
                }
            }
            13 if user_ids.len() < MAX_OPENPGP_USER_IDS => {
                if let Ok(text) = std::str::from_utf8(body) {
                    user_ids.push(text.to_owned());
                    last_uid = Some(body.to_vec());
                }
            }
            _ => {}
        }
    }
    for key in &mut keys {
        if key.subkey() {
            continue;
        }
        if !key.self_signed {
            add_finding(
                &mut key.findings,
                "openpgp_self_signature_unverified",
                "OpenPGP key has no verified self-signature",
                Severity::Medium,
                "no valid self-certification or direct-key signature was verified".to_owned(),
            );
        }
    }
    Ok(OpenPgpDocument {
        keys,
        user_ids,
        certifications,
        signatures,
        signature_packets,
        warnings,
    })
}

fn append_key_packet(output: &mut Vec<u8>, body: &[u8]) -> Result<(), OpenPgpError> {
    let length = u16::try_from(body.len())
        .map_err(|_error| OpenPgpError::LimitExceeded("OpenPGP key packet"))?;
    output.push(0x99);
    output.extend_from_slice(&length.to_be_bytes());
    output.extend_from_slice(body);
    Ok(())
}

fn append_user_id_packet(output: &mut Vec<u8>, body: &[u8]) -> Result<(), OpenPgpError> {
    let length = u32::try_from(body.len())
        .map_err(|_error| OpenPgpError::LimitExceeded("OpenPGP user ID"))?;
    output.push(0xb4);
    output.extend_from_slice(&length.to_be_bytes());
    output.extend_from_slice(body);
    Ok(())
}

/// Verifies direct user-ID certifications from a trusted introducer keyring.
///
/// Only certifications whose signature verifies against a key in `trusted` are
/// returned. Transitive trust paths and trust levels are not evaluated.
#[inline]
#[must_use]
pub fn verify_openpgp_introducers(
    document: &OpenPgpDocument,
    trusted: &OpenPgpDocument,
) -> Vec<OpenPgpIntroduction> {
    verify_openpgp_trust(document, std::slice::from_ref(trusted), &[], 1)
}

struct TrustEdge {
    signer_fingerprint: String,
    signer_key_id: String,
    target_fingerprint: String,
}

struct TrustNode {
    path: Vec<String>,
    depth: usize,
    signer_key_id: String,
    signer_fingerprint: String,
}

/// Verifies a bounded transitive web-of-trust path through supplied keyrings.
///
/// Roots are all keys in `keyring`. Certification edges are verified
/// cryptographically before use. Paths are capped at `max_depth` (1-8) and
/// 4,096 edges.
#[inline]
#[allow(clippy::too_many_lines)] // Bounded graph construction and BFS.
#[must_use]
pub fn verify_openpgp_trust(
    document: &OpenPgpDocument,
    keyring: &[OpenPgpDocument],
    intermediates: &[OpenPgpDocument],
    max_depth: usize,
) -> Vec<OpenPgpIntroduction> {
    let max_depth = max_depth.clamp(1, 8);
    let mut documents: Vec<&OpenPgpDocument> = keyring.iter().collect();
    documents.extend(intermediates.iter());
    documents.push(document);
    let mut keys: Vec<&OpenPgpKey> = Vec::new();
    for document in &documents {
        for key in document.keys() {
            keys.push(key);
        }
    }
    let mut edges = Vec::new();
    for document in &documents {
        for certification in document.certifications() {
            if certification.target_fingerprint.is_empty() {
                continue;
            }
            let Ok(signature) = parse_signature(&certification.signature) else {
                continue;
            };
            for key in &keys {
                if matches!(
                    verify_signature_over(key, &signature, &certification.signed_data),
                    Ok(KeyVerification::Verified)
                ) {
                    if edges.len() >= 4_096 {
                        return Vec::new();
                    }
                    edges.push(TrustEdge {
                        signer_fingerprint: key.fingerprint.clone(),
                        signer_key_id: key.key_id.clone(),
                        target_fingerprint: certification.target_fingerprint.clone(),
                    });
                    break;
                }
            }
        }
    }
    let mut trusted: BTreeMap<String, TrustNode> = BTreeMap::new();
    for document in keyring {
        for key in document.keys() {
            trusted
                .entry(key.fingerprint.clone())
                .or_insert_with(|| TrustNode {
                    path: vec![key.fingerprint.clone()],
                    depth: 0,
                    signer_key_id: key.key_id.clone(),
                    signer_fingerprint: key.fingerprint.clone(),
                });
        }
    }
    for _ in 0..max_depth {
        let mut changed = false;
        for edge in &edges {
            let Some(parent) = trusted.get(&edge.signer_fingerprint) else {
                continue;
            };
            if parent.depth >= max_depth {
                continue;
            }
            let depth = parent.depth.saturating_add(1);
            if trusted
                .get(&edge.target_fingerprint)
                .is_some_and(|node| node.depth <= depth)
            {
                continue;
            }
            let mut path = vec![edge.target_fingerprint.clone()];
            path.extend(parent.path.iter().cloned());
            trusted.insert(
                edge.target_fingerprint.clone(),
                TrustNode {
                    path,
                    depth,
                    signer_key_id: edge.signer_key_id.clone(),
                    signer_fingerprint: edge.signer_fingerprint.clone(),
                },
            );
            changed = true;
        }
        if !changed {
            break;
        }
    }
    let mut introductions = Vec::new();
    for key in document.keys() {
        let Some(node) = trusted.get(&key.fingerprint) else {
            continue;
        };
        if node.depth == 0 {
            continue;
        }
        let user_ids: Vec<&str> = document
            .certifications()
            .iter()
            .filter(|certification| certification.target_fingerprint == key.fingerprint)
            .map(OpenPgpCertification::user_id)
            .collect();
        if user_ids.is_empty() {
            continue;
        }
        for user_id in user_ids {
            if introductions
                .iter()
                .any(|introduction: &OpenPgpIntroduction| {
                    introduction.user_id == user_id
                        && introduction.signer_key_id == node.signer_key_id
                })
            {
                continue;
            }
            introductions.push(OpenPgpIntroduction {
                user_id: user_id.to_owned(),
                signer_key_id: node.signer_key_id.clone(),
                signer_fingerprint: node.signer_fingerprint.clone(),
                path: node.path.clone(),
                depth: node.depth,
            });
        }
    }
    introductions
}

fn decode_armor(data: &[u8]) -> Result<Vec<u8>, OpenPgpError> {
    let begin = find(data, b"-----BEGIN PGP PUBLIC KEY BLOCK-----").ok_or(OpenPgpError::Invalid)?;
    let after = begin
        .checked_add(b"-----BEGIN PGP PUBLIC KEY BLOCK-----".len())
        .ok_or(OpenPgpError::Invalid)?;
    let tail = data.get(after..).ok_or(OpenPgpError::Invalid)?;
    let end = find(tail, b"-----END PGP PUBLIC KEY BLOCK-----").ok_or(OpenPgpError::Invalid)?;
    let body = tail.get(..end).ok_or(OpenPgpError::Invalid)?;
    let mut encoded = Vec::new();
    for line in body.split(|byte| *byte == b'\n') {
        let line = line.strip_suffix(b"\r").unwrap_or(line);
        if line.is_empty()
            || line.starts_with(b"=")
            || line.starts_with(b"-")
            || !line
                .iter()
                .all(|byte| byte.is_ascii_alphanumeric() || matches!(byte, b'+' | b'/' | b'='))
        {
            continue;
        }
        encoded.extend_from_slice(line);
    }
    let capacity = encoded
        .len()
        .checked_mul(3)
        .and_then(|value| value.checked_div(4))
        .and_then(|value| value.checked_add(3))
        .ok_or(OpenPgpError::LimitExceeded("OpenPGP armor"))?;
    let mut output = vec![0_u8; capacity];
    let length = base64::decode_into(&encoded, &mut output).map_err(OpenPgpError::Core)?;
    output.truncate(length);
    Ok(output)
}

fn read_packet<'a>(reader: &mut Reader<'a>) -> Result<(u8, &'a [u8]), OpenPgpError> {
    let first = reader.read_u8()?;
    if first & 0x80 == 0 {
        return Err(OpenPgpError::Invalid);
    }
    if first & 0x40 != 0 {
        let tag = first & 0x3f;
        let length = read_new_length(reader)?;
        let body = reader.read_bytes(length)?;
        Ok((tag, body))
    } else {
        let tag = (first >> 2) & 0x0f;
        let length_type = first & 0x03;
        let length = match length_type {
            0 => usize::from(reader.read_u8()?),
            1 => usize::from(reader.read_u16_be()?),
            2 => usize::try_from(reader.read_u32_be()?)
                .map_err(|_error| OpenPgpError::LimitExceeded("OpenPGP packet"))?,
            _ => return Err(OpenPgpError::Invalid),
        };
        let body = reader.read_bytes(length)?;
        Ok((tag, body))
    }
}

fn read_new_length(reader: &mut Reader<'_>) -> Result<usize, OpenPgpError> {
    let first = reader.read_u8()?;
    match first {
        0..=191 => Ok(usize::from(first)),
        192..=223 => {
            let second = reader.read_u8()?;
            Ok((usize::from(first).saturating_sub(192))
                .checked_shl(8)
                .and_then(|value| value.checked_add(usize::from(second)))
                .and_then(|value| value.checked_add(192))
                .ok_or(OpenPgpError::LimitExceeded("OpenPGP packet"))?)
        }
        255 => usize::try_from(reader.read_u32_be()?)
            .map_err(|_error| OpenPgpError::LimitExceeded("OpenPGP packet")),
        _ => Err(OpenPgpError::Invalid),
    }
}

#[allow(clippy::too_many_lines)] // Explicit public-key algorithm table.
fn parse_key(body: &[u8], subkey: bool, secret: bool) -> Result<OpenPgpKey, OpenPgpError> {
    if body.len() > MAX_OPENPGP_PACKET_BYTES {
        return Err(OpenPgpError::LimitExceeded("OpenPGP key packet"));
    }
    let mut reader = Reader::new(body);
    let version = reader.read_u8()?;
    if version != 4 {
        return Err(OpenPgpError::Invalid);
    }
    let created = reader.read_u32_be()?;
    let algorithm = reader.read_u8()?;
    let (key_bits, curve, material) = match algorithm {
        1..=3 => {
            let modulus = read_mpi(&mut reader)?;
            let exponent = read_mpi(&mut reader)?;
            (
                mpi_bits(modulus),
                None,
                OpenPgpMaterial::Rsa {
                    modulus: modulus.to_vec(),
                    exponent: exponent.to_vec(),
                },
            )
        }
        16 | 20 => {
            let p = read_mpi(&mut reader)?;
            read_mpi(&mut reader)?;
            read_mpi(&mut reader)?;
            (mpi_bits(p), None, OpenPgpMaterial::Other)
        }
        17 => {
            let p = read_mpi(&mut reader)?;
            read_mpi(&mut reader)?;
            read_mpi(&mut reader)?;
            read_mpi(&mut reader)?;
            (mpi_bits(p), None, OpenPgpMaterial::Other)
        }
        18 | 19 | 22 => {
            let oid_length = usize::from(reader.read_u8()?);
            let oid = reader.read_bytes(oid_length)?;
            let point = read_mpi(&mut reader)?;
            let curve = curve_name(oid);
            let bits = curve.as_deref().and_then(curve_bits);
            let material = if algorithm == 22 {
                OpenPgpMaterial::EdDsa {
                    curve: oid.to_vec(),
                    point: point.to_vec(),
                }
            } else {
                OpenPgpMaterial::Other
            };
            (bits, curve, material)
        }
        _ => (None, None, OpenPgpMaterial::Other),
    };
    let public_len = reader.position();
    let public = body.get(..public_len).unwrap_or(body);
    let fingerprint = fingerprint(public)?;
    let key_id = fingerprint
        .get(fingerprint.len().saturating_sub(16)..)
        .unwrap_or("")
        .to_owned();
    let mut findings = Vec::new();
    if matches!(algorithm, 1..=3) {
        if let Some(bits) = key_bits {
            if bits < 2_048 {
                add_finding(
                    &mut findings,
                    "openpgp_small_rsa_key",
                    "Small RSA OpenPGP key",
                    Severity::High,
                    format!("{bits}-bit RSA key"),
                );
            }
        }
    }
    if algorithm == 17 {
        add_finding(
            &mut findings,
            "openpgp_dsa_key",
            "DSA OpenPGP key",
            Severity::High,
            "DSA keys are deprecated in modern OpenPGP".to_owned(),
        );
    }
    if secret {
        add_finding(
            &mut findings,
            "openpgp_secret_key",
            "OpenPGP secret-key packet present",
            Severity::High,
            "the file contains secret key material; its bytes are not reported".to_owned(),
        );
    }
    Ok(OpenPgpKey {
        version,
        algorithm,
        algorithm_name: algorithm_name(algorithm),
        key_bits,
        curve,
        created,
        fingerprint,
        key_id,
        subkey,
        secret,
        public_body: public.to_vec(),
        material,
        revoked: false,
        revocation_status: None,
        expires: None,
        self_signed: false,
        findings,
    })
}

fn read_mpi<'a>(reader: &mut Reader<'a>) -> Result<&'a [u8], OpenPgpError> {
    let bits = usize::from(reader.read_u16_be()?);
    let bytes = bits
        .checked_add(7)
        .and_then(|value| value.checked_div(8))
        .ok_or(OpenPgpError::Invalid)?;
    reader.read_bytes(bytes).map_err(OpenPgpError::Core)
}

fn mpi_bits(bytes: &[u8]) -> Option<usize> {
    let first = bytes.iter().position(|byte| *byte != 0)?;
    let value = *bytes.get(first)?;
    let remaining = bytes.len().checked_sub(first)?.checked_sub(1)?;
    let leading = usize::try_from(value.leading_zeros()).ok()?;
    remaining
        .checked_mul(8)?
        .checked_add(8_usize.checked_sub(leading)?)
}

fn fingerprint(body: &[u8]) -> Result<String, OpenPgpError> {
    let length = u16::try_from(body.len())
        .map_err(|_error| OpenPgpError::LimitExceeded("OpenPGP key packet"))?;
    let mut material = Vec::with_capacity(body.len().saturating_add(3));
    material.push(0x99);
    material.extend_from_slice(&length.to_be_bytes());
    material.extend_from_slice(body);
    Ok(hex_upper(&sha1(&material)))
}

fn hex_upper(bytes: &[u8]) -> String {
    let mut output = String::with_capacity(bytes.len().saturating_mul(2));
    for byte in bytes {
        let _ = core::fmt::Write::write_fmt(&mut output, format_args!("{byte:02X}"));
    }
    output
}

fn curve_name(oid: &[u8]) -> Option<String> {
    let name = match oid {
        [0x2a, 0x86, 0x48, 0xce, 0x3d, 0x03, 0x01, 0x07] => "P-256",
        [0x2b, 0x81, 0x04, 0x00, 0x22] => "P-384",
        [0x2b, 0x81, 0x04, 0x00, 0x23] => "P-521",
        [0x2b, 0x65, 0x70] | [0x2b, 0x06, 0x01, 0x04, 0x01, 0xda, 0x47, 0x0f, 0x01] => "Ed25519",
        [0x2b, 0x65, 0x71] => "Ed448",
        [0x2b, 0x65, 0x6e] => "X25519",
        [0x2b, 0x65, 0x6f] => "X448",
        [0x2b, 0x81, 0x04, 0x00, 0x0a] => "secp256k1",
        _ => return None,
    };
    Some(name.to_owned())
}

fn curve_bits(curve: &str) -> Option<usize> {
    match curve {
        "P-256" | "Ed25519" | "X25519" | "secp256k1" => Some(256),
        "P-384" => Some(384),
        "P-521" => Some(521),
        "Ed448" | "X448" => Some(448),
        _ => None,
    }
}

const fn algorithm_name(algorithm: u8) -> &'static str {
    match algorithm {
        1 => "RSA",
        2 => "RSA Encrypt-Only",
        3 => "RSA Sign-Only",
        16 => "ElGamal",
        17 => "DSA",
        18 => "ECDH",
        19 => "ECDSA",
        22 => "EdDSA",
        20 => "ElGamal Sign",
        _ => "Unknown",
    }
}

fn find(haystack: &[u8], needle: &[u8]) -> Option<usize> {
    if needle.is_empty() || haystack.len() < needle.len() {
        return None;
    }
    haystack
        .windows(needle.len())
        .position(|window| window == needle)
}

fn add_finding(
    findings: &mut Vec<OpenPgpFinding>,
    code: &'static str,
    title: &'static str,
    severity: Severity,
    detail: String,
) {
    if findings.iter().any(|finding| finding.code == code) {
        return;
    }
    findings.push(OpenPgpFinding {
        code,
        title,
        severity,
        detail,
    });
}

#[cfg(test)]
mod tests {
    #![allow(
        clippy::arithmetic_side_effects,
        clippy::expect_used,
        clippy::indexing_slicing,
        clippy::panic,
        clippy::unwrap_used
    )]

    use super::{OpenPgpVerification, audit_openpgp, verify_openpgp_detached};

    #[test]
    fn parses_rsa_public_key_block() {
        let document =
            audit_openpgp(include_bytes!("../tests/fixtures/openpgp_rsa.asc")).expect("openpgp");
        assert!(!document.keys().is_empty());
        assert_eq!(document.keys()[0].algorithm_name(), "RSA");
        assert_eq!(document.keys()[0].key_bits(), Some(2048));
        assert_eq!(document.keys()[0].fingerprint().len(), 40);
        assert_ne!(document.user_ids().len(), 0);
        assert!(document.signature_packets() > 0);
        assert!(document.keys()[0].self_signed());
        assert!(!document.keys()[0].revoked());
        assert!(document.verified_signatures() > 0);
    }

    #[test]
    fn verifies_direct_introducer_certification() {
        let introduced = audit_openpgp(include_bytes!("../tests/fixtures/openpgp_introduced.asc"))
            .expect("introduced key");
        let signer_keyring = audit_openpgp(include_bytes!(
            "../tests/fixtures/openpgp_introducer.pub.asc"
        ))
        .expect("introducer key");
        let introductions = super::verify_openpgp_introducers(&introduced, &signer_keyring);
        assert_eq!(introductions.len(), 1);
        assert_eq!(introductions[0].user_id(), "WoT A <a@example.test>");
        assert_eq!(
            introductions[0].signer_fingerprint(),
            signer_keyring.keys()[0].fingerprint()
        );
        let none = audit_openpgp(include_bytes!("../tests/fixtures/openpgp_ed25519.pub.asc"))
            .expect("other key");
        assert_eq!(super::verify_openpgp_introducers(&introduced, &none), []);
    }

    #[test]
    fn verifies_transitive_introducer_path() {
        let target = audit_openpgp(include_bytes!(
            "../tests/fixtures/openpgp_transitive_target.asc"
        ))
        .expect("target");
        let intermediate = audit_openpgp(include_bytes!(
            "../tests/fixtures/openpgp_transitive_intermediate.asc"
        ))
        .expect("intermediate");
        let root = audit_openpgp(include_bytes!(
            "../tests/fixtures/openpgp_transitive_root.asc"
        ))
        .expect("root");
        let introductions = super::verify_openpgp_trust(
            &target,
            std::slice::from_ref(&root),
            std::slice::from_ref(&intermediate),
            4,
        );
        assert_eq!(introductions.len(), 1);
        assert_eq!(introductions[0].depth(), 2);
        assert_eq!(
            introductions[0].path().first().map(String::as_str),
            target.keys().first().map(super::OpenPgpKey::fingerprint)
        );
        assert_eq!(
            introductions[0].path().last().map(String::as_str),
            root.keys().first().map(super::OpenPgpKey::fingerprint)
        );
        assert_eq!(
            super::verify_openpgp_trust(&target, &[root], &[], 4),
            Vec::<super::OpenPgpIntroduction>::new()
        );
    }

    #[test]
    fn verifies_revoked_key_and_reports_reason() {
        let document = audit_openpgp(include_bytes!("../tests/fixtures/openpgp_revoked.pub.asc"))
            .expect("revoked openpgp");
        assert_eq!(document.keys()[0].algorithm_name(), "EdDSA");
        assert!(document.keys()[0].revoked());
        assert_eq!(
            document.keys()[0].revocation_status(),
            Some(super::OpenPgpSignatureStatus::Verified)
        );
        assert!(document.keys()[0].self_signed());
        assert!(
            document.keys()[0]
                .findings()
                .iter()
                .any(|finding| finding.code() == "openpgp_key_revoked")
        );
        let revocation = document
            .revocation_signatures()
            .next()
            .expect("revocation signature");
        assert_eq!(revocation.signature_type(), 0x20);
        assert_eq!(revocation.status(), super::OpenPgpSignatureStatus::Verified);
        assert_eq!(revocation.revocation_reason(), Some(0));
    }

    #[test]
    fn verifies_detached_rsa_and_eddsa_signatures() {
        let data = include_bytes!("../tests/fixtures/openpgp_data.txt");
        let rsa = audit_openpgp(include_bytes!("../tests/fixtures/openpgp_rsa.pub.asc"))
            .expect("rsa key");
        assert_eq!(
            verify_openpgp_detached(
                &rsa,
                include_bytes!("../tests/fixtures/openpgp_rsa.sig.asc"),
                data
            )
            .expect("rsa verify"),
            OpenPgpVerification::Verified
        );
        let ed = audit_openpgp(include_bytes!("../tests/fixtures/openpgp_ed25519.pub.asc"))
            .expect("ed key");
        assert_eq!(
            verify_openpgp_detached(
                &ed,
                include_bytes!("../tests/fixtures/openpgp_ed25519.sig.asc"),
                data
            )
            .expect("ed verify"),
            OpenPgpVerification::Verified
        );
        let mut tampered = data.to_vec();
        tampered[0] ^= 1;
        assert_eq!(
            verify_openpgp_detached(
                &rsa,
                include_bytes!("../tests/fixtures/openpgp_rsa.sig.asc"),
                &tampered
            )
            .expect("tampered verify"),
            OpenPgpVerification::Failed
        );
    }

    #[test]
    fn parses_ed25519_public_key_block() {
        let document = audit_openpgp(include_bytes!("../tests/fixtures/openpgp_ed25519.pgp"))
            .expect("openpgp");
        assert_eq!(document.keys()[0].algorithm_name(), "EdDSA");
        assert_eq!(document.keys()[0].curve(), Some("Ed25519"));
        assert_eq!(document.keys()[0].key_bits(), Some(256));
    }
}
