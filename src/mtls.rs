//! Bounded mTLS client credential loading and `CertificateVerify` signing.
//!
//! Supports unencrypted PKCS#8, PKCS#1 RSA, and SEC1 EC private keys in PEM or
//! DER form. Certificate chains must be PEM or a single DER certificate; the
//! leaf public key and `clientAuth` extended key usage are checked before the
//! credential is accepted.

use std::io;
use std::path::Path;

use sk3w3r_core::bytes::Reader;
use sk3w3r_core::crypto::ecdsa::{
    sign_p256, sign_p384, sign_p521, verify_p256, verify_p384, verify_p521,
};
use sk3w3r_core::crypto::ed25519::{public_key_ed25519, sign_ed25519, verify_ed25519};
use sk3w3r_core::crypto::rsa::{Digest, sign_pkcs1_v1_5, verify_pkcs1_v1_5};
use sk3w3r_core::encoding::base64;
use sk3w3r_core::error::Error as CoreError;
use sk3w3r_core::wire::tls::client_auth::{
    ClientAuthKey, sign_client_certificate_verify, write_ecdsa_signature_der,
};
use sk3w3r_core::x509::cert::Certificate;
use sk3w3r_core::x509::der::{TagClass, Tlv, read_tlv};
use sk3w3r_core::x509::oid;

use crate::pki::parse_certificate_bundle;
use crate::probe::CertificateSummary;

/// Maximum certificate-chain file size.
pub const MAX_CLIENT_CERT_BYTES: u64 = 16 * 1024 * 1024;
/// Maximum private-key file size.
pub const MAX_CLIENT_KEY_BYTES: u64 = 1024 * 1024;
/// Maximum decoded private-key DER size.
pub const MAX_CLIENT_KEY_DER_BYTES: usize = 1024 * 1024;

const PEM_ENCRYPTED: &[u8] = b"-----BEGIN ENCRYPTED PRIVATE KEY-----";
const PEM_PKCS8: &[u8] = b"-----BEGIN PRIVATE KEY-----";
const PEM_RSA: &[u8] = b"-----BEGIN RSA PRIVATE KEY-----";
const PEM_EC: &[u8] = b"-----BEGIN EC PRIVATE KEY-----";
const PEM_OPENSSH: &[u8] = b"-----BEGIN OPENSSH PRIVATE KEY-----";

/// mTLS credential loading failure.
#[derive(Debug)]
#[non_exhaustive]
pub enum MtlsError {
    /// File access failed.
    Io(io::Error),
    /// A size or count cap was exceeded.
    TooLarge,
    /// PEM or DER framing is malformed.
    Invalid,
    /// Encrypted or otherwise unsupported private-key containers were supplied.
    Unsupported,
    /// The private key does not match the leaf certificate.
    Mismatch,
    /// The leaf certificate is not valid for client authentication.
    NotClientAuth,
    /// A cryptographic parser or self-test rejected the key.
    Crypto(CoreError),
}

impl std::fmt::Display for MtlsError {
    #[inline]
    fn fmt(&self, formatter: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        match self {
            Self::Io(error) => write!(formatter, "mTLS credential I/O failed: {error}"),
            Self::TooLarge => formatter.write_str("mTLS credential exceeds a size cap"),
            Self::Invalid => formatter.write_str("mTLS credential is malformed"),
            Self::Unsupported => {
                formatter.write_str("mTLS private key format is unsupported or encrypted")
            }
            Self::Mismatch => formatter.write_str("mTLS private key does not match the leaf"),
            Self::NotClientAuth => {
                formatter.write_str("mTLS leaf certificate is not valid for client authentication")
            }
            Self::Crypto(error) => write!(formatter, "mTLS credential crypto error: {error}"),
        }
    }
}

impl std::error::Error for MtlsError {
    #[inline]
    fn source(&self) -> Option<&(dyn std::error::Error + 'static)> {
        match self {
            Self::Io(error) => Some(error),
            Self::Crypto(error) => Some(error),
            _ => None,
        }
    }
}

impl From<io::Error> for MtlsError {
    #[inline]
    fn from(error: io::Error) -> Self {
        Self::Io(error)
    }
}

impl From<CoreError> for MtlsError {
    #[inline]
    fn from(error: CoreError) -> Self {
        Self::Crypto(error)
    }
}

#[derive(Debug)]
enum ClientKey {
    Rsa {
        modulus: Vec<u8>,
        private_exponent: Vec<u8>,
    },
    P256([u8; 32]),
    P384([u8; 48]),
    P521([u8; 66]),
    Ed25519([u8; 32]),
}

impl ClientKey {
    const fn preferred_scheme(&self) -> u16 {
        match self {
            Self::Rsa { .. } => 0x0804,
            Self::P256(_) => 0x0403,
            Self::P384(_) => 0x0503,
            Self::P521(_) => 0x0603,
            Self::Ed25519(_) => 0x0807,
        }
    }

    const fn supports_scheme(&self, scheme: u16) -> bool {
        match self {
            Self::Rsa { .. } => {
                matches!(scheme, 0x0804..=0x0806)
            }
            Self::P256(_) => scheme == 0x0403,
            Self::P384(_) => scheme == 0x0503,
            Self::P521(_) => scheme == 0x0603,
            Self::Ed25519(_) => scheme == 0x0807,
        }
    }

    fn as_core(&self) -> ClientAuthKey<'_> {
        match self {
            Self::Rsa {
                modulus,
                private_exponent,
            } => ClientAuthKey::RsaPss {
                modulus,
                private_exponent,
            },
            Self::P256(secret) => ClientAuthKey::P256(secret),
            Self::P384(secret) => ClientAuthKey::P384(secret),
            Self::P521(secret) => ClientAuthKey::P521(secret),
            Self::Ed25519(secret) => ClientAuthKey::Ed25519(secret),
        }
    }
}

/// Loaded client certificate chain and private key.
#[derive(Debug)]
#[non_exhaustive]
pub struct ClientAuth {
    certificates: Vec<Vec<u8>>,
    key: ClientKey,
}

impl ClientAuth {
    /// Loads a client certificate chain and private key from files.
    ///
    /// # Errors
    ///
    /// Returns [`MtlsError`] for I/O, size, framing, key-format, key-match,
    /// or client-auth EKU failures.
    #[inline]
    #[must_use = "the result must be handled"]
    pub fn load(cert_path: &Path, key_path: &Path) -> Result<Self, MtlsError> {
        let cert_metadata = std::fs::metadata(cert_path)?;
        if cert_metadata.len() > MAX_CLIENT_CERT_BYTES {
            return Err(MtlsError::TooLarge);
        }
        let key_metadata = std::fs::metadata(key_path)?;
        if key_metadata.len() > MAX_CLIENT_KEY_BYTES {
            return Err(MtlsError::TooLarge);
        }
        let certificates = std::fs::read(cert_path)?;
        let key = std::fs::read(key_path)?;
        Self::parse(&certificates, &key)
    }

    /// Parses certificate-chain and private-key bytes.
    ///
    /// # Errors
    ///
    /// Returns the same errors as [`Self::load`].
    #[inline]
    #[must_use = "the result must be handled"]
    pub fn parse(certificates: &[u8], key: &[u8]) -> Result<Self, MtlsError> {
        let chain = parse_certificate_bundle(certificates).map_err(|_error| MtlsError::Invalid)?;
        if chain.is_empty() {
            return Err(MtlsError::Invalid);
        }
        let summary = CertificateSummary::from_der(chain.first().ok_or(MtlsError::Invalid)?)
            .map_err(|_error| MtlsError::Invalid)?;
        if summary
            .extended_key_usage()
            .is_some_and(|usage| !usage.client_auth() && !usage.any())
        {
            return Err(MtlsError::NotClientAuth);
        }
        let key = parse_private_key(key)?;
        validate_leaf(chain.first().ok_or(MtlsError::Invalid)?, &key)?;
        Ok(Self {
            certificates: chain,
            key,
        })
    }

    /// Returns the DER certificate chain, leaf first.
    #[inline]
    #[must_use]
    pub fn certificates(&self) -> &[Vec<u8>] {
        &self.certificates
    }

    /// Returns the preferred TLS 1.3 signature scheme.
    #[inline]
    #[must_use]
    pub const fn preferred_scheme(&self) -> u16 {
        self.key.preferred_scheme()
    }

    /// Returns `true` when the credential supports the scheme.
    #[inline]
    #[must_use]
    pub const fn supports_scheme(&self, scheme: u16) -> bool {
        self.key.supports_scheme(scheme)
    }

    /// Returns a sufficient signature buffer size for the scheme.
    #[inline]
    #[must_use]
    pub fn signature_size(&self, _scheme: u16) -> usize {
        match self.key {
            ClientKey::Rsa { ref modulus, .. } => modulus.len(),
            ClientKey::P256(_) => 72,
            ClientKey::P384(_) => 104,
            ClientKey::P521(_) => 160,
            ClientKey::Ed25519(_) => 64,
        }
    }

    /// Returns the first requested scheme supported by this credential.
    #[inline]
    #[must_use]
    pub fn select_scheme(&self, requested: &[u16]) -> Option<u16> {
        requested
            .iter()
            .copied()
            .find(|scheme| self.supports_scheme(*scheme))
            .or_else(|| {
                Some(self.preferred_scheme())
                    .filter(|scheme| requested.is_empty() || requested.contains(scheme))
            })
    }

    /// Returns `true` when the credential supports a TLS 1.2 scheme.
    #[inline]
    #[must_use]
    pub const fn supports_tls12_scheme(&self, scheme: u16) -> bool {
        match self.key {
            ClientKey::Rsa { .. } => matches!(scheme, 0x0401 | 0x0501 | 0x0601),
            ClientKey::P256(_) => scheme == 0x0403,
            ClientKey::P384(_) => scheme == 0x0503,
            ClientKey::P521(_) => scheme == 0x0603,
            ClientKey::Ed25519(_) => false,
        }
    }

    /// Returns the first TLS 1.2 scheme supported by this credential.
    #[inline]
    #[must_use]
    pub fn select_tls12_scheme(&self, requested: &[u16]) -> Option<u16> {
        requested
            .iter()
            .copied()
            .find(|scheme| self.supports_tls12_scheme(*scheme))
    }

    /// Signs a TLS 1.2 `CertificateVerify` over the handshake transcript.
    ///
    /// Ed25519 is not used for TLS 1.2 client authentication because the
    /// scheme does not define a hash-then-sign `DigitallySigned` encoding.
    ///
    /// # Errors
    ///
    /// Returns [`MtlsError`] for unsupported schemes or a short output buffer.
    #[inline]
    #[must_use = "the result must be handled"]
    pub fn sign_tls12(
        &self,
        scheme: u16,
        transcript: &[u8],
        signature: &mut [u8],
    ) -> Result<usize, MtlsError> {
        match (&self.key, scheme) {
            (
                ClientKey::Rsa {
                    modulus,
                    private_exponent,
                },
                0x0401 | 0x0501 | 0x0601,
            ) => {
                let digest = if scheme == 0x0401 {
                    Digest::Sha256
                } else if scheme == 0x0501 {
                    Digest::Sha384
                } else {
                    Digest::Sha512
                };
                sign_pkcs1_v1_5(modulus, private_exponent, digest, transcript, signature)?;
                Ok(modulus.len())
            }
            (ClientKey::P256(secret), 0x0403) => {
                let value = sign_p256(secret, transcript)?;
                write_ecdsa_signature_der(&value[..32], &value[32..], signature)
                    .map_err(MtlsError::Crypto)
            }
            (ClientKey::P384(secret), 0x0503) => {
                let value = sign_p384(secret, transcript)?;
                write_ecdsa_signature_der(&value[..48], &value[48..], signature)
                    .map_err(MtlsError::Crypto)
            }
            (ClientKey::P521(secret), 0x0603) => {
                let value = sign_p521(secret, transcript)?;
                write_ecdsa_signature_der(&value[..66], &value[66..], signature)
                    .map_err(MtlsError::Crypto)
            }
            _ => Err(MtlsError::Unsupported),
        }
    }

    /// Signs an `IKEv2` initiator AUTH payload with RSA/SHA-1.
    ///
    /// # Errors
    ///
    /// Returns [`MtlsError::Unsupported`] for non-RSA credentials or a short
    /// output buffer.
    #[inline]
    #[must_use = "the result must be handled"]
    pub fn sign_ike_auth(&self, message: &[u8], signature: &mut [u8]) -> Result<usize, MtlsError> {
        let ClientKey::Rsa {
            modulus,
            private_exponent,
        } = &self.key
        else {
            return Err(MtlsError::Unsupported);
        };
        if signature.len() != modulus.len() {
            return Err(MtlsError::Unsupported);
        }
        sign_pkcs1_v1_5(modulus, private_exponent, Digest::Sha1, message, signature)?;
        Ok(modulus.len())
    }

    /// Signs a TLS 1.3 client `CertificateVerify`.
    ///
    /// # Errors
    ///
    /// Returns [`MtlsError`] when the scheme is unsupported, the RSA salt has
    /// the wrong length, or the signature buffer is too small.
    #[inline]
    #[must_use = "the result must be handled"]
    pub fn sign_tls13(
        &self,
        scheme: u16,
        transcript_hash: &[u8],
        salt: &[u8],
        signature: &mut [u8],
    ) -> Result<usize, MtlsError> {
        Ok(sign_client_certificate_verify(
            self.key.as_core(),
            scheme,
            transcript_hash,
            salt,
            signature,
        )?)
    }
}

fn validate_leaf(der: &[u8], key: &ClientKey) -> Result<(), MtlsError> {
    let certificate = Certificate::parse(der).map_err(|_error| MtlsError::Invalid)?;
    let spki = certificate.tbs().subject_public_key_info();
    let algorithm = spki.algorithm().oid();
    let public = spki.key().bytes();
    match key {
        ClientKey::Rsa {
            modulus,
            private_exponent,
        } => {
            if algorithm != oid::RSA_ENCRYPTION && algorithm != oid::RSASSA_PSS {
                return Err(MtlsError::Mismatch);
            }
            let (cert_modulus, cert_exponent) = parse_rsa_public(public)?;
            if trim_zeros(&cert_modulus) != trim_zeros(modulus)
                || trim_zeros(&cert_exponent) != [0x01, 0x00, 0x01]
            {
                return Err(MtlsError::Mismatch);
            }
            let message = b"sk3w3r mTLS key self-test";
            let mut signature = std::vec![0_u8; modulus.len()];
            sign_pkcs1_v1_5(
                modulus,
                private_exponent,
                Digest::Sha256,
                message,
                &mut signature,
            )?;
            if !verify_pkcs1_v1_5(
                &cert_modulus,
                &cert_exponent,
                Digest::Sha256,
                message,
                &signature,
            )? {
                return Err(MtlsError::Mismatch);
            }
        }
        ClientKey::P256(secret) => {
            check_ec_algorithm(
                algorithm,
                spki.algorithm().parameters().map(Tlv::value),
                oid::P256,
            )?;
            let message = b"sk3w3r mTLS key self-test";
            let signature = sign_p256(secret, message)?;
            if !verify_p256(message, &signature[..32], &signature[32..], public)? {
                return Err(MtlsError::Mismatch);
            }
        }
        ClientKey::P384(secret) => {
            check_ec_algorithm(
                algorithm,
                spki.algorithm().parameters().map(Tlv::value),
                oid::P384,
            )?;
            let message = b"sk3w3r mTLS key self-test";
            let signature = sign_p384(secret, message)?;
            if !verify_p384(message, &signature[..48], &signature[48..], public)? {
                return Err(MtlsError::Mismatch);
            }
        }
        ClientKey::P521(secret) => {
            check_ec_algorithm(
                algorithm,
                spki.algorithm().parameters().map(Tlv::value),
                oid::P521,
            )?;
            let message = b"sk3w3r mTLS key self-test";
            let signature = sign_p521(secret, message)?;
            if !verify_p521(message, &signature[..66], &signature[66..], public)? {
                return Err(MtlsError::Mismatch);
            }
        }
        ClientKey::Ed25519(secret) => {
            if algorithm != oid::ED25519 || public.len() != 32 {
                return Err(MtlsError::Mismatch);
            }
            let derived = public_key_ed25519(secret)?;
            if public != derived {
                return Err(MtlsError::Mismatch);
            }
            let message = b"sk3w3r mTLS key self-test";
            let signature = sign_ed25519(secret, message)?;
            if !verify_ed25519(message, &signature, public)? {
                return Err(MtlsError::Mismatch);
            }
        }
    }
    Ok(())
}

fn check_ec_algorithm(
    algorithm: &[u8],
    parameters: Option<&[u8]>,
    expected_curve: &[u8],
) -> Result<(), MtlsError> {
    if algorithm != oid::EC_PUBLIC_KEY || parameters != Some(expected_curve) {
        return Err(MtlsError::Mismatch);
    }
    Ok(())
}

fn parse_rsa_public(public: &[u8]) -> Result<(Vec<u8>, Vec<u8>), MtlsError> {
    let mut reader = Reader::new(public);
    let sequence = read_tlv(&mut reader)?;
    require_universal(sequence, 16, true)?;
    if !reader.is_empty() {
        return Err(MtlsError::Invalid);
    }
    let mut content = Reader::new(sequence.value());
    let modulus = read_integer(read_tlv(&mut content)?)?;
    let exponent = read_integer(read_tlv(&mut content)?)?;
    if !content.is_empty() {
        return Err(MtlsError::Invalid);
    }
    Ok((modulus.to_vec(), exponent.to_vec()))
}

fn parse_private_key(data: &[u8]) -> Result<ClientKey, MtlsError> {
    let der = decode_key_pem(data)?;
    if der.len() > MAX_CLIENT_KEY_DER_BYTES {
        return Err(MtlsError::TooLarge);
    }
    let mut reader = Reader::new(&der);
    let top = read_tlv(&mut reader)?;
    require_universal(top, 16, true)?;
    if !reader.is_empty() {
        return Err(MtlsError::Invalid);
    }
    let mut fields = Reader::new(top.value());
    let version = read_integer(read_tlv(&mut fields)?)?;
    if version != [0] && version != [1] {
        return Err(MtlsError::Invalid);
    }
    let second = read_tlv(&mut fields)?;
    match second.tag().universal_number() {
        Some(16) => parse_pkcs8(top.value()),
        Some(2) => parse_rsa_private(top.value()),
        Some(4) => parse_ec_private(top.value(), None),
        _ => Err(MtlsError::Invalid),
    }
}

fn parse_pkcs8(sequence: &[u8]) -> Result<ClientKey, MtlsError> {
    let mut fields = Reader::new(sequence);
    let _version = read_integer(read_tlv(&mut fields)?)?;
    let algorithm = read_tlv(&mut fields)?;
    require_universal(algorithm, 16, true)?;
    let private = read_octet_string(read_tlv(&mut fields)?)?;
    if !fields.is_empty() {
        let attributes = read_tlv(&mut fields)?;
        if attributes.tag().class() != TagClass::ContextSpecific || attributes.tag().number() != 0 {
            return Err(MtlsError::Invalid);
        }
    }
    if !fields.is_empty() {
        return Err(MtlsError::Invalid);
    }
    let mut algorithm_fields = Reader::new(algorithm.value());
    let oid = read_oid(read_tlv(&mut algorithm_fields)?)?;
    let parameters = if algorithm_fields.is_empty() {
        None
    } else {
        Some(read_tlv(&mut algorithm_fields)?)
    };
    if oid == oid::RSA_ENCRYPTION || oid == oid::RSASSA_PSS {
        return parse_rsa_private_der(private);
    }
    if oid == oid::EC_PUBLIC_KEY {
        let Some(parameters) = parameters else {
            return parse_ec_private_der(private, None);
        };
        let curve = read_oid(parameters)?;
        return parse_ec_private_der(private, Some(curve));
    }
    if oid == oid::ED25519 {
        let seed = if private.len() == 32 {
            private
        } else {
            let mut reader = Reader::new(private);
            let inner = read_tlv(&mut reader)?;
            require_universal(inner, 4, false)?;
            if !reader.is_empty() {
                return Err(MtlsError::Invalid);
            }
            inner.value()
        };
        if seed.len() != 32 {
            return Err(MtlsError::Invalid);
        }
        let mut secret = [0_u8; 32];
        secret.copy_from_slice(seed);
        return Ok(ClientKey::Ed25519(secret));
    }
    Err(MtlsError::Unsupported)
}

fn parse_rsa_private_der(der: &[u8]) -> Result<ClientKey, MtlsError> {
    if der.len() > MAX_CLIENT_KEY_DER_BYTES {
        return Err(MtlsError::TooLarge);
    }
    let mut reader = Reader::new(der);
    let top = read_tlv(&mut reader)?;
    require_universal(top, 16, true)?;
    if !reader.is_empty() {
        return Err(MtlsError::Invalid);
    }
    parse_rsa_private(top.value())
}

fn parse_rsa_private(sequence: &[u8]) -> Result<ClientKey, MtlsError> {
    let mut fields = Reader::new(sequence);
    let version = read_integer(read_tlv(&mut fields)?)?;
    if version != [0] {
        return Err(MtlsError::Unsupported);
    }
    let modulus = read_integer(read_tlv(&mut fields)?)?.to_vec();
    let public_exponent = read_integer(read_tlv(&mut fields)?)?;
    let private_exponent = read_integer(read_tlv(&mut fields)?)?.to_vec();
    if private_exponent.is_empty()
        || !(128..=512).contains(&modulus.len())
        || modulus.last().copied().unwrap_or(0) & 1 == 0
        || !matches!(public_exponent, [0x01, 0x00, 0x01] | [0x03])
    {
        return Err(MtlsError::Unsupported);
    }
    Ok(ClientKey::Rsa {
        modulus,
        private_exponent,
    })
}

fn parse_ec_private_der(der: &[u8], expected_curve: Option<&[u8]>) -> Result<ClientKey, MtlsError> {
    if der.len() > MAX_CLIENT_KEY_DER_BYTES {
        return Err(MtlsError::TooLarge);
    }
    let mut reader = Reader::new(der);
    let top = read_tlv(&mut reader)?;
    require_universal(top, 16, true)?;
    if !reader.is_empty() {
        return Err(MtlsError::Invalid);
    }
    parse_ec_private(top.value(), expected_curve)
}

fn parse_ec_private(
    sequence: &[u8],
    expected_curve: Option<&[u8]>,
) -> Result<ClientKey, MtlsError> {
    let mut fields = Reader::new(sequence);
    let version = read_integer(read_tlv(&mut fields)?)?;
    if version != [1] {
        return Err(MtlsError::Invalid);
    }
    let private = read_octet_string(read_tlv(&mut fields)?)?;
    let mut curve = expected_curve;
    while !fields.is_empty() {
        let field = read_tlv(&mut fields)?;
        if field.tag().class() == TagClass::ContextSpecific && field.tag().number() == 0 {
            let mut parameters = Reader::new(field.value());
            let oid = read_oid(read_tlv(&mut parameters)?)?;
            if !parameters.is_empty() {
                return Err(MtlsError::Invalid);
            }
            if curve.is_some_and(|expected| expected != oid) {
                return Err(MtlsError::Mismatch);
            }
            curve = Some(oid);
        }
    }
    let Some(curve) = curve else {
        return Err(MtlsError::Unsupported);
    };
    let length = if curve == oid::P256 {
        32
    } else if curve == oid::P384 {
        48
    } else if curve == oid::P521 {
        66
    } else {
        return Err(MtlsError::Unsupported);
    };
    if private.len() > length {
        return Err(MtlsError::Invalid);
    }
    let mut scalar = [0_u8; 66];
    let start = length.saturating_sub(private.len());
    scalar
        .get_mut(start..length)
        .ok_or(MtlsError::Invalid)?
        .copy_from_slice(private);
    if curve == oid::P256 {
        let mut secret = [0_u8; 32];
        secret.copy_from_slice(scalar.get(..32).ok_or(MtlsError::Invalid)?);
        return Ok(ClientKey::P256(secret));
    }
    if curve == oid::P384 {
        let mut secret = [0_u8; 48];
        secret.copy_from_slice(scalar.get(..48).ok_or(MtlsError::Invalid)?);
        return Ok(ClientKey::P384(secret));
    }
    Ok(ClientKey::P521(scalar))
}

fn decode_key_pem(data: &[u8]) -> Result<Vec<u8>, MtlsError> {
    if data.is_empty() {
        return Err(MtlsError::Invalid);
    }
    if find(data, PEM_ENCRYPTED).is_some() || find(data, PEM_OPENSSH).is_some() {
        return Err(MtlsError::Unsupported);
    }
    let markers = [
        (PEM_PKCS8, b"-----END PRIVATE KEY-----".as_slice()),
        (PEM_RSA, b"-----END RSA PRIVATE KEY-----".as_slice()),
        (PEM_EC, b"-----END EC PRIVATE KEY-----".as_slice()),
    ];
    for (begin, end) in markers {
        if let Some(start) = find(data, begin) {
            let body_start = start.saturating_add(begin.len());
            let body = data.get(body_start..).ok_or(MtlsError::Invalid)?;
            let end_offset = find(body, end).ok_or(MtlsError::Invalid)?;
            let encoded = body.get(..end_offset).ok_or(MtlsError::Invalid)?;
            let capacity = encoded
                .len()
                .checked_mul(3)
                .and_then(|value| value.checked_div(4))
                .and_then(|value| value.checked_add(3))
                .ok_or(MtlsError::TooLarge)?;
            if capacity > MAX_CLIENT_KEY_DER_BYTES {
                return Err(MtlsError::TooLarge);
            }
            let mut der = vec![0_u8; capacity];
            let written =
                base64::decode_into(encoded, &mut der).map_err(|_error| MtlsError::Invalid)?;
            der.truncate(written);
            if der.is_empty() {
                return Err(MtlsError::Invalid);
            }
            return Ok(der);
        }
    }
    if data.first() == Some(&0x30) {
        return Ok(data.to_vec());
    }
    Err(MtlsError::Invalid)
}

fn find(haystack: &[u8], needle: &[u8]) -> Option<usize> {
    if needle.is_empty() || haystack.len() < needle.len() {
        return None;
    }
    haystack
        .windows(needle.len())
        .position(|window| window == needle)
}

fn read_integer(tlv: Tlv<'_>) -> Result<&[u8], MtlsError> {
    require_universal(tlv, 2, false)?;
    let value = tlv.value();
    let Some(first) = value.first().copied() else {
        return Err(MtlsError::Invalid);
    };
    if first & 0x80 != 0 {
        return Err(MtlsError::Invalid);
    }
    if value == [0] {
        return Ok(value);
    }
    let value = if first == 0 {
        value.get(1..).ok_or(MtlsError::Invalid)?
    } else {
        value
    };
    if value.is_empty() {
        return Err(MtlsError::Invalid);
    }
    Ok(value)
}

fn read_oid(tlv: Tlv<'_>) -> Result<&[u8], MtlsError> {
    require_universal(tlv, 6, false)?;
    if tlv.value().is_empty() {
        return Err(MtlsError::Invalid);
    }
    Ok(tlv.value())
}

fn read_octet_string(tlv: Tlv<'_>) -> Result<&[u8], MtlsError> {
    require_universal(tlv, 4, false)?;
    Ok(tlv.value())
}

fn require_universal(tlv: Tlv<'_>, number: u32, constructed: bool) -> Result<(), MtlsError> {
    if tlv.tag().class() != TagClass::Universal
        || tlv.tag().number() != number
        || tlv.tag().is_constructed() != constructed
    {
        return Err(MtlsError::Invalid);
    }
    Ok(())
}

fn trim_zeros(value: &[u8]) -> &[u8] {
    let mut start = 0_usize;
    while start.saturating_add(1) < value.len() && value.get(start) == Some(&0) {
        start = start.saturating_add(1);
    }
    value.get(start..).unwrap_or(&[])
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

    use super::{ClientAuth, MtlsError};
    use sk3w3r_core::wire::tls::client_auth::{
        client_certificate_verify_input, write_client_certificate_verify,
    };
    use sk3w3r_core::x509::cert::Certificate;
    use sk3w3r_core::x509::keys::EcdsaSignature;

    const RSA_CERT: &[u8] = include_bytes!("../tests/fixtures/mtls_rsa2048_cert.der");
    const RSA_KEY: &[u8] = include_bytes!("../tests/fixtures/mtls_rsa2048_key.der");
    const P256_CERT: &[u8] = include_bytes!("../tests/fixtures/mtls_p256_cert.der");
    const P256_KEY: &[u8] = include_bytes!("../tests/fixtures/mtls_p256_key.der");
    const P384_CERT: &[u8] = include_bytes!("../tests/fixtures/mtls_p384_cert.der");
    const P384_KEY: &[u8] = include_bytes!("../tests/fixtures/mtls_p384_key.der");
    const P521_CERT: &[u8] = include_bytes!("../tests/fixtures/mtls_p521_cert.der");
    const P521_KEY: &[u8] = include_bytes!("../tests/fixtures/mtls_p521_key.der");
    const ED25519_CERT: &[u8] = include_bytes!("../tests/fixtures/mtls_ed25519_cert.der");
    const ED25519_KEY: &[u8] = include_bytes!("../tests/fixtures/mtls_ed25519_key.der");

    fn signed_input(hash: &[u8]) -> std::vec::Vec<u8> {
        let mut input = [0_u8; 192];
        let length = client_certificate_verify_input(hash, &mut input).expect("input");
        input[..length].to_vec()
    }

    fn verify(cert: &[u8], scheme: u16, hash: &[u8], signature: &[u8]) -> bool {
        let certificate = Certificate::parse(cert).expect("certificate");
        let spki = certificate.tbs().subject_public_key_info();
        let message = signed_input(hash);
        match scheme {
            0x0807 => sk3w3r_core::crypto::ed25519::verify_ed25519(
                &message,
                signature,
                spki.key().bytes(),
            )
            .expect("ed25519"),
            0x0403 | 0x0503 | 0x0603 => {
                let parsed = EcdsaSignature::parse(signature).expect("ecdsa");
                let result = match scheme {
                    0x0403 => sk3w3r_core::crypto::ecdsa::verify_p256(
                        &message,
                        parsed.r(),
                        parsed.s(),
                        spki.key().bytes(),
                    ),
                    0x0503 => sk3w3r_core::crypto::ecdsa::verify_p384(
                        &message,
                        parsed.r(),
                        parsed.s(),
                        spki.key().bytes(),
                    ),
                    _ => sk3w3r_core::crypto::ecdsa::verify_p521(
                        &message,
                        parsed.r(),
                        parsed.s(),
                        spki.key().bytes(),
                    ),
                };
                result.expect("ecdsa")
            }
            0x0804 => {
                let (modulus, exponent) = crate::mtls::tests::rsa_public(spki.key().bytes());
                sk3w3r_core::crypto::rsa::verify_pss(
                    &modulus,
                    &exponent,
                    sk3w3r_core::crypto::rsa::Digest::Sha256,
                    sk3w3r_core::crypto::rsa::Digest::Sha256,
                    32,
                    &message,
                    signature,
                )
                .expect("rsa")
            }
            _ => false,
        }
    }

    fn rsa_public(public: &[u8]) -> (std::vec::Vec<u8>, std::vec::Vec<u8>) {
        let mut reader = sk3w3r_core::bytes::Reader::new(public);
        let sequence = sk3w3r_core::x509::der::read_tlv(&mut reader).expect("rsa public sequence");
        let mut content = sk3w3r_core::bytes::Reader::new(sequence.value());
        let modulus = sk3w3r_core::x509::der::read_tlv(&mut content).expect("modulus");
        let exponent = sk3w3r_core::x509::der::read_tlv(&mut content).expect("exponent");
        (modulus.value().to_vec(), exponent.value().to_vec())
    }

    #[test]
    fn loads_all_supported_client_keys_and_verifies_signatures() {
        for (index, (cert, key, scheme)) in [
            (RSA_CERT, RSA_KEY, 0x0804),
            (P256_CERT, P256_KEY, 0x0403),
            (P384_CERT, P384_KEY, 0x0503),
            (P521_CERT, P521_KEY, 0x0603),
            (ED25519_CERT, ED25519_KEY, 0x0807),
        ]
        .into_iter()
        .enumerate()
        {
            let auth = ClientAuth::parse(cert, key)
                .unwrap_or_else(|error| panic!("credential {index}: {error}"));
            assert!(auth.supports_scheme(scheme));
            let hash = [0x5a_u8; 32];
            let salt = [0x33_u8; 32];
            let mut signature = std::vec![0_u8; auth.signature_size(scheme)];
            let length = auth
                .sign_tls13(scheme, &hash, &salt, &mut signature)
                .expect("sign");
            assert!(verify(cert, scheme, &hash, &signature[..length]));
            let mut body = std::vec![0_u8; 520];
            let body_length =
                write_client_certificate_verify(scheme, &signature[..length], &mut body)
                    .expect("body");
            assert_eq!(body.get(..2), Some(&scheme.to_be_bytes()[..]));
            assert!(body_length > 4);
        }
    }

    #[test]
    fn signs_tls12_client_verify() {
        let transcript = b"sk3w3r TLS 1.2 transcript bytes";
        for (cert, key, scheme) in [
            (RSA_CERT, RSA_KEY, 0x0401),
            (P256_CERT, P256_KEY, 0x0403),
            (P384_CERT, P384_KEY, 0x0503),
            (P521_CERT, P521_KEY, 0x0603),
        ] {
            let auth = ClientAuth::parse(cert, key).expect("credential");
            assert!(auth.supports_tls12_scheme(scheme));
            let mut signature = std::vec![0_u8; auth.signature_size(scheme)];
            let length = auth
                .sign_tls12(scheme, transcript, &mut signature)
                .expect("sign");
            let signature = &signature[..length];
            let certificate = Certificate::parse(cert).expect("certificate");
            let spki = certificate.tbs().subject_public_key_info();
            let valid = match scheme {
                0x0401 => {
                    let (modulus, exponent) = rsa_public(spki.key().bytes());
                    sk3w3r_core::crypto::rsa::verify_pkcs1_v1_5(
                        &modulus,
                        &exponent,
                        sk3w3r_core::crypto::rsa::Digest::Sha256,
                        transcript,
                        signature,
                    )
                    .expect("rsa")
                }
                0x0403 | 0x0503 | 0x0603 => {
                    let parsed = EcdsaSignature::parse(signature).expect("ecdsa");
                    let result = match scheme {
                        0x0403 => sk3w3r_core::crypto::ecdsa::verify_p256(
                            transcript,
                            parsed.r(),
                            parsed.s(),
                            spki.key().bytes(),
                        ),
                        0x0503 => sk3w3r_core::crypto::ecdsa::verify_p384(
                            transcript,
                            parsed.r(),
                            parsed.s(),
                            spki.key().bytes(),
                        ),
                        _ => sk3w3r_core::crypto::ecdsa::verify_p521(
                            transcript,
                            parsed.r(),
                            parsed.s(),
                            spki.key().bytes(),
                        ),
                    };
                    result.expect("ecdsa")
                }
                _ => false,
            };
            assert!(valid);
        }
        let auth = ClientAuth::parse(ED25519_CERT, ED25519_KEY).expect("ed25519");
        assert!(!auth.supports_tls12_scheme(0x0807));
        assert_eq!(auth.select_tls12_scheme(&[0x0807]), None);
    }

    #[test]
    fn loads_pem_variants() {
        let cert = include_bytes!("../tests/fixtures/mtls_p256_cert.pem");
        let key = include_bytes!("../tests/fixtures/mtls_p256_key.pem");
        let auth = ClientAuth::parse(cert, key).expect("pem credential");
        assert_eq!(auth.preferred_scheme(), 0x0403);
    }

    #[test]
    fn rejects_mismatched_or_invalid_keys() {
        assert!(matches!(
            ClientAuth::parse(P256_CERT, P384_KEY),
            Err(MtlsError::Mismatch)
        ));
        assert!(matches!(
            ClientAuth::parse(RSA_CERT, P256_KEY),
            Err(MtlsError::Mismatch)
        ));
        assert!(matches!(
            ClientAuth::parse(
                P256_CERT,
                b"-----BEGIN ENCRYPTED PRIVATE KEY-----\nAA==\n-----END ENCRYPTED PRIVATE KEY-----"
            ),
            Err(MtlsError::Unsupported)
        ));
        assert!(matches!(
            ClientAuth::parse(P256_CERT, b"not a key"),
            Err(MtlsError::Invalid)
        ));
    }
}
