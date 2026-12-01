//! Explicit trust-anchor loading and certificate path validation.

use std::path::{Path, PathBuf};

use sk3w3r_core::crypto::ecdsa::{
    EcdsaDigest, verify_p256, verify_p256_with_digest, verify_p384, verify_p384_with_digest,
    verify_p521, verify_p521_with_digest,
};
use sk3w3r_core::crypto::ed25519::verify_ed25519;
use sk3w3r_core::crypto::ml_dsa::{
    ParameterSet as MlDsaParameterSet, PreHash, verify as verify_ml_dsa,
    verify_prehash as verify_ml_dsa_prehash,
};
use sk3w3r_core::crypto::rsa::{Digest, verify_pkcs1_v1_5, verify_pss};
use sk3w3r_core::crypto::slh_dsa::{
    ParameterSet as SlhDsaParameterSet, verify as verify_slh_dsa,
    verify_prehash as verify_slh_dsa_prehash,
};
use sk3w3r_core::encoding::base64;
use sk3w3r_core::error::Error as CoreError;
use sk3w3r_core::x509::cert::{AlgorithmIdentifier, Certificate, SubjectPublicKeyInfo};
use sk3w3r_core::x509::keys::{EcdsaSignature, PssHash, PssParameters, RsaPublicKey};
use sk3w3r_core::x509::name::Name;
use sk3w3r_core::x509::oid;

use crate::probe::{CertificateSummary, NameConstraintEntry};

const MAX_BUNDLE_BYTES: u64 = 16 * 1024 * 1024;
const MAX_ANCHORS: usize = 4_096;
const MAX_CERTIFICATE_BYTES: usize = 65_536;
const BEGIN_MARKER: &[u8] = b"-----BEGIN CERTIFICATE-----";
const END_MARKER: &[u8] = b"-----END CERTIFICATE-----";
const SYSTEM_BUNDLE_PATHS: &[&str] = &[
    "/etc/ssl/certs/ca-certificates.crt",
    "/etc/pki/tls/certs/ca-bundle.crt",
    "/etc/pki/ca-trust/extracted/pem/tls-ca-bundle.pem",
    "/etc/ssl/ca-bundle.pem",
    "/etc/ssl/cert.pem",
];

/// Errors raised while loading or using a trust store.
#[derive(Debug)]
#[non_exhaustive]
pub enum TrustError {
    /// The bundle could not be read.
    Io(std::io::Error),
    /// The bundle exceeded a size cap.
    TooLarge,
    /// The bundle contained no certificate.
    NoCertificates,
    /// The PEM framing was malformed.
    InvalidPem,
    /// A certificate failed to parse or decode.
    Certificate(CoreError),
}

impl std::fmt::Display for TrustError {
    #[inline]
    fn fmt(&self, formatter: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        match self {
            Self::Io(error) => write!(formatter, "trust store I/O failed: {error}"),
            Self::TooLarge => formatter.write_str("trust store exceeds the size cap"),
            Self::NoCertificates => formatter.write_str("trust store contains no certificates"),
            Self::InvalidPem => formatter.write_str("trust store has invalid PEM framing"),
            Self::Certificate(error) => write!(formatter, "trust store certificate: {error}"),
        }
    }
}

impl std::error::Error for TrustError {
    #[inline]
    fn source(&self) -> Option<&(dyn std::error::Error + 'static)> {
        match self {
            Self::Io(error) => Some(error),
            Self::Certificate(error) => Some(error),
            _ => None,
        }
    }
}

impl From<std::io::Error> for TrustError {
    #[inline]
    fn from(error: std::io::Error) -> Self {
        Self::Io(error)
    }
}

impl From<CoreError> for TrustError {
    #[inline]
    fn from(error: CoreError) -> Self {
        Self::Certificate(error)
    }
}

/// A set of explicitly trusted certificate encodings.
#[derive(Debug, Clone)]
#[non_exhaustive]
pub struct TrustStore {
    anchors: Vec<Vec<u8>>,
    subjects: Vec<Vec<u8>>,
}

impl TrustStore {
    /// Loads a PEM or single-DER trust bundle from a file.
    ///
    /// # Errors
    ///
    /// Returns [`TrustError`] for I/O, size, framing, decoding, or certificate
    /// parsing failures, or when the bundle has no certificates.
    #[inline]
    pub fn load(path: &Path) -> Result<Self, TrustError> {
        let metadata = std::fs::metadata(path)?;
        if metadata.len() > MAX_BUNDLE_BYTES {
            return Err(TrustError::TooLarge);
        }
        let data = std::fs::read(path)?;
        Self::parse_bundle(&data)
    }

    /// Loads the first readable bundle from a list of paths.
    ///
    /// Returns `Ok(None)` when none of the paths exist. If candidates exist but
    /// all fail to parse, the last error is returned.
    ///
    /// # Errors
    ///
    /// Returns [`TrustError`] when every existing candidate is invalid.
    #[inline]
    pub fn load_first_existing(paths: &[PathBuf]) -> Result<Option<Self>, TrustError> {
        let mut last_error = None;
        for path in paths {
            if !path.is_file() {
                continue;
            }
            match Self::load(path) {
                Ok(store) => return Ok(Some(store)),
                Err(error) => last_error = Some(error),
            }
        }
        last_error.map_or(Ok(None), Err)
    }

    /// Loads the platform default CA bundle.
    ///
    /// `SSL_CERT_FILE` takes precedence, followed by common Linux bundle paths.
    ///
    /// # Errors
    ///
    /// Returns [`TrustError`] when a candidate exists but cannot be parsed.
    #[inline]
    pub fn load_default() -> Result<Option<Self>, TrustError> {
        let mut paths = Vec::new();
        if let Some(path) = std::env::var_os("SSL_CERT_FILE") {
            paths.push(PathBuf::from(path));
        }
        for path in SYSTEM_BUNDLE_PATHS {
            paths.push(PathBuf::from(path));
        }
        Self::load_first_existing(&paths)
    }

    /// Parses a PEM or single-DER bundle.
    ///
    /// # Errors
    ///
    /// Returns [`TrustError`] for the same reasons as [`TrustStore::load`].
    #[inline]
    pub fn parse_bundle(data: &[u8]) -> Result<Self, TrustError> {
        let certificates = if find(data, BEGIN_MARKER).is_some() {
            parse_pem_certificates(data)?
        } else if data.is_empty() {
            return Err(TrustError::NoCertificates);
        } else {
            crate::aia::parse_certificate_body(data).ok_or(TrustError::InvalidPem)?
        };
        Self::from_der_certificates(certificates)
    }

    /// Builds a trust store from validated DER certificates.
    ///
    /// # Errors
    ///
    /// Returns [`TrustError`] when the input is empty, exceeds the anchor cap,
    /// or contains malformed certificates.
    #[inline]
    pub fn from_der_certificates(certificates: Vec<Vec<u8>>) -> Result<Self, TrustError> {
        if certificates.is_empty() {
            return Err(TrustError::NoCertificates);
        }
        if certificates.len() > MAX_ANCHORS {
            return Err(TrustError::TooLarge);
        }
        let mut anchors = Vec::with_capacity(certificates.len());
        let mut subjects = Vec::with_capacity(certificates.len());
        for certificate in certificates {
            if certificate.len() > MAX_CERTIFICATE_BYTES {
                return Err(TrustError::TooLarge);
            }
            let parsed = Certificate::parse(&certificate)?;
            subjects.push(name_key(&parsed.tbs().subject()));
            anchors.push(certificate);
        }
        Ok(Self { anchors, subjects })
    }

    /// Returns the number of trust anchors.
    #[inline]
    #[must_use]
    pub fn len(&self) -> usize {
        self.anchors.len()
    }

    /// Returns `true` when no anchors are present.
    #[inline]
    #[must_use]
    pub fn is_empty(&self) -> bool {
        self.anchors.is_empty()
    }

    /// Returns the configured anchor DER certificates.
    #[inline]
    #[must_use]
    pub(crate) fn anchors(&self) -> &[Vec<u8>] {
        &self.anchors
    }

    /// Returns the trust anchor that directly issued `certificate_der`.
    ///
    /// The candidate anchor must have the issuer name from the leaf and must
    /// verify the leaf signature. This is used when a presented chain ends at
    /// the leaf and the issuer exists only in the configured trust store.
    #[inline]
    #[must_use]
    pub fn issuer_anchor<'a>(&'a self, certificate_der: &[u8]) -> Option<&'a [u8]> {
        let certificate = Certificate::parse(certificate_der).ok()?;
        let issuer_key = name_key(&certificate.tbs().issuer());
        for (index, anchor_der) in self.anchors.iter().enumerate() {
            if self
                .subjects
                .get(index)
                .is_none_or(|subject| subject != &issuer_key)
            {
                continue;
            }
            let Ok(anchor) = Certificate::parse(anchor_der) else {
                continue;
            };
            if names_equal(&certificate.tbs().issuer(), &anchor.tbs().subject())
                && verify_certificate_signature(&certificate, &anchor) == Some(true)
            {
                return Some(anchor_der);
            }
        }
        None
    }

    /// Returns `true` when the supplied chain reaches one of the anchors.
    ///
    /// The chain must be ordered leaf first, every adjacent signature must
    /// verify, and either an anchor appears in the chain or the last
    /// certificate is signed by an anchor.
    #[inline]
    #[must_use]
    pub fn is_trusted(&self, chain: &[&[u8]]) -> bool {
        if chain.is_empty() {
            return false;
        }
        let mut parsed = Vec::with_capacity(chain.len());
        for der in chain {
            let Ok(certificate) = Certificate::parse(der) else {
                return false;
            };
            parsed.push(certificate);
        }

        for pair in parsed.windows(2) {
            let Some((certificate, issuer)) = pair.first().zip(pair.get(1)) else {
                return false;
            };
            if !names_equal(&certificate.tbs().issuer(), &issuer.tbs().subject())
                || verify_certificate_signature(certificate, issuer) != Some(true)
            {
                return false;
            }
        }

        if chain
            .iter()
            .any(|certificate| self.anchors.iter().any(|anchor| anchor == certificate))
        {
            return true;
        }

        let Some(last) = parsed.last() else {
            return false;
        };
        // A server may send a cross-signed copy of a trusted root. When the
        // final certificate has the same subject and public key as an anchor,
        // the chain below it is already verified under that key, so the anchor
        // can replace the redundant cross certificate.
        if parsed.len() >= 2 {
            let last_spki = last.tbs().subject_public_key_info();
            for anchor_der in &self.anchors {
                let Ok(anchor) = Certificate::parse(anchor_der) else {
                    continue;
                };
                if names_equal(&last.tbs().subject(), &anchor.tbs().subject())
                    && last_spki == anchor.tbs().subject_public_key_info()
                {
                    return true;
                }
            }
        }
        let issuer_key = name_key(&last.tbs().issuer());
        for (index, anchor_der) in self.anchors.iter().enumerate() {
            if self
                .subjects
                .get(index)
                .is_none_or(|subject| subject != &issuer_key)
            {
                continue;
            }
            let Ok(anchor) = Certificate::parse(anchor_der) else {
                continue;
            };
            if names_equal(&last.tbs().issuer(), &anchor.tbs().subject())
                && verify_certificate_signature(last, &anchor) == Some(true)
            {
                return true;
            }
        }
        false
    }
}

/// Parses a PEM certificate bundle or one DER certificate.
///
/// This is the offline-artifact entry point; it performs no trust decisions.
///
/// # Errors
///
/// Returns [`TrustError`] for formatting, base64, size, or count failures.
#[inline]
pub fn parse_certificate_bundle(data: &[u8]) -> Result<Vec<Vec<u8>>, TrustError> {
    if data.is_empty() {
        return Err(TrustError::NoCertificates);
    }
    crate::aia::parse_certificate_body(data).ok_or(TrustError::InvalidPem)
}

fn parse_pem_certificates(data: &[u8]) -> Result<Vec<Vec<u8>>, TrustError> {
    let mut certificates = Vec::new();
    let mut remaining = data;
    while let Some(begin) = find(remaining, BEGIN_MARKER) {
        let after_begin = begin.saturating_add(BEGIN_MARKER.len());
        let body = remaining.get(after_begin..).ok_or(TrustError::InvalidPem)?;
        let end = find(body, END_MARKER).ok_or(TrustError::InvalidPem)?;
        let encoded = body.get(..end).ok_or(TrustError::InvalidPem)?;
        let capacity = encoded
            .len()
            .checked_mul(3)
            .and_then(|value| value.checked_div(4))
            .and_then(|value| value.checked_add(3))
            .ok_or(TrustError::TooLarge)?;
        if capacity > MAX_CERTIFICATE_BYTES {
            return Err(TrustError::TooLarge);
        }
        let mut der = vec![0_u8; capacity];
        let length = base64::decode_into(encoded, &mut der).map_err(TrustError::Certificate)?;
        der.truncate(length);
        if der.is_empty() || der.len() > MAX_CERTIFICATE_BYTES {
            return Err(TrustError::TooLarge);
        }
        certificates.push(der);
        if certificates.len() > MAX_ANCHORS {
            return Err(TrustError::TooLarge);
        }
        let after_end = end.saturating_add(END_MARKER.len());
        remaining = body.get(after_end..).ok_or(TrustError::InvalidPem)?;
    }

    if certificates.is_empty() {
        return Err(TrustError::NoCertificates);
    }
    Ok(certificates)
}

fn find(haystack: &[u8], needle: &[u8]) -> Option<usize> {
    if needle.is_empty() || haystack.len() < needle.len() {
        return None;
    }
    haystack
        .windows(needle.len())
        .position(|window| window == needle)
}

/// Returns `true` when every name constraint in the chain is satisfied.
///
/// Unsupported constraint types or distance fields fail closed.
#[must_use]
pub(crate) fn chain_constraints_permitted(certificates: &[CertificateSummary]) -> bool {
    let Some(leaf) = certificates.first() else {
        return true;
    };
    for authority in certificates.iter().skip(1) {
        if authority.name_constraints_unchecked() {
            return false;
        }
        let Some(constraints) = authority.name_constraints() else {
            continue;
        };
        for entry in constraints.excluded() {
            match entry.kind() {
                sk3w3r_core::x509::extensions::GeneralNameKind::Dns => {
                    if let Ok(constraint) = std::str::from_utf8(entry.value()) {
                        if leaf
                            .san_dns()
                            .iter()
                            .any(|name| dns_within_constraint(name, constraint))
                        {
                            return false;
                        }
                    }
                }
                sk3w3r_core::x509::extensions::GeneralNameKind::IpAddress => {
                    if leaf
                        .san_ip()
                        .iter()
                        .any(|address| ip_within_constraint(address, entry.value()))
                    {
                        return false;
                    }
                }
                _ => return false,
            }
        }

        let permitted_dns: Vec<&[u8]> = constraints
            .permitted()
            .iter()
            .filter(|entry| entry.kind() == sk3w3r_core::x509::extensions::GeneralNameKind::Dns)
            .map(NameConstraintEntry::value)
            .collect();
        if !permitted_dns.is_empty()
            && leaf.san_dns().iter().any(|name| {
                !permitted_dns.iter().any(|constraint| {
                    std::str::from_utf8(constraint)
                        .is_ok_and(|constraint| dns_within_constraint(name, constraint))
                })
            })
        {
            return false;
        }

        let permitted_ip: Vec<&[u8]> = constraints
            .permitted()
            .iter()
            .filter(|entry| {
                entry.kind() == sk3w3r_core::x509::extensions::GeneralNameKind::IpAddress
            })
            .map(NameConstraintEntry::value)
            .collect();
        if !permitted_ip.is_empty()
            && leaf.san_ip().iter().any(|address| {
                !permitted_ip
                    .iter()
                    .any(|constraint| ip_within_constraint(address, constraint))
            })
        {
            return false;
        }

        if constraints
            .permitted()
            .iter()
            .chain(constraints.excluded().iter())
            .any(|entry| {
                !matches!(
                    entry.kind(),
                    sk3w3r_core::x509::extensions::GeneralNameKind::Dns
                        | sk3w3r_core::x509::extensions::GeneralNameKind::IpAddress
                )
            })
        {
            return false;
        }
    }
    true
}

pub(crate) fn dns_within_constraint(name: &str, constraint: &str) -> bool {
    let name = name.trim_end_matches('.');
    let constraint = constraint.trim_end_matches('.');
    if constraint.is_empty() {
        return false;
    }
    if let Some(suffix) = constraint.strip_prefix('.') {
        if suffix.is_empty() || !ends_with_ignore_case(name, suffix) {
            return false;
        }
        let dot = name.len().saturating_sub(suffix.len());
        dot > 0 && name.as_bytes().get(dot.saturating_sub(1)) == Some(&b'.')
    } else if name.eq_ignore_ascii_case(constraint) {
        true
    } else if !ends_with_ignore_case(name, constraint) {
        false
    } else {
        let dot = name.len().saturating_sub(constraint.len());
        dot > 0 && name.as_bytes().get(dot.saturating_sub(1)) == Some(&b'.')
    }
}

fn ends_with_ignore_case(name: &str, suffix: &str) -> bool {
    let Some(start) = name.len().checked_sub(suffix.len()) else {
        return false;
    };
    name.as_bytes()
        .get(start..)
        .is_some_and(|tail| tail.eq_ignore_ascii_case(suffix.as_bytes()))
}

pub(crate) fn ip_within_constraint(address: &[u8], constraint: &[u8]) -> bool {
    let address_length = address.len();
    match address_length {
        4 if constraint.len() == 8 => {}
        16 if constraint.len() == 32 => {}
        _ => return false,
    }
    let (network, mask) = constraint.split_at(address_length);
    address
        .iter()
        .zip(network.iter())
        .zip(mask.iter())
        .all(|((address, network), mask)| address & mask == network & mask)
}

fn name_key(name: &Name<'_>) -> Vec<u8> {
    let mut key = Vec::new();
    for attribute in name.attributes() {
        let tag = attribute.tag();
        key.push(match tag.class() {
            sk3w3r_core::x509::der::TagClass::Universal => 0,
            sk3w3r_core::x509::der::TagClass::Application => 1,
            sk3w3r_core::x509::der::TagClass::ContextSpecific => 2,
            sk3w3r_core::x509::der::TagClass::Private => 3,
            _ => 255,
        });
        key.push(u8::from(tag.is_constructed()));
        key.extend_from_slice(&tag.number().to_be_bytes());
        key.extend_from_slice(
            &u32::try_from(attribute.oid().len())
                .unwrap_or(u32::MAX)
                .to_be_bytes(),
        );
        key.extend_from_slice(attribute.oid());
        key.extend_from_slice(
            &u32::try_from(attribute.value().len())
                .unwrap_or(u32::MAX)
                .to_be_bytes(),
        );
        key.extend_from_slice(attribute.value());
    }
    key
}

pub(crate) fn names_equal(left: &Name<'_>, right: &Name<'_>) -> bool {
    let left = left.attributes();
    let right = right.attributes();
    if left.len() != right.len() {
        return false;
    }
    left.iter().zip(right.iter()).all(|(left, right)| {
        left.tag() == right.tag() && left.oid() == right.oid() && left.value() == right.value()
    })
}

pub(crate) fn verify_certificate_signature(
    certificate: &Certificate<'_>,
    issuer: &Certificate<'_>,
) -> Option<bool> {
    if certificate.signature_value().unused_bits() != 0 {
        return Some(false);
    }
    verify_signed_data(
        certificate.signature_algorithm(),
        certificate.tbs_der(),
        certificate.signature_value().bytes(),
        issuer,
    )
}

/// Verifies a signature over arbitrary data with an explicit public key.
///
/// Returns `None` when the algorithm, parameters, or key encoding is not
/// supported. The caller decides whether an unsupported result is a finding.
#[inline]
#[must_use]
pub fn verify_public_key_signature(
    algorithm: AlgorithmIdentifier<'_>,
    data: &[u8],
    signature: &[u8],
    spki: &SubjectPublicKeyInfo<'_>,
) -> Option<bool> {
    verify_signed_data_with_spki(algorithm, data, signature, spki)
}

pub(crate) fn verify_signed_data(
    algorithm: AlgorithmIdentifier<'_>,
    tbs_der: &[u8],
    signature: &[u8],
    issuer: &Certificate<'_>,
) -> Option<bool> {
    verify_signed_data_with_spki(
        algorithm,
        tbs_der,
        signature,
        &issuer.tbs().subject_public_key_info(),
    )
}

#[allow(clippy::too_many_lines)] // One explicit OID-to-verifier dispatch.
pub(crate) fn verify_signed_data_with_spki(
    algorithm: AlgorithmIdentifier<'_>,
    tbs_der: &[u8],
    signature: &[u8],
    spki: &SubjectPublicKeyInfo<'_>,
) -> Option<bool> {
    match algorithm.oid() {
        oid::SHA256_WITH_RSA => verify_rsa_signature(tbs_der, signature, spki, Digest::Sha256),
        oid::SHA384_WITH_RSA => verify_rsa_signature(tbs_der, signature, spki, Digest::Sha384),
        oid::SHA512_WITH_RSA => verify_rsa_signature(tbs_der, signature, spki, Digest::Sha512),
        oid::RSASSA_PSS => verify_rsa_pss_signature(algorithm, tbs_der, signature, spki),
        oid::ECDSA_WITH_SHA256 => {
            verify_ecdsa_signature(tbs_der, signature, spki, EcdsaDigest::Sha256)
        }
        oid::ECDSA_WITH_SHA384 => {
            verify_ecdsa_signature(tbs_der, signature, spki, EcdsaDigest::Sha384)
        }
        oid::ECDSA_WITH_SHA512 => {
            verify_ecdsa_signature(tbs_der, signature, spki, EcdsaDigest::Sha512)
        }
        oid::ED25519 => verify_ed25519_signature(tbs_der, signature, spki),
        oid::ML_DSA_44 => verify_ml_dsa_signature(
            tbs_der,
            signature,
            spki,
            MlDsaParameterSet::MlDsa44,
            oid::ML_DSA_44,
        ),
        oid::ML_DSA_65 => verify_ml_dsa_signature(
            tbs_der,
            signature,
            spki,
            MlDsaParameterSet::MlDsa65,
            oid::ML_DSA_65,
        ),
        oid::ML_DSA_87 => verify_ml_dsa_signature(
            tbs_der,
            signature,
            spki,
            MlDsaParameterSet::MlDsa87,
            oid::ML_DSA_87,
        ),
        oid::HASH_ML_DSA_44_WITH_SHA512 => verify_hash_ml_dsa_signature(
            tbs_der,
            signature,
            spki,
            MlDsaParameterSet::MlDsa44,
            oid::ML_DSA_44,
        ),
        oid::HASH_ML_DSA_65_WITH_SHA512 => verify_hash_ml_dsa_signature(
            tbs_der,
            signature,
            spki,
            MlDsaParameterSet::MlDsa65,
            oid::ML_DSA_65,
        ),
        oid::HASH_ML_DSA_87_WITH_SHA512 => verify_hash_ml_dsa_signature(
            tbs_der,
            signature,
            spki,
            MlDsaParameterSet::MlDsa87,
            oid::ML_DSA_87,
        ),
        oid::HASH_SLH_DSA_SHA2_128S => verify_hash_slh_dsa_signature(
            tbs_der,
            signature,
            spki,
            SlhDsaParameterSet::Sha2_128s,
            oid::SLH_DSA_SHA2_128S,
            PreHash::Sha256,
        ),
        oid::HASH_SLH_DSA_SHA2_128F => verify_hash_slh_dsa_signature(
            tbs_der,
            signature,
            spki,
            SlhDsaParameterSet::Sha2_128f,
            oid::SLH_DSA_SHA2_128F,
            PreHash::Sha256,
        ),
        oid::HASH_SLH_DSA_SHA2_192S => verify_hash_slh_dsa_signature(
            tbs_der,
            signature,
            spki,
            SlhDsaParameterSet::Sha2_192s,
            oid::SLH_DSA_SHA2_192S,
            PreHash::Sha512,
        ),
        oid::HASH_SLH_DSA_SHA2_192F => verify_hash_slh_dsa_signature(
            tbs_der,
            signature,
            spki,
            SlhDsaParameterSet::Sha2_192f,
            oid::SLH_DSA_SHA2_192F,
            PreHash::Sha512,
        ),
        oid::HASH_SLH_DSA_SHA2_256S => verify_hash_slh_dsa_signature(
            tbs_der,
            signature,
            spki,
            SlhDsaParameterSet::Sha2_256s,
            oid::SLH_DSA_SHA2_256S,
            PreHash::Sha512,
        ),
        oid::HASH_SLH_DSA_SHA2_256F => verify_hash_slh_dsa_signature(
            tbs_der,
            signature,
            spki,
            SlhDsaParameterSet::Sha2_256f,
            oid::SLH_DSA_SHA2_256F,
            PreHash::Sha512,
        ),
        oid::HASH_SLH_DSA_SHAKE_128S => verify_hash_slh_dsa_signature(
            tbs_der,
            signature,
            spki,
            SlhDsaParameterSet::Shake128s,
            oid::SLH_DSA_SHAKE_128S,
            PreHash::Shake128,
        ),
        oid::HASH_SLH_DSA_SHAKE_128F => verify_hash_slh_dsa_signature(
            tbs_der,
            signature,
            spki,
            SlhDsaParameterSet::Shake128f,
            oid::SLH_DSA_SHAKE_128F,
            PreHash::Shake128,
        ),
        oid::HASH_SLH_DSA_SHAKE_192S => verify_hash_slh_dsa_signature(
            tbs_der,
            signature,
            spki,
            SlhDsaParameterSet::Shake192s,
            oid::SLH_DSA_SHAKE_192S,
            PreHash::Shake256,
        ),
        oid::HASH_SLH_DSA_SHAKE_192F => verify_hash_slh_dsa_signature(
            tbs_der,
            signature,
            spki,
            SlhDsaParameterSet::Shake192f,
            oid::SLH_DSA_SHAKE_192F,
            PreHash::Shake256,
        ),
        oid::HASH_SLH_DSA_SHAKE_256S => verify_hash_slh_dsa_signature(
            tbs_der,
            signature,
            spki,
            SlhDsaParameterSet::Shake256s,
            oid::SLH_DSA_SHAKE_256S,
            PreHash::Shake256,
        ),
        oid::HASH_SLH_DSA_SHAKE_256F => verify_hash_slh_dsa_signature(
            tbs_der,
            signature,
            spki,
            SlhDsaParameterSet::Shake256f,
            oid::SLH_DSA_SHAKE_256F,
            PreHash::Shake256,
        ),
        oid::SLH_DSA_SHA2_128S => verify_slh_dsa_signature(
            tbs_der,
            signature,
            spki,
            SlhDsaParameterSet::Sha2_128s,
            oid::SLH_DSA_SHA2_128S,
        ),
        oid::SLH_DSA_SHA2_128F => verify_slh_dsa_signature(
            tbs_der,
            signature,
            spki,
            SlhDsaParameterSet::Sha2_128f,
            oid::SLH_DSA_SHA2_128F,
        ),
        oid::SLH_DSA_SHA2_192S => verify_slh_dsa_signature(
            tbs_der,
            signature,
            spki,
            SlhDsaParameterSet::Sha2_192s,
            oid::SLH_DSA_SHA2_192S,
        ),
        oid::SLH_DSA_SHA2_192F => verify_slh_dsa_signature(
            tbs_der,
            signature,
            spki,
            SlhDsaParameterSet::Sha2_192f,
            oid::SLH_DSA_SHA2_192F,
        ),
        oid::SLH_DSA_SHA2_256S => verify_slh_dsa_signature(
            tbs_der,
            signature,
            spki,
            SlhDsaParameterSet::Sha2_256s,
            oid::SLH_DSA_SHA2_256S,
        ),
        oid::SLH_DSA_SHAKE_128S => verify_slh_dsa_signature(
            tbs_der,
            signature,
            spki,
            SlhDsaParameterSet::Shake128s,
            oid::SLH_DSA_SHAKE_128S,
        ),
        oid::SLH_DSA_SHAKE_128F => verify_slh_dsa_signature(
            tbs_der,
            signature,
            spki,
            SlhDsaParameterSet::Shake128f,
            oid::SLH_DSA_SHAKE_128F,
        ),
        oid::SLH_DSA_SHAKE_192S => verify_slh_dsa_signature(
            tbs_der,
            signature,
            spki,
            SlhDsaParameterSet::Shake192s,
            oid::SLH_DSA_SHAKE_192S,
        ),
        oid::SLH_DSA_SHAKE_192F => verify_slh_dsa_signature(
            tbs_der,
            signature,
            spki,
            SlhDsaParameterSet::Shake192f,
            oid::SLH_DSA_SHAKE_192F,
        ),
        oid::SLH_DSA_SHAKE_256S => verify_slh_dsa_signature(
            tbs_der,
            signature,
            spki,
            SlhDsaParameterSet::Shake256s,
            oid::SLH_DSA_SHAKE_256S,
        ),
        oid::SLH_DSA_SHAKE_256F => verify_slh_dsa_signature(
            tbs_der,
            signature,
            spki,
            SlhDsaParameterSet::Shake256f,
            oid::SLH_DSA_SHAKE_256F,
        ),
        oid::SLH_DSA_SHA2_256F => verify_slh_dsa_signature(
            tbs_der,
            signature,
            spki,
            SlhDsaParameterSet::Sha2_256f,
            oid::SLH_DSA_SHA2_256F,
        ),
        _ => None,
    }
}

/// Verifies a TLS 1.3 `CertificateVerify` signature.
///
/// Only schemes usable with X.509 SPKI keys are supported.
#[inline]
pub(crate) fn verify_tls13_signature(
    scheme: u16,
    signed: &[u8],
    signature: &[u8],
    spki: &SubjectPublicKeyInfo<'_>,
) -> Option<bool> {
    match scheme {
        0x0401 => verify_rsa_scheme(spki, Digest::Sha256, signed, signature),
        0x0501 => verify_rsa_scheme(spki, Digest::Sha384, signed, signature),
        0x0601 => verify_rsa_scheme(spki, Digest::Sha512, signed, signature),
        0x0804 | 0x0809 => verify_pss_scheme(spki, Digest::Sha256, 32, signed, signature),
        0x0805 | 0x080a => verify_pss_scheme(spki, Digest::Sha384, 48, signed, signature),
        0x0806 | 0x080b => verify_pss_scheme(spki, Digest::Sha512, 64, signed, signature),
        0x0403 => verify_tls_ecdsa(spki, oid::P256, signed, signature),
        0x0503 => verify_tls_ecdsa(spki, oid::P384, signed, signature),
        0x0603 => verify_tls_ecdsa(spki, oid::P521, signed, signature),
        0x0807 => {
            if spki.algorithm().oid() != oid::ED25519 {
                return None;
            }
            verify_ed25519(signed, signature, spki.key().bytes()).ok()
        }
        _ => None,
    }
}

fn verify_rsa_scheme(
    spki: &SubjectPublicKeyInfo<'_>,
    digest: Digest,
    signed: &[u8],
    signature: &[u8],
) -> Option<bool> {
    let key = RsaPublicKey::parse(spki.algorithm().oid(), spki.key().bytes()).ok()?;
    verify_pkcs1_v1_5(key.modulus(), key.exponent(), digest, signed, signature).ok()
}

fn verify_pss_scheme(
    spki: &SubjectPublicKeyInfo<'_>,
    digest: Digest,
    salt_length: usize,
    signed: &[u8],
    signature: &[u8],
) -> Option<bool> {
    let key = RsaPublicKey::parse(spki.algorithm().oid(), spki.key().bytes()).ok()?;
    verify_pss(
        key.modulus(),
        key.exponent(),
        digest,
        digest,
        salt_length,
        signed,
        signature,
    )
    .ok()
}

fn verify_tls_ecdsa(
    spki: &SubjectPublicKeyInfo<'_>,
    expected_curve: &[u8],
    signed: &[u8],
    signature_der: &[u8],
) -> Option<bool> {
    if spki.algorithm().oid() != oid::EC_PUBLIC_KEY
        || spki.algorithm().parameters()?.value() != expected_curve
    {
        return None;
    }
    let signature = EcdsaSignature::parse(signature_der).ok()?;
    let result = if expected_curve == oid::P256 {
        verify_p256(signed, signature.r(), signature.s(), spki.key().bytes())
    } else if expected_curve == oid::P384 {
        verify_p384(signed, signature.r(), signature.s(), spki.key().bytes())
    } else if expected_curve == oid::P521 {
        verify_p521(signed, signature.r(), signature.s(), spki.key().bytes())
    } else {
        return None;
    };
    result.ok()
}

/// Returns `true` when a TLS 1.3 signature scheme is supported.
#[inline]
#[must_use]
pub(crate) const fn tls13_scheme_supported(scheme: u16) -> bool {
    matches!(
        scheme,
        0x0401
            | 0x0501
            | 0x0601
            | 0x0804
            | 0x0805
            | 0x0806
            | 0x0807
            | 0x0809
            | 0x080a
            | 0x080b
            | 0x0403
            | 0x0503
            | 0x0603
    )
}

fn verify_rsa_signature(
    tbs_der: &[u8],
    signature: &[u8],
    spki: &SubjectPublicKeyInfo<'_>,
    digest: Digest,
) -> Option<bool> {
    let key = RsaPublicKey::parse(spki.algorithm().oid(), spki.key().bytes()).ok()?;
    verify_pkcs1_v1_5(key.modulus(), key.exponent(), digest, tbs_der, signature).ok()
}

fn verify_rsa_pss_signature(
    algorithm: AlgorithmIdentifier<'_>,
    tbs_der: &[u8],
    signature: &[u8],
    spki: &SubjectPublicKeyInfo<'_>,
) -> Option<bool> {
    let parameters = PssParameters::parse(algorithm.parameters()?).ok()?;
    let digest = pss_digest(parameters.hash())?;
    let mgf_digest = pss_digest(parameters.mgf_hash())?;
    let key = RsaPublicKey::parse(spki.algorithm().oid(), spki.key().bytes()).ok()?;
    verify_pss(
        key.modulus(),
        key.exponent(),
        digest,
        mgf_digest,
        parameters.salt_length(),
        tbs_der,
        signature,
    )
    .ok()
}

fn verify_ed25519_signature(
    tbs_der: &[u8],
    signature: &[u8],
    spki: &SubjectPublicKeyInfo<'_>,
) -> Option<bool> {
    if spki.algorithm().oid() != oid::ED25519 {
        return None;
    }
    verify_ed25519(tbs_der, signature, spki.key().bytes()).ok()
}

const fn pss_digest(hash: PssHash) -> Option<Digest> {
    match hash {
        PssHash::Sha256 => Some(Digest::Sha256),
        PssHash::Sha384 => Some(Digest::Sha384),
        PssHash::Sha512 => Some(Digest::Sha512),
        _ => None,
    }
}

fn verify_ml_dsa_signature(
    tbs_der: &[u8],
    signature: &[u8],
    spki: &SubjectPublicKeyInfo<'_>,
    parameter_set: MlDsaParameterSet,
    key_oid: &[u8],
) -> Option<bool> {
    if spki.algorithm().oid() != key_oid {
        return Some(false);
    }
    verify_ml_dsa(parameter_set, spki.key().bytes(), tbs_der, signature).ok()
}

fn verify_hash_ml_dsa_signature(
    tbs_der: &[u8],
    signature: &[u8],
    spki: &SubjectPublicKeyInfo<'_>,
    parameter_set: MlDsaParameterSet,
    key_oid: &[u8],
) -> Option<bool> {
    if spki.algorithm().oid() != key_oid {
        return Some(false);
    }
    verify_ml_dsa_prehash(
        parameter_set,
        spki.key().bytes(),
        tbs_der,
        signature,
        &[],
        PreHash::Sha512,
    )
    .ok()
}

fn verify_slh_dsa_signature(
    tbs_der: &[u8],
    signature: &[u8],
    spki: &SubjectPublicKeyInfo<'_>,
    parameter_set: SlhDsaParameterSet,
    key_oid: &[u8],
) -> Option<bool> {
    if spki.algorithm().oid() != key_oid {
        return Some(false);
    }
    verify_slh_dsa(parameter_set, spki.key().bytes(), tbs_der, signature).ok()
}

#[allow(clippy::too_many_arguments)] // One OID dispatch needs the exact pre-hash mapping.
fn verify_hash_slh_dsa_signature(
    tbs_der: &[u8],
    signature: &[u8],
    spki: &SubjectPublicKeyInfo<'_>,
    parameter_set: SlhDsaParameterSet,
    key_oid: &[u8],
    pre_hash: PreHash,
) -> Option<bool> {
    if spki.algorithm().oid() != key_oid {
        return Some(false);
    }
    verify_slh_dsa_prehash(
        parameter_set,
        spki.key().bytes(),
        tbs_der,
        signature,
        &[],
        pre_hash,
    )
    .ok()
}

fn verify_ecdsa_signature(
    tbs_der: &[u8],
    signature_der: &[u8],
    spki: &SubjectPublicKeyInfo<'_>,
    digest: EcdsaDigest,
) -> Option<bool> {
    if spki.algorithm().oid() != oid::EC_PUBLIC_KEY {
        return None;
    }
    let curve = spki.algorithm().parameters()?.value();
    let signature = EcdsaSignature::parse(signature_der).ok()?;
    let r = signature.r();
    let s = signature.s();
    let key = spki.key().bytes();
    let result = if curve == oid::P256 {
        verify_p256_with_digest(tbs_der, r, s, key, digest)
    } else if curve == oid::P384 {
        verify_p384_with_digest(tbs_der, r, s, key, digest)
    } else if curve == oid::P521 {
        verify_p521_with_digest(tbs_der, r, s, key, digest)
    } else {
        return None;
    };
    result.ok()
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

    use super::{TrustStore, parse_pem_certificates, verify_certificate_signature};
    use sk3w3r_core::x509::cert::Certificate;
    use sk3w3r_core::x509::oid;
    use std::path::{Path, PathBuf};

    const ROOT: &[u8] = include_bytes!("../tests/fixtures/root.der");
    const LEAF: &[u8] = include_bytes!("../tests/fixtures/leaf.der");
    const OTHER: &[u8] = include_bytes!("../tests/fixtures/other.der");
    const CROSS_ROOT: &[u8] = include_bytes!("../tests/fixtures/cross_root.der");
    const CROSS_ROOT_CROSS: &[u8] = include_bytes!("../tests/fixtures/cross_root_cross.der");
    const CROSS_LEAF: &[u8] = include_bytes!("../tests/fixtures/cross_leaf.der");
    const SLH_DSA_CERT: &[u8] = include_bytes!("../tests/fixtures/slh_dsa_sha2_128s_cert.pem");
    const ML_DSA_CERT: &[u8] = include_bytes!("../tests/fixtures/ml_dsa_65_cert.pem");
    const HASH_ML_DSA_CERT: &[u8] = include_bytes!("../tests/fixtures/hash_ml_dsa_65_cert.der");
    const HASH_SLH_DSA_CERT: &[u8] =
        include_bytes!("../tests/fixtures/hash_slh_dsa_sha2_128s_cert.der");
    const SLH_DSA_SHAKE_CERT: &[u8] =
        include_bytes!("../tests/fixtures/slh_dsa_shake_128s_cert.pem");

    #[test]
    fn loads_pkcs7_and_der_trust_bundles() {
        let store = TrustStore::load(Path::new("tests/fixtures/aia_bundle.p7b")).expect("p7b");
        assert!(!store.is_empty());
        let store = TrustStore::load(Path::new("tests/fixtures/root.der")).expect("der");
        assert_eq!(store.len(), 1);
    }

    #[test]
    fn loads_fixture_roots() {
        let store = TrustStore::load(Path::new("tests/fixtures/root.pem")).expect("root store");
        assert_eq!(store.len(), 1);
        assert!(!store.is_empty());
        assert!(store.is_trusted(&[LEAF, ROOT]));
        assert!(store.is_trusted(&[LEAF]));
        assert!(!store.is_trusted(&[LEAF, OTHER]));
    }

    #[test]
    fn verifies_ecdsa_sha256_with_p384_key() {
        let leaf = Certificate::parse(CROSS_LEAF).expect("leaf");
        let root = Certificate::parse(CROSS_ROOT).expect("root");
        assert_eq!(verify_certificate_signature(&leaf, &root), Some(true));
    }

    #[test]
    fn accepts_cross_signed_root_with_same_key_as_anchor() {
        let store =
            TrustStore::from_der_certificates(vec![CROSS_ROOT.to_vec()]).expect("root store");
        assert!(store.is_trusted(&[CROSS_LEAF, CROSS_ROOT]));
        assert!(store.is_trusted(&[CROSS_LEAF, CROSS_ROOT_CROSS]));
    }

    #[test]
    fn rejects_unrelated_anchors() {
        let store = TrustStore::from_der_certificates(vec![OTHER.to_vec()]).expect("store");
        assert!(!store.is_trusted(&[LEAF]));
        assert!(!store.is_trusted(&[LEAF, ROOT]));
        assert!(!store.is_trusted(&[]));
    }

    #[test]
    fn resolves_direct_issuer_from_trust_store() {
        let store = TrustStore::from_der_certificates(vec![ROOT.to_vec()]).expect("store");
        assert_eq!(store.issuer_anchor(LEAF), Some(ROOT));
        let other = TrustStore::from_der_certificates(vec![OTHER.to_vec()]).expect("store");
        assert_eq!(other.issuer_anchor(LEAF), None);
        assert_eq!(store.issuer_anchor(&[0x30, 0x00]), None);
    }

    #[test]
    fn parses_pem_blocks() {
        let pem = std::fs::read("tests/fixtures/root.pem").expect("pem");
        let certificates = parse_pem_certificates(&pem).expect("certs");
        assert_eq!(certificates.len(), 1);
        assert_eq!(certificates[0], ROOT);

        let bundle = [
            std::fs::read("tests/fixtures/root.pem").expect("root"),
            std::fs::read("tests/fixtures/other.pem").expect("other"),
        ]
        .concat();
        let certificates = parse_pem_certificates(&bundle).expect("bundle");
        assert_eq!(certificates.len(), 2);
    }

    #[test]
    fn rejects_bad_pem_and_empty_bundles() {
        assert!(TrustStore::parse_bundle(b"").is_err());
        assert!(TrustStore::parse_bundle(b"-----BEGIN CERTIFICATE-----").is_err());
        assert!(TrustStore::from_der_certificates(Vec::new()).is_err());
        assert!(TrustStore::from_der_certificates(vec![vec![0_u8; 4]]).is_err());
    }

    #[test]
    fn loads_first_existing_candidate() {
        let paths = vec![
            PathBuf::from("tests/fixtures/does-not-exist.pem"),
            PathBuf::from("tests/fixtures/root.pem"),
        ];
        let store = TrustStore::load_first_existing(&paths)
            .expect("load")
            .expect("present");
        assert_eq!(store.len(), 1);

        let missing = vec![PathBuf::from("tests/fixtures/does-not-exist.pem")];
        assert!(
            TrustStore::load_first_existing(&missing)
                .expect("load")
                .is_none()
        );
    }
    #[test]
    fn verifies_hash_slh_dsa_sha256_certificate() {
        let certificate = Certificate::parse(HASH_SLH_DSA_CERT).expect("hash SLH-DSA cert");
        assert_eq!(
            certificate.signature_algorithm().oid(),
            oid::HASH_SLH_DSA_SHA2_128S
        );
        assert_eq!(
            certificate
                .tbs()
                .subject_public_key_info()
                .algorithm()
                .oid(),
            oid::SLH_DSA_SHA2_128S
        );
        assert_eq!(
            verify_certificate_signature(&certificate, &certificate),
            Some(true)
        );
        let mut tampered = HASH_SLH_DSA_CERT.to_vec();
        if let Some(byte) = tampered.last_mut() {
            *byte ^= 1;
        }
        let tampered = Certificate::parse(&tampered).expect("tampered cert");
        assert_eq!(
            verify_certificate_signature(&tampered, &tampered),
            Some(false)
        );
    }

    #[test]
    fn verifies_hash_mldsa_sha512_certificate() {
        let certificate = Certificate::parse(HASH_ML_DSA_CERT).expect("hash ML-DSA cert");
        assert_eq!(
            certificate.signature_algorithm().oid(),
            oid::HASH_ML_DSA_65_WITH_SHA512
        );
        assert_eq!(
            certificate
                .tbs()
                .subject_public_key_info()
                .algorithm()
                .oid(),
            oid::ML_DSA_65
        );
        assert_eq!(
            verify_certificate_signature(&certificate, &certificate),
            Some(true)
        );
        let mut tampered = HASH_ML_DSA_CERT.to_vec();
        if let Some(byte) = tampered.last_mut() {
            *byte ^= 1;
        }
        let tampered = Certificate::parse(&tampered).expect("tampered cert");
        assert_eq!(
            verify_certificate_signature(&tampered, &tampered),
            Some(false)
        );
    }

    #[test]
    fn verifies_slh_dsa_self_signed_certificate() {
        let certificates = parse_pem_certificates(SLH_DSA_CERT).expect("certificate");
        let certificate = Certificate::parse(certificates.first().expect("certificate"))
            .expect("parsed certificate");
        assert_eq!(
            certificate.signature_algorithm().oid(),
            oid::SLH_DSA_SHA2_128S
        );
        assert_eq!(
            certificate
                .tbs()
                .subject_public_key_info()
                .key()
                .bytes()
                .len(),
            32
        );
        assert_eq!(
            verify_certificate_signature(&certificate, &certificate),
            Some(true)
        );
    }
    #[test]
    fn verifies_ml_dsa_self_signed_certificate() {
        let certificates = parse_pem_certificates(ML_DSA_CERT).expect("certificate");
        let certificate = Certificate::parse(certificates.first().expect("certificate"))
            .expect("parsed certificate");
        assert_eq!(certificate.signature_algorithm().oid(), oid::ML_DSA_65);
        assert_eq!(
            certificate
                .tbs()
                .subject_public_key_info()
                .key()
                .bytes()
                .len(),
            1_952
        );
        assert_eq!(
            verify_certificate_signature(&certificate, &certificate),
            Some(true)
        );
    }
    #[test]
    fn verifies_slh_dsa_shake_self_signed_certificate() {
        let certificates = parse_pem_certificates(SLH_DSA_SHAKE_CERT).expect("certificate");
        let certificate = Certificate::parse(certificates.first().expect("certificate"))
            .expect("parsed certificate");
        assert_eq!(
            certificate.signature_algorithm().oid(),
            oid::SLH_DSA_SHAKE_128S
        );
        assert_eq!(
            verify_certificate_signature(&certificate, &certificate),
            Some(true)
        );
    }
}
