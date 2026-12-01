//! Bounded COSE/CBOR inventory.
//!
//! Supports `COSE_Key`, `COSE_KeySet`, `COSE_Sign1`, `COSE_Encrypt0`, and `COSE_Mac0`.
//! Private key bytes, payloads, and ciphertexts are measured but never reported.

use sk3w3r_core::bytes::Reader;
use sk3w3r_core::crypto::ecdsa::{verify_p256, verify_p384, verify_p521};
use sk3w3r_core::crypto::ed25519::verify_ed25519;
use sk3w3r_core::crypto::hmac::{hmac_sha256, hmac_sha384, hmac_sha512};
use sk3w3r_core::crypto::rsa::{Digest, verify_pkcs1_v1_5, verify_pss};
use sk3w3r_core::x509::cert::SubjectPublicKeyInfo;
use sk3w3r_core::x509::keys::RsaPublicKey;
use sk3w3r_core::x509::oid;

use crate::risk::Severity;

/// Maximum COSE file size accepted by the CLI.
pub const MAX_COSE_FILE_BYTES: u64 = 16 * 1024 * 1024;
/// Maximum CBOR nesting depth.
pub const MAX_CBOR_DEPTH: usize = 32;
/// Maximum CBOR values.
pub const MAX_CBOR_ITEMS: usize = 1_000_000;
/// Maximum byte/text string length.
pub const MAX_CBOR_STRING_BYTES: usize = 1024 * 1024;
/// Maximum keys in a set.
pub const MAX_COSE_KEYS: usize = 1_024;
/// Maximum bytes accepted from a raw HMAC key file.
pub const MAX_COSE_HMAC_KEY_BYTES: usize = 64 * 1024;

/// COSE audit failure.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
#[non_exhaustive]
pub enum CoseError {
    /// The CBOR framing is invalid.
    InvalidCbor,
    /// The COSE shape is unsupported.
    Unsupported,
    /// A retention cap was exceeded.
    LimitExceeded(&'static str),
}

impl std::fmt::Display for CoseError {
    #[inline]
    fn fmt(&self, formatter: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        match self {
            Self::InvalidCbor => formatter.write_str("invalid CBOR"),
            Self::Unsupported => formatter.write_str("unsupported COSE structure"),
            Self::LimitExceeded(what) => write!(formatter, "{what} limit exceeded"),
        }
    }
}

impl std::error::Error for CoseError {}

/// One COSE finding.
#[derive(Debug, Clone, PartialEq, Eq)]
#[non_exhaustive]
pub struct CoseFinding {
    code: &'static str,
    title: &'static str,
    severity: Severity,
    detail: String,
}

impl CoseFinding {
    /// Returns the code.
    #[inline]
    #[must_use]
    pub const fn code(&self) -> &'static str {
        self.code
    }

    /// Returns the title.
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

    /// Returns the detail.
    #[inline]
    #[must_use]
    pub fn detail(&self) -> &str {
        &self.detail
    }
}

/// COSE artifact kind.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
#[non_exhaustive]
pub enum CoseKind {
    /// `COSE_Key`.
    Key,
    /// `COSE_KeySet`.
    KeySet,
    /// `COSE_Sign1`.
    Sign1,
    /// `COSE_Encrypt0`.
    Encrypt0,
    /// `COSE_Mac0`.
    Mac0,
}

impl CoseKind {
    /// Returns the stable name.
    #[inline]
    #[must_use]
    pub const fn as_str(self) -> &'static str {
        match self {
            Self::Key => "key",
            Self::KeySet => "keyset",
            Self::Sign1 => "sign1",
            Self::Encrypt0 => "encrypt0",
            Self::Mac0 => "mac0",
        }
    }
}

/// One COSE key summary.
#[derive(Debug)]
#[non_exhaustive]
pub struct CoseKey {
    kty: Option<i64>,
    algorithm: Option<i64>,
    algorithm_name: &'static str,
    curve: Option<i64>,
    curve_name: &'static str,
    key_bits: Option<usize>,
    kid_len: Option<usize>,
    has_private_material: bool,
    findings: Vec<CoseFinding>,
}

impl CoseKey {
    /// Returns the COSE key type.
    #[inline]
    #[must_use]
    pub const fn kty(&self) -> Option<i64> {
        self.kty
    }

    /// Returns the COSE algorithm.
    #[inline]
    #[must_use]
    pub const fn algorithm(&self) -> Option<i64> {
        self.algorithm
    }

    /// Returns the algorithm name.
    #[inline]
    #[must_use]
    pub const fn algorithm_name(&self) -> &'static str {
        self.algorithm_name
    }

    /// Returns the COSE curve identifier.
    #[inline]
    #[must_use]
    pub const fn curve(&self) -> Option<i64> {
        self.curve
    }

    /// Returns the curve name.
    #[inline]
    #[must_use]
    pub const fn curve_name(&self) -> &'static str {
        self.curve_name
    }

    /// Returns the inferred key size.
    #[inline]
    #[must_use]
    pub const fn key_bits(&self) -> Option<usize> {
        self.key_bits
    }

    /// Returns the key identifier length.
    #[inline]
    #[must_use]
    pub const fn kid_len(&self) -> Option<usize> {
        self.kid_len
    }

    /// Returns `true` when private/symmetric material is present.
    #[inline]
    #[must_use]
    pub const fn has_private_material(&self) -> bool {
        self.has_private_material
    }

    /// Returns key findings.
    #[inline]
    #[must_use]
    pub fn findings(&self) -> &[CoseFinding] {
        &self.findings
    }
}

/// Parsed COSE object.
#[derive(Debug)]
#[non_exhaustive]
pub struct CoseArtifact {
    kind: CoseKind,
    keys: Vec<CoseKey>,
    protected: Option<Vec<u8>>,
    payload: Option<Vec<u8>>,
    signature: Option<Vec<u8>>,
    algorithm: Option<i64>,
    algorithm_name: &'static str,
    kid_len: Option<usize>,
    payload_len: Option<usize>,
    signature_len: Option<usize>,
    ciphertext_len: Option<usize>,
    findings: Vec<CoseFinding>,
}

impl CoseArtifact {
    /// Returns the artifact kind.
    #[inline]
    #[must_use]
    pub const fn kind(&self) -> CoseKind {
        self.kind
    }

    /// Returns keys for key/key-set objects.
    #[inline]
    #[must_use]
    pub fn keys(&self) -> &[CoseKey] {
        &self.keys
    }

    /// Returns the protected-header bytes.
    #[inline]
    #[must_use]
    pub fn protected(&self) -> Option<&[u8]> {
        self.protected.as_deref()
    }

    /// Returns the payload bytes for Sign1/Mac0.
    #[inline]
    #[must_use]
    pub fn payload(&self) -> Option<&[u8]> {
        self.payload.as_deref()
    }

    /// Returns the signature or authentication-tag bytes.
    #[inline]
    #[must_use]
    pub fn signature(&self) -> Option<&[u8]> {
        self.signature.as_deref()
    }

    /// Returns the algorithm identifier.
    #[inline]
    #[must_use]
    pub const fn algorithm(&self) -> Option<i64> {
        self.algorithm
    }

    /// Returns the algorithm name.
    #[inline]
    #[must_use]
    pub const fn algorithm_name(&self) -> &'static str {
        self.algorithm_name
    }

    /// Returns the key identifier length.
    #[inline]
    #[must_use]
    pub const fn kid_len(&self) -> Option<usize> {
        self.kid_len
    }

    /// Returns the payload length for Sign1/Mac0.
    #[inline]
    #[must_use]
    pub const fn payload_len(&self) -> Option<usize> {
        self.payload_len
    }

    /// Returns the signature length.
    #[inline]
    #[must_use]
    pub const fn signature_len(&self) -> Option<usize> {
        self.signature_len
    }

    /// Returns the ciphertext length.
    #[inline]
    #[must_use]
    pub const fn ciphertext_len(&self) -> Option<usize> {
        self.ciphertext_len
    }

    /// Returns artifact findings.
    #[inline]
    #[must_use]
    pub fn findings(&self) -> &[CoseFinding] {
        &self.findings
    }
}

/// COSE signature or MAC verification result.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
#[non_exhaustive]
pub enum CoseVerification {
    /// The signature or MAC is valid for the supplied key.
    Verified,
    /// The signature or MAC is invalid or malformed.
    Failed,
    /// The algorithm, key type, or artifact shape is unsupported.
    Unsupported,
    /// The artifact is not a `COSE_Sign1` or `COSE_Mac0` message.
    NotMessage,
}

impl CoseVerification {
    /// Returns the stable name.
    #[inline]
    #[must_use]
    pub const fn as_str(self) -> &'static str {
        match self {
            Self::Verified => "verified",
            Self::Failed => "failed",
            Self::Unsupported => "unsupported",
            Self::NotMessage => "not-message",
        }
    }
}

/// Verification key material.
#[derive(Debug, Clone, Copy)]
#[non_exhaustive]
pub enum CoseVerifyKey<'a> {
    /// Raw HMAC secret for `COSE_Mac0`.
    Hmac(&'a [u8]),
    /// DER `SubjectPublicKeyInfo` for `COSE_Sign1`.
    PublicKey(&'a [u8]),
}

/// Verifies a `COSE_Sign1` signature or `COSE_Mac0` authentication tag.
///
/// Detached payloads are not supported. `COSE_Encrypt0`, keys, and key sets
/// report [`CoseVerification::NotMessage`].
#[inline]
#[must_use]
pub fn verify_cose(artifact: &CoseArtifact, key: &CoseVerifyKey<'_>) -> CoseVerification {
    let context = match artifact.kind() {
        CoseKind::Sign1 => "Signature1",
        CoseKind::Mac0 => "MAC0",
        _ => return CoseVerification::NotMessage,
    };
    let (Some(protected), Some(payload), Some(signature), Some(algorithm)) = (
        artifact.protected(),
        artifact.payload(),
        artifact.signature(),
        artifact.algorithm(),
    ) else {
        return CoseVerification::Unsupported;
    };
    let structure = encode_structure(context, protected, payload);
    match (artifact.kind(), key) {
        (CoseKind::Mac0, CoseVerifyKey::Hmac(secret)) => {
            verify_hmac(algorithm, secret, &structure, signature)
        }
        (CoseKind::Sign1, CoseVerifyKey::PublicKey(der)) => {
            verify_public(algorithm, der, &structure, signature)
        }
        _ => CoseVerification::Unsupported,
    }
}

fn verify_hmac(algorithm: i64, secret: &[u8], input: &[u8], signature: &[u8]) -> CoseVerification {
    let (computed, tag_len) = match algorithm {
        5 => (hmac_sha256(secret, input).to_vec(), 8_usize),
        6 => (hmac_sha256(secret, input).to_vec(), 32_usize),
        7 => (hmac_sha384(secret, input).to_vec(), 48_usize),
        8 => (hmac_sha512(secret, input).to_vec(), 64_usize),
        _ => return CoseVerification::Unsupported,
    };
    if signature.len() != tag_len {
        return CoseVerification::Failed;
    }
    let expected = computed.get(..tag_len).unwrap_or_default();
    if constant_time_equal(expected, signature) {
        CoseVerification::Verified
    } else {
        CoseVerification::Failed
    }
}

fn verify_public(algorithm: i64, der: &[u8], input: &[u8], signature: &[u8]) -> CoseVerification {
    let Ok(spki) = SubjectPublicKeyInfo::from_der(der) else {
        return CoseVerification::Unsupported;
    };
    match algorithm {
        -7 => verify_ecdsa(&spki, oid::P256, 32, input, signature),
        -35 => verify_ecdsa(&spki, oid::P384, 48, input, signature),
        -36 => verify_ecdsa(&spki, oid::P521, 66, input, signature),
        -8 => verify_ed25519_key(&spki, input, signature),
        -37 => verify_rsa_pss(&spki, Digest::Sha256, 32, input, signature),
        -38 => verify_rsa_pss(&spki, Digest::Sha384, 48, input, signature),
        -39 => verify_rsa_pss(&spki, Digest::Sha512, 64, input, signature),
        -257 => verify_rsa(&spki, Digest::Sha256, input, signature),
        -258 => verify_rsa(&spki, Digest::Sha384, input, signature),
        -259 => verify_rsa(&spki, Digest::Sha512, input, signature),
        _ => CoseVerification::Unsupported,
    }
}

fn verify_rsa(
    spki: &SubjectPublicKeyInfo<'_>,
    digest: Digest,
    input: &[u8],
    signature: &[u8],
) -> CoseVerification {
    let Ok(key) = RsaPublicKey::parse(spki.algorithm().oid(), spki.key().bytes()) else {
        return CoseVerification::Unsupported;
    };
    match verify_pkcs1_v1_5(key.modulus(), key.exponent(), digest, input, signature) {
        Ok(true) => CoseVerification::Verified,
        Ok(false) => CoseVerification::Failed,
        Err(_) => CoseVerification::Unsupported,
    }
}

fn verify_rsa_pss(
    spki: &SubjectPublicKeyInfo<'_>,
    digest: Digest,
    salt_length: usize,
    input: &[u8],
    signature: &[u8],
) -> CoseVerification {
    let Ok(key) = RsaPublicKey::parse(spki.algorithm().oid(), spki.key().bytes()) else {
        return CoseVerification::Unsupported;
    };
    match verify_pss(
        key.modulus(),
        key.exponent(),
        digest,
        digest,
        salt_length,
        input,
        signature,
    ) {
        Ok(true) => CoseVerification::Verified,
        Ok(false) => CoseVerification::Failed,
        Err(_) => CoseVerification::Unsupported,
    }
}

fn verify_ecdsa(
    spki: &SubjectPublicKeyInfo<'_>,
    curve: &[u8],
    coordinate_length: usize,
    input: &[u8],
    signature: &[u8],
) -> CoseVerification {
    if spki.algorithm().oid() != oid::EC_PUBLIC_KEY {
        return CoseVerification::Unsupported;
    }
    let Some(parameters) = spki.algorithm().parameters() else {
        return CoseVerification::Unsupported;
    };
    if parameters.value() != curve {
        return CoseVerification::Unsupported;
    }
    let expected = coordinate_length.saturating_mul(2);
    if signature.len() != expected {
        return CoseVerification::Failed;
    }
    let (r, s) = signature.split_at(coordinate_length);
    let result = if curve == oid::P256 {
        verify_p256(input, r, s, spki.key().bytes())
    } else if curve == oid::P384 {
        verify_p384(input, r, s, spki.key().bytes())
    } else if curve == oid::P521 {
        verify_p521(input, r, s, spki.key().bytes())
    } else {
        return CoseVerification::Unsupported;
    };
    match result {
        Ok(true) => CoseVerification::Verified,
        Ok(false) => CoseVerification::Failed,
        Err(_) => CoseVerification::Unsupported,
    }
}

fn verify_ed25519_key(
    spki: &SubjectPublicKeyInfo<'_>,
    input: &[u8],
    signature: &[u8],
) -> CoseVerification {
    if spki.algorithm().oid() != oid::ED25519 {
        return CoseVerification::Unsupported;
    }
    if signature.len() != 64 {
        return CoseVerification::Failed;
    }
    match verify_ed25519(input, signature, spki.key().bytes()) {
        Ok(true) => CoseVerification::Verified,
        Ok(false) => CoseVerification::Failed,
        Err(_) => CoseVerification::Unsupported,
    }
}

fn encode_structure(context: &str, protected: &[u8], payload: &[u8]) -> Vec<u8> {
    let mut output = Vec::with_capacity(
        context
            .len()
            .saturating_add(protected.len())
            .saturating_add(payload.len())
            .saturating_add(16),
    );
    push_head(&mut output, 4, 4);
    push_text(&mut output, context);
    push_bytes(&mut output, protected);
    push_bytes(&mut output, &[]);
    push_bytes(&mut output, payload);
    output
}

fn push_text(output: &mut Vec<u8>, value: &str) {
    push_head(output, 3, value.len());
    output.extend_from_slice(value.as_bytes());
}

fn push_bytes(output: &mut Vec<u8>, value: &[u8]) {
    push_head(output, 2, value.len());
    output.extend_from_slice(value);
}

fn push_head(output: &mut Vec<u8>, major: u8, length: usize) {
    let prefix = major.saturating_mul(32);
    if length < 24 {
        output.push(prefix | u8::try_from(length).unwrap_or(0));
    } else if length <= 0xff {
        output.push(prefix | 0x18);
        output.push(u8::try_from(length).unwrap_or(0));
    } else if length <= 0xffff {
        output.push(prefix | 0x19);
        output.extend_from_slice(&u16::try_from(length).unwrap_or(0).to_be_bytes());
    } else if let Ok(length) = u32::try_from(length) {
        output.push(prefix | 0x1a);
        output.extend_from_slice(&length.to_be_bytes());
    } else {
        output.push(prefix | 0x1b);
        output.extend_from_slice(&u64::try_from(length).unwrap_or(0).to_be_bytes());
    }
}

fn constant_time_equal(left: &[u8], right: &[u8]) -> bool {
    if left.len() != right.len() {
        return false;
    }
    let mut difference = 0_u8;
    for (left, right) in left.iter().zip(right) {
        difference |= left ^ right;
    }
    difference == 0
}

/// Parses one COSE object.
///
/// # Errors
///
/// Returns [`CoseError`] for invalid/unsupported CBOR, unsupported COSE
/// shapes, or cap violations.
#[inline]
#[must_use = "the result must be handled"]
pub fn audit_cose(data: &[u8]) -> Result<CoseArtifact, CoseError> {
    if data.len() > usize::try_from(MAX_COSE_FILE_BYTES).unwrap_or(usize::MAX) {
        return Err(CoseError::LimitExceeded("COSE file"));
    }
    let mut parser = Parser {
        reader: Reader::new(data),
        items: 0,
    };
    let value = parser.value(0)?;
    if !parser.reader.is_empty() {
        return Err(CoseError::InvalidCbor);
    }
    let (tag, value) = match value {
        CborValue::Tag(tag, inner) => (Some(tag), *inner),
        other => (None, other),
    };
    match value {
        CborValue::Map(entries) => {
            let key = parse_key(&entries);
            Ok(CoseArtifact {
                kind: CoseKind::Key,
                keys: vec![key],
                protected: None,
                payload: None,
                signature: None,
                algorithm: None,
                algorithm_name: "none",
                kid_len: None,
                payload_len: None,
                signature_len: None,
                ciphertext_len: None,
                findings: Vec::new(),
            })
        }
        CborValue::Array(values)
            if values.len() == 4 && matches!(values.first(), Some(CborValue::Bytes(_))) =>
        {
            if tag == Some(17) {
                parse_aead_message(&values, CoseKind::Mac0)
            } else {
                parse_aead_message(&values, CoseKind::Sign1)
            }
        }
        CborValue::Array(values) if values.len() == 3 => parse_encrypt0(&values),
        CborValue::Array(values)
            if values
                .iter()
                .all(|value| matches!(value, CborValue::Map(_))) =>
        {
            if values.len() > MAX_COSE_KEYS {
                return Err(CoseError::LimitExceeded("COSE key"));
            }
            let mut keys = Vec::with_capacity(values.len());
            for value in &values {
                let CborValue::Map(entries) = value else {
                    return Err(CoseError::Unsupported);
                };
                keys.push(parse_key(entries));
            }
            Ok(CoseArtifact {
                kind: CoseKind::KeySet,
                keys,
                protected: None,
                payload: None,
                signature: None,
                algorithm: None,
                algorithm_name: "none",
                kid_len: None,
                payload_len: None,
                signature_len: None,
                ciphertext_len: None,
                findings: Vec::new(),
            })
        }
        _ => Err(CoseError::Unsupported),
    }
}

fn parse_aead_message(values: &[CborValue], kind: CoseKind) -> Result<CoseArtifact, CoseError> {
    let protected = bytes_at(values, 0)?;
    let unprotected = map_at(values, 1)?;
    let payload = optional_bytes_at(values, 2)?;
    let signature = bytes_at(values, 3)?;
    let (algorithm, kid_len) = protected_params(protected, unprotected)?;
    let mut findings = Vec::new();
    if algorithm.is_none() {
        add_finding(
            &mut findings,
            "cose_missing_alg",
            "COSE object has no algorithm",
            Severity::High,
            "no protected or unprotected alg was found".to_owned(),
        );
    }
    if signature.is_empty() {
        add_finding(
            &mut findings,
            "cose_empty_signature",
            "COSE signature is empty",
            Severity::High,
            "the COSE_Sign1 signature byte string is empty".to_owned(),
        );
    }
    Ok(CoseArtifact {
        kind,
        keys: Vec::new(),
        protected: Some(protected.to_vec()),
        payload: payload.map(<[u8]>::to_vec),
        signature: Some(signature.to_vec()),
        algorithm,
        algorithm_name: algorithm_name(algorithm),
        kid_len,
        payload_len: payload.map(<[u8]>::len),
        signature_len: Some(signature.len()),
        ciphertext_len: None,
        findings,
    })
}

fn parse_encrypt0(values: &[CborValue]) -> Result<CoseArtifact, CoseError> {
    let protected = bytes_at(values, 0)?;
    let unprotected = map_at(values, 1)?;
    let ciphertext = optional_bytes_at(values, 2)?;
    let (algorithm, kid_len) = protected_params(protected, unprotected)?;
    let mut findings = Vec::new();
    if algorithm.is_none() {
        add_finding(
            &mut findings,
            "cose_missing_alg",
            "COSE object has no algorithm",
            Severity::High,
            "no protected or unprotected alg was found".to_owned(),
        );
    }
    Ok(CoseArtifact {
        kind: CoseKind::Encrypt0,
        keys: Vec::new(),
        protected: Some(protected.to_vec()),
        payload: None,
        signature: None,
        algorithm,
        algorithm_name: algorithm_name(algorithm),
        kid_len,
        payload_len: None,
        signature_len: None,
        ciphertext_len: ciphertext.map(<[u8]>::len),
        findings,
    })
}

fn parse_key(entries: &[(CborValue, CborValue)]) -> CoseKey {
    let kty = map_int(entries, 1);
    let algorithm = map_int(entries, 3);
    let curve = map_int(entries, -1);
    let kid_len = map_bytes(entries, 2).map(<[u8]>::len);
    let has_private_material = entries
        .iter()
        .any(|(key, _value)| matches!(int_value(key), Some(-10..=-4)))
        || (kty == Some(4) && map_bytes(entries, -1).is_some());
    let key_bits = match kty {
        Some(1 | 2) => curve_bits(curve),
        Some(3) => map_bytes(entries, -1).and_then(bit_length),
        Some(4) => map_bytes(entries, -1).map(|value| value.len().saturating_mul(8)),
        _ => None,
    };
    let mut findings = Vec::new();
    if kty.is_none() {
        add_finding(
            &mut findings,
            "cose_missing_kty",
            "COSE key has no key type",
            Severity::Medium,
            "the COSE_Key map has no kty label".to_owned(),
        );
    }
    if let Some(bits) = key_bits {
        if kty == Some(3) && bits < 2_048 {
            add_finding(
                &mut findings,
                "cose_small_rsa_key",
                "Small RSA key in COSE",
                Severity::High,
                format!("{bits}-bit RSA key"),
            );
        }
        if kty == Some(4) && bits < 128 {
            add_finding(
                &mut findings,
                "cose_small_symmetric_key",
                "Small symmetric key in COSE",
                Severity::High,
                format!("{bits}-bit symmetric key"),
            );
        }
    }
    if has_private_material {
        add_finding(
            &mut findings,
            "cose_private_material",
            "COSE key contains private material",
            Severity::High,
            "private or symmetric key fields are present; values are not reported".to_owned(),
        );
    }
    CoseKey {
        kty,
        algorithm,
        algorithm_name: algorithm_name(algorithm),
        curve,
        curve_name: curve_name(curve),
        key_bits,
        kid_len,
        has_private_material,
        findings,
    }
}

fn protected_params(
    protected: &[u8],
    unprotected: &[(CborValue, CborValue)],
) -> Result<(Option<i64>, Option<usize>), CoseError> {
    let mut algorithm = None;
    let mut kid_len = None;
    if !protected.is_empty() {
        let mut parser = Parser {
            reader: Reader::new(protected),
            items: 0,
        };
        let value = parser.value(0)?;
        if !parser.reader.is_empty() {
            return Err(CoseError::InvalidCbor);
        }
        if let CborValue::Map(entries) = value {
            algorithm = map_int(&entries, 1);
            kid_len = map_bytes(&entries, 4).map(<[u8]>::len);
        } else {
            return Err(CoseError::Unsupported);
        }
    }
    if algorithm.is_none() {
        algorithm = map_int(unprotected, 1);
    }
    if kid_len.is_none() {
        kid_len = map_bytes(unprotected, 4).map(<[u8]>::len);
    }
    Ok((algorithm, kid_len))
}

fn bytes_at(values: &[CborValue], index: usize) -> Result<&[u8], CoseError> {
    values
        .get(index)
        .and_then(|value| match value {
            CborValue::Bytes(bytes) => Some(bytes.as_slice()),
            _ => None,
        })
        .ok_or(CoseError::Unsupported)
}

fn optional_bytes_at(values: &[CborValue], index: usize) -> Result<Option<&[u8]>, CoseError> {
    match values.get(index) {
        Some(CborValue::Bytes(bytes)) => Ok(Some(bytes)),
        Some(CborValue::Null) | None => Ok(None),
        _ => Err(CoseError::Unsupported),
    }
}

fn map_at(values: &[CborValue], index: usize) -> Result<&[(CborValue, CborValue)], CoseError> {
    values
        .get(index)
        .and_then(|value| match value {
            CborValue::Map(entries) => Some(entries.as_slice()),
            _ => None,
        })
        .ok_or(CoseError::Unsupported)
}

fn map_int(entries: &[(CborValue, CborValue)], key: i64) -> Option<i64> {
    entries
        .iter()
        .find(|(entry_key, _value)| int_value(entry_key) == Some(key))
        .and_then(|(_key, value)| int_value(value))
}

fn map_bytes(entries: &[(CborValue, CborValue)], key: i64) -> Option<&[u8]> {
    entries
        .iter()
        .find(|(entry_key, _value)| int_value(entry_key) == Some(key))
        .and_then(|(_key, value)| match value {
            CborValue::Bytes(bytes) => Some(bytes.as_slice()),
            _ => None,
        })
}

fn int_value(value: &CborValue) -> Option<i64> {
    match value {
        CborValue::Unsigned(value) => i64::try_from(*value).ok(),
        CborValue::Negative(value) => Some(*value),
        _ => None,
    }
}

fn bit_length(bytes: &[u8]) -> Option<usize> {
    let first = bytes.iter().position(|byte| *byte != 0)?;
    let value = *bytes.get(first)?;
    let remaining = bytes.len().checked_sub(first)?.checked_sub(1)?;
    let leading = usize::try_from(value.leading_zeros()).ok()?;
    remaining
        .checked_mul(8)?
        .checked_add(8_usize.checked_sub(leading)?)
}

const fn curve_bits(curve: Option<i64>) -> Option<usize> {
    match curve {
        Some(1 | 4 | 6) => Some(256),
        Some(2) => Some(384),
        Some(3) => Some(521),
        Some(5 | 7) => Some(448),
        _ => None,
    }
}

const fn curve_name(curve: Option<i64>) -> &'static str {
    match curve {
        Some(1) => "P-256",
        Some(2) => "P-384",
        Some(3) => "P-521",
        Some(4) => "X25519",
        Some(5) => "X448",
        Some(6) => "Ed25519",
        Some(7) => "Ed448",
        Some(8) => "secp256k1",
        _ => "unknown",
    }
}

const fn algorithm_name(algorithm: Option<i64>) -> &'static str {
    match algorithm {
        Some(-7) => "ES256",
        Some(-8) => "EdDSA",
        Some(-35) => "ES384",
        Some(-36) => "ES512",
        Some(-37) => "PS256",
        Some(-38) => "PS384",
        Some(-39) => "PS512",
        Some(-45) => "SHA-256",
        Some(-46) => "SHA-384",
        Some(-47) => "SHA-512",
        Some(-257) => "RS256",
        Some(-258) => "RS384",
        Some(-259) => "RS512",
        Some(value) => {
            if value == -1 {
                "A128GCM"
            } else if value == -2 {
                "A192GCM"
            } else if value == -3 {
                "A256GCM"
            } else {
                "unknown"
            }
        }
        None => "none",
    }
}

fn add_finding(
    findings: &mut Vec<CoseFinding>,
    code: &'static str,
    title: &'static str,
    severity: Severity,
    detail: String,
) {
    if findings.iter().any(|finding| finding.code == code) {
        return;
    }
    findings.push(CoseFinding {
        code,
        title,
        severity,
        detail,
    });
}

#[allow(dead_code)] // Parsed CBOR scalar variants are intentionally ignored.
#[derive(Debug)]
enum CborValue {
    Unsigned(u64),
    Negative(i64),
    Bytes(Vec<u8>),
    Text(String),
    Array(Vec<Self>),
    Map(Vec<(Self, Self)>),
    Bool(bool),
    Null,
    Tag(u64, Box<Self>),
    Simple(u8),
}

struct Parser<'a> {
    reader: Reader<'a>,
    items: usize,
}

impl Parser<'_> {
    fn value(&mut self, depth: usize) -> Result<CborValue, CoseError> {
        if depth >= MAX_CBOR_DEPTH {
            return Err(CoseError::LimitExceeded("CBOR depth"));
        }
        self.items = self.items.saturating_add(1);
        if self.items > MAX_CBOR_ITEMS {
            return Err(CoseError::LimitExceeded("CBOR item"));
        }
        let initial = self
            .reader
            .read_u8()
            .map_err(|_error| CoseError::InvalidCbor)?;
        let major = initial >> 5;
        let additional = initial & 0x1f;
        match major {
            0 => Ok(CborValue::Unsigned(self.argument(additional)?)),
            1 => {
                let value = self.argument(additional)?;
                let value = i64::try_from(value).map_err(|_error| CoseError::Unsupported)?;
                Ok(CborValue::Negative(
                    (-1_i64).checked_sub(value).ok_or(CoseError::Unsupported)?,
                ))
            }
            2 => {
                let length = self.length(additional)?;
                let bytes = self
                    .reader
                    .read_bytes(length)
                    .map_err(|_error| CoseError::InvalidCbor)?;
                Ok(CborValue::Bytes(bytes.to_vec()))
            }
            3 => {
                let length = self.length(additional)?;
                let bytes = self
                    .reader
                    .read_bytes(length)
                    .map_err(|_error| CoseError::InvalidCbor)?;
                String::from_utf8(bytes.to_vec())
                    .map(CborValue::Text)
                    .map_err(|_error| CoseError::InvalidCbor)
            }
            4 => {
                let length = self.length(additional)?;
                if length > MAX_COSE_KEYS {
                    return Err(CoseError::LimitExceeded("CBOR array"));
                }
                let mut values = Vec::with_capacity(length);
                for _ in 0..length {
                    values.push(self.value(depth.saturating_add(1))?);
                }
                Ok(CborValue::Array(values))
            }
            5 => {
                let length = self.length(additional)?;
                if length > MAX_COSE_KEYS {
                    return Err(CoseError::LimitExceeded("CBOR map"));
                }
                let mut entries = Vec::with_capacity(length);
                for _ in 0..length {
                    let key = self.value(depth.saturating_add(1))?;
                    let value = self.value(depth.saturating_add(1))?;
                    entries.push((key, value));
                }
                Ok(CborValue::Map(entries))
            }
            7 => match additional {
                20 => Ok(CborValue::Bool(false)),
                21 => Ok(CborValue::Bool(true)),
                22 => Ok(CborValue::Null),
                0..=19 | 23 => Ok(CborValue::Simple(additional)),
                _ => Err(CoseError::Unsupported),
            },
            6 => {
                let tag = self.argument(additional)?;
                let value = self.value(depth.saturating_add(1))?;
                Ok(CborValue::Tag(tag, Box::new(value)))
            }
            _ => Err(CoseError::Unsupported),
        }
    }

    fn argument(&mut self, additional: u8) -> Result<u64, CoseError> {
        match additional {
            0..=23 => Ok(u64::from(additional)),
            24 => Ok(u64::from(
                self.reader
                    .read_u8()
                    .map_err(|_error| CoseError::InvalidCbor)?,
            )),
            25 => Ok(u64::from(
                self.reader
                    .read_u16_be()
                    .map_err(|_error| CoseError::InvalidCbor)?,
            )),
            26 => Ok(u64::from(
                self.reader
                    .read_u32_be()
                    .map_err(|_error| CoseError::InvalidCbor)?,
            )),
            27 => self
                .reader
                .read_u64_be()
                .map_err(|_error| CoseError::InvalidCbor),
            _ => Err(CoseError::Unsupported),
        }
    }

    fn length(&mut self, additional: u8) -> Result<usize, CoseError> {
        let length = self.argument(additional)?;
        let length = usize::try_from(length).map_err(|_error| CoseError::LimitExceeded("CBOR"))?;
        if length > MAX_CBOR_STRING_BYTES {
            return Err(CoseError::LimitExceeded("CBOR string"));
        }
        Ok(length)
    }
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

    use super::{CoseKind, CoseVerification, CoseVerifyKey, audit_cose, verify_cose};

    fn cose_key() -> Vec<u8> {
        // {1: 1 (OKP), 3: -8 (EdDSA), -1: 6 (Ed25519), -2: 32 zero bytes}
        let mut data = vec![0xa4, 0x01, 0x01, 0x03, 0x27, 0x20, 0x06, 0x21, 0x58, 0x20];
        data.extend_from_slice(&[0_u8; 32]);
        data
    }

    #[test]
    fn inventories_ed25519_key() {
        let key = cose_key();
        let artifact = audit_cose(&key).expect("cose");
        assert_eq!(artifact.kind(), CoseKind::Key);
        assert_eq!(artifact.keys()[0].algorithm_name(), "EdDSA");
        assert_eq!(artifact.keys()[0].curve_name(), "Ed25519");
        assert_eq!(artifact.keys()[0].key_bits(), Some(256));
    }

    #[test]
    fn inventories_sign1() {
        // ["a10126" protected map {1:-7}, {}, empty payload, 64 signature bytes]
        let mut data = vec![0x84, 0x43, 0xa1, 0x01, 0x26, 0xa0, 0x40, 0x58, 0x40];
        data.extend_from_slice(&[0_u8; 64]);
        let artifact = audit_cose(&data).expect("cose");
        assert_eq!(artifact.kind(), CoseKind::Sign1);
        assert_eq!(artifact.algorithm_name(), "ES256");
        assert_eq!(artifact.signature_len(), Some(64));
    }

    #[test]
    fn verifies_eddsa_sign1_and_hmac_mac0() {
        let sign =
            audit_cose(include_bytes!("../tests/fixtures/cose_sign1_eddsa.cose")).expect("sign1");
        assert_eq!(sign.kind(), CoseKind::Sign1);
        assert_eq!(sign.algorithm(), Some(-8));
        assert_eq!(
            verify_cose(
                &sign,
                &CoseVerifyKey::PublicKey(include_bytes!(
                    "../tests/fixtures/cose_sign1_eddsa.spki.der"
                ))
            ),
            CoseVerification::Verified
        );
        let bad_sign = audit_cose(include_bytes!(
            "../tests/fixtures/cose_sign1_eddsa_bad.cose"
        ))
        .expect("bad sign1");
        assert_eq!(
            verify_cose(
                &bad_sign,
                &CoseVerifyKey::PublicKey(include_bytes!(
                    "../tests/fixtures/cose_sign1_eddsa.spki.der"
                ))
            ),
            CoseVerification::Failed
        );

        let mac =
            audit_cose(include_bytes!("../tests/fixtures/cose_mac0_hs256.cose")).expect("mac0");
        assert_eq!(mac.kind(), CoseKind::Mac0);
        assert_eq!(mac.algorithm(), Some(6));
        assert_eq!(
            verify_cose(
                &mac,
                &CoseVerifyKey::Hmac(include_bytes!("../tests/fixtures/cose_mac0_hs256.key"))
            ),
            CoseVerification::Verified
        );
        let bad_mac = audit_cose(include_bytes!("../tests/fixtures/cose_mac0_hs256_bad.cose"))
            .expect("bad mac0");
        assert_eq!(
            verify_cose(
                &bad_mac,
                &CoseVerifyKey::Hmac(include_bytes!("../tests/fixtures/cose_mac0_hs256.key"))
            ),
            CoseVerification::Failed
        );
    }

    #[test]
    fn rejects_malformed_cbor() {
        assert!(audit_cose(b"not cose").is_err());
        assert!(audit_cose(&[0x9f]).is_err());
    }
}
