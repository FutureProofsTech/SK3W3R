//! Compact JWT/JWS/JWE inventory.
//!
//! Tokens are parsed without signature verification. The report exposes only
//! bounded header and registered-claim metadata; raw claim payloads and key
//! material are not retained.

use std::time::{SystemTime, UNIX_EPOCH};

use sk3w3r_core::crypto::ecdsa::{verify_p256, verify_p384, verify_p521};
use sk3w3r_core::crypto::ed25519::verify_ed25519;
use sk3w3r_core::crypto::hmac::{hmac_sha256, hmac_sha384, hmac_sha512};
use sk3w3r_core::crypto::rsa::{Digest, verify_pkcs1_v1_5, verify_pss};
use sk3w3r_core::encoding::base64;
use sk3w3r_core::x509::cert::SubjectPublicKeyInfo;
use sk3w3r_core::x509::keys::RsaPublicKey;
use sk3w3r_core::x509::oid;

use crate::imports::json::{JsonError, JsonValue, parse};
use crate::risk::Severity;

/// Maximum JWT file size accepted by the CLI.
pub const MAX_JWT_FILE_BYTES: u64 = 16 * 1024 * 1024;
/// Maximum tokens accepted from one file.
pub const MAX_JWT_TOKENS: usize = 4_096;
/// Maximum decoded header bytes.
pub const MAX_JWT_HEADER_BYTES: usize = 64 * 1024;
/// Maximum decoded payload bytes.
pub const MAX_JWT_PAYLOAD_BYTES: usize = 1024 * 1024;
/// Maximum critical-header names retained.
pub const MAX_JWT_CRITICAL: usize = 32;
/// Maximum audience values retained.
pub const MAX_JWT_AUDIENCE: usize = 32;
/// Maximum bytes accepted from a raw HMAC key file.
pub const MAX_JWT_HMAC_KEY_BYTES: usize = 64 * 1024;

/// JWT audit failure.
#[derive(Debug)]
#[non_exhaustive]
pub enum JwtError {
    /// JSON parsing failed.
    Json(JsonError),
    /// The compact token shape is invalid.
    InvalidToken,
    /// A retention or decoding cap was exceeded.
    LimitExceeded(&'static str),
}

impl std::fmt::Display for JwtError {
    #[inline]
    fn fmt(&self, formatter: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        match self {
            Self::Json(error) => write!(formatter, "JSON error: {error}"),
            Self::InvalidToken => formatter.write_str("invalid compact JWT"),
            Self::LimitExceeded(what) => write!(formatter, "{what} limit exceeded"),
        }
    }
}

impl std::error::Error for JwtError {
    #[inline]
    fn source(&self) -> Option<&(dyn std::error::Error + 'static)> {
        match self {
            Self::Json(error) => Some(error),
            _ => None,
        }
    }
}

impl From<JsonError> for JwtError {
    #[inline]
    fn from(error: JsonError) -> Self {
        Self::Json(error)
    }
}

/// One JWT finding.
#[derive(Debug, Clone, PartialEq, Eq)]
#[non_exhaustive]
pub struct JwtFinding {
    code: &'static str,
    title: &'static str,
    severity: Severity,
    detail: String,
}

impl JwtFinding {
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

/// Compact token kind.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
#[non_exhaustive]
pub enum JwtKind {
    /// Signed or unsecured compact JWS (`header.payload.signature`).
    Jws,
    /// Compact JWE (`header.key.iv.ciphertext.tag`).
    Jwe,
}

impl JwtKind {
    /// Returns the stable name.
    #[inline]
    #[must_use]
    pub const fn as_str(self) -> &'static str {
        match self {
            Self::Jws => "JWS",
            Self::Jwe => "JWE",
        }
    }
}

/// Parsed JOSE header fields.
#[derive(Debug)]
#[non_exhaustive]
pub struct JwtHeader {
    alg: Option<String>,
    typ: Option<String>,
    kid: Option<String>,
    enc: Option<String>,
    crit: Vec<String>,
    jku: Option<String>,
    x5u: Option<String>,
    x5c_count: usize,
}

impl JwtHeader {
    /// Returns the declared algorithm.
    #[inline]
    #[must_use]
    pub fn alg(&self) -> Option<&str> {
        self.alg.as_deref()
    }

    /// Returns the declared token type.
    #[inline]
    #[must_use]
    pub fn typ(&self) -> Option<&str> {
        self.typ.as_deref()
    }

    /// Returns the key identifier.
    #[inline]
    #[must_use]
    pub fn kid(&self) -> Option<&str> {
        self.kid.as_deref()
    }

    /// Returns the JWE content-encryption algorithm.
    #[inline]
    #[must_use]
    pub fn enc(&self) -> Option<&str> {
        self.enc.as_deref()
    }

    /// Returns critical-header names.
    #[inline]
    #[must_use]
    pub fn crit(&self) -> &[String] {
        &self.crit
    }

    /// Returns a JWK Set URL from the header.
    #[inline]
    #[must_use]
    pub fn jku(&self) -> Option<&str> {
        self.jku.as_deref()
    }

    /// Returns an X.509 URL from the header.
    #[inline]
    #[must_use]
    pub fn x5u(&self) -> Option<&str> {
        self.x5u.as_deref()
    }

    /// Returns the number of inline X.509 certificates.
    #[inline]
    #[must_use]
    pub const fn x5c_count(&self) -> usize {
        self.x5c_count
    }
}

/// Registered JWT claims retained for inventory.
#[derive(Debug)]
#[non_exhaustive]
pub struct JwtClaims {
    iss: Option<String>,
    sub: Option<String>,
    aud: Vec<String>,
    exp: Option<u64>,
    nbf: Option<u64>,
    iat: Option<u64>,
    jti: Option<String>,
}

impl JwtClaims {
    /// Returns the issuer.
    #[inline]
    #[must_use]
    pub fn iss(&self) -> Option<&str> {
        self.iss.as_deref()
    }

    /// Returns the subject.
    #[inline]
    #[must_use]
    pub fn sub(&self) -> Option<&str> {
        self.sub.as_deref()
    }

    /// Returns the audience values.
    #[inline]
    #[must_use]
    pub fn aud(&self) -> &[String] {
        &self.aud
    }

    /// Returns the expiration time.
    #[inline]
    #[must_use]
    pub const fn exp(&self) -> Option<u64> {
        self.exp
    }

    /// Returns the not-before time.
    #[inline]
    #[must_use]
    pub const fn nbf(&self) -> Option<u64> {
        self.nbf
    }

    /// Returns the issued-at time.
    #[inline]
    #[must_use]
    pub const fn iat(&self) -> Option<u64> {
        self.iat
    }

    /// Returns the token identifier.
    #[inline]
    #[must_use]
    pub fn jti(&self) -> Option<&str> {
        self.jti.as_deref()
    }
}

/// One audited compact token.
#[derive(Debug)]
#[non_exhaustive]
pub struct JwtToken {
    kind: JwtKind,
    header: JwtHeader,
    claims: Option<JwtClaims>,
    signing_input: Option<Vec<u8>>,
    signature: Option<Vec<u8>>,
    signature_len: usize,
    payload_bytes: usize,
    findings: Vec<JwtFinding>,
}

impl JwtToken {
    /// Returns the token kind.
    #[inline]
    #[must_use]
    pub const fn kind(&self) -> JwtKind {
        self.kind
    }

    /// Returns the parsed header.
    #[inline]
    #[must_use]
    pub const fn header(&self) -> &JwtHeader {
        &self.header
    }

    /// Returns parsed registered claims, when the payload is JSON.
    #[inline]
    #[must_use]
    pub const fn claims(&self) -> Option<&JwtClaims> {
        self.claims.as_ref()
    }

    /// Returns the signature or authentication-tag byte length.
    #[inline]
    #[must_use]
    pub const fn signature_len(&self) -> usize {
        self.signature_len
    }

    /// Returns the JWS signing input (`header.payload`).
    #[inline]
    #[must_use]
    pub fn signing_input(&self) -> Option<&[u8]> {
        self.signing_input.as_deref()
    }

    /// Returns the decoded JWS signature bytes.
    #[inline]
    #[must_use]
    pub fn signature(&self) -> Option<&[u8]> {
        self.signature.as_deref()
    }

    /// Returns the decoded payload length.
    #[inline]
    #[must_use]
    pub const fn payload_bytes(&self) -> usize {
        self.payload_bytes
    }

    /// Returns token findings.
    #[inline]
    #[must_use]
    pub fn findings(&self) -> &[JwtFinding] {
        &self.findings
    }
}

/// Parsed token file.
#[derive(Debug)]
#[non_exhaustive]
pub struct JwtFile {
    tokens: Vec<JwtToken>,
    warnings: Vec<String>,
}

impl JwtFile {
    /// Returns audited tokens.
    #[inline]
    #[must_use]
    pub fn tokens(&self) -> &[JwtToken] {
        &self.tokens
    }

    /// Returns non-fatal line warnings.
    #[inline]
    #[must_use]
    pub fn warnings(&self) -> &[String] {
        &self.warnings
    }
}

/// Result of one signature verification attempt.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
#[non_exhaustive]
pub enum JwtVerification {
    /// The signature is valid for the supplied key.
    Verified,
    /// The signature is invalid or malformed for the supplied key.
    Failed,
    /// The algorithm or key type is unsupported.
    Unsupported,
    /// The token is a JWE, not a compact JWS.
    NotJws,
}

impl JwtVerification {
    /// Returns the stable name.
    #[inline]
    #[must_use]
    pub const fn as_str(self) -> &'static str {
        match self {
            Self::Verified => "verified",
            Self::Failed => "failed",
            Self::Unsupported => "unsupported",
            Self::NotJws => "not-jws",
        }
    }
}

/// Verification key material.
#[derive(Debug, Clone, Copy)]
#[non_exhaustive]
pub enum JwtVerifyKey<'a> {
    /// Raw HMAC secret for HS256/384/512.
    Hmac(&'a [u8]),
    /// DER `SubjectPublicKeyInfo` for RSA, ECDSA, or Ed25519.
    PublicKey(&'a [u8]),
}

/// Verifies one compact JWS token with an explicit key.
///
/// Returns [`JwtVerification::Unsupported`] for an unknown algorithm, a key
/// type that does not match the algorithm, or malformed key material. It does
/// not treat `alg=none` as a valid signature.
#[inline]
#[must_use]
pub fn verify_token(token: &JwtToken, key: &JwtVerifyKey<'_>) -> JwtVerification {
    if token.kind() != JwtKind::Jws {
        return JwtVerification::NotJws;
    }
    let (Some(input), Some(signature)) = (token.signing_input(), token.signature()) else {
        return JwtVerification::Unsupported;
    };
    let Some(algorithm) = token.header().alg() else {
        return JwtVerification::Failed;
    };
    let algorithm = algorithm.to_ascii_lowercase();
    match key {
        JwtVerifyKey::Hmac(secret) => verify_hmac(&algorithm, secret, input, signature),
        JwtVerifyKey::PublicKey(der) => verify_public_key(&algorithm, der, input, signature),
    }
}

fn verify_hmac(algorithm: &str, secret: &[u8], input: &[u8], signature: &[u8]) -> JwtVerification {
    let expected = if algorithm == "hs256" {
        hmac_sha256(secret, input).to_vec()
    } else if algorithm == "hs384" {
        hmac_sha384(secret, input).to_vec()
    } else if algorithm == "hs512" {
        hmac_sha512(secret, input).to_vec()
    } else {
        return JwtVerification::Unsupported;
    };
    if constant_time_equal(&expected, signature) {
        JwtVerification::Verified
    } else {
        JwtVerification::Failed
    }
}

fn verify_public_key(
    algorithm: &str,
    der: &[u8],
    input: &[u8],
    signature: &[u8],
) -> JwtVerification {
    let Ok(spki) = SubjectPublicKeyInfo::from_der(der) else {
        return JwtVerification::Unsupported;
    };
    match algorithm {
        "rs256" => verify_rsa(&spki, Digest::Sha256, input, signature),
        "rs384" => verify_rsa(&spki, Digest::Sha384, input, signature),
        "rs512" => verify_rsa(&spki, Digest::Sha512, input, signature),
        "ps256" => verify_rsa_pss(&spki, Digest::Sha256, 32, input, signature),
        "ps384" => verify_rsa_pss(&spki, Digest::Sha384, 48, input, signature),
        "ps512" => verify_rsa_pss(&spki, Digest::Sha512, 64, input, signature),
        "es256" => verify_ecdsa(&spki, oid::P256, 32, input, signature),
        "es384" => verify_ecdsa(&spki, oid::P384, 48, input, signature),
        "es512" => verify_ecdsa(&spki, oid::P521, 66, input, signature),
        "eddsa" => verify_ed25519_key(&spki, input, signature),
        _ => JwtVerification::Unsupported,
    }
}

fn verify_rsa(
    spki: &SubjectPublicKeyInfo<'_>,
    digest: Digest,
    input: &[u8],
    signature: &[u8],
) -> JwtVerification {
    let Ok(key) = RsaPublicKey::parse(spki.algorithm().oid(), spki.key().bytes()) else {
        return JwtVerification::Unsupported;
    };
    match verify_pkcs1_v1_5(key.modulus(), key.exponent(), digest, input, signature) {
        Ok(true) => JwtVerification::Verified,
        Ok(false) => JwtVerification::Failed,
        Err(_) => JwtVerification::Unsupported,
    }
}

fn verify_rsa_pss(
    spki: &SubjectPublicKeyInfo<'_>,
    digest: Digest,
    salt_length: usize,
    input: &[u8],
    signature: &[u8],
) -> JwtVerification {
    let Ok(key) = RsaPublicKey::parse(spki.algorithm().oid(), spki.key().bytes()) else {
        return JwtVerification::Unsupported;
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
        Ok(true) => JwtVerification::Verified,
        Ok(false) => JwtVerification::Failed,
        Err(_) => JwtVerification::Unsupported,
    }
}

fn verify_ecdsa(
    spki: &SubjectPublicKeyInfo<'_>,
    curve: &[u8],
    coordinate_length: usize,
    input: &[u8],
    signature: &[u8],
) -> JwtVerification {
    if spki.algorithm().oid() != oid::EC_PUBLIC_KEY {
        return JwtVerification::Unsupported;
    }
    let Some(parameters) = spki.algorithm().parameters() else {
        return JwtVerification::Unsupported;
    };
    if parameters.value() != curve {
        return JwtVerification::Unsupported;
    }
    let expected = coordinate_length.saturating_mul(2);
    if signature.len() != expected {
        return JwtVerification::Failed;
    }
    let (r, s) = signature.split_at(coordinate_length);
    let result = if curve == oid::P256 {
        verify_p256(input, r, s, spki.key().bytes())
    } else if curve == oid::P384 {
        verify_p384(input, r, s, spki.key().bytes())
    } else if curve == oid::P521 {
        verify_p521(input, r, s, spki.key().bytes())
    } else {
        return JwtVerification::Unsupported;
    };
    match result {
        Ok(true) => JwtVerification::Verified,
        Ok(false) => JwtVerification::Failed,
        Err(_) => JwtVerification::Unsupported,
    }
}

fn verify_ed25519_key(
    spki: &SubjectPublicKeyInfo<'_>,
    input: &[u8],
    signature: &[u8],
) -> JwtVerification {
    if spki.algorithm().oid() != oid::ED25519 {
        return JwtVerification::Unsupported;
    }
    if signature.len() != 64 {
        return JwtVerification::Failed;
    }
    match verify_ed25519(input, signature, spki.key().bytes()) {
        Ok(true) => JwtVerification::Verified,
        Ok(false) => JwtVerification::Failed,
        Err(_) => JwtVerification::Unsupported,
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

/// Parses and audits one token file.
///
/// Empty lines and `#` comments are ignored. Each remaining line is treated as
/// one compact token; malformed lines become bounded warnings.
///
/// # Errors
///
/// Returns [`JwtError`] for a cap violation. Individual malformed tokens are
/// warnings.
#[inline]
#[must_use = "the result must be handled"]
pub fn audit_jwt_file(data: &[u8]) -> Result<JwtFile, JwtError> {
    if data.len() > usize::try_from(MAX_JWT_FILE_BYTES).unwrap_or(usize::MAX) {
        return Err(JwtError::LimitExceeded("JWT file"));
    }
    let text = std::str::from_utf8(data).map_err(|_error| JwtError::InvalidToken)?;
    let mut tokens = Vec::new();
    let mut warnings = Vec::new();
    for (index, raw) in text.lines().enumerate() {
        let line = raw.trim();
        if line.is_empty() || line.starts_with('#') {
            continue;
        }
        if line.len() > MAX_JWT_PAYLOAD_BYTES.saturating_mul(2) {
            if warnings.len() < MAX_JWT_TOKENS {
                warnings.push(format!(
                    "line {} was skipped: token too large",
                    index.checked_add(1).unwrap_or(index)
                ));
            }
            continue;
        }
        match audit_token(line) {
            Ok(token) => {
                tokens.push(token);
                if tokens.len() > MAX_JWT_TOKENS {
                    return Err(JwtError::LimitExceeded("JWT count"));
                }
            }
            Err(error) => {
                if warnings.len() < MAX_JWT_TOKENS {
                    warnings.push(format!(
                        "line {} was skipped: {error}",
                        index.checked_add(1).unwrap_or(index)
                    ));
                }
            }
        }
    }
    Ok(JwtFile { tokens, warnings })
}

fn audit_token(token: &str) -> Result<JwtToken, JwtError> {
    let parts: Vec<&str> = token.split('.').collect();
    let (kind, header_part, payload_part, signature_part) = match parts.as_slice() {
        [header, payload, signature] => (JwtKind::Jws, *header, *payload, *signature),
        [header, _key, _iv, ciphertext, tag] => (JwtKind::Jwe, *header, *ciphertext, *tag),
        _ => return Err(JwtError::InvalidToken),
    };
    let header_bytes = decode_base64url(header_part, MAX_JWT_HEADER_BYTES)?;
    let header_value = parse(&header_bytes)?;
    let header = parse_header(&header_value)?;
    let payload_bytes = decode_base64url(payload_part, MAX_JWT_PAYLOAD_BYTES)?;
    let decoded_signature = decode_base64url(signature_part, MAX_JWT_PAYLOAD_BYTES)?;
    let signature_len = decoded_signature.len();
    let claims = if kind == JwtKind::Jws {
        parse_claims(&payload_bytes)
    } else {
        None
    };
    let (signing_input, signature) = if kind == JwtKind::Jws {
        let mut input = Vec::with_capacity(
            header_part
                .len()
                .saturating_add(payload_part.len())
                .saturating_add(1),
        );
        input.extend_from_slice(header_part.as_bytes());
        input.push(b'.');
        input.extend_from_slice(payload_part.as_bytes());
        (Some(input), Some(decoded_signature))
    } else {
        (None, None)
    };
    let mut findings = Vec::new();
    evaluate_token(&header, claims.as_ref(), signature_len, &mut findings);
    Ok(JwtToken {
        kind,
        header,
        claims,
        signing_input,
        signature,
        signature_len,
        payload_bytes: payload_bytes.len(),
        findings,
    })
}

fn parse_header(value: &JsonValue) -> Result<JwtHeader, JwtError> {
    let object = value.as_object().ok_or(JwtError::InvalidToken)?;
    Ok(JwtHeader {
        alg: member(object, "alg")
            .and_then(JsonValue::as_str)
            .map(ToOwned::to_owned),
        typ: member(object, "typ")
            .and_then(JsonValue::as_str)
            .map(ToOwned::to_owned),
        kid: member(object, "kid")
            .and_then(JsonValue::as_str)
            .map(ToOwned::to_owned),
        enc: member(object, "enc")
            .and_then(JsonValue::as_str)
            .map(ToOwned::to_owned),
        crit: string_list(member(object, "crit"), MAX_JWT_CRITICAL)?,
        jku: member(object, "jku")
            .and_then(JsonValue::as_str)
            .map(ToOwned::to_owned),
        x5u: member(object, "x5u")
            .and_then(JsonValue::as_str)
            .map(ToOwned::to_owned),
        x5c_count: member(object, "x5c")
            .and_then(JsonValue::as_array)
            .map_or(0, <[JsonValue]>::len),
    })
}

fn parse_claims(payload: &[u8]) -> Option<JwtClaims> {
    let value = parse(payload).ok()?;
    let object = value.as_object()?;
    Some(JwtClaims {
        iss: member(object, "iss")
            .and_then(JsonValue::as_str)
            .map(ToOwned::to_owned),
        sub: member(object, "sub")
            .and_then(JsonValue::as_str)
            .map(ToOwned::to_owned),
        aud: match member(object, "aud") {
            Some(JsonValue::String(value)) => vec![value.clone()],
            Some(JsonValue::Array(values)) => values
                .iter()
                .filter_map(JsonValue::as_str)
                .take(MAX_JWT_AUDIENCE)
                .map(ToOwned::to_owned)
                .collect(),
            _ => Vec::new(),
        },
        exp: member(object, "exp").and_then(JsonValue::as_u64),
        nbf: member(object, "nbf").and_then(JsonValue::as_u64),
        iat: member(object, "iat").and_then(JsonValue::as_u64),
        jti: member(object, "jti")
            .and_then(JsonValue::as_str)
            .map(ToOwned::to_owned),
    })
}

fn evaluate_token(
    header: &JwtHeader,
    claims: Option<&JwtClaims>,
    signature_len: usize,
    findings: &mut Vec<JwtFinding>,
) {
    let alg = header.alg().unwrap_or("");
    let lower = alg.to_ascii_lowercase();
    if alg.is_empty() {
        add_finding(
            findings,
            "jwt_missing_alg",
            "JWT has no algorithm",
            Severity::High,
            "the JOSE header does not declare alg".to_owned(),
        );
    } else if lower == "none" {
        add_finding(
            findings,
            "jwt_alg_none",
            "Unsecured JWT",
            Severity::Critical,
            "the JOSE header declares alg=none".to_owned(),
        );
    }
    if !header.crit().is_empty() {
        add_finding(
            findings,
            "jwt_critical_headers",
            "JWT uses critical headers",
            Severity::Medium,
            format!("crit={}", header.crit().join(",")),
        );
    }
    if header.jku().is_some() || header.x5u().is_some() {
        add_finding(
            findings,
            "jwt_remote_key_reference",
            "JWT references a remote key or certificate",
            Severity::Medium,
            "jku/x5u headers are untrusted key-discovery hints".to_owned(),
        );
    }
    if lower == "rsa1_5" {
        add_finding(
            findings,
            "jwt_rsa1_5",
            "JWT uses RSA1_5",
            Severity::High,
            "RSA1_5 is vulnerable to padding-oracle attacks".to_owned(),
        );
    }
    if header
        .enc()
        .is_some_and(|enc| enc.eq_ignore_ascii_case("none"))
    {
        add_finding(
            findings,
            "jwt_enc_none",
            "JWE content encryption is none",
            Severity::Critical,
            "the JWE enc header disables content encryption".to_owned(),
        );
    }
    if signature_len == 0 && lower != "none" {
        add_finding(
            findings,
            "jwt_empty_signature",
            "JWT has an empty signature",
            Severity::High,
            "the compact token signature segment is empty".to_owned(),
        );
    }
    if let Some(claims) = claims {
        let now = current_unix_seconds();
        if let Some(exp) = claims.exp() {
            if exp < now {
                add_finding(
                    findings,
                    "jwt_expired",
                    "JWT is expired",
                    Severity::Medium,
                    format!("exp={exp} now={now}"),
                );
            }
        } else {
            add_finding(
                findings,
                "jwt_no_expiration",
                "JWT has no expiration",
                Severity::Low,
                "the payload has no exp claim".to_owned(),
            );
        }
        if let Some(nbf) = claims.nbf() {
            if nbf > now {
                add_finding(
                    findings,
                    "jwt_not_yet_valid",
                    "JWT is not yet valid",
                    Severity::Low,
                    format!("nbf={nbf} now={now}"),
                );
            }
        }
    }
}

fn current_unix_seconds() -> u64 {
    SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .map_or(0, |duration| duration.as_secs())
}

fn decode_base64url(value: &str, max: usize) -> Result<Vec<u8>, JwtError> {
    let mut encoded = Vec::with_capacity(value.len().saturating_add(3));
    for byte in value.bytes() {
        encoded.push(match byte {
            b'-' => b'+',
            b'_' => b'/',
            other => other,
        });
    }
    while encoded.len() % 4 != 0 {
        encoded.push(b'=');
    }
    let capacity = encoded
        .len()
        .checked_mul(3)
        .and_then(|value| value.checked_div(4))
        .and_then(|value| value.checked_add(3))
        .ok_or(JwtError::LimitExceeded("JWT segment"))?;
    if capacity > max.saturating_add(3) {
        return Err(JwtError::LimitExceeded("JWT segment"));
    }
    let mut output = vec![0_u8; capacity];
    let length =
        base64::decode_into(&encoded, &mut output).map_err(|_error| JwtError::InvalidToken)?;
    output.truncate(length);
    if output.len() > max {
        return Err(JwtError::LimitExceeded("JWT segment"));
    }
    Ok(output)
}

fn string_list(value: Option<&JsonValue>, max: usize) -> Result<Vec<String>, JwtError> {
    let Some(values) = value.and_then(JsonValue::as_array) else {
        return Ok(Vec::new());
    };
    if values.len() > max {
        return Err(JwtError::LimitExceeded("JWT header list"));
    }
    Ok(values
        .iter()
        .filter_map(JsonValue::as_str)
        .map(ToOwned::to_owned)
        .collect())
}

fn member<'a>(object: &'a [(String, JsonValue)], key: &str) -> Option<&'a JsonValue> {
    object
        .iter()
        .find(|(name, _value)| name == key)
        .map(|(_name, value)| value)
}

fn add_finding(
    findings: &mut Vec<JwtFinding>,
    code: &'static str,
    title: &'static str,
    severity: Severity,
    detail: String,
) {
    if findings.iter().any(|finding| finding.code == code) {
        return;
    }
    findings.push(JwtFinding {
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

    use super::{JwtKind, JwtVerification, JwtVerifyKey, audit_jwt_file, verify_token};
    use sk3w3r_core::crypto::hmac::hmac_sha256;

    fn b64(input: &[u8]) -> String {
        let mut output = vec![0_u8; input.len() * 2 + 8];
        let length = sk3w3r_core::encoding::base64::encode_into(input, &mut output).unwrap();
        output.truncate(length);
        String::from_utf8(output)
            .unwrap()
            .replace('+', "-")
            .replace('/', "_")
            .trim_end_matches('=')
            .to_owned()
    }

    #[test]
    fn audits_unsigned_and_signed_tokens() {
        let unsigned = format!(
            "{}.{}.",
            b64(br#"{"alg":"none"}"#),
            b64(br#"{"sub":"alice"}"#)
        );
        let signed = format!(
            "{}.{}.{}",
            b64(br#"{"alg":"HS256","kid":"k1"}"#),
            b64(br#"{"sub":"bob","exp":1}"#),
            b64(b"signature")
        );
        let data = format!("{unsigned}\n# comment\n{signed}\n");
        let file = audit_jwt_file(data.as_bytes()).expect("jwt file");
        assert_eq!(file.tokens().len(), 2);
        assert_eq!(file.tokens()[0].kind(), JwtKind::Jws);
        assert_eq!(file.tokens()[0].header().alg(), Some("none"));
        assert!(
            file.tokens()[0]
                .findings()
                .iter()
                .any(|finding| finding.code() == "jwt_alg_none")
        );
        assert_eq!(file.tokens()[1].claims().unwrap().sub(), Some("bob"));
        assert!(
            file.tokens()[1]
                .findings()
                .iter()
                .any(|finding| finding.code() == "jwt_expired")
        );
    }

    #[test]
    fn verifies_hmac_and_rejects_wrong_keys() {
        let header = b64(br#"{"alg":"HS256","typ":"JWT"}"#);
        let payload = b64(br#"{"sub":"alice"}"#);
        let signing_input = format!("{header}.{payload}");
        let signature = hmac_sha256(b"test-secret", signing_input.as_bytes());
        let token = format!("{signing_input}.{}", b64(&signature));
        let file = audit_jwt_file(token.as_bytes()).expect("jwt");
        assert_eq!(
            verify_token(&file.tokens()[0], &JwtVerifyKey::Hmac(b"test-secret")),
            JwtVerification::Verified
        );
        assert_eq!(
            verify_token(&file.tokens()[0], &JwtVerifyKey::Hmac(b"wrong")),
            JwtVerification::Failed
        );
        let mut tampered = file.tokens()[0].signature().expect("signature").to_vec();
        tampered[0] ^= 1;
        let tampered_token = format!("{signing_input}.{}", b64(&tampered));
        let tampered_file = audit_jwt_file(tampered_token.as_bytes()).expect("jwt");
        assert_eq!(
            verify_token(
                &tampered_file.tokens()[0],
                &JwtVerifyKey::Hmac(b"test-secret")
            ),
            JwtVerification::Failed
        );
    }

    #[test]
    fn dispatches_public_key_algorithms_and_rejects_none() {
        let header = b64(br#"{"alg":"RS256"}"#);
        let payload = b64(br#"{"sub":"alice"}"#);
        let token = format!("{header}.{payload}.{}", b64(b"bad"));
        let file = audit_jwt_file(token.as_bytes()).expect("jwt");
        assert_eq!(
            verify_token(
                &file.tokens()[0],
                &JwtVerifyKey::PublicKey(include_bytes!("../tests/fixtures/public_rsa.spki.der"))
            ),
            JwtVerification::Failed
        );
        let none = format!("{}.{}.", b64(br#"{"alg":"none"}"#), payload);
        let file = audit_jwt_file(none.as_bytes()).expect("jwt");
        assert_eq!(
            verify_token(&file.tokens()[0], &JwtVerifyKey::Hmac(b"secret")),
            JwtVerification::Unsupported
        );
    }

    #[test]
    fn rejects_malformed_tokens_as_warnings() {
        let file = audit_jwt_file(b"not-a-jwt\n").expect("file");
        assert!(file.tokens().is_empty());
        assert_eq!(file.warnings().len(), 1);
    }
}
