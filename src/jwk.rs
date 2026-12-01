//! JWK/JWKS inventory for JOSE key artifacts.
//!
//! Private or symmetric key bytes are decoded only to compute size and a
//! presence flag. They are never copied into the model or reports.

use sk3w3r_core::encoding::base64;

use crate::imports::json::{JsonError, JsonValue, parse};
use crate::risk::Severity;

/// Maximum JWK file size accepted by the CLI.
pub const MAX_JWK_FILE_BYTES: u64 = 16 * 1024 * 1024;
/// Maximum keys accepted from one JWKS document.
pub const MAX_JWK_KEYS: usize = 4_096;
/// Maximum key operations retained per key.
pub const MAX_JWK_KEY_OPS: usize = 32;
/// Maximum certificate-chain entries retained per key.
pub const MAX_JWK_X5C: usize = 16;
/// Maximum decoded key material examined per key.
pub const MAX_JWK_MATERIAL_BYTES: usize = 16 * 1024;

/// JWK audit failure.
#[derive(Debug)]
#[non_exhaustive]
pub enum JwkError {
    /// JSON parsing failed.
    Json(JsonError),
    /// The document shape is invalid.
    InvalidDocument,
    /// A retention or material cap was exceeded.
    LimitExceeded(&'static str),
}

impl std::fmt::Display for JwkError {
    #[inline]
    fn fmt(&self, formatter: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        match self {
            Self::Json(error) => write!(formatter, "JSON error: {error}"),
            Self::InvalidDocument => formatter.write_str("invalid JWK/JWKS document"),
            Self::LimitExceeded(what) => write!(formatter, "{what} limit exceeded"),
        }
    }
}

impl std::error::Error for JwkError {
    #[inline]
    fn source(&self) -> Option<&(dyn std::error::Error + 'static)> {
        match self {
            Self::Json(error) => Some(error),
            _ => None,
        }
    }
}

impl From<JsonError> for JwkError {
    #[inline]
    fn from(error: JsonError) -> Self {
        Self::Json(error)
    }
}

/// One finding from a JWK.
#[derive(Debug, Clone, PartialEq, Eq)]
#[non_exhaustive]
pub struct JwkFinding {
    code: &'static str,
    title: &'static str,
    severity: Severity,
    detail: String,
}

impl JwkFinding {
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

/// One audited JWK.
#[derive(Debug)]
#[non_exhaustive]
pub struct JwkKey {
    kid: Option<String>,
    kty: String,
    crv: Option<String>,
    alg: Option<String>,
    use_: Option<String>,
    key_ops: Vec<String>,
    key_bits: Option<usize>,
    x5c_count: usize,
    has_private_material: bool,
    findings: Vec<JwkFinding>,
}

impl JwkKey {
    /// Returns the key identifier.
    #[inline]
    #[must_use]
    pub fn kid(&self) -> Option<&str> {
        self.kid.as_deref()
    }

    /// Returns the key type.
    #[inline]
    #[must_use]
    pub fn kty(&self) -> &str {
        &self.kty
    }

    /// Returns the named curve.
    #[inline]
    #[must_use]
    pub fn crv(&self) -> Option<&str> {
        self.crv.as_deref()
    }

    /// Returns the declared algorithm.
    #[inline]
    #[must_use]
    pub fn alg(&self) -> Option<&str> {
        self.alg.as_deref()
    }

    /// Returns the declared key use.
    #[inline]
    #[must_use]
    pub fn use_(&self) -> Option<&str> {
        self.use_.as_deref()
    }

    /// Returns declared key operations.
    #[inline]
    #[must_use]
    pub fn key_ops(&self) -> &[String] {
        &self.key_ops
    }

    /// Returns the inferred key size in bits.
    #[inline]
    #[must_use]
    pub const fn key_bits(&self) -> Option<usize> {
        self.key_bits
    }

    /// Returns the number of X.509 chain entries.
    #[inline]
    #[must_use]
    pub const fn x5c_count(&self) -> usize {
        self.x5c_count
    }

    /// Returns `true` when the JWK contains private or symmetric key material.
    #[inline]
    #[must_use]
    pub const fn has_private_material(&self) -> bool {
        self.has_private_material
    }

    /// Returns JWK findings.
    #[inline]
    #[must_use]
    pub fn findings(&self) -> &[JwkFinding] {
        &self.findings
    }
}

/// Parsed JWK or JWKS document.
#[derive(Debug)]
#[non_exhaustive]
pub struct JwkSet {
    keys: Vec<JwkKey>,
    warnings: Vec<String>,
}

impl JwkSet {
    /// Returns audited keys.
    #[inline]
    #[must_use]
    pub fn keys(&self) -> &[JwkKey] {
        &self.keys
    }

    /// Returns non-fatal key-shape warnings.
    #[inline]
    #[must_use]
    pub fn warnings(&self) -> &[String] {
        &self.warnings
    }
}

/// Parses and audits a JWK or JWKS JSON document.
///
/// # Errors
///
/// Returns [`JwkError`] for invalid JSON, invalid document shape, or a
/// key/material cap violation.
#[inline]
#[must_use = "the result must be handled"]
pub fn parse_jwk_set(data: &[u8]) -> Result<JwkSet, JwkError> {
    let document = parse(data)?;
    let keys: &[JsonValue] = if let Some(values) = document.get("keys") {
        values.as_array().ok_or(JwkError::InvalidDocument)?
    } else {
        std::slice::from_ref(&document)
    };
    if keys.len() > MAX_JWK_KEYS {
        return Err(JwkError::LimitExceeded("JWK count"));
    }

    let mut audited = Vec::new();
    let mut warnings = Vec::new();
    for (index, value) in keys.iter().enumerate() {
        match audit_key(value) {
            Ok(key) => audited.push(key),
            Err(JwkError::LimitExceeded(what)) => {
                return Err(JwkError::LimitExceeded(what));
            }
            Err(_error) => {
                if warnings.len() < MAX_JWK_KEYS {
                    warnings.push(format!("key {index} was skipped: invalid shape"));
                }
            }
        }
    }
    Ok(JwkSet {
        keys: audited,
        warnings,
    })
}

fn audit_key(value: &JsonValue) -> Result<JwkKey, JwkError> {
    let object = value.as_object().ok_or(JwkError::InvalidDocument)?;
    let kty = member(object, "kty")
        .and_then(JsonValue::as_str)
        .ok_or(JwkError::InvalidDocument)?;
    if kty.is_empty() {
        return Err(JwkError::InvalidDocument);
    }
    let kid = member(object, "kid")
        .and_then(JsonValue::as_str)
        .map(ToOwned::to_owned);
    let crv = member(object, "crv")
        .and_then(JsonValue::as_str)
        .map(ToOwned::to_owned);
    let alg = member(object, "alg")
        .and_then(JsonValue::as_str)
        .map(ToOwned::to_owned);
    let use_ = member(object, "use")
        .and_then(JsonValue::as_str)
        .map(ToOwned::to_owned);
    let key_ops = string_list(member(object, "key_ops"))?;
    let x5c_count = member(object, "x5c")
        .and_then(JsonValue::as_array)
        .map_or(0, |values| values.len().min(MAX_JWK_X5C));
    let has_private_material = object.iter().any(|(name, _value)| {
        matches!(
            name.as_str(),
            "d" | "p" | "q" | "dp" | "dq" | "qi" | "oth" | "priv" | "k"
        )
    });
    let key_bits = key_bits(object, kty, crv.as_deref())?;
    let mut findings = Vec::new();
    if has_private_material {
        add_finding(
            &mut findings,
            "jwk_private_material",
            "JWK contains private key material",
            Severity::High,
            "the imported JWK contains private or symmetric key fields".to_owned(),
        );
    }
    if let Some(bits) = key_bits {
        if kty == "RSA" && bits < 2_048 {
            add_finding(
                &mut findings,
                "jwk_small_rsa_key",
                "Small RSA key in JWK",
                Severity::High,
                format!("{bits}-bit RSA key"),
            );
        }
        if kty == "oct" && bits < 128 {
            add_finding(
                &mut findings,
                "jwk_small_symmetric_key",
                "Small symmetric key in JWK",
                Severity::High,
                format!("{bits}-bit symmetric key"),
            );
        }
    } else if !matches!(kty, "RSA" | "EC" | "OKP" | "oct") {
        add_finding(
            &mut findings,
            "jwk_unknown_key_type",
            "Unrecognized JWK key type",
            Severity::Medium,
            format!("JWK key type {kty}"),
        );
    }

    Ok(JwkKey {
        kid,
        kty: kty.to_owned(),
        crv,
        alg,
        use_,
        key_ops,
        key_bits,
        x5c_count,
        has_private_material,
        findings,
    })
}

fn key_bits(
    object: &[(String, JsonValue)],
    kty: &str,
    curve: Option<&str>,
) -> Result<Option<usize>, JwkError> {
    match kty {
        "RSA" => {
            let Some(value) = member(object, "n").and_then(JsonValue::as_str) else {
                return Ok(None);
            };
            let bytes = decode_base64url(value)?;
            Ok(bit_length(&bytes))
        }
        "EC" => Ok(curve
            .map(|curve| match curve {
                "P-256" | "secp256r1" | "secp256k1" => 256,
                "P-384" | "secp384r1" => 384,
                "P-521" | "secp521r1" => 521,
                _ => 0,
            })
            .filter(|bits| *bits != 0)),
        "OKP" => Ok(curve
            .map(|curve| match curve {
                "Ed25519" | "X25519" => 256,
                "Ed448" | "X448" => 448,
                _ => 0,
            })
            .filter(|bits| *bits != 0)),
        "oct" => {
            let Some(value) = member(object, "k").and_then(JsonValue::as_str) else {
                return Ok(None);
            };
            let bytes = decode_base64url(value)?;
            Ok(Some(bytes.len().saturating_mul(8)))
        }
        _ => Ok(None),
    }
}

fn decode_base64url(value: &str) -> Result<Vec<u8>, JwkError> {
    if value.len() > MAX_JWK_MATERIAL_BYTES.saturating_mul(2) {
        return Err(JwkError::LimitExceeded("JWK material"));
    }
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
        .ok_or(JwkError::LimitExceeded("JWK material"))?;
    let mut output = vec![0_u8; capacity];
    let length =
        base64::decode_into(&encoded, &mut output).map_err(|_error| JwkError::InvalidDocument)?;
    output.truncate(length);
    if output.len() > MAX_JWK_MATERIAL_BYTES {
        return Err(JwkError::LimitExceeded("JWK material"));
    }
    Ok(output)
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

fn string_list(value: Option<&JsonValue>) -> Result<Vec<String>, JwkError> {
    let Some(values) = value.and_then(JsonValue::as_array) else {
        return Ok(Vec::new());
    };
    if values.len() > MAX_JWK_KEY_OPS {
        return Err(JwkError::LimitExceeded("key operation"));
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
    findings: &mut Vec<JwkFinding>,
    code: &'static str,
    title: &'static str,
    severity: Severity,
    detail: String,
) {
    if findings.iter().any(|finding| finding.code == code) {
        return;
    }
    findings.push(JwkFinding {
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

    use super::{JwkError, parse_jwk_set};

    const JWKS: &str = r#"{
      "keys": [
        {"kty": "RSA", "kid": "rsa-1", "alg": "RS256",
         "n": "sXch1e8Hn2rs0m1aQ6t9r8b7c5d4e3f2g1h0i9j8k7l6m5n4o3p2q1r0s9t8u7v6w5x4y3z2a1b0c9d8e7f6g5h4i3j2k1l0m9n8o7p6q5r4s3t2u1v0w9x8y7z6a5b4c3d2e1f0",
         "e": "AQAB"},
        {"kty": "EC", "kid": "ec-1", "crv": "P-256", "x": "AA", "y": "AA"},
        {"kty": "OKP", "kid": "ed-1", "crv": "Ed25519", "x": "AA"},
        {"kty": "oct", "kid": "sym-1", "k": "AAAAAAAAAAAAAAAAAAAAAA"}
      ]
    }"#;

    #[test]
    fn inventories_jwk_keys() {
        let set = parse_jwk_set(JWKS.as_bytes()).expect("jwks");
        assert_eq!(set.keys().len(), 4);
        assert_eq!(set.keys()[0].kty(), "RSA");
        assert!(set.keys()[0].key_bits().is_some());
        assert_eq!(set.keys()[1].key_bits(), Some(256));
        assert_eq!(set.keys()[2].key_bits(), Some(256));
        assert_eq!(set.keys()[3].key_bits(), Some(128));
        assert!(set.keys()[3].has_private_material());
    }

    #[test]
    fn flags_weak_rsa_and_rejects_bad_shapes() {
        let weak = parse_jwk_set(br#"{"kty":"RSA","n":"AQ","e":"AQAB"}"#).expect("jwk");
        assert!(
            weak.keys()[0]
                .findings()
                .iter()
                .any(|finding| finding.code() == "jwk_small_rsa_key")
        );
        assert!(matches!(
            parse_jwk_set(br#"{"keys":{}}"#),
            Err(JwkError::InvalidDocument)
        ));
    }
}
