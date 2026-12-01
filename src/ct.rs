//! Certificate Transparency log-key loading and SCT signature verification.

use std::path::{Path, PathBuf};

use sk3w3r_core::bytes::Reader;
use sk3w3r_core::crypto::ecdsa::{verify_p256, verify_p384, verify_p521};
use sk3w3r_core::crypto::ed25519::verify_ed25519;
use sk3w3r_core::crypto::rsa::{Digest, verify_pkcs1_v1_5};
use sk3w3r_core::crypto::sha256::sha256;
use sk3w3r_core::encoding::base64;
use sk3w3r_core::error::Error as CoreError;
use sk3w3r_core::x509::cert::{Certificate, SubjectPublicKeyInfo};
use sk3w3r_core::x509::der::{TagClass, Tlv, read_tlv};
use sk3w3r_core::x509::keys::RsaPublicKey;
use sk3w3r_core::x509::oid;

use crate::net::http::{self, HttpUri};
use crate::net::proxy::ProxyConfig;
use crate::net::stream::Deadline;
use crate::pki::{TrustStore, verify_tls13_signature};
use crate::probe::{CertificateSummary, SctSummary};

const MAX_BUNDLE_BYTES: u64 = 16 * 1024 * 1024;
const MAX_LOGS: usize = 256;
const MAX_SPKI_BYTES: usize = 16 * 1024;
const MAX_CT_RESPONSE: usize = 64 * 1024;
const MAX_AUDIT_PATH: usize = 64;
const BEGIN_MARKER: &[u8] = b"-----BEGIN PUBLIC KEY-----";
const END_MARKER: &[u8] = b"-----END PUBLIC KEY-----";

/// Errors raised while loading CT log keys.
#[derive(Debug)]
#[non_exhaustive]
pub enum CtError {
    /// The log-key file could not be read.
    Io(std::io::Error),
    /// A size or count cap was exceeded.
    TooLarge,
    /// No log keys were found.
    NoLogs,
    /// PEM framing was malformed.
    InvalidPem,
    /// A public key failed to decode or parse.
    Key(CoreError),
    /// A CT log URL count did not match the key count.
    UrlCount,
    /// A CT log list JSON document was malformed.
    InvalidLogList,
}

impl std::fmt::Display for CtError {
    #[inline]
    fn fmt(&self, formatter: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        match self {
            Self::Io(error) => write!(formatter, "CT log-key I/O failed: {error}"),
            Self::TooLarge => formatter.write_str("CT log-key bundle exceeds the size cap"),
            Self::NoLogs => formatter.write_str("CT log-key bundle contains no keys"),
            Self::InvalidPem => formatter.write_str("CT log-key bundle has invalid PEM framing"),
            Self::Key(error) => write!(formatter, "CT log key parse failed: {error}"),
            Self::UrlCount => formatter.write_str("CT log URL count does not match key count"),
            Self::InvalidLogList => formatter.write_str("CT log list is malformed or empty"),
        }
    }
}

impl std::error::Error for CtError {
    #[inline]
    fn source(&self) -> Option<&(dyn std::error::Error + 'static)> {
        match self {
            Self::Io(error) => Some(error),
            Self::Key(error) => Some(error),
            _ => None,
        }
    }
}

impl From<std::io::Error> for CtError {
    #[inline]
    fn from(error: std::io::Error) -> Self {
        Self::Io(error)
    }
}

impl From<CoreError> for CtError {
    #[inline]
    fn from(error: CoreError) -> Self {
        Self::Key(error)
    }
}

/// A trusted CT log key.
#[derive(Debug, Clone)]
#[non_exhaustive]
pub struct CtLog {
    log_id: [u8; 32],
    spki: Vec<u8>,
    url: Option<String>,
}

impl CtLog {
    /// Returns the 32-byte log ID.
    #[inline]
    #[must_use]
    pub const fn log_id(&self) -> &[u8; 32] {
        &self.log_id
    }

    /// Returns the configured CT log base URL, when present.
    #[inline]
    #[must_use]
    pub fn url(&self) -> Option<&str> {
        self.url.as_deref()
    }
}

/// One Certificate Transparency inclusion-proof result.
#[derive(Debug, Clone, PartialEq, Eq)]
#[non_exhaustive]
pub struct CtInclusionSummary {
    verified: bool,
    leaf_index: Option<u64>,
    tree_size: Option<u64>,
    detail: String,
}

impl CtInclusionSummary {
    /// Returns whether the Merkle inclusion proof verified.
    #[inline]
    #[must_use]
    pub const fn verified(&self) -> bool {
        self.verified
    }

    /// Returns the verified leaf index.
    #[inline]
    #[must_use]
    pub const fn leaf_index(&self) -> Option<u64> {
        self.leaf_index
    }

    /// Returns the signed tree head size.
    #[inline]
    #[must_use]
    pub const fn tree_size(&self) -> Option<u64> {
        self.tree_size
    }

    /// Returns a short explanation.
    #[inline]
    #[must_use]
    pub fn detail(&self) -> &str {
        &self.detail
    }
}

/// A set of CT log public keys indexed by log ID.
#[derive(Debug, Clone)]
#[non_exhaustive]
pub struct CtLogStore {
    logs: Vec<CtLog>,
}

impl CtLogStore {
    /// Loads one PEM or DER public-key file.
    ///
    /// # Errors
    ///
    /// Returns [`CtError`] for I/O, size, framing, or key parsing failures.
    #[inline]
    pub fn load(path: &Path) -> Result<Self, CtError> {
        let metadata = std::fs::metadata(path)?;
        if metadata.len() > MAX_BUNDLE_BYTES {
            return Err(CtError::TooLarge);
        }
        Self::parse_bundle(&std::fs::read(path)?)
    }

    /// Loads multiple log-key files.
    ///
    /// Returns `Ok(None)` when no paths are supplied.
    ///
    /// # Errors
    ///
    /// Returns [`CtError`] when any file fails to load.
    #[inline]
    pub fn load_many(paths: &[PathBuf]) -> Result<Option<Self>, CtError> {
        if paths.is_empty() {
            return Ok(None);
        }
        let mut logs = Vec::new();
        for path in paths {
            let store = Self::load(path)?;
            logs.extend(store.logs);
        }
        if logs.is_empty() {
            return Err(CtError::NoLogs);
        }
        if logs.len() > MAX_LOGS {
            return Err(CtError::TooLarge);
        }
        Ok(Some(Self { logs }))
    }

    /// Parses PEM `PUBLIC KEY` blocks or one DER SPKI.
    ///
    /// # Errors
    ///
    /// Returns [`CtError`] for the same reasons as [`CtLogStore::load`].
    #[inline]
    pub fn parse_bundle(data: &[u8]) -> Result<Self, CtError> {
        let keys = if find(data, BEGIN_MARKER).is_some() {
            parse_pem_keys(data)?
        } else if data.is_empty() {
            return Err(CtError::NoLogs);
        } else {
            vec![data.to_vec()]
        };
        Self::from_spki_keys(keys)
    }

    /// Builds a store from DER SPKI keys.
    ///
    /// # Errors
    ///
    /// Returns [`CtError`] for empty, oversized, or malformed keys.
    #[inline]
    pub fn from_spki_keys(keys: Vec<Vec<u8>>) -> Result<Self, CtError> {
        if keys.is_empty() {
            return Err(CtError::NoLogs);
        }
        if keys.len() > MAX_LOGS {
            return Err(CtError::TooLarge);
        }
        let mut logs = Vec::with_capacity(keys.len());
        for key in keys {
            if key.len() > MAX_SPKI_BYTES {
                return Err(CtError::TooLarge);
            }
            SubjectPublicKeyInfo::from_der(&key)?;
            let log_id = sha256(&key);
            logs.push(CtLog {
                log_id,
                spki: key,
                url: None,
            });
        }
        Ok(Self { logs })
    }

    /// Parses a v3 CT log-list JSON document and keeps keys and URLs.
    ///
    /// # Errors
    ///
    /// Returns [`CtError::InvalidLogList`] for malformed JSON, missing
    /// operators/logs, or invalid log keys, and [`CtError::TooLarge`] past the
    /// log cap.
    #[inline]
    pub fn parse_log_list(data: &[u8]) -> Result<Self, CtError> {
        let json = parse_json(data).ok_or(CtError::InvalidLogList)?;
        let Some(Json::Array(operators)) = field(&json, "operators") else {
            return Err(CtError::InvalidLogList);
        };
        let mut logs = Vec::new();
        for operator in operators {
            let Some(Json::Array(entries)) = field(operator, "logs") else {
                continue;
            };
            for entry in entries {
                let Some(key) = json_base64(field(entry, "key")) else {
                    continue;
                };
                let Some(url) = json_string(field(entry, "url")) else {
                    continue;
                };
                if key.is_empty()
                    || key.len() > MAX_SPKI_BYTES
                    || url.is_empty()
                    || SubjectPublicKeyInfo::from_der(&key).is_err()
                {
                    continue;
                }
                logs.push(CtLog {
                    log_id: sha256(&key),
                    spki: key,
                    url: Some(url.to_owned()),
                });
                if logs.len() > MAX_LOGS {
                    return Err(CtError::TooLarge);
                }
            }
        }
        if logs.is_empty() {
            return Err(CtError::InvalidLogList);
        }
        Ok(Self { logs })
    }

    /// Associates one base URL with each loaded log key, in order.
    ///
    /// # Errors
    ///
    /// Returns [`CtError::UrlCount`] when the URL count differs from the key count.
    #[inline]
    pub fn set_urls(&mut self, urls: &[String]) -> Result<(), CtError> {
        if urls.len() != self.logs.len() {
            return Err(CtError::UrlCount);
        }
        for (log, url) in self.logs.iter_mut().zip(urls) {
            log.url = Some(url.clone());
        }
        Ok(())
    }

    /// Returns the base URL for a log ID.
    #[inline]
    #[must_use]
    pub fn url_for(&self, log_id: &[u8; 32]) -> Option<&str> {
        self.logs
            .iter()
            .find(|log| &log.log_id == log_id)
            .and_then(CtLog::url)
    }

    /// Returns the number of log keys.
    #[inline]
    #[must_use]
    pub fn len(&self) -> usize {
        self.logs.len()
    }

    /// Returns `true` when no log keys are loaded.
    #[inline]
    #[must_use]
    pub fn is_empty(&self) -> bool {
        self.logs.is_empty()
    }

    /// Verifies embedded SCTs against the configured log keys.
    ///
    /// Returns `(verified, total)` when the leaf has SCTs.
    #[inline]
    #[must_use]
    pub fn verify_scts(&self, leaf: &CertificateSummary) -> Option<(usize, usize)> {
        self.verify_scts_with_issuer(leaf, None)
    }

    /// Verifies embedded SCTs, accepting the issuer certificate for
    /// precertificate entries.
    #[inline]
    #[must_use]
    pub fn verify_scts_with_issuer(
        &self,
        leaf: &CertificateSummary,
        issuer: Option<&CertificateSummary>,
    ) -> Option<(usize, usize)> {
        self.verify_sct_entries_with_issuer(leaf, issuer, leaf.scts())
    }

    /// Verifies SCT entries supplied outside the certificate (for example from
    /// a TLS certificate-entry extension or an OCSP response).
    #[inline]
    #[must_use]
    pub fn verify_sct_entries_with_issuer(
        &self,
        leaf: &CertificateSummary,
        issuer: Option<&CertificateSummary>,
        scts: &[SctSummary],
    ) -> Option<(usize, usize)> {
        if scts.is_empty() {
            return None;
        }
        let mut verified = 0_usize;
        for sct in scts {
            if self.verify_one(leaf.der(), issuer.map(CertificateSummary::der), sct) == Some(true) {
                verified = verified.saturating_add(1);
            }
        }
        Some((verified, scts.len()))
    }

    fn verify_one(
        &self,
        certificate_der: &[u8],
        issuer_der: Option<&[u8]>,
        sct: &SctSummary,
    ) -> Option<bool> {
        if sct.version() != 0 {
            return Some(false);
        }
        let log = self.logs.iter().find(|log| &log.log_id == sct.log_id())?;
        let spki = SubjectPublicKeyInfo::from_der(&log.spki).ok()?;
        if verify_sct_signature(sct, &spki, &sct_signed_data(sct, certificate_der)?) == Some(true) {
            return Some(true);
        }
        let Some(issuer_der) = issuer_der else {
            return Some(false);
        };
        let tbs = precert_tbs(certificate_der)?;
        let issuer = Certificate::parse(issuer_der).ok()?;
        let issuer_spki = issuer.tbs().subject_public_key_info().der();
        let signed = sct_signed_precert(sct, &tbs, issuer_spki)?;
        verify_sct_signature(sct, &spki, &signed)
    }

    /// Fetches and verifies one SCT inclusion proof.
    ///
    /// The first SCT whose log has a configured URL is used. Returns `None`
    /// when no configured log covers the leaf SCTs.
    #[inline]
    #[allow(clippy::too_many_arguments)] // Mirrors the probe/fetch context.
    #[must_use]
    pub fn verify_inclusion(
        &self,
        leaf: &CertificateSummary,
        issuer: Option<&CertificateSummary>,
        trust_store: Option<&TrustStore>,
        proxy: Option<&ProxyConfig>,
        allow_private: bool,
        deadline: Deadline,
    ) -> Option<CtInclusionSummary> {
        let mut fallback = None;
        for sct in leaf.scts() {
            let Some(log) = self.logs.iter().find(|log| &log.log_id == sct.log_id()) else {
                continue;
            };
            let Some(base) = log.url() else {
                continue;
            };
            let Some(hash) = inclusion_leaf_hash(log, leaf, issuer, sct) else {
                fallback = Some(CtInclusionSummary {
                    verified: false,
                    leaf_index: None,
                    tree_size: None,
                    detail: "SCT signature did not verify against the log key".to_owned(),
                });
                continue;
            };
            match fetch_inclusion(
                base,
                &hash,
                log,
                trust_store,
                proxy,
                allow_private,
                deadline,
            ) {
                Ok(summary) => return Some(summary),
                Err(detail) => {
                    fallback = Some(CtInclusionSummary {
                        verified: false,
                        leaf_index: None,
                        tree_size: None,
                        detail,
                    });
                }
            }
        }
        fallback
    }
}

fn inclusion_leaf_hash(
    log: &CtLog,
    leaf: &CertificateSummary,
    issuer: Option<&CertificateSummary>,
    sct: &SctSummary,
) -> Option<[u8; 32]> {
    let spki = SubjectPublicKeyInfo::from_der(&log.spki).ok()?;
    if let Some(issuer) = issuer {
        if let (Some(tbs), Ok(issuer_certificate)) =
            (precert_tbs(leaf.der()), Certificate::parse(issuer.der()))
        {
            let issuer_spki = issuer_certificate.tbs().subject_public_key_info().der();
            if let Some(signed) = sct_signed_precert(sct, &tbs, issuer_spki) {
                if verify_sct_signature(sct, &spki, &signed) == Some(true) {
                    let mut leaf = Vec::new();
                    leaf.extend_from_slice(&[0, 0]);
                    leaf.extend_from_slice(&sct.timestamp().to_be_bytes());
                    leaf.extend_from_slice(&[0, 1]);
                    leaf.extend_from_slice(&sha256(issuer_spki));
                    leaf.extend_from_slice(&u24(tbs.len())?);
                    leaf.extend_from_slice(&tbs);
                    leaf.extend_from_slice(
                        &u16::try_from(sct.extensions().len()).ok()?.to_be_bytes(),
                    );
                    leaf.extend_from_slice(sct.extensions());
                    let mut input = Vec::with_capacity(1_usize.saturating_add(leaf.len()));
                    input.push(0);
                    input.extend_from_slice(&leaf);
                    return Some(sha256(&input));
                }
            }
        }
    }
    let signed = sct_signed_data(sct, leaf.der())?;
    if verify_sct_signature(sct, &spki, &signed) != Some(true) {
        return None;
    }
    let mut entry = Vec::new();
    entry.extend_from_slice(&[0, 0]);
    entry.extend_from_slice(&sct.timestamp().to_be_bytes());
    entry.extend_from_slice(&[0, 0]);
    entry.extend_from_slice(&u24(leaf.der().len())?);
    entry.extend_from_slice(leaf.der());
    entry.extend_from_slice(&u16::try_from(sct.extensions().len()).ok()?.to_be_bytes());
    entry.extend_from_slice(sct.extensions());
    let mut input = Vec::with_capacity(1_usize.saturating_add(entry.len()));
    input.push(0);
    input.extend_from_slice(&entry);
    Some(sha256(&input))
}

#[allow(clippy::too_many_arguments)] // Mirrors the fetch context.
fn fetch_inclusion(
    base: &str,
    leaf_hash: &[u8; 32],
    log: &CtLog,
    trust_store: Option<&TrustStore>,
    proxy: Option<&ProxyConfig>,
    allow_private: bool,
    deadline: Deadline,
) -> Result<CtInclusionSummary, String> {
    let base = base.trim_end_matches('/');
    let sth_uri =
        HttpUri::parse(&format!("{base}/ct/v1/get-sth")).map_err(|_| "invalid CT STH URL")?;
    let body = http::fetch_with_accept(
        &sth_uri,
        "application/json",
        trust_store,
        proxy,
        allow_private,
        deadline,
    )
    .map_err(|error| format!("CT STH fetch failed: {error}"))?;
    if body.len() > MAX_CT_RESPONSE {
        return Err("CT STH response exceeds the size cap".to_owned());
    }
    let sth = parse_sth(&body)?;
    if !verify_sth(&sth, log) {
        return Err("CT STH signature failed".to_owned());
    }
    let hash_base64 = base64_string(leaf_hash).ok_or("CT leaf hash encoding failed")?;
    let encoded = percent_encode(hash_base64.as_bytes());
    let proof_uri = HttpUri::parse(&format!(
        "{base}/ct/v1/get-proof-by-hash?hash={encoded}&tree_size={}",
        sth.tree_size
    ))
    .map_err(|_| "invalid CT proof URL")?;
    let body = http::fetch_with_accept(
        &proof_uri,
        "application/json",
        trust_store,
        proxy,
        allow_private,
        deadline,
    )
    .map_err(|error| format!("CT inclusion proof fetch failed: {error}"))?;
    if body.len() > MAX_CT_RESPONSE {
        return Err("CT inclusion proof response exceeds the size cap".to_owned());
    }
    let proof = parse_proof(&body)?;
    if proof.leaf_index >= sth.tree_size {
        return Err("CT leaf index is outside the signed tree".to_owned());
    }
    let root = merkle_root(leaf_hash, proof.leaf_index, sth.tree_size, &proof.path)
        .ok_or("CT Merkle path is invalid")?;
    if root != sth.root {
        return Err("CT inclusion root mismatch".to_owned());
    }
    Ok(CtInclusionSummary {
        verified: true,
        leaf_index: Some(proof.leaf_index),
        tree_size: Some(sth.tree_size),
        detail: "CT inclusion proof verified".to_owned(),
    })
}

struct Sth {
    tree_size: u64,
    timestamp: u64,
    root: [u8; 32],
    signature: Vec<u8>,
}

struct InclusionProof {
    leaf_index: u64,
    path: Vec<[u8; 32]>,
}

fn parse_sth(data: &[u8]) -> Result<Sth, String> {
    let json = parse_json(data).ok_or("invalid CT STH JSON")?;
    let tree_size = json_number(field(&json, "tree_size")).ok_or("missing CT tree_size")?;
    let timestamp = json_number(field(&json, "timestamp")).ok_or("missing CT timestamp")?;
    let root = json_base64(field(&json, "sha256_root_hash")).ok_or("invalid CT root hash")?;
    let root: [u8; 32] = root.try_into().map_err(|_| "invalid CT root hash length")?;
    let signature =
        json_base64(field(&json, "tree_head_signature")).ok_or("invalid CT STH signature")?;
    Ok(Sth {
        tree_size,
        timestamp,
        root,
        signature,
    })
}

fn parse_proof(data: &[u8]) -> Result<InclusionProof, String> {
    let json = parse_json(data).ok_or("invalid CT proof JSON")?;
    let leaf_index = json_number(field(&json, "leaf_index")).ok_or("missing CT leaf_index")?;
    let Some(Json::Array(entries)) = field(&json, "audit_path") else {
        return Err("missing CT audit_path".to_owned());
    };
    if entries.len() > MAX_AUDIT_PATH {
        return Err("CT audit_path exceeds the size cap".to_owned());
    }
    let mut path = Vec::with_capacity(entries.len());
    for entry in entries {
        let hash = json_base64(Some(entry)).ok_or("invalid CT audit path hash")?;
        let hash: [u8; 32] = hash
            .try_into()
            .map_err(|_| "invalid CT audit path hash length")?;
        path.push(hash);
    }
    Ok(InclusionProof { leaf_index, path })
}

fn verify_sth(sth: &Sth, log: &CtLog) -> bool {
    let Ok(spki) = SubjectPublicKeyInfo::from_der(&log.spki) else {
        return false;
    };
    let Some((scheme, signature)) = digitally_signed(&sth.signature) else {
        return false;
    };
    let mut input = Vec::with_capacity(50);
    input.extend_from_slice(&[0, 1]);
    input.extend_from_slice(&sth.timestamp.to_be_bytes());
    input.extend_from_slice(&sth.tree_size.to_be_bytes());
    input.extend_from_slice(&sth.root);
    verify_tls13_signature(scheme, &input, signature, &spki) == Some(true)
}

fn digitally_signed(data: &[u8]) -> Option<(u16, &[u8])> {
    let hash = *data.first()?;
    let signature_type = *data.get(1)?;
    let length = usize::from(u16::from_be_bytes(data.get(2..4)?.try_into().ok()?));
    let end = 4_usize.checked_add(length)?;
    let signature = data.get(4..end)?;
    if data.len() != end {
        return None;
    }
    let scheme = match (hash, signature_type) {
        (4, 1) => 0x0401,
        (5, 1) => 0x0501,
        (6, 1) => 0x0601,
        (4, 3) => 0x0403,
        (5, 3) => 0x0503,
        (6, 3) => 0x0603,
        _ => return None,
    };
    Some((scheme, signature))
}

fn merkle_root(leaf: &[u8; 32], mut index: u64, size: u64, path: &[[u8; 32]]) -> Option<[u8; 32]> {
    if size == 0 || index >= size || path.len() > MAX_AUDIT_PATH {
        return None;
    }
    let mut hash = *leaf;
    let mut last = size.saturating_sub(1);
    for sibling in path {
        let mut input = Vec::with_capacity(65);
        input.push(1);
        if index & 1 == 1 || index == last {
            input.extend_from_slice(sibling);
            input.extend_from_slice(&hash);
        } else {
            input.extend_from_slice(&hash);
            input.extend_from_slice(sibling);
        }
        hash = sha256(&input);
        index >>= 1;
        last >>= 1;
    }
    Some(hash)
}

fn u24(value: usize) -> Option<[u8; 3]> {
    if value > 0x00ff_ffff {
        return None;
    }
    Some([
        u8::try_from(value >> 16).ok()?,
        u8::try_from((value >> 8) & 0xff).ok()?,
        u8::try_from(value & 0xff).ok()?,
    ])
}

fn base64_string(input: &[u8]) -> Option<String> {
    let mut output = [0_u8; 64];
    let length = base64::encode_into(input, &mut output).ok()?;
    String::from_utf8(output.get(..length)?.to_vec()).ok()
}

fn percent_encode(input: &[u8]) -> String {
    const HEX: &[u8; 16] = b"0123456789ABCDEF";
    let mut output = String::new();
    for byte in input {
        if byte.is_ascii_alphanumeric() || matches!(byte, b'-' | b'_' | b'.' | b'~') {
            output.push(char::from(*byte));
        } else {
            output.push('%');
            let high = *byte >> 4;
            let low = *byte & 0x0f;
            if let Some(symbol) = HEX.get(usize::from(high)) {
                output.push(char::from(*symbol));
            }
            if let Some(symbol) = HEX.get(usize::from(low)) {
                output.push(char::from(*symbol));
            }
        }
    }
    output
}

fn json_string(value: Option<&Json>) -> Option<&str> {
    match value? {
        Json::String(value) => Some(value),
        _ => None,
    }
}

fn json_number(value: Option<&Json>) -> Option<u64> {
    match value? {
        Json::Number(number) => Some(*number),
        _ => None,
    }
}

fn json_base64(value: Option<&Json>) -> Option<Vec<u8>> {
    let Json::String(encoded) = value? else {
        return None;
    };
    let capacity = encoded
        .len()
        .saturating_mul(3)
        .checked_div(4)
        .and_then(|length| length.checked_add(3))?;
    let mut output = vec![0_u8; capacity];
    let length = base64::decode_into(encoded.as_bytes(), &mut output).ok()?;
    output.truncate(length);
    Some(output)
}

fn field<'a>(value: &'a Json, name: &str) -> Option<&'a Json> {
    let Json::Object(entries) = value else {
        return None;
    };
    entries
        .iter()
        .find(|(key, _)| key == name)
        .map(|(_, value)| value)
}

#[derive(Debug)]
enum Json {
    Number(u64),
    String(String),
    Array(Vec<Self>),
    Object(Vec<(String, Self)>),
}

fn parse_json(data: &[u8]) -> Option<Json> {
    let mut parser = JsonParser { data, position: 0 };
    let value = parser.value(0)?;
    parser.skip_whitespace();
    if parser.position != data.len() {
        return None;
    }
    Some(value)
}

struct JsonParser<'a> {
    data: &'a [u8],
    position: usize,
}

impl JsonParser<'_> {
    fn skip_whitespace(&mut self) {
        while self
            .data
            .get(self.position)
            .is_some_and(u8::is_ascii_whitespace)
        {
            self.position = self.position.saturating_add(1);
        }
    }

    fn value(&mut self, depth: usize) -> Option<Json> {
        if depth > 8 {
            return None;
        }
        self.skip_whitespace();
        match self.data.get(self.position).copied()? {
            b'{' => self.object(depth.saturating_add(1)),
            b'[' => self.array(depth.saturating_add(1)),
            b'"' => self.string().map(Json::String),
            b'0'..=b'9' => self.number().map(Json::Number),
            _ => None,
        }
    }

    fn object(&mut self, depth: usize) -> Option<Json> {
        self.expect(b'{')?;
        let mut entries = Vec::new();
        self.skip_whitespace();
        if self.data.get(self.position).copied() == Some(b'}') {
            self.position = self.position.saturating_add(1);
            return Some(Json::Object(entries));
        }
        loop {
            if entries.len() >= 32 {
                return None;
            }
            self.skip_whitespace();
            let key = self.string()?;
            self.skip_whitespace();
            self.expect(b':')?;
            let value = self.value(depth)?;
            entries.push((key, value));
            self.skip_whitespace();
            match self.data.get(self.position).copied()? {
                b',' => self.position = self.position.saturating_add(1),
                b'}' => {
                    self.position = self.position.saturating_add(1);
                    return Some(Json::Object(entries));
                }
                _ => return None,
            }
        }
    }

    fn array(&mut self, depth: usize) -> Option<Json> {
        self.expect(b'[')?;
        let mut entries = Vec::new();
        self.skip_whitespace();
        if self.data.get(self.position).copied() == Some(b']') {
            self.position = self.position.saturating_add(1);
            return Some(Json::Array(entries));
        }
        loop {
            if entries.len() >= 64 {
                return None;
            }
            entries.push(self.value(depth)?);
            self.skip_whitespace();
            match self.data.get(self.position).copied()? {
                b',' => self.position = self.position.saturating_add(1),
                b']' => {
                    self.position = self.position.saturating_add(1);
                    return Some(Json::Array(entries));
                }
                _ => return None,
            }
        }
    }

    fn string(&mut self) -> Option<String> {
        self.expect(b'"')?;
        let mut output = String::new();
        let mut count = 0_usize;
        loop {
            let byte = *self.data.get(self.position)?;
            self.position = self.position.saturating_add(1);
            match byte {
                b'"' => return Some(output),
                b'\\' => {
                    let escaped = *self.data.get(self.position)?;
                    self.position = self.position.saturating_add(1);
                    match escaped {
                        b'"' => output.push('"'),
                        b'\\' => output.push('\\'),
                        b'/' => output.push('/'),
                        b'b' => output.push('\u{8}'),
                        b'f' => output.push('\u{c}'),
                        b'n' => output.push('\n'),
                        b'r' => output.push('\r'),
                        b't' => output.push('\t'),
                        b'u' => {
                            let mut value = 0_u32;
                            for _ in 0..4 {
                                let digit = *self.data.get(self.position)?;
                                self.position = self.position.saturating_add(1);
                                let nibble = match digit {
                                    b'0'..=b'9' => u32::from(digit.saturating_sub(b'0')),
                                    b'a'..=b'f' => {
                                        u32::from(digit.saturating_sub(b'a')).saturating_add(10)
                                    }
                                    b'A'..=b'F' => {
                                        u32::from(digit.saturating_sub(b'A')).saturating_add(10)
                                    }
                                    _ => return None,
                                };
                                value = value.checked_mul(16)?.checked_add(nibble)?;
                            }
                            output.push(char::from_u32(value)?);
                        }
                        _ => return None,
                    }
                }
                0x00..=0x1f | 0x80..=0xff => return None,
                _ => output.push(char::from(byte)),
            }
            count = count.checked_add(1)?;
            if count > 8_192 {
                return None;
            }
        }
    }

    fn number(&mut self) -> Option<u64> {
        let mut value = 0_u64;
        let start = self.position;
        while let Some(byte) = self.data.get(self.position).copied() {
            if !byte.is_ascii_digit() {
                break;
            }
            value = value
                .checked_mul(10)
                .and_then(|value| value.checked_add(u64::from(byte.saturating_sub(b'0'))))?;
            self.position = self.position.saturating_add(1);
        }
        if self.position == start {
            return None;
        }
        Some(value)
    }

    fn expect(&mut self, byte: u8) -> Option<()> {
        if self.data.get(self.position).copied() != Some(byte) {
            return None;
        }
        self.position = self.position.saturating_add(1);
        Some(())
    }
}

fn verify_sct_signature(
    sct: &SctSummary,
    spki: &SubjectPublicKeyInfo<'_>,
    signed_data: &[u8],
) -> Option<bool> {
    match (sct.signature_algorithm(), sct.hash_algorithm()) {
        (1, hash) => {
            let digest = match hash {
                4 => Digest::Sha256,
                5 => Digest::Sha384,
                6 => Digest::Sha512,
                _ => return None,
            };
            let key = RsaPublicKey::parse(spki.algorithm().oid(), spki.key().bytes()).ok()?;
            verify_pkcs1_v1_5(
                key.modulus(),
                key.exponent(),
                digest,
                signed_data,
                sct.signature(),
            )
            .ok()
        }
        (3, 4) if spki.algorithm().parameters()?.value() == oid::P256 => {
            let signature = sk3w3r_core::x509::keys::EcdsaSignature::parse(sct.signature()).ok()?;
            verify_p256(
                signed_data,
                signature.r(),
                signature.s(),
                spki.key().bytes(),
            )
            .ok()
        }
        (3, 5) if spki.algorithm().parameters()?.value() == oid::P384 => {
            let signature = sk3w3r_core::x509::keys::EcdsaSignature::parse(sct.signature()).ok()?;
            verify_p384(
                signed_data,
                signature.r(),
                signature.s(),
                spki.key().bytes(),
            )
            .ok()
        }
        (3, 6) if spki.algorithm().parameters()?.value() == oid::P521 => {
            let signature = sk3w3r_core::x509::keys::EcdsaSignature::parse(sct.signature()).ok()?;
            verify_p521(
                signed_data,
                signature.r(),
                signature.s(),
                spki.key().bytes(),
            )
            .ok()
        }
        (7, _) => verify_ed25519(signed_data, sct.signature(), spki.key().bytes()).ok(),
        _ => None,
    }
}

fn sct_signed_precert(sct: &SctSummary, tbs_der: &[u8], issuer_spki: &[u8]) -> Option<Vec<u8>> {
    let mut data = sct_signed_prefix(sct);
    data.extend_from_slice(&1_u16.to_be_bytes());
    data.extend_from_slice(&sha256(issuer_spki));
    let length = u32::try_from(tbs_der.len()).ok()?;
    if length > 0x00ff_ffff {
        return None;
    }
    data.extend_from_slice(length.to_be_bytes().get(1..)?);
    data.extend_from_slice(tbs_der);
    append_extensions(&mut data, sct)?;
    Some(data)
}

fn sct_signed_prefix(sct: &SctSummary) -> Vec<u8> {
    let mut data = Vec::new();
    data.push(sct.version());
    data.push(0);
    data.extend_from_slice(&sct.timestamp().to_be_bytes());
    data
}

fn append_extensions(data: &mut Vec<u8>, sct: &SctSummary) -> Option<()> {
    let length = u16::try_from(sct.extensions().len()).ok()?;
    data.extend_from_slice(&length.to_be_bytes());
    data.extend_from_slice(sct.extensions());
    Some(())
}

fn precert_tbs(certificate_der: &[u8]) -> Option<Vec<u8>> {
    let mut reader = Reader::new(certificate_der);
    let certificate = read_tlv(&mut reader).ok()?;
    if !reader.is_empty() {
        return None;
    }
    let mut content = Reader::new(certificate.value());
    let tbs = read_tlv(&mut content).ok()?;
    let mut fields = Reader::new(tbs.value());
    let mut rebuilt = Vec::new();
    while !fields.is_empty() {
        let field = read_tlv(&mut fields).ok()?;
        let tag = field.tag();
        if tag.class() == TagClass::ContextSpecific && tag.number() == 3 && tag.is_constructed() {
            rebuilt.extend_from_slice(&rebuild_extensions(field)?);
        } else {
            rebuilt.extend_from_slice(field.raw());
        }
    }
    Some(der_wrap(0x30, &rebuilt))
}

fn rebuild_extensions(wrapper: Tlv<'_>) -> Option<Vec<u8>> {
    let mut explicit = Reader::new(wrapper.value());
    let sequence = read_tlv(&mut explicit).ok()?;
    if !explicit.is_empty() || !sequence.tag().is_universal() || sequence.tag().number() != 16 {
        return None;
    }
    let mut extensions = Reader::new(sequence.value());
    let mut content = Vec::new();
    while !extensions.is_empty() {
        let extension = read_tlv(&mut extensions).ok()?;
        let mut fields = Reader::new(extension.value());
        let oid = read_tlv(&mut fields).ok()?;
        if oid.value() == oid::SIGNED_CERTIFICATE_TIMESTAMP_LIST {
            continue;
        }
        content.extend_from_slice(extension.raw());
    }
    let sequence = der_wrap(0x30, &content);
    Some(der_wrap(0xa3, &sequence))
}

fn der_wrap(tag: u8, content: &[u8]) -> Vec<u8> {
    let mut output = Vec::with_capacity(content.len().saturating_add(6));
    output.push(tag);
    let length = content.len();
    if length < 0x80 {
        output.push(u8::try_from(length).unwrap_or(0x7f));
    } else {
        let bytes = u32::try_from(length).unwrap_or(u32::MAX).to_be_bytes();
        let first = bytes.iter().position(|byte| *byte != 0).unwrap_or(3);
        if let Some(count) =
            0x80_u8.checked_add(u8::try_from(bytes.len().saturating_sub(first)).unwrap_or(0))
        {
            output.push(count);
        }
        if let Some(significant) = bytes.get(first..) {
            output.extend_from_slice(significant);
        }
    }
    output.extend_from_slice(content);
    output
}

fn sct_signed_data(sct: &SctSummary, certificate_der: &[u8]) -> Option<Vec<u8>> {
    let cert_length = u32::try_from(certificate_der.len()).ok()?;
    if cert_length > 0x00ff_ffff {
        return None;
    }
    let mut data = sct_signed_prefix(sct);
    data.extend_from_slice(&0_u16.to_be_bytes());
    data.extend_from_slice(cert_length.to_be_bytes().get(1..)?);
    data.extend_from_slice(certificate_der);
    append_extensions(&mut data, sct)?;
    Some(data)
}

fn parse_pem_keys(data: &[u8]) -> Result<Vec<Vec<u8>>, CtError> {
    let mut keys = Vec::new();
    let mut remaining = data;
    while let Some(begin) = find(remaining, BEGIN_MARKER) {
        let after_begin = begin.saturating_add(BEGIN_MARKER.len());
        let body = remaining.get(after_begin..).ok_or(CtError::InvalidPem)?;
        let end = find(body, END_MARKER).ok_or(CtError::InvalidPem)?;
        let encoded = body.get(..end).ok_or(CtError::InvalidPem)?;
        let capacity = encoded
            .len()
            .checked_mul(3)
            .and_then(|value| value.checked_div(4))
            .and_then(|value| value.checked_add(3))
            .ok_or(CtError::TooLarge)?;
        if capacity > MAX_SPKI_BYTES {
            return Err(CtError::TooLarge);
        }
        let mut der = vec![0_u8; capacity];
        let length = base64::decode_into(encoded, &mut der).map_err(CtError::Key)?;
        der.truncate(length);
        if der.is_empty() {
            return Err(CtError::TooLarge);
        }
        keys.push(der);
        if keys.len() > MAX_LOGS {
            return Err(CtError::TooLarge);
        }
        let after_end = end.saturating_add(END_MARKER.len());
        remaining = body.get(after_end..).ok_or(CtError::InvalidPem)?;
    }
    if keys.is_empty() {
        return Err(CtError::NoLogs);
    }
    Ok(keys)
}

fn find(haystack: &[u8], needle: &[u8]) -> Option<usize> {
    if needle.is_empty() || haystack.len() < needle.len() {
        return None;
    }
    haystack
        .windows(needle.len())
        .position(|window| window == needle)
}

#[cfg(test)]
mod tests {
    #![allow(
        clippy::arithmetic_side_effects,
        clippy::expect_used,
        clippy::float_arithmetic,
        clippy::panic,
        clippy::unwrap_used
    )]

    use super::CtLogStore;
    use std::path::Path;

    #[test]
    fn loads_log_keys_and_derives_ids() {
        let store = CtLogStore::load(Path::new("tests/fixtures/ctlog.pem")).expect("store");
        assert_eq!(store.len(), 1);
        assert!(!store.is_empty());
        assert_eq!(
            store.logs.first().expect("log").log_id,
            [
                0x2d, 0xe4, 0x67, 0x8d, 0x26, 0xbb, 0xc7, 0x25, 0x94, 0xc1, 0xf0, 0xfd, 0x9e, 0x5f,
                0x69, 0xb5, 0x92, 0x13, 0x03, 0x2a, 0x00, 0xb8, 0x8f, 0xfd, 0xea, 0xec, 0x10, 0xe5,
                0xe5, 0x85, 0x7d, 0x5f,
            ]
        );

        let store = CtLogStore::parse_bundle(include_bytes!("../tests/fixtures/ctlog.der"))
            .expect("der store");
        assert_eq!(store.len(), 1);
    }

    #[test]
    fn verifies_precertificate_sct_with_reconstructed_tbs() {
        use crate::probe::CertificateSummary;

        let store = CtLogStore::parse_bundle(include_bytes!("../tests/fixtures/ct_nimbus2027.der"))
            .expect("log key");
        let leaf =
            CertificateSummary::from_der(include_bytes!("../tests/fixtures/ct_google_leaf.der"))
                .expect("leaf");
        let issuer = CertificateSummary::from_der(include_bytes!(
            "../tests/fixtures/ct_google_intermediate.der"
        ))
        .expect("issuer");
        assert_eq!(store.verify_scts(&leaf), Some((0, 2)));
        assert_eq!(
            store.verify_scts_with_issuer(&leaf, Some(&issuer)),
            Some((1, 2))
        );
    }

    #[test]
    fn rejects_empty_and_malformed_bundles() {
        assert!(CtLogStore::parse_bundle(b"").is_err());
        assert!(CtLogStore::parse_bundle(b"-----BEGIN PUBLIC KEY-----").is_err());
        assert!(CtLogStore::from_spki_keys(Vec::new()).is_err());
        assert!(CtLogStore::from_spki_keys(vec![vec![0_u8; 4]]).is_err());
    }
}

#[cfg(test)]
mod inclusion_tests {
    #![allow(
        clippy::arithmetic_side_effects,
        clippy::expect_used,
        clippy::float_arithmetic,
        clippy::indexing_slicing,
        clippy::panic,
        clippy::unwrap_used
    )]

    use super::{CtLogStore, Json, merkle_root, parse_json, parse_proof, parse_sth};
    use crate::probe::CertificateSummary;
    use sk3w3r_core::crypto::sha256::sha256;
    use sk3w3r_core::encoding::base64;

    fn node(left: &[u8; 32], right: &[u8; 32]) -> [u8; 32] {
        let mut input = vec![1];
        input.extend_from_slice(left);
        input.extend_from_slice(right);
        sha256(&input)
    }

    #[test]
    fn verifies_merkle_paths() {
        let leaves = [[1_u8; 32], [2_u8; 32], [3_u8; 32], [4_u8; 32]];
        let left = node(&leaves[0], &leaves[1]);
        let right = node(&leaves[2], &leaves[3]);
        let root = node(&left, &right);
        assert_eq!(
            merkle_root(&leaves[1], 1, 4, &[leaves[0], right]),
            Some(root)
        );
        assert_eq!(
            merkle_root(&leaves[2], 2, 4, &[leaves[3], left]),
            Some(root)
        );
        assert_eq!(merkle_root(&leaves[0], 0, 1, &[]), Some(leaves[0]));
        assert!(merkle_root(&leaves[0], 4, 4, &[]).is_none());
    }

    #[test]
    fn parses_ct_json() {
        let sth = br#"{"tree_size":42,"timestamp":1234567890123,"sha256_root_hash":"AAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAA=","tree_head_signature":"AQID"}"#;
        let json = parse_json(sth).expect("json");
        let Json::Object(entries) = &json else {
            panic!("object");
        };
        assert_eq!(entries.len(), 4);
        let parsed = parse_sth(sth).expect("sth");
        assert_eq!(parsed.tree_size, 42);
        assert_eq!(parsed.timestamp, 1_234_567_890_123);
        assert_eq!(parsed.signature, [1, 2, 3]);

        let proof = br#"{"leaf_index":3,"audit_path":["AAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAA=","AAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAA="]}"#;
        assert_eq!(parse_proof(proof).expect("proof").leaf_index, 3);
        assert!(parse_json(br#"{"a":1,}"#).is_none());
    }

    #[test]
    fn parses_ct_log_list_json() {
        let key = include_bytes!("../tests/fixtures/ct_nimbus2027.der");
        let mut encoded = [0_u8; 512];
        let length = base64::encode_into(key, &mut encoded).expect("base64");
        let encoded = std::str::from_utf8(&encoded[..length]).expect("utf8");
        let json = format!(
            r#"{{"operators":[{{"logs":[{{"key":"{encoded}","url":"https://ct.example/log/"}}]}}]}}"#
        );
        let store = CtLogStore::parse_log_list(json.as_bytes()).expect("log list");
        assert_eq!(store.len(), 1);
        let log = store.logs.first().expect("log");
        assert_eq!(store.url_for(log.log_id()), Some("https://ct.example/log/"));
        assert!(CtLogStore::parse_log_list(b"{}").is_err());
    }

    #[test]
    #[ignore = "live CT log network test"]
    fn verifies_live_nimbus_inclusion() {
        let leaf =
            CertificateSummary::from_der(include_bytes!("../tests/fixtures/ct_google_leaf.der"))
                .expect("leaf");
        let issuer = CertificateSummary::from_der(include_bytes!(
            "../tests/fixtures/ct_google_intermediate.der"
        ))
        .expect("issuer");
        let mut store =
            CtLogStore::parse_bundle(include_bytes!("../tests/fixtures/ct_nimbus2027.der"))
                .expect("log");
        store
            .set_urls(&["https://ct.cloudflare.com/logs/nimbus2027/".to_owned()])
            .expect("urls");
        let trust = crate::pki::TrustStore::load_first_existing(&[
            std::path::PathBuf::from("/etc/pki/ca-trust/extracted/pem/tls-ca-bundle.pem"),
            std::path::PathBuf::from("/etc/ssl/certs/ca-certificates.crt"),
        ])
        .expect("trust load")
        .expect("trust bundle");
        let deadline = crate::net::stream::Deadline::after(std::time::Duration::from_secs(20))
            .expect("deadline");
        let result = store
            .verify_inclusion(&leaf, Some(&issuer), Some(&trust), None, false, deadline)
            .expect("inclusion result");
        assert!(result.verified(), "{}", result.detail());
    }

    #[test]
    fn computes_inclusion_hash_for_fixture_sct() {
        let leaf =
            CertificateSummary::from_der(include_bytes!("../tests/fixtures/ct_google_leaf.der"))
                .expect("leaf");
        let issuer = CertificateSummary::from_der(include_bytes!(
            "../tests/fixtures/ct_google_intermediate.der"
        ))
        .expect("issuer");
        let store = CtLogStore::parse_bundle(include_bytes!("../tests/fixtures/ct_nimbus2027.der"))
            .expect("log");
        let log = store.logs.first().expect("log");
        let hash = leaf
            .scts()
            .iter()
            .find_map(|sct| super::inclusion_leaf_hash(log, &leaf, Some(&issuer), sct));
        assert!(hash.is_some());
    }
}
