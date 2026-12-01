//! Bounded DNSSEC DNSKEY/DS zone-file import.
//!
//! This mode inventories public DNSSEC records. It does not validate RRSIGs or
//! build a trust chain; use `--dnssec` for live chain validation.

use sk3w3r_core::encoding::base64;
use sk3w3r_core::encoding::decode_hex_into;

use crate::risk::Severity;

/// Maximum DNSSEC key file size accepted by the CLI.
pub const MAX_DNSSEC_KEY_FILE_BYTES: usize = 16 * 1024 * 1024;
/// Maximum DNSKEY/DS records accepted from one file.
pub const MAX_DNSSEC_KEY_RECORDS: usize = 4_096;
/// Maximum decoded DNSKEY bytes accepted.
pub const MAX_DNSSEC_KEY_BYTES: usize = 1024 * 1024;
/// Maximum decoded DS digest bytes accepted.
pub const MAX_DNSSEC_DIGEST_BYTES: usize = 1024;

/// DNSSEC key import failure.
#[derive(Debug)]
#[non_exhaustive]
pub enum DnssecKeyError {
    /// The zone-file text or record framing is invalid.
    Invalid,
    /// A size, record, or decoding cap was exceeded.
    LimitExceeded(&'static str),
}

impl std::fmt::Display for DnssecKeyError {
    #[inline]
    fn fmt(&self, formatter: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        match self {
            Self::Invalid => formatter.write_str("invalid DNSSEC key file"),
            Self::LimitExceeded(what) => write!(formatter, "{what} limit exceeded"),
        }
    }
}

impl std::error::Error for DnssecKeyError {}

/// One DNSSEC finding.
#[derive(Debug, Clone, PartialEq, Eq)]
#[non_exhaustive]
pub struct DnssecKeyFinding {
    code: &'static str,
    title: &'static str,
    severity: Severity,
    detail: String,
}

impl DnssecKeyFinding {
    /// Returns the stable code.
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

    /// Returns the detail.
    #[inline]
    #[must_use]
    pub fn detail(&self) -> &str {
        &self.detail
    }
}

/// One DNSKEY record.
#[derive(Debug)]
#[non_exhaustive]
pub struct DnskeyRecord {
    owner: String,
    flags: u16,
    protocol: u8,
    algorithm: u8,
    algorithm_name: &'static str,
    key_tag: u16,
    key_len: usize,
    key_bits: Option<usize>,
    findings: Vec<DnssecKeyFinding>,
}

impl DnskeyRecord {
    /// Returns the owner name.
    #[inline]
    #[must_use]
    pub fn owner(&self) -> &str {
        &self.owner
    }

    /// Returns the DNSKEY flags.
    #[inline]
    #[must_use]
    pub const fn flags(&self) -> u16 {
        self.flags
    }

    /// Returns the DNSKEY protocol.
    #[inline]
    #[must_use]
    pub const fn protocol(&self) -> u8 {
        self.protocol
    }

    /// Returns the DNSSEC algorithm number.
    #[inline]
    #[must_use]
    pub const fn algorithm(&self) -> u8 {
        self.algorithm
    }

    /// Returns the algorithm name.
    #[inline]
    #[must_use]
    pub const fn algorithm_name(&self) -> &'static str {
        self.algorithm_name
    }

    /// Returns the computed RFC 4034 key tag.
    #[inline]
    #[must_use]
    pub const fn key_tag(&self) -> u16 {
        self.key_tag
    }

    /// Returns the public-key length.
    #[inline]
    #[must_use]
    pub const fn key_len(&self) -> usize {
        self.key_len
    }

    /// Returns the inferred key size in bits.
    #[inline]
    #[must_use]
    pub const fn key_bits(&self) -> Option<usize> {
        self.key_bits
    }

    /// Returns record findings.
    #[inline]
    #[must_use]
    pub fn findings(&self) -> &[DnssecKeyFinding] {
        &self.findings
    }
}

/// One DS record.
#[derive(Debug)]
#[non_exhaustive]
pub struct DsKeyRecord {
    owner: String,
    key_tag: u16,
    algorithm: u8,
    algorithm_name: &'static str,
    digest_type: u8,
    digest_type_name: &'static str,
    digest_len: usize,
    findings: Vec<DnssecKeyFinding>,
}

impl DsKeyRecord {
    /// Returns the owner name.
    #[inline]
    #[must_use]
    pub fn owner(&self) -> &str {
        &self.owner
    }

    /// Returns the referenced DNSKEY tag.
    #[inline]
    #[must_use]
    pub const fn key_tag(&self) -> u16 {
        self.key_tag
    }

    /// Returns the DNSSEC algorithm number.
    #[inline]
    #[must_use]
    pub const fn algorithm(&self) -> u8 {
        self.algorithm
    }

    /// Returns the algorithm name.
    #[inline]
    #[must_use]
    pub const fn algorithm_name(&self) -> &'static str {
        self.algorithm_name
    }

    /// Returns the DS digest type.
    #[inline]
    #[must_use]
    pub const fn digest_type(&self) -> u8 {
        self.digest_type
    }

    /// Returns the DS digest type name.
    #[inline]
    #[must_use]
    pub const fn digest_type_name(&self) -> &'static str {
        self.digest_type_name
    }

    /// Returns the digest length.
    #[inline]
    #[must_use]
    pub const fn digest_len(&self) -> usize {
        self.digest_len
    }

    /// Returns record findings.
    #[inline]
    #[must_use]
    pub fn findings(&self) -> &[DnssecKeyFinding] {
        &self.findings
    }
}

/// Parsed DNSSEC key file.
#[derive(Debug)]
#[non_exhaustive]
pub struct DnssecKeyAudit {
    dnskeys: Vec<DnskeyRecord>,
    ds: Vec<DsKeyRecord>,
    warnings: Vec<String>,
}

impl DnssecKeyAudit {
    /// Returns DNSKEY records.
    #[inline]
    #[must_use]
    pub fn dnskeys(&self) -> &[DnskeyRecord] {
        &self.dnskeys
    }

    /// Returns DS records.
    #[inline]
    #[must_use]
    pub fn ds(&self) -> &[DsKeyRecord] {
        &self.ds
    }

    /// Returns non-fatal warnings.
    #[inline]
    #[must_use]
    pub fn warnings(&self) -> &[String] {
        &self.warnings
    }
}

/// Parses DNSKEY and DS records from a BIND-style zone file.
///
/// Comments start with `;`, TTL/class fields are ignored, and records may span
/// parenthesized lines. Records with other types are ignored with a warning.
///
/// # Errors
///
/// Returns [`DnssecKeyError`] for invalid UTF-8/framing, malformed recognized
/// records, no recognized records, or a cap violation.
#[inline]
#[must_use = "the result must be handled"]
pub fn audit_dnssec_key_file(data: &[u8]) -> Result<DnssecKeyAudit, DnssecKeyError> {
    if data.len() > MAX_DNSSEC_KEY_FILE_BYTES {
        return Err(DnssecKeyError::LimitExceeded("DNSSEC key file"));
    }
    let text = std::str::from_utf8(data).map_err(|_error| DnssecKeyError::Invalid)?;
    let mut audit = DnssecKeyAudit {
        dnskeys: Vec::new(),
        ds: Vec::new(),
        warnings: Vec::new(),
    };
    let mut logical = String::new();
    let mut depth = 0_usize;
    for (index, raw) in text.lines().enumerate() {
        let line = raw.split(';').next().unwrap_or("").trim();
        if line.is_empty() {
            continue;
        }
        if depth == 0 {
            logical.clear();
        }
        logical.push_str(line);
        logical.push(' ');
        depth = depth
            .saturating_add(line.matches('(').count())
            .saturating_sub(line.matches(')').count());
        if depth == 0 {
            parse_record(&logical, index.saturating_add(1), &mut audit)?;
        }
    }
    if depth != 0 {
        return Err(DnssecKeyError::Invalid);
    }
    if audit.dnskeys.is_empty() && audit.ds.is_empty() {
        return Err(DnssecKeyError::Invalid);
    }
    Ok(audit)
}

fn parse_record(
    line: &str,
    line_number: usize,
    audit: &mut DnssecKeyAudit,
) -> Result<(), DnssecKeyError> {
    let cleaned = line.replace(['(', ')'], " ");
    let tokens: Vec<&str> = cleaned.split_whitespace().collect();
    let Some(keyword) = tokens
        .iter()
        .position(|token| token.eq_ignore_ascii_case("DNSKEY") || token.eq_ignore_ascii_case("DS"))
    else {
        push_warning(
            audit,
            format!("line {line_number}: non-DNSSEC record ignored"),
        );
        return Ok(());
    };
    if keyword == 0 {
        return Err(DnssecKeyError::Invalid);
    }
    let owner = tokens.first().copied().ok_or(DnssecKeyError::Invalid)?;
    let fields = tokens.get(keyword.saturating_add(1)..).unwrap_or_default();
    if fields.is_empty() {
        return Err(DnssecKeyError::Invalid);
    }
    if tokens
        .get(keyword)
        .is_some_and(|token| token.eq_ignore_ascii_case("DNSKEY"))
    {
        if audit.dnskeys.len() >= MAX_DNSSEC_KEY_RECORDS {
            return Err(DnssecKeyError::LimitExceeded("DNSKEY record"));
        }
        let dnskeys = parse_dnskey(owner, fields)?;
        audit.dnskeys.push(dnskeys);
    } else {
        if audit.ds.len() >= MAX_DNSSEC_KEY_RECORDS {
            return Err(DnssecKeyError::LimitExceeded("DS record"));
        }
        let ds = parse_ds(owner, fields)?;
        audit.ds.push(ds);
    }
    Ok(())
}

fn parse_dnskey(owner: &str, fields: &[&str]) -> Result<DnskeyRecord, DnssecKeyError> {
    let flags = parse_u16(fields.first().copied())?;
    let protocol = parse_u8(fields.get(1).copied())?;
    let algorithm = parse_u8(fields.get(2).copied())?;
    let encoded: String = fields.get(3..).unwrap_or_default().join("");
    let key = decode_base64(&encoded)?;
    let mut rdata = Vec::with_capacity(key.len().saturating_add(4));
    rdata.extend_from_slice(&flags.to_be_bytes());
    rdata.push(protocol);
    rdata.push(algorithm);
    rdata.extend_from_slice(&key);
    let key_tag = key_tag(&rdata);
    let key_bits = key_bits(algorithm, &key);
    let mut findings = Vec::new();
    if protocol != 3 {
        findings.push(finding(
            "dnssec_invalid_protocol",
            "Invalid DNSKEY protocol",
            Severity::Medium,
            format!("DNSKEY protocol is {protocol}; RFC 4034 requires 3"),
        ));
    }
    if flags & 0x0100 == 0 {
        findings.push(finding(
            "dnssec_not_zone_key",
            "DNSKEY is not a zone key",
            Severity::Medium,
            "the ZONE flag is not set",
        ));
    }
    if flags & 0x0080 != 0 {
        findings.push(finding(
            "dnssec_revoked_key",
            "DNSKEY is revoked",
            Severity::High,
            "the REVOKE flag is set",
        ));
    }
    if is_weak_algorithm(algorithm) {
        findings.push(finding(
            "dnssec_weak_algorithm",
            "Weak DNSSEC algorithm",
            Severity::High,
            format!(
                "algorithm {algorithm} ({}) is weak",
                algorithm_name(algorithm)
            ),
        ));
    } else if algorithm_name(algorithm) == "unknown" {
        findings.push(finding(
            "dnssec_unknown_algorithm",
            "Unknown DNSSEC algorithm",
            Severity::Medium,
            format!("algorithm {algorithm} is not recognized"),
        ));
    }
    Ok(DnskeyRecord {
        owner: owner.to_owned(),
        flags,
        protocol,
        algorithm,
        algorithm_name: algorithm_name(algorithm),
        key_tag,
        key_len: key.len(),
        key_bits,
        findings,
    })
}

fn parse_ds(owner: &str, fields: &[&str]) -> Result<DsKeyRecord, DnssecKeyError> {
    let key_tag = parse_u16(fields.first().copied())?;
    let algorithm = parse_u8(fields.get(1).copied())?;
    let digest_type = parse_u8(fields.get(2).copied())?;
    let encoded: String = fields.get(3..).unwrap_or_default().join("");
    let digest = decode_hex(&encoded)?;
    let mut findings = Vec::new();
    if is_weak_algorithm(algorithm) {
        findings.push(finding(
            "dnssec_weak_algorithm",
            "Weak DNSSEC algorithm",
            Severity::High,
            format!(
                "algorithm {algorithm} ({}) is weak",
                algorithm_name(algorithm)
            ),
        ));
    } else if algorithm_name(algorithm) == "unknown" {
        findings.push(finding(
            "dnssec_unknown_algorithm",
            "Unknown DNSSEC algorithm",
            Severity::Medium,
            format!("algorithm {algorithm} is not recognized"),
        ));
    }
    if matches!(digest_type, 1 | 3) {
        findings.push(finding(
            "dnssec_weak_digest",
            "Weak DS digest",
            Severity::High,
            format!("digest type {digest_type} is weak"),
        ));
    } else if digest_type_name(digest_type) == "unknown" {
        findings.push(finding(
            "dnssec_unknown_digest",
            "Unknown DS digest type",
            Severity::Medium,
            format!("digest type {digest_type} is not recognized"),
        ));
    }
    Ok(DsKeyRecord {
        owner: owner.to_owned(),
        key_tag,
        algorithm,
        algorithm_name: algorithm_name(algorithm),
        digest_type,
        digest_type_name: digest_type_name(digest_type),
        digest_len: digest.len(),
        findings,
    })
}

fn parse_u16(value: Option<&str>) -> Result<u16, DnssecKeyError> {
    value
        .ok_or(DnssecKeyError::Invalid)?
        .parse::<u16>()
        .map_err(|_error| DnssecKeyError::Invalid)
}

fn parse_u8(value: Option<&str>) -> Result<u8, DnssecKeyError> {
    value
        .ok_or(DnssecKeyError::Invalid)?
        .parse::<u8>()
        .map_err(|_error| DnssecKeyError::Invalid)
}

fn decode_base64(value: &str) -> Result<Vec<u8>, DnssecKeyError> {
    let capacity = value
        .len()
        .checked_mul(3)
        .and_then(|value| value.checked_div(4))
        .and_then(|value| value.checked_add(3))
        .ok_or(DnssecKeyError::LimitExceeded("DNSKEY"))?;
    if capacity > MAX_DNSSEC_KEY_BYTES {
        return Err(DnssecKeyError::LimitExceeded("DNSKEY"));
    }
    let mut output = vec![0_u8; capacity];
    let written = base64::decode_into(value.as_bytes(), &mut output)
        .map_err(|_error| DnssecKeyError::Invalid)?;
    output.truncate(written);
    Ok(output)
}

fn decode_hex(value: &str) -> Result<Vec<u8>, DnssecKeyError> {
    let capacity = value
        .len()
        .checked_add(1)
        .and_then(|value| value.checked_div(2))
        .ok_or(DnssecKeyError::LimitExceeded("DS digest"))?;
    if capacity > MAX_DNSSEC_DIGEST_BYTES {
        return Err(DnssecKeyError::LimitExceeded("DS digest"));
    }
    let mut output = vec![0_u8; capacity];
    let written =
        decode_hex_into(value.as_bytes(), &mut output).map_err(|_error| DnssecKeyError::Invalid)?;
    output.truncate(written);
    Ok(output)
}

fn key_tag(rdata: &[u8]) -> u16 {
    let mut accumulator = 0_u32;
    for (index, byte) in rdata.iter().enumerate() {
        accumulator = if index & 1 == 0 {
            accumulator.saturating_add(u32::from(*byte) << 8)
        } else {
            accumulator.saturating_add(u32::from(*byte))
        };
    }
    accumulator = accumulator.saturating_add((accumulator >> 16) & 0xffff);
    u16::try_from(accumulator & 0xffff).unwrap_or(0)
}

fn key_bits(algorithm: u8, key: &[u8]) -> Option<usize> {
    match algorithm {
        1 | 5 | 7 | 8 | 10 => rsa_key_bits(key),
        13 | 15 => Some(256),
        14 => Some(384),
        16 => Some(456),
        _ => None,
    }
}

fn rsa_key_bits(key: &[u8]) -> Option<usize> {
    let first = *key.first()?;
    let (exponent_len, offset) = if first == 0 {
        let length = u16::from_be_bytes([*key.get(1)?, *key.get(2)?]);
        (usize::from(length), 3_usize)
    } else {
        (usize::from(first), 1_usize)
    };
    let modulus_start = offset.checked_add(exponent_len)?;
    let modulus = key.get(modulus_start..)?;
    let first = modulus.iter().position(|byte| *byte != 0)?;
    let value = *modulus.get(first)?;
    let remaining = modulus.len().checked_sub(first)?.checked_sub(1)?;
    let leading = usize::try_from(value.leading_zeros()).ok()?;
    remaining
        .checked_mul(8)?
        .checked_add(8_usize.checked_sub(leading)?)
}

const fn algorithm_name(algorithm: u8) -> &'static str {
    match algorithm {
        1 => "RSAMD5",
        3 => "DSA",
        5 => "RSASHA1",
        6 => "DSA-NSEC3-SHA1",
        7 => "RSASHA1-NSEC3-SHA1",
        8 => "RSASHA256",
        10 => "RSASHA512",
        12 => "ECC-GOST",
        13 => "ECDSAP256SHA256",
        14 => "ECDSAP384SHA384",
        15 => "ED25519",
        16 => "ED448",
        17 => "SM2SM3",
        23 => "ECC-GOST12",
        252 => "INDIRECT",
        253 => "PRIVATEDNS",
        254 => "PRIVATEOID",
        _ => "unknown",
    }
}

const fn is_weak_algorithm(algorithm: u8) -> bool {
    matches!(algorithm, 1 | 3 | 5 | 6 | 7)
}

const fn digest_type_name(digest_type: u8) -> &'static str {
    match digest_type {
        1 => "SHA-1",
        2 => "SHA-256",
        3 => "GOST R 34.11-94",
        4 => "SHA-384",
        _ => "unknown",
    }
}

fn finding(
    code: &'static str,
    title: &'static str,
    severity: Severity,
    detail: impl Into<String>,
) -> DnssecKeyFinding {
    DnssecKeyFinding {
        code,
        title,
        severity,
        detail: detail.into(),
    }
}

fn push_warning(audit: &mut DnssecKeyAudit, warning: String) {
    if audit.warnings.len() < 64 {
        audit.warnings.push(warning);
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

    use super::{DnssecKeyError, audit_dnssec_key_file};

    fn dnskey_line() -> String {
        // Ed25519 DNSKEY flags=257 protocol=3 algorithm=15, 32-byte key.
        let key = [7_u8; 32];
        let mut encoded = vec![0_u8; 64];
        let written =
            sk3w3r_core::encoding::base64::encode_into(&key, &mut encoded).expect("base64");
        encoded.truncate(written);
        format!(
            ". 3600 IN DNSKEY 257 3 15 {}",
            String::from_utf8(encoded).expect("utf8")
        )
    }

    #[test]
    fn imports_dnskey_and_ds_records() {
        let mut text = format!("{}\n", dnskey_line());
        text.push_str(". 3600 IN DS 12345 8 2 ");
        text.push_str(&"ab".repeat(32));
        text.push('\n');
        let audit = audit_dnssec_key_file(text.as_bytes()).expect("dnssec keys");
        assert_eq!(audit.dnskeys().len(), 1);
        assert_eq!(audit.ds().len(), 1);
        let key = &audit.dnskeys()[0];
        assert_eq!(key.algorithm_name(), "ED25519");
        assert_eq!(key.key_len(), 32);
        assert_eq!(key.key_bits(), Some(256));
        assert_eq!(key.findings().len(), 0);
    }

    #[test]
    fn handles_comments_ttl_and_parenthesized_records() {
        let line = dnskey_line();
        let (prefix, key) = line.rsplit_once(' ').expect("key");
        let text = format!("; comment\n{prefix} (\n {key}\n)\n");
        let audit = audit_dnssec_key_file(text.as_bytes()).expect("dnssec keys");
        assert_eq!(audit.dnskeys().len(), 1);
    }

    #[test]
    fn rejects_empty_and_malformed_files() {
        assert!(matches!(
            audit_dnssec_key_file(b"; only comments\n"),
            Err(DnssecKeyError::Invalid)
        ));
        assert!(audit_dnssec_key_file(b". IN DNSKEY 257 3\n").is_err());
        assert!(audit_dnssec_key_file(b". IN DNSKEY 257 3 15 !!!\n").is_err());
    }
}
