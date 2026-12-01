//! Bounded Zigbee/IEEE 802.15.4 text-frame inventory.
//!
//! This adapter reads text frame summaries or hex dumps. It never opens a radio
//! or decodes Zigbee application layers.

use crate::risk::Severity;

/// Maximum Zigbee log size.
pub const MAX_ZIGBEE_FILE_BYTES: usize = 256 * 1024 * 1024;
/// Maximum lines.
pub const MAX_ZIGBEE_LINES: usize = 2_000_000;
/// Maximum retained identifiers.
pub const MAX_ZIGBEE_IDS: usize = 1_024;

/// Zigbee log failure.
#[derive(Debug)]
#[non_exhaustive]
pub enum ZigbeeError {
    /// The log is not UTF-8 or has no recognized frames.
    Invalid,
    /// A cap was exceeded.
    LimitExceeded(&'static str),
}

impl std::fmt::Display for ZigbeeError {
    #[inline]
    fn fmt(&self, formatter: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        match self {
            Self::Invalid => formatter.write_str("invalid Zigbee capture"),
            Self::LimitExceeded(what) => write!(formatter, "{what} limit exceeded"),
        }
    }
}

impl std::error::Error for ZigbeeError {}

/// One Zigbee-specific finding.
#[derive(Debug, Clone, PartialEq, Eq)]
#[non_exhaustive]
pub struct ZigbeeFinding {
    code: &'static str,
    title: &'static str,
    severity: Severity,
    detail: String,
}

impl ZigbeeFinding {
    /// Returns the stable code.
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

/// Parsed Zigbee log.
#[derive(Debug)]
#[non_exhaustive]
pub struct ZigbeeAudit {
    lines: usize,
    frames: usize,
    broadcasts: usize,
    max_payload: usize,
    pan_ids: Vec<u16>,
    short_addresses: Vec<u16>,
    extended_addresses: Vec<String>,
    findings: Vec<ZigbeeFinding>,
}

impl ZigbeeAudit {
    /// Returns line count.
    #[inline]
    #[must_use]
    pub const fn lines(&self) -> usize {
        self.lines
    }

    /// Returns frame count.
    #[inline]
    #[must_use]
    pub const fn frames(&self) -> usize {
        self.frames
    }

    /// Returns broadcast frame count.
    #[inline]
    #[must_use]
    pub const fn broadcasts(&self) -> usize {
        self.broadcasts
    }

    /// Returns maximum payload length.
    #[inline]
    #[must_use]
    pub const fn max_payload(&self) -> usize {
        self.max_payload
    }

    /// Returns unique PAN IDs.
    #[inline]
    #[must_use]
    pub fn pan_ids(&self) -> &[u16] {
        &self.pan_ids
    }

    /// Returns unique short addresses.
    #[inline]
    #[must_use]
    pub fn short_addresses(&self) -> &[u16] {
        &self.short_addresses
    }

    /// Returns unique extended addresses.
    #[inline]
    #[must_use]
    pub fn extended_addresses(&self) -> &[String] {
        &self.extended_addresses
    }

    /// Returns findings.
    #[inline]
    #[must_use]
    pub fn findings(&self) -> &[ZigbeeFinding] {
        &self.findings
    }
}

/// Parses a text Zigbee/IEEE 802.15.4 log.
///
/// # Errors
///
/// Returns [`ZigbeeError`] for non-UTF-8 input, no recognized frames, or a cap
/// violation.
#[inline]
#[must_use = "the result must be handled"]
pub fn audit_zigbee_capture(data: &[u8]) -> Result<ZigbeeAudit, ZigbeeError> {
    if data.len() > MAX_ZIGBEE_FILE_BYTES {
        return Err(ZigbeeError::LimitExceeded("Zigbee capture"));
    }
    let text = std::str::from_utf8(data).map_err(|_error| ZigbeeError::Invalid)?;
    let mut audit = ZigbeeAudit {
        lines: 0,
        frames: 0,
        broadcasts: 0,
        max_payload: 0,
        pan_ids: Vec::new(),
        short_addresses: Vec::new(),
        extended_addresses: Vec::new(),
        findings: Vec::new(),
    };
    for (index, raw) in text.lines().enumerate() {
        if index >= MAX_ZIGBEE_LINES {
            return Err(ZigbeeError::LimitExceeded("Zigbee line"));
        }
        let line = raw.trim();
        if line.is_empty() || line.starts_with('#') || line.starts_with("//") {
            continue;
        }
        audit.lines = audit.lines.saturating_add(1);
        let lower = line.to_ascii_lowercase();
        let recognized = lower.contains("zigbee")
            || lower.contains("802.15.4")
            || lower.contains("pan")
            || lower.contains("src")
            || lower.contains("dst");
        if !recognized {
            continue;
        }
        audit.frames = audit.frames.saturating_add(1);
        if let Some(pan) = value_after(line, "pan") {
            if let Some(value) = parse_hex_u16(pan) {
                push_u16(&mut audit.pan_ids, value)?;
            }
        }
        for key in ["src", "source", "dst", "dest"] {
            if let Some(value) = value_after(line, key) {
                if let Some(short) = parse_hex_u16(value) {
                    push_u16(&mut audit.short_addresses, short)?;
                    if short == 0xffff {
                        audit.broadcasts = audit.broadcasts.saturating_add(1);
                    }
                } else if let Some(extended) = parse_extended(value) {
                    push_string(&mut audit.extended_addresses, extended)?;
                }
            }
        }
        if let Some(payload) = value_after(line, "len").or_else(|| value_after(line, "payload")) {
            if let Ok(length) = payload
                .trim_matches(|character: char| !character.is_ascii_digit())
                .parse::<usize>()
            {
                audit.max_payload = audit.max_payload.max(length.min(127));
            }
        }
    }
    if audit.frames == 0 {
        return Err(ZigbeeError::Invalid);
    }
    if audit.broadcasts > 0 {
        audit.findings.push(finding(
            "zigbee_broadcast_traffic",
            "Zigbee broadcast traffic observed",
            Severity::Low,
            format!("{} broadcast frame(s) targeted 0xffff", audit.broadcasts),
        ));
    }
    Ok(audit)
}

fn value_after<'a>(line: &'a str, key: &str) -> Option<&'a str> {
    let lower = line.to_ascii_lowercase();
    let index = lower.find(key)?;
    let tail = line.get(index.saturating_add(key.len())..)?;
    let tail = tail.trim_start_matches(|character: char| {
        character == ':' || character == '=' || character.is_whitespace()
    });
    tail.split_whitespace().next()
}

fn parse_hex_u16(value: &str) -> Option<u16> {
    let value = value.trim_matches(|character: char| {
        matches!(character, ':' | '=' | ',' | ';' | '(' | ')' | '[' | ']')
    });
    let value = value.strip_prefix("0x").unwrap_or(value);
    if value.len() < 4 || value.len() > 4 {
        return None;
    }
    u16::from_str_radix(value, 16).ok()
}

fn parse_extended(value: &str) -> Option<String> {
    let digits: String = value.chars().filter(char::is_ascii_hexdigit).collect();
    if digits.len() == 16 {
        Some(digits.to_ascii_uppercase())
    } else {
        None
    }
}

fn push_u16(values: &mut Vec<u16>, value: u16) -> Result<(), ZigbeeError> {
    if !values.contains(&value) {
        if values.len() >= MAX_ZIGBEE_IDS {
            return Err(ZigbeeError::LimitExceeded("Zigbee identifier"));
        }
        values.push(value);
    }
    Ok(())
}

fn push_string(values: &mut Vec<String>, value: String) -> Result<(), ZigbeeError> {
    if !values.iter().any(|existing| existing == &value) {
        if values.len() >= MAX_ZIGBEE_IDS {
            return Err(ZigbeeError::LimitExceeded("Zigbee identifier"));
        }
        values.push(value);
    }
    Ok(())
}

const fn finding(
    code: &'static str,
    title: &'static str,
    severity: Severity,
    detail: String,
) -> ZigbeeFinding {
    ZigbeeFinding {
        code,
        title,
        severity,
        detail,
    }
}

#[cfg(test)]
mod tests {
    #![allow(clippy::expect_used, clippy::panic, clippy::unwrap_used)]

    use super::{ZigbeeError, audit_zigbee_capture};

    const SAMPLE: &str = "\
PAN: 0x1a2b SRC: 0x1234 DST: 0xffff LEN: 12
PAN: 0x1a2b SRC: 0x1234 DST: 0x5678 LEN: 8
EXT: 00124B0000000001
";

    #[test]
    fn inventories_zigbee_frames() {
        let audit = audit_zigbee_capture(SAMPLE.as_bytes()).expect("zigbee");
        assert_eq!(audit.frames(), 2);
        assert_eq!(audit.pan_ids(), &[0x1a2b]);
        assert_eq!(audit.short_addresses(), &[0x1234, 0xffff, 0x5678]);
        assert_eq!(audit.broadcasts(), 1);
        assert_eq!(audit.max_payload(), 12);
        assert_eq!(
            audit.findings().first().map(super::ZigbeeFinding::code),
            Some("zigbee_broadcast_traffic")
        );
    }

    #[test]
    fn rejects_empty_logs() {
        assert!(matches!(
            audit_zigbee_capture(b""),
            Err(ZigbeeError::Invalid)
        ));
        assert!(matches!(
            audit_zigbee_capture(b"nothing"),
            Err(ZigbeeError::Invalid)
        ));
    }
}
