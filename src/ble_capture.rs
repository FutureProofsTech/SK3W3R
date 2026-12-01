//! Bounded BLE/HCI text-log inventory.
//!
//! This adapter reads text HCI/btmon-style logs. It never opens a Bluetooth
//! device or decodes link-layer security.

use crate::risk::Severity;

/// Maximum BLE log size.
pub const MAX_BLE_FILE_BYTES: usize = 256 * 1024 * 1024;
/// Maximum lines.
pub const MAX_BLE_LINES: usize = 2_000_000;
/// Maximum unique addresses.
pub const MAX_BLE_ADDRESSES: usize = 1_024;
/// Maximum unique opcodes.
pub const MAX_BLE_OPCODES: usize = 1_024;

/// BLE log failure.
#[derive(Debug)]
#[non_exhaustive]
pub enum BleError {
    /// The log is not UTF-8 or has no recognized records.
    Invalid,
    /// A cap was exceeded.
    LimitExceeded(&'static str),
}

impl std::fmt::Display for BleError {
    #[inline]
    fn fmt(&self, formatter: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        match self {
            Self::Invalid => formatter.write_str("invalid BLE capture"),
            Self::LimitExceeded(what) => write!(formatter, "{what} limit exceeded"),
        }
    }
}

impl std::error::Error for BleError {}

/// One BLE-specific finding.
#[derive(Debug, Clone, PartialEq, Eq)]
#[non_exhaustive]
pub struct BleFinding {
    code: &'static str,
    title: &'static str,
    severity: Severity,
    detail: String,
}

impl BleFinding {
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

/// Parsed BLE/HCI log.
#[derive(Debug)]
#[non_exhaustive]
pub struct BleAudit {
    lines: usize,
    commands: usize,
    events: usize,
    acl_packets: usize,
    sco_packets: usize,
    addresses: Vec<String>,
    opcodes: Vec<u16>,
    findings: Vec<BleFinding>,
}

impl BleAudit {
    /// Returns the line count.
    #[inline]
    #[must_use]
    pub const fn lines(&self) -> usize {
        self.lines
    }

    /// Returns HCI command count.
    #[inline]
    #[must_use]
    pub const fn commands(&self) -> usize {
        self.commands
    }

    /// Returns HCI event count.
    #[inline]
    #[must_use]
    pub const fn events(&self) -> usize {
        self.events
    }

    /// Returns ACL packet count.
    #[inline]
    #[must_use]
    pub const fn acl_packets(&self) -> usize {
        self.acl_packets
    }

    /// Returns SCO packet count.
    #[inline]
    #[must_use]
    pub const fn sco_packets(&self) -> usize {
        self.sco_packets
    }

    /// Returns unique device addresses.
    #[inline]
    #[must_use]
    pub fn addresses(&self) -> &[String] {
        &self.addresses
    }

    /// Returns unique HCI opcodes.
    #[inline]
    #[must_use]
    pub fn opcodes(&self) -> &[u16] {
        &self.opcodes
    }

    /// Returns findings.
    #[inline]
    #[must_use]
    pub fn findings(&self) -> &[BleFinding] {
        &self.findings
    }
}

/// Parses a text BLE/HCI log.
///
/// # Errors
///
/// Returns [`BleError`] for non-UTF-8 input, no recognized records, or a cap
/// violation.
#[inline]
#[must_use = "the result must be handled"]
pub fn audit_ble_capture(data: &[u8]) -> Result<BleAudit, BleError> {
    if data.len() > MAX_BLE_FILE_BYTES {
        return Err(BleError::LimitExceeded("BLE capture"));
    }
    let text = std::str::from_utf8(data).map_err(|_error| BleError::Invalid)?;
    let mut audit = BleAudit {
        lines: 0,
        commands: 0,
        events: 0,
        acl_packets: 0,
        sco_packets: 0,
        addresses: Vec::new(),
        opcodes: Vec::new(),
        findings: Vec::new(),
    };
    let mut recognized = 0_usize;
    for (index, raw) in text.lines().enumerate() {
        if index >= MAX_BLE_LINES {
            return Err(BleError::LimitExceeded("BLE line"));
        }
        let line = raw.trim();
        if line.is_empty() || line.starts_with('#') || line.starts_with("//") {
            continue;
        }
        audit.lines = audit.lines.saturating_add(1);
        let lower = line.to_ascii_lowercase();
        if lower.contains("hci command") {
            audit.commands = audit.commands.saturating_add(1);
            recognized = recognized.saturating_add(1);
        }
        if lower.contains("hci event") || lower.contains("le meta") {
            audit.events = audit.events.saturating_add(1);
            recognized = recognized.saturating_add(1);
        }
        if lower.contains("acl data") {
            audit.acl_packets = audit.acl_packets.saturating_add(1);
            recognized = recognized.saturating_add(1);
        }
        if lower.contains("sco data") {
            audit.sco_packets = audit.sco_packets.saturating_add(1);
            recognized = recognized.saturating_add(1);
        }
        if let Some(address) = find_address(line) {
            if !audit.addresses.iter().any(|value| value == &address) {
                if audit.addresses.len() >= MAX_BLE_ADDRESSES {
                    return Err(BleError::LimitExceeded("BLE address"));
                }
                audit.addresses.push(address);
            }
            recognized = recognized.saturating_add(1);
        }
        if let Some(opcode) = find_opcode(line) {
            if !audit.opcodes.contains(&opcode) {
                if audit.opcodes.len() >= MAX_BLE_OPCODES {
                    return Err(BleError::LimitExceeded("BLE opcode"));
                }
                audit.opcodes.push(opcode);
            }
            recognized = recognized.saturating_add(1);
        }
    }
    if recognized == 0 {
        return Err(BleError::Invalid);
    }
    if audit.commands == 0 && audit.events == 0 && audit.acl_packets == 0 {
        audit.findings.push(finding(
            "ble_no_hci_traffic",
            "BLE log has no HCI traffic",
            Severity::Low,
            "only addresses or opcodes were recognized".to_owned(),
        ));
    }
    Ok(audit)
}

fn find_address(line: &str) -> Option<String> {
    line.split_whitespace().find_map(|token| {
        let token = token.trim_matches(|character: char| {
            matches!(character, ',' | ';' | '(' | ')' | '[' | ']' | '"' | '\'')
        });
        let parts: Vec<&str> = token.split(':').collect();
        if parts.len() == 6
            && parts
                .iter()
                .all(|part| part.len() == 2 && part.bytes().all(|byte| byte.is_ascii_hexdigit()))
        {
            Some(token.to_ascii_lowercase())
        } else {
            None
        }
    })
}

fn find_opcode(line: &str) -> Option<u16> {
    for token in line.split_whitespace() {
        if let Some((_ogf, opcode)) = token.split_once("|0x") {
            let hex = opcode.trim_matches(|character: char| !character.is_ascii_hexdigit());
            if let Ok(value) = u16::from_str_radix(hex, 16) {
                return Some(value);
            }
        }
    }
    let lower = line.to_ascii_lowercase();
    let index = lower.find("opcode")?;
    let tail = line.get(index..)?;
    for token in tail.split_whitespace() {
        let token = token.trim_matches(|character: char| {
            matches!(character, ':' | ',' | ';' | '(' | ')' | '[' | ']')
        });
        if let Some(hex) = token.strip_prefix("0x") {
            let hex = hex.trim_matches(|character: char| !character.is_ascii_hexdigit());
            if let Ok(value) = u16::from_str_radix(hex, 16) {
                return Some(value);
            }
        }
    }
    None
}

const fn finding(
    code: &'static str,
    title: &'static str,
    severity: Severity,
    detail: String,
) -> BleFinding {
    BleFinding {
        code,
        title,
        severity,
        detail,
    }
}

#[cfg(test)]
mod tests {
    #![allow(
        clippy::expect_used,
        clippy::indexing_slicing,
        clippy::panic,
        clippy::unwrap_used
    )]

    use super::{BleError, audit_ble_capture};

    const SAMPLE: &str = "\
> HCI Command: LE Set Scan Parameters (0x08|0x000b)
< HCI Event: Command Complete (0x0e)
> ACL Data RX: Handle 64
bdaddr AA:BB:CC:DD:EE:FF
";

    #[test]
    fn inventories_hci_traffic() {
        let audit = audit_ble_capture(SAMPLE.as_bytes()).expect("ble");
        assert_eq!(audit.commands(), 1);
        assert_eq!(audit.events(), 1);
        assert_eq!(audit.acl_packets(), 1);
        assert_eq!(audit.addresses(), &["aa:bb:cc:dd:ee:ff".to_owned()]);
        assert_eq!(audit.opcodes(), &[0x000b]);
    }

    #[test]
    fn rejects_empty_logs() {
        assert!(matches!(audit_ble_capture(b""), Err(BleError::Invalid)));
        assert!(matches!(
            audit_ble_capture(b"nothing here"),
            Err(BleError::Invalid)
        ));
    }
}
