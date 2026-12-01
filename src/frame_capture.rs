//! Bounded generic non-IP/proprietary frame text inventory.
//!
//! Frames are read from CSV or `key=value` text logs. No bus device is opened
//! and no vendor protocol semantics are interpreted.

use crate::risk::Severity;

/// Maximum frame-log size.
pub const MAX_FRAME_FILE_BYTES: usize = 256 * 1024 * 1024;
/// Maximum lines.
pub const MAX_FRAME_LINES: usize = 2_000_000;
/// Maximum frames retained.
pub const MAX_FRAMES: usize = 1_000_000;
/// Maximum payload bytes per frame.
pub const MAX_FRAME_PAYLOAD_BYTES: usize = 4_096;
/// Maximum unique bus names.
pub const MAX_FRAME_BUSES: usize = 1_024;
/// Maximum unique frame identifiers.
pub const MAX_FRAME_IDS: usize = 4_096;

/// Frame-log failure.
#[derive(Debug)]
#[non_exhaustive]
pub enum FrameError {
    /// The log is not UTF-8 or has no recognized frames.
    Invalid,
    /// A cap was exceeded.
    LimitExceeded(&'static str),
}

impl std::fmt::Display for FrameError {
    #[inline]
    fn fmt(&self, formatter: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        match self {
            Self::Invalid => formatter.write_str("invalid frame capture"),
            Self::LimitExceeded(what) => write!(formatter, "{what} limit exceeded"),
        }
    }
}

impl std::error::Error for FrameError {}

/// One frame-specific finding.
#[derive(Debug, Clone, PartialEq, Eq)]
#[non_exhaustive]
pub struct FrameFinding {
    code: &'static str,
    title: &'static str,
    severity: Severity,
    detail: String,
}

impl FrameFinding {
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

/// Parsed frame-log inventory.
#[derive(Debug)]
#[non_exhaustive]
pub struct FrameAudit {
    lines: usize,
    frames: usize,
    bytes: u64,
    malformed: usize,
    empty_frames: usize,
    oversized_frames: usize,
    max_payload: usize,
    buses: Vec<String>,
    ids: Vec<String>,
    ids_truncated: bool,
    findings: Vec<FrameFinding>,
}

impl FrameAudit {
    /// Returns non-comment lines examined.
    #[inline]
    #[must_use]
    pub const fn lines(&self) -> usize {
        self.lines
    }

    /// Returns parsed frames.
    #[inline]
    #[must_use]
    pub const fn frames(&self) -> usize {
        self.frames
    }

    /// Returns total payload bytes.
    #[inline]
    #[must_use]
    pub const fn bytes(&self) -> u64 {
        self.bytes
    }

    /// Returns malformed record count.
    #[inline]
    #[must_use]
    pub const fn malformed(&self) -> usize {
        self.malformed
    }

    /// Returns zero-length frame count.
    #[inline]
    #[must_use]
    pub const fn empty_frames(&self) -> usize {
        self.empty_frames
    }

    /// Returns oversized payload count.
    #[inline]
    #[must_use]
    pub const fn oversized_frames(&self) -> usize {
        self.oversized_frames
    }

    /// Returns the largest payload length.
    #[inline]
    #[must_use]
    pub const fn max_payload(&self) -> usize {
        self.max_payload
    }

    /// Returns unique bus names.
    #[inline]
    #[must_use]
    pub fn buses(&self) -> &[String] {
        &self.buses
    }

    /// Returns unique frame identifiers.
    #[inline]
    #[must_use]
    pub fn ids(&self) -> &[String] {
        &self.ids
    }

    /// Returns `true` when the identifier list was truncated.
    #[inline]
    #[must_use]
    pub const fn ids_truncated(&self) -> bool {
        self.ids_truncated
    }

    /// Returns findings.
    #[inline]
    #[must_use]
    pub fn findings(&self) -> &[FrameFinding] {
        &self.findings
    }
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum Layout {
    Default,
    TimestampBusIdDirectionDataFlags,
    BusIdDirectionDataFlags,
}

/// Parses a generic non-IP frame log.
///
/// Accepts comma-separated rows in `timestamp,bus,id,direction,data,flags`
/// order or a header row naming those columns. `data` is hex with optional
/// spaces, colons, or dashes. A `key=value` whitespace form is also accepted.
///
/// # Errors
///
/// Returns [`FrameError`] for non-UTF-8 input, no recognized frames, or a cap
/// violation.
#[inline]
#[allow(clippy::too_many_lines)] // Line-oriented field parser.
#[must_use = "the result must be handled"]
pub fn audit_frames(data: &[u8]) -> Result<FrameAudit, FrameError> {
    if data.len() > MAX_FRAME_FILE_BYTES {
        return Err(FrameError::LimitExceeded("frame capture"));
    }
    let text = std::str::from_utf8(data).map_err(|_error| FrameError::Invalid)?;
    let mut audit = FrameAudit {
        lines: 0,
        frames: 0,
        bytes: 0,
        malformed: 0,
        empty_frames: 0,
        oversized_frames: 0,
        max_payload: 0,
        buses: Vec::new(),
        ids: Vec::new(),
        ids_truncated: false,
        findings: Vec::new(),
    };
    let mut layout = Layout::Default;
    for (index, raw) in text.lines().enumerate() {
        if index >= MAX_FRAME_LINES {
            return Err(FrameError::LimitExceeded("frame line"));
        }
        let line = raw.trim();
        if line.is_empty() || line.starts_with('#') || line.starts_with("//") {
            continue;
        }
        audit.lines = audit.lines.saturating_add(1);
        if audit.lines == 1 && line.to_ascii_lowercase().contains("timestamp") {
            layout = detect_layout(line);
            continue;
        }
        if audit.frames >= MAX_FRAMES {
            return Err(FrameError::LimitExceeded("frame"));
        }
        let parsed = if line.contains('=') && !line.contains(',') {
            parse_key_value(line)
        } else {
            parse_csv(line, layout)
        };
        let Some((bus, id, payload)) = parsed else {
            audit.malformed = audit.malformed.saturating_add(1);
            continue;
        };
        if bus.is_empty() || id.is_empty() {
            audit.malformed = audit.malformed.saturating_add(1);
            continue;
        }
        if payload.len() > MAX_FRAME_PAYLOAD_BYTES {
            audit.oversized_frames = audit.oversized_frames.saturating_add(1);
            continue;
        }
        audit.frames = audit.frames.saturating_add(1);
        audit.bytes = audit
            .bytes
            .saturating_add(u64::try_from(payload.len()).unwrap_or(u64::MAX));
        audit.max_payload = audit.max_payload.max(payload.len());
        if payload.is_empty() {
            audit.empty_frames = audit.empty_frames.saturating_add(1);
        }
        push_unique(&mut audit.buses, bus, MAX_FRAME_BUSES)?;
        if !audit.ids.iter().any(|existing| existing == &id) {
            if audit.ids.len() >= MAX_FRAME_IDS {
                audit.ids_truncated = true;
            } else {
                audit.ids.push(id);
            }
        }
    }
    if audit.frames == 0 {
        return Err(FrameError::Invalid);
    }
    if audit.malformed > 0 {
        audit.findings.push(finding(
            "nonip_malformed_records",
            "Non-IP log has malformed frame records",
            Severity::Low,
            format!("{} record(s) could not be parsed", audit.malformed),
        ));
    }
    if audit.oversized_frames > 0 {
        audit.findings.push(finding(
            "nonip_oversized_payload",
            "Non-IP frame payload exceeds the inventory cap",
            Severity::Medium,
            format!(
                "{} frame(s) exceeded {} bytes and were not counted",
                audit.oversized_frames, MAX_FRAME_PAYLOAD_BYTES
            ),
        ));
    }
    if audit.empty_frames > 0 {
        audit.findings.push(finding(
            "nonip_empty_payload",
            "Non-IP log contains zero-length frames",
            Severity::Low,
            format!("{} frame(s) had no payload bytes", audit.empty_frames),
        ));
    }
    Ok(audit)
}

fn detect_layout(header: &str) -> Layout {
    let columns: Vec<String> = header
        .split(',')
        .map(|value| value.trim().to_ascii_lowercase())
        .collect();
    let has_timestamp = columns
        .iter()
        .any(|value| value == "timestamp" || value == "time");
    let has_bus = columns.iter().any(|value| value == "bus");
    if has_timestamp && has_bus {
        Layout::TimestampBusIdDirectionDataFlags
    } else if has_bus {
        Layout::BusIdDirectionDataFlags
    } else {
        Layout::Default
    }
}

fn parse_csv(line: &str, layout: Layout) -> Option<(String, String, Vec<u8>)> {
    let fields: Vec<&str> = line.split(',').map(str::trim).collect();
    let (bus_index, id_index, data_index) = match layout {
        Layout::Default | Layout::TimestampBusIdDirectionDataFlags => (1_usize, 2_usize, 4_usize),
        Layout::BusIdDirectionDataFlags => (0_usize, 1_usize, 3_usize),
    };
    let bus = fields.get(bus_index)?.to_string();
    let id = fields.get(id_index)?.to_ascii_uppercase();
    let data = fields.get(data_index)?;
    Some((bus, id, parse_hex(data)?))
}

fn parse_key_value(line: &str) -> Option<(String, String, Vec<u8>)> {
    let mut bus = None;
    let mut id = None;
    let mut data = None;
    for token in line.split_whitespace() {
        let (key, value) = token.split_once('=')?;
        match key.to_ascii_lowercase().as_str() {
            "bus" | "interface" => bus = Some(value.to_string()),
            "id" | "frame" | "arbitration" => id = Some(value.to_ascii_uppercase()),
            "data" | "payload" => data = Some(parse_hex(value)?),
            _ => {}
        }
    }
    Some((bus?, id?, data.unwrap_or_default()))
}

fn parse_hex(value: &str) -> Option<Vec<u8>> {
    let value = value
        .trim()
        .trim_start_matches("0x")
        .trim_start_matches("0X");
    let digits: String = value
        .chars()
        .filter(|character| !matches!(character, ' ' | ':' | '-' | '_'))
        .collect();
    if digits.is_empty() {
        return Some(Vec::new());
    }
    if digits.len() % 2 != 0 || !digits.bytes().all(|byte| byte.is_ascii_hexdigit()) {
        return None;
    }
    let mut output = Vec::with_capacity(digits.len() / 2);
    let bytes = digits.as_bytes();
    let mut index = 0_usize;
    while index < bytes.len() {
        let pair = std::str::from_utf8(bytes.get(index..index.checked_add(2)?)?).ok()?;
        output.push(u8::from_str_radix(pair, 16).ok()?);
        index = index.checked_add(2)?;
    }
    Some(output)
}

fn push_unique(values: &mut Vec<String>, value: String, limit: usize) -> Result<(), FrameError> {
    if !values.iter().any(|existing| existing == &value) {
        if values.len() >= limit {
            return Err(FrameError::LimitExceeded("frame bus"));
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
) -> FrameFinding {
    FrameFinding {
        code,
        title,
        severity,
        detail,
    }
}

#[cfg(test)]
mod tests {
    #![allow(clippy::expect_used, clippy::panic, clippy::unwrap_used)]

    use super::{FrameError, audit_frames};

    const CSV: &str = "\
timestamp,bus,id,direction,data,flags
1.0,vcan0,123,RX,DE AD BE EF,std
2.0,vcan0,456,TX,,
3.0,lin0,7A,RX,112233,ext
";

    #[test]
    fn inventories_csv_and_key_value_frames() {
        let audit = audit_frames(CSV.as_bytes()).expect("frames");
        assert_eq!(audit.frames(), 3);
        assert_eq!(audit.bytes(), 7);
        assert_eq!(audit.buses(), &["vcan0".to_owned(), "lin0".to_owned()]);
        assert_eq!(
            audit.ids(),
            &["123".to_owned(), "456".to_owned(), "7A".to_owned()]
        );
        assert_eq!(audit.empty_frames(), 1);
        assert_eq!(audit.max_payload(), 4);
        assert!(
            audit
                .findings()
                .iter()
                .any(|finding| finding.code() == "nonip_empty_payload")
        );

        let audit = audit_frames(b"bus=vcan1 id=1A data=01:02:03\n").expect("kv");
        assert_eq!(audit.frames(), 1);
        assert_eq!(audit.bytes(), 3);
    }

    #[test]
    fn rejects_empty_and_malformed_logs() {
        assert!(matches!(audit_frames(b""), Err(FrameError::Invalid)));
        assert!(matches!(
            audit_frames(b"nothing here"),
            Err(FrameError::Invalid)
        ));
        let audit = audit_frames(b"1,vcan0,123,RX,AA,\n2,vcan0,456,RX,XYZ,\n").expect("frame");
        assert_eq!(audit.frames(), 1);
        assert_eq!(audit.malformed(), 1);
    }
}
