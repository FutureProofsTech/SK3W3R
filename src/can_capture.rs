//! Bounded CAN/candump capture inventory.
//!
//! This adapter reads text candump/SocketCAN logs. It does not open a CAN
//! interface or decode automotive protocols.

use std::collections::BTreeMap;

/// Maximum CAN capture file size accepted by the CLI.
pub const MAX_CAN_FILE_BYTES: usize = 256 * 1024 * 1024;
/// Maximum frames accepted from one capture.
pub const MAX_CAN_FRAMES: usize = 1_000_000;
/// Maximum distinct CAN IDs retained.
pub const MAX_CAN_IDS: usize = 4_096;
/// Maximum payload bytes accepted per frame.
pub const MAX_CAN_FRAME_BYTES: usize = 64;

/// CAN capture failure.
#[derive(Debug)]
#[non_exhaustive]
pub enum CanError {
    /// The capture text or a frame is invalid.
    Invalid,
    /// A size, frame, or ID cap was exceeded.
    LimitExceeded(&'static str),
}

impl std::fmt::Display for CanError {
    #[inline]
    fn fmt(&self, formatter: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        match self {
            Self::Invalid => formatter.write_str("invalid CAN capture"),
            Self::LimitExceeded(what) => write!(formatter, "{what} limit exceeded"),
        }
    }
}

impl std::error::Error for CanError {}

/// One CAN ID summary.
#[derive(Debug, Clone, PartialEq, Eq)]
#[non_exhaustive]
pub struct CanIdSummary {
    id: u32,
    frames: usize,
    bytes: usize,
    max_payload: usize,
}

impl CanIdSummary {
    /// Returns the CAN identifier.
    #[inline]
    #[must_use]
    pub const fn id(&self) -> u32 {
        self.id
    }

    /// Returns the frame count.
    #[inline]
    #[must_use]
    pub const fn frames(&self) -> usize {
        self.frames
    }

    /// Returns the total payload bytes.
    #[inline]
    #[must_use]
    pub const fn bytes(&self) -> usize {
        self.bytes
    }

    /// Returns the largest payload seen for this ID.
    #[inline]
    #[must_use]
    pub const fn max_payload(&self) -> usize {
        self.max_payload
    }
}

/// Parsed CAN capture.
#[derive(Debug)]
#[non_exhaustive]
pub struct CanAudit {
    interfaces: Vec<String>,
    frames: usize,
    bytes: usize,
    extended_frames: usize,
    remote_frames: usize,
    error_frames: usize,
    max_payload: usize,
    ids: Vec<CanIdSummary>,
    warnings: Vec<String>,
}

impl CanAudit {
    /// Returns observed interface names.
    #[inline]
    #[must_use]
    pub fn interfaces(&self) -> &[String] {
        &self.interfaces
    }

    /// Returns the total frame count.
    #[inline]
    #[must_use]
    pub const fn frames(&self) -> usize {
        self.frames
    }

    /// Returns the total payload byte count.
    #[inline]
    #[must_use]
    pub const fn bytes(&self) -> usize {
        self.bytes
    }

    /// Returns the number of extended-ID frames.
    #[inline]
    #[must_use]
    pub const fn extended_frames(&self) -> usize {
        self.extended_frames
    }

    /// Returns the number of remote frames.
    #[inline]
    #[must_use]
    pub const fn remote_frames(&self) -> usize {
        self.remote_frames
    }

    /// Returns the number of error frames.
    #[inline]
    #[must_use]
    pub const fn error_frames(&self) -> usize {
        self.error_frames
    }

    /// Returns the largest payload length.
    #[inline]
    #[must_use]
    pub const fn max_payload(&self) -> usize {
        self.max_payload
    }

    /// Returns per-ID summaries sorted by ID.
    #[inline]
    #[must_use]
    pub fn ids(&self) -> &[CanIdSummary] {
        &self.ids
    }

    /// Returns non-fatal warnings.
    #[inline]
    #[must_use]
    pub fn warnings(&self) -> &[String] {
        &self.warnings
    }
}

/// Parses a text candump/SocketCAN capture.
///
/// Recognized forms include `(timestamp) can0 123#DEADBEEF`,
/// `can0 123 [8] DE AD BE EF ...`, and `123#R`.
///
/// # Errors
///
/// Returns [`CanError`] for non-UTF-8 input, malformed frames, or a cap
/// violation.
#[inline]
#[must_use = "the result must be handled"]
pub fn audit_can_capture(data: &[u8]) -> Result<CanAudit, CanError> {
    if data.len() > MAX_CAN_FILE_BYTES {
        return Err(CanError::LimitExceeded("CAN capture"));
    }
    let text = std::str::from_utf8(data).map_err(|_error| CanError::Invalid)?;
    let mut audit = CanAudit {
        interfaces: Vec::new(),
        frames: 0,
        bytes: 0,
        extended_frames: 0,
        remote_frames: 0,
        error_frames: 0,
        max_payload: 0,
        ids: Vec::new(),
        warnings: Vec::new(),
    };
    let mut counts: BTreeMap<u32, CanIdSummary> = BTreeMap::new();
    for (index, raw) in text.lines().enumerate() {
        let line = raw.trim();
        if line.is_empty() || line.starts_with('#') {
            continue;
        }
        if audit.frames >= MAX_CAN_FRAMES {
            return Err(CanError::LimitExceeded("CAN frame"));
        }
        let Some(frame) = parse_frame(line) else {
            if audit.warnings.len() < 64 {
                audit.warnings.push(format!(
                    "line {}: unrecognized frame skipped",
                    index.saturating_add(1)
                ));
            }
            continue;
        };
        if let Some(interface) = frame.interface {
            if !audit.interfaces.iter().any(|value| value == interface) {
                if audit.interfaces.len() >= 64 {
                    return Err(CanError::LimitExceeded("CAN interface"));
                }
                audit.interfaces.push(interface.to_owned());
            }
        }
        audit.frames = audit.frames.saturating_add(1);
        audit.bytes = audit.bytes.saturating_add(frame.payload_len);
        audit.max_payload = audit.max_payload.max(frame.payload_len);
        if frame.extended {
            audit.extended_frames = audit.extended_frames.saturating_add(1);
        }
        if frame.remote {
            audit.remote_frames = audit.remote_frames.saturating_add(1);
        }
        if frame.error {
            audit.error_frames = audit.error_frames.saturating_add(1);
        }
        let entry = counts.entry(frame.id).or_insert(CanIdSummary {
            id: frame.id,
            frames: 0,
            bytes: 0,
            max_payload: 0,
        });
        entry.frames = entry.frames.saturating_add(1);
        entry.bytes = entry.bytes.saturating_add(frame.payload_len);
        entry.max_payload = entry.max_payload.max(frame.payload_len);
        if counts.len() > MAX_CAN_IDS {
            return Err(CanError::LimitExceeded("CAN ID"));
        }
    }
    if audit.frames == 0 {
        return Err(CanError::Invalid);
    }
    audit.ids = counts.into_values().collect();
    Ok(audit)
}

struct Frame<'a> {
    interface: Option<&'a str>,
    id: u32,
    payload_len: usize,
    extended: bool,
    remote: bool,
    error: bool,
}

fn parse_frame(line: &str) -> Option<Frame<'_>> {
    let line = if let Some(rest) = line.strip_prefix('(') {
        let close = rest.find(')')?;
        rest.get(close.saturating_add(1)..)?.trim()
    } else {
        line
    };
    let tokens: Vec<&str> = line.split_whitespace().collect();
    let mut index = 0_usize;
    let interface = if tokens.first().is_some_and(|token| token.contains('#')) {
        None
    } else {
        let value = tokens.first().copied()?;
        index = 1;
        Some(value)
    };
    let id_token = tokens.get(index).copied()?;
    if let Some((id, payload)) = id_token.split_once('#') {
        let raw = u32::from_str_radix(id, 16).ok()?;
        let error = raw & 0x2000_0000 != 0;
        let id = raw & 0x1fff_ffff;
        let (remote, payload_len) = if payload.eq_ignore_ascii_case("r") {
            (true, 0)
        } else {
            if payload.len() & 1 != 0 || !payload.bytes().all(|byte| byte.is_ascii_hexdigit()) {
                return None;
            }
            (false, payload.len() / 2)
        };
        if payload_len > MAX_CAN_FRAME_BYTES {
            return None;
        }
        return Some(Frame {
            interface,
            id,
            payload_len,
            extended: id > 0x7ff,
            remote,
            error,
        });
    }
    let id = u32::from_str_radix(id_token, 16).ok()?;
    let mut payload_len = 0_usize;
    let mut cursor = index.saturating_add(1);
    if let Some(length) = tokens.get(cursor).and_then(|token| {
        token
            .strip_prefix('[')
            .and_then(|value| value.strip_suffix(']'))
            .and_then(|value| value.parse::<usize>().ok())
    }) {
        payload_len = length.min(MAX_CAN_FRAME_BYTES);
        cursor = cursor.saturating_add(1);
    }
    let _ = cursor;
    Some(Frame {
        interface,
        id,
        payload_len,
        extended: id > 0x7ff,
        remote: false,
        error: false,
    })
}

#[cfg(test)]
mod tests {
    #![allow(
        clippy::expect_used,
        clippy::indexing_slicing,
        clippy::panic,
        clippy::unwrap_used
    )]

    use super::{CanError, audit_can_capture};

    const SAMPLE: &str = "\
(1590000000.123456) can0 123#DEADBEEF
can0 124#AABB
can0 123 [2] CC DD
can0 1FFFFFFF#R
can0 20000004#00
";

    #[test]
    fn inventories_candump_frames() {
        let audit = audit_can_capture(SAMPLE.as_bytes()).expect("can");
        assert_eq!(audit.interfaces(), &["can0".to_owned()]);
        assert_eq!(audit.frames(), 5);
        assert_eq!(audit.bytes(), 9);
        assert_eq!(audit.remote_frames(), 1);
        assert_eq!(audit.error_frames(), 1);
        assert_eq!(audit.extended_frames(), 1);
        assert_eq!(audit.ids().len(), 4);
        let frame = audit
            .ids()
            .iter()
            .find(|summary| summary.id() == 0x123)
            .expect("id");
        assert_eq!(frame.frames(), 2);
    }

    #[test]
    fn rejects_empty_and_malformed_captures() {
        assert!(matches!(
            audit_can_capture(b"# comment\n"),
            Err(CanError::Invalid)
        ));
        assert!(matches!(
            audit_can_capture(b"can0 123#xyz\n"),
            Err(CanError::Invalid)
        ));
        assert!(audit_can_capture(b"can0 123 [8] DE AD\n").is_ok());
    }
}
