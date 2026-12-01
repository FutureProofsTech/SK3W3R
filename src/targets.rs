//! Target-file loading.

use std::io;
use std::net::{IpAddr, Ipv4Addr, Ipv6Addr};
use std::path::Path;
use std::str::FromStr;

use crate::endpoint::{Protocol, Target, TargetError};

/// Maximum target-file size.
pub const MAX_TARGET_FILE_BYTES: u64 = 1_048_576;

/// Maximum targets accepted from one file or one scan.
pub const MAX_TARGETS: usize = 100_000;

/// Maximum ports in one `--ports` specification.
pub const MAX_PORTS: usize = 1_024;

/// Maximum addresses expanded from one CIDR.
pub const MAX_CIDR_ADDRESSES: u64 = 4_096;

/// Maximum targets produced by one expansion.
pub const MAX_EXPANDED_TARGETS: usize = MAX_TARGETS;

/// Target-file errors.
#[derive(Debug)]
#[non_exhaustive]
pub enum TargetFileError {
    /// The file could not be read.
    Io(io::Error),
    /// The file exceeded the byte cap.
    TooLarge,
    /// The file exceeded the target cap.
    TooManyTargets,
    /// A line failed target validation.
    InvalidTarget {
        /// One-based line number.
        line: usize,
        /// Underlying target error.
        error: TargetError,
    },
}

impl std::fmt::Display for TargetFileError {
    #[inline]
    fn fmt(&self, formatter: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        match self {
            Self::Io(error) => write!(formatter, "target file I/O failed: {error}"),
            Self::TooLarge => formatter.write_str("target file too large"),
            Self::TooManyTargets => formatter.write_str("too many targets"),
            Self::InvalidTarget { line, error } => {
                write!(formatter, "target file line {line}: {error}")
            }
        }
    }
}

impl std::error::Error for TargetFileError {
    #[inline]
    fn source(&self) -> Option<&(dyn std::error::Error + 'static)> {
        match self {
            Self::Io(error) => Some(error),
            Self::InvalidTarget { error, .. } => Some(error),
            _ => None,
        }
    }
}

impl From<io::Error> for TargetFileError {
    #[inline]
    fn from(error: io::Error) -> Self {
        Self::Io(error)
    }
}

/// Port-specification errors.
#[derive(Debug)]
#[non_exhaustive]
pub enum PortSpecError {
    /// The specification was empty.
    Empty,
    /// A port was not a valid `u16`.
    Invalid,
    /// A range was reversed or contained port zero.
    Range,
    /// The port cap was exceeded.
    TooMany,
}

impl std::fmt::Display for PortSpecError {
    #[inline]
    fn fmt(&self, formatter: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        match self {
            Self::Empty => formatter.write_str("empty port specification"),
            Self::Invalid => formatter.write_str("invalid port"),
            Self::Range => formatter.write_str("invalid port range"),
            Self::TooMany => formatter.write_str("too many ports"),
        }
    }
}

impl std::error::Error for PortSpecError {}

/// CIDR expansion errors.
#[derive(Debug)]
#[non_exhaustive]
pub enum CidrError {
    /// The CIDR or prefix was malformed.
    Invalid,
    /// The prefix was outside the address family range.
    Prefix,
    /// The CIDR exceeded the address cap.
    TooLarge,
    /// The expansion exceeded the total target cap.
    TotalTooLarge,
    /// A generated target failed validation.
    InvalidTarget(TargetError),
}

impl std::fmt::Display for CidrError {
    #[inline]
    fn fmt(&self, formatter: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        match self {
            Self::Invalid => formatter.write_str("invalid CIDR"),
            Self::Prefix => formatter.write_str("invalid CIDR prefix"),
            Self::TooLarge => formatter.write_str("CIDR expands beyond address cap"),
            Self::TotalTooLarge => formatter.write_str("CIDR expansion exceeds target cap"),
            Self::InvalidTarget(error) => write!(formatter, "generated target invalid: {error}"),
        }
    }
}

impl std::error::Error for CidrError {
    #[inline]
    fn source(&self) -> Option<&(dyn std::error::Error + 'static)> {
        match self {
            Self::InvalidTarget(error) => Some(error),
            _ => None,
        }
    }
}

impl From<TargetError> for CidrError {
    #[inline]
    fn from(error: TargetError) -> Self {
        Self::InvalidTarget(error)
    }
}

/// Parses a comma-separated port list with optional ranges.
///
/// # Errors
///
/// Returns [`PortSpecError`] for empty, malformed, reversed, zero, or
/// oversized specifications.
#[inline]
#[must_use = "the result must be handled"]
pub fn parse_ports(specification: &str) -> Result<Vec<u16>, PortSpecError> {
    if specification.trim().is_empty() {
        return Err(PortSpecError::Empty);
    }

    let mut ports = Vec::new();
    for entry in specification.split(',') {
        let entry = entry.trim();
        if entry.is_empty() {
            return Err(PortSpecError::Invalid);
        }

        let (start, end) = if let Some((start, end)) = entry.split_once('-') {
            let start = u16::from_str(start.trim()).map_err(|_error| PortSpecError::Invalid)?;
            let end = u16::from_str(end.trim()).map_err(|_error| PortSpecError::Invalid)?;
            (start, end)
        } else {
            let port = u16::from_str(entry).map_err(|_error| PortSpecError::Invalid)?;
            (port, port)
        };

        if start == 0 || end == 0 || start > end {
            return Err(PortSpecError::Range);
        }
        for port in start..=end {
            if ports.len() >= MAX_PORTS {
                return Err(PortSpecError::TooMany);
            }
            ports.push(port);
        }
    }

    ports.sort_unstable();
    ports.dedup();
    Ok(ports)
}

/// Expands an IPv4 or IPv6 CIDR into targets.
///
/// When `ports` is empty, the protocol override's default port is used, or
/// 443 for direct TLS.
///
/// # Errors
///
/// Returns [`CidrError`] for malformed or oversized ranges, or generated
/// target validation failures.
#[inline]
#[must_use = "the result must be handled"]
pub fn expand_cidr(
    cidr: &str,
    ports: &[u16],
    protocol_override: Option<Protocol>,
) -> Result<Vec<Target>, CidrError> {
    let (address_text, prefix_text) = cidr.split_once('/').ok_or(CidrError::Invalid)?;
    let prefix = u8::from_str(prefix_text.trim()).map_err(|_error| CidrError::Prefix)?;
    let address = IpAddr::from_str(address_text.trim()).map_err(|_error| CidrError::Invalid)?;

    let default_ports;
    let effective_ports = if ports.is_empty() {
        default_ports = vec![protocol_override.map_or(443, Protocol::default_port)];
        &default_ports
    } else {
        ports
    };

    let mut targets = Vec::new();
    match address {
        IpAddr::V4(address) => {
            if prefix > 32 {
                return Err(CidrError::Prefix);
            }
            let host_bits = 32_u8.checked_sub(prefix).ok_or(CidrError::Prefix)?;
            let count = 1_u64
                .checked_shl(u32::from(host_bits))
                .ok_or(CidrError::TooLarge)?;
            if count > MAX_CIDR_ADDRESSES {
                return Err(CidrError::TooLarge);
            }
            let mask = if prefix == 0 {
                0
            } else {
                u32::MAX
                    .checked_shl(u32::from(
                        32_u8.checked_sub(prefix).ok_or(CidrError::Prefix)?,
                    ))
                    .ok_or(CidrError::Prefix)?
            };
            let base = u32::from(address) & mask;

            for offset in 0..count {
                let value = u64::from(base)
                    .checked_add(offset)
                    .ok_or(CidrError::TooLarge)?;
                let generated =
                    Ipv4Addr::from(u32::try_from(value).map_err(|_error| CidrError::TooLarge)?);
                push_targets(
                    &mut targets,
                    &generated.to_string(),
                    effective_ports,
                    protocol_override,
                )?;
            }
        }
        IpAddr::V6(address) => {
            if prefix > 128 {
                return Err(CidrError::Prefix);
            }
            let host_bits = 128_u8.checked_sub(prefix).ok_or(CidrError::Prefix)?;
            let count = 1_u128
                .checked_shl(u32::from(host_bits))
                .ok_or(CidrError::TooLarge)?;
            if count > u128::from(MAX_CIDR_ADDRESSES) {
                return Err(CidrError::TooLarge);
            }
            let mask = if prefix == 0 {
                0
            } else {
                u128::MAX
                    .checked_shl(u32::from(host_bits))
                    .ok_or(CidrError::Prefix)?
            };
            let base = u128::from(address) & mask;

            for offset in 0..count {
                let value = base.checked_add(offset).ok_or(CidrError::TooLarge)?;
                let generated = Ipv6Addr::from(value);
                push_targets(
                    &mut targets,
                    &format!("[{generated}]"),
                    effective_ports,
                    protocol_override,
                )?;
            }
        }
    }

    Ok(targets)
}

fn push_targets(
    targets: &mut Vec<Target>,
    host: &str,
    ports: &[u16],
    protocol_override: Option<Protocol>,
) -> Result<(), CidrError> {
    for &port in ports {
        if targets.len() >= MAX_EXPANDED_TARGETS {
            return Err(CidrError::TotalTooLarge);
        }
        let target = Target::parse(&format!("{host}:{port}"))?;
        let target = match protocol_override {
            Some(protocol) => target.with_protocol(protocol),
            None => target,
        };
        targets.push(target);
    }
    Ok(())
}

/// Reads and validates targets from a file.
///
/// Blank lines and lines starting with `#` are ignored. A protocol override,
/// when present, is applied to every parsed target.
///
/// # Errors
///
/// Returns [`TargetFileError`] for I/O failures, oversized files, invalid
/// targets, or too many target lines.
#[inline]
#[must_use = "the result must be handled"]
pub fn read_target_file(
    path: &Path,
    protocol_override: Option<Protocol>,
) -> Result<Vec<Target>, TargetFileError> {
    let metadata = std::fs::metadata(path)?;
    if metadata.len() > MAX_TARGET_FILE_BYTES {
        return Err(TargetFileError::TooLarge);
    }

    let contents = std::fs::read_to_string(path)?;
    let mut targets = Vec::new();

    for (index, line) in contents.lines().enumerate() {
        let line = line.trim();
        if line.is_empty() || line.starts_with('#') {
            continue;
        }
        if targets.len() >= MAX_TARGETS {
            return Err(TargetFileError::TooManyTargets);
        }

        let line_number = index.checked_add(1).unwrap_or(0);
        let target = Target::parse(line).map_err(|error| TargetFileError::InvalidTarget {
            line: line_number,
            error,
        })?;
        let target = match protocol_override {
            Some(protocol) => target.with_protocol(protocol),
            None => target,
        };
        targets.push(target);
    }

    Ok(targets)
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

    use super::{TargetFileError, read_target_file};
    use crate::endpoint::Protocol;
    use std::fs;
    use std::time::{SystemTime, UNIX_EPOCH};

    fn temp_path(name: &str) -> std::path::PathBuf {
        let nanos = SystemTime::now()
            .duration_since(UNIX_EPOCH)
            .expect("clock")
            .as_nanos();
        std::env::temp_dir().join(format!("sk3w3r-{name}-{}-{nanos}.txt", std::process::id()))
    }

    #[test]
    fn reads_comments_blank_lines_and_overrides() {
        let path = temp_path("targets");
        fs::write(&path, "example.com\n# comment\n\n[2001:db8::1]:443\n").expect("write");

        let targets = read_target_file(&path, Some(Protocol::Ftp)).expect("targets");
        fs::remove_file(&path).expect("remove");

        assert_eq!(targets.len(), 2);
        assert_eq!(targets[0].host(), "example.com");
        assert_eq!(targets[0].protocol(), Protocol::Ftp);
        assert_eq!(targets[1].host(), "2001:db8::1");
    }

    #[test]
    fn reports_line_numbers_for_invalid_targets() {
        let path = temp_path("invalid");
        fs::write(&path, "example.com\nbad host\n").expect("write");

        let error = read_target_file(&path, None).expect_err("invalid target");
        fs::remove_file(&path).expect("remove");

        match error {
            TargetFileError::InvalidTarget { line, .. } => assert_eq!(line, 2),
            other => panic!("unexpected error: {other}"),
        }
    }

    #[test]
    fn reports_missing_files() {
        let path = temp_path("missing");
        assert!(matches!(
            read_target_file(&path, None),
            Err(TargetFileError::Io(_))
        ));
    }

    #[test]
    fn parses_port_lists_and_ranges() {
        assert_eq!(
            super::parse_ports("443, 8000-8002,443").expect("ports"),
            vec![443, 8000, 8001, 8002]
        );
        assert!(super::parse_ports("").is_err());
        assert!(super::parse_ports("0").is_err());
        assert!(super::parse_ports("10-5").is_err());
        assert!(super::parse_ports("70000").is_err());
    }

    #[test]
    fn expands_ipv4_and_ipv6_cidrs() {
        let ipv4 = super::expand_cidr("192.0.2.0/30", &[443], None).expect("ipv4");
        assert_eq!(ipv4.len(), 4);
        assert_eq!(ipv4[0].host(), "192.0.2.0");
        assert_eq!(ipv4[3].host(), "192.0.2.3");

        let ipv6 = super::expand_cidr("2001:db8::/126", &[8443], None).expect("ipv6");
        assert_eq!(ipv6.len(), 4);
        assert_eq!(ipv6[0].host(), "2001:db8::");
        assert_eq!(ipv6[3].host(), "2001:db8::3");
        assert_eq!(ipv6[0].port(), 8443);
    }

    #[test]
    fn uses_protocol_default_port_and_rejects_oversized_ranges() {
        let targets =
            super::expand_cidr("192.0.2.0/32", &[], Some(Protocol::Smtp)).expect("default port");
        assert_eq!(targets[0].port(), 25);
        assert_eq!(targets[0].protocol(), Protocol::Smtp);

        assert!(matches!(
            super::expand_cidr("10.0.0.0/8", &[443], None),
            Err(super::CidrError::TooLarge)
        ));
        assert!(matches!(
            super::expand_cidr("not-a-cidr", &[443], None),
            Err(super::CidrError::Invalid)
        ));
    }
}
