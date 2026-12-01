//! DNS resolution with one-time validation and address pinning.

use std::io;
use std::net::{IpAddr, SocketAddr, ToSocketAddrs};
use std::str::FromStr;

use crate::endpoint::Target;
use crate::net::ip_policy::is_allowed;

/// Maximum addresses retained for one target.
pub const MAX_RESOLVED_ADDRESSES: usize = 4;

/// Errors raised while resolving and validating a target.
#[derive(Debug)]
#[non_exhaustive]
pub enum ResolveError {
    /// DNS lookup failed.
    Lookup(io::Error),
    /// Every resolved address was rejected by policy.
    AllBlocked,
}

impl std::fmt::Display for ResolveError {
    #[inline]
    fn fmt(&self, formatter: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        match self {
            Self::Lookup(error) => write!(formatter, "DNS lookup failed: {error}"),
            Self::AllBlocked => formatter.write_str("all resolved addresses are blocked"),
        }
    }
}

impl std::error::Error for ResolveError {
    #[inline]
    fn source(&self) -> Option<&(dyn std::error::Error + 'static)> {
        match self {
            Self::Lookup(error) => Some(error),
            Self::AllBlocked => None,
        }
    }
}

impl From<io::Error> for ResolveError {
    #[inline]
    fn from(error: io::Error) -> Self {
        Self::Lookup(error)
    }
}

/// Reads the first usable nameserver from `/etc/resolv.conf`.
///
/// Returns `None` when the file is absent, oversized, or contains no IPv4 or
/// IPv6 nameserver address.
#[inline]
#[must_use]
pub fn system_dns_resolver() -> Option<SocketAddr> {
    let data = std::fs::read_to_string("/etc/resolv.conf").ok()?;
    if data.len() > 65_536 {
        return None;
    }
    parse_resolv_conf(&data)
}

fn parse_resolv_conf(data: &str) -> Option<SocketAddr> {
    for line in data.lines().take(128) {
        let line = line.trim();
        let Some(rest) = line.strip_prefix("nameserver") else {
            continue;
        };
        let token = rest.split_whitespace().next()?;
        if let Ok(address) = token.parse::<IpAddr>() {
            return Some(SocketAddr::new(address, 53));
        }
    }
    None
}

/// Resolves a target once and returns only policy-approved addresses.
///
/// The returned addresses must be used directly for connection. Re-resolving
/// the hostname would reopen the DNS-rebinding window.
///
/// # Errors
///
/// Returns [`ResolveError`] for lookup failures or when every address is
/// blocked by policy.
#[inline]
#[must_use = "the result must be handled"]
pub fn resolve_target(
    target: &Target,
    allow_private: bool,
) -> Result<Vec<SocketAddr>, ResolveError> {
    resolve_host(target.host(), target.port(), allow_private)
}

/// Resolves a host and port once and returns only policy-approved addresses.
///
/// This is shared by target probing and outbound artifact fetching. The
/// returned addresses must be used directly for connection; re-resolving the
/// hostname would reopen the DNS-rebinding window.
///
/// # Errors
///
/// Returns [`ResolveError`] for lookup failures or when every address is
/// blocked by policy.
#[inline]
#[must_use = "the result must be handled"]
pub fn resolve_host(
    host: &str,
    port: u16,
    allow_private: bool,
) -> Result<Vec<SocketAddr>, ResolveError> {
    if let Ok(address) = IpAddr::from_str(host) {
        return validate_addresses([SocketAddr::new(address, port)], allow_private);
    }

    let resolved = (host, port)
        .to_socket_addrs()
        .map_err(ResolveError::Lookup)?;

    validate_addresses(resolved, allow_private)
}

/// Filters, deduplicates, caps, and validates resolved addresses.
///
/// # Errors
///
/// Returns [`ResolveError::AllBlocked`] when no address survives policy.
#[inline]
#[must_use = "the result must be handled"]
pub fn validate_addresses(
    addresses: impl IntoIterator<Item = SocketAddr>,
    allow_private: bool,
) -> Result<Vec<SocketAddr>, ResolveError> {
    let mut accepted = Vec::new();

    for address in addresses {
        if !is_allowed(address.ip(), allow_private) {
            continue;
        }
        if accepted.contains(&address) {
            continue;
        }
        if accepted.len() >= MAX_RESOLVED_ADDRESSES {
            break;
        }
        accepted.push(address);
    }

    if accepted.is_empty() {
        return Err(ResolveError::AllBlocked);
    }

    Ok(accepted)
}

#[cfg(test)]
mod tests {
    #![allow(
        clippy::arithmetic_side_effects,
        clippy::expect_used,
        clippy::float_arithmetic,
        clippy::indexing_slicing,
        clippy::panic,
        clippy::unreadable_literal,
        clippy::unwrap_used
    )]

    use super::{MAX_RESOLVED_ADDRESSES, ResolveError, resolve_target, validate_addresses};
    use crate::endpoint::Target;
    use std::net::{IpAddr, Ipv4Addr, SocketAddr};

    fn public_address(last: u8) -> SocketAddr {
        SocketAddr::new(IpAddr::V4(Ipv4Addr::new(8, 8, 8, last)), 443)
    }

    #[test]
    fn resolves_public_ip_literals() {
        let target = Target::parse("8.8.8.8").expect("target");
        let addresses = resolve_target(&target, false).expect("resolved");

        assert_eq!(addresses.len(), 1);
        assert_eq!(addresses[0].to_string(), "8.8.8.8:443");
    }

    #[test]
    fn blocks_loopback_unless_explicitly_allowed() {
        let target = Target::parse("127.0.0.1:8443").expect("target");

        assert!(matches!(
            resolve_target(&target, false),
            Err(ResolveError::AllBlocked)
        ));
        let addresses = resolve_target(&target, true).expect("allowed");
        assert_eq!(addresses.len(), 1);
        assert_eq!(addresses[0].port(), 8443);
    }

    #[test]
    fn parses_system_nameservers() {
        assert_eq!(
            super::parse_resolv_conf("search example\nnameserver 192.0.2.53\n"),
            Some(SocketAddr::new(
                IpAddr::V4(Ipv4Addr::new(192, 0, 2, 53)),
                53
            ))
        );
        assert_eq!(
            super::parse_resolv_conf("nameserver 2001:db8::53\n"),
            Some(SocketAddr::new(
                IpAddr::V6(std::net::Ipv6Addr::new(0x2001, 0xdb8, 0, 0, 0, 0, 0, 0x53)),
                53
            ))
        );
        assert_eq!(super::parse_resolv_conf("nameserver not-an-ip\n"), None);
    }

    #[test]
    fn deduplicates_and_caps_addresses() {
        let mut input = Vec::new();
        for index in 1..=8 {
            input.push(public_address(index));
        }
        input.push(public_address(1));

        let addresses = validate_addresses(input, false).expect("addresses");
        assert_eq!(addresses.len(), MAX_RESOLVED_ADDRESSES);
        assert_eq!(addresses[0], public_address(1));
    }

    #[test]
    fn rejects_empty_and_blocked_address_sets() {
        assert!(matches!(
            validate_addresses(Vec::new(), false),
            Err(ResolveError::AllBlocked)
        ));
        assert!(matches!(
            validate_addresses(
                [SocketAddr::new(IpAddr::V4(Ipv4Addr::LOCALHOST), 443)],
                false
            ),
            Err(ResolveError::AllBlocked)
        ));
    }
}
