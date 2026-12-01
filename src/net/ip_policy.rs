//! Address policy for SSRF and non-public target protection.

use std::net::{IpAddr, Ipv4Addr, Ipv6Addr};

const ULA_MASK: u128 = 0xfe00_0000_0000_0000_0000_0000_0000_0000;
const ULA: u128 = 0xfc00_0000_0000_0000_0000_0000_0000_0000;
const LINK_LOCAL_MASK: u128 = 0xffc0_0000_0000_0000_0000_0000_0000_0000;
const LINK_LOCAL: u128 = 0xfe80_0000_0000_0000_0000_0000_0000_0000;
const MULTICAST_MASK: u128 = 0xff00_0000_0000_0000_0000_0000_0000_0000;
const MULTICAST: u128 = 0xff00_0000_0000_0000_0000_0000_0000_0000;
const DOC_MASK: u128 = 0xffff_ffff_0000_0000_0000_0000_0000_0000;
const DOC: u128 = 0x2001_0db8_0000_0000_0000_0000_0000_0000;
const SIX_TO_FOUR_MASK: u128 = 0xffff_0000_0000_0000_0000_0000_0000_0000;
const SIX_TO_FOUR: u128 = 0x2002_0000_0000_0000_0000_0000_0000_0000;
const TEREDO_MASK: u128 = 0xffff_ffff_0000_0000_0000_0000_0000_0000;
const TEREDO: u128 = 0x2001_0000_0000_0000_0000_0000_0000_0000;
const NAT64_MASK: u128 = 0xffff_ffff_ffff_ffff_ffff_ffff_0000_0000;
const NAT64: u128 = 0x0064_ff9b_0000_0000_0000_0000_0000_0000;

/// Returns `true` when an address is globally routable.
#[inline]
#[must_use]
pub fn is_public(ip: IpAddr) -> bool {
    match ip {
        IpAddr::V4(address) => is_public_v4(address),
        IpAddr::V6(address) => is_public_v6(address),
    }
}

/// Returns `true` when a target is allowed by policy.
///
/// `allow_private` explicitly opts into loopback, private, link-local,
/// multicast, and other non-public ranges for authorized lab use.
#[inline]
#[must_use]
pub fn is_allowed(ip: IpAddr, allow_private: bool) -> bool {
    allow_private || is_public(ip)
}

fn is_public_v4(address: Ipv4Addr) -> bool {
    let value = u32::from(address);

    !matches!(
        value,
        0x0000_0000..=0x00ff_ffff // 0.0.0.0/8
            | 0x0a00_0000..=0x0aff_ffff // 10.0.0.0/8
            | 0x6440_0000..=0x647f_ffff // 100.64.0.0/10 CGNAT
            | 0x7f00_0000..=0x7fff_ffff // 127.0.0.0/8
            | 0xa9fe_0000..=0xa9fe_ffff // 169.254.0.0/16
            | 0xac10_0000..=0xac1f_ffff // 172.16.0.0/12
            | 0xc000_0000..=0xc000_00ff // 192.0.0.0/24
            | 0xc000_0200..=0xc000_02ff // 192.0.2.0/24
            | 0xc0a8_0000..=0xc0a8_ffff // 192.168.0.0/16
            | 0xc612_0000..=0xc613_ffff // 198.18.0.0/15
            | 0xc633_6400..=0xc633_64ff // 198.51.100.0/24
            | 0xcb00_7100..=0xcb00_71ff // 203.0.113.0/24
            | 0xe000_0000..=0xefff_ffff // 224.0.0.0/4 multicast
            | 0xf000_0000..=0xffff_ffff // 240.0.0.0/4 reserved
    )
}

fn is_public_v6(address: Ipv6Addr) -> bool {
    if let Some(mapped) = address.to_ipv4_mapped() {
        return is_public_v4(mapped);
    }

    let value = u128::from(address);

    if value <= 0xffff_ffff
        || (value & ULA_MASK) == ULA
        || (value & LINK_LOCAL_MASK) == LINK_LOCAL
        || (value & MULTICAST_MASK) == MULTICAST
        || (value & DOC_MASK) == DOC
        || (value & SIX_TO_FOUR_MASK) == SIX_TO_FOUR
        || (value & TEREDO_MASK) == TEREDO
        || (value & NAT64_MASK) == NAT64
    {
        return false;
    }

    true
}

#[cfg(test)]
mod tests {
    #![allow(
        clippy::arithmetic_side_effects,
        clippy::expect_used,
        clippy::float_arithmetic,
        clippy::panic,
        clippy::unreadable_literal,
        clippy::unwrap_used
    )]

    use super::{is_allowed, is_public};
    use std::net::{IpAddr, Ipv4Addr, Ipv6Addr};

    #[test]
    fn blocks_non_public_ipv4_ranges() {
        for address in [
            "0.0.0.0",
            "10.1.2.3",
            "100.64.0.1",
            "127.0.0.1",
            "169.254.169.254",
            "172.16.0.1",
            "192.0.2.1",
            "192.168.1.1",
            "198.18.0.1",
            "198.51.100.1",
            "203.0.113.1",
            "224.0.0.1",
            "255.255.255.255",
        ] {
            let ip: IpAddr = address.parse().expect("ipv4");
            assert!(!is_public(ip), "{address} should be blocked");
        }
    }

    #[test]
    fn allows_global_ipv4() {
        for address in ["1.1.1.1", "8.8.8.8", "93.184.216.34"] {
            let ip: IpAddr = address.parse().expect("ipv4");
            assert!(is_public(ip), "{address} should be allowed");
        }
    }

    #[test]
    fn blocks_non_public_ipv6_ranges() {
        for address in [
            Ipv6Addr::UNSPECIFIED,
            Ipv6Addr::LOCALHOST,
            Ipv6Addr::new(0xfc00, 0, 0, 0, 0, 0, 0, 1),
            Ipv6Addr::new(0xfe80, 0, 0, 0, 0, 0, 0, 1),
            Ipv6Addr::new(0xff02, 0, 0, 0, 0, 0, 0, 1),
            Ipv6Addr::new(0x2001, 0xdb8, 0, 0, 0, 0, 0, 1),
            Ipv6Addr::new(0x2002, 0x0808, 0x0808, 0, 0, 0, 0, 1),
            Ipv6Addr::new(0x0064, 0xff9b, 0, 0, 0, 0, 0, 1),
        ] {
            assert!(
                !is_public(IpAddr::V6(address)),
                "{address} should be blocked"
            );
        }
    }

    #[test]
    fn classifies_ipv4_mapped_addresses() {
        let loopback = Ipv4Addr::LOCALHOST.to_ipv6_mapped();
        let public = Ipv4Addr::new(8, 8, 8, 8).to_ipv6_mapped();

        assert!(!is_public(IpAddr::V6(loopback)));
        assert!(is_public(IpAddr::V6(public)));
    }

    #[test]
    fn allows_global_ipv6_and_explicit_private_opt_in() {
        let public = IpAddr::V6(Ipv6Addr::new(0x2606, 0x4700, 0, 0, 0, 0, 0, 0x1111));
        let loopback = IpAddr::V4(Ipv4Addr::LOCALHOST);

        assert!(is_public(public));
        assert!(!is_allowed(loopback, false));
        assert!(is_allowed(loopback, true));
    }
}
