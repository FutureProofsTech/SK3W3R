//! Bounded link-layer, IP, TCP, and UDP decoding for imported captures.
//!
//! Only the metadata needed by offline evidence extraction is parsed. Payload
//! bytes are borrowed from the capture record; no packet is ever replayed.

use crate::bytes::Reader;
use crate::error::Error;

/// `DLT_NULL`: BSD loopback with a host-endian address-family header.
pub const LINKTYPE_NULL: u16 = 0;
/// `DLT_EN10MB`: Ethernet II.
pub const LINKTYPE_ETHERNET: u16 = 1;
/// `DLT_RAW`: raw IPv4 or IPv6.
pub const LINKTYPE_RAW: u16 = 12;
/// `LINKTYPE_RAW` from the pcapng link-type registry.
pub const LINKTYPE_RAW_IP: u16 = 101;
/// `DLT_LOOP`: OpenBSD loopback with a big-endian address-family header.
pub const LINKTYPE_LOOP: u16 = 108;
/// `DLT_LINUX_SLL`: Linux cooked capture v1.
pub const LINKTYPE_LINUX_SLL: u16 = 113;
/// `DLT_IPV4`: raw IPv4.
pub const LINKTYPE_IPV4: u16 = 228;
/// `DLT_IPV6`: raw IPv6.
pub const LINKTYPE_IPV6: u16 = 229;
/// `DLT_LINUX_SLL2`: Linux cooked capture v2.
pub const LINKTYPE_LINUX_SLL2: u16 = 276;

const ETHERTYPE_IPV4: u16 = 0x0800;
const ETHERTYPE_IPV6: u16 = 0x86dd;
const ETHERTYPE_VLAN: u16 = 0x8100;
const ETHERTYPE_QINQ: u16 = 0x88a8;
const ETHERTYPE_VLAN_9100: u16 = 0x9100;

const IP_PROTOCOL_TCP: u8 = 6;
const IP_PROTOCOL_UDP: u8 = 17;

const IPV4_MIN_HEADER: usize = 20;
const IPV6_HEADER: usize = 40;
const TCP_MIN_HEADER: usize = 20;
const UDP_HEADER: usize = 8;

/// IP address stored without allocation.
#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Hash)]
#[non_exhaustive]
pub enum IpAddress {
    /// Four-octet IPv4 address.
    V4([u8; 4]),
    /// Sixteen-octet IPv6 address.
    V6([u8; 16]),
}

impl IpAddress {
    /// Returns the address octets.
    #[inline]
    #[must_use]
    pub const fn as_bytes(&self) -> &[u8] {
        match self {
            Self::V4(bytes) => bytes,
            Self::V6(bytes) => bytes,
        }
    }

    /// Returns `true` for an IPv4 address.
    #[inline]
    #[must_use]
    pub const fn is_ipv4(self) -> bool {
        matches!(self, Self::V4(_))
    }
}

/// One decoded TCP segment.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
#[non_exhaustive]
pub struct TcpSegment<'a> {
    source: IpAddress,
    destination: IpAddress,
    source_port: u16,
    destination_port: u16,
    sequence: u32,
    flags: u8,
    payload: &'a [u8],
}

impl<'a> TcpSegment<'a> {
    /// Returns the source address.
    #[inline]
    #[must_use]
    pub const fn source(&self) -> IpAddress {
        self.source
    }

    /// Returns the destination address.
    #[inline]
    #[must_use]
    pub const fn destination(&self) -> IpAddress {
        self.destination
    }

    /// Returns the source port.
    #[inline]
    #[must_use]
    pub const fn source_port(&self) -> u16 {
        self.source_port
    }

    /// Returns the destination port.
    #[inline]
    #[must_use]
    pub const fn destination_port(&self) -> u16 {
        self.destination_port
    }

    /// Returns the sequence number.
    #[inline]
    #[must_use]
    pub const fn sequence(&self) -> u32 {
        self.sequence
    }

    /// Returns the TCP flags octet.
    #[inline]
    #[must_use]
    pub const fn flags(&self) -> u8 {
        self.flags
    }

    /// Returns the application payload.
    #[inline]
    #[must_use]
    pub const fn payload(&self) -> &'a [u8] {
        self.payload
    }
}

/// One decoded UDP datagram.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
#[non_exhaustive]
pub struct UdpDatagram<'a> {
    source: IpAddress,
    destination: IpAddress,
    source_port: u16,
    destination_port: u16,
    payload: &'a [u8],
}

impl<'a> UdpDatagram<'a> {
    /// Returns the source address.
    #[inline]
    #[must_use]
    pub const fn source(&self) -> IpAddress {
        self.source
    }

    /// Returns the destination address.
    #[inline]
    #[must_use]
    pub const fn destination(&self) -> IpAddress {
        self.destination
    }

    /// Returns the source port.
    #[inline]
    #[must_use]
    pub const fn source_port(&self) -> u16 {
        self.source_port
    }

    /// Returns the destination port.
    #[inline]
    #[must_use]
    pub const fn destination_port(&self) -> u16 {
        self.destination_port
    }

    /// Returns the UDP payload.
    #[inline]
    #[must_use]
    pub const fn payload(&self) -> &'a [u8] {
        self.payload
    }
}

/// Decoded IP transport payload.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
#[non_exhaustive]
pub enum Transport<'a> {
    /// A TCP segment.
    Tcp(TcpSegment<'a>),
    /// A UDP datagram.
    Udp(UdpDatagram<'a>),
}

/// Decodes one captured frame into TCP or UDP transport metadata.
///
/// Non-IP frames, non-TCP/UDP protocols, and non-initial fragments return
/// `Ok(None)`. Malformed framing returns [`Error::InvalidCapture`].
///
/// # Errors
///
/// Returns [`Error::InvalidCapture`] for impossible header lengths or
/// truncated structural fields.
#[inline]
#[must_use = "the result must be handled"]
pub fn parse_transport(link_type: u16, data: &[u8]) -> Result<Option<Transport<'_>>, Error> {
    let Some(ip) = parse_ip(link_type, data)? else {
        return Ok(None);
    };
    if ip.fragmented {
        return Ok(None);
    }
    parse_transport_payload(&ip)
}

struct IpPayload<'a> {
    source: IpAddress,
    destination: IpAddress,
    protocol: u8,
    payload: &'a [u8],
    fragmented: bool,
}

fn parse_ip(link_type: u16, data: &[u8]) -> Result<Option<IpPayload<'_>>, Error> {
    match link_type {
        LINKTYPE_ETHERNET => parse_ethernet(data),
        LINKTYPE_LINUX_SLL => {
            if data.len() < 16 {
                return Err(Error::InvalidCapture);
            }
            let mut reader = Reader::new(data);
            reader.set_position(14)?;
            let ethertype = reader.read_u16_be()?;
            parse_ethertype(ethertype, reader)
        }
        LINKTYPE_LINUX_SLL2 => {
            if data.len() < 20 {
                return Err(Error::InvalidCapture);
            }
            let mut reader = Reader::new(data);
            let ethertype = reader.read_u16_be()?;
            reader.set_position(20)?;
            parse_ethertype(ethertype, reader)
        }
        LINKTYPE_RAW | LINKTYPE_RAW_IP | LINKTYPE_IPV4 | LINKTYPE_IPV6 => {
            let reader = Reader::new(data);
            let version = match link_type {
                LINKTYPE_IPV4 => 4,
                LINKTYPE_IPV6 => 6,
                _ => reader
                    .peek_u8()?
                    .checked_shr(4)
                    .ok_or(Error::InvalidCapture)?,
            };
            parse_ip_version(version, reader)
        }
        LINKTYPE_NULL | LINKTYPE_LOOP => {
            if data.len() < 4 {
                return Err(Error::InvalidCapture);
            }
            let mut reader = Reader::new(data);
            reader.set_position(4)?;
            let version = reader
                .peek_u8()?
                .checked_shr(4)
                .ok_or(Error::InvalidCapture)?;
            parse_ip_version(version, reader)
        }
        _ => Ok(None),
    }
}

fn parse_ethernet(data: &[u8]) -> Result<Option<IpPayload<'_>>, Error> {
    if data.len() < 14 {
        return Err(Error::InvalidCapture);
    }
    let mut reader = Reader::new(data);
    reader.read_bytes(12)?;
    let mut ethertype = reader.read_u16_be()?;
    let mut tags = 0_usize;
    while matches!(
        ethertype,
        ETHERTYPE_VLAN | ETHERTYPE_QINQ | ETHERTYPE_VLAN_9100
    ) {
        if tags >= 4 {
            return Err(Error::InvalidCapture);
        }
        tags = tags.checked_add(1).ok_or(Error::LengthOverflow)?;
        reader.read_bytes(2)?;
        ethertype = reader.read_u16_be()?;
    }
    parse_ethertype(ethertype, reader)
}

fn parse_ethertype(ethertype: u16, reader: Reader<'_>) -> Result<Option<IpPayload<'_>>, Error> {
    match ethertype {
        ETHERTYPE_IPV4 => parse_ip_version(4, reader),
        ETHERTYPE_IPV6 => parse_ip_version(6, reader),
        _ => Ok(None),
    }
}

fn parse_ip_version(version: u8, mut reader: Reader<'_>) -> Result<Option<IpPayload<'_>>, Error> {
    match version {
        4 => parse_ipv4(&mut reader),
        6 => parse_ipv6(&mut reader),
        _ => Ok(None),
    }
}

fn parse_ipv4<'a>(reader: &mut Reader<'a>) -> Result<Option<IpPayload<'a>>, Error> {
    let start = reader.position();
    let first = reader.read_u8()?;
    let header_len = usize::from(first & 0x0f)
        .checked_mul(4)
        .ok_or(Error::LengthOverflow)?;
    if header_len < IPV4_MIN_HEADER || first.checked_shr(4) != Some(4) {
        return Err(Error::InvalidCapture);
    }
    reader.read_u8()?;
    let total_len = usize::from(reader.read_u16_be()?);
    reader.read_u16_be()?;
    let fragment = reader.read_u16_be()?;
    reader.read_u8()?;
    let protocol = reader.read_u8()?;
    reader.read_u16_be()?;
    let source = ipv4_address(reader)?;
    let destination = ipv4_address(reader)?;

    let consumed = reader
        .position()
        .checked_sub(start)
        .ok_or(Error::Invariant)?;
    if consumed > header_len {
        return Err(Error::InvalidCapture);
    }
    reader.read_bytes(header_len.checked_sub(consumed).ok_or(Error::Invariant)?)?;

    if total_len < header_len {
        return Err(Error::InvalidCapture);
    }
    let available = reader.remaining();
    let payload_len = total_len
        .checked_sub(header_len)
        .ok_or(Error::Invariant)?
        .min(available);
    let payload = reader.read_bytes(payload_len)?;
    let fragmented = fragment & 0x3fff != 0;

    Ok(Some(IpPayload {
        source,
        destination,
        protocol,
        payload,
        fragmented,
    }))
}

fn parse_ipv6<'a>(reader: &mut Reader<'a>) -> Result<Option<IpPayload<'a>>, Error> {
    let start = reader.position();
    let first = reader.read_u8()?;
    if first.checked_shr(4) != Some(6) {
        return Err(Error::InvalidCapture);
    }
    reader.read_u8()?;
    reader.read_u16_be()?;
    let payload_len = usize::from(reader.read_u16_be()?);
    let mut next_header = reader.read_u8()?;
    reader.read_u8()?;
    let source = ipv6_address(reader)?;
    let destination = ipv6_address(reader)?;

    let packet_end = start
        .checked_add(IPV6_HEADER)
        .ok_or(Error::LengthOverflow)?
        .checked_add(payload_len)
        .ok_or(Error::LengthOverflow)?;
    let mut fragmented = false;
    let mut headers = 0_usize;
    while matches!(next_header, 0 | 43 | 44 | 51 | 60) {
        headers = headers.checked_add(1).ok_or(Error::LengthOverflow)?;
        if headers > 8 {
            return Err(Error::InvalidCapture);
        }
        match next_header {
            0 | 43 | 60 => {
                next_header = reader.read_u8()?;
                let length = usize::from(reader.read_u8()?)
                    .checked_add(1)
                    .ok_or(Error::LengthOverflow)?
                    .checked_mul(8)
                    .ok_or(Error::LengthOverflow)?;
                reader.read_bytes(length.checked_sub(2).ok_or(Error::Invariant)?)?;
            }
            44 => {
                next_header = reader.read_u8()?;
                reader.read_u8()?;
                let offset = reader.read_u16_be()?;
                reader.read_u32_be()?;
                fragmented = true;
                if offset & 0xfff8 != 0 {
                    // Non-initial fragment: transport headers are elsewhere.
                    return Ok(None);
                }
            }
            51 => {
                next_header = reader.read_u8()?;
                let length = usize::from(reader.read_u8()?)
                    .checked_add(2)
                    .ok_or(Error::LengthOverflow)?
                    .checked_mul(4)
                    .ok_or(Error::LengthOverflow)?;
                reader.read_bytes(length.checked_sub(2).ok_or(Error::Invariant)?)?;
            }
            _ => return Ok(None),
        }
    }

    let consumed = reader.position();
    if consumed > packet_end {
        return Err(Error::InvalidCapture);
    }
    let remaining_payload = packet_end
        .checked_sub(consumed)
        .ok_or(Error::Invariant)?
        .min(reader.remaining());
    let payload = reader.read_bytes(remaining_payload)?;

    Ok(Some(IpPayload {
        source,
        destination,
        protocol: next_header,
        payload,
        fragmented,
    }))
}

fn parse_transport_payload<'a>(ip: &IpPayload<'a>) -> Result<Option<Transport<'a>>, Error> {
    match ip.protocol {
        IP_PROTOCOL_TCP => parse_tcp(ip),
        IP_PROTOCOL_UDP => parse_udp(ip),
        _ => Ok(None),
    }
}

fn parse_tcp<'a>(ip: &IpPayload<'a>) -> Result<Option<Transport<'a>>, Error> {
    let mut reader = Reader::new(ip.payload);
    let source_port = reader.read_u16_be()?;
    let destination_port = reader.read_u16_be()?;
    let sequence = reader.read_u32_be()?;
    reader.read_u32_be()?;
    let offset = reader.read_u8()?;
    let flags = reader.read_u8()?;
    let header_len = usize::from(offset.checked_shr(4).ok_or(Error::InvalidCapture)?)
        .checked_mul(4)
        .ok_or(Error::LengthOverflow)?;
    if header_len < TCP_MIN_HEADER || header_len > ip.payload.len() {
        return Err(Error::InvalidCapture);
    }
    reader.read_u16_be()?;
    reader.read_u16_be()?;
    reader.read_u16_be()?;
    reader.set_position(header_len)?;
    let payload = reader.read_bytes(reader.remaining())?;

    Ok(Some(Transport::Tcp(TcpSegment {
        source: ip.source,
        destination: ip.destination,
        source_port,
        destination_port,
        sequence,
        flags,
        payload,
    })))
}

fn parse_udp<'a>(ip: &IpPayload<'a>) -> Result<Option<Transport<'a>>, Error> {
    let mut reader = Reader::new(ip.payload);
    let source_port = reader.read_u16_be()?;
    let destination_port = reader.read_u16_be()?;
    let length = usize::from(reader.read_u16_be()?);
    reader.read_u16_be()?;
    if length < UDP_HEADER || length > ip.payload.len() {
        return Err(Error::InvalidCapture);
    }
    let payload = reader.read_bytes(length.checked_sub(UDP_HEADER).ok_or(Error::Invariant)?)?;

    Ok(Some(Transport::Udp(UdpDatagram {
        source: ip.source,
        destination: ip.destination,
        source_port,
        destination_port,
        payload,
    })))
}

fn ipv4_address(reader: &mut Reader<'_>) -> Result<IpAddress, Error> {
    let bytes: [u8; 4] = reader
        .read_bytes(4)?
        .try_into()
        .map_err(|_error| Error::Invariant)?;
    Ok(IpAddress::V4(bytes))
}

fn ipv6_address(reader: &mut Reader<'_>) -> Result<IpAddress, Error> {
    let bytes: [u8; 16] = reader
        .read_bytes(16)?
        .try_into()
        .map_err(|_error| Error::Invariant)?;
    Ok(IpAddress::V6(bytes))
}

#[cfg(test)]
mod tests {
    #![allow(
        clippy::arithmetic_side_effects,
        clippy::expect_used,
        clippy::float_arithmetic,
        clippy::indexing_slicing,
        clippy::panic,
        clippy::std_instead_of_alloc,
        clippy::unwrap_used
    )]

    use super::{
        LINKTYPE_ETHERNET, LINKTYPE_LINUX_SLL, LINKTYPE_LINUX_SLL2, LINKTYPE_LOOP, LINKTYPE_RAW,
        Transport, parse_transport,
    };
    use crate::error::Error;
    use std::vec::Vec;

    fn ipv4_tcp(payload: &[u8]) -> Vec<u8> {
        let mut ethernet = Vec::new();
        ethernet.extend_from_slice(&[0_u8; 12]);
        ethernet.extend_from_slice(&0x0800_u16.to_be_bytes());
        let total = 20 + 20 + payload.len();
        ethernet.extend_from_slice(&[0x45, 0]);
        ethernet.extend_from_slice(&u16::try_from(total).unwrap().to_be_bytes());
        ethernet.extend_from_slice(&[0, 1, 0x40, 0, 64, 6]);
        ethernet.extend_from_slice(&[0, 0]);
        ethernet.extend_from_slice(&[192, 0, 2, 1]);
        ethernet.extend_from_slice(&[198, 51, 100, 2]);
        ethernet.extend_from_slice(&12_345_u16.to_be_bytes());
        ethernet.extend_from_slice(&443_u16.to_be_bytes());
        ethernet.extend_from_slice(&100_u32.to_be_bytes());
        ethernet.extend_from_slice(&0_u32.to_be_bytes());
        ethernet.extend_from_slice(&[0x50, 0x18]);
        ethernet.extend_from_slice(&[0x40, 0x00, 0, 0, 0, 0]);
        ethernet.extend_from_slice(payload);
        ethernet
    }

    #[test]
    fn decodes_ethernet_ipv4_tcp() {
        let frame = ipv4_tcp(b"hello");
        let Some(Transport::Tcp(segment)) = parse_transport(LINKTYPE_ETHERNET, &frame).unwrap()
        else {
            panic!("expected TCP");
        };
        assert_eq!(segment.source_port(), 12_345);
        assert_eq!(segment.destination_port(), 443);
        assert_eq!(segment.sequence(), 100);
        assert_eq!(segment.payload(), b"hello");
        assert_eq!(segment.source().as_bytes(), &[192, 0, 2, 1]);
        assert_eq!(segment.destination().as_bytes(), &[198, 51, 100, 2]);
    }

    #[test]
    fn decodes_vlan_and_linux_cooked_frames() {
        let frame = ipv4_tcp(b"x");
        let mut vlan = Vec::new();
        vlan.extend_from_slice(&frame[..12]);
        vlan.extend_from_slice(&0x8100_u16.to_be_bytes());
        vlan.extend_from_slice(&0_u16.to_be_bytes());
        vlan.extend_from_slice(&frame[12..]);
        assert!(matches!(
            parse_transport(LINKTYPE_ETHERNET, &vlan).unwrap(),
            Some(Transport::Tcp(_))
        ));

        let mut sll = Vec::new();
        sll.extend_from_slice(&[0_u8; 14]);
        sll.extend_from_slice(&0x0800_u16.to_be_bytes());
        sll.extend_from_slice(&frame[14..]);
        assert!(matches!(
            parse_transport(LINKTYPE_LINUX_SLL, &sll).unwrap(),
            Some(Transport::Tcp(_))
        ));

        let mut sll2 = Vec::new();
        sll2.extend_from_slice(&0x0800_u16.to_be_bytes());
        sll2.extend_from_slice(&[0_u8; 18]);
        sll2.extend_from_slice(&frame[14..]);
        assert!(matches!(
            parse_transport(LINKTYPE_LINUX_SLL2, &sll2).unwrap(),
            Some(Transport::Tcp(_))
        ));
    }

    #[test]
    fn decodes_raw_and_loopback_ipv4() {
        let frame = ipv4_tcp(b"raw");
        let raw = &frame[14..];
        assert!(matches!(
            parse_transport(LINKTYPE_RAW, raw).unwrap(),
            Some(Transport::Tcp(_))
        ));
        let mut loopback = Vec::new();
        loopback.extend_from_slice(&2_u32.to_be_bytes());
        loopback.extend_from_slice(raw);
        assert!(matches!(
            parse_transport(LINKTYPE_LOOP, &loopback).unwrap(),
            Some(Transport::Tcp(_))
        ));
    }

    #[test]
    fn decodes_ipv6_udp() {
        let mut frame = Vec::new();
        frame.extend_from_slice(&[0_u8; 12]);
        frame.extend_from_slice(&0x86dd_u16.to_be_bytes());
        frame.extend_from_slice(&[0x60, 0, 0, 0]);
        frame.extend_from_slice(&(8_u16 + 3).to_be_bytes());
        frame.extend_from_slice(&[17, 64]);
        frame.extend_from_slice(&[0x20, 1, 0x0d, 0xb8, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 1]);
        frame.extend_from_slice(&[0x20, 1, 0x0d, 0xb8, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 2]);
        frame.extend_from_slice(&53_u16.to_be_bytes());
        frame.extend_from_slice(&53_000_u16.to_be_bytes());
        frame.extend_from_slice(&11_u16.to_be_bytes());
        frame.extend_from_slice(&[0, 0]);
        frame.extend_from_slice(b"dns");
        let Some(Transport::Udp(datagram)) = parse_transport(LINKTYPE_ETHERNET, &frame).unwrap()
        else {
            panic!("expected UDP");
        };
        assert_eq!(datagram.payload(), b"dns");
        assert_eq!(datagram.source_port(), 53);
    }

    #[test]
    fn rejects_malformed_transport_framing() {
        assert_eq!(
            parse_transport(LINKTYPE_ETHERNET, &[]).unwrap_err(),
            Error::InvalidCapture
        );
        let mut frame = ipv4_tcp(b"x");
        frame[16] = 0;
        frame[17] = 4;
        assert_eq!(
            parse_transport(LINKTYPE_ETHERNET, &frame).unwrap_err(),
            Error::InvalidCapture
        );
    }
}
