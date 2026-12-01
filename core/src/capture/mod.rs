//! Bounded `pcap` and `pcapng` import framing.
//!
//! The reader yields borrowed packet records with link type and interface
//! metadata. It performs no I/O and no allocation; the host owns file access
//! and evidence extraction. Malformed block lengths, truncated records, and
//! unsupported byte-order magic are rejected instead of guessed.

pub mod link;

use crate::bytes::Reader;
use crate::error::Error;

/// Fixed number of `pcapng` interfaces accepted per section.
pub const MAX_CAPTURE_INTERFACES: usize = 16;
/// Maximum captured bytes yielded by one packet.
pub const MAX_CAPTURE_PACKET_BYTES: usize = 262_144;
/// Maximum `pcapng` block body accepted by the reader.
pub const MAX_CAPTURE_BLOCK_BYTES: usize = 16 * 1024 * 1024;

const PCAP_HEADER_BYTES: usize = 24;
const PCAP_RECORD_HEADER_BYTES: usize = 16;
const PCAPNG_BLOCK_HEADER_BYTES: usize = 8;
const PCAPNG_SHB_MIN_BYTES: usize = 28;

const PCAPNG_SHB: u32 = 0x0a0d_0d0a;
const PCAPNG_IDB: u32 = 1;
const PCAPNG_PB: u32 = 2;
const PCAPNG_SPB: u32 = 3;
const PCAPNG_EPB: u32 = 6;
const PCAPNG_BYTE_ORDER_MAGIC: u32 = 0x1a2b_3c4d;

/// Capture container format.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
#[non_exhaustive]
pub enum CaptureFormat {
    /// Classic libpcap capture.
    Pcap,
    /// `pcapng` block capture.
    PcapNg,
}

impl CaptureFormat {
    /// Returns the stable lowercase name.
    #[inline]
    #[must_use]
    pub const fn as_str(self) -> &'static str {
        match self {
            Self::Pcap => "pcap",
            Self::PcapNg => "pcapng",
        }
    }
}

/// One captured packet record.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
#[non_exhaustive]
pub struct CapturePacket<'a> {
    interface: u32,
    link_type: u16,
    captured_len: u32,
    original_len: u32,
    data: &'a [u8],
}

impl<'a> CapturePacket<'a> {
    /// Returns the `pcapng` interface id (`0` for classic `pcap`).
    #[inline]
    #[must_use]
    pub const fn interface(&self) -> u32 {
        self.interface
    }

    /// Returns the link-layer type.
    #[inline]
    #[must_use]
    pub const fn link_type(&self) -> u16 {
        self.link_type
    }

    /// Returns the number of captured bytes.
    #[inline]
    #[must_use]
    pub const fn captured_len(&self) -> u32 {
        self.captured_len
    }

    /// Returns the original on-wire packet length.
    #[inline]
    #[must_use]
    pub const fn original_len(&self) -> u32 {
        self.original_len
    }

    /// Returns `true` when the capture record was truncated by the snap length.
    #[inline]
    #[must_use]
    pub const fn truncated(&self) -> bool {
        self.captured_len < self.original_len
    }

    /// Returns the captured frame bytes.
    #[inline]
    #[must_use]
    pub const fn data(&self) -> &'a [u8] {
        self.data
    }
}

/// Bounded capture-file iterator.
#[derive(Debug)]
#[non_exhaustive]
pub struct CaptureReader<'a> {
    data: &'a [u8],
    offset: usize,
    format: CaptureFormat,
    byte_order: ByteOrder,
    link_type: u16,
    snap_len: u32,
    interfaces: [u16; MAX_CAPTURE_INTERFACES],
    interface_snap_lens: [u32; MAX_CAPTURE_INTERFACES],
    interface_count: usize,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum ByteOrder {
    Little,
    Big,
}

impl ByteOrder {
    #[inline]
    const fn u16(self, bytes: [u8; 2]) -> u16 {
        match self {
            Self::Little => u16::from_le_bytes(bytes),
            Self::Big => u16::from_be_bytes(bytes),
        }
    }

    #[inline]
    const fn u32(self, bytes: [u8; 4]) -> u32 {
        match self {
            Self::Little => u32::from_le_bytes(bytes),
            Self::Big => u32::from_be_bytes(bytes),
        }
    }
}

impl<'a> CaptureReader<'a> {
    /// Opens a capture from borrowed bytes.
    ///
    /// # Errors
    ///
    /// Returns [`Error::InvalidCapture`] for unknown magic, invalid global
    /// headers, or an invalid first `pcapng` section.
    #[inline]
    #[must_use = "the result must be handled"]
    pub fn new(data: &'a [u8]) -> Result<Self, Error> {
        if data.len() >= 4 && data.get(..4) == Some(PCAPNG_SHB.to_be_bytes().as_slice()) {
            let mut reader = Self {
                data,
                offset: 0,
                format: CaptureFormat::PcapNg,
                byte_order: ByteOrder::Little,
                link_type: 0,
                snap_len: 0,
                interfaces: [0; MAX_CAPTURE_INTERFACES],
                interface_snap_lens: [0; MAX_CAPTURE_INTERFACES],
                interface_count: 0,
            };
            reader.read_section_header()?;
            return Ok(reader);
        }

        if data.len() < PCAP_HEADER_BYTES {
            return Err(Error::InvalidCapture);
        }
        let magic: [u8; 4] = data
            .get(..4)
            .ok_or(Error::Truncated)?
            .try_into()
            .map_err(|_error| Error::Invariant)?;
        let byte_order = match magic {
            [0xa1, 0xb2, 0xc3, 0xd4] | [0xa1, 0xb2, 0x3c, 0x4d] => ByteOrder::Big,
            [0xd4, 0xc3, 0xb2, 0xa1] | [0x4d, 0x3c, 0xb2, 0xa1] => ByteOrder::Little,
            _ => return Err(Error::InvalidCapture),
        };
        let mut reader = Reader::new(data);
        reader.set_position(4)?;
        let major = byte_order.u16(read_pair(&mut reader)?);
        if major != 2 {
            return Err(Error::InvalidCapture);
        }
        reader.read_bytes(2)?;
        reader.read_bytes(8)?;
        let snap_len = byte_order.u32(read_quad(&mut reader)?);
        let network = byte_order.u32(read_quad(&mut reader)?);
        let link_type =
            u16::try_from(network & 0x0000_ffff).map_err(|_error| Error::InvalidCapture)?;

        Ok(Self {
            data,
            offset: PCAP_HEADER_BYTES,
            format: CaptureFormat::Pcap,
            byte_order,
            link_type,
            snap_len,
            interfaces: [0; MAX_CAPTURE_INTERFACES],
            interface_snap_lens: [0; MAX_CAPTURE_INTERFACES],
            interface_count: 0,
        })
    }

    /// Returns the container format.
    #[inline]
    #[must_use]
    pub const fn format(&self) -> CaptureFormat {
        self.format
    }

    /// Returns the number of bytes consumed.
    #[inline]
    #[must_use]
    pub const fn position(&self) -> usize {
        self.offset
    }

    /// Returns the next packet record, or `None` at clean end of file.
    ///
    /// # Errors
    ///
    /// Returns [`Error::InvalidCapture`] for malformed records, impossible
    /// lengths, or a truncated block that is not a clean EOF.
    #[inline]
    #[must_use = "the result must be handled"]
    pub fn next_packet(&mut self) -> Result<Option<CapturePacket<'a>>, Error> {
        match self.format {
            CaptureFormat::Pcap => self.next_pcap_packet(),
            CaptureFormat::PcapNg => self.next_pcapng_packet(),
        }
    }

    fn next_pcap_packet(&mut self) -> Result<Option<CapturePacket<'a>>, Error> {
        if self.offset == self.data.len() {
            return Ok(None);
        }
        let remaining = self
            .data
            .len()
            .checked_sub(self.offset)
            .ok_or(Error::Invariant)?;
        if remaining < PCAP_RECORD_HEADER_BYTES {
            return Err(Error::InvalidCapture);
        }
        let header = self.read_at(self.offset, PCAP_RECORD_HEADER_BYTES)?;
        let mut reader = Reader::new(header);
        reader.read_bytes(8)?;
        let captured_len = self.byte_order.u32(read_quad(&mut reader)?);
        let original_len = self.byte_order.u32(read_quad(&mut reader)?);
        if captured_len > self.snap_len && self.snap_len != 0 {
            return Err(Error::InvalidCapture);
        }
        let captured = usize::try_from(captured_len).map_err(|_error| Error::InvalidCapture)?;
        if captured > MAX_CAPTURE_PACKET_BYTES {
            return Err(Error::LimitExceeded);
        }
        let start = self
            .offset
            .checked_add(PCAP_RECORD_HEADER_BYTES)
            .ok_or(Error::LengthOverflow)?;
        let end = start.checked_add(captured).ok_or(Error::LengthOverflow)?;
        let data = self.data.get(start..end).ok_or(Error::InvalidCapture)?;
        self.offset = end;

        Ok(Some(CapturePacket {
            interface: 0,
            link_type: self.link_type,
            captured_len,
            original_len,
            data,
        }))
    }

    fn next_pcapng_packet(&mut self) -> Result<Option<CapturePacket<'a>>, Error> {
        while self.offset < self.data.len() {
            if self.remaining()? < PCAPNG_BLOCK_HEADER_BYTES {
                return Err(Error::InvalidCapture);
            }
            let block_type_bytes = self.read_at(self.offset, 4)?;
            let raw_block_type: [u8; 4] = block_type_bytes
                .try_into()
                .map_err(|_error| Error::Invariant)?;
            if raw_block_type == PCAPNG_SHB.to_be_bytes() {
                self.read_section_header()?;
                continue;
            }
            let block_type = self.byte_order.u32(raw_block_type);

            let total_len = self.read_block_total_len()?;
            if total_len < 12 || total_len % 4 != 0 {
                return Err(Error::InvalidCapture);
            }
            let total = usize::try_from(total_len).map_err(|_error| Error::InvalidCapture)?;
            if total > MAX_CAPTURE_BLOCK_BYTES {
                return Err(Error::LimitExceeded);
            }
            let block_end = self
                .offset
                .checked_add(total)
                .ok_or(Error::LengthOverflow)?;
            if block_end > self.data.len() {
                return Err(Error::InvalidCapture);
            }
            let body_start = self
                .offset
                .checked_add(PCAPNG_BLOCK_HEADER_BYTES)
                .ok_or(Error::LengthOverflow)?;
            let body_end = block_end.checked_sub(4).ok_or(Error::LengthOverflow)?;
            let body = self
                .data
                .get(body_start..body_end)
                .ok_or(Error::InvalidCapture)?;
            let trailer = self.read_u32_at(body_end)?;
            if trailer != total_len {
                return Err(Error::InvalidCapture);
            }

            let packet = match block_type {
                PCAPNG_IDB => {
                    self.read_interface(body)?;
                    None
                }
                PCAPNG_EPB => self.read_enhanced_packet(body)?,
                PCAPNG_SPB => self.read_simple_packet(body)?,
                PCAPNG_PB => self.read_obsolete_packet(body)?,
                _ => None,
            };
            self.offset = block_end;
            if let Some(packet) = packet {
                return Ok(Some(packet));
            }
        }

        Ok(None)
    }

    fn read_section_header(&mut self) -> Result<(), Error> {
        if self.remaining()? < PCAPNG_SHB_MIN_BYTES {
            return Err(Error::InvalidCapture);
        }
        let block_type = self.read_u32_at(self.offset)?;
        if block_type != PCAPNG_SHB {
            return Err(Error::InvalidCapture);
        }
        let magic_bytes =
            self.read_at(self.offset.checked_add(8).ok_or(Error::LengthOverflow)?, 4)?;
        let magic = u32::from_be_bytes(magic_bytes.try_into().map_err(|_error| Error::Invariant)?);
        self.byte_order = if magic == PCAPNG_BYTE_ORDER_MAGIC {
            ByteOrder::Big
        } else if magic.swap_bytes() == PCAPNG_BYTE_ORDER_MAGIC {
            ByteOrder::Little
        } else {
            return Err(Error::InvalidCapture);
        };

        let total_len = self.read_block_total_len()?;
        if total_len < 28 || total_len % 4 != 0 {
            return Err(Error::InvalidCapture);
        }
        let total = usize::try_from(total_len).map_err(|_error| Error::InvalidCapture)?;
        if total > MAX_CAPTURE_BLOCK_BYTES {
            return Err(Error::LimitExceeded);
        }
        let block_end = self
            .offset
            .checked_add(total)
            .ok_or(Error::LengthOverflow)?;
        if block_end > self.data.len() {
            return Err(Error::InvalidCapture);
        }
        let body_start = self
            .offset
            .checked_add(PCAPNG_BLOCK_HEADER_BYTES)
            .ok_or(Error::LengthOverflow)?;
        let body_end = block_end.checked_sub(4).ok_or(Error::LengthOverflow)?;
        let body = self
            .data
            .get(body_start..body_end)
            .ok_or(Error::InvalidCapture)?;
        if body.len() < 16 {
            return Err(Error::InvalidCapture);
        }
        let mut reader = Reader::new(body);
        let magic = self.byte_order.u32(read_quad(&mut reader)?);
        if magic != PCAPNG_BYTE_ORDER_MAGIC {
            return Err(Error::InvalidCapture);
        }
        let major = self.byte_order.u16(read_pair(&mut reader)?);
        let minor = self.byte_order.u16(read_pair(&mut reader)?);
        if major != 1 || minor != 0 {
            return Err(Error::InvalidCapture);
        }
        reader.read_bytes(8)?;
        let trailer = self.read_u32_at(body_end)?;
        if trailer != total_len {
            return Err(Error::InvalidCapture);
        }

        self.interfaces = [0; MAX_CAPTURE_INTERFACES];
        self.interface_snap_lens = [0; MAX_CAPTURE_INTERFACES];
        self.interface_count = 0;
        self.offset = block_end;

        Ok(())
    }

    fn read_interface(&mut self, body: &[u8]) -> Result<(), Error> {
        if body.len() < 8 {
            return Err(Error::InvalidCapture);
        }
        if self.interface_count >= MAX_CAPTURE_INTERFACES {
            return Err(Error::LimitExceeded);
        }
        let mut reader = Reader::new(body);
        let link_type = self.byte_order.u16(read_pair(&mut reader)?);
        reader.read_bytes(2)?;
        let snap_len = self.byte_order.u32(read_quad(&mut reader)?);
        let index = self.interface_count;
        if let Some(slot) = self.interfaces.get_mut(index) {
            *slot = link_type;
        }
        if let Some(slot) = self.interface_snap_lens.get_mut(index) {
            *slot = snap_len;
        }
        self.interface_count = index.checked_add(1).ok_or(Error::LengthOverflow)?;

        Ok(())
    }

    fn read_enhanced_packet(&self, body: &'a [u8]) -> Result<Option<CapturePacket<'a>>, Error> {
        if body.len() < 20 {
            return Err(Error::InvalidCapture);
        }
        let mut reader = Reader::new(body);
        let interface = self.byte_order.u32(read_quad(&mut reader)?);
        reader.read_bytes(8)?;
        let captured_len = self.byte_order.u32(read_quad(&mut reader)?);
        let original_len = self.byte_order.u32(read_quad(&mut reader)?);
        let (link_type, snap_len) = self.interface(interface)?;
        let captured = usize::try_from(captured_len).map_err(|_error| Error::InvalidCapture)?;
        if captured > MAX_CAPTURE_PACKET_BYTES {
            return Err(Error::LimitExceeded);
        }
        if snap_len != 0 && captured > usize::try_from(snap_len).unwrap_or(usize::MAX) {
            return Err(Error::InvalidCapture);
        }
        let start = body
            .len()
            .checked_sub(reader.remaining())
            .ok_or(Error::Invariant)?;
        let end = start.checked_add(captured).ok_or(Error::LengthOverflow)?;
        let data = body.get(start..end).ok_or(Error::InvalidCapture)?;

        Ok(Some(CapturePacket {
            interface,
            link_type,
            captured_len,
            original_len,
            data,
        }))
    }

    fn read_simple_packet(&self, body: &'a [u8]) -> Result<Option<CapturePacket<'a>>, Error> {
        if body.len() < 4 {
            return Err(Error::InvalidCapture);
        }
        let mut reader = Reader::new(body);
        let original_len = self.byte_order.u32(read_quad(&mut reader)?);
        let (link_type, snap_len) = self.interface(0)?;
        let available = body.len().checked_sub(4).ok_or(Error::Invariant)?;
        let limit = usize::try_from(original_len).map_err(|_error| Error::InvalidCapture)?;
        let cap = if snap_len == 0 {
            limit
        } else {
            usize::try_from(snap_len).unwrap_or(usize::MAX)
        };
        let captured = available.min(limit).min(cap);
        if captured > MAX_CAPTURE_PACKET_BYTES {
            return Err(Error::LimitExceeded);
        }
        let data = reader.read_bytes(captured)?;

        Ok(Some(CapturePacket {
            interface: 0,
            link_type,
            captured_len: u32::try_from(captured).map_err(|_error| Error::InvalidCapture)?,
            original_len,
            data,
        }))
    }

    fn read_obsolete_packet(&self, body: &'a [u8]) -> Result<Option<CapturePacket<'a>>, Error> {
        if body.len() < 20 {
            return Err(Error::InvalidCapture);
        }
        let mut reader = Reader::new(body);
        let interface = u32::from(self.byte_order.u16(read_pair(&mut reader)?));
        reader.read_bytes(2)?;
        reader.read_bytes(8)?;
        let captured_len = self.byte_order.u32(read_quad(&mut reader)?);
        let original_len = self.byte_order.u32(read_quad(&mut reader)?);
        let (link_type, snap_len) = self.interface(interface)?;
        let captured = usize::try_from(captured_len).map_err(|_error| Error::InvalidCapture)?;
        if captured > MAX_CAPTURE_PACKET_BYTES {
            return Err(Error::LimitExceeded);
        }
        if snap_len != 0 && captured > usize::try_from(snap_len).unwrap_or(usize::MAX) {
            return Err(Error::InvalidCapture);
        }
        let data = reader.read_bytes(captured)?;

        Ok(Some(CapturePacket {
            interface,
            link_type,
            captured_len,
            original_len,
            data,
        }))
    }

    fn interface(&self, interface: u32) -> Result<(u16, u32), Error> {
        let index = usize::try_from(interface).map_err(|_error| Error::InvalidCapture)?;
        let link_type = *self.interfaces.get(index).ok_or(Error::InvalidCapture)?;
        let snap_len = *self
            .interface_snap_lens
            .get(index)
            .ok_or(Error::InvalidCapture)?;
        if index >= self.interface_count {
            return Err(Error::InvalidCapture);
        }

        Ok((link_type, snap_len))
    }

    fn remaining(&self) -> Result<usize, Error> {
        self.data
            .len()
            .checked_sub(self.offset)
            .ok_or(Error::Invariant)
    }

    fn read_at(&self, offset: usize, length: usize) -> Result<&'a [u8], Error> {
        let end = offset.checked_add(length).ok_or(Error::LengthOverflow)?;
        self.data.get(offset..end).ok_or(Error::InvalidCapture)
    }

    fn read_u32_at(&self, offset: usize) -> Result<u32, Error> {
        let bytes: [u8; 4] = self
            .read_at(offset, 4)?
            .try_into()
            .map_err(|_error| Error::Invariant)?;
        Ok(self.byte_order.u32(bytes))
    }

    fn read_block_total_len(&self) -> Result<u32, Error> {
        let bytes: [u8; 4] = self
            .read_at(self.offset.checked_add(4).ok_or(Error::LengthOverflow)?, 4)?
            .try_into()
            .map_err(|_error| Error::Invariant)?;
        Ok(self.byte_order.u32(bytes))
    }
}

fn read_pair(reader: &mut Reader<'_>) -> Result<[u8; 2], Error> {
    reader
        .read_bytes(2)?
        .try_into()
        .map_err(|_error| Error::Invariant)
}

fn read_quad(reader: &mut Reader<'_>) -> Result<[u8; 4], Error> {
    reader
        .read_bytes(4)?
        .try_into()
        .map_err(|_error| Error::Invariant)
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

    use super::{CaptureFormat, CaptureReader};
    use crate::error::Error;
    use std::vec::Vec;

    fn pcap(packets: &[&[u8]], little: bool) -> Vec<u8> {
        let mut output = Vec::new();
        if little {
            output.extend_from_slice(&[0xd4, 0xc3, 0xb2, 0xa1]);
            output.extend_from_slice(&2_u16.to_le_bytes());
            output.extend_from_slice(&4_u16.to_le_bytes());
            output.extend_from_slice(&0_i32.to_le_bytes());
            output.extend_from_slice(&0_u32.to_le_bytes());
            output.extend_from_slice(&65_535_u32.to_le_bytes());
            output.extend_from_slice(&1_u32.to_le_bytes());
        } else {
            output.extend_from_slice(&[0xa1, 0xb2, 0xc3, 0xd4]);
            output.extend_from_slice(&2_u16.to_be_bytes());
            output.extend_from_slice(&4_u16.to_be_bytes());
            output.extend_from_slice(&0_i32.to_be_bytes());
            output.extend_from_slice(&0_u32.to_be_bytes());
            output.extend_from_slice(&65_535_u32.to_be_bytes());
            output.extend_from_slice(&1_u32.to_be_bytes());
        }
        for packet in packets {
            let length = u32::try_from(packet.len()).unwrap();
            if little {
                output.extend_from_slice(&0_u32.to_le_bytes());
                output.extend_from_slice(&0_u32.to_le_bytes());
                output.extend_from_slice(&length.to_le_bytes());
                output.extend_from_slice(&length.to_le_bytes());
            } else {
                output.extend_from_slice(&0_u32.to_be_bytes());
                output.extend_from_slice(&0_u32.to_be_bytes());
                output.extend_from_slice(&length.to_be_bytes());
                output.extend_from_slice(&length.to_be_bytes());
            }
            output.extend_from_slice(packet);
        }
        output
    }

    fn section(little: bool) -> Vec<u8> {
        let mut output = Vec::new();
        output.extend_from_slice(&0x0a0d_0d0a_u32.to_be_bytes());
        let total = 28_u32;
        if little {
            output.extend_from_slice(&total.to_le_bytes());
            output.extend_from_slice(&0x1a2b_3c4d_u32.to_le_bytes());
            output.extend_from_slice(&1_u16.to_le_bytes());
            output.extend_from_slice(&0_u16.to_le_bytes());
            output.extend_from_slice(&(-1_i64).to_le_bytes());
        } else {
            output.extend_from_slice(&total.to_be_bytes());
            output.extend_from_slice(&0x1a2b_3c4d_u32.to_be_bytes());
            output.extend_from_slice(&1_u16.to_be_bytes());
            output.extend_from_slice(&0_u16.to_be_bytes());
            output.extend_from_slice(&(-1_i64).to_be_bytes());
        }
        if little {
            output.extend_from_slice(&total.to_le_bytes());
        } else {
            output.extend_from_slice(&total.to_be_bytes());
        }
        output
    }

    fn interface(little: bool) -> Vec<u8> {
        let mut output = Vec::new();
        if little {
            output.extend_from_slice(&1_u32.to_le_bytes());
        } else {
            output.extend_from_slice(&1_u32.to_be_bytes());
        }
        let total = 20_u32;
        if little {
            output.extend_from_slice(&total.to_le_bytes());
            output.extend_from_slice(&1_u16.to_le_bytes());
            output.extend_from_slice(&0_u16.to_le_bytes());
            output.extend_from_slice(&65_535_u32.to_le_bytes());
        } else {
            output.extend_from_slice(&total.to_be_bytes());
            output.extend_from_slice(&1_u16.to_be_bytes());
            output.extend_from_slice(&0_u16.to_be_bytes());
            output.extend_from_slice(&65_535_u32.to_be_bytes());
        }
        if little {
            output.extend_from_slice(&total.to_le_bytes());
        } else {
            output.extend_from_slice(&total.to_be_bytes());
        }
        output
    }

    fn enhanced(packet: &[u8], little: bool) -> Vec<u8> {
        let mut output = Vec::new();
        if little {
            output.extend_from_slice(&6_u32.to_le_bytes());
        } else {
            output.extend_from_slice(&6_u32.to_be_bytes());
        }
        let padded = (packet.len() + 3) & !3;
        let total = u32::try_from(32 + padded).unwrap();
        if little {
            output.extend_from_slice(&total.to_le_bytes());
            output.extend_from_slice(&0_u32.to_le_bytes());
            output.extend_from_slice(&0_u64.to_le_bytes());
            output.extend_from_slice(&u32::try_from(packet.len()).unwrap().to_le_bytes());
            output.extend_from_slice(&u32::try_from(packet.len()).unwrap().to_le_bytes());
        } else {
            output.extend_from_slice(&total.to_be_bytes());
            output.extend_from_slice(&0_u32.to_be_bytes());
            output.extend_from_slice(&0_u64.to_be_bytes());
            output.extend_from_slice(&u32::try_from(packet.len()).unwrap().to_be_bytes());
            output.extend_from_slice(&u32::try_from(packet.len()).unwrap().to_be_bytes());
        }
        output.extend_from_slice(packet);
        output.resize(output.len() + (padded - packet.len()), 0);
        if little {
            output.extend_from_slice(&total.to_le_bytes());
        } else {
            output.extend_from_slice(&total.to_be_bytes());
        }
        output
    }

    #[test]
    fn reads_classic_pcap_in_both_byte_orders() {
        for little in [true, false] {
            let data = pcap(&[&[1, 2, 3, 4]], little);
            let mut reader = CaptureReader::new(&data).unwrap();
            assert_eq!(reader.format(), CaptureFormat::Pcap);
            let packet = reader.next_packet().unwrap().unwrap();
            assert_eq!(packet.interface(), 0);
            assert_eq!(packet.link_type(), 1);
            assert_eq!(packet.captured_len(), 4);
            assert_eq!(packet.original_len(), 4);
            assert_eq!(packet.data(), &[1, 2, 3, 4]);
            assert!(reader.next_packet().unwrap().is_none());
        }
    }

    #[test]
    fn reads_pcapng_sections_and_packets() {
        for little in [true, false] {
            let mut data = section(little);
            data.extend_from_slice(&interface(little));
            data.extend_from_slice(&enhanced(&[9, 8, 7], little));
            let mut reader = CaptureReader::new(&data).unwrap();
            assert_eq!(reader.format(), CaptureFormat::PcapNg);
            let packet = reader.next_packet().unwrap().unwrap();
            assert_eq!(packet.link_type(), 1);
            assert_eq!(packet.data(), &[9, 8, 7]);
            assert!(reader.next_packet().unwrap().is_none());
        }
    }

    #[test]
    fn rejects_malformed_capture_framing() {
        assert_eq!(CaptureReader::new(&[]).unwrap_err(), Error::InvalidCapture);
        assert_eq!(
            CaptureReader::new(&[0, 1, 2, 3, 4, 5]).unwrap_err(),
            Error::InvalidCapture
        );
        let mut data = pcap(&[&[1, 2, 3]], true);
        let last = data.len() - 1;
        data.truncate(last);
        let mut reader = CaptureReader::new(&data).unwrap();
        assert!(reader.next_packet().is_err());
    }

    #[test]
    fn rejects_bad_pcapng_block_lengths() {
        let mut data = section(true);
        data.extend_from_slice(&interface(true));
        let start = data.len();
        data.extend_from_slice(&enhanced(&[1, 2, 3], true));
        data[start + 4] = 0xff;
        let mut reader = CaptureReader::new(&data).unwrap();
        assert!(reader.next_packet().is_err());
    }
}
