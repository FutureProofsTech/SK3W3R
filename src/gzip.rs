//! Bounded gzip/DEFLATE decompression.
//!
//! Concatenated gzip members are accepted. Output, member count, and trailing
//! padding are bounded by the caller; every member's gzip CRC32/ISIZE trailer
//! is verified. No external crates or native code.

/// Maximum output accepted by [`gunzip`] when no smaller cap is supplied.
pub const DEFAULT_MAX_GZIP_OUTPUT: usize = 256 * 1024 * 1024;
/// Maximum concatenated gzip members accepted by [`gunzip`].
pub const MAX_GZIP_MEMBERS: usize = 1_024;

const MAX_BITS: usize = 15;
const END_OF_BLOCK: u16 = 256;

const LENGTH_BASE: [u16; 29] = [
    3, 4, 5, 6, 7, 8, 9, 10, 11, 13, 15, 17, 19, 23, 27, 31, 35, 43, 51, 59, 67, 83, 99, 115, 131,
    163, 195, 227, 258,
];
const LENGTH_EXTRA: [u8; 29] = [
    0, 0, 0, 0, 0, 0, 0, 0, 1, 1, 1, 1, 2, 2, 2, 2, 3, 3, 3, 3, 4, 4, 4, 4, 5, 5, 5, 5, 0,
];
const DISTANCE_BASE: [u16; 30] = [
    1, 2, 3, 4, 5, 7, 9, 13, 17, 25, 33, 49, 65, 97, 129, 193, 257, 385, 513, 769, 1025, 1537,
    2049, 3073, 4097, 6145, 8193, 12289, 16385, 24577,
];
const DISTANCE_EXTRA: [u8; 30] = [
    0, 0, 0, 0, 1, 1, 2, 2, 3, 3, 4, 4, 5, 5, 6, 6, 7, 7, 8, 8, 9, 9, 10, 10, 11, 11, 12, 12, 13,
    13,
];
const CODE_LENGTH_ORDER: [usize; 19] = [
    16, 17, 18, 0, 8, 7, 9, 6, 10, 5, 11, 4, 12, 3, 13, 2, 14, 1, 15,
];

/// Gzip/DEFLATE failure.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
#[non_exhaustive]
pub enum GzipError {
    /// The gzip header or member framing is invalid.
    InvalidHeader,
    /// The DEFLATE stream is invalid.
    InvalidDeflate,
    /// The input ended before a complete member.
    Truncated,
    /// The gzip CRC32 or ISIZE check failed.
    Checksum,
    /// The output cap was exceeded.
    LimitExceeded,
    /// A gzip feature is not supported.
    Unsupported,
}

impl std::fmt::Display for GzipError {
    #[inline]
    fn fmt(&self, formatter: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        let message = match self {
            Self::InvalidHeader => "invalid gzip header",
            Self::InvalidDeflate => "invalid DEFLATE stream",
            Self::Truncated => "truncated gzip stream",
            Self::Checksum => "gzip checksum mismatch",
            Self::LimitExceeded => "gzip output limit exceeded",
            Self::Unsupported => "unsupported gzip feature",
        };
        formatter.write_str(message)
    }
}

impl std::error::Error for GzipError {}

/// Decompresses concatenated gzip members with a caller-provided output cap.
///
/// Trailing zero bytes after the last member are accepted as padding. Any other
/// trailing bytes are rejected. Each member's CRC32 and ISIZE are verified.
///
/// # Errors
///
/// Returns [`GzipError`] for malformed headers/DEFLATE, truncated input,
/// checksum mismatch, too many members, or output above `max_output`.
#[inline]
#[must_use = "the result must be handled"]
pub fn gunzip(data: &[u8], max_output: usize) -> Result<Vec<u8>, GzipError> {
    let mut output = Vec::new();
    let mut offset = 0_usize;
    let mut members = 0_usize;
    while offset < data.len() {
        let remaining = data.get(offset..).ok_or(GzipError::Truncated)?;
        if remaining.iter().all(|byte| *byte == 0) {
            break;
        }
        if members >= MAX_GZIP_MEMBERS {
            return Err(GzipError::LimitExceeded);
        }
        let cap = max_output
            .checked_sub(output.len())
            .ok_or(GzipError::LimitExceeded)?;
        let (member, consumed) = gunzip_member(remaining, cap)?;
        output.extend_from_slice(&member);
        offset = offset.checked_add(consumed).ok_or(GzipError::Truncated)?;
        members = members.checked_add(1).ok_or(GzipError::LimitExceeded)?;
    }
    if members == 0 {
        return Err(GzipError::Truncated);
    }
    Ok(output)
}

fn gunzip_member(data: &[u8], max_output: usize) -> Result<(Vec<u8>, usize), GzipError> {
    if data.len() < 18 {
        return Err(GzipError::Truncated);
    }
    if data.get(..2) != Some(&[0x1f, 0x8b][..]) {
        return Err(GzipError::InvalidHeader);
    }
    if data.get(2).copied() != Some(8) {
        return Err(GzipError::Unsupported);
    }
    let flags = data.get(3).copied().ok_or(GzipError::Truncated)?;
    if flags & 0xe0 != 0 {
        return Err(GzipError::Unsupported);
    }
    let mut offset = 10_usize;
    if flags & 0x04 != 0 {
        let extra_length = read_u16_le(data, offset)?;
        offset = offset
            .checked_add(2)
            .and_then(|value| value.checked_add(usize::from(extra_length)))
            .ok_or(GzipError::Truncated)?;
    }
    if flags & 0x08 != 0 {
        offset = skip_c_string(data, offset)?;
    }
    if flags & 0x10 != 0 {
        offset = skip_c_string(data, offset)?;
    }
    if flags & 0x02 != 0 {
        offset = offset.checked_add(2).ok_or(GzipError::Truncated)?;
    }
    if offset >= data.len() {
        return Err(GzipError::Truncated);
    }
    let (output, consumed) = inflate(data.get(offset..).ok_or(GzipError::Truncated)?, max_output)?;
    let trailer = offset.checked_add(consumed).ok_or(GzipError::Truncated)?;
    let crc_bytes = data
        .get(trailer..trailer.checked_add(4).ok_or(GzipError::Truncated)?)
        .ok_or(GzipError::Truncated)?;
    let size_bytes = data
        .get(
            trailer.checked_add(4).ok_or(GzipError::Truncated)?
                ..trailer.checked_add(8).ok_or(GzipError::Truncated)?,
        )
        .ok_or(GzipError::Truncated)?;
    let expected_crc = u32::from_le_bytes(crc_bytes.try_into().map_err(|_| GzipError::Truncated)?);
    let expected_size =
        u32::from_le_bytes(size_bytes.try_into().map_err(|_| GzipError::Truncated)?);
    if crc32(&output) != expected_crc
        || u32::try_from(output.len()).map_err(|_| GzipError::LimitExceeded)? != expected_size
    {
        return Err(GzipError::Checksum);
    }
    let total = trailer.checked_add(8).ok_or(GzipError::Truncated)?;
    Ok((output, total))
}

fn skip_c_string(data: &[u8], offset: usize) -> Result<usize, GzipError> {
    let tail = data.get(offset..).ok_or(GzipError::Truncated)?;
    let end = tail
        .iter()
        .position(|byte| *byte == 0)
        .ok_or(GzipError::Truncated)?;
    offset
        .checked_add(end)
        .and_then(|value| value.checked_add(1))
        .ok_or(GzipError::Truncated)
}

fn read_u16_le(data: &[u8], offset: usize) -> Result<u16, GzipError> {
    let bytes = data
        .get(offset..offset.checked_add(2).ok_or(GzipError::Truncated)?)
        .ok_or(GzipError::Truncated)?;
    Ok(u16::from_le_bytes(
        bytes.try_into().map_err(|_| GzipError::Truncated)?,
    ))
}

pub(crate) fn inflate(data: &[u8], max_output: usize) -> Result<(Vec<u8>, usize), GzipError> {
    let mut reader = BitReader { data, bit: 0 };
    let mut output = Vec::new();
    loop {
        let final_block = reader.read_bits(1)? != 0;
        let block_type = reader.read_bits(2)?;
        match block_type {
            0 => inflate_stored(&mut reader, &mut output, max_output)?,
            1 => {
                let (literals, distances) = fixed_tables()?;
                inflate_huffman(&mut reader, &mut output, max_output, &literals, &distances)?;
            }
            2 => {
                let (literals, distances) = dynamic_tables(&mut reader)?;
                inflate_huffman(&mut reader, &mut output, max_output, &literals, &distances)?;
            }
            _ => return Err(GzipError::InvalidDeflate),
        }
        if final_block {
            break;
        }
    }
    let consumed = reader.bit.saturating_add(7).checked_div(8).unwrap_or(0);
    Ok((output, consumed))
}

fn inflate_stored(
    reader: &mut BitReader<'_>,
    output: &mut Vec<u8>,
    max_output: usize,
) -> Result<(), GzipError> {
    reader.align_byte()?;
    let length = reader.read_aligned_u16()?;
    let inverse = reader.read_aligned_u16()?;
    if length != !inverse {
        return Err(GzipError::InvalidDeflate);
    }
    let length = usize::from(length);
    let max = max_output
        .checked_sub(output.len())
        .ok_or(GzipError::LimitExceeded)?;
    if length > max {
        return Err(GzipError::LimitExceeded);
    }
    let bytes = reader.read_aligned_bytes(length)?;
    output.extend_from_slice(bytes);
    Ok(())
}

fn inflate_huffman(
    reader: &mut BitReader<'_>,
    output: &mut Vec<u8>,
    max_output: usize,
    literals: &Huffman,
    distances: &Huffman,
) -> Result<(), GzipError> {
    loop {
        let symbol = literals.decode(reader)?;
        match symbol {
            0..=255 => {
                if output.len() >= max_output {
                    return Err(GzipError::LimitExceeded);
                }
                output.push(u8::try_from(symbol).map_err(|_| GzipError::InvalidDeflate)?);
            }
            END_OF_BLOCK => return Ok(()),
            257..=285 => {
                let index = usize::from(symbol.checked_sub(257).ok_or(GzipError::InvalidDeflate)?);
                let length = length_value(index, reader)?;
                let distance_symbol = distances.decode(reader)?;
                if distance_symbol >= 30 {
                    return Err(GzipError::InvalidDeflate);
                }
                let distance = distance_value(usize::from(distance_symbol), reader)?;
                if distance == 0 || distance > output.len() {
                    return Err(GzipError::InvalidDeflate);
                }
                let required = output
                    .len()
                    .checked_add(length)
                    .ok_or(GzipError::LimitExceeded)?;
                if required > max_output {
                    return Err(GzipError::LimitExceeded);
                }
                for _ in 0..length {
                    let source = output
                        .len()
                        .checked_sub(distance)
                        .ok_or(GzipError::InvalidDeflate)?;
                    let byte = *output.get(source).ok_or(GzipError::InvalidDeflate)?;
                    output.push(byte);
                }
            }
            _ => return Err(GzipError::InvalidDeflate),
        }
    }
}

fn length_value(index: usize, reader: &mut BitReader<'_>) -> Result<usize, GzipError> {
    let base = *LENGTH_BASE.get(index).ok_or(GzipError::InvalidDeflate)?;
    let extra = *LENGTH_EXTRA.get(index).ok_or(GzipError::InvalidDeflate)?;
    let value = reader.read_bits(extra)?;
    usize::from(base)
        .checked_add(usize::try_from(value).map_err(|_| GzipError::InvalidDeflate)?)
        .ok_or(GzipError::InvalidDeflate)
}

fn distance_value(index: usize, reader: &mut BitReader<'_>) -> Result<usize, GzipError> {
    let base = *DISTANCE_BASE.get(index).ok_or(GzipError::InvalidDeflate)?;
    let extra = *DISTANCE_EXTRA.get(index).ok_or(GzipError::InvalidDeflate)?;
    let value = reader.read_bits(extra)?;
    usize::from(base)
        .checked_add(usize::try_from(value).map_err(|_| GzipError::InvalidDeflate)?)
        .ok_or(GzipError::InvalidDeflate)
}

fn fixed_tables() -> Result<(Huffman, Huffman), GzipError> {
    let mut literal_lengths = vec![0_u8; 288];
    for (index, length) in literal_lengths.iter_mut().enumerate() {
        *length = match index {
            0..=143 | 280..=287 => 8,
            144..=255 => 9,
            256..=279 => 7,
            _ => return Err(GzipError::InvalidDeflate),
        };
    }
    let distance_lengths = vec![5_u8; 32];
    Ok((
        Huffman::build(&literal_lengths)?,
        Huffman::build(&distance_lengths)?,
    ))
}

fn dynamic_tables(reader: &mut BitReader<'_>) -> Result<(Huffman, Huffman), GzipError> {
    let literal_count = usize::try_from(reader.read_bits(5)?)
        .map_err(|_| GzipError::InvalidDeflate)?
        .checked_add(257)
        .ok_or(GzipError::InvalidDeflate)?;
    let distance_count = usize::try_from(reader.read_bits(5)?)
        .map_err(|_| GzipError::InvalidDeflate)?
        .checked_add(1)
        .ok_or(GzipError::InvalidDeflate)?;
    let code_length_count = usize::try_from(reader.read_bits(4)?)
        .map_err(|_| GzipError::InvalidDeflate)?
        .checked_add(4)
        .ok_or(GzipError::InvalidDeflate)?;
    if literal_count > 286 || distance_count > 32 || code_length_count > 19 {
        return Err(GzipError::InvalidDeflate);
    }
    let mut code_lengths = [0_u8; 19];
    for index in 0..code_length_count {
        let slot = CODE_LENGTH_ORDER
            .get(index)
            .and_then(|position| code_lengths.get_mut(*position))
            .ok_or(GzipError::InvalidDeflate)?;
        *slot = u8::try_from(reader.read_bits(3)?).map_err(|_| GzipError::InvalidDeflate)?;
    }
    let code_table = Huffman::build(&code_lengths)?;
    let total = literal_count
        .checked_add(distance_count)
        .ok_or(GzipError::InvalidDeflate)?;
    let mut lengths = Vec::with_capacity(total);
    while lengths.len() < total {
        let symbol = code_table.decode(reader)?;
        match symbol {
            0..=15 => lengths.push(u8::try_from(symbol).map_err(|_| GzipError::InvalidDeflate)?),
            16 => {
                let previous = *lengths.last().ok_or(GzipError::InvalidDeflate)?;
                let repeat = reader.read_bits(2)?;
                let repeat = usize::try_from(repeat)
                    .map_err(|_| GzipError::InvalidDeflate)?
                    .checked_add(3)
                    .ok_or(GzipError::InvalidDeflate)?;
                for _ in 0..repeat {
                    if lengths.len() >= total {
                        return Err(GzipError::InvalidDeflate);
                    }
                    lengths.push(previous);
                }
            }
            17 | 18 => {
                let bits = if symbol == 17 { 3 } else { 7 };
                let repeat = reader.read_bits(bits)?;
                let repeat = usize::try_from(repeat)
                    .map_err(|_| GzipError::InvalidDeflate)?
                    .checked_add(if symbol == 17 { 3 } else { 11 })
                    .ok_or(GzipError::InvalidDeflate)?;
                for _ in 0..repeat {
                    if lengths.len() >= total {
                        return Err(GzipError::InvalidDeflate);
                    }
                    lengths.push(0);
                }
            }
            _ => return Err(GzipError::InvalidDeflate),
        }
    }
    let (literal_lengths, distance_lengths) = lengths.split_at(literal_count);
    Ok((
        Huffman::build(literal_lengths)?,
        Huffman::build(distance_lengths)?,
    ))
}

struct BitReader<'a> {
    data: &'a [u8],
    bit: usize,
}

impl BitReader<'_> {
    fn read_bit(&mut self) -> Result<u32, GzipError> {
        let byte = self
            .data
            .get(self.bit.checked_div(8).ok_or(GzipError::Truncated)?)
            .copied()
            .ok_or(GzipError::Truncated)?;
        let shift = self.bit.checked_rem(8).ok_or(GzipError::Truncated)?;
        let value = u32::from(
            byte.checked_shr(u32::try_from(shift).map_err(|_| GzipError::Truncated)?)
                .ok_or(GzipError::Truncated)?
                & 1,
        );
        self.bit = self.bit.checked_add(1).ok_or(GzipError::Truncated)?;
        Ok(value)
    }

    fn read_bits(&mut self, count: u8) -> Result<u32, GzipError> {
        let mut value = 0_u32;
        for index in 0..count {
            let bit = self.read_bit()?;
            value |= bit
                .checked_shl(u32::from(index))
                .ok_or(GzipError::InvalidDeflate)?;
        }
        Ok(value)
    }

    fn align_byte(&mut self) -> Result<(), GzipError> {
        let remainder = self.bit.checked_rem(8).ok_or(GzipError::Truncated)?;
        if remainder != 0 {
            self.bit = self
                .bit
                .checked_add(8_usize.checked_sub(remainder).ok_or(GzipError::Truncated)?)
                .ok_or(GzipError::Truncated)?;
        }
        Ok(())
    }

    fn read_aligned_u16(&mut self) -> Result<u16, GzipError> {
        let bytes = self.read_aligned_bytes(2)?;
        Ok(u16::from_le_bytes(
            bytes.try_into().map_err(|_| GzipError::Truncated)?,
        ))
    }

    fn read_aligned_bytes(&mut self, length: usize) -> Result<&[u8], GzipError> {
        if self.bit.checked_rem(8) != Some(0) {
            return Err(GzipError::InvalidDeflate);
        }
        let start = self.bit.checked_div(8).ok_or(GzipError::Truncated)?;
        let end = start.checked_add(length).ok_or(GzipError::Truncated)?;
        let bytes = self.data.get(start..end).ok_or(GzipError::Truncated)?;
        self.bit = end.checked_mul(8).ok_or(GzipError::Truncated)?;
        Ok(bytes)
    }
}

struct Huffman {
    max_bits: usize,
    tables: Vec<Vec<u16>>,
}

impl Huffman {
    fn build(lengths: &[u8]) -> Result<Self, GzipError> {
        let mut counts = [0_u32; MAX_BITS + 1];
        for &length in lengths {
            if usize::from(length) > MAX_BITS {
                return Err(GzipError::InvalidDeflate);
            }
            if length > 0 {
                if let Some(slot) = counts.get_mut(usize::from(length)) {
                    *slot = slot.saturating_add(1);
                }
            }
        }
        let max_bits = counts.iter().rposition(|count| *count > 0).unwrap_or(0);
        let mut tables = Vec::with_capacity(max_bits.saturating_add(1));
        for bits in 0..=max_bits {
            let size = 1_usize
                .checked_shl(u32::try_from(bits).map_err(|_| GzipError::InvalidDeflate)?)
                .ok_or(GzipError::InvalidDeflate)?;
            tables.push(vec![u16::MAX; size]);
        }
        let mut next_code = [0_u32; MAX_BITS + 1];
        let mut code = 0_u32;
        for bits in 1..=MAX_BITS {
            code = code
                .checked_add(
                    *counts
                        .get(bits.saturating_sub(1))
                        .ok_or(GzipError::InvalidDeflate)?,
                )
                .and_then(|value| value.checked_shl(1))
                .ok_or(GzipError::InvalidDeflate)?;
            if let Some(slot) = next_code.get_mut(bits) {
                *slot = code;
            }
        }
        for (symbol, &length) in lengths.iter().enumerate() {
            let length = usize::from(length);
            if length == 0 {
                continue;
            }
            let code = *next_code.get(length).ok_or(GzipError::InvalidDeflate)?;
            if let Some(slot) = next_code.get_mut(length) {
                *slot = slot.saturating_add(1);
            }
            let reversed = reverse_bits(code, length)?;
            let suffix_count = 1_usize
                .checked_shl(
                    u32::try_from(max_bits.saturating_sub(length))
                        .map_err(|_| GzipError::InvalidDeflate)?,
                )
                .ok_or(GzipError::InvalidDeflate)?;
            let table = tables.get_mut(length).ok_or(GzipError::InvalidDeflate)?;
            for suffix in 0..suffix_count {
                let index = usize::try_from(reversed).map_err(|_| GzipError::InvalidDeflate)?
                    | (suffix
                        .checked_shl(u32::try_from(length).map_err(|_| GzipError::InvalidDeflate)?)
                        .ok_or(GzipError::InvalidDeflate)?);
                if let Some(slot) = table.get_mut(index) {
                    *slot = u16::try_from(symbol).map_err(|_| GzipError::InvalidDeflate)?;
                }
            }
        }
        Ok(Self { max_bits, tables })
    }

    fn decode(&self, reader: &mut BitReader<'_>) -> Result<u16, GzipError> {
        let mut code = 0_usize;
        for length in 1..=self.max_bits {
            let bit = reader.read_bit()?;
            code |= usize::try_from(bit)
                .map_err(|_| GzipError::InvalidDeflate)?
                .checked_shl(
                    u32::try_from(length.saturating_sub(1))
                        .map_err(|_| GzipError::InvalidDeflate)?,
                )
                .ok_or(GzipError::InvalidDeflate)?;
            let table = self.tables.get(length).ok_or(GzipError::InvalidDeflate)?;
            let symbol = *table.get(code).ok_or(GzipError::InvalidDeflate)?;
            if symbol != u16::MAX {
                return Ok(symbol);
            }
        }
        Err(GzipError::InvalidDeflate)
    }
}

fn reverse_bits(value: u32, length: usize) -> Result<u32, GzipError> {
    let mut reversed = 0_u32;
    for index in 0..length {
        let bit = value
            .checked_shr(u32::try_from(index).map_err(|_| GzipError::InvalidDeflate)?)
            .ok_or(GzipError::InvalidDeflate)?
            & 1;
        reversed |= bit
            .checked_shl(
                u32::try_from(length.saturating_sub(index).saturating_sub(1))
                    .map_err(|_| GzipError::InvalidDeflate)?,
            )
            .ok_or(GzipError::InvalidDeflate)?;
    }
    Ok(reversed)
}

pub(crate) fn crc32(data: &[u8]) -> u32 {
    let mut table = [0_u32; 256];
    for (index, slot) in table.iter_mut().enumerate() {
        let mut value = u32::try_from(index).unwrap_or(0);
        for _ in 0..8 {
            value = if value & 1 != 0 {
                (value >> 1) ^ 0xedb8_8320
            } else {
                value >> 1
            };
        }
        *slot = value;
    }
    let mut crc = 0xffff_ffff_u32;
    for byte in data {
        let index = usize::try_from((crc ^ u32::from(*byte)) & 0xff).unwrap_or(0);
        crc = (crc >> 8) ^ table.get(index).copied().unwrap_or(0);
    }
    !crc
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

    use super::{GzipError, MAX_GZIP_MEMBERS, gunzip};

    #[test]
    fn decompresses_archive_fixture() {
        let output = gunzip(
            include_bytes!("../tests/fixtures/evidence.tar.gz"),
            1_000_000,
        )
        .expect("gzip");
        assert_eq!(output, include_bytes!("../tests/fixtures/evidence.tar"));
    }

    #[test]
    fn decompresses_concatenated_members_and_padding() {
        let member = include_bytes!("../tests/fixtures/evidence.tar.gz");
        let expected = include_bytes!("../tests/fixtures/evidence.tar");
        let mut data = member.to_vec();
        data.extend_from_slice(member);
        let mut expected_twice = expected.to_vec();
        expected_twice.extend_from_slice(expected);
        assert_eq!(gunzip(&data, 2_000_000).expect("members"), expected_twice);
        data.extend_from_slice(&[0, 0, 0]);
        assert_eq!(gunzip(&data, 2_000_000).expect("padding"), expected_twice);
        assert_eq!(
            gunzip(&data, expected.len().saturating_add(1)),
            Err(GzipError::LimitExceeded)
        );
        let mut garbage = data;
        garbage.extend_from_slice(b"x");
        assert!(gunzip(&garbage, 2_000_000).is_err());
    }

    #[test]
    fn rejects_too_many_members() {
        let member = include_bytes!("../tests/fixtures/evidence.tar.gz");
        let mut data = Vec::new();
        for _ in 0..=MAX_GZIP_MEMBERS {
            data.extend_from_slice(member);
        }
        assert_eq!(gunzip(&data, usize::MAX), Err(GzipError::LimitExceeded));
    }

    #[test]
    fn rejects_truncated_corrupt_and_oversized_streams() {
        let data = include_bytes!("../tests/fixtures/evidence.tar.gz");
        assert!(gunzip(&data[..data.len() - 1], 1_000_000).is_err());
        let mut corrupt = data.to_vec();
        let last = corrupt.len() - 1;
        corrupt[last] ^= 1;
        assert_eq!(gunzip(&corrupt, 1_000_000), Err(GzipError::Checksum));
        assert_eq!(gunzip(data, 10), Err(GzipError::LimitExceeded));
        assert!(gunzip(b"not gzip", 100).is_err());
    }
}
