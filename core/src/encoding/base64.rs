//! Allocation-free standard base64 encoding and decoding.

#![allow(clippy::arithmetic_side_effects)] // Byte and sextet arithmetic is bounded by construction.

use crate::error::Error;

/// Encodes bytes as padded standard base64.
///
/// # Errors
///
/// Returns [`Error::OutputTooSmall`] when the output buffer is too small.
#[inline]
#[must_use = "the result must be handled"]
pub fn encode_into(input: &[u8], output: &mut [u8]) -> Result<usize, Error> {
    const ALPHABET: &[u8; 64] = b"ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz0123456789+/";
    let groups = input.len().saturating_add(2) / 3;
    let needed = groups.saturating_mul(4);
    if output.len() < needed {
        return Err(Error::OutputTooSmall);
    }
    let mut written = 0_usize;
    for chunk in input.chunks(3) {
        let first = chunk.first().copied().unwrap_or(0);
        let second = chunk.get(1).copied().unwrap_or(0);
        let third = chunk.get(2).copied().unwrap_or(0);
        let value = (u32::from(first) << 16) | (u32::from(second) << 8) | u32::from(third);
        let symbols = [
            u8::try_from((value >> 18) & 0x3f).unwrap_or(0),
            u8::try_from((value >> 12) & 0x3f).unwrap_or(0),
            u8::try_from((value >> 6) & 0x3f).unwrap_or(0),
            u8::try_from(value & 0x3f).unwrap_or(0),
        ];
        for (index, symbol) in symbols.iter().enumerate() {
            let byte = if index < chunk.len() + 1 {
                ALPHABET.get(usize::from(*symbol)).copied().unwrap_or(b'A')
            } else {
                b'='
            };
            if let Some(slot) = output.get_mut(written) {
                *slot = byte;
            }
            written = written.checked_add(1).ok_or(Error::OutputTooSmall)?;
        }
    }
    Ok(written)
}

/// Decodes standard base64 with optional ASCII whitespace.
///
/// Input must use the standard alphabet, canonical padding, and a multiple of
/// four non-whitespace characters. The decoded length is returned.
///
/// # Errors
///
/// Returns [`Error::InvalidBase64`] for invalid characters, padding, or length,
/// and [`Error::OutputTooSmall`] when the output buffer is too small.
#[inline]
#[must_use = "the result must be handled"]
pub fn decode_into(input: &[u8], output: &mut [u8]) -> Result<usize, Error> {
    let mut group = [0_u8; 4];
    let mut filled = 0_usize;
    let mut padding = 0_usize;
    let mut finished = false;
    let mut written = 0_usize;

    for &byte in input {
        if byte.is_ascii_whitespace() {
            continue;
        }
        if finished {
            return Err(Error::InvalidBase64);
        }

        if byte == b'=' {
            padding = padding.checked_add(1).ok_or(Error::InvalidBase64)?;
            if padding > 2 {
                return Err(Error::InvalidBase64);
            }
            if let Some(slot) = group.get_mut(filled) {
                *slot = 0;
            }
        } else {
            if padding != 0 {
                return Err(Error::InvalidBase64);
            }
            let value = decode_symbol(byte)?;
            if let Some(slot) = group.get_mut(filled) {
                *slot = value;
            }
        }
        filled = filled.checked_add(1).ok_or(Error::InvalidBase64)?;

        if filled == 4 {
            let bytes = decoded_length(padding);
            let end = written.checked_add(bytes).ok_or(Error::InvalidBase64)?;
            let target = output.get_mut(written..end).ok_or(Error::OutputTooSmall)?;
            let decoded = [
                (group[0] << 2) | (group[1] >> 4),
                (group[1] << 4) | (group[2] >> 2),
                (group[2] << 6) | group[3],
            ];
            for (destination, &source) in target.iter_mut().zip(decoded.iter()) {
                *destination = source;
            }
            if padding == 1 && group[2] & 0x03 != 0 {
                return Err(Error::InvalidBase64);
            }
            if padding == 2 && group[1] & 0x0f != 0 {
                return Err(Error::InvalidBase64);
            }
            written = end;
            finished = padding != 0;
            filled = 0;
            padding = 0;
        }
    }

    if filled != 0 {
        return Err(Error::InvalidBase64);
    }
    Ok(written)
}

const fn decoded_length(padding: usize) -> usize {
    match padding {
        1 => 2,
        2 => 1,
        _ => 3,
    }
}

const fn decode_symbol(byte: u8) -> Result<u8, Error> {
    match byte {
        b'A'..=b'Z' => Ok(byte - b'A'),
        b'a'..=b'z' => Ok(byte - b'a' + 26),
        b'0'..=b'9' => Ok(byte - b'0' + 52),
        b'+' => Ok(62),
        b'/' => Ok(63),
        _ => Err(Error::InvalidBase64),
    }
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

    use super::decode_into;
    use crate::error::Error;
    use std::vec;
    use std::vec::Vec;

    fn decode(input: &[u8]) -> Result<Vec<u8>, Error> {
        let mut output = vec![0_u8; input.len()];
        let length = decode_into(input, &mut output)?;
        output.truncate(length);
        Ok(output)
    }

    #[test]
    fn decodes_known_vectors() {
        assert_eq!(decode(b"").expect("empty"), b"");
        assert_eq!(decode(b"Zg==").expect("f"), b"f");
        assert_eq!(decode(b"Zm8=").expect("fo"), b"fo");
        assert_eq!(decode(b"Zm9v").expect("foo"), b"foo");
        assert_eq!(decode(b"aGVsbG8=").expect("hello"), b"hello");
        assert_eq!(
            decode(b"SGVsbG8gd29ybGQ=").expect("hello world"),
            b"Hello world"
        );
    }

    #[test]
    fn ignores_ascii_whitespace() {
        assert_eq!(
            decode(b"SGVs\nbG8g d29y\tbGQ=").expect("whitespace"),
            b"Hello world"
        );
    }

    #[test]
    fn rejects_invalid_input() {
        assert_eq!(decode(b"Zg"), Err(Error::InvalidBase64));
        assert_eq!(decode(b"Zg="), Err(Error::InvalidBase64));
        assert_eq!(decode(b"Z==="), Err(Error::InvalidBase64));
        assert_eq!(decode(b"Zg==Zg=="), Err(Error::InvalidBase64));
        assert_eq!(decode(b"Zm9v!"), Err(Error::InvalidBase64));
        assert_eq!(decode(b"Zg== "), Ok(b"f".to_vec()));
    }

    #[test]
    fn rejects_non_canonical_padding_bits() {
        assert_eq!(decode(b"Zh=="), Err(Error::InvalidBase64));
        assert_eq!(decode(b"Zm9="), Err(Error::InvalidBase64));
    }

    #[test]
    fn enforces_output_capacity() {
        let mut output = [0_u8; 2];
        assert_eq!(
            decode_into(b"Zm9v", &mut output),
            Err(Error::OutputTooSmall)
        );
    }
}
