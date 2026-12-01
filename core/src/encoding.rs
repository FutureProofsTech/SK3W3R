//! Allocation-free hex and base64 encoding/decoding.

pub mod base64;

use crate::error::Error;

const HEX_LOWER: &[u8; 16] = b"0123456789abcdef";

/// Decodes hex bytes into a caller-provided output buffer.
///
/// Both lowercase and uppercase digits are accepted. The output buffer must
/// be at least half the input length.
///
/// # Errors
///
/// Returns [`Error::OddHexLength`] for an odd digit count,
/// [`Error::InvalidHexDigit`] for a non-hex byte,
/// [`Error::OutputTooSmall`] when the output buffer is too short, or
/// [`Error::Invariant`] if an internal length check fails.
#[inline]
#[must_use = "the result must be handled"]
pub fn decode_hex_into(input: &[u8], output: &mut [u8]) -> Result<usize, Error> {
    if input.len() & 1 != 0 {
        return Err(Error::OddHexLength);
    }

    let required = input.len() >> 1;
    let output = output.get_mut(..required).ok_or(Error::OutputTooSmall)?;

    for (destination, pair) in output.iter_mut().zip(input.chunks_exact(2)) {
        let &[high, low] = pair else {
            return Err(Error::Invariant);
        };
        let high = hex_nibble(high)?;
        let low = hex_nibble(low)?;
        *destination = high.wrapping_shl(4) | low;
    }

    Ok(required)
}

/// Encodes bytes as lowercase hex into a caller-provided output buffer.
///
/// The output buffer must be at least twice the input length.
///
/// # Errors
///
/// Returns [`Error::LengthOverflow`] if the required length overflows,
/// [`Error::OutputTooSmall`] when the output buffer is too short, or
/// [`Error::Invariant`] if an internal length check fails.
#[inline]
#[must_use = "the result must be handled"]
pub fn encode_hex_into(input: &[u8], output: &mut [u8]) -> Result<usize, Error> {
    let required = input.len().checked_mul(2).ok_or(Error::LengthOverflow)?;
    let output = output.get_mut(..required).ok_or(Error::OutputTooSmall)?;

    for (destination, &byte) in output.chunks_exact_mut(2).zip(input) {
        let [first, second] = destination else {
            return Err(Error::Invariant);
        };
        *first = hex_character(byte.wrapping_shr(4))?;
        *second = hex_character(byte & 0x0f)?;
    }

    Ok(required)
}

const fn hex_nibble(byte: u8) -> Result<u8, Error> {
    match byte {
        b'0'..=b'9' => Ok(byte.wrapping_sub(b'0')),
        b'a'..=b'f' => Ok(byte.wrapping_sub(b'a').wrapping_add(10)),
        b'A'..=b'F' => Ok(byte.wrapping_sub(b'A').wrapping_add(10)),
        _ => Err(Error::InvalidHexDigit),
    }
}

fn hex_character(nibble: u8) -> Result<u8, Error> {
    HEX_LOWER
        .get(usize::from(nibble))
        .copied()
        .ok_or(Error::Invariant)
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

    use super::{decode_hex_into, encode_hex_into};
    use crate::error::Error;

    #[test]
    fn decodes_lower_and_upper_case() {
        let mut output = [0_u8; 5];

        assert_eq!(decode_hex_into(b"48656c6c6f", &mut output), Ok(5));
        assert_eq!(output.get(..5), Some(&b"Hello"[..]));

        assert_eq!(decode_hex_into(b"48656C6C6F", &mut output), Ok(5));
        assert_eq!(output.get(..5), Some(&b"Hello"[..]));
    }

    #[test]
    fn rejects_odd_and_invalid_hex() {
        let mut output = [0_u8; 4];

        assert_eq!(
            decode_hex_into(b"abc", &mut output),
            Err(Error::OddHexLength)
        );
        assert_eq!(
            decode_hex_into(b"zz", &mut output),
            Err(Error::InvalidHexDigit)
        );
    }

    #[test]
    fn rejects_small_output_buffers() {
        let mut output = [0_u8; 2];

        assert_eq!(
            decode_hex_into(b"48656c6c6f", &mut output),
            Err(Error::OutputTooSmall)
        );
        assert_eq!(
            encode_hex_into(b"hello", &mut output),
            Err(Error::OutputTooSmall)
        );
    }

    #[test]
    fn encodes_lowercase_hex() {
        let mut output = [0_u8; 10];

        assert_eq!(encode_hex_into(b"Hello", &mut output), Ok(10));
        assert_eq!(output.get(..10), Some(&b"48656c6c6f"[..]));
    }
}
