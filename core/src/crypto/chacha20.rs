//! `ChaCha20` stream cipher (RFC 8439).

use crate::error::Error;

const CONSTANTS: [u32; 4] = [0x6170_7865, 0x3320_646e, 0x7962_2d32, 0x6b20_6574];

/// Generates one 64-byte `ChaCha20` block.
#[inline]
#[must_use]
#[allow(clippy::many_single_char_names)] // ChaCha state words are conventionally x0..x15.
pub fn chacha20_block(key: &[u8; 32], nonce: &[u8; 12], counter: u32) -> [u8; 64] {
    let key_words = key_words(key);
    let nonce_words = nonce_words(nonce);
    let [k0, k1, k2, k3, k4, k5, k6, k7] = key_words;
    let [n0, n1, n2] = nonce_words;
    let [c0, c1, c2, c3] = CONSTANTS;

    let [
        mut x0,
        mut x1,
        mut x2,
        mut x3,
        mut x4,
        mut x5,
        mut x6,
        mut x7,
        mut x8,
        mut x9,
        mut x10,
        mut x11,
        mut x12,
        mut x13,
        mut x14,
        mut x15,
    ] = [
        c0, c1, c2, c3, k0, k1, k2, k3, k4, k5, k6, k7, counter, n0, n1, n2,
    ];

    macro_rules! quarter_round {
        ($a:ident, $b:ident, $c:ident, $d:ident) => {
            $a = $a.wrapping_add($b);
            $d ^= $a;
            $d = $d.rotate_left(16);
            $c = $c.wrapping_add($d);
            $b ^= $c;
            $b = $b.rotate_left(12);
            $a = $a.wrapping_add($b);
            $d ^= $a;
            $d = $d.rotate_left(8);
            $c = $c.wrapping_add($d);
            $b ^= $c;
            $b = $b.rotate_left(7);
        };
    }

    for _ in 0..10 {
        quarter_round!(x0, x4, x8, x12);
        quarter_round!(x1, x5, x9, x13);
        quarter_round!(x2, x6, x10, x14);
        quarter_round!(x3, x7, x11, x15);
        quarter_round!(x0, x5, x10, x15);
        quarter_round!(x1, x6, x11, x12);
        quarter_round!(x2, x7, x8, x13);
        quarter_round!(x3, x4, x9, x14);
    }

    x0 = x0.wrapping_add(c0);
    x1 = x1.wrapping_add(c1);
    x2 = x2.wrapping_add(c2);
    x3 = x3.wrapping_add(c3);
    x4 = x4.wrapping_add(k0);
    x5 = x5.wrapping_add(k1);
    x6 = x6.wrapping_add(k2);
    x7 = x7.wrapping_add(k3);
    x8 = x8.wrapping_add(k4);
    x9 = x9.wrapping_add(k5);
    x10 = x10.wrapping_add(k6);
    x11 = x11.wrapping_add(k7);
    x12 = x12.wrapping_add(counter);
    x13 = x13.wrapping_add(n0);
    x14 = x14.wrapping_add(n1);
    x15 = x15.wrapping_add(n2);

    let words = [
        x0, x1, x2, x3, x4, x5, x6, x7, x8, x9, x10, x11, x12, x13, x14, x15,
    ];
    let mut output = [0_u8; 64];
    for (chunk, word) in output.chunks_exact_mut(4).zip(words) {
        for (destination, byte) in chunk.iter_mut().zip(word.to_le_bytes()) {
            *destination = byte;
        }
    }

    output
}

/// XORs a `ChaCha20` keystream into an output buffer.
///
/// # Errors
///
/// Returns [`Error::OutputTooSmall`] when input and output lengths differ, or
/// [`Error::LengthOverflow`] if the counter would overflow.
#[inline]
pub fn chacha20_xor(
    key: &[u8; 32],
    nonce: &[u8; 12],
    mut counter: u32,
    input: &[u8],
    output: &mut [u8],
) -> Result<(), Error> {
    if input.len() != output.len() {
        return Err(Error::OutputTooSmall);
    }

    for (input_chunk, output_chunk) in input.chunks(64).zip(output.chunks_mut(64)) {
        let block = chacha20_block(key, nonce, counter);
        for ((destination, source), key_byte) in
            output_chunk.iter_mut().zip(input_chunk).zip(block.iter())
        {
            *destination = *source ^ *key_byte;
        }
        counter = counter.checked_add(1).ok_or(Error::LengthOverflow)?;
    }

    Ok(())
}

fn key_words(key: &[u8; 32]) -> [u32; 8] {
    let mut words = [0_u32; 8];
    for (index, chunk) in key.chunks_exact(4).enumerate() {
        let array: [u8; 4] = match chunk.try_into() {
            Ok(value) => value,
            Err(_error) => return words,
        };
        if let Some(slot) = words.get_mut(index) {
            *slot = u32::from_le_bytes(array);
        }
    }
    words
}

fn nonce_words(nonce: &[u8; 12]) -> [u32; 3] {
    let mut words = [0_u32; 3];
    for (index, chunk) in nonce.chunks_exact(4).enumerate() {
        let array: [u8; 4] = match chunk.try_into() {
            Ok(value) => value,
            Err(_error) => return words,
        };
        if let Some(slot) = words.get_mut(index) {
            *slot = u32::from_le_bytes(array);
        }
    }
    words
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

    use super::{chacha20_block, chacha20_xor};
    use crate::error::Error;
    use core::fmt::Write as _;
    use std::string::String;

    fn hex(bytes: &[u8]) -> String {
        let mut output = String::new();
        for byte in bytes {
            let _ = write!(output, "{byte:02x}");
        }
        output
    }

    fn key() -> [u8; 32] {
        let mut key = [0_u8; 32];
        for (index, slot) in key.iter_mut().enumerate() {
            *slot = u8::try_from(index).unwrap_or(0);
        }
        key
    }

    #[test]
    fn matches_rfc_8439_block_vector() {
        let nonce = [0, 0, 0, 9, 0, 0, 0, 0x4a, 0, 0, 0, 0];
        let block = chacha20_block(&key(), &nonce, 1);

        assert_eq!(
            hex(&block),
            "10f1e7e4d13b5915500fdd1fa32071c4c7d1f4c733c068030422aa9ac3d46c4ed2826446079faa0914c2d705d98b02a2b5129cd1de164eb9cbd083e8a2503c4e"
        );
    }

    #[test]
    fn encrypts_and_decrypts() {
        let nonce = [0x11; 12];
        let plaintext = b"ChaCha20 round trip test";
        let mut ciphertext = [0_u8; 24];
        let mut recovered = [0_u8; 24];

        chacha20_xor(&key(), &nonce, 7, plaintext, &mut ciphertext).expect("encrypt");
        chacha20_xor(&key(), &nonce, 7, &ciphertext, &mut recovered).expect("decrypt");

        assert_eq!(&recovered, plaintext);
        assert_eq!(
            chacha20_xor(&key(), &nonce, 7, b"a", &mut [0_u8; 2]),
            Err(Error::OutputTooSmall)
        );
    }
}
