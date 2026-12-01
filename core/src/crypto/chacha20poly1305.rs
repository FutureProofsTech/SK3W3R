//! ChaCha20-Poly1305 AEAD (RFC 8439).

use crate::error::Error;

use super::chacha20::{chacha20_block, chacha20_xor};

const MASK: u64 = 0x03ff_ffff;

/// ChaCha20-Poly1305 AEAD tag length.
pub const TAG_BYTES: usize = 16;

/// Encrypts and authenticates a plaintext.
///
/// The output buffer must be exactly the plaintext length. The returned tag is
/// 16 bytes.
///
/// # Errors
///
/// Returns [`Error::OutputTooSmall`] for mismatched buffer lengths.
#[inline]
pub fn seal(
    key: &[u8; 32],
    nonce: &[u8; 12],
    associated_data: &[u8],
    plaintext: &[u8],
    ciphertext: &mut [u8],
) -> Result<[u8; TAG_BYTES], Error> {
    if plaintext.len() != ciphertext.len() {
        return Err(Error::OutputTooSmall);
    }

    let poly_key = poly1305_key(key, nonce);
    chacha20_xor(key, nonce, 1, plaintext, ciphertext)?;

    let mut mac = Poly1305::new(&poly_key);
    mac.update_padded(associated_data);
    mac.update_padded(ciphertext);
    let mut lengths = [0_u8; 16];
    write_length(&mut lengths, 0, associated_data.len())?;
    write_length(&mut lengths, 8, ciphertext.len())?;
    mac.update_padded(&lengths);

    Ok(mac.finalize())
}

/// Verifies and decrypts a ciphertext.
///
/// The tag is checked before plaintext is written.
///
/// # Errors
///
/// Returns [`Error::OutputTooSmall`] for mismatched buffer lengths,
/// [`Error::AuthenticationFailed`] when the tag does not match, or
/// [`Error::LengthOverflow`] on length conversion failure.
#[inline]
pub fn open(
    key: &[u8; 32],
    nonce: &[u8; 12],
    associated_data: &[u8],
    ciphertext: &[u8],
    tag: &[u8; TAG_BYTES],
    plaintext: &mut [u8],
) -> Result<(), Error> {
    if ciphertext.len() != plaintext.len() {
        return Err(Error::OutputTooSmall);
    }

    let poly_key = poly1305_key(key, nonce);
    let mut mac = Poly1305::new(&poly_key);
    mac.update_padded(associated_data);
    mac.update_padded(ciphertext);
    let mut lengths = [0_u8; 16];
    write_length(&mut lengths, 0, associated_data.len())?;
    write_length(&mut lengths, 8, ciphertext.len())?;
    mac.update_padded(&lengths);
    let computed = mac.finalize();

    let mut difference = 0_u8;
    for (expected, actual) in computed.iter().zip(tag.iter()) {
        difference |= expected ^ actual;
    }
    if difference != 0 {
        return Err(Error::AuthenticationFailed);
    }

    chacha20_xor(key, nonce, 1, ciphertext, plaintext)
}

fn poly1305_key(key: &[u8; 32], nonce: &[u8; 12]) -> [u8; 32] {
    let block = chacha20_block(key, nonce, 0);
    let mut output = [0_u8; 32];
    for (destination, source) in output.iter_mut().zip(block.iter()) {
        *destination = *source;
    }
    output
}

fn write_length(buffer: &mut [u8; 16], offset: usize, length: usize) -> Result<(), Error> {
    let length = u64::try_from(length).map_err(|_error| Error::LengthOverflow)?;
    let end = offset.checked_add(8).ok_or(Error::LengthOverflow)?;
    let target = buffer.get_mut(offset..end).ok_or(Error::Invariant)?;
    for (destination, byte) in target.iter_mut().zip(length.to_le_bytes()) {
        *destination = byte;
    }
    Ok(())
}

#[derive(Debug, Clone)]
struct Poly1305 {
    r: [u32; 5],
    h: [u32; 5],
    pad: [u8; 16],
    buffer: [u8; 16],
    buffered: usize,
}

impl Poly1305 {
    fn new(key: &[u8; 32]) -> Self {
        let mut r_bytes = [0_u8; 16];
        let mut pad = [0_u8; 16];
        if let Some(source) = key.get(..16) {
            for (destination, byte) in r_bytes.iter_mut().zip(source) {
                *destination = *byte;
            }
        }
        if let Some(source) = key.get(16..) {
            for (destination, byte) in pad.iter_mut().zip(source) {
                *destination = *byte;
            }
        }

        for index in [3_usize, 7, 11, 15] {
            if let Some(byte) = r_bytes.get_mut(index) {
                *byte &= 0x0f;
            }
        }
        for index in [4_usize, 8, 12] {
            if let Some(byte) = r_bytes.get_mut(index) {
                *byte &= 0xfc;
            }
        }

        Self {
            r: [
                load32(&r_bytes, 0) & u32::try_from(MASK).unwrap_or(0x03ff_ffff),
                (load32(&r_bytes, 3) >> 2) & u32::try_from(MASK).unwrap_or(0x03ff_ffff),
                (load32(&r_bytes, 6) >> 4) & u32::try_from(MASK).unwrap_or(0x03ff_ffff),
                (load32(&r_bytes, 9) >> 6) & u32::try_from(MASK).unwrap_or(0x03ff_ffff),
                (load32(&r_bytes, 12) >> 8) & u32::try_from(MASK).unwrap_or(0x03ff_ffff),
            ],
            h: [0; 5],
            pad,
            buffer: [0; 16],
            buffered: 0,
        }
    }

    /// Feeds a raw Poly1305 message. Partial blocks are retained until finish.
    #[cfg(test)]
    fn update(&mut self, mut data: &[u8]) {
        if self.buffered > 0 {
            let needed = 16_usize.saturating_sub(self.buffered);
            let take = data.len().min(needed);
            let end = self.buffered.saturating_add(take);
            if let (Some(target), Some(source)) =
                (self.buffer.get_mut(self.buffered..end), data.get(..take))
            {
                for (destination, byte) in target.iter_mut().zip(source) {
                    *destination = *byte;
                }
            }
            self.buffered = end;
            data = data.get(take..).unwrap_or(&[]);
            if self.buffered == 16 {
                let block = self.buffer;
                self.update_block(&block, 1_u64 << 24);
                self.buffer = [0; 16];
                self.buffered = 0;
            }
        }

        while data.len() >= 16 {
            let mut block = [0_u8; 16];
            if let Some(source) = data.get(..16) {
                for (destination, byte) in block.iter_mut().zip(source) {
                    *destination = *byte;
                }
            }
            self.update_block(&block, 1_u64 << 24);
            data = data.get(16..).unwrap_or(&[]);
        }

        if !data.is_empty() {
            let mut block = [0_u8; 16];
            for (destination, byte) in block.iter_mut().zip(data) {
                *destination = *byte;
            }
            self.buffer = block;
            self.buffered = data.len();
        }
    }

    fn update_padded(&mut self, data: &[u8]) {
        for chunk in data.chunks(16) {
            let mut block = [0_u8; 16];
            for (destination, source) in block.iter_mut().zip(chunk) {
                *destination = *source;
            }
            self.update_block(&block, 1_u64 << 24);
        }
    }

    #[allow(clippy::many_single_char_names)] // Poly1305 limb variables are conventionally h0..h4/r0..r4.
    fn update_block(&mut self, block: &[u8; 16], hibit: u64) {
        let [h0, h1, h2, h3, h4] = self.h;
        let [r0, r1, r2, r3, r4] = self.r;
        let r0 = u64::from(r0);
        let r1 = u64::from(r1);
        let r2 = u64::from(r2);
        let r3 = u64::from(r3);
        let r4 = u64::from(r4);
        let s1 = r1.wrapping_mul(5);
        let s2 = r2.wrapping_mul(5);
        let s3 = r3.wrapping_mul(5);
        let s4 = r4.wrapping_mul(5);

        let mut h0 = u64::from(h0).wrapping_add(u64::from(
            load32(block, 0) & u32::try_from(MASK).unwrap_or(0),
        ));
        let mut h1 = u64::from(h1).wrapping_add(u64::from(
            (load32(block, 3) >> 2) & u32::try_from(MASK).unwrap_or(0),
        ));
        let mut h2 = u64::from(h2).wrapping_add(u64::from(
            (load32(block, 6) >> 4) & u32::try_from(MASK).unwrap_or(0),
        ));
        let mut h3 = u64::from(h3).wrapping_add(u64::from(
            (load32(block, 9) >> 6) & u32::try_from(MASK).unwrap_or(0),
        ));
        let mut h4 = u64::from(h4)
            .wrapping_add(u64::from(load32(block, 12) >> 8))
            .wrapping_add(hibit);

        let d0 = h0
            .wrapping_mul(r0)
            .wrapping_add(h1.wrapping_mul(s4))
            .wrapping_add(h2.wrapping_mul(s3))
            .wrapping_add(h3.wrapping_mul(s2))
            .wrapping_add(h4.wrapping_mul(s1));
        let d1 = h0
            .wrapping_mul(r1)
            .wrapping_add(h1.wrapping_mul(r0))
            .wrapping_add(h2.wrapping_mul(s4))
            .wrapping_add(h3.wrapping_mul(s3))
            .wrapping_add(h4.wrapping_mul(s2));
        let d2 = h0
            .wrapping_mul(r2)
            .wrapping_add(h1.wrapping_mul(r1))
            .wrapping_add(h2.wrapping_mul(r0))
            .wrapping_add(h3.wrapping_mul(s4))
            .wrapping_add(h4.wrapping_mul(s3));
        let d3 = h0
            .wrapping_mul(r3)
            .wrapping_add(h1.wrapping_mul(r2))
            .wrapping_add(h2.wrapping_mul(r1))
            .wrapping_add(h3.wrapping_mul(r0))
            .wrapping_add(h4.wrapping_mul(s4));
        let d4 = h0
            .wrapping_mul(r4)
            .wrapping_add(h1.wrapping_mul(r3))
            .wrapping_add(h2.wrapping_mul(r2))
            .wrapping_add(h3.wrapping_mul(r1))
            .wrapping_add(h4.wrapping_mul(r0));

        let mut carry = d0 >> 26;
        h0 = d0 & MASK;
        let d1 = d1.wrapping_add(carry);
        carry = d1 >> 26;
        h1 = d1 & MASK;
        let d2 = d2.wrapping_add(carry);
        carry = d2 >> 26;
        h2 = d2 & MASK;
        let d3 = d3.wrapping_add(carry);
        carry = d3 >> 26;
        h3 = d3 & MASK;
        let d4 = d4.wrapping_add(carry);
        carry = d4 >> 26;
        h4 = d4 & MASK;
        h0 = h0.wrapping_add(carry.wrapping_mul(5));
        carry = h0 >> 26;
        h0 &= MASK;
        h1 = h1.wrapping_add(carry);

        self.h = [
            u32::try_from(h0).unwrap_or(0),
            u32::try_from(h1).unwrap_or(0),
            u32::try_from(h2).unwrap_or(0),
            u32::try_from(h3).unwrap_or(0),
            u32::try_from(h4).unwrap_or(0),
        ];
    }

    #[allow(clippy::many_single_char_names)] // Poly1305 serialization uses h0..h4/f0..f3.
    fn finalize(mut self) -> [u8; 16] {
        if self.buffered > 0 && self.buffered < 16 {
            if let Some(byte) = self.buffer.get_mut(self.buffered) {
                *byte = 1;
            }
            let block = self.buffer;
            self.update_block(&block, 0);
        }

        let [h0, h1, h2, h3, h4] = self.h;
        let mut h0 = u64::from(h0);
        let mut h1 = u64::from(h1);
        let mut h2 = u64::from(h2);
        let mut h3 = u64::from(h3);
        let mut h4 = u64::from(h4);

        let mut carry = h1 >> 26;
        h1 &= MASK;
        h2 = h2.wrapping_add(carry);
        carry = h2 >> 26;
        h2 &= MASK;
        h3 = h3.wrapping_add(carry);
        carry = h3 >> 26;
        h3 &= MASK;
        h4 = h4.wrapping_add(carry);
        carry = h4 >> 26;
        h4 &= MASK;
        h0 = h0.wrapping_add(carry.wrapping_mul(5));
        carry = h0 >> 26;
        h0 &= MASK;
        h1 = h1.wrapping_add(carry);

        let mut g0 = h0.wrapping_add(5);
        carry = g0 >> 26;
        g0 &= MASK;
        let mut g1 = h1.wrapping_add(carry);
        carry = g1 >> 26;
        g1 &= MASK;
        let mut g2 = h2.wrapping_add(carry);
        carry = g2 >> 26;
        g2 &= MASK;
        let mut g3 = h3.wrapping_add(carry);
        carry = g3 >> 26;
        g3 &= MASK;
        let g4 = h4.wrapping_add(carry).wrapping_sub(1_u64 << 26);

        let select = (g4 >> 63).wrapping_sub(1);
        let keep = !select;
        h0 = (h0 & keep) | (g0 & select);
        h1 = (h1 & keep) | (g1 & select);
        h2 = (h2 & keep) | (g2 & select);
        h3 = (h3 & keep) | (g3 & select);
        h4 = (h4 & keep) | (g4 & select);

        let s0 = u64::from(load32(&self.pad, 0));
        let s1 = u64::from(load32(&self.pad, 4));
        let s2 = u64::from(load32(&self.pad, 8));
        let s3 = u64::from(load32(&self.pad, 12));

        let mut f0 = ((h0 | (h1 << 26)) & 0xffff_ffff).wrapping_add(s0);
        let mut f1 = (((h1 >> 6) | (h2 << 20)) & 0xffff_ffff)
            .wrapping_add(s1)
            .wrapping_add(f0 >> 32);
        f0 &= 0xffff_ffff;
        let mut f2 = (((h2 >> 12) | (h3 << 14)) & 0xffff_ffff)
            .wrapping_add(s2)
            .wrapping_add(f1 >> 32);
        f1 &= 0xffff_ffff;
        let f3 = (((h3 >> 18) | (h4 << 8)) & 0xffff_ffff)
            .wrapping_add(s3)
            .wrapping_add(f2 >> 32);
        f2 &= 0xffff_ffff;

        let words = [
            u32::try_from(f0).unwrap_or(0),
            u32::try_from(f1).unwrap_or(0),
            u32::try_from(f2).unwrap_or(0),
            u32::try_from(f3 & 0xffff_ffff).unwrap_or(0),
        ];
        let mut output = [0_u8; 16];
        for (chunk, word) in output.chunks_exact_mut(4).zip(words) {
            for (destination, byte) in chunk.iter_mut().zip(word.to_le_bytes()) {
                *destination = byte;
            }
        }
        output
    }
}

fn load32(bytes: &[u8], offset: usize) -> u32 {
    let Some(end) = offset.checked_add(4) else {
        return 0;
    };
    let Some(slice) = bytes.get(offset..end) else {
        return 0;
    };
    let Ok(array) = slice.try_into() else {
        return 0;
    };
    u32::from_le_bytes(array)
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

    use super::{Poly1305, open, seal};
    use crate::error::Error;
    use core::fmt::Write as _;
    use std::string::String;
    use std::vec;
    use std::vec::Vec;

    fn hex(bytes: &[u8]) -> String {
        let mut output = String::new();
        for byte in bytes {
            let _ = write!(output, "{byte:02x}");
        }
        output
    }

    fn bytes(hex_text: &str) -> Vec<u8> {
        let mut output = Vec::new();
        let mut index = 0;
        while index + 1 < hex_text.len() {
            let pair = hex_text.get(index..index + 2).expect("hex pair");
            output.push(u8::from_str_radix(pair, 16).expect("hex byte"));
            index += 2;
        }
        output
    }

    #[test]
    fn matches_poly1305_vector() {
        let key_bytes = bytes("85d6be7857556d337f4452fe42d506a80103808afb0db2fd4abff6af4149f51b");
        let mut key = [0_u8; 32];
        key.copy_from_slice(&key_bytes);
        let mut mac = Poly1305::new(&key);
        mac.update(b"Cryptographic Forum Research Group");

        assert_eq!(hex(&mac.finalize()), "a8061dc1305136c6c22b8baf0c0127a9");
    }

    #[test]
    fn matches_rfc_aead_tag_and_roundtrips() {
        let key_bytes = bytes("808182838485868788898a8b8c8d8e8f909192939495969798999a9b9c9d9e9f");
        let mut key = [0_u8; 32];
        key.copy_from_slice(&key_bytes);
        let nonce = [
            0x07, 0x00, 0x00, 0x00, 0x40, 0x41, 0x42, 0x43, 0x44, 0x45, 0x46, 0x47,
        ];
        let aad = bytes("50515253c0c1c2c3c4c5c6c7");
        let plaintext = b"Ladies and Gentlemen of the class of '99: If I could offer you only one tip for the future, sunscreen would be it.";
        let mut ciphertext = vec![0_u8; plaintext.len()];

        let tag = seal(&key, &nonce, &aad, plaintext, &mut ciphertext).expect("seal");
        assert_eq!(hex(&tag), "1ae10b594f09e26a7e902ecbd0600691");

        let mut recovered = vec![0_u8; plaintext.len()];
        open(&key, &nonce, &aad, &ciphertext, &tag, &mut recovered).expect("open");
        assert_eq!(recovered, plaintext);

        let mut bad_tag = tag;
        bad_tag[0] ^= 1;
        assert_eq!(
            open(&key, &nonce, &aad, &ciphertext, &bad_tag, &mut recovered),
            Err(Error::AuthenticationFailed)
        );
    }
}
