//! `BLAKE2b` and `BLAKE2s` (RFC 7693).
//!
//! The implementation is allocation-free, table-free, and supports unkeyed and
//! keyed hashing with caller-selected output lengths.

#![allow(clippy::arithmetic_side_effects)] // BLAKE2 mixing is intentionally wrapping.
#![allow(clippy::indexing_slicing)] // Fixed state and block indices.
#![allow(clippy::many_single_char_names)] // BLAKE2 mixing follows RFC 7693 names.

use crate::error::Error;

const BLAKE2B_BLOCK: usize = 128;
const BLAKE2S_BLOCK: usize = 64;
const BLAKE2B_ROUNDS: usize = 12;
const BLAKE2S_ROUNDS: usize = 10;

const IV_B: [u64; 8] = [
    0x6a09_e667_f3bc_c908,
    0xbb67_ae85_84ca_a73b,
    0x3c6e_f372_fe94_f82b,
    0xa54f_f53a_5f1d_36f1,
    0x510e_527f_ade6_82d1,
    0x9b05_688c_2b3e_6c1f,
    0x1f83_d9ab_fb41_bd6b,
    0x5be0_cd19_137e_2179,
];

const IV_S: [u32; 8] = [
    0x6a09_e667,
    0xbb67_ae85,
    0x3c6e_f372,
    0xa54f_f53a,
    0x510e_527f,
    0x9b05_688c,
    0x1f83_d9ab,
    0x5be0_cd19,
];

const SIGMA: [[usize; 16]; 10] = [
    [0, 1, 2, 3, 4, 5, 6, 7, 8, 9, 10, 11, 12, 13, 14, 15],
    [14, 10, 4, 8, 9, 15, 13, 6, 1, 12, 0, 2, 11, 7, 5, 3],
    [11, 8, 12, 0, 5, 2, 15, 13, 10, 14, 3, 6, 7, 1, 9, 4],
    [7, 9, 3, 1, 13, 12, 11, 14, 2, 6, 5, 10, 4, 0, 15, 8],
    [9, 0, 5, 7, 2, 4, 10, 15, 14, 1, 11, 12, 6, 8, 3, 13],
    [2, 12, 6, 10, 0, 11, 8, 3, 4, 13, 7, 5, 15, 14, 1, 9],
    [12, 5, 1, 15, 14, 13, 4, 10, 0, 7, 6, 3, 9, 2, 8, 11],
    [13, 11, 7, 14, 12, 1, 3, 9, 5, 0, 15, 4, 8, 6, 2, 10],
    [6, 15, 14, 9, 11, 3, 0, 8, 12, 2, 13, 7, 1, 4, 10, 5],
    [10, 2, 8, 4, 7, 6, 1, 5, 15, 11, 9, 14, 3, 12, 13, 0],
];

/// Incremental `BLAKE2b`.
#[derive(Debug, Clone)]
pub struct Blake2b {
    state: [u64; 8],
    buffer: [u8; BLAKE2B_BLOCK],
    buffered: usize,
    counter: u128,
    output_length: usize,
    key_pending: bool,
}

impl Blake2b {
    /// Creates a `BLAKE2b` state with an output length and optional key.
    ///
    /// # Errors
    ///
    /// Returns [`Error::UnsupportedKey`] when the output length is not 1..=64 or
    /// the key is longer than 64 bytes.
    #[inline]
    #[must_use = "the result must be handled"]
    pub fn new(output_length: usize, key: &[u8]) -> Result<Self, Error> {
        if output_length == 0 || output_length > 64 || key.len() > BLAKE2B_BLOCK {
            return Err(Error::UnsupportedKey);
        }
        let mut state = IV_B;
        state[0] ^= 0x0101_0000
            ^ (u64::try_from(key.len()).map_err(|_error| Error::UnsupportedKey)? << 8)
            ^ u64::try_from(output_length).map_err(|_error| Error::UnsupportedKey)?;
        let mut buffer = [0_u8; BLAKE2B_BLOCK];
        if !key.is_empty() {
            buffer
                .get_mut(..key.len())
                .ok_or(Error::UnsupportedKey)?
                .copy_from_slice(key);
        }
        Ok(Self {
            state,
            buffer,
            buffered: if key.is_empty() { 0 } else { BLAKE2B_BLOCK },
            counter: 0,
            output_length,
            key_pending: !key.is_empty(),
        })
    }

    /// Absorbs input bytes.
    #[inline]
    pub fn update(&mut self, mut data: &[u8]) {
        if self.key_pending {
            self.counter = u128::try_from(BLAKE2B_BLOCK).unwrap_or(0);
            compress_b(&mut self.state, &self.buffer, self.counter, false);
            self.key_pending = false;
            self.buffered = 0;
        }
        while !data.is_empty() {
            let take = data.len().min(BLAKE2B_BLOCK.saturating_sub(self.buffered));
            let end = self.buffered.saturating_add(take);
            if let (Some(target), Some(source)) =
                (self.buffer.get_mut(self.buffered..end), data.get(..take))
            {
                target.copy_from_slice(source);
            }
            self.buffered = end;
            data = data.get(take..).unwrap_or(&[]);
            if self.buffered == BLAKE2B_BLOCK && !data.is_empty() {
                self.counter = self
                    .counter
                    .saturating_add(u128::try_from(BLAKE2B_BLOCK).unwrap_or(0));
                compress_b(&mut self.state, &self.buffer, self.counter, false);
                self.buffered = 0;
            }
        }
    }

    /// Finalizes the digest.
    #[inline]
    #[must_use]
    pub fn finalize(mut self, output: &mut [u8]) -> usize {
        let length = self.output_length.min(output.len());
        if self.key_pending {
            self.counter = u128::try_from(BLAKE2B_BLOCK).unwrap_or(0);
            compress_b(&mut self.state, &self.buffer, self.counter, true);
            self.key_pending = false;
        } else {
            self.counter = self
                .counter
                .saturating_add(u128::try_from(self.buffered).unwrap_or(0));
            if let Some(rest) = self.buffer.get_mut(self.buffered..) {
                rest.fill(0);
            }
            compress_b(&mut self.state, &self.buffer, self.counter, true);
        }
        let mut bytes = [0_u8; 64];
        for (index, word) in self.state.iter().enumerate() {
            let start = index.saturating_mul(8);
            if let Some(slot) = bytes.get_mut(start..start.saturating_add(8)) {
                slot.copy_from_slice(&word.to_le_bytes());
            }
        }
        if let Some(target) = output.get_mut(..length) {
            if let Some(source) = bytes.get(..length) {
                target.copy_from_slice(source);
            }
        }
        length
    }
}

/// Incremental `BLAKE2s`.
#[derive(Debug, Clone)]
pub struct Blake2s {
    state: [u32; 8],
    buffer: [u8; BLAKE2S_BLOCK],
    buffered: usize,
    counter: u64,
    output_length: usize,
    key_pending: bool,
}

impl Blake2s {
    /// Creates a `BLAKE2s` state with an output length and optional key.
    ///
    /// # Errors
    ///
    /// Returns [`Error::UnsupportedKey`] when the output length is not 1..=32 or
    /// the key is longer than 32 bytes.
    #[inline]
    #[must_use = "the result must be handled"]
    pub fn new(output_length: usize, key: &[u8]) -> Result<Self, Error> {
        if output_length == 0 || output_length > 32 || key.len() > 32 {
            return Err(Error::UnsupportedKey);
        }
        let mut state = IV_S;
        state[0] ^= 0x0101_0000
            ^ (u32::try_from(key.len()).map_err(|_error| Error::UnsupportedKey)? << 8)
            ^ u32::try_from(output_length).map_err(|_error| Error::UnsupportedKey)?;
        let mut buffer = [0_u8; BLAKE2S_BLOCK];
        if !key.is_empty() {
            buffer
                .get_mut(..key.len())
                .ok_or(Error::UnsupportedKey)?
                .copy_from_slice(key);
        }
        Ok(Self {
            state,
            buffer,
            buffered: if key.is_empty() { 0 } else { BLAKE2S_BLOCK },
            counter: 0,
            output_length,
            key_pending: !key.is_empty(),
        })
    }

    /// Absorbs input bytes.
    #[inline]
    pub fn update(&mut self, mut data: &[u8]) {
        if self.key_pending {
            self.counter = u64::try_from(BLAKE2S_BLOCK).unwrap_or(0);
            compress_s(&mut self.state, &self.buffer, self.counter, false);
            self.key_pending = false;
            self.buffered = 0;
        }
        while !data.is_empty() {
            let take = data.len().min(BLAKE2S_BLOCK.saturating_sub(self.buffered));
            let end = self.buffered.saturating_add(take);
            if let (Some(target), Some(source)) =
                (self.buffer.get_mut(self.buffered..end), data.get(..take))
            {
                target.copy_from_slice(source);
            }
            self.buffered = end;
            data = data.get(take..).unwrap_or(&[]);
            if self.buffered == BLAKE2S_BLOCK && !data.is_empty() {
                self.counter = self
                    .counter
                    .saturating_add(u64::try_from(BLAKE2S_BLOCK).unwrap_or(0));
                compress_s(&mut self.state, &self.buffer, self.counter, false);
                self.buffered = 0;
            }
        }
    }

    /// Finalizes the digest.
    #[inline]
    #[must_use]
    pub fn finalize(mut self, output: &mut [u8]) -> usize {
        let length = self.output_length.min(output.len());
        if self.key_pending {
            self.counter = u64::try_from(BLAKE2S_BLOCK).unwrap_or(0);
            compress_s(&mut self.state, &self.buffer, self.counter, true);
            self.key_pending = false;
        } else {
            self.counter = self
                .counter
                .saturating_add(u64::try_from(self.buffered).unwrap_or(0));
            if let Some(rest) = self.buffer.get_mut(self.buffered..) {
                rest.fill(0);
            }
            compress_s(&mut self.state, &self.buffer, self.counter, true);
        }
        let mut bytes = [0_u8; 32];
        for (index, word) in self.state.iter().enumerate() {
            let start = index.saturating_mul(4);
            if let Some(slot) = bytes.get_mut(start..start.saturating_add(4)) {
                slot.copy_from_slice(&word.to_le_bytes());
            }
        }
        if let Some(target) = output.get_mut(..length) {
            if let Some(source) = bytes.get(..length) {
                target.copy_from_slice(source);
            }
        }
        length
    }
}

/// Computes one-shot `BLAKE2b`-512.
#[inline]
#[must_use]
pub fn blake2b512(data: &[u8]) -> [u8; 64] {
    let mut output = [0_u8; 64];
    if let Ok(mut state) = Blake2b::new(64, &[]) {
        state.update(data);
        let _ = state.finalize(&mut output);
    }
    output
}

/// Computes one-shot `BLAKE2s`-256.
#[inline]
#[must_use]
pub fn blake2s256(data: &[u8]) -> [u8; 32] {
    let mut output = [0_u8; 32];
    if let Ok(mut state) = Blake2s::new(32, &[]) {
        state.update(data);
        let _ = state.finalize(&mut output);
    }
    output
}

/// Computes keyed `BLAKE2b` with an arbitrary output length.
///
/// # Errors
///
/// Returns [`Error::UnsupportedKey`] for invalid key or output lengths.
#[inline]
#[must_use = "the result must be handled"]
pub fn blake2b(key: &[u8], data: &[u8], output: &mut [u8]) -> Result<(), Error> {
    let mut state = Blake2b::new(output.len(), key)?;
    state.update(data);
    let written = state.finalize(output);
    if written == output.len() {
        Ok(())
    } else {
        Err(Error::Invariant)
    }
}

/// Computes keyed `BLAKE2s` with an arbitrary output length.
///
/// # Errors
///
/// Returns [`Error::UnsupportedKey`] for invalid key or output lengths.
#[inline]
#[must_use = "the result must be handled"]
pub fn blake2s(key: &[u8], data: &[u8], output: &mut [u8]) -> Result<(), Error> {
    let mut state = Blake2s::new(output.len(), key)?;
    state.update(data);
    let written = state.finalize(output);
    if written == output.len() {
        Ok(())
    } else {
        Err(Error::Invariant)
    }
}

fn compress_b(state: &mut [u64; 8], block: &[u8; BLAKE2B_BLOCK], counter: u128, last: bool) {
    let mut message = [0_u64; 16];
    for (index, word) in message.iter_mut().enumerate() {
        let start = index.saturating_mul(8);
        let mut bytes = [0_u8; 8];
        if let Some(source) = block.get(start..start.saturating_add(8)) {
            bytes.copy_from_slice(source);
        }
        *word = u64::from_le_bytes(bytes);
    }
    let mut v = [0_u64; 16];
    v.get_mut(..8).unwrap_or(&mut []).copy_from_slice(state);
    v.get_mut(8..).unwrap_or(&mut []).copy_from_slice(&IV_B);
    v[12] ^= u64::try_from(counter & 0xffff_ffff_ffff_ffff).unwrap_or(0);
    v[13] ^= u64::try_from(counter >> 64).unwrap_or(0);
    if last {
        v[14] = !v[14];
    }
    for round in 0..BLAKE2B_ROUNDS {
        let sigma = SIGMA.get(round % 10).copied().unwrap_or(SIGMA[0]);
        mix_b(&mut v, sigma[0], sigma[1], 0, 4, 8, 12, message);
        mix_b(&mut v, sigma[2], sigma[3], 1, 5, 9, 13, message);
        mix_b(&mut v, sigma[4], sigma[5], 2, 6, 10, 14, message);
        mix_b(&mut v, sigma[6], sigma[7], 3, 7, 11, 15, message);
        mix_b(&mut v, sigma[8], sigma[9], 0, 5, 10, 15, message);
        mix_b(&mut v, sigma[10], sigma[11], 1, 6, 11, 12, message);
        mix_b(&mut v, sigma[12], sigma[13], 2, 7, 8, 13, message);
        mix_b(&mut v, sigma[14], sigma[15], 3, 4, 9, 14, message);
    }
    for index in 0..8 {
        state[index] ^= v[index] ^ v[index + 8];
    }
}

#[allow(clippy::too_many_arguments)]
const fn mix_b(
    v: &mut [u64; 16],
    x: usize,
    y: usize,
    a: usize,
    b: usize,
    c: usize,
    d: usize,
    message: [u64; 16],
) {
    v[a] = v[a].wrapping_add(v[b]).wrapping_add(message[x]);
    v[d] = (v[d] ^ v[a]).rotate_right(32);
    v[c] = v[c].wrapping_add(v[d]);
    v[b] = (v[b] ^ v[c]).rotate_right(24);
    v[a] = v[a].wrapping_add(v[b]).wrapping_add(message[y]);
    v[d] = (v[d] ^ v[a]).rotate_right(16);
    v[c] = v[c].wrapping_add(v[d]);
    v[b] = (v[b] ^ v[c]).rotate_right(63);
}

fn compress_s(state: &mut [u32; 8], block: &[u8; BLAKE2S_BLOCK], counter: u64, last: bool) {
    let mut message = [0_u32; 16];
    for (index, word) in message.iter_mut().enumerate() {
        let start = index.saturating_mul(4);
        let mut bytes = [0_u8; 4];
        if let Some(source) = block.get(start..start.saturating_add(4)) {
            bytes.copy_from_slice(source);
        }
        *word = u32::from_le_bytes(bytes);
    }
    let mut v = [0_u32; 16];
    v.get_mut(..8).unwrap_or(&mut []).copy_from_slice(state);
    v.get_mut(8..).unwrap_or(&mut []).copy_from_slice(&IV_S);
    v[12] ^= u32::try_from(counter & 0xffff_ffff).unwrap_or(0);
    v[13] ^= u32::try_from(counter >> 32).unwrap_or(0);
    if last {
        v[14] = !v[14];
    }
    for round in 0..BLAKE2S_ROUNDS {
        let sigma = SIGMA.get(round % 10).copied().unwrap_or(SIGMA[0]);
        mix_s(&mut v, sigma[0], sigma[1], 0, 4, 8, 12, message);
        mix_s(&mut v, sigma[2], sigma[3], 1, 5, 9, 13, message);
        mix_s(&mut v, sigma[4], sigma[5], 2, 6, 10, 14, message);
        mix_s(&mut v, sigma[6], sigma[7], 3, 7, 11, 15, message);
        mix_s(&mut v, sigma[8], sigma[9], 0, 5, 10, 15, message);
        mix_s(&mut v, sigma[10], sigma[11], 1, 6, 11, 12, message);
        mix_s(&mut v, sigma[12], sigma[13], 2, 7, 8, 13, message);
        mix_s(&mut v, sigma[14], sigma[15], 3, 4, 9, 14, message);
    }
    for index in 0..8 {
        state[index] ^= v[index] ^ v[index + 8];
    }
}

#[allow(clippy::too_many_arguments)]
const fn mix_s(
    v: &mut [u32; 16],
    x: usize,
    y: usize,
    a: usize,
    b: usize,
    c: usize,
    d: usize,
    message: [u32; 16],
) {
    v[a] = v[a].wrapping_add(v[b]).wrapping_add(message[x]);
    v[d] = (v[d] ^ v[a]).rotate_right(16);
    v[c] = v[c].wrapping_add(v[d]);
    v[b] = (v[b] ^ v[c]).rotate_right(12);
    v[a] = v[a].wrapping_add(v[b]).wrapping_add(message[y]);
    v[d] = (v[d] ^ v[a]).rotate_right(8);
    v[c] = v[c].wrapping_add(v[d]);
    v[b] = (v[b] ^ v[c]).rotate_right(7);
}

#[cfg(test)]
mod tests {
    #![allow(clippy::expect_used, clippy::std_instead_of_alloc, clippy::unwrap_used)]

    use super::{Blake2b, Blake2s, blake2b, blake2b512, blake2s, blake2s256};
    use core::fmt::Write as _;
    use std::string::String;

    fn hex(bytes: &[u8]) -> String {
        let mut output = String::new();
        for byte in bytes {
            let _ = write!(output, "{byte:02x}");
        }
        output
    }

    #[test]
    fn matches_rfc_vectors() {
        assert_eq!(
            hex(&blake2b512(b"")),
            concat!(
                "786a02f742015903c6c6fd852552d272912f4740e15847618a86e217f71f5419",
                "d25e1031afee585313896444934eb04b903a685b1448b755d56f701afe9be2ce"
            )
        );
        assert_eq!(
            hex(&blake2b512(b"abc")),
            concat!(
                "ba80a53f981c4d0d6a2797b69f12f6e94c212f14685ac4b74b12bb6fdbffa2d1",
                "7d87c5392aab792dc252d5de4533cc9518d38aa8dbf1925ab92386edd4009923"
            )
        );
        assert_eq!(
            hex(&blake2s256(b"")),
            "69217a3079908094e11121d042354a7c1f55b6482ca1a51e1b250dfd1ed0eef9"
        );
        assert_eq!(
            hex(&blake2s256(b"abc")),
            "508c5e8c327c14e2e1a72ba34eeb452f37458b209ed63a294d999b4c86675982"
        );
    }

    #[test]
    fn incremental_and_keyed_match_one_shot() {
        let mut one_shot = [0_u8; 64];
        blake2b(b"key", b"message", &mut one_shot).expect("one shot");
        let mut state = Blake2b::new(64, b"key").expect("state");
        state.update(b"mes");
        state.update(b"sage");
        let mut incremental = [0_u8; 64];
        let _ = state.finalize(&mut incremental);
        assert_eq!(one_shot, incremental);
        assert_eq!(
            hex(&one_shot),
            concat!(
                "550d438c7cd4e1861c529cf87c953e28370a62b11df72caf642bdd4b9fbef799",
                "7fdfe5db511d51c331260799fc68d4ce15ebe934498a494af9e77d4c88fb3efd"
            )
        );

        let mut one_shot = [0_u8; 32];
        blake2s(b"", b"message", &mut one_shot).expect("blake2s");
        let mut state = Blake2s::new(32, b"").expect("state");
        state.update(b"message");
        let mut incremental = [0_u8; 32];
        let _ = state.finalize(&mut incremental);
        assert_eq!(one_shot, incremental);
    }
}
