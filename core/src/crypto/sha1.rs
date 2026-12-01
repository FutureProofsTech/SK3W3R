//! SHA-1 (FIPS 180-4).
//!
//! SHA-1 is provided only for legacy certificate-identifier compatibility
//! (for example OCSP `CertID` hashes). It must not be used for signatures.

const INITIAL: [u32; 5] = [
    0x6745_2301,
    0xefcd_ab89,
    0x98ba_dcfe,
    0x1032_5476,
    0xc3d2_e1f0,
];

/// Incremental SHA-1 state.
#[derive(Debug, Clone)]
#[non_exhaustive]
pub struct Sha1 {
    state: [u32; 5],
    buffer: [u8; 64],
    buffered: usize,
    length: u64,
}

impl Sha1 {
    /// Creates a new SHA-1 state.
    #[inline]
    #[must_use]
    pub const fn new() -> Self {
        Self {
            state: INITIAL,
            buffer: [0; 64],
            buffered: 0,
            length: 0,
        }
    }

    /// Feeds bytes into the digest.
    #[inline]
    pub fn update(&mut self, mut data: &[u8]) {
        let data_length = u64::try_from(data.len()).unwrap_or(u64::MAX);
        self.length = self.length.wrapping_add(data_length);

        if self.buffered > 0 {
            let needed = 64_usize.saturating_sub(self.buffered);
            let take = data.len().min(needed);
            let end = self.buffered.saturating_add(take);
            if let (Some(target), Some(source)) =
                (self.buffer.get_mut(self.buffered..end), data.get(..take))
            {
                for (destination, &byte) in target.iter_mut().zip(source) {
                    *destination = byte;
                }
            }
            self.buffered = end;
            data = data.get(take..).unwrap_or(&[]);

            if self.buffered == 64 {
                let block = self.buffer;
                self.compress(&block);
                self.buffered = 0;
            }
        }

        while data.len() >= 64 {
            if let Some(block) = data.get(..64) {
                let mut block_array = [0_u8; 64];
                block_array.copy_from_slice(block);
                self.compress(&block_array);
            }
            data = data.get(64..).unwrap_or(&[]);
        }

        if !data.is_empty() {
            let end = self.buffered.saturating_add(data.len());
            if let Some(target) = self.buffer.get_mut(self.buffered..end) {
                for (destination, &byte) in target.iter_mut().zip(data) {
                    *destination = byte;
                }
            }
            self.buffered = end;
        }
    }

    /// Finalizes the digest and returns 20 bytes.
    #[inline]
    #[must_use]
    pub fn finalize(mut self) -> [u8; 20] {
        let bit_length = self.length.wrapping_mul(8).to_be_bytes();
        let buffered = self.buffered.min(63);

        if let Some(slot) = self.buffer.get_mut(buffered) {
            *slot = 0x80;
        }

        if buffered >= 56 {
            for byte in self
                .buffer
                .get_mut(buffered.saturating_add(1)..64)
                .unwrap_or(&mut [])
            {
                *byte = 0;
            }
            let block = self.buffer;
            self.compress(&block);
            self.buffer = [0; 64];
        } else {
            for byte in self
                .buffer
                .get_mut(buffered.saturating_add(1)..56)
                .unwrap_or(&mut [])
            {
                *byte = 0;
            }
        }

        if let Some(target) = self.buffer.get_mut(56..64) {
            for (destination, byte) in target.iter_mut().zip(bit_length) {
                *destination = byte;
            }
        }
        let block = self.buffer;
        self.compress(&block);

        let mut output = [0_u8; 20];
        for (chunk, word) in output.chunks_exact_mut(4).zip(self.state) {
            for (destination, byte) in chunk.iter_mut().zip(word.to_be_bytes()) {
                *destination = byte;
            }
        }

        output
    }

    #[allow(clippy::many_single_char_names)] // SHA-1 round variables are conventionally a..e.
    fn compress(&mut self, block: &[u8; 64]) {
        let mut schedule = [0_u32; 80];
        for (index, chunk) in block.chunks_exact(4).enumerate() {
            let array: [u8; 4] = match chunk.try_into() {
                Ok(value) => value,
                Err(_error) => return,
            };
            if let Some(slot) = schedule.get_mut(index) {
                *slot = u32::from_be_bytes(array);
            }
        }
        for index in 16_usize..80 {
            let w3 = schedule.get(index.saturating_sub(3)).copied().unwrap_or(0);
            let w8 = schedule.get(index.saturating_sub(8)).copied().unwrap_or(0);
            let w14 = schedule.get(index.saturating_sub(14)).copied().unwrap_or(0);
            let w16 = schedule.get(index.saturating_sub(16)).copied().unwrap_or(0);
            if let Some(slot) = schedule.get_mut(index) {
                *slot = (w3 ^ w8 ^ w14 ^ w16).rotate_left(1);
            }
        }

        let [mut a, mut b, mut c, mut d, mut e] = self.state;
        for (index, word) in schedule.iter().copied().enumerate() {
            let (function, constant) = match index {
                0..=19 => ((b & c) | ((!b) & d), 0x5a82_7999_u32),
                20..=39 => (b ^ c ^ d, 0x6ed9_eba1_u32),
                40..=59 => ((b & c) | (b & d) | (c & d), 0x8f1b_bcdc_u32),
                _ => (b ^ c ^ d, 0xca62_c1d6_u32),
            };
            let temp = a
                .rotate_left(5)
                .wrapping_add(function)
                .wrapping_add(e)
                .wrapping_add(constant)
                .wrapping_add(word);
            e = d;
            d = c;
            c = b.rotate_left(30);
            b = a;
            a = temp;
        }

        let [a0, b0, c0, d0, e0] = self.state;
        self.state = [
            a0.wrapping_add(a),
            b0.wrapping_add(b),
            c0.wrapping_add(c),
            d0.wrapping_add(d),
            e0.wrapping_add(e),
        ];
    }
}

impl Default for Sha1 {
    #[inline]
    fn default() -> Self {
        Self::new()
    }
}

/// Computes one-shot SHA-1.
#[inline]
#[must_use]
pub fn sha1(data: &[u8]) -> [u8; 20] {
    let mut state = Sha1::new();
    state.update(data);
    state.finalize()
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

    use super::{Sha1, sha1};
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
    fn matches_nist_vectors() {
        assert_eq!(hex(&sha1(b"")), "da39a3ee5e6b4b0d3255bfef95601890afd80709");
        assert_eq!(
            hex(&sha1(b"abc")),
            "a9993e364706816aba3e25717850c26c9cd0d89d"
        );
        assert_eq!(
            hex(&sha1(
                b"abcdbcdecdefdefgefghfghighijhijkijkljklmklmnlmnomnopnopq"
            )),
            "84983e441c3bd26ebaae4aa1f95129e5e54670f1"
        );
    }

    #[test]
    fn incremental_updates_match_one_shot() {
        let data = b"the quick brown fox jumps over the lazy dog";
        let mut incremental = Sha1::new();
        incremental.update(&data[..7]);
        incremental.update(&data[7..20]);
        incremental.update(&data[20..]);
        assert_eq!(incremental.finalize(), sha1(data));
    }
}
