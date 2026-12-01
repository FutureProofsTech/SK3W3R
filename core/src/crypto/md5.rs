//! MD5 (RFC 1321), retained for legacy classification.
//!
//! MD5 is cryptographically broken and must not be used for new signatures.

#![allow(clippy::arithmetic_side_effects)] // MD5 mixing is intentionally wrapping.
#![allow(clippy::indexing_slicing)] // Fixed block and schedule indices.

const INITIAL: [u32; 4] = [0x6745_2301, 0xefcd_ab89, 0x98ba_dcfe, 0x1032_5476];
const SHIFTS: [u32; 64] = [
    7, 12, 17, 22, 7, 12, 17, 22, 7, 12, 17, 22, 7, 12, 17, 22, 5, 9, 14, 20, 5, 9, 14, 20, 5, 9,
    14, 20, 5, 9, 14, 20, 4, 11, 16, 23, 4, 11, 16, 23, 4, 11, 16, 23, 4, 11, 16, 23, 6, 10, 15,
    21, 6, 10, 15, 21, 6, 10, 15, 21, 6, 10, 15, 21,
];
const K: [u32; 64] = [
    0xd76a_a478,
    0xe8c7_b756,
    0x2420_70db,
    0xc1bd_ceee,
    0xf57c_0faf,
    0x4787_c62a,
    0xa830_4613,
    0xfd46_9501,
    0x6980_98d8,
    0x8b44_f7af,
    0xffff_5bb1,
    0x895c_d7be,
    0x6b90_1122,
    0xfd98_7193,
    0xa679_438e,
    0x49b4_0821,
    0xf61e_2562,
    0xc040_b340,
    0x265e_5a51,
    0xe9b6_c7aa,
    0xd62f_105d,
    0x0244_1453,
    0xd8a1_e681,
    0xe7d3_fbc8,
    0x21e1_cde6,
    0xc337_07d6,
    0xf4d5_0d87,
    0x455a_14ed,
    0xa9e3_e905,
    0xfcef_a3f8,
    0x676f_02d9,
    0x8d2a_4c8a,
    0xfffa_3942,
    0x8771_f681,
    0x6d9d_6122,
    0xfde5_380c,
    0xa4be_ea44,
    0x4bde_cfa9,
    0xf6bb_4b60,
    0xbebf_bc70,
    0x289b_7ec6,
    0xeaa1_27fa,
    0xd4ef_3085,
    0x0488_1d05,
    0xd9d4_d039,
    0xe6db_99e5,
    0x1fa2_7cf8,
    0xc4ac_5665,
    0xf429_2244,
    0x432a_ff97,
    0xab94_23a7,
    0xfc93_a039,
    0x655b_59c3,
    0x8f0c_cc92,
    0xffef_f47d,
    0x8584_5dd1,
    0x6fa8_7e4f,
    0xfe2c_e6e0,
    0xa301_4314,
    0x4e08_11a1,
    0xf753_7e82,
    0xbd3a_f235,
    0x2ad7_d2bb,
    0xeb86_d391,
];

/// Incremental MD5 state.
#[derive(Debug, Clone)]
pub struct Md5 {
    state: [u32; 4],
    buffer: [u8; 64],
    buffered: usize,
    length: u64,
}

impl Md5 {
    /// Creates a new MD5 state.
    #[inline]
    #[must_use]
    pub const fn new() -> Self {
        Self {
            state: INITIAL,
            buffer: [0_u8; 64],
            buffered: 0,
            length: 0,
        }
    }

    /// Feeds bytes into the digest.
    #[inline]
    pub fn update(&mut self, mut data: &[u8]) {
        self.length = self
            .length
            .wrapping_add(u64::try_from(data.len()).unwrap_or(u64::MAX));
        while !data.is_empty() {
            let take = data.len().min(64_usize.saturating_sub(self.buffered));
            let end = self.buffered.saturating_add(take);
            if let (Some(target), Some(source)) =
                (self.buffer.get_mut(self.buffered..end), data.get(..take))
            {
                target.copy_from_slice(source);
            }
            self.buffered = end;
            data = data.get(take..).unwrap_or(&[]);
            if self.buffered == 64 {
                compress(&mut self.state, &self.buffer);
                self.buffered = 0;
            }
        }
    }

    /// Finalizes the digest.
    #[inline]
    #[must_use]
    pub fn finalize(mut self) -> [u8; 16] {
        let bit_length = self.length.wrapping_mul(8);
        let mut padding = [0_u8; 64];
        padding[0] = 0x80;
        let pad_length = if self.buffered < 56 {
            56_usize.saturating_sub(self.buffered)
        } else {
            120_usize.saturating_sub(self.buffered)
        };
        self.update(&padding[..pad_length]);
        self.update(&bit_length.to_le_bytes());
        let mut output = [0_u8; 16];
        for (index, word) in self.state.iter().enumerate() {
            let start = index.saturating_mul(4);
            if let Some(slot) = output.get_mut(start..start.saturating_add(4)) {
                slot.copy_from_slice(&word.to_le_bytes());
            }
        }
        output
    }
}

impl Default for Md5 {
    #[inline]
    fn default() -> Self {
        Self::new()
    }
}

/// Computes one-shot MD5.
#[inline]
#[must_use]
pub fn md5(data: &[u8]) -> [u8; 16] {
    let mut state = Md5::new();
    state.update(data);
    state.finalize()
}

fn compress(state: &mut [u32; 4], block: &[u8; 64]) {
    let mut words = [0_u32; 16];
    for (index, word) in words.iter_mut().enumerate() {
        let start = index.saturating_mul(4);
        let mut bytes = [0_u8; 4];
        if let Some(source) = block.get(start..start.saturating_add(4)) {
            bytes.copy_from_slice(source);
        }
        *word = u32::from_le_bytes(bytes);
    }
    let [mut a, mut b, mut c, mut d] = *state;
    for index in 0..64 {
        let (function, word_index) = if index < 16 {
            ((b & c) | (!b & d), index)
        } else if index < 32 {
            (
                (d & b) | (!d & c),
                (5_usize.saturating_mul(index).saturating_add(1)) % 16,
            )
        } else if index < 48 {
            (
                b ^ c ^ d,
                (3_usize.saturating_mul(index).saturating_add(5)) % 16,
            )
        } else {
            (c ^ (b | !d), (7_usize.saturating_mul(index)) % 16)
        };
        let word = words.get(word_index).copied().unwrap_or(0);
        let constant = K.get(index).copied().unwrap_or(0);
        let shift = SHIFTS.get(index).copied().unwrap_or(0);
        let next = a
            .wrapping_add(function)
            .wrapping_add(word)
            .wrapping_add(constant)
            .rotate_left(shift)
            .wrapping_add(b);
        a = d;
        d = c;
        c = b;
        b = next;
    }
    state[0] = state[0].wrapping_add(a);
    state[1] = state[1].wrapping_add(b);
    state[2] = state[2].wrapping_add(c);
    state[3] = state[3].wrapping_add(d);
}

#[cfg(test)]
mod tests {
    #![allow(clippy::std_instead_of_alloc, clippy::unwrap_used)]

    use super::md5;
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
    fn matches_rfc1321_vectors() {
        assert_eq!(hex(&md5(b"")), "d41d8cd98f00b204e9800998ecf8427e");
        assert_eq!(hex(&md5(b"abc")), "900150983cd24fb0d6963f7d28e17f72");
        assert_eq!(
            hex(&md5(b"The quick brown fox jumps over the lazy dog")),
            "9e107d9d372bb6826bd81d3542a419d6"
        );
    }
}
