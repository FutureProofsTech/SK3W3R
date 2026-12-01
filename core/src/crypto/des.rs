//! DES and triple-DES block ciphers.
//!
//! Retained for legacy classification and interoperability tests. DES and
//! two-key 3DES are obsolete; use AES for new designs.

#![allow(clippy::arithmetic_side_effects)] // DES bit operations are intentionally wrapping.
#![allow(clippy::indexing_slicing)] // Fixed permutation and S-box indices.

const IP: [u8; 64] = [
    58, 50, 42, 34, 26, 18, 10, 2, 60, 52, 44, 36, 28, 20, 12, 4, 62, 54, 46, 38, 30, 22, 14, 6,
    64, 56, 48, 40, 32, 24, 16, 8, 57, 49, 41, 33, 25, 17, 9, 1, 59, 51, 43, 35, 27, 19, 11, 3, 61,
    53, 45, 37, 29, 21, 13, 5, 63, 55, 47, 39, 31, 23, 15, 7,
];
const FP: [u8; 64] = [
    40, 8, 48, 16, 56, 24, 64, 32, 39, 7, 47, 15, 55, 23, 63, 31, 38, 6, 46, 14, 54, 22, 62, 30,
    37, 5, 45, 13, 53, 21, 61, 29, 36, 4, 44, 12, 52, 20, 60, 28, 35, 3, 43, 11, 51, 19, 59, 27,
    34, 2, 42, 10, 50, 18, 58, 26, 33, 1, 41, 9, 49, 17, 57, 25,
];
const E: [u8; 48] = [
    32, 1, 2, 3, 4, 5, 4, 5, 6, 7, 8, 9, 8, 9, 10, 11, 12, 13, 12, 13, 14, 15, 16, 17, 16, 17, 18,
    19, 20, 21, 20, 21, 22, 23, 24, 25, 24, 25, 26, 27, 28, 29, 28, 29, 30, 31, 32, 1,
];
const P: [u8; 32] = [
    16, 7, 20, 21, 29, 12, 28, 17, 1, 15, 23, 26, 5, 18, 31, 10, 2, 8, 24, 14, 32, 27, 3, 9, 19,
    13, 30, 6, 22, 11, 4, 25,
];
const PC1: [u8; 56] = [
    57, 49, 41, 33, 25, 17, 9, 1, 58, 50, 42, 34, 26, 18, 10, 2, 59, 51, 43, 35, 27, 19, 11, 3, 60,
    52, 44, 36, 63, 55, 47, 39, 31, 23, 15, 7, 62, 54, 46, 38, 30, 22, 14, 6, 61, 53, 45, 37, 29,
    21, 13, 5, 28, 20, 12, 4,
];
const PC2: [u8; 48] = [
    14, 17, 11, 24, 1, 5, 3, 28, 15, 6, 21, 10, 23, 19, 12, 4, 26, 8, 16, 7, 27, 20, 13, 2, 41, 52,
    31, 37, 47, 55, 30, 40, 51, 45, 33, 48, 44, 49, 39, 56, 34, 53, 46, 42, 50, 36, 29, 32,
];
const SHIFTS: [u8; 16] = [1, 1, 2, 2, 2, 2, 2, 2, 1, 2, 2, 2, 2, 2, 2, 1];
const SBOX: [[u8; 64]; 8] = [
    [
        14, 4, 13, 1, 2, 15, 11, 8, 3, 10, 6, 12, 5, 9, 0, 7, 0, 15, 7, 4, 14, 2, 13, 1, 10, 6, 12,
        11, 9, 5, 3, 8, 4, 1, 14, 8, 13, 6, 2, 11, 15, 12, 9, 7, 3, 10, 5, 0, 15, 12, 8, 2, 4, 9,
        1, 7, 5, 11, 3, 14, 10, 0, 6, 13,
    ],
    [
        15, 1, 8, 14, 6, 11, 3, 4, 9, 7, 2, 13, 12, 0, 5, 10, 3, 13, 4, 7, 15, 2, 8, 14, 12, 0, 1,
        10, 6, 9, 11, 5, 0, 14, 7, 11, 10, 4, 13, 1, 5, 8, 12, 6, 9, 3, 2, 15, 13, 8, 10, 1, 3, 15,
        4, 2, 11, 6, 7, 12, 0, 5, 14, 9,
    ],
    [
        10, 0, 9, 14, 6, 3, 15, 5, 1, 13, 12, 7, 11, 4, 2, 8, 13, 7, 0, 9, 3, 4, 6, 10, 2, 8, 5,
        14, 12, 11, 15, 1, 13, 6, 4, 9, 8, 15, 3, 0, 11, 1, 2, 12, 5, 10, 14, 7, 1, 10, 13, 0, 6,
        9, 8, 7, 4, 15, 14, 3, 11, 5, 2, 12,
    ],
    [
        7, 13, 14, 3, 0, 6, 9, 10, 1, 2, 8, 5, 11, 12, 4, 15, 13, 8, 11, 5, 6, 15, 0, 3, 4, 7, 2,
        12, 1, 10, 14, 9, 10, 6, 9, 0, 12, 11, 7, 13, 15, 1, 3, 14, 5, 2, 8, 4, 3, 15, 0, 6, 10, 1,
        13, 8, 9, 4, 5, 11, 12, 7, 2, 14,
    ],
    [
        2, 12, 4, 1, 7, 10, 11, 6, 8, 5, 3, 15, 13, 0, 14, 9, 14, 11, 2, 12, 4, 7, 13, 1, 5, 0, 15,
        10, 3, 9, 8, 6, 4, 2, 1, 11, 10, 13, 7, 8, 15, 9, 12, 5, 6, 3, 0, 14, 11, 8, 12, 7, 1, 14,
        2, 13, 6, 15, 0, 9, 10, 4, 5, 3,
    ],
    [
        12, 1, 10, 15, 9, 2, 6, 8, 0, 13, 3, 4, 14, 7, 5, 11, 10, 15, 4, 2, 7, 12, 9, 5, 6, 1, 13,
        14, 0, 11, 3, 8, 9, 14, 15, 5, 2, 8, 12, 3, 7, 0, 4, 10, 1, 13, 11, 6, 4, 3, 2, 12, 9, 5,
        15, 10, 11, 14, 1, 7, 6, 0, 8, 13,
    ],
    [
        4, 11, 2, 14, 15, 0, 8, 13, 3, 12, 9, 7, 5, 10, 6, 1, 13, 0, 11, 7, 4, 9, 1, 10, 14, 3, 5,
        12, 2, 15, 8, 6, 1, 4, 11, 13, 12, 3, 7, 14, 10, 15, 6, 8, 0, 5, 9, 2, 6, 11, 13, 8, 1, 4,
        10, 7, 9, 5, 0, 15, 14, 2, 3, 12,
    ],
    [
        13, 2, 8, 4, 6, 15, 11, 1, 10, 9, 3, 14, 5, 0, 12, 7, 1, 15, 13, 8, 10, 3, 7, 4, 12, 5, 6,
        11, 0, 14, 9, 2, 7, 11, 4, 1, 9, 12, 14, 2, 0, 6, 10, 13, 15, 3, 5, 8, 2, 1, 14, 7, 4, 10,
        8, 13, 15, 12, 9, 0, 3, 5, 6, 11,
    ],
];

/// DES block cipher.
#[derive(Debug, Clone)]
pub struct Des {
    subkeys: [u64; 16],
}

impl Des {
    /// Expands an 8-byte DES key.
    #[inline]
    #[must_use]
    pub fn new(key: &[u8; 8]) -> Self {
        let key = u64::from_be_bytes(*key);
        let pc1 = permute(key, 64, &PC1);
        let mut c = (pc1 >> 28) & 0x0fff_ffff;
        let mut d = pc1 & 0x0fff_ffff;
        let mut subkeys = [0_u64; 16];
        for (index, shift) in SHIFTS.iter().enumerate() {
            c = rotate28(c, *shift);
            d = rotate28(d, *shift);
            subkeys[index] = permute((c << 28) | d, 56, &PC2);
        }
        Self { subkeys }
    }

    /// Encrypts one 8-byte block.
    #[inline]
    #[must_use]
    pub fn encrypt_block(&self, block: &[u8; 8]) -> [u8; 8] {
        crypt(&self.subkeys, *block)
    }

    /// Decrypts one 8-byte block.
    #[inline]
    #[must_use]
    pub fn decrypt_block(&self, block: &[u8; 8]) -> [u8; 8] {
        let mut reversed = [0_u64; 16];
        for (index, key) in self.subkeys.iter().rev().enumerate() {
            reversed[index] = *key;
        }
        crypt(&reversed, *block)
    }
}

/// Triple-DES in EDE mode.
#[derive(Debug, Clone)]
pub struct TripleDes {
    first: Des,
    second: Des,
    third: Des,
}

impl TripleDes {
    /// Creates three-key 3DES (EDE3).
    #[inline]
    #[must_use]
    pub fn new_ede3(key: &[u8; 24]) -> Self {
        let mut first = [0_u8; 8];
        let mut second = [0_u8; 8];
        let mut third = [0_u8; 8];
        first.copy_from_slice(&key[..8]);
        second.copy_from_slice(&key[8..16]);
        third.copy_from_slice(&key[16..24]);
        Self {
            first: Des::new(&first),
            second: Des::new(&second),
            third: Des::new(&third),
        }
    }

    /// Creates two-key 3DES (EDE2, K1/K2/K1).
    #[inline]
    #[must_use]
    pub fn new_ede2(key: &[u8; 16]) -> Self {
        let mut first = [0_u8; 8];
        let mut second = [0_u8; 8];
        first.copy_from_slice(&key[..8]);
        second.copy_from_slice(&key[8..16]);
        Self {
            first: Des::new(&first),
            second: Des::new(&second),
            third: Des::new(&first),
        }
    }

    /// Encrypts one 8-byte block.
    #[inline]
    #[must_use]
    pub fn encrypt_block(&self, block: &[u8; 8]) -> [u8; 8] {
        self.third
            .encrypt_block(&self.second.decrypt_block(&self.first.encrypt_block(block)))
    }

    /// Decrypts one 8-byte block.
    #[inline]
    #[must_use]
    pub fn decrypt_block(&self, block: &[u8; 8]) -> [u8; 8] {
        self.first
            .decrypt_block(&self.second.encrypt_block(&self.third.decrypt_block(block)))
    }
}

fn crypt(subkeys: &[u64; 16], block: [u8; 8]) -> [u8; 8] {
    let input = u64::from_be_bytes(block);
    let permuted = permute(input, 64, &IP);
    let mut left = u32::try_from(permuted >> 32).unwrap_or(0);
    let mut right = u32::try_from(permuted & 0xffff_ffff).unwrap_or(0);
    for key in subkeys {
        let next = left ^ feistel(right, *key);
        left = right;
        right = next;
    }
    let preoutput = (u64::from(right) << 32) | u64::from(left);
    permute(preoutput, 64, &FP).to_be_bytes()
}

fn feistel(right: u32, subkey: u64) -> u32 {
    let expanded = permute(u64::from(right), 32, &E) ^ subkey;
    let mut substituted = 0_u32;
    for index in 0..8 {
        let shift = 42_u32.saturating_sub(u32::try_from(index).unwrap_or(0).saturating_mul(6));
        let six = u8::try_from((expanded >> shift) & 0x3f).unwrap_or(0);
        let row = ((six >> 4) & 0x2) | (six & 1);
        let column = (six >> 1) & 0x0f;
        let value = SBOX
            .get(index)
            .and_then(|table| {
                table.get(
                    usize::from(row)
                        .saturating_mul(16)
                        .saturating_add(usize::from(column)),
                )
            })
            .copied()
            .unwrap_or(0);
        substituted = (substituted << 4) | u32::from(value);
    }
    u32::try_from(permute(u64::from(substituted), 32, &P) & 0xffff_ffff).unwrap_or(0)
}

fn permute(input: u64, input_bits: usize, table: &[u8]) -> u64 {
    let mut output = 0_u64;
    for position in table {
        let shift = input_bits.saturating_sub(usize::from(*position));
        output = (output << 1) | ((input >> shift) & 1);
    }
    output
}

const fn rotate28(value: u64, shift: u8) -> u64 {
    let value = value & 0x0fff_ffff;
    ((value << shift) | (value >> (28 - shift))) & 0x0fff_ffff
}

#[cfg(test)]
mod tests {
    #![allow(clippy::std_instead_of_alloc)]

    use super::{Des, TripleDes};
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
    fn matches_des_vector() {
        let key = [0x13, 0x34, 0x57, 0x79, 0x9b, 0xbc, 0xdf, 0xf1];
        let block = [0x01, 0x23, 0x45, 0x67, 0x89, 0xab, 0xcd, 0xef];
        let des = Des::new(&key);
        let expected = [0x85, 0xe8, 0x13, 0x54, 0x0f, 0x0a, 0xb4, 0x05];
        assert_eq!(hex(&des.encrypt_block(&block)), hex(&expected));
        assert_eq!(des.decrypt_block(&expected), block);
    }

    #[test]
    fn matches_triple_des_ede3_vector() {
        let key = [
            0x01, 0x23, 0x45, 0x67, 0x89, 0xab, 0xcd, 0xef, 0xfe, 0xdc, 0xba, 0x98, 0x76, 0x54,
            0x32, 0x10, 0x01, 0x23, 0x45, 0x67, 0x89, 0xab, 0xcd, 0xef,
        ];
        let block = [0x01, 0x23, 0x45, 0x67, 0x89, 0xab, 0xcd, 0xef];
        let cipher = TripleDes::new_ede3(&key);
        let expected = [0x1a, 0x4d, 0x67, 0x2d, 0xca, 0x6c, 0xb3, 0x35];
        assert_eq!(cipher.encrypt_block(&block), expected);
        assert_eq!(cipher.decrypt_block(&expected), block);
    }
}
