//! Camellia block cipher (RFC 3713).

#![allow(clippy::arithmetic_side_effects)] // Camellia mixing is intentionally wrapping.
#![allow(clippy::indexing_slicing)] // Fixed S-box and subkey indices.

use crate::error::Error;

const MASK32: u32 = 0xffff_ffff;
const MASK64: u64 = 0xffff_ffff_ffff_ffff;

const SBOX1: [u8; 256] = [
    112, 130, 44, 236, 179, 39, 192, 229, 228, 133, 87, 53, 234, 12, 174, 65, 35, 239, 107, 147,
    69, 25, 165, 33, 237, 14, 79, 78, 29, 101, 146, 189, 134, 184, 175, 143, 124, 235, 31, 206, 62,
    48, 220, 95, 94, 197, 11, 26, 166, 225, 57, 202, 213, 71, 93, 61, 217, 1, 90, 214, 81, 86, 108,
    77, 139, 13, 154, 102, 251, 204, 176, 45, 116, 18, 43, 32, 240, 177, 132, 153, 223, 76, 203,
    194, 52, 126, 118, 5, 109, 183, 169, 49, 209, 23, 4, 215, 20, 88, 58, 97, 222, 27, 17, 28, 50,
    15, 156, 22, 83, 24, 242, 34, 254, 68, 207, 178, 195, 181, 122, 145, 36, 8, 232, 168, 96, 252,
    105, 80, 170, 208, 160, 125, 161, 137, 98, 151, 84, 91, 30, 149, 224, 255, 100, 210, 16, 196,
    0, 72, 163, 247, 117, 219, 138, 3, 230, 218, 9, 63, 221, 148, 135, 92, 131, 2, 205, 74, 144,
    51, 115, 103, 246, 243, 157, 127, 191, 226, 82, 155, 216, 38, 200, 55, 198, 59, 129, 150, 111,
    75, 19, 190, 99, 46, 233, 121, 167, 140, 159, 110, 188, 142, 41, 245, 249, 182, 47, 253, 180,
    89, 120, 152, 6, 106, 231, 70, 113, 186, 212, 37, 171, 66, 136, 162, 141, 250, 114, 7, 185, 85,
    248, 238, 172, 10, 54, 73, 42, 104, 60, 56, 241, 164, 64, 40, 211, 123, 187, 201, 67, 193, 21,
    227, 173, 244, 119, 199, 128, 158,
];

const SIGMA: [u64; 6] = [
    0xa09e_667f_3bcc_908b,
    0xb67a_e858_4caa_73b2,
    0xc6ef_372f_e94f_82be,
    0x54ff_53a5_f1d3_6f1c,
    0x10e5_27fa_de68_2d1d,
    0xb056_88c2_b3e6_c1fd,
];

/// Camellia key sizes.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
#[non_exhaustive]
pub enum CamelliaKeySize {
    /// 128-bit key.
    Bits128,
    /// 192-bit key.
    Bits192,
    /// 256-bit key.
    Bits256,
}

/// Camellia block cipher.
#[derive(Debug, Clone)]
#[non_exhaustive]
pub struct Camellia {
    key_size: CamelliaKeySize,
    round_keys: [u64; 24],
    fl_keys: [u64; 6],
    whitening: [u64; 4],
}

impl Camellia {
    /// Expands a 16-, 24-, or 32-byte Camellia key.
    ///
    /// # Errors
    ///
    /// Returns [`Error::UnsupportedKey`] for any other key length.
    #[inline]
    #[must_use = "the result must be handled"]
    #[allow(clippy::too_many_lines)] // Key schedule for three key sizes.
    pub fn new(key: &[u8]) -> Result<Self, Error> {
        let (key_size, kl, kr) = match key.len() {
            16 => {
                let mut bytes = [0_u8; 16];
                bytes.copy_from_slice(key);
                (CamelliaKeySize::Bits128, u128::from_be_bytes(bytes), 0_u128)
            }
            24 => {
                let mut left = [0_u8; 16];
                left.copy_from_slice(key.get(..16).ok_or(Error::UnsupportedKey)?);
                let mut right = [0_u8; 8];
                right.copy_from_slice(key.get(16..24).ok_or(Error::UnsupportedKey)?);
                let high = u64::from_be_bytes(right);
                let kr = (u128::from(high) << 64) | u128::from(!high);
                (CamelliaKeySize::Bits192, u128::from_be_bytes(left), kr)
            }
            32 => {
                let mut left = [0_u8; 16];
                left.copy_from_slice(key.get(..16).ok_or(Error::UnsupportedKey)?);
                let mut right = [0_u8; 16];
                right.copy_from_slice(key.get(16..32).ok_or(Error::UnsupportedKey)?);
                (
                    CamelliaKeySize::Bits256,
                    u128::from_be_bytes(left),
                    u128::from_be_bytes(right),
                )
            }
            _ => return Err(Error::UnsupportedKey),
        };
        let ka = derive_ka(kl, kr);
        let kb = derive_kb(ka, kr);
        let mut round_keys = [0_u64; 24];
        let mut fl_keys = [0_u64; 6];
        let mut whitening = [0_u64; 4];
        whitening[0] = half_of(kl, Half::High);
        whitening[1] = half_of(kl, Half::Low);
        if key_size == CamelliaKeySize::Bits128 {
            round_keys[0] = half_of(ka, Half::High);
            round_keys[1] = half_of(ka, Half::Low);
            round_keys[2] = half_of(kl.rotate_left(15), Half::High);
            round_keys[3] = half_of(kl.rotate_left(15), Half::Low);
            round_keys[4] = half_of(ka.rotate_left(15), Half::High);
            round_keys[5] = half_of(ka.rotate_left(15), Half::Low);
            round_keys[6] = half_of(kl.rotate_left(45), Half::High);
            round_keys[7] = half_of(kl.rotate_left(45), Half::Low);
            round_keys[8] = half_of(ka.rotate_left(45), Half::High);
            round_keys[9] = half_of(kl.rotate_left(60), Half::Low);
            round_keys[10] = half_of(ka.rotate_left(60), Half::High);
            round_keys[11] = half_of(ka.rotate_left(60), Half::Low);
            round_keys[12] = half_of(kl.rotate_left(94), Half::High);
            round_keys[13] = half_of(kl.rotate_left(94), Half::Low);
            round_keys[14] = half_of(ka.rotate_left(94), Half::High);
            round_keys[15] = half_of(ka.rotate_left(94), Half::Low);
            round_keys[16] = half_of(kl.rotate_left(111), Half::High);
            round_keys[17] = half_of(kl.rotate_left(111), Half::Low);
            fl_keys[0] = half_of(ka.rotate_left(30), Half::High);
            fl_keys[1] = half_of(ka.rotate_left(30), Half::Low);
            fl_keys[2] = half_of(kl.rotate_left(77), Half::High);
            fl_keys[3] = half_of(kl.rotate_left(77), Half::Low);
            whitening[2] = half_of(ka.rotate_left(111), Half::High);
            whitening[3] = half_of(ka.rotate_left(111), Half::Low);
        } else {
            round_keys[0] = half_of(kb, Half::High);
            round_keys[1] = half_of(kb, Half::Low);
            round_keys[2] = half_of(kr.rotate_left(15), Half::High);
            round_keys[3] = half_of(kr.rotate_left(15), Half::Low);
            round_keys[4] = half_of(ka.rotate_left(15), Half::High);
            round_keys[5] = half_of(ka.rotate_left(15), Half::Low);
            round_keys[6] = half_of(kb.rotate_left(30), Half::High);
            round_keys[7] = half_of(kb.rotate_left(30), Half::Low);
            round_keys[8] = half_of(kl.rotate_left(45), Half::High);
            round_keys[9] = half_of(kl.rotate_left(45), Half::Low);
            round_keys[10] = half_of(ka.rotate_left(45), Half::High);
            round_keys[11] = half_of(ka.rotate_left(45), Half::Low);
            round_keys[12] = half_of(kr.rotate_left(60), Half::High);
            round_keys[13] = half_of(kr.rotate_left(60), Half::Low);
            round_keys[14] = half_of(kb.rotate_left(60), Half::High);
            round_keys[15] = half_of(kb.rotate_left(60), Half::Low);
            round_keys[16] = half_of(kl.rotate_left(77), Half::High);
            round_keys[17] = half_of(kl.rotate_left(77), Half::Low);
            round_keys[18] = half_of(kr.rotate_left(94), Half::High);
            round_keys[19] = half_of(kr.rotate_left(94), Half::Low);
            round_keys[20] = half_of(ka.rotate_left(94), Half::High);
            round_keys[21] = half_of(ka.rotate_left(94), Half::Low);
            round_keys[22] = half_of(kl.rotate_left(111), Half::High);
            round_keys[23] = half_of(kl.rotate_left(111), Half::Low);
            fl_keys[0] = half_of(kr.rotate_left(30), Half::High);
            fl_keys[1] = half_of(kr.rotate_left(30), Half::Low);
            fl_keys[2] = half_of(kl.rotate_left(60), Half::High);
            fl_keys[3] = half_of(kl.rotate_left(60), Half::Low);
            fl_keys[4] = half_of(ka.rotate_left(77), Half::High);
            fl_keys[5] = half_of(ka.rotate_left(77), Half::Low);
            whitening[2] = half_of(kb.rotate_left(111), Half::High);
            whitening[3] = half_of(kb.rotate_left(111), Half::Low);
        }
        Ok(Self {
            key_size,
            round_keys,
            fl_keys,
            whitening,
        })
    }

    /// Encrypts one 16-byte block.
    #[inline]
    #[must_use]
    pub fn encrypt_block(&self, block: &[u8; 16]) -> [u8; 16] {
        self.crypt(block, false)
    }

    /// Decrypts one 16-byte block.
    #[inline]
    #[must_use]
    pub fn decrypt_block(&self, block: &[u8; 16]) -> [u8; 16] {
        self.crypt(block, true)
    }

    fn crypt(&self, block: &[u8; 16], decrypt: bool) -> [u8; 16] {
        let rounds = if self.key_size == CamelliaKeySize::Bits128 {
            18
        } else {
            24
        };
        let mut d1 = u64::from_be_bytes(block[..8].try_into().unwrap_or([0; 8]));
        let mut d2 = u64::from_be_bytes(block[8..].try_into().unwrap_or([0; 8]));
        let mut keys = self.round_keys;
        let mut fl_keys = self.fl_keys;
        let mut wh = self.whitening;
        if decrypt {
            keys[..rounds].reverse();
            let fl_length: usize = if rounds == 18 { 4 } else { 6 };
            fl_keys[..fl_length].reverse();
            wh.swap(0, 2);
            wh.swap(1, 3);
        }
        d1 ^= wh[0];
        d2 ^= wh[1];
        for (round, key) in keys.iter().enumerate().take(rounds) {
            if round % 2 == 0 {
                d2 ^= f(d1, *key);
            } else {
                d1 ^= f(d2, *key);
            }
            if round < rounds.saturating_sub(1) && round % 6 == 5 {
                let pair = (round / 6).saturating_mul(2);
                let (first, second) = (
                    fl_keys.get(pair).copied().unwrap_or(0),
                    fl_keys.get(pair + 1).copied().unwrap_or(0),
                );
                d1 = fl(d1, first);
                d2 = fl_inv(d2, second);
            }
        }
        d2 ^= wh[2];
        d1 ^= wh[3];
        let mut output = [0_u8; 16];
        output[..8].copy_from_slice(&d2.to_be_bytes());
        output[8..].copy_from_slice(&d1.to_be_bytes());
        output
    }
}

#[derive(Clone, Copy)]
enum Half {
    High,
    Low,
}

fn half_of(value: u128, half: Half) -> u64 {
    match half {
        Half::High => u64::try_from(value >> 64).unwrap_or(0),
        Half::Low => u64::try_from(value & u128::from(MASK64)).unwrap_or(0),
    }
}

fn derive_ka(kl: u128, kr: u128) -> u128 {
    let mut d1 = half_of(kl ^ kr, Half::High);
    let mut d2 = half_of(kl ^ kr, Half::Low);
    d2 ^= f(d1, SIGMA[0]);
    d1 ^= f(d2, SIGMA[1]);
    d1 ^= half_of(kl, Half::High);
    d2 ^= half_of(kl, Half::Low);
    d2 ^= f(d1, SIGMA[2]);
    d1 ^= f(d2, SIGMA[3]);
    (u128::from(d1) << 64) | u128::from(d2)
}

fn derive_kb(ka: u128, kr: u128) -> u128 {
    let mut d1 = half_of(ka ^ kr, Half::High);
    let mut d2 = half_of(ka ^ kr, Half::Low);
    d2 ^= f(d1, SIGMA[4]);
    d1 ^= f(d2, SIGMA[5]);
    (u128::from(d1) << 64) | u128::from(d2)
}

fn f(input: u64, key: u64) -> u64 {
    let x = input ^ key;
    let t1 = sbox1(byte(x, 0));
    let t2 = sbox2(byte(x, 1));
    let t3 = sbox3(byte(x, 2));
    let t4 = sbox4(byte(x, 3));
    let t5 = sbox2(byte(x, 4));
    let t6 = sbox3(byte(x, 5));
    let t7 = sbox4(byte(x, 6));
    let t8 = sbox1(byte(x, 7));
    let y1 = t1 ^ t3 ^ t4 ^ t6 ^ t7 ^ t8;
    let y2 = t1 ^ t2 ^ t4 ^ t5 ^ t7 ^ t8;
    let y3 = t1 ^ t2 ^ t3 ^ t5 ^ t6 ^ t8;
    let y4 = t2 ^ t3 ^ t4 ^ t5 ^ t6 ^ t7;
    let y5 = t1 ^ t2 ^ t6 ^ t7 ^ t8;
    let y6 = t2 ^ t3 ^ t5 ^ t7 ^ t8;
    let y7 = t3 ^ t4 ^ t5 ^ t6 ^ t8;
    let y8 = t1 ^ t4 ^ t5 ^ t6 ^ t7;
    (u64::from(y1) << 56)
        | (u64::from(y2) << 48)
        | (u64::from(y3) << 40)
        | (u64::from(y4) << 32)
        | (u64::from(y5) << 24)
        | (u64::from(y6) << 16)
        | (u64::from(y7) << 8)
        | u64::from(y8)
}

fn fl(input: u64, key: u64) -> u64 {
    let x1 = u32::try_from(input >> 32).unwrap_or(0);
    let x2 = u32::try_from(input & u64::from(MASK32)).unwrap_or(0);
    let k1 = u32::try_from(key >> 32).unwrap_or(0);
    let k2 = u32::try_from(key & u64::from(MASK32)).unwrap_or(0);
    let x2 = x2 ^ (x1 & k1).rotate_left(1);
    let x1 = x1 ^ (x2 | k2);
    (u64::from(x1) << 32) | u64::from(x2)
}

fn fl_inv(input: u64, key: u64) -> u64 {
    let y1 = u32::try_from(input >> 32).unwrap_or(0);
    let y2 = u32::try_from(input & u64::from(MASK32)).unwrap_or(0);
    let k1 = u32::try_from(key >> 32).unwrap_or(0);
    let k2 = u32::try_from(key & u64::from(MASK32)).unwrap_or(0);
    let y1 = y1 ^ (y2 | k2);
    let y2 = y2 ^ (y1 & k1).rotate_left(1);
    (u64::from(y1) << 32) | u64::from(y2)
}

fn byte(value: u64, index: u32) -> u8 {
    u8::try_from((value >> (56_u32.saturating_sub(index.saturating_mul(8)))) & 0xff).unwrap_or(0)
}

fn sbox1(value: u8) -> u8 {
    SBOX1.get(usize::from(value)).copied().unwrap_or(0)
}

fn sbox2(value: u8) -> u8 {
    sbox1(value).rotate_left(1)
}

fn sbox3(value: u8) -> u8 {
    sbox1(value).rotate_right(1)
}

fn sbox4(value: u8) -> u8 {
    sbox1(value.rotate_left(1))
}

#[cfg(test)]
mod tests {
    #![allow(
        clippy::expect_used,
        clippy::indexing_slicing,
        clippy::std_instead_of_alloc,
        clippy::unwrap_used
    )]

    use super::Camellia;
    use core::fmt::Write as _;
    use std::string::String;
    use std::vec::Vec;

    fn hex(bytes: &[u8]) -> String {
        let mut output = String::new();
        for byte in bytes {
            let _ = write!(output, "{byte:02x}");
        }
        output
    }

    fn bytes(text: &str) -> Vec<u8> {
        let mut output = Vec::new();
        let mut index = 0_usize;
        while index + 1 < text.len() {
            output.push(u8::from_str_radix(&text[index..index + 2], 16).expect("hex"));
            index += 2;
        }
        output
    }

    fn block() -> [u8; 16] {
        let mut output = [0_u8; 16];
        output.copy_from_slice(&bytes("0123456789abcdeffedcba9876543210"));
        output
    }

    #[test]
    fn matches_rfc3713_vectors() {
        let key = bytes("0123456789abcdeffedcba9876543210");
        let cipher = Camellia::new(&key).expect("128");
        assert_eq!(
            cipher.round_keys[..18],
            [
                0xae71_c3d5_5ba6_bf1d,
                0x1692_40a7_95f8_9256,
                0xa2b3_c4d5_e6f7_ff6e,
                0x5d4c_3b2a_1908_0091,
                0xe1ea_add3_5f8e_8b49,
                0x2053_cafc_492b_5738,
                0x79bd_ffdb_9753_0eca,
                0x8642_0024_68ac_f135,
                0xd7e3_a2d2_4814_f2bf,
                0x0012_3456_789a_bcde,
                0xd169_240a_795f_8925,
                0x6ae7_1c3d_55ba_6bf1,
                0x1d95_0c84_0048_d159,
                0xe26a_f37b_ffb7_2ea6,
                0xe57e_2495_ab9c_70f5,
                0x56e9_afc7_45a4_9029,
                0x1908_0091_a2b3_c4d5,
                0xe6f7_ff6e_5d4c_3b2a,
            ]
        );
        assert_eq!(
            cipher.whitening,
            [
                0x0123_4567_89ab_cdef,
                0xfedc_ba98_7654_3210,
                0x492b_5738_e1ea_add3,
                0x5f8e_8b49_2053_cafc
            ]
        );
        assert_eq!(
            cipher.fl_keys[..4],
            [
                0x56e9_afc7_45a4_9029,
                0xe57e_2495_ab9c_70f5,
                0x9753_0eca_8642_0024,
                0x68ac_f135_79bd_ffdb
            ]
        );
        assert_eq!(
            hex(&cipher.encrypt_block(&block())),
            "67673138549669730857065648eabe43"
        );
        let key = bytes("0123456789abcdeffedcba98765432100011223344556677");
        let cipher = Camellia::new(&key).expect("192");
        assert_eq!(
            hex(&cipher.encrypt_block(&block())),
            "b4993401b3e996f84ee5cee7d79b09b9"
        );
        let key = bytes("0123456789abcdeffedcba987654321000112233445566778899aabbccddeeff");
        let cipher = Camellia::new(&key).expect("256");
        assert_eq!(
            hex(&cipher.encrypt_block(&block())),
            "9acc237dff16d76c20ef7c919e3a7509"
        );
    }

    #[test]
    fn decrypts_all_key_sizes() {
        for key in [
            "0123456789abcdeffedcba9876543210",
            "0123456789abcdeffedcba98765432100011223344556677",
            "0123456789abcdeffedcba987654321000112233445566778899aabbccddeeff",
        ] {
            let cipher = Camellia::new(&bytes(key)).expect("key");
            let block = block();
            let encrypted = cipher.encrypt_block(&block);
            assert_eq!(cipher.decrypt_block(&encrypted), block);
        }
    }
}
