//! AES-128 and AES-256 block ciphers (FIPS 197).
//!
//! The implementation is table-free: the S-box is computed from GF(2^8)
//! inversion and the affine transform, so no key-dependent memory access
//! occurs. All state indices are compile-time fixed.

#![allow(clippy::arithmetic_side_effects)] // GF(2^8) and byte mixing are intentionally wrapping.
#![allow(clippy::indexing_slicing)] // AES state and round-key indices are fixed and in bounds.
#![allow(clippy::many_single_char_names)] // State and key names follow FIPS 197.

const ROUNDS_128: usize = 10;
const ROUNDS_192: usize = 12;
const ROUNDS_256: usize = 14;
const BLOCK_BYTES: usize = 16;
const EXPANDED_KEY_BYTES_128: usize = BLOCK_BYTES * (ROUNDS_128 + 1);
const EXPANDED_KEY_BYTES_192: usize = BLOCK_BYTES * (ROUNDS_192 + 1);
const EXPANDED_KEY_BYTES_256: usize = BLOCK_BYTES * (ROUNDS_256 + 1);
const COLUMNS: usize = 4;

/// AES-128 with an expanded 11-round key schedule.
#[derive(Debug, Clone)]
#[non_exhaustive]
pub struct Aes128 {
    round_keys: [u8; EXPANDED_KEY_BYTES_128],
}

impl Aes128 {
    /// Expands a 16-byte AES-128 key.
    #[inline]
    #[must_use]
    pub fn new(key: &[u8; 16]) -> Self {
        let mut round_keys = [0_u8; EXPANDED_KEY_BYTES_128];
        expand_key(key, ROUNDS_128, &mut round_keys);
        Self { round_keys }
    }

    /// Encrypts one 16-byte block.
    #[inline]
    #[must_use]
    pub fn encrypt_block(&self, block: &[u8; 16]) -> [u8; 16] {
        encrypt_block_with(&self.round_keys, ROUNDS_128, block)
    }

    /// Decrypts one 16-byte block.
    #[inline]
    #[must_use]
    pub fn decrypt_block(&self, block: &[u8; 16]) -> [u8; 16] {
        decrypt_block_with(&self.round_keys, ROUNDS_128, block)
    }
}

/// AES-192 with an expanded 13-round key schedule.
#[derive(Debug, Clone)]
#[non_exhaustive]
pub struct Aes192 {
    round_keys: [u8; EXPANDED_KEY_BYTES_192],
}

impl Aes192 {
    /// Expands a 24-byte AES-192 key.
    #[inline]
    #[must_use]
    pub fn new(key: &[u8; 24]) -> Self {
        let mut round_keys = [0_u8; EXPANDED_KEY_BYTES_192];
        expand_key(key, ROUNDS_192, &mut round_keys);
        Self { round_keys }
    }

    /// Encrypts one 16-byte block.
    #[inline]
    #[must_use]
    pub fn encrypt_block(&self, block: &[u8; 16]) -> [u8; 16] {
        encrypt_block_with(&self.round_keys, ROUNDS_192, block)
    }

    /// Decrypts one 16-byte block.
    #[inline]
    #[must_use]
    pub fn decrypt_block(&self, block: &[u8; 16]) -> [u8; 16] {
        decrypt_block_with(&self.round_keys, ROUNDS_192, block)
    }
}

/// AES-256 with an expanded 15-round key schedule.
#[derive(Debug, Clone)]
#[non_exhaustive]
pub struct Aes256 {
    round_keys: [u8; EXPANDED_KEY_BYTES_256],
}

impl Aes256 {
    /// Expands a 32-byte AES-256 key.
    #[inline]
    #[must_use]
    pub fn new(key: &[u8; 32]) -> Self {
        let mut round_keys = [0_u8; EXPANDED_KEY_BYTES_256];
        expand_key(key, ROUNDS_256, &mut round_keys);
        Self { round_keys }
    }

    /// Encrypts one 16-byte block.
    #[inline]
    #[must_use]
    pub fn encrypt_block(&self, block: &[u8; 16]) -> [u8; 16] {
        encrypt_block_with(&self.round_keys, ROUNDS_256, block)
    }

    /// Decrypts one 16-byte block.
    #[inline]
    #[must_use]
    pub fn decrypt_block(&self, block: &[u8; 16]) -> [u8; 16] {
        decrypt_block_with(&self.round_keys, ROUNDS_256, block)
    }
}

/// Common 128-bit block-cipher interface.
pub trait BlockCipher: Clone {
    /// Encrypts one block.
    fn encrypt_block(&self, block: &[u8; 16]) -> [u8; 16];
}

impl BlockCipher for Aes128 {
    #[inline]
    fn encrypt_block(&self, block: &[u8; 16]) -> [u8; 16] {
        Self::encrypt_block(self, block)
    }
}

impl BlockCipher for Aes192 {
    #[inline]
    fn encrypt_block(&self, block: &[u8; 16]) -> [u8; 16] {
        Self::encrypt_block(self, block)
    }
}

impl BlockCipher for Aes256 {
    #[inline]
    fn encrypt_block(&self, block: &[u8; 16]) -> [u8; 16] {
        Self::encrypt_block(self, block)
    }
}

fn expand_key(key: &[u8], rounds: usize, round_keys: &mut [u8]) {
    let key_length = key.len();
    let total = BLOCK_BYTES * (rounds + 1);
    if key_length == 0 || round_keys.len() < total {
        return;
    }
    round_keys[..key_length].copy_from_slice(key);

    let mut generated = key_length;
    let mut round_constant = 1_u8;
    while generated < total {
        let previous = generated - 4;
        let mut temp = [
            round_keys[previous],
            round_keys[previous + 1],
            round_keys[previous + 2],
            round_keys[previous + 3],
        ];

        if generated % key_length == 0 {
            temp = [
                sbox(temp[1]) ^ round_constant,
                sbox(temp[2]),
                sbox(temp[3]),
                sbox(temp[0]),
            ];
            round_constant = xtime(round_constant);
        } else if key_length > 24 && generated % key_length == BLOCK_BYTES {
            temp = [sbox(temp[0]), sbox(temp[1]), sbox(temp[2]), sbox(temp[3])];
        }

        for offset in 0..4 {
            round_keys[generated + offset] =
                round_keys[generated - key_length + offset] ^ temp[offset];
        }
        generated += 4;
    }
}

fn encrypt_block_with(round_keys: &[u8], rounds: usize, block: &[u8; 16]) -> [u8; 16] {
    let mut state = *block;
    add_round_key(&mut state, round_keys, 0);

    for round in 1..rounds {
        sub_bytes(&mut state);
        shift_rows(&mut state);
        mix_columns(&mut state);
        add_round_key(&mut state, round_keys, round * BLOCK_BYTES);
    }

    sub_bytes(&mut state);
    shift_rows(&mut state);
    add_round_key(&mut state, round_keys, rounds * BLOCK_BYTES);
    state
}

fn decrypt_block_with(round_keys: &[u8], rounds: usize, block: &[u8; 16]) -> [u8; 16] {
    let mut state = *block;
    add_round_key(&mut state, round_keys, rounds * BLOCK_BYTES);

    for round in (1..rounds).rev() {
        inverse_shift_rows(&mut state);
        inverse_sub_bytes(&mut state);
        add_round_key(&mut state, round_keys, round * BLOCK_BYTES);
        inverse_mix_columns(&mut state);
    }

    inverse_shift_rows(&mut state);
    inverse_sub_bytes(&mut state);
    add_round_key(&mut state, round_keys, 0);
    state
}

fn add_round_key(state: &mut [u8; 16], round_keys: &[u8], offset: usize) {
    for index in 0..BLOCK_BYTES {
        state[index] ^= round_keys[offset + index];
    }
}

fn sub_bytes(state: &mut [u8; 16]) {
    for byte in state.iter_mut() {
        *byte = sbox(*byte);
    }
}

fn inverse_sub_bytes(state: &mut [u8; 16]) {
    for byte in state.iter_mut() {
        *byte = inverse_sbox(*byte);
    }
}

fn shift_rows(state: &mut [u8; 16]) {
    let mut shifted = [0_u8; 16];
    for row in 0..4 {
        for column in 0..COLUMNS {
            shifted[row + COLUMNS * column] = state[row + COLUMNS * ((column + row) % COLUMNS)];
        }
    }
    *state = shifted;
}

fn inverse_shift_rows(state: &mut [u8; 16]) {
    let mut shifted = [0_u8; 16];
    for row in 0..4 {
        for column in 0..COLUMNS {
            shifted[row + COLUMNS * ((column + row) % COLUMNS)] = state[row + COLUMNS * column];
        }
    }
    *state = shifted;
}

fn mix_columns(state: &mut [u8; 16]) {
    for column in 0..COLUMNS {
        let offset = column * COLUMNS;
        let a0 = state[offset];
        let a1 = state[offset + 1];
        let a2 = state[offset + 2];
        let a3 = state[offset + 3];
        state[offset] = xtime(a0) ^ (xtime(a1) ^ a1) ^ a2 ^ a3;
        state[offset + 1] = a0 ^ xtime(a1) ^ (xtime(a2) ^ a2) ^ a3;
        state[offset + 2] = a0 ^ a1 ^ xtime(a2) ^ (xtime(a3) ^ a3);
        state[offset + 3] = (xtime(a0) ^ a0) ^ a1 ^ a2 ^ xtime(a3);
    }
}

fn inverse_mix_columns(state: &mut [u8; 16]) {
    for column in 0..COLUMNS {
        let offset = column * COLUMNS;
        let a0 = state[offset];
        let a1 = state[offset + 1];
        let a2 = state[offset + 2];
        let a3 = state[offset + 3];
        state[offset] = gf_mul(0x0e, a0) ^ gf_mul(0x0b, a1) ^ gf_mul(0x0d, a2) ^ gf_mul(0x09, a3);
        state[offset + 1] =
            gf_mul(0x09, a0) ^ gf_mul(0x0e, a1) ^ gf_mul(0x0b, a2) ^ gf_mul(0x0d, a3);
        state[offset + 2] =
            gf_mul(0x0d, a0) ^ gf_mul(0x09, a1) ^ gf_mul(0x0e, a2) ^ gf_mul(0x0b, a3);
        state[offset + 3] =
            gf_mul(0x0b, a0) ^ gf_mul(0x0d, a1) ^ gf_mul(0x09, a2) ^ gf_mul(0x0e, a3);
    }
}

#[inline]
const fn xtime(value: u8) -> u8 {
    let reduced = (value >> 7).wrapping_mul(0x1b);
    value.wrapping_shl(1) ^ reduced
}

#[inline]
fn gf_mul(mut left: u8, mut right: u8) -> u8 {
    let mut product = 0_u8;
    for _ in 0..8 {
        let mask = 0_u8.wrapping_sub(right & 1);
        product ^= left & mask;
        left = xtime(left);
        right >>= 1;
    }
    product
}

#[inline]
fn gf_inverse(value: u8) -> u8 {
    let squared = gf_mul(value, value);
    let fourth = gf_mul(squared, squared);
    let eighth = gf_mul(fourth, fourth);
    let sixteenth = gf_mul(eighth, eighth);
    let thirty_second = gf_mul(sixteenth, sixteenth);
    let sixty_fourth = gf_mul(thirty_second, thirty_second);
    let hundred_twenty_eighth = gf_mul(sixty_fourth, sixty_fourth);

    let low = gf_mul(squared, fourth);
    let middle = gf_mul(eighth, sixteenth);
    let high = gf_mul(thirty_second, sixty_fourth);
    gf_mul(gf_mul(low, middle), gf_mul(high, hundred_twenty_eighth))
}

#[inline]
fn sbox(value: u8) -> u8 {
    let inverse = gf_inverse(value);
    inverse
        ^ inverse.rotate_left(1)
        ^ inverse.rotate_left(2)
        ^ inverse.rotate_left(3)
        ^ inverse.rotate_left(4)
        ^ 0x63
}

#[inline]
fn inverse_sbox(value: u8) -> u8 {
    let affine = value.rotate_left(1) ^ value.rotate_left(3) ^ value.rotate_left(6) ^ 0x05;
    gf_inverse(affine)
}

#[cfg(test)]
mod tests {
    #![allow(
        clippy::arithmetic_side_effects,
        clippy::float_arithmetic,
        clippy::indexing_slicing,
        clippy::panic,
        clippy::std_instead_of_alloc,
        clippy::unwrap_used
    )]

    use super::{Aes128, Aes192, Aes256, gf_inverse, gf_mul, inverse_sbox, sbox};
    use core::fmt::Write as _;
    use std::string::String;

    fn hex(bytes: &[u8]) -> String {
        let mut output = String::new();
        for byte in bytes {
            let _ = write!(output, "{byte:02x}");
        }
        output
    }

    fn bytes(hex_text: &str) -> [u8; 16] {
        let mut output = [0_u8; 16];
        let mut index = 0_usize;
        while index < 16 {
            let start = index.saturating_mul(2);
            let end = start.saturating_add(2);
            let Some(pair) = hex_text.get(start..end) else {
                break;
            };
            let Ok(byte) = u8::from_str_radix(pair, 16) else {
                break;
            };
            output[index] = byte;
            index += 1;
        }
        output
    }

    fn bytes24(hex_text: &str) -> [u8; 24] {
        let mut output = [0_u8; 24];
        let mut index = 0_usize;
        while index < 24 {
            let start = index.saturating_mul(2);
            let end = start.saturating_add(2);
            let Some(pair) = hex_text.get(start..end) else {
                break;
            };
            let Ok(byte) = u8::from_str_radix(pair, 16) else {
                break;
            };
            output[index] = byte;
            index += 1;
        }
        output
    }

    fn bytes32(hex_text: &str) -> [u8; 32] {
        let mut output = [0_u8; 32];
        let mut index = 0_usize;
        while index < 32 {
            let start = index.saturating_mul(2);
            let end = start.saturating_add(2);
            let Some(pair) = hex_text.get(start..end) else {
                break;
            };
            let Ok(byte) = u8::from_str_radix(pair, 16) else {
                break;
            };
            output[index] = byte;
            index += 1;
        }
        output
    }

    #[test]
    fn matches_fips_197_vector() {
        let key = bytes("000102030405060708090a0b0c0d0e0f");
        let plaintext = bytes("00112233445566778899aabbccddeeff");
        let aes = Aes128::new(&key);

        let ciphertext = aes.encrypt_block(&plaintext);
        assert_eq!(hex(&ciphertext), "69c4e0d86a7b0430d8cdb78070b4c55a");
        assert_eq!(aes.decrypt_block(&ciphertext), plaintext);
    }

    #[test]
    fn matches_fips_197_aes192_vector() {
        let key_bytes = bytes24("000102030405060708090a0b0c0d0e0f1011121314151617");
        let plaintext = bytes("00112233445566778899aabbccddeeff");
        let aes = Aes192::new(&key_bytes);
        let ciphertext = aes.encrypt_block(&plaintext);
        assert_eq!(hex(&ciphertext), "dda97ca4864cdfe06eaf70a0ec0d7191");
        assert_eq!(aes.decrypt_block(&ciphertext), plaintext);
    }

    #[test]
    fn matches_fips_197_aes256_vector() {
        let key_bytes = bytes32("000102030405060708090a0b0c0d0e0f101112131415161718191a1b1c1d1e1f");
        let plaintext = bytes("00112233445566778899aabbccddeeff");
        let aes = Aes256::new(&key_bytes);

        let ciphertext = aes.encrypt_block(&plaintext);
        assert_eq!(hex(&ciphertext), "8ea2b7ca516745bfeafc49904b496089");
        assert_eq!(aes.decrypt_block(&ciphertext), plaintext);
    }

    #[test]
    fn sbox_matches_fips_table_samples() {
        assert_eq!(sbox(0x00), 0x63);
        assert_eq!(sbox(0x01), 0x7c);
        assert_eq!(sbox(0x53), 0xed);
        assert_eq!(sbox(0xff), 0x16);
        for value in 0..=255_u8 {
            assert_eq!(inverse_sbox(sbox(value)), value);
        }
    }

    #[test]
    fn gf_inverse_cancels_multiplication() {
        assert_eq!(gf_inverse(0), 0);
        for value in 1..=255_u8 {
            assert_eq!(gf_mul(value, gf_inverse(value)), 1);
        }
    }

    #[test]
    fn decrypts_all_zero_and_pattern_blocks() {
        let key = [0x2b; 16];
        let aes = Aes128::new(&key);
        for pattern in [0x00_u8, 0x55, 0xaa, 0xff] {
            let block = [pattern; 16];
            let encrypted = aes.encrypt_block(&block);
            assert_ne!(encrypted, block);
            assert_eq!(aes.decrypt_block(&encrypted), block);
        }
    }
}
