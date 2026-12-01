//! AES-128-GCM authenticated encryption (NIST SP 800-38D).
//!
//! Supports 96-bit nonces, which is what TLS 1.3 uses. GHASH multiplication is
//! branchless over a fixed number of rounds.

#![allow(clippy::arithmetic_side_effects)] // GF(2^128) arithmetic is intentionally wrapping.
#![allow(clippy::cast_possible_truncation)] // Lengths are converted through checked helpers.
#![allow(clippy::indexing_slicing)] // Block indices are fixed and in bounds.
#![allow(clippy::many_single_char_names)] // GCM block names follow the specification.

use crate::error::Error;

use super::aes::{Aes128, Aes256};

/// AES-GCM authentication tag length.
pub const TAG_BYTES: usize = 16;
const BLOCK_BYTES: usize = 16;
const REDUCTION: u128 = 0xe100_0000_0000_0000_0000_0000_0000_0000;

trait BlockCipher {
    fn encrypt(&self, block: &[u8; BLOCK_BYTES]) -> [u8; BLOCK_BYTES];
}

impl BlockCipher for Aes128 {
    #[inline]
    fn encrypt(&self, block: &[u8; BLOCK_BYTES]) -> [u8; BLOCK_BYTES] {
        self.encrypt_block(block)
    }
}

impl BlockCipher for Aes256 {
    #[inline]
    fn encrypt(&self, block: &[u8; BLOCK_BYTES]) -> [u8; BLOCK_BYTES] {
        self.encrypt_block(block)
    }
}

/// Encrypts and authenticates a plaintext with AES-128-GCM.
///
/// `ciphertext` must be exactly the plaintext length. The returned tag is 16
/// bytes.
///
/// # Errors
///
/// Returns [`Error::OutputTooSmall`] for mismatched buffer lengths.
#[inline]
#[must_use = "the result must be handled"]
pub fn seal(
    key: &[u8; 16],
    nonce: &[u8; 12],
    associated_data: &[u8],
    plaintext: &[u8],
    ciphertext: &mut [u8],
) -> Result<[u8; TAG_BYTES], Error> {
    seal_with(
        &Aes128::new(key),
        nonce,
        associated_data,
        plaintext,
        ciphertext,
    )
}

/// Encrypts and authenticates a plaintext with AES-256-GCM.
///
/// # Errors
///
/// Returns [`Error::OutputTooSmall`] for mismatched buffer lengths.
#[inline]
#[must_use = "the result must be handled"]
pub fn seal_256(
    key: &[u8; 32],
    nonce: &[u8; 12],
    associated_data: &[u8],
    plaintext: &[u8],
    ciphertext: &mut [u8],
) -> Result<[u8; TAG_BYTES], Error> {
    seal_with(
        &Aes256::new(key),
        nonce,
        associated_data,
        plaintext,
        ciphertext,
    )
}

fn seal_with<C: BlockCipher>(
    cipher: &C,
    nonce: &[u8; 12],
    associated_data: &[u8],
    plaintext: &[u8],
    ciphertext: &mut [u8],
) -> Result<[u8; TAG_BYTES], Error> {
    if plaintext.len() != ciphertext.len() {
        return Err(Error::OutputTooSmall);
    }

    let hash_key = block_to_u128(&cipher.encrypt(&[0_u8; BLOCK_BYTES]));
    let j0 = initial_counter(nonce);
    counter_mode(cipher, &j0, plaintext, ciphertext);

    let mut ghash = Ghash::new(hash_key);
    ghash.update(associated_data);
    ghash.update_padded(ciphertext);
    ghash.update_lengths(associated_data.len(), ciphertext.len());
    let authentication = ghash.finalize();
    let mask = block_to_u128(&cipher.encrypt(&j0));
    Ok(u128_to_block(authentication ^ mask))
}

/// Verifies and decrypts an AES-128-GCM ciphertext.
///
/// The tag is checked before plaintext is written.
///
/// # Errors
///
/// Returns [`Error::OutputTooSmall`] for mismatched buffer lengths or
/// [`Error::AuthenticationFailed`] when the tag does not match.
#[inline]
#[must_use = "the result must be handled"]
pub fn open(
    key: &[u8; 16],
    nonce: &[u8; 12],
    associated_data: &[u8],
    ciphertext: &[u8],
    tag: &[u8; TAG_BYTES],
    plaintext: &mut [u8],
) -> Result<(), Error> {
    open_with(
        &Aes128::new(key),
        nonce,
        associated_data,
        ciphertext,
        tag,
        plaintext,
    )
}

/// Verifies and decrypts an AES-256-GCM ciphertext.
///
/// # Errors
///
/// Returns [`Error::OutputTooSmall`] for mismatched buffer lengths or
/// [`Error::AuthenticationFailed`] when the tag does not match.
#[inline]
#[must_use = "the result must be handled"]
pub fn open_256(
    key: &[u8; 32],
    nonce: &[u8; 12],
    associated_data: &[u8],
    ciphertext: &[u8],
    tag: &[u8; TAG_BYTES],
    plaintext: &mut [u8],
) -> Result<(), Error> {
    open_with(
        &Aes256::new(key),
        nonce,
        associated_data,
        ciphertext,
        tag,
        plaintext,
    )
}

fn open_with<C: BlockCipher>(
    cipher: &C,
    nonce: &[u8; 12],
    associated_data: &[u8],
    ciphertext: &[u8],
    tag: &[u8; TAG_BYTES],
    plaintext: &mut [u8],
) -> Result<(), Error> {
    if ciphertext.len() != plaintext.len() {
        return Err(Error::OutputTooSmall);
    }

    let hash_key = block_to_u128(&cipher.encrypt(&[0_u8; BLOCK_BYTES]));
    let mut ghash = Ghash::new(hash_key);
    ghash.update(associated_data);
    ghash.update_padded(ciphertext);
    ghash.update_lengths(associated_data.len(), ciphertext.len());
    let authentication = ghash.finalize();
    let j0 = initial_counter(nonce);
    let mask = block_to_u128(&cipher.encrypt(&j0));
    let expected = u128_to_block(authentication ^ mask);

    let mut difference = 0_u8;
    for (left, right) in expected.iter().zip(tag.iter()) {
        difference |= left ^ right;
    }
    if difference != 0 {
        return Err(Error::AuthenticationFailed);
    }

    counter_mode(cipher, &j0, ciphertext, plaintext);
    Ok(())
}

fn initial_counter(nonce: &[u8; 12]) -> [u8; BLOCK_BYTES] {
    let mut counter = [0_u8; BLOCK_BYTES];
    for (destination, source) in counter.iter_mut().zip(nonce.iter()) {
        *destination = *source;
    }
    counter[BLOCK_BYTES - 1] = 1;
    counter
}

fn counter_mode<C: BlockCipher>(
    cipher: &C,
    j0: &[u8; BLOCK_BYTES],
    input: &[u8],
    output: &mut [u8],
) {
    let mut counter_bytes = [0_u8; 4];
    for (destination, source) in counter_bytes.iter_mut().zip(j0[12..].iter()) {
        *destination = *source;
    }
    let mut counter = u32::from_be_bytes(counter_bytes);

    for (input_block, output_block) in input
        .chunks(BLOCK_BYTES)
        .zip(output.chunks_mut(BLOCK_BYTES))
    {
        counter = counter.wrapping_add(1);
        let mut block = *j0;
        block[12..].copy_from_slice(&counter.to_be_bytes());
        let keystream = cipher.encrypt(&block);
        for ((destination, source), key_byte) in output_block
            .iter_mut()
            .zip(input_block.iter())
            .zip(keystream.iter())
        {
            *destination = *source ^ *key_byte;
        }
    }
}

#[derive(Debug, Clone)]
struct Ghash {
    key: u128,
    state: u128,
}

impl Ghash {
    #[inline]
    const fn new(key: u128) -> Self {
        Self { key, state: 0 }
    }

    #[inline]
    fn update_padded(&mut self, data: &[u8]) {
        for chunk in data.chunks(BLOCK_BYTES) {
            let mut block = [0_u8; BLOCK_BYTES];
            for (destination, source) in block.iter_mut().zip(chunk.iter()) {
                *destination = *source;
            }
            self.state = multiply(self.state ^ block_to_u128(&block), self.key);
        }
    }

    #[inline]
    fn update(&mut self, data: &[u8]) {
        self.update_padded(data);
    }

    #[inline]
    fn update_lengths(&mut self, associated_length: usize, ciphertext_length: usize) {
        let associated = u64::try_from(associated_length)
            .unwrap_or(0)
            .saturating_mul(8);
        let ciphertext = u64::try_from(ciphertext_length)
            .unwrap_or(0)
            .saturating_mul(8);
        let lengths = (u128::from(associated) << 64) | u128::from(ciphertext);
        self.state = multiply(self.state ^ lengths, self.key);
    }

    #[inline]
    const fn finalize(self) -> u128 {
        self.state
    }
}

#[inline]
fn multiply(mut left: u128, mut right: u128) -> u128 {
    let mut product = 0_u128;
    for _ in 0..128 {
        let bit = left >> 127;
        product ^= right & 0_u128.wrapping_sub(bit);
        left <<= 1;
        let lost = right & 1;
        right >>= 1;
        right ^= REDUCTION & 0_u128.wrapping_sub(lost);
    }
    product
}

#[inline]
const fn block_to_u128(block: &[u8; BLOCK_BYTES]) -> u128 {
    u128::from_be_bytes(*block)
}

#[inline]
const fn u128_to_block(value: u128) -> [u8; BLOCK_BYTES] {
    value.to_be_bytes()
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

    use super::{open, open_256, seal, seal_256};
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
        let mut index = 0_usize;
        while index + 1 < hex_text.len() {
            let pair = hex_text.get(index..index + 2).expect("hex pair");
            output.push(u8::from_str_radix(pair, 16).expect("hex byte"));
            index += 2;
        }
        output
    }

    fn key(hex_text: &str) -> [u8; 16] {
        let decoded = bytes(hex_text);
        let mut output = [0_u8; 16];
        output.copy_from_slice(&decoded);
        output
    }

    fn nonce(hex_text: &str) -> [u8; 12] {
        let decoded = bytes(hex_text);
        let mut output = [0_u8; 12];
        output.copy_from_slice(&decoded);
        output
    }

    fn key32(hex_text: &str) -> [u8; 32] {
        let decoded = bytes(hex_text);
        let mut output = [0_u8; 32];
        output.copy_from_slice(&decoded);
        output
    }

    #[test]
    fn matches_empty_vector() {
        let key = key("00000000000000000000000000000000");
        let nonce = nonce("000000000000000000000000");
        let mut ciphertext = [];
        let tag = seal(&key, &nonce, &[], &[], &mut ciphertext).expect("seal");
        assert_eq!(hex(&tag), "58e2fccefa7e3061367f1d57a4e7455a");
    }

    #[test]
    fn matches_nist_case_two() {
        let key = key("00000000000000000000000000000000");
        let nonce = nonce("000000000000000000000000");
        let plaintext = bytes("00000000000000000000000000000000");
        let mut ciphertext = vec![0_u8; plaintext.len()];
        let tag = seal(&key, &nonce, &[], &plaintext, &mut ciphertext).expect("seal");

        assert_eq!(hex(&ciphertext), "0388dace60b6a392f328c2b971b2fe78");
        assert_eq!(hex(&tag), "ab6e47d42cec13bdf53a67b21257bddf");

        let mut recovered = vec![0_u8; plaintext.len()];
        open(&key, &nonce, &[], &ciphertext, &tag, &mut recovered).expect("open");
        assert_eq!(recovered, plaintext);
    }

    #[test]
    fn matches_nist_case_three() {
        let key = key("feffe9928665731c6d6a8f9467308308");
        let nonce = nonce("cafebabefacedbaddecaf888");
        let plaintext = bytes(concat!(
            "d9313225f88406e5a55909c5aff5269a",
            "86a7a9531534f7da2e4c303d8a318a72",
            "1c3c0c95956809532fcf0e2449a6b525",
            "b16aedf5aa0de657ba637b39"
        ));
        let associated = bytes("feedfacedeadbeeffeedfacedeadbeefabaddad2");
        let mut ciphertext = vec![0_u8; plaintext.len()];
        let tag = seal(&key, &nonce, &associated, &plaintext, &mut ciphertext).expect("seal");

        assert_eq!(
            hex(&ciphertext),
            concat!(
                "42831ec2217774244b7221b784d0d49c",
                "e3aa212f2c02a4e035c17e2329aca12e",
                "21d514b25466931c7d8f6a5aac84aa05",
                "1ba30b396a0aac973d58e091"
            )
        );
        assert_eq!(hex(&tag), "5bc94fbc3221a5db94fae95ae7121a47");

        let mut recovered = vec![0_u8; plaintext.len()];
        open(&key, &nonce, &associated, &ciphertext, &tag, &mut recovered).expect("open");
        assert_eq!(recovered, plaintext);
    }

    #[test]
    fn matches_aes256_empty_vector() {
        let key = key32("0000000000000000000000000000000000000000000000000000000000000000");
        let nonce = nonce("000000000000000000000000");
        let mut ciphertext = [];
        let tag = seal_256(&key, &nonce, &[], &[], &mut ciphertext).expect("seal");
        assert_eq!(hex(&tag), "530f8afbc74536b9a963b4f1c4cb738b");
    }

    #[test]
    fn matches_nist_aes256_case() {
        let key = key32("0000000000000000000000000000000000000000000000000000000000000000");
        let nonce = nonce("000000000000000000000000");
        let plaintext = bytes("00000000000000000000000000000000");
        let mut ciphertext = vec![0_u8; plaintext.len()];
        let tag = seal_256(&key, &nonce, &[], &plaintext, &mut ciphertext).expect("seal");

        assert_eq!(hex(&ciphertext), "cea7403d4d606b6e074ec5d3baf39d18");
        assert_eq!(hex(&tag), "d0d1c8a799996bf0265b98b5d48ab919");

        let mut recovered = vec![0_u8; plaintext.len()];
        open_256(&key, &nonce, &[], &ciphertext, &tag, &mut recovered).expect("open");
        assert_eq!(recovered, plaintext);
    }

    #[test]
    fn matches_aes256_with_aad() {
        let key = key32("feffe9928665731c6d6a8f9467308308feffe9928665731c6d6a8f9467308308");
        let nonce = nonce("cafebabefacedbaddecaf888");
        let plaintext = bytes(concat!(
            "d9313225f88406e5a55909c5aff5269a",
            "86a7a9531534f7da2e4c303d8a318a72",
            "1c3c0c95956809532fcf0e2449a6b525",
            "b16aedf5aa0de657ba637b39"
        ));
        let associated = bytes("feedfacedeadbeeffeedfacedeadbeefabaddad2");
        let mut ciphertext = vec![0_u8; plaintext.len()];
        let tag = seal_256(&key, &nonce, &associated, &plaintext, &mut ciphertext).expect("seal");

        assert_eq!(
            hex(&ciphertext),
            concat!(
                "522dc1f099567d07f47f37a32a84427d",
                "643a8cdcbfe5c0c97598a2bd2555d1aa",
                "8cb08e48590dbb3da7b08b1056828838",
                "c5f61e6393ba7a0abcc9f662"
            )
        );
        assert_eq!(hex(&tag), "76fc6ece0f4e1768cddf8853bb2d551b");

        let mut recovered = vec![0_u8; plaintext.len()];
        open_256(&key, &nonce, &associated, &ciphertext, &tag, &mut recovered).expect("open");
        assert_eq!(recovered, plaintext);
    }

    #[test]
    fn rejects_modified_tag_and_ciphertext() {
        let key = key("feffe9928665731c6d6a8f9467308308");
        let nonce = nonce("cafebabefacedbaddecaf888");
        let plaintext = b"authenticated plaintext";
        let mut ciphertext = [0_u8; 23];
        let tag = seal(&key, &nonce, &[], plaintext, &mut ciphertext).expect("seal");

        let mut recovered = [0_u8; 23];
        let mut bad_tag = tag;
        bad_tag[0] ^= 1;
        assert_eq!(
            open(&key, &nonce, &[], &ciphertext, &bad_tag, &mut recovered),
            Err(Error::AuthenticationFailed)
        );

        let mut bad_ciphertext = ciphertext;
        bad_ciphertext[0] ^= 1;
        assert_eq!(
            open(&key, &nonce, &[], &bad_ciphertext, &tag, &mut recovered),
            Err(Error::AuthenticationFailed)
        );
    }

    #[test]
    fn rejects_mismatched_buffers() {
        let key = key("00000000000000000000000000000000");
        let nonce = nonce("000000000000000000000000");
        assert_eq!(
            seal(&key, &nonce, &[], &[1, 2], &mut [0_u8; 1]),
            Err(Error::OutputTooSmall)
        );
        assert_eq!(
            open(&key, &nonce, &[], &[1, 2], &[0_u8; 16], &mut [0_u8; 1]),
            Err(Error::OutputTooSmall)
        );
    }
}
