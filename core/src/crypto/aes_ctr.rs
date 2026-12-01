//! AES counter mode (NIST SP 800-38A).
//!
//! The counter is incremented as a 128-bit big-endian integer. The keystream is
//! generated one block at a time and never reuses a counter within a stream.

#![allow(clippy::arithmetic_side_effects)] // Counter increments are intentionally wrapping.

use crate::crypto::aes::BlockCipher;
use crate::error::Error;

/// AES-CTR stream over any AES key size.
#[derive(Debug, Clone)]
pub struct AesCtr<C: BlockCipher> {
    cipher: C,
    counter: [u8; 16],
    keystream: [u8; 16],
    offset: usize,
}

impl<C: BlockCipher> AesCtr<C> {
    /// Creates a counter stream from a cipher and initial counter block.
    #[inline]
    #[must_use]
    pub const fn new(cipher: C, counter: [u8; 16]) -> Self {
        Self {
            cipher,
            counter,
            keystream: [0_u8; 16],
            offset: 16,
        }
    }

    /// Applies the keystream to bytes in place.
    #[inline]
    pub fn apply_keystream(&mut self, data: &mut [u8]) {
        for byte in data {
            if self.offset >= 16 {
                self.keystream = self.cipher.encrypt_block(&self.counter);
                increment(&mut self.counter);
                self.offset = 0;
            }
            if let Some(key_byte) = self.keystream.get(self.offset) {
                *byte ^= *key_byte;
            }
            self.offset = self.offset.saturating_add(1);
        }
    }
}

fn increment(counter: &mut [u8; 16]) {
    for byte in counter.iter_mut().rev() {
        let (next, carry) = byte.overflowing_add(1);
        *byte = next;
        if !carry {
            break;
        }
    }
}

/// Encrypts or decrypts `data` in place with AES-CTR.
///
/// # Errors
///
/// Returns [`Error::LengthOverflow`] when the data length cannot be represented
/// by the counter block.
#[inline]
#[must_use = "the result must be handled"]
pub fn aes_ctr<C: BlockCipher>(cipher: C, counter: [u8; 16], data: &mut [u8]) -> Result<(), Error> {
    u128::try_from(data.len()).map_err(|_error| Error::LengthOverflow)?;
    AesCtr::new(cipher, counter).apply_keystream(data);
    Ok(())
}

#[cfg(test)]
mod tests {
    #![allow(
        clippy::expect_used,
        clippy::indexing_slicing,
        clippy::std_instead_of_alloc,
        clippy::unwrap_used
    )]

    use super::AesCtr;
    use crate::crypto::aes::{Aes128, Aes192, Aes256};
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

    fn bytes(hex_text: &str) -> Vec<u8> {
        let mut output = Vec::new();
        let mut index = 0_usize;
        while index + 1 < hex_text.len() {
            let pair = &hex_text[index..index + 2];
            output.push(u8::from_str_radix(pair, 16).expect("hex"));
            index += 2;
        }
        output
    }

    fn counter() -> [u8; 16] {
        let bytes = bytes("f0f1f2f3f4f5f6f7f8f9fafbfcfdfeff");
        let mut output = [0_u8; 16];
        output.copy_from_slice(&bytes);
        output
    }

    const PLAINTEXT: &str = concat!(
        "6bc1bee22e409f96e93d7e117393172a",
        "ae2d8a571e03ac9c9eb76fac45af8e51",
        "30c81c46a35ce411e5fbc1191a0a52ef",
        "f69f2445df4f9b17ad2b417be66c3710"
    );

    #[test]
    fn matches_sp800_38a_aes128_vector() {
        let mut data = bytes(PLAINTEXT);
        let key = bytes("2b7e151628aed2a6abf7158809cf4f3c");
        let mut key_bytes = [0_u8; 16];
        key_bytes.copy_from_slice(&key);
        AesCtr::new(Aes128::new(&key_bytes), counter()).apply_keystream(&mut data);
        assert_eq!(
            hex(&data),
            concat!(
                "874d6191b620e3261bef6864990db6ce",
                "9806f66b7970fdff8617187bb9fffdff",
                "5ae4df3edbd5d35e5b4f09020db03eab",
                "1e031dda2fbe03d1792170a0f3009cee"
            )
        );
    }

    #[test]
    fn matches_sp800_38a_aes192_vector() {
        let mut data = bytes(PLAINTEXT);
        let key = bytes("8e73b0f7da0e6452c810f32b809079e562f8ead2522c6b7b");
        let mut key_bytes = [0_u8; 24];
        key_bytes.copy_from_slice(&key);
        AesCtr::new(Aes192::new(&key_bytes), counter()).apply_keystream(&mut data);
        assert_eq!(
            hex(&data),
            concat!(
                "1abc932417521ca24f2b0459fe7e6e0b",
                "090339ec0aa6faefd5ccc2c6f4ce8e94",
                "1e36b26bd1ebc670d1bd1d665620abf7",
                "4f78a7f6d29809585a97daec58c6b050"
            )
        );
    }

    #[test]
    fn matches_sp800_38a_aes256_vector() {
        let mut data = bytes(PLAINTEXT);
        let key = bytes("603deb1015ca71be2b73aef0857d77811f352c073b6108d72d9810a30914dff4");
        let mut key_bytes = [0_u8; 32];
        key_bytes.copy_from_slice(&key);
        AesCtr::new(Aes256::new(&key_bytes), counter()).apply_keystream(&mut data);
        assert_eq!(
            hex(&data),
            concat!(
                "601ec313775789a5b7a7f504bbf3d228",
                "f443e3ca4d62b59aca84e990cacaf5c5",
                "2b0930daa23de94ce87017ba2d84988d",
                "dfc9c58db67aada613c2dd08457941a6"
            )
        );
    }
}
