//! AES-CBC block modes without padding (FIPS 197 / SP 800-38A).

use super::aes::{Aes128, Aes256};
use crate::error::Error;

const BLOCK: usize = 16;

/// Encrypts `data` in place with AES-128-CBC.
///
/// # Errors
///
/// Returns [`Error::InvalidCipherInput`] for empty or non-block-sized input.
#[inline]
pub fn encrypt_aes128(key: &[u8; 16], iv: &[u8; 16], data: &mut [u8]) -> Result<(), Error> {
    encrypt(&Aes128::new(key), iv, data)
}

/// Decrypts `data` in place with AES-128-CBC.
///
/// # Errors
///
/// Returns [`Error::InvalidCipherInput`] for empty or non-block-sized input.
#[inline]
pub fn decrypt_aes128(key: &[u8; 16], iv: &[u8; 16], data: &mut [u8]) -> Result<(), Error> {
    decrypt(&Aes128::new(key), iv, data)
}

/// Encrypts `data` in place with AES-256-CBC.
///
/// # Errors
///
/// Returns [`Error::InvalidCipherInput`] for empty or non-block-sized input.
#[inline]
pub fn encrypt_aes256(key: &[u8; 32], iv: &[u8; 16], data: &mut [u8]) -> Result<(), Error> {
    encrypt(&Aes256::new(key), iv, data)
}

/// Decrypts `data` in place with AES-256-CBC.
///
/// # Errors
///
/// Returns [`Error::InvalidCipherInput`] for empty or non-block-sized input.
#[inline]
pub fn decrypt_aes256(key: &[u8; 32], iv: &[u8; 16], data: &mut [u8]) -> Result<(), Error> {
    decrypt(&Aes256::new(key), iv, data)
}

trait BlockCipher {
    fn encrypt(&self, block: &[u8; 16]) -> [u8; 16];
    fn decrypt(&self, block: &[u8; 16]) -> [u8; 16];
}

impl BlockCipher for Aes128 {
    #[inline]
    fn encrypt(&self, block: &[u8; 16]) -> [u8; 16] {
        self.encrypt_block(block)
    }

    #[inline]
    fn decrypt(&self, block: &[u8; 16]) -> [u8; 16] {
        self.decrypt_block(block)
    }
}

impl BlockCipher for Aes256 {
    #[inline]
    fn encrypt(&self, block: &[u8; 16]) -> [u8; 16] {
        self.encrypt_block(block)
    }

    #[inline]
    fn decrypt(&self, block: &[u8; 16]) -> [u8; 16] {
        self.decrypt_block(block)
    }
}

fn encrypt(cipher: &impl BlockCipher, iv: &[u8; 16], data: &mut [u8]) -> Result<(), Error> {
    if data.is_empty() || data.len() % BLOCK != 0 {
        return Err(Error::InvalidCipherInput);
    }
    let mut previous = *iv;
    for chunk in data.chunks_exact_mut(BLOCK) {
        let mut block: [u8; 16] = chunk.try_into().map_err(|_| Error::Invariant)?;
        for (byte, mask) in block.iter_mut().zip(previous.iter()) {
            *byte ^= *mask;
        }
        let encrypted = cipher.encrypt(&block);
        if let Some(target) = chunk.get_mut(..BLOCK) {
            target.copy_from_slice(&encrypted);
        }
        previous = encrypted;
    }
    Ok(())
}

fn decrypt(cipher: &impl BlockCipher, iv: &[u8; 16], data: &mut [u8]) -> Result<(), Error> {
    if data.is_empty() || data.len() % BLOCK != 0 {
        return Err(Error::InvalidCipherInput);
    }
    let mut previous = *iv;
    for chunk in data.chunks_exact_mut(BLOCK) {
        let ciphertext: [u8; 16] = chunk.try_into().map_err(|_| Error::Invariant)?;
        let mut decrypted = cipher.decrypt(&ciphertext);
        for (byte, mask) in decrypted.iter_mut().zip(previous.iter()) {
            *byte ^= *mask;
        }
        if let Some(target) = chunk.get_mut(..BLOCK) {
            target.copy_from_slice(&decrypted);
        }
        previous = ciphertext;
    }
    Ok(())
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

    use super::{decrypt_aes128, decrypt_aes256, encrypt_aes128, encrypt_aes256};
    use crate::error::Error;

    const PLAINTEXT: [u8; 64] = [
        0x6b, 0xc1, 0xbe, 0xe2, 0x2e, 0x40, 0x9f, 0x96, 0xe9, 0x3d, 0x7e, 0x11, 0x73, 0x93, 0x17,
        0x2a, 0xae, 0x2d, 0x8a, 0x57, 0x1e, 0x03, 0xac, 0x9c, 0x9e, 0xb7, 0x6f, 0xac, 0x45, 0xaf,
        0x8e, 0x51, 0x30, 0xc8, 0x1c, 0x46, 0xa3, 0x5c, 0xe4, 0x11, 0xe5, 0xfb, 0xc1, 0x19, 0x1a,
        0x0a, 0x52, 0xef, 0xf6, 0x9f, 0x24, 0x45, 0xdf, 0x4f, 0x9b, 0x17, 0xad, 0x2b, 0x41, 0x7b,
        0xe6, 0x6c, 0x37, 0x10,
    ];
    const IV: [u8; 16] = [
        0x00, 0x01, 0x02, 0x03, 0x04, 0x05, 0x06, 0x07, 0x08, 0x09, 0x0a, 0x0b, 0x0c, 0x0d, 0x0e,
        0x0f,
    ];

    #[test]
    fn matches_nist_aes128_cbc() {
        let key = [
            0x2b, 0x7e, 0x15, 0x16, 0x28, 0xae, 0xd2, 0xa6, 0xab, 0xf7, 0x15, 0x88, 0x09, 0xcf,
            0x4f, 0x3c,
        ];
        let expected = [
            0x76, 0x49, 0xab, 0xac, 0x81, 0x19, 0xb2, 0x46, 0xce, 0xe9, 0x8e, 0x9b, 0x12, 0xe9,
            0x19, 0x7d, 0x50, 0x86, 0xcb, 0x9b, 0x50, 0x72, 0x19, 0xee, 0x95, 0xdb, 0x11, 0x3a,
            0x91, 0x76, 0x78, 0xb2, 0x73, 0xbe, 0xd6, 0xb8, 0xe3, 0xc1, 0x74, 0x3b, 0x71, 0x16,
            0xe6, 0x9e, 0x22, 0x22, 0x95, 0x16, 0x3f, 0xf1, 0xca, 0xa1, 0x68, 0x1f, 0xac, 0x09,
            0x12, 0x0e, 0xca, 0x30, 0x75, 0x86, 0xe1, 0xa7,
        ];
        let mut data = PLAINTEXT;
        encrypt_aes128(&key, &IV, &mut data).expect("encrypt");
        assert_eq!(data, expected);
        decrypt_aes128(&key, &IV, &mut data).expect("decrypt");
        assert_eq!(data, PLAINTEXT);
    }

    #[test]
    fn matches_nist_aes256_cbc() {
        let key = [
            0x60, 0x3d, 0xeb, 0x10, 0x15, 0xca, 0x71, 0xbe, 0x2b, 0x73, 0xae, 0xf0, 0x85, 0x7d,
            0x77, 0x81, 0x1f, 0x35, 0x2c, 0x07, 0x3b, 0x61, 0x08, 0xd7, 0x2d, 0x98, 0x10, 0xa3,
            0x09, 0x14, 0xdf, 0xf4,
        ];
        let expected = [
            0xf5, 0x8c, 0x4c, 0x04, 0xd6, 0xe5, 0xf1, 0xba, 0x77, 0x9e, 0xab, 0xfb, 0x5f, 0x7b,
            0xfb, 0xd6, 0x9c, 0xfc, 0x4e, 0x96, 0x7e, 0xdb, 0x80, 0x8d, 0x67, 0x9f, 0x77, 0x7b,
            0xc6, 0x70, 0x2c, 0x7d, 0x39, 0xf2, 0x33, 0x69, 0xa9, 0xd9, 0xba, 0xcf, 0xa5, 0x30,
            0xe2, 0x63, 0x04, 0x23, 0x14, 0x61, 0xb2, 0xeb, 0x05, 0xe2, 0xc3, 0x9b, 0xe9, 0xfc,
            0xda, 0x6c, 0x19, 0x07, 0x8c, 0x6a, 0x9d, 0x1b,
        ];
        let mut data = PLAINTEXT;
        encrypt_aes256(&key, &IV, &mut data).expect("encrypt");
        assert_eq!(data, expected);
        decrypt_aes256(&key, &IV, &mut data).expect("decrypt");
        assert_eq!(data, PLAINTEXT);
    }

    #[test]
    fn rejects_invalid_lengths() {
        let key = [0_u8; 16];
        assert_eq!(
            encrypt_aes128(&key, &IV, &mut []),
            Err(Error::InvalidCipherInput)
        );
        assert_eq!(
            decrypt_aes128(&key, &IV, &mut [0_u8; 15]),
            Err(Error::InvalidCipherInput)
        );
    }
}
