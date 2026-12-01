//! AES-CCM authenticated encryption (NIST SP 800-38C, RFC 3610).
//!
//! Nonces are 7..=13 bytes and tags are 4..=16 even bytes. The implementation
//! is allocation-free and uses a constant-time tag comparison on open.

#![allow(clippy::arithmetic_side_effects)] // Bounded block and length arithmetic.
#![allow(clippy::indexing_slicing)] // Fixed 16-byte block indices.

use crate::crypto::aes::BlockCipher;
use crate::crypto::aes_ctr::AesCtr;
use crate::error::Error;

/// AES-CCM over any AES key size.
#[derive(Debug, Clone)]
pub struct AesCcm<C: BlockCipher> {
    cipher: C,
}

impl<C: BlockCipher> AesCcm<C> {
    /// Creates an AES-CCM instance.
    #[inline]
    #[must_use]
    pub const fn new(cipher: C) -> Self {
        Self { cipher }
    }

    /// Encrypts and authenticates a message.
    ///
    /// # Errors
    ///
    /// Returns [`Error::UnsupportedKey`] for invalid nonce/tag sizes or a
    /// message too large for the nonce length, or [`Error::Invariant`] when
    /// output buffers have the wrong length.
    #[inline]
    #[must_use = "the result must be handled"]
    pub fn seal(
        &self,
        nonce: &[u8],
        aad: &[u8],
        plaintext: &[u8],
        output: &mut [u8],
        tag: &mut [u8],
    ) -> Result<(), Error> {
        let length_field = validate(nonce, tag.len(), plaintext.len())?;
        if output.len() != plaintext.len() {
            return Err(Error::Invariant);
        }
        let mac = self.compute_mac(nonce, aad, plaintext, tag.len(), length_field)?;
        let mut counter = [0_u8; 16];
        counter[0] =
            u8::try_from(length_field.saturating_sub(1)).map_err(|_error| Error::Invariant)?;
        counter
            .get_mut(1..1 + nonce.len())
            .ok_or(Error::Invariant)?
            .copy_from_slice(nonce);
        let mut tag_counter = counter;
        tag_counter[15] = 0;
        let tag_prefix = self.cipher.encrypt_block(&tag_counter);
        counter[15] = 1;
        if let Some(target) = output.get_mut(..plaintext.len()) {
            target.copy_from_slice(plaintext);
        }
        AesCtr::new(self.cipher.clone(), counter).apply_keystream(output);
        for (index, slot) in tag.iter_mut().enumerate() {
            *slot =
                mac.get(index).copied().unwrap_or(0) ^ tag_prefix.get(index).copied().unwrap_or(0);
        }
        Ok(())
    }

    /// Decrypts and verifies a message.
    ///
    /// # Errors
    ///
    /// Returns [`Error::UnsupportedKey`] for invalid shapes or
    /// [`Error::AuthenticationFailed`] when authentication fails.
    #[inline]
    #[must_use = "the result must be handled"]
    pub fn open(
        &self,
        nonce: &[u8],
        aad: &[u8],
        ciphertext: &[u8],
        output: &mut [u8],
        tag: &[u8],
    ) -> Result<(), Error> {
        let length_field = validate(nonce, tag.len(), ciphertext.len())?;
        if output.len() != ciphertext.len() {
            return Err(Error::Invariant);
        }
        let mut counter = [0_u8; 16];
        counter[0] =
            u8::try_from(length_field.saturating_sub(1)).map_err(|_error| Error::Invariant)?;
        counter
            .get_mut(1..1 + nonce.len())
            .ok_or(Error::Invariant)?
            .copy_from_slice(nonce);
        counter[15] = 1;
        if let Some(target) = output.get_mut(..ciphertext.len()) {
            target.copy_from_slice(ciphertext);
        }
        AesCtr::new(self.cipher.clone(), counter).apply_keystream(output);
        let mac = self.compute_mac(nonce, aad, output, tag.len(), length_field)?;
        let mut tag_counter = counter;
        tag_counter[15] = 0;
        let tag_prefix = self.cipher.encrypt_block(&tag_counter);
        let mut expected = [0_u8; 16];
        for (index, slot) in expected.iter_mut().enumerate().take(tag.len()) {
            *slot =
                mac.get(index).copied().unwrap_or(0) ^ tag_prefix.get(index).copied().unwrap_or(0);
        }
        if constant_time_equal(expected.get(..tag.len()).unwrap_or(&[]), tag) {
            Ok(())
        } else {
            output.fill(0);
            Err(Error::AuthenticationFailed)
        }
    }

    fn compute_mac(
        &self,
        nonce: &[u8],
        aad: &[u8],
        plaintext: &[u8],
        tag_length: usize,
        length_field: usize,
    ) -> Result<[u8; 16], Error> {
        let mut block = [0_u8; 16];
        block[0] = (if aad.is_empty() { 0 } else { 0x40 })
            | (u8::try_from((tag_length.saturating_sub(2)) / 2)
                .map_err(|_error| Error::Invariant)?
                << 3)
            | u8::try_from(length_field.saturating_sub(1)).map_err(|_error| Error::Invariant)?;
        block
            .get_mut(1..1 + nonce.len())
            .ok_or(Error::Invariant)?
            .copy_from_slice(nonce);
        encode_length(
            plaintext.len(),
            length_field,
            block.get_mut(16 - length_field..).ok_or(Error::Invariant)?,
        )?;
        let mut mac = MacState {
            state: self.cipher.encrypt_block(&block),
            used: 0,
        };
        if !aad.is_empty() {
            let mut header = [0_u8; 10];
            let header_length = encode_aad_length(aad.len(), &mut header)?;
            mac.update(&self.cipher, header.get(..header_length).unwrap_or(&[]));
            mac.update(&self.cipher, aad);
            mac.pad(&self.cipher);
        }
        mac.update(&self.cipher, plaintext);
        Ok(mac.finalize(&self.cipher))
    }
}

struct MacState {
    state: [u8; 16],
    used: usize,
}

impl MacState {
    fn update<C: BlockCipher>(&mut self, cipher: &C, data: &[u8]) {
        for byte in data {
            if let Some(slot) = self.state.get_mut(self.used) {
                *slot ^= *byte;
            }
            self.used = self.used.saturating_add(1);
            if self.used == 16 {
                self.state = cipher.encrypt_block(&self.state);
                self.used = 0;
            }
        }
    }

    fn pad<C: BlockCipher>(&mut self, cipher: &C) {
        if self.used != 0 {
            self.state = cipher.encrypt_block(&self.state);
            self.used = 0;
        }
    }

    fn finalize<C: BlockCipher>(self, cipher: &C) -> [u8; 16] {
        if self.used == 0 {
            self.state
        } else {
            cipher.encrypt_block(&self.state)
        }
    }
}

fn validate(nonce: &[u8], tag_length: usize, message_length: usize) -> Result<usize, Error> {
    if !(7..=13).contains(&nonce.len()) || !(4..=16).contains(&tag_length) || tag_length % 2 != 0 {
        return Err(Error::UnsupportedKey);
    }
    let length_field = 15_usize.saturating_sub(nonce.len());
    if length_field < 8 {
        let limit = 1_usize
            .checked_shl(u32::try_from(length_field.saturating_mul(8)).unwrap_or(0))
            .unwrap_or(usize::MAX);
        if message_length >= limit {
            return Err(Error::UnsupportedKey);
        }
    }
    Ok(length_field)
}

fn encode_length(value: usize, length: usize, output: &mut [u8]) -> Result<(), Error> {
    if output.len() < length {
        return Err(Error::Invariant);
    }
    for (index, slot) in output.iter_mut().enumerate().take(length) {
        let shift = length
            .saturating_sub(index)
            .saturating_sub(1)
            .saturating_mul(8);
        *slot = u8::try_from((value >> shift) & 0xff).map_err(|_error| Error::Invariant)?;
    }
    Ok(())
}

fn encode_aad_length(length: usize, output: &mut [u8; 10]) -> Result<usize, Error> {
    if length < 0xFF00 {
        output[0] = u8::try_from(length >> 8).map_err(|_error| Error::Invariant)?;
        output[1] = u8::try_from(length & 0xff).map_err(|_error| Error::Invariant)?;
        Ok(2)
    } else if u64::try_from(length).unwrap_or(u64::MAX) <= 0xffff_ffff {
        output[0] = 0xff;
        output[1] = 0xfe;
        output[2..6].copy_from_slice(
            &u32::try_from(length)
                .map_err(|_error| Error::Invariant)?
                .to_be_bytes(),
        );
        Ok(6)
    } else {
        output[0] = 0xff;
        output[1] = 0xff;
        output[2..10].copy_from_slice(
            &u64::try_from(length)
                .map_err(|_error| Error::Invariant)?
                .to_be_bytes(),
        );
        Ok(10)
    }
}

fn constant_time_equal(left: &[u8], right: &[u8]) -> bool {
    if left.len() != right.len() {
        return false;
    }
    let mut difference = 0_u8;
    for (a, b) in left.iter().zip(right) {
        difference |= a ^ b;
    }
    difference == 0
}

#[cfg(test)]
mod tests {
    #![allow(
        clippy::expect_used,
        clippy::indexing_slicing,
        clippy::std_instead_of_alloc,
        clippy::unwrap_used
    )]

    use super::AesCcm;
    use crate::crypto::aes::Aes128;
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
            output.push(u8::from_str_radix(&hex_text[index..index + 2], 16).expect("hex"));
            index += 2;
        }
        output
    }

    #[test]
    fn matches_rfc3610_vector_one() {
        let key = bytes("c0c1c2c3c4c5c6c7c8c9cacbcccdcecf");
        let mut key_bytes = [0_u8; 16];
        key_bytes.copy_from_slice(&key);
        let nonce = bytes("00000003020100a0a1a2a3a4a5");
        let aad = bytes("0001020304050607");
        let plaintext = bytes("08090a0b0c0d0e0f101112131415161718191a1b1c1d1e");
        let ccm = AesCcm::new(Aes128::new(&key_bytes));
        let mut ciphertext = [0_u8; 23];
        let mut tag = [0_u8; 8];
        ccm.seal(&nonce, &aad, &plaintext, &mut ciphertext, &mut tag)
            .expect("seal");
        assert_eq!(
            hex(&ciphertext),
            "588c979a61c663d2f066d0c2c0f989806d5f6b61dac384"
        );
        assert_eq!(hex(&tag), "17e8d12cfdf926e0");
        let mut decrypted = [0_u8; 23];
        ccm.open(&nonce, &aad, &ciphertext, &mut decrypted, &tag)
            .expect("open");
        assert_eq!(decrypted.as_slice(), plaintext.as_slice());
    }

    #[test]
    fn rejects_tampered_tag_and_shape() {
        let key = [0_u8; 16];
        let ccm = AesCcm::new(Aes128::new(&key));
        let mut ciphertext = [0_u8; 3];
        let mut tag = [0_u8; 8];
        ccm.seal(
            &[1, 2, 3, 4, 5, 6, 7],
            b"",
            b"abc",
            &mut ciphertext,
            &mut tag,
        )
        .expect("seal");
        tag[0] ^= 1;
        let mut output = [0_u8; 3];
        assert!(
            ccm.open(&[1, 2, 3, 4, 5, 6, 7], b"", &ciphertext, &mut output, &tag)
                .is_err()
        );
        assert!(
            ccm.seal(&[0; 6], b"", b"abc", &mut ciphertext, &mut tag)
                .is_err()
        );
        assert!(
            ccm.seal(&[0; 8], b"", b"abc", &mut ciphertext, &mut [0_u8; 3])
                .is_err()
        );
    }
}
