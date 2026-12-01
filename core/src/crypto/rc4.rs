//! RC4 stream cipher, retained for legacy classification and test vectors.
//!
//! RC4 is cryptographically broken and is exposed only so imported artifacts
//! and legacy protocol inventories can identify and classify it.

#![allow(clippy::arithmetic_side_effects)] // 8-bit RC4 state arithmetic.
#![allow(clippy::indexing_slicing)] // RC4 indices are 8-bit and in bounds.

use crate::error::Error;

/// RC4 stream state.
#[derive(Debug, Clone)]
pub struct Rc4 {
    state: [u8; 256],
    i: u8,
    j: u8,
}

impl Rc4 {
    /// Initializes RC4 with a 1..=256 byte key.
    ///
    /// # Errors
    ///
    /// Returns [`Error::UnsupportedKey`] for an empty or oversized key.
    #[inline]
    #[must_use = "the result must be handled"]
    pub fn new(key: &[u8]) -> Result<Self, Error> {
        if key.is_empty() || key.len() > 256 {
            return Err(Error::UnsupportedKey);
        }
        let mut state = [0_u8; 256];
        for (index, slot) in state.iter_mut().enumerate() {
            *slot = u8::try_from(index).unwrap_or(0);
        }
        let mut j = 0_u8;
        for index in 0..256 {
            j = j
                .wrapping_add(state[index])
                .wrapping_add(key[index % key.len()]);
            state.swap(index, usize::from(j));
        }
        Ok(Self { state, i: 0, j: 0 })
    }

    /// XORs the RC4 keystream into `data`.
    #[inline]
    pub fn apply_keystream(&mut self, data: &mut [u8]) {
        for byte in data {
            self.i = self.i.wrapping_add(1);
            self.j = self.j.wrapping_add(self.state[usize::from(self.i)]);
            self.state.swap(usize::from(self.i), usize::from(self.j));
            let index =
                self.state[usize::from(self.i)].wrapping_add(self.state[usize::from(self.j)]);
            *byte ^= self.state[usize::from(index)];
        }
    }
}

#[cfg(test)]
mod tests {
    #![allow(clippy::expect_used, clippy::std_instead_of_alloc, clippy::unwrap_used)]

    use super::Rc4;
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
    fn matches_legacy_vectors() {
        let mut data = b"Plaintext".to_vec();
        Rc4::new(b"Key").expect("key").apply_keystream(&mut data);
        assert_eq!(hex(&data), "bbf316e8d940af0ad3");
        let mut data = b"pedia".to_vec();
        Rc4::new(b"Wiki").expect("key").apply_keystream(&mut data);
        assert_eq!(hex(&data), "1021bf0420");
        let mut data = b"Attack at dawn".to_vec();
        Rc4::new(b"Secret").expect("key").apply_keystream(&mut data);
        assert_eq!(hex(&data), "45a01f645fc35b383552544b9bf5");
    }

    #[test]
    fn rejects_empty_and_oversized_keys() {
        assert!(Rc4::new(b"").is_err());
        assert!(Rc4::new(&[0_u8; 257]).is_err());
    }
}
