//! KMAC128 and KMAC256 (NIST SP 800-185).

#![allow(clippy::arithmetic_side_effects)] // Bounded rate/counter arithmetic.

use crate::crypto::shake::{CShake128, CShake256, encode_string, left_encode, right_encode};
use crate::error::Error;

const MAX_KMAC_KEY_BYTES: usize = 1_024;
const MAX_KMAC_CUSTOM_BYTES: usize = 512;
const MAX_KMAC_PREFIX_BYTES: usize = 1_280;

/// Incremental KMAC128.
#[derive(Debug, Clone)]
pub struct Kmac128 {
    inner: CShake128,
    finished: bool,
}

impl Kmac128 {
    /// Creates a KMAC128 instance from a key and optional customization.
    ///
    /// # Errors
    ///
    /// Returns [`Error::LimitExceeded`] for oversized keys or customizations.
    #[inline]
    #[must_use = "the result must be handled"]
    pub fn new(key: &[u8], customization: &[u8]) -> Result<Self, Error> {
        let mut prefix = [0_u8; MAX_KMAC_PREFIX_BYTES];
        let mut length = 0_usize;
        build_key_prefix(168, key, customization, &mut prefix, &mut length)?;
        let mut inner = CShake128::new(b"KMAC", customization)?;
        inner.update(prefix.get(..length).ok_or(Error::Invariant)?);
        Ok(Self {
            inner,
            finished: false,
        })
    }

    /// Absorbs message bytes.
    #[inline]
    pub fn update(&mut self, data: &[u8]) {
        if !self.finished {
            self.inner.update(data);
        }
    }

    /// Writes the MAC for the requested output length.
    #[inline]
    pub fn finalize(mut self, output: &mut [u8]) {
        if self.finished {
            return;
        }
        self.finished = true;
        let mut encoded = [0_u8; 16];
        let mut length = 0_usize;
        if right_encode(output.len().saturating_mul(8), &mut encoded, &mut length).is_ok() {
            if let Some(bytes) = encoded.get(..length) {
                self.inner.update(bytes);
            }
        }
        self.inner.squeeze(output);
    }
}

/// Incremental KMAC256.
#[derive(Debug, Clone)]
pub struct Kmac256 {
    inner: CShake256,
    finished: bool,
}

impl Kmac256 {
    /// Creates a KMAC256 instance from a key and optional customization.
    ///
    /// # Errors
    ///
    /// Returns [`Error::LimitExceeded`] for oversized keys or customizations.
    #[inline]
    #[must_use = "the result must be handled"]
    pub fn new(key: &[u8], customization: &[u8]) -> Result<Self, Error> {
        let mut prefix = [0_u8; MAX_KMAC_PREFIX_BYTES];
        let mut length = 0_usize;
        build_key_prefix(136, key, customization, &mut prefix, &mut length)?;
        let mut inner = CShake256::new(b"KMAC", customization)?;
        inner.update(prefix.get(..length).ok_or(Error::Invariant)?);
        Ok(Self {
            inner,
            finished: false,
        })
    }

    /// Absorbs message bytes.
    #[inline]
    pub fn update(&mut self, data: &[u8]) {
        if !self.finished {
            self.inner.update(data);
        }
    }

    /// Writes the MAC for the requested output length.
    #[inline]
    pub fn finalize(mut self, output: &mut [u8]) {
        if self.finished {
            return;
        }
        self.finished = true;
        let mut encoded = [0_u8; 16];
        let mut length = 0_usize;
        if right_encode(output.len().saturating_mul(8), &mut encoded, &mut length).is_ok() {
            if let Some(bytes) = encoded.get(..length) {
                self.inner.update(bytes);
            }
        }
        self.inner.squeeze(output);
    }
}

fn build_key_prefix(
    rate: usize,
    key: &[u8],
    customization: &[u8],
    prefix: &mut [u8],
    length: &mut usize,
) -> Result<(), Error> {
    if key.len() > MAX_KMAC_KEY_BYTES || customization.len() > MAX_KMAC_CUSTOM_BYTES {
        return Err(Error::LimitExceeded);
    }
    left_encode(rate, prefix, length)?;
    encode_string(key, prefix, length)?;
    while *length % rate != 0 {
        *prefix.get_mut(*length).ok_or(Error::LengthOverflow)? = 0;
        *length = length.saturating_add(1);
    }
    Ok(())
}

/// Computes one-shot KMAC128.
///
/// # Errors
///
/// Returns [`Error::LimitExceeded`] for oversized keys or customizations.
#[inline]
#[must_use = "the result must be handled"]
pub fn kmac128(
    key: &[u8],
    data: &[u8],
    customization: &[u8],
    output: &mut [u8],
) -> Result<(), Error> {
    let mut state = Kmac128::new(key, customization)?;
    state.update(data);
    state.finalize(output);
    Ok(())
}

/// Computes one-shot KMAC256.
///
/// # Errors
///
/// Returns [`Error::LimitExceeded`] for oversized keys or customizations.
#[inline]
#[must_use = "the result must be handled"]
pub fn kmac256(
    key: &[u8],
    data: &[u8],
    customization: &[u8],
    output: &mut [u8],
) -> Result<(), Error> {
    let mut state = Kmac256::new(key, customization)?;
    state.update(data);
    state.finalize(output);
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

    use super::{kmac128, kmac256};
    use core::fmt::Write as _;
    use std::string::String;

    fn hex(bytes: &[u8]) -> String {
        let mut output = String::new();
        for byte in bytes {
            let _ = write!(output, "{byte:02x}");
        }
        output
    }

    fn key() -> [u8; 32] {
        let mut key = [0_u8; 32];
        for (index, byte) in key.iter_mut().enumerate() {
            *byte = u8::try_from(index).unwrap_or(0).saturating_add(0x40);
        }
        key
    }

    #[test]
    fn matches_nist_kmac_vectors() {
        let key = key();
        let mut output = [0_u8; 32];
        kmac128(&key, &[0, 1, 2, 3], b"", &mut output).expect("kmac128");
        assert_eq!(
            hex(&output),
            "e5780b0d3ea6f7d3a429c5706aa43a00fadbd7d49628839e3187243f456ee14e"
        );
        kmac128(&key, &[0, 1, 2, 3], b"My Tagged Application", &mut output)
            .expect("kmac128 custom");
        assert_eq!(
            hex(&output),
            "3b1fba963cd8b0b59e8c1a6d71888b7143651af8ba0a7070c0979e2811324aa5"
        );
        let mut output = [0_u8; 64];
        kmac256(&key, &[0, 1, 2, 3], b"My Tagged Application", &mut output)
            .expect("kmac256 custom");
        assert_eq!(
            hex(&output),
            concat!(
                "20c570c31346f703c9ac36c61c03cb64c3970d0cfc787e9b79599d273a68d2f7",
                "f69d4cc3de9d104a351689f27cf6f5951f0103f33f4f24871024d9c27773a8dd"
            )
        );
    }

    #[test]
    fn incremental_matches_one_shot() {
        let key = b"key";
        let mut one_shot = [0_u8; 32];
        kmac128(key, b"message", b"custom", &mut one_shot).expect("one shot");
        let mut state = super::Kmac128::new(key, b"custom").expect("state");
        state.update(b"mes");
        state.update(b"sage");
        let mut incremental = [0_u8; 32];
        state.finalize(&mut incremental);
        assert_eq!(one_shot, incremental);
    }
}
