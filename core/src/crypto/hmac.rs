//! HMAC-SHA-256 (RFC 2104 / FIPS 198-1).

use super::md5::Md5;
use super::sha1::Sha1;
use super::sha256::Sha256;
use super::sha512::{Sha384, Sha512};

/// Computes one-shot HMAC-MD5.
#[inline]
#[must_use]
pub fn hmac_md5(key: &[u8], data: &[u8]) -> [u8; 16] {
    let mut key_block = [0_u8; 64];
    if key.len() > 64 {
        let digest = super::md5::md5(key);
        for (destination, &byte) in key_block.iter_mut().zip(digest.iter()) {
            *destination = byte;
        }
    } else if let Some(target) = key_block.get_mut(..key.len()) {
        for (destination, &byte) in target.iter_mut().zip(key) {
            *destination = byte;
        }
    }
    let mut inner = Md5::new();
    for byte in key_block {
        inner.update(&[byte ^ 0x36]);
    }
    inner.update(data);
    let digest = inner.finalize();
    let mut outer = Md5::new();
    for byte in key_block {
        outer.update(&[byte ^ 0x5c]);
    }
    outer.update(&digest);
    outer.finalize()
}

/// Incremental HMAC-SHA-1.
#[derive(Debug, Clone)]
#[non_exhaustive]
pub struct HmacSha1 {
    inner: Sha1,
    opad: [u8; 64],
}

impl HmacSha1 {
    /// Creates a new HMAC-SHA-1 state.
    #[inline]
    #[must_use]
    pub fn new(key: &[u8]) -> Self {
        let mut key_block = [0_u8; 64];
        if key.len() > 64 {
            let digest = super::sha1::sha1(key);
            for (destination, &byte) in key_block.iter_mut().zip(digest.iter()) {
                *destination = byte;
            }
        } else if let Some(target) = key_block.get_mut(..key.len()) {
            for (destination, &byte) in target.iter_mut().zip(key) {
                *destination = byte;
            }
        }

        let mut ipad = [0_u8; 64];
        let mut opad = [0_u8; 64];
        for ((inner, outer), &byte) in ipad.iter_mut().zip(opad.iter_mut()).zip(key_block.iter()) {
            *inner = byte ^ 0x36;
            *outer = byte ^ 0x5c;
        }

        let mut inner = Sha1::new();
        inner.update(&ipad);

        Self { inner, opad }
    }

    /// Feeds bytes into the MAC.
    #[inline]
    pub fn update(&mut self, data: &[u8]) {
        self.inner.update(data);
    }

    /// Finalizes the MAC and returns 20 bytes.
    #[inline]
    #[must_use]
    pub fn finalize(self) -> [u8; 20] {
        let inner_digest = self.inner.finalize();
        let mut outer = Sha1::new();
        outer.update(&self.opad);
        outer.update(&inner_digest);
        outer.finalize()
    }
}

/// Computes one-shot HMAC-SHA-1.
#[inline]
#[must_use]
pub fn hmac_sha1(key: &[u8], data: &[u8]) -> [u8; 20] {
    let mut state = HmacSha1::new(key);
    state.update(data);
    state.finalize()
}

/// Incremental HMAC-SHA-256.
#[derive(Debug, Clone)]
#[non_exhaustive]
pub struct HmacSha256 {
    inner: Sha256,
    opad: [u8; 64],
}

impl HmacSha256 {
    /// Creates a new HMAC state.
    #[inline]
    #[must_use]
    pub fn new(key: &[u8]) -> Self {
        let mut key_block = [0_u8; 64];
        if key.len() > 64 {
            let digest = super::sha256::sha256(key);
            for (destination, &byte) in key_block.iter_mut().zip(digest.iter()) {
                *destination = byte;
            }
        } else if let Some(target) = key_block.get_mut(..key.len()) {
            for (destination, &byte) in target.iter_mut().zip(key) {
                *destination = byte;
            }
        }

        let mut ipad = [0_u8; 64];
        let mut opad = [0_u8; 64];
        for ((inner, outer), &byte) in ipad.iter_mut().zip(opad.iter_mut()).zip(key_block.iter()) {
            *inner = byte ^ 0x36;
            *outer = byte ^ 0x5c;
        }

        let mut inner = Sha256::new();
        inner.update(&ipad);

        Self { inner, opad }
    }

    /// Feeds bytes into the MAC.
    #[inline]
    pub fn update(&mut self, data: &[u8]) {
        self.inner.update(data);
    }

    /// Finalizes the MAC and returns 32 bytes.
    #[inline]
    #[must_use]
    pub fn finalize(self) -> [u8; 32] {
        let inner_digest = self.inner.finalize();
        let mut outer = Sha256::new();
        outer.update(&self.opad);
        outer.update(&inner_digest);
        outer.finalize()
    }
}

/// Computes one-shot HMAC-SHA-256.
#[inline]
#[must_use]
pub fn hmac_sha256(key: &[u8], data: &[u8]) -> [u8; 32] {
    let mut state = HmacSha256::new(key);
    state.update(data);
    state.finalize()
}

/// Incremental HMAC-SHA-384.
#[derive(Debug, Clone)]
#[non_exhaustive]
pub struct HmacSha384 {
    inner: Sha384,
    opad: [u8; 128],
}

impl HmacSha384 {
    /// Creates a new HMAC-SHA-384 state.
    #[inline]
    #[must_use]
    pub fn new(key: &[u8]) -> Self {
        let mut key_block = [0_u8; 128];
        if key.len() > 128 {
            let digest = super::sha512::sha384(key);
            for (destination, &byte) in key_block.iter_mut().zip(digest.iter()) {
                *destination = byte;
            }
        } else if let Some(target) = key_block.get_mut(..key.len()) {
            for (destination, &byte) in target.iter_mut().zip(key) {
                *destination = byte;
            }
        }

        let mut ipad = [0_u8; 128];
        let mut opad = [0_u8; 128];
        for ((inner, outer), &byte) in ipad.iter_mut().zip(opad.iter_mut()).zip(key_block.iter()) {
            *inner = byte ^ 0x36;
            *outer = byte ^ 0x5c;
        }

        let mut inner = Sha384::new();
        inner.update(&ipad);

        Self { inner, opad }
    }

    /// Feeds bytes into the MAC.
    #[inline]
    pub fn update(&mut self, data: &[u8]) {
        self.inner.update(data);
    }

    /// Finalizes the MAC and returns 48 bytes.
    #[inline]
    #[must_use]
    pub fn finalize(self) -> [u8; 48] {
        let inner_digest = self.inner.finalize();
        let mut outer = Sha384::new();
        outer.update(&self.opad);
        outer.update(&inner_digest);
        outer.finalize()
    }
}

/// Incremental HMAC-SHA-512.
#[derive(Debug, Clone)]
#[non_exhaustive]
pub struct HmacSha512 {
    inner: Sha512,
    opad: [u8; 128],
}

impl HmacSha512 {
    /// Creates a new HMAC-SHA-512 state.
    #[inline]
    #[must_use]
    pub fn new(key: &[u8]) -> Self {
        let mut key_block = [0_u8; 128];
        if key.len() > 128 {
            let digest = super::sha512::sha512(key);
            for (destination, &byte) in key_block.iter_mut().zip(digest.iter()) {
                *destination = byte;
            }
        } else if let Some(target) = key_block.get_mut(..key.len()) {
            for (destination, &byte) in target.iter_mut().zip(key) {
                *destination = byte;
            }
        }

        let mut ipad = [0_u8; 128];
        let mut opad = [0_u8; 128];
        for ((inner, outer), &byte) in ipad.iter_mut().zip(opad.iter_mut()).zip(key_block.iter()) {
            *inner = byte ^ 0x36;
            *outer = byte ^ 0x5c;
        }

        let mut inner = Sha512::new();
        inner.update(&ipad);

        Self { inner, opad }
    }

    /// Feeds bytes into the MAC.
    #[inline]
    pub fn update(&mut self, data: &[u8]) {
        self.inner.update(data);
    }

    /// Finalizes the MAC and returns 64 bytes.
    #[inline]
    #[must_use]
    pub fn finalize(self) -> [u8; 64] {
        let inner_digest = self.inner.finalize();
        let mut outer = Sha512::new();
        outer.update(&self.opad);
        outer.update(&inner_digest);
        outer.finalize()
    }
}

/// Computes one-shot HMAC-SHA-512.
#[inline]
#[must_use]
pub fn hmac_sha512(key: &[u8], data: &[u8]) -> [u8; 64] {
    let mut state = HmacSha512::new(key);
    state.update(data);
    state.finalize()
}

/// Computes one-shot HMAC-SHA-384.
#[inline]
#[must_use]
pub fn hmac_sha384(key: &[u8], data: &[u8]) -> [u8; 48] {
    let mut state = HmacSha384::new(key);
    state.update(data);
    state.finalize()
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

    use super::{
        HmacSha1, HmacSha256, HmacSha384, HmacSha512, hmac_sha1, hmac_sha256, hmac_sha384,
        hmac_sha512,
    };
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
    fn matches_rfc_2202_vectors() {
        assert_eq!(
            hex(&hmac_sha1(&[0x0b; 20], b"Hi There")),
            "b617318655057264e28bc0b6fb378c8ef146be00"
        );
        assert_eq!(
            hex(&hmac_sha1(b"Jefe", b"what do ya want for nothing?")),
            "effcdf6ae5eb2fa2d27416d5f184df9c259a7c79"
        );
        assert_eq!(HmacSha1::new(b"key").finalize().len(), 20);
    }

    #[test]
    fn matches_rfc_4231_vectors() {
        assert_eq!(
            hex(&hmac_sha256(&[0x0b; 20], b"Hi There")),
            "b0344c61d8db38535ca8afceaf0bf12b881dc200c9833da726e9376c2e32cff7"
        );
        assert_eq!(
            hex(&hmac_sha256(b"Jefe", b"what do ya want for nothing?")),
            "5bdcc146bf60754e6a042426089575c75a003f089d2739839dec58b964ec3843"
        );
    }

    #[test]
    fn matches_rfc_4231_sha384_vectors() {
        assert_eq!(
            hex(&hmac_sha384(&[0x0b; 20], b"Hi There")),
            concat!(
                "afd03944d84895626b0825f4ab46907f15f9dadbe4101ec682aa034c7cebc59c",
                "faea9ea9076ede7f4af152e8b2fa9cb6"
            )
        );
        assert_eq!(
            hex(&hmac_sha384(b"Jefe", b"what do ya want for nothing?")),
            concat!(
                "af45d2e376484031617f78d2b58a6b1b9c7ef464f5a01b47e42ec3736322445e",
                "8e2240ca5e69e2c78b3239ecfab21649"
            )
        );
    }

    #[test]
    fn matches_rfc_4231_sha512_vectors() {
        assert_eq!(
            hex(&hmac_sha512(&[0x0b; 20], b"Hi There")),
            concat!(
                "87aa7cdea5ef619d4ff0b4241a1d6cb02379f4e2ce4ec2787ad0b30545e17cde",
                "daa833b7d6b8a702038b274eaea3f4e4be9d914eeb61f1702e696c203a126854"
            )
        );
        assert_eq!(
            hex(&hmac_sha512(b"Jefe", b"what do ya want for nothing?")),
            concat!(
                "164b7a7bfcf819e2e395fbe73b56e0a387bd64222e831fd610270cd7ea250554",
                "9758bf75c05a994a6d034f65f8f0e6fdcaeab1a34d4a6b4b636e070a38bce737"
            )
        );
    }

    #[test]
    fn incremental_matches_one_shot() {
        let data = b"incremental hmac input";
        let mut state = HmacSha256::new(b"key");
        state.update(&data[..5]);
        state.update(&data[5..]);
        assert_eq!(state.finalize(), hmac_sha256(b"key", data));

        let mut state = HmacSha384::new(b"key");
        state.update(&data[..7]);
        state.update(&data[7..]);
        assert_eq!(state.finalize(), hmac_sha384(b"key", data));

        let mut state = HmacSha512::new(b"key");
        state.update(&data[..9]);
        state.update(&data[9..]);
        assert_eq!(state.finalize(), hmac_sha512(b"key", data));
    }
}

#[cfg(test)]
mod md5_tests {
    use super::hmac_md5;
    #[test]
    fn matches_rfc2202_hmac_md5_vector() {
        let key = [0x0b_u8; 16];
        let mac = hmac_md5(&key, b"Hi There");
        assert_eq!(
            mac,
            [
                0x92, 0x94, 0x72, 0x7a, 0x36, 0x38, 0xbb, 0x1c, 0x13, 0xf4, 0x8e, 0xf8, 0x15, 0x8b,
                0xfc, 0x9d
            ]
        );
    }
}
