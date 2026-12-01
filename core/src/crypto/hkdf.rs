//! HKDF (RFC 5869) for SHA-256 and SHA-384.

use crate::error::Error;

use super::hmac::{HmacSha256, HmacSha384, hmac_sha256, hmac_sha384};

const MAX_OUTPUT: usize = 8_160;
const MAX_OUTPUT_384: usize = 12_240;

/// HKDF-Extract.
#[inline]
#[must_use]
pub fn hkdf_extract(salt: &[u8], input_key_material: &[u8]) -> [u8; 32] {
    hmac_sha256(salt, input_key_material)
}

/// HKDF-Expand into a caller-provided buffer.
///
/// # Errors
///
/// Returns [`Error::LimitExceeded`] when the requested output exceeds
/// `255 * 32` bytes, or [`Error::LengthOverflow`] on offset overflow.
#[inline]
pub fn hkdf_expand(pseudo_random_key: &[u8], info: &[u8], output: &mut [u8]) -> Result<(), Error> {
    if output.len() > MAX_OUTPUT {
        return Err(Error::LimitExceeded);
    }

    let mut previous = [0_u8; 32];
    let mut previous_length = 0_usize;
    let mut offset = 0_usize;
    let mut counter = 1_u8;

    while offset < output.len() {
        let mut mac = HmacSha256::new(pseudo_random_key);
        if let Some(previous_bytes) = previous.get(..previous_length) {
            mac.update(previous_bytes);
        }
        mac.update(info);
        mac.update(&[counter]);
        let block = mac.finalize();

        let remaining = output.len().saturating_sub(offset);
        let take = remaining.min(32);
        let end = offset.checked_add(take).ok_or(Error::LengthOverflow)?;
        let target = output.get_mut(offset..end).ok_or(Error::Invariant)?;
        for (destination, &byte) in target.iter_mut().zip(block.iter()) {
            *destination = byte;
        }

        previous = block;
        previous_length = 32;
        offset = end;
        if offset < output.len() {
            counter = counter.checked_add(1).ok_or(Error::LimitExceeded)?;
        }
    }

    Ok(())
}

/// HKDF-Extract with SHA-384.
#[inline]
#[must_use]
pub fn hkdf_extract_sha384(salt: &[u8], input_key_material: &[u8]) -> [u8; 48] {
    hmac_sha384(salt, input_key_material)
}

/// HKDF-Expand with SHA-384 into a caller-provided buffer.
///
/// # Errors
///
/// Returns [`Error::LimitExceeded`] when the requested output exceeds
/// `255 * 48` bytes, or [`Error::LengthOverflow`] on offset overflow.
#[inline]
pub fn hkdf_expand_sha384(
    pseudo_random_key: &[u8],
    info: &[u8],
    output: &mut [u8],
) -> Result<(), Error> {
    if output.len() > MAX_OUTPUT_384 {
        return Err(Error::LimitExceeded);
    }

    let mut previous = [0_u8; 48];
    let mut previous_length = 0_usize;
    let mut offset = 0_usize;
    let mut counter = 1_u8;

    while offset < output.len() {
        let mut mac = HmacSha384::new(pseudo_random_key);
        if let Some(previous_bytes) = previous.get(..previous_length) {
            mac.update(previous_bytes);
        }
        mac.update(info);
        mac.update(&[counter]);
        let block = mac.finalize();

        let remaining = output.len().saturating_sub(offset);
        let take = remaining.min(48);
        let end = offset.checked_add(take).ok_or(Error::LengthOverflow)?;
        let target = output.get_mut(offset..end).ok_or(Error::Invariant)?;
        for (destination, &byte) in target.iter_mut().zip(block.iter()) {
            *destination = byte;
        }

        previous = block;
        previous_length = 48;
        offset = end;
        if offset < output.len() {
            counter = counter.checked_add(1).ok_or(Error::LimitExceeded)?;
        }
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

    use super::{hkdf_expand, hkdf_expand_sha384, hkdf_extract, hkdf_extract_sha384};
    use crate::error::Error;
    use core::fmt::Write as _;
    use std::string::String;
    use std::vec;

    fn hex(bytes: &[u8]) -> String {
        let mut output = String::new();
        for byte in bytes {
            let _ = write!(output, "{byte:02x}");
        }
        output
    }

    #[test]
    fn matches_rfc_5869_case_one() {
        let ikm = [0x0b_u8; 22];
        let salt = [
            0x00, 0x01, 0x02, 0x03, 0x04, 0x05, 0x06, 0x07, 0x08, 0x09, 0x0a, 0x0b, 0x0c,
        ];
        let info = [0xf0, 0xf1, 0xf2, 0xf3, 0xf4, 0xf5, 0xf6, 0xf7, 0xf8, 0xf9];
        let prk = hkdf_extract(&salt, &ikm);
        let mut output = [0_u8; 42];
        hkdf_expand(&prk, &info, &mut output).expect("expand");

        assert_eq!(
            hex(&prk),
            "077709362c2e32df0ddc3f0dc47bba6390b6c73bb50f9c3122ec844ad7c2b3e5"
        );
        assert_eq!(
            hex(&output),
            "3cb25f25faacd57a90434f64d0362f2a2d2d0a90cf1a5a4c5db02d56ecc4c5bf34007208d5b887185865"
        );
    }

    #[test]
    fn enforces_output_limit() {
        let prk = [0_u8; 32];
        let mut output = vec![0_u8; 255 * 32 + 1];
        assert_eq!(
            hkdf_expand(&prk, b"", &mut output),
            Err(Error::LimitExceeded)
        );

        let prk = [0_u8; 48];
        let mut output = vec![0_u8; 255 * 48 + 1];
        assert_eq!(
            hkdf_expand_sha384(&prk, b"", &mut output),
            Err(Error::LimitExceeded)
        );
    }

    #[test]
    fn matches_independent_sha384_vector() {
        let ikm = [0x0b_u8; 22];
        let salt = [
            0x00, 0x01, 0x02, 0x03, 0x04, 0x05, 0x06, 0x07, 0x08, 0x09, 0x0a, 0x0b, 0x0c,
        ];
        let info = [0xf0, 0xf1, 0xf2, 0xf3, 0xf4, 0xf5, 0xf6, 0xf7, 0xf8, 0xf9];
        let prk = hkdf_extract_sha384(&salt, &ikm);
        let mut output = [0_u8; 42];
        hkdf_expand_sha384(&prk, &info, &mut output).expect("expand");

        assert_eq!(
            hex(&prk),
            concat!(
                "704b39990779ce1dc548052c7dc39f303570dd13fb39f7acc564680bef80e8de",
                "c70ee9a7e1f3e293ef68eceb072a5ade"
            )
        );
        assert_eq!(
            hex(&output),
            "9b5097a86038b805309076a44b3a9f38063e25b516dcbf369f394cfab43685f748b6457763e4f0204fc5"
        );
    }
}
