//! PBKDF2-HMAC (RFC 8018) key derivation.

use super::hmac::{HmacSha1, HmacSha256, HmacSha384, HmacSha512};
use crate::error::Error;

const MAX_OUTPUT: usize = 1_024;

macro_rules! pbkdf2 {
    ($name:ident, $hmac:ty, $len:expr) => {
        /// Derives a key with PBKDF2 using the named HMAC PRF.
        ///
        /// # Errors
        ///
        /// Returns [`Error::InvalidCipherInput`] for zero iterations or empty
        /// output, and [`Error::LimitExceeded`] for more than 1024 output
        /// bytes.
        #[inline]
        pub fn $name(
            password: &[u8],
            salt: &[u8],
            iterations: u32,
            output: &mut [u8],
        ) -> Result<(), Error> {
            if iterations == 0 || output.is_empty() {
                return Err(Error::InvalidCipherInput);
            }
            if output.len() > MAX_OUTPUT {
                return Err(Error::LimitExceeded);
            }
            let mut offset = 0_usize;
            let mut block_index = 1_u32;
            while offset < output.len() {
                let mut first = <$hmac>::new(password);
                first.update(salt);
                first.update(&block_index.to_be_bytes());
                let mut u = first.finalize();
                let mut block = u;
                for _iteration in 1..iterations {
                    let mut next = <$hmac>::new(password);
                    next.update(&u);
                    u = next.finalize();
                    for (target, value) in block.iter_mut().zip(u.iter()) {
                        *target ^= *value;
                    }
                }
                let end = offset.checked_add($len).ok_or(Error::LengthOverflow)?;
                let target_end = end.min(output.len());
                let count = target_end.checked_sub(offset).ok_or(Error::Invariant)?;
                let target = output.get_mut(offset..target_end).ok_or(Error::Invariant)?;
                for (destination, source) in target.iter_mut().zip(block.iter().take(count)) {
                    *destination = *source;
                }
                offset = end;
                block_index = block_index.checked_add(1).ok_or(Error::LengthOverflow)?;
            }
            Ok(())
        }
    };
}

pbkdf2!(pbkdf2_sha1, HmacSha1, 20);
pbkdf2!(pbkdf2_sha256, HmacSha256, 32);
pbkdf2!(pbkdf2_sha384, HmacSha384, 48);
pbkdf2!(pbkdf2_sha512, HmacSha512, 64);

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

    use super::{pbkdf2_sha1, pbkdf2_sha256};
    use crate::error::Error;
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
    fn matches_rfc_6070_sha1_vectors() {
        let mut output = [0_u8; 20];
        pbkdf2_sha1(b"password", b"salt", 1, &mut output).expect("pbkdf2");
        assert_eq!(hex(&output), "0c60c80f961f0e71f3a9b524af6012062fe037a6");
        pbkdf2_sha1(b"password", b"salt", 2, &mut output).expect("pbkdf2");
        assert_eq!(hex(&output), "ea6c014dc72d6f8ccd1ed92ace1d41f0d8de8957");
    }

    #[test]
    fn matches_sha256_vector() {
        let mut output = [0_u8; 32];
        pbkdf2_sha256(b"password", b"salt", 1, &mut output).expect("pbkdf2");
        assert_eq!(
            hex(&output),
            "120fb6cffcf8b32c43e7225256c4f837a86548c92ccc35480805987cb70be17b"
        );
    }

    #[test]
    fn enforces_parameters_and_output_cap() {
        let mut output = [0_u8; 4];
        assert_eq!(
            pbkdf2_sha256(b"p", b"s", 0, &mut output),
            Err(Error::InvalidCipherInput)
        );
        assert_eq!(
            pbkdf2_sha256(b"p", b"s", 1, &mut []),
            Err(Error::InvalidCipherInput)
        );
        let mut too_large = [0_u8; 1_025];
        assert_eq!(
            pbkdf2_sha256(b"p", b"s", 1, &mut too_large),
            Err(Error::LimitExceeded)
        );
    }
}
