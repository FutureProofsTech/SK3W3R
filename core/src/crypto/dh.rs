//! Bounded finite-field Diffie-Hellman for TLS 1.2 DHE.

use super::bigint::{
    MAX_LIMBS, bytes_to_limbs, is_zero, less_than, limbs_to_bytes, mod_pow_bytes,
    montgomery_inverse,
};
use crate::error::Error;

/// Maximum prime size accepted by the DH helpers.
pub const MAX_DH_BYTES: usize = MAX_LIMBS * 8;

/// Computes a DH public value `generator^secret mod prime`.
///
/// The result is encoded big-endian without leading zero bytes.
///
/// # Errors
///
/// Returns [`Error::UnsupportedKey`] for an even/oversized prime, a bad
/// generator, or a zero exponent, and [`Error::OutputTooSmall`] when the output
/// buffer is too small.
#[inline]
#[must_use = "the result must be handled"]
pub fn dh_public(
    prime: &[u8],
    generator: &[u8],
    secret: &[u8],
    output: &mut [u8],
) -> Result<usize, Error> {
    dh_compute(prime, generator, secret, output)
}

/// Computes a DH shared value `peer^secret mod prime`.
///
/// The result is encoded big-endian without leading zero bytes.
///
/// # Errors
///
/// Returns the same errors as [`dh_public`], plus [`Error::UnsupportedKey`]
/// when the peer value is outside `2..prime-1`.
#[inline]
#[must_use = "the result must be handled"]
pub fn dh_shared(
    prime: &[u8],
    peer: &[u8],
    secret: &[u8],
    output: &mut [u8],
) -> Result<usize, Error> {
    let peer = strip_zeros(peer);
    if peer.is_empty() || (peer.len() == 1 && peer.first().copied() <= Some(1)) {
        return Err(Error::UnsupportedKey);
    }
    dh_compute(prime, peer, secret, output)
}

fn dh_compute(prime: &[u8], base: &[u8], secret: &[u8], output: &mut [u8]) -> Result<usize, Error> {
    let prime = strip_zeros(prime);
    if prime.is_empty()
        || prime.len() > MAX_DH_BYTES
        || prime.last().is_some_and(|byte| byte & 1 == 0)
    {
        return Err(Error::UnsupportedKey);
    }
    if secret.is_empty() || secret.iter().all(|byte| *byte == 0) {
        return Err(Error::UnsupportedKey);
    }
    let mut modulus = [0_u64; MAX_LIMBS];
    let limbs = bytes_to_limbs(prime, &mut modulus)?;
    if limbs == 0 {
        return Err(Error::UnsupportedKey);
    }
    let inverse = montgomery_inverse(modulus[0]);

    let base = strip_zeros(base);
    if base.is_empty() || (base.len() == 1 && base.first().copied() <= Some(1)) {
        return Err(Error::UnsupportedKey);
    }
    let mut base_limbs = [0_u64; MAX_LIMBS];
    let base_count = bytes_to_limbs(base, &mut base_limbs)?;
    if base_count == 0 || !less_than(&base_limbs, &modulus, limbs) {
        return Err(Error::UnsupportedKey);
    }

    let result = mod_pow_bytes(&base_limbs, &modulus, secret, inverse, limbs);
    if is_zero(&result, limbs) {
        return Err(Error::UnsupportedKey);
    }
    let mut encoded = [0_u8; MAX_DH_BYTES];
    let byte_length = limbs.checked_mul(8).ok_or(Error::LengthOverflow)?;
    let target = encoded.get_mut(..byte_length).ok_or(Error::Invariant)?;
    limbs_to_bytes(&result, limbs, target)?;
    let significant = strip_zeros(target);
    if significant.is_empty() {
        return Err(Error::UnsupportedKey);
    }
    if significant.len() > output.len() {
        return Err(Error::OutputTooSmall);
    }
    output
        .get_mut(..significant.len())
        .ok_or(Error::OutputTooSmall)?
        .copy_from_slice(significant);
    Ok(significant.len())
}

fn strip_zeros(bytes: &[u8]) -> &[u8] {
    let mut start = 0_usize;
    while start.saturating_add(1) < bytes.len() && bytes.get(start) == Some(&0) {
        start = start.saturating_add(1);
    }
    bytes.get(start..).unwrap_or(&[])
}

#[cfg(test)]
mod tests {
    #![allow(
        clippy::arithmetic_side_effects,
        clippy::expect_used,
        clippy::float_arithmetic,
        clippy::panic,
        clippy::unwrap_used
    )]

    use super::{dh_public, dh_shared};
    use crate::error::Error;

    #[test]
    fn computes_public_and_shared_values() {
        let mut output = [0_u8; 64];
        let length = dh_public(&[23], &[5], &[6], &mut output).expect("public");
        assert_eq!(output.get(..length), Some(&[8][..]));
        let length = dh_shared(&[23], &[8], &[6], &mut output).expect("shared");
        assert_eq!(output.get(..length), Some(&[13][..]));
    }

    #[test]
    fn rejects_invalid_parameters() {
        let mut output = [0_u8; 64];
        assert_eq!(
            dh_public(&[24], &[5], &[6], &mut output),
            Err(Error::UnsupportedKey)
        );
        assert_eq!(
            dh_public(&[23], &[1], &[6], &mut output),
            Err(Error::UnsupportedKey)
        );
        assert_eq!(
            dh_public(&[23], &[5], &[0], &mut output),
            Err(Error::UnsupportedKey)
        );
        assert_eq!(
            dh_shared(&[23], &[23], &[6], &mut output),
            Err(Error::UnsupportedKey)
        );
        assert_eq!(
            dh_shared(&[23], &[0], &[6], &mut output),
            Err(Error::UnsupportedKey)
        );
        assert_eq!(
            dh_public(&[23], &[5], &[6], &mut []),
            Err(Error::OutputTooSmall)
        );
    }
}
