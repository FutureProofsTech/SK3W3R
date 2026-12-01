//! Fixed-size unsigned big-integer arithmetic for Montgomery operations.
//!
//! Arrays are large enough for 4096-bit RSA moduli. Callers pass the active
//! limb count so the same routines also serve 256-bit curve arithmetic.

#![allow(clippy::arithmetic_side_effects)] // Limb arithmetic is bounded and intentionally wrapping.
#![allow(clippy::indexing_slicing)] // Limb indices are bounded by the active limb count.
#![allow(clippy::needless_range_loop)] // Indexed loops express carry propagation directly.

use crate::error::Error;

/// Maximum supported limb count (4096 bits).
pub(crate) const MAX_LIMBS: usize = 64;
const PRODUCT_LIMBS: usize = MAX_LIMBS * 2 + 1;
const LIMB_MASK: u128 = (1_u128 << 64) - 1;

/// Parses big-endian bytes into little-endian 64-bit limbs.
///
/// # Errors
///
/// Returns [`Error::UnsupportedKey`] for empty or oversized input.
pub(crate) fn bytes_to_limbs(bytes: &[u8], limbs: &mut [u64; MAX_LIMBS]) -> Result<usize, Error> {
    let count = bytes.len().saturating_add(7).checked_div(8).unwrap_or(0);
    if count == 0 || count > MAX_LIMBS {
        return Err(Error::UnsupportedKey);
    }

    for (index, chunk) in bytes.rchunks(8).enumerate() {
        let mut buffer = [0_u8; 8];
        let start = 8_usize.saturating_sub(chunk.len());
        buffer
            .get_mut(start..)
            .ok_or(Error::Invariant)?
            .copy_from_slice(chunk);
        let slot = limbs.get_mut(index).ok_or(Error::Invariant)?;
        *slot = u64::from_be_bytes(buffer);
    }
    Ok(count)
}

/// Writes the first `count` limbs as big-endian bytes.
///
/// # Errors
///
/// Returns [`Error::Invariant`] when the output is too small.
pub(crate) fn limbs_to_bytes(
    limbs: &[u64; MAX_LIMBS],
    count: usize,
    output: &mut [u8],
) -> Result<(), Error> {
    let byte_length = count.checked_mul(8).ok_or(Error::LengthOverflow)?;
    if byte_length > output.len() {
        return Err(Error::Invariant);
    }
    for index in 0..count {
        let end = byte_length
            .checked_sub(index.checked_mul(8).ok_or(Error::LengthOverflow)?)
            .ok_or(Error::Invariant)?;
        let start = end.checked_sub(8).ok_or(Error::Invariant)?;
        let limb = limbs.get(index).copied().ok_or(Error::Invariant)?;
        output
            .get_mut(start..end)
            .ok_or(Error::Invariant)?
            .copy_from_slice(&limb.to_be_bytes());
    }
    Ok(())
}

/// Computes `-n^-1 mod 2^64` for an odd `n`.
#[inline]
pub(crate) const fn montgomery_inverse(value: u64) -> u64 {
    let mut inverse = 1_u64;
    let mut index = 0_u32;
    while index < 6 {
        inverse = inverse.wrapping_mul(2_u64.wrapping_sub(value.wrapping_mul(inverse)));
        index = index.saturating_add(1);
    }
    inverse.wrapping_neg()
}

/// Returns `left < right` over the first `limbs` limbs.
#[inline]
pub(crate) fn less_than(left: &[u64; MAX_LIMBS], right: &[u64; MAX_LIMBS], limbs: usize) -> bool {
    for index in (0..limbs).rev() {
        if left[index] != right[index] {
            return left[index] < right[index];
        }
    }
    false
}

/// Returns `true` when all active limbs are zero.
#[inline]
pub(crate) fn is_zero(value: &[u64; MAX_LIMBS], limbs: usize) -> bool {
    value.iter().take(limbs).all(|limb| *limb == 0)
}

/// Adds two reduced values modulo `modulus`.
pub(crate) fn add_mod(
    left: &[u64; MAX_LIMBS],
    right: &[u64; MAX_LIMBS],
    modulus: &[u64; MAX_LIMBS],
    limbs: usize,
) -> [u64; MAX_LIMBS] {
    let mut result = [0_u64; MAX_LIMBS];
    let mut carry = 0_u128;
    for index in 0..limbs {
        let sum = u128::from(left[index])
            .wrapping_add(u128::from(right[index]))
            .wrapping_add(carry);
        result[index] = u64::try_from(sum & LIMB_MASK).unwrap_or(0);
        carry = sum >> 64;
    }
    if carry != 0 || !less_than(&result, modulus, limbs) {
        sub_mod_assign(&mut result, modulus, limbs);
    }
    result
}

/// Subtracts two reduced values modulo `modulus`.
pub(crate) fn sub_mod(
    left: &[u64; MAX_LIMBS],
    right: &[u64; MAX_LIMBS],
    modulus: &[u64; MAX_LIMBS],
    limbs: usize,
) -> [u64; MAX_LIMBS] {
    let mut result = [0_u64; MAX_LIMBS];
    let mut borrow = 0_u64;
    for index in 0..limbs {
        let (difference, first_borrow) = left[index].overflowing_sub(right[index]);
        let (difference, second_borrow) = difference.overflowing_sub(borrow);
        result[index] = difference;
        borrow = u64::from(first_borrow) | u64::from(second_borrow);
    }
    if borrow != 0 {
        let mut carry = 0_u128;
        for index in 0..limbs {
            let sum = u128::from(result[index])
                .wrapping_add(u128::from(modulus[index]))
                .wrapping_add(carry);
            result[index] = u64::try_from(sum & LIMB_MASK).unwrap_or(0);
            carry = sum >> 64;
        }
    }
    result
}

/// Subtracts `modulus` from a value known to be at most `2 * modulus`.
pub(crate) fn sub_mod_assign(
    value: &mut [u64; MAX_LIMBS],
    modulus: &[u64; MAX_LIMBS],
    limbs: usize,
) {
    let mut borrow = 0_u64;
    for index in 0..limbs {
        let (difference, first_borrow) = value[index].overflowing_sub(modulus[index]);
        let (difference, second_borrow) = difference.overflowing_sub(borrow);
        value[index] = difference;
        borrow = u64::from(first_borrow) | u64::from(second_borrow);
    }
}

/// Doubles a reduced value modulo `modulus`.
pub(crate) fn double_mod(value: &mut [u64; MAX_LIMBS], modulus: &[u64; MAX_LIMBS], limbs: usize) {
    let mut carry = 0_u64;
    for index in 0..limbs {
        let next = value[index] >> 63;
        value[index] = (value[index] << 1) | carry;
        carry = next;
    }
    if carry != 0 || !less_than(value, modulus, limbs) {
        sub_mod_assign(value, modulus, limbs);
    }
}

/// Converts a reduced value to Montgomery form by multiplying by `R`.
pub(crate) fn mul_by_r(
    value: &[u64; MAX_LIMBS],
    modulus: &[u64; MAX_LIMBS],
    limbs: usize,
) -> [u64; MAX_LIMBS] {
    let mut result = *value;
    for _ in 0..limbs {
        for _ in 0..64 {
            double_mod(&mut result, modulus, limbs);
        }
    }
    result
}

/// Montgomery multiplication: `left * right * R^-1 mod modulus`.
pub(crate) fn montgomery_mul(
    left: &[u64; MAX_LIMBS],
    right: &[u64; MAX_LIMBS],
    modulus: &[u64; MAX_LIMBS],
    inverse: u64,
    limbs: usize,
) -> [u64; MAX_LIMBS] {
    let mut product = [0_u64; PRODUCT_LIMBS];

    for (i, &left_limb) in left.iter().enumerate().take(limbs) {
        let mut carry = 0_u128;
        for (j, &right_limb) in right.iter().enumerate().take(limbs) {
            let index = i.saturating_add(j);
            let sum = u128::from(left_limb)
                .wrapping_mul(u128::from(right_limb))
                .wrapping_add(u128::from(product[index]))
                .wrapping_add(carry);
            product[index] = u64::try_from(sum & LIMB_MASK).unwrap_or(0);
            carry = sum >> 64;
        }
        let mut index = i.saturating_add(limbs);
        while carry != 0 && index < PRODUCT_LIMBS {
            let sum = u128::from(product[index]).wrapping_add(carry);
            product[index] = u64::try_from(sum & LIMB_MASK).unwrap_or(0);
            carry = sum >> 64;
            index = index.saturating_add(1);
        }
    }

    for i in 0..limbs {
        let factor = product[i].wrapping_mul(inverse);
        let mut carry = 0_u128;
        for (j, &modulus_word) in modulus.iter().enumerate().take(limbs) {
            let index = i.saturating_add(j);
            let sum = u128::from(factor)
                .wrapping_mul(u128::from(modulus_word))
                .wrapping_add(u128::from(product[index]))
                .wrapping_add(carry);
            product[index] = u64::try_from(sum & LIMB_MASK).unwrap_or(0);
            carry = sum >> 64;
        }
        let mut index = i.saturating_add(limbs);
        while carry != 0 && index < PRODUCT_LIMBS {
            let sum = u128::from(product[index]).wrapping_add(carry);
            product[index] = u64::try_from(sum & LIMB_MASK).unwrap_or(0);
            carry = sum >> 64;
            index = index.saturating_add(1);
        }
    }

    let mut result = [0_u64; MAX_LIMBS];
    for index in 0..limbs {
        if let Some(slot) = result.get_mut(index) {
            *slot = product[limbs.saturating_add(index)];
        }
    }
    let overflow = product.get(limbs.saturating_mul(2)).copied().unwrap_or(0);
    if overflow != 0 || !less_than(&result, modulus, limbs) {
        sub_mod_assign(&mut result, modulus, limbs);
    }
    result
}

/// Modular exponentiation with a big-endian exponent.
pub(crate) fn mod_pow_bytes(
    base: &[u64; MAX_LIMBS],
    modulus: &[u64; MAX_LIMBS],
    exponent: &[u8],
    inverse: u64,
    limbs: usize,
) -> [u64; MAX_LIMBS] {
    let mut one = [0_u64; MAX_LIMBS];
    if let Some(slot) = one.first_mut() {
        *slot = 1;
    }
    let base_montgomery = mul_by_r(base, modulus, limbs);
    let mut accumulator = mul_by_r(&one, modulus, limbs);

    for &byte in exponent {
        for bit in (0_u32..8).rev() {
            accumulator = montgomery_mul(&accumulator, &accumulator, modulus, inverse, limbs);
            if (byte >> bit) & 1 == 1 {
                accumulator =
                    montgomery_mul(&accumulator, &base_montgomery, modulus, inverse, limbs);
            }
        }
    }

    montgomery_mul(&accumulator, &one, modulus, inverse, limbs)
}

/// Constant-time modular exponentiation with a big-endian exponent.
///
/// The exponent length and bit positions are public; exponent bit values are
/// consumed through a branchless Montgomery ladder.
pub(crate) fn mod_pow_bytes_ct(
    base: &[u64; MAX_LIMBS],
    modulus: &[u64; MAX_LIMBS],
    exponent: &[u8],
    inverse: u64,
    limbs: usize,
) -> [u64; MAX_LIMBS] {
    let mut one = [0_u64; MAX_LIMBS];
    if let Some(slot) = one.first_mut() {
        *slot = 1;
    }
    let base_montgomery = mul_by_r(base, modulus, limbs);
    let mut r0 = mul_by_r(&one, modulus, limbs);
    let mut r1 = base_montgomery;
    for &byte in exponent {
        for bit in (0_u32..8).rev() {
            let value = u64::from((byte >> bit) & 1);
            conditional_swap(&mut r0, &mut r1, value);
            r1 = montgomery_mul(&r0, &r1, modulus, inverse, limbs);
            r0 = montgomery_mul(&r0, &r0, modulus, inverse, limbs);
            conditional_swap(&mut r0, &mut r1, value);
        }
    }
    montgomery_mul(&r0, &one, modulus, inverse, limbs)
}

fn conditional_swap(left: &mut [u64; MAX_LIMBS], right: &mut [u64; MAX_LIMBS], swap: u64) {
    let mask = 0_u64.wrapping_sub(swap & 1);
    for (a, b) in left.iter_mut().zip(right.iter_mut()) {
        let value = (*a ^ *b) & mask;
        *a ^= value;
        *b ^= value;
    }
}

#[cfg(test)]
mod tests {
    #![allow(
        clippy::arithmetic_side_effects,
        clippy::expect_used,
        clippy::float_arithmetic,
        clippy::panic,
        clippy::std_instead_of_alloc,
        clippy::unwrap_used
    )]

    use super::{
        MAX_LIMBS, add_mod, bytes_to_limbs, is_zero, less_than, limbs_to_bytes, mod_pow_bytes,
        montgomery_inverse, sub_mod,
    };
    use crate::error::Error;

    #[test]
    fn converts_between_bytes_and_limbs() {
        let bytes = [
            0x01, 0x02, 0x03, 0x04, 0x05, 0x06, 0x07, 0x08, 0x11, 0x12, 0x13, 0x14, 0x15, 0x16,
            0x17, 0x18,
        ];
        let mut limbs = [0_u64; MAX_LIMBS];
        let count = bytes_to_limbs(&bytes, &mut limbs).expect("limbs");
        assert_eq!(count, 2);
        assert_eq!(limbs[0], 0x1112_1314_1516_1718);
        assert_eq!(limbs[1], 0x0102_0304_0506_0708);

        let mut output = [0_u8; 16];
        limbs_to_bytes(&limbs, count, &mut output).expect("bytes");
        assert_eq!(output, bytes);
    }

    #[test]
    fn modular_add_sub_and_small_exponentiation() {
        let mut modulus = [0_u64; MAX_LIMBS];
        modulus[0] = 497;
        let mut left = [0_u64; MAX_LIMBS];
        left[0] = 400;
        let mut right = [0_u64; MAX_LIMBS];
        right[0] = 200;
        assert_eq!(add_mod(&left, &right, &modulus, 1)[0], 103);
        assert_eq!(sub_mod(&left, &right, &modulus, 1)[0], 200);
        assert_eq!(sub_mod(&right, &left, &modulus, 1)[0], 297);

        let mut base = [0_u64; MAX_LIMBS];
        base[0] = 4;
        let inverse = montgomery_inverse(497);
        let result = mod_pow_bytes(&base, &modulus, &[13], inverse, 1);
        assert_eq!(result[0], 445);
    }

    #[test]
    fn comparisons_and_zero_detection() {
        let mut left = [0_u64; MAX_LIMBS];
        let mut right = [0_u64; MAX_LIMBS];
        assert!(!less_than(&left, &right, 4));
        assert!(is_zero(&left, 4));

        right[0] = 1;
        assert!(less_than(&left, &right, 4));
        assert!(!is_zero(&right, 4));

        left[3] = 1;
        assert!(less_than(&right, &left, 4));

        let zero = [0_u64; MAX_LIMBS];
        assert!(!less_than(&left, &zero, 3));
    }

    #[test]
    fn rejects_empty_and_oversized_input() {
        let mut limbs = [0_u64; MAX_LIMBS];
        assert_eq!(bytes_to_limbs(&[], &mut limbs), Err(Error::UnsupportedKey));
        let mut tiny = [0_u8; 1];
        assert_eq!(limbs_to_bytes(&limbs, 1, &mut tiny), Err(Error::Invariant));
    }
}
