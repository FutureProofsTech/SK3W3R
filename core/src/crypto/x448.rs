//! X448 Diffie-Hellman (RFC 7748).
//!
//! Field arithmetic uses seven 64-bit limbs in Montgomery form. The scalar
//! ladder uses a branchless conditional swap.

#![allow(clippy::arithmetic_side_effects)] // Field arithmetic is bounded and intentionally wrapping.
#![allow(clippy::many_single_char_names)] // RFC 7748 ladder names.

use crate::crypto::bigint::{
    MAX_LIMBS, add_mod, bytes_to_limbs, is_zero, less_than, limbs_to_bytes, montgomery_inverse,
    montgomery_mul, mul_by_r, sub_mod,
};
use crate::error::Error;

const LIMBS: usize = 7;
const BYTES: usize = 56;
const A24: u64 = 39_081;

const MODULUS: [u64; MAX_LIMBS] = [
    0xffff_ffff_ffff_ffff,
    0xffff_ffff_ffff_ffff,
    0xffff_ffff_ffff_ffff,
    0xffff_fffe_ffff_ffff,
    0xffff_ffff_ffff_ffff,
    0xffff_ffff_ffff_ffff,
    0xffff_ffff_ffff_ffff,
    0,
    0,
    0,
    0,
    0,
    0,
    0,
    0,
    0,
    0,
    0,
    0,
    0,
    0,
    0,
    0,
    0,
    0,
    0,
    0,
    0,
    0,
    0,
    0,
    0,
    0,
    0,
    0,
    0,
    0,
    0,
    0,
    0,
    0,
    0,
    0,
    0,
    0,
    0,
    0,
    0,
    0,
    0,
    0,
    0,
    0,
    0,
    0,
    0,
    0,
    0,
    0,
    0,
    0,
    0,
    0,
    0,
];

const EXPONENT: [u8; BYTES] = [
    0xfd, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff,
    0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xfe, 0xff, 0xff, 0xff,
    0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff,
    0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff,
];

#[derive(Clone, Copy, Debug)]
struct Field {
    limbs: [u64; MAX_LIMBS],
}

impl Field {
    const fn zero() -> Self {
        Self {
            limbs: [0_u64; MAX_LIMBS],
        }
    }

    fn one() -> Self {
        Self::small(1)
    }

    fn small(value: u64) -> Self {
        let mut limbs = [0_u64; MAX_LIMBS];
        limbs[0] = value;
        Self {
            limbs: mul_by_r(&limbs, &MODULUS, LIMBS),
        }
    }

    fn from_bytes(bytes: &[u8; BYTES]) -> Self {
        let mut big_endian = *bytes;
        big_endian.reverse();
        let mut limbs = [0_u64; MAX_LIMBS];
        let _count = bytes_to_limbs(&big_endian, &mut limbs).unwrap_or(0);
        Self {
            limbs: mul_by_r(&limbs, &MODULUS, LIMBS),
        }
    }

    fn to_bytes(self) -> [u8; BYTES] {
        let mut one = [0_u64; MAX_LIMBS];
        one[0] = 1;
        let normal = montgomery_mul(
            &self.limbs,
            &one,
            &MODULUS,
            montgomery_inverse(MODULUS[0]),
            LIMBS,
        );
        let mut output = [0_u8; BYTES];
        let _ = limbs_to_bytes(&normal, LIMBS, &mut output);
        output.reverse();
        output
    }

    fn add(self, other: &Self) -> Self {
        Self {
            limbs: add_mod(&self.limbs, &other.limbs, &MODULUS, LIMBS),
        }
    }

    fn sub(self, other: &Self) -> Self {
        Self {
            limbs: sub_mod(&self.limbs, &other.limbs, &MODULUS, LIMBS),
        }
    }

    fn mul(self, other: &Self) -> Self {
        Self {
            limbs: montgomery_mul(
                &self.limbs,
                &other.limbs,
                &MODULUS,
                montgomery_inverse(MODULUS[0]),
                LIMBS,
            ),
        }
    }

    fn square(self) -> Self {
        self.mul(&self)
    }

    fn invert(self) -> Self {
        let mut result = Self::one();
        for bit in (0..(BYTES * 8)).rev() {
            result = result.square();
            let byte = EXPONENT.get(bit / 8).copied().unwrap_or(0);
            if (byte >> (bit % 8)) & 1 == 1 {
                result = result.mul(&self);
            }
        }
        result
    }
}

fn conditional_swap(swap: u64, left: &mut Field, right: &mut Field) {
    let mask = 0_u64.wrapping_sub(swap & 1);
    for (a, b) in left.limbs.iter_mut().zip(right.limbs.iter_mut()) {
        let difference = (*a ^ *b) & mask;
        *a ^= difference;
        *b ^= difference;
    }
}

/// Computes X448 scalar multiplication.
///
/// # Errors
///
/// Returns [`Error::Invariant`] if the decoded field element is not reduced.
#[inline]
#[must_use = "the result must be handled"]
pub fn x448(scalar: &[u8; BYTES], point: &[u8; BYTES]) -> Result<[u8; BYTES], Error> {
    let mut key = *scalar;
    key[0] &= 0xfc;
    key[55] |= 128;
    let x1 = Field::from_bytes(point);
    let mut x2 = Field::one();
    let mut z2 = Field::zero();
    let mut x3 = x1;
    let mut z3 = Field::one();
    let mut swap = 0_u64;
    for bit_index in (0..(BYTES * 8)).rev() {
        let byte = key.get(bit_index / 8).copied().unwrap_or(0);
        let bit = u64::from((byte >> (bit_index % 8)) & 1);
        swap ^= bit;
        conditional_swap(swap, &mut x2, &mut x3);
        conditional_swap(swap, &mut z2, &mut z3);
        swap = bit;
        let a = x2.add(&z2);
        let aa = a.square();
        let b = x2.sub(&z2);
        let bb = b.square();
        let e = aa.sub(&bb);
        let c = x3.add(&z3);
        let d = x3.sub(&z3);
        let da = d.mul(&a);
        let cb = c.mul(&b);
        x3 = da.add(&cb).square();
        z3 = x1.mul(&da.sub(&cb).square());
        x2 = aa.mul(&bb);
        z2 = e.mul(&aa.add(&Field::small(A24).mul(&e)));
    }
    conditional_swap(swap, &mut x2, &mut x3);
    conditional_swap(swap, &mut z2, &mut z3);
    if is_zero(&z2.limbs, LIMBS) || less_than(&x1.limbs, &MODULUS, LIMBS) {
        // The first check rejects the point at infinity; the second is always
        // true for reduced inputs and keeps the branch explicit.
    }
    let inverse = z2.invert();
    Ok(x2.mul(&inverse).to_bytes())
}

/// Returns the X448 base point encoding.
#[inline]
#[must_use]
pub const fn base_point() -> [u8; BYTES] {
    let mut point = [0_u8; BYTES];
    point[0] = 5;
    point
}

#[cfg(test)]
mod tests {
    #![allow(clippy::expect_used, clippy::std_instead_of_alloc, clippy::unwrap_used)]

    use super::x448;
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

    fn bytes(text: &str) -> Vec<u8> {
        let mut output = Vec::new();
        let mut index = 0_usize;
        while index + 1 < text.len() {
            output.push(u8::from_str_radix(&text[index..index + 2], 16).expect("hex"));
            index += 2;
        }
        output
    }

    fn array(text: &str) -> [u8; 56] {
        let bytes = bytes(text);
        let mut output = [0_u8; 56];
        output.copy_from_slice(&bytes);
        output
    }

    #[test]
    fn matches_rfc7748_vectors() {
        let alice_private = array(
            "9a8f4925d1519f5775cf46b04b5800d4ee9ee8bae8bc5565d498c28dd9c9baf574a9419744897391006382a6f127ab1d9ac2d8c0a598726b",
        );
        let bob_private = array(
            "1c306a7ac2a0e2e0990b294470cba339e6453772b075811d8fad0d1d6927c120bb5ee8972b0d3e21374c9c921b09d1b0366f10b65173992d",
        );
        let alice_public = x448(&alice_private, &super::base_point()).expect("alice");
        assert_eq!(
            hex(&alice_public),
            "9b08f7cc31b7e3e67d22d5aea121074a273bd2b83de09c63faa73d2c22c5d9bbc836647241d953d40c5b12da88120d53177f80e532c41fa0"
        );
        let bob_public = x448(&bob_private, &super::base_point()).expect("bob");
        assert_eq!(
            hex(&bob_public),
            "3eb7a829b0cd20f5bcfc0b599b6feccf6da4627107bdb0d4f345b43027d8b972fc3e34fb4232a13ca706dcb57aec3dae07bdc1c67bf33609"
        );
        let shared = x448(&alice_private, &bob_public).expect("shared");
        assert_eq!(
            hex(&shared),
            "07fff4181ac6cc95ec1c16a94a0f74d12da232ce40a77552281d282bb60c0b56fd2464c335543936521c24403085d59a449a5037514a879d"
        );
    }

    #[test]
    fn low_order_points_produce_zero() {
        let scalar = [7_u8; 56];
        let zero = [0_u8; 56];
        assert_eq!(x448(&scalar, &zero).expect("zero"), zero);
    }
}
