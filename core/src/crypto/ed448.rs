//! Ed448 signature verification (RFC 8032, pure Ed448).
//!
//! Verification uses the Edwards448 curve over `2^448 - 2^224 - 1`, SHAKE256
//! challenge derivation, and extended Edwards coordinates.

#![allow(clippy::arithmetic_side_effects)] // Field arithmetic is bounded and intentionally wrapping.
#![allow(clippy::many_single_char_names)] // Edwards coordinate names follow RFC 8032.

use crate::crypto::bigint::{
    MAX_LIMBS, add_mod, bytes_to_limbs, double_mod, is_zero, less_than, limbs_to_bytes,
    montgomery_inverse, montgomery_mul, mul_by_r, sub_mod,
};
use crate::crypto::shake::Shake256;

const FIELD_BYTES: usize = 56;
const POINT_BYTES: usize = 57;
const SIGNATURE_BYTES: usize = 114;
const LIMBS: usize = 7;
const SCALAR_BITS: usize = 446;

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

const D_BYTES: [u8; FIELD_BYTES] = [
    0x56, 0x67, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff,
    0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xfe, 0xff, 0xff, 0xff,
    0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff,
    0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff,
];

const P_MINUS_2: [u8; FIELD_BYTES] = [
    0xfd, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff,
    0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xfe, 0xff, 0xff, 0xff,
    0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff,
    0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff,
];

const SQRT_EXPONENT: [u8; FIELD_BYTES] = [
    0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00,
    0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0xc0, 0xff, 0xff, 0xff, 0xff,
    0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff,
    0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0x3f,
];

const BASE_X: [u8; FIELD_BYTES] = [
    0x5e, 0xc0, 0x0c, 0xc7, 0x2b, 0xa8, 0x26, 0x26, 0x8e, 0x93, 0x00, 0x8b, 0xe1, 0x80, 0x3b, 0x43,
    0x11, 0x65, 0xb6, 0x2a, 0xf7, 0x1a, 0xae, 0x12, 0x64, 0xa4, 0xd3, 0xa3, 0x24, 0xe3, 0x6d, 0xea,
    0x67, 0x17, 0x0f, 0x47, 0x70, 0x65, 0x14, 0x9e, 0xda, 0x36, 0xbf, 0x22, 0xa6, 0x15, 0x1d, 0x22,
    0xed, 0x0d, 0xed, 0x6b, 0xc6, 0x70, 0x19, 0x4f,
];

const BASE_Y: [u8; FIELD_BYTES] = [
    0x14, 0xfa, 0x30, 0xf2, 0x5b, 0x79, 0x08, 0x98, 0xad, 0xc8, 0xd7, 0x4e, 0x2c, 0x13, 0xbd, 0xfd,
    0xc4, 0x39, 0x7c, 0xe6, 0x1c, 0xff, 0xd3, 0x3a, 0xd7, 0xc2, 0xa0, 0x05, 0x1e, 0x9c, 0x78, 0x87,
    0x40, 0x98, 0xa3, 0x6c, 0x73, 0x73, 0xea, 0x4b, 0x62, 0xc7, 0xc9, 0x56, 0x37, 0x20, 0x76, 0x88,
    0x24, 0xbc, 0xb6, 0x6e, 0x71, 0x46, 0x3f, 0x69,
];

const L_BYTES: [u8; FIELD_BYTES] = [
    0xf3, 0x44, 0x58, 0xab, 0x92, 0xc2, 0x78, 0x23, 0x55, 0x8f, 0xc5, 0x8d, 0x72, 0xc2, 0x6c, 0x21,
    0x90, 0x36, 0xd6, 0xae, 0x49, 0xdb, 0x4e, 0xc4, 0xe9, 0x23, 0xca, 0x7c, 0xff, 0xff, 0xff, 0xff,
    0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff,
    0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0x3f,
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

    fn from_bytes(bytes: &[u8; FIELD_BYTES]) -> Self {
        let mut big_endian = *bytes;
        big_endian.reverse();
        let mut limbs = [0_u64; MAX_LIMBS];
        let _count = bytes_to_limbs(&big_endian, &mut limbs).unwrap_or(0);
        Self {
            limbs: mul_by_r(&limbs, &MODULUS, LIMBS),
        }
    }

    fn to_bytes(self) -> [u8; FIELD_BYTES] {
        let mut one = [0_u64; MAX_LIMBS];
        one[0] = 1;
        let normal = montgomery_mul(
            &self.limbs,
            &one,
            &MODULUS,
            montgomery_inverse(MODULUS[0]),
            LIMBS,
        );
        let mut output = [0_u8; FIELD_BYTES];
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

    fn neg(self) -> Self {
        Self::zero().sub(&self)
    }

    fn pow(self, exponent: &[u8; FIELD_BYTES]) -> Self {
        let mut result = Self::one();
        for bit in (0..(FIELD_BYTES * 8)).rev() {
            result = result.square();
            let byte = exponent.get(bit / 8).copied().unwrap_or(0);
            if (byte >> (bit % 8)) & 1 == 1 {
                result = result.mul(&self);
            }
        }
        result
    }

    fn invert(self) -> Self {
        self.pow(&P_MINUS_2)
    }

    fn sqrt(self) -> Option<Self> {
        let root = self.pow(&SQRT_EXPONENT);
        if root.square().to_bytes() == self.to_bytes() {
            Some(root)
        } else {
            None
        }
    }

    fn is_zero(self) -> bool {
        is_zero(&self.limbs, LIMBS)
    }
}

#[derive(Clone, Copy, Debug)]
struct Point {
    x: Field,
    y: Field,
    z: Field,
}

impl Point {
    fn identity() -> Self {
        Self {
            x: Field::zero(),
            y: Field::one(),
            z: Field::one(),
        }
    }

    fn base() -> Self {
        Self {
            x: Field::from_bytes(&BASE_X),
            y: Field::from_bytes(&BASE_Y),
            z: Field::one(),
        }
    }

    fn add(self, other: &Self, d: &Field) -> Self {
        let a = self.z.mul(&other.z);
        let b = a.square();
        let c = self.x.mul(&other.x);
        let dd = self.y.mul(&other.y);
        let e = d.mul(&c).mul(&dd);
        let f = b.sub(&e);
        let g = b.add(&e);
        let h = self.x.add(&self.y).mul(&other.x.add(&other.y));
        Self {
            x: a.mul(&f).mul(&h.sub(&c).sub(&dd)),
            y: a.mul(&g).mul(&dd.sub(&c)),
            z: f.mul(&g),
        }
    }

    fn double(self) -> Self {
        let b = self.x.add(&self.y).square();
        let c = self.x.square();
        let d = self.y.square();
        let e = c.add(&d);
        let h = self.z.square();
        let j = e.sub(&h.add(&h));
        Self {
            x: b.sub(&e).mul(&j),
            y: e.mul(&c.sub(&d)),
            z: e.mul(&j),
        }
    }

    fn mul(self, scalar: &[u64; MAX_LIMBS], d: &Field) -> Self {
        let mut result = Self::identity();
        for bit in (0..SCALAR_BITS).rev() {
            result = result.double();
            let limb = scalar.get(bit / 64).copied().unwrap_or(0);
            if (limb >> (bit % 64)) & 1 == 1 {
                result = result.add(&self, d);
            }
        }
        result
    }

    fn encode(self) -> [u8; POINT_BYTES] {
        let z_inverse = self.z.invert();
        let x = self.x.mul(&z_inverse);
        let y = self.y.mul(&z_inverse);
        let mut output = [0_u8; POINT_BYTES];
        let y_bytes = y.to_bytes();
        output[..FIELD_BYTES].copy_from_slice(&y_bytes);
        if x.to_bytes()[0] & 1 == 1 {
            output[56] |= 0x80;
        }
        output
    }

    fn decode(bytes: &[u8; POINT_BYTES]) -> Option<Self> {
        let sign = bytes[56] & 0x80 != 0;
        let mut y_bytes = [0_u8; FIELD_BYTES];
        y_bytes.copy_from_slice(&bytes[..FIELD_BYTES]);
        let y = Field::from_bytes(&y_bytes);
        let y_squared = y.square();
        let numerator = y_squared.sub(&Field::one());
        let denominator = Field::from_bytes(&D_BYTES)
            .mul(&y_squared)
            .sub(&Field::one());
        let x_squared = numerator.mul(&denominator.invert());
        let mut x = x_squared.sqrt()?;
        if (x.to_bytes()[0] & 1 == 1) != sign {
            x = x.neg();
        }
        if x.is_zero() && sign {
            return None;
        }
        Some(Self {
            x,
            y,
            z: Field::one(),
        })
    }
}

/// Signs a message with a 57-byte Ed448 secret key.
///
/// # Errors
///
/// Returns [`crate::error::Error::UnsupportedKey`] for a wrong secret-key
/// length.
#[inline]
#[must_use = "the result must be handled"]
pub fn sign_ed448(
    secret: &[u8; 57],
    message: &[u8],
) -> Result<[u8; SIGNATURE_BYTES], crate::error::Error> {
    let mut hasher = Shake256::new();
    hasher.update(secret);
    let mut digest = [0_u8; 114];
    hasher.squeeze(&mut digest);
    let mut scalar_bytes = [0_u8; 57];
    scalar_bytes.copy_from_slice(digest.get(..57).ok_or(crate::error::Error::Invariant)?);
    scalar_bytes[0] &= 0xfc;
    scalar_bytes[55] |= 0x80;
    scalar_bytes[56] = 0;
    let secret_scalar = reduce_scalar(&scalar_bytes);
    let d = Field::from_bytes(&D_BYTES);
    let base = Point::base();
    let public = base.mul(&secret_scalar, &d).encode();
    let mut nonce_hasher = Shake256::new();
    nonce_hasher.update(b"SigEd448");
    nonce_hasher.update(&[0, 0]);
    nonce_hasher.update(digest.get(57..).ok_or(crate::error::Error::Invariant)?);
    nonce_hasher.update(message);
    let mut nonce_digest = [0_u8; 114];
    nonce_hasher.squeeze(&mut nonce_digest);
    let nonce = reduce_scalar(&nonce_digest);
    let r_point = base.mul(&nonce, &d).encode();
    let mut challenge_hasher = Shake256::new();
    challenge_hasher.update(b"SigEd448");
    challenge_hasher.update(&[0, 0]);
    challenge_hasher.update(&r_point);
    challenge_hasher.update(&public);
    challenge_hasher.update(message);
    let mut challenge_digest = [0_u8; 114];
    challenge_hasher.squeeze(&mut challenge_digest);
    let challenge = reduce_scalar(&challenge_digest);
    let s = scalar_add(&nonce, &scalar_mul(&challenge, &secret_scalar));
    let mut signature = [0_u8; SIGNATURE_BYTES];
    signature[..POINT_BYTES].copy_from_slice(&r_point);
    signature[POINT_BYTES..].copy_from_slice(&scalar_to_le(&s));
    Ok(signature)
}

fn scalar_mul(left: &[u64; MAX_LIMBS], right: &[u64; MAX_LIMBS]) -> [u64; MAX_LIMBS] {
    let modulus = scalar_modulus();
    let inverse = montgomery_inverse(modulus[0]);
    let converted = mul_by_r(left, &modulus, LIMBS);
    montgomery_mul(&converted, right, &modulus, inverse, LIMBS)
}

fn scalar_add(left: &[u64; MAX_LIMBS], right: &[u64; MAX_LIMBS]) -> [u64; MAX_LIMBS] {
    add_mod(left, right, &scalar_modulus(), LIMBS)
}

fn scalar_to_le(scalar: &[u64; MAX_LIMBS]) -> [u8; POINT_BYTES] {
    let mut output = [0_u8; POINT_BYTES];
    for (index, limb) in scalar.iter().take(LIMBS).enumerate() {
        let start = index.saturating_mul(8);
        if let Some(slot) = output.get_mut(start..start.saturating_add(8)) {
            slot.copy_from_slice(&limb.to_le_bytes());
        }
    }
    output
}

/// Verifies a pure Ed448 signature.
///
/// `public_key` is the 57-byte encoded point, `signature` is the 114-byte
/// `R || S` encoding, and `context` is the RFC 8032 context string.
#[inline]
#[must_use]
pub fn verify_ed448(
    public_key: &[u8; POINT_BYTES],
    message: &[u8],
    signature: &[u8; SIGNATURE_BYTES],
    context: &[u8],
) -> bool {
    if context.len() > 255 {
        return false;
    }
    let Some(public_point) = Point::decode(public_key) else {
        return false;
    };
    let mut r_bytes = [0_u8; POINT_BYTES];
    r_bytes.copy_from_slice(&signature[..POINT_BYTES]);
    let Some(r_point) = Point::decode(&r_bytes) else {
        return false;
    };
    let Some(s) = parse_scalar(&signature[POINT_BYTES..]) else {
        return false;
    };
    let d = Field::from_bytes(&D_BYTES);
    let mut hasher = Shake256::new();
    hasher.update(b"SigEd448");
    hasher.update(&[0, u8::try_from(context.len()).unwrap_or(0)]);
    hasher.update(context);
    hasher.update(&r_bytes);
    hasher.update(public_key);
    hasher.update(message);
    let mut digest = [0_u8; 114];
    hasher.squeeze(&mut digest);
    let k = reduce_scalar(&digest);
    let left = Point::base().mul(&s, &d);
    let right = r_point.add(&public_point.mul(&k, &d), &d);
    left.encode() == right.encode()
}

fn parse_scalar(bytes: &[u8]) -> Option<[u64; MAX_LIMBS]> {
    if bytes.len() != POINT_BYTES {
        return None;
    }
    let mut scalar = [0_u64; MAX_LIMBS];
    for (index, limb) in scalar.iter_mut().take(LIMBS).enumerate() {
        let start = index.saturating_mul(8);
        let end = start.saturating_add(8);
        let chunk = bytes.get(start..end)?;
        let mut buffer = [0_u8; 8];
        buffer.copy_from_slice(chunk);
        *limb = u64::from_le_bytes(buffer);
    }
    if bytes.get(56).copied() != Some(0) {
        return None;
    }
    let modulus = scalar_modulus();
    if less_than(&scalar, &modulus, LIMBS) {
        Some(scalar)
    } else {
        None
    }
}

fn reduce_scalar(bytes: &[u8]) -> [u64; MAX_LIMBS] {
    let modulus = scalar_modulus();
    let mut value = [0_u64; MAX_LIMBS];
    for bit in (0..(bytes.len() * 8)).rev() {
        double_mod(&mut value, &modulus, LIMBS);
        let byte = bytes.get(bit / 8).copied().unwrap_or(0);
        if (byte >> (bit % 8)) & 1 == 1 {
            let mut one = [0_u64; MAX_LIMBS];
            one[0] = 1;
            value = add_mod(&value, &one, &modulus, LIMBS);
        }
    }
    value
}

fn scalar_modulus() -> [u64; MAX_LIMBS] {
    let mut modulus = [0_u64; MAX_LIMBS];
    for (index, limb) in modulus.iter_mut().take(LIMBS).enumerate() {
        let start = index.saturating_mul(8);
        let end = start.saturating_add(8);
        let mut buffer = [0_u8; 8];
        if let Some(chunk) = L_BYTES.get(start..end) {
            buffer.copy_from_slice(chunk);
        }
        *limb = u64::from_le_bytes(buffer);
    }
    modulus
}

#[cfg(test)]
mod tests {
    #![allow(clippy::expect_used, clippy::std_instead_of_alloc, clippy::unwrap_used)]

    use super::verify_ed448;
    use std::vec::Vec;

    fn bytes(text: &str) -> Vec<u8> {
        let mut output = Vec::new();
        let mut index = 0_usize;
        while index + 1 < text.len() {
            output.push(u8::from_str_radix(&text[index..index + 2], 16).expect("hex"));
            index += 2;
        }
        output
    }

    #[test]
    fn scalar_multiplication_smoke() {
        let mut two = [0_u64; crate::crypto::bigint::MAX_LIMBS];
        two[0] = 2;
        let mut three = [0_u64; crate::crypto::bigint::MAX_LIMBS];
        three[0] = 3;
        let product = super::scalar_mul(&two, &three);
        assert_eq!(product[0], 6);
        let modulus = super::scalar_modulus();
        let mut minus_one = modulus;
        minus_one[0] = minus_one[0].wrapping_sub(1);
        let square = super::scalar_mul(&minus_one, &minus_one);
        assert_eq!(square[0], 1);
        assert!(square.iter().skip(1).all(|limb| *limb == 0));
    }

    #[test]
    fn signs_deterministically() {
        let mut secret = [0_u8; 57];
        for (index, value) in secret.iter_mut().enumerate() {
            *value = u8::try_from(index).unwrap_or(0).saturating_add(1);
        }
        let signature = super::sign_ed448(&secret, b"sk3w3r ed448 interop").expect("sign");
        assert_eq!(
            signature.to_vec(),
            bytes(
                "2c77edcb7f3b518b122560533ae06df033ca50b67c2f1daaa71e425025e99b3574755c70196bc54d0e0894102059c41c8ccf2032e0f699818030c4b678dc753a1e512b9ae6f4fdf845539230c0c33ab23869cda163df4d672bc8076bb3824b8d0fef43ade630439829377201b186b25c1d00"
            )
        );
    }

    #[test]
    fn verifies_interop_signature_and_rejects_tampering() {
        let public = bytes(
            "da918ba3e57fdca0326f46c7ec843ba8fcb0d57fa15f2588a57bae9df558210351e7e15581b24459c0a7cde1e835582d717c0699ea72e8c900",
        );
        let signature = bytes(
            "2c77edcb7f3b518b122560533ae06df033ca50b67c2f1daaa71e425025e99b3574755c70196bc54d0e0894102059c41c8ccf2032e0f699818030c4b678dc753a1e512b9ae6f4fdf845539230c0c33ab23869cda163df4d672bc8076bb3824b8d0fef43ade630439829377201b186b25c1d00",
        );
        let mut key = [0_u8; 57];
        key.copy_from_slice(&public);
        let mut sig = [0_u8; 114];
        sig.copy_from_slice(&signature);
        assert!(super::Point::decode(&key).is_some(), "public decode");
        assert!(verify_ed448(&key, b"sk3w3r ed448 interop", &sig, b""));
        assert!(!verify_ed448(&key, b"tampered", &sig, b""));
        sig[0] ^= 1;
        assert!(!verify_ed448(&key, b"sk3w3r ed448 interop", &sig, b""));
    }
}
