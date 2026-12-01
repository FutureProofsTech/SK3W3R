//! Ed25519 signature verification (RFC 8032).
//!
//! Verification uses extended twisted Edwards coordinates and Montgomery field
//! arithmetic. All inputs are public, so point operations need not be
//! constant-time.

#![allow(clippy::arithmetic_side_effects)] // Bounded finite-field arithmetic.
#![allow(clippy::indexing_slicing)] // Limb indices are bounded by the field size.
#![allow(clippy::large_types_passed_by_value)] // Fixed-size Copy field elements are clearer by value.
#![allow(clippy::many_single_char_names)] // Edwards formula names follow standard notation.

use crate::crypto::bigint::{self, MAX_LIMBS};
use crate::crypto::sha512::Sha512;
use crate::error::Error;

const LIMBS: usize = 4;
const COORDINATE_BYTES: usize = 32;

const P: [u8; 32] = [
    0x7f, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff,
    0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xed,
];
const D: [u8; 32] = [
    0x52, 0x03, 0x6c, 0xee, 0x2b, 0x6f, 0xfe, 0x73, 0x8c, 0xc7, 0x40, 0x79, 0x77, 0x79, 0xe8, 0x98,
    0x00, 0x70, 0x0a, 0x4d, 0x41, 0x41, 0xd8, 0xab, 0x75, 0xeb, 0x4d, 0xca, 0x13, 0x59, 0x78, 0xa3,
];
const SQRT_M1: [u8; 32] = [
    0x2b, 0x83, 0x24, 0x80, 0x4f, 0xc1, 0xdf, 0x0b, 0x2b, 0x4d, 0x00, 0x99, 0x3d, 0xfb, 0xd7, 0xa7,
    0x2f, 0x43, 0x18, 0x06, 0xad, 0x2f, 0xe4, 0x78, 0xc4, 0xee, 0x1b, 0x27, 0x4a, 0x0e, 0xa0, 0xb0,
];
const L: [u8; 32] = [
    0x10, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00,
    0x14, 0xde, 0xf9, 0xde, 0xa2, 0xf7, 0x9c, 0xd6, 0x58, 0x12, 0x63, 0x1a, 0x5c, 0xf5, 0xd3, 0xed,
];
const SQRT_EXPONENT: [u8; 32] = [
    0x0f, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff,
    0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xfd,
];
const INVERSE_EXPONENT: [u8; 32] = [
    0x7f, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff,
    0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xeb,
];
const BASE_ENCODING: [u8; 32] = [
    0x58, 0x66, 0x66, 0x66, 0x66, 0x66, 0x66, 0x66, 0x66, 0x66, 0x66, 0x66, 0x66, 0x66, 0x66, 0x66,
    0x66, 0x66, 0x66, 0x66, 0x66, 0x66, 0x66, 0x66, 0x66, 0x66, 0x66, 0x66, 0x66, 0x66, 0x66, 0x66,
];

type Limbs = [u64; MAX_LIMBS];

#[derive(Debug, Clone, Copy)]
struct Field(Limbs);

impl Field {
    const fn zero() -> Self {
        Self([0_u64; MAX_LIMBS])
    }

    fn one() -> Self {
        let mut limbs = [0_u64; MAX_LIMBS];
        if let Some(slot) = limbs.first_mut() {
            *slot = 1;
        }
        Self::from_plain(&limbs)
    }

    fn from_plain(limbs: &Limbs) -> Self {
        Self(bigint::mul_by_r(limbs, &modulus(), LIMBS))
    }

    fn from_bytes(bytes: &[u8]) -> Option<Self> {
        let mut limbs = [0_u64; MAX_LIMBS];
        bigint::bytes_to_limbs(bytes, &mut limbs).ok()?;
        if !bigint::less_than(&limbs, &modulus(), LIMBS) {
            return None;
        }
        Some(Self::from_plain(&limbs))
    }

    fn from_le_bytes(bytes: &[u8; COORDINATE_BYTES]) -> Option<Self> {
        let mut big_endian = [0_u8; COORDINATE_BYTES];
        for (destination, source) in big_endian.iter_mut().zip(bytes.iter().rev()) {
            *destination = *source;
        }
        Self::from_bytes(&big_endian)
    }

    fn add(self, other: Self) -> Self {
        Self(bigint::add_mod(&self.0, &other.0, &modulus(), LIMBS))
    }

    fn sub(self, other: Self) -> Self {
        Self(bigint::sub_mod(&self.0, &other.0, &modulus(), LIMBS))
    }

    fn mul(self, other: Self) -> Self {
        Self(field_mul(&self.0, &other.0))
    }

    fn square(self) -> Self {
        self.mul(self)
    }

    fn double(self) -> Self {
        self.add(self)
    }

    fn neg(self) -> Self {
        Self::zero().sub(self)
    }

    fn is_zero(self) -> bool {
        bigint::is_zero(&self.0, LIMBS)
    }

    fn equals(self, other: Self) -> bool {
        self.0
            .iter()
            .zip(other.0.iter())
            .take(LIMBS)
            .all(|(left, right)| left == right)
    }

    fn to_plain(self) -> Limbs {
        let one = one_limbs();
        bigint::montgomery_mul(
            &self.0,
            &one,
            &modulus(),
            bigint::montgomery_inverse(modulus()[0]),
            LIMBS,
        )
    }

    fn is_odd(self) -> bool {
        self.to_plain()[0] & 1 == 1
    }

    fn pow(self, exponent: &[u8]) -> Self {
        let plain = self.to_plain();
        let modulus = modulus();
        let result = bigint::mod_pow_bytes(
            &plain,
            &modulus,
            exponent,
            bigint::montgomery_inverse(modulus[0]),
            LIMBS,
        );
        Self::from_plain(&result)
    }
}

#[derive(Debug, Clone, Copy)]
struct Point {
    x: Field,
    y: Field,
    z: Field,
    t: Field,
}

impl Point {
    fn identity() -> Self {
        Self {
            x: Field::zero(),
            y: Field::one(),
            z: Field::one(),
            t: Field::zero(),
        }
    }

    fn add(self, other: Self) -> Self {
        let a = self.y.sub(self.x).mul(other.y.sub(other.x));
        let b = self.y.add(self.x).mul(other.y.add(other.x));
        let c = self.t.mul(two_d()).mul(other.t);
        let d = self.z.double().mul(other.z);
        let e = b.sub(a);
        let f = d.sub(c);
        let g = d.add(c);
        let h = b.add(a);
        Self {
            x: e.mul(f),
            y: g.mul(h),
            z: f.mul(g),
            t: e.mul(h),
        }
    }

    fn double(self) -> Self {
        let a = self.x.square();
        let b = self.y.square();
        let c = self.z.square().double();
        let d = a.neg();
        let e = self.x.add(self.y).square().sub(a).sub(b);
        let g = d.add(b);
        let f = g.sub(c);
        let h = d.sub(b);
        Self {
            x: e.mul(f),
            y: g.mul(h),
            z: f.mul(g),
            t: e.mul(h),
        }
    }

    fn equals(self, other: Self) -> bool {
        self.x.mul(other.z).equals(other.x.mul(self.z))
            && self.y.mul(other.z).equals(other.y.mul(self.z))
    }
}

/// Derives the 32-byte Ed25519 public key from a 32-byte secret key.
///
/// # Errors
///
/// Returns [`Error::Invariant`] if the base point cannot be decoded.
#[inline]
#[must_use = "the result must be handled"]
pub fn public_key_ed25519(secret: &[u8; 32]) -> Result<[u8; 32], Error> {
    let mut hasher = Sha512::new();
    hasher.update(secret);
    let digest = hasher.finalize();
    let mut scalar_bytes = [0_u8; 32];
    scalar_bytes.copy_from_slice(digest.get(..32).ok_or(Error::Invariant)?);
    scalar_bytes[0] &= 0xf8;
    scalar_bytes[31] &= 0x7f;
    scalar_bytes[31] |= 0x40;
    let secret_scalar = scalar_from_wide_le(&scalar_bytes);
    let Some(base) = decompress(&BASE_ENCODING) else {
        return Err(Error::Invariant);
    };
    Ok(compress(mul_scalar_ct(&base, &secret_scalar)))
}

/// Signs a message with a 32-byte Ed25519 secret key.
///
/// # Errors
///
/// Returns [`Error::UnsupportedKey`] for a wrong secret-key length or
/// [`Error::Invariant`] if the base point cannot be decoded.
#[inline]
#[must_use = "the result must be handled"]
pub fn sign_ed25519(secret: &[u8; 32], message: &[u8]) -> Result<[u8; 64], Error> {
    let mut hasher = Sha512::new();
    hasher.update(secret);
    let digest = hasher.finalize();
    let mut scalar_bytes = [0_u8; 32];
    scalar_bytes.copy_from_slice(digest.get(..32).ok_or(Error::Invariant)?);
    scalar_bytes[0] &= 0xf8;
    scalar_bytes[31] &= 0x7f;
    scalar_bytes[31] |= 0x40;
    let secret_scalar = scalar_from_wide_le(&scalar_bytes);
    let Some(base) = decompress(&BASE_ENCODING) else {
        return Err(Error::Invariant);
    };
    let public = compress(mul_scalar_ct(&base, &secret_scalar));
    let mut nonce_hasher = Sha512::new();
    nonce_hasher.update(digest.get(32..).ok_or(Error::Invariant)?);
    nonce_hasher.update(message);
    let nonce_hash = nonce_hasher.finalize();
    let nonce = scalar_from_wide_le(&nonce_hash);
    let r_point = compress(mul_scalar_ct(&base, &nonce));
    let mut challenge_hasher = Sha512::new();
    challenge_hasher.update(&r_point);
    challenge_hasher.update(&public);
    challenge_hasher.update(message);
    let challenge_hash = challenge_hasher.finalize();
    let challenge = scalar_from_wide_le(&challenge_hash);
    let s = scalar_add(&nonce, &scalar_mul(&challenge, &secret_scalar));
    let mut signature = [0_u8; 64];
    signature[..32].copy_from_slice(&r_point);
    signature[32..].copy_from_slice(&scalar_to_le(&s));
    Ok(signature)
}

fn scalar_mul(left: &Limbs, right: &Limbs) -> Limbs {
    let modulus = scalar_modulus();
    let inverse = bigint::montgomery_inverse(modulus[0]);
    let converted = bigint::mul_by_r(left, &modulus, LIMBS);
    bigint::montgomery_mul(&converted, right, &modulus, inverse, LIMBS)
}

fn scalar_add(left: &Limbs, right: &Limbs) -> Limbs {
    bigint::add_mod(left, right, &scalar_modulus(), LIMBS)
}

fn scalar_to_le(scalar: &Limbs) -> [u8; 32] {
    let mut big_endian = [0_u8; 32];
    let _ = bigint::limbs_to_bytes(scalar, LIMBS, &mut big_endian);
    let mut output = [0_u8; 32];
    for (destination, source) in output.iter_mut().zip(big_endian.iter().rev()) {
        *destination = *source;
    }
    output
}

fn compress(point: Point) -> [u8; 32] {
    let z_inverse = point.z.pow(&INVERSE_EXPONENT);
    let x = point.x.mul(z_inverse);
    let y = point.y.mul(z_inverse);
    let mut output = [0_u8; 32];
    let plain = y.to_plain();
    let mut big_endian = [0_u8; 32];
    let _ = bigint::limbs_to_bytes(&plain, LIMBS, &mut big_endian);
    for (destination, source) in output.iter_mut().zip(big_endian.iter().rev()) {
        *destination = *source;
    }
    if x.is_odd() {
        output[31] |= 0x80;
    }
    output
}

fn mul_scalar_ct(point: &Point, scalar: &Limbs) -> Point {
    let mut r0 = Point::identity();
    let mut r1 = *point;
    for index in (0..(LIMBS * 64)).rev() {
        let limb = scalar.get(index / 64).copied().unwrap_or(0);
        let bit = (limb >> (index % 64)) & 1;
        conditional_swap(&mut r0, &mut r1, bit);
        r1 = r0.add(r1);
        r0 = r0.double();
        conditional_swap(&mut r0, &mut r1, bit);
    }
    r0
}

fn conditional_swap(left: &mut Point, right: &mut Point, swap: u64) {
    let mask = 0_u64.wrapping_sub(swap & 1);
    swap_field(&mut left.x, &mut right.x, mask);
    swap_field(&mut left.y, &mut right.y, mask);
    swap_field(&mut left.z, &mut right.z, mask);
    swap_field(&mut left.t, &mut right.t, mask);
}

fn swap_field(left: &mut Field, right: &mut Field, mask: u64) {
    for (a, b) in left.0.iter_mut().zip(right.0.iter_mut()) {
        let value = (*a ^ *b) & mask;
        *a ^= value;
        *b ^= value;
    }
}

/// Verifies an Ed25519 signature.
///
/// # Errors
///
/// Returns [`Error::UnsupportedKey`] for a wrong public-key or signature length.
#[inline]
#[must_use = "the result must be handled"]
pub fn verify_ed25519(message: &[u8], signature: &[u8], public_key: &[u8]) -> Result<bool, Error> {
    if signature.len() != 64 || public_key.len() != 32 {
        return Err(Error::UnsupportedKey);
    }
    let public_bytes: [u8; 32] = public_key
        .try_into()
        .map_err(|_error| Error::UnsupportedKey)?;
    let r_bytes: [u8; 32] = signature
        .get(..32)
        .and_then(|slice| slice.try_into().ok())
        .ok_or(Error::UnsupportedKey)?;
    let s_bytes = signature.get(32..64).ok_or(Error::UnsupportedKey)?;

    let Some(public) = decompress(&public_bytes) else {
        return Ok(false);
    };
    let Some(r_point) = decompress(&r_bytes) else {
        return Ok(false);
    };
    let Some(s) = scalar_strict(s_bytes) else {
        return Ok(false);
    };

    let mut hasher = Sha512::new();
    hasher.update(&r_bytes);
    hasher.update(public_key);
    hasher.update(message);
    let hash = hasher.finalize();
    let k = scalar_from_wide_le(&hash);

    let Some(base) = decompress(&BASE_ENCODING) else {
        return Err(Error::Invariant);
    };
    let left = mul_scalar(&base, &s);
    let right = r_point.add(mul_scalar(&public, &k));
    Ok(left.equals(right))
}

fn decompress(encoded: &[u8; 32]) -> Option<Point> {
    let mut y_bytes = *encoded;
    let sign = (*y_bytes.get(31)?) >> 7;
    if let Some(byte) = y_bytes.get_mut(31) {
        *byte &= 0x7f;
    }
    let y = Field::from_le_bytes(&y_bytes)?;
    let one = Field::one();
    let y2 = y.square();
    let u = y2.sub(one);
    let v = d().mul(y2).add(one);

    let v3 = v.square().mul(v);
    let v7 = v3.square().mul(v);
    let w = u.mul(v7);
    let w_pow = w.pow(&SQRT_EXPONENT);
    let mut x = u.mul(v3).mul(w_pow);

    if !v.mul(x.square()).equals(u) {
        x = x.mul(sqrt_m1());
        if !v.mul(x.square()).equals(u) {
            return None;
        }
    }
    if x.is_zero() && sign == 1 {
        return None;
    }
    if x.is_odd() != (sign == 1) {
        x = x.neg();
    }
    Some(Point {
        x,
        y,
        z: one,
        t: x.mul(y),
    })
}

fn mul_scalar(point: &Point, scalar: &Limbs) -> Point {
    let mut result = Point::identity();
    let mut addend = *point;
    for &limb in scalar.iter().take(LIMBS) {
        for bit in 0..64 {
            if (limb >> bit) & 1 == 1 {
                result = result.add(addend);
            }
            addend = addend.double();
        }
    }
    result
}

fn scalar_strict(bytes: &[u8]) -> Option<Limbs> {
    let mut limbs = [0_u64; MAX_LIMBS];
    let count = little_endian_to_limbs(bytes, &mut limbs).ok()?;
    if count > LIMBS || !bigint::less_than(&limbs, &scalar_modulus(), LIMBS) {
        return None;
    }
    Some(limbs)
}

fn scalar_from_wide_le(bytes: &[u8]) -> Limbs {
    let mut result = [0_u64; MAX_LIMBS];
    let modulus = scalar_modulus();
    let one = one_limbs();
    for &byte in bytes.iter().rev() {
        for bit in (0..8_u32).rev() {
            bigint::double_mod(&mut result, &modulus, LIMBS);
            if (byte >> bit) & 1 == 1 {
                result = bigint::add_mod(&result, &one, &modulus, LIMBS);
            }
        }
    }
    result
}

fn little_endian_to_limbs(bytes: &[u8], limbs: &mut [u64; MAX_LIMBS]) -> Result<usize, Error> {
    let count = bytes.len().saturating_add(7).checked_div(8).unwrap_or(0);
    if count == 0 || count > MAX_LIMBS {
        return Err(Error::UnsupportedKey);
    }
    for (index, chunk) in bytes.chunks(8).enumerate() {
        let mut buffer = [0_u8; 8];
        let end = chunk.len();
        buffer
            .get_mut(..end)
            .ok_or(Error::Invariant)?
            .copy_from_slice(chunk);
        let slot = limbs.get_mut(index).ok_or(Error::Invariant)?;
        *slot = u64::from_le_bytes(buffer);
    }
    Ok(count)
}

fn field_mul(left: &Limbs, right: &Limbs) -> Limbs {
    let modulus = modulus();
    bigint::montgomery_mul(
        left,
        right,
        &modulus,
        bigint::montgomery_inverse(modulus[0]),
        LIMBS,
    )
}

fn modulus() -> Limbs {
    parse_limbs(&P)
}

fn scalar_modulus() -> Limbs {
    parse_limbs(&L)
}

fn d() -> Field {
    Field::from_bytes(&D).unwrap_or_else(Field::zero)
}

fn two_d() -> Field {
    d().double()
}

fn sqrt_m1() -> Field {
    Field::from_bytes(&SQRT_M1).unwrap_or_else(Field::zero)
}

fn parse_limbs(bytes: &[u8]) -> Limbs {
    let mut limbs = [0_u64; MAX_LIMBS];
    let _ = bigint::bytes_to_limbs(bytes, &mut limbs);
    limbs
}

const fn one_limbs() -> Limbs {
    let mut limbs = [0_u64; MAX_LIMBS];
    if let Some(slot) = limbs.first_mut() {
        *slot = 1;
    }
    limbs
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

    use super::verify_ed25519;
    use crate::error::Error;
    use std::vec::Vec;

    fn hex_bytes(text: &str) -> Vec<u8> {
        let mut output = Vec::new();
        let mut index = 0_usize;
        while index + 1 < text.len() {
            let pair = text.get(index..index + 2).expect("pair");
            output.push(u8::from_str_radix(pair, 16).expect("hex"));
            index += 2;
        }
        output
    }

    fn public_one() -> Vec<u8> {
        hex_bytes("d75a980182b10ab7d54bfed3c964073a0ee172f3daa62325af021a68f707511a")
    }

    fn signature_one() -> Vec<u8> {
        hex_bytes(concat!(
            "e5564300c360ac729086e2cc806e828a84877f1eb8e5d974d873e06522490155",
            "5fb8821590a33bacc61e39701cf9b46bd25bf5f0595bbe24655141438e7a100b"
        ))
    }

    fn public_two() -> Vec<u8> {
        hex_bytes("3d4017c3e843895a92b70aa74d1b7ebc9c982ccf2ec4968cc0cd55f12af4660c")
    }

    fn signature_two() -> Vec<u8> {
        hex_bytes(concat!(
            "92a009a9f0d4cab8720e820b5f642540a2b27b5416503f8fb3762223ebdb69da",
            "085ac1e43e15996e458f3613d0f11d8c387b2eaeb4302aeeb00d291612bb0c00"
        ))
    }

    #[test]
    fn signs_rfc8032_vector() {
        let secret: [u8; 32] = [
            0x9d, 0x61, 0xb1, 0x9d, 0xef, 0xfd, 0x5a, 0x60, 0xba, 0x84, 0x4a, 0xf4, 0x92, 0xec,
            0x2c, 0xc4, 0x44, 0x49, 0xc5, 0x69, 0x7b, 0x32, 0x69, 0x19, 0x70, 0x3b, 0xac, 0x03,
            0x1c, 0xae, 0x7f, 0x60,
        ];
        let signature = super::sign_ed25519(&secret, b"").expect("sign");
        assert_eq!(signature.to_vec(), signature_one());
    }

    #[test]
    fn matches_rfc_8032_vectors() {
        assert_eq!(
            verify_ed25519(b"", &signature_one(), &public_one()),
            Ok(true)
        );
        assert_eq!(
            verify_ed25519(&[0x72], &signature_two(), &public_two()),
            Ok(true)
        );
    }

    #[test]
    fn rejects_modified_inputs() {
        assert_eq!(
            verify_ed25519(b"different", &signature_one(), &public_one()),
            Ok(false)
        );
        let mut modified = signature_one();
        modified[0] ^= 1;
        assert_eq!(verify_ed25519(b"", &modified, &public_one()), Ok(false));
        let mut key = public_one();
        key[0] ^= 1;
        assert_eq!(verify_ed25519(b"", &signature_one(), &key), Ok(false));
    }

    #[test]
    fn rejects_malformed_lengths() {
        assert_eq!(
            verify_ed25519(b"", &[0_u8; 63], &public_one()),
            Err(Error::UnsupportedKey)
        );
        assert_eq!(
            verify_ed25519(b"", &signature_one(), &[0_u8; 31]),
            Err(Error::UnsupportedKey)
        );
    }
}
