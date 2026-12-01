//! ECDSA verification over NIST P-256, P-384, and P-521.
//!
//! Verification uses Jacobian coordinates and Montgomery field arithmetic.
//! Scalars and points are public inputs, so verification is not branched on
//! secret data.

#![allow(clippy::arithmetic_side_effects)] // Bounded finite-field arithmetic.
#![allow(clippy::indexing_slicing)] // Limb indices are bounded by the curve limb count.
#![allow(clippy::large_types_passed_by_value)] // Fixed-size Copy field elements are clearer by value.
#![allow(clippy::many_single_char_names)] // Curve formula names follow standard notation.

use crate::crypto::bigint::{self, MAX_LIMBS};
use crate::crypto::hmac::{HmacSha256, HmacSha384, HmacSha512};
use crate::crypto::sha256::sha256;
use crate::crypto::sha512::{sha384, sha512};
use crate::error::Error;

const COORDINATE_BYTES_MAX: usize = 66;
const LIMB_BYTES: usize = 8;

const P256_P: [u8; 32] = [
    0xff, 0xff, 0xff, 0xff, 0x00, 0x00, 0x00, 0x01, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00,
    0x00, 0x00, 0x00, 0x00, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff,
];
const P256_N: [u8; 32] = [
    0xff, 0xff, 0xff, 0xff, 0x00, 0x00, 0x00, 0x00, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff,
    0xbc, 0xe6, 0xfa, 0xad, 0xa7, 0x17, 0x9e, 0x84, 0xf3, 0xb9, 0xca, 0xc2, 0xfc, 0x63, 0x25, 0x51,
];
const P256_B: [u8; 32] = [
    0x5a, 0xc6, 0x35, 0xd8, 0xaa, 0x3a, 0x93, 0xe7, 0xb3, 0xeb, 0xbd, 0x55, 0x76, 0x98, 0x86, 0xbc,
    0x65, 0x1d, 0x06, 0xb0, 0xcc, 0x53, 0xb0, 0xf6, 0x3b, 0xce, 0x3c, 0x3e, 0x27, 0xd2, 0x60, 0x4b,
];
const P256_GX: [u8; 32] = [
    0x6b, 0x17, 0xd1, 0xf2, 0xe1, 0x2c, 0x42, 0x47, 0xf8, 0xbc, 0xe6, 0xe5, 0x63, 0xa4, 0x40, 0xf2,
    0x77, 0x03, 0x7d, 0x81, 0x2d, 0xeb, 0x33, 0xa0, 0xf4, 0xa1, 0x39, 0x45, 0xd8, 0x98, 0xc2, 0x96,
];
const P256_GY: [u8; 32] = [
    0x4f, 0xe3, 0x42, 0xe2, 0xfe, 0x1a, 0x7f, 0x9b, 0x8e, 0xe7, 0xeb, 0x4a, 0x7c, 0x0f, 0x9e, 0x16,
    0x2b, 0xce, 0x33, 0x57, 0x6b, 0x31, 0x5e, 0xce, 0xcb, 0xb6, 0x40, 0x68, 0x37, 0xbf, 0x51, 0xf5,
];

const P384_P: [u8; 48] = [
    0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff,
    0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xfe,
    0xff, 0xff, 0xff, 0xff, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0xff, 0xff, 0xff, 0xff,
];
const P384_N: [u8; 48] = [
    0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff,
    0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xc7, 0x63, 0x4d, 0x81, 0xf4, 0x37, 0x2d, 0xdf,
    0x58, 0x1a, 0x0d, 0xb2, 0x48, 0xb0, 0xa7, 0x7a, 0xec, 0xec, 0x19, 0x6a, 0xcc, 0xc5, 0x29, 0x73,
];
const P384_B: [u8; 48] = [
    0xb3, 0x31, 0x2f, 0xa7, 0xe2, 0x3e, 0xe7, 0xe4, 0x98, 0x8e, 0x05, 0x6b, 0xe3, 0xf8, 0x2d, 0x19,
    0x18, 0x1d, 0x9c, 0x6e, 0xfe, 0x81, 0x41, 0x12, 0x03, 0x14, 0x08, 0x8f, 0x50, 0x13, 0x87, 0x5a,
    0xc6, 0x56, 0x39, 0x8d, 0x8a, 0x2e, 0xd1, 0x9d, 0x2a, 0x85, 0xc8, 0xed, 0xd3, 0xec, 0x2a, 0xef,
];
const P384_GX: [u8; 48] = [
    0xaa, 0x87, 0xca, 0x22, 0xbe, 0x8b, 0x05, 0x37, 0x8e, 0xb1, 0xc7, 0x1e, 0xf3, 0x20, 0xad, 0x74,
    0x6e, 0x1d, 0x3b, 0x62, 0x8b, 0xa7, 0x9b, 0x98, 0x59, 0xf7, 0x41, 0xe0, 0x82, 0x54, 0x2a, 0x38,
    0x55, 0x02, 0xf2, 0x5d, 0xbf, 0x55, 0x29, 0x6c, 0x3a, 0x54, 0x5e, 0x38, 0x72, 0x76, 0x0a, 0xb7,
];
const P384_GY: [u8; 48] = [
    0x36, 0x17, 0xde, 0x4a, 0x96, 0x26, 0x2c, 0x6f, 0x5d, 0x9e, 0x98, 0xbf, 0x92, 0x92, 0xdc, 0x29,
    0xf8, 0xf4, 0x1d, 0xbd, 0x28, 0x9a, 0x14, 0x7c, 0xe9, 0xda, 0x31, 0x13, 0xb5, 0xf0, 0xb8, 0xc0,
    0x0a, 0x60, 0xb1, 0xce, 0x1d, 0x7e, 0x81, 0x9d, 0x7a, 0x43, 0x1d, 0x7c, 0x90, 0xea, 0x0e, 0x5f,
];

const P521_P: [u8; 66] = [
    0x01, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff,
    0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff,
    0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff,
    0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff,
    0xff, 0xff,
];
const P521_N: [u8; 66] = [
    0x01, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff,
    0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff,
    0xff, 0xfa, 0x51, 0x86, 0x87, 0x83, 0xbf, 0x2f, 0x96, 0x6b, 0x7f, 0xcc, 0x01, 0x48, 0xf7, 0x09,
    0xa5, 0xd0, 0x3b, 0xb5, 0xc9, 0xb8, 0x89, 0x9c, 0x47, 0xae, 0xbb, 0x6f, 0xb7, 0x1e, 0x91, 0x38,
    0x64, 0x09,
];
const P521_B: [u8; 66] = [
    0x00, 0x51, 0x95, 0x3e, 0xb9, 0x61, 0x8e, 0x1c, 0x9a, 0x1f, 0x92, 0x9a, 0x21, 0xa0, 0xb6, 0x85,
    0x40, 0xee, 0xa2, 0xda, 0x72, 0x5b, 0x99, 0xb3, 0x15, 0xf3, 0xb8, 0xb4, 0x89, 0x91, 0x8e, 0xf1,
    0x09, 0xe1, 0x56, 0x19, 0x39, 0x51, 0xec, 0x7e, 0x93, 0x7b, 0x16, 0x52, 0xc0, 0xbd, 0x3b, 0xb1,
    0xbf, 0x07, 0x35, 0x73, 0xdf, 0x88, 0x3d, 0x2c, 0x34, 0xf1, 0xef, 0x45, 0x1f, 0xd4, 0x6b, 0x50,
    0x3f, 0x00,
];
const P521_GX: [u8; 66] = [
    0x00, 0xc6, 0x85, 0x8e, 0x06, 0xb7, 0x04, 0x04, 0xe9, 0xcd, 0x9e, 0x3e, 0xcb, 0x66, 0x23, 0x95,
    0xb4, 0x42, 0x9c, 0x64, 0x81, 0x39, 0x05, 0x3f, 0xb5, 0x21, 0xf8, 0x28, 0xaf, 0x60, 0x6b, 0x4d,
    0x3d, 0xba, 0xa1, 0x4b, 0x5e, 0x77, 0xef, 0xe7, 0x59, 0x28, 0xfe, 0x1d, 0xc1, 0x27, 0xa2, 0xff,
    0xa8, 0xde, 0x33, 0x48, 0xb3, 0xc1, 0x85, 0x6a, 0x42, 0x9b, 0xf9, 0x7e, 0x7e, 0x31, 0xc2, 0xe5,
    0xbd, 0x66,
];
const P521_GY: [u8; 66] = [
    0x01, 0x18, 0x39, 0x29, 0x6a, 0x78, 0x9a, 0x3b, 0xc0, 0x04, 0x5c, 0x8a, 0x5f, 0xb4, 0x2c, 0x7d,
    0x1b, 0xd9, 0x98, 0xf5, 0x44, 0x49, 0x57, 0x9b, 0x44, 0x68, 0x17, 0xaf, 0xbd, 0x17, 0x27, 0x3e,
    0x66, 0x2c, 0x97, 0xee, 0x72, 0x99, 0x5e, 0xf4, 0x26, 0x40, 0xc5, 0x50, 0xb9, 0x01, 0x3f, 0xad,
    0x07, 0x61, 0x35, 0x3c, 0x70, 0x86, 0xa2, 0x72, 0xc2, 0x40, 0x88, 0xbe, 0x94, 0x76, 0x9f, 0xd1,
    0x66, 0x50,
];

struct CurveSpec {
    p: &'static [u8],
    n: &'static [u8],
    b: &'static [u8],
    gx: &'static [u8],
    gy: &'static [u8],
    coordinate_bytes: usize,
    limbs: usize,
    hash: HashKind,
}

const P256_SPEC: CurveSpec = CurveSpec {
    p: &P256_P,
    n: &P256_N,
    b: &P256_B,
    gx: &P256_GX,
    gy: &P256_GY,
    coordinate_bytes: 32,
    limbs: 4,
    hash: HashKind::Sha256,
};

const P384_SPEC: CurveSpec = CurveSpec {
    p: &P384_P,
    n: &P384_N,
    b: &P384_B,
    gx: &P384_GX,
    gy: &P384_GY,
    coordinate_bytes: 48,
    limbs: 6,
    hash: HashKind::Sha384,
};

const P521_SPEC: CurveSpec = CurveSpec {
    p: &P521_P,
    n: &P521_N,
    b: &P521_B,
    gx: &P521_GX,
    gy: &P521_GY,
    coordinate_bytes: 66,
    limbs: 9,
    hash: HashKind::Sha512,
};

#[derive(Debug, Clone, Copy)]
enum HashKind {
    Sha256,
    Sha384,
    Sha512,
}

type Limbs = [u64; MAX_LIMBS];

#[derive(Debug, Clone, Copy)]
struct Field(Limbs);

struct Curve {
    p: Limbs,
    n: Limbs,
    p_inverse: u64,
    n_inverse: u64,
    b: Field,
    gx: Field,
    gy: Field,
    coordinate_bytes: usize,
    limbs: usize,
    hash: HashKind,
}

impl Curve {
    fn new(spec: &CurveSpec) -> Self {
        let p = parse_limbs(spec.p);
        let n = parse_limbs(spec.n);
        let p_inverse = bigint::montgomery_inverse(p[0]);
        let n_inverse = bigint::montgomery_inverse(n[0]);
        Self {
            b: field_from_plain(&p, spec.limbs, spec.b),
            gx: field_from_plain(&p, spec.limbs, spec.gx),
            gy: field_from_plain(&p, spec.limbs, spec.gy),
            p,
            n,
            p_inverse,
            n_inverse,
            coordinate_bytes: spec.coordinate_bytes,
            limbs: spec.limbs,
            hash: spec.hash,
        }
    }
}

impl Field {
    const fn zero() -> Self {
        Self([0_u64; MAX_LIMBS])
    }

    fn one(curve: &Curve) -> Self {
        Self::from_u64(curve, 1)
    }

    fn from_u64(curve: &Curve, value: u64) -> Self {
        let mut limbs = [0_u64; MAX_LIMBS];
        if let Some(slot) = limbs.first_mut() {
            *slot = value;
        }
        Self::from_plain(curve, &limbs)
    }

    fn from_plain(curve: &Curve, limbs: &Limbs) -> Self {
        Self(bigint::mul_by_r(limbs, &curve.p, curve.limbs))
    }

    fn from_bytes(curve: &Curve, bytes: &[u8]) -> Option<Self> {
        let mut limbs = [0_u64; MAX_LIMBS];
        let count = bigint::bytes_to_limbs(bytes, &mut limbs).ok()?;
        if count > curve.limbs || !bigint::less_than(&limbs, &curve.p, curve.limbs) {
            return None;
        }
        Some(Self::from_plain(curve, &limbs))
    }

    fn add(self, curve: &Curve, other: Self) -> Self {
        Self(bigint::add_mod(&self.0, &other.0, &curve.p, curve.limbs))
    }

    fn sub(self, curve: &Curve, other: Self) -> Self {
        Self(bigint::sub_mod(&self.0, &other.0, &curve.p, curve.limbs))
    }

    fn mul(self, curve: &Curve, other: Self) -> Self {
        Self(bigint::montgomery_mul(
            &self.0,
            &other.0,
            &curve.p,
            curve.p_inverse,
            curve.limbs,
        ))
    }

    fn square(self, curve: &Curve) -> Self {
        self.mul(curve, self)
    }

    fn double(self, curve: &Curve) -> Self {
        self.add(curve, self)
    }

    fn triple(self, curve: &Curve) -> Self {
        self.add(curve, self).add(curve, self)
    }

    fn is_zero(self) -> bool {
        bigint::is_zero(&self.0, MAX_LIMBS)
    }

    fn equals(self, other: Self) -> bool {
        self.0
            .iter()
            .zip(other.0.iter())
            .all(|(left, right)| left == right)
    }

    fn to_plain(self, curve: &Curve) -> Limbs {
        let one = one_limbs();
        bigint::montgomery_mul(&self.0, &one, &curve.p, curve.p_inverse, curve.limbs)
    }

    fn to_bytes(self, curve: &Curve, output: &mut [u8]) -> Result<(), Error> {
        if output.len() != curve.coordinate_bytes {
            return Err(Error::Invariant);
        }
        let plain = self.to_plain(curve);
        let wide_length = curve
            .limbs
            .checked_mul(LIMB_BYTES)
            .ok_or(Error::LengthOverflow)?;
        let mut wide = [0_u8; MAX_LIMBS * LIMB_BYTES];
        bigint::limbs_to_bytes(
            &plain,
            curve.limbs,
            wide.get_mut(..wide_length).ok_or(Error::Invariant)?,
        )?;
        let start = wide_length
            .checked_sub(curve.coordinate_bytes)
            .ok_or(Error::Invariant)?;
        for (destination, source) in output
            .iter_mut()
            .zip(wide.get(start..wide_length).ok_or(Error::Invariant)?.iter())
        {
            *destination = *source;
        }
        Ok(())
    }
}

#[derive(Debug, Clone, Copy)]
struct Point {
    x: Field,
    y: Field,
    z: Field,
}

impl Point {
    const fn infinity() -> Self {
        Self {
            x: Field::zero(),
            y: Field::zero(),
            z: Field::zero(),
        }
    }

    fn from_affine(curve: &Curve, x: Field, y: Field) -> Self {
        Self {
            x,
            y,
            z: Field::one(curve),
        }
    }

    fn generator(curve: &Curve) -> Self {
        Self {
            x: curve.gx,
            y: curve.gy,
            z: Field::one(curve),
        }
    }

    fn is_infinity(self) -> bool {
        self.z.is_zero()
    }

    fn double(self, curve: &Curve) -> Self {
        if self.is_infinity() || self.y.is_zero() {
            return Self::infinity();
        }
        let a = self.x.square(curve);
        let b = self.y.square(curve);
        let c = b.square(curve);
        let d = self
            .x
            .add(curve, b)
            .square(curve)
            .sub(curve, a)
            .sub(curve, c)
            .double(curve);
        let z4 = self.z.square(curve).square(curve);
        let e = a.triple(curve).sub(curve, z4.triple(curve));
        let f = e.square(curve);
        let x = f.sub(curve, d.double(curve));
        let y = e
            .mul(curve, d.sub(curve, x))
            .sub(curve, c.double(curve).double(curve).double(curve));
        let z = self.y.mul(curve, self.z).double(curve);
        Self { x, y, z }
    }

    fn add(self, curve: &Curve, other: Self) -> Self {
        if self.is_infinity() {
            return other;
        }
        if other.is_infinity() {
            return self;
        }
        let z1z1 = self.z.square(curve);
        let z2z2 = other.z.square(curve);
        let u1 = self.x.mul(curve, z2z2);
        let u2 = other.x.mul(curve, z1z1);
        let s1 = self.y.mul(curve, z2z2).mul(curve, other.z);
        let s2 = other.y.mul(curve, z1z1).mul(curve, self.z);
        if u1.equals(u2) {
            return if s1.equals(s2) {
                self.double(curve)
            } else {
                Self::infinity()
            };
        }
        let h = u2.sub(curve, u1);
        let r = s2.sub(curve, s1);
        let h2 = h.square(curve);
        let h3 = h2.mul(curve, h);
        let u1h2 = u1.mul(curve, h2);
        let x = r
            .square(curve)
            .sub(curve, h3)
            .sub(curve, u1h2.double(curve));
        let y = r
            .mul(curve, u1h2.sub(curve, x))
            .sub(curve, s1.mul(curve, h3));
        let z = h.mul(curve, self.z).mul(curve, other.z);
        Self { x, y, z }
    }
}

/// Digest selection for ECDSA verification.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
#[non_exhaustive]
pub enum EcdsaDigest {
    /// SHA-256.
    Sha256,
    /// SHA-384.
    Sha384,
    /// SHA-512.
    Sha512,
}

impl EcdsaDigest {
    const fn hash_kind(self) -> HashKind {
        match self {
            Self::Sha256 => HashKind::Sha256,
            Self::Sha384 => HashKind::Sha384,
            Self::Sha512 => HashKind::Sha512,
        }
    }
}

/// Signs a message with an ECDSA P-256 secret scalar.
///
/// # Errors
///
/// Returns [`Error::UnsupportedKey`] for an invalid secret scalar.
#[inline]
#[must_use = "the result must be handled"]
pub fn sign_p256(secret: &[u8; 32], message: &[u8]) -> Result<[u8; 64], Error> {
    let mut output = [0_u8; 64];
    sign_with_curve(&Curve::new(&P256_SPEC), secret, message, &mut output)?;
    Ok(output)
}

/// Signs a message with an ECDSA P-384 secret scalar.
///
/// # Errors
///
/// Returns [`Error::UnsupportedKey`] for an invalid secret scalar.
#[inline]
#[must_use = "the result must be handled"]
pub fn sign_p384(secret: &[u8; 48], message: &[u8]) -> Result<[u8; 96], Error> {
    let mut output = [0_u8; 96];
    sign_with_curve(&Curve::new(&P384_SPEC), secret, message, &mut output)?;
    Ok(output)
}

/// Signs a message with an ECDSA P-521 secret scalar.
///
/// # Errors
///
/// Returns [`Error::UnsupportedKey`] for an invalid secret scalar.
#[inline]
#[must_use = "the result must be handled"]
pub fn sign_p521(secret: &[u8; 66], message: &[u8]) -> Result<[u8; 132], Error> {
    let mut output = [0_u8; 132];
    sign_with_curve(&Curve::new(&P521_SPEC), secret, message, &mut output)?;
    Ok(output)
}

fn sign_with_curve(
    curve: &Curve,
    secret: &[u8],
    message: &[u8],
    output: &mut [u8],
) -> Result<(), Error> {
    let rlen = curve.coordinate_bytes;
    if output.len() != rlen.saturating_mul(2) {
        return Err(Error::UnsupportedKey);
    }
    let Some(private) = scalar_strict(curve, secret) else {
        return Err(Error::UnsupportedKey);
    };
    let (digest, digest_length) = hash_message(curve.hash, message);
    let hash = digest.get(..digest_length).ok_or(Error::Invariant)?;
    let e = scalar_reduced(curve, hash).ok_or(Error::UnsupportedKey)?;
    let nonce = deterministic_nonce(curve, &private, hash)?;
    let point = mul_scalar_ct(curve, &Point::generator(curve), &nonce);
    if point.is_infinity() {
        return Err(Error::Invariant);
    }
    let z_inverse = field_inverse(curve, point.z).ok_or(Error::Invariant)?;
    let x_affine = point.x.mul(curve, z_inverse.square(curve));
    let x_plain = x_affine.to_plain(curve);
    let r = reduce_scalar_limbs(&x_plain, curve)?;
    if is_zero_limbs(&r) {
        return Err(Error::Invariant);
    }
    let exponent = modulus_minus_two(curve, &curve.n)?;
    let nonce_inverse_plain = bigint::mod_pow_bytes(
        &nonce,
        &curve.n,
        exponent
            .get(..curve.limbs * LIMB_BYTES)
            .ok_or(Error::Invariant)?,
        curve.n_inverse,
        curve.limbs,
    );
    let nonce_inverse = bigint::mul_by_r(&nonce_inverse_plain, &curve.n, curve.limbs);
    let r_montgomery = bigint::mul_by_r(&r, &curve.n, curve.limbs);
    let private_montgomery = bigint::mul_by_r(&private, &curve.n, curve.limbs);
    let e_montgomery = bigint::mul_by_r(&e, &curve.n, curve.limbs);
    let product_montgomery = bigint::montgomery_mul(
        &r_montgomery,
        &private_montgomery,
        &curve.n,
        curve.n_inverse,
        curve.limbs,
    );
    let sum_montgomery = bigint::add_mod(&e_montgomery, &product_montgomery, &curve.n, curve.limbs);
    let s_montgomery = bigint::montgomery_mul(
        &nonce_inverse,
        &sum_montgomery,
        &curve.n,
        curve.n_inverse,
        curve.limbs,
    );
    let one = one_limbs();
    let s = bigint::montgomery_mul(&s_montgomery, &one, &curve.n, curve.n_inverse, curve.limbs);
    if is_zero_limbs(&s) {
        return Err(Error::Invariant);
    }
    write_scalar(curve, &r, output.get_mut(..rlen).ok_or(Error::Invariant)?)?;
    write_scalar(curve, &s, output.get_mut(rlen..).ok_or(Error::Invariant)?)?;
    Ok(())
}

#[allow(clippy::too_many_lines)]
fn deterministic_nonce(curve: &Curve, private: &Limbs, hash: &[u8]) -> Result<Limbs, Error> {
    let hlen = match curve.hash {
        HashKind::Sha256 => 32,
        HashKind::Sha384 => 48,
        HashKind::Sha512 => 64,
    };
    let rlen = curve.coordinate_bytes;
    let mut x = [0_u8; 66];
    write_scalar(curve, private, x.get_mut(..rlen).ok_or(Error::Invariant)?)?;
    let h1 = scalar_reduced(curve, hash).ok_or(Error::UnsupportedKey)?;
    let mut h1_bytes = [0_u8; 66];
    write_scalar(
        curve,
        &h1,
        h1_bytes.get_mut(..rlen).ok_or(Error::Invariant)?,
    )?;
    let mut v = [1_u8; 64];
    let mut k = [0_u8; 64];
    let hlen = hlen.min(64);
    // RFC 6979 3.2 step d-g, including candidate rejection.
    let mut input = [0_u8; 256];
    let mut length = 0_usize;
    append(&mut input, &mut length, v.get(..hlen).unwrap_or(&[]))?;
    append(&mut input, &mut length, &[0x00])?;
    append(&mut input, &mut length, x.get(..rlen).unwrap_or(&[]))?;
    append(&mut input, &mut length, h1_bytes.get(..rlen).unwrap_or(&[]))?;
    k = hmac_bytes(
        curve.hash,
        k.get(..hlen).unwrap_or(&[]),
        input.get(..length).unwrap_or(&[]),
    )?;
    v = hmac_bytes(
        curve.hash,
        k.get(..hlen).unwrap_or(&[]),
        v.get(..hlen).unwrap_or(&[]),
    )?;
    let mut input = [0_u8; 256];
    let mut length = 0_usize;
    append(&mut input, &mut length, v.get(..hlen).unwrap_or(&[]))?;
    append(&mut input, &mut length, &[0x01])?;
    append(&mut input, &mut length, x.get(..rlen).unwrap_or(&[]))?;
    append(&mut input, &mut length, h1_bytes.get(..rlen).unwrap_or(&[]))?;
    k = hmac_bytes(
        curve.hash,
        k.get(..hlen).unwrap_or(&[]),
        input.get(..length).unwrap_or(&[]),
    )?;
    v = hmac_bytes(
        curve.hash,
        k.get(..hlen).unwrap_or(&[]),
        v.get(..hlen).unwrap_or(&[]),
    )?;
    for _ in 0..256 {
        let mut candidate_bytes = [0_u8; 66];
        let mut filled = 0_usize;
        while filled < rlen {
            v = hmac_bytes(
                curve.hash,
                k.get(..hlen).unwrap_or(&[]),
                v.get(..hlen).unwrap_or(&[]),
            )?;
            let take = rlen.saturating_sub(filled).min(hlen);
            if let (Some(target), Some(source)) = (
                candidate_bytes.get_mut(filled..filled.saturating_add(take)),
                v.get(..take),
            ) {
                target.copy_from_slice(source);
            }
            filled = filled.saturating_add(take);
        }
        if let Some(candidate) = bits_to_scalar(curve, &candidate_bytes[..rlen]) {
            if !is_zero_limbs(&candidate) && bigint::less_than(&candidate, &curve.n, curve.limbs) {
                return Ok(candidate);
            }
        }
        let mut input = [0_u8; 256];
        let mut length = 0_usize;
        append(&mut input, &mut length, v.get(..hlen).unwrap_or(&[]))?;
        append(&mut input, &mut length, &[0x00])?;
        k = hmac_bytes(
            curve.hash,
            k.get(..hlen).unwrap_or(&[]),
            input.get(..length).unwrap_or(&[]),
        )?;
        v = hmac_bytes(
            curve.hash,
            k.get(..hlen).unwrap_or(&[]),
            v.get(..hlen).unwrap_or(&[]),
        )?;
    }
    Err(Error::LimitExceeded)
}

#[allow(clippy::unnecessary_wraps)]
fn hmac_bytes(kind: HashKind, key: &[u8], data: &[u8]) -> Result<[u8; 64], Error> {
    let mut output = [0_u8; 64];
    match kind {
        HashKind::Sha256 => {
            let mut mac = HmacSha256::new(key);
            mac.update(data);
            output[..32].copy_from_slice(&mac.finalize());
        }
        HashKind::Sha384 => {
            let mut mac = HmacSha384::new(key);
            mac.update(data);
            output[..48].copy_from_slice(&mac.finalize());
        }
        HashKind::Sha512 => {
            let mut mac = HmacSha512::new(key);
            mac.update(data);
            output[..64].copy_from_slice(&mac.finalize());
        }
    }
    Ok(output)
}

fn append(output: &mut [u8], position: &mut usize, data: &[u8]) -> Result<(), Error> {
    let end = position.saturating_add(data.len());
    output
        .get_mut(*position..end)
        .ok_or(Error::LengthOverflow)?
        .copy_from_slice(data);
    *position = end;
    Ok(())
}

fn bits_to_scalar(curve: &Curve, bytes: &[u8]) -> Option<Limbs> {
    let mut limbs = [0_u64; MAX_LIMBS];
    let count = bigint::bytes_to_limbs(bytes, &mut limbs).ok()?;
    if count > curve.limbs {
        return None;
    }
    let excess = count
        .saturating_mul(64)
        .saturating_sub(bit_length(&curve.n, curve.limbs));
    if excess == 0 {
        return Some(limbs);
    }
    let mut shifted = [0_u64; MAX_LIMBS];
    for source in 0..count.saturating_mul(64) {
        let target = source.saturating_sub(excess);
        if target < curve.limbs.saturating_mul(64) {
            let value = (limbs[source / 64] >> (source % 64)) & 1;
            if value == 1 {
                shifted[target / 64] |= 1 << (target % 64);
            }
        }
    }
    Some(shifted)
}

fn bit_length(value: &Limbs, limbs: usize) -> usize {
    for index in (0..limbs).rev() {
        if value[index] != 0 {
            return index.saturating_mul(64).saturating_add(
                usize::try_from(64_u32.saturating_sub(value[index].leading_zeros())).unwrap_or(0),
            );
        }
    }
    0
}

fn write_scalar(curve: &Curve, value: &Limbs, output: &mut [u8]) -> Result<(), Error> {
    let wide_length = curve.limbs.saturating_mul(LIMB_BYTES);
    let mut wide = [0_u8; MAX_LIMBS * LIMB_BYTES];
    bigint::limbs_to_bytes(
        value,
        curve.limbs,
        wide.get_mut(..wide_length).ok_or(Error::Invariant)?,
    )?;
    let start = wide_length.saturating_sub(curve.coordinate_bytes);
    output.copy_from_slice(
        wide.get(start..start.saturating_add(curve.coordinate_bytes))
            .ok_or(Error::Invariant)?,
    );
    Ok(())
}

#[allow(clippy::unnecessary_wraps)]
fn reduce_scalar_limbs(value: &Limbs, curve: &Curve) -> Result<Limbs, Error> {
    let mut result = [0_u64; MAX_LIMBS];
    let mut one = [0_u64; MAX_LIMBS];
    one[0] = 1;
    let bits = curve.limbs.saturating_mul(64);
    for bit in (0..bits).rev() {
        bigint::double_mod(&mut result, &curve.n, curve.limbs);
        let limb = value.get(bit / 64).copied().unwrap_or(0);
        if (limb >> (bit % 64)) & 1 == 1 {
            result = bigint::add_mod(&result, &one, &curve.n, curve.limbs);
        }
    }
    Ok(result)
}

/// Verifies an ECDSA P-256 signature.
///
/// # Errors
///
/// Returns [`Error::UnsupportedKey`] for a malformed public key.
#[inline]
#[must_use = "the result must be handled"]
pub fn verify_p256(message: &[u8], r: &[u8], s: &[u8], public_key: &[u8]) -> Result<bool, Error> {
    verify_with_curve(
        &Curve::new(&P256_SPEC),
        message,
        r,
        s,
        public_key,
        P256_SPEC.hash,
    )
}

/// Verifies a P-256 signature over an already-computed SHA-256 digest.
///
/// # Errors
///
/// Returns [`Error::UnsupportedKey`] for a malformed public key.
#[inline]
#[must_use = "the result must be handled"]
pub fn verify_p256_digest(
    digest: &[u8],
    r: &[u8],
    s: &[u8],
    public_key: &[u8],
) -> Result<bool, Error> {
    verify_prehashed_with_curve(&Curve::new(&P256_SPEC), digest, r, s, public_key)
}

/// Verifies a P-256 signature with an explicit digest.
///
/// # Errors
///
/// Returns [`Error::UnsupportedKey`] for a malformed public key.
#[inline]
#[must_use = "the result must be handled"]
pub fn verify_p256_with_digest(
    message: &[u8],
    r: &[u8],
    s: &[u8],
    public_key: &[u8],
    digest: EcdsaDigest,
) -> Result<bool, Error> {
    verify_with_curve(
        &Curve::new(&P256_SPEC),
        message,
        r,
        s,
        public_key,
        digest.hash_kind(),
    )
}

/// Verifies an ECDSA P-384 signature.
///
/// # Errors
///
/// Returns [`Error::UnsupportedKey`] for a malformed public key.
#[inline]
#[must_use = "the result must be handled"]
pub fn verify_p384(message: &[u8], r: &[u8], s: &[u8], public_key: &[u8]) -> Result<bool, Error> {
    verify_with_curve(
        &Curve::new(&P384_SPEC),
        message,
        r,
        s,
        public_key,
        P384_SPEC.hash,
    )
}

/// Verifies a P-384 signature over an already-computed SHA-384 digest.
///
/// # Errors
///
/// Returns [`Error::UnsupportedKey`] for a malformed public key.
#[inline]
#[must_use = "the result must be handled"]
pub fn verify_p384_digest(
    digest: &[u8],
    r: &[u8],
    s: &[u8],
    public_key: &[u8],
) -> Result<bool, Error> {
    verify_prehashed_with_curve(&Curve::new(&P384_SPEC), digest, r, s, public_key)
}

/// Verifies a P-384 signature with an explicit digest.
///
/// # Errors
///
/// Returns [`Error::UnsupportedKey`] for a malformed public key.
#[inline]
#[must_use = "the result must be handled"]
pub fn verify_p384_with_digest(
    message: &[u8],
    r: &[u8],
    s: &[u8],
    public_key: &[u8],
    digest: EcdsaDigest,
) -> Result<bool, Error> {
    verify_with_curve(
        &Curve::new(&P384_SPEC),
        message,
        r,
        s,
        public_key,
        digest.hash_kind(),
    )
}

/// Verifies an ECDSA P-521 signature.
///
/// # Errors
///
/// Returns [`Error::UnsupportedKey`] for a malformed public key.
#[inline]
#[must_use = "the result must be handled"]
pub fn verify_p521(message: &[u8], r: &[u8], s: &[u8], public_key: &[u8]) -> Result<bool, Error> {
    verify_with_curve(
        &Curve::new(&P521_SPEC),
        message,
        r,
        s,
        public_key,
        P521_SPEC.hash,
    )
}

/// Verifies a P-521 signature over an already-computed SHA-512 digest.
///
/// # Errors
///
/// Returns [`Error::UnsupportedKey`] for a malformed public key.
#[inline]
#[must_use = "the result must be handled"]
pub fn verify_p521_digest(
    digest: &[u8],
    r: &[u8],
    s: &[u8],
    public_key: &[u8],
) -> Result<bool, Error> {
    verify_prehashed_with_curve(&Curve::new(&P521_SPEC), digest, r, s, public_key)
}

/// Verifies a P-521 signature with an explicit digest.
///
/// # Errors
///
/// Returns [`Error::UnsupportedKey`] for a malformed public key.
#[inline]
#[must_use = "the result must be handled"]
pub fn verify_p521_with_digest(
    message: &[u8],
    r: &[u8],
    s: &[u8],
    public_key: &[u8],
    digest: EcdsaDigest,
) -> Result<bool, Error> {
    verify_with_curve(
        &Curve::new(&P521_SPEC),
        message,
        r,
        s,
        public_key,
        digest.hash_kind(),
    )
}

/// Computes a P-256 ECDH public key as `0x04 || X || Y`.
///
/// # Errors
///
/// Returns [`Error::UnsupportedKey`] for an invalid secret.
#[inline]
#[must_use = "the result must be handled"]
pub fn ecdh_public_p256(secret: &[u8]) -> Result<[u8; 65], Error> {
    let mut output = [0_u8; 65];
    ecdh_public(&Curve::new(&P256_SPEC), secret, &mut output)?;
    Ok(output)
}

/// Computes the P-256 ECDH shared X coordinate.
///
/// # Errors
///
/// Returns [`Error::UnsupportedKey`] for an invalid secret or peer point.
#[inline]
#[must_use = "the result must be handled"]
pub fn ecdh_shared_p256(secret: &[u8], peer: &[u8]) -> Result<[u8; 32], Error> {
    let mut output = [0_u8; 32];
    ecdh_shared(&Curve::new(&P256_SPEC), secret, peer, &mut output)?;
    Ok(output)
}

/// Computes a P-384 ECDH public key as `0x04 || X || Y`.
///
/// # Errors
///
/// Returns [`Error::UnsupportedKey`] for an invalid secret.
#[inline]
#[must_use = "the result must be handled"]
pub fn ecdh_public_p384(secret: &[u8]) -> Result<[u8; 97], Error> {
    let mut output = [0_u8; 97];
    ecdh_public(&Curve::new(&P384_SPEC), secret, &mut output)?;
    Ok(output)
}

/// Computes the P-384 ECDH shared X coordinate.
///
/// # Errors
///
/// Returns [`Error::UnsupportedKey`] for an invalid secret or peer point.
#[inline]
#[must_use = "the result must be handled"]
pub fn ecdh_shared_p384(secret: &[u8], peer: &[u8]) -> Result<[u8; 48], Error> {
    let mut output = [0_u8; 48];
    ecdh_shared(&Curve::new(&P384_SPEC), secret, peer, &mut output)?;
    Ok(output)
}

/// Computes a P-521 ECDH public key as `0x04 || X || Y`.
///
/// # Errors
///
/// Returns [`Error::UnsupportedKey`] for an invalid secret.
#[inline]
#[must_use = "the result must be handled"]
pub fn ecdh_public_p521(secret: &[u8]) -> Result<[u8; 133], Error> {
    let mut output = [0_u8; 133];
    ecdh_public(&Curve::new(&P521_SPEC), secret, &mut output)?;
    Ok(output)
}

/// Computes the P-521 ECDH shared X coordinate.
///
/// # Errors
///
/// Returns [`Error::UnsupportedKey`] for an invalid secret or peer point.
#[inline]
#[must_use = "the result must be handled"]
pub fn ecdh_shared_p521(secret: &[u8], peer: &[u8]) -> Result<[u8; 66], Error> {
    let mut output = [0_u8; 66];
    ecdh_shared(&Curve::new(&P521_SPEC), secret, peer, &mut output)?;
    Ok(output)
}

fn verify_with_curve(
    curve: &Curve,
    message: &[u8],
    r: &[u8],
    s: &[u8],
    public_key: &[u8],
    digest: HashKind,
) -> Result<bool, Error> {
    let (hash, hash_length) = hash_message(digest, message);
    verify_prehashed_with_curve(
        curve,
        hash.get(..hash_length).ok_or(Error::Invariant)?,
        r,
        s,
        public_key,
    )
}

fn verify_prehashed_with_curve(
    curve: &Curve,
    hash: &[u8],
    r: &[u8],
    s: &[u8],
    public_key: &[u8],
) -> Result<bool, Error> {
    let public = parse_public_key(curve, public_key)?;
    if !on_curve(curve, public) {
        return Ok(false);
    }
    let Some(r) = scalar_strict(curve, r) else {
        return Ok(false);
    };
    let Some(s) = scalar_strict(curve, s) else {
        return Ok(false);
    };
    let Some(z) = scalar_reduced(curve, hash) else {
        return Ok(false);
    };

    let exponent = modulus_minus_two(curve, &curve.n)?;
    let s_inverse_plain = bigint::mod_pow_bytes(
        &s,
        &curve.n,
        exponent
            .get(..curve.limbs * LIMB_BYTES)
            .ok_or(Error::Invariant)?,
        curve.n_inverse,
        curve.limbs,
    );
    let s_inverse = bigint::mul_by_r(&s_inverse_plain, &curve.n, curve.limbs);
    let z_montgomery = bigint::mul_by_r(&z, &curve.n, curve.limbs);
    let r_montgomery = bigint::mul_by_r(&r, &curve.n, curve.limbs);

    let u1_montgomery = bigint::montgomery_mul(
        &z_montgomery,
        &s_inverse,
        &curve.n,
        curve.n_inverse,
        curve.limbs,
    );
    let u2_montgomery = bigint::montgomery_mul(
        &r_montgomery,
        &s_inverse,
        &curve.n,
        curve.n_inverse,
        curve.limbs,
    );
    let one = one_limbs();
    let u1 = bigint::montgomery_mul(&u1_montgomery, &one, &curve.n, curve.n_inverse, curve.limbs);
    let u2 = bigint::montgomery_mul(&u2_montgomery, &one, &curve.n, curve.n_inverse, curve.limbs);

    let point = mul_scalar(curve, &Point::generator(curve), &u1)
        .add(curve, mul_scalar(curve, &public, &u2));
    if point.is_infinity() {
        return Ok(false);
    }

    let Some(z_inverse) = field_inverse(curve, point.z) else {
        return Ok(false);
    };
    let mut x_bytes = [0_u8; COORDINATE_BYTES_MAX];
    let x_output = x_bytes
        .get_mut(..curve.coordinate_bytes)
        .ok_or(Error::Invariant)?;
    point
        .x
        .mul(curve, z_inverse.square(curve))
        .to_bytes(curve, x_output)?;
    let Some(x) = scalar_reduced(curve, x_output) else {
        return Ok(false);
    };
    Ok(equal_limbs(&x, &r))
}

fn ecdh_public(curve: &Curve, secret: &[u8], output: &mut [u8]) -> Result<(), Error> {
    let scalar = scalar_reduced(curve, secret).ok_or(Error::UnsupportedKey)?;
    if is_zero_limbs(&scalar) {
        return Err(Error::UnsupportedKey);
    }
    let point = mul_scalar_ct(curve, &Point::generator(curve), &scalar);
    write_public_point(curve, point, output)
}

fn ecdh_shared(curve: &Curve, secret: &[u8], peer: &[u8], output: &mut [u8]) -> Result<(), Error> {
    let scalar = scalar_reduced(curve, secret).ok_or(Error::UnsupportedKey)?;
    if is_zero_limbs(&scalar) {
        return Err(Error::UnsupportedKey);
    }
    let peer = parse_public_key(curve, peer)?;
    if !on_curve(curve, peer) {
        return Err(Error::UnsupportedKey);
    }
    let point = mul_scalar_ct(curve, &peer, &scalar);
    if point.is_infinity() {
        return Err(Error::UnsupportedKey);
    }
    let Some(z_inverse) = field_inverse(curve, point.z) else {
        return Err(Error::UnsupportedKey);
    };
    let x = point.x.mul(curve, z_inverse.square(curve));
    x.to_bytes(curve, output)
}

fn write_public_point(curve: &Curve, point: Point, output: &mut [u8]) -> Result<(), Error> {
    if point.is_infinity() {
        return Err(Error::UnsupportedKey);
    }
    let Some(z_inverse) = field_inverse(curve, point.z) else {
        return Err(Error::UnsupportedKey);
    };
    let z2 = z_inverse.square(curve);
    let x = point.x.mul(curve, z2);
    let y = point.y.mul(curve, z2.mul(curve, z_inverse));
    let expected = 1_usize
        .checked_add(
            curve
                .coordinate_bytes
                .checked_mul(2)
                .ok_or(Error::LengthOverflow)?,
        )
        .ok_or(Error::LengthOverflow)?;
    if output.len() != expected {
        return Err(Error::OutputTooSmall);
    }
    if let Some(slot) = output.first_mut() {
        *slot = 4;
    }
    x.to_bytes(
        curve,
        output
            .get_mut(1..1 + curve.coordinate_bytes)
            .ok_or(Error::Invariant)?,
    )?;
    y.to_bytes(
        curve,
        output
            .get_mut(1 + curve.coordinate_bytes..expected)
            .ok_or(Error::Invariant)?,
    )
}

fn is_zero_limbs(limbs: &Limbs) -> bool {
    bigint::is_zero(limbs, MAX_LIMBS)
}

fn mul_scalar_ct(curve: &Curve, point: &Point, scalar: &Limbs) -> Point {
    let mut r0 = Point::infinity();
    let mut r1 = *point;
    let bit_count = curve.limbs.saturating_mul(64);
    for index in (0..bit_count).rev() {
        let limb = scalar.get(index / 64).copied().unwrap_or(0);
        let bit = (limb >> (index % 64)) & 1;
        conditional_swap(&mut r0, &mut r1, bit);
        r1 = r0.add(curve, r1);
        r0 = r0.double(curve);
        conditional_swap(&mut r0, &mut r1, bit);
    }
    r0
}

fn conditional_swap(left: &mut Point, right: &mut Point, swap: u64) {
    let mask = 0_u64.wrapping_sub(swap & 1);
    swap_field(&mut left.x, &mut right.x, mask);
    swap_field(&mut left.y, &mut right.y, mask);
    swap_field(&mut left.z, &mut right.z, mask);
}

fn swap_field(left: &mut Field, right: &mut Field, mask: u64) {
    for (a, b) in left.0.iter_mut().zip(right.0.iter_mut()) {
        let value = (*a ^ *b) & mask;
        *a ^= value;
        *b ^= value;
    }
}

fn parse_public_key(curve: &Curve, bytes: &[u8]) -> Result<Point, Error> {
    let expected = 1_usize
        .checked_add(
            curve
                .coordinate_bytes
                .checked_mul(2)
                .ok_or(Error::LengthOverflow)?,
        )
        .ok_or(Error::LengthOverflow)?;
    if bytes.len() != expected || bytes.first().copied() != Some(4) {
        return Err(Error::UnsupportedKey);
    }
    let x = bytes
        .get(1..1 + curve.coordinate_bytes)
        .and_then(|slice| Field::from_bytes(curve, slice))
        .ok_or(Error::UnsupportedKey)?;
    let y = bytes
        .get(1 + curve.coordinate_bytes..expected)
        .and_then(|slice| Field::from_bytes(curve, slice))
        .ok_or(Error::UnsupportedKey)?;
    Ok(Point::from_affine(curve, x, y))
}

fn on_curve(curve: &Curve, point: Point) -> bool {
    let three = Field::from_u64(curve, 3);
    point.y.square(curve).equals(
        point
            .x
            .square(curve)
            .mul(curve, point.x)
            .sub(curve, three.mul(curve, point.x))
            .add(curve, curve.b),
    )
}

fn mul_scalar(curve: &Curve, point: &Point, scalar: &Limbs) -> Point {
    let mut result = Point::infinity();
    let mut addend = *point;
    for &limb in scalar.iter().take(curve.limbs) {
        for bit in 0..64 {
            if (limb >> bit) & 1 == 1 {
                result = result.add(curve, addend);
            }
            addend = addend.double(curve);
        }
    }
    result
}

fn field_inverse(curve: &Curve, value: Field) -> Option<Field> {
    if value.is_zero() {
        return None;
    }
    let plain = value.to_plain(curve);
    let exponent = modulus_minus_two(curve, &curve.p).ok()?;
    let inverse_plain = bigint::mod_pow_bytes(
        &plain,
        &curve.p,
        exponent.get(..curve.limbs * LIMB_BYTES)?,
        curve.p_inverse,
        curve.limbs,
    );
    Some(Field::from_plain(curve, &inverse_plain))
}

fn scalar_bytes(bytes: &[u8]) -> &[u8] {
    let mut start = 0_usize;
    while start.saturating_add(1) < bytes.len() && bytes.get(start) == Some(&0) {
        start = start.saturating_add(1);
    }
    bytes.get(start..).unwrap_or(&[])
}

fn scalar_strict(curve: &Curve, bytes: &[u8]) -> Option<Limbs> {
    let bytes = scalar_bytes(bytes);
    let mut limbs = [0_u64; MAX_LIMBS];
    let count = bigint::bytes_to_limbs(bytes, &mut limbs).ok()?;
    if count > curve.limbs
        || bigint::is_zero(&limbs, curve.limbs)
        || !bigint::less_than(&limbs, &curve.n, curve.limbs)
    {
        return None;
    }
    Some(limbs)
}

fn scalar_reduced(curve: &Curve, bytes: &[u8]) -> Option<Limbs> {
    let bytes = scalar_bytes(bytes);
    let mut limbs = [0_u64; MAX_LIMBS];
    let count = bigint::bytes_to_limbs(bytes, &mut limbs).ok()?;
    if count > curve.limbs {
        return None;
    }
    if !bigint::less_than(&limbs, &curve.n, curve.limbs) {
        bigint::sub_mod_assign(&mut limbs, &curve.n, curve.limbs);
    }
    Some(limbs)
}

fn hash_message(kind: HashKind, message: &[u8]) -> ([u8; 64], usize) {
    let mut output = [0_u8; 64];
    match kind {
        HashKind::Sha256 => {
            let digest = sha256(message);
            output[..32].copy_from_slice(&digest);
            (output, 32)
        }
        HashKind::Sha384 => {
            let digest = sha384(message);
            output[..48].copy_from_slice(&digest);
            (output, 48)
        }
        HashKind::Sha512 => {
            let digest = sha512(message);
            output[..64].copy_from_slice(&digest);
            (output, 64)
        }
    }
}

fn modulus_minus_two(
    curve: &Curve,
    modulus: &Limbs,
) -> Result<[u8; MAX_LIMBS * LIMB_BYTES], Error> {
    let mut limbs = *modulus;
    let mut borrow = 2_u64;
    for slot in limbs.iter_mut().take(curve.limbs) {
        let (difference, next_borrow) = slot.overflowing_sub(borrow);
        *slot = difference;
        borrow = u64::from(next_borrow);
        if borrow == 0 {
            break;
        }
    }
    if borrow != 0 {
        return Err(Error::Invariant);
    }
    let mut output = [0_u8; MAX_LIMBS * LIMB_BYTES];
    let length = curve
        .limbs
        .checked_mul(LIMB_BYTES)
        .ok_or(Error::LengthOverflow)?;
    bigint::limbs_to_bytes(
        &limbs,
        curve.limbs,
        output.get_mut(..length).ok_or(Error::Invariant)?,
    )?;
    Ok(output)
}

fn field_from_plain(p: &Limbs, limbs: usize, bytes: &[u8]) -> Field {
    let plain = parse_limbs(bytes);
    Field(bigint::mul_by_r(&plain, p, limbs))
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

fn equal_limbs(left: &Limbs, right: &Limbs) -> bool {
    left.iter()
        .zip(right.iter())
        .all(|(left, right)| left == right)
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

    use super::{
        Curve, P256_SPEC, P384_SPEC, P521_SPEC, Point, ecdh_public_p256, ecdh_public_p384,
        ecdh_public_p521, ecdh_shared_p256, ecdh_shared_p384, ecdh_shared_p521, on_curve,
        sign_p256, sign_p384, sign_p521, verify_p256, verify_p384, verify_p521,
    };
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

    const MESSAGE: &[u8] = b"sk3w3r ecdsa curve test message";

    fn public_256() -> Vec<u8> {
        hex_bytes(concat!(
            "04d0458ae7c17a8760424782c45428116ee17f099f9be5ea4be70be342a53b2b",
            "bf268acd89533bf7a2f23f7810a245b97473cabac5841d518c47be4068d75989b3"
        ))
    }

    fn r_256() -> Vec<u8> {
        hex_bytes("7251f68f5f6f1e4708cdf470f8dcba75a436ae3bf58f250e7c9b741820ba4d49")
    }

    fn s_256() -> Vec<u8> {
        hex_bytes("c35f7c30ca09e8d5f82c8c97143416a279ae76f172b1a29e3dd8537b18763083")
    }

    fn public_384() -> Vec<u8> {
        hex_bytes(concat!(
            "047120bd6892471c916fffccc06b0db650b579249c718b13ea643b2d0f630bbe",
            "934f881df82841bb49701e0d76426139e7f9d51262ea156e0413fdfde1989b61",
            "249914d2994f7ed777ed809cfb270b20dbc4723458ff3c4e1011222b5f9d8e8a25"
        ))
    }

    fn r_384() -> Vec<u8> {
        hex_bytes(
            "334470f70afe121ad9544edc00f526ed862ab7363647be54a19287e0aef6165acdf80d5e65591fa872b22ff1c20b07a4",
        )
    }

    fn s_384() -> Vec<u8> {
        hex_bytes(
            "41bf6ad6886ea05b4514b9a23ae5f432d8ba331fb6089197307e498e3f352154e212f675991807c62577cb43f54a5747",
        )
    }

    fn public_521() -> Vec<u8> {
        hex_bytes(concat!(
            "04015859c2ac6965529a379086e5d118b4848aa16c1568af4fd0059a844cf414",
            "8a915ab1f2bcbcafd2696c60616fc46988cc2494d3cae6a1c275ea5d5abf1151",
            "af9d1a00f9fa3ccdf3723ac37cc08f82ee66d013f9f256d219e713725148bbca",
            "8860b83fa500dbce4d4b62953140bc40def6680bd960f249ab6f31b6a15f9cdd",
            "422088f2a0"
        ))
    }

    fn r_521() -> Vec<u8> {
        hex_bytes(
            "22dc4b73eec86a9263386961a98730fd8e9be362173c44933e20edc2e7f878691654f5b2035b3664739a658ff934d24164e348959da2e8fdb716e5c11701adfd49",
        )
    }

    fn s_521() -> Vec<u8> {
        hex_bytes(
            "d6fc6cd67a4d81ffb90ad90403c0ca339e16b4cabaec1452652183e1ea05e5bdd584f95e76d5d871cd6eadee3a74833ac434f8e233c6d4162bd1547928a49c3d99",
        )
    }

    #[test]
    fn matches_rfc5903_p256_ecdh_vectors() {
        let private = hex_bytes("c88f01f510d9ac3f70a292daa2316de544e9aab8afe84049c62a9c57862d1433");
        let peer = hex_bytes(
            "04d12dfb5289c8d4f81208b70270398c342296970a0bccb74c736fc7554494bf6356fbf3ca366cc23e8157854c13c58d6aac23f046ada30f8353e74f33039872ab",
        );
        let public = hex_bytes(
            "04dad0b65394221cf9b051e1feca5787d098dfe637fc90b9ef945d0c37725811805271a0461cdb8252d61f1c456fa3e59ab1f45b33accf5f58389e0577b8990bb3",
        );
        let shared = hex_bytes("d6840f6b42f6edafd13116e0e12565202fef8e9ece7dce03812464d04b9442de");
        assert_eq!(
            ecdh_public_p256(&private).expect("public").as_slice(),
            public.as_slice()
        );
        assert_eq!(
            ecdh_shared_p256(&private, &peer)
                .expect("shared")
                .as_slice(),
            shared.as_slice()
        );
    }

    #[test]
    fn matches_rfc5903_p384_ecdh_vectors() {
        let private = hex_bytes(
            "099f3c7034d4a2c699884d73a375a67f7624ef7c6b3c0f160647b67414dce655e35b538041e649ee3faef896783ab194",
        );
        let peer = hex_bytes(
            "04e558dbef53eecde3d3fccfc1aea08a89a987475d12fd950d83cfa41732bc509d0d1ac43a0336def96fda41d0774a3571dcfbec7aacf3196472169e838430367f66eebe3c6e70c416dd5f0c68759dd1fff83fa40142209dff5eaad96db9e6386c",
        );
        let public = hex_bytes(
            "04667842d7d180ac2cde6f74f37551f55755c7645c20ef73e31634fe72b4c55ee6de3ac808acb4bdb4c88732aee95f41aa9482ed1fc0eeb9cafc4984625ccfc23f65032149e0e144ada024181535a0f38eeb9fcff3c2c947dae69b4c634573a81c",
        );
        let shared = hex_bytes(
            "11187331c279962d93d604243fd592cb9d0a926f422e47187521287e7156c5c4d603135569b9e9d09cf5d4a270f59746",
        );
        assert_eq!(
            ecdh_public_p384(&private).expect("public").as_slice(),
            public.as_slice()
        );
        assert_eq!(
            ecdh_shared_p384(&private, &peer)
                .expect("shared")
                .as_slice(),
            shared.as_slice()
        );
    }

    #[test]
    fn matches_rfc5903_p521_ecdh_vectors() {
        let private = hex_bytes(
            "0037ade9319a89f4dabdb3ef411aaccca5123c61acab57b5393dce47608172a095aa85a30fe1c2952c6771d937ba9777f5957b2639bab072462f68c27a57382d4a52",
        );
        let peer = hex_bytes(
            "0400d0b3975ac4b799f5bea16d5e13e9af971d5e9b984c9f39728b5e5739735a219b97c356436adc6e95bb0352f6be64a6c2912d4ef2d0433ced2b6171640012d9460f015c68226383956e3bd066e797b623c27ce0eac2f551a10c2c724d9852077b87220b6536c5c408a1d2aebb8e86d678ae49cb57091f4732296579ab44fcd17f0fc56a",
        );
        let public = hex_bytes(
            "040015417e84dbf28c0ad3c278713349dc7df153c897a1891bd98bab4357c9ecbee1e3bf42e00b8e380aeae57c2d107564941885942af5a7f4601723c4195d176ced3e017cae20b6641d2eeb695786d8c946146239d099e18e1d5a514c739d7cb4a10ad8a788015ac405d7799dc75e7b7d5b6cf2261a6a7f1507438bf01beb6ca3926f9582",
        );
        let shared = hex_bytes(
            "01144c7d79ae6956bc8edb8e7c787c4521cb086fa64407f97894e5e6b2d79b04d1427e73ca4baa240a34786859810c06b3c715a3a8cc3151f2bee417996d19f3ddea",
        );
        assert_eq!(
            ecdh_public_p521(&private).expect("public").as_slice(),
            public.as_slice()
        );
        assert_eq!(
            ecdh_shared_p521(&private, &peer)
                .expect("shared")
                .as_slice(),
            shared.as_slice()
        );
    }

    #[test]
    fn rejects_invalid_ecdh_inputs() {
        assert!(ecdh_public_p256(&[0_u8; 32]).is_err());
        assert!(ecdh_shared_p256(&[0_u8; 32], &[4_u8; 65]).is_err());
        assert!(ecdh_shared_p256(&[1_u8; 32], &[0_u8; 65]).is_err());
        assert!(ecdh_shared_p256(&[1_u8; 32], &[4_u8; 64]).is_err());
        assert!(ecdh_public_p384(&[0_u8; 48]).is_err());
        assert!(ecdh_shared_p384(&[1_u8; 48], &[4_u8; 97]).is_err());
        assert!(ecdh_public_p521(&[0_u8; 66]).is_err());
        assert!(ecdh_shared_p521(&[1_u8; 66], &[4_u8; 133]).is_err());
    }

    #[test]
    fn ecdsa_nonce_is_nonzero() {
        let curve = Curve::new(&P256_SPEC);
        let secret = [0x11_u8; 32];
        let private = super::scalar_strict(&curve, &secret).expect("private");
        let (digest, length) = super::hash_message(curve.hash, b"sk3w3r ecdsa sign");
        let nonce =
            super::deterministic_nonce(&curve, &private, digest.get(..length).expect("digest"))
                .expect("nonce");
        assert!(!super::is_zero_limbs(&nonce));
        let point = super::mul_scalar_ct(&curve, &Point::generator(&curve), &nonce);
        assert!(!point.is_infinity());
    }

    #[test]
    fn signs_rfc6979_p256_vector() {
        let secret = hex_bytes("c9afa9d845ba75166b5c215767b1d6934e50c3db36e89b127b8a622b120f6721");
        let secret: [u8; 32] = secret.try_into().expect("secret");
        let signature = sign_p256(&secret, b"sample").expect("sign");
        let r = hex_bytes("efd48b2aacb6a8fd1140dd9cd45e81d69d2c877b56aaf991c34d0ea84eaf3716");
        let s = hex_bytes("f7cb1c942d657c41d436c7a1b6e29f65f3e900dbb9aff4064dc4ab2f843acda8");
        assert_eq!(signature.get(..32), Some(r.as_slice()));
        assert_eq!(signature.get(32..), Some(s.as_slice()));
        let public = ecdh_public_p256(&secret).expect("public");
        assert_eq!(verify_p256(b"sample", &r, &s, &public), Ok(true));
    }

    #[test]
    fn signs_and_verifies_for_all_curves() {
        let secret256 = [0x11_u8; 32];
        let signature = sign_p256(&secret256, b"sk3w3r ecdsa sign").expect("p256");
        let public = ecdh_public_p256(&secret256).expect("p256 public");
        assert_eq!(
            verify_p256(
                b"sk3w3r ecdsa sign",
                signature.get(..32).unwrap_or(&[]),
                signature.get(32..).unwrap_or(&[]),
                &public,
            ),
            Ok(true)
        );
        let secret384 = [0x22_u8; 48];
        let signature = sign_p384(&secret384, b"sk3w3r ecdsa sign").expect("p384");
        let public = ecdh_public_p384(&secret384).expect("p384 public");
        assert_eq!(
            verify_p384(
                b"sk3w3r ecdsa sign",
                signature.get(..48).unwrap_or(&[]),
                signature.get(48..).unwrap_or(&[]),
                &public,
            ),
            Ok(true)
        );
        let mut secret521 = [0x33_u8; 66];
        secret521[0] = 1;
        let signature = sign_p521(&secret521, b"sk3w3r ecdsa sign").expect("p521");
        let public = ecdh_public_p521(&secret521).expect("p521 public");
        assert_eq!(
            verify_p521(
                b"sk3w3r ecdsa sign",
                signature.get(..66).unwrap_or(&[]),
                signature.get(66..).unwrap_or(&[]),
                &public,
            ),
            Ok(true)
        );
    }

    #[test]
    fn ecdh_agreement_matches_for_all_curves() {
        let (a256, b256) = ([0x11_u8; 32], [0x22_u8; 32]);
        let public_a = ecdh_public_p256(&a256).expect("public a");
        let public_b = ecdh_public_p256(&b256).expect("public b");
        assert_eq!(
            ecdh_shared_p256(&a256, &public_b).expect("shared a"),
            ecdh_shared_p256(&b256, &public_a).expect("shared b")
        );

        let (a384, b384) = ([0x33_u8; 48], [0x44_u8; 48]);
        let public_a = ecdh_public_p384(&a384).expect("public a");
        let public_b = ecdh_public_p384(&b384).expect("public b");
        assert_eq!(
            ecdh_shared_p384(&a384, &public_b).expect("shared a"),
            ecdh_shared_p384(&b384, &public_a).expect("shared b")
        );

        let (a521, b521) = ([0x55_u8; 66], [0x66_u8; 66]);
        let public_a = ecdh_public_p521(&a521).expect("public a");
        let public_b = ecdh_public_p521(&b521).expect("public b");
        assert_eq!(
            ecdh_shared_p521(&a521, &public_b).expect("shared a"),
            ecdh_shared_p521(&b521, &public_a).expect("shared b")
        );
    }

    #[test]
    fn generators_are_on_their_curves() {
        for spec in [&P256_SPEC, &P384_SPEC, &P521_SPEC] {
            let curve = Curve::new(spec);
            assert!(on_curve(&curve, Point::generator(&curve)));
        }
    }

    #[test]
    fn verifies_p256_signature() {
        assert_eq!(
            verify_p256(MESSAGE, &r_256(), &s_256(), &public_256()),
            Ok(true)
        );
    }

    #[test]
    fn verifies_p384_signature() {
        assert_eq!(
            verify_p384(MESSAGE, &r_384(), &s_384(), &public_384()),
            Ok(true)
        );
    }

    #[test]
    fn verifies_p521_signature() {
        assert_eq!(
            verify_p521(MESSAGE, &r_521(), &s_521(), &public_521()),
            Ok(true)
        );
    }

    #[test]
    fn rejects_modified_inputs() {
        assert_eq!(
            verify_p384(b"different message", &r_384(), &s_384(), &public_384()),
            Ok(false)
        );
        let mut modified = s_521();
        modified[0] ^= 1;
        assert_eq!(
            verify_p521(MESSAGE, &r_521(), &modified, &public_521()),
            Ok(false)
        );
    }

    #[test]
    fn rejects_zero_and_oversized_scalars() {
        assert_eq!(
            verify_p256(MESSAGE, &[0], &s_256(), &public_256()),
            Ok(false)
        );
        let oversized = [0xff_u8; 67];
        assert_eq!(
            verify_p521(MESSAGE, &oversized, &s_521(), &public_521()),
            Ok(false)
        );
    }

    #[test]
    fn rejects_unsupported_public_keys() {
        assert_eq!(
            verify_p256(MESSAGE, &r_256(), &s_256(), &[0x04, 0x01]),
            Err(Error::UnsupportedKey)
        );
        assert_eq!(
            verify_p384(MESSAGE, &r_384(), &s_384(), &[0x02; 97]),
            Err(Error::UnsupportedKey)
        );
    }
    #[test]
    fn accepts_mpint_leading_zero_scalars() {
        let curve = Curve::new(&P256_SPEC);
        let mut scalar = [0_u8; 32];
        scalar[31] = 1;
        let mut padded = [0_u8; 33];
        padded[1..].copy_from_slice(&scalar);
        assert!(super::scalar_strict(&curve, &scalar).is_some());
        assert!(super::scalar_strict(&curve, &padded).is_some());
        assert!(super::scalar_reduced(&curve, &padded).is_some());
    }
}
