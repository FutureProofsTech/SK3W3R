//! X25519 Diffie-Hellman (RFC 7748).
//!
//! Field elements use five 51-bit limbs. All intermediate products are bounded
//! by the 128-bit accumulator width, so the arithmetic below cannot overflow.
//! Scalar bits are consumed by a constant-time Montgomery ladder with
//! branchless conditional swaps.

#![allow(clippy::arithmetic_side_effects)] // Bounded limb arithmetic fits in u128 by construction.
#![allow(clippy::many_single_char_names)] // Mathematical field and ladder names follow RFC 7748.

const MASK: u64 = (1_u64 << 51) - 1;
const MASK128: u128 = (1_u128 << 51) - 1;
const A24: u64 = 121_665;

const EXPONENT: [u8; 32] = [
    0xeb, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff,
    0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0x7f,
];

#[derive(Clone, Copy, Debug)]
struct Field([u64; 5]);

impl Field {
    const ZERO: Self = Self([0; 5]);
    const ONE: Self = Self([1, 0, 0, 0, 0]);

    fn from_bytes(bytes: &[u8; 32]) -> Self {
        let mut limbs = [0_u64; 5];
        for (index, limb) in limbs.iter_mut().enumerate() {
            *limb = load_bits(bytes, index.saturating_mul(51));
        }
        Self(limbs)
    }

    fn to_bytes(self) -> [u8; 32] {
        let [mut l0, mut l1, mut l2, mut l3, mut l4] = Self::carry(self.0);

        // q is one exactly when the value is >= p, using the identity
        // p = 2^255 - 19. Adding 19 then discarding the 2^255 carry reduces
        // the value into [0, p).
        let mut q = l0.wrapping_add(19) >> 51;
        q = l1.wrapping_add(q) >> 51;
        q = l2.wrapping_add(q) >> 51;
        q = l3.wrapping_add(q) >> 51;
        q = l4.wrapping_add(q) >> 51;
        l0 = l0.wrapping_add(q.wrapping_mul(19));

        let mut carry = l0 >> 51;
        l0 &= MASK;
        l1 = l1.wrapping_add(carry);
        carry = l1 >> 51;
        l1 &= MASK;
        l2 = l2.wrapping_add(carry);
        carry = l2 >> 51;
        l2 &= MASK;
        l3 = l3.wrapping_add(carry);
        carry = l3 >> 51;
        l3 &= MASK;
        l4 = l4.wrapping_add(carry);
        l4 &= MASK;

        let limbs = [l0, l1, l2, l3, l4];
        let mut output = [0_u8; 32];
        for (index, limb) in limbs.iter().enumerate() {
            let offset = index.saturating_mul(51);
            for bit in 0..51 {
                if (limb >> bit) & 1 == 1 {
                    let position = offset.saturating_add(bit);
                    let shift = u32::try_from(position % 8).unwrap_or(0);
                    if let Some(byte) = output.get_mut(position / 8) {
                        if let Some(mask) = 1_u8.checked_shl(shift) {
                            *byte |= mask;
                        }
                    }
                }
            }
        }
        output
    }

    const fn carry(limbs: [u64; 5]) -> [u64; 5] {
        let [mut l0, mut l1, mut l2, mut l3, mut l4] = limbs;
        l1 = l1.wrapping_add(l0 >> 51);
        l0 &= MASK;
        l2 = l2.wrapping_add(l1 >> 51);
        l1 &= MASK;
        l3 = l3.wrapping_add(l2 >> 51);
        l2 &= MASK;
        l4 = l4.wrapping_add(l3 >> 51);
        l3 &= MASK;
        l0 = l0.wrapping_add((l4 >> 51).wrapping_mul(19));
        l4 &= MASK;
        l1 = l1.wrapping_add(l0 >> 51);
        l0 &= MASK;
        [l0, l1, l2, l3, l4]
    }

    fn add(self, other: &Self) -> Self {
        let mut limbs = [0_u64; 5];
        for (slot, (left, right)) in limbs.iter_mut().zip(self.0.iter().zip(other.0.iter())) {
            *slot = left.wrapping_add(*right);
        }
        Self(Self::carry(limbs))
    }

    const fn sub(self, other: &Self) -> Self {
        let [a0, a1, a2, a3, a4] = self.0;
        let [b0, b1, b2, b3, b4] = other.0;
        let limbs = [
            a0.wrapping_add(0x000f_ffff_ffff_ffda).wrapping_sub(b0),
            a1.wrapping_add(0x000f_ffff_ffff_fffe).wrapping_sub(b1),
            a2.wrapping_add(0x000f_ffff_ffff_fffe).wrapping_sub(b2),
            a3.wrapping_add(0x000f_ffff_ffff_fffe).wrapping_sub(b3),
            a4.wrapping_add(0x000f_ffff_ffff_fffe).wrapping_sub(b4),
        ];
        Self(Self::carry(limbs))
    }

    fn mul(self, other: &Self) -> Self {
        let [a0, a1, a2, a3, a4] = self.0;
        let [b0, b1, b2, b3, b4] = other.0;
        let a0 = u128::from(a0);
        let a1 = u128::from(a1);
        let a2 = u128::from(a2);
        let a3 = u128::from(a3);
        let a4 = u128::from(a4);
        let b0 = u128::from(b0);
        let b1 = u128::from(b1);
        let b2 = u128::from(b2);
        let b3 = u128::from(b3);
        let b4 = u128::from(b4);
        let b1_19 = b1.wrapping_mul(19);
        let b2_19 = b2.wrapping_mul(19);
        let b3_19 = b3.wrapping_mul(19);
        let b4_19 = b4.wrapping_mul(19);

        let mut c0 = a0.wrapping_mul(b0)
            + a1.wrapping_mul(b4_19)
            + a2.wrapping_mul(b3_19)
            + a3.wrapping_mul(b2_19)
            + a4.wrapping_mul(b1_19);
        let mut c1 = a0.wrapping_mul(b1)
            + a1.wrapping_mul(b0)
            + a2.wrapping_mul(b4_19)
            + a3.wrapping_mul(b3_19)
            + a4.wrapping_mul(b2_19);
        let mut c2 = a0.wrapping_mul(b2)
            + a1.wrapping_mul(b1)
            + a2.wrapping_mul(b0)
            + a3.wrapping_mul(b4_19)
            + a4.wrapping_mul(b3_19);
        let mut c3 = a0.wrapping_mul(b3)
            + a1.wrapping_mul(b2)
            + a2.wrapping_mul(b1)
            + a3.wrapping_mul(b0)
            + a4.wrapping_mul(b4_19);
        let mut c4 = a0.wrapping_mul(b4)
            + a1.wrapping_mul(b3)
            + a2.wrapping_mul(b2)
            + a3.wrapping_mul(b1)
            + a4.wrapping_mul(b0);

        let mut carry = c0 >> 51;
        c0 &= MASK128;
        c1 = c1.wrapping_add(carry);
        carry = c1 >> 51;
        c1 &= MASK128;
        c2 = c2.wrapping_add(carry);
        carry = c2 >> 51;
        c2 &= MASK128;
        c3 = c3.wrapping_add(carry);
        carry = c3 >> 51;
        c3 &= MASK128;
        c4 = c4.wrapping_add(carry);
        carry = c4 >> 51;
        c4 &= MASK128;
        c0 = c0.wrapping_add(carry.wrapping_mul(19));
        carry = c0 >> 51;
        c0 &= MASK128;
        c1 = c1.wrapping_add(carry);

        let limbs = [
            u64::try_from(c0).unwrap_or(0),
            u64::try_from(c1).unwrap_or(0),
            u64::try_from(c2).unwrap_or(0),
            u64::try_from(c3).unwrap_or(0),
            u64::try_from(c4).unwrap_or(0),
        ];
        Self(Self::carry(limbs))
    }

    fn square(self) -> Self {
        self.mul(&self)
    }

    fn invert(self) -> Self {
        let mut result = Self::ONE;
        for &byte in EXPONENT.iter().rev() {
            for bit in (0..8_u32).rev() {
                result = result.square();
                if (byte >> bit) & 1 == 1 {
                    result = result.mul(&self);
                }
            }
        }
        result
    }

    fn cswap(left: &mut Self, right: &mut Self, swap: u64) {
        let mask = 0_u64.wrapping_sub(swap);
        for (a, b) in left.0.iter_mut().zip(right.0.iter_mut()) {
            let difference = mask & (*a ^ *b);
            *a ^= difference;
            *b ^= difference;
        }
    }
}

/// Computes the `X25519` scalar multiplication of `scalar` by `u`.
///
/// The high bit of `u` is masked as required by RFC 7748.
#[inline]
#[must_use]
pub fn x25519(scalar: &[u8; 32], u: &[u8; 32]) -> [u8; 32] {
    let mut clamped = *scalar;
    if let Some(byte) = clamped.get_mut(0) {
        *byte &= 0x00f8;
    }
    if let Some(byte) = clamped.get_mut(31) {
        *byte &= 127;
        *byte |= 64;
    }

    let x1 = Field::from_bytes(u);
    let mut x2 = Field::ONE;
    let mut z2 = Field::ZERO;
    let mut x3 = x1;
    let mut z3 = Field::ONE;
    let mut swap = 0_u64;

    for bit in (0..255_u32).rev() {
        let byte = clamped
            .get(usize::try_from(bit / 8).unwrap_or(0))
            .copied()
            .unwrap_or(0);
        let kt = u64::from((byte >> (bit % 8)) & 1);
        swap ^= kt;
        Field::cswap(&mut x2, &mut x3, swap);
        Field::cswap(&mut z2, &mut z3, swap);
        swap = kt;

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
        z2 = e.mul(&aa.add(&e.mul(&Field([A24, 0, 0, 0, 0]))));
    }

    Field::cswap(&mut x2, &mut x3, swap);
    Field::cswap(&mut z2, &mut z3, swap);
    x2.mul(&z2.invert()).to_bytes()
}

fn load_bits(bytes: &[u8; 32], offset: usize) -> u64 {
    let mut value = 0_u64;
    for bit in 0..51 {
        let position = offset.saturating_add(bit);
        let byte = bytes.get(position / 8).copied().unwrap_or(0);
        let set = (byte >> (position % 8)) & 1;
        value |= u64::from(set) << bit;
    }
    value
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

    use super::x25519;
    use core::fmt::Write as _;
    use std::string::String;

    fn hex(bytes: &[u8]) -> String {
        let mut output = String::new();
        for byte in bytes {
            let _ = write!(output, "{byte:02x}");
        }
        output
    }

    fn bytes(hex_text: &str) -> [u8; 32] {
        let mut output = [0_u8; 32];
        let mut index = 0_usize;
        while index < 32 {
            let start = index.saturating_mul(2);
            let end = start.saturating_add(2);
            let Some(pair) = hex_text.get(start..end) else {
                break;
            };
            let Ok(byte) = u8::from_str_radix(pair, 16) else {
                break;
            };
            output[index] = byte;
            index += 1;
        }
        output
    }

    #[test]
    fn matches_rfc_7748_vectors() {
        let scalar = bytes("a546e36bf0527c9d3b16154b82465edd62144c0ac1fc5a18506a2244ba449ac4");
        let point = bytes("e6db6867583030db3594c1a424b15f7c726624ec26b3353b10a903a6d0ab1c4c");
        assert_eq!(
            hex(&x25519(&scalar, &point)),
            "c3da55379de9c6908e94ea4df28d084f32eccf03491c71f754b4075577a28552"
        );

        let scalar = bytes("4b66e9d4d1b4673c5ad22691957d6af5c11b6421e0ea01d42ca4169e7918ba0d");
        let point = bytes("e5210f12786811d3f4b7959d0538ae2c31dbe7106fc03c3efc4cd549c715a493");
        assert_eq!(
            hex(&x25519(&scalar, &point)),
            "95cbde9476e8907d7aade45cb4b873f88b595a68799fa152e6f8f7647aac7957"
        );
    }

    #[test]
    fn derives_rfc_7748_public_key() {
        let scalar = bytes("77076d0a7318a57d3c16c17251b26645df4c2f87ebc0992ab177fba51db92c2a");
        let base = bytes("0900000000000000000000000000000000000000000000000000000000000000");
        assert_eq!(
            hex(&x25519(&scalar, &base)),
            "8520f0098930a754748b7ddcb43ef75a0dbf3a0d26381af4eba4a98eaa9b4e6a"
        );
    }

    #[test]
    fn shared_secrets_agree() {
        let alice = bytes("77076d0a7318a57d3c16c17251b26645df4c2f87ebc0992ab177fba51db92c2a");
        let bob = bytes("5dab087e624a8a4b79e17f8b83800ee66f3bb1292618b6fd1c2f8b27ff88e0eb");
        let base = bytes("0900000000000000000000000000000000000000000000000000000000000000");
        let alice_public = x25519(&alice, &base);
        let bob_public = x25519(&bob, &base);
        let alice_shared = x25519(&alice, &bob_public);
        let bob_shared = x25519(&bob, &alice_public);
        assert_eq!(alice_shared, bob_shared);
        assert_eq!(
            hex(&alice_shared),
            "4a5d9d5ba4ce2de1728e3bf480350f25e07e21c947d19e3376f09b3c1e161742"
        );
    }

    #[test]
    fn high_bit_of_u_is_masked() {
        let scalar = bytes("a546e36bf0527c9d3b16154b82465edd62144c0ac1fc5a18506a2244ba449ac4");
        let mut point = bytes("e6db6867583030db3594c1a424b15f7c726624ec26b3353b10a903a6d0ab1c4c");
        point[31] |= 0x80;
        assert_eq!(
            hex(&x25519(&scalar, &point)),
            "c3da55379de9c6908e94ea4df28d084f32eccf03491c71f754b4075577a28552"
        );
    }

    #[test]
    fn field_bytes_round_trip() {
        use super::Field;

        let value = Field([1, 2, 3, 4, 5]);
        let encoded = value.to_bytes();
        let decoded = Field::from_bytes(&encoded);
        assert_eq!(Field::carry(value.0), Field::carry(decoded.0));
    }

    #[test]
    fn inversion_cancels_multiplication() {
        use super::Field;

        let value = Field([0x1234_5678_9abc, 1, 2, 3, 4]);
        let inverse = value.invert();
        let product = value.mul(&inverse);
        assert_eq!(
            Field(Field::carry(product.0)).to_bytes(),
            Field::ONE.to_bytes()
        );
    }

    #[test]
    fn test_bytes_helper_is_little_endian() {
        let value = bytes("0102030400000000000000000000000000000000000000000000000000000000");
        assert_eq!(
            value,
            [
                1, 2, 3, 4, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0,
                0, 0, 0, 0
            ]
        );
    }
}
