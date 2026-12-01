//! DSA signature verification (FIPS 186-4).
//!
//! Verification accepts big-endian `p`, `q`, `g`, `y`, `r`, and `s` values and
//! uses SHA-256 as the message hash, truncated to the `q` bit length.

#![allow(clippy::arithmetic_side_effects)] // Bounded big-integer operations.
#![allow(clippy::indexing_slicing)] // Fixed limb arrays.
#![allow(clippy::many_single_char_names)] // DSA parameter names follow FIPS 186.

use crate::crypto::bigint::{
    MAX_LIMBS, add_mod, bytes_to_limbs, double_mod, limbs_to_bytes, mod_pow_bytes,
    montgomery_inverse, montgomery_mul, mul_by_r,
};
use crate::crypto::sha256::sha256;
use crate::error::Error;

/// Verifies one DSA signature.
///
/// # Errors
///
/// Returns [`Error::UnsupportedKey`] for invalid parameter sizes,
/// [`Error::LimitExceeded`] for values beyond 4096 bits, and
/// [`Error::Invariant`] for malformed encodings.
#[inline]
#[must_use = "the result must be handled"]
#[allow(clippy::too_many_arguments)] // The DSA public key is explicit.
pub fn verify_dsa(
    p: &[u8],
    q: &[u8],
    g: &[u8],
    y: &[u8],
    r: &[u8],
    s: &[u8],
    message: &[u8],
) -> Result<bool, Error> {
    let (p_limbs, p_count) = parse(p)?;
    let (q_limbs, q_count) = parse(q)?;
    let (g_limbs, _g_count) = parse(g)?;
    let (y_limbs, _y_count) = parse(y)?;
    let (r_limbs, _r_count) = parse(r)?;
    let (s_limbs, _s_count) = parse(s)?;
    if q_count == 0
        || r_limbs.iter().take(q_count).all(|limb| *limb == 0)
        || s_limbs.iter().take(q_count).all(|limb| *limb == 0)
    {
        return Ok(false);
    }
    if !less_than(&r_limbs, &q_limbs, q_count) || !less_than(&s_limbs, &q_limbs, q_count) {
        return Ok(false);
    }
    let q_bits = bit_length(&q_limbs, q_count);
    let q_inverse = montgomery_inverse(q_limbs[0]);
    let s_inverse = mod_pow_bytes(
        &s_limbs,
        &q_limbs,
        &minus_two(&q_limbs, q_count)?,
        q_inverse,
        q_count,
    );
    let digest = sha256(message);
    let h = reduce_mod(&truncate_digest(&digest, q_bits), 256, &q_limbs, q_count);
    let u1 = mul_mod(&h, &s_inverse, &q_limbs, q_inverse, q_count);
    let u2 = mul_mod(&r_limbs, &s_inverse, &q_limbs, q_inverse, q_count);
    let p_inverse = montgomery_inverse(p_limbs[0]);
    let g_power = mod_pow_bytes(
        &g_limbs,
        &p_limbs,
        &exponent_bytes(&u1, p_count)?,
        p_inverse,
        p_count,
    );
    let y_power = mod_pow_bytes(
        &y_limbs,
        &p_limbs,
        &exponent_bytes(&u2, p_count)?,
        p_inverse,
        p_count,
    );
    let product = mul_mod(&g_power, &y_power, &p_limbs, p_inverse, p_count);
    let v = reduce_mod(&product, p_count.saturating_mul(64), &q_limbs, q_count);
    Ok(v == r_limbs)
}

fn parse(bytes: &[u8]) -> Result<([u64; MAX_LIMBS], usize), Error> {
    let mut limbs = [0_u64; MAX_LIMBS];
    let count = bytes_to_limbs(bytes, &mut limbs)?;
    Ok((limbs, count))
}

fn less_than(left: &[u64; MAX_LIMBS], right: &[u64; MAX_LIMBS], limbs: usize) -> bool {
    for index in (0..limbs).rev() {
        if left[index] != right[index] {
            return left[index] < right[index];
        }
    }
    false
}

fn bit_length(limbs: &[u64; MAX_LIMBS], count: usize) -> usize {
    for index in (0..count).rev() {
        if limbs[index] != 0 {
            return index.saturating_mul(64).saturating_add(
                usize::try_from(64_u32.saturating_sub(limbs[index].leading_zeros())).unwrap_or(0),
            );
        }
    }
    0
}

fn minus_two(modulus: &[u64; MAX_LIMBS], count: usize) -> Result<[u8; 512], Error> {
    let mut bytes = [0_u8; 512];
    let length = count.saturating_mul(8);
    let offset = 512_usize.saturating_sub(length);
    limbs_to_bytes(
        modulus,
        count,
        bytes.get_mut(offset..).ok_or(Error::Invariant)?,
    )?;
    let mut borrow = 2_u16;
    for index in (offset..offset.saturating_add(length)).rev() {
        let value = u16::from(bytes[index]) + 256 - borrow;
        bytes[index] = u8::try_from(value & 0xff).map_err(|_error| Error::Invariant)?;
        borrow = u16::from(value < 256);
        if borrow == 0 {
            break;
        }
    }
    Ok(bytes)
}

fn exponent_bytes(value: &[u64; MAX_LIMBS], count: usize) -> Result<[u8; 512], Error> {
    let mut bytes = [0_u8; 512];
    let length = count.saturating_mul(8);
    let offset = 512_usize.saturating_sub(length);
    limbs_to_bytes(
        value,
        count,
        bytes.get_mut(offset..).ok_or(Error::Invariant)?,
    )?;
    Ok(bytes)
}

fn truncate_digest(digest: &[u8; 32], bits: usize) -> [u64; MAX_LIMBS] {
    let output_bits = bits.min(256);
    let shift = 256_usize.saturating_sub(output_bits);
    let mut shifted = [0_u8; 32];
    if shift == 0 {
        shifted.copy_from_slice(digest);
    } else if shift % 8 == 0 {
        let drop = shift / 8;
        if let (Some(target), Some(source)) = (
            shifted.get_mut(..32_usize.saturating_sub(drop)),
            digest.get(drop..),
        ) {
            target.copy_from_slice(source);
        }
    } else {
        let shift_bits = shift % 8;
        let drop = shift / 8;
        let mut carry = 0_u8;
        for index in 0_usize..32 {
            let byte = digest.get(index.saturating_add(drop)).copied().unwrap_or(0);
            if let Some(slot) = shifted.get_mut(index) {
                *slot = (byte >> shift_bits) | carry;
            }
            carry = byte << (8 - shift_bits);
        }
    }
    let mut limbs = [0_u64; MAX_LIMBS];
    let _ = bytes_to_limbs(&shifted, &mut limbs);
    limbs
}

fn mul_mod(
    left: &[u64; MAX_LIMBS],
    right: &[u64; MAX_LIMBS],
    modulus: &[u64; MAX_LIMBS],
    inverse: u64,
    limbs: usize,
) -> [u64; MAX_LIMBS] {
    let converted = mul_by_r(left, modulus, limbs);
    montgomery_mul(&converted, right, modulus, inverse, limbs)
}

fn reduce_mod(
    value: &[u64; MAX_LIMBS],
    bits: usize,
    modulus: &[u64; MAX_LIMBS],
    limbs: usize,
) -> [u64; MAX_LIMBS] {
    let mut result = [0_u64; MAX_LIMBS];
    for bit in (0..bits).rev() {
        double_mod(&mut result, modulus, limbs);
        let limb = value.get(bit / 64).copied().unwrap_or(0);
        if (limb >> (bit % 64)) & 1 == 1 {
            let mut one = [0_u64; MAX_LIMBS];
            one[0] = 1;
            result = add_mod(&result, &one, modulus, limbs);
        }
    }
    result
}

#[cfg(test)]
mod tests {
    #![allow(clippy::expect_used, clippy::std_instead_of_alloc, clippy::unwrap_used)]

    use super::verify_dsa;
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
    fn truncates_digest_in_big_endian_order() {
        let digest = crate::crypto::sha256::sha256(b"sk3w3r dsa interop");
        let h = super::truncate_digest(&digest, 256);
        let mut output = [0_u8; 32];
        crate::crypto::bigint::limbs_to_bytes(&h, 4, &mut output).expect("bytes");
        assert_eq!(output, digest);
    }

    #[test]
    fn verifies_interop_signature_and_rejects_tampering() {
        let p = bytes(
            "f54db768da68ac69de27876ef8be2bc41a06ae12f9d2af4d7c0d0c5b6b6ab2cc5892b85e3021dd93e88201702666731fdbd3c45e88d606b1763a5bd638e1da05b7d205cca5d3e0e2e0b30772b1d7169d44f04957cdb1285667ec121790416b2c4b2734951be0c5ae1f022e5c2529d2e368f844f8dc2ec31dceedde20e67b6f139f2fc06eff83778040a9efc86a90d856ccba993c88ea82069eeddb58cd521c15e29aaf7986be59085fc41d24f0fbc1d67085f404bcd86c6e1d775efd232c95001d14c614cd351ab96518e0c2b4b077619130843f3f5731e9fa2f419b2bb17f5e248bd54c807c7ca6b4c79de20beef223d3d71d880dcd4da05019a743685c8a55",
        );
        let q = bytes("cc2a0e4e254dca15f73395bfead522f68d0bd9e5626072a717f3d8630f7cc333");
        let g = bytes(
            "e5f0b10a160d59691852ddf12cef0c9f834b33c1225102411d66ec10e232ec03e1e675080627fd45ea527e0483bf99a38aa557655bba5fad1fad241557b7cd42ab44da47b5fa32bfed95832e7ba3ada4af70b483d56040eb3e4ecc7630baaf179c8b4b7effe68de23ea960c95422086506678f67051cbe105e2ab1771d7396ea5b4dc64f6990b73ddb6eca112ef1593d4cd7c263cb06efef12b5ae6d1574838641f6b03d8f7604c71282e6a6a1227461cc1e7b2a455210bf1a265ec0b0b6c3ff58c8270ddf7a07bfc636118c100a4b465a0eaa2025c1b39235dce79536a1b312b275ff84fd00a2cb6068f508505ba3ec63cfe05a7de0e8401bbbee6ff847002f",
        );
        let y = bytes(
            "baca6318bb23cdd5de49a685cce934ff3df0455a444dd78a3199dfbbeec7d1f4c64a3fea3a33d3f7b7d2fe85463012856c796899f13cbaac8802233e8deeb3f39c24755729726c967b04e16b717bb1c600fdabf35b39b97f2344d38e30888d99cd79d0d657a75a39183c224a93060c9022db0eb4b7b7cce2d48bcfbc5801f1abd37484608499bb8991afbd327227034994c8616bd0bb6b5eb78bb68bb8a459c508653710dd659512a448a5788ca85fad15e4e4c39117e670c3c55f357dfe0fda04429050a814a2deffa0eda5fac3ba22d4a588d94d3fd84f526ef6356bc0d5fb11b3846556761f29a90306c6645006eff67532b9628a9280d38e91da0ff9a725",
        );
        let r = bytes("5d07a48dc3cb941fd8ed261f01961559dcca804db56df741d09f045b10830235");
        let s = bytes("388d72d6a9d39dd56f256ef9e09cb78fb82d1f67a58fd9bdce69ec56633f5fd9");
        assert!(verify_dsa(&p, &q, &g, &y, &r, &s, b"sk3w3r dsa interop").expect("verify"));
        assert!(!verify_dsa(&p, &q, &g, &y, &r, &s, b"tampered").expect("tampered"));
    }
}
