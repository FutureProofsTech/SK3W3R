//! Bounded RSA key generation.
//!
//! Prime candidates are derived from a caller-supplied seed. The seed must be
//! fresh, high-entropy bytes; the deterministic DRBG exists so the host can
//! provide entropy without pulling allocation or I/O into `sk3w3r-core`.

#![allow(clippy::arithmetic_side_effects)] // Fixed-width limb arithmetic.
#![allow(clippy::indexing_slicing)] // Limb indices are bounded by construction.
#![allow(clippy::many_single_char_names)] // RSA and Miller-Rabin names.

use core::fmt;

use crate::crypto::bigint::{
    MAX_LIMBS, add_mod, bytes_to_limbs, is_zero, less_than, limbs_to_bytes, mod_pow_bytes,
    montgomery_inverse, mul_by_r,
};
use crate::crypto::rsa::{Digest, sign_pkcs1_v1_5};
use crate::crypto::sha256::sha256;
use crate::error::Error;

/// Minimum generated modulus size.
pub const MIN_RSA_BITS: usize = 1024;
/// Maximum generated modulus size.
pub const MAX_RSA_BITS: usize = 4096;
/// Default public exponent.
pub const PUBLIC_EXPONENT: u32 = 65_537;
/// Maximum modulus bytes.
pub const MAX_MODULUS_BYTES: usize = MAX_RSA_BITS / 8;
/// Maximum prime bytes.
pub const MAX_PRIME_BYTES: usize = MAX_MODULUS_BYTES / 2;

const SMALL_PRIMES: [u32; 54] = [
    3, 5, 7, 11, 13, 17, 19, 23, 29, 31, 37, 41, 43, 47, 53, 59, 61, 67, 71, 73, 79, 83, 89, 97,
    101, 103, 107, 109, 113, 127, 131, 137, 139, 149, 151, 157, 163, 167, 173, 179, 181, 191, 193,
    197, 199, 211, 223, 227, 229, 233, 239, 241, 251, 257,
];

/// Generated RSA private key material.
#[derive(Clone)]
#[non_exhaustive]
pub struct RsaPrivateKey {
    modulus: [u8; MAX_MODULUS_BYTES],
    modulus_len: usize,
    public_exponent: [u8; 4],
    public_exponent_len: usize,
    private_exponent: [u8; MAX_MODULUS_BYTES],
    private_exponent_len: usize,
    prime1: [u8; MAX_PRIME_BYTES],
    prime1_len: usize,
    prime2: [u8; MAX_PRIME_BYTES],
    prime2_len: usize,
    exponent1: [u8; MAX_PRIME_BYTES],
    exponent1_len: usize,
    exponent2: [u8; MAX_PRIME_BYTES],
    exponent2_len: usize,
    coefficient: [u8; MAX_PRIME_BYTES],
    coefficient_len: usize,
}

#[allow(clippy::missing_fields_in_debug)] // Sensitive fields are redacted.
impl fmt::Debug for RsaPrivateKey {
    #[inline]
    fn fmt(&self, formatter: &mut fmt::Formatter<'_>) -> fmt::Result {
        formatter
            .debug_struct("RsaPrivateKey")
            .field("bits", &(self.modulus_len.saturating_mul(8)))
            .field("private_material", &"<redacted>")
            .finish()
    }
}

impl RsaPrivateKey {
    /// Returns the modulus in big-endian form.
    #[inline]
    #[must_use]
    pub fn modulus(&self) -> &[u8] {
        self.modulus.get(..self.modulus_len).unwrap_or(&[])
    }

    /// Returns the public exponent in big-endian form.
    #[inline]
    #[must_use]
    pub fn public_exponent(&self) -> &[u8] {
        self.public_exponent
            .get(..self.public_exponent_len)
            .unwrap_or(&[])
    }

    /// Returns the private exponent in big-endian form.
    #[inline]
    #[must_use]
    pub fn private_exponent(&self) -> &[u8] {
        self.private_exponent
            .get(..self.private_exponent_len)
            .unwrap_or(&[])
    }

    /// Returns prime1 in big-endian form.
    #[inline]
    #[must_use]
    pub fn prime1(&self) -> &[u8] {
        self.prime1.get(..self.prime1_len).unwrap_or(&[])
    }

    /// Returns prime2 in big-endian form.
    #[inline]
    #[must_use]
    pub fn prime2(&self) -> &[u8] {
        self.prime2.get(..self.prime2_len).unwrap_or(&[])
    }

    /// Returns `d mod (p-1)`.
    #[inline]
    #[must_use]
    pub fn exponent1(&self) -> &[u8] {
        self.exponent1.get(..self.exponent1_len).unwrap_or(&[])
    }

    /// Returns `d mod (q-1)`.
    #[inline]
    #[must_use]
    pub fn exponent2(&self) -> &[u8] {
        self.exponent2.get(..self.exponent2_len).unwrap_or(&[])
    }

    /// Returns `q^-1 mod p`.
    #[inline]
    #[must_use]
    pub fn coefficient(&self) -> &[u8] {
        self.coefficient.get(..self.coefficient_len).unwrap_or(&[])
    }

    /// Signs with the generated private exponent using PKCS#1 v1.5.
    ///
    /// # Errors
    ///
    /// Returns [`Error`] for invalid output length or malformed material.
    #[inline]
    #[must_use = "the result must be handled"]
    pub fn sign_pkcs1_v1_5(
        &self,
        digest: Digest,
        message: &[u8],
        signature: &mut [u8],
    ) -> Result<(), Error> {
        sign_pkcs1_v1_5(
            self.modulus(),
            self.private_exponent(),
            digest,
            message,
            signature,
        )
    }
}

/// Generates an RSA private key from a caller-supplied seed.
///
/// Sizes below 2048 bits are legacy compatibility only and should not be used
/// for new deployments.
///
/// # Errors
///
/// Returns [`Error::UnsupportedKey`] for an unsupported size and
/// [`Error::LimitExceeded`] if a prime cannot be found within the bounded
/// attempt count.
#[inline]
#[must_use = "the result must be handled"]
pub fn generate_rsa_key(bits: usize, seed: &[u8]) -> Result<RsaPrivateKey, Error> {
    if !(MIN_RSA_BITS..=MAX_RSA_BITS).contains(&bits) || bits % 8 != 0 || seed.len() < 16 {
        return Err(Error::UnsupportedKey);
    }
    let prime_bits = bits / 2;
    let mut rng = Drbg::new(seed);
    let p = generate_prime(&mut rng, prime_bits)?;
    let q = loop {
        let candidate = generate_prime(&mut rng, bits - prime_bits)?;
        if (candidate.limbs != p.limbs || candidate.count != p.count)
            && mod_small(&candidate.limbs, PUBLIC_EXPONENT) != 1
            && prime_difference_large_enough(&candidate.limbs, &p.limbs, p.count, prime_bits)
        {
            break candidate;
        }
    };
    let p_minus_one = subtract_one(&p.limbs);
    let q_minus_one = subtract_one(&q.limbs);
    let modulus = multiply_full(&p.limbs, p.count, &q.limbs, q.count);
    let phi = multiply_full(&p_minus_one, p.count, &q_minus_one, q.count);
    let private = inverse_public_exponent(&phi)?;
    let private_bits = active_limbs(&private);
    let exponent1 = reduce_mod(&private, private_bits, &p_minus_one, p.count);
    let exponent2 = reduce_mod(&private, private_bits, &q_minus_one, q.count);
    let coefficient = modular_inverse_prime(&q.limbs, q.count, &p.limbs, p.count)?;
    let mut key = RsaPrivateKey {
        modulus: [0_u8; MAX_MODULUS_BYTES],
        modulus_len: 0,
        public_exponent: [0_u8; 4],
        public_exponent_len: 0,
        private_exponent: [0_u8; MAX_MODULUS_BYTES],
        private_exponent_len: 0,
        prime1: [0_u8; MAX_PRIME_BYTES],
        prime1_len: 0,
        prime2: [0_u8; MAX_PRIME_BYTES],
        prime2_len: 0,
        exponent1: [0_u8; MAX_PRIME_BYTES],
        exponent1_len: 0,
        exponent2: [0_u8; MAX_PRIME_BYTES],
        exponent2_len: 0,
        coefficient: [0_u8; MAX_PRIME_BYTES],
        coefficient_len: 0,
    };
    key.modulus_len = write_trimmed(
        &mut key.modulus,
        &lower_full(&modulus),
        2_usize.saturating_mul(p.count),
    )?;
    key.public_exponent
        .copy_from_slice(&PUBLIC_EXPONENT.to_be_bytes());
    key.public_exponent_len = 4;
    key.private_exponent_len =
        write_trimmed(&mut key.private_exponent, &private, active_limbs(&private))?;
    key.prime1_len = write_trimmed(&mut key.prime1, &p.limbs, p.count)?;
    key.prime2_len = write_trimmed(&mut key.prime2, &q.limbs, q.count)?;
    key.exponent1_len = write_trimmed(&mut key.exponent1, &exponent1, p.count)?;
    key.exponent2_len = write_trimmed(&mut key.exponent2, &exponent2, q.count)?;
    key.coefficient_len = write_trimmed(&mut key.coefficient, &coefficient, p.count)?;
    Ok(key)
}

struct Prime {
    limbs: [u64; MAX_LIMBS],
    count: usize,
}

fn generate_prime(rng: &mut Drbg, bits: usize) -> Result<Prime, Error> {
    if !(256..=MAX_RSA_BITS / 2).contains(&bits) || bits % 8 != 0 {
        return Err(Error::UnsupportedKey);
    }
    let bytes_len = bits / 8;
    for _ in 0..4096 {
        let mut bytes = [0_u8; MAX_PRIME_BYTES];
        rng.fill(bytes.get_mut(..bytes_len).ok_or(Error::Invariant)?);
        if let Some(first) = bytes.get_mut(0) {
            *first |= 0xc0;
        }
        if let Some(last) = bytes.get_mut(bytes_len.saturating_sub(1)) {
            *last |= 1;
        }
        let mut limbs = [0_u64; MAX_LIMBS];
        let count = bytes_to_limbs(&bytes[..bytes_len], &mut limbs)?;
        if divides_small(&limbs, count) {
            continue;
        }
        if mod_small(&limbs, PUBLIC_EXPONENT) == 1 {
            continue;
        }
        if is_probable_prime(rng, &limbs, count)? {
            return Ok(Prime { limbs, count });
        }
    }
    Err(Error::LimitExceeded)
}

fn divides_small(value: &[u64; MAX_LIMBS], count: usize) -> bool {
    for prime in SMALL_PRIMES {
        if mod_small(value, prime) == 0 {
            return true;
        }
    }
    let _ = count;
    false
}

fn is_probable_prime(
    rng: &mut Drbg,
    value: &[u64; MAX_LIMBS],
    count: usize,
) -> Result<bool, Error> {
    if is_zero(value, count) {
        return Ok(false);
    }
    let mut minus_one = *value;
    subtract_one_in_place(&mut minus_one);
    let mut d = minus_one;
    let mut shifts = 0_u32;
    while d[0] & 1 == 0 {
        shift_right_one(&mut d);
        shifts = shifts.saturating_add(1);
    }
    let exponent = limbs_to_trimmed(&d, count);
    let exponent = exponent
        .get(..count.saturating_mul(8))
        .ok_or(Error::Invariant)?;
    let inverse = montgomery_inverse(value[0]);
    let one = one_limbs();
    let minus_one_montgomery = mul_by_r(&minus_one, value, count);
    for _ in 0..64 {
        let base = random_base(rng, value, count)?;
        let initial = mod_pow_bytes(&base, value, exponent, inverse, count);
        if initial == one || initial == minus_one {
            continue;
        }
        let mut result = mul_by_r(&initial, value, count);
        let mut passed = false;
        for _ in 0..shifts.saturating_sub(1) {
            result = montgomery_square(&result, value, inverse, count);
            if result == minus_one_montgomery {
                passed = true;
                break;
            }
        }
        if !passed {
            return Ok(false);
        }
    }
    Ok(true)
}

fn random_base(
    rng: &mut Drbg,
    modulus: &[u64; MAX_LIMBS],
    count: usize,
) -> Result<[u64; MAX_LIMBS], Error> {
    let bits = bit_length_limbs(modulus, count);
    let bytes_len = bits
        .saturating_add(7)
        .checked_div(8)
        .ok_or(Error::Invariant)?;
    let mut limit = *modulus;
    subtract_two_in_place(&mut limit);
    for _ in 0..1024 {
        let mut bytes = [0_u8; MAX_MODULUS_BYTES];
        rng.fill(bytes.get_mut(..bytes_len).ok_or(Error::Invariant)?);
        let extra = bytes_len.saturating_mul(8).saturating_sub(bits);
        if extra > 0 {
            if let Some(first) = bytes.first_mut() {
                *first &= 0xff_u8
                    .checked_shr(u32::try_from(extra).unwrap_or(0))
                    .unwrap_or(0);
            }
        }
        let mut limbs = [0_u64; MAX_LIMBS];
        let _ = bytes_to_limbs(&bytes[..bytes_len], &mut limbs);
        if limbs[0] >= 2 && less_than(&limbs, &limit, count) {
            return Ok(limbs);
        }
    }
    Err(Error::LimitExceeded)
}

fn bit_length_limbs(value: &[u64; MAX_LIMBS], count: usize) -> usize {
    for index in (0..count).rev() {
        if value[index] != 0 {
            return index.saturating_mul(64).saturating_add(
                usize::try_from(64_u32.saturating_sub(value[index].leading_zeros())).unwrap_or(0),
            );
        }
    }
    0
}

fn prime_difference_large_enough(
    left: &[u64; MAX_LIMBS],
    right: &[u64; MAX_LIMBS],
    count: usize,
    bits: usize,
) -> bool {
    let (larger, smaller) = if less_than(left, right, count) {
        (right, left)
    } else {
        (left, right)
    };
    let mut difference = *larger;
    subtract_assign(&mut difference, smaller, count);
    bit_length_limbs(&difference, count) > bits.saturating_sub(100)
}

fn subtract_assign(value: &mut [u64; MAX_LIMBS], other: &[u64; MAX_LIMBS], count: usize) {
    let mut borrow = 0_u64;
    for index in 0..count {
        let (difference, first) = value[index].overflowing_sub(other[index]);
        let (difference, second) = difference.overflowing_sub(borrow);
        value[index] = difference;
        borrow = u64::from(first) | u64::from(second);
    }
}

fn montgomery_square(
    value: &[u64; MAX_LIMBS],
    modulus: &[u64; MAX_LIMBS],
    inverse: u64,
    count: usize,
) -> [u64; MAX_LIMBS] {
    crate::crypto::bigint::montgomery_mul(value, value, modulus, inverse, count)
}

fn inverse_public_exponent(phi: &[u64; 128]) -> Result<[u64; MAX_LIMBS], Error> {
    for k in 1_u32..=PUBLIC_EXPONENT {
        let product = multiply_small_full(phi, k);
        let candidate = add_one_full(&product);
        if mod_small_full(&candidate, PUBLIC_EXPONENT) == 0 {
            let divided = divide_small(&candidate, PUBLIC_EXPONENT);
            let mut output = [0_u64; MAX_LIMBS];
            output.copy_from_slice(&divided[..MAX_LIMBS]);
            return Ok(output);
        }
    }
    Err(Error::LimitExceeded)
}

fn multiply_small_full(value: &[u64; 128], multiplier: u32) -> [u64; 128] {
    let mut output = [0_u64; 128];
    let mut carry = 0_u128;
    for (index, limb) in value.iter().enumerate() {
        let product = u128::from(*limb)
            .wrapping_mul(u128::from(multiplier))
            .wrapping_add(carry);
        output[index] = u64::try_from(product & 0xffff_ffff_ffff_ffff).unwrap_or(0);
        carry = product >> 64;
    }
    output
}

fn modular_inverse_prime(
    value: &[u64; MAX_LIMBS],
    value_count: usize,
    modulus: &[u64; MAX_LIMBS],
    modulus_count: usize,
) -> Result<[u64; MAX_LIMBS], Error> {
    if value_count > modulus_count {
        return Err(Error::UnsupportedKey);
    }
    let mut exponent = *modulus;
    subtract_two_in_place(&mut exponent);
    let reduced = reduce_mod(value, value_count, modulus, modulus_count);
    let exponent = limbs_to_trimmed(&exponent, modulus_count);
    let exponent = exponent
        .get(..modulus_count.saturating_mul(8))
        .ok_or(Error::Invariant)?;
    Ok(mod_pow_bytes(
        &reduced,
        modulus,
        exponent,
        montgomery_inverse(modulus[0]),
        modulus_count,
    ))
}

fn reduce_mod(
    value: &[u64; MAX_LIMBS],
    value_count: usize,
    modulus: &[u64; MAX_LIMBS],
    modulus_count: usize,
) -> [u64; MAX_LIMBS] {
    let mut result = [0_u64; MAX_LIMBS];
    let one = one_limbs();
    for bit in (0..value_count.saturating_mul(64)).rev() {
        crate::crypto::bigint::double_mod(&mut result, modulus, modulus_count);
        let limb = value.get(bit / 64).copied().unwrap_or(0);
        if (limb >> (bit % 64)) & 1 == 1 {
            result = add_mod(&result, &one, modulus, modulus_count);
        }
    }
    result
}

fn lower_full(value: &[u64; 128]) -> [u64; MAX_LIMBS] {
    let mut output = [0_u64; MAX_LIMBS];
    output.copy_from_slice(&value[..MAX_LIMBS]);
    output
}

fn multiply_full(
    left: &[u64; MAX_LIMBS],
    left_count: usize,
    right: &[u64; MAX_LIMBS],
    right_count: usize,
) -> [u64; 128] {
    let mut product = [0_u64; 128];
    for (i, left_limb) in left.iter().enumerate().take(left_count) {
        let mut carry = 0_u128;
        for (j, right_limb) in right.iter().enumerate().take(right_count) {
            let index = i.saturating_add(j);
            let value = u128::from(*left_limb)
                .wrapping_mul(u128::from(*right_limb))
                .wrapping_add(u128::from(product[index]))
                .wrapping_add(carry);
            product[index] = u64::try_from(value & 0xffff_ffff_ffff_ffff).unwrap_or(0);
            carry = value >> 64;
        }
        let mut index = i.saturating_add(right_count);
        while carry != 0 && index < 128 {
            let value = u128::from(product[index]).wrapping_add(carry);
            product[index] = u64::try_from(value & 0xffff_ffff_ffff_ffff).unwrap_or(0);
            carry = value >> 64;
            index = index.saturating_add(1);
        }
    }
    product
}

fn add_one_full(value: &[u64; 128]) -> [u64; 128] {
    let mut output = *value;
    let mut carry = 1_u128;
    for slot in &mut output {
        let sum = u128::from(*slot).wrapping_add(carry);
        *slot = u64::try_from(sum & 0xffff_ffff_ffff_ffff).unwrap_or(0);
        carry = sum >> 64;
        if carry == 0 {
            break;
        }
    }
    output
}

fn divide_small(value: &[u64; 128], divisor: u32) -> [u64; 128] {
    let mut output = [0_u64; 128];
    let mut remainder = 0_u128;
    for index in (0..128).rev() {
        let current = (remainder << 64) | u128::from(value[index]);
        output[index] = u64::try_from(current / u128::from(divisor)).unwrap_or(0);
        remainder = current % u128::from(divisor);
    }
    output
}

fn mod_small(value: &[u64; MAX_LIMBS], divisor: u32) -> u32 {
    let mut remainder = 0_u128;
    for index in (0..MAX_LIMBS).rev() {
        let current = (remainder << 64) | u128::from(value[index]);
        remainder = current % u128::from(divisor);
    }
    u32::try_from(remainder).unwrap_or(0)
}

fn mod_small_full(value: &[u64; 128], divisor: u32) -> u32 {
    let mut remainder = 0_u128;
    for index in (0..128).rev() {
        let current = (remainder << 64) | u128::from(value[index]);
        remainder = current % u128::from(divisor);
    }
    u32::try_from(remainder).unwrap_or(0)
}

fn subtract_one(value: &[u64; MAX_LIMBS]) -> [u64; MAX_LIMBS] {
    let mut output = *value;
    subtract_one_in_place(&mut output);
    output
}

fn subtract_one_in_place(value: &mut [u64; MAX_LIMBS]) {
    let mut borrow = 1_u64;
    for slot in value.iter_mut() {
        let (difference, first) = slot.overflowing_sub(borrow);
        *slot = difference;
        borrow = u64::from(first);
        if borrow == 0 {
            break;
        }
    }
}

fn subtract_two_in_place(value: &mut [u64; MAX_LIMBS]) {
    subtract_one_in_place(value);
    subtract_one_in_place(value);
}

fn shift_right_one(value: &mut [u64; MAX_LIMBS]) {
    let mut carry = 0_u64;
    for slot in value.iter_mut().rev() {
        let next = *slot & 1;
        *slot = (*slot >> 1) | (carry << 63);
        carry = next;
    }
}

fn active_limbs(value: &[u64; MAX_LIMBS]) -> usize {
    for index in (0..MAX_LIMBS).rev() {
        if value[index] != 0 {
            return index.saturating_add(1);
        }
    }
    0
}

fn limbs_to_trimmed(value: &[u64; MAX_LIMBS], count: usize) -> [u8; MAX_MODULUS_BYTES] {
    let mut output = [0_u8; MAX_MODULUS_BYTES];
    let length = count.saturating_mul(8);
    let _ = limbs_to_bytes(value, count, output.get_mut(..length).unwrap_or(&mut []));
    output
}

fn write_trimmed(
    output: &mut [u8],
    value: &[u64; MAX_LIMBS],
    count: usize,
) -> Result<usize, Error> {
    let length = count.saturating_mul(8);
    let mut wide = [0_u8; MAX_MODULUS_BYTES];
    limbs_to_bytes(
        value,
        count,
        wide.get_mut(..length).ok_or(Error::Invariant)?,
    )?;
    let start = length.saturating_sub(output.len().min(length));
    let source = wide.get(start..length).ok_or(Error::Invariant)?;
    let target = output.get_mut(..source.len()).ok_or(Error::Invariant)?;
    target.copy_from_slice(source);
    Ok(source.len())
}

const fn one_limbs() -> [u64; MAX_LIMBS] {
    let mut value = [0_u64; MAX_LIMBS];
    if let Some(slot) = value.first_mut() {
        *slot = 1;
    }
    value
}

struct Drbg {
    seed: [u8; 32],
    counter: u64,
    buffer: [u8; 32],
    used: usize,
}

impl Drbg {
    fn new(seed: &[u8]) -> Self {
        let digest = sha256(seed);
        Self {
            seed: digest,
            counter: 0,
            buffer: [0_u8; 32],
            used: 32,
        }
    }

    fn fill(&mut self, output: &mut [u8]) {
        for byte in output {
            if self.used >= self.buffer.len() {
                let mut input = [0_u8; 40];
                input[..32].copy_from_slice(&self.seed);
                input[32..].copy_from_slice(&self.counter.to_be_bytes());
                self.buffer = sha256(&input);
                self.counter = self.counter.wrapping_add(1);
                self.used = 0;
            }
            *byte = self.buffer.get(self.used).copied().unwrap_or(0);
            self.used = self.used.saturating_add(1);
        }
    }
}

#[cfg(test)]
mod tests {
    #![allow(clippy::expect_used, clippy::std_instead_of_alloc, clippy::unwrap_used)]

    use super::{
        MAX_LIMBS, MAX_MODULUS_BYTES, generate_rsa_key, lower_full, multiply_full, reduce_mod,
        subtract_one,
    };
    use crate::crypto::bigint::{bytes_to_limbs, montgomery_inverse, montgomery_mul, mul_by_r};
    use crate::crypto::rsa::{Digest, sign_pss_with_salt, verify_pkcs1_v1_5, verify_pss};

    #[test]
    fn generates_2048_bit_key() {
        let key = generate_rsa_key(2048, b"sk3w3r deterministic rsa 2048 seed").expect("key");
        assert_eq!(key.modulus().len(), 256);
        assert_eq!(key.prime1().len(), 128);
        assert_eq!(key.prime2().len(), 128);
        let message = b"generated 2048-bit rsa key";
        let mut signature = std::vec![0_u8; key.modulus().len()];
        key.sign_pkcs1_v1_5(Digest::Sha256, message, &mut signature)
            .expect("sign");
        assert_eq!(
            verify_pkcs1_v1_5(
                key.modulus(),
                key.public_exponent(),
                Digest::Sha256,
                message,
                &signature,
            ),
            Ok(true)
        );
    }

    #[test]
    fn rejects_invalid_keygen_parameters() {
        assert!(matches!(
            generate_rsa_key(1023, b"sk3w3r deterministic rsa seed"),
            Err(crate::error::Error::UnsupportedKey)
        ));
        assert!(matches!(
            generate_rsa_key(8192, b"sk3w3r deterministic rsa seed"),
            Err(crate::error::Error::UnsupportedKey)
        ));
        assert!(matches!(
            generate_rsa_key(1024, b"short"),
            Err(crate::error::Error::UnsupportedKey)
        ));
    }

    #[test]
    fn generates_and_signs_with_generated_key() {
        let key = generate_rsa_key(1024, b"sk3w3r deterministic rsa keygen seed").expect("key");
        assert_eq!(key.modulus().len(), MAX_MODULUS_BYTES / 4);
        assert_eq!(key.prime1().len(), MAX_MODULUS_BYTES / 8);
        assert_eq!(key.prime2().len(), MAX_MODULUS_BYTES / 8);
        let message = b"generated rsa key";
        let mut signature = std::vec![0_u8; key.modulus().len()];
        key.sign_pkcs1_v1_5(Digest::Sha256, message, &mut signature)
            .expect("sign");
        assert_eq!(
            verify_pkcs1_v1_5(
                key.modulus(),
                key.public_exponent(),
                Digest::Sha256,
                message,
                &signature,
            ),
            Ok(true)
        );
        assert_eq!(key.coefficient().len(), key.prime1().len());
        assert_ne!(key.exponent1(), []);
        assert_ne!(key.exponent2(), []);

        let mut p = [0_u64; MAX_LIMBS];
        let p_count = bytes_to_limbs(key.prime1(), &mut p).expect("p");
        let mut q = [0_u64; MAX_LIMBS];
        let q_count = bytes_to_limbs(key.prime2(), &mut q).expect("q");
        let product = multiply_full(&p, p_count, &q, q_count);
        let mut product_bytes = [0_u8; MAX_MODULUS_BYTES];
        super::write_trimmed(&mut product_bytes, &lower_full(&product), 2 * p_count)
            .expect("product");
        assert_eq!(&product_bytes[..key.modulus().len()], key.modulus());

        let mut private = [0_u64; MAX_LIMBS];
        let private_count = bytes_to_limbs(key.private_exponent(), &mut private).expect("d");
        let p_minus_one = subtract_one(&p);
        let expected = reduce_mod(&private, private_count, &p_minus_one, p_count);
        let mut exponent1 = [0_u64; MAX_LIMBS];
        bytes_to_limbs(key.exponent1(), &mut exponent1).expect("dp");
        assert_eq!(exponent1, expected);

        let mut coefficient = [0_u64; MAX_LIMBS];
        bytes_to_limbs(key.coefficient(), &mut coefficient).expect("qinv");
        let q_reduced = reduce_mod(&q, q_count, &p, p_count);
        let inverse = montgomery_inverse(p[0]);
        let mut one = [0_u64; MAX_LIMBS];
        one[0] = 1;
        let product = montgomery_mul(
            &mul_by_r(&q_reduced, &p, p_count),
            &mul_by_r(&coefficient, &p, p_count),
            &p,
            inverse,
            p_count,
        );
        assert_eq!(product, mul_by_r(&one, &p, p_count));

        let mut pss_signature = std::vec![0_u8; key.modulus().len()];
        sign_pss_with_salt(
            key.modulus(),
            key.private_exponent(),
            Digest::Sha256,
            Digest::Sha256,
            &[0x5a_u8; 32],
            message,
            &mut pss_signature,
        )
        .expect("pss sign");
        assert_eq!(
            verify_pss(
                key.modulus(),
                key.public_exponent(),
                Digest::Sha256,
                Digest::Sha256,
                32,
                message,
                &pss_signature,
            ),
            Ok(true)
        );
    }
}
