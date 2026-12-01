//! ML-DSA and HashML-DSA (FIPS 204) signature verification.
//!
//! Supports ML-DSA-44, ML-DSA-65, and ML-DSA-87. Verification uses the public
//! key and signature only, is allocation-free, and rejects malformed encodings
//! before any expensive arithmetic.

#![allow(clippy::arithmetic_side_effects)] // Bounded lattice arithmetic.
#![allow(clippy::many_single_char_names)] // Parameter names follow FIPS 204.
#![allow(clippy::too_many_arguments)] // Algorithm parameters follow FIPS 204.
#![allow(clippy::too_many_lines)] // One linear verification algorithm.
#![allow(clippy::indexing_slicing)] // Fixed-size buffers with MAX_N-bounded indices.
#![allow(clippy::needless_range_loop)] // Polynomial loops use matching coefficient indices.

use crate::crypto::sha256::sha256;
use crate::crypto::sha512::sha512;
use crate::crypto::shake::{Shake128, Shake256, shake128, shake256};
use crate::error::Error;

const Q: i64 = 8_380_417;
const Q_U32: u32 = 8_380_417;
const D: i32 = 13;
const TWO_D: i64 = 1 << D;
const MAX_K: usize = 8;
const MAX_L: usize = 7;
const MAX_N: usize = 256;
const MAX_W1_BYTES: usize = MAX_K * 192;

/// Approved ML-DSA parameter sets.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
#[non_exhaustive]
pub enum ParameterSet {
    /// `ML-DSA-44`.
    MlDsa44,
    /// `ML-DSA-65`.
    MlDsa65,
    /// `ML-DSA-87`.
    MlDsa87,
}

impl ParameterSet {
    /// Returns the FIPS 204 parameter-set name.
    #[inline]
    #[must_use]
    pub const fn name(self) -> &'static str {
        match self {
            Self::MlDsa44 => "ML-DSA-44",
            Self::MlDsa65 => "ML-DSA-65",
            Self::MlDsa87 => "ML-DSA-87",
        }
    }

    /// Returns the raw public-key size in bytes.
    #[inline]
    #[must_use]
    pub const fn public_key_len(self) -> usize {
        self.params().pk_len
    }

    /// Returns the signature size in bytes.
    #[inline]
    #[must_use]
    pub const fn signature_len(self) -> usize {
        self.params().sig_len
    }

    const fn params(self) -> Params {
        match self {
            Self::MlDsa44 => Params::new(4, 4, 39, 78, 1 << 17, 95_232_i32, 80, 32, 17, 6),
            Self::MlDsa65 => Params::new(6, 5, 49, 196, 1 << 19, 261_888_i32, 55, 48, 19, 4),
            Self::MlDsa87 => Params::new(8, 7, 60, 120, 1 << 19, 261_888_i32, 75, 64, 19, 4),
        }
    }
}

#[derive(Debug, Clone, Copy)]
struct Params {
    k: usize,
    l: usize,
    tau: usize,
    beta: i32,
    gamma1: i32,
    gamma2: i32,
    omega: usize,
    lambda_bytes: usize,
    z_bits: usize,
    z_bytes: usize,
    w1_bits: usize,
    w1_bytes: usize,
    pk_len: usize,
    sig_len: usize,
}

impl Params {
    const fn new(
        k: usize,
        l: usize,
        tau: usize,
        beta: i32,
        gamma1: i32,
        gamma2: i32,
        omega: usize,
        lambda_bytes: usize,
        z_bits: usize,
        w1_bits: usize,
    ) -> Self {
        let z_bytes = 32 * (1 + z_bits);
        let w1_bytes = 32 * w1_bits;
        let pk_len = 32 + k * 320;
        let sig_len = lambda_bytes + l * z_bytes + omega + k;
        Self {
            k,
            l,
            tau,
            beta,
            gamma1,
            gamma2,
            omega,
            lambda_bytes,
            z_bits,
            z_bytes,
            w1_bits,
            w1_bytes,
            pk_len,
            sig_len,
        }
    }
}

/// Approved HashML-DSA pre-hash functions.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
#[non_exhaustive]
pub enum PreHash {
    /// SHA-256 (`2.16.840.1.101.3.4.2.1`).
    Sha256,
    /// SHA-512 (`2.16.840.1.101.3.4.2.3`).
    Sha512,
    /// SHAKE128 with a 256-bit digest (`2.16.840.1.101.3.4.2.11`).
    Shake128,
    /// SHAKE256 with a 512-bit digest (`2.16.840.1.101.3.4.2.12`).
    Shake256,
}

impl PreHash {
    /// Returns the pre-hash function name.
    #[inline]
    #[must_use]
    pub const fn name(self) -> &'static str {
        match self {
            Self::Sha256 => "SHA-256",
            Self::Sha512 => "SHA-512",
            Self::Shake128 => "SHAKE128",
            Self::Shake256 => "SHAKE256",
        }
    }

    /// Returns the digest length in bytes.
    #[inline]
    #[must_use]
    pub const fn digest_len(self) -> usize {
        match self {
            Self::Sha256 | Self::Shake128 => 32,
            Self::Sha512 | Self::Shake256 => 64,
        }
    }

    pub(crate) const fn oid_der(self) -> &'static [u8] {
        match self {
            Self::Sha256 => &[
                0x06, 0x09, 0x60, 0x86, 0x48, 0x01, 0x65, 0x03, 0x04, 0x02, 0x01,
            ],
            Self::Sha512 => &[
                0x06, 0x09, 0x60, 0x86, 0x48, 0x01, 0x65, 0x03, 0x04, 0x02, 0x03,
            ],
            Self::Shake128 => &[
                0x06, 0x09, 0x60, 0x86, 0x48, 0x01, 0x65, 0x03, 0x04, 0x02, 0x0b,
            ],
            Self::Shake256 => &[
                0x06, 0x09, 0x60, 0x86, 0x48, 0x01, 0x65, 0x03, 0x04, 0x02, 0x0c,
            ],
        }
    }

    #[inline]
    pub(crate) fn digest(self, message: &[u8], output: &mut [u8]) {
        match self {
            Self::Sha256 => {
                let digest = sha256(message);
                if let Some(target) = output.get_mut(..32) {
                    target.copy_from_slice(&digest);
                }
            }
            Self::Sha512 => {
                let digest = sha512(message);
                if let Some(target) = output.get_mut(..64) {
                    target.copy_from_slice(&digest);
                }
            }
            Self::Shake128 => shake128(message, output.get_mut(..32).unwrap_or(&mut [])),
            Self::Shake256 => shake256(message, output.get_mut(..64).unwrap_or(&mut [])),
        }
    }
}

/// Verifies a pure ML-DSA signature with an empty context string.
///
/// # Errors
///
/// Returns [`Error::UnsupportedKey`] for a wrong public-key or signature
/// length. Bounded rejection-sampling or arithmetic failures are reported as
/// [`Error::LimitExceeded`] / [`Error::Invariant`]. A well-formed but invalid
/// signature returns `Ok(false)`.
#[inline]
#[must_use = "the result must be handled"]
pub fn verify(
    parameter_set: ParameterSet,
    public_key: &[u8],
    message: &[u8],
    signature: &[u8],
) -> Result<bool, Error> {
    verify_internal(parameter_set, public_key, &[0_u8, 0_u8], message, signature)
}

/// Verifies a pure ML-DSA signature with an application context string.
///
/// # Errors
///
/// Returns [`Error::InvalidContext`] when `context` exceeds 255 bytes, plus the
/// errors from [`verify`].
#[inline]
#[must_use = "the result must be handled"]
pub fn verify_with_context(
    parameter_set: ParameterSet,
    public_key: &[u8],
    message: &[u8],
    signature: &[u8],
    context: &[u8],
) -> Result<bool, Error> {
    let length = u8::try_from(context.len()).map_err(|_| Error::InvalidContext)?;
    let mut prefix = [0_u8; 257];
    *prefix.get_mut(1).ok_or(Error::Invariant)? = length;
    prefix
        .get_mut(2..2_usize.saturating_add(context.len()))
        .ok_or(Error::InvalidContext)?
        .copy_from_slice(context);
    verify_internal(
        parameter_set,
        public_key,
        prefix
            .get(..2_usize.saturating_add(context.len()))
            .ok_or(Error::Invariant)?,
        message,
        signature,
    )
}

/// Verifies a HashML-DSA pre-hash signature.
///
/// The pre-hash is computed internally from `message` with `pre_hash`. The
/// digest must meet the FIPS 204 collision-strength requirement for the
/// parameter set.
///
/// # Errors
///
/// Returns [`Error::InvalidContext`] for a context over 255 bytes,
/// [`Error::UnsupportedHash`] for a digest below the required security
/// strength, plus the errors from [`verify`].
#[inline]
#[must_use = "the result must be handled"]
pub fn verify_prehash(
    parameter_set: ParameterSet,
    public_key: &[u8],
    message: &[u8],
    signature: &[u8],
    context: &[u8],
    pre_hash: PreHash,
) -> Result<bool, Error> {
    let context_len = u8::try_from(context.len()).map_err(|_| Error::InvalidContext)?;
    let minimum = match parameter_set {
        ParameterSet::MlDsa44 => 32,
        ParameterSet::MlDsa65 => 48,
        ParameterSet::MlDsa87 => 64,
    };
    let digest_len = pre_hash.digest_len();
    if digest_len < minimum {
        return Err(Error::UnsupportedHash);
    }
    let mut digest = [0_u8; 64];
    pre_hash.digest(
        message,
        digest.get_mut(..digest_len).ok_or(Error::Invariant)?,
    );
    let oid = pre_hash.oid_der();
    let mut prefix = [0_u8; 268];
    prefix
        .get_mut(0..2)
        .ok_or(Error::Invariant)?
        .copy_from_slice(&[1, context_len]);
    prefix
        .get_mut(2..2_usize.saturating_add(context.len()))
        .ok_or(Error::InvalidContext)?
        .copy_from_slice(context);
    let oid_start = 2_usize.saturating_add(context.len());
    let oid_end = oid_start.saturating_add(oid.len());
    prefix
        .get_mut(oid_start..oid_end)
        .ok_or(Error::Invariant)?
        .copy_from_slice(oid);
    verify_internal(
        parameter_set,
        public_key,
        prefix.get(..oid_end).ok_or(Error::Invariant)?,
        digest.get(..digest_len).ok_or(Error::Invariant)?,
        signature,
    )
}

fn verify_internal(
    parameter_set: ParameterSet,
    public_key: &[u8],
    prefix: &[u8],
    message: &[u8],
    signature: &[u8],
) -> Result<bool, Error> {
    let params = parameter_set.params();
    if public_key.len() != params.pk_len || signature.len() != params.sig_len {
        return Err(Error::UnsupportedKey);
    }
    let rho = public_key.get(..32).ok_or(Error::UnsupportedKey)?;
    let mut t1 = [[0_i32; MAX_N]; MAX_K];
    for r in 0..params.k {
        let start = 32 + r * 320;
        let end = start + 320;
        unpack_simple(
            public_key.get(start..end).ok_or(Error::UnsupportedKey)?,
            10,
            t1.get_mut(r).ok_or(Error::Invariant)?,
        )?;
    }

    let c_tilde = signature
        .get(..params.lambda_bytes)
        .ok_or(Error::UnsupportedKey)?;
    let mut z = [[0_i32; MAX_N]; MAX_L];
    let mut position = params.lambda_bytes;
    for r in 0..params.l {
        let end = position
            .checked_add(params.z_bytes)
            .ok_or(Error::Invariant)?;
        unpack_signed(
            signature.get(position..end).ok_or(Error::UnsupportedKey)?,
            u32::try_from(params.z_bits + 1).map_err(|_error| Error::Invariant)?,
            params.gamma1,
            z.get_mut(r).ok_or(Error::Invariant)?,
        )?;
        for coefficient in z.get(r).ok_or(Error::Invariant)? {
            if i64::from(*coefficient).abs() >= i64::from(params.gamma1 - params.beta) {
                return Ok(false);
            }
        }
        position = end;
    }
    let hint_bytes = signature
        .get(position..position + params.omega + params.k)
        .ok_or(Error::UnsupportedKey)?;
    let Some(hint) = hint_unpack(hint_bytes, params.omega, params.k)? else {
        return Ok(false);
    };

    let mut tr = [0_u8; 64];
    let mut hash = Shake256::new();
    hash.update(public_key);
    hash.squeeze(&mut tr);

    let mut mu = [0_u8; 64];
    let mut hash = Shake256::new();
    hash.update(&tr);
    hash.update(prefix);
    hash.update(message);
    hash.squeeze(&mut mu);

    let challenge = sample_in_ball(c_tilde, params.tau)?;
    let zetas = zetas();
    let mut w1 = [0_u8; MAX_W1_BYTES];
    let mut w1_position = 0_usize;
    for r in 0..params.k {
        let mut accumulator = [0_i64; MAX_N];
        for s in 0..params.l {
            let mut matrix = [0_i32; MAX_N];
            expand_a_poly(rho, s, r, &mut matrix, &zetas)?;
            multiply_accumulate(&matrix, z.get(s).ok_or(Error::Invariant)?, &mut accumulator);
        }
        let mut challenge_times_t1 = [0_i64; MAX_N];
        multiply_sparse(
            &challenge,
            t1.get(r).ok_or(Error::Invariant)?,
            &mut challenge_times_t1,
        );
        for i in 0..MAX_N {
            let value = mod_q(
                accumulator[i]
                    - challenge_times_t1[i]
                        .checked_mul(TWO_D)
                        .ok_or(Error::Invariant)?,
            );
            let high = use_hint(
                hint.get(r).and_then(|row| row.get(i)).copied().unwrap_or(0) != 0,
                value,
                params.gamma2,
            )?;
            pack_bits(
                &mut w1,
                &mut w1_position,
                u32::try_from(high).map_err(|_error| Error::Invariant)?,
                u32::try_from(params.w1_bits).map_err(|_error| Error::Invariant)?,
            )?;
        }
    }
    let w1_len = params
        .k
        .checked_mul(params.w1_bytes)
        .ok_or(Error::Invariant)?;
    let mut expected = [0_u8; 64];
    let mut hash = Shake256::new();
    hash.update(&mu);
    hash.update(w1.get(..w1_len).ok_or(Error::Invariant)?);
    hash.squeeze(
        expected
            .get_mut(..params.lambda_bytes)
            .ok_or(Error::Invariant)?,
    );
    Ok(expected
        .get(..params.lambda_bytes)
        .ok_or(Error::Invariant)?
        == c_tilde)
}

fn unpack_simple(bytes: &[u8], bits: u32, output: &mut [i32; MAX_N]) -> Result<(), Error> {
    let mut bit = 0_usize;
    for slot in output.iter_mut() {
        let mut value = 0_u32;
        for index in 0..bits {
            let byte = *bytes.get(bit / 8).ok_or(Error::Truncated)?;
            let shift = bit % 8;
            let bit_value = (byte >> shift) & 1;
            value |= u32::from(bit_value) << index;
            bit = bit.checked_add(1).ok_or(Error::Invariant)?;
        }
        *slot = i32::try_from(value).map_err(|_| Error::Invariant)?;
    }
    Ok(())
}

fn unpack_signed(
    bytes: &[u8],
    bits: u32,
    base: i32,
    output: &mut [i32; MAX_N],
) -> Result<(), Error> {
    let mut bit = 0_usize;
    for slot in output.iter_mut() {
        let mut value = 0_u32;
        for index in 0..bits {
            let byte = *bytes.get(bit / 8).ok_or(Error::Truncated)?;
            let shift = bit % 8;
            let bit_value = (byte >> shift) & 1;
            value |= u32::from(bit_value) << index;
            bit = bit.checked_add(1).ok_or(Error::Invariant)?;
        }
        *slot = base
            .checked_sub(i32::try_from(value).map_err(|_| Error::Invariant)?)
            .ok_or(Error::Invariant)?;
    }
    Ok(())
}

fn pack_bits(output: &mut [u8], position: &mut usize, value: u32, bits: u32) -> Result<(), Error> {
    for index in 0..bits {
        if (value >> index) & 1 != 0 {
            let byte = output.get_mut(*position / 8).ok_or(Error::Invariant)?;
            *byte |= 1 << (*position % 8);
        }
        *position = position.checked_add(1).ok_or(Error::Invariant)?;
    }
    Ok(())
}

fn hint_unpack(
    bytes: &[u8],
    omega: usize,
    k: usize,
) -> Result<Option<[[u8; MAX_N]; MAX_K]>, Error> {
    if bytes.len() != omega + k {
        return Ok(None);
    }
    let mut hint = [[0_u8; MAX_N]; MAX_K];
    let mut index = 0_usize;
    for i in 0..k {
        let end = usize::from(*bytes.get(omega + i).ok_or(Error::Invariant)?);
        if end < index || end > omega {
            return Ok(None);
        }
        let first = index;
        while index < end {
            if index > first {
                let previous = *bytes.get(index - 1).ok_or(Error::Invariant)?;
                let current = *bytes.get(index).ok_or(Error::Invariant)?;
                if previous >= current {
                    return Ok(None);
                }
            }
            let coefficient = usize::from(*bytes.get(index).ok_or(Error::Invariant)?);
            if let Some(row) = hint.get_mut(i) {
                if let Some(slot) = row.get_mut(coefficient) {
                    *slot = 1;
                }
            }
            index = index.checked_add(1).ok_or(Error::Invariant)?;
        }
    }
    for i in index..omega {
        if *bytes.get(i).ok_or(Error::Invariant)? != 0 {
            return Ok(None);
        }
    }
    Ok(Some(hint))
}

fn sample_in_ball(seed: &[u8], tau: usize) -> Result<[i32; MAX_N], Error> {
    let mut challenge = [0_i32; MAX_N];
    let mut hash = Shake256::new();
    hash.update(seed);
    let mut signs = [0_u8; 8];
    hash.squeeze(&mut signs);
    let signs = u64::from_le_bytes(signs);
    if tau > 64 || tau > MAX_N {
        return Err(Error::Invariant);
    }
    for i in (MAX_N - tau)..MAX_N {
        let mut byte = [0_u8; 1];
        let mut attempts = 0_usize;
        loop {
            hash.squeeze(&mut byte);
            if usize::from(byte[0]) <= i {
                break;
            }
            attempts = attempts.checked_add(1).ok_or(Error::LimitExceeded)?;
            if attempts > 1_024 {
                return Err(Error::LimitExceeded);
            }
        }
        let j = usize::from(byte[0]);
        challenge[i] = *challenge.get(j).ok_or(Error::Invariant)?;
        let sign = (signs >> (i + tau - MAX_N)) & 1;
        challenge[j] = if sign == 0 { 1 } else { -1 };
    }
    Ok(challenge)
}

fn expand_a_poly(
    rho: &[u8],
    s: usize,
    r: usize,
    output: &mut [i32; MAX_N],
    zetas: &[u32; MAX_N],
) -> Result<(), Error> {
    let mut seed = [0_u8; 34];
    seed.get_mut(..32)
        .ok_or(Error::Invariant)?
        .copy_from_slice(rho.get(..32).ok_or(Error::Invariant)?);
    if let Some(slot) = seed.get_mut(32) {
        *slot = u8::try_from(s).map_err(|_error| Error::Invariant)?;
    }
    if let Some(slot) = seed.get_mut(33) {
        *slot = u8::try_from(r).map_err(|_error| Error::Invariant)?;
    }
    let mut hash = Shake128::new();
    hash.update(&seed);
    let mut index = 0_usize;
    let mut attempts = 0_usize;
    while index < MAX_N {
        let mut bytes = [0_u8; 3];
        hash.squeeze(&mut bytes);
        let value =
            (u32::from(bytes[2] & 0x7f) << 16) | (u32::from(bytes[1]) << 8) | u32::from(bytes[0]);
        if i64::from(value) < Q {
            output[index] = i32::try_from(value).map_err(|_| Error::Invariant)?;
            index = index.checked_add(1).ok_or(Error::Invariant)?;
        }
        attempts = attempts.checked_add(1).ok_or(Error::LimitExceeded)?;
        if attempts > 1_048_576 {
            return Err(Error::LimitExceeded);
        }
    }
    inverse_ntt(output, zetas);
    Ok(())
}

fn multiply_accumulate(a: &[i32; MAX_N], b: &[i32; MAX_N], output: &mut [i64; MAX_N]) {
    for i in 0..MAX_N {
        let left = i64::from(a[i]);
        if left == 0 {
            continue;
        }
        for j in 0..MAX_N {
            let term = left * i64::from(b[j]);
            let index = i + j;
            if index < MAX_N {
                output[index] += term;
            } else {
                output[index - MAX_N] -= term;
            }
        }
    }
}

fn multiply_sparse(a: &[i32; MAX_N], b: &[i32; MAX_N], output: &mut [i64; MAX_N]) {
    for j in 0..MAX_N {
        let left = i64::from(a[j]);
        if left == 0 {
            continue;
        }
        for i in 0..MAX_N {
            let term = left * i64::from(b[i]);
            let index = i + j;
            if index < MAX_N {
                output[index] += term;
            } else {
                output[index - MAX_N] -= term;
            }
        }
    }
}

const fn mod_q(value: i64) -> i64 {
    let remainder = value % Q;
    if remainder < 0 {
        remainder + Q
    } else {
        remainder
    }
}

fn decompose(value: i64, gamma2: i32) -> (i64, i64) {
    let alpha = i64::from(gamma2) * 2;
    let r_plus = mod_q(value);
    let mut r0 = r_plus % alpha;
    if r0 > alpha / 2 {
        r0 -= alpha;
    }
    if r_plus - r0 == Q - 1 {
        (0, r0 - 1)
    } else {
        ((r_plus - r0) / alpha, r0)
    }
}

fn use_hint(hint: bool, value: i64, gamma2: i32) -> Result<i32, Error> {
    let modulus = (Q - 1) / (i64::from(gamma2) * 2);
    let (r1, r0) = decompose(value, gamma2);
    let result = if hint {
        if r0 > 0 {
            (r1 + 1).rem_euclid(modulus)
        } else {
            (r1 - 1).rem_euclid(modulus)
        }
    } else {
        r1
    };
    i32::try_from(result).map_err(|_| Error::Invariant)
}

fn zetas() -> [u32; MAX_N] {
    let mut values = [0_u32; MAX_N];
    for k in 1..MAX_N {
        values[k] = pow_mod(
            1_753,
            u32::from(u8::try_from(k).unwrap_or(0).reverse_bits()),
            Q_U32,
        );
    }
    values
}

fn pow_mod(base: u32, exponent: u32, modulus: u32) -> u32 {
    let mut result = 1_u64;
    let mut base = u64::from(base);
    let mut exponent = exponent;
    let modulus = u64::from(modulus);
    while exponent > 0 {
        if exponent & 1 == 1 {
            result = (result * base) % modulus;
        }
        base = (base * base) % modulus;
        exponent >>= 1;
    }
    u32::try_from(result).unwrap_or(0)
}

fn inverse_ntt(values: &mut [i32; MAX_N], zetas: &[u32; MAX_N]) {
    let mut m = MAX_N;
    let mut len = 1_usize;
    while len < MAX_N {
        let mut start = 0_usize;
        while start < MAX_N {
            m -= 1;
            let z = mod_q(-i64::from(zetas.get(m).copied().unwrap_or(0)));
            for j in start..start + len {
                let t = i64::from(values[j]);
                let u = i64::from(values[j + len]);
                values[j] = i32::try_from(mod_q(t + u)).unwrap_or(0);
                let difference = mod_q(t - u);
                values[j + len] = i32::try_from(mod_q(z * difference)).unwrap_or(0);
            }
            start += 2 * len;
        }
        len *= 2;
    }
    let factor = 8_347_681_i64;
    for value in values.iter_mut() {
        *value = i32::try_from(mod_q(factor * i64::from(*value))).unwrap_or(0);
    }
}

#[cfg(test)]
mod tests {
    #![allow(
        clippy::arithmetic_side_effects,
        clippy::expect_used,
        clippy::indexing_slicing,
        clippy::unwrap_used
    )]

    use super::{ParameterSet, PreHash, verify, verify_prehash, verify_with_context};

    macro_rules! fixture_test {
        ($name:ident, $set:expr, $stem:literal) => {
            #[test]
            fn $name() {
                let public_key = include_bytes!(concat!("../../tests/fixtures/", $stem, "_pk.bin"));
                let message = include_bytes!(concat!("../../tests/fixtures/", $stem, "_msg.bin"));
                let signature = include_bytes!(concat!("../../tests/fixtures/", $stem, "_sig.bin"));
                assert!(verify($set, public_key, message, signature).expect("verify"));
            }
        };
    }

    fixture_test!(verifies_ml_dsa_44, ParameterSet::MlDsa44, "ml_dsa_44");
    fixture_test!(verifies_ml_dsa_65, ParameterSet::MlDsa65, "ml_dsa_65");
    fixture_test!(verifies_ml_dsa_87, ParameterSet::MlDsa87, "ml_dsa_87");

    #[test]
    fn rejects_tampered_message() {
        let public_key = include_bytes!("../../tests/fixtures/ml_dsa_44_pk.bin");
        let message = include_bytes!("../../tests/fixtures/ml_dsa_44_msg.bin");
        let signature = include_bytes!("../../tests/fixtures/ml_dsa_44_sig.bin");
        let mut tampered = *message;
        tampered[0] ^= 1;
        assert!(!verify(ParameterSet::MlDsa44, public_key, &tampered, signature).expect("verify"));
    }

    #[test]
    fn rejects_tampered_signature() {
        let public_key = include_bytes!("../../tests/fixtures/ml_dsa_44_pk.bin");
        let message = include_bytes!("../../tests/fixtures/ml_dsa_44_msg.bin");
        let signature = include_bytes!("../../tests/fixtures/ml_dsa_44_sig.bin");
        let mut tampered = *signature;
        tampered[0] ^= 1;
        assert!(!verify(ParameterSet::MlDsa44, public_key, message, &tampered).expect("verify"));
    }

    #[test]
    fn reports_parameter_lengths() {
        assert_eq!(ParameterSet::MlDsa44.public_key_len(), 1_312);
        assert_eq!(ParameterSet::MlDsa44.signature_len(), 2_420);
        assert_eq!(ParameterSet::MlDsa87.public_key_len(), 2_592);
        assert_eq!(ParameterSet::MlDsa87.signature_len(), 4_627);
    }
    #[test]
    fn verifies_context_signature() {
        let public_key = include_bytes!("../../tests/fixtures/ml_dsa_65_ctx_pk.bin");
        let message = include_bytes!("../../tests/fixtures/ml_dsa_ctx_msg.bin");
        let signature = include_bytes!("../../tests/fixtures/ml_dsa_65_ctx_sig.bin");
        let context = include_bytes!("../../tests/fixtures/ml_dsa_ctx_context.bin");
        assert!(
            verify_with_context(
                ParameterSet::MlDsa65,
                public_key,
                message,
                signature,
                context
            )
            .expect("verify")
        );
        assert!(
            !verify_with_context(
                ParameterSet::MlDsa65,
                public_key,
                message,
                signature,
                b"wrong-context"
            )
            .expect("verify")
        );
        assert!(!verify(ParameterSet::MlDsa65, public_key, message, signature).expect("verify"));
        let mut tampered = message.to_vec();
        tampered[0] ^= 1;
        assert!(
            !verify_with_context(
                ParameterSet::MlDsa65,
                public_key,
                &tampered,
                signature,
                context
            )
            .expect("verify")
        );
    }

    #[test]
    fn verifies_hash_mldsa_sha512() {
        let public_key = include_bytes!("../../tests/fixtures/ml_dsa_65_ctx_pk.bin");
        let message = include_bytes!("../../tests/fixtures/ml_dsa_ctx_msg.bin");
        let signature = include_bytes!("../../tests/fixtures/ml_dsa_65_hash_sig.bin");
        let context = include_bytes!("../../tests/fixtures/ml_dsa_ctx_context.bin");
        assert!(
            verify_prehash(
                ParameterSet::MlDsa65,
                public_key,
                message,
                signature,
                context,
                PreHash::Sha512
            )
            .expect("verify")
        );
        assert!(matches!(
            verify_prehash(
                ParameterSet::MlDsa65,
                public_key,
                message,
                signature,
                context,
                PreHash::Shake128
            ),
            Err(crate::error::Error::UnsupportedHash)
        ));
        let mut tampered = message.to_vec();
        tampered[0] ^= 1;
        assert!(
            !verify_prehash(
                ParameterSet::MlDsa65,
                public_key,
                &tampered,
                signature,
                context,
                PreHash::Sha512
            )
            .expect("verify")
        );
    }

    #[test]
    fn verifies_shake128_hash_mldsa_44() {
        let public_key = include_bytes!("../../tests/fixtures/ml_dsa_44_shake_pk.bin");
        let message = include_bytes!("../../tests/fixtures/ml_dsa_ctx_msg.bin");
        let signature = include_bytes!("../../tests/fixtures/ml_dsa_44_shake_sig.bin");
        let context = include_bytes!("../../tests/fixtures/ml_dsa_ctx_context.bin");
        assert!(
            verify_prehash(
                ParameterSet::MlDsa44,
                public_key,
                message,
                signature,
                context,
                PreHash::Shake128
            )
            .expect("verify")
        );
    }

    #[test]
    fn rejects_overlong_context_and_weak_prehash() {
        let public_key = include_bytes!("../../tests/fixtures/ml_dsa_65_ctx_pk.bin");
        let message = include_bytes!("../../tests/fixtures/ml_dsa_ctx_msg.bin");
        let signature = include_bytes!("../../tests/fixtures/ml_dsa_65_hash_sig.bin");
        let context = [0x41_u8; 256];
        assert!(
            verify_with_context(
                ParameterSet::MlDsa65,
                public_key,
                message,
                signature,
                &context
            )
            .is_err()
        );
        assert!(
            verify_prehash(
                ParameterSet::MlDsa65,
                public_key,
                message,
                signature,
                b"",
                PreHash::Sha256
            )
            .is_err()
        );
    }
}
