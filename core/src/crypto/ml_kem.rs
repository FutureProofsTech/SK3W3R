//! ML-KEM key encapsulation (FIPS 203).
//!
//! Supports ML-KEM-512, ML-KEM-768, and ML-KEM-1024. Key generation,
//! encapsulation, and decapsulation are allocation-free and bounded. Sampling
//! uses the FIPS 203 loop bound of 280 rejections; exceeding it returns
//! [`Error::LimitExceeded`] rather than looping without limit.

#![allow(clippy::arithmetic_side_effects)] // Bounded coefficient arithmetic modulo q.
#![allow(clippy::indexing_slicing)] // Fixed-size 256-coefficient buffers.
#![allow(clippy::many_single_char_names)] // Names follow FIPS 203.
#![allow(clippy::needless_range_loop)] // Polynomial loops use coefficient indices.

use crate::crypto::shake::{Shake128, Shake256, sha3_256, sha3_512};
use crate::error::Error;

const Q: u16 = 3_329;
const Q_U32: u32 = 3_329;
const N: usize = 256;
const MAX_K: usize = 4;
const POLY_BYTES: usize = 384;
const MAX_SAMPLE_ITERATIONS: usize = 280;
const MAX_CIPHERTEXT_BYTES: usize = 1_568;

type Poly = [u16; N];

/// Approved ML-KEM parameter sets.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
#[non_exhaustive]
pub enum ParameterSet {
    /// `ML-KEM-512`.
    MlKem512,
    /// `ML-KEM-768`.
    MlKem768,
    /// `ML-KEM-1024`.
    MlKem1024,
}

impl ParameterSet {
    /// Returns the FIPS 203 parameter-set name.
    #[inline]
    #[must_use]
    pub const fn name(self) -> &'static str {
        match self {
            Self::MlKem512 => "ML-KEM-512",
            Self::MlKem768 => "ML-KEM-768",
            Self::MlKem1024 => "ML-KEM-1024",
        }
    }

    /// Returns the claimed security strength in bits.
    #[inline]
    #[must_use]
    pub const fn security_bits(self) -> u16 {
        match self {
            Self::MlKem512 => 128,
            Self::MlKem768 => 192,
            Self::MlKem1024 => 256,
        }
    }

    /// Returns the encapsulation-key size in bytes.
    #[inline]
    #[must_use]
    pub const fn encapsulation_key_len(self) -> usize {
        384 * self.params().k + 32
    }

    /// Returns the decapsulation-key size in bytes.
    #[inline]
    #[must_use]
    pub const fn decapsulation_key_len(self) -> usize {
        768 * self.params().k + 96
    }

    /// Returns the ciphertext size in bytes.
    #[inline]
    #[must_use]
    pub const fn ciphertext_len(self) -> usize {
        32 * (self.params().du * self.params().k + self.params().dv)
    }

    const fn params(self) -> Params {
        match self {
            Self::MlKem512 => Params::new(2, 3, 2, 10, 4),
            Self::MlKem768 => Params::new(3, 2, 2, 10, 4),
            Self::MlKem1024 => Params::new(4, 2, 2, 11, 5),
        }
    }
}

#[derive(Debug, Clone, Copy)]
struct Params {
    k: usize,
    eta1: usize,
    eta2: usize,
    du: usize,
    dv: usize,
}

impl Params {
    const fn new(k: usize, eta1: usize, eta2: usize, du: usize, dv: usize) -> Self {
        Self {
            k,
            eta1,
            eta2,
            du,
            dv,
        }
    }
}

/// Deterministically generates a key pair from FIPS 203 seeds.
///
/// The caller supplies 32-byte `d` and `z` values and correctly sized output
/// buffers. This is the internal algorithm used for known-answer testing and
/// for re-expanding a stored seed.
///
/// # Errors
///
/// Returns [`Error::UnsupportedKey`] for a parameter/buffer size mismatch and
/// [`Error::LimitExceeded`] if rejection sampling exceeds the FIPS bound.
#[inline]
pub fn keygen_internal(
    parameter_set: ParameterSet,
    d: &[u8; 32],
    z: &[u8; 32],
    encapsulation_key: &mut [u8],
    decapsulation_key: &mut [u8],
) -> Result<(), Error> {
    let params = parameter_set.params();
    if encapsulation_key.len() != parameter_set.encapsulation_key_len()
        || decapsulation_key.len() != parameter_set.decapsulation_key_len()
    {
        return Err(Error::UnsupportedKey);
    }

    let mut expanded = [0_u8; 64];
    let mut seed_input = [0_u8; 33];
    seed_input
        .get_mut(..32)
        .ok_or(Error::Invariant)?
        .copy_from_slice(d);
    *seed_input.get_mut(32).ok_or(Error::Invariant)? =
        u8::try_from(params.k).map_err(|_error| Error::Invariant)?;
    sha3_512(&seed_input, &mut expanded);
    let mut rho = [0_u8; 32];
    rho.copy_from_slice(expanded.get(..32).ok_or(Error::Invariant)?);
    let mut sigma = [0_u8; 32];
    sigma.copy_from_slice(expanded.get(32..64).ok_or(Error::Invariant)?);

    let mut s = [[0_u16; N]; MAX_K];
    let mut e = [[0_u16; N]; MAX_K];
    let mut nonce = 0_u8;
    for index in 0..params.k {
        let mut randomness = [0_u8; 192];
        let bytes = randomness
            .get_mut(..64 * params.eta1)
            .ok_or(Error::Invariant)?;
        prf(params.eta1, &sigma, nonce, bytes)?;
        sample_poly_cbd(params.eta1, bytes, &mut s[index])?;
        nonce = nonce.checked_add(1).ok_or(Error::Invariant)?;
    }
    for index in 0..params.k {
        let mut randomness = [0_u8; 192];
        let bytes = randomness
            .get_mut(..64 * params.eta1)
            .ok_or(Error::Invariant)?;
        prf(params.eta1, &sigma, nonce, bytes)?;
        sample_poly_cbd(params.eta1, bytes, &mut e[index])?;
        nonce = nonce.checked_add(1).ok_or(Error::Invariant)?;
    }

    for index in 0..params.k {
        ntt(&mut s[index]);
        ntt(&mut e[index]);
    }

    for row in 0..params.k {
        let mut accumulator = [0_u16; N];
        for column in 0..params.k {
            let mut matrix_entry = [0_u16; N];
            sample_ntt(
                &rho,
                u8::try_from(column).map_err(|_error| Error::Invariant)?,
                u8::try_from(row).map_err(|_error| Error::Invariant)?,
                &mut matrix_entry,
            )?;
            let product = multiply_ntts(&matrix_entry, &s[column]);
            add_assign(&mut accumulator, &product);
        }
        add_assign(&mut accumulator, &e[row]);
        let start = row * POLY_BYTES;
        encode12(
            &accumulator,
            encapsulation_key
                .get_mut(start..start + POLY_BYTES)
                .ok_or(Error::Invariant)?,
        )?;
    }
    let rho_start = 384 * params.k;
    encapsulation_key
        .get_mut(rho_start..rho_start + 32)
        .ok_or(Error::Invariant)?
        .copy_from_slice(&rho);

    for row in 0..params.k {
        let start = row * POLY_BYTES;
        encode12(
            &s[row],
            decapsulation_key
                .get_mut(start..start + POLY_BYTES)
                .ok_or(Error::Invariant)?,
        )?;
    }

    let ek_length = parameter_set.encapsulation_key_len();
    let ek_copy_start = 384 * params.k;
    decapsulation_key
        .get_mut(ek_copy_start..ek_copy_start + ek_length)
        .ok_or(Error::Invariant)?
        .copy_from_slice(encapsulation_key);

    let mut ek_hash = [0_u8; 32];
    sha3_256(encapsulation_key, &mut ek_hash);
    let hash_start = 768 * params.k + 32;
    decapsulation_key
        .get_mut(hash_start..hash_start + 32)
        .ok_or(Error::Invariant)?
        .copy_from_slice(&ek_hash);
    let z_start = 768 * params.k + 64;
    decapsulation_key
        .get_mut(z_start..z_start + 32)
        .ok_or(Error::Invariant)?
        .copy_from_slice(z);

    Ok(())
}

/// Validates an encapsulation key as required by FIPS 203 Section 7.2.
///
/// # Errors
///
/// Returns [`Error::UnsupportedKey`] when the length is wrong or the encoded
/// coefficients are not a canonical 12-bit encoding modulo q.
#[inline]
pub fn validate_encapsulation_key(
    parameter_set: ParameterSet,
    encapsulation_key: &[u8],
) -> Result<(), Error> {
    let params = parameter_set.params();
    if encapsulation_key.len() != parameter_set.encapsulation_key_len() {
        return Err(Error::UnsupportedKey);
    }
    for index in 0..params.k {
        let start = index * POLY_BYTES;
        let encoded = encapsulation_key
            .get(start..start + POLY_BYTES)
            .ok_or(Error::UnsupportedKey)?;
        let mut canonical = [0_u8; POLY_BYTES];
        let mut polynomial = [0_u16; N];
        decode12(encoded, &mut polynomial)?;
        encode12(&polynomial, &mut canonical)?;
        if canonical != encoded {
            return Err(Error::UnsupportedKey);
        }
    }
    Ok(())
}

/// Validates a decapsulation key as required by FIPS 203 Section 7.3.
///
/// # Errors
///
/// Returns [`Error::UnsupportedKey`] when the length is wrong or the embedded
/// encapsulation-key hash does not match.
#[inline]
pub fn validate_decapsulation_key(
    parameter_set: ParameterSet,
    decapsulation_key: &[u8],
) -> Result<(), Error> {
    let params = parameter_set.params();
    if decapsulation_key.len() != parameter_set.decapsulation_key_len() {
        return Err(Error::UnsupportedKey);
    }
    let ek_start = 384 * params.k;
    let ek_end = ek_start + parameter_set.encapsulation_key_len();
    let encapsulation_key = decapsulation_key
        .get(ek_start..ek_end)
        .ok_or(Error::UnsupportedKey)?;
    let hash_start = 768 * params.k + 32;
    let stored_hash = decapsulation_key
        .get(hash_start..hash_start + 32)
        .ok_or(Error::UnsupportedKey)?;
    let mut computed = [0_u8; 32];
    sha3_256(encapsulation_key, &mut computed);
    if computed != stored_hash {
        return Err(Error::UnsupportedKey);
    }
    Ok(())
}

/// Deterministically encapsulates using a caller-supplied 32-byte message.
///
/// The encapsulation key is validated before use.
///
/// # Errors
///
/// Returns [`Error::UnsupportedKey`] for an invalid key or buffer, and
/// [`Error::LimitExceeded`] if rejection sampling exceeds the FIPS bound.
#[inline]
pub fn encaps_internal(
    parameter_set: ParameterSet,
    encapsulation_key: &[u8],
    message: &[u8; 32],
    shared_secret: &mut [u8; 32],
    ciphertext: &mut [u8],
) -> Result<(), Error> {
    let params = parameter_set.params();
    if ciphertext.len() != parameter_set.ciphertext_len() {
        return Err(Error::UnsupportedKey);
    }
    validate_encapsulation_key(parameter_set, encapsulation_key)?;

    let mut ek_hash = [0_u8; 32];
    sha3_256(encapsulation_key, &mut ek_hash);
    let mut seed_input = [0_u8; 64];
    seed_input
        .get_mut(..32)
        .ok_or(Error::Invariant)?
        .copy_from_slice(message);
    seed_input
        .get_mut(32..64)
        .ok_or(Error::Invariant)?
        .copy_from_slice(&ek_hash);
    let mut expanded = [0_u8; 64];
    sha3_512(&seed_input, &mut expanded);
    shared_secret.copy_from_slice(expanded.get(..32).ok_or(Error::Invariant)?);
    let mut randomness = [0_u8; 32];
    randomness.copy_from_slice(expanded.get(32..64).ok_or(Error::Invariant)?);

    k_pke_encrypt(&params, encapsulation_key, message, &randomness, ciphertext)
}

/// Decapsulates a ciphertext, applying implicit rejection on failure.
///
/// The decapsulation key and ciphertext are validated before use. A malformed
/// ciphertext that is structurally valid produces a pseudorandom shared secret
/// as specified by FIPS 203; only an invalid key length/hash or ciphertext
/// length is an error.
///
/// # Errors
///
/// Returns [`Error::UnsupportedKey`] for invalid key or ciphertext lengths and
/// for an inconsistent decapsulation-key hash.
#[inline]
pub fn decaps_internal(
    parameter_set: ParameterSet,
    decapsulation_key: &[u8],
    ciphertext: &[u8],
    shared_secret: &mut [u8; 32],
) -> Result<(), Error> {
    let params = parameter_set.params();
    validate_decapsulation_key(parameter_set, decapsulation_key)?;
    if ciphertext.len() != parameter_set.ciphertext_len() {
        return Err(Error::UnsupportedKey);
    }

    let dk_pke_end = 384 * params.k;
    let dk_pke = decapsulation_key
        .get(..dk_pke_end)
        .ok_or(Error::UnsupportedKey)?;
    let ek_start = dk_pke_end;
    let ek_end = ek_start + parameter_set.encapsulation_key_len();
    let encapsulation_key = decapsulation_key
        .get(ek_start..ek_end)
        .ok_or(Error::UnsupportedKey)?;
    let hash_start = 768 * params.k + 32;
    let hash_end = hash_start + 32;
    let stored_hash = decapsulation_key
        .get(hash_start..hash_end)
        .ok_or(Error::UnsupportedKey)?;
    let z_start = 768 * params.k + 64;
    let z = decapsulation_key
        .get(z_start..z_start + 32)
        .ok_or(Error::UnsupportedKey)?;

    let mut message = [0_u8; 32];
    k_pke_decrypt(&params, dk_pke, ciphertext, &mut message)?;

    let mut seed_input = [0_u8; 64];
    seed_input
        .get_mut(..32)
        .ok_or(Error::Invariant)?
        .copy_from_slice(&message);
    seed_input
        .get_mut(32..64)
        .ok_or(Error::Invariant)?
        .copy_from_slice(stored_hash);
    let mut expanded = [0_u8; 64];
    sha3_512(&seed_input, &mut expanded);
    let mut candidate = [0_u8; 32];
    candidate.copy_from_slice(expanded.get(..32).ok_or(Error::Invariant)?);
    let mut randomness = [0_u8; 32];
    randomness.copy_from_slice(expanded.get(32..64).ok_or(Error::Invariant)?);

    let mut rejection = [0_u8; 32];
    let mut hash = Shake256::new();
    hash.update(z);
    hash.update(ciphertext);
    hash.squeeze(&mut rejection);

    let mut reencrypted = [0_u8; MAX_CIPHERTEXT_BYTES];
    let reencrypted = reencrypted
        .get_mut(..parameter_set.ciphertext_len())
        .ok_or(Error::Invariant)?;
    k_pke_encrypt(
        &params,
        encapsulation_key,
        &message,
        &randomness,
        reencrypted,
    )?;

    let mut difference = 0_u8;
    for (&left, &right) in ciphertext.iter().zip(reencrypted.iter()) {
        difference |= left ^ right;
    }
    let mask = 0_u8.wrapping_sub(u8::from(difference != 0));
    for ((slot, &candidate_byte), &rejection_byte) in shared_secret
        .iter_mut()
        .zip(candidate.iter())
        .zip(rejection.iter())
    {
        *slot = (candidate_byte & !mask) | (rejection_byte & mask);
    }

    Ok(())
}

fn k_pke_encrypt(
    params: &Params,
    encapsulation_key: &[u8],
    message: &[u8; 32],
    randomness: &[u8; 32],
    ciphertext: &mut [u8],
) -> Result<(), Error> {
    let mut t = [[0_u16; N]; MAX_K];
    for index in 0..params.k {
        let start = index * POLY_BYTES;
        decode12(
            encapsulation_key
                .get(start..start + POLY_BYTES)
                .ok_or(Error::UnsupportedKey)?,
            &mut t[index],
        )?;
    }
    let rho_start = 384 * params.k;
    let rho = encapsulation_key
        .get(rho_start..rho_start + 32)
        .ok_or(Error::UnsupportedKey)?;

    let mut y = [[0_u16; N]; MAX_K];
    let mut e1 = [[0_u16; N]; MAX_K];
    let mut nonce = 0_u8;
    for index in 0..params.k {
        let mut sample = [0_u8; 192];
        let bytes = sample.get_mut(..64 * params.eta1).ok_or(Error::Invariant)?;
        prf(params.eta1, randomness, nonce, bytes)?;
        sample_poly_cbd(params.eta1, bytes, &mut y[index])?;
        nonce = nonce.checked_add(1).ok_or(Error::Invariant)?;
    }
    for index in 0..params.k {
        let mut sample = [0_u8; 128];
        let bytes = sample.get_mut(..64 * params.eta2).ok_or(Error::Invariant)?;
        prf(params.eta2, randomness, nonce, bytes)?;
        sample_poly_cbd(params.eta2, bytes, &mut e1[index])?;
        nonce = nonce.checked_add(1).ok_or(Error::Invariant)?;
    }
    let mut e2 = [0_u16; N];
    {
        let mut sample = [0_u8; 128];
        let bytes = sample.get_mut(..64 * params.eta2).ok_or(Error::Invariant)?;
        prf(params.eta2, randomness, nonce, bytes)?;
        sample_poly_cbd(params.eta2, bytes, &mut e2)?;
    }

    let mut y_hat = y;
    for polynomial in y_hat.get_mut(..params.k).ok_or(Error::Invariant)? {
        ntt(polynomial);
    }

    let mut message_bits = [0_u8; 32];
    encode1_compressed_message(message, &mut message_bits)?;

    let c1_length = 32 * params.du * params.k;
    for row in 0..params.k {
        let mut accumulator = [0_u16; N];
        for column in 0..params.k {
            let mut matrix_entry = [0_u16; N];
            sample_ntt(
                rho,
                u8::try_from(row).map_err(|_error| Error::Invariant)?,
                u8::try_from(column).map_err(|_error| Error::Invariant)?,
                &mut matrix_entry,
            )?;
            let product = multiply_ntts(&matrix_entry, &y_hat[column]);
            add_assign(&mut accumulator, &product);
        }
        inv_ntt(&mut accumulator);
        add_assign(&mut accumulator, &e1[row]);
        let start = row * 32 * params.du;
        encode_compressed(
            &accumulator,
            params.du,
            ciphertext
                .get_mut(start..start + 32 * params.du)
                .ok_or(Error::Invariant)?,
        )?;
    }

    let mut v = [0_u16; N];
    for column in 0..params.k {
        let product = multiply_ntts(&t[column], &y_hat[column]);
        add_assign(&mut v, &product);
    }
    inv_ntt(&mut v);
    add_assign(&mut v, &e2);
    let mut message_poly = [0_u16; N];
    decode1_raw(&message_bits, &mut message_poly)?;
    add_assign(&mut v, &message_poly);
    encode_compressed(
        &v,
        params.dv,
        ciphertext
            .get_mut(c1_length..c1_length + 32 * params.dv)
            .ok_or(Error::Invariant)?,
    )?;

    Ok(())
}

fn k_pke_decrypt(
    params: &Params,
    decapsulation_key: &[u8],
    ciphertext: &[u8],
    message: &mut [u8; 32],
) -> Result<(), Error> {
    let mut s_hat = [[0_u16; N]; MAX_K];
    for index in 0..params.k {
        let start = index * POLY_BYTES;
        decode12(
            decapsulation_key
                .get(start..start + POLY_BYTES)
                .ok_or(Error::UnsupportedKey)?,
            &mut s_hat[index],
        )?;
    }

    let c1_length = 32 * params.du * params.k;
    let mut accumulator = [0_u16; N];
    for index in 0..params.k {
        let start = index * 32 * params.du;
        let mut u = [0_u16; N];
        decode_compressed(
            ciphertext
                .get(start..start + 32 * params.du)
                .ok_or(Error::UnsupportedKey)?,
            params.du,
            &mut u,
        )?;
        ntt(&mut u);
        let product = multiply_ntts(&s_hat[index], &u);
        add_assign(&mut accumulator, &product);
    }
    inv_ntt(&mut accumulator);

    let mut v = [0_u16; N];
    decode_compressed(
        ciphertext
            .get(c1_length..c1_length + 32 * params.dv)
            .ok_or(Error::UnsupportedKey)?,
        params.dv,
        &mut v,
    )?;

    let mut difference = [0_u16; N];
    for index in 0..N {
        difference[index] = subtract_mod(v[index], accumulator[index]);
    }
    decode1_compressed_message(&difference, message);

    Ok(())
}

fn prf(eta: usize, seed: &[u8; 32], nonce: u8, output: &mut [u8]) -> Result<(), Error> {
    if output.len() != 64 * eta {
        return Err(Error::Invariant);
    }
    let mut hash = Shake256::new();
    hash.update(seed);
    hash.update(&[nonce]);
    hash.squeeze(output);
    Ok(())
}

fn sample_ntt(
    rho: &[u8],
    first_index: u8,
    second_index: u8,
    polynomial: &mut Poly,
) -> Result<(), Error> {
    let mut hash = Shake128::new();
    hash.update(rho);
    hash.update(&[first_index, second_index]);
    let mut filled = 0_usize;
    for _ in 0..MAX_SAMPLE_ITERATIONS {
        let mut bytes = [0_u8; 3];
        hash.squeeze(&mut bytes);
        let first = u16::from(bytes[0]) | (u16::from(bytes[1] & 0x0f) << 8);
        let second = (u16::from(bytes[1]) >> 4) | (u16::from(bytes[2]) << 4);
        if first < Q {
            if let Some(slot) = polynomial.get_mut(filled) {
                *slot = first;
            }
            filled = filled.saturating_add(1);
        }
        if filled == N {
            return Ok(());
        }
        if second < Q {
            if let Some(slot) = polynomial.get_mut(filled) {
                *slot = second;
            }
            filled = filled.saturating_add(1);
        }
        if filled == N {
            return Ok(());
        }
    }
    Err(Error::LimitExceeded)
}

fn sample_poly_cbd(eta: usize, bytes: &[u8], polynomial: &mut Poly) -> Result<(), Error> {
    if bytes.len() < 64 * eta {
        return Err(Error::Invariant);
    }
    for (index, slot) in polynomial.iter_mut().enumerate() {
        let mut x = 0_u16;
        let mut y = 0_u16;
        for bit in 0..eta {
            x = x.saturating_add(u16::from(bit_at(bytes, 2 * eta * index + bit)?));
            y = y.saturating_add(u16::from(bit_at(bytes, 2 * eta * index + eta + bit)?));
        }
        *slot = if x >= y { x - y } else { Q - (y - x) };
    }
    Ok(())
}

fn bit_at(bytes: &[u8], index: usize) -> Result<u8, Error> {
    let byte = bytes.get(index / 8).copied().ok_or(Error::Invariant)?;
    let shift = u32::try_from(index % 8).map_err(|_error| Error::Invariant)?;
    Ok((byte >> shift) & 1)
}

fn ntt(polynomial: &mut Poly) {
    let mut zeta_index = 1_usize;
    let mut length = 128_usize;
    while length >= 2 {
        let mut start = 0_usize;
        while start < N {
            let zeta = ZETAS.get(zeta_index).copied().unwrap_or(0);
            zeta_index = zeta_index.saturating_add(1);
            for index in start..start + length {
                let target = index + length;
                let product = multiply_mod(zeta, polynomial[target]);
                polynomial[target] = subtract_mod(polynomial[index], product);
                polynomial[index] = add_mod(polynomial[index], product);
            }
            start += 2 * length;
        }
        length /= 2;
    }
}

fn inv_ntt(polynomial: &mut Poly) {
    let mut zeta_index = 127_usize;
    let mut length = 2_usize;
    while length <= 128 {
        let mut start = 0_usize;
        while start < N {
            let zeta = ZETAS.get(zeta_index).copied().unwrap_or(0);
            zeta_index = zeta_index.saturating_sub(1);
            for index in start..start + length {
                let target = index + length;
                let value = polynomial[index];
                polynomial[index] = add_mod(value, polynomial[target]);
                polynomial[target] = multiply_mod(zeta, subtract_mod(polynomial[target], value));
            }
            start += 2 * length;
        }
        length *= 2;
    }
    for coefficient in polynomial.iter_mut() {
        *coefficient = multiply_mod(*coefficient, 3_303);
    }
}

fn multiply_ntts(left: &Poly, right: &Poly) -> Poly {
    let mut output = [0_u16; N];
    for index in 0..128 {
        let gamma = GAMMAS.get(index).copied().unwrap_or(0);
        let a0 = left[2 * index];
        let a1 = left[2 * index + 1];
        let b0 = right[2 * index];
        let b1 = right[2 * index + 1];
        output[2 * index] = add_mod(
            multiply_mod(a0, b0),
            multiply_mod(multiply_mod(a1, b1), gamma),
        );
        output[2 * index + 1] = add_mod(multiply_mod(a0, b1), multiply_mod(a1, b0));
    }
    output
}

fn add_assign(target: &mut Poly, addend: &Poly) {
    for (slot, value) in target.iter_mut().zip(addend.iter()) {
        *slot = add_mod(*slot, *value);
    }
}

const fn add_mod(left: u16, right: u16) -> u16 {
    let sum = widen_u16(left) + widen_u16(right);
    let difference = sum.wrapping_sub(Q_U32);
    let at_least_q = (!(difference >> 31)) & 1;
    let mask = 0_u32.wrapping_sub(at_least_q);
    let reduced = (sum & !mask) | (difference & mask);
    narrow_u16(reduced)
}

const fn subtract_mod(left: u16, right: u16) -> u16 {
    let difference = widen_u16(left).wrapping_sub(widen_u16(right));
    let no_borrow = (!(difference >> 31)) & 1;
    let mask = 0_u32.wrapping_sub(no_borrow);
    let reduced = (difference & mask) | (difference.wrapping_add(Q_U32) & !mask);
    narrow_u16(reduced)
}

const fn widen_u16(value: u16) -> u32 {
    let [low, high] = value.to_le_bytes();
    u32::from_le_bytes([low, high, 0, 0])
}

const fn narrow_u16(value: u32) -> u16 {
    let [low, high, _, _] = value.to_le_bytes();
    u16::from_le_bytes([low, high])
}

fn multiply_mod(left: u16, right: u16) -> u16 {
    let product = u32::from(left) * u32::from(right);
    u16::try_from(product % Q_U32).unwrap_or(0)
}

fn encode12(polynomial: &Poly, output: &mut [u8]) -> Result<(), Error> {
    encode_bits(polynomial, 12, output)
}

fn decode12(input: &[u8], polynomial: &mut Poly) -> Result<(), Error> {
    decode_bits(input, 12, polynomial, true)
}

fn encode_compressed(polynomial: &Poly, bits: usize, output: &mut [u8]) -> Result<(), Error> {
    let mut compressed = [0_u16; N];
    for (slot, value) in compressed.iter_mut().zip(polynomial.iter()) {
        *slot = compress(*value, bits)?;
    }
    encode_bits(&compressed, bits, output)
}

fn decode_compressed(input: &[u8], bits: usize, polynomial: &mut Poly) -> Result<(), Error> {
    let mut encoded = [0_u16; N];
    decode_bits(input, bits, &mut encoded, false)?;
    for (slot, value) in polynomial.iter_mut().zip(encoded.iter()) {
        *slot = decompress(*value, bits)?;
    }
    Ok(())
}

fn encode_bits(values: &[u16; N], bits: usize, output: &mut [u8]) -> Result<(), Error> {
    if bits == 0 || bits > 12 || output.len() != 32 * bits {
        return Err(Error::Invariant);
    }
    let mask = 0x0fff_u32;
    let mut accumulator = 0_u32;
    let mut available = 0_u32;
    let mut written = 0_usize;
    for &value in values {
        accumulator |= (u32::from(value) & mask) << available;
        available += u32::try_from(bits).map_err(|_error| Error::Invariant)?;
        while available >= 8 {
            *output.get_mut(written).ok_or(Error::Invariant)? =
                u8::try_from(accumulator & 0xff).map_err(|_error| Error::Invariant)?;
            written = written.saturating_add(1);
            accumulator >>= 8;
            available -= 8;
        }
    }
    if written != output.len() {
        return Err(Error::Invariant);
    }
    Ok(())
}

fn decode_bits(
    input: &[u8],
    bits: usize,
    values: &mut [u16; N],
    modulus: bool,
) -> Result<(), Error> {
    if bits == 0 || bits > 12 || input.len() != 32 * bits {
        return Err(Error::Invariant);
    }
    let mask = (1_u32 << bits) - 1;
    let mut accumulator = 0_u32;
    let mut available = 0_u32;
    let mut consumed = 0_usize;
    for slot in values.iter_mut() {
        while available < u32::try_from(bits).map_err(|_error| Error::Invariant)? {
            let byte = input.get(consumed).copied().ok_or(Error::Invariant)?;
            accumulator |= u32::from(byte) << available;
            available += 8;
            consumed = consumed.saturating_add(1);
        }
        let value = accumulator & mask;
        accumulator >>= bits;
        available -= u32::try_from(bits).map_err(|_error| Error::Invariant)?;
        let value = if modulus { value % Q_U32 } else { value };
        *slot = u16::try_from(value).map_err(|_error| Error::Invariant)?;
    }
    Ok(())
}

fn compress(value: u16, bits: usize) -> Result<u16, Error> {
    if bits == 0 || bits > 11 {
        return Err(Error::Invariant);
    }
    let scale = 1_u32 << bits;
    let numerator = u32::from(value) * scale + Q_U32 / 2;
    u16::try_from((numerator / Q_U32) % scale).map_err(|_error| Error::Invariant)
}

fn decompress(value: u16, bits: usize) -> Result<u16, Error> {
    if bits == 0 || bits > 11 {
        return Err(Error::Invariant);
    }
    let scale = 1_u32 << bits;
    let numerator = Q_U32 * u32::from(value) + scale / 2;
    u16::try_from(numerator / scale).map_err(|_error| Error::Invariant)
}

fn encode1_compressed_message(message: &[u8; 32], output: &mut [u8; 32]) -> Result<(), Error> {
    let mut polynomial = [0_u16; N];
    for (index, slot) in polynomial.iter_mut().enumerate() {
        let byte = message.get(index / 8).copied().ok_or(Error::Invariant)?;
        let shift = u32::try_from(index % 8).map_err(|_error| Error::Invariant)?;
        *slot = if (byte >> shift) & 1 == 1 { 1_665 } else { 0 };
    }
    let mut compressed = [0_u16; N];
    for (slot, value) in compressed.iter_mut().zip(polynomial.iter()) {
        *slot = compress(*value, 1)?;
    }
    encode_bits(&compressed, 1, output)
}

fn decode1_raw(input: &[u8; 32], polynomial: &mut Poly) -> Result<(), Error> {
    let mut compressed = [0_u16; N];
    decode_bits(input, 1, &mut compressed, false)?;
    for (slot, value) in polynomial.iter_mut().zip(compressed.iter()) {
        *slot = decompress(*value, 1)?;
    }
    Ok(())
}

fn decode1_compressed_message(polynomial: &Poly, message: &mut [u8; 32]) {
    for (index, &value) in polynomial.iter().enumerate() {
        let compressed = compress(value, 1).unwrap_or(0);
        if let Some(byte) = message.get_mut(index / 8) {
            *byte |= u8::from(compressed == 1) << (index % 8);
        }
    }
}

const ZETAS: [u16; 128] = [
    1, 1729, 2580, 3289, 2642, 630, 1897, 848, 1062, 1919, 193, 797, 2786, 3260, 569, 1746, 296,
    2447, 1339, 1476, 3046, 56, 2240, 1333, 1426, 2094, 535, 2882, 2393, 2879, 1974, 821, 289, 331,
    3253, 1756, 1197, 2304, 2277, 2055, 650, 1977, 2513, 632, 2865, 33, 1320, 1915, 2319, 1435,
    807, 452, 1438, 2868, 1534, 2402, 2647, 2617, 1481, 648, 2474, 3110, 1227, 910, 17, 2761, 583,
    2649, 1637, 723, 2288, 1100, 1409, 2662, 3281, 233, 756, 2156, 3015, 3050, 1703, 1651, 2789,
    1789, 1847, 952, 1461, 2687, 939, 2308, 2437, 2388, 733, 2337, 268, 641, 1584, 2298, 2037,
    3220, 375, 2549, 2090, 1645, 1063, 319, 2773, 757, 2099, 561, 2466, 2594, 2804, 1092, 403,
    1026, 1143, 2150, 2775, 886, 1722, 1212, 1874, 1029, 2110, 2935, 885, 2154,
];

const GAMMAS: [u16; 128] = [
    17, 3_312, 2_761, 568, 583, 2_746, 2_649, 680, 1_637, 1_692, 723, 2_606, 2_288, 1_041, 1_100,
    2_229, 1_409, 1_920, 2_662, 667, 3_281, 48, 233, 3_096, 756, 2_573, 2_156, 1_173, 3_015, 314,
    3_050, 279, 1_703, 1_626, 1_651, 1_678, 2_789, 540, 1_789, 1_540, 1_847, 1_482, 952, 2_377,
    1_461, 1_868, 2_687, 642, 939, 2_390, 2_308, 1_021, 2_437, 892, 2_388, 941, 733, 2_596, 2_337,
    992, 268, 3_061, 641, 2_688, 1_584, 1_745, 2_298, 1_031, 2_037, 1_292, 3_220, 109, 375, 2_954,
    2_549, 780, 2_090, 1_239, 1_645, 1_684, 1_063, 2_266, 319, 3_010, 2_773, 556, 757, 2_572,
    2_099, 1_230, 561, 2_768, 2_466, 863, 2_594, 735, 2_804, 525, 1_092, 2_237, 403, 2_926, 1_026,
    2_303, 1_143, 2_186, 2_150, 1_179, 2_775, 554, 886, 2_443, 1_722, 1_607, 1_212, 2_117, 1_874,
    1_455, 1_029, 2_300, 2_110, 1_219, 2_935, 394, 885, 2_444, 2_154, 1_175,
];

#[cfg(test)]
mod tests {
    #![allow(
        clippy::arithmetic_side_effects,
        clippy::expect_used,
        clippy::indexing_slicing,
        clippy::panic,
        clippy::std_instead_of_alloc,
        clippy::unwrap_used
    )]

    use super::{
        ParameterSet, decaps_internal, encaps_internal, keygen_internal, multiply_mod,
        validate_decapsulation_key, validate_encapsulation_key,
    };
    use std::vec;

    // Known-answer vectors generated with OpenSSL 3.5.9. Each seed expands
    // byte-for-byte to the OpenSSL key pair; each ciphertext and shared secret
    // was accepted by OpenSSL's independent ML-KEM implementation.
    fn check_kat(
        set: ParameterSet,
        seed: &[u8],
        ek_expected: &[u8],
        dk_expected: &[u8],
        message: &[u8],
        ct_expected: &[u8],
        ss_expected: &[u8],
    ) {
        assert_eq!(seed.len(), 64);
        let d: [u8; 32] = seed[..32].try_into().expect("d");
        let z: [u8; 32] = seed[32..].try_into().expect("z");
        let mut ek = vec![0_u8; set.encapsulation_key_len()];
        let mut dk = vec![0_u8; set.decapsulation_key_len()];
        keygen_internal(set, &d, &z, &mut ek, &mut dk).expect("keygen");
        assert_eq!(ek, ek_expected);
        assert_eq!(dk, dk_expected);

        let message: [u8; 32] = message.try_into().expect("message");
        let mut ciphertext = vec![0_u8; set.ciphertext_len()];
        let mut shared = [0_u8; 32];
        encaps_internal(set, &ek, &message, &mut shared, &mut ciphertext).expect("encaps");
        assert_eq!(ciphertext, ct_expected);
        assert_eq!(shared, ss_expected);

        let mut recovered = [0_u8; 32];
        decaps_internal(set, &dk, ct_expected, &mut recovered).expect("decaps");
        assert_eq!(recovered, ss_expected);

        let mut tampered = ciphertext;
        tampered[0] ^= 0x80;
        let mut rejected = [0_u8; 32];
        decaps_internal(set, &dk, &tampered, &mut rejected).expect("implicit rejection");
        assert_ne!(rejected, ss_expected);
    }

    #[test]
    fn matches_openssl_ml_kem_512_vectors() {
        check_kat(
            ParameterSet::MlKem512,
            include_bytes!("../../tests/fixtures/ml_kem_512_seed.bin"),
            include_bytes!("../../tests/fixtures/ml_kem_512_ek.bin"),
            include_bytes!("../../tests/fixtures/ml_kem_512_dk.bin"),
            include_bytes!("../../tests/fixtures/ml_kem_512_msg.bin"),
            include_bytes!("../../tests/fixtures/ml_kem_512_ct.bin"),
            include_bytes!("../../tests/fixtures/ml_kem_512_ss.bin"),
        );
    }

    #[test]
    fn matches_openssl_ml_kem_768_vectors() {
        check_kat(
            ParameterSet::MlKem768,
            include_bytes!("../../tests/fixtures/ml_kem_768_seed.bin"),
            include_bytes!("../../tests/fixtures/ml_kem_768_ek.bin"),
            include_bytes!("../../tests/fixtures/ml_kem_768_dk.bin"),
            include_bytes!("../../tests/fixtures/ml_kem_768_msg.bin"),
            include_bytes!("../../tests/fixtures/ml_kem_768_ct.bin"),
            include_bytes!("../../tests/fixtures/ml_kem_768_ss.bin"),
        );
    }

    #[test]
    fn matches_openssl_ml_kem_1024_vectors() {
        check_kat(
            ParameterSet::MlKem1024,
            include_bytes!("../../tests/fixtures/ml_kem_1024_seed.bin"),
            include_bytes!("../../tests/fixtures/ml_kem_1024_ek.bin"),
            include_bytes!("../../tests/fixtures/ml_kem_1024_dk.bin"),
            include_bytes!("../../tests/fixtures/ml_kem_1024_msg.bin"),
            include_bytes!("../../tests/fixtures/ml_kem_1024_ct.bin"),
            include_bytes!("../../tests/fixtures/ml_kem_1024_ss.bin"),
        );
    }

    #[test]
    fn parameter_set_sizes_match_fips_203() {
        let expected = [
            (ParameterSet::MlKem512, 800, 1_632, 768, 128),
            (ParameterSet::MlKem768, 1_184, 2_400, 1_088, 192),
            (ParameterSet::MlKem1024, 1_568, 3_168, 1_568, 256),
        ];
        for (set, ek, dk, ct, bits) in expected {
            assert_eq!(set.encapsulation_key_len(), ek);
            assert_eq!(set.decapsulation_key_len(), dk);
            assert_eq!(set.ciphertext_len(), ct);
            assert_eq!(set.security_bits(), bits);
        }
    }

    #[test]
    fn modular_multiplication_is_bounded() {
        assert_eq!(multiply_mod(0, 3_328), 0);
        assert_eq!(multiply_mod(1, 3_328), 3_328);
        assert_eq!(multiply_mod(17, 17), 289);
        assert_eq!(multiply_mod(3_328, 3_328), 1);
    }

    #[test]
    fn round_trips_all_parameter_sets() {
        for set in [
            ParameterSet::MlKem512,
            ParameterSet::MlKem768,
            ParameterSet::MlKem1024,
        ] {
            let mut ek = vec![0_u8; set.encapsulation_key_len()];
            let mut dk = vec![0_u8; set.decapsulation_key_len()];
            keygen_internal(set, &[0x11; 32], &[0x22; 32], &mut ek, &mut dk).expect("keygen");
            validate_encapsulation_key(set, &ek).expect("valid ek");
            validate_decapsulation_key(set, &dk).expect("valid dk");

            let mut ciphertext = vec![0_u8; set.ciphertext_len()];
            let mut sender_secret = [0_u8; 32];
            encaps_internal(set, &ek, &[0x33; 32], &mut sender_secret, &mut ciphertext)
                .expect("encaps");
            let mut receiver_secret = [0_u8; 32];
            decaps_internal(set, &dk, &ciphertext, &mut receiver_secret).expect("decaps");
            assert_eq!(sender_secret, receiver_secret);

            let mut tampered = ciphertext.clone();
            tampered[0] ^= 1;
            let mut rejected_secret = [0_u8; 32];
            decaps_internal(set, &dk, &tampered, &mut rejected_secret).expect("implicit reject");
            assert_ne!(sender_secret, rejected_secret);
        }
    }

    #[test]
    fn rejects_noncanonical_encapsulation_key() {
        let set = ParameterSet::MlKem768;
        let mut ek = vec![0_u8; set.encapsulation_key_len()];
        let mut dk = vec![0_u8; set.decapsulation_key_len()];
        keygen_internal(set, &[0x44; 32], &[0x55; 32], &mut ek, &mut dk).expect("keygen");
        ek[0] = 0xff;
        ek[1] = 0xff;
        assert!(validate_encapsulation_key(set, &ek).is_err());
    }

    #[test]
    fn rejects_modified_decapsulation_key_hash() {
        let set = ParameterSet::MlKem512;
        let mut ek = vec![0_u8; set.encapsulation_key_len()];
        let mut dk = vec![0_u8; set.decapsulation_key_len()];
        keygen_internal(set, &[0x66; 32], &[0x77; 32], &mut ek, &mut dk).expect("keygen");
        let hash_index = 768 * 2 + 32;
        dk[hash_index] ^= 1;
        assert!(validate_decapsulation_key(set, &dk).is_err());
    }
}
