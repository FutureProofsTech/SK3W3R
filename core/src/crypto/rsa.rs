//! RSA PKCS#1 v1.5 signature verification.
//!
//! Supports SHA-256, SHA-384, and SHA-512 with moduli up to 4096 bits. The
//! modular arithmetic uses Montgomery multiplication over fixed-size limb
//! arrays; no allocation or `unsafe` is used.

#![allow(clippy::arithmetic_side_effects)] // Limb arithmetic is bounded and intentionally wrapping.
#![allow(clippy::indexing_slicing)] // Limb indices are bounded by construction.
#![allow(clippy::many_single_char_names)] // Mathematical names follow RSA and Montgomery conventions.

use crate::crypto::sha256::sha256;
use crate::crypto::sha512::{sha384, sha512};
use crate::error::Error;

use super::bigint::{self, MAX_LIMBS};

const MAX_MODULUS_BYTES: usize = 512;
const MIN_MODULUS_BYTES: usize = 64;

const SHA1_PREFIX: &[u8] = &[
    0x30, 0x21, 0x30, 0x09, 0x06, 0x05, 0x2b, 0x0e, 0x03, 0x02, 0x1a, 0x05, 0x00, 0x04, 0x14,
];
const SHA256_PREFIX: &[u8] = &[
    0x30, 0x31, 0x30, 0x0d, 0x06, 0x09, 0x60, 0x86, 0x48, 0x01, 0x65, 0x03, 0x04, 0x02, 0x01, 0x05,
    0x00, 0x04, 0x20,
];
const SHA384_PREFIX: &[u8] = &[
    0x30, 0x41, 0x30, 0x0d, 0x06, 0x09, 0x60, 0x86, 0x48, 0x01, 0x65, 0x03, 0x04, 0x02, 0x02, 0x05,
    0x00, 0x04, 0x30,
];
const SHA512_PREFIX: &[u8] = &[
    0x30, 0x51, 0x30, 0x0d, 0x06, 0x09, 0x60, 0x86, 0x48, 0x01, 0x65, 0x03, 0x04, 0x02, 0x03, 0x05,
    0x00, 0x04, 0x40,
];

/// Digest algorithm for signature verification.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
#[non_exhaustive]
pub enum Digest {
    /// SHA-1.
    Sha1,
    /// SHA-256.
    Sha256,
    /// SHA-384.
    Sha384,
    /// SHA-512.
    Sha512,
}

impl Digest {
    fn digest_info(self, message: &[u8]) -> ([u8; 64], usize, &'static [u8]) {
        let mut output = [0_u8; 64];
        match self {
            Self::Sha1 => {
                let digest = crate::crypto::sha1::sha1(message);
                output[..20].copy_from_slice(&digest);
                (output, 20, SHA1_PREFIX)
            }
            Self::Sha256 => {
                let digest = sha256(message);
                output[..32].copy_from_slice(&digest);
                (output, 32, SHA256_PREFIX)
            }
            Self::Sha384 => {
                let digest = sha384(message);
                output[..48].copy_from_slice(&digest);
                (output, 48, SHA384_PREFIX)
            }
            Self::Sha512 => {
                let digest = sha512(message);
                output[..64].copy_from_slice(&digest);
                (output, 64, SHA512_PREFIX)
            }
        }
    }

    fn hash(self, message: &[u8]) -> ([u8; 64], usize) {
        let mut output = [0_u8; 64];
        match self {
            Self::Sha1 => {
                let digest = crate::crypto::sha1::sha1(message);
                output[..20].copy_from_slice(&digest);
                (output, 20)
            }
            Self::Sha256 => {
                let digest = sha256(message);
                output[..32].copy_from_slice(&digest);
                (output, 32)
            }
            Self::Sha384 => {
                let digest = sha384(message);
                output[..48].copy_from_slice(&digest);
                (output, 48)
            }
            Self::Sha512 => {
                let digest = sha512(message);
                output[..64].copy_from_slice(&digest);
                (output, 64)
            }
        }
    }
}

/// Creates an RSA PKCS#1 v1.5 signature.
///
/// `modulus` and `private_exponent` are unsigned big-endian integers without
/// sign octets. `signature` must be exactly as long as the modulus.
///
/// # Errors
///
/// Returns [`Error::UnsupportedKey`] for invalid key sizes or exponents and
/// [`Error::Invariant`] for a wrong output length.
#[inline]
#[must_use = "the result must be handled"]
pub fn sign_pkcs1_v1_5(
    modulus: &[u8],
    private_exponent: &[u8],
    digest: Digest,
    message: &[u8],
    signature: &mut [u8],
) -> Result<(), Error> {
    let (modulus_limbs, modulus_length, count) = parse_modulus(modulus)?;
    if signature.len() != modulus_length || private_exponent.is_empty() {
        return Err(Error::UnsupportedKey);
    }
    let mut encoded = [0_u8; MAX_MODULUS_BYTES];
    build_expected(digest, message, modulus_length, &mut encoded)?;
    private_operation(
        &modulus_limbs,
        modulus_length,
        count,
        private_exponent,
        encoded.get(..modulus_length).ok_or(Error::Invariant)?,
        signature,
    )
}

/// Encrypts a message with RSA PKCS#1 v1.5 encryption padding.
///
/// `random_seed` must contain fresh entropy. The seed is expanded with SHA-256
/// into nonzero padding bytes. `output` must be exactly as long as the modulus.
///
/// # Errors
///
/// Returns [`Error::UnsupportedKey`] for invalid key sizes or padding space and
/// [`Error::Invariant`] for a wrong output length.
#[inline]
#[must_use = "the result must be handled"]
pub fn encrypt_pkcs1_v1_5(
    modulus: &[u8],
    exponent: &[u8],
    message: &[u8],
    random_seed: &[u8],
    output: &mut [u8],
) -> Result<(), Error> {
    let (modulus_limbs, modulus_length, count) = parse_modulus(modulus)?;
    if output.len() != modulus_length || random_seed.is_empty() {
        return Err(Error::UnsupportedKey);
    }
    if message.len().saturating_add(11) > modulus_length {
        return Err(Error::UnsupportedKey);
    }
    let mut encoded = [0_u8; MAX_MODULUS_BYTES];
    encoded[0] = 0;
    encoded[1] = 2;
    let padding_length = modulus_length
        .checked_sub(message.len().saturating_add(3))
        .ok_or(Error::UnsupportedKey)?;
    fill_nonzero_padding(
        random_seed,
        encoded
            .get_mut(2..2_usize.saturating_add(padding_length))
            .ok_or(Error::Invariant)?,
    )?;
    encoded
        .get_mut(2_usize.saturating_add(padding_length))
        .map(|slot| *slot = 0)
        .ok_or(Error::Invariant)?;
    encoded
        .get_mut(3_usize.saturating_add(padding_length)..modulus_length)
        .ok_or(Error::Invariant)?
        .copy_from_slice(message);
    let mut base = [0_u64; MAX_LIMBS];
    let _ = bigint::bytes_to_limbs(&encoded[..modulus_length], &mut base);
    let exponent = parse_exponent(exponent)?;
    let result = bigint::mod_pow_bytes(
        &base,
        &modulus_limbs,
        &exponent.to_be_bytes(),
        bigint::montgomery_inverse(modulus_limbs[0]),
        count,
    );
    let mut wide = [0_u8; MAX_MODULUS_BYTES];
    let wide_length = count.saturating_mul(8);
    bigint::limbs_to_bytes(
        &result,
        count,
        wide.get_mut(..wide_length).ok_or(Error::Invariant)?,
    )?;
    let start = wide_length
        .checked_sub(modulus_length)
        .ok_or(Error::Invariant)?;
    output.copy_from_slice(
        wide.get(start..start.saturating_add(modulus_length))
            .ok_or(Error::Invariant)?,
    );
    Ok(())
}

fn fill_nonzero_padding(seed: &[u8], output: &mut [u8]) -> Result<(), Error> {
    let mut counter = 0_u32;
    let mut written = 0_usize;
    while written < output.len() {
        let mut input = [0_u8; 64];
        let seed_length = seed.len().min(60);
        input
            .get_mut(..seed_length)
            .ok_or(Error::Invariant)?
            .copy_from_slice(seed.get(..seed_length).ok_or(Error::Invariant)?);
        input
            .get_mut(seed_length..seed_length.saturating_add(4))
            .ok_or(Error::Invariant)?
            .copy_from_slice(&counter.to_be_bytes());
        let digest = sha256(
            input
                .get(..seed_length.saturating_add(4))
                .ok_or(Error::Invariant)?,
        );
        for byte in digest {
            if written >= output.len() {
                break;
            }
            let value = if byte == 0 { 1 } else { byte };
            if let Some(slot) = output.get_mut(written) {
                *slot = value;
            }
            written = written.saturating_add(1);
        }
        counter = counter.checked_add(1).ok_or(Error::LimitExceeded)?;
    }
    Ok(())
}

/// Verifies an RSA PKCS#1 v1.5 signature.
///
/// `modulus` and `exponent` are unsigned big-endian integers without sign
/// octets. `signature` must be exactly as long as the modulus.
///
/// # Errors
///
/// Returns [`Error::UnsupportedKey`] for non-RSA-sized moduli, unsupported
/// exponents, even moduli, or an encoding too small for the digest info.
#[inline]
#[must_use = "the result must be handled"]
pub fn verify_pkcs1_v1_5(
    modulus: &[u8],
    exponent: &[u8],
    digest: Digest,
    message: &[u8],
    signature: &[u8],
) -> Result<bool, Error> {
    let Some((computed, modulus_length)) = public_operation(modulus, exponent, signature)? else {
        return Ok(false);
    };
    let mut expected = [0_u8; MAX_MODULUS_BYTES];
    build_expected(digest, message, modulus_length, &mut expected)?;

    let computed = computed.get(..modulus_length).ok_or(Error::Invariant)?;
    let expected = expected.get(..modulus_length).ok_or(Error::Invariant)?;
    Ok(constant_time_equal(computed, expected))
}

fn parse_modulus(modulus: &[u8]) -> Result<([u64; MAX_LIMBS], usize, usize), Error> {
    if modulus.len() < MIN_MODULUS_BYTES || modulus.len() > MAX_MODULUS_BYTES {
        return Err(Error::UnsupportedKey);
    }
    let mut limbs = [0_u64; MAX_LIMBS];
    let count = bigint::bytes_to_limbs(modulus, &mut limbs)?;
    if limbs[0] & 1 == 0 {
        return Err(Error::UnsupportedKey);
    }
    Ok((limbs, modulus.len(), count))
}

fn public_operation(
    modulus: &[u8],
    exponent: &[u8],
    signature: &[u8],
) -> Result<Option<([u8; MAX_MODULUS_BYTES], usize)>, Error> {
    let modulus = strip_leading_zeros(modulus);
    if modulus.len() < MIN_MODULUS_BYTES || modulus.len() > MAX_MODULUS_BYTES {
        return Err(Error::UnsupportedKey);
    }
    if signature.len() != modulus.len() {
        return Ok(None);
    }

    let mut modulus_limbs = [0_u64; MAX_LIMBS];
    let limbs = bigint::bytes_to_limbs(modulus, &mut modulus_limbs)?;
    if modulus_limbs[0] & 1 == 0 {
        return Err(Error::UnsupportedKey);
    }
    let exponent = parse_exponent(exponent)?;

    let mut base = [0_u64; MAX_LIMBS];
    let _signature_limbs = bigint::bytes_to_limbs(signature, &mut base)?;
    if !bigint::less_than(&base, &modulus_limbs, limbs) {
        return Ok(None);
    }

    let inverse = bigint::montgomery_inverse(modulus_limbs[0]);
    let result = bigint::mod_pow_bytes(
        &base,
        &modulus_limbs,
        &exponent.to_be_bytes(),
        inverse,
        limbs,
    );

    let mut computed = [0_u8; MAX_MODULUS_BYTES];
    bigint::limbs_to_bytes(&result, limbs, &mut computed)?;
    Ok(Some((computed, modulus.len())))
}

fn strip_leading_zeros(bytes: &[u8]) -> &[u8] {
    let mut start = 0_usize;
    while start.saturating_add(1) < bytes.len() && bytes.get(start) == Some(&0) {
        start = start.saturating_add(1);
    }
    bytes.get(start..).unwrap_or(&[])
}

fn parse_exponent(bytes: &[u8]) -> Result<u64, Error> {
    let bytes = strip_leading_zeros(bytes);
    if bytes.is_empty() || bytes.len() > 8 {
        return Err(Error::UnsupportedKey);
    }
    let mut value = 0_u64;
    for &byte in bytes {
        value = value
            .checked_shl(8)
            .and_then(|value| value.checked_add(u64::from(byte)))
            .ok_or(Error::UnsupportedKey)?;
    }
    if value < 3 || value & 1 == 0 {
        return Err(Error::UnsupportedKey);
    }
    Ok(value)
}

/// Creates an RSA-PSS signature with a caller-supplied salt.
///
/// The salt must be fresh and high-entropy. `signature` must be exactly as
/// long as the modulus. The encoding follows RFC 8017 section 9.1.1.
///
/// # Errors
///
/// Returns [`Error::UnsupportedKey`] for invalid key sizes, salt lengths, or
/// parameters and [`Error::Invariant`] for a malformed encoded block.
#[inline]
#[must_use = "the result must be handled"]
#[allow(clippy::too_many_arguments, clippy::too_many_lines)] // Explicit RSA-PSS layout.
pub fn sign_pss_with_salt(
    modulus: &[u8],
    private_exponent: &[u8],
    digest: Digest,
    mgf_digest: Digest,
    salt: &[u8],
    message: &[u8],
    signature: &mut [u8],
) -> Result<(), Error> {
    let (modulus_limbs, modulus_length, count) = parse_modulus(modulus)?;
    if signature.len() != modulus_length || private_exponent.is_empty() || salt.len() > 1024 {
        return Err(Error::UnsupportedKey);
    }
    let modulus_bits = bit_length(strip_leading_zeros(modulus));
    if modulus_bits < 2 {
        return Err(Error::UnsupportedKey);
    }
    let em_bits = modulus_bits.saturating_sub(1);
    let em_length = em_bits
        .saturating_add(7)
        .checked_div(8)
        .ok_or(Error::Invariant)?;
    let (message_hash, hash_length) = digest.hash(message);
    if em_length < hash_length.saturating_add(salt.len()).saturating_add(2) {
        return Err(Error::UnsupportedKey);
    }

    let mut em = [0_u8; MAX_MODULUS_BYTES];
    let encoded = em.get_mut(..em_length).ok_or(Error::Invariant)?;
    let salt_start = em_length
        .checked_sub(hash_length)
        .and_then(|value| value.checked_sub(salt.len()))
        .and_then(|value| value.checked_sub(1))
        .ok_or(Error::Invariant)?;
    encoded
        .get_mut(salt_start..salt_start.saturating_add(salt.len()))
        .ok_or(Error::Invariant)?
        .copy_from_slice(salt);
    if let Some(separator) = encoded.get_mut(salt_start.saturating_sub(1)) {
        *separator = 0x01;
    }

    let mut hash_input = [0_u8; 8 + 64 + 1024];
    hash_input.get_mut(..8).ok_or(Error::Invariant)?.fill(0);
    let hash_start = 8_usize;
    let hash_end = hash_start
        .checked_add(hash_length)
        .ok_or(Error::LengthOverflow)?;
    hash_input
        .get_mut(hash_start..hash_end)
        .ok_or(Error::Invariant)?
        .copy_from_slice(message_hash.get(..hash_length).ok_or(Error::Invariant)?);
    let salt_end = hash_end
        .checked_add(salt.len())
        .ok_or(Error::LengthOverflow)?;
    hash_input
        .get_mut(hash_end..salt_end)
        .ok_or(Error::Invariant)?
        .copy_from_slice(salt);
    let (hash_output, hash_output_length) =
        digest.hash(hash_input.get(..salt_end).ok_or(Error::Invariant)?);
    if hash_output_length != hash_length {
        return Err(Error::Invariant);
    }
    let h = hash_output.get(..hash_length).ok_or(Error::Invariant)?;

    let db_length = em_length
        .checked_sub(hash_length.saturating_add(1))
        .ok_or(Error::Invariant)?;
    let mut db = [0_u8; MAX_MODULUS_BYTES];
    let db_output = db.get_mut(..db_length).ok_or(Error::Invariant)?;
    mgf1(mgf_digest, h, db_output)?;
    for (destination, &source) in db_output.iter_mut().zip(encoded.iter()) {
        *destination ^= source;
    }

    let unused_bits = em_length
        .checked_mul(8)
        .ok_or(Error::LengthOverflow)?
        .saturating_sub(em_bits);
    if unused_bits > 0 {
        let mask = 0xff_u8
            .checked_shr(u32::try_from(unused_bits).unwrap_or(0))
            .unwrap_or(0);
        if let Some(first) = db_output.first_mut() {
            *first &= mask;
        }
    }
    encoded
        .get_mut(..db_length)
        .ok_or(Error::Invariant)?
        .copy_from_slice(db_output);
    encoded
        .get_mut(
            em_length.saturating_sub(hash_length.saturating_add(1))..em_length.saturating_sub(1),
        )
        .ok_or(Error::Invariant)?
        .copy_from_slice(h);
    if let Some(last) = encoded.get_mut(em_length.saturating_sub(1)) {
        *last = 0xbc;
    }

    let mut full = [0_u8; MAX_MODULUS_BYTES];
    let offset = modulus_length
        .checked_sub(em_length)
        .ok_or(Error::Invariant)?;
    full.get_mut(offset..modulus_length)
        .ok_or(Error::Invariant)?
        .copy_from_slice(encoded);
    private_operation(
        &modulus_limbs,
        modulus_length,
        count,
        private_exponent,
        &full[..modulus_length],
        signature,
    )
}

fn private_operation(
    modulus: &[u64; MAX_LIMBS],
    modulus_length: usize,
    count: usize,
    private_exponent: &[u8],
    encoded: &[u8],
    signature: &mut [u8],
) -> Result<(), Error> {
    let mut base = [0_u64; MAX_LIMBS];
    let _ = bigint::bytes_to_limbs(encoded, &mut base);
    let result = bigint::mod_pow_bytes_ct(
        &base,
        modulus,
        private_exponent,
        bigint::montgomery_inverse(modulus[0]),
        count,
    );
    let mut wide = [0_u8; MAX_MODULUS_BYTES];
    let wide_length = count.saturating_mul(8);
    bigint::limbs_to_bytes(
        &result,
        count,
        wide.get_mut(..wide_length).ok_or(Error::Invariant)?,
    )?;
    let start = wide_length
        .checked_sub(modulus_length)
        .ok_or(Error::Invariant)?;
    signature.copy_from_slice(
        wide.get(start..start.saturating_add(modulus_length))
            .ok_or(Error::Invariant)?,
    );
    Ok(())
}

/// Verifies an RSA-PSS signature.
///
/// `digest` is the message hash, `mgf_digest` the MGF1 hash, and
/// `salt_length` the expected salt length from the PSS parameters.
///
/// # Errors
///
/// Returns [`Error::UnsupportedKey`] for unsupported key sizes, exponents, or
/// parameters, and [`Error::LimitExceeded`] when the salt buffer is too large.
#[inline]
#[must_use = "the result must be handled"]
pub fn verify_pss(
    modulus: &[u8],
    exponent: &[u8],
    digest: Digest,
    mgf_digest: Digest,
    salt_length: usize,
    message: &[u8],
    signature: &[u8],
) -> Result<bool, Error> {
    if salt_length > 1024 {
        return Err(Error::LimitExceeded);
    }
    let Some((computed, modulus_length)) = public_operation(modulus, exponent, signature)? else {
        return Ok(false);
    };
    let modulus = strip_leading_zeros(modulus);
    let modulus_bits = bit_length(modulus);
    if modulus_bits < 2 || modulus_length == 0 {
        return Ok(false);
    }
    let em_bits = modulus_bits.saturating_sub(1);
    let em_len = em_bits.saturating_add(7).checked_div(8).unwrap_or(0);
    if em_len == 0 || em_len > modulus_length {
        return Ok(false);
    }
    let offset = modulus_length.checked_sub(em_len).ok_or(Error::Invariant)?;
    let em = computed
        .get(offset..modulus_length)
        .ok_or(Error::Invariant)?;

    let (message_hash, hash_length) = digest.hash(message);
    let message_hash = message_hash.get(..hash_length).ok_or(Error::Invariant)?;
    if em_len < hash_length.saturating_add(salt_length).saturating_add(2) {
        return Ok(false);
    }
    if em.get(em_len.saturating_sub(1)).copied() != Some(0xbc) {
        return Ok(false);
    }

    let hash_offset = em_len
        .checked_sub(hash_length.saturating_add(1))
        .ok_or(Error::Invariant)?;
    let masked_db = em.get(..hash_offset).ok_or(Error::Invariant)?;
    let h = em
        .get(hash_offset..em_len.saturating_sub(1))
        .ok_or(Error::Invariant)?;

    let unused_bits = em_len
        .checked_mul(8)
        .ok_or(Error::LengthOverflow)?
        .saturating_sub(em_bits);
    if unused_bits > 0 {
        let mask = 0xff_u8
            .checked_shr(u32::try_from(unused_bits).unwrap_or(0))
            .unwrap_or(0);
        if masked_db.first().copied().unwrap_or(1) & !mask != 0 {
            return Ok(false);
        }
    }

    let db_length = masked_db.len();
    let mut db = [0_u8; MAX_MODULUS_BYTES];
    let db_output = db.get_mut(..db_length).ok_or(Error::Invariant)?;
    mgf1(mgf_digest, h, db_output)?;
    for (destination, &masked) in db_output.iter_mut().zip(masked_db.iter()) {
        *destination ^= masked;
    }
    if unused_bits > 0 {
        let mask = 0xff_u8
            .checked_shr(u32::try_from(unused_bits).unwrap_or(0))
            .unwrap_or(0);
        if let Some(first) = db_output.first_mut() {
            *first &= mask;
        }
    }

    let ps_length = db_length
        .checked_sub(salt_length.saturating_add(1))
        .ok_or(Error::Invariant)?;
    if db_output
        .get(..ps_length)
        .ok_or(Error::Invariant)?
        .iter()
        .any(|byte| *byte != 0)
    {
        return Ok(false);
    }
    if db_output.get(ps_length).copied() != Some(1) {
        return Ok(false);
    }
    let salt = db_output
        .get(ps_length.saturating_add(1)..db_length)
        .ok_or(Error::Invariant)?;

    let mut input = [0_u8; 8 + 64 + 1024];
    input.get_mut(..8).ok_or(Error::Invariant)?.fill(0);
    let hash_start = 8_usize;
    let hash_end = hash_start
        .checked_add(hash_length)
        .ok_or(Error::LengthOverflow)?;
    input
        .get_mut(hash_start..hash_end)
        .ok_or(Error::Invariant)?
        .copy_from_slice(message_hash);
    let salt_end = hash_end
        .checked_add(salt.len())
        .ok_or(Error::LengthOverflow)?;
    input
        .get_mut(hash_end..salt_end)
        .ok_or(Error::Invariant)?
        .copy_from_slice(salt);
    let (expected, expected_length) = digest.hash(input.get(..salt_end).ok_or(Error::Invariant)?);
    let expected = expected.get(..expected_length).ok_or(Error::Invariant)?;
    Ok(constant_time_equal(h, expected))
}

fn mgf1(digest: Digest, seed: &[u8], output: &mut [u8]) -> Result<(), Error> {
    const MAX_SEED: usize = 64;
    if seed.len() > MAX_SEED {
        return Err(Error::Invariant);
    }
    let mut input = [0_u8; MAX_SEED + 4];
    let seed_end = seed.len();
    input
        .get_mut(..seed_end)
        .ok_or(Error::Invariant)?
        .copy_from_slice(seed);

    let mut written = 0_usize;
    let mut counter = 0_u32;
    while written < output.len() {
        let counter_end = seed_end.checked_add(4).ok_or(Error::LengthOverflow)?;
        input
            .get_mut(seed_end..counter_end)
            .ok_or(Error::Invariant)?
            .copy_from_slice(&counter.to_be_bytes());
        let (block, block_length) = digest.hash(input.get(..counter_end).ok_or(Error::Invariant)?);
        let remaining = output.len().saturating_sub(written);
        let take = remaining.min(block_length);
        let end = written.checked_add(take).ok_or(Error::LengthOverflow)?;
        output
            .get_mut(written..end)
            .ok_or(Error::Invariant)?
            .copy_from_slice(block.get(..take).ok_or(Error::Invariant)?);
        written = end;
        counter = counter.checked_add(1).ok_or(Error::LimitExceeded)?;
    }
    Ok(())
}

fn bit_length(bytes: &[u8]) -> usize {
    let Some(first) = bytes.first().copied() else {
        return 0;
    };
    let significant = 8_usize.saturating_sub(usize::try_from(first.leading_zeros()).unwrap_or(8));
    bytes
        .len()
        .saturating_sub(1)
        .checked_mul(8)
        .and_then(|value| value.checked_add(significant))
        .unwrap_or(0)
}

fn build_expected(
    digest: Digest,
    message: &[u8],
    modulus_length: usize,
    output: &mut [u8; MAX_MODULUS_BYTES],
) -> Result<(), Error> {
    let (hash, digest_length, prefix) = digest.digest_info(message);
    let digest_info_length = prefix
        .len()
        .checked_add(digest_length)
        .ok_or(Error::LengthOverflow)?;
    if modulus_length < digest_info_length.saturating_add(11) {
        return Err(Error::UnsupportedKey);
    }

    *output = [0_u8; MAX_MODULUS_BYTES];
    output[0] = 0;
    output[1] = 1;
    let separator = modulus_length
        .checked_sub(digest_info_length.saturating_add(1))
        .ok_or(Error::LengthOverflow)?;
    for byte in output
        .get_mut(2..separator)
        .ok_or(Error::Invariant)?
        .iter_mut()
    {
        *byte = 0xff;
    }
    output[separator] = 0;

    let start = separator.saturating_add(1);
    let prefix_end = start
        .checked_add(prefix.len())
        .ok_or(Error::LengthOverflow)?;
    output
        .get_mut(start..prefix_end)
        .ok_or(Error::Invariant)?
        .copy_from_slice(prefix);
    let hash_end = prefix_end
        .checked_add(digest_length)
        .ok_or(Error::LengthOverflow)?;
    output
        .get_mut(prefix_end..hash_end)
        .ok_or(Error::Invariant)?
        .copy_from_slice(hash.get(..digest_length).ok_or(Error::Invariant)?);
    Ok(())
}

fn constant_time_equal(left: &[u8], right: &[u8]) -> bool {
    if left.len() != right.len() {
        return false;
    }
    let mut difference = 0_u8;
    for (a, b) in left.iter().zip(right.iter()) {
        difference |= a ^ b;
    }
    difference == 0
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
        Digest, encrypt_pkcs1_v1_5, sign_pkcs1_v1_5, sign_pss_with_salt, verify_pkcs1_v1_5,
        verify_pss,
    };
    use crate::crypto::bigint::{
        MAX_LIMBS, bytes_to_limbs, limbs_to_bytes, mod_pow_bytes, montgomery_inverse,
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

    fn modulus() -> Vec<u8> {
        hex_bytes(concat!(
            "b22edf4b0cdac44acd62603bd7bc900f8d018844d6a190084df283aab5b21f8c",
            "682629118054a969b75f0c54b036677f92d18430c726e4b8faf37a65ff8fa3e9",
            "d82f7d2b71b9948714c82bebfbf0b59be216cbe1fa53ba055a45b68dc159e26b",
            "de58399f11f7c80136567441e6d1bcde6832f0fed2cbac6a852c4a41cbeaf997"
        ))
    }

    fn signature_sha256() -> Vec<u8> {
        hex_bytes(concat!(
            "5a7d61fd9e595727a4699e7802c3f08e886dff1212c6a71c8cc24c0b922c574d",
            "f23cc31204837f9befa4bf556accc8133beca2e2a43c4e7352910a5266bcaa12",
            "2e17744f1dcc6fe22ee570a1d76c8bb25191b3d0340ed4dc9ac1d5d285cbc57f",
            "6bbfd74752ba77a7448322d58c2e720a18a77b33f06f9bf828e7e01791b685d0"
        ))
    }

    fn signature_sha384() -> Vec<u8> {
        hex_bytes(concat!(
            "1b9f236515d456d6b2c38d16bcce39fc5a10f80715a510de78061265181a6f16",
            "c555341e34177bd231186b7fe6aa2125528413177411b46476019d41533efb87",
            "db58f7fee0faa64eb023b8e0a25b1b69b5ee50741f87a4646c015eead0033984d",
            "7d13ea94daba67b85cb3547f4e7c662ea3e373be7d925740c12f29156460ec0"
        ))
    }

    fn pss_modulus() -> Vec<u8> {
        hex_bytes(concat!(
            "a0d13bfc2709196b348b5b47ebff97383cc6eaed4f6de7b549f8fae05b192384",
            "f66d60fd94901c7ca81cfa866c3e509973c0d9db8da6575643062284e1a7a90",
            "a2cc738bd172d19b4ac9e08a51f235141475fe8a336f12ba1d5c77846e9af2d2",
            "0e7c44257b35a574c6f37e3ada27610184fa1f93580d3832ac2f5f20c6ca52c25"
        ))
    }

    fn pss_signature() -> Vec<u8> {
        hex_bytes(concat!(
            "0b383434dcc38b65d08a21669daabb455f4bc54d95eace86fccd54ae9f3ea938",
            "b4cb373c2d2a5a2c9d4ffbd97fbb283f3b5ae944c2da1744e63c6e96744636fd",
            "a438c5c7e309ff40ace776fe7760cd7edc0f68a3c58e15a4a46f6d8145f64992",
            "f52bc7d411c2f0dcca40db73dacb702c2473c255398b8898493c149683e9ccb4"
        ))
    }

    const MESSAGE: &[u8] = b"sk3w3r rsa pkcs1 test message";
    const PSS_MESSAGE: &[u8] = b"sk3w3r rsa pss test message";

    #[test]
    fn montgomery_modular_exponentiation_matches_small_vectors() {
        let mut number = [0_u64; MAX_LIMBS];
        number[0] = 497;
        let inverse = montgomery_inverse(number[0]);

        let mut base = [0_u64; MAX_LIMBS];
        base[0] = 4;
        let result = mod_pow_bytes(&base, &number, &[13], inverse, 1);
        assert_eq!(result[0], 445);

        number[0] = 19;
        let inverse = montgomery_inverse(number[0]);
        base[0] = 5;
        let result = mod_pow_bytes(&base, &number, &[117], inverse, 1);
        assert_eq!(result[0], 1);
    }

    #[test]
    fn verifies_sha256_and_sha384_pkcs1_signatures() {
        let modulus = modulus();
        let exponent = [0x01, 0x00, 0x01];

        assert_eq!(
            verify_pkcs1_v1_5(
                &modulus,
                &exponent,
                Digest::Sha256,
                MESSAGE,
                &signature_sha256()
            ),
            Ok(true)
        );
        assert_eq!(
            verify_pkcs1_v1_5(
                &modulus,
                &exponent,
                Digest::Sha384,
                MESSAGE,
                &signature_sha384()
            ),
            Ok(true)
        );
    }

    #[test]
    fn signs_pkcs1_v1_5_vector() {
        let n = hex_bytes(
            "cb19aeb5155cf7d41bb298c3b6a380795d7b6f387cf17a976bdfdd49612fb4b712d89666172a7d303376d9d0320feb6543ff68402b2669a723c7e9d10794462b3f995da18ec02ff77479b5cdfdcc41ffc286794085207427bfeff83148d1fe8b278ed407e0318af6781960b80f15c2eaad08bf109e51c9335c0e690ec03ddee1",
        );
        let e = hex_bytes("010001");
        let d = hex_bytes(
            "bd5d8fd0953f9e6eecf843894f93f8e8afe9b3d4b6622c8c5c6f5912df03acfa791eea73fbab8917d5143e97e8e580f46547113bab3fe0888f4b094df544217aee1e7415737fe41aa81400afa054a5c4a27bb19192c176192885b1fb32da87b031cd9cfd9fd2244646314f7eb9cc523e513b8a60f6a3fc70d1eb3334f78619b1",
        );
        let expected = hex_bytes(
            "3aefa7bd3ed2c863fe4357b16e2e0a87940d13acd71280d09750a2af2e4ebce0bd6f3b356704d2afc6023b8870e29020a39cdefd6995f12961271a86d9960bc4689bdf99aac70432dc9e3fd844c14f1bc0937efd48f61a700c2f17e076401c1ac34564c9cf88a1c2dd600cae3d659d41785ac38f767a60c58efb8fb4895807b0",
        );
        let mut signature = std::vec![0_u8; n.len()];
        sign_pkcs1_v1_5(
            &n,
            &d,
            Digest::Sha256,
            b"sk3w3r rsa signing interop",
            &mut signature,
        )
        .expect("sign");
        assert_eq!(signature, expected);
        assert_eq!(
            verify_pkcs1_v1_5(
                &n,
                &e,
                Digest::Sha256,
                b"sk3w3r rsa signing interop",
                &signature,
            ),
            Ok(true)
        );
    }

    #[test]
    fn signs_pss_interop_vector() {
        let n = hex_bytes(
            "ee2eddc5a1ea2904e07c957ed4cfd02ca54f9e3efe26758e90572125cc989952e01c81c8df81d5d4b22622451e3056622ee69aa0faff553ec77019c52e3989f21f132ecb7860c44d957fd3b9e34827ce270a8ff10381fb3e186c927474713771fb7659c6d55a03dc0e943289a2e2b9a39fd052559a690e78f59459987b8c8659",
        );
        let e = hex_bytes("010001");
        let d = hex_bytes(
            "38417b81ed4f3826fdba8f38a89cf8c742b83e61147812f5fc238821bc64227a8f924c191ca936cf08d0b6f16a42f274382da141fa668a44cca82e7e02fff6137409c8bde68f0ea6bf541bc1365e68259da9066686e34b0e4f5e57457576203b9c30912b45a36c9664cb3066d1032ce59df2888624446db7a10bdfb953af91fd",
        );
        let expected = hex_bytes(
            "589be526f97b5ae153f2d5ec5baf1a08c19e46045c2d247022726be40a3868096777d0357fbcd7d6f7c453a58409df323732f24e9cf5f9b5c9c9b40e68d89d77f44f881f829c865e392246c261ac2ca3c5f4d5c45eccfa722f7a6219f681b726bf905ae5c74b99a1859bf09509455864049c73fa6c70c7c5e1182c40c9343de9",
        );
        let salt = [0x5a_u8; 32];
        let message = b"sk3w3r rsa pss signing interop";
        let mut signature = std::vec![0_u8; n.len()];
        sign_pss_with_salt(
            &n,
            &d,
            Digest::Sha256,
            Digest::Sha256,
            &salt,
            message,
            &mut signature,
        )
        .expect("pss sign");
        assert_eq!(signature, expected);
        assert_eq!(
            verify_pss(
                &n,
                &e,
                Digest::Sha256,
                Digest::Sha256,
                salt.len(),
                message,
                &signature,
            ),
            Ok(true)
        );
        let mut oversized = std::vec![0_u8; n.len()];
        assert_eq!(
            sign_pss_with_salt(
                &n,
                &d,
                Digest::Sha256,
                Digest::Sha256,
                &[0x5a_u8; 120],
                message,
                &mut oversized,
            ),
            Err(Error::UnsupportedKey)
        );
    }

    #[test]
    fn encrypts_pkcs1_v1_5_padding() {
        let n = hex_bytes(
            "cb19aeb5155cf7d41bb298c3b6a380795d7b6f387cf17a976bdfdd49612fb4b712d89666172a7d303376d9d0320feb6543ff68402b2669a723c7e9d10794462b3f995da18ec02ff77479b5cdfdcc41ffc286794085207427bfeff83148d1fe8b278ed407e0318af6781960b80f15c2eaad08bf109e51c9335c0e690ec03ddee1",
        );
        let e = hex_bytes("010001");
        let d = hex_bytes(
            "bd5d8fd0953f9e6eecf843894f93f8e8afe9b3d4b6622c8c5c6f5912df03acfa791eea73fbab8917d5143e97e8e580f46547113bab3fe0888f4b094df544217aee1e7415737fe41aa81400afa054a5c4a27bb19192c176192885b1fb32da87b031cd9cfd9fd2244646314f7eb9cc523e513b8a60f6a3fc70d1eb3334f78619b1",
        );
        let message = b"sk3w3r rsa encryption";
        let mut ciphertext = std::vec![0_u8; n.len()];
        encrypt_pkcs1_v1_5(&n, &e, message, b"fresh entropy", &mut ciphertext).expect("encrypt");

        let mut modulus = [0_u64; MAX_LIMBS];
        let count = bytes_to_limbs(&n, &mut modulus).expect("modulus");
        let mut base = [0_u64; MAX_LIMBS];
        bytes_to_limbs(&ciphertext, &mut base).expect("ciphertext");
        let plaintext = mod_pow_bytes(&base, &modulus, &d, montgomery_inverse(modulus[0]), count);
        let mut encoded = [0_u8; 512];
        limbs_to_bytes(&plaintext, count, &mut encoded[..count * 8]).expect("bytes");
        let encoded = &encoded[..n.len()];
        assert_eq!(encoded.get(..2), Some(&[0, 2][..]));
        let separator = encoded
            .get(2..)
            .and_then(|padding| padding.iter().position(|byte| *byte == 0))
            .map(|index| index.saturating_add(2))
            .expect("separator");
        assert!(separator >= 10);
        assert_eq!(encoded.get(separator + 1..), Some(&message[..]));
        assert!(
            encoded
                .get(2..separator)
                .is_some_and(|padding| padding.iter().all(|byte| *byte != 0))
        );
    }

    #[test]
    fn signs_and_verifies_sha1_pkcs1_v1_5() {
        let n = hex_bytes(
            "cb19aeb5155cf7d41bb298c3b6a380795d7b6f387cf17a976bdfdd49612fb4b712d89666172a7d303376d9d0320feb6543ff68402b2669a723c7e9d10794462b3f995da18ec02ff77479b5cdfdcc41ffc286794085207427bfeff83148d1fe8b278ed407e0318af6781960b80f15c2eaad08bf109e51c9335c0e690ec03ddee1",
        );
        let e = hex_bytes("010001");
        let d = hex_bytes(
            "bd5d8fd0953f9e6eecf843894f93f8e8afe9b3d4b6622c8c5c6f5912df03acfa791eea73fbab8917d5143e97e8e580f46547113bab3fe0888f4b094df544217aee1e7415737fe41aa81400afa054a5c4a27bb19192c176192885b1fb32da87b031cd9cfd9fd2244646314f7eb9cc523e513b8a60f6a3fc70d1eb3334f78619b1",
        );
        let mut signature = std::vec![0_u8; n.len()];
        sign_pkcs1_v1_5(&n, &d, Digest::Sha1, b"sha1 test", &mut signature).expect("sign");
        assert_eq!(
            verify_pkcs1_v1_5(&n, &e, Digest::Sha1, b"sha1 test", &signature),
            Ok(true)
        );
    }

    #[test]
    fn verifies_pss_signature() {
        let modulus = pss_modulus();
        let exponent = [0x01, 0x00, 0x01];
        assert_eq!(
            verify_pss(
                &modulus,
                &exponent,
                Digest::Sha256,
                Digest::Sha256,
                32,
                PSS_MESSAGE,
                &pss_signature()
            ),
            Ok(true)
        );
        assert_eq!(
            verify_pss(
                &modulus,
                &exponent,
                Digest::Sha256,
                Digest::Sha256,
                32,
                b"different message",
                &pss_signature()
            ),
            Ok(false)
        );
        assert_eq!(
            verify_pss(
                &modulus,
                &exponent,
                Digest::Sha256,
                Digest::Sha256,
                31,
                PSS_MESSAGE,
                &pss_signature()
            ),
            Ok(false)
        );
    }

    #[test]
    fn rejects_modified_message_and_signature() {
        let modulus = modulus();
        let exponent = [0x01, 0x00, 0x01];
        assert_eq!(
            verify_pkcs1_v1_5(
                &modulus,
                &exponent,
                Digest::Sha256,
                b"different message",
                &signature_sha256()
            ),
            Ok(false)
        );

        let mut modified = signature_sha256();
        modified[0] ^= 1;
        assert_eq!(
            verify_pkcs1_v1_5(&modulus, &exponent, Digest::Sha256, MESSAGE, &modified),
            Ok(false)
        );
    }

    #[test]
    fn rejects_unsupported_inputs() {
        assert_eq!(
            verify_pkcs1_v1_5(&[0x01], &[0x01, 0x00, 0x01], Digest::Sha256, MESSAGE, &[0]),
            Err(Error::UnsupportedKey)
        );
        let modulus = modulus();
        assert_eq!(
            verify_pkcs1_v1_5(
                &modulus,
                &[0x02],
                Digest::Sha256,
                MESSAGE,
                &signature_sha256()
            ),
            Err(Error::UnsupportedKey)
        );
    }
}
