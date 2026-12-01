//! SLH-DSA and HashSLH-DSA (FIPS 205) signature verification.
//!
//! Supports all six approved SHA2 parameter sets. Verification is bounded,
//! allocation-free, and uses only public values. The SHA2 instantiations use
//! compressed 22-byte addresses and the final FIPS 205 domain separation.

#![allow(clippy::arithmetic_side_effects)] // Bounded loop and tree-index arithmetic.
#![allow(clippy::many_single_char_names)] // Parameter names follow FIPS 205.
#![allow(clippy::too_many_arguments)] // Algorithm parameters follow FIPS 205.
#![allow(clippy::too_many_lines)] // One linear verification algorithm per component.

pub use crate::crypto::ml_dsa::PreHash;
use crate::crypto::sha256::Sha256;
use crate::crypto::sha512::Sha512;
use crate::crypto::shake::Shake256;
use crate::error::Error;

const MAX_N: usize = 32;
const MAX_WOTS_LEN: usize = 2 * MAX_N + 3;
const MAX_WOTS_BYTES: usize = MAX_WOTS_LEN * MAX_N;
const MAX_K: usize = 35;
const MAX_ROOTS_BYTES: usize = MAX_K * MAX_N;
const MAX_M: usize = 49;
const ZEROS: [u8; 128] = [0_u8; 128];

const WOTS_HASH: u8 = 0;
const WOTS_PK: u8 = 1;
const TREE: u8 = 2;
const FORS_TREE: u8 = 3;
const FORS_ROOTS: u8 = 4;

/// Approved SLH-DSA SHA2 parameter sets.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
#[non_exhaustive]
pub enum ParameterSet {
    /// `SLH-DSA-SHA2-128s`.
    Sha2_128s,
    /// `SLH-DSA-SHA2-128f`.
    Sha2_128f,
    /// `SLH-DSA-SHA2-192s`.
    Sha2_192s,
    /// `SLH-DSA-SHA2-192f`.
    Sha2_192f,
    /// `SLH-DSA-SHA2-256s`.
    Sha2_256s,
    /// `SLH-DSA-SHA2-256f`.
    Sha2_256f,
    /// `SLH-DSA-SHAKE-128s`.
    Shake128s,
    /// `SLH-DSA-SHAKE-128f`.
    Shake128f,
    /// `SLH-DSA-SHAKE-192s`.
    Shake192s,
    /// `SLH-DSA-SHAKE-192f`.
    Shake192f,
    /// `SLH-DSA-SHAKE-256s`.
    Shake256s,
    /// `SLH-DSA-SHAKE-256f`.
    Shake256f,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum HashFamily {
    Sha2,
    Shake,
}

impl ParameterSet {
    /// Returns the FIPS 205 parameter-set name.
    #[inline]
    #[must_use]
    pub const fn name(self) -> &'static str {
        match self {
            Self::Sha2_128s => "SLH-DSA-SHA2-128s",
            Self::Sha2_128f => "SLH-DSA-SHA2-128f",
            Self::Sha2_192s => "SLH-DSA-SHA2-192s",
            Self::Sha2_192f => "SLH-DSA-SHA2-192f",
            Self::Sha2_256s => "SLH-DSA-SHA2-256s",
            Self::Sha2_256f => "SLH-DSA-SHA2-256f",
            Self::Shake128s => "SLH-DSA-SHAKE-128s",
            Self::Shake128f => "SLH-DSA-SHAKE-128f",
            Self::Shake192s => "SLH-DSA-SHAKE-192s",
            Self::Shake192f => "SLH-DSA-SHAKE-192f",
            Self::Shake256s => "SLH-DSA-SHAKE-256s",
            Self::Shake256f => "SLH-DSA-SHAKE-256f",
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
            Self::Sha2_128s => Params::new(16, 63, 7, 12, 14, HashFamily::Sha2),
            Self::Sha2_128f => Params::new(16, 66, 22, 6, 33, HashFamily::Sha2),
            Self::Sha2_192s => Params::new(24, 63, 7, 14, 17, HashFamily::Sha2),
            Self::Sha2_192f => Params::new(24, 66, 22, 8, 33, HashFamily::Sha2),
            Self::Sha2_256s => Params::new(32, 64, 8, 14, 22, HashFamily::Sha2),
            Self::Sha2_256f => Params::new(32, 68, 17, 9, 35, HashFamily::Sha2),
            Self::Shake128s => Params::new(16, 63, 7, 12, 14, HashFamily::Shake),
            Self::Shake128f => Params::new(16, 66, 22, 6, 33, HashFamily::Shake),
            Self::Shake192s => Params::new(24, 63, 7, 14, 17, HashFamily::Shake),
            Self::Shake192f => Params::new(24, 66, 22, 8, 33, HashFamily::Shake),
            Self::Shake256s => Params::new(32, 64, 8, 14, 22, HashFamily::Shake),
            Self::Shake256f => Params::new(32, 68, 17, 9, 35, HashFamily::Shake),
        }
    }
}

#[derive(Debug, Clone, Copy)]
struct Params {
    n: usize,
    h: usize,
    d: usize,
    hp: usize,
    a: usize,
    k: usize,
    len: usize,
    m: usize,
    sig_len: usize,
    pk_len: usize,
    hash: HashFamily,
}

impl Params {
    const fn new(n: usize, h: usize, d: usize, a: usize, k: usize, hash: HashFamily) -> Self {
        let hp = h / d;
        let len = 2 * n + 3;
        let md_len = (k * a).div_ceil(8);
        let tree_len = (h - hp).div_ceil(8);
        let leaf_len = hp.div_ceil(8);
        let m = md_len + tree_len + leaf_len;
        let sig_len = (1 + k * (1 + a) + h + d * len) * n;
        Self {
            n,
            h,
            d,
            hp,
            a,
            k,
            len,
            m,
            sig_len,
            pk_len: 2 * n,
            hash,
        }
    }
}

#[derive(Clone, Copy)]
struct Address {
    bytes: [u8; 32],
}

impl Address {
    const fn new() -> Self {
        Self { bytes: [0_u8; 32] }
    }

    fn set_layer(&mut self, value: u8) {
        if let Some(slot) = self.bytes.get_mut(0..4) {
            slot.copy_from_slice(&u32::from(value).to_be_bytes());
        }
    }

    fn set_tree_address(&mut self, value: u64) {
        if let Some(high) = self.bytes.get_mut(4..8) {
            high.fill(0);
        }
        if let Some(slot) = self.bytes.get_mut(8..16) {
            slot.copy_from_slice(&value.to_be_bytes());
        }
    }

    fn set_type_and_clear(&mut self, value: u8) {
        if let Some(slot) = self.bytes.get_mut(16..20) {
            slot.copy_from_slice(&u32::from(value).to_be_bytes());
        }
        if let Some(rest) = self.bytes.get_mut(20..32) {
            rest.fill(0);
        }
    }

    fn set_keypair(&mut self, value: u32) {
        if let Some(slot) = self.bytes.get_mut(20..24) {
            slot.copy_from_slice(&value.to_be_bytes());
        }
    }

    fn keypair(&self) -> Result<u32, Error> {
        let bytes = self.bytes.get(20..24).ok_or(Error::Invariant)?;
        let value: [u8; 4] = bytes.try_into().map_err(|_| Error::Invariant)?;
        Ok(u32::from_be_bytes(value))
    }

    fn set_chain(&mut self, value: u32) {
        if let Some(slot) = self.bytes.get_mut(24..28) {
            slot.copy_from_slice(&value.to_be_bytes());
        }
    }

    fn set_tree_height(&mut self, value: u32) {
        if let Some(slot) = self.bytes.get_mut(24..28) {
            slot.copy_from_slice(&value.to_be_bytes());
        }
    }

    fn set_hash(&mut self, value: u32) {
        if let Some(slot) = self.bytes.get_mut(28..32) {
            slot.copy_from_slice(&value.to_be_bytes());
        }
    }

    fn set_tree_index(&mut self, value: u32) {
        if let Some(slot) = self.bytes.get_mut(28..32) {
            slot.copy_from_slice(&value.to_be_bytes());
        }
    }

    fn compressed(&self) -> [u8; 22] {
        let mut output = [0_u8; 22];
        if let Some(slot) = output.get_mut(0) {
            *slot = self.bytes.get(3).copied().unwrap_or(0);
        }
        if let (Some(target), Some(source)) = (output.get_mut(1..9), self.bytes.get(8..16)) {
            target.copy_from_slice(source);
        }
        if let Some(slot) = output.get_mut(9) {
            *slot = self.bytes.get(19).copied().unwrap_or(0);
        }
        if let (Some(target), Some(source)) = (output.get_mut(10..22), self.bytes.get(20..32)) {
            target.copy_from_slice(source);
        }
        output
    }
}

/// Verifies a pure SLH-DSA SHA2 signature with an empty context string.
///
/// # Errors
///
/// Returns [`Error::UnsupportedKey`] for a wrong public-key or signature
/// length. Structural bounds violations are reported as [`Error::Truncated`]
/// or [`Error::Invariant`]. A well-formed but invalid signature returns
/// `Ok(false)`.
#[inline]
#[must_use = "the result must be handled"]
pub fn verify(
    parameter_set: ParameterSet,
    public_key: &[u8],
    message: &[u8],
    signature: &[u8],
) -> Result<bool, Error> {
    verify_internal(parameter_set, public_key, signature, &[0_u8, 0_u8], message)
}

/// Verifies a pure SLH-DSA signature with an application context string.
///
/// # Errors
///
/// Returns [`Error::InvalidContext`] for a context over 255 bytes, plus the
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
        signature,
        prefix
            .get(..2_usize.saturating_add(context.len()))
            .ok_or(Error::Invariant)?,
        message,
    )
}

/// Verifies a HashSLH-DSA pre-hash signature.
///
/// The pre-hash is computed internally from `message` with `pre_hash`. The
/// digest must be at least twice the SLH-DSA security parameter.
///
/// # Errors
///
/// Returns [`Error::InvalidContext`] for a context over 255 bytes,
/// [`Error::UnsupportedHash`] for a digest shorter than `2n` bytes, plus the
/// errors from [`verify`].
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
    let params = parameter_set.params();
    let context_len = u8::try_from(context.len()).map_err(|_| Error::InvalidContext)?;
    let digest_len = pre_hash.digest_len();
    if digest_len < params.n.saturating_mul(2) {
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
        signature,
        prefix.get(..oid_end).ok_or(Error::Invariant)?,
        digest.get(..digest_len).ok_or(Error::Invariant)?,
    )
}

fn verify_internal(
    parameter_set: ParameterSet,
    public_key: &[u8],
    signature: &[u8],
    prefix: &[u8],
    message: &[u8],
) -> Result<bool, Error> {
    let params = parameter_set.params();
    if public_key.len() != params.pk_len || signature.len() != params.sig_len {
        return Err(Error::UnsupportedKey);
    }
    let n = params.n;
    let pk_seed = public_key.get(..n).ok_or(Error::UnsupportedKey)?;
    let pk_root = public_key.get(n..2 * n).ok_or(Error::UnsupportedKey)?;
    let r = signature.get(..n).ok_or(Error::UnsupportedKey)?;
    let fors_len = params
        .k
        .checked_mul(params.a.checked_add(1).ok_or(Error::Invariant)?)
        .and_then(|value| value.checked_mul(n))
        .ok_or(Error::Invariant)?;
    let fors_end = n.checked_add(fors_len).ok_or(Error::Invariant)?;
    let sig_fors = signature.get(n..fors_end).ok_or(Error::UnsupportedKey)?;
    let sig_ht = signature.get(fors_end..).ok_or(Error::UnsupportedKey)?;

    let mut digest = [0_u8; MAX_M];
    let digest = digest.get_mut(..params.m).ok_or(Error::Invariant)?;
    h_msg(n, params.hash, r, pk_seed, pk_root, prefix, message, digest)?;

    let md_len = (params.k * params.a).div_ceil(8);
    let tree_len = (params.h - params.hp).div_ceil(8);
    let leaf_len = params.hp.div_ceil(8);
    let md = digest.get(..md_len).ok_or(Error::Invariant)?;
    let tree_bytes = digest
        .get(md_len..md_len + tree_len)
        .ok_or(Error::Invariant)?;
    let leaf_bytes = digest
        .get(md_len + tree_len..md_len + tree_len + leaf_len)
        .ok_or(Error::Invariant)?;
    let idx_tree = masked_index(tree_bytes, params.h - params.hp);
    let idx_leaf = masked_index(leaf_bytes, params.hp);

    let mut adrs = Address::new();
    adrs.set_tree_address(idx_tree);
    adrs.set_type_and_clear(FORS_TREE);
    adrs.set_keypair(u32::try_from(idx_leaf).map_err(|_error| Error::Invariant)?);
    let mut fors_pk = [0_u8; MAX_N];
    fors_pk_from_sig(
        sig_fors,
        md,
        n,
        params.a,
        params.k,
        pk_seed,
        &mut adrs,
        params.hash,
        &mut fors_pk,
    )?;
    ht_verify(
        fors_pk.get(..n).ok_or(Error::Invariant)?,
        sig_ht,
        pk_seed,
        idx_tree,
        idx_leaf,
        pk_root,
        &params,
    )
}

fn h_msg(
    n: usize,
    hash: HashFamily,
    r: &[u8],
    pk_seed: &[u8],
    pk_root: &[u8],
    prefix: &[u8],
    message: &[u8],
    output: &mut [u8],
) -> Result<(), Error> {
    if hash == HashFamily::Shake {
        let mut hasher = Shake256::new();
        hasher.update(r);
        hasher.update(pk_seed);
        hasher.update(pk_root);
        hasher.update(prefix);
        hasher.update(message);
        hasher.squeeze(output);
        return Ok(());
    }
    let mut seed = [0_u8; 128];
    if n == 16 {
        let mut hasher = Sha256::new();
        hasher.update(r);
        hasher.update(pk_seed);
        hasher.update(pk_root);
        hasher.update(prefix);
        hasher.update(message);
        let inner = hasher.finalize();
        let seed_len = 2 * n + inner.len();
        seed.get_mut(..n)
            .ok_or(Error::Invariant)?
            .copy_from_slice(r);
        seed.get_mut(n..2 * n)
            .ok_or(Error::Invariant)?
            .copy_from_slice(pk_seed);
        seed.get_mut(2 * n..seed_len)
            .ok_or(Error::Invariant)?
            .copy_from_slice(&inner);
        mgf1_sha256(seed.get(..seed_len).ok_or(Error::Invariant)?, output)
    } else {
        let mut hasher = Sha512::new();
        hasher.update(r);
        hasher.update(pk_seed);
        hasher.update(pk_root);
        hasher.update(prefix);
        hasher.update(message);
        let inner = hasher.finalize();
        let seed_len = 2 * n + inner.len();
        seed.get_mut(..n)
            .ok_or(Error::Invariant)?
            .copy_from_slice(r);
        seed.get_mut(n..2 * n)
            .ok_or(Error::Invariant)?
            .copy_from_slice(pk_seed);
        seed.get_mut(2 * n..seed_len)
            .ok_or(Error::Invariant)?
            .copy_from_slice(&inner);
        mgf1_sha512(seed.get(..seed_len).ok_or(Error::Invariant)?, output)
    }
}

fn mgf1_sha256(seed: &[u8], output: &mut [u8]) -> Result<(), Error> {
    let mut offset = 0_usize;
    let mut counter = 0_u32;
    while offset < output.len() {
        let mut hasher = Sha256::new();
        hasher.update(seed);
        hasher.update(&counter.to_be_bytes());
        let block = hasher.finalize();
        let remaining = output.len().checked_sub(offset).ok_or(Error::Invariant)?;
        let take = block.len().min(remaining);
        output
            .get_mut(offset..offset + take)
            .ok_or(Error::Invariant)?
            .copy_from_slice(block.get(..take).ok_or(Error::Invariant)?);
        offset = offset.checked_add(take).ok_or(Error::LengthOverflow)?;
        counter = counter.checked_add(1).ok_or(Error::LengthOverflow)?;
    }
    Ok(())
}

fn mgf1_sha512(seed: &[u8], output: &mut [u8]) -> Result<(), Error> {
    let mut offset = 0_usize;
    let mut counter = 0_u32;
    while offset < output.len() {
        let mut hasher = Sha512::new();
        hasher.update(seed);
        hasher.update(&counter.to_be_bytes());
        let block = hasher.finalize();
        let remaining = output.len().checked_sub(offset).ok_or(Error::Invariant)?;
        let take = block.len().min(remaining);
        output
            .get_mut(offset..offset + take)
            .ok_or(Error::Invariant)?
            .copy_from_slice(block.get(..take).ok_or(Error::Invariant)?);
        offset = offset.checked_add(take).ok_or(Error::LengthOverflow)?;
        counter = counter.checked_add(1).ok_or(Error::LengthOverflow)?;
    }
    Ok(())
}

fn hash_f(
    n: usize,
    hash: HashFamily,
    pk_seed: &[u8],
    adrs: &Address,
    data: &[u8],
    output: &mut [u8],
) -> Result<(), Error> {
    if hash == HashFamily::Shake {
        let mut hasher = Shake256::new();
        hasher.update(pk_seed);
        hasher.update(&adrs.bytes);
        hasher.update(data);
        hasher.squeeze(output.get_mut(..n).ok_or(Error::OutputTooSmall)?);
        return Ok(());
    }
    let compressed = adrs.compressed();
    let zero_len = 64_usize.checked_sub(n).ok_or(Error::Invariant)?;
    let mut hasher = Sha256::new();
    hasher.update(pk_seed);
    hasher.update(ZEROS.get(..zero_len).ok_or(Error::Invariant)?);
    hasher.update(&compressed);
    hasher.update(data);
    let digest = hasher.finalize();
    output
        .get_mut(..n)
        .ok_or(Error::OutputTooSmall)?
        .copy_from_slice(digest.get(..n).ok_or(Error::Invariant)?);
    Ok(())
}

fn hash_h_t(
    n: usize,
    hash: HashFamily,
    pk_seed: &[u8],
    adrs: &Address,
    data: &[u8],
    output: &mut [u8],
) -> Result<(), Error> {
    if hash == HashFamily::Shake {
        let mut hasher = Shake256::new();
        hasher.update(pk_seed);
        hasher.update(&adrs.bytes);
        hasher.update(data);
        hasher.squeeze(output.get_mut(..n).ok_or(Error::OutputTooSmall)?);
        return Ok(());
    }
    let compressed = adrs.compressed();
    if n == 16 {
        let zero_len = 64_usize.checked_sub(n).ok_or(Error::Invariant)?;
        let mut hasher = Sha256::new();
        hasher.update(pk_seed);
        hasher.update(ZEROS.get(..zero_len).ok_or(Error::Invariant)?);
        hasher.update(&compressed);
        hasher.update(data);
        let digest = hasher.finalize();
        output
            .get_mut(..n)
            .ok_or(Error::OutputTooSmall)?
            .copy_from_slice(digest.get(..n).ok_or(Error::Invariant)?);
    } else {
        let zero_len = 128_usize.checked_sub(n).ok_or(Error::Invariant)?;
        let mut hasher = Sha512::new();
        hasher.update(pk_seed);
        hasher.update(ZEROS.get(..zero_len).ok_or(Error::Invariant)?);
        hasher.update(&compressed);
        hasher.update(data);
        let digest = hasher.finalize();
        output
            .get_mut(..n)
            .ok_or(Error::OutputTooSmall)?
            .copy_from_slice(digest.get(..n).ok_or(Error::Invariant)?);
    }
    Ok(())
}

fn base_2b(data: &[u8], bits: u32, output: &mut [u16]) -> Result<(), Error> {
    let mask = 1_u32
        .checked_shl(bits)
        .and_then(|value| value.checked_sub(1))
        .ok_or(Error::Invariant)?;
    let mut position = 0_usize;
    let mut available = 0_u32;
    let mut total = 0_u32;
    for slot in output.iter_mut() {
        while available < bits {
            let byte = *data.get(position).ok_or(Error::Truncated)?;
            position = position.checked_add(1).ok_or(Error::LengthOverflow)?;
            total = total
                .checked_shl(8)
                .and_then(|value| value.checked_add(u32::from(byte)))
                .ok_or(Error::LengthOverflow)?;
            available = available.checked_add(8).ok_or(Error::LengthOverflow)?;
        }
        available = available.checked_sub(bits).ok_or(Error::Invariant)?;
        let digit = (total >> available) & mask;
        *slot = u16::try_from(digit).map_err(|_error| Error::Invariant)?;
        let keep = if available == 0 {
            0
        } else {
            (1_u32 << available) - 1
        };
        total &= keep;
    }
    Ok(())
}

fn wots_digits(message: &[u8], n: usize, digits: &mut [u16; MAX_WOTS_LEN]) -> Result<(), Error> {
    let len1 = 2 * n;
    let len2 = 3;
    let len = len1 + len2;
    base_2b(message, 4, digits.get_mut(..len1).ok_or(Error::Invariant)?)?;
    let mut checksum = 0_u32;
    for digit in digits.get(..len1).ok_or(Error::Invariant)? {
        checksum = checksum
            .checked_add(15)
            .and_then(|value| value.checked_sub(u32::from(*digit)))
            .ok_or(Error::Invariant)?;
    }
    let checksum = checksum.checked_shl(4).ok_or(Error::Invariant)?;
    let checksum_bytes = [
        u8::try_from((checksum >> 8) & 0xff).map_err(|_error| Error::Invariant)?,
        u8::try_from(checksum & 0xff).map_err(|_error| Error::Invariant)?,
    ];
    base_2b(
        &checksum_bytes,
        4,
        digits.get_mut(len1..len).ok_or(Error::Invariant)?,
    )
}

fn chain(
    node: &mut [u8; MAX_N],
    n: usize,
    start: u32,
    steps: u32,
    pk_seed: &[u8],
    adrs: &mut Address,
    hash: HashFamily,
) -> Result<(), Error> {
    let mut value = [0_u8; MAX_N];
    value
        .get_mut(..n)
        .ok_or(Error::Invariant)?
        .copy_from_slice(node.get(..n).ok_or(Error::Invariant)?);
    let end = start.checked_add(steps).ok_or(Error::Invariant)?;
    let mut index = start;
    while index < end {
        adrs.set_hash(index);
        let mut next = [0_u8; MAX_N];
        hash_f(
            n,
            hash,
            pk_seed,
            adrs,
            value.get(..n).ok_or(Error::Invariant)?,
            &mut next,
        )?;
        value = next;
        index = index.checked_add(1).ok_or(Error::Invariant)?;
    }
    node.get_mut(..n)
        .ok_or(Error::Invariant)?
        .copy_from_slice(value.get(..n).ok_or(Error::Invariant)?);
    Ok(())
}

fn wots_pk_from_sig(
    signature: &[u8],
    message: &[u8],
    n: usize,
    pk_seed: &[u8],
    adrs: &mut Address,
    hash: HashFamily,
) -> Result<[u8; MAX_N], Error> {
    let len = 2 * n + 3;
    let keypair = adrs.keypair()?;
    let mut digits = [0_u16; MAX_WOTS_LEN];
    wots_digits(message, n, &mut digits)?;
    let mut temporary = [0_u8; MAX_WOTS_BYTES];
    for i in 0..len {
        let signature_start = i.checked_mul(n).ok_or(Error::Invariant)?;
        let signature_end = signature_start.checked_add(n).ok_or(Error::Invariant)?;
        let signature_i = signature
            .get(signature_start..signature_end)
            .ok_or(Error::Truncated)?;
        let mut node = [0_u8; MAX_N];
        node.get_mut(..n)
            .ok_or(Error::Invariant)?
            .copy_from_slice(signature_i);
        let digit = *digits.get(i).ok_or(Error::Invariant)?;
        adrs.set_chain(u32::try_from(i).map_err(|_error| Error::Invariant)?);
        chain(
            &mut node,
            n,
            u32::from(digit),
            15_u32
                .checked_sub(u32::from(digit))
                .ok_or(Error::Invariant)?,
            pk_seed,
            adrs,
            hash,
        )?;
        temporary
            .get_mut(signature_start..signature_end)
            .ok_or(Error::Invariant)?
            .copy_from_slice(node.get(..n).ok_or(Error::Invariant)?);
    }
    let mut pk_adrs = *adrs;
    pk_adrs.set_type_and_clear(WOTS_PK);
    pk_adrs.set_keypair(keypair);
    let mut output = [0_u8; MAX_N];
    hash_h_t(
        n,
        hash,
        pk_seed,
        &pk_adrs,
        temporary.get(..len * n).ok_or(Error::Invariant)?,
        &mut output,
    )?;
    Ok(output)
}

fn xmss_pk_from_sig(
    idx_leaf: u32,
    signature: &[u8],
    message: &[u8],
    n: usize,
    hp: usize,
    pk_seed: &[u8],
    adrs: &mut Address,
    hash: HashFamily,
) -> Result<[u8; MAX_N], Error> {
    let len = 2 * n + 3;
    let mut position = 0_usize;
    let wots_len = len.checked_mul(n).ok_or(Error::Invariant)?;
    let auth_len = hp.checked_mul(n).ok_or(Error::Invariant)?;
    let wots_sig = take(signature, &mut position, wots_len)?;
    let auth = take(signature, &mut position, auth_len)?;
    adrs.set_type_and_clear(WOTS_HASH);
    adrs.set_keypair(idx_leaf);
    let mut node = wots_pk_from_sig(wots_sig, message, n, pk_seed, adrs, hash)?;
    adrs.set_type_and_clear(TREE);
    adrs.set_tree_index(idx_leaf);
    let mut current = idx_leaf;
    let mut level = 0_usize;
    while level < hp {
        let height = u32::try_from(level)
            .map_err(|_error| Error::Invariant)?
            .checked_add(1)
            .ok_or(Error::Invariant)?;
        adrs.set_tree_height(height);
        let auth_start = level.checked_mul(n).ok_or(Error::Invariant)?;
        let auth_end = auth_start.checked_add(n).ok_or(Error::Invariant)?;
        let auth_i = auth.get(auth_start..auth_end).ok_or(Error::Truncated)?;
        let mut pair = [0_u8; 2 * MAX_N];
        let bit = current & 1;
        if bit == 0 {
            pair.get_mut(..n)
                .ok_or(Error::Invariant)?
                .copy_from_slice(node.get(..n).ok_or(Error::Invariant)?);
            pair.get_mut(n..2 * n)
                .ok_or(Error::Invariant)?
                .copy_from_slice(auth_i);
        } else {
            pair.get_mut(..n)
                .ok_or(Error::Invariant)?
                .copy_from_slice(auth_i);
            pair.get_mut(n..2 * n)
                .ok_or(Error::Invariant)?
                .copy_from_slice(node.get(..n).ok_or(Error::Invariant)?);
        }
        current >>= 1;
        adrs.set_tree_index(current);
        let mut next = [0_u8; MAX_N];
        hash_h_t(
            n,
            hash,
            pk_seed,
            adrs,
            pair.get(..2 * n).ok_or(Error::Invariant)?,
            &mut next,
        )?;
        node = next;
        level = level.checked_add(1).ok_or(Error::Invariant)?;
    }
    Ok(node)
}

fn fors_pk_from_sig(
    signature: &[u8],
    md: &[u8],
    n: usize,
    a: usize,
    k: usize,
    pk_seed: &[u8],
    adrs: &mut Address,
    hash: HashFamily,
    output: &mut [u8; MAX_N],
) -> Result<(), Error> {
    let keypair = adrs.keypair()?;
    let mut indices = [0_u16; MAX_K];
    base_2b(
        md,
        u32::try_from(a).map_err(|_error| Error::Invariant)?,
        indices.get_mut(..k).ok_or(Error::Invariant)?,
    )?;
    let mut roots = [0_u8; MAX_ROOTS_BYTES];
    let tree_base = 1_usize
        .checked_shl(u32::try_from(a).map_err(|_error| Error::Invariant)?)
        .ok_or(Error::Invariant)?;
    let mut position = 0_usize;
    for i in 0..k {
        let sk = take(signature, &mut position, n)?;
        adrs.set_tree_height(0);
        let digit = usize::from(*indices.get(i).ok_or(Error::Invariant)?);
        let tree_index = i
            .checked_mul(tree_base)
            .and_then(|value| value.checked_add(digit))
            .ok_or(Error::Invariant)?;
        let mut current = u32::try_from(tree_index).map_err(|_error| Error::Invariant)?;
        adrs.set_tree_index(current);
        let mut node = [0_u8; MAX_N];
        hash_f(n, hash, pk_seed, adrs, sk, &mut node)?;
        let auth = take(
            signature,
            &mut position,
            a.checked_mul(n).ok_or(Error::Invariant)?,
        )?;
        let mut level = 0_usize;
        while level < a {
            adrs.set_tree_height(
                u32::try_from(level)
                    .map_err(|_error| Error::Invariant)?
                    .checked_add(1)
                    .ok_or(Error::Invariant)?,
            );
            let auth_start = level.checked_mul(n).ok_or(Error::Invariant)?;
            let auth_end = auth_start.checked_add(n).ok_or(Error::Invariant)?;
            let auth_i = auth.get(auth_start..auth_end).ok_or(Error::Truncated)?;
            let mut pair = [0_u8; 2 * MAX_N];
            if current & 1 == 0 {
                pair.get_mut(..n)
                    .ok_or(Error::Invariant)?
                    .copy_from_slice(node.get(..n).ok_or(Error::Invariant)?);
                pair.get_mut(n..2 * n)
                    .ok_or(Error::Invariant)?
                    .copy_from_slice(auth_i);
            } else {
                pair.get_mut(..n)
                    .ok_or(Error::Invariant)?
                    .copy_from_slice(auth_i);
                pair.get_mut(n..2 * n)
                    .ok_or(Error::Invariant)?
                    .copy_from_slice(node.get(..n).ok_or(Error::Invariant)?);
            }
            current >>= 1;
            adrs.set_tree_index(current);
            let mut next = [0_u8; MAX_N];
            hash_h_t(
                n,
                hash,
                pk_seed,
                adrs,
                pair.get(..2 * n).ok_or(Error::Invariant)?,
                &mut next,
            )?;
            node = next;
            level = level.checked_add(1).ok_or(Error::Invariant)?;
        }
        let root_start = i.checked_mul(n).ok_or(Error::Invariant)?;
        let root_end = root_start.checked_add(n).ok_or(Error::Invariant)?;
        roots
            .get_mut(root_start..root_end)
            .ok_or(Error::Invariant)?
            .copy_from_slice(node.get(..n).ok_or(Error::Invariant)?);
    }
    let mut roots_adrs = *adrs;
    roots_adrs.set_type_and_clear(FORS_ROOTS);
    roots_adrs.set_keypair(keypair);
    hash_h_t(
        n,
        hash,
        pk_seed,
        &roots_adrs,
        roots.get(..k * n).ok_or(Error::Invariant)?,
        output,
    )
}

fn ht_verify(
    fors_pk: &[u8],
    signature: &[u8],
    pk_seed: &[u8],
    mut idx_tree: u64,
    mut idx_leaf: u64,
    pk_root: &[u8],
    params: &Params,
) -> Result<bool, Error> {
    let n = params.n;
    let mut adrs = Address::new();
    adrs.set_tree_address(idx_tree);
    let xmss_len = params
        .hp
        .checked_add(params.len)
        .and_then(|value| value.checked_mul(n))
        .ok_or(Error::Invariant)?;
    let mut position = 0_usize;
    let mut node = [0_u8; MAX_N];
    node.get_mut(..n)
        .ok_or(Error::Invariant)?
        .copy_from_slice(fors_pk.get(..n).ok_or(Error::Invariant)?);
    let leaf_mask = if params.hp >= 64 {
        u64::MAX
    } else {
        (1_u64 << params.hp) - 1
    };
    let mut layer = 0_usize;
    while layer < params.d {
        if layer > 0 {
            idx_leaf = idx_tree & leaf_mask;
            idx_tree >>= params.hp;
            adrs.set_layer(u8::try_from(layer).map_err(|_error| Error::Invariant)?);
            adrs.set_tree_address(idx_tree);
        }
        let layer_sig = take(signature, &mut position, xmss_len)?;
        let leaf = u32::try_from(idx_leaf).map_err(|_error| Error::Invariant)?;
        let next = xmss_pk_from_sig(
            leaf,
            layer_sig,
            node.get(..n).ok_or(Error::Invariant)?,
            n,
            params.hp,
            pk_seed,
            &mut adrs,
            params.hash,
        )?;
        node = next;
        layer = layer.checked_add(1).ok_or(Error::Invariant)?;
    }
    Ok(node.get(..n).ok_or(Error::Invariant)? == pk_root.get(..n).ok_or(Error::Invariant)?)
}

fn masked_index(bytes: &[u8], bits: usize) -> u64 {
    let mut value = 0_u64;
    for byte in bytes {
        value = (value << 8) | u64::from(*byte);
    }
    if bits >= 64 {
        value
    } else {
        value & ((1_u64 << bits) - 1)
    }
}

fn take<'a>(data: &'a [u8], position: &mut usize, length: usize) -> Result<&'a [u8], Error> {
    let end = position.checked_add(length).ok_or(Error::LengthOverflow)?;
    let slice = data.get(*position..end).ok_or(Error::Truncated)?;
    *position = end;
    Ok(slice)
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

    fixture_test!(
        verifies_sha2_128s,
        ParameterSet::Sha2_128s,
        "slh_dsa_sha2_128s"
    );
    fixture_test!(
        verifies_sha2_128f,
        ParameterSet::Sha2_128f,
        "slh_dsa_sha2_128f"
    );
    fixture_test!(
        verifies_sha2_192s,
        ParameterSet::Sha2_192s,
        "slh_dsa_sha2_192s"
    );
    fixture_test!(
        verifies_sha2_192f,
        ParameterSet::Sha2_192f,
        "slh_dsa_sha2_192f"
    );
    fixture_test!(
        verifies_sha2_256s,
        ParameterSet::Sha2_256s,
        "slh_dsa_sha2_256s"
    );
    fixture_test!(
        verifies_sha2_256f,
        ParameterSet::Sha2_256f,
        "slh_dsa_sha2_256f"
    );
    fixture_test!(
        verifies_shake_128s,
        ParameterSet::Shake128s,
        "slh_dsa_shake_128s"
    );
    fixture_test!(
        verifies_shake_128f,
        ParameterSet::Shake128f,
        "slh_dsa_shake_128f"
    );
    fixture_test!(
        verifies_shake_192s,
        ParameterSet::Shake192s,
        "slh_dsa_shake_192s"
    );
    fixture_test!(
        verifies_shake_192f,
        ParameterSet::Shake192f,
        "slh_dsa_shake_192f"
    );
    fixture_test!(
        verifies_shake_256s,
        ParameterSet::Shake256s,
        "slh_dsa_shake_256s"
    );
    fixture_test!(
        verifies_shake_256f,
        ParameterSet::Shake256f,
        "slh_dsa_shake_256f"
    );

    #[test]
    fn rejects_tampered_message() {
        let public_key = include_bytes!("../../tests/fixtures/slh_dsa_sha2_128s_pk.bin");
        let message = include_bytes!("../../tests/fixtures/slh_dsa_sha2_128s_msg.bin");
        let signature = include_bytes!("../../tests/fixtures/slh_dsa_sha2_128s_sig.bin");
        let mut tampered = *message;
        tampered[0] ^= 1;
        assert!(
            !verify(ParameterSet::Sha2_128s, public_key, &tampered, signature).expect("verify")
        );
    }

    #[test]
    fn rejects_tampered_signature() {
        let public_key = include_bytes!("../../tests/fixtures/slh_dsa_sha2_128s_pk.bin");
        let message = include_bytes!("../../tests/fixtures/slh_dsa_sha2_128s_msg.bin");
        let signature = include_bytes!("../../tests/fixtures/slh_dsa_sha2_128s_sig.bin");
        let mut tampered = *signature;
        tampered[0] ^= 1;
        assert!(!verify(ParameterSet::Sha2_128s, public_key, message, &tampered).expect("verify"));
    }

    #[test]
    fn reports_parameter_lengths() {
        assert_eq!(ParameterSet::Sha2_128s.public_key_len(), 32);
        assert_eq!(ParameterSet::Sha2_128s.signature_len(), 7_856);
        assert_eq!(ParameterSet::Sha2_256f.public_key_len(), 64);
        assert_eq!(ParameterSet::Sha2_256f.signature_len(), 49_856);
    }
    #[test]
    fn verifies_context_signature() {
        let public_key = include_bytes!("../../tests/fixtures/slh_dsa_sha2_128s_ctx_pk.bin");
        let message = include_bytes!("../../tests/fixtures/ml_dsa_ctx_msg.bin");
        let signature = include_bytes!("../../tests/fixtures/slh_dsa_sha2_128s_ctx_sig.bin");
        let context = include_bytes!("../../tests/fixtures/ml_dsa_ctx_context.bin");
        assert!(
            verify_with_context(
                ParameterSet::Sha2_128s,
                public_key,
                message,
                signature,
                context
            )
            .expect("verify")
        );
        assert!(
            !verify_with_context(
                ParameterSet::Sha2_128s,
                public_key,
                message,
                signature,
                b"wrong-context"
            )
            .expect("verify")
        );
        assert!(!verify(ParameterSet::Sha2_128s, public_key, message, signature).expect("verify"));
    }

    #[test]
    fn verifies_hash_slh_dsa_sha256_and_shake() {
        let message = include_bytes!("../../tests/fixtures/ml_dsa_ctx_msg.bin");
        let context = include_bytes!("../../tests/fixtures/ml_dsa_ctx_context.bin");
        let sha2_key = include_bytes!("../../tests/fixtures/slh_dsa_sha2_128s_ctx_pk.bin");
        let sha2_signature = include_bytes!("../../tests/fixtures/slh_dsa_sha2_128s_hash_sig.bin");
        assert!(
            verify_prehash(
                ParameterSet::Sha2_128s,
                sha2_key,
                message,
                sha2_signature,
                context,
                PreHash::Sha256
            )
            .expect("verify")
        );
        let shake_key = include_bytes!("../../tests/fixtures/slh_dsa_shake_128s_ctx_pk.bin");
        let shake_signature =
            include_bytes!("../../tests/fixtures/slh_dsa_shake_128s_hash_sig.bin");
        assert!(
            verify_prehash(
                ParameterSet::Shake128s,
                shake_key,
                message,
                shake_signature,
                context,
                PreHash::Shake128
            )
            .expect("verify")
        );
        let mut tampered = *message;
        tampered[0] ^= 1;
        assert!(
            !verify_prehash(
                ParameterSet::Sha2_128s,
                sha2_key,
                &tampered,
                sha2_signature,
                context,
                PreHash::Sha256
            )
            .expect("verify")
        );
    }

    #[test]
    fn rejects_weak_or_overlong_hash_inputs() {
        let public_key = include_bytes!("../../tests/fixtures/slh_dsa_sha2_128s_ctx_pk.bin");
        let message = include_bytes!("../../tests/fixtures/ml_dsa_ctx_msg.bin");
        let signature = include_bytes!("../../tests/fixtures/slh_dsa_sha2_128s_hash_sig.bin");
        let overlong = [0x41_u8; 256];
        assert!(
            verify_with_context(
                ParameterSet::Sha2_128s,
                public_key,
                message,
                signature,
                &overlong
            )
            .is_err()
        );
        assert!(matches!(
            verify_prehash(
                ParameterSet::Sha2_192s,
                public_key,
                message,
                signature,
                b"",
                PreHash::Sha256
            ),
            Err(crate::error::Error::UnsupportedHash)
        ));
    }
}
