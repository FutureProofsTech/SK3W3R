//! SHAKE128 and SHAKE256 extendable-output functions (FIPS 202).
//!
//! The sponge is bounded and allocation-free. Absorbing and squeezing may be
//! interleaved only in the permitted order: absorb, then squeeze.

#![allow(clippy::arithmetic_side_effects)] // Bounded Keccak state arithmetic.
#![allow(clippy::indexing_slicing)] // Fixed 25-lane state and 24-round constants.
#![allow(clippy::needless_range_loop)] // Keccak rounds index fixed tables.

const ROUND_CONSTANTS: [u64; 24] = [
    0x0000_0000_0000_0001,
    0x0000_0000_0000_8082,
    0x8000_0000_0000_808a,
    0x8000_0000_8000_8000,
    0x0000_0000_0000_808b,
    0x0000_0000_8000_0001,
    0x8000_0000_8000_8081,
    0x8000_0000_0000_8009,
    0x0000_0000_0000_008a,
    0x0000_0000_0000_0088,
    0x0000_0000_8000_8009,
    0x0000_0000_8000_000a,
    0x0000_0000_8000_808b,
    0x8000_0000_0000_008b,
    0x8000_0000_0000_8089,
    0x8000_0000_0000_8003,
    0x8000_0000_0000_8002,
    0x8000_0000_0000_0080,
    0x0000_0000_0000_800a,
    0x8000_0000_8000_000a,
    0x8000_0000_8000_8081,
    0x8000_0000_0000_8080,
    0x0000_0000_8000_0001,
    0x8000_0000_8000_8008,
];

const RHO: [u32; 24] = [
    1, 3, 6, 10, 15, 21, 28, 36, 45, 55, 2, 14, 27, 41, 56, 8, 25, 43, 62, 18, 39, 61, 20, 44,
];

const PI: [usize; 24] = [
    10, 7, 11, 17, 18, 3, 5, 16, 8, 21, 24, 4, 15, 23, 19, 13, 12, 2, 20, 14, 22, 9, 6, 1,
];

/// One SHAKE sponge with a fixed rate.
#[derive(Debug, Clone)]
pub struct Shake {
    state: [u64; 25],
    rate: usize,
    position: usize,
    squeezing: bool,
    domain: u8,
}

impl Shake {
    const fn new(rate: usize) -> Self {
        Self::with_domain(rate, 0x1f)
    }

    const fn with_domain(rate: usize, domain: u8) -> Self {
        Self {
            state: [0_u64; 25],
            rate,
            position: 0,
            squeezing: false,
            domain,
        }
    }

    /// Absorbs input bytes.
    #[inline]
    pub fn update(&mut self, mut data: &[u8]) {
        if self.squeezing {
            return;
        }
        while let Some(&byte) = data.first() {
            self.xor_byte(self.position, byte);
            self.position = self.position.saturating_add(1);
            data = data.get(1..).unwrap_or(&[]);
            if self.position == self.rate {
                keccak_f1600(&mut self.state);
                self.position = 0;
            }
        }
    }

    /// Squeezes output bytes.
    #[inline]
    pub fn squeeze(&mut self, output: &mut [u8]) {
        if !self.squeezing {
            self.finalize();
        }
        for slot in output.iter_mut() {
            if self.position == self.rate {
                keccak_f1600(&mut self.state);
                self.position = 0;
            }
            *slot = self.byte(self.position);
            self.position = self.position.saturating_add(1);
        }
    }

    fn finalize(&mut self) {
        self.xor_byte(self.position, self.domain);
        self.xor_byte(self.rate.saturating_sub(1), 0x80);
        keccak_f1600(&mut self.state);
        self.position = 0;
        self.squeezing = true;
    }

    fn xor_byte(&mut self, position: usize, value: u8) {
        let lane = position / 8;
        let shift = (position % 8) * 8;
        if let Some(word) = self.state.get_mut(lane) {
            *word ^= u64::from(value) << shift;
        }
    }

    fn byte(&self, position: usize) -> u8 {
        let lane = position / 8;
        let shift = (position % 8) * 8;
        self.state
            .get(lane)
            .map_or(0, |word| u8::try_from((word >> shift) & 0xff).unwrap_or(0))
    }
}

/// Incremental SHAKE128 hasher/squeezer.
#[derive(Debug, Clone)]
pub struct Shake128 {
    inner: Shake,
}

impl Shake128 {
    /// Creates a new SHAKE128 sponge.
    #[inline]
    #[must_use]
    pub const fn new() -> Self {
        Self {
            inner: Shake::new(168),
        }
    }

    /// Absorbs input bytes.
    #[inline]
    pub fn update(&mut self, data: &[u8]) {
        self.inner.update(data);
    }

    /// Squeezes output bytes.
    #[inline]
    pub fn squeeze(&mut self, output: &mut [u8]) {
        self.inner.squeeze(output);
    }
}

impl Default for Shake128 {
    #[inline]
    fn default() -> Self {
        Self::new()
    }
}

/// Incremental SHAKE256 hasher/squeezer.
#[derive(Debug, Clone)]
pub struct Shake256 {
    inner: Shake,
}

impl Shake256 {
    /// Creates a new SHAKE256 sponge.
    #[inline]
    #[must_use]
    pub const fn new() -> Self {
        Self {
            inner: Shake::new(136),
        }
    }

    /// Absorbs input bytes.
    #[inline]
    pub fn update(&mut self, data: &[u8]) {
        self.inner.update(data);
    }

    /// Squeezes output bytes.
    #[inline]
    pub fn squeeze(&mut self, output: &mut [u8]) {
        self.inner.squeeze(output);
    }
}

impl Default for Shake256 {
    #[inline]
    fn default() -> Self {
        Self::new()
    }
}

/// Incremental cSHAKE128 (NIST SP 800-185).
#[derive(Debug, Clone)]
pub struct CShake128 {
    inner: Shake,
}

impl CShake128 {
    /// Creates a cSHAKE128 sponge with a function name and customization.
    ///
    /// # Errors
    ///
    /// Returns [`crate::error::Error::LimitExceeded`] when either parameter is
    /// longer than 512 bytes.
    #[inline]
    #[must_use = "the result must be handled"]
    pub fn new(function_name: &[u8], customization: &[u8]) -> Result<Self, crate::error::Error> {
        Ok(Self {
            inner: new_cshake(168, function_name, customization)?,
        })
    }

    /// Absorbs input bytes.
    #[inline]
    pub fn update(&mut self, data: &[u8]) {
        self.inner.update(data);
    }

    /// Squeezes output bytes.
    #[inline]
    pub fn squeeze(&mut self, output: &mut [u8]) {
        self.inner.squeeze(output);
    }
}

/// Incremental cSHAKE256 (NIST SP 800-185).
#[derive(Debug, Clone)]
pub struct CShake256 {
    inner: Shake,
}

impl CShake256 {
    /// Creates a cSHAKE256 sponge with a function name and customization.
    ///
    /// # Errors
    ///
    /// Returns [`crate::error::Error::LimitExceeded`] when either parameter is
    /// longer than 512 bytes.
    #[inline]
    #[must_use = "the result must be handled"]
    pub fn new(function_name: &[u8], customization: &[u8]) -> Result<Self, crate::error::Error> {
        Ok(Self {
            inner: new_cshake(136, function_name, customization)?,
        })
    }

    /// Absorbs input bytes.
    #[inline]
    pub fn update(&mut self, data: &[u8]) {
        self.inner.update(data);
    }

    /// Squeezes output bytes.
    #[inline]
    pub fn squeeze(&mut self, output: &mut [u8]) {
        self.inner.squeeze(output);
    }
}

const MAX_CSHAKE_PARAMETER_BYTES: usize = 512;
const MAX_CSHAKE_PREFIX_BYTES: usize = 1_280;

fn new_cshake(
    rate: usize,
    function_name: &[u8],
    customization: &[u8],
) -> Result<Shake, crate::error::Error> {
    if function_name.len() > MAX_CSHAKE_PARAMETER_BYTES
        || customization.len() > MAX_CSHAKE_PARAMETER_BYTES
    {
        return Err(crate::error::Error::LimitExceeded);
    }
    if function_name.is_empty() && customization.is_empty() {
        return Ok(Shake::new(rate));
    }
    let mut prefix = [0_u8; MAX_CSHAKE_PREFIX_BYTES];
    let mut length = 0_usize;
    left_encode(rate, &mut prefix, &mut length)?;
    encode_string(function_name, &mut prefix, &mut length)?;
    encode_string(customization, &mut prefix, &mut length)?;
    while length % rate != 0 {
        *prefix
            .get_mut(length)
            .ok_or(crate::error::Error::LengthOverflow)? = 0;
        length = length.saturating_add(1);
    }
    let mut state = Shake::with_domain(rate, 0x04);
    state.update(prefix.get(..length).ok_or(crate::error::Error::Invariant)?);
    Ok(state)
}

pub(crate) fn left_encode(
    value: usize,
    output: &mut [u8],
    position: &mut usize,
) -> Result<(), crate::error::Error> {
    let bytes = value.to_be_bytes();
    let start = bytes
        .iter()
        .position(|byte| *byte != 0)
        .unwrap_or_else(|| bytes.len().saturating_sub(1));
    let length = bytes.len().saturating_sub(start);
    *output
        .get_mut(*position)
        .ok_or(crate::error::Error::LengthOverflow)? =
        u8::try_from(length).map_err(|_error| crate::error::Error::LengthOverflow)?;
    *position = position.saturating_add(1);
    let target = output
        .get_mut(*position..position.saturating_add(length))
        .ok_or(crate::error::Error::LengthOverflow)?;
    target.copy_from_slice(bytes.get(start..).ok_or(crate::error::Error::Invariant)?);
    *position = position.saturating_add(length);
    Ok(())
}

pub(crate) fn right_encode(
    value: usize,
    output: &mut [u8],
    position: &mut usize,
) -> Result<(), crate::error::Error> {
    let bytes = value.to_be_bytes();
    let start = bytes
        .iter()
        .position(|byte| *byte != 0)
        .unwrap_or_else(|| bytes.len().saturating_sub(1));
    let length = bytes.len().saturating_sub(start);
    let target = output
        .get_mut(*position..position.saturating_add(length))
        .ok_or(crate::error::Error::LengthOverflow)?;
    target.copy_from_slice(bytes.get(start..).ok_or(crate::error::Error::Invariant)?);
    *position = position.saturating_add(length);
    *output
        .get_mut(*position)
        .ok_or(crate::error::Error::LengthOverflow)? =
        u8::try_from(length).map_err(|_error| crate::error::Error::LengthOverflow)?;
    *position = position.saturating_add(1);
    Ok(())
}

pub(crate) fn encode_string(
    value: &[u8],
    output: &mut [u8],
    position: &mut usize,
) -> Result<(), crate::error::Error> {
    left_encode(value.len().saturating_mul(8), output, position)?;
    let target = output
        .get_mut(*position..position.saturating_add(value.len()))
        .ok_or(crate::error::Error::LengthOverflow)?;
    target.copy_from_slice(value);
    *position = position.saturating_add(value.len());
    Ok(())
}

/// One-shot SHA3-224 (FIPS 202).
#[inline]
pub fn sha3_224(data: &[u8], output: &mut [u8]) {
    let mut state = Shake::with_domain(144, 0x06);
    state.update(data);
    state.squeeze(output);
}

/// One-shot SHA3-256 (FIPS 202).
#[inline]
pub fn sha3_256(data: &[u8], output: &mut [u8]) {
    let mut state = Shake::with_domain(136, 0x06);
    state.update(data);
    state.squeeze(output);
}

/// One-shot SHA3-384 (FIPS 202).
#[inline]
pub fn sha3_384(data: &[u8], output: &mut [u8]) {
    let mut state = Shake::with_domain(104, 0x06);
    state.update(data);
    state.squeeze(output);
}

/// One-shot SHA3-512 (FIPS 202).
#[inline]
pub fn sha3_512(data: &[u8], output: &mut [u8]) {
    let mut state = Shake::with_domain(72, 0x06);
    state.update(data);
    state.squeeze(output);
}

/// One-shot SHAKE128.
#[inline]
pub fn shake128(data: &[u8], output: &mut [u8]) {
    let mut state = Shake128::new();
    state.update(data);
    state.squeeze(output);
}

/// One-shot SHAKE256.
#[inline]
pub fn shake256(data: &[u8], output: &mut [u8]) {
    let mut state = Shake256::new();
    state.update(data);
    state.squeeze(output);
}

fn keccak_f1600(state: &mut [u64; 25]) {
    for round in 0..24 {
        // Theta.
        let mut c = [0_u64; 5];
        for x in 0..5 {
            c[x] = state[x] ^ state[x + 5] ^ state[x + 10] ^ state[x + 15] ^ state[x + 20];
        }
        let mut d = [0_u64; 5];
        for x in 0..5 {
            d[x] = c[(x + 4) % 5] ^ c[(x + 1) % 5].rotate_left(1);
        }
        for x in 0..5 {
            for y in 0..5 {
                state[x + 5 * y] ^= d[x];
            }
        }

        // Rho and pi.
        let mut current = state[1];
        for index in 0..24 {
            let target = PI[index];
            let next = state[target];
            state[target] = current.rotate_left(RHO[index]);
            current = next;
        }

        // Chi.
        for y in 0..5 {
            let row = 5_usize * y;
            let mut values = [0_u64; 5];
            if let Some(slice) = state.get(row..row.saturating_add(5)) {
                values.copy_from_slice(slice);
            }
            for x in 0..5 {
                state[row + x] = values[x] ^ ((!values[(x + 1) % 5]) & values[(x + 2) % 5]);
            }
        }

        // Iota.
        state[0] ^= ROUND_CONSTANTS[round];
    }
}

#[cfg(test)]
mod tests {
    #![allow(
        clippy::arithmetic_side_effects,
        clippy::indexing_slicing,
        clippy::std_instead_of_alloc,
        clippy::unwrap_used
    )]

    use super::{Shake128, Shake256, sha3_224, sha3_256, sha3_384, sha3_512, shake128, shake256};
    use core::fmt::Write as _;
    use std::string::String;

    fn hex(bytes: &[u8]) -> String {
        let mut output = String::new();
        for byte in bytes {
            let _ = write!(output, "{byte:02x}");
        }
        output
    }

    #[test]
    fn matches_known_shake_vectors() {
        let mut output = [0_u8; 32];
        shake128(b"", &mut output);
        assert_eq!(
            hex(&output),
            "7f9c2ba4e88f827d616045507605853ed73b8093f6efbc88eb1a6eacfa66ef26"
        );
        let mut output = [0_u8; 64];
        shake256(b"", &mut output);
        assert_eq!(
            hex(&output),
            concat!(
                "46b9dd2b0ba88d13233b3feb743eeb243fcd52ea62b81b82b50c27646ed5762f",
                "d75dc4ddd8c0f200cb05019d67b592f6fc821c49479ab48640292eacb3b7c4be"
            )
        );
    }

    #[test]
    fn matches_known_sha3_vectors() {
        let mut output = [0_u8; 32];
        sha3_256(b"", &mut output);
        assert_eq!(
            hex(&output),
            "a7ffc6f8bf1ed76651c14756a061d662f580ff4de43b49fa82d80a4b80f8434a"
        );
        sha3_256(b"abc", &mut output);
        assert_eq!(
            hex(&output),
            "3a985da74fe225b2045c172d6bd390bd855f086e3e9d525b46bfe24511431532"
        );
        let mut output = [0_u8; 64];
        sha3_512(b"", &mut output);
        assert_eq!(
            hex(&output),
            concat!(
                "a69f73cca23a9ac5c8b567dc185a756e97c982164fe25859e0d1dcc1475c80a6",
                "15b2123af1f5f94c11e3e9402c3ac558f500199d95b6d3e301758586281dcd26"
            )
        );
        sha3_512(b"abc", &mut output);
        assert_eq!(
            hex(&output),
            concat!(
                "b751850b1a57168a5693cd924b6b096e08f621827444f70d884f5d0240d2712e",
                "10e116e9192af3c91a7ec57647e3934057340b4cf408d5a56592f8274eec53f0"
            )
        );
        let mut output = [0_u8; 28];
        sha3_224(b"", &mut output);
        assert_eq!(
            hex(&output),
            "6b4e03423667dbb73b6e15454f0eb1abd4597f9a1b078e3f5b5a6bc7"
        );
        sha3_224(b"abc", &mut output);
        assert_eq!(
            hex(&output),
            "e642824c3f8cf24ad09234ee7d3c766fc9a3a5168d0c94ad73b46fdf"
        );
        let mut output = [0_u8; 48];
        sha3_384(b"", &mut output);
        assert_eq!(
            hex(&output),
            concat!(
                "0c63a75b845e4f7d01107d852e4c2485c51a50aaaa94fc61995e71bbee983a2a",
                "c3713831264adb47fb6bd1e058d5f004"
            )
        );
        sha3_384(b"abc", &mut output);
        assert_eq!(
            hex(&output),
            concat!(
                "ec01498288516fc926459f58e2c6ad8df9b473cb0fc08c2596da7cf0e49be4b2",
                "98d88cea927ac7f539f1edf228376d25"
            )
        );
    }

    #[test]
    fn incremental_matches_one_shot() {
        let input = b"incremental SHAKE input";
        let mut one_shot = [0_u8; 48];
        shake256(input, &mut one_shot);
        let mut state = Shake256::new();
        state.update(&input[..7]);
        state.update(&input[7..]);
        let mut incremental = [0_u8; 48];
        state.squeeze(&mut incremental);
        assert_eq!(one_shot, incremental);
    }

    #[test]
    fn squeeze_is_streaming() {
        let input = b"streaming squeeze";
        let mut one_shot = [0_u8; 64];
        shake128(input, &mut one_shot);
        let mut state = Shake128::new();
        state.update(input);
        let mut streaming = [0_u8; 64];
        for chunk in streaming.chunks_mut(7) {
            state.squeeze(chunk);
        }
        assert_eq!(one_shot, streaming);
    }
}
