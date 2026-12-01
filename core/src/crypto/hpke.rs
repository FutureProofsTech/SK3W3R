//! HPKE base-mode sender for `DHKEM(X25519, HKDF-SHA256)`,
//! `HKDF-SHA256`, and `AES-128-GCM` as specified by RFC 9180.
//!
//! Only the sender role and the mandatory ECH cipher suite are provided.
//! Label and suite identifiers are bounded and every length is checked.

use crate::crypto::gcm;
use crate::crypto::hkdf::{hkdf_expand, hkdf_extract};
use crate::crypto::x25519::x25519;
use crate::error::Error;
use crate::wire::writer::Writer;

/// `DHKEM(X25519, HKDF-SHA256)`.
pub const KEM_X25519_HKDF_SHA256: u16 = 0x0020;
/// `HKDF-SHA256`.
pub const KDF_HKDF_SHA256: u16 = 0x0001;
/// `AES-128-GCM`.
pub const AEAD_AES_128_GCM: u16 = 0x0001;
/// X25519 public key length.
pub const X25519_PUBLIC_KEY_BYTES: usize = 32;
/// AES-128-GCM key length.
pub const AES_128_KEY_BYTES: usize = 16;
/// AES-128-GCM nonce length.
pub const AES_128_NONCE_BYTES: usize = 12;
/// AES-128-GCM tag length.
pub const AES_128_TAG_BYTES: usize = 16;

const X25519_BASE_POINT: [u8; 32] = [
    9, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0,
];
const KEM_SUITE: [u8; 5] = [b'K', b'E', b'M', 0x00, 0x20];
const HPKE_SUITE: [u8; 10] = [b'H', b'P', b'K', b'E', 0x00, 0x20, 0x00, 0x01, 0x00, 0x01];
const LABEL_BUFFER: usize = 256;
const MODE_BASE: u8 = 0;

/// One HPKE sender context.
#[derive(Debug)]
pub struct SenderContext {
    key: [u8; AES_128_KEY_BYTES],
    base_nonce: [u8; AES_128_NONCE_BYTES],
    sequence: u64,
}

impl SenderContext {
    /// Encrypts one message and returns the authentication tag.
    ///
    /// # Errors
    ///
    /// Returns [`Error::OutputTooSmall`] when `ciphertext` is not exactly the
    /// plaintext length, or an AES-GCM error for invalid input.
    #[inline]
    #[must_use = "the result must be handled"]
    pub fn seal(
        &mut self,
        associated_data: &[u8],
        plaintext: &[u8],
        ciphertext: &mut [u8],
    ) -> Result<[u8; AES_128_TAG_BYTES], Error> {
        let nonce = self.nonce();
        let tag = gcm::seal(&self.key, &nonce, associated_data, plaintext, ciphertext)?;
        self.sequence = self.sequence.checked_add(1).ok_or(Error::LengthOverflow)?;
        Ok(tag)
    }

    fn nonce(&self) -> [u8; AES_128_NONCE_BYTES] {
        let mut nonce = self.base_nonce;
        let sequence = self.sequence.to_be_bytes();
        for (slot, byte) in nonce.iter_mut().skip(4).zip(sequence.iter()) {
            *slot ^= *byte;
        }
        nonce
    }
}

/// Runs HPKE `SetupBaseS` and returns the sender context and encapsulated key.
///
/// # Errors
///
/// Returns an error for a low-order recipient public key, an oversized label,
/// or an HKDF/AEAD failure.
#[inline]
#[must_use = "the result must be handled"]
pub fn setup_base_s(
    recipient_public_key: &[u8; X25519_PUBLIC_KEY_BYTES],
    info: &[u8],
    ephemeral_secret: &[u8; 32],
) -> Result<(SenderContext, [u8; X25519_PUBLIC_KEY_BYTES]), Error> {
    let enc = x25519(ephemeral_secret, &X25519_BASE_POINT);
    let dh = x25519(ephemeral_secret, recipient_public_key);
    if dh.iter().all(|byte| *byte == 0) {
        return Err(Error::UnsupportedKey);
    }
    let mut kem_context = [0_u8; 64];
    kem_context
        .get_mut(..X25519_PUBLIC_KEY_BYTES)
        .ok_or(Error::Invariant)?
        .copy_from_slice(&enc);
    kem_context
        .get_mut(X25519_PUBLIC_KEY_BYTES..)
        .ok_or(Error::Invariant)?
        .copy_from_slice(recipient_public_key);
    let shared_secret = extract_and_expand(&dh, &kem_context)?;
    Ok((key_schedule(&shared_secret, info)?, enc))
}

fn extract_and_expand(dh: &[u8; 32], kem_context: &[u8]) -> Result<[u8; 32], Error> {
    let eae_prk = labeled_extract(&[], b"eae_prk", dh, &KEM_SUITE)?;
    let mut shared_secret = [0_u8; 32];
    labeled_expand(
        &eae_prk,
        b"shared_secret",
        kem_context,
        &mut shared_secret,
        &KEM_SUITE,
    )?;
    Ok(shared_secret)
}

fn key_schedule(shared_secret: &[u8], info: &[u8]) -> Result<SenderContext, Error> {
    let psk_id_hash = labeled_extract(&[], b"psk_id_hash", &[], &HPKE_SUITE)?;
    let info_hash = labeled_extract(&[], b"info_hash", info, &HPKE_SUITE)?;
    let mut context = [0_u8; 65];
    if let Some(slot) = context.first_mut() {
        *slot = MODE_BASE;
    }
    context
        .get_mut(1..33)
        .ok_or(Error::Invariant)?
        .copy_from_slice(&psk_id_hash);
    context
        .get_mut(33..)
        .ok_or(Error::Invariant)?
        .copy_from_slice(&info_hash);
    let secret = labeled_extract(shared_secret, b"secret", &[], &HPKE_SUITE)?;
    let mut key = [0_u8; AES_128_KEY_BYTES];
    labeled_expand(&secret, b"key", &context, &mut key, &HPKE_SUITE)?;
    let mut base_nonce = [0_u8; AES_128_NONCE_BYTES];
    labeled_expand(
        &secret,
        b"base_nonce",
        &context,
        &mut base_nonce,
        &HPKE_SUITE,
    )?;
    Ok(SenderContext {
        key,
        base_nonce,
        sequence: 0,
    })
}

fn labeled_extract(
    salt: &[u8],
    label: &[u8],
    input_key_material: &[u8],
    suite_id: &[u8],
) -> Result<[u8; 32], Error> {
    let mut storage = [0_u8; LABEL_BUFFER];
    let mut writer = Writer::new(&mut storage);
    writer.write_bytes(b"HPKE-v1")?;
    writer.write_bytes(suite_id)?;
    writer.write_bytes(label)?;
    writer.write_bytes(input_key_material)?;
    let position = writer.position();
    let labeled_ikm = storage.get(..position).ok_or(Error::Invariant)?;
    Ok(hkdf_extract(salt, labeled_ikm))
}

fn labeled_expand(
    pseudo_random_key: &[u8],
    label: &[u8],
    context: &[u8],
    output: &mut [u8],
    suite_id: &[u8],
) -> Result<(), Error> {
    let mut storage = [0_u8; LABEL_BUFFER];
    let mut writer = Writer::new(&mut storage);
    writer.write_u16(u16::try_from(output.len()).map_err(|_error| Error::LengthOverflow)?)?;
    writer.write_bytes(b"HPKE-v1")?;
    writer.write_bytes(suite_id)?;
    writer.write_bytes(label)?;
    writer.write_bytes(context)?;
    let position = writer.position();
    let labeled_info = storage.get(..position).ok_or(Error::Invariant)?;
    hkdf_expand(pseudo_random_key, labeled_info, output)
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

    use super::{extract_and_expand, setup_base_s};
    use crate::crypto::x25519::x25519;
    use crate::encoding::decode_hex_into;
    use std::vec;
    use std::vec::Vec;

    fn hex(input: &str) -> Vec<u8> {
        let mut output = vec![0_u8; input.len() / 2];
        let written = decode_hex_into(input.as_bytes(), &mut output).expect("hex");
        output.truncate(written);
        output
    }

    fn array32(input: &str) -> [u8; 32] {
        let bytes = hex(input);
        bytes.as_slice().try_into().expect("32 bytes")
    }

    #[test]
    fn matches_rfc9180_a1_base_vector() {
        let ephemeral_secret =
            array32("52c4a758a802cd8b936eceea314432798d5baf2d7e9235dc084ab1b9cfa2f736");
        let recipient_public =
            array32("3948cfe0ad1ddb695d780e59077195da6c56506b027329794ab02bca80815c4d");
        let info = hex("4f6465206f6e2061204772656369616e2055726e");
        let (mut context, enc) =
            setup_base_s(&recipient_public, &info, &ephemeral_secret).expect("setup");
        assert_eq!(
            enc.as_slice(),
            hex("37fda3567bdbd628e88668c3c8d7e97d1d1253b6d4ea6d44c150f741f1bf4431")
        );

        let dh = x25519(&ephemeral_secret, &recipient_public);
        let mut kem_context = Vec::new();
        kem_context.extend_from_slice(&enc);
        kem_context.extend_from_slice(&recipient_public);
        assert_eq!(
            extract_and_expand(&dh, &kem_context)
                .expect("shared")
                .as_slice(),
            hex("fe0e18c9f024ce43799ae393c7e8fe8fce9d218875e8227b0187c04e7d2ea1fc")
        );
        assert_eq!(
            context.key.as_slice(),
            hex("4531685d41d65f03dc48f6b8302c05b0")
        );
        assert_eq!(
            context.base_nonce.as_slice(),
            hex("56d890e5accaaf011cff4b7d")
        );

        let plaintext = hex("4265617574792069732074727574682c20747275746820626561757479");
        let aad = hex("436f756e742d30");
        let mut ciphertext = vec![0_u8; plaintext.len()];
        let tag = context
            .seal(&aad, &plaintext, &mut ciphertext)
            .expect("seal");
        let mut sealed = ciphertext;
        sealed.extend_from_slice(&tag);
        assert_eq!(
            sealed.as_slice(),
            hex(
                "f938558b5d72f1a23810b4be2ab4f84331acc02fc97babc53a52ae8218a355a9\
                 6d8770ac83d07bea87e13c512a"
            )
        );
    }
}
