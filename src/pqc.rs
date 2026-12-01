//! TLS 1.3 hybrid and pure ML-KEM key shares.
//!
//! Implements the RFC 10024 hybrid ordering (ML-KEM encapsulation key or
//! ciphertext first, then ECDH) for X25519MLKEM768,
//! `SecP256r1MLKEM768`, and `SecP384r1MLKEM1024`, plus the
//! `draft-ietf-tls-mlkem` pure ML-KEM groups. Every generated key pair is
//! used for exactly one target probe and the decapsulation keys never leave
//! this process.

use std::io;

use sk3w3r_core::crypto::ecdsa::{
    ecdh_public_p256, ecdh_public_p384, ecdh_shared_p256, ecdh_shared_p384,
};
use sk3w3r_core::crypto::ml_kem::{ParameterSet, decaps_internal, keygen_internal};
use sk3w3r_core::crypto::x25519::x25519;

use crate::entropy::Entropy;

/// X25519MLKEM768 TLS group codepoint (RFC 10024).
pub const X25519_MLKEM768_GROUP: u16 = 0x11ec;
/// `SecP256r1MLKEM768` TLS group codepoint.
pub const SECP256R1_MLKEM768_GROUP: u16 = 0x11eb;
/// `SecP384r1MLKEM1024` TLS group codepoint.
pub const SECP384R1_MLKEM1024_GROUP: u16 = 0x11ed;
/// ML-KEM-512 TLS group codepoint.
pub const MLKEM512_GROUP: u16 = 0x0200;
/// ML-KEM-768 TLS group codepoint.
pub const MLKEM768_GROUP: u16 = 0x0201;
/// ML-KEM-1024 TLS group codepoint.
pub const MLKEM1024_GROUP: u16 = 0x0202;

/// ML-KEM-512 encapsulation-key bytes.
pub const MLKEM512_EK_BYTES: usize = 800;
/// ML-KEM-512 decapsulation-key bytes.
pub const MLKEM512_DK_BYTES: usize = 1_632;
/// ML-KEM-512 ciphertext bytes.
pub const MLKEM512_CT_BYTES: usize = 768;

/// ML-KEM-768 encapsulation-key bytes.
pub const MLKEM768_EK_BYTES: usize = 1_184;
/// ML-KEM-768 decapsulation-key bytes.
pub const MLKEM768_DK_BYTES: usize = 2_400;
/// ML-KEM-768 ciphertext bytes.
pub const MLKEM768_CT_BYTES: usize = 1_088;

/// ML-KEM-1024 encapsulation-key bytes.
pub const MLKEM1024_EK_BYTES: usize = 1_568;
/// ML-KEM-1024 decapsulation-key bytes.
pub const MLKEM1024_DK_BYTES: usize = 3_168;
/// ML-KEM-1024 ciphertext bytes.
pub const MLKEM1024_CT_BYTES: usize = 1_568;

/// X25519 public-share bytes.
pub const X25519_SHARE_BYTES: usize = 32;

/// Complete X25519MLKEM768 client key-share bytes.
pub const X25519_MLKEM768_SHARE_BYTES: usize = MLKEM768_EK_BYTES + X25519_SHARE_BYTES;
/// Uncompressed P-256 point bytes.
pub const P256_SHARE_BYTES: usize = 65;
/// Uncompressed P-384 point bytes.
pub const P384_SHARE_BYTES: usize = 97;
/// Complete `SecP256r1MLKEM768` client key-share bytes.
pub const SECP256R1_MLKEM768_SHARE_BYTES: usize = MLKEM768_EK_BYTES + P256_SHARE_BYTES;
/// Complete `SecP384r1MLKEM1024` client key-share bytes.
pub const SECP384R1_MLKEM1024_SHARE_BYTES: usize = MLKEM1024_EK_BYTES + P384_SHARE_BYTES;

/// One ML-KEM-512 key pair.
#[derive(Debug, Clone, PartialEq, Eq)]
struct MlKem512KeyPair {
    /// Encapsulation key.
    pub encapsulation_key: [u8; MLKEM512_EK_BYTES],
    /// Decapsulation key.
    pub decapsulation_key: [u8; MLKEM512_DK_BYTES],
}

/// One ML-KEM-768 key pair.
#[derive(Debug, Clone, PartialEq, Eq)]
struct MlKem768KeyPair {
    /// Encapsulation key.
    pub encapsulation_key: [u8; MLKEM768_EK_BYTES],
    /// Decapsulation key.
    pub decapsulation_key: [u8; MLKEM768_DK_BYTES],
}

/// One ML-KEM-1024 key pair.
#[derive(Debug, Clone, PartialEq, Eq)]
struct MlKem1024KeyPair {
    /// Encapsulation key.
    pub encapsulation_key: [u8; MLKEM1024_EK_BYTES],
    /// Decapsulation key.
    pub decapsulation_key: [u8; MLKEM1024_DK_BYTES],
}

/// Per-probe PQC key material for the advertised TLS groups.
#[derive(Clone, PartialEq, Eq)]
#[non_exhaustive]
pub struct PqcKeys {
    mlkem512: MlKem512KeyPair,
    mlkem768: MlKem768KeyPair,
    mlkem1024: MlKem1024KeyPair,
    x25519_secret: [u8; 32],
    p256_secret: [u8; 32],
    p384_secret: [u8; 48],
}

impl std::fmt::Debug for PqcKeys {
    #[inline]
    fn fmt(&self, formatter: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        formatter
            .debug_struct("PqcKeys")
            .field("mlkem512", &"<redacted>")
            .field("mlkem768", &"<redacted>")
            .field("mlkem1024", &"<redacted>")
            .field("x25519_secret", &"<redacted>")
            .finish()
    }
}

impl PqcKeys {
    /// Generates fresh ML-KEM-512/768/1024 and X25519 keys.
    ///
    /// # Errors
    ///
    /// Returns an I/O error when the entropy source fails.
    #[inline]
    pub fn generate(entropy: &mut Entropy) -> io::Result<Self> {
        let (encapsulation_key, decapsulation_key) = generate_key_pair::<
            MLKEM512_EK_BYTES,
            MLKEM512_DK_BYTES,
        >(entropy, ParameterSet::MlKem512)?;
        let mlkem512 = MlKem512KeyPair {
            encapsulation_key,
            decapsulation_key,
        };
        let (encapsulation_key, decapsulation_key) = generate_key_pair::<
            MLKEM768_EK_BYTES,
            MLKEM768_DK_BYTES,
        >(entropy, ParameterSet::MlKem768)?;
        let mlkem768 = MlKem768KeyPair {
            encapsulation_key,
            decapsulation_key,
        };
        let (encapsulation_key, decapsulation_key) = generate_key_pair::<
            MLKEM1024_EK_BYTES,
            MLKEM1024_DK_BYTES,
        >(entropy, ParameterSet::MlKem1024)?;
        let mlkem1024 = MlKem1024KeyPair {
            encapsulation_key,
            decapsulation_key,
        };
        let x25519_secret = entropy.random_array()?;
        let p256_secret = entropy.random_array()?;
        let p384_secret = entropy.random_array()?;
        Ok(Self {
            mlkem512,
            mlkem768,
            mlkem1024,
            x25519_secret,
            p256_secret,
            p384_secret,
        })
    }

    /// Writes the client key share for a PQC group.
    ///
    /// Returns `None` for an unsupported group or a buffer that is too small.
    /// The returned slice borrows from `output`.
    #[inline]
    pub fn key_share<'a>(&self, group: u16, output: &'a mut [u8]) -> Option<&'a [u8]> {
        match group {
            X25519_MLKEM768_GROUP => {
                let x25519_public = x25519(&self.x25519_secret, &X25519_BASE_POINT);
                let target = output.get_mut(..X25519_MLKEM768_SHARE_BYTES)?;
                let (mlkem, x25519_slot) = target.split_at_mut(MLKEM768_EK_BYTES);
                mlkem.copy_from_slice(&self.mlkem768.encapsulation_key);
                x25519_slot.copy_from_slice(&x25519_public);
                Some(target)
            }
            SECP256R1_MLKEM768_GROUP => {
                let p256_public = ecdh_public_p256(&self.p256_secret).ok()?;
                let target = output.get_mut(..SECP256R1_MLKEM768_SHARE_BYTES)?;
                let (mlkem, ecdh_slot) = target.split_at_mut(MLKEM768_EK_BYTES);
                mlkem.copy_from_slice(&self.mlkem768.encapsulation_key);
                ecdh_slot.copy_from_slice(&p256_public);
                Some(target)
            }
            SECP384R1_MLKEM1024_GROUP => {
                let p384_public = ecdh_public_p384(&self.p384_secret).ok()?;
                let target = output.get_mut(..SECP384R1_MLKEM1024_SHARE_BYTES)?;
                let (mlkem, ecdh_slot) = target.split_at_mut(MLKEM1024_EK_BYTES);
                mlkem.copy_from_slice(&self.mlkem1024.encapsulation_key);
                ecdh_slot.copy_from_slice(&p384_public);
                Some(target)
            }
            MLKEM512_GROUP => {
                let target = output.get_mut(..MLKEM512_EK_BYTES)?;
                target.copy_from_slice(&self.mlkem512.encapsulation_key);
                Some(target)
            }
            MLKEM768_GROUP => {
                let target = output.get_mut(..MLKEM768_EK_BYTES)?;
                target.copy_from_slice(&self.mlkem768.encapsulation_key);
                Some(target)
            }
            MLKEM1024_GROUP => {
                let target = output.get_mut(..MLKEM1024_EK_BYTES)?;
                target.copy_from_slice(&self.mlkem1024.encapsulation_key);
                Some(target)
            }
            _ => None,
        }
    }

    /// Computes the TLS 1.3 shared secret for a PQC group.
    ///
    /// Writes between 32 and 64 bytes to `output` and returns the length. The
    /// hybrid group returns `ML-KEM secret || X25519 secret` as required by
    /// RFC 10024.
    #[inline]
    pub fn shared_secret(&self, group: u16, peer: &[u8], output: &mut [u8; 96]) -> Option<usize> {
        match group {
            X25519_MLKEM768_GROUP => {
                if peer.len() != MLKEM768_CT_BYTES + X25519_SHARE_BYTES {
                    return None;
                }
                let (ciphertext, peer_x25519) = peer.split_at(MLKEM768_CT_BYTES);
                let peer_x25519: [u8; 32] = peer_x25519.try_into().ok()?;
                let mlkem = decapsulate(
                    ParameterSet::MlKem768,
                    &self.mlkem768.decapsulation_key,
                    ciphertext,
                )?;
                let hybrid = x25519(&self.x25519_secret, &peer_x25519);
                output.get_mut(..32)?.copy_from_slice(&mlkem);
                output.get_mut(32..64)?.copy_from_slice(&hybrid);
                Some(64)
            }
            SECP256R1_MLKEM768_GROUP => {
                if peer.len() != MLKEM768_CT_BYTES + P256_SHARE_BYTES {
                    return None;
                }
                let (ciphertext, peer_p256) = peer.split_at(MLKEM768_CT_BYTES);
                let mlkem = decapsulate(
                    ParameterSet::MlKem768,
                    &self.mlkem768.decapsulation_key,
                    ciphertext,
                )?;
                let hybrid = ecdh_shared_p256(&self.p256_secret, peer_p256).ok()?;
                output.get_mut(..32)?.copy_from_slice(&mlkem);
                output.get_mut(32..64)?.copy_from_slice(&hybrid);
                Some(64)
            }
            SECP384R1_MLKEM1024_GROUP => {
                if peer.len() != MLKEM1024_CT_BYTES + P384_SHARE_BYTES {
                    return None;
                }
                let (ciphertext, peer_p384) = peer.split_at(MLKEM1024_CT_BYTES);
                let mlkem = decapsulate(
                    ParameterSet::MlKem1024,
                    &self.mlkem1024.decapsulation_key,
                    ciphertext,
                )?;
                let hybrid = ecdh_shared_p384(&self.p384_secret, peer_p384).ok()?;
                output.get_mut(..32)?.copy_from_slice(&mlkem);
                output.get_mut(32..80)?.copy_from_slice(&hybrid);
                Some(80)
            }
            MLKEM512_GROUP => {
                if peer.len() != MLKEM512_CT_BYTES {
                    return None;
                }
                let mlkem = decapsulate(
                    ParameterSet::MlKem512,
                    &self.mlkem512.decapsulation_key,
                    peer,
                )?;
                output.get_mut(..32)?.copy_from_slice(&mlkem);
                Some(32)
            }
            MLKEM768_GROUP => {
                if peer.len() != MLKEM768_CT_BYTES {
                    return None;
                }
                let mlkem = decapsulate(
                    ParameterSet::MlKem768,
                    &self.mlkem768.decapsulation_key,
                    peer,
                )?;
                output.get_mut(..32)?.copy_from_slice(&mlkem);
                Some(32)
            }
            MLKEM1024_GROUP => {
                if peer.len() != MLKEM1024_CT_BYTES {
                    return None;
                }
                let mlkem = decapsulate(
                    ParameterSet::MlKem1024,
                    &self.mlkem1024.decapsulation_key,
                    peer,
                )?;
                output.get_mut(..32)?.copy_from_slice(&mlkem);
                Some(32)
            }
            _ => None,
        }
    }
}

/// X25519 base point.
const X25519_BASE_POINT: [u8; 32] = [
    9, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0,
];

fn generate_key_pair<const EK: usize, const DK: usize>(
    entropy: &mut Entropy,
    parameter_set: ParameterSet,
) -> io::Result<([u8; EK], [u8; DK])> {
    let d: [u8; 32] = entropy.random_array()?;
    let z: [u8; 32] = entropy.random_array()?;
    let mut encapsulation_key = [0_u8; EK];
    let mut decapsulation_key = [0_u8; DK];
    keygen_internal(
        parameter_set,
        &d,
        &z,
        &mut encapsulation_key,
        &mut decapsulation_key,
    )
    .map_err(|error| io::Error::other(format!("{parameter_set:?} key generation: {error}")))?;
    Ok((encapsulation_key, decapsulation_key))
}

fn decapsulate(
    parameter_set: ParameterSet,
    decapsulation_key: &[u8],
    ciphertext: &[u8],
) -> Option<[u8; 32]> {
    let mut shared_secret = [0_u8; 32];
    decaps_internal(
        parameter_set,
        decapsulation_key,
        ciphertext,
        &mut shared_secret,
    )
    .ok()?;
    Some(shared_secret)
}

#[cfg(test)]
mod tests {
    #![allow(
        clippy::arithmetic_side_effects,
        clippy::expect_used,
        clippy::indexing_slicing,
        clippy::panic,
        clippy::unwrap_used
    )]

    use super::{
        MLKEM512_GROUP, MLKEM768_GROUP, MLKEM1024_GROUP, PqcKeys, X25519_MLKEM768_GROUP,
        X25519_MLKEM768_SHARE_BYTES,
    };
    use crate::entropy::Entropy;
    use sk3w3r_core::crypto::ml_kem::{ParameterSet, encaps_internal};
    use sk3w3r_core::crypto::x25519::x25519;
    use std::vec::Vec;

    fn base_point() -> [u8; 32] {
        let mut base = [0_u8; 32];
        base[0] = 9;
        base
    }

    #[test]
    fn hybrid_share_and_secret_match_wire_order() {
        let mut entropy = Entropy::open().expect("entropy");
        let keys = PqcKeys::generate(&mut entropy).expect("keys");
        let mut share_buffer = [0_u8; X25519_MLKEM768_SHARE_BYTES];
        let share = keys
            .key_share(X25519_MLKEM768_GROUP, &mut share_buffer)
            .expect("share");
        assert_eq!(share.len(), 1_216);
        let (encapsulation_key, client_x25519) = share.split_at(1_184);
        let client_x25519: [u8; 32] = client_x25519.try_into().expect("x25519 share");

        let mut ciphertext = [0_u8; 1_088];
        let mut mlkem_secret = [0_u8; 32];
        encaps_internal(
            ParameterSet::MlKem768,
            encapsulation_key,
            &[0x42; 32],
            &mut mlkem_secret,
            &mut ciphertext,
        )
        .expect("encapsulate");

        let server_secret = [0x24_u8; 32];
        let server_public = x25519(&server_secret, &base_point());
        let mut peer = Vec::with_capacity(1_120);
        peer.extend_from_slice(&ciphertext);
        peer.extend_from_slice(&server_public);

        let mut shared = [0_u8; 96];
        let length = keys
            .shared_secret(X25519_MLKEM768_GROUP, &peer, &mut shared)
            .expect("shared");
        assert_eq!(length, 64);
        assert_eq!(shared[..32], mlkem_secret);
        assert_eq!(shared[32..64], x25519(&server_secret, &client_x25519));
    }

    #[test]
    fn additional_hybrid_groups_share_and_decapsulate() {
        let mut entropy = Entropy::open().expect("entropy");
        let keys = PqcKeys::generate(&mut entropy).expect("keys");

        let mut share_buffer = [0_u8; 2_048];
        let share = keys
            .key_share(super::SECP256R1_MLKEM768_GROUP, &mut share_buffer)
            .expect("p256 share");
        assert_eq!(share.len(), super::SECP256R1_MLKEM768_SHARE_BYTES);
        let (mlkem_share, _) = share.split_at(super::MLKEM768_EK_BYTES);
        let mut mlkem_secret = [0_u8; 32];
        let mut ciphertext = [0_u8; super::MLKEM768_CT_BYTES];
        encaps_internal(
            ParameterSet::MlKem768,
            mlkem_share,
            &[0x31; 32],
            &mut mlkem_secret,
            &mut ciphertext,
        )
        .expect("encapsulate");
        let server_secret = [0x44_u8; 32];
        let server_public =
            sk3w3r_core::crypto::ecdsa::ecdh_public_p256(&server_secret).expect("server p256");
        let mut peer = Vec::new();
        peer.extend_from_slice(&ciphertext);
        peer.extend_from_slice(&server_public);
        let mut shared = [0_u8; 96];
        let length = keys
            .shared_secret(super::SECP256R1_MLKEM768_GROUP, &peer, &mut shared)
            .expect("shared");
        assert_eq!(length, 64);
        assert_eq!(shared[..32], mlkem_secret);
        let client_public = share.get(super::MLKEM768_EK_BYTES..).expect("client p256");
        let expected = sk3w3r_core::crypto::ecdsa::ecdh_shared_p256(&server_secret, client_public)
            .expect("ecdh");
        assert_eq!(shared[32..64], expected);

        let mut share_buffer = [0_u8; 2_048];
        let share = keys
            .key_share(super::SECP384R1_MLKEM1024_GROUP, &mut share_buffer)
            .expect("p384 share");
        assert_eq!(share.len(), super::SECP384R1_MLKEM1024_SHARE_BYTES);
        let (mlkem_share, _) = share.split_at(super::MLKEM1024_EK_BYTES);
        let mut mlkem_secret = [0_u8; 32];
        let mut ciphertext = [0_u8; super::MLKEM1024_CT_BYTES];
        encaps_internal(
            ParameterSet::MlKem1024,
            mlkem_share,
            &[0x55; 32],
            &mut mlkem_secret,
            &mut ciphertext,
        )
        .expect("encapsulate");
        let server_secret = [0x66_u8; 48];
        let server_public =
            sk3w3r_core::crypto::ecdsa::ecdh_public_p384(&server_secret).expect("server p384");
        let mut peer = Vec::new();
        peer.extend_from_slice(&ciphertext);
        peer.extend_from_slice(&server_public);
        let mut shared = [0_u8; 96];
        let length = keys
            .shared_secret(super::SECP384R1_MLKEM1024_GROUP, &peer, &mut shared)
            .expect("shared");
        assert_eq!(length, 80);
        assert_eq!(shared[..32], mlkem_secret);
        let client_public = share.get(super::MLKEM1024_EK_BYTES..).expect("client p384");
        let expected = sk3w3r_core::crypto::ecdsa::ecdh_shared_p384(&server_secret, client_public)
            .expect("ecdh");
        assert_eq!(shared[32..80], expected);
    }

    #[test]
    fn pure_mlkem_groups_share_and_decapsulate() {
        let mut entropy = Entropy::open().expect("entropy");
        let keys = PqcKeys::generate(&mut entropy).expect("keys");
        let cases = [
            (MLKEM512_GROUP, ParameterSet::MlKem512, 800, 768),
            (MLKEM768_GROUP, ParameterSet::MlKem768, 1_184, 1_088),
            (MLKEM1024_GROUP, ParameterSet::MlKem1024, 1_568, 1_568),
        ];
        for (group, set, share_len, ciphertext_len) in cases {
            let mut share_buffer = [0_u8; 1_568];
            let share = keys.key_share(group, &mut share_buffer).expect("share");
            assert_eq!(share.len(), share_len);
            let mut ciphertext = vec![0_u8; ciphertext_len];
            let mut expected = [0_u8; 32];
            encaps_internal(set, share, &[0x55; 32], &mut expected, &mut ciphertext)
                .expect("encapsulate");
            let mut shared = [0_u8; 96];
            let length = keys
                .shared_secret(group, &ciphertext, &mut shared)
                .expect("shared");
            assert_eq!(length, 32);
            assert_eq!(shared[..32], expected);
        }
    }

    #[test]
    fn rejects_unknown_groups_and_malformed_peers() {
        let mut entropy = Entropy::open().expect("entropy");
        let keys = PqcKeys::generate(&mut entropy).expect("keys");
        let mut buffer = [0_u8; 1_568];
        assert!(keys.key_share(0x1234, &mut buffer).is_none());
        let mut shared = [0_u8; 96];
        assert!(
            keys.shared_secret(X25519_MLKEM768_GROUP, &[0; 100], &mut shared)
                .is_none()
        );
        assert!(keys.shared_secret(0x1234, &[], &mut shared).is_none());
    }
}
