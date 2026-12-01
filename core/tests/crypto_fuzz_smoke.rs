//! Deterministic in-tree fuzz smoke tests for crypto primitives.

#![allow(clippy::indexing_slicing, clippy::missing_const_for_fn)]

use sk3w3r_core::crypto::aes::{Aes128, Aes192, Aes256};
use sk3w3r_core::crypto::aes_ccm::AesCcm;
use sk3w3r_core::crypto::aes_ctr::AesCtr;
use sk3w3r_core::crypto::aria::Aria;
use sk3w3r_core::crypto::blake2::{blake2b512, blake2s256};
use sk3w3r_core::crypto::camellia::Camellia;
use sk3w3r_core::crypto::des::{Des, TripleDes};
use sk3w3r_core::crypto::kmac::{kmac128, kmac256};
use sk3w3r_core::crypto::md5::md5;
use sk3w3r_core::crypto::rc4::Rc4;
use sk3w3r_core::crypto::sha256::{sha224, sha256};
use sk3w3r_core::crypto::shake::{sha3_224, sha3_256, sha3_384, sha3_512};
use sk3w3r_core::crypto::sm4::Sm4;
use sk3w3r_core::crypto::x448::{base_point, x448};

struct Rng(u64);

impl Rng {
    fn next(&mut self) -> u64 {
        self.0 ^= self.0 << 13;
        self.0 ^= self.0 >> 7;
        self.0 ^= self.0 << 17;
        self.0
    }

    fn bytes(&mut self, output: &mut [u8]) {
        for byte in output {
            *byte = u8::try_from(self.next() & 0xff).unwrap_or(0);
        }
    }
}

#[test]
fn primitives_survive_deterministic_hostile_inputs() {
    let mut rng = Rng(0x9e37_79b9_7f4a_7c15);
    let mut data = [0_u8; 257];
    for iteration in 0..256 {
        let length = usize::try_from(rng.next() % 257).unwrap_or(0);
        rng.bytes(&mut data[..length]);
        let _ = sha224(&data[..length]);
        let _ = sha256(&data[..length]);
        let _ = blake2b512(&data[..length]);
        let _ = blake2s256(&data[..length]);
        let _ = md5(&data[..length]);
        let mut output = [0_u8; 32];
        sha3_256(&data[..length], &mut output);
        let mut output = [0_u8; 28];
        sha3_224(&data[..length], &mut output);
        let mut output = [0_u8; 48];
        sha3_384(&data[..length], &mut output);
        let mut output = [0_u8; 64];
        sha3_512(&data[..length], &mut output);
        let key = [u8::try_from(iteration & 0xff).unwrap_or(0); 16];
        let mut block = [0_u8; 16];
        rng.bytes(&mut block);
        let _ = Aes128::new(&key).encrypt_block(&block);
        let key192 = [u8::try_from(iteration & 0xff).unwrap_or(0); 24];
        let _ = Aes192::new(&key192).decrypt_block(&block);
        let key256 = [u8::try_from(iteration & 0xff).unwrap_or(0); 32];
        let _ = Aes256::new(&key256).encrypt_block(&block);
        AesCtr::new(Aes128::new(&key), block).apply_keystream(&mut data[..length]);
        let ccm = AesCcm::new(Aes128::new(&key));
        let mut ciphertext = [0_u8; 257];
        let mut tag = [0_u8; 16];
        let _ = ccm.seal(
            &block[..12],
            &data[..length.min(16)],
            &data[..length],
            &mut ciphertext,
            &mut tag,
        );
        let des_key: [u8; 8] = key[..8].try_into().unwrap_or([0; 8]);
        let des_block: [u8; 8] = block[..8].try_into().unwrap_or([0; 8]);
        let _ = Des::new(&des_key).encrypt_block(&des_block);
        let _ = TripleDes::new_ede3(&[7_u8; 24]).encrypt_block(&des_block);
        let _ = Rc4::new(&key).map(|mut rc4| rc4.apply_keystream(&mut data[..length]));
        let _ = Sm4::new(&key).encrypt_block(&block);
        let _ = Camellia::new(&key).map(|camellia| camellia.encrypt_block(&block));
        let _ = Aria::new(&key).map(|aria| aria.encrypt_block(&block));
        let mut kmac_out = [0_u8; 32];
        let _ = kmac128(&key, &data[..length], b"", &mut kmac_out);
        let _ = kmac256(&key, &data[..length], b"", &mut kmac_out);
        let scalar = [u8::try_from(iteration & 0xff).unwrap_or(0); 56];
        let _ = x448(&scalar, &base_point());
    }
}
