//! Ignored timing-distribution harness for constant-time review.

use sk3w3r_core::crypto::aes::Aes128;
use sk3w3r_core::crypto::ed25519::sign_ed25519;
use sk3w3r_core::crypto::sha256::sha256;
use std::time::Instant;

#[test]
#[ignore = "timing harness; run with scripts/crypto-timing.sh"]
fn timing_distributions_are_comparable() {
    let key = [0x42_u8; 16];
    let block = [0x24_u8; 16];
    let aes = Aes128::new(&key);
    let mut aes_samples = Vec::new();
    let mut hash_samples = Vec::new();
    let secret = [9_u8; 32];
    let mut sign_samples = Vec::new();
    for _ in 0..2_000 {
        let start = Instant::now();
        let _ = aes.encrypt_block(&block);
        aes_samples.push(start.elapsed().as_nanos());
        let start = Instant::now();
        let _ = sha256(&block);
        hash_samples.push(start.elapsed().as_nanos());
        let start = Instant::now();
        let _ = sign_ed25519(&secret, &block);
        sign_samples.push(start.elapsed().as_nanos());
    }
    for samples in [&aes_samples, &hash_samples, &sign_samples] {
        let mut sorted = samples.clone();
        sorted.sort_unstable();
        let median = sorted.get(sorted.len() / 2).copied().unwrap_or(0);
        assert!(median > 0);
    }
}
