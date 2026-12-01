//! Manual timing smoke test for ECDH scalar multiplication.
//!
//! Run with `cargo test --release --test ecdh_timing -- --ignored --nocapture`.
//! This is a coarse internal check, not a formal side-channel proof.

#![allow(
    clippy::arithmetic_side_effects,
    clippy::expect_used,
    clippy::float_arithmetic,
    clippy::panic,
    clippy::unwrap_used
)]

use sk3w3r_core::crypto::ecdsa::{ecdh_public_p256, ecdh_public_p384, ecdh_public_p521};
use std::time::Instant;

fn nanos(start: Instant) -> f64 {
    f64::from(u32::try_from(start.elapsed().as_nanos()).unwrap_or(u32::MAX))
}

#[test]
#[ignore = "manual timing analysis"]
fn ecdh_timing_smoke() {
    let iterations = 200_usize;

    let low256 = [0x01_u8; 32];
    let high256 = [0xfe_u8; 32];
    let mut low_total = 0.0_f64;
    let mut high_total = 0.0_f64;
    for _ in 0..iterations {
        let start = Instant::now();
        let _ = ecdh_public_p256(&low256).expect("low");
        low_total += nanos(start);
        let start = Instant::now();
        let _ = ecdh_public_p256(&high256).expect("high");
        high_total += nanos(start);
    }
    report("P-256", low_total, high_total);

    let low384 = [0x01_u8; 48];
    let high384 = [0xfe_u8; 48];
    let mut low_total = 0.0_f64;
    let mut high_total = 0.0_f64;
    for _ in 0..iterations {
        let start = Instant::now();
        let _ = ecdh_public_p384(&low384).expect("low");
        low_total += nanos(start);
        let start = Instant::now();
        let _ = ecdh_public_p384(&high384).expect("high");
        high_total += nanos(start);
    }
    report("P-384", low_total, high_total);

    let low521 = [0x01_u8; 66];
    let high521 = [0xfe_u8; 66];
    let mut low_total = 0.0_f64;
    let mut high_total = 0.0_f64;
    for _ in 0..iterations {
        let start = Instant::now();
        let _ = ecdh_public_p521(&low521).expect("low");
        low_total += nanos(start);
        let start = Instant::now();
        let _ = ecdh_public_p521(&high521).expect("high");
        high_total += nanos(start);
    }
    report("P-521", low_total, high_total);
}

fn report(curve: &str, low: f64, high: f64) {
    let slower = low.max(high);
    let faster = low.min(high);
    let ratio = if faster > 0.0 { slower / faster } else { 1.0 };
    println!("{curve}: low={low:.0}ns high={high:.0}ns ratio={ratio:.2}");
    assert!(
        ratio < 3.0,
        "{curve} scalar timing varies by more than 3x; investigate"
    );
}
