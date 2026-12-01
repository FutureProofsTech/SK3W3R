//! Long deterministic fuzz gate; run explicitly for release hardening.

mod support;

#[test]
#[ignore = "long parser fuzz gate"]
fn exercises_untrusted_parsers_at_length() {
    support::fuzz::run(2_000_000);
}
