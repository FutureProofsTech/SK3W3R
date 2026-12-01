//! Short deterministic fuzz smoke test.

mod support;

#[test]
fn exercises_untrusted_parsers() {
    support::fuzz::run(20_000);
}
