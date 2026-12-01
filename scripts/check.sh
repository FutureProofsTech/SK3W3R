#!/usr/bin/env bash
set -euo pipefail

# Offline, zero-dependency release gate for the release workspace.
cargo fmt --check
cargo clippy --workspace --all-targets --offline -- -D warnings
cargo test --workspace --offline
cargo build --workspace --release --offline
cargo doc --workspace --no-deps --offline
cargo run --offline -q -- --registry-check
cargo tree --workspace --depth 1

# The supply-chain test verifies that only local path packages are present.
