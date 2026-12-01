#!/bin/sh
set -eu
if ! command -v cargo-kani >/dev/null 2>&1 && ! command -v kani >/dev/null 2>&1; then
    echo "kani is not installed" >&2
    exit 2
fi
cargo kani -p sk3w3r-core --harness-dir proofs
