#!/bin/sh
set -eu
if ! command -v cargo-mutants >/dev/null 2>&1; then
    echo "cargo-mutants is not installed" >&2
    exit 2
fi
cargo mutants -p sk3w3r-core --in-place --timeout 120 -- --test-threads=1
