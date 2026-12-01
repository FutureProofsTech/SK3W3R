#!/usr/bin/env bash
set -euo pipefail

# Builds the release binary twice in independent target directories and fails
# if the two binaries differ. The build path is remapped so the comparison also
# checks path-independent output.
root="$(cd "$(dirname "${BASH_SOURCE[0]}")/.." && pwd)"
first="$(mktemp -d)"
second="$(mktemp -d)"
trap 'rm -rf "$first" "$second"' EXIT

export SOURCE_DATE_EPOCH="${SOURCE_DATE_EPOCH:-0}"
export CARGO_INCREMENTAL=0
export RUSTFLAGS="--remap-path-prefix=${root}=/build/sk3w3r"

build() {
    local target_dir="$1"
    CARGO_TARGET_DIR="$target_dir" cargo build \
        --workspace \
        --release \
        --locked \
        --offline \
        --manifest-path "$root/Cargo.toml"
}

hash_file() {
    if command -v sha256sum >/dev/null 2>&1; then
        sha256sum "$1"
    else
        shasum -a 256 "$1"
    fi
}

build "$first"
build "$second"

first_bin="$first/release/sk3w3r"
second_bin="$second/release/sk3w3r"
test -x "$first_bin"
test -x "$second_bin"

first_hash="$(hash_file "$first_bin" | awk '{print $1}')"
second_hash="$(hash_file "$second_bin" | awk '{print $1}')"

if ! cmp -s "$first_bin" "$second_bin"; then
    echo "reproducible-build: binaries differ" >&2
    echo "  first:  $first_hash" >&2
    echo "  second: $second_hash" >&2
    exit 1
fi

echo "reproducible-build: ok sha256=$first_hash"
