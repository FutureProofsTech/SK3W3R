#!/usr/bin/env bash
set -euo pipefail

# Produces a release binary, a SHA256SUMS manifest, and optional detached
# signature. Signing is performed by the operator; the repository never stores
# a signing key.
root="$(cd "$(dirname "${BASH_SOURCE[0]}")/.." && pwd)"
dist="${1:-$root/dist}"

mkdir -p "$dist"

cargo build \
    --workspace \
    --release \
    --locked \
    --offline \
    --manifest-path "$root/Cargo.toml"

cp "$root/target/release/sk3w3r" "$dist/sk3w3r"

if command -v sha256sum >/dev/null 2>&1; then
    (cd "$dist" && sha256sum sk3w3r > SHA256SUMS)
else
    (cd "$dist" && shasum -a 256 sk3w3r > SHA256SUMS)
fi

{
    echo "commit=$(git -C "$root" rev-parse HEAD)"
    echo "toolchain=$(rustc --version)"
    echo "target=$(rustc -vV | awk '/^host:/ {print $2}')"
    echo "source_date_epoch=${SOURCE_DATE_EPOCH:-unset}"
} > "$dist/BUILDINFO"

if [[ -n "${SK3W3R_SIGNING_KEY:-}" ]]; then
    if [[ ! -f "$SK3W3R_SIGNING_KEY" ]]; then
        echo "release-evidence: signing key not found: $SK3W3R_SIGNING_KEY" >&2
        exit 2
    fi
    openssl dgst -sha256 -sign "$SK3W3R_SIGNING_KEY" \
        -out "$dist/SHA256SUMS.sig" "$dist/SHA256SUMS"
    echo "release-evidence: signed $dist/SHA256SUMS"
else
    echo "release-evidence: no SK3W3R_SIGNING_KEY; manifest is unsigned"
fi

echo "release-evidence: wrote $dist"
