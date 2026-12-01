#!/bin/sh
set -eu
cargo test -p sk3w3r-core --release --test crypto_timing -- --ignored --nocapture
