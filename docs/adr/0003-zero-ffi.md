# ADR 0003: Zero FFI, Zero Third-Party Crates

## Status

Accepted.

## Context

The project handles hostile network input and cryptographic material. A small,
auditable dependency graph is a security property, not an inconvenience. The
universal plan also requires a `no_std`, allocation-free core.

## Decision

- The workspace has no registry, git, or vendored third-party crates. The only
  dependency is the local path crate `sk3w3r-core`.
- `unsafe_code` is forbidden in both crates. There is no `build.rs`, no proc
  macro, and no native library loading.
- `sk3w3r-core` is `#![no_std]` and allocation-free. It owns bounded readers,
  crypto, wire parsers, DER/X.509 views, and the PDL value model.
- The `sk3w3r` host crate uses `std` for files, sockets, threads, clocks, and
  reporting. It contains no alternate crypto implementation.
- Hardware, radio, serial, and vendor-specific formats are handled by importing
  files or captures. Live device access is out of scope unless a safe,
  dependency-free implementation exists.
- New functionality is implemented in-tree with known-answer tests, negative
  tests, and bounded parsers. "Use a crate for it" is not an accepted design.

## Consequences

- Builds are offline and reproducible without a registry mirror.
- A new primitive or protocol is more work, but its failure modes are visible
  and testable.
- Some platform integrations (HSM SDKs, smart-card middleware, live CAN/BLE)
  are import-only or delegated to external tooling by design.
- The supply-chain test in `tests/supply_chain.rs` enforces the dependency
  boundary.
