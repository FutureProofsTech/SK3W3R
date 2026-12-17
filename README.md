# SK3W3R

**Cryptographic posture, PQC readiness, and CBOM inventory with zero external dependencies.**

SK3W3R is a Rust security scanner for live and offline cryptographic evidence.
It probes endpoints, inventories keys and certificates, validates PKIX and
policy, and produces actionable findings and machine-readable reports.

> **Status:** v0.9 release candidate — core engine and 1,000+ tests complete; actively seeking grant funding / industry sponsorship to finalize P0–P4 production hardening and enterprise protocol adapters see
> [`GAPS.md`](GAPS.md) is the remaining-work register.


## Highlights

| Area | Coverage |
| --- | --- |
| **Zero dependencies** | `no_std`, allocation-free core plus a `std` CLI. No external crates, `unsafe`, FFI, or build scripts. |
| **Live evidence** | TLS 1.0–1.3, DTLS 1.2/1.3, QUIC v1/v2, HTTP/3, DoQ, SSH, IKE, DNS, STARTTLS, and application-service handshakes. |
| **Offline evidence** | Certificates, PKCS containers, keys, captures, archives, packages, binaries, containers, and host configuration. |
| **Reporting** | Text, JSON, SARIF 2.1.0, CSV, HTML, and CycloneDX 1.6/1.7 CBOM; diff/merge and evidence bundles. |

The detailed capability inventory is in
[`docs/CAPABILITIES.md`](docs/CAPABILITIES.md).

## Architecture

```text
core/   no_std cryptographic and parsing primitives
src/    std CLI, network probes, risk engine, and reports
tests/  unit, hostile-input, and ignored interop tests
```

Design constraints:

- Rust 1.85+, edition 2024
- No external crates, `unsafe`, FFI, or build scripts
- Checked arithmetic and strict Clippy lints
- Offline builds with `cargo build --offline`

## Quick start

```sh
git clone https://github.com/FutureProofsTech/SK3W3R.git
cd SK3W3R
cargo build --release --offline
./target/release/sk3w3r --help
```

## Usage

```sh
# TLS posture and CBOM
./target/release/sk3w3r example.com --probe tls13 --format json

# Offline certificate chain
./target/release/sk3w3r --cert-file chain.pem --format text

# Fail CI on high-severity findings
./target/release/sk3w3r example.com --fail-on high
```

See [`docs/CLI.md`](docs/CLI.md) for the complete command reference.

## Status and roadmap

The default suite passes with over 1,000 tests; 9 real integration and interop
tests are ignored by default. The project is not complete.

| Priority | Work |
| --- | --- |
| P0 | CI hardening, release automation, and cross-platform builds |
| P1 | Remaining authentication, industrial, telecom, storage, and healthcare protocol adapters |
| P2 | Real end-to-end tests for every protocol and mode |
| P3 | Kani, Loom, fuzzing, mutation, timing, and hostile-corpus evidence |
| P4 | `serve` mode, scheduling, sharding, packaging, and signed releases |

[`GAPS.md`](GAPS.md) lists more than 100 tracked gaps. [`PLAN.md`](PLAN.md)
describes the full scope matrix.

## Documentation

- [`docs/CLI.md`](docs/CLI.md) — command-line reference
- [`docs/CAPABILITIES.md`](docs/CAPABILITIES.md) — detailed capability inventory
- [`GAPS.md`](GAPS.md) — remaining work
- [`PLAN.md`](PLAN.md) — scope matrix
- [`SECURITY.md`](SECURITY.md) — threat model and release gates
- [`docs/verification.md`](docs/verification.md) — proof scope
- [`docs/EXTENDING.md`](docs/EXTENDING.md) — extension process

## Responsible use

Only scan systems you own or have explicit permission to test. A clean scan is
not proof of security.

## License

Licensed under either of:

- Apache License, Version 2.0 ([`LICENSE-APACHE`](LICENSE-APACHE))
- MIT license ([`LICENSE-MIT`](LICENSE-MIT))

at your option.

Unless you explicitly state otherwise, any contribution intentionally submitted
for inclusion in this project by you shall be dual licensed as above, without
additional terms or conditions.
