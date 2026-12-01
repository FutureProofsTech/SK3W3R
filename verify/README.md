# Verification Workspace

This directory is the home for verification harnesses that are not part of the
release binary. The release gate stays dependency-free; harnesses that require
external tools run in a separate, documented job.

## Current harnesses

The in-tree suite already provides:

- known-answer tests for crypto primitives;
- negative and hostile-input tests for parsers;
- deterministic parser fuzz smoke and ignored long fuzz tests;
- a release-mode CBC timing smoke test;
- supply-chain tests that enforce the dependency boundary;
- real local end-to-end tests in `tests/e2e.rs`.

Run them with:

```bash
cargo test --workspace --offline
cargo test --release --lib net::tls12::tests::cbc_failure_timing_smoke -- --ignored --nocapture
cargo test --workspace --release --offline
```

## Planned harnesses

| Harness | Tool | Scope | Status |
| --- | --- | --- | --- |
| Parser bounds | Kani | DER, CBOR, gzip, tar, ZIP, PCAP | Planned |
| Parser bounds | Creusot | selected core invariants | Planned |
| State-machine panic freedom | Kani | TLS, QUIC, SSH, IKE | Planned |
| Concurrency | Loom | bounded pools and shared state | Planned |
| Long fuzz | in-tree | every parser and state machine | Partial |
| Property tests | in-tree generators | round-trip and idempotence invariants | Planned |
| Timing | dudect-style | secret-dependent paths | Partial |
| Mutation | external | crypto and parser modules | Planned |
| PKIX corpus | external fixtures | PKITS-style path validation | Planned |
| Hostile servers | local scripts | TLS, DTLS, QUIC, SSH, IKE, DNS, STARTTLS | Partial |

## Rules

- A harness is not a release claim until it runs and its result is recorded.
- External tools are allowed in verification jobs, not in the release binary's
  dependency graph.
- Every harness names the module, invariant, input cap, and residual risk it
  does not cover.
- Results are archived with the commit and toolchain version.
