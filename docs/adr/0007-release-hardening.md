# ADR 0007: Release Hardening and Reproducible Builds

## Status

Accepted.

## Context

A security tool's release binary is part of its trust boundary. Operators need
to know that the binary was built from the reviewed source, without network
access, and with the same dependency graph that the gate checked.

## Decision

- The release gate is `./scripts/check.sh`: formatting, clippy with warnings
  denied, the full test suite, a release build, and `cargo tree` verification.
- Release builds are offline and use the committed `Cargo.lock`. The workspace
  has no third-party crates, no build scripts, and no proc macros.
- `scripts/reproducible-build.sh` builds twice in independent target
  directories with a fixed `SOURCE_DATE_EPOCH`, compares the binaries, and
  fails on any difference.
- `scripts/release-evidence.sh` writes a `SHA256SUMS` manifest. If
  `SK3W3R_SIGNING_KEY` names an OpenSSL private key, it also writes a detached
  signature. Key custody and publication are operator responsibilities.
- Release notes state the commit, toolchain, target triple, gate result,
  manifest hash, and any residual risks or open gaps. They do not claim an
  external audit or certification.
- A release is blocked by an open critical or high finding in the internal
  review, a failing hostile test, or a dependency-boundary violation.

## Consequences

- Reproducibility is checked mechanically, not asserted.
- Signing is optional in local development but required for a published
  release.
- CI must run the same commands as the local gate; platform-specific jobs add
  evidence but do not weaken the gate.
- The release checklist and evidence live with the release, not only in chat or
  a ticket.
