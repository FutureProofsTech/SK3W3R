# ADR 0005: Versioned Standards and Policy Packs

## Status

Accepted; implementation in progress.

## Context

Findings are only useful when they map to a named baseline. Different users
need NIST, BSI, ANSSI, ENISA, PCI DSS, or organization-specific rules. Hard-coding
one baseline into the scanner would make the result non-portable and hard to
audit.

## Decision

- A policy pack is versioned data with:
  - a stable pack identifier and version;
  - the standard or organization it represents;
  - rule identifiers and human-readable titles;
  - the observation fields each rule consumes;
  - severity mapping and required evidence;
  - a published date and source reference.
- Packs are compiled in or loaded from a bounded local file; they never fetch
  rules from the network.
- Evaluation produces findings that retain the pack ID, rule ID, evidence
  reference, and severity. A report can show multiple pack results for the same
  observation without merging them into a false single verdict.
- A pack can mark an observation as `unsupported-by-standard`; it cannot claim
  certification or attestation.
- Pack changes require conformance tests and a changelog entry.

## Consequences

- Reports can be compared across baselines and across time.
- A new standard is a data change plus tests, not a fork of the scanner.
- Pack evaluation must be deterministic and independent of iteration order.
- The initial release keeps the current built-in risk policy and adds packs
  incrementally; until then, reports label the built-in policy explicitly.
