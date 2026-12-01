# ADR 0006: Reporting and Deterministic Evidence

## Status

Accepted.

## Context

SK3W3R output is consumed by humans, CI, SIEM/SOAR systems, and evidence
archives. Reports must not leak terminal control sequences, private key bytes,
or unstable ordering.

## Decision

- Every emitter is a pure renderer over a bounded result model. Rendering does
  not perform network or filesystem I/O.
- Text output strips terminal control characters from context values. JSON,
  HTML, CSV, SARIF, and CycloneDX escape according to their own grammars.
- Private keys, symmetric keys, payload bytes, ciphertext bytes, passwords, and
  raw secrets are measured but never emitted. Key identifiers and public
  material may be reported.
- Output ordering follows input order, then stable numeric or lexical keys.
  Emitters do not depend on hash-map iteration order.
- Reports carry the tool version, format name, and any policy or registry
  version that affects interpretation.
- Imported evidence keeps its source, importer, and confidence separate from
  locally observed evidence.
- A failed render or write is an error exit, not a partial success.

## Consequences

- Reports are diffable and suitable for CI baselines.
- Adding a field is a schema change and needs an import/export round-trip test.
- Redaction is explicit; a new field must be classified before it is emitted.
- The output path is written only after the complete report is rendered.
