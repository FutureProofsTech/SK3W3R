# ADR 0002: Trust Model

## Status

Accepted.

## Context

SK3W3R reports cryptographic posture and can fetch supporting evidence such as
AIA issuers, CRLs, OCSP responses, DNSSEC records, and CT log lists. Those
operations are useful only if trust decisions are explicit and reproducible.

## Decision

- Verification is anchored in one of three places:
  1. an explicit `--ca-bundle` supplied by the operator;
  2. the platform trust store, unless `--no-system-roots` is set; or
  3. no anchor, in which case the path is reported but not trusted.
- A parsed certificate is never treated as trusted merely because it is
  self-signed, because it appears in a bundle, or because a remote service
  supplied it.
- Chain validation checks signatures, validity, basic constraints, key usage,
  extended key usage, name constraints, policy constraints, and the requested
  hostname. Revocation, CT, and DNSSEC are added only when the operator
  requests them.
- Network fetches use the same SSRF policy as probes, resolve once, reject
  redirects, and share the target deadline.
- The tool reports observations and policy evaluations. It does not claim a
  FIPS, Common Criteria, or other certification, and it does not attest that a
  remote endpoint is uncompromised.
- A failed trust decision is reported as a finding. It is not silently upgraded
  to "trusted" because a related artifact was found elsewhere.

## Consequences

- Offline audits remain deterministic: absent anchors mean absent trust, not an
  implicit local trust decision.
- Operators using private PKI must provide anchors explicitly.
- Imported evidence can be normalized and reported, but provenance and trust
  remain separate fields.
- Any future attestation feature needs its own verifier and an explicit
  decision record; it cannot reuse certificate trust as a proxy.
