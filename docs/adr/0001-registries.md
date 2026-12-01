# ADR 0001: Embed the Six Registries as Versioned Data

## Status

Accepted.

## Context

The universal scope is defined by six registries: protocols, standards,
surfaces, languages, scenarios, and integrations. The plan requires the
registries to be versioned data, compiled with the binary, and free of build
scripts or hidden network fetches.

## Decision

- Store one JSON document per registry under `registries/`.
- Compile the documents into the `std` host with `include_str!`.
- Parse them with the bounded in-tree JSON reader.
- Use one stable coverage vocabulary:
  `implemented`, `tested`, `verified`, `partial`, `missing`,
  `requires-credentials`, and `unsupported-by-standard`.
- Expose the registry set through `--registries` in text and JSON reports.
- Keep registry rows descriptive. They do not execute policy, load code, or
  replace protocol adapters.

## Consequences

- Coverage changes are reviewable data changes with no new binary format.
- Registry version `0.1.0` is currently pinned in code; future versions require
  an explicit version bump and migration note.
- A registry row marked `tested` or `verified` must have corresponding test or
  evidence references before it can be trusted as a release claim.
- Adding a new protocol, language, surface, scenario, or integration remains a
  registry change plus implementation/tests.
