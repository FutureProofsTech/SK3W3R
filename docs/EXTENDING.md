# Extending SK3W3R

The project is extended through reviewed code, versioned data, and bounded
declarative descriptors. There is no native plugin ABI and no dynamic code
loading.

## 1. Choose the extension point

| Need | Extension point |
| --- | --- |
| Simple TCP banner/challenge | PDL descriptor |
| New protocol state machine | Native adapter in `src/` and `core/src/wire/` |
| New artifact or key format | Bounded parser plus report module |
| New imported evidence format | `src/imports/` plus report and round-trip test |
| New source or binary language | `code_audit` pack plus fixtures |
| New policy baseline | Versioned policy pack plus conformance tests |
| New coverage claim | Registry row plus evidence link |

## 2. Add a registry row

1. Edit the matching document under `registries/`.
2. Keep the registry `version` at the current value unless the schema changes.
3. Use the stable status vocabulary:
   `implemented`, `tested`, `verified`, `partial`, `missing`,
   `requires-credentials`, `unsupported-by-standard`.
4. Use only capability letters `D`, `I`, `H`, `C`, and `V`.
5. Run:

```bash
cargo run --offline -q -- --registry-check
cargo run --offline -q -- --registries --format json
```

A row is descriptive. It does not make a feature complete.

## 3. Implement the bounded path

- Put allocation-free parsing and crypto in `sk3w3r-core`.
- Put file, socket, thread, and report code in the host crate.
- Add explicit caps for bytes, counts, depth, and time.
- Reject malformed, truncated, indefinite, or unsupported input with a typed
  error.
- Never emit private keys, symmetric keys, passwords, payloads, or ciphertext.
- Resolve once and pin the validated address for any network path.

## 4. Add evidence

Every extension needs:

- at least one known-answer or fixture test;
- negative tests for truncation, size caps, and malformed input;
- a report or CLI test for the user-visible path;
- a real end-to-end test when the feature touches a server, archive, or file; and
- a `docs/verification.md` row describing what is proven and what is not.

PDL descriptors are reviewed like code. Add a descriptor fixture, a local
server test, and a hostile-descriptor test.

## 5. Wire the CLI and report

- Add the option to `src/ops/cli.rs` with a doc comment and a parser test.
- Reject incompatible mode combinations.
- Add a result type and text/JSON renderer under `src/report/`.
- Keep output deterministic and escape contextual strings.
- Document the option in `docs/CLI.md` and `docs/sk3w3r.1`.

## 6. Run the gate

```bash
cargo fmt --check
cargo clippy --workspace --all-targets --offline -- -D warnings
cargo test --workspace --offline
cargo build --workspace --release --offline
cargo doc --workspace --no-deps --offline
./scripts/check.sh
```

Update `GAPS.md` only for work that is actually complete and tested. Leave
partial work marked partial.
