# Verification and Proof Scope

This document records what is verified, how, and what remains unproven. It is a
living register, not a certification claim.

## Current gate

Run:

```bash
./scripts/check.sh
cargo test --workspace --offline
cargo test --workspace --release --offline
cargo doc --workspace --no-deps --offline
```

The gate covers formatting, clippy with warnings denied, unit and integration
tests, a release build, dependency-boundary checks, and documentation links.
Long fuzz and timing tests are run manually before release.

## Evidence levels

| Level | Meaning |
| --- | --- |
| KAT | Known-answer vector for a primitive or parser |
| Negative | Malformed, truncated, or hostile input is rejected |
| Unit | Local behavior and bounds are tested |
| E2E | The built binary runs against a real local server or file |
| Property | Deterministic generator checks an invariant over many inputs |
| Formal | A proof harness or model check |
| Timing | Statistical timing analysis |
| Manual | Reviewed, not mechanically proven |

## Module scope

| Module | Evidence | Residual risk |
| --- | --- | --- |
| `core::encoding` | KAT, negative, unit | None known beyond bounded input size |
| `core::crypto::sha*`, HMAC, HKDF, PBKDF2 | KAT, negative, unit | Not formally verified; no zeroization guarantee |
| `core::crypto::aes`, ChaCha20 | KAT, negative, unit | Table-based AES; timing reviewed, not proven constant-time |
| `core::crypto::ecdh`, ECDSA | RFC vectors, agreement, negative | Special-case branches reviewed, not formally verified |
| `core::crypto::rsa`, Ed25519 | KAT, negative | Verification only; no signing path |
| `core::crypto::{ml_kem, ml_dsa, slh_dsa}` | KAT, negative | Implementation reviewed; no formal proof |
| `core::x509`, DER readers | Negative, hostile, unit | No full PKITS corpus yet |
| `core::wire::tls` | Unit, hostile, real TLS 1.3 E2E | Legacy handshakes and full state-machine coverage incomplete |
| `core::wire::quic`, HTTP/3 | Unit, hostile | No real QUIC E2E yet |
| `core::wire::ssh` | Unit, hostile, host-key verification | Stops after host-key; no session establishment |
| `src/gzip` | Fixture, concatenated members, negative, checksum | Member count and padding are capped; not formally verified |
| `src/archive` | Fixture, ZIP/ZIP64/tar/gzip/nested/encrypted-ZIP, negative | In-memory only; no extraction or decryption |
| `src/capture` | Fixture, negative | IP captures only |
| `src/cose` | Fixture, negative, EdDSA/HMAC verification, real CLI E2E | Detached payloads and COSE_Encrypt0 verification unsupported |
| `src/openpgp` | Fixture, detached/revocation, direct and transitive introducer E2E | No ECDSA, trust levels, or owner-trust policy |
| `src/tpm` | Unit, RSA/ECC public areas, real CLI E2E | No private areas or quote signatures |
| `src/tpm_attest` | Unit, quote E2E | Structure inventory only |
| `src/tpm_quote` | Unit, RSA quote E2E | No key trust/nonce/PCR policy |
| `src/manifest` | Unit, Cargo/npm/Python/Go/Ruby/PHP fixtures, real CLI E2E | Name heuristics only; no vulnerability or provenance claims |
| `src/iac` | Unit, Terraform/Kubernetes/CloudFormation/AWS/GCP/Azure E2E | Line heuristics only; no template evaluation |
| `src/trust_store_audit` | Unit, explicit bundle E2E | Default-path discovery is platform-dependent |
| `src/host_key_audit` | Unit, private-key E2E | Presence/metadata only; no secret output |
| `src/nss_store` | Unit, cert9.db/key4.db fixture E2E | Read-only SQLite subset; no private-key decryption |
| `src/store_export` | Unit, PEM/PKCS#12 export E2E | No native registry/keychain parsing |
| `src/hardware_export` | Unit, HSM/smart-card text E2E | No device/module access |
| `src/imports::generic_json` | Unit, vendor fixture E2E | Field heuristics only |
| `src/bundle` | Unit, create/verify/tamper E2E | Artifact manifest + optional CMS signature chain; no trust-chain validation |
| `src/can_capture` | Unit, candump E2E | Text captures only; no protocol decoding |
| `src/serial_capture` | Unit, text/hexdump E2E | Text captures only; no serial port access |
| `src/ble_capture` | Unit, btmon-style E2E | Text logs only; no radio access |
| `src/nfc_capture` | Unit, APDU E2E | Text logs only; no card/reader access |
| `src/zigbee_capture` | Unit, text-frame E2E | Text logs only; no radio access |
| `src/frame_capture` | Unit, CSV/key-value E2E | Text logs only; no bus access or vendor decoding |
| `src/package_archive` | Unit, JAR/wheel/NuGet/npm/crate/Go/deb/apk/rpm/POM E2E | Metadata and marker inventory; no signature verification |
| `src/binary_artifact` | Unit, synthetic ELF/PE/Mach-O E2E | Header/marker inventory |
| `src/authenticode` | Generated signed/tampered PE E2E | No chain trust, timestamp, or revocation |
| `src/apple_signature` | Generated signed/tampered Mach-O E2E | No chain trust, entitlements, or notarization |
| `src/rpm_signature` | Signed/tampered RPM fixtures, real CLI E2E | No RPM database trust, revocation, or MD5-only payloads |
| `src/apk_signature` | Signed/tampered APK fixtures, real CLI E2E | No chain trust, v3 rotation, source stamps, or platform policy |
| `src/deb_signature` | Signed/tampered DEB fixtures, real CLI E2E | No key trust, maintainer/archive roles, or debsigs digests |
| `src/cms` | Fixture, detached CMS including package files, real CLI E2E | No trust/revocation/timestamp or ECDSA P-384/P-521 |
| `src/oci` | Fixture, digest checks, layer archive E2E | No image signatures or attestations |
| `src/jwt` | Unit, HMAC KAT, real CLI E2E | Public-key algorithms have no generated-signature E2E yet |
| `src/pkcs8` | Unit, synthetic structures, real OpenSSL E2E | Metadata only; no decryption or key-consistency check |
| `src/jks` | Unit, real keytool E2E | JKS only; JCEKS detected and rejected |
| `src/pem` | Unit, real PEM bundle E2E | Classification only; no DER validation |
| `src/imports::{csv, cyclonedx, spdx, sarif, trivy, nessus, qualys}` | Fixture, JSON/XML/tag-value/CSV, merge, CycloneDX/SPDX/CSV/SARIF round-trips | Vendor formats incomplete |
| `src/dnssec_keys` | Unit, zone-file E2E | Inventory only; no RRSIG/trust-chain validation |
| Webhook delivery | Real local HTTP receiver/retry E2E | No receiver authentication or queue |
| Syslog delivery | Real local UDP receiver E2E | UDP only; unauthenticated and unencrypted |
| `src/pdl` | Unit, mutation/hostile corpus, framed/TLV/state/certificate tests, local TCP/UDP/TLS/STARTTLS E2E | Certificate summaries only; no chain trust |
| `src/pdl_registry` | Unit, registry listing/named-probe E2E | Embedded descriptors only |
| `src/algorithm_registry` | Unit, descriptor-reference E2E | Metadata references, not policy decisions |
| `src/report::*` | Unit, escaping, deterministic output | Schema validation and full round-trip matrix incomplete |
| `src/registry` | Unit, validation, CLI report | Registry rows are descriptive, not proof of coverage |
| `src/net::*` | Unit, hostile, local server E2E | No full hostile-server matrix |
| `src/host_audit` | Fixture, negative, real local E2E | NSS and OS-store coverage incomplete |
| `src/report/validate` | Emitted-profile validation, hostile JSON/CSV/SARIF tests | Bounded structural profiles, not full external schemas |
| `src/report/redact` | Stable host/path pseudonym tests | Exact-literal replacement only |
| `src/asset_graph` | Graph build, diff, merge, round-trip, scan E2E | Observational; no added trust conclusions |
| `src/standards` | Per-pack conformance tests, CLI listing and certificate mapping E2E | Mappings are triage aids, not certification |
| `src/code_audit` | Fixture, per-language positive/benign matrix, semantic dataflow tests | Bounded intraprocedural constants only; no aliasing/interprocedural flow |
| `src/sigstore` / `src/oci` | Generated messageSignature/DSSE and OCI digest-binding E2E | No layer hashing, chain, Rekor, or transparency-log verification |
| `src/serve` | Authenticated API E2E | Local single-threaded API; no job queue/TLS |
| `src/report::siem` | Local TLS scan E2E | Derived summary events; unsigned |
| `src/report::bom_export` | Merge export/re-import E2E | Accepted fields only |

## Real end-to-end tests

`tests/e2e.rs` currently executes the built binary against:

1. real local TCP and UDP PDL servers, including framing, TLV/state machines,
   certificate extraction, TLS, and STARTTLS;
2. local OpenSSL TLS servers for live scans, SIEM events, CycloneDX 1.7, and
   CSV/SARIF round-trips;
3. real tar.gz, multi-member gzip, encrypted-ZIP, and offline certificate
   fixtures;
4. real PKCS#8, SPDX tag-value, CSV, JWT HMAC, and JKS keytool inputs;
5. real PEM bundles, BOM merge/provenance/round-trip inputs, host TLS policy
   files, COSE EdDSA/HMAC fixtures, DNSSEC key files, ZIP64/nested archives,
   and OpenPGP RSA/Ed25519 detached and revocation signatures;
6. real local HTTP webhook, authenticated API, and UDP syslog receivers;
7. TPM public areas/attestations/quotes, package manifests, Debian/apk/Maven/
   language package archives, ELF/PE/Mach-O binaries, NSS/store/hardware
   exports, CAN/serial/BLE/NFC/Zigbee/non-IP captures, OCI layouts, detached
   CMS/S/MIME signatures, Sigstore bundles, and IaC policy inventory;
8. Trivy, Nessus, Qualys, generic JSON, and evidence-bundle imports.

The wider E2E matrix in `GAPS.md` is still open. A feature without an E2E path
is marked partial, not complete.

## Proof-scope rules

- A KAT proves a vector, not a protocol.
- A unit test proves a code path, not a trust decision.
- An E2E test proves a local scenario, not interoperability with every vendor.
- A registry row marked `tested` requires a test reference. A row marked
  `verified` requires independent evidence and a review note.
- No module is described as "formally verified" unless a proof harness exists
  and is run in the release gate.
