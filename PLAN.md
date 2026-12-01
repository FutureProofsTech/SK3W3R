# SK3W3R — Universal-Scope Master Plan

**Direction:** universal maximal scope — all protocols, all standards, all
surfaces, all industries, all operating scenarios.

**Source specification:** `project` (the document's working name is Q-Sonar)

**Product:** `sk3w3r` — one std-only Rust platform

**Status:** architecture and program plan; implementation starts at P0

> No feature cut lines. Every row in the protocol, standards, surface, scenario,
> language, and integration registries is in scope. The phases below are
> delivery order, not scope reductions. The universal-scope release is not done
> until the entire matrix is implemented, tested, and documented.

## 1. Scope doctrine

"All protocols", "all standards", "all surfaces", and "all scenarios" are
defined by six versioned registries:

1. **Protocol registry** — every network-visible cryptographic protocol and
   cryptographic artifact format that can be inventoried without exploitation.
2. **Standards registry** — IETF, IANA, NIST, ISO/IEC, regional, and industry
   standards and policy baselines, encoded as versioned policy packs.
3. **Surface registry** — every place cryptographic evidence exists: live
   network, live host, offline artifacts, software supply chain, code signing,
   cloud/IaC, imported captures, hardware exports.
4. **Language registry** — source and binary ecosystems whose crypto API usage
   can be inventoried.
5. **Scenario registry** — every supported way to operate: explicit scans, mass
   discovery, offline audit, CI, daemon, sharding, proxying, air-gapped,
   authenticated, cross-platform, embedded, and every industry vertical.
6. **Integration registry** — CI/CD, SIEM, SOAR, GRC, CMDB, ASM, CSPM,
   SBOM/CBOM platforms, ticketing, webhooks, and import/export formats.

The universal-scope release is complete when every row is green. New rows are
added through a formal extension process: implement the adapter or declarative
descriptor, register capabilities, add known-answer vectors, add hostile
fixtures, add fuzzing, add policy mappings, and document limits. No core rewrite
is required to add a protocol, standard, surface, language, or integration.

### The universality law

If a system exposes cryptographic evidence and can be observed safely, it is in
scope. If direct observation requires exploitation, undisclosed credentials,
proprietary OS APIs, live radio/serial hardware access, or unsafe FFI, it is
still covered through one of these paths:

- imported captures, exports, dumps, artifacts, configurations, SBOMs, or CBOMs;
- a declarative protocol descriptor for simple wire formats;
- a compiled-in safe-Rust adapter for complex protocols;
- an import adapter for third-party scan results.

Zero-FFI is not negotiable. Therefore live hardware buses and secure elements
are audited through exported evidence and configuration, not direct device
access. This is the only boundary; it is a safety and portability boundary, not
a feature cut.

Literal totality over every proprietary protocol ever published is not a finite
engineering target. The registry is the contract: it is broad, versioned, and
must only grow. Any ecosystem can feed evidence in, and any protocol can be
added without changing the core.

Hard boundary: **authorized use only**. No exploitation, credential attacks,
evasion, or decryption of third-party traffic. The scanner decrypts only its
own handshake sessions.

## 2. Mission

SK3W3R discovers, fingerprints, handshakes with, inventories, validates, and
reports cryptographic posture across live networks, live hosts, offline
artifacts, software supply chains, imported evidence, and every industry
vertical. It produces machine-verifiable standards mappings, HNDL risk
analysis, and a CycloneDX CBOM from a single safe-Rust binary with no external
dependencies. It is designed to be the universal cryptographic-evidence engine:
usable in any environment, feedable from any source, and extensible to any
protocol or standard without a new product.

## 3. Non-negotiable engineering constraints

| Constraint | Enforcement |
|---|---|
| Zero external dependencies | No registry or git dependencies; only the local `sk3w3r-core` path crate. Release workspace `Cargo.lock` contains local packages only; CI audit |
| `no_std` core | `sk3w3r-core` is `#![no_std]`, allocation-free, with Level 2 isolation lints; the host is std-only and cannot open sockets otherwise |
| No unsafe code | `#![forbid(unsafe_code)]` in both crate roots; no unsafe even in tests |
| Panic-free parsing | Untrusted bytes parsed from `&[u8]`; `.get(..)`, `checked_*`, `try_from`; no `unwrap`/`expect`/direct indexing on network paths; strict lint wall |
| Bounded resources | Central `limits`; every protocol, parser, queue, resolver, and reporter has explicit caps; caps are configurable and never silently truncate evidence |
| Safe output | Untrusted text is a dedicated type; only contextual encoders can emit it (HTML, JSON, SARIF, terminal, CSV) |
| Authorized scope | Scope guard, CIDR allowlists, private-range opt-in, rate limits; no open scanning proxy |
| Crypto discipline | In-house crypto is constant-time where secrets exist, known-answer tested, fuzzed, timing-tested, and externally reviewed; no FIPS/CC certification claims |
| Release hardening | `panic = "abort"`, fat LTO, one codegen unit, `strip`, overflow checks; no unwind-based recovery |
| No demos | Every capability lands with conformance vectors, hostile tests, and a release gate |

Universal scope does not weaken safety. Mass discovery, daemon mode, and internal
range scanning all go through the same authorization and resource controls.

### 3.1 Crate topology: `no_std` core, `std` host

A complete scanner cannot be `#![no_std]`. TCP/UDP sockets, DNS, threads, files,
entropy, CLI, and reports require `std` and bounded allocation. The quality
standard is therefore enforced by splitting the product into two local crates:

| Crate | Runtime | Allocation | Contents |
|---|---|---|---|
| `sk3w3r-core` | `#![no_std]` | none | byte readers, limits, crypto, TLS/QUIC/SSH/DER parsers, X.509 borrowed views, PDL interpreter |
| `sk3w3r` | `std` | bounded | OS I/O, DNS, scheduler, host/supply-chain surfaces, inventory, policy, reports, CLI |

Both are local workspace members. There are no registry or git dependencies.
The host's `[dependencies]` contains only `sk3w3r-core = { path = "core" }`.
This is a deliberate exception to the older "`[dependencies]` must be empty"
wording: it is our own path crate, not a third-party dependency. The release
artifact remains one binary, and `Cargo.lock` contains only local packages.

The core takes caller-provided buffers and returns borrowed views; it never
allocates. The host allocates only bounded model and report data. `#![no_std]`
on the host is forbidden: it cannot open sockets or files without unsafe FFI,
which is also forbidden.

If the literal empty-dependencies rule is absolute, the no_std core cannot be a
separate crate and must be dropped. A single crate cannot be both `no_std` and
a network scanner. Recommended resolution: allow local path crates, still zero
external dependencies.

### 3.2 The lint wall

The core crate carries the strictest profile:

```rust
// sk3w3r-core/src/lib.rs
#![no_std]
#![forbid(unsafe_code)]

// Level 1: deny the default lax patterns.
#![deny(clippy::all)]
#![deny(clippy::pedantic)]
#![deny(clippy::nursery)]
#![deny(clippy::cargo)]

// Level 2: no_std isolation. Core only; never the std host.
#![deny(clippy::alloc_instead_of_core)]
#![deny(clippy::std_instead_of_core)]
#![deny(clippy::std_instead_of_alloc)]

// Level 3: no panic paths.
#![deny(clippy::unwrap_used)]
#![deny(clippy::expect_used)]
#![deny(clippy::indexing_slicing)]
#![deny(clippy::panic)]
#![deny(clippy::panic_in_result_fn)]
#![deny(clippy::todo)]
#![deny(clippy::unimplemented)]
#![deny(clippy::unreachable)]

// Level 4: explicit conversions and deterministic arithmetic.
#![deny(clippy::as_conversions)]
#![deny(clippy::cast_lossless)]
#![deny(clippy::cast_possible_truncation)]
#![deny(clippy::cast_possible_wrap)]
#![deny(clippy::cast_sign_loss)]
#![deny(clippy::float_arithmetic)]
#![deny(clippy::arithmetic_side_effects)]

// Level 5: explicit public-API shape.
#![deny(clippy::missing_inline_in_public_items)]
#![deny(clippy::exhaustive_structs)]
#![deny(clippy::exhaustive_enums)]

// Documentation and API hygiene.
#![deny(missing_docs)]
#![deny(missing_debug_implementations)]
#![deny(rustdoc::broken_intra_doc_links)]
```

The host crate carries the same Level 1, 3, 4, and 5 lints, plus
`#![forbid(unsafe_code)]`, but not the Level 2 no_std lints. Shared host code
still prefers `core`/`alloc` imports where the item exists there.

Corrections and additions to the original list:

- `unsafe_code` is `forbid`, not `deny`. `forbid` cannot be overridden by an
  inner `allow`.
- `#![no_std]` applies only to `sk3w3r-core`. The Level 2 lints do not remove
  std from the host; they force lower-layer imports where possible.
- `clippy::panic` does not catch `assert!`, `assert_eq!`, `debug_assert!`, or
  `unreachable!` expansions. Add `clippy.toml` `disallowed-macros` for the
  assertion family in production code. Test modules may allow them.
- `clippy::exhaustive_structs` means "exported structs must be
  `#[non_exhaustive]`", not "define all fields." The same applies to
  `exhaustive_enums`. This protects public API evolution, not memory safety.
- `clippy::missing_inline_in_public_items` is an attribute-presence lint; LTO
  does not require it. Policy: `#[inline]` for small hot public functions,
  `#[inline(never)]` for large ones, with the reason documented.
- `clippy::as_conversions` and `clippy::cast_lossless` together mean every
  conversion uses `From`/`TryFrom`/`try_into`, never `as`.
- `clippy::float_arithmetic` means fixed-point integer math for Mosca, scoring,
  timing, and statistics. No floats in core policy logic.
- `clippy::arithmetic_side_effects` is added beyond the original list: use
  `checked_add`/`checked_sub`/`checked_mul` in parsers, crypto, offsets, and
  limits. Exceptions require proof or test-only scope.
- `clippy::nursery` changes between toolchains. Pin the lint toolchain and
  review new lints before upgrading.
- `clippy::cargo` requires complete package metadata: license, repository,
  readme, description, and keywords. Add them before the lint gate is closed.
- Test modules may allow `unwrap_used`, `expect_used`, `indexing_slicing`,
  `panic`, and float arithmetic, but every allow needs a reason and reviewer
  approval. No crate-level allow in production code.

### 3.3 Release profile

```toml
[profile.release]
opt-level = 3
lto = true
codegen-units = 1
panic = "abort"
strip = true
incremental = false
overflow-checks = true
debug = false

[profile.release-debug]
inherits = "release"
strip = false
debug = true
```

Notes:

- `panic = "abort"` is fail-stop. A panic is a release-blocking defect, not a
  recoverable event. No `catch_unwind` safety net exists in release.
- `strip = true` removes symbols and debuginfo; it is not anonymity.
- `release-debug` exists for field diagnostics and profiling without weakening
  the production profile.
- `overflow-checks = true` catches missed arithmetic even after lint review.
- Reproducible release builds use `--locked --offline`; build metadata is
  pinned and the verification workspace is excluded.

### 3.4 Verification toolchain

The shipped workspace stays dependency-free. Verification tools run out of
tree, never link into the binary, and never become runtime dependencies.

| Tool | Role | Integration | Status |
|---|---|---|---|
| Kani | Bounded model checking for panic freedom, bounds, overflow | `verify/kani` harnesses | Required evidence for parser/crypto invariants where feasible |
| Creusot | Deductive contracts via Why3/SMT | `verify/creusot` | Optional, high-assurance core modules |
| AORAI | Advanced temporal/memory analysis | `verify/` research | Evaluation only until proven on this codebase |
| cargo-fuzz / libFuzzer | Coverage-guided fuzzing | `verify/fuzz` | Optional; in-tree fuzzer remains mandatory |
| Proptest | Property-based testing | `verify/props` | Optional; in-tree generators remain mandatory |
| cargo-tarpaulin / llvm-cov | Line/branch coverage | CI report | Optional; coverage is evidence, not proof |
| Loom | Concurrency permutation analysis | `verify/loom` | Optional for scheduler/queue abstractions |
| dudect-bencher | Statistical timing analysis | `verify/timing` | Required evidence for secret-dependent crypto |
| cargo-show-asm | Assembly inspection | Developer tool | Optional review aid |
| Ferrocene | ISO 26262/IEC 61508-qualified toolchain | Separate build | Optional qualified artifact; not product certification |
| Miri | UB/interpreter checks | Nightly developer tool | Optional; no unsafe, still useful |
| cargo-mutants | Mutation testing | CI report | Recommended for parsers/policy |
| cargo-semver-checks | Public API compatibility | CI report | Recommended once the API stabilizes |

Policy:

- The release workspace has empty external dependency tables except the local
  path to `sk3w3r-core`.
- `verify/` is developer-only, excluded from release and publishing. If even
  developer-time external crates are forbidden, the in-tree std-only harnesses
  are the mandatory gate and these tools are advisory.
- Formal tools prove properties of harnesses, not of every execution. KATs,
  fuzzing, hostile servers, and external review remain mandatory.
- Tool output is retained as release evidence with versions and seeds.

### 3.5 Coverage, formal evidence, and mutations

- 100% line coverage is not 100% path coverage. The target is 100% of
  security-critical decision branches in parsers, crypto, policy, and state
  machines, demonstrated by KATs, hostile fixtures, fuzzing, and targeted Kani
  proofs rather than a single coverage number.
- Every parser has a panic-free/bounds harness; every length calculation has a
  checked-arithmetic test; every protocol state machine has an invariant and a
  hostile transition corpus.
- Mutation testing must show no surviving mutants in core parsers, risk math,
  or output encoders.
- Coverage thresholds and proof scopes are recorded per module. Exclusions need
  written justification.

### 3.6 Side-channel and hardening reality

- **LFENCE injection is rejected.** It requires inline assembly or unsafe
  intrinsics, is x86-specific, and does not mitigate every speculative variant.
  It cannot coexist with `#![forbid(unsafe_code)]`. The project relies on
  constant-time code, `std::hint::black_box`, no secret-dependent branches or
  indices, process isolation, OS/CPU mitigations, and external review. If
  hardware fences become mandatory, an audited unsafe shim would require
  renegotiating the safety constraint.
- `panic = "abort"` stops unwinding but does not guarantee memory zeroization.
- `strip = true` removes symbols; it does not make traffic or artifacts
  anonymous.
- Ferrocene is a qualified toolchain for functional-safety domains. It does not
  guarantee the absence of microcode defects, and it is not a product
  certification.
- Third-party secrets are avoided by design: the scanner does not store
  third-party session keys. mTLS credentials are the only signing keys, handled
  by dedicated scan identities.

### 3.7 Toolchain and metadata governance

- Pin the stable toolchain used for `clippy::nursery` and record it in
  `rust-toolchain.toml` and CI. Upgrades are reviewed like dependency changes.
- Required package metadata: license, repository, readme, description,
  keywords, categories. `clippy::cargo` is not satisfied by an empty manifest.
- `clippy::cargo` runs on both crates; local path dependencies are allowed,
  registry and git dependencies are not.
- Every `#[allow]` carries a reason comment and is reviewed. Test-only allows
  live in `#[cfg(test)]` modules; global allows are forbidden.
- Public types are `#[non_exhaustive]` unless intentionally frozen. Public
  functions document errors, panics (none), safety (none), and invariants.
- `cargo fmt --check`, `cargo clippy --all-targets -- -D warnings`,
  `cargo doc --no-deps`, and `cargo test` are mandatory CI gates.

## 4. Universal capability matrix

Capability codes:

- **D** — discovery/fingerprinting
- **I** — negotiation inventory (versions, suites, groups, algorithms)
- **H** — full handshake owned by the scanner
- **C** — certificate/key extraction
- **V** — validation/verification (PKIX, host keys, DNSSEC, signatures)

### 4.1 Protocol matrix

| Family | Coverage | D | I | H | C | V |
|---|---|---|---|---|---|---|
| TLS/TCP | TLS 1.0, 1.1, 1.2, 1.3; SSLv3 legacy detection | yes | yes | yes | yes | yes |
| DTLS/UDP | DTLS 1.0, 1.2, 1.3 | yes | yes | yes | yes | yes |
| QUIC/UDP | QUIC v1, v2; HTTP/3 | yes | yes | yes | yes | yes |
| SSH | SSH-2.0 full transport; SSH-1 detection | yes | yes | yes | yes | yes |
| IPsec | IKEv1, IKEv2; IKE_SA_INIT | yes | yes | partial | partial | partial |
| DNS | DNSSEC, DoT, DoH, DoQ | yes | yes | yes | yes | yes |
| STARTTLS | SMTP, IMAP, POP3, FTP, LDAP, XMPP, IRC, NNTP, PostgreSQL, MySQL, MSSQL, ManageSieve | yes | yes | yes | yes | yes |
| TLS-wrapped services | HTTPS, SMTPS, IMAPS, POP3S, LDAPS, RDP, VNC, OpenVPN, MongoDB, Redis, Elasticsearch, and any port via explicit TLS | yes | yes | yes | yes | yes |
| Web transports | HTTP/1.1, HTTP/2, HTTP/3 ALPN and transport crypto | yes | yes | yes | yes | yes |
| Authentication protocols | Kerberos enctypes, RADIUS/EAP-TLS, TACACS+ inventory | yes | yes | partial | partial | partial |
| Industrial/OT/IoT | MQTT/TLS, CoAP/DTLS, OPC UA/TLS, Modbus/TLS, DNP3, IEC 60870-5-104, BACnet/SC | yes | yes | partial | partial | partial |
| Telecom/real-time | SIP/TLS, Diameter/TLS, NETCONF/SSH, 5G SBA/TLS, NTS | yes | yes | yes | yes | yes |
| Messaging/streaming | AMQP/TLS, Kafka/TLS, NATS/TLS, STOMP/TLS, MQTT/TLS | yes | yes | yes | yes | yes |
| Storage/file transfer | SMB3 encryption, NFS/TLS, iSCSI/TLS, FTPS, SFTP/SCP, rsync-over-SSH | yes | yes | partial | partial | partial |
| Healthcare/enterprise | DICOM/TLS, HL7/FHIR over TLS, LDAP/S, Kerberos, RDP, VNC | yes | yes | yes | yes | yes |
| Supply chain | SBOM/CBOM, package manifests, container images, IaC, code-signing artifacts | local | yes | n/a | yes | yes |
| Hardware exports | HSM, TPM, smart card, secure element certificates, keys, and configs | import | yes | n/a | yes | partial |
| Non-IP captures | CAN, serial, BLE, Zigbee, NFC, proprietary bus captures | import | yes | n/a | yes | partial |
| Cryptographic artifacts | X.509, PKCS#7, PKCS#10, PKCS#12, PEM/DER, SSH keys, OpenPGP, S/MIME, JOSE/JWT/JWKS, COSE, DNSSEC keys, WireGuard configs | local | yes | n/a | yes | yes |
| Local posture | TLS/SSH/proxy configs, trust stores, keystores, host crypto policy | local | yes | n/a | yes | yes |
| Language ecosystems | Source and binary crypto API inventory across language packs | local | yes | n/a | partial | partial |
| Extension registry | Any new protocol, surface, language, or artifact through the extension process | yes | yes | as applicable | as applicable | as applicable |

Notes:

- **IKE** certificate and validation depth depends on whether the peer exposes
  payloads before authentication. The scanner reports exactly what it observed;
  it does not claim credentials it does not have.
- **Authentication protocols** are inventoried where the standard exposes
  negotiation unauthenticated; full validation requires supplied credentials.
- **Artifacts and local posture** are audit inputs, not remote attacks. Parsing
  encrypted containers requires the operator to supply a password; no cracking.
- **TLS-wrapped services** reuse the TLS/QUIC engines plus a service
  fingerprint; no per-service crypto engine is duplicated.
- **Industrial, telecom, messaging, storage, and healthcare** adapters use the
  shared TLS/DTLS/SSH/QUIC engines where the protocol wraps them. Proprietary
  cryptographic layers are inventoried from configuration, captures, or
  artifacts unless a safe-Rust adapter is added.
- **Supply chain, hardware exports, non-IP captures, and language ecosystems**
  are evidence surfaces, not remote exploitation paths. They are imported or
  read locally and normalized into the same asset model.
- **Web application security** is not in scope. HTTP is covered as a transport
  and discovery surface for TLS/QUIC and ALPN.

### 4.2 Standards and policy matrix

| Area | Coverage |
|---|---|
| IETF | TLS 1.0-1.3, DTLS, QUIC, HTTP/3, SSH, IKEv1/v2, DNS/DNSSEC, DoT/DoH/DoQ, STARTTLS families, X.509/PKIX, OCSP, CRL, Certificate Transparency, JOSE, COSE, OpenPGP, S/MIME |
| IANA | TLS cipher suites, groups, signature schemes, extensions, ALPN; SSH algorithms; DNS algorithms; IKE transforms; PKIX OIDs; JOSE/COSE algorithms |
| NIST | FIPS 180-4, 197, 198-1, 202, 203, 204, 205; SP 800-38 series, 800-56A/B/C, 800-57, 800-108, 800-131A, 800-52r2; CNSA 2.0 |
| ISO/IEC | Cryptographic algorithm and protocol standards relevant to inventory and validation, including SC 27 families |
| Regional | BSI TR-02102, ANSSI recommendations, ENISA guidance |
| Industry | PCI DSS 4.0 crypto requirements, sector baselines, organization policy packs |
| Output | CycloneDX 1.6 and 1.7 CBOM, SARIF 2.1.0, JSON, HTML, CSV |
| Certification | FIPS 140-3 algorithm mapping only; SK3W3R is not a certified module and makes no certification claim |

Policy packs are versioned data, not hard-coded branches. A new standard or a
new revision of an existing standard is a policy-pack change plus tests, not a
new scanner architecture.

### 4.3 Scenario matrix

| Scenario | Mode |
|---|---|
| Single endpoint deep audit | `scan host:port` with full handshake, chain, policy |
| Authorized perimeter inventory | target files, explicit ports, rate limits |
| Internal network discovery | `discover` over authorized CIDR ranges, IPv4/IPv6 |
| Port/service discovery | TCP connect sweep, UDP probes, protocol fingerprinting |
| CI/CD policy gate | `ci` mode, deterministic output, baseline diff, exit codes |
| Long-running integration | `serve` mode, authenticated local API, job queue |
| Offline artifact audit | `audit` certificates, keys, bundles, CBOMs, configs |
| Air-gapped operation | no hidden network calls; embedded policy and schema data |
| Proxied egress | HTTP CONNECT and SOCKS5 with optional authentication |
| Authenticated endpoints | mTLS client certificates, custom trust anchors |
| Custom DNS | explicit resolver, hosts file, IPv4/IPv6 preference |
| Large-scale scan | sharding, checkpoint/resume, streaming results, bounded memory |
| Drift detection | `diff` two scans or CBOMs |
| Multi-run merge | `merge` shard outputs into one CBOM/report |
| Low privilege | no raw sockets or root requirement for TCP/UDP connect scans |
| Cross-platform | Linux, macOS, Windows; static musl Linux artifact |
| Industry verticals | finance, healthcare, government/defense, telecom, industrial/OT, automotive, aerospace, retail, cloud, SMB, education |
| Deployment forms | CLI binary, container, OS package, CI action, daemon, embedded library, air-gapped appliance |
| Evidence imports | PCAP, CBOM, SBOM, JSON, CSV, third-party scan results |
| Integration surfaces | SIEM, SOAR, GRC, CMDB, ASM, CSPM, SBOM/CBOM platforms, ticketing, webhooks |
| Polite scanning | per-host and global rate limits, concurrency caps, backoff |
| Deterministic reporting | stable IDs, sorted output, reproducible serials for CI |

`serve` mode is a single-tenant control API for automation. Multi-tenant SaaS
orchestration, billing, and user management are deployment concerns outside the
binary.

### 4.4 Universal surface matrix

| Surface | What is ingested | Capability |
|---|---|---|
| Live network | TCP, UDP, ICMP-derived reachability, proxies, IPv4/IPv6 | discovery, handshake, extraction, validation |
| Live host | filesystem, configs, trust stores, keystores, package manifests | local inventory and validation |
| Offline artifacts | certificates, keys, bundles, CSR, CRL, OCSP, OpenPGP, S/MIME, JOSE, COSE | parse, inventory, verify |
| Software supply chain | SBOM, CBOM, lockfiles, container images, package repositories, IaC | import, normalize, inventory |
| Code signing | Authenticode, Apple code signing, GPG, Sigstore, package signatures | verify, inventory, anomaly detection |
| Cloud/IaC | Terraform, CloudFormation, Kubernetes, Helm, service configs | static crypto policy audit |
| Imported evidence | PCAP/pcapng, scan results, vendor exports, audit dumps | replay, extract, merge |
| Hardware exports | HSM/TPM/smart-card certificates, keys, configs, logs | import, inventory, validation |
| Non-IP captures | serial, CAN, BLE, Zigbee, NFC, proprietary bus captures | import, inventory |
| Language ecosystems | C/C++, Rust, Go, Java/Kotlin, .NET, Python, JS/TS, PHP, Ruby, Swift, COBOL | source/binary crypto API inventory |
| Declarative protocols | new wire formats described by the protocol description layer | detect, probe, extract within descriptor limits |

### 4.5 Integration matrix

| Direction | Formats and channels |
|---|---|
| Import | CycloneDX CBOM/SBOM, SPDX, SARIF, JSON, CSV, PCAP, vendor scan exports |
| Export | CycloneDX 1.6/1.7 CBOM, SARIF 2.1.0, JSON, HTML, CSV, diff reports |
| CI/CD | deterministic exit codes, baseline comparison, pipeline artifacts |
| Security operations | SIEM/SOAR JSON, syslog, webhook, local API |
| Governance | GRC/CMDB/ASM mappings, policy evidence packages |
| Supply chain | SBOM/CBOM platform ingestion, signed evidence bundles |
| Automation | `serve` API, shard manifests, merge, scheduled daemon runs |

The integration registry is data-driven: adding an emitter or importer is a
module plus contract tests, not a new binary.

### 4.6 Deployment target matrix

| Target | Support |
|---|---|
| Linux glibc | x86_64, aarch64, armv7, ppc64le, s390x |
| Linux musl | static x86_64, aarch64, armv7 |
| macOS | x86_64, aarch64 |
| Windows | x86_64, aarch64 |
| Containers | scratch/distroless-compatible static binary |
| Air-gapped appliances | full offline policy and schema data |
| Embedded Linux / IoT gateways | cross-compiled std targets, bounded memory profile |
| Bare-metal / RTOS | imported captures and artifacts only; no live adapter |
| Mainframe / non-x86 enterprise | native target where std supports it, otherwise imported evidence |

Crypto implementations are tested on every supported architecture; constant-time
behavior is architecture-sensitive and cannot be assumed from x86_64 results.

### 4.7 Language registry

| Group | Initial packs |
|---|---|
| Systems | C, C++, Rust, Go, Zig, Ada, Fortran, COBOL |
| JVM | Java, Kotlin, Scala, Groovy, Clojure |
| .NET | C#, F#, VB.NET |
| Dynamic | Python, Ruby, PHP, Perl, Lua, JavaScript, TypeScript |
| Functional | Haskell, OCaml, Elixir, Erlang, Scheme |
| Mobile | Swift, Objective-C, Dart, Kotlin |
| Automation | Bash, PowerShell, SQL, HCL/Terraform, YAML/Kubernetes, XML/JSON/TOML configs |
| Binary/package | ELF, PE, Mach-O, JAR/WAR, NuGet, npm, Python wheels, Go/Rust binaries |
| Extension | Any new language or package format through the language registry |

Source analysis is heuristic and confidence-labeled; binary analysis uses
constant, import, symbol, and method-reference inventory, not decompilation.
Language packs never execute target code.

## 5. Architecture

```text
┌─────────────────────────────────────────────────────────────────────┐
│ ops: CLI, config, modes, scheduler, scope guard, proxy, secrets     │
├─────────────────────────────────────────────────────────────────────┤
│ surface adapters: live network, live host, offline artifacts,       │
│                   supply chain, captures, imports, integrations     │
├─────────────────────────────────────────────────────────────────────┤
│ discovery: target expansion, CIDR, port sweep, fingerprint, detect  │
├─────────────────────────────────────────────────────────────────────┤
│ protocol engines: TLS, DTLS, QUIC, SSH, IKE, DNS, STARTTLS, HTTP,   │
│                   OT/IoT, telecom, messaging, storage, artifacts   │
├─────────────────────────────────────────────────────────────────────┤
│ crypto core: hashes, MAC, KDF, AEAD, ciphers, bigint, ECC, RSA,     │
│              EdDSA, DSA, PQC, signatures, constant-time utilities   │
├─────────────────────────────────────────────────────────────────────┤
│ x509/pkix: DER, names, extensions, path building, trust, revocation │
├─────────────────────────────────────────────────────────────────────┤
│ foundation: bytes, limits, errors, time, entropy, encoding, output  │
├─────────────────────────────────────────────────────────────────────┤
│ inventory -> policy/risk -> report -> integrations                  │
└─────────────────────────────────────────────────────────────────────┘
```

### 5.1 Protocol engine contract

Every protocol engine implements the same shape:

- **Capabilities** — discovery, inventory, handshake, extraction, validation.
- **Detect** — bounded fingerprint from a connection or datagram.
- **Probe** — drive a bounded state machine to the deepest supported stage.
- **Validate** — hand observations to PKIX, host-key, DNSSEC, or signature
  validators.
- **Report** — emit typed observations with evidence and confidence.

Transports are abstracted over TCP, UDP, proxy tunnels, and nested TLS. Every
read, write, datagram, and state transition is bounded by the target deadline
and a maximum step count. No engine owns global state.

#### Universal surfaces

A surface adapter turns any evidence source into the same observation stream:

- **Live network** — TCP/UDP probes, proxies, capture replay.
- **Live host** — filesystem walkers, config parsers, trust-store readers.
- **Artifacts** — certificate/key/bundle parsers.
- **Supply chain** — SBOM/CBOM, lockfiles, container layers, package manifests,
  IaC, code-signing verification.
- **Imports** — PCAP/pcapng, vendor scan results, signed evidence bundles.
- **Hardware/non-IP exports** — certificates, keys, configs, bus captures.

Adapters may only produce typed observations. They never call the network
unless they are the live-network adapter, and they never bypass caps or the
scope guard.

#### Declarative extension model

"Everything" is achievable only if adding a new protocol is additive:

- **Protocol description layer (PDL)** — declarative descriptors for common
  wire patterns: transport, framing, TLV/field maps, message sequences, state
  transitions, algorithm registries, certificate locations, and extraction
  paths. The interpreter is bounded, non-Turing-complete, and cannot execute
  arbitrary code.
- **Compiled adapters** — complex protocols (TLS, QUIC, SSH, IKE, DNSSEC,
  PKIX) are safe-Rust modules behind the same capability contract.
- **Import/export adapters** — any third-party tool can supply CBOM/SBOM/JSON/
  CSV/PCAP evidence for normalization and merge.
- **Policy packs** — standards and organizational rules are data, not code.
- **Emitters** — every output format is a module behind a common sink contract.

No dynamic native plugins: safe Rust has no stable ABI, and zero-FFI forbids
loading native code. Extensions are compiled in, declared in PDL, or supplied
as evidence. This is a safety property, not a limitation on coverage.

### 5.2 Crypto core

The zero-dependency rule means the crypto core is implemented in this project:

- Hashes: SHA-1 (legacy verification only), SHA-224/256/384/512, SHA-3, SHAKE,
  BLAKE2, MD5 (legacy classification only).
- MAC/KDF: HMAC, KMAC, HKDF, TLS 1.2 PRF, TLS 1.3 key schedule, SSH KDF, QUIC
  key derivation.
- AEAD/ciphers: AES-128/192/256 GCM/CCM/CBC/CTR, ChaCha20-Poly1305, 3DES and
  RC4 legacy classification, Camellia/ARIA/SM4 as required by the suite
  registry.
- Big integers and modular arithmetic with constant-time paths for secret data.
- ECC: P-256, P-384, P-521, X25519, X448, Ed25519, Ed448.
- RSA: PKCS#1 v1.5 and PSS verification/signing for mTLS; key parsing.
- PQC: ML-KEM-512/768/1024, ML-DSA-44/65/87, SLH-DSA parameter sets, hybrid
  groups including X25519MLKEM768; FN-DSA where standardized and required.
- Signature verification: RSA, ECDSA, EdDSA, DSA (legacy), ML-DSA, SLH-DSA.
- Known-answer vectors from NIST/RFC/FIPS sources, property tests, differential
  checks, fuzzing, and a timing harness.

Crypto is the highest-risk workstream. It is not allowed to be "good enough for
a demo". Every primitive ships with vectors, negative tests, and review.

### 5.3 X.509 and PKIX

- Full DER/X.509 decoding: all string types, names, SANs, extensions, key
  usages, policies, constraints, algorithms, and public keys.
- Chain building across AIA, cross-signs, and configured intermediates.
- Trust anchors from explicit bundles, OS bundle files, and user-provided
  stores.
- Path validation: signatures, validity, basic constraints, name constraints,
  policies, EKU, key usage, algorithm constraints.
- Revocation: CRL, delta CRL, OCSP, OCSP stapling; soft-fail and hard-fail
  policies.
- Certificate Transparency: SCT parsing and log verification where policy
  requires it.
- Anomaly detection: small/non-standard RSA sizes, exponent 3, ROCA, Debian
  weak keys, shared moduli/primes, weak signature hashes, expired/not-yet-valid
  certificates, duplicate chains.
- Key material inventory for RSA, EC, EdDSA, X25519/X448, ML-DSA, SLH-DSA.

### 5.4 Discovery and scale

- Targets: explicit endpoints, files, IPv4/IPv6 CIDR, port ranges, excludes.
- Discovery pipeline: TCP connect sweep, UDP probes for DTLS/QUIC/IKE/DNS,
  banner and protocol fingerprinting, then deep probe only where indicated.
- Scope guard runs before connect for every resolved address: private,
  loopback, link-local, multicast, unspecified, IPv4-mapped, CGNAT, and ULA
  policies; explicit allowlist and `--allow-private`.
- DNS resolved once, validated, pinned; no hostname re-resolution before
  connect. Proxies receive only validated targets.
- Streaming scheduler: scoped threads with small stacks, bounded job/results
  queues, per-target deadlines, global and per-host rate limits.
- Large scans: shard manifests, checkpoint/resume, idempotent merge, bounded
  result storage, optional spill-free streaming output.
- UDP protocols use per-worker blocking sockets and bounded state machines; no
  async runtime and no unsafe event loop.
- No ICMP, raw sockets, or root requirement.

### 5.5 Entropy and secrets

std exposes no portable CSPRNG API. The platform needs strong randomness for
TLS client randoms, ephemeral keys, RSA-PSS, and mTLS signing.

- Unix: read from `/dev/urandom`.
- Windows: seed an in-house ChaCha20 CSPRNG from the OS-seeded `RandomState`
  plus process/time entropy; documented as best-effort pending external review.
- ECDSA uses deterministic nonces (RFC 6979); EdDSA is deterministic.
- Deterministic RNG is available only in tests and is compile-time/test-gated;
  it is never selectable in production.
- mTLS private keys are read-only, never logged, and handled by dedicated scan
  credentials. Memory zeroization is best-effort in safe Rust and documented.
- Entropy acquisition and side-channel behavior are dedicated release-gate
  items, not assumptions.

### 5.6 Inventory, risk, and standards

- Canonical asset graph: endpoint → protocol session → algorithm → key or
  certificate → policy finding.
- Evidence and confidence on every observation; no inference presented as
  fact.
- Mosca inequality per asset with explicit data shelf-life, migration time, and
  CRQC assumptions.
- PQC readiness: key exchange, authentication, certificate chains, SSH KEX and
  host keys, QUIC, IKE, DNSSEC.
- Policy engine evaluates versioned packs and produces compliance mappings,
  severities, and exit codes.
- Diff engine reports cryptographic drift between scans.

### 5.7 Reporting

- CycloneDX 1.6 and 1.7 CBOM with cryptoProperties, certificates, protocols,
  algorithms, and occurrences.
- SARIF 2.1.0 for code/CI consumers.
- JSON, self-contained HTML (embedded CSS/SVG, no JavaScript, no external
  assets), terminal, and CSV.
- Every emitter uses the contextual encoder boundary. No untrusted string is
  interpolated raw.
- Stable IDs, deterministic ordering, and deterministic serials in CI mode.
- Reports state observation semantics: what was negotiated, what was
  validated, and what was not observable.

### 5.8 Trust boundaries

- Network bytes, DNS responses, banners, certificates, artifacts, and config
  files are hostile until parsed within caps.
- Scope and credentials are operator-controlled but validated.
- Protocol engines never see raw credentials unless the selected scenario
  supplies them.
- Reporters see only the bounded model.
- `serve` mode authenticates callers, binds to localhost by default, limits
  request size, and applies the same scope guard as the CLI.

### 5.9 Certificate visibility

There is no TLS 1.3 certificate limitation in this plan. The TLS engine
completes the handshake, derives handshake traffic keys, decrypts the
Certificate and CertificateVerify messages, and validates the chain. TLS 1.2
and earlier remain supported for legacy endpoints and downgrade analysis.

A completed handshake is still described as an observed scanner session. It is
not proof of how the server behaves for other clients, other SNI values, or
other cipher preferences.

## 6. Module map

```text
core/                       sk3w3r-core: #![no_std], no allocation
  src/
    lib.rs
    foundation/
      bytes.rs              bounded readers/writers over &[u8]
      limits.rs             every cap in one place
      error.rs              error taxonomy
      encoding.rs           hex, base64, PEM, percent, IDN policy
      time.rs               calendar math; no clock access
    crypto/
      hash.rs, mac.rs, kdf.rs, aead.rs, cipher.rs
      bigint.rs, ecc.rs, rsa.rs, dsa.rs, eddsa.rs, pqc.rs
      ct.rs                 constant-time utilities
      kats.rs               embedded known-answer vectors
    wire/
      tls/                  record, handshake, key schedule, client, server parser
      dtls/                 datagram record and handshake engine
      quic/                 packets, frames, crypto, transport, HTTP/3 ALPN
      ssh/                  transport, KEX, host keys, algorithms
      ike/                  IKEv1/v2 headers, payloads, proposals
      dns/                  DNS, DNSSEC, DoT, DoH, DoQ
      starttls.rs           protocol state machines
      http.rs               minimal HTTP client for AIA/OCSP/DoH/CT
    x509/
      der.rs, oid.rs, name.rs, extensions.rs, spki.rs
      path.rs, trust.rs, revocation.rs, ct.rs, anomalies.rs
    artifacts/
      pem.rs, pkcs.rs, ssh_keys.rs, openpgp.rs, smime.rs
      jose.rs, cose.rs, wireguard.rs
    registry/
      protocols.rs, surfaces.rs, standards.rs, languages.rs, integrations.rs
      pdl.rs                declarative protocol descriptor interpreter
src/                        sk3w3r: std host
  main.rs
  foundation/
    entropy.rs              platform entropy, CSPRNG
    archive.rs              tar, gzip/DEFLATE, bounded extraction
    sanitize.rs             HTML, JSON, SARIF, terminal, CSV encoders
  ops/
    cli.rs, config.rs, modes.rs, scheduler.rs, scope.rs
    proxy.rs, serve.rs, checkpoint.rs
  surfaces/
    network.rs, host.rs, supply.rs, capture.rs, import.rs
  supply/
    sbom.rs, cbom_import.rs, manifests.rs, containers.rs
    codesign.rs, iac.rs
  languages/
    systems.rs, jvm.rs, dotnet.rs, dynamic.rs, functional.rs
    mobile.rs, automation.rs, binary.rs, config.rs
  imports/
    cyclonedx.rs, spdx.rs, sarif.rs, pcap.rs, json.rs, csv.rs
  integrations/
    webhook.rs, syslog.rs, api.rs
  discovery/
    target.rs, portscan.rs, detect.rs
  inventory/
    model.rs, normalize.rs
  policy/
    registry.rs, mosca.rs, severity.rs, packs/
  report/
    json.rs, cyclonedx.rs, sarif.rs, html.rs, terminal.rs, csv.rs, diff.rs
tests/                      host integration and hostile-server tests
verify/                     optional external-tool workspace; NOT a release member
```

Dependency direction:

- `sk3w3r-core` uses only `core`; it has no `std`, no `alloc`, no I/O,
  clocks, threads, files, or globals.
- The host crate depends on the core; the core never depends on the host.
- Host surfaces, discovery, and ops normalize evidence into typed observations;
  they never bypass the scope guard or resource caps.
- `wire`, `x509`, and `artifacts` parse borrowed bytes; extracted strings are
  copied only by the bounded host model.
- `inventory`, `policy`, and `report` see only typed observations.
- `registry` is data plus descriptors; it never executes untrusted code.
- The release workspace has no external crates. `verify/` is excluded and may
  use external tooling.

## 7. Delivery program

Workstreams are parallelizable. Their ordering is dependency order, not scope
reduction.

| Workstream | Content | Depends on | Exit gate |
|---|---|---|---|
| **P0 Foundation and governance** | Workspace split (`sk3w3r-core` + `sk3w3r`), lint wall, no_std core skeleton, release profile, limits, errors, encoding, sanitize, registries v0, testkit, CI, ADRs | — | Zero external deps; no unsafe; core has no std/alloc; strict clippy passes; hostile-string tests; registry format frozen |
| **P1 Crypto core A** | SHA-1/2/3, SHAKE, HMAC, HKDF, TLS/QUIC/SSH KDFs, AES-GCM/CCM, ChaCha20-Poly1305, X25519, entropy, constant-time utilities | P0 | NIST/RFC KATs; negative tests; timing harness; fuzz clean |
| **P2 Crypto core B** | Bigint, RSA, DSA, ECDSA, EdDSA, X448, P-256/384/521, ML-KEM, ML-DSA, SLH-DSA, hybrid groups | P1 | Full KAT matrix; cross-checks; side-channel review; internal audit plan |
| **P3 TLS/DTLS and PKIX** | TLS 1.0-1.3, DTLS 1.0/1.2/1.3, full handshakes, certificate decryption, X.509, path building, trust, revocation, CT, anomalies | P1, P2 | Handshake interoperability; PKITS-style suite; certificate extraction on TLS 1.3; no panics |
| **P4 Protocol matrix A** | SSH 2.0, all STARTTLS families, DNS/DNSSEC/DoT/DoH/DoQ, IKEv1/v2, HTTP client, service fingerprints | P3 | Each protocol's inventory/handshake/validation tests green |
| **P5 Protocol matrix B** | QUIC v1/v2, HTTP/3, DTLS integration, discovery, port sweeps, CIDR, protocol detection | P3, P4 | QUIC handshake and certificate; UDP hostile suite; discovery correctness |
| **P6 Universal surfaces** | Artifacts, local host, HSM/TPM exports, PCAP/non-IP captures, third-party imports, PDL descriptors, integration adapters | P3-P5 | Every surface matrix row ingests and normalizes; hostile archive/capture corpus; no scope bypass |
| **P7 Supply chain and languages** | SBOM/CBOM, package manifests, container images, IaC, code signing, source/binary crypto inventory across language packs | P3, P6 | Archive bombs contained; language pack fixtures; signed-artifact verification; import/export round-trip |
| **P8 Risk, policy, reporting** | Mosca, PQC scoring, standards packs, CycloneDX, SARIF, HTML, JSON, CSV, diff | P3-P7 | All emitters escaped; schema review; deterministic output; policy pack tests |
| **P9 Ops, scale, platforms, integrations** | Modes, daemon/API, proxies, mTLS, checkpoint/shard/merge, cross-platform builds, webhooks/SIEM, performance | P0-P8 | All scenario and integration rows pass; large-scan soak; cross-platform CI |
| **P10 Verification and release** | Full hostile suite, long fuzz, internal crypto and side-channel audit, performance, docs, reproducible build | All | Universal matrix green; audit findings closed; release checklist signed |

### Program estimate

This is a universal platform program, not a scanner:

- **Order of magnitude:** 60-90 engineer-months for the universal matrix,
  including the no_std core, universal surfaces, supply chain, and language
  packs.
- **Team assumption for a 24-30 month program:** 8-10 engineers, including at
  least two cryptography specialists, one PKIX specialist, one protocol
  engineer, one supply-chain/language engineer, one platform/scale engineer,
  and one QA/fuzzing/formal-methods engineer.
- **Solo:** realistically 6-10 years. That is the cost of implementing TLS 1.3,
  QUIC, SSH, IKE, DNSSEC, PKIX, a no_std crypto suite, container/archive
  parsing, language packs, supply-chain analysis, and formal verification
  harnesses from scratch in safe Rust with no dependencies.
- **Critical path:** crypto core → TLS/DTLS + PKIX → protocol matrix → universal
  surfaces and supply chain → full verification.

No calendar promise is made until staffing is known. Each phase is usable on
its own, but the universal-scope release requires every registry row to be
green. There are no partial-release exemptions.

## 8. Verification and quality

- **Known-answer tests:** NIST CAVP/ACVP vectors, FIPS 203/204/205 vectors, RFC
  vectors, and project-generated edge vectors for every primitive.
- **Formal verification:** Kani harnesses for panic freedom, bounds, and
  overflow in core parsers/crypto; Creusot contracts for selected invariants;
  mutation testing to detect weak tests. Formal results are harness-scoped, not
  blanket proofs.
- **Strict lint gate:** fmt, full clippy wall, rustdoc, missing docs, no unsafe,
  no std/alloc in core, no external crates, release profile build.
- **Protocol conformance:** RFC test vectors, scripted servers, state-machine
  transition tests, malformed-message suites.
- **PKIX conformance:** path validation, name constraints, policies, cross-signs,
  revocation, CT, and hostile chain corpora.
- **Differential testing:** optional offline comparison against system
  OpenSSL/OpenSSH/curl during development; the product never links or invokes
  them.
- **Fuzzing:** every parser and state machine, with deterministic seeds and
  regression promotion. 24 h+ per target before release. Optional coverage-guided
  fuzzing runs out of tree.
- **Hostile servers:** std-only scripted TCP/UDP servers for TLS, DTLS, QUIC,
  SSH, IKE, DNS, STARTTLS, HTTP, and artifact inputs.
- **Universal surface conformance:** archive/container bombs, path traversal,
  symlink attacks, PCAP malformed records, import provenance, and PDL bounds.
- **Language pack fixtures:** per-language crypto API corpora, binary detection
  samples, false-positive/false-negative tracking, and confidence labels.
- **Integration contracts:** import/export round-trip, CBOM/SARIF schema
  validation, webhook/API contract tests, shard/merge idempotence.
- **Timing/side channels:** dudect-style statistical harness and constant-time
  review for secret-dependent crypto paths; internal audit.
- **Coverage and mutations:** security-critical decision coverage, not a naive
  line-coverage target; mutation score thresholds for parsers, policy, and
  encoders.
- **Scale tests:** CIDR discovery, shards, checkpoint/resume, memory ceilings,
  file-descriptor ceilings, rate-limit accuracy.
- **Cross-platform:** Linux, macOS, Windows; static musl Linux artifact; x86_64,
  aarch64, armv7, and enterprise targets where std supports them.
- **Supply chain:** no external crates, no unsafe, no build scripts, local path
  core only, reproducible builds, signed release artifacts.
- **Internal audit:** in-repository cryptography and protocol review before the
  universal-scope release. No certification claim is made.

## 9. Security and authorization

### Scope guard

- Authorization file: allowed/denied CIDRs, hosts, ports, and exclusions.
- Private, loopback, link-local, multicast, unspecified, CGNAT, ULA, and
  IPv4-mapped ranges are blocked unless explicitly allowed.
- DNS resolved once, all addresses validated, pinned to `SocketAddr`.
- Proxies receive only validated endpoints; no DNS rebinding through a proxy.
- Global and per-host rate limits; configurable politeness; backoff.
- `serve` mode: token authentication, localhost bind by default, request size
  and concurrency caps, same scope guard.
- Discovery requires an explicit authorized range; no implicit internet sweep.

### Data handling

- No application payload capture. Only handshake metadata, certificates,
  public keys, and explicitly imported evidence.
- No private key material in the model or reports; mTLS keys never leave the
  credential path.
- Configurable retention, redaction of certificate subject fields, and
  evidence minimization for privacy-regulated environments.
- Signed evidence bundles and deterministic output for regulated workflows.
- Imported evidence is labeled by provenance and confidence; it is never mixed
  with directly observed evidence without attribution.

### Red-team matrix

| Attack class | Required defense | Proof |
|---|---|---|
| TLS record/handshake bombs, HRR loops, oversized key shares | Bounded framing, one HRR, message caps, step caps | Scripted servers + fuzz |
| QUIC packet/frame bombs, version negotiation loops, amplification, stateless resets | Datagram caps, frame caps, version allowlist, no amplification | Scripted UDP servers + fuzz |
| SSH packet bombs, KEXINIT lists, rekey loops, compression bombs | Packet caps, list caps, rekey limit, no decompression before caps | Scripted SSH servers + fuzz |
| IKE payload bombs, fragment abuse, proposal floods | Payload caps, fragment caps, SA limits | Scripted IKE servers + fuzz |
| DNS compression loops, huge RRsets, DNSSEC RRSIG bombs | Pointer/depth caps, RR caps, signature caps | Scripted DNS servers + fuzz |
| ASN.1 depth/length bombs | Iterative DER, depth 16, checked arithmetic, element caps | Depth/length corpus + fuzz |
| PKIX path loops, name-constraint abuse, policy bombs | Iterative path building, path length cap, visited set | PKIX hostile corpus |
| Slowloris/drip feed | Absolute per-target deadline, per-op timeouts | Timed scripted servers |
| Huge streams | Per-probe caps; stop and close | Stream servers + memory checks |
| SSRF/DNS rebinding | Address policy, resolve-once, pinned connect | Policy matrix + stub resolver |
| Scope bypass via redirects/proxies | No redirects; proxy target validation; no hostname re-resolution | Proxy/scope tests |
| Output injection (HTML/JSON/SARIF/terminal/CSV) | Contextual encoders, no script, CSP, control stripping | Malicious certificate/banner corpus |
| Secret leakage via logs/reports | No credentials or private keys in the model; redaction tests | Secret-canary tests |
| Serve-mode auth bypass | Token auth, constant-time comparison, request limits | Auth fuzz + integration tests |
| Archive/container bombs, path traversal, symlinks | Hard caps on entries, sizes, depth; no extraction outside a virtual path; no symlink following | Archive bomb corpus |
| Malicious PCAP/imported evidence | Bounded records, no code execution, provenance metadata, schema validation | PCAP/import fuzz |
| Poisoned third-party scan results | Import provenance, confidence labels, separate imported vs observed evidence | Merge/import tests |
| Source/binary language pack abuse | File size/line/parser caps, no code execution, per-pack budgets | Language fixtures + fuzz |
| PDL descriptor abuse | Non-Turing-complete interpreter, step/loop/memory caps, no file/network access | Descriptor fuzz |
| Code-signing/version spoofing | Verify signatures and chain/trust where required; mark unverified evidence | Signed-artifact tests |
| Crypto misuse/side channels | Constant-time paths, KATs, timing harness, internal audit | Audit report |
| Supply-chain compromise | Zero dependencies, no build scripts, reproducible builds | CI audit |

## 10. Protocol and standards governance

- Registries are embedded, versioned data compiled with `include_str!`; no
  build scripts and no hidden network fetches.
- Protocol, surface, standards, language, and integration registries share one
  versioning scheme and one coverage-status vocabulary.
- IANA codepoint tables are updated with each registry release.
- Policy packs carry a version, source references, and test vectors.
- Coverage status is explicit per row: implemented, tested, verified,
  unsupported-by-standard, or requires-credentials. "Unsupported" is not a
  permanent state for a matrix row; it is a tracked gap.
- Extension process: capability declaration, engine or PDL implementation, KATs,
  hostile fixtures, fuzzing, policy mapping, documentation, and release gate.
- PDL descriptors are reviewed like code: bounds, extraction paths, and error
  behavior are part of the test suite.
- Deprecations are reported, not removed silently.

## 11. Risks

- **Crypto from scratch** — correctness and side channels are the dominant
  risk. Mitigation: limited client-side scope, KATs, fuzzing, timing harness,
  internal audit. This is unavoidable under zero dependencies.
- **Local core dependency vs empty manifest** — the no_std core requires a
  local path dependency. It is not third-party, but it is not literally an
  empty `[dependencies]`. If the literal rule wins, the no_std core must be
  dropped. Decision needed.
- **no_std/no-alloc core** — fixed buffers and borrowed views constrain API
  design and increase implementation effort; large crypto/TLS code must avoid
  hidden allocation. The host owns bounded buffers.
- **Lint churn** — `clippy::nursery` and toolchain updates can introduce new
  failures. Pin the lint toolchain; review upgrades as changes.
- **Verification tooling vs zero dependencies** — Kani, Creusot, fuzzing,
  Proptest, Loom, and coverage tools are external. Keep them out of the release
  workspace; if even dev-time crates are forbidden, in-tree harnesses are the
  only mandatory gate and the tools are advisory.
- **Fail-stop release** — `panic = "abort"` means one panic kills the process.
  The no-panic guarantee must be earned through lints, proofs, fuzzing, and
  tests, not recovered at runtime.
- **Hardware fences** — LFENCE/assembly is impossible under `forbid(unsafe_code)`
  and architecture-specific. Side-channel protection relies on constant-time
  code, isolation, and external review.
- **Coverage illusion** — 100% line coverage is not 100% path coverage; use
  decision coverage, KATs, mutation testing, and proofs.
- **Ferrocene scope** — a qualified toolchain is not product certification and
  does not guarantee microcode correctness.
- **Unbounded "everything"** — mitigated by the six-registry contract and
  extension process; coverage is explicit and tracked.
- **Hardware and non-IP buses** — zero-FFI blocks live device access. Coverage
  is through exported certificates, keys, configs, and captures. Direct live
  access would require breaking the zero-FFI constraint.
- **Proprietary protocols** — PDL covers simple wire formats; complex
  proprietary protocols require compiled adapters or imported evidence. The
  registry tracks them explicitly.
- **Full PKIX complexity** — path building, policies, constraints, revocation,
  and CT are large; treat as a specialist workstream.
- **QUIC/HTTP3** — UDP state machines, loss recovery, and amplification
  defenses are substantial.
- **IKE/authentication protocols** — full validation may require credentials
  the scanner does not have; observation depth is reported honestly.
- **Source/binary language packs** — parser breadth, false positives, and build
  system diversity are a large, ongoing effort; confidence labels are mandatory.
- **Archive/container parsing** — decompression and filesystem formats are
  attack surfaces; strict caps and no extraction outside virtual paths.
- **Imported evidence trust** — third-party data can be poisoned; provenance and
  confidence are first-class fields.
- **PDL expressiveness** — a safe declarative language cannot cover every
  protocol; complex cases stay compiled modules.
- **Entropy on Windows** — std-only entropy is constrained; dedicated spike and
  external review.
- **Scale with std threads** — no async runtime; thread stacks, UDP sockets, and
  FD limits must be tuned and tested.
- **Certification claims** — FIPS 140-3 mapping is not certification; no
  compliance guarantee without formal evaluation.
- **Team and timeline** — the universal matrix is a multi-year program.
- **Legal/authorization** — mass discovery and daemon modes increase abuse
  potential; scope guard and authorized-use policy are mandatory.

## 12. Definition of Done — universal scope

- Every protocol matrix row is implemented and passes inventory, handshake,
  extraction, and validation gates where applicable.
- Every standards pack has passing conformance tests and report mappings.
- Every surface, scenario, language, integration, and deployment target matrix
  row is exercised in CI or release soaks.
- Full TLS 1.3 and QUIC certificate extraction works through completed
  handshakes.
- Full PKIX validation, revocation, and CT policies behave as specified.
- `sk3w3r-core` is `#![no_std]`, allocation-free, and passes the Level 2
  isolation lints; the host uses std only for OS capabilities.
- The full clippy wall (`all`, `pedantic`, `nursery`, `cargo`, panic, cast,
  float, inline, exhaustive) passes with zero warnings; all allows are
  documented and test-scoped.
- `panic = "abort"`, fat LTO, one codegen unit, stripping, and overflow checks
  are active in the release profile; `release-debug` is available for
  diagnostics.
- Formal, fuzz, mutation, timing, and hostile-input evidence is recorded for
  every security-critical module; no naive coverage target substitutes for it.
- The release workspace has no external crates; only the local path core is
  present. Optional verification tools are out of tree and never shipped.
- SSH host keys, IKE proposals, DNSSEC chains, OT/IoT protocols, telecom
  protocols, and all STARTTLS families are inventoried and validated.
- Supply-chain, container, IaC, code-signing, language-pack, hardware-export,
  and non-IP capture surfaces ingest, normalize, and report with provenance.
- Discovery, CIDR, port sweeps, sharding, checkpoint/resume, and merge work at
  scale with bounded memory.
- Offline artifact and local config audit work without network access.
- Import/export round-trips preserve evidence and confidence; every emitter is
  injection-safe and schema-valid.
- Zero Cargo dependencies, zero unsafe, no `build.rs`, no proc macros, no FFI.
- No panic, abort, or OOM across the full hostile suite and long fuzz runs.
- Internal crypto/protocol audit has no open critical or high findings.
- Reproducible cross-platform release artifacts and complete documentation.

## 13. First 90 days

1. Ratify protocol, standards, surface, scenario, language, and integration
   registries v0; write the authorization/scope model and architecture decision
   records.
2. Implement P0 foundation: workspace split with `sk3w3r-core` (`no_std`,
   no alloc) and the std host, strict lint wall, release profile, limits,
   errors, encoding, archive bounds, sanitize, testkit, offline CI, and
   supply-chain gates.
3. Implement P1 first slice in core: SHA-256/384/512, HMAC, HKDF, AES-GCM,
   ChaCha20-Poly1305, X25519, constant-time utilities, and entropy at the host
   boundary, all with KATs.
4. Build the TLS 1.3 integration slice: ClientHello, ServerHello, key schedule,
   record decryption, and Certificate extraction against a scripted local
   server. No PKIX yet; no fake results.
5. Stand up the Kani harness for length math and parser bounds; run the timing
   and fuzz harnesses on the first hostile corpus.
6. Define the PDL v0 schema and the universal observation model; prove it with
   one simple non-TLS protocol descriptor.
7. Define the SBOM/CBOM import model, language-pack contract, and container/
   archive extraction policy.
8. Define the internal crypto and side-channel review plan and audit scope.
