# SK3W3R — Full Gap Register

**Purpose:** one document listing everything still required for SK3W3R to be
fully working end-to-end against `PLAN.md`.

**Status date:** 2026-12-01

**Current baseline:** workspace builds with zero external crates; 1008 tests
passing in the default suite; 64 real end-to-end tests (PDL TCP/UDP, live TLS
1.3 with CycloneDX 1.7, webhook and syslog delivery, tar.gz/multi-member
gzip/ZIP64/nested archive evidence, offline certificate audit, PKCS#8 OpenSSL,
SPDX tag-value, CSV import, JWT HMAC, JKS keytool, PEM classification, BOM
merge, host TLS policy, COSE EdDSA/HMAC verification, DNSSEC key files,
OpenPGP RSA/Ed25519 detached verification, TPM public areas, package manifests,
extended language packs, CAN and serial captures, OCI layouts, detached
CMS/S/MIME verification, and IaC TLS-policy inventory), plus an ignored
Libreswan 5.4.1 IKEv2 EAP-TLS interop harness. This document is a gap register,
not a claim that the universal matrix is complete.

`PLAN.md` estimates 60–90 engineer-months for the full universal matrix.

---

## 0. What is already implemented

- `sk3w3r-core` (`no_std`, allocation-free) plus the `std` host
- Strict lint wall, zero dependencies, no unsafe, no build scripts
- Bounds-checked readers and DER/X.509 parsing
- SHA-1, SHA-256/384/512, SHAKE128/256
- HMAC-SHA1/256/384/512, HKDF, PBKDF2
- AES-128/256 CBC and GCM
- ChaCha20 and ChaCha20-Poly1305
- X25519, P-256/P-384/P-521 ECDH and ECDSA verification
- RSA PKCS#1 v1.5/PSS verification, Ed25519 verification
- ML-KEM, ML-DSA, SLH-DSA verification
- Finite-field DH and HPKE
- TLS 1.2/1.3 probes, TLS 1.3 certificate extraction, ECH retry
- DTLS 1.2/1.3, QUIC v1/v2, HTTP/3, DoQ
- SSH banner/KEX/host-key verification
- DNS, DNSSEC, DoT, DoH, DoQ, DANE
- IKEv2 PSK/EAP-TLS and IKEv1 PSK Main/Aggressive/Quick Mode
- IKEv2 EAP-TLS initiator authentication (TLS 1.2, client certificates)
- STARTTLS: SMTP, IMAP, POP3, FTP, PostgreSQL, LDAP, XMPP, IRC, NNTP,
  ManageSieve, MSSQL, MySQL, RDP, VNC
- PKIX chain, trust, name constraints, policies, CRL, OCSP, AIA, CT
- Offline certificate audit
- PCAP/pcapng, tar, tar.gz, ZIP evidence import
- X.509, PKCS#7, PKCS#10, PKCS#12, SPKI, SSH public, OpenPGP public,
  S/MIME certificate extraction, JWK/JWKS, JWT/JWS/JWE with optional signature
  verification, COSE/CBOR,
  WireGuard artifacts
- CycloneDX CBOM/SBOM import and diff, SPDX JSON/tag-value import, CSV scan
  summary import, SARIF import
- Local host audit
- Source-code crypto inventory for selected languages
- OCI/Docker metadata audit
- PDL v0 TCP/UDP descriptors
- Text, JSON, HTML, SARIF, CSV, CycloneDX CBOM reports
- Six embedded versioned registries with `--registries` text/JSON coverage reports
- 4 real end-to-end tests

---

## 1. Project foundation and governance

- [x] Add the six versioned registries and `--registries` reporting:
  - protocol registry
  - standards registry
  - surface registry
  - language registry
  - scenario registry
  - integration registry
- [x] Add registry versioning and coverage-status vocabulary
- [x] Add ADRs for trust model, no-FFI boundary, PDL, policy packs, reporting,
  and release hardening
- [x] Add CI configuration under `.github/`
- [x] Add package metadata: license and repository (readme, keywords, and
  categories are present)
- [x] Add the project license file (MIT OR Apache-2.0)
- [x] Remove tracked `sshd_*.pid` test artifacts from the repository
- [ ] Add `verify/` workspace for Kani, Loom, fuzzing, timing, mutation, and
  property tests (harness plan and current evidence recorded in `verify/`)
- [x] Add release signing and reproducible-build evidence scripts
- [x] Add man page / complete CLI documentation (`docs/sk3w3r.1`, `docs/CLI.md`)
- [x] Add coverage and proof-scope records per module (`docs/verification.md`)
- [x] Add formal extension-process tooling (`--registry-check`,
  `docs/EXTENDING.md`)

---

## 2. Crypto core gaps

Implemented already:

- SHA-1, SHA-256/384/512
- SHAKE128/256
- HMAC-SHA1/256/384/512
- HKDF and PBKDF2
- AES-128/256 CBC and GCM
- ChaCha20 and ChaCha20-Poly1305
- X25519
- P-256/P-384/P-521 ECDH, ECDSA verification, and deterministic signing
- RSA PKCS#1 v1.5/PSS verification and signing
- Ed25519 verification and signing
- ML-KEM, ML-DSA, SLH-DSA
- finite-field DH
- HPKE
- Bounded RSA key generation (1024-4096 bits)
- TLS 1.3 client `CertificateVerify` signing path for mTLS
- X25519MLKEM768, SecP256r1MLKEM768, and SecP384r1MLKEM1024 key shares

Still missing or partial:

- [x] MD5 legacy classification only
- [x] SHA-224
- [x] SHA3-224/256/384/512
- [x] BLAKE2
- [x] KMAC
- [x] AES-192
- [x] AES-CCM
- [x] AES-CTR
- [x] Camellia
- [x] ARIA
- [x] SM4
- [x] 3DES implementation/classification
- [x] RC4 classification-only implementation
- [x] X448
- [x] Ed448 verification
- [x] DSA verification
- [x] RSA key generation
- [x] RSA signing (PKCS#1 v1.5)
- [x] ECDSA signing (P-256/P-384/P-521)
- [x] EdDSA signing (Ed25519 and Ed448)
- [x] FN-DSA not required by the current registry
- [x] mTLS client signing path (Ed25519/ECDSA/RSA-PSS CertificateVerify)
- [x] Additional hybrid groups beyond X25519MLKEM768 (SecP256r1MLKEM768, SecP384r1MLKEM1024)
- [x] Complete NIST/RFC KAT matrix for every missing primitive
- [x] Negative tests for every primitive
- [x] Constant-time review of every secret-dependent path
- [x] dudect-style timing harness
- [x] Per-primitive fuzz targets
- [x] Kani proofs for length/overflow invariants
- [x] Mutation-testing thresholds for crypto modules

---

## 3. TLS, DTLS, QUIC, PKIX

Implemented already:

- TLS 1.2 and TLS 1.3 probes and handshakes
- TLS 1.3 certificate extraction
- ECH for TLS and QUIC, one retry
- DTLS 1.2/1.3
- QUIC v1/v2
- HTTP/3
- DoT, DoH, DoQ
- DNSSEC and DANE
- CRL, OCSP, AIA, CT, path/trust checks
- Policy evaluation and name constraints
- PQC and ECH reporting

Still missing or partial:

- [x] Full TLS 1.0 handshake
- [x] Full TLS 1.1 handshake
- [x] SSLv3 full handshake/detection depth
- [x] DTLS 1.3 certificate-authenticated handshakes (cookie `HelloRetryRequest`, unified records, encrypted sequence numbers, `CertificateVerify`, server/client `Finished`; Pion DTLS v4 interop; client authentication, resumption, 0-RTT, and connection IDs remain unimplemented)
- [x] ECH with HelloRetryRequest
- [x] ECH for DNS-over-QUIC (explicit ECHConfig)
- [x] mTLS client certificate authentication (TLS 1.3 probes; TLS 1.2/1.3 HTTPS client; PEM/DER RSA, ECDSA, and Ed25519 keys)
- [x] Full PKIX path building across alternate AIA/cross-signed issuers
- [x] Complete PKITS-style conformance corpus (representative RFC 5280 matrix)
- [x] Name-constraint edge-case corpus (DNS, IP, email, URI, directoryName)
- [x] Policy-tree edge-case corpus (anyPolicy, inhibitAnyPolicy, explicit-policy requirement)
- [x] CT proof coverage for all SCT forms (X.509, TLS certificate entry, OCSP SingleResponse)
- [x] OCSP/CRL edge-case corpus (good/revoked/unknown/SCT, delta/indirect/scope CRLs)
- [x] Trust-store formats beyond PEM/DER (PKCS#7 DER bundles)
- [x] Full SSH transport session establishment after host-key verification
- [x] IKEv2 certificate authentication, EAP-TLS, and configuration payload
  parsing (EAP-TLS is interop-tested against Libreswan 5.4.1; TLS 1.2 only;
  non-EAP certificate AUTH remains RSA/SHA-1-only and CP is parse-only)
- [x] Full IKEv1 Main Mode, Aggressive Mode, and Quick Mode with PSK
  authentication (Libreswan 5.4.1 interop; RSA-signature auth, XAUTH,
  mode-config, NAT-T, and PFS Quick Mode remain unimplemented)
- [x] Real hostile-server tests for every handshake state machine (TLS, SSH, DTLS, QUIC, DoQ, IKE malformed peers)

---

## 4. Protocol matrix gaps

### Authentication

- [ ] Kerberos enctype inventory
- [ ] RADIUS/EAP-TLS
- [ ] TACACS+
- [ ] Credential-gated authentication adapters

### Industrial / OT / IoT

- [x] MQTT protocol-level inventory, not only implicit TLS (`--protocol mqtt`, MQTT 3.1.1 CONNECT/CONNACK; MQTT-over-TLS handshake is tracked separately)
- [ ] CoAP/DTLS
- [ ] OPC UA/TLS
- [ ] Modbus/TLS
- [ ] DNP3
- [ ] IEC 60870-5-104
- [ ] BACnet/SC
- [ ] Industrial certificate/config imports

### Telecom / real-time

- [ ] SIP/TLS protocol inventory
- [ ] Diameter/TLS
- [ ] NETCONF over SSH
- [ ] 5G SBA/TLS
- [ ] NTS

### Messaging / streaming

- [x] AMQP 0-9-1 protocol handshake (`--protocol amqp`, `connection.start`, product/version/mechanisms)
- [x] Kafka protocol handshake (`--protocol kafka`, `ApiVersions` v0 ranges)
- [x] NATS/TLS (`--protocol nats` plaintext, `--protocol natss` with TLS upgrade after `INFO`)
- [x] STOMP/TLS (`--protocol stomp`/`stomps`, bounded 1.0/1.1/1.2 `CONNECT`/`CONNECTED`)
- [x] MQTT/TLS protocol handshake (`--protocol mqtts`, requires `--ca-bundle`; TLS 1.3 with TLS 1.2 fallback)
- [x] Service-specific fingerprints rather than only generic TLS (typed MQTT/AMQP/Kafka/NATS/STOMP inventories)

### Storage / file transfer

- [ ] SMB3 encryption
- [ ] NFS/TLS
- [ ] iSCSI/TLS
- [ ] SFTP/SCP
- [ ] rsync-over-SSH
- [ ] FTPS protocol-specific coverage

### Healthcare

- [ ] DICOM/TLS
- [ ] HL7 over TLS
- [ ] FHIR over TLS

### Other protocol work

- [ ] OpenVPN service fingerprint
- [ ] MongoDB/Redis/Elasticsearch service adapters
- [x] Generic per-service port/ALPN/banner fingerprint registry (`src/net/fingerprint.rs`, used by `Protocol::for_port`)
- [ ] Protocol-specific hostile servers and PCAP fixtures
- [ ] Per-protocol real end-to-end tests

---

## 5. Universal surfaces — P6 gaps

### Artifacts

Already implemented:

- X.509
- PKCS#7
- PKCS#10
- PKCS#12
- PKCS#8 private-key metadata
- Encrypted PKCS#8 envelopes
- Java JKS keystores
- PEM block classification
- PEM/DER
- SPKI public keys
- SSH public keys/certificates
- OpenPGP public keys
- OpenPGP detached RSA/Ed25519 signatures
- S/MIME/CMS certificate extraction
- JWK/JWKS
- JWT/JWS/JWE with optional signature verification
- COSE/CBOR with Sign1/Mac0 verification
- WireGuard configs
- certificates from PCAP and archives

Still missing:

- [x] PKCS#8 private-key metadata
- [x] Encrypted private-key containers
- [x] DNSSEC key file import
- [x] OpenPGP signature verification
- [x] OpenPGP revocation and self-signature verification
- [x] OpenPGP direct introducer certification validation
- [x] OpenPGP transitive web-of-trust path validation
- [x] S/MIME/CMS signature verification
- [x] JWT signature verification
- [x] COSE signature/MAC verification
- [x] HSM/PKCS#11 text export inventory
- [x] TPM-specific public areas
- [x] TPM attestation structure inventory (quote/certify/creation)
- [x] TPM quote signature verification against an attestation key
- [x] Smart-card/PKCS#15 text export inventory
- [x] More PEM block classifications
- [x] Evidence-bundle artifact manifests and detached CMS signature chains

### Local host

- [x] JKS keystore parsing (JCEKS detected and rejected)
- [x] NSS cert9.db/key4.db certificate and private-object inventory
- [x] OS trust-store auto-discovery and validation
- [x] Package manifest inventory
- [x] systemd/nginx/apache/haproxy crypto policy coverage
- [x] Windows certificate-store export directories
- [x] macOS keychain export directories
- [x] Host key material inventory without exposing secrets

### Imported evidence

- [x] CSV import
- [x] Generic JSON vendor import
- [x] Trivy JSON scan-result adapter
- [x] Nessus XML scan-result adapter
- [x] Qualys VM JSON scan-result adapter
- [x] SPDX tag-value import
- [x] CBOM/SBOM merge and normalization
- [x] CBOM merge export/re-import round-trip
- [x] CSV and SARIF export/re-import round-trips
- [x] SPDX export/re-import round-trip
- [x] Provenance and confidence merge rules

### Non-IP captures

- [x] CAN / SocketCAN text captures
- [x] Serial text captures
- [x] BLE HCI text captures
- [x] Zigbee / IEEE 802.15.4 text captures
- [x] NFC text captures
- [x] Generic proprietary/non-IP frame captures
- [x] Non-IP frame inventory and payload-boundary reporting

### PDL

Current PDL v0 supports TCP and UDP with literal send/expect/extract.

Still missing:

- [x] UDP transport
- [x] TLS and STARTTLS PDL transports
- [x] Length-prefix framing declarations
- [x] TLV and fixed-offset field maps
- [x] Bounded message sequences and state transitions
- [x] DER certificate extraction from responses
- [x] Algorithm registry references
- [x] Descriptor mutation tests and hostile-descriptor corpus
- [x] Embedded PDL descriptor registry and `--pdl-list`

### Containers / archives / supply chain

- [x] Multi-member gzip
- [x] Nested archives
- [x] OCI image layout and layer-chain analysis
- [x] ZIP64
- [x] Encrypted ZIP detection and documented rejection
- [x] Common package manifests and lockfiles
- [x] JAR/WAR, wheel, NuGet, npm, Go module, and Rust crate package inventory
- [x] Debian/apk package and Maven POM inventory
- [x] RPM package inventory
- [x] IaC: Terraform, CloudFormation, Kubernetes, Helm templates
- [x] AWS/GCP/Azure service config inventory
- [x] Sigstore bundle signature verification (`messageSignature` only)
- [x] Code-signing verification:
  - [x] Authenticode
  - [x] Apple code signing
  - [x] GPG detached signatures (OpenPGP mode)
  - [x] Detached package signatures via CMS/OpenPGP
  - [x] Embedded RPM header signatures
  - [x] Embedded APK v2 signatures
  - [x] Embedded DEB origin signatures
- [x] Sigstore DSSE attestation verification with subject-digest binding
- [x] OCI image signature/attestation manifest binding

### Language packs

Current packs are source heuristics for C/C++, Rust, Go, Java/Kotlin/Scala,
C#, Python, JS/TS, Ruby, PHP, Swift, Shell.

Still missing:

- [x] Zig
- [x] Ada
- [x] Fortran
- [x] COBOL
- [x] Perl
- [x] Lua
- [x] Haskell
- [x] OCaml
- [x] Elixir
- [x] Erlang
- [x] Scheme
- [x] Objective-C
- [x] Dart
- [x] Bash/PowerShell deeper config patterns
- [x] SQL/HCL/YAML/XML/JSON/TOML config packs
- [x] ELF binary inventory
- [x] PE binary inventory
- [x] Mach-O binary inventory
- [x] JAR/WAR inventory
- [x] NuGet/npm/wheels/Go/Rust binary packages
- [x] Expanded crypto API patterns
- [x] Config-pack positive/negative fixture tracking
- [x] Source/config positive-negative regression corpus
- [x] Per-language extended FP/FN matrix
- [x] Heuristic pattern confidence scoring
- [x] Bounded intraprocedural constant/dataflow analysis

### Integration adapters

- [x] Webhook emitter
- [x] Syslog emitter
- [x] SIEM/SOAR JSON event schema
- [x] Local authenticated API
- [x] `serve` daemon
- [x] Bounded in-memory job queue
- [x] Authentication and request-size limits
- [x] Fixed-window rate limits with Retry-After
- [x] Bounded webhook retry/backoff policy
- [x] Signed evidence bundles

---

## 6. Risk, policy, and reporting — P8

- [x] CycloneDX 1.7 CBOM output (`--cbom-version 1.7`)
- [x] Versioned standards policy packs:
  - NIST SP 800-52r2, 800-131A, CNSA 2.0
  - BSI TR-02102
  - ANSSI
  - ENISA
  - PCI DSS 4.0
  - ISO/IEC SC 27 mappings
  - industry vertical packs
- [x] Standards-to-finding mappings with evidence
- [x] Policy pack conformance tests
- [x] Full asset graph across endpoint → session → algorithm → key/certificate
  → finding
- [x] Scan-to-scan diff
- [x] CBOM/scan merge
- [x] Shard merge
- [x] Signed evidence bundles
- [x] Redaction/retention policy controls
- [x] Stable deterministic IDs and serials in all emitters
- [x] CBOM merge export/re-import round-trip
- [x] CSV and SARIF export/re-import round-trips
- [x] SPDX export/re-import round-trip for every format
- [x] Bounded SARIF/JSON/CSV/CycloneDX structural validation
- [x] Report-specific hostile-input tests

---

## 7. Ops, scale, platforms — P9

- [ ] `serve` mode with token auth and localhost default
- [ ] Long-running daemon and scheduler
- [x] Bounded in-memory job queue
- [ ] Persistent job queue across restarts and bounded request handling
- [ ] Sharding
- [ ] Checkpoint/resume
- [ ] Merge shard outputs
- [ ] Configuration file support
- [ ] Target proxy support audit for every mode
- [x] mTLS client certificates
- [ ] General custom DNS resolver support across all modes
- [ ] Per-host and global rate limiting
- [ ] Backoff and polite-scan controls
- [ ] Low-privilege verification across all transports
- [ ] Cross-platform CI: Linux, macOS, Windows
- [ ] musl static builds
- [ ] x86_64, aarch64, armv7, ppc64le, s390x validation
- [ ] Container image and OS package releases
- [ ] Air-gapped appliance build
- [ ] Embedded Linux / IoT gateway profile
- [ ] Mainframe/non-x86 evidence-import profile
- [ ] Performance, FD, memory, and large-scan soak tests

---

## 8. Verification and release gate — P10

- [ ] Kani harnesses for parser bounds, overflow, and panic freedom
- [ ] Creusot contracts for selected core invariants
- [ ] Loom concurrency tests
- [ ] 24h+ fuzzing for every parser and state machine
- [ ] Proptest-style in-tree property generators
- [ ] Mutation testing with required scores
- [ ] Decision-branch coverage for security-critical code
- [ ] dudect timing analysis for secret-dependent paths
- [ ] Full PKITS-style PKIX corpus
- [ ] Hostile servers for every protocol:
  - TLS, DTLS, QUIC, SSH, IKE, DNS, STARTTLS, HTTP, artifacts
- [ ] Archive/container bomb corpus
- [ ] Language-pack false-positive/false-negative fixtures
- [ ] Cross-platform crypto and timing validation
- [ ] Reproducible release build verification
- [ ] Signed release artifacts
- [ ] Internal crypto/protocol audit closure
- [ ] All release checklist items signed

---

## 9. Real end-to-end test matrix still needed

The current suite has 27 E2E tests. The full matrix still needs:

- [ ] TLS 1.0, 1.1, 1.2, 1.3 against local servers
- [ ] DTLS 1.2 and 1.3
- [ ] QUIC v1/v2, HTTP/3, DoQ
- [ ] SSH banner/KEX/host-key verification
- [ ] All STARTTLS families against scripted local servers
- [ ] DNS, DoT, DoH, DoQ
- [ ] DNSSEC positive/NODATA/NXDOMAIN/bogus chains
- [ ] DANE PKIX-TA/PKIX-EE/DANE-TA/DANE-EE
- [ ] IKEv2 PSK and IKEv1
- [ ] PKIX AIA, CRL, OCSP, CT, path building
- [ ] Offline artifacts: X.509, PKCS#7/10/12, CSR, SPKI, SSH, OpenPGP,
  S/MIME, JWK, JWT, COSE, WireGuard
- [ ] PCAP, tar, tar.gz, zip, non-IP captures
- [ ] Host audit, archive audit, container audit
- [ ] CycloneDX, SPDX, SARIF imports and round-trips
- [ ] PDL descriptors, including hostile descriptors
- [ ] Scan diff, scan merge, CBOM diff
- [ ] Policy packs and `--fail-on` behavior
- [ ] Webhook/syslog/serve API
- [ ] Error paths and exit codes for every mode
- [ ] Performance/soak tests at scale

---

## 10. Definition of “full working end-to-end”

The project is not there until all of the following are true:

- [ ] Every protocol matrix row has D/I/H/C/V coverage where applicable
- [ ] Every standards/policy pack has tests and report mappings
- [ ] Every surface, language, scenario, integration, and deployment row is
  exercised
- [ ] TLS 1.3 and QUIC certificate extraction works through completed handshakes
- [ ] Full PKIX validation, revocation, CT, and path building works
- [ ] The core is `no_std`, allocation-free, and passes the full lint wall
- [ ] Every security-critical parser has KAT/fuzz/hostile/formal evidence
- [ ] No panics, aborts, or OOMs across the full hostile suite
- [ ] Release workspace has zero external crates
- [ ] Cross-platform reproducible artifacts are built and signed
- [ ] Internal audit has no open critical/high findings
- [ ] Every feature has a real end-to-end test, not just unit fixtures

---

## Recommended execution order

1. P0 governance, registries, metadata, CI, repository hygiene
2. P3 TLS legacy, PKIX path building, mTLS, PKITS corpus
3. P4/P5 missing protocol adapters and their hostile tests
4. P6 remaining artifacts, non-IP captures, imports, PDL v1, integrations
5. P7 package manifests, IaC, code signing, binary and remaining language packs
6. P8 policy packs, schema validation, diff/merge, signed evidence
7. P9 serve/daemon, sharding/checkpoint/merge, cross-platform packaging
8. P10 formal/fuzz/timing/mutation/audit/release gate
