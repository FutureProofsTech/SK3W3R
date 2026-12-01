# Security Policy and Internal Review

SK3W3R is developed and reviewed without an external audit. All security
review, threat modeling, cryptographic validation, timing analysis, fuzzing,
and release gating are performed inside the project. "No external audit" means
these tasks are in scope for every change; it does not lower the bar for
evidence, tests, or honest reporting of residual risk.

## Scope and invariants

- Zero third-party dependencies; only the local `sk3w3r-core` path crate.
- `#![forbid(unsafe_code)]`; no `build.rs`, proc macros, or FFI.
- `sk3w3r-core` is `no_std`, allocation-free, panic-free, and does not read
  clocks or global state.
- All untrusted inputs are length-bounded, count-bounded, and deadline-bounded.
- Network egress resolves once, validates every address against the shared
  SSRF policy, and pins the validated address before connecting.
- Redirects are never followed.
- Private targets require explicit authorization (`--allow-private`).
- Reports strip terminal control characters and escape contextual data.

## Internal gates

Every milestone must pass:

- `cargo fmt --check`
- `cargo clippy --workspace --all-targets -- -D warnings`
- `cargo test --workspace --offline`
- `cargo build --workspace --release --offline`
- `cargo doc --workspace --no-deps --offline`
- `--registry-check` extension-contract validation
- `cargo tree --workspace --depth 1`
- Deterministic parser fuzz smoke tests
- Hostile-input tests for newly added parsers and network paths
- Known-answer vectors for every new cryptographic primitive

`./scripts/check.sh` runs the release gate. Long fuzz runs and timing runs are
run manually before release. `scripts/reproducible-build.sh` builds twice in
independent target directories and compares the binaries.
`scripts/release-evidence.sh` writes a checksum manifest and an optional
operator-supplied detached signature. Proof scope per module is recorded in
`docs/verification.md`; it is not a certification claim.

## Review log

### ECDH (P-256/P-384/P-521)

- Fixed-bit ladder with branchless conditional swaps.
- Peer points are length-checked, prefix-checked, field-range-checked, and
  curve-checked before scalar multiplication.
- Zero secrets, zero shared values, infinities, and malformed points are
  rejected.
- RFC 5903 vectors pass for all three curves.
- Agreement tests verify both peers derive the same shared coordinate.
- Residual risk: field and point-add code retains a small number of
  special-case branches (infinity and equal-x handling). These are not
  reachable for normal prime-order inputs except at known ladder points, but
  the implementation is not formally verified. Treat this as reviewed, not
  proven.
- Residual risk: ephemeral scalars and premaster values are not explicitly
  zeroized; Rust offers no safe guaranteed zeroization without additional
  mechanisms.

### TLS 1.2

- X25519, P-256, P-384, and P-521 ECDHE are supported.
- The certificate-read probe requests OCSP stapling and parses TLS 1.2
  `CertificateStatus`; the response is checked with the same serial,
  next-update, and issuer/responder signature rules as TLS 1.3 stapling.
- ServerKeyExchange signatures are verified over the client/server randoms and
  ECDHE parameters.
- Extended master secret is honored when negotiated.
- Server `Finished` is verified over the transcript including the client
  `Finished`.
- TLS 1.3 fallback to TLS 1.2 is limited to explicit protocol-version
  rejection; authentication failures do not trigger a downgrade.
- The certificate-read probe advertises CBC and DHE suites so it can
  inventory those servers and classify SHA-1-MAC selections. Artifact sessions
  accept AEAD suites and CBC suites with SHA-256/SHA-384 MACs.
- CBC records use MAC-then-encrypt with explicit per-record IVs derived from a
  keyed HMAC and sequence number. Every record computes both its actual-content
  MAC and a fixed maximum-content dummy MAC, so padding validity does not select
  the HMAC input length. Padding and MAC failures share one generic error path
  and fixed-length constant-time comparison.
- `cbc_failure_timing_smoke` is a manual release-mode timing check for
  invalid-padding-byte and bad-MAC failures at the same padding length:
  `cargo test --release --lib net::tls12::tests::cbc_failure_timing_smoke --
  --ignored --nocapture`. It is statistical validation, not a formal
  side-channel proof. AEAD suites are offered first and preferred.
- DHE artifact sessions accept only 2048-bit or larger primes. The DH shared
  value is encoded big-endian with leading zero bytes removed.
- `CertificateRequest` messages are parsed to report mTLS posture: certificate
  types, signature schemes, and acceptable CA counts. When `--client-cert` and
  `--client-key` are supplied, the TLS 1.3 probe completes the client
  `Certificate`/`CertificateVerify`/`Finished` flight with the negotiated
  scheme. TLS 1.2 capture probes still stop at `ServerHelloDone`; the HTTPS
  client completes TLS 1.2 client authentication for artifact and webhook
  fetches.
- Client credentials accept unencrypted PKCS#8, PKCS#1 RSA, and SEC1 EC keys
  in PEM or DER form. RSA, ECDSA P-256/P-384/P-521, and Ed25519 keys are
  supported. The leaf SPKI and `clientAuth` EKU are checked, and every key is
  exercised through a sign/verify self-test before use. Encrypted private
  keys and OpenSSH key containers are rejected with a stable error.
- `ServerKeyExchange` parameters are parsed for ECDHE and DHE. The signature
  over `client_random || server_random || params` is verified against the
  leaf key. DHE primes below 2048 bits are reported as critical; larger
  finite-field groups are reported as high-risk classical key exchange.

### SSLv3

- The `ssl3` probe emits an SSLv3 ClientHello without extensions and completes
  the RSA/3DES-CBC-SHA handshake using the SSLv3 master-secret, key-expansion,
  record-MAC, and Finished constructions. Interop was checked against an
  independent scripted SSLv3 peer; modern OpenSSL/GnuTLS builds no longer expose
  an SSLv3 server mode.

### TLS 1.0 and TLS 1.1

- Full client handshakes complete RSA key exchange, `ClientKeyExchange`,
  `ChangeCipherSpec`, and client `Finished`, then verify the server `Finished`.
  Cipher suites are 3DES-CBC-SHA, AES-128-CBC-SHA, and AES-256-CBC-SHA.
- The legacy MD5/SHA-1 PRF uses the RFC 2246 split-secret construction. Both
  implicit TLS 1.0 IVs and explicit TLS 1.1 IVs are handled, including RFC 7627
  extended master secret when the server negotiates it.
- Record MACs, padding, and Finished values are verified before the probe is
  marked complete. Release-mode tests run real OpenSSL TLS 1.0 and 1.1 servers.

### TLS 1.3

- Target probes and artifact sessions send X25519, P-256/P-384, and P-521
  key shares. P-384/P-521 negotiation avoids HelloRetryRequest for common
  servers.
- HRR cookies and the synthetic `message_hash` transcript are handled, and
  the probe tests exercise a P-384 retry through encrypted `Finished`
  verification.
- The reported `hrr=` flag reflects a retry even when the final
  `ServerHello` is not itself an HRR.
- The `pqc` probe offers X25519MLKEM768 (RFC 10024),
  SecP256r1MLKEM768, SecP384r1MLKEM1024, and ML-KEM-512/768/1024 TLS
  groups, decapsulates the server share, derives TLS 1.3 handshake keys, and
  verifies the server `Finished`. HelloRetryRequest can select any advertised
  hybrid or pure group and the retry share uses the same ML-KEM-first ordering.
  A server that retries to a classic group is reported as a classical
  selection rather than a PQC success.
- Pure ML-KEM retries use a second `ClientHello` that keeps the advertised
  group list and replaces only the key share and optional cookie.
- Encrypted TLS 1.3 `CertificateRequest` messages are captured and reported.
  `wire::tls::client_auth` builds client `Certificate` and `CertificateVerify`
  bodies and signs the RFC 8446 client context with Ed25519, ECDSA
  P-256/P-384/P-521, or RSA-PSS. No CLI credential mode supplies a client
  certificate yet, so scanner probes still send an empty certificate list.
- AES-128/256-GCM and ChaCha20-Poly1305.
- Certificate chain, hostname, validity, EKU, `CertificateVerify`, and
  `Finished` are verified before application data is sent.
- Client `Finished` is sent after transcript verification.
- For mTLS, the client `Certificate` and `CertificateVerify` messages are sent
  under the client handshake keys after the server `Finished`, followed by the
  client `Finished`. ECDSA signatures use DER encoding, RSA uses PSS with the
  digest-length salt, and Ed25519 uses the RFC 8446 client context.
- HTTP/1.1 and HTTP/2 are selected by ALPN.

### SCT and hostile-server coverage

- SCT lists are accepted from X.509 `signedCertificateTimestampList`
  extensions, TLS 1.3 certificate-entry extensions, and OCSP
  `SingleResponse` extensions. Non-v1 SCTs are rejected before signature
  verification.
- A black-box hostile-server suite spawns malformed TLS, SSH, DTLS, QUIC,
  DoQ, IKEv2, and IKEv1 peers and requires bounded, non-crashing CLI exits.

### PKIX path building and policy validation

- Certificate paths are built from the leaf through presented, alternate, and
  configured-anchor candidates rather than assuming the wire order. Candidate
  issuers must match the issuer name and verify the current certificate
  signature. Cross-signed roots with the same subject and SPKI are accepted as
  anchor substitutes.
- Each candidate path is checked for validity, CA basic constraints,
  `pathLenConstraint`, `keyCertSign`, unknown critical extensions, name
  constraints, and certificate-policy validity. Name constraints cover DNS,
  IP address, email, URI, and directoryName subtrees, including permitted and
  excluded sets.
- The in-tree corpus covers valid, expired, wrong-issuer, cross-signed,
  path-length, unknown-critical, and name-constraint cases. It is a
  representative RFC 5280 matrix, not the complete NIST PKITS archive.

### Crypto core key generation and signing

- RSA key generation accepts 1024-4096-bit modulus sizes with a caller-supplied
  seed of at least 16 bytes. The seed drives a bounded SHA-256 counter DRBG;
  the caller is responsible for fresh, high-entropy input.
- Prime candidates are odd, top-bit-set, trial-divided, checked against
  `e = 65537`, and tested with 64 random-base Miller-Rabin rounds. A
  FIPS 186-5-style `|p - q|` bound is enforced.
- Generated keys include `d`, `d mod (p-1)`, `d mod (q-1)`, and
  `q^-1 mod p`. CRT relations, modulus composition, PKCS#1 v1.5 signing, and
  RSA-PSS signing are covered by tests. Key generation is not constant-time;
  it runs locally and its output is never logged.
- RSA-PSS signing (`sign_pss_with_salt`) takes an explicit salt and follows
  RFC 8017 section 9.1.1. A Python `cryptography`/`hashlib` interop vector
  fixes the encoding.
- ECDSA signing uses RFC 6979 deterministic nonces over SHA-256, SHA-384, or
  SHA-512 and matches the RFC 6979 P-256 `sample` vector. Signature scalars
  are reduced and rejected if zero.
- The TLS 1.3 client authentication builder emits DER ECDSA signatures and
  validates scheme/key compatibility before signing. Tests verify every
  supported signature with the corresponding core verifier.

### HTTP/2

- Single stream, no server push, and a zero-sized request header table.
- Request headers use literal HPACK fields without Huffman coding. Response
  blocks use a bounded HPACK decoder: static/dynamic tables, size updates,
  canonical Huffman strings with padding validation, and per-block caps on
  fields, bytes, and dynamic state.
- Header blocks may span HEADERS/CONTINUATION frames and may carry padding or
  priority fields. Dynamic table state persists across blocks on one
  connection. Informational 1xx blocks must be followed by a final status.
- Artifact responses must report `:status` 200. Redirects and other statuses
  are reported as failures, not fetched as payloads.
- SETTINGS/PING are acknowledged, DATA contributes to the bounded body, and
  flow-control updates are emitted.
- Server push and GOAWAY/RST_STREAM are rejected.

### SSH


- The probe reads the server identification and KEXINIT, then completes a
  real key exchange before optionally stopping for a host-key signature check.
- Offered KEX algorithms are `mlkem768x25519-sha256`,
  `curve25519-sha256`, and `curve25519-sha256@libssh.org`. The hybrid
  exchange sends an ML-KEM-768 encapsulation key followed by an X25519 public
  key, decapsulates the server's ML-KEM ciphertext, computes
  `SHA-256(mlkem_shared || x25519_shared)`, and uses the SSH string encoding
  of that hash in the exchange hash as specified by OpenSSH.
- Host-key algorithms cover OpenSSH certificates, Ed25519, ECDSA P-256, and
  RSA-SHA2. The server signature is verified over the complete exchange hash;
  certificate chains are parsed and CA signatures checked.
- The probe stops after host-key verification and does not send NEWKEYS,
  authenticate a user, or open a session/channel.
- SHA-256 fingerprints, selected KEX reporting, PQC/hybrid advertisement
  detection, weak-KEX/host-key/cipher/MAC findings, and bounded packet/name
  limits are applied.

### Encrypted Client Hello

- `--probe ech` applies to TLS/STARTTLS targets and to QUIC/HTTP/3 targets. It
  fetches an `ech` SvcParam from the target's HTTPS RR using `--dns-resolver`
  or the first system nameserver from `/etc/resolv.conf`.
  `--ech-config <path>` supplies a raw `ECHConfigList` instead.
- Only ECHConfig version 0xfe0d with `DHKEM(X25519, HKDF-SHA256)`,
  `HKDF-SHA256`, and `AES-128-GCM` is selected. Mandatory ECHConfig extensions
  with the high bit set are rejected. The public name must be a valid DNS name.
- HPKE base-mode `SetupBaseS` follows RFC 9180, including `HPKE-v1` labels,
  KEM and HPKE suite identifiers, and the `key_schedule_context` construction.
  The implementation is checked against the RFC 9180 Appendix A.1 vector.
- The encrypted `EncodedClientHelloInner` contains the inner name, the inner
  `encrypted_client_hello` extension, and RFC 9849 padding. The outer
  `ClientHello` carries the public name and an outer ECH extension whose
  payload is sealed with the outer `ClientHello` (with a zeroed payload) as
  associated data. The outer and inner messages use independent random values,
  and the HPKE ephemeral key is independent of both.
- Acceptance is determined from the last eight bytes of `ServerHello.random`
  using the RFC 9849 `accept_confirmation` formula. Accepted connections use
  the inner ClientHello transcript and verify the certificate against the
  inner name. Rejected connections use the outer transcript, verify the
  certificate against the ECH public name, and report the retry-config count
  from EncryptedExtensions.
- Configuration discovery is not DNSSEC-authenticated. The ECH handshake still
  verifies the certificate for the inner name on acceptance or the public name
  on rejection, so a forged configuration cannot authenticate an unrelated
  certificate without a matching trust-anchored name.
- A rejected handshake may retry once with a different supported
  configuration from the server's retry list. The retry uses fresh outer and
  inner randoms and a fresh HPKE ephemeral key; an identical configuration is
  not retried. The retry count is reported in text, CBOM, and risk findings.
- QUIC uses the same inner/outer transcript and acceptance-confirmation rules.
  The QUIC transport-parameters extension is part of both ClientHellos, the
  Initial packet carries the outer handshake, and accepted handshakes derive
  QUIC TLS keys from the inner transcript. HTTP/3 reuses the resulting 1-RTT
  session. DoQ does not currently offer ECH.
- ECH survives `HelloRetryRequest`: the retry sends a second inner and outer
  `ClientHello` with the server cookie, a fresh key share, fresh inner/outer
  randoms, and a fresh HPKE encapsulation, and computes the acceptance
  confirmation and TLS transcript over the retried inner `ClientHello`. A
  retry that selects a group outside the ECH supported-group list is rejected.
  SVCB AliasMode and HTTPS target-name discovery are not followed, and only
  one automatic retry is attempted. DANE is skipped when the ECH probe is
  used because the certificate name may be the ECH public name.

### DNS

- Queries use EDNS0 with a 1232-byte UDP payload and the DNSSEC-OK bit. UDP
  responses are capped at 4096 bytes; a set TC bit triggers a length-prefixed
  TCP retry capped at 65535 bytes.
- Message parsing caps questions, records, labels, compression jumps, and
  decompressed name length. Names must use backward compression pointers.
- The probe queries A and CAA, reports address/CAA/DNSSEC record presence,
  and exposes AD/AA/TC flags. CAA absence is only reported when the CAA query
  completed without a DNS error.
- `--dnssec` validates A/AAAA/CAA answers locally. The chain walks DS and
  DNSKEY RRsets from the built-in root KSK-2017/KSK-2024 DS anchors to the
  RRSIG signer, then verifies the answer RRset. AD is reported as a resolver
  assertion, not as local proof. Positive answers, NODATA, NXDOMAIN, wildcard
  expansions, and signed CNAME chains are covered.
- Supported signature algorithms are RSA/SHA-256, RSA/SHA-512, ECDSA
  P-256/SHA-256, ECDSA P-384/SHA-384, and Ed25519. DS digest types SHA-1,
  SHA-256, and SHA-384 are supported. Unsupported algorithms are reported as
  `unsupported`, never as secure.
- RRSIG canonicalization uses lowercase owner names, the original TTL, sorted
  RDATA, and the RRSIG prefix without its signature. Signature inception and
  expiration are checked against the local clock.
- `NSEC` and `NSEC3` no-data proofs are validated, including CAA absence.
  `NSEC` and `NSEC3` NXDOMAIN proofs use canonical name ordering, closest
  encloser, next-closer, and wildcard coverage. Wildcard positive answers
  reconstruct the wildcard owner from the RRSIG label count and require a
  verified NSEC/NSEC3 next-closer proof. Signed CNAME chains are followed for
  up to eight hops; a target outside the response is reported as `unchecked`.
  `NSEC3` iteration counts are capped at 100. DNSSEC queries set both DO and
  CD, so a validating recursive resolver returns signed bogus data for local
  evaluation instead of withholding it with `SERVFAIL`.
- DS/DNSKEY query counts, zone labels, RRset records, keys, signatures, and
  response sizes are bounded. Query transaction IDs are checked by the DNS
  transport wrapper.
- DoT uses the verified TLS 1.2/1.3 clients with a caller-selected `dot` ALPN
  and length-prefixed DNS messages over the encrypted stream. Custom ALPN
  negotiation is validated against the offered protocol list.
- DoH uses the same verified TLS 1.2/1.3 and HTTP/1.1 or HTTP/2 clients as
  artifact fetches. Requests are bounded `application/dns-message` POSTs to
  `/dns-query`; redirects are rejected and a trust store is mandatory.
- DoQ uses the verified QUIC v1 handshake with a `doq` ALPN. Retry packets are
  integrity-checked and tokens are echoed in the next Initial. The client
  Finished covers the full transcript including the server Finished. One
  persistent connection carries the primary query and every DNSSEC DS/DNSKEY
  query on separate client-initiated bidirectional streams, with monotonic
  application packet numbers and zero DNS message IDs as required by RFC 9250.
  ACKs and STREAM frames are bounded; CRYPTO, NEW_TOKEN, HANDSHAKE_DONE, ACK,
  and flow-control frames are handled.

### DANE

- `--dns-resolver <ip:port>` (or the `--dane-resolver` alias) enables TLSA/DANE authentication for TLS and
  STARTTLS targets. The owner name is `_{port}._tcp.{host}`; the resolver must
  return DNSSEC data, and CNAME chains at the TLSA owner are followed within
  the response.
- The TLSA RRset is validated with the same root-anchored DS/DNSKEY/RRSIG
  chain as `--dnssec`, using DO and CD queries. Unsigned, bogus, unvalidated,
  or unsupported chains never authenticate a certificate.
- Certificate usages PKIX-TA (0) and PKIX-EE (1) require the PKIX chain to be
  trusted. DANE-TA (2) and DANE-EE (3) use the TLSA association as the trust
  source and do not require PKIX. CA candidates for usages 0 and 2 must be
  present in the presented chain and, for DANE-TA, have a signature-valid path
  from the leaf.
- Selectors cover the full certificate DER and the `SubjectPublicKeyInfo`
  DER. Matching types cover exact data, SHA-256, and SHA-512. Unassigned
  usage, selector, or matching values are reported as `unsupported`.
- TLSA records, association-data bytes, CNAME hops, and chain certificates are
  bounded. Results are reported as
  `secure|mismatch|insecure|bogus|absent|unsupported|unchecked|error`.

### ML-KEM

- FIPS 203 ML-KEM-512, ML-KEM-768, and ML-KEM-1024 key generation,
  encapsulation, and decapsulation are implemented with the specified
  `SHA3-256`, `SHA3-512`, `SHAKE128`, and `SHAKE256` wrappers.
- Key generation, encapsulation keys, ciphertexts, and shared secrets are
  byte-for-byte checked against OpenSSL 3.5 vectors for all three parameter
  sets. The embedded known-answer fixtures were generated by OpenSSL and
  cross-checked in both directions.
- Sampling is bounded at 280 `SampleNTT` iterations. Exceeding the bound
  returns an error instead of looping or panicking.
- Encapsulation validates the key length and canonical 12-bit coefficient
  encoding. Decapsulation validates the key length and embedded
  encapsulation-key hash, and uses the FIPS 203 implicit-rejection value on
  ciphertext mismatch. Modular addition/subtraction, ciphertext comparison,
  and shared-secret selection avoid secret-dependent branches.
- The arithmetic is safe Rust with checked index access at buffer boundaries.
  It has not received an independent side-channel audit; the target probe
  processes only ephemeral public handshake material and never exposes the
  decapsulation key outside the process.

### ML-DSA

- `sk3w3r-core` implements FIPS 204 ML-DSA verification for ML-DSA-44,
  ML-DSA-65, and ML-DSA-87.
- Pure ML-DSA verification accepts context strings of 0–255 bytes. The
  encoding (`0x00 || len(ctx) || ctx || M`) is applied before message hashing;
  the empty-context wrapper retains the original `verify` API.
- HashML-DSA verification encodes
  `0x01 || len(ctx) || ctx || DER(OID) || PH(M)`. SHA-256, SHA-512,
  SHAKE128-256, and SHAKE256-512 pre-hash modes are implemented with the
  FIPS 204 minimum collision-strength check (256/384/512 bits for
  ML-DSA-44/65/87).
- A bounded SHAKE128/SHAKE256 sponge (Keccak-f[1600]) provides `G` for matrix
  expansion and `H` for message/challenge hashing, including incremental
  squeezing for rejection sampling.
- Public keys and signatures are length-checked exactly. Signature `z`
  coefficients are range-checked against `||z||∞ < γ1 − β`, hints are fully
  validated (`ω + k` encoding, strictly increasing indices, no leftover
  bytes), and malformed inputs return false.
- Matrix expansion follows `ExpandA`, challenge generation follows
  `SampleInBall`, and verification computes `Az − c·t1·2^d`, applies
  `UseHint`, and compares the recomputed challenge hash. Polynomial
  arithmetic is bounded and allocation-free.
- X.509 certificate chains verify `id-ml-dsa-44`, `id-ml-dsa-65`, and
  `id-ml-dsa-87` signatures against the issuer's raw ML-DSA SPKI key. The
  HashML-DSA SHA-512 OIDs (`2.16.840.1.101.3.4.3.32/33/34`) use the same raw
  ML-DSA SPKI key with the pre-hash domain separator.
  CRL and OCSP signatures use the same PQC dispatch; ML-DSA-signed CRL and
  OCSP fixtures are covered by revocation and OCSP tests.
- Test fixtures cover all three parameter sets with signatures produced by
  OpenSSL 3.5, non-empty context signatures, SHA-512 and SHAKE128
  HashML-DSA signatures, a self-signed HashML-DSA-65-with-SHA512 X.509
  certificate, and an ML-DSA CA/leaf/CRL chain. Signature generation and
  private-key operations are intentionally not implemented.

### SLH-DSA

- `sk3w3r-core` implements FIPS 205 SLH-DSA verification for all twelve
  SHA2 and SHAKE parameter sets: 128s/128f, 192s/192f, and 256s/256f.
- Pure verification accepts context strings up to 255 bytes. The FIPS 205 pure
  encoding (`0x00 || len(ctx) || ctx || M`) is applied before `H_msg`; the
  empty-context wrapper keeps the original `verify` API.
- HashSLH-DSA encodes
  `0x01 || len(ctx) || ctx || DER(OID) || PH(M)` with SHA-256, SHA-512,
  SHAKE128-256, or SHAKE256-512. Pre-hash digests shorter than `2n` bytes are
  rejected.
- SHA2 instantiations use the compressed 22-byte address, SHA-256 or SHA-512
  with the specified zero-block domain separation, and MGF1-SHA-256/SHA-512
  for `H_msg`. SHAKE instantiations use the uncompressed 32-byte address and
  SHAKE256 throughout. WOTS+, FORS, XMSS, and hypertree verification are
  shared.
- Verification is allocation-free, bounded by the fixed FIPS parameter sizes,
  and returns `Ok(false)` for well-formed but invalid signatures. Signature and
  public-key lengths are checked exactly before parsing.
- X.509 certificate chains verify pure `id-slh-dsa-*` signatures and
  HashSLH-DSA `id-hash-slh-dsa-*` signatures against the issuer's raw SLH-DSA
  SPKI key. CRL and OCSP signature verification uses the same dispatch.
  The offline certificate artifact report exposes the signature-validity
  result.
- Test fixtures cover all twelve SHA2/SHAKE parameter sets with signatures
  produced by OpenSSL 3.5, non-empty context signatures, SHA-256 and SHAKE128
  HashSLH-DSA signatures, a self-signed HashSLH-DSA-128s X.509 certificate,
  and self-signed pure SLH-DSA SHA2/SHAKE certificates. Signature generation
  and private-key operations are intentionally not implemented.

### Offline certificate artifacts

- `--cert-file` reads PEM certificate bundles, one DER certificate, or a
  PKCS#7 certificate bundle per file. File size is capped at 16 MiB and chain
  order is preserved.
- Parsing and findings are offline: no trust-anchor decision, hostname check,
  revocation status, or network fetch is performed. Findings cover signature
  verification between adjacent certificates, validity, keys, extensions,
  name constraints, SCT presence, and advertised revocation endpoints.
- `--cert-file` cannot be combined with network targets. Text and JSON reports
  are supported; JSON uses the shared string escaper.

### Imported captures

- `--pcap-file` reads classic PCAP (microsecond and nanosecond magic, both byte
  orders) and pcapng (multiple sections, byte-order changes, interfaces,
  enhanced/simple/obsolete packet blocks). Each file is capped at 256 MiB and
  each scan examines at most 1,000,000 packet records.
- Supported link types are Ethernet II with up to four VLAN/QinQ tags, Linux
  cooked capture v1 and v2, raw IPv4/IPv6, and BSD/OpenBSD loopback. IPv4 and
  IPv6 headers are decoded with extension-header and fragment handling; only
  initial fragments are considered, and IP fragmentation is not reassembled.
- At most 8,192 TCP connections are tracked. Per direction, out-of-order
  segments are bounded at 32 entries, TLS record buffering at 128 KiB, and
  handshake buffering at 64 KiB. Retransmitted or overlapping bytes are trimmed;
  a gap resets pending state rather than guessing stream content.
- TLS records are resynchronized only on plausible record headers, so a capture
  that starts mid-stream can still yield later handshakes. TLS 1.2 and earlier
  `Certificate` messages are plaintext and are summarized with the same chain,
  key, extension, and signature checks as live probes. TLS 1.3 certificate
  messages are encrypted; the capture report marks them `certificates_encrypted`
  and does not claim to have inspected them. No key-log, session-key, or
  decryption support is implemented.
- DNS over UDP and single-segment length-prefixed DNS over TCP are inventoried
  for question names, response codes, AD/AA bits, and DNSSEC record presence.
  DNS over TCP that spans TCP segments is not reassembled. SSH inventory is
  limited to plaintext SSH identification banners, labeled by packet source and
  destination because either peer may send one; KEXINIT and host keys are not
  reconstructed from captures. IKE, QUIC, and DTLS capture evidence is not
  yet extracted.
- Malformed containers and block framing stop the file with an error. Malformed
  individual link/IP/transport records are counted as `malformed_packets` and
  skipped; snap-length truncation is counted separately.
- Capture mode does not fetch AIA, CRL, or OCSP data and rejects those options.
  Trust evaluation uses the platform bundle by default, an explicit
  `--ca-bundle`, or `--no-system-roots`. Risk findings use the same Mosca,
  key, signature, validity, extension, name-constraint, SCT, and endpoint rules
  as offline certificate audit.
- Captures are read-only evidence. Packets are never replayed, application
  payloads are not retained beyond the bounded handshake/DNS/SSH fields, and
  no files are extracted.

### OCI image layouts

- `--oci-layout` reads only `oci-layout`, `index.json`, and
  `blobs/sha256/<hex>` under the supplied directory. Symlinks and non-regular
  files are rejected; digest names must be 64 hex characters.
- Manifest and config blobs are parsed with the bounded container-metadata
  reader. Layer blobs are capped at the archive limit, hashed with SHA-256, and
  classified in memory with the archive scanner. No layer is extracted or
  executed, and no registry is contacted.
- Digest mismatches, missing configs, and unreadable/unsupported layers are
  reported. Nested layer archives inherit the archive depth and entry caps.
  This is local evidence only; image signatures and attestations are not
  verified.

### Imported CBOMs and SBOMs

- `--cbom-file` accepts CycloneDX 1.6 and 1.7 JSON documents up to 64 MiB. The
  parser rejects non-UTF-8 input, nesting deeper than 32 levels, malformed
  escapes and surrogate pairs, invalid number tokens, more than 2,000,000 JSON
  values, and strings longer than 1 MiB.
- At most 100,000 components, 256 properties per component, and 256
  crypto-function or cipher-suite names per component are retained. Components
  with an invalid shape are skipped with a bounded warning; invalid top-level
  fields and cap violations fail the file.
- Imported components are normalized into algorithm, protocol, certificate,
  related-crypto-material, OID, and property fields. Missing optional fields are
  reported as absent, not guessed. Duplicate JSON keys are not treated as
  verified provenance; the first matching member is used.
- Import mode is inventory-only. CBOM/SBOM evidence has no raw certificate DER,
  so trust anchors, PKIX validation, revocation, policy findings, and
  `--fail-on` are not applied; those options are rejected rather than silently
  ignored. Component signatures and the BOM's own provenance are not verified.
- Text output strips terminal controls from every imported field. JSON output
  uses the shared escaper. Imported names and properties are labeled as
  third-party evidence by the mode itself and must not be mixed into directly
  observed evidence without attribution.
- `--diff <old> <new>` compares two imported BOMs only. Components are matched
  by `bom-ref` when present, otherwise by name, component type, and asset type;
  duplicate identities receive deterministic ordinal suffixes. Changed fields,
  added/removed components, and BOM metadata versions are reported. Diff mode
  performs no trust, signature, revocation, or risk evaluation and rejects
  `--ca-bundle` and `--fail-on`.
- `--merge-file` requires at least two imported BOMs. Components are matched by
  `bom-ref` when present, otherwise by name, component type, and asset type.
  The first component for a key is retained; duplicate keys are removed and a
  `sk3w3r:source` property records each source. Duplicate keys with differing
  fields are counted as conflicts and the first value is retained rather than
  guessed. Merge output is a normalized inventory, not a signed BOM. With
  `--fail-on medium` or lower, any conflict exits non-zero.

### NSS stores

- `--nss-store` accepts NSS `cert9.db` and `key4.db` SQLite files up to 256 MiB,
  1,048,576 pages, 100,000 rows, 128 user tables, and 4,096 certificates. The
  reader implements only SQLite 3 table b-trees, overflow pages, records, and
  varints; index b-trees, WAL files, encrypted SQLite pages, and UTF-16 text are
  rejected or ignored.
- Certificate blobs are discovered by record layout and accepted only when the
  normal X.509 summarizer parses them. `nssPrivate` rows are counted; private-key
  bytes are never decoded, decrypted, or emitted. Key databases produce a
  medium finding because they contain private objects.
- NSS trust attributes, password state, token PINs, and softoken decryption are
  not evaluated. A certificate in `cert9.db` is inventory evidence, not proof
  that NSS currently trusts it.

### Cloud service configs

- `--iac-file` recognizes AWS, GCP, and Azure service exports by provider
  markers in JSON/YAML. Minimum TLS version, managed SSL policy, and
  HTTPS/storage-encryption flags are inspected line by line.
- Legacy TLS versions, legacy ELB/CloudFront policies, weak ciphers, disabled
  verification, and disabled encryption produce high findings. Templates are
  not rendered and provider policy is not evaluated semantically.
- Positive and benign fixtures assert detection and non-detection.

### HSM and smart-card exports

- `--hardware-export` accepts operator-provided UTF-8 PKCS#11/HSM and
  PKCS#15/smart-card text listings up to 64 MiB, 10,000 objects, and 1,024
  labels. The tool never loads a PKCS#11 module, opens a card reader, or reads
  key material.
- Object kinds, labels, key sizes, token/slot counts, private-key presence, and
  weak RSA sizes are reported. Private-key objects produce a medium finding and
  RSA below 2048 bits a high finding. Unrecognized listings with parsed objects
  produce a low format finding.
- Listings are inventory evidence only. PIN state, object access flags, certificate
  trust, and key usability are not interpreted.

### Windows/macOS store exports

- `--store-export` walks an exported directory up to 8 levels, 10,000 files,
  64 MiB per file, and 512 MiB total. PEM/DER certificate bundles and PKCS#12
  exports are accepted; other files are checked only for private-key markers.
- `--store-export-platform windows|macos|generic` labels the report.
  `--store-export-password` supplies the PKCS#12 password; it is not written to
  the report.
- PKCS#12 key bags are counted and flagged, but private-key bytes are not
  decrypted or emitted. Invalid PKCS#12 MACs and private-key markers are high
  findings. Certificate-chain trust follows the normal `--ca-bundle`/system-root
  rules. Native Windows registry hives and macOS keychain databases are not
  parsed.

### Host key-material inventory

- `--host-key-audit` walks roots without following symlinks, caps depth at 32,
  files at 100,000, and reads at most 8 MiB per file. Only presence, kind,
  encryption state, and size are retained.
- PEM/OpenSSH/OpenPGP private keys, JKS/PKCS#12 keystores, and WireGuard
  private-key configurations are detected. Unencrypted private keys and
  WireGuard/OpenPGP secrets are high findings; encrypted/opaque containers are
  informational or medium.
- Private key bytes are never emitted. The audit does not validate key
  correctness, permissions, ownership, or whether a key is actually in use.

### OS trust-store audit

- `--trust-store-audit` reads `SSL_CERT_FILE`, `SSL_CERT_DIR`, and common Unix
  bundle paths, or explicit `--trust-store-path` files/directories. Symlinks are
  not followed for directory entries.
- Files are capped at 128 MiB, directory entries at 10,000, and retained
  certificates at 100,000. Certificate bundles use the normal bounded PEM/DER
  reader.
- Counts and findings cover expired certificates, RSA keys below 2048 bits,
  duplicate certificates, and empty stores. This is local inventory evidence;
  it does not modify the trust store or prove remote trust.

### IaC and cloud templates

- `--iac-file` accepts Terraform HCL, Kubernetes/Helm YAML, CloudFormation
  YAML/JSON, and generic JSON up to 64 MiB and 200,000 lines. Files are scanned
  as text; no IaC parser, cloud API, or template renderer is invoked.
- Explicit legacy TLS versions, weak cipher strings, legacy ELB security
  policies, and disabled peer/certificate verification are flagged. Unknown
  formats fail closed. Findings are configuration evidence, not runtime proof
  or a standards-compliance claim.

### Package manifests and lockfiles

- `--manifest-file` accepts Cargo.lock, package-lock.json, Pipfile.lock,
  composer.lock, requirements.txt, go.mod, and Gemfile.lock files up to 64 MiB
  and 100,000 packages. Parsing is line-oriented except for JSON lockfiles,
  which use the bounded JSON reader.
- Package names and versions are inventory only. Names that look crypto-related
  produce informational markers; no dependency resolution, checksum
  verification, vulnerability lookup, or provenance claim is made. Malformed
  recognized files and unknown formats fail closed.

### Evidence bundles

- `--bundle-create` walks a directory without following symlinks, records
  relative paths, sizes, and SHA-256 hashes, caps at 100,000 files and 4 GiB,
  and writes a deterministic JSON manifest.
- `--bundle-verify` rejects absolute or parent-traversal paths, verifies every
  file size and hash, and optionally verifies a detached CMS signature over the
  manifest. Missing/mismatched files and failed signatures produce findings and
  a non-zero exit.
- A bundle signature proves possession of the corresponding signing key; it
  does not establish certificate trust or prove that the evidence is true.

### Imported generic JSON

- `--json-file` accepts a top-level array or an object containing `findings`,
  `results`, `components`, or `issues`, up to 64 MiB and 100,000 findings.
- Common code/title/severity/target/location/line/detail fields are normalized.
  Severity strings and numeric scores are mapped to the project vocabulary.
  Vendor data is inventory evidence; it is not verified, trusted, or mixed into
  local observations without attribution.
- Malformed JSON, non-object findings, and missing arrays fail closed or produce
  bounded warnings.

### Imported CSV scan summaries

- `--csv-file` accepts the columns emitted by `--format csv`: target, address,
  protocol, status, TLS/protocol version, cipher/primitive, trust, revocation,
  policy, findings, and error. Required columns are `target` and `status`;
  unknown columns are ignored.
- Parsing is bounded at 64 MiB, 100,000 data rows, 64 columns, and 1 MiB per
  field. Quoted fields, doubled quotes, CRLF, LF, and embedded newlines are
  handled. Unterminated quoting and missing required headers fail the file.
- Findings are parsed from `severity:code` pairs separated by `;`. Unknown
  severities and malformed pairs are warnings, not silently trusted findings.
  Imported rows are third-party evidence and are not mixed into local scan
  results without attribution.
- `--fail-on` applies to imported findings. A CSV `status=error` row without a
  severity does not trigger a finding threshold by itself.

### Imported SPDX SBOMs

- `--spdx-file` accepts SPDX 2.3 JSON and tag-value documents up to 64 MiB.
  JSON uses the bounded parser. Tag-value uses a line-oriented reader with a
  1 MiB per-field cap; multi-line `<text>` values are not expanded and unknown
  tags are ignored. At most 100,000 packages, 32 checksums per package, and 32
  external references per package are retained. Invalid package entries are
  skipped; invalid top-level fields, malformed package fields, and cap
  violations fail the file.
- SPDX package evidence is inventory-only. Checksums, supplier, originator,
  download location, licenses, and external references are preserved as
  reported. The importer does not verify package signatures, checksums,
  licenses, or the document's provenance.
- Text output strips terminal controls from every imported field. JSON output
  uses the shared escaper. SPDX data is third-party evidence and must not be
  mixed into directly observed evidence without attribution.

### COSE/CBOR artifacts

- `--cose-file` accepts COSE/CBOR files up to 16 MiB with CBOR depth 32, one
  million values, 1 MiB strings, 1,024 keys, and bounded arrays/maps.
  `COSE_Key`, `COSE_KeySet`, `COSE_Sign1`, `COSE_Encrypt0`, and tagged
  `COSE_Mac0` shapes are recognized; unsupported tags, floats, indefinite
  lengths, and malformed CBOR fail closed.
- Key type, algorithm, curve, inferred key size, key-ID length, and private or
  symmetric material presence are reported. Private key, symmetric key,
  payload, and ciphertext bytes are measured but never emitted.
- Findings cover missing key type/algorithm, invalid or empty signatures, small
  RSA/symmetric keys, and private material. Optional verification accepts an
  SPKI public key for `COSE_Sign1` (ES256/384/512, EdDSA, RS256/384/512,
  PS256/384/512) or a raw HMAC secret for `COSE_Mac0` (HMAC 256/64, 256/256,
  384/384, 512/512). Detached payloads and `COSE_Encrypt0` decryption are not
  supported. Failed verification contributes a high-severity `--fail-on` gate.

### Imported SARIF

- `--sarif-file` accepts SARIF 2.1.x JSON up to 64 MiB, 1,024 runs, and 100,000
  results. Rule IDs, levels, messages, artifact URIs, and start lines/columns
  are imported; SARIF fingerprints, code flows, fixes, and tool taxonomies are
  not interpreted.
- Imported levels `error`, `warning`, `note`, and other values map to high,
  medium, low, and info severities for `--fail-on`. The importer does not verify
  the producing tool, source locations, or result claims.
- Text output strips terminal controls from all imported fields; JSON uses the
  shared escaper. SARIF data is third-party evidence and is not mixed with
  directly observed evidence without attribution.

### PDL descriptors

- `--pdl-file` accepts a JSON descriptor up to 64 KiB. Descriptors are fixed
  data: at most 8 steps, 4 KiB per send, 64 KiB per expect read, 64 KiB total
  response, 16 extraction fields, and 16 finding rules. The interpreter has no
  loops, recursion, file/network access beyond the selected target, dynamic
  code, or arbitrary parsing.
- Transport is TCP or UDP in v0. Targets pass through the same resolve-once,
  address-policy, and absolute-deadline path as other probes; `--pdl-port`
  overrides the target port and `--allow-private` is required for private labs.
  UDP responses are accepted only from the pinned target address.
- Steps send literal text or hex and optionally read until a literal prefix or
  contains condition matches or the step cap is reached. Extractors emit
  bounded text, hex, or base64. Finding rules match literal response prefixes
  or substrings. Reports are sanitized.
- Optional `framing` declares a 1/2/4-byte length prefix (big or little endian,
  optional self-inclusive length, bounded maximum frame). Framed sends are
  prefixed automatically and framed expects read exactly one frame. TCP and UDP
  use the same frame limits.
- `"tls": true` performs a verified TLS 1.3 handshake before the first step.
  `"starttls": "<protocol>"` performs the shared SMTP/IMAP/POP3/FTP/PostgreSQL/
  LDAP/XMPP/IRC/NNTP/ManageSieve/MSSQL/MySQL/RDP/VNC upgrade first. TLS requires
  a system trust store or `--ca-bundle`; there is no insecure skip-verify mode.
  TLS 1.2 fallback is not used in PDL mode. UDP descriptors cannot request TLS.
- Optional `fields` maps fixed response offsets to text, hex, or base64 values.
  Optional `tlv` parses tag/length/value records with 1/2/4-byte tags and
  lengths, big or little endian, an optional self-inclusive length, and bounded
  field/value caps. Short fixed fields and incomplete or truncated TLV records
  produce low findings.
- `"certificates": true` scans a bounded response for DER X.509 certificates
  and reports subject/issuer/validity/key/signature summaries. `"read_all": true`
  drains a matched stream to EOF or the response cap so full certificate blobs
  are available. Weak RSA keys and SHA-1/MD5 certificate signatures produce
  findings.
- `"algorithms"` references stable IDs in the embedded algorithm registry and
  reports family and lifecycle status. Unknown IDs fail descriptor parsing.
- Optional `initial_state` names a bounded state machine. Every step carries a
  unique `state`, optional `on_match`/`on_mismatch` targets, and a
  `max_transitions` cap (1-64). Transition targets must exist. Missing mismatch
  targets and cap exhaustion fail closed.
- The embedded registry ships five descriptors (SMTP, FTP, SSH, Redis, and
  Memcached) and is parsed with the normal descriptor limits. `--pdl-list`
  performs no network I/O.
- Descriptor parsing is exercised by truncation/mutation tests and a fixed
  hostile corpus covering invalid transports, framing/TLV widths, field ranges,
  hex, step counts, and missing identifiers. This is deterministic test
  evidence, not a claim of exhaustive fuzzing.
- Descriptor execution is intentionally literal. It does not parse ASN.1,
  protocol-specific frames, TLS, compression, or nested structures; complex
  protocols remain compiled adapters.

### Report identifiers, validation, redaction, and retention

- CycloneDX reports carry a content-derived `serialNumber`; SARIF results carry
  stable `partialFingerprints` and an automation ID; CSV/SIEM rows carry stable
  event IDs; text and HTML reports carry stable report IDs. Identical inputs
  produce identical identifiers.
- `--validate-report` performs bounded structural validation of the SARIF 2.1.0,
  CycloneDX 1.6/1.7, CSV scan-summary, and generic JSON profiles emitted by
  SK3W3R. It checks required fields, types, levels, serial/format shapes,
  duplicate `bom-ref` values, CSV width, duplicate JSON keys, string lengths,
  NUL bytes, and parser depth/node caps. It is not a complete external-schema
  validator.
- `--redact hosts|paths|all` replaces exact observed hostnames, addresses,
  certificate names, and existing CLI input paths with stable pseudonyms in
  rendered reports and asset-graph creation. It does not redact arbitrary free
  text or derived URLs that do not contain an exact literal.
- `--retention-days` applies to evidence-bundle creation and verification. The
  manifest records `created_unix`, `retention_days`, and `retain_until_unix`;
  verification rejects inconsistent manifests and adds a high
  `bundle_retention_expired` finding after the window.
- Report-specific hostile tests cover terminal control stripping, HTML escaping,
  CSV formula prefixes, duplicate refs, malformed SARIF/CycloneDX shapes,
  width-mismatched CSV, deep JSON, and NUL-bearing strings.

### Asset graphs, scan diff, and merge

- `--asset-graph <path>` writes a deterministic JSON graph with endpoint,
  session, algorithm, certificate, key, finding, and error nodes plus directed
  relations. Identifiers are content-addressed; nodes and edges are sorted so
  identical scans produce identical graphs.
- `--graph-diff <old> <new>` compares node/edge additions, removals, and field
  changes. `--graph-merge` merges two or more graph JSON files or CycloneDX
  CBOM/SBOM component sets; `--graph-output` writes the merged graph. This is
  also the shard-merge path for partitioned scans.
- Graphs retain host/port labels, certificate subjects and serials, key
  algorithms/sizes, and finding details. They are capped at 100,000 nodes,
  500,000 edges, 64 attributes per node, and 4 KiB per attribute value. Merge
  conflicts retain the first node and are counted and reported.
- Graph content is observational. It does not add trust, revocation, or
  certification conclusions beyond the underlying findings.

### Standards policy packs

- `--standards-pack <id>` applies a versioned, embedded mapping from existing
  risk finding codes to published cryptographic requirements. `--standards-list`
  lists pack identifiers, versions, publishers, and rule counts.
- Packs cover NIST SP 800-52r2 and 800-131A, CNSA 2.0, BSI TR-02102, ANSSI,
  ENISA, PCI DSS 4.0, ISO/IEC SC 27 mappings, and healthcare, finance, and
  industrial verticals. Each mapped finding includes the pack name, version,
  publisher, control/clause, and the source finding code and detail.
- Mappings are triage aids, not certification or complete conformance claims.
  They only flag selected finding families; they do not evaluate every clause,
  compensating control, scope boundary, or organizational requirement. CNSA 2.0
  additionally flags the absence of an observed PQC key exchange.

### Source-code crypto inventory

- `--code-audit` walks source trees without following symlinks and caps depth at
  48, entries at 400,000, files at 100,000, per-file bytes at 4 MiB, total bytes
  at 512 MiB, lines at 20,000, matches at 512 per file, and findings at 64 per
  file. `.git`, `target`, `node_modules`, `.venv`, and `venv` trees are skipped.
- Only recognized source extensions are read. Files must be UTF-8 without NUL
  bytes. No target code is compiled, interpreted, executed, or imported.
- Pattern packs are fixed textual API/algorithm heuristics plus a bounded
  forward constant-propagation pass. Literal, numeric, `#define`, and direct
  variable-to-variable bindings are resolved when a crypto API anchor is present
  on the same line; reassignment kills the previous binding. Weak findings cover
  MD5, SHA-1, RC4, 3DES, DES, ECB, SSLv3, and explicit TLS 1.0/1.1 API patterns.
  Inventory covers AES, SHA-2, ChaCha20, Poly1305, HMAC, PBKDF2/Argon2/bcrypt/
  scrypt, HKDF, Ed25519, X25519, ML-KEM, ML-DSA, and SLH-DSA.
- The dataflow pass is intraprocedural and literal-only: it does not track
  pointers, object fields, aliases, function returns, interprocedural arguments,
  configuration loading, reflection, or runtime reachability. Variable tracking
  is capped at 4,096 names, four values per name, 8 KiB expanded lines, and
  values longer than 64 bytes are ignored.
- Confidence is intentionally conservative: matches can occur in comments,
  constants, or unused code, and absence of a match is not proof of absence.

### Container metadata

- `--container-file` accepts OCI/Docker image manifests, manifest indexes, Docker
  save `manifest.json`, and image-config JSON up to 4 MiB, 1,024 layers or index
  entries, 512 environment names, 256 labels/ports, and 2,048 history/diff-ID
  entries.
- Layer and config digests are validated for algorithm/hex shape. Findings
  cover invalid or duplicate layer digests, empty manifests/indexes, root image
  users, and environment variable names that look secret-bearing.
- Environment values, label values, and image contents are never retained or
  emitted. The mode does not pull images, verify signatures, inspect layer
  archives, or execute any image content.

### S/MIME and CMS messages

- `--smime-file` accepts MIME S/MIME messages up to 16 MiB, 32 parts, 64
  headers per part, 8 KiB header lines, and 8 MiB decoded CMS bodies.
  multipart/signed and application/pkcs7-mime/signature bodies are supported;
  opaque enveloped-data is reported as encrypted without decryption.
- CMS bodies are base64-decoded and certificates are extracted through the
  existing PKCS#7 path, then evaluated with the normal offline chain, trust, and
  CRL rules. No message signature, signer binding, or content digest is
  verified, so `signature_present` means only that a CMS signature part was
  observed.
- Text output strips terminal controls from all MIME, certificate, and warning
  fields. Nested MIME parts beyond the cap, quoted-printable bodies, and
  encrypted content are not interpreted.

### Tar archives

- `--archive-file` scans tar, gzip-compressed tar, and ZIP archives in memory
  only. Files are capped at 256 MiB, decompressed tar at 256 MiB, entries at
  100,000, entry bytes at 8 MiB, and classified bytes at 512 MiB. Concatenated
  gzip members are accepted up to 1,024 members; each member's CRC32/ISIZE is
  verified and trailing zero padding is bounded.
- The in-tree DEFLATE decoder supports stored, fixed-Huffman, and dynamic-Huffman
  blocks, validates Huffman trees, bounds back-references to produced output,
  and verifies gzip CRC32/ISIZE and ZIP CRC32. Stored and deflated ZIP entries
  are supported. ZIP64 end-of-central-directory records, locators, and
  central-directory extra fields are parsed with the same entry/size caps;
  multi-disk archives and unsupported methods fail closed or are skipped with a
  warning. Encrypted entries are skipped with a warning. Nested tar/gzip/ZIP
  archives are scanned in memory to a depth of 8; nested findings retain the
  full `outer!inner!path` provenance and share the same entry/byte caps.
- ustar headers, octal and base-256 sizes, tar checksums, PAX `path`/`size`
  records, and GNU long names are handled. Symlinks, hardlinks, and special
  entries are skipped and counted; no entry is extracted or followed.
- Certificate bundles reuse the offline chain/trust/CRL rules. Text entries
  reuse the local SSH/OpenSSL/Java configuration inspection. Virtual entry
  paths are labeled as `archive!path` and never used as filesystem paths.
- Malformed tar framing or checksums fail the archive. Oversized entries are
  skipped and counted. ZIP general-purpose encryption flags are detected and
  rejected per entry; encrypted counts and entry warnings are reported.
  Encrypted entries are not decrypted or password-tested. Archive compression,
  nested archives, and container manifest interpretation are not yet
  implemented.

### OpenPGP public keys

- `--openpgp-file` accepts binary or ASCII-armored public-key blocks up to
  16 MiB, 16,384 packets, 1,024 keys, and 256 user IDs. Old- and new-format
  packet lengths are supported; partial body lengths fail closed.
- v4 public keys and subkeys are parsed for algorithm, creation time, RSA/DSA/
  ElGamal MPIs, ECC curve OIDs, fingerprint, and key ID. Secret-key packets
  (tags 5/7) are parsed for their public portion and marked; secret bytes are
  never retained or reported.
- Optional detached signature verification accepts a binary or armored v4
  signature and a signed-data file. Binary and canonical-text signatures are
  supported for RSA (SHA-256/384/512) and Ed25519 keys (SHA-1/256/384/512).
  Issuer key IDs are matched against primary keys and subkeys; a mismatch
  reports `failed`. ECDSA, RSA-SHA1, cleartext, and inline signatures report
  `unsupported`.
- Key/subkey revocation signatures (0x20/0x28), certification signatures
  (0x10-0x13), and direct-key signatures (0x1f) are verified against the primary
  RSA/Ed25519 key over the RFC 4880 key/user-ID packet framing. Verification
  covers RSA SHA-256/384/512 and Ed25519 SHA-1/256/384/512.
- Verified revocations set the key revoked flag and produce a high finding;
  failing revocation signatures produce a high finding. Verified self-signatures
  set the self-signed flag and key expiration when the key-expiration subpacket
  is present. SHA-1 self-signatures produce a medium finding.
- `--openpgp-trusted-key-file` supplies an introducer keyring. User-ID
  certification signatures are verified against those keys. With
  `--openpgp-intermediate-key-file`, a bounded breadth-first search (depth 1-8,
  4,096 edges) follows verified certifications through intermediate keys to a
  trusted root. Introductions report the path and depth. Trust levels,
  owner-trust policy, and introducer revocation are not evaluated.
- A verified self-signature means the key signed its own user ID, not that an
  external trusted introducer certified it. Issuer key IDs are advisory;
  verification uses the matching key material, not the claimed issuer. Armor
  headers and CRC lines are ignored; the base64 body is bounded and decoded
  without external tools.

### Webhook delivery

- `--webhook` is a live-scan delivery option. The rendered report is sent as a
  bounded HTTP/1.1 POST with a format-appropriate content type. The URL must be
  absolute `http://` or `https://`; user information, fragments, control
  characters, and redirects are rejected.
- Delivery uses the same resolve-once address policy, pinned connection,
  proxy, `--allow-private` gate, and absolute deadline as artifact fetches.
  Private webhook endpoints require explicit authorization. Delivery failures
  exit non-zero; the local report is still written first.
- `--webhook-retries` (0-5) and `--webhook-backoff-ms` add bounded exponential
  retries inside the overall timeout. Retries do not authenticate the receiver,
  queue, or persist delivery. Operators are responsible for endpoint
  authentication and idempotency when using a shared receiver.

### Syslog delivery

- `--syslog` is a live-scan delivery option. It sends one RFC 5424 UDP message
  per target with target, status, and severity-coded finding codes. The
  endpoint must be `host:port` and is resolved with the same resolve-once
  address policy and `--allow-private` gate as probes.
- Syslog is unauthenticated and unencrypted in this mode. Message content is
  limited to target/status/finding codes; it does not include private key
  material or raw payloads. Operators are responsible for network isolation or
  an external TLS relay.
- Delivery failures exit non-zero after the local report has been written.

### DNSSEC key files

- `--dnssec-key-file` accepts BIND-style DNSKEY/DS zone files up to 16 MiB,
  4,096 records, 1 MiB decoded DNSKEY material, and 1 KiB decoded DS digests.
  Comments, TTL/class fields, and parenthesized records are handled.
- DNSKEY flags, protocol, algorithm, RFC 4034 key tag, public-key length, and
  inferred RSA/ECDSA/EdDSA key size are reported. DS records report key tag,
  algorithm, digest type, and digest length. Weak or unknown algorithms/digests,
  invalid protocol values, non-zone keys, and revoked keys produce findings.
- This mode does not verify RRSIGs, build a trust chain, or validate DS-to-DNSKEY
  digest matches. Use `--dnssec` for live chain validation. Private DNSSEC keys
  are not accepted.

### CAN captures

- `--can-file` accepts text candump/SocketCAN logs up to 256 MiB, 1,000,000
  frames, 4,096 distinct IDs, and 64 payload bytes per frame. It never opens a
  CAN interface or decodes automotive protocols.
- Interface names, frame/byte counts, per-ID summaries, extended/remote/error
  flags, and payload bounds are reported. Unrecognized lines are warnings.
  Captures are inventory evidence only; no message authenticity or safety
  property is claimed.

### ELF/PE/Mach-O binaries

- `--binary-file` accepts ELF, PE, and Mach-O files up to 256 MiB, 256
  sections/load commands, and 256 markers per class. No code is mapped or
  executed.
- ELF architecture, section names, `PT_GNU_STACK` execute status; PE
  architecture, section names, and the Authenticode certificate-table data
  directory size; Mach-O architecture, dylib names, and `LC_CODE_SIGNATURE`
  presence are reported.
- Printable runs are scanned for known crypto-library names, crypto API
  prefixes, and legacy markers. Legacy markers produce a low finding; executable
  ELF stacks and absent PE/Mach-O signing structures produce medium findings.
- Signing-structure presence is not code-signature verification. Authenticode,
  Apple notarization, certificate chains, and binary reproducibility are not
  verified.

### Config language packs

- `--code-audit` now recognizes SQL, HCL/Terraform, YAML, XML, JSON, TOML, and
  PowerShell files in addition to source languages. Patterns are literal and
  case-insensitive over bounded lines.
- Disabled TLS verification (`insecureSkipVerify`, `verify=false`,
  `-SkipCertificateCheck`, `curl -k`), legacy TLS 1.0, and SSLv2 produce
  high/critical findings. Database/PowerShell/.NET/Bouncy Castle crypto APIs are
  inventoried without risk findings.
- Matches carry high/medium/low confidence based on pattern specificity (longer
  API identifiers are higher confidence). Confidence is a triage heuristic, not
  a probability or proof.
- Positive and benign fixtures assert detection and non-detection across every
  source/config language pack, including Zig, Perl, Lua, Haskell, OCaml, Elixir,
  Erlang, Dart, Objective-C, Ada, Fortran, COBOL, and Scheme. Pattern matching
  and constant propagation remain heuristic; they do not prove runtime use,
  reachability, or interprocedural dataflow.

### Authenticode

- `--authenticode-file` accepts PE files up to 256 MiB and CMS blobs up to
  16 MiB. The security data directory, `WIN_CERTIFICATE`, embedded PKCS#7, and
  `SpcIndirectDataContent` digest are parsed.
- The image digest is computed over the PE with the checksum and security
  directory zeroed and the certificate table excluded. SHA-1/256/384/512 are
  supported. The CMS signer is verified over the encapsulated Spc content.
- Invalid CMS signatures and image-digest mismatches are high findings; SHA-1
  image digests are medium. Certificate-chain trust, timestamp countersignatures,
  and revocation are not verified.

### RPM package signatures

- `--rpm-signature-file` accepts RPM files up to 256 MiB and requires an
  `--rpm-key-file` containing an `OpenPGP` RSA public key.
- The signature header RSA signature is verified over the main header, the
  signed SHA-256 header digest is compared, and the signed main-header payload
  digest (SHA-256/384/512) is compared with the payload.
- Header or payload mismatches are high findings; missing or unsupported
  payload digests are medium findings. RPM database trust, key revocation, and
  legacy MD5-only payload digests are not verified.

### APK package signatures

- `--apk-signature-file` accepts APKs up to 512 MiB, signing blocks up to 64 MiB,
  and up to 16 signers. The v2 signing block, signer signed-data, signatures,
  certificates, and digests are parsed.
- Every supported v2 RSA-PKCS#1/RSA-PSS/ECDSA signer is verified over its signed
  data, the signer key must equal the first certificate key, and the chunked
  SHA-256/SHA-512 content digest is recomputed over the ZIP contents, central
  directory, and EOCD.
- Invalid signatures, certificate/key mismatches, and digest mismatches are high
  findings; missing or unsupported schemes are medium. Certificate-chain trust,
  v3 key rotation, source stamps, and Android platform policy are not evaluated.

### DEB package signatures

- `--deb-signature-file` accepts DEB files up to 256 MiB and up to 64 ar members
  and requires a `--deb-key-file` containing `OpenPGP` public keys.
- The `_gpgorigin` member is verified as a detached `OpenPGP` signature over the
  concatenated bodies of preceding non-signature members (`debian-binary`,
  control, and data).
- Invalid signatures are high findings; missing origin signatures or additional
  `_gpg*` roles are medium. Key trust, maintainer/archive roles, and debsigs
  digest-format signatures are not verified.

### Detached package signatures

- Detached CMS/S/MIME or OpenPGP signatures over package files can be verified
  with `--cms-signature-file`/`--cms-data-file` or
  `--openpgp-file`/`--openpgp-signature-file`/`--openpgp-data-file`.
- This verifies the detached signature and content binding. Embedded RPM, APK,
  DEB, JAR, and NuGet package-manager signatures are not yet verified.

### Apple code signatures

- `--apple-signature-file` accepts Mach-O files up to 256 MiB and up to 1,000,000
  code slots. The `LC_CODE_SIGNATURE` superblob, `CodeDirectory`, and CMS blob
  are parsed.
- The CMS signer is verified over the CodeDirectory, the encapsulated content is
  compared to the CodeDirectory, and each code-page hash is recomputed with
  SHA-1/256/384. Hash mismatches and CMS failures are high findings.
- Certificate-chain trust, entitlements, notarization tickets, and timestamp
  countersignatures are not verified.

### Sigstore bundles

- `--sigstore-bundle` accepts a Sigstore JSON bundle up to 16 MiB and an
  optional artifact up to 256 MiB. The embedded certificate must parse as
  X.509; certificate-chain trust, Rekor inclusion, transparency-log identity,
  and timestamping are not verified.
- `messageSignature.messageDigest` supports SHA2-256/384/512. A supplied
  artifact is hashed and compared to the bundle digest. The signature is
  verified over the digest with RSA PKCS#1 v1.5, ECDSA P-256/P-384/P-521, or
  Ed25519.
- `dsseEnvelope` bundles are verified over the DSSE PAE with the embedded
  certificate. When an artifact is supplied, `subject[].digest.sha256` in an
  in-toto statement is compared to the artifact digest. Multiple signatures are
  not all checked; the first signature is used.
- Invalid signatures and digest/subject mismatches are high findings;
  unsupported algorithms are medium. A valid signature proves possession of the
  embedded certificate key, not that the certificate is trusted or that a
  transparency log accepted the entry.
- `--oci-attestation <layout> --sigstore-bundle <bundle>` verifies the bundle
  signature and compares each OCI manifest's `sha256:` digest to a
  messageSignature digest or DSSE in-toto subject. No image layer content is
  hashed or verified in this mode.

### CBOM/SBOM merge provenance and confidence

- Each merged component retains the first source document's fields and gains a
  `sk3w3r:source` property per contributing document. Duplicate keys with
  differing fields are counted as conflicts.
- A `sk3w3r:confidence` property starts at `medium` for a single source. A
  duplicate key with identical fields raises it to `high`; any conflicting
  duplicate lowers it to `low` and keeps it low. Confidence is a merge
  heuristic, not a correctness or trust decision.
- Merge reports expose high/medium/low counts. Properties are capped by the
  normal imported-property limit. `--merge-output` writes normalized
  CycloneDX 1.6/1.7 JSON that can be re-imported with `--cbom-file`, and
  `--merge-spdx` writes SPDX 2.3 tag-value re-importable with `--spdx-file`.

### Local API server

- `--serve` binds a local HTTP/1.1 JSON API. `--api-token` or
  `--api-token-file` is required; requests use `Authorization: Bearer`.
  `--listen` defaults to `127.0.0.1:7878`.
- Request targets are capped at 2 KiB, headers at 16 KiB, bodies at
  `--max-request-bytes` (default 8 MiB, maximum 64 MiB), and connections have
  10-second read/write timeouts. Oversized bodies return 413; missing lengths
  return 411.
- A fixed 60-second window limits requests to `--rate-limit` (default 60) and
  returns 429 with `Retry-After: 60`. The server handles one connection at a
  time in the current implementation.
- Endpoints are `/healthz`, `/v1/version`, `/v1/analyze/trivy`,
  `/v1/analyze/nessus`, `/v1/analyze/sigstore`, `POST /v1/jobs/<kind>`, and
  `GET /v1/jobs/<id>`. Analysis is offline and body-based; the API does not
  accept filesystem paths or launch live scans.
- The job queue is in-memory, capped at 64 records, and processed by one worker
  thread. Jobs do not survive restart. There is no TLS termination, persistence,
  multi-user authorization model, or client retry/backoff policy.

### SIEM/SOAR events

- `--format siem` emits a JSON array of `sk3w3r.siem.v1` events for live scans.
  Each event carries target, address, protocol, status, TLS/cipher/trust/
  revocation/policy fields, a normalized finding array, and error text when
  present.
- Events are derived from the same summary rows as CSV output. They contain no
  additional claims and are not signed; deliver them over an authenticated
  channel when integrity matters. Offline import modes keep their text/JSON
  formats.

### CSV/SARIF round-trips

- Live-scan CSV and SARIF exports are re-importable with `--csv-file` and
  `--sarif-file`. Round-trip tests assert target, protocol, version, and finding
  fields survive the export/import path.
- Round-trips preserve the documented fields only; comments, ordering outside
  the schema, and vendor extensions are not guaranteed.

### Qualys imports

- `--qualys-file` accepts Qualys VM JSON up to 64 MiB and 100,000 normalized
  findings. Common `vulnerabilityList`/`vulnList` and `HostList` shapes are
  recognized.
- Host/IP, QID, title, severity 1-5, port, protocol, service, and diagnosis/
  threat/result text are normalized. Unknown severity becomes informational.
- Imported claims are not verified or re-scanned; no network access is
  performed.

### Nessus imports

- `--nessus-file` accepts UTF-8 Nessus XML up to 64 MiB and 100,000 normalized
  findings. Only `ReportHost`, `ReportItem` attributes, host-IP tags, and
  selected child text are read; DTDs and external entities are not resolved.
- Numeric severity 0-4 maps to info/critical; `risk_factor` is the fallback.
  Plugin ID/title, target, address, port, service, protocol, family, and
  description are normalized.
- Imported claims are not verified or re-scanned. The importer performs no
  network access.

### Trivy imports

- `--trivy-file` accepts Trivy JSON up to 64 MiB and 100,000 normalized
  findings. Only `Results[].Vulnerabilities`, `Misconfigurations`, `Secrets`,
  and `Licenses` are read.
- IDs, titles, severity, target, package, installed/fixed versions, and detail
  text are normalized. CRITICAL/HIGH/MEDIUM/LOW map directly; unknown severity
  becomes informational.
- Imported claims are not verified, deduplicated, or enriched. The importer
  performs no network access and does not execute Trivy.

### Package archives

- `--package-file` accepts ZIP-based JAR/WAR, wheel, NuGet, and Go module
  archives, gzip-compressed npm/Rust crate/apk tarballs, ar-based Debian
  packages with gzip control archives, RPM binary headers, and Maven POM XML,
  up to 256 MiB, 200,000 entries, 4 MiB per inspected entry, and 64 MiB
  inspected across one package. Debian control/data compression other than gzip
  is not supported.
- JAR manifests, wheel `METADATA`, NuGet `.nuspec`, npm `package.json`, Cargo
  manifests, and `go.mod` fields are inventoried with dependencies.
  Crypto-related entry names and JAR signature-file presence are reported.
- Inspected text entries are checked for PEM private-key markers; a match is a
  high finding. JAR/WAR class files without `META-INF` signature files produce a
  medium finding. Signature presence is not signature verification; no code
  signing, certificate chain, package-manager signature, or reproducibility
  claim is made.
- Encrypted ZIP entries are skipped. Unsupported compression and unsupported
  ZIP64 multi-disk layouts fail closed. Entry contents are never written to
  disk.

### Generic non-IP frames

- `--frame-file` accepts CSV rows in `timestamp,bus,id,direction,data,flags`
  order, a header naming those columns, or whitespace `key=value` rows. Logs are
  capped at 256 MiB, 2,000,000 lines, 1,000,000 frames, 4,096 payload bytes per
  frame, 1,024 buses, and 4,096 identifiers.
- Payload data is hex with optional spaces, colons, dashes, or underscores.
  Frame/byte totals, buses, identifiers, empty frames, malformed records, and
  the largest payload are reported. Malformed, empty, and oversized records
  produce findings. No bus device is opened and no vendor protocol is decoded.
- Identifier-list truncation is reported; frames beyond the identifier cap are
  still counted.

### Zigbee captures

- `--zigbee-file` accepts text Zigbee/IEEE 802.15.4 frame summaries up to
  256 MiB and 2,000,000 lines. It never opens a radio or decodes application
  layers.
- Frame counts, PAN IDs, short/extended addresses, broadcasts, and payload
  bounds are reported. Broadcast traffic produces a low-severity finding.
  Captures are inventory evidence only.

### BLE and NFC captures

- `--ble-file` and `--nfc-file` accept UTF-8 text logs up to 256 MiB and
  2,000,000 lines. They never open a Bluetooth or NFC device and do not decode
  link-layer security or card applications.
- BLE reports HCI command/event, ACL/SCO, address, and opcode counts. NFC
  reports APDU counts, status-word success/failure, UIDs, and AIDs. Failed NFC
  status words produce a low-severity finding. Captures are inventory evidence
  only.

### Serial captures

- `--serial-file` accepts UTF-8 text captures up to 256 MiB and 2,000,000
  lines. It never opens a serial port or decodes a device protocol.
- Line/byte counts, text-vs-hexdump bytes, printable/non-printable counts, and
  PEM/OpenPGP BEGIN markers are reported. Private-key BEGIN markers produce a
  high finding.
- Captures are inventory evidence only. No device authenticity, protocol
  correctness, or message integrity is claimed.

### Detached CMS/S/MIME signatures

- `--cms-signature-file` and `--cms-data-file` accept a detached CMS
  `SignedData` signature and its content. The signature file is capped at
  16 MiB, content at 256 MiB, signers at 64, and certificates at 256.
- `SignerInfo` issuer/serial matching selects the embedded certificate.
  Signed attributes require a matching `messageDigest`; the signature is
  verified over the DER `SET OF` attributes. Without signed attributes, the
  signature covers the supplied content.
- RSA PKCS#1 v1.5, ECDSA P-256, and Ed25519 are supported. Certificate-chain
  trust, revocation, timestamping, and content decryption are not performed.
  Unsupported algorithms report `unsupported`; invalid signatures report
  `failed` and gate `--fail-on high`.

### PEM block classification

- `--pem-file` accepts ASCII/UTF-8 PEM bundles up to 16 MiB, 1,024 blocks, and
  1 MiB decoded bytes per block. BEGIN/END labels must match; unknown labels are
  classified but do not fail the file.
- Certificate, CSR, CRL, public-key, private-key, encrypted-private-key,
  PKCS#7/CMS, attributed-certificate, OpenPGP, parameter, and unknown labels are
  recognized. Legacy `Proc-Type`/`DEK-Info` encryption headers are detected.
- Blocks are decoded only to measure length. Private-key bytes are never
  retained or reported. Unknown labels and unencrypted private keys produce
  findings; no certificate, key, or CMS content is validated in this mode.
- Use `--cert-file`, `--csr-file`, `--jks-file`, `--pkcs8-file`, or the relevant
  artifact mode when content validation is required.

### TPM public areas

- `--tpm-public-file` accepts `TPM2B_PUBLIC` blobs up to 16 MiB, 1 MiB per
  public area, and 64 KiB authorization policy. RSA and ECC public areas are
  parsed; other key types fail closed.
- Name algorithm, object attributes, symmetric/scheme algorithms, scheme hash,
  RSA key size/exponent, ECC curve, authorization-policy length, and unique-field
  length are reported. SHA-1 names, RSA keys below 2048 bits, unusual RSA
  exponents, and unknown curves produce findings.
- Private areas, seeds, and quotes are not parsed in this mode. This mode is
  public-area inventory only.

### TPM quote verification

- `--tpm-quote`, `--tpm-quote-signature`, and `--tpm-quote-public` accept a
  `TPMS_ATTEST` quote, a `TPMT_SIGNATURE`, and the attestation key's
  `TPM2B_PUBLIC` area. Signature files are capped at 16 KiB and public areas at
  16 MiB.
- RSASSA/RSAPSS with SHA-256/384/512 and ECDSA P-256/P-384/P-521 are verified.
  SHA-1 and unknown schemes report unsupported. Invalid signatures are high
  findings.
- The attestation-key identity, endorsement key, certificate chain, PCR
  expected-value policy, nonce freshness, and clock policy are not verified.
  A valid signature proves the quote was signed by the supplied key, not that
  the key is trusted or that the platform is healthy.

### TPM attestations

- `--tpm-attest-file` accepts `TPMS_ATTEST` structures up to 16 MiB, 64 PCR
  selections, and 1 MiB per `TPM2B` blob. Quote, certify, and creation layouts
  are parsed; other types are reported as `other` after the common fields.
- Quote PCR selections, clock/reset/restart counters, safe flag, firmware
  version, qualified-signer length, extra-data length, and attestation-digest
  length are reported. SHA-1 PCR selections, empty quote selections, and
  attestations without extra data produce findings.
- Quote signatures and attestation-key identity are not verified. The mode
  proves structure and freshness-field binding only.

### Java JKS keystores

- `--jks-file` accepts JKS v1/v2 files up to 64 MiB, 4,096 entries, 4 KiB
  aliases, 1 MiB encrypted private-key blobs, 1 MiB certificates, and 64
  certificates per chain. JCEKS is detected by magic and rejected because its
  key-entry encoding differs.
- Private-key blobs are skipped by length and never decrypted or emitted.
  Trusted-certificate and private-key chain certificates are summarized with the
  normal offline PKIX, trust, and CRL rules.
- The 20-byte JKS integrity digest is required but not verified because no
  store password is accepted. Findings cover empty private-key chains, invalid
  chains, empty trusted-certificate entries, and the standard certificate risk
  set. JKS-specific findings and certificate risk are both gated by
  `--fail-on`.

### PKCS#12 containers

- `--pkcs12-file` accepts PKCS#12/PFX files up to 64 MiB. The parser supports
  unencrypted `data` safe contents and PBES2 encrypted safe contents using
  PBKDF2-HMAC-SHA1/256/384/512 and AES-128/256-CBC. Legacy PKCS#12 PBE, RC2,
  3DES, AES-192, and unsupported PRFs fail closed.
- Password sources are `--pkcs12-password` or `--pkcs12-password-file`
  (mutually exclusive). Inline passwords are visible in process arguments;
  the file option is preferred. Password bytes are capped at 1024 and zeroed
  after the audit as a best-effort safe-Rust measure.
- Certificate bags are extracted and summarized with the normal offline chain,
  trust, and CRL rules. Private-key bags and shrouded key bags are counted with
  their algorithm name where visible; private-key bytes are never retained or
  emitted.
- The PKCS#12 integrity MAC is reported as present but is not verified. A wrong
  password is detected through authenticated padding/decryption failure, but
  the MAC is not a substitute for either. Malformed decrypted safe contents
  are reported as decryption failures.

### PKCS#8 private keys

- `--pkcs8-file` accepts unencrypted `PrivateKeyInfo` and
  `EncryptedPrivateKeyInfo` PEM or DER files up to 16 MiB, 256 blocks, and
  1 MiB decoded DER per block. Private-key and ciphertext bytes are measured
  but never retained or emitted.
- Unencrypted keys report algorithm, inferred key size, and curve. RSA key size
  comes from the private-key modulus; EC curves come from the algorithm
  parameters; PQC keys map to their standard security level. An unencrypted
  key is a medium finding, RSA keys below 2048 bits are high findings, and
  unknown algorithms/ciphers are low findings.
- Encrypted keys report the PBES2 envelope and AES-128/192/256-CBC scheme when
  recognized. No decryption, password prompting, or password storage is
  performed.
- This mode is metadata-only. It does not verify that the private key matches a
  certificate, does not perform private-key operations, and does not validate
  key consistency.

### WireGuard configurations

- `--wireguard-file` accepts UTF-8 WireGuard configuration text up to 4 MiB,
  4,096 peers, and 256 addresses/`AllowedIPs` entries per section. Unknown
  sections and malformed key/value lines are warnings.
- Public keys are reported as written. Private and preshared keys are decoded
  only to validate the required 32-byte length and to set a presence flag;
  their values are never stored in the model or emitted in reports.
- Findings cover missing/invalid interface private keys, missing/invalid peer
  public keys, invalid preshared keys, and configurations with no peers.
  WireGuard's cryptographic algorithms are fixed; no cipher-suite risk score is
  inferred from configuration text.

### OpenSSH public keys

- `--ssh-key-file` accepts OpenSSH `authorized_keys`/host-key lines. Files are
  capped at 16 MiB, keys at 4,096, key blobs at 64 KiB, and comments at 512
  bytes. Empty lines and `#` comments are ignored; malformed lines become
  bounded warnings.
- RSA, ECDSA, Ed25519, security-key variants, DSA, and certificate public keys
  are parsed from the SSH wire blob. The text key type must match the blob type.
  Fingerprints are standard OpenSSH SHA-256 fingerprints of the full blob.
- Certificate inventory is public-key-only: CA signatures, principals,
  validity, critical options, and extensions are not validated in this mode.
  Findings cover DSA keys and RSA keys below 2048 bits. Private key files are
  not accepted.

### JWT/JWS/JWE tokens

- `--jwt-file` treats each non-empty, non-`#` line as one compact token. Files
  are capped at 16 MiB, tokens at 4,096, headers at 64 KiB, payloads at 1 MiB,
  critical-header names at 32, and audiences at 32. Malformed lines become
  bounded warnings.
- JWS/JWE headers and JWS registered claims (`iss`, `sub`, `aud`, `exp`, `nbf`,
  `iat`, `jti`) are parsed with the bounded JSON reader. Arbitrary claims and
  raw payload bytes are not retained or reported.
- Optional signature verification uses `--jwt-hmac-key-file` for HS256/384/512
  or `--jwt-public-key-file` for RS256/384/512, PS256/384/512, ES256/384/512,
  and EdDSA. HMAC keys are raw bytes capped at 64 KiB; public keys are SPKI
  PEM/DER capped at 16 MiB, and the first key is used.
- Verification is exact: `alg=none` is never accepted, the key type must match
  the algorithm, ECDSA signatures use raw JOSE `R||S`, RSA-PSS salt length
  equals the hash length, and HMAC comparison is constant-time. Unsupported
  algorithms or malformed keys report `unsupported`; invalid signatures report
  `failed`.
- No JWE decryption, JWK/JWKS key selection, certificate-chain validation, or
  issuer/audience policy is performed. A `failed` verification contributes a
  high-severity gate when `--fail-on high` or lower is requested.
- Findings cover `alg:none`, missing algorithms, empty signatures, remote
  `jku`/`x5u` key references, critical headers, `RSA1_5`, `enc:none`, missing
  expiration, expiry, and not-yet-valid tokens. Reports must not be read as
  proof that a token was accepted by any verifier.

### JWK/JWKS keys

- `--jwk-file` accepts one JWK object or a JWKS `keys` array up to 16 MiB, 4,096
  keys, 32 key operations per key, and 16 `x5c` entries. Decoded key material is
  capped at 16 KiB per key.
- RSA modulus, EC/OKP curve, and symmetric key lengths are inferred. Private
  fields (`d`, `p`, `q`, `dp`, `dq`, `qi`, `oth`, `priv`) and symmetric `k` are
  detected only to set a presence flag; their bytes are never placed in the
  model or reports.
- Findings cover RSA keys below 2048 bits, symmetric keys below 128 bits,
  private/symmetric material in imported evidence, and unknown key types.
  JWK `use`, `alg`, `kid`, `key_ops`, and `x5c` counts are reported as imported
  claims, not verified policy.

### Standalone public keys

- `--public-key-file` accepts PEM `PUBLIC KEY` blocks or one DER
  `SubjectPublicKeyInfo`. Files are capped at 16 MiB, DER keys at 16 KiB, and
  bundled keys at 256 per file. Private keys, PKCS#1 `RSA PUBLIC KEY` blocks,
  and certificates are not accepted in this mode.
- Key material is summarized, never copied into reports. Findings cover RSA
  keys below 2048 bits, RSA exponents at or below 3, unrecognized EC curves,
  unknown algorithms, and PQC key inventory.
- No trust, chain, revocation, or usage decision is made: a public key has no
  issuer or certificate context.

### PKCS#10 certification requests

- `--csr-file` accepts PEM `CERTIFICATE REQUEST`/`NEW CERTIFICATE REQUEST`
  blocks or one raw DER request. Files are capped at 16 MiB, DER requests at
  65 KiB, and bundled requests at 256 per file.
- The core parser validates the request-info version, subject, public key,
  attributes wrapper, signature algorithm, and BIT STRING framing. It never
  allocates and borrows the request from the input.
- Self-signatures are verified with the same RSA PKCS#1/PSS, ECDSA,
  Ed25519/Ed448, ML-DSA, and SLH-DSA dispatch used for certificate chains.
  Unsupported algorithms are reported as `csr_signature_unchecked`, never as
  valid.
- Findings cover invalid self-signatures, MD5/SHA-1 signature algorithms, RSA
  keys below 2048 bits, RSA exponents at or below 3, and PQC key inventory.
  Requested SANs and other attributes are currently retained as opaque bytes,
  not interpreted.

### Local host audit

- `--host-audit` walks operator-supplied paths only. It never follows symlinks,
  never reads special files, and caps depth at 32, directory entries at 200,000
  per directory, regular files at 100,000, per-file size at 8 MiB, and total
  bytes at 512 MiB. Oversized files, symlinks, unreadable paths, and cap stops
  are counted in the report; evidence is never silently truncated.
- Directory entries are sorted before traversal for deterministic output. Files
  are read once, never executed, and never written back. No network access is
  performed by the walker.
- Certificate bundles are summarized with the same offline chain, key,
  extension, validity, name-constraint, trust, and local CRL rules as
  `--cert-file`. A bundle is treated as an ordered chain; trust-store bundles
  with unrelated certificates may therefore produce chain-order findings.
- Configuration parsing recognizes SSH (`Ciphers`, `MACs`, `KexAlgorithms`,
  `HostKeyAlgorithms`, `PubkeyAcceptedAlgorithms`, `CASignatureAlgorithms`),
  OpenSSL (`CipherString`, `Ciphersuites`, `MinProtocol`, `MaxProtocol`,
  `Groups`, `Curves`, `SignatureAlgorithms`), Java security properties
  (`jdk.tls.disabledAlgorithms`, `jdk.certpath.disabledAlgorithms`), nginx
  (`ssl_protocols`, `ssl_ciphers`, `ssl_prefer_server_ciphers`,
  `ssl_ecdh_curve`), Apache (`SSLProtocol`, `SSLCipherSuite`,
  `SSLHonorCipherOrder`), HAProxy (`ssl-default-bind-options`,
  `ssl-default-bind-ciphers`, `ssl-min-ver`, `ssl-max-ver`), and systemd
  (`TLSProtocol`, `TLSCipherSuites`, `TLSVerify`). At most 20,000 lines and 256
  directives are inspected per file. Semicolon and `#` terminators are stripped
  from directive values.
- Only textual directive values are checked; includes, environment overrides,
  compiled defaults, and application-specific semantics are not resolved.
  Findings are configuration evidence, not proof of runtime behavior.

### Reports

- Text, HTML, JSON, SARIF, and CSV emitters consume bounded result models.
- HTML uses a restrictive CSP and no scripts or external assets. JSON and
  SARIF use the shared string escaper. Text and CSV strip terminal controls;
  CSV fields additionally neutralize CR/LF and quote metacharacters.

### Certificate Transparency

- Embedded SCT lists accept the RFC 6962 DER `OCTET STRING` wrapper.
- SCT signatures cover the RFC 6962 `digitally-signed` structure including the
  bounded `CtExtensions` vector.
- Precertificate SCTs are verified by deleting the SCT extension from the final
  TBSCertificate, hashing the issuer SPKI, and using `precert_entry` framing.
  Issuer-key changes between precertificate and final certificate are not
  reconstructed.
- Log IDs are SHA-256 over the DER SPKI; configured keys are bounded.
- When `--ct-log-url` is supplied, the probe fetches `get-sth` and
  `get-proof-by-hash`, verifies the signed tree head with the log key, rebuilds
  the RFC 6962 `MerkleTreeLeaf` for x509 or precert entries, and checks the
  audit path against the signed root.
- `--ct-log-list` fetches one v3 log-list JSON document, keeps valid SPKI keys
  and their URLs, derives log IDs locally, and bounds the number of logs.
  It cannot be combined with explicit `--ct-log`/`--ct-log-url` inputs.
- STH/proof responses, audit paths, JSON depth, object/array sizes, and URLs
  are bounded. Inclusion fetches use the same resolve-once SSRF policy,
  redirect rejection, and trust store as other HTTPS artifacts; a custom
  `--ca-bundle` must therefore be able to verify the CT log and log-list
  endpoints.

### CRLs

- Complete and delta CRLs must share issuer, scope, signature, and a matching
  base/CRL number; the delta `thisUpdate` cannot predate its base.
- `certificateIssuer` applies to following indirect entries; a non-indirect
  CRL carrying that entry extension is rejected.
- Issuing-distribution-point flags gate applicability. Partial reason
  coverage never establishes a `good` status, and attribute-certificate CRLs
  are ignored for public-key certificates.
- CRL signers must carry `cRLSign` when key usage is present. Indirect CRLs
  are verified against a matching certificate already present in the chain.
- Orphan deltas cannot clear entries but affirmative revocations are retained.

### OCSP

- Requests use SHA-1 CertID identifiers and a 16-byte nonce extension.
- GET uses standard base64 with `+`, `/`, and `=` percent-encoded; POST is the
  fallback transport.
- Responses must echo the nonce, match the leaf serial, be within
  `nextUpdate`, and verify against the issuer or a delegated responder
  certificate with `id-kp-OCSPSigning`.
- Active status is accepted only for serial-matched, signature-verified
  good/revoked responses.

### LDAP/LDAPS

- LDAP target scans issue a bounded RFC 4511 `StartTLS` extended request
  before the TLS probe. CRL fetching uses an anonymous simple bind only; no
  credentials are sent.
- Search scope, filter, attributes, size, and message counts are bounded.
- LDAPS requires a trust store and verifies the server chain and hostname.
- TLS 1.2 and TLS 1.3 LDAPS use the same reusable encrypted sessions as
  HTTPS.

### VNC

- The VNC upgrade reads the 12-byte RFB version, replies with RFB 003.008,
  reads bounded security-type lists, and selects TLS security type 18 only
  when advertised. Other security types are refused without credentials.

### RDP

- The RDP upgrade sends a bounded X.224 Connection Request with an RDP
  Negotiation Request for TLS, validates the X.224 length and negotiation
  response, and starts TLS only when the server selects TLS or CredSSP.
  Standard RDP security is refused.

### IRC, NNTP, ManageSieve, and MSSQL

- The IRC upgrade sends `CAP LS 302`, `NICK`, `USER`, and `STARTTLS`; accepts
  numeric 670; answers bounded `PING` lines; and stops on refusal numerics.
- NNTP accepts 200/201 greetings and requires a 382 response to `STARTTLS`.
  NNTPS is implicit TLS with no plaintext upgrade.
- ManageSieve reads bounded capability lines until `OK`, sends `STARTTLS`,
  and requires an `OK` response before TLS.
- MSSQL sends a bounded TDS `PRELOGIN` with `ENCRYPT_ON`, validates the
  response option table in big-endian form, and starts TLS only when the
  server selects encryption on/required. No SQL authentication is attempted.

### XMPP

- The XMPP upgrade sends a bounded stream header using the target host and
  requires a `<starttls` feature before requesting TLS.
- XML-like framing is read bytewise with a 16 KiB cap; TLS starts only after
  a complete `<proceed>` element.

### MySQL

- The MySQL upgrade reads one bounded protocol-10 handshake packet, requires
  the `CLIENT_SSL` capability, and sends a 32-byte `SSLRequest` with bounded
  capability flags before the TLS handshake.

### IKEv2

- The probe sends a bounded IKE_SA_INIT request and, when an IKEv2 PSK is
  supplied with `--ike-psk-file`, completes an authenticated IKE_AUTH
  exchange. `--ike-id` selects IDi and defaults to the target host.
- Without a PSK file, client certificate, or `--ike-eap-tls`, the probe still
  sends an EAP-only IKE_AUTH to inventory EAP negotiation, but cannot complete
  authentication.
- With `--client-cert` and `--client-key`, the certificate-AUTH path sends
  IDi, CERT, and an RSA/SHA-1 AUTH signature and verifies the responder AUTH
  and certificate when the responder selects certificate authentication.
- With `--ike-eap-tls` and `--client-cert`/`--client-key`, the probe completes
  EAP-TLS. It answers EAP/Identity when requested, starts a TLS 1.2 client
  handshake, requires the responder to request a client certificate, validates
  the EAP-TLS server certificate against the configured trust store and target
  host name, and only then completes the handshake.
- EAP-TLS data is carried only in encrypted IKE_AUTH messages. Each request
  uses a fresh message ID and IV. Inbound fragments are reassembled using the
  four-byte length prefix when the L flag is set, and outbound TLS flights are
  split into bounded fragments with L/M flags and fragment ACKs. Reassembly is
  capped at 64 KiB and 128 fragments, and malformed length/M combinations are
  refused.
- The EAP-TLS MSK is the first 64 bytes of 128 bytes exported through the
  RFC 5705 TLS 1.2 exporter with the RFC 5216 PRF label
  `client EAP encryption` and an empty context. RFC 9190's
  `EXPORTER_EAP_TLS_Key_Material` label applies to TLS 1.3 and is not used
  because this probe forces TLS 1.2. The final initiator and responder AUTH
  payloads are keyed with the MSK. The responder is marked authenticated only
  when its MSK AUTH verifies; an intermediate certificate AUTH is parsed when
  present, but the EAP-TLS server certificate is the server-authentication
  check.
- `--ike-eap-tls` requires `--client-cert` and `--client-key` and cannot be
  combined with `--ike-psk-file`. EAP-TLS with TLS 1.3, EAP-TLS session
  resumption, and revocation checks inside the EAP-TLS TLS handshake are not
  implemented. Non-EAP certificate AUTH uses RSA/SHA-1 only; SHA-2 and ECDSA
  responder AUTH signatures remain unsupported.
- Configuration payload attributes are parsed into assigned addresses, DNS
  servers, and application version, but the probe does not send a CP request.
- IKE_AUTH derives SKEYSEED and the direction-specific SK_d/SK_ai/SK_ar/
  SK_ei/SK_er/SK_pi/SK_pr keys with the negotiated PRF, encrypts IDi, AUTH,
  child-SA, TSi, and TSr, and verifies the responder AUTH payload.
- Supported IKE encryption is AES-CBC-128/256, AES-GCM-16-128/256, and
  ChaCha20-Poly1305; integrity is HMAC-SHA2-256-128 or HMAC-SHA2-512-256;
  PRF is HMAC-SHA2-256 or HMAC-SHA2-384.
- X25519, ECP-256/384/521, and MODP-2048/3072/4096 key exchanges are
  supported. ECP public values use the IKEv2 x||y encoding without the
  uncompressed-point prefix.
- The probe does not install ESP SAs or send application traffic.
- Transform, proposal, payload, cookie, and response sizes are capped.
  Proposals and transforms are parsed linearly with no recursion.
- A COOKIE notify triggers at most two retries with the cookie as the first
  payload; `INVALID_KE_PAYLOAD` and `NO_PROPOSAL_CHOSEN` are reported as
  findings rather than retried.
- `INVALID_KE_PAYLOAD` triggers a bounded retry with the responder's suggested
  group when that group is supported. Unsupported suggested groups are reported
  rather than probed further.

### IKEv1

- With `--ike-psk-file`, `--protocol ikev1` completes PSK-authenticated Main
  Mode (six messages) or Aggressive Mode (three messages) and then negotiates
  an ESP Quick Mode child SA. `--ikev1-aggressive` selects Aggressive Mode;
  without a PSK file the probe only inventories the responder's ISAKMP SA.
- IKEv1 uses the RFC 2409 keys: SKEYID for PSK, SKEYID_d/a/e, Appendix B key
  expansion, phase-1 IV from `hash(g^xi | g^xr)`, and the chained Quick Mode
  IVs. HASH_I/HASH_R and HASH(1)/HASH(2)/HASH(3) are verified before the
  exchange is reported authenticated.
- The offer is AES-CBC-128 or AES-CBC-256 with SHA-1 or SHA-2-256, PSK
  authentication, MODP-2048, and a bounded lifetime. Quick Mode offers
  AES-CBC-128 with HMAC-SHA1-96, tunnel encapsulation, seconds lifetime, and
  no PFS. Responder transforms and attributes are parsed with size caps.
- IKEv1 RSA-signature authentication, XAUTH, mode-config, NAT-T, and PFS Quick
  Mode are not implemented.
- Main Mode, Aggressive Mode, and Quick Mode are interop-tested against
  Libreswan 5.4.1 with PSK.

### Application service protocols

- A bounded service fingerprint registry maps default ports and textual
  banners to protocol labels. Explicit `--protocol` selection remains
  authoritative; the registry drives default-port inference and banner
  classification.
- MQTT 3.1.1 inventory sends a bounded `CONNECT` with a random client ID and
  parses `CONNACK` return code and session-present bit. `--protocol mqtt`
  probes plaintext TCP; `--protocol mqtts` performs TLS first and requires a
  configured trust store (`--ca-bundle`). TLS 1.3 is attempted first and TLS
  1.2 is retried only when the responder selects it.
- AMQP 0-9-1 sends the protocol header and parses `connection.start`,
  including product/version table entries and SASL mechanisms/locales.
- Kafka sends `ApiVersions` v0 and parses the broker API ranges; malformed or
  oversized frames are rejected.
- NATS parses the initial `INFO`, then sends `CONNECT`/`PING` and requires
  `PONG` before reporting the session authenticated. `--protocol natss`
  performs the NATS TLS upgrade after `INFO`; `--protocol nats` remains
  plaintext and reports `tls_required` when the server demands TLS.
- STOMP sends a bounded `CONNECT` with `accept-version:1.2,1.1,1.0` and parses
  `CONNECTED` or `ERROR`. `--protocol stomps` performs the same exchange inside
  TLS. Versions below 1.2 produce a legacy-protocol finding.
- Plaintext service probes are reported with a `service_plaintext` finding.
  Service responses are capped; short bodies and impossible framing are
  rejected.

### DTLS

- The probe completes an authenticated DTLS 1.2 handshake over UDP. It follows
  one or more `HelloVerifyRequest` cookie retries on the same socket, excludes
  the first ClientHello and HelloVerifyRequest from the transcript, parses
  `ServerHello`, `Certificate`, `ServerKeyExchange`, `CertificateRequest`, and
  `ServerHelloDone`, sends the client flight, and verifies the server
  `Finished`. The client `Finished` is sent only after the key schedule is
  derived.
- ECDHE and DHE key exchange are supported with AES-128/256-GCM,
  ChaCha20-Poly1305, AES-128-CBC-SHA256, and AES-256-CBC-SHA256/384 suites.
  Extended master secret is used when negotiated and the legacy master-secret
  derivation is used otherwise.
- The probe only advertises cipher suites it can authenticate end to end.
  Static-RSA and SHA-1-CBC suites are not offered.
- Records are capped at one datagram each; handshake messages are reassembled
  from bounded fragments with per-message size, count, and duplicate limits.
- DNS targets send SNI in the ClientHello; IP-literal targets do not.
- Certificate chains use the same X.509 summaries as TLS, including
  issuer/signature checks between adjacent certificates. The configured trust
  store, name constraints, and target hostname are applied to the chain and
  reported as `trust=yes|no`.
- `--dtls13` selects DTLS 1.3. The probe completes certificate-authenticated
  DTLS 1.3 with X25519, AES-128/256-GCM or ChaCha20-Poly1305, unified record
  headers, masked record sequence numbers, cookie `HelloRetryRequest`,
  `CertificateVerify` over the DTLS transcript, server `Finished`, and a
  client `Finished`. The transcript uses TLS-style handshake messages as
  required by RFC 9147, and the `dtls13` HKDF label prefix is used.
- DTLS 1.3 client authentication, session resumption, 0-RTT, connection IDs,
  and key updates are not implemented. The probe does not send application
  data or install child SAs.
- A responder that negotiates DTLS 1.0 is reported as an
  authenticated-inventory failure with `finished=false`. Alerts, abrupt
  closures, malformed fragments, and unexpected versions are reported or
  rejected.
- `ServerKeyExchange` signatures are verified against the leaf certificate
  for supported RSA, RSA-PSS, ECDSA, and Ed25519 schemes. A missing or invalid
  signature prevents the client flight and is reported as unverified.

### QUIC

- QUIC handshakes support v1 and v2. Version 2 uses the RFC 9369 Initial
  salt, `quicv2 key`/`quicv2 iv`/`quicv2 hp`/`quicv2 ku` labels, the v2
  long-header packet-type mapping, and the v2 Retry integrity key and nonce.
  `--quic-version v1|v2` selects the handshake version; v1 is the default.
- The QUIC probe sends a 1200-byte long-header packet with an unsupported
  version and inventories the Version Negotiation response.
- When v1 is advertised, it also sends a protected QUIC v1 Initial containing a
  TLS ClientHello and QUIC transport parameters, derives RFC 9001 Initial keys,
  decrypts the responder Initial, and captures the ServerHello. The ClientHello
  offers TLS_AES_128_GCM_SHA256, the `X25519MLKEM768` (0x11ec) hybrid group, and
  X25519, with key shares for both groups. Large ClientHellos are split across
  CRYPTO frames carried by multiple Initial packets, each padded to the
  1200-byte minimum without exceeding it, so responders that enforce the
  conservative pre-validation datagram size still reply.
- For `X25519MLKEM768`, the client sends an ML-KEM-768 encapsulation key
  followed by its X25519 public key, decapsulates the server's ML-KEM
  ciphertext, and derives the TLS 1.3 handshake secret from the concatenated
  ML-KEM and X25519 shared secrets. If the server selects X25519, the classical
  shared secret is used instead.
- Handshake traffic keys are derived from the selected shared secret and the
  ClientHello/ServerHello transcript. The probe sends ACKs, decrypts Handshake
  packets, and captures EncryptedExtensions/ALPN, the certificate chain,
  CertificateVerify, and Finished. CertificateVerify and Finished are verified;
  the client Finished, computed over the transcript including the server
  Finished, is then sent to complete the handshake. Retry packets are
  integrity-checked and coalesced packets are parsed with per-packet headers.
- QUIC certificate chains are summarized with adjacent-issuer signature checks,
  checked against the configured trust store and name constraints, matched
  against the target hostname or IP SAN, and checked against configured CT log
  keys, CT log-list inclusion proofs, local CRLs, and the shared `--fetch-crl`
  and `--fetch-ocsp` HTTP paths. DoQ and HTTP/3 are implemented on top of the
  same handshake and 1-RTT packet layer. Application key updates are detected
  and applied on receive, with the client key phase advanced before the next
  outgoing ACK or request packet.
- `--protocol h3` sends one GET request immediately after the verified
  handshake; the path is configurable with `--http-path` (default `/`). The
  client control stream carries SETTINGS with a zero QPACK table capacity,
  zero blocked streams, and a 64 KiB field-section limit. Requests use
  static-table QPACK and literal fields only.
- Server control streams are parsed up to 64 KiB and response streams are
  buffered up to 16 MiB. The client advertises 32 MiB connection and
  bidirectional-stream flow-control credit so a bounded multi-megabyte
  response can complete in one probe. DATA payloads are counted for reporting.
  GREASE and unknown HTTP/3 frames are skipped; dynamic QPACK references and
  push promises are rejected as unsupported.
- Short-header packet numbers are reconstructed from the largest authenticated
  packet number per RFC 9000, including truncated one-, two-, and three-byte
  forms used by large streamed responses.
- Server 1-RTT packets may arrive coalesced with Handshake traffic; the
  application exchange starts after the client Finished and keeps ACKing
  received packets until the response stream FIN.
- Version Negotiation parsing requires a long-header bit, version zero, valid
  connection ID lengths, and a non-empty multiple-of-four version list. Some
  responders set the fixed bit differently, so the fixed bit is not required.
- Advertised versions are capped and deduplicated. QUIC v1/v2 are labeled;
  draft and unknown versions are reported as such.

### Proxies

- HTTP CONNECT and SOCKS5 (no-auth or username/password).
- Proxy addresses are explicitly configured and exempt from the target SSRF
  policy; target addresses are still resolved and policy-checked before
  tunneling.
- CONNECT and SOCKS5 requests carry the pinned target IP.
- Plain HTTP through an HTTP proxy uses absolute-form requests, so the proxy
  performs target resolution. This is documented as a proxy-trust boundary.

## Reporting

There is no external bug-bounty or third-party disclosure channel. Security
issues are tracked and fixed in-repository like any other defect. A fix is not
complete until it has a regression test, a hostile-input test where relevant,
and a release-gate run.
