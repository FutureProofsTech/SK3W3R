# Capability Inventory

Detailed inventory of implemented capabilities. For the authoritative
remaining-work register, see [`../GAPS.md`](../GAPS.md). For the full scope
matrix, see [`../PLAN.md`](../PLAN.md).

## Implemented capabilities

- Workspace: `sk3w3r-core` (`no_std`, no allocation) + `sk3w3r` (`std` host)
- Bounds-checked `Reader` with truncation/overflow errors
- Allocation-free hex and base64 encode/decode
- Central limits and shared error taxonomy
- Strict target parser: hostnames, IP literals, bracketed IPv6, protocol inference
- CLI contract: help/version, format/output, timeout/concurrency caps, `--allow-private`
- Iterative DER/TLV cursor with 16-level depth cap, strict lengths, high tags
- X.509 OID table (classical + PQC), Name/RDN parsing, TLS chain framing
- X.509 Certificate/TBSCertificate parsing: version, serial, validity, SPKI, unique IDs, extension wrapper
- X.509 extensions and SAN: critical flags, DNS/IP/email/URI, directory names, registered IDs
- X.509 validity decoding with expired, not-yet-valid, and expiring-soon findings
- SCT verification from X.509 extensions, TLS certificate-entry extensions, and OCSP SingleResponse extensions, including version rejection and hostile-server protocol tests
- RFC 5280 path builder with alternate/cross-signed issuer candidates, validity, basic-constraint, path-length, key-usage, critical-extension, name-constraint, and policy-tree validation; PKITS-style and name-constraint corpora
- Key inventory: RSA bits/exponent, EC curve, EdDSA sizes, plus weak-key findings
- TLS record/handshake framing, protocol versions, TLS 1.2/1.3 `ServerHello` + HRR detection
- TLS ClientHello probe builder: X25519MLKEM768, SecP256r1MLKEM768, SecP384r1MLKEM1024, and pure ML-KEM, Encrypted ClientHello, legacy downgrade, static RSA, certificate read
- Full TLS 1.0 and TLS 1.1 client handshakes with RSA key exchange, 3DES/AES-CBC, MD5/SHA-1 PRF, and extended master secret
- TLS 1.2 Certificate, CertificateStatus, ServerKeyExchange, and CertificateRequest parsing, multi-record handshake reassembly, stapled OCSP capture with signature verification, ECDHE/DHE parameter inventory, mTLS request reporting, and CBC/static-RSA suite reporting
- TLS 1.3 client `Certificate`/`CertificateVerify` builder with Ed25519, ECDSA P-256/P-384/P-521, and RSA-PSS signing for mTLS credential modes, plus `--client-cert`/`--client-key` loading for TLS 1.3 probes and the TLS 1.2/1.3 HTTPS client
- In-memory TLS probe pipeline with typed ServerHello/certificate/alert summaries
- Transport foundation: IP/SSRF policy, DNS-pinned resolution, deadline-bounded TCP streams
- Bounded scoped worker pool, OS entropy, multi-target scan orchestration
- STARTTLS upgrades for SMTP, IMAP, POP3, FTP, PostgreSQL, LDAP, XMPP, IRC, NNTP, ManageSieve, MSSQL TDS PRELOGIN, and MySQL, RDP X.224 TLS negotiation, VNC RFB TLS security negotiation, plus implicit-TLS variants SMTPS/IMAPS/POP3S/FTPS/NNTPS/LDAPS/IRCS/SIPS/MQTTS/AMQPS/KAFKAS
- SSH banner/KEXINIT inventory plus real `mlkem768x25519-sha256` hybrid and curve25519 key exchange, with RSA-SHA2, ECDSA P-256, and Ed25519 host-key signature verification, OpenSSH host-certificate parsing with CA-signature/principal/validity checks, SHA-256 fingerprints, selected-KEX reporting, findings for weak KEX, SHA-1 host keys, CBC/legacy ciphers, and weak MACs, plus NEWKEYS/AES-CTR/HMAC-SHA-256 transport establishment and encrypted `ssh-userauth` service acceptance
- IKEv2 SA_INIT and authenticated IKE_AUTH (`--protocol ike`, `--ike-psk-file`, `--ike-id`, `--client-cert`/`--client-key`) with bounded proposal/transform parsing, cookie challenge retry, `INVALID_KE_PAYLOAD` group retry, AES-CBC/AES-GCM/ChaCha20-Poly1305, SHA-2 PRF/HMAC offers, X25519/ECP-256/384/521/MODP-2048/3072/4096 groups, SKEYSEED/PRF+ derivation, encrypted SK payloads, PSK and RSA/SHA-1 certificate AUTH, configuration-payload parsing, child-SA reporting, notify reporting, and weak-algorithm/PQC findings
- IKEv1 PSK Main Mode, Aggressive Mode, and Quick Mode (`--protocol ikev1`, `--ike-psk-file`, `--ikev1-aggressive`) with SKEYID/IV derivation, HASH verification, ESP child-SA reporting, and Libreswan 5.4.1 interop
- IKEv2 EAP-TLS initiator authentication (`--protocol ike --ike-eap-tls --client-cert ... --client-key ... --ca-bundle ...`) with EAP Identity/Start handling, a bounded TLS 1.2 client handshake and client certificate authentication, EAP-TLS fragment/reassembly in both directions, RFC 5705/RFC 5216 MSK derivation, MSK-keyed final IKE_AUTH in both directions, and verified responder authentication; interop-tested against Libreswan 5.4.1 (TLS 1.2 only; server certificate trust is required)
- Service protocol inventory: MQTT 3.1.1 (`mqtt`/`mqtts`), AMQP 0-9-1 `connection.start` (`amqp`), Kafka `ApiVersions` (`kafka`), NATS `INFO`/`CONNECT` (`nats`/`natss`), and STOMP 1.0/1.1/1.2 (`stomp`/`stomps`), including TLS 1.3/1.2 fallback, server product/version details, authentication/TLS requirements, and plaintext-transport findings
- Authenticated DTLS 1.3 handshakes (`--protocol dtls --dtls13`) with cookie `HelloRetryRequest`, unified headers, encrypted record sequence numbers, X25519, AES-128/256-GCM and ChaCha20-Poly1305, certificate/CertificateVerify/Finished verification, and client `Finished`; interop-tested against Pion DTLS v4
- Authenticated DTLS 1.2 handshakes (`--protocol dtls`) with `HelloVerifyRequest` cookie retry, record and handshake-fragment reassembly, ECDHE/DHE AES-GCM/ChaCha20-Poly1305/AES-CBC-SHA256/384 suites, extended master secret, record protection, client flight, verified server `Finished`, trust/hostname/constraint policy, certificate-chain summaries, `ServerKeyExchange` signature verification, and weak-cipher/version/PQC findings
- QUIC version-negotiation inventory (`--protocol quic`) with a minimum-sized unsupported-version probe, advertised v1/v2/draft version reporting, long-header variant tolerance, plus a QUIC v1/v2 Initial/handshake exchange (`--quic-version v1|v2`) that offers `X25519MLKEM768` and X25519, decapsulates the real hybrid share, captures ALPN, the server certificate chain, CertificateVerify, Finished, sends the client Finished, supports optional Encrypted ClientHello with `--probe ech`, and reports the selected key-exchange group, ECH status, trust-anchor status, hostname coverage, CT SCT/inclusion status, local/active CRL revocation, active OCSP, QUIC key-update handling, and QUIC/PQC findings
- HTTP/3 over QUIC (`--protocol h3`, configurable with `--http-path`) with the verified QUIC v1 handshake, optional Encrypted ClientHello with `--probe ech`, immediate client control-stream SETTINGS and request-stream FIN, static-table QPACK, 32 MiB flow-control credit, 16 MiB bounded response buffering, RFC 9000 packet-number reconstruction, key updates, server control-stream SETTINGS, GREASE/unknown-frame skipping, DATA body accounting, and status/header/HSTS reporting
- DNS over UDP with automatic TCP retry on truncation, DNS over TLS (`--protocol dot`, verified TLS 1.2/1.3 with `dot` ALPN), DNS over HTTPS (`--protocol doh`, verified TLS/HTTP2 POST to `/dns-query`), and DNS over QUIC (`--protocol doq`, verified QUIC v1 with `doq` ALPN, Retry tokens, 1-RTT STREAM framing, RFC 9250 message IDs, a persistent multi-query session, and `--dnssec` chain validation over that session), EDNS0 DNSSEC-OK queries, A/AAAA/CAA queries, RRSIG/DNSKEY/DS/NSEC presence, AD/AA/TC flags, transport reporting, and `--dns-name` query selection
- TLS 1.3 Encrypted ClientHello (`--probe ech`) with HTTPS/SVCB `ech` config discovery or `--ech-config`, HPKE `DHKEM(X25519, HKDF-SHA256)`/`HKDF-SHA256`/`AES-128-GCM`, padded inner ClientHello construction, HPKE-AAD binding of the outer ClientHello, RFC 9849 acceptance-confirmation checking, inner/public-name certificate verification, `HelloRetryRequest` retry with cookie and a fresh inner/outer transcript, automatic one-step retry with server-provided ECH configs using fresh randoms, and `accepted|rejected|not-configured|unsupported|error` outcomes
- Optional `--dnssec` local chain validation for DNS answers: built-in root KSK-2017/KSK-2024 DS anchors, DS/DNSKEY/RRSIG walks, positive answers, NSEC/NSEC3 NODATA and NXDOMAIN proofs, wildcard expansions, signed CNAME chains, RSA/SHA-256/512, ECDSA P-256/P-384, Ed25519, DS SHA-1/SHA-256/SHA-384, signature time checks, CD-enabled queries so validating resolvers return bogus data for local checks, and `secure|insecure|bogus|unchecked|unsupported` reporting
- TLSA/DANE authentication (`--dns-resolver <ip:port>`) for TLS and STARTTLS targets: `_{port}._tcp.{host}` lookup with the same root-anchored DNSSEC validation, CNAME-following TLSA owners, PKIX-TA/PKIX-EE/DANE-TA/DANE-EE usage handling, full-certificate/SPKI selection, exact/SHA-256/SHA-512 matching, PKIX-trust gating for the PKIX usages, and `secure|mismatch|insecure|bogus|absent|unsupported|unchecked|error` reporting
- TLS 1.2 CBC artifact decryption with Lucky13-style fixed-work failure paths and a release-mode timing smoke test
- FIPS 205 SLH-DSA and HashSLH-DSA SHA2/SHAKE verification for all twelve approved parameter sets (`128s`, `128f`, `192s`, `192f`, `256s`, `256f`), with 0–255-byte contexts, SHA-256/SHA-512/SHAKE128/SHAKE256 pre-hash modes, pure-message encoding, static compressed addresses, MGF1, FORS, WOTS+, XMSS, and hypertree verification; X.509 chain signatures with `id-slh-dsa-*` and `id-hash-slh-dsa-*` OIDs are verified against the issuer SPKI
- FIPS 204 ML-DSA and HashML-DSA signature verification for `ML-DSA-44`, `ML-DSA-65`, and `ML-DSA-87`, with 0–255-byte context strings, SHA-256/SHA-512/SHAKE128/SHAKE256 pre-hash modes, a bounded SHAKE128/SHAKE256 sponge, matrix expansion, challenge sampling, hint validation, infinity-norm checks, and X.509 chain verification for `id-ml-dsa-*` and `id-hash-ml-dsa-*-with-sha512` OIDs
- DNSSEC presence/algorithm findings, local chain-validation findings, CAA-absence findings, and TLSA/DANE findings
- Per-service fingerprint registry for default ports and textual banners, backing service-specific MQTT, AMQP, Kafka, NATS, and STOMP probes
- Unified per-protocol scan results and TLS/SSH/DNS/IKE/DTLS/QUIC/HTTP3 risk/CBOM/HTML reporting
- FIPS 203 ML-KEM-512/768/1024 key generation, encapsulation, and decapsulation, plus real X25519MLKEM768 (RFC 10024 ML-KEM-first order), SecP256r1MLKEM768, SecP384r1MLKEM1024, and pure ML-KEM TLS 1.3 key shares with hybrid/pure handshake completion and server Finished verification
- CycloneDX 1.6/1.7 CBOM JSON output via `--format json --cbom-version 1.6|1.7`
- Platform CA bundle by default (`SSL_CERT_FILE` and common paths), explicit `--ca-bundle` PEM/DER anchors, `--no-system-roots` opt-out, full-chain link verification, and `trust=yes|no` reporting
- DNS and IP name-constraint parsing and chain enforcement, including permitted/excluded subtree checks and trust=no on violations
- Local PEM/DER CRL loading (`--crl`, repeatable), `cRLSign`-gated signature verification, serial revocation checks, complete+delta CRL pairing with `removeFromCRL`, indirect `certificateIssuer` routing, issuing-distribution-point scope flags, and `rev=good|revoked|expired|unchecked|-` reporting
- `--fetch-crl` HTTP/HTTPS/LDAP/LDAPS CRL fetching from cRLDistributionPoints and freshestCRL with resolve-once SSRF policy, shared deadlines, no redirect following, PEM/DER decoding, deduplication, and per-target size caps
- `--fetch-aia` HTTP/HTTPS caIssuers fetching that adds only name-matched, signature-verified issuer certificates, with DER/PEM/PKCS#7 decoding and per-target depth, fetch, size, and deadline caps
- `--fetch-ocsp` HTTP/HTTPS OCSP GET/POST fetching with SHA-1 CertID construction, percent-encoded base64 GET URLs, POST fallback, 16-byte request nonces with mandatory response echo, issuer/delegated-responder signature verification, serial matching, next-update checks, and `ocspa=good|revoked|failed|skipped|-` reporting
- Offline certificate audit via `--cert-file` with optional `--crl` revocation checks
- Offline packet-capture audit via `--pcap-file` for classic PCAP and pcapng:
  Ethernet, VLAN/QinQ, Linux SLL/SLL2, raw IP, and loopback link types; IPv4/IPv6;
  bounded TCP reassembly; TLS 1.2/earlier certificate extraction; TLS 1.3
  encrypted-certificate reporting; DNS question/record inventory; plaintext SSH
  identification banners labeled by source/destination; system or explicit
  trust anchors; and risk findings in text/JSON
- Third-party evidence import via `--cbom-file` for CycloneDX 1.6/1.7 CBOM and
  SBOM JSON: bounded UTF-8/JSON parsing, algorithm, protocol, certificate, and
  related-key inventory, property preservation, deterministic summaries, and
  text/JSON reports with non-fatal component warnings
- CBOM/SBOM drift detection via `--diff <old> <new>`: component matching by
  `bom-ref` or name/type/asset identity, added/removed/changed inventories,
  metadata-version changes, and text/JSON output
- CBOM/SBOM merge via `--merge-file` (repeatable, at least two): deterministic
  normalization, `bom-ref` or name/type/asset identity, duplicate removal,
  conflict counting, per-component source provenance, and text/JSON output
- Standalone SPKI public-key audit via `--public-key-file`: PEM/DER parsing,
  RSA/EC/EdDSA/PQC key facts, weak RSA/curve findings, and text/JSON reports
- JWK/JWKS audit via `--jwk-file`: RSA/EC/OKP/symmetric key inventory, inferred
  key sizes, X.509 chain counts, private-material presence, weak-key findings,
  and text/JSON reports without emitting key bytes
- Source-code crypto inventory via `--code-audit`: bounded language-pack scan
  across C/C++, Rust, Go, Java/Kotlin/Scala, C#, Python, JS/TS, Ruby, PHP,
  Swift, shell, Zig, Perl, Lua, Haskell, OCaml, Elixir, Erlang, Dart,
  Objective-C, Ada, Fortran, COBOL, and Scheme, with algorithm inventory, weak
  MD5/SHA-1/DES/RC4/3DES/ECB/legacy-TLS findings, PQC matches, bounded
  intraprocedural constant/dataflow resolution, and text/JSON reports
- Deterministic asset graphs via `--asset-graph`, graph drift via
  `--graph-diff`, and scan/CBOM/shard merge via `--graph-merge`/`--graph-output`
- Stable report identifiers: CycloneDX `serialNumber`, SARIF automation IDs and
  partial fingerprints, CSV/SIEM event IDs, and text/HTML report IDs
- Bounded report-profile validation via `--validate-report` and
  `--report-kind auto|sarif|csv|cyclonedx|json`
- Host/path report redaction via `--redact` and evidence-bundle retention
  windows via `--retention-days`
- Versioned standards policy packs via `--standards-pack` and `--standards-list`:
  NIST SP 800-52r2/800-131A, CNSA 2.0, BSI TR-02102, ANSSI, ENISA, PCI DSS 4.0,
  ISO/IEC SC 27, and healthcare/finance/industrial vertical mappings with
  evidence-bearing findings
- COSE/CBOR artifact audit via `--cose-file`: bounded `COSE_Key`, `COSE_KeySet`,
  `COSE_Sign1`, `COSE_Encrypt0`, and `COSE_Mac0` inventory, algorithm/curve/key
  facts, private-material presence, weak-key findings, optional `COSE_Sign1`
  signature and `COSE_Mac0` HMAC verification with `--cose-key-file` or
  `--cose-hmac-key-file`, and text/JSON reports
- SARIF 2.1.0 import via `--sarif-file`: run/tool/result/rule/level/message and
  location inventory, deterministic text/JSON output, and `--fail-on` mapping
  from SARIF levels
- OCI/Docker container metadata audit via `--container-file`: image manifests,
  manifest indexes, Docker save manifests, and image configs; layer/config
  digests, platforms, tags, env/label/port names, history, and root/secret-env
  findings
- S/MIME/CMS message audit via `--smime-file`: MIME multipart parsing, base64
  CMS bodies, signed-data certificate extraction, encrypted-message detection,
  trust/CRL evaluation, and text/JSON reports
- Detached CMS/S/MIME signature verification via `--cms-signature-file` and
  `--cms-data-file`: RSA, ECDSA P-256, and Ed25519 signer verification, signed
  attributes/messageDigest checks, certificate matching, and fail-on gating
- OpenPGP public-key audit via `--openpgp-file`: binary/armored v4 keys and
  subkeys, user IDs, algorithms, key sizes, creation times, fingerprints, key IDs,
  secret-packet presence, and weak RSA/DSA findings; verified key/subkey
  revocation and self-signature status with revocation reason and key
  expiration; direct trusted-introducer certification checks via
  `--openpgp-trusted-key-file` and `--openpgp-intermediate-key-file`; optional detached signature verification with
  `--openpgp-signature-file` and `--openpgp-data-file` for RSA and Ed25519 keys
- Declarative protocol descriptors via `--pdl-file` or `--pdl-name`: bounded
  JSON step sequences with literal TCP/UDP send/expect matching, optional
  direct TLS or protocol-specific STARTTLS, length-prefix framing, TLV and
  fixed-offset field maps, bounded named-state transitions, DER certificate
  extraction, algorithm-registry references, text/hex/base64 extraction,
  descriptor findings, scope guard, deadlines, and text/JSON reports;
  `--pdl-list` lists the embedded descriptor registry
- Tar/gzip/ZIP archive evidence import via `--archive-file`: in-memory bounded
  scanning, concatenated gzip members, ZIP64 central-directory and extra-field
  support, bounded nested archives to depth 8, DEFLATE with per-member CRC/ISIZE
  and ZIP CRC checks, ustar/GNU/PAX paths,
  checksum validation, certificate/config classification, trust/CRL evaluation,
  and no filesystem extraction
- PKCS#12/PFX audit via `--pkcs12-file`: PBES2/PBKDF2 AES-128/256-CBC
  decryption, certificate extraction, key-bag/shrouded-key inventory, password
  files, trust/CRL evaluation, and no private-key material in reports
- PKCS#8 private-key metadata audit via `--pkcs8-file`: unencrypted and
  PBES2-encrypted containers, algorithm/curve/key-size facts, encryption
  envelope and cipher, material length, unencrypted/weak-key findings, and
  text/JSON reports without retaining private-key bytes
- Java JKS keystore audit via `--jks-file`: bounded aliases, private-key entry
  metadata, trusted-certificate entries, certificate-chain summaries, offline
  trust/CRL evaluation, key/risk findings, and text/JSON reports; JCEKS is
  detected and rejected with a clear error
- PEM block classification via `--pem-file`: certificate, CSR, CRL, public-key,
  private-key, encrypted-private-key, PKCS#7/CMS, OpenPGP, parameter, and unknown
  labels with decoded lengths, legacy encryption-header detection, and
  private-key/unknown-label findings without emitting private bytes
- DNSSEC DNSKEY/DS zone-file import via `--dnssec-key-file`: BIND-style records,
  comments, TTL/class fields, parenthesized lines, RFC 4034 key tags, RSA/ECDSA/
  EdDSA key-size inference, DS digest types, and weak/unknown algorithm/digest
  findings
- TPM 2.0 public-area audit via `--tpm-public-file`: RSA/ECC `TPM2B_PUBLIC`
  parsing, name algorithms, object attributes, schemes, key sizes, curves,
  authorization-policy lengths, and weak-key/name findings
- TPM 2.0 attestation inventory via `--tpm-attest-file`: quote, certify, and
  creation structures with PCR selections, clock/reset counters, firmware
  version, nonce/extra-data length, and SHA-1/empty-PCR findings
- TPM 2.0 quote verification via `--tpm-quote`, `--tpm-quote-signature`, and
  `--tpm-quote-public`: RSASSA/RSAPSS and ECDSA signature checks against the
  supplied attestation public area
- Package manifest/lockfile inventory via `--manifest-file`: Cargo.lock,
  package-lock.json, Pipfile.lock, composer.lock, requirements.txt, go.mod, and
  Gemfile.lock package names/versions with crypto-related name markers
- CAN/candump text capture inventory via `--can-file`: interface names, frame
  and byte counts, per-ID summaries, extended/remote/error flags, and payload
  bounds without opening a CAN interface
- OCI image-layout scanning via `--oci-layout`: `index.json`, manifest/config
  blobs, digest verification, layer-chain summaries, and in-memory layer archive
  evidence with certificate/config classification
- Serial text-capture inventory via `--serial-file`: line/byte counts, text vs
  hexdump bytes, printable ratio, longest line, and PEM/OpenPGP marker detection
  without opening a serial port
- IaC/cloud policy inventory via `--iac-file`: Terraform, Kubernetes/Helm,
  CloudFormation, AWS/GCP/Azure service exports, and JSON templates with legacy
  TLS, weak cipher, legacy managed policy, disabled-encryption, and
  disabled-verification findings
- BLE/HCI text-log inventory via `--ble-file`: commands, events, ACL/SCO
  packets, device addresses, and opcodes
- NFC/APDU text-log inventory via `--nfc-file`: APDU counts, status words, UIDs,
  AIDs, and failed-status findings
- Zigbee/IEEE 802.15.4 text-log inventory via `--zigbee-file`: frame counts,
  PAN IDs, short/extended addresses, broadcasts, and payload bounds
- Generic non-IP/proprietary frame inventory via `--frame-file`: CSV or
  key/value bus, identifier, direction, payload, and flag fields with frame,
  byte, bus, identifier, empty, malformed, and payload-bound reporting
- Package archive inventory via `--package-file`: JAR/WAR, Python wheel, NuGet,
  npm, Go module, Rust crate, Debian, Alpine apk, RPM, and Maven POM metadata,
  dependencies, signature-file presence, crypto-related entries, and
  private-key markers
- ELF/PE/Mach-O inventory via `--binary-file`: architecture, sections/dylibs,
  signing-directory or code-signature presence, executable-stack status, crypto
  library/API markers, and legacy-crypto markers
- OS trust-store discovery via `--trust-store-audit`: default bundle paths or
  explicit `--trust-store-path` files/directories, certificate counts,
  expired/weak-key/duplicate findings, and text/JSON reports
- Host key-material inventory via `--host-key-audit`: PEM/OpenSSH/OpenPGP
  private keys, JKS/PKCS#12 keystores, and WireGuard private-key configs without
  emitting key bytes
- NSS store inventory via `--nss-store`: read-only `cert9.db`/`key4.db` SQLite
  table parsing, embedded certificate summaries, and `nssPrivate` object counts
  without decoding private-key bytes
- Windows/macOS store-export directory inventory via `--store-export`: PEM, DER,
  and PKCS#12 certificate extraction, private-key/key-bag counts, integrity-MAC
  findings, and platform labels
- HSM/PKCS#11 and smart-card/PKCS#15 text-export inventory via
  `--hardware-export`: token counts, object kinds, labels, key sizes, private-key
  presence, and weak-RSA findings without device access
- Generic vendor JSON import via `--json-file`: top-level arrays, `findings`,
  `results`, `components`, or `issues`; common code/title/severity/target/location
  fields; and `--fail-on` severity mapping
- Evidence bundles via `--bundle-create`/`--bundle-verify`: deterministic
  SHA-256 manifests, relative-path safety, size/hash verification, optional
  detached CMS signature, and fail-closed tamper detection
- WireGuard configuration audit via `--wireguard-file`: interface/peer
  inventory, `AllowedIPs`, endpoints, keepalive, key-presence flags, and
  32-byte key validity without reporting private/preshared values
- OpenSSH public-key audit via `--ssh-key-file`: RSA/ECDSA/Ed25519/DSA and
  certificate inventory, SHA-256 fingerprints, key sizes, comments, weak DSA /
  small RSA findings, and text/JSON reports
- Compact JWT/JWS/JWE audit via `--jwt-file`: header and registered-claim
  inventory, optional HS/RS/PS/ES/EdDSA signature verification with
  `--jwt-hmac-key-file` or `--jwt-public-key-file`,
  `alg:none`/unsigned/empty-signature/remote-key/critical-header findings,
  expiry checks, and text/JSON reports without retaining raw claims
- PKCS#10 CSR audit via `--csr-file`: PEM/DER request parsing, subject and
  public-key inventory, RSA/EC/Ed25519/PQC key facts, self-signature
  verification, weak-key/weak-signature findings, and text/JSON reports
- CSV scan-summary import via `--csv-file`: bounded RFC 4180 parsing of the
  same columns emitted by `--format csv`, target/status/address/protocol
  inventory, severity-coded findings, `--fail-on` gating, and text/JSON reports
- SPDX 2.3 JSON and tag-value SBOM import via `--spdx-file`: bounded package inventory,
  version/supplier/license/checksum/external-reference preservation, and
  text/JSON reports
- Local host audit via `--host-audit <path>`: bounded, symlink-safe filesystem
  walking; certificate/trust-store discovery with offline chain, key, trust, and
  CRL findings; SSH, OpenSSL, Java, nginx, Apache, HAProxy, and systemd
  crypto-directive inventory; weak SSH ciphers/MACs/KEX, legacy TLS minimums,
  weak cipher strings, forced legacy TLS, disabled peer verification, weak
  groups, and SHA-1 signature findings; text/JSON output and `--fail-on` gating
- Certificate policy tree evaluation: bounded node construction, anyPolicy expansion, policy mapping, qualifier carriage, requireExplicitPolicy/inhibitPolicyMapping/inhibitAnyPolicy constraints, `--require-policy` leaf checks, truncation reporting, and chain trust impact
- Certificate Transparency SCT inventory plus `--ct-log` public-key loading, x509-entry verification, precertificate SCT verification using reconstructed TBS data and issuer SPKI hashing, and `--ct-log-url` STH-signature plus Merkle inclusion-proof verification, with `--ct-log-list` auto-loading v3 log keys and URLs
- TLS 1.3 OCSP stapling capture, status/serial/next-update parsing, issuer and delegated-responder signature verification, and `ocsp=good|revoked|unknown|error` reporting
- LDAPS CRL fetching over the reusable TLS 1.2/1.3 session, with the same LDAP v3 search path
- Proxied egress via HTTP CONNECT and SOCKS5 for target probes, CRLs, AIA, and OCSP, with optional Basic/username-password authentication and pinned target addresses
- Built-in TLS 1.3 and TLS 1.2 HTTPS artifact clients with certificate-chain, hostname, signature, and `Finished` verification, HTTP/1.1/HTTP/2 ALPN, X25519 plus P-256/P-384/P-521 ECDHE, finite-field DHE, and AES-GCM/ChaCha20-Poly1305 plus CBC HMAC suites
- Minimal HTTP/2 artifact client with ALPN negotiation, bounded HPACK response decoding (static/dynamic tables and Huffman), HEADERS/CONTINUATION and padded/priority framing, informational-response handling, SETTINGS/PING/flow-control handling, strict 200-status enforcement, and DATA-frame body collection
- AIA OCSP/caIssuers and CRL/freshest-CRL distribution-point URL inventory, with endpoints-advertised and endpoints-absent findings
- Risk engine: Mosca/HNDL, legacy TLS, static RSA/3DES/CBC, SHA-1 MAC cipher suites, weak finite-field DH groups, ServerKeyExchange signature failures, TLSA/DANE mismatch/bogus/absent findings, ECH accepted/rejected/error findings, DNS RCODE/AD/DNSSEC-chain/CAA findings, IKE weak encryption/PRF/integrity/DH findings, DTLS legacy-version/CBC/static-RSA/3DES findings, QUIC version/PQC/ECH findings, weak signature hashes, hostname mismatch, leaf CA/key-usage/EKU checks, intermediate CA/keyCertSign/path-length checks, name constraints, certificate policies, SCT inventory, revocation endpoints, RSA/ECDSA/Ed25519 signature verification, chain structure/expiry, revocation, untrusted-chain, certificate-auth and validity findings
- Configurable Mosca policy flags (`--data-shelf-life`, `--migration-years`, `--crqc-year`) and CI severity gating with `--fail-on`
- Text, CycloneDX 1.6/1.7 CBOM JSON, self-contained HTML, SARIF 2.1.0, and CSV reports via `--format`, with `--output` files
- Live-scan webhook delivery via `--webhook <url>`: bounded POST of the rendered
  report with the same resolve-once SSRF policy, proxy, and deadline as artifact
  fetches, plus bounded `--webhook-retries`/`--webhook-backoff-ms` retries;
  delivery failure is a non-zero exit
- Live-scan UDP syslog delivery via `--syslog <host:port>`: one RFC 5424 event
  per target with status and severity-coded finding codes, using the same
  resolve-once policy and deadline
- Deterministic parser fuzz harness (short smoke + ignored long gate)
- Embedded versioned protocol, standards, surface, language, scenario, and integration registries with `--registries` text/JSON coverage reports and `--registry-check` extension-contract validation
- Zero-dependency SHA-256, SHA-384, SHA-512, HMAC, and HKDF with NIST/RFC vectors
- Zero-dependency ChaCha20 and ChaCha20-Poly1305 AEAD with RFC 8439 vectors
- Zero-dependency AES-128/AES-256 and AES-128/AES-256-GCM with FIPS 197 and NIST SP 800-38D vectors
- Zero-dependency X25519 with RFC 7748 vectors, plus P-256/P-384/P-521 ECDH with RFC 5903 vectors
- Zero-dependency RSA PKCS#1 v1.5 and RSA-PSS signature verification for SHA-256/384/512
- Zero-dependency ECDSA P-256/P-384/P-521 verification with Jacobian point arithmetic
- Zero-dependency Ed25519 verification with RFC 8032 vectors
- Raw `TBSCertificate` DER capture and `SubjectPublicKeyInfo` RSA key parsing
- TLS 1.3 X25519/P-256/P-384/P-521 key shares for both target probes and artifact sessions, HelloRetryRequest with cookie and `message_hash` transcripts, key schedule, encrypted-handshake decryption for all three mandatory suites, server `Finished` verification, and encrypted CertificateRequest capture
- TLS 1.3 `Certificate` message decoding with encrypted certificate capture
- TLS 1.3 ALPN negotiation (`h2`, `http/1.1`) with HTTP/2 detection, HelloRetryRequest, and `alpn=` reporting
- Certificate scanning tries TLS 1.3 first and falls back to TLS 1.2 on a fresh connection
- End-to-end direct TLS scanner CLI with `--probe certificate|tls13|pqc|ech|legacy|tls11|static-rsa`
- Offline certificate artifacts via `--cert-file` (repeatable PEM/DER/PKCS#7 chains), with chain signature, validity, key, extension, name-constraint, SCT, and endpoint findings in text or JSON
- Target-file input with comments, line validation, caps, and protocol overrides
- CIDR expansion and port ranges for authorized discovery, with hard caps
- HTML, JSON, and terminal sanitizers with injection tests
- Strict lint wall, release hardening profile, local-only supply-chain test

Scope is universal: live networks, hosts, offline artifacts, software supply
chains, imports, hardware exports, and non-IP captures — with all supported
protocols, standards, and operating modes. Nothing is limited to a demo subset.

- No external crates, including dev-dependencies; only the local no_std core.
- No `unsafe`, no `build.rs`, no FFI.
- Strict lint wall: clippy all/pedantic/nursery/cargo, panic-free, cast-free,
  float-free arithmetic, checked math, documented allows only.
- No demos: every capability ships with conformance and hostile-input tests.

