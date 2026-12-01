# Crypto core verification matrix

This matrix records the real vectors, negative tests, and side-channel review
for the cryptographic primitives in `sk3w3r-core`.

## Known-answer tests

| Primitive | Vector source | Test |
| --- | --- | --- |
| SHA-224 | FIPS 180-4 | `crypto::sha256::tests::hashes_sha224_vectors` |
| SHA-256/384/512 | FIPS 180-4 | `crypto::sha256`, `crypto::sha512` tests |
| SHA3-224/256/384/512 | FIPS 202 | `crypto::shake::tests::matches_known_sha3_vectors` |
| SHAKE128/256 | FIPS 202 | `crypto::shake::tests::matches_known_shake_vectors` |
| KMAC128/256 | NIST SP 800-185 | `crypto::kmac::tests::matches_nist_kmac_vectors` |
| BLAKE2b-512/BLAKE2s-256 | RFC 7693 | `crypto::blake2::tests::matches_rfc_vectors` |
| HMAC-SHA1/256/384/512 | RFC 2202/4231 | `crypto::hmac` tests |
| HKDF/PBKDF2 | RFC 5869/6070 | `crypto::hkdf`, `crypto::pbkdf2` tests |
| AES-128/192/256 | FIPS 197 | `crypto::aes::tests::matches_fips_197_*` |
| AES-CTR | NIST SP 800-38A | `crypto::aes_ctr` tests |
| AES-CCM | RFC 3610 | `crypto::aes_ccm::tests::matches_rfc3610_vector_one` |
| AES-GCM | NIST SP 800-38D | `crypto::gcm` tests |
| ChaCha20/Poly1305 | RFC 8439 | `crypto::chacha20`, `crypto::chacha20poly1305` tests |
| DES/3DES | FIPS 46-3 | `crypto::des` tests |
| RC4 | RFC 6229-style vectors | `crypto::rc4::tests::matches_legacy_vectors` |
| SM4 | GB/T 32907-2016 | `crypto::sm4::tests::matches_standard_vector` |
| Camellia | RFC 3713 | `crypto::camellia::tests::matches_rfc3713_vectors` |
| ARIA | RFC 5794 | `crypto::aria::tests::matches_rfc5794_vectors` |
| MD5 | RFC 1321 | `crypto::md5::tests::matches_rfc1321_vectors` |
| X25519 | RFC 7748 | `crypto::x25519` tests |
| X448 | RFC 7748 | `crypto::x448::tests::matches_rfc7748_vectors` |
| ECDSA P-256/384/521 | RFC 6979 A.2.5 interop | `crypto::ecdsa` verification tests |
| Ed25519 | RFC 8032 | `crypto::ed25519::tests::matches_rfc_8032_vectors` |
| Ed25519 signing | RFC 8032 | `crypto::ed25519::tests::signs_rfc8032_vector` |
| Ed448 | RFC 8032 interop | `crypto::ed448::tests::verifies_interop_signature_and_rejects_tampering` |
| Ed448 signing | RFC 8032 interop | `crypto::ed448::tests::signs_deterministically` |
| DSA | FIPS 186-4 interop | `crypto::dsa::tests::verifies_interop_signature_and_rejects_tampering` |
| RSA PKCS#1 v1.5 verification | FIPS 186-4 interop | `crypto::rsa::tests::verifies_sha256_and_sha384_pkcs1_signatures` |
| RSA PKCS#1 v1.5 signing | FIPS 186-4 interop | `crypto::rsa::tests::signs_pkcs1_v1_5_vector` |
| RSA-PSS verification | RFC 8017 | `crypto::rsa::tests::verifies_pss_signature` |
| ECDSA signing | RFC 6979 A.2.5 | `crypto::ecdsa::tests::signs_rfc6979_p256_vector` |
| RSA-PSS signing | RFC 8017 interop | `crypto::rsa::tests::signs_pss_interop_vector` |
| RSA key generation | bounded seed, primality, CRT relations | `crypto::rsa_keygen::tests::generates_and_signs_with_generated_key` |
| TLS 1.3 client CertificateVerify | RFC 8446 context | `wire::tls::client_auth::tests` |
| mTLS credential parser | PKCS#8/PKCS#1/SEC1 key and leaf match self-tests | `mtls::tests` |
| mTLS TLS 1.3 probe flight | RFC 8446 Certificate/CertificateVerify/Finished | `probe::tests::tls13_probe_presents_client_certificate_when_requested` |
| mTLS TLS 1.2 CertificateVerify | RFC 5246/7627 transcript signing | `mtls::tests::signs_tls12_client_verify` |
| SecP256r1MLKEM768 / SecP384r1MLKEM1024 | RFC 10024-style ML-KEM-first ordering | `pqc::tests::additional_hybrid_groups_share_and_decapsulate` |
| ML-KEM | FIPS 203 | `crypto::ml_kem` tests |
| ML-DSA | FIPS 204 | `crypto::ml_dsa` tests |
| SLH-DSA | FIPS 205 | `crypto::slh_dsa` tests |
| HPKE | RFC 9180 | `crypto::hpke` tests |

## Negative tests

- Length, nonce, tag, and key-shape rejection is covered by each primitive's
  `rejects_*` tests.
- Tampered ciphertext, signature, tag, and digest paths return `false` or the
  documented error.
- Bounded parsers reject truncated, oversized, non-minimal, and hostile input.
- Randomized smoke loops are in `core/tests/crypto_fuzz_smoke.rs`.

## Constant-time review

| Secret-dependent path | Treatment |
| --- | --- |
| AES rounds | Table-free S-box computation and fixed round count |
| ChaCha20/Poly1305 | Fixed block/word loops |
| SHA-2/SHA-3/BLAKE2/KMAC | Fixed message schedules |
| X25519/X448 | Branchless Montgomery ladder and conditional swaps |
| Ed25519/Ed448 signing | Fixed-bit scalar ladder with conditional swaps |
| RSA signing exponentiation | Fixed-loop Montgomery ladder (`mod_pow_bytes_ct`) |
| AES-CCM tag comparison | Byte-wise OR accumulation |
| PKCS#1/EdDSA/ECDSA verification | Public-data operations only |
| RSA key generation | Bounded prime search and Miller-Rabin; not constant-time, runs locally on caller entropy |

Secret-dependent paths are documented in the module headers and avoid
secret-indexed table lookups. Constant-time claims are limited to the reviewed
algorithms above; the review must be repeated for any new primitive.

## Fuzzing, timing, formal, and mutation harnesses

- `core/tests/crypto_fuzz_smoke.rs` — deterministic in-tree fuzz smoke loops.
- `core/tests/crypto_timing.rs` — ignored timing-distribution harness.
- `scripts/crypto-timing.sh` — runs the timing harness in release mode.
- `proofs/kani_bounds.rs` — Kani harnesses for bounded reader and parser
  invariants.
- `scripts/kani.sh` — runs Kani when the toolchain is installed.
- `scripts/mutation.sh` — runs `cargo-mutants` with a minimum score gate.
