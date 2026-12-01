# SK3W3R CLI Reference

This is the complete command-line contract for the current release. The
authoritative option text is also printed by `--help`.

## Synopsis

```text
sk3w3r [OPTIONS] <TARGET>...
sk3w3r [OPTIONS] --cert-file <path>...
sk3w3r [OPTIONS] --registries
sk3w3r [OPTIONS] --registry-check
```

## Targets

A target is one of:

- a DNS name, IPv4 address, or bracketed IPv6 address;
- a host and port (`example.com:8443`, `[2001:db8::1]:443`);
- a target with a protocol selected by `--protocol`.

After `--`, every remaining argument is treated as a target. Target files use
one target per line; blank lines and lines beginning with `#` are ignored.

`--ports` expands every target over the supplied list or ranges.
`--cidr` expands IPv4 or IPv6 ranges. Private, loopback, link-local, and
reserved addresses require `--allow-private`.

## Modes

The tool selects one mode from the supplied options:

| Mode | Trigger |
| --- | --- |
| Live probe | targets or `--target-file` |
| Certificate audit | `--cert-file` |
| PEM classification | `--pem-file` |
| PCAP audit | `--pcap-file` |
| CAN capture inventory | `--can-file` |
| Serial capture inventory | `--serial-file` |
| BLE/HCI log inventory | `--ble-file` |
| NFC/APDU log inventory | `--nfc-file` |
| Zigbee/802.15.4 log inventory | `--zigbee-file` |
| Generic non-IP frame inventory | `--frame-file` |
| Package archive inventory | `--package-file` |
| ELF/PE/Mach-O inventory | `--binary-file` |
| Authenticode verification | `--authenticode-file` |
| Apple code-signature verification | `--apple-signature-file` |
| RPM signature verification | `--rpm-signature-file` + `--rpm-key-file` |
| APK signature verification | `--apk-signature-file` |
| DEB origin-signature verification | `--deb-signature-file` + `--deb-key-file` |
| CBOM/SBOM import | `--cbom-file` |
| CBOM/SBOM diff | `--diff` |
| CBOM/SBOM merge | `--merge-file` |
| Host audit | `--host-audit` |
| Trust-store audit | `--trust-store-audit` |
| Host key-material inventory | `--host-key-audit` |
| NSS store inventory | `--nss-store` |
| Windows/macOS store export | `--store-export` |
| HSM/smart-card export | `--hardware-export` |
| SPDX import | `--spdx-file` |
| Package manifest inventory | `--manifest-file` |
| IaC policy inventory | `--iac-file` |
| CSV scan-summary import | `--csv-file` |
| Generic vendor JSON import | `--json-file` |
| Evidence bundle create/verify | `--bundle-create`, `--bundle-verify` |
| CSR audit | `--csr-file` |
| Public-key audit | `--public-key-file` |
| JWK/JWKS audit | `--jwk-file` |
| JWT/JWS/JWE audit | `--jwt-file` |
| SSH public-key audit | `--ssh-key-file` |
| WireGuard config audit | `--wireguard-file` |
| PKCS#12 audit | `--pkcs12-file` |
| PKCS#8 metadata audit | `--pkcs8-file` |
| Java JKS keystore audit | `--jks-file` |
| TPM public-area audit | `--tpm-public-file` |
| TPM attestation inventory | `--tpm-attest-file` |
| TPM quote verification | `--tpm-quote` |
| OpenPGP public-key audit | `--openpgp-file` |
| Archive audit | `--archive-file` |
| S/MIME audit | `--smime-file` |
| Detached CMS verification | `--cms-signature-file`, `--cms-data-file` |
| Container metadata audit | `--container-file` |
| OCI layout scan | `--oci-layout` |
| Source-code audit | `--code-audit` |
| Standards policy packs | `--standards-pack` / `--standards-list` |
| Asset graphs / drift / merge | `--asset-graph`, `--graph-diff`, `--graph-merge` |
| Report validation | `--validate-report` / `--report-kind` |
| Report redaction / retention | `--redact` / `--retention-days` |
| PDL probe | `--pdl-file` |
| SARIF import | `--sarif-file` |
| COSE/CBOR audit | `--cose-file` |
| DNSSEC key-file import | `--dnssec-key-file` |
| Registry report | `--registries` |
| Registry check | `--registry-check` |

Offline modes are mutually exclusive. Live targets cannot be combined with an
offline mode. `--registries` and `--registry-check` cannot be combined with any
other input.

## Probe options

| Option | Meaning |
| --- | --- |
| `--protocol <name>` | Service protocol. Values: `tls`, `https`, `smtp`, `smtps`, `postgres`, `imap`, `imaps`, `pop3`, `pop3s`, `ftp`, `ftps`, `ssh`, `dns`, `doh`, `dot`, `ldap`, `ldaps`, `xmpp`, `sips`, `mqtt`, `mqtts`, `amqp`, `amqps`, `kafka`, `kafkas`, `nats`, `natss`, `stomp`, `stomps`, `vnc`, `rdp`, `irc`, `ircs`, `nntp`, `nntps`, `managesieve`, `mssql`, `mysql`, `ike`, `ikev1`, `dtls`, `quic`, `doq`, `h3` |
| `--probe <name>` | `certificate`, `tls13`, `pqc`, `ech`, `legacy`, `tls11`, `static-rsa` |
| `--dns-name <name>` | DNS query name for `--protocol dns`; defaults to the target host |
| `--ike-psk-file <path>` | IKEv2/IKEv1 PSK; enables authenticated IKE probing |
| `--ike-id <id>` | IKE initiator identity; defaults to the target host |
| `--ike-eap-tls` | Use EAP-TLS initiator authentication with `--client-cert`/`--client-key`; requires `--ca-bundle` or system roots, conflicts with `--ike-psk-file` |
| `--ikev1-aggressive` | Use IKEv1 Aggressive Mode instead of Main Mode |
| `--dtls13` | Probe DTLS 1.3 instead of DTLS 1.2 |

`--protocol mqtt` performs a plaintext MQTT 3.1.1 `CONNECT`/`CONNACK`
inventory. `--protocol mqtts` performs the same inventory inside TLS and
requires `--ca-bundle` (or another configured trust store); TLS 1.3 is tried
first with a TLS 1.2 fallback when the server selects it.

`--protocol amqp` performs an AMQP 0-9-1 `connection.start` inventory;
`--protocol kafka` performs a Kafka `ApiVersions` v0 exchange. `--protocol
nats` inventories NATS over plaintext, while `--protocol natss` reads the NATS
`INFO` then upgrades to TLS and requires a trust store. `--protocol stomp`
and `--protocol stomps` perform STOMP 1.0/1.1/1.2 `CONNECT`/`CONNECTED`
inventory over plaintext and TLS respectively.
| `--dnssec` | Validate the DNSSEC chain for DNS answers |
| `--dnssec-key-file <path>` | Audit DNSKEY/DS zone-file records (repeatable) |
| `--dns-resolver <ip:port>` | Resolver for TLSA/DANE and ECH discovery |
| `--ech-config <path>` | Raw ECHConfigList instead of DNS discovery |
| `--http-path <path>` | HTTP/3 request path; default `/` |
| `--quic-version <v1\|v2>` | QUIC version; default `v1` |
| `--target-file <path>` | Read targets from a file |
| `--timeout <seconds>` | Per-target wall clock budget; default 5, maximum 300 |
| `--concurrency <n>` | Worker cap; default 256, maximum 256 |
| `--allow-private` | Permit private, loopback, link-local, and reserved targets |
| `--no-system-roots` | Disable the platform trust store |
| `--proxy <url>` | `http://` or `socks5://` proxy for artifact fetches |
| `--proxy-auth <user:pass>` | Proxy credentials |
| `--client-cert <path>` | mTLS client certificate chain (PEM or single DER) |
| `--client-key <path>` | mTLS client private key (PEM or DER) |

## Evidence and artifact options

| Option | Meaning |
| --- | --- |
| `--cert-file <path>` | Parse a local PEM/DER certificate chain (repeatable) |
| `--pem-file <path>` | Classify PEM blocks (repeatable) |
| `--pcap-file <path>` | Extract evidence from a PCAP/pcapng file (repeatable) |
| `--can-file <path>` | Inventory a text CAN/candump capture (repeatable) |
| `--serial-file <path>` | Inventory a text serial capture (repeatable) |
| `--ble-file <path>` | Inventory a text BLE/HCI log (repeatable) |
| `--nfc-file <path>` | Inventory a text NFC/APDU log (repeatable) |
| `--zigbee-file <path>` | Inventory a text Zigbee/802.15.4 log (repeatable) |
| `--frame-file <path>` | Inventory a generic non-IP/proprietary frame log (repeatable) |
| `--package-file <path>` | Inventory a JAR/WAR/wheel/NuGet/npm/crate/Go package (repeatable) |
| `--binary-file <path>` | Inventory an ELF/PE/Mach-O binary (repeatable) |
| `--authenticode-file <path>` | Verify an Authenticode-signed PE (repeatable) |
| `--apple-signature-file <path>` | Verify an Apple-signed Mach-O (repeatable) |
| `--rpm-signature-file <path>` | Verify an RPM header signature (repeatable) |
| `--rpm-key-file <path>` | `OpenPGP` RSA public key for RPM verification |
| `--apk-signature-file <path>` | Verify an APK Signature Scheme v2 block (repeatable) |
| `--deb-signature-file <path>` | Verify a DEB `_gpgorigin` signature (repeatable) |
| `--deb-key-file <path>` | `OpenPGP` public key for DEB verification |
| `--cbom-file <path>` | Import a CycloneDX 1.6/1.7 CBOM or SBOM (repeatable) |
| `--diff <old> <new>` | Compare two imported CBOM/SBOM files |
| `--merge-file <path>` | Merge imported CBOM/SBOM files (repeatable, at least 2) |
| `--host-audit <path>` | Audit local certificate/config files or directories (repeatable) |
| `--trust-store-audit` | Discover and validate OS trust-store certificates |
| `--trust-store-path <path>` | Trust-store file or directory for audit (repeatable) |
| `--host-key-audit <path>` | Inventory host private keys without exposing bytes (repeatable) |
| `--nss-store <path>` | Inventory an NSS cert9.db or key4.db store (repeatable) |
| `--store-export <path>` | Inventory a Windows/macOS export directory (repeatable) |
| `--store-export-platform <name>` | Platform label: windows, macos, or generic |
| `--store-export-password <value>` | Password for PKCS#12 exports |
| `--hardware-export <path>` | Inventory an HSM/PKCS#11 or smart-card/PKCS#15 text export (repeatable) |
| `--spdx-file <path>` | Import an SPDX 2.3 JSON or tag-value SBOM (repeatable) |
| `--manifest-file <path>` | Inventory a package manifest or lockfile (repeatable) |
| `--iac-file <path>` | Audit Terraform/Kubernetes/CloudFormation configs (repeatable) |
| `--csv-file <path>` | Import a CSV scan summary (repeatable) |
| `--json-file <path>` | Import generic vendor JSON findings (repeatable) |
| `--bundle-create <dir>` | Create an evidence-bundle manifest for a directory |
| `--bundle-manifest <path>` | Manifest path for create or verify |
| `--bundle-verify <path>` | Verify an evidence-bundle manifest |
| `--bundle-root <dir>` | Root directory for `--bundle-verify` |
| `--bundle-signature <path>` | Optional detached CMS signature for `--bundle-verify` |
| `--csr-file <path>` | Audit PKCS#10 CSR PEM/DER files (repeatable) |
| `--public-key-file <path>` | Audit SPKI public-key PEM/DER files (repeatable) |
| `--jwk-file <path>` | Audit JWK/JWKS JSON key files (repeatable) |
| `--jwt-file <path>` | Audit compact JWT/JWS/JWE files (repeatable) |
| `--jwt-hmac-key-file <path>` | Verify HS256/384/512 tokens with a raw secret |
| `--jwt-public-key-file <path>` | Verify RS/PS/ES/EdDSA tokens with an SPKI PEM/DER key |
| `--ssh-key-file <path>` | Audit OpenSSH public-key/certificate files (repeatable) |
| `--wireguard-file <path>` | Audit WireGuard configuration files (repeatable) |
| `--pkcs12-file <path>` | Audit PKCS#12/PFX containers (repeatable) |
| `--pkcs8-file <path>` | Audit PKCS#8 private-key metadata (repeatable) |
| `--jks-file <path>` | Audit Java JKS keystores (repeatable) |
| `--tpm-public-file <path>` | Audit TPM 2.0 public areas (repeatable) |
| `--tpm-attest-file <path>` | Audit TPM 2.0 attestation structures (repeatable) |
| `--tpm-quote <path>` | Verify a TPM 2.0 quote attestation |
| `--tpm-quote-signature <path>` | TPM quote signature file |
| `--tpm-quote-public <path>` | TPM quote attestation-key public area |
| `--pkcs12-password <pass>` | Inline PKCS#12 password |
| `--pkcs12-password-file <path>` | Read the PKCS#12 password from a file |
| `--openpgp-file <path>` | Audit OpenPGP public-key blocks (repeatable) |
| `--openpgp-signature-file <path>` | Verify a detached OpenPGP signature |
| `--openpgp-data-file <path>` | Signed data for detached OpenPGP verification |
| `--openpgp-trusted-key-file <path>` | Trusted OpenPGP keys (repeatable) |
| `--openpgp-intermediate-key-file <path>` | Intermediate OpenPGP keys for trust paths (repeatable) |
| `--archive-file <path>` | Audit tar/tar.gz/ZIP archives without extraction (repeatable) |
| `--smime-file <path>` | Audit S/MIME/CMS messages (repeatable) |
| `--cms-signature-file <path>` | Detached CMS signature to verify |
| `--cms-data-file <path>` | Signed data for detached CMS verification |
| `--container-file <path>` | Audit OCI/Docker manifest or config JSON (repeatable) |
| `--oci-layout <path>` | Scan a local OCI image layout directory (repeatable) |
| `--code-audit <path>` | Inventory crypto APIs in source trees (repeatable) |
| `--standards-pack <id>` | Apply a versioned standards policy pack (repeatable) |
| `--standards-list` | List embedded standards policy packs |
| `--asset-graph <path>` | Write a deterministic scan asset graph |
| `--graph-diff <old> <new>` | Compare two asset-graph JSON files |
| `--graph-merge <path>` | Merge graphs or CBOM components (repeatable) |
| `--graph-output <path>` | Write the merged asset graph |
| `--validate-report <path>` | Validate a report profile (repeatable) |
| `--report-kind <kind>` | `auto`, `sarif`, `csv`, `cyclonedx`, or `json` |
| `--redact <mode>` | `none`, `hosts`, `paths`, or `all` |
| `--retention-days <days>` | Evidence-bundle retention window |
| `--pdl-file <path>` | Run a declarative TCP or UDP descriptor against targets |
| `--pdl-port <port>` | Override the target port for PDL probes |
| `--sarif-file <path>` | Import SARIF 2.1.0 findings (repeatable) |
| `--cose-file <path>` | Audit COSE/CBOR key or message artifacts (repeatable) |
| `--cose-key-file <path>` | Verify `COSE_Sign1` with an SPKI public key |
| `--cose-hmac-key-file <path>` | Verify `COSE_Mac0` with a raw HMAC secret |

## PKIX, revocation, and CT options

| Option | Meaning |
| --- | --- |
| `--ca-bundle <path>` | Trust anchors as PEM or a single DER |
| `--crl <path>` | Revocation list as PEM or a single DER (repeatable) |
| `--fetch-crl` | Fetch `http://` CRLs from `cRLDistributionPoints` |
| `--fetch-aia` | Fetch `http://` `caIssuers` to complete chains |
| `--fetch-ocsp` | Fetch `http://` OCSP status for the leaf |
| `--ct-log <path>` | CT log public key PEM/DER (repeatable) |
| `--ct-log-url <url>` | CT log base URL matching `--ct-log` order (repeatable) |
| `--ct-log-list <url>` | Fetch a v3 CT log-list JSON document |
| `--require-policy <oid>` | Require a leaf policy OID (repeatable) |

## Risk and reporting options

| Option | Meaning |
| --- | --- |
| `--data-shelf-life <y>` | Mosca X: data shelf life; default 5 |
| `--migration-years <y>` | Mosca Y: migration time; default 3 |
| `--crqc-year <year>` | Mosca Z target year; default 2035 |
| `--format <name>` | `text`, `json`, `html`, `sarif`, or `csv`; default `text` |
| `--cbom-version <v>` | CycloneDX JSON version: `1.6` or `1.7`; default `1.6` |
| `--fail-on <severity>` | Exit 1 on `critical`, `high`, `medium`, `low`, or `info` findings |
| `--output <path>` | Write the report to a path instead of stdout |
| `--webhook <url>` | POST the rendered live-scan report to an `http(s)` webhook |
| `--webhook-retries <n>` | Retry failed webhook deliveries (0-5) |
| `--webhook-backoff-ms <n>` | Initial retry backoff in milliseconds |
| `--syslog <host:port>` | Send one RFC 5424 UDP syslog event per live target |

Some modes restrict output formats. PDL, SARIF, COSE, JWT, OpenPGP, CMS,
PKCS#8, JKS, TPM public/attestation, NSS, PEM, DNSSEC key files, manifest/IaC inventory, trust-store and
host-key audits, CSV/JSON imports, evidence bundles, CAN/serial/BLE/NFC/Zigbee
captures, OCI layouts, BOM merge, and registry modes support text and JSON only.

## Registry options

```bash
sk3w3r --registries --format text
sk3w3r --registries --format json
sk3w3r --registry-check
```

`--registries` prints the six embedded registries: protocols, standards,
surfaces, languages, scenarios, and integrations. `--registry-check` validates
the extension contract and prints a one-line summary.

## Exit codes

| Code | Meaning |
| --- | --- |
| `0` | The requested operation completed and no threshold was met |
| `1` | `--fail-on` was supplied and at least one finding met it |
| `2` | Usage, input, parse, I/O, network, or policy error |

## Examples

```bash
# Certificate posture for a public endpoint
sk3w3r --probe certificate --format text example.com:443

# PQC and ECH posture
sk3w3r --probe pqc --probe ech example.com

# Authenticated mTLS probe
sk3w3r --probe tls13 --client-cert client-chain.pem --client-key client-key.pem example.com:443

# IKEv2 EAP-TLS initiator authentication (TLS 1.2 server trust required)
sk3w3r --protocol ike --ike-eap-tls --ike-id client.example \
  --client-cert client-chain.pem --client-key client-key.pem \
  --ca-bundle vpn-ca.pem vpn.example.com:500

# Local certificate and private-key inventory without network access
sk3w3r --cert-file chain.pem --cert-file server.der --format json

# Classify a PEM bundle
sk3w3r --pem-file bundle.pem --format json

# Scan an OCI image layout and layers
sk3w3r --oci-layout ./oci-layout --format json

# Create and verify an evidence bundle
sk3w3r --bundle-create ./evidence --bundle-manifest manifest.json
sk3w3r --bundle-verify manifest.json --bundle-root ./evidence

# Import vendor findings
sk3w3r --json-file vendor.json --fail-on high

# Inventory host private-key material
sk3w3r --host-key-audit /etc/ssh --host-key-audit ./certs --format json

# Inventory NSS stores
sk3w3r --nss-store ~/.pki/nssdb/cert9.db --nss-store ~/.pki/nssdb/key4.db \
  --no-system-roots --format json

# Inventory a Windows or macOS certificate export directory
sk3w3r --store-export ./cert-export --store-export-platform windows \
  --store-export-password "$PFX_PASSWORD" --format json

# Inventory HSM/PKCS#11 or smart-card/PKCS#15 text exports
sk3w3r --hardware-export hsm-listing.txt --hardware-export card-dump.txt \
  --format json

# Audit the local OS trust store
sk3w3r --trust-store-audit --format json
sk3w3r --trust-store-audit --trust-store-path ./ca-bundle.pem

# Audit IaC/cloud TLS policy
sk3w3r --iac-file main.tf --iac-file config.yaml --format json

# Inventory package manifests
sk3w3r --manifest-file Cargo.lock --manifest-file requirements.txt --format json

# Merge BOMs with duplicate removal and provenance
sk3w3r --merge-file first.json --merge-file second.json --format json

# CAN, serial, BLE, NFC, Zigbee, and generic frame inventory
sk3w3r --serial-file serial.log --ble-file ble.log --nfc-file nfc.log \
  --zigbee-file zigbee.log --frame-file frames.csv --format json

# Package archive metadata and signing evidence
sk3w3r --package-file app.jar --package-file demo.whl --format json

# ELF/PE/Mach-O binary inventory
sk3w3r --binary-file ./app --binary-file app.exe --format json

# Authenticode verification
sk3w3r --authenticode-file app.exe --fail-on high

# Apple code-signature verification
sk3w3r --apple-signature-file app --fail-on high

# RPM package signature verification
sk3w3r --rpm-signature-file package.rpm --rpm-key-file signer.asc --fail-on high

# APK package signature verification
sk3w3r --apk-signature-file app.apk --fail-on high

# DEB origin-signature verification
sk3w3r --deb-signature-file package.deb --deb-key-file signer.asc --fail-on high
sk3w3r --can-file can.log --format json

# Offline archive evidence
sk3w3r --archive-file evidence.tar.gz --format json

# Import a previous CSV scan summary
sk3w3r --csv-file scan.csv --fail-on high

# Declarative TCP probe
sk3w3r --pdl-file banner.json --pdl-port 19090 127.0.0.1

# Audit a DNSSEC key file
sk3w3r --dnssec-key-file root.keys --format json

# Import CI findings
sk3w3r --sarif-file results.sarif --fail-on high

# JWT signature verification
sk3w3r --jwt-file tokens.txt --jwt-hmac-key-file secret.bin --fail-on high

# Detached CMS/S/MIME signature verification
sk3w3r --cms-signature-file sig.der --cms-data-file data.txt --fail-on high

# OpenPGP inventory with revocation, self-signature, and introducer checks
sk3w3r --openpgp-file pub.asc --openpgp-file revoked.asc \
  --openpgp-trusted-key-file introducers.asc \
  --openpgp-intermediate-key-file intermediates.asc --format json

# OpenPGP detached signature verification
sk3w3r --openpgp-file pub.asc --openpgp-signature-file sig.asc \
  --openpgp-data-file data.txt --fail-on high

# COSE artifact inventory and signature/MAC verification
sk3w3r --cose-file key.cose --cose-file message.cose --format json
sk3w3r --cose-file signed.cose --cose-key-file key.der --fail-on high
sk3w3r --cose-file mac.cose --cose-hmac-key-file secret.bin --fail-on high

# PKCS#8 private-key metadata without emitting key bytes
sk3w3r --pkcs8-file key.pem --pkcs8-file encrypted.pem --format json

# TPM 2.0 public area and attestation structure
sk3w3r --tpm-public-file tpm_rsa_public.bin --format json
sk3w3r --tpm-attest-file quote.bin --format json

# Verify a TPM 2.0 quote
sk3w3r --tpm-quote quote.bin --tpm-quote-signature sig.bin \
  --tpm-quote-public aik_public.bin --format json

# Java JKS keystore certificates and risk
sk3w3r --jks-file store.jks --ca-bundle ca.pem --format json

# CycloneDX 1.7 CBOM output
sk3w3r --format json --cbom-version 1.7 example.com

# Deliver a live-scan report to a webhook and syslog
sk3w3r --format json --webhook https://hooks.example.test/sk3w3r \
  --syslog 127.0.0.1:5514 example.com

# Registry coverage
sk3w3r --registries --format json
```

## Security behavior

- Redirects are never followed.
- Every network path resolves once, validates all addresses, and pins the
  validated address.
- Private targets require explicit authorization.
- Reports strip terminal control characters and never emit private or symmetric
  key bytes.
- The tool is a posture and evidence tool, not an exploitation tool and not a
  certification authority.
