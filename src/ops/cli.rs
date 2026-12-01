//! Command-line contract for SK3W3R.
//!
//! The parser is hand-written and allocation-bounded. It validates input but
//! performs no scanning, DNS resolution, or file I/O.

use core::fmt;
use std::net::SocketAddr;
use std::path::{Path, PathBuf};
use std::str::FromStr;

use sk3w3r_core::wire::tls::client_hello::Probe;

use crate::endpoint::{Protocol, Target, TargetError};
use crate::fetch::FetchOptions;
use crate::net::proxy::{ProxyConfig, ProxyError};
use crate::report::redact::RedactionMode;
use crate::report::validate::ReportKind;
use crate::risk::{RiskPolicy, Severity};
use crate::standards;
use crate::targets::parse_ports;

/// Printed by `--help`.
pub const HELP: &str = "\
SK3W3R: universal cryptographic posture platform

Usage:
    sk3w3r [OPTIONS] <TARGET>...

Targets:
    host[:port]              DNS name, IPv4, or bracketed IPv6 with a port
    --                       Treat all remaining arguments as targets

Options:
    --cose-file <path>       Audit COSE/CBOR key or message artifacts (repeatable)
    --cose-key-file <path>   Verify COSE_Sign1 with an SPKI public key
    --cose-hmac-key-file <path> Verify COSE_Mac0 with a raw HMAC secret
    --registries             Print the embedded project coverage registries
    --registry-check         Validate the embedded registries and exit
    --sarif-file <path>      Import SARIF 2.1.0 findings (repeatable)
    --pdl-file <path>        Run a declarative protocol descriptor against targets
    --pdl-name <id>          Run a registry PDL descriptor against targets
    --pdl-list               List the embedded PDL descriptor registry
    --pdl-port <port>        Override the target port for PDL probes
    --protocol <name>        tls | https | smtp | smtps | postgres | imap | imaps | pop3 | pop3s | ftp | ftps | ssh | dns | doh | dot | ldap | ldaps | xmpp | sips | mqtt | mqtts | amqp | amqps | kafka | kafkas | nats | natss | stomp | stomps | vnc | rdp | irc | ircs | nntp | nntps | managesieve | mssql | mysql | ike | ikev1 | dtls | quic | doq | h3
    --probe <name>           certificate | tls13 | pqc | ech | legacy | tls11 | ssl3 | static-rsa (default: certificate)
    --dns-name <name>        DNS query name for --protocol dns (default: target host)
    --ike-psk-file <path>    IKEv2/IKEv1 PSK file; enables authenticated probing
    --ike-id <id>            IKE initiator identity (default: target host)
    --ike-eap-tls            Use EAP-TLS initiator authentication with --client-cert/--client-key
    --ikev1-aggressive       Use IKEv1 Aggressive Mode instead of Main Mode
    --dtls13                 Probe DTLS 1.3 instead of DTLS 1.2
    --dnssec                 Validate the DNSSEC chain for DNS answers
    --dnssec-key-file <path> Audit DNSKEY/DS zone-file records (repeatable)
    --dns-resolver <ip:port> DNS resolver for TLSA/DANE and ECH discovery
    --ech-config <path>      Read a raw ECHConfigList instead of DNS discovery
    --http-path <path>       HTTP/3 request path for --protocol h3 (default: /)
    --quic-version <v1|v2>   QUIC version for handshakes (default: v1)
    --target-file <path>     Read targets from a file (blank/# lines ignored)
    --cert-file <path>       Parse a local PEM/DER certificate chain (repeatable)
    --pem-file <path>        Classify PEM blocks (repeatable)
    --pcap-file <path>       Extract offline evidence from a PCAP/pcapng file (repeatable)
    --can-file <path>        Inventory a text CAN/candump capture (repeatable)
    --serial-file <path>     Inventory a text serial capture (repeatable)
    --ble-file <path>        Inventory a text BLE/HCI log (repeatable)
    --nfc-file <path>        Inventory a text NFC/APDU log (repeatable)
    --zigbee-file <path>     Inventory a text Zigbee/802.15.4 log (repeatable)
    --frame-file <path>      Inventory a generic non-IP/proprietary frame log (repeatable)
    --package-file <path>    Inventory a JAR/WAR/wheel/NuGet/npm/crate/Go package (repeatable)
    --binary-file <path>     Inventory an ELF/PE/Mach-O binary (repeatable)
    --authenticode-file <path> Verify an Authenticode-signed PE (repeatable)
    --apple-signature-file <path> Verify an Apple-signed Mach-O (repeatable)
    --rpm-signature-file <path> Verify an RPM header signature (repeatable)
    --apk-signature-file <path> Verify an APK Signature Scheme v2 block (repeatable)
    --deb-signature-file <path> Verify a DEB _gpgorigin signature (repeatable)
    --deb-key-file <path>    OpenPGP public key for DEB verification
    --rpm-key-file <path>    OpenPGP RSA public key for RPM verification
    --cbom-file <path>       Import a CycloneDX 1.6/1.7 CBOM or SBOM (repeatable)
    --diff <old> <new>       Compare two imported CBOM/SBOM files
    --asset-graph <path>     Write a deterministic scan asset graph
    --graph-diff <old> <new> Compare two asset-graph JSON files
    --graph-merge <path>     Merge asset graphs or CBOM components (repeatable)
    --graph-output <path>    Write the merged asset graph
    --merge-file <path>      Merge imported CBOM/SBOM files (repeatable, at least 2)
    --host-audit <path>      Audit local cert/config files or directories (repeatable)
    --trust-store-audit      Discover and validate OS trust-store certificates
    --trust-store-path <path> Trust-store file or directory for audit (repeatable)
    --host-key-audit <path>  Inventory host private keys without exposing bytes (repeatable)
    --nss-store <path>       Inventory an NSS cert9.db or key4.db store (repeatable)
    --store-export <path>    Inventory a Windows/macOS export directory (repeatable)
    --hardware-export <path> Inventory an HSM/PKCS#11 or smart-card/PKCS#15 text export
    --store-export-platform  windows|macos|generic (default: generic)
    --store-export-password  Password for PKCS#12 exports
    --spdx-file <path>       Import an SPDX 2.3 JSON/tag-value SBOM (repeatable)
    --manifest-file <path>   Inventory Cargo/npm/Python/Go/Ruby/PHP manifests (repeatable)
    --iac-file <path>        Audit Terraform/Kubernetes/CloudFormation configs (repeatable)
    --csv-file <path>        Import a CSV scan summary (repeatable)
    --json-file <path>       Import generic vendor JSON findings (repeatable)
    --csr-file <path>        Audit PKCS#10 CSR PEM/DER files (repeatable)
    --public-key-file <path> Audit SPKI public-key PEM/DER files (repeatable)
    --jwk-file <path>        Audit JWK/JWKS JSON key files (repeatable)
    --jwt-file <path>        Audit compact JWT/JWS/JWE files (repeatable)
    --jwt-hmac-key-file <path> Verify HS256/384/512 tokens with a raw secret
    --jwt-public-key-file <path> Verify RS/PS/ES/EdDSA tokens with an SPKI PEM/DER key
    --ssh-key-file <path>    Audit OpenSSH public-key/certificate files (repeatable)
    --wireguard-file <path>  Audit WireGuard configuration files (repeatable)
    --pkcs12-file <path>     Audit PKCS#12/PFX containers (repeatable)
    --pkcs8-file <path>      Audit PKCS#8 private-key metadata (repeatable)
    --jks-file <path>        Audit Java JKS keystores (repeatable)
    --tpm-public-file <path> Audit TPM 2.0 public areas (repeatable)
    --tpm-attest-file <path> Audit TPM 2.0 attestation structures (repeatable)
    --tpm-quote <path>       Verify a TPM 2.0 quote attestation
    --tpm-quote-signature <path> TPM quote signature file
    --tpm-quote-public <path>    TPM quote attestation-key public area
    --openpgp-file <path>    Audit OpenPGP public-key blocks (repeatable)
    --openpgp-signature-file <path> Verify a detached OpenPGP signature
    --openpgp-data-file <path> Signed data for detached OpenPGP verification
    --openpgp-trusted-key-file <path> Trusted keys for OpenPGP trust (repeatable)
    --openpgp-intermediate-key-file <path> Intermediate keys for trust paths (repeatable)
    --archive-file <path>    Audit tar archives without extraction (repeatable)
    --smime-file <path>      Audit S/MIME/CMS messages (repeatable)
    --cms-signature-file <path> Detached CMS signature to verify
    --cms-data-file <path>   Signed data for detached CMS verification
    --container-file <path>  Audit OCI/Docker manifest or config JSON (repeatable)
    --oci-layout <path>      Scan a local OCI image layout directory (repeatable)
    --code-audit <path>      Inventory crypto APIs in source trees (repeatable)
    --pkcs12-password <pass> Password for PKCS#12 decryption
    --pkcs12-password-file <path> Read the PKCS#12 password from a file
    --ca-bundle <path>       Trust anchors as PEM or single DER
    --client-cert <path>     mTLS client certificate chain (PEM or DER)
    --client-key <path>      mTLS client private key (PEM or DER)
    --crl <path>             Revocation list as PEM or single DER (repeatable)
    --ct-log <path>          CT log public key PEM/DER (repeatable)
    --ct-log-url <url>       CT log base URL matching --ct-log order (repeatable)
    --ct-log-list <url>      Fetch a v3 CT log-list JSON document
    --fetch-crl              Fetch http:// CRLs from cRLDistributionPoints
    --fetch-aia              Fetch http:// caIssuers to complete chains
    --fetch-ocsp             Fetch http:// OCSP status for the leaf
    --require-policy <oid>   Require a leaf policy OID (repeatable)
    --proxy <url>            http:// or socks5:// proxy for artifact fetches
    --proxy-auth <user:pass>  Proxy credentials
    --ports <spec>           Ports/ranges for expanded targets, e.g. 443,8000-8100
    --cidr <cidr>            Expand an IPv4/IPv6 range (repeatable)
    --data-shelf-life <y>    Mosca X: data shelf life (default: 5)
    --migration-years <y>    Mosca Y: migration time (default: 3)
    --crqc-year <year>       Mosca Z target year (default: 2035)
    --format <name>          text | json | html | sarif | csv (default: text)
    --cbom-version <v>       CycloneDX JSON version: 1.6 | 1.7 (default: 1.6)
    --standards-pack <id>    Apply a versioned standards pack (repeatable)
    --standards-list         List embedded standards policy packs
    --validate-report <path> Validate a report profile (repeatable)
    --report-kind <kind>     auto|sarif|csv|cyclonedx|json (default: auto)
    --redact <mode>          Redact report identifiers: none|hosts|paths|all
    --retention-days <days>  Evidence-bundle retention period in days
    --fail-on <severity>     Exit 1 on critical|high|medium|low|info findings
    --output <path>          Write the report to a path instead of stdout
    --bundle-create <dir>    Create an evidence-bundle manifest for a directory
    --bundle-manifest <path> Manifest path for --bundle-create or --bundle-verify
    --bundle-verify <path>   Verify an evidence-bundle manifest
    --bundle-root <dir>      Root directory for --bundle-verify
    --bundle-signature <path> Optional detached CMS signature for --bundle-verify
    --webhook <url>          POST the rendered report to an http(s) webhook
    --syslog <host:port>     Send one RFC 5424 UDP syslog event per live target
    --allow-private          Permit private, loopback, and link-local targets
    --no-system-roots        Disable the platform CA bundle
    --timeout <seconds>      Per-target wall clock budget (default: 5, max: 300)
    --concurrency <n>        Worker cap (default: 256, max: 256)
    -h, --help               Show this help
    -V, --version            Show the version

Probes are bounded and stop at the observation boundary. TLS 1.3 capture
supports X25519, P-256, P-384, and P-521; the pqc probe completes
X25519MLKEM768 or pure ML-KEM TLS 1.3 handshakes and verifies the server
Finished. DTLS probes complete a DTLS 1.2 handshake and verify Finished.
Outbound AIA/CRL/OCSP fetching supports HTTP, LDAP, and TLS 1.2/1.3
HTTPS with verified chains and HTTP/1.1 or HTTP/2, rejects redirects, and
shares the target deadline.
";

/// Crate version reported by `--version`.
pub const VERSION: &str = env!("CARGO_PKG_VERSION");

/// Output format selected on the command line.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
#[non_exhaustive]
pub enum OutputFormat {
    /// Human-readable terminal output.
    Text,
    /// Machine-readable JSON.
    Json,
    /// Self-contained HTML report.
    Html,
    /// SARIF 2.1.0 findings.
    Sarif,
    /// CSV summary rows.
    Csv,
    /// SIEM/SOAR JSON events.
    Siem,
}

impl OutputFormat {
    /// Returns the format name used by the CLI.
    #[inline]
    #[must_use]
    pub const fn as_str(self) -> &'static str {
        match self {
            Self::Text => "text",
            Self::Json => "json",
            Self::Html => "html",
            Self::Sarif => "sarif",
            Self::Csv => "csv",
            Self::Siem => "siem",
        }
    }
}

impl fmt::Display for OutputFormat {
    #[inline]
    fn fmt(&self, formatter: &mut fmt::Formatter<'_>) -> fmt::Result {
        formatter.write_str(self.as_str())
    }
}

/// Parsed CLI configuration for a scan run.
#[allow(clippy::struct_excessive_bools)] // Independent flags are clearer than a state machine.
#[derive(Debug, Clone, PartialEq, Eq)]
#[non_exhaustive]
pub struct Cli {
    targets: Vec<Target>,
    target_files: Vec<PathBuf>,
    cert_files: Vec<PathBuf>,
    pem_files: Vec<PathBuf>,
    pcap_files: Vec<PathBuf>,
    can_files: Vec<PathBuf>,
    serial_files: Vec<PathBuf>,
    ble_files: Vec<PathBuf>,
    nfc_files: Vec<PathBuf>,
    zigbee_files: Vec<PathBuf>,
    frame_files: Vec<PathBuf>,
    package_files: Vec<PathBuf>,
    binary_files: Vec<PathBuf>,
    authenticode_files: Vec<PathBuf>,
    apple_signature_files: Vec<PathBuf>,
    rpm_signature_files: Vec<PathBuf>,
    rpm_key_file: Option<PathBuf>,
    apk_signature_files: Vec<PathBuf>,
    deb_signature_files: Vec<PathBuf>,
    deb_key_file: Option<PathBuf>,
    cbom_files: Vec<PathBuf>,
    host_audits: Vec<PathBuf>,
    trust_store_audit: bool,
    trust_store_paths: Vec<PathBuf>,
    host_key_audits: Vec<PathBuf>,
    nss_store_files: Vec<PathBuf>,
    store_export_paths: Vec<PathBuf>,
    store_export_platform: Option<String>,
    store_export_password: Option<String>,
    hardware_exports: Vec<PathBuf>,
    spdx_files: Vec<PathBuf>,
    manifest_files: Vec<PathBuf>,
    iac_files: Vec<PathBuf>,
    csv_files: Vec<PathBuf>,
    generic_json_files: Vec<PathBuf>,
    trivy_files: Vec<PathBuf>,
    nessus_files: Vec<PathBuf>,
    qualys_files: Vec<PathBuf>,
    csr_files: Vec<PathBuf>,
    public_key_files: Vec<PathBuf>,
    jwk_files: Vec<PathBuf>,
    jwt_files: Vec<PathBuf>,
    jwt_hmac_key_file: Option<PathBuf>,
    jwt_public_key_file: Option<PathBuf>,
    ssh_key_files: Vec<PathBuf>,
    wireguard_files: Vec<PathBuf>,
    pkcs12_files: Vec<PathBuf>,
    pkcs8_files: Vec<PathBuf>,
    jks_files: Vec<PathBuf>,
    tpm_public_files: Vec<PathBuf>,
    tpm_attest_files: Vec<PathBuf>,
    tpm_quote: Option<PathBuf>,
    tpm_quote_signature: Option<PathBuf>,
    tpm_quote_public: Option<PathBuf>,
    openpgp_files: Vec<PathBuf>,
    openpgp_signature_file: Option<PathBuf>,
    openpgp_data_file: Option<PathBuf>,
    openpgp_trusted_key_files: Vec<PathBuf>,
    openpgp_intermediate_key_files: Vec<PathBuf>,
    archive_files: Vec<PathBuf>,
    smime_files: Vec<PathBuf>,
    cms_signature_file: Option<PathBuf>,
    cms_data_file: Option<PathBuf>,
    container_files: Vec<PathBuf>,
    oci_layouts: Vec<PathBuf>,
    oci_attestation: Option<PathBuf>,
    code_roots: Vec<PathBuf>,
    registry_report: bool,
    standards_list: bool,
    registry_check: bool,
    serve: bool,
    listen: Option<String>,
    api_token: Option<String>,
    api_token_file: Option<PathBuf>,
    max_request_bytes: Option<usize>,
    rate_limit: Option<usize>,
    pkcs12_password: Option<String>,
    pkcs12_password_file: Option<PathBuf>,
    diff: Option<(PathBuf, PathBuf)>,
    asset_graph: Option<PathBuf>,
    graph_diff: Option<(PathBuf, PathBuf)>,
    graph_merge: Vec<PathBuf>,
    graph_output: Option<PathBuf>,
    merge_files: Vec<PathBuf>,
    merge_output: Option<PathBuf>,
    merge_spdx: Option<PathBuf>,
    ca_bundle: Option<PathBuf>,
    client_cert: Option<PathBuf>,
    client_key: Option<PathBuf>,
    crls: Vec<PathBuf>,
    ct_logs: Vec<PathBuf>,
    ct_log_urls: Vec<String>,
    ct_log_list: Option<String>,
    required_policies: Vec<Vec<u8>>,
    proxy: Option<ProxyConfig>,
    cidrs: Vec<String>,
    ports: Vec<u16>,
    probe: Probe,
    protocol_override: Option<Protocol>,
    pdl_file: Option<PathBuf>,
    pdl_name: Option<String>,
    pdl_list: bool,
    pdl_port: Option<u16>,
    sarif_files: Vec<PathBuf>,
    cose_files: Vec<PathBuf>,
    cose_key_file: Option<PathBuf>,
    cose_hmac_key_file: Option<PathBuf>,
    dns_name: Option<String>,
    dnssec_key_files: Vec<PathBuf>,
    ike_psk_file: Option<PathBuf>,
    ike_id: Option<String>,
    ike_eap_tls: bool,
    ikev1_aggressive: bool,
    dtls13: bool,
    http_path: String,
    risk_policy: RiskPolicy,
    standards: u16,
    validate_reports: Vec<PathBuf>,
    report_kind: ReportKind,
    redact: RedactionMode,
    retention_days: Option<u32>,
    fail_on: Option<Severity>,
    format: OutputFormat,
    cbom_version: String,
    output: Option<String>,
    webhook: Option<String>,
    webhook_retries: Option<usize>,
    webhook_backoff_ms: Option<u64>,
    syslog: Option<String>,
    bundle_create: Option<PathBuf>,
    bundle_manifest: Option<PathBuf>,
    bundle_verify: Option<PathBuf>,
    bundle_root: Option<PathBuf>,
    bundle_signature: Option<PathBuf>,
    sigstore_bundle: Option<PathBuf>,
    sigstore_artifact: Option<PathBuf>,
    allow_private: bool,
    no_system_roots: bool,
    fetch_crl: bool,
    fetch_aia: bool,
    fetch_ocsp: bool,
    dnssec: bool,
    dns_resolver: Option<SocketAddr>,
    ech_config: Option<PathBuf>,
    quic_version: u32,
    timeout_secs: u64,
    concurrency: usize,
}

impl Cli {
    /// Parses command-line arguments, excluding the program name.
    ///
    /// # Errors
    ///
    /// Returns [`CliError`] for unknown options, missing or invalid values,
    /// non-UTF-8 targets, invalid targets, or an empty target list.
    #[inline]
    #[must_use = "the result must be handled"]
    #[allow(clippy::too_many_lines, clippy::similar_names)] // One table-driven option loop.
    pub fn parse<I>(arguments: I) -> Result<CliAction, CliError>
    where
        I: IntoIterator<Item = String>,
    {
        let arguments: Vec<String> = arguments.into_iter().collect();

        if has_flag(&arguments, &["-h", "--help"]) {
            return Ok(CliAction::Help);
        }
        if has_flag(&arguments, &["-V", "--version"]) {
            return Ok(CliAction::Version);
        }

        let mut iterator = arguments.into_iter();
        let mut targets = Vec::new();
        let mut target_files = Vec::new();
        let mut cert_files = Vec::new();
        let mut pem_files = Vec::new();
        let mut pcap_files = Vec::new();
        let mut can_files = Vec::new();
        let mut serial_files = Vec::new();
        let mut ble_files = Vec::new();
        let mut nfc_files = Vec::new();
        let mut zigbee_files = Vec::new();
        let mut frame_files = Vec::new();
        let mut package_files = Vec::new();
        let mut binary_files = Vec::new();
        let mut authenticode_files = Vec::new();
        let mut apple_signature_files = Vec::new();
        let mut rpm_signature_files = Vec::new();
        let mut rpm_key_file = None;
        let mut apk_signature_files = Vec::new();
        let mut deb_signature_files = Vec::new();
        let mut deb_key_file = None;
        let mut cbom_files = Vec::new();
        let mut host_audits = Vec::new();
        let mut trust_store_audit = false;
        let mut trust_store_paths = Vec::new();
        let mut host_key_audits = Vec::new();
        let mut nss_store_files = Vec::new();
        let mut store_export_paths = Vec::new();
        let mut store_export_platform = None;
        let mut store_export_password = None;
        let mut hardware_exports = Vec::new();
        let mut spdx_files = Vec::new();
        let mut manifest_files = Vec::new();
        let mut iac_files = Vec::new();
        let mut csv_files = Vec::new();
        let mut generic_json_files = Vec::new();
        let mut trivy_files = Vec::new();
        let mut nessus_files = Vec::new();
        let mut qualys_files = Vec::new();
        let mut csr_files = Vec::new();
        let mut public_key_files = Vec::new();
        let mut jwk_files = Vec::new();
        let mut jwt_files = Vec::new();
        let mut jwt_hmac_key_file = None;
        let mut jwt_public_key_file = None;
        let mut ssh_key_files = Vec::new();
        let mut wireguard_files = Vec::new();
        let mut pkcs12_files = Vec::new();
        let mut pkcs8_files = Vec::new();
        let mut jks_files = Vec::new();
        let mut tpm_public_files = Vec::new();
        let mut tpm_attest_files = Vec::new();
        let mut tpm_quote = None;
        let mut tpm_quote_signature = None;
        let mut tpm_quote_public = None;
        let mut openpgp_files = Vec::new();
        let mut openpgp_signature_file = None;
        let mut openpgp_data_file = None;
        let mut openpgp_trusted_key_files = Vec::new();
        let mut openpgp_intermediate_key_files = Vec::new();
        let mut archive_files = Vec::new();
        let mut smime_files = Vec::new();
        let mut cms_signature_file = None;
        let mut cms_data_file = None;
        let mut container_files = Vec::new();
        let mut oci_layouts = Vec::new();
        let mut oci_attestation = None;
        let mut code_roots = Vec::new();
        let mut registry_report = false;
        let mut standards_list = false;
        let mut standards = 0_u16;
        let mut validate_reports = Vec::new();
        let mut report_kind = ReportKind::Auto;
        let mut redact = RedactionMode::None;
        let mut retention_days = None;
        let mut registry_check = false;
        let mut serve = false;
        let mut listen = None;
        let mut api_token = None;
        let mut api_token_file = None;
        let mut max_request_bytes = None;
        let mut rate_limit = None;
        let mut pkcs12_password = None;
        let mut pkcs12_password_file = None;
        let mut diff = None;
        let mut merge_files = Vec::new();
        let mut asset_graph = None;
        let mut graph_diff = None;
        let mut graph_merge = Vec::new();
        let mut graph_output = None;
        let mut merge_output = None;
        let mut merge_spdx = None;
        let mut ca_bundle = None;
        let mut client_cert = None;
        let mut client_key = None;
        let mut crls = Vec::new();
        let mut ct_logs = Vec::new();
        let mut ct_log_urls = Vec::new();
        let mut ct_log_list = None;
        let mut required_policies = Vec::new();
        let mut proxy_url = None;
        let mut proxy_auth = None;
        let mut cidrs = Vec::new();
        let mut ports = Vec::new();
        let mut probe = Probe::CertificateRead;
        let mut protocol_override = None;
        let mut pdl_file = None;
        let mut pdl_name = None;
        let mut pdl_list = false;
        let mut pdl_port = None;
        let mut sarif_files = Vec::new();
        let mut cose_files = Vec::new();
        let mut cose_key_file = None;
        let mut cose_hmac_key_file = None;
        let mut dns_name = None;
        let mut dnssec_key_files = Vec::new();
        let mut ike_psk_file = None;
        let mut ike_id = None;
        let mut ike_eap_tls = false;
        let mut ikev1_aggressive = false;
        let mut dtls13 = false;
        let mut http_path = "/".to_owned();
        let mut risk_policy = RiskPolicy::default();
        let mut fail_on = None;
        let mut format = OutputFormat::Text;
        let mut cbom_version = "1.6".to_owned();
        let mut output = None;
        let mut webhook = None;
        let mut webhook_retries = None;
        let mut webhook_backoff_ms = None;
        let mut syslog = None;
        let mut bundle_create = None;
        let mut bundle_manifest = None;
        let mut bundle_verify = None;
        let mut bundle_root = None;
        let mut bundle_signature = None;
        let mut sigstore_bundle = None;
        let mut sigstore_artifact = None;
        let mut allow_private = false;
        let mut no_system_roots = false;
        let mut fetch_crl = false;
        let mut fetch_aia = false;
        let mut fetch_ocsp = false;
        let mut dnssec = false;
        let mut dns_resolver = None;
        let mut ech_config = None;
        let mut quic_version = 1_u32;
        let mut timeout_secs = 5_u64;
        let mut concurrency = 256_usize;
        let mut end_of_options = false;

        while let Some(argument) = iterator.next() {
            if end_of_options {
                targets.push(Target::parse(&argument)?);
                continue;
            }
            if argument == "--" {
                end_of_options = true;
                continue;
            }
            if !argument.starts_with('-') {
                targets.push(Target::parse(&argument)?);
                continue;
            }

            let (option, inline_value) = argument
                .split_once('=')
                .map_or((argument.as_str(), None), |(name, value)| {
                    (name, Some(value))
                });

            match option {
                "--registries" => {
                    registry_report = true;
                }
                "--registry-check" => {
                    registry_check = true;
                }
                "--serve" => serve = true,
                "--listen" => {
                    let value = take_value(inline_value, &mut iterator, option)?;
                    if value.parse::<std::net::SocketAddr>().is_err() {
                        return Err(CliError::InvalidValue {
                            option: option.to_owned(),
                            value,
                        });
                    }
                    listen = Some(value);
                }
                "--api-token" => {
                    let value = take_value(inline_value, &mut iterator, option)?;
                    if value.is_empty() || value.len() > 4_096 {
                        return Err(CliError::InvalidValue {
                            option: option.to_owned(),
                            value,
                        });
                    }
                    api_token = Some(value);
                }
                "--api-token-file" => {
                    let value = take_value(inline_value, &mut iterator, option)?;
                    if value.is_empty() {
                        return Err(CliError::InvalidValue {
                            option: option.to_owned(),
                            value,
                        });
                    }
                    api_token_file = Some(PathBuf::from(value));
                }
                "--max-request-bytes" => {
                    let value = take_value(inline_value, &mut iterator, option)?;
                    let parsed = value
                        .parse::<usize>()
                        .ok()
                        .filter(|value| (1_024..=64 * 1024 * 1024).contains(value))
                        .ok_or_else(|| CliError::InvalidValue {
                            option: option.to_owned(),
                            value,
                        })?;
                    max_request_bytes = Some(parsed);
                }
                "--rate-limit" => {
                    let value = take_value(inline_value, &mut iterator, option)?;
                    let parsed = value
                        .parse::<usize>()
                        .ok()
                        .filter(|value| (1..=10_000).contains(value))
                        .ok_or_else(|| CliError::InvalidValue {
                            option: option.to_owned(),
                            value,
                        })?;
                    rate_limit = Some(parsed);
                }
                "--cose-file" => {
                    let value = take_value(inline_value, &mut iterator, option)?;
                    if value.is_empty() {
                        return Err(CliError::InvalidValue {
                            option: option.to_owned(),
                            value,
                        });
                    }
                    cose_files.push(PathBuf::from(value));
                }
                "--cose-key-file" => {
                    let value = take_value(inline_value, &mut iterator, option)?;
                    if value.is_empty() {
                        return Err(CliError::InvalidValue {
                            option: option.to_owned(),
                            value,
                        });
                    }
                    cose_key_file = Some(PathBuf::from(value));
                }
                "--cose-hmac-key-file" => {
                    let value = take_value(inline_value, &mut iterator, option)?;
                    if value.is_empty() {
                        return Err(CliError::InvalidValue {
                            option: option.to_owned(),
                            value,
                        });
                    }
                    cose_hmac_key_file = Some(PathBuf::from(value));
                }
                "--sarif-file" => {
                    let value = take_value(inline_value, &mut iterator, option)?;
                    if value.is_empty() {
                        return Err(CliError::InvalidValue {
                            option: option.to_owned(),
                            value,
                        });
                    }
                    sarif_files.push(PathBuf::from(value));
                }
                "--pdl-file" => {
                    let value = take_value(inline_value, &mut iterator, option)?;
                    if value.is_empty() {
                        return Err(CliError::InvalidValue {
                            option: option.to_owned(),
                            value,
                        });
                    }
                    pdl_file = Some(PathBuf::from(value));
                }
                "--pdl-name" => {
                    let value = take_value(inline_value, &mut iterator, option)?;
                    if value.is_empty() || value.len() > 128 {
                        return Err(CliError::InvalidValue {
                            option: option.to_owned(),
                            value,
                        });
                    }
                    pdl_name = Some(value);
                }
                "--pdl-list" => pdl_list = true,
                "--standards-list" => standards_list = true,
                "--validate-report" => {
                    let value = take_value(inline_value, &mut iterator, option)?;
                    if value.is_empty() {
                        return Err(CliError::InvalidValue {
                            option: option.to_owned(),
                            value,
                        });
                    }
                    validate_reports.push(PathBuf::from(value));
                }
                "--redact" => {
                    let value = take_value(inline_value, &mut iterator, option)?;
                    let Some(mode) = RedactionMode::parse(&value) else {
                        return Err(CliError::InvalidValue {
                            option: option.to_owned(),
                            value,
                        });
                    };
                    redact = mode;
                }
                "--retention-days" => {
                    let value = take_value(inline_value, &mut iterator, option)?;
                    let days = value
                        .parse::<u32>()
                        .map_err(|_error| CliError::InvalidValue {
                            option: option.to_owned(),
                            value: value.clone(),
                        })?;
                    if !(1..=36_500).contains(&days) {
                        return Err(CliError::InvalidValue {
                            option: option.to_owned(),
                            value,
                        });
                    }
                    retention_days = Some(days);
                }
                "--report-kind" => {
                    let value = take_value(inline_value, &mut iterator, option)?;
                    let Some(kind) = ReportKind::parse(&value) else {
                        return Err(CliError::InvalidValue {
                            option: option.to_owned(),
                            value,
                        });
                    };
                    report_kind = kind;
                }
                "--standards-pack" => {
                    let value = take_value(inline_value, &mut iterator, option)?;
                    let Some(bit) = standards::pack_bit(&value) else {
                        return Err(CliError::InvalidValue {
                            option: option.to_owned(),
                            value,
                        });
                    };
                    standards |= bit;
                }
                "--pdl-port" => {
                    let value = take_value(inline_value, &mut iterator, option)?;
                    let port = value
                        .parse::<u16>()
                        .ok()
                        .filter(|port| *port != 0)
                        .ok_or_else(|| CliError::InvalidValue {
                            option: option.to_owned(),
                            value: value.clone(),
                        })?;
                    pdl_port = Some(port);
                }
                "--protocol" => {
                    let value = take_value(inline_value, &mut iterator, option)?;
                    protocol_override = Some(parse_protocol(&value)?);
                }
                "--dns-name" => {
                    let value = take_value(inline_value, &mut iterator, option)?;
                    let mut scratch = [0_u8; 512];
                    sk3w3r_core::wire::dns::write_query(
                        0,
                        &value,
                        sk3w3r_core::wire::dns::TYPE_A,
                        false,
                        &mut scratch,
                    )
                    .map_err(|_error| CliError::InvalidValue {
                        option: option.to_owned(),
                        value: value.clone(),
                    })?;
                    dns_name = Some(value);
                }
                "--ike-psk-file" => {
                    let value = take_value(inline_value, &mut iterator, option)?;
                    if value.is_empty() {
                        return Err(CliError::InvalidValue {
                            option: option.to_owned(),
                            value,
                        });
                    }
                    ike_psk_file = Some(PathBuf::from(value));
                }
                "--ike-id" => {
                    let value = take_value(inline_value, &mut iterator, option)?;
                    if value.is_empty() || value.len() > 253 {
                        return Err(CliError::InvalidValue {
                            option: option.to_owned(),
                            value,
                        });
                    }
                    ike_id = Some(value);
                }
                "--ike-eap-tls" => {
                    ike_eap_tls = true;
                }
                "--ikev1-aggressive" => {
                    ikev1_aggressive = true;
                }
                "--dtls13" => {
                    dtls13 = true;
                }
                "--fail-on" => {
                    let value = take_value(inline_value, &mut iterator, option)?;
                    fail_on = parse_severity(&value)?;
                }
                "--probe" => {
                    let value = take_value(inline_value, &mut iterator, option)?;
                    probe = parse_probe(&value)?;
                }
                "--target-file" => {
                    let value = take_value(inline_value, &mut iterator, option)?;
                    if value.is_empty() {
                        return Err(CliError::InvalidValue {
                            option: option.to_owned(),
                            value,
                        });
                    }
                    target_files.push(PathBuf::from(value));
                }
                "--cert-file" => {
                    let value = take_value(inline_value, &mut iterator, option)?;
                    if value.is_empty() {
                        return Err(CliError::InvalidValue {
                            option: option.to_owned(),
                            value,
                        });
                    }
                    cert_files.push(PathBuf::from(value));
                }
                "--pem-file" => {
                    let value = take_value(inline_value, &mut iterator, option)?;
                    if value.is_empty() {
                        return Err(CliError::InvalidValue {
                            option: option.to_owned(),
                            value,
                        });
                    }
                    pem_files.push(PathBuf::from(value));
                }
                "--pcap-file" => {
                    let value = take_value(inline_value, &mut iterator, option)?;
                    if value.is_empty() {
                        return Err(CliError::InvalidValue {
                            option: option.to_owned(),
                            value,
                        });
                    }
                    pcap_files.push(PathBuf::from(value));
                }
                "--can-file" => {
                    let value = take_value(inline_value, &mut iterator, option)?;
                    if value.is_empty() {
                        return Err(CliError::InvalidValue {
                            option: option.to_owned(),
                            value,
                        });
                    }
                    can_files.push(PathBuf::from(value));
                }
                "--serial-file" => {
                    let value = take_value(inline_value, &mut iterator, option)?;
                    if value.is_empty() {
                        return Err(CliError::InvalidValue {
                            option: option.to_owned(),
                            value,
                        });
                    }
                    serial_files.push(PathBuf::from(value));
                }
                "--ble-file" => {
                    let value = take_value(inline_value, &mut iterator, option)?;
                    if value.is_empty() {
                        return Err(CliError::InvalidValue {
                            option: option.to_owned(),
                            value,
                        });
                    }
                    ble_files.push(PathBuf::from(value));
                }
                "--nfc-file" => {
                    let value = take_value(inline_value, &mut iterator, option)?;
                    if value.is_empty() {
                        return Err(CliError::InvalidValue {
                            option: option.to_owned(),
                            value,
                        });
                    }
                    nfc_files.push(PathBuf::from(value));
                }
                "--zigbee-file" => {
                    let value = take_value(inline_value, &mut iterator, option)?;
                    if value.is_empty() {
                        return Err(CliError::InvalidValue {
                            option: option.to_owned(),
                            value,
                        });
                    }
                    zigbee_files.push(PathBuf::from(value));
                }
                "--frame-file" => {
                    let value = take_value(inline_value, &mut iterator, option)?;
                    if value.is_empty() {
                        return Err(CliError::InvalidValue {
                            option: option.to_owned(),
                            value,
                        });
                    }
                    frame_files.push(PathBuf::from(value));
                }
                "--package-file" => {
                    let value = take_value(inline_value, &mut iterator, option)?;
                    if value.is_empty() {
                        return Err(CliError::InvalidValue {
                            option: option.to_owned(),
                            value,
                        });
                    }
                    package_files.push(PathBuf::from(value));
                }
                "--binary-file" => {
                    let value = take_value(inline_value, &mut iterator, option)?;
                    if value.is_empty() {
                        return Err(CliError::InvalidValue {
                            option: option.to_owned(),
                            value,
                        });
                    }
                    binary_files.push(PathBuf::from(value));
                }
                "--authenticode-file" => {
                    let value = take_value(inline_value, &mut iterator, option)?;
                    if value.is_empty() {
                        return Err(CliError::InvalidValue {
                            option: option.to_owned(),
                            value,
                        });
                    }
                    authenticode_files.push(PathBuf::from(value));
                }
                "--apple-signature-file" => {
                    let value = take_value(inline_value, &mut iterator, option)?;
                    if value.is_empty() {
                        return Err(CliError::InvalidValue {
                            option: option.to_owned(),
                            value,
                        });
                    }
                    apple_signature_files.push(PathBuf::from(value));
                }
                "--deb-signature-file" => {
                    let value = take_value(inline_value, &mut iterator, option)?;
                    if value.is_empty() {
                        return Err(CliError::InvalidValue {
                            option: option.to_owned(),
                            value,
                        });
                    }
                    deb_signature_files.push(PathBuf::from(value));
                }
                "--deb-key-file" => {
                    if deb_key_file.is_some() {
                        return Err(CliError::InvalidValue {
                            option: option.to_owned(),
                            value: "already set".to_owned(),
                        });
                    }
                    let value = take_value(inline_value, &mut iterator, option)?;
                    if value.is_empty() {
                        return Err(CliError::InvalidValue {
                            option: option.to_owned(),
                            value,
                        });
                    }
                    deb_key_file = Some(PathBuf::from(value));
                }
                "--apk-signature-file" => {
                    let value = take_value(inline_value, &mut iterator, option)?;
                    if value.is_empty() {
                        return Err(CliError::InvalidValue {
                            option: option.to_owned(),
                            value,
                        });
                    }
                    apk_signature_files.push(PathBuf::from(value));
                }
                "--rpm-signature-file" => {
                    let value = take_value(inline_value, &mut iterator, option)?;
                    if value.is_empty() {
                        return Err(CliError::InvalidValue {
                            option: option.to_owned(),
                            value,
                        });
                    }
                    rpm_signature_files.push(PathBuf::from(value));
                }
                "--rpm-key-file" => {
                    if rpm_key_file.is_some() {
                        return Err(CliError::InvalidValue {
                            option: option.to_owned(),
                            value: "already set".to_owned(),
                        });
                    }
                    let value = take_value(inline_value, &mut iterator, option)?;
                    if value.is_empty() {
                        return Err(CliError::InvalidValue {
                            option: option.to_owned(),
                            value,
                        });
                    }
                    rpm_key_file = Some(PathBuf::from(value));
                }
                "--cbom-file" => {
                    let value = take_value(inline_value, &mut iterator, option)?;
                    if value.is_empty() {
                        return Err(CliError::InvalidValue {
                            option: option.to_owned(),
                            value,
                        });
                    }
                    cbom_files.push(PathBuf::from(value));
                }
                "--merge-output" => {
                    let value = take_value(inline_value, &mut iterator, option)?;
                    if value.is_empty() {
                        return Err(CliError::InvalidValue {
                            option: option.to_owned(),
                            value,
                        });
                    }
                    merge_output = Some(PathBuf::from(value));
                }
                "--merge-spdx" => {
                    let value = take_value(inline_value, &mut iterator, option)?;
                    if value.is_empty() {
                        return Err(CliError::InvalidValue {
                            option: option.to_owned(),
                            value,
                        });
                    }
                    merge_spdx = Some(PathBuf::from(value));
                }
                "--merge-file" => {
                    let value = take_value(inline_value, &mut iterator, option)?;
                    if value.is_empty() {
                        return Err(CliError::InvalidValue {
                            option: option.to_owned(),
                            value,
                        });
                    }
                    merge_files.push(PathBuf::from(value));
                }
                "--host-audit" => {
                    let value = take_value(inline_value, &mut iterator, option)?;
                    if value.is_empty() {
                        return Err(CliError::InvalidValue {
                            option: option.to_owned(),
                            value,
                        });
                    }
                    host_audits.push(PathBuf::from(value));
                }
                "--trust-store-audit" => {
                    if inline_value.is_some() {
                        return Err(CliError::UnexpectedValue(option.to_owned()));
                    }
                    trust_store_audit = true;
                }
                "--trust-store-path" => {
                    let value = take_value(inline_value, &mut iterator, option)?;
                    if value.is_empty() {
                        return Err(CliError::InvalidValue {
                            option: option.to_owned(),
                            value,
                        });
                    }
                    trust_store_paths.push(PathBuf::from(value));
                }
                "--host-key-audit" => {
                    let value = take_value(inline_value, &mut iterator, option)?;
                    if value.is_empty() {
                        return Err(CliError::InvalidValue {
                            option: option.to_owned(),
                            value,
                        });
                    }
                    host_key_audits.push(PathBuf::from(value));
                }
                "--nss-store" => {
                    let value = take_value(inline_value, &mut iterator, option)?;
                    if value.is_empty() {
                        return Err(CliError::InvalidValue {
                            option: option.to_owned(),
                            value,
                        });
                    }
                    nss_store_files.push(PathBuf::from(value));
                }
                "--store-export" => {
                    let value = take_value(inline_value, &mut iterator, option)?;
                    if value.is_empty() {
                        return Err(CliError::InvalidValue {
                            option: option.to_owned(),
                            value,
                        });
                    }
                    store_export_paths.push(PathBuf::from(value));
                }
                "--store-export-platform" => {
                    let value = take_value(inline_value, &mut iterator, option)?;
                    if crate::store_export::StorePlatform::parse(&value).is_none() {
                        return Err(CliError::InvalidValue {
                            option: option.to_owned(),
                            value,
                        });
                    }
                    store_export_platform = Some(value);
                }
                "--store-export-password" => {
                    let value = take_value(inline_value, &mut iterator, option)?;
                    store_export_password = Some(value);
                }
                "--hardware-export" => {
                    let value = take_value(inline_value, &mut iterator, option)?;
                    if value.is_empty() {
                        return Err(CliError::InvalidValue {
                            option: option.to_owned(),
                            value,
                        });
                    }
                    hardware_exports.push(PathBuf::from(value));
                }
                "--spdx-file" => {
                    let value = take_value(inline_value, &mut iterator, option)?;
                    if value.is_empty() {
                        return Err(CliError::InvalidValue {
                            option: option.to_owned(),
                            value,
                        });
                    }
                    spdx_files.push(PathBuf::from(value));
                }
                "--manifest-file" => {
                    let value = take_value(inline_value, &mut iterator, option)?;
                    if value.is_empty() {
                        return Err(CliError::InvalidValue {
                            option: option.to_owned(),
                            value,
                        });
                    }
                    manifest_files.push(PathBuf::from(value));
                }
                "--iac-file" => {
                    let value = take_value(inline_value, &mut iterator, option)?;
                    if value.is_empty() {
                        return Err(CliError::InvalidValue {
                            option: option.to_owned(),
                            value,
                        });
                    }
                    iac_files.push(PathBuf::from(value));
                }
                "--csv-file" => {
                    let value = take_value(inline_value, &mut iterator, option)?;
                    if value.is_empty() {
                        return Err(CliError::InvalidValue {
                            option: option.to_owned(),
                            value,
                        });
                    }
                    csv_files.push(PathBuf::from(value));
                }
                "--json-file" => {
                    let value = take_value(inline_value, &mut iterator, option)?;
                    if value.is_empty() {
                        return Err(CliError::InvalidValue {
                            option: option.to_owned(),
                            value,
                        });
                    }
                    generic_json_files.push(PathBuf::from(value));
                }
                "--csr-file" => {
                    let value = take_value(inline_value, &mut iterator, option)?;
                    if value.is_empty() {
                        return Err(CliError::InvalidValue {
                            option: option.to_owned(),
                            value,
                        });
                    }
                    csr_files.push(PathBuf::from(value));
                }
                "--public-key-file" => {
                    let value = take_value(inline_value, &mut iterator, option)?;
                    if value.is_empty() {
                        return Err(CliError::InvalidValue {
                            option: option.to_owned(),
                            value,
                        });
                    }
                    public_key_files.push(PathBuf::from(value));
                }
                "--jwk-file" => {
                    let value = take_value(inline_value, &mut iterator, option)?;
                    if value.is_empty() {
                        return Err(CliError::InvalidValue {
                            option: option.to_owned(),
                            value,
                        });
                    }
                    jwk_files.push(PathBuf::from(value));
                }
                "--jwt-file" => {
                    let value = take_value(inline_value, &mut iterator, option)?;
                    if value.is_empty() {
                        return Err(CliError::InvalidValue {
                            option: option.to_owned(),
                            value,
                        });
                    }
                    jwt_files.push(PathBuf::from(value));
                }
                "--jwt-hmac-key-file" => {
                    let value = take_value(inline_value, &mut iterator, option)?;
                    if value.is_empty() {
                        return Err(CliError::InvalidValue {
                            option: option.to_owned(),
                            value,
                        });
                    }
                    jwt_hmac_key_file = Some(PathBuf::from(value));
                }
                "--jwt-public-key-file" => {
                    let value = take_value(inline_value, &mut iterator, option)?;
                    if value.is_empty() {
                        return Err(CliError::InvalidValue {
                            option: option.to_owned(),
                            value,
                        });
                    }
                    jwt_public_key_file = Some(PathBuf::from(value));
                }
                "--openpgp-intermediate-key-file" => {
                    let value = take_value(inline_value, &mut iterator, option)?;
                    if value.is_empty() {
                        return Err(CliError::InvalidValue {
                            option: option.to_owned(),
                            value,
                        });
                    }
                    openpgp_intermediate_key_files.push(PathBuf::from(value));
                }
                "--openpgp-trusted-key-file" => {
                    let value = take_value(inline_value, &mut iterator, option)?;
                    if value.is_empty() {
                        return Err(CliError::InvalidValue {
                            option: option.to_owned(),
                            value,
                        });
                    }
                    openpgp_trusted_key_files.push(PathBuf::from(value));
                }
                "--ssh-key-file" => {
                    let value = take_value(inline_value, &mut iterator, option)?;
                    if value.is_empty() {
                        return Err(CliError::InvalidValue {
                            option: option.to_owned(),
                            value,
                        });
                    }
                    ssh_key_files.push(PathBuf::from(value));
                }
                "--wireguard-file" => {
                    let value = take_value(inline_value, &mut iterator, option)?;
                    if value.is_empty() {
                        return Err(CliError::InvalidValue {
                            option: option.to_owned(),
                            value,
                        });
                    }
                    wireguard_files.push(PathBuf::from(value));
                }
                "--pkcs12-file" => {
                    let value = take_value(inline_value, &mut iterator, option)?;
                    if value.is_empty() {
                        return Err(CliError::InvalidValue {
                            option: option.to_owned(),
                            value,
                        });
                    }
                    pkcs12_files.push(PathBuf::from(value));
                }
                "--pkcs8-file" => {
                    let value = take_value(inline_value, &mut iterator, option)?;
                    if value.is_empty() {
                        return Err(CliError::InvalidValue {
                            option: option.to_owned(),
                            value,
                        });
                    }
                    pkcs8_files.push(PathBuf::from(value));
                }
                "--jks-file" => {
                    let value = take_value(inline_value, &mut iterator, option)?;
                    if value.is_empty() {
                        return Err(CliError::InvalidValue {
                            option: option.to_owned(),
                            value,
                        });
                    }
                    jks_files.push(PathBuf::from(value));
                }
                "--tpm-public-file" => {
                    let value = take_value(inline_value, &mut iterator, option)?;
                    if value.is_empty() {
                        return Err(CliError::InvalidValue {
                            option: option.to_owned(),
                            value,
                        });
                    }
                    tpm_public_files.push(PathBuf::from(value));
                }
                "--openpgp-file" => {
                    let value = take_value(inline_value, &mut iterator, option)?;
                    if value.is_empty() {
                        return Err(CliError::InvalidValue {
                            option: option.to_owned(),
                            value,
                        });
                    }
                    openpgp_files.push(PathBuf::from(value));
                }
                "--tpm-attest-file" => {
                    let value = take_value(inline_value, &mut iterator, option)?;
                    if value.is_empty() {
                        return Err(CliError::InvalidValue {
                            option: option.to_owned(),
                            value,
                        });
                    }
                    tpm_attest_files.push(PathBuf::from(value));
                }
                "--tpm-quote" => {
                    let value = take_value(inline_value, &mut iterator, option)?;
                    if value.is_empty() {
                        return Err(CliError::InvalidValue {
                            option: option.to_owned(),
                            value,
                        });
                    }
                    tpm_quote = Some(PathBuf::from(value));
                }
                "--tpm-quote-signature" => {
                    let value = take_value(inline_value, &mut iterator, option)?;
                    if value.is_empty() {
                        return Err(CliError::InvalidValue {
                            option: option.to_owned(),
                            value,
                        });
                    }
                    tpm_quote_signature = Some(PathBuf::from(value));
                }
                "--tpm-quote-public" => {
                    let value = take_value(inline_value, &mut iterator, option)?;
                    if value.is_empty() {
                        return Err(CliError::InvalidValue {
                            option: option.to_owned(),
                            value,
                        });
                    }
                    tpm_quote_public = Some(PathBuf::from(value));
                }
                "--openpgp-signature-file" => {
                    let value = take_value(inline_value, &mut iterator, option)?;
                    if value.is_empty() {
                        return Err(CliError::InvalidValue {
                            option: option.to_owned(),
                            value,
                        });
                    }
                    openpgp_signature_file = Some(PathBuf::from(value));
                }
                "--openpgp-data-file" => {
                    let value = take_value(inline_value, &mut iterator, option)?;
                    if value.is_empty() {
                        return Err(CliError::InvalidValue {
                            option: option.to_owned(),
                            value,
                        });
                    }
                    openpgp_data_file = Some(PathBuf::from(value));
                }
                "--archive-file" => {
                    let value = take_value(inline_value, &mut iterator, option)?;
                    if value.is_empty() {
                        return Err(CliError::InvalidValue {
                            option: option.to_owned(),
                            value,
                        });
                    }
                    archive_files.push(PathBuf::from(value));
                }
                "--smime-file" => {
                    let value = take_value(inline_value, &mut iterator, option)?;
                    if value.is_empty() {
                        return Err(CliError::InvalidValue {
                            option: option.to_owned(),
                            value,
                        });
                    }
                    smime_files.push(PathBuf::from(value));
                }
                "--cms-signature-file" => {
                    let value = take_value(inline_value, &mut iterator, option)?;
                    if value.is_empty() {
                        return Err(CliError::InvalidValue {
                            option: option.to_owned(),
                            value,
                        });
                    }
                    cms_signature_file = Some(PathBuf::from(value));
                }
                "--cms-data-file" => {
                    let value = take_value(inline_value, &mut iterator, option)?;
                    if value.is_empty() {
                        return Err(CliError::InvalidValue {
                            option: option.to_owned(),
                            value,
                        });
                    }
                    cms_data_file = Some(PathBuf::from(value));
                }
                "--container-file" => {
                    let value = take_value(inline_value, &mut iterator, option)?;
                    if value.is_empty() {
                        return Err(CliError::InvalidValue {
                            option: option.to_owned(),
                            value,
                        });
                    }
                    container_files.push(PathBuf::from(value));
                }
                "--oci-layout" => {
                    let value = take_value(inline_value, &mut iterator, option)?;
                    if value.is_empty() {
                        return Err(CliError::InvalidValue {
                            option: option.to_owned(),
                            value,
                        });
                    }
                    oci_layouts.push(PathBuf::from(value));
                }
                "--oci-attestation" => {
                    let value = take_value(inline_value, &mut iterator, option)?;
                    if value.is_empty() {
                        return Err(CliError::InvalidValue {
                            option: option.to_owned(),
                            value,
                        });
                    }
                    oci_attestation = Some(PathBuf::from(value));
                }
                "--code-audit" => {
                    let value = take_value(inline_value, &mut iterator, option)?;
                    if value.is_empty() {
                        return Err(CliError::InvalidValue {
                            option: option.to_owned(),
                            value,
                        });
                    }
                    code_roots.push(PathBuf::from(value));
                }
                "--pkcs12-password" => {
                    let value = take_value(inline_value, &mut iterator, option)?;
                    if value.len() > 1024 {
                        return Err(CliError::InvalidValue {
                            option: option.to_owned(),
                            value: "<too long>".to_owned(),
                        });
                    }
                    pkcs12_password = Some(value);
                }
                "--pkcs12-password-file" => {
                    let value = take_value(inline_value, &mut iterator, option)?;
                    if value.is_empty() {
                        return Err(CliError::InvalidValue {
                            option: option.to_owned(),
                            value,
                        });
                    }
                    pkcs12_password_file = Some(PathBuf::from(value));
                }
                "--asset-graph" => {
                    let value = take_value(inline_value, &mut iterator, option)?;
                    if value.is_empty() {
                        return Err(CliError::InvalidValue {
                            option: option.to_owned(),
                            value,
                        });
                    }
                    asset_graph = Some(PathBuf::from(value));
                }
                "--graph-diff" => {
                    let (old, new) = take_two_values(inline_value, &mut iterator, option)?;
                    if old.is_empty() || new.is_empty() {
                        return Err(CliError::InvalidValue {
                            option: option.to_owned(),
                            value: format!("{old} {new}"),
                        });
                    }
                    graph_diff = Some((PathBuf::from(old), PathBuf::from(new)));
                }
                "--graph-merge" => {
                    let value = take_value(inline_value, &mut iterator, option)?;
                    if value.is_empty() {
                        return Err(CliError::InvalidValue {
                            option: option.to_owned(),
                            value,
                        });
                    }
                    graph_merge.push(PathBuf::from(value));
                }
                "--graph-output" => {
                    let value = take_value(inline_value, &mut iterator, option)?;
                    if value.is_empty() {
                        return Err(CliError::InvalidValue {
                            option: option.to_owned(),
                            value,
                        });
                    }
                    graph_output = Some(PathBuf::from(value));
                }
                "--diff" => {
                    let (old, new) = take_two_values(inline_value, &mut iterator, option)?;
                    if old.is_empty() || new.is_empty() {
                        return Err(CliError::InvalidValue {
                            option: option.to_owned(),
                            value: format!("{old} {new}"),
                        });
                    }
                    diff = Some((PathBuf::from(old), PathBuf::from(new)));
                }
                "--client-cert" => {
                    let value = take_value(inline_value, &mut iterator, option)?;
                    if value.is_empty() {
                        return Err(CliError::InvalidValue {
                            option: option.to_owned(),
                            value,
                        });
                    }
                    client_cert = Some(PathBuf::from(value));
                }
                "--client-key" => {
                    let value = take_value(inline_value, &mut iterator, option)?;
                    if value.is_empty() {
                        return Err(CliError::InvalidValue {
                            option: option.to_owned(),
                            value,
                        });
                    }
                    client_key = Some(PathBuf::from(value));
                }
                "--ca-bundle" => {
                    let value = take_value(inline_value, &mut iterator, option)?;
                    if value.is_empty() {
                        return Err(CliError::InvalidValue {
                            option: option.to_owned(),
                            value,
                        });
                    }
                    ca_bundle = Some(PathBuf::from(value));
                }
                "--crl" => {
                    let value = take_value(inline_value, &mut iterator, option)?;
                    if value.is_empty() {
                        return Err(CliError::InvalidValue {
                            option: option.to_owned(),
                            value,
                        });
                    }
                    crls.push(PathBuf::from(value));
                }
                "--ct-log" => {
                    let value = take_value(inline_value, &mut iterator, option)?;
                    if value.is_empty() {
                        return Err(CliError::InvalidValue {
                            option: option.to_owned(),
                            value,
                        });
                    }
                    ct_logs.push(PathBuf::from(value));
                }
                "--ct-log-url" => {
                    let value = take_value(inline_value, &mut iterator, option)?;
                    if value.is_empty() {
                        return Err(CliError::InvalidValue {
                            option: option.to_owned(),
                            value,
                        });
                    }
                    ct_log_urls.push(value);
                }
                "--ct-log-list" => {
                    let value = take_value(inline_value, &mut iterator, option)?;
                    if value.is_empty() {
                        return Err(CliError::InvalidValue {
                            option: option.to_owned(),
                            value,
                        });
                    }
                    ct_log_list = Some(value);
                }
                "--require-policy" => {
                    let value = take_value(inline_value, &mut iterator, option)?;
                    if required_policies.len() >= crate::policy::MAX_REQUIRED_POLICIES {
                        return Err(CliError::InvalidValue {
                            option: option.to_owned(),
                            value,
                        });
                    }
                    let oid = crate::policy::oid_to_der(&value).ok_or_else(|| {
                        CliError::InvalidValue {
                            option: option.to_owned(),
                            value: value.clone(),
                        }
                    })?;
                    required_policies.push(oid);
                }
                "--proxy" => {
                    let value = take_value(inline_value, &mut iterator, option)?;
                    proxy_url = Some(value);
                }
                "--proxy-auth" => {
                    let value = take_value(inline_value, &mut iterator, option)?;
                    proxy_auth = Some(value);
                }
                "--ports" => {
                    let value = take_value(inline_value, &mut iterator, option)?;
                    ports = parse_ports(&value).map_err(|_error| CliError::InvalidValue {
                        option: option.to_owned(),
                        value,
                    })?;
                }
                "--cidr" => {
                    let value = take_value(inline_value, &mut iterator, option)?;
                    if value.is_empty() {
                        return Err(CliError::InvalidValue {
                            option: option.to_owned(),
                            value,
                        });
                    }
                    cidrs.push(value);
                }
                "--data-shelf-life" => {
                    let value = take_value(inline_value, &mut iterator, option)?;
                    let years = parse_years(&value, option)?;
                    risk_policy = RiskPolicy::new(
                        years,
                        risk_policy.migration_years(),
                        risk_policy.crqc_year(),
                    );
                }
                "--migration-years" => {
                    let value = take_value(inline_value, &mut iterator, option)?;
                    let years = parse_years(&value, option)?;
                    risk_policy = RiskPolicy::new(
                        risk_policy.data_shelf_life_years(),
                        years,
                        risk_policy.crqc_year(),
                    );
                }
                "--crqc-year" => {
                    let value = take_value(inline_value, &mut iterator, option)?;
                    let year = parse_years(&value, option)?;
                    risk_policy = RiskPolicy::new(
                        risk_policy.data_shelf_life_years(),
                        risk_policy.migration_years(),
                        year,
                    );
                }
                "--format" => {
                    let value = take_value(inline_value, &mut iterator, option)?;
                    format = parse_format(&value)?;
                }
                "--cbom-version" => {
                    let value = take_value(inline_value, &mut iterator, option)?;
                    if value != "1.6" && value != "1.7" {
                        return Err(CliError::InvalidValue {
                            option: option.to_owned(),
                            value,
                        });
                    }
                    cbom_version = value;
                }
                "--output" => {
                    let value = take_value(inline_value, &mut iterator, option)?;
                    if value.is_empty() {
                        return Err(CliError::InvalidValue {
                            option: option.to_owned(),
                            value,
                        });
                    }
                    output = Some(value);
                }
                "--trivy-file" => {
                    let value = take_value(inline_value, &mut iterator, option)?;
                    if value.is_empty() {
                        return Err(CliError::InvalidValue {
                            option: option.to_owned(),
                            value,
                        });
                    }
                    trivy_files.push(PathBuf::from(value));
                }
                "--nessus-file" => {
                    let value = take_value(inline_value, &mut iterator, option)?;
                    if value.is_empty() {
                        return Err(CliError::InvalidValue {
                            option: option.to_owned(),
                            value,
                        });
                    }
                    nessus_files.push(PathBuf::from(value));
                }
                "--qualys-file" => {
                    let value = take_value(inline_value, &mut iterator, option)?;
                    if value.is_empty() {
                        return Err(CliError::InvalidValue {
                            option: option.to_owned(),
                            value,
                        });
                    }
                    qualys_files.push(PathBuf::from(value));
                }
                "--bundle-create" => {
                    let value = take_value(inline_value, &mut iterator, option)?;
                    if value.is_empty() {
                        return Err(CliError::InvalidValue {
                            option: option.to_owned(),
                            value,
                        });
                    }
                    bundle_create = Some(PathBuf::from(value));
                }
                "--bundle-manifest" => {
                    let value = take_value(inline_value, &mut iterator, option)?;
                    if value.is_empty() {
                        return Err(CliError::InvalidValue {
                            option: option.to_owned(),
                            value,
                        });
                    }
                    bundle_manifest = Some(PathBuf::from(value));
                }
                "--bundle-verify" => {
                    let value = take_value(inline_value, &mut iterator, option)?;
                    if value.is_empty() {
                        return Err(CliError::InvalidValue {
                            option: option.to_owned(),
                            value,
                        });
                    }
                    bundle_verify = Some(PathBuf::from(value));
                }
                "--bundle-root" => {
                    let value = take_value(inline_value, &mut iterator, option)?;
                    if value.is_empty() {
                        return Err(CliError::InvalidValue {
                            option: option.to_owned(),
                            value,
                        });
                    }
                    bundle_root = Some(PathBuf::from(value));
                }
                "--sigstore-bundle" => {
                    let value = take_value(inline_value, &mut iterator, option)?;
                    if value.is_empty() {
                        return Err(CliError::InvalidValue {
                            option: option.to_owned(),
                            value,
                        });
                    }
                    sigstore_bundle = Some(PathBuf::from(value));
                }
                "--sigstore-artifact" => {
                    let value = take_value(inline_value, &mut iterator, option)?;
                    if value.is_empty() {
                        return Err(CliError::InvalidValue {
                            option: option.to_owned(),
                            value,
                        });
                    }
                    sigstore_artifact = Some(PathBuf::from(value));
                }
                "--bundle-signature" => {
                    let value = take_value(inline_value, &mut iterator, option)?;
                    if value.is_empty() {
                        return Err(CliError::InvalidValue {
                            option: option.to_owned(),
                            value,
                        });
                    }
                    bundle_signature = Some(PathBuf::from(value));
                }
                "--webhook" => {
                    let value = take_value(inline_value, &mut iterator, option)?;
                    if value.is_empty() {
                        return Err(CliError::InvalidValue {
                            option: option.to_owned(),
                            value,
                        });
                    }
                    webhook = Some(value);
                }
                "--webhook-retries" => {
                    let value = take_value(inline_value, &mut iterator, option)?;
                    let parsed = value
                        .parse::<usize>()
                        .ok()
                        .filter(|value| *value <= 5)
                        .ok_or_else(|| CliError::InvalidValue {
                            option: option.to_owned(),
                            value,
                        })?;
                    webhook_retries = Some(parsed);
                }
                "--webhook-backoff-ms" => {
                    let value = take_value(inline_value, &mut iterator, option)?;
                    let parsed = value
                        .parse::<u64>()
                        .ok()
                        .filter(|value| (10..=60_000).contains(value))
                        .ok_or_else(|| CliError::InvalidValue {
                            option: option.to_owned(),
                            value,
                        })?;
                    webhook_backoff_ms = Some(parsed);
                }
                "--syslog" => {
                    let value = take_value(inline_value, &mut iterator, option)?;
                    if value.is_empty() {
                        return Err(CliError::InvalidValue {
                            option: option.to_owned(),
                            value,
                        });
                    }
                    syslog = Some(value);
                }
                "--timeout" => {
                    let value = take_value(inline_value, &mut iterator, option)?;
                    timeout_secs = parse_timeout(&value)?;
                }
                "--concurrency" => {
                    let value = take_value(inline_value, &mut iterator, option)?;
                    concurrency = parse_concurrency(&value)?;
                }
                "--allow-private" => {
                    if inline_value.is_some() {
                        return Err(CliError::UnexpectedValue(option.to_owned()));
                    }
                    allow_private = true;
                }
                "--no-system-roots" => {
                    if inline_value.is_some() {
                        return Err(CliError::UnexpectedValue(option.to_owned()));
                    }
                    no_system_roots = true;
                }
                "--fetch-crl" => {
                    if inline_value.is_some() {
                        return Err(CliError::UnexpectedValue(option.to_owned()));
                    }
                    fetch_crl = true;
                }
                "--fetch-aia" => {
                    if inline_value.is_some() {
                        return Err(CliError::UnexpectedValue(option.to_owned()));
                    }
                    fetch_aia = true;
                }
                "--fetch-ocsp" => {
                    if inline_value.is_some() {
                        return Err(CliError::UnexpectedValue(option.to_owned()));
                    }
                    fetch_ocsp = true;
                }
                "--dnssec" => {
                    if inline_value.is_some() {
                        return Err(CliError::UnexpectedValue(option.to_owned()));
                    }
                    dnssec = true;
                }
                "--dnssec-key-file" => {
                    let value = take_value(inline_value, &mut iterator, option)?;
                    if value.is_empty() {
                        return Err(CliError::InvalidValue {
                            option: option.to_owned(),
                            value,
                        });
                    }
                    dnssec_key_files.push(PathBuf::from(value));
                }
                "--dns-resolver" | "--dane-resolver" => {
                    let value = take_value(inline_value, &mut iterator, option)?;
                    let Ok(address) = value.parse::<SocketAddr>() else {
                        return Err(CliError::InvalidValue {
                            option: option.to_owned(),
                            value,
                        });
                    };
                    dns_resolver = Some(address);
                }
                "--ech-config" => {
                    let value = take_value(inline_value, &mut iterator, option)?;
                    ech_config = Some(PathBuf::from(value));
                }
                "--quic-version" => {
                    let value = take_value(inline_value, &mut iterator, option)?;
                    quic_version = match value.as_str() {
                        "v1" => 1,
                        "v2" => 0x6b33_43cf,
                        _ => {
                            return Err(CliError::InvalidValue {
                                option: option.to_owned(),
                                value,
                            });
                        }
                    };
                }
                "--http-path" => {
                    let value = take_value(inline_value, &mut iterator, option)?;
                    if !valid_http_path(&value) {
                        return Err(CliError::InvalidValue {
                            option: option.to_owned(),
                            value,
                        });
                    }
                    http_path = value;
                }
                _ => return Err(CliError::UnknownOption(option.to_owned())),
            }
        }

        let has_network_inputs =
            !targets.is_empty() || !target_files.is_empty() || !cidrs.is_empty();
        if pkcs12_password.is_some() && pkcs12_password_file.is_some() {
            return Err(CliError::InvalidValue {
                option: "--pkcs12-password".to_owned(),
                value: "--pkcs12-password-file is also set".to_owned(),
            });
        }
        if jwt_hmac_key_file.is_some() && jwt_public_key_file.is_some() {
            return Err(CliError::InvalidValue {
                option: "--jwt-hmac-key-file".to_owned(),
                value: "--jwt-public-key-file is also set".to_owned(),
            });
        }
        if (jwt_hmac_key_file.is_some() || jwt_public_key_file.is_some()) && jwt_files.is_empty() {
            return Err(CliError::MixedInputs);
        }
        if cose_key_file.is_some() && cose_hmac_key_file.is_some() {
            return Err(CliError::InvalidValue {
                option: "--cose-key-file".to_owned(),
                value: "--cose-hmac-key-file is also set".to_owned(),
            });
        }
        if (cose_key_file.is_some() || cose_hmac_key_file.is_some()) && cose_files.is_empty() {
            return Err(CliError::MixedInputs);
        }
        if client_cert.is_some() != client_key.is_some() {
            return Err(CliError::InvalidValue {
                option: "--client-cert".to_owned(),
                value: "--client-key must also be set".to_owned(),
            });
        }
        if ike_eap_tls && client_cert.is_none() {
            return Err(CliError::InvalidValue {
                option: "--ike-eap-tls".to_owned(),
                value: "--client-cert and --client-key are required".to_owned(),
            });
        }
        if ike_eap_tls && ike_psk_file.is_some() {
            return Err(CliError::InvalidValue {
                option: "--ike-eap-tls".to_owned(),
                value: "--ike-psk-file cannot also be set".to_owned(),
            });
        }
        if cms_signature_file.is_some() != cms_data_file.is_some() {
            return Err(CliError::InvalidValue {
                option: "--cms-signature-file".to_owned(),
                value: "--cms-data-file must also be set".to_owned(),
            });
        }
        if bundle_create.is_some() && bundle_verify.is_some() {
            return Err(CliError::MixedInputs);
        }
        if bundle_create.is_some() && bundle_manifest.is_none() {
            return Err(CliError::InvalidValue {
                option: "--bundle-create".to_owned(),
                value: "--bundle-manifest is required".to_owned(),
            });
        }
        if bundle_verify.is_some() && bundle_root.is_none() {
            return Err(CliError::InvalidValue {
                option: "--bundle-verify".to_owned(),
                value: "--bundle-root is required".to_owned(),
            });
        }
        if bundle_manifest.is_some() && bundle_create.is_none() && bundle_verify.is_none() {
            return Err(CliError::MixedInputs);
        }
        if bundle_root.is_some() && bundle_verify.is_none() {
            return Err(CliError::MixedInputs);
        }
        if sigstore_artifact.is_some() && sigstore_bundle.is_none() {
            return Err(CliError::MixedInputs);
        }
        if oci_attestation.is_some() && sigstore_bundle.is_none() {
            return Err(CliError::MixedInputs);
        }
        if oci_attestation.is_some() && sigstore_artifact.is_some() {
            return Err(CliError::MixedInputs);
        }
        if bundle_signature.is_some() && bundle_verify.is_none() {
            return Err(CliError::MixedInputs);
        }
        if openpgp_signature_file.is_some() != openpgp_data_file.is_some() {
            return Err(CliError::InvalidValue {
                option: "--openpgp-signature-file".to_owned(),
                value: "--openpgp-data-file must also be set".to_owned(),
            });
        }
        if tpm_quote.is_some() != tpm_quote_signature.is_some()
            || tpm_quote.is_some() != tpm_quote_public.is_some()
        {
            return Err(CliError::MixedInputs);
        }
        if (openpgp_signature_file.is_some() || openpgp_data_file.is_some())
            && openpgp_files.is_empty()
        {
            return Err(CliError::MixedInputs);
        }
        if rpm_signature_files.is_empty() != rpm_key_file.is_none() {
            return Err(CliError::MixedInputs);
        }
        if deb_signature_files.is_empty() != deb_key_file.is_none() {
            return Err(CliError::MixedInputs);
        }
        if (!openpgp_trusted_key_files.is_empty() || !openpgp_intermediate_key_files.is_empty())
            && openpgp_files.is_empty()
        {
            return Err(CliError::MixedInputs);
        }
        let offline_modes = usize::from(!cert_files.is_empty())
            .saturating_add(usize::from(!pem_files.is_empty()))
            .saturating_add(usize::from(!pcap_files.is_empty()))
            .saturating_add(usize::from(!can_files.is_empty()))
            .saturating_add(usize::from(!serial_files.is_empty()))
            .saturating_add(usize::from(!ble_files.is_empty()))
            .saturating_add(usize::from(!nfc_files.is_empty()))
            .saturating_add(usize::from(!zigbee_files.is_empty()))
            .saturating_add(usize::from(!frame_files.is_empty()))
            .saturating_add(usize::from(!package_files.is_empty()))
            .saturating_add(usize::from(!binary_files.is_empty()))
            .saturating_add(usize::from(!authenticode_files.is_empty()))
            .saturating_add(usize::from(!apple_signature_files.is_empty()))
            .saturating_add(usize::from(!rpm_signature_files.is_empty()))
            .saturating_add(usize::from(!apk_signature_files.is_empty()))
            .saturating_add(usize::from(!deb_signature_files.is_empty()))
            .saturating_add(usize::from(!cbom_files.is_empty()))
            .saturating_add(usize::from(!host_audits.is_empty()))
            .saturating_add(usize::from(trust_store_audit))
            .saturating_add(usize::from(!host_key_audits.is_empty()))
            .saturating_add(usize::from(!nss_store_files.is_empty()))
            .saturating_add(usize::from(!store_export_paths.is_empty()))
            .saturating_add(usize::from(!hardware_exports.is_empty()))
            .saturating_add(usize::from(!spdx_files.is_empty()))
            .saturating_add(usize::from(!manifest_files.is_empty()))
            .saturating_add(usize::from(!iac_files.is_empty()))
            .saturating_add(usize::from(!csv_files.is_empty()))
            .saturating_add(usize::from(!generic_json_files.is_empty()))
            .saturating_add(usize::from(!trivy_files.is_empty()))
            .saturating_add(usize::from(!nessus_files.is_empty()))
            .saturating_add(usize::from(!qualys_files.is_empty()))
            .saturating_add(usize::from(
                sigstore_bundle.is_some() && oci_attestation.is_none(),
            ))
            .saturating_add(usize::from(
                bundle_create.is_some() || bundle_verify.is_some(),
            ))
            .saturating_add(usize::from(!csr_files.is_empty()))
            .saturating_add(usize::from(!public_key_files.is_empty()))
            .saturating_add(usize::from(!jwk_files.is_empty()))
            .saturating_add(usize::from(!jwt_files.is_empty()))
            .saturating_add(usize::from(!ssh_key_files.is_empty()))
            .saturating_add(usize::from(!wireguard_files.is_empty()))
            .saturating_add(usize::from(!pkcs12_files.is_empty()))
            .saturating_add(usize::from(!pkcs8_files.is_empty()))
            .saturating_add(usize::from(!jks_files.is_empty()))
            .saturating_add(usize::from(!tpm_public_files.is_empty()))
            .saturating_add(usize::from(!tpm_attest_files.is_empty()))
            .saturating_add(usize::from(tpm_quote.is_some()))
            .saturating_add(usize::from(!openpgp_files.is_empty()))
            .saturating_add(usize::from(!archive_files.is_empty()))
            .saturating_add(usize::from(!smime_files.is_empty()))
            .saturating_add(usize::from(
                cms_signature_file.is_some() && cms_data_file.is_some(),
            ))
            .saturating_add(usize::from(!container_files.is_empty()))
            .saturating_add(usize::from(!oci_layouts.is_empty()))
            .saturating_add(usize::from(oci_attestation.is_some()))
            .saturating_add(usize::from(!code_roots.is_empty()))
            .saturating_add(usize::from(!sarif_files.is_empty()))
            .saturating_add(usize::from(!cose_files.is_empty()))
            .saturating_add(usize::from(!dnssec_key_files.is_empty()))
            .saturating_add(usize::from(diff.is_some()))
            .saturating_add(usize::from(!merge_files.is_empty()))
            .saturating_add(usize::from(graph_diff.is_some()))
            .saturating_add(usize::from(!graph_merge.is_empty()))
            .saturating_add(usize::from(!validate_reports.is_empty()));
        if offline_modes > 1 || (offline_modes > 0 && has_network_inputs) {
            return Err(CliError::MixedInputs);
        }
        if pdl_file.is_some() && pdl_name.is_some() {
            return Err(CliError::MixedInputs);
        }
        if (pdl_file.is_some() || pdl_name.is_some()) && offline_modes > 0 {
            return Err(CliError::MixedInputs);
        }
        if pdl_list
            && (has_network_inputs || offline_modes > 0 || pdl_file.is_some() || pdl_name.is_some())
        {
            return Err(CliError::MixedInputs);
        }
        if standards_list
            && (has_network_inputs
                || offline_modes > 0
                || pdl_file.is_some()
                || pdl_name.is_some()
                || registry_report
                || registry_check)
        {
            return Err(CliError::MixedInputs);
        }
        if standards != 0 && !has_network_inputs && cert_files.is_empty() && pcap_files.is_empty() {
            return Err(CliError::InvalidValue {
                option: "--standards-pack".to_owned(),
                value: "requires network targets, --cert-file, or --pcap-file".to_owned(),
            });
        }
        if report_kind != ReportKind::Auto && validate_reports.is_empty() {
            return Err(CliError::MixedInputs);
        }
        if retention_days.is_some() && bundle_create.is_none() && bundle_verify.is_none() {
            return Err(CliError::MixedInputs);
        }
        if graph_merge.len() == 1 {
            return Err(CliError::InvalidValue {
                option: "--graph-merge".to_owned(),
                value: "at least two inputs are required".to_owned(),
            });
        }
        if graph_output.is_some() && graph_merge.len() < 2 {
            return Err(CliError::InvalidValue {
                option: "--graph-output".to_owned(),
                value: "at least two --graph-merge inputs are required".to_owned(),
            });
        }
        if asset_graph.is_some() && !has_network_inputs {
            return Err(CliError::InvalidValue {
                option: "--asset-graph".to_owned(),
                value: "requires at least one network target".to_owned(),
            });
        }
        if asset_graph.is_some() && (graph_diff.is_some() || !graph_merge.is_empty()) {
            return Err(CliError::MixedInputs);
        }
        if graph_output.is_some() && graph_diff.is_some() {
            return Err(CliError::MixedInputs);
        }
        if merge_files.len() == 1 {
            return Err(CliError::InvalidValue {
                option: "--merge-file".to_owned(),
                value: "at least two inputs are required".to_owned(),
            });
        }
        if (merge_output.is_some() || merge_spdx.is_some()) && merge_files.len() < 2 {
            return Err(CliError::InvalidValue {
                option: "--merge-output".to_owned(),
                value: "at least two --merge-file inputs are required".to_owned(),
            });
        }
        let registry_mode = registry_report || registry_check;
        if api_token.is_some() && api_token_file.is_some() {
            return Err(CliError::MixedInputs);
        }
        if serve
            && (has_network_inputs
                || offline_modes > 0
                || pdl_file.is_some()
                || pdl_name.is_some()
                || registry_mode)
        {
            return Err(CliError::MixedInputs);
        }
        if !serve
            && (listen.is_some()
                || api_token.is_some()
                || api_token_file.is_some()
                || max_request_bytes.is_some()
                || rate_limit.is_some())
        {
            return Err(CliError::MixedInputs);
        }
        if serve && api_token.is_none() && api_token_file.is_none() {
            return Err(CliError::InvalidValue {
                option: "--serve".to_owned(),
                value: "--api-token or --api-token-file is required".to_owned(),
            });
        }
        if (store_export_platform.is_some() || store_export_password.is_some())
            && store_export_paths.is_empty()
        {
            return Err(CliError::MixedInputs);
        }
        if !trust_store_paths.is_empty() && !trust_store_audit {
            return Err(CliError::MixedInputs);
        }
        if registry_mode
            && (has_network_inputs || offline_modes > 0 || pdl_file.is_some() || pdl_name.is_some())
        {
            return Err(CliError::MixedInputs);
        }
        if !registry_mode
            && !pdl_list
            && !standards_list
            && !serve
            && offline_modes == 0
            && !has_network_inputs
        {
            return Err(CliError::NoTargets);
        }

        if let Some(protocol) = protocol_override {
            targets = targets
                .into_iter()
                .map(|target| target.with_protocol(protocol))
                .collect();
        }

        let proxy = match proxy_url {
            Some(url) => Some(ProxyConfig::parse(&url, proxy_auth.as_deref()).map_err(
                |_error: ProxyError| CliError::InvalidValue {
                    option: "--proxy".to_owned(),
                    value: if proxy_auth.is_some() {
                        format!("{url} (with proxy authentication)")
                    } else {
                        url.clone()
                    },
                },
            )?),
            None if proxy_auth.is_some() => {
                return Err(CliError::InvalidValue {
                    option: "--proxy-auth".to_owned(),
                    value: proxy_auth.unwrap_or_default(),
                });
            }
            None => None,
        };

        let standards_mask = standards;
        Ok(CliAction::Run(Self {
            targets,
            target_files,
            cert_files,
            pem_files,
            pcap_files,
            can_files,
            serial_files,
            ble_files,
            nfc_files,
            zigbee_files,
            frame_files,
            package_files,
            binary_files,
            authenticode_files,
            apple_signature_files,
            rpm_signature_files,
            rpm_key_file,
            apk_signature_files,
            deb_signature_files,
            deb_key_file,
            cbom_files,
            host_audits,
            trust_store_audit,
            trust_store_paths,
            host_key_audits,
            nss_store_files,
            store_export_paths,
            store_export_platform,
            store_export_password,
            hardware_exports,
            spdx_files,
            manifest_files,
            iac_files,
            csv_files,
            generic_json_files,
            trivy_files,
            nessus_files,
            qualys_files,
            csr_files,
            public_key_files,
            jwk_files,
            jwt_files,
            jwt_hmac_key_file,
            jwt_public_key_file,
            ssh_key_files,
            wireguard_files,
            pkcs12_files,
            pkcs8_files,
            jks_files,
            tpm_public_files,
            tpm_attest_files,
            tpm_quote,
            tpm_quote_signature,
            tpm_quote_public,
            openpgp_files,
            openpgp_signature_file,
            openpgp_data_file,
            openpgp_trusted_key_files,
            openpgp_intermediate_key_files,
            archive_files,
            smime_files,
            cms_signature_file,
            cms_data_file,
            container_files,
            oci_layouts,
            oci_attestation,
            code_roots,
            registry_report,
            standards_list,
            registry_check,
            serve,
            listen,
            api_token,
            api_token_file,
            max_request_bytes,
            rate_limit,
            pkcs12_password,
            pkcs12_password_file,
            diff,
            merge_files,
            asset_graph,
            graph_diff,
            graph_merge,
            graph_output,
            merge_output,
            merge_spdx,
            ca_bundle,
            client_cert,
            client_key,
            crls,
            ct_logs,
            ct_log_urls,
            ct_log_list,
            required_policies,
            proxy,
            cidrs,
            ports,
            probe,
            protocol_override,
            pdl_file,
            pdl_name,
            pdl_list,
            pdl_port,
            sarif_files,
            cose_files,
            cose_key_file,
            cose_hmac_key_file,
            dns_name,
            dnssec_key_files,
            ike_psk_file,
            ike_id,
            ike_eap_tls,
            ikev1_aggressive,
            dtls13,
            http_path,
            risk_policy: risk_policy.with_standards(standards_mask),
            standards: standards_mask,
            validate_reports,
            report_kind,
            redact,
            retention_days,
            fail_on,
            format,
            cbom_version,
            output,
            webhook,
            webhook_retries,
            webhook_backoff_ms,
            syslog,
            bundle_create,
            bundle_manifest,
            bundle_verify,
            bundle_root,
            bundle_signature,
            sigstore_bundle,
            sigstore_artifact,
            allow_private,
            no_system_roots,
            fetch_crl,
            fetch_aia,
            fetch_ocsp,
            dnssec,
            dns_resolver,
            ech_config,
            quic_version,
            timeout_secs,
            concurrency,
        }))
    }

    /// Returns the validated targets.
    #[inline]
    #[must_use]
    pub fn targets(&self) -> &[Target] {
        &self.targets
    }

    /// Returns target-file paths.
    #[inline]
    #[must_use]
    pub fn target_files(&self) -> &[PathBuf] {
        &self.target_files
    }

    /// Returns local certificate-file paths.
    #[inline]
    #[must_use]
    pub fn cert_files(&self) -> &[PathBuf] {
        &self.cert_files
    }

    /// Returns PEM classification file paths.
    #[inline]
    #[must_use]
    pub fn pem_files(&self) -> &[PathBuf] {
        &self.pem_files
    }

    /// Returns local packet-capture file paths.
    #[inline]
    #[must_use]
    pub fn pcap_files(&self) -> &[PathBuf] {
        &self.pcap_files
    }

    /// Returns CAN capture file paths.
    #[inline]
    #[must_use]
    pub fn can_files(&self) -> &[PathBuf] {
        &self.can_files
    }

    /// Returns serial capture file paths.
    #[inline]
    #[must_use]
    pub fn serial_files(&self) -> &[PathBuf] {
        &self.serial_files
    }

    /// Returns BLE/HCI log paths.
    #[inline]
    #[must_use]
    pub fn ble_files(&self) -> &[PathBuf] {
        &self.ble_files
    }

    /// Returns NFC/APDU log paths.
    #[inline]
    #[must_use]
    pub fn nfc_files(&self) -> &[PathBuf] {
        &self.nfc_files
    }

    /// Returns Zigbee/802.15.4 log paths.
    #[inline]
    #[must_use]
    pub fn zigbee_files(&self) -> &[PathBuf] {
        &self.zigbee_files
    }

    /// Returns generic non-IP frame log paths.
    #[inline]
    #[must_use]
    pub fn frame_files(&self) -> &[PathBuf] {
        &self.frame_files
    }

    /// Returns package archive paths.
    #[inline]
    #[must_use]
    pub fn package_files(&self) -> &[PathBuf] {
        &self.package_files
    }

    /// Returns binary artifact paths.
    #[inline]
    #[must_use]
    pub fn binary_files(&self) -> &[PathBuf] {
        &self.binary_files
    }

    /// Returns Authenticode PE paths.
    #[inline]
    #[must_use]
    pub fn authenticode_files(&self) -> &[PathBuf] {
        &self.authenticode_files
    }

    /// Returns Apple-signed Mach-O paths.
    #[inline]
    #[must_use]
    pub fn apple_signature_files(&self) -> &[PathBuf] {
        &self.apple_signature_files
    }

    /// Returns RPM package paths.
    #[inline]
    #[must_use]
    pub fn rpm_signature_files(&self) -> &[PathBuf] {
        &self.rpm_signature_files
    }

    /// Returns the RPM `OpenPGP` public-key path.
    #[inline]
    #[must_use]
    pub fn rpm_key_file(&self) -> Option<&Path> {
        self.rpm_key_file.as_deref()
    }

    /// Returns APK package paths.
    #[inline]
    #[must_use]
    pub fn apk_signature_files(&self) -> &[PathBuf] {
        &self.apk_signature_files
    }

    /// Returns DEB package paths.
    #[inline]
    #[must_use]
    pub fn deb_signature_files(&self) -> &[PathBuf] {
        &self.deb_signature_files
    }

    /// Returns the DEB `OpenPGP` public-key path.
    #[inline]
    #[must_use]
    pub fn deb_key_file(&self) -> Option<&Path> {
        self.deb_key_file.as_deref()
    }

    /// Returns imported CBOM/SBOM file paths.
    #[inline]
    #[must_use]
    pub fn cbom_files(&self) -> &[PathBuf] {
        &self.cbom_files
    }

    /// Returns local host-audit roots.
    #[inline]
    #[must_use]
    pub fn host_audits(&self) -> &[PathBuf] {
        &self.host_audits
    }

    /// Returns `true` when OS trust stores should be audited.
    #[inline]
    #[must_use]
    pub const fn trust_store_audit(&self) -> bool {
        self.trust_store_audit
    }

    /// Returns explicit trust-store audit paths.
    #[inline]
    #[must_use]
    pub fn trust_store_paths(&self) -> &[PathBuf] {
        &self.trust_store_paths
    }

    /// Returns host key-audit roots.
    #[inline]
    #[must_use]
    pub fn host_key_audits(&self) -> &[PathBuf] {
        &self.host_key_audits
    }

    /// Returns NSS store paths.
    #[inline]
    #[must_use]
    pub fn nss_store_files(&self) -> &[PathBuf] {
        &self.nss_store_files
    }

    /// Returns store export directory paths.
    #[inline]
    #[must_use]
    pub fn store_export_paths(&self) -> &[PathBuf] {
        &self.store_export_paths
    }

    /// Returns the store export platform label.
    #[inline]
    #[must_use]
    pub fn store_export_platform(&self) -> Option<&str> {
        self.store_export_platform.as_deref()
    }

    /// Returns the PKCS#12 export password.
    #[inline]
    #[must_use]
    pub fn store_export_password(&self) -> Option<&str> {
        self.store_export_password.as_deref()
    }

    /// Returns hardware export paths.
    #[inline]
    #[must_use]
    pub fn hardware_exports(&self) -> &[PathBuf] {
        &self.hardware_exports
    }

    /// Returns SPDX SBOM file paths.
    #[inline]
    #[must_use]
    pub fn spdx_files(&self) -> &[PathBuf] {
        &self.spdx_files
    }

    /// Returns package-manifest file paths.
    #[inline]
    #[must_use]
    pub fn manifest_files(&self) -> &[PathBuf] {
        &self.manifest_files
    }

    /// Returns `IaC` configuration file paths.
    #[inline]
    #[must_use]
    pub fn iac_files(&self) -> &[PathBuf] {
        &self.iac_files
    }

    /// Returns CSV scan-summary file paths.
    #[inline]
    #[must_use]
    pub fn csv_files(&self) -> &[PathBuf] {
        &self.csv_files
    }

    /// Returns generic vendor JSON file paths.
    #[inline]
    #[must_use]
    pub fn generic_json_files(&self) -> &[PathBuf] {
        &self.generic_json_files
    }

    /// Returns Trivy JSON input paths.
    #[inline]
    #[must_use]
    pub fn trivy_files(&self) -> &[PathBuf] {
        &self.trivy_files
    }

    /// Returns Nessus XML input paths.
    #[inline]
    #[must_use]
    pub fn nessus_files(&self) -> &[PathBuf] {
        &self.nessus_files
    }

    /// Returns Qualys JSON input paths.
    #[inline]
    #[must_use]
    pub fn qualys_files(&self) -> &[PathBuf] {
        &self.qualys_files
    }

    /// Returns PKCS#10 CSR file paths.
    #[inline]
    #[must_use]
    pub fn csr_files(&self) -> &[PathBuf] {
        &self.csr_files
    }

    /// Returns SPKI public-key file paths.
    #[inline]
    #[must_use]
    pub fn public_key_files(&self) -> &[PathBuf] {
        &self.public_key_files
    }

    /// Returns JWK/JWKS file paths.
    #[inline]
    #[must_use]
    pub fn jwk_files(&self) -> &[PathBuf] {
        &self.jwk_files
    }

    /// Returns JWT/JWS/JWE file paths.
    #[inline]
    #[must_use]
    pub fn jwt_files(&self) -> &[PathBuf] {
        &self.jwt_files
    }

    /// Returns the optional raw HMAC key file for JWT verification.
    #[inline]
    #[must_use]
    pub fn jwt_hmac_key_file(&self) -> Option<&Path> {
        self.jwt_hmac_key_file.as_deref()
    }

    /// Returns the optional SPKI public-key file for JWT verification.
    #[inline]
    #[must_use]
    pub fn jwt_public_key_file(&self) -> Option<&Path> {
        self.jwt_public_key_file.as_deref()
    }

    /// Returns OpenSSH public-key/certificate file paths.
    #[inline]
    #[must_use]
    pub fn ssh_key_files(&self) -> &[PathBuf] {
        &self.ssh_key_files
    }

    /// Returns `WireGuard` configuration paths.
    #[inline]
    #[must_use]
    pub fn wireguard_files(&self) -> &[PathBuf] {
        &self.wireguard_files
    }

    /// Returns PKCS#12/PFX file paths.
    #[inline]
    #[must_use]
    pub fn pkcs12_files(&self) -> &[PathBuf] {
        &self.pkcs12_files
    }

    /// Returns PKCS#8 private-key file paths.
    #[inline]
    #[must_use]
    pub fn pkcs8_files(&self) -> &[PathBuf] {
        &self.pkcs8_files
    }

    /// Returns Java JKS keystore file paths.
    #[inline]
    #[must_use]
    pub fn jks_files(&self) -> &[PathBuf] {
        &self.jks_files
    }

    /// Returns TPM public-area file paths.
    #[inline]
    #[must_use]
    pub fn tpm_public_files(&self) -> &[PathBuf] {
        &self.tpm_public_files
    }

    /// Returns TPM attestation file paths.
    #[inline]
    #[must_use]
    pub fn tpm_attest_files(&self) -> &[PathBuf] {
        &self.tpm_attest_files
    }

    /// Returns the TPM quote attestation path.
    #[inline]
    #[must_use]
    pub fn tpm_quote(&self) -> Option<&Path> {
        self.tpm_quote.as_deref()
    }

    /// Returns the TPM quote signature path.
    #[inline]
    #[must_use]
    pub fn tpm_quote_signature(&self) -> Option<&Path> {
        self.tpm_quote_signature.as_deref()
    }

    /// Returns the TPM quote public-area path.
    #[inline]
    #[must_use]
    pub fn tpm_quote_public(&self) -> Option<&Path> {
        self.tpm_quote_public.as_deref()
    }

    /// Returns `OpenPGP` public-key file paths.
    #[inline]
    #[must_use]
    pub fn openpgp_files(&self) -> &[PathBuf] {
        &self.openpgp_files
    }

    /// Returns the optional detached `OpenPGP` signature file.
    #[inline]
    #[must_use]
    pub fn openpgp_signature_file(&self) -> Option<&Path> {
        self.openpgp_signature_file.as_deref()
    }

    /// Returns the optional signed-data file for `OpenPGP` verification.
    #[inline]
    #[must_use]
    pub fn openpgp_data_file(&self) -> Option<&Path> {
        self.openpgp_data_file.as_deref()
    }

    /// Returns the `OpenPGP` trusted-introducer keyring path.
    #[inline]
    #[must_use]
    pub fn openpgp_trusted_key_files(&self) -> &[PathBuf] {
        &self.openpgp_trusted_key_files
    }

    /// Returns intermediate `OpenPGP` key files.
    #[inline]
    #[must_use]
    pub fn openpgp_intermediate_key_files(&self) -> &[PathBuf] {
        &self.openpgp_intermediate_key_files
    }

    /// Returns tar archive paths.
    #[inline]
    #[must_use]
    pub fn archive_files(&self) -> &[PathBuf] {
        &self.archive_files
    }

    /// Returns S/MIME message paths.
    #[inline]
    #[must_use]
    pub fn smime_files(&self) -> &[PathBuf] {
        &self.smime_files
    }

    /// Returns the detached CMS signature file.
    #[inline]
    #[must_use]
    pub fn cms_signature_file(&self) -> Option<&Path> {
        self.cms_signature_file.as_deref()
    }

    /// Returns the detached CMS signed-data file.
    #[inline]
    #[must_use]
    pub fn cms_data_file(&self) -> Option<&Path> {
        self.cms_data_file.as_deref()
    }

    /// Returns container metadata file paths.
    #[inline]
    #[must_use]
    pub fn container_files(&self) -> &[PathBuf] {
        &self.container_files
    }

    /// Returns OCI layout directory paths.
    #[inline]
    #[must_use]
    pub fn oci_layouts(&self) -> &[PathBuf] {
        &self.oci_layouts
    }

    /// Returns the OCI attestation layout path.
    #[inline]
    #[must_use]
    pub fn oci_attestation(&self) -> Option<&Path> {
        self.oci_attestation.as_deref()
    }

    /// Returns source-audit roots.
    #[inline]
    #[must_use]
    pub fn code_roots(&self) -> &[PathBuf] {
        &self.code_roots
    }

    /// Returns `true` when registry coverage should be printed.
    #[inline]
    #[must_use]
    pub const fn registry_report(&self) -> bool {
        self.registry_report
    }

    /// Returns whether the standards registry is requested.
    #[inline]
    #[must_use]
    pub const fn standards_list(&self) -> bool {
        self.standards_list
    }

    /// Returns the selected standards-pack bitmask.
    #[inline]
    #[must_use]
    pub const fn standards(&self) -> u16 {
        self.standards
    }

    /// Returns report-validation input paths.
    #[inline]
    #[must_use]
    pub fn validate_reports(&self) -> &[PathBuf] {
        &self.validate_reports
    }

    /// Returns the requested report profile.
    #[inline]
    #[must_use]
    pub const fn report_kind(&self) -> ReportKind {
        self.report_kind
    }

    /// Returns the report redaction mode.
    #[inline]
    #[must_use]
    pub const fn redact(&self) -> RedactionMode {
        self.redact
    }

    /// Returns the evidence-bundle retention period.
    #[inline]
    #[must_use]
    pub const fn retention_days(&self) -> Option<u32> {
        self.retention_days
    }

    /// Returns `true` when the registry extension contract should be validated.
    #[inline]
    #[must_use]
    pub const fn registry_check(&self) -> bool {
        self.registry_check
    }

    /// Returns `true` when API serve mode was requested.
    #[inline]
    #[must_use]
    pub const fn serve(&self) -> bool {
        self.serve
    }

    /// Returns the API listen address.
    #[inline]
    #[must_use]
    pub fn listen(&self) -> Option<&str> {
        self.listen.as_deref()
    }

    /// Returns the API bearer token.
    #[inline]
    #[must_use]
    pub fn api_token(&self) -> Option<&str> {
        self.api_token.as_deref()
    }

    /// Returns the API token file.
    #[inline]
    #[must_use]
    pub fn api_token_file(&self) -> Option<&Path> {
        self.api_token_file.as_deref()
    }

    /// Returns the API request body limit.
    #[inline]
    #[must_use]
    pub const fn max_request_bytes(&self) -> Option<usize> {
        self.max_request_bytes
    }

    /// Returns the API rate limit.
    #[inline]
    #[must_use]
    pub const fn rate_limit(&self) -> Option<usize> {
        self.rate_limit
    }

    /// Returns the inline PKCS#12 password.
    #[inline]
    #[must_use]
    pub fn pkcs12_password(&self) -> Option<&str> {
        self.pkcs12_password.as_deref()
    }

    /// Returns the PKCS#12 password-file path.
    #[inline]
    #[must_use]
    pub fn pkcs12_password_file(&self) -> Option<&Path> {
        self.pkcs12_password_file.as_deref()
    }

    /// Returns the optional BOM diff pair.
    #[inline]
    #[must_use]
    pub fn diff(&self) -> Option<(&Path, &Path)> {
        self.diff
            .as_ref()
            .map(|(old, new)| (old.as_path(), new.as_path()))
    }

    /// Returns imported BOM paths to merge.
    #[inline]
    #[must_use]
    pub fn merge_files(&self) -> &[PathBuf] {
        &self.merge_files
    }

    /// Returns the asset-graph output path.
    #[inline]
    #[must_use]
    pub fn asset_graph(&self) -> Option<&Path> {
        self.asset_graph.as_deref()
    }

    /// Returns the asset-graph comparison paths.
    #[inline]
    #[must_use]
    pub fn graph_diff(&self) -> Option<(&Path, &Path)> {
        self.graph_diff
            .as_ref()
            .map(|(old, new)| (old.as_path(), new.as_path()))
    }

    /// Returns asset-graph merge inputs.
    #[inline]
    #[must_use]
    pub fn graph_merge(&self) -> &[PathBuf] {
        &self.graph_merge
    }

    /// Returns the merged asset-graph output path.
    #[inline]
    #[must_use]
    pub fn graph_output(&self) -> Option<&Path> {
        self.graph_output.as_deref()
    }

    /// Returns the merged `CycloneDX` output path.
    #[inline]
    #[must_use]
    pub fn merge_output(&self) -> Option<&Path> {
        self.merge_output.as_deref()
    }

    /// Returns the merged SPDX tag-value output path.
    #[inline]
    #[must_use]
    pub fn merge_spdx(&self) -> Option<&Path> {
        self.merge_spdx.as_deref()
    }

    /// Returns the optional trust-anchor bundle path.
    #[inline]
    #[must_use]
    pub fn ca_bundle(&self) -> Option<&Path> {
        self.ca_bundle.as_deref()
    }

    /// Returns the configured mTLS client certificate chain.
    #[inline]
    #[must_use]
    pub fn client_cert(&self) -> Option<&Path> {
        self.client_cert.as_deref()
    }

    /// Returns the configured mTLS client private key.
    #[inline]
    #[must_use]
    pub fn client_key(&self) -> Option<&Path> {
        self.client_key.as_deref()
    }

    /// Returns the optional `IKEv2` pre-shared-key file.
    #[inline]
    #[must_use]
    pub fn ike_psk_file(&self) -> Option<&Path> {
        self.ike_psk_file.as_deref()
    }

    /// Returns the optional `IKEv2` initiator identity.
    #[inline]
    #[must_use]
    pub fn ike_id(&self) -> Option<&str> {
        self.ike_id.as_deref()
    }

    /// Returns whether `IKEv2` EAP-TLS initiator authentication is enabled.
    #[inline]
    #[must_use]
    pub const fn ike_eap_tls(&self) -> bool {
        self.ike_eap_tls
    }

    /// Returns whether `IKEv1` Aggressive Mode is enabled.
    #[inline]
    #[must_use]
    pub const fn ikev1_aggressive(&self) -> bool {
        self.ikev1_aggressive
    }

    /// Returns whether the DTLS probe requests DTLS 1.3.
    #[inline]
    #[must_use]
    pub const fn dtls13(&self) -> bool {
        self.dtls13
    }

    /// Returns CRL file paths.
    #[inline]
    #[must_use]
    pub fn crls(&self) -> &[PathBuf] {
        &self.crls
    }

    /// Returns CT log-key file paths.
    #[inline]
    #[must_use]
    pub fn ct_logs(&self) -> &[PathBuf] {
        &self.ct_logs
    }

    /// Returns CT log base URLs.
    #[inline]
    #[must_use]
    pub fn ct_log_urls(&self) -> &[String] {
        &self.ct_log_urls
    }

    /// Returns the CT log-list URL.
    #[inline]
    #[must_use]
    pub fn ct_log_list(&self) -> Option<&str> {
        self.ct_log_list.as_deref()
    }

    /// Returns required leaf policy OIDs as DER content.
    #[inline]
    #[must_use]
    pub fn required_policies(&self) -> &[Vec<u8>] {
        &self.required_policies
    }

    /// Returns the configured artifact-fetch proxy.
    #[inline]
    #[must_use]
    pub const fn proxy(&self) -> Option<&ProxyConfig> {
        self.proxy.as_ref()
    }

    /// Returns CIDR specifications.
    #[inline]
    #[must_use]
    pub fn cidrs(&self) -> &[String] {
        &self.cidrs
    }

    /// Returns expanded port selections.
    #[inline]
    #[must_use]
    pub fn ports(&self) -> &[u16] {
        &self.ports
    }

    /// Returns the Mosca/risk policy.
    #[inline]
    #[must_use]
    pub const fn risk_policy(&self) -> RiskPolicy {
        self.risk_policy
    }

    /// Returns the protocol override applied to file targets.
    #[inline]
    #[must_use]
    pub const fn protocol_override(&self) -> Option<Protocol> {
        self.protocol_override
    }

    /// Returns the optional PDL descriptor path.
    #[inline]
    #[must_use]
    pub fn pdl_file(&self) -> Option<&Path> {
        self.pdl_file.as_deref()
    }

    /// Returns the optional registry descriptor ID.
    #[inline]
    #[must_use]
    pub fn pdl_name(&self) -> Option<&str> {
        self.pdl_name.as_deref()
    }

    /// Returns `true` when the PDL registry listing was requested.
    #[inline]
    #[must_use]
    pub const fn pdl_list(&self) -> bool {
        self.pdl_list
    }

    /// Returns the optional PDL port override.
    #[inline]
    #[must_use]
    pub const fn pdl_port(&self) -> Option<u16> {
        self.pdl_port
    }

    /// Returns SARIF input paths.
    #[inline]
    #[must_use]
    pub fn sarif_files(&self) -> &[PathBuf] {
        &self.sarif_files
    }

    /// Returns COSE artifact paths.
    #[inline]
    #[must_use]
    pub fn cose_files(&self) -> &[PathBuf] {
        &self.cose_files
    }

    /// Returns the optional SPKI public-key file for COSE verification.
    #[inline]
    #[must_use]
    pub fn cose_key_file(&self) -> Option<&Path> {
        self.cose_key_file.as_deref()
    }

    /// Returns the optional raw HMAC key file for COSE verification.
    #[inline]
    #[must_use]
    pub fn cose_hmac_key_file(&self) -> Option<&Path> {
        self.cose_hmac_key_file.as_deref()
    }

    /// Returns the selected probe variant.
    #[inline]
    #[must_use]
    pub const fn probe(&self) -> Probe {
        self.probe
    }

    /// Returns the DNS query name, if configured.
    #[inline]
    #[must_use]
    pub fn dns_name(&self) -> Option<&str> {
        self.dns_name.as_deref()
    }

    /// Returns DNSSEC DNSKEY/DS key-file paths.
    #[inline]
    #[must_use]
    pub fn dnssec_key_files(&self) -> &[PathBuf] {
        &self.dnssec_key_files
    }

    /// Returns the HTTP/3 request path.
    #[inline]
    #[must_use]
    pub fn http_path(&self) -> &str {
        &self.http_path
    }

    /// Returns the selected output format.
    #[inline]
    #[must_use]
    pub const fn format(&self) -> OutputFormat {
        self.format
    }

    /// Returns the selected `CycloneDX` JSON version.
    #[inline]
    #[must_use]
    pub fn cbom_version(&self) -> &str {
        &self.cbom_version
    }

    /// Returns the severity threshold that makes the scan exit non-zero.
    #[inline]
    #[must_use]
    pub const fn fail_on(&self) -> Option<Severity> {
        self.fail_on
    }

    /// Returns the requested output path, if any.
    #[inline]
    #[must_use]
    pub fn output(&self) -> Option<&str> {
        self.output.as_deref()
    }

    /// Returns the optional webhook URL.
    #[inline]
    #[must_use]
    pub fn webhook(&self) -> Option<&str> {
        self.webhook.as_deref()
    }

    /// Returns the webhook retry count.
    #[inline]
    #[must_use]
    pub const fn webhook_retries(&self) -> usize {
        match self.webhook_retries {
            Some(value) => value,
            None => 0,
        }
    }

    /// Returns the initial webhook retry backoff in milliseconds.
    #[inline]
    #[must_use]
    pub const fn webhook_backoff_ms(&self) -> u64 {
        match self.webhook_backoff_ms {
            Some(value) => value,
            None => 500,
        }
    }

    /// Returns the optional syslog endpoint.
    #[inline]
    #[must_use]
    pub fn syslog(&self) -> Option<&str> {
        self.syslog.as_deref()
    }

    /// Returns the bundle-create directory.
    #[inline]
    #[must_use]
    pub fn bundle_create(&self) -> Option<&Path> {
        self.bundle_create.as_deref()
    }

    /// Returns the bundle manifest path.
    #[inline]
    #[must_use]
    pub fn bundle_manifest(&self) -> Option<&Path> {
        self.bundle_manifest.as_deref()
    }

    /// Returns the bundle-verify manifest path.
    #[inline]
    #[must_use]
    pub fn bundle_verify(&self) -> Option<&Path> {
        self.bundle_verify.as_deref()
    }

    /// Returns the bundle-verify root directory.
    #[inline]
    #[must_use]
    pub fn bundle_root(&self) -> Option<&Path> {
        self.bundle_root.as_deref()
    }

    /// Returns the optional bundle signature path.
    #[inline]
    #[must_use]
    pub fn bundle_signature(&self) -> Option<&Path> {
        self.bundle_signature.as_deref()
    }

    /// Returns the Sigstore bundle path.
    #[inline]
    #[must_use]
    pub fn sigstore_bundle(&self) -> Option<&Path> {
        self.sigstore_bundle.as_deref()
    }

    /// Returns the Sigstore artifact path.
    #[inline]
    #[must_use]
    pub fn sigstore_artifact(&self) -> Option<&Path> {
        self.sigstore_artifact.as_deref()
    }

    /// Returns whether non-public targets are permitted.
    #[inline]
    #[must_use]
    pub const fn allow_private(&self) -> bool {
        self.allow_private
    }

    /// Returns `true` when HTTP CRL fetching is enabled.
    #[inline]
    #[must_use]
    pub const fn fetch_crl(&self) -> bool {
        self.fetch_crl
    }

    /// Returns `true` when HTTP AIA issuer fetching is enabled.
    #[inline]
    #[must_use]
    pub const fn fetch_aia(&self) -> bool {
        self.fetch_aia
    }

    /// Returns `true` when active HTTP OCSP fetching is enabled.
    #[inline]
    #[must_use]
    pub const fn fetch_ocsp(&self) -> bool {
        self.fetch_ocsp
    }

    /// Returns `true` when local DNSSEC chain validation is enabled.
    #[inline]
    #[must_use]
    pub const fn dnssec(&self) -> bool {
        self.dnssec
    }

    /// Returns the configured TLSA/DANE resolver.
    #[inline]
    #[must_use]
    pub const fn dns_resolver(&self) -> Option<SocketAddr> {
        self.dns_resolver
    }

    /// Returns a raw `ECHConfigList` path, when supplied.
    #[inline]
    #[must_use]
    pub fn ech_config(&self) -> Option<&Path> {
        self.ech_config.as_deref()
    }

    /// Returns the selected QUIC version codepoint.
    #[inline]
    #[must_use]
    pub const fn quic_version(&self) -> u32 {
        self.quic_version
    }

    /// Returns the outbound fetch toggles.
    #[inline]
    #[must_use]
    pub const fn fetch_options(&self) -> FetchOptions {
        FetchOptions::new()
            .with_crl(self.fetch_crl)
            .with_aia(self.fetch_aia)
            .with_ocsp(self.fetch_ocsp)
    }

    /// Returns whether platform trust roots are disabled.
    #[inline]
    #[must_use]
    pub const fn no_system_roots(&self) -> bool {
        self.no_system_roots
    }

    /// Returns the per-target wall-clock budget in seconds.
    #[inline]
    #[must_use]
    pub const fn timeout_secs(&self) -> u64 {
        self.timeout_secs
    }

    /// Returns the worker cap.
    #[inline]
    #[must_use]
    pub const fn concurrency(&self) -> usize {
        self.concurrency
    }
}

/// Result of parsing the command line.
#[derive(Debug, Clone, PartialEq, Eq)]
#[allow(clippy::large_enum_variant)] // The run configuration is intentionally owned in place.
#[non_exhaustive]
pub enum CliAction {
    /// Run with the validated configuration.
    Run(Cli),
    /// Print help and exit successfully.
    Help,
    /// Print the version and exit successfully.
    Version,
}

/// CLI parsing errors.
#[derive(Debug, Clone, PartialEq, Eq)]
#[non_exhaustive]
pub enum CliError {
    /// An argument was not valid Unicode.
    NonUnicodeArgument,
    /// An option was not recognized.
    UnknownOption(String),
    /// An option that requires a value had none.
    MissingValue(String),
    /// A flag that takes no value was given one.
    UnexpectedValue(String),
    /// An option value failed validation.
    InvalidValue {
        /// The option name.
        option: String,
        /// The rejected value.
        value: String,
    },
    /// No targets were supplied.
    NoTargets,
    /// Network targets and certificate files were mixed.
    MixedInputs,
    /// A target failed validation.
    InvalidTarget(TargetError),
}

impl fmt::Display for CliError {
    #[inline]
    fn fmt(&self, formatter: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::NonUnicodeArgument => formatter.write_str("argument is not valid UTF-8"),
            Self::UnknownOption(option) => write!(formatter, "unknown option: {option}"),
            Self::MissingValue(option) => write!(formatter, "missing value for {option}"),
            Self::UnexpectedValue(option) => {
                write!(formatter, "{option} does not take a value")
            }
            Self::InvalidValue { option, value } => {
                write!(formatter, "invalid value for {option}: {value}")
            }
            Self::NoTargets => formatter.write_str("no targets supplied"),
            Self::MixedInputs => formatter.write_str(
                "network, certificate, capture, and CBOM input modes cannot be combined",
            ),
            Self::InvalidTarget(error) => write!(formatter, "invalid target: {error}"),
        }
    }
}

impl std::error::Error for CliError {
    #[inline]
    fn source(&self) -> Option<&(dyn std::error::Error + 'static)> {
        match self {
            Self::InvalidTarget(error) => Some(error),
            _ => None,
        }
    }
}

impl From<TargetError> for CliError {
    #[inline]
    fn from(error: TargetError) -> Self {
        Self::InvalidTarget(error)
    }
}

fn has_flag(arguments: &[String], names: &[&str]) -> bool {
    let mut end_of_options = false;

    for argument in arguments {
        if end_of_options {
            continue;
        }
        if argument == "--" {
            end_of_options = true;
            continue;
        }
        if names.contains(&argument.as_str()) {
            return true;
        }
    }

    false
}

fn valid_http_path(value: &str) -> bool {
    value.starts_with('/')
        && value.len() <= 2_048
        && value.bytes().all(|byte| byte > 0x20 && byte < 0x7f)
}

fn take_two_values(
    inline: Option<&str>,
    iterator: &mut impl Iterator<Item = String>,
    option: &str,
) -> Result<(String, String), CliError> {
    let first = inline.map_or_else(
        || {
            iterator
                .next()
                .ok_or_else(|| CliError::MissingValue(option.to_owned()))
        },
        |value| Ok(value.to_owned()),
    )?;
    let second = iterator
        .next()
        .ok_or_else(|| CliError::MissingValue(option.to_owned()))?;
    Ok((first, second))
}

fn take_value(
    inline: Option<&str>,
    iterator: &mut impl Iterator<Item = String>,
    option: &str,
) -> Result<String, CliError> {
    inline.map_or_else(
        || {
            iterator
                .next()
                .ok_or_else(|| CliError::MissingValue(option.to_owned()))
        },
        |value| Ok(value.to_owned()),
    )
}

fn parse_protocol(value: &str) -> Result<Protocol, CliError> {
    match value {
        "tls" | "https" => Ok(Protocol::Tls),
        "smtp" => Ok(Protocol::Smtp),
        "postgres" => Ok(Protocol::Postgres),
        "imap" => Ok(Protocol::Imap),
        "pop3" => Ok(Protocol::Pop3),
        "ftp" => Ok(Protocol::Ftp),
        "ssh" => Ok(Protocol::Ssh),
        "smtps" => Ok(Protocol::Smtps),
        "imaps" => Ok(Protocol::Imaps),
        "pop3s" => Ok(Protocol::Pop3s),
        "ftps" => Ok(Protocol::Ftps),
        "dns" => Ok(Protocol::Dns),
        "doh" => Ok(Protocol::Doh),
        "dot" => Ok(Protocol::Dot),
        "ldap" => Ok(Protocol::Ldap),
        "ldaps" => Ok(Protocol::Ldaps),
        "xmpp" => Ok(Protocol::Xmpp),
        "sips" => Ok(Protocol::Sips),
        "mqtt" => Ok(Protocol::Mqtt),
        "mqtts" => Ok(Protocol::Mqtts),
        "amqp" => Ok(Protocol::Amqp),
        "amqps" => Ok(Protocol::Amqps),
        "kafka" => Ok(Protocol::Kafka),
        "kafkas" => Ok(Protocol::Kafkas),
        "nats" => Ok(Protocol::Nats),
        "natss" => Ok(Protocol::Natss),
        "stomp" => Ok(Protocol::Stomp),
        "stomps" => Ok(Protocol::Stomps),
        "vnc" => Ok(Protocol::Vnc),
        "rdp" => Ok(Protocol::Rdp),
        "irc" => Ok(Protocol::Irc),
        "ircs" => Ok(Protocol::Ircs),
        "nntp" => Ok(Protocol::Nntp),
        "nntps" => Ok(Protocol::Nntps),
        "managesieve" | "sieve" => Ok(Protocol::ManageSieve),
        "mssql" => Ok(Protocol::Mssql),
        "mysql" => Ok(Protocol::Mysql),
        "ike" | "ikev2" => Ok(Protocol::Ike),
        "ikev1" => Ok(Protocol::Ikev1),
        "dtls" => Ok(Protocol::Dtls),
        "quic" => Ok(Protocol::Quic),
        "doq" => Ok(Protocol::Doq),
        "h3" => Ok(Protocol::H3),
        _ => Err(CliError::InvalidValue {
            option: "--protocol".to_owned(),
            value: value.to_owned(),
        }),
    }
}

fn parse_severity(value: &str) -> Result<Option<Severity>, CliError> {
    match value {
        "none" => Ok(None),
        "critical" => Ok(Some(Severity::Critical)),
        "high" => Ok(Some(Severity::High)),
        "medium" => Ok(Some(Severity::Medium)),
        "low" => Ok(Some(Severity::Low)),
        "info" => Ok(Some(Severity::Info)),
        _ => Err(CliError::InvalidValue {
            option: "--fail-on".to_owned(),
            value: value.to_owned(),
        }),
    }
}

fn parse_probe(value: &str) -> Result<Probe, CliError> {
    match value {
        "certificate" => Ok(Probe::CertificateRead),
        "tls13" => Ok(Probe::Tls13Certificate),
        "pqc" => Ok(Probe::PqcHybrid),
        "ech" => Ok(Probe::Ech),
        "legacy" => Ok(Probe::Legacy),
        "tls11" => Ok(Probe::Tls11),
        "ssl3" => Ok(Probe::Ssl3),
        "static-rsa" => Ok(Probe::StaticRsa),
        _ => Err(CliError::InvalidValue {
            option: "--probe".to_owned(),
            value: value.to_owned(),
        }),
    }
}

fn parse_format(value: &str) -> Result<OutputFormat, CliError> {
    match value {
        "text" => Ok(OutputFormat::Text),
        "json" => Ok(OutputFormat::Json),
        "html" => Ok(OutputFormat::Html),
        "sarif" => Ok(OutputFormat::Sarif),
        "csv" => Ok(OutputFormat::Csv),
        "siem" => Ok(OutputFormat::Siem),
        _ => Err(CliError::InvalidValue {
            option: "--format".to_owned(),
            value: value.to_owned(),
        }),
    }
}

fn parse_timeout(value: &str) -> Result<u64, CliError> {
    let seconds = u64::from_str(value).map_err(|_error| CliError::InvalidValue {
        option: "--timeout".to_owned(),
        value: value.to_owned(),
    })?;

    if seconds == 0 || seconds > 300 {
        return Err(CliError::InvalidValue {
            option: "--timeout".to_owned(),
            value: value.to_owned(),
        });
    }

    Ok(seconds)
}

fn parse_years(value: &str, option: &str) -> Result<u32, CliError> {
    let years = u32::from_str(value).map_err(|_error| CliError::InvalidValue {
        option: option.to_owned(),
        value: value.to_owned(),
    })?;

    if !(1..=10_000).contains(&years) {
        return Err(CliError::InvalidValue {
            option: option.to_owned(),
            value: value.to_owned(),
        });
    }

    Ok(years)
}

fn parse_concurrency(value: &str) -> Result<usize, CliError> {
    let workers = usize::from_str(value).map_err(|_error| CliError::InvalidValue {
        option: "--concurrency".to_owned(),
        value: value.to_owned(),
    })?;

    if workers == 0 || workers > 256 {
        return Err(CliError::InvalidValue {
            option: "--concurrency".to_owned(),
            value: value.to_owned(),
        });
    }

    Ok(workers)
}

#[cfg(test)]
mod tests {
    #![allow(
        clippy::arithmetic_side_effects,
        clippy::expect_used,
        clippy::float_arithmetic,
        clippy::indexing_slicing,
        clippy::panic,
        clippy::unwrap_used
    )]

    use super::{Cli, CliAction, CliError, HELP, OutputFormat, Probe};
    use crate::endpoint::Protocol;
    use crate::report::redact::RedactionMode;
    use crate::report::validate::ReportKind;
    use crate::risk::Severity;
    use crate::standards;
    use std::path::{Path, PathBuf};

    fn parse(arguments: &[&str]) -> Result<CliAction, CliError> {
        Cli::parse(arguments.iter().map(|argument| (*argument).to_owned()))
    }

    fn run(arguments: &[&str]) -> Cli {
        match parse(arguments).expect("valid CLI") {
            CliAction::Run(cli) => cli,
            CliAction::Help | CliAction::Version => panic!("expected a run action"),
        }
    }

    #[test]
    fn help_and_version_short_circuit() {
        assert_eq!(parse(&["--help"]), Ok(CliAction::Help));
        assert_eq!(parse(&["-h"]), Ok(CliAction::Help));
        assert_eq!(parse(&["--version"]), Ok(CliAction::Version));
        assert_eq!(parse(&["-V"]), Ok(CliAction::Version));
        assert!(HELP.contains("Usage:"));
    }

    #[test]
    fn double_dash_treats_following_flags_as_targets() {
        let cli = run(&["--", "example.com"]);

        assert_eq!(cli.targets().len(), 1);
        assert_eq!(cli.targets()[0].host(), "example.com");
    }

    #[test]
    fn defaults_are_validated() {
        let cli = run(&["example.com"]);

        assert_eq!(cli.targets().len(), 1);
        assert_eq!(cli.format(), OutputFormat::Text);
        assert_eq!(cli.probe(), Probe::CertificateRead);
        assert_eq!(cli.output(), None);
        assert!(!cli.allow_private());
        assert_eq!(cli.dns_resolver(), None);
        assert_eq!(cli.ech_config(), None);
        assert_eq!(cli.quic_version(), 1);
        assert_eq!(cli.timeout_secs(), 5);
        assert_eq!(cli.concurrency(), 256);
        assert_eq!(cli.http_path(), "/");
    }

    #[test]
    fn parses_https_alias() {
        let https = run(&["--protocol", "https", "www.example"]);
        assert_eq!(https.targets()[0].protocol(), Protocol::Tls);
        assert_eq!(https.targets()[0].port(), 443);
    }

    #[test]
    fn parses_tls11_and_ikev1() {
        let tls11 = run(&["--probe", "tls11", "legacy.example"]);
        assert_eq!(tls11.probe(), Probe::Tls11);
        let ssl3 = run(&["--probe", "ssl3", "legacy.example"]);
        assert_eq!(ssl3.probe(), Probe::Ssl3);
        let ikev1 = run(&["--protocol", "ikev1", "vpn.example"]);
        assert_eq!(ikev1.targets()[0].protocol(), Protocol::Ikev1);
        assert_eq!(ikev1.targets()[0].port(), 500);
    }

    #[test]
    fn parses_implicit_tls_protocols() {
        let ldaps = run(&["--protocol", "ldaps", "directory.example"]);
        assert_eq!(ldaps.targets()[0].protocol(), Protocol::Ldaps);
        assert_eq!(ldaps.targets()[0].port(), 636);
        let ircs = run(&["--protocol", "ircs", "chat.example"]);
        assert_eq!(ircs.targets()[0].protocol(), Protocol::Ircs);
        assert_eq!(ircs.targets()[0].port(), 6_697);
        let sips = run(&["--protocol", "sips", "sip.example"]);
        assert_eq!(sips.targets()[0].port(), 5_061);
        let mqtt = run(&["--protocol", "mqtt", "broker.example"]);
        assert_eq!(mqtt.targets()[0].port(), 1_883);
        let mqtts = run(&["--protocol", "mqtts", "broker.example"]);
        assert_eq!(mqtts.targets()[0].port(), 8_883);
        let amqp = run(&["--protocol", "amqp", "broker.example"]);
        assert_eq!(amqp.targets()[0].port(), 5_672);
        let kafka = run(&["--protocol", "kafka", "broker.example"]);
        assert_eq!(kafka.targets()[0].port(), 9_092);
        let nats = run(&["--protocol", "nats", "broker.example"]);
        assert_eq!(nats.targets()[0].port(), 4_222);
        let stomp = run(&["--protocol", "stomp", "broker.example"]);
        assert_eq!(stomp.targets()[0].port(), 61_613);
    }

    #[test]
    fn parses_extended_starttls_protocols() {
        let irc = run(&["--protocol", "irc", "chat.example"]);
        assert_eq!(irc.targets()[0].protocol(), Protocol::Irc);
        assert_eq!(irc.targets()[0].port(), 6_667);
        let nntp = run(&["--protocol", "nntp", "news.example"]);
        assert_eq!(nntp.targets()[0].port(), 119);
        let nntps = run(&["--protocol", "nntps", "news.example"]);
        assert_eq!(nntps.targets()[0].protocol(), Protocol::Nntps);
        assert_eq!(nntps.targets()[0].port(), 563);
        let sieve = run(&["--protocol", "sieve", "mail.example"]);
        assert_eq!(sieve.targets()[0].protocol(), Protocol::ManageSieve);
        assert_eq!(sieve.targets()[0].port(), 4_190);
        let mssql = run(&["--protocol", "mssql", "sql.example"]);
        assert_eq!(mssql.targets()[0].protocol(), Protocol::Mssql);
        assert_eq!(mssql.targets()[0].port(), 1_433);
    }

    #[test]
    fn parses_options_with_spaces_and_equals() {
        let cli = run(&[
            "--protocol",
            "smtp",
            "--probe=legacy",
            "--format=json",
            "--output",
            "report.json",
            "--timeout=10",
            "--concurrency",
            "64",
            "--allow-private",
            "mail.example:8443",
        ]);

        assert_eq!(cli.targets()[0].protocol(), Protocol::Smtp);
        assert_eq!(cli.probe(), Probe::Legacy);
        assert_eq!(cli.format(), OutputFormat::Json);
        assert_eq!(cli.output(), Some("report.json"));
        assert_eq!(cli.timeout_secs(), 10);
        assert_eq!(cli.concurrency(), 64);
        assert!(cli.allow_private());
    }

    #[test]
    fn protocol_override_applies_to_all_targets() {
        let cli = run(&["--protocol", "imap", "one.example", "two.example:8443"]);

        assert_eq!(cli.targets().len(), 2);
        assert_eq!(cli.targets()[0].protocol(), Protocol::Imap);
        assert_eq!(cli.targets()[1].protocol(), Protocol::Imap);
        assert_eq!(cli.targets()[0].port(), 143);
        assert_eq!(cli.targets()[1].port(), 8443);

        let cli = run(&["--protocol", "dns", "1.1.1.1"]);
        assert_eq!(cli.targets()[0].port(), 53);
        let cli = run(&["--protocol", "dot", "resolver.example"]);
        assert_eq!(cli.targets()[0].port(), 853);
    }

    #[test]
    fn parses_failure_threshold() {
        let cli = run(&["--fail-on", "high", "example.com"]);
        assert_eq!(cli.fail_on(), Some(Severity::High));
        let cli = run(&["--fail-on=none", "example.com"]);
        assert_eq!(cli.fail_on(), None);
        assert!(parse(&["--fail-on", "urgent", "example.com"]).is_err());
        assert_eq!(
            run(&["--format", "sarif", "example.com"]).format(),
            OutputFormat::Sarif
        );
        assert_eq!(
            run(&["--format=csv", "example.com"]).format(),
            OutputFormat::Csv
        );
        assert!(parse(&["--format", "xml", "example.com"]).is_err());
    }

    #[test]
    fn parses_dns_protocol_and_query_name() {
        let cli = run(&[
            "--protocol",
            "dns",
            "--dns-name",
            "example.com",
            "1.1.1.1:53",
        ]);
        assert_eq!(cli.protocol_override(), Some(Protocol::Dns));
        assert_eq!(cli.dns_name(), Some("example.com"));
        assert_eq!(cli.targets()[0].protocol(), Protocol::Dns);
        assert!(parse(&["--dns-name", "bad..name", "1.1.1.1:53"]).is_err());
        assert!(parse(&["--dns-name", "", "1.1.1.1:53"]).is_err());
        let cli = run(&[
            "--protocol",
            "dot",
            "--dns-name",
            "example.com",
            "1.1.1.1:853",
        ]);
        assert_eq!(cli.targets()[0].protocol(), Protocol::Dot);
    }

    #[test]
    fn parses_mtls_credentials() {
        let cli = run(&[
            "--client-cert",
            "client.pem",
            "--client-key",
            "client.key",
            "example.com",
        ]);
        assert_eq!(cli.client_cert(), Some(std::path::Path::new("client.pem")));
        assert_eq!(cli.client_key(), Some(std::path::Path::new("client.key")));
        assert!(parse(&["--client-cert", "client.pem", "example.com"]).is_err());
        assert!(parse(&["--client-key", "client.key", "example.com"]).is_err());
    }

    #[test]
    fn parses_ike_psk_options() {
        let cli = run(&[
            "--protocol",
            "ike",
            "--ike-psk-file",
            "/tmp/ike.psk",
            "--ike-id",
            "client.example",
            "127.0.0.1:500",
        ]);
        assert_eq!(cli.protocol_override(), Some(Protocol::Ike));
        assert_eq!(
            cli.ike_psk_file(),
            Some(std::path::Path::new("/tmp/ike.psk"))
        );
        assert_eq!(cli.ike_id(), Some("client.example"));
        assert!(parse(&["--ike-id", "", "example.com"]).is_err());
        assert!(!cli.ike_eap_tls());
    }

    #[test]
    fn parses_ike_eap_tls_options() {
        let cli = run(&[
            "--protocol",
            "ike",
            "--ike-eap-tls",
            "--client-cert",
            "client.pem",
            "--client-key",
            "client.key",
            "127.0.0.1:500",
        ]);
        assert!(cli.ike_eap_tls());
        assert!(
            parse(&[
                "--ike-eap-tls",
                "--client-cert",
                "client.pem",
                "--client-key",
                "client.key",
                "--ike-psk-file",
                "/tmp/ike.psk",
                "127.0.0.1:500",
            ])
            .is_err()
        );
        assert!(parse(&["--ike-eap-tls", "127.0.0.1:500"]).is_err());
    }

    #[test]
    fn parses_pqc_probe() {
        let cli = run(&["--probe", "pqc", "example.com"]);

        assert_eq!(cli.probe(), Probe::PqcHybrid);
    }

    #[test]
    fn parses_tls13_probe() {
        let cli = run(&["--probe", "tls13", "example.com"]);

        assert_eq!(cli.probe(), Probe::Tls13Certificate);
    }

    #[test]
    fn accepts_target_files_without_positional_targets() {
        let cli = run(&["--target-file", "targets.txt", "--protocol", "ftp"]);

        assert_eq!(cli.targets().len(), 0);
        assert_eq!(cli.target_files().len(), 1);
        assert_eq!(cli.protocol_override(), Some(Protocol::Ftp));
    }

    #[test]
    fn parses_trust_bundle() {
        let cli = run(&["--ca-bundle", "roots.pem", "example.com"]);

        assert_eq!(cli.ca_bundle(), Some(std::path::Path::new("roots.pem")));
        assert!(!cli.no_system_roots());
    }

    #[test]
    fn parses_no_system_roots() {
        let cli = run(&["--no-system-roots", "example.com"]);

        assert!(cli.no_system_roots());
    }

    #[test]
    fn parses_fetch_crl() {
        let cli = run(&["--fetch-crl", "example.com"]);

        assert!(cli.fetch_crl());
    }

    #[test]
    fn parses_fetch_aia() {
        let cli = run(&["--fetch-aia", "example.com"]);

        assert!(cli.fetch_aia());
    }

    #[test]
    fn parses_dnssec() {
        let cli = run(&["--dnssec", "resolver.example"]);
        assert!(cli.dnssec());
    }

    #[test]
    fn parses_dns_resolver() {
        let cli = run(&["--dns-resolver", "8.8.8.8:53", "example.com"]);
        assert_eq!(
            cli.dns_resolver(),
            Some(
                "8.8.8.8:53"
                    .parse::<std::net::SocketAddr>()
                    .expect("address")
            )
        );
        assert!(parse(&["--dns-resolver", "not-an-address", "example.com"]).is_err());
        let alias = run(&["--dane-resolver", "8.8.8.8:53", "example.com"]);
        assert_eq!(alias.dns_resolver(), cli.dns_resolver());
        let ech = run(&["--probe", "ech", "--ech-config", "ech.bin", "example.com"]);
        assert_eq!(ech.probe(), Probe::Ech);
        assert_eq!(ech.ech_config(), Some(Path::new("ech.bin")));
    }

    #[test]
    fn parses_quic_version() {
        let v1 = run(&["--quic-version", "v1", "example.com"]);
        assert_eq!(v1.quic_version(), 1);
        let v2 = run(&["--quic-version", "v2", "example.com"]);
        assert_eq!(v2.quic_version(), 0x6b33_43cf);
        assert!(parse(&["--quic-version", "v3", "example.com"]).is_err());
    }

    #[test]
    fn parses_fetch_ocsp() {
        let cli = run(&["--fetch-ocsp", "example.com"]);

        assert!(cli.fetch_ocsp());
    }

    #[test]
    fn parses_ct_log_list() {
        let cli = run(&[
            "--ct-log-list",
            "https://www.gstatic.com/ct/log_list/v3/log_list.json",
            "example.com",
        ]);
        assert_eq!(
            cli.ct_log_list(),
            Some("https://www.gstatic.com/ct/log_list/v3/log_list.json")
        );
    }

    #[test]
    fn parses_ct_log_urls() {
        let cli = run(&[
            "--ct-log",
            "argon.pem",
            "--ct-log-url",
            "https://ct.example/logs/argon/",
            "example.com",
        ]);
        assert_eq!(cli.ct_logs().len(), 1);
        assert_eq!(cli.ct_log_urls().len(), 1);
    }

    #[test]
    fn parses_crl_files() {
        let cli = run(&["--crl", "one.crl", "--crl", "two.pem", "example.com"]);

        assert_eq!(cli.crls().len(), 2);
        assert_eq!(cli.crls()[0], std::path::Path::new("one.crl"));
        assert_eq!(cli.crls()[1], std::path::Path::new("two.pem"));
    }

    #[test]
    fn parses_proxy_configuration() {
        let cli = run(&[
            "--proxy",
            "socks5://proxy.example:1080",
            "--proxy-auth",
            "user:pass",
            "example.com",
        ]);
        let proxy = cli.proxy().expect("proxy");
        assert_eq!(proxy.host(), "proxy.example");
        assert_eq!(proxy.port(), 1080);
        assert!(parse(&["--proxy", "ftp://proxy", "example.com"]).is_err());
        assert!(parse(&["--proxy-auth", "user:pass", "example.com"]).is_err());
    }

    #[test]
    fn parses_ct_log_files() {
        let cli = run(&["--ct-log", "log.pem", "example.com"]);

        assert_eq!(cli.ct_logs().len(), 1);
        assert_eq!(cli.ct_logs()[0], std::path::Path::new("log.pem"));
    }

    #[test]
    fn parses_required_policies() {
        let cli = run(&[
            "--require-policy",
            "2.23.140.1.2.1",
            "--require-policy=1.3.6.1.4.1.311.21.1",
            "example.com",
        ]);

        assert_eq!(cli.required_policies().len(), 2);
        assert_eq!(
            cli.required_policies()[0],
            vec![0x67, 0x81, 0x0c, 0x01, 0x02, 0x01]
        );
        assert!(parse(&["--require-policy", "3.1", "example.com"]).is_err());
    }

    #[test]
    fn parses_ports_and_cidrs() {
        let cli = run(&[
            "--cidr",
            "192.0.2.0/30",
            "--ports",
            "443,8443",
            "example.com",
        ]);

        assert_eq!(cli.cidrs().len(), 1);
        assert_eq!(cli.ports(), &[443, 8443]);
    }

    #[test]
    fn rejects_invalid_port_specs() {
        assert!(matches!(
            parse(&["--ports", "70000", "example.com"]),
            Err(CliError::InvalidValue { .. })
        ));
    }

    #[test]
    fn parses_risk_policy_flags() {
        let cli = run(&[
            "--data-shelf-life",
            "10",
            "--migration-years",
            "5",
            "--crqc-year",
            "2030",
            "example.com",
        ]);

        assert_eq!(cli.risk_policy().data_shelf_life_years(), 10);
        assert_eq!(cli.risk_policy().migration_years(), 5);
        assert_eq!(cli.risk_policy().crqc_year(), 2030);
    }

    #[test]
    fn rejects_invalid_arguments() {
        assert_eq!(parse(&[]), Err(CliError::NoTargets));
        assert_eq!(
            parse(&["--unknown", "example.com"]),
            Err(CliError::UnknownOption("--unknown".to_owned()))
        );
        assert_eq!(
            parse(&["--output"]),
            Err(CliError::MissingValue("--output".to_owned()))
        );
        assert_eq!(
            parse(&["--allow-private=yes", "example.com"]),
            Err(CliError::UnexpectedValue("--allow-private".to_owned()))
        );
        assert!(matches!(
            parse(&["--timeout", "0", "example.com"]),
            Err(CliError::InvalidValue { .. })
        ));
        assert!(matches!(
            parse(&["--concurrency", "257", "example.com"]),
            Err(CliError::InvalidValue { .. })
        ));
        assert!(matches!(
            parse(&["--format", "xml", "example.com"]),
            Err(CliError::InvalidValue { .. })
        ));
        assert!(matches!(
            parse(&["--protocol", "telnet", "example.com"]),
            Err(CliError::InvalidValue { .. })
        ));
        assert!(matches!(
            parse(&["--probe", "rsa", "example.com"]),
            Err(CliError::InvalidValue { .. })
        ));
        assert!(matches!(
            parse(&["bad host"]),
            Err(CliError::InvalidTarget(_))
        ));
    }

    #[test]
    fn error_display_is_stable() {
        assert_eq!(CliError::NoTargets.to_string(), "no targets supplied");
        assert_eq!(
            CliError::UnknownOption("--nope".to_owned()).to_string(),
            "unknown option: --nope"
        );
    }
    #[test]
    fn parses_capture_files_without_targets() {
        let cli = run(&["--pcap-file", "capture.pcap", "--format", "json"]);
        assert_eq!(cli.pcap_files(), &[PathBuf::from("capture.pcap")]);
        assert_eq!(cli.format(), OutputFormat::Json);
        assert_eq!(cli.targets(), []);
    }

    #[test]
    fn rejects_mixed_capture_and_network_inputs() {
        assert_eq!(
            parse(&["--pcap-file", "capture.pcap", "example.com"]),
            Err(CliError::MixedInputs)
        );
        assert_eq!(
            parse(&["--pcap-file", "capture.pcap", "--cert-file", "leaf.pem"]),
            Err(CliError::MixedInputs)
        );
    }

    #[test]
    fn parses_cbom_files_without_targets() {
        let cli = run(&["--cbom-file", "import.json", "--format", "json"]);
        assert_eq!(cli.cbom_files(), &[PathBuf::from("import.json")]);
        assert_eq!(cli.format(), OutputFormat::Json);
        assert_eq!(cli.targets(), []);
    }

    #[test]
    fn rejects_mixed_offline_input_modes() {
        assert_eq!(
            parse(&["--cbom-file", "import.json", "--pcap-file", "capture.pcap"]),
            Err(CliError::MixedInputs)
        );
        assert_eq!(
            parse(&["--cbom-file", "import.json", "example.com"]),
            Err(CliError::MixedInputs)
        );
    }

    #[test]
    fn parses_redaction_and_retention() {
        let cli = run(&[
            "--cert-file",
            "leaf.pem",
            "--redact",
            "all",
            "--format",
            "json",
        ]);
        assert_eq!(cli.redact(), RedactionMode::All);
        let cli = run(&[
            "--bundle-create",
            "evidence",
            "--bundle-manifest",
            "manifest.json",
            "--retention-days",
            "30",
        ]);
        assert_eq!(cli.retention_days(), Some(30));
        assert_eq!(
            parse(&["--redact", "bogus", "example.com"]),
            Err(CliError::InvalidValue {
                option: "--redact".to_owned(),
                value: "bogus".to_owned()
            })
        );
        assert_eq!(
            parse(&[
                "--retention-days",
                "0",
                "--bundle-create",
                "x",
                "--bundle-manifest",
                "m"
            ]),
            Err(CliError::InvalidValue {
                option: "--retention-days".to_owned(),
                value: "0".to_owned()
            })
        );
    }

    #[test]
    fn parses_report_validation() {
        let cli = run(&[
            "--validate-report",
            "report.sarif",
            "--report-kind",
            "sarif",
            "--format",
            "json",
        ]);
        assert_eq!(cli.validate_reports(), &[PathBuf::from("report.sarif")]);
        assert_eq!(cli.report_kind(), ReportKind::Sarif);
        assert_eq!(
            parse(&["--report-kind", "sarif"]),
            Err(CliError::MixedInputs)
        );
        assert_eq!(
            parse(&["--validate-report", "r.json", "--report-kind", "bogus"]),
            Err(CliError::InvalidValue {
                option: "--report-kind".to_owned(),
                value: "bogus".to_owned()
            })
        );
    }

    #[test]
    fn parses_asset_graph_modes() {
        let cli = run(&[
            "--asset-graph",
            "graph.json",
            "example.com",
            "--format",
            "json",
        ]);
        assert_eq!(cli.asset_graph(), Some(Path::new("graph.json")));
        let cli = run(&["--graph-diff", "old.json", "new.json"]);
        assert_eq!(
            cli.graph_diff(),
            Some((Path::new("old.json"), Path::new("new.json")))
        );
        let cli = run(&[
            "--graph-merge",
            "a.json",
            "--graph-merge",
            "b.json",
            "--graph-output",
            "merged.json",
        ]);
        assert_eq!(
            cli.graph_merge(),
            &[PathBuf::from("a.json"), PathBuf::from("b.json")]
        );
        assert_eq!(cli.graph_output(), Some(Path::new("merged.json")));
        assert_eq!(
            parse(&["--graph-merge", "a.json"]),
            Err(CliError::InvalidValue {
                option: "--graph-merge".to_owned(),
                value: "at least two inputs are required".to_owned()
            })
        );
        assert_eq!(
            parse(&["--asset-graph", "graph.json"]),
            Err(CliError::InvalidValue {
                option: "--asset-graph".to_owned(),
                value: "requires at least one network target".to_owned()
            })
        );
    }

    #[test]
    fn parses_merge_files() {
        let cli = run(&[
            "--merge-file",
            "a.json",
            "--merge-file",
            "b.json",
            "--format",
            "json",
        ]);
        assert_eq!(
            cli.merge_files(),
            &[PathBuf::from("a.json"), PathBuf::from("b.json")]
        );
        assert!(matches!(
            parse(&["--merge-file", "a.json"]),
            Err(CliError::InvalidValue { .. })
        ));
    }

    #[test]
    fn parses_bom_diff_pair() {
        let cli = run(&["--diff", "old.json", "new.json", "--format", "json"]);
        assert_eq!(
            cli.diff(),
            Some((Path::new("old.json"), Path::new("new.json")))
        );
        assert_eq!(cli.format(), OutputFormat::Json);
        assert_eq!(
            parse(&["--diff", "old.json"]),
            Err(CliError::MissingValue("--diff".to_owned()))
        );
        assert_eq!(
            parse(&["--diff=old.json", "new.json"]).map(|action| match action {
                CliAction::Run(cli) => cli.diff().is_some(),
                CliAction::Help | CliAction::Version => false,
            }),
            Ok(true)
        );
    }

    #[test]
    fn rejects_diff_mixed_with_other_inputs() {
        assert_eq!(
            parse(&["--diff", "old.json", "new.json", "example.com"]),
            Err(CliError::MixedInputs)
        );
        assert_eq!(
            parse(&[
                "--diff",
                "old.json",
                "new.json",
                "--cbom-file",
                "other.json"
            ]),
            Err(CliError::MixedInputs)
        );
    }

    #[test]
    fn parses_host_audit_roots() {
        let cli = run(&["--host-audit", "/etc", "--format", "json"]);
        assert_eq!(cli.host_audits(), &[PathBuf::from("/etc")]);
        assert_eq!(
            parse(&["--host-audit", "/etc", "example.com"]),
            Err(CliError::MixedInputs)
        );
    }

    #[test]
    fn parses_spdx_files() {
        let cli = run(&["--spdx-file", "sbom.json", "--format", "json"]);
        assert_eq!(cli.spdx_files(), &[PathBuf::from("sbom.json")]);
        assert_eq!(
            parse(&["--spdx-file", "sbom.json", "example.com"]),
            Err(CliError::MixedInputs)
        );
    }

    #[test]
    fn parses_trust_store_audit() {
        let cli = run(&[
            "--trust-store-audit",
            "--trust-store-path",
            "ca.pem",
            "--format",
            "json",
        ]);
        assert!(cli.trust_store_audit());
        assert_eq!(cli.trust_store_paths(), &[PathBuf::from("ca.pem")]);
        assert_eq!(
            parse(&["--trust-store-path", "ca.pem"]),
            Err(CliError::MixedInputs)
        );
    }

    #[test]
    fn parses_bundle_modes() {
        let cli = run(&[
            "--bundle-create",
            "evidence",
            "--bundle-manifest",
            "manifest.json",
            "--format",
            "json",
        ]);
        assert_eq!(cli.bundle_create(), Some(Path::new("evidence")));
        assert_eq!(cli.bundle_manifest(), Some(Path::new("manifest.json")));
        assert!(matches!(
            parse(&["--bundle-create", "evidence", "--bundle-verify", "m.json"]),
            Err(CliError::MixedInputs)
        ));
        assert!(matches!(
            parse(&["--bundle-verify", "m.json"]),
            Err(CliError::InvalidValue { .. })
        ));
    }

    #[test]
    fn parses_sigstore_inputs() {
        let cli = run(&[
            "--sigstore-bundle",
            "bundle.json",
            "--sigstore-artifact",
            "artifact.bin",
            "--format",
            "json",
        ]);
        assert_eq!(cli.sigstore_bundle(), Some(Path::new("bundle.json")));
        assert_eq!(cli.sigstore_artifact(), Some(Path::new("artifact.bin")));
        assert!(matches!(
            parse(&["--sigstore-artifact", "artifact.bin"]),
            Err(CliError::MixedInputs)
        ));
    }

    #[test]
    fn parses_webhook_retry() {
        let cli = run(&[
            "--webhook",
            "http://localhost:9000",
            "--webhook-retries",
            "2",
            "--webhook-backoff-ms",
            "100",
            "example.com",
        ]);
        assert_eq!(cli.webhook_retries(), 2);
        assert_eq!(cli.webhook_backoff_ms(), 100);
        assert!(matches!(
            parse(&[
                "--webhook",
                "http://localhost:9000",
                "--webhook-retries",
                "6",
                "example.com"
            ]),
            Err(CliError::InvalidValue { .. })
        ));
    }

    #[test]
    fn parses_serve_mode() {
        let cli = run(&[
            "--serve",
            "--listen",
            "127.0.0.1:9000",
            "--api-token",
            "secret",
            "--max-request-bytes",
            "4096",
            "--rate-limit",
            "10",
        ]);
        assert!(cli.serve());
        assert_eq!(cli.listen(), Some("127.0.0.1:9000"));
        assert_eq!(cli.api_token(), Some("secret"));
        assert_eq!(cli.max_request_bytes(), Some(4096));
        assert_eq!(cli.rate_limit(), Some(10));
        assert!(matches!(
            parse(&["--serve", "example.com", "--api-token", "x"]),
            Err(CliError::MixedInputs)
        ));
        assert!(matches!(
            parse(&["--serve"]),
            Err(CliError::InvalidValue { .. })
        ));
    }

    #[test]
    fn parses_merge_output() {
        let cli = run(&[
            "--merge-file",
            "a.json",
            "--merge-file",
            "b.json",
            "--merge-output",
            "merged.json",
        ]);
        assert_eq!(cli.merge_output(), Some(Path::new("merged.json")));
        let cli = run(&[
            "--merge-file",
            "a.json",
            "--merge-file",
            "b.json",
            "--merge-spdx",
            "merged.spdx",
        ]);
        assert_eq!(cli.merge_spdx(), Some(Path::new("merged.spdx")));
        assert!(matches!(
            parse(&["--merge-output", "merged.json"]),
            Err(CliError::InvalidValue { .. })
        ));
    }

    #[test]
    fn parses_qualys_files() {
        let cli = run(&["--qualys-file", "qualys.json", "--format", "json"]);
        assert_eq!(cli.qualys_files(), &[PathBuf::from("qualys.json")]);
        assert_eq!(
            parse(&["--qualys-file", "qualys.json", "example.com"]),
            Err(CliError::MixedInputs)
        );
    }

    #[test]
    fn parses_nessus_files() {
        let cli = run(&["--nessus-file", "scan.nessus", "--format", "json"]);
        assert_eq!(cli.nessus_files(), &[PathBuf::from("scan.nessus")]);
        assert_eq!(
            parse(&["--nessus-file", "scan.nessus", "example.com"]),
            Err(CliError::MixedInputs)
        );
    }

    #[test]
    fn parses_trivy_files() {
        let cli = run(&["--trivy-file", "trivy.json", "--format", "json"]);
        assert_eq!(cli.trivy_files(), &[PathBuf::from("trivy.json")]);
        assert_eq!(
            parse(&["--trivy-file", "trivy.json", "example.com"]),
            Err(CliError::MixedInputs)
        );
    }

    #[test]
    fn parses_generic_json_files() {
        let cli = run(&["--json-file", "vendor.json", "--format", "json"]);
        assert_eq!(cli.generic_json_files(), &[PathBuf::from("vendor.json")]);
        assert_eq!(
            parse(&["--json-file", "vendor.json", "example.com"]),
            Err(CliError::MixedInputs)
        );
    }

    #[test]
    fn parses_iac_files() {
        let cli = run(&["--iac-file", "main.tf", "--format", "json"]);
        assert_eq!(cli.iac_files(), &[PathBuf::from("main.tf")]);
        assert_eq!(
            parse(&["--iac-file", "main.tf", "example.com"]),
            Err(CliError::MixedInputs)
        );
    }

    #[test]
    fn parses_manifest_files() {
        let cli = run(&["--manifest-file", "Cargo.lock", "--format", "json"]);
        assert_eq!(cli.manifest_files(), &[PathBuf::from("Cargo.lock")]);
        assert_eq!(
            parse(&["--manifest-file", "Cargo.lock", "example.com"]),
            Err(CliError::MixedInputs)
        );
    }

    #[test]
    fn parses_csv_files() {
        let cli = run(&["--csv-file", "scan.csv", "--format", "json"]);
        assert_eq!(cli.csv_files(), &[PathBuf::from("scan.csv")]);
        assert_eq!(
            parse(&["--csv-file", "scan.csv", "example.com"]),
            Err(CliError::MixedInputs)
        );
    }

    #[test]
    fn parses_csr_files() {
        let cli = run(&["--csr-file", "request.csr.pem", "--format", "json"]);
        assert_eq!(cli.csr_files(), &[PathBuf::from("request.csr.pem")]);
        assert_eq!(
            parse(&["--csr-file", "request.csr.pem", "example.com"]),
            Err(CliError::MixedInputs)
        );
    }

    #[test]
    fn parses_public_key_files() {
        let cli = run(&["--public-key-file", "key.pem", "--format", "json"]);
        assert_eq!(cli.public_key_files(), &[PathBuf::from("key.pem")]);
        assert_eq!(
            parse(&["--public-key-file", "key.pem", "example.com"]),
            Err(CliError::MixedInputs)
        );
    }

    #[test]
    fn parses_jwk_files() {
        let cli = run(&["--jwk-file", "keys.jwks.json", "--format", "json"]);
        assert_eq!(cli.jwk_files(), &[PathBuf::from("keys.jwks.json")]);
        assert_eq!(
            parse(&["--jwk-file", "keys.jwks.json", "example.com"]),
            Err(CliError::MixedInputs)
        );
    }

    #[test]
    fn parses_jwt_files() {
        let cli = run(&["--jwt-file", "tokens.txt", "--format", "json"]);
        assert_eq!(cli.jwt_files(), &[PathBuf::from("tokens.txt")]);
        assert_eq!(
            parse(&["--jwt-file", "tokens.txt", "example.com"]),
            Err(CliError::MixedInputs)
        );
    }

    #[test]
    fn parses_jwt_verification_keys() {
        let cli = run(&[
            "--jwt-file",
            "tokens.txt",
            "--jwt-hmac-key-file",
            "secret.bin",
        ]);
        assert_eq!(cli.jwt_hmac_key_file(), Some(Path::new("secret.bin")));
        assert!(cli.jwt_public_key_file().is_none());
        let cli = run(&[
            "--jwt-file",
            "tokens.txt",
            "--jwt-public-key-file",
            "key.pem",
        ]);
        assert_eq!(cli.jwt_public_key_file(), Some(Path::new("key.pem")));
        assert_eq!(
            parse(&["--jwt-hmac-key-file", "secret.bin"]),
            Err(CliError::MixedInputs)
        );
        assert!(matches!(
            parse(&[
                "--jwt-file",
                "tokens.txt",
                "--jwt-hmac-key-file",
                "secret.bin",
                "--jwt-public-key-file",
                "key.pem"
            ]),
            Err(CliError::InvalidValue { .. })
        ));
    }

    #[test]
    fn parses_ssh_key_files() {
        let cli = run(&["--ssh-key-file", "authorized_keys", "--format", "json"]);
        assert_eq!(cli.ssh_key_files(), &[PathBuf::from("authorized_keys")]);
        assert_eq!(
            parse(&["--ssh-key-file", "authorized_keys", "example.com"]),
            Err(CliError::MixedInputs)
        );
    }

    #[test]
    fn parses_wireguard_files() {
        let cli = run(&["--wireguard-file", "wg0.conf", "--format", "json"]);
        assert_eq!(cli.wireguard_files(), &[PathBuf::from("wg0.conf")]);
        assert_eq!(
            parse(&["--wireguard-file", "wg0.conf", "example.com"]),
            Err(CliError::MixedInputs)
        );
    }

    #[test]
    fn parses_pkcs12_inputs() {
        let cli = run(&[
            "--pkcs12-file",
            "store.p12",
            "--pkcs12-password",
            "secret",
            "--format",
            "json",
        ]);
        assert_eq!(cli.pkcs12_files(), &[PathBuf::from("store.p12")]);
        assert_eq!(cli.pkcs12_password(), Some("secret"));
        assert_eq!(
            parse(&[
                "--pkcs12-file",
                "store.p12",
                "--pkcs12-password",
                "secret",
                "example.com"
            ]),
            Err(CliError::MixedInputs)
        );
        assert!(matches!(
            parse(&[
                "--pkcs12-file",
                "store.p12",
                "--pkcs12-password",
                "secret",
                "--pkcs12-password-file",
                "pw.txt"
            ]),
            Err(CliError::InvalidValue { .. })
        ));
    }

    #[test]
    fn parses_pkcs8_inputs() {
        let cli = run(&["--pkcs8-file", "key.pem", "--format", "json"]);
        assert_eq!(cli.pkcs8_files(), &[PathBuf::from("key.pem")]);
        assert_eq!(
            parse(&["--pkcs8-file", "key.pem", "example.com"]),
            Err(CliError::MixedInputs)
        );
    }

    #[test]
    fn parses_jks_inputs() {
        let cli = run(&["--jks-file", "store.jks", "--format", "json"]);
        assert_eq!(cli.jks_files(), &[PathBuf::from("store.jks")]);
        assert_eq!(
            parse(&["--jks-file", "store.jks", "example.com"]),
            Err(CliError::MixedInputs)
        );
    }

    #[test]
    fn parses_tpm_public_files() {
        let cli = run(&["--tpm-public-file", "tpm.bin", "--format", "json"]);
        assert_eq!(cli.tpm_public_files(), &[PathBuf::from("tpm.bin")]);
        assert_eq!(
            parse(&["--tpm-public-file", "tpm.bin", "example.com"]),
            Err(CliError::MixedInputs)
        );
    }

    #[test]
    fn parses_openpgp_detached_verification() {
        let cli = run(&[
            "--openpgp-file",
            "pub.asc",
            "--openpgp-signature-file",
            "sig.asc",
            "--openpgp-data-file",
            "data.txt",
        ]);
        assert_eq!(cli.openpgp_signature_file(), Some(Path::new("sig.asc")));
        assert_eq!(cli.openpgp_data_file(), Some(Path::new("data.txt")));
        assert!(matches!(
            parse(&[
                "--openpgp-file",
                "pub.asc",
                "--openpgp-signature-file",
                "sig.asc"
            ]),
            Err(CliError::InvalidValue { .. })
        ));
        assert_eq!(
            parse(&[
                "--openpgp-signature-file",
                "sig.asc",
                "--openpgp-data-file",
                "data.txt"
            ]),
            Err(CliError::MixedInputs)
        );
    }

    #[test]
    fn parses_openpgp_files() {
        let cli = run(&["--openpgp-file", "pubkey.asc", "--format", "json"]);
        assert_eq!(cli.openpgp_files(), &[PathBuf::from("pubkey.asc")]);
        assert_eq!(
            parse(&["--openpgp-file", "pubkey.asc", "example.com"]),
            Err(CliError::MixedInputs)
        );
    }

    #[test]
    fn parses_archive_files() {
        let cli = run(&["--archive-file", "layer.tar", "--format", "json"]);
        assert_eq!(cli.archive_files(), &[PathBuf::from("layer.tar")]);
        assert_eq!(
            parse(&["--archive-file", "layer.tar", "example.com"]),
            Err(CliError::MixedInputs)
        );
    }

    #[test]
    fn parses_smime_files() {
        let cli = run(&["--smime-file", "signed.eml", "--format", "json"]);
        assert_eq!(cli.smime_files(), &[PathBuf::from("signed.eml")]);
        assert_eq!(
            parse(&["--smime-file", "signed.eml", "example.com"]),
            Err(CliError::MixedInputs)
        );
    }

    #[test]
    fn parses_container_files() {
        let cli = run(&["--container-file", "manifest.json", "--format", "json"]);
        assert_eq!(cli.container_files(), &[PathBuf::from("manifest.json")]);
        assert_eq!(
            parse(&["--container-file", "manifest.json", "example.com"]),
            Err(CliError::MixedInputs)
        );
    }

    #[test]
    fn parses_code_audit_roots() {
        let cli = run(&["--code-audit", "src", "--format", "json"]);
        assert_eq!(cli.code_roots(), &[PathBuf::from("src")]);
        assert_eq!(
            parse(&["--code-audit", "src", "example.com"]),
            Err(CliError::MixedInputs)
        );
    }

    #[test]
    fn parses_pdl_inputs() {
        let cli = run(&[
            "--pdl-file",
            "demo.json",
            "--pdl-port",
            "9000",
            "example.com",
        ]);
        assert_eq!(cli.pdl_file(), Some(Path::new("demo.json")));
        assert_eq!(cli.pdl_port(), Some(9000));
        assert!(matches!(
            parse(&["--pdl-file", "demo.json", "--cert-file", "x.pem"]),
            Err(CliError::MixedInputs)
        ));
        assert!(matches!(
            parse(&["--pdl-file", "demo.json", "--pdl-port", "0", "example.com"]),
            Err(CliError::InvalidValue { .. })
        ));
        let cli = run(&["--pdl-name", "smtp-banner", "example.com"]);
        assert_eq!(cli.pdl_name(), Some("smtp-banner"));
        let cli = run(&["--pdl-list"]);
        assert!(cli.pdl_list());
        assert!(matches!(
            parse(&["--pdl-list", "example.com"]),
            Err(CliError::MixedInputs)
        ));
    }

    #[test]
    fn parses_sarif_files() {
        let cli = run(&["--sarif-file", "in.sarif", "--format", "json"]);
        assert_eq!(cli.sarif_files(), &[PathBuf::from("in.sarif")]);
        assert_eq!(
            parse(&["--sarif-file", "in.sarif", "example.com"]),
            Err(CliError::MixedInputs)
        );
    }

    #[test]
    fn parses_cose_files() {
        let cli = run(&["--cose-file", "artifact.cose", "--format", "json"]);
        assert_eq!(cli.cose_files(), &[PathBuf::from("artifact.cose")]);
        assert_eq!(
            parse(&["--cose-file", "artifact.cose", "example.com"]),
            Err(CliError::MixedInputs)
        );
    }

    #[test]
    fn parses_dnssec_key_files() {
        let cli = run(&["--dnssec-key-file", "keys.zone", "--format", "json"]);
        assert_eq!(cli.dnssec_key_files(), &[PathBuf::from("keys.zone")]);
        assert_eq!(
            parse(&["--dnssec-key-file", "keys.zone", "example.com"]),
            Err(CliError::MixedInputs)
        );
    }

    #[test]
    fn parses_cose_verification_keys() {
        let cli = run(&["--cose-file", "artifact.cose", "--cose-key-file", "key.der"]);
        assert_eq!(cli.cose_key_file(), Some(Path::new("key.der")));
        assert!(cli.cose_hmac_key_file().is_none());
        assert_eq!(
            parse(&["--cose-key-file", "key.der"]),
            Err(CliError::MixedInputs)
        );
        assert!(matches!(
            parse(&[
                "--cose-file",
                "artifact.cose",
                "--cose-key-file",
                "key.der",
                "--cose-hmac-key-file",
                "secret.bin"
            ]),
            Err(CliError::InvalidValue { .. })
        ));
    }

    #[test]
    fn parses_syslog() {
        let cli = run(&["--syslog", "127.0.0.1:5514", "example.com"]);
        assert_eq!(cli.syslog(), Some("127.0.0.1:5514"));
        assert!(matches!(
            parse(&["--syslog", "", "example.com"]),
            Err(CliError::InvalidValue { .. })
        ));
    }

    #[test]
    fn parses_webhook() {
        let cli = run(&["--webhook", "https://example.test/hook", "example.com"]);
        assert_eq!(cli.webhook(), Some("https://example.test/hook"));
        assert!(matches!(
            parse(&["--webhook", "", "example.com"]),
            Err(CliError::InvalidValue { .. })
        ));
    }

    #[test]
    fn parses_cbom_version() {
        let cli = run(&["--cbom-version", "1.7", "example.com"]);
        assert_eq!(cli.cbom_version(), "1.7");
        assert!(matches!(
            parse(&["--cbom-version", "1.5", "example.com"]),
            Err(CliError::InvalidValue { .. })
        ));
    }

    #[test]
    fn parses_standards_packs() {
        let cli = run(&[
            "--standards-pack",
            "nist-sp-800-52r2",
            "--standards-pack",
            "cnsa-2.0",
            "example.com",
        ]);
        assert_eq!(
            cli.standards(),
            standards::pack_bit("nist-sp-800-52r2").unwrap()
                | standards::pack_bit("cnsa-2.0").unwrap()
        );
        assert!(run(&["--standards-list"]).standards_list());
        assert_eq!(
            parse(&["--standards-pack", "unknown", "example.com"]),
            Err(CliError::InvalidValue {
                option: "--standards-pack".to_owned(),
                value: "unknown".to_owned()
            })
        );
        assert_eq!(
            parse(&["--standards-pack", "cnsa-2.0"]),
            Err(CliError::InvalidValue {
                option: "--standards-pack".to_owned(),
                value: "requires network targets, --cert-file, or --pcap-file".to_owned()
            })
        );
    }

    #[test]
    fn parses_registry_report_flag() {
        let cli = run(&["--registries", "--format", "json"]);
        assert!(cli.registry_report());
        assert!(!cli.registry_check());
        assert_eq!(
            parse(&["--registries", "example.com"]),
            Err(CliError::MixedInputs)
        );
    }

    #[test]
    fn parses_registry_check_flag() {
        let cli = run(&["--registry-check"]);
        assert!(cli.registry_check());
        assert!(!cli.registry_report());
        assert_eq!(
            parse(&["--registry-check", "--cose-file", "artifact.cose"]),
            Err(CliError::MixedInputs)
        );
    }

    #[test]
    fn parses_http_path_for_h3() {
        let cli = run(&[
            "--protocol",
            "h3",
            "--http-path",
            "/health?probe=1",
            "example.com",
        ]);
        assert_eq!(cli.http_path(), "/health?probe=1");
        assert!(parse(&["--http-path", "relative", "example.com"]).is_err());
        assert!(parse(&["--http-path", "/bad path", "example.com"]).is_err());
    }
}
