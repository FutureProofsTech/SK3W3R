//! SK3W3R entry point.
//!
//! Wires the CLI, target expansion, bounded transport, TLS/STARTTLS or SSH
//! probing, risk evaluation, and report rendering.

#![forbid(unsafe_code)]

use sk3w3r::apk_signature::{MAX_APK_FILE_BYTES, verify_apk_signature};
use sk3w3r::apple_signature::{MAX_APPLE_FILE_BYTES, verify_apple_signature};
use sk3w3r::archive::{MAX_ARCHIVE_FILE_BYTES, audit_archive};
use sk3w3r::asset_graph::{AssetGraph, GraphError, merge as merge_asset_graphs};
use sk3w3r::authenticode::{MAX_AUTHENTICODE_FILE_BYTES, verify_authenticode};
use sk3w3r::binary_artifact::{MAX_BINARY_FILE_BYTES, audit_binary};
use sk3w3r::ble_capture::{MAX_BLE_FILE_BYTES, audit_ble_capture};
use sk3w3r::bundle::{create_bundle_with_retention, verify_bundle};
use sk3w3r::can_capture::{MAX_CAN_FILE_BYTES, audit_can_capture};
use sk3w3r::capture::{self, MAX_CAPTURE_FILE_BYTES};
use sk3w3r::cms::{CmsVerification, MAX_CMS_DATA_BYTES, MAX_CMS_FILE_BYTES, verify_cms_detached};
use sk3w3r::code_audit::audit_source_paths;
use sk3w3r::container::{MAX_CONTAINER_FILE_BYTES, audit_container};
use sk3w3r::cose::{
    CoseVerification, CoseVerifyKey, MAX_COSE_FILE_BYTES, MAX_COSE_HMAC_KEY_BYTES, audit_cose,
    verify_cose,
};
use sk3w3r::csr::{MAX_CSR_FILE_BYTES, audit_csr_file};
use sk3w3r::ct::CtLogStore;
use sk3w3r::deb_signature::{MAX_DEB_FILE_BYTES, verify_deb_signature};
use sk3w3r::dnssec_keys::{MAX_DNSSEC_KEY_FILE_BYTES, audit_dnssec_key_file};
use sk3w3r::endpoint::Target;
use sk3w3r::frame_capture::{MAX_FRAME_FILE_BYTES, audit_frames};
use sk3w3r::hardware_export::{MAX_HARDWARE_FILE_BYTES, audit_hardware_export};
use sk3w3r::host_audit::{self, HostAudit};
use sk3w3r::host_key_audit::audit_host_keys;
use sk3w3r::iac::{MAX_IAC_FILE_BYTES, audit_iac};
use sk3w3r::imports::csv::{MAX_CSV_FILE_BYTES, parse_csv};
use sk3w3r::imports::cyclonedx::{
    ImportedBom, MAX_IMPORT_FILE_BYTES, MergeInput, merge_boms, parse_bom,
};
use sk3w3r::imports::diff::diff_boms;
use sk3w3r::imports::generic_json::{MAX_GENERIC_JSON_FILE_BYTES, audit_generic_json};
use sk3w3r::imports::nessus::{MAX_NESSUS_FILE_BYTES, parse_nessus};
use sk3w3r::imports::qualys::{MAX_QUALYS_FILE_BYTES, parse_qualys};
use sk3w3r::imports::sarif::{MAX_SARIF_FILE_BYTES, parse_sarif};
use sk3w3r::imports::spdx::{MAX_SPDX_FILE_BYTES, SpdxDocument, parse_spdx_auto};
use sk3w3r::imports::trivy::{MAX_TRIVY_FILE_BYTES, parse_trivy};
use sk3w3r::jks::{MAX_JKS_FILE_BYTES, audit_jks};
use sk3w3r::jwk::{MAX_JWK_FILE_BYTES, parse_jwk_set};
use sk3w3r::jwt::{
    JwtVerification, JwtVerifyKey, MAX_JWT_FILE_BYTES, MAX_JWT_HMAC_KEY_BYTES, audit_jwt_file,
    verify_token,
};
use sk3w3r::manifest::{MAX_MANIFEST_FILE_BYTES, audit_manifest};
use sk3w3r::mtls::ClientAuth;
use sk3w3r::net::http::{self, HttpUri};
use sk3w3r::net::pool::run_bounded;
use sk3w3r::net::resolve::resolve_target;
use sk3w3r::net::stream::Deadline;
use sk3w3r::nfc_capture::{MAX_NFC_FILE_BYTES, audit_nfc_capture};
use sk3w3r::nss_store::{MAX_NSS_DB_BYTES, audit_nss_store};
use sk3w3r::oci::audit_oci_layout;
use sk3w3r::openpgp::{
    MAX_OPENPGP_FILE_BYTES, OpenPgpVerification, audit_openpgp, verify_openpgp_detached,
    verify_openpgp_trust,
};
use sk3w3r::ops::cli::{self, Cli, CliAction, CliError, OutputFormat};
use sk3w3r::package_archive::{MAX_PACKAGE_FILE_BYTES, audit_package};
use sk3w3r::pdl::{MAX_PDL_FILE_BYTES, PdlDescriptor, probe_pdl_with_tls};
use sk3w3r::pdl_registry::{
    PdlRegistry, render_registry_json as render_pdl_registry_json,
    render_registry_text as render_pdl_registry_text,
};
use sk3w3r::pem::{MAX_PEM_FILE_BYTES, audit_pem};
use sk3w3r::pkcs8::{MAX_PKCS8_FILE_BYTES, audit_pkcs8};
use sk3w3r::pkcs12::{MAX_PKCS12_FILE_BYTES, MAX_PKCS12_PASSWORD_BYTES, audit_pkcs12};
use sk3w3r::pki::TrustStore;
use sk3w3r::public_key::{MAX_PUBLIC_KEY_FILE_BYTES, audit_public_key_file, parse_public_key_ders};
use sk3w3r::registry::RegistrySet;
use sk3w3r::report::apk_signature::{self as apk_report, ApkFileResult};
use sk3w3r::report::apple_signature::{self as apple_report, AppleFileResult};
use sk3w3r::report::archive::{self as archive_report, ArchiveFileResult};
use sk3w3r::report::asset_graph::{self as graph_report, GraphDiffResult, GraphMergeResult};
use sk3w3r::report::authenticode::{self as authenticode_report, AuthenticodeFileResult};
use sk3w3r::report::binary_artifact::{self as binary_report, BinaryFileResult};
use sk3w3r::report::ble_capture::{self as ble_report, BleFileResult};
use sk3w3r::report::bom::{self as bom_report, BomFileResult};
use sk3w3r::report::bom_export::{render_bom as render_merged_bom, render_spdx};
use sk3w3r::report::bundle::{self as bundle_report, BundleCreateResult, BundleVerifyResult};
use sk3w3r::report::can_capture::{self as can_report, CanFileResult};
use sk3w3r::report::capture::{self as capture_report, CaptureFileResult};
use sk3w3r::report::cert::{self, LocalCertificateResult};
use sk3w3r::report::cms::{self as cms_report, CmsFileResult};
use sk3w3r::report::code::{self as code_report, CodeAuditResult};
use sk3w3r::report::container::{self as container_report, ContainerFileResult};
use sk3w3r::report::cose::{self as cose_report, CoseFileResult};
use sk3w3r::report::csr::{self as csr_report, CsrFileResult};
use sk3w3r::report::csv_import::{self as csv_import_report, CsvFileResult};
use sk3w3r::report::deb_signature::{self as deb_report, DebFileResult};
use sk3w3r::report::diff::{self as diff_report, BomDiffResult};
use sk3w3r::report::dnssec_keys::{self as dnssec_keys_report, DnssecKeyFileResult};
use sk3w3r::report::frame_capture::{self as frame_report, FrameFileResult};
use sk3w3r::report::generic_json::{self as generic_json_report, GenericJsonFileResult};
use sk3w3r::report::hardware_export::{self as hardware_report, HardwareFileResult};
use sk3w3r::report::host::{self as host_report, HostAuditResult};
use sk3w3r::report::host_key::{self as host_key_report, HostKeyResult};
use sk3w3r::report::iac::{self as iac_report, IacFileResult};
use sk3w3r::report::jks::{self as jks_report, JksFileResult};
use sk3w3r::report::jwk::{self as jwk_report, JwkFileResult};
use sk3w3r::report::jwt::{self as jwt_report, JwtFileResult};
use sk3w3r::report::manifest::{self as manifest_report, ManifestFileResult};
use sk3w3r::report::merge::{self as merge_report, MergeFileResult};
use sk3w3r::report::nessus::{self as nessus_report, NessusFileResult};
use sk3w3r::report::nfc_capture::{self as nfc_report, NfcFileResult};
use sk3w3r::report::nss_store::{self as nss_store_report, NssStoreResult};
use sk3w3r::report::oci::{self as oci_report, OciLayoutResult};
use sk3w3r::report::oci_attestation::{
    self as oci_attestation_report, OciAttestationResult, OciManifestBinding,
};
use sk3w3r::report::openpgp::{self as openpgp_report, OpenPgpFileResult};
use sk3w3r::report::package_archive::{self as package_report, PackageFileResult};
use sk3w3r::report::pdl::{
    PdlReport, render_json_report as render_pdl_json, render_text as render_pdl_text,
};
use sk3w3r::report::pem::{self as pem_report, PemFileResult};
use sk3w3r::report::pkcs8::{self as pkcs8_report, Pkcs8FileResult};
use sk3w3r::report::pkcs12::{self as pkcs12_report, Pkcs12FileResult};
use sk3w3r::report::public_key::{self as public_key_report, PublicKeyFileResult};
use sk3w3r::report::qualys::{self as qualys_report, QualysFileResult};
use sk3w3r::report::redact::Redactor;
use sk3w3r::report::registry::{
    render_json_report as render_registry_json, render_text as render_registry_text,
};
use sk3w3r::report::rpm_signature::{self as rpm_report, RpmFileResult};
use sk3w3r::report::sarif_import::{self as sarif_import_report, SarifFileResult};
use sk3w3r::report::serial_capture::{self as serial_report, SerialFileResult};
use sk3w3r::report::siem;
use sk3w3r::report::sigstore::{self as sigstore_report, SigstoreResult};
use sk3w3r::report::smime::{self as smime_report, SmimeFileResult};
use sk3w3r::report::spdx::{self as spdx_report, SpdxFileResult};
use sk3w3r::report::ssh_key::{self as ssh_key_report, SshKeyFileResult};
use sk3w3r::report::store_export::{self as store_export_report, StoreExportResult};
use sk3w3r::report::tpm::{self as tpm_report, TpmFileResult};
use sk3w3r::report::tpm_attest::{self as tpm_attest_report, TpmAttestFileResult};
use sk3w3r::report::tpm_quote::{self as tpm_quote_report, TpmQuoteResult};
use sk3w3r::report::trivy::{self as trivy_report, TrivyFileResult};
use sk3w3r::report::trust_store::{self as trust_store_report, TrustStoreResult};
use sk3w3r::report::validate::{self as validate_report, ValidationReport};
use sk3w3r::report::wireguard::{self as wireguard_report, WireGuardFileResult};
use sk3w3r::report::zigbee_capture::{self as zigbee_report, ZigbeeFileResult};
use sk3w3r::report::{csv, cyclonedx, html, sarif, text};
use sk3w3r::revocation::{RevocationStatus, RevocationStore};
use sk3w3r::risk;
use sk3w3r::rpm_signature::{MAX_RPM_FILE_BYTES, verify_rpm_signature};
use sk3w3r::scan::scan_targets_with_client_auth;
use sk3w3r::scan::{ScanObservation, TargetScanResult};
use sk3w3r::serial_capture::{MAX_SERIAL_FILE_BYTES, audit_serial_capture};
use sk3w3r::serve::{ServeConfig, run as run_server};
use sk3w3r::sigstore::{
    MAX_SIGSTORE_ARTIFACT_BYTES, MAX_SIGSTORE_BUNDLE_BYTES, SigstoreVerification,
    sigstore_matches_digest, verify_sigstore_bundle,
};
use sk3w3r::smime::{MAX_SMIME_FILE_BYTES, audit_smime};
use sk3w3r::ssh_key::{MAX_SSH_KEY_FILE_BYTES, audit_ssh_key_file};
use sk3w3r::standards;
use sk3w3r::store_export::{StorePlatform, audit_store_export};
use sk3w3r::targets::{self, MAX_TARGETS};
use sk3w3r::tpm::{MAX_TPM_FILE_BYTES, parse_tpm_public};
use sk3w3r::tpm_attest::{MAX_TPM_ATTEST_FILE_BYTES, parse_tpm_attest};
use sk3w3r::tpm_quote::{MAX_TPM_QUOTE_PUBLIC_BYTES, MAX_TPM_SIGNATURE_BYTES, verify_tpm_quote};
use sk3w3r::trust_store_audit::{audit_trust_stores, default_trust_paths};
use sk3w3r::wireguard::{MAX_WIREGUARD_FILE_BYTES, audit_wireguard_config};
use sk3w3r::zigbee_capture::{MAX_ZIGBEE_FILE_BYTES, audit_zigbee_capture};
use std::net::UdpSocket;
use std::path::Path;
use std::process::ExitCode;
use std::time::Duration;

fn main() -> ExitCode {
    let mut arguments = Vec::new();
    for argument in std::env::args_os().skip(1) {
        let Ok(argument) = argument.into_string() else {
            return fail(&CliError::NonUnicodeArgument);
        };
        arguments.push(argument);
    }

    match cli::Cli::parse(arguments) {
        Ok(CliAction::Help) => {
            print!("{}", cli::HELP);
            ExitCode::SUCCESS
        }
        Ok(CliAction::Version) => {
            println!("sk3w3r {}", cli::VERSION);
            ExitCode::SUCCESS
        }
        Ok(CliAction::Run(configuration)) => run_scan(&configuration),
        Ok(_) => {
            eprintln!("sk3w3r: unsupported CLI action");
            ExitCode::from(2)
        }
        Err(error) => fail(&error),
    }
}

#[allow(clippy::too_many_lines)] // Top-level orchestration reads best in one place.
const fn webhook_content_type(format: OutputFormat) -> &'static str {
    match format {
        OutputFormat::Json | OutputFormat::Siem => "application/json",
        OutputFormat::Html => "text/html; charset=utf-8",
        OutputFormat::Sarif => "application/sarif+json",
        OutputFormat::Csv => "text/csv; charset=utf-8",
        _ => "text/plain; charset=utf-8",
    }
}

#[allow(clippy::too_many_lines)] // One per-target risk projection for syslog.
fn send_syslog(
    endpoint: &str,
    results: &[TargetScanResult],
    policy: risk::RiskPolicy,
    year: u32,
    allow_private: bool,
    timeout_secs: u64,
) -> Result<(), String> {
    let target =
        Target::parse(endpoint).map_err(|error| format!("invalid syslog endpoint: {error}"))?;
    let addresses = resolve_target(&target, allow_private)
        .map_err(|error| format!("syslog resolution failed: {error}"))?;
    let address = *addresses
        .first()
        .ok_or("syslog endpoint resolved to no addresses")?;
    let bind = if address.is_ipv4() {
        "0.0.0.0:0"
    } else {
        "[::]:0"
    };
    let socket = UdpSocket::bind(bind).map_err(|error| format!("syslog socket failed: {error}"))?;
    let deadline = Deadline::after(Duration::from_secs(timeout_secs))
        .ok_or("invalid syslog delivery deadline")?;
    for result in results {
        let (status, findings) = match result.result() {
            Ok(ScanObservation::Tls(probe)) => (
                "ok",
                risk::evaluate(probe, policy, year).findings().to_vec(),
            ),
            Ok(ScanObservation::Ssh(probe)) => (
                "ok",
                risk::evaluate_ssh(probe, policy, year).findings().to_vec(),
            ),
            Ok(ScanObservation::Dns(probe)) => (
                "ok",
                risk::evaluate_dns(probe, policy, year).findings().to_vec(),
            ),
            Ok(ScanObservation::Ike(probe)) => (
                "ok",
                risk::evaluate_ike(probe, policy, year).findings().to_vec(),
            ),
            Ok(ScanObservation::Dtls(probe)) => (
                "ok",
                risk::evaluate_dtls(probe, policy, year).findings().to_vec(),
            ),
            Ok(ScanObservation::Quic(probe)) => (
                "ok",
                risk::evaluate_quic(probe, policy, year).findings().to_vec(),
            ),
            Ok(ScanObservation::Service(probe)) => (
                "ok",
                risk::evaluate_service(probe, policy, year)
                    .findings()
                    .to_vec(),
            ),
            Ok(_) => ("ok", Vec::new()),
            Err(_) => ("error", Vec::new()),
        };
        let severity = findings
            .iter()
            .map(risk::Finding::severity)
            .min()
            .unwrap_or(risk::Severity::Info);
        let priority = 8_u8.saturating_add(match severity {
            risk::Severity::Critical => 2,
            risk::Severity::High => 3,
            risk::Severity::Medium => 4,
            risk::Severity::Low => 5,
            _ => 6,
        });
        let codes = findings
            .iter()
            .map(|finding| format!("{}:{}", finding.severity().as_str(), finding.code()))
            .collect::<Vec<_>>()
            .join(",");
        let message = format!(
            "<{priority}>1 - - - sk3w3r - scan - target={} status={status} findings={codes}",
            result.target()
        );
        let remaining = deadline
            .remaining()
            .ok_or("syslog delivery deadline expired")?;
        socket
            .set_write_timeout(Some(remaining))
            .map_err(|error| format!("syslog timeout setup failed: {error}"))?;
        socket
            .send_to(message.as_bytes(), address)
            .map_err(|error| format!("syslog delivery failed: {error}"))?;
    }
    Ok(())
}

fn run_serve(configuration: &Cli) -> ExitCode {
    let listen = match configuration.listen().unwrap_or("127.0.0.1:7878").parse() {
        Ok(address) => address,
        Err(_error) => {
            eprintln!("sk3w3r: invalid --listen address");
            return ExitCode::from(2);
        }
    };
    let token = if let Some(token) = configuration.api_token() {
        token.to_owned()
    } else if let Some(path) = configuration.api_token_file() {
        let metadata = match std::fs::metadata(path) {
            Ok(metadata) => metadata,
            Err(error) => {
                eprintln!("sk3w3r: {}: {error}", path.display());
                return ExitCode::from(2);
            }
        };
        if metadata.len() > 4_096 {
            eprintln!("sk3w3r: {}: API token file is too large", path.display());
            return ExitCode::from(2);
        }
        match std::fs::read_to_string(path) {
            Ok(value) => value.trim_end_matches(['\r', '\n']).to_owned(),
            Err(error) => {
                eprintln!("sk3w3r: {}: {error}", path.display());
                return ExitCode::from(2);
            }
        }
    } else {
        eprintln!("sk3w3r: --serve requires --api-token or --api-token-file");
        return ExitCode::from(2);
    };
    if token.is_empty() {
        eprintln!("sk3w3r: API token must not be empty");
        return ExitCode::from(2);
    }
    let config = ServeConfig::new(
        listen,
        token,
        configuration
            .max_request_bytes()
            .unwrap_or(sk3w3r::serve::DEFAULT_MAX_REQUEST_BYTES),
        configuration.rate_limit().unwrap_or(60),
    );
    eprintln!("sk3w3r: serving on {}", config.listen);
    match run_server(&config) {
        Ok(()) => ExitCode::SUCCESS,
        Err(error) => {
            eprintln!("sk3w3r: {error}");
            ExitCode::from(2)
        }
    }
}

#[allow(clippy::too_many_lines)] // One live-scan dispatch with report delivery.
fn run_scan(configuration: &Cli) -> ExitCode {
    if configuration.serve() {
        return run_serve(configuration);
    }
    if configuration.cbom_version() != "1.6" && configuration.format() != OutputFormat::Json {
        eprintln!("sk3w3r: --cbom-version requires --format json");
        return ExitCode::from(2);
    }
    if configuration.registry_check() {
        return run_registry_check();
    }
    if configuration.registry_report() {
        return run_registries(configuration);
    }
    if configuration.standards_list() {
        return run_standards_list(configuration);
    }
    if !configuration.cert_files().is_empty() {
        return run_certificates(configuration);
    }
    if !configuration.pem_files().is_empty() {
        return run_pem_audit(configuration);
    }
    if !configuration.pcap_files().is_empty() {
        return run_captures(configuration);
    }
    if !configuration.can_files().is_empty() {
        return run_can_audit(configuration);
    }
    if !configuration.serial_files().is_empty() {
        return run_serial_audit(configuration);
    }
    if !configuration.ble_files().is_empty() {
        return run_ble_audit(configuration);
    }
    if !configuration.nfc_files().is_empty() {
        return run_nfc_audit(configuration);
    }
    if !configuration.zigbee_files().is_empty() {
        return run_zigbee_audit(configuration);
    }
    if !configuration.frame_files().is_empty() {
        return run_frame_audit(configuration);
    }
    if !configuration.package_files().is_empty() {
        return run_package_audit(configuration);
    }
    if !configuration.binary_files().is_empty() {
        return run_binary_audit(configuration);
    }
    if !configuration.authenticode_files().is_empty() {
        return run_authenticode_audit(configuration);
    }
    if !configuration.apple_signature_files().is_empty() {
        return run_apple_signature_audit(configuration);
    }
    if !configuration.rpm_signature_files().is_empty() {
        return run_rpm_signature_audit(configuration);
    }
    if !configuration.apk_signature_files().is_empty() {
        return run_apk_signature_audit(configuration);
    }
    if !configuration.deb_signature_files().is_empty() {
        return run_deb_signature_audit(configuration);
    }
    if !configuration.validate_reports().is_empty() {
        return run_report_validation(configuration);
    }
    if configuration.graph_diff().is_some() {
        return run_graph_diff(configuration);
    }
    if !configuration.graph_merge().is_empty() {
        return run_graph_merge(configuration);
    }
    if !configuration.cbom_files().is_empty() {
        return run_bom_import(configuration);
    }
    if configuration.diff().is_some() {
        return run_bom_diff(configuration);
    }
    if !configuration.merge_files().is_empty() {
        return run_bom_merge(configuration);
    }
    if !configuration.host_audits().is_empty() {
        return run_host_audit(configuration);
    }
    if configuration.trust_store_audit() {
        return run_trust_store_audit(configuration);
    }
    if !configuration.host_key_audits().is_empty() {
        return run_host_key_audit(configuration);
    }
    if !configuration.nss_store_files().is_empty() {
        return run_nss_store_audit(configuration);
    }
    if !configuration.store_export_paths().is_empty() {
        return run_store_export_audit(configuration);
    }
    if !configuration.hardware_exports().is_empty() {
        return run_hardware_export_audit(configuration);
    }
    if configuration.bundle_create().is_some() {
        return run_bundle_create(configuration);
    }
    if configuration.bundle_verify().is_some() {
        return run_bundle_verify(configuration);
    }
    if !configuration.spdx_files().is_empty() {
        return run_spdx_import(configuration);
    }
    if !configuration.manifest_files().is_empty() {
        return run_manifest_audit(configuration);
    }
    if !configuration.iac_files().is_empty() {
        return run_iac_audit(configuration);
    }
    if !configuration.csv_files().is_empty() {
        return run_csv_import(configuration);
    }
    if !configuration.generic_json_files().is_empty() {
        return run_generic_json_import(configuration);
    }
    if !configuration.trivy_files().is_empty() {
        return run_trivy_import(configuration);
    }
    if !configuration.nessus_files().is_empty() {
        return run_nessus_import(configuration);
    }
    if !configuration.qualys_files().is_empty() {
        return run_qualys_import(configuration);
    }
    if !configuration.csr_files().is_empty() {
        return run_csr_audit(configuration);
    }
    if !configuration.public_key_files().is_empty() {
        return run_public_key_audit(configuration);
    }
    if !configuration.jwk_files().is_empty() {
        return run_jwk_audit(configuration);
    }
    if !configuration.jwt_files().is_empty() {
        return run_jwt_audit(configuration);
    }
    if !configuration.ssh_key_files().is_empty() {
        return run_ssh_key_audit(configuration);
    }
    if !configuration.wireguard_files().is_empty() {
        return run_wireguard_audit(configuration);
    }
    if !configuration.pkcs12_files().is_empty() {
        return run_pkcs12_audit(configuration);
    }
    if !configuration.pkcs8_files().is_empty() {
        return run_pkcs8_audit(configuration);
    }
    if !configuration.jks_files().is_empty() {
        return run_jks_audit(configuration);
    }
    if !configuration.tpm_public_files().is_empty() {
        return run_tpm_audit(configuration);
    }
    if !configuration.tpm_attest_files().is_empty() {
        return run_tpm_attest_audit(configuration);
    }
    if configuration.tpm_quote().is_some() {
        return run_tpm_quote_verify(configuration);
    }
    if !configuration.openpgp_files().is_empty() {
        return run_openpgp_audit(configuration);
    }
    if !configuration.archive_files().is_empty() {
        return run_archive_audit(configuration);
    }
    if configuration.oci_attestation().is_some() {
        return run_oci_attestation(configuration);
    }
    if configuration.oci_attestation().is_some() {
        return run_oci_attestation(configuration);
    }
    if configuration.sigstore_bundle().is_some() {
        return run_sigstore_verify(configuration);
    }
    if !configuration.smime_files().is_empty() {
        return run_smime_audit(configuration);
    }
    if configuration.cms_signature_file().is_some() {
        return run_cms_audit(configuration);
    }
    if !configuration.container_files().is_empty() {
        return run_container_audit(configuration);
    }
    if !configuration.oci_layouts().is_empty() {
        return run_oci_audit(configuration);
    }
    if !configuration.code_roots().is_empty() {
        return run_code_audit(configuration);
    }
    if configuration.pdl_list() {
        return run_pdl_list(configuration);
    }
    if configuration.pdl_file().is_some() || configuration.pdl_name().is_some() {
        return run_pdl(configuration);
    }
    if !configuration.sarif_files().is_empty() {
        return run_sarif_import(configuration);
    }
    if !configuration.cose_files().is_empty() {
        return run_cose_audit(configuration);
    }
    if !configuration.dnssec_key_files().is_empty() {
        return run_dnssec_key_audit(configuration);
    }
    match configuration.format() {
        OutputFormat::Text
        | OutputFormat::Json
        | OutputFormat::Html
        | OutputFormat::Sarif
        | OutputFormat::Csv
        | OutputFormat::Siem => {}
        _ => {
            eprintln!("sk3w3r: unsupported output format");
            return ExitCode::from(2);
        }
    }

    let trust_store = match configuration.ca_bundle() {
        Some(path) => match TrustStore::load(path) {
            Ok(store) => Some(store),
            Err(error) => {
                eprintln!("sk3w3r: {}: {error}", path.display());
                return ExitCode::from(2);
            }
        },
        None if configuration.no_system_roots() => None,
        None => match TrustStore::load_default() {
            Ok(store) => store,
            Err(error) => {
                eprintln!("sk3w3r: system trust store unavailable: {error}");
                None
            }
        },
    };

    let client_auth = match (configuration.client_cert(), configuration.client_key()) {
        (Some(cert), Some(key)) => match ClientAuth::load(cert, key) {
            Ok(auth) => Some(auth),
            Err(error) => {
                eprintln!("sk3w3r: mTLS credential load failed: {error}");
                return ExitCode::from(2);
            }
        },
        (None, None) => None,
        _ => {
            eprintln!("sk3w3r: --client-cert and --client-key must be supplied together");
            return ExitCode::from(2);
        }
    };

    let revocation_store = match RevocationStore::load_many(configuration.crls()) {
        Ok(store) => store,
        Err(error) => {
            eprintln!("sk3w3r: CRL load failed: {error}");
            return ExitCode::from(2);
        }
    };

    let mut ct_log_store = if let Some(list_url) = configuration.ct_log_list() {
        if !configuration.ct_logs().is_empty() || !configuration.ct_log_urls().is_empty() {
            eprintln!("sk3w3r: --ct-log-list cannot be combined with --ct-log/--ct-log-url");
            return ExitCode::from(2);
        }
        let uri = match HttpUri::parse(list_url) {
            Ok(uri) => uri,
            Err(error) => {
                eprintln!("sk3w3r: invalid CT log-list URL: {error}");
                return ExitCode::from(2);
            }
        };
        let Some(deadline) = Deadline::after(Duration::from_secs(configuration.timeout_secs()))
        else {
            eprintln!("sk3w3r: invalid CT log-list deadline");
            return ExitCode::from(2);
        };
        let body = match http::fetch_with_accept_auth(
            &uri,
            "application/json",
            trust_store.as_ref(),
            configuration.proxy(),
            configuration.allow_private(),
            deadline,
            client_auth.as_ref(),
        ) {
            Ok(body) => body,
            Err(error) => {
                eprintln!("sk3w3r: CT log-list fetch failed: {error}");
                return ExitCode::from(2);
            }
        };
        if body.len() > 8 * 1024 * 1024 {
            eprintln!("sk3w3r: CT log-list response exceeds 8 MiB");
            return ExitCode::from(2);
        }
        match CtLogStore::parse_log_list(&body) {
            Ok(store) => Some(store),
            Err(error) => {
                eprintln!("sk3w3r: CT log-list parse failed: {error}");
                return ExitCode::from(2);
            }
        }
    } else {
        match CtLogStore::load_many(configuration.ct_logs()) {
            Ok(store) => store,
            Err(error) => {
                eprintln!("sk3w3r: CT log load failed: {error}");
                return ExitCode::from(2);
            }
        }
    };
    if !configuration.ct_log_urls().is_empty() {
        let Some(store) = ct_log_store.as_mut() else {
            eprintln!("sk3w3r: --ct-log-url requires --ct-log");
            return ExitCode::from(2);
        };
        for url in configuration.ct_log_urls() {
            if sk3w3r::net::http::HttpUri::parse(url).is_err() {
                eprintln!("sk3w3r: invalid CT log URL: {url}");
                return ExitCode::from(2);
            }
        }
        if let Err(error) = store.set_urls(configuration.ct_log_urls()) {
            eprintln!("sk3w3r: CT log URL setup failed: {error}");
            return ExitCode::from(2);
        }
    }

    let ike_psk = match configuration.ike_psk_file() {
        Some(path) => match std::fs::read(path) {
            Ok(mut value) => {
                while value
                    .last()
                    .is_some_and(|byte| matches!(byte, b'\n' | b'\r'))
                {
                    value.pop();
                }
                if value.is_empty() || value.len() > 1_024 {
                    eprintln!("sk3w3r: IKE PSK file must contain 1..=1024 bytes");
                    return ExitCode::from(2);
                }
                Some(value)
            }
            Err(error) => {
                eprintln!("sk3w3r: {}: {error}", path.display());
                return ExitCode::from(2);
            }
        },
        None => None,
    };

    let targets = match build_targets(configuration) {
        Ok(targets) => targets,
        Err(error) => {
            eprintln!("sk3w3r: {error}");
            return ExitCode::from(2);
        }
    };

    let ech_config = match configuration.ech_config() {
        Some(path) => match std::fs::read(path) {
            Ok(value) if !value.is_empty() && value.len() <= 65_536 => {
                match sk3w3r::ech::EchConfigList::parse(&value) {
                    Ok(list) => Some(list),
                    Err(error) => {
                        eprintln!("sk3w3r: {}: {error}", path.display());
                        return ExitCode::from(2);
                    }
                }
            }
            Ok(_) => {
                eprintln!(
                    "sk3w3r: {}: ECH config must be 1..=65536 bytes",
                    path.display()
                );
                return ExitCode::from(2);
            }
            Err(error) => {
                eprintln!("sk3w3r: {}: {error}", path.display());
                return ExitCode::from(2);
            }
        },
        None => None,
    };

    let results = match scan_targets_with_client_auth(
        targets,
        configuration.probe(),
        configuration.allow_private(),
        Duration::from_secs(configuration.timeout_secs()),
        configuration.concurrency(),
        configuration.dns_name(),
        configuration.dnssec(),
        configuration.http_path(),
        trust_store.as_ref(),
        revocation_store.as_ref(),
        ct_log_store.as_ref(),
        configuration.required_policies(),
        ike_psk.as_deref(),
        configuration.ike_id(),
        configuration.proxy(),
        configuration.fetch_options(),
        configuration.dns_resolver(),
        ech_config.as_ref(),
        configuration.quic_version(),
        client_auth.as_ref(),
        configuration.ike_eap_tls(),
        configuration.ikev1_aggressive(),
        configuration.dtls13(),
    ) {
        Ok(results) => results,
        Err(error) => {
            eprintln!("sk3w3r: scan failed: {error}");
            return ExitCode::from(2);
        }
    };

    let mut failed = false;
    for result in &results {
        if let Err(error) = result.result() {
            failed = true;
            eprintln!("sk3w3r: {}: {error}", result.target());
        }
    }

    let policy = configuration.risk_policy();
    let year = risk::current_year();
    if let Some(path) = configuration.asset_graph() {
        let graph = AssetGraph::from_scan(&results, policy, year);
        let serialized =
            Redactor::from_scan(configuration.redact(), &results).apply(&graph.to_json());
        if let Err(error) = std::fs::write(path, serialized) {
            eprintln!("sk3w3r: cannot write asset graph: {error}");
            return ExitCode::from(2);
        }
    }
    let content = match configuration.format() {
        OutputFormat::Text => text::render(&results, policy, year),
        OutputFormat::Json => {
            cyclonedx::render_with_version(&results, configuration.cbom_version())
        }
        OutputFormat::Html => html::render(&results, policy, year),
        OutputFormat::Sarif => sarif::render(&results, policy, year),
        OutputFormat::Csv => csv::render(&results, policy, year),
        OutputFormat::Siem => siem::render(&results, policy, year),
        _ => String::new(),
    };
    let content = Redactor::from_scan(configuration.redact(), &results).apply(&content);
    if let Some(path) = configuration.output() {
        if let Err(error) = std::fs::write(path, &content) {
            eprintln!("sk3w3r: cannot write report: {error}");
            return ExitCode::from(2);
        }
    } else {
        print!("{content}");
    }

    if let Some(webhook) = configuration.webhook() {
        let uri = match HttpUri::parse(webhook) {
            Ok(uri) => uri,
            Err(error) => {
                eprintln!("sk3w3r: invalid webhook URL: {error}");
                return ExitCode::from(2);
            }
        };
        let total = Duration::from_secs(configuration.timeout_secs());
        let started = std::time::Instant::now();
        let mut attempt = 0_usize;
        let retries = configuration.webhook_retries();
        loop {
            let remaining = total.saturating_sub(started.elapsed());
            if remaining.is_zero() {
                eprintln!("sk3w3r: webhook delivery deadline expired");
                return ExitCode::from(2);
            }
            let Some(deadline) = Deadline::after(remaining) else {
                eprintln!("sk3w3r: invalid webhook deadline");
                return ExitCode::from(2);
            };
            match http::post_with_client_auth(
                &uri,
                content.as_bytes(),
                webhook_content_type(configuration.format()),
                trust_store.as_ref(),
                configuration.proxy(),
                configuration.allow_private(),
                deadline,
                client_auth.as_ref(),
            ) {
                Ok(_body) => break,
                Err(error) if attempt >= retries => {
                    eprintln!("sk3w3r: webhook delivery failed: {error}");
                    return ExitCode::from(2);
                }
                Err(error) => {
                    attempt = attempt.saturating_add(1);
                    let shift = u32::try_from(attempt.saturating_sub(1)).unwrap_or(0);
                    let backoff = configuration
                        .webhook_backoff_ms()
                        .saturating_mul(1_u64.checked_shl(shift).unwrap_or(u64::MAX));
                    let backoff = Duration::from_millis(backoff);
                    if backoff >= remaining {
                        eprintln!("sk3w3r: webhook delivery failed: {error}");
                        return ExitCode::from(2);
                    }
                    std::thread::sleep(backoff);
                }
            }
        }
    }

    if let Some(syslog) = configuration.syslog() {
        if let Err(error) = send_syslog(
            syslog,
            &results,
            policy,
            year,
            configuration.allow_private(),
            configuration.timeout_secs(),
        ) {
            eprintln!("sk3w3r: {error}");
            return ExitCode::from(2);
        }
    }

    if failed {
        return ExitCode::from(2);
    }
    if let Some(threshold) = configuration.fail_on() {
        let mut triggered = false;
        for result in &results {
            let findings = match result.result() {
                Ok(ScanObservation::Tls(probe)) => {
                    risk::evaluate(probe, policy, year).findings().to_vec()
                }
                Ok(ScanObservation::Ssh(probe)) => {
                    risk::evaluate_ssh(probe, policy, year).findings().to_vec()
                }
                Ok(ScanObservation::Dns(probe)) => {
                    risk::evaluate_dns(probe, policy, year).findings().to_vec()
                }
                Ok(ScanObservation::Ike(probe)) => {
                    risk::evaluate_ike(probe, policy, year).findings().to_vec()
                }
                Ok(ScanObservation::Dtls(probe)) => {
                    risk::evaluate_dtls(probe, policy, year).findings().to_vec()
                }
                Ok(ScanObservation::Quic(probe)) => {
                    risk::evaluate_quic(probe, policy, year).findings().to_vec()
                }
                Ok(ScanObservation::Service(probe)) => risk::evaluate_service(probe, policy, year)
                    .findings()
                    .to_vec(),
                Ok(_) | Err(_) => continue,
            };
            if findings
                .iter()
                .any(|finding| finding.severity().meets(threshold))
            {
                triggered = true;
                break;
            }
        }
        if triggered {
            eprintln!("sk3w3r: findings meet the --fail-on threshold");
            return ExitCode::from(1);
        }
    }
    ExitCode::SUCCESS
}

#[allow(clippy::too_many_lines)] // Offline certificate audit orchestration.
fn run_certificates(configuration: &Cli) -> ExitCode {
    let format = configuration.format();
    if !matches!(format, OutputFormat::Text | OutputFormat::Json) {
        eprintln!("sk3w3r: certificate mode supports --format text|json");
        return ExitCode::from(2);
    }
    let trust_store = match configuration.ca_bundle() {
        Some(path) => match TrustStore::load(path) {
            Ok(store) => Some(store),
            Err(error) => {
                eprintln!("sk3w3r: {}: {error}", path.display());
                return ExitCode::from(2);
            }
        },
        None => None,
    };
    let revocation_store = match RevocationStore::load_many(configuration.crls()) {
        Ok(store) => store,
        Err(error) => {
            eprintln!("sk3w3r: cannot load CRLs: {error}");
            return ExitCode::from(2);
        }
    };
    let mut results = Vec::new();
    for path in configuration.cert_files() {
        let metadata = match std::fs::metadata(path) {
            Ok(metadata) => metadata,
            Err(error) => {
                eprintln!("sk3w3r: {}: {error}", path.display());
                return ExitCode::from(2);
            }
        };
        if metadata.len() > 16 * 1024 * 1024 {
            eprintln!(
                "sk3w3r: {}: certificate file exceeds 16 MiB",
                path.display()
            );
            return ExitCode::from(2);
        }
        let data = match std::fs::read(path) {
            Ok(data) => data,
            Err(error) => {
                eprintln!("sk3w3r: {}: {error}", path.display());
                return ExitCode::from(2);
            }
        };
        let ders = match sk3w3r::pki::parse_certificate_bundle(&data) {
            Ok(ders) => ders,
            Err(error) => {
                eprintln!("sk3w3r: {}: {error}", path.display());
                return ExitCode::from(2);
            }
        };
        let references: Vec<&[u8]> = ders.iter().map(Vec::as_slice).collect();
        let certificates = match sk3w3r::probe::summarize_certificate_chain_ders(&references) {
            Ok(certificates) => certificates,
            Err(error) => {
                eprintln!("sk3w3r: {}: {error}", path.display());
                return ExitCode::from(2);
            }
        };
        let revocation = revocation_store
            .as_ref()
            .map_or(RevocationStatus::NotConfigured, |store| {
                store.check(&certificates)
            });
        let trusted = trust_store.as_ref().map(|store| {
            let chain: Vec<&[u8]> = certificates
                .iter()
                .map(sk3w3r::probe::CertificateSummary::der)
                .collect();
            store.is_trusted(&chain)
        });
        let risk = risk::evaluate_local_certificates(
            &certificates,
            configuration.risk_policy(),
            risk::current_year(),
            configuration.required_policies(),
        )
        .with_revocation(revocation)
        .with_trust(trusted);
        results.push(LocalCertificateResult::new(
            path.clone(),
            certificates,
            risk,
            revocation,
            trusted,
        ));
    }
    let content = match format {
        OutputFormat::Text => cert::render_text(&results),
        OutputFormat::Json => cert::render_json_report(&results),
        _ => String::new(),
    };
    if let Some(path) = configuration.output() {
        if let Err(error) = std::fs::write(path, content) {
            eprintln!("sk3w3r: cannot write report: {error}");
            return ExitCode::from(2);
        }
    } else {
        print!("{content}");
    }
    if let Some(threshold) = configuration.fail_on() {
        if results.iter().any(|result| {
            result
                .risk()
                .findings()
                .iter()
                .any(|finding| finding.severity().meets(threshold))
        }) {
            eprintln!("sk3w3r: findings meet the --fail-on threshold");
            return ExitCode::from(1);
        }
    }
    ExitCode::SUCCESS
}

fn run_standards_list(configuration: &Cli) -> ExitCode {
    let format = configuration.format();
    if !matches!(format, OutputFormat::Text | OutputFormat::Json) {
        eprintln!("sk3w3r: standards list supports --format text|json");
        return ExitCode::from(2);
    }
    let content = standards::render_registry(format == OutputFormat::Json);
    if let Some(path) = configuration.output() {
        if let Err(error) = std::fs::write(path, content) {
            eprintln!("sk3w3r: cannot write output: {error}");
            return ExitCode::from(2);
        }
    } else {
        print!("{content}");
    }
    ExitCode::SUCCESS
}

fn run_registry_check() -> ExitCode {
    let set = match RegistrySet::load() {
        Ok(set) => set,
        Err(error) => {
            eprintln!("sk3w3r: registry check failed: {error}");
            return ExitCode::from(2);
        }
    };
    if let Err(error) = set.validate() {
        eprintln!("sk3w3r: registry check failed: {error}");
        return ExitCode::from(2);
    }
    println!(
        "registries ok version={} registries={} rows={} open={}",
        sk3w3r::registry::REGISTRY_VERSION,
        set.registries().len(),
        set.total_rows(),
        set.open_rows()
    );
    ExitCode::SUCCESS
}

fn run_registries(configuration: &Cli) -> ExitCode {
    let format = configuration.format();
    if !matches!(format, OutputFormat::Text | OutputFormat::Json) {
        eprintln!("sk3w3r: registry mode supports --format text|json");
        return ExitCode::from(2);
    }
    let set = match RegistrySet::load() {
        Ok(set) => set,
        Err(error) => {
            eprintln!("sk3w3r: registry load failed: {error}");
            return ExitCode::from(2);
        }
    };
    let content = match format {
        OutputFormat::Text => render_registry_text(&set),
        OutputFormat::Json => render_registry_json(&set),
        _ => String::new(),
    };
    if let Some(path) = configuration.output() {
        if let Err(error) = std::fs::write(path, content) {
            eprintln!("sk3w3r: cannot write report: {error}");
            return ExitCode::from(2);
        }
    } else {
        print!("{content}");
    }
    ExitCode::SUCCESS
}

fn build_targets(configuration: &Cli) -> Result<Vec<sk3w3r::endpoint::Target>, String> {
    let mut targets = configuration.targets().to_vec();
    for path in configuration.target_files() {
        let mut file_targets = targets::read_target_file(path, configuration.protocol_override())
            .map_err(|error| format!("{}: {error}", path.display()))?;
        targets.append(&mut file_targets);
    }
    if !configuration.ports().is_empty() {
        let mut expanded = Vec::new();
        for target in &targets {
            for &port in configuration.ports() {
                let mut target = target.clone().with_port(port);
                if let Some(protocol) = configuration.protocol_override() {
                    target = target.with_protocol(protocol);
                }
                if expanded.len() >= MAX_TARGETS {
                    return Err("too many targets".to_owned());
                }
                expanded.push(target);
            }
        }
        targets = expanded;
    }
    for cidr in configuration.cidrs() {
        let mut cidr_targets = targets::expand_cidr(
            cidr,
            configuration.ports(),
            configuration.protocol_override(),
        )
        .map_err(|error| format!("{cidr}: {error}"))?;
        if targets.len().saturating_add(cidr_targets.len()) > MAX_TARGETS {
            return Err("too many targets".to_owned());
        }
        targets.append(&mut cidr_targets);
    }
    if targets.is_empty() {
        return Err("no targets supplied".to_owned());
    }
    if targets.len() > MAX_TARGETS {
        return Err("too many targets".to_owned());
    }
    Ok(targets)
}

#[allow(clippy::too_many_lines)] // One PEM mode dispatch with explicit option checks.
fn run_deb_signature_audit(configuration: &Cli) -> ExitCode {
    let format = configuration.format();
    if !matches!(format, OutputFormat::Text | OutputFormat::Json) {
        eprintln!("sk3w3r: DEB-signature mode supports --format text|json");
        return ExitCode::from(2);
    }
    let Some(key_path) = configuration.deb_key_file() else {
        eprintln!("sk3w3r: --deb-key-file is required");
        return ExitCode::from(2);
    };
    let key_metadata = match std::fs::metadata(key_path) {
        Ok(metadata) => metadata,
        Err(error) => {
            eprintln!("sk3w3r: {}: {error}", key_path.display());
            return ExitCode::from(2);
        }
    };
    if key_metadata.len() > MAX_OPENPGP_FILE_BYTES {
        eprintln!("sk3w3r: {}: key file is too large", key_path.display());
        return ExitCode::from(2);
    }
    let key_data = match std::fs::read(key_path) {
        Ok(data) => data,
        Err(error) => {
            eprintln!("sk3w3r: {}: {error}", key_path.display());
            return ExitCode::from(2);
        }
    };
    let mut results = Vec::new();
    for path in configuration.deb_signature_files() {
        let metadata = match std::fs::metadata(path) {
            Ok(metadata) => metadata,
            Err(error) => {
                eprintln!("sk3w3r: {}: {error}", path.display());
                return ExitCode::from(2);
            }
        };
        if metadata.len() > u64::try_from(MAX_DEB_FILE_BYTES).unwrap_or(u64::MAX) {
            eprintln!("sk3w3r: {}: DEB is too large", path.display());
            return ExitCode::from(2);
        }
        let data = match std::fs::read(path) {
            Ok(data) => data,
            Err(error) => {
                eprintln!("sk3w3r: {}: {error}", path.display());
                return ExitCode::from(2);
            }
        };
        let audit = match verify_deb_signature(&data, &key_data) {
            Ok(audit) => audit,
            Err(error) => {
                eprintln!("sk3w3r: {}: {error}", path.display());
                return ExitCode::from(2);
            }
        };
        results.push(DebFileResult::new(path.clone(), audit));
    }
    let content = match format {
        OutputFormat::Text => deb_report::render_text(&results),
        OutputFormat::Json => deb_report::render_json_report(&results),
        _ => String::new(),
    };
    if let Some(path) = configuration.output() {
        if let Err(error) = std::fs::write(path, content) {
            eprintln!("sk3w3r: cannot write report: {error}");
            return ExitCode::from(2);
        }
    } else {
        print!("{content}");
    }
    if let Some(threshold) = configuration.fail_on() {
        if results.iter().any(|result| {
            result
                .audit()
                .findings()
                .iter()
                .any(|finding| finding.severity().meets(threshold))
        }) {
            eprintln!("sk3w3r: findings meet the --fail-on threshold");
            return ExitCode::from(1);
        }
    }
    ExitCode::SUCCESS
}

fn run_apk_signature_audit(configuration: &Cli) -> ExitCode {
    let format = configuration.format();
    if !matches!(format, OutputFormat::Text | OutputFormat::Json) {
        eprintln!("sk3w3r: APK-signature mode supports --format text|json");
        return ExitCode::from(2);
    }
    let mut results = Vec::new();
    for path in configuration.apk_signature_files() {
        let metadata = match std::fs::metadata(path) {
            Ok(metadata) => metadata,
            Err(error) => {
                eprintln!("sk3w3r: {}: {error}", path.display());
                return ExitCode::from(2);
            }
        };
        if metadata.len() > u64::try_from(MAX_APK_FILE_BYTES).unwrap_or(u64::MAX) {
            eprintln!("sk3w3r: {}: APK is too large", path.display());
            return ExitCode::from(2);
        }
        let data = match std::fs::read(path) {
            Ok(data) => data,
            Err(error) => {
                eprintln!("sk3w3r: {}: {error}", path.display());
                return ExitCode::from(2);
            }
        };
        let audit = match verify_apk_signature(&data) {
            Ok(audit) => audit,
            Err(error) => {
                eprintln!("sk3w3r: {}: {error}", path.display());
                return ExitCode::from(2);
            }
        };
        results.push(ApkFileResult::new(path.clone(), audit));
    }
    let content = match format {
        OutputFormat::Text => apk_report::render_text(&results),
        OutputFormat::Json => apk_report::render_json_report(&results),
        _ => String::new(),
    };
    if let Some(path) = configuration.output() {
        if let Err(error) = std::fs::write(path, content) {
            eprintln!("sk3w3r: cannot write report: {error}");
            return ExitCode::from(2);
        }
    } else {
        print!("{content}");
    }
    if let Some(threshold) = configuration.fail_on() {
        if results.iter().any(|result| {
            result
                .audit()
                .findings()
                .iter()
                .any(|finding| finding.severity().meets(threshold))
        }) {
            eprintln!("sk3w3r: findings meet the --fail-on threshold");
            return ExitCode::from(1);
        }
    }
    ExitCode::SUCCESS
}

fn run_rpm_signature_audit(configuration: &Cli) -> ExitCode {
    let format = configuration.format();
    if !matches!(format, OutputFormat::Text | OutputFormat::Json) {
        eprintln!("sk3w3r: RPM-signature mode supports --format text|json");
        return ExitCode::from(2);
    }
    let Some(key_path) = configuration.rpm_key_file() else {
        eprintln!("sk3w3r: --rpm-key-file is required");
        return ExitCode::from(2);
    };
    let key_metadata = match std::fs::metadata(key_path) {
        Ok(metadata) => metadata,
        Err(error) => {
            eprintln!("sk3w3r: {}: {error}", key_path.display());
            return ExitCode::from(2);
        }
    };
    if key_metadata.len() > MAX_OPENPGP_FILE_BYTES {
        eprintln!("sk3w3r: {}: key file is too large", key_path.display());
        return ExitCode::from(2);
    }
    let key_data = match std::fs::read(key_path) {
        Ok(data) => data,
        Err(error) => {
            eprintln!("sk3w3r: {}: {error}", key_path.display());
            return ExitCode::from(2);
        }
    };
    let mut results = Vec::new();
    for path in configuration.rpm_signature_files() {
        let metadata = match std::fs::metadata(path) {
            Ok(metadata) => metadata,
            Err(error) => {
                eprintln!("sk3w3r: {}: {error}", path.display());
                return ExitCode::from(2);
            }
        };
        if metadata.len() > u64::try_from(MAX_RPM_FILE_BYTES).unwrap_or(u64::MAX) {
            eprintln!("sk3w3r: {}: RPM is too large", path.display());
            return ExitCode::from(2);
        }
        let data = match std::fs::read(path) {
            Ok(data) => data,
            Err(error) => {
                eprintln!("sk3w3r: {}: {error}", path.display());
                return ExitCode::from(2);
            }
        };
        let audit = match verify_rpm_signature(&data, &key_data) {
            Ok(audit) => audit,
            Err(error) => {
                eprintln!("sk3w3r: {}: {error}", path.display());
                return ExitCode::from(2);
            }
        };
        results.push(RpmFileResult::new(path.clone(), audit));
    }
    let content = match format {
        OutputFormat::Text => rpm_report::render_text(&results),
        OutputFormat::Json => rpm_report::render_json_report(&results),
        _ => String::new(),
    };
    if let Some(path) = configuration.output() {
        if let Err(error) = std::fs::write(path, content) {
            eprintln!("sk3w3r: cannot write report: {error}");
            return ExitCode::from(2);
        }
    } else {
        print!("{content}");
    }
    if let Some(threshold) = configuration.fail_on() {
        if results.iter().any(|result| {
            result
                .audit()
                .findings()
                .iter()
                .any(|finding| finding.severity().meets(threshold))
        }) {
            eprintln!("sk3w3r: findings meet the --fail-on threshold");
            return ExitCode::from(1);
        }
    }
    ExitCode::SUCCESS
}

fn run_apple_signature_audit(configuration: &Cli) -> ExitCode {
    let format = configuration.format();
    if !matches!(format, OutputFormat::Text | OutputFormat::Json) {
        eprintln!("sk3w3r: Apple-signature mode supports --format text|json");
        return ExitCode::from(2);
    }
    let mut results = Vec::new();
    for path in configuration.apple_signature_files() {
        let metadata = match std::fs::metadata(path) {
            Ok(metadata) => metadata,
            Err(error) => {
                eprintln!("sk3w3r: {}: {error}", path.display());
                return ExitCode::from(2);
            }
        };
        if metadata.len() > u64::try_from(MAX_APPLE_FILE_BYTES).unwrap_or(u64::MAX) {
            eprintln!("sk3w3r: {}: Mach-O is too large", path.display());
            return ExitCode::from(2);
        }
        let data = match std::fs::read(path) {
            Ok(data) => data,
            Err(error) => {
                eprintln!("sk3w3r: {}: {error}", path.display());
                return ExitCode::from(2);
            }
        };
        let audit = match verify_apple_signature(&data) {
            Ok(audit) => audit,
            Err(error) => {
                eprintln!("sk3w3r: {}: {error}", path.display());
                return ExitCode::from(2);
            }
        };
        results.push(AppleFileResult::new(path.clone(), audit));
    }
    let content = match format {
        OutputFormat::Text => apple_report::render_text(&results),
        OutputFormat::Json => apple_report::render_json_report(&results),
        _ => String::new(),
    };
    if let Some(path) = configuration.output() {
        if let Err(error) = std::fs::write(path, content) {
            eprintln!("sk3w3r: cannot write report: {error}");
            return ExitCode::from(2);
        }
    } else {
        print!("{content}");
    }
    if let Some(threshold) = configuration.fail_on() {
        if results.iter().any(|result| {
            result
                .audit()
                .findings()
                .iter()
                .any(|finding| finding.severity().meets(threshold))
        }) {
            eprintln!("sk3w3r: findings meet the --fail-on threshold");
            return ExitCode::from(1);
        }
    }
    ExitCode::SUCCESS
}

fn run_authenticode_audit(configuration: &Cli) -> ExitCode {
    let format = configuration.format();
    if !matches!(format, OutputFormat::Text | OutputFormat::Json) {
        eprintln!("sk3w3r: Authenticode mode supports --format text|json");
        return ExitCode::from(2);
    }
    let mut results = Vec::new();
    for path in configuration.authenticode_files() {
        let metadata = match std::fs::metadata(path) {
            Ok(metadata) => metadata,
            Err(error) => {
                eprintln!("sk3w3r: {}: {error}", path.display());
                return ExitCode::from(2);
            }
        };
        if metadata.len() > u64::try_from(MAX_AUTHENTICODE_FILE_BYTES).unwrap_or(u64::MAX) {
            eprintln!("sk3w3r: {}: PE is too large", path.display());
            return ExitCode::from(2);
        }
        let data = match std::fs::read(path) {
            Ok(data) => data,
            Err(error) => {
                eprintln!("sk3w3r: {}: {error}", path.display());
                return ExitCode::from(2);
            }
        };
        let audit = match verify_authenticode(&data) {
            Ok(audit) => audit,
            Err(error) => {
                eprintln!("sk3w3r: {}: {error}", path.display());
                return ExitCode::from(2);
            }
        };
        results.push(AuthenticodeFileResult::new(path.clone(), audit));
    }
    let content = match format {
        OutputFormat::Text => authenticode_report::render_text(&results),
        OutputFormat::Json => authenticode_report::render_json_report(&results),
        _ => String::new(),
    };
    if let Some(path) = configuration.output() {
        if let Err(error) = std::fs::write(path, content) {
            eprintln!("sk3w3r: cannot write report: {error}");
            return ExitCode::from(2);
        }
    } else {
        print!("{content}");
    }
    if let Some(threshold) = configuration.fail_on() {
        if results.iter().any(|result| {
            result
                .audit()
                .findings()
                .iter()
                .any(|finding| finding.severity().meets(threshold))
        }) {
            eprintln!("sk3w3r: findings meet the --fail-on threshold");
            return ExitCode::from(1);
        }
    }
    ExitCode::SUCCESS
}

fn run_binary_audit(configuration: &Cli) -> ExitCode {
    let format = configuration.format();
    if !matches!(format, OutputFormat::Text | OutputFormat::Json) {
        eprintln!("sk3w3r: binary mode supports --format text|json");
        return ExitCode::from(2);
    }
    let mut results = Vec::new();
    for path in configuration.binary_files() {
        let metadata = match std::fs::metadata(path) {
            Ok(metadata) => metadata,
            Err(error) => {
                eprintln!("sk3w3r: {}: {error}", path.display());
                return ExitCode::from(2);
            }
        };
        if metadata.len() > u64::try_from(MAX_BINARY_FILE_BYTES).unwrap_or(u64::MAX) {
            eprintln!("sk3w3r: {}: binary artifact is too large", path.display());
            return ExitCode::from(2);
        }
        let data = match std::fs::read(path) {
            Ok(data) => data,
            Err(error) => {
                eprintln!("sk3w3r: {}: {error}", path.display());
                return ExitCode::from(2);
            }
        };
        let audit = match audit_binary(&data) {
            Ok(audit) => audit,
            Err(error) => {
                eprintln!("sk3w3r: {}: {error}", path.display());
                return ExitCode::from(2);
            }
        };
        results.push(BinaryFileResult::new(path.clone(), audit));
    }
    let content = match format {
        OutputFormat::Text => binary_report::render_text(&results),
        OutputFormat::Json => binary_report::render_json_report(&results),
        _ => String::new(),
    };
    if let Some(path) = configuration.output() {
        if let Err(error) = std::fs::write(path, content) {
            eprintln!("sk3w3r: cannot write report: {error}");
            return ExitCode::from(2);
        }
    } else {
        print!("{content}");
    }
    if let Some(threshold) = configuration.fail_on() {
        if results.iter().any(|result| {
            result
                .audit()
                .findings()
                .iter()
                .any(|finding| finding.severity().meets(threshold))
        }) {
            eprintln!("sk3w3r: findings meet the --fail-on threshold");
            return ExitCode::from(1);
        }
    }
    ExitCode::SUCCESS
}

fn run_package_audit(configuration: &Cli) -> ExitCode {
    let format = configuration.format();
    if !matches!(format, OutputFormat::Text | OutputFormat::Json) {
        eprintln!("sk3w3r: package mode supports --format text|json");
        return ExitCode::from(2);
    }
    let mut results = Vec::new();
    for path in configuration.package_files() {
        let metadata = match std::fs::metadata(path) {
            Ok(metadata) => metadata,
            Err(error) => {
                eprintln!("sk3w3r: {}: {error}", path.display());
                return ExitCode::from(2);
            }
        };
        if metadata.len() > u64::try_from(MAX_PACKAGE_FILE_BYTES).unwrap_or(u64::MAX) {
            eprintln!("sk3w3r: {}: package archive is too large", path.display());
            return ExitCode::from(2);
        }
        let data = match std::fs::read(path) {
            Ok(data) => data,
            Err(error) => {
                eprintln!("sk3w3r: {}: {error}", path.display());
                return ExitCode::from(2);
            }
        };
        let audit = match audit_package(&data) {
            Ok(audit) => audit,
            Err(error) => {
                eprintln!("sk3w3r: {}: {error}", path.display());
                return ExitCode::from(2);
            }
        };
        results.push(PackageFileResult::new(path.clone(), audit));
    }
    let content = match format {
        OutputFormat::Text => package_report::render_text(&results),
        OutputFormat::Json => package_report::render_json_report(&results),
        _ => String::new(),
    };
    if let Some(path) = configuration.output() {
        if let Err(error) = std::fs::write(path, content) {
            eprintln!("sk3w3r: cannot write report: {error}");
            return ExitCode::from(2);
        }
    } else {
        print!("{content}");
    }
    if let Some(threshold) = configuration.fail_on() {
        if results.iter().any(|result| {
            result
                .audit()
                .findings()
                .iter()
                .any(|finding| finding.severity().meets(threshold))
        }) {
            eprintln!("sk3w3r: findings meet the --fail-on threshold");
            return ExitCode::from(1);
        }
    }
    ExitCode::SUCCESS
}

fn run_frame_audit(configuration: &Cli) -> ExitCode {
    let format = configuration.format();
    if !matches!(format, OutputFormat::Text | OutputFormat::Json) {
        eprintln!("sk3w3r: frame mode supports --format text|json");
        return ExitCode::from(2);
    }
    let mut results = Vec::new();
    for path in configuration.frame_files() {
        let metadata = match std::fs::metadata(path) {
            Ok(metadata) => metadata,
            Err(error) => {
                eprintln!("sk3w3r: {}: {error}", path.display());
                return ExitCode::from(2);
            }
        };
        if metadata.len() > u64::try_from(MAX_FRAME_FILE_BYTES).unwrap_or(u64::MAX) {
            eprintln!("sk3w3r: {}: frame log is too large", path.display());
            return ExitCode::from(2);
        }
        let data = match std::fs::read(path) {
            Ok(data) => data,
            Err(error) => {
                eprintln!("sk3w3r: {}: {error}", path.display());
                return ExitCode::from(2);
            }
        };
        let audit = match audit_frames(&data) {
            Ok(audit) => audit,
            Err(error) => {
                eprintln!("sk3w3r: {}: {error}", path.display());
                return ExitCode::from(2);
            }
        };
        results.push(FrameFileResult::new(path.clone(), audit));
    }
    let content = match format {
        OutputFormat::Text => frame_report::render_text(&results),
        OutputFormat::Json => frame_report::render_json_report(&results),
        _ => String::new(),
    };
    if let Some(path) = configuration.output() {
        if let Err(error) = std::fs::write(path, content) {
            eprintln!("sk3w3r: cannot write report: {error}");
            return ExitCode::from(2);
        }
    } else {
        print!("{content}");
    }
    if let Some(threshold) = configuration.fail_on() {
        if results.iter().any(|result| {
            result
                .audit()
                .findings()
                .iter()
                .any(|finding| finding.severity().meets(threshold))
        }) {
            eprintln!("sk3w3r: findings meet the --fail-on threshold");
            return ExitCode::from(1);
        }
    }
    ExitCode::SUCCESS
}

fn run_ble_audit(configuration: &Cli) -> ExitCode {
    let format = configuration.format();
    if !matches!(format, OutputFormat::Text | OutputFormat::Json) {
        eprintln!("sk3w3r: BLE mode supports --format text|json");
        return ExitCode::from(2);
    }
    let mut results = Vec::new();
    for path in configuration.ble_files() {
        let metadata = match std::fs::metadata(path) {
            Ok(metadata) => metadata,
            Err(error) => {
                eprintln!("sk3w3r: {}: {error}", path.display());
                return ExitCode::from(2);
            }
        };
        if metadata.len() > u64::try_from(MAX_BLE_FILE_BYTES).unwrap_or(u64::MAX) {
            eprintln!("sk3w3r: {}: BLE log is too large", path.display());
            return ExitCode::from(2);
        }
        let data = match std::fs::read(path) {
            Ok(data) => data,
            Err(error) => {
                eprintln!("sk3w3r: {}: {error}", path.display());
                return ExitCode::from(2);
            }
        };
        let audit = match audit_ble_capture(&data) {
            Ok(audit) => audit,
            Err(error) => {
                eprintln!("sk3w3r: {}: {error}", path.display());
                return ExitCode::from(2);
            }
        };
        results.push(BleFileResult::new(path.clone(), audit));
    }
    let content = match format {
        OutputFormat::Text => ble_report::render_text(&results),
        OutputFormat::Json => ble_report::render_json_report(&results),
        _ => String::new(),
    };
    write_output(configuration, &content)
}

fn run_nfc_audit(configuration: &Cli) -> ExitCode {
    let format = configuration.format();
    if !matches!(format, OutputFormat::Text | OutputFormat::Json) {
        eprintln!("sk3w3r: NFC mode supports --format text|json");
        return ExitCode::from(2);
    }
    let mut results = Vec::new();
    for path in configuration.nfc_files() {
        let metadata = match std::fs::metadata(path) {
            Ok(metadata) => metadata,
            Err(error) => {
                eprintln!("sk3w3r: {}: {error}", path.display());
                return ExitCode::from(2);
            }
        };
        if metadata.len() > u64::try_from(MAX_NFC_FILE_BYTES).unwrap_or(u64::MAX) {
            eprintln!("sk3w3r: {}: NFC log is too large", path.display());
            return ExitCode::from(2);
        }
        let data = match std::fs::read(path) {
            Ok(data) => data,
            Err(error) => {
                eprintln!("sk3w3r: {}: {error}", path.display());
                return ExitCode::from(2);
            }
        };
        let audit = match audit_nfc_capture(&data) {
            Ok(audit) => audit,
            Err(error) => {
                eprintln!("sk3w3r: {}: {error}", path.display());
                return ExitCode::from(2);
            }
        };
        results.push(NfcFileResult::new(path.clone(), audit));
    }
    let content = match format {
        OutputFormat::Text => nfc_report::render_text(&results),
        OutputFormat::Json => nfc_report::render_json_report(&results),
        _ => String::new(),
    };
    write_output(configuration, &content)
}

fn write_output(configuration: &Cli, content: &str) -> ExitCode {
    if let Some(path) = configuration.output() {
        if let Err(error) = std::fs::write(path, content) {
            eprintln!("sk3w3r: cannot write report: {error}");
            return ExitCode::from(2);
        }
    } else {
        print!("{content}");
    }
    ExitCode::SUCCESS
}

fn run_zigbee_audit(configuration: &Cli) -> ExitCode {
    let format = configuration.format();
    if !matches!(format, OutputFormat::Text | OutputFormat::Json) {
        eprintln!("sk3w3r: Zigbee mode supports --format text|json");
        return ExitCode::from(2);
    }
    let mut results = Vec::new();
    for path in configuration.zigbee_files() {
        let metadata = match std::fs::metadata(path) {
            Ok(metadata) => metadata,
            Err(error) => {
                eprintln!("sk3w3r: {}: {error}", path.display());
                return ExitCode::from(2);
            }
        };
        if metadata.len() > u64::try_from(MAX_ZIGBEE_FILE_BYTES).unwrap_or(u64::MAX) {
            eprintln!("sk3w3r: {}: Zigbee log is too large", path.display());
            return ExitCode::from(2);
        }
        let data = match std::fs::read(path) {
            Ok(data) => data,
            Err(error) => {
                eprintln!("sk3w3r: {}: {error}", path.display());
                return ExitCode::from(2);
            }
        };
        let audit = match audit_zigbee_capture(&data) {
            Ok(audit) => audit,
            Err(error) => {
                eprintln!("sk3w3r: {}: {error}", path.display());
                return ExitCode::from(2);
            }
        };
        results.push(ZigbeeFileResult::new(path.clone(), audit));
    }
    let content = match format {
        OutputFormat::Text => zigbee_report::render_text(&results),
        OutputFormat::Json => zigbee_report::render_json_report(&results),
        _ => String::new(),
    };
    write_output(configuration, &content)
}

fn run_serial_audit(configuration: &Cli) -> ExitCode {
    let format = configuration.format();
    if !matches!(format, OutputFormat::Text | OutputFormat::Json) {
        eprintln!("sk3w3r: serial mode supports --format text|json");
        return ExitCode::from(2);
    }
    let mut results = Vec::new();
    for path in configuration.serial_files() {
        let metadata = match std::fs::metadata(path) {
            Ok(metadata) => metadata,
            Err(error) => {
                eprintln!("sk3w3r: {}: {error}", path.display());
                return ExitCode::from(2);
            }
        };
        if metadata.len() > u64::try_from(MAX_SERIAL_FILE_BYTES).unwrap_or(u64::MAX) {
            eprintln!(
                "sk3w3r: {}: serial capture exceeds {} MiB",
                path.display(),
                MAX_SERIAL_FILE_BYTES / (1024 * 1024)
            );
            return ExitCode::from(2);
        }
        let data = match std::fs::read(path) {
            Ok(data) => data,
            Err(error) => {
                eprintln!("sk3w3r: {}: {error}", path.display());
                return ExitCode::from(2);
            }
        };
        let audit = match audit_serial_capture(&data) {
            Ok(audit) => audit,
            Err(error) => {
                eprintln!("sk3w3r: {}: {error}", path.display());
                return ExitCode::from(2);
            }
        };
        results.push(SerialFileResult::new(path.clone(), audit));
    }
    let content = match format {
        OutputFormat::Text => serial_report::render_text(&results),
        OutputFormat::Json => serial_report::render_json_report(&results),
        _ => String::new(),
    };
    if let Some(path) = configuration.output() {
        if let Err(error) = std::fs::write(path, content) {
            eprintln!("sk3w3r: cannot write report: {error}");
            return ExitCode::from(2);
        }
    } else {
        print!("{content}");
    }
    if let Some(threshold) = configuration.fail_on() {
        if results.iter().any(|result| {
            result
                .audit()
                .findings()
                .iter()
                .any(|finding| finding.severity().meets(threshold))
        }) {
            eprintln!("sk3w3r: findings meet the --fail-on threshold");
            return ExitCode::from(1);
        }
    }
    ExitCode::SUCCESS
}

fn run_can_audit(configuration: &Cli) -> ExitCode {
    let format = configuration.format();
    if !matches!(format, OutputFormat::Text | OutputFormat::Json) {
        eprintln!("sk3w3r: CAN mode supports --format text|json");
        return ExitCode::from(2);
    }
    let mut results = Vec::new();
    for path in configuration.can_files() {
        let metadata = match std::fs::metadata(path) {
            Ok(metadata) => metadata,
            Err(error) => {
                eprintln!("sk3w3r: {}: {error}", path.display());
                return ExitCode::from(2);
            }
        };
        if metadata.len() > u64::try_from(MAX_CAN_FILE_BYTES).unwrap_or(u64::MAX) {
            eprintln!(
                "sk3w3r: {}: CAN capture exceeds {} MiB",
                path.display(),
                MAX_CAN_FILE_BYTES / (1024 * 1024)
            );
            return ExitCode::from(2);
        }
        let data = match std::fs::read(path) {
            Ok(data) => data,
            Err(error) => {
                eprintln!("sk3w3r: {}: {error}", path.display());
                return ExitCode::from(2);
            }
        };
        let audit = match audit_can_capture(&data) {
            Ok(audit) => audit,
            Err(error) => {
                eprintln!("sk3w3r: {}: {error}", path.display());
                return ExitCode::from(2);
            }
        };
        results.push(CanFileResult::new(path.clone(), audit));
    }
    let content = match format {
        OutputFormat::Text => can_report::render_text(&results),
        OutputFormat::Json => can_report::render_json_report(&results),
        _ => String::new(),
    };
    if let Some(path) = configuration.output() {
        if let Err(error) = std::fs::write(path, content) {
            eprintln!("sk3w3r: cannot write report: {error}");
            return ExitCode::from(2);
        }
    } else {
        print!("{content}");
    }
    ExitCode::SUCCESS
}

fn run_pem_audit(configuration: &Cli) -> ExitCode {
    let format = configuration.format();
    if !matches!(format, OutputFormat::Text | OutputFormat::Json) {
        eprintln!("sk3w3r: PEM mode supports --format text|json");
        return ExitCode::from(2);
    }
    if !configuration.crls().is_empty()
        || configuration.fetch_crl()
        || configuration.fetch_aia()
        || configuration.fetch_ocsp()
        || configuration.ca_bundle().is_some()
        || !configuration.required_policies().is_empty()
        || !configuration.ct_logs().is_empty()
        || !configuration.ct_log_urls().is_empty()
        || configuration.ct_log_list().is_some()
    {
        eprintln!(
            "sk3w3r: PEM mode only classifies blocks; use --cert-file or --csr-file for validation"
        );
        return ExitCode::from(2);
    }
    let mut results = Vec::new();
    for path in configuration.pem_files() {
        let metadata = match std::fs::metadata(path) {
            Ok(metadata) => metadata,
            Err(error) => {
                eprintln!("sk3w3r: {}: {error}", path.display());
                return ExitCode::from(2);
            }
        };
        if metadata.len() > u64::try_from(MAX_PEM_FILE_BYTES).unwrap_or(u64::MAX) {
            eprintln!(
                "sk3w3r: {}: PEM file exceeds {} MiB",
                path.display(),
                MAX_PEM_FILE_BYTES / (1024 * 1024)
            );
            return ExitCode::from(2);
        }
        let data = match std::fs::read(path) {
            Ok(data) => data,
            Err(error) => {
                eprintln!("sk3w3r: {}: {error}", path.display());
                return ExitCode::from(2);
            }
        };
        let audit = match audit_pem(&data) {
            Ok(audit) => audit,
            Err(error) => {
                eprintln!("sk3w3r: {}: {error}", path.display());
                return ExitCode::from(2);
            }
        };
        results.push(PemFileResult::new(path.clone(), audit));
    }
    let content = match format {
        OutputFormat::Text => pem_report::render_text(&results),
        OutputFormat::Json => pem_report::render_json_report(&results),
        _ => String::new(),
    };
    if let Some(path) = configuration.output() {
        if let Err(error) = std::fs::write(path, content) {
            eprintln!("sk3w3r: cannot write report: {error}");
            return ExitCode::from(2);
        }
    } else {
        print!("{content}");
    }
    if let Some(threshold) = configuration.fail_on() {
        if results.iter().any(|result| {
            result.audit().blocks().iter().any(|block| {
                block
                    .findings()
                    .iter()
                    .any(|finding| finding.severity().meets(threshold))
            })
        }) {
            eprintln!("sk3w3r: findings meet the --fail-on threshold");
            return ExitCode::from(1);
        }
    }
    ExitCode::SUCCESS
}

#[allow(clippy::too_many_lines)] // Offline capture-mode orchestration.
fn run_captures(configuration: &Cli) -> ExitCode {
    let format = configuration.format();
    if !matches!(format, OutputFormat::Text | OutputFormat::Json) {
        eprintln!("sk3w3r: capture mode supports --format text|json");
        return ExitCode::from(2);
    }
    if !configuration.crls().is_empty()
        || configuration.fetch_crl()
        || configuration.fetch_aia()
        || configuration.fetch_ocsp()
    {
        eprintln!("sk3w3r: capture mode does not apply CRL/AIA/OCSP options");
        return ExitCode::from(2);
    }
    let trust_store = match configuration.ca_bundle() {
        Some(path) => match TrustStore::load(path) {
            Ok(store) => Some(store),
            Err(error) => {
                eprintln!("sk3w3r: {}: {error}", path.display());
                return ExitCode::from(2);
            }
        },
        None if configuration.no_system_roots() => None,
        None => match TrustStore::load_default() {
            Ok(store) => store,
            Err(error) => {
                eprintln!("sk3w3r: system trust store unavailable: {error}");
                None
            }
        },
    };
    let mut results = Vec::new();
    for path in configuration.pcap_files() {
        let metadata = match std::fs::metadata(path) {
            Ok(metadata) => metadata,
            Err(error) => {
                eprintln!("sk3w3r: {}: {error}", path.display());
                return ExitCode::from(2);
            }
        };
        if metadata.len() > MAX_CAPTURE_FILE_BYTES {
            eprintln!(
                "sk3w3r: {}: capture file exceeds {} MiB",
                path.display(),
                MAX_CAPTURE_FILE_BYTES / (1024 * 1024)
            );
            return ExitCode::from(2);
        }
        let data = match std::fs::read(path) {
            Ok(data) => data,
            Err(error) => {
                eprintln!("sk3w3r: {}: {error}", path.display());
                return ExitCode::from(2);
            }
        };
        let analysis = match capture::analyze_capture(
            &data,
            configuration.risk_policy(),
            risk::current_year(),
            trust_store.as_ref(),
            configuration.required_policies(),
        ) {
            Ok(analysis) => analysis,
            Err(error) => {
                eprintln!("sk3w3r: {}: {error}", path.display());
                return ExitCode::from(2);
            }
        };
        results.push(CaptureFileResult::new(path.clone(), analysis));
    }
    let content = match format {
        OutputFormat::Text => capture_report::render_text(&results),
        OutputFormat::Json => capture_report::render_json_report(&results),
        _ => String::new(),
    };
    if let Some(path) = configuration.output() {
        if let Err(error) = std::fs::write(path, content) {
            eprintln!("sk3w3r: cannot write report: {error}");
            return ExitCode::from(2);
        }
    } else {
        print!("{content}");
    }
    if let Some(threshold) = configuration.fail_on() {
        if results.iter().any(|result| {
            result.analysis().sessions().iter().any(|session| {
                session
                    .risk()
                    .findings()
                    .iter()
                    .any(|finding| finding.severity().meets(threshold))
            })
        }) {
            eprintln!("sk3w3r: findings meet the --fail-on threshold");
            return ExitCode::from(1);
        }
    }
    ExitCode::SUCCESS
}

#[allow(clippy::too_many_lines)] // Offline BOM-import orchestration.
fn run_bom_import(configuration: &Cli) -> ExitCode {
    let format = configuration.format();
    if !matches!(format, OutputFormat::Text | OutputFormat::Json) {
        eprintln!("sk3w3r: CBOM import mode supports --format text|json");
        return ExitCode::from(2);
    }
    if !configuration.crls().is_empty()
        || configuration.fetch_crl()
        || configuration.fetch_aia()
        || configuration.fetch_ocsp()
    {
        eprintln!("sk3w3r: CBOM import mode does not apply CRL/AIA/OCSP options");
        return ExitCode::from(2);
    }
    if configuration.ca_bundle().is_some() {
        eprintln!("sk3w3r: CBOM import mode has no raw certificate data for trust validation");
        return ExitCode::from(2);
    }
    if configuration.fail_on().is_some() {
        eprintln!("sk3w3r: CBOM import mode does not produce risk findings for --fail-on");
        return ExitCode::from(2);
    }
    let mut results = Vec::new();
    for path in configuration.cbom_files() {
        let bom = match load_bom(path) {
            Ok(bom) => bom,
            Err(error) => {
                eprintln!("sk3w3r: {error}");
                return ExitCode::from(2);
            }
        };
        results.push(BomFileResult::new(path.clone(), bom));
    }
    let content = match format {
        OutputFormat::Text => bom_report::render_text(&results),
        OutputFormat::Json => bom_report::render_json_report(&results),
        _ => String::new(),
    };
    if let Some(path) = configuration.output() {
        if let Err(error) = std::fs::write(path, content) {
            eprintln!("sk3w3r: cannot write report: {error}");
            return ExitCode::from(2);
        }
    } else {
        print!("{content}");
    }
    ExitCode::SUCCESS
}

#[allow(clippy::too_many_lines)] // Offline BOM drift orchestration.
fn run_report_validation(configuration: &Cli) -> ExitCode {
    let format = configuration.format();
    if !matches!(format, OutputFormat::Text | OutputFormat::Json) {
        eprintln!("sk3w3r: report validation supports --format text|json");
        return ExitCode::from(2);
    }
    let mut results = Vec::new();
    for path in configuration.validate_reports() {
        let metadata = match std::fs::metadata(path) {
            Ok(metadata) => metadata,
            Err(error) => {
                eprintln!("sk3w3r: {}: {error}", path.display());
                return ExitCode::from(2);
            }
        };
        if metadata.len() > MAX_IMPORT_FILE_BYTES {
            eprintln!(
                "sk3w3r: {}: report exceeds {} MiB",
                path.display(),
                MAX_IMPORT_FILE_BYTES / (1024 * 1024)
            );
            return ExitCode::from(2);
        }
        let data = match std::fs::read(path) {
            Ok(data) => data,
            Err(error) => {
                eprintln!("sk3w3r: {}: {error}", path.display());
                return ExitCode::from(2);
            }
        };
        let (kind, errors) = validate_report::validate(configuration.report_kind(), &data);
        results.push(ValidationReport::new(path.clone(), kind, errors));
    }
    let content = match format {
        OutputFormat::Text => validate_report::render_text(&results),
        OutputFormat::Json => validate_report::render_json(&results),
        _ => String::new(),
    };
    if let Some(path) = configuration.output() {
        if let Err(error) = std::fs::write(path, content) {
            eprintln!("sk3w3r: cannot write report: {error}");
            return ExitCode::from(2);
        }
    } else {
        print!("{content}");
    }
    if results.iter().any(|result| !result.valid()) {
        return ExitCode::from(1);
    }
    ExitCode::SUCCESS
}

fn run_graph_diff(configuration: &Cli) -> ExitCode {
    let format = configuration.format();
    if !matches!(format, OutputFormat::Text | OutputFormat::Json) {
        eprintln!("sk3w3r: asset-graph diff supports --format text|json");
        return ExitCode::from(2);
    }
    if configuration.fail_on().is_some() {
        eprintln!("sk3w3r: asset-graph diff does not produce risk findings");
        return ExitCode::from(2);
    }
    let Some((old_path, new_path)) = configuration.graph_diff() else {
        eprintln!("sk3w3r: asset-graph diff requires two input paths");
        return ExitCode::from(2);
    };
    let old = match read_asset_graph(old_path) {
        Ok(graph) => graph,
        Err(error) => {
            eprintln!("sk3w3r: {error}");
            return ExitCode::from(2);
        }
    };
    let new = match read_asset_graph(new_path) {
        Ok(graph) => graph,
        Err(error) => {
            eprintln!("sk3w3r: {error}");
            return ExitCode::from(2);
        }
    };
    let result = GraphDiffResult::new(
        old_path.to_path_buf(),
        new_path.to_path_buf(),
        old.diff(&new),
    );
    let content = match format {
        OutputFormat::Text => graph_report::render_diff_text(&[result]),
        OutputFormat::Json => graph_report::render_diff_json(&[result]),
        _ => String::new(),
    };
    write_or_print(configuration, &content)
}

fn run_graph_merge(configuration: &Cli) -> ExitCode {
    let format = configuration.format();
    if !matches!(format, OutputFormat::Text | OutputFormat::Json) {
        eprintln!("sk3w3r: asset-graph merge supports --format text|json");
        return ExitCode::from(2);
    }
    let mut graphs = Vec::new();
    for path in configuration.graph_merge() {
        match load_graph_input(path) {
            Ok(graph) => graphs.push(graph),
            Err(error) => {
                eprintln!("sk3w3r: {error}");
                return ExitCode::from(2);
            }
        }
    }
    let merged = merge_asset_graphs(&graphs);
    if let Some(path) = configuration.graph_output() {
        if let Err(error) = std::fs::write(path, merged.graph().to_json()) {
            eprintln!("sk3w3r: cannot write merged asset graph: {error}");
            return ExitCode::from(2);
        }
    }
    let paths = configuration.graph_merge().to_vec();
    let results = vec![GraphMergeResult::new(paths, merged)];
    let content = match format {
        OutputFormat::Text => graph_report::render_merge_text(&results),
        OutputFormat::Json => graph_report::render_merge_json(&results),
        _ => String::new(),
    };
    if let Some(threshold) = configuration.fail_on() {
        if results.iter().any(|result| result.merged().conflicts() > 0)
            && risk::Severity::Medium.meets(threshold)
        {
            eprintln!("sk3w3r: graph merge conflicts meet the --fail-on threshold");
            return ExitCode::from(1);
        }
    }
    write_or_print(configuration, &content)
}

fn read_asset_graph(path: &Path) -> Result<AssetGraph, String> {
    let metadata =
        std::fs::metadata(path).map_err(|error| format!("{}: {error}", path.display()))?;
    if metadata.len() > MAX_IMPORT_FILE_BYTES {
        return Err(format!(
            "{}: asset graph exceeds {} MiB",
            path.display(),
            MAX_IMPORT_FILE_BYTES / (1024 * 1024)
        ));
    }
    let data = std::fs::read(path).map_err(|error| format!("{}: {error}", path.display()))?;
    AssetGraph::parse(&data).map_err(|error| format!("{}: {error}", path.display()))
}

fn load_graph_input(path: &Path) -> Result<AssetGraph, String> {
    let metadata =
        std::fs::metadata(path).map_err(|error| format!("{}: {error}", path.display()))?;
    if metadata.len() > MAX_IMPORT_FILE_BYTES {
        return Err(format!(
            "{}: input exceeds {} MiB",
            path.display(),
            MAX_IMPORT_FILE_BYTES / (1024 * 1024)
        ));
    }
    let data = std::fs::read(path).map_err(|error| format!("{}: {error}", path.display()))?;
    match AssetGraph::parse(&data) {
        Ok(graph) => Ok(graph),
        Err(GraphError::NotAssetGraph) => parse_bom(&data)
            .map(|bom| AssetGraph::from_bom(&bom))
            .map_err(|error| format!("{}: {error}", path.display())),
        Err(error) => Err(format!("{}: {error}", path.display())),
    }
}

fn write_or_print(configuration: &Cli, content: &str) -> ExitCode {
    let content = Redactor::from_cli_paths(configuration.redact()).apply(content);
    if let Some(path) = configuration.output() {
        if let Err(error) = std::fs::write(path, content) {
            eprintln!("sk3w3r: cannot write report: {error}");
            return ExitCode::from(2);
        }
    } else {
        print!("{content}");
    }
    ExitCode::SUCCESS
}

fn run_bom_diff(configuration: &Cli) -> ExitCode {
    let format = configuration.format();
    if !matches!(format, OutputFormat::Text | OutputFormat::Json) {
        eprintln!("sk3w3r: BOM diff mode supports --format text|json");
        return ExitCode::from(2);
    }
    if !configuration.crls().is_empty()
        || configuration.fetch_crl()
        || configuration.fetch_aia()
        || configuration.fetch_ocsp()
    {
        eprintln!("sk3w3r: BOM diff mode does not apply CRL/AIA/OCSP options");
        return ExitCode::from(2);
    }
    if configuration.ca_bundle().is_some() {
        eprintln!("sk3w3r: BOM diff mode has no raw certificate data for trust validation");
        return ExitCode::from(2);
    }
    if configuration.fail_on().is_some() {
        eprintln!("sk3w3r: BOM diff mode does not produce risk findings for --fail-on");
        return ExitCode::from(2);
    }
    let Some((old_path, new_path)) = configuration.diff() else {
        eprintln!("sk3w3r: BOM diff requires two input paths");
        return ExitCode::from(2);
    };
    let old = match load_bom(old_path) {
        Ok(bom) => bom,
        Err(error) => {
            eprintln!("sk3w3r: {error}");
            return ExitCode::from(2);
        }
    };
    let new = match load_bom(new_path) {
        Ok(bom) => bom,
        Err(error) => {
            eprintln!("sk3w3r: {error}");
            return ExitCode::from(2);
        }
    };
    let result = BomDiffResult::new(
        old_path.to_path_buf(),
        new_path.to_path_buf(),
        diff_boms(&old, &new),
    );
    let content = match format {
        OutputFormat::Text => diff_report::render_text(&[result]),
        OutputFormat::Json => diff_report::render_json_report(&[result]),
        _ => String::new(),
    };
    if let Some(path) = configuration.output() {
        if let Err(error) = std::fs::write(path, content) {
            eprintln!("sk3w3r: cannot write report: {error}");
            return ExitCode::from(2);
        }
    } else {
        print!("{content}");
    }
    ExitCode::SUCCESS
}

fn run_bom_merge(configuration: &Cli) -> ExitCode {
    let format = configuration.format();
    if !matches!(format, OutputFormat::Text | OutputFormat::Json) {
        eprintln!("sk3w3r: BOM merge mode supports --format text|json");
        return ExitCode::from(2);
    }
    let mut loaded = Vec::new();
    for path in configuration.merge_files() {
        let bom = match load_bom(path) {
            Ok(bom) => bom,
            Err(error) => {
                eprintln!("sk3w3r: {error}");
                return ExitCode::from(2);
            }
        };
        loaded.push((path.clone(), bom));
    }
    let inputs: Vec<MergeInput<'_>> = loaded
        .iter()
        .map(|(path, bom)| MergeInput::new(path.to_str().unwrap_or("-"), bom))
        .collect();
    let merged = merge_boms(&inputs);
    if let Some(path) = configuration.merge_output() {
        let content = render_merged_bom(merged.bom());
        if let Err(error) = std::fs::write(path, content) {
            eprintln!("sk3w3r: cannot write merged CBOM: {error}");
            return ExitCode::from(2);
        }
    }
    if let Some(path) = configuration.merge_spdx() {
        let content = render_spdx(merged.bom());
        if let Err(error) = std::fs::write(path, content) {
            eprintln!("sk3w3r: cannot write merged SPDX: {error}");
            return ExitCode::from(2);
        }
    }
    let paths = loaded.iter().map(|(path, _bom)| path.clone()).collect();
    let results = vec![MergeFileResult::new(paths, merged)];
    let content = match format {
        OutputFormat::Text => merge_report::render_text(&results),
        OutputFormat::Json => merge_report::render_json_report(&results),
        _ => String::new(),
    };
    if let Some(path) = configuration.output() {
        if let Err(error) = std::fs::write(path, content) {
            eprintln!("sk3w3r: cannot write report: {error}");
            return ExitCode::from(2);
        }
    } else {
        print!("{content}");
    }
    if let Some(threshold) = configuration.fail_on() {
        if results.iter().any(|result| result.merged().conflicts() > 0)
            && risk::Severity::Medium.meets(threshold)
        {
            eprintln!("sk3w3r: merge conflicts meet the --fail-on threshold");
            return ExitCode::from(1);
        }
    }
    ExitCode::SUCCESS
}

fn load_bom(path: &Path) -> Result<ImportedBom, String> {
    let metadata =
        std::fs::metadata(path).map_err(|error| format!("{}: {error}", path.display()))?;
    if metadata.len() > MAX_IMPORT_FILE_BYTES {
        return Err(format!(
            "{}: CBOM/SBOM file exceeds {} MiB",
            path.display(),
            MAX_IMPORT_FILE_BYTES / (1024 * 1024)
        ));
    }
    let data = std::fs::read(path).map_err(|error| format!("{}: {error}", path.display()))?;
    parse_bom(&data).map_err(|error| format!("{}: {error}", path.display()))
}

#[allow(clippy::too_many_lines)] // Offline host-audit orchestration.
fn run_bundle_create(configuration: &Cli) -> ExitCode {
    let format = configuration.format();
    if !matches!(format, OutputFormat::Text | OutputFormat::Json) {
        eprintln!("sk3w3r: bundle-create supports --format text|json");
        return ExitCode::from(2);
    }
    let (Some(root), Some(manifest_path)) = (
        configuration.bundle_create(),
        configuration.bundle_manifest(),
    ) else {
        eprintln!("sk3w3r: --bundle-create requires --bundle-manifest");
        return ExitCode::from(2);
    };
    let manifest =
        match create_bundle_with_retention(root, manifest_path, configuration.retention_days()) {
            Ok(manifest) => manifest,
            Err(error) => {
                eprintln!("sk3w3r: {}: {error}", root.display());
                return ExitCode::from(2);
            }
        };
    let result = BundleCreateResult::new(root.to_path_buf(), manifest_path.to_path_buf(), manifest);
    let content = match format {
        OutputFormat::Text => bundle_report::render_create_text(&result),
        OutputFormat::Json => bundle_report::render_create_json(&result),
        _ => String::new(),
    };
    if let Some(path) = configuration.output() {
        if let Err(error) = std::fs::write(path, content) {
            eprintln!("sk3w3r: cannot write report: {error}");
            return ExitCode::from(2);
        }
    } else {
        print!("{content}");
    }
    ExitCode::SUCCESS
}

fn run_bundle_verify(configuration: &Cli) -> ExitCode {
    let format = configuration.format();
    if !matches!(format, OutputFormat::Text | OutputFormat::Json) {
        eprintln!("sk3w3r: bundle-verify supports --format text|json");
        return ExitCode::from(2);
    }
    let (Some(manifest_path), Some(root)) =
        (configuration.bundle_verify(), configuration.bundle_root())
    else {
        eprintln!("sk3w3r: --bundle-verify requires --bundle-root");
        return ExitCode::from(2);
    };
    let verification = match verify_bundle(manifest_path, root, configuration.bundle_signature()) {
        Ok(verification) => verification,
        Err(error) => {
            eprintln!("sk3w3r: {}: {error}", manifest_path.display());
            return ExitCode::from(2);
        }
    };
    let ok = verification.ok();
    let findings = verification.findings().to_vec();
    let result = BundleVerifyResult::new(
        manifest_path.to_path_buf(),
        root.to_path_buf(),
        verification,
    );
    let content = match format {
        OutputFormat::Text => bundle_report::render_verify_text(&result),
        OutputFormat::Json => bundle_report::render_verify_json(&result),
        _ => String::new(),
    };
    if let Some(path) = configuration.output() {
        if let Err(error) = std::fs::write(path, content) {
            eprintln!("sk3w3r: cannot write report: {error}");
            return ExitCode::from(2);
        }
    } else {
        print!("{content}");
    }
    if !ok {
        eprintln!("sk3w3r: evidence bundle verification failed");
        return ExitCode::from(1);
    }
    if let Some(threshold) = configuration.fail_on() {
        if findings
            .iter()
            .any(|finding| finding.severity().meets(threshold))
        {
            eprintln!("sk3w3r: findings meet the --fail-on threshold");
            return ExitCode::from(1);
        }
    }
    ExitCode::SUCCESS
}

fn run_tpm_quote_verify(configuration: &Cli) -> ExitCode {
    let format = configuration.format();
    if !matches!(format, OutputFormat::Text | OutputFormat::Json) {
        eprintln!("sk3w3r: TPM quote mode supports --format text|json");
        return ExitCode::from(2);
    }
    let (Some(attestation_path), Some(signature_path), Some(public_path)) = (
        configuration.tpm_quote(),
        configuration.tpm_quote_signature(),
        configuration.tpm_quote_public(),
    ) else {
        eprintln!("sk3w3r: TPM quote requires attestation, signature, and public files");
        return ExitCode::from(2);
    };
    let attestation = match read_limited(
        attestation_path,
        u64::try_from(MAX_TPM_ATTEST_FILE_BYTES).unwrap_or(u64::MAX),
    ) {
        Ok(data) => data,
        Err(error) => {
            eprintln!("sk3w3r: {error}");
            return ExitCode::from(2);
        }
    };
    let signature = match read_limited(
        signature_path,
        u64::try_from(MAX_TPM_SIGNATURE_BYTES).unwrap_or(u64::MAX),
    ) {
        Ok(data) => data,
        Err(error) => {
            eprintln!("sk3w3r: {error}");
            return ExitCode::from(2);
        }
    };
    let public = match read_limited(
        public_path,
        u64::try_from(MAX_TPM_QUOTE_PUBLIC_BYTES).unwrap_or(u64::MAX),
    ) {
        Ok(data) => data,
        Err(error) => {
            eprintln!("sk3w3r: {error}");
            return ExitCode::from(2);
        }
    };
    let audit = match verify_tpm_quote(&attestation, &signature, &public) {
        Ok(audit) => audit,
        Err(error) => {
            eprintln!("sk3w3r: {error}");
            return ExitCode::from(2);
        }
    };
    let result = TpmQuoteResult::new(
        attestation_path.to_path_buf(),
        signature_path.to_path_buf(),
        public_path.to_path_buf(),
        audit,
    );
    let content = match format {
        OutputFormat::Text => tpm_quote_report::render_text(&result),
        OutputFormat::Json => tpm_quote_report::render_json_report(&result),
        _ => String::new(),
    };
    if let Some(path) = configuration.output() {
        if let Err(error) = std::fs::write(path, content) {
            eprintln!("sk3w3r: cannot write report: {error}");
            return ExitCode::from(2);
        }
    } else {
        print!("{content}");
    }
    if let Some(threshold) = configuration.fail_on() {
        if result
            .audit()
            .findings()
            .iter()
            .any(|finding| finding.severity().meets(threshold))
        {
            eprintln!("sk3w3r: findings meet the --fail-on threshold");
            return ExitCode::from(1);
        }
    }
    ExitCode::SUCCESS
}

fn read_limited(path: &Path, limit: u64) -> Result<Vec<u8>, String> {
    let metadata =
        std::fs::metadata(path).map_err(|error| format!("{}: {error}", path.display()))?;
    if metadata.len() > limit {
        return Err(format!("{}: file exceeds the size limit", path.display()));
    }
    std::fs::read(path).map_err(|error| format!("{}: {error}", path.display()))
}

fn run_tpm_attest_audit(configuration: &Cli) -> ExitCode {
    let format = configuration.format();
    if !matches!(format, OutputFormat::Text | OutputFormat::Json) {
        eprintln!("sk3w3r: TPM attestation mode supports --format text|json");
        return ExitCode::from(2);
    }
    let mut results = Vec::new();
    for path in configuration.tpm_attest_files() {
        let metadata = match std::fs::metadata(path) {
            Ok(metadata) => metadata,
            Err(error) => {
                eprintln!("sk3w3r: {}: {error}", path.display());
                return ExitCode::from(2);
            }
        };
        if metadata.len() > u64::try_from(MAX_TPM_ATTEST_FILE_BYTES).unwrap_or(u64::MAX) {
            eprintln!("sk3w3r: {}: TPM attestation is too large", path.display());
            return ExitCode::from(2);
        }
        let data = match std::fs::read(path) {
            Ok(data) => data,
            Err(error) => {
                eprintln!("sk3w3r: {}: {error}", path.display());
                return ExitCode::from(2);
            }
        };
        let attestation = match parse_tpm_attest(&data) {
            Ok(attestation) => attestation,
            Err(error) => {
                eprintln!("sk3w3r: {}: {error}", path.display());
                return ExitCode::from(2);
            }
        };
        results.push(TpmAttestFileResult::new(path.clone(), attestation));
    }
    let content = match format {
        OutputFormat::Text => tpm_attest_report::render_text(&results),
        OutputFormat::Json => tpm_attest_report::render_json_report(&results),
        _ => String::new(),
    };
    if let Some(path) = configuration.output() {
        if let Err(error) = std::fs::write(path, content) {
            eprintln!("sk3w3r: cannot write report: {error}");
            return ExitCode::from(2);
        }
    } else {
        print!("{content}");
    }
    if let Some(threshold) = configuration.fail_on() {
        if results.iter().any(|result| {
            result
                .attestation()
                .findings()
                .iter()
                .any(|finding| finding.severity().meets(threshold))
        }) {
            eprintln!("sk3w3r: findings meet the --fail-on threshold");
            return ExitCode::from(1);
        }
    }
    ExitCode::SUCCESS
}

#[allow(clippy::too_many_lines)] // Trust/report orchestration mirrors archive mode.
fn run_hardware_export_audit(configuration: &Cli) -> ExitCode {
    let format = configuration.format();
    if !matches!(format, OutputFormat::Text | OutputFormat::Json) {
        eprintln!("sk3w3r: hardware-export mode supports --format text|json");
        return ExitCode::from(2);
    }
    let mut results = Vec::new();
    for path in configuration.hardware_exports() {
        let metadata = match std::fs::metadata(path) {
            Ok(metadata) => metadata,
            Err(error) => {
                eprintln!("sk3w3r: {}: {error}", path.display());
                return ExitCode::from(2);
            }
        };
        if metadata.len() > u64::try_from(MAX_HARDWARE_FILE_BYTES).unwrap_or(u64::MAX) {
            eprintln!("sk3w3r: {}: hardware export is too large", path.display());
            return ExitCode::from(2);
        }
        let data = match std::fs::read(path) {
            Ok(data) => data,
            Err(error) => {
                eprintln!("sk3w3r: {}: {error}", path.display());
                return ExitCode::from(2);
            }
        };
        let audit = match audit_hardware_export(&data) {
            Ok(audit) => audit,
            Err(error) => {
                eprintln!("sk3w3r: {}: {error}", path.display());
                return ExitCode::from(2);
            }
        };
        results.push(HardwareFileResult::new(path.clone(), audit));
    }
    let content = match format {
        OutputFormat::Text => hardware_report::render_text(&results),
        OutputFormat::Json => hardware_report::render_json_report(&results),
        _ => String::new(),
    };
    if let Some(path) = configuration.output() {
        if let Err(error) = std::fs::write(path, content) {
            eprintln!("sk3w3r: cannot write report: {error}");
            return ExitCode::from(2);
        }
    } else {
        print!("{content}");
    }
    if let Some(threshold) = configuration.fail_on() {
        if results.iter().any(|result| {
            result
                .audit()
                .findings()
                .iter()
                .any(|finding| finding.severity().meets(threshold))
        }) {
            eprintln!("sk3w3r: findings meet the --fail-on threshold");
            return ExitCode::from(1);
        }
    }
    ExitCode::SUCCESS
}

fn run_store_export_audit(configuration: &Cli) -> ExitCode {
    let format = configuration.format();
    if !matches!(format, OutputFormat::Text | OutputFormat::Json) {
        eprintln!("sk3w3r: store-export mode supports --format text|json");
        return ExitCode::from(2);
    }
    if configuration.fetch_crl() || configuration.fetch_aia() || configuration.fetch_ocsp() {
        eprintln!("sk3w3r: store-export mode does not fetch CRL/AIA/OCSP data");
        return ExitCode::from(2);
    }
    let platform = configuration
        .store_export_platform()
        .and_then(StorePlatform::parse)
        .unwrap_or(StorePlatform::Generic);
    let password = configuration
        .store_export_password()
        .unwrap_or("")
        .as_bytes();
    let trust_store = match configuration.ca_bundle() {
        Some(path) => match TrustStore::load(path) {
            Ok(store) => Some(store),
            Err(error) => {
                eprintln!("sk3w3r: {}: {error}", path.display());
                return ExitCode::from(2);
            }
        },
        None if configuration.no_system_roots() => None,
        None => match TrustStore::load_default() {
            Ok(store) => store,
            Err(error) => {
                eprintln!("sk3w3r: system trust store unavailable: {error}");
                None
            }
        },
    };
    let revocation_store = match RevocationStore::load_many(configuration.crls()) {
        Ok(store) => store,
        Err(error) => {
            eprintln!("sk3w3r: CRL load failed: {error}");
            return ExitCode::from(2);
        }
    };
    let mut results = Vec::new();
    for path in configuration.store_export_paths() {
        let audit = match audit_store_export(
            path,
            platform,
            password,
            configuration.risk_policy(),
            risk::current_year(),
            trust_store.as_ref(),
            revocation_store.as_ref(),
            configuration.required_policies(),
        ) {
            Ok(audit) => audit,
            Err(error) => {
                eprintln!("sk3w3r: {}: {error}", path.display());
                return ExitCode::from(2);
            }
        };
        results.push(StoreExportResult::new(path.clone(), audit));
    }
    let content = match format {
        OutputFormat::Text => store_export_report::render_text(&results),
        OutputFormat::Json => store_export_report::render_json_report(&results),
        _ => String::new(),
    };
    if let Some(path) = configuration.output() {
        if let Err(error) = std::fs::write(path, content) {
            eprintln!("sk3w3r: cannot write report: {error}");
            return ExitCode::from(2);
        }
    } else {
        print!("{content}");
    }
    if let Some(threshold) = configuration.fail_on() {
        let failed = results.iter().any(|result| {
            result
                .audit()
                .findings()
                .iter()
                .any(|finding| finding.severity().meets(threshold))
                || result.audit().certificate_files().iter().any(|file| {
                    file.risk()
                        .findings()
                        .iter()
                        .any(|finding| finding.severity().meets(threshold))
                })
        });
        if failed {
            eprintln!("sk3w3r: findings meet the --fail-on threshold");
            return ExitCode::from(1);
        }
    }
    ExitCode::SUCCESS
}

#[allow(clippy::too_many_lines)] // Trust/report orchestration mirrors archive mode.
fn run_nss_store_audit(configuration: &Cli) -> ExitCode {
    let format = configuration.format();
    if !matches!(format, OutputFormat::Text | OutputFormat::Json) {
        eprintln!("sk3w3r: NSS store mode supports --format text|json");
        return ExitCode::from(2);
    }
    if configuration.fetch_crl() || configuration.fetch_aia() || configuration.fetch_ocsp() {
        eprintln!("sk3w3r: NSS store mode does not fetch CRL/AIA/OCSP data");
        return ExitCode::from(2);
    }
    let trust_store = match configuration.ca_bundle() {
        Some(path) => match TrustStore::load(path) {
            Ok(store) => Some(store),
            Err(error) => {
                eprintln!("sk3w3r: {}: {error}", path.display());
                return ExitCode::from(2);
            }
        },
        None if configuration.no_system_roots() => None,
        None => match TrustStore::load_default() {
            Ok(store) => store,
            Err(error) => {
                eprintln!("sk3w3r: system trust store unavailable: {error}");
                None
            }
        },
    };
    let revocation_store = match RevocationStore::load_many(configuration.crls()) {
        Ok(store) => store,
        Err(error) => {
            eprintln!("sk3w3r: CRL load failed: {error}");
            return ExitCode::from(2);
        }
    };
    let mut results = Vec::new();
    for path in configuration.nss_store_files() {
        let metadata = match std::fs::metadata(path) {
            Ok(metadata) => metadata,
            Err(error) => {
                eprintln!("sk3w3r: {}: {error}", path.display());
                return ExitCode::from(2);
            }
        };
        if metadata.len() > MAX_NSS_DB_BYTES {
            eprintln!(
                "sk3w3r: {}: NSS database exceeds {} MiB",
                path.display(),
                MAX_NSS_DB_BYTES / (1024 * 1024)
            );
            return ExitCode::from(2);
        }
        let data = match std::fs::read(path) {
            Ok(data) => data,
            Err(error) => {
                eprintln!("sk3w3r: {}: {error}", path.display());
                return ExitCode::from(2);
            }
        };
        let audit = match audit_nss_store(
            path,
            &data,
            configuration.risk_policy(),
            risk::current_year(),
            trust_store.as_ref(),
            revocation_store.as_ref(),
            configuration.required_policies(),
        ) {
            Ok(audit) => audit,
            Err(error) => {
                eprintln!("sk3w3r: {}: {error}", path.display());
                return ExitCode::from(2);
            }
        };
        results.push(NssStoreResult::new(path.clone(), audit));
    }
    let content = match format {
        OutputFormat::Text => nss_store_report::render_text(&results),
        OutputFormat::Json => nss_store_report::render_json_report(&results),
        _ => String::new(),
    };
    if let Some(path) = configuration.output() {
        if let Err(error) = std::fs::write(path, content) {
            eprintln!("sk3w3r: cannot write report: {error}");
            return ExitCode::from(2);
        }
    } else {
        print!("{content}");
    }
    if let Some(threshold) = configuration.fail_on() {
        let failed = results.iter().any(|result| {
            result
                .audit()
                .findings()
                .iter()
                .any(|finding| finding.severity().meets(threshold))
                || result.audit().certificate_files().iter().any(|file| {
                    file.risk()
                        .findings()
                        .iter()
                        .any(|finding| finding.severity().meets(threshold))
                })
        });
        if failed {
            eprintln!("sk3w3r: findings meet the --fail-on threshold");
            return ExitCode::from(1);
        }
    }
    ExitCode::SUCCESS
}

fn run_host_key_audit(configuration: &Cli) -> ExitCode {
    let format = configuration.format();
    if !matches!(format, OutputFormat::Text | OutputFormat::Json) {
        eprintln!("sk3w3r: host-key audit supports --format text|json");
        return ExitCode::from(2);
    }
    let mut results = Vec::new();
    for root in configuration.host_key_audits() {
        let audit = match audit_host_keys(root) {
            Ok(audit) => audit,
            Err(error) => {
                eprintln!("sk3w3r: {}: {error}", root.display());
                return ExitCode::from(2);
            }
        };
        results.push(HostKeyResult::new(audit));
    }
    let content = match format {
        OutputFormat::Text => results
            .iter()
            .map(host_key_report::render_text)
            .collect::<String>(),
        OutputFormat::Json => {
            if results.len() == 1 {
                results
                    .first()
                    .map_or_else(|| "{}".to_owned(), host_key_report::render_json_report)
            } else {
                let items = results
                    .iter()
                    .map(host_key_report::render_json_report)
                    .collect::<Vec<_>>()
                    .join(",");
                format!("[{items}]")
            }
        }
        _ => String::new(),
    };
    if let Some(path) = configuration.output() {
        if let Err(error) = std::fs::write(path, content) {
            eprintln!("sk3w3r: cannot write report: {error}");
            return ExitCode::from(2);
        }
    } else {
        print!("{content}");
    }
    if let Some(threshold) = configuration.fail_on() {
        if results.iter().any(|result| {
            result.audit().key_files().iter().any(|file| {
                file.findings()
                    .iter()
                    .any(|finding| finding.severity().meets(threshold))
            })
        }) {
            eprintln!("sk3w3r: findings meet the --fail-on threshold");
            return ExitCode::from(1);
        }
    }
    ExitCode::SUCCESS
}

fn run_trust_store_audit(configuration: &Cli) -> ExitCode {
    let format = configuration.format();
    if !matches!(format, OutputFormat::Text | OutputFormat::Json) {
        eprintln!("sk3w3r: trust-store audit supports --format text|json");
        return ExitCode::from(2);
    }
    let paths = if configuration.trust_store_paths().is_empty() {
        default_trust_paths()
    } else {
        configuration.trust_store_paths().to_vec()
    };
    if paths.is_empty() {
        eprintln!("sk3w3r: no trust-store paths found");
        return ExitCode::from(2);
    }
    let audit = match audit_trust_stores(&paths) {
        Ok(audit) => audit,
        Err(error) => {
            eprintln!("sk3w3r: trust-store audit failed: {error}");
            return ExitCode::from(2);
        }
    };
    let result = TrustStoreResult::new(paths, audit);
    let content = match format {
        OutputFormat::Text => trust_store_report::render_text(&result),
        OutputFormat::Json => trust_store_report::render_json_report(&result),
        _ => String::new(),
    };
    if let Some(path) = configuration.output() {
        if let Err(error) = std::fs::write(path, content) {
            eprintln!("sk3w3r: cannot write report: {error}");
            return ExitCode::from(2);
        }
    } else {
        print!("{content}");
    }
    if let Some(threshold) = configuration.fail_on() {
        if result
            .audit()
            .findings()
            .iter()
            .any(|finding| finding.severity().meets(threshold))
        {
            eprintln!("sk3w3r: findings meet the --fail-on threshold");
            return ExitCode::from(1);
        }
    }
    ExitCode::SUCCESS
}

fn run_host_audit(configuration: &Cli) -> ExitCode {
    let format = configuration.format();
    if !matches!(format, OutputFormat::Text | OutputFormat::Json) {
        eprintln!("sk3w3r: host-audit mode supports --format text|json");
        return ExitCode::from(2);
    }
    if configuration.fetch_crl() || configuration.fetch_aia() || configuration.fetch_ocsp() {
        eprintln!("sk3w3r: host-audit mode does not fetch CRL/AIA/OCSP data");
        return ExitCode::from(2);
    }
    if !configuration.ct_logs().is_empty()
        || !configuration.ct_log_urls().is_empty()
        || configuration.ct_log_list().is_some()
    {
        eprintln!("sk3w3r: host-audit mode does not apply CT log options");
        return ExitCode::from(2);
    }
    let trust_store = match configuration.ca_bundle() {
        Some(path) => match TrustStore::load(path) {
            Ok(store) => Some(store),
            Err(error) => {
                eprintln!("sk3w3r: {}: {error}", path.display());
                return ExitCode::from(2);
            }
        },
        None if configuration.no_system_roots() => None,
        None => match TrustStore::load_default() {
            Ok(store) => store,
            Err(error) => {
                eprintln!("sk3w3r: system trust store unavailable: {error}");
                None
            }
        },
    };
    let revocation_store = match RevocationStore::load_many(configuration.crls()) {
        Ok(store) => store,
        Err(error) => {
            eprintln!("sk3w3r: CRL load failed: {error}");
            return ExitCode::from(2);
        }
    };
    let audit = match host_audit::audit_paths(
        configuration.host_audits(),
        configuration.risk_policy(),
        risk::current_year(),
        trust_store.as_ref(),
        revocation_store.as_ref(),
        configuration.required_policies(),
    ) {
        Ok(audit) => audit,
        Err(error) => {
            eprintln!("sk3w3r: host audit failed: {error}");
            return ExitCode::from(2);
        }
    };
    let result = HostAuditResult::new(configuration.host_audits().to_vec(), audit);
    if let Some(threshold) = configuration.fail_on() {
        if host_findings_meet(result.audit(), threshold) {
            let content = match format {
                OutputFormat::Text => host_report::render_text(&[result]),
                OutputFormat::Json => host_report::render_json_report(&[result]),
                _ => String::new(),
            };
            if let Some(path) = configuration.output() {
                if let Err(error) = std::fs::write(path, content) {
                    eprintln!("sk3w3r: cannot write report: {error}");
                    return ExitCode::from(2);
                }
            } else {
                print!("{content}");
            }
            eprintln!("sk3w3r: findings meet the --fail-on threshold");
            return ExitCode::from(1);
        }
    }
    let content = match format {
        OutputFormat::Text => host_report::render_text(&[result]),
        OutputFormat::Json => host_report::render_json_report(&[result]),
        _ => String::new(),
    };
    if let Some(path) = configuration.output() {
        if let Err(error) = std::fs::write(path, content) {
            eprintln!("sk3w3r: cannot write report: {error}");
            return ExitCode::from(2);
        }
    } else {
        print!("{content}");
    }
    ExitCode::SUCCESS
}

fn host_findings_meet(audit: &HostAudit, threshold: risk::Severity) -> bool {
    audit.certificate_files().iter().any(|file| {
        file.risk()
            .findings()
            .iter()
            .any(|finding| finding.severity().meets(threshold))
    }) || audit.configs().iter().any(|config| {
        config
            .findings()
            .iter()
            .any(|finding| finding.severity().meets(threshold))
    })
}

fn run_spdx_import(configuration: &Cli) -> ExitCode {
    let format = configuration.format();
    if !matches!(format, OutputFormat::Text | OutputFormat::Json) {
        eprintln!("sk3w3r: SPDX import mode supports --format text|json");
        return ExitCode::from(2);
    }
    if !configuration.crls().is_empty()
        || configuration.fetch_crl()
        || configuration.fetch_aia()
        || configuration.fetch_ocsp()
    {
        eprintln!("sk3w3r: SPDX import mode does not apply CRL/AIA/OCSP options");
        return ExitCode::from(2);
    }
    if configuration.ca_bundle().is_some() {
        eprintln!("sk3w3r: SPDX import mode has no raw certificate data for trust validation");
        return ExitCode::from(2);
    }
    if configuration.fail_on().is_some() {
        eprintln!("sk3w3r: SPDX import mode does not produce risk findings for --fail-on");
        return ExitCode::from(2);
    }
    let mut results = Vec::new();
    for path in configuration.spdx_files() {
        let document = match load_spdx(path) {
            Ok(document) => document,
            Err(error) => {
                eprintln!("sk3w3r: {error}");
                return ExitCode::from(2);
            }
        };
        results.push(SpdxFileResult::new(path.clone(), document));
    }
    let content = match format {
        OutputFormat::Text => spdx_report::render_text(&results),
        OutputFormat::Json => spdx_report::render_json_report(&results),
        _ => String::new(),
    };
    if let Some(path) = configuration.output() {
        if let Err(error) = std::fs::write(path, content) {
            eprintln!("sk3w3r: cannot write report: {error}");
            return ExitCode::from(2);
        }
    } else {
        print!("{content}");
    }
    ExitCode::SUCCESS
}

fn run_iac_audit(configuration: &Cli) -> ExitCode {
    let format = configuration.format();
    if !matches!(format, OutputFormat::Text | OutputFormat::Json) {
        eprintln!("sk3w3r: IaC mode supports --format text|json");
        return ExitCode::from(2);
    }
    let mut results = Vec::new();
    for path in configuration.iac_files() {
        let metadata = match std::fs::metadata(path) {
            Ok(metadata) => metadata,
            Err(error) => {
                eprintln!("sk3w3r: {}: {error}", path.display());
                return ExitCode::from(2);
            }
        };
        if metadata.len() > u64::try_from(MAX_IAC_FILE_BYTES).unwrap_or(u64::MAX) {
            eprintln!(
                "sk3w3r: {}: IaC file exceeds {} MiB",
                path.display(),
                MAX_IAC_FILE_BYTES / (1024 * 1024)
            );
            return ExitCode::from(2);
        }
        let data = match std::fs::read(path) {
            Ok(data) => data,
            Err(error) => {
                eprintln!("sk3w3r: {}: {error}", path.display());
                return ExitCode::from(2);
            }
        };
        let audit = match audit_iac(path, &data) {
            Ok(audit) => audit,
            Err(error) => {
                eprintln!("sk3w3r: {}: {error}", path.display());
                return ExitCode::from(2);
            }
        };
        results.push(IacFileResult::new(path.clone(), audit));
    }
    let content = match format {
        OutputFormat::Text => iac_report::render_text(&results),
        OutputFormat::Json => iac_report::render_json_report(&results),
        _ => String::new(),
    };
    if let Some(path) = configuration.output() {
        if let Err(error) = std::fs::write(path, content) {
            eprintln!("sk3w3r: cannot write report: {error}");
            return ExitCode::from(2);
        }
    } else {
        print!("{content}");
    }
    if let Some(threshold) = configuration.fail_on() {
        if results.iter().any(|result| {
            result
                .audit()
                .findings()
                .iter()
                .any(|finding| finding.severity().meets(threshold))
        }) {
            eprintln!("sk3w3r: findings meet the --fail-on threshold");
            return ExitCode::from(1);
        }
    }
    ExitCode::SUCCESS
}

fn run_manifest_audit(configuration: &Cli) -> ExitCode {
    let format = configuration.format();
    if !matches!(format, OutputFormat::Text | OutputFormat::Json) {
        eprintln!("sk3w3r: manifest mode supports --format text|json");
        return ExitCode::from(2);
    }
    if !configuration.crls().is_empty()
        || configuration.fetch_crl()
        || configuration.fetch_aia()
        || configuration.fetch_ocsp()
        || configuration.ca_bundle().is_some()
    {
        eprintln!("sk3w3r: manifest mode only inventories package metadata");
        return ExitCode::from(2);
    }
    let mut results = Vec::new();
    for path in configuration.manifest_files() {
        let metadata = match std::fs::metadata(path) {
            Ok(metadata) => metadata,
            Err(error) => {
                eprintln!("sk3w3r: {}: {error}", path.display());
                return ExitCode::from(2);
            }
        };
        if metadata.len() > u64::try_from(MAX_MANIFEST_FILE_BYTES).unwrap_or(u64::MAX) {
            eprintln!(
                "sk3w3r: {}: manifest exceeds {} MiB",
                path.display(),
                MAX_MANIFEST_FILE_BYTES / (1024 * 1024)
            );
            return ExitCode::from(2);
        }
        let data = match std::fs::read(path) {
            Ok(data) => data,
            Err(error) => {
                eprintln!("sk3w3r: {}: {error}", path.display());
                return ExitCode::from(2);
            }
        };
        let audit = match audit_manifest(path, &data) {
            Ok(audit) => audit,
            Err(error) => {
                eprintln!("sk3w3r: {}: {error}", path.display());
                return ExitCode::from(2);
            }
        };
        results.push(ManifestFileResult::new(path.clone(), audit));
    }
    let content = match format {
        OutputFormat::Text => manifest_report::render_text(&results),
        OutputFormat::Json => manifest_report::render_json_report(&results),
        _ => String::new(),
    };
    if let Some(path) = configuration.output() {
        if let Err(error) = std::fs::write(path, content) {
            eprintln!("sk3w3r: cannot write report: {error}");
            return ExitCode::from(2);
        }
    } else {
        print!("{content}");
    }
    if let Some(threshold) = configuration.fail_on() {
        if results.iter().any(|result| {
            result.audit().packages().iter().any(|package| {
                package
                    .findings()
                    .iter()
                    .any(|finding| finding.severity().meets(threshold))
            })
        }) {
            eprintln!("sk3w3r: findings meet the --fail-on threshold");
            return ExitCode::from(1);
        }
    }
    ExitCode::SUCCESS
}

fn run_qualys_import(configuration: &Cli) -> ExitCode {
    let format = configuration.format();
    if !matches!(format, OutputFormat::Text | OutputFormat::Json) {
        eprintln!("sk3w3r: Qualys import supports --format text|json");
        return ExitCode::from(2);
    }
    let mut results = Vec::new();
    for path in configuration.qualys_files() {
        let metadata = match std::fs::metadata(path) {
            Ok(metadata) => metadata,
            Err(error) => {
                eprintln!("sk3w3r: {}: {error}", path.display());
                return ExitCode::from(2);
            }
        };
        if metadata.len() > MAX_QUALYS_FILE_BYTES {
            eprintln!("sk3w3r: {}: Qualys file is too large", path.display());
            return ExitCode::from(2);
        }
        let data = match std::fs::read(path) {
            Ok(data) => data,
            Err(error) => {
                eprintln!("sk3w3r: {}: {error}", path.display());
                return ExitCode::from(2);
            }
        };
        let document = match parse_qualys(&data) {
            Ok(document) => document,
            Err(error) => {
                eprintln!("sk3w3r: {}: {error}", path.display());
                return ExitCode::from(2);
            }
        };
        results.push(QualysFileResult::new(path.clone(), document));
    }
    let content = match format {
        OutputFormat::Text => qualys_report::render_text(&results),
        OutputFormat::Json => qualys_report::render_json_report(&results),
        _ => String::new(),
    };
    if let Some(path) = configuration.output() {
        if let Err(error) = std::fs::write(path, content) {
            eprintln!("sk3w3r: cannot write report: {error}");
            return ExitCode::from(2);
        }
    } else {
        print!("{content}");
    }
    if let Some(threshold) = configuration.fail_on() {
        if results.iter().any(|result| {
            result
                .document()
                .findings()
                .iter()
                .any(|finding| finding.severity().meets(threshold))
        }) {
            eprintln!("sk3w3r: findings meet the --fail-on threshold");
            return ExitCode::from(1);
        }
    }
    ExitCode::SUCCESS
}

fn run_nessus_import(configuration: &Cli) -> ExitCode {
    let format = configuration.format();
    if !matches!(format, OutputFormat::Text | OutputFormat::Json) {
        eprintln!("sk3w3r: Nessus import supports --format text|json");
        return ExitCode::from(2);
    }
    let mut results = Vec::new();
    for path in configuration.nessus_files() {
        let metadata = match std::fs::metadata(path) {
            Ok(metadata) => metadata,
            Err(error) => {
                eprintln!("sk3w3r: {}: {error}", path.display());
                return ExitCode::from(2);
            }
        };
        if metadata.len() > MAX_NESSUS_FILE_BYTES {
            eprintln!("sk3w3r: {}: Nessus file is too large", path.display());
            return ExitCode::from(2);
        }
        let data = match std::fs::read(path) {
            Ok(data) => data,
            Err(error) => {
                eprintln!("sk3w3r: {}: {error}", path.display());
                return ExitCode::from(2);
            }
        };
        let document = match parse_nessus(&data) {
            Ok(document) => document,
            Err(error) => {
                eprintln!("sk3w3r: {}: {error}", path.display());
                return ExitCode::from(2);
            }
        };
        results.push(NessusFileResult::new(path.clone(), document));
    }
    let content = match format {
        OutputFormat::Text => nessus_report::render_text(&results),
        OutputFormat::Json => nessus_report::render_json_report(&results),
        _ => String::new(),
    };
    if let Some(path) = configuration.output() {
        if let Err(error) = std::fs::write(path, content) {
            eprintln!("sk3w3r: cannot write report: {error}");
            return ExitCode::from(2);
        }
    } else {
        print!("{content}");
    }
    if let Some(threshold) = configuration.fail_on() {
        if results.iter().any(|result| {
            result
                .document()
                .findings()
                .iter()
                .any(|finding| finding.severity().meets(threshold))
        }) {
            eprintln!("sk3w3r: findings meet the --fail-on threshold");
            return ExitCode::from(1);
        }
    }
    ExitCode::SUCCESS
}

fn run_trivy_import(configuration: &Cli) -> ExitCode {
    let format = configuration.format();
    if !matches!(format, OutputFormat::Text | OutputFormat::Json) {
        eprintln!("sk3w3r: Trivy import supports --format text|json");
        return ExitCode::from(2);
    }
    let mut results = Vec::new();
    for path in configuration.trivy_files() {
        let metadata = match std::fs::metadata(path) {
            Ok(metadata) => metadata,
            Err(error) => {
                eprintln!("sk3w3r: {}: {error}", path.display());
                return ExitCode::from(2);
            }
        };
        if metadata.len() > MAX_TRIVY_FILE_BYTES {
            eprintln!("sk3w3r: {}: Trivy file is too large", path.display());
            return ExitCode::from(2);
        }
        let data = match std::fs::read(path) {
            Ok(data) => data,
            Err(error) => {
                eprintln!("sk3w3r: {}: {error}", path.display());
                return ExitCode::from(2);
            }
        };
        let document = match parse_trivy(&data) {
            Ok(document) => document,
            Err(error) => {
                eprintln!("sk3w3r: {}: {error}", path.display());
                return ExitCode::from(2);
            }
        };
        results.push(TrivyFileResult::new(path.clone(), document));
    }
    let content = match format {
        OutputFormat::Text => trivy_report::render_text(&results),
        OutputFormat::Json => trivy_report::render_json_report(&results),
        _ => String::new(),
    };
    if let Some(path) = configuration.output() {
        if let Err(error) = std::fs::write(path, content) {
            eprintln!("sk3w3r: cannot write report: {error}");
            return ExitCode::from(2);
        }
    } else {
        print!("{content}");
    }
    if let Some(threshold) = configuration.fail_on() {
        if results.iter().any(|result| {
            result
                .document()
                .findings()
                .iter()
                .any(|finding| finding.severity().meets(threshold))
        }) {
            eprintln!("sk3w3r: findings meet the --fail-on threshold");
            return ExitCode::from(1);
        }
    }
    ExitCode::SUCCESS
}

fn run_generic_json_import(configuration: &Cli) -> ExitCode {
    let format = configuration.format();
    if !matches!(format, OutputFormat::Text | OutputFormat::Json) {
        eprintln!("sk3w3r: generic JSON import supports --format text|json");
        return ExitCode::from(2);
    }
    let mut results = Vec::new();
    for path in configuration.generic_json_files() {
        let metadata = match std::fs::metadata(path) {
            Ok(metadata) => metadata,
            Err(error) => {
                eprintln!("sk3w3r: {}: {error}", path.display());
                return ExitCode::from(2);
            }
        };
        if metadata.len() > u64::try_from(MAX_GENERIC_JSON_FILE_BYTES).unwrap_or(u64::MAX) {
            eprintln!(
                "sk3w3r: {}: generic JSON file exceeds {} MiB",
                path.display(),
                MAX_GENERIC_JSON_FILE_BYTES / (1024 * 1024)
            );
            return ExitCode::from(2);
        }
        let data = match std::fs::read(path) {
            Ok(data) => data,
            Err(error) => {
                eprintln!("sk3w3r: {}: {error}", path.display());
                return ExitCode::from(2);
            }
        };
        let document = match audit_generic_json(&data) {
            Ok(document) => document,
            Err(error) => {
                eprintln!("sk3w3r: {}: {error}", path.display());
                return ExitCode::from(2);
            }
        };
        results.push(GenericJsonFileResult::new(path.clone(), document));
    }
    let content = match format {
        OutputFormat::Text => generic_json_report::render_text(&results),
        OutputFormat::Json => generic_json_report::render_json_report(&results),
        _ => String::new(),
    };
    if let Some(path) = configuration.output() {
        if let Err(error) = std::fs::write(path, content) {
            eprintln!("sk3w3r: cannot write report: {error}");
            return ExitCode::from(2);
        }
    } else {
        print!("{content}");
    }
    if let Some(threshold) = configuration.fail_on() {
        if results.iter().any(|result| {
            result
                .document()
                .findings()
                .iter()
                .any(|finding| finding.severity().meets(threshold))
        }) {
            eprintln!("sk3w3r: findings meet the --fail-on threshold");
            return ExitCode::from(1);
        }
    }
    ExitCode::SUCCESS
}

fn run_csv_import(configuration: &Cli) -> ExitCode {
    let format = configuration.format();
    if !matches!(format, OutputFormat::Text | OutputFormat::Json) {
        eprintln!("sk3w3r: CSV import mode supports --format text|json");
        return ExitCode::from(2);
    }
    if !configuration.crls().is_empty()
        || configuration.fetch_crl()
        || configuration.fetch_aia()
        || configuration.fetch_ocsp()
        || configuration.ca_bundle().is_some()
    {
        eprintln!("sk3w3r: CSV import mode has no certificate chain to validate");
        return ExitCode::from(2);
    }
    let mut results = Vec::new();
    for path in configuration.csv_files() {
        let metadata = match std::fs::metadata(path) {
            Ok(metadata) => metadata,
            Err(error) => {
                eprintln!("sk3w3r: {}: {error}", path.display());
                return ExitCode::from(2);
            }
        };
        if metadata.len() > MAX_CSV_FILE_BYTES {
            eprintln!(
                "sk3w3r: {}: CSV file exceeds {} MiB",
                path.display(),
                MAX_CSV_FILE_BYTES / (1024 * 1024)
            );
            return ExitCode::from(2);
        }
        let data = match std::fs::read(path) {
            Ok(data) => data,
            Err(error) => {
                eprintln!("sk3w3r: {}: {error}", path.display());
                return ExitCode::from(2);
            }
        };
        let document = match parse_csv(&data) {
            Ok(document) => document,
            Err(error) => {
                eprintln!("sk3w3r: {}: {error}", path.display());
                return ExitCode::from(2);
            }
        };
        results.push(CsvFileResult::new(path.clone(), document));
    }
    let content = match format {
        OutputFormat::Text => csv_import_report::render_text(&results),
        OutputFormat::Json => csv_import_report::render_json_report(&results),
        _ => String::new(),
    };
    if let Some(path) = configuration.output() {
        if let Err(error) = std::fs::write(path, content) {
            eprintln!("sk3w3r: cannot write report: {error}");
            return ExitCode::from(2);
        }
    } else {
        print!("{content}");
    }
    if let Some(threshold) = configuration.fail_on() {
        if results.iter().any(|result| {
            result.document().rows().iter().any(|row| {
                row.findings()
                    .iter()
                    .any(|finding| finding.severity().meets(threshold))
            })
        }) {
            eprintln!("sk3w3r: findings meet the --fail-on threshold");
            return ExitCode::from(1);
        }
    }
    ExitCode::SUCCESS
}

fn load_spdx(path: &Path) -> Result<SpdxDocument, String> {
    let metadata =
        std::fs::metadata(path).map_err(|error| format!("{}: {error}", path.display()))?;
    if metadata.len() > MAX_SPDX_FILE_BYTES {
        return Err(format!(
            "{}: SPDX file exceeds {} MiB",
            path.display(),
            MAX_SPDX_FILE_BYTES / (1024 * 1024)
        ));
    }
    let data = std::fs::read(path).map_err(|error| format!("{}: {error}", path.display()))?;
    parse_spdx_auto(&data).map_err(|error| format!("{}: {error}", path.display()))
}

fn run_csr_audit(configuration: &Cli) -> ExitCode {
    let format = configuration.format();
    if !matches!(format, OutputFormat::Text | OutputFormat::Json) {
        eprintln!("sk3w3r: CSR mode supports --format text|json");
        return ExitCode::from(2);
    }
    if !configuration.crls().is_empty()
        || configuration.fetch_crl()
        || configuration.fetch_aia()
        || configuration.fetch_ocsp()
    {
        eprintln!("sk3w3r: CSR mode does not apply CRL/AIA/OCSP options");
        return ExitCode::from(2);
    }
    if configuration.ca_bundle().is_some() {
        eprintln!("sk3w3r: CSR mode has no chain to validate against trust anchors");
        return ExitCode::from(2);
    }
    let mut results = Vec::new();
    for path in configuration.csr_files() {
        let metadata = match std::fs::metadata(path) {
            Ok(metadata) => metadata,
            Err(error) => {
                eprintln!("sk3w3r: {}: {error}", path.display());
                return ExitCode::from(2);
            }
        };
        if metadata.len() > MAX_CSR_FILE_BYTES {
            eprintln!(
                "sk3w3r: {}: CSR file exceeds {} MiB",
                path.display(),
                MAX_CSR_FILE_BYTES / (1024 * 1024)
            );
            return ExitCode::from(2);
        }
        let data = match std::fs::read(path) {
            Ok(data) => data,
            Err(error) => {
                eprintln!("sk3w3r: {}: {error}", path.display());
                return ExitCode::from(2);
            }
        };
        let entries = match audit_csr_file(&data) {
            Ok(entries) => entries,
            Err(error) => {
                eprintln!("sk3w3r: {}: {error}", path.display());
                return ExitCode::from(2);
            }
        };
        results.push(CsrFileResult::new(path.clone(), entries));
    }
    let content = match format {
        OutputFormat::Text => csr_report::render_text(&results),
        OutputFormat::Json => csr_report::render_json_report(&results),
        _ => String::new(),
    };
    if let Some(path) = configuration.output() {
        if let Err(error) = std::fs::write(path, content) {
            eprintln!("sk3w3r: cannot write report: {error}");
            return ExitCode::from(2);
        }
    } else {
        print!("{content}");
    }
    if let Some(threshold) = configuration.fail_on() {
        if results.iter().any(|result| {
            result.entries().iter().any(|entry| {
                entry
                    .risk()
                    .findings()
                    .iter()
                    .any(|finding| finding.severity().meets(threshold))
            })
        }) {
            eprintln!("sk3w3r: findings meet the --fail-on threshold");
            return ExitCode::from(1);
        }
    }
    ExitCode::SUCCESS
}

fn run_public_key_audit(configuration: &Cli) -> ExitCode {
    let format = configuration.format();
    if !matches!(format, OutputFormat::Text | OutputFormat::Json) {
        eprintln!("sk3w3r: public-key mode supports --format text|json");
        return ExitCode::from(2);
    }
    if !configuration.crls().is_empty()
        || configuration.fetch_crl()
        || configuration.fetch_aia()
        || configuration.fetch_ocsp()
    {
        eprintln!("sk3w3r: public-key mode does not apply CRL/AIA/OCSP options");
        return ExitCode::from(2);
    }
    if configuration.ca_bundle().is_some() {
        eprintln!("sk3w3r: public-key mode has no certificate chain to validate");
        return ExitCode::from(2);
    }
    let mut results = Vec::new();
    for path in configuration.public_key_files() {
        let metadata = match std::fs::metadata(path) {
            Ok(metadata) => metadata,
            Err(error) => {
                eprintln!("sk3w3r: {}: {error}", path.display());
                return ExitCode::from(2);
            }
        };
        if metadata.len() > MAX_PUBLIC_KEY_FILE_BYTES {
            eprintln!(
                "sk3w3r: {}: public-key file exceeds {} MiB",
                path.display(),
                MAX_PUBLIC_KEY_FILE_BYTES / (1024 * 1024)
            );
            return ExitCode::from(2);
        }
        let data = match std::fs::read(path) {
            Ok(data) => data,
            Err(error) => {
                eprintln!("sk3w3r: {}: {error}", path.display());
                return ExitCode::from(2);
            }
        };
        let entries = match audit_public_key_file(&data) {
            Ok(entries) => entries,
            Err(error) => {
                eprintln!("sk3w3r: {}: {error}", path.display());
                return ExitCode::from(2);
            }
        };
        results.push(PublicKeyFileResult::new(path.clone(), entries));
    }
    let content = match format {
        OutputFormat::Text => public_key_report::render_text(&results),
        OutputFormat::Json => public_key_report::render_json_report(&results),
        _ => String::new(),
    };
    if let Some(path) = configuration.output() {
        if let Err(error) = std::fs::write(path, content) {
            eprintln!("sk3w3r: cannot write report: {error}");
            return ExitCode::from(2);
        }
    } else {
        print!("{content}");
    }
    if let Some(threshold) = configuration.fail_on() {
        if results.iter().any(|result| {
            result.entries().iter().any(|entry| {
                entry
                    .risk()
                    .findings()
                    .iter()
                    .any(|finding| finding.severity().meets(threshold))
            })
        }) {
            eprintln!("sk3w3r: findings meet the --fail-on threshold");
            return ExitCode::from(1);
        }
    }
    ExitCode::SUCCESS
}

fn run_jwk_audit(configuration: &Cli) -> ExitCode {
    let format = configuration.format();
    if !matches!(format, OutputFormat::Text | OutputFormat::Json) {
        eprintln!("sk3w3r: JWK mode supports --format text|json");
        return ExitCode::from(2);
    }
    if !configuration.crls().is_empty()
        || configuration.fetch_crl()
        || configuration.fetch_aia()
        || configuration.fetch_ocsp()
    {
        eprintln!("sk3w3r: JWK mode does not apply CRL/AIA/OCSP options");
        return ExitCode::from(2);
    }
    if configuration.ca_bundle().is_some() {
        eprintln!("sk3w3r: JWK mode has no certificate chain to validate");
        return ExitCode::from(2);
    }
    let mut results = Vec::new();
    for path in configuration.jwk_files() {
        let metadata = match std::fs::metadata(path) {
            Ok(metadata) => metadata,
            Err(error) => {
                eprintln!("sk3w3r: {}: {error}", path.display());
                return ExitCode::from(2);
            }
        };
        if metadata.len() > MAX_JWK_FILE_BYTES {
            eprintln!(
                "sk3w3r: {}: JWK file exceeds {} MiB",
                path.display(),
                MAX_JWK_FILE_BYTES / (1024 * 1024)
            );
            return ExitCode::from(2);
        }
        let data = match std::fs::read(path) {
            Ok(data) => data,
            Err(error) => {
                eprintln!("sk3w3r: {}: {error}", path.display());
                return ExitCode::from(2);
            }
        };
        let set = match parse_jwk_set(&data) {
            Ok(set) => set,
            Err(error) => {
                eprintln!("sk3w3r: {}: {error}", path.display());
                return ExitCode::from(2);
            }
        };
        results.push(JwkFileResult::new(path.clone(), set));
    }
    let content = match format {
        OutputFormat::Text => jwk_report::render_text(&results),
        OutputFormat::Json => jwk_report::render_json_report(&results),
        _ => String::new(),
    };
    if let Some(path) = configuration.output() {
        if let Err(error) = std::fs::write(path, content) {
            eprintln!("sk3w3r: cannot write report: {error}");
            return ExitCode::from(2);
        }
    } else {
        print!("{content}");
    }
    if let Some(threshold) = configuration.fail_on() {
        if results.iter().any(|result| {
            result.set().keys().iter().any(|key| {
                key.findings()
                    .iter()
                    .any(|finding| finding.severity().meets(threshold))
            })
        }) {
            eprintln!("sk3w3r: findings meet the --fail-on threshold");
            return ExitCode::from(1);
        }
    }
    ExitCode::SUCCESS
}

#[derive(Debug)]
enum CoseKeyMaterial {
    Hmac(Vec<u8>),
    Public(Vec<u8>),
}

#[derive(Debug)]
enum JwtKeyMaterial {
    Hmac(Vec<u8>),
    Public(Vec<u8>),
}

#[allow(clippy::too_many_lines)] // One JWT mode dispatch with key-file validation.
fn run_jwt_audit(configuration: &Cli) -> ExitCode {
    let format = configuration.format();
    if !matches!(format, OutputFormat::Text | OutputFormat::Json) {
        eprintln!("sk3w3r: JWT mode supports --format text|json");
        return ExitCode::from(2);
    }
    if !configuration.crls().is_empty()
        || configuration.fetch_crl()
        || configuration.fetch_aia()
        || configuration.fetch_ocsp()
    {
        eprintln!("sk3w3r: JWT mode does not apply CRL/AIA/OCSP options");
        return ExitCode::from(2);
    }
    if configuration.ca_bundle().is_some() {
        eprintln!("sk3w3r: JWT mode does not verify signatures against trust anchors");
        return ExitCode::from(2);
    }
    let key_material = if let Some(path) = configuration.jwt_hmac_key_file() {
        let metadata = match std::fs::metadata(path) {
            Ok(metadata) => metadata,
            Err(error) => {
                eprintln!("sk3w3r: {}: {error}", path.display());
                return ExitCode::from(2);
            }
        };
        if metadata.len() > u64::try_from(MAX_JWT_HMAC_KEY_BYTES).unwrap_or(u64::MAX) {
            eprintln!(
                "sk3w3r: {}: JWT HMAC key exceeds {} KiB",
                path.display(),
                MAX_JWT_HMAC_KEY_BYTES / 1024
            );
            return ExitCode::from(2);
        }
        match std::fs::read(path) {
            Ok(data) if !data.is_empty() => Some(JwtKeyMaterial::Hmac(data)),
            Ok(_) => {
                eprintln!("sk3w3r: {}: JWT HMAC key is empty", path.display());
                return ExitCode::from(2);
            }
            Err(error) => {
                eprintln!("sk3w3r: {}: {error}", path.display());
                return ExitCode::from(2);
            }
        }
    } else if let Some(path) = configuration.jwt_public_key_file() {
        let metadata = match std::fs::metadata(path) {
            Ok(metadata) => metadata,
            Err(error) => {
                eprintln!("sk3w3r: {}: {error}", path.display());
                return ExitCode::from(2);
            }
        };
        if metadata.len() > MAX_PUBLIC_KEY_FILE_BYTES {
            eprintln!(
                "sk3w3r: {}: public-key file exceeds {} MiB",
                path.display(),
                MAX_PUBLIC_KEY_FILE_BYTES / (1024 * 1024)
            );
            return ExitCode::from(2);
        }
        let data = match std::fs::read(path) {
            Ok(data) => data,
            Err(error) => {
                eprintln!("sk3w3r: {}: {error}", path.display());
                return ExitCode::from(2);
            }
        };
        let ders = match parse_public_key_ders(&data) {
            Ok(ders) => ders,
            Err(error) => {
                eprintln!("sk3w3r: {}: {error}", path.display());
                return ExitCode::from(2);
            }
        };
        let Some(der) = ders.into_iter().next() else {
            eprintln!("sk3w3r: {}: no public key found", path.display());
            return ExitCode::from(2);
        };
        Some(JwtKeyMaterial::Public(der))
    } else {
        None
    };
    let mut results = Vec::new();
    for path in configuration.jwt_files() {
        let metadata = match std::fs::metadata(path) {
            Ok(metadata) => metadata,
            Err(error) => {
                eprintln!("sk3w3r: {}: {error}", path.display());
                return ExitCode::from(2);
            }
        };
        if metadata.len() > MAX_JWT_FILE_BYTES {
            eprintln!(
                "sk3w3r: {}: JWT file exceeds {} MiB",
                path.display(),
                MAX_JWT_FILE_BYTES / (1024 * 1024)
            );
            return ExitCode::from(2);
        }
        let data = match std::fs::read(path) {
            Ok(data) => data,
            Err(error) => {
                eprintln!("sk3w3r: {}: {error}", path.display());
                return ExitCode::from(2);
            }
        };
        let file = match audit_jwt_file(&data) {
            Ok(file) => file,
            Err(error) => {
                eprintln!("sk3w3r: {}: {error}", path.display());
                return ExitCode::from(2);
            }
        };
        let result = if let Some(key) = key_material.as_ref() {
            let verify_key = match key {
                JwtKeyMaterial::Hmac(data) => JwtVerifyKey::Hmac(data),
                JwtKeyMaterial::Public(data) => JwtVerifyKey::PublicKey(data),
            };
            let verifications = file
                .tokens()
                .iter()
                .map(|token| verify_token(token, &verify_key))
                .collect();
            JwtFileResult::with_verifications(path.clone(), file, verifications)
        } else {
            JwtFileResult::new(path.clone(), file)
        };
        results.push(result);
    }
    let content = match format {
        OutputFormat::Text => jwt_report::render_text(&results),
        OutputFormat::Json => jwt_report::render_json_report(&results),
        _ => String::new(),
    };
    if let Some(path) = configuration.output() {
        if let Err(error) = std::fs::write(path, content) {
            eprintln!("sk3w3r: cannot write report: {error}");
            return ExitCode::from(2);
        }
    } else {
        print!("{content}");
    }
    if let Some(threshold) = configuration.fail_on() {
        if results.iter().any(|result| {
            result.file().tokens().iter().any(|token| {
                token
                    .findings()
                    .iter()
                    .any(|finding| finding.severity().meets(threshold))
            }) || (result
                .verifications()
                .is_some_and(|values| values.contains(&JwtVerification::Failed))
                && sk3w3r::risk::Severity::High.meets(threshold))
        }) {
            eprintln!("sk3w3r: findings meet the --fail-on threshold");
            return ExitCode::from(1);
        }
    }
    ExitCode::SUCCESS
}

fn load_openpgp_bytes(path: &Path) -> Result<Vec<u8>, String> {
    let metadata =
        std::fs::metadata(path).map_err(|error| format!("{}: {error}", path.display()))?;
    if metadata.len() > MAX_OPENPGP_FILE_BYTES {
        return Err(format!(
            "{}: OpenPGP file exceeds {} MiB",
            path.display(),
            MAX_OPENPGP_FILE_BYTES / (1024 * 1024)
        ));
    }
    std::fs::read(path).map_err(|error| format!("{}: {error}", path.display()))
}

fn run_ssh_key_audit(configuration: &Cli) -> ExitCode {
    let format = configuration.format();
    if !matches!(format, OutputFormat::Text | OutputFormat::Json) {
        eprintln!("sk3w3r: SSH-key mode supports --format text|json");
        return ExitCode::from(2);
    }
    if !configuration.crls().is_empty()
        || configuration.fetch_crl()
        || configuration.fetch_aia()
        || configuration.fetch_ocsp()
    {
        eprintln!("sk3w3r: SSH-key mode does not apply CRL/AIA/OCSP options");
        return ExitCode::from(2);
    }
    if configuration.ca_bundle().is_some() {
        eprintln!(
            "sk3w3r: SSH-key mode does not validate certificate chains against TLS trust anchors"
        );
        return ExitCode::from(2);
    }
    let mut results = Vec::new();
    for path in configuration.ssh_key_files() {
        let metadata = match std::fs::metadata(path) {
            Ok(metadata) => metadata,
            Err(error) => {
                eprintln!("sk3w3r: {}: {error}", path.display());
                return ExitCode::from(2);
            }
        };
        if metadata.len() > MAX_SSH_KEY_FILE_BYTES {
            eprintln!(
                "sk3w3r: {}: SSH-key file exceeds {} MiB",
                path.display(),
                MAX_SSH_KEY_FILE_BYTES / (1024 * 1024)
            );
            return ExitCode::from(2);
        }
        let data = match std::fs::read(path) {
            Ok(data) => data,
            Err(error) => {
                eprintln!("sk3w3r: {}: {error}", path.display());
                return ExitCode::from(2);
            }
        };
        let file = match audit_ssh_key_file(&data) {
            Ok(file) => file,
            Err(error) => {
                eprintln!("sk3w3r: {}: {error}", path.display());
                return ExitCode::from(2);
            }
        };
        results.push(SshKeyFileResult::new(path.clone(), file));
    }
    let content = match format {
        OutputFormat::Text => ssh_key_report::render_text(&results),
        OutputFormat::Json => ssh_key_report::render_json_report(&results),
        _ => String::new(),
    };
    if let Some(path) = configuration.output() {
        if let Err(error) = std::fs::write(path, content) {
            eprintln!("sk3w3r: cannot write report: {error}");
            return ExitCode::from(2);
        }
    } else {
        print!("{content}");
    }
    if let Some(threshold) = configuration.fail_on() {
        if results.iter().any(|result| {
            result.file().keys().iter().any(|key| {
                key.findings()
                    .iter()
                    .any(|finding| finding.severity().meets(threshold))
            })
        }) {
            eprintln!("sk3w3r: findings meet the --fail-on threshold");
            return ExitCode::from(1);
        }
    }
    ExitCode::SUCCESS
}

fn run_wireguard_audit(configuration: &Cli) -> ExitCode {
    let format = configuration.format();
    if !matches!(format, OutputFormat::Text | OutputFormat::Json) {
        eprintln!("sk3w3r: WireGuard mode supports --format text|json");
        return ExitCode::from(2);
    }
    if !configuration.crls().is_empty()
        || configuration.fetch_crl()
        || configuration.fetch_aia()
        || configuration.fetch_ocsp()
    {
        eprintln!("sk3w3r: WireGuard mode does not apply CRL/AIA/OCSP options");
        return ExitCode::from(2);
    }
    if configuration.ca_bundle().is_some() {
        eprintln!("sk3w3r: WireGuard mode has no certificate chain to validate");
        return ExitCode::from(2);
    }
    let mut results = Vec::new();
    for path in configuration.wireguard_files() {
        let metadata = match std::fs::metadata(path) {
            Ok(metadata) => metadata,
            Err(error) => {
                eprintln!("sk3w3r: {}: {error}", path.display());
                return ExitCode::from(2);
            }
        };
        if metadata.len() > MAX_WIREGUARD_FILE_BYTES {
            eprintln!(
                "sk3w3r: {}: WireGuard file exceeds {} MiB",
                path.display(),
                MAX_WIREGUARD_FILE_BYTES / (1024 * 1024)
            );
            return ExitCode::from(2);
        }
        let data = match std::fs::read(path) {
            Ok(data) => data,
            Err(error) => {
                eprintln!("sk3w3r: {}: {error}", path.display());
                return ExitCode::from(2);
            }
        };
        let config = match audit_wireguard_config(&data) {
            Ok(config) => config,
            Err(error) => {
                eprintln!("sk3w3r: {}: {error}", path.display());
                return ExitCode::from(2);
            }
        };
        results.push(WireGuardFileResult::new(path.clone(), config));
    }
    let content = match format {
        OutputFormat::Text => wireguard_report::render_text(&results),
        OutputFormat::Json => wireguard_report::render_json_report(&results),
        _ => String::new(),
    };
    if let Some(path) = configuration.output() {
        if let Err(error) = std::fs::write(path, content) {
            eprintln!("sk3w3r: cannot write report: {error}");
            return ExitCode::from(2);
        }
    } else {
        print!("{content}");
    }
    if let Some(threshold) = configuration.fail_on() {
        if results.iter().any(|result| {
            result
                .config()
                .findings()
                .iter()
                .any(|finding| finding.severity().meets(threshold))
        }) {
            eprintln!("sk3w3r: findings meet the --fail-on threshold");
            return ExitCode::from(1);
        }
    }
    ExitCode::SUCCESS
}

#[allow(clippy::too_many_lines)] // PKCS#12 trust, password, and report orchestration.
fn run_pkcs12_audit(configuration: &Cli) -> ExitCode {
    let format = configuration.format();
    if !matches!(format, OutputFormat::Text | OutputFormat::Json) {
        eprintln!("sk3w3r: PKCS#12 mode supports --format text|json");
        return ExitCode::from(2);
    }
    if configuration.fetch_crl() || configuration.fetch_aia() || configuration.fetch_ocsp() {
        eprintln!("sk3w3r: PKCS#12 mode does not fetch CRL/AIA/OCSP data");
        return ExitCode::from(2);
    }
    let trust_store = match configuration.ca_bundle() {
        Some(path) => match TrustStore::load(path) {
            Ok(store) => Some(store),
            Err(error) => {
                eprintln!("sk3w3r: {}: {error}", path.display());
                return ExitCode::from(2);
            }
        },
        None if configuration.no_system_roots() => None,
        None => match TrustStore::load_default() {
            Ok(store) => store,
            Err(error) => {
                eprintln!("sk3w3r: system trust store unavailable: {error}");
                None
            }
        },
    };
    let revocation_store = match RevocationStore::load_many(configuration.crls()) {
        Ok(store) => store,
        Err(error) => {
            eprintln!("sk3w3r: CRL load failed: {error}");
            return ExitCode::from(2);
        }
    };
    let mut password = match load_pkcs12_password(configuration) {
        Ok(password) => password,
        Err(error) => {
            eprintln!("sk3w3r: {error}");
            return ExitCode::from(2);
        }
    };
    let mut results = Vec::new();
    for path in configuration.pkcs12_files() {
        let metadata = match std::fs::metadata(path) {
            Ok(metadata) => metadata,
            Err(error) => {
                password.fill(0);
                eprintln!("sk3w3r: {}: {error}", path.display());
                return ExitCode::from(2);
            }
        };
        if metadata.len() > MAX_PKCS12_FILE_BYTES {
            password.fill(0);
            eprintln!(
                "sk3w3r: {}: PKCS#12 file exceeds {} MiB",
                path.display(),
                MAX_PKCS12_FILE_BYTES / (1024 * 1024)
            );
            return ExitCode::from(2);
        }
        let data = match std::fs::read(path) {
            Ok(data) => data,
            Err(error) => {
                password.fill(0);
                eprintln!("sk3w3r: {}: {error}", path.display());
                return ExitCode::from(2);
            }
        };
        let audit = match audit_pkcs12(&data, &password) {
            Ok(audit) => audit,
            Err(error) => {
                password.fill(0);
                eprintln!("sk3w3r: {}: {error}", path.display());
                return ExitCode::from(2);
            }
        };
        let revocation = revocation_store
            .as_ref()
            .map_or(RevocationStatus::NotConfigured, |store| {
                store.check(audit.certificates())
            });
        let trusted = trust_store
            .as_ref()
            .filter(|_store| !audit.certificates().is_empty())
            .map(|store| {
                let chain: Vec<&[u8]> = audit
                    .certificates()
                    .iter()
                    .map(sk3w3r::probe::CertificateSummary::der)
                    .collect();
                store.is_trusted(&chain)
            });
        let risk = risk::evaluate_local_certificates(
            audit.certificates(),
            configuration.risk_policy(),
            risk::current_year(),
            configuration.required_policies(),
        )
        .with_revocation(revocation)
        .with_trust(trusted);
        results.push(Pkcs12FileResult::new(
            path.clone(),
            audit,
            risk,
            revocation,
            trusted,
        ));
    }
    password.fill(0);
    let content = match format {
        OutputFormat::Text => pkcs12_report::render_text(&results),
        OutputFormat::Json => pkcs12_report::render_json_report(&results),
        _ => String::new(),
    };
    if let Some(path) = configuration.output() {
        if let Err(error) = std::fs::write(path, content) {
            eprintln!("sk3w3r: cannot write report: {error}");
            return ExitCode::from(2);
        }
    } else {
        print!("{content}");
    }
    if let Some(threshold) = configuration.fail_on() {
        if results.iter().any(|result| {
            result
                .risk()
                .findings()
                .iter()
                .any(|finding| finding.severity().meets(threshold))
        }) {
            eprintln!("sk3w3r: findings meet the --fail-on threshold");
            return ExitCode::from(1);
        }
    }
    ExitCode::SUCCESS
}

fn run_pkcs8_audit(configuration: &Cli) -> ExitCode {
    let format = configuration.format();
    if !matches!(format, OutputFormat::Text | OutputFormat::Json) {
        eprintln!("sk3w3r: PKCS#8 mode supports --format text|json");
        return ExitCode::from(2);
    }
    if !configuration.crls().is_empty()
        || configuration.fetch_crl()
        || configuration.fetch_aia()
        || configuration.fetch_ocsp()
        || configuration.ca_bundle().is_some()
        || !configuration.required_policies().is_empty()
        || !configuration.ct_logs().is_empty()
        || !configuration.ct_log_urls().is_empty()
        || configuration.ct_log_list().is_some()
    {
        eprintln!("sk3w3r: PKCS#8 mode has no certificate chain to validate");
        return ExitCode::from(2);
    }
    let mut results = Vec::new();
    for path in configuration.pkcs8_files() {
        let metadata = match std::fs::metadata(path) {
            Ok(metadata) => metadata,
            Err(error) => {
                eprintln!("sk3w3r: {}: {error}", path.display());
                return ExitCode::from(2);
            }
        };
        if metadata.len() > MAX_PKCS8_FILE_BYTES {
            eprintln!(
                "sk3w3r: {}: PKCS#8 file exceeds {} MiB",
                path.display(),
                MAX_PKCS8_FILE_BYTES / (1024 * 1024)
            );
            return ExitCode::from(2);
        }
        let data = match std::fs::read(path) {
            Ok(data) => data,
            Err(error) => {
                eprintln!("sk3w3r: {}: {error}", path.display());
                return ExitCode::from(2);
            }
        };
        let audit = match audit_pkcs8(&data) {
            Ok(audit) => audit,
            Err(error) => {
                eprintln!("sk3w3r: {}: {error}", path.display());
                return ExitCode::from(2);
            }
        };
        results.push(Pkcs8FileResult::new(path.clone(), audit));
    }
    let content = match format {
        OutputFormat::Text => pkcs8_report::render_text(&results),
        OutputFormat::Json => pkcs8_report::render_json_report(&results),
        _ => String::new(),
    };
    if let Some(path) = configuration.output() {
        if let Err(error) = std::fs::write(path, content) {
            eprintln!("sk3w3r: cannot write report: {error}");
            return ExitCode::from(2);
        }
    } else {
        print!("{content}");
    }
    if let Some(threshold) = configuration.fail_on() {
        if results.iter().any(|result| {
            result.audit().entries().iter().any(|entry| {
                entry
                    .findings()
                    .iter()
                    .any(|finding| finding.severity().meets(threshold))
            })
        }) {
            eprintln!("sk3w3r: findings meet the --fail-on threshold");
            return ExitCode::from(1);
        }
    }
    ExitCode::SUCCESS
}

#[allow(clippy::too_many_lines)] // One JKS mode dispatch with trust and CRL setup.
fn run_jks_audit(configuration: &Cli) -> ExitCode {
    let format = configuration.format();
    if !matches!(format, OutputFormat::Text | OutputFormat::Json) {
        eprintln!("sk3w3r: JKS mode supports --format text|json");
        return ExitCode::from(2);
    }
    if configuration.fetch_crl() || configuration.fetch_aia() || configuration.fetch_ocsp() {
        eprintln!("sk3w3r: JKS mode does not fetch CRL/AIA/OCSP data");
        return ExitCode::from(2);
    }
    let trust_store = match configuration.ca_bundle() {
        Some(path) => match TrustStore::load(path) {
            Ok(store) => Some(store),
            Err(error) => {
                eprintln!("sk3w3r: {}: {error}", path.display());
                return ExitCode::from(2);
            }
        },
        None if configuration.no_system_roots() => None,
        None => match TrustStore::load_default() {
            Ok(store) => store,
            Err(error) => {
                eprintln!("sk3w3r: system trust store unavailable: {error}");
                None
            }
        },
    };
    let revocation_store = match RevocationStore::load_many(configuration.crls()) {
        Ok(store) => store,
        Err(error) => {
            eprintln!("sk3w3r: CRL load failed: {error}");
            return ExitCode::from(2);
        }
    };
    let mut results = Vec::new();
    for path in configuration.jks_files() {
        let metadata = match std::fs::metadata(path) {
            Ok(metadata) => metadata,
            Err(error) => {
                eprintln!("sk3w3r: {}: {error}", path.display());
                return ExitCode::from(2);
            }
        };
        if metadata.len() > u64::try_from(MAX_JKS_FILE_BYTES).unwrap_or(u64::MAX) {
            eprintln!(
                "sk3w3r: {}: JKS file exceeds {} MiB",
                path.display(),
                MAX_JKS_FILE_BYTES / (1024 * 1024)
            );
            return ExitCode::from(2);
        }
        let data = match std::fs::read(path) {
            Ok(data) => data,
            Err(error) => {
                eprintln!("sk3w3r: {}: {error}", path.display());
                return ExitCode::from(2);
            }
        };
        let audit = match audit_jks(
            &data,
            configuration.risk_policy(),
            risk::current_year(),
            trust_store.as_ref(),
            revocation_store.as_ref(),
            configuration.required_policies(),
        ) {
            Ok(audit) => audit,
            Err(error) => {
                eprintln!("sk3w3r: {}: {error}", path.display());
                return ExitCode::from(2);
            }
        };
        results.push(JksFileResult::new(path.clone(), audit));
    }
    let content = match format {
        OutputFormat::Text => jks_report::render_text(&results),
        OutputFormat::Json => jks_report::render_json_report(&results),
        _ => String::new(),
    };
    if let Some(path) = configuration.output() {
        if let Err(error) = std::fs::write(path, content) {
            eprintln!("sk3w3r: cannot write report: {error}");
            return ExitCode::from(2);
        }
    } else {
        print!("{content}");
    }
    if let Some(threshold) = configuration.fail_on() {
        if results.iter().any(|result| {
            result.audit().entries().iter().any(|entry| {
                entry
                    .findings()
                    .iter()
                    .any(|finding| finding.severity().meets(threshold))
                    || entry
                        .risk()
                        .findings()
                        .iter()
                        .any(|finding| finding.severity().meets(threshold))
            })
        }) {
            eprintln!("sk3w3r: findings meet the --fail-on threshold");
            return ExitCode::from(1);
        }
    }
    ExitCode::SUCCESS
}

fn load_pkcs12_password(configuration: &Cli) -> Result<Vec<u8>, String> {
    if let Some(password) = configuration.pkcs12_password() {
        return Ok(password.as_bytes().to_vec());
    }
    let Some(path) = configuration.pkcs12_password_file() else {
        return Ok(Vec::new());
    };
    let metadata =
        std::fs::metadata(path).map_err(|error| format!("{}: {error}", path.display()))?;
    if metadata.len()
        > u64::try_from(MAX_PKCS12_PASSWORD_BYTES)
            .unwrap_or(u64::MAX)
            .saturating_add(2)
    {
        return Err(format!(
            "{}: PKCS#12 password file is too large",
            path.display()
        ));
    }
    let mut data = std::fs::read(path).map_err(|error| format!("{}: {error}", path.display()))?;
    while data
        .last()
        .is_some_and(|byte| matches!(byte, b'\n' | b'\r'))
    {
        data.pop();
    }
    if data.len() > MAX_PKCS12_PASSWORD_BYTES {
        return Err(format!("{}: PKCS#12 password is too large", path.display()));
    }
    Ok(data)
}

fn run_tpm_audit(configuration: &Cli) -> ExitCode {
    let format = configuration.format();
    if !matches!(format, OutputFormat::Text | OutputFormat::Json) {
        eprintln!("sk3w3r: TPM mode supports --format text|json");
        return ExitCode::from(2);
    }
    if !configuration.crls().is_empty()
        || configuration.fetch_crl()
        || configuration.fetch_aia()
        || configuration.fetch_ocsp()
        || configuration.ca_bundle().is_some()
    {
        eprintln!("sk3w3r: TPM mode only inventories public areas");
        return ExitCode::from(2);
    }
    let mut results = Vec::new();
    for path in configuration.tpm_public_files() {
        let metadata = match std::fs::metadata(path) {
            Ok(metadata) => metadata,
            Err(error) => {
                eprintln!("sk3w3r: {}: {error}", path.display());
                return ExitCode::from(2);
            }
        };
        if metadata.len() > u64::try_from(MAX_TPM_FILE_BYTES).unwrap_or(u64::MAX) {
            eprintln!(
                "sk3w3r: {}: TPM file exceeds {} MiB",
                path.display(),
                MAX_TPM_FILE_BYTES / (1024 * 1024)
            );
            return ExitCode::from(2);
        }
        let data = match std::fs::read(path) {
            Ok(data) => data,
            Err(error) => {
                eprintln!("sk3w3r: {}: {error}", path.display());
                return ExitCode::from(2);
            }
        };
        let public = match parse_tpm_public(&data) {
            Ok(public) => public,
            Err(error) => {
                eprintln!("sk3w3r: {}: {error}", path.display());
                return ExitCode::from(2);
            }
        };
        results.push(TpmFileResult::new(path.clone(), public));
    }
    let content = match format {
        OutputFormat::Text => tpm_report::render_text(&results),
        OutputFormat::Json => tpm_report::render_json_report(&results),
        _ => String::new(),
    };
    if let Some(path) = configuration.output() {
        if let Err(error) = std::fs::write(path, content) {
            eprintln!("sk3w3r: cannot write report: {error}");
            return ExitCode::from(2);
        }
    } else {
        print!("{content}");
    }
    if let Some(threshold) = configuration.fail_on() {
        if results.iter().any(|result| {
            result
                .public()
                .findings()
                .iter()
                .any(|finding| finding.severity().meets(threshold))
        }) {
            eprintln!("sk3w3r: findings meet the --fail-on threshold");
            return ExitCode::from(1);
        }
    }
    ExitCode::SUCCESS
}

#[allow(clippy::too_many_lines)] // One OpenPGP mode dispatch with detached verification.
fn run_openpgp_audit(configuration: &Cli) -> ExitCode {
    let format = configuration.format();
    if !matches!(format, OutputFormat::Text | OutputFormat::Json) {
        eprintln!("sk3w3r: OpenPGP mode supports --format text|json");
        return ExitCode::from(2);
    }
    if !configuration.crls().is_empty()
        || configuration.fetch_crl()
        || configuration.fetch_aia()
        || configuration.fetch_ocsp()
    {
        eprintln!("sk3w3r: OpenPGP mode does not apply CRL/AIA/OCSP options");
        return ExitCode::from(2);
    }
    if configuration.ca_bundle().is_some() {
        eprintln!("sk3w3r: OpenPGP mode has no X.509 chain to validate");
        return ExitCode::from(2);
    }
    let verification = match (
        configuration.openpgp_signature_file(),
        configuration.openpgp_data_file(),
    ) {
        (Some(signature), Some(data)) => {
            let signature = match load_openpgp_bytes(signature) {
                Ok(data) => data,
                Err(error) => {
                    eprintln!("sk3w3r: {error}");
                    return ExitCode::from(2);
                }
            };
            let data = match load_openpgp_bytes(data) {
                Ok(data) => data,
                Err(error) => {
                    eprintln!("sk3w3r: {error}");
                    return ExitCode::from(2);
                }
            };
            Some((signature, data))
        }
        _ => None,
    };
    let mut trusted_keyring = Vec::new();
    for path in configuration.openpgp_trusted_key_files() {
        let data = match load_openpgp_bytes(path) {
            Ok(data) => data,
            Err(error) => {
                eprintln!("sk3w3r: {error}");
                return ExitCode::from(2);
            }
        };
        match audit_openpgp(&data) {
            Ok(document) => trusted_keyring.push(document),
            Err(error) => {
                eprintln!("sk3w3r: {}: {error}", path.display());
                return ExitCode::from(2);
            }
        }
    }
    let mut intermediate_keyring = Vec::new();
    for path in configuration.openpgp_intermediate_key_files() {
        let data = match load_openpgp_bytes(path) {
            Ok(data) => data,
            Err(error) => {
                eprintln!("sk3w3r: {error}");
                return ExitCode::from(2);
            }
        };
        match audit_openpgp(&data) {
            Ok(document) => intermediate_keyring.push(document),
            Err(error) => {
                eprintln!("sk3w3r: {}: {error}", path.display());
                return ExitCode::from(2);
            }
        }
    }
    let mut results = Vec::new();
    for path in configuration.openpgp_files() {
        let metadata = match std::fs::metadata(path) {
            Ok(metadata) => metadata,
            Err(error) => {
                eprintln!("sk3w3r: {}: {error}", path.display());
                return ExitCode::from(2);
            }
        };
        if metadata.len() > MAX_OPENPGP_FILE_BYTES {
            eprintln!(
                "sk3w3r: {}: OpenPGP file exceeds {} MiB",
                path.display(),
                MAX_OPENPGP_FILE_BYTES / (1024 * 1024)
            );
            return ExitCode::from(2);
        }
        let data = match std::fs::read(path) {
            Ok(data) => data,
            Err(error) => {
                eprintln!("sk3w3r: {}: {error}", path.display());
                return ExitCode::from(2);
            }
        };
        let document = match audit_openpgp(&data) {
            Ok(document) => document,
            Err(error) => {
                eprintln!("sk3w3r: {}: {error}", path.display());
                return ExitCode::from(2);
            }
        };
        let introductions = if trusted_keyring.is_empty() {
            Vec::new()
        } else {
            verify_openpgp_trust(&document, &trusted_keyring, &intermediate_keyring, 4)
        };
        let result = if let Some((signature, data)) = verification.as_ref() {
            match verify_openpgp_detached(&document, signature, data) {
                Ok(verification) => {
                    OpenPgpFileResult::with_verification(path.clone(), document, verification)
                }
                Err(error) => {
                    eprintln!("sk3w3r: {}: {error}", path.display());
                    return ExitCode::from(2);
                }
            }
        } else {
            OpenPgpFileResult::new(path.clone(), document)
        };
        results.push(result.with_introductions(introductions));
    }
    let content = match format {
        OutputFormat::Text => openpgp_report::render_text(&results),
        OutputFormat::Json => openpgp_report::render_json_report(&results),
        _ => String::new(),
    };
    if let Some(path) = configuration.output() {
        if let Err(error) = std::fs::write(path, content) {
            eprintln!("sk3w3r: cannot write report: {error}");
            return ExitCode::from(2);
        }
    } else {
        print!("{content}");
    }
    if let Some(threshold) = configuration.fail_on() {
        if results.iter().any(|result| {
            result.document().keys().iter().any(|key| {
                key.findings()
                    .iter()
                    .any(|finding| finding.severity().meets(threshold))
            }) || (result.verification() == Some(OpenPgpVerification::Failed)
                && risk::Severity::High.meets(threshold))
        }) {
            eprintln!("sk3w3r: findings meet the --fail-on threshold");
            return ExitCode::from(1);
        }
    }
    ExitCode::SUCCESS
}

fn run_oci_attestation(configuration: &Cli) -> ExitCode {
    let format = configuration.format();
    if !matches!(format, OutputFormat::Text | OutputFormat::Json) {
        eprintln!("sk3w3r: OCI attestation mode supports --format text|json");
        return ExitCode::from(2);
    }
    let (Some(layout), Some(bundle_path)) = (
        configuration.oci_attestation(),
        configuration.sigstore_bundle(),
    ) else {
        eprintln!("sk3w3r: OCI attestation requires --oci-attestation and --sigstore-bundle");
        return ExitCode::from(2);
    };
    let metadata = match std::fs::metadata(bundle_path) {
        Ok(metadata) => metadata,
        Err(error) => {
            eprintln!("sk3w3r: {}: {error}", bundle_path.display());
            return ExitCode::from(2);
        }
    };
    if metadata.len() > u64::try_from(MAX_SIGSTORE_BUNDLE_BYTES).unwrap_or(u64::MAX) {
        eprintln!(
            "sk3w3r: {}: Sigstore bundle is too large",
            bundle_path.display()
        );
        return ExitCode::from(2);
    }
    let bundle = match std::fs::read(bundle_path) {
        Ok(data) => data,
        Err(error) => {
            eprintln!("sk3w3r: {}: {error}", bundle_path.display());
            return ExitCode::from(2);
        }
    };
    let audit = match verify_sigstore_bundle(&bundle, None) {
        Ok(audit) => audit,
        Err(error) => {
            eprintln!("sk3w3r: {}: {error}", bundle_path.display());
            return ExitCode::from(2);
        }
    };
    let oci = match audit_oci_layout(
        layout,
        configuration.risk_policy(),
        risk::current_year(),
        None,
        None,
        &[],
    ) {
        Ok(audit) => audit,
        Err(error) => {
            eprintln!("sk3w3r: {}: {error}", layout.display());
            return ExitCode::from(2);
        }
    };
    let mut bindings = Vec::new();
    for manifest in oci.manifests() {
        let digest = manifest
            .digest()
            .strip_prefix("sha256:")
            .unwrap_or_else(|| manifest.digest());
        let matches = sigstore_matches_digest(&bundle, digest).ok().flatten();
        bindings.push(OciManifestBinding::new(
            manifest.digest().to_owned(),
            matches,
        ));
    }
    let result = OciAttestationResult::new(
        layout.to_path_buf(),
        bundle_path.to_path_buf(),
        audit.signature(),
        bindings,
    );
    let content = match format {
        OutputFormat::Text => oci_attestation_report::render_text(&result),
        OutputFormat::Json => oci_attestation_report::render_json_report(&result),
        _ => String::new(),
    };
    if let Some(path) = configuration.output() {
        if let Err(error) = std::fs::write(path, content) {
            eprintln!("sk3w3r: cannot write report: {error}");
            return ExitCode::from(2);
        }
    } else {
        print!("{content}");
    }
    if let Some(threshold) = configuration.fail_on() {
        let failed = result.signature() != SigstoreVerification::Verified
            || result
                .manifests()
                .iter()
                .any(|binding| binding.matches() != Some(true));
        if failed && risk::Severity::High.meets(threshold) {
            eprintln!("sk3w3r: findings meet the --fail-on threshold");
            return ExitCode::from(1);
        }
    }
    ExitCode::SUCCESS
}

fn run_sigstore_verify(configuration: &Cli) -> ExitCode {
    let format = configuration.format();
    if !matches!(format, OutputFormat::Text | OutputFormat::Json) {
        eprintln!("sk3w3r: Sigstore mode supports --format text|json");
        return ExitCode::from(2);
    }
    if configuration.fetch_crl() || configuration.fetch_aia() || configuration.fetch_ocsp() {
        eprintln!("sk3w3r: Sigstore mode does not fetch CRL/AIA/OCSP data");
        return ExitCode::from(2);
    }
    let Some(bundle_path) = configuration.sigstore_bundle() else {
        eprintln!("sk3w3r: Sigstore bundle path is missing");
        return ExitCode::from(2);
    };
    let bundle_metadata = match std::fs::metadata(bundle_path) {
        Ok(metadata) => metadata,
        Err(error) => {
            eprintln!("sk3w3r: {}: {error}", bundle_path.display());
            return ExitCode::from(2);
        }
    };
    if bundle_metadata.len() > u64::try_from(MAX_SIGSTORE_BUNDLE_BYTES).unwrap_or(u64::MAX) {
        eprintln!(
            "sk3w3r: {}: Sigstore bundle is too large",
            bundle_path.display()
        );
        return ExitCode::from(2);
    }
    let bundle = match std::fs::read(bundle_path) {
        Ok(data) => data,
        Err(error) => {
            eprintln!("sk3w3r: {}: {error}", bundle_path.display());
            return ExitCode::from(2);
        }
    };
    let artifact = match configuration.sigstore_artifact() {
        Some(path) => {
            let metadata = match std::fs::metadata(path) {
                Ok(metadata) => metadata,
                Err(error) => {
                    eprintln!("sk3w3r: {}: {error}", path.display());
                    return ExitCode::from(2);
                }
            };
            if metadata.len() > MAX_SIGSTORE_ARTIFACT_BYTES {
                eprintln!("sk3w3r: {}: artifact is too large", path.display());
                return ExitCode::from(2);
            }
            match std::fs::read(path) {
                Ok(data) => Some(data),
                Err(error) => {
                    eprintln!("sk3w3r: {}: {error}", path.display());
                    return ExitCode::from(2);
                }
            }
        }
        None => None,
    };
    let audit = match verify_sigstore_bundle(&bundle, artifact.as_deref()) {
        Ok(audit) => audit,
        Err(error) => {
            eprintln!("sk3w3r: {}: {error}", bundle_path.display());
            return ExitCode::from(2);
        }
    };
    let result = SigstoreResult::new(
        bundle_path.to_path_buf(),
        configuration.sigstore_artifact().map(Path::to_path_buf),
        audit,
    );
    let content = match format {
        OutputFormat::Text => sigstore_report::render_text(&result),
        OutputFormat::Json => sigstore_report::render_json_report(&result),
        _ => String::new(),
    };
    if let Some(path) = configuration.output() {
        if let Err(error) = std::fs::write(path, content) {
            eprintln!("sk3w3r: cannot write report: {error}");
            return ExitCode::from(2);
        }
    } else {
        print!("{content}");
    }
    if let Some(threshold) = configuration.fail_on() {
        if result
            .audit()
            .findings()
            .iter()
            .any(|finding| finding.severity().meets(threshold))
        {
            eprintln!("sk3w3r: findings meet the --fail-on threshold");
            return ExitCode::from(1);
        }
    }
    ExitCode::SUCCESS
}

#[allow(clippy::too_many_lines)] // Archive trust and report orchestration.
fn run_archive_audit(configuration: &Cli) -> ExitCode {
    let format = configuration.format();
    if !matches!(format, OutputFormat::Text | OutputFormat::Json) {
        eprintln!("sk3w3r: archive mode supports --format text|json");
        return ExitCode::from(2);
    }
    if configuration.fetch_crl() || configuration.fetch_aia() || configuration.fetch_ocsp() {
        eprintln!("sk3w3r: archive mode does not fetch CRL/AIA/OCSP data");
        return ExitCode::from(2);
    }
    let trust_store = match configuration.ca_bundle() {
        Some(path) => match TrustStore::load(path) {
            Ok(store) => Some(store),
            Err(error) => {
                eprintln!("sk3w3r: {}: {error}", path.display());
                return ExitCode::from(2);
            }
        },
        None if configuration.no_system_roots() => None,
        None => match TrustStore::load_default() {
            Ok(store) => store,
            Err(error) => {
                eprintln!("sk3w3r: system trust store unavailable: {error}");
                None
            }
        },
    };
    let revocation_store = match RevocationStore::load_many(configuration.crls()) {
        Ok(store) => store,
        Err(error) => {
            eprintln!("sk3w3r: CRL load failed: {error}");
            return ExitCode::from(2);
        }
    };
    let mut results = Vec::new();
    for path in configuration.archive_files() {
        let metadata = match std::fs::metadata(path) {
            Ok(metadata) => metadata,
            Err(error) => {
                eprintln!("sk3w3r: {}: {error}", path.display());
                return ExitCode::from(2);
            }
        };
        if metadata.len() > MAX_ARCHIVE_FILE_BYTES {
            eprintln!(
                "sk3w3r: {}: archive file exceeds {} MiB",
                path.display(),
                MAX_ARCHIVE_FILE_BYTES / (1024 * 1024)
            );
            return ExitCode::from(2);
        }
        let data = match std::fs::read(path) {
            Ok(data) => data,
            Err(error) => {
                eprintln!("sk3w3r: {}: {error}", path.display());
                return ExitCode::from(2);
            }
        };
        let audit = match audit_archive(
            &data,
            path,
            configuration.risk_policy(),
            risk::current_year(),
            trust_store.as_ref(),
            revocation_store.as_ref(),
            configuration.required_policies(),
        ) {
            Ok(audit) => audit,
            Err(error) => {
                eprintln!("sk3w3r: {}: {error}", path.display());
                return ExitCode::from(2);
            }
        };
        results.push(ArchiveFileResult::new(path.clone(), audit));
    }
    let content = match format {
        OutputFormat::Text => archive_report::render_text(&results),
        OutputFormat::Json => archive_report::render_json_report(&results),
        _ => String::new(),
    };
    if let Some(path) = configuration.output() {
        if let Err(error) = std::fs::write(path, content) {
            eprintln!("sk3w3r: cannot write report: {error}");
            return ExitCode::from(2);
        }
    } else {
        print!("{content}");
    }
    if let Some(threshold) = configuration.fail_on() {
        if results.iter().any(|result| {
            let audit = result.audit();
            audit.certificate_files().iter().any(|file| {
                file.risk()
                    .findings()
                    .iter()
                    .any(|finding| finding.severity().meets(threshold))
            }) || audit.configs().iter().any(|config| {
                config
                    .findings()
                    .iter()
                    .any(|finding| finding.severity().meets(threshold))
            })
        }) {
            eprintln!("sk3w3r: findings meet the --fail-on threshold");
            return ExitCode::from(1);
        }
    }
    ExitCode::SUCCESS
}

fn run_cms_audit(configuration: &Cli) -> ExitCode {
    let format = configuration.format();
    if !matches!(format, OutputFormat::Text | OutputFormat::Json) {
        eprintln!("sk3w3r: CMS mode supports --format text|json");
        return ExitCode::from(2);
    }
    let (Some(signature_path), Some(data_path)) = (
        configuration.cms_signature_file(),
        configuration.cms_data_file(),
    ) else {
        eprintln!("sk3w3r: --cms-signature-file and --cms-data-file are required together");
        return ExitCode::from(2);
    };
    let signature = match read_bounded(signature_path, MAX_CMS_FILE_BYTES) {
        Ok(data) => data,
        Err(error) => {
            eprintln!("sk3w3r: {error}");
            return ExitCode::from(2);
        }
    };
    let data = match read_bounded(data_path, MAX_CMS_DATA_BYTES) {
        Ok(data) => data,
        Err(error) => {
            eprintln!("sk3w3r: {error}");
            return ExitCode::from(2);
        }
    };
    let audit = match verify_cms_detached(&signature, &data) {
        Ok(audit) => audit,
        Err(error) => {
            eprintln!("sk3w3r: {}: {error}", signature_path.display());
            return ExitCode::from(2);
        }
    };
    let results = vec![CmsFileResult::new(
        signature_path.to_path_buf(),
        data_path.to_path_buf(),
        audit,
    )];
    let content = match format {
        OutputFormat::Text => cms_report::render_text(&results),
        OutputFormat::Json => cms_report::render_json_report(&results),
        _ => String::new(),
    };
    if let Some(path) = configuration.output() {
        if let Err(error) = std::fs::write(path, content) {
            eprintln!("sk3w3r: cannot write report: {error}");
            return ExitCode::from(2);
        }
    } else {
        print!("{content}");
    }
    if let Some(threshold) = configuration.fail_on() {
        if results.iter().any(|result| {
            result.audit().verification() == CmsVerification::Failed
                && risk::Severity::High.meets(threshold)
        }) {
            eprintln!("sk3w3r: findings meet the --fail-on threshold");
            return ExitCode::from(1);
        }
    }
    ExitCode::SUCCESS
}

fn read_bounded(path: &Path, max: usize) -> Result<Vec<u8>, String> {
    let metadata =
        std::fs::metadata(path).map_err(|error| format!("{}: {error}", path.display()))?;
    if metadata.len() > u64::try_from(max).unwrap_or(u64::MAX) {
        return Err(format!(
            "{}: input exceeds {} MiB",
            path.display(),
            max / (1024 * 1024)
        ));
    }
    std::fs::read(path).map_err(|error| format!("{}: {error}", path.display()))
}

#[allow(clippy::too_many_lines)] // S/MIME trust and report orchestration.
fn run_smime_audit(configuration: &Cli) -> ExitCode {
    let format = configuration.format();
    if !matches!(format, OutputFormat::Text | OutputFormat::Json) {
        eprintln!("sk3w3r: S/MIME mode supports --format text|json");
        return ExitCode::from(2);
    }
    if configuration.fetch_crl() || configuration.fetch_aia() || configuration.fetch_ocsp() {
        eprintln!("sk3w3r: S/MIME mode does not fetch CRL/AIA/OCSP data");
        return ExitCode::from(2);
    }
    let trust_store = match configuration.ca_bundle() {
        Some(path) => match TrustStore::load(path) {
            Ok(store) => Some(store),
            Err(error) => {
                eprintln!("sk3w3r: {}: {error}", path.display());
                return ExitCode::from(2);
            }
        },
        None if configuration.no_system_roots() => None,
        None => match TrustStore::load_default() {
            Ok(store) => store,
            Err(error) => {
                eprintln!("sk3w3r: system trust store unavailable: {error}");
                None
            }
        },
    };
    let revocation_store = match RevocationStore::load_many(configuration.crls()) {
        Ok(store) => store,
        Err(error) => {
            eprintln!("sk3w3r: CRL load failed: {error}");
            return ExitCode::from(2);
        }
    };
    let mut results = Vec::new();
    for path in configuration.smime_files() {
        let metadata = match std::fs::metadata(path) {
            Ok(metadata) => metadata,
            Err(error) => {
                eprintln!("sk3w3r: {}: {error}", path.display());
                return ExitCode::from(2);
            }
        };
        if metadata.len() > MAX_SMIME_FILE_BYTES {
            eprintln!(
                "sk3w3r: {}: S/MIME file exceeds {} MiB",
                path.display(),
                MAX_SMIME_FILE_BYTES / (1024 * 1024)
            );
            return ExitCode::from(2);
        }
        let data = match std::fs::read(path) {
            Ok(data) => data,
            Err(error) => {
                eprintln!("sk3w3r: {}: {error}", path.display());
                return ExitCode::from(2);
            }
        };
        let audit = match audit_smime(&data) {
            Ok(audit) => audit,
            Err(error) => {
                eprintln!("sk3w3r: {}: {error}", path.display());
                return ExitCode::from(2);
            }
        };
        let revocation = revocation_store
            .as_ref()
            .map_or(RevocationStatus::NotConfigured, |store| {
                store.check(audit.certificates())
            });
        let trusted = trust_store
            .as_ref()
            .filter(|_store| !audit.certificates().is_empty())
            .map(|store| {
                let chain: Vec<&[u8]> = audit
                    .certificates()
                    .iter()
                    .map(sk3w3r::probe::CertificateSummary::der)
                    .collect();
                store.is_trusted(&chain)
            });
        let risk = risk::evaluate_local_certificates(
            audit.certificates(),
            configuration.risk_policy(),
            risk::current_year(),
            configuration.required_policies(),
        )
        .with_revocation(revocation)
        .with_trust(trusted);
        results.push(SmimeFileResult::new(
            path.clone(),
            audit,
            risk,
            revocation,
            trusted,
        ));
    }
    let content = match format {
        OutputFormat::Text => smime_report::render_text(&results),
        OutputFormat::Json => smime_report::render_json_report(&results),
        _ => String::new(),
    };
    if let Some(path) = configuration.output() {
        if let Err(error) = std::fs::write(path, content) {
            eprintln!("sk3w3r: cannot write report: {error}");
            return ExitCode::from(2);
        }
    } else {
        print!("{content}");
    }
    if let Some(threshold) = configuration.fail_on() {
        if results.iter().any(|result| {
            result
                .risk()
                .findings()
                .iter()
                .any(|finding| finding.severity().meets(threshold))
        }) {
            eprintln!("sk3w3r: findings meet the --fail-on threshold");
            return ExitCode::from(1);
        }
    }
    ExitCode::SUCCESS
}

fn run_container_audit(configuration: &Cli) -> ExitCode {
    let format = configuration.format();
    if !matches!(format, OutputFormat::Text | OutputFormat::Json) {
        eprintln!("sk3w3r: container mode supports --format text|json");
        return ExitCode::from(2);
    }
    if !configuration.crls().is_empty()
        || configuration.fetch_crl()
        || configuration.fetch_aia()
        || configuration.fetch_ocsp()
    {
        eprintln!("sk3w3r: container mode does not apply CRL/AIA/OCSP options");
        return ExitCode::from(2);
    }
    if configuration.ca_bundle().is_some() {
        eprintln!("sk3w3r: container mode has no certificate chain to validate");
        return ExitCode::from(2);
    }
    let mut results = Vec::new();
    for path in configuration.container_files() {
        let metadata = match std::fs::metadata(path) {
            Ok(metadata) => metadata,
            Err(error) => {
                eprintln!("sk3w3r: {}: {error}", path.display());
                return ExitCode::from(2);
            }
        };
        if metadata.len() > MAX_CONTAINER_FILE_BYTES {
            eprintln!(
                "sk3w3r: {}: container metadata exceeds {} MiB",
                path.display(),
                MAX_CONTAINER_FILE_BYTES / (1024 * 1024)
            );
            return ExitCode::from(2);
        }
        let data = match std::fs::read(path) {
            Ok(data) => data,
            Err(error) => {
                eprintln!("sk3w3r: {}: {error}", path.display());
                return ExitCode::from(2);
            }
        };
        let audit = match audit_container(&data) {
            Ok(audit) => audit,
            Err(error) => {
                eprintln!("sk3w3r: {}: {error}", path.display());
                return ExitCode::from(2);
            }
        };
        results.push(ContainerFileResult::new(path.clone(), audit));
    }
    let content = match format {
        OutputFormat::Text => container_report::render_text(&results),
        OutputFormat::Json => container_report::render_json_report(&results),
        _ => String::new(),
    };
    if let Some(path) = configuration.output() {
        if let Err(error) = std::fs::write(path, content) {
            eprintln!("sk3w3r: cannot write report: {error}");
            return ExitCode::from(2);
        }
    } else {
        print!("{content}");
    }
    if let Some(threshold) = configuration.fail_on() {
        if results.iter().any(|result| {
            result
                .audit()
                .findings()
                .iter()
                .any(|finding| finding.severity().meets(threshold))
        }) {
            eprintln!("sk3w3r: findings meet the --fail-on threshold");
            return ExitCode::from(1);
        }
    }
    ExitCode::SUCCESS
}

#[allow(clippy::too_many_lines)] // One OCI layout mode dispatch.
fn run_oci_audit(configuration: &Cli) -> ExitCode {
    let format = configuration.format();
    if !matches!(format, OutputFormat::Text | OutputFormat::Json) {
        eprintln!("sk3w3r: OCI layout mode supports --format text|json");
        return ExitCode::from(2);
    }
    if configuration.fetch_crl() || configuration.fetch_aia() || configuration.fetch_ocsp() {
        eprintln!("sk3w3r: OCI layout mode does not fetch CRL/AIA/OCSP data");
        return ExitCode::from(2);
    }
    let trust_store = match configuration.ca_bundle() {
        Some(path) => match TrustStore::load(path) {
            Ok(store) => Some(store),
            Err(error) => {
                eprintln!("sk3w3r: {}: {error}", path.display());
                return ExitCode::from(2);
            }
        },
        None if configuration.no_system_roots() => None,
        None => match TrustStore::load_default() {
            Ok(store) => store,
            Err(error) => {
                eprintln!("sk3w3r: system trust store unavailable: {error}");
                None
            }
        },
    };
    let revocation_store = match RevocationStore::load_many(configuration.crls()) {
        Ok(store) => store,
        Err(error) => {
            eprintln!("sk3w3r: CRL load failed: {error}");
            return ExitCode::from(2);
        }
    };
    let mut results = Vec::new();
    for path in configuration.oci_layouts() {
        let audit = match audit_oci_layout(
            path,
            configuration.risk_policy(),
            risk::current_year(),
            trust_store.as_ref(),
            revocation_store.as_ref(),
            configuration.required_policies(),
        ) {
            Ok(audit) => audit,
            Err(error) => {
                eprintln!("sk3w3r: {}: {error}", path.display());
                return ExitCode::from(2);
            }
        };
        results.push(OciLayoutResult::new(path.clone(), audit));
    }
    let content = match format {
        OutputFormat::Text => oci_report::render_text(&results),
        OutputFormat::Json => oci_report::render_json_report(&results),
        _ => String::new(),
    };
    if let Some(path) = configuration.output() {
        if let Err(error) = std::fs::write(path, content) {
            eprintln!("sk3w3r: cannot write report: {error}");
            return ExitCode::from(2);
        }
    } else {
        print!("{content}");
    }
    if let Some(threshold) = configuration.fail_on() {
        if results.iter().any(|result| {
            let audit = result.audit();
            audit
                .findings()
                .iter()
                .any(|finding| finding.severity().meets(threshold))
                || audit.manifests().iter().any(|manifest| {
                    manifest
                        .findings()
                        .iter()
                        .any(|finding| finding.severity().meets(threshold))
                        || manifest.config().is_some_and(|config| {
                            config
                                .findings()
                                .iter()
                                .any(|finding| finding.severity().meets(threshold))
                        })
                        || manifest.layers().iter().any(|layer| {
                            layer.archive().is_some_and(|archive| {
                                archive.certificate_files().iter().any(|certificate| {
                                    certificate
                                        .risk()
                                        .findings()
                                        .iter()
                                        .any(|finding| finding.severity().meets(threshold))
                                }) || archive.configs().iter().any(|config| {
                                    config
                                        .findings()
                                        .iter()
                                        .any(|finding| finding.severity().meets(threshold))
                                })
                            })
                        })
                })
        }) {
            eprintln!("sk3w3r: findings meet the --fail-on threshold");
            return ExitCode::from(1);
        }
    }
    ExitCode::SUCCESS
}

fn run_code_audit(configuration: &Cli) -> ExitCode {
    let format = configuration.format();
    if !matches!(format, OutputFormat::Text | OutputFormat::Json) {
        eprintln!("sk3w3r: source-audit mode supports --format text|json");
        return ExitCode::from(2);
    }
    if !configuration.crls().is_empty()
        || configuration.fetch_crl()
        || configuration.fetch_aia()
        || configuration.fetch_ocsp()
    {
        eprintln!("sk3w3r: source-audit mode does not apply CRL/AIA/OCSP options");
        return ExitCode::from(2);
    }
    if configuration.ca_bundle().is_some() {
        eprintln!("sk3w3r: source-audit mode has no certificate chain to validate");
        return ExitCode::from(2);
    }
    let audit = match audit_source_paths(configuration.code_roots()) {
        Ok(audit) => audit,
        Err(error) => {
            eprintln!("sk3w3r: source audit failed: {error}");
            return ExitCode::from(2);
        }
    };
    let results = vec![CodeAuditResult::new(
        configuration.code_roots().to_vec(),
        audit,
    )];
    let content = match format {
        OutputFormat::Text => code_report::render_text(&results),
        OutputFormat::Json => code_report::render_json_report(&results),
        _ => String::new(),
    };
    if let Some(path) = configuration.output() {
        if let Err(error) = std::fs::write(path, content) {
            eprintln!("sk3w3r: cannot write report: {error}");
            return ExitCode::from(2);
        }
    } else {
        print!("{content}");
    }
    if let Some(threshold) = configuration.fail_on() {
        if results.iter().any(|result| {
            result.audit().file_results().iter().any(|file| {
                file.findings()
                    .iter()
                    .any(|finding| finding.severity().meets(threshold))
            })
        }) {
            eprintln!("sk3w3r: findings meet the --fail-on threshold");
            return ExitCode::from(1);
        }
    }
    ExitCode::SUCCESS
}

#[allow(clippy::too_many_lines)] // PDL network and report orchestration.
fn run_pdl_list(configuration: &Cli) -> ExitCode {
    let format = configuration.format();
    if !matches!(format, OutputFormat::Text | OutputFormat::Json) {
        eprintln!("sk3w3r: PDL registry supports --format text|json");
        return ExitCode::from(2);
    }
    let registry = match PdlRegistry::load() {
        Ok(registry) => registry,
        Err(error) => {
            eprintln!("sk3w3r: PDL registry: {error}");
            return ExitCode::from(2);
        }
    };
    let content = match format {
        OutputFormat::Text => render_pdl_registry_text(&registry),
        OutputFormat::Json => render_pdl_registry_json(&registry),
        _ => String::new(),
    };
    if let Some(path) = configuration.output() {
        if let Err(error) = std::fs::write(path, content) {
            eprintln!("sk3w3r: cannot write report: {error}");
            return ExitCode::from(2);
        }
    } else {
        print!("{content}");
    }
    ExitCode::SUCCESS
}

#[allow(clippy::too_many_lines)] // Descriptor selection and report orchestration.
fn run_pdl(configuration: &Cli) -> ExitCode {
    let format = configuration.format();
    if !matches!(format, OutputFormat::Text | OutputFormat::Json) {
        eprintln!("sk3w3r: PDL mode supports --format text|json");
        return ExitCode::from(2);
    }
    if !configuration.crls().is_empty()
        || configuration.fetch_crl()
        || configuration.fetch_aia()
        || configuration.fetch_ocsp()
    {
        eprintln!("sk3w3r: PDL mode does not apply CRL/AIA/OCSP options");
        return ExitCode::from(2);
    }
    let descriptor = if let Some(path) = configuration.pdl_file() {
        let metadata = match std::fs::metadata(path) {
            Ok(metadata) => metadata,
            Err(error) => {
                eprintln!("sk3w3r: {}: {error}", path.display());
                return ExitCode::from(2);
            }
        };
        if metadata.len() > MAX_PDL_FILE_BYTES {
            eprintln!("sk3w3r: {}: PDL descriptor is too large", path.display());
            return ExitCode::from(2);
        }
        let data = match std::fs::read(path) {
            Ok(data) => data,
            Err(error) => {
                eprintln!("sk3w3r: {}: {error}", path.display());
                return ExitCode::from(2);
            }
        };
        match PdlDescriptor::parse(&data) {
            Ok(descriptor) => descriptor,
            Err(error) => {
                eprintln!("sk3w3r: {}: {error}", path.display());
                return ExitCode::from(2);
            }
        }
    } else {
        let Some(name) = configuration.pdl_name() else {
            eprintln!("sk3w3r: PDL descriptor path or registry name is missing");
            return ExitCode::from(2);
        };
        let registry = match PdlRegistry::load() {
            Ok(registry) => registry,
            Err(error) => {
                eprintln!("sk3w3r: PDL registry: {error}");
                return ExitCode::from(2);
            }
        };
        let Some(entry) = registry.get(name) else {
            eprintln!("sk3w3r: unknown PDL descriptor {name}");
            return ExitCode::from(2);
        };
        entry.descriptor().clone()
    };
    let trust_store = if descriptor.security().is_some() {
        match configuration.ca_bundle() {
            Some(path) => match TrustStore::load(path) {
                Ok(store) => Some(store),
                Err(error) => {
                    eprintln!("sk3w3r: {}: {error}", path.display());
                    return ExitCode::from(2);
                }
            },
            None => match TrustStore::load_default() {
                Ok(Some(store)) => Some(store),
                Ok(None) => {
                    eprintln!("sk3w3r: PDL TLS requires a system trust store or --ca-bundle");
                    return ExitCode::from(2);
                }
                Err(error) => {
                    eprintln!("sk3w3r: system trust store unavailable: {error}");
                    return ExitCode::from(2);
                }
            },
        }
    } else {
        if configuration.ca_bundle().is_some() {
            eprintln!("sk3w3r: PDL mode has no certificate chain to validate");
            return ExitCode::from(2);
        }
        None
    };
    let mut targets = match build_targets(configuration) {
        Ok(targets) => targets,
        Err(error) => {
            eprintln!("sk3w3r: {error}");
            return ExitCode::from(2);
        }
    };
    if let Some(port) = configuration
        .pdl_port()
        .or_else(|| descriptor.default_port())
    {
        targets = targets
            .into_iter()
            .map(|target| target.with_port(port))
            .collect();
    }
    let timeout = Duration::from_secs(configuration.timeout_secs());
    let allow_private = configuration.allow_private();
    let descriptor_ref = &descriptor;
    let results = run_bounded(targets, configuration.concurrency(), |target| {
        let result = probe_pdl_with_tls(
            &target,
            descriptor_ref,
            allow_private,
            timeout,
            trust_store.as_ref(),
        );
        (target, result)
    });
    let mut report_results = Vec::new();
    let mut failed = false;
    for (target, result) in results {
        match result {
            Ok(result) => report_results.push(result),
            Err(error) => {
                failed = true;
                eprintln!("sk3w3r: {target}: {error}");
            }
        }
    }
    let report = PdlReport::new(descriptor, report_results);
    let content = match format {
        OutputFormat::Text => render_pdl_text(&report),
        OutputFormat::Json => render_pdl_json(&report),
        _ => String::new(),
    };
    if let Some(path) = configuration.output() {
        if let Err(error) = std::fs::write(path, content) {
            eprintln!("sk3w3r: cannot write report: {error}");
            return ExitCode::from(2);
        }
    } else {
        print!("{content}");
    }
    if let Some(threshold) = configuration.fail_on() {
        if report.results().iter().any(|result| {
            result
                .findings()
                .iter()
                .any(|finding| finding.severity().meets(threshold))
        }) {
            eprintln!("sk3w3r: findings meet the --fail-on threshold");
            return ExitCode::from(1);
        }
    }
    if failed {
        return ExitCode::from(2);
    }
    ExitCode::SUCCESS
}

fn run_sarif_import(configuration: &Cli) -> ExitCode {
    let format = configuration.format();
    if !matches!(format, OutputFormat::Text | OutputFormat::Json) {
        eprintln!("sk3w3r: SARIF import mode supports --format text|json");
        return ExitCode::from(2);
    }
    if !configuration.crls().is_empty()
        || configuration.fetch_crl()
        || configuration.fetch_aia()
        || configuration.fetch_ocsp()
    {
        eprintln!("sk3w3r: SARIF import mode does not apply CRL/AIA/OCSP options");
        return ExitCode::from(2);
    }
    if configuration.ca_bundle().is_some() {
        eprintln!("sk3w3r: SARIF import mode has no certificate chain to validate");
        return ExitCode::from(2);
    }
    let mut results = Vec::new();
    for path in configuration.sarif_files() {
        let metadata = match std::fs::metadata(path) {
            Ok(metadata) => metadata,
            Err(error) => {
                eprintln!("sk3w3r: {}: {error}", path.display());
                return ExitCode::from(2);
            }
        };
        if metadata.len() > MAX_SARIF_FILE_BYTES {
            eprintln!(
                "sk3w3r: {}: SARIF file exceeds {} MiB",
                path.display(),
                MAX_SARIF_FILE_BYTES / (1024 * 1024)
            );
            return ExitCode::from(2);
        }
        let data = match std::fs::read(path) {
            Ok(data) => data,
            Err(error) => {
                eprintln!("sk3w3r: {}: {error}", path.display());
                return ExitCode::from(2);
            }
        };
        let document = match parse_sarif(&data) {
            Ok(document) => document,
            Err(error) => {
                eprintln!("sk3w3r: {}: {error}", path.display());
                return ExitCode::from(2);
            }
        };
        results.push(SarifFileResult::new(path.clone(), document));
    }
    let content = match format {
        OutputFormat::Text => sarif_import_report::render_text(&results),
        OutputFormat::Json => sarif_import_report::render_json_report(&results),
        _ => String::new(),
    };
    if let Some(path) = configuration.output() {
        if let Err(error) = std::fs::write(path, content) {
            eprintln!("sk3w3r: cannot write report: {error}");
            return ExitCode::from(2);
        }
    } else {
        print!("{content}");
    }
    if let Some(threshold) = configuration.fail_on() {
        if results.iter().any(|result| {
            result.document().runs().iter().any(|run| {
                run.results()
                    .iter()
                    .any(|finding| sarif_level_severity(finding.level()).meets(threshold))
            })
        }) {
            eprintln!("sk3w3r: findings meet the --fail-on threshold");
            return ExitCode::from(1);
        }
    }
    ExitCode::SUCCESS
}

fn sarif_level_severity(level: &str) -> risk::Severity {
    match level {
        "error" => risk::Severity::High,
        "warning" => risk::Severity::Medium,
        "note" => risk::Severity::Low,
        _ => risk::Severity::Info,
    }
}

#[allow(clippy::too_many_lines)] // One COSE mode dispatch with key-file validation.
fn run_cose_audit(configuration: &Cli) -> ExitCode {
    let format = configuration.format();
    if !matches!(format, OutputFormat::Text | OutputFormat::Json) {
        eprintln!("sk3w3r: COSE mode supports --format text|json");
        return ExitCode::from(2);
    }
    if !configuration.crls().is_empty()
        || configuration.fetch_crl()
        || configuration.fetch_aia()
        || configuration.fetch_ocsp()
    {
        eprintln!("sk3w3r: COSE mode does not apply CRL/AIA/OCSP options");
        return ExitCode::from(2);
    }
    if configuration.ca_bundle().is_some() {
        eprintln!("sk3w3r: COSE mode has no certificate chain to validate");
        return ExitCode::from(2);
    }
    let key_material = if let Some(path) = configuration.cose_hmac_key_file() {
        let metadata = match std::fs::metadata(path) {
            Ok(metadata) => metadata,
            Err(error) => {
                eprintln!("sk3w3r: {}: {error}", path.display());
                return ExitCode::from(2);
            }
        };
        if metadata.len() > u64::try_from(MAX_COSE_HMAC_KEY_BYTES).unwrap_or(u64::MAX) {
            eprintln!(
                "sk3w3r: {}: COSE HMAC key exceeds {} KiB",
                path.display(),
                MAX_COSE_HMAC_KEY_BYTES / 1024
            );
            return ExitCode::from(2);
        }
        match std::fs::read(path) {
            Ok(data) if !data.is_empty() => Some(CoseKeyMaterial::Hmac(data)),
            Ok(_) => {
                eprintln!("sk3w3r: {}: COSE HMAC key is empty", path.display());
                return ExitCode::from(2);
            }
            Err(error) => {
                eprintln!("sk3w3r: {}: {error}", path.display());
                return ExitCode::from(2);
            }
        }
    } else if let Some(path) = configuration.cose_key_file() {
        let metadata = match std::fs::metadata(path) {
            Ok(metadata) => metadata,
            Err(error) => {
                eprintln!("sk3w3r: {}: {error}", path.display());
                return ExitCode::from(2);
            }
        };
        if metadata.len() > MAX_PUBLIC_KEY_FILE_BYTES {
            eprintln!(
                "sk3w3r: {}: public-key file exceeds {} MiB",
                path.display(),
                MAX_PUBLIC_KEY_FILE_BYTES / (1024 * 1024)
            );
            return ExitCode::from(2);
        }
        let data = match std::fs::read(path) {
            Ok(data) => data,
            Err(error) => {
                eprintln!("sk3w3r: {}: {error}", path.display());
                return ExitCode::from(2);
            }
        };
        let ders = match parse_public_key_ders(&data) {
            Ok(ders) => ders,
            Err(error) => {
                eprintln!("sk3w3r: {}: {error}", path.display());
                return ExitCode::from(2);
            }
        };
        let Some(der) = ders.into_iter().next() else {
            eprintln!("sk3w3r: {}: no public key found", path.display());
            return ExitCode::from(2);
        };
        Some(CoseKeyMaterial::Public(der))
    } else {
        None
    };
    let mut results = Vec::new();
    for path in configuration.cose_files() {
        let metadata = match std::fs::metadata(path) {
            Ok(metadata) => metadata,
            Err(error) => {
                eprintln!("sk3w3r: {}: {error}", path.display());
                return ExitCode::from(2);
            }
        };
        if metadata.len() > MAX_COSE_FILE_BYTES {
            eprintln!(
                "sk3w3r: {}: COSE file exceeds {} MiB",
                path.display(),
                MAX_COSE_FILE_BYTES / (1024 * 1024)
            );
            return ExitCode::from(2);
        }
        let data = match std::fs::read(path) {
            Ok(data) => data,
            Err(error) => {
                eprintln!("sk3w3r: {}: {error}", path.display());
                return ExitCode::from(2);
            }
        };
        let artifact = match audit_cose(&data) {
            Ok(artifact) => artifact,
            Err(error) => {
                eprintln!("sk3w3r: {}: {error}", path.display());
                return ExitCode::from(2);
            }
        };
        let result = if let Some(key) = key_material.as_ref() {
            let verify_key = match key {
                CoseKeyMaterial::Hmac(data) => CoseVerifyKey::Hmac(data),
                CoseKeyMaterial::Public(data) => CoseVerifyKey::PublicKey(data),
            };
            let verification = verify_cose(&artifact, &verify_key);
            CoseFileResult::with_verification(path.clone(), artifact, verification)
        } else {
            CoseFileResult::new(path.clone(), artifact)
        };
        results.push(result);
    }
    let content = match format {
        OutputFormat::Text => cose_report::render_text(&results),
        OutputFormat::Json => cose_report::render_json_report(&results),
        _ => String::new(),
    };
    if let Some(path) = configuration.output() {
        if let Err(error) = std::fs::write(path, content) {
            eprintln!("sk3w3r: cannot write report: {error}");
            return ExitCode::from(2);
        }
    } else {
        print!("{content}");
    }
    if let Some(threshold) = configuration.fail_on() {
        if results.iter().any(|result| {
            result
                .artifact()
                .findings()
                .iter()
                .any(|finding| finding.severity().meets(threshold))
                || result.artifact().keys().iter().any(|key| {
                    key.findings()
                        .iter()
                        .any(|finding| finding.severity().meets(threshold))
                })
                || (result.verification() == Some(CoseVerification::Failed)
                    && risk::Severity::High.meets(threshold))
        }) {
            eprintln!("sk3w3r: findings meet the --fail-on threshold");
            return ExitCode::from(1);
        }
    }
    ExitCode::SUCCESS
}

fn run_dnssec_key_audit(configuration: &Cli) -> ExitCode {
    let format = configuration.format();
    if !matches!(format, OutputFormat::Text | OutputFormat::Json) {
        eprintln!("sk3w3r: DNSSEC key-file mode supports --format text|json");
        return ExitCode::from(2);
    }
    if !configuration.crls().is_empty()
        || configuration.fetch_crl()
        || configuration.fetch_aia()
        || configuration.fetch_ocsp()
        || configuration.ca_bundle().is_some()
    {
        eprintln!("sk3w3r: DNSSEC key-file mode only inventories public records");
        return ExitCode::from(2);
    }
    let mut results = Vec::new();
    for path in configuration.dnssec_key_files() {
        let metadata = match std::fs::metadata(path) {
            Ok(metadata) => metadata,
            Err(error) => {
                eprintln!("sk3w3r: {}: {error}", path.display());
                return ExitCode::from(2);
            }
        };
        if metadata.len() > u64::try_from(MAX_DNSSEC_KEY_FILE_BYTES).unwrap_or(u64::MAX) {
            eprintln!(
                "sk3w3r: {}: DNSSEC key file exceeds {} MiB",
                path.display(),
                MAX_DNSSEC_KEY_FILE_BYTES / (1024 * 1024)
            );
            return ExitCode::from(2);
        }
        let data = match std::fs::read(path) {
            Ok(data) => data,
            Err(error) => {
                eprintln!("sk3w3r: {}: {error}", path.display());
                return ExitCode::from(2);
            }
        };
        let audit = match audit_dnssec_key_file(&data) {
            Ok(audit) => audit,
            Err(error) => {
                eprintln!("sk3w3r: {}: {error}", path.display());
                return ExitCode::from(2);
            }
        };
        results.push(DnssecKeyFileResult::new(path.clone(), audit));
    }
    let content = match format {
        OutputFormat::Text => dnssec_keys_report::render_text(&results),
        OutputFormat::Json => dnssec_keys_report::render_json_report(&results),
        _ => String::new(),
    };
    if let Some(path) = configuration.output() {
        if let Err(error) = std::fs::write(path, content) {
            eprintln!("sk3w3r: cannot write report: {error}");
            return ExitCode::from(2);
        }
    } else {
        print!("{content}");
    }
    if let Some(threshold) = configuration.fail_on() {
        if results.iter().any(|result| {
            result.audit().dnskeys().iter().any(|key| {
                key.findings()
                    .iter()
                    .any(|finding| finding.severity().meets(threshold))
            }) || result.audit().ds().iter().any(|ds| {
                ds.findings()
                    .iter()
                    .any(|finding| finding.severity().meets(threshold))
            })
        }) {
            eprintln!("sk3w3r: findings meet the --fail-on threshold");
            return ExitCode::from(1);
        }
    }
    ExitCode::SUCCESS
}

fn fail(error: &CliError) -> ExitCode {
    eprintln!("sk3w3r: {error}");
    eprintln!("Try `sk3w3r --help`.");
    ExitCode::from(2)
}
