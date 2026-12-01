//! Multi-target scan orchestration.

use std::io;
use std::net::SocketAddr;
use std::time::Duration;

use sk3w3r_core::wire::tls::client_hello::{KeyShareInput, Probe};

use crate::ct::CtLogStore;
use crate::endpoint::{Protocol, Target};
use crate::entropy::Entropy;
use crate::fetch::FetchOptions;
use crate::mtls::ClientAuth;
use crate::net::dns_target::{
    DnsProbeResult, DnsTargetError, probe_dns_target, probe_doh_target, probe_doq_target,
    probe_dot_target,
};
use crate::net::dtls::{DtlsError, DtlsProbeResult, probe_dtls_target};
use crate::net::ike::{IkeError, IkeProbeResult, probe_ike_target, probe_ikev1_target};
use crate::net::pool::run_bounded;
use crate::net::proxy::ProxyConfig;
use crate::net::quic::{QuicError, QuicProbeResult, probe_h3_target, probe_quic_target};
use crate::net::service::{ServiceError, ServiceKind, ServiceProbeResult, probe_service_target};
use crate::net::ssh_target::{SshProbeResult, SshTargetError, probe_ssh_target};
use crate::net::target_probe::{TargetProbeError, TargetProbeResult};
use crate::pki::TrustStore;
use crate::pqc::{PqcKeys, X25519_MLKEM768_GROUP, X25519_MLKEM768_SHARE_BYTES};
use crate::probe::Tls13Secrets;
use crate::revocation::RevocationStore;

/// Successful protocol-specific observation.
#[allow(clippy::large_enum_variant)] // Short-lived results; boxing would add allocation.
#[derive(Debug)]
#[non_exhaustive]
pub enum ScanObservation {
    /// Direct TLS or STARTTLS observation.
    Tls(TargetProbeResult),
    /// SSH banner/KEXINIT observation.
    Ssh(SshProbeResult),
    /// DNS response inventory.
    Dns(DnsProbeResult),
    /// `IKEv2` `SA_INIT` inventory.
    Ike(IkeProbeResult),
    /// `DTLS` handshake inventory.
    Dtls(DtlsProbeResult),
    /// `QUIC` version-negotiation inventory.
    Quic(QuicProbeResult),
    /// Application service protocol inventory.
    Service(ServiceProbeResult),
}

/// Per-target scan failure.
#[derive(Debug)]
#[non_exhaustive]
pub enum ScanError {
    /// TLS/STARTTLS failure.
    Tls(TargetProbeError),
    /// SSH failure.
    Ssh(SshTargetError),
    /// DNS failure.
    Dns(DnsTargetError),
    /// IKE failure.
    Ike(IkeError),
    /// DTLS failure.
    Dtls(DtlsError),
    /// QUIC failure.
    Quic(QuicError),
    /// Service protocol failure.
    Service(ServiceError),
}

impl std::fmt::Display for ScanError {
    #[inline]
    fn fmt(&self, formatter: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        match self {
            Self::Tls(error) => write!(formatter, "{error}"),
            Self::Ssh(error) => write!(formatter, "{error}"),
            Self::Dns(error) => write!(formatter, "{error}"),
            Self::Ike(error) => write!(formatter, "{error}"),
            Self::Dtls(error) => write!(formatter, "{error}"),
            Self::Quic(error) => write!(formatter, "{error}"),
            Self::Service(error) => write!(formatter, "{error}"),
        }
    }
}

impl std::error::Error for ScanError {
    #[inline]
    fn source(&self) -> Option<&(dyn std::error::Error + 'static)> {
        match self {
            Self::Tls(error) => Some(error),
            Self::Ssh(error) => Some(error),
            Self::Dns(error) => Some(error),
            Self::Ike(error) => Some(error),
            Self::Dtls(error) => Some(error),
            Self::Quic(error) => Some(error),
            Self::Service(error) => Some(error),
        }
    }
}

impl From<TargetProbeError> for ScanError {
    #[inline]
    fn from(error: TargetProbeError) -> Self {
        Self::Tls(error)
    }
}

impl From<SshTargetError> for ScanError {
    #[inline]
    fn from(error: SshTargetError) -> Self {
        Self::Ssh(error)
    }
}

impl From<DnsTargetError> for ScanError {
    #[inline]
    fn from(error: DnsTargetError) -> Self {
        Self::Dns(error)
    }
}

impl From<IkeError> for ScanError {
    #[inline]
    fn from(error: IkeError) -> Self {
        Self::Ike(error)
    }
}

impl From<DtlsError> for ScanError {
    #[inline]
    fn from(error: DtlsError) -> Self {
        Self::Dtls(error)
    }
}

impl From<QuicError> for ScanError {
    #[inline]
    fn from(error: QuicError) -> Self {
        Self::Quic(error)
    }
}

impl From<ServiceError> for ScanError {
    #[inline]
    fn from(error: ServiceError) -> Self {
        Self::Service(error)
    }
}

/// Per-target scan result, including connection/probe failures.
#[derive(Debug)]
#[non_exhaustive]
pub struct TargetScanResult {
    target: Target,
    result: Result<ScanObservation, ScanError>,
}

impl TargetScanResult {
    /// Returns the target.
    #[inline]
    #[must_use]
    pub const fn target(&self) -> &Target {
        &self.target
    }

    /// Returns the protocol observation or error.
    #[inline]
    #[must_use]
    pub const fn result(&self) -> &Result<ScanObservation, ScanError> {
        &self.result
    }
}

/// Probes a batch of targets with bounded concurrency, preserving input order.
///
/// TLS/STARTTLS targets use `probe` and the optional key share. SSH targets use
/// the SSH banner/KEXINIT inventory and ignore those TLS parameters. When
/// `proxy` routes both target probes and artifact fetches through the
/// configured proxy. When `fetch_crl` is set, CRLs advertised by TLS chains are fetched
/// within each target's deadline. When `fetch_aia` is set,
/// `caIssuers` links are followed to complete incomplete chains. When
/// `fetch_ocsp` is set, OCSP status is fetched for the leaf.
///
/// # Errors
///
/// Returns an I/O error only when the entropy source cannot be opened or read.
/// Per-target failures are returned in the result list.
#[allow(clippy::too_many_arguments, clippy::too_many_lines)] // The scan context is explicit at this boundary.
#[inline]
#[must_use = "the result must be handled"]
pub fn scan_targets(
    targets: Vec<Target>,
    probe: Probe,
    allow_private: bool,
    timeout: Duration,
    concurrency: usize,
    dns_name: Option<&str>,
    dnssec: bool,
    http_path: &str,
    trust_store: Option<&TrustStore>,
    revocation_store: Option<&RevocationStore>,
    ct_log_store: Option<&CtLogStore>,
    required_policies: &[Vec<u8>],
    ike_psk: Option<&[u8]>,
    ike_id: Option<&str>,
    proxy: Option<&ProxyConfig>,
    fetch: FetchOptions,
    dns_resolver: Option<SocketAddr>,
    ech_config: Option<&crate::ech::EchConfigList>,
    quic_version: u32,
) -> io::Result<Vec<TargetScanResult>> {
    scan_targets_with_client_auth(
        targets,
        probe,
        allow_private,
        timeout,
        concurrency,
        dns_name,
        dnssec,
        http_path,
        trust_store,
        revocation_store,
        ct_log_store,
        required_policies,
        ike_psk,
        ike_id,
        proxy,
        fetch,
        dns_resolver,
        ech_config,
        quic_version,
        None,
        false,
        false,
        false,
    )
}

/// Probes a batch of targets with optional mTLS client credentials.
///
/// # Errors
///
/// Returns the same errors as [`scan_targets`].
#[allow(
    clippy::too_many_arguments,
    clippy::too_many_lines,
    clippy::fn_params_excessive_bools
)] // The scan context is explicit at this boundary.
#[inline]
#[must_use = "the result must be handled"]
pub fn scan_targets_with_client_auth(
    targets: Vec<Target>,
    probe: Probe,
    allow_private: bool,
    timeout: Duration,
    concurrency: usize,
    dns_name: Option<&str>,
    dnssec: bool,
    http_path: &str,
    trust_store: Option<&TrustStore>,
    revocation_store: Option<&RevocationStore>,
    ct_log_store: Option<&CtLogStore>,
    required_policies: &[Vec<u8>],
    ike_psk: Option<&[u8]>,
    ike_id: Option<&str>,
    proxy: Option<&ProxyConfig>,
    fetch: FetchOptions,
    dns_resolver: Option<SocketAddr>,
    ech_config: Option<&crate::ech::EchConfigList>,
    quic_version: u32,
    client_auth: Option<&ClientAuth>,
    ike_eap_tls: bool,
    ikev1_aggressive: bool,
    dtls13: bool,
) -> io::Result<Vec<TargetScanResult>> {
    if targets.is_empty() {
        return Ok(Vec::new());
    }

    let mut entropy = Entropy::open()?;
    let mut jobs = Vec::with_capacity(targets.len());
    for target in targets {
        let random: [u8; 32] = entropy.random_array()?;
        let mut secrets = Tls13Secrets::new(
            entropy.random_array()?,
            entropy.random_array()?,
            entropy.random_array()?,
            entropy.random_array()?,
        )
        .with_ech_secrets(entropy.random_array()?, entropy.random_array()?)
        .with_ech_retry_secrets(
            entropy.random_array()?,
            entropy.random_array()?,
            entropy.random_array()?,
        );
        if probe == Probe::PqcHybrid {
            secrets = secrets.with_pqc(PqcKeys::generate(&mut entropy)?);
        }
        jobs.push((target, random, secrets));
    }

    Ok(run_bounded(
        jobs,
        concurrency,
        |(target, random, secrets)| {
            let mut pqc_share = [0_u8; X25519_MLKEM768_SHARE_BYTES];
            let key_share = if probe == Probe::PqcHybrid {
                secrets
                    .pqc()
                    .and_then(|keys| keys.key_share(X25519_MLKEM768_GROUP, &mut pqc_share))
                    .map(|share| KeyShareInput::new(X25519_MLKEM768_GROUP, share))
            } else {
                None
            };
            let result = match target.protocol() {
                Protocol::Ssh => probe_ssh_target(&target, proxy, allow_private, timeout)
                    .map(ScanObservation::Ssh)
                    .map_err(ScanError::Ssh),
                Protocol::Ike => probe_ike_target(
                    &target,
                    proxy,
                    allow_private,
                    timeout,
                    ike_psk,
                    ike_id,
                    trust_store,
                    client_auth,
                    ike_eap_tls,
                )
                .map(ScanObservation::Ike)
                .map_err(ScanError::Ike),
                Protocol::Ikev1 => probe_ikev1_target(
                    &target,
                    proxy,
                    allow_private,
                    timeout,
                    ike_psk,
                    ike_id,
                    ikev1_aggressive,
                )
                .map(ScanObservation::Ike)
                .map_err(ScanError::Ike),
                Protocol::Dtls => {
                    probe_dtls_target(&target, trust_store, proxy, allow_private, timeout, dtls13)
                }
                .map(ScanObservation::Dtls)
                .map_err(ScanError::Dtls),
                Protocol::Quic => {
                    probe_quic_target(
                        &target,
                        trust_store,
                        revocation_store,
                        ct_log_store,
                        proxy,
                        allow_private,
                        fetch,
                        timeout,
                        probe == Probe::Ech,
                        dns_resolver,
                        ech_config,
                        quic_version,
                    )
                }
                .map(ScanObservation::Quic)
                .map_err(ScanError::Quic),
                Protocol::H3 => {
                    probe_h3_target(
                        &target,
                        trust_store,
                        revocation_store,
                        ct_log_store,
                        proxy,
                        allow_private,
                        fetch,
                        timeout,
                        http_path,
                        probe == Probe::Ech,
                        dns_resolver,
                        ech_config,
                        quic_version,
                    )
                }
                .map(ScanObservation::Quic)
                .map_err(ScanError::Quic),
                Protocol::Dns => probe_dns_target(
                    &target,
                    dns_name,
                    proxy,
                    allow_private,
                    timeout,
                    &random,
                    dnssec,
                )
                .map(ScanObservation::Dns)
                .map_err(ScanError::Dns),
                Protocol::Doq => probe_doq_target(
                    &target,
                    dns_name,
                    proxy,
                    allow_private,
                    timeout,
                    dnssec,
                    ech_config.and_then(crate::ech::EchConfigList::select_supported),
                )
                .map(ScanObservation::Dns)
                .map_err(ScanError::Dns),
                Protocol::Mqtt => probe_service_target(
                    &target,
                    proxy,
                    allow_private,
                    timeout,
                    trust_store,
                    ServiceKind::Mqtt,
                )
                .map(ScanObservation::Service)
                .map_err(ScanError::Service),
                Protocol::Mqtts => probe_service_target(
                    &target,
                    proxy,
                    allow_private,
                    timeout,
                    trust_store,
                    ServiceKind::MqttTls,
                )
                .map(ScanObservation::Service)
                .map_err(ScanError::Service),
                Protocol::Amqp => probe_service_target(
                    &target,
                    proxy,
                    allow_private,
                    timeout,
                    trust_store,
                    ServiceKind::Amqp,
                )
                .map(ScanObservation::Service)
                .map_err(ScanError::Service),
                Protocol::Kafka => probe_service_target(
                    &target,
                    proxy,
                    allow_private,
                    timeout,
                    trust_store,
                    ServiceKind::Kafka,
                )
                .map(ScanObservation::Service)
                .map_err(ScanError::Service),
                Protocol::Nats => probe_service_target(
                    &target,
                    proxy,
                    allow_private,
                    timeout,
                    trust_store,
                    ServiceKind::Nats,
                )
                .map(ScanObservation::Service)
                .map_err(ScanError::Service),
                Protocol::Natss => probe_service_target(
                    &target,
                    proxy,
                    allow_private,
                    timeout,
                    trust_store,
                    ServiceKind::NatsTls,
                )
                .map(ScanObservation::Service)
                .map_err(ScanError::Service),
                Protocol::Stomp => probe_service_target(
                    &target,
                    proxy,
                    allow_private,
                    timeout,
                    trust_store,
                    ServiceKind::Stomp,
                )
                .map(ScanObservation::Service)
                .map_err(ScanError::Service),
                Protocol::Stomps => probe_service_target(
                    &target,
                    proxy,
                    allow_private,
                    timeout,
                    trust_store,
                    ServiceKind::StompTls,
                )
                .map(ScanObservation::Service)
                .map_err(ScanError::Service),
                Protocol::Doh => probe_doh_target(
                    &target,
                    dns_name,
                    trust_store,
                    proxy,
                    allow_private,
                    timeout,
                    &random,
                    dnssec,
                )
                .map(ScanObservation::Dns)
                .map_err(ScanError::Dns),
                Protocol::Dot => probe_dot_target(
                    &target,
                    dns_name,
                    trust_store,
                    proxy,
                    allow_private,
                    timeout,
                    &random,
                    dnssec,
                )
                .map(ScanObservation::Dns)
                .map_err(ScanError::Dns),
                _ => crate::net::target_probe::probe_target_with_client_auth(
                    &target,
                    probe,
                    allow_private,
                    timeout,
                    &random,
                    key_share,
                    Some(&secrets),
                    trust_store,
                    revocation_store,
                    ct_log_store,
                    required_policies,
                    proxy,
                    fetch,
                    dns_resolver,
                    ech_config,
                    client_auth,
                )
                .map(ScanObservation::Tls)
                .map_err(ScanError::Tls),
            };
            TargetScanResult { target, result }
        },
    ))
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

    use super::{ScanError, scan_targets};
    use crate::endpoint::Target;
    use crate::net::target_probe::TargetProbeError;
    use sk3w3r_core::wire::tls::client_hello::Probe;
    use std::time::Duration;

    #[test]
    fn empty_scan_returns_empty() {
        let results = scan_targets(
            Vec::new(),
            Probe::CertificateRead,
            false,
            Duration::from_secs(1),
            4,
            None,
            false,
            "/",
            None,
            None,
            None,
            &[],
            None,
            None,
            None,
            crate::fetch::FetchOptions::default(),
            None,
            None,
            1,
        )
        .expect("scan");
        assert!(results.is_empty());
    }

    #[test]
    fn stores_blocked_target_errors() {
        let target = Target::parse("127.0.0.1:443").expect("target");
        let results = scan_targets(
            vec![target],
            Probe::CertificateRead,
            false,
            Duration::from_secs(1),
            2,
            None,
            false,
            "/",
            None,
            None,
            None,
            &[],
            None,
            None,
            None,
            crate::fetch::FetchOptions::default(),
            None,
            None,
            1,
        )
        .expect("scan");

        assert_eq!(results.len(), 1);
        assert!(matches!(
            results[0].result(),
            Err(ScanError::Tls(TargetProbeError::Resolve(_)))
        ));
    }
}
