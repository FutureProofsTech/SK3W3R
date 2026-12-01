//! Single-target socket probing over the validated transport.

use std::net::SocketAddr;
use std::time::Duration;

use sk3w3r_core::wire::tls::client_hello::{KeyShareInput, Probe};

use crate::aia::{AiaFetchSummary, fetch_issuers};
use crate::ct::CtLogStore;
use crate::ech::{EchOutcome, EchStatus};
use crate::endpoint::Target;
use crate::fetch::{CrlFetchSummary, FetchOptions, fetch_crls};
use crate::mtls::ClientAuth;
use crate::net::proxy::{ProxyConfig, ProxyError};
use crate::net::resolve::{ResolveError, resolve_target};
use crate::net::stream::{Deadline, DeadlineStream, NetError};
use crate::ocsp_client::{ActiveOcspOutcome, ActiveOcspSummary, fetch_status};
use crate::pki::TrustStore;
use crate::policy::{PolicyEvaluation, evaluate as evaluate_policies};
use crate::probe::{
    CertificateSummary, OcspStatus, OcspSummary, ProbeError, ProbeOutcome, Tls13Secrets,
    run_probe_with_client_auth,
};
use crate::revocation::{RevocationStatus, RevocationStore};
use crate::starttls::{StartTlsError, upgrade_with_host};

/// Errors raised while connecting to and probing one target.
#[derive(Debug)]
#[non_exhaustive]
pub enum TargetProbeError {
    /// Resolution or address policy rejected the target.
    Resolve(ResolveError),
    /// Every connection attempt failed.
    Connect(NetError),
    /// The STARTTLS upgrade failed.
    StartTls(StartTlsError),
    /// The TLS probe failed after a connection was established.
    Probe(ProbeError),
    /// Proxy tunneling failed.
    Proxy(ProxyError),
    /// No addresses remained to attempt.
    AllAddressesFailed,
}

impl std::fmt::Display for TargetProbeError {
    #[inline]
    fn fmt(&self, formatter: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        match self {
            Self::Resolve(error) => write!(formatter, "target resolution failed: {error}"),
            Self::Connect(error) => write!(formatter, "target connection failed: {error}"),
            Self::StartTls(error) => write!(formatter, "target STARTTLS failed: {error}"),
            Self::Probe(error) => write!(formatter, "target probe failed: {error}"),
            Self::Proxy(error) => write!(formatter, "target proxy failed: {error}"),
            Self::AllAddressesFailed => formatter.write_str("all target addresses failed"),
        }
    }
}

impl std::error::Error for TargetProbeError {
    #[inline]
    fn source(&self) -> Option<&(dyn std::error::Error + 'static)> {
        match self {
            Self::Resolve(error) => Some(error),
            Self::Connect(error) => Some(error),
            Self::StartTls(error) => Some(error),
            Self::Probe(error) => Some(error),
            Self::Proxy(error) => Some(error),
            Self::AllAddressesFailed => None,
        }
    }
}

impl From<ResolveError> for TargetProbeError {
    #[inline]
    fn from(error: ResolveError) -> Self {
        Self::Resolve(error)
    }
}

impl From<ProxyError> for TargetProbeError {
    #[inline]
    fn from(error: ProxyError) -> Self {
        Self::Proxy(error)
    }
}

impl From<ProbeError> for TargetProbeError {
    #[inline]
    fn from(error: ProbeError) -> Self {
        Self::Probe(error)
    }
}

impl From<StartTlsError> for TargetProbeError {
    #[inline]
    fn from(error: StartTlsError) -> Self {
        Self::StartTls(error)
    }
}

/// Completed probe of one target.
#[derive(Debug)]
#[non_exhaustive]
pub struct TargetProbeResult {
    target: Target,
    address: SocketAddr,
    outcome: ProbeOutcome,
    trusted: Option<bool>,
    revocation: RevocationStatus,
    ct_verification: Option<(usize, usize)>,
    ct_inclusion: Option<crate::ct::CtInclusionSummary>,
    crl_fetch: Option<CrlFetchSummary>,
    aia_fetch: Option<AiaFetchSummary>,
    ocsp_fetch: Option<ActiveOcspSummary>,
    ocsp_active: Option<OcspSummary>,
    policy: PolicyEvaluation,
    dane: Option<crate::net::dane::DaneOutcome>,
}

impl TargetProbeResult {
    /// Returns the probed target.
    #[inline]
    #[must_use]
    pub const fn target(&self) -> &Target {
        &self.target
    }

    /// Returns the address that accepted the connection.
    #[inline]
    #[must_use]
    pub const fn address(&self) -> SocketAddr {
        self.address
    }

    /// Returns the typed TLS outcome.
    #[inline]
    #[must_use]
    pub const fn outcome(&self) -> &ProbeOutcome {
        &self.outcome
    }

    /// Returns whether the chain reached a configured trust anchor.
    #[inline]
    #[must_use]
    pub const fn trusted(&self) -> Option<bool> {
        self.trusted
    }

    /// Returns the CRL revocation result.
    #[inline]
    #[must_use]
    pub const fn revocation(&self) -> RevocationStatus {
        self.revocation
    }

    /// Returns `(verified, total)` embedded SCT counts when CT logs are configured.
    #[inline]
    #[must_use]
    pub const fn ct_verification(&self) -> Option<(usize, usize)> {
        self.ct_verification
    }

    /// Returns the CT inclusion-proof result when a log URL is configured.
    #[inline]
    #[must_use]
    pub const fn ct_inclusion(&self) -> Option<&crate::ct::CtInclusionSummary> {
        self.ct_inclusion.as_ref()
    }

    /// Returns CRL-fetch counts when `--fetch-crl` was enabled.
    #[inline]
    #[must_use]
    pub const fn crl_fetch(&self) -> Option<CrlFetchSummary> {
        self.crl_fetch
    }

    /// Returns AIA-fetch counts when `--fetch-aia` was enabled.
    #[inline]
    #[must_use]
    pub const fn aia_fetch(&self) -> Option<AiaFetchSummary> {
        self.aia_fetch
    }

    /// Returns active-OCSP fetch counts when `--fetch-ocsp` was enabled.
    #[inline]
    #[must_use]
    pub const fn ocsp_fetch(&self) -> Option<ActiveOcspSummary> {
        self.ocsp_fetch
    }

    /// Returns the authoritative active OCSP status, when obtained.
    #[inline]
    #[must_use]
    pub const fn ocsp_active(&self) -> Option<OcspSummary> {
        self.ocsp_active
    }

    /// Returns the certificate-policy path evaluation.
    #[inline]
    #[must_use]
    pub const fn policy(&self) -> &PolicyEvaluation {
        &self.policy
    }

    /// Returns the TLSA/DANE result when a resolver was configured.
    #[inline]
    #[must_use]
    pub const fn dane(&self) -> Option<&crate::net::dane::DaneOutcome> {
        self.dane.as_ref()
    }
}

/// Resolves, connects, and probes one target.
///
/// DNS is resolved once; only the returned, validated socket addresses are
/// connected to. The whole connection/probe sequence shares one absolute
/// deadline. When `fetch_crl` is set, plain-HTTP CRL distribution points are
/// fetched within the same budget using the same address policy. When
/// `fetch_aia` is set, `caIssuers` links may extend the chain. When
/// `fetch_ocsp` is set, the leaf's OCSP responder is queried.
///
/// # Errors
///
/// Returns [`TargetProbeError`] for policy resolution failures, connection
/// failures, or TLS probe failures.
#[allow(clippy::too_many_arguments)] // The probe context is explicit at this boundary.
#[inline]
#[must_use = "the result must be handled"]
pub fn probe_target(
    target: &Target,
    probe: Probe,
    allow_private: bool,
    timeout: Duration,
    random: &[u8; 32],
    key_share: Option<KeyShareInput<'_>>,
    tls13_secrets: Option<&Tls13Secrets>,
    trust_store: Option<&TrustStore>,
    revocation_store: Option<&RevocationStore>,
    ct_log_store: Option<&CtLogStore>,
    required_policies: &[Vec<u8>],
    proxy: Option<&ProxyConfig>,
    fetch: FetchOptions,
    dns_resolver: Option<SocketAddr>,
    ech_config: Option<&crate::ech::EchConfigList>,
) -> Result<TargetProbeResult, TargetProbeError> {
    probe_target_with_client_auth(
        target,
        probe,
        allow_private,
        timeout,
        random,
        key_share,
        tls13_secrets,
        trust_store,
        revocation_store,
        ct_log_store,
        required_policies,
        proxy,
        fetch,
        dns_resolver,
        ech_config,
        None,
    )
}

/// Resolves, connects, and probes one target with optional mTLS credentials.
///
/// # Errors
///
/// Returns the same errors as [`probe_target`].
#[allow(clippy::too_many_arguments)] // The probe context is explicit at this boundary.
#[inline]
#[must_use = "the result must be handled"]
pub fn probe_target_with_client_auth(
    target: &Target,
    probe: Probe,
    allow_private: bool,
    timeout: Duration,
    random: &[u8; 32],
    key_share: Option<KeyShareInput<'_>>,
    tls13_secrets: Option<&Tls13Secrets>,
    trust_store: Option<&TrustStore>,
    revocation_store: Option<&RevocationStore>,
    ct_log_store: Option<&CtLogStore>,
    required_policies: &[Vec<u8>],
    proxy: Option<&ProxyConfig>,
    fetch: FetchOptions,
    dns_resolver: Option<SocketAddr>,
    ech_config: Option<&crate::ech::EchConfigList>,
    client_auth: Option<&ClientAuth>,
) -> Result<TargetProbeResult, TargetProbeError> {
    let addresses = resolve_target(target, allow_private)?;
    let deadline = Deadline::after(timeout).ok_or(TargetProbeError::Connect(NetError::Deadline))?;
    let server_name = if target.is_ip_literal() {
        None
    } else {
        Some(target.host())
    };

    let candidates: [Option<Probe>; 2] =
        if probe == Probe::CertificateRead && tls13_secrets.is_some() {
            [Some(Probe::Tls13Certificate), Some(Probe::CertificateRead)]
        } else {
            [Some(probe), None]
        };
    let mut last_error = None;
    let mut partial = None;

    for address in addresses {
        for candidate in candidates.into_iter().flatten() {
            match attempt_target(
                address,
                candidate,
                target,
                deadline,
                server_name,
                random,
                key_share,
                tls13_secrets,
                trust_store,
                revocation_store,
                ct_log_store,
                allow_private,
                required_policies,
                proxy,
                fetch,
                dns_resolver,
                ech_config,
                client_auth,
            ) {
                Ok(result) => {
                    let sufficient = candidate != Probe::Tls13Certificate
                        || result.outcome().finished_verified()
                        || !result.outcome().certificates().is_empty();
                    if sufficient {
                        return Ok(result);
                    }
                    if partial.is_none() {
                        partial = Some(result);
                    }
                }
                Err(error) => {
                    let connection_failure = matches!(error, TargetProbeError::Connect(_));
                    last_error = Some(error);
                    if connection_failure {
                        break;
                    }
                }
            }
        }
    }

    if let Some(result) = partial {
        return Ok(result);
    }

    last_error.map_or(Err(TargetProbeError::AllAddressesFailed), Err)
}

fn connect_target(
    address: SocketAddr,
    proxy: Option<&ProxyConfig>,
    deadline: Deadline,
) -> Result<DeadlineStream, TargetProbeError> {
    proxy.map_or_else(
        || DeadlineStream::connect(address, deadline).map_err(TargetProbeError::Connect),
        |proxy| {
            proxy
                .tunnel(address, deadline)
                .map_err(TargetProbeError::Proxy)
        },
    )
}

fn fallback_ech<S>(
    stream: &mut S,
    inner_name: &str,
    random: &[u8; 32],
    key_share: Option<KeyShareInput<'_>>,
    secrets: &Tls13Secrets,
    ech: crate::ech::EchOutcome,
    client_auth: Option<&ClientAuth>,
) -> Result<ProbeOutcome, TargetProbeError>
where
    S: std::io::Read + std::io::Write,
{
    let mut outcome = run_probe_with_client_auth(
        stream,
        Probe::Tls13Certificate,
        Some(inner_name),
        random,
        key_share,
        Some(secrets),
        client_auth,
    )?;
    outcome.set_ech(ech);
    Ok(outcome)
}

#[allow(clippy::too_many_arguments, clippy::too_many_lines)] // One connection attempt needs the full context.
fn attempt_target(
    address: SocketAddr,
    probe: Probe,
    target: &Target,
    deadline: Deadline,
    server_name: Option<&str>,
    random: &[u8; 32],
    key_share: Option<KeyShareInput<'_>>,
    tls13_secrets: Option<&Tls13Secrets>,
    trust_store: Option<&TrustStore>,
    revocation_store: Option<&RevocationStore>,
    ct_log_store: Option<&CtLogStore>,
    allow_private: bool,
    required_policies: &[Vec<u8>],
    proxy: Option<&ProxyConfig>,
    fetch: FetchOptions,
    dns_resolver: Option<SocketAddr>,
    ech_config: Option<&crate::ech::EchConfigList>,
    client_auth: Option<&ClientAuth>,
) -> Result<TargetProbeResult, TargetProbeError> {
    let mut stream = connect_target(address, proxy, deadline)?;
    upgrade_with_host(&mut stream, target.protocol(), Some(target.host()))?;
    let mut outcome = if probe == Probe::Ech {
        let secrets = tls13_secrets.ok_or(TargetProbeError::Probe(ProbeError::Unsupported(
            "ECH requires TLS 1.3 secrets",
        )))?;
        let inner_name = target.host();
        let config_result: Result<Option<crate::ech::EchConfig>, crate::ech::EchError> = ech_config
            .map_or_else(
                || {
                    let resolver = dns_resolver.or_else(crate::net::resolve::system_dns_resolver);
                    let fetched =
                        resolver.map_or(Err(crate::ech::EchError::NotConfigured), |resolver| {
                            crate::ech::fetch_configs(
                                resolver,
                                inner_name,
                                u16::from_be_bytes([secrets.ech_random[0], secrets.ech_random[1]]),
                                proxy,
                                deadline,
                            )
                        });
                    fetched.map(|list| list.select_supported().cloned())
                },
                |list| Ok(list.select_supported().cloned()),
            );
        match config_result {
            Ok(Some(config)) => {
                let first =
                    crate::probe::run_ech_probe(&mut stream, inner_name, &config, secrets, random)?;
                let retry_config = first
                    .ech()
                    .filter(|ech| ech.status() == EchStatus::Rejected)
                    .and_then(EchOutcome::retry_list)
                    .and_then(|list| list.select_supported_except(Some(&config)))
                    .cloned();
                if let Some(retry_config) = retry_config {
                    if retry_config == config {
                        first
                    } else {
                        drop(stream);
                        let mut retry_stream = connect_target(address, proxy, deadline)?;
                        upgrade_with_host(
                            &mut retry_stream,
                            target.protocol(),
                            Some(target.host()),
                        )?;
                        let mut second = crate::probe::run_ech_probe_with(
                            &mut retry_stream,
                            inner_name,
                            &retry_config,
                            secrets,
                            &secrets.ech_retry_outer,
                            &secrets.ech_retry_random,
                            &secrets.ech_retry_hpke,
                        )?;
                        if let Some(ech) = second.ech_mut() {
                            ech.mark_retried();
                        }
                        second
                    }
                } else {
                    first
                }
            }
            Ok(None) => fallback_ech(
                &mut stream,
                inner_name,
                random,
                key_share,
                secrets,
                crate::ech::EchOutcome::unsupported("no supported ECH configuration is published"),
                client_auth,
            )?,
            Err(crate::ech::EchError::NotConfigured) => fallback_ech(
                &mut stream,
                inner_name,
                random,
                key_share,
                secrets,
                crate::ech::EchOutcome::not_configured("no HTTPS ECH configuration is published"),
                client_auth,
            )?,
            Err(error) => fallback_ech(
                &mut stream,
                inner_name,
                random,
                key_share,
                secrets,
                crate::ech::EchOutcome::error(error.to_string()),
                client_auth,
            )?,
        }
    } else {
        run_probe_with_client_auth(
            &mut stream,
            probe,
            server_name,
            random,
            key_share,
            tls13_secrets,
            client_auth,
        )?
    };
    let aia_fetch = if fetch.aia() {
        Some(fetch_issuers(
            &mut outcome,
            trust_store,
            proxy,
            allow_private,
            deadline,
            client_auth,
        ))
    } else {
        None
    };
    outcome.verify_chain_with_trust(trust_store);
    let trust_issuer = outcome.certificates().first().and_then(|leaf| {
        trust_store
            .and_then(|store| store.issuer_anchor(leaf.der()))
            .and_then(|der| CertificateSummary::from_der(der).ok())
    });
    let issuer = outcome.certificates().get(1).or(trust_issuer.as_ref());
    let fetched = if fetch.crl() {
        Some(fetch_crls(
            outcome.certificates(),
            trust_store,
            proxy,
            allow_private,
            deadline,
            client_auth,
        ))
    } else {
        None
    };
    let active_ocsp = if fetch.ocsp() {
        Some(fetch_status(
            outcome.certificates(),
            trust_store,
            proxy,
            allow_private,
            deadline,
            client_auth,
        ))
    } else {
        None
    };
    let revocation_chain =
        crate::revocation::chain_with_trust_anchor(outcome.certificates(), trust_store);
    let crl_revocation = {
        let extra: &[Vec<u8>] = fetched.as_ref().map_or(&[], |result| result.crls());
        match (revocation_store, extra.is_empty()) {
            (Some(store), true) => store.check(&revocation_chain),
            (Some(store), false) => store.check_with_extra(&revocation_chain, extra),
            (None, true) => RevocationStatus::NotConfigured,
            (None, false) => RevocationStore::check_fetched(&revocation_chain, extra),
        }
    };
    let revocation = match active_ocsp
        .as_ref()
        .and_then(ActiveOcspOutcome::status)
        .map(|summary| summary.status())
    {
        Some(OcspStatus::Revoked) => RevocationStatus::Revoked,
        Some(OcspStatus::Good) if crl_revocation != RevocationStatus::Revoked => {
            RevocationStatus::Good
        }
        _ => crl_revocation,
    };
    let policy = evaluate_policies(outcome.certificates(), required_policies);
    let ct_verification = ct_log_store.and_then(|store| {
        outcome.certificates().first().and_then(|leaf| {
            let mut scts = outcome.sct_entries().to_vec();
            if let Some(raw) = outcome.ocsp_response() {
                scts.extend(crate::probe::ocsp_sct_entries(raw));
            }
            let scts = if scts.is_empty() {
                leaf.scts()
            } else {
                scts.as_slice()
            };
            store.verify_sct_entries_with_issuer(leaf, issuer, scts)
        })
    });
    let ct_inclusion = ct_log_store.and_then(|store| {
        let leaf = outcome.certificates().first()?;
        store.verify_inclusion(leaf, issuer, trust_store, proxy, allow_private, deadline)
    });
    let trusted = trust_store.map(|store| {
        let chain: Vec<Vec<u8>> = outcome
            .certificates()
            .iter()
            .map(|certificate| certificate.der().to_vec())
            .collect();
        let now = std::time::SystemTime::now()
            .duration_since(std::time::UNIX_EPOCH)
            .map_or(0, |duration| {
                i64::try_from(duration.as_secs()).unwrap_or(i64::MAX)
            });
        !crate::path::validate_paths(&chain, &[], store, now, required_policies).is_empty()
            && policy.ok()
            && revocation != RevocationStatus::Revoked
    });
    let dane = if probe == Probe::Ech {
        None
    } else {
        dns_resolver.and_then(|resolver| {
            crate::net::dane::check(
                target,
                resolver,
                outcome.certificates(),
                trusted,
                proxy,
                deadline,
                u16::from_be_bytes([*random.first()?, *random.get(1)?]),
            )
        })
    };
    Ok(TargetProbeResult {
        target: target.clone(),
        address,
        outcome,
        trusted,
        revocation,
        ct_verification,
        ct_inclusion,
        crl_fetch: fetched.as_ref().map(crate::fetch::CrlFetchOutcome::summary),
        aia_fetch,
        ocsp_fetch: active_ocsp
            .as_ref()
            .map(crate::ocsp_client::ActiveOcspOutcome::summary),
        ocsp_active: active_ocsp
            .as_ref()
            .and_then(crate::ocsp_client::ActiveOcspOutcome::status),
        policy,
        dane,
    })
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

    use super::{TargetProbeError, probe_target};
    use crate::endpoint::{Protocol, Target};
    use crate::net::stream::NetError;
    use crate::probe::Tls13Secrets;
    use sk3w3r_core::wire::tls::client_hello::Probe;
    use sk3w3r_core::wire::tls::version::ProtocolVersion;
    use std::io::{Read, Write};
    use std::net::{TcpListener, TcpStream};
    use std::thread;
    use std::time::Duration;

    fn consume_client_hello(stream: &mut TcpStream) {
        let mut header = [0_u8; 5];
        stream.read_exact(&mut header).expect("record header");
        let mut reader = sk3w3r_core::bytes::Reader::new(&header);
        let _content_type = reader.read_u8().expect("type");
        let _version = reader.read_u16_be().expect("version");
        let length = usize::from(reader.read_u16_be().expect("length"));
        let mut payload = vec![0_u8; length];
        stream.read_exact(&mut payload).expect("record payload");
    }

    fn read_line(stream: &mut TcpStream) -> Vec<u8> {
        let mut line = Vec::new();
        let mut byte = [0_u8; 1];
        loop {
            stream.read_exact(&mut byte).expect("line byte");
            if byte[0] == b'\n' {
                break;
            }
            line.push(byte[0]);
        }
        line
    }

    fn u24(value: usize) -> [u8; 3] {
        let bytes = u32::try_from(value).expect("u24").to_be_bytes();
        [bytes[1], bytes[2], bytes[3]]
    }

    fn tls12_server_hello_record() -> Vec<u8> {
        let mut body = Vec::new();
        body.extend_from_slice(&0x0303_u16.to_be_bytes());
        body.extend_from_slice(&[0x11; 32]);
        body.push(0);
        body.extend_from_slice(&0xc02f_u16.to_be_bytes());
        body.push(0);

        let mut handshake = Vec::new();
        handshake.push(2);
        handshake.extend_from_slice(&u24(body.len()));
        handshake.extend_from_slice(&body);

        let mut record = Vec::new();
        record.push(22);
        record.extend_from_slice(&0x0301_u16.to_be_bytes());
        record.extend_from_slice(
            &u16::try_from(handshake.len())
                .expect("record length")
                .to_be_bytes(),
        );
        record.extend_from_slice(&handshake);
        record
    }

    fn serve_tls12(listener: &TcpListener, response: &[u8], connections: usize) {
        for _ in 0..connections {
            let (mut stream, _peer) = listener.accept().expect("accept");
            consume_client_hello(&mut stream);
            stream.write_all(response).expect("write");
        }
    }

    fn serve_smtp_starttls(listener: &TcpListener, response: &[u8], connections: usize) {
        for _ in 0..connections {
            let (mut stream, _peer) = listener.accept().expect("accept");
            stream.write_all(b"220 ready\r\n").expect("greeting");
            let _ehlo = read_line(&mut stream);
            stream.write_all(b"250 ok\r\n").expect("ehlo");
            let _starttls = read_line(&mut stream);
            stream.write_all(b"220 go\r\n").expect("starttls");
            consume_client_hello(&mut stream);
            stream.write_all(response).expect("write");
        }
    }

    #[test]
    fn probes_local_tls12_endpoint() {
        let listener = TcpListener::bind("127.0.0.1:0").expect("listener");
        let address = listener.local_addr().expect("address");
        let response = tls12_server_hello_record();
        let server = thread::spawn(move || serve_tls12(&listener, &response, 2));

        let target = Target::parse(&format!("127.0.0.1:{}", address.port())).expect("target");
        let result = probe_target(
            &target,
            Probe::CertificateRead,
            true,
            Duration::from_secs(2),
            &[0x22; 32],
            None,
            Some(&Tls13Secrets::new(
                [0x34; 32], [0x34; 32], [0x34; 48], [0x34; 66],
            )),
            None,
            None,
            None,
            &[],
            None,
            crate::fetch::FetchOptions::default(),
            None,
            None,
        )
        .expect("probe");

        assert_eq!(result.address().port(), address.port());
        assert_eq!(
            result
                .outcome()
                .server_hello()
                .expect("server hello")
                .selected_version(),
            ProtocolVersion::TLS_1_2
        );
        assert_eq!(result.outcome().certificates().len(), 0);

        server.join().expect("server");
    }

    #[test]
    fn probes_smtp_starttls_endpoint() {
        let listener = TcpListener::bind("127.0.0.1:0").expect("listener");
        let address = listener.local_addr().expect("address");
        let response = tls12_server_hello_record();
        let server = thread::spawn(move || serve_smtp_starttls(&listener, &response, 2));

        let target = Target::parse(&format!("127.0.0.1:{}", address.port()))
            .expect("target")
            .with_protocol(Protocol::Smtp);
        let result = probe_target(
            &target,
            Probe::CertificateRead,
            true,
            Duration::from_secs(2),
            &[0x77; 32],
            None,
            Some(&Tls13Secrets::new(
                [0x78; 32], [0x78; 32], [0x78; 48], [0x78; 66],
            )),
            None,
            None,
            None,
            &[],
            None,
            crate::fetch::FetchOptions::default(),
            None,
            None,
        )
        .expect("probe");

        assert_eq!(
            result
                .outcome()
                .server_hello()
                .expect("server hello")
                .selected_version(),
            ProtocolVersion::TLS_1_2
        );

        server.join().expect("server");
    }

    #[test]
    fn rejects_blocked_targets_and_expired_deadlines() {
        let target = Target::parse("127.0.0.1:443").expect("target");
        assert!(matches!(
            probe_target(
                &target,
                Probe::CertificateRead,
                false,
                Duration::from_secs(1),
                &[0; 32],
                None,
                None,
                None,
                None,
                None,
                &[],
                None,
                crate::fetch::FetchOptions::default(),
                None,
                None,
            ),
            Err(TargetProbeError::Resolve(_))
        ));

        let listener = TcpListener::bind("127.0.0.1:0").expect("listener");
        let address = listener.local_addr().expect("address");
        let target = Target::parse(&format!("127.0.0.1:{}", address.port())).expect("target");
        assert!(matches!(
            probe_target(
                &target,
                Probe::CertificateRead,
                true,
                Duration::ZERO,
                &[0; 32],
                None,
                None,
                None,
                None,
                None,
                &[],
                None,
                crate::fetch::FetchOptions::default(),
                None,
                None,
            ),
            Err(TargetProbeError::Connect(NetError::Deadline))
        ));
    }
}
