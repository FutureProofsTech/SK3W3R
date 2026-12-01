//! Bounded `QUIC` version negotiation, verified handshake, `DoQ`, and `HTTP/3`.
//!
//! A long-header packet carrying an unsupported version prompts a QUIC server
//! to return a Version Negotiation packet. The probe inventories the advertised
//! versions and, when v1 is present, can complete a verified handshake and
//! perform a `DoQ` or `HTTP/3` application exchange.

use std::io;
use std::net::{IpAddr, SocketAddr, UdpSocket};
use std::time::Duration;

use crate::ct::CtLogStore;
use crate::endpoint::Target;
use crate::entropy::Entropy;
use crate::fetch::{CrlFetchSummary, FetchOptions, fetch_crls};
use crate::net::proxy::ProxyConfig;
use crate::net::resolve::{ResolveError, resolve_target, system_dns_resolver};
use crate::net::stream::Deadline;
use crate::ocsp_client::{ActiveOcspSummary, fetch_status};
use crate::pki::{TrustStore, chain_constraints_permitted};
use crate::probe::{CertificateSummary, OcspSummary};
use crate::revocation::{RevocationStatus, RevocationStore};

const VERSION_NEGOTIATION: u32 = 0;
const UNSUPPORTED_VERSION: u32 = 0x1a2a_3a4a;
const QUIC_V1: u32 = 0x0000_0001;
const QUIC_V2: u32 = 0x6b33_43cf;
const MIN_INITIAL_BYTES: usize = 1_200;
const MAX_DATAGRAM_BYTES: usize = 2_048;
const MAX_VERSIONS: usize = 16;

/// Completed QUIC version-negotiation inventory.
#[derive(Debug, Clone, PartialEq, Eq)]
#[non_exhaustive]
pub struct QuicOutcome {
    versions: Vec<u32>,
    handshake: Option<QuicHandshakeSummary>,
}

/// Captured `QUIC` `v1` `ServerHello` summary.
#[derive(Debug, Clone, PartialEq, Eq)]
#[non_exhaustive]
pub struct QuicHandshakeSummary {
    quic_version: u32,
    tls_version: u16,
    cipher_suite: u16,
    alpn: Option<String>,
    certificates: Vec<CertificateSummary>,
    certificate_verified: bool,
    finished_verified: bool,
    handshake_complete: bool,
    key_exchange_group: Option<u16>,
    ech: Option<crate::ech::EchOutcome>,
}

impl QuicHandshakeSummary {
    pub(crate) const fn new(quic_version: u32, tls_version: u16, cipher_suite: u16) -> Self {
        Self {
            quic_version,
            tls_version,
            cipher_suite,
            alpn: None,
            certificates: Vec::new(),
            certificate_verified: false,
            finished_verified: false,
            handshake_complete: false,
            key_exchange_group: None,
            ech: None,
        }
    }

    pub(crate) fn set_alpn(&mut self, alpn: Option<String>) {
        self.alpn = alpn;
    }

    pub(crate) fn set_certificates(&mut self, certificates: Vec<CertificateSummary>) {
        self.certificates = certificates;
    }

    pub(crate) const fn set_certificate_verified(&mut self, verified: bool) {
        self.certificate_verified = verified;
    }

    pub(crate) const fn set_finished_verified(&mut self, verified: bool) {
        self.finished_verified = verified;
    }

    pub(crate) const fn set_handshake_complete(&mut self, complete: bool) {
        self.handshake_complete = complete;
    }

    pub(crate) const fn set_key_exchange_group(&mut self, group: u16) {
        self.key_exchange_group = Some(group);
    }

    pub(crate) fn set_ech(&mut self, ech: crate::ech::EchOutcome) {
        self.ech = Some(ech);
    }

    pub(crate) const fn ech_mut(&mut self) -> Option<&mut crate::ech::EchOutcome> {
        self.ech.as_mut()
    }

    pub(crate) fn set_ech_retry_configs(&mut self, list: crate::ech::EchConfigList) {
        if let Some(ech) = self.ech.as_mut() {
            ech.set_retry_configs(list);
        }
    }

    /// Returns the QUIC version.
    #[inline]
    #[must_use]
    pub const fn quic_version(&self) -> u32 {
        self.quic_version
    }

    /// Returns the TLS version.
    #[inline]
    #[must_use]
    pub const fn tls_version(&self) -> u16 {
        self.tls_version
    }

    /// Returns the selected cipher suite.
    #[inline]
    #[must_use]
    pub const fn cipher_suite(&self) -> u16 {
        self.cipher_suite
    }

    /// Returns the negotiated ALPN protocol.
    #[inline]
    #[must_use]
    pub fn alpn(&self) -> Option<&str> {
        self.alpn.as_deref()
    }

    /// Returns the captured server certificate chain.
    #[inline]
    #[must_use]
    pub fn certificates(&self) -> &[CertificateSummary] {
        &self.certificates
    }

    /// Returns whether the server `CertificateVerify` signature verified.
    #[inline]
    #[must_use]
    pub const fn certificate_verified(&self) -> bool {
        self.certificate_verified
    }

    /// Returns whether the server `Finished` MAC verified.
    #[inline]
    #[must_use]
    pub const fn finished_verified(&self) -> bool {
        self.finished_verified
    }

    /// Returns whether the client Finished was sent.
    #[inline]
    #[must_use]
    pub const fn handshake_complete(&self) -> bool {
        self.handshake_complete
    }

    /// Returns the TLS key-exchange group selected by the server.
    #[inline]
    #[must_use]
    pub const fn key_exchange_group(&self) -> Option<u16> {
        self.key_exchange_group
    }

    /// Returns the ECH result, when the QUIC probe offered ECH.
    #[inline]
    #[must_use]
    pub const fn ech(&self) -> Option<&crate::ech::EchOutcome> {
        self.ech.as_ref()
    }

    /// Returns whether the selected key exchange is hybrid or post-quantum.
    #[inline]
    #[must_use]
    pub fn has_pqc_key_exchange(&self) -> bool {
        self.key_exchange_group
            .is_some_and(|group| matches!(group, 0x11ec | 0x11eb | 0x11ed | 0x0200..=0x0202))
    }
}

/// HTTP/3 response summary captured over a verified QUIC handshake.
#[derive(Debug, Clone, PartialEq, Eq)]
#[non_exhaustive]
pub struct H3Summary {
    status: u16,
    headers: Vec<(String, String)>,
    body_bytes: usize,
    complete: bool,
    server_settings: bool,
}

impl H3Summary {
    pub(crate) fn new(response: crate::net::h3::Response) -> Self {
        Self {
            status: response.status,
            headers: response.headers,
            body_bytes: response.body_bytes,
            complete: response.complete,
            server_settings: response.server_settings,
        }
    }

    /// Returns the final HTTP status.
    #[inline]
    #[must_use]
    pub const fn status(&self) -> u16 {
        self.status
    }

    /// Returns the response headers.
    #[inline]
    #[must_use]
    pub fn headers(&self) -> &[(String, String)] {
        &self.headers
    }

    /// Looks up a response header by case-insensitive name.
    #[inline]
    #[must_use]
    pub fn header(&self, name: &str) -> Option<&str> {
        self.headers
            .iter()
            .find(|(header, _)| header.eq_ignore_ascii_case(name))
            .map(|(_, value)| value.as_str())
    }

    /// Returns the received DATA payload bytes.
    #[inline]
    #[must_use]
    pub const fn body_bytes(&self) -> usize {
        self.body_bytes
    }

    /// Returns whether the response stream ended with FIN.
    #[inline]
    #[must_use]
    pub const fn complete(&self) -> bool {
        self.complete
    }

    /// Returns whether the server control stream advertised SETTINGS.
    #[inline]
    #[must_use]
    pub const fn server_settings(&self) -> bool {
        self.server_settings
    }
}

impl QuicOutcome {
    /// Returns the advertised QUIC versions.
    #[inline]
    #[must_use]
    pub fn versions(&self) -> &[u32] {
        &self.versions
    }

    /// Returns whether QUIC version 1 is advertised.
    #[inline]
    #[must_use]
    pub fn has_v1(&self) -> bool {
        self.versions.contains(&QUIC_V1)
    }

    /// Returns whether QUIC version 2 is advertised.
    #[inline]
    #[must_use]
    pub fn has_v2(&self) -> bool {
        self.versions.contains(&QUIC_V2)
    }

    /// Returns the captured `QUIC` `v1` `ServerHello`, when available.
    #[inline]
    #[must_use]
    pub const fn handshake(&self) -> Option<&QuicHandshakeSummary> {
        self.handshake.as_ref()
    }
}

/// Completed QUIC probe of one target.
#[derive(Debug)]
#[non_exhaustive]
pub struct QuicProbeResult {
    target: Target,
    address: SocketAddr,
    outcome: QuicOutcome,
    trusted: Option<bool>,
    hostname_valid: Option<bool>,
    ct_verification: Option<(usize, usize)>,
    ct_inclusion: Option<crate::ct::CtInclusionSummary>,
    revocation: Option<RevocationStatus>,
    crl_fetch: Option<CrlFetchSummary>,
    ocsp_fetch: Option<ActiveOcspSummary>,
    ocsp_active: Option<OcspSummary>,
    http3: Option<H3Summary>,
}

impl QuicProbeResult {
    /// Returns the target.
    #[inline]
    #[must_use]
    pub const fn target(&self) -> &Target {
        &self.target
    }

    /// Returns the responder address.
    #[inline]
    #[must_use]
    pub const fn address(&self) -> SocketAddr {
        self.address
    }

    /// Returns the advertised versions.
    #[inline]
    #[must_use]
    pub const fn outcome(&self) -> &QuicOutcome {
        &self.outcome
    }

    /// Returns whether the captured chain reached a configured trust anchor.
    #[inline]
    #[must_use]
    pub const fn trusted(&self) -> Option<bool> {
        self.trusted
    }

    /// Returns whether the captured certificate covers the target host.
    #[inline]
    #[must_use]
    pub const fn hostname_valid(&self) -> Option<bool> {
        self.hostname_valid
    }

    /// Returns verified/total embedded SCT counts when CT logs are configured.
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

    /// Returns the local CRL status when a revocation store is configured.
    #[inline]
    #[must_use]
    pub const fn revocation(&self) -> Option<RevocationStatus> {
        self.revocation
    }

    /// Returns active CRL fetch counts when `--fetch-crl` was enabled.
    #[inline]
    #[must_use]
    pub const fn crl_fetch(&self) -> Option<CrlFetchSummary> {
        self.crl_fetch
    }

    /// Returns active OCSP fetch counts when `--fetch-ocsp` was enabled.
    #[inline]
    #[must_use]
    pub const fn ocsp_fetch(&self) -> Option<ActiveOcspSummary> {
        self.ocsp_fetch
    }

    /// Returns the active OCSP status when available.
    #[inline]
    #[must_use]
    pub const fn ocsp_active(&self) -> Option<OcspSummary> {
        self.ocsp_active
    }

    /// Returns the HTTP/3 response summary when the probe used HTTP/3.
    #[inline]
    #[must_use]
    pub const fn http3(&self) -> Option<&H3Summary> {
        self.http3.as_ref()
    }
}

/// QUIC probing errors.
#[derive(Debug)]
#[non_exhaustive]
pub enum QuicError {
    /// Resolution or address policy failed.
    Resolve(ResolveError),
    /// Socket I/O failed.
    Io(io::Error),
    /// The deadline expired.
    Deadline,
    /// The response was malformed.
    Invalid,
    /// The response exceeded a cap.
    TooLarge,
    /// UDP probes cannot use the configured TCP proxy.
    ProxyUnsupported,
    /// Entropy was unavailable.
    Entropy,
    /// Every address failed.
    AllAddressesFailed,
    /// HTTP/3 framing or QPACK validation failed.
    Http3(&'static str),
}

impl std::fmt::Display for QuicError {
    #[inline]
    fn fmt(&self, formatter: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        match self {
            Self::Resolve(error) => write!(formatter, "QUIC resolution failed: {error}"),
            Self::Io(error) => write!(formatter, "QUIC I/O failed: {error}"),
            Self::Deadline => formatter.write_str("QUIC deadline expired"),
            Self::Invalid => formatter.write_str("invalid QUIC response"),
            Self::TooLarge => formatter.write_str("QUIC response exceeds a size cap"),
            Self::ProxyUnsupported => formatter.write_str("QUIC cannot use a TCP proxy"),
            Self::Entropy => formatter.write_str("QUIC entropy unavailable"),
            Self::AllAddressesFailed => formatter.write_str("all QUIC addresses failed"),
            Self::Http3(reason) => write!(formatter, "HTTP/3 failed: {reason}"),
        }
    }
}

impl std::error::Error for QuicError {
    #[inline]
    fn source(&self) -> Option<&(dyn std::error::Error + 'static)> {
        match self {
            Self::Resolve(error) => Some(error),
            Self::Io(error) => Some(error),
            _ => None,
        }
    }
}

impl From<ResolveError> for QuicError {
    #[inline]
    fn from(error: ResolveError) -> Self {
        Self::Resolve(error)
    }
}

impl From<io::Error> for QuicError {
    #[inline]
    fn from(error: io::Error) -> Self {
        Self::Io(error)
    }
}

/// Resolves, sends one unsupported-version packet, and parses Version Negotiation.
///
/// # Errors
///
/// Returns [`QuicError`] for resolution, I/O, deadline, entropy, proxy, or
/// malformed-response failures.
#[inline]
#[allow(clippy::too_many_arguments)] // Explicit probe context.
#[must_use = "the result must be handled"]
pub fn probe_quic_target(
    target: &Target,
    trust_store: Option<&TrustStore>,
    revocation_store: Option<&RevocationStore>,
    ct_log_store: Option<&CtLogStore>,
    proxy: Option<&ProxyConfig>,
    allow_private: bool,
    fetch: FetchOptions,
    timeout: Duration,
    ech: bool,
    dns_resolver: Option<SocketAddr>,
    ech_config: Option<&crate::ech::EchConfigList>,
    version: u32,
) -> Result<QuicProbeResult, QuicError> {
    probe_quic_inner(
        target,
        trust_store,
        revocation_store,
        ct_log_store,
        proxy,
        allow_private,
        fetch,
        timeout,
        None,
        ech,
        dns_resolver,
        ech_config,
        version,
    )
}

/// Resolves, performs a verified QUIC handshake, and issues one HTTP/3 GET.
///
/// # Errors
///
/// Returns [`QuicError`] for resolution, I/O, deadline, entropy, proxy,
/// handshake, HTTP/3, QPACK, or malformed-response failures.
#[inline]
#[allow(clippy::too_many_arguments)] // Explicit probe context.
#[must_use = "the result must be handled"]
pub fn probe_h3_target(
    target: &Target,
    trust_store: Option<&TrustStore>,
    revocation_store: Option<&RevocationStore>,
    ct_log_store: Option<&CtLogStore>,
    proxy: Option<&ProxyConfig>,
    allow_private: bool,
    fetch: FetchOptions,
    timeout: Duration,
    path: &str,
    ech: bool,
    dns_resolver: Option<SocketAddr>,
    ech_config: Option<&crate::ech::EchConfigList>,
    version: u32,
) -> Result<QuicProbeResult, QuicError> {
    let request = crate::net::h3::Request::new(h3_authority(target), path.to_owned());
    probe_quic_inner(
        target,
        trust_store,
        revocation_store,
        ct_log_store,
        proxy,
        allow_private,
        fetch,
        timeout,
        Some(&request),
        ech,
        dns_resolver,
        ech_config,
        version,
    )
}

fn perform_quic_handshake(
    target: &Target,
    address: SocketAddr,
    entropy: &mut Entropy,
    deadline: Deadline,
    h3_request: Option<&crate::net::h3::Request>,
    ech_config: Option<&crate::ech::EchConfig>,
    version: u32,
) -> Result<(QuicHandshakeSummary, Option<H3Summary>), QuicError> {
    if let Some(request) = h3_request {
        let (summary, response) = crate::net::quic_handshake::probe_h3(
            target, address, entropy, deadline, request, ech_config, version,
        )?;
        Ok((summary, Some(H3Summary::new(response))))
    } else {
        let summary = crate::net::quic_handshake::probe_server_hello(
            target, address, entropy, deadline, ech_config, version,
        )?;
        Ok((summary, None))
    }
}

fn quic_retry_config(
    summary: &QuicHandshakeSummary,
    current: Option<&crate::ech::EchConfig>,
) -> Option<crate::ech::EchConfig> {
    let ech = summary.ech()?;
    if ech.status() != crate::ech::EchStatus::Rejected {
        return None;
    }
    let next = ech.retry_list()?.select_supported_except(current)?.clone();
    if current == Some(&next) {
        None
    } else {
        Some(next)
    }
}

fn h3_authority(target: &Target) -> String {
    let host = target.host();
    let mut authority = if target.is_ip_literal() && host.contains(':') {
        format!("[{host}]")
    } else {
        host.to_owned()
    };
    if target.port() != 443 {
        authority.push(':');
        authority.push_str(&target.port().to_string());
    }
    authority
}

#[allow(clippy::too_many_arguments, clippy::too_many_lines)] // Explicit probe context.
fn probe_quic_inner(
    target: &Target,
    trust_store: Option<&TrustStore>,
    revocation_store: Option<&RevocationStore>,
    ct_log_store: Option<&CtLogStore>,
    proxy: Option<&ProxyConfig>,
    allow_private: bool,
    fetch: FetchOptions,
    timeout: Duration,
    h3_request: Option<&crate::net::h3::Request>,
    ech: bool,
    dns_resolver: Option<SocketAddr>,
    ech_config: Option<&crate::ech::EchConfigList>,
    version: u32,
) -> Result<QuicProbeResult, QuicError> {
    if proxy.is_some() {
        return Err(QuicError::ProxyUnsupported);
    }
    let addresses = resolve_target(target, allow_private)?;
    let deadline = Deadline::after(timeout).ok_or(QuicError::Deadline)?;
    let mut entropy = Entropy::open().map_err(|_| QuicError::Entropy)?;
    let (selected_ech, ech_fallback) = if ech {
        if target.is_ip_literal() {
            (
                None,
                Some(crate::ech::EchOutcome::unsupported(
                    "ECH requires a hostname target",
                )),
            )
        } else if let Some(list) = ech_config {
            list.select_supported().cloned().map_or_else(
                || {
                    (
                        None,
                        Some(crate::ech::EchOutcome::unsupported(
                            "no supported ECH configuration is published",
                        )),
                    )
                },
                |config| (Some(config), None),
            )
        } else {
            let resolver = dns_resolver.or_else(system_dns_resolver);
            let id = u16::from_be_bytes(entropy.random_array().map_err(|_| QuicError::Entropy)?);
            let fetched = resolver.map_or(Err(crate::ech::EchError::NotConfigured), |resolver| {
                crate::ech::fetch_configs(resolver, target.host(), id, None, deadline)
            });
            match fetched {
                Ok(list) => list.select_supported().cloned().map_or_else(
                    || {
                        (
                            None,
                            Some(crate::ech::EchOutcome::unsupported(
                                "no supported ECH configuration is published",
                            )),
                        )
                    },
                    |config| (Some(config), None),
                ),
                Err(crate::ech::EchError::NotConfigured) => (
                    None,
                    Some(crate::ech::EchOutcome::not_configured(
                        "no HTTPS ECH configuration is published",
                    )),
                ),
                Err(error) => (None, Some(crate::ech::EchOutcome::error(error.to_string()))),
            }
        }
    } else {
        (None, None)
    };
    let dcid: [u8; 8] = entropy.random_array().map_err(|_| QuicError::Entropy)?;
    let scid: [u8; 8] = entropy.random_array().map_err(|_| QuicError::Entropy)?;
    let packet = build_probe_packet(dcid, scid)?;

    let mut last_error = None;
    for address in addresses {
        match exchange(address, &packet, deadline) {
            Ok(response) => {
                let mut outcome = parse_version_negotiation(&response)?;
                let mut http3 = None;
                let handshake_supported = if version == QUIC_V2 {
                    outcome.has_v2()
                } else {
                    outcome.has_v1()
                };
                if handshake_supported {
                    let mut current = selected_ech.clone();
                    let mut result = perform_quic_handshake(
                        target,
                        address,
                        &mut entropy,
                        deadline,
                        h3_request,
                        current.as_ref(),
                        version,
                    );
                    if let Ok((summary, _)) = &result {
                        if let Some(next) = quic_retry_config(summary, current.as_ref()) {
                            current = Some(next);
                            result = perform_quic_handshake(
                                target,
                                address,
                                &mut entropy,
                                deadline,
                                h3_request,
                                current.as_ref(),
                                version,
                            );
                            if let Ok((handshake, _)) = &mut result {
                                if let Some(ech) = handshake.ech_mut() {
                                    ech.mark_retried();
                                }
                            }
                        }
                    }
                    match result {
                        Ok((mut handshake, response)) => {
                            if current.is_none() {
                                if let Some(fallback) = ech_fallback.clone() {
                                    handshake.set_ech(fallback);
                                }
                            }
                            outcome.handshake = Some(handshake);
                            http3 = response;
                        }
                        Err(error) => {
                            if h3_request.is_some() {
                                last_error = Some(error);
                                continue;
                            }
                        }
                    }
                }
                if h3_request.is_some() && http3.is_none() {
                    last_error = Some(QuicError::Http3("handshake unavailable"));
                    continue;
                }
                let trusted = trust_store.and_then(|store| {
                    let handshake = outcome.handshake()?;
                    let chain: Vec<&[u8]> = handshake
                        .certificates()
                        .iter()
                        .map(CertificateSummary::der)
                        .collect();
                    Some(
                        !chain.is_empty()
                            && store.is_trusted(&chain)
                            && chain_constraints_permitted(handshake.certificates()),
                    )
                });
                let hostname_valid = outcome.handshake().and_then(|handshake| {
                    handshake
                        .certificates()
                        .first()
                        .map(|leaf| hostname_matches(target, handshake, leaf))
                });
                let ct_verification = ct_log_store.and_then(|store| {
                    let handshake = outcome.handshake()?;
                    let leaf = handshake.certificates().first()?;
                    store.verify_scts_with_issuer(leaf, handshake.certificates().get(1))
                });
                let certificates = outcome
                    .handshake()
                    .map_or(&[][..], |handshake| handshake.certificates());
                let revocation_chain =
                    crate::revocation::chain_with_trust_anchor(certificates, trust_store);
                let mut revocation = None;
                let crl_fetch = if fetch.crl() && !certificates.is_empty() {
                    let fetched = fetch_crls(
                        certificates,
                        trust_store,
                        proxy,
                        allow_private,
                        deadline,
                        None,
                    );
                    revocation = Some(revocation_store.map_or_else(
                        || RevocationStore::check_fetched(&revocation_chain, fetched.crls()),
                        |store| store.check_with_extra(&revocation_chain, fetched.crls()),
                    ));
                    Some(fetched.summary())
                } else {
                    if let Some(store) = revocation_store {
                        revocation = Some(store.check(&revocation_chain));
                    }
                    None
                };
                let (ocsp_fetch, ocsp_active) = if fetch.ocsp() && !certificates.is_empty() {
                    let active = fetch_status(
                        certificates,
                        trust_store,
                        proxy,
                        allow_private,
                        deadline,
                        None,
                    );
                    (Some(active.summary()), active.status())
                } else {
                    (None, None)
                };
                let ct_inclusion = ct_log_store.and_then(|store| {
                    let handshake = outcome.handshake()?;
                    let leaf = handshake.certificates().first()?;
                    store.verify_inclusion(
                        leaf,
                        handshake.certificates().get(1),
                        trust_store,
                        proxy,
                        allow_private,
                        deadline,
                    )
                });
                return Ok(QuicProbeResult {
                    target: target.clone(),
                    address,
                    outcome,
                    trusted,
                    hostname_valid,
                    ct_verification,
                    ct_inclusion,
                    revocation,
                    crl_fetch,
                    ocsp_fetch,
                    ocsp_active,
                    http3,
                });
            }
            Err(error) => last_error = Some(error),
        }
    }
    last_error.map_or(Err(QuicError::AllAddressesFailed), Err)
}

fn exchange(address: SocketAddr, request: &[u8], deadline: Deadline) -> Result<Vec<u8>, QuicError> {
    let remaining = deadline.remaining().ok_or(QuicError::Deadline)?;
    let bind = if address.is_ipv4() {
        "0.0.0.0:0"
    } else {
        "[::]:0"
    };
    let socket = UdpSocket::bind(bind)?;
    socket.set_read_timeout(Some(remaining))?;
    socket.connect(address)?;
    socket.send(request)?;
    let mut buffer = [0_u8; MAX_DATAGRAM_BYTES];
    let length = match socket.recv(&mut buffer) {
        Ok(length) => length,
        Err(error)
            if matches!(
                error.kind(),
                io::ErrorKind::WouldBlock | io::ErrorKind::TimedOut
            ) =>
        {
            return Err(QuicError::Deadline);
        }
        Err(error) => return Err(QuicError::Io(error)),
    };
    buffer
        .get(..length)
        .map(<[u8]>::to_vec)
        .ok_or(QuicError::Invalid)
}

fn build_probe_packet(dcid: [u8; 8], scid: [u8; 8]) -> Result<Vec<u8>, QuicError> {
    let mut packet = Vec::with_capacity(MIN_INITIAL_BYTES);
    packet.push(0xc0);
    packet.extend_from_slice(&UNSUPPORTED_VERSION.to_be_bytes());
    packet.push(8);
    packet.extend_from_slice(&dcid);
    packet.push(8);
    packet.extend_from_slice(&scid);
    packet.push(0);
    let remaining = MIN_INITIAL_BYTES
        .checked_sub(packet.len())
        .and_then(|length| length.checked_sub(2))
        .ok_or(QuicError::TooLarge)?;
    let encoded = varint(u64::try_from(remaining).map_err(|_| QuicError::TooLarge)?)?;
    packet.extend_from_slice(&encoded);
    if packet
        .len()
        .checked_add(1)
        .is_none_or(|length| length > MIN_INITIAL_BYTES)
    {
        return Err(QuicError::TooLarge);
    }
    packet.push(0);
    packet.resize(MIN_INITIAL_BYTES, 0);
    Ok(packet)
}

fn varint(value: u64) -> Result<[u8; 2], QuicError> {
    if value >= 16_384 {
        return Err(QuicError::TooLarge);
    }
    let encoded = u16::try_from(value).map_err(|_| QuicError::TooLarge)?;
    Ok((encoded | 0x4000).to_be_bytes())
}

fn parse_version_negotiation(data: &[u8]) -> Result<QuicOutcome, QuicError> {
    if data.len() < 7
        || data.len() > MAX_DATAGRAM_BYTES
        || data.first().is_none_or(|byte| byte & 0x80 == 0)
    {
        return Err(QuicError::Invalid);
    }
    let version = u32::from_be_bytes(
        data.get(1..5)
            .ok_or(QuicError::Invalid)?
            .try_into()
            .map_err(|_| QuicError::Invalid)?,
    );
    if version != VERSION_NEGOTIATION {
        return Err(QuicError::Invalid);
    }
    let mut position = 5_usize;
    let dcid_length = usize::from(*data.get(position).ok_or(QuicError::Invalid)?);
    position = position.checked_add(1).ok_or(QuicError::TooLarge)?;
    let dcid_end = position
        .checked_add(dcid_length)
        .ok_or(QuicError::TooLarge)?;
    data.get(position..dcid_end).ok_or(QuicError::Invalid)?;
    position = dcid_end;
    let scid_length = usize::from(*data.get(position).ok_or(QuicError::Invalid)?);
    position = position.checked_add(1).ok_or(QuicError::TooLarge)?;
    let scid_end = position
        .checked_add(scid_length)
        .ok_or(QuicError::TooLarge)?;
    data.get(position..scid_end).ok_or(QuicError::Invalid)?;
    position = scid_end;
    let remaining = data.get(position..).ok_or(QuicError::Invalid)?;
    if remaining.is_empty() || remaining.len() % 4 != 0 {
        return Err(QuicError::Invalid);
    }
    let count = remaining.len() / 4;
    if count > MAX_VERSIONS {
        return Err(QuicError::TooLarge);
    }
    let mut versions = Vec::with_capacity(count);
    for chunk in remaining.chunks_exact(4) {
        let version = u32::from_be_bytes(chunk.try_into().map_err(|_| QuicError::Invalid)?);
        if !versions.contains(&version) {
            versions.push(version);
        }
    }
    if versions.is_empty() {
        return Err(QuicError::Invalid);
    }
    versions.retain(|version| *version != VERSION_NEGOTIATION);
    if versions.is_empty() {
        return Err(QuicError::Invalid);
    }
    Ok(QuicOutcome {
        versions,
        handshake: None,
    })
}

fn hostname_matches(
    target: &Target,
    handshake: &QuicHandshakeSummary,
    leaf: &CertificateSummary,
) -> bool {
    if target.is_ip_literal() {
        let Ok(address) = target.host().parse::<IpAddr>() else {
            return false;
        };
        let bytes = match address {
            IpAddr::V4(address) => address.octets().to_vec(),
            IpAddr::V6(address) => address.octets().to_vec(),
        };
        return leaf.san_ip().iter().any(|candidate| candidate == &bytes);
    }
    let host = if handshake
        .ech()
        .is_some_and(|ech| ech.status() == crate::ech::EchStatus::Rejected)
    {
        handshake
            .ech()
            .and_then(crate::ech::EchOutcome::public_name)
            .unwrap_or_else(|| target.host())
    } else {
        target.host()
    };
    if leaf.san_present() {
        return leaf
            .san_dns()
            .iter()
            .any(|name| crate::risk::dns_name_matches(name, host));
    }
    leaf.subject_cn()
        .is_some_and(|name| crate::risk::dns_name_matches(name, host))
}

/// Returns a stable label for a QUIC version.
#[inline]
#[must_use]
pub const fn version_name(version: u32) -> &'static str {
    match version {
        QUIC_V1 => "v1",
        QUIC_V2 => "v2",
        0xff00_001d => "draft-29",
        0xff00_0020 => "draft-32",
        0x5130_3534 => "draft-34",
        0xface_b001 => "grease",
        _ => "unknown",
    }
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

    use super::{build_probe_packet, parse_version_negotiation, version_name};

    #[test]
    fn rejected_ech_uses_public_name_for_hostname() {
        let leaf = crate::probe::CertificateSummary::from_der(include_bytes!(
            "../../tests/fixtures/leaf.der"
        ))
        .expect("leaf");
        let target = crate::endpoint::Target::parse("other.example:443").expect("target");
        let mut handshake = super::QuicHandshakeSummary::new(super::QUIC_V1, 0x0304, 0x1301);
        handshake.set_ech(crate::ech::EchOutcome::rejected(
            "fixture.example".to_owned(),
            1,
            0,
        ));
        assert!(super::hostname_matches(&target, &handshake, &leaf));
        handshake.set_ech(crate::ech::EchOutcome::accepted(
            "fixture.example".to_owned(),
            1,
        ));
        assert!(!super::hostname_matches(&target, &handshake, &leaf));
    }

    #[test]
    fn builds_minimum_sized_probe() {
        let packet = build_probe_packet([1; 8], [2; 8]).expect("packet");
        assert_eq!(packet.len(), 1_200);
        assert_eq!(packet.first(), Some(&0xc0));
        assert_eq!(packet.get(1..5), Some(&[0x1a, 0x2a, 0x3a, 0x4a][..]));
        assert_eq!(packet.get(5), Some(&8));
        assert_eq!(packet.get(14), Some(&8));
    }

    #[test]
    fn classifies_selected_key_exchange_group() {
        let mut summary = super::QuicHandshakeSummary::new(1, 0x0304, 0x1301);
        assert!(!summary.has_pqc_key_exchange());
        summary.set_key_exchange_group(0x11ec);
        assert_eq!(summary.key_exchange_group(), Some(0x11ec));
        assert!(summary.has_pqc_key_exchange());
        summary.set_key_exchange_group(0x001d);
        assert!(!summary.has_pqc_key_exchange());
    }

    #[test]
    fn parses_version_negotiation() {
        let mut response = vec![0x80, 0, 0, 0, 0, 8];
        response.extend_from_slice(&[9; 8]);
        response.push(8);
        response.extend_from_slice(&[10; 8]);
        response.extend_from_slice(&1_u32.to_be_bytes());
        response.extend_from_slice(&0x6b33_43cf_u32.to_be_bytes());
        let outcome = parse_version_negotiation(&response).expect("negotiation");
        assert_eq!(outcome.versions(), &[1, 0x6b33_43cf]);
        assert!(outcome.has_v1());
        assert!(outcome.has_v2());
        assert_eq!(version_name(1), "v1");
        assert!(parse_version_negotiation(&response[..response.len() - 1]).is_err());
        assert!(parse_version_negotiation(&[0xc0; 32]).is_err());
    }
}
