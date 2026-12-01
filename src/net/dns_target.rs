//! Bounded DNS probing over UDP with TCP fallback.
//!
//! Queries request DNSSEC records with EDNS0 and a bounded UDP payload. DNS
//! names are resolved once through the shared address policy; redirects do not
//! apply. A TCP retry is used after a truncated UDP response and for proxied
//! targets.

use std::io::{self, Read, Write};
use std::net::{Ipv4Addr, Ipv6Addr, SocketAddr, UdpSocket};
use std::time::Duration;

use sk3w3r_core::error::Error as CoreError;
use sk3w3r_core::wire::dns::{
    DnsMessage, DnsRecord, TYPE_A, TYPE_AAAA, TYPE_CAA, TYPE_DNSKEY, TYPE_DS, TYPE_NSEC,
    TYPE_NSEC3, TYPE_RRSIG, write_query_with_flags,
};

use crate::endpoint::Target;
use crate::entropy::Entropy;
use crate::net::dnssec::{self, DnssecValidation};
use crate::net::http::{self, HttpError, HttpUri};
use crate::net::https::{self, HttpsError};
use crate::net::proxy::{ProxyConfig, ProxyError};
use crate::net::resolve::{ResolveError, resolve_target};
use crate::net::stream::{Deadline, DeadlineStream, NetError};
use crate::net::tls12;
use crate::pki::TrustStore;

const MAX_UDP_RESPONSE: usize = 4_096;
const MAX_DNS_QUERY: usize = 512;
const MAX_ADDRESSES: usize = 16;
const MAX_CAA_RECORDS: usize = 16;
const MAX_DNSSEC_ALGORITHMS: usize = 16;
const MAX_CAA_TEXT: usize = 1_024;

/// DNS transport selected by truncation or proxy policy.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
#[non_exhaustive]
pub enum DnsTransport {
    /// UDP query.
    Udp,
    /// TCP query with a two-byte length prefix.
    Tcp,
    /// DNS over HTTPS.
    Doh,
    /// DNS over TLS.
    Dot,
    /// DNS over QUIC.
    Doq,
}

impl DnsTransport {
    /// Returns the stable transport label.
    #[inline]
    #[must_use]
    pub const fn as_str(self) -> &'static str {
        match self {
            Self::Udp => "udp",
            Self::Tcp => "tcp",
            Self::Doh => "doh",
            Self::Dot => "dot",
            Self::Doq => "doq",
        }
    }
}

/// One CAA property.
#[derive(Debug, Clone, PartialEq, Eq)]
#[non_exhaustive]
pub struct DnsCaa {
    flags: u8,
    tag: String,
    value: String,
}

impl DnsCaa {
    /// Returns the CAA flags byte.
    #[inline]
    #[must_use]
    pub const fn flags(&self) -> u8 {
        self.flags
    }

    /// Returns the property tag.
    #[inline]
    #[must_use]
    pub fn tag(&self) -> &str {
        &self.tag
    }

    /// Returns the property value.
    #[inline]
    #[must_use]
    pub fn value(&self) -> &str {
        &self.value
    }
}

/// DNSSEC record inventory.
#[derive(Debug, Clone, Default, PartialEq, Eq)]
#[non_exhaustive]
pub struct DnssecInventory {
    rrsig: usize,
    dnskey: usize,
    ds: usize,
    nsec: usize,
    nsec3: usize,
    algorithms: Vec<u8>,
}

impl DnssecInventory {
    /// Returns the RRSIG count.
    #[inline]
    #[must_use]
    pub const fn rrsig(&self) -> usize {
        self.rrsig
    }

    /// Returns the DNSKEY count.
    #[inline]
    #[must_use]
    pub const fn dnskey(&self) -> usize {
        self.dnskey
    }

    /// Returns the DS count.
    #[inline]
    #[must_use]
    pub const fn ds(&self) -> usize {
        self.ds
    }

    /// Returns the NSEC count.
    #[inline]
    #[must_use]
    pub const fn nsec(&self) -> usize {
        self.nsec
    }

    /// Returns the NSEC3 count.
    #[inline]
    #[must_use]
    pub const fn nsec3(&self) -> usize {
        self.nsec3
    }

    /// Returns distinct DNSSEC algorithm identifiers observed.
    #[inline]
    #[must_use]
    pub fn algorithms(&self) -> &[u8] {
        &self.algorithms
    }

    /// Returns `true` when any DNSSEC record was observed.
    #[inline]
    #[must_use]
    pub const fn present(&self) -> bool {
        self.rrsig > 0 || self.dnskey > 0 || self.ds > 0 || self.nsec > 0 || self.nsec3 > 0
    }

    fn observe(&mut self, record: &DnsRecord<'_>) {
        let algorithm = match record.record_type() {
            TYPE_RRSIG => {
                self.rrsig = self.rrsig.saturating_add(1);
                record.rdata().get(2).copied()
            }
            TYPE_DNSKEY => {
                self.dnskey = self.dnskey.saturating_add(1);
                record.rdata().get(3).copied()
            }
            TYPE_DS => {
                self.ds = self.ds.saturating_add(1);
                record.rdata().get(2).copied()
            }
            TYPE_NSEC => {
                self.nsec = self.nsec.saturating_add(1);
                None
            }
            TYPE_NSEC3 => {
                self.nsec3 = self.nsec3.saturating_add(1);
                None
            }
            _ => None,
        };
        if let Some(algorithm) = algorithm {
            if !self.algorithms.contains(&algorithm)
                && self.algorithms.len() < MAX_DNSSEC_ALGORITHMS
            {
                self.algorithms.push(algorithm);
            }
        }
    }
}

/// DNS response inventory for one target.
#[derive(Debug, Clone, PartialEq, Eq)]
#[non_exhaustive]
#[allow(clippy::struct_excessive_bools)] // Independent DNS header flag observations.
pub struct DnsOutcome {
    qname: String,
    rcode: u8,
    authoritative: bool,
    truncated: bool,
    authenticated_data: bool,
    recursion_available: bool,
    transport: DnsTransport,
    answer_count: usize,
    authority_count: usize,
    additional_count: usize,
    addresses: Vec<String>,
    caa: Vec<DnsCaa>,
    caa_checked: bool,
    dnssec: DnssecInventory,
    validation: DnssecValidation,
}

impl DnsOutcome {
    /// Returns the queried name.
    #[inline]
    #[must_use]
    pub fn qname(&self) -> &str {
        &self.qname
    }

    /// Returns the response code.
    #[inline]
    #[must_use]
    pub const fn rcode(&self) -> u8 {
        self.rcode
    }

    /// Returns whether the AA bit is set.
    #[inline]
    #[must_use]
    pub const fn authoritative(&self) -> bool {
        self.authoritative
    }

    /// Returns whether the TC bit is set.
    #[inline]
    #[must_use]
    pub const fn truncated(&self) -> bool {
        self.truncated
    }

    /// Returns whether the AD bit is set.
    #[inline]
    #[must_use]
    pub const fn authenticated_data(&self) -> bool {
        self.authenticated_data
    }

    /// Returns whether the RA bit is set.
    #[inline]
    #[must_use]
    pub const fn recursion_available(&self) -> bool {
        self.recursion_available
    }

    /// Returns the transport used for the primary answer.
    #[inline]
    #[must_use]
    pub const fn transport(&self) -> DnsTransport {
        self.transport
    }

    /// Returns the answer count.
    #[inline]
    #[must_use]
    pub const fn answer_count(&self) -> usize {
        self.answer_count
    }

    /// Returns the authority count.
    #[inline]
    #[must_use]
    pub const fn authority_count(&self) -> usize {
        self.authority_count
    }

    /// Returns the additional count.
    #[inline]
    #[must_use]
    pub const fn additional_count(&self) -> usize {
        self.additional_count
    }

    /// Returns formatted A/AAAA addresses.
    #[inline]
    #[must_use]
    pub fn addresses(&self) -> &[String] {
        &self.addresses
    }

    /// Returns CAA properties.
    #[inline]
    #[must_use]
    pub fn caa(&self) -> &[DnsCaa] {
        &self.caa
    }

    /// Returns whether a CAA query completed successfully.
    #[inline]
    #[must_use]
    pub const fn caa_checked(&self) -> bool {
        self.caa_checked
    }

    /// Returns the DNSSEC inventory.
    #[inline]
    #[must_use]
    pub const fn dnssec(&self) -> &DnssecInventory {
        &self.dnssec
    }

    /// Returns the local DNSSEC validation result.
    #[inline]
    #[must_use]
    pub const fn validation(&self) -> &DnssecValidation {
        &self.validation
    }
}

/// Completed DNS probe of one target.
#[derive(Debug)]
#[non_exhaustive]
pub struct DnsProbeResult {
    target: Target,
    address: Option<SocketAddr>,
    outcome: DnsOutcome,
}

impl DnsProbeResult {
    /// Returns the target.
    #[inline]
    #[must_use]
    pub const fn target(&self) -> &Target {
        &self.target
    }

    /// Returns the connected address.
    #[inline]
    #[must_use]
    pub const fn address(&self) -> Option<SocketAddr> {
        self.address
    }

    /// Returns the DNS observation.
    #[inline]
    #[must_use]
    pub const fn outcome(&self) -> &DnsOutcome {
        &self.outcome
    }
}

/// DNS probing errors.
#[derive(Debug)]
#[non_exhaustive]
pub enum DnsTargetError {
    /// Resolution or address policy failed.
    Resolve(ResolveError),
    /// Connection setup failed.
    Connect(NetError),
    /// Socket I/O failed.
    Io(io::Error),
    /// The deadline expired.
    Deadline,
    /// A DNS parser rejected the response.
    Core(CoreError),
    /// Proxy tunneling failed.
    Proxy(ProxyError),
    /// HTTPS transport failed.
    Http(HttpError),
    /// DNS-over-TLS transport failed.
    Tls(HttpsError),
    /// A DNS name is required for an IP target.
    QueryNameRequired,
    /// DNS-over-QUIC transport failed.
    Quic(crate::net::quic::QuicError),
    /// The response did not match the query.
    InvalidResponse,
    /// No address remained.
    AllAddressesFailed,
}

impl std::fmt::Display for DnsTargetError {
    #[inline]
    fn fmt(&self, formatter: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        match self {
            Self::Resolve(error) => write!(formatter, "DNS target resolution failed: {error}"),
            Self::Connect(error) => write!(formatter, "DNS target connection failed: {error}"),
            Self::Io(error) => write!(formatter, "DNS I/O failed: {error}"),
            Self::Deadline => formatter.write_str("DNS deadline expired"),
            Self::Core(error) => write!(formatter, "DNS parse failed: {error}"),
            Self::Proxy(error) => write!(formatter, "DNS proxy failed: {error}"),
            Self::Http(error) => write!(formatter, "DNS HTTPS failed: {error}"),
            Self::Tls(error) => write!(formatter, "DNS TLS failed: {error}"),
            Self::QueryNameRequired => formatter.write_str("--dns-name is required for IP targets"),
            Self::Quic(error) => write!(formatter, "DNS-over-QUIC failed: {error}"),
            Self::InvalidResponse => formatter.write_str("invalid DNS response"),
            Self::AllAddressesFailed => formatter.write_str("all DNS target addresses failed"),
        }
    }
}

impl std::error::Error for DnsTargetError {
    #[inline]
    fn source(&self) -> Option<&(dyn std::error::Error + 'static)> {
        match self {
            Self::Resolve(error) => Some(error),
            Self::Connect(error) => Some(error),
            Self::Io(error) => Some(error),
            Self::Core(error) => Some(error),
            Self::Quic(error) => Some(error),
            Self::Proxy(error) => Some(error),
            Self::Http(error) => Some(error),
            Self::Tls(error) => Some(error),
            _ => None,
        }
    }
}

impl From<ResolveError> for DnsTargetError {
    #[inline]
    fn from(error: ResolveError) -> Self {
        Self::Resolve(error)
    }
}

impl From<ProxyError> for DnsTargetError {
    #[inline]
    fn from(error: ProxyError) -> Self {
        Self::Proxy(error)
    }
}

impl From<CoreError> for DnsTargetError {
    #[inline]
    fn from(error: CoreError) -> Self {
        Self::Core(error)
    }
}

impl From<HttpError> for DnsTargetError {
    #[inline]
    fn from(error: HttpError) -> Self {
        Self::Http(error)
    }
}

/// Resolves, connects, and queries one DNS target.
///
/// # Errors
///
/// Returns [`DnsTargetError`] for resolution policy failures, connection
/// failures, malformed responses, or an exhausted deadline.
#[allow(clippy::too_many_arguments)] // The probe context is explicit here.
#[inline]
#[must_use = "the result must be handled"]
pub fn probe_dns_target(
    target: &Target,
    query_name: Option<&str>,
    proxy: Option<&ProxyConfig>,
    allow_private: bool,
    timeout: Duration,
    random: &[u8; 32],
    validate_dnssec: bool,
) -> Result<DnsProbeResult, DnsTargetError> {
    let qname = query_name_for(target, query_name)?;
    let addresses = resolve_target(target, allow_private)?;
    let deadline = Deadline::after(timeout).ok_or(DnsTargetError::Deadline)?;
    let id = u16::from_be_bytes([random[0], random[1]]);
    let mut last_error = None;
    for address in addresses {
        match probe_address(address, &qname, id, proxy, deadline, validate_dnssec) {
            Ok(outcome) => {
                return Ok(DnsProbeResult {
                    target: target.clone(),
                    address: Some(address),
                    outcome,
                });
            }
            Err(DnsTargetError::Connect(error)) => {
                last_error = Some(DnsTargetError::Connect(error));
                break;
            }
            Err(error) => last_error = Some(error),
        }
    }
    last_error.map_or(Err(DnsTargetError::AllAddressesFailed), Err)
}

/// Resolves and queries a DNS-over-HTTPS endpoint.
///
/// # Errors
///
/// Returns [`DnsTargetError`] for URI construction, TLS verification, HTTP
/// framing, response parsing, or deadline failures.
#[allow(clippy::too_many_arguments)] // The probe context is explicit here.
#[inline]
#[must_use = "the result must be handled"]
pub fn probe_doh_target(
    target: &Target,
    query_name: Option<&str>,
    trust_store: Option<&TrustStore>,
    proxy: Option<&ProxyConfig>,
    allow_private: bool,
    timeout: Duration,
    random: &[u8; 32],
    validate_dnssec: bool,
) -> Result<DnsProbeResult, DnsTargetError> {
    let qname = query_name_for(target, query_name)?;
    let trust_store = trust_store.ok_or(DnsTargetError::Http(HttpError::Untrusted))?;
    let uri = doh_uri(target)?;
    let deadline = Deadline::after(timeout).ok_or(DnsTargetError::Deadline)?;
    let id = u16::from_be_bytes([random[0], random[1]]);

    let primary = doh_exchange(
        &uri,
        &qname,
        id,
        TYPE_A,
        validate_dnssec,
        trust_store,
        proxy,
        allow_private,
        deadline,
    )?;
    let message = DnsMessage::parse(&primary)?;
    let mut outcome = summarize(&message, &qname, TYPE_A, id, DnsTransport::Doh, false)?;

    let aaaa_id = id ^ TYPE_AAAA;
    let mut aaaa_bytes = None;
    if let Ok(bytes) = doh_exchange(
        &uri,
        &qname,
        aaaa_id,
        TYPE_AAAA,
        validate_dnssec,
        trust_store,
        proxy,
        allow_private,
        deadline,
    ) {
        if let Ok(message) = DnsMessage::parse(&bytes) {
            if let Ok(aaaa) = summarize(
                &message,
                &qname,
                TYPE_AAAA,
                aaaa_id,
                DnsTransport::Doh,
                false,
            ) {
                merge_aaaa(&mut outcome, aaaa);
                aaaa_bytes = Some(bytes);
            }
        }
    }

    let caa_id = id ^ TYPE_CAA;
    let mut caa_bytes = None;
    if let Ok(bytes) = doh_exchange(
        &uri,
        &qname,
        caa_id,
        TYPE_CAA,
        validate_dnssec,
        trust_store,
        proxy,
        allow_private,
        deadline,
    ) {
        if let Ok(message) = DnsMessage::parse(&bytes) {
            if let Ok(caa) = summarize(&message, &qname, TYPE_CAA, caa_id, DnsTransport::Doh, true)
            {
                merge_caa(&mut outcome, caa);
                caa_bytes = Some(bytes);
            }
        }
    }
    if validate_dnssec {
        let mut messages: Vec<&[u8]> = vec![&primary];
        if let Some(bytes) = aaaa_bytes.as_deref() {
            messages.push(bytes);
        }
        if let Some(bytes) = caa_bytes.as_deref() {
            messages.push(bytes);
        }
        outcome.validation = validate_doh(
            &uri,
            &qname,
            &messages,
            id,
            trust_store,
            proxy,
            allow_private,
            deadline,
        );
    }
    Ok(DnsProbeResult {
        target: target.clone(),
        address: None,
        outcome,
    })
}

fn query_name_for(target: &Target, query_name: Option<&str>) -> Result<String, DnsTargetError> {
    let mut qname = match query_name {
        Some(name) => name.to_owned(),
        None if target.is_ip_literal() => return Err(DnsTargetError::QueryNameRequired),
        None => target.host().to_owned(),
    };
    if qname.len() > 1 && qname.ends_with('.') {
        qname.pop();
    }
    Ok(qname)
}

fn doh_uri(target: &Target) -> Result<HttpUri, DnsTargetError> {
    let host = target.host();
    let authority = if host.contains(':') {
        format!("[{host}]:{}", target.port())
    } else {
        format!("{host}:{}", target.port())
    };
    let url = format!("https://{authority}/dns-query");
    HttpUri::parse(&url).map_err(DnsTargetError::Http)
}

#[allow(clippy::too_many_arguments)] // Mirrors the probe context.
fn doh_exchange(
    uri: &HttpUri,
    qname: &str,
    id: u16,
    qtype: u16,
    checking_disabled: bool,
    trust_store: &TrustStore,
    proxy: Option<&ProxyConfig>,
    allow_private: bool,
    deadline: Deadline,
) -> Result<Vec<u8>, DnsTargetError> {
    let query = build_query_with_flags(id, qname, qtype, checking_disabled)?;
    http::post_with_accept(
        uri,
        &query,
        "application/dns-message",
        "application/dns-message",
        Some(trust_store),
        proxy,
        allow_private,
        deadline,
    )
    .map_err(DnsTargetError::Http)
}

/// Resolves and queries a DNS-over-TLS endpoint.
///
/// # Errors
///
/// Returns [`DnsTargetError`] for resolution, TLS verification, DNS framing,
/// or deadline failures.
#[allow(clippy::too_many_arguments)] // The probe context is explicit here.
#[inline]
#[must_use = "the result must be handled"]
pub fn probe_dot_target(
    target: &Target,
    query_name: Option<&str>,
    trust_store: Option<&TrustStore>,
    proxy: Option<&ProxyConfig>,
    allow_private: bool,
    timeout: Duration,
    random: &[u8; 32],
    validate_dnssec: bool,
) -> Result<DnsProbeResult, DnsTargetError> {
    let qname = query_name_for(target, query_name)?;
    let trust_store = trust_store.ok_or(DnsTargetError::Tls(HttpsError::Untrusted))?;
    let addresses = resolve_target(target, allow_private)?;
    let deadline = Deadline::after(timeout).ok_or(DnsTargetError::Deadline)?;
    let id = u16::from_be_bytes([random[0], random[1]]);
    let mut last_error = None;
    for address in addresses {
        let connect = || {
            proxy.map_or_else(
                || DeadlineStream::connect(address, deadline).map_err(DnsTargetError::Connect),
                |proxy| {
                    proxy
                        .tunnel(address, deadline)
                        .map_err(DnsTargetError::Proxy)
                },
            )
        };
        let result = match connect() {
            Ok(mut stream) => {
                match https::tls13_session_alpn(&mut stream, target.host(), trust_store, &[b"dot"])
                {
                    Ok(mut session) => dot_messages(&mut session, &qname, id, validate_dnssec),
                    Err(https::HttpsError::Tls12Required | https::HttpsError::Alert(2, 70)) => {
                        match connect() {
                            Ok(mut fallback) => match tls12::tls12_session_alpn(
                                &mut fallback,
                                target.host(),
                                trust_store,
                                &[b"dot"],
                            ) {
                                Ok(mut session) => {
                                    dot_messages(&mut session, &qname, id, validate_dnssec)
                                }
                                Err(error) => Err(DnsTargetError::Tls(error)),
                            },
                            Err(error) => Err(error),
                        }
                    }
                    Err(error) => Err(DnsTargetError::Tls(error)),
                }
            }
            Err(error) => Err(error),
        };
        match result {
            Ok(outcome) => {
                return Ok(DnsProbeResult {
                    target: target.clone(),
                    address: Some(address),
                    outcome,
                });
            }
            Err(error) => last_error = Some(error),
        }
    }
    last_error.map_or(Err(DnsTargetError::AllAddressesFailed), Err)
}

/// Resolves and queries one DNS-over-QUIC endpoint.
///
/// # Errors
///
/// Returns [`DnsTargetError`] for resolution, QUIC, DNS framing, or deadline failures.
#[allow(clippy::too_many_arguments)] // The probe context is explicit here.
#[inline]
#[must_use = "the result must be handled"]
pub fn probe_doq_target(
    target: &Target,
    query_name: Option<&str>,
    proxy: Option<&ProxyConfig>,
    allow_private: bool,
    timeout: Duration,
    validate_dnssec: bool,
    ech_config: Option<&crate::ech::EchConfig>,
) -> Result<DnsProbeResult, DnsTargetError> {
    if proxy.is_some() {
        return Err(DnsTargetError::Quic(
            crate::net::quic::QuicError::ProxyUnsupported,
        ));
    }
    let qname = query_name_for(target, query_name)?;
    let addresses = resolve_target(target, allow_private)?;
    let deadline = Deadline::after(timeout).ok_or(DnsTargetError::Deadline)?;
    let id = 0_u16;
    let query = build_query_with_flags(id, &qname, TYPE_A, validate_dnssec)?;
    let mut entropy = Entropy::open().map_err(DnsTargetError::Io)?;
    let mut last_error = None;
    for address in addresses {
        match super::quic_handshake::probe_doq_session(
            target,
            address,
            &mut entropy,
            deadline,
            ech_config,
        ) {
            Ok((_summary, mut session)) => {
                let response = session
                    .query(&query, deadline)
                    .map_err(DnsTargetError::Quic)?;
                let message = DnsMessage::parse(&response)?;
                let mut outcome =
                    summarize(&message, &qname, TYPE_A, id, DnsTransport::Doq, false)?;
                if validate_dnssec {
                    // RFC 9250 requires the DoQ message ID to be zero.
                    let mut chain_query = |name: &str, qtype: u16| -> Option<Vec<u8>> {
                        let bytes = build_query_with_flags(0, name, qtype, true).ok()?;
                        let chain_response = session.query(&bytes, deadline).ok()?;
                        let chain_message = DnsMessage::parse(&chain_response).ok()?;
                        if chain_message.id() != 0
                            || !chain_message.is_response()
                            || chain_message.rcode() != 0
                        {
                            return None;
                        }
                        Some(chain_response)
                    };
                    outcome.validation =
                        dnssec::validate_response(&qname, &[&response], &mut chain_query);
                }
                return Ok(DnsProbeResult {
                    target: target.clone(),
                    address: Some(address),
                    outcome,
                });
            }
            Err(error) => last_error = Some(DnsTargetError::Quic(error)),
        }
    }
    last_error.map_or(Err(DnsTargetError::AllAddressesFailed), Err)
}

fn dot_messages<S: Read + Write>(
    session: &mut S,
    qname: &str,
    id: u16,
    validate_dnssec: bool,
) -> Result<DnsOutcome, DnsTargetError> {
    let primary = exchange_stream_with_flags(session, qname, id, TYPE_A, validate_dnssec)?;
    let message = DnsMessage::parse(&primary)?;
    let mut outcome = summarize(&message, qname, TYPE_A, id, DnsTransport::Dot, false)?;
    let aaaa_id = id ^ TYPE_AAAA;
    let mut aaaa_bytes = None;
    if let Ok(bytes) =
        exchange_stream_with_flags(session, qname, aaaa_id, TYPE_AAAA, validate_dnssec)
    {
        if let Ok(message) = DnsMessage::parse(&bytes) {
            if let Ok(aaaa) = summarize(
                &message,
                qname,
                TYPE_AAAA,
                aaaa_id,
                DnsTransport::Dot,
                false,
            ) {
                merge_aaaa(&mut outcome, aaaa);
                aaaa_bytes = Some(bytes);
            }
        }
    }
    let caa_id = id ^ TYPE_CAA;
    let mut caa_bytes = None;
    if let Ok(bytes) = exchange_stream_with_flags(session, qname, caa_id, TYPE_CAA, validate_dnssec)
    {
        if let Ok(message) = DnsMessage::parse(&bytes) {
            if let Ok(caa) = summarize(&message, qname, TYPE_CAA, caa_id, DnsTransport::Dot, true) {
                merge_caa(&mut outcome, caa);
                caa_bytes = Some(bytes);
            }
        }
    }
    if validate_dnssec {
        let mut messages: Vec<&[u8]> = vec![&primary];
        if let Some(bytes) = aaaa_bytes.as_deref() {
            messages.push(bytes);
        }
        if let Some(bytes) = caa_bytes.as_deref() {
            messages.push(bytes);
        }
        outcome.validation = validate_dot(session, qname, &messages, id);
    }
    Ok(outcome)
}

fn exchange_stream_with_flags<S: Read + Write>(
    stream: &mut S,
    qname: &str,
    id: u16,
    qtype: u16,
    checking_disabled: bool,
) -> Result<Vec<u8>, DnsTargetError> {
    let query = build_query_with_flags(id, qname, qtype, checking_disabled)?;
    let length = u16::try_from(query.len()).map_err(|_error| DnsTargetError::InvalidResponse)?;
    stream
        .write_all(&length.to_be_bytes())
        .map_err(DnsTargetError::Io)?;
    stream.write_all(&query).map_err(DnsTargetError::Io)?;
    let mut header = [0_u8; 2];
    stream.read_exact(&mut header).map_err(DnsTargetError::Io)?;
    let length = usize::from(u16::from_be_bytes(header));
    if length < sk3w3r_core::wire::dns::HEADER_BYTES {
        return Err(DnsTargetError::InvalidResponse);
    }
    let mut response = vec![0_u8; length];
    stream
        .read_exact(&mut response)
        .map_err(DnsTargetError::Io)?;
    Ok(response)
}

fn probe_address(
    address: SocketAddr,
    qname: &str,
    id: u16,
    proxy: Option<&ProxyConfig>,
    deadline: Deadline,
    validate_dnssec: bool,
) -> Result<DnsOutcome, DnsTargetError> {
    let (primary_bytes, transport) =
        fetch_message_with_flags(address, qname, id, TYPE_A, validate_dnssec, proxy, deadline)?;
    let primary = DnsMessage::parse(&primary_bytes)?;
    if primary.truncated() {
        let tcp = query_tcp_bytes(address, qname, id, TYPE_A, validate_dnssec, proxy, deadline)?;
        let tcp_message = DnsMessage::parse(&tcp)?;
        if tcp_message.truncated() {
            return Err(DnsTargetError::InvalidResponse);
        }
        let mut outcome = summarize(&tcp_message, qname, TYPE_A, id, DnsTransport::Tcp, false)?;
        if validate_dnssec {
            outcome.validation = validate_udp(address, qname, &[&tcp], id, proxy, deadline);
        }
        return Ok(outcome);
    }
    let mut outcome = summarize(&primary, qname, TYPE_A, id, transport, false)?;
    let aaaa_id = id ^ TYPE_AAAA;
    let mut aaaa_bytes = None;
    if let Ok((bytes, _transport)) = fetch_message_with_flags(
        address,
        qname,
        aaaa_id,
        TYPE_AAAA,
        validate_dnssec,
        proxy,
        deadline,
    ) {
        if let Ok(message) = DnsMessage::parse(&bytes) {
            if let Ok(aaaa) = summarize(&message, qname, TYPE_AAAA, aaaa_id, transport, false) {
                merge_aaaa(&mut outcome, aaaa);
                aaaa_bytes = Some(bytes);
            }
        }
    }

    let caa_id = id ^ TYPE_CAA;
    let mut caa_bytes = None;
    match fetch_message_with_flags(
        address,
        qname,
        caa_id,
        TYPE_CAA,
        validate_dnssec,
        proxy,
        deadline,
    ) {
        Ok((bytes, _transport)) => {
            if let Ok(message) = DnsMessage::parse(&bytes) {
                if let Ok(caa) = summarize(&message, qname, TYPE_CAA, caa_id, transport, true) {
                    merge_caa(&mut outcome, caa);
                    caa_bytes = Some(bytes);
                }
            }
        }
        Err(_) => {
            outcome.caa_checked = false;
        }
    }
    if validate_dnssec {
        let mut messages: Vec<&[u8]> = vec![&primary_bytes];
        if let Some(bytes) = aaaa_bytes.as_deref() {
            messages.push(bytes);
        }
        if let Some(bytes) = caa_bytes.as_deref() {
            messages.push(bytes);
        }
        outcome.validation = validate_udp(address, qname, &messages, id, proxy, deadline);
    }
    Ok(outcome)
}

fn merge_caa(outcome: &mut DnsOutcome, caa: DnsOutcome) {
    let DnsOutcome {
        caa: properties,
        caa_checked,
        dnssec: inventory,
        ..
    } = caa;
    for property in properties {
        if outcome.caa.len() < MAX_CAA_RECORDS {
            outcome.caa.push(property);
        }
    }
    outcome.caa_checked = caa_checked;
    outcome.dnssec = merge_dnssec(outcome.dnssec.clone(), &inventory);
}

fn merge_aaaa(outcome: &mut DnsOutcome, aaaa: DnsOutcome) {
    let DnsOutcome {
        addresses, dnssec, ..
    } = aaaa;
    for address in addresses {
        if outcome.addresses.len() < MAX_ADDRESSES {
            outcome.addresses.push(address);
        }
    }
    outcome.dnssec = merge_dnssec(outcome.dnssec.clone(), &dnssec);
}

fn merge_dnssec(mut left: DnssecInventory, right: &DnssecInventory) -> DnssecInventory {
    left.rrsig = left.rrsig.saturating_add(right.rrsig);
    left.dnskey = left.dnskey.saturating_add(right.dnskey);
    left.ds = left.ds.saturating_add(right.ds);
    left.nsec = left.nsec.saturating_add(right.nsec);
    left.nsec3 = left.nsec3.saturating_add(right.nsec3);
    for &algorithm in &right.algorithms {
        if !left.algorithms.contains(&algorithm) && left.algorithms.len() < MAX_DNSSEC_ALGORITHMS {
            left.algorithms.push(algorithm);
        }
    }
    left
}

#[allow(clippy::too_many_arguments)] // Mirrors the DNS transport context.
fn validate_udp(
    address: SocketAddr,
    qname: &str,
    messages: &[&[u8]],
    base_id: u16,
    proxy: Option<&ProxyConfig>,
    deadline: Deadline,
) -> DnssecValidation {
    let mut id = base_id.wrapping_add(1);
    let mut query = |name: &str, qtype: u16| -> Option<Vec<u8>> {
        let current = id;
        id = id.wrapping_add(1);
        let (bytes, _) =
            fetch_message_with_flags(address, name, current, qtype, true, proxy, deadline).ok()?;
        let message = DnsMessage::parse(&bytes).ok()?;
        if message.id() != current || !message.is_response() || message.rcode() != 0 {
            return None;
        }
        Some(bytes)
    };
    dnssec::validate_response(qname, messages, &mut query)
}

#[allow(clippy::too_many_arguments)] // Mirrors the DNS-over-HTTPS context.
fn validate_doh(
    uri: &HttpUri,
    qname: &str,
    messages: &[&[u8]],
    base_id: u16,
    trust_store: &TrustStore,
    proxy: Option<&ProxyConfig>,
    allow_private: bool,
    deadline: Deadline,
) -> DnssecValidation {
    let mut id = base_id.wrapping_add(1);
    let mut query = |name: &str, qtype: u16| -> Option<Vec<u8>> {
        let current = id;
        id = id.wrapping_add(1);
        let bytes = doh_exchange(
            uri,
            name,
            current,
            qtype,
            true,
            trust_store,
            proxy,
            allow_private,
            deadline,
        )
        .ok()?;
        let message = DnsMessage::parse(&bytes).ok()?;
        if message.id() != current || !message.is_response() || message.rcode() != 0 {
            return None;
        }
        Some(bytes)
    };
    dnssec::validate_response(qname, messages, &mut query)
}

fn validate_dot<S: Read + Write>(
    session: &mut S,
    qname: &str,
    messages: &[&[u8]],
    base_id: u16,
) -> DnssecValidation {
    let mut id = base_id.wrapping_add(1);
    let mut query = |name: &str, qtype: u16| -> Option<Vec<u8>> {
        let current = id;
        id = id.wrapping_add(1);
        let bytes = exchange_stream_with_flags(session, name, current, qtype, true).ok()?;
        let message = DnsMessage::parse(&bytes).ok()?;
        if message.id() != current || !message.is_response() || message.rcode() != 0 {
            return None;
        }
        Some(bytes)
    };
    dnssec::validate_response(qname, messages, &mut query)
}

pub(crate) fn fetch_message_with_flags(
    address: SocketAddr,
    qname: &str,
    id: u16,
    qtype: u16,
    checking_disabled: bool,
    proxy: Option<&ProxyConfig>,
    deadline: Deadline,
) -> Result<(Vec<u8>, DnsTransport), DnsTargetError> {
    if proxy.is_some() {
        return Ok((
            query_tcp_bytes(
                address,
                qname,
                id,
                qtype,
                checking_disabled,
                proxy,
                deadline,
            )?,
            DnsTransport::Tcp,
        ));
    }
    let response = query_udp(address, qname, id, qtype, checking_disabled, deadline)?;
    let header_truncated = response
        .get(2..4)
        .and_then(|bytes| <[u8; 2]>::try_from(bytes).ok())
        .is_some_and(|flags| u16::from_be_bytes(flags) & 0x0200 != 0);
    if header_truncated || DnsMessage::parse(&response).is_ok_and(|message| message.truncated()) {
        return Ok((
            query_tcp_bytes(
                address,
                qname,
                id,
                qtype,
                checking_disabled,
                proxy,
                deadline,
            )?,
            DnsTransport::Tcp,
        ));
    }
    DnsMessage::parse(&response)?;
    Ok((response, DnsTransport::Udp))
}

fn query_udp(
    address: SocketAddr,
    qname: &str,
    id: u16,
    qtype: u16,
    checking_disabled: bool,
    deadline: Deadline,
) -> Result<Vec<u8>, DnsTargetError> {
    let query = build_query_with_flags(id, qname, qtype, checking_disabled)?;
    let remaining = deadline.remaining().ok_or(DnsTargetError::Deadline)?;
    let bind = if address.is_ipv4() {
        "0.0.0.0:0"
    } else {
        "[::]:0"
    };
    let socket = UdpSocket::bind(bind).map_err(DnsTargetError::Io)?;
    socket
        .set_read_timeout(Some(remaining))
        .map_err(DnsTargetError::Io)?;
    socket.connect(address).map_err(DnsTargetError::Io)?;
    socket.send(&query).map_err(DnsTargetError::Io)?;
    let mut buffer = [0_u8; MAX_UDP_RESPONSE];
    let length = socket.recv(&mut buffer).map_err(|error| {
        if matches!(
            error.kind(),
            io::ErrorKind::WouldBlock | io::ErrorKind::TimedOut
        ) {
            DnsTargetError::Deadline
        } else {
            DnsTargetError::Io(error)
        }
    })?;
    buffer
        .get(..length)
        .map(<[u8]>::to_vec)
        .ok_or(DnsTargetError::InvalidResponse)
}

fn query_tcp_bytes(
    address: SocketAddr,
    qname: &str,
    id: u16,
    qtype: u16,
    checking_disabled: bool,
    proxy: Option<&ProxyConfig>,
    deadline: Deadline,
) -> Result<Vec<u8>, DnsTargetError> {
    let mut stream = match proxy {
        Some(proxy) => proxy.tunnel(address, deadline)?,
        None => DeadlineStream::connect(address, deadline).map_err(DnsTargetError::Connect)?,
    };
    exchange_stream_with_flags(&mut stream, qname, id, qtype, checking_disabled)
}

fn build_query_with_flags(
    id: u16,
    qname: &str,
    qtype: u16,
    checking_disabled: bool,
) -> Result<Vec<u8>, DnsTargetError> {
    let mut buffer = [0_u8; MAX_DNS_QUERY];
    let length = write_query_with_flags(id, qname, qtype, true, checking_disabled, &mut buffer)?;
    buffer
        .get(..length)
        .map(<[u8]>::to_vec)
        .ok_or(DnsTargetError::InvalidResponse)
}

fn summarize(
    message: &DnsMessage<'_>,
    qname: &str,
    qtype: u16,
    id: u16,
    transport: DnsTransport,
    caa_checked: bool,
) -> Result<DnsOutcome, DnsTargetError> {
    if message.id() != id || !message.is_response() {
        return Err(DnsTargetError::InvalidResponse);
    }
    let question = message
        .questions()
        .next()
        .ok_or(DnsTargetError::InvalidResponse)??;
    if question.qtype() != qtype || question.qclass() != sk3w3r_core::wire::dns::CLASS_IN {
        return Err(DnsTargetError::InvalidResponse);
    }
    let mut display = [0_u8; 256];
    let written = question.name().to_display_into(&mut display)?;
    let question_name = display
        .get(..written)
        .and_then(|bytes| std::str::from_utf8(bytes).ok())
        .ok_or(DnsTargetError::InvalidResponse)?;
    if !question_name.eq_ignore_ascii_case(qname) {
        return Err(DnsTargetError::InvalidResponse);
    }

    let mut addresses = Vec::new();
    let mut caa = Vec::new();
    let mut dnssec = DnssecInventory::default();
    for record in message
        .answers()
        .chain(message.authorities())
        .chain(message.additionals())
    {
        let record = record?;
        match record.record_type() {
            TYPE_A => {
                if let Some(address) = ipv4(record.rdata()) {
                    if addresses.len() < MAX_ADDRESSES {
                        addresses.push(address.to_string());
                    }
                }
            }
            TYPE_AAAA => {
                if let Some(address) = ipv6(record.rdata()) {
                    if addresses.len() < MAX_ADDRESSES {
                        addresses.push(address.to_string());
                    }
                }
            }
            TYPE_CAA => {
                if let Some(property) = caa_record(&record) {
                    if caa.len() < MAX_CAA_RECORDS {
                        caa.push(property);
                    }
                }
            }
            _ => {}
        }
        dnssec.observe(&record);
    }

    Ok(DnsOutcome {
        qname: qname.to_owned(),
        rcode: message.rcode(),
        authoritative: message.authoritative(),
        truncated: message.truncated(),
        authenticated_data: message.authenticated_data(),
        recursion_available: message.recursion_available(),
        transport,
        answer_count: message.answers().count(),
        authority_count: message.authorities().count(),
        additional_count: message.additionals().count(),
        addresses,
        caa,
        caa_checked: caa_checked && message.rcode() == 0,
        dnssec,
        validation: DnssecValidation::default(),
    })
}

fn ipv4(rdata: &[u8]) -> Option<Ipv4Addr> {
    let bytes: [u8; 4] = rdata.try_into().ok()?;
    Some(Ipv4Addr::from(bytes))
}

fn ipv6(rdata: &[u8]) -> Option<Ipv6Addr> {
    let bytes: [u8; 16] = rdata.try_into().ok()?;
    Some(Ipv6Addr::from(bytes))
}

fn caa_record(record: &DnsRecord<'_>) -> Option<DnsCaa> {
    let rdata = record.rdata();
    let flags = *rdata.first()?;
    let tag_length = usize::from(*rdata.get(1)?);
    if tag_length == 0 {
        return None;
    }
    let tag_end = 2_usize.checked_add(tag_length)?;
    let tag = rdata.get(2..tag_end)?;
    let value = rdata.get(tag_end..)?;
    if !tag.iter().all(u8::is_ascii_alphanumeric) || value.len() > MAX_CAA_TEXT {
        return None;
    }
    Some(DnsCaa {
        flags,
        tag: String::from_utf8_lossy(tag).into_owned(),
        value: String::from_utf8_lossy(value).into_owned(),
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

    use super::{DnsCaa, DnsTransport, doh_uri, summarize};
    use crate::endpoint::Target;
    use sk3w3r_core::wire::dns::DnsMessage;
    use std::vec::Vec;

    fn response(flags: u16, qtype: u16) -> Vec<u8> {
        let mut data = Vec::new();
        data.extend_from_slice(&0x1234_u16.to_be_bytes());
        data.extend_from_slice(&flags.to_be_bytes());
        data.extend_from_slice(&1_u16.to_be_bytes());
        data.extend_from_slice(&0_u16.to_be_bytes());
        data.extend_from_slice(&0_u16.to_be_bytes());
        data.extend_from_slice(&0_u16.to_be_bytes());
        data.extend_from_slice(&[3, b'w', b'w', b'w', 7]);
        data.extend_from_slice(b"example");
        data.extend_from_slice(&[3, b'c', b'o', b'm', 0]);
        data.extend_from_slice(&qtype.to_be_bytes());
        data.extend_from_slice(&1_u16.to_be_bytes());
        data
    }

    #[test]
    fn summarizes_addresses_caa_and_dnssec() {
        let mut data = response(0x85a0, 1);
        data.extend_from_slice(&[0xc0, 0x0c]);
        data.extend_from_slice(&1_u16.to_be_bytes());
        data.extend_from_slice(&1_u16.to_be_bytes());
        data.extend_from_slice(&300_u32.to_be_bytes());
        data.extend_from_slice(&4_u16.to_be_bytes());
        data.extend_from_slice(&[192, 0, 2, 1]);
        if let Some(count) = data.get_mut(6..8) {
            count.copy_from_slice(&1_u16.to_be_bytes());
        }
        let message = DnsMessage::parse(&data).expect("message");
        let outcome = summarize(
            &message,
            "www.example.com",
            1,
            0x1234,
            DnsTransport::Udp,
            false,
        )
        .expect("summary");
        assert_eq!(outcome.addresses(), &["192.0.2.1".to_owned()]);
        assert!(outcome.authoritative());
        assert!(outcome.authenticated_data());
        assert!(!outcome.dnssec().present());
        assert_eq!(outcome.answer_count(), 1);
        assert_eq!(outcome.transport(), DnsTransport::Udp);
    }

    #[test]
    fn parses_caa_and_dnssec_inventory() {
        let mut data = response(0x8180, 257);
        let mut caa = vec![0_u8, 5];
        caa.extend_from_slice(b"issue");
        caa.extend_from_slice(b"ca.example");
        data.extend_from_slice(&[0xc0, 0x0c]);
        data.extend_from_slice(&257_u16.to_be_bytes());
        data.extend_from_slice(&1_u16.to_be_bytes());
        data.extend_from_slice(&300_u32.to_be_bytes());
        data.extend_from_slice(&u16::try_from(caa.len()).expect("length").to_be_bytes());
        data.extend_from_slice(&caa);
        // RRSIG with algorithm 13 at offset 2 and a 18-byte header.
        let mut rrsig = vec![0_u8; 18];
        rrsig[2] = 13;
        data.extend_from_slice(&[0xc0, 0x0c]);
        data.extend_from_slice(&46_u16.to_be_bytes());
        data.extend_from_slice(&1_u16.to_be_bytes());
        data.extend_from_slice(&300_u32.to_be_bytes());
        data.extend_from_slice(&18_u16.to_be_bytes());
        data.extend_from_slice(&rrsig);
        if let Some(count) = data.get_mut(6..8) {
            count.copy_from_slice(&2_u16.to_be_bytes());
        }
        let message = DnsMessage::parse(&data).expect("message");
        let outcome = summarize(
            &message,
            "www.example.com",
            257,
            0x1234,
            DnsTransport::Tcp,
            true,
        )
        .expect("summary");
        assert_eq!(
            outcome.caa(),
            &[DnsCaa {
                flags: 0,
                tag: "issue".to_owned(),
                value: "ca.example".to_owned(),
            }]
        );
        assert_eq!(outcome.dnssec().rrsig(), 1);
        assert_eq!(outcome.dnssec().algorithms(), &[13]);
        assert!(outcome.caa_checked());
        assert!(outcome.dnssec().present());
    }

    #[test]
    fn builds_doh_uris() {
        let target = Target::parse("dns.google").expect("target");
        let uri = doh_uri(&target).expect("uri");
        assert_eq!(uri.host(), "dns.google");
        assert_eq!(uri.port(), 443);
        assert_eq!(uri.path(), "/dns-query");
        assert!(uri.is_secure());

        let target = Target::parse("[::1]:8443").expect("target");
        let uri = doh_uri(&target).expect("uri");
        assert_eq!(uri.host(), "::1");
        assert_eq!(uri.port(), 8443);
    }

    #[test]
    fn rejects_mismatched_responses() {
        let data = response(0x8180, 1);
        let message = DnsMessage::parse(&data).expect("message");
        assert!(
            summarize(
                &message,
                "other.example",
                1,
                0x1234,
                DnsTransport::Udp,
                false
            )
            .is_err()
        );
        let message = DnsMessage::parse(&data).expect("message");
        assert!(
            summarize(
                &message,
                "www.example.com",
                1,
                0x9999,
                DnsTransport::Udp,
                false
            )
            .is_err()
        );
    }
}
