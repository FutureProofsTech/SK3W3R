//! Offline packet-capture evidence extraction.
//!
//! Capture containers and link-layer framing are parsed by the allocation-free
//! core. This host layer performs bounded TCP reassembly, TLS handshake
//! extraction, DNS inventory, and SSH banner inventory, then evaluates the
//! captured certificate chains with the same risk and trust rules as live
//! probes.

use std::collections::BTreeMap;
use std::net::{IpAddr, Ipv4Addr, Ipv6Addr, SocketAddr};

use sk3w3r_core::bytes::Reader;
use sk3w3r_core::capture::link::{IpAddress, Transport, UdpDatagram, parse_transport};
use sk3w3r_core::capture::{CaptureFormat, CaptureReader};
use sk3w3r_core::error::Error as CoreError;
use sk3w3r_core::limits::MAX_TLS_RECORD_PAYLOAD;
use sk3w3r_core::wire::dns::{DnsMessage, TYPE_DNSKEY, TYPE_DS, TYPE_NSEC, TYPE_NSEC3, TYPE_RRSIG};
use sk3w3r_core::wire::tls::certificate::CertificateMessage;
use sk3w3r_core::wire::tls::handshake::HandshakeType;
use sk3w3r_core::wire::tls::record::{ContentType, Record};
use sk3w3r_core::wire::tls::server_hello::ServerHello;

use crate::pki::TrustStore;
use crate::probe::{CertificateSummary, summarize_certificate_chain_ders};
use crate::risk::{RiskPolicy, TargetRisk, evaluate_captured_tls};

/// Maximum capture file size accepted by the CLI.
pub const MAX_CAPTURE_FILE_BYTES: u64 = 256 * 1024 * 1024;
/// Maximum packets examined from one capture.
pub const MAX_CAPTURE_PACKETS: u64 = 1_000_000;
/// Maximum tracked TCP connections.
pub const MAX_CAPTURE_CONNECTIONS: usize = 8_192;
/// Maximum retained DNS messages.
pub const MAX_CAPTURE_DNS_MESSAGES: usize = 4_096;
/// Maximum retained SSH banners.
pub const MAX_CAPTURE_SSH_BANNERS: usize = 1_024;
/// Maximum retained certificates in one captured chain.
pub const MAX_CAPTURE_CERTIFICATES: usize = 64;
/// Maximum retained certificate bytes in one captured chain.
pub const MAX_CAPTURE_CERTIFICATE_BYTES: usize = 256 * 1024;
/// Maximum buffered TLS record bytes per direction.
pub const MAX_CAPTURE_TLS_BYTES: usize = 128 * 1024;
/// Maximum buffered handshake bytes per direction.
pub const MAX_CAPTURE_HANDSHAKE_BYTES: usize = 64 * 1024;
/// Maximum out-of-order TCP segments retained per direction.
pub const MAX_CAPTURE_TCP_SEGMENTS: usize = 32;

/// Capture extraction failure.
#[derive(Debug)]
#[non_exhaustive]
pub enum CaptureError {
    /// The capture container or a record was malformed.
    Capture(CoreError),
}

impl std::fmt::Display for CaptureError {
    #[inline]
    fn fmt(&self, formatter: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        match self {
            Self::Capture(error) => write!(formatter, "capture error: {error}"),
        }
    }
}

impl std::error::Error for CaptureError {
    #[inline]
    fn source(&self) -> Option<&(dyn std::error::Error + 'static)> {
        match self {
            Self::Capture(error) => Some(error),
        }
    }
}

impl From<CoreError> for CaptureError {
    #[inline]
    fn from(error: CoreError) -> Self {
        Self::Capture(error)
    }
}

/// One TLS session reconstructed from a capture.
#[allow(clippy::struct_excessive_bools)] // Independent capture/evidence flags.
#[derive(Debug)]
#[non_exhaustive]
pub struct CapturedTlsSession {
    client: String,
    server: String,
    sni: Option<String>,
    version: Option<u16>,
    record_version: Option<u16>,
    cipher_suite: Option<u16>,
    hello_retry: bool,
    certificates: Vec<CertificateSummary>,
    certificates_encrypted: bool,
    certificate_error: bool,
    parse_error: bool,
    trusted: Option<bool>,
    risk: TargetRisk,
}

impl CapturedTlsSession {
    /// Returns the client endpoint.
    #[inline]
    #[must_use]
    pub fn client(&self) -> &str {
        &self.client
    }

    /// Returns the server endpoint.
    #[inline]
    #[must_use]
    pub fn server(&self) -> &str {
        &self.server
    }

    /// Returns the observed SNI host name.
    #[inline]
    #[must_use]
    pub fn sni(&self) -> Option<&str> {
        self.sni.as_deref()
    }

    /// Returns the negotiated TLS version, when a `ServerHello` was captured.
    #[inline]
    #[must_use]
    pub const fn version(&self) -> Option<u16> {
        self.version
    }

    /// Returns the last observed TLS record-layer version.
    #[inline]
    #[must_use]
    pub const fn record_version(&self) -> Option<u16> {
        self.record_version
    }

    /// Returns the selected cipher suite.
    #[inline]
    #[must_use]
    pub const fn cipher_suite(&self) -> Option<u16> {
        self.cipher_suite
    }

    /// Returns `true` when a `HelloRetryRequest` was observed.
    #[inline]
    #[must_use]
    pub const fn hello_retry(&self) -> bool {
        self.hello_retry
    }

    /// Returns the captured certificate chain.
    #[inline]
    #[must_use]
    pub fn certificates(&self) -> &[CertificateSummary] {
        &self.certificates
    }

    /// Returns `true` when TLS 1.3 protected the certificate from inspection.
    #[inline]
    #[must_use]
    pub const fn certificates_encrypted(&self) -> bool {
        self.certificates_encrypted
    }

    /// Returns `true` when a captured certificate chain could not be parsed.
    #[inline]
    #[must_use]
    pub const fn certificate_error(&self) -> bool {
        self.certificate_error
    }

    /// Returns `true` when captured TLS framing or handshake parsing failed.
    #[inline]
    #[must_use]
    pub const fn parse_error(&self) -> bool {
        self.parse_error
    }

    /// Returns the trust decision when a trust store was supplied.
    #[inline]
    #[must_use]
    pub const fn trusted(&self) -> Option<bool> {
        self.trusted
    }

    /// Returns the risk evaluation.
    #[inline]
    #[must_use]
    pub const fn risk(&self) -> &TargetRisk {
        &self.risk
    }
}

/// One DNS message reconstructed from a capture.
#[allow(clippy::struct_excessive_bools)] // DNS header flags are independent wire bits.
#[derive(Debug)]
#[non_exhaustive]
pub struct CapturedDnsMessage {
    transport: &'static str,
    client: String,
    server: String,
    qname: String,
    qtype: u16,
    response: bool,
    rcode: u8,
    authoritative: bool,
    authenticated_data: bool,
    dnssec_records: bool,
}

impl CapturedDnsMessage {
    /// Returns `udp` or `tcp`.
    #[inline]
    #[must_use]
    pub const fn transport(&self) -> &'static str {
        self.transport
    }

    /// Returns the client endpoint.
    #[inline]
    #[must_use]
    pub fn client(&self) -> &str {
        &self.client
    }

    /// Returns the server endpoint.
    #[inline]
    #[must_use]
    pub fn server(&self) -> &str {
        &self.server
    }

    /// Returns the first question name, or `-`.
    #[inline]
    #[must_use]
    pub fn qname(&self) -> &str {
        &self.qname
    }

    /// Returns the first question type.
    #[inline]
    #[must_use]
    pub const fn qtype(&self) -> u16 {
        self.qtype
    }

    /// Returns `true` for a response.
    #[inline]
    #[must_use]
    pub const fn response(&self) -> bool {
        self.response
    }

    /// Returns the DNS response code.
    #[inline]
    #[must_use]
    pub const fn rcode(&self) -> u8 {
        self.rcode
    }

    /// Returns the authoritative-answer bit.
    #[inline]
    #[must_use]
    pub const fn authoritative(&self) -> bool {
        self.authoritative
    }

    /// Returns the authenticated-data bit.
    #[inline]
    #[must_use]
    pub const fn authenticated_data(&self) -> bool {
        self.authenticated_data
    }

    /// Returns `true` when any DNSSEC record type was observed.
    #[inline]
    #[must_use]
    pub const fn dnssec_records(&self) -> bool {
        self.dnssec_records
    }
}

/// One SSH server banner reconstructed from a capture.
#[derive(Debug)]
#[non_exhaustive]
pub struct CapturedSshBanner {
    source: String,
    destination: String,
    banner: String,
}

impl CapturedSshBanner {
    /// Returns the packet source endpoint.
    #[inline]
    #[must_use]
    pub fn source(&self) -> &str {
        &self.source
    }

    /// Returns the packet destination endpoint.
    #[inline]
    #[must_use]
    pub fn destination(&self) -> &str {
        &self.destination
    }

    /// Returns the server identification string.
    #[inline]
    #[must_use]
    pub fn banner(&self) -> &str {
        &self.banner
    }
}

/// Complete result for one capture file.
#[derive(Debug)]
#[non_exhaustive]
pub struct CaptureAnalysis {
    format: CaptureFormat,
    packets: u64,
    decoded_packets: u64,
    malformed_packets: u64,
    truncated_packets: u64,
    skipped_packets: u64,
    limit_reached: bool,
    sessions: Vec<CapturedTlsSession>,
    dns: Vec<CapturedDnsMessage>,
    ssh: Vec<CapturedSshBanner>,
}

impl CaptureAnalysis {
    /// Returns the capture format.
    #[inline]
    #[must_use]
    pub const fn format(&self) -> CaptureFormat {
        self.format
    }

    /// Returns the number of packet records examined.
    #[inline]
    #[must_use]
    pub const fn packets(&self) -> u64 {
        self.packets
    }

    /// Returns the number of decoded TCP/UDP records.
    #[inline]
    #[must_use]
    pub const fn decoded_packets(&self) -> u64 {
        self.decoded_packets
    }

    /// Returns the number of malformed link/IP/transport records.
    #[inline]
    #[must_use]
    pub const fn malformed_packets(&self) -> u64 {
        self.malformed_packets
    }

    /// Returns the number of snap-length-truncated records.
    #[inline]
    #[must_use]
    pub const fn truncated_packets(&self) -> u64 {
        self.truncated_packets
    }

    /// Returns the number of non-IP or non-TCP/UDP records.
    #[inline]
    #[must_use]
    pub const fn skipped_packets(&self) -> u64 {
        self.skipped_packets
    }

    /// Returns `true` when a retention limit stopped analysis.
    #[inline]
    #[must_use]
    pub const fn limit_reached(&self) -> bool {
        self.limit_reached
    }

    /// Returns captured TLS sessions.
    #[inline]
    #[must_use]
    pub fn sessions(&self) -> &[CapturedTlsSession] {
        &self.sessions
    }

    /// Returns captured DNS messages.
    #[inline]
    #[must_use]
    pub fn dns(&self) -> &[CapturedDnsMessage] {
        &self.dns
    }

    /// Returns captured SSH banners.
    #[inline]
    #[must_use]
    pub fn ssh(&self) -> &[CapturedSshBanner] {
        &self.ssh
    }
}

/// Extracts and evaluates offline evidence from one capture.
///
/// # Errors
///
/// Returns [`CaptureError`] when the capture container or block framing is
/// malformed. Malformed individual link-layer records are counted and skipped.
#[inline]
#[must_use = "the result must be handled"]
#[allow(clippy::too_many_lines)] // The bounded scan loop is intentionally explicit.
pub fn analyze_capture(
    data: &[u8],
    policy: RiskPolicy,
    year: u32,
    trust_store: Option<&TrustStore>,
    required_policies: &[Vec<u8>],
) -> Result<CaptureAnalysis, CaptureError> {
    let mut reader = CaptureReader::new(data)?;
    let format = reader.format();
    let mut packets = 0_u64;
    let mut decoded_packets = 0_u64;
    let mut malformed_packets = 0_u64;
    let mut truncated_packets = 0_u64;
    let mut skipped_packets = 0_u64;
    let mut limit_reached = false;
    let mut connections: BTreeMap<ConnectionKey, ConnectionState> = BTreeMap::new();
    let mut dns = Vec::new();
    let mut ssh: Vec<CapturedSshBanner> = Vec::new();

    while let Some(packet) = reader.next_packet()? {
        if packets >= MAX_CAPTURE_PACKETS {
            limit_reached = true;
            break;
        }
        packets = packets.saturating_add(1);
        if packet.truncated() {
            truncated_packets = truncated_packets.saturating_add(1);
        }
        match parse_transport(packet.link_type(), packet.data()) {
            Ok(Some(Transport::Tcp(segment))) => {
                decoded_packets = decoded_packets.saturating_add(1);
                let key = ConnectionKey::new(
                    segment.source(),
                    segment.source_port(),
                    segment.destination(),
                    segment.destination_port(),
                );
                if !connections.contains_key(&key) {
                    if connections.len() >= MAX_CAPTURE_CONNECTIONS {
                        limit_reached = true;
                    } else {
                        connections.insert(key, ConnectionState::new());
                    }
                }
                if let Some(connection) = connections.get_mut(&key) {
                    let direction = key.direction(segment.source(), segment.source_port());
                    if let Some(state) = connection.directions.get_mut(direction) {
                        state.push(segment.sequence(), segment.payload());
                    }
                }

                if let Some(banner) = ssh_banner(segment.payload()) {
                    let entry = CapturedSshBanner {
                        source: format_endpoint(segment.source(), segment.source_port()),
                        destination: format_endpoint(
                            segment.destination(),
                            segment.destination_port(),
                        ),
                        banner,
                    };
                    if !ssh.iter().any(|existing| {
                        existing.banner == entry.banner
                            && existing.source == entry.source
                            && existing.destination == entry.destination
                    }) {
                        if ssh.len() >= MAX_CAPTURE_SSH_BANNERS {
                            limit_reached = true;
                        } else {
                            ssh.push(entry);
                        }
                    }
                }

                if let Some(payload) = dns_over_tcp(
                    segment.source_port(),
                    segment.destination_port(),
                    segment.payload(),
                ) {
                    if dns.len() >= MAX_CAPTURE_DNS_MESSAGES {
                        limit_reached = true;
                    } else if let Some(message) = parse_dns(
                        "tcp",
                        segment.source(),
                        segment.source_port(),
                        segment.destination(),
                        segment.destination_port(),
                        payload,
                    ) {
                        dns.push(message);
                    }
                }
            }
            Ok(Some(Transport::Udp(datagram))) => {
                decoded_packets = decoded_packets.saturating_add(1);
                if let Some(message) = parse_udp_dns(datagram) {
                    if dns.len() >= MAX_CAPTURE_DNS_MESSAGES {
                        limit_reached = true;
                    } else {
                        dns.push(message);
                    }
                }
            }
            Ok(None | Some(_)) => {
                skipped_packets = skipped_packets.saturating_add(1);
            }
            Err(_) => {
                malformed_packets = malformed_packets.saturating_add(1);
            }
        }
    }

    let mut sessions = Vec::new();
    for (key, connection) in connections {
        let Some(session) =
            connection.into_session(key, policy, year, trust_store, required_policies)
        else {
            continue;
        };
        sessions.push(session);
    }

    Ok(CaptureAnalysis {
        format,
        packets,
        decoded_packets,
        malformed_packets,
        truncated_packets,
        skipped_packets,
        limit_reached,
        sessions,
        dns,
        ssh,
    })
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord)]
struct Endpoint {
    address: IpAddress,
    port: u16,
}

impl Endpoint {
    const fn new(address: IpAddress, port: u16) -> Self {
        Self { address, port }
    }
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord)]
struct ConnectionKey {
    low: Endpoint,
    high: Endpoint,
}

impl ConnectionKey {
    fn new(
        source: IpAddress,
        source_port: u16,
        destination: IpAddress,
        destination_port: u16,
    ) -> Self {
        let source = Endpoint::new(source, source_port);
        let destination = Endpoint::new(destination, destination_port);
        if source <= destination {
            Self {
                low: source,
                high: destination,
            }
        } else {
            Self {
                low: destination,
                high: source,
            }
        }
    }

    fn direction(self, source: IpAddress, source_port: u16) -> usize {
        usize::from(source != self.low.address || source_port != self.low.port)
    }
}

#[derive(Debug)]
struct ConnectionState {
    directions: [DirectionState; 2],
}

impl ConnectionState {
    fn new() -> Self {
        Self {
            directions: [DirectionState::default(), DirectionState::default()],
        }
    }

    #[allow(clippy::too_many_arguments, clippy::too_many_lines)] // One session projection.
    fn into_session(
        self,
        key: ConnectionKey,
        policy: RiskPolicy,
        year: u32,
        trust_store: Option<&TrustStore>,
        required_policies: &[Vec<u8>],
    ) -> Option<CapturedTlsSession> {
        let server_index = self
            .directions
            .iter()
            .position(|direction| direction.tls.server_hello.is_some())
            .or_else(|| {
                self.directions
                    .iter()
                    .position(|direction| !direction.tls.certificates.is_empty())
            });
        let client_index = server_index.map_or_else(
            || {
                self.directions
                    .iter()
                    .position(|direction| direction.tls.sni.is_some())
            },
            |index| Some(usize::from(index == 0)),
        );
        if server_index.is_none() && client_index.is_none() {
            return None;
        }
        let server = server_index.and_then(|index| self.directions.get(index));
        let client = client_index.and_then(|index| self.directions.get(index));
        let (certificates, certificate_error) = server.map_or_else(
            || (Vec::new(), false),
            |direction| {
                summarize_certificate_chain_ders(
                    &direction
                        .tls
                        .certificates
                        .iter()
                        .map(Vec::as_slice)
                        .collect::<Vec<_>>(),
                )
                .map_or_else(|_| (Vec::new(), true), |certificates| (certificates, false))
            },
        );
        let parse_error = client.is_some_and(|direction| direction.tls.malformed)
            || server.is_some_and(|direction| direction.tls.malformed);
        let trusted = trust_store
            .filter(|_store| !certificates.is_empty())
            .map(|store| {
                let chain: Vec<&[u8]> = certificates.iter().map(CertificateSummary::der).collect();
                store.is_trusted(&chain)
            });
        let record_version = server.and_then(|direction| direction.tls.record_version);
        let version = server
            .and_then(|direction| direction.tls.server_hello.as_ref())
            .map(|hello| hello.version);
        let cipher_suite = server
            .and_then(|direction| direction.tls.server_hello.as_ref())
            .map(|hello| hello.cipher_suite);
        let risk = evaluate_captured_tls(
            &certificates,
            version,
            cipher_suite,
            policy,
            year,
            required_policies,
        );
        let (client_endpoint, server_endpoint) = match (client_index, server_index) {
            (Some(client_index), Some(server_index)) => (
                if client_index == 0 { key.low } else { key.high },
                if server_index == 0 { key.low } else { key.high },
            ),
            (Some(client_index), None) => (
                if client_index == 0 { key.low } else { key.high },
                if client_index == 0 { key.high } else { key.low },
            ),
            (None, Some(server_index)) => (
                if server_index == 0 { key.high } else { key.low },
                if server_index == 0 { key.low } else { key.high },
            ),
            (None, None) => return None,
        };
        let sni = client
            .and_then(|direction| direction.tls.sni.clone())
            .or_else(|| server.and_then(|direction| direction.tls.sni.clone()));
        let hello_retry = server
            .and_then(|direction| direction.tls.server_hello.as_ref())
            .is_some_and(|hello| hello.hello_retry);
        let certificates_encrypted = server.is_some_and(|direction| {
            direction.tls.certificates_encrypted
                || direction
                    .tls
                    .server_hello
                    .as_ref()
                    .is_some_and(|hello| hello.version == 0x0304)
        });

        Some(CapturedTlsSession {
            client: format_endpoint(client_endpoint.address, client_endpoint.port),
            server: format_endpoint(server_endpoint.address, server_endpoint.port),
            sni,
            version,
            record_version,
            cipher_suite,
            hello_retry,
            certificates,
            certificates_encrypted,
            certificate_error,
            parse_error,
            trusted,
            risk,
        })
    }
}

#[derive(Debug, Default)]
struct DirectionState {
    next_seq: Option<u32>,
    pending: Vec<PendingSegment>,
    tls: TlsExtractor,
}

impl DirectionState {
    fn push(&mut self, sequence: u32, payload: &[u8]) {
        if payload.is_empty() {
            return;
        }
        let length = u32::try_from(payload.len()).unwrap_or(u32::MAX);
        let end = sequence.wrapping_add(length);
        let Some(next) = self.next_seq else {
            self.next_seq = Some(end);
            self.tls.push(payload);
            return;
        };

        let mut sequence = sequence;
        let mut payload = payload;
        if Self::before(sequence, next) {
            let skip = next.wrapping_sub(sequence);
            let skip = usize::try_from(skip).unwrap_or(usize::MAX);
            if skip >= payload.len() {
                return;
            }
            payload = payload.get(skip..).unwrap_or(&[]);
            sequence = next;
        }

        if sequence == next {
            self.next_seq = Some(end);
            self.tls.push(payload);
            self.flush_pending();
        } else {
            self.push_pending(sequence, payload);
        }
    }

    fn push_pending(&mut self, sequence: u32, payload: &[u8]) {
        if self.pending.len() >= MAX_CAPTURE_TCP_SEGMENTS {
            self.pending.clear();
            self.next_seq = None;
            return;
        }
        let duplicate = self
            .pending
            .iter()
            .any(|segment| segment.sequence == sequence);
        if duplicate {
            return;
        }
        self.pending.push(PendingSegment {
            sequence,
            payload: payload.to_vec(),
        });
    }

    fn flush_pending(&mut self) {
        loop {
            let Some(next) = self.next_seq else {
                return;
            };
            let Some(index) = self.pending.iter().position(|segment| {
                segment.sequence == next
                    || (Self::before(segment.sequence, next) && Self::before(next, segment.end()))
            }) else {
                return;
            };
            let segment = self.pending.remove(index);
            let mut payload = segment.payload.as_slice();
            let mut sequence = segment.sequence;
            if Self::before(sequence, next) {
                let skip = next.wrapping_sub(sequence);
                let skip = usize::try_from(skip).unwrap_or(usize::MAX);
                if skip >= payload.len() {
                    continue;
                }
                payload = payload.get(skip..).unwrap_or(&[]);
                sequence = next;
            }
            let length = u32::try_from(payload.len()).unwrap_or(u32::MAX);
            self.next_seq = Some(sequence.wrapping_add(length));
            self.tls.push(payload);
        }
    }

    const fn before(left: u32, right: u32) -> bool {
        left != right && right.wrapping_sub(left) < 0x8000_0000
    }
}

#[derive(Debug)]
struct PendingSegment {
    sequence: u32,
    payload: Vec<u8>,
}

impl PendingSegment {
    fn end(&self) -> u32 {
        let length = u32::try_from(self.payload.len()).unwrap_or(u32::MAX);
        self.sequence.wrapping_add(length)
    }
}

#[derive(Debug, Default)]
struct TlsExtractor {
    buffer: Vec<u8>,
    handshake: Vec<u8>,
    sni: Option<String>,
    server_hello: Option<CapturedServerHello>,
    certificates: Vec<Vec<u8>>,
    certificate_bytes: usize,
    certificates_encrypted: bool,
    record_version: Option<u16>,
    malformed: bool,
}

impl TlsExtractor {
    fn push(&mut self, data: &[u8]) {
        if data.is_empty() {
            return;
        }
        if self.buffer.len().saturating_add(data.len()) > MAX_CAPTURE_TLS_BYTES {
            self.buffer.clear();
            self.malformed = true;
            if data.len() > MAX_CAPTURE_TLS_BYTES {
                return;
            }
        }
        self.buffer.extend_from_slice(data);
        self.scan();
    }

    fn scan(&mut self) {
        loop {
            if self.buffer.len() < 5 {
                return;
            }
            let Some(start) = self.record_start() else {
                self.buffer.clear();
                return;
            };
            if start > 0 {
                self.buffer.drain(..start);
            }
            let Some(header) = self.buffer.get(..5) else {
                return;
            };
            let Some(length_bytes) = header.get(3..5) else {
                return;
            };
            let length = u16::from_be_bytes([
                length_bytes.first().copied().unwrap_or(0),
                length_bytes.get(1).copied().unwrap_or(0),
            ]);
            let length = usize::from(length);
            if length > MAX_TLS_RECORD_PAYLOAD {
                self.buffer.drain(..1);
                continue;
            }
            let Some(total) = 5_usize.checked_add(length) else {
                self.buffer.drain(..1);
                continue;
            };
            if self.buffer.len() < total {
                return;
            }

            let payload = {
                let mut reader = Reader::new(&self.buffer);
                if let Ok(record) = Record::read(&mut reader, MAX_TLS_RECORD_PAYLOAD) {
                    self.record_version = Some(record.version().as_u16());
                    if record.content_type() == ContentType::Handshake {
                        Some(record.payload().to_vec())
                    } else {
                        None
                    }
                } else {
                    self.malformed = true;
                    None
                }
            };
            self.buffer.drain(..total);
            if let Some(payload) = payload {
                self.push_handshake(&payload);
            }
        }
    }

    fn record_start(&self) -> Option<usize> {
        for index in 0..self.buffer.len() {
            let remaining = self.buffer.get(index..)?;
            let &content_type = remaining.first()?;
            if !(20..=24).contains(&content_type) {
                continue;
            }
            let Some(&version_major) = remaining.get(1) else {
                return Some(index);
            };
            if version_major != 3 {
                continue;
            }
            if remaining.len() < 5 {
                return Some(index);
            }
            let Some(length_bytes) = remaining.get(3..5) else {
                continue;
            };
            let length = u16::from_be_bytes([
                length_bytes.first().copied().unwrap_or(0),
                length_bytes.get(1).copied().unwrap_or(0),
            ]);
            if usize::from(length) <= MAX_TLS_RECORD_PAYLOAD {
                return Some(index);
            }
        }
        None
    }

    fn push_handshake(&mut self, payload: &[u8]) {
        if self.handshake.len().saturating_add(payload.len()) > MAX_CAPTURE_HANDSHAKE_BYTES {
            self.handshake.clear();
            self.malformed = true;
            return;
        }
        self.handshake.extend_from_slice(payload);
        loop {
            let Some(header) = self.handshake.get(..4) else {
                return;
            };
            let Some(length_bytes) = header.get(1..4) else {
                return;
            };
            let length = (usize::from(length_bytes.first().copied().unwrap_or(0)) << 16)
                | (usize::from(length_bytes.get(1).copied().unwrap_or(0)) << 8)
                | usize::from(length_bytes.get(2).copied().unwrap_or(0));
            if length > MAX_CAPTURE_HANDSHAKE_BYTES {
                self.handshake.clear();
                self.malformed = true;
                return;
            }
            let Some(total) = 4_usize.checked_add(length) else {
                self.handshake.clear();
                self.malformed = true;
                return;
            };
            if self.handshake.len() < total {
                return;
            }
            let message = self.handshake.get(..total).unwrap_or(&[]).to_vec();
            self.handshake.drain(..total);
            self.process_message(&message);
        }
    }

    fn process_message(&mut self, message: &[u8]) {
        let Some(&message_type) = message.first() else {
            return;
        };
        let Some(body) = message.get(4..) else {
            return;
        };
        match HandshakeType::from_u8(message_type) {
            HandshakeType::ClientHello => {
                if self.sni.is_none() {
                    self.sni = parse_client_hello_sni(body);
                }
            }
            HandshakeType::ServerHello => {
                if let Ok(hello) = ServerHello::parse(body) {
                    let version = hello.selected_version().as_u16();
                    if version == 0x0304 {
                        self.certificates_encrypted = true;
                    }
                    self.server_hello = Some(CapturedServerHello {
                        version,
                        cipher_suite: hello.cipher_suite(),
                        hello_retry: hello.is_hello_retry_request(),
                    });
                }
            }
            HandshakeType::Certificate => {
                if self
                    .server_hello
                    .as_ref()
                    .is_some_and(|hello| hello.version == 0x0304)
                {
                    self.certificates_encrypted = true;
                } else {
                    self.push_certificates(body);
                }
            }
            _ => {}
        }
    }

    fn push_certificates(&mut self, body: &[u8]) {
        let Ok(mut message) = CertificateMessage::parse(body) else {
            self.malformed = true;
            return;
        };
        loop {
            match message.next_certificate() {
                Ok(Some(der)) => {
                    if self.certificates.len() >= MAX_CAPTURE_CERTIFICATES {
                        self.malformed = true;
                        return;
                    }
                    let Some(total) = self.certificate_bytes.checked_add(der.len()) else {
                        return;
                    };
                    if total > MAX_CAPTURE_CERTIFICATE_BYTES {
                        self.malformed = true;
                        return;
                    }
                    self.certificate_bytes = total;
                    self.certificates.push(der.to_vec());
                }
                Ok(None) => return,
                Err(_) => {
                    self.malformed = true;
                    return;
                }
            }
        }
    }
}

#[derive(Debug)]
struct CapturedServerHello {
    version: u16,
    cipher_suite: u16,
    hello_retry: bool,
}

fn parse_client_hello_sni(body: &[u8]) -> Option<String> {
    let mut reader = Reader::new(body);
    reader.read_bytes(2).ok()?;
    reader.read_bytes(32).ok()?;
    let session_len = usize::from(reader.read_u8().ok()?);
    reader.read_bytes(session_len).ok()?;
    let suite_len = usize::from(reader.read_u16_be().ok()?);
    reader.read_bytes(suite_len).ok()?;
    let compression_len = usize::from(reader.read_u8().ok()?);
    reader.read_bytes(compression_len).ok()?;
    if reader.is_empty() {
        return None;
    }
    let extensions_len = usize::from(reader.read_u16_be().ok()?);
    let extensions = reader.read_bytes(extensions_len).ok()?;
    let mut extensions = Reader::new(extensions);
    while !extensions.is_empty() {
        let extension_type = extensions.read_u16_be().ok()?;
        let payload_len = usize::from(extensions.read_u16_be().ok()?);
        let extension = extensions.read_bytes(payload_len).ok()?;
        if extension_type != 0 {
            continue;
        }
        let mut names = Reader::new(extension);
        let list_len = usize::from(names.read_u16_be().ok()?);
        let list = names.read_bytes(list_len).ok()?;
        let mut list = Reader::new(list);
        while !list.is_empty() {
            let name_type = list.read_u8().ok()?;
            let name_len = usize::from(list.read_u16_be().ok()?);
            let name = list.read_bytes(name_len).ok()?;
            if name_type != 0 {
                continue;
            }
            if name.is_empty() || name.len() > 255 || !name.iter().all(u8::is_ascii) {
                return None;
            }
            return String::from_utf8(name.to_vec()).ok();
        }
    }
    None
}

fn ssh_banner(payload: &[u8]) -> Option<String> {
    let line = payload.get(..payload.len().min(255)).unwrap_or(&[]);
    if !line.starts_with(b"SSH-") {
        return None;
    }
    let end = line.iter().position(|byte| matches!(byte, b'\r' | b'\n'));
    let line = end.map_or(line, |end| line.get(..end).unwrap_or(&[]));
    if line.len() < 4
        || !line
            .iter()
            .all(|byte| byte.is_ascii_graphic() || *byte == b' ' || *byte == b'-')
    {
        return None;
    }
    String::from_utf8(line.to_vec()).ok()
}

fn dns_over_tcp(source_port: u16, destination_port: u16, payload: &[u8]) -> Option<&[u8]> {
    if source_port != 53 && destination_port != 53 {
        return None;
    }
    let length_bytes: [u8; 2] = payload.get(..2)?.try_into().ok()?;
    let length = usize::from(u16::from_be_bytes(length_bytes));
    if length == 0 || length.checked_add(2)? != payload.len() {
        return None;
    }
    payload.get(2..)
}

fn parse_udp_dns(datagram: UdpDatagram<'_>) -> Option<CapturedDnsMessage> {
    if datagram.source_port() != 53 && datagram.destination_port() != 53 {
        return None;
    }
    parse_dns(
        "udp",
        datagram.source(),
        datagram.source_port(),
        datagram.destination(),
        datagram.destination_port(),
        datagram.payload(),
    )
}

fn parse_dns(
    transport: &'static str,
    source: IpAddress,
    source_port: u16,
    destination: IpAddress,
    destination_port: u16,
    payload: &[u8],
) -> Option<CapturedDnsMessage> {
    let message = DnsMessage::parse(payload).ok()?;
    let question = message.questions().next().and_then(Result::ok);
    let qname = question.map_or_else(
        || "-".to_owned(),
        |question| display_dns_name(&question.name()),
    );
    let qtype = question.map_or(0, |question| question.qtype());
    let mut dnssec_records = false;
    for record in message
        .answers()
        .chain(message.authorities())
        .chain(message.additionals())
        .filter_map(Result::ok)
    {
        if matches!(
            record.record_type(),
            TYPE_RRSIG | TYPE_DNSKEY | TYPE_DS | TYPE_NSEC | TYPE_NSEC3
        ) {
            dnssec_records = true;
            break;
        }
    }
    let (client, server) = if source_port == 53 {
        (
            format_endpoint(destination, destination_port),
            format_endpoint(source, source_port),
        )
    } else {
        (
            format_endpoint(source, source_port),
            format_endpoint(destination, destination_port),
        )
    };

    Some(CapturedDnsMessage {
        transport,
        client,
        server,
        qname,
        qtype,
        response: message.is_response(),
        rcode: message.rcode(),
        authoritative: message.authoritative(),
        authenticated_data: message.authenticated_data(),
        dnssec_records,
    })
}

fn display_dns_name(name: &sk3w3r_core::wire::dns::DnsName) -> String {
    let mut buffer = [0_u8; 256];
    name.to_display_into(&mut buffer).map_or_else(
        |_| "-".to_owned(),
        |written| String::from_utf8_lossy(buffer.get(..written).unwrap_or(&[])).into_owned(),
    )
}

fn format_endpoint(address: IpAddress, port: u16) -> String {
    let ip = match address {
        IpAddress::V4(bytes) => IpAddr::V4(Ipv4Addr::from(bytes)),
        IpAddress::V6(bytes) => IpAddr::V6(Ipv6Addr::from(bytes)),
        _ => return "unknown".to_owned(),
    };
    SocketAddr::new(ip, port).to_string()
}

#[cfg(test)]
mod tests {
    #![allow(
        clippy::arithmetic_side_effects,
        clippy::assert_is_empty,
        clippy::expect_used,
        clippy::float_arithmetic,
        clippy::indexing_slicing,
        clippy::panic,
        clippy::unwrap_used
    )]

    use super::analyze_capture;
    use crate::risk::RiskPolicy;
    use std::vec::Vec;

    const LEAF: &[u8] = include_bytes!("../tests/fixtures/leaf.der");

    fn pcap(packets: &[Vec<u8>]) -> Vec<u8> {
        let mut output = Vec::new();
        output.extend_from_slice(&[0xd4, 0xc3, 0xb2, 0xa1]);
        output.extend_from_slice(&2_u16.to_le_bytes());
        output.extend_from_slice(&4_u16.to_le_bytes());
        output.extend_from_slice(&0_i32.to_le_bytes());
        output.extend_from_slice(&0_u32.to_le_bytes());
        output.extend_from_slice(&65_535_u32.to_le_bytes());
        output.extend_from_slice(&1_u32.to_le_bytes());
        for packet in packets {
            let length = u32::try_from(packet.len()).unwrap();
            output.extend_from_slice(&0_u32.to_le_bytes());
            output.extend_from_slice(&0_u32.to_le_bytes());
            output.extend_from_slice(&length.to_le_bytes());
            output.extend_from_slice(&length.to_le_bytes());
            output.extend_from_slice(packet);
        }
        output
    }

    fn ethernet(payload: &[u8], protocol: u16) -> Vec<u8> {
        let mut frame = Vec::new();
        frame.extend_from_slice(&[0_u8; 12]);
        frame.extend_from_slice(&protocol.to_be_bytes());
        frame.extend_from_slice(payload);
        frame
    }

    fn ipv4(source: [u8; 4], destination: [u8; 4], protocol: u8, payload: &[u8]) -> Vec<u8> {
        let mut header = Vec::new();
        header.push(0x45);
        header.push(0);
        header.extend_from_slice(&u16::try_from(20 + payload.len()).unwrap().to_be_bytes());
        header.extend_from_slice(&[0, 1, 0x40, 0]);
        header.push(64);
        header.push(protocol);
        header.extend_from_slice(&[0, 0]);
        header.extend_from_slice(&source);
        header.extend_from_slice(&destination);
        header.extend_from_slice(payload);
        header
    }

    fn tcp(
        source: [u8; 4],
        destination: [u8; 4],
        source_port: u16,
        destination_port: u16,
        sequence: u32,
        payload: &[u8],
    ) -> Vec<u8> {
        let mut segment = Vec::new();
        segment.extend_from_slice(&source_port.to_be_bytes());
        segment.extend_from_slice(&destination_port.to_be_bytes());
        segment.extend_from_slice(&sequence.to_be_bytes());
        segment.extend_from_slice(&0_u32.to_be_bytes());
        segment.extend_from_slice(&[0x50, 0x18, 0x40, 0x00, 0, 0, 0, 0]);
        segment.extend_from_slice(payload);
        let packet = ipv4(source, destination, 6, &segment);
        ethernet(&packet, 0x0800)
    }

    fn udp(
        source: [u8; 4],
        destination: [u8; 4],
        source_port: u16,
        destination_port: u16,
        payload: &[u8],
    ) -> Vec<u8> {
        let mut datagram = Vec::new();
        datagram.extend_from_slice(&source_port.to_be_bytes());
        datagram.extend_from_slice(&destination_port.to_be_bytes());
        datagram.extend_from_slice(&u16::try_from(8 + payload.len()).unwrap().to_be_bytes());
        datagram.extend_from_slice(&[0, 0]);
        datagram.extend_from_slice(payload);
        let packet = ipv4(source, destination, 17, &datagram);
        ethernet(&packet, 0x0800)
    }

    fn record(content_type: u8, payload: &[u8]) -> Vec<u8> {
        let mut output = vec![content_type, 0x03, 0x03];
        output.extend_from_slice(&u16::try_from(payload.len()).unwrap().to_be_bytes());
        output.extend_from_slice(payload);
        output
    }

    fn handshake(message_type: u8, body: &[u8]) -> Vec<u8> {
        let mut output = vec![message_type];
        let length = u32::try_from(body.len()).unwrap();
        output.extend_from_slice(&length.to_be_bytes()[1..]);
        output.extend_from_slice(body);
        output
    }

    fn certificate_message() -> Vec<u8> {
        let mut body = Vec::new();
        let list_len = u32::try_from(3 + LEAF.len()).unwrap();
        body.extend_from_slice(&list_len.to_be_bytes()[1..]);
        let cert_len = u32::try_from(LEAF.len()).unwrap();
        body.extend_from_slice(&cert_len.to_be_bytes()[1..]);
        body.extend_from_slice(LEAF);
        handshake(11, &body)
    }

    fn client_hello(name: &str) -> Vec<u8> {
        let mut server_name = Vec::new();
        server_name.extend_from_slice(&u16::try_from(3 + name.len()).unwrap().to_be_bytes());
        server_name.push(0);
        server_name.extend_from_slice(&u16::try_from(name.len()).unwrap().to_be_bytes());
        server_name.extend_from_slice(name.as_bytes());

        let mut extension = Vec::new();
        extension.extend_from_slice(&0_u16.to_be_bytes());
        extension.extend_from_slice(&u16::try_from(server_name.len()).unwrap().to_be_bytes());
        extension.extend_from_slice(&server_name);

        let mut body = Vec::new();
        body.extend_from_slice(&0x0303_u16.to_be_bytes());
        body.extend_from_slice(&[0_u8; 32]);
        body.push(0);
        body.extend_from_slice(&2_u16.to_be_bytes());
        body.extend_from_slice(&0x1301_u16.to_be_bytes());
        body.push(1);
        body.push(0);
        body.extend_from_slice(&u16::try_from(extension.len()).unwrap().to_be_bytes());
        body.extend_from_slice(&extension);
        handshake(1, &body)
    }

    fn server_hello13() -> Vec<u8> {
        let mut body = Vec::new();
        body.extend_from_slice(&0x0303_u16.to_be_bytes());
        body.extend_from_slice(&[1_u8; 32]);
        body.push(0);
        body.extend_from_slice(&0x1301_u16.to_be_bytes());
        body.push(0);
        body.extend_from_slice(&6_u16.to_be_bytes());
        body.extend_from_slice(&43_u16.to_be_bytes());
        body.extend_from_slice(&2_u16.to_be_bytes());
        body.extend_from_slice(&0x0304_u16.to_be_bytes());
        handshake(2, &body)
    }

    #[test]
    fn extracts_tls12_certificate_across_segments() {
        let hello = client_hello("fixture.example");
        let certificate = record(22, &certificate_message());
        let split = certificate.len() / 2;
        let packets = vec![
            tcp(
                [192, 0, 2, 10],
                [198, 51, 100, 20],
                12_345,
                443,
                1,
                &record(22, &hello),
            ),
            tcp(
                [198, 51, 100, 20],
                [192, 0, 2, 10],
                443,
                12_345,
                100,
                &certificate[..split],
            ),
            tcp(
                [198, 51, 100, 20],
                [192, 0, 2, 10],
                443,
                12_345,
                u32::try_from(100 + split).unwrap(),
                &certificate[split..],
            ),
        ];
        let analysis = analyze_capture(&pcap(&packets), RiskPolicy::default(), 2026, None, &[])
            .expect("capture");
        assert_eq!(analysis.sessions().len(), 1);
        let session = &analysis.sessions()[0];
        assert_eq!(session.sni(), Some("fixture.example"));
        assert_eq!(session.version(), None);
        assert_eq!(session.record_version(), Some(0x0303));
        assert_eq!(session.certificates().len(), 1);
        assert_eq!(
            session.certificates()[0].subject_cn(),
            Some("fixture.example")
        );
        assert!(!session.certificates_encrypted());
    }

    #[test]
    fn reports_tls13_encrypted_certificates() {
        let packets = vec![
            tcp(
                [192, 0, 2, 10],
                [198, 51, 100, 20],
                12_345,
                443,
                1,
                &record(22, &client_hello("fixture.example")),
            ),
            tcp(
                [198, 51, 100, 20],
                [192, 0, 2, 10],
                443,
                12_345,
                100,
                &record(22, &server_hello13()),
            ),
        ];
        let analysis = analyze_capture(&pcap(&packets), RiskPolicy::default(), 2026, None, &[])
            .expect("capture");
        assert_eq!(analysis.sessions().len(), 1);
        let session = &analysis.sessions()[0];
        assert_eq!(session.version(), Some(0x0304));
        assert!(session.certificates_encrypted());
        assert!(session.certificates().is_empty());
    }

    #[test]
    fn inventories_dns_and_ssh_banners() {
        let mut query = Vec::new();
        query.extend_from_slice(&0x1234_u16.to_be_bytes());
        query.extend_from_slice(&0x0100_u16.to_be_bytes());
        query.extend_from_slice(&1_u16.to_be_bytes());
        query.extend_from_slice(&[0_u8; 6]);
        for label in ["example", "com"] {
            query.push(u8::try_from(label.len()).unwrap());
            query.extend_from_slice(label.as_bytes());
        }
        query.push(0);
        query.extend_from_slice(&1_u16.to_be_bytes());
        query.extend_from_slice(&1_u16.to_be_bytes());

        let packets = vec![
            udp([192, 0, 2, 10], [192, 0, 2, 53], 40_000, 53, &query),
            tcp(
                [198, 51, 100, 20],
                [192, 0, 2, 10],
                22,
                40_001,
                1,
                b"SSH-2.0-OpenSSH_9.9\r\n",
            ),
        ];
        let analysis = analyze_capture(&pcap(&packets), RiskPolicy::default(), 2026, None, &[])
            .expect("capture");
        assert_eq!(analysis.dns().len(), 1);
        assert_eq!(analysis.dns()[0].qname(), "example.com");
        assert!(!analysis.dns()[0].response());
        assert_eq!(analysis.ssh().len(), 1);
        assert_eq!(analysis.ssh()[0].banner(), "SSH-2.0-OpenSSH_9.9");
    }

    #[test]
    fn rejects_non_capture_input() {
        assert!(analyze_capture(b"not a capture", RiskPolicy::default(), 2026, None, &[]).is_err());
    }
}
