//! Declarative protocol descriptor (PDL) v0.
//!
//! Descriptors are bounded JSON data. The interpreter is a fixed sequence of
//! TCP or UDP send/expect steps with literal prefix/contains matching, optional
//! TLS/STARTTLS, framing, fixed-offset fields, and TLV maps. It has no loops,
//! recursion, file access, dynamic code, or arbitrary response parsing.

use std::io::{ErrorKind, Read, Write};
use std::net::{SocketAddr, UdpSocket};
use std::time::Duration;

use sk3w3r_core::encoding::base64;
use sk3w3r_core::encoding::decode_hex_into;
use sk3w3r_core::encoding::encode_hex_into;

use crate::algorithm_registry::{AlgorithmEntry, AlgorithmRegistry};
use crate::endpoint::{Protocol, Target};
use crate::imports::json::{JsonError, JsonValue, parse};
use crate::net::https;
use crate::net::resolve::{ResolveError, resolve_target};
use crate::net::stream::{Deadline, DeadlineStream, NetError};
use crate::pki::TrustStore;
use crate::probe::{CertificateSummary, summarize_certificate_chain_ders};
use crate::risk::Severity;
use crate::starttls;

/// Maximum descriptor bytes.
pub const MAX_PDL_FILE_BYTES: u64 = 64 * 1024;
/// Maximum steps per descriptor.
pub const MAX_PDL_STEPS: usize = 8;
/// Maximum send payload bytes.
pub const MAX_PDL_SEND_BYTES: usize = 4 * 1024;
/// Maximum bytes read per expect step.
pub const MAX_PDL_STEP_BYTES: usize = 64 * 1024;
/// Maximum total response bytes.
pub const MAX_PDL_RESPONSE_BYTES: usize = 64 * 1024;
/// Maximum extraction fields.
pub const MAX_PDL_FIELDS: usize = 16;
/// Maximum descriptor findings.
pub const MAX_PDL_FINDINGS: usize = 16;

/// PDL failure.
#[derive(Debug)]
#[non_exhaustive]
pub enum PdlError {
    /// Descriptor JSON or values are invalid.
    Json(JsonError),
    /// Descriptor shape or values are invalid.
    Invalid(&'static str),
    /// Network resolution failed.
    Resolve(ResolveError),
    /// Network I/O failed.
    Net(NetError),
    /// An expect step did not match before its byte cap or EOF.
    Expectation,
    /// TLS setup or authentication failed.
    Tls(String),
    /// STARTTLS negotiation failed.
    StartTls(String),
    /// A cap was exceeded.
    LimitExceeded(&'static str),
}

impl std::fmt::Display for PdlError {
    #[inline]
    fn fmt(&self, formatter: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        match self {
            Self::Json(error) => write!(formatter, "PDL JSON error: {error}"),
            Self::Invalid(reason) => write!(formatter, "invalid PDL descriptor: {reason}"),
            Self::Resolve(error) => write!(formatter, "PDL resolution failed: {error}"),
            Self::Net(error) => write!(formatter, "PDL network error: {error}"),
            Self::Expectation => formatter.write_str("PDL expectation was not met"),
            Self::Tls(reason) => write!(formatter, "PDL TLS failed: {reason}"),
            Self::StartTls(reason) => write!(formatter, "PDL STARTTLS failed: {reason}"),
            Self::LimitExceeded(what) => write!(formatter, "{what} limit exceeded"),
        }
    }
}

impl std::error::Error for PdlError {
    #[inline]
    fn source(&self) -> Option<&(dyn std::error::Error + 'static)> {
        match self {
            Self::Json(error) => Some(error),
            Self::Resolve(error) => Some(error),
            Self::Net(error) => Some(error),
            _ => None,
        }
    }
}

impl From<JsonError> for PdlError {
    #[inline]
    fn from(error: JsonError) -> Self {
        Self::Json(error)
    }
}

impl From<ResolveError> for PdlError {
    #[inline]
    fn from(error: ResolveError) -> Self {
        Self::Resolve(error)
    }
}

impl From<NetError> for PdlError {
    #[inline]
    fn from(error: NetError) -> Self {
        Self::Net(error)
    }
}

impl From<std::io::Error> for PdlError {
    #[inline]
    fn from(error: std::io::Error) -> Self {
        Self::Net(NetError::Io(error))
    }
}

/// One literal expect condition.
#[derive(Debug, Clone)]
#[non_exhaustive]
pub struct PdlExpect {
    prefix: Option<Vec<u8>>,
    contains: Option<Vec<u8>>,
    max_bytes: usize,
}

impl PdlExpect {
    /// Returns the prefix condition.
    #[inline]
    #[must_use]
    pub fn prefix(&self) -> Option<&[u8]> {
        self.prefix.as_deref()
    }

    /// Returns the contains condition.
    #[inline]
    #[must_use]
    pub fn contains(&self) -> Option<&[u8]> {
        self.contains.as_deref()
    }

    /// Returns the read cap.
    #[inline]
    #[must_use]
    pub const fn max_bytes(&self) -> usize {
        self.max_bytes
    }
}

/// One interpreter step.
#[derive(Debug, Clone)]
#[non_exhaustive]
pub struct PdlStep {
    send: Option<Vec<u8>>,
    expect: Option<PdlExpect>,
    state: Option<String>,
    on_match: Option<String>,
    on_mismatch: Option<String>,
}

impl PdlStep {
    /// Returns the bytes to send.
    #[inline]
    #[must_use]
    pub fn send(&self) -> Option<&[u8]> {
        self.send.as_deref()
    }

    /// Returns the expect condition.
    #[inline]
    #[must_use]
    pub const fn expect(&self) -> Option<&PdlExpect> {
        self.expect.as_ref()
    }

    /// Returns the state name.
    #[inline]
    #[must_use]
    pub fn state(&self) -> Option<&str> {
        self.state.as_deref()
    }

    /// Returns the state to enter after a match.
    #[inline]
    #[must_use]
    pub fn on_match(&self) -> Option<&str> {
        self.on_match.as_deref()
    }

    /// Returns the state to enter after a mismatch.
    #[inline]
    #[must_use]
    pub fn on_mismatch(&self) -> Option<&str> {
        self.on_mismatch.as_deref()
    }
}

/// One extraction field.
#[derive(Debug, Clone)]
#[non_exhaustive]
pub struct PdlExtract {
    name: String,
    kind: PdlFieldKind,
    max_bytes: usize,
}

impl PdlExtract {
    /// Returns the field name.
    #[inline]
    #[must_use]
    pub fn name(&self) -> &str {
        &self.name
    }

    /// Returns the encoding.
    #[inline]
    #[must_use]
    pub const fn kind(&self) -> PdlFieldKind {
        self.kind
    }

    /// Returns the extraction cap.
    #[inline]
    #[must_use]
    pub const fn max_bytes(&self) -> usize {
        self.max_bytes
    }
}

/// Optional TLS protection for a TCP descriptor.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
#[non_exhaustive]
pub enum PdlSecurity {
    /// Direct TLS before the first step.
    Tls,
    /// Protocol-specific STARTTLS upgrade before TLS.
    StartTls(Protocol),
}

impl PdlSecurity {
    /// Returns the stable name.
    #[inline]
    #[must_use]
    pub const fn as_str(self) -> &'static str {
        match self {
            Self::Tls => "tls",
            Self::StartTls(_) => "starttls",
        }
    }

    /// Returns the STARTTLS protocol, when applicable.
    #[inline]
    #[must_use]
    pub const fn starttls_protocol(self) -> Option<Protocol> {
        match self {
            Self::Tls => None,
            Self::StartTls(protocol) => Some(protocol),
        }
    }
}

/// Descriptor transport.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
#[non_exhaustive]
pub enum PdlTransport {
    /// Stream-oriented TCP.
    Tcp,
    /// Datagram-oriented UDP.
    Udp,
}

impl PdlTransport {
    /// Returns the stable name.
    #[inline]
    #[must_use]
    pub const fn as_str(self) -> &'static str {
        match self {
            Self::Tcp => "tcp",
            Self::Udp => "udp",
        }
    }
}

/// Extraction encoding.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
#[non_exhaustive]
pub enum PdlFieldKind {
    /// UTF-8 lossy text.
    Text,
    /// Lowercase hexadecimal.
    Hex,
    /// Standard base64.
    Base64,
}

impl PdlFieldKind {
    /// Returns the stable name.
    #[inline]
    #[must_use]
    pub const fn as_str(self) -> &'static str {
        match self {
            Self::Text => "text",
            Self::Hex => "hex",
            Self::Base64 => "base64",
        }
    }
}

/// One descriptor finding rule.
#[derive(Debug, Clone)]
#[non_exhaustive]
pub struct PdlFindingRule {
    code: String,
    title: String,
    severity: Severity,
    prefix: Option<Vec<u8>>,
    contains: Option<Vec<u8>>,
    detail: String,
}

impl PdlFindingRule {
    /// Returns the code.
    #[inline]
    #[must_use]
    pub fn code(&self) -> &str {
        &self.code
    }

    /// Returns the title.
    #[inline]
    #[must_use]
    pub fn title(&self) -> &str {
        &self.title
    }

    /// Returns the severity.
    #[inline]
    #[must_use]
    pub const fn severity(&self) -> Severity {
        self.severity
    }

    /// Returns the detail.
    #[inline]
    #[must_use]
    pub fn detail(&self) -> &str {
        &self.detail
    }
}

/// Optional length-prefix framing.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
#[non_exhaustive]
pub struct PdlFraming {
    length_bytes: usize,
    big_endian: bool,
    includes_length: bool,
    max_frame_bytes: usize,
}

impl PdlFraming {
    /// Returns the prefix size in bytes.
    #[inline]
    #[must_use]
    pub const fn length_bytes(&self) -> usize {
        self.length_bytes
    }

    /// Returns `true` for big-endian lengths.
    #[inline]
    #[must_use]
    pub const fn big_endian(&self) -> bool {
        self.big_endian
    }

    /// Returns `true` when the length includes the prefix itself.
    #[inline]
    #[must_use]
    pub const fn includes_length(&self) -> bool {
        self.includes_length
    }

    /// Returns the maximum payload bytes.
    #[inline]
    #[must_use]
    pub const fn max_frame_bytes(&self) -> usize {
        self.max_frame_bytes
    }

    fn encode(&self, payload: &[u8]) -> Result<Vec<u8>, PdlError> {
        if payload.len() > self.max_frame_bytes {
            return Err(PdlError::LimitExceeded("PDL frame"));
        }
        let length = payload
            .len()
            .checked_add(if self.includes_length {
                self.length_bytes
            } else {
                0
            })
            .ok_or(PdlError::LimitExceeded("PDL frame"))?;
        let mut output = Vec::with_capacity(self.length_bytes.saturating_add(payload.len()));
        output.extend_from_slice(&encode_length(length, self.length_bytes, self.big_endian)?);
        output.extend_from_slice(payload);
        Ok(output)
    }

    fn decode_length(&self, prefix: &[u8]) -> Result<usize, PdlError> {
        if prefix.len() != self.length_bytes {
            return Err(PdlError::Invalid("frame prefix"));
        }
        let mut value = 0_usize;
        if self.big_endian {
            for byte in prefix {
                value = value
                    .checked_shl(8)
                    .and_then(|value| value.checked_add(usize::from(*byte)))
                    .ok_or(PdlError::Invalid("frame length"))?;
            }
        } else {
            for (index, byte) in prefix.iter().enumerate() {
                value = value
                    .checked_add(
                        usize::from(*byte)
                            .checked_shl(u32::try_from(index.saturating_mul(8)).unwrap_or(0))
                            .ok_or(PdlError::Invalid("frame length"))?,
                    )
                    .ok_or(PdlError::Invalid("frame length"))?;
            }
        }
        if self.includes_length {
            value = value
                .checked_sub(self.length_bytes)
                .ok_or(PdlError::Invalid("frame length"))?;
        }
        if value > self.max_frame_bytes {
            return Err(PdlError::LimitExceeded("PDL frame"));
        }
        Ok(value)
    }

    fn decode_datagram<'a>(&self, datagram: &'a [u8]) -> Result<&'a [u8], PdlError> {
        if datagram.len() < self.length_bytes {
            return Err(PdlError::Invalid("frame prefix"));
        }
        let prefix = datagram
            .get(..self.length_bytes)
            .ok_or(PdlError::Invalid("frame prefix"))?;
        let payload_len = self.decode_length(prefix)?;
        let end = self
            .length_bytes
            .checked_add(payload_len)
            .ok_or(PdlError::LimitExceeded("PDL frame"))?;
        if datagram.len() != end {
            return Err(PdlError::Invalid("frame size"));
        }
        datagram
            .get(self.length_bytes..end)
            .ok_or(PdlError::Invalid("frame payload"))
    }
}

/// Optional TLV response map.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
#[non_exhaustive]
pub struct PdlTlv {
    tag_bytes: usize,
    length_bytes: usize,
    big_endian: bool,
    includes_length: bool,
    max_fields: usize,
    max_value_bytes: usize,
}

impl PdlTlv {
    /// Returns the tag width.
    #[inline]
    #[must_use]
    pub const fn tag_bytes(&self) -> usize {
        self.tag_bytes
    }

    /// Returns the length width.
    #[inline]
    #[must_use]
    pub const fn length_bytes(&self) -> usize {
        self.length_bytes
    }

    /// Returns `true` for big-endian tag/length values.
    #[inline]
    #[must_use]
    pub const fn big_endian(&self) -> bool {
        self.big_endian
    }

    /// Returns `true` when the length includes tag and length bytes.
    #[inline]
    #[must_use]
    pub const fn includes_length(&self) -> bool {
        self.includes_length
    }

    /// Returns the TLV field cap.
    #[inline]
    #[must_use]
    pub const fn max_fields(&self) -> usize {
        self.max_fields
    }

    /// Returns the value cap.
    #[inline]
    #[must_use]
    pub const fn max_value_bytes(&self) -> usize {
        self.max_value_bytes
    }
}

/// One fixed-offset response field.
#[derive(Debug, Clone)]
#[non_exhaustive]
pub struct PdlFieldMap {
    name: String,
    offset: usize,
    length: usize,
    kind: PdlFieldKind,
}

impl PdlFieldMap {
    /// Returns the field name.
    #[inline]
    #[must_use]
    pub fn name(&self) -> &str {
        &self.name
    }

    /// Returns the fixed offset.
    #[inline]
    #[must_use]
    pub const fn offset(&self) -> usize {
        self.offset
    }

    /// Returns the field length.
    #[inline]
    #[must_use]
    pub const fn length(&self) -> usize {
        self.length
    }

    /// Returns the field encoding.
    #[inline]
    #[must_use]
    pub const fn kind(&self) -> PdlFieldKind {
        self.kind
    }
}

/// One parsed TLV field.
#[derive(Debug)]
#[non_exhaustive]
pub struct PdlTlvField {
    tag: u32,
    length: usize,
    value: String,
}

impl PdlTlvField {
    /// Returns the tag.
    #[inline]
    #[must_use]
    pub const fn tag(&self) -> u32 {
        self.tag
    }

    /// Returns the declared length.
    #[inline]
    #[must_use]
    pub const fn length(&self) -> usize {
        self.length
    }

    /// Returns the hexadecimal value.
    #[inline]
    #[must_use]
    pub fn value(&self) -> &str {
        &self.value
    }
}

/// Parsed PDL descriptor.
#[derive(Debug, Clone)]
#[non_exhaustive]
pub struct PdlDescriptor {
    id: String,
    name: String,
    description: Option<String>,
    transport: PdlTransport,
    framing: Option<PdlFraming>,
    security: Option<PdlSecurity>,
    tlv: Option<PdlTlv>,
    field_maps: Vec<PdlFieldMap>,
    algorithms: Vec<AlgorithmEntry>,
    certificates: bool,
    read_all: bool,
    initial_state: Option<String>,
    max_transitions: usize,
    default_port: Option<u16>,
    steps: Vec<PdlStep>,
    extracts: Vec<PdlExtract>,
    finding_rules: Vec<PdlFindingRule>,
}

impl PdlDescriptor {
    /// Parses one descriptor.
    ///
    /// # Errors
    ///
    /// Returns [`PdlError`] for invalid JSON, unsupported transport, malformed
    /// steps, or cap violations.
    #[inline]
    #[must_use = "the result must be handled"]
    pub fn parse(data: &[u8]) -> Result<Self, PdlError> {
        if data.len() > usize::try_from(MAX_PDL_FILE_BYTES).unwrap_or(usize::MAX) {
            return Err(PdlError::LimitExceeded("PDL file"));
        }
        let document = parse(data)?;
        Self::parse_value(&document)
    }

    /// Parses one descriptor from an already-parsed JSON value.
    ///
    /// # Errors
    ///
    /// Returns [`PdlError`] for invalid fields or cap violations.
    #[inline]
    #[must_use = "the result must be handled"]
    pub fn parse_value(document: &JsonValue) -> Result<Self, PdlError> {
        let id = required_string(document, "id")?;
        if id.is_empty() || id.len() > 128 {
            return Err(PdlError::Invalid("id"));
        }
        let transport = match document
            .get("transport")
            .and_then(JsonValue::as_str)
            .unwrap_or("tcp")
        {
            value if value.eq_ignore_ascii_case("tcp") => PdlTransport::Tcp,
            value if value.eq_ignore_ascii_case("udp") => PdlTransport::Udp,
            _ => return Err(PdlError::Invalid("transport")),
        };
        let name = document
            .get("name")
            .and_then(JsonValue::as_str)
            .unwrap_or(&id)
            .to_owned();
        let description = document
            .get("description")
            .and_then(JsonValue::as_str)
            .map(ToOwned::to_owned);
        let framing = parse_framing(document.get("framing"))?;
        let security = parse_security(document)?;
        if security.is_some() && transport != PdlTransport::Tcp {
            return Err(PdlError::Invalid("TLS transport"));
        }
        let tlv = parse_tlv(document.get("tlv"))?;
        let field_maps = parse_field_maps(document.get("fields"))?;
        let algorithms = parse_algorithm_refs(document.get("algorithms"))?;
        let certificates = document
            .get("certificates")
            .map(|value| value.as_bool().ok_or(PdlError::Invalid("certificates")))
            .transpose()?
            .unwrap_or(false);
        let read_all = document
            .get("read_all")
            .map(|value| value.as_bool().ok_or(PdlError::Invalid("read_all")))
            .transpose()?
            .unwrap_or(false);
        let default_port = document
            .get("default_port")
            .and_then(JsonValue::as_u64)
            .map(u16::try_from)
            .transpose()
            .map_err(|_error| PdlError::Invalid("default_port"))?;
        let initial_state = optional_state_name(document, "initial_state")?;
        let max_transitions = document
            .get("max_transitions")
            .map(|value| {
                value
                    .as_u64()
                    .and_then(|value| usize::try_from(value).ok())
                    .ok_or(PdlError::Invalid("max_transitions"))
            })
            .transpose()?
            .unwrap_or(16);
        if !(1..=64).contains(&max_transitions) {
            return Err(PdlError::Invalid("max_transitions"));
        }
        let steps = parse_steps(document.get("steps"))?;
        validate_states(initial_state.as_deref(), &steps)?;
        let extracts = parse_extracts(document.get("extract"))?;
        let finding_rules = parse_findings(document.get("findings"))?;
        Ok(Self {
            id,
            name,
            description,
            transport,
            framing,
            security,
            tlv,
            field_maps,
            algorithms,
            certificates,
            read_all,
            initial_state,
            max_transitions,
            default_port,
            steps,
            extracts,
            finding_rules,
        })
    }

    /// Returns the descriptor identifier.
    #[inline]
    #[must_use]
    pub fn id(&self) -> &str {
        &self.id
    }

    /// Returns the descriptor name.
    #[inline]
    #[must_use]
    pub fn name(&self) -> &str {
        &self.name
    }

    /// Returns the description.
    #[inline]
    #[must_use]
    pub fn description(&self) -> Option<&str> {
        self.description.as_deref()
    }

    /// Returns the transport.
    #[inline]
    #[must_use]
    pub const fn transport(&self) -> PdlTransport {
        self.transport
    }

    /// Returns the optional framing.
    #[inline]
    #[must_use]
    pub const fn framing(&self) -> Option<PdlFraming> {
        self.framing
    }

    /// Returns the optional TLS/STARTTLS protection.
    #[inline]
    #[must_use]
    pub const fn security(&self) -> Option<PdlSecurity> {
        self.security
    }

    /// Returns the TLV response map.
    #[inline]
    #[must_use]
    pub const fn tlv(&self) -> Option<PdlTlv> {
        self.tlv
    }

    /// Returns fixed-offset field maps.
    #[inline]
    #[must_use]
    pub fn field_maps(&self) -> &[PdlFieldMap] {
        &self.field_maps
    }

    /// Returns referenced algorithm registry entries.
    #[inline]
    #[must_use]
    pub fn algorithms(&self) -> &[AlgorithmEntry] {
        &self.algorithms
    }

    /// Returns `true` when DER certificates are extracted from responses.
    #[inline]
    #[must_use]
    pub const fn certificates(&self) -> bool {
        self.certificates
    }

    /// Returns `true` when a matched stream expectation drains to EOF.
    #[inline]
    #[must_use]
    pub const fn read_all(&self) -> bool {
        self.read_all
    }

    /// Returns the initial state name for a state machine.
    #[inline]
    #[must_use]
    pub fn initial_state(&self) -> Option<&str> {
        self.initial_state.as_deref()
    }

    /// Returns the transition cap.
    #[inline]
    #[must_use]
    pub const fn max_transitions(&self) -> usize {
        self.max_transitions
    }

    fn initial_index(&self) -> Option<usize> {
        self.initial_state.as_deref().map_or(
            if self.steps.is_empty() { None } else { Some(0) },
            |initial| {
                self.steps
                    .iter()
                    .position(|step| step.state.as_deref() == Some(initial))
            },
        )
    }

    fn next_step(&self, current: usize, matched: bool) -> Option<usize> {
        if self.initial_state.is_some() {
            let step = self.steps.get(current)?;
            let target = if matched {
                step.on_match.as_deref()
            } else {
                step.on_mismatch.as_deref()
            }?;
            self.steps
                .iter()
                .position(|candidate| candidate.state.as_deref() == Some(target))
        } else {
            current
                .checked_add(1)
                .filter(|next| self.steps.get(*next).is_some())
        }
    }

    /// Returns the default port.
    #[inline]
    #[must_use]
    pub const fn default_port(&self) -> Option<u16> {
        self.default_port
    }

    /// Returns the steps.
    #[inline]
    #[must_use]
    pub fn steps(&self) -> &[PdlStep] {
        &self.steps
    }

    /// Returns extraction fields.
    #[inline]
    #[must_use]
    pub fn extracts(&self) -> &[PdlExtract] {
        &self.extracts
    }

    /// Returns finding rules.
    #[inline]
    #[must_use]
    pub fn finding_rules(&self) -> &[PdlFindingRule] {
        &self.finding_rules
    }
}

fn parse_security(document: &JsonValue) -> Result<Option<PdlSecurity>, PdlError> {
    let tls = match document.get("tls") {
        Some(value) => Some(value.as_bool().ok_or(PdlError::Invalid("tls"))?),
        None => None,
    };
    let starttls = match document.get("starttls") {
        Some(value) => Some(value.as_str().ok_or(PdlError::Invalid("starttls"))?),
        None => None,
    };
    match (tls, starttls) {
        (Some(true), None) => Ok(Some(PdlSecurity::Tls)),
        (None, Some(name)) => {
            let protocol = starttls_protocol(name)?;
            Ok(Some(PdlSecurity::StartTls(protocol)))
        }
        (Some(false) | None, None) => Ok(None),
        _ => Err(PdlError::Invalid("TLS security")),
    }
}

fn starttls_protocol(name: &str) -> Result<Protocol, PdlError> {
    match name.to_ascii_lowercase().as_str() {
        "smtp" => Ok(Protocol::Smtp),
        "postgres" | "postgresql" => Ok(Protocol::Postgres),
        "imap" => Ok(Protocol::Imap),
        "pop3" => Ok(Protocol::Pop3),
        "ftp" => Ok(Protocol::Ftp),
        "ldap" => Ok(Protocol::Ldap),
        "xmpp" => Ok(Protocol::Xmpp),
        "irc" => Ok(Protocol::Irc),
        "nntp" => Ok(Protocol::Nntp),
        "managesieve" => Ok(Protocol::ManageSieve),
        "mssql" => Ok(Protocol::Mssql),
        "mysql" => Ok(Protocol::Mysql),
        "rdp" => Ok(Protocol::Rdp),
        "vnc" => Ok(Protocol::Vnc),
        _ => Err(PdlError::Invalid("starttls protocol")),
    }
}

fn parse_tlv(value: Option<&JsonValue>) -> Result<Option<PdlTlv>, PdlError> {
    let Some(value) = value else {
        return Ok(None);
    };
    let Some(object) = value.as_object() else {
        return Err(PdlError::Invalid("tlv"));
    };
    let mut tag_bytes = 1_usize;
    let mut length_bytes = 2_usize;
    let mut big_endian = true;
    let mut includes_length = false;
    let mut max_fields = 64_usize;
    let mut max_value_bytes = 4_096_usize;
    for (key, value) in object {
        match key.as_str() {
            "tag_bytes" => {
                tag_bytes =
                    usize::try_from(value.as_u64().ok_or(PdlError::Invalid("tlv.tag_bytes"))?)
                        .map_err(|_error| PdlError::Invalid("tlv.tag_bytes"))?;
            }
            "length_bytes" => {
                length_bytes = usize::try_from(
                    value
                        .as_u64()
                        .ok_or(PdlError::Invalid("tlv.length_bytes"))?,
                )
                .map_err(|_error| PdlError::Invalid("tlv.length_bytes"))?;
            }
            "endian" => {
                big_endian = match value.as_str().ok_or(PdlError::Invalid("tlv.endian"))? {
                    value if value.eq_ignore_ascii_case("big") => true,
                    value if value.eq_ignore_ascii_case("little") => false,
                    _ => return Err(PdlError::Invalid("tlv.endian")),
                };
            }
            "includes_length" => {
                includes_length = value
                    .as_bool()
                    .ok_or(PdlError::Invalid("tlv.includes_length"))?;
            }
            "max_fields" => {
                max_fields =
                    usize::try_from(value.as_u64().ok_or(PdlError::Invalid("tlv.max_fields"))?)
                        .map_err(|_error| PdlError::Invalid("tlv.max_fields"))?;
            }
            "max_value_bytes" => {
                max_value_bytes = usize::try_from(
                    value
                        .as_u64()
                        .ok_or(PdlError::Invalid("tlv.max_value_bytes"))?,
                )
                .map_err(|_error| PdlError::Invalid("tlv.max_value_bytes"))?;
            }
            _ => {}
        }
    }
    if !matches!(tag_bytes, 1 | 2 | 4) || !matches!(length_bytes, 1 | 2 | 4) {
        return Err(PdlError::Invalid("tlv width"));
    }
    if max_fields == 0
        || max_fields > 256
        || max_value_bytes == 0
        || max_value_bytes > MAX_PDL_RESPONSE_BYTES
    {
        return Err(PdlError::Invalid("tlv cap"));
    }
    Ok(Some(PdlTlv {
        tag_bytes,
        length_bytes,
        big_endian,
        includes_length,
        max_fields,
        max_value_bytes,
    }))
}

fn parse_algorithm_refs(value: Option<&JsonValue>) -> Result<Vec<AlgorithmEntry>, PdlError> {
    let Some(value) = value else {
        return Ok(Vec::new());
    };
    let Some(array) = value.as_array() else {
        return Err(PdlError::Invalid("algorithms"));
    };
    if array.len() > MAX_PDL_FIELDS {
        return Err(PdlError::LimitExceeded("PDL algorithm"));
    }
    let registry = AlgorithmRegistry::load().map_err(PdlError::Invalid)?;
    let mut entries = Vec::new();
    for value in array {
        let id = value.as_str().ok_or(PdlError::Invalid("algorithms"))?;
        let entry = registry
            .get(id)
            .ok_or(PdlError::Invalid("algorithm reference"))?;
        entries.push(entry.clone());
    }
    Ok(entries)
}

fn parse_field_maps(value: Option<&JsonValue>) -> Result<Vec<PdlFieldMap>, PdlError> {
    let Some(value) = value else {
        return Ok(Vec::new());
    };
    let Some(array) = value.as_array() else {
        return Err(PdlError::Invalid("fields"));
    };
    if array.len() > MAX_PDL_FIELDS {
        return Err(PdlError::LimitExceeded("PDL field map"));
    }
    let mut maps = Vec::new();
    for entry in array {
        let name = required_string(entry, "name")?;
        if name.is_empty() || name.len() > 128 {
            return Err(PdlError::Invalid("fields.name"));
        }
        let offset = usize::try_from(
            entry
                .get("offset")
                .and_then(JsonValue::as_u64)
                .ok_or(PdlError::Invalid("fields.offset"))?,
        )
        .map_err(|_error| PdlError::Invalid("fields.offset"))?;
        let length = usize::try_from(
            entry
                .get("length")
                .and_then(JsonValue::as_u64)
                .ok_or(PdlError::Invalid("fields.length"))?,
        )
        .map_err(|_error| PdlError::Invalid("fields.length"))?;
        if length == 0
            || length > MAX_PDL_RESPONSE_BYTES
            || offset
                .checked_add(length)
                .is_none_or(|end| end > MAX_PDL_RESPONSE_BYTES)
        {
            return Err(PdlError::Invalid("fields range"));
        }
        let kind = match entry
            .get("kind")
            .and_then(JsonValue::as_str)
            .unwrap_or("hex")
        {
            value if value.eq_ignore_ascii_case("text") => PdlFieldKind::Text,
            value if value.eq_ignore_ascii_case("hex") => PdlFieldKind::Hex,
            value if value.eq_ignore_ascii_case("base64") => PdlFieldKind::Base64,
            _ => return Err(PdlError::Invalid("fields.kind")),
        };
        maps.push(PdlFieldMap {
            name,
            offset,
            length,
            kind,
        });
    }
    Ok(maps)
}

fn parse_framing(value: Option<&JsonValue>) -> Result<Option<PdlFraming>, PdlError> {
    let Some(value) = value else {
        return Ok(None);
    };
    let Some(object) = value.as_object() else {
        return Err(PdlError::Invalid("framing"));
    };
    if member(object, "type").and_then(JsonValue::as_str) != Some("length-prefix") {
        return Err(PdlError::Invalid("framing.type"));
    }
    let length_bytes = member(object, "length_bytes")
        .and_then(JsonValue::as_u64)
        .map(usize::try_from)
        .transpose()
        .map_err(|_error| PdlError::Invalid("framing.length_bytes"))?
        .unwrap_or(2);
    if !matches!(length_bytes, 1 | 2 | 4) {
        return Err(PdlError::Invalid("framing.length_bytes"));
    }
    let big_endian = match member(object, "endian")
        .and_then(JsonValue::as_str)
        .unwrap_or("big")
    {
        "big" => true,
        "little" => false,
        _ => return Err(PdlError::Invalid("framing.endian")),
    };
    let includes_length = member(object, "includes_length")
        .and_then(JsonValue::as_bool)
        .unwrap_or(false);
    let max_frame_bytes = member(object, "max_frame_bytes")
        .and_then(JsonValue::as_u64)
        .map(usize::try_from)
        .transpose()
        .map_err(|_error| PdlError::Invalid("framing.max_frame_bytes"))?
        .unwrap_or(MAX_PDL_STEP_BYTES)
        .min(MAX_PDL_RESPONSE_BYTES);
    if max_frame_bytes == 0 {
        return Err(PdlError::Invalid("framing.max_frame_bytes"));
    }
    Ok(Some(PdlFraming {
        length_bytes,
        big_endian,
        includes_length,
        max_frame_bytes,
    }))
}

fn encode_length(
    length: usize,
    length_bytes: usize,
    big_endian: bool,
) -> Result<Vec<u8>, PdlError> {
    let value = u32::try_from(length).map_err(|_error| PdlError::LimitExceeded("PDL frame"))?;
    let bytes = match length_bytes {
        1 => {
            let value =
                u8::try_from(value).map_err(|_error| PdlError::LimitExceeded("PDL frame"))?;
            vec![value]
        }
        2 => {
            let value =
                u16::try_from(value).map_err(|_error| PdlError::LimitExceeded("PDL frame"))?;
            if big_endian {
                value.to_be_bytes().to_vec()
            } else {
                value.to_le_bytes().to_vec()
            }
        }
        4 => {
            if big_endian {
                value.to_be_bytes().to_vec()
            } else {
                value.to_le_bytes().to_vec()
            }
        }
        _ => return Err(PdlError::Invalid("framing.length_bytes")),
    };
    Ok(bytes)
}

fn parse_steps(value: Option<&JsonValue>) -> Result<Vec<PdlStep>, PdlError> {
    let Some(steps) = value.and_then(JsonValue::as_array) else {
        return Err(PdlError::Invalid("steps"));
    };
    if steps.is_empty() || steps.len() > MAX_PDL_STEPS {
        return Err(PdlError::LimitExceeded("PDL step"));
    }
    let mut parsed = Vec::with_capacity(steps.len());
    for step in steps {
        let Some(object) = step.as_object() else {
            return Err(PdlError::Invalid("step"));
        };
        let send = match member(object, "send") {
            Some(value) => Some(parse_bytes(value, MAX_PDL_SEND_BYTES, "send")?),
            None => None,
        };
        let expect = match member(object, "expect").and_then(JsonValue::as_object) {
            Some(expect) => Some(PdlExpect {
                prefix: optional_literal_bytes(expect, "prefix", MAX_PDL_STEP_BYTES)?,
                contains: optional_literal_bytes(expect, "contains", MAX_PDL_STEP_BYTES)?,
                max_bytes: expect
                    .iter()
                    .find(|(name, _value)| name == "max_bytes")
                    .and_then(|(_name, value)| value.as_u64())
                    .map(usize::try_from)
                    .transpose()
                    .map_err(|_error| PdlError::Invalid("expect.max_bytes"))?
                    .unwrap_or(4_096)
                    .min(MAX_PDL_STEP_BYTES),
            }),
            None => None,
        };
        if send.is_none() && expect.is_none() {
            return Err(PdlError::Invalid("empty step"));
        }
        if expect.as_ref().is_some_and(|expect| {
            expect.max_bytes == 0 || (expect.prefix.is_none() && expect.contains.is_none())
        }) {
            return Err(PdlError::Invalid("expect condition"));
        }
        parsed.push(PdlStep {
            send,
            expect,
            state: optional_state_name_value(member(object, "state"))?,
            on_match: optional_state_name_value(member(object, "on_match"))?,
            on_mismatch: optional_state_name_value(member(object, "on_mismatch"))?,
        });
    }
    Ok(parsed)
}

fn optional_state_name(
    document: &JsonValue,
    key: &'static str,
) -> Result<Option<String>, PdlError> {
    optional_state_name_value(document.get(key))
}

fn optional_state_name_value(value: Option<&JsonValue>) -> Result<Option<String>, PdlError> {
    let Some(value) = value else {
        return Ok(None);
    };
    let name = value.as_str().ok_or(PdlError::Invalid("state"))?;
    if name.is_empty()
        || name.len() > 64
        || !name
            .bytes()
            .all(|byte| byte.is_ascii_alphanumeric() || matches!(byte, b'_' | b'-'))
    {
        return Err(PdlError::Invalid("state name"));
    }
    Ok(Some(name.to_owned()))
}

fn validate_states(initial: Option<&str>, steps: &[PdlStep]) -> Result<(), PdlError> {
    let state_mode = initial.is_some()
        || steps.iter().any(|step| {
            step.state.is_some() || step.on_match.is_some() || step.on_mismatch.is_some()
        });
    if !state_mode {
        return Ok(());
    }
    let Some(initial) = initial else {
        return Err(PdlError::Invalid("initial_state required"));
    };
    let mut seen = Vec::new();
    for step in steps {
        let Some(state) = step.state.as_deref() else {
            return Err(PdlError::Invalid("state required"));
        };
        if seen.contains(&state) {
            return Err(PdlError::Invalid("duplicate state"));
        }
        seen.push(state);
    }
    if !seen.contains(&initial) {
        return Err(PdlError::Invalid("initial_state"));
    }
    for step in steps {
        for target in [step.on_match.as_deref(), step.on_mismatch.as_deref()]
            .into_iter()
            .flatten()
        {
            if !seen.contains(&target) {
                return Err(PdlError::Invalid("transition target"));
            }
        }
    }
    Ok(())
}

fn parse_extracts(value: Option<&JsonValue>) -> Result<Vec<PdlExtract>, PdlError> {
    let Some(values) = value.and_then(JsonValue::as_array) else {
        return Ok(Vec::new());
    };
    if values.len() > MAX_PDL_FIELDS {
        return Err(PdlError::LimitExceeded("PDL extract"));
    }
    let mut extracts = Vec::new();
    for value in values {
        let Some(object) = value.as_object() else {
            return Err(PdlError::Invalid("extract"));
        };
        let name = member(object, "name")
            .and_then(JsonValue::as_str)
            .ok_or(PdlError::Invalid("extract.name"))?;
        if name.is_empty() || name.len() > 64 {
            return Err(PdlError::Invalid("extract.name"));
        }
        let kind = match member(object, "kind")
            .and_then(JsonValue::as_str)
            .unwrap_or("text")
        {
            "text" => PdlFieldKind::Text,
            "hex" => PdlFieldKind::Hex,
            "base64" => PdlFieldKind::Base64,
            _ => return Err(PdlError::Invalid("extract.kind")),
        };
        let max_bytes = member(object, "max_bytes")
            .and_then(JsonValue::as_u64)
            .map(usize::try_from)
            .transpose()
            .map_err(|_error| PdlError::Invalid("extract.max_bytes"))?
            .unwrap_or(256)
            .min(MAX_PDL_RESPONSE_BYTES);
        extracts.push(PdlExtract {
            name: name.to_owned(),
            kind,
            max_bytes,
        });
    }
    Ok(extracts)
}

fn parse_findings(value: Option<&JsonValue>) -> Result<Vec<PdlFindingRule>, PdlError> {
    let Some(values) = value.and_then(JsonValue::as_array) else {
        return Ok(Vec::new());
    };
    if values.len() > MAX_PDL_FINDINGS {
        return Err(PdlError::LimitExceeded("PDL finding"));
    }
    let mut findings = Vec::new();
    for value in values {
        let Some(object) = value.as_object() else {
            return Err(PdlError::Invalid("finding"));
        };
        let code = member(object, "code")
            .and_then(JsonValue::as_str)
            .ok_or(PdlError::Invalid("finding.code"))?;
        let title = member(object, "title")
            .and_then(JsonValue::as_str)
            .unwrap_or(code);
        let severity = match member(object, "severity")
            .and_then(JsonValue::as_str)
            .unwrap_or("medium")
        {
            "critical" => Severity::Critical,
            "high" => Severity::High,
            "medium" => Severity::Medium,
            "low" => Severity::Low,
            "info" => Severity::Info,
            _ => return Err(PdlError::Invalid("finding.severity")),
        };
        let when = member(object, "when").and_then(JsonValue::as_object);
        let prefix = when.map_or(Ok(None), |when| {
            optional_literal_bytes(when, "prefix", MAX_PDL_RESPONSE_BYTES)
        })?;
        let contains = when.map_or(Ok(None), |when| {
            optional_literal_bytes(when, "contains", MAX_PDL_RESPONSE_BYTES)
        })?;
        let detail = member(object, "detail")
            .and_then(JsonValue::as_str)
            .unwrap_or("descriptor finding matched")
            .to_owned();
        findings.push(PdlFindingRule {
            code: code.to_owned(),
            title: title.to_owned(),
            severity,
            prefix,
            contains,
            detail,
        });
    }
    Ok(findings)
}

fn parse_bytes(value: &JsonValue, max: usize, field: &'static str) -> Result<Vec<u8>, PdlError> {
    let Some(object) = value.as_object() else {
        return Err(PdlError::Invalid(field));
    };
    let text = member(object, "text").and_then(JsonValue::as_str);
    let hex = member(object, "hex").and_then(JsonValue::as_str);
    match (text, hex) {
        (Some(text), None) => {
            if text.len() > max {
                return Err(PdlError::LimitExceeded(field));
            }
            Ok(text.as_bytes().to_vec())
        }
        (None, Some(hex)) => {
            if hex.len() > max.saturating_mul(2) {
                return Err(PdlError::LimitExceeded(field));
            }
            let mut output = vec![0_u8; hex.len().saturating_add(1) / 2];
            let length = decode_hex_into(hex.as_bytes(), &mut output)
                .map_err(|_error| PdlError::Invalid("hex"))?;
            output.truncate(length);
            Ok(output)
        }
        _ => Err(PdlError::Invalid(field)),
    }
}

fn optional_literal_bytes(
    object: &[(String, JsonValue)],
    key: &str,
    max: usize,
) -> Result<Option<Vec<u8>>, PdlError> {
    let Some(value) = member(object, key) else {
        return Ok(None);
    };
    let text = value.as_str().ok_or(PdlError::Invalid("expect"))?;
    if text.len() > max {
        return Err(PdlError::LimitExceeded("PDL expect"));
    }
    Ok(Some(text.as_bytes().to_vec()))
}

fn required_string(document: &JsonValue, key: &'static str) -> Result<String, PdlError> {
    document
        .get(key)
        .and_then(JsonValue::as_str)
        .map(ToOwned::to_owned)
        .ok_or(PdlError::Invalid(key))
}

fn member<'a>(object: &'a [(String, JsonValue)], key: &str) -> Option<&'a JsonValue> {
    object
        .iter()
        .find(|(name, _value)| name == key)
        .map(|(_name, value)| value)
}

/// One extracted field.
#[derive(Debug, Clone, PartialEq, Eq)]
#[non_exhaustive]
pub struct PdlField {
    name: String,
    kind: PdlFieldKind,
    value: String,
}

impl PdlField {
    /// Returns the field name.
    #[inline]
    #[must_use]
    pub fn name(&self) -> &str {
        &self.name
    }

    /// Returns the encoding.
    #[inline]
    #[must_use]
    pub const fn kind(&self) -> PdlFieldKind {
        self.kind
    }

    /// Returns the value.
    #[inline]
    #[must_use]
    pub fn value(&self) -> &str {
        &self.value
    }
}

/// One certificate extracted from a probe response.
#[derive(Debug, Clone, PartialEq, Eq)]
#[non_exhaustive]
pub struct PdlCertificate {
    der_len: usize,
    subject_cn: Option<String>,
    issuer_cn: Option<String>,
    not_before: Option<String>,
    not_after: Option<String>,
    spki_algorithm: Option<String>,
    spki_key_bits: Option<usize>,
    signature_algorithm: Option<String>,
}

impl PdlCertificate {
    /// Returns the DER length.
    #[inline]
    #[must_use]
    pub const fn der_len(&self) -> usize {
        self.der_len
    }

    /// Returns the subject common name.
    #[inline]
    #[must_use]
    pub fn subject_cn(&self) -> Option<&str> {
        self.subject_cn.as_deref()
    }

    /// Returns the issuer common name.
    #[inline]
    #[must_use]
    pub fn issuer_cn(&self) -> Option<&str> {
        self.issuer_cn.as_deref()
    }

    /// Returns the not-before value.
    #[inline]
    #[must_use]
    pub fn not_before(&self) -> Option<&str> {
        self.not_before.as_deref()
    }

    /// Returns the not-after value.
    #[inline]
    #[must_use]
    pub fn not_after(&self) -> Option<&str> {
        self.not_after.as_deref()
    }

    /// Returns the public-key algorithm.
    #[inline]
    #[must_use]
    pub fn spki_algorithm(&self) -> Option<&str> {
        self.spki_algorithm.as_deref()
    }

    /// Returns the public-key size.
    #[inline]
    #[must_use]
    pub const fn spki_key_bits(&self) -> Option<usize> {
        self.spki_key_bits
    }

    /// Returns the signature algorithm.
    #[inline]
    #[must_use]
    pub fn signature_algorithm(&self) -> Option<&str> {
        self.signature_algorithm.as_deref()
    }
}

fn certificate_summary(summary: &CertificateSummary) -> PdlCertificate {
    PdlCertificate {
        der_len: summary.der_len(),
        subject_cn: summary.subject_cn().map(ToOwned::to_owned),
        issuer_cn: summary.issuer_cn().map(ToOwned::to_owned),
        not_before: summary.not_before_raw().map(ToOwned::to_owned),
        not_after: summary.not_after_raw().map(ToOwned::to_owned),
        spki_algorithm: summary.spki_algorithm().map(ToOwned::to_owned),
        spki_key_bits: summary.spki_key_bits(),
        signature_algorithm: summary.signature_algorithm().map(ToOwned::to_owned),
    }
}

/// One runtime finding.
#[derive(Debug, Clone, PartialEq, Eq)]
#[non_exhaustive]
pub struct PdlFinding {
    code: String,
    title: String,
    severity: Severity,
    detail: String,
}

impl PdlFinding {
    /// Returns the code.
    #[inline]
    #[must_use]
    pub fn code(&self) -> &str {
        &self.code
    }

    /// Returns the title.
    #[inline]
    #[must_use]
    pub fn title(&self) -> &str {
        &self.title
    }

    /// Returns the severity.
    #[inline]
    #[must_use]
    pub const fn severity(&self) -> Severity {
        self.severity
    }

    /// Returns the detail.
    #[inline]
    #[must_use]
    pub fn detail(&self) -> &str {
        &self.detail
    }
}

/// Result of one PDL probe.
#[derive(Debug)]
#[non_exhaustive]
pub struct PdlProbeResult {
    target: Target,
    address: SocketAddr,
    steps: usize,
    response_bytes: usize,
    fields: Vec<PdlField>,
    mapped_fields: Vec<PdlField>,
    tlv_fields: Vec<PdlTlvField>,
    certificates: Vec<PdlCertificate>,
    findings: Vec<PdlFinding>,
}

impl PdlProbeResult {
    /// Returns the target.
    #[inline]
    #[must_use]
    pub const fn target(&self) -> &Target {
        &self.target
    }

    /// Returns the connected address.
    #[inline]
    #[must_use]
    pub const fn address(&self) -> SocketAddr {
        self.address
    }

    /// Returns the number of completed steps.
    #[inline]
    #[must_use]
    pub const fn steps(&self) -> usize {
        self.steps
    }

    /// Returns the response byte count.
    #[inline]
    #[must_use]
    pub const fn response_bytes(&self) -> usize {
        self.response_bytes
    }

    /// Returns extracted fields.
    #[inline]
    #[must_use]
    pub fn fields(&self) -> &[PdlField] {
        &self.fields
    }

    /// Returns fixed-offset mapped fields.
    #[inline]
    #[must_use]
    pub fn mapped_fields(&self) -> &[PdlField] {
        &self.mapped_fields
    }

    /// Returns parsed TLV fields.
    #[inline]
    #[must_use]
    pub fn tlv_fields(&self) -> &[PdlTlvField] {
        &self.tlv_fields
    }

    /// Returns extracted certificates.
    #[inline]
    #[must_use]
    pub fn certificates(&self) -> &[PdlCertificate] {
        &self.certificates
    }

    /// Returns runtime findings.
    #[inline]
    #[must_use]
    pub fn findings(&self) -> &[PdlFinding] {
        &self.findings
    }
}

/// Executes one descriptor against one target.
///
/// # Errors
///
/// Returns [`PdlError`] for resolution/connection failures, unmet expect
/// conditions, or cap violations.
#[inline]
#[must_use = "the result must be handled"]
pub fn probe_pdl(
    target: &Target,
    descriptor: &PdlDescriptor,
    allow_private: bool,
    timeout: Duration,
) -> Result<PdlProbeResult, PdlError> {
    if descriptor.security().is_some() {
        return Err(PdlError::Tls(
            "TLS descriptors require a trust store".to_owned(),
        ));
    }
    let addresses = resolve_target(target, allow_private)?;
    let address = *addresses.first().ok_or(PdlError::Invalid("address"))?;
    let deadline = Deadline::after(timeout).ok_or(PdlError::LimitExceeded("deadline"))?;
    match descriptor.transport() {
        PdlTransport::Tcp => probe_tcp(target, descriptor, address, deadline),
        PdlTransport::Udp => probe_udp(target, descriptor, address, deadline),
    }
}

/// Executes one descriptor with optional TLS/STARTTLS protection.
///
/// # Errors
///
/// Returns [`PdlError`] for resolution/connection failures, TLS authentication,
/// STARTTLS negotiation, unmet expectations, or cap violations.
#[inline]
#[allow(clippy::too_many_arguments)]
#[must_use = "the result must be handled"]
pub fn probe_pdl_with_tls(
    target: &Target,
    descriptor: &PdlDescriptor,
    allow_private: bool,
    timeout: Duration,
    trust_store: Option<&TrustStore>,
) -> Result<PdlProbeResult, PdlError> {
    if descriptor.security().is_none() {
        return probe_pdl(target, descriptor, allow_private, timeout);
    }
    let Some(trust_store) = trust_store else {
        return Err(PdlError::Tls("trust store required".to_owned()));
    };
    if descriptor.transport() != PdlTransport::Tcp {
        return Err(PdlError::Invalid("TLS transport"));
    }
    let addresses = resolve_target(target, allow_private)?;
    let address = *addresses.first().ok_or(PdlError::Invalid("address"))?;
    let deadline = Deadline::after(timeout).ok_or(PdlError::LimitExceeded("deadline"))?;
    probe_tcp_tls(target, descriptor, address, deadline, trust_store)
}

fn probe_tcp_tls(
    target: &Target,
    descriptor: &PdlDescriptor,
    address: SocketAddr,
    deadline: Deadline,
    trust_store: &TrustStore,
) -> Result<PdlProbeResult, PdlError> {
    let mut stream = DeadlineStream::connect(address, deadline)?;
    if let Some(security) = descriptor.security() {
        if let Some(protocol) = security.starttls_protocol() {
            starttls::upgrade_with_host(&mut stream, protocol, Some(target.host()))
                .map_err(|error| PdlError::StartTls(error.to_string()))?;
        }
    } else {
        return Err(PdlError::Invalid("TLS security"));
    }
    let mut session = https::tls13_session_alpn(&mut stream, target.host(), trust_store, &[])
        .map_err(|error| PdlError::Tls(error.to_string()))?;
    let (response, completed) = run_stream_steps(&mut session, descriptor)?;
    finish_probe(target, address, completed, &response, descriptor)
}

fn probe_tcp(
    target: &Target,
    descriptor: &PdlDescriptor,
    address: SocketAddr,
    deadline: Deadline,
) -> Result<PdlProbeResult, PdlError> {
    let mut stream = DeadlineStream::connect(address, deadline)?;
    let (response, completed) = run_stream_steps(&mut stream, descriptor)?;
    finish_probe(target, address, completed, &response, descriptor)
}

fn run_stream_steps<S: Read + Write>(
    stream: &mut S,
    descriptor: &PdlDescriptor,
) -> Result<(Vec<u8>, usize), PdlError> {
    let mut response = Vec::new();
    let mut completed = 0_usize;
    let mut index = descriptor
        .initial_index()
        .ok_or(PdlError::Invalid("state"))?;
    loop {
        if descriptor.initial_state().is_some() && completed >= descriptor.max_transitions() {
            return Err(PdlError::LimitExceeded("PDL transition"));
        }
        let Some(step) = descriptor.steps.get(index) else {
            break;
        };
        let matched = run_stream_step(stream, descriptor, step, &mut response)?;
        completed = completed.saturating_add(1);
        match descriptor.next_step(index, matched) {
            Some(next) => index = next,
            None if matched => break,
            None => return Err(PdlError::Expectation),
        }
    }
    Ok((response, completed))
}

fn run_stream_step<S: Read + Write>(
    stream: &mut S,
    descriptor: &PdlDescriptor,
    step: &PdlStep,
    response: &mut Vec<u8>,
) -> Result<bool, PdlError> {
    if let Some(framing) = descriptor.framing() {
        if let Some(send) = step.send() {
            let frame = framing.encode(send)?;
            stream.write_all(&frame)?;
            stream.flush()?;
        }
        let Some(expect) = step.expect() else {
            return Ok(true);
        };
        let frame = read_tcp_frame(stream, framing)?;
        append_frame(response, &frame)?;
        let matched = expectation_matches(response, expect);
        if matched && descriptor.read_all() {
            drain_stream(stream, response)?;
        }
        return Ok(matched);
    }
    if let Some(send) = step.send() {
        stream.write_all(send)?;
        stream.flush()?;
    }
    let Some(expect) = step.expect() else {
        return Ok(true);
    };
    let mut chunk = [0_u8; 512];
    while response.len() < MAX_PDL_RESPONSE_BYTES {
        let count = stream.read(&mut chunk)?;
        if count == 0 {
            break;
        }
        let end = response
            .len()
            .checked_add(count)
            .ok_or(PdlError::LimitExceeded("response"))?;
        if end > MAX_PDL_RESPONSE_BYTES {
            return Err(PdlError::LimitExceeded("PDL response"));
        }
        response.extend_from_slice(chunk.get(..count).ok_or(PdlError::Invalid("read"))?);
        if expectation_matches(response, expect) {
            if descriptor.read_all() {
                drain_stream(stream, response)?;
            }
            return Ok(true);
        }
        if response.len() >= expect.max_bytes() {
            break;
        }
    }
    Ok(false)
}

fn drain_stream<S: Read>(stream: &mut S, response: &mut Vec<u8>) -> Result<(), PdlError> {
    let mut chunk = [0_u8; 512];
    loop {
        match stream.read(&mut chunk) {
            Ok(0) => break,
            Ok(count) => {
                let end = response
                    .len()
                    .checked_add(count)
                    .ok_or(PdlError::LimitExceeded("response"))?;
                if end > MAX_PDL_RESPONSE_BYTES {
                    return Err(PdlError::LimitExceeded("PDL response"));
                }
                response.extend_from_slice(chunk.get(..count).ok_or(PdlError::Invalid("read"))?);
            }
            Err(error) if matches!(error.kind(), ErrorKind::WouldBlock | ErrorKind::TimedOut) => {
                break;
            }
            Err(error) => return Err(PdlError::from(error)),
        }
    }
    Ok(())
}

fn read_tcp_frame<R: Read>(stream: &mut R, framing: PdlFraming) -> Result<Vec<u8>, PdlError> {
    let mut prefix = [0_u8; 4];
    let prefix_slice = prefix
        .get_mut(..framing.length_bytes())
        .ok_or(PdlError::Invalid("frame prefix"))?;
    stream.read_exact(prefix_slice)?;
    let payload_len = framing.decode_length(prefix_slice)?;
    let mut payload = vec![0_u8; payload_len];
    stream.read_exact(&mut payload)?;
    Ok(payload)
}

fn append_frame(response: &mut Vec<u8>, frame: &[u8]) -> Result<(), PdlError> {
    let end = response
        .len()
        .checked_add(frame.len())
        .ok_or(PdlError::LimitExceeded("PDL response"))?;
    if end > MAX_PDL_RESPONSE_BYTES {
        return Err(PdlError::LimitExceeded("PDL response"));
    }
    response.extend_from_slice(frame);
    Ok(())
}

fn probe_udp(
    target: &Target,
    descriptor: &PdlDescriptor,
    address: SocketAddr,
    deadline: Deadline,
) -> Result<PdlProbeResult, PdlError> {
    let bind = if address.is_ipv4() {
        "0.0.0.0:0"
    } else {
        "[::]:0"
    };
    let socket = UdpSocket::bind(bind)?;
    let (response, completed) = run_udp_steps(&socket, address, descriptor, deadline)?;
    finish_probe(target, address, completed, &response, descriptor)
}

fn run_udp_steps(
    socket: &UdpSocket,
    address: SocketAddr,
    descriptor: &PdlDescriptor,
    deadline: Deadline,
) -> Result<(Vec<u8>, usize), PdlError> {
    let mut response = Vec::new();
    let mut completed = 0_usize;
    let mut index = descriptor
        .initial_index()
        .ok_or(PdlError::Invalid("state"))?;
    loop {
        if descriptor.initial_state().is_some() && completed >= descriptor.max_transitions() {
            return Err(PdlError::LimitExceeded("PDL transition"));
        }
        let Some(step) = descriptor.steps.get(index) else {
            break;
        };
        let matched = run_udp_step(socket, address, descriptor, step, &mut response, deadline)?;
        completed = completed.saturating_add(1);
        match descriptor.next_step(index, matched) {
            Some(next) => index = next,
            None if matched => break,
            None => return Err(PdlError::Expectation),
        }
    }
    Ok((response, completed))
}

fn run_udp_step(
    socket: &UdpSocket,
    address: SocketAddr,
    descriptor: &PdlDescriptor,
    step: &PdlStep,
    response: &mut Vec<u8>,
    deadline: Deadline,
) -> Result<bool, PdlError> {
    let remaining = deadline
        .remaining()
        .ok_or(PdlError::Net(NetError::Deadline))?;
    if remaining.is_zero() {
        return Err(PdlError::Net(NetError::Deadline));
    }
    socket.set_read_timeout(Some(remaining))?;
    socket.set_write_timeout(Some(remaining))?;
    if let Some(framing) = descriptor.framing() {
        if let Some(send) = step.send() {
            let frame = framing.encode(send)?;
            socket.send_to(&frame, address)?;
        }
        let Some(expect) = step.expect() else {
            return Ok(true);
        };
        let frame = read_udp_frame(socket, address, framing, deadline)?;
        append_frame(response, &frame)?;
        return Ok(expectation_matches(response, expect));
    }
    if let Some(send) = step.send() {
        socket.send_to(send, address)?;
    }
    let Some(expect) = step.expect() else {
        return Ok(true);
    };
    while response.len() < MAX_PDL_RESPONSE_BYTES {
        let remaining = deadline
            .remaining()
            .ok_or(PdlError::Net(NetError::Deadline))?;
        if remaining.is_zero() {
            return Err(PdlError::Net(NetError::Deadline));
        }
        socket.set_read_timeout(Some(remaining))?;
        let cap = expect
            .max_bytes()
            .min(MAX_PDL_RESPONSE_BYTES.saturating_sub(response.len()));
        if cap == 0 {
            break;
        }
        let mut datagram = vec![0_u8; cap];
        let (count, peer) = match socket.recv_from(&mut datagram) {
            Ok(value) => value,
            Err(error) if matches!(error.kind(), ErrorKind::WouldBlock | ErrorKind::TimedOut) => {
                break;
            }
            Err(error) => return Err(PdlError::from(error)),
        };
        if peer != address || count == 0 {
            continue;
        }
        response.extend_from_slice(datagram.get(..count).ok_or(PdlError::Invalid("read"))?);
        if expectation_matches(response, expect) {
            return Ok(true);
        }
    }
    Ok(false)
}

fn read_udp_frame(
    socket: &UdpSocket,
    address: SocketAddr,
    framing: PdlFraming,
    deadline: Deadline,
) -> Result<Vec<u8>, PdlError> {
    let cap = framing
        .max_frame_bytes()
        .saturating_add(framing.length_bytes())
        .min(MAX_PDL_RESPONSE_BYTES);
    let mut datagram = vec![0_u8; cap];
    loop {
        let remaining = deadline
            .remaining()
            .ok_or(PdlError::Net(NetError::Deadline))?;
        if remaining.is_zero() {
            return Err(PdlError::Net(NetError::Deadline));
        }
        socket.set_read_timeout(Some(remaining))?;
        let (count, peer) = socket.recv_from(&mut datagram)?;
        if peer != address || count == 0 {
            continue;
        }
        return framing
            .decode_datagram(datagram.get(..count).ok_or(PdlError::Invalid("read"))?)
            .map(<[u8]>::to_vec);
    }
}

#[allow(clippy::too_many_lines)] // Extraction, TLV, and finding rules.
fn finish_probe(
    target: &Target,
    address: SocketAddr,
    completed: usize,
    response: &[u8],
    descriptor: &PdlDescriptor,
) -> Result<PdlProbeResult, PdlError> {
    let mut fields = Vec::new();
    for extract in &descriptor.extracts {
        let limit = response.len().min(extract.max_bytes());
        let slice = response.get(..limit).ok_or(PdlError::Invalid("extract"))?;
        fields.push(PdlField {
            name: extract.name().to_owned(),
            kind: extract.kind(),
            value: encode_field(slice, extract.kind())?,
        });
    }
    let mut mapped_fields = Vec::new();
    let mut short_field = false;
    for map in descriptor.field_maps() {
        let end = map
            .offset()
            .checked_add(map.length())
            .ok_or(PdlError::Invalid("field map"))?;
        let value = response.get(map.offset()..end).map_or_else(
            || {
                short_field = true;
                Ok(String::new())
            },
            |slice| encode_field(slice, map.kind()),
        )?;
        mapped_fields.push(PdlField {
            name: map.name().to_owned(),
            kind: map.kind(),
            value,
        });
    }
    let mut tlv_fields = Vec::new();
    let mut tlv_trailing = false;
    let mut tlv_truncated = false;
    if let Some(tlv) = descriptor.tlv() {
        let header = tlv
            .tag_bytes()
            .checked_add(tlv.length_bytes())
            .ok_or(PdlError::Invalid("tlv"))?;
        let mut position = 0_usize;
        while position < response.len() {
            if tlv_fields.len() >= tlv.max_fields() {
                tlv_truncated = true;
                break;
            }
            let Some(rest) = response.get(position..) else {
                return Err(PdlError::Invalid("tlv"));
            };
            if rest.len() < header {
                tlv_trailing = true;
                break;
            }
            let tag = read_width(rest, 0, tlv.tag_bytes(), tlv.big_endian())?;
            let declared = usize::try_from(read_width(
                rest,
                tlv.tag_bytes(),
                tlv.length_bytes(),
                tlv.big_endian(),
            )?)
            .map_err(|_error| PdlError::Invalid("tlv length"))?;
            let value_length = if tlv.includes_length() {
                declared
                    .checked_sub(header)
                    .ok_or(PdlError::Invalid("tlv length"))?
            } else {
                declared
            };
            if value_length > tlv.max_value_bytes() {
                return Err(PdlError::LimitExceeded("PDL TLV value"));
            }
            let value_start = position
                .checked_add(header)
                .ok_or(PdlError::Invalid("tlv"))?;
            let value_end = value_start
                .checked_add(value_length)
                .ok_or(PdlError::Invalid("tlv"))?;
            let Some(value) = response.get(value_start..value_end) else {
                tlv_trailing = true;
                break;
            };
            tlv_fields.push(PdlTlvField {
                tag,
                length: declared,
                value: encode_field(value, PdlFieldKind::Hex)?,
            });
            position = value_end;
        }
    }
    let certificates = if descriptor.certificates() {
        extract_certificates(response)?
    } else {
        Vec::new()
    };
    let mut findings = Vec::new();
    for certificate in &certificates {
        if certificate.spki_key_bits().is_some_and(|bits| bits < 2_048) {
            findings.push(PdlFinding {
                code: "pdl_certificate_weak_key".to_owned(),
                title: "PDL response certificate has a small key".to_owned(),
                severity: Severity::High,
                detail: "an extracted certificate uses a public key below 2048 bits".to_owned(),
            });
            break;
        }
    }
    for certificate in &certificates {
        if certificate.signature_algorithm().is_some_and(|algorithm| {
            let lower = algorithm.to_ascii_lowercase();
            lower.contains("sha1") || lower.contains("md5")
        }) {
            findings.push(PdlFinding {
                code: "pdl_certificate_legacy_signature".to_owned(),
                title: "PDL response certificate uses a legacy signature".to_owned(),
                severity: Severity::Medium,
                detail: "an extracted certificate uses SHA-1 or MD5".to_owned(),
            });
            break;
        }
    }
    if short_field {
        findings.push(PdlFinding {
            code: "pdl_field_short".to_owned(),
            title: "PDL response was shorter than a field map".to_owned(),
            severity: Severity::Low,
            detail: "one or more fixed-offset fields were empty".to_owned(),
        });
    }
    if tlv_truncated {
        findings.push(PdlFinding {
            code: "pdl_tlv_truncated".to_owned(),
            title: "PDL TLV field cap reached".to_owned(),
            severity: Severity::Low,
            detail: "remaining TLV records were not parsed".to_owned(),
        });
    }
    if tlv_trailing {
        findings.push(PdlFinding {
            code: "pdl_tlv_trailing_data".to_owned(),
            title: "PDL TLV response has incomplete trailing data".to_owned(),
            severity: Severity::Low,
            detail: "a partial tag, length, or value remained".to_owned(),
        });
    }
    for rule in &descriptor.finding_rules {
        let matched = rule
            .prefix
            .as_deref()
            .is_none_or(|prefix| response.starts_with(prefix))
            && rule
                .contains
                .as_deref()
                .is_none_or(|needle| find(response, needle).is_some());
        if matched && (rule.prefix.is_some() || rule.contains.is_some()) {
            findings.push(PdlFinding {
                code: rule.code().to_owned(),
                title: rule.title().to_owned(),
                severity: rule.severity(),
                detail: rule.detail().to_owned(),
            });
        }
    }
    Ok(PdlProbeResult {
        target: target.clone(),
        address,
        steps: completed,
        response_bytes: response.len(),
        fields,
        mapped_fields,
        tlv_fields,
        certificates,
        findings,
    })
}

fn extract_certificates(response: &[u8]) -> Result<Vec<PdlCertificate>, PdlError> {
    let mut certificates = Vec::new();
    let mut offset = 0_usize;
    while offset < response.len() && certificates.len() < 16 {
        if response.get(offset).copied() == Some(0x30) {
            if let Some(total) = der_total_len(response, offset) {
                let end = offset
                    .checked_add(total)
                    .ok_or(PdlError::Invalid("certificate"))?;
                if end <= response.len() {
                    if let Some(slice) = response.get(offset..end) {
                        if let Ok(mut summaries) = summarize_certificate_chain_ders(&[slice]) {
                            if let Some(summary) = summaries.pop() {
                                certificates.push(certificate_summary(&summary));
                                offset = end;
                                continue;
                            }
                        }
                    }
                }
            }
        }
        offset = offset.saturating_add(1);
    }
    Ok(certificates)
}

fn der_total_len(data: &[u8], offset: usize) -> Option<usize> {
    let first = *data.get(offset.checked_add(1)?)?;
    if first < 0x80 {
        return 2_usize.checked_add(usize::from(first));
    }
    let count = usize::from(first & 0x7f);
    if count == 0 || count > 4 {
        return None;
    }
    let mut length = 0_usize;
    for index in 0..count {
        let byte = *data.get(offset.checked_add(2)?.checked_add(index)?)?;
        length = length.checked_mul(256)?.checked_add(usize::from(byte))?;
    }
    2_usize.checked_add(count)?.checked_add(length)
}

fn encode_field(slice: &[u8], kind: PdlFieldKind) -> Result<String, PdlError> {
    match kind {
        PdlFieldKind::Text => Ok(String::from_utf8_lossy(slice).into_owned()),
        PdlFieldKind::Hex => {
            let mut output = vec![0_u8; slice.len().saturating_mul(2).saturating_add(1)];
            let length =
                encode_hex_into(slice, &mut output).map_err(|_error| PdlError::Invalid("hex"))?;
            output.truncate(length);
            String::from_utf8(output).map_err(|_error| PdlError::Invalid("hex"))
        }
        PdlFieldKind::Base64 => {
            let mut output = vec![0_u8; slice.len().saturating_mul(2).saturating_add(4)];
            let length = base64::encode_into(slice, &mut output)
                .map_err(|_error| PdlError::Invalid("base64"))?;
            output.truncate(length);
            String::from_utf8(output).map_err(|_error| PdlError::Invalid("base64"))
        }
    }
}

fn read_width(data: &[u8], offset: usize, width: usize, big_endian: bool) -> Result<u32, PdlError> {
    let bytes = data
        .get(offset..offset.checked_add(width).ok_or(PdlError::Invalid("tlv"))?)
        .ok_or(PdlError::Invalid("tlv"))?;
    let mut value = 0_u32;
    if big_endian {
        for byte in bytes {
            value = value
                .checked_mul(256)
                .and_then(|value| value.checked_add(u32::from(*byte)))
                .ok_or(PdlError::Invalid("tlv"))?;
        }
    } else {
        for (index, byte) in bytes.iter().enumerate() {
            let shift = u32::try_from(index.saturating_mul(8))
                .map_err(|_error| PdlError::Invalid("tlv"))?;
            let part = u32::from(*byte)
                .checked_shl(shift)
                .ok_or(PdlError::Invalid("tlv"))?;
            value = value.checked_add(part).ok_or(PdlError::Invalid("tlv"))?;
        }
    }
    Ok(value)
}

fn expectation_matches(response: &[u8], expect: &PdlExpect) -> bool {
    expect
        .prefix
        .as_deref()
        .is_none_or(|prefix| response.starts_with(prefix))
        && expect
            .contains
            .as_deref()
            .is_none_or(|needle| find(response, needle).is_some())
}

fn find(haystack: &[u8], needle: &[u8]) -> Option<usize> {
    if needle.is_empty() || haystack.len() < needle.len() {
        return None;
    }
    haystack
        .windows(needle.len())
        .position(|window| window == needle)
}

#[cfg(test)]
mod tests {
    #![allow(
        clippy::arithmetic_side_effects,
        clippy::expect_used,
        clippy::indexing_slicing,
        clippy::panic,
        clippy::unwrap_used
    )]

    use super::{PdlDescriptor, PdlError, PdlSecurity, PdlTransport, probe_pdl};
    use crate::endpoint::Target;
    use std::io::{Read, Write};
    use std::net::{TcpListener, UdpSocket};
    use std::thread;
    use std::time::Duration;

    const DESCRIPTOR: &str = r#"{
      "id": "demo",
      "name": "Demo banner",
      "transport": "tcp",
      "default_port": 9000,
      "steps": [
        {"send": {"text": "HELLO\r\n"},
         "expect": {"prefix": "OK", "max_bytes": 128}}
      ],
      "extract": [{"name": "banner", "kind": "text", "max_bytes": 64}],
      "findings": [{"code": "demo_weak", "severity": "medium",
                    "when": {"contains": "WEAK"}, "detail": "weak demo banner"}]
    }"#;

    #[test]
    fn parses_and_executes_against_local_server() {
        let listener = TcpListener::bind("127.0.0.1:0").expect("listener");
        let address = listener.local_addr().expect("address");
        let server = thread::spawn(move || {
            let (mut stream, _peer) = listener.accept().expect("accept");
            let mut request = [0_u8; 7];
            stream.read_exact(&mut request).expect("request");
            assert_eq!(&request, b"HELLO\r\n");
            stream.write_all(b"OK WEAK banner").expect("response");
        });
        let descriptor = PdlDescriptor::parse(DESCRIPTOR.as_bytes()).expect("descriptor");
        let target = Target::parse(&format!("127.0.0.1:{}", address.port())).expect("target");
        let result = probe_pdl(&target, &descriptor, true, Duration::from_secs(2)).expect("probe");
        assert_eq!(result.steps(), 1);
        assert_eq!(result.fields()[0].name(), "banner");
        assert!(result.fields()[0].value().contains("WEAK"));
        assert_eq!(result.findings()[0].code(), "demo_weak");
        server.join().expect("server");
    }

    #[test]
    fn executes_udp_descriptor_against_local_server() {
        let server = UdpSocket::bind("127.0.0.1:0").expect("udp server");
        let address = server.local_addr().expect("address");
        let server_thread = thread::spawn(move || {
            let mut request = [0_u8; 64];
            let (count, peer) = server.recv_from(&mut request).expect("request");
            assert_eq!(&request[..count], b"PING");
            server.send_to(b"PONG WEAK", peer).expect("response");
        });
        let descriptor = PdlDescriptor::parse(
            br#"{
              "id": "udp-demo",
              "transport": "udp",
              "steps": [{"send": {"text": "PING"},
                         "expect": {"prefix": "PONG", "max_bytes": 64}}],
              "extract": [{"name": "banner", "kind": "text", "max_bytes": 32}],
              "findings": [{"code": "udp_weak", "severity": "medium",
                            "when": {"contains": "WEAK"}, "detail": "weak UDP banner"}]
            }"#,
        )
        .expect("descriptor");
        assert_eq!(descriptor.transport(), PdlTransport::Udp);
        let target = Target::parse(&format!("127.0.0.1:{}", address.port())).expect("target");
        let result = probe_pdl(&target, &descriptor, true, Duration::from_secs(2)).expect("probe");
        assert_eq!(result.steps(), 1);
        assert_eq!(result.fields()[0].value(), "PONG WEAK");
        assert_eq!(result.findings()[0].code(), "udp_weak");
        server_thread.join().expect("server");
    }

    #[test]
    fn executes_length_prefixed_tcp_descriptor() {
        let listener = TcpListener::bind("127.0.0.1:0").expect("listener");
        let address = listener.local_addr().expect("address");
        let server = thread::spawn(move || {
            let (mut stream, _peer) = listener.accept().expect("accept");
            let mut prefix = [0_u8; 2];
            stream.read_exact(&mut prefix).expect("prefix");
            let length = usize::from(u16::from_be_bytes(prefix));
            let mut request = vec![0_u8; length];
            stream.read_exact(&mut request).expect("request");
            assert_eq!(request, b"PING");
            let payload = b"PONG!";
            stream
                .write_all(&u16::try_from(payload.len()).expect("len").to_be_bytes())
                .expect("prefix");
            stream.write_all(payload).expect("payload");
        });
        let descriptor = PdlDescriptor::parse(
            br#"{
              "id": "framed",
              "framing": {"type": "length-prefix", "length_bytes": 2, "endian": "big"},
              "steps": [{"send": {"text": "PING"},
                         "expect": {"prefix": "PONG"}}],
              "extract": [{"name": "banner", "kind": "text", "max_bytes": 16}]
            }"#,
        )
        .expect("descriptor");
        assert!(descriptor.framing().is_some());
        let target = Target::parse(&format!("127.0.0.1:{}", address.port())).expect("target");
        let result = probe_pdl(&target, &descriptor, true, Duration::from_secs(2)).expect("probe");
        assert_eq!(result.fields()[0].value(), "PONG!");
        server.join().expect("server");
    }

    #[test]
    fn parses_tls_and_starttls_security() {
        let tls =
            PdlDescriptor::parse(br#"{"id":"t","tls":true,"steps":[{"expect":{"prefix":"x"}}]}"#)
                .expect("tls");
        assert_eq!(tls.security(), Some(PdlSecurity::Tls));
        let starttls = PdlDescriptor::parse(
            br#"{"id":"s","starttls":"smtp","steps":[{"expect":{"prefix":"x"}}]}"#,
        )
        .expect("starttls");
        assert_eq!(
            starttls.security().and_then(PdlSecurity::starttls_protocol),
            Some(crate::endpoint::Protocol::Smtp)
        );
        assert!(
            PdlDescriptor::parse(
                br#"{"id":"u","transport":"udp","tls":true,"steps":[{"expect":{"prefix":"x"}}]}"#
            )
            .is_err()
        );
        assert!(
            PdlDescriptor::parse(
                br#"{"id":"b","tls":true,"starttls":"smtp","steps":[{"expect":{"prefix":"x"}}]}"#
            )
            .is_err()
        );
    }

    #[test]
    fn maps_tlv_fields_and_fixed_offsets() {
        let listener = TcpListener::bind("127.0.0.1:0").expect("listener");
        let address = listener.local_addr().expect("address");
        let server = thread::spawn(move || {
            let (mut stream, _peer) = listener.accept().expect("accept");
            let mut request = [0_u8; 2];
            stream.read_exact(&mut request).expect("request");
            let response = [
                0x01, 0x00, 0x03, b'D', b'N', b'S', 0x02, 0x00, 0x02, b'4', b'2',
            ];
            stream.write_all(&response).expect("response");
        });
        let descriptor = PdlDescriptor::parse(
            br#"{
              "id": "tlv",
              "steps": [{"send": {"text": "AB"}, "expect": {"prefix": "\u0001"}}],
              "fields": [{"name": "tag", "offset": 0, "length": 1, "kind": "hex"}],
              "tlv": {"tag_bytes": 1, "length_bytes": 2, "endian": "big"}
            }"#,
        )
        .expect("descriptor");
        assert!(descriptor.tlv().is_some());
        assert_eq!(descriptor.field_maps().len(), 1);
        let target = Target::parse(&format!("127.0.0.1:{}", address.port())).expect("target");
        let result = probe_pdl(&target, &descriptor, true, Duration::from_secs(2)).expect("probe");
        assert_eq!(result.mapped_fields()[0].value(), "01");
        assert_eq!(result.tlv_fields().len(), 2);
        assert_eq!(result.tlv_fields()[0].tag(), 1);
        assert_eq!(result.tlv_fields()[0].length(), 3);
        assert_eq!(result.tlv_fields()[0].value(), "444e53");
        assert_eq!(result.tlv_fields()[1].tag(), 2);
        assert_eq!(result.tlv_fields()[1].value(), "3432");
        server.join().expect("server");
    }

    #[test]
    fn resolves_algorithm_registry_references() {
        let descriptor = PdlDescriptor::parse(
            br#"{"id":"a","algorithms":["sha1","tls1.3"],"steps":[{"send":{"text":"x"}}]}"#,
        )
        .expect("descriptor");
        assert_eq!(descriptor.algorithms().len(), 2);
        assert_eq!(descriptor.algorithms()[0].id(), "sha1");
        assert_eq!(
            descriptor.algorithms()[0].status(),
            crate::algorithm_registry::AlgorithmStatus::Deprecated
        );
        assert!(
            PdlDescriptor::parse(
                br#"{"id":"a","algorithms":["not-real"],"steps":[{"send":{"text":"x"}}]}"#
            )
            .is_err()
        );
    }

    #[test]
    fn extracts_der_certificates_from_response() {
        let listener = TcpListener::bind("127.0.0.1:0").expect("listener");
        let address = listener.local_addr().expect("address");
        let server = thread::spawn(move || {
            let (mut stream, _peer) = listener.accept().expect("accept");
            stream.write_all(b"CERT").expect("banner");
            stream
                .write_all(include_bytes!("../tests/fixtures/leaf.der"))
                .expect("cert");
        });
        let descriptor = PdlDescriptor::parse(
            br#"{"id":"cert","certificates":true,"read_all":true,"steps":[{"expect":{"prefix":"CERT","max_bytes":8192}}]}"#,
        )
        .expect("descriptor");
        let target = Target::parse(&format!("127.0.0.1:{}", address.port())).expect("target");
        let result = probe_pdl(&target, &descriptor, true, Duration::from_secs(2)).expect("probe");
        assert_eq!(result.certificates().len(), 1);
        assert_eq!(
            result.certificates()[0].subject_cn(),
            Some("fixture.example")
        );
        server.join().expect("server");
    }

    #[test]
    fn executes_bounded_state_transitions() {
        let listener = TcpListener::bind("127.0.0.1:0").expect("listener");
        let address = listener.local_addr().expect("address");
        let server = thread::spawn(move || {
            let (mut stream, _peer) = listener.accept().expect("accept");
            let mut byte = [0_u8; 1];
            stream.read_exact(&mut byte).expect("first");
            assert_eq!(&byte, b"A");
            stream.write_all(b"OK").expect("ok");
            stream.read_exact(&mut byte).expect("second");
            assert_eq!(&byte, b"B");
            stream.write_all(b"DONE").expect("done");
        });
        let descriptor = PdlDescriptor::parse(
            br#"{
              "id":"state",
              "initial_state":"start",
              "max_transitions":4,
              "steps":[
                {"state":"start","send":{"text":"A"},"expect":{"prefix":"OK"},"on_match":"next","on_mismatch":"fallback"},
                {"state":"next","send":{"text":"B"},"expect":{"contains":"DONE"}},
                {"state":"fallback","send":{"text":"C"},"expect":{"prefix":"FAIL"}}
              ],
              "extract":[{"name":"reply","kind":"text","max_bytes":16}]
            }"#,
        )
        .expect("descriptor");
        let target = Target::parse(&format!("127.0.0.1:{}", address.port())).expect("target");
        let result = probe_pdl(&target, &descriptor, true, Duration::from_secs(2)).expect("probe");
        assert_eq!(result.steps(), 2);
        assert_eq!(result.fields()[0].value(), "OKDONE");
        server.join().expect("server");
    }

    #[test]
    fn hostile_descriptor_corpus_never_panics() {
        let base = br#"{
          "id":"fuzz",
          "transport":"tcp",
          "framing":{"type":"length-prefix","length_bytes":2,"endian":"big"},
          "steps":[{"send":{"text":"PING"},"expect":{"prefix":"PONG","max_bytes":128}}],
          "fields":[{"name":"tag","offset":0,"length":1,"kind":"hex"}],
          "tlv":{"tag_bytes":1,"length_bytes":2,"endian":"big"},
          "findings":[{"code":"x","title":"x","severity":"low","when":{"prefix":"P"}}]
        }"#;
        assert!(PdlDescriptor::parse(base).is_ok());
        for cut in 0..base.len() {
            let _ = PdlDescriptor::parse(&base[..cut]);
        }
        let mut state = 0x9e37_79b9_7f4a_7c15_u64;
        for _ in 0..10_000 {
            let mut data = base.to_vec();
            state = state
                .wrapping_mul(6_364_136_223_846_793_005)
                .wrapping_add(1);
            let index = usize::try_from(state & 0xffff).unwrap_or(0) % data.len();
            let value = u8::try_from((state >> 32) & 0xff).unwrap_or(0);
            data[index] ^= value;
            let _ = PdlDescriptor::parse(&data);
        }
    }

    #[test]
    fn rejects_known_hostile_descriptors() {
        let cases: &[&[u8]] = &[
            b"",
            b"{}",
            br#"{"id":"","steps":[{"send":{"text":"x"}}]}"#,
            br#"{"id":"x","transport":"quic","steps":[{"send":{"text":"x"}}]}"#,
            br#"{"id":"x","steps":[]}"#,
            br#"{"id":"x","steps":[{"send":{"text":"x"}}],"framing":{"type":"length-prefix","length_bytes":3}}"#,
            br#"{"id":"x","steps":[{"send":{"text":"x"}}],"tlv":{"tag_bytes":3}}"#,
            br#"{"id":"x","steps":[{"send":{"text":"x"}}],"fields":[{"name":"f","offset":65535,"length":2}]}"#,
            br#"{"id":"x","steps":[{"send":{"text":"x"}}],"fields":[{"name":"f","offset":0,"length":1,"kind":"utf7"}]}"#,
            br#"{"id":"x","steps":[{"send":{"hex":"0"}}]}"#,
            br#"{"id":"x","steps":[{"send":{"text":"a"},"expect":{"prefix":"a"}},{"send":{"text":"b"}},{"send":{"text":"c"}},{"send":{"text":"d"}},{"send":{"text":"e"}},{"send":{"text":"f"}},{"send":{"text":"g"}},{"send":{"text":"h"}},{"send":{"text":"i"}}]}"#,
            br#"{"id":"x","initial_state":"a","steps":[{"send":{"text":"x"}}]}"#,
            br#"{"id":"x","initial_state":"a","steps":[{"state":"a","send":{"text":"x"}},{"state":"a","send":{"text":"y"}}]}"#,
            br#"{"id":"x","initial_state":"a","steps":[{"state":"a","send":{"text":"x"},"on_match":"b"}]}"#,
            br#"{"id":"x","initial_state":"a","max_transitions":0,"steps":[{"state":"a","send":{"text":"x"}}]}"#,
            br#"{"id":"x","algorithms":["not-real"],"steps":[{"send":{"text":"x"}}]}"#,
        ];
        for case in cases {
            assert!(PdlDescriptor::parse(case).is_err(), "{case:?}");
        }
    }

    #[test]
    fn rejects_unsupported_and_malformed_descriptors() {
        assert!(matches!(
            PdlDescriptor::parse(
                br#"{"id":"x","transport":"sctp","steps":[{"send":{"text":"x"}}]}"#
            ),
            Err(PdlError::Invalid("transport"))
        ));
        assert!(PdlDescriptor::parse(br#"{"id":"x","steps":[]}"#).is_err());
        assert!(
            PdlDescriptor::parse(
                br#"{"id":"x","steps":[{"send":{"text":"x"},"expect":{"prefix":"y"}}]}"#
            )
            .is_ok()
        );
    }
}
