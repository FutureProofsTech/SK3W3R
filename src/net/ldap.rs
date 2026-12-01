//! Minimal LDAP v3 client for CRL distribution points.
//!
//! Supports anonymous simple bind, base/one/subtree search, present and
//! equality filters, and extraction of `certificateRevocationList;binary`.
//! `ldap://` uses plain TCP and `ldaps://` uses the reusable TLS 1.2/1.3 session.

use std::io::{Read, Write};
use std::net::Ipv6Addr;

use sk3w3r_core::bytes::Reader;
use sk3w3r_core::error::Error as CoreError;
use sk3w3r_core::x509::der::read_tlv;

use crate::net::https::{self, HttpsError};
use crate::net::proxy::{ProxyConfig, ProxyError};
use crate::net::resolve::{ResolveError, resolve_host};
use crate::net::stream::{Deadline, DeadlineStream, NetError};
use crate::pki::TrustStore;

/// Maximum accepted LDAP URL length.
pub const MAX_LDAP_URL_BYTES: usize = 8 * 1024;
/// Maximum accepted distinguished-name bytes.
pub const MAX_LDAP_DN_BYTES: usize = 4 * 1024;
/// Maximum accepted filter bytes.
pub const MAX_LDAP_FILTER_BYTES: usize = 1024;
/// Maximum accepted LDAP response bytes.
pub const MAX_LDAP_MESSAGE_BYTES: usize = 8 * 1024 * 1024;
const DEFAULT_LDAP_PORT: u16 = 389;
const DEFAULT_LDAPS_PORT: u16 = 636;
const BIND_VERSION: u8 = 3;
const CRL_ATTRIBUTE_NAME: &str = "certificateRevocationList;binary";

/// Errors raised while parsing or fetching an LDAP URL.
#[derive(Debug)]
#[non_exhaustive]
pub enum LdapError {
    /// The URL is malformed or unsupported.
    InvalidUrl,
    /// Only `ldap://` is handled.
    UnsupportedScheme,
    /// DNS resolution or address policy failed.
    Resolve(ResolveError),
    /// TCP setup failed.
    Connect(NetError),
    /// Socket I/O failed.
    Io(std::io::Error),
    /// The deadline expired.
    Deadline,
    /// LDAP/ASN.1 framing was malformed.
    Parse(CoreError),
    /// The server returned a non-success result code.
    Result(u8),
    /// No CRL attribute was returned.
    NoCrl,
    /// A size or count cap was exceeded.
    TooLarge,
    /// LDAPS requires a trust store and a TLS handshake.
    Tls(HttpsError),
    /// Proxy tunneling failed.
    Proxy(ProxyError),
}

impl std::fmt::Display for LdapError {
    #[inline]
    fn fmt(&self, formatter: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        match self {
            Self::InvalidUrl => formatter.write_str("invalid LDAP URL"),
            Self::UnsupportedScheme => formatter.write_str("only ldap URLs are supported"),
            Self::Resolve(error) => write!(formatter, "LDAP resolution failed: {error}"),
            Self::Connect(error) => write!(formatter, "LDAP connection failed: {error}"),
            Self::Io(error) => write!(formatter, "LDAP I/O failed: {error}"),
            Self::Deadline => formatter.write_str("LDAP deadline expired"),
            Self::Parse(error) => write!(formatter, "LDAP parse failed: {error}"),
            Self::Result(code) => write!(formatter, "LDAP result code {code}"),
            Self::NoCrl => formatter.write_str("LDAP entry has no CRL attribute"),
            Self::TooLarge => formatter.write_str("LDAP response exceeds a size cap"),
            Self::Tls(error) => write!(formatter, "LDAPS failed: {error}"),
            Self::Proxy(error) => write!(formatter, "LDAP proxy failed: {error}"),
        }
    }
}

impl std::error::Error for LdapError {
    #[inline]
    fn source(&self) -> Option<&(dyn std::error::Error + 'static)> {
        match self {
            Self::Resolve(error) => Some(error),
            Self::Connect(error) => Some(error),
            Self::Io(error) => Some(error),
            Self::Parse(error) => Some(error),
            Self::Tls(error) => Some(error),
            Self::Proxy(error) => Some(error),
            _ => None,
        }
    }
}

impl From<std::io::Error> for LdapError {
    #[inline]
    fn from(error: std::io::Error) -> Self {
        if matches!(
            error.kind(),
            std::io::ErrorKind::TimedOut | std::io::ErrorKind::WouldBlock
        ) {
            Self::Deadline
        } else {
            Self::Io(error)
        }
    }
}

impl From<HttpsError> for LdapError {
    #[inline]
    fn from(error: HttpsError) -> Self {
        Self::Tls(error)
    }
}

impl From<ProxyError> for LdapError {
    #[inline]
    fn from(error: ProxyError) -> Self {
        Self::Proxy(error)
    }
}

impl From<CoreError> for LdapError {
    #[inline]
    fn from(error: CoreError) -> Self {
        Self::Parse(error)
    }
}

impl From<ResolveError> for LdapError {
    #[inline]
    fn from(error: ResolveError) -> Self {
        Self::Resolve(error)
    }
}

/// Search scope from an LDAP URL.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
#[non_exhaustive]
pub enum LdapScope {
    /// Search only the base object.
    Base,
    /// Search one level below the base.
    One,
    /// Search the whole subtree.
    Sub,
}

impl LdapScope {
    const fn code(self) -> u8 {
        match self {
            Self::Base => 0,
            Self::One => 1,
            Self::Sub => 2,
        }
    }
}

/// Filter forms used by CRL distribution points.
#[derive(Debug, Clone, PartialEq, Eq)]
#[non_exhaustive]
pub enum LdapFilter {
    /// `(attr=*)`
    Present(Vec<u8>),
    /// `(attr=value)`
    Equality(Vec<u8>, Vec<u8>),
}

/// Parsed `ldap://` or `ldaps://` CRL distribution point.
#[derive(Debug, Clone, PartialEq, Eq)]
#[non_exhaustive]
pub struct LdapUrl {
    host: String,
    port: u16,
    dn: String,
    attribute: String,
    scope: LdapScope,
    filter: LdapFilter,
    secure: bool,
}

impl LdapUrl {
    /// Parses an LDAP URL and selects its CRL attribute.
    ///
    /// # Errors
    ///
    /// Returns [`LdapError`] for malformed, oversized, or unsupported URLs.
    #[inline]
    #[must_use = "the result must be handled"]
    pub fn parse(input: &str) -> Result<Self, LdapError> {
        if input.len() > MAX_LDAP_URL_BYTES || input.bytes().any(|b| b <= 0x20 || b == 0x7f) {
            return Err(LdapError::InvalidUrl);
        }
        let (rest, secure) = if input
            .get(..8)
            .is_some_and(|prefix| prefix.eq_ignore_ascii_case("ldaps://"))
        {
            (input.get(8..).ok_or(LdapError::InvalidUrl)?, true)
        } else if input
            .get(..7)
            .is_some_and(|prefix| prefix.eq_ignore_ascii_case("ldap://"))
        {
            (input.get(7..).ok_or(LdapError::InvalidUrl)?, false)
        } else if input.contains("://") {
            return Err(LdapError::UnsupportedScheme);
        } else {
            return Err(LdapError::InvalidUrl);
        };
        let (authority, path) = match rest.find('/') {
            Some(index) => (
                rest.get(..index).ok_or(LdapError::InvalidUrl)?,
                rest.get(index.saturating_add(1)..)
                    .ok_or(LdapError::InvalidUrl)?,
            ),
            None => (rest, ""),
        };
        if authority.is_empty() || authority.contains('@') {
            return Err(LdapError::InvalidUrl);
        }
        let default_port = if secure {
            DEFAULT_LDAPS_PORT
        } else {
            DEFAULT_LDAP_PORT
        };
        let (host, port) = parse_authority(authority, default_port)?;

        let mut components = path.splitn(5, '?');
        let dn = components
            .next()
            .map(percent_decode_text)
            .transpose()?
            .unwrap_or_default();
        if dn.len() > MAX_LDAP_DN_BYTES {
            return Err(LdapError::TooLarge);
        }
        let attributes = components
            .next()
            .map(percent_decode_text)
            .transpose()?
            .unwrap_or_default();
        let attribute = select_attribute(&attributes)?;
        let scope = match components.next().unwrap_or("") {
            "" | "base" | "BASE" => LdapScope::Base,
            "one" | "ONE" => LdapScope::One,
            "sub" | "SUB" => LdapScope::Sub,
            _ => return Err(LdapError::InvalidUrl),
        };
        let filter = match components.next() {
            Some(raw) if !raw.is_empty() => parse_filter(&percent_decode_text(raw)?)?,
            _ => LdapFilter::Present(b"objectClass".to_vec()),
        };
        if components.next().is_some() {
            return Err(LdapError::InvalidUrl);
        }

        Ok(Self {
            host,
            port,
            dn,
            attribute,
            scope,
            filter,
            secure,
        })
    }

    /// Returns the LDAP host.
    #[inline]
    #[must_use]
    pub fn host(&self) -> &str {
        &self.host
    }

    /// Returns `true` for `ldaps://` URLs.
    #[inline]
    #[must_use]
    pub const fn secure(&self) -> bool {
        self.secure
    }

    /// Returns the LDAP port.
    #[inline]
    #[must_use]
    pub const fn port(&self) -> u16 {
        self.port
    }

    /// Returns the base distinguished name.
    #[inline]
    #[must_use]
    pub fn dn(&self) -> &str {
        &self.dn
    }

    /// Returns the selected CRL attribute description.
    #[inline]
    #[must_use]
    pub fn attribute(&self) -> &str {
        &self.attribute
    }
}

/// Fetches `certificateRevocationList;binary` from an LDAP or LDAPS URL.
///
/// # Errors
///
/// Returns [`LdapError`] for resolution, connection, framing, result-code, or
/// size failures, or when the entry has no CRL attribute.
#[inline]
#[must_use = "the result must be handled"]
pub fn fetch_crl(
    url: &LdapUrl,
    trust_store: Option<&TrustStore>,
    proxy: Option<&ProxyConfig>,
    allow_private: bool,
    deadline: Deadline,
) -> Result<Vec<u8>, LdapError> {
    let addresses = resolve_host(&url.host, url.port, allow_private)?;
    let mut last_error = None;
    for address in addresses {
        if deadline.is_expired() {
            return Err(LdapError::Deadline);
        }
        let connect = || {
            proxy.map_or_else(
                || DeadlineStream::connect(address, deadline).map_err(LdapError::Connect),
                |proxy| proxy.tunnel(address, deadline).map_err(LdapError::Proxy),
            )
        };
        let result = match connect() {
            Ok(mut stream) if url.secure() => {
                let Some(trust_store) = trust_store else {
                    return Err(LdapError::Tls(HttpsError::Untrusted));
                };
                match https::tls13_session(&mut stream, &url.host, trust_store) {
                    Ok(mut session) => fetch_over_stream(&mut session, url),
                    Err(HttpsError::Tls12Required | HttpsError::Alert(2, 70)) => match connect() {
                        Ok(mut fallback) => {
                            match crate::net::tls12::tls12_session(
                                &mut fallback,
                                &url.host,
                                trust_store,
                            ) {
                                Ok(mut session) => fetch_over_stream(&mut session, url),
                                Err(error) => Err(LdapError::Tls(error)),
                            }
                        }
                        Err(error) => Err(error),
                    },
                    Err(error) => Err(LdapError::Tls(error)),
                }
            }
            Ok(mut stream) => fetch_over_stream(&mut stream, url),
            Err(error) => Err(error),
        };
        match result {
            Ok(crl) => return Ok(crl),
            Err(error) => last_error = Some(error),
        }
    }
    last_error.map_or(Err(LdapError::Deadline), Err)
}

fn fetch_over_stream(
    stream: &mut (impl Read + Write),
    url: &LdapUrl,
) -> Result<Vec<u8>, LdapError> {
    let mut message_id = 1_u8;

    let bind = bind_request(message_id);
    stream.write_all(&bind)?;
    let bind_response = read_message(&mut *stream)?;
    parse_result(&bind_response, 0x61, message_id)?;

    message_id = message_id.wrapping_add(1);
    let search = search_request(message_id, url);
    stream.write_all(&search)?;

    let mut crl = None;
    loop {
        let message = read_message(&mut *stream)?;
        let (id, op, body) = parse_message(&message)?;
        if id != message_id {
            return Err(LdapError::InvalidUrl);
        }
        match op {
            0x64 => {
                if let Some(value) = parse_search_entry(body, &url.attribute)? {
                    crl = Some(value);
                }
            }
            0x65 => {
                let code = parse_result_body(body)?;
                if code != 0 && code != 4 {
                    return Err(LdapError::Result(code));
                }
                break;
            }
            0x73 => {}
            _ => return Err(LdapError::InvalidUrl),
        }
    }

    crl.ok_or(LdapError::NoCrl)
}

fn bind_request(message_id: u8) -> Vec<u8> {
    let mut bind = Vec::new();
    bind.extend_from_slice(&[0x02, 0x01, BIND_VERSION]);
    bind.extend_from_slice(&octet_string(b""));
    bind.extend_from_slice(&[0x80, 0x00]);
    let op = application(0, &bind);
    message(message_id, &op)
}

fn search_request(message_id: u8, url: &LdapUrl) -> Vec<u8> {
    let mut search = Vec::new();
    search.extend_from_slice(&octet_string(url.dn.as_bytes()));
    search.extend_from_slice(&[0x0a, 0x01, url.scope.code()]);
    search.extend_from_slice(&[0x0a, 0x01, 0]);
    search.extend_from_slice(&[0x02, 0x01, 1]);
    search.extend_from_slice(&[0x02, 0x01, 5]);
    search.extend_from_slice(&[0x01, 0x01, 0]);
    search.extend_from_slice(&encode_filter(&url.filter));
    let mut attributes = Vec::new();
    attributes.extend_from_slice(&octet_string(url.attribute.as_bytes()));
    search.extend_from_slice(&sequence(&attributes));
    message(message_id, &application(3, &search))
}

fn encode_filter(filter: &LdapFilter) -> Vec<u8> {
    match filter {
        LdapFilter::Present(attribute) => context(7, false, attribute),
        LdapFilter::Equality(attribute, value) => {
            let mut content = Vec::new();
            content.extend_from_slice(&octet_string(attribute));
            content.extend_from_slice(&octet_string(value));
            context(3, true, &content)
        }
    }
}

fn parse_filter(raw: &str) -> Result<LdapFilter, LdapError> {
    if raw.len() > MAX_LDAP_FILTER_BYTES {
        return Err(LdapError::TooLarge);
    }
    let inner = raw
        .strip_prefix('(')
        .and_then(|value| value.strip_suffix(')'))
        .unwrap_or(raw);
    let (attribute, value) = inner.split_once('=').ok_or(LdapError::InvalidUrl)?;
    if attribute.is_empty()
        || !attribute
            .bytes()
            .all(|b| b.is_ascii_alphanumeric() || b == b'-' || b == b';')
    {
        return Err(LdapError::InvalidUrl);
    }
    if value == "*" {
        Ok(LdapFilter::Present(attribute.as_bytes().to_vec()))
    } else if value
        .bytes()
        .any(|b| b == b'*' || b == b'(' || b == b')' || b == b'\\')
    {
        Err(LdapError::InvalidUrl)
    } else {
        Ok(LdapFilter::Equality(
            attribute.as_bytes().to_vec(),
            value.as_bytes().to_vec(),
        ))
    }
}

fn select_attribute(attributes: &str) -> Result<String, LdapError> {
    if attributes.is_empty() {
        return Ok(CRL_ATTRIBUTE_NAME.to_owned());
    }
    for attribute in attributes.split(',') {
        let base = attribute.split(';').next().unwrap_or("");
        if base.eq_ignore_ascii_case("certificateRevocationList") {
            return Ok(attribute.to_owned());
        }
    }
    Err(LdapError::InvalidUrl)
}

/// Performs an LDAP v3 `StartTLS` extended request.
///
/// # Errors
///
/// Returns [`LdapError`] for I/O failures or a non-success LDAP result.
#[inline]
pub(crate) fn starttls(stream: &mut (impl Read + Write)) -> Result<(), LdapError> {
    let oid = b"1.3.6.1.4.1.1466.20037";
    let request = context(0, false, oid);
    let operation = application(23, &request);
    let request = message(1, &operation);
    stream.write_all(&request)?;
    let response = read_message(stream)?;
    parse_result(&response, 0x78, 1)
}

fn message(message_id: u8, op: &[u8]) -> Vec<u8> {
    let mut content = Vec::new();
    content.extend_from_slice(&[0x02, 0x01, message_id]);
    content.extend_from_slice(op);
    sequence(&content)
}

fn parse_message(message: &[u8]) -> Result<(u8, u8, &[u8]), LdapError> {
    let mut reader = Reader::new(message);
    let outer = read_tlv(&mut reader)?;
    if !reader.is_empty() || !outer.tag().is_universal() || outer.tag().number() != 16 {
        return Err(LdapError::InvalidUrl);
    }
    let mut content = Reader::new(outer.value());
    let id = read_tlv(&mut content)?;
    if id.tag().number() != 2 || id.value().len() != 1 {
        return Err(LdapError::InvalidUrl);
    }
    let message_id = *id.value().first().ok_or(LdapError::InvalidUrl)?;
    let op_tlv = read_tlv(&mut content)?;
    if !content.is_empty() {
        return Err(LdapError::InvalidUrl);
    }
    let number = u8::try_from(op_tlv.tag().number()).map_err(|_error| LdapError::InvalidUrl)?;
    let op = if op_tlv.tag().is_universal() {
        number
    } else {
        0x60 | number
    };
    Ok((message_id, op, op_tlv.value()))
}

fn parse_result(message: &[u8], expected_op: u8, expected_id: u8) -> Result<(), LdapError> {
    let (id, op, body) = parse_message(message)?;
    if id != expected_id || op != expected_op {
        return Err(LdapError::InvalidUrl);
    }
    let code = parse_result_body(body)?;
    if code == 0 {
        Ok(())
    } else {
        Err(LdapError::Result(code))
    }
}

fn parse_result_body(body: &[u8]) -> Result<u8, LdapError> {
    let mut reader = Reader::new(body);
    let code = read_tlv(&mut reader)?;
    if code.tag().number() != 10 || code.value().len() != 1 {
        return Err(LdapError::InvalidUrl);
    }
    Ok(*code.value().first().ok_or(LdapError::InvalidUrl)?)
}

fn parse_search_entry(body: &[u8], wanted: &str) -> Result<Option<Vec<u8>>, LdapError> {
    let mut reader = Reader::new(body);
    let _object = read_tlv(&mut reader)?;
    let attributes = read_tlv(&mut reader)?;
    if !reader.is_empty() || !attributes.tag().is_universal() || attributes.tag().number() != 16 {
        return Err(LdapError::InvalidUrl);
    }
    let mut list = Reader::new(attributes.value());
    let mut found = None;
    while !list.is_empty() {
        let attribute = read_tlv(&mut list)?;
        if !attribute.tag().is_universal() || attribute.tag().number() != 16 {
            return Err(LdapError::InvalidUrl);
        }
        let mut fields = Reader::new(attribute.value());
        let name = read_tlv(&mut fields)?;
        let values = read_tlv(&mut fields)?;
        if !fields.is_empty() || name.tag().number() != 4 || values.tag().number() != 17 {
            return Err(LdapError::InvalidUrl);
        }
        if !name.value().eq_ignore_ascii_case(wanted.as_bytes()) {
            continue;
        }
        let mut set = Reader::new(values.value());
        if set.is_empty() {
            continue;
        }
        let value = read_tlv(&mut set)?;
        if value.tag().number() != 4 {
            return Err(LdapError::InvalidUrl);
        }
        if value.value().len() > MAX_LDAP_MESSAGE_BYTES {
            return Err(LdapError::TooLarge);
        }
        found = Some(value.value().to_vec());
    }
    Ok(found)
}

fn read_message(stream: &mut impl Read) -> Result<Vec<u8>, LdapError> {
    let mut tag = [0_u8; 1];
    stream.read_exact(&mut tag)?;
    if tag.first() != Some(&0x30) {
        return Err(LdapError::InvalidUrl);
    }
    let mut first = [0_u8; 1];
    stream.read_exact(&mut first)?;
    let first = first.first().copied().ok_or(LdapError::InvalidUrl)?;
    let length = if first & 0x80 == 0 {
        usize::from(first)
    } else {
        let count = usize::from(first & 0x7f);
        if count == 0 || count > 4 {
            return Err(LdapError::InvalidUrl);
        }
        let mut bytes = [0_u8; 4];
        stream.read_exact(bytes.get_mut(..count).ok_or(LdapError::InvalidUrl)?)?;
        let mut length = 0_usize;
        for &byte in bytes.iter().take(count) {
            length = length
                .checked_mul(256)
                .and_then(|value| value.checked_add(usize::from(byte)))
                .ok_or(LdapError::TooLarge)?;
        }
        length
    };
    if length > MAX_LDAP_MESSAGE_BYTES {
        return Err(LdapError::TooLarge);
    }
    let mut body = vec![0_u8; length];
    stream.read_exact(&mut body)?;
    let mut message = Vec::with_capacity(length.saturating_add(16));
    message.extend_from_slice(&der_length_bytes(length));
    message.extend_from_slice(&body);
    // Reattach the SEQUENCE wrapper expected by `parse_message`.
    let mut framed = Vec::with_capacity(message.len().saturating_add(6));
    framed.extend_from_slice(&[0x30]);
    framed.extend_from_slice(&message);
    Ok(framed)
}

fn der_length_bytes(length: usize) -> Vec<u8> {
    if length < 128 {
        return vec![u8::try_from(length).unwrap_or(0x7f)];
    }
    let bytes = length.to_be_bytes();
    let first = bytes
        .iter()
        .position(|byte| *byte != 0)
        .unwrap_or(bytes.len());
    let count = bytes.len().saturating_sub(first);
    let mut output = Vec::with_capacity(count.saturating_add(1));
    output.push(0x80 | u8::try_from(count).unwrap_or(4));
    if let Some(rest) = bytes.get(first..) {
        output.extend_from_slice(rest);
    }
    output
}

fn sequence(content: &[u8]) -> Vec<u8> {
    der(0x30, content)
}

fn octet_string(content: &[u8]) -> Vec<u8> {
    der(0x04, content)
}

fn application(number: u8, content: &[u8]) -> Vec<u8> {
    der(0x60 | number, content)
}

fn context(number: u8, constructed: bool, content: &[u8]) -> Vec<u8> {
    let tag = if constructed {
        0xa0 | number
    } else {
        0x80 | number
    };
    der(tag, content)
}

fn der(tag: u8, content: &[u8]) -> Vec<u8> {
    let mut output = Vec::with_capacity(content.len().saturating_add(6));
    output.push(tag);
    output.extend_from_slice(&der_length_bytes(content.len()));
    output.extend_from_slice(content);
    output
}

fn parse_authority(authority: &str, default_port: u16) -> Result<(String, u16), LdapError> {
    if let Some(rest) = authority.strip_prefix('[') {
        let end = rest.find(']').ok_or(LdapError::InvalidUrl)?;
        let host = rest.get(..end).ok_or(LdapError::InvalidUrl)?;
        host.parse::<Ipv6Addr>()
            .map_err(|_| LdapError::InvalidUrl)?;
        let after = rest
            .get(end.saturating_add(1)..)
            .ok_or(LdapError::InvalidUrl)?;
        let port = if after.is_empty() {
            default_port
        } else {
            parse_port(after.strip_prefix(':').ok_or(LdapError::InvalidUrl)?)?
        };
        return Ok((host.to_owned(), port));
    }
    if let Some((host, port)) = authority.split_once(':') {
        if host.contains(':') {
            return Err(LdapError::InvalidUrl);
        }
        return Ok((validate_host(host)?, parse_port(port)?));
    }
    Ok((validate_host(authority)?, default_port))
}

fn validate_host(host: &str) -> Result<String, LdapError> {
    if host.is_empty()
        || host.len() > 253
        || !host
            .bytes()
            .all(|b| b.is_ascii_alphanumeric() || matches!(b, b'-' | b'.' | b'_'))
    {
        return Err(LdapError::InvalidUrl);
    }
    Ok(host.to_owned())
}

fn parse_port(value: &str) -> Result<u16, LdapError> {
    if value.is_empty() || !value.bytes().all(|b| b.is_ascii_digit()) {
        return Err(LdapError::InvalidUrl);
    }
    let port: u16 = value.parse().map_err(|_| LdapError::InvalidUrl)?;
    if port == 0 {
        return Err(LdapError::InvalidUrl);
    }
    Ok(port)
}

fn percent_decode_text(value: &str) -> Result<String, LdapError> {
    let bytes = value.as_bytes();
    let mut output = Vec::with_capacity(bytes.len());
    let mut index = 0_usize;
    while index < bytes.len() {
        let byte = *bytes.get(index).ok_or(LdapError::InvalidUrl)?;
        if byte == b'%' {
            let high = *bytes
                .get(index.saturating_add(1))
                .ok_or(LdapError::InvalidUrl)?;
            let low = *bytes
                .get(index.saturating_add(2))
                .ok_or(LdapError::InvalidUrl)?;
            output.push(hex_pair(high, low)?);
            index = index.saturating_add(3);
        } else {
            output.push(byte);
            index = index.saturating_add(1);
        }
    }
    String::from_utf8(output).map_err(|_| LdapError::InvalidUrl)
}

fn hex_pair(high: u8, low: u8) -> Result<u8, LdapError> {
    let high = hex_value(high).ok_or(LdapError::InvalidUrl)?;
    let low = hex_value(low).ok_or(LdapError::InvalidUrl)?;
    high.checked_mul(16)
        .and_then(|value| value.checked_add(low))
        .ok_or(LdapError::InvalidUrl)
}

const fn hex_value(byte: u8) -> Option<u8> {
    match byte {
        b'0'..=b'9' => Some(byte.saturating_sub(b'0')),
        b'a'..=b'f' => Some(byte.saturating_sub(b'a').saturating_add(10)),
        b'A'..=b'F' => Some(byte.saturating_sub(b'A').saturating_add(10)),
        _ => None,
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

    use super::{LdapFilter, LdapScope, LdapUrl, parse_search_entry};

    #[test]
    fn parses_crl_distribution_point_urls() {
        let url = LdapUrl::parse(
            "ldap://ldap.example.com:1389/cn=CA,dc=example,dc=com?certificateRevocationList;binary?base?objectClass=*",
        )
        .expect("url");
        assert_eq!(url.host(), "ldap.example.com");
        assert_eq!(url.port(), 1389);
        assert_eq!(url.dn(), "cn=CA,dc=example,dc=com");
        assert_eq!(url.attribute(), "certificateRevocationList;binary");
        assert_eq!(url.scope, LdapScope::Base);
        assert_eq!(url.filter, LdapFilter::Present(b"objectClass".to_vec()));

        let url =
            LdapUrl::parse("ldap://[::1]/dc%3Dexample?certificateRevocationList").expect("url");
        assert_eq!(url.host(), "::1");
        assert_eq!(url.port(), 389);
        assert_eq!(url.dn(), "dc=example");
    }

    #[test]
    fn extracts_crl_attribute_values() {
        let crl = [0x30, 0x03, 0x0a, 0x01, 0x00];
        let attribute = super::sequence(&concat(&[
            super::octet_string(b"certificateRevocationList;binary"),
            super::der(0x31, &super::octet_string(&crl)),
        ]));
        let body = concat(&[super::octet_string(b"cn=CA"), super::sequence(&attribute)]);
        assert_eq!(
            parse_search_entry(&body, "certificateRevocationList;binary").expect("entry"),
            Some(crl.to_vec())
        );
        assert_eq!(
            parse_search_entry(&body, "caCertificate;binary").expect("entry"),
            None
        );
    }

    fn concat(parts: &[Vec<u8>]) -> Vec<u8> {
        let mut output = Vec::new();
        for part in parts {
            output.extend_from_slice(part);
        }
        output
    }
}
