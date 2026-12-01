//! Minimal, bounded HTTP/1.1 `GET` client for outbound artifact fetches.
//!
//! Only `http://` is supported. Redirects are rejected rather than followed,
//! DNS is resolved once and pinned, and every read respects one absolute
//! deadline. Response headers and bodies are strictly bounded.

use std::io::{self, Read, Write};
use std::net::{Ipv6Addr, SocketAddr};
use std::str;

use crate::mtls::ClientAuth;
use crate::net::https::{self, HttpsError};
use crate::net::proxy::{ProxyConfig, ProxyError, ProxyScheme};
use crate::net::resolve::{ResolveError, resolve_host};
use crate::net::stream::{Deadline, DeadlineStream, NetError};
use crate::pki::TrustStore;

/// Maximum accepted URL length.
pub const MAX_URI_BYTES: usize = 8 * 1024;
/// Maximum accepted request-path length.
pub const MAX_PATH_BYTES: usize = 4 * 1024;
/// Maximum accepted response header bytes.
pub const MAX_HEADER_BYTES: usize = 16 * 1024;
/// Maximum accepted response body bytes.
pub const MAX_BODY_BYTES: usize = 4 * 1024 * 1024;
/// Maximum accepted request body bytes for `POST`.
pub const MAX_REQUEST_BODY_BYTES: usize = 64 * 1024;
const MAX_HEADERS: usize = 64;
const MAX_STATUS_LINE_BYTES: usize = 512;
const MAX_CHUNK_LINE_BYTES: usize = 256;
const DEFAULT_HTTP_PORT: u16 = 80;
const DEFAULT_HTTPS_PORT: u16 = 443;
const USER_AGENT: &str = concat!("sk3w3r/", env!("CARGO_PKG_VERSION"));

/// Protocol-neutral request description used by HTTP/1.1 and HTTP/2.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(crate) struct RequestSpec<'a> {
    /// Request method.
    pub method: &'a str,
    /// Host authority for `Host` / `:authority`.
    pub host: &'a str,
    /// Origin-form path and query.
    pub path: &'a str,
    /// Request body.
    pub body: &'a [u8],
    /// Optional content type.
    pub content_type: Option<&'a str>,
    /// Accept header value.
    pub accept: &'a str,
}

/// Errors raised while parsing or fetching an HTTP URL.
#[derive(Debug)]
#[non_exhaustive]
pub enum HttpError {
    /// The URL is malformed or contains forbidden characters.
    InvalidUri,
    /// The scheme is neither `http` nor `https`.
    UnsupportedScheme,
    /// DNS resolution or address policy rejected the host.
    Resolve(ResolveError),
    /// No validated address could be connected to.
    Connect(NetError),
    /// The socket operation failed.
    Io(io::Error),
    /// The deadline expired.
    Deadline,
    /// The response exceeded a header or body cap.
    TooLarge,
    /// The request body or content type is invalid.
    InvalidRequest,
    /// The response framing was malformed.
    InvalidResponse,
    /// A redirect was returned and not followed.
    Redirect(u16),
    /// A non-200 status was returned.
    Status(u16),
    /// HTTPS requires a trust store.
    Untrusted,
    /// The TLS client rejected the connection.
    Https(HttpsError),
    /// Proxy configuration or tunneling failed.
    Proxy(ProxyError),
}

impl std::fmt::Display for HttpError {
    #[inline]
    fn fmt(&self, formatter: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        match self {
            Self::InvalidUri => formatter.write_str("invalid or unsupported HTTP URL"),
            Self::UnsupportedScheme => formatter.write_str("only http and https URLs are fetched"),
            Self::Resolve(error) => write!(formatter, "HTTP host resolution failed: {error}"),
            Self::Connect(error) => write!(formatter, "HTTP connection failed: {error}"),
            Self::Io(error) => write!(formatter, "HTTP I/O failed: {error}"),
            Self::Deadline => formatter.write_str("HTTP fetch deadline expired"),
            Self::TooLarge => formatter.write_str("HTTP response exceeds a size cap"),
            Self::InvalidRequest => formatter.write_str("invalid HTTP request body or type"),
            Self::InvalidResponse => formatter.write_str("malformed HTTP response"),
            Self::Redirect(status) => {
                write!(formatter, "HTTP redirect {status} was not followed")
            }
            Self::Status(status) => write!(formatter, "HTTP status {status}"),
            Self::Untrusted => formatter.write_str("HTTPS requires a trust store"),
            Self::Https(error) => write!(formatter, "HTTPS failed: {error}"),
            Self::Proxy(error) => write!(formatter, "proxy failed: {error}"),
        }
    }
}

impl std::error::Error for HttpError {
    #[inline]
    fn source(&self) -> Option<&(dyn std::error::Error + 'static)> {
        match self {
            Self::Resolve(error) => Some(error),
            Self::Connect(error) => Some(error),
            Self::Io(error) => Some(error),
            Self::Https(error) => Some(error),
            Self::Proxy(error) => Some(error),
            _ => None,
        }
    }
}

impl From<ProxyError> for HttpError {
    #[inline]
    fn from(error: ProxyError) -> Self {
        Self::Proxy(error)
    }
}

impl From<HttpsError> for HttpError {
    #[inline]
    fn from(error: HttpsError) -> Self {
        match error {
            HttpsError::HttpStatus(status) if (300..400).contains(&status) => {
                Self::Redirect(status)
            }
            HttpsError::HttpStatus(status) => Self::Status(status),
            other => Self::Https(other),
        }
    }
}

impl From<io::Error> for HttpError {
    #[inline]
    fn from(error: io::Error) -> Self {
        if matches!(
            error.kind(),
            io::ErrorKind::TimedOut | io::ErrorKind::WouldBlock
        ) {
            Self::Deadline
        } else {
            Self::Io(error)
        }
    }
}

/// A parsed absolute `http://` or `https://` URL.
#[derive(Debug, Clone, PartialEq, Eq)]
#[non_exhaustive]
pub struct HttpUri {
    host: String,
    port: u16,
    path: String,
    secure: bool,
}

impl HttpUri {
    /// Parses an absolute `http://` or `https://host[:port][/path][?query]` URL.
    ///
    /// User information, fragments, control characters, and non-ASCII bytes
    /// are rejected. The path defaults to `/`.
    ///
    /// # Errors
    ///
    /// Returns [`HttpError`] for malformed or unsupported URLs.
    #[inline]
    #[must_use = "the result must be handled"]
    pub fn parse(input: &str) -> Result<Self, HttpError> {
        if input.len() > MAX_URI_BYTES || input.bytes().any(|byte| byte <= 0x20 || byte == 0x7f) {
            return Err(HttpError::InvalidUri);
        }
        let Some(prefix) = input.get(..7) else {
            return Err(HttpError::InvalidUri);
        };
        let (rest, secure) = if prefix.eq_ignore_ascii_case("http://") {
            (input.get(7..).ok_or(HttpError::InvalidUri)?, false)
        } else if input
            .get(..8)
            .is_some_and(|prefix| prefix.eq_ignore_ascii_case("https://"))
        {
            (input.get(8..).ok_or(HttpError::InvalidUri)?, true)
        } else if input.contains("://") {
            return Err(HttpError::UnsupportedScheme);
        } else {
            return Err(HttpError::InvalidUri);
        };

        let split = match (rest.find('/'), rest.find('?')) {
            (Some(slash), Some(query)) => Some(slash.min(query)),
            (Some(slash), None) => Some(slash),
            (None, Some(query)) => Some(query),
            (None, None) => None,
        };
        let authority = rest
            .get(..split.unwrap_or(rest.len()))
            .ok_or(HttpError::InvalidUri)?;
        if authority.is_empty() || authority.contains('@') {
            return Err(HttpError::InvalidUri);
        }
        let path = match split {
            Some(index) => {
                let tail = rest.get(index..).ok_or(HttpError::InvalidUri)?;
                if tail.starts_with('/') {
                    tail.to_owned()
                } else {
                    let mut path = String::from("/");
                    path.push_str(tail);
                    path
                }
            }
            None => String::from("/"),
        };
        if path.len() > MAX_PATH_BYTES
            || path.bytes().any(|byte| !(0x21..=0x7e).contains(&byte))
            || path.contains('#')
            || path.contains('\\')
        {
            return Err(HttpError::InvalidUri);
        }

        let (host, port) = parse_authority(authority, secure)?;
        Ok(Self {
            host,
            port,
            path,
            secure,
        })
    }

    /// Returns the host without IPv6 brackets.
    #[inline]
    #[must_use]
    pub fn host(&self) -> &str {
        &self.host
    }

    /// Returns the destination port.
    #[inline]
    #[must_use]
    pub const fn port(&self) -> u16 {
        self.port
    }

    /// Returns `true` for `https://` URLs.
    #[inline]
    #[must_use]
    pub const fn is_secure(&self) -> bool {
        self.secure
    }

    /// Returns the origin-form request path.
    #[inline]
    #[must_use]
    pub fn path(&self) -> &str {
        &self.path
    }

    fn host_header(&self) -> String {
        let mut header = String::new();
        if self.host.contains(':') {
            header.push('[');
            header.push_str(&self.host);
            header.push(']');
        } else {
            header.push_str(&self.host);
        }
        let default_port = if self.secure {
            DEFAULT_HTTPS_PORT
        } else {
            DEFAULT_HTTP_PORT
        };
        if self.port != default_port {
            header.push(':');
            header.push_str(&self.port.to_string());
        }
        header
    }
}

impl HttpUri {
    fn absolute_form(&self) -> String {
        let scheme = if self.secure { "https" } else { "http" };
        format!("{scheme}://{}{}", self.host_header(), self.path)
    }
}

/// Fetches a URL and returns the bounded response body.
///
/// The host is resolved once, every address is filtered by the shared address
/// policy, and the connection is pinned to a returned address. Redirects are
/// rejected. The whole fetch shares the supplied absolute deadline.
///
/// # Errors
///
/// Returns [`HttpError`] for URI, resolution, connection, deadline, framing,
/// status, or size failures.
#[inline]
#[must_use = "the result must be handled"]
pub fn fetch(
    uri: &HttpUri,
    trust_store: Option<&TrustStore>,
    proxy: Option<&ProxyConfig>,
    allow_private: bool,
    deadline: Deadline,
) -> Result<Vec<u8>, HttpError> {
    fetch_with_accept_auth(
        uri,
        "application/pkix-crl, application/x-pkcs7-crl, */*",
        trust_store,
        proxy,
        allow_private,
        deadline,
        None,
    )
}

/// Fetches a URL with optional mTLS client credentials.
///
/// # Errors
///
/// Returns [`HttpError`] for the same reasons as [`fetch`].
#[inline]
#[allow(clippy::too_many_arguments)] // Mirrors fetch plus credentials.
pub fn fetch_with_client_auth(
    uri: &HttpUri,
    trust_store: Option<&TrustStore>,
    proxy: Option<&ProxyConfig>,
    allow_private: bool,
    deadline: Deadline,
    client_auth: Option<&ClientAuth>,
) -> Result<Vec<u8>, HttpError> {
    fetch_with_accept_auth(
        uri,
        "application/pkix-crl, application/x-pkcs7-crl, */*",
        trust_store,
        proxy,
        allow_private,
        deadline,
        client_auth,
    )
}

/// Fetches a URL with a caller-supplied `Accept` header.
///
/// # Errors
///
/// Returns [`HttpError`] for the same reasons as [`fetch`].
#[inline]
#[allow(clippy::too_many_arguments)] // Mirror fetch plus the accept value.
pub fn fetch_with_accept(
    uri: &HttpUri,
    accept: &str,
    trust_store: Option<&TrustStore>,
    proxy: Option<&ProxyConfig>,
    allow_private: bool,
    deadline: Deadline,
) -> Result<Vec<u8>, HttpError> {
    fetch_with_accept_auth(
        uri,
        accept,
        trust_store,
        proxy,
        allow_private,
        deadline,
        None,
    )
}

/// Fetches a URL with an `Accept` header and optional mTLS credentials.
///
/// # Errors
///
/// Returns [`HttpError`] for the same reasons as [`fetch`].
#[inline]
#[allow(clippy::too_many_arguments)] // One request plus credentials is explicit.
pub fn fetch_with_accept_auth(
    uri: &HttpUri,
    accept: &str,
    trust_store: Option<&TrustStore>,
    proxy: Option<&ProxyConfig>,
    allow_private: bool,
    deadline: Deadline,
    client_auth: Option<&ClientAuth>,
) -> Result<Vec<u8>, HttpError> {
    exchange(
        uri,
        "GET",
        &[],
        None,
        accept,
        trust_store,
        proxy,
        allow_private,
        deadline,
        client_auth,
    )
}

/// Sends a bounded `POST` request and returns the response body.
///
/// Redirects are rejected and the host uses the same resolve-once address
/// policy as [`fetch`].
///
/// # Errors
///
/// Returns [`HttpError`] for URI, resolution, connection, request-size,
/// deadline, framing, status, or size failures.
#[inline]
#[must_use = "the result must be handled"]
pub fn post(
    uri: &HttpUri,
    body: &[u8],
    content_type: &str,
    trust_store: Option<&TrustStore>,
    proxy: Option<&ProxyConfig>,
    allow_private: bool,
    deadline: Deadline,
) -> Result<Vec<u8>, HttpError> {
    post_with_accept_auth(
        uri,
        body,
        content_type,
        "application/ocsp-response, */*",
        trust_store,
        proxy,
        allow_private,
        deadline,
        None,
    )
}

/// Sends a bounded `POST` with optional mTLS client credentials.
///
/// # Errors
///
/// Returns [`HttpError`] for the same reasons as [`post`].
#[inline]
#[allow(clippy::too_many_arguments)] // Mirrors post plus credentials.
pub fn post_with_client_auth(
    uri: &HttpUri,
    body: &[u8],
    content_type: &str,
    trust_store: Option<&TrustStore>,
    proxy: Option<&ProxyConfig>,
    allow_private: bool,
    deadline: Deadline,
    client_auth: Option<&ClientAuth>,
) -> Result<Vec<u8>, HttpError> {
    post_with_accept_auth(
        uri,
        body,
        content_type,
        "application/ocsp-response, */*",
        trust_store,
        proxy,
        allow_private,
        deadline,
        client_auth,
    )
}

/// Sends a bounded `POST` request with a caller-supplied `Accept` header.
///
/// # Errors
///
/// Returns [`HttpError`] for the same reasons as [`post`].
#[inline]
#[allow(clippy::too_many_arguments)] // Mirror post plus the accept value.
pub fn post_with_accept(
    uri: &HttpUri,
    body: &[u8],
    content_type: &str,
    accept: &str,
    trust_store: Option<&TrustStore>,
    proxy: Option<&ProxyConfig>,
    allow_private: bool,
    deadline: Deadline,
) -> Result<Vec<u8>, HttpError> {
    post_with_accept_auth(
        uri,
        body,
        content_type,
        accept,
        trust_store,
        proxy,
        allow_private,
        deadline,
        None,
    )
}

/// Sends a bounded `POST` with an `Accept` header and optional mTLS credentials.
///
/// # Errors
///
/// Returns [`HttpError`] for the same reasons as [`post`].
#[inline]
#[allow(clippy::too_many_arguments)] // One request plus credentials is explicit.
pub fn post_with_accept_auth(
    uri: &HttpUri,
    body: &[u8],
    content_type: &str,
    accept: &str,
    trust_store: Option<&TrustStore>,
    proxy: Option<&ProxyConfig>,
    allow_private: bool,
    deadline: Deadline,
    client_auth: Option<&ClientAuth>,
) -> Result<Vec<u8>, HttpError> {
    if body.is_empty()
        || body.len() > MAX_REQUEST_BODY_BYTES
        || content_type.is_empty()
        || content_type
            .bytes()
            .any(|byte| byte <= 0x20 || byte >= 0x7f)
    {
        return Err(HttpError::InvalidRequest);
    }
    exchange(
        uri,
        "POST",
        body,
        Some(content_type),
        accept,
        trust_store,
        proxy,
        allow_private,
        deadline,
        client_auth,
    )
}

#[allow(clippy::too_many_arguments)] // One request context is explicit here.
fn exchange(
    uri: &HttpUri,
    method: &str,
    body: &[u8],
    content_type: Option<&str>,
    accept: &str,
    trust_store: Option<&TrustStore>,
    proxy: Option<&ProxyConfig>,
    allow_private: bool,
    deadline: Deadline,
    client_auth: Option<&ClientAuth>,
) -> Result<Vec<u8>, HttpError> {
    let host_header = uri.host_header();
    let spec = RequestSpec {
        method,
        host: &host_header,
        path: &uri.path,
        body,
        content_type,
        accept,
    };
    if uri.is_secure() {
        let trust_store = trust_store.ok_or(HttpError::Untrusted)?;
        return Ok(https::exchange(
            &uri.host,
            uri.port,
            &build_request(uri, method, body, content_type, accept, false, None),
            &spec,
            trust_store,
            proxy,
            allow_private,
            deadline,
            client_auth,
        )?);
    }

    if let Some(proxy) = proxy {
        let absolute = proxy.scheme() == ProxyScheme::Http;
        let authorization = proxy.authorization();
        let request = build_request(
            uri,
            method,
            body,
            content_type,
            accept,
            absolute,
            authorization.as_deref(),
        );
        if absolute {
            let _addresses =
                resolve_host(&uri.host, uri.port, allow_private).map_err(HttpError::Resolve)?;
            let mut stream = proxy.connect(deadline)?;
            stream.write_all(&request)?;
            stream.flush()?;
            return read_response(&mut stream);
        }
        let addresses =
            resolve_host(&uri.host, uri.port, allow_private).map_err(HttpError::Resolve)?;
        let mut last_error = None;
        for address in addresses {
            let mut stream = proxy.tunnel(address, deadline)?;
            match stream.write_all(&request).and_then(|()| stream.flush()) {
                Ok(()) => match read_response(&mut stream) {
                    Ok(body) => return Ok(body),
                    Err(error) => last_error = Some(error),
                },
                Err(error) => last_error = Some(HttpError::Io(error)),
            }
        }
        return last_error.map_or(Err(HttpError::Deadline), Err);
    }

    let request = build_request(uri, method, body, content_type, accept, false, None);
    let addresses = resolve_host(&uri.host, uri.port, allow_private).map_err(HttpError::Resolve)?;
    let mut last_error = None;
    for address in addresses {
        if deadline.is_expired() {
            return Err(HttpError::Deadline);
        }
        match connect_and_exchange(address, &request, deadline) {
            Ok(body) => return Ok(body),
            Err(error) => last_error = Some(error),
        }
    }
    last_error.map_or(Err(HttpError::Deadline), Err)
}

#[allow(clippy::too_many_arguments)] // The validated request fields are explicit.
fn build_request(
    uri: &HttpUri,
    method: &str,
    body: &[u8],
    content_type: Option<&str>,
    accept: &str,
    absolute: bool,
    proxy_authorization: Option<&str>,
) -> Vec<u8> {
    let target = if absolute {
        uri.absolute_form()
    } else {
        uri.path.clone()
    };
    let mut request = format!(
        "{method} {target} HTTP/1.1\r\nHost: {}\r\nUser-Agent: {USER_AGENT}\r\nAccept: {accept}\r\nConnection: close\r\n",
        uri.host_header()
    );
    if let Some(authorization) = proxy_authorization {
        request.push_str("Proxy-Authorization: ");
        request.push_str(authorization);
        request.push_str("\r\n");
    }
    if let Some(content_type) = content_type {
        request.push_str("Content-Type: ");
        request.push_str(content_type);
        request.push_str("\r\nContent-Length: ");
        request.push_str(&body.len().to_string());
        request.push_str("\r\n");
    }
    request.push_str("\r\n");
    let mut output = request.into_bytes();
    output.extend_from_slice(body);
    output
}

fn connect_and_exchange(
    address: SocketAddr,
    request: &[u8],
    deadline: Deadline,
) -> Result<Vec<u8>, HttpError> {
    let mut stream = DeadlineStream::connect(address, deadline).map_err(HttpError::Connect)?;
    stream.write_all(request)?;
    stream.flush()?;
    read_response(&mut stream)
}

pub(crate) fn read_response(stream: &mut impl Read) -> Result<Vec<u8>, HttpError> {
    let mut line = Vec::new();
    read_crlf_line(stream, &mut line, MAX_STATUS_LINE_BYTES)?;
    parse_status(&line)?;

    let mut header_bytes = line.len();
    let mut content_length = None;
    let mut chunked = false;
    let mut ended = false;
    for _ in 0..MAX_HEADERS {
        read_crlf_line(stream, &mut line, MAX_HEADER_BYTES)?;
        if line.is_empty() {
            ended = true;
            break;
        }
        header_bytes = header_bytes
            .checked_add(line.len())
            .and_then(|total| total.checked_add(2))
            .ok_or(HttpError::TooLarge)?;
        if header_bytes > MAX_HEADER_BYTES {
            return Err(HttpError::TooLarge);
        }
        parse_header(&line, &mut content_length, &mut chunked)?;
    }
    if !ended {
        return Err(HttpError::TooLarge);
    }
    if chunked && content_length.is_some() {
        return Err(HttpError::InvalidResponse);
    }

    if chunked {
        read_chunked_body(stream)
    } else if let Some(length) = content_length {
        read_exact_body(stream, length)
    } else {
        read_to_end_body(stream)
    }
}

fn parse_status(line: &[u8]) -> Result<(), HttpError> {
    let text = str::from_utf8(line).map_err(|_error| HttpError::InvalidResponse)?;
    let mut fields = text.split_ascii_whitespace();
    let version = fields.next().ok_or(HttpError::InvalidResponse)?;
    let status = fields.next().ok_or(HttpError::InvalidResponse)?;
    if !matches!(version, "HTTP/1.0" | "HTTP/1.1")
        || status.len() != 3
        || !status.bytes().all(|byte| byte.is_ascii_digit())
    {
        return Err(HttpError::InvalidResponse);
    }
    let status: u16 = status
        .parse()
        .map_err(|_error| HttpError::InvalidResponse)?;
    if (300..400).contains(&status) {
        return Err(HttpError::Redirect(status));
    }
    if status != 200 {
        return Err(HttpError::Status(status));
    }
    Ok(())
}

fn parse_header(
    line: &[u8],
    content_length: &mut Option<usize>,
    chunked: &mut bool,
) -> Result<(), HttpError> {
    let text = str::from_utf8(line).map_err(|_error| HttpError::InvalidResponse)?;
    let (name, value) = text.split_once(':').ok_or(HttpError::InvalidResponse)?;
    if name.is_empty()
        || !name
            .bytes()
            .all(|byte| byte.is_ascii_alphanumeric() || byte == b'-')
    {
        return Err(HttpError::InvalidResponse);
    }
    let value = value.trim_matches(|character| character == ' ' || character == '\t');
    if value.bytes().any(|byte| byte < 0x20 && byte != b'\t') {
        return Err(HttpError::InvalidResponse);
    }

    if name.eq_ignore_ascii_case("content-length") {
        if content_length.is_some()
            || value.is_empty()
            || !value.bytes().all(|byte| byte.is_ascii_digit())
        {
            return Err(HttpError::InvalidResponse);
        }
        let length: u64 = value.parse().map_err(|_error| HttpError::InvalidResponse)?;
        let limit = u64::try_from(MAX_BODY_BYTES).map_err(|_error| HttpError::TooLarge)?;
        if length > limit {
            return Err(HttpError::TooLarge);
        }
        *content_length = Some(usize::try_from(length).map_err(|_error| HttpError::TooLarge)?);
    } else if name.eq_ignore_ascii_case("transfer-encoding") {
        if *chunked || !value.eq_ignore_ascii_case("chunked") {
            return Err(HttpError::InvalidResponse);
        }
        *chunked = true;
    }
    Ok(())
}

fn read_crlf_line(
    stream: &mut impl Read,
    line: &mut Vec<u8>,
    limit: usize,
) -> Result<(), HttpError> {
    line.clear();
    loop {
        let mut byte = [0_u8; 1];
        stream.read_exact(&mut byte)?;
        if byte.first() == Some(&b'\n') {
            if line.pop() != Some(b'\r') {
                return Err(HttpError::InvalidResponse);
            }
            return Ok(());
        }
        if line.len() >= limit {
            return Err(HttpError::TooLarge);
        }
        line.push(byte.first().copied().ok_or(HttpError::InvalidResponse)?);
    }
}

fn read_exact_body(stream: &mut impl Read, length: usize) -> Result<Vec<u8>, HttpError> {
    if length > MAX_BODY_BYTES {
        return Err(HttpError::TooLarge);
    }
    let mut body = vec![0_u8; length];
    stream
        .read_exact(&mut body)
        .map_err(|_error| HttpError::InvalidResponse)?;
    Ok(body)
}

fn read_to_end_body(stream: &mut impl Read) -> Result<Vec<u8>, HttpError> {
    let mut body = Vec::new();
    let mut buffer = [0_u8; 8_192];
    loop {
        let count = stream.read(&mut buffer)?;
        if count == 0 {
            return Ok(body);
        }
        if body.len().saturating_add(count) > MAX_BODY_BYTES {
            return Err(HttpError::TooLarge);
        }
        let chunk = buffer.get(..count).ok_or(HttpError::InvalidResponse)?;
        body.extend_from_slice(chunk);
    }
}

fn read_chunked_body(stream: &mut impl Read) -> Result<Vec<u8>, HttpError> {
    let mut body = Vec::new();
    let mut line = Vec::new();
    loop {
        read_crlf_line(stream, &mut line, MAX_CHUNK_LINE_BYTES)?;
        let size_field = line
            .split(|byte| *byte == b';')
            .next()
            .ok_or(HttpError::InvalidResponse)?;
        let size_text = str::from_utf8(size_field).map_err(|_error| HttpError::InvalidResponse)?;
        let size_text = size_text.trim_matches(|character| character == ' ' || character == '\t');
        if size_text.is_empty()
            || size_text.len() > 8
            || !size_text.bytes().all(|byte| byte.is_ascii_hexdigit())
        {
            return Err(HttpError::InvalidResponse);
        }
        let size =
            u32::from_str_radix(size_text, 16).map_err(|_error| HttpError::InvalidResponse)?;
        let size = usize::try_from(size).map_err(|_error| HttpError::TooLarge)?;
        if size == 0 {
            read_trailers(stream)?;
            return Ok(body);
        }
        if body.len().saturating_add(size) > MAX_BODY_BYTES {
            return Err(HttpError::TooLarge);
        }
        let mut chunk = vec![0_u8; size];
        stream
            .read_exact(&mut chunk)
            .map_err(|_error| HttpError::InvalidResponse)?;
        body.extend_from_slice(&chunk);
        let mut terminator = [0_u8; 2];
        stream
            .read_exact(&mut terminator)
            .map_err(|_error| HttpError::InvalidResponse)?;
        if terminator != *b"\r\n" {
            return Err(HttpError::InvalidResponse);
        }
    }
}

fn read_trailers(stream: &mut impl Read) -> Result<(), HttpError> {
    let mut line = Vec::new();
    let mut total = 0_usize;
    for _ in 0..MAX_HEADERS {
        read_crlf_line(stream, &mut line, MAX_HEADER_BYTES)?;
        if line.is_empty() {
            return Ok(());
        }
        total = total
            .checked_add(line.len())
            .and_then(|value| value.checked_add(2))
            .ok_or(HttpError::TooLarge)?;
        if total > MAX_HEADER_BYTES {
            return Err(HttpError::TooLarge);
        }
    }
    Err(HttpError::TooLarge)
}

fn parse_authority(authority: &str, secure: bool) -> Result<(String, u16), HttpError> {
    let default_port = if secure {
        DEFAULT_HTTPS_PORT
    } else {
        DEFAULT_HTTP_PORT
    };
    if let Some(rest) = authority.strip_prefix('[') {
        let end = rest.find(']').ok_or(HttpError::InvalidUri)?;
        let host = rest.get(..end).ok_or(HttpError::InvalidUri)?;
        host.parse::<Ipv6Addr>()
            .map_err(|_error| HttpError::InvalidUri)?;
        let after = rest
            .get(end.saturating_add(1)..)
            .ok_or(HttpError::InvalidUri)?;
        let port = if after.is_empty() {
            default_port
        } else {
            let value = after.strip_prefix(':').ok_or(HttpError::InvalidUri)?;
            parse_port(value)?
        };
        return Ok((host.to_owned(), port));
    }

    if authority.contains(':') {
        let (host, port) = authority.split_once(':').ok_or(HttpError::InvalidUri)?;
        if host.contains(':') {
            return Err(HttpError::InvalidUri);
        }
        return Ok((validate_host(host)?, parse_port(port)?));
    }

    Ok((validate_host(authority)?, default_port))
}

fn validate_host(host: &str) -> Result<String, HttpError> {
    if host.is_empty()
        || host.len() > 253
        || host.starts_with('.')
        || host.ends_with('-')
        || !host
            .bytes()
            .all(|byte| byte.is_ascii_alphanumeric() || matches!(byte, b'-' | b'.' | b'_'))
    {
        return Err(HttpError::InvalidUri);
    }
    Ok(host.to_owned())
}

fn parse_port(value: &str) -> Result<u16, HttpError> {
    if value.is_empty() || !value.bytes().all(|byte| byte.is_ascii_digit()) {
        return Err(HttpError::InvalidUri);
    }
    let port: u16 = value.parse().map_err(|_error| HttpError::InvalidUri)?;
    if port == 0 {
        return Err(HttpError::InvalidUri);
    }
    Ok(port)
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

    use super::{HttpError, HttpUri, MAX_BODY_BYTES, fetch, post, read_response};
    use crate::net::https::HttpsError;
    use crate::net::stream::Deadline;
    use std::io::{Cursor, Read, Write};
    use std::net::TcpListener;
    use std::thread;
    use std::time::Duration;

    #[test]
    fn parses_http_urls() {
        let uri = HttpUri::parse("http://example.com/crl/root.crl").expect("uri");
        assert_eq!(uri.host(), "example.com");
        assert_eq!(uri.port(), 80);
        assert_eq!(uri.path(), "/crl/root.crl");
        assert_eq!(uri.host_header(), "example.com");

        let uri = HttpUri::parse("http://[2001:db8::1]:8080").expect("uri");
        assert_eq!(uri.host(), "2001:db8::1");
        assert_eq!(uri.port(), 8080);
        assert_eq!(uri.path(), "/");
        assert_eq!(uri.host_header(), "[2001:db8::1]:8080");

        let uri = HttpUri::parse("http://example.com?x=1").expect("uri");
        assert_eq!(uri.path(), "/?x=1");

        let uri = HttpUri::parse("https://example.com/crl").expect("https");
        assert!(uri.is_secure());
        assert_eq!(uri.port(), 443);
        assert_eq!(uri.host_header(), "example.com");
    }

    #[test]
    fn rejects_hostile_urls() {
        for url in [
            "http://user:pass@example.com/",
            "http://example.com:0/",
            "http://example.com:65536/",
            "http://exa mple.com/",
            "http://example.com/#fragment",
            "http://example.com/a b",
            "ftp://example.com/crl",
        ] {
            assert!(HttpUri::parse(url).is_err(), "{url}");
        }
    }

    #[test]
    fn rejects_redirects() {
        let response = b"HTTP/1.1 302 Found\r\nLocation: http://evil/\r\nContent-Length: 0\r\n\r\n";
        assert!(matches!(
            read_response(&mut Cursor::new(response)),
            Err(HttpError::Redirect(302))
        ));
    }

    #[test]
    fn reads_content_length_bodies() {
        let response = b"HTTP/1.1 200 OK\r\nContent-Length: 3\r\n\r\nabc";
        assert_eq!(
            read_response(&mut Cursor::new(response)).expect("body"),
            b"abc"
        );
    }

    #[test]
    fn reads_chunked_bodies() {
        let response =
            b"HTTP/1.0 200 OK\r\nTransfer-Encoding: chunked\r\n\r\n3\r\nabc\r\n0\r\n\r\n";
        assert_eq!(
            read_response(&mut Cursor::new(response)).expect("body"),
            b"abc"
        );
    }

    #[test]
    fn rejects_conflicting_or_oversized_framing() {
        let response =
            b"HTTP/1.1 200 OK\r\nContent-Length: 1\r\nTransfer-Encoding: chunked\r\n\r\n";
        assert!(read_response(&mut Cursor::new(response)).is_err());

        let mut response = Vec::new();
        response.extend_from_slice(b"HTTP/1.1 200 OK\r\nContent-Length: ");
        response.extend_from_slice((MAX_BODY_BYTES + 1).to_string().as_bytes());
        response.extend_from_slice(b"\r\n\r\n");
        assert!(matches!(
            read_response(&mut Cursor::new(response)),
            Err(HttpError::TooLarge)
        ));
    }

    #[test]
    fn maps_http2_status_errors() {
        let redirect: HttpError = HttpsError::HttpStatus(302).into();
        assert!(matches!(redirect, HttpError::Redirect(302)));
        let status: HttpError = HttpsError::HttpStatus(404).into();
        assert!(matches!(status, HttpError::Status(404)));
    }

    #[test]
    fn fetches_from_a_local_http_server() {
        let listener = TcpListener::bind("127.0.0.1:0").expect("listener");
        let address = listener.local_addr().expect("address");
        let server = thread::spawn(move || {
            let (mut stream, _peer) = listener.accept().expect("accept");
            let mut request = Vec::new();
            let mut byte = [0_u8; 1];
            while !request.ends_with(b"\r\n\r\n") {
                stream.read_exact(&mut byte).expect("request");
                request.push(byte[0]);
            }
            assert!(request.starts_with(b"GET /crl HTTP/1.1\r\n"));
            stream
                .write_all(b"HTTP/1.1 200 OK\r\nContent-Length: 2\r\n\r\nok")
                .expect("response");
        });

        let uri = HttpUri::parse(&format!("http://127.0.0.1:{}/crl", address.port())).expect("uri");
        let deadline = Deadline::after(Duration::from_secs(2)).expect("deadline");
        assert_eq!(
            fetch(&uri, None, None, true, deadline).expect("fetch"),
            b"ok"
        );
        server.join().expect("server");
    }

    #[test]
    fn blocks_loopback_without_private_opt_in() {
        let uri = HttpUri::parse("http://127.0.0.1:9/crl").expect("uri");
        let deadline = Deadline::after(Duration::from_secs(1)).expect("deadline");
        assert!(matches!(
            fetch(&uri, None, None, false, deadline),
            Err(HttpError::Resolve(_))
        ));
    }

    #[test]
    fn posts_bounded_request_bodies() {
        let listener = TcpListener::bind("127.0.0.1:0").expect("listener");
        let address = listener.local_addr().expect("address");
        let server = thread::spawn(move || {
            let (mut stream, _peer) = listener.accept().expect("accept");
            let mut request = Vec::new();
            let mut byte = [0_u8; 1];
            while !request.ends_with(b"\r\n\r\n") {
                stream.read_exact(&mut byte).expect("request");
                request.push(byte[0]);
            }
            assert!(request.starts_with(b"POST /ocsp HTTP/1.1\r\n"));
            assert!(
                request
                    .windows(b"Content-Length: 3".len())
                    .any(|window| window == b"Content-Length: 3")
            );
            let mut body = [0_u8; 3];
            stream.read_exact(&mut body).expect("body");
            assert_eq!(&body, b"req");
            stream
                .write_all(b"HTTP/1.1 200 OK\r\nContent-Length: 2\r\n\r\nok")
                .expect("response");
        });

        let uri =
            HttpUri::parse(&format!("http://127.0.0.1:{}/ocsp", address.port())).expect("uri");
        let deadline = Deadline::after(Duration::from_secs(2)).expect("deadline");
        assert_eq!(
            post(
                &uri,
                b"req",
                "application/ocsp-request",
                None,
                None,
                true,
                deadline,
            )
            .expect("post"),
            b"ok"
        );
        server.join().expect("server");
    }
}
