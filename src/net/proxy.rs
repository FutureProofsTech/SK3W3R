//! HTTP CONNECT and SOCKS5 proxy establishment.
//!
//! Proxies are explicitly configured, so their own addresses are not subject
//! to the target SSRF policy. Target addresses are still validated before a
//! tunnel is opened, and CONNECT/SOCKS5 requests carry the pinned IP address.

use std::io::{Read, Write};
use std::net::{IpAddr, Ipv6Addr, SocketAddr};

use crate::net::resolve::{ResolveError, resolve_host};
use crate::net::stream::{Deadline, DeadlineStream, NetError};

const DEFAULT_HTTP_PROXY_PORT: u16 = 8080;
const DEFAULT_SOCKS_PORT: u16 = 1080;
const MAX_PROXY_RESPONSE_BYTES: usize = 8 * 1024;

/// Supported proxy protocols.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
#[non_exhaustive]
pub enum ProxyScheme {
    /// HTTP CONNECT tunneling.
    Http,
    /// SOCKS5 with optional username/password authentication.
    Socks5,
}

/// Parsed proxy configuration.
#[derive(Debug, Clone, PartialEq, Eq)]
#[non_exhaustive]
pub struct ProxyConfig {
    scheme: ProxyScheme,
    host: String,
    port: u16,
    auth: Option<(String, String)>,
}

impl ProxyConfig {
    /// Parses a proxy URL and optional `user:password` credentials.
    ///
    /// # Errors
    ///
    /// Returns [`ProxyError`] for malformed or unsupported proxy URLs, bad
    /// credentials, or values exceeding protocol limits.
    #[inline]
    #[must_use = "the result must be handled"]
    pub fn parse(url: &str, auth: Option<&str>) -> Result<Self, ProxyError> {
        if url.is_empty() || url.len() > 1024 {
            return Err(ProxyError::InvalidConfig);
        }
        let (scheme, rest) = if let Some(rest) = url.strip_prefix("http://") {
            (ProxyScheme::Http, rest)
        } else if let Some(rest) = url
            .strip_prefix("socks5://")
            .or_else(|| url.strip_prefix("socks5h://"))
        {
            (ProxyScheme::Socks5, rest)
        } else {
            return Err(ProxyError::InvalidConfig);
        };
        let authority = rest.trim_end_matches('/');
        if authority.is_empty() || authority.contains('/') || authority.contains('@') {
            return Err(ProxyError::InvalidConfig);
        }
        let default_port = match scheme {
            ProxyScheme::Http => DEFAULT_HTTP_PROXY_PORT,
            ProxyScheme::Socks5 => DEFAULT_SOCKS_PORT,
        };
        let (host, port) = parse_authority(authority, default_port)?;
        let auth = match auth {
            Some(value) => {
                let (user, password) = value.split_once(':').ok_or(ProxyError::InvalidConfig)?;
                if user.is_empty() || user.len() > 255 || password.len() > 255 {
                    return Err(ProxyError::InvalidConfig);
                }
                Some((user.to_owned(), password.to_owned()))
            }
            None => None,
        };
        Ok(Self {
            scheme,
            host,
            port,
            auth,
        })
    }

    /// Returns the proxy protocol.
    #[inline]
    #[must_use]
    pub const fn scheme(&self) -> ProxyScheme {
        self.scheme
    }

    /// Returns the proxy host.
    #[inline]
    #[must_use]
    pub fn host(&self) -> &str {
        &self.host
    }

    /// Returns the proxy port.
    #[inline]
    #[must_use]
    pub const fn port(&self) -> u16 {
        self.port
    }

    /// Returns a `Proxy-Authorization` header value when credentials exist.
    #[inline]
    #[must_use]
    pub(crate) fn authorization(&self) -> Option<String> {
        self.auth.as_ref().map(|(user, password)| {
            format!(
                "Basic {}",
                base64_encode(format!("{user}:{password}").as_bytes())
            )
        })
    }

    /// Connects to the proxy without opening a tunnel.
    ///
    /// # Errors
    ///
    /// Returns [`ProxyError`] for resolution, connection, or deadline failures.
    #[inline]
    pub fn connect(&self, deadline: Deadline) -> Result<DeadlineStream, ProxyError> {
        let addresses = resolve_host(&self.host, self.port, true)?;
        let mut last_error = None;
        for address in addresses {
            if deadline.is_expired() {
                return Err(ProxyError::Deadline);
            }
            match DeadlineStream::connect(address, deadline) {
                Ok(stream) => return Ok(stream),
                Err(error) => last_error = Some(error),
            }
        }
        last_error.map_or(Err(ProxyError::Deadline), |error| {
            Err(ProxyError::from(error))
        })
    }

    /// Connects to the proxy and opens a tunnel to `target`.
    ///
    /// # Errors
    ///
    /// Returns [`ProxyError`] for resolution, connection, authentication,
    /// rejection, or malformed proxy responses.
    #[inline]
    pub fn tunnel(
        &self,
        target: SocketAddr,
        deadline: Deadline,
    ) -> Result<DeadlineStream, ProxyError> {
        let mut stream = self.connect(deadline)?;
        match self.scheme {
            ProxyScheme::Http => http_connect(&mut stream, target, self.auth.as_ref())?,
            ProxyScheme::Socks5 => socks5_connect(&mut stream, target, self.auth.as_ref())?,
        }
        Ok(stream)
    }
}

/// Errors raised while configuring or using a proxy.
#[derive(Debug)]
#[non_exhaustive]
pub enum ProxyError {
    /// The proxy URL or credentials are invalid.
    InvalidConfig,
    /// Proxy DNS resolution failed.
    Resolve(ResolveError),
    /// The proxy connection failed.
    Connect(NetError),
    /// Proxy I/O failed.
    Io(std::io::Error),
    /// The deadline expired.
    Deadline,
    /// The proxy rejected the tunnel with a status code.
    Rejected(u16),
    /// The proxy requires authentication or rejected the credentials.
    Authentication,
    /// The proxy response was malformed.
    InvalidResponse,
    /// The proxy response exceeded a cap.
    TooLarge,
}

impl std::fmt::Display for ProxyError {
    #[inline]
    fn fmt(&self, formatter: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        match self {
            Self::InvalidConfig => formatter.write_str("invalid proxy configuration"),
            Self::Resolve(error) => write!(formatter, "proxy resolution failed: {error}"),
            Self::Connect(error) => write!(formatter, "proxy connection failed: {error}"),
            Self::Io(error) => write!(formatter, "proxy I/O failed: {error}"),
            Self::Deadline => formatter.write_str("proxy deadline expired"),
            Self::Rejected(code) => write!(formatter, "proxy rejected the tunnel with {code}"),
            Self::Authentication => formatter.write_str("proxy authentication failed"),
            Self::InvalidResponse => formatter.write_str("malformed proxy response"),
            Self::TooLarge => formatter.write_str("proxy response exceeds a size cap"),
        }
    }
}

impl std::error::Error for ProxyError {
    #[inline]
    fn source(&self) -> Option<&(dyn std::error::Error + 'static)> {
        match self {
            Self::Resolve(error) => Some(error),
            Self::Connect(error) => Some(error),
            Self::Io(error) => Some(error),
            _ => None,
        }
    }
}

impl From<ResolveError> for ProxyError {
    #[inline]
    fn from(error: ResolveError) -> Self {
        Self::Resolve(error)
    }
}

impl From<NetError> for ProxyError {
    #[inline]
    fn from(error: NetError) -> Self {
        match error {
            NetError::Deadline => Self::Deadline,
            NetError::Io(error) => Self::Io(error),
        }
    }
}

impl From<std::io::Error> for ProxyError {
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

fn http_connect(
    stream: &mut DeadlineStream,
    target: SocketAddr,
    auth: Option<&(String, String)>,
) -> Result<(), ProxyError> {
    let authority = authority(target);
    let mut request = format!(
        "CONNECT {authority} HTTP/1.1\r\nHost: {authority}\r\nProxy-Connection: keep-alive\r\n"
    );
    if let Some((user, password)) = auth {
        let credentials = base64_encode(format!("{user}:{password}").as_bytes());
        request.push_str("Proxy-Authorization: Basic ");
        request.push_str(&credentials);
        request.push_str("\r\n");
    }
    request.push_str("\r\n");
    stream.write_all(request.as_bytes())?;
    stream.flush()?;

    let mut response = Vec::new();
    let mut byte = [0_u8; 1];
    while !response.ends_with(b"\r\n\r\n") {
        if response.len() >= MAX_PROXY_RESPONSE_BYTES {
            return Err(ProxyError::TooLarge);
        }
        stream.read_exact(&mut byte)?;
        response.extend_from_slice(&byte);
    }
    let status_line = response
        .split(|byte| *byte == b'\n')
        .next()
        .ok_or(ProxyError::InvalidResponse)?;
    let status_text = std::str::from_utf8(status_line).map_err(|_| ProxyError::InvalidResponse)?;
    let mut fields = status_text.split_ascii_whitespace();
    let version = fields.next().ok_or(ProxyError::InvalidResponse)?;
    let status = fields.next().ok_or(ProxyError::InvalidResponse)?;
    if !version.starts_with("HTTP/1.") {
        return Err(ProxyError::InvalidResponse);
    }
    let status: u16 = status.parse().map_err(|_| ProxyError::InvalidResponse)?;
    if status == 200 {
        return Ok(());
    }
    if status == 407 {
        return Err(ProxyError::Authentication);
    }
    Err(ProxyError::Rejected(status))
}

fn socks5_connect(
    stream: &mut DeadlineStream,
    target: SocketAddr,
    auth: Option<&(String, String)>,
) -> Result<(), ProxyError> {
    let methods: &[u8] = if auth.is_some() {
        &[0x00, 0x02]
    } else {
        &[0x00]
    };
    let mut greeting = Vec::with_capacity(methods.len().saturating_add(2));
    greeting.push(0x05);
    greeting.push(u8::try_from(methods.len()).map_err(|_| ProxyError::InvalidConfig)?);
    greeting.extend_from_slice(methods);
    stream.write_all(&greeting)?;

    let mut choice = [0_u8; 2];
    stream.read_exact(&mut choice)?;
    if choice.first() != Some(&0x05) {
        return Err(ProxyError::InvalidResponse);
    }
    match choice.get(1).copied() {
        Some(0x00) => {}
        Some(0x02) => {
            let Some((user, password)) = auth else {
                return Err(ProxyError::Authentication);
            };
            let mut request = Vec::new();
            request.push(0x01);
            request.push(u8::try_from(user.len()).map_err(|_| ProxyError::InvalidConfig)?);
            request.extend_from_slice(user.as_bytes());
            request.push(u8::try_from(password.len()).map_err(|_| ProxyError::InvalidConfig)?);
            request.extend_from_slice(password.as_bytes());
            stream.write_all(&request)?;
            let mut reply = [0_u8; 2];
            stream.read_exact(&mut reply)?;
            if reply != [0x01, 0x00] {
                return Err(ProxyError::Authentication);
            }
        }
        Some(0xff) | None => return Err(ProxyError::Authentication),
        Some(_) => return Err(ProxyError::InvalidResponse),
    }

    let mut request = Vec::new();
    request.extend_from_slice(&[0x05, 0x01, 0x00]);
    match target.ip() {
        IpAddr::V4(address) => {
            request.push(0x01);
            request.extend_from_slice(&address.octets());
        }
        IpAddr::V6(address) => {
            request.push(0x04);
            request.extend_from_slice(&address.octets());
        }
    }
    request.extend_from_slice(&target.port().to_be_bytes());
    stream.write_all(&request)?;

    let mut header = [0_u8; 4];
    stream.read_exact(&mut header)?;
    if header.first() != Some(&0x05) {
        return Err(ProxyError::InvalidResponse);
    }
    let reply = *header.get(1).ok_or(ProxyError::InvalidResponse)?;
    if reply != 0 {
        return Err(ProxyError::Rejected(u16::from(reply)));
    }
    let address_length = match header.get(3).copied() {
        Some(0x01) => 4_usize,
        Some(0x04) => 16_usize,
        Some(0x03) => {
            let mut length = [0_u8; 1];
            stream.read_exact(&mut length)?;
            usize::from(length.first().copied().ok_or(ProxyError::InvalidResponse)?)
        }
        _ => return Err(ProxyError::InvalidResponse),
    };
    let mut bound = vec![0_u8; address_length.saturating_add(2)];
    stream.read_exact(&mut bound)?;
    Ok(())
}

fn authority(address: SocketAddr) -> String {
    match address.ip() {
        IpAddr::V4(ip) => format!("{ip}:{}", address.port()),
        IpAddr::V6(ip) => format!("[{ip}]:{}", address.port()),
    }
}

fn parse_authority(authority: &str, default_port: u16) -> Result<(String, u16), ProxyError> {
    if let Some(rest) = authority.strip_prefix('[') {
        let end = rest.find(']').ok_or(ProxyError::InvalidConfig)?;
        let host = rest.get(..end).ok_or(ProxyError::InvalidConfig)?;
        host.parse::<Ipv6Addr>()
            .map_err(|_| ProxyError::InvalidConfig)?;
        let after = rest
            .get(end.saturating_add(1)..)
            .ok_or(ProxyError::InvalidConfig)?;
        let port = if after.is_empty() {
            default_port
        } else {
            let value = after.strip_prefix(':').ok_or(ProxyError::InvalidConfig)?;
            parse_port(value)?
        };
        return Ok((host.to_owned(), port));
    }
    if let Some((host, port)) = authority.split_once(':') {
        if host.contains(':') {
            return Err(ProxyError::InvalidConfig);
        }
        return Ok((validate_host(host)?, parse_port(port)?));
    }
    Ok((validate_host(authority)?, default_port))
}

fn validate_host(host: &str) -> Result<String, ProxyError> {
    if host.is_empty()
        || host.len() > 253
        || !host
            .bytes()
            .all(|byte| byte.is_ascii_alphanumeric() || matches!(byte, b'-' | b'.' | b'_'))
    {
        return Err(ProxyError::InvalidConfig);
    }
    Ok(host.to_owned())
}

fn parse_port(value: &str) -> Result<u16, ProxyError> {
    if value.is_empty() || !value.bytes().all(|byte| byte.is_ascii_digit()) {
        return Err(ProxyError::InvalidConfig);
    }
    let port: u16 = value.parse().map_err(|_| ProxyError::InvalidConfig)?;
    if port == 0 {
        return Err(ProxyError::InvalidConfig);
    }
    Ok(port)
}

fn base64_encode(data: &[u8]) -> String {
    const ALPHABET: &[u8; 64] = b"ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz0123456789+/";
    let mut output = String::new();
    for chunk in data.chunks(3) {
        let first = chunk.first().copied().unwrap_or(0);
        let second = chunk.get(1).copied().unwrap_or(0);
        let third = chunk.get(2).copied().unwrap_or(0);
        let value = (u32::from(first) << 16) | (u32::from(second) << 8) | u32::from(third);
        let indices = [
            u8::try_from((value >> 18) & 0x3f).unwrap_or(0),
            u8::try_from((value >> 12) & 0x3f).unwrap_or(0),
            u8::try_from((value >> 6) & 0x3f).unwrap_or(0),
            u8::try_from(value & 0x3f).unwrap_or(0),
        ];
        for (index, slot) in indices.iter().enumerate() {
            if index < chunk.len().saturating_add(1) {
                if let Some(byte) = ALPHABET.get(usize::from(*slot)) {
                    output.push(char::from(*byte));
                }
            } else {
                output.push('=');
            }
        }
    }
    output
}

#[cfg(test)]
mod tests {
    #![allow(
        clippy::arithmetic_side_effects,
        clippy::expect_used,
        clippy::float_arithmetic,
        clippy::panic,
        clippy::unwrap_used
    )]

    use super::{ProxyConfig, ProxyScheme, base64_encode};

    #[test]
    fn parses_proxy_configurations() {
        let proxy = ProxyConfig::parse("http://proxy.example:3128", None).expect("proxy");
        assert_eq!(proxy.scheme(), ProxyScheme::Http);
        assert_eq!(proxy.host(), "proxy.example");
        assert_eq!(proxy.port(), 3128);

        let proxy = ProxyConfig::parse("socks5://[::1]", Some("user:pass")).expect("proxy");
        assert_eq!(proxy.scheme(), ProxyScheme::Socks5);
        assert_eq!(proxy.host(), "::1");
        assert_eq!(proxy.port(), 1080);
        assert_eq!(proxy.authorization().as_deref(), Some("Basic dXNlcjpwYXNz"));
        assert!(ProxyConfig::parse("ftp://proxy", None).is_err());
        assert!(ProxyConfig::parse("http://proxy", Some("missing-colon")).is_err());
    }

    #[test]
    fn encodes_basic_credentials() {
        assert_eq!(base64_encode(b"user:pass"), "dXNlcjpwYXNz");
        assert_eq!(base64_encode(b"a"), "YQ==");
        assert_eq!(base64_encode(b"ab"), "YWI=");
    }
}
