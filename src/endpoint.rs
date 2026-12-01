//! Target endpoint parsing and protocol defaults.
//!
//! Targets are intentionally strict: ASCII hostnames or IP literals, an
//! optional port, no schemes, no control characters, and bracketed IPv6 when
//! a port is supplied. Parsing never performs DNS resolution.

use core::fmt;
use std::net::IpAddr;
use std::str::FromStr;

/// Transport protocol associated with a target.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
#[non_exhaustive]
pub enum Protocol {
    /// Direct TLS on the supplied port (default 443).
    Tls,
    /// SMTP with STARTTLS (default 25).
    Smtp,
    /// PostgreSQL `SSLRequest` upgrade (default 5432).
    Postgres,
    /// IMAP with STARTTLS (default 143).
    Imap,
    /// POP3 with STLS (default 110).
    Pop3,
    /// FTP with AUTH TLS (default 21).
    Ftp,
    /// SSH 2.0 protocol inventory (default 22).
    Ssh,
    /// SMTPS implicit TLS (default 465).
    Smtps,
    /// IMAPS implicit TLS (default 993).
    Imaps,
    /// POP3S implicit TLS (default 995).
    Pop3s,
    /// FTPS implicit TLS (default 990).
    Ftps,
    /// DNS over UDP with TCP fallback (default 53).
    Dns,
    /// DNS over HTTPS (default 443).
    Doh,
    /// DNS over TLS (default 853).
    Dot,
    /// LDAP with `StartTLS` (default 389).
    Ldap,
    /// LDAPS implicit TLS (default 636).
    Ldaps,
    /// XMPP with `StartTLS` (default 5222).
    Xmpp,
    /// SIP over TLS (default 5061).
    Sips,
    /// MQTT plaintext (default 1883).
    Mqtt,
    /// MQTT over TLS (default 8883).
    Mqtts,
    /// AMQP plaintext (default 5672).
    Amqp,
    /// AMQP over TLS (default 5671).
    Amqps,
    /// Kafka plaintext (default 9092).
    Kafka,
    /// Kafka over TLS (default 9093).
    Kafkas,
    /// NATS plaintext (default 4222).
    Nats,
    /// NATS with a TLS upgrade after INFO (default 4222).
    Natss,
    /// STOMP plaintext (default 61613).
    Stomp,
    /// STOMP over TLS (default 61614).
    Stomps,
    /// VNC with RFB TLS security negotiation (default 5900).
    Vnc,
    /// RDP with X.224 TLS negotiation (default 3389).
    Rdp,
    /// IRC with `STARTTLS` (default 6667).
    Irc,
    /// IRCS implicit TLS (default 6697).
    Ircs,
    /// NNTP with `STARTTLS` (default 119).
    Nntp,
    /// NNTPS implicit TLS (default 563).
    Nntps,
    /// `ManageSieve` with `STARTTLS` (default 4190).
    ManageSieve,
    /// Microsoft SQL Server TDS `PRELOGIN` encryption (default 1433).
    Mssql,
    /// MySQL with `SSLRequest` (default 3306).
    Mysql,
    /// `IKEv1` Main Mode `SA` inventory over UDP (default 500).
    Ikev1,
    /// `IKEv2` `SA_INIT` inventory over UDP (default 500).
    Ike,
    /// `DTLS` 1.2 certificate inventory over UDP (default 4433).
    Dtls,
    /// `QUIC` version-negotiation inventory over UDP (default 443).
    Quic,
    /// DNS over QUIC (default 853).
    Doq,
    /// HTTP/3 over QUIC (default 443).
    H3,
}

impl Protocol {
    /// Returns the default port for this protocol.
    #[inline]
    #[must_use]
    pub const fn default_port(self) -> u16 {
        match self {
            Self::Tls | Self::Doh | Self::Quic | Self::H3 => 443,
            Self::Smtp => 25,
            Self::Postgres => 5_432,
            Self::Imap => 143,
            Self::Pop3 => 110,
            Self::Ftp => 21,
            Self::Ssh => 22,
            Self::Smtps => 465,
            Self::Imaps => 993,
            Self::Pop3s => 995,
            Self::Ftps => 990,
            Self::Dns => 53,
            Self::Dot | Self::Doq => 853,
            Self::Ldap => 389,
            Self::Ldaps => 636,
            Self::Xmpp => 5_222,
            Self::Sips => 5_061,
            Self::Mqtt => 1_883,
            Self::Mqtts => 8_883,
            Self::Amqp => 5_672,
            Self::Amqps => 5_671,
            Self::Kafka => 9_092,
            Self::Kafkas => 9_093,
            Self::Nats | Self::Natss => 4_222,
            Self::Stomp => 61_613,
            Self::Stomps => 61_614,
            Self::Vnc => 5_900,
            Self::Rdp => 3_389,
            Self::Irc => 6_667,
            Self::Ircs => 6_697,
            Self::Nntp => 119,
            Self::Nntps => 563,
            Self::ManageSieve => 4_190,
            Self::Mssql => 1_433,
            Self::Mysql => 3_306,
            Self::Ike | Self::Ikev1 => 500,
            Self::Dtls => 4_433,
        }
    }

    /// Returns the protocol name used by the CLI.
    #[inline]
    #[must_use]
    pub const fn as_str(self) -> &'static str {
        match self {
            Self::Tls => "tls",
            Self::Smtp => "smtp",
            Self::Postgres => "postgres",
            Self::Imap => "imap",
            Self::Pop3 => "pop3",
            Self::Ftp => "ftp",
            Self::Ssh => "ssh",
            Self::Smtps => "smtps",
            Self::Imaps => "imaps",
            Self::Pop3s => "pop3s",
            Self::Ftps => "ftps",
            Self::Dns => "dns",
            Self::Doh => "doh",
            Self::Dot => "dot",
            Self::Ldap => "ldap",
            Self::Ldaps => "ldaps",
            Self::Xmpp => "xmpp",
            Self::Sips => "sips",
            Self::Mqtt => "mqtt",
            Self::Mqtts => "mqtts",
            Self::Amqp => "amqp",
            Self::Amqps => "amqps",
            Self::Kafka => "kafka",
            Self::Kafkas => "kafkas",
            Self::Nats => "nats",
            Self::Natss => "natss",
            Self::Stomp => "stomp",
            Self::Stomps => "stomps",
            Self::Vnc => "vnc",
            Self::Rdp => "rdp",
            Self::Irc => "irc",
            Self::Ircs => "ircs",
            Self::Nntp => "nntp",
            Self::Nntps => "nntps",
            Self::ManageSieve => "managesieve",
            Self::Mssql => "mssql",
            Self::Mysql => "mysql",
            Self::Ikev1 => "ikev1",
            Self::Ike => "ike",
            Self::Dtls => "dtls",
            Self::Quic => "quic",
            Self::Doq => "doq",
            Self::H3 => "h3",
        }
    }

    /// Infers a protocol from an explicit port number.
    ///
    /// Unknown ports default to direct TLS; the caller can override this with
    /// [`Target::with_protocol`].
    #[inline]
    #[must_use]
    pub const fn for_port(port: u16) -> Self {
        if let Some(protocol) = crate::net::fingerprint::protocol_for_port(port) {
            return protocol;
        }
        match port {
            25 | 587 => Self::Smtp,
            143 => Self::Imap,
            5_432 => Self::Postgres,
            110 => Self::Pop3,
            21 => Self::Ftp,
            22 => Self::Ssh,
            465 => Self::Smtps,
            993 => Self::Imaps,
            995 => Self::Pop3s,
            990 => Self::Ftps,
            53 => Self::Dns,
            853 => Self::Dot,
            389 => Self::Ldap,
            636 => Self::Ldaps,
            5_222 => Self::Xmpp,
            5_061 => Self::Sips,
            1_883 => Self::Mqtt,
            8_883 => Self::Mqtts,
            5_672 => Self::Amqp,
            5_671 => Self::Amqps,
            9_092 => Self::Kafka,
            9_093 => Self::Kafkas,
            4_222 => Self::Nats,
            61_613 => Self::Stomp,
            61_614 => Self::Stomps,
            5_900 => Self::Vnc,
            3_389 => Self::Rdp,
            6_667 => Self::Irc,
            6_697 => Self::Ircs,
            119 => Self::Nntp,
            563 => Self::Nntps,
            4_190 => Self::ManageSieve,
            1_433 => Self::Mssql,
            3_306 => Self::Mysql,
            500 => Self::Ike,
            4_433 => Self::Dtls,
            _ => Self::Tls,
        }
    }
}

impl fmt::Display for Protocol {
    #[inline]
    fn fmt(&self, formatter: &mut fmt::Formatter<'_>) -> fmt::Result {
        formatter.write_str(self.as_str())
    }
}

/// Errors produced by target parsing.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
#[non_exhaustive]
pub enum TargetError {
    /// The input was empty after trimming.
    Empty,
    /// A URL scheme was supplied; targets are host/port only.
    SchemeNotAllowed,
    /// The host was empty, too long, or contained invalid characters.
    InvalidHost,
    /// The port was empty, non-numeric, zero, or outside `u16` range.
    InvalidPort,
    /// Bracketed IPv6 input did not contain a closing bracket.
    UnterminatedIpv6,
}

impl fmt::Display for TargetError {
    #[inline]
    fn fmt(&self, formatter: &mut fmt::Formatter<'_>) -> fmt::Result {
        let message = match self {
            Self::Empty => "target is empty",
            Self::SchemeNotAllowed => "target must be host[:port], not a URL",
            Self::InvalidHost => "invalid host",
            Self::InvalidPort => "invalid port",
            Self::UnterminatedIpv6 => "unterminated IPv6 bracket",
        };

        formatter.write_str(message)
    }
}

impl std::error::Error for TargetError {}

/// A validated scan target.
#[derive(Debug, Clone, PartialEq, Eq)]
#[non_exhaustive]
pub struct Target {
    host: String,
    port: u16,
    protocol: Protocol,
    explicit_port: bool,
}

impl Target {
    /// Parses `host`, `host:port`, `[ipv6]`, or `[ipv6]:port`.
    ///
    /// DNS names are validated syntactically but never resolved here. A
    /// trailing dot is removed and ASCII names are lowercased.
    ///
    /// # Errors
    ///
    /// Returns [`TargetError`] for empty input, URL schemes, invalid host
    /// syntax, or invalid ports.
    #[inline]
    #[must_use = "the result must be handled"]
    pub fn parse(input: &str) -> Result<Self, TargetError> {
        let input = input.trim();
        if input.is_empty() {
            return Err(TargetError::Empty);
        }
        if input.contains("://") {
            return Err(TargetError::SchemeNotAllowed);
        }

        let (host, explicit_port) = split_host_port(input)?;
        let host = host.strip_suffix('.').unwrap_or(host);
        validate_host(host)?;

        let protocol = explicit_port.map_or(Protocol::Tls, Protocol::for_port);
        let port = explicit_port.unwrap_or_else(|| protocol.default_port());

        Ok(Self {
            host: host.to_ascii_lowercase(),
            port,
            protocol,
            explicit_port: explicit_port.is_some(),
        })
    }

    /// Returns the validated host or IP literal, without brackets.
    #[inline]
    #[must_use]
    pub fn host(&self) -> &str {
        &self.host
    }

    /// Returns the port.
    #[inline]
    #[must_use]
    pub const fn port(&self) -> u16 {
        self.port
    }

    /// Returns the inferred protocol.
    #[inline]
    #[must_use]
    pub const fn protocol(&self) -> Protocol {
        self.protocol
    }

    /// Overrides the inferred protocol.
    ///
    /// When the target did not specify a port, the new protocol's default
    /// port is applied as well.
    #[inline]
    #[must_use]
    pub const fn with_protocol(mut self, protocol: Protocol) -> Self {
        if !self.explicit_port && self.port == self.protocol.default_port() {
            self.port = protocol.default_port();
        }
        self.protocol = protocol;
        self
    }

    /// Replaces the port and re-infers the protocol from it.
    #[inline]
    #[must_use]
    pub const fn with_port(mut self, port: u16) -> Self {
        self.port = port;
        self.protocol = Protocol::for_port(port);
        self.explicit_port = true;
        self
    }

    /// Returns `true` when the host is an IPv4 or IPv6 literal.
    #[inline]
    #[must_use]
    pub fn is_ip_literal(&self) -> bool {
        IpAddr::from_str(&self.host).is_ok()
    }
}

impl fmt::Display for Target {
    #[inline]
    fn fmt(&self, formatter: &mut fmt::Formatter<'_>) -> fmt::Result {
        if self.host.contains(':') {
            write!(formatter, "[{}]:{}", self.host, self.port)
        } else {
            write!(formatter, "{}:{}", self.host, self.port)
        }
    }
}

fn split_host_port(input: &str) -> Result<(&str, Option<u16>), TargetError> {
    if IpAddr::from_str(input).is_ok() {
        return Ok((input, None));
    }

    if let Some(bracketed) = input.strip_prefix('[') {
        let (host, suffix) = bracketed
            .split_once(']')
            .ok_or(TargetError::UnterminatedIpv6)?;
        if host.is_empty() {
            return Err(TargetError::InvalidHost);
        }

        if suffix.is_empty() {
            return Ok((host, None));
        }

        let port = suffix.strip_prefix(':').ok_or(TargetError::InvalidHost)?;
        return Ok((host, Some(parse_port(port)?)));
    }

    if let Some((host, port)) = input.rsplit_once(':') {
        if host.contains(':') {
            return Err(TargetError::InvalidHost);
        }
        return Ok((host, Some(parse_port(port)?)));
    }

    Ok((input, None))
}

fn parse_port(port: &str) -> Result<u16, TargetError> {
    if port.is_empty() {
        return Err(TargetError::InvalidPort);
    }

    let value = u16::from_str(port).map_err(|_error| TargetError::InvalidPort)?;
    if value == 0 {
        return Err(TargetError::InvalidPort);
    }

    Ok(value)
}

fn validate_host(host: &str) -> Result<(), TargetError> {
    if host.is_empty() || host.len() > 253 {
        return Err(TargetError::InvalidHost);
    }

    if IpAddr::from_str(host).is_ok() {
        return Ok(());
    }

    for label in host.split('.') {
        if label.is_empty() || label.len() > 63 {
            return Err(TargetError::InvalidHost);
        }
        if label.starts_with('-') || label.ends_with('-') {
            return Err(TargetError::InvalidHost);
        }
        if !label
            .chars()
            .all(|character| character.is_ascii_alphanumeric() || character == '-')
        {
            return Err(TargetError::InvalidHost);
        }
    }

    Ok(())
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

    use super::{Protocol, Target, TargetError};

    #[test]
    fn parses_hostname_with_default_tls_port() {
        let target = Target::parse("example.com").expect("valid target");

        assert_eq!(target.host(), "example.com");
        assert_eq!(target.port(), 443);
        assert_eq!(target.protocol(), Protocol::Tls);
        assert!(!target.is_ip_literal());
    }

    #[test]
    fn infers_protocols_from_known_ports() {
        assert_eq!(
            Target::parse("mail.example:25").unwrap().protocol(),
            Protocol::Smtp
        );
        assert_eq!(
            Target::parse("pg.example:5432").unwrap().protocol(),
            Protocol::Postgres
        );
        assert_eq!(
            Target::parse("imap.example:143").unwrap().protocol(),
            Protocol::Imap
        );
        assert_eq!(
            Target::parse("pop.example:110").unwrap().protocol(),
            Protocol::Pop3
        );
        assert_eq!(
            Target::parse("ftp.example:21").unwrap().protocol(),
            Protocol::Ftp
        );
        assert_eq!(
            Target::parse("ssh.example:22").unwrap().protocol(),
            Protocol::Ssh
        );
        assert_eq!(
            Target::parse("smtps.example:465").unwrap().protocol(),
            Protocol::Smtps
        );
        assert_eq!(
            Target::parse("imaps.example:993").unwrap().protocol(),
            Protocol::Imaps
        );
        assert_eq!(
            Target::parse("pop3s.example:995").unwrap().protocol(),
            Protocol::Pop3s
        );
        assert_eq!(
            Target::parse("ftps.example:990").unwrap().protocol(),
            Protocol::Ftps
        );
        assert_eq!(
            Target::parse("resolver.example:53").unwrap().protocol(),
            Protocol::Dns
        );
        assert_eq!(
            Target::parse("resolver.example:853").unwrap().protocol(),
            Protocol::Dot
        );
        assert_eq!(
            Target::parse("vpn.example:500").unwrap().protocol(),
            Protocol::Ike
        );
        assert_eq!(
            Target::parse("media.example:4433").unwrap().protocol(),
            Protocol::Dtls
        );
        assert_eq!(
            Target::parse("web.example:8443").unwrap().protocol(),
            Protocol::Tls
        );
    }

    #[test]
    fn parses_bracketed_ipv6_with_port() {
        let target = Target::parse("[2001:db8::1]:5432").expect("valid ipv6");

        assert_eq!(target.host(), "2001:db8::1");
        assert_eq!(target.port(), 5432);
        assert_eq!(target.protocol(), Protocol::Postgres);
        assert!(target.is_ip_literal());
        assert_eq!(target.to_string(), "[2001:db8::1]:5432");
    }

    #[test]
    fn parses_bare_ipv6_and_bracketed_ipv6_without_port() {
        let bare = Target::parse("2001:db8::1").expect("valid ipv6");
        assert_eq!(bare.host(), "2001:db8::1");
        assert_eq!(bare.port(), 443);

        let bracketed = Target::parse("[2001:db8::1]").expect("valid ipv6");
        assert_eq!(bracketed.host(), "2001:db8::1");
        assert_eq!(bracketed.port(), 443);
    }

    #[test]
    fn normalizes_trailing_dot_and_case() {
        let target = Target::parse("EXAMPLE.COM.").expect("valid target");

        assert_eq!(target.host(), "example.com");
    }

    #[test]
    fn protocol_can_be_overridden() {
        let target = Target::parse("example.com:8443")
            .expect("valid target")
            .with_protocol(Protocol::Smtp);

        assert_eq!(target.protocol(), Protocol::Smtp);
        assert_eq!(target.port(), 8443);
    }

    #[test]
    fn rejects_invalid_targets() {
        for input in [
            "",
            "https://example.com",
            ":443",
            "example.com:",
            "example.com:0",
            "example.com:65536",
            "bad host",
            "-bad.example",
            "bad-.example",
            "bad..example",
            "[2001:db8::1",
            "[2001:db8::1]443",
        ] {
            assert!(
                Target::parse(input).is_err(),
                "input should be rejected: {input}"
            );
        }
    }

    #[test]
    fn maps_extended_default_ports() {
        assert_eq!(Protocol::for_port(636), Protocol::Ldaps);
        assert_eq!(Protocol::for_port(1_433), Protocol::Mssql);
        assert_eq!(Protocol::for_port(3_389), Protocol::Rdp);
        assert_eq!(Protocol::for_port(4_190), Protocol::ManageSieve);
        assert_eq!(Protocol::for_port(5_900), Protocol::Vnc);
        assert_eq!(Protocol::for_port(6_667), Protocol::Irc);
        assert_eq!(Protocol::for_port(6_697), Protocol::Ircs);
        assert_eq!(Protocol::for_port(119), Protocol::Nntp);
        assert_eq!(Protocol::for_port(563), Protocol::Nntps);
    }

    #[test]
    fn error_display_is_stable() {
        assert_eq!(TargetError::Empty.to_string(), "target is empty");
        assert_eq!(
            TargetError::SchemeNotAllowed.to_string(),
            "target must be host[:port], not a URL"
        );
    }
}
