//! STARTTLS protocol upgrades.

use std::io::{self, Read, Write};

use crate::endpoint::Protocol;
use crate::net::ldap::{self, LdapError};

const MAX_LINE_BYTES: usize = 1_024;
const MAX_RESPONSE_LINES: usize = 64;
const POSTGRES_SSL_REQUEST: [u8; 8] = [0x00, 0x00, 0x00, 0x08, 0x04, 0xd2, 0x16, 0x2f];
const MAX_XMPP_BYTES: usize = 16_384;
const MAX_MYSQL_HANDSHAKE: usize = 65_536;
const MAX_MSSQL_PACKET: usize = 65_536;
const MYSQL_CLIENT_SSL: u32 = 0x0800;
const MYSQL_CLIENT_PROTOCOL_41: u32 = 0x0200;
const MYSQL_CLIENT_SECURE_CONNECTION: u32 = 0x8000;
const MYSQL_CLIENT_PLUGIN_AUTH: u32 = 0x0008_0000;
const XMPP_STARTTLS: &[u8] = b"<starttls xmlns='urn:ietf:params:xml:ns:xmpp-tls'/>";

/// Errors raised during a STARTTLS upgrade.
#[derive(Debug)]
#[non_exhaustive]
pub enum StartTlsError {
    /// A stream operation failed.
    Io(io::Error),
    /// The peer rejected the upgrade.
    Refused,
    /// The peer sent an unexpected or malformed response.
    Protocol,
    /// A response line exceeded the cap.
    LineTooLong,
    /// Too many response lines were received.
    TooManyLines,
    /// The protocol has no STARTTLS state machine.
    Unsupported,
    /// LDAP `StartTLS` failed.
    Ldap(LdapError),
}

impl std::fmt::Display for StartTlsError {
    #[inline]
    fn fmt(&self, formatter: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        match self {
            Self::Io(error) => write!(formatter, "STARTTLS I/O failed: {error}"),
            Self::Refused => formatter.write_str("STARTTLS refused"),
            Self::Protocol => formatter.write_str("unexpected STARTTLS response"),
            Self::LineTooLong => formatter.write_str("STARTTLS response line too long"),
            Self::TooManyLines => formatter.write_str("too many STARTTLS response lines"),
            Self::Unsupported => formatter.write_str("protocol has no STARTTLS upgrade"),
            Self::Ldap(error) => write!(formatter, "LDAP StartTLS failed: {error}"),
        }
    }
}

impl std::error::Error for StartTlsError {
    #[inline]
    fn source(&self) -> Option<&(dyn std::error::Error + 'static)> {
        match self {
            Self::Io(error) => Some(error),
            Self::Ldap(error) => Some(error),
            _ => None,
        }
    }
}

impl From<LdapError> for StartTlsError {
    #[inline]
    fn from(error: LdapError) -> Self {
        Self::Ldap(error)
    }
}

impl From<io::Error> for StartTlsError {
    #[inline]
    fn from(error: io::Error) -> Self {
        Self::Io(error)
    }
}

/// Performs the protocol-specific upgrade before a TLS handshake.
///
/// # Errors
///
/// Returns [`StartTlsError`] for I/O failures, refusal, malformed responses,
/// or a protocol without a state machine.
#[inline]
pub fn upgrade<S>(stream: &mut S, protocol: Protocol) -> Result<(), StartTlsError>
where
    S: Read + Write,
{
    upgrade_with_host(stream, protocol, None)
}

/// Performs the protocol-specific upgrade, with the target host when needed.
///
/// # Errors
///
/// Returns [`StartTlsError`] for I/O failures, refusal, malformed responses,
/// or a protocol without a state machine.
#[inline]
pub fn upgrade_with_host<S>(
    stream: &mut S,
    protocol: Protocol,
    host: Option<&str>,
) -> Result<(), StartTlsError>
where
    S: Read + Write,
{
    match protocol {
        Protocol::Tls
        | Protocol::Smtps
        | Protocol::Imaps
        | Protocol::Pop3s
        | Protocol::Ftps
        | Protocol::Nntps
        | Protocol::Ldaps
        | Protocol::Ircs
        | Protocol::Sips
        | Protocol::Mqtts
        | Protocol::Amqps
        | Protocol::Kafkas
        | Protocol::Stomps => Ok(()),
        Protocol::Smtp => upgrade_smtp(stream),
        Protocol::Imap => upgrade_imap(stream),
        Protocol::Postgres => upgrade_postgres(stream),
        Protocol::Pop3 => upgrade_pop3(stream),
        Protocol::Ftp => upgrade_ftp(stream),
        Protocol::Ldap => upgrade_ldap(stream),
        Protocol::Xmpp => upgrade_xmpp(stream, host),
        Protocol::Vnc => upgrade_vnc(stream),
        Protocol::Rdp => upgrade_rdp(stream),
        Protocol::Irc => upgrade_irc(stream),
        Protocol::Nntp => upgrade_nntp(stream),
        Protocol::ManageSieve => upgrade_managesieve(stream),
        Protocol::Mssql => upgrade_mssql(stream),
        Protocol::Mysql => upgrade_mysql(stream),
        Protocol::Ssh
        | Protocol::Dns
        | Protocol::Doh
        | Protocol::Dot
        | Protocol::Ike
        | Protocol::Ikev1
        | Protocol::Dtls
        | Protocol::Quic
        | Protocol::Doq
        | Protocol::Mqtt
        | Protocol::Amqp
        | Protocol::Kafka
        | Protocol::Nats
        | Protocol::Natss
        | Protocol::Stomp
        | Protocol::H3 => Err(StartTlsError::Unsupported),
    }
}

fn upgrade_vnc<S>(stream: &mut S) -> Result<(), StartTlsError>
where
    S: Read + Write,
{
    let mut version = [0_u8; 12];
    stream.read_exact(&mut version)?;
    if !version.starts_with(b"RFB 003.") || version.last() != Some(&b'\n') {
        return Err(StartTlsError::Protocol);
    }
    stream.write_all(b"RFB 003.008\n")?;
    let mut count = [0_u8; 1];
    stream.read_exact(&mut count)?;
    let count = usize::from(count[0]);
    if count == 0 {
        return Err(StartTlsError::Refused);
    }
    let mut types = vec![0_u8; count];
    stream.read_exact(&mut types)?;
    if !types.contains(&18) {
        return Err(StartTlsError::Refused);
    }
    stream.write_all(&[18])?;
    Ok(())
}

fn upgrade_rdp<S>(stream: &mut S) -> Result<(), StartTlsError>
where
    S: Read + Write,
{
    const REQUEST: [u8; 19] = [
        0x03, 0x00, 0x00, 0x13, 0x0e, 0xe0, 0x00, 0x00, 0x00, 0x00, 0x00, 0x01, 0x00, 0x08, 0x00,
        0x03, 0x00, 0x00, 0x00,
    ];
    stream.write_all(&REQUEST)?;
    let mut header = [0_u8; 4];
    stream.read_exact(&mut header)?;
    if header.first() != Some(&0x03) {
        return Err(StartTlsError::Protocol);
    }
    let length = usize::from(u16::from_be_bytes([
        *header.get(2).ok_or(StartTlsError::Protocol)?,
        *header.get(3).ok_or(StartTlsError::Protocol)?,
    ]));
    if !(11..=1_024).contains(&length) {
        return Err(StartTlsError::Protocol);
    }
    let mut payload = vec![0_u8; length.saturating_sub(4)];
    stream.read_exact(&mut payload)?;
    let response = payload.get(7..15).ok_or(StartTlsError::Protocol)?;
    if response.first() != Some(&0x02) || response.get(2..4) != Some(&[0x08, 0x00][..]) {
        return Err(StartTlsError::Protocol);
    }
    let selected = u32::from_le_bytes(
        response
            .get(4..8)
            .ok_or(StartTlsError::Protocol)?
            .try_into()
            .map_err(|_| StartTlsError::Protocol)?,
    );
    if selected & 0x03 != 0 {
        Ok(())
    } else {
        Err(StartTlsError::Refused)
    }
}

fn upgrade_nntp<S>(stream: &mut S) -> Result<(), StartTlsError>
where
    S: Read + Write,
{
    let greeting = read_line(stream)?.ok_or(StartTlsError::Protocol)?;
    if !matches!(status_code(&greeting), Some(200 | 201)) {
        return Err(StartTlsError::Protocol);
    }
    stream.write_all(b"STARTTLS\r\n")?;
    let response = read_line(stream)?.ok_or(StartTlsError::Protocol)?;
    match status_code(&response) {
        Some(382) => Ok(()),
        Some(400..=599) => Err(StartTlsError::Refused),
        _ => Err(StartTlsError::Protocol),
    }
}

fn upgrade_managesieve<S>(stream: &mut S) -> Result<(), StartTlsError>
where
    S: Read + Write,
{
    let mut lines = 0_usize;
    loop {
        let line = read_line(stream)?.ok_or(StartTlsError::Protocol)?;
        lines = lines.checked_add(1).ok_or(StartTlsError::TooManyLines)?;
        if lines > MAX_RESPONSE_LINES {
            return Err(StartTlsError::TooManyLines);
        }
        if line.starts_with(b"OK") {
            break;
        }
        if line.starts_with(b"NO") || line.starts_with(b"BYE") {
            return Err(StartTlsError::Refused);
        }
    }
    stream.write_all(b"STARTTLS\r\n")?;
    let response = read_line(stream)?.ok_or(StartTlsError::Protocol)?;
    if response.starts_with(b"OK") {
        Ok(())
    } else if response.starts_with(b"NO") || response.starts_with(b"BYE") {
        Err(StartTlsError::Refused)
    } else {
        Err(StartTlsError::Protocol)
    }
}

fn upgrade_irc<S>(stream: &mut S) -> Result<(), StartTlsError>
where
    S: Read + Write,
{
    stream.write_all(b"CAP LS 302\r\nNICK sk3w3r\r\nUSER sk3w3r 0 * :sk3w3r\r\nSTARTTLS\r\n")?;
    let mut lines = 0_usize;
    loop {
        let line = read_line(stream)?.ok_or(StartTlsError::Protocol)?;
        lines = lines.checked_add(1).ok_or(StartTlsError::TooManyLines)?;
        if lines > MAX_RESPONSE_LINES {
            return Err(StartTlsError::TooManyLines);
        }
        if line.starts_with(b"PING ") {
            stream.write_all(b"PONG :sk3w3r\r\n")?;
            continue;
        }
        match irc_numeric(&line) {
            Some(670) => return Ok(()),
            Some(400..=599 | 691) => return Err(StartTlsError::Refused),
            _ => {}
        }
    }
}

fn irc_numeric(line: &[u8]) -> Option<u16> {
    let mut parts = line.split(|byte| *byte == b' ');
    let first = parts.next()?;
    let numeric = if first.starts_with(b":") {
        parts.next()?
    } else {
        first
    };
    if numeric.len() != 3 || !numeric.iter().all(u8::is_ascii_digit) {
        return None;
    }
    std::str::from_utf8(numeric).ok()?.parse().ok()
}

fn upgrade_mssql<S>(stream: &mut S) -> Result<(), StartTlsError>
where
    S: Read + Write,
{
    stream.write_all(&mssql_prelogin())?;
    let mut header = [0_u8; 8];
    stream.read_exact(&mut header)?;
    let packet_type = *header.first().ok_or(StartTlsError::Protocol)?;
    if packet_type != 0x04 && packet_type != 0x12 {
        return Err(StartTlsError::Protocol);
    }
    let length = usize::from(u16::from_be_bytes([
        *header.get(2).ok_or(StartTlsError::Protocol)?,
        *header.get(3).ok_or(StartTlsError::Protocol)?,
    ]));
    if !(8..=MAX_MSSQL_PACKET).contains(&length) {
        return Err(StartTlsError::Protocol);
    }
    let mut payload = vec![0_u8; length.saturating_sub(8)];
    stream.read_exact(&mut payload)?;
    let mut position = 0_usize;
    loop {
        let token = *payload.get(position).ok_or(StartTlsError::Protocol)?;
        position = position.checked_add(1).ok_or(StartTlsError::Protocol)?;
        if token == 0xff {
            return Err(StartTlsError::Refused);
        }
        let offset = (usize::from(*payload.get(position).ok_or(StartTlsError::Protocol)?) << 8)
            | usize::from(
                *payload
                    .get(position.saturating_add(1))
                    .ok_or(StartTlsError::Protocol)?,
            );
        position = position.checked_add(2).ok_or(StartTlsError::Protocol)?;
        let option_length = (usize::from(*payload.get(position).ok_or(StartTlsError::Protocol)?)
            << 8)
            | usize::from(
                *payload
                    .get(position.saturating_add(1))
                    .ok_or(StartTlsError::Protocol)?,
            );
        position = position.checked_add(2).ok_or(StartTlsError::Protocol)?;
        if offset
            .checked_add(option_length)
            .is_none_or(|end| end > payload.len())
        {
            return Err(StartTlsError::Protocol);
        }
        if token != 0x01 {
            continue;
        }
        let value = *payload.get(offset).ok_or(StartTlsError::Protocol)?;
        return match value {
            0x01 | 0x03 => Ok(()),
            0x00 | 0x02 => Err(StartTlsError::Refused),
            _ => Err(StartTlsError::Protocol),
        };
    }
}

fn mssql_prelogin() -> Vec<u8> {
    let mut payload = Vec::with_capacity(18);
    payload.extend_from_slice(&[0x00, 0x00, 0x0b, 0x00, 0x06]);
    payload.extend_from_slice(&[0x01, 0x00, 0x11, 0x00, 0x01]);
    payload.push(0xff);
    payload.extend_from_slice(&[0_u8; 6]);
    payload.push(0x01);
    let length = u16::try_from(payload.len().saturating_add(8)).unwrap_or(u16::MAX);
    let mut packet = Vec::with_capacity(payload.len().saturating_add(8));
    packet.push(0x12);
    packet.push(0x01);
    packet.extend_from_slice(&length.to_be_bytes());
    packet.extend_from_slice(&[0_u8; 4]);
    packet.extend_from_slice(&payload);
    packet
}

fn upgrade_mysql<S>(stream: &mut S) -> Result<(), StartTlsError>
where
    S: Read + Write,
{
    let handshake = read_mysql_packet(stream)?;
    if handshake.first().copied() != Some(10) {
        return Err(StartTlsError::Refused);
    }
    let mut position = 1_usize;
    let mut version_end = position;
    while handshake
        .get(version_end)
        .copied()
        .is_some_and(|byte| byte != 0)
    {
        version_end = version_end.saturating_add(1);
    }
    if handshake.get(version_end).copied() != Some(0) {
        return Err(StartTlsError::Protocol);
    }
    position = version_end.saturating_add(1);
    position = skip_bytes(&handshake, position, 4 + 8 + 1)?;
    let capability_low = mysql_u16(&handshake, position)?;
    position = position.saturating_add(2 + 1 + 2);
    let capability_high = mysql_u16(&handshake, position)?;
    let capabilities = u32::from(capability_low) | (u32::from(capability_high) << 16);
    if capabilities & MYSQL_CLIENT_SSL == 0 {
        return Err(StartTlsError::Unsupported);
    }
    let client_capabilities = MYSQL_CLIENT_SSL
        | MYSQL_CLIENT_PROTOCOL_41
        | MYSQL_CLIENT_SECURE_CONNECTION
        | MYSQL_CLIENT_PLUGIN_AUTH;
    let mut request = Vec::with_capacity(32);
    request.extend_from_slice(&client_capabilities.to_le_bytes());
    request.extend_from_slice(&0x0100_0000_u32.to_le_bytes());
    request.push(0x21);
    request.extend_from_slice(&[0_u8; 23]);
    write_mysql_packet(stream, 1, &request)?;
    Ok(())
}

fn read_mysql_packet<S>(stream: &mut S) -> Result<Vec<u8>, StartTlsError>
where
    S: Read,
{
    let mut header = [0_u8; 4];
    stream.read_exact(&mut header)?;
    let length =
        usize::from(header[0]) | (usize::from(header[1]) << 8) | (usize::from(header[2]) << 16);
    if length == 0 || length > MAX_MYSQL_HANDSHAKE {
        return Err(StartTlsError::Protocol);
    }
    let mut payload = vec![0_u8; length];
    stream.read_exact(&mut payload)?;
    Ok(payload)
}

fn write_mysql_packet<S>(stream: &mut S, sequence: u8, payload: &[u8]) -> Result<(), StartTlsError>
where
    S: Write,
{
    let length = u32::try_from(payload.len()).map_err(|_| StartTlsError::Protocol)?;
    if length > 0x00ff_ffff {
        return Err(StartTlsError::Protocol);
    }
    let bytes = length.to_le_bytes();
    let header = [
        *bytes.first().ok_or(StartTlsError::Protocol)?,
        *bytes.get(1).ok_or(StartTlsError::Protocol)?,
        *bytes.get(2).ok_or(StartTlsError::Protocol)?,
        sequence,
    ];
    stream.write_all(&header)?;
    stream.write_all(payload)?;
    Ok(())
}

fn mysql_u16(data: &[u8], position: usize) -> Result<u16, StartTlsError> {
    let low = *data.get(position).ok_or(StartTlsError::Protocol)?;
    let high = *data
        .get(position.saturating_add(1))
        .ok_or(StartTlsError::Protocol)?;
    Ok(u16::from(low) | (u16::from(high) << 8))
}

fn skip_bytes(data: &[u8], position: usize, count: usize) -> Result<usize, StartTlsError> {
    let end = position.checked_add(count).ok_or(StartTlsError::Protocol)?;
    if end > data.len() {
        return Err(StartTlsError::Protocol);
    }
    Ok(end)
}

fn upgrade_xmpp<S>(stream: &mut S, host: Option<&str>) -> Result<(), StartTlsError>
where
    S: Read + Write,
{
    let host = host.unwrap_or("localhost");
    let header = format!(
        "<stream:stream to='{host}' xmlns='jabber:client' xmlns:stream='http://etherx.jabber.org/streams' version='1.0'>"
    );
    stream.write_all(header.as_bytes())?;
    let features = read_xml_until(
        stream,
        &[
            b"<starttls",
            b"<failure",
            b"</stream:features>",
            b"</stream:stream>",
        ],
    )?;
    if !features.ends_with(b"<starttls") {
        return Err(StartTlsError::Refused);
    }
    stream.write_all(XMPP_STARTTLS)?;
    let response = read_xml_until(stream, &[b"<proceed", b"<failure", b"</stream:stream"])?;
    if !response.ends_with(b"<proceed") {
        return Err(StartTlsError::Refused);
    }
    read_xml_until(stream, &[b">"])?;
    Ok(())
}

fn read_xml_until<S>(stream: &mut S, tokens: &[&[u8]]) -> Result<Vec<u8>, StartTlsError>
where
    S: Read,
{
    let mut output = Vec::new();
    let mut byte = [0_u8; 1];
    while output.len() < MAX_XMPP_BYTES {
        if stream.read(&mut byte)? == 0 {
            return Err(StartTlsError::Protocol);
        }
        output.push(byte[0]);
        if tokens.iter().any(|token| output.ends_with(token)) {
            return Ok(output);
        }
    }
    Err(StartTlsError::LineTooLong)
}

fn upgrade_ldap<S>(stream: &mut S) -> Result<(), StartTlsError>
where
    S: Read + Write,
{
    ldap::starttls(stream)?;
    Ok(())
}

fn upgrade_smtp<S>(stream: &mut S) -> Result<(), StartTlsError>
where
    S: Read + Write,
{
    let greeting = read_line(stream)?.ok_or(StartTlsError::Protocol)?;
    if status_code(&greeting) != Some(220) {
        return Err(StartTlsError::Protocol);
    }

    stream.write_all(b"EHLO qsonar\r\n")?;
    let mut lines = 0_usize;
    loop {
        let line = read_line(stream)?.ok_or(StartTlsError::Protocol)?;
        lines = lines.checked_add(1).ok_or(StartTlsError::TooManyLines)?;
        if lines > MAX_RESPONSE_LINES {
            return Err(StartTlsError::TooManyLines);
        }
        if status_code(&line) != Some(250) {
            return Err(StartTlsError::Protocol);
        }
        match line.get(3) {
            Some(b' ') => break,
            Some(b'-') => {}
            _ => return Err(StartTlsError::Protocol),
        }
    }

    stream.write_all(b"STARTTLS\r\n")?;
    let response = read_line(stream)?.ok_or(StartTlsError::Protocol)?;
    match status_code(&response) {
        Some(220) => Ok(()),
        Some(400..=599) => Err(StartTlsError::Refused),
        _ => Err(StartTlsError::Protocol),
    }
}

fn upgrade_imap<S>(stream: &mut S) -> Result<(), StartTlsError>
where
    S: Read + Write,
{
    let greeting = read_line(stream)?.ok_or(StartTlsError::Protocol)?;
    if !greeting.starts_with(b"* OK") && !greeting.starts_with(b"* PREAUTH") {
        return Err(StartTlsError::Protocol);
    }

    stream.write_all(b"a001 STARTTLS\r\n")?;
    let mut lines = 0_usize;
    loop {
        let line = read_line(stream)?.ok_or(StartTlsError::Protocol)?;
        lines = lines.checked_add(1).ok_or(StartTlsError::TooManyLines)?;
        if lines > MAX_RESPONSE_LINES {
            return Err(StartTlsError::TooManyLines);
        }
        if line.starts_with(b"a001 OK") {
            return Ok(());
        }
        if line.starts_with(b"a001 NO") || line.starts_with(b"a001 BAD") {
            return Err(StartTlsError::Refused);
        }
    }
}

fn upgrade_postgres<S>(stream: &mut S) -> Result<(), StartTlsError>
where
    S: Read + Write,
{
    stream.write_all(&POSTGRES_SSL_REQUEST)?;
    let mut response = [0_u8; 1];
    stream.read_exact(&mut response)?;
    match response.first() {
        Some(b'S') => Ok(()),
        Some(b'N') => Err(StartTlsError::Refused),
        _ => Err(StartTlsError::Protocol),
    }
}

fn upgrade_pop3<S>(stream: &mut S) -> Result<(), StartTlsError>
where
    S: Read + Write,
{
    let greeting = read_line(stream)?.ok_or(StartTlsError::Protocol)?;
    if !greeting.starts_with(b"+OK") {
        return Err(StartTlsError::Protocol);
    }

    stream.write_all(b"STLS\r\n")?;
    let response = read_line(stream)?.ok_or(StartTlsError::Protocol)?;
    if response.starts_with(b"+OK") {
        Ok(())
    } else if response.starts_with(b"-ERR") {
        Err(StartTlsError::Refused)
    } else {
        Err(StartTlsError::Protocol)
    }
}

fn upgrade_ftp<S>(stream: &mut S) -> Result<(), StartTlsError>
where
    S: Read + Write,
{
    let greeting = read_line(stream)?.ok_or(StartTlsError::Protocol)?;
    if status_code(&greeting) != Some(220) {
        return Err(StartTlsError::Protocol);
    }

    stream.write_all(b"AUTH TLS\r\n")?;
    let response = read_line(stream)?.ok_or(StartTlsError::Protocol)?;
    match status_code(&response) {
        Some(234) => Ok(()),
        Some(400..=599) => Err(StartTlsError::Refused),
        _ => Err(StartTlsError::Protocol),
    }
}

fn read_line<S>(stream: &mut S) -> Result<Option<Vec<u8>>, StartTlsError>
where
    S: Read,
{
    let mut line = Vec::new();
    let mut byte = [0_u8; 1];

    loop {
        if stream.read(&mut byte)? == 0 {
            if line.is_empty() {
                return Ok(None);
            }
            return Err(StartTlsError::Protocol);
        }
        if byte.first() == Some(&b'\n') {
            break;
        }
        if line.len() >= MAX_LINE_BYTES {
            return Err(StartTlsError::LineTooLong);
        }
        if let Some(value) = byte.first() {
            line.push(*value);
        }
    }

    if line.last() == Some(&b'\r') {
        line.pop();
    }

    Ok(Some(line))
}

fn status_code(line: &[u8]) -> Option<u16> {
    let digits = line.get(..3)?;
    std::str::from_utf8(digits).ok()?.parse().ok()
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

    use super::{StartTlsError, upgrade, upgrade_with_host};
    use crate::endpoint::Protocol;
    use std::io::{self, Cursor, Read, Write};
    use std::vec::Vec;

    struct Scripted {
        input: Cursor<Vec<u8>>,
        output: Vec<u8>,
    }

    impl Scripted {
        fn new(input: &[u8]) -> Self {
            Self {
                input: Cursor::new(input.to_vec()),
                output: Vec::new(),
            }
        }
    }

    impl Read for Scripted {
        fn read(&mut self, buffer: &mut [u8]) -> io::Result<usize> {
            self.input.read(buffer)
        }
    }

    impl Write for Scripted {
        fn write(&mut self, buffer: &[u8]) -> io::Result<usize> {
            self.output.extend_from_slice(buffer);
            Ok(buffer.len())
        }

        fn flush(&mut self) -> io::Result<()> {
            Ok(())
        }
    }

    #[test]
    fn upgrades_smtp() {
        let mut stream =
            Scripted::new(b"220 ready\r\n250-mail\r\n250 STARTTLS\r\n220 go ahead\r\n");
        upgrade(&mut stream, Protocol::Smtp).expect("smtp upgrade");

        assert_eq!(stream.output, b"EHLO qsonar\r\nSTARTTLS\r\n".to_vec());
    }

    #[test]
    fn upgrades_imap() {
        let mut stream = Scripted::new(b"* OK ready\r\na001 OK begin\r\n");
        upgrade(&mut stream, Protocol::Imap).expect("imap upgrade");

        assert_eq!(stream.output, b"a001 STARTTLS\r\n".to_vec());
    }

    #[test]
    fn upgrades_vnc_tls_security() {
        let mut response = b"RFB 003.008\n".to_vec();
        response.extend_from_slice(&[1, 18]);
        let mut stream = Scripted::new(&response);
        upgrade(&mut stream, Protocol::Vnc).expect("vnc upgrade");
        assert_eq!(stream.output, b"RFB 003.008\n\x12".to_vec());

        let mut response = b"RFB 003.008\n".to_vec();
        response.extend_from_slice(&[1, 2]);
        let mut stream = Scripted::new(&response);
        assert!(matches!(
            upgrade(&mut stream, Protocol::Vnc),
            Err(StartTlsError::Refused)
        ));
    }

    #[test]
    fn upgrades_rdp_negotiation() {
        let mut response = vec![
            0x03, 0x00, 0x00, 0x13, 0x0e, 0xd0, 0x00, 0x00, 0x12, 0x34, 0x00,
        ];
        response.extend_from_slice(&[0x02, 0x00, 0x08, 0x00, 0x01, 0x00, 0x00, 0x00]);
        let mut stream = Scripted::new(&response);
        upgrade(&mut stream, Protocol::Rdp).expect("rdp upgrade");
        assert_eq!(stream.output.len(), 19);
        assert_eq!(stream.output.first().copied(), Some(0x03));

        let mut response = vec![
            0x03, 0x00, 0x00, 0x13, 0x0e, 0xd0, 0x00, 0x00, 0x12, 0x34, 0x00,
        ];
        response.extend_from_slice(&[0x02, 0x00, 0x08, 0x00, 0x00, 0x00, 0x00, 0x00]);
        let mut stream = Scripted::new(&response);
        assert!(matches!(
            upgrade(&mut stream, Protocol::Rdp),
            Err(StartTlsError::Refused)
        ));
    }

    #[test]
    fn upgrades_nntp() {
        let mut stream = Scripted::new(b"200 ready\r\n382 continue\r\n");
        upgrade(&mut stream, Protocol::Nntp).expect("nntp upgrade");
        assert_eq!(stream.output, b"STARTTLS\r\n".to_vec());
    }

    #[test]
    fn upgrades_managesieve() {
        let mut stream =
            Scripted::new(b"\"IMPLEMENTATION\" \"test\"\r\nOK \"ready\"\r\nOK \"begin\"\r\n");
        upgrade(&mut stream, Protocol::ManageSieve).expect("managesieve upgrade");
        assert_eq!(stream.output, b"STARTTLS\r\n".to_vec());
    }

    #[test]
    fn upgrades_irc() {
        let mut stream = Scripted::new(b":server 670 sk3w3r :STARTTLS successful\r\n");
        upgrade(&mut stream, Protocol::Irc).expect("irc upgrade");
        assert_eq!(
            stream.output,
            b"CAP LS 302\r\nNICK sk3w3r\r\nUSER sk3w3r 0 * :sk3w3r\r\nSTARTTLS\r\n".to_vec()
        );
    }

    #[test]
    fn upgrades_mssql_prelogin() {
        let payload = [0x01, 0x00, 0x06, 0x00, 0x01, 0xff, 0x01];
        let length = u16::try_from(payload.len().saturating_add(8)).expect("length");
        let mut response = vec![0x04, 0x01];
        response.extend_from_slice(&length.to_be_bytes());
        response.extend_from_slice(&[0_u8; 4]);
        response.extend_from_slice(&payload);
        let mut stream = Scripted::new(&response);
        upgrade(&mut stream, Protocol::Mssql).expect("mssql upgrade");
        assert_eq!(stream.output.first().copied(), Some(0x12));
        assert_eq!(stream.output.get(1).copied(), Some(0x01));

        let refusals = [0x00_u8, 0x02];
        for value in refusals {
            let payload = [0x01, 0x00, 0x06, 0x00, 0x01, 0xff, value];
            let length = u16::try_from(payload.len().saturating_add(8)).expect("length");
            let mut response = vec![0x04, 0x01];
            response.extend_from_slice(&length.to_be_bytes());
            response.extend_from_slice(&[0_u8; 4]);
            response.extend_from_slice(&payload);
            let mut stream = Scripted::new(&response);
            assert!(matches!(
                upgrade(&mut stream, Protocol::Mssql),
                Err(StartTlsError::Refused)
            ));
        }
    }

    #[test]
    fn implicit_tls_protocols_need_no_upgrade() {
        for protocol in [
            Protocol::Nntps,
            Protocol::Ldaps,
            Protocol::Ircs,
            Protocol::Sips,
            Protocol::Mqtts,
        ] {
            let mut stream = Scripted::new(b"");
            upgrade(&mut stream, protocol).expect("implicit tls");
            assert_eq!(stream.output.len(), 0);
        }
    }

    #[test]
    fn upgrades_ldap() {
        let response = [
            0x30, 0x0c, 0x02, 0x01, 0x01, 0x78, 0x07, 0x0a, 0x01, 0x00, 0x04, 0x00, 0x04, 0x00,
        ];
        let mut stream = Scripted::new(&response);
        upgrade(&mut stream, Protocol::Ldap).expect("ldap upgrade");
        assert_eq!(
            stream.output,
            vec![
                0x30, 0x1d, 0x02, 0x01, 0x01, 0x77, 0x18, 0x80, 0x16, 0x31, 0x2e, 0x33, 0x2e, 0x36,
                0x2e, 0x31, 0x2e, 0x34, 0x2e, 0x31, 0x2e, 0x31, 0x34, 0x36, 0x36, 0x2e, 0x32, 0x30,
                0x30, 0x33, 0x37,
            ]
        );

        let mut refused = Scripted::new(&[
            0x30, 0x0c, 0x02, 0x01, 0x01, 0x78, 0x07, 0x0a, 0x01, 0x35, 0x04, 0x00, 0x04, 0x00,
        ]);
        assert!(matches!(
            upgrade(&mut refused, Protocol::Ldap),
            Err(StartTlsError::Ldap(_))
        ));
    }

    #[test]
    fn upgrades_xmpp() {
        let features = b"<?xml version='1.0'?><stream:stream><stream:features><starttls xmlns='urn:ietf:params:xml:ns:xmpp-tls'><required/></starttls></stream:features><proceed xmlns='urn:ietf:params:xml:ns:xmpp-tls'/>";
        let mut stream = Scripted::new(features);
        upgrade_with_host(&mut stream, Protocol::Xmpp, Some("example.com")).expect("xmpp upgrade");
        let output = String::from_utf8(stream.output).expect("utf8");
        assert!(output.starts_with("<stream:stream to='example.com'"));
        assert!(output.ends_with("<starttls xmlns='urn:ietf:params:xml:ns:xmpp-tls'/>"));

        let mut refused = Scripted::new(b"<stream:stream><stream:features></stream:features>");
        assert!(matches!(
            upgrade_with_host(&mut refused, Protocol::Xmpp, Some("example.com")),
            Err(StartTlsError::Refused)
        ));
    }

    #[test]
    fn upgrades_mysql() {
        let mut handshake = vec![
            0x0a, b'8', b'.', b'0', 0, 1, 2, 3, 4, 1, 2, 3, 4, 5, 6, 7, 8, 0,
        ];
        handshake.extend_from_slice(&[0x00, 0x0a, 0x21, 0, 0, 0, 0]);
        let mut input = vec![0x19, 0, 0, 0];
        input.extend_from_slice(&handshake);
        let mut stream = Scripted::new(&input);
        upgrade(&mut stream, Protocol::Mysql).expect("mysql upgrade");
        let mut expected = vec![
            0x20, 0, 0, 1, 0x00, 0x8a, 0x08, 0x00, 0x00, 0x00, 0x00, 0x01, 0x21,
        ];
        expected.extend_from_slice(&[0_u8; 23]);
        assert_eq!(stream.output, expected);

        let mut no_ssl = vec![
            0x19, 0, 0, 0, 0x0a, b'8', b'.', b'0', 0, 1, 2, 3, 4, 1, 2, 3, 4, 5, 6, 7, 8, 0,
        ];
        no_ssl.extend_from_slice(&[0x00, 0x00, 0x21, 0, 0, 0, 0]);
        let mut refused = Scripted::new(&no_ssl);
        assert!(matches!(
            upgrade(&mut refused, Protocol::Mysql),
            Err(StartTlsError::Unsupported)
        ));
    }

    #[test]
    fn upgrades_postgres_and_handles_refusal() {
        let mut accepted = Scripted::new(b"S");
        upgrade(&mut accepted, Protocol::Postgres).expect("postgres upgrade");
        assert_eq!(
            accepted.output,
            vec![0x00, 0x00, 0x00, 0x08, 0x04, 0xd2, 0x16, 0x2f]
        );

        let mut refused = Scripted::new(b"N");
        assert!(matches!(
            upgrade(&mut refused, Protocol::Postgres),
            Err(StartTlsError::Refused)
        ));
    }

    #[test]
    fn upgrades_pop3_and_ftp() {
        let mut pop3 = Scripted::new(b"+OK ready\r\n+OK begin\r\n");
        upgrade(&mut pop3, Protocol::Pop3).expect("pop3 upgrade");
        assert_eq!(pop3.output, b"STLS\r\n".to_vec());

        let mut ftp = Scripted::new(b"220 ready\r\n234 go\r\n");
        upgrade(&mut ftp, Protocol::Ftp).expect("ftp upgrade");
        assert_eq!(ftp.output, b"AUTH TLS\r\n".to_vec());

        let mut refused = Scripted::new(b"+OK ready\r\n-ERR no\r\n");
        assert!(matches!(
            upgrade(&mut refused, Protocol::Pop3),
            Err(StartTlsError::Refused)
        ));
    }

    #[test]
    fn rejects_unexpected_and_oversized_responses() {
        let mut bad_greeting = Scripted::new(b"200 no\r\n");
        assert!(matches!(
            upgrade(&mut bad_greeting, Protocol::Smtp),
            Err(StartTlsError::Protocol)
        ));

        let mut long_line = Scripted::new(&[b'a'; 2_000]);
        assert!(matches!(
            upgrade(&mut long_line, Protocol::Imap),
            Err(StartTlsError::LineTooLong)
        ));

        let mut tls = Scripted::new(b"");
        upgrade(&mut tls, Protocol::Tls).expect("direct TLS has no upgrade");
        assert_eq!(tls.output.len(), 0);
    }
}
