//! Bounded HTTP/3 framing and static-table QPACK.
//!
//! The client advertises a zero-capacity QPACK dynamic table and decodes only
//! static-table references and literal fields. Response bodies are counted,
//! not retained.

use std::fmt;

use crate::net::hpack;

const MAX_FIELD_SECTION_BYTES: usize = 64 * 1024;
const MAX_HEADER_COUNT: usize = 128;
const MAX_STRING_BYTES: usize = 16 * 1024;
const MAX_SETTINGS_BYTES: usize = 4 * 1024;
const MAX_SETTINGS_COUNT: usize = 32;

const FRAME_DATA: u64 = 0x00;
const FRAME_HEADERS: u64 = 0x01;
const FRAME_SETTINGS: u64 = 0x04;
const FRAME_PUSH_PROMISE: u64 = 0x05;

const SETTING_QPACK_MAX_TABLE_CAPACITY: u64 = 0x01;
const SETTING_QPACK_BLOCKED_STREAMS: u64 = 0x07;
const SETTING_MAX_FIELD_SECTION_SIZE: u64 = 0x06;

const MAX_TABLE_CAPACITY: u64 = 0;
const MAX_BLOCKED_STREAMS: u64 = 0;
const MAX_FIELD_SECTION_SIZE: u64 = 65_536;

/// HTTP/3 encoding or decoding failure.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Error {
    /// More data is needed to finish the frame or field section.
    Incomplete,
    /// The frame, settings, or field section is malformed.
    Invalid,
    /// A bounded size was exceeded.
    TooLarge,
    /// A dynamic-table or post-base reference was received.
    Unsupported,
    /// The response did not contain a final `:status`.
    MissingStatus,
}

impl fmt::Display for Error {
    fn fmt(&self, formatter: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::Incomplete => formatter.write_str("incomplete HTTP/3 data"),
            Self::Invalid => formatter.write_str("malformed HTTP/3 data"),
            Self::TooLarge => formatter.write_str("HTTP/3 data exceeds a size cap"),
            Self::Unsupported => formatter.write_str("unsupported HTTP/3 field reference"),
            Self::MissingStatus => formatter.write_str("HTTP/3 response missing :status"),
        }
    }
}

/// One HTTP/3 GET request.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Request {
    authority: String,
    path: String,
}

impl Request {
    pub const fn new(authority: String, path: String) -> Self {
        Self { authority, path }
    }
}

/// Parsed HTTP/3 response.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Response {
    pub status: u16,
    pub headers: Vec<(String, String)>,
    pub body_bytes: usize,
    pub complete: bool,
    pub server_settings: bool,
}

/// HTTP/3 settings advertised by the server.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct Settings {
    pub max_table_capacity: u64,
    pub blocked_streams: u64,
    pub max_field_section_size: u64,
}

impl Settings {
    const fn new() -> Self {
        Self {
            max_table_capacity: 0,
            blocked_streams: 0,
            max_field_section_size: u64::MAX,
        }
    }
}

/// Builds the client control-stream payload: stream type plus SETTINGS.
pub fn client_settings() -> Result<Vec<u8>, Error> {
    let mut payload = Vec::new();
    append_setting(
        &mut payload,
        SETTING_QPACK_MAX_TABLE_CAPACITY,
        MAX_TABLE_CAPACITY,
    )?;
    append_setting(
        &mut payload,
        SETTING_QPACK_BLOCKED_STREAMS,
        MAX_BLOCKED_STREAMS,
    )?;
    append_setting(
        &mut payload,
        SETTING_MAX_FIELD_SECTION_SIZE,
        MAX_FIELD_SECTION_SIZE,
    )?;
    let mut stream = Vec::new();
    stream.push(0x00);
    append_frame(&mut stream, FRAME_SETTINGS, &payload)?;
    Ok(stream)
}

/// Builds one request stream payload: a single HEADERS frame.
pub fn request_stream(request: &Request) -> Result<Vec<u8>, Error> {
    let mut section = Vec::new();
    section.push(0x00);
    section.push(0x00);
    append_indexed(&mut section, 17)?;
    append_indexed(&mut section, 23)?;
    append_literal_name(&mut section, 0)?;
    append_string(&mut section, request.authority.as_bytes())?;
    if request.path == "/" {
        append_indexed(&mut section, 1)?;
    } else {
        append_literal_name(&mut section, 1)?;
        append_string(&mut section, request.path.as_bytes())?;
    }
    append_indexed(&mut section, 29)?;
    append_literal_name(&mut section, 95)?;
    append_string(&mut section, b"sk3w3r/0.1")?;
    let mut stream = Vec::new();
    append_frame(&mut stream, FRAME_HEADERS, &section)?;
    Ok(stream)
}

/// Parses a server control stream containing an initial SETTINGS frame.
pub fn parse_settings(data: &[u8]) -> Result<Settings, Error> {
    let mut position = 0_usize;
    let stream_type = read_varint(data, &mut position).ok_or(Error::Incomplete)?;
    if stream_type != 0 {
        return Err(Error::Invalid);
    }
    let frame_type = read_varint(data, &mut position).ok_or(Error::Incomplete)?;
    if frame_type != FRAME_SETTINGS {
        return Err(Error::Invalid);
    }
    let length = read_varint(data, &mut position).ok_or(Error::Incomplete)?;
    let length = usize::try_from(length).map_err(|_| Error::TooLarge)?;
    if length > MAX_SETTINGS_BYTES {
        return Err(Error::TooLarge);
    }
    let end = position.checked_add(length).ok_or(Error::TooLarge)?;
    let payload = data.get(position..end).ok_or(Error::Incomplete)?;
    let mut settings = Settings::new();
    let mut settings_position = 0_usize;
    let mut count = 0_usize;
    while settings_position < payload.len() {
        let identifier = read_varint(payload, &mut settings_position).ok_or(Error::Invalid)?;
        let value = read_varint(payload, &mut settings_position).ok_or(Error::Invalid)?;
        count = count.checked_add(1).ok_or(Error::TooLarge)?;
        if count > MAX_SETTINGS_COUNT {
            return Err(Error::TooLarge);
        }
        match identifier {
            SETTING_QPACK_MAX_TABLE_CAPACITY => settings.max_table_capacity = value,
            SETTING_QPACK_BLOCKED_STREAMS => settings.blocked_streams = value,
            SETTING_MAX_FIELD_SECTION_SIZE => settings.max_field_section_size = value,
            _ => {}
        }
    }
    Ok(settings)
}

/// Parses a complete response stream ending in FIN.
pub fn parse_response(data: &[u8], complete: bool) -> Result<Response, Error> {
    let mut position = 0_usize;
    let mut status = 0_u16;
    let mut headers = Vec::new();
    let mut body_bytes = 0_usize;
    let mut saw_final = false;
    while position < data.len() {
        let frame_type = read_varint(data, &mut position).ok_or(Error::Invalid)?;
        let length = read_varint(data, &mut position).ok_or(Error::Invalid)?;
        let length = usize::try_from(length).map_err(|_| Error::TooLarge)?;
        let end = position.checked_add(length).ok_or(Error::TooLarge)?;
        let payload = data.get(position..end).ok_or(Error::Invalid)?;
        position = end;
        match frame_type {
            FRAME_DATA => {
                body_bytes = body_bytes.checked_add(length).ok_or(Error::TooLarge)?;
            }
            FRAME_HEADERS => {
                let fields = decode_field_section(payload)?;
                let mut interim = false;
                for (name, value) in fields {
                    if name == ":status" {
                        let parsed = value.parse::<u16>().map_err(|_| Error::Invalid)?;
                        if parsed >= 200 {
                            status = parsed;
                            saw_final = true;
                        } else {
                            interim = true;
                        }
                    } else if !interim {
                        headers.push((name, value));
                    }
                }
            }
            FRAME_PUSH_PROMISE => return Err(Error::Unsupported),
            _ => {}
        }
    }
    if !saw_final || status == 0 {
        return Err(Error::MissingStatus);
    }
    Ok(Response {
        status,
        headers,
        body_bytes,
        complete,
        server_settings: false,
    })
}

fn append_setting(output: &mut Vec<u8>, identifier: u64, value: u64) -> Result<(), Error> {
    append_varint(output, identifier)?;
    append_varint(output, value)
}

fn append_frame(output: &mut Vec<u8>, frame_type: u64, payload: &[u8]) -> Result<(), Error> {
    append_varint(output, frame_type)?;
    append_varint(
        output,
        u64::try_from(payload.len()).map_err(|_| Error::TooLarge)?,
    )?;
    output.extend_from_slice(payload);
    Ok(())
}

fn append_indexed(output: &mut Vec<u8>, index: u64) -> Result<(), Error> {
    if index >= 64 {
        return Err(Error::TooLarge);
    }
    output.push(0xc0 | u8::try_from(index).map_err(|_| Error::TooLarge)?);
    Ok(())
}

fn append_literal_name(output: &mut Vec<u8>, index: u64) -> Result<(), Error> {
    let prefix = index.min(15);
    output.push(0x50 | u8::try_from(prefix).map_err(|_| Error::TooLarge)?);
    if index >= 15 {
        append_continuation(output, index.checked_sub(15).ok_or(Error::TooLarge)?)?;
    }
    Ok(())
}

fn append_string(output: &mut Vec<u8>, value: &[u8]) -> Result<(), Error> {
    let length = value.len();
    if length < 127 {
        output.push(u8::try_from(length).map_err(|_| Error::TooLarge)?);
    } else {
        output.push(0x7f);
        append_continuation(
            output,
            u64::try_from(length)
                .map_err(|_| Error::TooLarge)?
                .checked_sub(127)
                .ok_or(Error::TooLarge)?,
        )?;
    }
    output.extend_from_slice(value);
    Ok(())
}

fn append_continuation(output: &mut Vec<u8>, mut value: u64) -> Result<(), Error> {
    while value >= 128 {
        output.push(u8::try_from(value & 0x7f).map_err(|_| Error::TooLarge)? | 0x80);
        value >>= 7;
    }
    output.push(u8::try_from(value).map_err(|_| Error::TooLarge)?);
    Ok(())
}

fn append_varint(output: &mut Vec<u8>, value: u64) -> Result<(), Error> {
    if value < 64 {
        output.push(u8::try_from(value).map_err(|_| Error::TooLarge)?);
    } else if value < 16_384 {
        let value = u16::try_from(value)
            .map_err(|_| Error::TooLarge)?
            .checked_add(0x4000)
            .ok_or(Error::TooLarge)?;
        output.extend_from_slice(&value.to_be_bytes());
    } else if value < 1_073_741_824 {
        let value = u32::try_from(value)
            .map_err(|_| Error::TooLarge)?
            .checked_add(0x8000_0000)
            .ok_or(Error::TooLarge)?;
        output.extend_from_slice(&value.to_be_bytes());
    } else {
        let value = value
            .checked_add(0xc000_0000_0000_0000)
            .ok_or(Error::TooLarge)?;
        output.extend_from_slice(&value.to_be_bytes());
    }
    Ok(())
}

fn read_varint(data: &[u8], position: &mut usize) -> Option<u64> {
    let first = *data.get(*position)?;
    let length = 1_usize << (first >> 6);
    let end = (*position).checked_add(length)?;
    let bytes = data.get(*position..end)?;
    *position = end;
    let mut value = u64::from(first & 0x3f);
    for byte in bytes.iter().skip(1) {
        value = value.checked_shl(8)?.checked_add(u64::from(*byte))?;
    }
    Some(value)
}

fn decode_field_section(section: &[u8]) -> Result<Vec<(String, String)>, Error> {
    if section.len() > MAX_FIELD_SECTION_BYTES {
        return Err(Error::TooLarge);
    }
    let mut position = 0_usize;
    let required_insert_count = decode_integer(section, &mut position, 8)?;
    if required_insert_count != 0 {
        return Err(Error::Unsupported);
    }
    let delta_base = decode_integer(section, &mut position, 7)?;
    if delta_base != 0
        || section
            .get(position.saturating_sub(1))
            .is_some_and(|byte| byte & 0x80 != 0)
    {
        return Err(Error::Unsupported);
    }
    let mut headers = Vec::new();
    let mut total = 0_usize;
    while position < section.len() {
        if headers.len() >= MAX_HEADER_COUNT {
            return Err(Error::TooLarge);
        }
        let first = *section.get(position).ok_or(Error::Invalid)?;
        position = position.checked_add(1).ok_or(Error::TooLarge)?;
        if first & 0x80 != 0 {
            let static_table = first & 0x40 != 0;
            let index = decode_integer_with_first(first & 0x3f, section, &mut position, 6)?;
            if !static_table {
                return Err(Error::Unsupported);
            }
            let (name, value) = static_entry(index)?;
            let name = String::from_utf8(name.to_vec()).map_err(|_| Error::Invalid)?;
            let value = String::from_utf8(value.to_vec()).map_err(|_| Error::Invalid)?;
            total = total
                .checked_add(name.len())
                .and_then(|value_total| value_total.checked_add(value.len()))
                .ok_or(Error::TooLarge)?;
            if total > MAX_FIELD_SECTION_BYTES {
                return Err(Error::TooLarge);
            }
            headers.push((name, value));
        } else if first & 0x40 != 0 {
            let static_table = first & 0x10 != 0;
            let index = decode_integer_with_first(first & 0x0f, section, &mut position, 4)?;
            if !static_table {
                return Err(Error::Unsupported);
            }
            let (name, _) = static_entry(index)?;
            let name = String::from_utf8(name.to_vec()).map_err(|_| Error::Invalid)?;
            let value = decode_string(section, &mut position)?;
            total = total
                .checked_add(name.len())
                .and_then(|value_total| value_total.checked_add(value.len()))
                .ok_or(Error::TooLarge)?;
            if total > MAX_FIELD_SECTION_BYTES {
                return Err(Error::TooLarge);
            }
            headers.push((name, value));
        } else if first & 0x20 != 0 {
            let huffman = first & 0x08 != 0;
            let name_length = decode_integer_with_first(first & 0x07, section, &mut position, 3)?;
            if name_length > MAX_STRING_BYTES {
                return Err(Error::TooLarge);
            }
            let name_end = position.checked_add(name_length).ok_or(Error::TooLarge)?;
            let name_bytes = section.get(position..name_end).ok_or(Error::Invalid)?;
            position = name_end;
            let name_bytes = if huffman {
                hpack::decode_huffman(name_bytes).map_err(|_| Error::Invalid)?
            } else {
                name_bytes.to_vec()
            };
            let name = String::from_utf8(name_bytes).map_err(|_| Error::Invalid)?;
            let value = decode_string(section, &mut position)?;
            total = total
                .checked_add(name.len())
                .and_then(|value_total| value_total.checked_add(value.len()))
                .ok_or(Error::TooLarge)?;
            if total > MAX_FIELD_SECTION_BYTES {
                return Err(Error::TooLarge);
            }
            headers.push((name, value));
        } else {
            return Err(Error::Unsupported);
        }
    }
    Ok(headers)
}

fn decode_string(section: &[u8], position: &mut usize) -> Result<String, Error> {
    let first = *section.get(*position).ok_or(Error::Invalid)?;
    *position = position.checked_add(1).ok_or(Error::TooLarge)?;
    let huffman = first & 0x80 != 0;
    let length = decode_integer_with_first(first & 0x7f, section, position, 7)?;
    if length > MAX_STRING_BYTES {
        return Err(Error::TooLarge);
    }
    let end = position.checked_add(length).ok_or(Error::TooLarge)?;
    let bytes = section.get(*position..end).ok_or(Error::Invalid)?;
    *position = end;
    let bytes = if huffman {
        hpack::decode_huffman(bytes).map_err(|_| Error::Invalid)?
    } else {
        bytes.to_vec()
    };
    String::from_utf8(bytes).map_err(|_| Error::Invalid)
}

fn decode_integer(data: &[u8], position: &mut usize, prefix_bits: u8) -> Result<usize, Error> {
    let first = *data.get(*position).ok_or(Error::Invalid)?;
    *position = position.checked_add(1).ok_or(Error::TooLarge)?;
    decode_integer_with_first(first, data, position, prefix_bits)
}

fn decode_integer_with_first(
    first_value: u8,
    data: &[u8],
    position: &mut usize,
    prefix_bits: u8,
) -> Result<usize, Error> {
    let mask = 1_u16
        .checked_shl(u32::from(prefix_bits))
        .and_then(|value| value.checked_sub(1))
        .ok_or(Error::TooLarge)?;
    let mask = usize::from(mask);
    let mut value = usize::from(first_value) & mask;
    if value < mask {
        return Ok(value);
    }
    let mut shift = 0_u32;
    loop {
        let byte = *data.get(*position).ok_or(Error::Invalid)?;
        *position = position.checked_add(1).ok_or(Error::TooLarge)?;
        let chunk = usize::from(byte & 0x7f)
            .checked_shl(shift)
            .ok_or(Error::TooLarge)?;
        value = value.checked_add(chunk).ok_or(Error::TooLarge)?;
        if byte & 0x80 == 0 {
            return Ok(value);
        }
        shift = shift.checked_add(7).ok_or(Error::TooLarge)?;
        if shift > 28 {
            return Err(Error::TooLarge);
        }
    }
}

fn static_entry(index: usize) -> Result<(&'static [u8], &'static [u8]), Error> {
    STATIC_TABLE.get(index).copied().ok_or(Error::Invalid)
}

const STATIC_TABLE: [(&[u8], &[u8]); 99] = [
    (b":authority", b""),
    (b":path", b"/"),
    (b"age", b"0"),
    (b"content-disposition", b""),
    (b"content-length", b"0"),
    (b"cookie", b""),
    (b"date", b""),
    (b"etag", b""),
    (b"if-modified-since", b""),
    (b"if-none-match", b""),
    (b"last-modified", b""),
    (b"link", b""),
    (b"location", b""),
    (b"referer", b""),
    (b"set-cookie", b""),
    (b":method", b"CONNECT"),
    (b":method", b"DELETE"),
    (b":method", b"GET"),
    (b":method", b"HEAD"),
    (b":method", b"OPTIONS"),
    (b":method", b"POST"),
    (b":method", b"PUT"),
    (b":scheme", b"http"),
    (b":scheme", b"https"),
    (b":status", b"103"),
    (b":status", b"200"),
    (b":status", b"304"),
    (b":status", b"404"),
    (b":status", b"503"),
    (b"accept", b"*/*"),
    (b"accept", b"application/dns-message"),
    (b"accept-encoding", b"gzip, deflate, br"),
    (b"accept-ranges", b"bytes"),
    (b"access-control-allow-headers", b"cache-control"),
    (b"access-control-allow-headers", b"content-type"),
    (b"access-control-allow-origin", b"*"),
    (b"cache-control", b"max-age=0"),
    (b"cache-control", b"max-age=2592000"),
    (b"cache-control", b"max-age=604800"),
    (b"cache-control", b"no-cache"),
    (b"cache-control", b"no-store"),
    (b"cache-control", b"public, max-age=31536000"),
    (b"content-encoding", b"br"),
    (b"content-encoding", b"gzip"),
    (b"content-type", b"application/dns-message"),
    (b"content-type", b"application/javascript"),
    (b"content-type", b"application/json"),
    (b"content-type", b"application/x-www-form-urlencoded"),
    (b"content-type", b"image/gif"),
    (b"content-type", b"image/jpeg"),
    (b"content-type", b"image/png"),
    (b"content-type", b"text/css"),
    (b"content-type", b"text/html; charset=utf-8"),
    (b"content-type", b"text/plain"),
    (b"content-type", b"text/plain;charset=utf-8"),
    (b"range", b"bytes=0-"),
    (b"strict-transport-security", b"max-age=31536000"),
    (
        b"strict-transport-security",
        b"max-age=31536000; includesubdomains",
    ),
    (
        b"strict-transport-security",
        b"max-age=31536000; includesubdomains; preload",
    ),
    (b"vary", b"accept-encoding"),
    (b"vary", b"origin"),
    (b"x-content-type-options", b"nosniff"),
    (b"x-xss-protection", b"1; mode=block"),
    (b":status", b"100"),
    (b":status", b"204"),
    (b":status", b"206"),
    (b":status", b"302"),
    (b":status", b"400"),
    (b":status", b"403"),
    (b":status", b"421"),
    (b":status", b"425"),
    (b":status", b"500"),
    (b"accept-language", b""),
    (b"access-control-allow-credentials", b"FALSE"),
    (b"access-control-allow-credentials", b"TRUE"),
    (b"access-control-allow-headers", b"*"),
    (b"access-control-allow-methods", b"get"),
    (b"access-control-allow-methods", b"get, post, options"),
    (b"access-control-allow-methods", b"options"),
    (b"access-control-expose-headers", b"content-length"),
    (b"access-control-request-headers", b"content-type"),
    (b"access-control-request-method", b"get"),
    (b"access-control-request-method", b"post"),
    (b"alt-svc", b"clear"),
    (b"authorization", b""),
    (
        b"content-security-policy",
        b"script-src 'none'; object-src 'none'; base-uri 'none'",
    ),
    (b"early-data", b"1"),
    (b"expect-ct", b""),
    (b"forwarded", b""),
    (b"if-range", b""),
    (b"origin", b""),
    (b"purpose", b"prefetch"),
    (b"server", b""),
    (b"timing-allow-origin", b"*"),
    (b"upgrade-insecure-requests", b"1"),
    (b"user-agent", b""),
    (b"x-forwarded-for", b""),
    (b"x-frame-options", b"deny"),
    (b"x-frame-options", b"sameorigin"),
];

#[cfg(test)]
mod tests {
    #![allow(clippy::expect_used, clippy::indexing_slicing, clippy::unwrap_used)]

    use super::{
        Error, Request, append_varint, client_settings, decode_field_section, parse_response,
        request_stream,
    };

    #[test]
    fn request_uses_static_qpack_fields() {
        let request = Request::new("example.com".to_owned(), "/".to_owned());
        let stream = request_stream(&request).expect("request");
        assert_eq!(stream.first().copied(), Some(0x01));
        assert!(stream.contains(&0xd1));
        assert!(stream.contains(&0xd7));
        assert!(stream.contains(&0xc1));
    }

    #[test]
    fn counts_multi_megabyte_data_frames() {
        let body_length = 2 * 1024 * 1024_usize;
        let mut stream = vec![0x01, 0x03, 0x00, 0x00, 0xd9];
        stream.push(0x00);
        append_varint(
            &mut stream,
            u64::try_from(body_length).expect("body length"),
        )
        .expect("length");
        stream.resize(stream.len().saturating_add(body_length), 0xaa);
        let response = parse_response(&stream, true).expect("response");
        assert_eq!(response.status, 200);
        assert_eq!(response.body_bytes, body_length);
    }

    #[test]
    fn settings_are_a_control_stream() {
        let settings = client_settings().expect("settings");
        assert_eq!(settings.first().copied(), Some(0x00));
        assert_eq!(settings.get(1).copied(), Some(0x04));
    }

    #[test]
    fn decodes_static_and_literal_fields() {
        let section = [
            0x00, 0x00, 0xd9, 0x50, 0x0b, b'e', b'x', b'a', b'm', b'p', b'l', b'e', b'.', b'c',
            b'o', b'm',
        ];
        let fields = decode_field_section(&section).expect("fields");
        assert_eq!(fields[0], (":status".to_owned(), "200".to_owned()));
        assert_eq!(
            fields[1],
            (":authority".to_owned(), "example.com".to_owned())
        );
    }

    #[test]
    fn rejects_dynamic_references() {
        let section = [0x01, 0x00];
        assert!(matches!(
            decode_field_section(&section),
            Err(Error::Unsupported)
        ));
    }

    #[test]
    fn parses_headers_and_data() {
        let mut stream = Vec::new();
        stream.extend_from_slice(&[0x01, 0x03, 0x00, 0x00, 0xd9]);
        stream.extend_from_slice(&[0x00, 0x02, 0xaa, 0xbb]);
        let response = parse_response(&stream, true).expect("response");
        assert_eq!(response.status, 200);
        assert_eq!(response.body_bytes, 2);
        assert!(response.complete);
    }
    #[test]
    fn decodes_google_status_huffman() {
        let value = crate::net::hpack::decode_huffman(&[0x64, 0x01]).expect("huffman");
        assert_eq!(value, b"301");
    }

    #[test]
    fn decodes_google_header_section() {
        let section = [
            0x00, 0x00, 0x5f, 0x09, 0x82, 0x64, 0x01, 0x5c, 0x91, 0x9d, 0x29, 0xad, 0x17, 0x18,
            0x63, 0xc7, 0x8f, 0x0b, 0xcc, 0x73, 0xcd, 0x41, 0x57, 0x21, 0xe9, 0x63,
        ];
        let fields = decode_field_section(&section).expect("fields");
        assert_eq!(fields[0].0, ":status");
        assert_eq!(fields[0].1, "301");
    }
    #[test]
    fn skips_grease_frames_before_headers() {
        let mut stream = Vec::new();
        stream.extend_from_slice(&[0xd8, 0xd2, 0xfc, 0xeb, 0x26, 0x06, 0xad, 0x26, 0x00]);
        stream.extend_from_slice(&[0x01, 0x03, 0x00, 0x00, 0xd9]);
        stream.extend_from_slice(&[0x00, 0x02, 0xaa, 0xbb]);
        let response = parse_response(&stream, true).expect("response");
        assert_eq!(response.status, 200);
        assert_eq!(response.body_bytes, 2);
    }

    #[test]
    fn parses_server_settings_frame() {
        let stream = [
            0x00, 0x04, 0x09, 0x01, 0x00, 0x07, 0x00, 0x06, 0x80, 0x02, 0x00, 0x00,
        ];
        let settings = super::parse_settings(&stream).expect("settings");
        assert_eq!(settings.max_table_capacity, 0);
        assert_eq!(settings.blocked_streams, 0);
        assert_eq!(settings.max_field_section_size, 131_072);
    }

    #[test]
    fn non_root_path_uses_literal_name_reference() {
        let request = Request::new("example.com".to_owned(), "/index.html".to_owned());
        let stream = request_stream(&request).expect("request");
        assert!(stream.contains(&0x51));
        assert!(stream.windows(11).any(|window| window == b"/index.html"));
    }
}
