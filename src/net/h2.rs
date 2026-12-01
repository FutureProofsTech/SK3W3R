//! Minimal HTTP/2 client for artifact fetches.
//!
//! Uses a single stream, no Huffman encoding on requests, bounded HPACK
//! decoding for responses, no server push, and strict response-status checks.

use crate::net::hpack;
use crate::net::http::RequestSpec;
use crate::net::https::HttpsError;

const PREFACE: &[u8] = b"PRI * HTTP/2.0\r\n\r\nSM\r\n\r\n";
const MAX_FRAME_BYTES: usize = 1024 * 1024;
const MAX_RESPONSE_BYTES: usize = 8 * 1024 * 1024;
const MAX_STREAM_BODY: usize = 60_000;
const MAX_HEADER_BLOCK_BYTES: usize = 64 * 1024;
const STREAM_ID: u32 = 1;

const FRAME_DATA: u8 = 0;
const FRAME_HEADERS: u8 = 1;
const FRAME_RST_STREAM: u8 = 3;
const FRAME_SETTINGS: u8 = 4;
const FRAME_PUSH_PROMISE: u8 = 5;
const FRAME_PING: u8 = 6;
const FRAME_GOAWAY: u8 = 7;
const FRAME_WINDOW_UPDATE: u8 = 8;
const FRAME_CONTINUATION: u8 = 9;

const FLAG_END_STREAM: u8 = 0x01;
const FLAG_ACK: u8 = 0x01;
const FLAG_END_HEADERS: u8 = 0x04;
const FLAG_PADDED: u8 = 0x08;
const FLAG_PRIORITY: u8 = 0x20;

/// Encrypted transport used by the HTTP/2 engine.
pub(crate) trait H2Io {
    /// Sends one application-data payload.
    fn send(&mut self, data: &[u8]) -> Result<(), HttpsError>;
    /// Receives the next application-data payload, or `None` on close.
    fn receive(&mut self) -> Result<Option<Vec<u8>>, HttpsError>;
}

/// Performs one HTTP/2 request and returns the response DATA body.
pub(crate) fn exchange(io: &mut impl H2Io, spec: &RequestSpec<'_>) -> Result<Vec<u8>, HttpsError> {
    if spec.body.len() > MAX_STREAM_BODY {
        return Err(HttpsError::TooLarge);
    }
    let mut preface = Vec::new();
    preface.extend_from_slice(PREFACE);
    // Advertise a zero-sized header table and disable server push.
    let settings = [0_u8, 0x01, 0, 0, 0, 0, 0, 0x02, 0, 0, 0, 0];
    push_frame(&mut preface, FRAME_SETTINGS, 0, 0, &settings);
    io.send(&preface)?;

    let mut headers = Vec::new();
    encode_header(&mut headers, ":method", spec.method.as_bytes());
    encode_header(&mut headers, ":scheme", b"https");
    encode_header(&mut headers, ":authority", spec.host.as_bytes());
    encode_header(&mut headers, ":path", spec.path.as_bytes());
    encode_header(&mut headers, "accept", spec.accept.as_bytes());
    if let Some(content_type) = spec.content_type {
        encode_header(&mut headers, "content-type", content_type.as_bytes());
        let length = spec.body.len().to_string();
        encode_header(&mut headers, "content-length", length.as_bytes());
    }
    if headers.len() > 16_000 {
        return Err(HttpsError::TooLarge);
    }
    let mut frame = Vec::new();
    let flags = if spec.body.is_empty() {
        FLAG_END_HEADERS | FLAG_END_STREAM
    } else {
        FLAG_END_HEADERS
    };
    push_frame(&mut frame, FRAME_HEADERS, flags, STREAM_ID, &headers);
    io.send(&frame)?;

    if !spec.body.is_empty() {
        let mut offset = 0_usize;
        while offset < spec.body.len() {
            let end = offset.saturating_add(16_000).min(spec.body.len());
            let chunk = spec
                .body
                .get(offset..end)
                .ok_or(HttpsError::InvalidResponse)?;
            let last = end == spec.body.len();
            frame.clear();
            let flags = if last { FLAG_END_STREAM } else { 0 };
            push_frame(&mut frame, FRAME_DATA, flags, STREAM_ID, chunk);
            io.send(&frame)?;
            offset = end;
        }
    }

    let mut buffer = Vec::new();
    let mut response = ResponseState::new();
    loop {
        let Some(payload) = io.receive()? else {
            return Err(HttpsError::InvalidResponse);
        };
        buffer.extend_from_slice(&payload);
        loop {
            if buffer.len() < 9 {
                break;
            }
            let length = frame_length(&buffer)?;
            if length > MAX_FRAME_BYTES {
                return Err(HttpsError::TooLarge);
            }
            let total = length.saturating_add(9);
            if buffer.len() < total {
                break;
            }
            let frame_bytes = buffer.get(..total).ok_or(HttpsError::InvalidResponse)?;
            let frame_type = *frame_bytes.get(3).ok_or(HttpsError::InvalidResponse)?;
            let flags = *frame_bytes.get(4).ok_or(HttpsError::InvalidResponse)?;
            let stream = frame_stream(frame_bytes)?;
            let payload = frame_bytes.get(9..).ok_or(HttpsError::InvalidResponse)?;
            if process_frame(io, frame_type, flags, stream, payload, &mut response)? {
                buffer.drain(..total);
                return Ok(response.body);
            }
            buffer.drain(..total);
        }
    }
}

#[allow(clippy::struct_excessive_bools)] // Independent HTTP/2 framing states.
struct ResponseState {
    decoder: hpack::Decoder,
    header_block: Vec<u8>,
    expecting_continuation: bool,
    trailers: bool,
    end_stream_after_block: bool,
    headers_decoded: bool,
    body: Vec<u8>,
}

impl ResponseState {
    const fn new() -> Self {
        Self {
            decoder: hpack::Decoder::new(),
            header_block: Vec::new(),
            expecting_continuation: false,
            trailers: false,
            end_stream_after_block: false,
            headers_decoded: false,
            body: Vec::new(),
        }
    }
}

fn process_frame(
    io: &mut impl H2Io,
    frame_type: u8,
    flags: u8,
    stream: u32,
    payload: &[u8],
    state: &mut ResponseState,
) -> Result<bool, HttpsError> {
    if state.expecting_continuation && frame_type != FRAME_CONTINUATION {
        return Err(HttpsError::InvalidResponse);
    }
    match frame_type {
        FRAME_SETTINGS => {
            if flags & FLAG_ACK == 0 {
                let ack = [0_u8; 0];
                let mut frame = Vec::new();
                push_frame(&mut frame, FRAME_SETTINGS, FLAG_ACK, 0, &ack);
                io.send(&frame)?;
            }
        }
        FRAME_PING => {
            if flags & FLAG_ACK == 0 && payload.len() == 8 {
                let mut frame = Vec::new();
                push_frame(&mut frame, FRAME_PING, FLAG_ACK, 0, payload);
                io.send(&frame)?;
            }
        }
        FRAME_HEADERS => {
            if stream != STREAM_ID {
                return Ok(false);
            }
            if state.expecting_continuation {
                return Err(HttpsError::InvalidResponse);
            }
            let fragment = header_fragment(payload, flags)?;
            append_header_fragment(state, fragment)?;
            state.trailers = state.headers_decoded;
            state.end_stream_after_block = flags & FLAG_END_STREAM != 0;
            if flags & FLAG_END_HEADERS != 0 {
                finish_header_block(state)?;
                if state.end_stream_after_block {
                    state.end_stream_after_block = false;
                    if !state.headers_decoded {
                        return Err(HttpsError::InvalidResponse);
                    }
                    return Ok(true);
                }
            } else {
                state.expecting_continuation = true;
            }
        }
        FRAME_CONTINUATION => {
            if stream != STREAM_ID || !state.expecting_continuation {
                return Err(HttpsError::InvalidResponse);
            }
            append_header_fragment(state, payload)?;
            if flags & FLAG_END_HEADERS != 0 {
                state.expecting_continuation = false;
                finish_header_block(state)?;
                if state.end_stream_after_block {
                    state.end_stream_after_block = false;
                    if !state.headers_decoded {
                        return Err(HttpsError::InvalidResponse);
                    }
                    return Ok(true);
                }
            }
        }
        FRAME_DATA => {
            if stream != STREAM_ID {
                return Ok(false);
            }
            if !state.headers_decoded {
                return Err(HttpsError::InvalidResponse);
            }
            let data = data_fragment(payload, flags)?;
            let total = state
                .body
                .len()
                .checked_add(data.len())
                .ok_or(HttpsError::TooLarge)?;
            if total > MAX_RESPONSE_BYTES {
                return Err(HttpsError::TooLarge);
            }
            state.body.extend_from_slice(data);
            send_window_update(io, payload)?;
            if flags & FLAG_END_STREAM != 0 {
                return Ok(true);
            }
        }
        FRAME_RST_STREAM => {
            if stream == STREAM_ID {
                return Err(HttpsError::InvalidResponse);
            }
        }
        FRAME_GOAWAY => return Err(HttpsError::InvalidResponse),
        FRAME_PUSH_PROMISE => return Err(HttpsError::Unsupported("HTTP/2 server push")),
        _ => {}
    }
    Ok(false)
}

fn append_header_fragment(state: &mut ResponseState, fragment: &[u8]) -> Result<(), HttpsError> {
    let total = state
        .header_block
        .len()
        .checked_add(fragment.len())
        .ok_or(HttpsError::TooLarge)?;
    if total > MAX_HEADER_BLOCK_BYTES {
        return Err(HttpsError::TooLarge);
    }
    state.header_block.extend_from_slice(fragment);
    Ok(())
}

fn finish_header_block(state: &mut ResponseState) -> Result<(), HttpsError> {
    let status = state.decoder.decode_fields(&state.header_block)?;
    state.header_block.clear();
    if state.trailers {
        if status.is_some() {
            return Err(HttpsError::InvalidResponse);
        }
        state.trailers = false;
        return Ok(());
    }
    let Some(status) = status else {
        return Err(HttpsError::InvalidResponse);
    };
    if status < 200 {
        if state.end_stream_after_block {
            return Err(HttpsError::InvalidResponse);
        }
        return Ok(());
    }
    state.headers_decoded = true;
    if status != 200 {
        return Err(HttpsError::HttpStatus(status));
    }
    Ok(())
}

fn header_fragment(payload: &[u8], flags: u8) -> Result<&[u8], HttpsError> {
    let mut start = 0_usize;
    let mut end = payload.len();
    if flags & FLAG_PADDED != 0 {
        let padding = usize::from(*payload.first().ok_or(HttpsError::InvalidResponse)?);
        start = start.checked_add(1).ok_or(HttpsError::TooLarge)?;
        if padding > end.saturating_sub(start) {
            return Err(HttpsError::InvalidResponse);
        }
        end = end
            .checked_sub(padding)
            .ok_or(HttpsError::InvalidResponse)?;
    }
    if flags & FLAG_PRIORITY != 0 {
        start = start.checked_add(5).ok_or(HttpsError::InvalidResponse)?;
        if start > end {
            return Err(HttpsError::InvalidResponse);
        }
    }
    payload.get(start..end).ok_or(HttpsError::InvalidResponse)
}

fn data_fragment(payload: &[u8], flags: u8) -> Result<&[u8], HttpsError> {
    if flags & FLAG_PADDED == 0 {
        return Ok(payload);
    }
    let padding = usize::from(*payload.first().ok_or(HttpsError::InvalidResponse)?);
    let available = payload.len().saturating_sub(1);
    if padding > available {
        return Err(HttpsError::InvalidResponse);
    }
    let end = payload
        .len()
        .checked_sub(padding)
        .ok_or(HttpsError::InvalidResponse)?;
    payload.get(1..end).ok_or(HttpsError::InvalidResponse)
}

fn send_window_update(io: &mut impl H2Io, payload: &[u8]) -> Result<(), HttpsError> {
    if payload.is_empty() {
        return Ok(());
    }
    let increment = u32::try_from(payload.len()).map_err(|_| HttpsError::TooLarge)?;
    let bytes = increment.to_be_bytes();
    let mut frame = Vec::new();
    push_frame(&mut frame, FRAME_WINDOW_UPDATE, 0, STREAM_ID, &bytes);
    io.send(&frame)?;
    frame.clear();
    push_frame(&mut frame, FRAME_WINDOW_UPDATE, 0, 0, &bytes);
    io.send(&frame)?;
    Ok(())
}

fn frame_length(bytes: &[u8]) -> Result<usize, HttpsError> {
    let first = *bytes.first().ok_or(HttpsError::InvalidResponse)?;
    let second = *bytes.get(1).ok_or(HttpsError::InvalidResponse)?;
    let third = *bytes.get(2).ok_or(HttpsError::InvalidResponse)?;
    Ok((usize::from(first) << 16)
        .saturating_add(usize::from(second) << 8)
        .saturating_add(usize::from(third)))
}

fn frame_stream(bytes: &[u8]) -> Result<u32, HttpsError> {
    let first = *bytes.get(5).ok_or(HttpsError::InvalidResponse)?;
    let second = *bytes.get(6).ok_or(HttpsError::InvalidResponse)?;
    let third = *bytes.get(7).ok_or(HttpsError::InvalidResponse)?;
    let fourth = *bytes.get(8).ok_or(HttpsError::InvalidResponse)?;
    Ok((u32::from(first & 0x7f) << 24)
        | (u32::from(second) << 16)
        | (u32::from(third) << 8)
        | u32::from(fourth))
}

fn push_frame(out: &mut Vec<u8>, frame_type: u8, flags: u8, stream: u32, payload: &[u8]) {
    let length = u32::try_from(payload.len()).unwrap_or(0).to_be_bytes();
    if let Some(tail) = length.get(1..) {
        out.extend_from_slice(tail);
    }
    out.push(frame_type);
    out.push(flags);
    out.extend_from_slice(&stream.to_be_bytes());
    out.extend_from_slice(payload);
}

fn encode_header(out: &mut Vec<u8>, name: &str, value: &[u8]) {
    out.push(0x00);
    encode_string(out, name.as_bytes());
    encode_string(out, value);
}

fn encode_string(out: &mut Vec<u8>, value: &[u8]) {
    encode_integer(out, value.len());
    out.extend_from_slice(value);
}

fn encode_integer(out: &mut Vec<u8>, value: usize) {
    const MAX_PREFIX: usize = 127;
    if value < MAX_PREFIX {
        out.push(u8::try_from(value).unwrap_or(0x7f));
        return;
    }
    out.push(0x7f);
    let mut remainder = value.saturating_sub(MAX_PREFIX);
    while remainder >= 128 {
        out.push(u8::try_from(remainder & 0x7f).unwrap_or(0) | 0x80);
        remainder >>= 7;
    }
    out.push(u8::try_from(remainder).unwrap_or(0));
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

    use super::{
        FLAG_END_HEADERS, FLAG_END_STREAM, FLAG_PADDED, FLAG_PRIORITY, FRAME_CONTINUATION,
        FRAME_HEADERS, FRAME_SETTINGS, H2Io, STREAM_ID, data_fragment, encode_header, exchange,
        frame_length, frame_stream, header_fragment, push_frame,
    };
    use crate::net::http::RequestSpec;
    use crate::net::https::HttpsError;

    struct Scripted {
        incoming: Vec<Vec<u8>>,
        sent: Vec<Vec<u8>>,
    }

    impl Scripted {
        fn new(frames: &[u8]) -> Self {
            Self {
                incoming: vec![frames.to_vec()],
                sent: Vec::new(),
            }
        }
    }

    impl H2Io for Scripted {
        fn send(&mut self, data: &[u8]) -> Result<(), HttpsError> {
            self.sent.push(data.to_vec());
            Ok(())
        }

        fn receive(&mut self) -> Result<Option<Vec<u8>>, HttpsError> {
            if self.incoming.is_empty() {
                Ok(None)
            } else {
                Ok(Some(self.incoming.remove(0)))
            }
        }
    }

    fn spec() -> RequestSpec<'static> {
        RequestSpec {
            method: "GET",
            host: "localhost",
            path: "/crl",
            body: &[],
            content_type: None,
            accept: "*/*",
        }
    }

    #[test]
    fn encodes_literal_headers_and_frames() {
        let mut headers = Vec::new();
        encode_header(&mut headers, ":method", b"GET");
        assert_eq!(headers.first(), Some(&0));
        assert_eq!(
            headers.get(1..8),
            Some(&[7, b':', b'm', b'e', b't', b'h', b'o'][..])
        );

        let mut frame = Vec::new();
        push_frame(&mut frame, FRAME_HEADERS, 5, 1, b"abc");
        assert_eq!(frame_length(&frame).expect("length"), 3);
        assert_eq!(frame_stream(&frame).expect("stream"), 1);
        assert_eq!(frame.get(3..5), Some(&[FRAME_HEADERS, 5][..]));
    }

    #[test]
    fn strips_header_and_data_padding() {
        let payload = [2, 1, 2, 3, 0, 0];
        let fragment = header_fragment(&payload, FLAG_PADDED).expect("fragment");
        assert_eq!(fragment, &[1, 2, 3]);
        let priority = [1, 0, 0, 0, 1, b'a', b'b'];
        let fragment = header_fragment(&priority, FLAG_PRIORITY).expect("priority");
        assert_eq!(fragment, b"ab");
        let data = [2, b'a', b'b', 0, 0];
        assert_eq!(data_fragment(&data, FLAG_PADDED).expect("data"), b"ab");
        assert_eq!(data_fragment(b"abc", 0).expect("plain"), b"abc");
        assert!(header_fragment(&[9], FLAG_PADDED).is_err());
        assert!(header_fragment(&[0, 1], FLAG_PRIORITY).is_err());
        assert!(data_fragment(&[9], FLAG_PADDED).is_err());
    }

    #[test]
    fn enforces_http2_status_and_fragmented_headers() {
        let mut settings = Vec::new();
        push_frame(&mut settings, FRAME_SETTINGS, 0, 0, &[]);
        // Literal-without-indexing :status 404.
        let mut not_found = settings.clone();
        push_frame(
            &mut not_found,
            FRAME_HEADERS,
            FLAG_END_HEADERS | FLAG_END_STREAM,
            STREAM_ID,
            &[0x08, 0x03, b'4', b'0', b'4'],
        );
        let mut io = Scripted::new(&not_found);
        assert!(matches!(
            exchange(&mut io, &spec()),
            Err(HttpsError::HttpStatus(404))
        ));

        // A 103 informational block followed by a fragmented 200 block.
        let mut informational = settings.clone();
        push_frame(
            &mut informational,
            FRAME_HEADERS,
            FLAG_END_HEADERS,
            STREAM_ID,
            &[0x08, 0x03, b'1', b'0', b'3'],
        );
        push_frame(
            &mut informational,
            FRAME_HEADERS,
            FLAG_END_STREAM,
            STREAM_ID,
            &[0x08, 0x03, b'2'],
        );
        push_frame(
            &mut informational,
            FRAME_CONTINUATION,
            FLAG_END_HEADERS,
            STREAM_ID,
            b"00",
        );
        let mut io = Scripted::new(&informational);
        assert_eq!(exchange(&mut io, &spec()).expect("status 200"), b"");
    }

    #[test]
    fn header_flags_are_distinct_from_stream_flags() {
        assert_eq!(FLAG_END_HEADERS, 0x04);
        assert_eq!(FLAG_PADDED, 0x08);
        assert_eq!(FLAG_PRIORITY, 0x20);
    }
}
