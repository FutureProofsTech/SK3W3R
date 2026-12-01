//! Bounded JSON parsing for imported evidence.
//!
//! The parser accepts UTF-8 JSON with a hard depth cap, node cap, and string
//! cap. Numbers are kept as their original token so integer fields can be
//! validated without float arithmetic.

use sk3w3r_core::bytes::Reader;

/// Maximum nesting depth accepted by the JSON parser.
pub const MAX_JSON_DEPTH: usize = 32;
/// Maximum JSON values accepted in one document.
pub const MAX_JSON_NODES: usize = 2_000_000;
/// Maximum bytes in one string or object key.
pub const MAX_JSON_STRING_BYTES: usize = 1024 * 1024;

/// A parsed JSON value.
#[derive(Debug, Clone, PartialEq, Eq)]
#[non_exhaustive]
pub enum JsonValue {
    /// JSON `null`.
    Null,
    /// JSON boolean.
    Bool(bool),
    /// JSON number token, preserved as written.
    Number(String),
    /// JSON string.
    String(String),
    /// JSON array.
    Array(Vec<Self>),
    /// JSON object in document order.
    Object(Vec<(String, Self)>),
}

impl JsonValue {
    /// Looks up an object member by name.
    #[inline]
    #[must_use]
    pub fn get(&self, key: &str) -> Option<&Self> {
        let Self::Object(entries) = self else {
            return None;
        };
        entries
            .iter()
            .find(|(entry_key, _value)| entry_key == key)
            .map(|(_key, value)| value)
    }

    /// Returns the string value.
    #[inline]
    #[must_use]
    pub fn as_str(&self) -> Option<&str> {
        match self {
            Self::String(value) => Some(value),
            _ => None,
        }
    }

    /// Returns the boolean value.
    #[inline]
    #[must_use]
    pub const fn as_bool(&self) -> Option<bool> {
        match self {
            Self::Bool(value) => Some(*value),
            _ => None,
        }
    }

    /// Returns a non-negative integer value.
    #[inline]
    #[must_use]
    pub fn as_u64(&self) -> Option<u64> {
        match self {
            Self::Number(value) => value.parse().ok(),
            _ => None,
        }
    }

    /// Returns the array elements.
    #[inline]
    #[must_use]
    pub fn as_array(&self) -> Option<&[Self]> {
        match self {
            Self::Array(values) => Some(values),
            _ => None,
        }
    }

    /// Returns the object members.
    #[inline]
    #[must_use]
    pub fn as_object(&self) -> Option<&[(String, Self)]> {
        match self {
            Self::Object(entries) => Some(entries),
            _ => None,
        }
    }
}

/// JSON parse error.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
#[non_exhaustive]
pub enum JsonError {
    /// Input ended before a value was complete.
    UnexpectedEnd,
    /// A byte or literal was not valid JSON.
    InvalidSyntax,
    /// A string contained an invalid escape or UTF-8 sequence.
    InvalidString,
    /// A Unicode escape or surrogate pair was invalid.
    InvalidUnicode,
    /// A number token was malformed.
    InvalidNumber,
    /// The nesting depth cap was exceeded.
    DepthLimit,
    /// The value-count cap was exceeded.
    NodeLimit,
    /// A string exceeded the configured cap.
    StringLimit,
    /// Bytes remained after the top-level value.
    TrailingData,
}

impl std::fmt::Display for JsonError {
    #[inline]
    fn fmt(&self, formatter: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        let message = match self {
            Self::UnexpectedEnd => "unexpected end of JSON input",
            Self::InvalidSyntax => "invalid JSON syntax",
            Self::InvalidString => "invalid JSON string",
            Self::InvalidUnicode => "invalid JSON Unicode escape",
            Self::InvalidNumber => "invalid JSON number",
            Self::DepthLimit => "JSON nesting limit exceeded",
            Self::NodeLimit => "JSON value limit exceeded",
            Self::StringLimit => "JSON string limit exceeded",
            Self::TrailingData => "trailing data after JSON value",
        };
        formatter.write_str(message)
    }
}

impl std::error::Error for JsonError {}

/// Parses one complete JSON document.
///
/// # Errors
///
/// Returns [`JsonError`] for malformed syntax, invalid UTF-8, unsupported
/// escapes, or an exceeded depth, value, or string cap.
#[inline]
#[must_use = "the result must be handled"]
pub fn parse(input: &[u8]) -> Result<JsonValue, JsonError> {
    let mut parser = Parser {
        reader: Reader::new(input),
        nodes: 0,
    };
    parser.skip_whitespace();
    let value = parser.value(0)?;
    parser.skip_whitespace();
    if !parser.reader.is_empty() {
        return Err(JsonError::TrailingData);
    }
    Ok(value)
}

struct Parser<'a> {
    reader: Reader<'a>,
    nodes: usize,
}

impl Parser<'_> {
    fn value(&mut self, depth: usize) -> Result<JsonValue, JsonError> {
        if depth >= MAX_JSON_DEPTH {
            return Err(JsonError::DepthLimit);
        }
        self.nodes = self.nodes.checked_add(1).ok_or(JsonError::NodeLimit)?;
        if self.nodes > MAX_JSON_NODES {
            return Err(JsonError::NodeLimit);
        }
        let byte = self
            .reader
            .peek_u8()
            .map_err(|_error| JsonError::UnexpectedEnd)?;
        match byte {
            b'n' => {
                self.literal(b"null")?;
                Ok(JsonValue::Null)
            }
            b't' => {
                self.literal(b"true")?;
                Ok(JsonValue::Bool(true))
            }
            b'f' => {
                self.literal(b"false")?;
                Ok(JsonValue::Bool(false))
            }
            b'"' => Ok(JsonValue::String(self.string()?)),
            b'[' => self.array(depth),
            b'{' => self.object(depth),
            b'-' | b'0'..=b'9' => self.number(),
            _ => Err(JsonError::InvalidSyntax),
        }
    }

    fn array(&mut self, depth: usize) -> Result<JsonValue, JsonError> {
        self.expect(b'[')?;
        self.skip_whitespace();
        let mut values = Vec::new();
        if self.peek()? == b']' {
            self.expect(b']')?;
            return Ok(JsonValue::Array(values));
        }
        loop {
            self.skip_whitespace();
            values.push(self.value(depth.checked_add(1).ok_or(JsonError::DepthLimit)?)?);
            self.skip_whitespace();
            match self.read_u8()? {
                b',' => {}
                b']' => return Ok(JsonValue::Array(values)),
                _ => return Err(JsonError::InvalidSyntax),
            }
        }
    }

    fn object(&mut self, depth: usize) -> Result<JsonValue, JsonError> {
        self.expect(b'{')?;
        self.skip_whitespace();
        let mut entries = Vec::new();
        if self.peek()? == b'}' {
            self.expect(b'}')?;
            return Ok(JsonValue::Object(entries));
        }
        loop {
            self.skip_whitespace();
            if self.peek()? != b'"' {
                return Err(JsonError::InvalidSyntax);
            }
            let key = self.string()?;
            self.skip_whitespace();
            self.expect(b':')?;
            self.skip_whitespace();
            let value = self.value(depth.checked_add(1).ok_or(JsonError::DepthLimit)?)?;
            entries.push((key, value));
            self.skip_whitespace();
            match self.read_u8()? {
                b',' => {}
                b'}' => return Ok(JsonValue::Object(entries)),
                _ => return Err(JsonError::InvalidSyntax),
            }
        }
    }

    fn string(&mut self) -> Result<String, JsonError> {
        self.expect(b'"')?;
        let mut bytes = Vec::new();
        loop {
            let byte = self.read_u8()?;
            match byte {
                b'"' => {
                    if bytes.len() > MAX_JSON_STRING_BYTES {
                        return Err(JsonError::StringLimit);
                    }
                    return String::from_utf8(bytes).map_err(|_error| JsonError::InvalidString);
                }
                b'\\' => {
                    let escaped = self.read_u8()?;
                    match escaped {
                        b'"' | b'\\' | b'/' => bytes.push(escaped),
                        b'b' => bytes.push(0x08),
                        b'f' => bytes.push(0x0c),
                        b'n' => bytes.push(b'\n'),
                        b'r' => bytes.push(b'\r'),
                        b't' => bytes.push(b'\t'),
                        b'u' => {
                            let first = self.hex_quad()?;
                            let code = if (0xd800..=0xdbff).contains(&first) {
                                if self.read_u8()? != b'\\' || self.read_u8()? != b'u' {
                                    return Err(JsonError::InvalidUnicode);
                                }
                                let second = self.hex_quad()?;
                                if !(0xdc00..=0xdfff).contains(&second) {
                                    return Err(JsonError::InvalidUnicode);
                                }
                                0x1_0000_u32
                                    .checked_add(
                                        (u32::from(first) & 0x03ff)
                                            .checked_shl(10)
                                            .ok_or(JsonError::InvalidUnicode)?,
                                    )
                                    .and_then(|value| value.checked_add(u32::from(second) & 0x03ff))
                                    .ok_or(JsonError::InvalidUnicode)?
                            } else if (0xdc00..=0xdfff).contains(&first) {
                                return Err(JsonError::InvalidUnicode);
                            } else {
                                u32::from(first)
                            };
                            let character =
                                char::from_u32(code).ok_or(JsonError::InvalidUnicode)?;
                            let mut encoded = [0_u8; 4];
                            bytes.extend_from_slice(character.encode_utf8(&mut encoded).as_bytes());
                        }
                        _ => return Err(JsonError::InvalidString),
                    }
                }
                0x00..=0x1f => return Err(JsonError::InvalidString),
                _ => bytes.push(byte),
            }
            if bytes.len() > MAX_JSON_STRING_BYTES {
                return Err(JsonError::StringLimit);
            }
        }
    }

    fn number(&mut self) -> Result<JsonValue, JsonError> {
        let mut bytes = Vec::new();
        if self.peek()? == b'-' {
            bytes.push(self.read_u8()?);
        }
        let first = self.read_u8()?;
        if first == b'0' {
            bytes.push(first);
            if self.peek().is_ok_and(|byte| byte.is_ascii_digit()) {
                return Err(JsonError::InvalidNumber);
            }
        } else if (b'1'..=b'9').contains(&first) {
            bytes.push(first);
            while self.peek().is_ok_and(|byte| byte.is_ascii_digit()) {
                bytes.push(self.read_u8()?);
            }
        } else {
            return Err(JsonError::InvalidNumber);
        }
        if self.peek().is_ok_and(|byte| byte == b'.') {
            bytes.push(self.read_u8()?);
            if !self.peek().is_ok_and(|byte| byte.is_ascii_digit()) {
                return Err(JsonError::InvalidNumber);
            }
            while self.peek().is_ok_and(|byte| byte.is_ascii_digit()) {
                bytes.push(self.read_u8()?);
            }
        }
        if self.peek().is_ok_and(|byte| matches!(byte, b'e' | b'E')) {
            bytes.push(self.read_u8()?);
            if self.peek().is_ok_and(|byte| matches!(byte, b'+' | b'-')) {
                bytes.push(self.read_u8()?);
            }
            if !self.peek().is_ok_and(|byte| byte.is_ascii_digit()) {
                return Err(JsonError::InvalidNumber);
            }
            while self.peek().is_ok_and(|byte| byte.is_ascii_digit()) {
                bytes.push(self.read_u8()?);
            }
        }
        String::from_utf8(bytes)
            .map(JsonValue::Number)
            .map_err(|_error| JsonError::InvalidNumber)
    }

    fn literal(&mut self, expected: &[u8]) -> Result<(), JsonError> {
        for &expected_byte in expected {
            if self.read_u8()? != expected_byte {
                return Err(JsonError::InvalidSyntax);
            }
        }
        Ok(())
    }

    fn hex_quad(&mut self) -> Result<u16, JsonError> {
        let mut value = 0_u16;
        for _ in 0..4 {
            let byte = self.read_u8()?;
            let digit = match byte {
                b'0'..=b'9' => u16::from(byte.wrapping_sub(b'0')),
                b'a'..=b'f' => u16::from(byte.wrapping_sub(b'a')).wrapping_add(10),
                b'A'..=b'F' => u16::from(byte.wrapping_sub(b'A')).wrapping_add(10),
                _ => return Err(JsonError::InvalidUnicode),
            };
            value = value
                .checked_mul(16)
                .and_then(|value| value.checked_add(digit))
                .ok_or(JsonError::InvalidUnicode)?;
        }
        Ok(value)
    }

    fn expect(&mut self, expected: u8) -> Result<(), JsonError> {
        if self.read_u8()? == expected {
            Ok(())
        } else {
            Err(JsonError::InvalidSyntax)
        }
    }

    fn read_u8(&mut self) -> Result<u8, JsonError> {
        self.reader
            .read_u8()
            .map_err(|_error| JsonError::UnexpectedEnd)
    }

    fn peek(&self) -> Result<u8, JsonError> {
        self.reader
            .peek_u8()
            .map_err(|_error| JsonError::UnexpectedEnd)
    }

    fn skip_whitespace(&mut self) {
        while self
            .reader
            .peek_u8()
            .is_ok_and(|byte| matches!(byte, b' ' | b'\n' | b'\r' | b'\t'))
        {
            let _ = self.reader.read_u8();
        }
    }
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

    use super::{JsonError, JsonValue, parse};

    #[test]
    fn parses_nested_values_and_escapes() {
        let value =
            parse(br#"{"name":"a\"b\nc","items":[1,2,true,null],"unicode":"\u20ac \ud83d\ude00"}"#)
                .expect("json");
        assert_eq!(
            value.get("name").and_then(JsonValue::as_str),
            Some("a\"b\nc")
        );
        assert_eq!(
            value.get("unicode").and_then(JsonValue::as_str),
            Some("€ 😀")
        );
        let items = value
            .get("items")
            .and_then(JsonValue::as_array)
            .expect("array");
        assert_eq!(items.len(), 4);
        assert_eq!(items[0].as_u64(), Some(1));
        assert_eq!(items[2].as_bool(), Some(true));
    }

    #[test]
    fn enforces_limits_and_rejects_trailing_data() {
        assert_eq!(parse(b""), Err(JsonError::UnexpectedEnd));
        assert_eq!(parse(b"{}x"), Err(JsonError::TrailingData));
        assert_eq!(parse(b"{\"a\":}"), Err(JsonError::InvalidSyntax));
        assert_eq!(parse(b"{\"a\":01}"), Err(JsonError::InvalidNumber));
        assert_eq!(parse(b"\"\\ud800\""), Err(JsonError::InvalidUnicode));
        let deep = "[".repeat(super::MAX_JSON_DEPTH + 2) + &"]".repeat(super::MAX_JSON_DEPTH + 2);
        assert_eq!(parse(deep.as_bytes()), Err(JsonError::DepthLimit));
    }
}
