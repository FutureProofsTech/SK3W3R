//! TLS record framing.

use crate::bytes::Reader;
use crate::error::Error;
use crate::limits::MAX_TLS_RECORD_PAYLOAD;

use super::version::ProtocolVersion;

/// TLS record content type.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
#[non_exhaustive]
pub enum ContentType {
    /// Change cipher spec (20).
    ChangeCipherSpec,
    /// Alert (21).
    Alert,
    /// Handshake (22).
    Handshake,
    /// Application data (23).
    ApplicationData,
    /// Heartbeat (24).
    Heartbeat,
}

impl ContentType {
    /// Parses a content-type octet.
    #[inline]
    #[must_use]
    pub const fn from_u8(value: u8) -> Option<Self> {
        match value {
            20 => Some(Self::ChangeCipherSpec),
            21 => Some(Self::Alert),
            22 => Some(Self::Handshake),
            23 => Some(Self::ApplicationData),
            24 => Some(Self::Heartbeat),
            _ => None,
        }
    }

    /// Returns the wire value.
    #[inline]
    #[must_use]
    pub const fn as_u8(self) -> u8 {
        match self {
            Self::ChangeCipherSpec => 20,
            Self::Alert => 21,
            Self::Handshake => 22,
            Self::ApplicationData => 23,
            Self::Heartbeat => 24,
        }
    }
}

/// A plaintext TLS record.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
#[non_exhaustive]
pub struct Record<'a> {
    content_type: ContentType,
    version: ProtocolVersion,
    payload: &'a [u8],
}

impl<'a> Record<'a> {
    /// Reads one record, rejecting payloads above `max_payload` or the global
    /// plaintext cap.
    ///
    /// # Errors
    ///
    /// Returns [`Error::InvalidRecord`] for an unknown content type,
    /// [`Error::RecordTooLarge`] when the declared payload exceeds the cap,
    /// or [`Error::Truncated`] for incomplete headers or payloads.
    #[inline]
    #[must_use = "the result must be handled"]
    pub fn read(reader: &mut Reader<'a>, max_payload: usize) -> Result<Self, Error> {
        let content_type = ContentType::from_u8(reader.read_u8()?).ok_or(Error::InvalidRecord)?;
        let version = ProtocolVersion::from_u16(reader.read_u16_be()?);
        let length = usize::from(reader.read_u16_be()?);
        let cap = max_payload.min(MAX_TLS_RECORD_PAYLOAD);
        if length > cap {
            return Err(Error::RecordTooLarge);
        }
        let payload = reader.read_bytes(length)?;

        Ok(Self {
            content_type,
            version,
            payload,
        })
    }

    /// Returns the content type.
    #[inline]
    #[must_use]
    pub const fn content_type(&self) -> ContentType {
        self.content_type
    }

    /// Returns the record-layer version.
    #[inline]
    #[must_use]
    pub const fn version(&self) -> ProtocolVersion {
        self.version
    }

    /// Returns the payload bytes.
    #[inline]
    #[must_use]
    pub const fn payload(&self) -> &'a [u8] {
        self.payload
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

    use super::{ContentType, Record};
    use crate::bytes::Reader;
    use crate::error::Error;

    #[test]
    fn reads_handshake_record() {
        let data = [0x16, 0x03, 0x03, 0x00, 0x04, 0x01, 0x02, 0x03, 0x04];
        let mut reader = Reader::new(&data);
        let record = Record::read(&mut reader, 16_384).expect("valid record");

        assert_eq!(record.content_type(), ContentType::Handshake);
        assert_eq!(record.version().as_u16(), 0x0303);
        assert_eq!(record.payload(), &[1, 2, 3, 4]);
        assert!(reader.is_empty());
    }

    #[test]
    fn reads_zero_length_record() {
        let data = [0x14, 0x03, 0x03, 0x00, 0x00];
        let mut reader = Reader::new(&data);
        let record = Record::read(&mut reader, 16_384).expect("valid record");

        assert_eq!(record.content_type(), ContentType::ChangeCipherSpec);
        assert_eq!(record.payload().len(), 0);
    }

    #[test]
    fn rejects_unknown_content_type() {
        let data = [0x99, 0x03, 0x03, 0x00, 0x00];
        let mut reader = Reader::new(&data);
        assert_eq!(Record::read(&mut reader, 16_384), Err(Error::InvalidRecord));
    }

    #[test]
    fn rejects_oversized_and_truncated_records() {
        let data = [0x16, 0x03, 0x03, 0x40, 0x01];
        let mut reader = Reader::new(&data);
        assert_eq!(
            Record::read(&mut reader, 16_384),
            Err(Error::RecordTooLarge)
        );

        let data = [0x16, 0x03, 0x03, 0x00, 0x04, 0x01];
        let mut reader = Reader::new(&data);
        assert_eq!(Record::read(&mut reader, 16_384), Err(Error::Truncated));

        let mut reader = Reader::new(&[0x16, 0x03]);
        assert_eq!(Record::read(&mut reader, 16_384), Err(Error::Truncated));
    }

    #[test]
    fn respects_caller_cap() {
        let data = [0x16, 0x03, 0x03, 0x00, 0x03, 1, 2, 3];
        let mut reader = Reader::new(&data);
        assert_eq!(Record::read(&mut reader, 2), Err(Error::RecordTooLarge));
    }
}
