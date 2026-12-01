//! Multi-record handshake reassembly.

use crate::bytes::Reader;
use crate::error::Error;

use super::handshake::Handshake;
use super::record::{ContentType, Record};

/// Copies handshake record payloads into a caller-provided buffer and yields
/// complete handshake messages.
///
/// The caller decides when to consume a message, which allows the returned
/// [`Handshake`] borrow to end before the buffer is compacted.
#[derive(Debug)]
#[non_exhaustive]
pub struct HandshakeBuffer<'a> {
    data: &'a mut [u8],
    len: usize,
}

impl<'a> HandshakeBuffer<'a> {
    /// Creates a reassembly buffer.
    #[inline]
    #[must_use]
    pub const fn new(data: &'a mut [u8]) -> Self {
        Self { data, len: 0 }
    }

    /// Appends one handshake record.
    ///
    /// # Errors
    ///
    /// Returns [`Error::InvalidRecord`] for non-handshake records, or
    /// [`Error::LimitExceeded`] when the buffer cannot hold the payload.
    #[inline]
    pub fn push_record(&mut self, record: Record<'_>) -> Result<(), Error> {
        if record.content_type() != ContentType::Handshake {
            return Err(Error::InvalidRecord);
        }

        self.push_bytes(record.payload())
    }

    /// Appends already-decoded handshake bytes, such as the plaintext produced
    /// by TLS 1.3 record decryption.
    ///
    /// # Errors
    ///
    /// Returns [`Error::LimitExceeded`] when the buffer cannot hold the bytes.
    #[inline]
    pub fn push_bytes(&mut self, payload: &[u8]) -> Result<(), Error> {
        let end = self
            .len
            .checked_add(payload.len())
            .ok_or(Error::LengthOverflow)?;
        let target = self
            .data
            .get_mut(self.len..end)
            .ok_or(Error::LimitExceeded)?;
        for (destination, &source) in target.iter_mut().zip(payload) {
            *destination = source;
        }
        self.len = end;

        Ok(())
    }

    /// Returns the raw bytes of the next complete handshake message, including
    /// its four-byte header, or `None` when more bytes are required.
    ///
    /// # Errors
    ///
    /// Returns handshake framing errors for malformed complete messages.
    #[inline]
    #[must_use = "the result must be handled"]
    pub fn message_bytes(&self) -> Result<Option<&[u8]>, Error> {
        let available = self.data.get(..self.len).ok_or(Error::Invariant)?;
        if available.len() < 4 {
            return Ok(None);
        }

        let mut header = Reader::new(available);
        header.skip(1)?;
        let length =
            usize::try_from(header.read_u24_be()?).map_err(|_error| Error::LengthOverflow)?;
        let total = 4_usize.checked_add(length).ok_or(Error::LengthOverflow)?;
        if total > available.len() {
            return Ok(None);
        }

        Ok(available.get(..total))
    }

    /// Returns the next complete handshake message, or `None` when more bytes
    /// are required.
    ///
    /// # Errors
    ///
    /// Returns the normal handshake framing errors for malformed complete
    /// messages. Incomplete messages return `Ok(None)`.
    #[inline]
    #[must_use = "the result must be handled"]
    pub fn handshake(&self) -> Result<Option<Handshake<'_>>, Error> {
        let available = self.data.get(..self.len).ok_or(Error::Invariant)?;
        if available.len() < 4 {
            return Ok(None);
        }

        let mut header = Reader::new(available);
        header.skip(1)?;
        let length =
            usize::try_from(header.read_u24_be()?).map_err(|_error| Error::LengthOverflow)?;
        let total = 4_usize.checked_add(length).ok_or(Error::LengthOverflow)?;
        if total > available.len() {
            return Ok(None);
        }

        let mut reader = Reader::new(available);
        let handshake = Handshake::read(&mut reader, available.len())?;

        Ok(Some(handshake))
    }

    /// Removes `count` bytes from the front of the buffer.
    ///
    /// # Errors
    ///
    /// Returns [`Error::Invariant`] when `count` exceeds the buffered length.
    #[inline]
    pub fn consume(&mut self, count: usize) -> Result<(), Error> {
        if count > self.len {
            return Err(Error::Invariant);
        }

        let remaining = self.len.checked_sub(count).ok_or(Error::Invariant)?;
        for index in 0..remaining {
            let source = index.checked_add(count).ok_or(Error::LengthOverflow)?;
            let byte = *self.data.get(source).ok_or(Error::Invariant)?;
            *self.data.get_mut(index).ok_or(Error::Invariant)? = byte;
        }
        self.len = remaining;

        Ok(())
    }

    /// Returns the number of buffered bytes.
    #[inline]
    #[must_use]
    pub const fn len(&self) -> usize {
        self.len
    }

    /// Returns `true` when no bytes are buffered.
    #[inline]
    #[must_use]
    pub const fn is_empty(&self) -> bool {
        self.len == 0
    }

    /// Drops all buffered bytes.
    #[inline]
    pub const fn clear(&mut self) {
        self.len = 0;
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
        clippy::std_instead_of_alloc,
        clippy::unwrap_used
    )]

    use super::HandshakeBuffer;
    use crate::bytes::Reader;
    use crate::error::Error;
    use crate::wire::tls::handshake::HandshakeType;
    use crate::wire::tls::record::{ContentType, Record};
    use std::vec;
    use std::vec::Vec;

    fn handshake_frame(message_type: u8, body: &[u8]) -> Vec<u8> {
        let mut output = Vec::new();
        output.push(message_type);
        let length = u32::try_from(body.len()).expect("body fits u24");
        output.extend_from_slice(&length.to_be_bytes()[1..]);
        output.extend_from_slice(body);
        output
    }

    fn record(content_type: u8, payload: &[u8]) -> Vec<u8> {
        let mut output = vec![content_type, 0x03, 0x03];
        output.extend_from_slice(
            &u16::try_from(payload.len())
                .expect("payload fits u16")
                .to_be_bytes(),
        );
        output.extend_from_slice(payload);
        output
    }

    fn push(buffer: &mut HandshakeBuffer<'_>, payload: &[u8]) {
        let bytes = record(22, payload);
        let mut reader = Reader::new(&bytes);
        let record = Record::read(&mut reader, 16_384).expect("record");
        buffer.push_record(record).expect("push");
    }

    #[test]
    fn reassembles_split_handshake() {
        let frame = handshake_frame(2, &[1, 2, 3, 4]);
        let mut buffer = [0_u8; 64];
        let mut reassembler = HandshakeBuffer::new(&mut buffer);

        push(&mut reassembler, frame.get(..2).expect("split"));
        assert_eq!(
            reassembler.handshake().map(|value| value.is_some()),
            Ok(false)
        );

        push(&mut reassembler, frame.get(2..).expect("split"));
        let handshake = reassembler
            .handshake()
            .expect("parse")
            .expect("complete message");
        assert_eq!(handshake.message_type(), HandshakeType::ServerHello);
        assert_eq!(handshake.body(), &[1, 2, 3, 4]);

        let consumed = handshake.body().len() + 4;
        reassembler.consume(consumed).expect("consume");
        assert!(reassembler.is_empty());
    }

    #[test]
    fn yields_multiple_messages_from_one_record() {
        let mut payload = handshake_frame(2, &[1, 2]);
        payload.extend_from_slice(&handshake_frame(11, &[3, 4, 5]));
        let mut buffer = [0_u8; 64];
        let mut reassembler = HandshakeBuffer::new(&mut buffer);
        push(&mut reassembler, &payload);

        let first = reassembler
            .handshake()
            .expect("parse")
            .expect("first message");
        assert_eq!(first.message_type(), HandshakeType::ServerHello);
        let first_len = first.body().len() + 4;
        reassembler.consume(first_len).expect("consume first");

        let second = reassembler
            .handshake()
            .expect("parse")
            .expect("second message");
        assert_eq!(second.message_type(), HandshakeType::Certificate);
        assert_eq!(second.body(), &[3, 4, 5]);
        let second_len = second.body().len() + 4;
        reassembler.consume(second_len).expect("consume second");

        assert_eq!(reassembler.handshake(), Ok(None));
        assert!(reassembler.is_empty());
    }

    #[test]
    fn rejects_bad_records_and_overflow() {
        let bytes = record(21, &[1, 2]);
        let mut reader = Reader::new(&bytes);
        let alert = Record::read(&mut reader, 16_384).expect("alert");
        let mut buffer = [0_u8; 8];
        let mut reassembler = HandshakeBuffer::new(&mut buffer);
        assert_eq!(reassembler.push_record(alert), Err(Error::InvalidRecord));

        let bytes = record(22, &[1, 2, 3, 4, 5, 6, 7, 8, 9]);
        let mut reader = Reader::new(&bytes);
        let handshake = Record::read(&mut reader, 16_384).expect("handshake");
        assert_eq!(
            reassembler.push_record(handshake),
            Err(Error::LimitExceeded)
        );
    }

    #[test]
    fn consume_and_clear_are_bounded() {
        let mut buffer = [0_u8; 8];
        let mut reassembler = HandshakeBuffer::new(&mut buffer);
        push(&mut reassembler, &handshake_frame(2, &[1]));

        assert_eq!(reassembler.consume(5), Ok(()));
        assert!(reassembler.is_empty());
        assert_eq!(reassembler.consume(1), Err(Error::Invariant));

        push(&mut reassembler, &handshake_frame(2, &[1]));
        reassembler.clear();
        assert!(reassembler.is_empty());
        assert_eq!(reassembler.len(), 0);
    }

    #[test]
    fn content_type_values_are_stable() {
        assert_eq!(ContentType::Handshake.as_u8(), 22);
        assert_eq!(ContentType::Alert.as_u8(), 21);
    }
}
