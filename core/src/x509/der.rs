//! Strict, allocation-free `DER` tag-length-value reader.
//!
//! Only definite-length, minimally encoded `DER` is accepted. `BER`
//! indefinite lengths and non-minimal encodings are rejected. The reader
//! borrows the input and never allocates or panics.

use crate::bytes::Reader;
use crate::error::Error;
use crate::limits::{MAX_ASN1_DEPTH, MAX_DER_LENGTH_OCTETS, MAX_DER_TAG_OCTETS};

/// ASN.1 tag class from the identifier octet.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
#[non_exhaustive]
pub enum TagClass {
    /// Universal ASN.1 type.
    Universal,
    /// Application-specific type.
    Application,
    /// Context-specific type.
    ContextSpecific,
    /// Private type.
    Private,
}

/// Parsed ASN.1 tag.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
#[non_exhaustive]
pub struct Tag {
    class: TagClass,
    constructed: bool,
    number: u32,
}

impl Tag {
    #[inline]
    pub(crate) const fn new(class: TagClass, constructed: bool, number: u32) -> Self {
        Self {
            class,
            constructed,
            number,
        }
    }

    /// Returns the tag class.
    #[inline]
    #[must_use]
    pub const fn class(self) -> TagClass {
        self.class
    }

    /// Returns `true` for constructed encodings.
    #[inline]
    #[must_use]
    pub const fn is_constructed(self) -> bool {
        self.constructed
    }

    /// Returns the tag number.
    #[inline]
    #[must_use]
    pub const fn number(self) -> u32 {
        self.number
    }

    /// Returns `true` when this is a universal tag.
    #[inline]
    #[must_use]
    pub const fn is_universal(self) -> bool {
        matches!(self.class, TagClass::Universal)
    }

    /// Returns the universal tag number, or `None` for non-universal tags.
    #[inline]
    #[must_use]
    pub const fn universal_number(self) -> Option<u32> {
        if self.is_universal() {
            Some(self.number)
        } else {
            None
        }
    }
}

/// A borrowed tag-length-value record.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
#[non_exhaustive]
pub struct Tlv<'a> {
    tag: Tag,
    value: &'a [u8],
    raw: &'a [u8],
    header_len: usize,
}

impl<'a> Tlv<'a> {
    /// Returns the tag.
    #[inline]
    #[must_use]
    pub const fn tag(self) -> Tag {
        self.tag
    }

    /// Returns the value bytes.
    #[inline]
    #[must_use]
    pub const fn value(self) -> &'a [u8] {
        self.value
    }

    /// Returns the complete encoded TLV.
    #[inline]
    #[must_use]
    pub const fn raw(self) -> &'a [u8] {
        self.raw
    }

    /// Returns the encoded header length.
    #[inline]
    #[must_use]
    pub const fn header_len(self) -> usize {
        self.header_len
    }

    /// Returns the total encoded length, saturating on impossible overflow.
    #[inline]
    #[must_use]
    pub const fn total_len(self) -> usize {
        self.header_len.saturating_add(self.value.len())
    }
}

/// Iterative `DER` cursor with an explicit nesting stack.
///
/// The cursor never recurses. Constructed elements are entered and exited
/// explicitly, and the stack is capped at [`MAX_ASN1_DEPTH`].
#[derive(Debug, Clone, Copy)]
#[non_exhaustive]
pub struct DerCursor<'a> {
    data: &'a [u8],
    reader: Reader<'a>,
    limit: usize,
    depth: usize,
    limits: [usize; MAX_ASN1_DEPTH],
}

impl<'a> DerCursor<'a> {
    /// Creates a cursor over a complete `DER` document.
    #[inline]
    #[must_use]
    pub const fn new(data: &'a [u8]) -> Self {
        Self {
            data,
            reader: Reader::new(data),
            limit: data.len(),
            depth: 0,
            limits: [0; MAX_ASN1_DEPTH],
        }
    }

    /// Reads the next `DER` TLV within the current constructed element.
    ///
    /// # Errors
    ///
    /// Returns the same errors as [`read_tlv`], plus [`Error::Truncated`] if
    /// the TLV extends beyond the current element.
    #[inline]
    #[must_use = "the result must be handled"]
    pub fn read_tlv(&mut self) -> Result<Tlv<'a>, Error> {
        let tlv = read_tlv(&mut self.reader)?;
        if self.reader.position() > self.limit {
            return Err(Error::Truncated);
        }

        Ok(tlv)
    }

    /// Enters a constructed TLV and restricts reading to its value.
    ///
    /// The TLV must be the one most recently read from this cursor.
    ///
    /// # Errors
    ///
    /// Returns [`Error::ExpectedConstructed`] for primitive tags,
    /// [`Error::LimitExceeded`] at the depth cap, or [`Error::Invariant`] if
    /// the cursor state is inconsistent.
    #[inline]
    pub fn enter(&mut self, tlv: Tlv<'a>) -> Result<(), Error> {
        if !tlv.tag().is_constructed() {
            return Err(Error::ExpectedConstructed);
        }
        if self.depth >= MAX_ASN1_DEPTH {
            return Err(Error::LimitExceeded);
        }

        let end = self.reader.position();
        let value_len = tlv.value().len();
        let value_start = end.checked_sub(value_len).ok_or(Error::Invariant)?;
        let current_value = self.data.get(value_start..end).ok_or(Error::Invariant)?;
        if current_value != tlv.value() {
            return Err(Error::Invariant);
        }

        let slot = self
            .limits
            .get_mut(self.depth)
            .ok_or(Error::LimitExceeded)?;
        *slot = self.limit;
        self.depth = self.depth.checked_add(1).ok_or(Error::LengthOverflow)?;
        self.limit = end;
        self.reader.set_position(value_start)?;

        Ok(())
    }

    /// Exits the current constructed element and skips any unread children.
    ///
    /// # Errors
    ///
    /// Returns [`Error::Invariant`] if no constructed element is active.
    #[inline]
    pub fn exit(&mut self) -> Result<(), Error> {
        if self.depth == 0 {
            return Err(Error::Invariant);
        }

        let completed_end = self.limit;
        let new_depth = self.depth.checked_sub(1).ok_or(Error::Invariant)?;
        let parent_limit = *self.limits.get(new_depth).ok_or(Error::Invariant)?;
        self.reader.set_position(completed_end)?;
        self.limit = parent_limit;
        self.depth = new_depth;

        Ok(())
    }

    /// Returns the number of nested constructed elements currently open.
    #[inline]
    #[must_use]
    pub const fn depth(&self) -> usize {
        self.depth
    }

    /// Returns the number of unread bytes in the current element.
    #[inline]
    #[must_use]
    pub const fn remaining(&self) -> usize {
        self.limit.saturating_sub(self.reader.position())
    }

    /// Returns the current byte position within the document.
    #[inline]
    #[must_use]
    pub(crate) const fn position(&self) -> usize {
        self.reader.position()
    }

    /// Returns `true` when the current element has no unread bytes.
    #[inline]
    #[must_use]
    pub const fn is_empty(&self) -> bool {
        self.remaining() == 0
    }
}

/// Reads one `DER` TLV from the current reader position.
///
/// # Errors
///
/// Returns [`Error::Truncated`] for incomplete headers or values,
/// [`Error::IndefiniteLength`] for `BER` indefinite lengths,
/// [`Error::NonMinimalLength`] or [`Error::NonMinimalTag`] for non-minimal
/// encodings, [`Error::LimitExceeded`] for oversized tag/length encodings,
/// [`Error::LengthOverflow`] on arithmetic overflow, or
/// [`Error::InvalidTag`] for an invalid class field.
#[inline]
#[must_use = "the result must be handled"]
pub fn read_tlv<'a>(reader: &mut Reader<'a>) -> Result<Tlv<'a>, Error> {
    let start = reader.position();
    let identifier = reader.read_u8()?;
    let tag = parse_tag(identifier, reader)?;
    let length = parse_length(reader)?;
    let header_len = reader
        .position()
        .checked_sub(start)
        .ok_or(Error::Invariant)?;
    let value = reader.read_bytes(length)?;
    let total = header_len
        .checked_add(length)
        .ok_or(Error::LengthOverflow)?;
    let end = start.checked_add(total).ok_or(Error::LengthOverflow)?;
    let raw = reader.data().get(start..end).ok_or(Error::Truncated)?;

    Ok(Tlv {
        tag,
        value,
        raw,
        header_len,
    })
}

fn parse_tag(identifier: u8, reader: &mut Reader<'_>) -> Result<Tag, Error> {
    let class = match identifier >> 6 {
        0 => TagClass::Universal,
        1 => TagClass::Application,
        2 => TagClass::ContextSpecific,
        3 => TagClass::Private,
        _ => return Err(Error::InvalidTag),
    };
    let constructed = identifier & 0x20 != 0;
    let low = identifier & 0x1f;

    if low != 0x1f {
        return Ok(Tag {
            class,
            constructed,
            number: u32::from(low),
        });
    }

    let mut number = 0_u32;
    let mut octets = 0_usize;

    loop {
        let octet = reader.read_u8()?;
        octets = octets.checked_add(1).ok_or(Error::LengthOverflow)?;
        if octets > MAX_DER_TAG_OCTETS {
            return Err(Error::LimitExceeded);
        }
        number = number.checked_shl(7).ok_or(Error::LengthOverflow)?;
        number = number
            .checked_add(u32::from(octet & 0x7f))
            .ok_or(Error::LengthOverflow)?;

        if octet & 0x80 == 0 {
            break;
        }
    }

    if number < 0x1f {
        return Err(Error::NonMinimalTag);
    }

    Ok(Tag {
        class,
        constructed,
        number,
    })
}

fn parse_length(reader: &mut Reader<'_>) -> Result<usize, Error> {
    let first = reader.read_u8()?;
    if first & 0x80 == 0 {
        return Ok(usize::from(first));
    }

    let octets = usize::from(first & 0x7f);
    if octets == 0 {
        return Err(Error::IndefiniteLength);
    }
    if octets > MAX_DER_LENGTH_OCTETS {
        return Err(Error::LimitExceeded);
    }

    let bytes = reader.read_bytes(octets)?;
    if bytes.first() == Some(&0) {
        return Err(Error::NonMinimalLength);
    }

    let mut length = 0_u64;
    for &octet in bytes {
        length = length.checked_shl(8).ok_or(Error::LengthOverflow)?;
        length = length
            .checked_add(u64::from(octet))
            .ok_or(Error::LengthOverflow)?;
    }

    if length < 0x80 {
        return Err(Error::NonMinimalLength);
    }

    usize::try_from(length).map_err(|_error| Error::LengthOverflow)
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

    use super::{DerCursor, TagClass, read_tlv};
    use crate::bytes::Reader;
    use crate::error::Error;
    use crate::limits::MAX_ASN1_DEPTH;

    #[test]
    fn reads_short_form_integer() {
        let mut reader = Reader::new(&[0x02, 0x01, 0x2a]);
        let tlv = read_tlv(&mut reader).expect("valid tlv");

        assert_eq!(tlv.tag().class(), TagClass::Universal);
        assert!(!tlv.tag().is_constructed());
        assert_eq!(tlv.tag().universal_number(), Some(2));
        assert_eq!(tlv.value(), &[0x2a]);
        assert_eq!(tlv.header_len(), 2);
        assert_eq!(tlv.total_len(), 3);
        assert!(reader.is_empty());
    }

    #[test]
    fn reads_constructed_sequence() {
        let mut reader = Reader::new(&[0x30, 0x03, 0x02, 0x01, 0x00]);
        let tlv = read_tlv(&mut reader).expect("valid sequence");

        assert_eq!(tlv.tag().class(), TagClass::Universal);
        assert!(tlv.tag().is_constructed());
        assert_eq!(tlv.tag().number(), 16);
        assert_eq!(tlv.value(), &[0x02, 0x01, 0x00]);
    }

    #[test]
    fn reads_context_specific_tag() {
        let mut reader = Reader::new(&[0xa0, 0x02, 0x01, 0x02]);
        let tlv = read_tlv(&mut reader).expect("valid context tag");

        assert_eq!(tlv.tag().class(), TagClass::ContextSpecific);
        assert!(tlv.tag().is_constructed());
        assert_eq!(tlv.tag().number(), 0);
        assert_eq!(tlv.tag().universal_number(), None);
    }

    #[test]
    fn reads_long_form_length() {
        let mut data = [0_u8; 131];
        data[0] = 0x04;
        data[1] = 0x81;
        data[2] = 0x80;
        data[3..].fill(0xaa);

        let mut reader = Reader::new(&data);
        let tlv = read_tlv(&mut reader).expect("valid long length");

        assert_eq!(tlv.value().len(), 128);
        assert_eq!(tlv.header_len(), 3);
        assert_eq!(tlv.total_len(), 131);
        assert!(reader.is_empty());
    }

    #[test]
    fn reads_high_tag_number() {
        let mut reader = Reader::new(&[0x1f, 0x81, 0x00, 0x00]);
        let tlv = read_tlv(&mut reader).expect("valid high tag");

        assert_eq!(tlv.tag().class(), TagClass::Universal);
        assert_eq!(tlv.tag().number(), 128);
        assert_eq!(tlv.value().len(), 0);
    }

    #[test]
    fn rejects_indefinite_lengths() {
        let mut reader = Reader::new(&[0x30, 0x80]);

        assert_eq!(read_tlv(&mut reader), Err(Error::IndefiniteLength));
    }

    #[test]
    fn rejects_non_minimal_encodings() {
        let mut reader = Reader::new(&[0x04, 0x81, 0x01, 0x00]);
        assert_eq!(read_tlv(&mut reader), Err(Error::NonMinimalLength));

        let mut reader = Reader::new(&[0x1f, 0x1e, 0x00]);
        assert_eq!(read_tlv(&mut reader), Err(Error::NonMinimalTag));
    }

    #[test]
    fn rejects_oversized_encodings() {
        let mut reader = Reader::new(&[0x04, 0x89, 1, 2, 3, 4, 5, 6, 7, 8, 9]);
        assert_eq!(read_tlv(&mut reader), Err(Error::LimitExceeded));

        let mut reader = Reader::new(&[0x1f, 0x81, 0x81, 0x81, 0x81, 0x81, 0x01, 0x00]);
        assert_eq!(read_tlv(&mut reader), Err(Error::LimitExceeded));
    }

    #[test]
    fn rejects_truncated_values() {
        let mut reader = Reader::new(&[0x04, 0x02, 0x00]);
        assert_eq!(read_tlv(&mut reader), Err(Error::Truncated));

        let mut reader = Reader::new(&[]);
        assert_eq!(read_tlv(&mut reader), Err(Error::Truncated));
    }

    #[test]
    fn cursor_enters_and_exits_nested_sequences() {
        let data = [0x30, 0x08, 0x30, 0x06, 0x02, 0x01, 0x2a, 0x02, 0x01, 0x00];
        let mut cursor = DerCursor::new(&data);

        let outer = cursor.read_tlv().expect("outer sequence");
        cursor.enter(outer).expect("enter outer");
        assert_eq!(cursor.depth(), 1);

        let inner = cursor.read_tlv().expect("inner sequence");
        cursor.enter(inner).expect("enter inner");
        assert_eq!(cursor.depth(), 2);

        let first = cursor.read_tlv().expect("first integer");
        assert_eq!(first.value(), &[0x2a]);
        let second = cursor.read_tlv().expect("second integer");
        assert_eq!(second.value(), &[0x00]);
        assert!(cursor.is_empty());

        cursor.exit().expect("exit inner");
        assert_eq!(cursor.depth(), 1);
        assert!(cursor.is_empty());

        cursor.exit().expect("exit outer");
        assert_eq!(cursor.depth(), 0);
        assert!(cursor.is_empty());
    }

    #[test]
    fn cursor_exit_skips_unread_children() {
        let data = [0x30, 0x06, 0x02, 0x01, 0x01, 0x02, 0x01, 0x02, 0x05, 0x00];
        let mut cursor = DerCursor::new(&data);

        let outer = cursor.read_tlv().expect("outer sequence");
        cursor.enter(outer).expect("enter outer");
        let _unread = cursor.read_tlv().expect("first integer");
        cursor.exit().expect("exit outer");

        let null = cursor.read_tlv().expect("trailing null");
        assert_eq!(null.tag().universal_number(), Some(5));
        assert!(cursor.is_empty());
    }

    #[test]
    fn cursor_enforces_depth_limit() {
        let mut data: std::vec::Vec<u8> = std::vec![0x05, 0x00];

        for _ in 0..=MAX_ASN1_DEPTH {
            let length = u8::try_from(data.len()).expect("short test length");
            let mut next = std::vec![0x30, length];
            next.extend_from_slice(&data);
            data = next;
        }

        let mut cursor = DerCursor::new(&data);
        for _ in 0..MAX_ASN1_DEPTH {
            let sequence = cursor.read_tlv().expect("nested sequence");
            cursor.enter(sequence).expect("enter sequence");
        }
        assert_eq!(cursor.depth(), MAX_ASN1_DEPTH);

        let extra = cursor.read_tlv().expect("extra nested sequence");
        assert_eq!(cursor.enter(extra), Err(Error::LimitExceeded));
    }

    #[test]
    fn cursor_rejects_primitive_entry_and_bad_exit() {
        let mut cursor = DerCursor::new(&[0x02, 0x01, 0x2a]);
        let integer = cursor.read_tlv().expect("integer");

        assert_eq!(cursor.enter(integer), Err(Error::ExpectedConstructed));
        assert_eq!(cursor.exit(), Err(Error::Invariant));
    }

    #[test]
    fn cursor_rejects_children_past_parent_boundary() {
        let data = [0x30, 0x02, 0x02, 0x05, 0x00];
        let mut cursor = DerCursor::new(&data);

        let outer = cursor.read_tlv().expect("outer sequence");
        cursor.enter(outer).expect("enter outer");

        assert_eq!(cursor.read_tlv(), Err(Error::Truncated));
    }
}
