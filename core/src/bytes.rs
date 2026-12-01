//! Bounds-checked, allocation-free byte reader.

use core::convert::TryInto;

use crate::error::Error;

/// A cursor over a borrowed byte slice.
///
/// The reader never indexes slices directly. Every read is checked with
/// [`slice::get`] and every offset is advanced with checked arithmetic.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
#[non_exhaustive]
pub struct Reader<'a> {
    data: &'a [u8],
    position: usize,
}

impl<'a> Reader<'a> {
    /// Creates a reader at offset zero.
    #[inline]
    #[must_use]
    pub const fn new(data: &'a [u8]) -> Self {
        Self { data, position: 0 }
    }

    /// Returns the complete borrowed input.
    #[inline]
    #[must_use]
    pub(crate) const fn data(&self) -> &'a [u8] {
        self.data
    }

    /// Returns the number of unread bytes.
    #[inline]
    #[must_use]
    pub const fn remaining(&self) -> usize {
        self.data.len().saturating_sub(self.position)
    }

    /// Returns `true` when no bytes remain.
    #[inline]
    #[must_use]
    pub const fn is_empty(&self) -> bool {
        self.remaining() == 0
    }

    /// Returns the current absolute offset.
    #[inline]
    #[must_use]
    pub const fn position(&self) -> usize {
        self.position
    }

    /// Sets the absolute offset.
    ///
    /// # Errors
    ///
    /// Returns [`Error::Truncated`] when `position` exceeds the input length.
    #[inline]
    pub const fn set_position(&mut self, position: usize) -> Result<(), Error> {
        if position > self.data.len() {
            return Err(Error::Truncated);
        }
        self.position = position;

        Ok(())
    }

    /// Peeks at the next byte without advancing.
    ///
    /// # Errors
    ///
    /// Returns [`Error::Truncated`] when the input is exhausted.
    #[inline]
    #[must_use = "the result must be handled"]
    pub fn peek_u8(&self) -> Result<u8, Error> {
        self.data
            .get(self.position)
            .copied()
            .ok_or(Error::Truncated)
    }

    /// Reads one byte and advances by one.
    ///
    /// # Errors
    ///
    /// Returns [`Error::Truncated`] when the input is exhausted, or
    /// [`Error::LengthOverflow`] if the offset cannot advance.
    #[inline]
    #[must_use = "the result must be handled"]
    pub fn read_u8(&mut self) -> Result<u8, Error> {
        let byte = self.peek_u8()?;
        self.position = self.position.checked_add(1).ok_or(Error::LengthOverflow)?;

        Ok(byte)
    }

    /// Reads a big-endian `u16`.
    ///
    /// # Errors
    ///
    /// Returns [`Error::Truncated`] when fewer than two bytes remain, or
    /// [`Error::LengthOverflow`] on offset overflow.
    #[inline]
    #[must_use = "the result must be handled"]
    pub fn read_u16_be(&mut self) -> Result<u16, Error> {
        let bytes = self.read_bytes(2)?;
        let array: [u8; 2] = bytes.try_into().map_err(|_| Error::Invariant)?;

        Ok(u16::from_be_bytes(array))
    }

    /// Reads a big-endian 24-bit integer.
    ///
    /// # Errors
    ///
    /// Returns [`Error::Truncated`] when fewer than three bytes remain, or
    /// [`Error::LengthOverflow`] on offset overflow.
    #[inline]
    #[must_use = "the result must be handled"]
    pub fn read_u24_be(&mut self) -> Result<u32, Error> {
        let bytes = self.read_bytes(3)?;
        let [first, second, third]: [u8; 3] = bytes.try_into().map_err(|_| Error::Invariant)?;

        Ok(u32::from_be_bytes([0, first, second, third]))
    }

    /// Reads a big-endian `u32`.
    ///
    /// # Errors
    ///
    /// Returns [`Error::Truncated`] when fewer than four bytes remain, or
    /// [`Error::LengthOverflow`] on offset overflow.
    #[inline]
    #[must_use = "the result must be handled"]
    pub fn read_u32_be(&mut self) -> Result<u32, Error> {
        let bytes = self.read_bytes(4)?;
        let array: [u8; 4] = bytes.try_into().map_err(|_| Error::Invariant)?;

        Ok(u32::from_be_bytes(array))
    }

    /// Reads a big-endian `u64`.
    ///
    /// # Errors
    ///
    /// Returns [`Error::Truncated`] when fewer than eight bytes remain, or
    /// [`Error::LengthOverflow`] on offset overflow.
    #[inline]
    #[must_use = "the result must be handled"]
    pub fn read_u64_be(&mut self) -> Result<u64, Error> {
        let bytes = self.read_bytes(8)?;
        let array: [u8; 8] = bytes.try_into().map_err(|_| Error::Invariant)?;

        Ok(u64::from_be_bytes(array))
    }

    /// Returns the next `length` bytes and advances past them.
    ///
    /// # Errors
    ///
    /// Returns [`Error::LengthOverflow`] if the end offset overflows, or
    /// [`Error::Truncated`] if fewer than `length` bytes remain.
    #[inline]
    #[must_use = "the result must be handled"]
    pub fn read_bytes(&mut self, length: usize) -> Result<&'a [u8], Error> {
        let end = self
            .position
            .checked_add(length)
            .ok_or(Error::LengthOverflow)?;
        let bytes = self.data.get(self.position..end).ok_or(Error::Truncated)?;
        self.position = end;

        Ok(bytes)
    }

    /// Advances past `length` bytes without returning them.
    ///
    /// # Errors
    ///
    /// Returns the same errors as [`Reader::read_bytes`].
    #[inline]
    pub fn skip(&mut self, length: usize) -> Result<(), Error> {
        self.read_bytes(length).map(|_bytes| ())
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

    use super::Reader;
    use crate::error::Error;

    #[test]
    fn reads_integers_in_big_endian_order() {
        let mut reader = Reader::new(&[0x01, 0x02, 0x03, 0x04]);

        assert_eq!(reader.read_u16_be(), Ok(0x0102));
        assert_eq!(reader.read_u16_be(), Ok(0x0304));
        assert!(reader.is_empty());

        let mut reader = Reader::new(&[0x01, 0x02, 0x03]);
        assert_eq!(reader.read_u24_be(), Ok(0x0001_0203));

        let mut reader = Reader::new(&[0x01, 0x02, 0x03, 0x04]);
        assert_eq!(reader.read_u32_be(), Ok(0x0102_0304));

        let mut reader = Reader::new(&[1, 2, 3, 4, 5, 6, 7, 8]);
        assert_eq!(reader.read_u64_be(), Ok(0x0102_0304_0506_0708));
    }

    #[test]
    fn reports_truncation_without_advancing() {
        let mut reader = Reader::new(&[0x01]);
        let before = reader.position();

        assert_eq!(reader.read_u16_be(), Err(Error::Truncated));
        assert_eq!(reader.position(), before);
    }

    #[test]
    fn reads_exact_borrowed_slices() {
        let mut reader = Reader::new(b"abcdef");
        assert_eq!(reader.peek_u8(), Ok(b'a'));
        assert_eq!(reader.read_bytes(2), Ok(&b"ab"[..]));
        assert_eq!(reader.position(), 2);
        assert_eq!(reader.read_bytes(10), Err(Error::Truncated));
        assert_eq!(reader.position(), 2);
    }

    #[test]
    fn skip_moves_without_returning_data() {
        let mut reader = Reader::new(b"abcdef");
        assert_eq!(reader.skip(3), Ok(()));
        assert_eq!(reader.read_u8(), Ok(b'd'));
        assert_eq!(reader.remaining(), 2);
    }
}
