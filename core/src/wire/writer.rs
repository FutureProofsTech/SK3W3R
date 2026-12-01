//! Bounded wire writer.

use crate::error::Error;

/// A cursor over a caller-provided output buffer.
#[derive(Debug)]
pub struct Writer<'a> {
    buffer: &'a mut [u8],
    position: usize,
}

impl<'a> Writer<'a> {
    pub(crate) const fn new(buffer: &'a mut [u8]) -> Self {
        Self {
            buffer,
            position: 0,
        }
    }

    pub(crate) const fn position(&self) -> usize {
        self.position
    }

    pub(crate) fn write_u8(&mut self, value: u8) -> Result<(), Error> {
        self.write_bytes(&[value])
    }

    pub(crate) fn write_u16(&mut self, value: u16) -> Result<(), Error> {
        self.write_bytes(&value.to_be_bytes())
    }

    pub(crate) fn write_u32(&mut self, value: u32) -> Result<(), Error> {
        self.write_bytes(&value.to_be_bytes())
    }

    pub(crate) fn write_bytes(&mut self, data: &[u8]) -> Result<(), Error> {
        let end = self
            .position
            .checked_add(data.len())
            .ok_or(Error::LengthOverflow)?;
        let target = self
            .buffer
            .get_mut(self.position..end)
            .ok_or(Error::OutputTooSmall)?;
        for (destination, &source) in target.iter_mut().zip(data) {
            *destination = source;
        }
        self.position = end;

        Ok(())
    }

    pub(crate) fn reserve_u16(&mut self) -> Result<usize, Error> {
        let offset = self.position;
        self.write_bytes(&[0, 0])?;

        Ok(offset)
    }

    pub(crate) fn reserve_u24(&mut self) -> Result<usize, Error> {
        let offset = self.position;
        self.write_bytes(&[0, 0, 0])?;

        Ok(offset)
    }

    pub(crate) fn patch_u16(&mut self, offset: usize, value: u16) -> Result<(), Error> {
        let end = offset.checked_add(2).ok_or(Error::LengthOverflow)?;
        let target = self
            .buffer
            .get_mut(offset..end)
            .ok_or(Error::OutputTooSmall)?;
        for (destination, &source) in target.iter_mut().zip(value.to_be_bytes().iter()) {
            *destination = source;
        }

        Ok(())
    }

    pub(crate) fn patch_u24(&mut self, offset: usize, value: u32) -> Result<(), Error> {
        let end = offset.checked_add(3).ok_or(Error::LengthOverflow)?;
        let target = self
            .buffer
            .get_mut(offset..end)
            .ok_or(Error::OutputTooSmall)?;
        let bytes = value.to_be_bytes();
        let significant = bytes.get(1..).ok_or(Error::Invariant)?;
        for (destination, &source) in target.iter_mut().zip(significant) {
            *destination = source;
        }

        Ok(())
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

    use super::Writer;
    use crate::error::Error;

    #[test]
    fn writes_and_patches_fields() {
        let mut buffer = [0_u8; 16];
        let mut writer = Writer::new(&mut buffer);

        writer.write_u8(0xaa).expect("u8");
        let length = writer.reserve_u16().expect("reserve u16");
        writer.write_u16(0x1234).expect("u16");
        writer.patch_u16(length, 2).expect("patch");
        assert_eq!(writer.position(), 5);

        assert_eq!(buffer.get(..5), Some(&[0xaa, 0x00, 0x02, 0x12, 0x34][..]));
    }

    #[test]
    fn patches_u24() {
        let mut buffer = [0_u8; 8];
        let mut writer = Writer::new(&mut buffer);
        let offset = writer.reserve_u24().expect("reserve");
        writer.patch_u24(offset, 0x0012_3456).expect("patch");

        assert_eq!(buffer.get(..3), Some(&[0x12, 0x34, 0x56][..]));
    }

    #[test]
    fn rejects_writes_past_capacity() {
        let mut buffer = [0_u8; 2];
        let mut writer = Writer::new(&mut buffer);

        writer.write_u16(1).expect("fits");
        assert_eq!(writer.write_u8(2), Err(Error::OutputTooSmall));
        assert_eq!(writer.patch_u16(1, 2), Err(Error::OutputTooSmall));
    }
}
