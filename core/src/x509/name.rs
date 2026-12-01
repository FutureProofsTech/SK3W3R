//! Allocation-free X.509 `Name` parsing.
//!
//! The parser retains a bounded list of attributes as borrowed slices. String
//! decoding is deliberately left to the host model, which applies encoding
//! and length rules per report sink.

use crate::error::Error;
use crate::limits::MAX_NAME_ATTRIBUTES;

use super::der::{DerCursor, Tag, TagClass, Tlv};

/// One `AttributeTypeAndValue` from an X.509 `Name`.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
#[non_exhaustive]
pub struct Attribute<'a> {
    oid: &'a [u8],
    value: &'a [u8],
    tag: Tag,
}

impl<'a> Attribute<'a> {
    const fn placeholder() -> Self {
        Self {
            oid: &[],
            value: &[],
            tag: Tag::new(TagClass::Universal, false, 0),
        }
    }

    /// Returns the attribute OID content bytes.
    #[inline]
    #[must_use]
    pub const fn oid(&self) -> &'a [u8] {
        self.oid
    }

    /// Returns the raw value content bytes.
    #[inline]
    #[must_use]
    pub const fn value(&self) -> &'a [u8] {
        self.value
    }

    /// Returns the value's ASN.1 tag.
    #[inline]
    #[must_use]
    pub const fn tag(&self) -> Tag {
        self.tag
    }
}

/// A parsed X.509 `Name` with up to [`MAX_NAME_ATTRIBUTES`] attributes.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
#[non_exhaustive]
pub struct Name<'a> {
    attributes: [Attribute<'a>; MAX_NAME_ATTRIBUTES],
    len: usize,
}

impl<'a> Name<'a> {
    /// Parses a `Name` TLV.
    ///
    /// # Errors
    ///
    /// Returns [`Error::InvalidName`] for wrong tags or malformed structures,
    /// [`Error::LimitExceeded`] when the attribute cap is exceeded, and the
    /// normal `DER` errors for truncated or invalid input.
    #[inline]
    #[must_use = "the result must be handled"]
    pub fn parse(tlv: Tlv<'a>) -> Result<Self, Error> {
        require_constructed(tlv, 16)?;

        let mut cursor = DerCursor::new(tlv.value());
        let mut attributes = [Attribute::placeholder(); MAX_NAME_ATTRIBUTES];
        let mut len = 0_usize;

        while !cursor.is_empty() {
            let rdn = cursor.read_tlv()?;
            require_constructed(rdn, 17)?;
            cursor.enter(rdn)?;

            let mut rdn_attributes = 0_usize;
            while !cursor.is_empty() {
                let atv = cursor.read_tlv()?;
                require_constructed(atv, 16)?;
                cursor.enter(atv)?;

                let oid = cursor.read_tlv()?;
                require_primitive(oid, 6)?;
                if oid.value().is_empty() {
                    return Err(Error::InvalidName);
                }
                let value = cursor.read_tlv()?;
                if !cursor.is_empty() {
                    return Err(Error::InvalidName);
                }

                let slot = attributes.get_mut(len).ok_or(Error::LimitExceeded)?;
                *slot = Attribute {
                    oid: oid.value(),
                    value: value.value(),
                    tag: value.tag(),
                };
                len = len.checked_add(1).ok_or(Error::LengthOverflow)?;
                rdn_attributes = rdn_attributes.checked_add(1).ok_or(Error::LengthOverflow)?;

                cursor.exit()?;
            }

            if rdn_attributes == 0 {
                return Err(Error::InvalidName);
            }

            cursor.exit()?;
        }

        Ok(Self { attributes, len })
    }

    /// Returns the retained attributes.
    #[inline]
    #[must_use]
    pub fn attributes(&self) -> &[Attribute<'a>] {
        self.attributes.get(..self.len).unwrap_or(&[])
    }

    /// Returns the number of retained attributes.
    #[inline]
    #[must_use]
    pub const fn len(&self) -> usize {
        self.len
    }

    /// Returns `true` when the name has no attributes.
    #[inline]
    #[must_use]
    pub const fn is_empty(&self) -> bool {
        self.len == 0
    }
}

const fn require_constructed(tlv: Tlv<'_>, number: u32) -> Result<(), Error> {
    let tag = tlv.tag();
    if !tag.is_universal() || tag.number() != number || !tag.is_constructed() {
        return Err(Error::InvalidName);
    }

    Ok(())
}

const fn require_primitive(tlv: Tlv<'_>, number: u32) -> Result<(), Error> {
    let tag = tlv.tag();
    if !tag.is_universal() || tag.number() != number || tag.is_constructed() {
        return Err(Error::InvalidName);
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
        clippy::std_instead_of_alloc,
        clippy::unwrap_used
    )]

    use super::Name;
    use crate::bytes::Reader;
    use crate::error::Error;
    use crate::limits::MAX_NAME_ATTRIBUTES;
    use crate::x509::der::read_tlv;
    use crate::x509::oid;

    const CN_NAME: &[u8] = &[
        0x30, 0x16, 0x31, 0x14, 0x30, 0x12, 0x06, 0x03, 0x55, 0x04, 0x03, 0x0c, 0x0b, b'e', b'x',
        b'a', b'm', b'p', b'l', b'e', b'.', b'c', b'o', b'm',
    ];

    const CN_AND_O_NAME: &[u8] = &[
        0x30, 0x25, 0x31, 0x14, 0x30, 0x12, 0x06, 0x03, 0x55, 0x04, 0x03, 0x0c, 0x0b, b'e', b'x',
        b'a', b'm', b'p', b'l', b'e', b'.', b'c', b'o', b'm', 0x31, 0x0d, 0x30, 0x0b, 0x06, 0x03,
        0x55, 0x04, 0x0a, 0x0c, 0x04, b'A', b'C', b'M', b'E',
    ];

    fn parse_name(data: &[u8]) -> Result<Name<'_>, Error> {
        let mut reader = Reader::new(data);
        let tlv = read_tlv(&mut reader)?;
        Name::parse(tlv)
    }

    #[test]
    fn parses_common_name() {
        let name = parse_name(CN_NAME).expect("valid name");

        assert_eq!(name.len(), 1);
        let attribute = name.attributes()[0];
        assert_eq!(attribute.oid(), oid::COMMON_NAME);
        assert_eq!(attribute.value(), b"example.com");
        assert_eq!(attribute.tag().universal_number(), Some(12));
    }

    #[test]
    fn parses_multiple_rdns() {
        let name = parse_name(CN_AND_O_NAME).expect("valid name");

        assert_eq!(name.len(), 2);
        assert_eq!(name.attributes()[0].oid(), oid::COMMON_NAME);
        assert_eq!(name.attributes()[0].value(), b"example.com");
        assert_eq!(name.attributes()[1].oid(), oid::ORGANIZATION_NAME);
        assert_eq!(name.attributes()[1].value(), b"ACME");
    }

    #[test]
    fn parses_empty_name() {
        let name = parse_name(&[0x30, 0x00]).expect("empty name");

        assert!(name.is_empty());
        assert_eq!(name.attributes(), &[]);
    }

    #[test]
    fn rejects_wrong_outer_tag() {
        let integer = [0x02, 0x01, 0x00];
        let mut reader = Reader::new(&integer);
        let tlv = read_tlv(&mut reader).expect("integer");

        assert_eq!(Name::parse(tlv), Err(Error::InvalidName));
    }

    #[test]
    fn rejects_invalid_rdn_and_atv_structure() {
        let data = [0x30, 0x02, 0x02, 0x00];
        assert_eq!(parse_name(&data), Err(Error::InvalidName));

        let data = [
            0x30, 0x14, 0x31, 0x12, 0x30, 0x10, 0x02, 0x01, 0x00, 0x0c, 0x0b, b'e', b'x', b'a',
            b'm', b'p', b'l', b'e', b'.', b'c', b'o', b'm',
        ];
        assert_eq!(parse_name(&data), Err(Error::InvalidName));
    }

    #[test]
    fn rejects_extra_atv_fields() {
        let data = [
            0x30, 0x18, 0x31, 0x16, 0x30, 0x14, 0x06, 0x03, 0x55, 0x04, 0x03, 0x0c, 0x0b, b'e',
            b'x', b'a', b'm', b'p', b'l', b'e', b'.', b'c', b'o', b'm', 0x05, 0x00,
        ];
        assert_eq!(parse_name(&data), Err(Error::InvalidName));
    }

    #[test]
    fn enforces_attribute_cap() {
        let rdn: &[u8] = &[
            0x31, 0x14, 0x30, 0x12, 0x06, 0x03, 0x55, 0x04, 0x03, 0x0c, 0x0b, b'e', b'x', b'a',
            b'm', b'p', b'l', b'e', b'.', b'c', b'o', b'm',
        ];
        let mut content = std::vec::Vec::new();
        for _ in 0..=MAX_NAME_ATTRIBUTES {
            content.extend_from_slice(rdn);
        }

        let mut encoded = std::vec::Vec::new();
        encoded.push(0x30);
        push_length(&mut encoded, content.len());
        encoded.extend_from_slice(&content);

        assert_eq!(parse_name(&encoded), Err(Error::LimitExceeded));
    }

    fn push_length(output: &mut std::vec::Vec<u8>, length: usize) {
        if length < 0x80 {
            output.push(u8::try_from(length).expect("short length"));
            return;
        }
        if length <= 0xff {
            output.extend_from_slice(&[0x81, u8::try_from(length).expect("one-byte length")]);
            return;
        }

        output.extend_from_slice(&[
            0x82,
            u8::try_from(length >> 8).expect("high length byte"),
            u8::try_from(length & 0xff).expect("low length byte"),
        ]);
    }
}
