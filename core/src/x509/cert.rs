//! Borrowed X.509 certificate and `TBSCertificate` parsing.
//!
//! The parser validates the required field order and lengths but intentionally
//! leaves signature verification, PKIX path building, and date interpretation
//! to later layers.

use crate::bytes::Reader;
use crate::error::Error;
use crate::limits::MAX_CERTIFICATE_SERIAL_BYTES;

use super::der::{DerCursor, TagClass, Tlv, read_tlv};
use super::name::Name;

/// X.509 `Time` value: `UTCTime` or `GeneralizedTime`.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
#[non_exhaustive]
pub struct Time<'a> {
    raw: &'a [u8],
    generalized: bool,
}

impl<'a> Time<'a> {
    /// Returns the raw ASCII time bytes.
    #[inline]
    #[must_use]
    pub const fn raw(&self) -> &'a [u8] {
        self.raw
    }

    /// Returns `true` for `GeneralizedTime`, `false` for `UTCTime`.
    #[inline]
    #[must_use]
    pub const fn is_generalized(&self) -> bool {
        self.generalized
    }

    /// Converts the value to Unix seconds when it uses the RFC 5280
    /// `YYMMDDHHMMSSZ` or `YYYYMMDDHHMMSSZ` form.
    ///
    /// Fractional seconds and numeric timezone offsets are not accepted.
    #[inline]
    #[must_use]
    pub fn to_unix_seconds(&self) -> Option<i64> {
        let expected = if self.generalized { 15 } else { 13 };
        if self.raw.len() != expected || self.raw.last().copied()? != b'Z' {
            return None;
        }
        let digits = self.raw.get(..expected.checked_sub(1)?)?;

        let (year, offset): (i64, usize) = if self.generalized {
            (i64::from(read_decimal(digits.get(0..4)?)?), 4_usize)
        } else {
            let short = i32::try_from(read_decimal(digits.get(0..2)?)?).ok()?;
            let year = if short < 50 {
                2000_i32.checked_add(short)?
            } else {
                1900_i32.checked_add(short)?
            };
            (i64::from(year), 2_usize)
        };

        let month = read_decimal(digits.get(offset..offset.checked_add(2)?)?)?;
        let day = read_decimal(digits.get(offset.checked_add(2)?..offset.checked_add(4)?)?)?;
        let hour = read_decimal(digits.get(offset.checked_add(4)?..offset.checked_add(6)?)?)?;
        let minute = read_decimal(digits.get(offset.checked_add(6)?..offset.checked_add(8)?)?)?;
        let second = read_decimal(digits.get(offset.checked_add(8)?..offset.checked_add(10)?)?)?;

        if !(1..=12).contains(&month)
            || day == 0
            || day > days_in_month(year, month)
            || hour > 23
            || minute > 59
            || second > 59
        {
            return None;
        }

        let days = days_from_civil(year, month, day)?;
        days.checked_mul(86_400)?
            .checked_add(i64::from(hour).checked_mul(3_600)?)?
            .checked_add(i64::from(minute).checked_mul(60)?)?
            .checked_add(i64::from(second))
    }

    pub(crate) fn parse(tlv: Tlv<'a>) -> Result<Self, Error> {
        require_universal(tlv, 23, false).or_else(|_error| require_universal(tlv, 24, false))?;
        let generalized = tlv.tag().number() == 24;
        let raw = tlv.value();
        if !valid_time_bytes(raw) {
            return Err(Error::InvalidCertificate);
        }

        Ok(Self { raw, generalized })
    }
}

/// X.509 `Validity`.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
#[non_exhaustive]
pub struct Validity<'a> {
    not_before: Time<'a>,
    not_after: Time<'a>,
}

impl<'a> Validity<'a> {
    /// Returns the not-before time.
    #[inline]
    #[must_use]
    pub const fn not_before(&self) -> Time<'a> {
        self.not_before
    }

    /// Returns the not-after time.
    #[inline]
    #[must_use]
    pub const fn not_after(&self) -> Time<'a> {
        self.not_after
    }

    fn parse(tlv: Tlv<'a>) -> Result<Self, Error> {
        require_sequence(tlv)?;
        let mut cursor = DerCursor::new(tlv.value());
        let not_before = Time::parse(cursor.read_tlv()?)?;
        let not_after = Time::parse(cursor.read_tlv()?)?;
        if !cursor.is_empty() {
            return Err(Error::InvalidCertificate);
        }

        Ok(Self {
            not_before,
            not_after,
        })
    }
}

/// X.509 `AlgorithmIdentifier`.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
#[non_exhaustive]
pub struct AlgorithmIdentifier<'a> {
    oid: &'a [u8],
    parameters: Option<Tlv<'a>>,
}

impl<'a> AlgorithmIdentifier<'a> {
    /// Returns the algorithm OID content bytes.
    #[inline]
    #[must_use]
    pub const fn oid(&self) -> &'a [u8] {
        self.oid
    }

    /// Returns optional algorithm parameters.
    #[inline]
    #[must_use]
    pub const fn parameters(&self) -> Option<Tlv<'a>> {
        self.parameters
    }

    pub(crate) fn parse(tlv: Tlv<'a>) -> Result<Self, Error> {
        require_sequence(tlv)?;
        let mut cursor = DerCursor::new(tlv.value());
        let oid = cursor.read_tlv()?;
        require_universal(oid, 6, false)?;
        if oid.value().is_empty() {
            return Err(Error::InvalidCertificate);
        }

        let parameters = if cursor.is_empty() {
            None
        } else {
            let parameter = cursor.read_tlv()?;
            if !cursor.is_empty() {
                return Err(Error::InvalidCertificate);
            }
            Some(parameter)
        };

        Ok(Self {
            oid: oid.value(),
            parameters,
        })
    }
}

/// An ASN.1 `BIT STRING`.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
#[non_exhaustive]
pub struct BitString<'a> {
    unused_bits: u8,
    bytes: &'a [u8],
}

impl<'a> BitString<'a> {
    /// Returns the number of unused trailing bits, in `0..=7`.
    #[inline]
    #[must_use]
    pub const fn unused_bits(&self) -> u8 {
        self.unused_bits
    }

    /// Returns the bit-string payload bytes (excluding the unused-bits octet).
    #[inline]
    #[must_use]
    pub const fn bytes(&self) -> &'a [u8] {
        self.bytes
    }

    pub(crate) fn parse(tlv: Tlv<'a>) -> Result<Self, Error> {
        require_universal(tlv, 3, false)?;
        Self::from_content(tlv.value())
    }

    fn from_content(content: &'a [u8]) -> Result<Self, Error> {
        let unused_bits = content.first().copied().ok_or(Error::InvalidCertificate)?;
        if unused_bits > 7 {
            return Err(Error::InvalidCertificate);
        }
        let bytes = content.get(1..).ok_or(Error::InvalidCertificate)?;

        if unused_bits > 0 {
            let last = bytes.last().copied().ok_or(Error::InvalidCertificate)?;
            let shift = 8_u8
                .checked_sub(unused_bits)
                .ok_or(Error::InvalidCertificate)?;
            let mask = 0xff_u8 >> shift;
            if last & mask != 0 {
                return Err(Error::InvalidCertificate);
            }
        }

        Ok(Self { unused_bits, bytes })
    }
}

/// X.509 `SubjectPublicKeyInfo`.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
#[non_exhaustive]
pub struct SubjectPublicKeyInfo<'a> {
    algorithm: AlgorithmIdentifier<'a>,
    key: BitString<'a>,
    der: &'a [u8],
}

impl<'a> SubjectPublicKeyInfo<'a> {
    /// Returns the public-key algorithm identifier.
    #[inline]
    #[must_use]
    pub const fn algorithm(&self) -> AlgorithmIdentifier<'a> {
        self.algorithm
    }

    /// Returns the subject public key bits.
    #[inline]
    #[must_use]
    pub const fn key(&self) -> BitString<'a> {
        self.key
    }

    /// Returns the complete SPKI DER.
    #[inline]
    #[must_use]
    pub const fn der(&self) -> &'a [u8] {
        self.der
    }

    fn parse(tlv: Tlv<'a>) -> Result<Self, Error> {
        require_sequence(tlv)?;
        let mut cursor = DerCursor::new(tlv.value());
        let algorithm = AlgorithmIdentifier::parse(cursor.read_tlv()?)?;
        let key = BitString::parse(cursor.read_tlv()?)?;
        if !cursor.is_empty() || key.bytes().is_empty() {
            return Err(Error::InvalidCertificate);
        }

        Ok(Self {
            algorithm,
            key,
            der: tlv.raw(),
        })
    }

    /// Parses a standalone `SubjectPublicKeyInfo` DER document.
    ///
    /// # Errors
    ///
    /// Returns [`Error::InvalidCertificate`] for malformed SPKI framing.
    #[inline]
    #[must_use = "the result must be handled"]
    pub fn from_der(data: &'a [u8]) -> Result<Self, Error> {
        let mut reader = Reader::new(data);
        let tlv = read_tlv(&mut reader)?;
        if !reader.is_empty() {
            return Err(Error::InvalidCertificate);
        }
        Self::parse(tlv)
    }
}

/// Parsed X.509 `TBSCertificate`.
#[derive(Debug, Clone, PartialEq, Eq)]
#[non_exhaustive]
pub struct TbsCertificate<'a> {
    version: u8,
    serial: &'a [u8],
    signature: AlgorithmIdentifier<'a>,
    issuer: Name<'a>,
    issuer_der: &'a [u8],
    validity: Validity<'a>,
    subject: Name<'a>,
    subject_der: &'a [u8],
    subject_public_key_info: SubjectPublicKeyInfo<'a>,
    issuer_unique_id: Option<BitString<'a>>,
    subject_unique_id: Option<BitString<'a>>,
    extensions: Option<Tlv<'a>>,
}

impl<'a> TbsCertificate<'a> {
    /// Returns the X.509 version number: 0 (v1), 1 (v2), or 2 (v3).
    #[inline]
    #[must_use]
    pub const fn version(&self) -> u8 {
        self.version
    }

    /// Returns the serial number content bytes.
    #[inline]
    #[must_use]
    pub const fn serial(&self) -> &'a [u8] {
        self.serial
    }

    /// Returns the signature algorithm from the TBS.
    #[inline]
    #[must_use]
    pub const fn signature(&self) -> AlgorithmIdentifier<'a> {
        self.signature
    }

    /// Returns the issuer name.
    #[inline]
    #[must_use]
    pub const fn issuer(&self) -> Name<'a> {
        self.issuer
    }

    /// Returns the raw DER encoding of the issuer `Name`.
    #[inline]
    #[must_use]
    pub const fn issuer_der(&self) -> &'a [u8] {
        self.issuer_der
    }

    /// Returns the validity window.
    #[inline]
    #[must_use]
    pub const fn validity(&self) -> Validity<'a> {
        self.validity
    }

    /// Returns the subject name.
    #[inline]
    #[must_use]
    pub const fn subject(&self) -> Name<'a> {
        self.subject
    }

    /// Returns the raw DER encoding of the subject `Name`.
    #[inline]
    #[must_use]
    pub const fn subject_der(&self) -> &'a [u8] {
        self.subject_der
    }

    /// Returns the subject public key info.
    #[inline]
    #[must_use]
    pub const fn subject_public_key_info(&self) -> SubjectPublicKeyInfo<'a> {
        self.subject_public_key_info
    }

    /// Returns the optional issuer unique ID.
    #[inline]
    #[must_use]
    pub const fn issuer_unique_id(&self) -> Option<BitString<'a>> {
        self.issuer_unique_id
    }

    /// Returns the optional subject unique ID.
    #[inline]
    #[must_use]
    pub const fn subject_unique_id(&self) -> Option<BitString<'a>> {
        self.subject_unique_id
    }

    /// Returns the optional raw `Extensions` sequence TLV.
    #[inline]
    #[must_use]
    pub const fn extensions(&self) -> Option<Tlv<'a>> {
        self.extensions
    }

    fn parse(tlv: Tlv<'a>) -> Result<Self, Error> {
        require_sequence(tlv)?;
        let mut cursor = DerCursor::new(tlv.value());

        let first = cursor.read_tlv()?;
        let (version, serial_tlv) = if is_context(first, 0) {
            (parse_version(first)?, cursor.read_tlv()?)
        } else {
            (0, first)
        };

        require_integer(serial_tlv)?;
        validate_serial(serial_tlv.value())?;
        let serial = serial_tlv.value();
        let signature = AlgorithmIdentifier::parse(cursor.read_tlv()?)?;
        let issuer_start = cursor.position();
        let issuer_tlv = cursor.read_tlv()?;
        let issuer_end = issuer_start
            .checked_add(issuer_tlv.total_len())
            .ok_or(Error::LengthOverflow)?;
        let issuer_der = tlv
            .value()
            .get(issuer_start..issuer_end)
            .ok_or(Error::Invariant)?;
        let issuer = Name::parse(issuer_tlv)?;
        let validity = Validity::parse(cursor.read_tlv()?)?;
        let subject_start = cursor.position();
        let subject_tlv = cursor.read_tlv()?;
        let subject_end = subject_start
            .checked_add(subject_tlv.total_len())
            .ok_or(Error::LengthOverflow)?;
        let subject_der = tlv
            .value()
            .get(subject_start..subject_end)
            .ok_or(Error::Invariant)?;
        let subject = Name::parse(subject_tlv)?;
        let subject_public_key_info = SubjectPublicKeyInfo::parse(cursor.read_tlv()?)?;

        let mut issuer_unique_id = None;
        let mut subject_unique_id = None;
        let mut extensions = None;
        let mut last_optional = 0_u32;

        while !cursor.is_empty() {
            let optional = cursor.read_tlv()?;
            if optional.tag().class() != TagClass::ContextSpecific {
                return Err(Error::InvalidCertificate);
            }
            let number = optional.tag().number();
            if number <= last_optional {
                return Err(Error::InvalidCertificate);
            }
            last_optional = number;

            match number {
                1 => {
                    if optional.tag().is_constructed() {
                        return Err(Error::InvalidCertificate);
                    }
                    issuer_unique_id = Some(BitString::from_content(optional.value())?);
                }
                2 => {
                    if optional.tag().is_constructed() {
                        return Err(Error::InvalidCertificate);
                    }
                    subject_unique_id = Some(BitString::from_content(optional.value())?);
                }
                3 => {
                    extensions = Some(parse_extensions(optional)?);
                }
                _ => return Err(Error::InvalidCertificate),
            }
        }

        Ok(Self {
            version,
            serial,
            signature,
            issuer,
            issuer_der,
            validity,
            subject,
            subject_der,
            subject_public_key_info,
            issuer_unique_id,
            subject_unique_id,
            extensions,
        })
    }
}

/// Parsed X.509 certificate.
#[derive(Debug, Clone, PartialEq, Eq)]
#[non_exhaustive]
pub struct Certificate<'a> {
    tbs: TbsCertificate<'a>,
    tbs_der: &'a [u8],
    signature_algorithm: AlgorithmIdentifier<'a>,
    signature_value: BitString<'a>,
}

impl<'a> Certificate<'a> {
    /// Parses one complete `DER` certificate.
    ///
    /// # Errors
    ///
    /// Returns [`Error::InvalidCertificate`] for structural violations, or the
    /// normal `DER`/reader errors for truncated or invalid encodings.
    #[inline]
    #[must_use = "the result must be handled"]
    pub fn parse(data: &'a [u8]) -> Result<Self, Error> {
        let mut reader = Reader::new(data);
        let tlv = read_tlv(&mut reader)?;
        require_sequence(tlv)?;

        let content = tlv.value();
        let mut cursor = Reader::new(content);
        let tbs_tlv = read_tlv(&mut cursor)?;
        let tbs_length = tbs_tlv.total_len();
        let tbs_der = content.get(..tbs_length).ok_or(Error::Invariant)?;
        let tbs = TbsCertificate::parse(tbs_tlv)?;
        let signature_algorithm = AlgorithmIdentifier::parse(read_tlv(&mut cursor)?)?;
        let signature_value = BitString::parse(read_tlv(&mut cursor)?)?;

        if !cursor.is_empty() || !reader.is_empty() || signature_value.bytes().is_empty() {
            return Err(Error::InvalidCertificate);
        }

        Ok(Self {
            tbs,
            tbs_der,
            signature_algorithm,
            signature_value,
        })
    }

    /// Returns the `TBSCertificate`.
    #[inline]
    #[must_use]
    pub const fn tbs(&self) -> &TbsCertificate<'a> {
        &self.tbs
    }

    /// Returns the raw `DER` encoding of the `TBSCertificate`.
    #[inline]
    #[must_use]
    pub const fn tbs_der(&self) -> &'a [u8] {
        self.tbs_der
    }

    /// Returns the outer signature algorithm.
    #[inline]
    #[must_use]
    pub const fn signature_algorithm(&self) -> AlgorithmIdentifier<'a> {
        self.signature_algorithm
    }

    /// Returns the outer signature bits.
    #[inline]
    #[must_use]
    pub const fn signature_value(&self) -> BitString<'a> {
        self.signature_value
    }
}

const fn require_universal(tlv: Tlv<'_>, number: u32, constructed: bool) -> Result<(), Error> {
    let tag = tlv.tag();
    if !tag.is_universal() || tag.number() != number || tag.is_constructed() != constructed {
        return Err(Error::InvalidCertificate);
    }

    Ok(())
}

const fn require_sequence(tlv: Tlv<'_>) -> Result<(), Error> {
    require_universal(tlv, 16, true)
}

const fn require_integer(tlv: Tlv<'_>) -> Result<(), Error> {
    require_universal(tlv, 2, false)
}

const fn is_context(tlv: Tlv<'_>, number: u32) -> bool {
    matches!(tlv.tag().class(), TagClass::ContextSpecific) && tlv.tag().number() == number
}

fn parse_version(tlv: Tlv<'_>) -> Result<u8, Error> {
    if !is_context(tlv, 0) || !tlv.tag().is_constructed() {
        return Err(Error::InvalidCertificate);
    }

    let mut cursor = DerCursor::new(tlv.value());
    let integer = cursor.read_tlv()?;
    require_integer(integer)?;
    let content = integer.value();
    let version = content.first().copied().ok_or(Error::InvalidCertificate)?;
    if content.len() != 1 || version > 2 || !cursor.is_empty() {
        return Err(Error::InvalidCertificate);
    }

    Ok(version)
}

fn validate_serial(serial: &[u8]) -> Result<(), Error> {
    if serial.is_empty() || serial.len() > MAX_CERTIFICATE_SERIAL_BYTES {
        return Err(Error::InvalidCertificate);
    }

    let first = serial.first().copied().ok_or(Error::InvalidCertificate)?;
    if first & 0x80 != 0 {
        return Err(Error::InvalidCertificate);
    }

    if serial.len() > 1 {
        let second = serial.get(1).copied().ok_or(Error::InvalidCertificate)?;
        if first == 0 && second & 0x80 == 0 {
            return Err(Error::InvalidCertificate);
        }
    }

    Ok(())
}

fn parse_extensions(tlv: Tlv<'_>) -> Result<Tlv<'_>, Error> {
    if !is_context(tlv, 3) || !tlv.tag().is_constructed() {
        return Err(Error::InvalidCertificate);
    }

    let mut cursor = DerCursor::new(tlv.value());
    let extensions = cursor.read_tlv()?;
    require_sequence(extensions)?;
    if !cursor.is_empty() {
        return Err(Error::InvalidCertificate);
    }

    Ok(extensions)
}

fn read_decimal(bytes: &[u8]) -> Option<u32> {
    let mut value = 0_u32;
    for &byte in bytes {
        if !byte.is_ascii_digit() {
            return None;
        }
        let digit = u32::from(byte.checked_sub(b'0')?);
        value = value.checked_mul(10)?.checked_add(digit)?;
    }
    Some(value)
}

fn days_in_month(year: i64, month: u32) -> u32 {
    match month {
        1 | 3 | 5 | 7 | 8 | 10 | 12 => 31,
        4 | 6 | 9 | 11 => 30,
        2 => {
            let divisible_by_4 = year.checked_rem(4).is_some_and(|value| value == 0);
            let divisible_by_100 = year.checked_rem(100).is_some_and(|value| value == 0);
            let divisible_by_400 = year.checked_rem(400).is_some_and(|value| value == 0);
            if divisible_by_4 && (!divisible_by_100 || divisible_by_400) {
                29
            } else {
                28
            }
        }
        _ => 0,
    }
}

fn days_from_civil(year: i64, month: u32, day: u32) -> Option<i64> {
    let adjusted_year = if month <= 2 {
        year.checked_sub(1)?
    } else {
        year
    };
    let era = adjusted_year.div_euclid(400);
    let year_of_era = adjusted_year.checked_sub(era.checked_mul(400)?)?;
    let shifted_month = if month > 2 {
        month.checked_sub(3)?
    } else {
        month.checked_add(9)?
    };
    let day_of_year = shifted_month
        .checked_mul(153)?
        .checked_add(2)?
        .checked_div(5)?
        .checked_add(day)?
        .checked_sub(1)?;
    let day_of_era = year_of_era
        .checked_mul(365)?
        .checked_add(year_of_era.checked_div(4)?)?
        .checked_sub(year_of_era.checked_div(100)?)?
        .checked_add(i64::from(day_of_year))?;
    era.checked_mul(146_097)?
        .checked_add(day_of_era)?
        .checked_sub(719_468)
}

fn valid_time_bytes(bytes: &[u8]) -> bool {
    !bytes.is_empty()
        && bytes
            .iter()
            .all(|&byte| byte.is_ascii_digit() || matches!(byte, b'Z' | b'+' | b'-' | b'.'))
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

    use super::Certificate;
    use crate::error::Error;
    use crate::x509::oid;
    use crate::x509::testutil::{
        bit_string, concat, context, generalized_time, integer, null, oid as oid_tlv, seq, set,
        utc_time, utf8,
    };
    use std::vec::Vec;

    fn algorithm(oid_value: &[u8]) -> Vec<u8> {
        seq(&concat(&[oid_tlv(oid_value), null()]))
    }

    fn name() -> Vec<u8> {
        seq(&set(&seq(&concat(&[
            oid_tlv(oid::COMMON_NAME),
            utf8("example.com"),
        ]))))
    }

    fn validity() -> Vec<u8> {
        seq(&concat(&[
            utc_time("250101000000Z"),
            utc_time("260101000000Z"),
        ]))
    }

    fn spki() -> Vec<u8> {
        seq(&concat(&[
            algorithm(oid::RSA_ENCRYPTION),
            bit_string(0, &[0x30, 0x00]),
        ]))
    }

    fn tbs(version: Option<&[u8]>, with_extensions: bool) -> Vec<u8> {
        let mut content = Vec::new();
        if let Some(version) = version {
            content.extend_from_slice(&context(0, true, version));
        }
        content.extend_from_slice(&integer(&[0x01]));
        content.extend_from_slice(&algorithm(oid::SHA256_WITH_RSA));
        content.extend_from_slice(&name());
        content.extend_from_slice(&validity());
        content.extend_from_slice(&name());
        content.extend_from_slice(&spki());
        if with_extensions {
            content.extend_from_slice(&context(3, true, &seq(&[])));
        }

        seq(&content)
    }

    fn certificate(tbs: &[u8]) -> Vec<u8> {
        seq(&concat(&[
            tbs.to_vec(),
            algorithm(oid::SHA256_WITH_RSA),
            bit_string(0, &[0xaa, 0xbb]),
        ]))
    }

    #[test]
    fn captures_raw_issuer_and_subject_names() {
        let der = certificate(&tbs(None, false));
        let parsed = Certificate::parse(&der).expect("certificate");
        assert_eq!(parsed.tbs().issuer_der(), name().as_slice());
        assert_eq!(parsed.tbs().subject_der(), name().as_slice());
    }

    #[test]
    fn converts_asn1_times_to_unix_seconds() {
        use super::Time;
        use crate::x509::der::DerCursor;
        use crate::x509::testutil::{generalized_time, utc_time};

        fn ansi_time(bytes: &[u8]) -> Time<'_> {
            let mut cursor = DerCursor::new(bytes);
            Time::parse(cursor.read_tlv().expect("time tlv")).expect("time")
        }

        assert_eq!(
            ansi_time(&utc_time("700101000000Z")).to_unix_seconds(),
            Some(0)
        );
        assert_eq!(
            ansi_time(&utc_time("000101000000Z")).to_unix_seconds(),
            Some(946_684_800)
        );
        assert_eq!(
            ansi_time(&utc_time("260101000000Z")).to_unix_seconds(),
            Some(1_767_225_600)
        );
        assert_eq!(
            ansi_time(&utc_time("491231235959Z")).to_unix_seconds(),
            Some(2_524_607_999)
        );
        assert_eq!(
            ansi_time(&generalized_time("20500101000000Z")).to_unix_seconds(),
            Some(2_524_608_000)
        );
        assert_eq!(
            ansi_time(&generalized_time("20000229000000Z")).to_unix_seconds(),
            Some(951_782_400)
        );
        assert_eq!(
            ansi_time(&generalized_time("19000229000000Z")).to_unix_seconds(),
            None
        );
        assert_eq!(
            ansi_time(&utc_time("700230000000Z")).to_unix_seconds(),
            None
        );
        assert_eq!(
            ansi_time(&utc_time("701301000000Z")).to_unix_seconds(),
            None
        );
        assert_eq!(
            ansi_time(&utc_time("700101000000+0000")).to_unix_seconds(),
            None
        );
        assert_eq!(
            ansi_time(&utc_time("700101000060Z")).to_unix_seconds(),
            None
        );
    }

    #[test]
    fn parses_full_v3_certificate() {
        let tbs = tbs(Some(&integer(&[2])), true);
        let certificate = certificate(&tbs);
        let parsed = Certificate::parse(&certificate).expect("valid certificate");

        assert_eq!(parsed.tbs().version(), 2);
        assert_eq!(parsed.tbs().serial(), &[1]);

        let issuer = parsed.tbs().issuer();
        assert_eq!(issuer.len(), 1);
        assert_eq!(issuer.attributes()[0].oid(), oid::COMMON_NAME);
        assert_eq!(issuer.attributes()[0].value(), b"example.com");

        let validity = parsed.tbs().validity();
        assert_eq!(validity.not_before().raw(), b"250101000000Z");
        assert_eq!(validity.not_after().raw(), b"260101000000Z");
        assert!(!validity.not_before().is_generalized());

        assert_eq!(
            parsed.tbs().subject_public_key_info().algorithm().oid(),
            oid::RSA_ENCRYPTION
        );
        assert_eq!(
            parsed.tbs().subject_public_key_info().key().bytes(),
            &[0x30, 0x00]
        );
        assert_eq!(parsed.signature_algorithm().oid(), oid::SHA256_WITH_RSA);
        assert_eq!(parsed.signature_value().bytes(), &[0xaa, 0xbb]);
        assert!(parsed.tbs().extensions().is_some());
    }

    #[test]
    fn defaults_to_v1_without_version_wrapper() {
        let certificate = certificate(&tbs(None, false));
        let parsed = Certificate::parse(&certificate).expect("valid v1 certificate");

        assert_eq!(parsed.tbs().version(), 0);
        assert!(parsed.tbs().extensions().is_none());
        assert!(parsed.tbs().issuer_unique_id().is_none());
        assert!(parsed.tbs().subject_unique_id().is_none());
    }

    #[test]
    fn parses_generalized_time_and_unique_ids() {
        let mut content = Vec::new();
        content.extend_from_slice(&context(0, true, &integer(&[2])));
        content.extend_from_slice(&integer(&[0x01]));
        content.extend_from_slice(&algorithm(oid::SHA256_WITH_RSA));
        content.extend_from_slice(&name());
        content.extend_from_slice(&seq(&concat(&[
            generalized_time("20250101000000Z"),
            generalized_time("20260101000000Z"),
        ])));
        content.extend_from_slice(&name());
        content.extend_from_slice(&spki());
        content.extend_from_slice(&context(1, false, &[0x00, 0xaa]));
        content.extend_from_slice(&context(2, false, &[0x00, 0xbb]));

        let certificate = certificate(&seq(&content));
        let parsed = Certificate::parse(&certificate).expect("valid certificate with unique ids");

        assert!(parsed.tbs().validity().not_before().is_generalized());
        assert_eq!(
            parsed.tbs().issuer_unique_id().map(|bits| bits.bytes()),
            Some(&[0xaa][..])
        );
        assert_eq!(
            parsed.tbs().subject_unique_id().map(|bits| bits.bytes()),
            Some(&[0xbb][..])
        );
    }

    #[test]
    fn rejects_invalid_certificate_structures() {
        assert_eq!(Certificate::parse(&[]), Err(Error::Truncated));
        assert_eq!(
            Certificate::parse(&[0x02, 0x00]),
            Err(Error::InvalidCertificate)
        );

        let mut trailing = certificate(&tbs(None, false));
        trailing.push(0x00);
        assert_eq!(
            Certificate::parse(&trailing),
            Err(Error::InvalidCertificate)
        );

        let bad_version = tbs(Some(&integer(&[3])), false);
        assert_eq!(
            Certificate::parse(&certificate(&bad_version)),
            Err(Error::InvalidCertificate)
        );

        let negative_serial = {
            let mut content = Vec::new();
            content.extend_from_slice(&integer(&[0x80]));
            content.extend_from_slice(&algorithm(oid::SHA256_WITH_RSA));
            content.extend_from_slice(&name());
            content.extend_from_slice(&validity());
            content.extend_from_slice(&name());
            content.extend_from_slice(&spki());
            seq(&content)
        };
        assert_eq!(
            Certificate::parse(&certificate(&negative_serial)),
            Err(Error::InvalidCertificate)
        );
    }

    #[test]
    fn rejects_non_minimal_serial_and_bad_time() {
        let non_minimal_serial = {
            let mut content = Vec::new();
            content.extend_from_slice(&integer(&[0x00, 0x01]));
            content.extend_from_slice(&algorithm(oid::SHA256_WITH_RSA));
            content.extend_from_slice(&name());
            content.extend_from_slice(&validity());
            content.extend_from_slice(&name());
            content.extend_from_slice(&spki());
            seq(&content)
        };
        assert_eq!(
            Certificate::parse(&certificate(&non_minimal_serial)),
            Err(Error::InvalidCertificate)
        );

        let bad_time = {
            let mut content = Vec::new();
            content.extend_from_slice(&integer(&[0x01]));
            content.extend_from_slice(&algorithm(oid::SHA256_WITH_RSA));
            content.extend_from_slice(&name());
            content.extend_from_slice(&seq(&concat(&[
                utc_time("not-a-time"),
                utc_time("260101000000Z"),
            ])));
            content.extend_from_slice(&name());
            content.extend_from_slice(&spki());
            seq(&content)
        };
        assert_eq!(
            Certificate::parse(&certificate(&bad_time)),
            Err(Error::InvalidCertificate)
        );
    }
}
