//! Bounded DNS wire-format query construction and message parsing.

use crate::bytes::Reader;
use crate::error::Error;
use crate::wire::writer::Writer;

/// DNS header length.
pub const HEADER_BYTES: usize = 12;
/// Maximum wire-format domain name length.
pub const MAX_NAME_BYTES: usize = 255;
/// Maximum label length.
pub const MAX_LABEL_BYTES: usize = 63;
/// Maximum compression-pointer jumps per name.
pub const MAX_NAME_JUMPS: usize = 32;
/// Maximum questions accepted in one message.
pub const MAX_QUESTIONS: usize = 16;
/// Maximum resource records accepted in one message.
pub const MAX_RECORDS: usize = 256;
/// EDNS0 UDP payload size advertised by queries.
pub const EDNS_UDP_SIZE: u16 = 1_232;

/// IPv4 address record.
pub const TYPE_A: u16 = 1;
/// Authoritative name server record.
pub const TYPE_NS: u16 = 2;
/// Canonical name record.
pub const TYPE_CNAME: u16 = 5;
/// Start-of-authority record.
pub const TYPE_SOA: u16 = 6;
/// Pointer record.
pub const TYPE_PTR: u16 = 12;
/// Mail exchanger record.
pub const TYPE_MX: u16 = 15;
/// TXT record.
pub const TYPE_TXT: u16 = 16;
/// IPv6 address record.
pub const TYPE_AAAA: u16 = 28;
/// DNSSEC signature record.
pub const TYPE_RRSIG: u16 = 46;
/// DNSSEC next-secure record.
pub const TYPE_NSEC: u16 = 47;
/// DNSSEC public key record.
pub const TYPE_DNSKEY: u16 = 48;
/// DNSSEC delegation signer record.
pub const TYPE_DS: u16 = 43;
/// DNSSEC NSEC3 record.
pub const TYPE_NSEC3: u16 = 50;
/// EDNS0 pseudo-record.
pub const TYPE_OPT: u16 = 41;
/// Certification Authority Authorization record.
pub const TYPE_CAA: u16 = 257;
/// TLS certificate association record.
pub const TYPE_TLSA: u16 = 52;
/// HTTPS service binding record.
pub const TYPE_HTTPS: u16 = 65;
/// Any record type.
pub const TYPE_ANY: u16 = 255;
/// Internet class.
pub const CLASS_IN: u16 = 1;

const FLAG_RESPONSE: u16 = 0x8000;
const FLAG_AUTHORITATIVE: u16 = 0x0400;
const FLAG_TRUNCATED: u16 = 0x0200;
const FLAG_RECURSION_DESIRED: u16 = 0x0100;
const FLAG_RECURSION_AVAILABLE: u16 = 0x0080;
const FLAG_AUTHENTICATED_DATA: u16 = 0x0020;
const FLAG_CHECKING_DISABLED: u16 = 0x0010;
const FLAG_DNSSEC_OK: u32 = 0x0000_8000;
const OPCODE_MASK: u16 = 0x7800;
const RCODE_MASK: u16 = 0x000f;
const POINTER_MASK: u8 = 0xc0;
const MAX_POINTER: usize = 0x3fff;

/// Wire-format domain name copied out of a message.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
#[non_exhaustive]
pub struct DnsName {
    wire: [u8; MAX_NAME_BYTES],
    len: usize,
}

impl DnsName {
    const fn empty() -> Self {
        Self {
            wire: [0; MAX_NAME_BYTES],
            len: 0,
        }
    }

    /// Returns the uncompressed wire-format name.
    #[inline]
    #[must_use]
    pub fn wire(&self) -> &[u8] {
        self.wire.get(..self.len).unwrap_or(&[])
    }

    /// Returns `true` for the root name.
    #[inline]
    #[must_use]
    pub fn is_root(&self) -> bool {
        self.wire.first() == Some(&0)
    }

    /// Writes a presentation-format name into `output`.
    ///
    /// Labels are separated by dots. Non-printable bytes are omitted, so
    /// callers must treat this as a display helper rather than a reversible
    /// encoding.
    ///
    /// # Errors
    ///
    /// Returns [`Error::OutputTooSmall`] when the output buffer is too small.
    #[inline]
    #[must_use = "the result must be handled"]
    pub fn to_display_into(&self, output: &mut [u8]) -> Result<usize, Error> {
        if self.is_root() {
            let slot = output.first_mut().ok_or(Error::OutputTooSmall)?;
            *slot = b'.';
            return Ok(1);
        }
        let mut written = 0_usize;
        let mut position = 0_usize;
        let mut first = true;
        while let Some(&length) = self.wire.get(position) {
            if length == 0 {
                break;
            }
            let label_length = usize::from(length);
            let start = position.checked_add(1).ok_or(Error::LengthOverflow)?;
            let end = start
                .checked_add(label_length)
                .ok_or(Error::LengthOverflow)?;
            let label = self.wire.get(start..end).ok_or(Error::InvalidDns)?;
            if !first {
                let slot = output.get_mut(written).ok_or(Error::OutputTooSmall)?;
                *slot = b'.';
                written = written.checked_add(1).ok_or(Error::LengthOverflow)?;
            }
            first = false;
            for &byte in label {
                if (0x21..=0x7e).contains(&byte) && byte != b'.' && byte != b'\\' {
                    let slot = output.get_mut(written).ok_or(Error::OutputTooSmall)?;
                    *slot = byte;
                    written = written.checked_add(1).ok_or(Error::LengthOverflow)?;
                }
            }
            position = end;
        }
        Ok(written)
    }
}

/// One DNS question.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
#[non_exhaustive]
pub struct DnsQuestion {
    name: DnsName,
    qtype: u16,
    qclass: u16,
}

impl DnsQuestion {
    /// Returns the question name.
    #[inline]
    #[must_use]
    pub const fn name(&self) -> DnsName {
        self.name
    }

    /// Returns the query type.
    #[inline]
    #[must_use]
    pub const fn qtype(&self) -> u16 {
        self.qtype
    }

    /// Returns the query class.
    #[inline]
    #[must_use]
    pub const fn qclass(&self) -> u16 {
        self.qclass
    }
}

/// One DNS resource record.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
#[non_exhaustive]
pub struct DnsRecord<'a> {
    name: DnsName,
    record_type: u16,
    class: u16,
    ttl: u32,
    rdata: &'a [u8],
    message: &'a [u8],
    rdata_offset: usize,
}

impl<'a> DnsRecord<'a> {
    /// Returns the owner name.
    #[inline]
    #[must_use]
    pub const fn name(&self) -> DnsName {
        self.name
    }

    /// Returns the record type.
    #[inline]
    #[must_use]
    pub const fn record_type(&self) -> u16 {
        self.record_type
    }

    /// Returns the record class.
    #[inline]
    #[must_use]
    pub const fn class(&self) -> u16 {
        self.class
    }

    /// Returns the record TTL.
    #[inline]
    #[must_use]
    pub const fn ttl(&self) -> u32 {
        self.ttl
    }

    /// Returns the raw RDATA.
    #[inline]
    #[must_use]
    pub const fn rdata(&self) -> &'a [u8] {
        self.rdata
    }

    /// Resolves the first domain name in RDATA using the containing message.
    ///
    /// This handles compressed names for record types such as `CNAME`, `NS`,
    /// and `PTR`.
    ///
    /// # Errors
    ///
    /// Returns DNS parser errors for malformed or oversized names.
    #[inline]
    #[must_use = "the result must be handled"]
    pub fn rdata_name(&self) -> Result<DnsName, Error> {
        let (name, _) = parse_name(self.message, self.rdata_offset)?;
        Ok(name)
    }
}

/// Parsed DNS message header and section offsets.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
#[non_exhaustive]
pub struct DnsMessage<'a> {
    data: &'a [u8],
    id: u16,
    flags: u16,
    question_count: usize,
    answer_count: usize,
    authority_count: usize,
    additional_count: usize,
    question_offset: usize,
    answer_offset: usize,
    authority_offset: usize,
    additional_offset: usize,
}

impl<'a> DnsMessage<'a> {
    /// Parses and validates one complete DNS message.
    ///
    /// # Errors
    ///
    /// Returns [`Error::InvalidDns`] for malformed names, pointers, counts, or
    /// record boundaries; [`Error::LimitExceeded`] past the count caps; and
    /// reader errors for truncated input.
    #[inline]
    #[must_use = "the result must be handled"]
    pub fn parse(data: &'a [u8]) -> Result<Self, Error> {
        if data.len() < HEADER_BYTES {
            return Err(Error::Truncated);
        }
        let mut reader = Reader::new(data);
        let id = reader.read_u16_be()?;
        let flags = reader.read_u16_be()?;
        let question_count = usize::from(reader.read_u16_be()?);
        let answer_count = usize::from(reader.read_u16_be()?);
        let authority_count = usize::from(reader.read_u16_be()?);
        let additional_count = usize::from(reader.read_u16_be()?);
        if question_count > MAX_QUESTIONS
            || answer_count
                .checked_add(authority_count)
                .and_then(|count| count.checked_add(additional_count))
                .is_none_or(|count| count > MAX_RECORDS)
        {
            return Err(Error::LimitExceeded);
        }

        let question_offset = reader.position();
        let mut position = question_offset;
        for _ in 0..question_count {
            let (_, next) = parse_name(data, position)?;
            let end = next.checked_add(4).ok_or(Error::LengthOverflow)?;
            data.get(next..end).ok_or(Error::Truncated)?;
            position = end;
        }
        let answer_offset = position;
        position = skip_records(data, position, answer_count)?;
        let authority_offset = position;
        position = skip_records(data, position, authority_count)?;
        let additional_offset = position;
        position = skip_records(data, position, additional_count)?;
        if position != data.len() {
            return Err(Error::InvalidDns);
        }

        Ok(Self {
            data,
            id,
            flags,
            question_count,
            answer_count,
            authority_count,
            additional_count,
            question_offset,
            answer_offset,
            authority_offset,
            additional_offset,
        })
    }

    /// Returns the transaction ID.
    #[inline]
    #[must_use]
    pub const fn id(&self) -> u16 {
        self.id
    }

    /// Returns the flags word.
    #[inline]
    #[must_use]
    pub const fn flags(&self) -> u16 {
        self.flags
    }

    /// Returns the opcode.
    #[inline]
    #[must_use]
    pub fn opcode(&self) -> u8 {
        u8::try_from((self.flags & OPCODE_MASK) >> 11).unwrap_or(0)
    }

    /// Returns the response code.
    #[inline]
    #[must_use]
    pub fn rcode(&self) -> u8 {
        u8::try_from(self.flags & RCODE_MASK).unwrap_or(0)
    }

    /// Returns `true` when the QR response bit is set.
    #[inline]
    #[must_use]
    pub const fn is_response(&self) -> bool {
        self.flags & FLAG_RESPONSE != 0
    }

    /// Returns `true` when the authoritative-answer bit is set.
    #[inline]
    #[must_use]
    pub const fn authoritative(&self) -> bool {
        self.flags & FLAG_AUTHORITATIVE != 0
    }

    /// Returns `true` when the truncated bit is set.
    #[inline]
    #[must_use]
    pub const fn truncated(&self) -> bool {
        self.flags & FLAG_TRUNCATED != 0
    }

    /// Returns `true` when recursion was requested.
    #[inline]
    #[must_use]
    pub const fn recursion_desired(&self) -> bool {
        self.flags & FLAG_RECURSION_DESIRED != 0
    }

    /// Returns `true` when the resolver supports recursion.
    #[inline]
    #[must_use]
    pub const fn recursion_available(&self) -> bool {
        self.flags & FLAG_RECURSION_AVAILABLE != 0
    }

    /// Returns `true` when the AD bit is set.
    #[inline]
    #[must_use]
    pub const fn authenticated_data(&self) -> bool {
        self.flags & FLAG_AUTHENTICATED_DATA != 0
    }

    /// Returns `true` when the CD bit is set.
    #[inline]
    #[must_use]
    pub const fn checking_disabled(&self) -> bool {
        self.flags & FLAG_CHECKING_DISABLED != 0
    }

    /// Returns an iterator over questions.
    #[inline]
    #[must_use]
    pub const fn questions(&self) -> DnsQuestionIter<'a> {
        DnsQuestionIter {
            data: self.data,
            position: self.question_offset,
            remaining: self.question_count,
        }
    }

    /// Returns an iterator over answer records.
    #[inline]
    #[must_use]
    pub const fn answers(&self) -> DnsRecordIter<'a> {
        DnsRecordIter {
            data: self.data,
            position: self.answer_offset,
            remaining: self.answer_count,
        }
    }

    /// Returns an iterator over authority records.
    #[inline]
    #[must_use]
    pub const fn authorities(&self) -> DnsRecordIter<'a> {
        DnsRecordIter {
            data: self.data,
            position: self.authority_offset,
            remaining: self.authority_count,
        }
    }

    /// Returns an iterator over additional records.
    #[inline]
    #[must_use]
    pub const fn additionals(&self) -> DnsRecordIter<'a> {
        DnsRecordIter {
            data: self.data,
            position: self.additional_offset,
            remaining: self.additional_count,
        }
    }
}

/// Iterator over DNS questions.
#[derive(Debug, Clone)]
#[non_exhaustive]
pub struct DnsQuestionIter<'a> {
    data: &'a [u8],
    position: usize,
    remaining: usize,
}

impl Iterator for DnsQuestionIter<'_> {
    type Item = Result<DnsQuestion, Error>;

    #[inline]
    fn next(&mut self) -> Option<Self::Item> {
        if self.remaining == 0 {
            return None;
        }
        self.remaining = self.remaining.saturating_sub(1);
        match parse_question(self.data, self.position) {
            Ok((question, next)) => {
                self.position = next;
                Some(Ok(question))
            }
            Err(error) => {
                self.remaining = 0;
                Some(Err(error))
            }
        }
    }
}

/// Iterator over DNS resource records.
#[derive(Debug, Clone)]
#[non_exhaustive]
pub struct DnsRecordIter<'a> {
    data: &'a [u8],
    position: usize,
    remaining: usize,
}

impl<'a> Iterator for DnsRecordIter<'a> {
    type Item = Result<DnsRecord<'a>, Error>;

    #[inline]
    fn next(&mut self) -> Option<Self::Item> {
        if self.remaining == 0 {
            return None;
        }
        self.remaining = self.remaining.saturating_sub(1);
        match parse_record(self.data, self.position) {
            Ok((record, next)) => {
                self.position = next;
                Some(Ok(record))
            }
            Err(error) => {
                self.remaining = 0;
                Some(Err(error))
            }
        }
    }
}

/// Writes a DNS query with optional EDNS0 DNSSEC-OK.
///
/// # Errors
///
/// Returns [`Error::InvalidDns`] for malformed names, [`Error::OutputTooSmall`]
/// when the output buffer is too small, and length errors for oversized
/// inputs.
#[inline]
#[must_use = "the result must be handled"]
pub fn write_query(
    id: u16,
    name: &str,
    qtype: u16,
    dnssec_ok: bool,
    output: &mut [u8],
) -> Result<usize, Error> {
    write_query_with_flags(id, name, qtype, dnssec_ok, false, output)
}

/// Builds a DNS query with optional DNSSEC data and checking-disabled flags.
///
/// Setting `checking_disabled` asks a validating resolver to return the
/// underlying records and signatures instead of a `SERVFAIL` for bogus data,
/// which lets the caller validate the chain locally.
///
/// # Errors
///
/// Returns [`Error::OutputTooSmall`] for a short buffer and
/// [`Error::InvalidDns`] for an invalid name or oversized query.
#[inline]
#[must_use = "the result must be handled"]
pub fn write_query_with_flags(
    id: u16,
    name: &str,
    qtype: u16,
    dnssec_ok: bool,
    checking_disabled: bool,
    output: &mut [u8],
) -> Result<usize, Error> {
    let mut writer = Writer::new(output);
    writer.write_u16(id)?;
    let mut flags = FLAG_RECURSION_DESIRED;
    if checking_disabled {
        flags |= FLAG_CHECKING_DISABLED;
    }
    writer.write_u16(flags)?;
    writer.write_u16(1)?;
    writer.write_u16(0)?;
    writer.write_u16(0)?;
    writer.write_u16(u16::from(dnssec_ok))?;
    write_name(&mut writer, name)?;
    writer.write_u16(qtype)?;
    writer.write_u16(CLASS_IN)?;
    if dnssec_ok {
        writer.write_u8(0)?;
        writer.write_u16(TYPE_OPT)?;
        writer.write_u16(EDNS_UDP_SIZE)?;
        writer.write_u32(FLAG_DNSSEC_OK)?;
        writer.write_u16(0)?;
    }
    Ok(writer.position())
}

fn write_name(writer: &mut Writer<'_>, name: &str) -> Result<(), Error> {
    if name.is_empty() {
        return Err(Error::InvalidDns);
    }
    let name = name.strip_suffix('.').unwrap_or(name);
    if name.is_empty() {
        return writer.write_u8(0);
    }
    let mut total = 1_usize;
    for label in name.split('.') {
        if label.is_empty() || label.len() > MAX_LABEL_BYTES {
            return Err(Error::InvalidDns);
        }
        if label
            .bytes()
            .any(|byte| !(0x21..=0x7e).contains(&byte) || byte == b'\\')
        {
            return Err(Error::InvalidDns);
        }
        total = total
            .checked_add(1)
            .and_then(|length| length.checked_add(label.len()))
            .ok_or(Error::LengthOverflow)?;
        if total > MAX_NAME_BYTES {
            return Err(Error::InvalidDns);
        }
        writer.write_u8(u8::try_from(label.len()).map_err(|_| Error::InvalidDns)?)?;
        writer.write_bytes(label.as_bytes())?;
    }
    writer.write_u8(0)
}

fn skip_records(data: &[u8], mut position: usize, count: usize) -> Result<usize, Error> {
    for _ in 0..count {
        let (_, next) = parse_record(data, position)?;
        position = next;
    }
    Ok(position)
}

fn parse_question(data: &[u8], position: usize) -> Result<(DnsQuestion, usize), Error> {
    let (name, next) = parse_name(data, position)?;
    let mut reader = Reader::new(data);
    reader.skip(position)?;
    reader.skip(next.saturating_sub(position))?;
    let qtype = reader.read_u16_be()?;
    let qclass = reader.read_u16_be()?;
    Ok((
        DnsQuestion {
            name,
            qtype,
            qclass,
        },
        reader.position(),
    ))
}

fn parse_record(data: &[u8], position: usize) -> Result<(DnsRecord<'_>, usize), Error> {
    let (name, next) = parse_name(data, position)?;
    let mut reader = Reader::new(data);
    reader.skip(position)?;
    reader.skip(next.saturating_sub(position))?;
    let record_type = reader.read_u16_be()?;
    let class = reader.read_u16_be()?;
    let ttl = reader.read_u32_be()?;
    let length = usize::from(reader.read_u16_be()?);
    let rdata_offset = reader.position();
    let rdata = reader.read_bytes(length)?;
    Ok((
        DnsRecord {
            name,
            record_type,
            class,
            ttl,
            rdata,
            message: data,
            rdata_offset,
        },
        reader.position(),
    ))
}

fn parse_name(data: &[u8], position: usize) -> Result<(DnsName, usize), Error> {
    let mut name = DnsName::empty();
    let mut written = 0_usize;
    let mut cursor = position;
    let mut jumps = 0_usize;
    let mut next = None;
    loop {
        let length = *data.get(cursor).ok_or(Error::Truncated)?;
        if length == 0 {
            if next.is_none() {
                next = Some(cursor.saturating_add(1));
            }
            break;
        }
        if length & POINTER_MASK == POINTER_MASK {
            let second = *data.get(cursor.saturating_add(1)).ok_or(Error::Truncated)?;
            let pointer = (usize::from(length & 0x3f) << 8) | usize::from(second);
            if pointer >= cursor || pointer > MAX_POINTER {
                return Err(Error::InvalidDns);
            }
            jumps = jumps.checked_add(1).ok_or(Error::LengthOverflow)?;
            if jumps > MAX_NAME_JUMPS {
                return Err(Error::LimitExceeded);
            }
            if next.is_none() {
                next = Some(cursor.saturating_add(2));
            }
            cursor = pointer;
            continue;
        }
        let label_length = usize::from(length);
        if label_length > MAX_LABEL_BYTES {
            return Err(Error::InvalidDns);
        }
        let start = cursor.saturating_add(1);
        let end = start
            .checked_add(label_length)
            .ok_or(Error::LengthOverflow)?;
        let label = data.get(start..end).ok_or(Error::Truncated)?;
        let label_end = written
            .checked_add(1)
            .and_then(|offset| offset.checked_add(label.len()))
            .ok_or(Error::LengthOverflow)?;
        if label_end > MAX_NAME_BYTES {
            return Err(Error::InvalidDns);
        }
        let length_slot = name.wire.get_mut(written).ok_or(Error::Invariant)?;
        *length_slot = length;
        written = written.checked_add(1).ok_or(Error::LengthOverflow)?;
        let target = name
            .wire
            .get_mut(written..label_end)
            .ok_or(Error::Invariant)?;
        target.copy_from_slice(label);
        written = label_end;
        cursor = end;
    }
    let terminator = name.wire.get_mut(written).ok_or(Error::Invariant)?;
    *terminator = 0;
    name.len = written.checked_add(1).ok_or(Error::LengthOverflow)?;
    Ok((name, next.ok_or(Error::Invariant)?))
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

    use super::{
        DnsMessage, MAX_NAME_BYTES, TYPE_A, TYPE_OPT, TYPE_RRSIG, write_query,
        write_query_with_flags,
    };
    use crate::error::Error;
    use std::vec;
    use std::vec::Vec;

    #[test]
    fn builds_and_parses_queries() {
        let mut output = [0_u8; 512];
        let length =
            write_query(0x1234, "www.example.com", TYPE_A, true, &mut output).expect("query");
        let data = output.get(..length).expect("query bytes");
        assert_eq!(data.get(..2), Some(&[0x12, 0x34][..]));
        assert_eq!(data.get(4..6), Some(&[0, 1][..]));
        assert_eq!(data.get(10..12), Some(&[0, 1][..]));

        let message = DnsMessage::parse(data).expect("message");
        assert_eq!(message.id(), 0x1234);
        assert!(message.recursion_desired());
        assert!(!message.is_response());
        let question = message
            .questions()
            .next()
            .expect("question")
            .expect("valid");
        assert_eq!(question.qtype(), TYPE_A);
        let mut display = [0_u8; 64];
        let written = question
            .name()
            .to_display_into(&mut display)
            .expect("display");
        assert_eq!(display.get(..written), Some(&b"www.example.com"[..]));
        let opt = message.additionals().next().expect("opt").expect("valid");
        assert_eq!(opt.record_type(), TYPE_OPT);

        assert_eq!(
            write_query(1, "", TYPE_A, false, &mut output),
            Err(Error::InvalidDns)
        );
        assert_eq!(
            write_query(1, "a..b", TYPE_A, false, &mut output),
            Err(Error::InvalidDns)
        );
        let long = "a".repeat(64);
        assert_eq!(
            write_query(1, &long, TYPE_A, false, &mut output),
            Err(Error::InvalidDns)
        );
        assert_eq!(
            write_query(1, "example.com", TYPE_A, false, &mut []),
            Err(Error::OutputTooSmall)
        );
    }

    #[test]
    fn builds_checking_disabled_query() {
        let mut output = [0_u8; 512];
        let length = write_query_with_flags(7, "example.com", TYPE_A, true, true, &mut output)
            .expect("query");
        let message = DnsMessage::parse(output.get(..length).expect("bytes")).expect("message");
        assert!(message.checking_disabled());
        assert!(message.recursion_desired());

        let length = write_query_with_flags(7, "example.com", TYPE_A, true, false, &mut output)
            .expect("query");
        let message = DnsMessage::parse(output.get(..length).expect("bytes")).expect("message");
        assert!(!message.checking_disabled());
    }

    #[test]
    fn parses_compressed_response_records() {
        let mut data = Vec::new();
        data.extend_from_slice(&0xabcd_u16.to_be_bytes());
        data.extend_from_slice(&0x8580_u16.to_be_bytes());
        data.extend_from_slice(&1_u16.to_be_bytes());
        data.extend_from_slice(&1_u16.to_be_bytes());
        data.extend_from_slice(&1_u16.to_be_bytes());
        data.extend_from_slice(&0_u16.to_be_bytes());
        data.extend_from_slice(&[3, b'w', b'w', b'w', 7]);
        data.extend_from_slice(b"example");
        data.extend_from_slice(&[3, b'c', b'o', b'm', 0]);
        data.extend_from_slice(&TYPE_A.to_be_bytes());
        data.extend_from_slice(&1_u16.to_be_bytes());
        // Answer owner points at offset 12 and carries 192.0.2.1.
        data.extend_from_slice(&[0xc0, 0x0c]);
        data.extend_from_slice(&TYPE_A.to_be_bytes());
        data.extend_from_slice(&1_u16.to_be_bytes());
        data.extend_from_slice(&300_u32.to_be_bytes());
        data.extend_from_slice(&4_u16.to_be_bytes());
        data.extend_from_slice(&[192, 0, 2, 1]);
        // Authority RRSIG with an empty RDATA.
        data.extend_from_slice(&[0xc0, 0x0c]);
        data.extend_from_slice(&TYPE_RRSIG.to_be_bytes());
        data.extend_from_slice(&1_u16.to_be_bytes());
        data.extend_from_slice(&60_u32.to_be_bytes());
        data.extend_from_slice(&0_u16.to_be_bytes());

        let message = DnsMessage::parse(&data).expect("message");
        assert!(message.is_response());
        assert!(message.authoritative());
        assert!(!message.authenticated_data());
        let mut answers = message.answers();
        let answer = answers.next().expect("answer").expect("valid");
        assert_eq!(answer.record_type(), TYPE_A);
        assert_eq!(answer.ttl(), 300);
        assert_eq!(answer.rdata(), &[192, 0, 2, 1]);
        assert!(answers.next().is_none());
        let authority = message
            .authorities()
            .next()
            .expect("authority")
            .expect("valid");
        assert_eq!(authority.record_type(), TYPE_RRSIG);
        let mut display = [0_u8; 64];
        let written = authority
            .name()
            .to_display_into(&mut display)
            .expect("display");
        assert_eq!(display.get(..written), Some(&b"www.example.com"[..]));

        let too_long = vec![0_u8; MAX_NAME_BYTES + 2];
        assert!(DnsMessage::parse(&too_long).is_err());
    }

    #[test]
    fn resolves_compressed_cname_rdata() {
        let mut data = Vec::new();
        data.extend_from_slice(&[0, 1, 0x81, 0x80, 0, 1, 0, 1, 0, 0, 0, 0]);
        data.extend_from_slice(&[
            3, b'w', b'w', b'w', 7, b'e', b'x', b'a', b'm', b'p', b'l', b'e', 3, b'c', b'o', b'm',
            0,
        ]);
        data.extend_from_slice(&TYPE_A.to_be_bytes());
        data.extend_from_slice(&1_u16.to_be_bytes());
        data.extend_from_slice(&[0xc0, 0x0c]);
        data.extend_from_slice(&5_u16.to_be_bytes());
        data.extend_from_slice(&1_u16.to_be_bytes());
        data.extend_from_slice(&60_u32.to_be_bytes());
        data.extend_from_slice(&2_u16.to_be_bytes());
        data.extend_from_slice(&[0xc0, 0x0c]);
        let message = DnsMessage::parse(&data).expect("message");
        let record = message.answers().next().expect("answer").expect("valid");
        let name = record.rdata_name().expect("rdata name");
        let mut display = [0_u8; 64];
        let written = name.to_display_into(&mut display).expect("display");
        assert_eq!(display.get(..written), Some(&b"www.example.com"[..]));
    }

    #[test]
    fn rejects_pointer_loops_and_malformed_counts() {
        let mut data = Vec::new();
        data.extend_from_slice(&[0, 1, 0, 0, 0, 1, 0, 0, 0, 0, 0, 0]);
        data.extend_from_slice(&[0xc0, 0x0c]);
        data.extend_from_slice(&1_u16.to_be_bytes());
        data.extend_from_slice(&1_u16.to_be_bytes());
        assert!(DnsMessage::parse(&data).is_err());

        let mut many = Vec::new();
        many.extend_from_slice(&[0, 1, 0, 0, 0xff, 0xff, 0, 0, 0, 0, 0, 0]);
        assert!(matches!(
            DnsMessage::parse(&many),
            Err(Error::LimitExceeded)
        ));

        let truncated = [0_u8; 11];
        assert!(matches!(
            DnsMessage::parse(&truncated),
            Err(Error::Truncated)
        ));
    }
}
