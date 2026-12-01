//! OCSP response parsing for stapled certificate status.

use crate::bytes::Reader;
use crate::error::Error;

use super::cert::{AlgorithmIdentifier, BitString, Time};
use super::der::{DerCursor, TagClass, Tlv, read_tlv};
use super::oid;

const TAG_BOOLEAN: u32 = 1;
const TAG_ENUMERATED: u32 = 10;
const TAG_INTEGER: u32 = 2;
const TAG_OCTET_STRING: u32 = 4;
const TAG_OID: u32 = 6;
const TAG_SEQUENCE: u32 = 16;

/// Certificate status from an OCSP `SingleResponse`.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
#[non_exhaustive]
pub enum OcspCertStatus<'a> {
    /// The certificate is good.
    Good,
    /// The certificate is revoked, with an optional revocation time.
    Revoked {
        /// Revocation time when present.
        at: Option<Time<'a>>,
    },
    /// The responder does not know the certificate.
    Unknown,
}

/// One parsed `SingleResponse`.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
#[non_exhaustive]
pub struct OcspSingleResponse<'a> {
    serial: &'a [u8],
    status: OcspCertStatus<'a>,
    this_update: Time<'a>,
    next_update: Option<Time<'a>>,
    sct_list: Option<&'a [u8]>,
}

impl<'a> OcspSingleResponse<'a> {
    /// Returns the certificate serial number without leading zeros.
    #[inline]
    #[must_use]
    pub const fn serial(&self) -> &'a [u8] {
        self.serial
    }

    /// Returns the certificate status.
    #[inline]
    #[must_use]
    pub const fn status(&self) -> OcspCertStatus<'a> {
        self.status
    }

    /// Returns `thisUpdate`.
    #[inline]
    #[must_use]
    pub const fn this_update(&self) -> Time<'a> {
        self.this_update
    }

    /// Returns `nextUpdate` when present.
    #[inline]
    #[must_use]
    pub const fn next_update(&self) -> Option<Time<'a>> {
        self.next_update
    }

    /// Returns the embedded SCT list extension value when present.
    #[inline]
    #[must_use]
    pub const fn sct_list(&self) -> Option<&'a [u8]> {
        self.sct_list
    }
}

/// Maximum number of certificates parsed from one OCSP response.
pub const MAX_OCSP_CERTIFICATES: usize = 8;

/// Iterator over certificates embedded in a `BasicOCSPResponse`.
#[derive(Debug, Clone, Copy)]
#[non_exhaustive]
pub struct OcspCertificates<'a> {
    data: &'a [u8],
    reader: Reader<'a>,
    count: usize,
}

impl<'a> OcspCertificates<'a> {
    /// Returns the next certificate DER, or `None` when exhausted.
    ///
    /// # Errors
    ///
    /// Returns [`Error::LimitExceeded`] past [`MAX_OCSP_CERTIFICATES`] or
    /// normal `DER` errors for malformed entries.
    #[inline]
    #[must_use = "the result must be handled"]
    pub fn next_certificate(&mut self) -> Result<Option<&'a [u8]>, Error> {
        if self.reader.is_empty() {
            return Ok(None);
        }
        if self.count >= MAX_OCSP_CERTIFICATES {
            return Err(Error::LimitExceeded);
        }
        let start = self.reader.position();
        let certificate = read_tlv(&mut self.reader)?;
        require_sequence(certificate)?;
        self.count = self.count.checked_add(1).ok_or(Error::LengthOverflow)?;
        let end = start
            .checked_add(certificate.total_len())
            .ok_or(Error::LengthOverflow)?;
        self.data.get(start..end).map(Some).ok_or(Error::Invariant)
    }

    /// Returns the number of certificates yielded so far.
    #[inline]
    #[must_use]
    pub const fn count(&self) -> usize {
        self.count
    }
}

/// Parsed `BasicOCSPResponse`.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
#[non_exhaustive]
pub struct BasicOcspResponse<'a> {
    tbs_der: &'a [u8],
    signature_algorithm: AlgorithmIdentifier<'a>,
    signature: BitString<'a>,
    produced_at: Time<'a>,
    response: Option<OcspSingleResponse<'a>>,
    certificates: Option<&'a [u8]>,
    nonce: Option<&'a [u8]>,
}

impl<'a> BasicOcspResponse<'a> {
    /// Returns the raw `ResponseData` DER.
    #[inline]
    #[must_use]
    pub const fn tbs_der(&self) -> &'a [u8] {
        self.tbs_der
    }

    /// Returns the response signature algorithm.
    #[inline]
    #[must_use]
    pub const fn signature_algorithm(&self) -> AlgorithmIdentifier<'a> {
        self.signature_algorithm
    }

    /// Returns the response signature.
    #[inline]
    #[must_use]
    pub const fn signature(&self) -> BitString<'a> {
        self.signature
    }

    /// Returns `producedAt`.
    #[inline]
    #[must_use]
    pub const fn produced_at(&self) -> Time<'a> {
        self.produced_at
    }

    /// Returns the first `SingleResponse`.
    #[inline]
    #[must_use]
    pub const fn response(&self) -> Option<OcspSingleResponse<'a>> {
        self.response
    }

    /// Returns the response nonce when present.
    #[inline]
    #[must_use]
    pub const fn nonce(&self) -> Option<&'a [u8]> {
        self.nonce
    }

    /// Returns an iterator over embedded responder certificates.
    #[inline]
    #[must_use]
    pub fn certificates(&self) -> Option<OcspCertificates<'a>> {
        self.certificates.map(|data| OcspCertificates {
            data,
            reader: Reader::new(data),
            count: 0,
        })
    }
}

/// Parsed `OCSPResponse`.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
#[non_exhaustive]
pub struct OcspResponse<'a> {
    response_status: u8,
    basic: Option<BasicOcspResponse<'a>>,
}

impl<'a> OcspResponse<'a> {
    /// Parses a DER-encoded `OCSPResponse`.
    ///
    /// # Errors
    ///
    /// Returns [`Error::InvalidCertificate`] for malformed responses.
    #[inline]
    #[must_use = "the result must be handled"]
    pub fn parse(data: &'a [u8]) -> Result<Self, Error> {
        let mut reader = Reader::new(data);
        let sequence = read_tlv(&mut reader)?;
        require_sequence(sequence)?;
        if !reader.is_empty() {
            return Err(Error::InvalidCertificate);
        }

        let mut cursor = DerCursor::new(sequence.value());
        let status = cursor.read_tlv()?;
        require_universal(status, TAG_ENUMERATED, false)?;
        let response_status = *status.value().first().ok_or(Error::InvalidCertificate)?;
        if response_status != 0 || cursor.is_empty() {
            return Ok(Self {
                response_status,
                basic: None,
            });
        }

        let response_bytes = cursor.read_tlv()?;
        if response_bytes.tag().class() != TagClass::ContextSpecific
            || response_bytes.tag().number() != 0
            || !response_bytes.tag().is_constructed()
            || !cursor.is_empty()
        {
            return Err(Error::InvalidCertificate);
        }

        let mut inner = Reader::new(response_bytes.value());
        let response_bytes = read_tlv(&mut inner)?;
        require_sequence(response_bytes)?;
        if !inner.is_empty() {
            return Err(Error::InvalidCertificate);
        }

        let mut content = DerCursor::new(response_bytes.value());
        let response_type = content.read_tlv()?;
        require_universal(response_type, 6, false)?;
        if response_type.value() != oid::OCSP_BASIC {
            return Ok(Self {
                response_status,
                basic: None,
            });
        }
        let response = content.read_tlv()?;
        require_universal(response, TAG_OCTET_STRING, false)?;
        if !content.is_empty() {
            return Err(Error::InvalidCertificate);
        }

        let basic = parse_basic(response.value())?;
        Ok(Self {
            response_status,
            basic: Some(basic),
        })
    }

    /// Returns the OCSP response status.
    #[inline]
    #[must_use]
    pub const fn response_status(&self) -> u8 {
        self.response_status
    }

    /// Returns the basic response when present.
    #[inline]
    #[must_use]
    pub const fn basic(&self) -> Option<BasicOcspResponse<'a>> {
        self.basic
    }
}

fn parse_basic(data: &[u8]) -> Result<BasicOcspResponse<'_>, Error> {
    let mut reader = Reader::new(data);
    let sequence = read_tlv(&mut reader)?;
    require_sequence(sequence)?;
    if !reader.is_empty() {
        return Err(Error::InvalidCertificate);
    }

    let content = sequence.value();
    let mut cursor = Reader::new(content);
    let tbs = read_tlv(&mut cursor)?;
    let tbs_der = content.get(..tbs.total_len()).ok_or(Error::Invariant)?;
    let signature_algorithm = AlgorithmIdentifier::parse(read_tlv(&mut cursor)?)?;
    let signature = BitString::parse(read_tlv(&mut cursor)?)?;
    if signature.bytes().is_empty() {
        return Err(Error::InvalidCertificate);
    }
    let certificates = if cursor.is_empty() {
        None
    } else {
        let wrapper = read_tlv(&mut cursor)?;
        if wrapper.tag().class() != TagClass::ContextSpecific
            || wrapper.tag().number() != 0
            || !wrapper.tag().is_constructed()
            || !cursor.is_empty()
        {
            return Err(Error::InvalidCertificate);
        }
        let mut inner = Reader::new(wrapper.value());
        let sequence = read_tlv(&mut inner)?;
        require_sequence(sequence)?;
        if !inner.is_empty() {
            return Err(Error::InvalidCertificate);
        }
        Some(sequence.value())
    };

    let (produced_at, response, nonce) = parse_response_data(tbs.value())?;
    Ok(BasicOcspResponse {
        tbs_der,
        signature_algorithm,
        signature,
        produced_at,
        response,
        certificates,
        nonce,
    })
}

type ResponseData<'a> = (Time<'a>, Option<OcspSingleResponse<'a>>, Option<&'a [u8]>);

fn parse_response_data(data: &[u8]) -> Result<ResponseData<'_>, Error> {
    let mut reader = Reader::new(data);
    let first = read_tlv(&mut reader)?;
    let responder = if is_context(first, 0) {
        parse_integer(first.value())?;
        read_tlv(&mut reader)?
    } else {
        first
    };
    if !is_context(responder, 1) && !is_context(responder, 2) {
        return Err(Error::InvalidCertificate);
    }

    let produced_at = Time::parse(read_tlv(&mut reader)?)?;
    let responses = read_tlv(&mut reader)?;
    require_sequence(responses)?;
    let nonce = if reader.is_empty() {
        None
    } else {
        let extensions = read_tlv(&mut reader)?;
        if !is_context(extensions, 1) || !reader.is_empty() {
            return Err(Error::InvalidCertificate);
        }
        parse_response_nonce(extensions)?
    };

    let mut responses = DerCursor::new(responses.value());
    let response = if responses.is_empty() {
        None
    } else {
        let single = responses.read_tlv()?;
        Some(parse_single(single)?)
    };
    Ok((produced_at, response, nonce))
}

fn parse_single_sct(wrapper: Tlv<'_>) -> Result<Option<&[u8]>, Error> {
    let mut wrapper_reader = Reader::new(wrapper.value());
    let extensions = read_tlv(&mut wrapper_reader)?;
    require_sequence(extensions)?;
    if !wrapper_reader.is_empty() {
        return Err(Error::InvalidCertificate);
    }
    let mut list = DerCursor::new(extensions.value());
    let mut sct_list = None;
    while !list.is_empty() {
        let extension = list.read_tlv()?;
        require_sequence(extension)?;
        let mut content = Reader::new(extension.value());
        let oid = read_tlv(&mut content)?;
        require_universal(oid, TAG_OID, false)?;
        let mut value = read_tlv(&mut content)?;
        if value.tag().is_universal() && value.tag().number() == TAG_BOOLEAN {
            value = read_tlv(&mut content)?;
        }
        require_universal(value, TAG_OCTET_STRING, false)?;
        if !content.is_empty() {
            return Err(Error::InvalidCertificate);
        }
        if oid.value() == oid::SIGNED_CERTIFICATE_TIMESTAMP_LIST {
            if sct_list.is_some() || value.value().is_empty() {
                return Err(Error::InvalidCertificate);
            }
            sct_list = Some(value.value());
        }
    }
    Ok(sct_list)
}

fn parse_response_nonce(wrapper: Tlv<'_>) -> Result<Option<&[u8]>, Error> {
    let mut wrapper_reader = Reader::new(wrapper.value());
    let extensions = read_tlv(&mut wrapper_reader)?;
    require_sequence(extensions)?;
    if !wrapper_reader.is_empty() {
        return Err(Error::InvalidCertificate);
    }
    let mut list = DerCursor::new(extensions.value());
    let mut nonce = None;
    while !list.is_empty() {
        let extension = list.read_tlv()?;
        require_sequence(extension)?;
        let mut content = Reader::new(extension.value());
        let oid = read_tlv(&mut content)?;
        require_universal(oid, TAG_OID, false)?;
        let mut value = read_tlv(&mut content)?;
        if value.tag().is_universal() && value.tag().number() == TAG_BOOLEAN {
            value = read_tlv(&mut content)?;
        }
        require_universal(value, TAG_OCTET_STRING, false)?;
        if !content.is_empty() {
            return Err(Error::InvalidCertificate);
        }
        if oid.value() == oid::OCSP_NONCE {
            if nonce.is_some() {
                return Err(Error::InvalidCertificate);
            }
            let mut inner = Reader::new(value.value());
            let nonce_tlv = read_tlv(&mut inner)?;
            require_universal(nonce_tlv, TAG_OCTET_STRING, false)?;
            if !inner.is_empty() || nonce_tlv.value().is_empty() {
                return Err(Error::InvalidCertificate);
            }
            nonce = Some(nonce_tlv.value());
        }
    }
    Ok(nonce)
}

fn parse_single(tlv: Tlv<'_>) -> Result<OcspSingleResponse<'_>, Error> {
    require_sequence(tlv)?;
    let mut cursor = DerCursor::new(tlv.value());
    let cert_id = cursor.read_tlv()?;
    require_sequence(cert_id)?;
    let mut id = DerCursor::new(cert_id.value());
    let _hash_algorithm = AlgorithmIdentifier::parse(id.read_tlv()?)?;
    let name_hash = id.read_tlv()?;
    require_universal(name_hash, TAG_OCTET_STRING, false)?;
    let key_hash = id.read_tlv()?;
    require_universal(key_hash, TAG_OCTET_STRING, false)?;
    let serial = id.read_tlv()?;
    require_universal(serial, TAG_INTEGER, false)?;
    if !id.is_empty() {
        return Err(Error::InvalidCertificate);
    }
    let serial = normalize_positive(serial.value())?;

    let status = cursor.read_tlv()?;
    let status = if is_context(status, 0) {
        OcspCertStatus::Good
    } else if is_context(status, 1) {
        let mut revoked = Reader::new(status.value());
        let at = Time::parse(read_tlv(&mut revoked)?)?;
        OcspCertStatus::Revoked { at: Some(at) }
    } else if is_context(status, 2) {
        OcspCertStatus::Unknown
    } else {
        return Err(Error::InvalidCertificate);
    };

    let this_update = Time::parse(cursor.read_tlv()?)?;
    let mut next_update = None;
    let mut sct_list = None;
    while !cursor.is_empty() {
        let field = cursor.read_tlv()?;
        if is_context(field, 0) {
            let mut value = Reader::new(field.value());
            let time = read_tlv(&mut value)?;
            if !value.is_empty() {
                return Err(Error::InvalidCertificate);
            }
            next_update = Some(Time::parse(time)?);
        } else if is_context(field, 1) {
            if sct_list.is_some() {
                return Err(Error::InvalidCertificate);
            }
            sct_list = parse_single_sct(field)?;
        } else {
            return Err(Error::InvalidCertificate);
        }
    }

    Ok(OcspSingleResponse {
        serial,
        status,
        this_update,
        next_update,
        sct_list,
    })
}

fn normalize_positive(value: &[u8]) -> Result<&[u8], Error> {
    if value.is_empty() || value.first().is_some_and(|byte| byte & 0x80 != 0) {
        return Err(Error::InvalidCertificate);
    }
    let mut start = 0_usize;
    while start.saturating_add(1) < value.len() && value.get(start) == Some(&0) {
        start = start.saturating_add(1);
    }
    value.get(start..).ok_or(Error::InvalidCertificate)
}

fn parse_integer(value: &[u8]) -> Result<u64, Error> {
    let value = normalize_positive(value)?;
    let mut result = 0_u64;
    for &byte in value {
        result = result
            .checked_shl(8)
            .and_then(|result| result.checked_add(u64::from(byte)))
            .ok_or(Error::InvalidCertificate)?;
    }
    Ok(result)
}

fn is_context(tlv: Tlv<'_>, number: u32) -> bool {
    tlv.tag().class() == TagClass::ContextSpecific && tlv.tag().number() == number
}

const fn require_sequence(tlv: Tlv<'_>) -> Result<(), Error> {
    require_universal(tlv, TAG_SEQUENCE, true)
}

const fn require_universal(tlv: Tlv<'_>, number: u32, constructed: bool) -> Result<(), Error> {
    let tag = tlv.tag();
    if !tag.is_universal() || tag.number() != number || tag.is_constructed() != constructed {
        return Err(Error::InvalidCertificate);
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

    use super::{OcspCertStatus, OcspResponse};
    use crate::x509::oid;
    use crate::x509::testutil::{
        bit_string, concat, context, generalized_time, integer, oid as oid_tlv, seq, tlv,
    };
    use std::vec::Vec;

    fn response() -> Vec<u8> {
        let cert_id = seq(&concat(&[
            seq(&concat(&[oid_tlv(oid::SHA256), tlv(5, &[])])),
            tlv(4, &[0x11; 32]),
            tlv(4, &[0x22; 32]),
            integer(&[0x01, 0x02]),
        ]));
        let single = seq(&concat(&[
            cert_id,
            context(0, false, &[]),
            generalized_time("250101000000Z"),
            context(0, true, &generalized_time("250201000000Z")),
        ]));
        let nonce_extension = seq(&concat(&[
            oid_tlv(oid::OCSP_NONCE),
            tlv(4, &tlv(4, &[0x33; 16])),
        ]));
        let response_data = seq(&concat(&[
            context(2, false, &[0x33; 20]),
            generalized_time("250101000000Z"),
            seq(&single),
            context(1, true, &seq(&nonce_extension)),
        ]));
        let responder_certificates = seq(&concat(&[seq(&[0x01, 0x02]), seq(&[0x03])]));
        let basic = seq(&concat(&[
            response_data,
            seq(&concat(&[oid_tlv(oid::SHA256_WITH_RSA), tlv(5, &[])])),
            bit_string(0, &[0xaa, 0xbb]),
            context(0, true, &responder_certificates),
        ]));
        let response_bytes = seq(&concat(&[oid_tlv(oid::OCSP_BASIC), tlv(4, &basic)]));
        seq(&concat(&[tlv(10, &[0]), context(0, true, &response_bytes)]))
    }

    #[test]
    fn parses_good_response() {
        let data = response();
        let parsed = OcspResponse::parse(&data).expect("ocsp");
        assert_eq!(parsed.response_status(), 0);
        let basic = parsed.basic().expect("basic");
        let single = basic.response().expect("single");
        assert_eq!(single.serial(), &[0x01, 0x02]);
        assert_eq!(single.status(), OcspCertStatus::Good);
        assert_eq!(basic.signature().bytes(), &[0xaa, 0xbb]);
        assert_eq!(basic.nonce(), Some(&[0x33; 16][..]));
        assert_eq!(basic.certificates().expect("certificates").count(), 0);
        let mut certificates = basic.certificates().expect("certificates");
        assert_eq!(
            certificates.next_certificate(),
            Ok(Some(&[0x30, 0x02, 0x01, 0x02][..]))
        );
        assert_eq!(
            certificates.next_certificate(),
            Ok(Some(&[0x30, 0x01, 0x03][..]))
        );
        assert_eq!(certificates.next_certificate(), Ok(None));
    }

    #[test]
    fn parses_revoked_and_unknown_single_responses() {
        let cert_id = seq(&concat(&[
            seq(&concat(&[oid_tlv(oid::SHA256), tlv(5, &[])])),
            tlv(4, &[0x11; 32]),
            tlv(4, &[0x22; 32]),
            integer(&[0x01, 0x02]),
        ]));
        let revoked = seq(&concat(&[
            cert_id.clone(),
            context(1, true, &generalized_time("250101000000Z")),
            generalized_time("250101000000Z"),
        ]));
        let mut reader = crate::bytes::Reader::new(&revoked);
        let tlv = crate::x509::der::read_tlv(&mut reader).expect("revoked");
        let single = super::parse_single(tlv).expect("parse revoked");
        assert!(matches!(single.status(), OcspCertStatus::Revoked { .. }));

        let unknown = seq(&concat(&[
            cert_id,
            context(2, false, &[]),
            generalized_time("250101000000Z"),
        ]));
        let mut reader = crate::bytes::Reader::new(&unknown);
        let tlv = crate::x509::der::read_tlv(&mut reader).expect("unknown");
        let single = super::parse_single(tlv).expect("parse unknown");
        assert_eq!(single.status(), OcspCertStatus::Unknown);
    }

    #[test]
    fn parses_single_response_sct_extension() {
        let cert_id = seq(&concat(&[
            seq(&concat(&[oid_tlv(oid::SHA256), tlv(5, &[])])),
            tlv(4, &[0x11; 32]),
            tlv(4, &[0x22; 32]),
            integer(&[0x01, 0x02]),
        ]));
        let sct_list = [0x00, 0x04, 0x00, 0x02, 0x00, 0x00];
        let sct_extension = seq(&concat(&[
            oid_tlv(oid::SIGNED_CERTIFICATE_TIMESTAMP_LIST),
            tlv(4, &sct_list),
        ]));
        let single_value = seq(&concat(&[
            cert_id,
            context(0, false, &[]),
            generalized_time("250101000000Z"),
            context(1, true, &seq(&sct_extension)),
        ]));
        let mut reader = crate::bytes::Reader::new(&single_value);
        let tlv = crate::x509::der::read_tlv(&mut reader).expect("single");
        let single = super::parse_single(tlv).expect("parse single");
        assert_eq!(single.sct_list(), Some(&sct_list[..]));
    }

    #[test]
    fn rejects_malformed_responses() {
        assert!(OcspResponse::parse(&[]).is_err());
        let data = response();
        assert!(OcspResponse::parse(&data[..data.len() - 1]).is_err());
    }
}
