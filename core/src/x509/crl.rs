//! X.509 Certificate Revocation List parsing.

use crate::bytes::Reader;
use crate::error::Error;
use crate::limits::MAX_CRL_EXTENSIONS;

use super::cert::{AlgorithmIdentifier, BitString, Time};
use super::der::{DerCursor, Tlv, read_tlv};
use super::name::Name;
use super::oid;

const TAG_BOOLEAN: u32 = 1;
const TAG_ENUMERATED: u32 = 10;
const TAG_INTEGER: u32 = 2;
const TAG_OCTET_STRING: u32 = 4;
const TAG_OID: u32 = 6;
const TAG_SEQUENCE: u32 = 16;
const TAG_UTC_TIME: u32 = 23;
const TAG_GENERALIZED_TIME: u32 = 24;
const VERSION_V2: u8 = 1;
const REASON_REMOVE_FROM_CRL: u8 = 8;
const MAX_REASON_CODE: u8 = 10;

/// One revoked-certificate entry with its optional entry extensions.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
#[non_exhaustive]
pub struct RevokedEntry<'a> {
    serial: &'a [u8],
    revocation_date: Time<'a>,
    reason: Option<u8>,
    certificate_issuer: Option<Name<'a>>,
}

impl<'a> RevokedEntry<'a> {
    /// Returns the normalized certificate serial.
    #[inline]
    #[must_use]
    pub const fn serial(&self) -> &'a [u8] {
        self.serial
    }

    /// Returns the revocation date.
    #[inline]
    #[must_use]
    pub const fn revocation_date(&self) -> Time<'a> {
        self.revocation_date
    }

    /// Returns the `reasonCode` when present.
    #[inline]
    #[must_use]
    pub const fn reason(&self) -> Option<u8> {
        self.reason
    }

    /// Returns `true` when the reason is `removeFromCRL`.
    #[inline]
    #[must_use]
    pub const fn removed_from_crl(&self) -> bool {
        matches!(self.reason, Some(REASON_REMOVE_FROM_CRL))
    }

    /// Returns the entry-specific issuer from a `certificateIssuer` extension.
    #[inline]
    #[must_use]
    pub const fn certificate_issuer(&self) -> Option<Name<'a>> {
        self.certificate_issuer
    }
}

/// Parsed X.509 `CertificateList`.
#[derive(Debug, Clone)]
#[non_exhaustive]
pub struct Crl<'a> {
    issuer: Name<'a>,
    this_update: Time<'a>,
    next_update: Option<Time<'a>>,
    revoked: Reader<'a>,
    signature_algorithm: AlgorithmIdentifier<'a>,
    signature_value: BitString<'a>,
    tbs_der: &'a [u8],
    number: Option<&'a [u8]>,
    delta_base_number: Option<&'a [u8]>,
    scope: CrlScope,
}

impl<'a> Crl<'a> {
    /// Parses one complete `DER` CRL.
    ///
    /// # Errors
    ///
    /// Returns [`Error::InvalidCertificate`] for structural violations, or the
    /// normal `DER` errors for truncated or invalid encodings.
    #[inline]
    #[must_use = "the result must be handled"]
    pub fn parse(data: &'a [u8]) -> Result<Self, Error> {
        let mut reader = Reader::new(data);
        let sequence = read_tlv(&mut reader)?;
        require_sequence(sequence)?;
        if !reader.is_empty() {
            return Err(Error::InvalidCertificate);
        }

        let content = sequence.value();
        let mut cursor = Reader::new(content);
        let tbs_tlv = read_tlv(&mut cursor)?;
        let tbs_der = content.get(..tbs_tlv.total_len()).ok_or(Error::Invariant)?;
        let signature_algorithm = AlgorithmIdentifier::parse(read_tlv(&mut cursor)?)?;
        let signature_value = BitString::parse(read_tlv(&mut cursor)?)?;
        if !cursor.is_empty() || signature_value.bytes().is_empty() {
            return Err(Error::InvalidCertificate);
        }

        let mut tbs = Reader::new(tbs_tlv.value());
        let first = read_tlv(&mut tbs)?;
        let (version, algorithm) = if is_tag(first, TAG_INTEGER) {
            (
                parse_version(first)?,
                AlgorithmIdentifier::parse(read_tlv(&mut tbs)?)?,
            )
        } else {
            (0, AlgorithmIdentifier::parse(first)?)
        };
        if version != 0 && version != VERSION_V2 {
            return Err(Error::InvalidCertificate);
        }
        if algorithm.oid() != signature_algorithm.oid() {
            return Err(Error::InvalidCertificate);
        }

        let issuer = Name::parse(read_tlv(&mut tbs)?)?;
        let this_update = Time::parse(read_tlv(&mut tbs)?)?;
        let mut next_update = None;
        let mut revoked = Reader::new(&[]);
        let mut extensions = None;

        while !tbs.is_empty() {
            let field = read_tlv(&mut tbs)?;
            if is_tag(field, TAG_UTC_TIME) || is_tag(field, TAG_GENERALIZED_TIME) {
                if next_update.is_some() {
                    return Err(Error::InvalidCertificate);
                }
                next_update = Some(Time::parse(field)?);
            } else if is_tag(field, TAG_SEQUENCE) {
                revoked = Reader::new(field.value());
            } else if field.tag().class() == super::der::TagClass::ContextSpecific
                && field.tag().number() == 0
                && field.tag().is_constructed()
            {
                if extensions.is_some() {
                    return Err(Error::InvalidCertificate);
                }
                extensions = Some(field);
            } else {
                return Err(Error::InvalidCertificate);
            }
        }

        let metadata = match extensions {
            Some(wrapper) => parse_crl_extensions(wrapper)?,
            None => CrlExtensions::default(),
        };

        let mut validation = revoked;
        while next_entry(&mut validation)?.is_some() {}

        Ok(Self {
            issuer,
            this_update,
            next_update,
            revoked,
            signature_algorithm,
            signature_value,
            tbs_der,
            number: metadata.crl_number,
            delta_base_number: metadata.delta_base_number,
            scope: metadata.scope,
        })
    }

    /// Returns the CRL issuer name.
    #[inline]
    #[must_use]
    pub const fn issuer(&self) -> &Name<'a> {
        &self.issuer
    }

    /// Returns the `thisUpdate` time.
    #[inline]
    #[must_use]
    pub const fn this_update(&self) -> Time<'a> {
        self.this_update
    }

    /// Returns the optional `nextUpdate` time.
    #[inline]
    #[must_use]
    pub const fn next_update(&self) -> Option<Time<'a>> {
        self.next_update
    }

    /// Returns the CRL signature algorithm.
    #[inline]
    #[must_use]
    pub const fn signature_algorithm(&self) -> AlgorithmIdentifier<'a> {
        self.signature_algorithm
    }

    /// Returns the CRL signature value.
    #[inline]
    #[must_use]
    pub const fn signature_value(&self) -> BitString<'a> {
        self.signature_value
    }

    /// Returns the raw `TBSCertList` DER.
    #[inline]
    #[must_use]
    pub const fn tbs_der(&self) -> &'a [u8] {
        self.tbs_der
    }

    /// Returns the normalized `cRLNumber` when present.
    #[inline]
    #[must_use]
    pub const fn crl_number(&self) -> Option<&'a [u8]> {
        self.number
    }

    /// Returns the normalized base CRL number for a delta CRL.
    #[inline]
    #[must_use]
    pub const fn delta_base_number(&self) -> Option<&'a [u8]> {
        self.delta_base_number
    }

    /// Returns `true` when the `deltaCRLIndicator` extension is present.
    #[inline]
    #[must_use]
    pub const fn is_delta(&self) -> bool {
        self.delta_base_number.is_some()
    }

    /// Returns `true` when the issuing distribution point marks an indirect CRL.
    #[inline]
    #[must_use]
    pub const fn is_indirect(&self) -> bool {
        self.scope.indirect()
    }

    /// Returns `true` when the CRL is restricted to end-entity certificates.
    #[inline]
    #[must_use]
    pub const fn only_user_certs(&self) -> bool {
        self.scope.only_user_certs()
    }

    /// Returns `true` when the CRL is restricted to CA certificates.
    #[inline]
    #[must_use]
    pub const fn only_ca_certs(&self) -> bool {
        self.scope.only_ca_certs()
    }

    /// Returns `true` when the CRL is restricted to attribute certificates.
    #[inline]
    #[must_use]
    pub const fn only_attribute_certs(&self) -> bool {
        self.scope.only_attribute_certs()
    }

    /// Returns `true` when the CRL covers only a subset of revocation reasons.
    #[inline]
    #[must_use]
    pub const fn only_some_reasons(&self) -> bool {
        self.scope.only_some_reasons()
    }

    /// Returns the next revoked entry, or `None` when exhausted.
    ///
    /// # Errors
    ///
    /// Returns structural errors for malformed entries.
    #[inline]
    #[must_use = "the result must be handled"]
    pub fn next_entry(&mut self) -> Result<Option<RevokedEntry<'a>>, Error> {
        next_entry(&mut self.revoked)
    }

    /// Returns the next revoked certificate serial, or `None` when exhausted.
    ///
    /// # Errors
    ///
    /// Returns structural errors for malformed entries.
    #[inline]
    #[must_use = "the result must be handled"]
    pub fn next_serial(&mut self) -> Result<Option<&'a [u8]>, Error> {
        Ok(self.next_entry()?.map(|entry| entry.serial))
    }
}

#[derive(Debug, Clone, Copy, Default)]
struct CrlExtensions<'a> {
    crl_number: Option<&'a [u8]>,
    delta_base_number: Option<&'a [u8]>,
    scope: CrlScope,
}

#[derive(Debug, Clone, Copy, Default)]
struct CrlScope(u8);

impl CrlScope {
    const INDIRECT: u8 = 0b0000_0001;
    const ONLY_USER: u8 = 0b0000_0010;
    const ONLY_CA: u8 = 0b0000_0100;
    const ONLY_ATTRIBUTE: u8 = 0b0000_1000;
    const ONLY_SOME_REASONS: u8 = 0b0001_0000;

    const fn indirect(self) -> bool {
        self.0 & Self::INDIRECT != 0
    }

    const fn only_user_certs(self) -> bool {
        self.0 & Self::ONLY_USER != 0
    }

    const fn only_ca_certs(self) -> bool {
        self.0 & Self::ONLY_CA != 0
    }

    const fn only_attribute_certs(self) -> bool {
        self.0 & Self::ONLY_ATTRIBUTE != 0
    }

    const fn only_some_reasons(self) -> bool {
        self.0 & Self::ONLY_SOME_REASONS != 0
    }

    const fn set(&mut self, flag: u8, value: bool) {
        if value {
            self.0 |= flag;
        } else {
            self.0 &= !flag;
        }
    }
}

fn parse_crl_extensions(wrapper: Tlv<'_>) -> Result<CrlExtensions<'_>, Error> {
    let mut outer = Reader::new(wrapper.value());
    let extensions = read_tlv(&mut outer)?;
    require_sequence(extensions)?;
    if !outer.is_empty() {
        return Err(Error::InvalidCertificate);
    }

    let mut metadata = CrlExtensions::default();
    let mut cursor = DerCursor::new(extensions.value());
    let mut count = 0_usize;
    while !cursor.is_empty() {
        if count >= MAX_CRL_EXTENSIONS {
            return Err(Error::LimitExceeded);
        }
        count = count.checked_add(1).ok_or(Error::LengthOverflow)?;

        let extension = cursor.read_tlv()?;
        require_sequence(extension)?;
        let (oid, value) = parse_extension(extension)?;
        match oid {
            oid::CRL_NUMBER => {
                if metadata.crl_number.is_some() {
                    return Err(Error::InvalidCertificate);
                }
                metadata.crl_number = Some(parse_extension_integer(value)?);
            }
            oid::DELTA_CRL_INDICATOR => {
                if metadata.delta_base_number.is_some() {
                    return Err(Error::InvalidCertificate);
                }
                metadata.delta_base_number = Some(parse_extension_integer(value)?);
            }
            oid::ISSUING_DISTRIBUTION_POINT => {
                parse_issuing_distribution_point(value, &mut metadata)?;
            }
            _ => {}
        }
    }
    Ok(metadata)
}

fn parse_extension(extension: Tlv<'_>) -> Result<(&[u8], &[u8]), Error> {
    let mut content = Reader::new(extension.value());
    let oid = read_tlv(&mut content)?;
    require_universal(oid, TAG_OID, false)?;
    if oid.value().is_empty() {
        return Err(Error::InvalidCertificate);
    }
    let mut value = read_tlv(&mut content)?;
    if is_tag(value, TAG_BOOLEAN) {
        parse_boolean_value(value.value())?;
        value = read_tlv(&mut content)?;
    }
    require_universal(value, TAG_OCTET_STRING, false)?;
    if !content.is_empty() {
        return Err(Error::InvalidCertificate);
    }
    Ok((oid.value(), value.value()))
}

fn parse_extension_integer(data: &[u8]) -> Result<&[u8], Error> {
    let mut reader = Reader::new(data);
    let integer = read_tlv(&mut reader)?;
    require_universal(integer, TAG_INTEGER, false)?;
    if !reader.is_empty() {
        return Err(Error::InvalidCertificate);
    }
    normalize_positive(integer.value())
}

fn parse_issuing_distribution_point(
    data: &[u8],
    metadata: &mut CrlExtensions<'_>,
) -> Result<(), Error> {
    let mut reader = Reader::new(data);
    let sequence = read_tlv(&mut reader)?;
    require_sequence(sequence)?;
    if !reader.is_empty() {
        return Err(Error::InvalidCertificate);
    }

    let mut cursor = DerCursor::new(sequence.value());
    while !cursor.is_empty() {
        let field = cursor.read_tlv()?;
        let tag = field.tag();
        if tag.class() != super::der::TagClass::ContextSpecific {
            return Err(Error::InvalidCertificate);
        }
        match tag.number() {
            0 => {
                if !tag.is_constructed() {
                    return Err(Error::InvalidCertificate);
                }
            }
            1 => metadata
                .scope
                .set(CrlScope::ONLY_USER, parse_boolean_value(field.value())?),
            2 => metadata
                .scope
                .set(CrlScope::ONLY_CA, parse_boolean_value(field.value())?),
            3 => {
                if tag.is_constructed() {
                    return Err(Error::InvalidCertificate);
                }
                let unused = field
                    .value()
                    .first()
                    .copied()
                    .ok_or(Error::InvalidCertificate)?;
                if unused > 7 {
                    return Err(Error::InvalidCertificate);
                }
                metadata.scope.set(CrlScope::ONLY_SOME_REASONS, true);
            }
            4 => metadata
                .scope
                .set(CrlScope::INDIRECT, parse_boolean_value(field.value())?),
            5 => metadata.scope.set(
                CrlScope::ONLY_ATTRIBUTE,
                parse_boolean_value(field.value())?,
            ),
            _ => return Err(Error::InvalidCertificate),
        }
    }
    if metadata.scope.only_user_certs() && metadata.scope.only_ca_certs() {
        return Err(Error::InvalidCertificate);
    }
    Ok(())
}

fn next_entry<'a>(reader: &mut Reader<'a>) -> Result<Option<RevokedEntry<'a>>, Error> {
    if reader.is_empty() {
        return Ok(None);
    }
    let entry = read_tlv(reader)?;
    require_sequence(entry)?;
    let mut content = Reader::new(entry.value());
    let serial = normalize_serial(read_tlv(&mut content)?)?;
    let revocation_date = Time::parse(read_tlv(&mut content)?)?;
    let mut reason = None;
    let mut certificate_issuer = None;
    if !content.is_empty() {
        let extensions = read_tlv(&mut content)?;
        require_sequence(extensions)?;
        if !content.is_empty() {
            return Err(Error::InvalidCertificate);
        }
        let mut cursor = DerCursor::new(extensions.value());
        while !cursor.is_empty() {
            let extension = cursor.read_tlv()?;
            require_sequence(extension)?;
            let (oid, value) = parse_extension(extension)?;
            match oid {
                oid::CRL_REASON => {
                    if reason.is_some() {
                        return Err(Error::InvalidCertificate);
                    }
                    reason = Some(parse_reason(value)?);
                }
                oid::CERTIFICATE_ISSUER => {
                    if certificate_issuer.is_some() {
                        return Err(Error::InvalidCertificate);
                    }
                    certificate_issuer = Some(parse_certificate_issuer(value)?);
                }
                _ => {}
            }
        }
    }
    Ok(Some(RevokedEntry {
        serial,
        revocation_date,
        reason,
        certificate_issuer,
    }))
}

fn parse_reason(data: &[u8]) -> Result<u8, Error> {
    let mut reader = Reader::new(data);
    let reason = read_tlv(&mut reader)?;
    require_universal(reason, TAG_ENUMERATED, false)?;
    if !reader.is_empty() {
        return Err(Error::InvalidCertificate);
    }
    let significant = normalize_positive(reason.value())?;
    if significant.len() != 1 {
        return Err(Error::InvalidCertificate);
    }
    let value = significant
        .first()
        .copied()
        .ok_or(Error::InvalidCertificate)?;
    if value > MAX_REASON_CODE {
        return Err(Error::InvalidCertificate);
    }
    Ok(value)
}

fn parse_certificate_issuer(data: &[u8]) -> Result<Name<'_>, Error> {
    let mut reader = Reader::new(data);
    let names = read_tlv(&mut reader)?;
    require_sequence(names)?;
    if !reader.is_empty() {
        return Err(Error::InvalidCertificate);
    }

    let mut cursor = DerCursor::new(names.value());
    let mut issuer = None;
    while !cursor.is_empty() {
        let name = cursor.read_tlv()?;
        let tag = name.tag();
        if tag.class() != super::der::TagClass::ContextSpecific
            || !tag.is_constructed()
            || tag.number() != 4
        {
            return Err(Error::InvalidCertificate);
        }
        let mut inner = Reader::new(name.value());
        let value = read_tlv(&mut inner)?;
        if !inner.is_empty() {
            return Err(Error::InvalidCertificate);
        }
        if issuer.is_some() {
            return Err(Error::InvalidCertificate);
        }
        issuer = Some(Name::parse(value)?);
    }
    issuer.ok_or(Error::InvalidCertificate)
}

const fn parse_boolean_value(value: &[u8]) -> Result<bool, Error> {
    if value.len() != 1 {
        return Err(Error::InvalidCertificate);
    }
    match value.first().copied() {
        Some(0x00) => Ok(false),
        Some(0xff) => Ok(true),
        _ => Err(Error::InvalidCertificate),
    }
}

fn parse_version(tlv: Tlv<'_>) -> Result<u8, Error> {
    require_universal(tlv, TAG_INTEGER, false)?;
    let value = tlv.value();
    let significant = normalize_positive(value)?;
    if significant.len() != 1 {
        return Err(Error::InvalidCertificate);
    }
    significant
        .first()
        .copied()
        .ok_or(Error::InvalidCertificate)
}

fn normalize_serial(tlv: Tlv<'_>) -> Result<&[u8], Error> {
    require_universal(tlv, TAG_INTEGER, false)?;
    normalize_positive(tlv.value())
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

const fn is_tag(tlv: Tlv<'_>, number: u32) -> bool {
    let tag = tlv.tag();
    tag.is_universal() && tag.number() == number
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

    use super::Crl;
    use crate::bytes::Reader;
    use crate::error::Error;
    use crate::x509::der::read_tlv;
    use crate::x509::name::Name;
    use crate::x509::oid;
    use crate::x509::testutil::{
        bit_string, boolean, concat, context, integer, octet_string, oid as oid_tlv, seq, set, tlv,
        utc_time, utf8,
    };
    use std::vec;
    use std::vec::Vec;

    fn issuer_name() -> Vec<u8> {
        seq(&set(&seq(&concat(&[
            oid_tlv(oid::COMMON_NAME),
            utf8("crl-issuer"),
        ]))))
    }

    fn extension(id: &[u8], critical: bool, value: &[u8]) -> Vec<u8> {
        let mut content = concat(&[oid_tlv(id)]);
        if critical {
            content.extend_from_slice(&boolean(true));
        }
        content.extend_from_slice(&octet_string(value));
        seq(&content)
    }

    fn crl_with(extensions: &[Vec<u8>], entries: &[Vec<u8>]) -> Vec<u8> {
        let algorithm = seq(&concat(&[oid_tlv(&[
            0x2a, 0x86, 0x48, 0x86, 0xf7, 0x0d, 0x01, 0x01, 0x0b,
        ])]));
        let revoked = seq(&concat(entries));
        let mut fields = vec![
            integer(&[0x01]),
            algorithm.clone(),
            issuer_name(),
            utc_time("250101000000Z"),
            utc_time("250201000000Z"),
            revoked,
        ];
        if !extensions.is_empty() {
            fields.push(context(0, true, &seq(&concat(extensions))));
        }
        let tbs = seq(&concat(&fields));
        seq(&concat(&[tbs, algorithm, bit_string(0, &[0xaa, 0xbb])]))
    }

    fn crl() -> Vec<u8> {
        crl_with(
            &[],
            &[seq(&concat(&[integer(&[0x01]), utc_time("250101000000Z")]))],
        )
    }

    #[test]
    fn parses_crl_and_serials() {
        let data = crl();
        let mut parsed = match Crl::parse(&data) {
            Ok(value) => value,
            Err(error) => panic!("crl parse: {error:?}"),
        };
        assert_eq!(parsed.issuer().len(), 1);
        assert_eq!(parsed.this_update().to_unix_seconds(), Some(1_735_689_600));
        assert_eq!(
            parsed.next_update().and_then(|time| time.to_unix_seconds()),
            Some(1_738_368_000)
        );
        assert!(!parsed.is_delta());
        assert!(!parsed.is_indirect());
        assert_eq!(parsed.next_serial().expect("serial"), Some(&[0x01][..]));
        assert_eq!(parsed.next_serial().expect("end"), None);
    }

    #[test]
    fn parses_delta_and_indirect_metadata() {
        let entries = [seq(&concat(&[
            integer(&[0x02]),
            utc_time("250110000000Z"),
            seq(&concat(&[
                extension(
                    oid::CRL_REASON,
                    true,
                    &tlv(0x0a, &[super::REASON_REMOVE_FROM_CRL]),
                ),
                extension(
                    oid::CERTIFICATE_ISSUER,
                    true,
                    &seq(&context(4, true, &issuer_name())),
                ),
            ])),
        ]))];
        let data = crl_with(
            &[
                extension(oid::CRL_NUMBER, false, &integer(&[0x05])),
                extension(oid::DELTA_CRL_INDICATOR, true, &integer(&[0x04])),
                extension(
                    oid::ISSUING_DISTRIBUTION_POINT,
                    true,
                    &seq(&concat(&[
                        context(1, false, &[0xff]),
                        context(4, false, &[0xff]),
                    ])),
                ),
            ],
            &entries,
        );
        let mut parsed = Crl::parse(&data).expect("delta crl");
        assert!(parsed.is_delta());
        assert_eq!(parsed.crl_number(), Some(&[0x05][..]));
        assert_eq!(parsed.delta_base_number(), Some(&[0x04][..]));
        assert!(parsed.is_indirect());
        assert!(parsed.only_user_certs());
        assert!(!parsed.only_ca_certs());
        assert!(!parsed.only_attribute_certs());
        assert!(!parsed.only_some_reasons());

        let entry = parsed.next_entry().expect("entry").expect("some entry");
        assert_eq!(entry.serial(), &[0x02]);
        assert_eq!(entry.reason(), Some(super::REASON_REMOVE_FROM_CRL));
        assert!(entry.removed_from_crl());
        let issuer_der = issuer_name();
        let mut reader = Reader::new(&issuer_der);
        let expected = Name::parse(read_tlv(&mut reader).expect("name tlv")).expect("name");
        assert_eq!(entry.certificate_issuer(), Some(expected));
    }

    #[test]
    fn rejects_inconsistent_scope_flags() {
        let data = crl_with(
            &[extension(
                oid::ISSUING_DISTRIBUTION_POINT,
                true,
                &seq(&concat(&[
                    context(1, false, &[0xff]),
                    context(2, false, &[0xff]),
                ])),
            )],
            &[],
        );
        assert!(matches!(Crl::parse(&data), Err(Error::InvalidCertificate)));
    }

    #[test]
    fn rejects_malformed_entry_extensions() {
        let entries = [seq(&concat(&[
            integer(&[0x03]),
            utc_time("250110000000Z"),
            seq(&[
                extension(oid::CRL_REASON, true, &integer(&[0x01])).as_slice(),
                extension(oid::CERTIFICATE_ISSUER, true, &seq(&[])).as_slice(),
            ]
            .concat()),
        ]))];
        let data = crl_with(&[], &entries);
        assert!(Crl::parse(&data).is_err());
    }

    #[test]
    fn rejects_malformed_crls() {
        assert!(matches!(Crl::parse(&[]), Err(Error::Truncated)));
        let data = crl();
        assert!(Crl::parse(data.get(..data.len().saturating_sub(1)).expect("prefix")).is_err());
    }
}
