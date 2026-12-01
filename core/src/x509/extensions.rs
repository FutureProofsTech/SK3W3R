//! Bounded X.509 extension and subject alternative name parsing.

use crate::bytes::Reader;
use crate::error::Error;
use crate::limits::{
    MAX_AIA_ENTRIES, MAX_CERTIFICATE_EXTENSIONS, MAX_CERTIFICATE_POLICIES,
    MAX_CRL_DISTRIBUTION_POINTS, MAX_NAME_CONSTRAINTS, MAX_POLICY_MAPPINGS, MAX_POLICY_QUALIFIERS,
    MAX_SCTS, MAX_SUBJECT_ALT_NAMES,
};

use super::der::{DerCursor, TagClass, Tlv, read_tlv};

/// One X.509 `Extension`.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
#[non_exhaustive]
pub struct Extension<'a> {
    oid: &'a [u8],
    critical: bool,
    value: &'a [u8],
}

impl<'a> Extension<'a> {
    /// Returns the extension OID content bytes.
    #[inline]
    #[must_use]
    pub const fn oid(&self) -> &'a [u8] {
        self.oid
    }

    /// Returns whether the extension is marked critical.
    #[inline]
    #[must_use]
    pub const fn is_critical(&self) -> bool {
        self.critical
    }

    /// Returns the raw `OCTET STRING` content.
    #[inline]
    #[must_use]
    pub const fn value(&self) -> &'a [u8] {
        self.value
    }
}

/// Iterator over an `Extensions` sequence.
#[derive(Debug, Clone)]
#[non_exhaustive]
pub struct Extensions<'a> {
    cursor: DerCursor<'a>,
    count: usize,
}

impl<'a> Extensions<'a> {
    /// Creates an iterator from an `Extensions` sequence TLV.
    ///
    /// # Errors
    ///
    /// Returns [`Error::InvalidExtension`] when the TLV is not a sequence.
    #[inline]
    #[must_use = "the result must be handled"]
    pub fn parse(tlv: Tlv<'a>) -> Result<Self, Error> {
        require_sequence(tlv)?;

        Ok(Self {
            cursor: DerCursor::new(tlv.value()),
            count: 0,
        })
    }

    /// Returns the next extension, or `None` when exhausted.
    ///
    /// # Errors
    ///
    /// Returns [`Error::InvalidExtension`] for malformed extension fields,
    /// [`Error::LimitExceeded`] past [`MAX_CERTIFICATE_EXTENSIONS`], or the
    /// normal `DER` errors for truncated input.
    #[inline]
    #[must_use = "the result must be handled"]
    pub fn next_extension(&mut self) -> Result<Option<Extension<'a>>, Error> {
        if self.cursor.is_empty() {
            return Ok(None);
        }
        if self.count >= MAX_CERTIFICATE_EXTENSIONS {
            return Err(Error::LimitExceeded);
        }

        let extension = self.cursor.read_tlv()?;
        require_sequence(extension)?;
        self.cursor.enter(extension)?;

        let oid = self.cursor.read_tlv()?;
        require_universal(oid, 6, false)?;
        if oid.value().is_empty() {
            return Err(Error::InvalidExtension);
        }

        let mut field = self.cursor.read_tlv()?;
        let critical = if is_universal(field, 1, false) {
            let critical = parse_boolean(field)?;
            field = self.cursor.read_tlv()?;
            critical
        } else {
            false
        };
        require_universal(field, 4, false)?;
        if !self.cursor.is_empty() {
            return Err(Error::InvalidExtension);
        }
        self.cursor.exit()?;

        self.count = self.count.checked_add(1).ok_or(Error::LengthOverflow)?;

        Ok(Some(Extension {
            oid: oid.value(),
            critical,
            value: field.value(),
        }))
    }

    /// Returns the number of extensions yielded so far.
    #[inline]
    #[must_use]
    pub const fn count(&self) -> usize {
        self.count
    }

    /// Returns `true` when no extension bytes remain.
    #[inline]
    #[must_use]
    pub const fn is_empty(&self) -> bool {
        self.cursor.is_empty()
    }
}

/// A `GeneralName` kind from a subject alternative name extension.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
#[non_exhaustive]
pub enum GeneralNameKind {
    /// `otherName` (`[0]`).
    OtherName,
    /// `rfc822Name` (`[1]`).
    Email,
    /// `dNSName` (`[2]`).
    Dns,
    /// `x400Address` (`[3]`).
    X400Address,
    /// `directoryName` (`[4]`).
    DirectoryName,
    /// `ediPartyName` (`[5]`).
    EdiPartyName,
    /// `uniformResourceIdentifier` (`[6]`).
    Uri,
    /// `iPAddress` (`[7]`).
    IpAddress,
    /// `registeredID` (`[8]`).
    RegisteredId,
}

/// One borrowed `GeneralName`.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
#[non_exhaustive]
pub struct GeneralName<'a> {
    kind: GeneralNameKind,
    value: &'a [u8],
}

impl<'a> GeneralName<'a> {
    const fn placeholder() -> Self {
        Self {
            kind: GeneralNameKind::Dns,
            value: &[],
        }
    }

    /// Returns the general-name kind.
    #[inline]
    #[must_use]
    pub const fn kind(&self) -> GeneralNameKind {
        self.kind
    }

    /// Returns the raw value bytes.
    #[inline]
    #[must_use]
    pub const fn value(&self) -> &'a [u8] {
        self.value
    }

    fn parse(tlv: Tlv<'a>) -> Result<Self, Error> {
        if tlv.tag().class() != TagClass::ContextSpecific {
            return Err(Error::InvalidExtension);
        }

        let kind = match tlv.tag().number() {
            0 => GeneralNameKind::OtherName,
            1 => GeneralNameKind::Email,
            2 => GeneralNameKind::Dns,
            3 => GeneralNameKind::X400Address,
            4 => GeneralNameKind::DirectoryName,
            5 => GeneralNameKind::EdiPartyName,
            6 => GeneralNameKind::Uri,
            7 => GeneralNameKind::IpAddress,
            8 => GeneralNameKind::RegisteredId,
            _ => return Err(Error::InvalidExtension),
        };

        let constructed = tlv.tag().is_constructed();
        let value = tlv.value();
        let valid = match kind {
            GeneralNameKind::Email | GeneralNameKind::Dns | GeneralNameKind::Uri => {
                !constructed && !value.is_empty() && value.iter().all(|&byte| byte.is_ascii())
            }
            GeneralNameKind::IpAddress => !constructed && (value.len() == 4 || value.len() == 16),
            GeneralNameKind::RegisteredId => !constructed && !value.is_empty(),
            GeneralNameKind::OtherName
            | GeneralNameKind::X400Address
            | GeneralNameKind::DirectoryName
            | GeneralNameKind::EdiPartyName => constructed,
        };
        if !valid {
            return Err(Error::InvalidExtension);
        }

        Ok(Self { kind, value })
    }
}

/// Parsed subject alternative names.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
#[non_exhaustive]
pub struct SubjectAltName<'a> {
    names: [GeneralName<'a>; MAX_SUBJECT_ALT_NAMES],
    len: usize,
}

impl<'a> SubjectAltName<'a> {
    /// Parses a `GeneralNames` `DER` value.
    ///
    /// # Errors
    ///
    /// Returns [`Error::InvalidExtension`] for malformed names or an empty
    /// sequence, [`Error::LimitExceeded`] past [`MAX_SUBJECT_ALT_NAMES`], and
    /// normal `DER` errors for truncated input.
    #[inline]
    #[must_use = "the result must be handled"]
    pub fn parse(data: &'a [u8]) -> Result<Self, Error> {
        let mut reader = Reader::new(data);
        let tlv = read_tlv(&mut reader)?;
        if !reader.is_empty() {
            return Err(Error::InvalidExtension);
        }
        require_sequence(tlv)?;

        let mut cursor = DerCursor::new(tlv.value());
        let mut names = [GeneralName::placeholder(); MAX_SUBJECT_ALT_NAMES];
        let mut len = 0_usize;

        while !cursor.is_empty() {
            let name = GeneralName::parse(cursor.read_tlv()?)?;
            let slot = names.get_mut(len).ok_or(Error::LimitExceeded)?;
            *slot = name;
            len = len.checked_add(1).ok_or(Error::LengthOverflow)?;
        }

        if len == 0 {
            return Err(Error::InvalidExtension);
        }

        Ok(Self { names, len })
    }

    /// Returns the retained general names.
    #[inline]
    #[must_use]
    pub fn names(&self) -> &[GeneralName<'a>] {
        self.names.get(..self.len).unwrap_or(&[])
    }

    /// Returns the number of retained names.
    #[inline]
    #[must_use]
    pub const fn len(&self) -> usize {
        self.len
    }

    /// Returns `true` when no names are present.
    #[inline]
    #[must_use]
    pub const fn is_empty(&self) -> bool {
        self.len == 0
    }
}

/// Parsed `basicConstraints` extension value.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
#[non_exhaustive]
pub struct BasicConstraints {
    ca: bool,
    path_length: Option<u32>,
}

impl BasicConstraints {
    /// Parses a `BasicConstraints` `DER` value.
    ///
    /// # Errors
    ///
    /// Returns [`Error::InvalidExtension`] for malformed fields, a negative
    /// path length, or a path length without `cA`.
    #[inline]
    #[must_use = "the result must be handled"]
    pub fn parse(data: &[u8]) -> Result<Self, Error> {
        let mut reader = Reader::new(data);
        let tlv = read_tlv(&mut reader)?;
        if !reader.is_empty() {
            return Err(Error::InvalidExtension);
        }
        require_sequence(tlv)?;

        let mut cursor = DerCursor::new(tlv.value());
        let mut ca = false;
        let mut path_length = None;
        if !cursor.is_empty() {
            let first = cursor.read_tlv()?;
            if is_universal(first, 1, false) {
                ca = parse_boolean(first)?;
                if !cursor.is_empty() {
                    let integer = cursor.read_tlv()?;
                    path_length = Some(parse_nonnegative_u32(integer)?);
                }
            } else {
                return Err(Error::InvalidExtension);
            }
        }
        if !cursor.is_empty() || (path_length.is_some() && !ca) {
            return Err(Error::InvalidExtension);
        }

        Ok(Self { ca, path_length })
    }

    /// Returns the `cA` boolean.
    #[inline]
    #[must_use]
    pub const fn is_ca(&self) -> bool {
        self.ca
    }

    /// Returns the optional path-length constraint.
    #[inline]
    #[must_use]
    pub const fn path_length(&self) -> Option<u32> {
        self.path_length
    }
}

/// Parsed `keyUsage` bit string.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
#[non_exhaustive]
pub struct KeyUsage {
    bits: u16,
}

impl KeyUsage {
    /// Parses a `KeyUsage` `DER` value.
    ///
    /// # Errors
    ///
    /// Returns [`Error::InvalidExtension`] for a malformed bit string.
    #[inline]
    #[must_use = "the result must be handled"]
    pub fn parse(data: &[u8]) -> Result<Self, Error> {
        let mut reader = Reader::new(data);
        let tlv = read_tlv(&mut reader)?;
        if !reader.is_empty() {
            return Err(Error::InvalidExtension);
        }
        require_universal(tlv, 3, false)?;
        let value = tlv.value();
        let unused = value.first().copied().ok_or(Error::InvalidExtension)?;
        if unused > 7 {
            return Err(Error::InvalidExtension);
        }

        let mut bits = 0_u16;
        if let Some(encoded) = value.get(1..) {
            for (byte_index, &byte) in encoded.iter().enumerate() {
                for bit in 0_u32..8 {
                    if (byte >> (7_u32.saturating_sub(bit))) & 1 == 1 {
                        let position = byte_index
                            .checked_mul(8)
                            .and_then(|base| base.checked_add(usize::try_from(bit).ok()?))
                            .ok_or(Error::LengthOverflow)?;
                        if let Some(mask) =
                            1_u16.checked_shl(u32::try_from(position).unwrap_or(u32::MAX))
                        {
                            bits |= mask;
                        }
                    }
                }
            }
        }

        Ok(Self { bits })
    }

    /// Returns `digitalSignature`.
    #[inline]
    #[must_use]
    pub const fn digital_signature(&self) -> bool {
        self.bits & 0b0000_0001 != 0
    }

    /// Returns `keyEncipherment`.
    #[inline]
    #[must_use]
    pub const fn key_encipherment(&self) -> bool {
        self.bits & 0b0000_0100 != 0
    }

    /// Returns `keyAgreement`.
    #[inline]
    #[must_use]
    pub const fn key_agreement(&self) -> bool {
        self.bits & 0b0001_0000 != 0
    }

    /// Returns `keyCertSign`.
    #[inline]
    #[must_use]
    pub const fn key_cert_sign(&self) -> bool {
        self.bits & 0b0010_0000 != 0
    }

    /// Returns `cRLSign`.
    #[inline]
    #[must_use]
    pub const fn crl_sign(&self) -> bool {
        self.bits & 0b0100_0000 != 0
    }
}

/// Parsed `extKeyUsage` purpose inventory.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
#[allow(clippy::struct_excessive_bools)] // Independent purpose flags are part of the X.509 model.
#[non_exhaustive]
pub struct ExtendedKeyUsage {
    count: usize,
    server_auth: bool,
    client_auth: bool,
    ocsp_signing: bool,
    any: bool,
}

impl ExtendedKeyUsage {
    /// Parses an `ExtKeyUsage` `DER` value.
    ///
    /// # Errors
    ///
    /// Returns [`Error::InvalidExtension`] for malformed purposes or
    /// [`Error::LimitExceeded`] past [`MAX_CERTIFICATE_EXTENSIONS`].
    #[inline]
    #[must_use = "the result must be handled"]
    pub fn parse(data: &[u8]) -> Result<Self, Error> {
        let mut reader = Reader::new(data);
        let tlv = read_tlv(&mut reader)?;
        if !reader.is_empty() {
            return Err(Error::InvalidExtension);
        }
        require_sequence(tlv)?;

        let mut cursor = DerCursor::new(tlv.value());
        let mut count = 0_usize;
        let mut server_auth = false;
        let mut client_auth = false;
        let mut ocsp_signing = false;
        let mut any = false;
        while !cursor.is_empty() {
            if count >= MAX_CERTIFICATE_EXTENSIONS {
                return Err(Error::LimitExceeded);
            }
            let purpose = cursor.read_tlv()?;
            require_universal(purpose, 6, false)?;
            if purpose.value() == super::oid::SERVER_AUTH {
                server_auth = true;
            }
            if purpose.value() == super::oid::CLIENT_AUTH {
                client_auth = true;
            }
            if purpose.value() == super::oid::OCSP_SIGNING {
                ocsp_signing = true;
            }
            if purpose.value() == super::oid::ANY_EXTENDED_KEY_USAGE {
                any = true;
            }
            count = count.checked_add(1).ok_or(Error::LengthOverflow)?;
        }
        if count == 0 {
            return Err(Error::InvalidExtension);
        }

        Ok(Self {
            count,
            server_auth,
            client_auth,
            ocsp_signing,
            any,
        })
    }

    /// Returns the number of purposes.
    #[inline]
    #[must_use]
    pub const fn len(&self) -> usize {
        self.count
    }

    /// Returns `true` when no purposes are present.
    #[inline]
    #[must_use]
    pub const fn is_empty(&self) -> bool {
        self.count == 0
    }

    /// Returns `true` when `id-kp-serverAuth` is present.
    #[inline]
    #[must_use]
    pub const fn server_auth(&self) -> bool {
        self.server_auth
    }

    /// Returns `true` when `id-kp-clientAuth` is present.
    #[inline]
    #[must_use]
    pub const fn client_auth(&self) -> bool {
        self.client_auth
    }

    /// Returns `true` when `id-kp-OCSPSigning` is present.
    #[inline]
    #[must_use]
    pub const fn ocsp_signing(&self) -> bool {
        self.ocsp_signing
    }

    /// Returns `true` when `anyExtendedKeyUsage` is present.
    #[inline]
    #[must_use]
    pub const fn any(&self) -> bool {
        self.any
    }
}

fn parse_nonnegative_u32(tlv: Tlv<'_>) -> Result<u32, Error> {
    require_universal(tlv, 2, false)?;
    let value = tlv.value();
    if value.is_empty() || value.first().copied().unwrap_or(0) & 0x80 != 0 {
        return Err(Error::InvalidExtension);
    }
    let mut result = 0_u32;
    for &byte in value {
        result = result
            .checked_mul(256)
            .and_then(|value| value.checked_add(u32::from(byte)))
            .ok_or(Error::InvalidExtension)?;
    }
    Ok(result)
}

/// Parsed `nameConstraints` extension value.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
#[non_exhaustive]
pub struct NameConstraints<'a> {
    permitted: [GeneralName<'a>; MAX_NAME_CONSTRAINTS],
    permitted_len: usize,
    excluded: [GeneralName<'a>; MAX_NAME_CONSTRAINTS],
    excluded_len: usize,
}

impl<'a> NameConstraints<'a> {
    /// Parses a `NameConstraints` `DER` value.
    ///
    /// Minimum distances other than zero and maximum distances are rejected as
    /// unsupported.
    ///
    /// # Errors
    ///
    /// Returns [`Error::InvalidExtension`] for malformed constraints,
    /// [`Error::LimitExceeded`] past [`MAX_NAME_CONSTRAINTS`], or
    /// [`Error::UnsupportedKey`] for unsupported distance fields.
    #[inline]
    #[must_use = "the result must be handled"]
    pub fn parse(data: &'a [u8]) -> Result<Self, Error> {
        let mut reader = Reader::new(data);
        let sequence = read_tlv(&mut reader)?;
        if !reader.is_empty() {
            return Err(Error::InvalidExtension);
        }
        require_sequence(sequence)?;

        let mut constraints = Self {
            permitted: [GeneralName::placeholder(); MAX_NAME_CONSTRAINTS],
            permitted_len: 0,
            excluded: [GeneralName::placeholder(); MAX_NAME_CONSTRAINTS],
            excluded_len: 0,
        };
        let mut cursor = DerCursor::new(sequence.value());
        while !cursor.is_empty() {
            let field = cursor.read_tlv()?;
            let tag = field.tag();
            if !tag.is_constructed() || tag.class() != TagClass::ContextSpecific {
                return Err(Error::InvalidExtension);
            }
            match tag.number() {
                0 => parse_subtrees(
                    field.value(),
                    &mut constraints.permitted,
                    &mut constraints.permitted_len,
                )?,
                1 => parse_subtrees(
                    field.value(),
                    &mut constraints.excluded,
                    &mut constraints.excluded_len,
                )?,
                _ => return Err(Error::InvalidExtension),
            }
        }
        if constraints.permitted_len == 0 && constraints.excluded_len == 0 {
            return Err(Error::InvalidExtension);
        }

        Ok(constraints)
    }

    /// Returns permitted subtrees.
    #[inline]
    #[must_use]
    pub fn permitted(&self) -> &[GeneralName<'a>] {
        self.permitted.get(..self.permitted_len).unwrap_or(&[])
    }

    /// Returns excluded subtrees.
    #[inline]
    #[must_use]
    pub fn excluded(&self) -> &[GeneralName<'a>] {
        self.excluded.get(..self.excluded_len).unwrap_or(&[])
    }
}

/// Parsed `certificatePolicies` extension value.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
#[non_exhaustive]
pub struct CertificatePolicies<'a> {
    policies: [&'a [u8]; MAX_CERTIFICATE_POLICIES],
    qualifier_start: [usize; MAX_CERTIFICATE_POLICIES],
    qualifier_len: [usize; MAX_CERTIFICATE_POLICIES],
    qualifier_oids: [&'a [u8]; MAX_POLICY_QUALIFIERS],
    qualifier_values: [&'a [u8]; MAX_POLICY_QUALIFIERS],
    qualifier_count: usize,
    len: usize,
}

impl<'a> CertificatePolicies<'a> {
    /// Parses a `CertificatePolicies` `DER` value.
    ///
    /// # Errors
    ///
    /// Returns [`Error::InvalidExtension`] for malformed entries or
    /// [`Error::LimitExceeded`] past [`MAX_CERTIFICATE_POLICIES`].
    #[inline]
    #[must_use = "the result must be handled"]
    pub fn parse(data: &'a [u8]) -> Result<Self, Error> {
        let mut reader = Reader::new(data);
        let sequence = read_tlv(&mut reader)?;
        if !reader.is_empty() {
            return Err(Error::InvalidExtension);
        }
        require_sequence(sequence)?;

        let mut policies = [&[][..]; MAX_CERTIFICATE_POLICIES];
        let mut qualifier_start = [0_usize; MAX_CERTIFICATE_POLICIES];
        let mut qualifier_len = [0_usize; MAX_CERTIFICATE_POLICIES];
        let mut qualifier_oids = [&[][..]; MAX_POLICY_QUALIFIERS];
        let mut qualifier_values = [&[][..]; MAX_POLICY_QUALIFIERS];
        let mut qualifier_count = 0_usize;
        let mut len = 0_usize;
        let mut cursor = DerCursor::new(sequence.value());
        while !cursor.is_empty() {
            let policy = cursor.read_tlv()?;
            require_sequence(policy)?;
            let mut content = Reader::new(policy.value());
            let oid = read_tlv(&mut content)?;
            require_universal(oid, 6, false)?;
            if oid.value().is_empty() {
                return Err(Error::InvalidExtension);
            }
            let start = qualifier_count;
            if !content.is_empty() {
                let qualifiers = read_tlv(&mut content)?;
                require_sequence(qualifiers)?;
                if !content.is_empty() {
                    return Err(Error::InvalidExtension);
                }
                let mut list = Reader::new(qualifiers.value());
                while !list.is_empty() {
                    let qualifier = read_tlv(&mut list)?;
                    require_sequence(qualifier)?;
                    let mut fields = Reader::new(qualifier.value());
                    let qualifier_oid = read_tlv(&mut fields)?;
                    require_universal(qualifier_oid, 6, false)?;
                    if qualifier_oid.value().is_empty() {
                        return Err(Error::InvalidExtension);
                    }
                    let qualifier_value = read_tlv(&mut fields)?;
                    if !fields.is_empty() {
                        return Err(Error::InvalidExtension);
                    }
                    let slot = qualifier_oids
                        .get_mut(qualifier_count)
                        .ok_or(Error::LimitExceeded)?;
                    *slot = qualifier_oid.value();
                    let value_slot = qualifier_values
                        .get_mut(qualifier_count)
                        .ok_or(Error::LimitExceeded)?;
                    *value_slot = qualifier_value.value();
                    qualifier_count = qualifier_count
                        .checked_add(1)
                        .ok_or(Error::LengthOverflow)?;
                }
            }
            let slot_index = len;
            let policy_slot = policies.get_mut(slot_index).ok_or(Error::LimitExceeded)?;
            *policy_slot = oid.value();
            let start_slot = qualifier_start
                .get_mut(slot_index)
                .ok_or(Error::LimitExceeded)?;
            *start_slot = start;
            let len_slot = qualifier_len
                .get_mut(slot_index)
                .ok_or(Error::LimitExceeded)?;
            *len_slot = qualifier_count.saturating_sub(start);
            len = len.checked_add(1).ok_or(Error::LengthOverflow)?;
        }
        if len == 0 {
            return Err(Error::InvalidExtension);
        }

        Ok(Self {
            policies,
            qualifier_start,
            qualifier_len,
            qualifier_oids,
            qualifier_values,
            qualifier_count,
            len,
        })
    }

    /// Returns the policy OIDs.
    #[inline]
    #[must_use]
    pub fn policies(&self) -> &[&'a [u8]] {
        self.policies.get(..self.len).unwrap_or(&[])
    }

    /// Returns the number of qualifiers attached to one policy.
    #[inline]
    #[must_use]
    pub fn qualifier_count_for(&self, index: usize) -> usize {
        self.qualifier_len.get(index).copied().unwrap_or(0)
    }

    /// Returns one policy qualifier's OID and value content.
    #[inline]
    #[must_use]
    pub fn qualifier(&self, index: usize, qualifier: usize) -> Option<(&'a [u8], &'a [u8])> {
        let start = self.qualifier_start.get(index).copied()?;
        let length = self.qualifier_len.get(index).copied()?;
        if qualifier >= length {
            return None;
        }
        let slot = start.checked_add(qualifier)?;
        let oid = self.qualifier_oids.get(slot).copied()?;
        let value = self.qualifier_values.get(slot).copied()?;
        Some((oid, value))
    }

    /// Returns the total number of policy qualifiers.
    #[inline]
    #[must_use]
    pub const fn total_qualifiers(&self) -> usize {
        self.qualifier_count
    }

    /// Returns `true` when `anyPolicy` is present.
    #[inline]
    #[must_use]
    pub fn has_any_policy(&self) -> bool {
        self.policies().contains(&super::oid::ANY_POLICY)
    }

    /// Returns the number of policies.
    #[inline]
    #[must_use]
    pub const fn len(&self) -> usize {
        self.len
    }

    /// Returns `true` when no policies are present.
    #[inline]
    #[must_use]
    pub const fn is_empty(&self) -> bool {
        self.len == 0
    }
}

/// Parsed `policyConstraints` extension value.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
#[non_exhaustive]
pub struct PolicyConstraints {
    require_explicit_policy: Option<u32>,
    inhibit_policy_mapping: Option<u32>,
}

impl PolicyConstraints {
    /// Parses a `PolicyConstraints` `DER` value.
    ///
    /// # Errors
    ///
    /// Returns [`Error::InvalidExtension`] for malformed fields.
    #[inline]
    #[must_use = "the result must be handled"]
    pub fn parse(data: &[u8]) -> Result<Self, Error> {
        let mut reader = Reader::new(data);
        let sequence = read_tlv(&mut reader)?;
        if !reader.is_empty() {
            return Err(Error::InvalidExtension);
        }
        require_sequence(sequence)?;

        let mut constraints = Self {
            require_explicit_policy: None,
            inhibit_policy_mapping: None,
        };
        let mut cursor = DerCursor::new(sequence.value());
        while !cursor.is_empty() {
            let field = cursor.read_tlv()?;
            let tag = field.tag();
            if tag.class() != TagClass::ContextSpecific || tag.is_constructed() {
                return Err(Error::InvalidExtension);
            }
            let value = parse_nonnegative_bytes(field.value())?;
            match tag.number() {
                0 if constraints.require_explicit_policy.is_none() => {
                    constraints.require_explicit_policy = Some(value);
                }
                1 if constraints.inhibit_policy_mapping.is_none() => {
                    constraints.inhibit_policy_mapping = Some(value);
                }
                _ => return Err(Error::InvalidExtension),
            }
        }
        if constraints.require_explicit_policy.is_none()
            && constraints.inhibit_policy_mapping.is_none()
        {
            return Err(Error::InvalidExtension);
        }

        Ok(constraints)
    }

    /// Returns `requireExplicitPolicy` when present.
    #[inline]
    #[must_use]
    pub const fn require_explicit_policy(&self) -> Option<u32> {
        self.require_explicit_policy
    }

    /// Returns `inhibitPolicyMapping` when present.
    #[inline]
    #[must_use]
    pub const fn inhibit_policy_mapping(&self) -> Option<u32> {
        self.inhibit_policy_mapping
    }
}

/// One `policyMappings` entry.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
#[non_exhaustive]
pub struct PolicyMapping<'a> {
    issuer: &'a [u8],
    subject: &'a [u8],
}

impl<'a> PolicyMapping<'a> {
    /// Returns the issuer domain policy OID.
    #[inline]
    #[must_use]
    pub const fn issuer(&self) -> &'a [u8] {
        self.issuer
    }

    /// Returns the subject domain policy OID.
    #[inline]
    #[must_use]
    pub const fn subject(&self) -> &'a [u8] {
        self.subject
    }
}

/// Parsed `policyMappings` extension value.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
#[non_exhaustive]
pub struct PolicyMappings<'a> {
    mappings: [Option<PolicyMapping<'a>>; MAX_POLICY_MAPPINGS],
    len: usize,
}

impl<'a> PolicyMappings<'a> {
    /// Parses a `PolicyMappings` `DER` value.
    ///
    /// # Errors
    ///
    /// Returns [`Error::InvalidExtension`] for malformed mappings or
    /// [`Error::LimitExceeded`] past [`MAX_POLICY_MAPPINGS`].
    #[inline]
    #[must_use = "the result must be handled"]
    pub fn parse(data: &'a [u8]) -> Result<Self, Error> {
        let mut reader = Reader::new(data);
        let sequence = read_tlv(&mut reader)?;
        if !reader.is_empty() {
            return Err(Error::InvalidExtension);
        }
        require_sequence(sequence)?;

        let mut mappings = [None; MAX_POLICY_MAPPINGS];
        let mut len = 0_usize;
        let mut cursor = DerCursor::new(sequence.value());
        while !cursor.is_empty() {
            let mapping = cursor.read_tlv()?;
            require_sequence(mapping)?;
            let mut content = Reader::new(mapping.value());
            let issuer = read_tlv(&mut content)?;
            let subject = read_tlv(&mut content)?;
            require_universal(issuer, 6, false)?;
            require_universal(subject, 6, false)?;
            if issuer.value().is_empty() || subject.value().is_empty() || !content.is_empty() {
                return Err(Error::InvalidExtension);
            }
            let slot = mappings.get_mut(len).ok_or(Error::LimitExceeded)?;
            *slot = Some(PolicyMapping {
                issuer: issuer.value(),
                subject: subject.value(),
            });
            len = len.checked_add(1).ok_or(Error::LengthOverflow)?;
        }
        if len == 0 {
            return Err(Error::InvalidExtension);
        }
        Ok(Self { mappings, len })
    }

    /// Returns the parsed mappings.
    #[inline]
    #[must_use]
    pub fn mappings(&self) -> &[Option<PolicyMapping<'a>>] {
        self.mappings.get(..self.len).unwrap_or(&[])
    }

    /// Returns the number of mappings.
    #[inline]
    #[must_use]
    pub const fn len(&self) -> usize {
        self.len
    }

    /// Returns `true` when no mappings are present.
    #[inline]
    #[must_use]
    pub const fn is_empty(&self) -> bool {
        self.len == 0
    }
}

/// Parses an `inhibitAnyPolicy` `DER` value.
///
/// # Errors
///
/// Returns [`Error::InvalidExtension`] for malformed values.
#[inline]
#[must_use = "the result must be handled"]
pub fn parse_inhibit_any_policy(data: &[u8]) -> Result<u32, Error> {
    let mut reader = Reader::new(data);
    let integer = read_tlv(&mut reader)?;
    if !reader.is_empty() {
        return Err(Error::InvalidExtension);
    }
    parse_nonnegative_u32(integer)
}

fn parse_nonnegative_bytes(value: &[u8]) -> Result<u32, Error> {
    if value.is_empty() || value.first().is_some_and(|byte| byte & 0x80 != 0) {
        return Err(Error::InvalidExtension);
    }
    let mut result = 0_u32;
    for &byte in value {
        result = result
            .checked_mul(256)
            .and_then(|result| result.checked_add(u32::from(byte)))
            .ok_or(Error::InvalidExtension)?;
    }
    Ok(result)
}

/// One signed certificate timestamp.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
#[non_exhaustive]
pub struct Sct<'a> {
    version: u8,
    log_id: &'a [u8],
    timestamp: u64,
    extensions: &'a [u8],
    hash_algorithm: u8,
    signature_algorithm: u8,
    signature: &'a [u8],
}

impl<'a> Sct<'a> {
    /// Returns the SCT version.
    #[inline]
    #[must_use]
    pub const fn version(&self) -> u8 {
        self.version
    }

    /// Returns the 32-byte log ID.
    #[inline]
    #[must_use]
    pub const fn log_id(&self) -> &'a [u8] {
        self.log_id
    }

    /// Returns the millisecond timestamp.
    #[inline]
    #[must_use]
    pub const fn timestamp(&self) -> u64 {
        self.timestamp
    }

    /// Returns the raw extensions.
    #[inline]
    #[must_use]
    pub const fn extensions(&self) -> &'a [u8] {
        self.extensions
    }

    /// Returns the signature hash algorithm.
    #[inline]
    #[must_use]
    pub const fn hash_algorithm(&self) -> u8 {
        self.hash_algorithm
    }

    /// Returns the signature algorithm.
    #[inline]
    #[must_use]
    pub const fn signature_algorithm(&self) -> u8 {
        self.signature_algorithm
    }

    /// Returns the signature bytes.
    #[inline]
    #[must_use]
    pub const fn signature(&self) -> &'a [u8] {
        self.signature
    }
}

/// Parsed `SignedCertificateTimestampList`.
#[derive(Debug, Clone)]
#[non_exhaustive]
pub struct SctList<'a> {
    reader: Reader<'a>,
    count: usize,
}

impl<'a> SctList<'a> {
    /// Parses the TLS-encoded SCT list extension value.
    ///
    /// # Errors
    ///
    /// Returns [`Error::InvalidExtension`] for malformed framing.
    #[inline]
    #[must_use = "the result must be handled"]
    pub fn parse(data: &'a [u8]) -> Result<Self, Error> {
        let data = if data.first() == Some(&0x04) {
            let mut outer = Reader::new(data);
            let value = read_tlv(&mut outer)?;
            if !outer.is_empty()
                || !value.tag().is_universal()
                || value.tag().number() != 4
                || value.tag().is_constructed()
            {
                return Err(Error::InvalidExtension);
            }
            value.value()
        } else {
            data
        };
        let mut reader = Reader::new(data);
        let total = usize::from(reader.read_u16_be()?);
        let list = reader.read_bytes(total)?;
        if !reader.is_empty() {
            return Err(Error::InvalidExtension);
        }
        Ok(Self {
            reader: Reader::new(list),
            count: 0,
        })
    }

    /// Returns the next SCT, or `None` when exhausted.
    ///
    /// # Errors
    ///
    /// Returns [`Error::InvalidExtension`] for malformed SCTs or
    /// [`Error::LimitExceeded`] past [`MAX_SCTS`].
    #[inline]
    #[must_use = "the result must be handled"]
    pub fn next_sct(&mut self) -> Result<Option<Sct<'a>>, Error> {
        if self.reader.is_empty() {
            return Ok(None);
        }
        if self.count >= MAX_SCTS {
            return Err(Error::LimitExceeded);
        }
        let length = usize::from(self.reader.read_u16_be()?);
        let data = self.reader.read_bytes(length)?;
        let mut content = Reader::new(data);
        let version = content.read_u8()?;
        let log_id = content.read_bytes(32)?;
        let timestamp = content.read_u64_be()?;
        let extensions_length = usize::from(content.read_u16_be()?);
        let extensions = content.read_bytes(extensions_length)?;
        let hash_algorithm = content.read_u8()?;
        let signature_algorithm = content.read_u8()?;
        let signature_length = usize::from(content.read_u16_be()?);
        let signature = content.read_bytes(signature_length)?;
        if !content.is_empty() {
            return Err(Error::InvalidExtension);
        }
        self.count = self.count.checked_add(1).ok_or(Error::LengthOverflow)?;
        Ok(Some(Sct {
            version,
            log_id,
            timestamp,
            extensions,
            hash_algorithm,
            signature_algorithm,
            signature,
        }))
    }

    /// Returns the number of SCTs yielded so far.
    #[inline]
    #[must_use]
    pub const fn count(&self) -> usize {
        self.count
    }

    /// Returns `true` when no SCTs remain.
    #[inline]
    #[must_use]
    pub const fn is_empty(&self) -> bool {
        self.reader.is_empty()
    }
}

/// One `AccessDescription` from `authorityInfoAccess`.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
#[non_exhaustive]
pub struct AccessDescription<'a> {
    method: &'a [u8],
    location: GeneralName<'a>,
}

impl<'a> AccessDescription<'a> {
    /// Returns the access-method OID content bytes.
    #[inline]
    #[must_use]
    pub const fn method(&self) -> &'a [u8] {
        self.method
    }

    /// Returns the access location.
    #[inline]
    #[must_use]
    pub const fn location(&self) -> GeneralName<'a> {
        self.location
    }
}

/// Parsed `authorityInfoAccess` extension value.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
#[non_exhaustive]
pub struct AuthorityInfoAccess<'a> {
    entries: [Option<AccessDescription<'a>>; MAX_AIA_ENTRIES],
    len: usize,
}

impl<'a> AuthorityInfoAccess<'a> {
    /// Parses an `AuthorityInfoAccess` `DER` value.
    ///
    /// # Errors
    ///
    /// Returns [`Error::InvalidExtension`] for malformed entries or
    /// [`Error::LimitExceeded`] past [`MAX_AIA_ENTRIES`].
    #[inline]
    #[must_use = "the result must be handled"]
    pub fn parse(data: &'a [u8]) -> Result<Self, Error> {
        let mut reader = Reader::new(data);
        let sequence = read_tlv(&mut reader)?;
        if !reader.is_empty() {
            return Err(Error::InvalidExtension);
        }
        require_sequence(sequence)?;

        let mut entries = [None; MAX_AIA_ENTRIES];
        let mut len = 0_usize;
        let mut cursor = DerCursor::new(sequence.value());
        while !cursor.is_empty() {
            let description = cursor.read_tlv()?;
            require_sequence(description)?;
            let mut content = DerCursor::new(description.value());
            let method = content.read_tlv()?;
            require_universal(method, 6, false)?;
            if method.value().is_empty() {
                return Err(Error::InvalidExtension);
            }
            let location = GeneralName::parse(content.read_tlv()?)?;
            if !content.is_empty() {
                return Err(Error::InvalidExtension);
            }
            let slot = entries.get_mut(len).ok_or(Error::LimitExceeded)?;
            *slot = Some(AccessDescription {
                method: method.value(),
                location,
            });
            len = len.checked_add(1).ok_or(Error::LengthOverflow)?;
        }
        if len == 0 {
            return Err(Error::InvalidExtension);
        }

        Ok(Self { entries, len })
    }

    /// Returns the access descriptions.
    #[inline]
    #[must_use]
    pub fn entries(&self) -> &[Option<AccessDescription<'a>>] {
        self.entries.get(..self.len).unwrap_or(&[])
    }
}

/// Parsed `cRLDistributionPoints` extension value.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
#[non_exhaustive]
pub struct CrlDistributionPoints<'a> {
    names: [GeneralName<'a>; MAX_CRL_DISTRIBUTION_POINTS],
    len: usize,
}

impl<'a> CrlDistributionPoints<'a> {
    /// Parses a `CRLDistributionPoints` `DER` value.
    ///
    /// Full-name general names are retained; relative names are ignored.
    ///
    /// # Errors
    ///
    /// Returns [`Error::InvalidExtension`] for malformed entries or
    /// [`Error::LimitExceeded`] past [`MAX_CRL_DISTRIBUTION_POINTS`].
    #[inline]
    #[must_use = "the result must be handled"]
    pub fn parse(data: &'a [u8]) -> Result<Self, Error> {
        let mut reader = Reader::new(data);
        let sequence = read_tlv(&mut reader)?;
        if !reader.is_empty() {
            return Err(Error::InvalidExtension);
        }
        require_sequence(sequence)?;

        let mut names = [GeneralName::placeholder(); MAX_CRL_DISTRIBUTION_POINTS];
        let mut len = 0_usize;
        let mut cursor = DerCursor::new(sequence.value());
        while !cursor.is_empty() {
            let point = cursor.read_tlv()?;
            require_sequence(point)?;
            let mut content = DerCursor::new(point.value());
            while !content.is_empty() {
                let field = content.read_tlv()?;
                let tag = field.tag();
                if tag.class() != TagClass::ContextSpecific || !tag.is_constructed() {
                    continue;
                }
                if tag.number() != 0 {
                    continue;
                }
                let mut name_reader = Reader::new(field.value());
                let name = read_tlv(&mut name_reader)?;
                if !name_reader.is_empty() {
                    return Err(Error::InvalidExtension);
                }
                let name_tag = name.tag();
                if name_tag.class() != TagClass::ContextSpecific || !name_tag.is_constructed() {
                    return Err(Error::InvalidExtension);
                }
                if name_tag.number() != 0 {
                    continue;
                }
                let mut general_names = DerCursor::new(name.value());
                while !general_names.is_empty() {
                    let general = GeneralName::parse(general_names.read_tlv()?)?;
                    let slot = names.get_mut(len).ok_or(Error::LimitExceeded)?;
                    *slot = general;
                    len = len.checked_add(1).ok_or(Error::LengthOverflow)?;
                }
            }
        }
        if len == 0 {
            return Err(Error::InvalidExtension);
        }

        Ok(Self { names, len })
    }

    /// Returns full-name distribution points.
    #[inline]
    #[must_use]
    pub fn names(&self) -> &[GeneralName<'a>] {
        self.names.get(..self.len).unwrap_or(&[])
    }
}

fn parse_constraint_name(tlv: Tlv<'_>) -> Result<GeneralName<'_>, Error> {
    if tlv.tag().class() == TagClass::ContextSpecific
        && tlv.tag().number() == 7
        && !tlv.tag().is_constructed()
        && matches!(tlv.value().len(), 8 | 32)
    {
        return Ok(GeneralName {
            kind: GeneralNameKind::IpAddress,
            value: tlv.value(),
        });
    }
    GeneralName::parse(tlv)
}

fn parse_subtrees<'a>(
    data: &'a [u8],
    output: &mut [GeneralName<'a>; MAX_NAME_CONSTRAINTS],
    length: &mut usize,
) -> Result<(), Error> {
    let mut cursor = DerCursor::new(data);
    while !cursor.is_empty() {
        let subtree = cursor.read_tlv()?;
        require_sequence(subtree)?;
        let mut content = DerCursor::new(subtree.value());
        let base = parse_constraint_name(content.read_tlv()?)?;
        while !content.is_empty() {
            let distance = content.read_tlv()?;
            let tag = distance.tag();
            if !tag.is_constructed() || tag.class() != TagClass::ContextSpecific {
                return Err(Error::InvalidExtension);
            }
            match tag.number() {
                0 => {
                    let mut value_reader = Reader::new(distance.value());
                    let integer = read_tlv(&mut value_reader)?;
                    if !value_reader.is_empty() || parse_nonnegative_u32(integer)? != 0 {
                        return Err(Error::UnsupportedKey);
                    }
                }
                1 => return Err(Error::UnsupportedKey),
                _ => return Err(Error::InvalidExtension),
            }
        }
        let slot = output.get_mut(*length).ok_or(Error::LimitExceeded)?;
        *slot = base;
        *length = length.checked_add(1).ok_or(Error::LengthOverflow)?;
    }
    Ok(())
}

const fn require_sequence(tlv: Tlv<'_>) -> Result<(), Error> {
    require_universal(tlv, 16, true)
}

const fn require_universal(tlv: Tlv<'_>, number: u32, constructed: bool) -> Result<(), Error> {
    let tag = tlv.tag();
    if !tag.is_universal() || tag.number() != number || tag.is_constructed() != constructed {
        return Err(Error::InvalidExtension);
    }

    Ok(())
}

const fn is_universal(tlv: Tlv<'_>, number: u32, constructed: bool) -> bool {
    let tag = tlv.tag();
    tag.is_universal() && tag.number() == number && tag.is_constructed() == constructed
}

const fn parse_boolean(tlv: Tlv<'_>) -> Result<bool, Error> {
    let value = tlv.value();
    if value.len() != 1 {
        return Err(Error::InvalidExtension);
    }
    match value.first().copied() {
        Some(0x00) => Ok(false),
        Some(0xff) => Ok(true),
        _ => Err(Error::InvalidExtension),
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

    use super::{
        AuthorityInfoAccess, BasicConstraints, CertificatePolicies, CrlDistributionPoints,
        ExtendedKeyUsage, Extensions, GeneralNameKind, KeyUsage, NameConstraints,
        PolicyConstraints, PolicyMappings, SubjectAltName, parse_inhibit_any_policy,
    };
    use crate::bytes::Reader;
    use crate::error::Error;
    use crate::limits::MAX_SUBJECT_ALT_NAMES;
    use crate::x509::der::read_tlv;
    use crate::x509::oid;
    use crate::x509::testutil::{
        bit_string, boolean, concat, context, integer, octet_string, oid as oid_tlv, seq, tlv, utf8,
    };
    use std::vec::Vec;

    fn extension(oid_value: &[u8], critical: Option<bool>, value: &[u8]) -> Vec<u8> {
        let mut content = oid_tlv(oid_value);
        if let Some(critical) = critical {
            content.extend_from_slice(&boolean(critical));
        }
        content.extend_from_slice(&octet_string(value));
        seq(&content)
    }

    fn parse_extensions(data: &[u8]) -> Result<Extensions<'_>, Error> {
        let mut reader = Reader::new(data);
        let tlv = read_tlv(&mut reader)?;
        Extensions::parse(tlv)
    }

    fn san_value() -> Vec<u8> {
        seq(&concat(&[
            context(2, false, b"example.com"),
            context(7, false, &[192, 0, 2, 1]),
            context(6, false, b"https://example.com"),
            context(1, false, b"admin@example.com"),
        ]))
    }

    #[test]
    fn iterates_extensions_and_critical_flags() {
        let san = san_value();
        let data = seq(&concat(&[
            extension(oid::SUBJECT_ALT_NAME, Some(true), &san),
            extension(oid::BASIC_CONSTRAINTS, None, b""),
        ]));
        let mut extensions = parse_extensions(&data).expect("valid extensions");

        let alt_name = extensions
            .next_extension()
            .expect("extension parse")
            .expect("first extension");
        assert_eq!(alt_name.oid(), oid::SUBJECT_ALT_NAME);
        assert!(alt_name.is_critical());
        assert_eq!(alt_name.value(), &san);

        let constraints = extensions
            .next_extension()
            .expect("extension parse")
            .expect("second extension");
        assert_eq!(constraints.oid(), oid::BASIC_CONSTRAINTS);
        assert!(!constraints.is_critical());
        assert_eq!(constraints.value(), &[]);

        assert_eq!(extensions.next_extension(), Ok(None));
        assert_eq!(extensions.count(), 2);
        assert!(extensions.is_empty());
    }

    #[test]
    fn parses_subject_alt_names() {
        let value = san_value();
        let san = SubjectAltName::parse(&value).expect("valid san");

        assert_eq!(san.len(), 4);
        assert_eq!(san.names()[0].kind(), GeneralNameKind::Dns);
        assert_eq!(san.names()[0].value(), b"example.com");
        assert_eq!(san.names()[1].kind(), GeneralNameKind::IpAddress);
        assert_eq!(san.names()[1].value(), &[192, 0, 2, 1]);
        assert_eq!(san.names()[2].kind(), GeneralNameKind::Uri);
        assert_eq!(san.names()[2].value(), b"https://example.com");
        assert_eq!(san.names()[3].kind(), GeneralNameKind::Email);
        assert_eq!(san.names()[3].value(), b"admin@example.com");
    }

    #[test]
    fn parses_directory_name_and_registered_id() {
        let value = seq(&concat(&[
            context(4, true, &[]),
            context(8, false, oid::COMMON_NAME),
        ]));
        let san = SubjectAltName::parse(&value).expect("valid san");

        assert_eq!(san.names()[0].kind(), GeneralNameKind::DirectoryName);
        assert_eq!(san.names()[1].kind(), GeneralNameKind::RegisteredId);
        assert_eq!(san.names()[1].value(), oid::COMMON_NAME);
    }

    #[test]
    fn rejects_invalid_extension_structures() {
        let bad_boolean = seq(&concat(&[
            oid_tlv(oid::BASIC_CONSTRAINTS),
            tlv(0x01, &[0x01]),
            octet_string(&[]),
        ]));
        let data = seq(&bad_boolean);
        let mut extensions = parse_extensions(&data).expect("outer sequence");
        assert_eq!(extensions.next_extension(), Err(Error::InvalidExtension));

        let missing_value = seq(&oid_tlv(oid::BASIC_CONSTRAINTS));
        let data = seq(&missing_value);
        let mut extensions = parse_extensions(&data).expect("outer sequence");
        assert_eq!(extensions.next_extension(), Err(Error::Truncated));

        let extra_field = seq(&concat(&[
            oid_tlv(oid::BASIC_CONSTRAINTS),
            octet_string(&[]),
            tlv(0x05, &[]),
        ]));
        let data = seq(&extra_field);
        let mut extensions = parse_extensions(&data).expect("outer sequence");
        assert_eq!(extensions.next_extension(), Err(Error::InvalidExtension));
    }

    #[test]
    fn rejects_invalid_subject_alt_names() {
        assert_eq!(
            SubjectAltName::parse(&seq(&[])),
            Err(Error::InvalidExtension)
        );

        let bad_ip = seq(&context(7, false, &[192, 0, 2]));
        assert_eq!(SubjectAltName::parse(&bad_ip), Err(Error::InvalidExtension));

        let non_ascii = seq(&context(2, false, &[0xff]));
        assert_eq!(
            SubjectAltName::parse(&non_ascii),
            Err(Error::InvalidExtension)
        );

        let unknown = seq(&context(9, false, b"x"));
        assert_eq!(
            SubjectAltName::parse(&unknown),
            Err(Error::InvalidExtension)
        );

        let universal = seq(&tlv(0x0c, b"example.com"));
        assert_eq!(
            SubjectAltName::parse(&universal),
            Err(Error::InvalidExtension)
        );
    }

    #[test]
    fn parses_basic_constraints() {
        let empty = seq(&[]);
        let constraints = BasicConstraints::parse(&empty).expect("empty");
        assert!(!constraints.is_ca());
        assert_eq!(constraints.path_length(), None);

        let ca = seq(&boolean(true));
        let constraints = BasicConstraints::parse(&ca).expect("ca");
        assert!(constraints.is_ca());
        assert_eq!(constraints.path_length(), None);

        let with_path = seq(&concat(&[boolean(true), integer(&[2])]));
        let constraints = BasicConstraints::parse(&with_path).expect("path");
        assert!(constraints.is_ca());
        assert_eq!(constraints.path_length(), Some(2));

        assert_eq!(
            BasicConstraints::parse(&seq(&integer(&[1]))),
            Err(Error::InvalidExtension)
        );
        assert_eq!(
            BasicConstraints::parse(&seq(&concat(&[boolean(true), integer(&[0x80])]))),
            Err(Error::InvalidExtension)
        );
    }

    #[test]
    fn parses_key_usage_bits() {
        let value = bit_string(5, &[0xa0]);
        let usage = KeyUsage::parse(&value).expect("key usage");
        assert!(usage.digital_signature());
        assert!(usage.key_encipherment());
        assert!(!usage.key_agreement());
        assert!(!usage.key_cert_sign());

        let value = bit_string(2, &[0x0c]);
        let usage = KeyUsage::parse(&value).expect("key usage");
        assert!(usage.key_agreement());
        assert!(usage.key_cert_sign());
        assert!(!usage.digital_signature());

        assert_eq!(
            KeyUsage::parse(&tlv(0x03, &[])),
            Err(Error::InvalidExtension)
        );
        assert_eq!(
            KeyUsage::parse(&bit_string(8, &[0x80])),
            Err(Error::InvalidExtension)
        );
    }

    #[test]
    fn parses_extended_key_usage() {
        let value = seq(&concat(&[
            oid_tlv(oid::SERVER_AUTH),
            oid_tlv(oid::OCSP_SIGNING),
            oid_tlv(oid::ANY_EXTENDED_KEY_USAGE),
        ]));
        let usage = ExtendedKeyUsage::parse(&value).expect("eku");
        assert_eq!(usage.len(), 3);
        assert!(usage.server_auth());
        assert!(usage.ocsp_signing());
        assert!(usage.any());
        assert!(!usage.is_empty());

        let value = seq(&oid_tlv(oid::COMMON_NAME));
        let usage = ExtendedKeyUsage::parse(&value).expect("unknown eku");
        assert_eq!(usage.len(), 1);
        assert!(!usage.server_auth());
        assert!(!usage.client_auth());
        assert!(!usage.ocsp_signing());
        assert!(!usage.any());

        let client_value = seq(&oid_tlv(oid::CLIENT_AUTH));
        let client = ExtendedKeyUsage::parse(&client_value).expect("client eku");
        assert!(client.client_auth());
        assert!(!client.server_auth());

        assert_eq!(
            ExtendedKeyUsage::parse(&seq(&[])),
            Err(Error::InvalidExtension)
        );
    }

    #[test]
    fn parses_aia_and_crl_distribution_points() {
        let ocsp = seq(&concat(&[
            oid_tlv(oid::ID_AD_OCSP),
            context(6, false, b"http://ocsp.example/"),
        ]));
        let issuers = seq(&concat(&[
            oid_tlv(oid::ID_AD_CA_ISSUERS),
            context(6, false, b"http://ca.example/ca.der"),
        ]));
        let aia_value = seq(&concat(&[ocsp, issuers]));
        let aia = AuthorityInfoAccess::parse(&aia_value).expect("aia");
        assert_eq!(aia.entries().len(), 2);
        let first = aia.entries()[0].expect("entry");
        assert_eq!(first.method(), oid::ID_AD_OCSP);
        assert_eq!(first.location().kind(), GeneralNameKind::Uri);
        assert_eq!(first.location().value(), b"http://ocsp.example/");

        let full_name = context(0, true, &context(6, false, b"http://crl.example/ca.crl"));
        let point = seq(&context(0, true, &full_name));
        let points_value = seq(&point);
        let points = CrlDistributionPoints::parse(&points_value).expect("crldp");
        assert_eq!(points.names().len(), 1);
        assert_eq!(points.names()[0].kind(), GeneralNameKind::Uri);
        assert_eq!(points.names()[0].value(), b"http://crl.example/ca.crl");
    }

    #[test]
    fn parses_certificate_policies_and_constraints() {
        let qualifier = seq(&concat(&[oid_tlv(oid::ORGANIZATION_NAME), utf8("cps")]));
        let policies = seq(&concat(&[
            seq(&oid_tlv(oid::ANY_POLICY)),
            seq(&concat(&[oid_tlv(oid::COMMON_NAME), seq(&qualifier)])),
        ]));
        let parsed = CertificatePolicies::parse(&policies).expect("policies");
        assert_eq!(parsed.len(), 2);
        assert!(parsed.has_any_policy());
        assert_eq!(parsed.policies()[1], oid::COMMON_NAME);
        assert_eq!(parsed.qualifier_count_for(1), 1);
        assert_eq!(parsed.total_qualifiers(), 1);
        assert_eq!(
            parsed.qualifier(1, 0),
            Some((oid::ORGANIZATION_NAME, b"cps".as_slice()))
        );

        let constraints = seq(&concat(&[context(0, false, &[1]), context(1, false, &[2])]));
        let parsed = PolicyConstraints::parse(&constraints).expect("constraints");
        assert_eq!(parsed.require_explicit_policy(), Some(1));
        assert_eq!(parsed.inhibit_policy_mapping(), Some(2));

        let mappings = seq(&concat(&[seq(&concat(&[
            oid_tlv(oid::COMMON_NAME),
            oid_tlv(oid::ORGANIZATION_NAME),
        ]))]));
        let parsed = PolicyMappings::parse(&mappings).expect("mappings");
        assert_eq!(parsed.len(), 1);
        let mapping = parsed.mappings().first().and_then(|entry| *entry);
        assert_eq!(mapping.map(|entry| entry.issuer()), Some(oid::COMMON_NAME));
        assert_eq!(
            mapping.map(|entry| entry.subject()),
            Some(oid::ORGANIZATION_NAME)
        );
        assert_eq!(parse_inhibit_any_policy(&integer(&[3])), Ok(3));
    }

    #[test]
    fn parses_sct_list() {
        let mut sct = Vec::new();
        sct.push(0);
        sct.extend_from_slice(&[0x11; 32]);
        sct.extend_from_slice(&0x0102_0304_0506_0708_u64.to_be_bytes());
        sct.extend_from_slice(&0_u16.to_be_bytes());
        sct.push(4);
        sct.push(3);
        sct.extend_from_slice(&2_u16.to_be_bytes());
        sct.extend_from_slice(&[0xaa, 0xbb]);

        let mut data = Vec::new();
        data.extend_from_slice(&u16::try_from(sct.len()).expect("sct length").to_be_bytes());
        data.extend_from_slice(&sct);
        let mut encoded = Vec::new();
        encoded.extend_from_slice(
            &u16::try_from(data.len())
                .expect("list length")
                .to_be_bytes(),
        );
        encoded.extend_from_slice(&data);

        let mut list = super::SctList::parse(&encoded).expect("sct list");
        let entry = list.next_sct().expect("parse").expect("sct");
        assert_eq!(entry.version(), 0);
        assert_eq!(entry.log_id(), &[0x11; 32]);
        assert_eq!(entry.timestamp(), 0x0102_0304_0506_0708);
        assert_eq!(entry.signature(), &[0xaa, 0xbb]);
        assert_eq!(list.next_sct(), Ok(None));
        assert_eq!(list.count(), 1);

        let wrapped = octet_string(&encoded);
        let mut list = super::SctList::parse(&wrapped).expect("wrapped sct list");
        let entry = list.next_sct().expect("parse").expect("sct");
        assert_eq!(entry.log_id(), &[0x11; 32]);
        assert_eq!(list.next_sct(), Ok(None));
    }

    #[test]
    fn parses_name_constraints() {
        let permitted_subtree = seq(&context(2, false, b".example.com"));
        let excluded_subtree = seq(&context(2, false, b"bad.example.net"));
        let value = seq(&concat(&[
            context(0, true, &permitted_subtree),
            context(1, true, &excluded_subtree),
        ]));

        let constraints = NameConstraints::parse(&value).expect("constraints");
        assert_eq!(constraints.permitted().len(), 1);
        assert_eq!(constraints.permitted()[0].kind(), GeneralNameKind::Dns);
        assert_eq!(constraints.permitted()[0].value(), b".example.com");
        assert_eq!(constraints.excluded().len(), 1);
        assert_eq!(constraints.excluded()[0].value(), b"bad.example.net");

        let ip_subtree = seq(&context(7, false, &[10, 0, 0, 0, 0xff, 0, 0, 0]));
        let ip_value = seq(&context(0, true, &ip_subtree));
        let ip = NameConstraints::parse(&ip_value).expect("ip constraints");
        assert_eq!(ip.permitted().len(), 1);
        assert_eq!(ip.permitted()[0].kind(), GeneralNameKind::IpAddress);
        assert_eq!(ip.permitted()[0].value().len(), 8);

        assert_eq!(
            NameConstraints::parse(&seq(&[])),
            Err(Error::InvalidExtension)
        );

        let maximum = seq(&concat(&[
            context(2, false, b"example.com"),
            context(1, true, &integer(&[1])),
        ]));
        let value = seq(&context(0, true, &maximum));
        assert_eq!(NameConstraints::parse(&value), Err(Error::UnsupportedKey));
    }

    #[test]
    fn enforces_subject_alt_name_cap() {
        let mut content = Vec::new();
        for _ in 0..=MAX_SUBJECT_ALT_NAMES {
            content.extend_from_slice(&context(2, false, b"a.example"));
        }
        let value = seq(&content);

        assert_eq!(SubjectAltName::parse(&value), Err(Error::LimitExceeded));
    }
}
