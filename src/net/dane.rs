//! TLSA/DANE authentication for TLS endpoints.
//!
//! The lookup queries `_{port}._tcp.{host}` with DNSSEC data, validates the
//! `TLSA` `RRset` through the local chain validator, and compares the
//! associations against the certificates captured by the TLS probe.

use std::fmt;
use std::net::SocketAddr;

use sk3w3r_core::crypto::sha256::sha256;
use sk3w3r_core::crypto::sha512::sha512;
use sk3w3r_core::wire::dns::{CLASS_IN, DnsMessage, TYPE_CNAME, TYPE_TLSA};
use sk3w3r_core::x509::cert::Certificate;

use crate::endpoint::Target;
use crate::net::dns_target::{DnsTargetError, fetch_message_with_flags};
use crate::net::dnssec::{self, DnssecStatus, DnssecValidation};
use crate::net::proxy::ProxyConfig;
use crate::net::stream::Deadline;
use crate::probe::CertificateSummary;

const MAX_TLSA_RECORDS: usize = 16;
const MAX_TLSA_DATA: usize = 4_096;
const MAX_CNAME_HOPS: usize = 8;
const MAX_RECORDS: usize = 64;
const MAX_CHAIN_CERTIFICATES: usize = 16;

/// Result of one TLSA/DANE evaluation.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
#[non_exhaustive]
pub enum DaneStatus {
    /// A TLSA association matched the certificate chain.
    Secure,
    /// TLSA records exist but none matched the certificate chain.
    Mismatch,
    /// The TLSA data is unsigned, or a PKIX-constrained record was not usable.
    Insecure,
    /// DNSSEC validation of the TLSA `RRset` failed.
    Bogus,
    /// No TLSA records are published for the owner.
    Absent,
    /// The TLSA record uses an unassigned usage, selector, or matching type.
    Unsupported,
    /// The DNSSEC chain could not be validated.
    Unchecked,
    /// The lookup itself failed.
    Error,
}

impl DaneStatus {
    /// Returns the stable label used in reports.
    #[inline]
    #[must_use]
    pub const fn as_str(self) -> &'static str {
        match self {
            Self::Secure => "secure",
            Self::Mismatch => "mismatch",
            Self::Insecure => "insecure",
            Self::Bogus => "bogus",
            Self::Absent => "absent",
            Self::Unsupported => "unsupported",
            Self::Unchecked => "unchecked",
            Self::Error => "error",
        }
    }
}

/// One parsed TLSA record.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct TlsaRecord {
    usage: u8,
    selector: u8,
    matching: u8,
    data: Vec<u8>,
}

impl TlsaRecord {
    fn parse(rdata: &[u8]) -> Option<Self> {
        let usage = *rdata.first()?;
        let selector = *rdata.get(1)?;
        let matching = *rdata.get(2)?;
        let data = rdata.get(3..)?;
        if data.is_empty() || data.len() > MAX_TLSA_DATA {
            return None;
        }
        Some(Self {
            usage,
            selector,
            matching,
            data: data.to_vec(),
        })
    }

    /// Returns the certificate usage field.
    #[inline]
    #[must_use]
    pub const fn usage(&self) -> u8 {
        self.usage
    }

    /// Returns the selector field.
    #[inline]
    #[must_use]
    pub const fn selector(&self) -> u8 {
        self.selector
    }

    /// Returns the matching-type field.
    #[inline]
    #[must_use]
    pub const fn matching(&self) -> u8 {
        self.matching
    }

    /// Returns the certificate-association data.
    #[inline]
    #[must_use]
    pub fn data(&self) -> &[u8] {
        &self.data
    }

    /// Returns the usage label.
    #[inline]
    #[must_use]
    pub const fn usage_name(&self) -> &'static str {
        match self.usage {
            0 => "PKIX-TA",
            1 => "PKIX-EE",
            2 => "DANE-TA",
            3 => "DANE-EE",
            _ => "unknown",
        }
    }

    /// Returns the selector label.
    #[inline]
    #[must_use]
    pub const fn selector_name(&self) -> &'static str {
        match self.selector {
            0 => "cert",
            1 => "spki",
            _ => "unknown",
        }
    }

    /// Returns the matching-type label.
    #[inline]
    #[must_use]
    pub const fn matching_name(&self) -> &'static str {
        match self.matching {
            0 => "exact",
            1 => "sha256",
            2 => "sha512",
            _ => "unknown",
        }
    }
}

/// One certificate presented for DANE matching.
#[derive(Debug, Clone, Copy)]
pub(crate) struct DaneCertificate<'a> {
    der: &'a [u8],
    ca: bool,
    path_valid: bool,
}

impl<'a> DaneCertificate<'a> {
    /// Creates one certificate view.
    #[inline]
    #[must_use]
    pub(crate) const fn new(der: &'a [u8], ca: bool, path_valid: bool) -> Self {
        Self {
            der,
            ca,
            path_valid,
        }
    }
}

/// Completed TLSA/DANE result for one target.
#[derive(Debug, Clone)]
#[non_exhaustive]
pub struct DaneOutcome {
    owner: String,
    status: DaneStatus,
    records: Vec<TlsaRecord>,
    validation: Option<DnssecValidation>,
    matched_record: Option<usize>,
    matched_certificate: Option<usize>,
    detail: String,
}

impl DaneOutcome {
    /// Returns the queried TLSA owner.
    #[inline]
    #[must_use]
    pub fn owner(&self) -> &str {
        &self.owner
    }

    /// Returns the evaluation status.
    #[inline]
    #[must_use]
    pub const fn status(&self) -> DaneStatus {
        self.status
    }

    /// Returns the TLSA records in the response.
    #[inline]
    #[must_use]
    pub fn records(&self) -> &[TlsaRecord] {
        &self.records
    }

    /// Returns the local DNSSEC validation result.
    #[inline]
    #[must_use]
    pub const fn validation(&self) -> Option<&DnssecValidation> {
        self.validation.as_ref()
    }

    /// Returns the matching TLSA record index.
    #[inline]
    #[must_use]
    pub const fn matched_record(&self) -> Option<usize> {
        self.matched_record
    }

    /// Returns the matching certificate index.
    #[inline]
    #[must_use]
    pub const fn matched_certificate(&self) -> Option<usize> {
        self.matched_certificate
    }

    /// Returns a short explanation.
    #[inline]
    #[must_use]
    pub fn detail(&self) -> &str {
        &self.detail
    }

    const fn error(owner: String, detail: String) -> Self {
        Self {
            owner,
            status: DaneStatus::Error,
            records: Vec::new(),
            validation: None,
            matched_record: None,
            matched_certificate: None,
            detail,
        }
    }
}

/// Runs one bounded TLSA lookup and evaluation.
///
/// Returns `None` when DANE does not apply to the target, such as an IP
/// literal. Lookup failures produce an [`DaneStatus::Error`] outcome.
#[allow(clippy::too_many_arguments)] // The probe context is explicit.
pub(crate) fn check(
    target: &Target,
    resolver: SocketAddr,
    certificates: &[CertificateSummary],
    trusted: Option<bool>,
    proxy: Option<&ProxyConfig>,
    deadline: Deadline,
    id: u16,
) -> Option<DaneOutcome> {
    if target.is_ip_literal() {
        return None;
    }
    let owner = tlsa_owner(target.host(), target.port())?;
    let lookup = match query(resolver, &owner, id, proxy, deadline) {
        Ok(lookup) => lookup,
        Err(error) => {
            return Some(DaneOutcome::error(owner, error.to_string()));
        }
    };
    let views = certificate_views(certificates);
    Some(evaluate(
        owner,
        lookup.records,
        lookup.validation,
        &views,
        trusted,
    ))
}

fn tlsa_owner(host: &str, port: u16) -> Option<String> {
    let host = host.strip_suffix('.').unwrap_or(host);
    if host.is_empty() || host.len() > 253 {
        return None;
    }
    Some(format!("_{port}._tcp.{host}"))
}

struct TlsaLookup {
    records: Vec<TlsaRecord>,
    validation: DnssecValidation,
}

fn query(
    resolver: SocketAddr,
    owner: &str,
    id: u16,
    proxy: Option<&ProxyConfig>,
    deadline: Deadline,
) -> Result<TlsaLookup, DnsTargetError> {
    let (bytes, _) =
        fetch_message_with_flags(resolver, owner, id, TYPE_TLSA, true, proxy, deadline)?;
    let message = DnsMessage::parse(&bytes).map_err(DnsTargetError::Core)?;
    if message.id() != id || !message.is_response() {
        return Err(DnsTargetError::InvalidResponse);
    }
    if message.rcode() != 0 && message.rcode() != 3 {
        return Err(DnsTargetError::InvalidResponse);
    }
    let question = message
        .questions()
        .next()
        .and_then(Result::ok)
        .ok_or(DnsTargetError::InvalidResponse)?;
    if question.qtype() != TYPE_TLSA || question.qclass() != CLASS_IN {
        return Err(DnsTargetError::InvalidResponse);
    }
    let question_name =
        dnssec::canonical_name(question.name().wire()).ok_or(DnsTargetError::InvalidResponse)?;
    let answer_owner =
        cname_target(&message, &question_name).unwrap_or_else(|| question_name.clone());
    let mut records = Vec::new();
    for record in message.answers().take(MAX_RECORDS) {
        let record = record.map_err(DnsTargetError::Core)?;
        if record.record_type() != TYPE_TLSA {
            continue;
        }
        let Some(name) = dnssec::canonical_name(record.name().wire()) else {
            continue;
        };
        if name != answer_owner {
            continue;
        }
        let Some(record) = TlsaRecord::parse(record.rdata()) else {
            continue;
        };
        if records.len() >= MAX_TLSA_RECORDS {
            break;
        }
        records.push(record);
    }
    let mut query_id = id.wrapping_add(1);
    let mut validate_query = |name: &str, qtype: u16| -> Option<Vec<u8>> {
        let current = query_id;
        query_id = query_id.wrapping_add(1);
        let (bytes, _) =
            fetch_message_with_flags(resolver, name, current, qtype, true, proxy, deadline).ok()?;
        let response = DnsMessage::parse(&bytes).ok()?;
        if response.id() != current || !response.is_response() || response.rcode() != 0 {
            return None;
        }
        Some(bytes)
    };
    let validation = dnssec::validate_response(owner, &[&bytes], &mut validate_query);
    Ok(TlsaLookup {
        records,
        validation,
    })
}

fn cname_target(message: &DnsMessage<'_>, owner: &[u8]) -> Option<Vec<u8>> {
    let mut current = owner.to_vec();
    for _ in 0..MAX_CNAME_HOPS {
        let mut next = None;
        for record in message.answers().take(MAX_RECORDS) {
            let Ok(record) = record else {
                continue;
            };
            if record.record_type() != TYPE_CNAME {
                continue;
            }
            let Some(name) = dnssec::canonical_name(record.name().wire()) else {
                continue;
            };
            if name != current {
                continue;
            }
            let Ok(target) = record.rdata_name() else {
                continue;
            };
            next = dnssec::canonical_name(target.wire());
            break;
        }
        match next {
            Some(name) => current = name,
            None => return Some(current),
        }
    }
    None
}

fn certificate_views(certificates: &[CertificateSummary]) -> Vec<DaneCertificate<'_>> {
    let mut views = Vec::new();
    let mut path_valid = true;
    for certificate in certificates.iter().take(MAX_CHAIN_CERTIFICATES) {
        views.push(DaneCertificate::new(
            certificate.der(),
            certificate.basic_constraints_ca() == Some(true),
            path_valid,
        ));
        path_valid = path_valid && certificate.signature_valid() == Some(true);
    }
    views
}

fn evaluate(
    owner: String,
    records: Vec<TlsaRecord>,
    validation: DnssecValidation,
    certificates: &[DaneCertificate<'_>],
    trusted: Option<bool>,
) -> DaneOutcome {
    let chain = validation.status();
    let status = match chain {
        DnssecStatus::Bogus => DaneStatus::Bogus,
        DnssecStatus::Unsupported => DaneStatus::Unsupported,
        DnssecStatus::Insecure => DaneStatus::Insecure,
        DnssecStatus::Unchecked => DaneStatus::Unchecked,
        DnssecStatus::Secure => {
            if records.is_empty() {
                DaneStatus::Absent
            } else {
                match match_records(&records, certificates, trusted) {
                    MatchResult::Matched(record, certificate) => {
                        return DaneOutcome {
                            owner,
                            status: DaneStatus::Secure,
                            records,
                            validation: Some(validation),
                            matched_record: Some(record),
                            matched_certificate: Some(certificate),
                            detail: "the TLSA association matched the certificate chain".to_owned(),
                        };
                    }
                    MatchResult::Mismatch => DaneStatus::Mismatch,
                    MatchResult::PkixRequired => DaneStatus::Insecure,
                    MatchResult::Unsupported => DaneStatus::Unsupported,
                }
            }
        }
    };
    let detail = match status {
        DaneStatus::Absent => "no TLSA records are published for the owner",
        DaneStatus::Bogus => "DNSSEC validation of the TLSA RRset failed",
        DaneStatus::Insecure => "the TLSA RRset is unsigned or requires PKIX trust",
        DaneStatus::Mismatch => "no TLSA association matched the certificate chain",
        DaneStatus::Unsupported => "the TLSA record uses an unsupported parameter",
        DaneStatus::Unchecked => "the DNSSEC chain of trust could not be validated",
        DaneStatus::Secure | DaneStatus::Error => "the TLSA lookup did not complete",
    };
    DaneOutcome {
        owner,
        status,
        records,
        validation: Some(validation),
        matched_record: None,
        matched_certificate: None,
        detail: detail.to_owned(),
    }
}

enum MatchResult {
    Matched(usize, usize),
    Mismatch,
    PkixRequired,
    Unsupported,
}

fn match_records(
    records: &[TlsaRecord],
    certificates: &[DaneCertificate<'_>],
    trusted: Option<bool>,
) -> MatchResult {
    let mut checked = false;
    let mut pkix_blocked = false;
    let mut unsupported = false;
    for (record_index, record) in records.iter().enumerate() {
        if record.usage > 3 || record.selector > 1 || record.matching > 2 {
            unsupported = true;
            continue;
        }
        if matches!(record.usage, 0 | 1) && trusted != Some(true) {
            pkix_blocked = true;
            continue;
        }
        checked = true;
        for (certificate_index, certificate) in certificates.iter().enumerate() {
            if !candidate_allowed(record.usage, certificate_index, certificate) {
                continue;
            }
            if association_matches(record, certificate.der) {
                return MatchResult::Matched(record_index, certificate_index);
            }
        }
    }
    if checked {
        MatchResult::Mismatch
    } else if pkix_blocked {
        MatchResult::PkixRequired
    } else if unsupported {
        MatchResult::Unsupported
    } else {
        MatchResult::Mismatch
    }
}

const fn candidate_allowed(usage: u8, index: usize, certificate: &DaneCertificate<'_>) -> bool {
    match usage {
        0 => certificate.ca,
        1 | 3 => index == 0,
        2 => certificate.ca && certificate.path_valid,
        _ => false,
    }
}

fn association_matches(record: &TlsaRecord, der: &[u8]) -> bool {
    let Some(data) = selector_data(record.selector, der) else {
        return false;
    };
    match record.matching {
        0 => record.data.as_slice() == data,
        1 => record.data.len() == 32 && sha256(data).as_slice() == record.data.as_slice(),
        2 => record.data.len() == 64 && sha512(data).as_slice() == record.data.as_slice(),
        _ => false,
    }
}

fn selector_data(selector: u8, der: &[u8]) -> Option<&[u8]> {
    match selector {
        0 => Some(der),
        1 => {
            let certificate = Certificate::parse(der).ok()?;
            Some(certificate.tbs().subject_public_key_info().der())
        }
        _ => None,
    }
}

impl fmt::Display for DaneOutcome {
    #[inline]
    fn fmt(&self, formatter: &mut fmt::Formatter<'_>) -> fmt::Result {
        formatter.write_str(self.status.as_str())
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

    use super::{DaneCertificate, DaneStatus, TlsaRecord, evaluate, tlsa_owner};
    use crate::net::dnssec::{DnssecStatus, DnssecValidation};

    const LEAF: &[u8] = include_bytes!("../../tests/fixtures/leaf.der");
    const ROOT: &[u8] = include_bytes!("../../tests/fixtures/root.der");

    fn validation(status: DnssecStatus) -> DnssecValidation {
        DnssecValidation::test_result(status)
    }

    fn record(usage: u8, selector: u8, matching: u8, data: Vec<u8>) -> TlsaRecord {
        TlsaRecord {
            usage,
            selector,
            matching,
            data,
        }
    }

    fn leaf_spki_sha256() -> Vec<u8> {
        let certificate = sk3w3r_core::x509::cert::Certificate::parse(LEAF).expect("leaf");
        sk3w3r_core::crypto::sha256::sha256(certificate.tbs().subject_public_key_info().der())
            .to_vec()
    }

    #[test]
    fn owner_uses_port_and_host() {
        assert_eq!(
            tlsa_owner("www.example.com.", 443),
            Some("_443._tcp.www.example.com".to_owned())
        );
        assert_eq!(tlsa_owner("", 443), None);
    }

    #[test]
    fn validates_dane_ee_spki_sha256() {
        let records = vec![record(3, 1, 1, leaf_spki_sha256())];
        let certificates = [DaneCertificate::new(LEAF, false, true)];
        let outcome = evaluate(
            "_443._tcp.example".to_owned(),
            records,
            validation(DnssecStatus::Secure),
            &certificates,
            None,
        );
        assert_eq!(outcome.status(), DaneStatus::Secure);
        assert_eq!(outcome.matched_record(), Some(0));
        assert_eq!(outcome.matched_certificate(), Some(0));
    }

    #[test]
    fn dane_ee_does_not_require_pkix() {
        let records = vec![record(3, 1, 1, leaf_spki_sha256())];
        let certificates = [DaneCertificate::new(LEAF, false, true)];
        let outcome = evaluate(
            "_443._tcp.example".to_owned(),
            records,
            validation(DnssecStatus::Secure),
            &certificates,
            Some(false),
        );
        assert_eq!(outcome.status(), DaneStatus::Secure);
    }

    #[test]
    fn pkix_ee_requires_trust() {
        let records = vec![record(1, 1, 1, leaf_spki_sha256())];
        let certificates = [DaneCertificate::new(LEAF, false, true)];
        let outcome = evaluate(
            "_443._tcp.example".to_owned(),
            records,
            validation(DnssecStatus::Secure),
            &certificates,
            Some(false),
        );
        assert_eq!(outcome.status(), DaneStatus::Insecure);
    }

    #[test]
    fn dane_ta_matches_ca_with_valid_path() {
        let root_hash = {
            let certificate = sk3w3r_core::x509::cert::Certificate::parse(ROOT).expect("root");
            sk3w3r_core::crypto::sha256::sha256(certificate.tbs().subject_public_key_info().der())
                .to_vec()
        };
        let records = vec![record(2, 1, 1, root_hash)];
        let certificates = [
            DaneCertificate::new(LEAF, false, true),
            DaneCertificate::new(ROOT, true, true),
        ];
        let outcome = evaluate(
            "_443._tcp.example".to_owned(),
            records,
            validation(DnssecStatus::Secure),
            &certificates,
            None,
        );
        assert_eq!(outcome.status(), DaneStatus::Secure);
        assert_eq!(outcome.matched_certificate(), Some(1));
    }

    #[test]
    fn mismatch_and_missing_records_are_distinct() {
        let records = vec![record(3, 1, 1, vec![0x11; 32])];
        let certificates = [DaneCertificate::new(LEAF, false, true)];
        let mismatch = evaluate(
            "_443._tcp.example".to_owned(),
            records,
            validation(DnssecStatus::Secure),
            &certificates,
            None,
        );
        assert_eq!(mismatch.status(), DaneStatus::Mismatch);

        let absent = evaluate(
            "_443._tcp.example".to_owned(),
            Vec::new(),
            validation(DnssecStatus::Secure),
            &certificates,
            None,
        );
        assert_eq!(absent.status(), DaneStatus::Absent);
    }

    #[test]
    fn propagates_dnssec_failures() {
        let records = vec![record(3, 1, 1, leaf_spki_sha256())];
        let certificates = [DaneCertificate::new(LEAF, false, true)];
        for (chain, expected) in [
            (DnssecStatus::Bogus, DaneStatus::Bogus),
            (DnssecStatus::Insecure, DaneStatus::Insecure),
            (DnssecStatus::Unchecked, DaneStatus::Unchecked),
            (DnssecStatus::Unsupported, DaneStatus::Unsupported),
        ] {
            let outcome = evaluate(
                "_443._tcp.example".to_owned(),
                records.clone(),
                validation(chain),
                &certificates,
                None,
            );
            assert_eq!(outcome.status(), expected);
        }
    }

    #[test]
    fn unsupported_parameters_are_reported() {
        let records = vec![record(9, 1, 1, leaf_spki_sha256())];
        let certificates = [DaneCertificate::new(LEAF, false, true)];
        let outcome = evaluate(
            "_443._tcp.example".to_owned(),
            records,
            validation(DnssecStatus::Secure),
            &certificates,
            None,
        );
        assert_eq!(outcome.status(), DaneStatus::Unsupported);
    }
}
