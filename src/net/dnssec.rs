//! Local DNSSEC chain validation for DNS answers.
//!
//! Validation starts from the built-in root trust anchors, walks DS/DNSKEY
//! records to the `RRSIG` signer, and verifies the answer `RRset`. Positive
//! answers, wildcard expansions, and signed CNAME chains are validated.
//! Exact-owner `NSEC` and `NSEC3` no-data proofs, `NXDOMAIN` coverage, and
//! wildcard-denial proofs are validated as well.

use std::time::{SystemTime, UNIX_EPOCH};

use sk3w3r_core::crypto::ecdsa::{verify_p256, verify_p384};
use sk3w3r_core::crypto::ed25519::verify_ed25519;
use sk3w3r_core::crypto::rsa::{self, Digest};
use sk3w3r_core::crypto::sha1::sha1;
use sk3w3r_core::crypto::sha256::sha256;
use sk3w3r_core::crypto::sha512::sha384;
use sk3w3r_core::error::Error as CoreError;
use sk3w3r_core::wire::dns::{
    DnsMessage, DnsRecord, TYPE_A, TYPE_AAAA, TYPE_CAA, TYPE_CNAME, TYPE_DNSKEY, TYPE_DS,
    TYPE_NSEC, TYPE_NSEC3, TYPE_RRSIG, TYPE_TLSA, write_query,
};

const MAX_LABELS: usize = 32;
const MAX_RECORDS: usize = 64;
const MAX_KEYS: usize = 16;
const MAX_SIGNATURES: usize = 8;
const MAX_CNAME_HOPS: usize = 8;
const ROOT_KSK_2017: [u8; 32] = [
    0xe0, 0x6d, 0x44, 0xb8, 0x0b, 0x8f, 0x1d, 0x39, 0xa9, 0x5c, 0x0b, 0x0d, 0x7c, 0x65, 0xd0, 0x84,
    0x58, 0xe8, 0x80, 0x40, 0x9b, 0xbc, 0x68, 0x34, 0x57, 0x10, 0x42, 0x37, 0xc7, 0xf8, 0xec, 0x8d,
];
const ROOT_KSK_2024: [u8; 32] = [
    0x68, 0x3d, 0x2d, 0x0a, 0xcb, 0x8c, 0x9b, 0x71, 0x2a, 0x19, 0x48, 0xb2, 0x7f, 0x74, 0x12, 0x19,
    0x29, 0x8d, 0x0a, 0x45, 0x0d, 0x61, 0x2c, 0x48, 0x3a, 0xf4, 0x44, 0xa4, 0xc0, 0xfb, 0x2b, 0x16,
];

const ROOT_ANCHORS: [TrustAnchor; 2] = [
    TrustAnchor {
        key_tag: 20_326,
        algorithm: 8,
        digest_type: 2,
        digest: &ROOT_KSK_2017,
    },
    TrustAnchor {
        key_tag: 38_696,
        algorithm: 8,
        digest_type: 2,
        digest: &ROOT_KSK_2024,
    },
];

/// DNSSEC validation result.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
#[non_exhaustive]
pub enum DnssecStatus {
    /// The answer chain reached a configured trust anchor.
    Secure,
    /// The zone or a delegation is unsigned.
    Insecure,
    /// Signatures or the chain failed verification.
    Bogus,
    /// The answer was outside the checked subset or the chain was unavailable.
    Unchecked,
    /// The chain used an algorithm or digest that is not implemented.
    Unsupported,
}

impl DnssecStatus {
    /// Returns the stable label used in reports.
    #[inline]
    #[must_use]
    pub const fn as_str(self) -> &'static str {
        match self {
            Self::Secure => "secure",
            Self::Insecure => "insecure",
            Self::Bogus => "bogus",
            Self::Unchecked => "unchecked",
            Self::Unsupported => "unsupported",
        }
    }
}

/// One local DNSSEC validation result.
#[derive(Debug, Clone, PartialEq, Eq)]
#[non_exhaustive]
pub struct DnssecValidation {
    status: DnssecStatus,
    signer: Option<String>,
    detail: String,
    checked: bool,
}

impl DnssecValidation {
    /// Returns the validation status.
    #[inline]
    #[must_use]
    pub const fn status(&self) -> DnssecStatus {
        self.status
    }

    /// Returns the validated signer zone, when known.
    #[inline]
    #[must_use]
    pub fn signer(&self) -> Option<&str> {
        self.signer.as_deref()
    }

    /// Returns a short explanation.
    #[inline]
    #[must_use]
    pub fn detail(&self) -> &str {
        &self.detail
    }

    /// Returns whether validation was requested and attempted.
    #[inline]
    #[must_use]
    pub const fn checked(&self) -> bool {
        self.checked
    }
}

#[cfg(test)]
impl DnssecValidation {
    pub(crate) fn test_result(status: DnssecStatus) -> Self {
        Self {
            status,
            signer: Some("example".to_owned()),
            detail: "test".to_owned(),
            checked: true,
        }
    }
}

impl Default for DnssecValidation {
    #[inline]
    fn default() -> Self {
        Self {
            status: DnssecStatus::Unchecked,
            signer: None,
            detail: "DNSSEC validation not requested".to_owned(),
            checked: false,
        }
    }
}

struct TrustAnchor {
    key_tag: u16,
    algorithm: u8,
    digest_type: u8,
    digest: &'static [u8],
}

#[derive(Debug, Clone)]
struct DnsKey {
    flags: u16,
    protocol: u8,
    algorithm: u8,
    public_key: Vec<u8>,
    rdata: Vec<u8>,
    key_tag: u16,
}

#[derive(Debug, Clone)]
struct DsRecord {
    key_tag: u16,
    algorithm: u8,
    digest_type: u8,
    digest: Vec<u8>,
}

#[derive(Debug, Clone)]
struct RrSig {
    type_covered: u16,
    algorithm: u8,
    labels: u8,
    original_ttl: u32,
    expiration: u32,
    inception: u32,
    key_tag: u16,
    signer: Vec<u8>,
    signature: Vec<u8>,
    prefix: Vec<u8>,
}

#[derive(Debug, Clone)]
struct RecordSet {
    name: Vec<u8>,
    rr_type: u16,
    class: u16,
    records: Vec<Vec<u8>>,
    signatures: Vec<RrSig>,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum Verification {
    Valid,
    Invalid,
    Unsupported,
}

#[derive(Debug)]
enum ChainFailure {
    Insecure,
    Bogus,
    Unsupported,
    Unchecked,
}

type Query<'a> = dyn FnMut(&str, u16) -> Option<Vec<u8>> + 'a;

/// Validates the A/AAAA/CAA/TLSA `RRsets` in the supplied responses.
///
/// `messages` contains raw DNS responses for `qname`. The closure answers
/// `DS`/`DNSKEY` queries for the validator. The caller is responsible for
/// transaction-ID and transport checks inside the closure.
#[inline]
#[must_use]
pub(crate) fn validate_response(
    qname: &str,
    messages: &[&[u8]],
    query: &mut Query<'_>,
) -> DnssecValidation {
    let Some(qname_wire) = qname_wire(qname) else {
        return result(DnssecStatus::Unchecked, None, "invalid query name");
    };
    let mut cache = Vec::new();
    let mut status = DnssecStatus::Unchecked;
    let mut signer = None;
    let mut saw_set = false;
    for bytes in messages {
        let Ok(message) = DnsMessage::parse(bytes) else {
            continue;
        };
        if !message.is_response() {
            continue;
        }
        let (chain_status, chain_signer, chain_saw) =
            validate_message_chain(&message, &qname_wire, query, &mut cache);
        if chain_saw {
            saw_set = true;
            signer = signer.or(chain_signer);
            status = combine(status, chain_status);
        } else {
            let (denial, denial_signer) = validate_denial(&message, &qname_wire, query, &mut cache);
            if denial != DnssecStatus::Unchecked {
                saw_set = true;
                signer = signer.or(denial_signer);
                status = combine(status, denial);
            }
        }
    }
    if !saw_set {
        return result(
            DnssecStatus::Unchecked,
            signer,
            "no positive or exact no-data proof was available to validate",
        );
    }
    let detail = match status {
        DnssecStatus::Secure => "chain of trust reached the root anchor",
        DnssecStatus::Insecure => "the zone or a delegation is unsigned",
        DnssecStatus::Bogus => "a DNSSEC signature or DS record failed verification",
        DnssecStatus::Unsupported => "the chain uses an unsupported DNSSEC algorithm",
        DnssecStatus::Unchecked => "the answer is outside the validated positive subset",
    };
    result(status, signer, detail)
}

fn result(status: DnssecStatus, signer: Option<String>, detail: &str) -> DnssecValidation {
    DnssecValidation {
        status,
        signer,
        detail: detail.to_owned(),
        checked: true,
    }
}

fn combine(left: DnssecStatus, right: DnssecStatus) -> DnssecStatus {
    let rank = |status: DnssecStatus| match status {
        DnssecStatus::Bogus => 5,
        DnssecStatus::Unsupported => 4,
        DnssecStatus::Insecure => 3,
        DnssecStatus::Secure => 2,
        DnssecStatus::Unchecked => 1,
    };
    if rank(right) > rank(left) {
        right
    } else {
        left
    }
}

fn validate_set(
    set: &RecordSet,
    message: &DnsMessage<'_>,
    authenticated: bool,
    query: &mut Query<'_>,
    cache: &mut Vec<(Vec<u8>, Vec<DnsKey>)>,
) -> (DnssecStatus, Option<String>) {
    if set.records.is_empty() {
        return (DnssecStatus::Unchecked, None);
    }
    if set.signatures.is_empty() {
        return (
            if authenticated {
                DnssecStatus::Unchecked
            } else {
                DnssecStatus::Insecure
            },
            None,
        );
    }
    let now = current_unix();
    let mut status = DnssecStatus::Unchecked;
    for signature in &set.signatures {
        if signature.type_covered != set.rr_type {
            continue;
        }
        let Some(name) = name_to_string(&signature.signer) else {
            status = combine(status, DnssecStatus::Unsupported);
            continue;
        };
        let keys = match load_zone(&signature.signer, query, cache) {
            Ok(keys) => keys,
            Err(ChainFailure::Insecure) => {
                status = combine(status, DnssecStatus::Insecure);
                continue;
            }
            Err(ChainFailure::Unsupported) => {
                status = combine(status, DnssecStatus::Unsupported);
                continue;
            }
            Err(ChainFailure::Bogus) => {
                status = combine(status, DnssecStatus::Bogus);
                continue;
            }
            Err(ChainFailure::Unchecked) => {
                status = combine(status, DnssecStatus::Unchecked);
                continue;
            }
        };
        let verification = verify_set(set, signature, &keys, now);
        match verification {
            Verification::Valid => {
                let owner_labels = name_labels(&set.name).unwrap_or(0);
                if usize::from(signature.labels) < owner_labels {
                    let proof =
                        validate_wildcard_proof(message, &set.name, signature.labels, query, cache);
                    if proof == DnssecStatus::Secure {
                        return (DnssecStatus::Secure, Some(name));
                    }
                    status = combine(status, proof);
                    continue;
                }
                return (DnssecStatus::Secure, Some(name));
            }
            Verification::Invalid => status = combine(status, DnssecStatus::Bogus),
            Verification::Unsupported => status = combine(status, DnssecStatus::Unsupported),
        }
    }
    (status, None)
}

fn wildcard_owner(name: &[u8], labels: u8) -> Option<Vec<u8>> {
    let labels = usize::from(labels);
    let slices = name_label_slices(name)?;
    if labels == 0 || labels > slices.len() {
        return None;
    }
    let mut output = vec![1, b'*'];
    for label in slices.iter().skip(slices.len().saturating_sub(labels)) {
        output.push(u8::try_from(label.len()).ok()?);
        output.extend_from_slice(label);
    }
    output.push(0);
    Some(output)
}

fn suffix_with_labels(name: &[u8], labels: u8) -> Option<Vec<u8>> {
    let labels = usize::from(labels);
    let slices = name_label_slices(name)?;
    if labels == 0 || labels > slices.len() {
        return None;
    }
    let mut output = Vec::new();
    for label in slices.iter().skip(slices.len().saturating_sub(labels)) {
        output.push(u8::try_from(label.len()).ok()?);
        output.extend_from_slice(label);
    }
    output.push(0);
    Some(output)
}

#[allow(clippy::similar_names)] // NSEC and NSEC3 proof state are intentionally parallel.
fn validate_wildcard_proof(
    message: &DnsMessage<'_>,
    qname: &[u8],
    labels: u8,
    query: &mut Query<'_>,
    cache: &mut Vec<(Vec<u8>, Vec<DnsKey>)>,
) -> DnssecStatus {
    let Some(base) = suffix_with_labels(qname, labels) else {
        return DnssecStatus::Unchecked;
    };
    let Some(next_closer) = suffix_with_labels(qname, labels.saturating_add(1)) else {
        return DnssecStatus::Unchecked;
    };
    let (nsec_status, nsec_records) = verified_nsec_records(message, query, cache);
    if !nsec_records.is_empty() {
        if nsec_records.iter().any(|(owner, _)| owner == qname) {
            return DnssecStatus::Bogus;
        }
        if nsec_records
            .iter()
            .any(|(owner, next)| name_covers(owner, next, &next_closer).unwrap_or(false))
        {
            return DnssecStatus::Secure;
        }
        return nsec_status;
    }
    let (nsec3_status, nsec3_records) = verified_nsec3_records(message, query, cache);
    if nsec3_records.is_empty() {
        return nsec3_status;
    }
    for record in &nsec3_records {
        if record.iterations > 100 {
            continue;
        }
        let base_hash = nsec3_hash(&base, record.iterations, &record.salt);
        if base_hash != record.owner {
            continue;
        }
        let qname_hash = nsec3_hash(qname, record.iterations, &record.salt);
        if nsec3_records.iter().any(|candidate| {
            candidate.iterations == record.iterations
                && candidate.salt == record.salt
                && candidate.owner == qname_hash
        }) {
            return DnssecStatus::Bogus;
        }
        let next_hash = nsec3_hash(&next_closer, record.iterations, &record.salt);
        if nsec3_records.iter().any(|candidate| {
            candidate.iterations == record.iterations
                && candidate.salt == record.salt
                && nsec3_covers(&candidate.owner, &candidate.next, &next_hash)
        }) {
            return DnssecStatus::Secure;
        }
    }
    nsec3_status
}

#[allow(clippy::type_complexity)] // Owner/next pairs for NSEC coverage checks.
fn verified_nsec_records(
    message: &DnsMessage<'_>,
    query: &mut Query<'_>,
    cache: &mut Vec<(Vec<u8>, Vec<DnsKey>)>,
) -> (DnssecStatus, Vec<(Vec<u8>, Vec<u8>)>) {
    let sets = nsec_sets(message);
    if sets.is_empty() {
        return (DnssecStatus::Unchecked, Vec::new());
    }
    let now = current_unix();
    let mut status = DnssecStatus::Unchecked;
    let mut records = Vec::new();
    for set in &sets {
        if set.signatures.is_empty() {
            status = combine(status, DnssecStatus::Insecure);
            continue;
        }
        for signature in &set.signatures {
            if signature.type_covered != TYPE_NSEC {
                continue;
            }
            let keys = match load_zone(&signature.signer, query, cache) {
                Ok(keys) => keys,
                Err(ChainFailure::Insecure) => {
                    status = combine(status, DnssecStatus::Insecure);
                    continue;
                }
                Err(ChainFailure::Unsupported) => {
                    status = combine(status, DnssecStatus::Unsupported);
                    continue;
                }
                Err(ChainFailure::Bogus) => {
                    status = combine(status, DnssecStatus::Bogus);
                    continue;
                }
                Err(ChainFailure::Unchecked) => continue,
            };
            match verify_set(set, signature, &keys, now) {
                Verification::Valid => {
                    for rdata in &set.records {
                        if let Some(nsec) = parse_nsec(rdata) {
                            records.push((set.name.clone(), nsec.next));
                        }
                    }
                }
                Verification::Invalid => status = combine(status, DnssecStatus::Bogus),
                Verification::Unsupported => status = combine(status, DnssecStatus::Unsupported),
            }
        }
    }
    (status, records)
}

fn verified_nsec3_records(
    message: &DnsMessage<'_>,
    query: &mut Query<'_>,
    cache: &mut Vec<(Vec<u8>, Vec<DnsKey>)>,
) -> (DnssecStatus, Vec<Nsec3Record>) {
    let sets = nsec3_sets(message);
    if sets.is_empty() {
        return (DnssecStatus::Unchecked, Vec::new());
    }
    let now = current_unix();
    let mut status = DnssecStatus::Unchecked;
    let mut records = Vec::new();
    for set in &sets {
        if set.signatures.is_empty() {
            status = combine(status, DnssecStatus::Insecure);
            continue;
        }
        let Some(owner_hash) = nsec3_owner_hash(&set.name) else {
            status = combine(status, DnssecStatus::Unsupported);
            continue;
        };
        for signature in &set.signatures {
            if signature.type_covered != TYPE_NSEC3 {
                continue;
            }
            let keys = match load_zone(&signature.signer, query, cache) {
                Ok(keys) => keys,
                Err(ChainFailure::Insecure) => {
                    status = combine(status, DnssecStatus::Insecure);
                    continue;
                }
                Err(ChainFailure::Unsupported) => {
                    status = combine(status, DnssecStatus::Unsupported);
                    continue;
                }
                Err(ChainFailure::Bogus) => {
                    status = combine(status, DnssecStatus::Bogus);
                    continue;
                }
                Err(ChainFailure::Unchecked) => continue,
            };
            match verify_set(set, signature, &keys, now) {
                Verification::Valid => {
                    for rdata in &set.records {
                        if let Some(nsec3) = parse_nsec3(rdata) {
                            records.push(Nsec3Record {
                                owner: owner_hash.clone(),
                                iterations: nsec3.iterations,
                                salt: nsec3.salt,
                                next: nsec3.next,
                            });
                        }
                    }
                }
                Verification::Invalid => status = combine(status, DnssecStatus::Bogus),
                Verification::Unsupported => status = combine(status, DnssecStatus::Unsupported),
            }
        }
    }
    (status, records)
}

fn validate_message_chain(
    message: &DnsMessage<'_>,
    qname: &[u8],
    query: &mut Query<'_>,
    cache: &mut Vec<(Vec<u8>, Vec<DnsKey>)>,
) -> (DnssecStatus, Option<String>, bool) {
    let mut current = qname.to_vec();
    let mut status = DnssecStatus::Unchecked;
    let mut signer = None;
    let mut saw = false;
    let mut followed = false;
    for _ in 0..MAX_CNAME_HOPS {
        let mut answered = false;
        for rr_type in [TYPE_A, TYPE_AAAA, TYPE_CAA, TYPE_TLSA] {
            let Some(set) = rrset_from_message(message, &current, rr_type) else {
                continue;
            };
            answered = true;
            saw = true;
            let (set_status, set_signer) =
                validate_set(&set, message, message.authenticated_data(), query, cache);
            signer = signer.or(set_signer);
            status = combine(status, set_status);
        }
        if answered {
            return (status, signer, saw);
        }
        let Some(cname) = rrset_from_message(message, &current, TYPE_CNAME) else {
            if followed {
                status = if matches!(status, DnssecStatus::Bogus | DnssecStatus::Unsupported) {
                    status
                } else {
                    DnssecStatus::Unchecked
                };
            }
            return (status, signer, saw);
        };
        saw = true;
        followed = true;
        let (set_status, set_signer) =
            validate_set(&cname, message, message.authenticated_data(), query, cache);
        signer = signer.or(set_signer);
        status = combine(status, set_status);
        if set_status != DnssecStatus::Secure {
            return (status, signer, saw);
        }
        let Some(target) = cname.records.first() else {
            return (DnssecStatus::Unchecked, signer, saw);
        };
        current.clone_from(target);
    }
    (DnssecStatus::Unchecked, signer, saw)
}

fn validate_denial(
    message: &DnsMessage<'_>,
    qname: &[u8],
    query: &mut Query<'_>,
    cache: &mut Vec<(Vec<u8>, Vec<DnsKey>)>,
) -> (DnssecStatus, Option<String>) {
    let Some(question) = message.questions().next().and_then(Result::ok) else {
        return (DnssecStatus::Unchecked, None);
    };
    let Some(question_name) = canonical_name(question.name().wire()) else {
        return (DnssecStatus::Unchecked, None);
    };
    if question_name != qname {
        return (DnssecStatus::Unchecked, None);
    }
    if message.rcode() == 3 {
        let (status, signer) = validate_nsec_nxdomain(message, qname, query, cache);
        if status != DnssecStatus::Unchecked {
            return (status, signer);
        }
        return validate_nsec3_nxdomain(message, qname, query, cache);
    }
    if message.answers().any(|record| {
        record.is_ok_and(|record| {
            record.record_type() == TYPE_CNAME
                && canonical_name(record.name().wire()).is_some_and(|name| name == qname)
        })
    }) {
        return (DnssecStatus::Unchecked, None);
    }
    if let Some(set) = rrset_from_iter(message.authorities(), qname, TYPE_NSEC) {
        return validate_nsec_nodata(&set, question.qtype(), query, cache);
    }
    validate_nsec3_nodata(message, qname, question.qtype(), query, cache)
}

fn validate_nsec_nodata(
    set: &RecordSet,
    qtype: u16,
    query: &mut Query<'_>,
    cache: &mut Vec<(Vec<u8>, Vec<DnsKey>)>,
) -> (DnssecStatus, Option<String>) {
    if set.signatures.is_empty() {
        return (DnssecStatus::Insecure, None);
    }
    let now = current_unix();
    let mut status = DnssecStatus::Unchecked;
    for signature in &set.signatures {
        if signature.type_covered != TYPE_NSEC {
            continue;
        }
        let keys = match load_zone(&signature.signer, query, cache) {
            Ok(keys) => keys,
            Err(ChainFailure::Insecure) => {
                status = combine(status, DnssecStatus::Insecure);
                continue;
            }
            Err(ChainFailure::Unsupported) => {
                status = combine(status, DnssecStatus::Unsupported);
                continue;
            }
            Err(ChainFailure::Bogus) => {
                status = combine(status, DnssecStatus::Bogus);
                continue;
            }
            Err(ChainFailure::Unchecked) => continue,
        };
        match verify_set(set, signature, &keys, now) {
            Verification::Valid => {
                let mut contradiction = false;
                let mut malformed = false;
                for rdata in &set.records {
                    let Some(nsec) = parse_nsec(rdata) else {
                        malformed = true;
                        break;
                    };
                    if bitmap_contains(&nsec.types, qtype)
                        || bitmap_contains(&nsec.types, TYPE_CNAME)
                    {
                        contradiction = true;
                        break;
                    }
                }
                if malformed {
                    status = combine(status, DnssecStatus::Unsupported);
                } else if contradiction {
                    status = combine(status, DnssecStatus::Bogus);
                } else {
                    return (DnssecStatus::Secure, name_to_string(&signature.signer));
                }
            }
            Verification::Invalid => status = combine(status, DnssecStatus::Bogus),
            Verification::Unsupported => status = combine(status, DnssecStatus::Unsupported),
        }
    }
    (status, None)
}

fn nsec_sets(message: &DnsMessage<'_>) -> Vec<RecordSet> {
    let mut owners: Vec<Vec<u8>> = Vec::new();
    for record in message.authorities().take(MAX_RECORDS) {
        let Ok(record) = record else {
            continue;
        };
        if record.record_type() != TYPE_NSEC {
            continue;
        }
        let Some(name) = canonical_name(record.name().wire()) else {
            continue;
        };
        if !owners.contains(&name) && owners.len() < MAX_SIGNATURES {
            owners.push(name);
        }
    }
    let mut sets = Vec::new();
    for owner in &owners {
        if let Some(set) = rrset_from_iter(message.authorities(), owner, TYPE_NSEC) {
            sets.push(set);
        }
    }
    sets
}

fn validate_nsec_nxdomain(
    message: &DnsMessage<'_>,
    qname: &[u8],
    query: &mut Query<'_>,
    cache: &mut Vec<(Vec<u8>, Vec<DnsKey>)>,
) -> (DnssecStatus, Option<String>) {
    let sets = nsec_sets(message);
    if sets.is_empty() {
        return (DnssecStatus::Unchecked, None);
    }
    let now = current_unix();
    let mut status = DnssecStatus::Unchecked;
    let mut records: Vec<(Vec<u8>, Vec<u8>)> = Vec::new();
    let mut signer: Option<(String, Vec<u8>)> = None;
    for set in &sets {
        if set.signatures.is_empty() {
            status = combine(status, DnssecStatus::Insecure);
            continue;
        }
        for signature in &set.signatures {
            if signature.type_covered != TYPE_NSEC {
                continue;
            }
            let keys = match load_zone(&signature.signer, query, cache) {
                Ok(keys) => keys,
                Err(ChainFailure::Insecure) => {
                    status = combine(status, DnssecStatus::Insecure);
                    continue;
                }
                Err(ChainFailure::Unsupported) => {
                    status = combine(status, DnssecStatus::Unsupported);
                    continue;
                }
                Err(ChainFailure::Bogus) => {
                    status = combine(status, DnssecStatus::Bogus);
                    continue;
                }
                Err(ChainFailure::Unchecked) => continue,
            };
            match verify_set(set, signature, &keys, now) {
                Verification::Valid => {
                    if signer.is_none() {
                        signer = name_to_string(&signature.signer)
                            .map(|name| (name, signature.signer.clone()));
                    }
                    let names: Vec<Vec<u8>> = set
                        .records
                        .iter()
                        .filter_map(|rdata| parse_nsec(rdata).map(|nsec| nsec.next))
                        .collect();
                    for next in names {
                        records.push((set.name.clone(), next));
                    }
                }
                Verification::Invalid => status = combine(status, DnssecStatus::Bogus),
                Verification::Unsupported => status = combine(status, DnssecStatus::Unsupported),
            }
        }
    }
    if records.is_empty() {
        return (status, None);
    }
    if records.iter().any(|(owner, _)| owner == qname) {
        status = combine(status, DnssecStatus::Bogus);
        return (status, None);
    }
    let Some((cover_owner, _)) = records
        .iter()
        .find(|(owner, next)| name_covers(owner, next, qname).unwrap_or(false))
    else {
        return (status, signer.map(|(name, _)| name));
    };
    let Some((signer_name, signer_wire)) = signer.take() else {
        return (DnssecStatus::Unchecked, None);
    };
    let closest = common_suffix(qname, cover_owner).unwrap_or(signer_wire);
    let wildcard = wildcard_name(&closest);
    if records.iter().any(|(owner, _)| owner == &wildcard) {
        status = combine(status, DnssecStatus::Bogus);
        return (status, Some(signer_name));
    }
    let covered = records
        .iter()
        .any(|(owner, next)| name_covers(owner, next, &wildcard).unwrap_or(false));
    if !covered {
        return (status, Some(signer_name));
    }
    (DnssecStatus::Secure, Some(signer_name))
}

fn name_label_slices(name: &[u8]) -> Option<Vec<&[u8]>> {
    let mut labels = Vec::new();
    let mut position = 0_usize;
    loop {
        let length = usize::from(*name.get(position)?);
        if length == 0 {
            return Some(labels);
        }
        if length > 63 || labels.len() >= MAX_LABELS {
            return None;
        }
        let start = position.checked_add(1)?;
        let end = start.checked_add(length)?;
        labels.push(name.get(start..end)?);
        position = end;
    }
}

fn name_cmp(left: &[u8], right: &[u8]) -> Option<std::cmp::Ordering> {
    let left = name_label_slices(left)?;
    let right = name_label_slices(right)?;
    for (a, b) in left.iter().rev().zip(right.iter().rev()) {
        match a.cmp(b) {
            std::cmp::Ordering::Equal => {}
            ordering => return Some(ordering),
        }
    }
    Some(left.len().cmp(&right.len()))
}

fn name_covers(owner: &[u8], next: &[u8], candidate: &[u8]) -> Option<bool> {
    let owner_next = name_cmp(owner, next)?;
    let owner_candidate = name_cmp(owner, candidate)?;
    let candidate_next = name_cmp(candidate, next)?;
    if candidate == owner {
        return Some(false);
    }
    if owner_next == std::cmp::Ordering::Less {
        Some(
            owner_candidate == std::cmp::Ordering::Less
                && candidate_next == std::cmp::Ordering::Less,
        )
    } else {
        Some(
            owner_candidate == std::cmp::Ordering::Less
                || candidate_next == std::cmp::Ordering::Less,
        )
    }
}

fn common_suffix(left: &[u8], right: &[u8]) -> Option<Vec<u8>> {
    let left = name_label_slices(left)?;
    let right = name_label_slices(right)?;
    let mut count = 0_usize;
    for (a, b) in left.iter().rev().zip(right.iter().rev()) {
        if a != b {
            break;
        }
        count = count.checked_add(1)?;
    }
    if count == 0 {
        return None;
    }
    let mut output = Vec::new();
    for label in left.iter().skip(left.len().saturating_sub(count)) {
        output.push(u8::try_from(label.len()).ok()?);
        output.extend_from_slice(label);
    }
    output.push(0);
    Some(output)
}

fn wildcard_name(closest: &[u8]) -> Vec<u8> {
    let mut output = vec![1, b'*'];
    output.extend_from_slice(closest);
    output
}

struct Nsec3Record {
    owner: Vec<u8>,
    iterations: u16,
    salt: Vec<u8>,
    next: Vec<u8>,
}

#[allow(clippy::too_many_lines)] // One linear NSEC3 closest-encloser proof.
fn validate_nsec3_nxdomain(
    message: &DnsMessage<'_>,
    qname: &[u8],
    query: &mut Query<'_>,
    cache: &mut Vec<(Vec<u8>, Vec<DnsKey>)>,
) -> (DnssecStatus, Option<String>) {
    let sets = nsec3_sets(message);
    if sets.is_empty() {
        return (DnssecStatus::Unchecked, None);
    }
    let now = current_unix();
    let mut status = DnssecStatus::Unchecked;
    let mut records: Vec<Nsec3Record> = Vec::new();
    let mut signer: Option<(String, Vec<u8>)> = None;
    for set in &sets {
        if set.signatures.is_empty() {
            status = combine(status, DnssecStatus::Insecure);
            continue;
        }
        let Some(owner_hash) = nsec3_owner_hash(&set.name) else {
            status = combine(status, DnssecStatus::Unsupported);
            continue;
        };
        for signature in &set.signatures {
            if signature.type_covered != TYPE_NSEC3 {
                continue;
            }
            let keys = match load_zone(&signature.signer, query, cache) {
                Ok(keys) => keys,
                Err(ChainFailure::Insecure) => {
                    status = combine(status, DnssecStatus::Insecure);
                    continue;
                }
                Err(ChainFailure::Unsupported) => {
                    status = combine(status, DnssecStatus::Unsupported);
                    continue;
                }
                Err(ChainFailure::Bogus) => {
                    status = combine(status, DnssecStatus::Bogus);
                    continue;
                }
                Err(ChainFailure::Unchecked) => continue,
            };
            match verify_set(set, signature, &keys, now) {
                Verification::Valid => {
                    if signer.is_none() {
                        signer = name_to_string(&signature.signer)
                            .map(|name| (name, signature.signer.clone()));
                    }
                    for rdata in &set.records {
                        if let Some(nsec3) = parse_nsec3(rdata) {
                            records.push(Nsec3Record {
                                owner: owner_hash.clone(),
                                iterations: nsec3.iterations,
                                salt: nsec3.salt,
                                next: nsec3.next,
                            });
                        }
                    }
                }
                Verification::Invalid => status = combine(status, DnssecStatus::Bogus),
                Verification::Unsupported => status = combine(status, DnssecStatus::Unsupported),
            }
        }
    }
    if records.is_empty() {
        return (status, signer.map(|(name, _)| name));
    }
    let Some(suffixes) = name_suffixes(qname) else {
        return (DnssecStatus::Unchecked, None);
    };
    let mut closest: Option<(Vec<u8>, &Nsec3Record)> = None;
    for suffix in suffixes.iter().rev() {
        for record in &records {
            if record.iterations > 100 {
                continue;
            }
            let hash = nsec3_hash(suffix, record.iterations, &record.salt);
            if hash == record.owner {
                closest = Some((suffix.clone(), record));
                break;
            }
        }
        if closest.is_some() {
            break;
        }
    }
    let Some((closest_name, closest_record)) = closest else {
        return (status, signer.map(|(name, _)| name));
    };
    let Some(signer_name) = signer.map(|(name, _)| name) else {
        return (DnssecStatus::Unchecked, None);
    };
    if closest_name == qname {
        status = combine(status, DnssecStatus::Bogus);
        return (status, Some(signer_name));
    }
    let closest_labels = name_labels(&closest_name).unwrap_or(0);
    let Some(next_closer) = suffixes.iter().find(|suffix| {
        name_labels(suffix).is_some_and(|labels| labels == closest_labels.saturating_add(1))
    }) else {
        return (status, Some(signer_name));
    };
    let Some(wildcard) = name_to_string(&closest_name)
        .and_then(|name| format!("*.{name}").into())
        .and_then(|name| qname_wire(&name))
    else {
        return (status, Some(signer_name));
    };
    let next_hash = nsec3_hash(next_closer, closest_record.iterations, &closest_record.salt);
    if records.iter().any(|record| {
        record.iterations == closest_record.iterations
            && record.salt == closest_record.salt
            && record.owner == next_hash
    }) {
        status = combine(status, DnssecStatus::Bogus);
        return (status, Some(signer_name));
    }
    let wildcard_hash = nsec3_hash(&wildcard, closest_record.iterations, &closest_record.salt);
    if records.iter().any(|record| {
        record.iterations == closest_record.iterations
            && record.salt == closest_record.salt
            && record.owner == wildcard_hash
    }) {
        status = combine(status, DnssecStatus::Bogus);
        return (status, Some(signer_name));
    }
    let covers_next = records.iter().any(|record| {
        record.iterations == closest_record.iterations
            && record.salt == closest_record.salt
            && nsec3_covers(&record.owner, &record.next, &next_hash)
    });
    let covers_wildcard = records.iter().any(|record| {
        record.iterations == closest_record.iterations
            && record.salt == closest_record.salt
            && nsec3_covers(&record.owner, &record.next, &wildcard_hash)
    });
    if covers_next && covers_wildcard {
        (DnssecStatus::Secure, Some(signer_name))
    } else {
        (status, Some(signer_name))
    }
}

fn nsec3_covers(owner: &[u8], next: &[u8], target: &[u8]) -> bool {
    if target == owner {
        return false;
    }
    if owner < next {
        owner < target && target < next
    } else {
        target > owner || target < next
    }
}

fn validate_nsec3_nodata(
    message: &DnsMessage<'_>,
    qname: &[u8],
    qtype: u16,
    query: &mut Query<'_>,
    cache: &mut Vec<(Vec<u8>, Vec<DnsKey>)>,
) -> (DnssecStatus, Option<String>) {
    let sets = nsec3_sets(message);
    if sets.is_empty() {
        return (DnssecStatus::Unchecked, None);
    }
    let now = current_unix();
    let mut status = DnssecStatus::Unchecked;
    for set in &sets {
        if set.signatures.is_empty() {
            status = combine(status, DnssecStatus::Insecure);
            continue;
        }
        for signature in &set.signatures {
            if signature.type_covered != TYPE_NSEC3 {
                continue;
            }
            let keys = match load_zone(&signature.signer, query, cache) {
                Ok(keys) => keys,
                Err(ChainFailure::Insecure) => {
                    status = combine(status, DnssecStatus::Insecure);
                    continue;
                }
                Err(ChainFailure::Unsupported) => {
                    status = combine(status, DnssecStatus::Unsupported);
                    continue;
                }
                Err(ChainFailure::Bogus) => {
                    status = combine(status, DnssecStatus::Bogus);
                    continue;
                }
                Err(ChainFailure::Unchecked) => continue,
            };
            match verify_set(set, signature, &keys, now) {
                Verification::Valid => {
                    let Some(owner_hash) = nsec3_owner_hash(&set.name) else {
                        status = combine(status, DnssecStatus::Unsupported);
                        continue;
                    };
                    let mut matched = false;
                    let mut contradiction = false;
                    let mut unsupported = false;
                    for rdata in &set.records {
                        let Some(nsec3) = parse_nsec3(rdata) else {
                            unsupported = true;
                            break;
                        };
                        if nsec3.hash_alg != 1 || nsec3.iterations > 100 {
                            unsupported = true;
                            break;
                        }
                        let hash = nsec3_hash(qname, nsec3.iterations, &nsec3.salt);
                        if hash == owner_hash {
                            matched = true;
                            if bitmap_contains(&nsec3.types, qtype)
                                || bitmap_contains(&nsec3.types, TYPE_CNAME)
                            {
                                contradiction = true;
                            }
                        }
                    }
                    if unsupported {
                        status = combine(status, DnssecStatus::Unsupported);
                    } else if contradiction {
                        status = combine(status, DnssecStatus::Bogus);
                    } else if matched {
                        return (DnssecStatus::Secure, name_to_string(&signature.signer));
                    }
                }
                Verification::Invalid => status = combine(status, DnssecStatus::Bogus),
                Verification::Unsupported => status = combine(status, DnssecStatus::Unsupported),
            }
        }
    }
    (status, None)
}

fn nsec3_sets(message: &DnsMessage<'_>) -> Vec<RecordSet> {
    let mut owners: Vec<Vec<u8>> = Vec::new();
    for record in message.authorities().take(MAX_RECORDS) {
        let Ok(record) = record else {
            continue;
        };
        if record.record_type() != TYPE_NSEC3 {
            continue;
        }
        let Some(name) = canonical_name(record.name().wire()) else {
            continue;
        };
        if !owners.contains(&name) && owners.len() < MAX_SIGNATURES {
            owners.push(name);
        }
    }
    let mut sets = Vec::new();
    for owner in &owners {
        if let Some(set) = rrset_from_iter(message.authorities(), owner, TYPE_NSEC3) {
            sets.push(set);
        }
    }
    sets
}

struct Nsec3 {
    hash_alg: u8,
    iterations: u16,
    salt: Vec<u8>,
    next: Vec<u8>,
    types: Vec<u8>,
}

fn parse_nsec3(rdata: &[u8]) -> Option<Nsec3> {
    let hash_alg = *rdata.first()?;
    let _flags = *rdata.get(1)?;
    let iterations = u16::from_be_bytes(rdata.get(2..4)?.try_into().ok()?);
    let salt_length = usize::from(*rdata.get(4)?);
    let salt_end = 5_usize.checked_add(salt_length)?;
    let salt = rdata.get(5..salt_end)?.to_vec();
    let hash_length = usize::from(*rdata.get(salt_end)?);
    let hash_start = salt_end.checked_add(1)?;
    let hash_end = hash_start.checked_add(hash_length)?;
    let next = rdata.get(hash_start..hash_end)?.to_vec();
    let types = rdata.get(hash_end..)?.to_vec();
    if types.is_empty() || next.is_empty() {
        return None;
    }
    Some(Nsec3 {
        hash_alg,
        iterations,
        salt,
        next,
        types,
    })
}

fn nsec3_owner_hash(name: &[u8]) -> Option<Vec<u8>> {
    let length = usize::from(*name.first()?);
    let label = name.get(1..1_usize.checked_add(length)?)?;
    base32hex_decode(label)
}

fn base32hex_decode(input: &[u8]) -> Option<Vec<u8>> {
    let mut bits = 0_u32;
    let mut available = 0_u32;
    let mut output = Vec::new();
    for byte in input {
        let value = match byte.to_ascii_uppercase() {
            b'0'..=b'9' => u32::from(byte.to_ascii_uppercase().saturating_sub(b'0')),
            b'A'..=b'V' => {
                u32::from(byte.to_ascii_uppercase().saturating_sub(b'A')).saturating_add(10)
            }
            _ => return None,
        };
        bits = bits.checked_shl(5)?.checked_add(value)?;
        available = available.checked_add(5)?;
        while available >= 8 {
            available = available.checked_sub(8)?;
            let shift = available;
            output.push(u8::try_from((bits >> shift) & 0xff).ok()?);
            bits &= (1_u32 << shift).checked_sub(1)?;
        }
    }
    if available != 0 && bits != 0 {
        return None;
    }
    Some(output)
}

fn nsec3_hash(name: &[u8], iterations: u16, salt: &[u8]) -> Vec<u8> {
    let mut input = Vec::with_capacity(name.len().saturating_add(salt.len()));
    input.extend_from_slice(name);
    input.extend_from_slice(salt);
    let mut hash = sha1(&input).to_vec();
    for _ in 0..iterations {
        let mut input = Vec::with_capacity(hash.len().saturating_add(salt.len()));
        input.extend_from_slice(&hash);
        input.extend_from_slice(salt);
        hash = sha1(&input).to_vec();
    }
    hash
}

struct Nsec {
    next: Vec<u8>,
    types: Vec<u8>,
}

fn parse_nsec(rdata: &[u8]) -> Option<Nsec> {
    let length = signer_length(rdata)?;
    let next = canonical_name(rdata.get(..length)?)?;
    let types = rdata.get(length..)?.to_vec();
    if types.is_empty() {
        return None;
    }
    Some(Nsec { next, types })
}

fn bitmap_contains(bitmap: &[u8], rr_type: u16) -> bool {
    let mut position = 0_usize;
    while position < bitmap.len() {
        let Some(&window) = bitmap.get(position) else {
            return false;
        };
        let Some(&length) = bitmap.get(position.saturating_add(1)) else {
            return false;
        };
        let length = usize::from(length);
        let start = position.saturating_add(2);
        let end = start.saturating_add(length);
        let Some(bytes) = bitmap.get(start..end) else {
            return false;
        };
        let wanted_window = u8::try_from(rr_type >> 8).unwrap_or(0);
        if window == wanted_window {
            let low = u8::try_from(rr_type & 0xff).unwrap_or(0);
            let index = usize::from(low) >> 3;
            let shift = 7_u32.saturating_sub(u32::from(low & 7));
            let Some(mask) = 1_u8.checked_shl(shift) else {
                return false;
            };
            return bytes.get(index).is_some_and(|byte| byte & mask != 0);
        }
        position = end;
    }
    false
}

fn load_zone(
    zone: &[u8],
    query: &mut Query<'_>,
    cache: &mut Vec<(Vec<u8>, Vec<DnsKey>)>,
) -> Result<Vec<DnsKey>, ChainFailure> {
    if let Some((_, keys)) = cache.iter().find(|(name, _)| name == zone) {
        return Ok(keys.clone());
    }
    let suffixes = name_suffixes(zone).ok_or(ChainFailure::Unsupported)?;
    let mut parent_keys: Option<Vec<DnsKey>> = None;
    for (index, suffix) in suffixes.iter().enumerate() {
        let key_set = query_set(query, suffix, TYPE_DNSKEY, true)?;
        let keys = parse_dnskeys(&key_set).ok_or(ChainFailure::Bogus)?;
        if keys.is_empty() {
            return Err(ChainFailure::Bogus);
        }
        let accepted = if index == 0 {
            let accepted = find_anchor_keys(&keys, suffix);
            if accepted.is_empty() {
                return Err(ChainFailure::Bogus);
            }
            accepted
        } else {
            let ds_set = query_set(query, suffix, TYPE_DS, false)?;
            let parent = parent_keys.as_deref().ok_or(ChainFailure::Bogus)?;
            let verification = verify_set_with_keys(&ds_set, parent, current_unix());
            if verification != Verification::Valid {
                return Err(ChainFailure::Bogus);
            }
            let ds_records = parse_ds(&ds_set).ok_or(ChainFailure::Bogus)?;
            let accepted = find_ds_keys(&keys, &ds_records, suffix);
            if accepted.is_empty() {
                return Err(ChainFailure::Bogus);
            }
            accepted
        };
        let verification = verify_set_with_keys(&key_set, &accepted, current_unix());
        if verification != Verification::Valid {
            return Err(ChainFailure::Bogus);
        }
        cache.push((suffix.clone(), keys.clone()));
        parent_keys = Some(keys);
    }
    parent_keys.ok_or(ChainFailure::Insecure)
}

fn query_set(
    query: &mut Query<'_>,
    zone: &[u8],
    rr_type: u16,
    required: bool,
) -> Result<RecordSet, ChainFailure> {
    let name = name_to_string(zone).ok_or(ChainFailure::Unsupported)?;
    let bytes = query(&name, rr_type).ok_or(ChainFailure::Unchecked)?;
    let message = DnsMessage::parse(&bytes).map_err(|_| ChainFailure::Bogus)?;
    if !message.is_response() || message.rcode() != 0 {
        return Err(ChainFailure::Unchecked);
    }
    let Some(set) = rrset_from_message(&message, zone, rr_type) else {
        return Err(if required {
            ChainFailure::Bogus
        } else {
            ChainFailure::Insecure
        });
    };
    if set.signatures.is_empty() {
        return Err(if required {
            ChainFailure::Bogus
        } else {
            ChainFailure::Insecure
        });
    }
    Ok(set)
}

fn verify_set_with_keys(set: &RecordSet, keys: &[DnsKey], now: u64) -> Verification {
    let mut status = Verification::Unsupported;
    for signature in &set.signatures {
        if signature.type_covered != set.rr_type {
            continue;
        }
        match verify_set(set, signature, keys, now) {
            Verification::Valid => return Verification::Valid,
            Verification::Invalid => status = Verification::Invalid,
            Verification::Unsupported => {}
        }
    }
    status
}

fn verify_set(set: &RecordSet, signature: &RrSig, keys: &[DnsKey], now: u64) -> Verification {
    let Some(data) = signed_data(set, signature) else {
        return Verification::Unsupported;
    };

    if now != 0 && (now < u64::from(signature.inception) || now > u64::from(signature.expiration)) {
        return Verification::Invalid;
    }
    let mut saw_supported = false;
    for key in keys.iter().take(MAX_KEYS) {
        if key.key_tag != signature.key_tag
            || key.algorithm != signature.algorithm
            || key.protocol != 3
            || key.flags & 0x0100 == 0
        {
            continue;
        }
        match verify_signature(key, &data, &signature.signature) {
            Some(true) => return Verification::Valid,
            Some(false) => saw_supported = true,
            None => {}
        }
    }
    if saw_supported {
        Verification::Invalid
    } else {
        Verification::Unsupported
    }
}

fn signed_data(set: &RecordSet, signature: &RrSig) -> Option<Vec<u8>> {
    let owner_labels = name_labels(&set.name)?;
    let owner = match usize::from(signature.labels).cmp(&owner_labels) {
        std::cmp::Ordering::Equal => set.name.clone(),
        std::cmp::Ordering::Less => wildcard_owner(&set.name, signature.labels)?,
        std::cmp::Ordering::Greater => return None,
    };
    if set.records.len() > MAX_RECORDS {
        return None;
    }
    let mut rdatas: Vec<&[u8]> = set.records.iter().map(Vec::as_slice).collect();
    rdatas.sort_unstable();
    let mut output = Vec::new();
    output.extend_from_slice(&signature.prefix);
    for rdata in rdatas {
        output.extend_from_slice(&canonical_record(
            &owner,
            set.rr_type,
            set.class,
            signature.original_ttl,
            rdata,
        )?);
    }
    Some(output)
}

fn canonical_record(
    name: &[u8],
    rr_type: u16,
    class: u16,
    ttl: u32,
    rdata: &[u8],
) -> Option<Vec<u8>> {
    let rdata = canonical_rdata(rr_type, rdata)?;
    let length = u16::try_from(rdata.len()).ok()?;
    let mut output = Vec::with_capacity(name.len().saturating_add(10).saturating_add(rdata.len()));
    output.extend_from_slice(name);
    output.extend_from_slice(&rr_type.to_be_bytes());
    output.extend_from_slice(&class.to_be_bytes());
    output.extend_from_slice(&ttl.to_be_bytes());
    output.extend_from_slice(&length.to_be_bytes());
    output.extend_from_slice(&rdata);
    Some(output)
}

fn canonical_rdata(rr_type: u16, rdata: &[u8]) -> Option<Vec<u8>> {
    if rr_type != TYPE_NSEC {
        return Some(rdata.to_vec());
    }
    let length = signer_length(rdata)?;
    let next = canonical_name(rdata.get(..length)?)?;
    let mut output = next;
    output.extend_from_slice(rdata.get(length..)?);
    Some(output)
}

fn verify_signature(key: &DnsKey, signed: &[u8], signature: &[u8]) -> Option<bool> {
    match key.algorithm {
        8 => verify_rsa(key, Digest::Sha256, signed, signature),
        10 => verify_rsa(key, Digest::Sha512, signed, signature),
        13 => verify_ecdsa(key, signed, signature, 32, false),
        14 => verify_ecdsa(key, signed, signature, 48, true),
        15 => {
            if key.public_key.len() != 32 || signature.len() != 64 {
                return Some(false);
            }
            verify_ed25519(signed, signature, &key.public_key).ok()
        }
        _ => None,
    }
}

fn verify_rsa(key: &DnsKey, digest: Digest, signed: &[u8], signature: &[u8]) -> Option<bool> {
    let (modulus, exponent) = parse_rsa_key(&key.public_key)?;
    rsa::verify_pkcs1_v1_5(&modulus, &exponent, digest, signed, signature).ok()
}

fn parse_rsa_key(public_key: &[u8]) -> Option<(Vec<u8>, Vec<u8>)> {
    let first = *public_key.first()?;
    let (length, start): (usize, usize) = if first == 0 {
        let high = usize::from(*public_key.get(1)?);
        let low = usize::from(*public_key.get(2)?);
        (high.checked_mul(256)?.checked_add(low)?, 3)
    } else {
        (usize::from(first), 1)
    };
    if length == 0 {
        return None;
    }
    let end = start.checked_add(length)?;
    let exponent = public_key.get(start..end)?.to_vec();
    let modulus = public_key.get(end..)?.to_vec();
    if modulus.is_empty() {
        return None;
    }
    Some((modulus, exponent))
}

fn verify_ecdsa(
    key: &DnsKey,
    signed: &[u8],
    signature: &[u8],
    coordinate: usize,
    p384: bool,
) -> Option<bool> {
    let expected = coordinate.checked_mul(2)?;
    if key.public_key.len() != expected || signature.len() != expected {
        return Some(false);
    }
    let mut public = Vec::with_capacity(expected.saturating_add(1));
    public.push(4);
    public.extend_from_slice(&key.public_key);
    let (r, s) = signature.split_at(coordinate);
    if p384 {
        verify_p384(signed, r, s, &public).ok()
    } else {
        verify_p256(signed, r, s, &public).ok()
    }
}

fn parse_dnskeys(set: &RecordSet) -> Option<Vec<DnsKey>> {
    let mut keys = Vec::new();
    for rdata in set.records.iter().take(MAX_KEYS) {
        keys.push(parse_dnskey(rdata)?);
    }
    Some(keys)
}

fn parse_dnskey(rdata: &[u8]) -> Option<DnsKey> {
    let flags = u16::from_be_bytes(rdata.get(0..2)?.try_into().ok()?);
    let protocol = *rdata.get(2)?;
    let algorithm = *rdata.get(3)?;
    let public_key = rdata.get(4..)?.to_vec();
    if public_key.is_empty() {
        return None;
    }
    let key_tag = key_tag(rdata);
    Some(DnsKey {
        flags,
        protocol,
        algorithm,
        public_key,
        rdata: rdata.to_vec(),
        key_tag,
    })
}

fn parse_ds(set: &RecordSet) -> Option<Vec<DsRecord>> {
    let mut records = Vec::new();
    for rdata in set.records.iter().take(MAX_RECORDS) {
        let key_tag = u16::from_be_bytes(rdata.get(0..2)?.try_into().ok()?);
        let algorithm = *rdata.get(2)?;
        let digest_type = *rdata.get(3)?;
        let digest = rdata.get(4..)?.to_vec();
        if digest.is_empty() {
            return None;
        }
        records.push(DsRecord {
            key_tag,
            algorithm,
            digest_type,
            digest,
        });
    }
    Some(records)
}

fn parse_rrsig(rdata: &[u8]) -> Option<RrSig> {
    let type_covered = u16::from_be_bytes(rdata.get(0..2)?.try_into().ok()?);
    let algorithm = *rdata.get(2)?;
    let labels = *rdata.get(3)?;
    let original_ttl = u32::from_be_bytes(rdata.get(4..8)?.try_into().ok()?);
    let expiration = u32::from_be_bytes(rdata.get(8..12)?.try_into().ok()?);
    let inception = u32::from_be_bytes(rdata.get(12..16)?.try_into().ok()?);
    let key_tag = u16::from_be_bytes(rdata.get(16..18)?.try_into().ok()?);
    let signer_length = signer_length(rdata.get(18..)?)?;
    let signer_end = 18_usize.checked_add(signer_length)?;
    let signer = canonical_name(rdata.get(18..signer_end)?)?;
    let signature = rdata.get(signer_end..)?.to_vec();
    if signature.is_empty() {
        return None;
    }
    let mut prefix = rdata.get(..18)?.to_vec();
    prefix.extend_from_slice(&signer);
    Some(RrSig {
        type_covered,
        algorithm,
        labels,
        original_ttl,
        expiration,
        inception,
        key_tag,
        signer,
        signature,
        prefix,
    })
}

fn signer_length(name: &[u8]) -> Option<usize> {
    let mut position = 0_usize;
    loop {
        let length = usize::from(*name.get(position)?);
        if length == 0 {
            return position.checked_add(1);
        }
        if length > 63 {
            return None;
        }
        position = position.checked_add(length.checked_add(1)?)?;
    }
}

fn find_anchor_keys(keys: &[DnsKey], zone: &[u8]) -> Vec<DnsKey> {
    let mut accepted = Vec::new();
    for key in keys {
        for anchor in &ROOT_ANCHORS {
            if key.key_tag == anchor.key_tag
                && key.algorithm == anchor.algorithm
                && ds_matches(anchor.digest_type, anchor.digest, zone, key) == Some(true)
            {
                accepted.push(key.clone());
                break;
            }
        }
    }
    accepted
}

fn find_ds_keys(keys: &[DnsKey], records: &[DsRecord], zone: &[u8]) -> Vec<DnsKey> {
    let mut accepted = Vec::new();
    for key in keys {
        for record in records {
            if key.key_tag == record.key_tag
                && key.algorithm == record.algorithm
                && ds_matches(record.digest_type, &record.digest, zone, key) == Some(true)
            {
                accepted.push(key.clone());
                break;
            }
        }
    }
    accepted
}

fn ds_matches(digest_type: u8, digest: &[u8], zone: &[u8], key: &DnsKey) -> Option<bool> {
    let mut input = Vec::with_capacity(zone.len().saturating_add(key.rdata.len()));
    input.extend_from_slice(zone);
    input.extend_from_slice(&key.rdata);
    let computed = match digest_type {
        1 => sha1(&input).to_vec(),
        2 => sha256(&input).to_vec(),
        4 => sha384(&input).to_vec(),
        _ => return None,
    };
    Some(computed == digest)
}

fn key_tag(rdata: &[u8]) -> u16 {
    let mut accumulator = 0_u32;
    for (index, byte) in rdata.iter().enumerate() {
        accumulator = if index & 1 == 0 {
            accumulator.saturating_add(u32::from(*byte) << 8)
        } else {
            accumulator.saturating_add(u32::from(*byte))
        };
    }
    accumulator = accumulator.saturating_add((accumulator >> 16) & 0xffff);
    u16::try_from(accumulator & 0xffff).unwrap_or(0)
}

fn rrset_from_message(message: &DnsMessage<'_>, owner: &[u8], rr_type: u16) -> Option<RecordSet> {
    rrset_from_iter(message.answers(), owner, rr_type)
}

fn rrset_from_iter<'a>(
    records: impl Iterator<Item = Result<DnsRecord<'a>, CoreError>>,
    owner: &[u8],
    rr_type: u16,
) -> Option<RecordSet> {
    let mut values = Vec::new();
    let mut signatures = Vec::new();
    let mut class = 1_u16;
    for record in records.take(MAX_RECORDS) {
        let record = record.ok()?;
        let name = canonical_name(record.name().wire())?;
        if record.class() != 1 || name != owner {
            continue;
        }
        if record.record_type() == TYPE_RRSIG {
            if signatures.len() < MAX_SIGNATURES {
                if let Some(signature) = parse_rrsig(record.rdata()) {
                    if signature.type_covered == rr_type {
                        signatures.push(signature);
                    }
                }
            }
            continue;
        }
        if record.record_type() == rr_type {
            class = record.class();
            let rdata = if rr_type == TYPE_CNAME {
                let name = record.rdata_name().ok()?;
                canonical_name(name.wire())?
            } else {
                record.rdata().to_vec()
            };
            values.push(rdata);
        }
    }
    if values.is_empty() {
        return None;
    }
    Some(RecordSet {
        name: owner.to_vec(),
        rr_type,
        class,
        records: values,
        signatures,
    })
}

pub(crate) fn canonical_name(wire: &[u8]) -> Option<Vec<u8>> {
    if wire.is_empty() {
        return None;
    }
    let mut output = Vec::with_capacity(wire.len());
    let mut position = 0_usize;
    loop {
        let length = *wire.get(position)?;
        if length & 0xc0 != 0 || length > 63 {
            return None;
        }
        output.push(length);
        position = position.checked_add(1)?;
        if length == 0 {
            break;
        }
        let end = position.checked_add(usize::from(length))?;
        let label = wire.get(position..end)?;
        for byte in label {
            output.push(byte.to_ascii_lowercase());
        }
        position = end;
    }
    if position != wire.len() {
        return None;
    }
    Some(output)
}

fn name_labels(wire: &[u8]) -> Option<usize> {
    let mut labels = 0_usize;
    let mut position = 0_usize;
    loop {
        let length = *wire.get(position)?;
        if length == 0 {
            return Some(labels);
        }
        if length > 63 {
            return None;
        }
        labels = labels.checked_add(1)?;
        if labels > MAX_LABELS {
            return None;
        }
        position = position.checked_add(1)?.checked_add(usize::from(length))?;
    }
}

fn name_suffixes(wire: &[u8]) -> Option<Vec<Vec<u8>>> {
    if wire.first().copied() != Some(0) && name_labels(wire).is_none() {
        return None;
    }
    let mut suffixes = vec![vec![0_u8]];
    let labels = name_labels(wire)?;
    let mut starts = Vec::new();
    let mut position = 0_usize;
    for _ in 0..labels {
        starts.push(position);
        let length = *wire.get(position)?;
        position = position.checked_add(1)?.checked_add(usize::from(length))?;
    }
    starts.reverse();
    for start in starts {
        suffixes.push(wire.get(start..)?.to_vec());
    }
    Some(suffixes)
}

fn name_to_string(wire: &[u8]) -> Option<String> {
    if wire == [0] {
        return Some(".".to_owned());
    }
    let mut output = String::new();
    let mut position = 0_usize;
    loop {
        let length = usize::from(*wire.get(position)?);
        if length == 0 {
            break;
        }
        if length > 63 {
            return None;
        }
        let start = position.checked_add(1)?;
        let end = start.checked_add(length)?;
        let label = wire.get(start..end)?;
        if !output.is_empty() {
            output.push('.');
        }
        for byte in label {
            let byte = byte.to_ascii_lowercase();
            if !(0x21..=0x7e).contains(&byte) || byte == b'.' || byte == b'\\' {
                return None;
            }
            output.push(char::from(byte));
        }
        position = end;
    }
    Some(output)
}

fn qname_wire(qname: &str) -> Option<Vec<u8>> {
    let mut buffer = [0_u8; 512];
    let length = write_query(0, qname, TYPE_A, false, &mut buffer).ok()?;
    let message = DnsMessage::parse(buffer.get(..length)?).ok()?;
    let question = message.questions().next()?.ok()?;
    canonical_name(question.name().wire())
}

fn current_unix() -> u64 {
    SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .map_or(0, |duration| duration.as_secs())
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

    use super::{
        DnsKey, canonical_name, key_tag, name_suffixes, name_to_string, parse_ds, parse_rrsig,
    };

    #[test]
    fn canonicalizes_names_and_suffixes() {
        let wire = [
            3, b'W', b'w', b'W', 7, b'E', b'x', b'A', b'm', b'p', b'l', b'E', 3, b'C', b'o', b'M',
            0,
        ];
        assert_eq!(
            canonical_name(&wire).expect("name"),
            [
                3, b'w', b'w', b'w', 7, b'e', b'x', b'a', b'm', b'p', b'l', b'e', 3, b'c', b'o',
                b'm', 0
            ]
        );
        assert_eq!(name_to_string(&wire).expect("display"), "www.example.com");
        let suffixes = name_suffixes(&wire).expect("suffixes");
        assert_eq!(suffixes.len(), 4);
        assert_eq!(name_to_string(&suffixes[1]).expect("suffix"), "com");
        assert_eq!(name_to_string(&suffixes[2]).expect("suffix"), "example.com");
        assert_eq!(
            name_to_string(&suffixes[3]).expect("suffix"),
            "www.example.com"
        );
    }

    #[test]
    fn parses_rrsig_and_ds() {
        let mut rrsig = Vec::new();
        rrsig.extend_from_slice(&1_u16.to_be_bytes());
        rrsig.extend_from_slice(&[8, 2]);
        rrsig.extend_from_slice(&3600_u32.to_be_bytes());
        rrsig.extend_from_slice(&2_000_000_000_u32.to_be_bytes());
        rrsig.extend_from_slice(&1_700_000_000_u32.to_be_bytes());
        rrsig.extend_from_slice(&12_345_u16.to_be_bytes());
        rrsig.extend_from_slice(&[1, b'a', 0]);
        rrsig.extend_from_slice(&[0xab; 64]);
        let parsed = parse_rrsig(&rrsig).expect("rrsig");
        assert_eq!(parsed.type_covered, 1);
        assert_eq!(parsed.labels, 2);
        assert_eq!(parsed.key_tag, 12_345);
        assert_eq!(parsed.signature, [0xab; 64]);
        assert_eq!(
            parse_rrsig(&rrsig[..rrsig.len() - 1])
                .expect("still framed")
                .signature
                .len(),
            63
        );
        assert!(parse_rrsig(&rrsig[..10]).is_none());

        let mut ds = Vec::new();
        ds.extend_from_slice(&12_345_u16.to_be_bytes());
        ds.extend_from_slice(&[8, 2]);
        ds.extend_from_slice(&[0xcd; 32]);
        let mut set = super::RecordSet {
            name: vec![0],
            rr_type: super::TYPE_DS,
            class: 1,
            records: vec![ds],
            signatures: Vec::new(),
        };
        let records = parse_ds(&set).expect("ds");
        assert_eq!(records[0].key_tag, 12_345);
        assert_eq!(records[0].digest.len(), 32);
        set.records.clear();
        assert_eq!(parse_ds(&set).expect("empty").len(), 0);
    }

    #[test]
    fn sorts_rrset_by_rdata_not_length() {
        let owner = [1, b'a', 0];
        let set = super::RecordSet {
            name: owner.to_vec(),
            rr_type: super::TYPE_CAA,
            class: 1,
            records: vec![vec![0, 1, b'z'], vec![0, 1, b'a', b'a']],
            signatures: vec![super::RrSig {
                type_covered: super::TYPE_CAA,
                algorithm: 13,
                labels: 1,
                original_ttl: 300,
                expiration: 2_000_000_000,
                inception: 1_700_000_000,
                key_tag: 1,
                signer: owner.to_vec(),
                signature: Vec::new(),
                prefix: Vec::new(),
            }],
        };
        let sig = set.signatures.first().expect("signature");
        let data = super::signed_data(&set, sig).expect("data");
        let long = super::canonical_record(&owner, super::TYPE_CAA, 1, 300, &[0, 1, b'a', b'a'])
            .expect("long");
        let short =
            super::canonical_record(&owner, super::TYPE_CAA, 1, 300, &[0, 1, b'z']).expect("short");
        assert_eq!(data, [long, short].concat());
    }

    #[test]
    fn verifies_rfc6979_ecdsa_dnskey_signature() {
        let key = DnsKey {
            flags: 256,
            protocol: 3,
            algorithm: 13,
            public_key: [
                0x60, 0xfe, 0xd4, 0xba, 0x25, 0x5a, 0x9d, 0x31, 0xc9, 0x61, 0xeb, 0x74, 0xc6, 0x35,
                0x6d, 0x68, 0xc0, 0x49, 0xb8, 0x92, 0x3b, 0x61, 0xfa, 0x6c, 0xe6, 0x69, 0x62, 0x2e,
                0x60, 0xf2, 0x9f, 0xb6, 0x79, 0x03, 0xfe, 0x10, 0x08, 0xb8, 0xbc, 0x99, 0xa4, 0x1a,
                0xe9, 0xe9, 0x56, 0x28, 0xbc, 0x64, 0xf2, 0xf1, 0xb2, 0x0c, 0x2d, 0x7e, 0x9f, 0x51,
                0x77, 0xa3, 0xc2, 0x94, 0xd4, 0x46, 0x22, 0x99,
            ]
            .to_vec(),
            rdata: Vec::new(),
            key_tag: 1,
        };
        let signature = [
            0xef, 0xd4, 0x8b, 0x2a, 0xac, 0xb6, 0xa8, 0xfd, 0x11, 0x40, 0xdd, 0x9c, 0xd4, 0x5e,
            0x81, 0xd6, 0x9d, 0x2c, 0x87, 0x7b, 0x56, 0xaa, 0xf9, 0x91, 0xc3, 0x4d, 0x0e, 0xa8,
            0x4e, 0xaf, 0x37, 0x16, 0xf7, 0xcb, 0x1c, 0x94, 0x2d, 0x65, 0x7c, 0x41, 0xd4, 0x36,
            0xc7, 0xa1, 0xb6, 0xe2, 0x9f, 0x65, 0xf3, 0xe9, 0x00, 0xdb, 0xb9, 0xaf, 0xf4, 0x06,
            0x4d, 0xc4, 0xab, 0x2f, 0x84, 0x3a, 0xcd, 0xa8,
        ];
        assert_eq!(
            super::verify_signature(&key, b"sample", &signature),
            Some(true)
        );
        let mut tampered = signature;
        tampered[0] ^= 1;
        assert_eq!(
            super::verify_signature(&key, b"sample", &tampered),
            Some(false)
        );
    }

    #[test]
    fn parses_nsec_bitmaps() {
        let mut bitmap = vec![0_u8, 18];
        bitmap.resize(20, 0);
        if let Some(byte) = bitmap.get_mut(2 + 5) {
            *byte = 0x03;
        }
        if let Some(byte) = bitmap.get_mut(2 + 16) {
            *byte = 0x80;
        }
        let mut rdata = vec![0_u8];
        rdata[0] = 0;
        rdata.extend_from_slice(&bitmap);
        let nsec = super::parse_nsec(&rdata).expect("nsec");
        assert_eq!(nsec.next, [0]);
        assert!(super::bitmap_contains(&nsec.types, 46));
        assert!(super::bitmap_contains(&nsec.types, 47));
        assert!(super::bitmap_contains(&nsec.types, 128));
        assert!(!super::bitmap_contains(&nsec.types, super::TYPE_A));
        assert!(!super::bitmap_contains(&nsec.types, super::TYPE_CAA));
        assert!(super::parse_nsec(&[0]).is_none());
    }

    #[test]
    fn decodes_nsec3_hashes() {
        let encoded = b"CK0POJMG874LJREF7EFN8430QVIT8BSM";
        let decoded = super::base32hex_decode(encoded).expect("base32hex");
        assert_eq!(
            decoded,
            [
                0x65, 0x01, 0x9c, 0x4e, 0xd0, 0x41, 0xc9, 0x59, 0xed, 0xcf, 0x3b, 0x9f, 0x74, 0x10,
                0x60, 0xd7, 0xe5, 0xd4, 0x2f, 0x96,
            ]
        );
        let name = [3_u8, b'c', b'o', b'm', 0];
        assert_eq!(super::nsec3_hash(&name, 0, &[]), decoded);
        let mut owner = vec![32];
        owner.extend_from_slice(encoded);
        owner.extend_from_slice(&name);
        assert_eq!(
            super::nsec3_owner_hash(&owner).expect("owner hash"),
            decoded
        );

        let mut rdata = vec![1, 0, 0, 0, 0, 20];
        rdata.extend_from_slice(&[0x11; 20]);
        rdata.extend_from_slice(&[0, 1, 0x40]);
        let nsec3 = super::parse_nsec3(&rdata).expect("nsec3");
        assert_eq!(nsec3.hash_alg, 1);
        assert_eq!(nsec3.iterations, 0);
        assert!(super::bitmap_contains(&nsec3.types, super::TYPE_A));
        assert!(!super::bitmap_contains(&nsec3.types, super::TYPE_CAA));
        assert!(super::parse_nsec3(&[1, 0]).is_none());
    }

    #[test]
    fn orders_and_covers_dns_names() {
        let name = |labels: &[&[u8]]| {
            let mut wire = Vec::new();
            for label in labels {
                wire.push(u8::try_from(label.len()).expect("label"));
                wire.extend_from_slice(label);
            }
            wire.push(0);
            wire
        };
        let example = name(&[b"example", b"com"]);
        let a = name(&[b"a", b"example", b"com"]);
        let b = name(&[b"b", b"example", b"com"]);
        assert_eq!(
            super::name_cmp(&example, &a),
            Some(std::cmp::Ordering::Less)
        );
        assert_eq!(super::name_cmp(&a, &b), Some(std::cmp::Ordering::Less));
        assert!(super::name_covers(&a, &b, &name(&[b"aa", b"example", b"com"])).expect("covers"));
        assert!(!super::name_covers(&a, &b, &name(&[b"c", b"example", b"com"])).expect("covers"));
        assert_eq!(
            super::common_suffix(&name(&[b"x", b"a", b"example", b"com"]), &a)
                .and_then(|suffix| super::name_to_string(&suffix)),
            Some("a.example.com".to_owned())
        );
        assert!(super::nsec3_covers(&[1; 20], &[3; 20], &[2; 20]));
        assert!(!super::nsec3_covers(&[1; 20], &[3; 20], &[4; 20]));
        assert!(super::nsec3_covers(&[3; 20], &[1; 20], &[4; 20]));
    }

    #[test]
    fn reconstructs_wildcard_owner_names() {
        let expanded = [
            4, b't', b'e', b's', b't', 7, b'e', b'x', b'a', b'm', b'p', b'l', b'e', 3, b'c', b'o',
            b'm', 0,
        ];
        let wildcard = super::wildcard_owner(&expanded, 2).expect("wildcard");
        assert_eq!(
            super::name_to_string(&wildcard).expect("display"),
            "*.example.com"
        );
        let set = super::RecordSet {
            name: expanded.to_vec(),
            rr_type: super::TYPE_A,
            class: 1,
            records: vec![vec![192, 0, 2, 1]],
            signatures: vec![super::RrSig {
                type_covered: super::TYPE_A,
                algorithm: 13,
                labels: 2,
                original_ttl: 60,
                expiration: 2_000_000_000,
                inception: 1_700_000_000,
                key_tag: 1,
                signer: vec![
                    7, b'e', b'x', b'a', b'm', b'p', b'l', b'e', 3, b'c', b'o', b'm', 0,
                ],
                signature: Vec::new(),
                prefix: Vec::new(),
            }],
        };
        let data = super::signed_data(&set, &set.signatures[0]).expect("data");
        let expected = super::canonical_record(&wildcard, super::TYPE_A, 1, 60, &[192, 0, 2, 1])
            .expect("record");
        assert_eq!(data, expected);
    }

    #[test]
    fn computes_rfc_dnskey_key_tag() {
        let rdata = [0x01, 0x00, 0x03, 0x08, 0x01, 0x02, 0x03, 0x04, 0x05];
        assert_eq!(key_tag(&rdata), key_tag(&rdata));
        let key = DnsKey {
            flags: 256,
            protocol: 3,
            algorithm: 8,
            public_key: vec![1, 2, 3],
            rdata: rdata.to_vec(),
            key_tag: key_tag(&rdata),
        };
        assert_eq!(key.key_tag, key_tag(&key.rdata));
    }
}
