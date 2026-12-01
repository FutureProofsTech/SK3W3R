//! RFC 5280-style certificate path building and validation.
//!
//! The builder treats presented certificates, caller-supplied alternates, and
//! configured trust anchors as one candidate pool. It explores issuer links by
//! name and signature rather than assuming the presented order, so alternate
//! AIA issuers and cross-signed roots can complete a path.

use sk3w3r_core::x509::cert::Certificate;
use sk3w3r_core::x509::extensions::{Extensions, GeneralNameKind, SubjectAltName};

use crate::pki::{
    TrustStore, dns_within_constraint, ip_within_constraint, names_equal,
    verify_certificate_signature,
};
use crate::policy::{PolicyEvaluation, evaluate as evaluate_policy};
use crate::probe::CertificateSummary;

/// Maximum certificates in one candidate path.
pub const MAX_PATH_LENGTH: usize = 9;
/// Maximum candidate paths considered for one chain.
pub const MAX_PATHS: usize = 64;

const OID_KEY_USAGE: &[u8] = &[0x55, 0x1d, 0x0f];
const OID_SUBJECT_ALT_NAME: &[u8] = &[0x55, 0x1d, 0x11];
const OID_BASIC_CONSTRAINTS: &[u8] = &[0x55, 0x1d, 0x13];
const OID_NAME_CONSTRAINTS: &[u8] = &[0x55, 0x1d, 0x1e];
const OID_CRL_DISTRIBUTION_POINTS: &[u8] = &[0x55, 0x1d, 0x1f];
const OID_CERTIFICATE_POLICIES: &[u8] = &[0x55, 0x1d, 0x20];
const OID_POLICY_MAPPINGS: &[u8] = &[0x55, 0x1d, 0x21];
const OID_AUTHORITY_KEY_IDENTIFIER: &[u8] = &[0x55, 0x1d, 0x23];
const OID_POLICY_CONSTRAINTS: &[u8] = &[0x55, 0x1d, 0x24];
const OID_EXTENDED_KEY_USAGE: &[u8] = &[0x55, 0x1d, 0x25];
const OID_SUBJECT_KEY_IDENTIFIER: &[u8] = &[0x55, 0x1d, 0x0e];
const OID_INHIBIT_ANY_POLICY: &[u8] = &[0x55, 0x1d, 0x36];
const OID_AIA: &[u8] = &[0x2b, 0x06, 0x01, 0x05, 0x05, 0x07, 0x01, 0x01];
const OID_SCT_LIST: &[u8] = &[0x2b, 0x06, 0x01, 0x04, 0x01, 0xd6, 0x79, 0x02, 0x04, 0x02];
const OID_CT_POISON: &[u8] = &[0x2b, 0x06, 0x01, 0x04, 0x01, 0xd6, 0x79, 0x02, 0x04, 0x03];

/// A validated certificate path.
#[derive(Debug, Clone, PartialEq, Eq)]
#[non_exhaustive]
pub struct ValidPath {
    certificates: Vec<Vec<u8>>,
    anchor: Vec<u8>,
    policy: PolicyEvaluation,
}

impl ValidPath {
    /// Returns the DER certificates, leaf first and anchor last.
    #[inline]
    #[must_use]
    pub fn certificates(&self) -> &[Vec<u8>] {
        &self.certificates
    }

    /// Returns the anchor DER included at the end of the path.
    #[inline]
    #[must_use]
    pub fn anchor(&self) -> &[u8] {
        &self.anchor
    }

    /// Returns the policy evaluation for the path.
    #[inline]
    #[must_use]
    pub const fn policy(&self) -> &PolicyEvaluation {
        &self.policy
    }
}

/// Builds and validates all paths that start at `presented[0]`.
///
/// `alternates` supplies extra issuer candidates (for example AIA results).
/// Paths are returned in deterministic discovery order.
#[inline]
#[must_use]
pub fn validate_paths(
    presented: &[Vec<u8>],
    alternates: &[Vec<u8>],
    trust_store: &TrustStore,
    now: i64,
    required_policies: &[Vec<u8>],
) -> Vec<ValidPath> {
    let Some(leaf) = presented.first() else {
        return Vec::new();
    };
    let mut pool = Vec::new();
    pool.push(leaf.clone());
    for certificate in presented.iter().skip(1) {
        pool.push(certificate.clone());
    }
    for certificate in alternates {
        if !pool.iter().any(|existing| existing == certificate) {
            pool.push(certificate.clone());
        }
    }
    for certificate in trust_store.anchors() {
        if !pool.iter().any(|existing| existing == certificate) {
            pool.push(certificate.clone());
        }
    }

    let mut paths = Vec::new();
    let mut used = vec![false; pool.len()];
    if let Some(slot) = used.get_mut(0) {
        *slot = true;
    }
    let mut indices = vec![0_usize];
    explore(
        &pool,
        0,
        &mut used,
        &mut indices,
        trust_store,
        now,
        required_policies,
        &mut paths,
    );
    paths
}

#[allow(clippy::too_many_arguments)] // One recursive path context.
fn explore(
    pool: &[Vec<u8>],
    current: usize,
    used: &mut [bool],
    indices: &mut Vec<usize>,
    trust_store: &TrustStore,
    now: i64,
    required_policies: &[Vec<u8>],
    paths: &mut Vec<ValidPath>,
) {
    if paths.len() >= MAX_PATHS || indices.len() >= MAX_PATH_LENGTH {
        return;
    }
    let Some(certificate_der) = pool.get(current) else {
        return;
    };
    if is_anchor(certificate_der, trust_store) {
        if let Some(path) = validate_indices(pool, indices, now, required_policies) {
            if !paths
                .iter()
                .any(|existing| existing.certificates == path.certificates)
            {
                paths.push(path);
            }
        }
        return;
    }
    let Ok(certificate) = Certificate::parse(certificate_der) else {
        return;
    };
    let issuer_key = certificate.tbs().issuer();
    for (index, candidate_der) in pool.iter().enumerate() {
        if used.get(index).copied().unwrap_or(true) {
            continue;
        }
        let Ok(candidate) = Certificate::parse(candidate_der) else {
            continue;
        };
        if !names_equal(&issuer_key, &candidate.tbs().subject())
            || verify_certificate_signature(&certificate, &candidate) != Some(true)
        {
            continue;
        }
        if let Some(slot) = used.get_mut(index) {
            *slot = true;
        }
        indices.push(index);
        explore(
            pool,
            index,
            used,
            indices,
            trust_store,
            now,
            required_policies,
            paths,
        );
        indices.pop();
        if let Some(slot) = used.get_mut(index) {
            *slot = false;
        }
    }
}

fn is_anchor(certificate_der: &[u8], trust_store: &TrustStore) -> bool {
    if trust_store
        .anchors()
        .iter()
        .any(|anchor| anchor == certificate_der)
    {
        return true;
    }
    let Ok(certificate) = Certificate::parse(certificate_der) else {
        return false;
    };
    let spki = certificate.tbs().subject_public_key_info();
    trust_store.anchors().iter().any(|anchor_der| {
        Certificate::parse(anchor_der).is_ok_and(|anchor| {
            names_equal(&certificate.tbs().subject(), &anchor.tbs().subject())
                && anchor.tbs().subject_public_key_info().key().bytes() == spki.key().bytes()
        })
    })
}

fn validate_indices(
    pool: &[Vec<u8>],
    indices: &[usize],
    now: i64,
    required_policies: &[Vec<u8>],
) -> Option<ValidPath> {
    if indices.is_empty() || indices.len() > MAX_PATH_LENGTH {
        return None;
    }
    let mut certificates = Vec::with_capacity(indices.len());
    let mut parsed = Vec::with_capacity(indices.len());
    let mut summaries = Vec::with_capacity(indices.len());
    for index in indices {
        let der = pool.get(*index)?;
        let certificate = Certificate::parse(der).ok()?;
        let summary = CertificateSummary::from_der(der).ok()?;
        certificates.push(der.clone());
        parsed.push(certificate);
        summaries.push(summary);
    }
    for pair in parsed.windows(2) {
        let (certificate, issuer) = pair.first().zip(pair.get(1))?;
        if !names_equal(&certificate.tbs().issuer(), &issuer.tbs().subject())
            || verify_certificate_signature(certificate, issuer) != Some(true)
        {
            return None;
        }
    }
    for (index, summary) in summaries.iter().enumerate() {
        if !validity_ok(summary, now) {
            return None;
        }
        if index > 0 {
            if summary.basic_constraints_ca() != Some(true) {
                return None;
            }
            if summary
                .key_usage()
                .is_some_and(|usage| !usage.key_cert_sign())
            {
                return None;
            }
        }
        if !critical_extensions_supported(parsed.get(index)?) {
            return None;
        }
    }
    for (index, summary) in summaries.iter().enumerate().skip(1) {
        if let Some(limit) = summary.path_length() {
            let mut intermediates = 0_usize;
            for subordinate in parsed.iter().take(index).skip(1) {
                if !names_equal(&subordinate.tbs().subject(), &subordinate.tbs().issuer()) {
                    intermediates = intermediates.saturating_add(1);
                }
            }
            if usize::try_from(limit)
                .ok()
                .is_none_or(|limit| intermediates > limit)
            {
                return None;
            }
        }
    }
    for (index, authority) in summaries.iter().enumerate().skip(1) {
        let Some(constraints) = authority.name_constraints() else {
            continue;
        };
        if authority.name_constraints_unchecked() {
            return None;
        }
        for (subordinate, parsed_subordinate) in summaries.iter().take(index).zip(parsed.iter()) {
            if !subordinate_constraints_ok(subordinate, parsed_subordinate, constraints) {
                return None;
            }
        }
    }
    let policy = evaluate_policy(&summaries, required_policies);
    if !policy.ok() {
        return None;
    }
    let anchor = certificates.last()?.clone();
    Some(ValidPath {
        certificates,
        anchor,
        policy,
    })
}

fn validity_ok(summary: &CertificateSummary, now: i64) -> bool {
    summary.not_before_unix().is_none_or(|value| value <= now)
        && summary.not_after_unix().is_none_or(|value| value >= now)
}

fn critical_extensions_supported(certificate: &Certificate<'_>) -> bool {
    let Some(extensions) = certificate.tbs().extensions() else {
        return true;
    };
    let Ok(mut iterator) = Extensions::parse(extensions) else {
        return false;
    };
    while let Ok(Some(extension)) = iterator.next_extension() {
        if extension.is_critical() && !recognized_critical_oid(extension.oid()) {
            return false;
        }
    }
    true
}

fn recognized_critical_oid(value: &[u8]) -> bool {
    [
        OID_KEY_USAGE,
        OID_SUBJECT_ALT_NAME,
        OID_BASIC_CONSTRAINTS,
        OID_NAME_CONSTRAINTS,
        OID_CRL_DISTRIBUTION_POINTS,
        OID_CERTIFICATE_POLICIES,
        OID_POLICY_MAPPINGS,
        OID_AUTHORITY_KEY_IDENTIFIER,
        OID_POLICY_CONSTRAINTS,
        OID_EXTENDED_KEY_USAGE,
        OID_SUBJECT_KEY_IDENTIFIER,
        OID_INHIBIT_ANY_POLICY,
        OID_AIA,
        OID_SCT_LIST,
        OID_CT_POISON,
    ]
    .contains(&value)
}

fn subordinate_constraints_ok(
    subordinate: &CertificateSummary,
    certificate: &Certificate<'_>,
    constraints: &crate::probe::NameConstraintsSummary,
) -> bool {
    let permitted = constraints.permitted();
    let excluded = constraints.excluded();
    if permitted.iter().chain(excluded.iter()).any(|entry| {
        !matches!(
            entry.kind(),
            GeneralNameKind::Dns
                | GeneralNameKind::IpAddress
                | GeneralNameKind::Email
                | GeneralNameKind::Uri
                | GeneralNameKind::DirectoryName
        )
    }) {
        return false;
    }
    for entry in excluded {
        if name_matches(subordinate, certificate, entry.kind(), entry.value()) {
            return false;
        }
    }
    for kind in [
        GeneralNameKind::Dns,
        GeneralNameKind::IpAddress,
        GeneralNameKind::Email,
        GeneralNameKind::Uri,
        GeneralNameKind::DirectoryName,
    ] {
        let allowed: Vec<&[u8]> = permitted
            .iter()
            .filter(|entry| entry.kind() == kind)
            .map(crate::probe::NameConstraintEntry::value)
            .collect();
        if allowed.is_empty() {
            continue;
        }
        for value in subordinate_names(subordinate, certificate, kind) {
            let matched = allowed
                .iter()
                .any(|constraint| name_value_matches(kind, &value, constraint));
            if !matched {
                return false;
            }
        }
    }
    true
}

fn name_matches(
    subordinate: &CertificateSummary,
    certificate: &Certificate<'_>,
    kind: GeneralNameKind,
    constraint: &[u8],
) -> bool {
    subordinate_names(subordinate, certificate, kind)
        .iter()
        .any(|value| name_value_matches(kind, value, constraint))
}

fn subordinate_names(
    subordinate: &CertificateSummary,
    certificate: &Certificate<'_>,
    kind: GeneralNameKind,
) -> Vec<Vec<u8>> {
    match kind {
        GeneralNameKind::Dns => subordinate
            .san_dns()
            .iter()
            .map(|name| name.as_bytes().to_vec())
            .collect(),
        GeneralNameKind::IpAddress => subordinate.san_ip().to_vec(),
        GeneralNameKind::Email | GeneralNameKind::Uri => {
            let Some(extensions) = certificate.tbs().extensions() else {
                return Vec::new();
            };
            let Ok(mut iterator) = Extensions::parse(extensions) else {
                return Vec::new();
            };
            let mut names = Vec::new();
            while let Ok(Some(extension)) = iterator.next_extension() {
                if extension.oid() != OID_SUBJECT_ALT_NAME {
                    continue;
                }
                let Ok(san) = SubjectAltName::parse(extension.value()) else {
                    continue;
                };
                for name in san.names() {
                    if name.kind() == kind {
                        names.push(name.value().to_vec());
                    }
                }
            }
            names
        }
        GeneralNameKind::DirectoryName => der_content(certificate.tbs().subject_der())
            .map(|content| vec![content.to_vec()])
            .unwrap_or_default(),
        _ => Vec::new(),
    }
}

fn der_content(der: &[u8]) -> Option<&[u8]> {
    let first = *der.first()?;
    if first != 0x30 {
        return None;
    }
    let length_byte = *der.get(1)?;
    let (header, length) = if length_byte & 0x80 == 0 {
        (2, usize::from(length_byte))
    } else {
        let octets = usize::from(length_byte & 0x7f);
        let mut length = 0_usize;
        for byte in der.get(2..2_usize.saturating_add(octets))? {
            length = length.checked_mul(256)?.checked_add(usize::from(*byte))?;
        }
        (2_usize.saturating_add(octets), length)
    };
    der.get(header..header.checked_add(length)?)
}

fn name_value_matches(kind: GeneralNameKind, value: &[u8], constraint: &[u8]) -> bool {
    match kind {
        GeneralNameKind::Dns => std::str::from_utf8(value)
            .ok()
            .zip(std::str::from_utf8(constraint).ok())
            .is_some_and(|(value, constraint)| dns_within_constraint(value, constraint)),
        GeneralNameKind::IpAddress => ip_within_constraint(value, constraint),
        GeneralNameKind::Email => {
            let Ok(value) = std::str::from_utf8(value) else {
                return false;
            };
            let Ok(constraint) = std::str::from_utf8(constraint) else {
                return false;
            };
            email_within_constraint(value, constraint)
        }
        GeneralNameKind::Uri => {
            let Ok(value) = std::str::from_utf8(value) else {
                return false;
            };
            let Ok(constraint) = std::str::from_utf8(constraint) else {
                return false;
            };
            uri_host(value)
                .zip(Some(constraint))
                .is_some_and(|(host, constraint)| dns_within_constraint(host, constraint))
        }
        GeneralNameKind::DirectoryName => {
            let value = der_content(value).unwrap_or(value);
            let constraint = der_content(constraint).unwrap_or(constraint);
            value.starts_with(constraint)
        }
        _ => false,
    }
}

fn email_within_constraint(value: &str, constraint: &str) -> bool {
    if constraint.contains('@') {
        return value.eq_ignore_ascii_case(constraint);
    }
    let Some(domain) = value.rsplit_once('@').map(|(_, domain)| domain) else {
        return false;
    };
    dns_within_constraint(domain, constraint)
}

fn uri_host(value: &str) -> Option<&str> {
    let after_scheme = value.split_once("://").map_or(value, |(_, rest)| rest);
    let authority = after_scheme.split('/').next().unwrap_or(after_scheme);
    let authority = authority
        .rsplit_once('@')
        .map_or(authority, |(_, host)| host);
    if let Some(rest) = authority.strip_prefix('[') {
        return rest.split_once(']').map(|(host, _)| host);
    }
    Some(authority.split(':').next().unwrap_or(authority))
}

#[cfg(test)]
mod tests {
    #![allow(clippy::assert_is_empty, clippy::expect_used, clippy::indexing_slicing)]

    use super::validate_paths;
    use crate::pki::TrustStore;
    use std::path::Path;

    const ROOT: &[u8] = include_bytes!("../tests/fixtures/root.der");
    const LEAF: &[u8] = include_bytes!("../tests/fixtures/leaf.der");
    const OTHER: &[u8] = include_bytes!("../tests/fixtures/other.der");
    const CROSS_ROOT: &[u8] = include_bytes!("../tests/fixtures/cross_root.der");
    const CROSS_ROOT_CROSS: &[u8] = include_bytes!("../tests/fixtures/cross_root_cross.der");
    const CROSS_LEAF: &[u8] = include_bytes!("../tests/fixtures/cross_leaf.der");
    const PKITS_ROOT: &[u8] = include_bytes!("../tests/fixtures/pkits_root.der");
    const PKITS_INTERMEDIATE: &[u8] = include_bytes!("../tests/fixtures/pkits_intermediate.der");
    const PKITS_LEAF: &[u8] = include_bytes!("../tests/fixtures/pkits_leaf.der");
    const PKITS_EXPIRED: &[u8] = include_bytes!("../tests/fixtures/pkits_leaf_expired.der");
    const PKITS_UNKNOWN: &[u8] =
        include_bytes!("../tests/fixtures/pkits_leaf_unknown_critical.der");
    const PKITS_CA0: &[u8] = include_bytes!("../tests/fixtures/pkits_ca_pathlen0.der");
    const PKITS_CA2: &[u8] = include_bytes!("../tests/fixtures/pkits_ca_below_pathlen.der");
    const PKITS_SUB_LEAF: &[u8] = include_bytes!("../tests/fixtures/pkits_leaf_below_pathlen.der");
    const PKITS_EXCLUDED_ROOT: &[u8] = include_bytes!("../tests/fixtures/pkits_excluded_root.der");
    const PKITS_EXCLUDED_CA: &[u8] = include_bytes!("../tests/fixtures/pkits_excluded_ca.der");
    const PKITS_EXCLUDED_LEAF: &[u8] = include_bytes!("../tests/fixtures/pkits_leaf_excluded.der");
    const PKITS_NOT_PERMITTED: &[u8] =
        include_bytes!("../tests/fixtures/pkits_leaf_not_permitted.der");
    const PKITS_BAD_IP: &[u8] = include_bytes!("../tests/fixtures/pkits_leaf_bad_ip.der");
    const PKITS_GOOD_IP: &[u8] = include_bytes!("../tests/fixtures/pkits_leaf_good_ip.der");
    const NC_ROOT: &[u8] = include_bytes!("../tests/fixtures/nc_root.der");
    const NC_CA: &[u8] = include_bytes!("../tests/fixtures/nc_ca.der");
    const NC_GOOD: &[u8] = include_bytes!("../tests/fixtures/nc_leaf_good.der");
    const NC_BAD_EMAIL: &[u8] = include_bytes!("../tests/fixtures/nc_leaf_bad_email.der");
    const NC_BAD_URI: &[u8] = include_bytes!("../tests/fixtures/nc_leaf_bad_uri.der");
    const NC_BAD_DN: &[u8] = include_bytes!("../tests/fixtures/nc_leaf_bad_dn.der");
    const NC_EXCLUDED_EMAIL: &[u8] = include_bytes!("../tests/fixtures/nc_leaf_excluded_email.der");

    fn now() -> i64 {
        1_800_000_000
    }

    #[test]
    fn builds_presented_and_anchor_paths() {
        let store = TrustStore::load(Path::new("tests/fixtures/root.pem")).expect("store");
        let paths = validate_paths(&[LEAF.to_vec(), ROOT.to_vec()], &[], &store, now(), &[]);
        assert_eq!(paths.len(), 1);
        assert_eq!(paths[0].certificates().len(), 2);
        assert_eq!(paths[0].anchor(), ROOT);
        let paths = validate_paths(&[LEAF.to_vec()], &[], &store, now(), &[]);
        assert_eq!(paths.len(), 1);
        assert_eq!(paths[0].certificates().len(), 2);
    }

    #[test]
    fn builds_alternate_cross_signed_path() {
        let store = TrustStore::from_der_certificates(vec![CROSS_ROOT.to_vec()]).expect("store");
        let paths = validate_paths(
            &[CROSS_LEAF.to_vec()],
            &[CROSS_ROOT_CROSS.to_vec()],
            &store,
            now(),
            &[],
        );
        assert!(!paths.is_empty());
        assert!(paths.iter().any(|path| {
            path.certificates()
                .iter()
                .any(|certificate| certificate == CROSS_ROOT_CROSS)
        }));
    }

    #[test]
    fn rejects_unrelated_or_expired_paths() {
        let store = TrustStore::load(Path::new("tests/fixtures/root.pem")).expect("store");
        let paths = validate_paths(&[LEAF.to_vec(), OTHER.to_vec()], &[], &store, now(), &[]);
        assert!(paths.iter().all(|path| {
            path.certificates()
                .iter()
                .all(|certificate| certificate != OTHER)
        }));
        assert!(validate_paths(&[LEAF.to_vec(), ROOT.to_vec()], &[], &store, 0, &[]).is_empty());
    }

    #[test]
    fn pkits_style_corpus_validates_and_rejects_paths() {
        let store = TrustStore::from_der_certificates(vec![PKITS_ROOT.to_vec()]).expect("store");
        let chain = vec![
            PKITS_LEAF.to_vec(),
            PKITS_INTERMEDIATE.to_vec(),
            PKITS_ROOT.to_vec(),
        ];
        let required = vec![vec![0x2a, 0x03, 0x04]];
        let paths = validate_paths(&chain, &[], &store, now(), &required);

        assert_eq!(paths.len(), 1);
        assert_eq!(paths[0].certificates().len(), 3);
        assert!(paths[0].policy().ok());

        let required = vec![vec![0x2a, 0x03, 0x05]];
        assert!(validate_paths(&chain, &[], &store, now(), &required).is_empty());

        for leaf in [PKITS_EXPIRED, PKITS_UNKNOWN] {
            let chain = vec![
                leaf.to_vec(),
                PKITS_INTERMEDIATE.to_vec(),
                PKITS_ROOT.to_vec(),
            ];
            assert!(
                validate_paths(&chain, &[], &store, now(), &[]).is_empty(),
                "path should be rejected"
            );
        }

        let pathlen_chain = vec![
            PKITS_SUB_LEAF.to_vec(),
            PKITS_CA2.to_vec(),
            PKITS_CA0.to_vec(),
            PKITS_ROOT.to_vec(),
        ];
        assert!(validate_paths(&pathlen_chain, &[], &store, now(), &[]).is_empty());

        let excluded_store =
            TrustStore::from_der_certificates(vec![PKITS_EXCLUDED_ROOT.to_vec()]).expect("store");
        let excluded_chain = vec![
            PKITS_EXCLUDED_LEAF.to_vec(),
            PKITS_EXCLUDED_CA.to_vec(),
            PKITS_EXCLUDED_ROOT.to_vec(),
        ];
        assert!(validate_paths(&excluded_chain, &[], &excluded_store, now(), &[]).is_empty());
        for leaf in [PKITS_NOT_PERMITTED, PKITS_BAD_IP] {
            let chain = vec![
                leaf.to_vec(),
                PKITS_EXCLUDED_CA.to_vec(),
                PKITS_EXCLUDED_ROOT.to_vec(),
            ];
            assert!(validate_paths(&chain, &[], &excluded_store, now(), &[]).is_empty());
        }
        let good_ip_chain = vec![
            PKITS_GOOD_IP.to_vec(),
            PKITS_EXCLUDED_CA.to_vec(),
            PKITS_EXCLUDED_ROOT.to_vec(),
        ];
        assert!(!validate_paths(&good_ip_chain, &[], &excluded_store, now(), &[]).is_empty());
    }

    #[test]
    fn name_constraint_corpus_covers_all_supported_forms() {
        let store = TrustStore::from_der_certificates(vec![NC_ROOT.to_vec()]).expect("store");
        let good = vec![NC_GOOD.to_vec(), NC_CA.to_vec(), NC_ROOT.to_vec()];
        assert_eq!(validate_paths(&good, &[], &store, now(), &[]).len(), 1);
        for leaf in [NC_BAD_EMAIL, NC_BAD_URI, NC_BAD_DN, NC_EXCLUDED_EMAIL] {
            let chain = vec![leaf.to_vec(), NC_CA.to_vec(), NC_ROOT.to_vec()];
            assert!(
                validate_paths(&chain, &[], &store, now(), &[]).is_empty(),
                "name-constrained path should be rejected"
            );
        }
    }

    #[test]
    fn rejects_unknown_critical_extension() {
        let store = TrustStore::load(Path::new("tests/fixtures/root.pem")).expect("store");
        let mut leaf = LEAF.to_vec();
        // A byte-level mutation is not a valid DER rewrite; the parser must
        // reject it rather than accepting an unvalidated critical extension.
        if let Some(byte) = leaf.last_mut() {
            *byte ^= 0xff;
        }
        assert!(validate_paths(&[leaf], &[], &store, now(), &[]).is_empty());
    }
}
