//! Local CRL loading and revocation checks.

use std::path::{Path, PathBuf};
use std::time::{SystemTime, UNIX_EPOCH};

use sk3w3r_core::encoding::base64;
use sk3w3r_core::error::Error as CoreError;
use sk3w3r_core::x509::cert::Certificate;
use sk3w3r_core::x509::crl::Crl;
use sk3w3r_core::x509::name::Name;

use crate::pki::{TrustStore, names_equal, verify_signed_data};
use crate::probe::CertificateSummary;

const MAX_BUNDLE_BYTES: u64 = 16 * 1024 * 1024;
const MAX_CRLS: usize = 1_024;
const MAX_CRL_BYTES: usize = 4 * 1024 * 1024;
const BEGIN_MARKER: &[u8] = b"-----BEGIN X509 CRL-----";
const END_MARKER: &[u8] = b"-----END X509 CRL-----";

/// Result of applying configured CRLs to a certificate chain.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
#[non_exhaustive]
pub enum RevocationStatus {
    /// No CRLs were configured.
    NotConfigured,
    /// At least one certificate was checked and none were revoked.
    Good,
    /// A chain certificate appears in an applicable CRL.
    Revoked,
    /// CRLs were configured but none applied to this chain.
    Unchecked,
    /// Applicable CRLs were expired.
    Expired,
}

impl RevocationStatus {
    /// Returns a stable short label.
    #[inline]
    #[must_use]
    pub const fn as_str(self) -> &'static str {
        match self {
            Self::NotConfigured => "-",
            Self::Good => "good",
            Self::Revoked => "revoked",
            Self::Unchecked => "unchecked",
            Self::Expired => "expired",
        }
    }
}

/// Errors raised while loading CRLs.
#[derive(Debug)]
#[non_exhaustive]
pub enum RevocationError {
    /// The file could not be read.
    Io(std::io::Error),
    /// A size or count cap was exceeded.
    TooLarge,
    /// No CRL was found.
    NoCrls,
    /// PEM framing was malformed.
    InvalidPem,
    /// A CRL failed to parse or decode.
    Crl(CoreError),
}

impl std::fmt::Display for RevocationError {
    #[inline]
    fn fmt(&self, formatter: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        match self {
            Self::Io(error) => write!(formatter, "CRL I/O failed: {error}"),
            Self::TooLarge => formatter.write_str("CRL bundle exceeds the size cap"),
            Self::NoCrls => formatter.write_str("CRL bundle contains no CRLs"),
            Self::InvalidPem => formatter.write_str("CRL bundle has invalid PEM framing"),
            Self::Crl(error) => write!(formatter, "CRL parse failed: {error}"),
        }
    }
}

impl std::error::Error for RevocationError {
    #[inline]
    fn source(&self) -> Option<&(dyn std::error::Error + 'static)> {
        match self {
            Self::Io(error) => Some(error),
            Self::Crl(error) => Some(error),
            _ => None,
        }
    }
}

impl From<std::io::Error> for RevocationError {
    #[inline]
    fn from(error: std::io::Error) -> Self {
        Self::Io(error)
    }
}

impl From<CoreError> for RevocationError {
    #[inline]
    fn from(error: CoreError) -> Self {
        Self::Crl(error)
    }
}

/// One or more loaded CRLs.
#[derive(Debug, Clone)]
#[non_exhaustive]
pub struct RevocationStore {
    crls: Vec<Vec<u8>>,
}

impl RevocationStore {
    /// Loads a PEM or single-DER CRL file.
    ///
    /// # Errors
    ///
    /// Returns [`RevocationError`] for I/O, size, framing, decoding, or CRL
    /// parsing failures, or when no CRL is present.
    #[inline]
    pub fn load(path: &Path) -> Result<Self, RevocationError> {
        let metadata = std::fs::metadata(path)?;
        if metadata.len() > MAX_BUNDLE_BYTES {
            return Err(RevocationError::TooLarge);
        }
        let data = std::fs::read(path)?;
        Self::parse_bundle(&data)
    }

    /// Loads multiple CRL files into one store.
    ///
    /// Returns `Ok(None)` when the path list is empty.
    ///
    /// # Errors
    ///
    /// Returns [`RevocationError`] when any file fails to load or validate.
    #[inline]
    pub fn load_many(paths: &[PathBuf]) -> Result<Option<Self>, RevocationError> {
        if paths.is_empty() {
            return Ok(None);
        }
        let mut crls = Vec::new();
        for path in paths {
            let store = Self::load(path)?;
            crls.extend(store.crls);
        }
        Ok(Some(Self::from_der_crls(crls)?))
    }

    /// Parses a PEM or single-DER CRL bundle.
    ///
    /// # Errors
    ///
    /// Returns [`RevocationError`] for the same reasons as
    /// [`RevocationStore::load`].
    #[inline]
    pub fn parse_bundle(data: &[u8]) -> Result<Self, RevocationError> {
        let crls = if find(data, BEGIN_MARKER).is_some() {
            parse_pem_crls(data)?
        } else if data.is_empty() {
            return Err(RevocationError::NoCrls);
        } else {
            vec![data.to_vec()]
        };
        Self::from_der_crls(crls)
    }

    /// Builds a store from validated DER CRLs.
    ///
    /// # Errors
    ///
    /// Returns [`RevocationError`] when the input is empty, exceeds caps, or
    /// contains malformed CRLs.
    #[inline]
    pub fn from_der_crls(crls: Vec<Vec<u8>>) -> Result<Self, RevocationError> {
        if crls.is_empty() {
            return Err(RevocationError::NoCrls);
        }
        if crls.len() > MAX_CRLS {
            return Err(RevocationError::TooLarge);
        }
        for crl in &crls {
            if crl.len() > MAX_CRL_BYTES {
                return Err(RevocationError::TooLarge);
            }
            Crl::parse(crl)?;
        }
        Ok(Self { crls })
    }

    /// Returns the number of loaded CRLs.
    #[inline]
    #[must_use]
    pub fn len(&self) -> usize {
        self.crls.len()
    }

    /// Consumes the store and returns its validated DER CRLs.
    #[inline]
    #[must_use]
    pub fn into_crls(self) -> Vec<Vec<u8>> {
        self.crls
    }

    /// Returns `true` when no CRLs are loaded.
    #[inline]
    #[must_use]
    pub fn is_empty(&self) -> bool {
        self.crls.is_empty()
    }

    /// Checks the chain against every applicable CRL.
    #[inline]
    #[must_use]
    pub fn check(&self, certificates: &[CertificateSummary]) -> RevocationStatus {
        self.check_with_extra(certificates, &[])
    }

    /// Checks the chain against configured and fetched CRLs.
    ///
    /// `extra` holds DER CRLs fetched during the scan. Copies are not merged
    /// into the store; the caller supplies them per chain. Complete CRLs and
    /// matching delta CRLs are combined, indirect entries are attributed to
    /// their `certificateIssuer`, and IDP scope flags are honoured.
    #[inline]
    #[must_use]
    pub fn check_with_extra(
        &self,
        certificates: &[CertificateSummary],
        extra: &[Vec<u8>],
    ) -> RevocationStatus {
        if self.crls.is_empty() && extra.is_empty() {
            return RevocationStatus::NotConfigured;
        }
        let now = current_unix_seconds();
        let all: Vec<&[u8]> = self
            .crls
            .iter()
            .map(Vec::as_slice)
            .chain(extra.iter().map(Vec::as_slice))
            .collect();
        let mut checked = false;
        let mut expired = false;

        for index in 0..certificates.len() {
            let Some(certificate) = certificates.get(index) else {
                continue;
            };
            let issuer_index = match index.checked_add(1) {
                Some(next) if next < certificates.len() => next,
                Some(_) if certificate.self_issued() => index,
                _ => continue,
            };
            let outcome = check_certificate(certificate, issuer_index, certificates, &all, now);
            if outcome.revoked {
                return RevocationStatus::Revoked;
            }
            checked |= outcome.checked;
            expired |= outcome.expired;
        }

        if checked {
            if expired {
                RevocationStatus::Expired
            } else {
                RevocationStatus::Good
            }
        } else {
            RevocationStatus::Unchecked
        }
    }

    /// Checks a chain against fetched CRLs without a configured store.
    #[inline]
    #[must_use]
    pub fn check_fetched(
        certificates: &[CertificateSummary],
        fetched: &[Vec<u8>],
    ) -> RevocationStatus {
        Self { crls: Vec::new() }.check_with_extra(certificates, fetched)
    }
}

/// Extends a presented chain with its trust-store issuer if the chain stops
/// before the issuer.
///
/// Presented chains commonly end at the leaf when the issuer is a configured
/// trust anchor. CRL signature checks still need that issuer certificate, so
/// this adds only the single anchor that verifies the final certificate.
#[inline]
#[must_use]
pub(crate) fn chain_with_trust_anchor(
    certificates: &[CertificateSummary],
    trust_store: Option<&TrustStore>,
) -> Vec<CertificateSummary> {
    let mut chain = certificates.to_vec();
    let Some(last) = chain.last() else {
        return chain;
    };
    if last.self_issued() {
        return chain;
    }
    let Some(trust_store) = trust_store else {
        return chain;
    };
    let Some(anchor_der) = trust_store.issuer_anchor(last.der()) else {
        return chain;
    };
    if chain
        .iter()
        .any(|certificate| certificate.der() == anchor_der)
    {
        return chain;
    }
    if let Ok(anchor) = CertificateSummary::from_der(anchor_der) {
        chain.push(anchor);
    }
    chain
}

struct CrlCheck {
    checked: bool,
    expired: bool,
    revoked: bool,
}

fn check_certificate(
    certificate: &CertificateSummary,
    issuer_index: usize,
    certificates: &[CertificateSummary],
    crls: &[&[u8]],
    now: i64,
) -> CrlCheck {
    let mut outcome = CrlCheck {
        checked: false,
        expired: false,
        revoked: false,
    };
    let Ok(certificate_parsed) = Certificate::parse(certificate.der()) else {
        return outcome;
    };
    let certificate_issuer = certificate_parsed.tbs().issuer();
    let serial = normalize_serial(certificate.serial());
    let is_ca = certificate.basic_constraints_ca().unwrap_or(false);

    // Complete CRLs first, folding every matching delta into the result.
    for der in crls {
        let Ok(mut base) = Crl::parse(der) else {
            continue;
        };
        if base.is_delta() || !scope_applies(&base, is_ca) {
            continue;
        }
        if verified_signer(&base, certificates, issuer_index).is_none() {
            continue;
        }
        if !base.is_indirect() && !names_equal(base.issuer(), &certificate_issuer) {
            continue;
        }
        let Ok(mut entry_match) = scan_entries(&mut base, &certificate_issuer, serial) else {
            continue;
        };
        let mut covers_all_reasons = !base.only_some_reasons();
        let mut base_expired = crl_expired(&base, now);

        for delta_der in crls {
            let Ok(mut delta) = Crl::parse(delta_der) else {
                continue;
            };
            if !delta.is_delta()
                || delta.delta_base_number() != base.crl_number()
                || !names_equal(delta.issuer(), base.issuer())
                || !same_scope(&base, &delta)
                || !scope_applies(&delta, is_ca)
                || delta.this_update().to_unix_seconds().is_none_or(|time| {
                    base.this_update()
                        .to_unix_seconds()
                        .is_none_or(|base_time| time < base_time)
                })
            {
                continue;
            }
            if verified_signer(&delta, certificates, issuer_index).is_none() {
                continue;
            }
            let Ok(delta_match) = scan_entries(&mut delta, &certificate_issuer, serial) else {
                continue;
            };
            entry_match = apply_delta(entry_match, delta_match);
            covers_all_reasons &= !delta.only_some_reasons();
            base_expired |= crl_expired(&delta, now);
        }

        if matches!(entry_match, EntryMatch::Revoked) {
            outcome.revoked = true;
            return outcome;
        }
        if covers_all_reasons {
            outcome.checked = true;
        }
        outcome.expired |= base_expired;
    }

    // An orphan delta cannot clear a revocation but can still add one.
    for der in crls {
        let Ok(mut delta) = Crl::parse(der) else {
            continue;
        };
        if !delta.is_delta()
            || !scope_applies(&delta, is_ca)
            || find_base_crl(crls, &delta, certificates, issuer_index).is_some()
        {
            continue;
        }
        if verified_signer(&delta, certificates, issuer_index).is_none() {
            continue;
        }
        if !delta.is_indirect() && !names_equal(delta.issuer(), &certificate_issuer) {
            continue;
        }
        if matches!(
            scan_entries(&mut delta, &certificate_issuer, serial),
            Ok(EntryMatch::Revoked)
        ) {
            outcome.revoked = true;
            return outcome;
        }
    }
    outcome
}

fn crl_signed_by(crl: &Crl<'_>, certificates: &[CertificateSummary], signer_index: usize) -> bool {
    let Some(signer) = certificates.get(signer_index) else {
        return false;
    };
    if signer.key_usage().is_some_and(|usage| !usage.crl_sign()) {
        return false;
    }
    let Ok(parsed) = Certificate::parse(signer.der()) else {
        return false;
    };
    crl.signature_value().unused_bits() == 0
        && verify_signed_data(
            crl.signature_algorithm(),
            crl.tbs_der(),
            crl.signature_value().bytes(),
            &parsed,
        ) == Some(true)
}

fn find_crl_signer(crl: &Crl<'_>, certificates: &[CertificateSummary]) -> Option<usize> {
    certificates.iter().enumerate().find_map(|(index, signer)| {
        if signer.key_usage().is_some_and(|usage| !usage.crl_sign()) {
            return None;
        }
        let parsed = Certificate::parse(signer.der()).ok()?;
        if !names_equal(crl.issuer(), &parsed.tbs().subject()) {
            return None;
        }
        if crl.signature_value().unused_bits() != 0
            || verify_signed_data(
                crl.signature_algorithm(),
                crl.tbs_der(),
                crl.signature_value().bytes(),
                &parsed,
            ) != Some(true)
        {
            return None;
        }
        Some(index)
    })
}

fn verified_signer(
    crl: &Crl<'_>,
    certificates: &[CertificateSummary],
    issuer_index: usize,
) -> Option<usize> {
    if crl.is_indirect() {
        find_crl_signer(crl, certificates)
    } else if crl_signed_by(crl, certificates, issuer_index) {
        Some(issuer_index)
    } else {
        None
    }
}

const fn apply_delta(base: EntryMatch, delta: EntryMatch) -> EntryMatch {
    match delta {
        EntryMatch::Revoked => EntryMatch::Revoked,
        EntryMatch::Removed => EntryMatch::Removed,
        EntryMatch::None => base,
    }
}

fn find_base_crl<'a>(
    crls: &[&'a [u8]],
    delta: &Crl<'_>,
    certificates: &[CertificateSummary],
    issuer_index: usize,
) -> Option<Crl<'a>> {
    let base_number = delta.delta_base_number()?;
    let delta_time = delta.this_update().to_unix_seconds()?;
    for der in crls {
        let Ok(base) = Crl::parse(der) else {
            continue;
        };
        if base.is_delta()
            || base.crl_number() != Some(base_number)
            || !names_equal(base.issuer(), delta.issuer())
            || !same_scope(&base, delta)
            || base
                .this_update()
                .to_unix_seconds()
                .is_none_or(|time| time > delta_time)
        {
            continue;
        }
        if verified_signer(&base, certificates, issuer_index).is_some() {
            return Some(base);
        }
    }
    None
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum EntryMatch {
    None,
    Revoked,
    Removed,
}

fn scan_entries(
    crl: &mut Crl<'_>,
    certificate_issuer: &Name<'_>,
    serial: &[u8],
) -> Result<EntryMatch, CoreError> {
    let indirect = crl.is_indirect();
    if !indirect && !names_equal(crl.issuer(), certificate_issuer) {
        return Ok(EntryMatch::None);
    }
    let mut current_issuer = *crl.issuer();
    while let Some(entry) = crl.next_entry()? {
        if let Some(issuer) = entry.certificate_issuer() {
            if !indirect {
                return Err(CoreError::InvalidCertificate);
            }
            current_issuer = issuer;
        }
        if entry.serial() != serial {
            continue;
        }
        if !names_equal(&current_issuer, certificate_issuer) {
            continue;
        }
        return Ok(if entry.removed_from_crl() {
            EntryMatch::Removed
        } else {
            EntryMatch::Revoked
        });
    }
    Ok(EntryMatch::None)
}

const fn scope_applies(crl: &Crl<'_>, is_ca: bool) -> bool {
    if crl.only_attribute_certs() {
        return false;
    }
    if crl.only_user_certs() && is_ca {
        return false;
    }
    if crl.only_ca_certs() && !is_ca {
        return false;
    }
    true
}

const fn same_scope(left: &Crl<'_>, right: &Crl<'_>) -> bool {
    left.is_indirect() == right.is_indirect()
        && left.only_user_certs() == right.only_user_certs()
        && left.only_ca_certs() == right.only_ca_certs()
        && left.only_attribute_certs() == right.only_attribute_certs()
        && left.only_some_reasons() == right.only_some_reasons()
}

fn crl_expired(crl: &Crl<'_>, now: i64) -> bool {
    crl.next_update()
        .and_then(|time| time.to_unix_seconds())
        .is_some_and(|next| next < now)
}

fn parse_pem_crls(data: &[u8]) -> Result<Vec<Vec<u8>>, RevocationError> {
    let mut crls = Vec::new();
    let mut remaining = data;
    while let Some(begin) = find(remaining, BEGIN_MARKER) {
        let after_begin = begin.saturating_add(BEGIN_MARKER.len());
        let body = remaining
            .get(after_begin..)
            .ok_or(RevocationError::InvalidPem)?;
        let end = find(body, END_MARKER).ok_or(RevocationError::InvalidPem)?;
        let encoded = body.get(..end).ok_or(RevocationError::InvalidPem)?;
        let capacity = encoded
            .len()
            .checked_mul(3)
            .and_then(|value| value.checked_div(4))
            .and_then(|value| value.checked_add(3))
            .ok_or(RevocationError::TooLarge)?;
        if capacity > MAX_CRL_BYTES {
            return Err(RevocationError::TooLarge);
        }
        let mut der = vec![0_u8; capacity];
        let length = base64::decode_into(encoded, &mut der).map_err(RevocationError::Crl)?;
        der.truncate(length);
        if der.is_empty() {
            return Err(RevocationError::TooLarge);
        }
        crls.push(der);
        if crls.len() > MAX_CRLS {
            return Err(RevocationError::TooLarge);
        }
        let after_end = end.saturating_add(END_MARKER.len());
        remaining = body.get(after_end..).ok_or(RevocationError::InvalidPem)?;
    }
    if crls.is_empty() {
        return Err(RevocationError::NoCrls);
    }
    Ok(crls)
}

fn normalize_serial(bytes: &[u8]) -> &[u8] {
    let mut start = 0_usize;
    while start.saturating_add(1) < bytes.len() && bytes.get(start) == Some(&0) {
        start = start.saturating_add(1);
    }
    bytes.get(start..).unwrap_or(&[])
}

fn current_unix_seconds() -> i64 {
    SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .map_or(0, |duration| {
            i64::try_from(duration.as_secs()).unwrap_or(i64::MAX)
        })
}

fn find(haystack: &[u8], needle: &[u8]) -> Option<usize> {
    if needle.is_empty() || haystack.len() < needle.len() {
        return None;
    }
    haystack
        .windows(needle.len())
        .position(|window| window == needle)
}

#[cfg(test)]
mod tests {
    #![allow(
        clippy::arithmetic_side_effects,
        clippy::expect_used,
        clippy::float_arithmetic,
        clippy::panic,
        clippy::unwrap_used
    )]

    use super::{RevocationStatus, RevocationStore};
    use crate::probe::CertificateSummary;

    fn summary(der: &[u8]) -> CertificateSummary {
        CertificateSummary::from_der(der).expect("certificate summary")
    }

    fn chain(leaf: &[u8]) -> Vec<CertificateSummary> {
        vec![
            summary(leaf),
            summary(include_bytes!(
                "../tests/fixtures/crl_delta_intermediate.der"
            )),
            summary(include_bytes!("../tests/fixtures/crl_delta_root.der")),
        ]
    }

    fn store(crls: &[&[u8]]) -> RevocationStore {
        RevocationStore::from_der_crls(crls.iter().map(|crl| crl.to_vec()).collect())
            .expect("revocation store")
    }

    #[test]
    fn combines_complete_and_delta_crls() {
        const BASE: &[u8] = include_bytes!("../tests/fixtures/crl_delta_base.der");
        const DELTA: &[u8] = include_bytes!("../tests/fixtures/crl_delta_revoke.der");
        const LEAF: &[u8] = include_bytes!("../tests/fixtures/crl_delta_leaf.der");

        assert_eq!(store(&[BASE]).check(&chain(LEAF)), RevocationStatus::Good);
        assert_eq!(
            store(&[BASE, DELTA]).check(&chain(LEAF)),
            RevocationStatus::Revoked
        );
        // A delta without its base cannot clear entries, but an affirmative
        // revocation is still honoured.
        assert_eq!(
            store(&[DELTA]).check(&chain(LEAF)),
            RevocationStatus::Revoked
        );
    }

    #[test]
    fn applies_remove_from_crl_deltas() {
        const BASE: &[u8] = include_bytes!("../tests/fixtures/crl_delta_base_revoked.der");
        const DELTA: &[u8] = include_bytes!("../tests/fixtures/crl_delta_remove.der");
        const LEAF: &[u8] = include_bytes!("../tests/fixtures/crl_delta_leaf.der");

        assert_eq!(
            store(&[BASE]).check(&chain(LEAF)),
            RevocationStatus::Revoked
        );
        assert_eq!(
            store(&[BASE, DELTA]).check(&chain(LEAF)),
            RevocationStatus::Good
        );
    }

    #[test]
    fn applies_indirect_crl_entries_by_certificate_issuer() {
        const INDIRECT: &[u8] = include_bytes!("../tests/fixtures/crl_indirect.der");
        const LEAF: &[u8] = include_bytes!("../tests/fixtures/crl_delta_leaf.der");
        const OTHER: &[u8] = include_bytes!("../tests/fixtures/crl_delta_other.der");

        let store = store(&[INDIRECT]);
        assert_eq!(store.check(&chain(LEAF)), RevocationStatus::Revoked);
        assert_eq!(store.check(&chain(OTHER)), RevocationStatus::Good);
    }

    #[test]
    fn honours_issuing_distribution_point_scope() {
        const BASE: &[u8] = include_bytes!("../tests/fixtures/crl_delta_base.der");
        const CA_ONLY: &[u8] = include_bytes!("../tests/fixtures/crl_ca_only.der");
        const SOME_REASONS: &[u8] = include_bytes!("../tests/fixtures/crl_only_some.der");
        const LEAF: &[u8] = include_bytes!("../tests/fixtures/crl_delta_leaf.der");

        // The CA-only CRL lists the leaf serial but must not apply to it.
        assert_eq!(
            store(&[BASE, CA_ONLY]).check(&chain(LEAF)),
            RevocationStatus::Good
        );
        // Partial reason coverage cannot establish a good status.
        assert_eq!(
            store(&[SOME_REASONS]).check(&chain(LEAF)),
            RevocationStatus::Unchecked
        );
    }

    #[test]
    fn extracts_freshest_crl_urls() {
        let leaf = summary(include_bytes!("../tests/fixtures/crl_delta_leaf.der"));
        assert_eq!(
            leaf.delta_crl_urls(),
            &["https://delta.example/delta.crl".to_owned()]
        );
    }

    #[test]
    fn rejects_empty_and_malformed_bundles() {
        assert!(RevocationStore::parse_bundle(b"").is_err());
        assert!(RevocationStore::parse_bundle(b"-----BEGIN X509 CRL-----").is_err());
        assert!(RevocationStore::from_der_crls(Vec::new()).is_err());
        assert!(RevocationStore::from_der_crls(vec![vec![0_u8; 4]]).is_err());
    }

    #[test]
    fn empty_store_is_not_configured() {
        let store = RevocationStore { crls: Vec::new() };
        assert_eq!(store.check(&[]), RevocationStatus::NotConfigured);
        assert!(store.is_empty());
        assert_eq!(store.len(), 0);
    }

    #[test]
    fn extends_chain_with_trust_store_issuer() {
        const ROOT: &[u8] = include_bytes!("../tests/fixtures/root.der");
        const LEAF: &[u8] = include_bytes!("../tests/fixtures/leaf.der");
        const OTHER: &[u8] = include_bytes!("../tests/fixtures/other.der");

        let trust = crate::pki::TrustStore::from_der_certificates(vec![ROOT.to_vec()])
            .expect("trust store");
        let chain = super::chain_with_trust_anchor(&[summary(LEAF)], Some(&trust));
        assert_eq!(chain.len(), 2);
        assert_eq!(chain.get(1).map(CertificateSummary::der), Some(ROOT));

        let unrelated = crate::pki::TrustStore::from_der_certificates(vec![OTHER.to_vec()])
            .expect("trust store");
        assert_eq!(
            super::chain_with_trust_anchor(&[summary(LEAF)], Some(&unrelated)).len(),
            1
        );
        assert_eq!(
            super::chain_with_trust_anchor(&[summary(LEAF)], None).len(),
            1
        );
    }
    #[test]
    fn verifies_ml_dsa_crl_signature() {
        const LEAF: &[u8] = include_bytes!("../tests/fixtures/ml_dsa_crl_leaf.der");
        const CA: &[u8] = include_bytes!("../tests/fixtures/ml_dsa_crl_ca.der");
        const CRL: &[u8] = include_bytes!("../tests/fixtures/ml_dsa_crl.der");
        let certificates = vec![summary(LEAF), summary(CA)];
        assert_eq!(
            store(&[CRL]).check(&certificates),
            RevocationStatus::Revoked
        );
    }
}
