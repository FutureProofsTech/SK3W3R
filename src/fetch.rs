//! Bounded CRL fetching from certificate distribution points.

use std::time::Duration;

use crate::mtls::ClientAuth;
use crate::net::http::{self, HttpError, HttpUri};
use crate::net::ldap::{self, LdapError, LdapUrl};
use crate::net::proxy::ProxyConfig;
use crate::net::stream::Deadline;
use crate::pki::TrustStore;
use crate::probe::CertificateSummary;
use crate::revocation::RevocationStore;

/// Maximum time spent on one CRL URL.
pub const PER_URL_TIMEOUT: Duration = Duration::from_secs(3);

/// Maximum number of distinct CRL URLs fetched for one target chain.
pub const MAX_CRL_FETCHES: usize = 8;
/// Maximum aggregate CRL bytes retained for one target chain.
pub const MAX_FETCHED_CRL_BYTES: usize = 8 * 1024 * 1024;

/// Outbound artifact-fetch toggles for one scan.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Default)]
#[non_exhaustive]
pub struct FetchOptions {
    crl: bool,
    aia: bool,
    ocsp: bool,
}

impl FetchOptions {
    /// Creates options with every fetch disabled.
    #[inline]
    #[must_use]
    pub const fn new() -> Self {
        Self {
            crl: false,
            aia: false,
            ocsp: false,
        }
    }

    /// Sets CRL fetching.
    #[inline]
    #[must_use]
    pub const fn with_crl(mut self, enabled: bool) -> Self {
        self.crl = enabled;
        self
    }

    /// Sets AIA issuer fetching.
    #[inline]
    #[must_use]
    pub const fn with_aia(mut self, enabled: bool) -> Self {
        self.aia = enabled;
        self
    }

    /// Sets active OCSP fetching.
    #[inline]
    #[must_use]
    pub const fn with_ocsp(mut self, enabled: bool) -> Self {
        self.ocsp = enabled;
        self
    }

    /// Returns `true` when CRL fetching is enabled.
    #[inline]
    #[must_use]
    pub const fn crl(&self) -> bool {
        self.crl
    }

    /// Returns `true` when AIA issuer fetching is enabled.
    #[inline]
    #[must_use]
    pub const fn aia(&self) -> bool {
        self.aia
    }

    /// Returns `true` when active OCSP fetching is enabled.
    #[inline]
    #[must_use]
    pub const fn ocsp(&self) -> bool {
        self.ocsp
    }
}

enum CrlSource {
    Http(HttpUri),
    Ldap(LdapUrl),
}

/// Counts describing one CRL-fetch pass.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Default)]
#[non_exhaustive]
pub struct CrlFetchSummary {
    attempted: usize,
    fetched: usize,
    failed: usize,
    skipped: usize,
    bytes: usize,
}

impl CrlFetchSummary {
    /// Returns the number of network URLs attempted.
    #[inline]
    #[must_use]
    pub const fn attempted(&self) -> usize {
        self.attempted
    }

    /// Returns the number of valid CRLs fetched.
    #[inline]
    #[must_use]
    pub const fn fetched(&self) -> usize {
        self.fetched
    }

    /// Returns the number of failed fetches or invalid CRL bodies.
    #[inline]
    #[must_use]
    pub const fn failed(&self) -> usize {
        self.failed
    }

    /// Returns the number of unsupported distribution-point URLs skipped.
    #[inline]
    #[must_use]
    pub const fn skipped(&self) -> usize {
        self.skipped
    }

    /// Returns the aggregate retained CRL bytes.
    #[inline]
    #[must_use]
    pub const fn bytes(&self) -> usize {
        self.bytes
    }
}

/// Fetched CRLs and their accounting.
#[derive(Debug, Clone, PartialEq, Eq)]
#[non_exhaustive]
pub struct CrlFetchOutcome {
    crls: Vec<Vec<u8>>,
    summary: CrlFetchSummary,
}

impl CrlFetchOutcome {
    /// Returns validated DER CRLs.
    #[inline]
    #[must_use]
    pub fn crls(&self) -> &[Vec<u8>] {
        &self.crls
    }

    /// Returns the fetch counts.
    #[inline]
    #[must_use]
    pub const fn summary(&self) -> CrlFetchSummary {
        self.summary
    }
}

/// Fetches unique CRL distribution points advertised by a chain.
///
/// `http://`, `https://`, and `ldap://` URLs are fetched. HTTPS verifies the
/// server chain and hostname; LDAP uses anonymous simple bind and a bounded
/// search for `certificateRevocationList;binary`. LDAPS and other schemes are
/// counted as skipped. Hosts are resolved once and filtered by the shared
/// address policy, redirects are rejected, and every fetch shares `deadline`.
#[inline]
#[allow(clippy::too_many_lines)] // Linear URL fetch and validation loop.
#[must_use = "the result must be handled"]
pub fn fetch_crls(
    certificates: &[CertificateSummary],
    trust_store: Option<&TrustStore>,
    proxy: Option<&ProxyConfig>,
    allow_private: bool,
    deadline: Deadline,
    client_auth: Option<&ClientAuth>,
) -> CrlFetchOutcome {
    let mut urls: Vec<&str> = Vec::new();
    for certificate in certificates {
        for url in certificate
            .crl_urls()
            .iter()
            .chain(certificate.delta_crl_urls())
        {
            if urls.len() >= MAX_CRL_FETCHES {
                break;
            }
            let url = url.as_str();
            if !urls.contains(&url) {
                urls.push(url);
            }
        }
    }

    let mut crls = Vec::new();
    let mut summary = CrlFetchSummary::default();
    for url in urls {
        if deadline.is_expired() {
            summary.failed = summary.failed.saturating_add(1);
            continue;
        }
        let source = match HttpUri::parse(url) {
            Ok(uri) => CrlSource::Http(uri),
            Err(HttpError::UnsupportedScheme) => match LdapUrl::parse(url) {
                Ok(uri) => CrlSource::Ldap(uri),
                Err(LdapError::UnsupportedScheme) => {
                    summary.skipped = summary.skipped.saturating_add(1);
                    continue;
                }
                Err(_) => {
                    summary.failed = summary.failed.saturating_add(1);
                    continue;
                }
            },
            Err(_) => {
                summary.failed = summary.failed.saturating_add(1);
                continue;
            }
        };
        summary.attempted = summary.attempted.saturating_add(1);
        let budget = deadline
            .remaining()
            .map_or(Duration::ZERO, |remaining| remaining.min(PER_URL_TIMEOUT));
        let Some(url_deadline) = Deadline::after(budget) else {
            summary.failed = summary.failed.saturating_add(1);
            continue;
        };
        let body = match source {
            CrlSource::Http(uri) => {
                let Ok(body) = http::fetch_with_client_auth(
                    &uri,
                    trust_store,
                    proxy,
                    allow_private,
                    url_deadline,
                    client_auth,
                ) else {
                    summary.failed = summary.failed.saturating_add(1);
                    continue;
                };
                body
            }
            CrlSource::Ldap(uri) => {
                let Ok(body) =
                    ldap::fetch_crl(&uri, trust_store, proxy, allow_private, url_deadline)
                else {
                    summary.failed = summary.failed.saturating_add(1);
                    continue;
                };
                body
            }
        };
        if body.is_empty() {
            summary.failed = summary.failed.saturating_add(1);
            continue;
        }
        let Ok(store) = RevocationStore::parse_bundle(&body) else {
            summary.failed = summary.failed.saturating_add(1);
            continue;
        };
        let total = summary.bytes.saturating_add(body.len());
        if total > MAX_FETCHED_CRL_BYTES {
            summary.failed = summary.failed.saturating_add(1);
            break;
        }
        summary.bytes = total;
        summary.fetched = summary.fetched.saturating_add(1);
        for crl in store.into_crls() {
            if !crls.iter().any(|existing| existing == &crl) {
                crls.push(crl);
            }
        }
    }

    CrlFetchOutcome { crls, summary }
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

    use super::fetch_crls;
    use crate::net::stream::Deadline;
    use std::time::Duration;

    #[test]
    fn empty_chain_fetches_nothing() {
        let deadline = Deadline::after(Duration::from_secs(1)).expect("deadline");
        let outcome = fetch_crls(&[], None, None, false, deadline, None);
        assert_eq!(outcome.crls().len(), 0);
        assert_eq!(outcome.summary().attempted(), 0);
        assert_eq!(outcome.summary().fetched(), 0);
        assert_eq!(outcome.summary().failed(), 0);
        assert_eq!(outcome.summary().skipped(), 0);
        assert_eq!(outcome.summary().bytes(), 0);
    }
}
