//! Bounded AIA `caIssuers` fetching for incomplete certificate chains.

use std::time::Duration;

use sk3w3r_core::encoding::base64;
use sk3w3r_core::x509::cert::Certificate;
use sk3w3r_core::x509::pkcs7::{MAX_PKCS7_CERTIFICATES, Pkcs7Certificates};

use crate::mtls::ClientAuth;
use crate::net::http::{self, HttpError, HttpUri};
use crate::net::proxy::ProxyConfig;
use crate::net::stream::Deadline;
use crate::pki::{
    TrustStore, chain_constraints_permitted, names_equal, verify_certificate_signature,
};
use crate::probe::{CertificateSummary, ProbeOutcome};

/// Maximum number of AIA URLs attempted for one target chain.
pub const MAX_AIA_FETCHES: usize = 4;
/// Maximum number of issuer levels added from AIA.
pub const MAX_AIA_DEPTH: usize = 3;
/// Maximum time spent on one AIA URL.
pub const PER_URL_TIMEOUT: Duration = Duration::from_secs(3);
/// Maximum accepted certificate body size.
pub const MAX_CERTIFICATE_BYTES: usize = 1024 * 1024;
const BEGIN_MARKER: &[u8] = b"-----BEGIN CERTIFICATE-----";
const END_MARKER: &[u8] = b"-----END CERTIFICATE-----";

/// Counts describing one AIA-fetch pass.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Default)]
#[non_exhaustive]
pub struct AiaFetchSummary {
    attempted: usize,
    added: usize,
    failed: usize,
    skipped: usize,
    bytes: usize,
}

impl AiaFetchSummary {
    /// Returns the number of HTTP/HTTPS URLs attempted.
    #[inline]
    #[must_use]
    pub const fn attempted(&self) -> usize {
        self.attempted
    }

    /// Returns the number of issuer certificates added to the chain.
    #[inline]
    #[must_use]
    pub const fn added(&self) -> usize {
        self.added
    }

    /// Returns the number of failed fetches or unusable certificates.
    #[inline]
    #[must_use]
    pub const fn failed(&self) -> usize {
        self.failed
    }

    /// Returns the number of non-HTTP URLs skipped.
    #[inline]
    #[must_use]
    pub const fn skipped(&self) -> usize {
        self.skipped
    }

    /// Returns the aggregate retained certificate bytes.
    #[inline]
    #[must_use]
    pub const fn bytes(&self) -> usize {
        self.bytes
    }
}

/// Fetches `caIssuers` certificates and extends an incomplete chain.
///
/// A candidate is appended only when its subject matches the current last
/// certificate's issuer and it verifies that certificate's signature. The
/// loop stops when the chain validates, the last certificate is self-issued,
/// no usable URL remains, or a cap is reached. Both `http://` and `https://` URLs are fetched; HTTPS
/// verifies the server chain and hostname. Redirects are rejected and hosts
/// use the shared address policy.
#[inline]
#[must_use = "the result must be handled"]
pub fn fetch_issuers(
    outcome: &mut ProbeOutcome,
    trust_store: Option<&TrustStore>,
    proxy: Option<&ProxyConfig>,
    allow_private: bool,
    deadline: Deadline,
    client_auth: Option<&ClientAuth>,
) -> AiaFetchSummary {
    let mut summary = AiaFetchSummary::default();

    for _ in 0..MAX_AIA_DEPTH {
        let Some(last) = outcome.certificates().last() else {
            break;
        };
        if last.self_issued() {
            break;
        }
        if trust_store.is_some_and(|store| chain_trusted(store, outcome.certificates())) {
            break;
        }
        let last_der = last.der().to_vec();
        let urls = last.ca_issuer_urls().to_vec();
        if urls.is_empty() {
            break;
        }

        let mut progress = false;
        for url in urls {
            if summary.attempted >= MAX_AIA_FETCHES {
                break;
            }
            if deadline.is_expired() {
                summary.failed = summary.failed.saturating_add(1);
                continue;
            }
            let uri = match HttpUri::parse(&url) {
                Ok(uri) => uri,
                Err(HttpError::UnsupportedScheme) => {
                    summary.skipped = summary.skipped.saturating_add(1);
                    continue;
                }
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
            let Some(candidates) = parse_certificate_body(&body) else {
                summary.failed = summary.failed.saturating_add(1);
                continue;
            };
            let Ok(child) = Certificate::parse(&last_der) else {
                summary.failed = summary.failed.saturating_add(1);
                break;
            };
            let mut applied = false;
            for der in candidates {
                let Ok(candidate) = Certificate::parse(&der) else {
                    continue;
                };
                if !names_equal(&child.tbs().issuer(), &candidate.tbs().subject())
                    || verify_certificate_signature(&child, &candidate) != Some(true)
                {
                    continue;
                }
                if outcome
                    .certificates()
                    .iter()
                    .any(|existing| existing.der() == der.as_slice())
                {
                    break;
                }
                let Ok(summary_certificate) = CertificateSummary::from_der(&der) else {
                    continue;
                };
                summary.bytes = summary.bytes.saturating_add(der.len());
                summary.added = summary.added.saturating_add(1);
                outcome.append_certificate(summary_certificate);
                progress = true;
                applied = true;
                break;
            }
            if !applied {
                summary.failed = summary.failed.saturating_add(1);
            }
        }
        if !progress {
            break;
        }
    }

    summary
}

fn chain_trusted(store: &TrustStore, certificates: &[CertificateSummary]) -> bool {
    let chain: Vec<&[u8]> = certificates.iter().map(CertificateSummary::der).collect();
    store.is_trusted(&chain) && chain_constraints_permitted(certificates)
}

pub(crate) fn parse_certificate_body(body: &[u8]) -> Option<Vec<Vec<u8>>> {
    if body.len() > MAX_CERTIFICATE_BYTES {
        return None;
    }
    if find(body, BEGIN_MARKER).is_some() {
        return parse_pem_certificates(body);
    }
    if Certificate::parse(body).is_ok() {
        return Some(vec![body.to_vec()]);
    }
    let mut bundle = Pkcs7Certificates::parse(body).ok()?;
    let mut certificates = Vec::new();
    while let Some(der) = bundle.next_certificate().ok()? {
        certificates.push(der.to_vec());
        if certificates.len() >= MAX_PKCS7_CERTIFICATES {
            break;
        }
    }
    if certificates.is_empty() {
        None
    } else {
        Some(certificates)
    }
}

fn parse_pem_certificates(body: &[u8]) -> Option<Vec<Vec<u8>>> {
    let mut certificates = Vec::new();
    let mut remaining = body;
    while let Some(begin) = find(remaining, BEGIN_MARKER) {
        let after_begin = begin.saturating_add(BEGIN_MARKER.len());
        let tail = remaining.get(after_begin..)?;
        let end = find(tail, END_MARKER)?;
        let encoded = tail.get(..end)?;
        let capacity = encoded
            .len()
            .checked_mul(3)
            .and_then(|value| value.checked_div(4))
            .and_then(|value| value.checked_add(3))?;
        if capacity > MAX_CERTIFICATE_BYTES {
            return None;
        }
        let mut der = vec![0_u8; capacity];
        let length = base64::decode_into(encoded, &mut der).ok()?;
        der.truncate(length);
        if der.is_empty() {
            return None;
        }
        certificates.push(der);
        if certificates.len() >= MAX_PKCS7_CERTIFICATES {
            break;
        }
        remaining = tail.get(end.saturating_add(END_MARKER.len())..)?;
    }
    if certificates.is_empty() {
        None
    } else {
        Some(certificates)
    }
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

    use super::{AiaFetchSummary, MAX_CERTIFICATE_BYTES, parse_certificate_body};

    #[test]
    fn parses_pem_der_and_pkcs7_certificate_bodies() {
        let der = include_bytes!("../tests/fixtures/leaf.der");
        assert_eq!(
            parse_certificate_body(der).expect("der"),
            vec![der.to_vec()]
        );
        assert_eq!(
            parse_certificate_body(include_bytes!("../tests/fixtures/leaf.pem")).expect("pem"),
            vec![der.to_vec()]
        );
        let bundle = parse_certificate_body(include_bytes!("../tests/fixtures/aia_bundle.p7b"))
            .expect("pkcs7");
        assert_eq!(bundle.len(), 1);
        assert_eq!(
            bundle.first().expect("certificate"),
            include_bytes!("../tests/fixtures/policy_ca.der")
        );
        assert!(parse_certificate_body(&vec![0_u8; MAX_CERTIFICATE_BYTES + 1]).is_none());
    }

    #[test]
    fn summaries_start_empty() {
        let summary = AiaFetchSummary::default();
        assert_eq!(summary.attempted(), 0);
        assert_eq!(summary.added(), 0);
        assert_eq!(summary.failed(), 0);
        assert_eq!(summary.skipped(), 0);
        assert_eq!(summary.bytes(), 0);
    }
}
