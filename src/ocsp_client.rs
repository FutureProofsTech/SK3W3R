//! Active OCSP status fetching over bounded HTTP `POST`.

use std::time::Duration;
use std::time::{SystemTime, UNIX_EPOCH};

use sk3w3r_core::crypto::sha1::sha1;
use sk3w3r_core::encoding::base64;
use sk3w3r_core::x509::cert::Certificate;
use sk3w3r_core::x509::ocsp::{OcspCertStatus, OcspResponse};
use sk3w3r_core::x509::oid;

use crate::entropy::Entropy;
use crate::mtls::ClientAuth;
use crate::net::http::{self, HttpError, HttpUri};
use crate::net::proxy::ProxyConfig;
use crate::net::stream::Deadline;
use crate::pki::TrustStore;
use crate::probe::{
    CertificateSummary, OcspStatus, OcspSummary, normalize_serial, verify_ocsp_signature,
};

/// Maximum number of OCSP responder URLs attempted for one target.
pub const MAX_OCSP_FETCHES: usize = 4;
/// Maximum time spent on one OCSP URL.
pub const PER_URL_TIMEOUT: Duration = Duration::from_secs(3);

/// Counts describing one active OCSP pass.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Default)]
#[non_exhaustive]
pub struct ActiveOcspSummary {
    attempted: usize,
    fetched: usize,
    failed: usize,
    skipped: usize,
    bytes: usize,
}

impl ActiveOcspSummary {
    /// Returns the number of HTTP/HTTPS URLs attempted.
    #[inline]
    #[must_use]
    pub const fn attempted(&self) -> usize {
        self.attempted
    }

    /// Returns the number of authoritative good/revoked responses.
    #[inline]
    #[must_use]
    pub const fn fetched(&self) -> usize {
        self.fetched
    }

    /// Returns the number of failed, unverified, or inconclusive responses.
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

    /// Returns the aggregate response bytes.
    #[inline]
    #[must_use]
    pub const fn bytes(&self) -> usize {
        self.bytes
    }
}

/// Active OCSP result and fetch counts.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
#[non_exhaustive]
pub struct ActiveOcspOutcome {
    summary: ActiveOcspSummary,
    status: Option<OcspSummary>,
}

impl ActiveOcspOutcome {
    /// Returns the fetch counts.
    #[inline]
    #[must_use]
    pub const fn summary(&self) -> ActiveOcspSummary {
        self.summary
    }

    /// Returns the authoritative response, when one was obtained.
    #[inline]
    #[must_use]
    pub const fn status(&self) -> Option<OcspSummary> {
        self.status
    }
}

/// Fetches OCSP status for the leaf certificate from its AIA responder.
///
/// Both `http://` and `https://` responder URLs are used; HTTPS verifies the
/// server chain and hostname. A response is authoritative only when
/// the serial matches, the signature verifies against the issuer (or a
/// delegated responder certificate), and a "good" status is not expired.
/// Redirects are rejected and the shared address policy applies.
#[inline]
#[must_use = "the result must be handled"]
#[allow(clippy::too_many_lines)] // Linear fallback and response-evaluation flow.
pub fn fetch_status(
    certificates: &[CertificateSummary],
    trust_store: Option<&TrustStore>,
    proxy: Option<&ProxyConfig>,
    allow_private: bool,
    deadline: Deadline,
    client_auth: Option<&ClientAuth>,
) -> ActiveOcspOutcome {
    let mut summary = ActiveOcspSummary::default();
    let Some(leaf) = certificates.first() else {
        return ActiveOcspOutcome {
            summary,
            status: None,
        };
    };
    let issuer_der = certificates
        .get(1)
        .map(CertificateSummary::der)
        .or_else(|| {
            if leaf.self_issued() {
                Some(leaf.der())
            } else {
                None
            }
        })
        .or_else(|| trust_store.and_then(|store| store.issuer_anchor(leaf.der())));
    let Some(issuer_der) = issuer_der else {
        return ActiveOcspOutcome {
            summary,
            status: None,
        };
    };
    let (Ok(leaf_certificate), Ok(issuer_certificate)) = (
        Certificate::parse(leaf.der()),
        Certificate::parse(issuer_der),
    ) else {
        return ActiveOcspOutcome {
            summary,
            status: None,
        };
    };

    let Ok(nonce) = Entropy::open().and_then(|mut entropy| entropy.random_array::<16>()) else {
        summary.failed = summary.failed.saturating_add(1);
        return ActiveOcspOutcome {
            summary,
            status: None,
        };
    };
    let request = build_request(
        issuer_certificate.tbs().subject_der(),
        issuer_certificate
            .tbs()
            .subject_public_key_info()
            .key()
            .bytes(),
        leaf_certificate.tbs().serial(),
        Some(&nonce),
    );
    let now = current_unix_seconds();
    let leaf_serial = leaf_certificate.tbs().serial();
    let mut status = None;

    for url in leaf.ocsp_urls() {
        if summary.attempted >= MAX_OCSP_FETCHES {
            break;
        }
        if deadline.is_expired() {
            summary.failed = summary.failed.saturating_add(1);
            continue;
        }
        let uri = match HttpUri::parse(url) {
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
        let get_body = ocsp_get_url(url, &request).and_then(|url| {
            let uri = HttpUri::parse(&url).ok()?;
            http::fetch_with_accept_auth(
                &uri,
                "application/ocsp-response, */*",
                trust_store,
                proxy,
                allow_private,
                url_deadline,
                client_auth,
            )
            .ok()
        });
        let body = if let Some(body) = get_body {
            body
        } else {
            let Ok(body) = http::post_with_client_auth(
                &uri,
                &request,
                "application/ocsp-request",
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
        };
        summary.bytes = summary.bytes.saturating_add(body.len());

        match evaluate_response(&body, leaf_serial, &issuer_certificate, now, &nonce) {
            Some(result) => {
                summary.fetched = summary.fetched.saturating_add(1);
                status = Some(result);
                break;
            }
            None => {
                summary.failed = summary.failed.saturating_add(1);
            }
        }
    }

    ActiveOcspOutcome { summary, status }
}

fn evaluate_response(
    body: &[u8],
    leaf_serial: &[u8],
    issuer: &Certificate<'_>,
    now: i64,
    nonce: &[u8],
) -> Option<OcspSummary> {
    let response = OcspResponse::parse(body).ok()?;
    let basic = response.basic()?;
    let single = basic.response()?;
    if normalize_serial(single.serial()) != normalize_serial(leaf_serial)
        || basic.nonce() != Some(nonce)
        || verify_ocsp_signature(&basic, issuer) != Some(true)
    {
        return None;
    }

    let next_update_unix = single.next_update().and_then(|time| time.to_unix_seconds());
    let expired = next_update_unix.is_some_and(|next| next < now);
    match single.status() {
        OcspCertStatus::Revoked { .. } => Some(OcspSummary::from_parts(
            OcspStatus::Revoked,
            true,
            Some(true),
            next_update_unix,
        )),
        OcspCertStatus::Good if !expired => Some(OcspSummary::from_parts(
            OcspStatus::Good,
            true,
            Some(true),
            next_update_unix,
        )),
        _ => None,
    }
}

fn ocsp_get_url(base: &str, request: &[u8]) -> Option<String> {
    let mut encoded = [0_u8; 1_024];
    let length = base64::encode_into(request, &mut encoded).ok()?;
    let text = std::str::from_utf8(encoded.get(..length)?).ok()?;
    let mut escaped = String::new();
    for character in text.chars() {
        match character {
            '+' => escaped.push_str("%2B"),
            '/' => escaped.push_str("%2F"),
            '=' => escaped.push_str("%3D"),
            other => escaped.push(other),
        }
    }
    let mut url = base.to_owned();
    if !url.ends_with('/') {
        url.push('/');
    }
    url.push_str(&escaped);
    Some(url)
}

fn build_request(
    issuer_name_der: &[u8],
    issuer_key: &[u8],
    serial: &[u8],
    nonce: Option<&[u8]>,
) -> Vec<u8> {
    let name_hash = sha1(issuer_name_der);
    let key_hash = sha1(issuer_key);

    let mut algorithm = Vec::new();
    algorithm.extend_from_slice(&der(0x06, oid::SHA1));
    algorithm.extend_from_slice(&[0x05, 0x00]);
    let algorithm = der(0x30, &algorithm);

    let mut cert_id_content = Vec::new();
    cert_id_content.extend_from_slice(&algorithm);
    cert_id_content.extend_from_slice(&der(0x04, &name_hash));
    cert_id_content.extend_from_slice(&der(0x04, &key_hash));
    cert_id_content.extend_from_slice(&der(0x02, serial));
    let cert_id = der(0x30, &cert_id_content);

    let request = der(0x30, &cert_id);
    let request_list = der(0x30, &request);
    let mut tbs_content = request_list;
    if let Some(nonce) = nonce {
        let nonce_value = der(0x04, nonce);
        let mut extension_content = Vec::new();
        extension_content.extend_from_slice(&der(0x06, oid::OCSP_NONCE));
        extension_content.extend_from_slice(&der(0x04, &nonce_value));
        let extension = der(0x30, &extension_content);
        let extensions = der(0x30, &extension);
        tbs_content.extend_from_slice(&der(0xa2, &extensions));
    }
    let tbs_request = der(0x30, &tbs_content);
    der(0x30, &tbs_request)
}

fn der(tag: u8, content: &[u8]) -> Vec<u8> {
    let mut output = Vec::with_capacity(content.len().saturating_add(11));
    output.push(tag);
    write_length(&mut output, content.len());
    output.extend_from_slice(content);
    output
}

fn write_length(output: &mut Vec<u8>, length: usize) {
    if length < 128 {
        output.push(u8::try_from(length).unwrap_or(0x7f));
        return;
    }
    let bytes = length.to_be_bytes();
    let first = bytes
        .iter()
        .position(|byte| *byte != 0)
        .unwrap_or(bytes.len());
    let count = bytes.len().saturating_sub(first);
    output.push(0x80 | u8::try_from(count).unwrap_or(0x04));
    if let Some(rest) = bytes.get(first..) {
        output.extend_from_slice(rest);
    }
}

fn current_unix_seconds() -> i64 {
    SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .map_or(0, |duration| {
            i64::try_from(duration.as_secs()).unwrap_or(i64::MAX)
        })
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

    use super::{ActiveOcspSummary, build_request};
    use sk3w3r_core::x509::cert::Certificate;
    use sk3w3r_core::x509::oid;

    #[test]
    fn builds_openssl_compatible_request() {
        let issuer_der = include_bytes!("../tests/fixtures/root.der");
        let leaf_der = include_bytes!("../tests/fixtures/leaf.der");
        let issuer = Certificate::parse(issuer_der).expect("issuer");
        let leaf = Certificate::parse(leaf_der).expect("leaf");
        let request = build_request(
            issuer.tbs().subject_der(),
            issuer.tbs().subject_public_key_info().key().bytes(),
            leaf.tbs().serial(),
            None,
        );
        assert_eq!(
            request.as_slice(),
            include_bytes!("../tests/fixtures/ocsp_request.der").as_slice()
        );

        let nonce = [0xaa_u8; 16];
        let request = build_request(
            issuer.tbs().subject_der(),
            issuer.tbs().subject_public_key_info().key().bytes(),
            leaf.tbs().serial(),
            Some(&nonce),
        );
        assert!(
            request
                .windows(oid::OCSP_NONCE.len())
                .any(|window| window == oid::OCSP_NONCE)
        );
        assert!(request.windows(nonce.len()).any(|window| window == nonce));
    }

    #[test]
    fn builds_percent_encoded_ocsp_get_urls() {
        let url = super::ocsp_get_url("http://ocsp.example", b"abc").expect("url");
        assert_eq!(url, "http://ocsp.example/YWJj");
        let url = super::ocsp_get_url("http://ocsp.example", &[0xfb, 0xff]).expect("url");
        assert!(url.contains("%2F") || url.contains("%2B") || url.contains("%3D"));
    }

    #[test]
    fn summaries_start_empty() {
        let summary = ActiveOcspSummary::default();
        assert_eq!(summary.attempted(), 0);
        assert_eq!(summary.fetched(), 0);
        assert_eq!(summary.failed(), 0);
        assert_eq!(summary.skipped(), 0);
        assert_eq!(summary.bytes(), 0);
    }
}
