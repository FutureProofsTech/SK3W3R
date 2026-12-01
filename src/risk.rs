//! Risk evaluation: Mosca/HNDL, protocol legacy, and certificate auth.

use std::time::{SystemTime, UNIX_EPOCH};

use sk3w3r_core::x509::extensions::GeneralNameKind;

use crate::ech::{EchOutcome, EchStatus};
use crate::net::dane::DaneStatus;
use crate::net::dns_target::DnsProbeResult;
use crate::net::dnssec::DnssecStatus;
use crate::net::dtls::{DtlsProbeResult, is_dtls_1_0, is_dtls_1_2, is_dtls_1_3};
use crate::net::ike::{
    EXCHANGE_IKE_SA_INIT, IkeProbeResult, NOTIFY_COOKIE, NOTIFY_INVALID_KE_PAYLOAD,
    NOTIFY_NO_PROPOSAL_CHOSEN,
};
use crate::net::quic::{QuicProbeResult, version_name};
use crate::net::service::{ServiceDetails, ServiceProbeResult, ServiceTransport};
use crate::net::ssh_target::SshProbeResult;
use crate::net::target_probe::TargetProbeResult;
use crate::pki::{dns_within_constraint, ip_within_constraint};
use crate::policy::PolicyEvaluation;
use crate::probe::{
    CertificateSummary, NameConstraintEntry, ProbeOutcome, ServerHelloSummary, SpkiSummary,
    Tls12KeyExchangeSummary,
};
use crate::revocation::RevocationStatus;
use crate::ssh::SshOutcome;

const HYBRID_GROUPS: [u16; 3] = [0x11ec, 0x11eb, 0x11ed];
const PURE_PQC_GROUPS: [u16; 3] = [0x0200, 0x0201, 0x0202];
const CLASSICAL_GROUPS: [u16; 4] = [0x001d, 0x0017, 0x0018, 0x0019];
const STATIC_RSA_CIPHERS: [u16; 7] = [0x000a, 0x009c, 0x009d, 0x002f, 0x0035, 0x003c, 0x003d];
const ECDHE_CIPHERS: [u16; 17] = [
    0xc02f, 0xc030, 0xc02b, 0xc02c, 0xcca8, 0xcca9, 0x1301, 0xc027, 0xc023, 0xc028, 0xc024, 0xc013,
    0xc009, 0xc014, 0xc00a, 0xc012, 0xc008,
];
const DHE_CIPHERS: [u16; 7] = [0x009e, 0x009f, 0x00a2, 0x00a3, 0x0067, 0x006b, 0xccaa];
const TRIPLE_DES_CIPHERS: [u16; 4] = [0x000a, 0x0013, 0x0016, 0x0018];
const RC4_CIPHERS: [u16; 2] = [0x0004, 0x0005];
const CBC_SHA1_CIPHERS: [u16; 10] = [
    0x002f, 0x0035, 0x0033, 0x0039, 0xc009, 0xc00a, 0xc013, 0xc014, 0xc008, 0xc012,
];
const CBC_SHA2_CIPHERS: [u16; 8] = [
    0x003c, 0x003d, 0x0067, 0x006b, 0xc023, 0xc024, 0xc027, 0xc028,
];
const SECONDS_PER_YEAR: u64 = 31_556_952;
const THIRTY_DAYS_SECONDS: i64 = 2_592_000;

/// Finding severity.
#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord)]
#[non_exhaustive]
pub enum Severity {
    /// Immediate or trivially exploitable weakness.
    Critical,
    /// Serious weakness with a clear migration requirement.
    High,
    /// Weakness requiring configuration or context.
    Medium,
    /// Hygiene issue.
    Low,
    /// Informational observation.
    Info,
}

impl Severity {
    /// Returns `true` when this severity meets a minimum threshold.
    #[inline]
    #[must_use]
    pub fn meets(self, threshold: Self) -> bool {
        self <= threshold
    }

    /// Returns a stable lowercase name.
    #[inline]
    #[must_use]
    pub const fn as_str(self) -> &'static str {
        match self {
            Self::Critical => "critical",
            Self::High => "high",
            Self::Medium => "medium",
            Self::Low => "low",
            Self::Info => "info",
        }
    }
}

/// One risk finding.
#[derive(Debug, Clone, PartialEq, Eq)]
#[non_exhaustive]
pub struct Finding {
    code: &'static str,
    title: &'static str,
    severity: Severity,
    detail: String,
}

impl Finding {
    /// Creates a finding.
    #[inline]
    #[must_use]
    pub(crate) const fn new(
        code: &'static str,
        title: &'static str,
        severity: Severity,
        detail: String,
    ) -> Self {
        Self {
            code,
            title,
            severity,
            detail,
        }
    }

    /// Returns the stable finding code.
    #[inline]
    #[must_use]
    pub const fn code(&self) -> &'static str {
        self.code
    }

    /// Returns the short title.
    #[inline]
    #[must_use]
    pub const fn title(&self) -> &'static str {
        self.title
    }

    /// Returns the severity.
    #[inline]
    #[must_use]
    pub const fn severity(&self) -> Severity {
        self.severity
    }

    /// Returns the finding detail.
    #[inline]
    #[must_use]
    pub fn detail(&self) -> &str {
        &self.detail
    }
}

/// Risk assumptions for HNDL evaluation.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
#[non_exhaustive]
pub struct RiskPolicy {
    data_shelf_life_years: u32,
    migration_years: u32,
    crqc_year: u32,
    standards: u16,
}

impl RiskPolicy {
    /// Creates a policy.
    #[inline]
    #[must_use]
    pub const fn new(data_shelf_life_years: u32, migration_years: u32, crqc_year: u32) -> Self {
        Self {
            data_shelf_life_years,
            migration_years,
            crqc_year,
            standards: 0,
        }
    }

    /// Selects standards packs by bitmask.
    #[inline]
    #[must_use]
    pub const fn with_standards(mut self, standards: u16) -> Self {
        self.standards = standards;
        self
    }

    /// Returns the selected standards-pack bitmask.
    #[inline]
    #[must_use]
    pub const fn standards_mask(&self) -> u16 {
        self.standards
    }

    /// Returns data shelf-life years (`X`).
    #[inline]
    #[must_use]
    pub const fn data_shelf_life_years(&self) -> u32 {
        self.data_shelf_life_years
    }

    /// Returns migration years (`Y`).
    #[inline]
    #[must_use]
    pub const fn migration_years(&self) -> u32 {
        self.migration_years
    }

    /// Returns the CRQC target year.
    #[inline]
    #[must_use]
    pub const fn crqc_year(&self) -> u32 {
        self.crqc_year
    }

    /// Evaluates `X + Y > Z`.
    #[inline]
    #[must_use]
    pub fn mosca_at_risk(&self, current_year: u32) -> bool {
        let years_to_crqc = self.crqc_year.saturating_sub(current_year);
        self.data_shelf_life_years
            .checked_add(self.migration_years)
            .is_some_and(|total| total > years_to_crqc)
    }
}

impl Default for RiskPolicy {
    #[inline]
    fn default() -> Self {
        Self::new(5, 3, 2035)
    }
}

/// Risk result for one target.
#[derive(Debug, Clone)]
#[non_exhaustive]
pub struct TargetRisk {
    findings: Vec<Finding>,
    pqc_key_exchange: bool,
    mosca_at_risk: bool,
}

impl TargetRisk {
    /// Adds a finding when its code is not already present.
    #[inline]
    pub(crate) fn add_finding(&mut self, finding: Finding) {
        if self
            .findings
            .iter()
            .any(|existing| existing.code == finding.code)
        {
            return;
        }
        self.findings.push(finding);
    }

    /// Applies selected standards packs.
    #[inline]
    fn finish(mut self, policy: RiskPolicy) -> Self {
        crate::standards::apply(&mut self, policy);
        self
    }

    #[cfg(test)]
    pub(crate) const fn test_fixture(findings: Vec<Finding>, pqc: bool) -> Self {
        Self {
            findings,
            pqc_key_exchange: pqc,
            mosca_at_risk: false,
        }
    }

    /// Returns all findings.
    #[inline]
    #[must_use]
    pub fn findings(&self) -> &[Finding] {
        &self.findings
    }

    /// Returns whether a PQC key exchange was observed.
    #[inline]
    #[must_use]
    pub const fn pqc_key_exchange(&self) -> bool {
        self.pqc_key_exchange
    }

    /// Returns the Mosca HNDL conclusion.
    #[inline]
    #[must_use]
    pub const fn mosca_at_risk(&self) -> bool {
        self.mosca_at_risk
    }

    /// Adds an offline trust-anchor result to the risk findings.
    #[inline]
    #[must_use]
    pub fn with_trust(mut self, trusted: Option<bool>) -> Self {
        if trusted == Some(false) {
            push(
                &mut self.findings,
                "untrusted_chain",
                "Certificate chain is untrusted",
                Severity::High,
                "the offline chain did not reach a configured trust anchor".to_owned(),
            );
        }
        self
    }

    /// Adds an offline CRL result to the risk findings.
    #[inline]
    #[must_use]
    pub fn with_revocation(mut self, revocation: RevocationStatus) -> Self {
        match revocation {
            RevocationStatus::Revoked => push(
                &mut self.findings,
                "certificate_revoked",
                "Certificate is revoked",
                Severity::Critical,
                "an offline CRL marks a chain certificate as revoked".to_owned(),
            ),
            RevocationStatus::Expired => push(
                &mut self.findings,
                "crl_expired",
                "CRL is expired",
                Severity::Medium,
                "the configured CRL is outside its validity window".to_owned(),
            ),
            RevocationStatus::Unchecked => push(
                &mut self.findings,
                "revocation_unchecked",
                "Revocation status is unchecked",
                Severity::Low,
                "configured CRLs did not apply to this chain".to_owned(),
            ),
            RevocationStatus::NotConfigured | RevocationStatus::Good => {}
        }
        self
    }
}

/// Evaluates one successful target probe.
#[allow(clippy::too_many_lines)] // One linear posture evaluation keeps related checks together.
#[inline]
#[must_use]
pub fn evaluate(probe: &TargetProbeResult, policy: RiskPolicy, current_year: u32) -> TargetRisk {
    let outcome = probe.outcome();
    let mut findings = Vec::new();
    let Some(hello) = outcome.server_hello() else {
        if let Some(alert) = outcome.alert() {
            push(
                &mut findings,
                "tls_alert",
                "TLS alert",
                Severity::Medium,
                format!(
                    "level={} description={}",
                    alert.level(),
                    alert.description()
                ),
            );
        } else {
            push(
                &mut findings,
                "no_server_hello",
                "No ServerHello",
                Severity::Low,
                "peer closed or did not complete ServerHello".to_owned(),
            );
        }
        return TargetRisk {
            findings,
            pqc_key_exchange: false,
            mosca_at_risk: false,
        }
        .finish(policy);
    };

    let pqc = evaluate_key_exchange(hello, &mut findings);
    evaluate_version(hello, &mut findings);
    evaluate_cipher(hello, &mut findings);
    evaluate_server_key_exchange(outcome, hello, &mut findings);
    if let Some(client_auth) = outcome.client_auth() {
        push(
            &mut findings,
            "client_auth_requested",
            "Client certificate requested",
            Severity::Info,
            format!(
                "context={} signature_schemes={} acceptable_CAs={}",
                client_auth.context_len(),
                client_auth.signature_schemes(),
                client_auth.authorities()
            ),
        );
        if outcome.client_auth_presented() {
            push(
                &mut findings,
                "client_auth_presented",
                "Client certificate presented",
                Severity::Info,
                "TLS 1.3 Certificate and CertificateVerify were sent".to_owned(),
            );
        }
    }
    if let Some(alpn) = outcome.alpn() {
        push(
            &mut findings,
            "alpn",
            "ALPN negotiated",
            Severity::Info,
            alpn.to_owned(),
        );
        if alpn == "h2" {
            push(
                &mut findings,
                "http2",
                "HTTP/2 negotiated",
                Severity::Info,
                "server selected the h2 ALPN protocol".to_owned(),
            );
        }
    }

    let mosca_at_risk = policy.mosca_at_risk(current_year);
    if mosca_at_risk && !pqc {
        push(
            &mut findings,
            "hndl_exposure",
            "Harvest-now-decrypt-later exposure",
            Severity::High,
            format!(
                "X={}+Y={} exceeds Z={} and no PQC key exchange was observed",
                policy.data_shelf_life_years,
                policy.migration_years,
                policy.crqc_year.saturating_sub(current_year)
            ),
        );
    }
    evaluate_certificates(Some(hello), outcome.certificates(), &mut findings);
    if let Some(leaf) = outcome.certificates().first() {
        evaluate_hostname(probe, leaf, &mut findings);
    }
    evaluate_chain(outcome.certificates(), &mut findings);
    evaluate_name_constraints(outcome.certificates(), &mut findings);
    evaluate_policies(outcome.certificates(), probe.policy(), &mut findings);
    evaluate_certificate_transparency(outcome.certificates(), &mut findings);
    if let Some(response) = outcome.ocsp_response() {
        push(
            &mut findings,
            "ocsp_stapled",
            "OCSP response stapled",
            Severity::Info,
            format!("{} bytes of OCSPResponse captured", response.len()),
        );
    }
    if let Some(ocsp) = outcome.ocsp() {
        match ocsp.status() {
            crate::probe::OcspStatus::Revoked => push(
                &mut findings,
                "ocsp_revoked",
                "Certificate is revoked by OCSP",
                Severity::Critical,
                "stapled OCSP response reports revoked".to_owned(),
            ),
            crate::probe::OcspStatus::Unknown => push(
                &mut findings,
                "ocsp_unknown",
                "OCSP responder does not know the certificate",
                Severity::Medium,
                "stapled OCSP response reports unknown".to_owned(),
            ),
            crate::probe::OcspStatus::Error(status) => push(
                &mut findings,
                "ocsp_error",
                "OCSP responder returned an error",
                Severity::Low,
                format!("OCSP response status {status}"),
            ),
            crate::probe::OcspStatus::Good => {
                if !ocsp.serial_match() {
                    push(
                        &mut findings,
                        "ocsp_serial_mismatch",
                        "OCSP serial number does not match",
                        Severity::High,
                        "stapled OCSP response is for a different certificate".to_owned(),
                    );
                } else if ocsp.signature_valid() == Some(false) {
                    push(
                        &mut findings,
                        "ocsp_signature_invalid",
                        "OCSP signature does not verify",
                        Severity::High,
                        "stapled OCSP response signature failed".to_owned(),
                    );
                } else {
                    push(
                        &mut findings,
                        "ocsp_good",
                        "OCSP reports certificate good",
                        Severity::Info,
                        match ocsp.signature_valid() {
                            Some(true) => "stapled OCSP signature verified".to_owned(),
                            _ => "stapled OCSP signature not verified".to_owned(),
                        },
                    );
                }
            }
        }
    }
    if let Some(inclusion) = probe.ct_inclusion() {
        if inclusion.verified() {
            push(
                &mut findings,
                "ct_inclusion",
                "CT inclusion proof verified",
                Severity::Info,
                format!(
                    "leaf={} tree={}",
                    inclusion
                        .leaf_index()
                        .map_or_else(|| "-".to_owned(), |index| index.to_string()),
                    inclusion
                        .tree_size()
                        .map_or_else(|| "-".to_owned(), |size| size.to_string())
                ),
            );
        } else {
            push(
                &mut findings,
                "ct_inclusion_failed",
                "CT inclusion proof failed",
                Severity::High,
                inclusion.detail().to_owned(),
            );
        }
    }
    if let Some((verified, total)) = probe.ct_verification() {
        if verified == total {
            push(
                &mut findings,
                "sct_signatures_verified",
                "SCT signatures verified",
                Severity::Info,
                format!("{verified}/{total} SCT(s) verified against configured logs"),
            );
        } else if verified > 0 {
            push(
                &mut findings,
                "sct_signatures_partial",
                "SCT signatures partially verified",
                Severity::Low,
                format!("{verified}/{total} SCT(s) verified; unconfigured or unknown logs remain"),
            );
        } else {
            push(
                &mut findings,
                "sct_signature_invalid",
                "SCT signature verification failed",
                Severity::High,
                format!("{verified}/{total} SCT(s) verified against configured logs"),
            );
        }
    }
    if let Some(leaf) = outcome.certificates().first() {
        evaluate_revocation_endpoints(leaf, &mut findings);
    }
    if probe.trusted() == Some(false) {
        push(
            &mut findings,
            "untrusted_chain",
            "Certificate chain is not trusted",
            Severity::High,
            "the chain failed trust-anchor, name-constraint, or revocation validation".to_owned(),
        );
    }
    match probe.revocation() {
        RevocationStatus::Revoked => push(
            &mut findings,
            "certificate_revoked",
            "Certificate is revoked",
            Severity::Critical,
            "a chain certificate is revoked by CRL or OCSP".to_owned(),
        ),
        RevocationStatus::Expired => push(
            &mut findings,
            "crl_expired",
            "Applicable CRL is expired",
            Severity::Medium,
            "the only applicable CRL is past its nextUpdate".to_owned(),
        ),
        RevocationStatus::Unchecked => push(
            &mut findings,
            "revocation_unchecked",
            "Revocation status could not be checked",
            Severity::Low,
            "available CRLs did not apply to this chain".to_owned(),
        ),
        _ => {}
    }
    if let Some(fetch) = probe.crl_fetch() {
        if fetch.fetched() > 0 {
            push(
                &mut findings,
                "crl_fetched",
                "CRLs fetched from distribution points",
                Severity::Info,
                format!(
                    "{} of {} CRL fetch(es), {} bytes",
                    fetch.fetched(),
                    fetch.attempted(),
                    fetch.bytes()
                ),
            );
            if fetch.failed() > 0 {
                push(
                    &mut findings,
                    "crl_fetch_partial",
                    "Some CRL fetches failed",
                    Severity::Low,
                    format!("{} fetch(es) failed", fetch.failed()),
                );
            }
        } else if fetch.attempted() > 0 || fetch.failed() > 0 {
            push(
                &mut findings,
                "crl_fetch_failed",
                "CRL fetching failed",
                Severity::Medium,
                format!(
                    "{} attempt(s), {} failure(s)",
                    fetch.attempted(),
                    fetch.failed()
                ),
            );
        } else if fetch.skipped() > 0 {
            push(
                &mut findings,
                "crl_fetch_unsupported",
                "CRL URLs use unsupported schemes",
                Severity::Low,
                format!("{} non-HTTP distribution point(s) skipped", fetch.skipped()),
            );
        }
    }
    if let Some(fetch) = probe.aia_fetch() {
        if fetch.added() > 0 {
            push(
                &mut findings,
                "aia_issuer_fetched",
                "Issuer certificate fetched from AIA",
                Severity::Info,
                format!(
                    "{} certificate(s) added, {} of {} HTTP fetch(es) succeeded",
                    fetch.added(),
                    fetch.attempted().saturating_sub(fetch.failed()),
                    fetch.attempted()
                ),
            );
        }
        if fetch.failed() > 0 {
            push(
                &mut findings,
                "aia_fetch_failed",
                "Some AIA issuer fetches failed",
                Severity::Low,
                format!("{} fetch(es) failed", fetch.failed()),
            );
        }
        if fetch.added() == 0 && fetch.attempted() == 0 && fetch.skipped() > 0 {
            push(
                &mut findings,
                "aia_fetch_unsupported",
                "AIA issuer URLs use unsupported schemes",
                Severity::Low,
                format!("{} non-HTTP caIssuers URL(s) skipped", fetch.skipped()),
            );
        }
    }
    if let Some(fetch) = probe.ocsp_fetch() {
        if let Some(status) = probe.ocsp_active() {
            match status.status() {
                crate::probe::OcspStatus::Revoked => push(
                    &mut findings,
                    "ocsp_active_revoked",
                    "Active OCSP reports certificate revoked",
                    Severity::Critical,
                    "the leaf's OCSP responder reports revoked".to_owned(),
                ),
                crate::probe::OcspStatus::Good => push(
                    &mut findings,
                    "ocsp_active_good",
                    "Active OCSP reports certificate good",
                    Severity::Info,
                    "the leaf's OCSP responder returned a verified good status".to_owned(),
                ),
                crate::probe::OcspStatus::Unknown => push(
                    &mut findings,
                    "ocsp_active_unknown",
                    "Active OCSP reports unknown",
                    Severity::Medium,
                    "the responder does not know the leaf certificate".to_owned(),
                ),
                crate::probe::OcspStatus::Error(_) => push(
                    &mut findings,
                    "ocsp_active_error",
                    "Active OCSP responder error",
                    Severity::Medium,
                    "the responder returned an error status".to_owned(),
                ),
            }
        } else if fetch.attempted() > 0 || fetch.failed() > 0 {
            push(
                &mut findings,
                "ocsp_active_failed",
                "Active OCSP fetch failed",
                Severity::Medium,
                format!(
                    "{} attempt(s), {} failure(s)",
                    fetch.attempted(),
                    fetch.failed()
                ),
            );
        } else if fetch.skipped() > 0 {
            push(
                &mut findings,
                "ocsp_active_unsupported",
                "OCSP responder URLs use unsupported schemes",
                Severity::Low,
                format!("{} non-HTTP OCSP URL(s) skipped", fetch.skipped()),
            );
        }
    }

    if let Some(dane) = probe.dane() {
        let detail = dane
            .matched_record()
            .and_then(|index| dane.records().get(index))
            .map_or_else(
                || dane.detail().to_owned(),
                |record| {
                    format!(
                        "owner={} usage={} selector={} matching={} certificate={}",
                        dane.owner(),
                        record.usage_name(),
                        record.selector_name(),
                        record.matching_name(),
                        dane.matched_certificate()
                            .map_or_else(|| "-".to_owned(), |index| index.to_string())
                    )
                },
            );
        match dane.status() {
            DaneStatus::Secure => push(
                &mut findings,
                "dane_secure",
                "TLSA/DANE authentication succeeded",
                Severity::Info,
                detail,
            ),
            DaneStatus::Mismatch => push(
                &mut findings,
                "dane_mismatch",
                "TLSA/DANE record mismatch",
                Severity::High,
                detail,
            ),
            DaneStatus::Insecure => push(
                &mut findings,
                "dane_insecure",
                "TLSA records are not usable",
                Severity::Medium,
                detail,
            ),
            DaneStatus::Bogus => push(
                &mut findings,
                "dane_bogus",
                "TLSA DNSSEC validation failed",
                Severity::High,
                detail,
            ),
            DaneStatus::Absent => push(
                &mut findings,
                "dane_absent",
                "No TLSA records published",
                Severity::Info,
                detail,
            ),
            DaneStatus::Unsupported => push(
                &mut findings,
                "dane_unsupported",
                "TLSA record uses unsupported parameters",
                Severity::Medium,
                detail,
            ),
            DaneStatus::Unchecked => push(
                &mut findings,
                "dane_unchecked",
                "TLSA DNSSEC chain could not be validated",
                Severity::Low,
                detail,
            ),
            DaneStatus::Error => push(
                &mut findings,
                "dane_error",
                "TLSA lookup failed",
                Severity::Medium,
                detail,
            ),
        }
    }

    if let Some(ech) = outcome.ech() {
        let public_name = ech.public_name().unwrap_or("-");
        match ech.status() {
            EchStatus::Accepted => push(
                &mut findings,
                "ech_accepted",
                "Encrypted ClientHello accepted",
                Severity::Info,
                format!(
                    "public_name={public_name} config_id={} retries={}",
                    ech.config_id()
                        .map_or_else(|| "-".to_owned(), |id| id.to_string()),
                    ech.retries()
                ),
            ),
            EchStatus::Rejected => push(
                &mut findings,
                "ech_rejected",
                "Encrypted ClientHello rejected",
                Severity::Medium,
                format!(
                    "the handshake used the outer ClientHello; public_name={public_name} retry_configs={} retries={}",
                    ech.retry_configs(),
                    ech.retries()
                ),
            ),
            EchStatus::NotConfigured => push(
                &mut findings,
                "ech_not_configured",
                "No ECH configuration published",
                Severity::Info,
                ech.detail().to_owned(),
            ),
            EchStatus::Unsupported => push(
                &mut findings,
                "ech_unsupported",
                "ECH configuration unsupported",
                Severity::Medium,
                ech.detail().to_owned(),
            ),
            EchStatus::Error => push(
                &mut findings,
                "ech_error",
                "ECH lookup failed",
                Severity::Medium,
                ech.detail().to_owned(),
            ),
        }
    }

    TargetRisk {
        findings,
        pqc_key_exchange: pqc,
        mosca_at_risk,
    }
    .finish(policy)
}

/// Returns an approximate UTC year from the system clock.
#[inline]
#[must_use]
pub fn current_year() -> u32 {
    let seconds = SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .map_or(0, |duration| duration.as_secs());
    let years = seconds.checked_div(SECONDS_PER_YEAR).unwrap_or(0);
    1970_u64
        .checked_add(years)
        .and_then(|year| u32::try_from(year).ok())
        .unwrap_or(2026)
}

fn evaluate_key_exchange(hello: &ServerHelloSummary, findings: &mut Vec<Finding>) -> bool {
    if let Some(group) = hello.key_share_group() {
        if HYBRID_GROUPS.contains(&group) {
            push(
                findings,
                "pqc_hybrid_kex",
                "PQC hybrid key exchange",
                Severity::Info,
                format!("selected group 0x{group:04x}"),
            );
            return true;
        }
        if PURE_PQC_GROUPS.contains(&group) {
            push(
                findings,
                "pqc_kex",
                "PQC key exchange",
                Severity::Info,
                format!("selected group 0x{group:04x}"),
            );
            return true;
        }
        if CLASSICAL_GROUPS.contains(&group) {
            push(
                findings,
                "classical_kex",
                "Classical key exchange",
                Severity::High,
                format!("selected group 0x{group:04x}"),
            );
            return false;
        }
        push(
            findings,
            "unknown_kex",
            "Unrecognized key exchange",
            Severity::Medium,
            format!("selected group 0x{group:04x}"),
        );
        return false;
    }

    let cipher = hello.cipher_suite();
    if STATIC_RSA_CIPHERS.contains(&cipher) {
        return false;
    }
    if ECDHE_CIPHERS.contains(&cipher) {
        push(
            findings,
            "classical_kex",
            "Classical key exchange",
            Severity::High,
            format!("cipher suite 0x{cipher:04x}"),
        );
    } else if DHE_CIPHERS.contains(&cipher) {
        push(
            findings,
            "classical_kex",
            "Classical finite-field key exchange",
            Severity::High,
            format!("cipher suite 0x{cipher:04x}"),
        );
    }
    false
}

fn evaluate_server_key_exchange(
    outcome: &ProbeOutcome,
    hello: &ServerHelloSummary,
    findings: &mut Vec<Finding>,
) {
    let exchange = outcome.key_exchange();
    match exchange {
        Some(Tls12KeyExchangeSummary::Dhe { prime_bits }) => {
            if prime_bits < 2_048 {
                push(
                    findings,
                    "weak_dh_group",
                    "Weak finite-field DH group",
                    Severity::Critical,
                    format!("{prime_bits}-bit DH prime"),
                );
            } else {
                push(
                    findings,
                    "finite_field_dhe",
                    "Finite-field DHE",
                    Severity::High,
                    format!("{prime_bits}-bit DH prime"),
                );
            }
        }
        Some(Tls12KeyExchangeSummary::Ecdhe { group }) => push(
            findings,
            "tls12_ecdh_group",
            "TLS 1.2 ECDHE group",
            Severity::Info,
            format!("selected group 0x{group:04x}"),
        ),
        None => {
            let suite = hello.cipher_suite();
            if hello.selected_version().as_u16() == 0x0303
                && (ECDHE_CIPHERS.contains(&suite) || DHE_CIPHERS.contains(&suite))
            {
                push(
                    findings,
                    "ske_not_observed",
                    "Key exchange not observed",
                    Severity::Info,
                    format!("no ServerKeyExchange for cipher suite 0x{suite:04x}"),
                );
            }
        }
    }
    match outcome.key_exchange_signature_valid() {
        Some(false) => push(
            findings,
            "ske_signature_invalid",
            "ServerKeyExchange signature failed",
            Severity::Critical,
            "ephemeral key-exchange parameters are unauthenticated".to_owned(),
        ),
        None if exchange.is_some() => push(
            findings,
            "ske_signature_unverified",
            "ServerKeyExchange signature not verified",
            Severity::Medium,
            "unsupported or unavailable signature algorithm".to_owned(),
        ),
        _ => {}
    }
}

fn evaluate_version(hello: &ServerHelloSummary, findings: &mut Vec<Finding>) {
    let version = hello.selected_version().as_u16();
    if (0x0300..=0x0302).contains(&version) {
        push(
            findings,
            "legacy_tls",
            "Legacy TLS version",
            Severity::High,
            format!("selected version 0x{version:04x}"),
        );
    }
}

fn evaluate_cipher(hello: &ServerHelloSummary, findings: &mut Vec<Finding>) {
    let cipher = hello.cipher_suite();
    if TRIPLE_DES_CIPHERS.contains(&cipher) {
        push(
            findings,
            "3des",
            "3DES cipher suite",
            Severity::Critical,
            format!("selected 3DES cipher suite 0x{cipher:04x}"),
        );
    } else if STATIC_RSA_CIPHERS.contains(&cipher) {
        push(
            findings,
            "static_rsa",
            "Static RSA key exchange",
            Severity::Critical,
            format!("selected cipher suite 0x{cipher:04x}"),
        );
    }
    if CBC_SHA1_CIPHERS.contains(&cipher) {
        push(
            findings,
            "cbc_sha1",
            "CBC cipher suite with SHA-1 MAC",
            Severity::High,
            format!("selected cipher suite 0x{cipher:04x}"),
        );
    } else if CBC_SHA2_CIPHERS.contains(&cipher) {
        push(
            findings,
            "cbc_cipher",
            "CBC cipher suite",
            Severity::Medium,
            format!("selected cipher suite 0x{cipher:04x}"),
        );
    }
}

fn evaluate_certificates(
    hello: Option<&ServerHelloSummary>,
    certificates: &[CertificateSummary],
    findings: &mut Vec<Finding>,
) {
    if certificates.is_empty() {
        if hello.is_some_and(|hello| hello.selected_version().as_u16() == 0x0304) {
            push(
                findings,
                "certificate_encrypted",
                "TLS 1.3 certificate not decrypted",
                Severity::Info,
                "certificate is encrypted in TLS 1.3".to_owned(),
            );
        } else {
            push(
                findings,
                "no_certificate",
                "No certificate observed",
                Severity::Medium,
                "peer did not expose a plaintext certificate".to_owned(),
            );
        }
        return;
    }

    let Some(leaf) = certificates.first() else {
        return;
    };
    if let Some(algorithm) = leaf.spki_algorithm() {
        if algorithm.starts_with("rsa")
            || algorithm.starts_with("id-ec")
            || algorithm.starts_with("Ed")
        {
            push(
                findings,
                "quantum_vulnerable_auth",
                "Quantum-vulnerable certificate key",
                Severity::Medium,
                format!("subject key algorithm {algorithm}"),
            );
        }
        if algorithm.starts_with("ML-DSA") || algorithm.starts_with("SLH-DSA") {
            push(
                findings,
                "pqc_auth",
                "PQC certificate key",
                Severity::Info,
                format!("subject key algorithm {algorithm}"),
            );
        }
    }

    evaluate_signature(leaf, findings);
    evaluate_extensions(leaf, findings);
    if certificates
        .iter()
        .any(|certificate| certificate.signature_valid() == Some(false))
    {
        push(
            findings,
            "certificate_signature_invalid",
            "Certificate signature does not verify",
            Severity::High,
            "one or more certificate signatures failed".to_owned(),
        );
    }

    if leaf
        .spki_algorithm()
        .is_some_and(|algorithm| algorithm.starts_with("rsa"))
    {
        if let Some(bits) = leaf.spki_key_bits() {
            if bits < 2_048 {
                push(
                    findings,
                    "small_rsa_key",
                    "Small RSA key",
                    Severity::High,
                    format!("{bits}-bit RSA subject key"),
                );
            }
        }
        if let Some(exponent) = leaf.rsa_exponent() {
            if exponent <= 3 {
                push(
                    findings,
                    "small_rsa_exponent",
                    "Small RSA exponent",
                    Severity::Medium,
                    format!("RSA public exponent {exponent}"),
                );
            }
        }
    }

    let now = current_unix_seconds();
    evaluate_validity(leaf, now, findings);
}

fn evaluate_chain(certificates: &[CertificateSummary], findings: &mut Vec<Finding>) {
    let Some(leaf) = certificates.first() else {
        return;
    };
    if certificates.len() == 1 && leaf.self_issued() {
        push(
            findings,
            "self_signed_leaf",
            "Self-signed leaf certificate",
            Severity::Medium,
            "subject and issuer names are identical".to_owned(),
        );
    }

    let last = certificates.len().saturating_sub(1);
    for certificate in certificates.iter().take(last) {
        if certificate.issuer_matches_next() == Some(false) {
            push(
                findings,
                "chain_issuer_mismatch",
                "Certificate chain issuer mismatch",
                Severity::High,
                "a certificate issuer name does not match the next certificate subject".to_owned(),
            );
            break;
        }
    }

    let now = current_unix_seconds();
    let last_self_issued = certificates
        .last()
        .is_some_and(CertificateSummary::self_issued);
    for (index, intermediate) in certificates.iter().skip(1).enumerate() {
        let position = index.saturating_add(1);
        if intermediate.basic_constraints_ca() != Some(true) {
            push(
                findings,
                "intermediate_not_ca",
                "Chain certificate is not a CA",
                Severity::High,
                "a non-leaf certificate lacks basicConstraints cA=true".to_owned(),
            );
            break;
        }
        if let Some(usage) = intermediate.key_usage() {
            if !usage.key_cert_sign() {
                push(
                    findings,
                    "intermediate_missing_key_cert_sign",
                    "Intermediate cannot sign certificates",
                    Severity::High,
                    "intermediate keyUsage lacks keyCertSign".to_owned(),
                );
            }
        }
        let mut following = certificates
            .len()
            .saturating_sub(position.saturating_add(1));
        if last_self_issued {
            following = following.saturating_sub(1);
        }
        if let Some(limit) = intermediate.path_length() {
            if path_length_exceeded(limit, following) {
                push(
                    findings,
                    "path_length_exceeded",
                    "Certificate path length constraint exceeded",
                    Severity::High,
                    format!("pathLenConstraint={limit} but {following} intermediates follow"),
                );
            }
        }
        if let Some(not_after) = intermediate.not_after_unix() {
            if not_after < now {
                push(
                    findings,
                    "intermediate_expired",
                    "Chain certificate is expired",
                    Severity::Medium,
                    format!(
                        "intermediate notAfter={}",
                        intermediate.not_after_raw().unwrap_or("unparseable")
                    ),
                );
            }
        }
    }
}

fn path_length_exceeded(limit: u32, following: usize) -> bool {
    u32::try_from(following).map_or(true, |count| count > limit)
}

fn evaluate_revocation_endpoints(leaf: &CertificateSummary, findings: &mut Vec<Finding>) {
    let has_revocation = !leaf.ocsp_urls().is_empty() || !leaf.crl_urls().is_empty();
    if has_revocation {
        push(
            findings,
            "revocation_endpoints",
            "Revocation endpoints advertised",
            Severity::Info,
            format!(
                "OCSP={} CRL={}",
                leaf.ocsp_urls().len(),
                leaf.crl_urls().len()
            ),
        );
    } else {
        push(
            findings,
            "revocation_endpoints_absent",
            "No revocation endpoints advertised",
            Severity::Low,
            "leaf certificate has no OCSP or CRL distribution point URL".to_owned(),
        );
    }
    if !leaf.ca_issuer_urls().is_empty() {
        push(
            findings,
            "issuer_endpoints",
            "CA issuer endpoints advertised",
            Severity::Info,
            format!("{} caIssuers URL(s)", leaf.ca_issuer_urls().len()),
        );
    }
}

fn evaluate_certificate_transparency(
    certificates: &[CertificateSummary],
    findings: &mut Vec<Finding>,
) {
    let Some(leaf) = certificates.first() else {
        return;
    };
    if leaf.sct_count() > 0 {
        push(
            findings,
            "certificate_transparency",
            "Certificate Transparency SCTs present",
            Severity::Info,
            format!(
                "{} embedded SCT(s); log signatures are not verified without a log list",
                leaf.sct_count()
            ),
        );
    } else {
        push(
            findings,
            "ct_absent",
            "No Certificate Transparency SCTs",
            Severity::Low,
            "the leaf certificate has no embedded SCT list".to_owned(),
        );
    }
}

fn evaluate_policies(
    certificates: &[CertificateSummary],
    evaluation: &PolicyEvaluation,
    findings: &mut Vec<Finding>,
) {
    for (index, certificate) in certificates.iter().enumerate() {
        let role = if index == 0 { "leaf" } else { "CA" };
        if let Some(policies) = certificate.certificate_policies() {
            if policies.has_any_policy() {
                push(
                    findings,
                    "any_policy",
                    "Certificate asserts anyPolicy",
                    Severity::Info,
                    format!(
                        "{role} certificate contains anyPolicy among {} policies",
                        policies.len()
                    ),
                );
            }
        }
        if let Some(constraints) = certificate.policy_constraints() {
            push(
                findings,
                "policy_constraints",
                "Certificate policy constraints",
                Severity::Info,
                format!(
                    "{role}: requireExplicitPolicy={:?} inhibitPolicyMapping={:?}",
                    constraints.require_explicit_policy(),
                    constraints.inhibit_policy_mapping()
                ),
            );
        }
        if let Some(skip) = certificate.inhibit_any_policy() {
            push(
                findings,
                "inhibit_any_policy",
                "Inhibit anyPolicy",
                Severity::Info,
                format!("{role} certificate inhibits anyPolicy after {skip} certificates"),
            );
        }
        if certificate.policy_mappings() > 0 {
            push(
                findings,
                "policy_mappings",
                "Certificate policy mappings",
                Severity::Info,
                format!(
                    "{role} certificate has {} policy mapping(s)",
                    certificate.policy_mappings()
                ),
            );
        }
    }

    let leaf_has_policies = certificates
        .first()
        .is_some_and(|leaf| leaf.certificate_policies().is_some());
    evaluate_policy_result(evaluation, leaf_has_policies, findings);
}

fn evaluate_policy_result(
    evaluation: &PolicyEvaluation,
    leaf_has_policies: bool,
    findings: &mut Vec<Finding>,
) {
    if !evaluation.has_policy_data() {
        return;
    }
    if evaluation.valid_policies().is_empty() && !evaluation.any_policy() {
        if leaf_has_policies {
            push(
                findings,
                "policy_intersection_empty",
                "No common certificate policy",
                Severity::Low,
                "the leaf policies have no intersection with the supplied chain".to_owned(),
            );
        }
    } else {
        push(
            findings,
            "policy_path_valid",
            "Certificate policy path evaluated",
            Severity::Info,
            format!(
                "{} valid policy OID(s), {} node(s), {} qualifier(s){}",
                evaluation.valid_policies().len(),
                evaluation.node_count(),
                evaluation.qualifier_count(),
                if evaluation.any_policy() {
                    ", anyPolicy valid"
                } else {
                    ""
                }
            ),
        );
    }
    if evaluation.explicit_required() {
        push(
            findings,
            "explicit_policy_required",
            "Explicit policy is required",
            Severity::Info,
            "requireExplicitPolicy or a required-policy set activated explicit processing"
                .to_owned(),
        );
    }
    if !evaluation.required().is_empty() {
        if evaluation.required_satisfied() {
            push(
                findings,
                "required_policy_present",
                "Required policy is present",
                Severity::Info,
                format!(
                    "{} required policy OID(s) present at the leaf",
                    evaluation.required().len()
                ),
            );
        } else {
            push(
                findings,
                "required_policy_missing",
                "Required policy is missing",
                Severity::High,
                "the leaf does not assert every required policy OID".to_owned(),
            );
        }
    }
    if evaluation.truncated() {
        push(
            findings,
            "policy_tree_truncated",
            "Certificate policy tree was truncated",
            Severity::Medium,
            "the policy node cap was reached; results may be incomplete".to_owned(),
        );
    }
    if !evaluation.acceptable() {
        push(
            findings,
            "policy_validation_failed",
            "Certificate policy validation failed",
            Severity::High,
            "explicit policy is required but no valid policy remains".to_owned(),
        );
    }
}

#[allow(clippy::too_many_lines)] // One linear pass over excluded/permitted DNS and IP constraints.
fn evaluate_name_constraints(certificates: &[CertificateSummary], findings: &mut Vec<Finding>) {
    let Some(leaf) = certificates.first() else {
        return;
    };

    for authority in certificates.iter().skip(1) {
        if authority.name_constraints_unchecked() {
            push(
                findings,
                "name_constraints_unchecked",
                "Name constraints could not be fully evaluated",
                Severity::Medium,
                "unsupported name-constraint distance fields".to_owned(),
            );
        }
        let Some(constraints) = authority.name_constraints() else {
            continue;
        };

        for entry in constraints.excluded() {
            match entry.kind() {
                GeneralNameKind::Dns => {
                    if let Ok(constraint) = std::str::from_utf8(entry.value()) {
                        if leaf
                            .san_dns()
                            .iter()
                            .any(|name| dns_within_constraint(name, constraint))
                        {
                            push(
                                findings,
                                "name_constraints_excluded",
                                "Subject violates an excluded name constraint",
                                Severity::High,
                                format!("excluded DNS subtree {constraint}"),
                            );
                        }
                    }
                }
                GeneralNameKind::IpAddress
                    if leaf
                        .san_ip()
                        .iter()
                        .any(|address| ip_within_constraint(address, entry.value())) =>
                {
                    push(
                        findings,
                        "name_constraints_excluded",
                        "Subject violates an excluded name constraint",
                        Severity::High,
                        "excluded IP subtree matched a SAN".to_owned(),
                    );
                }
                _ => {}
            }
        }

        let permitted_dns: Vec<&[u8]> = constraints
            .permitted()
            .iter()
            .filter(|entry| entry.kind() == GeneralNameKind::Dns)
            .map(NameConstraintEntry::value)
            .collect();
        if !permitted_dns.is_empty() {
            for name in leaf.san_dns() {
                let allowed = permitted_dns.iter().any(|constraint| {
                    std::str::from_utf8(constraint)
                        .is_ok_and(|constraint| dns_within_constraint(name, constraint))
                });
                if !allowed {
                    push(
                        findings,
                        "name_constraints_not_permitted",
                        "Subject is outside permitted name constraints",
                        Severity::High,
                        format!("DNS name {name} is not within any permitted subtree"),
                    );
                    break;
                }
            }
        }

        let permitted_ip: Vec<&[u8]> = constraints
            .permitted()
            .iter()
            .filter(|entry| entry.kind() == GeneralNameKind::IpAddress)
            .map(NameConstraintEntry::value)
            .collect();
        if !permitted_ip.is_empty() {
            for address in leaf.san_ip() {
                if !permitted_ip
                    .iter()
                    .any(|constraint| ip_within_constraint(address, constraint))
                {
                    push(
                        findings,
                        "name_constraints_not_permitted",
                        "Subject is outside permitted name constraints",
                        Severity::High,
                        "IP SAN is not within any permitted subtree".to_owned(),
                    );
                    break;
                }
            }
        }

        if constraints
            .permitted()
            .iter()
            .chain(constraints.excluded().iter())
            .any(|entry| {
                !matches!(
                    entry.kind(),
                    GeneralNameKind::Dns | GeneralNameKind::IpAddress
                )
            })
        {
            push(
                findings,
                "name_constraints_type_unchecked",
                "Name constraints contain unsupported name types",
                Severity::Low,
                "only DNS and IP name constraints are evaluated".to_owned(),
            );
        }
    }
}

fn evaluate_hostname(
    probe: &TargetProbeResult,
    leaf: &CertificateSummary,
    findings: &mut Vec<Finding>,
) {
    if probe.target().is_ip_literal() {
        return;
    }
    let host = probe
        .outcome()
        .ech()
        .filter(|ech| ech.status() == EchStatus::Rejected)
        .and_then(EchOutcome::public_name)
        .unwrap_or_else(|| probe.target().host());
    if leaf.san_present() {
        if leaf
            .san_dns()
            .iter()
            .any(|name| dns_name_matches(name, host))
        {
            return;
        }
        push(
            findings,
            "hostname_mismatch",
            "Certificate does not cover the target host",
            Severity::High,
            format!("no DNS SAN matches {host}"),
        );
    } else if let Some(common_name) = leaf.subject_cn() {
        if !dns_name_matches(common_name, host) {
            push(
                findings,
                "hostname_mismatch",
                "Certificate does not cover the target host",
                Severity::High,
                format!("subject CN {common_name} does not match {host}"),
            );
        }
    } else {
        push(
            findings,
            "certificate_no_names",
            "Certificate has no usable names",
            Severity::Medium,
            "no subject alternative name or subject CN".to_owned(),
        );
    }
}

/// Matches a DNS name against one certificate name or wildcard pattern.
///
/// Wildcards cover exactly one label and are compared case-insensitively.
/// Internationalized names are expected to arrive as A-labels.
#[inline]
#[must_use]
pub fn dns_name_matches(pattern: &str, host: &str) -> bool {
    let pattern = pattern.strip_suffix('.').unwrap_or(pattern);
    let host = host.strip_suffix('.').unwrap_or(host);

    if let Some(suffix) = pattern.strip_prefix("*.") {
        if suffix.is_empty() || !suffix.contains('.') {
            return false;
        }
        match host.split_once('.') {
            Some((label, rest)) => !label.is_empty() && rest.eq_ignore_ascii_case(suffix),
            None => false,
        }
    } else {
        pattern.eq_ignore_ascii_case(host)
    }
}

fn evaluate_signature(leaf: &CertificateSummary, findings: &mut Vec<Finding>) {
    let Some(algorithm) = leaf.signature_algorithm() else {
        return;
    };
    if algorithm.contains("md5")
        || algorithm.contains("MD5")
        || algorithm.contains("sha1")
        || algorithm.contains("SHA1")
    {
        push(
            findings,
            "weak_signature_hash",
            "Weak certificate signature hash",
            Severity::High,
            format!("certificate signature algorithm {algorithm}"),
        );
    }
}

fn evaluate_extensions(leaf: &CertificateSummary, findings: &mut Vec<Finding>) {
    if leaf.basic_constraints_ca() == Some(true) {
        push(
            findings,
            "leaf_is_ca",
            "Leaf certificate is a CA",
            Severity::High,
            "basicConstraints has cA=true for the leaf certificate".to_owned(),
        );
    }

    if let Some(usage) = leaf.key_usage() {
        if !usage.digital_signature() && !usage.key_encipherment() && !usage.key_agreement() {
            push(
                findings,
                "key_usage_mismatch",
                "Key usage does not permit TLS server use",
                Severity::Medium,
                "keyUsage lacks digitalSignature, keyEncipherment, and keyAgreement".to_owned(),
            );
        }
    }

    if let Some(usage) = leaf.extended_key_usage() {
        if !usage.server_auth() && !usage.any() {
            push(
                findings,
                "eku_mismatch",
                "Extended key usage does not permit TLS server authentication",
                Severity::Medium,
                format!(
                    "{} extended key usage purposes, none is serverAuth",
                    usage.len()
                ),
            );
        }
    }
}

fn evaluate_validity(leaf: &CertificateSummary, now: i64, findings: &mut Vec<Finding>) {
    if let Some(not_after) = leaf.not_after_unix() {
        if not_after < now {
            push(
                findings,
                "certificate_expired",
                "Expired certificate",
                Severity::High,
                format!("notAfter={}", leaf.not_after_raw().unwrap_or("unparseable")),
            );
        } else {
            let remaining = not_after.checked_sub(now).unwrap_or(0);
            if remaining < THIRTY_DAYS_SECONDS {
                push(
                    findings,
                    "certificate_expiring",
                    "Certificate expires soon",
                    Severity::Low,
                    format!(
                        "notAfter={} is within 30 days",
                        leaf.not_after_raw().unwrap_or("unparseable")
                    ),
                );
            }
        }
    }
    if let Some(not_before) = leaf.not_before_unix() {
        if not_before > now {
            push(
                findings,
                "certificate_not_yet_valid",
                "Certificate not yet valid",
                Severity::Medium,
                format!(
                    "notBefore={}",
                    leaf.not_before_raw().unwrap_or("unparseable")
                ),
            );
        }
    }
}

fn current_unix_seconds() -> i64 {
    SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .map_or(0, |duration| {
            i64::try_from(duration.as_secs()).unwrap_or(i64::MAX)
        })
}

fn push(
    findings: &mut Vec<Finding>,
    code: &'static str,
    title: &'static str,
    severity: Severity,
    detail: String,
) {
    if findings.iter().any(|finding| finding.code == code) {
        return;
    }
    findings.push(Finding {
        code,
        title,
        severity,
        detail,
    });
}

fn evaluate_ssh_algorithms(outcome: &SshOutcome, findings: &mut Vec<Finding>) {
    if let Some(algorithm) = outcome.kex_algorithms().iter().find(|algorithm| {
        let lower = algorithm.to_ascii_lowercase();
        lower.contains("group1")
            || lower.contains("group14-sha1")
            || lower.contains("group-exchange-sha1")
            || lower.contains("diffie-hellman-group14-sha1")
    }) {
        push(
            findings,
            "ssh_weak_kex",
            "Weak SSH key exchange",
            Severity::High,
            format!("KEXINIT advertises {algorithm}"),
        );
    }
    if let Some(algorithm) = outcome.host_key_algorithms().iter().find(|algorithm| {
        let lower = algorithm.to_ascii_lowercase();
        lower == "ssh-rsa" || lower == "ssh-dss" || lower.ends_with("-sha1")
    }) {
        push(
            findings,
            "ssh_weak_host_key",
            "Weak SSH host-key algorithm",
            Severity::High,
            format!("KEXINIT advertises {algorithm}"),
        );
    }
    let mut ciphers = outcome
        .encryption_client_to_server()
        .iter()
        .chain(outcome.encryption_server_to_client());
    if let Some(cipher) = ciphers.clone().find(|cipher| {
        let lower = cipher.to_ascii_lowercase();
        lower.ends_with("-cbc")
    }) {
        push(
            findings,
            "ssh_cbc_cipher",
            "SSH CBC cipher",
            Severity::Medium,
            format!("KEXINIT advertises {cipher}"),
        );
    }
    if let Some(cipher) = ciphers.find(|cipher| {
        let lower = cipher.to_ascii_lowercase();
        lower.contains("3des")
            || lower.contains("arcfour")
            || lower.contains("blowfish")
            || lower.contains("cast128")
            || lower == "none"
    }) {
        push(
            findings,
            "ssh_weak_cipher",
            "Weak SSH cipher",
            Severity::Critical,
            format!("KEXINIT advertises {cipher}"),
        );
    }
    let mut macs = outcome
        .mac_client_to_server()
        .iter()
        .chain(outcome.mac_server_to_client());
    if let Some(mac) = macs.find(|mac| {
        let lower = mac.to_ascii_lowercase();
        lower.contains("hmac-md5")
            || lower.contains("hmac-sha1")
            || lower.contains("umac-64")
            || lower == "none"
    }) {
        push(
            findings,
            "ssh_weak_mac",
            "Weak SSH MAC",
            Severity::High,
            format!("KEXINIT advertises {mac}"),
        );
    }
}

/// Evaluates one successful DNS inventory.
#[inline]
#[allow(clippy::too_many_lines, clippy::if_not_else)] // Linear DNS finding checks.
#[must_use]
pub fn evaluate_dns(probe: &DnsProbeResult, policy: RiskPolicy, _current_year: u32) -> TargetRisk {
    let outcome = probe.outcome();
    let validation = outcome.validation();
    let mut findings = Vec::new();
    if validation.checked() {
        match validation.status() {
            DnssecStatus::Secure => push(
                &mut findings,
                "dnssec_secure",
                "DNSSEC chain validated locally",
                Severity::Info,
                format!("signer={}", validation.signer().unwrap_or("-")),
            ),
            DnssecStatus::Insecure => push(
                &mut findings,
                "dnssec_insecure",
                "DNSSEC chain is insecure",
                Severity::Medium,
                format!(
                    "signer={} detail={}",
                    validation.signer().unwrap_or("-"),
                    validation.detail()
                ),
            ),
            DnssecStatus::Bogus => push(
                &mut findings,
                "dnssec_bogus",
                "DNSSEC validation failed",
                Severity::Critical,
                validation.detail().to_owned(),
            ),
            DnssecStatus::Unsupported => push(
                &mut findings,
                "dnssec_unsupported",
                "DNSSEC algorithm unsupported",
                Severity::Low,
                validation.detail().to_owned(),
            ),
            DnssecStatus::Unchecked => push(
                &mut findings,
                "dnssec_unchecked",
                "DNSSEC answer unchecked",
                Severity::Info,
                validation.detail().to_owned(),
            ),
        }
    }
    if outcome.rcode() != 0 {
        push(
            &mut findings,
            "dns_rcode",
            "DNS error response",
            Severity::Medium,
            format!("rcode={}", outcome.rcode()),
        );
    }
    if outcome.truncated() {
        push(
            &mut findings,
            "dns_truncated",
            "DNS response truncated",
            Severity::Medium,
            "the TC bit remained set after transport fallback".to_owned(),
        );
    }
    if !outcome.authenticated_data() && validation.status() != DnssecStatus::Secure {
        push(
            &mut findings,
            "dns_ad_absent",
            "DNS authenticated-data bit absent",
            Severity::Low,
            "the resolver did not assert DNSSEC validation".to_owned(),
        );
    }
    let dnssec = outcome.dnssec();
    if !dnssec.present()
        && !matches!(
            validation.status(),
            DnssecStatus::Secure | DnssecStatus::Insecure
        )
    {
        push(
            &mut findings,
            "dns_dnssec_absent",
            "No DNSSEC records observed",
            Severity::Medium,
            "the response carried no RRSIG, DNSKEY, DS, or NSEC records".to_owned(),
        );
    } else {
        if !outcome.authenticated_data()
            && !matches!(
                validation.status(),
                DnssecStatus::Secure | DnssecStatus::Bogus
            )
        {
            push(
                &mut findings,
                "dns_unvalidated",
                "DNSSEC records without validation",
                Severity::Medium,
                "RRSIG/DNSKEY/DS records were returned but AD is clear".to_owned(),
            );
        }
        let weak = dnssec
            .algorithms()
            .iter()
            .any(|algorithm| matches!(algorithm, 1 | 3 | 5 | 6 | 7 | 12));
        if weak {
            let algorithms = dnssec
                .algorithms()
                .iter()
                .map(u8::to_string)
                .collect::<Vec<_>>()
                .join(",");
            push(
                &mut findings,
                "dns_weak_dnssec_algorithm",
                "Weak DNSSEC signature algorithm",
                Severity::High,
                format!("observed DNSSEC algorithms: {algorithms}"),
            );
        }
        push(
            &mut findings,
            "dns_dnssec_present",
            "DNSSEC records observed",
            Severity::Info,
            format!(
                "RRSIG={} DNSKEY={} DS={} NSEC={} NSEC3={}",
                dnssec.rrsig(),
                dnssec.dnskey(),
                dnssec.ds(),
                dnssec.nsec(),
                dnssec.nsec3()
            ),
        );
    }
    if outcome.caa_checked() {
        if outcome.caa().is_empty() {
            push(
                &mut findings,
                "dns_caa_absent",
                "No CAA records",
                Severity::Low,
                "certificate issuance is not restricted by CAA".to_owned(),
            );
        } else {
            push(
                &mut findings,
                "dns_caa_present",
                "CAA records present",
                Severity::Info,
                format!("{} CAA record(s)", outcome.caa().len()),
            );
        }
    }
    if !outcome.addresses().is_empty() {
        push(
            &mut findings,
            "dns_addresses",
            "DNS address records",
            Severity::Info,
            outcome.addresses().join(","),
        );
    }
    TargetRisk {
        findings,
        pqc_key_exchange: false,
        mosca_at_risk: false,
    }
    .finish(policy)
}

/// Evaluates one successful SSH inventory.
#[inline]
#[allow(clippy::too_many_lines)] // Linear SSH finding checks.
#[must_use]
pub fn evaluate_ssh(probe: &SshProbeResult, policy: RiskPolicy, current_year: u32) -> TargetRisk {
    let outcome = probe.outcome();
    let mut findings = Vec::new();

    push(
        &mut findings,
        "ssh_banner",
        "SSH server banner",
        Severity::Info,
        outcome.banner().to_owned(),
    );

    if let Some(kex) = outcome.kex_algorithm() {
        let lower = kex.to_ascii_lowercase();
        push(
            &mut findings,
            "ssh_selected_kex",
            "SSH key exchange completed",
            Severity::Info,
            format!("selected KEX algorithm {kex}"),
        );
        if lower.contains("mlkem") || lower.contains("sntrup") {
            push(
                &mut findings,
                "ssh_pqc_kex_used",
                "SSH PQC/hybrid key exchange completed",
                Severity::Info,
                format!("selected KEX algorithm {kex}"),
            );
        }
    }
    let pqc = outcome.has_pqc_kex();
    if pqc {
        push(
            &mut findings,
            "ssh_pqc_kex",
            "SSH PQC/hybrid key exchange",
            Severity::Info,
            "KEXINIT advertises a PQ/T hybrid or PQC algorithm".to_owned(),
        );
    } else {
        push(
            &mut findings,
            "ssh_classical_kex",
            "SSH classical key exchange",
            Severity::High,
            "KEXINIT advertises no PQC/hybrid algorithm".to_owned(),
        );
    }

    let host_keys = outcome.host_key_algorithms();
    if host_keys.iter().any(|algorithm| {
        let lower = algorithm.to_ascii_lowercase();
        lower.contains("ml-dsa") || lower.contains("slh-dsa")
    }) {
        push(
            &mut findings,
            "ssh_pqc_auth",
            "SSH PQC host key",
            Severity::Info,
            "KEXINIT advertises a PQC host-key algorithm".to_owned(),
        );
    } else if host_keys.iter().any(|algorithm| {
        let lower = algorithm.to_ascii_lowercase();
        lower.contains("ed25519")
            || lower.contains("rsa")
            || lower.contains("ecdsa")
            || lower.contains("ed448")
    }) {
        push(
            &mut findings,
            "ssh_quantum_vulnerable_auth",
            "SSH quantum-vulnerable host key",
            Severity::Medium,
            "KEXINIT advertises classical host-key algorithms".to_owned(),
        );
    }

    evaluate_ssh_algorithms(outcome, &mut findings);
    if let Some(host_key) = outcome.host_key() {
        push(
            &mut findings,
            "ssh_host_key",
            "SSH host key",
            Severity::Info,
            format!(
                "{} {} bits {} signature={}",
                host_key.algorithm(),
                host_key.key_bits(),
                host_key.fingerprint(),
                if host_key.signature_valid() {
                    "valid"
                } else {
                    "invalid"
                }
            ),
        );
        if !host_key.signature_valid() {
            push(
                &mut findings,
                "ssh_host_key_signature_invalid",
                "SSH host-key signature failed",
                Severity::Critical,
                "the server did not prove possession of its host key".to_owned(),
            );
        }
        if let Some(certificate) = host_key.certificate() {
            push(
                &mut findings,
                "ssh_host_certificate",
                "SSH host certificate",
                Severity::Info,
                format!(
                    "key_id={} serial={} ca={} ca_fingerprint={} principals={}",
                    certificate.key_id(),
                    certificate.serial(),
                    certificate.ca_key_type(),
                    certificate.ca_fingerprint(),
                    certificate.principals().len()
                ),
            );
            if !certificate.ca_signature_valid() {
                push(
                    &mut findings,
                    "ssh_host_certificate_ca_invalid",
                    "SSH host-certificate CA signature failed",
                    Severity::Critical,
                    "the certificate was not signed by its declared CA key".to_owned(),
                );
            }
            if certificate.cert_type() != 2 {
                push(
                    &mut findings,
                    "ssh_host_certificate_user_type",
                    "SSH host key is a user certificate",
                    Severity::Medium,
                    format!("certificate type {}", certificate.cert_type()),
                );
            }
            let now = u64::try_from(current_unix_seconds()).unwrap_or(0);
            if certificate.valid_before() != u64::MAX && now > certificate.valid_before() {
                push(
                    &mut findings,
                    "ssh_host_certificate_expired",
                    "SSH host certificate expired",
                    Severity::High,
                    format!("valid_before={}", certificate.valid_before()),
                );
            }
            if now < certificate.valid_after() {
                push(
                    &mut findings,
                    "ssh_host_certificate_not_yet_valid",
                    "SSH host certificate not yet valid",
                    Severity::High,
                    format!("valid_after={}", certificate.valid_after()),
                );
            }
            if !certificate.principals().is_empty() {
                let host = probe.target().host();
                let matches = certificate.principals().iter().any(|principal| {
                    principal.eq_ignore_ascii_case(host)
                        || principal.strip_prefix("*.").is_some_and(|suffix| {
                            host.to_ascii_lowercase()
                                .ends_with(&format!(".{}", suffix.to_ascii_lowercase()))
                        })
                });
                if !matches {
                    push(
                        &mut findings,
                        "ssh_host_certificate_principal_mismatch",
                        "SSH host certificate principal mismatch",
                        Severity::High,
                        format!("target host {host} is not listed in the certificate principals"),
                    );
                }
            }
        }
    }

    let mosca_at_risk = policy.mosca_at_risk(current_year);
    if mosca_at_risk && !pqc {
        push(
            &mut findings,
            "hndl_exposure",
            "Harvest-now-decrypt-later exposure",
            Severity::High,
            format!(
                "X={}+Y={} exceeds Z={} and SSH has no PQC key exchange",
                policy.data_shelf_life_years,
                policy.migration_years,
                policy.crqc_year.saturating_sub(current_year)
            ),
        );
    }

    TargetRisk {
        findings,
        pqc_key_exchange: pqc,
        mosca_at_risk,
    }
    .finish(policy)
}

/// Evaluates one successful `IKEv2` `SA_INIT` inventory.
#[inline]
#[allow(clippy::too_many_lines)] // One linear IKE finding walk.
#[must_use]
pub fn evaluate_ike(probe: &IkeProbeResult, policy: RiskPolicy, current_year: u32) -> TargetRisk {
    let outcome = probe.outcome();
    let mut findings = Vec::new();
    let selected = outcome.proposals().first().map_or_else(
        || "-".to_owned(),
        crate::net::ike::IkeProposal::algorithm_summary,
    );
    push(
        &mut findings,
        "ike_sa_init",
        if outcome.major_version() == 1 {
            "IKEv1 SA response"
        } else {
            "IKEv2 SA_INIT response"
        },
        Severity::Info,
        format!(
            "v{}.{} exchange={} proposals={} selected={selected} flags=0x{:02x}",
            outcome.major_version(),
            outcome.minor_version(),
            outcome.exchange(),
            outcome.proposals().len(),
            outcome.flags()
        ),
    );
    if outcome.auth_attempted() {
        if outcome.authenticated() {
            push(
                &mut findings,
                "ike_authenticated",
                "IKE responder authenticated",
                Severity::Info,
                format!(
                    "method={} responder_id={} child_proposals={}",
                    outcome.auth_method_name().unwrap_or("-"),
                    outcome.responder_id_display(),
                    outcome.child_proposals().len()
                ),
            );
        } else {
            push(
                &mut findings,
                "ike_auth_failed",
                "IKE responder authentication failed",
                Severity::High,
                outcome.auth_notify().map_or_else(
                    || "the IKE_AUTH exchange did not produce a verified AUTH payload".to_owned(),
                    |notify| format!("IKE_AUTH notify type {notify}"),
                ),
            );
        }
        for proposal in outcome.child_proposals() {
            push(
                &mut findings,
                "ike_child_sa",
                "IKE child SA",
                Severity::Info,
                format!(
                    "proto={} spi={} {}",
                    proposal.protocol(),
                    proposal.spi_display(),
                    proposal.algorithm_summary()
                ),
            );
        }
    }
    if outcome.major_version() == 2 && outcome.exchange() != EXCHANGE_IKE_SA_INIT {
        push(
            &mut findings,
            "ike_unexpected_exchange",
            "Unexpected IKE exchange",
            Severity::Medium,
            format!("exchange type {}", outcome.exchange()),
        );
    }
    if let Some(notify) = outcome.notify() {
        match notify {
            NOTIFY_COOKIE => push(
                &mut findings,
                "ike_cookie",
                "IKEv2 cookie challenge",
                Severity::Info,
                "the responder requires a cookie retry".to_owned(),
            ),
            NOTIFY_NO_PROPOSAL_CHOSEN => push(
                &mut findings,
                "ike_no_proposal",
                "No IKEv2 proposal selected",
                Severity::High,
                "the responder returned NO_PROPOSAL_CHOSEN".to_owned(),
            ),
            NOTIFY_INVALID_KE_PAYLOAD => push(
                &mut findings,
                "ike_invalid_ke",
                "IKEv2 unsupported Diffie-Hellman group",
                Severity::High,
                outcome.invalid_ke_group().map_or_else(
                    || "the responder returned INVALID_KE_PAYLOAD".to_owned(),
                    |group| format!("the responder requires DH group {group}"),
                ),
            ),
            notify if notify < 16_384 => push(
                &mut findings,
                "ike_notify",
                "IKEv2 error notify",
                Severity::Medium,
                format!("notify type {notify}"),
            ),
            notify => push(
                &mut findings,
                "ike_notify",
                "IKEv2 notify payload",
                Severity::Info,
                format!("notify type {notify}"),
            ),
        }
    }
    if outcome.proposals().is_empty()
        && !matches!(
            outcome.notify(),
            Some(NOTIFY_COOKIE | NOTIFY_NO_PROPOSAL_CHOSEN | NOTIFY_INVALID_KE_PAYLOAD)
        )
    {
        push(
            &mut findings,
            "ike_no_proposal",
            "No IKEv2 proposal selected",
            Severity::High,
            "the responder returned no SA proposal".to_owned(),
        );
    }

    let mut encryption = Vec::new();
    let mut prf = Vec::new();
    let mut integrity = Vec::new();
    let mut dh = Vec::new();
    for proposal in outcome
        .proposals()
        .iter()
        .chain(outcome.child_proposals().iter())
    {
        encryption.extend(proposal.encryption());
        prf.extend(proposal.prf());
        integrity.extend(proposal.integrity());
        dh.extend(proposal.diffie_hellman());
    }

    if let Some(id) = encryption
        .iter()
        .find(|id| matches!(id, 1..=8 | 11))
        .copied()
    {
        push(
            &mut findings,
            "ike_weak_encryption",
            "Weak IKE encryption",
            Severity::High,
            format!("proposal selects encryption transform {id}"),
        );
    }
    if !encryption.is_empty() && !encryption.iter().any(|id| matches!(id, 12..=20 | 28)) {
        push(
            &mut findings,
            "ike_no_aead",
            "IKE without AEAD",
            Severity::Low,
            "the selected proposal has no AES-GCM, CCM, or ChaCha20-Poly1305 transform".to_owned(),
        );
    }
    if let Some(id) = prf.iter().find(|id| matches!(id, 1 | 2)).copied() {
        push(
            &mut findings,
            "ike_weak_prf",
            "Weak IKE pseudo-random function",
            Severity::High,
            format!("proposal selects PRF transform {id}"),
        );
    }
    if let Some(id) = integrity.iter().find(|id| matches!(id, 0..=4)).copied() {
        push(
            &mut findings,
            "ike_weak_integrity",
            "Weak IKE integrity algorithm",
            Severity::High,
            format!("proposal selects integrity transform {id}"),
        );
    }
    if let Some(id) = dh.iter().find(|id| matches!(id, 1 | 2 | 5)).copied() {
        push(
            &mut findings,
            "ike_weak_dh",
            "Weak IKE Diffie-Hellman group",
            Severity::High,
            format!("proposal selects DH group {id}"),
        );
    }
    if !outcome.proposals().is_empty() && dh.is_empty() {
        push(
            &mut findings,
            "ike_missing_dh",
            "IKE proposal without DH",
            Severity::Medium,
            "the selected proposal has no Diffie-Hellman transform".to_owned(),
        );
    }

    let pqc = false;
    push(
        &mut findings,
        "ike_pqc_absent",
        "IKE classical key exchange",
        Severity::High,
        "the negotiated IKE key exchange is not post-quantum".to_owned(),
    );
    let mosca_at_risk = policy.mosca_at_risk(current_year);
    if mosca_at_risk {
        push(
            &mut findings,
            "hndl_exposure",
            "Harvest-now-decrypt-later exposure",
            Severity::High,
            format!(
                "X={}+Y={} exceeds Z={} and IKEv2 has no PQC key exchange",
                policy.data_shelf_life_years,
                policy.migration_years,
                policy.crqc_year.saturating_sub(current_year)
            ),
        );
    }

    TargetRisk {
        findings,
        pqc_key_exchange: pqc,
        mosca_at_risk,
    }
    .finish(policy)
}

/// Evaluates one successful `DTLS` handshake inventory.
#[inline]
#[allow(clippy::too_many_lines)] // One linear DTLS finding walk.
#[must_use]
pub fn evaluate_dtls(probe: &DtlsProbeResult, policy: RiskPolicy, current_year: u32) -> TargetRisk {
    let outcome = probe.outcome();
    let version = outcome.version();
    let cipher = outcome.cipher_suite();
    let certificates = outcome.certificates();
    let alpn = outcome.alpn().unwrap_or("-");
    let mut findings = Vec::new();
    push(
        &mut findings,
        "dtls_hello",
        "DTLS handshake inventory",
        Severity::Info,
        format!(
            "version=0x{version:04x} cipher=0x{cipher:04x} certs={} alpn={alpn} cookie={} ske={} ems={} finished={}",
            certificates.len(),
            outcome.cookie_challenged(),
            outcome.server_key_exchange(),
            outcome.extended_master_secret(),
            outcome.finished_verified()
        ),
    );
    if probe.trusted() == Some(false) {
        push(
            &mut findings,
            "dtls_untrusted",
            "DTLS certificate chain is untrusted",
            Severity::High,
            "the chain or hostname did not satisfy the configured trust policy".to_owned(),
        );
    } else if probe.trusted() == Some(true) {
        push(
            &mut findings,
            "dtls_trusted",
            "DTLS certificate chain is trusted",
            Severity::Info,
            "chain, constraints, and hostname matched the configured trust policy".to_owned(),
        );
    }
    if outcome.finished_verified() {
        push(
            &mut findings,
            "dtls_finished_verified",
            "DTLS server Finished verified",
            Severity::Info,
            "the server proved possession of the handshake key schedule".to_owned(),
        );
    } else if outcome.server_hello_done() {
        push(
            &mut findings,
            "dtls_finished_unverified",
            "DTLS server Finished not verified",
            Severity::High,
            "the probe captured the server flight without completing authentication".to_owned(),
        );
    }
    if let Some(alert) = outcome.alert() {
        push(
            &mut findings,
            "dtls_alert",
            "DTLS alert",
            Severity::High,
            format!(
                "level={} description={}",
                alert.level(),
                alert.description()
            ),
        );
    }
    if version == 0 {
        push(
            &mut findings,
            "dtls_no_server_hello",
            "No DTLS ServerHello",
            Severity::High,
            "the responder did not complete a handshake inventory".to_owned(),
        );
        return TargetRisk {
            findings,
            pqc_key_exchange: false,
            mosca_at_risk: policy.mosca_at_risk(current_year),
        }
        .finish(policy);
    }
    if is_dtls_1_0(version) {
        push(
            &mut findings,
            "dtls_legacy_version",
            "Legacy DTLS version",
            Severity::High,
            "DTLS 1.0 was selected".to_owned(),
        );
    } else if is_dtls_1_3(version) {
        push(
            &mut findings,
            "dtls13",
            "DTLS 1.3",
            Severity::Info,
            "DTLS 1.3 was selected".to_owned(),
        );
    } else if !is_dtls_1_2(version) {
        push(
            &mut findings,
            "dtls_unexpected_version",
            "Unexpected DTLS version",
            Severity::Medium,
            format!("version 0x{version:04x}"),
        );
    }
    if cipher == 0x000a {
        push(
            &mut findings,
            "dtls_3des",
            "DTLS 3DES cipher",
            Severity::High,
            "the server selected a 3DES cipher suite".to_owned(),
        );
    }
    if matches!(cipher, 0x009c | 0x009d | 0x002f | 0x0035) {
        push(
            &mut findings,
            "dtls_static_rsa",
            "DTLS static-RSA cipher",
            Severity::Medium,
            format!("selected cipher suite 0x{cipher:04x}"),
        );
    }
    if matches!(cipher, 0xc009 | 0xc00a | 0xc013 | 0xc014) {
        push(
            &mut findings,
            "dtls_cbc_sha1",
            "DTLS CBC cipher with SHA-1 MAC",
            Severity::Medium,
            format!("selected cipher suite 0x{cipher:04x}"),
        );
    } else if matches!(cipher, 0xc027 | 0xc028 | 0x003c | 0x003d) {
        push(
            &mut findings,
            "dtls_cbc",
            "DTLS CBC cipher",
            Severity::Low,
            format!("selected cipher suite 0x{cipher:04x}"),
        );
    }
    if certificates.is_empty() && outcome.alert().is_none() {
        push(
            &mut findings,
            "dtls_no_certificate",
            "DTLS without a certificate",
            Severity::High,
            "the handshake returned no certificate chain".to_owned(),
        );
    }
    if let Some(certificate) = certificates.first() {
        push(
            &mut findings,
            "dtls_certificate",
            "DTLS certificate",
            Severity::Info,
            format!(
                "cn={} key={} bits={} signature={}",
                certificate.subject_cn().unwrap_or("-"),
                certificate.spki_algorithm().unwrap_or("-"),
                certificate
                    .spki_key_bits()
                    .map_or_else(|| "-".to_owned(), |bits| bits.to_string()),
                certificate.signature_algorithm().unwrap_or("-")
            ),
        );
        if certificate.signature_valid() == Some(false) {
            push(
                &mut findings,
                "dtls_leaf_signature_invalid",
                "DTLS leaf certificate signature failed",
                Severity::Critical,
                "the leaf certificate is not signed by the supplied issuer".to_owned(),
            );
        }
        if certificate
            .spki_algorithm()
            .is_some_and(|algorithm| algorithm.contains("RSA") || algorithm.contains("EC"))
        {
            push(
                &mut findings,
                "dtls_quantum_vulnerable_auth",
                "DTLS quantum-vulnerable authentication",
                Severity::Medium,
                "the certificate uses a classical signature key".to_owned(),
            );
        }
    }
    if outcome.server_key_exchange() {
        match outcome.server_key_exchange_valid() {
            Some(true) => push(
                &mut findings,
                "dtls_ske_signature",
                "DTLS ServerKeyExchange signature verified",
                Severity::Info,
                "the server proved possession of its certificate key".to_owned(),
            ),
            Some(false) => push(
                &mut findings,
                "dtls_ske_signature_invalid",
                "DTLS ServerKeyExchange signature failed",
                Severity::Critical,
                "the server did not prove possession of its certificate key".to_owned(),
            ),
            None => push(
                &mut findings,
                "dtls_ske_unchecked",
                "DTLS ServerKeyExchange signature unchecked",
                Severity::Low,
                "the signature scheme or key-exchange parameters are unsupported".to_owned(),
            ),
        }
    }
    push(
        &mut findings,
        "dtls_classical_kex",
        "DTLS classical key exchange",
        Severity::High,
        "the DTLS key exchange is not post-quantum".to_owned(),
    );
    let mosca_at_risk = policy.mosca_at_risk(current_year);
    if mosca_at_risk {
        push(
            &mut findings,
            "hndl_exposure",
            "Harvest-now-decrypt-later exposure",
            Severity::High,
            format!(
                "X={}+Y={} exceeds Z={} and DTLS has no PQC key exchange",
                policy.data_shelf_life_years,
                policy.migration_years,
                policy.crqc_year.saturating_sub(current_year)
            ),
        );
    }
    TargetRisk {
        findings,
        pqc_key_exchange: false,
        mosca_at_risk,
    }
    .finish(policy)
}

/// Evaluates one successful application service inventory.
#[inline]
#[must_use]
pub fn evaluate_service(
    probe: &ServiceProbeResult,
    policy: RiskPolicy,
    current_year: u32,
) -> TargetRisk {
    let outcome = probe.outcome();
    let mut findings = Vec::new();
    push(
        &mut findings,
        "service_inventory",
        "Application service inventory",
        Severity::Info,
        format!(
            "service={} transport={} {}",
            outcome.service(),
            outcome.transport().as_str(),
            outcome.summary()
        ),
    );
    if outcome.transport() == ServiceTransport::Tcp {
        push(
            &mut findings,
            "service_plaintext",
            "Application service is not protected by TLS",
            Severity::Medium,
            format!(
                "{} on {} was probed over plaintext TCP",
                outcome.service(),
                probe.address()
            ),
        );
    }
    if !outcome.accepted() {
        push(
            &mut findings,
            "service_rejected",
            "Application service rejected the anonymous handshake",
            Severity::Medium,
            format!(
                "{} response code {}",
                outcome.service(),
                outcome.code().unwrap_or(0)
            ),
        );
    }
    match outcome.details() {
        ServiceDetails::Mqtt(mqtt) if mqtt.protocol_level() < 4 => push(
            &mut findings,
            "service_legacy_protocol",
            "Legacy application protocol version",
            Severity::Medium,
            format!("MQTT protocol level {}", mqtt.protocol_level()),
        ),
        ServiceDetails::Stomp(stomp) if stomp.version().is_some_and(|version| version != "1.2") => {
            push(
                &mut findings,
                "service_legacy_protocol",
                "Legacy application protocol version",
                Severity::Medium,
                format!("STOMP version {}", stomp.version().unwrap_or("-")),
            );
        }
        ServiceDetails::Kafka(kafka) if !kafka.has_api_versions() => push(
            &mut findings,
            "service_kafka_api_versions",
            "Kafka broker does not advertise ApiVersions",
            Severity::Medium,
            "the broker omitted api_key 18 from its version ranges".to_owned(),
        ),
        ServiceDetails::Nats(nats) => {
            if nats.info().auth_required() {
                push(
                    &mut findings,
                    "service_auth_required",
                    "Application service requires authentication",
                    Severity::Info,
                    "the NATS INFO advertised auth_required".to_owned(),
                );
            }
            if nats.info().tls_required() && outcome.transport() == ServiceTransport::Tcp {
                push(
                    &mut findings,
                    "service_tls_required",
                    "Application service requires TLS",
                    Severity::High,
                    "the NATS INFO advertised tls_required on a plaintext probe".to_owned(),
                );
            }
        }
        _ => {}
    }
    TargetRisk {
        findings,
        pqc_key_exchange: false,
        mosca_at_risk: policy.mosca_at_risk(current_year),
    }
    .finish(policy)
}

/// Evaluates one successful `QUIC` version-negotiation inventory.
#[inline]
#[allow(clippy::too_many_lines)] // One linear QUIC finding walk.
#[must_use]
pub fn evaluate_quic(probe: &QuicProbeResult, policy: RiskPolicy, current_year: u32) -> TargetRisk {
    let outcome = probe.outcome();
    let mut findings = Vec::new();
    let versions = outcome
        .versions()
        .iter()
        .map(|version| format!("{} (0x{version:08x})", version_name(*version)))
        .collect::<Vec<_>>()
        .join(",");
    push(
        &mut findings,
        "quic_versions",
        "QUIC version negotiation",
        Severity::Info,
        format!("versions={versions}"),
    );
    if outcome.has_v1() {
        push(
            &mut findings,
            "quic_v1",
            "QUIC version 1",
            Severity::Info,
            "the responder advertises QUIC v1".to_owned(),
        );
    }
    if outcome.has_v2() {
        push(
            &mut findings,
            "quic_v2",
            "QUIC version 2",
            Severity::Info,
            "the responder advertises QUIC v2".to_owned(),
        );
    }
    if let Some(handshake) = outcome.handshake() {
        push(
            &mut findings,
            "quic_server_hello",
            "QUIC ServerHello captured",
            Severity::Info,
            format!(
                "tls=0x{:04x} cipher=0x{:04x} certs={} alpn={}",
                handshake.tls_version(),
                handshake.cipher_suite(),
                handshake.certificates().len(),
                handshake.alpn().unwrap_or("-")
            ),
        );
        if let Some(ech) = handshake.ech() {
            match ech.status() {
                EchStatus::Accepted => push(
                    &mut findings,
                    "quic_ech_accepted",
                    "QUIC Encrypted ClientHello accepted",
                    Severity::Info,
                    format!(
                        "public_name={} config_id={} retries={}",
                        ech.public_name().unwrap_or("-"),
                        ech.config_id()
                            .map_or_else(|| "-".to_owned(), |id| id.to_string()),
                        ech.retries()
                    ),
                ),
                EchStatus::Rejected => push(
                    &mut findings,
                    "quic_ech_rejected",
                    "QUIC Encrypted ClientHello rejected",
                    Severity::Medium,
                    format!(
                        "the handshake used the outer ClientHello; public_name={} retry_configs={} retries={}",
                        ech.public_name().unwrap_or("-"),
                        ech.retry_configs(),
                        ech.retries()
                    ),
                ),
                EchStatus::NotConfigured => push(
                    &mut findings,
                    "quic_ech_not_configured",
                    "No QUIC ECH configuration published",
                    Severity::Info,
                    ech.detail().to_owned(),
                ),
                EchStatus::Unsupported => push(
                    &mut findings,
                    "quic_ech_unsupported",
                    "QUIC ECH configuration unsupported",
                    Severity::Medium,
                    ech.detail().to_owned(),
                ),
                EchStatus::Error => push(
                    &mut findings,
                    "quic_ech_error",
                    "QUIC ECH lookup failed",
                    Severity::Medium,
                    ech.detail().to_owned(),
                ),
            }
        }
        if let Some(group) = handshake.key_exchange_group() {
            match group {
                0x11eb..=0x11ed => push(
                    &mut findings,
                    "quic_hybrid_kex",
                    "QUIC hybrid key exchange",
                    Severity::Info,
                    format!("selected TLS group 0x{group:04x}"),
                ),
                0x0200..=0x0202 => push(
                    &mut findings,
                    "quic_pqc_kex",
                    "QUIC PQC key exchange",
                    Severity::Info,
                    format!("selected TLS group 0x{group:04x}"),
                ),
                0x001d | 0x0017 | 0x0018 | 0x0019 => push(
                    &mut findings,
                    "quic_classical_kex",
                    "QUIC classical key exchange",
                    Severity::High,
                    format!("selected TLS group 0x{group:04x}"),
                ),
                _ => {}
            }
        }
        if let Some(leaf) = handshake.certificates().first() {
            push(
                &mut findings,
                "quic_certificate",
                "QUIC server certificate",
                Severity::Info,
                format!(
                    "cn={} key={} bits={} scts={}",
                    leaf.subject_cn().unwrap_or("-"),
                    leaf.spki_algorithm().unwrap_or("-"),
                    leaf.spki_key_bits()
                        .map_or_else(|| "-".to_owned(), |bits| bits.to_string()),
                    leaf.sct_count()
                ),
            );
            if leaf
                .spki_algorithm()
                .is_some_and(|algorithm| algorithm.contains("RSA") || algorithm.contains("EC"))
            {
                push(
                    &mut findings,
                    "quic_quantum_vulnerable_auth",
                    "QUIC quantum-vulnerable authentication",
                    Severity::Medium,
                    "the certificate uses a classical signature key".to_owned(),
                );
            }
        } else {
            push(
                &mut findings,
                "quic_no_certificate",
                "QUIC without a certificate",
                Severity::Medium,
                "the handshake returned no certificate chain".to_owned(),
            );
        }
        if handshake.certificate_verified() {
            push(
                &mut findings,
                "quic_certificate_verified",
                "QUIC certificate verified",
                Severity::Info,
                "CertificateVerify signature matched the server transcript".to_owned(),
            );
        } else if !handshake.certificates().is_empty() {
            push(
                &mut findings,
                "quic_certificate_verify_failed",
                "QUIC CertificateVerify failed",
                Severity::Critical,
                "the server did not prove possession of its certificate key".to_owned(),
            );
        }
        if !handshake.finished_verified() {
            push(
                &mut findings,
                "quic_finished_failed",
                "QUIC Finished verification failed",
                Severity::High,
                "the server handshake MAC did not verify".to_owned(),
            );
        } else if handshake.handshake_complete() {
            push(
                &mut findings,
                "quic_handshake_complete",
                "QUIC handshake completed",
                Severity::Info,
                "the client Finished was sent after verifying the server".to_owned(),
            );
        }
    }
    if let Some(http3) = probe.http3() {
        push(
            &mut findings,
            "h3_response",
            "HTTP/3 response",
            Severity::Info,
            format!(
                "status={} bytes={} headers={} complete={} settings={}",
                http3.status(),
                http3.body_bytes(),
                http3.headers().len(),
                http3.complete(),
                http3.server_settings()
            ),
        );
        if !http3.complete() {
            push(
                &mut findings,
                "h3_incomplete",
                "HTTP/3 response incomplete",
                Severity::High,
                "the response stream ended without FIN".to_owned(),
            );
        }
        if http3.header("strict-transport-security").is_some() {
            push(
                &mut findings,
                "h3_hsts",
                "HTTP/3 HSTS header",
                Severity::Info,
                "strict-transport-security is present".to_owned(),
            );
        } else {
            push(
                &mut findings,
                "h3_hsts_missing",
                "HTTP/3 HSTS header missing",
                Severity::Low,
                "the response does not advertise strict-transport-security".to_owned(),
            );
        }
    }
    if let Some(trusted) = probe.trusted() {
        if trusted {
            push(
                &mut findings,
                "quic_trusted_chain",
                "QUIC certificate chain trusted",
                Severity::Info,
                "the chain reached a configured trust anchor".to_owned(),
            );
        } else {
            push(
                &mut findings,
                "quic_untrusted_chain",
                "QUIC certificate chain is not trusted",
                Severity::High,
                "the chain did not reach a configured trust anchor".to_owned(),
            );
        }
    }
    if let Some(summary) = probe.crl_fetch() {
        push(
            &mut findings,
            "quic_crl_fetch",
            "QUIC CRL fetch",
            Severity::Info,
            format!(
                "{}/{} CRL(s) fetched, {} failed, {} skipped",
                summary.fetched(),
                summary.attempted(),
                summary.failed(),
                summary.skipped()
            ),
        );
    }
    if let Some(summary) = probe.ocsp_fetch() {
        push(
            &mut findings,
            "quic_ocsp_fetch",
            "QUIC OCSP fetch",
            Severity::Info,
            format!(
                "{}/{} OCSP response(s) fetched, {} failed, {} skipped",
                summary.fetched(),
                summary.attempted(),
                summary.failed(),
                summary.skipped()
            ),
        );
    }
    if let Some(ocsp) = probe.ocsp_active() {
        match ocsp.status() {
            crate::probe::OcspStatus::Revoked => push(
                &mut findings,
                "quic_ocsp_revoked",
                "QUIC OCSP status revoked",
                Severity::Critical,
                "the OCSP responder reports revoked".to_owned(),
            ),
            crate::probe::OcspStatus::Unknown => push(
                &mut findings,
                "quic_ocsp_unknown",
                "QUIC OCSP status unknown",
                Severity::Medium,
                "the OCSP responder does not know the certificate".to_owned(),
            ),
            crate::probe::OcspStatus::Error(status) => push(
                &mut findings,
                "quic_ocsp_error",
                "QUIC OCSP error",
                Severity::Low,
                format!("OCSP response status {status}"),
            ),
            crate::probe::OcspStatus::Good => push(
                &mut findings,
                "quic_ocsp_good",
                "QUIC OCSP status good",
                Severity::Info,
                "the OCSP responder reports good".to_owned(),
            ),
        }
    }
    if let Some(revocation) = probe.revocation() {
        match revocation {
            RevocationStatus::Revoked => push(
                &mut findings,
                "quic_revoked",
                "QUIC certificate is revoked",
                Severity::Critical,
                "a configured CRL lists a chain certificate as revoked".to_owned(),
            ),
            RevocationStatus::Good => push(
                &mut findings,
                "quic_revocation_good",
                "QUIC chain is not revoked",
                Severity::Info,
                "configured CRLs did not list the chain".to_owned(),
            ),
            RevocationStatus::Expired => push(
                &mut findings,
                "quic_revocation_expired",
                "QUIC CRL is expired",
                Severity::Medium,
                "applicable CRLs are outside their validity window".to_owned(),
            ),
            RevocationStatus::Unchecked | RevocationStatus::NotConfigured => {}
        }
    }
    if let Some((verified, total)) = probe.ct_verification() {
        if verified == total {
            push(
                &mut findings,
                "quic_sct_verified",
                "QUIC SCT signatures verified",
                Severity::Info,
                format!("{verified}/{total} SCT(s) verified against configured logs"),
            );
        } else if verified > 0 {
            push(
                &mut findings,
                "quic_sct_partial",
                "QUIC SCT signatures partially verified",
                Severity::Low,
                format!("{verified}/{total} SCT(s) verified; unconfigured or unknown logs remain"),
            );
        } else {
            push(
                &mut findings,
                "quic_sct_invalid",
                "QUIC SCT signature verification failed",
                Severity::High,
                format!("{verified}/{total} SCT(s) verified against configured logs"),
            );
        }
    }
    if let Some(inclusion) = probe.ct_inclusion() {
        if inclusion.verified() {
            push(
                &mut findings,
                "quic_ct_inclusion",
                "QUIC CT inclusion proof verified",
                Severity::Info,
                "the SCT Merkle proof matched the signed tree head".to_owned(),
            );
        } else {
            push(
                &mut findings,
                "quic_ct_inclusion_failed",
                "QUIC CT inclusion proof failed",
                Severity::High,
                inclusion.detail().to_owned(),
            );
        }
    }
    if probe.hostname_valid() == Some(false) {
        push(
            &mut findings,
            "quic_hostname_mismatch",
            "QUIC certificate does not cover the target",
            Severity::High,
            format!("no certificate name matches {}", probe.target().host()),
        );
    }
    if !outcome.has_v1() && !outcome.has_v2() {
        push(
            &mut findings,
            "quic_no_standard_version",
            "QUIC without v1/v2",
            Severity::Medium,
            "the responder advertises only draft or unknown QUIC versions".to_owned(),
        );
    }
    let pqc_key_exchange = outcome
        .handshake()
        .is_some_and(crate::net::quic::QuicHandshakeSummary::has_pqc_key_exchange);
    let mosca_at_risk = policy.mosca_at_risk(current_year) && !pqc_key_exchange;
    if mosca_at_risk {
        push(
            &mut findings,
            "hndl_exposure",
            "Harvest-now-decrypt-later exposure",
            Severity::High,
            format!(
                "X={}+Y={} exceeds Z={} and QUIC has no PQC key exchange",
                policy.data_shelf_life_years,
                policy.migration_years,
                policy.crqc_year.saturating_sub(current_year)
            ),
        );
    }
    TargetRisk {
        findings,
        pqc_key_exchange,
        mosca_at_risk,
    }
    .finish(policy)
}

/// Evaluates one certification request's key and self-signature.
#[inline]
#[must_use]
pub fn evaluate_csr(
    spki: &SpkiSummary,
    signature_algorithm: Option<&str>,
    signature_valid: Option<bool>,
) -> TargetRisk {
    let mut findings = Vec::new();
    if signature_valid == Some(false) {
        push(
            &mut findings,
            "csr_signature_invalid",
            "Certification request signature does not verify",
            Severity::High,
            "the CSR self-signature failed verification".to_owned(),
        );
    } else if signature_valid.is_none() {
        push(
            &mut findings,
            "csr_signature_unchecked",
            "Certification request signature not verified",
            Severity::Low,
            "the CSR signature algorithm or key encoding is unsupported".to_owned(),
        );
    }
    if let Some(algorithm) = signature_algorithm {
        let lower = algorithm.to_ascii_lowercase();
        if lower.contains("md5") || lower.contains("sha1") || lower.contains("sha-1") {
            push(
                &mut findings,
                "csr_weak_signature",
                "Weak CSR signature algorithm",
                Severity::High,
                format!("signature algorithm {algorithm}"),
            );
        }
    }
    if let Some(algorithm) = spki.algorithm() {
        if algorithm.starts_with("rsa") {
            if let Some(bits) = spki.key_bits() {
                if bits < 2_048 {
                    push(
                        &mut findings,
                        "csr_small_rsa_key",
                        "Small RSA key in certification request",
                        Severity::High,
                        format!("{bits}-bit RSA public key"),
                    );
                }
            }
            if let Some(exponent) = spki.rsa_exponent() {
                if exponent <= 3 {
                    push(
                        &mut findings,
                        "csr_small_rsa_exponent",
                        "Small RSA exponent in certification request",
                        Severity::Medium,
                        format!("RSA public exponent {exponent}"),
                    );
                }
            }
        }
        if algorithm.starts_with("ML-DSA") || algorithm.starts_with("SLH-DSA") {
            push(
                &mut findings,
                "csr_pqc_key",
                "PQC key in certification request",
                Severity::Info,
                format!("subject key algorithm {algorithm}"),
            );
        }
    }
    TargetRisk {
        findings,
        pqc_key_exchange: false,
        mosca_at_risk: false,
    }
}

/// Evaluates one standalone public key.
#[inline]
#[must_use]
pub fn evaluate_public_key(spki: &SpkiSummary) -> TargetRisk {
    let mut findings = Vec::new();
    if let Some(algorithm) = spki.algorithm() {
        if algorithm.starts_with("rsa") {
            if let Some(bits) = spki.key_bits() {
                if bits < 2_048 {
                    push(
                        &mut findings,
                        "public_key_small_rsa",
                        "Small RSA public key",
                        Severity::High,
                        format!("{bits}-bit RSA public key"),
                    );
                }
            }
            if let Some(exponent) = spki.rsa_exponent() {
                if exponent <= 3 {
                    push(
                        &mut findings,
                        "public_key_small_rsa_exponent",
                        "Small RSA public exponent",
                        Severity::Medium,
                        format!("RSA public exponent {exponent}"),
                    );
                }
            }
        }
        if algorithm == "id-ecPublicKey" && spki.curve().is_none() {
            push(
                &mut findings,
                "public_key_unknown_curve",
                "Unrecognized elliptic curve",
                Severity::Medium,
                "the EC public key uses an unsupported or unnamed curve".to_owned(),
            );
        }
        if algorithm.starts_with("ML-DSA") || algorithm.starts_with("SLH-DSA") {
            push(
                &mut findings,
                "public_key_pqc",
                "PQC public key",
                Severity::Info,
                format!("public key algorithm {algorithm}"),
            );
        }
    } else {
        push(
            &mut findings,
            "public_key_unknown_algorithm",
            "Unrecognized public-key algorithm",
            Severity::Medium,
            "the SubjectPublicKeyInfo algorithm is not in the known OID table".to_owned(),
        );
    }
    TargetRisk {
        findings,
        pqc_key_exchange: false,
        mosca_at_risk: false,
    }
}

/// Evaluates one captured TLS session without claiming live-handshake context.
///
/// Certificate findings reuse the offline chain rules. Protocol findings are
/// limited to the version and cipher suite that were actually present in the
/// capture; unknown or encrypted parameters are not guessed.
#[inline]
#[must_use]
pub fn evaluate_captured_tls(
    certificates: &[CertificateSummary],
    version: Option<u16>,
    cipher_suite: Option<u16>,
    policy: RiskPolicy,
    current_year: u32,
    required_policies: &[Vec<u8>],
) -> TargetRisk {
    let mut risk =
        evaluate_local_certificates(certificates, policy, current_year, required_policies);
    if let Some(version) = version {
        match version {
            0x0300 => push(
                &mut risk.findings,
                "capture_ssl3",
                "Captured SSL 3.0 session",
                Severity::Critical,
                "the capture contains an SSL 3.0 record-layer version".to_owned(),
            ),
            0x0301 => push(
                &mut risk.findings,
                "capture_tls10",
                "Captured TLS 1.0 session",
                Severity::High,
                "the capture contains a TLS 1.0 ServerHello".to_owned(),
            ),
            0x0302 => push(
                &mut risk.findings,
                "capture_tls11",
                "Captured TLS 1.1 session",
                Severity::Medium,
                "the capture contains a TLS 1.1 ServerHello".to_owned(),
            ),
            _ => {}
        }
    }
    if let Some(cipher) = cipher_suite {
        if STATIC_RSA_CIPHERS.contains(&cipher) {
            push(
                &mut risk.findings,
                "capture_static_rsa",
                "Captured static RSA key exchange",
                Severity::High,
                format!("cipher suite 0x{cipher:04x} has no forward secrecy"),
            );
        }
        if CBC_SHA1_CIPHERS.contains(&cipher) {
            push(
                &mut risk.findings,
                "capture_cbc_sha1",
                "Captured CBC cipher with SHA-1 MAC",
                Severity::Medium,
                format!("cipher suite 0x{cipher:04x} uses CBC with SHA-1"),
            );
        }
        if RC4_CIPHERS.contains(&cipher) {
            push(
                &mut risk.findings,
                "capture_rc4",
                "Captured RC4 cipher suite",
                Severity::Critical,
                format!("cipher suite 0x{cipher:04x} uses RC4"),
            );
        }
        if TRIPLE_DES_CIPHERS.contains(&cipher) {
            push(
                &mut risk.findings,
                "capture_3des",
                "Captured 3DES cipher suite",
                Severity::High,
                format!("cipher suite 0x{cipher:04x} uses 3DES"),
            );
        }
    }
    risk
}

/// Evaluates one local certificate chain without network context.
#[inline]
#[must_use]
pub fn evaluate_local_certificates(
    certificates: &[CertificateSummary],
    policy: RiskPolicy,
    _current_year: u32,
    required_policies: &[Vec<u8>],
) -> TargetRisk {
    let mut findings = Vec::new();
    evaluate_certificates(None, certificates, &mut findings);
    let policy_evaluation = crate::policy::evaluate(certificates, required_policies);
    evaluate_policies(certificates, &policy_evaluation, &mut findings);
    evaluate_chain(certificates, &mut findings);
    evaluate_name_constraints(certificates, &mut findings);
    evaluate_certificate_transparency(certificates, &mut findings);
    if let Some(leaf) = certificates.first() {
        evaluate_revocation_endpoints(leaf, &mut findings);
        push(
            &mut findings,
            "local_certificate",
            "Local certificate artifact",
            Severity::Info,
            format!(
                "cn={} issuer={}",
                leaf.subject_cn().unwrap_or("-"),
                leaf.issuer_cn().unwrap_or("-")
            ),
        );
    }
    TargetRisk {
        findings,
        pqc_key_exchange: false,
        mosca_at_risk: false,
    }
    .finish(policy)
}

#[cfg(test)]
mod tests {
    #![allow(
        clippy::arithmetic_side_effects,
        clippy::float_arithmetic,
        clippy::panic,
        clippy::unwrap_used
    )]

    use super::{
        RiskPolicy, Severity, TargetRisk, current_year, dns_name_matches, evaluate_captured_tls,
        path_length_exceeded,
    };
    use crate::pki::{dns_within_constraint, ip_within_constraint};

    #[test]
    fn offline_untrusted_chain_produces_high_finding() {
        let risk = TargetRisk {
            findings: Vec::new(),
            pqc_key_exchange: false,
            mosca_at_risk: false,
        }
        .with_trust(Some(false));
        assert!(risk.findings().iter().any(|finding| {
            finding.code() == "untrusted_chain" && finding.severity() == Severity::High
        }));
    }

    #[test]
    fn offline_revocation_produces_critical_finding() {
        let risk = TargetRisk {
            findings: Vec::new(),
            pqc_key_exchange: false,
            mosca_at_risk: false,
        }
        .with_revocation(crate::revocation::RevocationStatus::Revoked);
        assert!(risk.findings().iter().any(|finding| {
            finding.code() == "certificate_revoked" && finding.severity() == Severity::Critical
        }));
    }

    #[test]
    fn compares_severity_thresholds() {
        assert!(Severity::Critical.meets(Severity::High));
        assert!(Severity::High.meets(Severity::High));
        assert!(!Severity::Medium.meets(Severity::High));
        assert!(Severity::Info.meets(Severity::Info));
    }

    #[test]
    fn matches_dns_name_constraints() {
        assert!(dns_within_constraint("example.com", "example.com"));
        assert!(dns_within_constraint("a.example.com", "example.com"));
        assert!(dns_within_constraint("A.Example.COM", ".example.com"));
        assert!(!dns_within_constraint("example.com", ".example.com"));
        assert!(!dns_within_constraint("badexample.com", "example.com"));
        assert!(!dns_within_constraint("example.net", "example.com"));
        assert!(!dns_within_constraint("a.example.com", "other.com"));
    }

    #[test]
    fn matches_ip_name_constraints() {
        let v4 = [192, 0, 2, 0, 255, 255, 255, 0];
        assert!(ip_within_constraint(&[192, 0, 2, 5], &v4));
        assert!(!ip_within_constraint(&[192, 0, 3, 5], &v4));
        assert!(!ip_within_constraint(&[192, 0, 2], &v4));

        let v6 = [
            0x20, 0x01, 0x0d, 0xb8, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0xff, 0xff, 0xff, 0xff,
            0xff, 0xff, 0xff, 0xff, 0, 0, 0, 0, 0, 0, 0, 0,
        ];
        let address = [0x20, 0x01, 0x0d, 0xb8, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 1];
        assert!(ip_within_constraint(&address, &v6));
    }

    #[test]
    fn enforces_path_length_constraints() {
        assert!(!path_length_exceeded(0, 0));
        assert!(path_length_exceeded(0, 1));
        assert!(!path_length_exceeded(1, 1));
        assert!(path_length_exceeded(1, 2));
        assert!(path_length_exceeded(0, usize::MAX));
    }

    #[test]
    fn matches_exact_and_wildcard_dns_names() {
        assert!(dns_name_matches("example.com", "example.com"));
        assert!(dns_name_matches("Example.COM", "example.com"));
        assert!(dns_name_matches("example.com.", "example.com"));
        assert!(dns_name_matches("*.example.com", "www.example.com"));
        assert!(!dns_name_matches("*.example.com", "a.b.example.com"));
        assert!(!dns_name_matches("*.example.com", "example.com"));
        assert!(!dns_name_matches("*.com", "example.com"));
        assert!(!dns_name_matches("*.example.com", ".example.com"));
        assert!(!dns_name_matches("example.com", "www.example.com"));
    }

    #[test]
    fn captured_tls_version_and_cipher_add_protocol_findings() {
        let risk = evaluate_captured_tls(
            &[],
            Some(0x0301),
            Some(0x002f),
            RiskPolicy::default(),
            2026,
            &[],
        );
        let codes: Vec<&str> = risk.findings().iter().map(super::Finding::code).collect();
        assert!(codes.contains(&"capture_tls10"));
        assert!(codes.contains(&"capture_static_rsa"));
    }

    #[test]
    fn captured_legacy_ciphers_are_classified_by_name() {
        let risk = evaluate_captured_tls(
            &[],
            Some(0x0302),
            Some(0x0004),
            RiskPolicy::default(),
            2026,
            &[],
        );
        assert!(
            risk.findings()
                .iter()
                .map(super::Finding::code)
                .any(|code| code == "capture_rc4")
        );

        let risk = evaluate_captured_tls(
            &[],
            Some(0x0302),
            Some(0x0018),
            RiskPolicy::default(),
            2026,
            &[],
        );
        let codes = risk.findings().iter().map(super::Finding::code);
        assert!(codes.clone().any(|code| code == "capture_3des"));
        assert!(!codes.clone().any(|code| code == "capture_rc4"));
    }

    #[test]
    fn mosca_inequality_uses_explicit_assumptions() {
        let policy = RiskPolicy::new(10, 5, 2035);

        assert!(policy.mosca_at_risk(2026));
        assert!(!RiskPolicy::new(1, 1, 2035).mosca_at_risk(2026));
    }

    #[test]
    fn current_year_is_plausible() {
        let year = current_year();
        assert!((2024..=2100).contains(&year));
    }
}
