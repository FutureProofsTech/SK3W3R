//! Versioned standards policy-pack mappings.
//!
//! Packs map existing risk finding codes (and the PQC key-exchange observation)
//! to published cryptographic requirements. They are mapping aids, not
//! certification or complete conformance claims.

use std::fmt::Write as _;

use crate::report::json::{JsonValue, render as render_json};
use crate::risk::{Finding, RiskPolicy, Severity, TargetRisk};

/// One standards requirement mapped to risk codes.
#[derive(Debug, Clone, Copy)]
#[non_exhaustive]
pub struct Rule {
    /// Stable standard-finding code.
    pub code: &'static str,
    /// Short title.
    pub title: &'static str,
    /// Published control/clause reference.
    pub control: &'static str,
    /// Severity of the mapped finding.
    pub severity: Severity,
    /// Risk finding codes that satisfy the requirement gap.
    pub triggers: &'static [&'static str],
    /// Whether the rule requires an observed PQC key exchange.
    pub pqc_gap: bool,
}

/// One versioned standards pack.
#[derive(Debug, Clone, Copy)]
#[non_exhaustive]
pub struct Pack {
    /// Stable pack identifier.
    pub id: &'static str,
    /// Human-readable pack name.
    pub name: &'static str,
    /// Pack version or revision.
    pub version: &'static str,
    /// Publisher or standards body.
    pub publisher: &'static str,
    /// Mapped rules.
    pub rules: &'static [Rule],
}

const TLS_LEGACY: &[&str] = &[
    "legacy_tls",
    "capture_ssl3",
    "capture_tls10",
    "capture_tls11",
    "dtls_legacy_version",
];
const WEAK_CIPHERS: &[&str] = &[
    "3des",
    "capture_3des",
    "capture_rc4",
    "dtls_3des",
    "cbc_sha1",
    "capture_cbc_sha1",
    "dtls_cbc_sha1",
    "ssh_weak_cipher",
    "ssh_weak_mac",
    "ike_weak_encryption",
    "ike_weak_integrity",
];
const WEAK_SIGNATURES: &[&str] = &[
    "weak_signature_hash",
    "certificate_signature_invalid",
    "csr_weak_signature",
    "ske_signature_invalid",
    "dtls_ske_signature_invalid",
];
const SMALL_KEYS: &[&str] = &[
    "small_rsa_key",
    "small_rsa_exponent",
    "public_key_small_rsa",
    "public_key_small_rsa_exponent",
    "csr_small_rsa_key",
    "csr_small_rsa_exponent",
    "weak_dh_group",
    "group1",
    "ike_weak_dh",
];
const NO_PFS: &[&str] = &["static_rsa", "dtls_static_rsa"];
const TRUST_GAPS: &[&str] = &[
    "untrusted_chain",
    "certificate_expired",
    "certificate_not_yet_valid",
    "hostname_mismatch",
    "self_signed_leaf",
    "quic_untrusted_chain",
    "dtls_untrusted",
];
const REVOCATION_GAPS: &[&str] = &[
    "certificate_revoked",
    "crl_expired",
    "revocation_unchecked",
    "ocsp_revoked",
    "ocsp_active_revoked",
    "quic_revoked",
];
const PQC_AUTH_GAPS: &[&str] = &[
    "quantum_vulnerable_auth",
    "dtls_quantum_vulnerable_auth",
    "ssh_quantum_vulnerable_auth",
    "quic_quantum_vulnerable_auth",
    "ike_pqc_absent",
];

const NIST_800_52_RULES: &[Rule] = &[
    Rule {
        code: "standard_nist_sp_800_52r2_tls_version",
        title: "NIST SP 800-52r2 TLS version",
        control: "SP 800-52r2 §3.1 (TLS version)",
        severity: Severity::High,
        triggers: TLS_LEGACY,
        pqc_gap: false,
    },
    Rule {
        code: "standard_nist_sp_800_52r2_cipher_suite",
        title: "NIST SP 800-52r2 cipher suite",
        control: "SP 800-52r2 §3.3 (cipher suites)",
        severity: Severity::High,
        triggers: WEAK_CIPHERS,
        pqc_gap: false,
    },
    Rule {
        code: "standard_nist_sp_800_52r2_signature",
        title: "NIST SP 800-52r2 signature algorithms",
        control: "SP 800-52r2 §3.2 (certificate signatures)",
        severity: Severity::High,
        triggers: WEAK_SIGNATURES,
        pqc_gap: false,
    },
    Rule {
        code: "standard_nist_sp_800_52r2_key_size",
        title: "NIST SP 800-52r2 key sizes",
        control: "SP 800-52r2 §3.3.1 (key sizes)",
        severity: Severity::High,
        triggers: SMALL_KEYS,
        pqc_gap: false,
    },
    Rule {
        code: "standard_nist_sp_800_52r2_certificate",
        title: "NIST SP 800-52r2 server certificate",
        control: "SP 800-52r2 §3.2 (server certificate)",
        severity: Severity::High,
        triggers: TRUST_GAPS,
        pqc_gap: false,
    },
    Rule {
        code: "standard_nist_sp_800_52r2_revocation",
        title: "NIST SP 800-52r2 revocation",
        control: "SP 800-52r2 §3.2.1 (revocation)",
        severity: Severity::High,
        triggers: REVOCATION_GAPS,
        pqc_gap: false,
    },
];

const NIST_800_131_RULES: &[Rule] = &[
    Rule {
        code: "standard_nist_sp_800_131a_sha1",
        title: "NIST SP 800-131A SHA-1 signatures",
        control: "SP 800-131A Rev.2 §5 (digital signatures)",
        severity: Severity::High,
        triggers: WEAK_SIGNATURES,
        pqc_gap: false,
    },
    Rule {
        code: "standard_nist_sp_800_131a_rsa",
        title: "NIST SP 800-131A RSA key sizes",
        control: "SP 800-131A Rev.2 §5.6 (RSA)",
        severity: Severity::High,
        triggers: SMALL_KEYS,
        pqc_gap: false,
    },
    Rule {
        code: "standard_nist_sp_800_131a_des",
        title: "NIST SP 800-131A 3DES",
        control: "SP 800-131A Rev.2 §5.4 (block ciphers)",
        severity: Severity::High,
        triggers: &["3des", "capture_3des", "dtls_3des"],
        pqc_gap: false,
    },
    Rule {
        code: "standard_nist_sp_800_131a_tls",
        title: "NIST SP 800-131A TLS version",
        control: "SP 800-131A Rev.2 §5.5 (TLS)",
        severity: Severity::High,
        triggers: TLS_LEGACY,
        pqc_gap: false,
    },
];

const CNSA_RULES: &[Rule] = &[
    Rule {
        code: "standard_cnsa_2_tls13",
        title: "CNSA 2.0 TLS 1.3",
        control: "CNSA 2.0 §4.1 (TLS)",
        severity: Severity::High,
        triggers: TLS_LEGACY,
        pqc_gap: false,
    },
    Rule {
        code: "standard_cnsa_2_pqc_kex",
        title: "CNSA 2.0 PQC key establishment",
        control: "CNSA 2.0 §4.2 (ML-KEM)",
        severity: Severity::Medium,
        triggers: &[],
        pqc_gap: true,
    },
    Rule {
        code: "standard_cnsa_2_pqc_auth",
        title: "CNSA 2.0 PQC authentication",
        control: "CNSA 2.0 §4.3 (ML-DSA)",
        severity: Severity::Medium,
        triggers: PQC_AUTH_GAPS,
        pqc_gap: false,
    },
    Rule {
        code: "standard_cnsa_2_symmetric",
        title: "CNSA 2.0 symmetric suite",
        control: "CNSA 2.0 §4.4 (AES-256/SHA-384)",
        severity: Severity::High,
        triggers: WEAK_CIPHERS,
        pqc_gap: false,
    },
];

const BSI_RULES: &[Rule] = &[
    Rule {
        code: "standard_bsi_tr_02102_tls",
        title: "BSI TR-02102 TLS version",
        control: "TR-02102-2 §3.3 (TLS version)",
        severity: Severity::High,
        triggers: TLS_LEGACY,
        pqc_gap: false,
    },
    Rule {
        code: "standard_bsi_tr_02102_cipher",
        title: "BSI TR-02102 cipher suite",
        control: "TR-02102-2 §3.4 (cipher suites)",
        severity: Severity::High,
        triggers: WEAK_CIPHERS,
        pqc_gap: false,
    },
    Rule {
        code: "standard_bsi_tr_02102_pfs",
        title: "BSI TR-02102 forward secrecy",
        control: "TR-02102-2 §3.4.2 (forward secrecy)",
        severity: Severity::High,
        triggers: NO_PFS,
        pqc_gap: false,
    },
    Rule {
        code: "standard_bsi_tr_02102_signature",
        title: "BSI TR-02102 signature algorithms",
        control: "TR-02102-1 §6.2 (signatures)",
        severity: Severity::High,
        triggers: WEAK_SIGNATURES,
        pqc_gap: false,
    },
    Rule {
        code: "standard_bsi_tr_02102_key",
        title: "BSI TR-02102 key sizes",
        control: "TR-02102-1 §6.1 (key sizes)",
        severity: Severity::High,
        triggers: SMALL_KEYS,
        pqc_gap: false,
    },
];

const ANSSI_RULES: &[Rule] = &[
    Rule {
        code: "standard_anssi_tls_version",
        title: "ANSSI TLS version",
        control: "ANSSI TLS guide §3.1 (protocol versions)",
        severity: Severity::High,
        triggers: TLS_LEGACY,
        pqc_gap: false,
    },
    Rule {
        code: "standard_anssi_cipher",
        title: "ANSSI cipher suite",
        control: "ANSSI TLS guide §3.2 (cipher suites)",
        severity: Severity::High,
        triggers: WEAK_CIPHERS,
        pqc_gap: false,
    },
    Rule {
        code: "standard_anssi_pfs",
        title: "ANSSI forward secrecy",
        control: "ANSSI TLS guide §3.2.1 (forward secrecy)",
        severity: Severity::High,
        triggers: NO_PFS,
        pqc_gap: false,
    },
    Rule {
        code: "standard_anssi_signature",
        title: "ANSSI certificate signatures",
        control: "ANSSI TLS guide §3.3 (certificates)",
        severity: Severity::High,
        triggers: WEAK_SIGNATURES,
        pqc_gap: false,
    },
    Rule {
        code: "standard_anssi_key",
        title: "ANSSI key sizes",
        control: "ANSSI TLS guide §3.3.1 (key sizes)",
        severity: Severity::High,
        triggers: SMALL_KEYS,
        pqc_gap: false,
    },
];

const ENISA_RULES: &[Rule] = &[
    Rule {
        code: "standard_enisa_tls_version",
        title: "ENISA TLS version",
        control: "ENISA cryptographic guidelines §4.1 (TLS)",
        severity: Severity::High,
        triggers: TLS_LEGACY,
        pqc_gap: false,
    },
    Rule {
        code: "standard_enisa_cipher",
        title: "ENISA cipher suite",
        control: "ENISA cryptographic guidelines §4.2 (ciphers)",
        severity: Severity::High,
        triggers: WEAK_CIPHERS,
        pqc_gap: false,
    },
    Rule {
        code: "standard_enisa_signature",
        title: "ENISA signature algorithms",
        control: "ENISA cryptographic guidelines §4.3 (signatures)",
        severity: Severity::High,
        triggers: WEAK_SIGNATURES,
        pqc_gap: false,
    },
    Rule {
        code: "standard_enisa_key",
        title: "ENISA key sizes",
        control: "ENISA cryptographic guidelines §4.4 (key sizes)",
        severity: Severity::High,
        triggers: SMALL_KEYS,
        pqc_gap: false,
    },
];

const PCI_RULES: &[Rule] = &[
    Rule {
        code: "standard_pci_dss_4_strong_crypto",
        title: "PCI DSS 4.0 strong cryptography",
        control: "PCI DSS 4.0 Requirement 4.2.1",
        severity: Severity::High,
        triggers: &[
            "legacy_tls",
            "capture_ssl3",
            "capture_tls10",
            "capture_tls11",
            "3des",
            "capture_3des",
            "capture_rc4",
            "weak_signature_hash",
            "static_rsa",
        ],
        pqc_gap: false,
    },
    Rule {
        code: "standard_pci_dss_4_trusted_certificate",
        title: "PCI DSS 4.0 trusted certificates",
        control: "PCI DSS 4.0 Requirement 4.2.1.1",
        severity: Severity::High,
        triggers: TRUST_GAPS,
        pqc_gap: false,
    },
    Rule {
        code: "standard_pci_dss_4_revocation",
        title: "PCI DSS 4.0 certificate revocation",
        control: "PCI DSS 4.0 Requirement 4.2.1.1 (revocation)",
        severity: Severity::High,
        triggers: REVOCATION_GAPS,
        pqc_gap: false,
    },
];

const ISO_RULES: &[Rule] = &[
    Rule {
        code: "standard_iso_sc27_key_management",
        title: "ISO/IEC SC 27 key management",
        control: "ISO/IEC 11770 (key management)",
        severity: Severity::High,
        triggers: SMALL_KEYS,
        pqc_gap: false,
    },
    Rule {
        code: "standard_iso_sc27_signatures",
        title: "ISO/IEC SC 27 digital signatures",
        control: "ISO/IEC 14888-3 (digital signatures)",
        severity: Severity::High,
        triggers: WEAK_SIGNATURES,
        pqc_gap: false,
    },
    Rule {
        code: "standard_iso_sc27_crypto_modules",
        title: "ISO/IEC SC 27 cryptographic modules",
        control: "ISO/IEC 19790 (cryptographic modules)",
        severity: Severity::High,
        triggers: WEAK_CIPHERS,
        pqc_gap: false,
    },
    Rule {
        code: "standard_iso_sc27_cryptography_controls",
        title: "ISO/IEC SC 27 cryptography controls",
        control: "ISO/IEC 27001:2022 A.8.24 (use of cryptography)",
        severity: Severity::High,
        triggers: TRUST_GAPS,
        pqc_gap: false,
    },
];

const HEALTHCARE_RULES: &[Rule] = &[
    Rule {
        code: "standard_healthcare_transmission_security",
        title: "Healthcare transmission security",
        control: "HIPAA §164.312(e)(2)(ii) (transmission security)",
        severity: Severity::High,
        triggers: &[
            "legacy_tls",
            "capture_ssl3",
            "capture_tls10",
            "capture_tls11",
            "3des",
            "capture_3des",
            "capture_rc4",
            "static_rsa",
        ],
        pqc_gap: false,
    },
    Rule {
        code: "standard_healthcare_encryption",
        title: "Healthcare encryption at rest/in transit",
        control: "HIPAA §164.312(a)(2)(iv) (encryption and decryption)",
        severity: Severity::High,
        triggers: WEAK_SIGNATURES,
        pqc_gap: false,
    },
    Rule {
        code: "standard_healthcare_identity",
        title: "Healthcare entity authentication",
        control: "HIPAA §164.312(d) (person or entity authentication)",
        severity: Severity::High,
        triggers: TRUST_GAPS,
        pqc_gap: false,
    },
];

const FINANCE_RULES: &[Rule] = &[
    Rule {
        code: "standard_finance_transmission",
        title: "Finance transmission cryptography",
        control: "PCI DSS 4.0 Requirement 4.2 + FFIEC TLS guidance",
        severity: Severity::High,
        triggers: &[
            "legacy_tls",
            "capture_ssl3",
            "capture_tls10",
            "capture_tls11",
            "3des",
            "capture_3des",
            "capture_rc4",
            "weak_signature_hash",
        ],
        pqc_gap: false,
    },
    Rule {
        code: "standard_finance_identity",
        title: "Finance entity authentication",
        control: "FFIEC authentication guidance (certificate trust)",
        severity: Severity::High,
        triggers: TRUST_GAPS,
        pqc_gap: false,
    },
];

const INDUSTRIAL_RULES: &[Rule] = &[
    Rule {
        code: "standard_industrial_confidentiality",
        title: "Industrial control confidentiality",
        control: "IEC 62443-3-3 SR 4.1 (confidentiality)",
        severity: Severity::High,
        triggers: &[
            "legacy_tls",
            "capture_ssl3",
            "capture_tls10",
            "capture_tls11",
            "3des",
            "capture_3des",
            "capture_rc4",
        ],
        pqc_gap: false,
    },
    Rule {
        code: "standard_industrial_integrity",
        title: "Industrial control integrity",
        control: "IEC 62443-3-3 SR 3.1 (communication integrity)",
        severity: Severity::High,
        triggers: WEAK_SIGNATURES,
        pqc_gap: false,
    },
    Rule {
        code: "standard_industrial_key",
        title: "Industrial control key strength",
        control: "NIST SP 800-82 Rev.3 §6.2.3 (cryptographic protection)",
        severity: Severity::High,
        triggers: SMALL_KEYS,
        pqc_gap: false,
    },
];

/// All embedded standards packs, in stable order.
pub const PACKS: &[Pack] = &[
    Pack {
        id: "nist-sp-800-52r2",
        name: "NIST SP 800-52 Rev. 2",
        version: "Rev. 2",
        publisher: "NIST",
        rules: NIST_800_52_RULES,
    },
    Pack {
        id: "nist-sp-800-131a",
        name: "NIST SP 800-131A",
        version: "Rev. 2",
        publisher: "NIST",
        rules: NIST_800_131_RULES,
    },
    Pack {
        id: "cnsa-2.0",
        name: "CNSA 2.0",
        version: "2.0",
        publisher: "NSA",
        rules: CNSA_RULES,
    },
    Pack {
        id: "bsi-tr-02102",
        name: "BSI TR-02102",
        version: "2026-01",
        publisher: "BSI",
        rules: BSI_RULES,
    },
    Pack {
        id: "anssi",
        name: "ANSSI TLS recommendations",
        version: "2024",
        publisher: "ANSSI",
        rules: ANSSI_RULES,
    },
    Pack {
        id: "enisa",
        name: "ENISA cryptographic guidelines",
        version: "2024",
        publisher: "ENISA",
        rules: ENISA_RULES,
    },
    Pack {
        id: "pci-dss-4.0",
        name: "PCI DSS 4.0",
        version: "4.0.1",
        publisher: "PCI SSC",
        rules: PCI_RULES,
    },
    Pack {
        id: "iso-sc27",
        name: "ISO/IEC SC 27 mappings",
        version: "2022",
        publisher: "ISO/IEC JTC 1/SC 27",
        rules: ISO_RULES,
    },
    Pack {
        id: "healthcare",
        name: "Healthcare vertical",
        version: "2026",
        publisher: "SK3W3R",
        rules: HEALTHCARE_RULES,
    },
    Pack {
        id: "finance",
        name: "Finance vertical",
        version: "2026",
        publisher: "SK3W3R",
        rules: FINANCE_RULES,
    },
    Pack {
        id: "industrial",
        name: "Industrial vertical",
        version: "2026",
        publisher: "SK3W3R",
        rules: INDUSTRIAL_RULES,
    },
];

/// Returns the bit for a pack identifier.
#[inline]
#[must_use]
pub fn pack_bit(id: &str) -> Option<u16> {
    PACKS
        .iter()
        .position(|pack| pack.id == id)
        .and_then(|index| u16::try_from(index).ok())
        .and_then(|index| 1_u16.checked_shl(u32::from(index)))
}

/// Applies selected packs to a risk result.
#[inline]
pub fn apply(risk: &mut TargetRisk, policy: RiskPolicy) {
    let mask = policy.standards_mask();
    for (index, pack) in PACKS.iter().enumerate() {
        let Some(bit) = u16::try_from(index)
            .ok()
            .and_then(|index| 1_u16.checked_shl(u32::from(index)))
        else {
            continue;
        };
        if mask & bit == 0 {
            continue;
        }
        apply_pack(risk, pack);
    }
}

fn apply_pack(risk: &mut TargetRisk, pack: &Pack) {
    for rule in pack.rules {
        let evidence = if rule.pqc_gap {
            if risk.pqc_key_exchange() {
                None
            } else {
                Some("no PQC key exchange observed".to_owned())
            }
        } else {
            risk.findings()
                .iter()
                .find(|finding| rule.triggers.contains(&finding.code()))
                .map(|finding| format!("{}: {}", finding.code(), finding.detail()))
        };
        if let Some(evidence) = evidence {
            add_standard_finding(risk, pack, rule, &evidence);
        }
    }
}

fn add_standard_finding(risk: &mut TargetRisk, pack: &Pack, rule: &Rule, evidence: &str) {
    let detail = format!(
        "{} {} ({}): {}; evidence: {}",
        pack.name, pack.version, pack.publisher, rule.control, evidence
    );
    risk.add_finding(Finding::new(rule.code, rule.title, rule.severity, detail));
}

/// Renders the standards registry as text or JSON.
#[inline]
#[must_use]
pub fn render_registry(json: bool) -> String {
    if json {
        let packs = PACKS
            .iter()
            .map(|pack| {
                JsonValue::Object(vec![
                    ("id".to_owned(), JsonValue::String(pack.id.to_owned())),
                    ("name".to_owned(), JsonValue::String(pack.name.to_owned())),
                    (
                        "version".to_owned(),
                        JsonValue::String(pack.version.to_owned()),
                    ),
                    (
                        "publisher".to_owned(),
                        JsonValue::String(pack.publisher.to_owned()),
                    ),
                    (
                        "rules".to_owned(),
                        JsonValue::Number(u64::try_from(pack.rules.len()).unwrap_or(u64::MAX)),
                    ),
                ])
            })
            .collect();
        return render_json(&JsonValue::Array(packs));
    }
    let mut output = String::new();
    for pack in PACKS {
        let _ = writeln!(
            output,
            "{} version={} publisher={} rules={} name={}",
            pack.id,
            pack.version,
            pack.publisher,
            pack.rules.len(),
            pack.name
        );
    }
    output
}

#[cfg(test)]
mod tests {
    #![allow(clippy::expect_used, clippy::panic, clippy::unwrap_used)]

    use super::{PACKS, apply, pack_bit, render_registry};
    use crate::risk::{Finding, RiskPolicy, Severity, TargetRisk};

    fn risk_with(codes: &[(&'static str, Severity)], pqc: bool) -> TargetRisk {
        let findings = codes
            .iter()
            .map(|(code, severity)| Finding::new(code, "test", *severity, format!("{code} detail")))
            .collect();
        TargetRisk::test_fixture(findings, pqc)
    }

    #[test]
    fn every_pack_maps_weak_findings_and_skips_clean_input() {
        for (index, pack) in PACKS.iter().enumerate() {
            let bit = 1_u16 << index;
            let policy = RiskPolicy::default().with_standards(bit);
            let mut weak = risk_with(
                &[
                    ("legacy_tls", Severity::High),
                    ("3des", Severity::High),
                    ("weak_signature_hash", Severity::High),
                    ("small_rsa_key", Severity::High),
                    ("untrusted_chain", Severity::High),
                ],
                false,
            );
            apply(&mut weak, policy);
            assert!(
                weak.findings()
                    .iter()
                    .any(|finding| finding.code().starts_with("standard_")),
                "pack {} did not map weak findings",
                pack.id
            );
            let mut clean = risk_with(&[("alpn", Severity::Info)], true);
            apply(&mut clean, policy);
            assert!(
                clean
                    .findings()
                    .iter()
                    .all(|finding| !finding.code().starts_with("standard_")),
                "pack {} mapped a clean input",
                pack.id
            );
        }
    }

    #[test]
    fn cnsa_requires_pqc_key_exchange() {
        let policy = RiskPolicy::default().with_standards(pack_bit("cnsa-2.0").unwrap());
        let mut classical = risk_with(&[], false);
        apply(&mut classical, policy);
        assert!(
            classical
                .findings()
                .iter()
                .any(|finding| finding.code() == "standard_cnsa_2_pqc_kex")
        );
        let mut pqc = risk_with(&[], true);
        apply(&mut pqc, policy);
        assert!(
            !pqc.findings()
                .iter()
                .any(|finding| finding.code() == "standard_cnsa_2_pqc_kex")
        );
    }

    #[test]
    fn registry_lists_every_pack() {
        let text = render_registry(false);
        for pack in PACKS {
            assert!(text.contains(pack.id));
        }
        assert!(render_registry(true).starts_with('['));
    }
}
