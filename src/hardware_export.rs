//! Bounded HSM/PKCS#11 and smart-card/PKCS#15 text-export inventory.
//!
//! The importer reads operator-provided text listings. It never opens a PKCS#11
//! module, talks to a card, or retrieves private-key material.

use crate::risk::Severity;

/// Maximum export size.
pub const MAX_HARDWARE_FILE_BYTES: usize = 64 * 1024 * 1024;
/// Maximum objects retained.
pub const MAX_HARDWARE_OBJECTS: usize = 10_000;
/// Maximum unique labels retained.
pub const MAX_HARDWARE_LABELS: usize = 1_024;

/// Hardware export failure.
#[derive(Debug)]
#[non_exhaustive]
pub enum HardwareError {
    /// The text is not UTF-8 or has no recognized object.
    Invalid,
    /// A cap was exceeded.
    LimitExceeded(&'static str),
}

impl std::fmt::Display for HardwareError {
    #[inline]
    fn fmt(&self, formatter: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        match self {
            Self::Invalid => formatter.write_str("invalid hardware export"),
            Self::LimitExceeded(what) => write!(formatter, "{what} limit exceeded"),
        }
    }
}

impl std::error::Error for HardwareError {}

/// Detected export format.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
#[non_exhaustive]
pub enum HardwareFormat {
    /// PKCS#11/HSM listing.
    Hsm,
    /// PKCS#15/smart-card listing.
    SmartCard,
    /// Recognized objects but no format marker.
    Generic,
}

impl HardwareFormat {
    /// Returns the stable name.
    #[inline]
    #[must_use]
    pub const fn as_str(self) -> &'static str {
        match self {
            Self::Hsm => "hsm",
            Self::SmartCard => "smartcard",
            Self::Generic => "generic",
        }
    }
}

/// Object kind.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
#[non_exhaustive]
pub enum HardwareObjectKind {
    /// Private key.
    PrivateKey,
    /// Public key.
    PublicKey,
    /// Secret/symmetric key.
    SecretKey,
    /// Certificate.
    Certificate,
    /// Other object.
    Other,
}

impl HardwareObjectKind {
    /// Returns the stable name.
    #[inline]
    #[must_use]
    pub const fn as_str(self) -> &'static str {
        match self {
            Self::PrivateKey => "private-key",
            Self::PublicKey => "public-key",
            Self::SecretKey => "secret-key",
            Self::Certificate => "certificate",
            Self::Other => "other",
        }
    }
}

/// One hardware object summary.
#[derive(Debug, Clone, PartialEq, Eq)]
#[non_exhaustive]
pub struct HardwareObject {
    kind: HardwareObjectKind,
    label: Option<String>,
    key_bits: Option<usize>,
}

impl HardwareObject {
    /// Returns the kind.
    #[inline]
    #[must_use]
    pub const fn kind(&self) -> HardwareObjectKind {
        self.kind
    }

    /// Returns the label.
    #[inline]
    #[must_use]
    pub fn label(&self) -> Option<&str> {
        self.label.as_deref()
    }

    /// Returns the key size.
    #[inline]
    #[must_use]
    pub const fn key_bits(&self) -> Option<usize> {
        self.key_bits
    }
}

/// One hardware-export finding.
#[derive(Debug, Clone, PartialEq, Eq)]
#[non_exhaustive]
pub struct HardwareFinding {
    code: &'static str,
    title: &'static str,
    severity: Severity,
    detail: String,
}

impl HardwareFinding {
    /// Returns the stable code.
    #[inline]
    #[must_use]
    pub const fn code(&self) -> &'static str {
        self.code
    }

    /// Returns the title.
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

    /// Returns the detail.
    #[inline]
    #[must_use]
    pub fn detail(&self) -> &str {
        &self.detail
    }
}

/// Parsed hardware export.
#[derive(Debug)]
#[non_exhaustive]
pub struct HardwareAudit {
    format: HardwareFormat,
    objects: Vec<HardwareObject>,
    tokens: usize,
    labels: Vec<String>,
    findings: Vec<HardwareFinding>,
    warnings: Vec<String>,
}

impl HardwareAudit {
    /// Returns the format.
    #[inline]
    #[must_use]
    pub const fn format(&self) -> HardwareFormat {
        self.format
    }

    /// Returns object summaries.
    #[inline]
    #[must_use]
    pub fn objects(&self) -> &[HardwareObject] {
        &self.objects
    }

    /// Returns token/slot count.
    #[inline]
    #[must_use]
    pub const fn tokens(&self) -> usize {
        self.tokens
    }

    /// Returns unique labels.
    #[inline]
    #[must_use]
    pub fn labels(&self) -> &[String] {
        &self.labels
    }

    /// Returns findings.
    #[inline]
    #[must_use]
    pub fn findings(&self) -> &[HardwareFinding] {
        &self.findings
    }

    /// Returns warnings.
    #[inline]
    #[must_use]
    pub fn warnings(&self) -> &[String] {
        &self.warnings
    }

    /// Returns the private-key object count.
    #[inline]
    #[must_use]
    pub fn private_keys(&self) -> usize {
        self.objects
            .iter()
            .filter(|object| object.kind == HardwareObjectKind::PrivateKey)
            .count()
    }

    /// Returns the certificate object count.
    #[inline]
    #[must_use]
    pub fn certificates(&self) -> usize {
        self.objects
            .iter()
            .filter(|object| object.kind == HardwareObjectKind::Certificate)
            .count()
    }
}

/// Parses one HSM/PKCS#11 or smart-card/PKCS#15 text export.
///
/// # Errors
///
/// Returns [`HardwareError`] for non-UTF-8 input, no recognized objects, or cap
/// violations.
#[inline]
#[allow(clippy::too_many_lines)] // Line-oriented listing parser.
#[must_use = "the result must be handled"]
pub fn audit_hardware_export(data: &[u8]) -> Result<HardwareAudit, HardwareError> {
    if data.len() > MAX_HARDWARE_FILE_BYTES {
        return Err(HardwareError::LimitExceeded("hardware export"));
    }
    let text = std::str::from_utf8(data).map_err(|_error| HardwareError::Invalid)?;
    let lower = text.to_ascii_lowercase();
    let format = if lower.contains("pkcs#15") || lower.contains("pkcs15") {
        HardwareFormat::SmartCard
    } else if lower.contains("available slots")
        || lower.contains("pkcs#11")
        || lower.contains("token label")
    {
        HardwareFormat::Hsm
    } else {
        HardwareFormat::Generic
    };
    let mut audit = HardwareAudit {
        format,
        objects: Vec::new(),
        tokens: 0,
        labels: Vec::new(),
        findings: Vec::new(),
        warnings: Vec::new(),
    };
    let mut current: Option<HardwareObject> = None;
    for (index, raw) in text.lines().enumerate() {
        if index >= 2_000_000 {
            return Err(HardwareError::LimitExceeded("hardware line"));
        }
        let line = raw.trim();
        if line.is_empty() || line.starts_with('#') || line.starts_with("//") {
            continue;
        }
        if line.starts_with("Slot ") || line.to_ascii_lowercase().starts_with("token label") {
            audit.tokens = audit.tokens.saturating_add(1);
        }
        if let Some(kind) = object_kind(line) {
            if let Some(object) = current.take() {
                push_object(&mut audit, object)?;
            }
            current = Some(HardwareObject {
                kind,
                label: label_from_line(line),
                key_bits: key_bits_from_line(line),
            });
            continue;
        }
        if let Some(object) = current.as_mut() {
            if object.label.is_none() {
                if let Some(label) = label_value(line) {
                    object.label = Some(label);
                }
            }
            if object.key_bits.is_none() {
                object.key_bits = key_bits_from_line(line);
            }
        }
    }
    if let Some(object) = current {
        push_object(&mut audit, object)?;
    }
    if audit.objects.is_empty() {
        return Err(HardwareError::Invalid);
    }
    if audit.private_keys() > 0 {
        audit.findings.push(finding(
            "hardware_private_key_objects",
            "Hardware export contains private-key objects",
            Severity::Medium,
            format!(
                "{} private-key object(s) present; key material is not read",
                audit.private_keys()
            ),
        ));
    }
    if audit.objects.iter().any(|object| {
        object
            .key_bits
            .is_some_and(|bits| bits < 2_048 && object.kind != HardwareObjectKind::SecretKey)
    }) {
        audit.findings.push(finding(
            "hardware_small_rsa_key",
            "Hardware export contains a small RSA key",
            Severity::High,
            "an RSA object is below 2048 bits".to_owned(),
        ));
    }
    if audit.format == HardwareFormat::Generic {
        audit.findings.push(finding(
            "hardware_export_generic_format",
            "Hardware export format was not recognized",
            Severity::Low,
            "objects were parsed without a PKCS#11 or PKCS#15 marker".to_owned(),
        ));
    }
    Ok(audit)
}

fn push_object(audit: &mut HardwareAudit, object: HardwareObject) -> Result<(), HardwareError> {
    if audit.objects.len() >= MAX_HARDWARE_OBJECTS {
        return Err(HardwareError::LimitExceeded("hardware object"));
    }
    if let Some(label) = object.label.as_deref() {
        if !audit.labels.iter().any(|value| value == label) {
            if audit.labels.len() >= MAX_HARDWARE_LABELS {
                return Err(HardwareError::LimitExceeded("hardware label"));
            }
            audit.labels.push(label.to_owned());
        }
    }
    audit.objects.push(object);
    Ok(())
}

fn object_kind(line: &str) -> Option<HardwareObjectKind> {
    let lower = line.to_ascii_lowercase();
    if lower.contains("private") && lower.contains("key") {
        return Some(HardwareObjectKind::PrivateKey);
    }
    if lower.contains("public") && lower.contains("key") {
        return Some(HardwareObjectKind::PublicKey);
    }
    if lower.contains("secret") && lower.contains("key") {
        return Some(HardwareObjectKind::SecretKey);
    }
    if lower.contains("certificate") || lower.contains("cert ") {
        return Some(HardwareObjectKind::Certificate);
    }
    if lower.contains("key object") {
        return Some(HardwareObjectKind::Other);
    }
    None
}

fn label_from_line(line: &str) -> Option<String> {
    let start = line.find('[')?.checked_add(1)?;
    let end = line.get(start..)?.find(']')?.checked_add(start)?;
    let label = line.get(start..end)?.trim();
    if label.is_empty() {
        None
    } else {
        Some(label.to_owned())
    }
}

fn label_value(line: &str) -> Option<String> {
    let lower = line.to_ascii_lowercase();
    let index = lower.find("label")?;
    let tail = line.get(index.saturating_add(5)..)?;
    let value = tail.trim_start_matches([':', '=', ' ', '\t']).trim();
    if value.is_empty() {
        None
    } else {
        Some(value.to_owned())
    }
}

fn key_bits_from_line(line: &str) -> Option<usize> {
    let mut digits = String::new();
    for character in line.chars() {
        if character.is_ascii_digit() {
            digits.push(character);
        } else if !digits.is_empty() {
            if let Ok(value) = digits.parse::<usize>() {
                if (64..=65_536).contains(&value) {
                    return Some(value);
                }
            }
            digits.clear();
        }
    }
    if let Ok(value) = digits.parse::<usize>() {
        if (64..=65_536).contains(&value) {
            return Some(value);
        }
    }
    None
}

const fn finding(
    code: &'static str,
    title: &'static str,
    severity: Severity,
    detail: String,
) -> HardwareFinding {
    HardwareFinding {
        code,
        title,
        severity,
        detail,
    }
}

#[cfg(test)]
mod tests {
    #![allow(clippy::expect_used, clippy::panic, clippy::unwrap_used)]

    use super::{HardwareError, HardwareFormat, audit_hardware_export};

    const HSM: &str = "\
Available slots:
Slot 0 (0x0): SoftHSM slot ID 0x1
  token label        : demo-token
  token manufacturer : SoftHSM project
Private Key Object; RSA 2048 bits
  label:      signing-key
Public Key Object; RSA 2048 bits
  label:      signing-pub
Certificate Object; type = X.509 cert
  label:      signing-cert
";

    const CARD: &str = "\
PKCS#15 Card:
  Label: Demo Card
  Manufacturer: Test
Private RSA Key [auth-key]
  Object Flags: [0x01]
  ModLength: 1024
X.509 Certificate [auth-cert]
  Object Flags: [0x02]
";

    #[test]
    fn inventories_hsm_and_smartcard_exports() {
        let hsm = audit_hardware_export(HSM.as_bytes()).expect("hsm");
        assert_eq!(hsm.format(), HardwareFormat::Hsm);
        assert_eq!(hsm.objects().len(), 3);
        assert_eq!(hsm.private_keys(), 1);
        assert_eq!(hsm.certificates(), 1);
        assert!(
            hsm.findings()
                .iter()
                .any(|finding| finding.code() == "hardware_private_key_objects")
        );

        let card = audit_hardware_export(CARD.as_bytes()).expect("card");
        assert_eq!(card.format(), HardwareFormat::SmartCard);
        assert_eq!(card.objects().len(), 2);
        assert_eq!(card.private_keys(), 1);
        assert!(
            card.findings()
                .iter()
                .any(|finding| finding.code() == "hardware_small_rsa_key")
        );
    }

    #[test]
    fn rejects_unrecognized_exports() {
        assert!(matches!(
            audit_hardware_export(b"nothing useful"),
            Err(HardwareError::Invalid)
        ));
    }
}
