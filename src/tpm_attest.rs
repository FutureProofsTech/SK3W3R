//! Bounded TPM 2.0 attestation-structure inventory.
//!
//! Only public `TPMS_ATTEST` structures are parsed. Quote signatures are not
//! verified without an attestation key and nonce policy.

use sk3w3r_core::bytes::Reader;
use sk3w3r_core::error::Error as CoreError;

use crate::risk::Severity;

/// Maximum attestation file size.
pub const MAX_TPM_ATTEST_FILE_BYTES: usize = 16 * 1024 * 1024;
/// Maximum retained PCR selections.
pub const MAX_TPM_PCR_SELECTIONS: usize = 64;
/// Maximum retained extra data/policy bytes measured.
pub const MAX_TPM_ATTEST_BLOB_BYTES: usize = 1024 * 1024;

const TPM_GENERATED_VALUE: u32 = 0xff54_4347;
const TPM_ST_ATTEST_QUOTE: u16 = 0x8018;
const TPM_ST_ATTEST_CERTIFY: u16 = 0x8017;
const TPM_ST_ATTEST_CREATION: u16 = 0x8019;
const TPM_ST_ATTEST_TIME: u16 = 0x8014;
const TPM_ST_ATTEST_NV: u16 = 0x801a;
const TPM_ST_ATTEST_COMMAND_AUDIT: u16 = 0x8015;
const TPM_ST_ATTEST_SESSION_AUDIT: u16 = 0x8016;
const TPM_ALG_SHA1: u16 = 0x0004;

/// Attestation kind.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
#[non_exhaustive]
pub enum TpmAttestKind {
    /// PCR quote.
    Quote,
    /// Object certification.
    Certify,
    /// Object creation.
    Creation,
    /// Time attestation.
    Time,
    /// NV attestation.
    Nv,
    /// Command audit.
    CommandAudit,
    /// Session audit.
    SessionAudit,
    /// Unrecognized type.
    Other,
}

impl TpmAttestKind {
    /// Returns the stable name.
    #[inline]
    #[must_use]
    pub const fn as_str(self) -> &'static str {
        match self {
            Self::Quote => "quote",
            Self::Certify => "certify",
            Self::Creation => "creation",
            Self::Time => "time",
            Self::Nv => "nv",
            Self::CommandAudit => "command-audit",
            Self::SessionAudit => "session-audit",
            Self::Other => "other",
        }
    }
}

/// One TPM attestation finding.
#[derive(Debug, Clone, PartialEq, Eq)]
#[non_exhaustive]
pub struct TpmAttestFinding {
    code: &'static str,
    title: &'static str,
    severity: Severity,
    detail: String,
}

impl TpmAttestFinding {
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

/// One PCR selection summary.
#[derive(Debug, Clone, PartialEq, Eq)]
#[non_exhaustive]
pub struct TpmPcrSelection {
    hash_algorithm: u16,
    select_len: usize,
}

impl TpmPcrSelection {
    /// Returns the hash algorithm.
    #[inline]
    #[must_use]
    pub const fn hash_algorithm(&self) -> u16 {
        self.hash_algorithm
    }

    /// Returns the bitmap length.
    #[inline]
    #[must_use]
    pub const fn select_len(&self) -> usize {
        self.select_len
    }
}

/// Parsed attestation structure.
#[derive(Debug)]
#[non_exhaustive]
pub struct TpmAttestation {
    kind: TpmAttestKind,
    qualified_signer_len: usize,
    extra_data_len: usize,
    clock: u64,
    reset_count: u32,
    restart_count: u32,
    safe: bool,
    firmware_version: u64,
    pcr_selections: Vec<TpmPcrSelection>,
    attest_digest_len: Option<usize>,
    findings: Vec<TpmAttestFinding>,
}

impl TpmAttestation {
    /// Returns the attestation kind.
    #[inline]
    #[must_use]
    pub const fn kind(&self) -> TpmAttestKind {
        self.kind
    }

    /// Returns the qualified-signer name length.
    #[inline]
    #[must_use]
    pub const fn qualified_signer_len(&self) -> usize {
        self.qualified_signer_len
    }

    /// Returns the extra-data length.
    #[inline]
    #[must_use]
    pub const fn extra_data_len(&self) -> usize {
        self.extra_data_len
    }

    /// Returns the TPM clock.
    #[inline]
    #[must_use]
    pub const fn clock(&self) -> u64 {
        self.clock
    }

    /// Returns the reset count.
    #[inline]
    #[must_use]
    pub const fn reset_count(&self) -> u32 {
        self.reset_count
    }

    /// Returns the restart count.
    #[inline]
    #[must_use]
    pub const fn restart_count(&self) -> u32 {
        self.restart_count
    }

    /// Returns the safe flag.
    #[inline]
    #[must_use]
    pub const fn safe(&self) -> bool {
        self.safe
    }

    /// Returns the firmware version.
    #[inline]
    #[must_use]
    pub const fn firmware_version(&self) -> u64 {
        self.firmware_version
    }

    /// Returns PCR selections.
    #[inline]
    #[must_use]
    pub fn pcr_selections(&self) -> &[TpmPcrSelection] {
        &self.pcr_selections
    }

    /// Returns the attestation digest length, when present.
    #[inline]
    #[must_use]
    pub const fn attest_digest_len(&self) -> Option<usize> {
        self.attest_digest_len
    }

    /// Returns findings.
    #[inline]
    #[must_use]
    pub fn findings(&self) -> &[TpmAttestFinding] {
        &self.findings
    }
}

/// Parses one `TPMS_ATTEST` structure.
///
/// # Errors
///
/// Returns [`TpmAttestError`] for malformed framing, an invalid magic value, or
/// a cap violation.
#[inline]
#[must_use = "the result must be handled"]
#[allow(clippy::too_many_lines)] // Explicit TPMS_ATTEST union.
pub fn parse_tpm_attest(data: &[u8]) -> Result<TpmAttestation, TpmAttestError> {
    if data.len() > MAX_TPM_ATTEST_FILE_BYTES {
        return Err(TpmAttestError::LimitExceeded("TPM attestation file"));
    }
    let mut reader = Reader::new(data);
    let magic = reader.read_u32_be()?;
    if magic != TPM_GENERATED_VALUE {
        return Err(TpmAttestError::Invalid);
    }
    let type_id = reader.read_u16_be()?;
    let kind = match type_id {
        TPM_ST_ATTEST_QUOTE => TpmAttestKind::Quote,
        TPM_ST_ATTEST_CERTIFY => TpmAttestKind::Certify,
        TPM_ST_ATTEST_CREATION => TpmAttestKind::Creation,
        TPM_ST_ATTEST_TIME => TpmAttestKind::Time,
        TPM_ST_ATTEST_NV => TpmAttestKind::Nv,
        TPM_ST_ATTEST_COMMAND_AUDIT => TpmAttestKind::CommandAudit,
        TPM_ST_ATTEST_SESSION_AUDIT => TpmAttestKind::SessionAudit,
        _ => TpmAttestKind::Other,
    };
    let qualified_signer_len = read_tpm2b_len(&mut reader)?;
    let extra_data_len = read_tpm2b_len(&mut reader)?;
    let clock = reader.read_u64_be()?;
    let reset_count = reader.read_u32_be()?;
    let restart_count = reader.read_u32_be()?;
    let safe = reader.read_u8()? != 0;
    let firmware_version = reader.read_u64_be()?;
    let mut pcr_selections = Vec::new();
    let mut attest_digest_len = None;
    match kind {
        TpmAttestKind::Quote => {
            let count =
                usize::try_from(reader.read_u32_be()?).map_err(|_error| TpmAttestError::Invalid)?;
            if count > MAX_TPM_PCR_SELECTIONS {
                return Err(TpmAttestError::LimitExceeded("TPM PCR selection"));
            }
            for _ in 0..count {
                let hash_algorithm = reader.read_u16_be()?;
                let select_len = usize::from(reader.read_u8()?);
                reader.skip(select_len)?;
                pcr_selections.push(TpmPcrSelection {
                    hash_algorithm,
                    select_len,
                });
            }
            attest_digest_len = Some(read_tpm2b_len(&mut reader)?);
        }
        TpmAttestKind::Certify => {
            let _name = read_tpm2b_len(&mut reader)?;
            let _qualified = read_tpm2b_len(&mut reader)?;
        }
        TpmAttestKind::Creation => {
            let _name = read_tpm2b_len(&mut reader)?;
            attest_digest_len = Some(read_tpm2b_len(&mut reader)?);
        }
        _ => {}
    }
    if !reader.is_empty() {
        return Err(TpmAttestError::Invalid);
    }
    let mut findings = Vec::new();
    if kind == TpmAttestKind::Quote
        && pcr_selections
            .iter()
            .any(|selection| selection.hash_algorithm == TPM_ALG_SHA1)
    {
        findings.push(finding(
            "tpm_quote_sha1_pcr",
            "TPM quote uses SHA-1 PCRs",
            Severity::High,
            "the quote includes a SHA-1 PCR selection".to_owned(),
        ));
    }
    if kind == TpmAttestKind::Quote && pcr_selections.is_empty() {
        findings.push(finding(
            "tpm_quote_empty_pcr",
            "TPM quote has no PCR selection",
            Severity::Medium,
            "the quote does not identify any PCR bank".to_owned(),
        ));
    }
    if extra_data_len == 0 {
        findings.push(finding(
            "tpm_attest_no_extra_data",
            "TPM attestation has no extra data",
            Severity::Low,
            "no nonce/freshness data is bound to the attestation".to_owned(),
        ));
    }
    Ok(TpmAttestation {
        kind,
        qualified_signer_len,
        extra_data_len,
        clock,
        reset_count,
        restart_count,
        safe,
        firmware_version,
        pcr_selections,
        attest_digest_len,
        findings,
    })
}

fn read_tpm2b_len(reader: &mut Reader<'_>) -> Result<usize, TpmAttestError> {
    let length = usize::from(reader.read_u16_be()?);
    if length > MAX_TPM_ATTEST_BLOB_BYTES {
        return Err(TpmAttestError::LimitExceeded("TPM attestation blob"));
    }
    reader.skip(length)?;
    Ok(length)
}

const fn finding(
    code: &'static str,
    title: &'static str,
    severity: Severity,
    detail: String,
) -> TpmAttestFinding {
    TpmAttestFinding {
        code,
        title,
        severity,
        detail,
    }
}

/// TPM attestation failure.
#[derive(Debug)]
#[non_exhaustive]
pub enum TpmAttestError {
    /// The binary framing is invalid.
    Core(CoreError),
    /// The magic or structure is invalid.
    Invalid,
    /// A cap was exceeded.
    LimitExceeded(&'static str),
}

impl std::fmt::Display for TpmAttestError {
    #[inline]
    fn fmt(&self, formatter: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        match self {
            Self::Core(error) => write!(formatter, "TPM attestation read error: {error}"),
            Self::Invalid => formatter.write_str("invalid TPM attestation structure"),
            Self::LimitExceeded(what) => write!(formatter, "{what} limit exceeded"),
        }
    }
}

impl std::error::Error for TpmAttestError {
    #[inline]
    fn source(&self) -> Option<&(dyn std::error::Error + 'static)> {
        match self {
            Self::Core(error) => Some(error),
            _ => None,
        }
    }
}

impl From<CoreError> for TpmAttestError {
    #[inline]
    fn from(error: CoreError) -> Self {
        Self::Core(error)
    }
}

#[cfg(test)]
mod tests {
    #![allow(
        clippy::expect_used,
        clippy::indexing_slicing,
        clippy::panic,
        clippy::unwrap_used
    )]

    use super::{TpmAttestError, TpmAttestKind, parse_tpm_attest};

    fn quote(sha1: bool) -> Vec<u8> {
        let mut data = Vec::new();
        data.extend_from_slice(&0xff54_4347_u32.to_be_bytes());
        data.extend_from_slice(&0x8018_u16.to_be_bytes());
        data.extend_from_slice(&0_u16.to_be_bytes());
        data.extend_from_slice(&5_u16.to_be_bytes());
        data.extend_from_slice(b"nonce");
        data.extend_from_slice(&0_u64.to_be_bytes());
        data.extend_from_slice(&0_u32.to_be_bytes());
        data.extend_from_slice(&0_u32.to_be_bytes());
        data.push(1);
        data.extend_from_slice(&0_u64.to_be_bytes());
        data.extend_from_slice(&1_u32.to_be_bytes());
        data.extend_from_slice(&(if sha1 { 0x0004_u16 } else { 0x000b_u16 }).to_be_bytes());
        data.push(3);
        data.extend_from_slice(&[0x01, 0x00, 0x00]);
        data.extend_from_slice(&32_u16.to_be_bytes());
        data.extend(std::iter::repeat_n(0x11_u8, 32));
        data
    }

    #[test]
    fn parses_quote_and_flags_sha1() {
        let sha256 = parse_tpm_attest(&quote(false)).expect("quote");
        assert_eq!(sha256.kind(), TpmAttestKind::Quote);
        assert_eq!(sha256.pcr_selections().len(), 1);
        assert_eq!(sha256.attest_digest_len(), Some(32));
        assert_eq!(sha256.findings().len(), 0);

        let sha1 = parse_tpm_attest(&quote(true)).expect("quote");
        assert!(
            sha1.findings()
                .iter()
                .any(|finding| finding.code() == "tpm_quote_sha1_pcr")
        );
    }

    #[test]
    fn rejects_invalid_magic_and_truncation() {
        assert!(matches!(
            parse_tpm_attest(b"not tpm"),
            Err(TpmAttestError::Invalid)
        ));
        let data = quote(false);
        assert!(parse_tpm_attest(&data[..data.len() - 1]).is_err());
    }
}
