//! Bounded APK Signature Scheme v2 verification.
//!
//! Verifies the v2 signing-block signatures, signer certificates, and chunked
//! content digests. Certificate-chain trust, v3 key rotation, source stamps, and
//! Android platform policy are not evaluated.

use sk3w3r_core::crypto::ecdsa::{
    EcdsaDigest, verify_p256_with_digest, verify_p384_with_digest, verify_p521_with_digest,
};
use sk3w3r_core::crypto::rsa::{Digest, verify_pkcs1_v1_5, verify_pss};
use sk3w3r_core::crypto::sha256::sha256;
use sk3w3r_core::crypto::sha512::sha512;
use sk3w3r_core::x509::cert::{Certificate, SubjectPublicKeyInfo};
use sk3w3r_core::x509::keys::{EcdsaSignature, RsaPublicKey};
use sk3w3r_core::x509::oid;

use crate::risk::Severity;

/// Maximum APK size.
pub const MAX_APK_FILE_BYTES: usize = 512 * 1024 * 1024;
/// Maximum signing-block size.
pub const MAX_APK_SIGNING_BLOCK_BYTES: usize = 64 * 1024 * 1024;
/// Maximum signers in one APK.
pub const MAX_APK_SIGNERS: usize = 16;
/// Chunk size for content digests.
const CHUNK_SIZE: usize = 1024 * 1024;
const APK_SIG_BLOCK_MAGIC: &[u8; 16] = b"APK Sig Block 42";
const APK_SIGNATURE_SCHEME_V2_ID: u32 = 0x7109_871a;
const ALG_RSA_PSS_SHA256: u32 = 0x0101;
const ALG_RSA_PSS_SHA512: u32 = 0x0102;
const ALG_RSA_PKCS1_SHA256: u32 = 0x0103;
const ALG_RSA_PKCS1_SHA512: u32 = 0x0104;
const ALG_ECDSA_SHA256: u32 = 0x0201;
const ALG_ECDSA_SHA512: u32 = 0x0202;

/// APK verification failure.
#[derive(Debug)]
#[non_exhaustive]
pub enum ApkError {
    /// APK or signing-block framing is malformed.
    Invalid,
    /// A cap was exceeded.
    LimitExceeded(&'static str),
}

impl std::fmt::Display for ApkError {
    #[inline]
    fn fmt(&self, formatter: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        match self {
            Self::Invalid => formatter.write_str("invalid APK signature"),
            Self::LimitExceeded(what) => write!(formatter, "{what} limit exceeded"),
        }
    }
}

impl std::error::Error for ApkError {}

/// APK signature verification result.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
#[non_exhaustive]
pub enum ApkVerification {
    /// Every supported v2 signer and content digest verified.
    Verified,
    /// A signature, certificate binding, or content digest failed.
    Failed,
    /// No supported v2 signature was present.
    Unsupported,
}

impl ApkVerification {
    /// Returns the stable name.
    #[inline]
    #[must_use]
    pub const fn as_str(self) -> &'static str {
        match self {
            Self::Verified => "verified",
            Self::Failed => "failed",
            Self::Unsupported => "unsupported",
        }
    }
}

/// One APK-signature finding.
#[derive(Debug, Clone, PartialEq, Eq)]
#[non_exhaustive]
pub struct ApkSignatureFinding {
    code: &'static str,
    title: &'static str,
    severity: Severity,
    detail: String,
}

impl ApkSignatureFinding {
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

/// Parsed APK-signature result.
#[derive(Debug)]
#[non_exhaustive]
pub struct ApkSignatureAudit {
    scheme: Option<&'static str>,
    signer_count: usize,
    certificate_count: usize,
    digest_algorithm: Option<&'static str>,
    digest_match: bool,
    signature: ApkVerification,
    signer_key_sha256: Option<String>,
    findings: Vec<ApkSignatureFinding>,
}

impl ApkSignatureAudit {
    /// Returns the detected signature scheme.
    #[inline]
    #[must_use]
    pub const fn scheme(&self) -> Option<&'static str> {
        self.scheme
    }

    /// Returns the signer count.
    #[inline]
    #[must_use]
    pub const fn signer_count(&self) -> usize {
        self.signer_count
    }

    /// Returns the certificate count.
    #[inline]
    #[must_use]
    pub const fn certificate_count(&self) -> usize {
        self.certificate_count
    }

    /// Returns the content-digest algorithm.
    #[inline]
    #[must_use]
    pub const fn digest_algorithm(&self) -> Option<&'static str> {
        self.digest_algorithm
    }

    /// Returns whether every supported content digest matched.
    #[inline]
    #[must_use]
    pub const fn digest_match(&self) -> bool {
        self.digest_match
    }

    /// Returns the signature result.
    #[inline]
    #[must_use]
    pub const fn signature(&self) -> ApkVerification {
        self.signature
    }

    /// Returns the first signer key's SHA-256 fingerprint.
    #[inline]
    #[must_use]
    pub fn signer_key_sha256(&self) -> Option<&str> {
        self.signer_key_sha256.as_deref()
    }

    /// Returns findings.
    #[inline]
    #[must_use]
    pub fn findings(&self) -> &[ApkSignatureFinding] {
        &self.findings
    }
}

/// Verifies the APK Signature Scheme v2 block and content digests.
///
/// # Errors
///
/// Returns [`ApkError`] for malformed APK/signing-block data or cap violations.
#[inline]
#[allow(clippy::too_many_lines)] // Bounded ZIP/signer/digest traversal.
#[must_use = "the result must be handled"]
pub fn verify_apk_signature(apk: &[u8]) -> Result<ApkSignatureAudit, ApkError> {
    if apk.len() > MAX_APK_FILE_BYTES {
        return Err(ApkError::LimitExceeded("APK file"));
    }
    if !apk.starts_with(b"PK\x03\x04") {
        return Err(ApkError::Invalid);
    }
    let eocd_offset = find_eocd(apk)?;
    let eocd_end = eocd_offset.checked_add(22).ok_or(ApkError::Invalid)?;
    let comment_length = usize::from(read_u16(
        apk,
        eocd_offset.checked_add(20).ok_or(ApkError::Invalid)?,
    )?);
    if eocd_end
        .checked_add(comment_length)
        .is_none_or(|end| end != apk.len())
    {
        return Err(ApkError::Invalid);
    }
    let central_directory_size = usize::try_from(read_u32(
        apk,
        eocd_offset.checked_add(12).ok_or(ApkError::Invalid)?,
    )?)
    .map_err(|_error| ApkError::Invalid)?;
    let central_directory_offset = usize::try_from(read_u32(
        apk,
        eocd_offset.checked_add(16).ok_or(ApkError::Invalid)?,
    )?)
    .map_err(|_error| ApkError::Invalid)?;
    let block_end = eocd_offset
        .checked_sub(central_directory_size)
        .ok_or(ApkError::Invalid)?;
    if block_end < 24
        || apk.get(block_end.saturating_sub(16)..block_end) != Some(APK_SIG_BLOCK_MAGIC)
    {
        return Ok(unsupported_audit(
            "apk_signing_block_missing",
            "APK has no signing block",
        ));
    }
    let block_start = parse_signing_block_bounds(apk, block_end, central_directory_offset)?;
    let block = apk.get(block_start..block_end).ok_or(ApkError::Invalid)?;
    let (scheme, value) = find_scheme_block(block)?;
    let Some(scheme) = scheme else {
        return Ok(unsupported_audit(
            "apk_signature_missing",
            "APK has no supported signature scheme",
        ));
    };
    let signers = parse_signers(value)?;
    if signers.is_empty() || signers.len() > MAX_APK_SIGNERS {
        return Err(ApkError::LimitExceeded("APK signer"));
    }
    let mut findings = Vec::new();
    let mut verified = 0_usize;
    let mut supported = false;
    let mut certificates_total = 0_usize;
    let mut first_key = None;
    let mut first_algorithm = None;
    let mut digests_match = true;
    for signer in &signers {
        let (signer_verified, signer_supported) = verify_signer(
            apk,
            block_start,
            central_directory_size,
            eocd_offset,
            eocd_end,
            block_end,
            signer,
            &mut findings,
            &mut certificates_total,
            &mut first_key,
            &mut first_algorithm,
            &mut digests_match,
        )?;
        if signer_verified {
            verified = verified.saturating_add(1);
        }
        if signer_supported {
            supported = true;
        } else {
            findings.push(finding(
                "apk_signature_unsupported",
                "APK signer algorithm is unsupported",
                Severity::Medium,
                "no supported RSA/ECDSA signature algorithm was found".to_owned(),
            ));
        }
    }
    let signature = if supported && verified != signers.len() {
        ApkVerification::Failed
    } else if verified > 0 {
        ApkVerification::Verified
    } else {
        ApkVerification::Unsupported
    };
    Ok(ApkSignatureAudit {
        scheme: Some(scheme),
        signer_count: signers.len(),
        certificate_count: certificates_total,
        digest_algorithm: first_algorithm,
        digest_match: digests_match && signature != ApkVerification::Failed,
        signature,
        signer_key_sha256: first_key,
        findings,
    })
}

fn unsupported_audit(code: &'static str, title: &'static str) -> ApkSignatureAudit {
    ApkSignatureAudit {
        scheme: None,
        signer_count: 0,
        certificate_count: 0,
        digest_algorithm: None,
        digest_match: false,
        signature: ApkVerification::Unsupported,
        signer_key_sha256: None,
        findings: vec![finding(
            code,
            title,
            Severity::Medium,
            "APK Signature Scheme v2 was not found".to_owned(),
        )],
    }
}

fn parse_signing_block_bounds(
    apk: &[u8],
    block_end: usize,
    central_directory_offset: usize,
) -> Result<usize, ApkError> {
    if block_end < 24 || block_end > apk.len() {
        return Err(ApkError::Invalid);
    }
    if apk.get(block_end.saturating_sub(16)..block_end) != Some(APK_SIG_BLOCK_MAGIC) {
        return Err(ApkError::Invalid);
    }
    let size = usize::try_from(read_u64(
        apk,
        block_end.checked_sub(24).ok_or(ApkError::Invalid)?,
    )?)
    .map_err(|_error| ApkError::Invalid)?;
    if size > MAX_APK_SIGNING_BLOCK_BYTES || size > block_end {
        return Err(ApkError::LimitExceeded("APK signing block"));
    }
    let block_start = block_end
        .checked_sub(size)
        .and_then(|value| value.checked_sub(8))
        .ok_or(ApkError::Invalid)?;
    if block_start != central_directory_offset {
        return Err(ApkError::Invalid);
    }
    let leading =
        usize::try_from(read_u64(apk, block_start)?).map_err(|_error| ApkError::Invalid)?;
    if leading != size {
        return Err(ApkError::Invalid);
    }
    Ok(block_start)
}

fn find_scheme_block(block: &[u8]) -> Result<(Option<&'static str>, &[u8]), ApkError> {
    if block.len() < 32 {
        return Err(ApkError::Invalid);
    }
    let mut position = 8_usize;
    let end = block.len().checked_sub(24).ok_or(ApkError::Invalid)?;
    let mut v2 = None;
    while position < end {
        let length =
            usize::try_from(read_u64(block, position)?).map_err(|_error| ApkError::Invalid)?;
        let pair_start = position.checked_add(8).ok_or(ApkError::Invalid)?;
        let pair_end = pair_start.checked_add(length).ok_or(ApkError::Invalid)?;
        if length < 4 || pair_end > end {
            return Err(ApkError::Invalid);
        }
        let id = read_u32(block, pair_start)?;
        let value = block
            .get(pair_start.checked_add(4).ok_or(ApkError::Invalid)?..pair_end)
            .ok_or(ApkError::Invalid)?;
        if id == APK_SIGNATURE_SCHEME_V2_ID && v2.is_none() {
            v2 = Some(value);
        }
        position = pair_end;
    }
    if position != end {
        return Err(ApkError::Invalid);
    }
    Ok(v2.map_or((None, &[]), |value| (Some("v2"), value)))
}

struct Signer<'a> {
    signed_data: &'a [u8],
    signatures: Vec<(u32, &'a [u8])>,
    public_key: &'a [u8],
    digests: Vec<(u32, &'a [u8])>,
    certificates: Vec<&'a [u8]>,
}

fn parse_signers(value: &[u8]) -> Result<Vec<Signer<'_>>, ApkError> {
    let sequence = length_prefixed(value, 0)?.0;
    if sequence.len() != value.len().saturating_sub(4) {
        return Err(ApkError::Invalid);
    }
    let mut position = 0_usize;
    let mut signers = Vec::new();
    while position < sequence.len() {
        let signer_bytes = length_prefixed(sequence, position)?.0;
        position = position
            .checked_add(4)
            .and_then(|value| value.checked_add(signer_bytes.len()))
            .ok_or(ApkError::Invalid)?;
        signers.push(parse_signer(signer_bytes)?);
    }
    Ok(signers)
}

fn parse_signer(data: &[u8]) -> Result<Signer<'_>, ApkError> {
    let (signed_data, position) = length_prefixed(data, 0)?;
    let (signature_sequence, position) = length_prefixed(data, position)?;
    let (public_key, position) = length_prefixed(data, position)?;
    if position != data.len() || public_key.is_empty() {
        return Err(ApkError::Invalid);
    }
    let (digest_sequence, signed_position) = length_prefixed(signed_data, 0)?;
    let (certificate_sequence, signed_position) = length_prefixed(signed_data, signed_position)?;
    let (_attributes, signed_position) = length_prefixed(signed_data, signed_position)?;
    if signed_position != signed_data.len() {
        return Err(ApkError::Invalid);
    }
    let mut digests = Vec::new();
    let mut position = 0_usize;
    while position < digest_sequence.len() {
        let algorithm = read_u32(digest_sequence, position)?;
        position = position.checked_add(4).ok_or(ApkError::Invalid)?;
        let (digest, next) = length_prefixed(digest_sequence, position)?;
        position = next;
        digests.push((algorithm, digest));
    }
    let mut certificates = Vec::new();
    let mut position = 0_usize;
    while position < certificate_sequence.len() {
        let (certificate, next) = length_prefixed(certificate_sequence, position)?;
        position = next;
        certificates.push(certificate);
    }
    let mut signatures = Vec::new();
    let mut position = 0_usize;
    while position < signature_sequence.len() {
        let algorithm = read_u32(signature_sequence, position)?;
        position = position.checked_add(4).ok_or(ApkError::Invalid)?;
        let (signature, next) = length_prefixed(signature_sequence, position)?;
        position = next;
        signatures.push((algorithm, signature));
    }
    Ok(Signer {
        signed_data,
        signatures,
        public_key,
        digests,
        certificates,
    })
}

#[allow(clippy::too_many_arguments, clippy::too_many_lines)]
fn verify_signer(
    apk: &[u8],
    block_start: usize,
    central_directory_size: usize,
    eocd_offset: usize,
    eocd_end: usize,
    block_end: usize,
    signer: &Signer<'_>,
    findings: &mut Vec<ApkSignatureFinding>,
    certificates_total: &mut usize,
    first_key: &mut Option<String>,
    first_algorithm: &mut Option<&'static str>,
    digests_match: &mut bool,
) -> Result<(bool, bool), ApkError> {
    *certificates_total = certificates_total.saturating_add(signer.certificates.len());
    let Ok(spki) = SubjectPublicKeyInfo::from_der(signer.public_key) else {
        findings.push(finding(
            "apk_public_key_invalid",
            "APK signer public key is invalid",
            Severity::High,
            "the signer SubjectPublicKeyInfo could not be parsed".to_owned(),
        ));
        return Ok((false, true));
    };
    let Some(certificate) = signer.certificates.first() else {
        findings.push(finding(
            "apk_certificate_missing",
            "APK signer certificate is missing",
            Severity::High,
            "the signer block contains no certificate".to_owned(),
        ));
        return Ok((false, true));
    };
    let certificate_spki = Certificate::parse(certificate)
        .map(|certificate| certificate.tbs().subject_public_key_info().der().to_vec())
        .map_err(|_error| ApkError::Invalid)?;
    if certificate_spki != signer.public_key {
        findings.push(finding(
            "apk_certificate_key_mismatch",
            "APK signer key does not match its certificate",
            Severity::High,
            "the signer public key differs from the first certificate key".to_owned(),
        ));
        return Ok((false, true));
    }
    let key = hex_lower(&sha256(signer.public_key));
    if first_key.is_none() {
        *first_key = Some(key);
    }
    let mut verified = true;
    let mut supported = false;
    for (algorithm, signature) in &signer.signatures {
        let Some((name, digest_kind)) = algorithm_name(*algorithm) else {
            continue;
        };
        supported = true;
        if first_algorithm.is_none() {
            *first_algorithm = Some(name);
        }
        let Some((_, expected_digest)) = signer
            .digests
            .iter()
            .find(|(candidate, _digest)| candidate == algorithm)
        else {
            findings.push(finding(
                "apk_digest_missing",
                "APK signer digest is missing",
                Severity::High,
                "no content digest matches a signer algorithm".to_owned(),
            ));
            verified = false;
            continue;
        };
        if !verify_signature(&spki, *algorithm, signer.signed_data, signature) {
            findings.push(finding(
                "apk_signature_invalid",
                "APK signer signature is invalid",
                Severity::High,
                "the signer signature did not verify over the signed data".to_owned(),
            ));
            verified = false;
            continue;
        }
        let actual = content_digest(
            apk,
            block_start,
            block_end,
            central_directory_size,
            eocd_offset,
            eocd_end,
            digest_kind,
        )?;
        if actual.as_slice() != *expected_digest {
            findings.push(finding(
                "apk_digest_mismatch",
                "APK content digest does not match",
                Severity::High,
                "the chunked APK content digest differs from the signer digest".to_owned(),
            ));
            *digests_match = false;
            verified = false;
        }
    }
    if !supported {
        findings.push(finding(
            "apk_signature_unsupported",
            "APK signer algorithm is unsupported",
            Severity::Medium,
            "no supported RSA/ECDSA signature algorithm was found".to_owned(),
        ));
    }
    Ok((verified && supported, supported))
}

#[derive(Clone, Copy, PartialEq, Eq)]
enum DigestKind {
    Sha256,
    Sha512,
}

const fn algorithm_name(algorithm: u32) -> Option<(&'static str, DigestKind)> {
    match algorithm {
        ALG_RSA_PSS_SHA256 | ALG_RSA_PKCS1_SHA256 => Some(("RSA-SHA256", DigestKind::Sha256)),
        ALG_RSA_PSS_SHA512 | ALG_RSA_PKCS1_SHA512 => Some(("RSA-SHA512", DigestKind::Sha512)),
        ALG_ECDSA_SHA256 => Some(("ECDSA-SHA256", DigestKind::Sha256)),
        ALG_ECDSA_SHA512 => Some(("ECDSA-SHA512", DigestKind::Sha512)),
        _ => None,
    }
}

fn verify_signature(
    spki: &SubjectPublicKeyInfo<'_>,
    algorithm: u32,
    message: &[u8],
    signature: &[u8],
) -> bool {
    if matches!(
        algorithm,
        ALG_RSA_PSS_SHA256 | ALG_RSA_PSS_SHA512 | ALG_RSA_PKCS1_SHA256 | ALG_RSA_PKCS1_SHA512
    ) {
        let Ok(key) = RsaPublicKey::parse(spki.algorithm().oid(), spki.key().bytes()) else {
            return false;
        };
        let result = match algorithm {
            ALG_RSA_PKCS1_SHA256 => verify_pkcs1_v1_5(
                key.modulus(),
                key.exponent(),
                Digest::Sha256,
                message,
                signature,
            ),
            ALG_RSA_PKCS1_SHA512 => verify_pkcs1_v1_5(
                key.modulus(),
                key.exponent(),
                Digest::Sha512,
                message,
                signature,
            ),
            ALG_RSA_PSS_SHA256 => verify_pss(
                key.modulus(),
                key.exponent(),
                Digest::Sha256,
                Digest::Sha256,
                32,
                message,
                signature,
            ),
            _ => verify_pss(
                key.modulus(),
                key.exponent(),
                Digest::Sha512,
                Digest::Sha512,
                64,
                message,
                signature,
            ),
        };
        return result.is_ok_and(|valid| valid);
    }
    if spki.algorithm().oid() != oid::EC_PUBLIC_KEY {
        return false;
    }
    let Some(curve) = spki
        .algorithm()
        .parameters()
        .map(sk3w3r_core::x509::der::Tlv::value)
    else {
        return false;
    };
    let Ok(signature) = EcdsaSignature::parse(signature) else {
        return false;
    };
    let digest = if algorithm == ALG_ECDSA_SHA256 {
        EcdsaDigest::Sha256
    } else {
        EcdsaDigest::Sha512
    };
    let result = if curve == oid::P256 {
        verify_p256_with_digest(
            message,
            signature.r(),
            signature.s(),
            spki.key().bytes(),
            digest,
        )
    } else if curve == oid::P384 {
        verify_p384_with_digest(
            message,
            signature.r(),
            signature.s(),
            spki.key().bytes(),
            digest,
        )
    } else if curve == oid::P521 {
        verify_p521_with_digest(
            message,
            signature.r(),
            signature.s(),
            spki.key().bytes(),
            digest,
        )
    } else {
        return false;
    };
    result.is_ok_and(|valid| valid)
}

#[allow(clippy::too_many_arguments)]
fn content_digest(
    apk: &[u8],
    block_start: usize,
    block_end: usize,
    central_directory_size: usize,
    eocd_offset: usize,
    eocd_end: usize,
    kind: DigestKind,
) -> Result<Vec<u8>, ApkError> {
    let contents = apk.get(..block_start).ok_or(ApkError::Invalid)?;
    let block_length = block_end
        .checked_sub(block_start)
        .ok_or(ApkError::Invalid)?;
    let central_directory_start = block_start
        .checked_add(block_length)
        .ok_or(ApkError::Invalid)?;
    let central_directory = apk
        .get(central_directory_start..eocd_offset)
        .ok_or(ApkError::Invalid)?;
    if central_directory.len() != central_directory_size {
        return Err(ApkError::Invalid);
    }
    let mut eocd = apk
        .get(eocd_offset..eocd_end)
        .ok_or(ApkError::Invalid)?
        .to_vec();
    let field = eocd.get_mut(16..20).ok_or(ApkError::Invalid)?;
    field.copy_from_slice(
        &u32::try_from(block_start)
            .map_err(|_error| ApkError::Invalid)?
            .to_le_bytes(),
    );
    let mut chunk_digests = Vec::new();
    let mut chunk_count = 0_usize;
    for section in [contents, central_directory, eocd.as_slice()] {
        for chunk in section.chunks(CHUNK_SIZE) {
            let mut input = Vec::with_capacity(chunk.len().saturating_add(5));
            input.push(0xa5);
            input.extend_from_slice(
                &u32::try_from(chunk.len())
                    .map_err(|_error| ApkError::Invalid)?
                    .to_le_bytes(),
            );
            input.extend_from_slice(chunk);
            chunk_digests.extend_from_slice(&hash(kind, &input));
            chunk_count = chunk_count.checked_add(1).ok_or(ApkError::Invalid)?;
        }
    }
    let mut input = Vec::with_capacity(chunk_digests.len().saturating_add(5));
    input.push(0x5a);
    input.extend_from_slice(
        &u32::try_from(chunk_count)
            .map_err(|_error| ApkError::Invalid)?
            .to_le_bytes(),
    );
    input.extend_from_slice(&chunk_digests);
    Ok(hash(kind, &input))
}

fn hash(kind: DigestKind, data: &[u8]) -> Vec<u8> {
    match kind {
        DigestKind::Sha256 => sha256(data).to_vec(),
        DigestKind::Sha512 => sha512(data).to_vec(),
    }
}

fn find_eocd(apk: &[u8]) -> Result<usize, ApkError> {
    let minimum = 22_usize;
    if apk.len() < minimum {
        return Err(ApkError::Invalid);
    }
    let start = apk
        .len()
        .saturating_sub(minimum.saturating_add(usize::from(u16::MAX)));
    let mut position = apk.len().saturating_sub(minimum);
    loop {
        if apk.get(position..position.saturating_add(4)) == Some(&[0x50, 0x4b, 0x05, 0x06]) {
            let comment = usize::from(read_u16(
                apk,
                position.checked_add(20).ok_or(ApkError::Invalid)?,
            )?);
            if position
                .checked_add(minimum)
                .and_then(|end| end.checked_add(comment))
                == Some(apk.len())
            {
                return Ok(position);
            }
        }
        if position == start {
            return Err(ApkError::Invalid);
        }
        position = position.checked_sub(1).ok_or(ApkError::Invalid)?;
    }
}

fn length_prefixed(data: &[u8], position: usize) -> Result<(&[u8], usize), ApkError> {
    let length = usize::try_from(read_u32(data, position)?).map_err(|_error| ApkError::Invalid)?;
    let start = position.checked_add(4).ok_or(ApkError::Invalid)?;
    let end = start.checked_add(length).ok_or(ApkError::Invalid)?;
    let value = data.get(start..end).ok_or(ApkError::Invalid)?;
    Ok((value, end))
}

fn read_u16(data: &[u8], offset: usize) -> Result<u16, ApkError> {
    let bytes = data
        .get(offset..offset.checked_add(2).ok_or(ApkError::Invalid)?)
        .ok_or(ApkError::Invalid)?;
    Ok(u16::from_le_bytes(
        bytes.try_into().map_err(|_error| ApkError::Invalid)?,
    ))
}

fn read_u32(data: &[u8], offset: usize) -> Result<u32, ApkError> {
    let bytes = data
        .get(offset..offset.checked_add(4).ok_or(ApkError::Invalid)?)
        .ok_or(ApkError::Invalid)?;
    Ok(u32::from_le_bytes(
        bytes.try_into().map_err(|_error| ApkError::Invalid)?,
    ))
}

fn read_u64(data: &[u8], offset: usize) -> Result<u64, ApkError> {
    let bytes = data
        .get(offset..offset.checked_add(8).ok_or(ApkError::Invalid)?)
        .ok_or(ApkError::Invalid)?;
    Ok(u64::from_le_bytes(
        bytes.try_into().map_err(|_error| ApkError::Invalid)?,
    ))
}

fn hex_lower(bytes: &[u8]) -> String {
    let mut output = String::with_capacity(bytes.len().saturating_mul(2));
    for byte in bytes {
        let _ = core::fmt::Write::write_fmt(&mut output, format_args!("{byte:02x}"));
    }
    output
}

const fn finding(
    code: &'static str,
    title: &'static str,
    severity: Severity,
    detail: String,
) -> ApkSignatureFinding {
    ApkSignatureFinding {
        code,
        title,
        severity,
        detail,
    }
}

#[cfg(test)]
mod tests {
    #![allow(clippy::expect_used, clippy::panic, clippy::unwrap_used)]

    use super::{ApkVerification, verify_apk_signature};

    #[test]
    fn verifies_signed_apk_fixture() {
        let audit =
            verify_apk_signature(include_bytes!("../tests/fixtures/apk_signed.apk")).expect("apk");
        assert_eq!(audit.scheme(), Some("v2"));
        assert_eq!(audit.signature(), ApkVerification::Verified);
        assert_eq!(audit.signer_count(), 1);
        assert_eq!(audit.certificate_count(), 1);
        assert_eq!(audit.digest_algorithm(), Some("RSA-SHA256"));
        assert!(audit.digest_match());
        assert_eq!(audit.findings(), []);
    }

    #[test]
    fn rejects_unsigned_and_tampered_apk() {
        let unsigned = verify_apk_signature(include_bytes!("../tests/fixtures/package_test.jar"))
            .expect("unsigned");
        assert_eq!(unsigned.signature(), ApkVerification::Unsupported);
        assert!(
            unsigned
                .findings()
                .iter()
                .any(|finding| finding.code() == "apk_signing_block_missing")
        );
        let mut tampered = include_bytes!("../tests/fixtures/apk_signed.apk").to_vec();
        if let Some(byte) = tampered.get_mut(10) {
            *byte ^= 1;
        }
        let audit = verify_apk_signature(&tampered).expect("tampered");
        assert_eq!(audit.signature(), ApkVerification::Failed);
        assert!(!audit.digest_match());
        assert!(
            audit
                .findings()
                .iter()
                .any(|finding| finding.code() == "apk_digest_mismatch")
        );
    }
}
