//! Bounded detached CMS/S/MIME `SignedData` verification.
//!
//! The verifier supports detached RSA, ECDSA, and Ed25519 CMS signatures with
//! or without signed attributes. It does not decrypt, trust, or validate
//! certificate chains.

use sk3w3r_core::bytes::Reader;
use sk3w3r_core::crypto::ecdsa::{EcdsaDigest, verify_p256_with_digest};
use sk3w3r_core::crypto::ed25519::verify_ed25519;
use sk3w3r_core::crypto::rsa::{Digest, verify_pkcs1_v1_5};
use sk3w3r_core::crypto::sha256::sha256;
use sk3w3r_core::crypto::sha512::{sha384, sha512};
use sk3w3r_core::x509::cert::Certificate;
use sk3w3r_core::x509::der::{TagClass, Tlv, read_tlv};
use sk3w3r_core::x509::keys::{EcdsaSignature, RsaPublicKey};

/// Maximum CMS signature file size.
pub const MAX_CMS_FILE_BYTES: usize = 16 * 1024 * 1024;
/// Maximum detached content size.
pub const MAX_CMS_DATA_BYTES: usize = 256 * 1024 * 1024;
/// Maximum signer entries.
pub const MAX_CMS_SIGNERS: usize = 64;
/// Maximum certificates retained.
pub const MAX_CMS_CERTIFICATES: usize = 256;

const OID_SIGNED_DATA: &[u8] = &[0x2a, 0x86, 0x48, 0x86, 0xf7, 0x0d, 0x01, 0x07, 0x02];
const OID_MESSAGE_DIGEST: &[u8] = &[0x2a, 0x86, 0x48, 0x86, 0xf7, 0x0d, 0x01, 0x09, 0x04];
const OID_SHA256: &[u8] = &[0x60, 0x86, 0x48, 0x01, 0x65, 0x03, 0x04, 0x02, 0x01];
const OID_SHA384: &[u8] = &[0x60, 0x86, 0x48, 0x01, 0x65, 0x03, 0x04, 0x02, 0x02];
const OID_SHA512: &[u8] = &[0x60, 0x86, 0x48, 0x01, 0x65, 0x03, 0x04, 0x02, 0x03];
const OID_RSA: &[u8] = &[0x2a, 0x86, 0x48, 0x86, 0xf7, 0x0d, 0x01, 0x01, 0x01];
const OID_SHA256_RSA: &[u8] = &[0x2a, 0x86, 0x48, 0x86, 0xf7, 0x0d, 0x01, 0x01, 0x0b];
const OID_SHA384_RSA: &[u8] = &[0x2a, 0x86, 0x48, 0x86, 0xf7, 0x0d, 0x01, 0x01, 0x0c];
const OID_SHA512_RSA: &[u8] = &[0x2a, 0x86, 0x48, 0x86, 0xf7, 0x0d, 0x01, 0x01, 0x0d];
const OID_ECDSA_SHA256: &[u8] = &[0x2a, 0x86, 0x48, 0xce, 0x3d, 0x04, 0x03, 0x02];
const OID_ECDSA_SHA384: &[u8] = &[0x2a, 0x86, 0x48, 0xce, 0x3d, 0x04, 0x03, 0x03];
const OID_ECDSA_SHA512: &[u8] = &[0x2a, 0x86, 0x48, 0xce, 0x3d, 0x04, 0x03, 0x04];
const OID_ED25519: &[u8] = &[0x2b, 0x65, 0x70];

/// CMS verification result.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
#[non_exhaustive]
pub enum CmsVerification {
    /// At least one signer verified.
    Verified,
    /// Signers were present but none verified.
    Failed,
    /// Only unsupported algorithms or signer forms were present.
    Unsupported,
}

impl CmsVerification {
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

/// CMS parsing/verification failure.
#[derive(Debug)]
#[non_exhaustive]
pub enum CmsError {
    /// The DER structure is malformed.
    Invalid,
    /// A size or count cap was exceeded.
    LimitExceeded(&'static str),
}

impl std::fmt::Display for CmsError {
    #[inline]
    fn fmt(&self, formatter: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        match self {
            Self::Invalid => formatter.write_str("invalid CMS structure"),
            Self::LimitExceeded(what) => write!(formatter, "{what} limit exceeded"),
        }
    }
}

impl std::error::Error for CmsError {}

/// One CMS verification audit.
#[derive(Debug)]
#[non_exhaustive]
pub struct CmsAudit {
    signers: usize,
    certificates: usize,
    verification: CmsVerification,
    warnings: Vec<String>,
}

impl CmsAudit {
    /// Returns the signer count.
    #[inline]
    #[must_use]
    pub const fn signers(&self) -> usize {
        self.signers
    }

    /// Returns the certificate count.
    #[inline]
    #[must_use]
    pub const fn certificates(&self) -> usize {
        self.certificates
    }

    /// Returns the verification result.
    #[inline]
    #[must_use]
    pub const fn verification(&self) -> CmsVerification {
        self.verification
    }

    /// Returns non-fatal warnings.
    #[inline]
    #[must_use]
    pub fn warnings(&self) -> &[String] {
        &self.warnings
    }
}

struct Signer {
    digest_oid: Vec<u8>,
    signature_oid: Vec<u8>,
    signed_attrs: Option<Vec<u8>>,
    signature: Vec<u8>,
    issuer: Option<Vec<u8>>,
    serial: Option<Vec<u8>>,
}

/// Verifies a detached CMS `SignedData` signature over the supplied content.
///
/// # Errors
///
/// Returns [`CmsError`] for malformed DER, an unsupported `ContentInfo` shape, or
/// a size/count cap violation.
#[inline]
#[must_use = "the result must be handled"]
pub fn verify_cms_detached(cms: &[u8], content: &[u8]) -> Result<CmsAudit, CmsError> {
    if cms.len() > MAX_CMS_FILE_BYTES || content.len() > MAX_CMS_DATA_BYTES {
        return Err(CmsError::LimitExceeded("CMS input"));
    }
    let mut reader = Reader::new(cms);
    let outer = read_tlv(&mut reader).map_err(|_error| CmsError::Invalid)?;
    if !reader.is_empty() {
        return Err(CmsError::Invalid);
    }
    require_sequence(outer)?;
    let mut content_info = Reader::new(outer.value());
    let oid = read_tlv(&mut content_info).map_err(|_error| CmsError::Invalid)?;
    require_oid(oid)?;
    if oid.value() != OID_SIGNED_DATA {
        return Err(CmsError::Invalid);
    }
    let explicit = read_tlv(&mut content_info).map_err(|_error| CmsError::Invalid)?;
    if !matches!(explicit.tag().class(), TagClass::ContextSpecific)
        || explicit.tag().number() != 0
        || !explicit.tag().is_constructed()
    {
        return Err(CmsError::Invalid);
    }
    let mut explicit_reader = Reader::new(explicit.value());
    let signed_data = read_tlv(&mut explicit_reader).map_err(|_error| CmsError::Invalid)?;
    if !explicit_reader.is_empty() {
        return Err(CmsError::Invalid);
    }
    require_sequence(signed_data)?;
    let mut sd = Reader::new(signed_data.value());
    let _version = read_tlv(&mut sd).map_err(|_error| CmsError::Invalid)?;
    let _digest_algorithms = read_tlv(&mut sd).map_err(|_error| CmsError::Invalid)?;
    let _encap = read_tlv(&mut sd).map_err(|_error| CmsError::Invalid)?;
    let mut certificates = Vec::new();
    let mut signer_infos = None;
    while !sd.is_empty() {
        let tlv = read_tlv(&mut sd).map_err(|_error| CmsError::Invalid)?;
        if tlv.tag().class() == TagClass::ContextSpecific && tlv.tag().number() == 0 {
            parse_certificates(tlv, &mut certificates)?;
        } else if tlv.tag().is_universal() && tlv.tag().number() == 17 {
            signer_infos = Some(tlv);
        }
    }
    let Some(signer_infos) = signer_infos else {
        return Err(CmsError::Invalid);
    };
    let mut signers = Vec::new();
    let mut reader = Reader::new(signer_infos.value());
    while !reader.is_empty() {
        if signers.len() >= MAX_CMS_SIGNERS {
            return Err(CmsError::LimitExceeded("CMS signer"));
        }
        let tlv = read_tlv(&mut reader).map_err(|_error| CmsError::Invalid)?;
        signers.push(parse_signer(tlv)?);
    }
    let mut warnings = Vec::new();
    let mut unsupported = false;
    let mut failed = false;
    for signer in &signers {
        match verify_signer(signer, &certificates, content, &mut warnings) {
            Ok(true) => {
                return Ok(CmsAudit {
                    signers: signers.len(),
                    certificates: certificates.len(),
                    verification: CmsVerification::Verified,
                    warnings,
                });
            }
            Ok(false) => failed = true,
            Err(()) => unsupported = true,
        }
    }
    let verification = if failed {
        CmsVerification::Failed
    } else if unsupported {
        CmsVerification::Unsupported
    } else {
        CmsVerification::Failed
    };
    Ok(CmsAudit {
        signers: signers.len(),
        certificates: certificates.len(),
        verification,
        warnings,
    })
}

/// Returns the encapsulated content of a CMS `SignedData` value, when present.
///
/// # Errors
///
/// Returns [`CmsError`] for malformed DER or unsupported `ContentInfo` shapes.
#[inline]
pub fn cms_encapsulated_content(cms: &[u8]) -> Result<Option<Vec<u8>>, CmsError> {
    if cms.len() > MAX_CMS_FILE_BYTES {
        return Err(CmsError::LimitExceeded("CMS file"));
    }
    let mut reader = Reader::new(cms);
    let outer = read_tlv(&mut reader).map_err(|_error| CmsError::Invalid)?;
    if !reader.is_empty() {
        return Err(CmsError::Invalid);
    }
    require_sequence(outer)?;
    let mut content_info = Reader::new(outer.value());
    let oid = read_tlv(&mut content_info).map_err(|_error| CmsError::Invalid)?;
    require_oid(oid)?;
    if oid.value() != OID_SIGNED_DATA {
        return Err(CmsError::Invalid);
    }
    let explicit = read_tlv(&mut content_info).map_err(|_error| CmsError::Invalid)?;
    if !matches!(explicit.tag().class(), TagClass::ContextSpecific)
        || explicit.tag().number() != 0
        || !explicit.tag().is_constructed()
    {
        return Err(CmsError::Invalid);
    }
    let mut explicit_reader = Reader::new(explicit.value());
    let signed_data = read_tlv(&mut explicit_reader).map_err(|_error| CmsError::Invalid)?;
    if !explicit_reader.is_empty() {
        return Err(CmsError::Invalid);
    }
    require_sequence(signed_data)?;
    let mut sd = Reader::new(signed_data.value());
    let _version = read_tlv(&mut sd).map_err(|_error| CmsError::Invalid)?;
    let _digest_algorithms = read_tlv(&mut sd).map_err(|_error| CmsError::Invalid)?;
    let encap = read_tlv(&mut sd).map_err(|_error| CmsError::Invalid)?;
    require_sequence(encap)?;
    let mut encap_reader = Reader::new(encap.value());
    let _content_type = read_tlv(&mut encap_reader).map_err(|_error| CmsError::Invalid)?;
    if encap_reader.is_empty() {
        return Ok(None);
    }
    let content = read_tlv(&mut encap_reader).map_err(|_error| CmsError::Invalid)?;
    if !matches!(content.tag().class(), TagClass::ContextSpecific)
        || content.tag().number() != 0
        || !content.tag().is_constructed()
    {
        return Err(CmsError::Invalid);
    }
    let mut content_reader = Reader::new(content.value());
    let inner = read_tlv(&mut content_reader).map_err(|_error| CmsError::Invalid)?;
    if !content_reader.is_empty() {
        return Err(CmsError::Invalid);
    }
    if inner.tag().is_universal() && inner.tag().number() == 4 {
        Ok(Some(inner.value().to_vec()))
    } else {
        Ok(Some(inner.raw().to_vec()))
    }
}

fn parse_certificates(tlv: Tlv<'_>, certificates: &mut Vec<Vec<u8>>) -> Result<(), CmsError> {
    let mut reader = Reader::new(tlv.value());
    while !reader.is_empty() {
        if certificates.len() >= MAX_CMS_CERTIFICATES {
            return Err(CmsError::LimitExceeded("CMS certificate"));
        }
        let choice = read_tlv(&mut reader).map_err(|_error| CmsError::Invalid)?;
        if choice.tag().is_universal()
            && choice.tag().number() == 16
            && Certificate::parse(choice.raw()).is_ok()
        {
            certificates.push(choice.raw().to_vec());
        }
    }
    Ok(())
}

fn parse_signer(tlv: Tlv<'_>) -> Result<Signer, CmsError> {
    require_sequence(tlv)?;
    let mut reader = Reader::new(tlv.value());
    let _version = read_tlv(&mut reader).map_err(|_error| CmsError::Invalid)?;
    let sid = read_tlv(&mut reader).map_err(|_error| CmsError::Invalid)?;
    let (issuer, serial) = parse_sid(sid)?;
    let digest_algorithm =
        parse_algorithm(read_tlv(&mut reader).map_err(|_error| CmsError::Invalid)?)?;
    let next = read_tlv(&mut reader).map_err(|_error| CmsError::Invalid)?;
    let (signed_attrs, signature_algorithm_tlv) =
        if matches!(next.tag().class(), TagClass::ContextSpecific)
            && next.tag().number() == 0
            && next.tag().is_constructed()
        {
            let mut attrs = next.raw().to_vec();
            if let Some(first) = attrs.first_mut() {
                *first = 0x31;
            }
            (
                Some(attrs),
                read_tlv(&mut reader).map_err(|_error| CmsError::Invalid)?,
            )
        } else {
            (None, next)
        };
    let signature_algorithm = parse_algorithm(signature_algorithm_tlv)?;
    let signature = read_tlv(&mut reader).map_err(|_error| CmsError::Invalid)?;
    require_octet_string(signature)?;
    Ok(Signer {
        digest_oid: digest_algorithm.to_vec(),
        signature_oid: signature_algorithm.to_vec(),
        signed_attrs,
        signature: signature.value().to_vec(),
        issuer,
        serial,
    })
}

type SignerId = (Option<Vec<u8>>, Option<Vec<u8>>);

fn parse_sid(tlv: Tlv<'_>) -> Result<SignerId, CmsError> {
    if tlv.tag().class() == TagClass::ContextSpecific && tlv.tag().number() == 0 {
        return Ok((None, None));
    }
    require_sequence(tlv)?;
    let mut reader = Reader::new(tlv.value());
    let issuer = read_tlv(&mut reader).map_err(|_error| CmsError::Invalid)?;
    let serial = read_tlv(&mut reader).map_err(|_error| CmsError::Invalid)?;
    if !reader.is_empty() {
        return Err(CmsError::Invalid);
    }
    Ok((Some(issuer.raw().to_vec()), Some(serial.value().to_vec())))
}

fn parse_algorithm(tlv: Tlv<'_>) -> Result<&[u8], CmsError> {
    require_sequence(tlv)?;
    let mut reader = Reader::new(tlv.value());
    let oid = read_tlv(&mut reader).map_err(|_error| CmsError::Invalid)?;
    require_oid(oid)?;
    Ok(oid.value())
}

fn verify_signer(
    signer: &Signer,
    certificates: &[Vec<u8>],
    content: &[u8],
    warnings: &mut Vec<String>,
) -> Result<bool, ()> {
    let Some(certificate) = find_certificate(signer, certificates) else {
        warnings.push("CMS signer certificate was not found".to_owned());
        return Ok(false);
    };
    let Ok(certificate) = Certificate::parse(certificate) else {
        warnings.push("CMS signer certificate could not be parsed".to_owned());
        return Ok(false);
    };
    let spki = certificate.tbs().subject_public_key_info();
    let digest = digest_kind(&signer.digest_oid).ok_or(())?;
    let signed_data = if let Some(attrs) = signer.signed_attrs.as_deref() {
        let Some(message_digest) = message_digest(attrs) else {
            warnings.push("CMS signed attributes have no messageDigest".to_owned());
            return Ok(false);
        };
        let expected = hash_content(digest, content);
        if expected.as_slice() != message_digest {
            warnings.push("CMS messageDigest does not match content".to_owned());
            return Ok(false);
        }
        attrs
    } else {
        content
    };
    if signer.signature_oid == OID_RSA
        || signer.signature_oid == OID_SHA256_RSA
        || signer.signature_oid == OID_SHA384_RSA
        || signer.signature_oid == OID_SHA512_RSA
    {
        let digest = rsa_digest(&signer.signature_oid)
            .or(Some(digest))
            .ok_or(())?;
        let Ok(key) = RsaPublicKey::parse(spki.algorithm().oid(), spki.key().bytes()) else {
            return Err(());
        };
        return verify_pkcs1_v1_5(
            key.modulus(),
            key.exponent(),
            digest,
            signed_data,
            &signer.signature,
        )
        .map_err(|_| ());
    }
    if signer.signature_oid == OID_ECDSA_SHA256
        || signer.signature_oid == OID_ECDSA_SHA384
        || signer.signature_oid == OID_ECDSA_SHA512
    {
        let Ok(signature) = EcdsaSignature::parse(&signer.signature) else {
            return Ok(false);
        };
        let ecdsa_digest = if signer.signature_oid == OID_ECDSA_SHA256 {
            EcdsaDigest::Sha256
        } else if signer.signature_oid == OID_ECDSA_SHA384 {
            EcdsaDigest::Sha384
        } else {
            EcdsaDigest::Sha512
        };
        let result = if spki.algorithm().parameters().is_some_and(|parameters| {
            parameters.value() == &[0x2a, 0x86, 0x48, 0xce, 0x3d, 0x03, 0x01, 0x07][..]
        }) {
            verify_p256_with_digest(
                signed_data,
                signature.r(),
                signature.s(),
                spki.key().bytes(),
                ecdsa_digest,
            )
        } else {
            return Err(());
        };
        return result.map_err(|_| ());
    }
    if signer.signature_oid == OID_ED25519 {
        return verify_ed25519(signed_data, &signer.signature, spki.key().bytes()).map_err(|_| ());
    }
    Err(())
}

fn find_certificate<'a>(signer: &Signer, certificates: &'a [Vec<u8>]) -> Option<&'a [u8]> {
    let (Some(issuer), Some(serial)) = (signer.issuer.as_deref(), signer.serial.as_deref()) else {
        return certificates.first().map(Vec::as_slice);
    };
    certificates.iter().find_map(|der| {
        let certificate = Certificate::parse(der).ok()?;
        if certificate.tbs().issuer_der() == issuer && certificate.tbs().serial() == serial {
            Some(der.as_slice())
        } else {
            None
        }
    })
}

fn message_digest(attrs: &[u8]) -> Option<&[u8]> {
    let mut reader = Reader::new(attrs);
    let set = read_tlv(&mut reader).ok()?;
    require_set(set).ok()?;
    let mut attributes = Reader::new(set.value());
    while !attributes.is_empty() {
        let attribute = read_tlv(&mut attributes).ok()?;
        require_sequence(attribute).ok()?;
        let mut value_reader = Reader::new(attribute.value());
        let oid = read_tlv(&mut value_reader).ok()?;
        if oid.value() != OID_MESSAGE_DIGEST {
            continue;
        }
        let values = read_tlv(&mut value_reader).ok()?;
        require_set(values).ok()?;
        let mut digest_values = Reader::new(values.value());
        let digest = read_tlv(&mut digest_values).ok()?;
        require_octet_string(digest).ok()?;
        return Some(digest.value());
    }
    None
}

fn digest_kind(oid: &[u8]) -> Option<Digest> {
    if oid == OID_SHA256 {
        Some(Digest::Sha256)
    } else if oid == OID_SHA384 {
        Some(Digest::Sha384)
    } else if oid == OID_SHA512 {
        Some(Digest::Sha512)
    } else {
        None
    }
}

fn rsa_digest(oid: &[u8]) -> Option<Digest> {
    if oid == OID_SHA256_RSA {
        Some(Digest::Sha256)
    } else if oid == OID_SHA384_RSA {
        Some(Digest::Sha384)
    } else if oid == OID_SHA512_RSA {
        Some(Digest::Sha512)
    } else {
        None
    }
}

fn hash_content(digest: Digest, content: &[u8]) -> Vec<u8> {
    match digest {
        Digest::Sha256 => sha256(content).to_vec(),
        Digest::Sha384 => sha384(content).to_vec(),
        Digest::Sha512 => sha512(content).to_vec(),
        _ => Vec::new(),
    }
}

fn require_sequence(tlv: Tlv<'_>) -> Result<(), CmsError> {
    if tlv.tag().class() != TagClass::Universal
        || tlv.tag().number() != 16
        || !tlv.tag().is_constructed()
    {
        return Err(CmsError::Invalid);
    }
    Ok(())
}

fn require_set(tlv: Tlv<'_>) -> Result<(), CmsError> {
    if tlv.tag().class() != TagClass::Universal
        || tlv.tag().number() != 17
        || !tlv.tag().is_constructed()
    {
        return Err(CmsError::Invalid);
    }
    Ok(())
}

fn require_oid(tlv: Tlv<'_>) -> Result<(), CmsError> {
    if tlv.tag().class() != TagClass::Universal || tlv.tag().number() != 6 {
        return Err(CmsError::Invalid);
    }
    Ok(())
}

fn require_octet_string(tlv: Tlv<'_>) -> Result<(), CmsError> {
    if tlv.tag().class() != TagClass::Universal || tlv.tag().number() != 4 {
        return Err(CmsError::Invalid);
    }
    Ok(())
}

#[cfg(test)]
mod tests {
    #![allow(
        clippy::expect_used,
        clippy::indexing_slicing,
        clippy::panic,
        clippy::unwrap_used
    )]

    use super::{CmsVerification, verify_cms_detached};

    #[test]
    fn verifies_and_rejects_rsa_detached_cms() {
        let cms = include_bytes!("../tests/fixtures/cms_rsa_sig.der");
        let data = include_bytes!("../tests/fixtures/cms_data.txt");
        let audit = verify_cms_detached(cms, data).expect("cms");
        assert_eq!(audit.verification(), CmsVerification::Verified);
        assert_eq!(audit.signers(), 1);
        assert!(audit.certificates() >= 1);
        let mut tampered = data.to_vec();
        tampered[0] ^= 1;
        let audit = verify_cms_detached(cms, &tampered).expect("cms");
        assert_eq!(audit.verification(), CmsVerification::Failed);
    }
}
