//! S/MIME and CMS message inventory.
//!
//! The parser reads MIME headers, multipart boundaries, and base64 CMS bodies,
//! then extracts certificates through the existing PKCS#7 path. Message
//! signatures are not verified and encrypted content is not decrypted.

use crate::pki::parse_certificate_bundle;
use crate::probe::{CertificateSummary, summarize_certificate_chain_ders};
use sk3w3r_core::encoding::base64;

/// Maximum S/MIME file size accepted by the CLI.
pub const MAX_SMIME_FILE_BYTES: u64 = 16 * 1024 * 1024;
/// Maximum MIME parts traversed.
pub const MAX_SMIME_PARTS: usize = 32;
/// Maximum MIME headers retained per part.
pub const MAX_SMIME_HEADERS: usize = 64;
/// Maximum header line bytes.
pub const MAX_SMIME_HEADER_LINE: usize = 8 * 1024;
/// Maximum decoded CMS body bytes.
pub const MAX_SMIME_BODY_BYTES: usize = 8 * 1024 * 1024;

/// S/MIME audit failure.
#[derive(Debug)]
#[non_exhaustive]
pub enum SmimeError {
    /// The MIME or CMS framing is invalid.
    Invalid,
    /// The CMS content type is unsupported.
    Unsupported(&'static str),
    /// A retention cap was exceeded.
    LimitExceeded(&'static str),
}

impl std::fmt::Display for SmimeError {
    #[inline]
    fn fmt(&self, formatter: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        match self {
            Self::Invalid => formatter.write_str("invalid S/MIME message"),
            Self::Unsupported(what) => write!(formatter, "unsupported S/MIME content: {what}"),
            Self::LimitExceeded(what) => write!(formatter, "{what} limit exceeded"),
        }
    }
}

impl std::error::Error for SmimeError {
    #[inline]
    fn source(&self) -> Option<&(dyn std::error::Error + 'static)> {
        None
    }
}

/// Parsed S/MIME evidence.
#[derive(Debug)]
#[non_exhaustive]
pub struct SmimeAudit {
    media_type: String,
    protocol: Option<String>,
    smime_type: Option<String>,
    multipart: bool,
    encrypted: bool,
    signature_present: bool,
    parts: usize,
    certificates: Vec<CertificateSummary>,
    warnings: Vec<String>,
}

impl SmimeAudit {
    /// Returns the top-level media type.
    #[inline]
    #[must_use]
    pub fn media_type(&self) -> &str {
        &self.media_type
    }

    /// Returns the declared signature protocol.
    #[inline]
    #[must_use]
    pub fn protocol(&self) -> Option<&str> {
        self.protocol.as_deref()
    }

    /// Returns the declared `smime-type` parameter.
    #[inline]
    #[must_use]
    pub fn smime_type(&self) -> Option<&str> {
        self.smime_type.as_deref()
    }

    /// Returns `true` for a multipart message.
    #[inline]
    #[must_use]
    pub const fn multipart(&self) -> bool {
        self.multipart
    }

    /// Returns `true` for enveloped/encrypted content.
    #[inline]
    #[must_use]
    pub const fn encrypted(&self) -> bool {
        self.encrypted
    }

    /// Returns `true` when a CMS signature part was found.
    #[inline]
    #[must_use]
    pub const fn signature_present(&self) -> bool {
        self.signature_present
    }

    /// Returns the number of MIME parts traversed.
    #[inline]
    #[must_use]
    pub const fn parts(&self) -> usize {
        self.parts
    }

    /// Returns extracted certificates.
    #[inline]
    #[must_use]
    pub fn certificates(&self) -> &[CertificateSummary] {
        &self.certificates
    }

    /// Returns non-fatal parsing warnings.
    #[inline]
    #[must_use]
    pub fn warnings(&self) -> &[String] {
        &self.warnings
    }
}

/// Parses and inventories one S/MIME message.
///
/// # Errors
///
/// Returns [`SmimeError`] for malformed MIME/CMS framing, unsupported content,
/// or a cap violation.
#[inline]
#[must_use = "the result must be handled"]
pub fn audit_smime(data: &[u8]) -> Result<SmimeAudit, SmimeError> {
    if data.len() > usize::try_from(MAX_SMIME_FILE_BYTES).unwrap_or(usize::MAX) {
        return Err(SmimeError::LimitExceeded("S/MIME file"));
    }
    let (headers, body) = split_headers_body(data).ok_or(SmimeError::Invalid)?;
    let headers = parse_headers(headers)?;
    let (media_type, params) = parse_content_type(&headers);
    let mut audit = SmimeAudit {
        media_type: media_type.clone(),
        protocol: param(&params, "protocol").map(ToOwned::to_owned),
        smime_type: param(&params, "smime-type").map(ToOwned::to_owned),
        multipart: media_type.starts_with("multipart/"),
        encrypted: false,
        signature_present: false,
        parts: 0,
        certificates: Vec::new(),
        warnings: Vec::new(),
    };
    if media_type.starts_with("multipart/") {
        let boundary = param(&params, "boundary").ok_or(SmimeError::Invalid)?;
        let parts = split_multipart(body, boundary)?;
        for part in parts {
            audit.parts = audit.parts.saturating_add(1);
            if audit.parts > MAX_SMIME_PARTS {
                return Err(SmimeError::LimitExceeded("S/MIME part"));
            }
            let Some((part_headers, part_body)) = split_headers_body(part) else {
                continue;
            };
            let part_headers = parse_headers(part_headers)?;
            let (part_type, part_params) = parse_content_type(&part_headers);
            if is_signature_type(&part_type) {
                audit.signature_present = true;
                let decoded = decode_body(
                    part_body,
                    header(&part_headers, "content-transfer-encoding"),
                )?;
                extract_certificates(&decoded, &mut audit.certificates)?;
            } else if is_cms_type(&part_type) {
                if param(&part_params, "smime-type")
                    .is_some_and(|value| value.eq_ignore_ascii_case("enveloped-data"))
                {
                    audit.encrypted = true;
                } else {
                    let decoded = decode_body(
                        part_body,
                        header(&part_headers, "content-transfer-encoding"),
                    )?;
                    extract_certificates(&decoded, &mut audit.certificates)?;
                }
            }
        }
    } else if is_signature_type(&media_type) || is_cms_type(&media_type) {
        if audit
            .smime_type
            .as_deref()
            .is_some_and(|value| value.eq_ignore_ascii_case("enveloped-data"))
        {
            audit.encrypted = true;
        } else {
            let decoded = decode_body(body, header(&headers, "content-transfer-encoding"))?;
            audit.signature_present = media_type.contains("signature");
            extract_certificates(&decoded, &mut audit.certificates)?;
        }
    } else {
        return Err(SmimeError::Unsupported("non-CMS MIME type"));
    }
    Ok(audit)
}

fn extract_certificates(
    body: &[u8],
    certificates: &mut Vec<CertificateSummary>,
) -> Result<(), SmimeError> {
    let ders = parse_certificate_bundle(body).map_err(|_error| SmimeError::Invalid)?;
    let references: Vec<&[u8]> = ders.iter().map(Vec::as_slice).collect();
    let summaries =
        summarize_certificate_chain_ders(&references).map_err(|_error| SmimeError::Invalid)?;
    for certificate in summaries {
        if certificates.len() >= 256 {
            return Err(SmimeError::LimitExceeded("S/MIME certificate"));
        }
        certificates.push(certificate);
    }
    Ok(())
}

fn split_headers_body(data: &[u8]) -> Option<(&[u8], &[u8])> {
    let crlf = find(data, b"\r\n\r\n").map(|index| (index, 4_usize));
    let lf = find(data, b"\n\n").map(|index| (index, 2_usize));
    let (index, length) = match (crlf, lf) {
        (Some(left), Some(right)) if left.0 <= right.0 => left,
        (Some(_left), Some(right)) => right,
        (Some(left), None) => left,
        (None, Some(right)) => right,
        (None, None) => return None,
    };
    let body_start = index.checked_add(length)?;
    Some((data.get(..index)?, data.get(body_start..)?))
}

fn parse_headers(data: &[u8]) -> Result<Vec<(String, String)>, SmimeError> {
    let text = std::str::from_utf8(data).map_err(|_error| SmimeError::Invalid)?;
    let mut headers: Vec<(String, String)> = Vec::new();
    for line in text.lines() {
        if line.len() > MAX_SMIME_HEADER_LINE {
            return Err(SmimeError::LimitExceeded("S/MIME header"));
        }
        if line.starts_with(' ') || line.starts_with('\t') {
            if let Some((_name, value)) = headers.last_mut() {
                value.push(' ');
                value.push_str(line.trim());
            }
            continue;
        }
        if headers.len() >= MAX_SMIME_HEADERS {
            return Err(SmimeError::LimitExceeded("S/MIME header"));
        }
        if let Some((name, value)) = line.split_once(':') {
            headers.push((name.trim().to_ascii_lowercase(), value.trim().to_owned()));
        }
    }
    Ok(headers)
}

fn parse_content_type(headers: &[(String, String)]) -> (String, Vec<(String, String)>) {
    let Some(value) = header(headers, "content-type") else {
        return ("text/plain".to_owned(), Vec::new());
    };
    let mut parts = value.split(';');
    let media_type = parts.next().unwrap_or("").trim().to_ascii_lowercase();
    let mut params = Vec::new();
    for part in parts {
        if let Some((name, value)) = part.split_once('=') {
            params.push((
                name.trim().to_ascii_lowercase(),
                value.trim().trim_matches('"').to_owned(),
            ));
        }
    }
    (media_type, params)
}

fn header<'a>(headers: &'a [(String, String)], name: &str) -> Option<&'a str> {
    headers
        .iter()
        .find(|(header_name, _value)| header_name == name)
        .map(|(_name, value)| value.as_str())
}

fn param<'a>(params: &'a [(String, String)], name: &str) -> Option<&'a str> {
    params
        .iter()
        .find(|(param_name, _value)| param_name == name)
        .map(|(_name, value)| value.as_str())
}

fn split_multipart<'a>(body: &'a [u8], boundary: &str) -> Result<Vec<&'a [u8]>, SmimeError> {
    let mut delimiter = Vec::with_capacity(boundary.len().saturating_add(2));
    delimiter.extend_from_slice(b"--");
    delimiter.extend_from_slice(boundary.as_bytes());
    let mut parts = Vec::new();
    let mut position = 0_usize;
    let mut started = false;
    while let Some(index) = find(body.get(position..).ok_or(SmimeError::Invalid)?, &delimiter) {
        let start = position.checked_add(index).ok_or(SmimeError::Invalid)?;
        if started {
            let previous_start = position;
            let end = start;
            let part = body.get(previous_start..end).ok_or(SmimeError::Invalid)?;
            let part = part
                .strip_prefix(b"\r\n")
                .or_else(|| part.strip_prefix(b"\n"))
                .unwrap_or(part);
            let part = part
                .strip_suffix(b"\r\n")
                .or_else(|| part.strip_suffix(b"\n"))
                .unwrap_or(part);
            if !part.starts_with(b"--") && !part.is_empty() {
                parts.push(part);
                if parts.len() > MAX_SMIME_PARTS {
                    return Err(SmimeError::LimitExceeded("S/MIME part"));
                }
            }
        }
        started = true;
        let after = start
            .checked_add(delimiter.len())
            .ok_or(SmimeError::Invalid)?;
        let rest = body.get(after..).ok_or(SmimeError::Invalid)?;
        if rest.starts_with(b"--") {
            break;
        }
        position = after;
    }
    Ok(parts)
}

fn decode_body(body: &[u8], encoding: Option<&str>) -> Result<Vec<u8>, SmimeError> {
    if encoding.is_some_and(|value| value.eq_ignore_ascii_case("base64")) {
        let mut encoded = Vec::new();
        for byte in body {
            if !byte.is_ascii_whitespace() {
                encoded.push(*byte);
            }
        }
        let capacity = encoded
            .len()
            .checked_mul(3)
            .and_then(|value| value.checked_div(4))
            .and_then(|value| value.checked_add(3))
            .ok_or(SmimeError::LimitExceeded("S/MIME body"))?;
        if capacity > MAX_SMIME_BODY_BYTES {
            return Err(SmimeError::LimitExceeded("S/MIME body"));
        }
        let mut output = vec![0_u8; capacity];
        let length =
            base64::decode_into(&encoded, &mut output).map_err(|_error| SmimeError::Invalid)?;
        output.truncate(length);
        return Ok(output);
    }
    if find(body, b"-----BEGIN PKCS7-----").is_some() {
        return decode_pem(body);
    }
    if body.len() > MAX_SMIME_BODY_BYTES {
        return Err(SmimeError::LimitExceeded("S/MIME body"));
    }
    Ok(body.to_vec())
}

fn decode_pem(data: &[u8]) -> Result<Vec<u8>, SmimeError> {
    let begin = find(data, b"-----BEGIN PKCS7-----").ok_or(SmimeError::Invalid)?;
    let after = begin
        .checked_add(b"-----BEGIN PKCS7-----".len())
        .ok_or(SmimeError::Invalid)?;
    let tail = data.get(after..).ok_or(SmimeError::Invalid)?;
    let end = find(tail, b"-----END PKCS7-----").ok_or(SmimeError::Invalid)?;
    let body = tail.get(..end).ok_or(SmimeError::Invalid)?;
    let mut encoded = Vec::new();
    for line in body.split(|byte| *byte == b'\n') {
        let line = line.strip_suffix(b"\r").unwrap_or(line);
        if line.is_empty() || line.starts_with(b"=") || line.starts_with(b"-") {
            continue;
        }
        if !line
            .iter()
            .all(|byte| byte.is_ascii_alphanumeric() || matches!(byte, b'+' | b'/' | b'='))
        {
            continue;
        }
        encoded.extend_from_slice(line);
    }
    let capacity = encoded
        .len()
        .checked_mul(3)
        .and_then(|value| value.checked_div(4))
        .and_then(|value| value.checked_add(3))
        .ok_or(SmimeError::LimitExceeded("S/MIME body"))?;
    let mut output = vec![0_u8; capacity];
    let length =
        base64::decode_into(&encoded, &mut output).map_err(|_error| SmimeError::Invalid)?;
    output.truncate(length);
    Ok(output)
}

fn is_signature_type(media_type: &str) -> bool {
    media_type.contains("pkcs7-signature") || media_type.ends_with("pkcs7-signature")
}

fn is_cms_type(media_type: &str) -> bool {
    media_type.contains("pkcs7-mime") || media_type.contains("cms")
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
        clippy::indexing_slicing,
        clippy::panic,
        clippy::unwrap_used
    )]

    use super::{SmimeError, audit_smime};

    #[test]
    fn extracts_certificates_from_signed_message() {
        let audit = audit_smime(include_bytes!("../tests/fixtures/signed.eml")).expect("smime");
        assert!(audit.multipart());
        assert!(audit.signature_present());
        assert_eq!(audit.certificates().len(), 1);
        assert_eq!(audit.certificates()[0].subject_cn(), Some("localhost"));
    }

    #[test]
    fn rejects_non_cms_and_malformed_messages() {
        assert!(matches!(
            audit_smime(b"Content-Type: text/plain\n\nhello"),
            Err(SmimeError::Unsupported(_))
        ));
        assert!(audit_smime(b"not a message").is_err());
    }
}
