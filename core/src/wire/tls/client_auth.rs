//! TLS 1.3 client certificate signing path for mutual TLS.
//!
//! Builds the `Certificate` and `CertificateVerify` handshake bodies and signs
//! the RFC 8446 client `CertificateVerify` context. Private-key selection is
//! explicit; no key material is retained or logged.

use crate::crypto::ecdsa::{sign_p256, sign_p384, sign_p521};
use crate::crypto::ed25519::sign_ed25519;
use crate::crypto::rsa::{Digest, sign_pss_with_salt};
use crate::error::Error;
use crate::limits::{MAX_CERTIFICATE_CHAIN_BYTES, MAX_CERTIFICATES};
use crate::wire::writer::Writer;

/// RFC 8446 client `CertificateVerify` context string.
pub const TLS13_CLIENT_CERTIFICATE_VERIFY_CONTEXT: &[u8] = b"TLS 1.3, client CertificateVerify";

const ECDSA_P256_SHA256: u16 = 0x0403;
const ECDSA_P384_SHA384: u16 = 0x0503;
const ECDSA_P521_SHA512: u16 = 0x0603;
const RSA_PSS_SHA256: u16 = 0x0804;
const RSA_PSS_SHA384: u16 = 0x0805;
const RSA_PSS_SHA512: u16 = 0x0806;
const ED25519: u16 = 0x0807;

/// Client certificate private-key material accepted by the signing path.
#[derive(Debug, Clone, Copy)]
#[non_exhaustive]
pub enum ClientAuthKey<'a> {
    /// Ed25519 32-byte seed.
    Ed25519(&'a [u8; 32]),
    /// P-256 secret scalar.
    P256(&'a [u8; 32]),
    /// P-384 secret scalar.
    P384(&'a [u8; 48]),
    /// P-521 secret scalar.
    P521(&'a [u8; 66]),
    /// RSA-PSS key material with unsigned big-endian modulus and exponent.
    RsaPss {
        /// RSA modulus without a sign octet.
        modulus: &'a [u8],
        /// RSA private exponent without a sign octet.
        private_exponent: &'a [u8],
    },
}

impl ClientAuthKey<'_> {
    /// Returns the preferred TLS 1.3 signature scheme.
    #[inline]
    #[must_use]
    pub const fn preferred_scheme(&self) -> u16 {
        match self {
            Self::Ed25519(_) => ED25519,
            Self::P256(_) => ECDSA_P256_SHA256,
            Self::P384(_) => ECDSA_P384_SHA384,
            Self::P521(_) => ECDSA_P521_SHA512,
            Self::RsaPss { .. } => RSA_PSS_SHA256,
        }
    }

    /// Returns `true` when the key can produce the requested scheme.
    #[inline]
    #[must_use]
    pub const fn supports_scheme(&self, scheme: u16) -> bool {
        match self {
            Self::Ed25519(_) => scheme == ED25519,
            Self::P256(_) => scheme == ECDSA_P256_SHA256,
            Self::P384(_) => scheme == ECDSA_P384_SHA384,
            Self::P521(_) => scheme == ECDSA_P521_SHA512,
            Self::RsaPss { .. } => {
                matches!(scheme, RSA_PSS_SHA256 | RSA_PSS_SHA384 | RSA_PSS_SHA512)
            }
        }
    }
}

/// Builds the signed input for a client `CertificateVerify`.
///
/// The output is `64 * 0x20 || context || 0x00 || transcript_hash`.
///
/// # Errors
///
/// Returns [`Error::UnsupportedKey`] for an empty or oversized transcript
/// hash and [`Error::OutputTooSmall`] when the output cannot hold the input.
#[inline]
#[must_use = "the result must be handled"]
pub fn client_certificate_verify_input(
    transcript_hash: &[u8],
    output: &mut [u8],
) -> Result<usize, Error> {
    if transcript_hash.is_empty() || transcript_hash.len() > 64 {
        return Err(Error::UnsupportedKey);
    }
    let mut writer = Writer::new(output);
    writer.write_bytes(&[0x20_u8; 64])?;
    writer.write_bytes(TLS13_CLIENT_CERTIFICATE_VERIFY_CONTEXT)?;
    writer.write_u8(0)?;
    writer.write_bytes(transcript_hash)?;
    Ok(writer.position())
}

/// Signs a client `CertificateVerify` and returns the raw signature length.
///
/// `salt` is used only for RSA-PSS and must equal the digest length of the
/// selected scheme.
///
/// # Errors
///
/// Returns [`Error::UnsupportedKey`] when the key and scheme do not match or
/// the salt length is wrong, and normal size errors for the output buffer.
#[inline]
#[must_use = "the result must be handled"]
pub fn sign_client_certificate_verify(
    key: ClientAuthKey<'_>,
    scheme: u16,
    transcript_hash: &[u8],
    salt: &[u8],
    signature: &mut [u8],
) -> Result<usize, Error> {
    if !key.supports_scheme(scheme) {
        return Err(Error::UnsupportedKey);
    }
    let mut input = [0_u8; 192];
    let input_length = client_certificate_verify_input(transcript_hash, &mut input)?;
    let message = input.get(..input_length).ok_or(Error::Invariant)?;
    match key {
        ClientAuthKey::Ed25519(secret) => {
            let value = sign_ed25519(secret, message)?;
            signature
                .get_mut(..value.len())
                .ok_or(Error::OutputTooSmall)?
                .copy_from_slice(&value);
            Ok(value.len())
        }
        ClientAuthKey::P256(secret) => {
            let value = sign_p256(secret, message)?;
            let (r, s) = value.split_at(32);
            write_ecdsa_signature_der(r, s, signature)
        }
        ClientAuthKey::P384(secret) => {
            let value = sign_p384(secret, message)?;
            let (r, s) = value.split_at(48);
            write_ecdsa_signature_der(r, s, signature)
        }
        ClientAuthKey::P521(secret) => {
            let value = sign_p521(secret, message)?;
            let (r, s) = value.split_at(66);
            write_ecdsa_signature_der(r, s, signature)
        }
        ClientAuthKey::RsaPss {
            modulus,
            private_exponent,
        } => {
            let digest = match scheme {
                RSA_PSS_SHA256 => Digest::Sha256,
                RSA_PSS_SHA384 => Digest::Sha384,
                RSA_PSS_SHA512 => Digest::Sha512,
                _ => return Err(Error::UnsupportedKey),
            };
            let expected_salt = match digest {
                Digest::Sha1 => 20,
                Digest::Sha256 => 32,
                Digest::Sha384 => 48,
                Digest::Sha512 => 64,
            };
            if salt.len() != expected_salt {
                return Err(Error::UnsupportedKey);
            }
            sign_pss_with_salt(
                modulus,
                private_exponent,
                digest,
                digest,
                salt,
                message,
                signature,
            )?;
            Ok(modulus.len())
        }
    }
}

/// Writes a TLS 1.3 client `Certificate` body.
///
/// An empty chain writes the empty-certificate form used to decline client
/// authentication.
///
/// # Errors
///
/// Returns [`Error::UnsupportedKey`] for an oversized context or chain,
/// [`Error::InvalidCertificateChain`] for an empty certificate entry, and
/// normal output or length errors.
#[inline]
#[must_use = "the result must be handled"]
pub fn write_client_certificate(
    context: &[u8],
    chain: &[&[u8]],
    output: &mut [u8],
) -> Result<usize, Error> {
    if context.len() > 255 || chain.len() > MAX_CERTIFICATES {
        return Err(Error::UnsupportedKey);
    }
    let mut writer = Writer::new(output);
    writer.write_u8(u8::try_from(context.len()).map_err(|_error| Error::LengthOverflow)?)?;
    writer.write_bytes(context)?;
    let list_length_offset = writer.reserve_u24()?;
    let list_start = writer.position();
    for certificate in chain {
        if certificate.is_empty() {
            return Err(Error::InvalidCertificateChain);
        }
        write_u24(&mut writer, certificate.len())?;
        writer.write_bytes(certificate)?;
        writer.write_u16(0)?;
    }
    let list_length = writer.position().saturating_sub(list_start);
    if list_length > MAX_CERTIFICATE_CHAIN_BYTES {
        return Err(Error::LimitExceeded);
    }
    writer.patch_u24(
        list_length_offset,
        u32::try_from(list_length).map_err(|_error| Error::LengthOverflow)?,
    )?;
    Ok(writer.position())
}

/// Writes a TLS 1.3 client `CertificateVerify` body.
///
/// # Errors
///
/// Returns [`Error::LengthOverflow`] for a signature longer than `u16::MAX` or
/// normal output errors.
#[inline]
#[must_use = "the result must be handled"]
pub fn write_client_certificate_verify(
    scheme: u16,
    signature: &[u8],
    output: &mut [u8],
) -> Result<usize, Error> {
    let length = u16::try_from(signature.len()).map_err(|_error| Error::LengthOverflow)?;
    let mut writer = Writer::new(output);
    writer.write_u16(scheme)?;
    writer.write_u16(length)?;
    writer.write_bytes(signature)?;
    Ok(writer.position())
}

fn write_u24(writer: &mut Writer<'_>, value: usize) -> Result<(), Error> {
    let bytes = u32::try_from(value)
        .map_err(|_error| Error::LengthOverflow)?
        .to_be_bytes();
    writer.write_bytes(bytes.get(1..).ok_or(Error::Invariant)?)
}

/// Writes a DER `SEQUENCE { r INTEGER, s INTEGER }` ECDSA signature.
///
/// # Errors
///
/// Returns [`Error::OutputTooSmall`] when the output cannot hold the encoding.
#[inline]
#[must_use = "the result must be handled"]
pub fn write_ecdsa_signature_der(r: &[u8], s: &[u8], output: &mut [u8]) -> Result<usize, Error> {
    let r = trim_leading_zeros(r);
    let s = trim_leading_zeros(s);
    let r_padding = usize::from(r.first().is_some_and(|byte| byte & 0x80 != 0));
    let s_padding = usize::from(s.first().is_some_and(|byte| byte & 0x80 != 0));
    let r_length = r.len().saturating_add(r_padding);
    let s_length = s.len().saturating_add(s_padding);
    let content_length = r_length.saturating_add(s_length).saturating_add(4);
    let mut writer = Writer::new(output);
    writer.write_u8(0x30)?;
    if content_length < 128 {
        writer.write_u8(u8::try_from(content_length).map_err(|_error| Error::LengthOverflow)?)?;
    } else if content_length < 256 {
        writer.write_u8(0x81)?;
        writer.write_u8(u8::try_from(content_length).map_err(|_error| Error::LengthOverflow)?)?;
    } else {
        writer.write_u8(0x82)?;
        writer.write_u16(u16::try_from(content_length).map_err(|_error| Error::LengthOverflow)?)?;
    }
    write_ecdsa_integer(&mut writer, r, r_padding)?;
    write_ecdsa_integer(&mut writer, s, s_padding)?;
    Ok(writer.position())
}

fn write_ecdsa_integer(writer: &mut Writer<'_>, value: &[u8], padding: usize) -> Result<(), Error> {
    writer.write_u8(0x02)?;
    let length = value.len().saturating_add(padding);
    writer.write_u8(u8::try_from(length).map_err(|_error| Error::LengthOverflow)?)?;
    if padding == 1 {
        writer.write_u8(0)?;
    }
    writer.write_bytes(value)
}

fn trim_leading_zeros(value: &[u8]) -> &[u8] {
    let mut start = 0_usize;
    while start.saturating_add(1) < value.len() && value.get(start) == Some(&0) {
        start = start.saturating_add(1);
    }
    value.get(start..).unwrap_or(&[])
}

#[cfg(test)]
mod tests {
    #![allow(
        clippy::arithmetic_side_effects,
        clippy::expect_used,
        clippy::indexing_slicing,
        clippy::panic,
        clippy::std_instead_of_alloc,
        clippy::unwrap_used
    )]

    use super::{
        ClientAuthKey, client_certificate_verify_input, sign_client_certificate_verify,
        write_client_certificate, write_client_certificate_verify,
    };
    use crate::crypto::ecdsa::{
        ecdh_public_p256, ecdh_public_p384, ecdh_public_p521, verify_p256, verify_p384, verify_p521,
    };
    use crate::crypto::ed25519::verify_ed25519;
    use crate::crypto::rsa::{Digest, verify_pss};
    use crate::error::Error;
    use crate::wire::tls::tls13_certificate::Tls13CertificateMessage;
    use crate::x509::keys::EcdsaSignature;
    use std::vec::Vec;

    const ED25519_SECRET: [u8; 32] = [
        0x9d, 0x61, 0xb1, 0x9d, 0xef, 0xfd, 0x5a, 0x60, 0xba, 0x84, 0x4a, 0xf4, 0x92, 0xec, 0x2c,
        0xc4, 0x44, 0x49, 0xc5, 0x69, 0x7b, 0x32, 0x69, 0x19, 0x70, 0x3b, 0xac, 0x03, 0x1c, 0xae,
        0x7f, 0x60,
    ];
    const ED25519_PUBLIC: [u8; 32] = [
        0xd7, 0x5a, 0x98, 0x01, 0x82, 0xb1, 0x0a, 0xb7, 0xd5, 0x4b, 0xfe, 0xd3, 0xc9, 0x64, 0x07,
        0x3a, 0x0e, 0xe1, 0x72, 0xf3, 0xda, 0xa6, 0x23, 0x25, 0xaf, 0x02, 0x1a, 0x68, 0xf7, 0x07,
        0x51, 0x1a,
    ];

    fn signed_input(hash: &[u8]) -> Vec<u8> {
        let mut input = [0_u8; 192];
        let length = client_certificate_verify_input(hash, &mut input).expect("input");
        input[..length].to_vec()
    }

    #[test]
    fn signs_ed25519_client_certificate_verify() {
        let hash = [0x55_u8; 32];
        let mut signature = [0_u8; 64];
        let length = sign_client_certificate_verify(
            ClientAuthKey::Ed25519(&ED25519_SECRET),
            0x0807,
            &hash,
            &[],
            &mut signature,
        )
        .expect("sign");
        assert_eq!(length, 64);
        assert_eq!(
            verify_ed25519(&signed_input(&hash), &signature, &ED25519_PUBLIC),
            Ok(true)
        );

        let mut body = [0_u8; 80];
        let length = write_client_certificate_verify(0x0807, &signature, &mut body).expect("body");
        assert_eq!(body.get(..4), Some(&[0x08, 0x07, 0x00, 0x40][..]));
        assert_eq!(length, 68);
    }

    #[test]
    fn signs_ecdsa_client_certificate_verify() {
        let hash = [0x66_u8; 48];

        let secret256 = [0x11_u8; 32];
        let public256 = ecdh_public_p256(&secret256).expect("p256 public");
        let mut signature = [0_u8; 128];
        let length = sign_client_certificate_verify(
            ClientAuthKey::P256(&secret256),
            0x0403,
            &hash,
            &[],
            &mut signature,
        )
        .expect("p256 sign");
        let parsed =
            EcdsaSignature::parse(signature.get(..length).expect("p256 der")).expect("p256 parse");
        assert_eq!(
            verify_p256(&signed_input(&hash), parsed.r(), parsed.s(), &public256),
            Ok(true)
        );

        let secret384 = [0x22_u8; 48];
        let public384 = ecdh_public_p384(&secret384).expect("p384 public");
        let mut signature = [0_u8; 144];
        let length = sign_client_certificate_verify(
            ClientAuthKey::P384(&secret384),
            0x0503,
            &hash,
            &[],
            &mut signature,
        )
        .expect("p384 sign");
        let parsed =
            EcdsaSignature::parse(signature.get(..length).expect("p384 der")).expect("p384 parse");
        assert_eq!(
            verify_p384(&signed_input(&hash), parsed.r(), parsed.s(), &public384),
            Ok(true)
        );

        let mut secret521 = [0x33_u8; 66];
        secret521[0] = 1;
        let public521 = ecdh_public_p521(&secret521).expect("p521 public");
        let mut signature = [0_u8; 160];
        let length = sign_client_certificate_verify(
            ClientAuthKey::P521(&secret521),
            0x0603,
            &hash,
            &[],
            &mut signature,
        )
        .expect("p521 sign");
        let parsed =
            EcdsaSignature::parse(signature.get(..length).expect("p521 der")).expect("p521 parse");
        assert_eq!(
            verify_p521(&signed_input(&hash), parsed.r(), parsed.s(), &public521),
            Ok(true)
        );
    }

    #[test]
    fn signs_rsa_pss_client_certificate_verify() {
        let modulus = hex_bytes(concat!(
            "ee2eddc5a1ea2904e07c957ed4cfd02ca54f9e3efe26758e90572125cc989952",
            "e01c81c8df81d5d4b22622451e3056622ee69aa0faff553ec77019c52e3989f2",
            "1f132ecb7860c44d957fd3b9e34827ce270a8ff10381fb3e186c927474713771",
            "fb7659c6d55a03dc0e943289a2e2b9a39fd052559a690e78f59459987b8c8659"
        ));
        let exponent = [0x01_u8, 0x00, 0x01];
        let private_exponent = hex_bytes(concat!(
            "38417b81ed4f3826fdba8f38a89cf8c742b83e61147812f5fc238821bc64227a",
            "8f924c191ca936cf08d0b6f16a42f274382da141fa668a44cca82e7e02fff613",
            "7409c8bde68f0ea6bf541bc1365e68259da9066686e34b0e4f5e57457576203b",
            "9c30912b45a36c9664cb3066d1032ce59df2888624446db7a10bdfb953af91fd"
        ));
        let hash = [0x77_u8; 32];
        let salt = [0x5a_u8; 32];
        let mut signature = std::vec![0_u8; modulus.len()];
        let length = sign_client_certificate_verify(
            ClientAuthKey::RsaPss {
                modulus: &modulus,
                private_exponent: &private_exponent,
            },
            0x0804,
            &hash,
            &salt,
            &mut signature,
        )
        .expect("rsa sign");
        assert_eq!(length, modulus.len());
        assert_eq!(
            verify_pss(
                &modulus,
                &exponent,
                Digest::Sha256,
                Digest::Sha256,
                salt.len(),
                &signed_input(&hash),
                &signature,
            ),
            Ok(true)
        );

        let mut short_salt = std::vec![0_u8; modulus.len()];
        assert_eq!(
            sign_client_certificate_verify(
                ClientAuthKey::RsaPss {
                    modulus: &modulus,
                    private_exponent: &private_exponent,
                },
                0x0804,
                &hash,
                &[0x5a_u8; 31],
                &mut short_salt,
            ),
            Err(Error::UnsupportedKey)
        );
    }

    #[test]
    fn writes_client_certificate_chain() {
        let context = [0x11_u8, 0x22];
        let chain = [&[0x30, 0x01][..], &[0x30, 0x02, 0x03][..]];
        let mut body = [0_u8; 64];
        let length = write_client_certificate(&context, &chain, &mut body).expect("certificate");
        let mut message =
            Tls13CertificateMessage::parse(body.get(..length).expect("body")).expect("parse");
        assert_eq!(message.context(), context);
        assert_eq!(message.next_certificate(), Ok(Some(&[0x30, 0x01][..])));
        assert_eq!(
            message.next_certificate(),
            Ok(Some(&[0x30, 0x02, 0x03][..]))
        );
        assert_eq!(message.next_certificate(), Ok(None));

        let empty = write_client_certificate(&context, &[], &mut body).expect("empty");
        assert_eq!(empty, 6);
    }

    fn hex_bytes(text: &str) -> Vec<u8> {
        let mut output = Vec::new();
        let mut index = 0_usize;
        while index + 1 < text.len() {
            let pair = text.get(index..index + 2).expect("pair");
            output.push(u8::from_str_radix(pair, 16).expect("hex"));
            index += 2;
        }
        output
    }
}
