//! Bounded `ClientHello` construction for the four TLS probe variants.

use crate::error::Error;
use crate::wire::writer::Writer;

const RECORD_HANDSHAKE: u8 = 22;
const HANDSHAKE_CLIENT_HELLO: u8 = 1;
const RECORD_VERSION: u16 = 0x0301;

const EXT_SERVER_NAME: u16 = 0;
const EXT_STATUS_REQUEST: u16 = 5;
const EXT_SUPPORTED_GROUPS: u16 = 10;
const EXT_EC_POINT_FORMATS: u16 = 11;
const EXT_SIGNATURE_ALGORITHMS: u16 = 13;
const EXT_ALPN: u16 = 16;
const EXT_SUPPORTED_VERSIONS: u16 = 43;
const EXT_KEY_SHARE: u16 = 51;

const TLS13_ALPN: &[&[u8]] = &[b"h2", b"http/1.1"];
const HTTPS_ALPN: &[&[u8]] = &[b"h2", b"http/1.1"];

const PQC_CIPHERS: &[u16] = &[0x1301, 0x1302, 0x1303];
const PQC_GROUPS: &[u16] = &[
    0x11eb, 0x11ec, 0x11ed, 0x0200, 0x0201, 0x0202, 0x001d, 0x0017, 0x0018,
];
const PQC_KEY_SHARE_GROUPS: &[u16] = &[0x11eb, 0x11ec, 0x11ed, 0x0200, 0x0201, 0x0202];
const PQC_SHARE_X25519_MLKEM768: usize = 1_216;
const PQC_SHARE_SECP256R1_MLKEM768: usize = 1_249;
const PQC_SHARE_SECP384R1_MLKEM1024: usize = 1_665;
const PQC_SHARE_MLKEM512: usize = 800;
const PQC_SHARE_MLKEM768: usize = 1_184;
const PQC_SHARE_MLKEM1024: usize = 1_568;
const TLS13_CIPHERS: &[u16] = &[0x1301, 0x1302, 0x1303];
const ECH_CIPHERS: &[u16] = &[0x1301, 0x1303];
const ECH_GROUPS: &[u16] = &[0x001d, 0x0017];
const TLS13_GROUPS: &[u16] = &[0x001d, 0x0017, 0x0018, 0x0019];
const X25519: u16 = 0x001d;
const X25519_KEY_BYTES: usize = 32;
const MODERN_SIGNATURE_ALGORITHMS: &[u16] = &[
    0x0807, 0x0804, 0x0805, 0x0806, 0x0403, 0x0503, 0x0603, 0x0401, 0x0501, 0x0601,
];
const LEGACY_CIPHERS: &[u16] = &[0x000a, 0x002f, 0x0035];
const STATIC_RSA_CIPHERS: &[u16] = &[0x009c, 0x009d, 0x002f, 0x0035, 0x003c, 0x003d];
const CERTIFICATE_CIPHERS: &[u16] = &[
    0xc02f, 0xc030, 0xc02b, 0xc02c, 0xcca8, 0xcca9, 0x009c, 0x009d, 0xc027, 0xc023, 0xc028, 0xc024,
    0xc013, 0xc009, 0xc014, 0xc00a, 0x009e, 0x009f, 0x00a2, 0x00a3, 0x0067, 0x006b, 0xccaa, 0x003c,
    0x003d, 0x002f, 0x0035,
];
const CERTIFICATE_GROUPS: &[u16] = &[0x001d, 0x0017, 0x0018, 0x0019];
const TLS12_SIGNATURE_ALGORITHMS: &[u16] = &[
    0x0403, 0x0503, 0x0603, 0x0401, 0x0501, 0x0601, 0x0804, 0x0805, 0x0806, 0x0807,
];
const TLS13_VERSIONS: &[u16] = &[0x0304];

/// TLS probe variant.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
#[non_exhaustive]
pub enum Probe {
    /// TLS 1.3 with hybrid/pure PQC groups and a PQC key share.
    PqcHybrid,
    /// TLS 1.0 with 3DES and a legacy RSA key exchange.
    Legacy,
    /// TLS 1.1 with legacy cipher suites.
    Tls11,
    /// `SSLv3` with 3DES and RSA key exchange.
    Ssl3,
    /// TLS 1.2 with only a static-RSA cipher suite.
    StaticRsa,
    /// TLS 1.2 with modern ECDHE suites for plaintext certificate capture.
    CertificateRead,
    /// TLS 1.3 with `X25519`, `TLS_AES_128_GCM_SHA256`, and
    /// `TLS_CHACHA20_POLY1305_SHA256` so the encrypted certificate flight can
    /// be decrypted.
    Tls13Certificate,
    /// TLS 1.3 with an Encrypted `ClientHello` outer/inner pair.
    Ech,
}

/// Caller-provided key share for the PQC probe.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
#[non_exhaustive]
pub struct KeyShareInput<'a> {
    group: u16,
    key_exchange: &'a [u8],
}

impl<'a> KeyShareInput<'a> {
    /// Creates a key-share input.
    #[inline]
    #[must_use]
    pub const fn new(group: u16, key_exchange: &'a [u8]) -> Self {
        Self {
            group,
            key_exchange,
        }
    }

    /// Returns the named group.
    #[inline]
    #[must_use]
    pub const fn group(&self) -> u16 {
        self.group
    }

    /// Returns the key-exchange bytes.
    #[inline]
    #[must_use]
    pub const fn key_exchange(&self) -> &'a [u8] {
        self.key_exchange
    }
}

#[allow(clippy::struct_excessive_bools)] // Independent profile capability flags.
#[derive(Debug, Clone, Copy)]
struct Profile {
    legacy_version: u16,
    ciphers: &'static [u16],
    groups: &'static [u16],
    signature_algorithms: &'static [u16],
    versions: &'static [u16],
    ec_point_formats: bool,
    alpn: Option<&'static [&'static [u8]]>,
    status_request: bool,
    extended_master_secret: bool,
    include_extensions: bool,
}

const PQC_PROFILE: Profile = Profile {
    legacy_version: 0x0303,
    ciphers: PQC_CIPHERS,
    groups: PQC_GROUPS,
    signature_algorithms: MODERN_SIGNATURE_ALGORITHMS,
    versions: TLS13_VERSIONS,
    ec_point_formats: false,
    alpn: None,
    status_request: false,
    extended_master_secret: false,
    include_extensions: true,
};

const LEGACY_PROFILE: Profile = Profile {
    legacy_version: 0x0301,
    ciphers: LEGACY_CIPHERS,
    groups: &[],
    signature_algorithms: &[],
    versions: &[],
    ec_point_formats: false,
    alpn: None,
    status_request: false,
    extended_master_secret: true,
    include_extensions: true,
};

const TLS11_PROFILE: Profile = Profile {
    legacy_version: 0x0302,
    ciphers: LEGACY_CIPHERS,
    groups: &[],
    signature_algorithms: &[],
    versions: &[],
    ec_point_formats: false,
    alpn: None,
    status_request: false,
    extended_master_secret: true,
    include_extensions: true,
};

const SSL3_PROFILE: Profile = Profile {
    legacy_version: 0x0300,
    ciphers: &[0x000a],
    groups: &[],
    signature_algorithms: &[],
    versions: &[],
    ec_point_formats: false,
    alpn: None,
    status_request: false,
    extended_master_secret: false,
    include_extensions: false,
};

const STATIC_RSA_PROFILE: Profile = Profile {
    legacy_version: 0x0303,
    ciphers: STATIC_RSA_CIPHERS,
    groups: &[],
    signature_algorithms: TLS12_SIGNATURE_ALGORITHMS,
    versions: &[],
    ec_point_formats: false,
    alpn: None,
    status_request: false,
    extended_master_secret: false,
    include_extensions: true,
};

const CERTIFICATE_PROFILE: Profile = Profile {
    legacy_version: 0x0303,
    ciphers: CERTIFICATE_CIPHERS,
    groups: CERTIFICATE_GROUPS,
    signature_algorithms: TLS12_SIGNATURE_ALGORITHMS,
    versions: &[],
    ec_point_formats: true,
    alpn: None,
    status_request: true,
    extended_master_secret: false,
    include_extensions: true,
};

const TLS13_CHACHA_PROFILE: Profile = Profile {
    legacy_version: 0x0303,
    ciphers: TLS13_CIPHERS,
    groups: TLS13_GROUPS,
    signature_algorithms: MODERN_SIGNATURE_ALGORITHMS,
    versions: TLS13_VERSIONS,
    ec_point_formats: false,
    alpn: Some(TLS13_ALPN),
    status_request: true,
    extended_master_secret: false,
    include_extensions: true,
};

const ECH_PROFILE: Profile = Profile {
    legacy_version: 0x0303,
    ciphers: ECH_CIPHERS,
    groups: ECH_GROUPS,
    signature_algorithms: MODERN_SIGNATURE_ALGORITHMS,
    versions: TLS13_VERSIONS,
    ec_point_formats: false,
    alpn: Some(TLS13_ALPN),
    status_request: false,
    extended_master_secret: false,
    include_extensions: true,
};

const HTTPS_PROFILE: Profile = Profile {
    legacy_version: 0x0303,
    ciphers: TLS13_CIPHERS,
    groups: TLS13_GROUPS,
    signature_algorithms: MODERN_SIGNATURE_ALGORITHMS,
    versions: TLS13_VERSIONS,
    ec_point_formats: false,
    alpn: Some(HTTPS_ALPN),
    status_request: false,
    extended_master_secret: false,
    include_extensions: true,
};

/// Writes a complete TLS record containing one `ClientHello`.
///
/// The caller supplies the 32-byte random and, for [`Probe::PqcHybrid`], a
/// wire-valid X25519MLKEM768 or pure ML-KEM key share. The function never
/// allocates.
///
/// # Errors
///
/// Returns [`Error::InvalidClientHello`] for invalid inputs,
/// [`Error::MissingKeyShare`] when the PQC probe lacks a key share,
/// [`Error::OutputTooSmall`] when the output buffer cannot hold the record,
/// or [`Error::LengthOverflow`] when a length cannot be encoded.
#[inline]
#[must_use = "the result must be handled"]
pub fn write_client_hello(
    probe: Probe,
    server_name: Option<&str>,
    random: &[u8; 32],
    key_share: Option<KeyShareInput<'_>>,
    output: &mut [u8],
) -> Result<usize, Error> {
    let profile = profile_for(probe);
    let key_share = validate_key_share(probe, key_share)?;
    write_profile(
        profile,
        server_name,
        random,
        key_share.as_slice(),
        None,
        None,
        output,
    )
}

/// Writes a TLS 1.3 `ClientHello` offering `h2` and `http/1.1` ALPN.
///
/// # Errors
///
/// Returns [`Error::InvalidClientHello`] or [`Error::MissingKeyShare`] for an
/// invalid X25519 share, [`Error::OutputTooSmall`] when the record does not
/// fit, or [`Error::LengthOverflow`] for unencodable lengths.
#[inline]
#[must_use = "the result must be handled"]
pub fn write_https_client_hello(
    server_name: Option<&str>,
    random: &[u8; 32],
    key_shares: &[KeyShareInput<'_>],
    output: &mut [u8],
) -> Result<usize, Error> {
    if key_shares.is_empty() {
        return Err(Error::MissingKeyShare);
    }
    if key_shares
        .iter()
        .any(|share| !TLS13_GROUPS.contains(&share.group()) || share.key_exchange().is_empty())
    {
        return Err(Error::InvalidClientHello);
    }
    write_profile(
        HTTPS_PROFILE,
        server_name,
        random,
        key_shares,
        None,
        None,
        output,
    )
}

/// Writes a TLS 1.3 `ClientHello` with one or more initial key shares.
///
/// # Errors
///
/// Returns [`Error::MissingKeyShare`] for an empty list,
/// [`Error::InvalidClientHello`] for unsupported groups or lengths, and the
/// normal output errors.
#[inline]
#[must_use = "the result must be handled"]
pub fn write_tls13_client_hello(
    server_name: Option<&str>,
    random: &[u8; 32],
    key_shares: &[KeyShareInput<'_>],
    output: &mut [u8],
) -> Result<usize, Error> {
    validate_tls13_shares(key_shares)?;
    write_profile(
        profile_for(Probe::Tls13Certificate),
        server_name,
        random,
        key_shares,
        None,
        None,
        output,
    )
}

/// Writes a TLS 1.3 `ClientHello` for an Encrypted `ClientHello` component.
///
/// Only `X25519` key shares are accepted because the ECH profile deliberately
/// limits itself to SHA-256 cipher suites and the mandatory HPKE group.
///
/// # Errors
///
/// Returns [`Error::MissingKeyShare`] or [`Error::InvalidClientHello`] for an
/// invalid share, plus the normal record and output errors.
#[inline]
#[must_use = "the result must be handled"]
pub fn write_ech_client_hello(
    server_name: Option<&str>,
    random: &[u8; 32],
    key_shares: &[KeyShareInput<'_>],
    alpn: &[&[u8]],
    output: &mut [u8],
) -> Result<usize, Error> {
    write_ech_client_hello_with_cookie(server_name, random, key_shares, None, alpn, output)
}

/// Writes an ECH `ClientHello` with an optional cookie extension.
///
/// # Errors
///
/// Returns the same errors as [`write_ech_client_hello`].
#[inline]
#[allow(clippy::too_many_arguments)] // ECH retry context is explicit.
pub fn write_ech_client_hello_with_cookie(
    server_name: Option<&str>,
    random: &[u8; 32],
    key_shares: &[KeyShareInput<'_>],
    cookie: Option<&[u8]>,
    alpn: &[&[u8]],
    output: &mut [u8],
) -> Result<usize, Error> {
    let Some(share) = key_shares.first() else {
        return Err(Error::MissingKeyShare);
    };
    if key_shares.len() != 1
        || !matches!(
            (share.group(), share.key_exchange().len()),
            (X25519, X25519_KEY_BYTES) | (0x0017, 65)
        )
    {
        return Err(Error::InvalidClientHello);
    }
    write_profile(
        ECH_PROFILE,
        server_name,
        random,
        key_shares,
        cookie,
        Some(alpn),
        output,
    )
}

/// Writes a second `ClientHello` after `HelloRetryRequest` for a selected probe.
///
/// The profile keeps the original supported-group list while replacing the key
/// share with the group selected by the server. This is used by the PQC probe,
/// whose supported groups include hybrid and pure ML-KEM codepoints.
///
/// # Errors
///
/// Returns [`Error::MissingKeyShare`] or [`Error::InvalidClientHello`] for an
/// invalid share, plus the normal record, cookie, and output errors.
#[inline]
#[must_use = "the result must be handled"]
pub fn write_client_hello_hrr(
    probe: Probe,
    server_name: Option<&str>,
    random: &[u8; 32],
    key_share: KeyShareInput<'_>,
    cookie: Option<&[u8]>,
    output: &mut [u8],
) -> Result<usize, Error> {
    let share = if probe == Probe::PqcHybrid {
        if !PQC_GROUPS.contains(&key_share.group()) || !valid_tls13_share(&key_share) {
            return Err(Error::InvalidClientHello);
        }
        key_share
    } else {
        validate_key_share(probe, Some(key_share))?.ok_or(Error::MissingKeyShare)?
    };
    write_profile(
        profile_for(probe),
        server_name,
        random,
        &[share],
        cookie,
        None,
        output,
    )
}

/// Writes a TLS 1.3 `ClientHello` with a custom ALPN protocol list.
///
/// # Errors
///
/// Returns [`Error::MissingKeyShare`] for an empty list,
/// [`Error::InvalidClientHello`] for unsupported groups or lengths, and the
/// normal output errors.
#[inline]
#[must_use = "the result must be handled"]
pub fn write_tls13_client_hello_alpn(
    server_name: Option<&str>,
    random: &[u8; 32],
    key_shares: &[KeyShareInput<'_>],
    alpn: &[&[u8]],
    output: &mut [u8],
) -> Result<usize, Error> {
    validate_tls13_shares(key_shares)?;
    write_profile(
        profile_for(Probe::Tls13Certificate),
        server_name,
        random,
        key_shares,
        None,
        Some(alpn),
        output,
    )
}

/// Writes a TLS 1.3 second `ClientHello` after `HelloRetryRequest`.
///
/// # Errors
///
/// Returns the same errors as [`write_tls13_client_hello`], plus a cookie-size
/// overflow.
#[inline]
#[must_use = "the result must be handled"]
pub fn write_tls13_client_hello_hrr(
    server_name: Option<&str>,
    random: &[u8; 32],
    key_shares: &[KeyShareInput<'_>],
    cookie: Option<&[u8]>,
    output: &mut [u8],
) -> Result<usize, Error> {
    let Some(share) = key_shares.first() else {
        return Err(Error::MissingKeyShare);
    };
    if key_shares.len() != 1 || !valid_tls13_share(share) {
        return Err(Error::InvalidClientHello);
    }
    write_profile(
        profile_for(Probe::Tls13Certificate),
        server_name,
        random,
        key_shares,
        cookie,
        None,
        output,
    )
}

/// Writes a TLS 1.3 second `ClientHello` after `HelloRetryRequest` with ALPN.
///
/// # Errors
///
/// Returns the same errors as [`write_tls13_client_hello_hrr`].
#[inline]
#[must_use = "the result must be handled"]
pub fn write_tls13_client_hello_hrr_alpn(
    server_name: Option<&str>,
    random: &[u8; 32],
    key_shares: &[KeyShareInput<'_>],
    cookie: Option<&[u8]>,
    alpn: &[&[u8]],
    output: &mut [u8],
) -> Result<usize, Error> {
    let Some(share) = key_shares.first() else {
        return Err(Error::MissingKeyShare);
    };
    if key_shares.len() != 1 || !valid_tls13_share(share) {
        return Err(Error::InvalidClientHello);
    }
    write_profile(
        profile_for(Probe::Tls13Certificate),
        server_name,
        random,
        key_shares,
        cookie,
        Some(alpn),
        output,
    )
}

/// Writes a second `ClientHello` after `HelloRetryRequest`.
///
/// # Errors
///
/// Returns [`Error::InvalidClientHello`], [`Error::MissingKeyShare`],
/// [`Error::OutputTooSmall`], or [`Error::LengthOverflow`].
#[inline]
#[must_use = "the result must be handled"]
pub fn write_https_client_hello_hrr(
    server_name: Option<&str>,
    random: &[u8; 32],
    key_shares: &[KeyShareInput<'_>],
    cookie: Option<&[u8]>,
    output: &mut [u8],
) -> Result<usize, Error> {
    if key_shares.is_empty() {
        return Err(Error::MissingKeyShare);
    }
    let Some(share) = key_shares.first() else {
        return Err(Error::MissingKeyShare);
    };
    if key_shares.len() != 1 || !valid_tls13_share(share) {
        return Err(Error::InvalidClientHello);
    }
    write_profile(
        HTTPS_PROFILE,
        server_name,
        random,
        key_shares,
        cookie,
        None,
        output,
    )
}

fn validate_tls13_shares(key_shares: &[KeyShareInput<'_>]) -> Result<(), Error> {
    if key_shares.is_empty() {
        return Err(Error::MissingKeyShare);
    }
    for (index, share) in key_shares.iter().enumerate() {
        if !valid_tls13_share(share) {
            return Err(Error::InvalidClientHello);
        }
        if key_shares
            .iter()
            .take(index)
            .any(|other| other.group() == share.group())
        {
            return Err(Error::InvalidClientHello);
        }
    }
    Ok(())
}

const fn valid_tls13_share(share: &KeyShareInput<'_>) -> bool {
    let expected = match share.group() {
        X25519 => X25519_KEY_BYTES,
        0x0017 => 65,
        0x0018 => 97,
        0x0019 => 133,
        0x11eb => PQC_SHARE_SECP256R1_MLKEM768,
        0x11ec => PQC_SHARE_X25519_MLKEM768,
        0x11ed => PQC_SHARE_SECP384R1_MLKEM1024,
        0x0200 => PQC_SHARE_MLKEM512,
        0x0201 => PQC_SHARE_MLKEM768,
        0x0202 => PQC_SHARE_MLKEM1024,
        _ => return false,
    };
    share.key_exchange().len() == expected
}

fn validate_key_share(
    probe: Probe,
    key_share: Option<KeyShareInput<'_>>,
) -> Result<Option<KeyShareInput<'_>>, Error> {
    match probe {
        Probe::PqcHybrid => {
            let Some(share) = key_share else {
                return Err(Error::MissingKeyShare);
            };
            if !PQC_KEY_SHARE_GROUPS.contains(&share.group()) || !valid_tls13_share(&share) {
                return Err(Error::InvalidClientHello);
            }
            Ok(Some(share))
        }
        Probe::Tls13Certificate => {
            let Some(share) = key_share else {
                return Err(Error::MissingKeyShare);
            };
            if share.group() != X25519 || share.key_exchange().len() != X25519_KEY_BYTES {
                return Err(Error::InvalidClientHello);
            }
            Ok(Some(share))
        }
        _ => Ok(None),
    }
}

fn write_profile(
    profile: Profile,
    server_name: Option<&str>,
    random: &[u8; 32],
    key_shares: &[KeyShareInput<'_>],
    cookie: Option<&[u8]>,
    alpn_override: Option<&[&[u8]]>,
    output: &mut [u8],
) -> Result<usize, Error> {
    validate_server_name(server_name)?;
    let mut writer = Writer::new(output);

    writer.write_u8(RECORD_HANDSHAKE)?;
    writer.write_u16(if profile.legacy_version == 0x0300 {
        0x0300
    } else {
        RECORD_VERSION
    })?;
    let record_length_offset = writer.reserve_u16()?;
    let record_body_start = writer.position();

    writer.write_u8(HANDSHAKE_CLIENT_HELLO)?;
    let handshake_length_offset = writer.reserve_u24()?;
    let handshake_body_start = writer.position();

    writer.write_u16(profile.legacy_version)?;
    writer.write_bytes(random)?;
    writer.write_u8(0)?;

    let cipher_length_offset = writer.reserve_u16()?;
    let cipher_start = writer.position();
    for &cipher in profile.ciphers {
        writer.write_u16(cipher)?;
    }
    patch_length_u16(&mut writer, cipher_start, cipher_length_offset)?;

    writer.write_u8(1)?;
    writer.write_u8(0)?;

    if profile.include_extensions {
        let extension_length_offset = writer.reserve_u16()?;
        let extension_start = writer.position();

        if let Some(name) = server_name {
            write_server_name(&mut writer, name)?;
        }
        let alpn = alpn_override.or(profile.alpn);
        if let Some(alpn) = alpn {
            if !alpn.is_empty() {
                write_alpn(&mut writer, alpn)?;
            }
        }
        if profile.status_request {
            writer.write_u16(EXT_STATUS_REQUEST)?;
            writer.write_u16(5)?;
            writer.write_u8(1)?;
            writer.write_u16(0)?;
            writer.write_u16(0)?;
        }
        if !profile.groups.is_empty() {
            write_supported_groups(&mut writer, profile.groups)?;
        }
        if profile.ec_point_formats {
            write_ec_point_formats(&mut writer)?;
        }
        if !profile.signature_algorithms.is_empty() {
            write_signature_algorithms(&mut writer, profile.signature_algorithms)?;
        }
        if !profile.versions.is_empty() {
            write_supported_versions(&mut writer, profile.versions)?;
        }
        if !key_shares.is_empty() {
            write_key_share(&mut writer, key_shares)?;
        }
        if profile.extended_master_secret {
            writer.write_u16(23)?;
            writer.write_u16(0)?;
        }
        if let Some(cookie) = cookie {
            writer.write_u16(44)?;
            writer
                .write_u16(u16::try_from(cookie.len()).map_err(|_error| Error::LengthOverflow)?)?;
            writer.write_bytes(cookie)?;
        }

        patch_length_u16(&mut writer, extension_start, extension_length_offset)?;
    }
    patch_length_u24(&mut writer, handshake_body_start, handshake_length_offset)?;
    patch_length_u16(&mut writer, record_body_start, record_length_offset)?;

    Ok(writer.position())
}

const fn profile_for(probe: Probe) -> Profile {
    match probe {
        Probe::PqcHybrid => PQC_PROFILE,
        Probe::Legacy => LEGACY_PROFILE,
        Probe::Tls11 => TLS11_PROFILE,
        Probe::Ssl3 => SSL3_PROFILE,
        Probe::StaticRsa => STATIC_RSA_PROFILE,
        Probe::CertificateRead => CERTIFICATE_PROFILE,
        Probe::Tls13Certificate => TLS13_CHACHA_PROFILE,
        Probe::Ech => ECH_PROFILE,
    }
}

fn validate_server_name(server_name: Option<&str>) -> Result<(), Error> {
    let Some(name) = server_name else {
        return Ok(());
    };

    if name.is_empty() || name.len() > 253 {
        return Err(Error::InvalidClientHello);
    }
    if !name
        .bytes()
        .all(|byte| byte.is_ascii_alphanumeric() || matches!(byte, b'.' | b'-'))
    {
        return Err(Error::InvalidClientHello);
    }

    Ok(())
}

fn patch_length_u16(writer: &mut Writer<'_>, start: usize, offset: usize) -> Result<(), Error> {
    let length = writer
        .position()
        .checked_sub(start)
        .ok_or(Error::Invariant)?;
    writer.patch_u16(
        offset,
        u16::try_from(length).map_err(|_error| Error::LengthOverflow)?,
    )
}

fn patch_length_u24(writer: &mut Writer<'_>, start: usize, offset: usize) -> Result<(), Error> {
    let length = writer
        .position()
        .checked_sub(start)
        .ok_or(Error::Invariant)?;
    writer.patch_u24(
        offset,
        u32::try_from(length).map_err(|_error| Error::LengthOverflow)?,
    )
}

fn write_alpn(writer: &mut Writer<'_>, protocols: &[&[u8]]) -> Result<(), Error> {
    writer.write_u16(EXT_ALPN)?;
    let extension_length_offset = writer.reserve_u16()?;
    let extension_start = writer.position();

    let list_length_offset = writer.reserve_u16()?;
    let list_start = writer.position();
    for protocol in protocols {
        writer.write_u8(u8::try_from(protocol.len()).map_err(|_error| Error::LengthOverflow)?)?;
        writer.write_bytes(protocol)?;
    }
    patch_length_u16(writer, list_start, list_length_offset)?;
    patch_length_u16(writer, extension_start, extension_length_offset)
}

fn write_server_name(writer: &mut Writer<'_>, name: &str) -> Result<(), Error> {
    writer.write_u16(EXT_SERVER_NAME)?;
    let extension_length_offset = writer.reserve_u16()?;
    let extension_start = writer.position();

    let list_length_offset = writer.reserve_u16()?;
    let list_start = writer.position();

    writer.write_u8(0)?;
    writer.write_u16(u16::try_from(name.len()).map_err(|_error| Error::LengthOverflow)?)?;
    writer.write_bytes(name.as_bytes())?;

    patch_length_u16(writer, list_start, list_length_offset)?;
    patch_length_u16(writer, extension_start, extension_length_offset)
}

fn write_supported_groups(writer: &mut Writer<'_>, groups: &[u16]) -> Result<(), Error> {
    writer.write_u16(EXT_SUPPORTED_GROUPS)?;
    let extension_length_offset = writer.reserve_u16()?;
    let extension_start = writer.position();

    let list_length_offset = writer.reserve_u16()?;
    let list_start = writer.position();
    for &group in groups {
        writer.write_u16(group)?;
    }

    patch_length_u16(writer, list_start, list_length_offset)?;
    patch_length_u16(writer, extension_start, extension_length_offset)
}

fn write_ec_point_formats(writer: &mut Writer<'_>) -> Result<(), Error> {
    writer.write_u16(EXT_EC_POINT_FORMATS)?;
    writer.write_u16(2)?;
    writer.write_u8(1)?;
    writer.write_u8(0)
}

fn write_signature_algorithms(writer: &mut Writer<'_>, algorithms: &[u16]) -> Result<(), Error> {
    writer.write_u16(EXT_SIGNATURE_ALGORITHMS)?;
    let extension_length_offset = writer.reserve_u16()?;
    let extension_start = writer.position();

    let list_length_offset = writer.reserve_u16()?;
    let list_start = writer.position();
    for &algorithm in algorithms {
        writer.write_u16(algorithm)?;
    }

    patch_length_u16(writer, list_start, list_length_offset)?;
    patch_length_u16(writer, extension_start, extension_length_offset)
}

fn write_supported_versions(writer: &mut Writer<'_>, versions: &[u16]) -> Result<(), Error> {
    writer.write_u16(EXT_SUPPORTED_VERSIONS)?;
    let extension_length_offset = writer.reserve_u16()?;
    let extension_start = writer.position();

    let byte_length = versions.len().checked_mul(2).ok_or(Error::LengthOverflow)?;
    writer.write_u8(u8::try_from(byte_length).map_err(|_error| Error::LengthOverflow)?)?;
    for &version in versions {
        writer.write_u16(version)?;
    }

    patch_length_u16(writer, extension_start, extension_length_offset)
}

fn write_key_share(writer: &mut Writer<'_>, shares: &[KeyShareInput<'_>]) -> Result<(), Error> {
    writer.write_u16(EXT_KEY_SHARE)?;
    let extension_length_offset = writer.reserve_u16()?;
    let extension_start = writer.position();

    let list_length_offset = writer.reserve_u16()?;
    let list_start = writer.position();

    for share in shares {
        writer.write_u16(share.group())?;
        writer.write_u16(
            u16::try_from(share.key_exchange().len()).map_err(|_error| Error::LengthOverflow)?,
        )?;
        writer.write_bytes(share.key_exchange())?;
    }

    patch_length_u16(writer, list_start, list_length_offset)?;
    patch_length_u16(writer, extension_start, extension_length_offset)
}

#[cfg(test)]
mod tests {
    #![allow(
        clippy::arithmetic_side_effects,
        clippy::expect_used,
        clippy::float_arithmetic,
        clippy::indexing_slicing,
        clippy::panic,
        clippy::std_instead_of_alloc,
        clippy::unwrap_used
    )]

    use super::{
        KeyShareInput, Probe, write_client_hello, write_client_hello_hrr, write_https_client_hello,
        write_https_client_hello_hrr, write_tls13_client_hello,
    };
    use crate::bytes::Reader;
    use crate::error::Error;

    struct Parsed<'a> {
        record_type: u8,
        record_version: u16,
        handshake_type: u8,
        legacy_version: u16,
        random: &'a [u8],
        ciphers: &'a [u8],
        compression: &'a [u8],
        extensions: &'a [u8],
    }

    fn parse(data: &[u8]) -> Parsed<'_> {
        let mut record = Reader::new(data);
        let record_type = record.read_u8().expect("record type");
        let record_version = record.read_u16_be().expect("record version");
        let record_length = usize::from(record.read_u16_be().expect("record length"));
        let record_body = record.read_bytes(record_length).expect("record body");
        assert!(record.is_empty());

        let mut handshake = Reader::new(record_body);
        let handshake_type = handshake.read_u8().expect("handshake type");
        let handshake_length =
            usize::try_from(handshake.read_u24_be().expect("handshake length")).expect("usize");
        let body = handshake.read_bytes(handshake_length).expect("body");
        assert!(handshake.is_empty());

        let mut reader = Reader::new(body);
        let legacy_version = reader.read_u16_be().expect("legacy version");
        let random = reader.read_bytes(32).expect("random");
        let session_length = usize::from(reader.read_u8().expect("session length"));
        let _session = reader.read_bytes(session_length).expect("session");
        let cipher_length = usize::from(reader.read_u16_be().expect("cipher length"));
        let ciphers = reader.read_bytes(cipher_length).expect("ciphers");
        let compression_length = usize::from(reader.read_u8().expect("compression length"));
        let compression = reader.read_bytes(compression_length).expect("compression");
        let extension_length = usize::from(reader.read_u16_be().expect("extension length"));
        let extensions = reader.read_bytes(extension_length).expect("extensions");
        assert!(reader.is_empty());

        Parsed {
            record_type,
            record_version,
            handshake_type,
            legacy_version,
            random,
            ciphers,
            compression,
            extensions,
        }
    }

    fn extension(data: &[u8], wanted: u16) -> Option<&[u8]> {
        let mut reader = Reader::new(data);
        while !reader.is_empty() {
            let extension_type = reader.read_u16_be().expect("extension type");
            let length = usize::from(reader.read_u16_be().expect("extension length"));
            let value = reader.read_bytes(length).expect("extension value");
            if extension_type == wanted {
                return Some(value);
            }
        }

        None
    }

    fn contains_cipher(ciphers: &[u8], wanted: u16) -> bool {
        ciphers
            .chunks_exact(2)
            .any(|cipher| cipher == wanted.to_be_bytes())
    }

    fn contains_group(groups: &[u8], wanted: u16) -> bool {
        let mut reader = Reader::new(groups);
        let length = usize::from(reader.read_u16_be().expect("group list length"));
        let list = reader.read_bytes(length).expect("group list");
        list.chunks_exact(2)
            .any(|group| group == wanted.to_be_bytes())
    }

    fn server_name(value: &[u8]) -> &[u8] {
        let mut reader = Reader::new(value);
        let list_length = usize::from(reader.read_u16_be().expect("name list length"));
        let list = reader.read_bytes(list_length).expect("name list");
        let mut name = Reader::new(list);
        assert_eq!(name.read_u8(), Ok(0));
        let length = usize::from(name.read_u16_be().expect("name length"));
        name.read_bytes(length).expect("name")
    }

    #[test]
    fn builds_pqc_hybrid_client_hello() {
        let mut output = [0_u8; 2_048];
        let key_share = [0xaa; 1_216];
        let length = write_client_hello(
            Probe::PqcHybrid,
            Some("example.com"),
            &[0x42; 32],
            Some(KeyShareInput::new(0x11ec, &key_share)),
            &mut output,
        )
        .expect("client hello");
        let parsed = parse(output.get(..length).expect("written bytes"));

        assert_eq!(parsed.record_type, 22);
        assert_eq!(parsed.record_version, 0x0301);
        assert_eq!(parsed.handshake_type, 1);
        assert_eq!(parsed.legacy_version, 0x0303);
        assert_eq!(parsed.random, &[0x42; 32]);
        assert_eq!(parsed.compression, &[0]);
        assert!(contains_cipher(parsed.ciphers, 0x1301));

        let versions = extension(parsed.extensions, 43).expect("supported versions");
        assert_eq!(versions, &[0x02, 0x03, 0x04]);
        let groups = extension(parsed.extensions, 10).expect("groups");
        assert!(contains_group(groups, 0x11eb));
        assert!(contains_group(groups, 0x11ec));
        assert!(contains_group(groups, 0x11ed));
        let names = extension(parsed.extensions, 0).expect("sni");
        assert_eq!(server_name(names), b"example.com");
        let share = extension(parsed.extensions, 51).expect("key share");
        assert_eq!(share.get(2..4), Some(&0x11ec_u16.to_be_bytes()[..]));
    }

    #[test]
    fn builds_pqc_hello_retry_client_hello() {
        let mut output = [0_u8; 2_048];
        let key_share = [0xbb; 1_184];
        let length = write_client_hello_hrr(
            Probe::PqcHybrid,
            Some("example.com"),
            &[0x43; 32],
            KeyShareInput::new(0x0201, &key_share),
            Some(b"retry-cookie"),
            &mut output,
        )
        .expect("client hello");
        let parsed = parse(output.get(..length).expect("written bytes"));

        assert_eq!(parsed.handshake_type, 1);
        let groups = extension(parsed.extensions, 10).expect("groups");
        assert!(contains_group(groups, 0x0201));
        assert!(contains_group(groups, 0x11ec));
        let share = extension(parsed.extensions, 51).expect("key share");
        assert_eq!(share.get(2..4), Some(&0x0201_u16.to_be_bytes()[..]));
        assert_eq!(extension(parsed.extensions, 44), Some(&b"retry-cookie"[..]));

        let p256_share = [0xdd; 1_249];
        let length = write_client_hello_hrr(
            Probe::PqcHybrid,
            Some("example.com"),
            &[0x44; 32],
            KeyShareInput::new(0x11eb, &p256_share),
            None,
            &mut output,
        )
        .expect("p256 hybrid retry");
        let parsed = parse(output.get(..length).expect("written bytes"));
        let share = extension(parsed.extensions, 51).expect("key share");
        assert_eq!(share.get(2..4), Some(&0x11eb_u16.to_be_bytes()[..]));

        let p384_share = [0xee; 1_665];
        let length = write_client_hello_hrr(
            Probe::PqcHybrid,
            Some("example.com"),
            &[0x45; 32],
            KeyShareInput::new(0x11ed, &p384_share),
            None,
            &mut output,
        )
        .expect("p384 hybrid retry");
        let parsed = parse(output.get(..length).expect("written bytes"));
        let share = extension(parsed.extensions, 51).expect("key share");
        assert_eq!(share.get(2..4), Some(&0x11ed_u16.to_be_bytes()[..]));

        let short = [0xcc; 32];
        assert_eq!(
            write_client_hello_hrr(
                Probe::PqcHybrid,
                None,
                &[0; 32],
                KeyShareInput::new(0x0201, &short),
                None,
                &mut output,
            ),
            Err(Error::InvalidClientHello)
        );
    }

    #[test]
    fn builds_http11_only_client_hello() {
        let random = [0x11; 32];
        let share = [0x22; 32];
        let mut output = [0_u8; 1024];
        let length = write_https_client_hello(
            Some("example.com"),
            &random,
            &[KeyShareInput::new(0x001d, &share)],
            &mut output,
        )
        .expect("hello");
        let hello = output.get(..length).expect("hello bytes");
        let parsed = parse(hello);
        let alpn = extension(parsed.extensions, 16).expect("alpn");
        assert_eq!(
            alpn,
            &[
                0x00, 0x0c, 0x02, b'h', b'2', 0x08, b'h', b't', b't', b'p', b'/', b'1', b'.', b'1'
            ][..]
        );
    }

    #[test]
    fn builds_tls13_client_hello_with_multiple_shares() {
        let mut output = [0_u8; 2048];
        let x25519 = [0x11_u8; 32];
        let p256 = [0x22_u8; 65];
        let p384 = [0x33_u8; 97];
        let p521 = [0x44_u8; 133];
        let length = write_tls13_client_hello(
            Some("example.com"),
            &[0x55; 32],
            &[
                KeyShareInput::new(0x001d, &x25519),
                KeyShareInput::new(0x0017, &p256),
                KeyShareInput::new(0x0018, &p384),
                KeyShareInput::new(0x0019, &p521),
            ],
            &mut output,
        )
        .expect("hello");
        let parsed = parse(output.get(..length).expect("written bytes"));
        let key_share = extension(parsed.extensions, 51).expect("key share");
        assert_eq!(key_share.get(..2), Some(&[0x01, 0x57][..]));
        assert_eq!(key_share.get(2..4), Some(&[0x00, 0x1d][..]));
        assert_eq!(key_share.get(4..6), Some(&[0x00, 0x20][..]));
        assert_eq!(key_share.get(38..40), Some(&[0x00, 0x17][..]));
    }

    #[test]
    fn builds_hrr_client_hello_with_cookie() {
        let mut output = [0_u8; 1024];
        let share = [0x44_u8; 97];
        let length = write_https_client_hello_hrr(
            Some("example.com"),
            &[0x55; 32],
            &[KeyShareInput::new(0x0018, &share)],
            Some(b"cookie"),
            &mut output,
        )
        .expect("hello");
        let parsed = parse(output.get(..length).expect("written bytes"));
        let key_share = extension(parsed.extensions, 51).expect("key share");
        assert_eq!(key_share.get(..4), Some(&[0x00, 0x65, 0x00, 0x18][..]));
        assert_eq!(key_share.get(6..), Some(&share[..]));
        let cookie = extension(parsed.extensions, 44).expect("cookie");
        assert_eq!(cookie, b"cookie");
    }

    #[test]
    fn builds_tls13_client_hello() {
        let mut output = [0_u8; 512];
        let share = [0xa5_u8; 32];
        let length = write_client_hello(
            Probe::Tls13Certificate,
            Some("example.com"),
            &[0x33; 32],
            Some(KeyShareInput::new(0x001d, &share)),
            &mut output,
        )
        .expect("client hello");
        let parsed = parse(output.get(..length).expect("written bytes"));

        assert_eq!(parsed.legacy_version, 0x0303);
        assert!(contains_cipher(parsed.ciphers, 0x1301));
        assert!(contains_cipher(parsed.ciphers, 0x1303));
        let versions = extension(parsed.extensions, 43).expect("supported versions");
        assert_eq!(versions, &[0x02, 0x03, 0x04]);
        let groups = extension(parsed.extensions, 10).expect("groups");
        assert_eq!(
            groups,
            &[0x00, 0x08, 0x00, 0x1d, 0x00, 0x17, 0x00, 0x18, 0x00, 0x19]
        );
        let key_share = extension(parsed.extensions, 51).expect("key share");
        assert_eq!(key_share.get(..4), Some(&[0x00, 0x24, 0x00, 0x1d][..]));
        assert_eq!(key_share.get(6..), Some(&share[..]));
        let alpn = extension(parsed.extensions, 16).expect("alpn");
        assert_eq!(
            alpn.get(..6),
            Some(&[0x00, 0x0c, 0x02, b'h', b'2', 0x08][..])
        );
        let status = extension(parsed.extensions, 5).expect("status request");
        assert_eq!(status, &[1, 0, 0, 0, 0]);
    }

    #[test]
    fn tls13_requires_x25519_share() {
        let mut output = [0_u8; 512];
        assert_eq!(
            write_client_hello(Probe::Tls13Certificate, None, &[0; 32], None, &mut output),
            Err(Error::MissingKeyShare)
        );
        assert_eq!(
            write_client_hello(
                Probe::Tls13Certificate,
                None,
                &[0; 32],
                Some(KeyShareInput::new(0x0017, &[0; 32])),
                &mut output,
            ),
            Err(Error::InvalidClientHello)
        );
    }

    #[test]
    fn builds_legacy_client_hello() {
        let mut output = [0_u8; 512];
        let length = write_client_hello(
            Probe::Legacy,
            Some("legacy.example"),
            &[0x11; 32],
            None,
            &mut output,
        )
        .expect("client hello");
        let parsed = parse(output.get(..length).expect("written bytes"));

        assert_eq!(parsed.legacy_version, 0x0301);
        for suite in [0x000a_u16, 0x002f, 0x0035] {
            assert!(super::tests::contains_cipher(parsed.ciphers, suite));
        }
        assert!(extension(parsed.extensions, 43).is_none());
        assert!(extension(parsed.extensions, 10).is_none());
        assert!(extension(parsed.extensions, 51).is_none());
        assert_eq!(extension(parsed.extensions, 23), Some(&[][..]));
    }

    #[test]
    fn builds_ssl3_client_hello_without_extensions() {
        let mut output = [0_u8; 512];
        let length = write_client_hello(
            Probe::Ssl3,
            Some("legacy.example"),
            &[0x11; 32],
            None,
            &mut output,
        )
        .expect("client hello");
        let record = output.get(..length).expect("record");
        assert_eq!(record.get(..3), Some(&[22, 3, 0][..]));
        let body = record.get(5..).expect("handshake");
        assert_eq!(body.get(..4), Some(&[1, 0, 0, 41][..]));
        assert_eq!(body.get(4..6), Some(&[3, 0][..]));
        let end = body.len();
        assert_eq!(body.get(end.saturating_sub(4)..), Some(&[0, 10, 1, 0][..]));
    }

    #[test]
    fn builds_static_rsa_client_hello() {
        let mut output = [0_u8; 512];
        let length = write_client_hello(Probe::StaticRsa, None, &[0x22; 32], None, &mut output)
            .expect("client hello");
        let parsed = parse(output.get(..length).expect("written bytes"));

        assert_eq!(parsed.legacy_version, 0x0303);
        for suite in [0x009c_u16, 0x009d, 0x002f, 0x0035, 0x003c, 0x003d] {
            assert!(super::tests::contains_cipher(parsed.ciphers, suite));
        }
        assert!(extension(parsed.extensions, 13).is_some());
        assert!(extension(parsed.extensions, 10).is_none());
        assert!(extension(parsed.extensions, 51).is_none());
    }

    #[test]
    fn builds_certificate_read_client_hello() {
        let mut output = [0_u8; 512];
        let length = write_client_hello(
            Probe::CertificateRead,
            Some("cert.example"),
            &[0x33; 32],
            None,
            &mut output,
        )
        .expect("client hello");
        let parsed = parse(output.get(..length).expect("written bytes"));

        assert_eq!(parsed.legacy_version, 0x0303);
        assert!(contains_cipher(parsed.ciphers, 0xc02f));
        assert!(extension(parsed.extensions, 10).is_some());
        assert_eq!(extension(parsed.extensions, 11), Some(&[1, 0][..]));
        assert!(extension(parsed.extensions, 43).is_none());
        assert!(extension(parsed.extensions, 51).is_none());
    }

    #[test]
    fn rejects_invalid_inputs_and_small_buffers() {
        let mut output = [0_u8; 512];
        assert_eq!(
            write_client_hello(Probe::PqcHybrid, None, &[0; 32], None, &mut output),
            Err(Error::MissingKeyShare)
        );

        let key_share = [0_u8; 32];
        assert_eq!(
            write_client_hello(
                Probe::PqcHybrid,
                None,
                &[0; 32],
                Some(KeyShareInput::new(0x001d, &key_share)),
                &mut output,
            ),
            Err(Error::InvalidClientHello)
        );

        assert_eq!(
            write_client_hello(
                Probe::StaticRsa,
                Some("bad host"),
                &[0; 32],
                None,
                &mut output
            ),
            Err(Error::InvalidClientHello)
        );

        let mut small = [0_u8; 8];
        assert_eq!(
            write_client_hello(Probe::StaticRsa, None, &[0; 32], None, &mut small),
            Err(Error::OutputTooSmall)
        );
    }

    #[test]
    fn key_share_accessors_are_stable() {
        let share = KeyShareInput::new(0x11ec, &[1, 2, 3]);

        assert_eq!(share.group(), 0x11ec);
        assert_eq!(share.key_exchange(), &[1, 2, 3]);
    }
}
