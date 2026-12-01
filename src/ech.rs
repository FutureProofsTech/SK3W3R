//! Encrypted `ClientHello` configuration discovery and construction.
//!
//! HTTPS/SVCB records carry an `ECHConfigList`. The client selects the
//! mandatory `DHKEM(X25519, HKDF-SHA256)` / `HKDF-SHA256` / `AES-128-GCM`
//! suite, encrypts a padded inner `ClientHello`, and binds the outer
//! `ClientHello` as HPKE associated data.

use std::fmt;
use std::net::SocketAddr;

use sk3w3r_core::crypto::hkdf::hkdf_extract;
use sk3w3r_core::crypto::sha256::sha256;
use sk3w3r_core::error::Error as CoreError;
use sk3w3r_core::wire::dns::{CLASS_IN, DnsMessage, TYPE_HTTPS};
use sk3w3r_core::wire::tls::client_hello::KeyShareInput;
use sk3w3r_core::wire::tls::tls13::expand_label;

use crate::net::dns_target::{DnsTargetError, fetch_message_with_flags};
use crate::net::proxy::ProxyConfig;
use crate::net::stream::Deadline;

const ECH_CONFIG_VERSION: u16 = 0xfe0d;
const ECH_EXTENSION: u16 = 0xfe0d;
const ECH_INNER_TYPE: u8 = 0x01;
const ECH_OUTER_TYPE: u8 = 0x00;
const SVCB_ECH_KEY: u16 = 5;
const MAX_ECH_CONFIGS: usize = 8;
const MAX_HTTPS_RECORDS: usize = 16;
const MAX_INNER_BYTES: usize = 8_192;
const MAX_PUBLIC_NAME: usize = 255;
const MAX_LABELS: usize = 32;
const HANDSHAKE_HEADER_BYTES: usize = 4;
const RECORD_HEADER_BYTES: usize = 5;

/// One ECH configuration.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct EchConfig {
    config_id: u8,
    kem_id: u16,
    kdf_id: u16,
    aead_id: u16,
    public_key: [u8; 32],
    maximum_name_length: u8,
    public_name: String,
    serialized: Vec<u8>,
}

impl EchConfig {
    /// Returns the config identifier.
    #[inline]
    #[must_use]
    pub const fn config_id(&self) -> u8 {
        self.config_id
    }

    /// Returns the HPKE KEM identifier.
    #[inline]
    #[must_use]
    pub const fn kem_id(&self) -> u16 {
        self.kem_id
    }

    /// Returns the HPKE KDF identifier.
    #[inline]
    #[must_use]
    pub const fn kdf_id(&self) -> u16 {
        self.kdf_id
    }

    /// Returns the HPKE AEAD identifier.
    #[inline]
    #[must_use]
    pub const fn aead_id(&self) -> u16 {
        self.aead_id
    }

    /// Returns the client-facing server name.
    #[inline]
    #[must_use]
    pub fn public_name(&self) -> &str {
        &self.public_name
    }

    /// Returns the maximum backend name length advertised by the server.
    #[inline]
    #[must_use]
    pub const fn maximum_name_length(&self) -> u8 {
        self.maximum_name_length
    }

    /// Returns the serialized `ECHConfig` used as HPKE info.
    #[inline]
    #[must_use]
    pub fn serialized(&self) -> &[u8] {
        &self.serialized
    }
}

/// One parsed `ECHConfigList`.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct EchConfigList {
    configs: Vec<EchConfig>,
}

impl EchConfigList {
    /// Parses a serialized `ECHConfigList`.
    ///
    /// # Errors
    ///
    /// Returns [`EchError::InvalidConfig`] for malformed or oversized data.
    #[inline]
    #[must_use = "the result must be handled"]
    pub fn parse(data: &[u8]) -> Result<Self, EchError> {
        let mut position = 0_usize;
        let length = read_u16(data, &mut position).ok_or(EchError::InvalidConfig)?;
        let end = position
            .checked_add(usize::from(length))
            .ok_or(EchError::InvalidConfig)?;
        if end > data.len() {
            return Err(EchError::InvalidConfig);
        }
        let mut configs = Vec::new();
        while position < end {
            if configs.len() >= MAX_ECH_CONFIGS {
                return Err(EchError::InvalidConfig);
            }
            let version = read_u16(data, &mut position).ok_or(EchError::InvalidConfig)?;
            let config_length = read_u16(data, &mut position).ok_or(EchError::InvalidConfig)?;
            let config_start = position;
            let config_end = config_start
                .checked_add(usize::from(config_length))
                .ok_or(EchError::InvalidConfig)?;
            if config_end > end {
                return Err(EchError::InvalidConfig);
            }
            if version == ECH_CONFIG_VERSION {
                let contents = data
                    .get(config_start..config_end)
                    .ok_or(EchError::InvalidConfig)?;
                if let Some(config) = parse_config_contents(contents, data, config_start)? {
                    configs.push(config);
                }
            }
            position = config_end;
        }
        if position != end {
            return Err(EchError::InvalidConfig);
        }
        Ok(Self { configs })
    }

    /// Returns the parsed configurations.
    #[inline]
    #[must_use]
    pub fn configs(&self) -> &[EchConfig] {
        &self.configs
    }

    /// Selects the first configuration with the mandatory ECH HPKE suite.
    #[inline]
    #[must_use]
    pub fn select_supported(&self) -> Option<&EchConfig> {
        self.select_supported_except(None)
    }

    /// Selects the first supported configuration different from `current`.
    #[inline]
    #[must_use]
    pub fn select_supported_except(&self, current: Option<&EchConfig>) -> Option<&EchConfig> {
        self.configs.iter().find(|config| {
            current.is_none_or(|used| *config != used)
                && config.kem_id == sk3w3r_core::crypto::hpke::KEM_X25519_HKDF_SHA256
                && config.kdf_id == sk3w3r_core::crypto::hpke::KDF_HKDF_SHA256
                && config.aead_id == sk3w3r_core::crypto::hpke::AEAD_AES_128_GCM
        })
    }
}

fn parse_config_contents(
    contents: &[u8],
    serialized_data: &[u8],
    serialized_offset: usize,
) -> Result<Option<EchConfig>, EchError> {
    let mut position = 0_usize;
    let config_id = *contents.first().ok_or(EchError::InvalidConfig)?;
    position = position.checked_add(1).ok_or(EchError::InvalidConfig)?;
    let kem_id = read_u16(contents, &mut position).ok_or(EchError::InvalidConfig)?;
    let key_length = read_u16(contents, &mut position).ok_or(EchError::InvalidConfig)?;
    let key_end = position
        .checked_add(usize::from(key_length))
        .ok_or(EchError::InvalidConfig)?;
    let public_key = contents
        .get(position..key_end)
        .ok_or(EchError::InvalidConfig)?;
    position = key_end;
    let suites_length = read_u16(contents, &mut position).ok_or(EchError::InvalidConfig)?;
    let suites_end = position
        .checked_add(usize::from(suites_length))
        .ok_or(EchError::InvalidConfig)?;
    if suites_length < 4 || suites_length & 3 != 0 {
        return Err(EchError::InvalidConfig);
    }
    let mut suite = None;
    let mut suite_position = position;
    while suite_position < suites_end {
        let kdf_id = read_u16(contents, &mut suite_position).ok_or(EchError::InvalidConfig)?;
        let aead_id = read_u16(contents, &mut suite_position).ok_or(EchError::InvalidConfig)?;
        if suite.is_none()
            && kdf_id == sk3w3r_core::crypto::hpke::KDF_HKDF_SHA256
            && aead_id == sk3w3r_core::crypto::hpke::AEAD_AES_128_GCM
        {
            suite = Some((kdf_id, aead_id));
        }
    }
    position = suites_end;
    let maximum_name_length = *contents.get(position).ok_or(EchError::InvalidConfig)?;
    position = position.checked_add(1).ok_or(EchError::InvalidConfig)?;
    let name_length = usize::from(*contents.get(position).ok_or(EchError::InvalidConfig)?);
    position = position.checked_add(1).ok_or(EchError::InvalidConfig)?;
    if name_length == 0 || name_length > MAX_PUBLIC_NAME {
        return Err(EchError::InvalidConfig);
    }
    let name_end = position
        .checked_add(name_length)
        .ok_or(EchError::InvalidConfig)?;
    let name = contents
        .get(position..name_end)
        .ok_or(EchError::InvalidConfig)?;
    let public_name = std::str::from_utf8(name)
        .map_err(|_error| EchError::InvalidConfig)?
        .to_owned();
    if !valid_public_name(&public_name) {
        return Err(EchError::InvalidConfig);
    }
    position = name_end;
    let extensions_length = read_u16(contents, &mut position).ok_or(EchError::InvalidConfig)?;
    let extensions_end = position
        .checked_add(usize::from(extensions_length))
        .ok_or(EchError::InvalidConfig)?;
    if extensions_end > contents.len() {
        return Err(EchError::InvalidConfig);
    }
    if !mandatory_extensions_supported(
        contents
            .get(position..extensions_end)
            .ok_or(EchError::InvalidConfig)?,
    ) {
        return Ok(None);
    }
    if extensions_end != contents.len() {
        return Err(EchError::InvalidConfig);
    }
    let public_key: [u8; 32] = public_key_try(public_key)?;
    let Some((kdf_id, aead_id)) = suite else {
        return Ok(None);
    };
    if kem_id != sk3w3r_core::crypto::hpke::KEM_X25519_HKDF_SHA256 {
        return Ok(None);
    }
    let config_start = serialized_offset
        .checked_sub(4)
        .ok_or(EchError::InvalidConfig)?;
    let config_end = serialized_offset
        .checked_add(contents.len())
        .ok_or(EchError::InvalidConfig)?;
    let serialized = serialized_data
        .get(config_start..config_end)
        .ok_or(EchError::InvalidConfig)?
        .to_vec();
    Ok(Some(EchConfig {
        config_id,
        kem_id,
        kdf_id,
        aead_id,
        public_key,
        maximum_name_length,
        public_name,
        serialized,
    }))
}

fn public_key_try(public_key: &[u8]) -> Result<[u8; 32], EchError> {
    public_key
        .try_into()
        .map_err(|_error| EchError::InvalidConfig)
}

fn mandatory_extensions_supported(data: &[u8]) -> bool {
    let mut position = 0_usize;
    while position < data.len() {
        let Some(extension_type) = read_u16(data, &mut position) else {
            return false;
        };
        let Some(length) = read_u16(data, &mut position) else {
            return false;
        };
        let Some(end) = position.checked_add(usize::from(length)) else {
            return false;
        };
        if end > data.len() {
            return false;
        }
        if extension_type & 0x8000 != 0 {
            return false;
        }
        position = end;
    }
    position == data.len()
}

fn valid_public_name(name: &str) -> bool {
    if name.is_empty() || name.len() > MAX_PUBLIC_NAME {
        return false;
    }
    let name = name.strip_suffix('.').unwrap_or(name);
    if name.is_empty() {
        return false;
    }
    let mut labels = 0_usize;
    for label in name.split('.') {
        labels = labels.saturating_add(1);
        if labels > MAX_LABELS
            || label.is_empty()
            || label.len() > 63
            || !label
                .bytes()
                .all(|byte| byte.is_ascii_alphanumeric() || byte == b'-')
        {
            return false;
        }
    }
    true
}

fn read_u16(data: &[u8], position: &mut usize) -> Option<u16> {
    let end = (*position).checked_add(2)?;
    let bytes: [u8; 2] = data.get(*position..end)?.try_into().ok()?;
    *position = end;
    Some(u16::from_be_bytes(bytes))
}

/// Fetches and parses the HTTPS RR `ech` parameter for one name.
///
/// # Errors
///
/// Returns [`EchError::NotConfigured`] when no supported HTTPS record exists,
/// or a DNS/parser error for transport and framing failures.
pub(crate) fn fetch_configs(
    resolver: SocketAddr,
    host: &str,
    id: u16,
    proxy: Option<&ProxyConfig>,
    deadline: Deadline,
) -> Result<EchConfigList, EchError> {
    let (bytes, _) =
        fetch_message_with_flags(resolver, host, id, TYPE_HTTPS, false, proxy, deadline)?;
    let message = DnsMessage::parse(&bytes)?;
    if message.id() != id || !message.is_response() || message.rcode() != 0 {
        return Err(EchError::Dns(DnsTargetError::InvalidResponse));
    }
    for record in message.answers().take(MAX_HTTPS_RECORDS) {
        let record = record?;
        if record.record_type() != TYPE_HTTPS || record.class() != CLASS_IN {
            continue;
        }
        if let Some(list) = parse_https_record(record.rdata())? {
            return Ok(list);
        }
    }
    Err(EchError::NotConfigured)
}

fn parse_https_record(rdata: &[u8]) -> Result<Option<EchConfigList>, EchError> {
    if rdata.len() < 3 {
        return Err(EchError::InvalidConfig);
    }
    let priority = u16::from_be_bytes(
        rdata
            .get(..2)
            .ok_or(EchError::InvalidConfig)?
            .try_into()
            .map_err(|_error| EchError::InvalidConfig)?,
    );
    if priority == 0 {
        return Ok(None);
    }
    let mut position = 2_usize;
    skip_wire_name(rdata, &mut position)?;
    while position < rdata.len() {
        let key = read_u16(rdata, &mut position).ok_or(EchError::InvalidConfig)?;
        let length = read_u16(rdata, &mut position).ok_or(EchError::InvalidConfig)?;
        let end = position
            .checked_add(usize::from(length))
            .ok_or(EchError::InvalidConfig)?;
        let value = rdata.get(position..end).ok_or(EchError::InvalidConfig)?;
        position = end;
        if key == SVCB_ECH_KEY {
            return EchConfigList::parse(value).map(Some);
        }
    }
    Ok(None)
}

fn skip_wire_name(data: &[u8], position: &mut usize) -> Result<(), EchError> {
    let mut labels = 0_usize;
    loop {
        let length = usize::from(*data.get(*position).ok_or(EchError::InvalidConfig)?);
        *position = (*position).checked_add(1).ok_or(EchError::InvalidConfig)?;
        if length == 0 {
            return Ok(());
        }
        if length > 63 || labels >= MAX_LABELS {
            return Err(EchError::InvalidConfig);
        }
        labels = labels.saturating_add(1);
        *position = (*position)
            .checked_add(length)
            .ok_or(EchError::InvalidConfig)?;
        if *position > data.len() {
            return Err(EchError::InvalidConfig);
        }
    }
}

/// One constructed ECH outer/inner `ClientHello` pair.
#[derive(Debug, Clone)]
pub(crate) struct EchClientHello {
    outer_handshake: Vec<u8>,
    inner_handshake: Vec<u8>,
    inner_random: [u8; 32],
    public_name: String,
    config_id: u8,
}

impl EchClientHello {
    /// Returns the outer handshake message, including its four-byte header.
    #[inline]
    pub(crate) fn outer_handshake(&self) -> &[u8] {
        &self.outer_handshake
    }

    /// Returns the inner handshake message used for accepted transcripts.
    #[inline]
    pub(crate) fn inner_handshake(&self) -> &[u8] {
        &self.inner_handshake
    }

    /// Returns the inner `ClientHello.random`.
    #[inline]
    pub(crate) const fn inner_random(&self) -> &[u8; 32] {
        &self.inner_random
    }

    /// Returns the client-facing server name.
    #[inline]
    pub(crate) fn public_name(&self) -> &str {
        &self.public_name
    }

    /// Returns the selected config identifier.
    #[inline]
    pub(crate) const fn config_id(&self) -> u8 {
        self.config_id
    }

    /// Serializes the outer handshake into one TLS record.
    pub(crate) fn record(&self) -> Result<Vec<u8>, EchError> {
        let length =
            u16::try_from(self.outer_handshake.len()).map_err(|_error| EchError::TooLarge)?;
        let mut record =
            Vec::with_capacity(RECORD_HEADER_BYTES.saturating_add(self.outer_handshake.len()));
        record.extend_from_slice(&[22, 0x03, 0x01]);
        record.extend_from_slice(&length.to_be_bytes());
        record.extend_from_slice(&self.outer_handshake);
        Ok(record)
    }
}

/// Builds one ECH outer/inner `ClientHello` pair.
///
/// # Errors
///
/// Returns [`EchError::InvalidConfig`] or [`EchError::TooLarge`] for malformed
/// inputs or when the padded inner message exceeds the bounded size.
#[allow(clippy::too_many_arguments)] // The ECH context is explicit.
pub(crate) fn build(
    config: &EchConfig,
    inner_name: &str,
    outer_random: &[u8; 32],
    inner_random: &[u8; 32],
    x25519_public: &[u8; 32],
    hpke_secret: &[u8; 32],
    alpn: &[&[u8]],
) -> Result<EchClientHello, EchError> {
    build_with_share(
        config,
        inner_name,
        outer_random,
        inner_random,
        KeyShareInput::new(0x001d, x25519_public),
        None,
        hpke_secret,
        alpn,
    )
}

/// Builds an ECH pair with an explicit key share for `HelloRetryRequest` retries.
#[allow(clippy::too_many_arguments)]
pub(crate) fn build_with_share(
    config: &EchConfig,
    inner_name: &str,
    outer_random: &[u8; 32],
    inner_random: &[u8; 32],
    share: KeyShareInput<'_>,
    cookie: Option<&[u8]>,
    hpke_secret: &[u8; 32],
    alpn: &[&[u8]],
) -> Result<EchClientHello, EchError> {
    let mut buffer = [0_u8; MAX_INNER_BYTES];
    let length = sk3w3r_core::wire::tls::client_hello::write_ech_client_hello_with_cookie(
        Some(inner_name),
        inner_random,
        &[share],
        cookie,
        alpn,
        &mut buffer,
    )?;
    let record = buffer.get(..length).ok_or(EchError::TooLarge)?;
    let inner_body = record
        .get(RECORD_HEADER_BYTES.saturating_add(HANDSHAKE_HEADER_BYTES)..)
        .ok_or(EchError::InvalidConfig)?
        .to_vec();
    let length = sk3w3r_core::wire::tls::client_hello::write_ech_client_hello_with_cookie(
        Some(&config.public_name),
        outer_random,
        &[share],
        cookie,
        alpn,
        &mut buffer,
    )?;
    let outer_record = buffer.get(..length).ok_or(EchError::TooLarge)?;
    let outer_body = outer_record
        .get(RECORD_HEADER_BYTES.saturating_add(HANDSHAKE_HEADER_BYTES)..)
        .ok_or(EchError::InvalidConfig)?
        .to_vec();
    build_from_bodies(
        config,
        &inner_body,
        &outer_body,
        inner_name.len(),
        inner_random,
        hpke_secret,
    )
}

/// Builds an ECH pair from complete inner and outer `ClientHello` bodies.
///
/// The bodies must include their SNI, key shares, ALPN, and any transport
/// extensions, but not the four-byte handshake header.
///
/// # Errors
///
/// Returns [`EchError::InvalidConfig`] for malformed bodies or
/// [`EchError::TooLarge`] when the padded inner message exceeds the cap.
#[allow(clippy::too_many_arguments)] // The ECH context is explicit.
pub(crate) fn build_from_bodies(
    config: &EchConfig,
    inner_body: &[u8],
    outer_body: &[u8],
    inner_name_length: usize,
    inner_random: &[u8; 32],
    hpke_secret: &[u8; 32],
) -> Result<EchClientHello, EchError> {
    let inner_body = append_extension(inner_body, ECH_EXTENSION, &[ECH_INNER_TYPE])?;
    let encoded_inner = pad_inner(&inner_body, inner_name_length, config.maximum_name_length)?;
    let mut info = Vec::new();
    info.extend_from_slice(b"tls ech\x00");
    info.extend_from_slice(&config.serialized);
    let (mut context, enc) =
        sk3w3r_core::crypto::hpke::setup_base_s(&config.public_key, &info, hpke_secret)?;
    let mut extension = Vec::new();
    extension.push(ECH_OUTER_TYPE);
    extension.extend_from_slice(&config.kdf_id.to_be_bytes());
    extension.extend_from_slice(&config.aead_id.to_be_bytes());
    extension.push(config.config_id);
    let enc_length = u16::try_from(enc.len()).map_err(|_error| EchError::TooLarge)?;
    extension.extend_from_slice(&enc_length.to_be_bytes());
    extension.extend_from_slice(&enc);
    let payload_length = encoded_inner
        .len()
        .checked_add(16)
        .ok_or(EchError::TooLarge)?;
    let payload_length_u16 = u16::try_from(payload_length).map_err(|_error| EchError::TooLarge)?;
    extension.extend_from_slice(&payload_length_u16.to_be_bytes());
    extension.resize(extension.len().saturating_add(payload_length), 0);
    let mut outer_body = append_extension(outer_body, ECH_EXTENSION, &extension)?;
    let payload_offset = outer_body
        .len()
        .checked_sub(payload_length)
        .ok_or(EchError::InvalidConfig)?;
    let mut payload = vec![0_u8; encoded_inner.len()];
    let tag = context.seal(&outer_body, &encoded_inner, &mut payload)?;
    let payload_end = payload_offset
        .checked_add(payload.len())
        .ok_or(EchError::TooLarge)?;
    outer_body
        .get_mut(payload_offset..payload_end)
        .ok_or(EchError::InvalidConfig)?
        .copy_from_slice(&payload);
    let tag_end = payload_end
        .checked_add(tag.len())
        .ok_or(EchError::TooLarge)?;
    outer_body
        .get_mut(payload_end..tag_end)
        .ok_or(EchError::InvalidConfig)?
        .copy_from_slice(&tag);
    let inner_handshake = handshake_message(&inner_body)?;
    let outer_handshake = handshake_message(&outer_body)?;
    Ok(EchClientHello {
        outer_handshake,
        inner_handshake,
        inner_random: *inner_random,
        public_name: config.public_name.clone(),
        config_id: config.config_id,
    })
}

/// Checks the RFC 9849 acceptance confirmation in `ServerHello.random`.
pub(crate) fn accepted(
    server_hello: &[u8],
    inner_handshake: &[u8],
    inner_random: &[u8; 32],
) -> bool {
    let Some(received) = server_hello.get(30..38) else {
        return false;
    };
    let mut modified = server_hello.to_vec();
    let Some(random) = modified.get_mut(30..38) else {
        return false;
    };
    random.fill(0);
    let mut transcript = Vec::with_capacity(inner_handshake.len().saturating_add(modified.len()));
    transcript.extend_from_slice(inner_handshake);
    transcript.extend_from_slice(&modified);
    let hash = sha256(&transcript);
    let secret = hkdf_extract(&[0_u8; 32], inner_random);
    let mut confirmation = [0_u8; 8];
    if expand_label(
        &secret,
        b"ech accept confirmation",
        &hash,
        &mut confirmation,
    )
    .is_err()
    {
        return false;
    }
    confirmation.as_slice() == received
}

fn pad_inner(
    inner: &[u8],
    name_length: usize,
    maximum_name_length: u8,
) -> Result<Vec<u8>, EchError> {
    let mut padded = inner.to_vec();
    let extra = usize::from(maximum_name_length).saturating_sub(name_length);
    padded.resize(padded.len().saturating_add(extra), 0);
    let length = padded.len();
    let remainder = length
        .checked_sub(1)
        .and_then(|value| value.checked_rem(32))
        .ok_or(EchError::InvalidConfig)?;
    let padding = 31_usize.saturating_sub(remainder);
    padded.resize(length.saturating_add(padding), 0);
    if padded.len() > MAX_INNER_BYTES {
        return Err(EchError::TooLarge);
    }
    Ok(padded)
}

fn append_extension(body: &[u8], extension_type: u16, data: &[u8]) -> Result<Vec<u8>, EchError> {
    let offset = extensions_length_offset(body)?;
    let old_length = u16::from_be_bytes(
        body.get(offset..offset.checked_add(2).ok_or(EchError::InvalidConfig)?)
            .ok_or(EchError::InvalidConfig)?
            .try_into()
            .map_err(|_error| EchError::InvalidConfig)?,
    );
    let old_end = offset
        .checked_add(2)
        .and_then(|value| value.checked_add(usize::from(old_length)))
        .ok_or(EchError::InvalidConfig)?;
    if old_end != body.len() {
        return Err(EchError::InvalidConfig);
    }
    let extension_length = u16::try_from(data.len()).map_err(|_error| EchError::TooLarge)?;
    let new_length = old_length
        .checked_add(4)
        .and_then(|value| value.checked_add(extension_length))
        .ok_or(EchError::TooLarge)?;
    let mut output = Vec::with_capacity(body.len().saturating_add(data.len().saturating_add(4)));
    output.extend_from_slice(body.get(..offset).ok_or(EchError::InvalidConfig)?);
    output.extend_from_slice(&new_length.to_be_bytes());
    output.extend_from_slice(
        body.get(offset.saturating_add(2)..old_end)
            .ok_or(EchError::InvalidConfig)?,
    );
    output.extend_from_slice(&extension_type.to_be_bytes());
    output.extend_from_slice(&extension_length.to_be_bytes());
    output.extend_from_slice(data);
    Ok(output)
}

fn extensions_length_offset(body: &[u8]) -> Result<usize, EchError> {
    let mut position = 0_usize;
    position = position.checked_add(2).ok_or(EchError::InvalidConfig)?;
    position = position.checked_add(32).ok_or(EchError::InvalidConfig)?;
    let session = usize::from(*body.get(position).ok_or(EchError::InvalidConfig)?);
    position = position
        .checked_add(1)
        .and_then(|value| value.checked_add(session))
        .ok_or(EchError::InvalidConfig)?;
    let ciphers = usize::from(read_u16(body, &mut position).ok_or(EchError::InvalidConfig)?);
    position = position
        .checked_add(ciphers)
        .ok_or(EchError::InvalidConfig)?;
    let compression = usize::from(*body.get(position).ok_or(EchError::InvalidConfig)?);
    position = position
        .checked_add(1)
        .and_then(|value| value.checked_add(compression))
        .ok_or(EchError::InvalidConfig)?;
    if position.checked_add(2).ok_or(EchError::InvalidConfig)? > body.len() {
        return Err(EchError::InvalidConfig);
    }
    Ok(position)
}

fn handshake_message(body: &[u8]) -> Result<Vec<u8>, EchError> {
    let length = u32::try_from(body.len()).map_err(|_error| EchError::TooLarge)?;
    let bytes = length.to_be_bytes();
    let mut output = Vec::with_capacity(HANDSHAKE_HEADER_BYTES.saturating_add(body.len()));
    output.push(1);
    output.extend_from_slice(bytes.get(1..).ok_or(EchError::InvalidConfig)?);
    output.extend_from_slice(body);
    Ok(output)
}

/// ECH handshake status.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
#[non_exhaustive]
pub enum EchStatus {
    /// The server accepted the inner `ClientHello`.
    Accepted,
    /// The server completed the handshake with the outer `ClientHello`.
    Rejected,
    /// No usable HTTPS `ech` configuration was published.
    NotConfigured,
    /// A configured feature is not supported by this probe.
    Unsupported,
    /// The lookup or ECH handshake failed.
    Error,
}

impl EchStatus {
    /// Returns the stable report label.
    #[inline]
    #[must_use]
    pub const fn as_str(self) -> &'static str {
        match self {
            Self::Accepted => "accepted",
            Self::Rejected => "rejected",
            Self::NotConfigured => "not-configured",
            Self::Unsupported => "unsupported",
            Self::Error => "error",
        }
    }
}

/// One ECH probe result.
#[derive(Debug, Clone, PartialEq, Eq)]
#[non_exhaustive]
pub struct EchOutcome {
    status: EchStatus,
    public_name: Option<String>,
    config_id: Option<u8>,
    retry_configs: usize,
    retry_list: Option<EchConfigList>,
    retries: u8,
    detail: String,
}

impl EchOutcome {
    /// Returns the ECH status.
    #[inline]
    #[must_use]
    pub const fn status(&self) -> EchStatus {
        self.status
    }

    /// Returns the client-facing server name, when known.
    #[inline]
    #[must_use]
    pub fn public_name(&self) -> Option<&str> {
        self.public_name.as_deref()
    }

    /// Returns the selected config identifier, when known.
    #[inline]
    #[must_use]
    pub const fn config_id(&self) -> Option<u8> {
        self.config_id
    }

    /// Returns the number of retry configurations sent on rejection.
    #[inline]
    #[must_use]
    pub const fn retry_configs(&self) -> usize {
        self.retry_configs
    }

    /// Returns the server-provided retry configuration list.
    #[inline]
    #[must_use]
    pub const fn retry_list(&self) -> Option<&EchConfigList> {
        self.retry_list.as_ref()
    }

    /// Returns the number of automatic ECH retries performed.
    #[inline]
    #[must_use]
    pub const fn retries(&self) -> u8 {
        self.retries
    }

    /// Returns a short explanation.
    #[inline]
    #[must_use]
    pub fn detail(&self) -> &str {
        &self.detail
    }

    pub(crate) fn accepted(public_name: String, config_id: u8) -> Self {
        Self {
            status: EchStatus::Accepted,
            public_name: Some(public_name),
            config_id: Some(config_id),
            retry_configs: 0,
            retry_list: None,
            retries: 0,
            detail: "the server accepted the encrypted inner ClientHello".to_owned(),
        }
    }

    pub(crate) fn rejected(public_name: String, config_id: u8, retry_configs: usize) -> Self {
        Self {
            status: EchStatus::Rejected,
            public_name: Some(public_name),
            config_id: Some(config_id),
            retry_configs,
            retry_list: None,
            retries: 0,
            detail: "the server completed the handshake with the outer ClientHello".to_owned(),
        }
    }

    pub(crate) fn not_configured(detail: impl Into<String>) -> Self {
        Self {
            status: EchStatus::NotConfigured,
            public_name: None,
            config_id: None,
            retry_configs: 0,
            retry_list: None,
            retries: 0,
            detail: detail.into(),
        }
    }

    pub(crate) fn unsupported(detail: impl Into<String>) -> Self {
        Self {
            status: EchStatus::Unsupported,
            public_name: None,
            config_id: None,
            retry_configs: 0,
            retry_list: None,
            retries: 0,
            detail: detail.into(),
        }
    }

    pub(crate) fn error(detail: impl Into<String>) -> Self {
        Self {
            status: EchStatus::Error,
            public_name: None,
            config_id: None,
            retry_configs: 0,
            retry_list: None,
            retries: 0,
            detail: detail.into(),
        }
    }

    pub(crate) fn set_retry_configs(&mut self, list: EchConfigList) {
        self.retry_configs = list.configs().len();
        self.retry_list = Some(list);
    }

    pub(crate) const fn mark_retried(&mut self) {
        self.retries = self.retries.saturating_add(1);
    }
}

/// ECH lookup or construction failure.
#[derive(Debug)]
#[non_exhaustive]
pub enum EchError {
    /// DNS transport or framing failed.
    Dns(DnsTargetError),
    /// A core parser or cryptographic operation failed.
    Core(CoreError),
    /// No HTTPS `ech` configuration is published.
    NotConfigured,
    /// A configuration record is malformed.
    InvalidConfig,
    /// A constructed message exceeds a bound.
    TooLarge,
}

impl fmt::Display for EchError {
    #[inline]
    fn fmt(&self, formatter: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::Dns(error) => write!(formatter, "ECH DNS lookup failed: {error}"),
            Self::Core(error) => write!(formatter, "ECH parsing failed: {error}"),
            Self::NotConfigured => formatter.write_str("no HTTPS ECH configuration is published"),
            Self::InvalidConfig => formatter.write_str("invalid ECH configuration"),
            Self::TooLarge => formatter.write_str("ECH message exceeds the configured cap"),
        }
    }
}

impl std::error::Error for EchError {
    #[inline]
    fn source(&self) -> Option<&(dyn std::error::Error + 'static)> {
        match self {
            Self::Dns(error) => Some(error),
            Self::Core(error) => Some(error),
            _ => None,
        }
    }
}

impl From<DnsTargetError> for EchError {
    #[inline]
    fn from(error: DnsTargetError) -> Self {
        Self::Dns(error)
    }
}

impl From<CoreError> for EchError {
    #[inline]
    fn from(error: CoreError) -> Self {
        Self::Core(error)
    }
}

impl fmt::Display for EchOutcome {
    #[inline]
    fn fmt(&self, formatter: &mut fmt::Formatter<'_>) -> fmt::Result {
        formatter.write_str(self.status.as_str())
    }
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

    use super::{EchConfigList, EchOutcome, EchStatus, build, build_with_share, valid_public_name};
    use sk3w3r_core::encoding::base64::decode_into;
    use sk3w3r_core::wire::tls::client_hello::KeyShareInput;
    use std::vec;
    use std::vec::Vec;

    fn decode(input: &str) -> Vec<u8> {
        let mut output = vec![0_u8; input.len()];
        let written = decode_into(input.as_bytes(), &mut output).expect("base64");
        output.truncate(written);
        output
    }

    #[test]
    fn parses_live_defo_configuration() {
        let bytes = decode(
            "AMD+DQA8DAAgACAzvr7/HCsCYQDCIeA787FRaAd5xp+xtwyPoQhtCMisPQAEAAEAAQANY292ZXIuZGVmby5pZQAA/g0APGkAIAAgARHhJilPZW+Aibu+0HIxDVk2xLY2LKk2Wim82jfG7RcABAABAAEADWNvdmVyLmRlZm8uaWUAAP4NADzZACAAIAZCi2HXaTCJdx3g6mKfGtUFaSs+M9AfUVQ2lXiVpgQVAAQAAQABAA1jb3Zlci5kZWZvLmllAAA=",
        );
        let list = EchConfigList::parse(&bytes).expect("config list");
        let config = list.select_supported().expect("supported config");
        assert_eq!(config.config_id(), 0x0c);
        assert_eq!(config.public_name(), "cover.defo.ie");
        assert_eq!(config.kem_id(), 0x0020);
        assert_eq!(config.kdf_id(), 0x0001);
        assert_eq!(config.aead_id(), 0x0001);
    }

    #[test]
    fn rejects_invalid_public_names() {
        assert!(valid_public_name("cover.defo.ie"));
        assert!(!valid_public_name(""));
        assert!(!valid_public_name("bad_name.example"));
        assert!(!valid_public_name("a..b"));
        assert!(!valid_public_name(&"a".repeat(64)));
    }

    #[test]
    fn builds_padded_inner_and_outer_messages() {
        let bytes = decode(
            "AMD+DQA8DAAgACAzvr7/HCsCYQDCIeA787FRaAd5xp+xtwyPoQhtCMisPQAEAAEAAQANY292ZXIuZGVmby5pZQAA/g0APGkAIAAgARHhJilPZW+Aibu+0HIxDVk2xLY2LKk2Wim82jfG7RcABAABAAEADWNvdmVyLmRlZm8uaWUAAP4NADzZACAAIAZCi2HXaTCJdx3g6mKfGtUFaSs+M9AfUVQ2lXiVpgQVAAQAAQABAA1jb3Zlci5kZWZvLmllAAA=",
        );
        let list = EchConfigList::parse(&bytes).expect("config list");
        let config = list.select_supported().expect("supported config");
        let inner_random = [0x11_u8; 32];
        let outer_random = [0x22_u8; 32];
        let public = [0x33_u8; 32];
        let hpke_secret = [0x44_u8; 32];
        let hello = build(
            config,
            "defo.ie",
            &outer_random,
            &inner_random,
            &public,
            &hpke_secret,
            &[b"h2"],
        )
        .expect("build");
        assert_eq!(hello.public_name(), "cover.defo.ie");
        assert_eq!(hello.config_id(), 0x0c);
        assert_eq!(hello.inner_random(), &inner_random);
        assert!(hello.outer_handshake().len() > hello.inner_handshake().len());
        assert_eq!(hello.outer_handshake().first(), Some(&1));
        assert_eq!(hello.inner_handshake().first(), Some(&1));
        assert!(
            hello
                .outer_handshake()
                .windows(11)
                .any(|window| window == b"cover.defo.")
        );
        assert!(
            hello
                .inner_handshake()
                .windows(7)
                .any(|window| window == b"defo.ie")
        );
        let record = hello.record().expect("record");
        assert_eq!(record.get(..5).and_then(|h| h.get(..1)), Some(&[22][..]));
    }

    #[test]
    fn builds_ech_hello_retry_pair_with_p256_share() {
        let bytes = decode(
            "AMD+DQA8DAAgACAzvr7/HCsCYQDCIeA787FRaAd5xp+xtwyPoQhtCMisPQAEAAEAAQANY292ZXIuZGVmby5pZQAA/g0APGkAIAAgARHhJilPZW+Aibu+0HIxDVk2xLY2LKk2Wim82jfG7RcABAABAAEADWNvdmVyLmRlZm8uaWUAAP4NADzZACAAIAZCi2HXaTCJdx3g6mKfGtUFaSs+M9AfUVQ2lXiVpgQVAAQAAQABAA1jb3Zlci5kZWZvLmllAAA=",
        );
        let list = EchConfigList::parse(&bytes).expect("config list");
        let config = list.select_supported().expect("supported config");
        let p256 = [0x04_u8; 65];
        let hello = build_with_share(
            config,
            "defo.ie",
            &[0x22; 32],
            &[0x11; 32],
            KeyShareInput::new(0x0017, &p256),
            None,
            &[0x44; 32],
            &[b"h2"],
        )
        .expect("build");
        assert!(
            hello
                .inner_handshake()
                .windows(2)
                .any(|window| window == [0x00, 0x17])
        );
        assert!(
            hello
                .outer_handshake()
                .windows(2)
                .any(|window| window == [0x00, 0x17])
        );
    }

    #[test]
    fn retains_retry_configs_and_counts_retries() {
        let bytes = decode(
            "AMD+DQA8DAAgACAzvr7/HCsCYQDCIeA787FRaAd5xp+xtwyPoQhtCMisPQAEAAEAAQANY292ZXIuZGVmby5pZQAA/g0APGkAIAAgARHhJilPZW+Aibu+0HIxDVk2xLY2LKk2Wim82jfG7RcABAABAAEADWNvdmVyLmRlZm8uaWUAAP4NADzZACAAIAZCi2HXaTCJdx3g6mKfGtUFaSs+M9AfUVQ2lXiVpgQVAAQAAQABAA1jb3Zlci5kZWZvLmllAAA=",
        );
        let list = EchConfigList::parse(&bytes).expect("config list");
        let mut outcome = EchOutcome::rejected("cover.defo.ie".to_owned(), 0x0c, 0);
        outcome.set_retry_configs(list.clone());
        assert_eq!(outcome.retry_configs(), 3);
        assert_eq!(outcome.retry_list(), Some(&list));
        outcome.mark_retried();
        assert_eq!(outcome.retries(), 1);
        let first = list.select_supported().expect("first");
        assert!(list.select_supported_except(Some(first)).is_some());
    }

    #[test]
    fn status_labels_are_stable() {
        assert_eq!(EchStatus::Accepted.as_str(), "accepted");
        assert_eq!(EchStatus::Rejected.as_str(), "rejected");
        assert_eq!(EchStatus::NotConfigured.as_str(), "not-configured");
    }
}
