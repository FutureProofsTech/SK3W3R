//! SSH 2.0 banner, KEXINIT, hybrid ML-KEM key exchange, and host-key verification.

use std::io::{self, Read, Write};
use std::str;

use sk3w3r_core::bytes::Reader;
use sk3w3r_core::crypto::aes::Aes128;
use sk3w3r_core::crypto::aes_ctr::AesCtr;
use sk3w3r_core::crypto::dh::{MAX_DH_BYTES, dh_public, dh_shared};
use sk3w3r_core::crypto::ecdsa::{
    ecdh_public_p256, ecdh_public_p384, ecdh_public_p521, ecdh_shared_p256, ecdh_shared_p384,
    ecdh_shared_p521, verify_p256, verify_p384, verify_p521,
};
use sk3w3r_core::crypto::ed25519::verify_ed25519;
use sk3w3r_core::crypto::hmac::hmac_sha256;
use sk3w3r_core::crypto::ml_kem::{
    ParameterSet as MlKemParameterSet, decaps_internal as mlkem_decaps,
    keygen_internal as mlkem_keygen,
};
use sk3w3r_core::crypto::rsa::{Digest, verify_pkcs1_v1_5};
use sk3w3r_core::crypto::sha256::sha256;
use sk3w3r_core::crypto::sha512::{sha384, sha512};
use sk3w3r_core::crypto::x25519::x25519;
use sk3w3r_core::encoding::{base64, decode_hex_into};

use crate::entropy::Entropy;

const CLIENT_BANNER: &[u8] = b"SSH-2.0-sk3w3r_0.1\r\n";
const MAX_BANNER_LINE: usize = 255;
const MAX_BANNER_LINES: usize = 64;
const MAX_PACKET: usize = 65_536;
const MAX_NAME_LIST: usize = 16_384;
const MAX_NAMES: usize = 256;
const MAX_NAME: usize = 256;
const X25519_BASE: [u8; 32] = [
    9, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0,
];
const CLIENT_HOST_KEYS: &[&str] = &[
    "ssh-ed25519-cert-v01@openssh.com",
    "ecdsa-sha2-nistp256-cert-v01@openssh.com",
    "ecdsa-sha2-nistp384-cert-v01@openssh.com",
    "ecdsa-sha2-nistp521-cert-v01@openssh.com",
    "rsa-sha2-512-cert-v01@openssh.com",
    "rsa-sha2-256-cert-v01@openssh.com",
    "ssh-rsa-cert-v01@openssh.com",
    "ssh-ed25519",
    "ecdsa-sha2-nistp256",
    "ecdsa-sha2-nistp384",
    "ecdsa-sha2-nistp521",
    "rsa-sha2-512",
    "rsa-sha2-256",
];
const CLIENT_KEX: &str = "mlkem768x25519-sha256,curve25519-sha256,curve25519-sha256@libssh.org,ecdh-sha2-nistp256,ecdh-sha2-nistp384,ecdh-sha2-nistp521,diffie-hellman-group14-sha256,diffie-hellman-group16-sha512";
const KEX_MLKEM768_X25519: &str = "mlkem768x25519-sha256";
const KEX_CURVE25519: &str = "curve25519-sha256";
const KEX_CURVE25519_LIBSSH: &str = "curve25519-sha256@libssh.org";
const KEX_ECDH_P256: &str = "ecdh-sha2-nistp256";
const KEX_ECDH_P384: &str = "ecdh-sha2-nistp384";
const KEX_ECDH_P521: &str = "ecdh-sha2-nistp521";
const KEX_DH_GROUP14: &str = "diffie-hellman-group14-sha256";
const KEX_DH_GROUP16: &str = "diffie-hellman-group16-sha512";
const GROUP14_PRIME: &str = "FFFFFFFFFFFFFFFFC90FDAA22168C234C4C6628B80DC1CD129024E088A67CC74020BBEA63B139B22514A08798E3404DDEF9519B3CD3A431B302B0A6DF25F14374FE1356D6D51C245E485B576625E7EC6F44C42E9A637ED6B0BFF5CB6F406B7EDEE386BFB5A899FA5AE9F24117C4B1FE649286651ECE45B3DC2007CB8A163BF0598DA48361C55D39A69163FA8FD24CF5F83655D23DCA3AD961C62F356208552BB9ED529077096966D670C354E4ABC9804F1746C08CA18217C32905E462E36CE3BE39E772C180E86039B2783A2EC07A28FB5C55DF06F4C52C9DE2BCBF6955817183995497CEA956AE515D2261898FA051015728E5A8AACAA68FFFFFFFFFFFFFFFF";
const GROUP16_PRIME: &str = "FFFFFFFFFFFFFFFFC90FDAA22168C234C4C6628B80DC1CD129024E088A67CC74020BBEA63B139B22514A08798E3404DDEF9519B3CD3A431B302B0A6DF25F14374FE1356D6D51C245E485B576625E7EC6F44C42E9A637ED6B0BFF5CB6F406B7EDEE386BFB5A899FA5AE9F24117C4B1FE649286651ECE45B3DC2007CB8A163BF0598DA48361C55D39A69163FA8FD24CF5F83655D23DCA3AD961C62F356208552BB9ED529077096966D670C354E4ABC9804F1746C08CA18217C32905E462E36CE3BE39E772C180E86039B2783A2EC07A28FB5C55DF06F4C52C9DE2BCBF6955817183995497CEA956AE515D2261898FA051015728E5A8AAAC42DAD33170D04507A33A85521ABDF1CBA64ECFB850458DBEF0A8AEA71575D060C7DB3970F85A6E1E4C7ABF5AE8CDB0933D71E8C94E04A25619DCEE3D2261AD2EE6BF12FFA06D98A0864D87602733EC86A64521F2B18177B200CBBE117577A615D6C770988C0BAD946E208E24FA074E5AB3143DB5BFCE0FD108E4B82D120A92108011A723C12A787E6D788719A10BDBA5B2699C327186AF4E23C1A946834B6150BDA2583E9CA2AD44CE8DBBBC2DB04DE8EF92E8EFC141FBECAA6287C59474E6BC05D99B2964FA090C3A2233BA186515BE7ED1F612970CEE2D7AFB81BDD762170481CD0069127D5B05AA993B4EA988D8FDDC186FFB7DC90A6C08F4DF435C934063199FFFFFFFFFFFFFFFF";
const MLKEM768_EK_BYTES: usize = 1_184;
const MLKEM768_DK_BYTES: usize = 2_400;
const MLKEM768_CT_BYTES: usize = 1_088;

/// SSH inventory errors.
#[derive(Debug)]
#[non_exhaustive]
pub enum SshError {
    /// Stream I/O failed.
    Io(io::Error),
    /// The peer sent an invalid SSH response.
    Protocol,
    /// The identification line was too long.
    LineTooLong,
    /// Too many pre-banner lines were sent.
    TooManyLines,
    /// The binary packet exceeded the cap.
    PacketTooLarge,
    /// The binary packet or KEXINIT was malformed.
    BadPacket,
    /// SSH 1.x does not use the SSH 2.0 KEXINIT exchange.
    UnsupportedVersion,
}

impl std::fmt::Display for SshError {
    #[inline]
    fn fmt(&self, formatter: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        match self {
            Self::Io(error) => write!(formatter, "SSH I/O failed: {error}"),
            Self::Protocol => formatter.write_str("invalid SSH response"),
            Self::LineTooLong => formatter.write_str("SSH banner line too long"),
            Self::TooManyLines => formatter.write_str("too many SSH pre-banner lines"),
            Self::PacketTooLarge => formatter.write_str("SSH packet too large"),
            Self::BadPacket => formatter.write_str("malformed SSH packet"),
            Self::UnsupportedVersion => formatter.write_str("unsupported SSH version"),
        }
    }
}

impl std::error::Error for SshError {
    #[inline]
    fn source(&self) -> Option<&(dyn std::error::Error + 'static)> {
        match self {
            Self::Io(error) => Some(error),
            _ => None,
        }
    }
}

impl From<io::Error> for SshError {
    #[inline]
    fn from(error: io::Error) -> Self {
        Self::Io(error)
    }
}

impl From<sk3w3r_core::Error> for SshError {
    #[inline]
    fn from(_error: sk3w3r_core::Error) -> Self {
        Self::BadPacket
    }
}

/// Parsed OpenSSH host-certificate metadata.
#[derive(Debug, Clone, PartialEq, Eq)]
#[non_exhaustive]
pub struct SshCertificateSummary {
    key_id: String,
    serial: u64,
    cert_type: u32,
    principals: Vec<String>,
    valid_after: u64,
    valid_before: u64,
    ca_key_type: String,
    ca_fingerprint: String,
    ca_signature_valid: bool,
}

impl SshCertificateSummary {
    /// Returns the certificate key ID.
    #[inline]
    #[must_use]
    pub fn key_id(&self) -> &str {
        &self.key_id
    }

    /// Returns the certificate serial.
    #[inline]
    #[must_use]
    pub const fn serial(&self) -> u64 {
        self.serial
    }

    /// Returns the OpenSSH certificate type (`1` user, `2` host).
    #[inline]
    #[must_use]
    pub const fn cert_type(&self) -> u32 {
        self.cert_type
    }

    /// Returns the valid principals.
    #[inline]
    #[must_use]
    pub fn principals(&self) -> &[String] {
        &self.principals
    }

    /// Returns the `valid_after` Unix timestamp.
    #[inline]
    #[must_use]
    pub const fn valid_after(&self) -> u64 {
        self.valid_after
    }

    /// Returns the `valid_before` Unix timestamp.
    #[inline]
    #[must_use]
    pub const fn valid_before(&self) -> u64 {
        self.valid_before
    }

    /// Returns the CA key type.
    #[inline]
    #[must_use]
    pub fn ca_key_type(&self) -> &str {
        &self.ca_key_type
    }

    /// Returns the CA key SHA-256 fingerprint.
    #[inline]
    #[must_use]
    pub fn ca_fingerprint(&self) -> &str {
        &self.ca_fingerprint
    }

    /// Returns whether the CA signature verified over the certificate body.
    #[inline]
    #[must_use]
    pub const fn ca_signature_valid(&self) -> bool {
        self.ca_signature_valid
    }
}

/// Verified SSH host key from a curve25519 key exchange.
#[derive(Debug, Clone, PartialEq, Eq)]
#[non_exhaustive]
pub struct SshHostKey {
    algorithm: String,
    key_type: String,
    key_bits: usize,
    fingerprint: String,
    signature_valid: bool,
    certificate: Option<SshCertificateSummary>,
}

impl SshHostKey {
    /// Returns the negotiated host-key algorithm.
    #[inline]
    #[must_use]
    pub fn algorithm(&self) -> &str {
        &self.algorithm
    }

    /// Returns the host-key blob type.
    #[inline]
    #[must_use]
    pub fn key_type(&self) -> &str {
        &self.key_type
    }

    /// Returns the host-key size in bits.
    #[inline]
    #[must_use]
    pub const fn key_bits(&self) -> usize {
        self.key_bits
    }

    /// Returns the SHA-256 fingerprint.
    #[inline]
    #[must_use]
    pub fn fingerprint(&self) -> &str {
        &self.fingerprint
    }

    /// Returns whether the host-key signature verified over the exchange hash.
    #[inline]
    #[must_use]
    pub const fn signature_valid(&self) -> bool {
        self.signature_valid
    }

    /// Returns parsed host-certificate metadata when the host key is a certificate.
    #[inline]
    #[must_use]
    pub const fn certificate(&self) -> Option<&SshCertificateSummary> {
        self.certificate.as_ref()
    }
}

/// Observed SSH 2.0 capabilities.
#[derive(Debug, Clone)]
#[non_exhaustive]
pub struct SshOutcome {
    banner: String,
    kex_algorithms: Vec<String>,
    host_key_algorithms: Vec<String>,
    encryption_client_to_server: Vec<String>,
    encryption_server_to_client: Vec<String>,
    mac_client_to_server: Vec<String>,
    mac_server_to_client: Vec<String>,
    compression_client_to_server: Vec<String>,
    compression_server_to_client: Vec<String>,
    first_kex_packet_follows: bool,
    kex_algorithm: Option<String>,
    host_key: Option<SshHostKey>,
    transport_established: bool,
    service: Option<String>,
}

impl SshOutcome {
    /// Returns the server identification banner.
    #[inline]
    #[must_use]
    pub fn banner(&self) -> &str {
        &self.banner
    }

    /// Returns client-to-server key-exchange algorithms.
    #[inline]
    #[must_use]
    pub fn kex_algorithms(&self) -> &[String] {
        &self.kex_algorithms
    }

    /// Returns server host-key algorithms.
    #[inline]
    #[must_use]
    pub fn host_key_algorithms(&self) -> &[String] {
        &self.host_key_algorithms
    }

    /// Returns client-to-server encryption algorithms.
    #[inline]
    #[must_use]
    pub fn encryption_client_to_server(&self) -> &[String] {
        &self.encryption_client_to_server
    }

    /// Returns server-to-client encryption algorithms.
    #[inline]
    #[must_use]
    pub fn encryption_server_to_client(&self) -> &[String] {
        &self.encryption_server_to_client
    }

    /// Returns client-to-server MAC algorithms.
    #[inline]
    #[must_use]
    pub fn mac_client_to_server(&self) -> &[String] {
        &self.mac_client_to_server
    }

    /// Returns server-to-client MAC algorithms.
    #[inline]
    #[must_use]
    pub fn mac_server_to_client(&self) -> &[String] {
        &self.mac_server_to_client
    }

    /// Returns client-to-server compression algorithms.
    #[inline]
    #[must_use]
    pub fn compression_client_to_server(&self) -> &[String] {
        &self.compression_client_to_server
    }

    /// Returns server-to-client compression algorithms.
    #[inline]
    #[must_use]
    pub fn compression_server_to_client(&self) -> &[String] {
        &self.compression_server_to_client
    }

    /// Returns the `first_kex_packet_follows` flag.
    #[inline]
    #[must_use]
    pub const fn first_kex_packet_follows(&self) -> bool {
        self.first_kex_packet_follows
    }

    /// Returns the negotiated key-exchange algorithm when KEX completed.
    #[inline]
    #[must_use]
    pub fn kex_algorithm(&self) -> Option<&str> {
        self.kex_algorithm.as_deref()
    }

    /// Returns the verified server host key when key exchange completed.
    #[inline]
    #[must_use]
    pub const fn host_key(&self) -> Option<&SshHostKey> {
        self.host_key.as_ref()
    }

    /// Returns `true` when NEWKEYS and an encrypted service request completed.
    #[inline]
    #[must_use]
    pub const fn transport_established(&self) -> bool {
        self.transport_established
    }

    /// Returns the accepted SSH service name.
    #[inline]
    #[must_use]
    pub fn service(&self) -> Option<&str> {
        self.service.as_deref()
    }

    /// Returns `true` when a post-quantum/hybrid KEX algorithm is advertised.
    #[inline]
    #[must_use]
    pub fn has_pqc_kex(&self) -> bool {
        self.kex_algorithms.iter().any(|algorithm| {
            let lower = algorithm.to_ascii_lowercase();
            lower.contains("mlkem")
                || lower.contains("sntrup")
                || lower.contains("kyber")
                || lower.contains("frodo")
        })
    }
}

/// Performs the SSH identification exchange and reads KEXINIT.
///
/// # Errors
///
/// Returns [`SshError`] for I/O failures, unsupported versions, or malformed
/// or oversized packets.
#[inline]
pub fn probe<S>(stream: &mut S) -> Result<SshOutcome, SshError>
where
    S: Read + Write,
{
    let banner = read_banner(stream)?;
    stream.write_all(CLIENT_BANNER)?;
    let mut entropy = Entropy::open()?;
    let cookie: [u8; 16] = entropy.random_array()?;
    let client_kex = client_kexinit(&cookie);
    // The inventory remains useful if the peer closes after sending KEXINIT.
    let _ = write_packet(stream, &client_kex);
    let payload = read_kexinit_packet(stream)?;
    let mut outcome = parse_kexinit(&payload, banner)?;
    let _ = complete_key_exchange(stream, &mut outcome, &payload, &client_kex);
    Ok(outcome)
}

fn read_banner<S>(stream: &mut S) -> Result<String, SshError>
where
    S: Read,
{
    for _ in 0..MAX_BANNER_LINES {
        let Some(line) = read_line(stream)? else {
            return Err(SshError::Protocol);
        };
        if !line.starts_with(b"SSH-") {
            continue;
        }
        if line.len() > MAX_BANNER_LINE {
            return Err(SshError::LineTooLong);
        }
        if line.starts_with(b"SSH-1.") && !line.starts_with(b"SSH-1.99") {
            return Err(SshError::UnsupportedVersion);
        }
        return Ok(String::from_utf8_lossy(&line).into_owned());
    }

    Err(SshError::TooManyLines)
}

fn read_line<S>(stream: &mut S) -> Result<Option<Vec<u8>>, SshError>
where
    S: Read,
{
    let mut line = Vec::new();
    let mut byte = [0_u8; 1];

    loop {
        if stream.read(&mut byte)? == 0 {
            return if line.is_empty() {
                Ok(None)
            } else {
                Err(SshError::Protocol)
            };
        }
        if byte.first() == Some(&b'\n') {
            break;
        }
        if line.len() >= MAX_BANNER_LINE {
            return Err(SshError::LineTooLong);
        }
        if let Some(value) = byte.first() {
            line.push(*value);
        }
    }

    if line.last() == Some(&b'\r') {
        line.pop();
    }

    Ok(Some(line))
}

fn read_kexinit_packet<S>(stream: &mut S) -> Result<Vec<u8>, SshError>
where
    S: Read,
{
    let payload = read_packet(stream)?;
    if payload.first() != Some(&20) {
        return Err(SshError::BadPacket);
    }
    Ok(payload)
}

fn read_packet<S>(stream: &mut S) -> Result<Vec<u8>, SshError>
where
    S: Read,
{
    let mut length_bytes = [0_u8; 4];
    stream.read_exact(&mut length_bytes)?;
    let packet_length =
        usize::try_from(u32::from_be_bytes(length_bytes)).map_err(|_error| SshError::BadPacket)?;
    if packet_length > MAX_PACKET {
        return Err(SshError::PacketTooLarge);
    }
    if packet_length < 6 {
        return Err(SshError::BadPacket);
    }

    let mut packet = vec![0_u8; packet_length];
    stream.read_exact(&mut packet)?;

    let padding_length = usize::from(packet.first().copied().ok_or(SshError::BadPacket)?);
    if padding_length < 4 || padding_length >= packet_length {
        return Err(SshError::BadPacket);
    }
    let payload_length = packet_length
        .checked_sub(1)
        .and_then(|remaining| remaining.checked_sub(padding_length))
        .ok_or(SshError::BadPacket)?;
    let payload = packet
        .get(
            1..1_usize
                .checked_add(payload_length)
                .ok_or(SshError::BadPacket)?,
        )
        .ok_or(SshError::BadPacket)?;

    Ok(payload.to_vec())
}

#[derive(Clone, Copy, PartialEq, Eq)]
enum SshHash {
    Sha256,
    Sha384,
    Sha512,
}

impl SshHash {
    fn digest(self, data: &[u8]) -> Vec<u8> {
        match self {
            Self::Sha256 => sha256(data).to_vec(),
            Self::Sha384 => sha384(data).to_vec(),
            Self::Sha512 => sha512(data).to_vec(),
        }
    }
}

#[derive(Clone, Copy, PartialEq, Eq)]
enum PublicEncoding {
    SshString,
    Mpint,
}

#[derive(Clone, Copy, PartialEq, Eq)]
enum SharedEncoding {
    Mpint,
    SshString,
}

#[derive(Clone, Copy, PartialEq, Eq)]
enum KexAlgorithm {
    MlKem768X25519,
    Curve25519,
    Curve25519Libssh,
    EcdhP256,
    EcdhP384,
    EcdhP521,
    DhGroup14,
    DhGroup16,
}

impl KexAlgorithm {
    const ALL: [Self; 8] = [
        Self::MlKem768X25519,
        Self::Curve25519,
        Self::Curve25519Libssh,
        Self::EcdhP256,
        Self::EcdhP384,
        Self::EcdhP521,
        Self::DhGroup14,
        Self::DhGroup16,
    ];

    const fn name(self) -> &'static str {
        match self {
            Self::MlKem768X25519 => KEX_MLKEM768_X25519,
            Self::Curve25519 => KEX_CURVE25519,
            Self::Curve25519Libssh => KEX_CURVE25519_LIBSSH,
            Self::EcdhP256 => KEX_ECDH_P256,
            Self::EcdhP384 => KEX_ECDH_P384,
            Self::EcdhP521 => KEX_ECDH_P521,
            Self::DhGroup14 => KEX_DH_GROUP14,
            Self::DhGroup16 => KEX_DH_GROUP16,
        }
    }

    const fn hash(self) -> SshHash {
        match self {
            Self::EcdhP384 => SshHash::Sha384,
            Self::EcdhP521 | Self::DhGroup16 => SshHash::Sha512,
            _ => SshHash::Sha256,
        }
    }

    const fn public_encoding(self) -> PublicEncoding {
        match self {
            Self::DhGroup14 | Self::DhGroup16 => PublicEncoding::Mpint,
            _ => PublicEncoding::SshString,
        }
    }

    const fn shared_encoding(self) -> SharedEncoding {
        match self {
            Self::MlKem768X25519 => SharedEncoding::SshString,
            _ => SharedEncoding::Mpint,
        }
    }
}

type KexMaterial = (Vec<u8>, Vec<u8>, Vec<u8>);

fn build_kex_material(kex: KexAlgorithm, entropy: &mut Entropy) -> Result<KexMaterial, SshError> {
    match kex {
        KexAlgorithm::MlKem768X25519 => {
            let secret: [u8; 32] = entropy.random_array()?;
            let x25519_public = x25519(&secret, &X25519_BASE);
            let d: [u8; 32] = entropy.random_array()?;
            let z: [u8; 32] = entropy.random_array()?;
            let mut encapsulation_key = [0_u8; MLKEM768_EK_BYTES];
            let mut decapsulation_key = [0_u8; MLKEM768_DK_BYTES];
            mlkem_keygen(
                MlKemParameterSet::MlKem768,
                &d,
                &z,
                &mut encapsulation_key,
                &mut decapsulation_key,
            )
            .map_err(|_| SshError::Protocol)?;
            let mut client_public = Vec::with_capacity(MLKEM768_EK_BYTES.saturating_add(32));
            client_public.extend_from_slice(&encapsulation_key);
            client_public.extend_from_slice(&x25519_public);
            Ok((client_public, secret.to_vec(), decapsulation_key.to_vec()))
        }
        KexAlgorithm::Curve25519 | KexAlgorithm::Curve25519Libssh => {
            let secret: [u8; 32] = entropy.random_array()?;
            let public = x25519(&secret, &X25519_BASE);
            Ok((public.to_vec(), secret.to_vec(), Vec::new()))
        }
        KexAlgorithm::EcdhP256 => {
            let secret: [u8; 32] = entropy.random_array()?;
            let public = ecdh_public_p256(&secret).map_err(|_| SshError::Protocol)?;
            Ok((public.to_vec(), secret.to_vec(), Vec::new()))
        }
        KexAlgorithm::EcdhP384 => {
            let secret: [u8; 48] = entropy.random_array()?;
            let public = ecdh_public_p384(&secret).map_err(|_| SshError::Protocol)?;
            Ok((public.to_vec(), secret.to_vec(), Vec::new()))
        }
        KexAlgorithm::EcdhP521 => {
            let secret: [u8; 66] = entropy.random_array()?;
            let public = ecdh_public_p521(&secret).map_err(|_| SshError::Protocol)?;
            Ok((public.to_vec(), secret.to_vec(), Vec::new()))
        }
        KexAlgorithm::DhGroup14 => {
            let secret: [u8; 32] = entropy.random_array()?;
            let public = dh_public_value(kex, &secret)?;
            Ok((public, secret.to_vec(), Vec::new()))
        }
        KexAlgorithm::DhGroup16 => {
            let secret: [u8; 48] = entropy.random_array()?;
            let public = dh_public_value(kex, &secret)?;
            Ok((public, secret.to_vec(), Vec::new()))
        }
    }
}

fn dh_prime(kex: KexAlgorithm) -> Result<Vec<u8>, SshError> {
    let hex = match kex {
        KexAlgorithm::DhGroup14 => GROUP14_PRIME,
        KexAlgorithm::DhGroup16 => GROUP16_PRIME,
        _ => return Err(SshError::Protocol),
    };
    let mut prime = vec![0_u8; MAX_DH_BYTES];
    let length = decode_hex_into(hex.as_bytes(), &mut prime).map_err(|_| SshError::Protocol)?;
    prime.truncate(length);
    Ok(prime)
}

fn dh_public_value(kex: KexAlgorithm, secret: &[u8]) -> Result<Vec<u8>, SshError> {
    let prime = dh_prime(kex)?;
    let mut output = [0_u8; MAX_DH_BYTES];
    let length = dh_public(&prime, &[2], secret, &mut output).map_err(|_| SshError::Protocol)?;
    output
        .get(..length)
        .map(<[u8]>::to_vec)
        .ok_or(SshError::Protocol)
}

fn kex_shared(
    kex: KexAlgorithm,
    secret: &[u8],
    mlkem_dk: &[u8],
    server_public: &[u8],
) -> Result<Vec<u8>, SshError> {
    match kex {
        KexAlgorithm::MlKem768X25519 => {
            if server_public.len() != MLKEM768_CT_BYTES.saturating_add(32) {
                return Err(SshError::BadPacket);
            }
            let (ciphertext, peer_x25519) = server_public.split_at(MLKEM768_CT_BYTES);
            let peer_x25519: [u8; 32] = peer_x25519.try_into().map_err(|_| SshError::BadPacket)?;
            let mut mlkem_shared = [0_u8; 32];
            mlkem_decaps(
                MlKemParameterSet::MlKem768,
                mlkem_dk,
                ciphertext,
                &mut mlkem_shared,
            )
            .map_err(|_| SshError::Protocol)?;
            let secret: [u8; 32] = secret.try_into().map_err(|_| SshError::BadPacket)?;
            let x25519_shared = x25519(&secret, &peer_x25519);
            let mut combined = Vec::with_capacity(64);
            combined.extend_from_slice(&mlkem_shared);
            combined.extend_from_slice(&x25519_shared);
            Ok(sha256(&combined).to_vec())
        }
        KexAlgorithm::Curve25519 | KexAlgorithm::Curve25519Libssh => {
            if server_public.len() != 32 {
                return Err(SshError::BadPacket);
            }
            let peer: [u8; 32] = server_public.try_into().map_err(|_| SshError::BadPacket)?;
            let secret: [u8; 32] = secret.try_into().map_err(|_| SshError::BadPacket)?;
            Ok(x25519(&secret, &peer).to_vec())
        }
        KexAlgorithm::EcdhP256 => ecdh_shared_p256(secret, server_public)
            .map(|value| value.to_vec())
            .map_err(|_| SshError::Protocol),
        KexAlgorithm::EcdhP384 => ecdh_shared_p384(secret, server_public)
            .map(|value| value.to_vec())
            .map_err(|_| SshError::Protocol),
        KexAlgorithm::EcdhP521 => ecdh_shared_p521(secret, server_public)
            .map(|value| value.to_vec())
            .map_err(|_| SshError::Protocol),
        KexAlgorithm::DhGroup14 | KexAlgorithm::DhGroup16 => {
            let prime = dh_prime(kex)?;
            let mut output = [0_u8; MAX_DH_BYTES];
            let length = dh_shared(&prime, server_public, secret, &mut output)
                .map_err(|_| SshError::Protocol)?;
            output
                .get(..length)
                .map(<[u8]>::to_vec)
                .ok_or(SshError::Protocol)
        }
    }
}

#[allow(clippy::too_many_lines)] // One bounded hybrid/classical KEX state machine.
fn complete_key_exchange<S>(
    stream: &mut S,
    outcome: &mut SshOutcome,
    server_payload: &[u8],
    client_kex: &[u8],
) -> Result<(), SshError>
where
    S: Read + Write,
{
    let Some(kex) = KexAlgorithm::ALL.into_iter().find(|candidate| {
        outcome
            .kex_algorithms
            .iter()
            .any(|algorithm| algorithm == candidate.name())
    }) else {
        return Ok(());
    };
    let Some(host_key_algorithm) = outcome
        .host_key_algorithms
        .iter()
        .find(|algorithm| CLIENT_HOST_KEYS.contains(&algorithm.as_str()))
    else {
        return Ok(());
    };
    let mut entropy = Entropy::open()?;
    if outcome.first_kex_packet_follows
        && (outcome
            .kex_algorithms
            .first()
            .is_none_or(|first| first != kex.name())
            || outcome
                .host_key_algorithms
                .first()
                .is_none_or(|first| first != host_key_algorithm))
    {
        let _ignored = read_packet(stream)?;
    }

    let (client_public, secret, mlkem_dk) = build_kex_material(kex, &mut entropy)?;
    let mut init = vec![30];
    if kex.public_encoding() == PublicEncoding::Mpint {
        push_mpint(&mut init, &client_public);
    } else {
        push_string(&mut init, &client_public);
    }
    write_packet(stream, &init)?;

    let reply = read_packet(stream)?;
    let mut reader = Reader::new(&reply);
    if reader.read_u8()? != 31 {
        return Err(SshError::BadPacket);
    }
    let key_blob = read_ssh_string(&mut reader)?;
    let server_public = read_ssh_string(&mut reader)?;
    let signature = read_ssh_string(&mut reader)?;
    if !reader.is_empty() {
        return Err(SshError::BadPacket);
    }
    let shared = kex_shared(kex, &secret, &mlkem_dk, server_public)?;
    let client_banner = CLIENT_BANNER.strip_suffix(b"\r\n").unwrap_or(CLIENT_BANNER);
    let exchange_hash = exchange_hash(
        client_banner,
        outcome.banner.as_bytes(),
        client_kex,
        server_payload,
        key_blob,
        &client_public,
        server_public,
        &shared,
        kex.public_encoding(),
        kex.shared_encoding(),
        kex.hash(),
    );
    let host_key = parse_host_key(key_blob, signature, &exchange_hash, host_key_algorithm)?;
    outcome.kex_algorithm = Some(kex.name().to_owned());
    outcome.host_key = Some(host_key);
    let service = establish_transport(
        stream,
        kex.hash(),
        kex.shared_encoding(),
        &shared,
        &exchange_hash,
        outcome,
    )?;
    outcome.service = service;
    outcome.transport_established = outcome.service.is_some();
    Ok(())
}

fn establish_transport<S>(
    stream: &mut S,
    hash: SshHash,
    shared_encoding: SharedEncoding,
    shared: &[u8],
    exchange_hash: &[u8],
    outcome: &SshOutcome,
) -> Result<Option<String>, SshError>
where
    S: Read + Write,
{
    let client_cipher_ok = outcome
        .encryption_client_to_server
        .iter()
        .any(|algorithm| algorithm == "aes128-ctr")
        && outcome
            .encryption_server_to_client
            .iter()
            .any(|algorithm| algorithm == "aes128-ctr");
    let client_mac_ok = outcome
        .mac_client_to_server
        .iter()
        .any(|algorithm| algorithm == "hmac-sha2-256")
        && outcome
            .mac_server_to_client
            .iter()
            .any(|algorithm| algorithm == "hmac-sha2-256");
    if !client_cipher_ok || !client_mac_ok {
        return Ok(None);
    }
    let mut k = Vec::new();
    if shared_encoding == SharedEncoding::SshString {
        push_string(&mut k, shared);
    } else {
        push_mpint(&mut k, shared);
    }
    let mut session_id = exchange_hash.to_vec();
    let iv_client = ssh_derive(hash, &k, exchange_hash, b'A', &session_id, 16);
    let iv_server = ssh_derive(hash, &k, exchange_hash, b'B', &session_id, 16);
    let key_client = ssh_derive(hash, &k, exchange_hash, b'C', &session_id, 16);
    let key_server = ssh_derive(hash, &k, exchange_hash, b'D', &session_id, 16);
    let mac_client = ssh_derive(hash, &k, exchange_hash, b'E', &session_id, 32);
    let mac_server = ssh_derive(hash, &k, exchange_hash, b'F', &session_id, 32);
    let client_key: [u8; 16] = key_client
        .get(..16)
        .and_then(|value| value.try_into().ok())
        .ok_or(SshError::BadPacket)?;
    let server_key: [u8; 16] = key_server
        .get(..16)
        .and_then(|value| value.try_into().ok())
        .ok_or(SshError::BadPacket)?;
    let client_iv: [u8; 16] = iv_client
        .get(..16)
        .and_then(|value| value.try_into().ok())
        .ok_or(SshError::BadPacket)?;
    let server_iv: [u8; 16] = iv_server
        .get(..16)
        .and_then(|value| value.try_into().ok())
        .ok_or(SshError::BadPacket)?;
    let client_mac: [u8; 32] = mac_client
        .get(..32)
        .and_then(|value| value.try_into().ok())
        .ok_or(SshError::BadPacket)?;
    let server_mac: [u8; 32] = mac_server
        .get(..32)
        .and_then(|value| value.try_into().ok())
        .ok_or(SshError::BadPacket)?;

    write_packet(stream, &[21])?;
    let server_newkeys = read_packet(stream)?;
    if server_newkeys.first().copied() != Some(21) {
        return Ok(None);
    }
    let mut transport = SshTransport {
        client: AesCtr::new(Aes128::new(&client_key), client_iv),
        server: AesCtr::new(Aes128::new(&server_key), server_iv),
        client_mac,
        server_mac,
        client_sequence: 3,
        server_sequence: 3,
    };
    let mut request = vec![5];
    push_string(&mut request, b"ssh-userauth");
    if transport.write_packet(stream, &request).is_err() {
        return Ok(None);
    }
    let Ok(response) = transport.read_packet(stream) else {
        return Ok(None);
    };
    if response.first().copied() != Some(6) {
        return Ok(None);
    }
    let mut reader = Reader::new(response.get(1..).ok_or(SshError::BadPacket)?);
    let service = read_ssh_string(&mut reader)?;
    if !reader.is_empty() {
        return Ok(None);
    }
    session_id.clear();
    Ok(Some(String::from_utf8_lossy(service).into_owned()))
}

struct SshTransport {
    client: AesCtr<Aes128>,
    server: AesCtr<Aes128>,
    client_mac: [u8; 32],
    server_mac: [u8; 32],
    client_sequence: u32,
    server_sequence: u32,
}

impl SshTransport {
    fn write_packet<S: Write>(&mut self, stream: &mut S, payload: &[u8]) -> Result<(), SshError> {
        let mut padding = 4_usize;
        while (4_usize
            .saturating_add(1)
            .saturating_add(payload.len())
            .saturating_add(padding))
            % 8
            != 0
        {
            padding = padding.saturating_add(1);
            if padding > 255 {
                return Err(SshError::BadPacket);
            }
        }
        let packet_length = 1_usize
            .saturating_add(payload.len())
            .saturating_add(padding);
        let mut plaintext = Vec::with_capacity(packet_length.saturating_add(4));
        plaintext.extend_from_slice(
            &u32::try_from(packet_length)
                .map_err(|_| SshError::BadPacket)?
                .to_be_bytes(),
        );
        plaintext.push(u8::try_from(padding).map_err(|_| SshError::BadPacket)?);
        plaintext.extend_from_slice(payload);
        plaintext.resize(plaintext.len().saturating_add(padding), 0);
        let mut mac_input = Vec::with_capacity(plaintext.len().saturating_add(4));
        mac_input.extend_from_slice(&self.client_sequence.to_be_bytes());
        mac_input.extend_from_slice(&plaintext);
        let mac = hmac_sha256(&self.client_mac, &mac_input);
        self.client.apply_keystream(&mut plaintext);
        stream.write_all(&plaintext)?;
        stream.write_all(&mac)?;
        self.client_sequence = self.client_sequence.wrapping_add(1);
        Ok(())
    }

    fn read_packet<S: Read>(&mut self, stream: &mut S) -> Result<Vec<u8>, SshError> {
        let mut length_bytes = [0_u8; 4];
        stream.read_exact(&mut length_bytes)?;
        self.server.apply_keystream(&mut length_bytes);
        let packet_length =
            usize::try_from(u32::from_be_bytes(length_bytes)).map_err(|_| SshError::BadPacket)?;
        if !(5..=MAX_PACKET).contains(&packet_length) {
            return Err(SshError::BadPacket);
        }
        let mut plaintext = vec![0_u8; packet_length.saturating_add(4)];
        plaintext
            .get_mut(..4)
            .ok_or(SshError::BadPacket)?
            .copy_from_slice(&length_bytes);
        stream.read_exact(plaintext.get_mut(4..).ok_or(SshError::BadPacket)?)?;
        self.server
            .apply_keystream(plaintext.get_mut(4..).ok_or(SshError::BadPacket)?);
        let mut mac = [0_u8; 32];
        stream.read_exact(&mut mac)?;
        let mut mac_input = Vec::with_capacity(plaintext.len().saturating_add(4));
        mac_input.extend_from_slice(&self.server_sequence.to_be_bytes());
        mac_input.extend_from_slice(&plaintext);
        let expected = hmac_sha256(&self.server_mac, &mac_input);
        if !constant_time_equal(&mac, &expected) {
            return Err(SshError::BadPacket);
        }
        self.server_sequence = self.server_sequence.wrapping_add(1);
        let padding = usize::from(*plaintext.get(4).ok_or(SshError::BadPacket)?);
        if padding < 4 || padding.saturating_add(5) > packet_length {
            return Err(SshError::BadPacket);
        }
        let payload_end = packet_length.saturating_sub(padding).saturating_add(4);
        let payload = plaintext
            .get(5..payload_end)
            .ok_or(SshError::BadPacket)?
            .to_vec();
        Ok(payload)
    }
}

fn ssh_derive(
    hash: SshHash,
    k: &[u8],
    exchange_hash: &[u8],
    letter: u8,
    session_id: &[u8],
    length: usize,
) -> Vec<u8> {
    let mut input = Vec::with_capacity(k.len().saturating_add(64));
    input.extend_from_slice(k);
    input.extend_from_slice(exchange_hash);
    input.push(letter);
    input.extend_from_slice(session_id);
    let mut output = hash.digest(&input);
    while output.len() < length {
        let mut more = Vec::with_capacity(k.len().saturating_add(output.len()).saturating_add(64));
        more.extend_from_slice(k);
        more.extend_from_slice(exchange_hash);
        more.extend_from_slice(&output);
        output.extend_from_slice(&hash.digest(&more));
    }
    output.truncate(length);
    output
}

fn constant_time_equal(left: &[u8], right: &[u8]) -> bool {
    if left.len() != right.len() {
        return false;
    }
    let mut difference = 0_u8;
    for (a, b) in left.iter().zip(right) {
        difference |= a ^ b;
    }
    difference == 0
}

fn client_kexinit(cookie: &[u8; 16]) -> Vec<u8> {
    let mut payload = Vec::new();
    payload.push(20);
    payload.extend_from_slice(cookie);
    for list in [
        CLIENT_KEX.to_owned(),
        CLIENT_HOST_KEYS.join(","),
        "aes128-ctr".to_owned(),
        "aes128-ctr".to_owned(),
        "hmac-sha2-256".to_owned(),
        "hmac-sha2-256".to_owned(),
        "none".to_owned(),
        "none".to_owned(),
        String::new(),
        String::new(),
    ] {
        push_string(&mut payload, list.as_bytes());
    }
    payload.push(0);
    payload.extend_from_slice(&0_u32.to_be_bytes());
    payload
}

fn write_packet<S>(stream: &mut S, payload: &[u8]) -> Result<(), SshError>
where
    S: Write,
{
    let mut padding = 4_usize;
    while 4_usize
        .checked_add(1)
        .and_then(|value| value.checked_add(payload.len()))
        .and_then(|value| value.checked_add(padding))
        .is_none_or(|length| length % 8 != 0)
    {
        padding = padding.checked_add(1).ok_or(SshError::BadPacket)?;
        if padding > 255 {
            return Err(SshError::BadPacket);
        }
    }
    let packet_length = 1_usize
        .checked_add(payload.len())
        .and_then(|value| value.checked_add(padding))
        .ok_or(SshError::BadPacket)?;
    let length = u32::try_from(packet_length).map_err(|_| SshError::BadPacket)?;
    stream.write_all(&length.to_be_bytes())?;
    stream.write_all(&[u8::try_from(padding).map_err(|_| SshError::BadPacket)?])?;
    stream.write_all(payload)?;
    stream.write_all(&vec![0_u8; padding])?;
    Ok(())
}

fn push_string(output: &mut Vec<u8>, value: &[u8]) {
    output.extend_from_slice(&u32::try_from(value.len()).unwrap_or(u32::MAX).to_be_bytes());
    output.extend_from_slice(value);
}

fn read_ssh_string<'a>(reader: &mut Reader<'a>) -> Result<&'a [u8], SshError> {
    let length = usize::try_from(reader.read_u32_be()?).map_err(|_| SshError::BadPacket)?;
    if length > MAX_PACKET {
        return Err(SshError::PacketTooLarge);
    }
    Ok(reader.read_bytes(length)?)
}

fn push_mpint(output: &mut Vec<u8>, value: &[u8]) {
    let value = strip_leading_zeros(value);
    if value.is_empty() {
        push_string(output, &[]);
        return;
    }
    if value.first().is_some_and(|byte| byte & 0x80 != 0) {
        let mut prefixed = Vec::with_capacity(value.len().saturating_add(1));
        prefixed.push(0);
        prefixed.extend_from_slice(value);
        push_string(output, &prefixed);
    } else {
        push_string(output, value);
    }
}

fn strip_leading_zeros(value: &[u8]) -> &[u8] {
    let mut start = 0_usize;
    while start.saturating_add(1) < value.len() && value.get(start) == Some(&0) {
        start = start.saturating_add(1);
    }
    value.get(start..).unwrap_or(&[])
}

#[allow(clippy::too_many_arguments)] // RFC 4253 exchange-hash inputs.
fn exchange_hash(
    client_banner: &[u8],
    server_banner: &[u8],
    client_kex: &[u8],
    server_kex: &[u8],
    host_key: &[u8],
    client_public: &[u8],
    server_public: &[u8],
    shared: &[u8],
    public_encoding: PublicEncoding,
    shared_encoding: SharedEncoding,
    hash: SshHash,
) -> Vec<u8> {
    let mut data = Vec::new();
    for value in [
        client_banner,
        server_banner,
        client_kex,
        server_kex,
        host_key,
    ] {
        push_string(&mut data, value);
    }
    match public_encoding {
        PublicEncoding::SshString => {
            push_string(&mut data, client_public);
            push_string(&mut data, server_public);
        }
        PublicEncoding::Mpint => {
            push_mpint(&mut data, client_public);
            push_mpint(&mut data, server_public);
        }
    }
    match shared_encoding {
        SharedEncoding::Mpint => push_mpint(&mut data, shared),
        SharedEncoding::SshString => push_string(&mut data, shared),
    }
    hash.digest(&data)
}

enum SshPlainKey {
    Ed25519(Vec<u8>),
    EcdsaP256(Vec<u8>),
    EcdsaP384(Vec<u8>),
    EcdsaP521(Vec<u8>),
    Rsa { exponent: Vec<u8>, modulus: Vec<u8> },
}

impl SshPlainKey {
    fn bits(&self) -> usize {
        match self {
            Self::Ed25519(_) | Self::EcdsaP256(_) => 256,
            Self::EcdsaP384(_) => 384,
            Self::EcdsaP521(_) => 521,
            Self::Rsa { modulus, .. } => bit_length(modulus),
        }
    }

    fn verify(&self, signature_type: &[u8], signature_bytes: &[u8], message: &[u8]) -> bool {
        match self {
            Self::Ed25519(public) => {
                signature_type == b"ssh-ed25519"
                    && signature_bytes.len() == 64
                    && verify_ed25519(message, signature_bytes, public).unwrap_or(false)
            }
            Self::EcdsaP256(public) => {
                signature_type == b"ecdsa-sha2-nistp256"
                    && ecdsa_parts(signature_bytes)
                        .is_some_and(|(r, s)| verify_p256(message, r, s, public).unwrap_or(false))
            }
            Self::EcdsaP384(public) => {
                signature_type == b"ecdsa-sha2-nistp384"
                    && ecdsa_parts(signature_bytes)
                        .is_some_and(|(r, s)| verify_p384(message, r, s, public).unwrap_or(false))
            }
            Self::EcdsaP521(public) => {
                signature_type == b"ecdsa-sha2-nistp521"
                    && ecdsa_parts(signature_bytes)
                        .is_some_and(|(r, s)| verify_p521(message, r, s, public).unwrap_or(false))
            }
            Self::Rsa { exponent, modulus } => {
                let digest = if signature_type == b"rsa-sha2-512" {
                    Digest::Sha512
                } else if signature_type == b"rsa-sha2-256" {
                    Digest::Sha256
                } else {
                    return false;
                };
                verify_pkcs1_v1_5(modulus, exponent, digest, message, signature_bytes)
                    .unwrap_or(false)
            }
        }
    }
}

fn ecdsa_parts(signature_bytes: &[u8]) -> Option<(&[u8], &[u8])> {
    let mut values = Reader::new(signature_bytes);
    let r = read_ssh_string(&mut values).ok()?;
    let s = read_ssh_string(&mut values).ok()?;
    if !values.is_empty() || r.is_empty() || s.is_empty() {
        None
    } else {
        Some((r, s))
    }
}

fn read_plain_key(reader: &mut Reader<'_>, key_type: &[u8]) -> Result<SshPlainKey, SshError> {
    match key_type {
        b"ssh-ed25519" => {
            let public = read_ssh_string(reader)?;
            if public.len() != 32 {
                return Err(SshError::BadPacket);
            }
            Ok(SshPlainKey::Ed25519(public.to_vec()))
        }
        b"ecdsa-sha2-nistp256" => {
            let curve = read_ssh_string(reader)?;
            let public = read_ssh_string(reader)?;
            if curve != b"nistp256" || public.len() != 65 {
                return Err(SshError::BadPacket);
            }
            Ok(SshPlainKey::EcdsaP256(public.to_vec()))
        }
        b"ecdsa-sha2-nistp384" => {
            let curve = read_ssh_string(reader)?;
            let public = read_ssh_string(reader)?;
            if curve != b"nistp384" || public.len() != 97 {
                return Err(SshError::BadPacket);
            }
            Ok(SshPlainKey::EcdsaP384(public.to_vec()))
        }
        b"ecdsa-sha2-nistp521" => {
            let curve = read_ssh_string(reader)?;
            let public = read_ssh_string(reader)?;
            if curve != b"nistp521" || public.len() != 133 {
                return Err(SshError::BadPacket);
            }
            Ok(SshPlainKey::EcdsaP521(public.to_vec()))
        }
        b"ssh-rsa" | b"rsa-sha2-256" | b"rsa-sha2-512" => {
            let exponent = read_ssh_string(reader)?;
            let modulus = read_ssh_string(reader)?;
            if exponent.is_empty() || modulus.is_empty() {
                return Err(SshError::BadPacket);
            }
            Ok(SshPlainKey::Rsa {
                exponent: exponent.to_vec(),
                modulus: modulus.to_vec(),
            })
        }
        _ => Err(SshError::BadPacket),
    }
}

fn is_cert_type(key_type: &[u8]) -> bool {
    key_type.ends_with(b"-cert-v01@openssh.com")
}

fn cert_underlying_type(key_type: &[u8]) -> Option<&'static [u8]> {
    if key_type.starts_with(b"ssh-ed25519-cert") {
        Some(b"ssh-ed25519")
    } else if key_type.starts_with(b"ecdsa-sha2-nistp256-cert") {
        Some(b"ecdsa-sha2-nistp256")
    } else if key_type.starts_with(b"ecdsa-sha2-nistp384-cert") {
        Some(b"ecdsa-sha2-nistp384")
    } else if key_type.starts_with(b"ecdsa-sha2-nistp521-cert") {
        Some(b"ecdsa-sha2-nistp521")
    } else if key_type.starts_with(b"ssh-rsa-cert")
        || key_type.starts_with(b"rsa-sha2-256-cert")
        || key_type.starts_with(b"rsa-sha2-512-cert")
    {
        Some(b"ssh-rsa")
    } else {
        None
    }
}

fn cert_signature_matches(key_type: &[u8], signature_type: &[u8]) -> bool {
    if key_type.starts_with(b"ssh-ed25519-cert") {
        signature_type == b"ssh-ed25519"
    } else if key_type.starts_with(b"ecdsa-sha2-nistp256-cert") {
        signature_type == b"ecdsa-sha2-nistp256"
    } else if key_type.starts_with(b"ecdsa-sha2-nistp384-cert") {
        signature_type == b"ecdsa-sha2-nistp384"
    } else if key_type.starts_with(b"ecdsa-sha2-nistp521-cert") {
        signature_type == b"ecdsa-sha2-nistp521"
    } else if key_type.starts_with(b"ssh-rsa-cert")
        || key_type.starts_with(b"rsa-sha2-256-cert")
        || key_type.starts_with(b"rsa-sha2-512-cert")
    {
        matches!(
            signature_type,
            b"ssh-rsa" | b"rsa-sha2-256" | b"rsa-sha2-512"
        )
    } else {
        false
    }
}

fn signature_parts(blob: &[u8]) -> Result<(&[u8], &[u8]), SshError> {
    let mut reader = Reader::new(blob);
    let kind = read_ssh_string(&mut reader)?;
    let bytes = read_ssh_string(&mut reader)?;
    if !reader.is_empty() || bytes.is_empty() {
        return Err(SshError::BadPacket);
    }
    Ok((kind, bytes))
}

fn parse_principals(blob: &[u8]) -> Result<Vec<String>, SshError> {
    let mut reader = Reader::new(blob);
    let mut principals = Vec::new();
    while !reader.is_empty() {
        if principals.len() >= 32 {
            return Err(SshError::BadPacket);
        }
        let value = read_ssh_string(&mut reader)?;
        let text = str::from_utf8(value).map_err(|_| SshError::BadPacket)?;
        principals.push(text.to_owned());
    }
    Ok(principals)
}

fn ssh_fingerprint(blob: &[u8]) -> Result<String, SshError> {
    let fingerprint = sha256(blob);
    let mut encoded = [0_u8; 64];
    let length =
        base64::encode_into(&fingerprint, &mut encoded).map_err(|_error| SshError::BadPacket)?;
    let encoded = str::from_utf8(encoded.get(..length).ok_or(SshError::BadPacket)?)
        .map_err(|_| SshError::BadPacket)?;
    Ok(format!("SHA256:{encoded}"))
}

fn parse_host_certificate(
    key: &mut Reader<'_>,
    key_blob: &[u8],
    key_type: &[u8],
    signature_type: &[u8],
    signature_bytes: &[u8],
    exchange_hash: &[u8],
) -> Result<(usize, bool, SshCertificateSummary), SshError> {
    let underlying = cert_underlying_type(key_type).ok_or(SshError::BadPacket)?;
    let _nonce = read_ssh_string(key)?;
    let plain = read_plain_key(key, underlying)?;
    let serial = key.read_u64_be()?;
    let cert_type = key.read_u32_be()?;
    let key_id = read_ssh_string(key)?;
    let principals = parse_principals(read_ssh_string(key)?)?;
    let valid_after = key.read_u64_be()?;
    let valid_before = key.read_u64_be()?;
    let _critical = read_ssh_string(key)?;
    let _extensions = read_ssh_string(key)?;
    let _reserved = read_ssh_string(key)?;
    let ca_blob = read_ssh_string(key)?;
    let signed = key_blob.get(..key.position()).ok_or(SshError::BadPacket)?;
    let ca_signature = read_ssh_string(key)?;
    if !key.is_empty() {
        return Err(SshError::BadPacket);
    }
    let mut ca_reader = Reader::new(ca_blob);
    let ca_key_type = read_ssh_string(&mut ca_reader)?;
    let ca_key = read_plain_key(&mut ca_reader, ca_key_type)?;
    if !ca_reader.is_empty() {
        return Err(SshError::BadPacket);
    }
    let (ca_signature_type, ca_signature_bytes) = signature_parts(ca_signature)?;
    let ca_signature_valid = ca_key.verify(ca_signature_type, ca_signature_bytes, signed);
    let host_signature_valid = plain.verify(signature_type, signature_bytes, exchange_hash);
    let key_id = str::from_utf8(key_id)
        .map_err(|_| SshError::BadPacket)?
        .to_owned();
    let ca_key_type = str::from_utf8(ca_key_type)
        .map_err(|_| SshError::BadPacket)?
        .to_owned();
    Ok((
        plain.bits(),
        host_signature_valid,
        SshCertificateSummary {
            key_id,
            serial,
            cert_type,
            principals,
            valid_after,
            valid_before,
            ca_key_type,
            ca_fingerprint: ssh_fingerprint(ca_blob)?,
            ca_signature_valid,
        },
    ))
}

fn parse_host_key(
    key_blob: &[u8],
    signature_blob: &[u8],
    exchange_hash: &[u8],
    algorithm: &str,
) -> Result<SshHostKey, SshError> {
    let mut key = Reader::new(key_blob);
    let key_type = read_ssh_string(&mut key)?;
    let (signature_type, signature_bytes) = signature_parts(signature_blob)?;
    let (bits, valid, certificate) = if is_cert_type(key_type) {
        let (bits, valid, certificate) = parse_host_certificate(
            &mut key,
            key_blob,
            key_type,
            signature_type,
            signature_bytes,
            exchange_hash,
        )?;
        (bits, valid, Some(certificate))
    } else {
        let plain = read_plain_key(&mut key, key_type)?;
        if !key.is_empty() {
            return Err(SshError::BadPacket);
        }
        (
            plain.bits(),
            plain.verify(signature_type, signature_bytes, exchange_hash),
            None,
        )
    };
    if signature_type != key_type
        && !(key_type == b"ssh-rsa"
            && (signature_type == b"rsa-sha2-256" || signature_type == b"rsa-sha2-512"))
        && !(is_cert_type(key_type) && cert_signature_matches(key_type, signature_type))
    {
        return Err(SshError::BadPacket);
    }
    let fingerprint = ssh_fingerprint(key_blob)?;
    let key_type = str::from_utf8(key_type)
        .map_err(|_| SshError::BadPacket)?
        .to_owned();
    Ok(SshHostKey {
        algorithm: algorithm.to_owned(),
        key_type,
        key_bits: bits,
        fingerprint,
        signature_valid: valid,
        certificate,
    })
}

fn bit_length(value: &[u8]) -> usize {
    let value = strip_leading_zeros(value);
    let Some(first) = value.first().copied() else {
        return 0;
    };
    let significant = 8_usize.saturating_sub(usize::try_from(first.leading_zeros()).unwrap_or(8));
    value
        .len()
        .saturating_sub(1)
        .saturating_mul(8)
        .saturating_add(significant)
}

fn parse_kexinit(payload: &[u8], banner: String) -> Result<SshOutcome, SshError> {
    let mut reader = Reader::new(payload);
    if reader.read_u8()? != 20 {
        return Err(SshError::BadPacket);
    }
    let _cookie = reader.read_bytes(16)?;

    let kex_algorithms = read_name_list(&mut reader)?;
    let host_key_algorithms = read_name_list(&mut reader)?;
    let encryption_client_to_server = read_name_list(&mut reader)?;
    let encryption_server_to_client = read_name_list(&mut reader)?;
    let mac_client_to_server = read_name_list(&mut reader)?;
    let mac_server_to_client = read_name_list(&mut reader)?;
    let compression_client_to_server = read_name_list(&mut reader)?;
    let compression_server_to_client = read_name_list(&mut reader)?;
    let _languages_client_to_server = read_name_list(&mut reader)?;
    let _languages_server_to_client = read_name_list(&mut reader)?;

    let first_kex_packet_follows = match reader.read_u8()? {
        0 => false,
        1 => true,
        _ => return Err(SshError::BadPacket),
    };
    let _reserved = reader.read_u32_be()?;
    if !reader.is_empty() {
        return Err(SshError::BadPacket);
    }

    Ok(SshOutcome {
        banner,
        kex_algorithms,
        host_key_algorithms,
        encryption_client_to_server,
        encryption_server_to_client,
        mac_client_to_server,
        mac_server_to_client,
        compression_client_to_server,
        compression_server_to_client,
        first_kex_packet_follows,
        kex_algorithm: None,
        host_key: None,
        transport_established: false,
        service: None,
    })
}

fn read_name_list(reader: &mut Reader<'_>) -> Result<Vec<String>, SshError> {
    let length = usize::try_from(reader.read_u32_be()?).map_err(|_error| SshError::BadPacket)?;
    if length > MAX_NAME_LIST {
        return Err(SshError::BadPacket);
    }
    let bytes = reader.read_bytes(length)?;
    if bytes.is_empty() {
        return Ok(Vec::new());
    }
    if !bytes.is_ascii() {
        return Err(SshError::BadPacket);
    }
    let text = str::from_utf8(bytes).map_err(|_error| SshError::BadPacket)?;
    let mut names = Vec::new();
    for name in text.split(',') {
        if name.is_empty() || name.len() > MAX_NAME || names.len() >= MAX_NAMES {
            return Err(SshError::BadPacket);
        }
        names.push(name.to_owned());
    }

    Ok(names)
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

    use super::{CLIENT_BANNER, SshError, probe};
    use std::io::{self, Cursor, Read, Write};
    use std::vec::Vec;

    struct Scripted {
        input: Cursor<Vec<u8>>,
        output: Vec<u8>,
    }

    impl Scripted {
        fn new(input: &[u8]) -> Self {
            Self {
                input: Cursor::new(input.to_vec()),
                output: Vec::new(),
            }
        }
    }

    impl Read for Scripted {
        fn read(&mut self, buffer: &mut [u8]) -> io::Result<usize> {
            self.input.read(buffer)
        }
    }

    impl Write for Scripted {
        fn write(&mut self, buffer: &[u8]) -> io::Result<usize> {
            self.output.extend_from_slice(buffer);
            Ok(buffer.len())
        }

        fn flush(&mut self) -> io::Result<()> {
            Ok(())
        }
    }

    fn name_list(value: &str) -> Vec<u8> {
        let mut output = Vec::new();
        output.extend_from_slice(
            &u32::try_from(value.len())
                .expect("name list length")
                .to_be_bytes(),
        );
        output.extend_from_slice(value.as_bytes());
        output
    }

    fn kexinit_payload() -> Vec<u8> {
        let mut payload = Vec::new();
        payload.push(20);
        payload.extend_from_slice(&[0x11; 16]);
        payload.extend_from_slice(&name_list(
            "mlkem768x25519-sha256,sntrup761x25519-sha512,curve25519-sha256",
        ));
        payload.extend_from_slice(&name_list("ssh-ed25519,rsa-sha2-512"));
        payload.extend_from_slice(&name_list(
            "chacha20-poly1305@openssh.com,aes256-gcm@openssh.com",
        ));
        payload.extend_from_slice(&name_list("chacha20-poly1305@openssh.com"));
        payload.extend_from_slice(&name_list("hmac-sha2-256"));
        payload.extend_from_slice(&name_list("hmac-sha2-512"));
        payload.extend_from_slice(&name_list("none,zlib@openssh.com"));
        payload.extend_from_slice(&name_list("none"));
        payload.extend_from_slice(&name_list(""));
        payload.extend_from_slice(&name_list(""));
        payload.push(0);
        payload.extend_from_slice(&0_u32.to_be_bytes());
        payload
    }

    fn packet(payload: &[u8]) -> Vec<u8> {
        let mut padding = 4_usize;
        while (4 + 1 + payload.len() + padding) % 8 != 0 {
            padding += 1;
        }
        let packet_length = 1 + payload.len() + padding;
        let mut output = Vec::new();
        output.extend_from_slice(
            &u32::try_from(packet_length)
                .expect("packet length")
                .to_be_bytes(),
        );
        output.push(u8::try_from(padding).expect("padding"));
        output.extend_from_slice(payload);
        output.extend(std::iter::repeat_n(0_u8, padding));
        output
    }

    #[test]
    fn reads_banner_and_kexinit() {
        let mut input = b"notice before banner\r\nSSH-2.0-OpenSSH_10.0\r\n".to_vec();
        input.extend_from_slice(&packet(&kexinit_payload()));
        let mut stream = Scripted::new(&input);

        let outcome = probe(&mut stream).expect("ssh probe");

        assert_eq!(outcome.banner(), "SSH-2.0-OpenSSH_10.0");
        assert!(outcome.has_pqc_kex());
        assert_eq!(outcome.kex_algorithms().len(), 3);
        assert_eq!(outcome.host_key_algorithms()[0], "ssh-ed25519");
        assert_eq!(outcome.encryption_client_to_server().len(), 2);
        assert_eq!(outcome.mac_client_to_server()[0], "hmac-sha2-256");
        assert!(!outcome.first_kex_packet_follows());
        assert!(stream.output.starts_with(CLIENT_BANNER));
        assert!(
            stream
                .output
                .windows(b"curve25519-sha256".len())
                .any(|window| window == b"curve25519-sha256")
        );
        assert!(
            stream
                .output
                .windows(b"mlkem768x25519-sha256".len())
                .any(|window| window == b"mlkem768x25519-sha256")
        );
    }

    #[test]
    fn rejects_ssh1_and_bad_packets() {
        let mut ssh1 = Scripted::new(b"SSH-1.5-old\r\n");
        assert!(matches!(
            probe(&mut ssh1),
            Err(SshError::UnsupportedVersion)
        ));

        let mut bad = Scripted::new(b"SSH-2.0-test\r\n");
        let mut data = b"SSH-2.0-test\r\n".to_vec();
        data.extend_from_slice(&[0, 0, 0, 100]);
        bad.input = Cursor::new(data);
        assert!(matches!(probe(&mut bad), Err(SshError::Io(_))));

        let mut oversized = Scripted::new(b"SSH-2.0-test\r\n");
        let mut data = oversized.input.into_inner();
        data.extend_from_slice(&[0, 1, 0, 1]);
        oversized.input = Cursor::new(data);
        assert!(matches!(
            probe(&mut oversized),
            Err(SshError::PacketTooLarge)
        ));
    }

    #[test]
    fn rejects_invalid_kexinit_payloads() {
        let mut input = b"SSH-2.0-test\r\n".to_vec();
        let mut payload = kexinit_payload();
        payload[0] = 21;
        input.extend_from_slice(&packet(&payload));
        let mut stream = Scripted::new(&input);
        assert!(matches!(probe(&mut stream), Err(SshError::BadPacket)));

        let mut input = b"SSH-2.0-test\r\n".to_vec();
        let mut payload = kexinit_payload();
        payload[21] = 0xff;
        input.extend_from_slice(&packet(&payload));
        let mut stream = Scripted::new(&input);
        assert!(matches!(probe(&mut stream), Err(SshError::BadPacket)));
    }

    fn decode_public_blob(data: &[u8]) -> Vec<u8> {
        let text = std::str::from_utf8(data).expect("public key text");
        let encoded = text.split_whitespace().nth(1).expect("base64 field");
        let mut output = vec![0_u8; encoded.len()];
        let length = super::base64::decode_into(encoded.as_bytes(), &mut output).expect("base64");
        output.truncate(length);
        output
    }

    #[test]
    fn parses_and_verifies_openssh_host_certificate() {
        let cert_blob = decode_public_blob(include_bytes!("../tests/fixtures/ssh_host_cert.pub"));
        let mut signature = Vec::new();
        super::push_string(&mut signature, b"ssh-ed25519");
        super::push_string(&mut signature, &[0_u8; 64]);
        let host = super::parse_host_key(
            &cert_blob,
            &signature,
            &[0_u8; 32],
            "ssh-ed25519-cert-v01@openssh.com",
        )
        .expect("host certificate");
        assert_eq!(host.key_type(), "ssh-ed25519-cert-v01@openssh.com");
        assert_eq!(host.key_bits(), 256);
        assert!(!host.signature_valid());
        let certificate = host.certificate().expect("certificate");
        assert_eq!(certificate.key_id(), "sk3w3r-host");
        assert_eq!(certificate.cert_type(), 2);
        assert_eq!(certificate.ca_key_type(), "ssh-ed25519");
        assert!(certificate.ca_signature_valid());
        assert!(
            certificate
                .principals()
                .iter()
                .any(|name| name == "localhost")
        );
    }
}
