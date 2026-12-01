//! Bounded `QUIC` `v1` handshake, `DoQ`, and `HTTP/3` client.

use std::io;
use std::net::{SocketAddr, UdpSocket};

use sk3w3r_core::crypto::aes::Aes128;
use sk3w3r_core::crypto::gcm;
use sk3w3r_core::crypto::hkdf::{hkdf_expand, hkdf_extract};
use sk3w3r_core::crypto::ml_kem::{
    ParameterSet as MlKemParameterSet, decaps_internal as mlkem_decaps,
    keygen_internal as mlkem_keygen,
};
use sk3w3r_core::crypto::x25519::x25519;
use sk3w3r_core::wire::tls::server_hello::ServerHello;

use sk3w3r_core::crypto::hmac::hmac_sha256;
use sk3w3r_core::crypto::sha256::sha256;
use sk3w3r_core::x509::cert::Certificate;

use crate::endpoint::Target;
use crate::entropy::Entropy;
use crate::net::quic::{QuicError, QuicHandshakeSummary};
use crate::net::stream::Deadline;
use crate::pki::verify_tls13_signature;
use crate::probe::{CertificateSummary, summarize_certificate_chain_ders};

const QUIC_V1: u32 = 0x0000_0001;
const INITIAL_SALT: [u8; 20] = [
    0x38, 0x76, 0x2c, 0xf7, 0xf5, 0x59, 0x34, 0xb3, 0x4d, 0x17, 0x9a, 0xe6, 0xa4, 0xc8, 0x0c, 0xad,
    0xcc, 0xbb, 0x7f, 0x0a,
];
const QUIC_V2: u32 = 0x6b33_43cf;
const V2_INITIAL_SALT: [u8; 20] = [
    0x0d, 0xed, 0xe3, 0xde, 0xf7, 0x00, 0xa6, 0xdb, 0x81, 0x93, 0x81, 0xbe, 0x6e, 0x26, 0x9d, 0xcb,
    0xf9, 0xbd, 0x2e, 0xd9,
];
const V2_RETRY_KEY: [u8; 16] = [
    0x8f, 0xb4, 0xb0, 0x1b, 0x56, 0xac, 0x48, 0xe2, 0x60, 0xfb, 0xcb, 0xce, 0xad, 0x7c, 0xcc, 0x92,
];
const V2_RETRY_NONCE: [u8; 12] = [
    0xd8, 0x69, 0x69, 0xbc, 0x2d, 0x7c, 0x6d, 0x99, 0x90, 0xef, 0xb0, 0x4a,
];
const MIN_INITIAL_BYTES: usize = 1_200;
// Keep every ClientHello Initial datagram at the 1200-byte minimum so
// responders with conservative pre-validation receive limits still reply.
const INITIAL_CRYPTO_CHUNK: usize = 1_000;
const GROUP_X25519: u16 = 0x001d;
const GROUP_X25519_MLKEM768: u16 = 0x11ec;
const MLKEM768_EK_BYTES: usize = 1_184;
const MLKEM768_DK_BYTES: usize = 2_400;
const MLKEM768_CT_BYTES: usize = 1_088;
const MAX_SERVER_DATAGRAM: usize = 16_384;
const MAX_CRYPTO_BYTES: usize = 65_536;
const MAX_HANDSHAKE_DATAGRAMS: usize = 64;
const MAX_STREAM_DATAGRAMS: usize = 65_536;
const X25519_BASE: [u8; 32] = [
    9, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0,
];

#[derive(Clone, Copy)]
struct InitialKeys {
    key: [u8; 16],
    iv: [u8; 12],
    hp: [u8; 16],
}

#[derive(Clone, Copy)]
enum Application<'a> {
    DoqSession,
    H3(&'a crate::net::h3::Request),
}

enum ApplicationData {
    DoqSession(Box<DoqSession>),
    H3(crate::net::h3::Response),
}

/// Performs one `QUIC` `v1` `Initial` exchange and returns the `ServerHello` summary.
#[inline]
pub fn probe_server_hello(
    target: &Target,
    address: SocketAddr,
    entropy: &mut Entropy,
    deadline: Deadline,
    ech_config: Option<&crate::ech::EchConfig>,
    version: u32,
) -> Result<QuicHandshakeSummary, QuicError> {
    run_handshake(
        target, address, entropy, deadline, b"h3", None, ech_config, version,
    )
    .map(|(summary, _)| summary)
}

/// Performs a `DoQ` handshake and returns a session for multiple DNS queries.
///
/// # Errors
///
/// Returns [`QuicError`] for resolution, I/O, deadline, entropy, or handshake
/// failures.
#[inline]
#[must_use = "the result must be handled"]
pub fn probe_doq_session(
    target: &Target,
    address: SocketAddr,
    entropy: &mut Entropy,
    deadline: Deadline,
    ech_config: Option<&crate::ech::EchConfig>,
) -> Result<(QuicHandshakeSummary, DoqSession), QuicError> {
    let (summary, data) = run_handshake(
        target,
        address,
        entropy,
        deadline,
        b"doq",
        Some(Application::DoqSession),
        ech_config,
        QUIC_V1,
    )?;
    match data {
        Some(ApplicationData::DoqSession(session)) => Ok((summary, *session)),
        _ => Err(QuicError::Invalid),
    }
}

/// Performs an `HTTP/3` handshake and one GET request.
#[inline]
pub fn probe_h3(
    target: &Target,
    address: SocketAddr,
    entropy: &mut Entropy,
    deadline: Deadline,
    request: &crate::net::h3::Request,
    ech_config: Option<&crate::ech::EchConfig>,
    version: u32,
) -> Result<(QuicHandshakeSummary, crate::net::h3::Response), QuicError> {
    let (summary, response) = run_handshake(
        target,
        address,
        entropy,
        deadline,
        b"h3",
        Some(Application::H3(request)),
        ech_config,
        version,
    )?;
    match response {
        Some(ApplicationData::H3(response)) => Ok((summary, response)),
        _ => Err(QuicError::Http3("missing response")),
    }
}

#[allow(clippy::too_many_arguments, clippy::too_many_lines)] // One linear handshake state machine.
fn run_handshake(
    target: &Target,
    address: SocketAddr,
    entropy: &mut Entropy,
    deadline: Deadline,
    alpn: &[u8],
    application: Option<Application<'_>>,
    ech_config: Option<&crate::ech::EchConfig>,
    version: u32,
) -> Result<(QuicHandshakeSummary, Option<ApplicationData>), QuicError> {
    let mut dcid: Vec<u8> = entropy
        .random_array::<8>()
        .map_err(|_| QuicError::Entropy)?
        .to_vec();
    let scid: [u8; 8] = entropy.random_array().map_err(|_| QuicError::Entropy)?;
    let secret: [u8; 32] = entropy.random_array().map_err(|_| QuicError::Entropy)?;
    let random: [u8; 32] = entropy.random_array().map_err(|_| QuicError::Entropy)?;
    let client_public = x25519(&secret, &X25519_BASE);
    let d: [u8; 32] = entropy.random_array().map_err(|_| QuicError::Entropy)?;
    let z: [u8; 32] = entropy.random_array().map_err(|_| QuicError::Entropy)?;
    let mut encapsulation_key = [0_u8; MLKEM768_EK_BYTES];
    let mut decapsulation_key = [0_u8; MLKEM768_DK_BYTES];
    mlkem_keygen(
        MlKemParameterSet::MlKem768,
        &d,
        &z,
        &mut encapsulation_key,
        &mut decapsulation_key,
    )
    .map_err(|_| QuicError::Invalid)?;
    let (hello, ech) = if let Some(config) = ech_config {
        if target.is_ip_literal() {
            (
                build_client_hello(
                    target,
                    &random,
                    scid,
                    &client_public,
                    &encapsulation_key,
                    alpn,
                )?,
                None,
            )
        } else {
            let inner_random: [u8; 32] = entropy.random_array().map_err(|_| QuicError::Entropy)?;
            let hpke_secret: [u8; 32] = entropy.random_array().map_err(|_| QuicError::Entropy)?;
            let built = build_ech_client_hello(
                config,
                target,
                &random,
                &inner_random,
                scid,
                &client_public,
                &encapsulation_key,
                alpn,
                &hpke_secret,
            )?;
            let outer = built.outer_handshake().to_vec();
            (outer, Some(built))
        }
    } else {
        (
            build_client_hello(
                target,
                &random,
                scid,
                &client_public,
                &encapsulation_key,
                alpn,
            )?,
            None,
        )
    };
    let mut token = Vec::new();
    let mut server_keys = derive_initial_keys(&dcid, true, version)?;
    let mut client_initial_keys = derive_initial_keys(&dcid, false, version)?;

    let remaining = deadline.remaining().ok_or(QuicError::Deadline)?;
    let bind = if address.is_ipv4() {
        "0.0.0.0:0"
    } else {
        "[::]:0"
    };
    let socket = UdpSocket::bind(bind)?;
    socket.set_read_timeout(Some(remaining))?;
    socket.connect(address)?;
    let mut padding_number = send_initial_flight(&socket, &dcid, &scid, &hello, &token, version)?;
    let mut retry_seen = false;

    let mut state = HandshakeState::new(hello, secret, &decapsulation_key, ech, version);
    for _ in 0..MAX_HANDSHAKE_DATAGRAMS {
        let remaining = deadline.remaining().ok_or(QuicError::Deadline)?;
        socket.set_read_timeout(Some(remaining))?;
        let mut buffer = [0_u8; MAX_SERVER_DATAGRAM];
        let length = match socket.recv(&mut buffer) {
            Ok(length) => length,
            Err(error)
                if matches!(
                    error.kind(),
                    io::ErrorKind::WouldBlock | io::ErrorKind::TimedOut
                ) =>
            {
                let summary = state.summary.ok_or(QuicError::Deadline)?;
                return if application.is_some() {
                    Err(QuicError::Deadline)
                } else {
                    Ok((summary, None))
                };
            }
            Err(error) => return Err(QuicError::Io(error)),
        };
        let datagram = buffer.get(..length).ok_or(QuicError::Invalid)?;
        if let Some(retry) = parse_retry(datagram, &dcid, version)? {
            if retry_seen {
                continue;
            }
            retry_seen = true;
            token = retry.token;
            dcid = retry.dcid;
            server_keys = derive_initial_keys(&dcid, true, version)?;
            client_initial_keys = derive_initial_keys(&dcid, false, version)?;
            padding_number =
                send_initial_flight(&socket, &dcid, &scid, &state.client_hello, &token, version)?;
            state.peer_cid = Some(dcid.clone());
            continue;
        }
        if state.process_datagram(datagram, &server_keys).is_err() {
            let summary = state.summary.ok_or(QuicError::Invalid)?;
            return if application.is_some() {
                Err(QuicError::Invalid)
            } else {
                Ok((summary, None))
            };
        }
        if let Some(largest) = state.largest_initial {
            if state.initial_acked != Some(largest) {
                let peer = state.peer_cid.as_deref().unwrap_or(&dcid);
                if let Ok(ack) = build_ack_packet(
                    peer,
                    &scid,
                    &client_initial_keys,
                    padding_number,
                    largest,
                    true,
                    &token,
                    version,
                ) {
                    let _ = socket.send(&ack);
                    padding_number = padding_number.saturating_add(1);
                    state.initial_acked = Some(largest);
                }
            }
        }
        if let Some(largest) = state.largest_handshake {
            if state.handshake_acked != Some(largest) {
                if let Some(keys) = state.keys.as_ref() {
                    let peer = state.peer_cid.as_deref().unwrap_or(&dcid);
                    if let Ok(ack) = build_ack_packet(
                        peer,
                        &scid,
                        &keys.client,
                        padding_number,
                        largest,
                        false,
                        &[],
                        version,
                    ) {
                        let _ = socket.send(&ack);
                        padding_number = padding_number.saturating_add(1);
                        state.handshake_acked = Some(largest);
                    }
                }
            }
        }
        if state.finished_verified && !state.finished_sent {
            if let (Some(keys), Some(client_finished)) =
                (state.keys.as_ref(), state.client_finished)
            {
                let mut frames = Vec::new();
                frames.push(0x06);
                append_varint(&mut frames, 0)?;
                append_varint(&mut frames, 36)?;
                frames.push(20);
                frames.extend_from_slice(&[0, 0, 32]);
                frames.extend_from_slice(&client_finished);
                let peer = state.peer_cid.as_deref().unwrap_or(&dcid);
                if let Ok(packet) = build_handshake_packet(
                    peer,
                    &scid,
                    &keys.client,
                    state.handshake_packet_number,
                    &frames,
                    version,
                ) {
                    let _ = socket.send(&packet);
                    state.finished_sent = true;
                    state.handshake_packet_number = state.handshake_packet_number.saturating_add(1);
                    if let Some(summary) = state.summary.as_mut() {
                        summary.set_handshake_complete(true);
                    }
                }
            }
        }
        if state.finished_sent && state.application.is_some() {
            return match application {
                Some(Application::DoqSession) => {
                    let summary = state.summary.clone().ok_or(QuicError::Invalid)?;
                    Ok((
                        summary,
                        Some(ApplicationData::DoqSession(Box::new(DoqSession {
                            socket,
                            state,
                            scid,
                            next_stream_id: 0,
                            packet_number: 0,
                            streams_opened: 0,
                        }))),
                    ))
                }
                Some(Application::H3(request)) => {
                    let response = h3_exchange(&socket, &mut state, scid, request, deadline)?;
                    let summary = state.summary.ok_or(QuicError::Invalid)?;
                    Ok((summary, Some(ApplicationData::H3(response))))
                }
                None => Ok((state.summary.ok_or(QuicError::Invalid)?, None)),
            };
        }
    }
    let summary = state.summary.ok_or(QuicError::Invalid)?;
    if application.is_some() {
        Err(QuicError::Deadline)
    } else {
        Ok((summary, None))
    }
}

struct HandshakeKeys {
    client: InitialKeys,
    server: InitialKeys,
    finished: [u8; 32],
    client_finished: [u8; 32],
    handshake_secret: [u8; 32],
}

struct ParsedPacket {
    plaintext: Vec<u8>,
    end: usize,
    packet_number: u64,
    source_cid: Vec<u8>,
}

#[derive(Clone, Copy)]
struct ApplicationKeys {
    client_secret: [u8; 32],
    server_secret: [u8; 32],
    client: InitialKeys,
    server: InitialKeys,
    client_phase: bool,
    server_phase: bool,
}

#[derive(Default)]
struct TransportParams {
    data: u64,
    streams_bidi: u64,
    streams_uni: u64,
    stream_data_bidi_remote: u64,
    stream_data_uni: u64,
}

struct HandshakeState {
    version: u32,
    client_hello: Vec<u8>,
    ech: Option<crate::ech::EchClientHello>,
    client_secret: [u8; 32],
    mlkem_dk: [u8; MLKEM768_DK_BYTES],
    transcript: Vec<u8>,
    initial_crypto: Vec<u8>,
    handshake_crypto: Vec<u8>,
    handshake_position: usize,
    keys: Option<HandshakeKeys>,
    application: Option<ApplicationKeys>,
    transport: TransportParams,
    summary: Option<QuicHandshakeSummary>,
    certificates: Vec<CertificateSummary>,
    certificate_verified: bool,
    finished_verified: bool,
    client_finished: Option<[u8; 32]>,
    finished_sent: bool,
    handshake_packet_number: u32,
    peer_cid: Option<Vec<u8>>,
    largest_initial: Option<u64>,
    largest_handshake: Option<u64>,
    initial_acked: Option<u64>,
    handshake_acked: Option<u64>,
    largest_application: Option<u64>,
}

impl HandshakeState {
    fn new(
        client_hello: Vec<u8>,
        client_secret: [u8; 32],
        mlkem_dk: &[u8; MLKEM768_DK_BYTES],
        ech: Option<crate::ech::EchClientHello>,
        version: u32,
    ) -> Self {
        Self {
            version,
            client_hello,
            ech,
            client_secret,
            mlkem_dk: *mlkem_dk,
            transcript: Vec::new(),
            initial_crypto: Vec::new(),
            handshake_crypto: Vec::new(),
            handshake_position: 0,
            keys: None,
            application: None,
            transport: TransportParams::default(),
            summary: None,
            certificates: Vec::new(),
            certificate_verified: false,
            finished_verified: false,
            client_finished: None,
            finished_sent: false,
            handshake_packet_number: 0,
            peer_cid: None,
            largest_initial: None,
            largest_handshake: None,
            initial_acked: None,
            handshake_acked: None,
            largest_application: None,
        }
    }

    fn process_datagram(
        &mut self,
        datagram: &[u8],
        initial_keys: &InitialKeys,
    ) -> Result<(), QuicError> {
        let mut position = 0_usize;
        let mut parsed = false;
        while position < datagram.len() {
            let first = *datagram.get(position).ok_or(QuicError::Invalid)?;
            if first & 0x80 == 0 {
                break;
            }
            let packet_type = (first & 0x30) >> 4;
            let initial_type = u8::from(self.version == QUIC_V2);
            let handshake_type = if self.version == QUIC_V2 { 3 } else { 2 };
            match packet_type {
                value if value == initial_type => {
                    let packet = match parse_long_packet(
                        datagram,
                        position,
                        true,
                        initial_keys,
                        self.version,
                    ) {
                        Ok(packet) => packet,
                        Err(_error) if parsed => break,
                        Err(error) => return Err(error),
                    };
                    parse_frames(&packet.plaintext, &mut self.initial_crypto)?;
                    position = packet.end;
                    self.peer_cid = Some(packet.source_cid);
                    self.largest_initial =
                        Some(self.largest_initial.map_or(packet.packet_number, |value| {
                            value.max(packet.packet_number)
                        }));
                    self.process_initial_crypto()?;
                    parsed = true;
                }
                value if value == handshake_type => {
                    let Some(keys) = self.keys.as_ref() else {
                        break;
                    };
                    let packet = match parse_long_packet(
                        datagram,
                        position,
                        false,
                        &keys.server,
                        self.version,
                    ) {
                        Ok(packet) => packet,
                        Err(_error) if parsed => break,
                        Err(error) => return Err(error),
                    };
                    if !packet.source_cid.is_empty() {
                        self.peer_cid = Some(packet.source_cid.clone());
                    }
                    parse_frames(&packet.plaintext, &mut self.handshake_crypto)?;
                    position = packet.end;
                    self.largest_handshake = Some(
                        self.largest_handshake
                            .map_or(packet.packet_number, |value| {
                                value.max(packet.packet_number)
                            }),
                    );
                    self.process_handshake_crypto()?;
                    parsed = true;
                }
                _ => break,
            }
        }
        Ok(())
    }

    fn process_initial_crypto(&mut self) -> Result<(), QuicError> {
        if self.summary.is_some() {
            return Ok(());
        }
        loop {
            if self.initial_crypto.len() < 4 {
                return Ok(());
            }
            let kind = *self.initial_crypto.first().ok_or(QuicError::Invalid)?;
            let length = u24(self.initial_crypto.get(1..4).ok_or(QuicError::Invalid)?)?;
            let end = 4_usize.checked_add(length).ok_or(QuicError::TooLarge)?;
            if self.initial_crypto.len() < end {
                return Ok(());
            }
            let message = self
                .initial_crypto
                .get(..end)
                .ok_or(QuicError::Invalid)?
                .to_vec();
            if kind == 2 {
                let hello = ServerHello::parse(message.get(4..).ok_or(QuicError::Invalid)?)
                    .map_err(|_| QuicError::Invalid)?;
                let share = hello.key_share().ok_or(QuicError::Invalid)?;
                let graph = share.group();
                let shared = if graph == GROUP_X25519_MLKEM768 {
                    if share.key_exchange().len() != MLKEM768_CT_BYTES.saturating_add(32) {
                        return Err(QuicError::Invalid);
                    }
                    let (ciphertext, peer_x25519) =
                        share.key_exchange().split_at(MLKEM768_CT_BYTES);
                    let peer_x25519: [u8; 32] =
                        peer_x25519.try_into().map_err(|_| QuicError::Invalid)?;
                    let mut mlkem_shared = [0_u8; 32];
                    mlkem_decaps(
                        MlKemParameterSet::MlKem768,
                        &self.mlkem_dk,
                        ciphertext,
                        &mut mlkem_shared,
                    )
                    .map_err(|_| QuicError::Invalid)?;
                    let mut shared = Vec::with_capacity(64);
                    shared.extend_from_slice(&mlkem_shared);
                    shared.extend_from_slice(&x25519(&self.client_secret, &peer_x25519));
                    shared
                } else if graph == GROUP_X25519 && share.key_exchange().len() == 32 {
                    let peer: [u8; 32] = share
                        .key_exchange()
                        .try_into()
                        .map_err(|_| QuicError::Invalid)?;
                    x25519(&self.client_secret, &peer).to_vec()
                } else {
                    return Err(QuicError::Invalid);
                };
                let ech_decision = self.ech.as_ref().map(|ech| {
                    let accepted =
                        crate::ech::accepted(&message, ech.inner_handshake(), ech.inner_random());
                    (accepted, ech.public_name().to_owned(), ech.config_id())
                });
                let transcript_hello = if ech_decision
                    .as_ref()
                    .is_some_and(|(accepted, _, _)| *accepted)
                {
                    self.ech.as_ref().map_or_else(
                        || self.client_hello.clone(),
                        |ech| ech.inner_handshake().to_vec(),
                    )
                } else {
                    self.client_hello.clone()
                };
                let keys = derive_handshake_keys(
                    &shared,
                    &transcript_hello,
                    &message,
                    hello.cipher_suite(),
                    self.version,
                )?;
                self.transcript.clear();
                self.transcript.extend_from_slice(&transcript_hello);
                self.transcript.extend_from_slice(&message);
                self.keys = Some(keys);
                let mut summary = QuicHandshakeSummary::new(
                    self.version,
                    hello.selected_version().as_u16(),
                    hello.cipher_suite(),
                );
                summary.set_key_exchange_group(graph);
                if let Some((accepted, public_name, config_id)) = ech_decision {
                    summary.set_ech(if accepted {
                        crate::ech::EchOutcome::accepted(public_name, config_id)
                    } else {
                        crate::ech::EchOutcome::rejected(public_name, config_id, 0)
                    });
                }
                self.summary = Some(summary);
                self.initial_crypto.drain(..end);
                return Ok(());
            }
            self.initial_crypto.drain(..end);
        }
    }

    fn process_handshake_crypto(&mut self) -> Result<(), QuicError> {
        loop {
            let start = self.handshake_position;
            if self.handshake_crypto.len().saturating_sub(start) < 4 {
                return Ok(());
            }
            let header = self
                .handshake_crypto
                .get(start..start.saturating_add(4))
                .ok_or(QuicError::Invalid)?;
            let kind = *header.first().ok_or(QuicError::Invalid)?;
            let length = u24(header.get(1..4).ok_or(QuicError::Invalid)?)?;
            let end = start
                .checked_add(4)
                .and_then(|value| value.checked_add(length))
                .ok_or(QuicError::TooLarge)?;
            if self.handshake_crypto.len() < end {
                return Ok(());
            }
            let message = self
                .handshake_crypto
                .get(start..end)
                .ok_or(QuicError::Invalid)?
                .to_vec();
            let body = message.get(4..).ok_or(QuicError::Invalid)?;
            match kind {
                8 => {
                    let (alpn, transport, ech_extension) = parse_encrypted_extensions(body)?;
                    if let Some(summary) = self.summary.as_mut() {
                        summary.set_alpn(alpn);
                    }
                    if let Some(transport) = transport {
                        self.transport = transport;
                    }
                    if let Some(value) = ech_extension {
                        if self.ech.is_some() {
                            let accepted = self
                                .summary
                                .as_ref()
                                .and_then(QuicHandshakeSummary::ech)
                                .is_some_and(|ech| ech.status() == crate::ech::EchStatus::Accepted);
                            if accepted {
                                return Err(QuicError::Invalid);
                            }
                            if let Ok(list) = crate::ech::EchConfigList::parse(value) {
                                if let Some(summary) = self.summary.as_mut() {
                                    summary.set_ech_retry_configs(list);
                                }
                            }
                        }
                    }
                    self.transcript.extend_from_slice(&message);
                }
                11 => {
                    let certificates = parse_certificate(body)?;
                    if let Some(summary) = self.summary.as_mut() {
                        summary.set_certificates(certificates.clone());
                    }
                    self.certificates = certificates;
                    self.transcript.extend_from_slice(&message);
                }
                15 => {
                    self.certificate_verified = self.verify_certificate_verify(body)?;
                    if let Some(summary) = self.summary.as_mut() {
                        summary.set_certificate_verified(self.certificate_verified);
                    }
                    self.transcript.extend_from_slice(&message);
                }
                20 => {
                    let transcript_hash = sha256(&self.transcript);
                    self.finished_verified = self.verify_finished(body, &transcript_hash)?;
                    if let Some(summary) = self.summary.as_mut() {
                        summary.set_finished_verified(self.finished_verified);
                    }
                    // The client Finished covers the transcript including the server Finished.
                    self.transcript.extend_from_slice(&message);
                    if self.finished_verified {
                        let application_hash = sha256(&self.transcript);
                        if let Some(keys) = self.keys.as_ref() {
                            self.client_finished =
                                Some(hmac_sha256(&keys.client_finished, &application_hash));
                            self.application = Some(derive_application_keys(
                                &keys.handshake_secret,
                                &application_hash,
                                self.version,
                            )?);
                        }
                    }
                }
                _ => self.transcript.extend_from_slice(&message),
            }
            self.handshake_position = end;
        }
    }

    fn verify_certificate_verify(&self, body: &[u8]) -> Result<bool, QuicError> {
        let scheme = u16::from_be_bytes(
            body.get(0..2)
                .ok_or(QuicError::Invalid)?
                .try_into()
                .map_err(|_| QuicError::Invalid)?,
        );
        let length = usize::from(u16::from_be_bytes(
            body.get(2..4)
                .ok_or(QuicError::Invalid)?
                .try_into()
                .map_err(|_| QuicError::Invalid)?,
        ));
        let signature = body
            .get(4..4_usize.saturating_add(length))
            .ok_or(QuicError::Invalid)?;
        if body.len() != 4_usize.saturating_add(length) {
            return Err(QuicError::Invalid);
        }
        let certificate = self.certificates.first().ok_or(QuicError::Invalid)?;
        let leaf = Certificate::parse(certificate.der()).map_err(|_| QuicError::Invalid)?;
        let spki = leaf.tbs().subject_public_key_info();
        let mut signed = Vec::new();
        signed.extend_from_slice(&[0x20; 64]);
        signed.extend_from_slice(b"TLS 1.3, server CertificateVerify");
        signed.push(0);
        signed.extend_from_slice(&sha256(&self.transcript));
        Ok(verify_tls13_signature(scheme, &signed, signature, &spki) == Some(true))
    }

    fn verify_finished(&self, body: &[u8], transcript_hash: &[u8; 32]) -> Result<bool, QuicError> {
        if body.len() != 32 {
            return Ok(false);
        }
        let keys = self.keys.as_ref().ok_or(QuicError::Invalid)?;
        let expected = hmac_sha256(&keys.finished, transcript_hash);
        Ok(constant_time_equal(&expected, body))
    }
}

fn constant_time_equal(left: &[u8], right: &[u8]) -> bool {
    if left.len() != right.len() {
        return false;
    }
    let mut difference = 0_u8;
    for (left, right) in left.iter().zip(right.iter()) {
        difference |= left ^ right;
    }
    difference == 0
}

type ParsedEncryptedExtensions<'a> = (Option<String>, Option<TransportParams>, Option<&'a [u8]>);

fn parse_encrypted_extensions(body: &[u8]) -> Result<ParsedEncryptedExtensions<'_>, QuicError> {
    let length = usize::from(u16::from_be_bytes(
        body.get(0..2)
            .ok_or(QuicError::Invalid)?
            .try_into()
            .map_err(|_| QuicError::Invalid)?,
    ));
    let extensions = body
        .get(2..2_usize.saturating_add(length))
        .ok_or(QuicError::Invalid)?;
    if body.len() != 2_usize.saturating_add(length) {
        return Err(QuicError::Invalid);
    }
    let mut alpn = None;
    let mut transport = None;
    let mut ech = None;
    let mut position = 0_usize;
    while position < extensions.len() {
        let extension_type = u16::from_be_bytes(
            extensions
                .get(position..position.saturating_add(2))
                .ok_or(QuicError::Invalid)?
                .try_into()
                .map_err(|_| QuicError::Invalid)?,
        );
        position = position.saturating_add(2);
        let extension_length = usize::from(u16::from_be_bytes(
            extensions
                .get(position..position.saturating_add(2))
                .ok_or(QuicError::Invalid)?
                .try_into()
                .map_err(|_| QuicError::Invalid)?,
        ));
        position = position.saturating_add(2);
        let data = extensions
            .get(position..position.saturating_add(extension_length))
            .ok_or(QuicError::Invalid)?;
        position = position.saturating_add(extension_length);
        if extension_type == 0x0010 {
            let list_length = usize::from(u16::from_be_bytes(
                data.get(0..2)
                    .ok_or(QuicError::Invalid)?
                    .try_into()
                    .map_err(|_| QuicError::Invalid)?,
            ));
            let list = data
                .get(2..2_usize.saturating_add(list_length))
                .ok_or(QuicError::Invalid)?;
            let name_length = usize::from(*list.first().ok_or(QuicError::Invalid)?);
            let name = list
                .get(1..1_usize.saturating_add(name_length))
                .ok_or(QuicError::Invalid)?;
            alpn = Some(
                std::str::from_utf8(name)
                    .map_err(|_| QuicError::Invalid)?
                    .to_owned(),
            );
        } else if extension_type == 0x0039 {
            transport = Some(parse_transport_parameters(data)?);
        } else if extension_type == 0xfe0d {
            ech = Some(data);
        }
    }
    Ok((alpn, transport, ech))
}

fn parse_transport_parameters(data: &[u8]) -> Result<TransportParams, QuicError> {
    let mut params = TransportParams::default();
    let mut position = 0_usize;
    while position < data.len() {
        let id = read_varint(data, &mut position).ok_or(QuicError::Invalid)?;
        let length = read_varint(data, &mut position).ok_or(QuicError::Invalid)?;
        let length = usize::try_from(length).map_err(|_| QuicError::TooLarge)?;
        let end = position.checked_add(length).ok_or(QuicError::TooLarge)?;
        let value = data.get(position..end).ok_or(QuicError::Invalid)?;
        position = end;
        let mut value_position = 0_usize;
        let parsed = read_varint(value, &mut value_position);
        match id {
            0x04 => params.data = parsed.unwrap_or(0),
            0x06 => params.stream_data_bidi_remote = parsed.unwrap_or(0),
            0x07 => params.stream_data_uni = parsed.unwrap_or(0),
            0x08 => params.streams_bidi = parsed.unwrap_or(0),
            0x09 => params.streams_uni = parsed.unwrap_or(0),
            _ => {}
        }
    }
    Ok(params)
}

fn parse_certificate(body: &[u8]) -> Result<Vec<CertificateSummary>, QuicError> {
    let context_length = usize::from(*body.first().ok_or(QuicError::Invalid)?);
    let list_start = 1_usize.saturating_add(context_length);
    let list_length = u24(body
        .get(list_start..list_start.saturating_add(3))
        .ok_or(QuicError::Invalid)?)?;
    let list_end = list_start
        .checked_add(3)
        .and_then(|value| value.checked_add(list_length))
        .ok_or(QuicError::TooLarge)?;
    let list = body
        .get(list_start.saturating_add(3)..list_end)
        .ok_or(QuicError::Invalid)?;
    let mut position = 0_usize;
    let mut ders = Vec::new();
    while position < list.len() {
        if ders.len() >= 10 {
            return Err(QuicError::TooLarge);
        }
        let length = u24(list
            .get(position..position.saturating_add(3))
            .ok_or(QuicError::Invalid)?)?;
        position = position.saturating_add(3);
        let der = list
            .get(position..position.saturating_add(length))
            .ok_or(QuicError::Invalid)?;
        position = position.saturating_add(length);
        let extensions_length = usize::from(u16::from_be_bytes(
            list.get(position..position.saturating_add(2))
                .ok_or(QuicError::Invalid)?
                .try_into()
                .map_err(|_| QuicError::Invalid)?,
        ));
        position = position.saturating_add(2).saturating_add(extensions_length);
        ders.push(der.to_vec());
    }
    let references: Vec<&[u8]> = ders.iter().map(Vec::as_slice).collect();
    summarize_certificate_chain_ders(&references).map_err(|_| QuicError::Invalid)
}

#[allow(clippy::too_many_lines)] // One TLS ClientHello builder.
fn build_client_hello(
    target: &Target,
    random: &[u8; 32],
    scid: [u8; 8],
    public: &[u8; 32],
    mlkem_ek: &[u8; MLKEM768_EK_BYTES],
    alpn: &[u8],
) -> Result<Vec<u8>, QuicError> {
    let server_name = if target.is_ip_literal() {
        None
    } else {
        Some(target.host())
    };
    let body = build_client_hello_body(server_name, random, scid, public, mlkem_ek, alpn)?;
    let mut handshake = Vec::new();
    handshake.push(1);
    handshake.extend_from_slice(&encode_u24(body.len())?);
    handshake.extend_from_slice(&body);
    Ok(handshake)
}

#[allow(clippy::too_many_arguments, clippy::too_many_lines)] // One QUIC ClientHello body.
fn build_client_hello_body(
    server_name: Option<&str>,
    random: &[u8; 32],
    scid: [u8; 8],
    public: &[u8; 32],
    mlkem_ek: &[u8; MLKEM768_EK_BYTES],
    alpn: &[u8],
) -> Result<Vec<u8>, QuicError> {
    let mut body = Vec::new();
    body.extend_from_slice(&0x0303_u16.to_be_bytes());
    body.extend_from_slice(random);
    body.push(0);
    body.extend_from_slice(&2_u16.to_be_bytes());
    body.extend_from_slice(&0x1301_u16.to_be_bytes());
    body.push(1);
    body.push(0);

    let mut extensions = Vec::new();
    if let Some(host) = server_name {
        let host = host.as_bytes();
        let name_length = u16::try_from(host.len()).map_err(|_| QuicError::TooLarge)?;
        let mut data = Vec::new();
        data.extend_from_slice(
            &u16::try_from(host.len().saturating_add(3))
                .map_err(|_| QuicError::TooLarge)?
                .to_be_bytes(),
        );
        data.push(0);
        data.extend_from_slice(&name_length.to_be_bytes());
        data.extend_from_slice(host);
        append_extension(&mut extensions, 0x0000, &data)?;
    }
    let groups = [GROUP_X25519_MLKEM768, GROUP_X25519];
    let mut group_data = Vec::new();
    group_data.extend_from_slice(
        &u16::try_from(groups.len().saturating_mul(2))
            .map_err(|_| QuicError::TooLarge)?
            .to_be_bytes(),
    );
    for group in groups {
        group_data.extend_from_slice(&group.to_be_bytes());
    }
    append_extension(&mut extensions, 0x000a, &group_data)?;

    let schemes = [0x0804_u16, 0x0403, 0x0807, 0x0401];
    let mut scheme_data = Vec::new();
    scheme_data.extend_from_slice(
        &u16::try_from(schemes.len().saturating_mul(2))
            .map_err(|_| QuicError::TooLarge)?
            .to_be_bytes(),
    );
    for scheme in schemes {
        scheme_data.extend_from_slice(&scheme.to_be_bytes());
    }
    append_extension(&mut extensions, 0x000d, &scheme_data)?;

    let mut alpn_data = Vec::new();
    alpn_data.extend_from_slice(
        &u16::try_from(alpn.len().saturating_add(1))
            .map_err(|_| QuicError::TooLarge)?
            .to_be_bytes(),
    );
    alpn_data.push(u8::try_from(alpn.len()).map_err(|_| QuicError::TooLarge)?);
    alpn_data.extend_from_slice(alpn);
    append_extension(&mut extensions, 0x0010, &alpn_data)?;
    append_extension(&mut extensions, 0x002b, &[2, 0x03, 0x04])?;

    let mut share = Vec::new();
    let hybrid_length = MLKEM768_EK_BYTES.saturating_add(public.len());
    share.extend_from_slice(
        &u16::try_from(
            8_usize
                .saturating_add(hybrid_length)
                .saturating_add(public.len()),
        )
        .map_err(|_| QuicError::TooLarge)?
        .to_be_bytes(),
    );
    share.extend_from_slice(&GROUP_X25519_MLKEM768.to_be_bytes());
    share.extend_from_slice(
        &u16::try_from(hybrid_length)
            .map_err(|_| QuicError::TooLarge)?
            .to_be_bytes(),
    );
    share.extend_from_slice(mlkem_ek);
    share.extend_from_slice(public);
    share.extend_from_slice(&GROUP_X25519.to_be_bytes());
    share.extend_from_slice(
        &u16::try_from(public.len())
            .map_err(|_| QuicError::TooLarge)?
            .to_be_bytes(),
    );
    share.extend_from_slice(public);
    append_extension(&mut extensions, 0x0033, &share)?;

    let mut transport = Vec::new();
    append_transport(&mut transport, 0x0f, &scid)?;
    append_transport_varint(&mut transport, 0x01, 30_000)?;
    append_transport_varint(&mut transport, 0x03, 1_452)?;
    append_transport_varint(&mut transport, 0x04, 33_554_432)?;
    append_transport_varint(&mut transport, 0x05, 33_554_432)?;
    append_transport_varint(&mut transport, 0x06, 33_554_432)?;
    append_transport_varint(&mut transport, 0x07, 1_048_576)?;
    append_transport_varint(&mut transport, 0x08, 16)?;
    append_transport_varint(&mut transport, 0x09, 16)?;
    append_transport_varint(&mut transport, 0x0e, 4)?;
    append_extension(&mut extensions, 0x0039, &transport)?;

    body.extend_from_slice(
        &u16::try_from(extensions.len())
            .map_err(|_| QuicError::TooLarge)?
            .to_be_bytes(),
    );
    body.extend_from_slice(&extensions);
    Ok(body)
}

#[allow(clippy::too_many_arguments)] // One ECH ClientHello pair.
fn build_ech_client_hello(
    config: &crate::ech::EchConfig,
    target: &Target,
    outer_random: &[u8; 32],
    inner_random: &[u8; 32],
    scid: [u8; 8],
    public: &[u8; 32],
    mlkem_ek: &[u8; MLKEM768_EK_BYTES],
    alpn: &[u8],
    hpke_secret: &[u8; 32],
) -> Result<crate::ech::EchClientHello, QuicError> {
    let inner = build_client_hello_body(
        Some(target.host()),
        inner_random,
        scid,
        public,
        mlkem_ek,
        alpn,
    )?;
    let outer = build_client_hello_body(
        Some(config.public_name()),
        outer_random,
        scid,
        public,
        mlkem_ek,
        alpn,
    )?;
    crate::ech::build_from_bodies(
        config,
        &inner,
        &outer,
        target.host().len(),
        inner_random,
        hpke_secret,
    )
    .map_err(|_| QuicError::Invalid)
}

fn append_extension(
    output: &mut Vec<u8>,
    extension_type: u16,
    data: &[u8],
) -> Result<(), QuicError> {
    output.extend_from_slice(&extension_type.to_be_bytes());
    output.extend_from_slice(
        &u16::try_from(data.len())
            .map_err(|_| QuicError::TooLarge)?
            .to_be_bytes(),
    );
    output.extend_from_slice(data);
    Ok(())
}

fn append_transport(output: &mut Vec<u8>, id: u64, value: &[u8]) -> Result<(), QuicError> {
    append_varint(output, id)?;
    append_varint(
        output,
        u64::try_from(value.len()).map_err(|_| QuicError::TooLarge)?,
    )?;
    output.extend_from_slice(value);
    Ok(())
}

fn append_transport_varint(output: &mut Vec<u8>, id: u64, value: u64) -> Result<(), QuicError> {
    let mut encoded = Vec::new();
    append_varint(&mut encoded, value)?;
    append_transport(output, id, &encoded)
}

fn send_initial_flight(
    socket: &UdpSocket,
    dcid: &[u8],
    scid: &[u8],
    hello: &[u8],
    token: &[u8],
    version: u32,
) -> Result<u32, QuicError> {
    let mut offset = 0_usize;
    let mut packet_number = 0_u32;
    for chunk in hello.chunks(INITIAL_CRYPTO_CHUNK) {
        let packet = build_initial_chunk(dcid, scid, token, offset, chunk, packet_number, version)?;
        socket.send(&packet)?;
        offset = offset.saturating_add(chunk.len());
        packet_number = packet_number.saturating_add(1);
    }
    Ok(packet_number.max(1))
}

#[cfg(test)]
fn build_initial(
    dcid: &[u8],
    scid: &[u8],
    hello: &[u8],
    token: &[u8],
) -> Result<Vec<u8>, QuicError> {
    build_initial_chunk(dcid, scid, token, 0, hello, 0, QUIC_V1)
}

#[allow(clippy::too_many_arguments)] // QUIC Initial header fields are explicit.
fn build_initial_chunk(
    dcid: &[u8],
    scid: &[u8],
    token: &[u8],
    offset: usize,
    chunk: &[u8],
    packet_number: u32,
    version: u32,
) -> Result<Vec<u8>, QuicError> {
    let keys = derive_initial_keys(dcid, false, version)?;
    let token_length = varint(u64::try_from(token.len()).map_err(|_| QuicError::TooLarge)?)?;
    let mut frames = Vec::new();
    frames.push(0x06);
    append_varint(
        &mut frames,
        u64::try_from(offset).map_err(|_| QuicError::TooLarge)?,
    )?;
    append_varint(
        &mut frames,
        u64::try_from(chunk.len()).map_err(|_| QuicError::TooLarge)?,
    )?;
    frames.extend_from_slice(chunk);
    let header_length = 1_usize
        .checked_add(4)
        .and_then(|value| value.checked_add(1))
        .and_then(|value| value.checked_add(dcid.len()))
        .and_then(|value| value.checked_add(1))
        .and_then(|value| value.checked_add(scid.len()))
        .and_then(|value| value.checked_add(token_length.len()))
        .and_then(|value| value.checked_add(token.len()))
        .and_then(|value| value.checked_add(2))
        .and_then(|value| value.checked_add(4))
        .ok_or(QuicError::TooLarge)?;
    let minimum_plaintext = MIN_INITIAL_BYTES
        .checked_sub(header_length)
        .and_then(|length| length.checked_sub(16))
        .ok_or(QuicError::TooLarge)?;
    let plaintext_length = minimum_plaintext.max(frames.len());
    frames.resize(plaintext_length, 0);

    let mut header = Vec::with_capacity(header_length);
    header.push(if version == QUIC_V2 { 0xd3 } else { 0xc3 });
    header.extend_from_slice(&version.to_be_bytes());
    header.push(u8::try_from(dcid.len()).map_err(|_| QuicError::TooLarge)?);
    header.extend_from_slice(dcid);
    header.push(u8::try_from(scid.len()).map_err(|_| QuicError::TooLarge)?);
    header.extend_from_slice(scid);
    header.extend_from_slice(&token_length);
    header.extend_from_slice(token);
    let length_value = u64::try_from(
        plaintext_length
            .checked_add(4)
            .and_then(|value| value.checked_add(16))
            .ok_or(QuicError::TooLarge)?,
    )
    .map_err(|_| QuicError::TooLarge)?;
    header.extend_from_slice(&varint(length_value)?);
    header.extend_from_slice(&packet_number.to_be_bytes());
    let nonce = nonce(&keys.iv, u64::from(packet_number));
    let mut packet = header.clone();
    let mut ciphertext = vec![0_u8; frames.len()];
    let tag = gcm::seal(&keys.key, &nonce, &header, &frames, &mut ciphertext)
        .map_err(|_| QuicError::Invalid)?;
    packet.extend_from_slice(&ciphertext);
    packet.extend_from_slice(&tag);
    protect_header(&mut packet, header_length.saturating_sub(4), &keys.hp)?;
    Ok(packet)
}

const fn long_header_first_byte(version: u32, initial: bool) -> u8 {
    if version == QUIC_V2 {
        if initial { 0xd3 } else { 0xf3 }
    } else if initial {
        0xc3
    } else {
        0xe3
    }
}

fn build_handshake_packet(
    dcid: &[u8],
    scid: &[u8],
    keys: &InitialKeys,
    packet_number: u32,
    frames: &[u8],
    version: u32,
) -> Result<Vec<u8>, QuicError> {
    build_frames_packet(dcid, scid, keys, packet_number, frames, false, version)
}

fn build_frames_packet(
    dcid: &[u8],
    scid: &[u8],
    keys: &InitialKeys,
    packet_number: u32,
    frames: &[u8],
    initial: bool,
    version: u32,
) -> Result<Vec<u8>, QuicError> {
    let header_length = 1_usize
        .checked_add(4)
        .and_then(|value| value.checked_add(1))
        .and_then(|value| value.checked_add(dcid.len()))
        .and_then(|value| value.checked_add(1))
        .and_then(|value| value.checked_add(scid.len()))
        .and_then(|value| value.checked_add(usize::from(initial)))
        .and_then(|value| value.checked_add(2))
        .and_then(|value| value.checked_add(4))
        .ok_or(QuicError::TooLarge)?;
    let minimum_plaintext = MIN_INITIAL_BYTES
        .checked_sub(header_length)
        .and_then(|length| length.checked_sub(16))
        .ok_or(QuicError::TooLarge)?;
    let plaintext_length = minimum_plaintext.max(frames.len());
    let mut payload = frames.to_vec();
    payload.resize(plaintext_length, 0);
    let mut header = Vec::with_capacity(header_length);
    header.push(long_header_first_byte(version, initial));
    header.extend_from_slice(&version.to_be_bytes());
    header.push(u8::try_from(dcid.len()).map_err(|_| QuicError::TooLarge)?);
    header.extend_from_slice(dcid);
    header.push(u8::try_from(scid.len()).map_err(|_| QuicError::TooLarge)?);
    header.extend_from_slice(scid);
    if initial {
        header.push(0);
    }
    let length_value = u64::try_from(
        plaintext_length
            .checked_add(4)
            .and_then(|value| value.checked_add(16))
            .ok_or(QuicError::TooLarge)?,
    )
    .map_err(|_| QuicError::TooLarge)?;
    header.extend_from_slice(&varint(length_value)?);
    header.extend_from_slice(&packet_number.to_be_bytes());
    let nonce = nonce(&keys.iv, u64::from(packet_number));
    let mut packet = header.clone();
    let mut ciphertext = vec![0_u8; payload.len()];
    let tag = gcm::seal(&keys.key, &nonce, &header, &payload, &mut ciphertext)
        .map_err(|_| QuicError::Invalid)?;
    packet.extend_from_slice(&ciphertext);
    packet.extend_from_slice(&tag);
    protect_header(&mut packet, header_length.saturating_sub(4), &keys.hp)?;
    Ok(packet)
}

#[allow(clippy::too_many_arguments)] // Explicit ACK packet fields.
fn build_ack_packet(
    dcid: &[u8],
    scid: &[u8],
    keys: &InitialKeys,
    packet_number: u32,
    largest_acknowledged: u64,
    initial: bool,
    token: &[u8],
    version: u32,
) -> Result<Vec<u8>, QuicError> {
    let token_length = varint(u64::try_from(token.len()).map_err(|_| QuicError::TooLarge)?)?;
    let header_length = 1_usize
        .checked_add(4)
        .and_then(|value| value.checked_add(1))
        .and_then(|value| value.checked_add(dcid.len()))
        .and_then(|value| value.checked_add(1))
        .and_then(|value| value.checked_add(scid.len()))
        .and_then(|value| value.checked_add(if initial { token_length.len() } else { 0 }))
        .and_then(|value| value.checked_add(if initial { token.len() } else { 0 }))
        .and_then(|value| value.checked_add(2))
        .and_then(|value| value.checked_add(4))
        .ok_or(QuicError::TooLarge)?;
    let plaintext_length = MIN_INITIAL_BYTES
        .checked_sub(header_length)
        .and_then(|length| length.checked_sub(16))
        .ok_or(QuicError::TooLarge)?;
    let mut frames = Vec::new();
    frames.push(0x02);
    append_varint(&mut frames, largest_acknowledged)?;
    append_varint(&mut frames, 0)?;
    append_varint(&mut frames, 0)?;
    append_varint(&mut frames, 0)?;
    if frames.len() > plaintext_length {
        return Err(QuicError::TooLarge);
    }
    frames.resize(plaintext_length, 0);
    let mut header = Vec::with_capacity(header_length);
    header.push(long_header_first_byte(version, initial));
    header.extend_from_slice(&version.to_be_bytes());
    header.push(u8::try_from(dcid.len()).map_err(|_| QuicError::TooLarge)?);
    header.extend_from_slice(dcid);
    header.push(u8::try_from(scid.len()).map_err(|_| QuicError::TooLarge)?);
    header.extend_from_slice(scid);
    if initial {
        header.extend_from_slice(&token_length);
        header.extend_from_slice(token);
    }
    let length_value = u64::try_from(
        plaintext_length
            .checked_add(4)
            .and_then(|value| value.checked_add(16))
            .ok_or(QuicError::TooLarge)?,
    )
    .map_err(|_| QuicError::TooLarge)?;
    header.extend_from_slice(&varint(length_value)?);
    header.extend_from_slice(&packet_number.to_be_bytes());
    let nonce = nonce(&keys.iv, u64::from(packet_number));
    let mut packet = header.clone();
    let mut ciphertext = vec![0_u8; frames.len()];
    let tag = gcm::seal(&keys.key, &nonce, &header, &frames, &mut ciphertext)
        .map_err(|_| QuicError::Invalid)?;
    packet.extend_from_slice(&ciphertext);
    packet.extend_from_slice(&tag);
    protect_header(&mut packet, header_length.saturating_sub(4), &keys.hp)?;
    Ok(packet)
}

fn protect_header(packet: &mut [u8], pn_offset: usize, hp: &[u8; 16]) -> Result<(), QuicError> {
    let sample = packet
        .get(pn_offset.saturating_add(4)..pn_offset.saturating_add(20))
        .ok_or(QuicError::Invalid)?;
    let sample: [u8; 16] = sample.try_into().map_err(|_| QuicError::Invalid)?;
    let mask = Aes128::new(hp).encrypt_block(&sample);
    if let Some(first) = packet.first_mut() {
        *first ^= mask.first().copied().unwrap_or(0) & 0x0f;
    }
    for index in 0..4 {
        if let Some(byte) = packet.get_mut(pn_offset.saturating_add(index)) {
            *byte ^= mask.get(index.saturating_add(1)).copied().unwrap_or(0);
        }
    }
    Ok(())
}

const RETRY_KEY: [u8; 16] = [
    0xbe, 0x0c, 0x69, 0x0b, 0x9f, 0x66, 0x57, 0x5a, 0x1d, 0x76, 0x6b, 0x54, 0xe3, 0x68, 0xc8, 0x4e,
];
const RETRY_NONCE: [u8; 12] = [
    0x46, 0x15, 0x99, 0xd3, 0x5d, 0x63, 0x2b, 0xf2, 0x23, 0x98, 0x25, 0xbb,
];

struct RetryInfo {
    dcid: Vec<u8>,
    token: Vec<u8>,
}

fn parse_retry(
    datagram: &[u8],
    original_dcid: &[u8],
    version: u32,
) -> Result<Option<RetryInfo>, QuicError> {
    let Some(first) = datagram.first() else {
        return Ok(None);
    };
    let retry_type = if version == QUIC_V2 { 0 } else { 3 };
    if first & 0x80 == 0 || (first & 0x30) >> 4 != retry_type {
        return Ok(None);
    }
    if datagram.len() < 5_usize.saturating_add(2).saturating_add(16) {
        return Ok(None);
    }
    let Ok(version_bytes) = datagram.get(1..5).ok_or(QuicError::Invalid)?.try_into() else {
        return Ok(None);
    };
    let packet_version = u32::from_be_bytes(version_bytes);
    if packet_version != version {
        return Ok(None);
    }
    let Some(mut position) = 5_usize.checked_add(0) else {
        return Ok(None);
    };
    let Some(dcid_length) = datagram.get(position).copied().map(usize::from) else {
        return Ok(None);
    };
    position = position.saturating_add(1);
    let Some(dcid_end) = position.checked_add(dcid_length) else {
        return Ok(None);
    };
    if datagram.get(position..dcid_end).is_none() {
        return Ok(None);
    }
    position = dcid_end;
    let Some(scid_length) = datagram.get(position).copied().map(usize::from) else {
        return Ok(None);
    };
    position = position.saturating_add(1);
    let Some(scid_end) = position.checked_add(scid_length) else {
        return Ok(None);
    };
    let Some(scid) = datagram.get(position..scid_end) else {
        return Ok(None);
    };
    position = scid_end;
    let Some(tag_start) = datagram.len().checked_sub(16) else {
        return Ok(None);
    };
    if position > tag_start {
        return Ok(None);
    }
    let Some(token) = datagram.get(position..tag_start) else {
        return Ok(None);
    };
    let Ok(tag): Result<[u8; 16], _> = datagram
        .get(tag_start..)
        .ok_or(QuicError::Invalid)?
        .try_into()
    else {
        return Ok(None);
    };
    let mut pseudo = Vec::new();
    pseudo.push(u8::try_from(original_dcid.len()).map_err(|_| QuicError::TooLarge)?);
    pseudo.extend_from_slice(original_dcid);
    pseudo.extend_from_slice(datagram.get(..tag_start).ok_or(QuicError::Invalid)?);
    let mut empty = [];
    let (retry_key, retry_nonce) = if version == QUIC_V2 {
        (&V2_RETRY_KEY, &V2_RETRY_NONCE)
    } else {
        (&RETRY_KEY, &RETRY_NONCE)
    };
    let computed = gcm::seal(retry_key, retry_nonce, &pseudo, &[], &mut empty)
        .map_err(|_| QuicError::Invalid)?;
    if !constant_time_equal(&computed, &tag) {
        return Ok(None);
    }
    if scid.is_empty() || scid.len() > 20 || token.is_empty() {
        return Ok(None);
    }
    Ok(Some(RetryInfo {
        dcid: scid.to_vec(),
        token: token.to_vec(),
    }))
}

#[allow(clippy::too_many_lines)] // One bounded long-header parser.
fn parse_long_packet(
    datagram: &[u8],
    offset: usize,
    initial: bool,
    keys: &InitialKeys,
    version: u32,
) -> Result<ParsedPacket, QuicError> {
    let first = *datagram.get(offset).ok_or(QuicError::Invalid)?;
    if first & 0x80 == 0 {
        return Err(QuicError::Invalid);
    }
    let packet_type = (first & 0x30) >> 4;
    let initial_type = u8::from(version == QUIC_V2);
    let handshake_type = if version == QUIC_V2 { 3 } else { 2 };
    if initial && packet_type != initial_type {
        return Err(QuicError::Invalid);
    }
    if !initial && packet_type != handshake_type {
        return Err(QuicError::Invalid);
    }
    let packet_version = u32::from_be_bytes(
        datagram
            .get(offset.saturating_add(1)..offset.saturating_add(5))
            .ok_or(QuicError::Invalid)?
            .try_into()
            .map_err(|_| QuicError::Invalid)?,
    );
    if packet_version != version {
        return Err(QuicError::Invalid);
    }
    let mut position = offset.saturating_add(5);
    let dcid_length = usize::from(*datagram.get(position).ok_or(QuicError::Invalid)?);
    position = position.checked_add(1).ok_or(QuicError::TooLarge)?;
    let dcid_end = position
        .checked_add(dcid_length)
        .ok_or(QuicError::TooLarge)?;
    datagram.get(position..dcid_end).ok_or(QuicError::Invalid)?;
    position = dcid_end;
    let scid_length = usize::from(*datagram.get(position).ok_or(QuicError::Invalid)?);
    position = position.checked_add(1).ok_or(QuicError::TooLarge)?;
    let scid_end = position
        .checked_add(scid_length)
        .ok_or(QuicError::TooLarge)?;
    let source_cid = datagram
        .get(position..scid_end)
        .ok_or(QuicError::Invalid)?
        .to_vec();
    position = scid_end;
    if initial {
        let token = read_varint(datagram, &mut position).ok_or(QuicError::Invalid)?;
        let token = usize::try_from(token).map_err(|_| QuicError::TooLarge)?;
        position = position.checked_add(token).ok_or(QuicError::TooLarge)?;
        datagram.get(..position).ok_or(QuicError::Invalid)?;
    }
    let length = read_varint(datagram, &mut position).ok_or(QuicError::Invalid)?;
    let length = usize::try_from(length).map_err(|_| QuicError::TooLarge)?;
    let pn_offset = position;
    let end = pn_offset.checked_add(length).ok_or(QuicError::TooLarge)?;
    if end > datagram.len() {
        return Err(QuicError::Invalid);
    }
    let sample = datagram
        .get(pn_offset.saturating_add(4)..pn_offset.saturating_add(20))
        .ok_or(QuicError::Invalid)?;
    let sample: [u8; 16] = sample.try_into().map_err(|_| QuicError::Invalid)?;
    let mask = Aes128::new(&keys.hp).encrypt_block(&sample);
    let mut first = *datagram.get(offset).ok_or(QuicError::Invalid)?;
    first ^= mask.first().copied().unwrap_or(0) & 0x0f;
    let pn_length = usize::from(first & 0x03).saturating_add(1);
    let mut packet_number = 0_u64;
    for index in 0..pn_length {
        let byte = *datagram
            .get(pn_offset.saturating_add(index))
            .ok_or(QuicError::Invalid)?
            ^ mask.get(index.saturating_add(1)).copied().unwrap_or(0);
        packet_number = packet_number
            .checked_shl(8)
            .and_then(|value| value.checked_add(u64::from(byte)))
            .ok_or(QuicError::TooLarge)?;
    }
    let mut header = datagram
        .get(offset..pn_offset.saturating_add(pn_length))
        .ok_or(QuicError::Invalid)?
        .to_vec();
    if let Some(slot) = header.first_mut() {
        *slot = first;
    }
    let header_pn_offset = pn_offset.saturating_sub(offset);
    for index in 0..pn_length {
        if let Some(slot) = header.get_mut(header_pn_offset.saturating_add(index)) {
            let source = datagram
                .get(pn_offset.saturating_add(index))
                .ok_or(QuicError::Invalid)?;
            *slot = *source ^ mask.get(index.saturating_add(1)).copied().unwrap_or(0);
        }
    }
    let ciphertext_end = end.checked_sub(16).ok_or(QuicError::Invalid)?;
    if ciphertext_end < pn_offset.saturating_add(pn_length) {
        return Err(QuicError::Invalid);
    }
    let ciphertext = datagram
        .get(pn_offset.saturating_add(pn_length)..ciphertext_end)
        .ok_or(QuicError::Invalid)?;
    let tag: [u8; 16] = datagram
        .get(ciphertext_end..end)
        .ok_or(QuicError::Invalid)?
        .try_into()
        .map_err(|_| QuicError::Invalid)?;
    let nonce = nonce(&keys.iv, packet_number);
    let mut plaintext = vec![0_u8; ciphertext.len()];
    gcm::open(&keys.key, &nonce, &header, ciphertext, &tag, &mut plaintext)
        .map_err(|_| QuicError::Invalid)?;
    Ok(ParsedPacket {
        plaintext,
        end,
        packet_number,
        source_cid,
    })
}

#[allow(clippy::too_many_lines)] // One bounded DoQ stream exchange.
/// One live `DoQ` connection that can issue multiple DNS queries.
#[must_use]
pub struct DoqSession {
    socket: UdpSocket,
    state: HandshakeState,
    scid: [u8; 8],
    next_stream_id: u64,
    packet_number: u32,
    streams_opened: u64,
}

impl DoqSession {
    /// Sends one length-prefixed DNS query on a fresh bidirectional stream.
    ///
    /// # Errors
    ///
    /// Returns [`QuicError`] for stream limits, I/O, deadline, framing, or
    /// connection-close failures.
    #[allow(clippy::too_many_lines)] // One bounded query/response state machine.
    pub fn query(&mut self, query: &[u8], deadline: Deadline) -> Result<Vec<u8>, QuicError> {
        if self.streams_opened >= self.state.transport.streams_bidi {
            return Err(QuicError::TooLarge);
        }
        let stream_id = self.next_stream_id;
        self.next_stream_id = stream_id.checked_add(4).ok_or(QuicError::TooLarge)?;
        self.streams_opened = self
            .streams_opened
            .checked_add(1)
            .ok_or(QuicError::TooLarge)?;
        let peer = self.state.peer_cid.clone().ok_or(QuicError::Invalid)?;
        let query_length = u16::try_from(query.len()).map_err(|_| QuicError::TooLarge)?;
        let data_length = query.len().saturating_add(2);
        if u64::try_from(data_length).unwrap_or(u64::MAX)
            > self.state.transport.stream_data_bidi_remote
        {
            return Err(QuicError::TooLarge);
        }
        let application = *self.state.application.as_ref().ok_or(QuicError::Invalid)?;
        let mut frames = Vec::new();
        frames.push(0x0b);
        append_varint(&mut frames, stream_id)?;
        append_varint(
            &mut frames,
            u64::try_from(data_length).map_err(|_| QuicError::TooLarge)?,
        )?;
        frames.extend_from_slice(&query_length.to_be_bytes());
        frames.extend_from_slice(query);
        let packet = build_short_packet(
            &peer,
            &application.client,
            application.client_phase,
            self.packet_number,
            &frames,
        )?;
        self.socket.send(&packet)?;
        self.packet_number = self.packet_number.saturating_add(1);

        let mut response = Vec::new();
        for _ in 0..MAX_STREAM_DATAGRAMS {
            let remaining = deadline.remaining().ok_or(QuicError::Deadline)?;
            self.socket.set_read_timeout(Some(remaining))?;
            let mut buffer = [0_u8; MAX_SERVER_DATAGRAM];
            let length = match self.socket.recv(&mut buffer) {
                Ok(length) => length,
                Err(error)
                    if matches!(
                        error.kind(),
                        io::ErrorKind::WouldBlock | io::ErrorKind::TimedOut
                    ) =>
                {
                    return Err(QuicError::Deadline);
                }
                Err(error) => return Err(QuicError::Io(error)),
            };
            let datagram = buffer.get(..length).ok_or(QuicError::Invalid)?;
            let Some(first) = datagram.first() else {
                continue;
            };
            if first & 0x80 != 0 {
                let packet_type = (first & 0x30) >> 4;
                if packet_type == 2 {
                    if let Some(keys) = self.state.keys.as_ref() {
                        let _ =
                            parse_long_packet(datagram, 0, false, &keys.server, self.state.version);
                    }
                }
                continue;
            }
            let (plaintext, received_number) =
                open_short_packet(datagram, &mut self.state, self.scid.len())?;
            let application = *self.state.application.as_ref().ok_or(QuicError::Invalid)?;
            let mut ack = Vec::new();
            ack.push(0x02);
            append_varint(&mut ack, received_number)?;
            append_varint(&mut ack, 0)?;
            append_varint(&mut ack, 0)?;
            append_varint(&mut ack, 0)?;
            if let Ok(packet) = build_short_packet(
                &peer,
                &application.client,
                application.client_phase,
                self.packet_number,
                &ack,
            ) {
                let _ = self.socket.send(&packet);
                self.packet_number = self.packet_number.saturating_add(1);
            }
            let mut message = None;
            parse_one_rtt_frames(&plaintext, |event| {
                match event {
                    FrameEvent::Stream {
                        stream_id: id,
                        offset,
                        data,
                        ..
                    } => {
                        if id != stream_id {
                            return Ok(());
                        }
                        let offset = usize::try_from(offset).map_err(|_| QuicError::TooLarge)?;
                        let required = offset.checked_add(data.len()).ok_or(QuicError::TooLarge)?;
                        if required > MAX_CRYPTO_BYTES {
                            return Err(QuicError::TooLarge);
                        }
                        if response.len() < required {
                            response.resize(required, 0);
                        }
                        response
                            .get_mut(offset..required)
                            .ok_or(QuicError::Invalid)?
                            .copy_from_slice(data);
                        if response.len() >= 2 {
                            let length = usize::from(u16::from_be_bytes(
                                response
                                    .get(0..2)
                                    .ok_or(QuicError::Invalid)?
                                    .try_into()
                                    .map_err(|_| QuicError::Invalid)?,
                            ));
                            if response.len() >= length.saturating_add(2) {
                                message = Some(
                                    response
                                        .get(2..2_usize.saturating_add(length))
                                        .ok_or(QuicError::Invalid)?
                                        .to_vec(),
                                );
                            }
                        }
                    }
                    FrameEvent::ConnectionClose { .. } => return Err(QuicError::Invalid),
                    _ => {}
                }
                Ok(())
            })?;
            if let Some(message) = message {
                return Ok(message);
            }
        }
        Err(QuicError::Deadline)
    }
}

const MAX_H3_RESPONSE_BYTES: usize = 16_777_216;
const MAX_H3_RESPONSE_STREAM_BYTES: usize = MAX_H3_RESPONSE_BYTES.saturating_add(65_536);
const MAX_H3_CONTROL_BYTES: usize = 65_536;
const MAX_H3_STREAMS: usize = 16;

struct H3Stream {
    id: u64,
    data: Vec<u8>,
    received: Vec<bool>,
    received_count: usize,
    contiguous_len: usize,
    scan_position: usize,
    body_bytes: usize,
    fin: bool,
    final_len: Option<usize>,
}

struct H3Streams {
    streams: Vec<H3Stream>,
}

impl H3Streams {
    const fn new() -> Self {
        Self {
            streams: Vec::new(),
        }
    }

    fn insert(&mut self, id: u64, offset: u64, data: &[u8], fin: bool) -> Result<(), QuicError> {
        if id != 0 && id != 3 {
            return Ok(());
        }
        let maximum = if id == 0 {
            MAX_H3_RESPONSE_STREAM_BYTES
        } else {
            MAX_H3_CONTROL_BYTES
        };
        let offset = usize::try_from(offset).map_err(|_| QuicError::TooLarge)?;
        let required = offset.checked_add(data.len()).ok_or(QuicError::TooLarge)?;
        if required > maximum {
            return Err(QuicError::Http3("stream exceeds cap"));
        }
        let index = if let Some(index) = self.streams.iter().position(|stream| stream.id == id) {
            index
        } else {
            if self.streams.len() >= MAX_H3_STREAMS {
                return Err(QuicError::Http3("too many streams"));
            }
            self.streams.push(H3Stream {
                id,
                data: Vec::new(),
                received: Vec::new(),
                received_count: 0,
                contiguous_len: 0,
                scan_position: 0,
                body_bytes: 0,
                fin: false,
                final_len: None,
            });
            self.streams.len().saturating_sub(1)
        };
        let stream = self.streams.get_mut(index).ok_or(QuicError::Invalid)?;
        if stream
            .final_len
            .is_some_and(|final_len| required > final_len)
        {
            return Err(QuicError::Invalid);
        }
        if stream.data.len() < required {
            stream.data.resize(required, 0);
            stream.received.resize(required, false);
        }
        for (position, byte) in (offset..required).zip(data) {
            let Some(slot) = stream.data.get_mut(position) else {
                return Err(QuicError::Invalid);
            };
            *slot = *byte;
            let Some(received) = stream.received.get_mut(position) else {
                return Err(QuicError::Invalid);
            };
            if !*received {
                *received = true;
                stream.received_count = stream
                    .received_count
                    .checked_add(1)
                    .ok_or(QuicError::TooLarge)?;
            }
        }
        while stream.received.get(stream.contiguous_len).copied() == Some(true) {
            stream.contiguous_len = stream
                .contiguous_len
                .checked_add(1)
                .ok_or(QuicError::TooLarge)?;
        }
        if fin {
            if stream.data.len() > required
                || stream
                    .final_len
                    .is_some_and(|final_len| final_len != required)
            {
                return Err(QuicError::Invalid);
            }
            stream.fin = true;
            stream.final_len = Some(required);
        }
        Ok(())
    }

    fn get(&self, id: u64) -> Option<&H3Stream> {
        self.streams.iter().find(|stream| stream.id == id)
    }

    fn get_mut(&mut self, id: u64) -> Option<&mut H3Stream> {
        self.streams.iter_mut().find(|stream| stream.id == id)
    }

    fn enforce_body_cap(stream: &mut H3Stream) -> Result<(), QuicError> {
        if stream.id != 0 {
            return Ok(());
        }
        while stream.scan_position < stream.contiguous_len {
            let mut position = stream.scan_position;
            let Some(frame_type) = read_varint(&stream.data, &mut position) else {
                return Ok(());
            };
            let Some(length) = read_varint(&stream.data, &mut position) else {
                return Ok(());
            };
            let length = usize::try_from(length).map_err(|_| QuicError::TooLarge)?;
            let Some(end) = position.checked_add(length) else {
                return Err(QuicError::TooLarge);
            };
            if end > stream.contiguous_len {
                return Ok(());
            }
            if frame_type == 0 {
                stream.body_bytes = stream
                    .body_bytes
                    .checked_add(length)
                    .ok_or(QuicError::TooLarge)?;
                if stream.body_bytes > MAX_H3_RESPONSE_BYTES {
                    return Err(QuicError::Http3("size cap exceeded"));
                }
            }
            stream.scan_position = end;
        }
        Ok(())
    }

    fn is_complete(stream: &H3Stream) -> bool {
        stream.final_len.is_some_and(|final_len| {
            stream.data.len() == final_len && stream.received_count == final_len
        })
    }
}

const fn map_h3(error: crate::net::h3::Error) -> QuicError {
    match error {
        crate::net::h3::Error::Incomplete => QuicError::Http3("incomplete data"),
        crate::net::h3::Error::Invalid => QuicError::Http3("malformed data"),
        crate::net::h3::Error::TooLarge => QuicError::Http3("size cap exceeded"),
        crate::net::h3::Error::Unsupported => QuicError::Http3("unsupported field reference"),
        crate::net::h3::Error::MissingStatus => QuicError::Http3("missing :status"),
    }
}

const fn http3_close_reason(error_code: u64, application: bool) -> &'static str {
    if application {
        "application close"
    } else if error_code == 0 {
        "no error"
    } else {
        "transport close"
    }
}

const fn http3_stream_error(error_code: u64) -> &'static str {
    let _ = error_code;
    "request stream reset"
}

fn append_stream_frame(
    frames: &mut Vec<u8>,
    stream_id: u64,
    data: &[u8],
    fin: bool,
) -> Result<(), QuicError> {
    frames.push(if fin { 0x0b } else { 0x0a });
    append_varint(frames, stream_id)?;
    append_varint(
        frames,
        u64::try_from(data.len()).map_err(|_| QuicError::TooLarge)?,
    )?;
    frames.extend_from_slice(data);
    Ok(())
}

#[allow(clippy::too_many_lines)] // One bounded HTTP/3 exchange.
fn h3_exchange(
    socket: &UdpSocket,
    state: &mut HandshakeState,
    scid: [u8; 8],
    request: &crate::net::h3::Request,
    deadline: Deadline,
) -> Result<crate::net::h3::Response, QuicError> {
    let peer = state.peer_cid.clone().ok_or(QuicError::Invalid)?;
    let settings = crate::net::h3::client_settings().map_err(map_h3)?;
    let request_stream = crate::net::h3::request_stream(request).map_err(map_h3)?;
    if state.transport.streams_uni == 0 || state.transport.streams_bidi == 0 {
        return Err(QuicError::Http3("transport stream limit"));
    }
    let settings_length = u64::try_from(settings.len()).map_err(|_| QuicError::TooLarge)?;
    let request_length = u64::try_from(request_stream.len()).map_err(|_| QuicError::TooLarge)?;
    if settings_length > state.transport.stream_data_uni {
        return Err(QuicError::Http3("control stream flow control"));
    }
    if request_length > state.transport.stream_data_bidi_remote {
        return Err(QuicError::Http3("request stream flow control"));
    }
    if settings_length
        .checked_add(request_length)
        .ok_or(QuicError::TooLarge)?
        > state.transport.data
    {
        return Err(QuicError::Http3("connection flow control"));
    }

    let mut streams = H3Streams::new();
    let mut server_settings = None;
    let mut packet_number = 0_u32;
    {
        let mut frames = Vec::new();
        append_stream_frame(&mut frames, 2, &settings, false)?;
        append_stream_frame(&mut frames, 0, &request_stream, true)?;
        let packet = build_short_packet(
            &peer,
            &state.application.as_ref().ok_or(QuicError::Invalid)?.client,
            state
                .application
                .as_ref()
                .ok_or(QuicError::Invalid)?
                .client_phase,
            packet_number,
            &frames,
        )?;
        socket.send(&packet)?;
        packet_number = packet_number.saturating_add(1);
    }
    for _ in 0..MAX_STREAM_DATAGRAMS {
        let remaining = deadline.remaining().ok_or(QuicError::Deadline)?;
        socket.set_read_timeout(Some(remaining))?;
        let mut buffer = [0_u8; MAX_SERVER_DATAGRAM];
        let length = match socket.recv(&mut buffer) {
            Ok(length) => length,
            Err(error)
                if matches!(
                    error.kind(),
                    io::ErrorKind::WouldBlock | io::ErrorKind::TimedOut
                ) =>
            {
                return Err(QuicError::Deadline);
            }
            Err(error) => return Err(QuicError::Io(error)),
        };
        let datagram = buffer.get(..length).ok_or(QuicError::Invalid)?;
        let Some(first) = datagram.first() else {
            continue;
        };
        if first & 0x80 != 0 {
            let packet_type = (first & 0x30) >> 4;
            let handshake_type = if state.version == QUIC_V2 { 3 } else { 2 };
            if packet_type == handshake_type {
                if let Some(keys) = state.keys.as_ref() {
                    let _ = parse_long_packet(datagram, 0, false, &keys.server, state.version);
                }
            }
            continue;
        }
        let (plaintext, received_number) = open_short_packet(datagram, state, scid.len())?;
        let application = *state.application.as_ref().ok_or(QuicError::Invalid)?;
        let mut ack = Vec::new();
        ack.push(0x02);
        append_varint(&mut ack, received_number)?;
        append_varint(&mut ack, 0)?;
        append_varint(&mut ack, 0)?;
        append_varint(&mut ack, 0)?;
        let packet = build_short_packet(
            &peer,
            &application.client,
            application.client_phase,
            packet_number,
            &ack,
        )?;
        socket.send(&packet)?;
        packet_number = packet_number.saturating_add(1);
        parse_one_rtt_frames(&plaintext, |event| match event {
            FrameEvent::Stream {
                stream_id,
                offset,
                data,
                fin,
            } => {
                streams.insert(stream_id, offset, data, fin)?;
                if let Some(stream) = streams.get_mut(0) {
                    H3Streams::enforce_body_cap(stream)?;
                }
                Ok(())
            }
            FrameEvent::ResetStream {
                stream_id: 0,
                error_code,
            }
            | FrameEvent::StopSending {
                stream_id: 0,
                error_code,
            } => Err(QuicError::Http3(http3_stream_error(error_code))),
            FrameEvent::ConnectionClose {
                error_code,
                application,
            } => Err(QuicError::Http3(http3_close_reason(
                error_code,
                application,
            ))),
            _ => Ok(()),
        })?;
        if server_settings.is_none() {
            if let Some(stream) = streams
                .get(3)
                .filter(|stream| H3Streams::is_complete(stream))
            {
                match crate::net::h3::parse_settings(&stream.data) {
                    Ok(parsed) => server_settings = Some(parsed),
                    Err(crate::net::h3::Error::Incomplete) => {}
                    Err(error) => return Err(map_h3(error)),
                }
            }
        }
        if let Some(stream) = streams.get(0) {
            if stream.fin && H3Streams::is_complete(stream) {
                let mut response =
                    crate::net::h3::parse_response(&stream.data, true).map_err(map_h3)?;
                if response.body_bytes > MAX_H3_RESPONSE_BYTES {
                    return Err(QuicError::Http3("size cap exceeded"));
                }
                response.server_settings = server_settings.is_some();
                return Ok(response);
            }
        }
    }
    Err(QuicError::Deadline)
}

fn open_short_packet(
    datagram: &[u8],
    state: &mut HandshakeState,
    cid_length: usize,
) -> Result<(Vec<u8>, u64), QuicError> {
    let current = *state.application.as_ref().ok_or(QuicError::Invalid)?;
    if let Ok((plaintext, number, phase)) = parse_short_packet(
        datagram,
        &current.server,
        cid_length,
        state.largest_application,
    ) {
        if phase == current.server_phase {
            state.largest_application = Some(
                state
                    .largest_application
                    .map_or(number, |largest| largest.max(number)),
            );
            return Ok((plaintext, number));
        }
    }
    let mut candidate = current;
    for _ in 0..4 {
        candidate = next_application_keys(&candidate, state.version)?;
        if let Ok((plaintext, number, phase)) = parse_short_packet(
            datagram,
            &candidate.server,
            cid_length,
            state.largest_application,
        ) {
            if phase == candidate.server_phase {
                state.application = Some(candidate);
                state.largest_application = Some(
                    state
                        .largest_application
                        .map_or(number, |largest| largest.max(number)),
                );
                return Ok((plaintext, number));
            }
        }
    }
    Err(QuicError::Invalid)
}

fn build_short_packet(
    dcid: &[u8],
    keys: &InitialKeys,
    key_phase: bool,
    packet_number: u32,
    frames: &[u8],
) -> Result<Vec<u8>, QuicError> {
    let header_length = 1_usize
        .checked_add(dcid.len())
        .and_then(|value| value.checked_add(4))
        .ok_or(QuicError::TooLarge)?;
    let mut header = Vec::with_capacity(header_length);
    header.push(if key_phase { 0x47 } else { 0x43 });
    header.extend_from_slice(dcid);
    header.extend_from_slice(&packet_number.to_be_bytes());
    let nonce = nonce(&keys.iv, u64::from(packet_number));
    let mut packet = header.clone();
    let mut ciphertext = vec![0_u8; frames.len()];
    let tag = gcm::seal(&keys.key, &nonce, &header, frames, &mut ciphertext)
        .map_err(|_| QuicError::Invalid)?;
    packet.extend_from_slice(&ciphertext);
    packet.extend_from_slice(&tag);
    protect_short_header(&mut packet, 1_usize.saturating_add(dcid.len()), &keys.hp)?;
    Ok(packet)
}

fn protect_short_header(
    packet: &mut [u8],
    pn_offset: usize,
    hp: &[u8; 16],
) -> Result<(), QuicError> {
    let sample = packet
        .get(pn_offset.saturating_add(4)..pn_offset.saturating_add(20))
        .ok_or(QuicError::Invalid)?;
    let sample: [u8; 16] = sample.try_into().map_err(|_| QuicError::Invalid)?;
    let mask = Aes128::new(hp).encrypt_block(&sample);
    if let Some(first) = packet.first_mut() {
        *first ^= mask.first().copied().unwrap_or(0) & 0x1f;
    }
    for index in 0..4 {
        if let Some(byte) = packet.get_mut(pn_offset.saturating_add(index)) {
            *byte ^= mask.get(index.saturating_add(1)).copied().unwrap_or(0);
        }
    }
    Ok(())
}

const fn reconstruct_packet_number(truncated: u64, bits: u32, largest: Option<u64>) -> u64 {
    let Some(largest) = largest else {
        return truncated;
    };
    let expected = largest.saturating_add(1);
    let Some(window) = 1_u64.checked_shl(bits) else {
        return truncated;
    };
    let mask = window.saturating_sub(1);
    let half = window / 2;
    let mut candidate = (expected & !mask) | (truncated & mask);
    if candidate.saturating_add(half) <= expected {
        candidate = candidate.saturating_add(window);
    } else if candidate > expected.saturating_add(half) && candidate >= window {
        candidate = candidate.saturating_sub(window);
    }
    candidate
}

fn parse_short_packet(
    datagram: &[u8],
    keys: &InitialKeys,
    cid_length: usize,
    largest: Option<u64>,
) -> Result<(Vec<u8>, u64, bool), QuicError> {
    let first = *datagram.first().ok_or(QuicError::Invalid)?;
    if first & 0x80 != 0 || first & 0x40 == 0 {
        return Err(QuicError::Invalid);
    }
    let pn_offset = 1_usize.checked_add(cid_length).ok_or(QuicError::TooLarge)?;
    let sample = datagram
        .get(pn_offset.saturating_add(4)..pn_offset.saturating_add(20))
        .ok_or(QuicError::Invalid)?;
    let sample: [u8; 16] = sample.try_into().map_err(|_| QuicError::Invalid)?;
    let mask = Aes128::new(&keys.hp).encrypt_block(&sample);
    let mut first = *datagram.first().ok_or(QuicError::Invalid)?;
    first ^= mask.first().copied().unwrap_or(0) & 0x1f;
    let key_phase = first & 0x04 != 0;
    let pn_length = usize::from(first & 0x03).saturating_add(1);
    let mut packet_number = 0_u64;
    for index in 0..pn_length {
        let byte = *datagram
            .get(pn_offset.saturating_add(index))
            .ok_or(QuicError::Invalid)?
            ^ mask.get(index.saturating_add(1)).copied().unwrap_or(0);
        packet_number = packet_number
            .checked_shl(8)
            .and_then(|value| value.checked_add(u64::from(byte)))
            .ok_or(QuicError::TooLarge)?;
    }
    let bits = u32::try_from(pn_length.saturating_mul(8)).map_err(|_| QuicError::Invalid)?;
    packet_number = reconstruct_packet_number(packet_number, bits, largest);
    let mut header = datagram
        .get(..pn_offset.saturating_add(pn_length))
        .ok_or(QuicError::Invalid)?
        .to_vec();
    if let Some(slot) = header.first_mut() {
        *slot = first;
    }
    for index in 0..pn_length {
        if let Some(slot) = header.get_mut(pn_offset.saturating_add(index)) {
            let source = datagram
                .get(pn_offset.saturating_add(index))
                .ok_or(QuicError::Invalid)?;
            *slot = *source ^ mask.get(index.saturating_add(1)).copied().unwrap_or(0);
        }
    }
    let end = datagram.len();
    let ciphertext_end = end.checked_sub(16).ok_or(QuicError::Invalid)?;
    let ciphertext = datagram
        .get(pn_offset.saturating_add(pn_length)..ciphertext_end)
        .ok_or(QuicError::Invalid)?;
    let tag: [u8; 16] = datagram
        .get(ciphertext_end..end)
        .ok_or(QuicError::Invalid)?
        .try_into()
        .map_err(|_| QuicError::Invalid)?;
    let nonce = nonce(&keys.iv, packet_number);
    let mut plaintext = vec![0_u8; ciphertext.len()];
    gcm::open(&keys.key, &nonce, &header, ciphertext, &tag, &mut plaintext)
        .map_err(|_| QuicError::Invalid)?;
    Ok((plaintext, packet_number, key_phase))
}

#[allow(clippy::too_many_lines)] // One bounded 1-RTT frame walk.
enum FrameEvent<'a> {
    Stream {
        stream_id: u64,
        offset: u64,
        data: &'a [u8],
        fin: bool,
    },
    ResetStream {
        stream_id: u64,
        error_code: u64,
    },
    StopSending {
        stream_id: u64,
        error_code: u64,
    },
    ConnectionClose {
        error_code: u64,
        application: bool,
    },
    HandshakeDone,
}

#[allow(clippy::too_many_lines)] // One bounded 1-RTT frame walk.
fn parse_one_rtt_frames<F>(plaintext: &[u8], mut visitor: F) -> Result<(), QuicError>
where
    F: FnMut(FrameEvent<'_>) -> Result<(), QuicError>,
{
    let mut position = 0_usize;
    while position < plaintext.len() {
        let frame = *plaintext.get(position).ok_or(QuicError::Invalid)?;
        position = position.checked_add(1).ok_or(QuicError::TooLarge)?;
        match frame {
            0x00 | 0x01 => {}
            0x1e => visitor(FrameEvent::HandshakeDone)?,
            0x02 | 0x03 => {
                for _ in 0..2 {
                    read_varint(plaintext, &mut position).ok_or(QuicError::Invalid)?;
                }
                let ranges = read_varint(plaintext, &mut position).ok_or(QuicError::Invalid)?;
                read_varint(plaintext, &mut position).ok_or(QuicError::Invalid)?;
                for _ in 0..ranges {
                    read_varint(plaintext, &mut position).ok_or(QuicError::Invalid)?;
                    read_varint(plaintext, &mut position).ok_or(QuicError::Invalid)?;
                }
            }
            0x04 => {
                let stream_id = read_varint(plaintext, &mut position).ok_or(QuicError::Invalid)?;
                let error_code = read_varint(plaintext, &mut position).ok_or(QuicError::Invalid)?;
                read_varint(plaintext, &mut position).ok_or(QuicError::Invalid)?;
                visitor(FrameEvent::ResetStream {
                    stream_id,
                    error_code,
                })?;
            }
            0x05 => {
                let stream_id = read_varint(plaintext, &mut position).ok_or(QuicError::Invalid)?;
                let error_code = read_varint(plaintext, &mut position).ok_or(QuicError::Invalid)?;
                visitor(FrameEvent::StopSending {
                    stream_id,
                    error_code,
                })?;
            }
            0x06 => {
                read_varint(plaintext, &mut position).ok_or(QuicError::Invalid)?;
                let length = read_varint(plaintext, &mut position).ok_or(QuicError::Invalid)?;
                let length = usize::try_from(length).map_err(|_| QuicError::TooLarge)?;
                position = position.checked_add(length).ok_or(QuicError::TooLarge)?;
                plaintext.get(..position).ok_or(QuicError::Invalid)?;
            }
            0x07 => {
                let length = read_varint(plaintext, &mut position).ok_or(QuicError::Invalid)?;
                let length = usize::try_from(length).map_err(|_| QuicError::TooLarge)?;
                position = position.checked_add(length).ok_or(QuicError::TooLarge)?;
                plaintext.get(..position).ok_or(QuicError::Invalid)?;
            }
            0x10 | 0x12 | 0x13 | 0x14 | 0x16 | 0x17 | 0x19 => {
                read_varint(plaintext, &mut position).ok_or(QuicError::Invalid)?;
            }
            0x11 | 0x15 => {
                read_varint(plaintext, &mut position).ok_or(QuicError::Invalid)?;
                read_varint(plaintext, &mut position).ok_or(QuicError::Invalid)?;
            }
            0x18 => {
                read_varint(plaintext, &mut position).ok_or(QuicError::Invalid)?;
                read_varint(plaintext, &mut position).ok_or(QuicError::Invalid)?;
                let cid_length = usize::from(*plaintext.get(position).ok_or(QuicError::Invalid)?);
                position = position
                    .checked_add(1)
                    .and_then(|value| value.checked_add(cid_length))
                    .and_then(|value| value.checked_add(16))
                    .ok_or(QuicError::TooLarge)?;
                plaintext.get(..position).ok_or(QuicError::Invalid)?;
            }
            0x1a | 0x1b => {
                position = position.checked_add(8).ok_or(QuicError::TooLarge)?;
                plaintext.get(..position).ok_or(QuicError::Invalid)?;
            }
            0x1c | 0x1d => {
                let error_code = read_varint(plaintext, &mut position).ok_or(QuicError::Invalid)?;
                if frame == 0x1c {
                    read_varint(plaintext, &mut position).ok_or(QuicError::Invalid)?;
                }
                let reason_length =
                    read_varint(plaintext, &mut position).ok_or(QuicError::Invalid)?;
                let reason_length =
                    usize::try_from(reason_length).map_err(|_| QuicError::TooLarge)?;
                position = position
                    .checked_add(reason_length)
                    .ok_or(QuicError::TooLarge)?;
                plaintext.get(..position).ok_or(QuicError::Invalid)?;
                visitor(FrameEvent::ConnectionClose {
                    error_code,
                    application: frame == 0x1d,
                })?;
            }
            0x30 | 0x31 => {
                let length = read_varint(plaintext, &mut position).ok_or(QuicError::Invalid)?;
                let length = usize::try_from(length).map_err(|_| QuicError::TooLarge)?;
                position = position.checked_add(length).ok_or(QuicError::TooLarge)?;
                plaintext.get(..position).ok_or(QuicError::Invalid)?;
            }
            0x08..=0x0f => {
                let stream_id = read_varint(plaintext, &mut position).ok_or(QuicError::Invalid)?;
                let offset = if frame & 0x04 != 0 {
                    read_varint(plaintext, &mut position).ok_or(QuicError::Invalid)?
                } else {
                    0
                };
                let length = if frame & 0x02 != 0 {
                    let length = read_varint(plaintext, &mut position).ok_or(QuicError::Invalid)?;
                    usize::try_from(length).map_err(|_| QuicError::TooLarge)?
                } else {
                    plaintext.len().saturating_sub(position)
                };
                let end = position.checked_add(length).ok_or(QuicError::TooLarge)?;
                let data = plaintext.get(position..end).ok_or(QuicError::Invalid)?;
                position = end;
                visitor(FrameEvent::Stream {
                    stream_id,
                    offset,
                    data,
                    fin: frame & 0x01 != 0,
                })?;
            }
            _ => return Err(QuicError::Invalid),
        }
    }
    Ok(())
}

fn parse_frames(plaintext: &[u8], crypto: &mut Vec<u8>) -> Result<(), QuicError> {
    let mut position = 0_usize;
    while position < plaintext.len() {
        let frame = *plaintext.get(position).ok_or(QuicError::Invalid)?;
        position = position.checked_add(1).ok_or(QuicError::TooLarge)?;
        match frame {
            0x00 | 0x01 => {}
            0x02 | 0x03 => {
                for _ in 0..2 {
                    read_varint(plaintext, &mut position).ok_or(QuicError::Invalid)?;
                }
                let range_count =
                    read_varint(plaintext, &mut position).ok_or(QuicError::Invalid)?;
                read_varint(plaintext, &mut position).ok_or(QuicError::Invalid)?;
                for _ in 0..range_count {
                    read_varint(plaintext, &mut position).ok_or(QuicError::Invalid)?;
                    read_varint(plaintext, &mut position).ok_or(QuicError::Invalid)?;
                }
            }
            0x1c | 0x1d => {
                read_varint(plaintext, &mut position).ok_or(QuicError::Invalid)?;
                if frame == 0x1c {
                    read_varint(plaintext, &mut position).ok_or(QuicError::Invalid)?;
                }
                let reason_length =
                    read_varint(plaintext, &mut position).ok_or(QuicError::Invalid)?;
                let reason_length =
                    usize::try_from(reason_length).map_err(|_| QuicError::TooLarge)?;
                let end = position
                    .checked_add(reason_length)
                    .ok_or(QuicError::TooLarge)?;
                plaintext.get(position..end).ok_or(QuicError::Invalid)?;
                position = end;
            }
            0x06 => {
                let offset = read_varint(plaintext, &mut position).ok_or(QuicError::Invalid)?;
                let length = read_varint(plaintext, &mut position).ok_or(QuicError::Invalid)?;
                let offset = usize::try_from(offset).map_err(|_| QuicError::TooLarge)?;
                let length = usize::try_from(length).map_err(|_| QuicError::TooLarge)?;
                let end = position.checked_add(length).ok_or(QuicError::TooLarge)?;
                let data = plaintext.get(position..end).ok_or(QuicError::Invalid)?;
                position = end;
                let required = offset.checked_add(length).ok_or(QuicError::TooLarge)?;
                if required > MAX_CRYPTO_BYTES {
                    return Err(QuicError::TooLarge);
                }
                if crypto.len() < required {
                    crypto.resize(required, 0);
                }
                crypto
                    .get_mut(offset..required)
                    .ok_or(QuicError::Invalid)?
                    .copy_from_slice(data);
            }
            _ => return Err(QuicError::Invalid),
        }
    }
    Ok(())
}

fn derive_handshake_keys(
    shared: &[u8],
    client_hello: &[u8],
    server_hello: &[u8],
    cipher_suite: u16,
    version: u32,
) -> Result<HandshakeKeys, QuicError> {
    if cipher_suite != 0x1301 {
        return Err(QuicError::Invalid);
    }
    let zero = [0_u8; 32];
    let early = hkdf_extract(&zero, &zero);
    let empty_hash = sha256(&[]);
    let mut derived = [0_u8; 32];
    expand_label_with_context(&early, b"derived", &empty_hash, &mut derived)?;
    let handshake_secret = hkdf_extract(&derived, shared);
    let mut transcript = Vec::with_capacity(client_hello.len().saturating_add(server_hello.len()));
    transcript.extend_from_slice(client_hello);
    transcript.extend_from_slice(server_hello);
    let transcript_hash = sha256(&transcript);
    let mut client_secret = [0_u8; 32];
    expand_label_with_context(
        &handshake_secret,
        b"c hs traffic",
        &transcript_hash,
        &mut client_secret,
    )?;
    let mut server_secret = [0_u8; 32];
    expand_label_with_context(
        &handshake_secret,
        b"s hs traffic",
        &transcript_hash,
        &mut server_secret,
    )?;
    let client = derive_packet_keys(&client_secret, version)?;
    let server = derive_packet_keys(&server_secret, version)?;
    let mut finished = [0_u8; 32];
    expand_label(&server_secret, b"finished", &mut finished)?;
    let mut client_finished = [0_u8; 32];
    expand_label(&client_secret, b"finished", &mut client_finished)?;
    Ok(HandshakeKeys {
        client,
        server,
        finished,
        client_finished,
        handshake_secret,
    })
}

fn derive_application_keys(
    handshake_secret: &[u8; 32],
    transcript_hash: &[u8; 32],
    version: u32,
) -> Result<ApplicationKeys, QuicError> {
    let zero = [0_u8; 32];
    let empty_hash = sha256(&[]);
    let mut derived = [0_u8; 32];
    expand_label_with_context(handshake_secret, b"derived", &empty_hash, &mut derived)?;
    let master = hkdf_extract(&derived, &zero);
    let mut client_secret = [0_u8; 32];
    expand_label_with_context(
        &master,
        b"c ap traffic",
        transcript_hash,
        &mut client_secret,
    )?;
    let mut server_secret = [0_u8; 32];
    expand_label_with_context(
        &master,
        b"s ap traffic",
        transcript_hash,
        &mut server_secret,
    )?;
    Ok(ApplicationKeys {
        client_secret,
        server_secret,
        client: derive_packet_keys(&client_secret, version)?,
        server: derive_packet_keys(&server_secret, version)?,
        client_phase: false,
        server_phase: false,
    })
}

fn next_application_keys(
    keys: &ApplicationKeys,
    version: u32,
) -> Result<ApplicationKeys, QuicError> {
    let mut client_secret = [0_u8; 32];
    expand_label(
        &keys.client_secret,
        key_update_label(version),
        &mut client_secret,
    )?;
    let mut server_secret = [0_u8; 32];
    expand_label(
        &keys.server_secret,
        key_update_label(version),
        &mut server_secret,
    )?;
    let mut client = derive_packet_keys(&client_secret, version)?;
    let mut server = derive_packet_keys(&server_secret, version)?;
    // RFC 9001: header protection keys are not rotated on key update.
    client.hp = keys.client.hp;
    server.hp = keys.server.hp;
    Ok(ApplicationKeys {
        client_secret,
        server_secret,
        client,
        server,
        client_phase: !keys.client_phase,
        server_phase: !keys.server_phase,
    })
}

const fn packet_key_label(version: u32) -> &'static [u8] {
    if version == QUIC_V2 {
        b"quicv2 key"
    } else {
        b"quic key"
    }
}

const fn packet_iv_label(version: u32) -> &'static [u8] {
    if version == QUIC_V2 {
        b"quicv2 iv"
    } else {
        b"quic iv"
    }
}

const fn packet_hp_label(version: u32) -> &'static [u8] {
    if version == QUIC_V2 {
        b"quicv2 hp"
    } else {
        b"quic hp"
    }
}

const fn key_update_label(version: u32) -> &'static [u8] {
    if version == QUIC_V2 {
        b"quicv2 ku"
    } else {
        b"quic ku"
    }
}

const fn initial_salt(version: u32) -> &'static [u8; 20] {
    if version == QUIC_V2 {
        &V2_INITIAL_SALT
    } else {
        &INITIAL_SALT
    }
}

fn derive_packet_keys(secret: &[u8; 32], version: u32) -> Result<InitialKeys, QuicError> {
    let mut key = [0_u8; 16];
    expand_label(secret, packet_key_label(version), &mut key)?;
    let mut iv = [0_u8; 12];
    expand_label(secret, packet_iv_label(version), &mut iv)?;
    let mut hp = [0_u8; 16];
    expand_label(secret, packet_hp_label(version), &mut hp)?;
    Ok(InitialKeys { key, iv, hp })
}

fn derive_initial_keys(dcid: &[u8], server: bool, version: u32) -> Result<InitialKeys, QuicError> {
    let initial = hkdf_extract(initial_salt(version), dcid);
    let label = if server {
        b"server in".as_slice()
    } else {
        b"client in".as_slice()
    };
    let mut secret = [0_u8; 32];
    expand_label(&initial, label, &mut secret)?;
    derive_packet_keys(&secret, version)
}

fn expand_label(secret: &[u8], label: &[u8], output: &mut [u8]) -> Result<(), QuicError> {
    expand_label_with_context(secret, label, &[], output)
}

fn expand_label_with_context(
    secret: &[u8],
    label: &[u8],
    context: &[u8],
    output: &mut [u8],
) -> Result<(), QuicError> {
    let mut full = Vec::new();
    full.extend_from_slice(b"tls13 ");
    full.extend_from_slice(label);
    let mut info = Vec::new();
    info.extend_from_slice(
        &u16::try_from(output.len())
            .map_err(|_| QuicError::TooLarge)?
            .to_be_bytes(),
    );
    info.push(u8::try_from(full.len()).map_err(|_| QuicError::TooLarge)?);
    info.extend_from_slice(&full);
    info.push(u8::try_from(context.len()).map_err(|_| QuicError::TooLarge)?);
    info.extend_from_slice(context);
    hkdf_expand(secret, &info, output).map_err(|_| QuicError::Invalid)
}

fn nonce(iv: &[u8; 12], packet_number: u64) -> [u8; 12] {
    let mut nonce = *iv;
    for (index, byte) in packet_number.to_be_bytes().iter().enumerate() {
        if let Some(slot) = nonce.get_mut(index.saturating_add(4)) {
            *slot ^= *byte;
        }
    }
    nonce
}

fn append_varint(output: &mut Vec<u8>, value: u64) -> Result<(), QuicError> {
    if value < 64 {
        output.push(u8::try_from(value).map_err(|_| QuicError::TooLarge)?);
    } else if value < 16_384 {
        let value = u16::try_from(value)
            .map_err(|_| QuicError::TooLarge)?
            .checked_add(0x4000)
            .ok_or(QuicError::TooLarge)?;
        output.extend_from_slice(&value.to_be_bytes());
    } else if value < 1_073_741_824 {
        let value = u32::try_from(value)
            .map_err(|_| QuicError::TooLarge)?
            .checked_add(0x8000_0000)
            .ok_or(QuicError::TooLarge)?;
        output.extend_from_slice(&value.to_be_bytes());
    } else {
        let value = value
            .checked_add(0xc000_0000_0000_0000)
            .ok_or(QuicError::TooLarge)?;
        output.extend_from_slice(&value.to_be_bytes());
    }
    Ok(())
}

fn read_varint(data: &[u8], position: &mut usize) -> Option<u64> {
    let first = *data.get(*position)?;
    let length = 1_usize << (first >> 6);
    let end = (*position).checked_add(length)?;
    let bytes = data.get(*position..end)?;
    *position = end;
    let mut value = u64::from(first & 0x3f);
    for byte in bytes.iter().skip(1) {
        value = value.checked_shl(8)?.checked_add(u64::from(*byte))?;
    }
    Some(value)
}

fn varint(value: u64) -> Result<[u8; 2], QuicError> {
    if value >= 16_384 {
        return Err(QuicError::TooLarge);
    }
    let encoded = u16::try_from(value).map_err(|_| QuicError::TooLarge)?;
    Ok((encoded | 0x4000).to_be_bytes())
}

fn encode_u24(value: usize) -> Result<[u8; 3], QuicError> {
    if value > 0x00ff_ffff {
        return Err(QuicError::TooLarge);
    }
    Ok([
        u8::try_from(value >> 16).map_err(|_| QuicError::TooLarge)?,
        u8::try_from((value >> 8) & 0xff).map_err(|_| QuicError::TooLarge)?,
        u8::try_from(value & 0xff).map_err(|_| QuicError::TooLarge)?,
    ])
}

fn u24(bytes: &[u8]) -> Result<usize, QuicError> {
    let high = usize::from(*bytes.first().ok_or(QuicError::Invalid)?);
    let middle = usize::from(*bytes.get(1).ok_or(QuicError::Invalid)?);
    let low = usize::from(*bytes.get(2).ok_or(QuicError::Invalid)?);
    high.checked_mul(65_536)
        .and_then(|value| value.checked_add(middle.checked_mul(256)?))
        .and_then(|value| value.checked_add(low))
        .ok_or(QuicError::TooLarge)
}

#[cfg(test)]
mod tests {
    #![allow(clippy::expect_used, clippy::unwrap_used)]

    use super::reconstruct_packet_number;

    #[test]
    fn reconstructs_rfc9000_packet_number_example() {
        assert_eq!(
            reconstruct_packet_number(0x9b32, 16, Some(0xa82f_30ea)),
            0xa82f_9b32
        );
        assert_eq!(reconstruct_packet_number(5, 8, None), 5);
    }

    #[test]
    fn derives_rfc9001_initial_keys() {
        let dcid = [0x83, 0x94, 0xc8, 0xf0, 0x3e, 0x51, 0x57, 0x08];
        let client = super::derive_initial_keys(&dcid, false, super::QUIC_V1).expect("client keys");
        assert_eq!(
            client.key,
            [
                0x1f, 0x36, 0x96, 0x13, 0xdd, 0x76, 0xd5, 0x46, 0x77, 0x30, 0xef, 0xcb, 0xe3, 0xb1,
                0xa2, 0x2d,
            ]
        );
        assert_eq!(
            client.iv,
            [
                0xfa, 0x04, 0x4b, 0x2f, 0x42, 0xa3, 0xfd, 0x3b, 0x46, 0xfb, 0x25, 0x5c
            ]
        );
        assert_eq!(
            client.hp,
            [
                0x9f, 0x50, 0x44, 0x9e, 0x04, 0xa0, 0xe8, 0x10, 0x28, 0x3a, 0x1e, 0x99, 0x33, 0xad,
                0xed, 0xd2,
            ]
        );
        let server = super::derive_initial_keys(&dcid, true, super::QUIC_V1).expect("server keys");
        assert_eq!(
            server.key,
            [
                0xcf, 0x3a, 0x53, 0x31, 0x65, 0x3c, 0x36, 0x4c, 0x88, 0xf0, 0xf3, 0x79, 0xb6, 0x06,
                0x7e, 0x37,
            ]
        );
        assert_eq!(
            server.iv,
            [
                0x0a, 0xc1, 0x49, 0x3c, 0xa1, 0x90, 0x58, 0x53, 0xb0, 0xbb, 0xa0, 0x3e
            ]
        );
    }
    #[test]
    fn partial_initial_crypto_waits_for_remaining_bytes() {
        let decapsulation_key = [0_u8; super::MLKEM768_DK_BYTES];
        let mut state = super::HandshakeState::new(
            Vec::new(),
            [0_u8; 32],
            &decapsulation_key,
            None,
            super::QUIC_V1,
        );
        // A ServerHello handshake header that announces 1024 bytes but carries
        // none must be buffered, not rejected, because the remainder can arrive
        // in a later Initial packet.
        state
            .initial_crypto
            .extend_from_slice(&[0x02, 0x00, 0x04, 0x00]);
        assert!(state.process_initial_crypto().is_ok());
        assert!(state.summary.is_none());
        state.initial_crypto.extend_from_slice(&[0_u8; 512]);
        assert!(state.process_initial_crypto().is_ok());
        assert!(state.summary.is_none());
    }

    #[test]
    fn client_hello_offers_hybrid_then_classical_share() {
        let target = crate::endpoint::Target::parse("example.com:443").expect("target");
        let hello = super::build_client_hello(
            &target,
            &[0x11; 32],
            [0x22; 8],
            &[0x33; 32],
            &[0x44; super::MLKEM768_EK_BYTES],
            b"h3",
        )
        .expect("client hello");
        assert_eq!(hello.first(), Some(&1));
        let hybrid = super::GROUP_X25519_MLKEM768.to_be_bytes();
        let classical = super::GROUP_X25519.to_be_bytes();
        let hybrid_position = hello
            .windows(hybrid.len())
            .position(|window| window == hybrid)
            .expect("hybrid group");
        let classical_position = hello
            .windows(classical.len())
            .position(|window| window == classical)
            .expect("classical group");
        assert!(hybrid_position < classical_position);
        assert!(hello.len() > super::MLKEM768_EK_BYTES);
    }

    #[test]
    fn builds_and_parses_v2_initial() {
        let dcid = [0x11_u8; 8];
        let scid = [0x22_u8; 8];
        let keys = super::derive_initial_keys(&dcid, false, super::QUIC_V2).expect("client keys");
        let packet = super::build_initial_chunk(&dcid, &scid, &[], 0, b"v2", 0, super::QUIC_V2)
            .expect("packet");
        let parsed =
            super::parse_long_packet(&packet, 0, true, &keys, super::QUIC_V2).expect("parse");
        assert_eq!(parsed.packet_number, 0);
        assert_eq!(parsed.plaintext.first().copied(), Some(0x06));
        assert!(super::parse_long_packet(&packet, 0, true, &keys, super::QUIC_V1).is_err());
    }

    #[test]
    fn retry_roundtrip_validates_integrity_tag() {
        let original_dcid = [0x11_u8; 8];
        let server_cid = [0x22_u8; 4];
        let token = [0x33_u8; 100];
        let mut retry = Vec::new();
        retry.push(0xf0);
        retry.extend_from_slice(&super::QUIC_V1.to_be_bytes());
        retry.push(8);
        retry.extend_from_slice(&[0x44_u8; 8]);
        retry.push(u8::try_from(server_cid.len()).expect("cid length"));
        retry.extend_from_slice(&server_cid);
        retry.extend_from_slice(&token);
        let mut pseudo = Vec::new();
        pseudo.push(u8::try_from(original_dcid.len()).expect("odcid length"));
        pseudo.extend_from_slice(&original_dcid);
        pseudo.extend_from_slice(&retry);
        let mut empty = [];
        let tag = super::gcm::seal(
            &super::RETRY_KEY,
            &super::RETRY_NONCE,
            &pseudo,
            &[],
            &mut empty,
        )
        .expect("retry tag");
        retry.extend_from_slice(&tag);
        let parsed = super::parse_retry(&retry, &original_dcid, super::QUIC_V1)
            .expect("retry parse")
            .expect("retry present");
        assert_eq!(parsed.dcid, server_cid.to_vec());
        assert_eq!(parsed.token, token.to_vec());
        let mut corrupt = retry;
        if let Some(last) = corrupt.last_mut() {
            *last ^= 1;
        }
        assert!(
            super::parse_retry(&corrupt, &original_dcid, super::QUIC_V1)
                .expect("corrupt retry is discarded")
                .is_none()
        );
    }

    #[test]
    fn v2_retry_roundtrip_validates_integrity_tag() {
        let original_dcid = [0x11_u8; 8];
        let server_cid = [0x22_u8; 4];
        let token = [0x33_u8; 100];
        let mut retry = Vec::new();
        retry.push(0xc0);
        retry.extend_from_slice(&super::QUIC_V2.to_be_bytes());
        retry.push(8);
        retry.extend_from_slice(&[0x44_u8; 8]);
        retry.push(u8::try_from(server_cid.len()).expect("cid length"));
        retry.extend_from_slice(&server_cid);
        retry.extend_from_slice(&token);
        let mut pseudo = Vec::new();
        pseudo.push(u8::try_from(original_dcid.len()).expect("odcid length"));
        pseudo.extend_from_slice(&original_dcid);
        pseudo.extend_from_slice(&retry);
        let mut empty = [];
        let tag = super::gcm::seal(
            &super::V2_RETRY_KEY,
            &super::V2_RETRY_NONCE,
            &pseudo,
            &[],
            &mut empty,
        )
        .expect("retry tag");
        retry.extend_from_slice(&tag);
        let parsed = super::parse_retry(&retry, &original_dcid, super::QUIC_V2)
            .expect("retry parse")
            .expect("retry present");
        assert_eq!(parsed.dcid, server_cid);
        assert_eq!(parsed.token, token);
        assert!(
            super::parse_retry(&retry, &original_dcid, super::QUIC_V1)
                .ok()
                .flatten()
                .is_none()
        );
    }

    #[test]
    fn coalesced_long_packet_uses_its_own_header_as_aad() {
        let dcid = [0x55_u8; 8];
        let scid = [0x66_u8; 8];
        let keys = super::derive_initial_keys(&dcid, false, super::QUIC_V1).expect("keys");
        let initial = super::build_initial(&dcid, &scid, b"hello", &[]).expect("initial");
        let handshake =
            super::build_handshake_packet(&dcid, &scid, &keys, 7, &[0x01], super::QUIC_V1)
                .expect("handshake");
        let mut datagram = initial.clone();
        datagram.extend_from_slice(&handshake);
        let parsed =
            super::parse_long_packet(&datagram, initial.len(), false, &keys, super::QUIC_V1)
                .expect("coalesced handshake");
        assert_eq!(parsed.packet_number, 7);
        assert_eq!(parsed.end, datagram.len());
        assert_eq!(parsed.plaintext.first().copied(), Some(0x01));
    }

    #[test]
    fn varint_roundtrip() {
        for value in [0_u64, 1, 63, 64, 16_383] {
            let encoded = super::varint(value).expect("varint");
            let mut position = 0_usize;
            assert_eq!(super::read_varint(&encoded, &mut position), Some(value));
            assert_eq!(position, encoded.len());
        }
    }
    #[test]
    fn one_rtt_visitor_skips_new_token_and_emits_stream() {
        let plaintext = [
            0x07, 0x03, 0x01, 0x02, 0x03, // NEW_TOKEN
            0x0b, 0x00, 0x02, 0x04, 0x05, // STREAM id=0, len=2, FIN
        ];
        let mut stream = None;
        super::parse_one_rtt_frames(&plaintext, |event| {
            if let super::FrameEvent::Stream {
                stream_id,
                offset,
                data,
                fin,
            } = event
            {
                stream = Some((stream_id, offset, data.to_vec(), fin));
            }
            Ok(())
        })
        .expect("frames");
        assert_eq!(stream, Some((0, 0, vec![4, 5], true)));
    }

    #[test]
    fn one_rtt_visitor_reports_connection_close() {
        let plaintext = [0x1d, 0x09, 0x00];
        let mut close = None;
        super::parse_one_rtt_frames(&plaintext, |event| {
            if let super::FrameEvent::ConnectionClose {
                error_code,
                application,
            } = event
            {
                close = Some((error_code, application));
            }
            Ok(())
        })
        .expect("frames");
        assert_eq!(close, Some((9, true)));
    }
    #[test]
    fn h3_stream_waits_for_gap_before_fin() {
        let mut streams = super::H3Streams::new();
        streams
            .insert(0, 5, b"world", true)
            .expect("late chunk with fin");
        let stream = streams.get(0).expect("stream");
        assert!(stream.fin);
        assert!(!super::H3Streams::is_complete(stream));
        streams.insert(0, 0, b"hello", false).expect("leading gap");
        let stream = streams.get(0).expect("stream");
        assert!(super::H3Streams::is_complete(stream));
        assert_eq!(stream.data, b"helloworld");
        assert_eq!(stream.received_count, 10);
    }

    #[test]
    fn h3_stream_handles_overlap_and_zero_length_fin() {
        let mut streams = super::H3Streams::new();
        streams.insert(0, 0, b"hello", false).expect("first chunk");
        streams.insert(0, 3, b"lo", false).expect("overlap");
        streams.insert(0, 5, b"", true).expect("zero length fin");
        let stream = streams.get(0).expect("stream");
        assert!(super::H3Streams::is_complete(stream));
        assert_eq!(stream.data, b"hello");
        assert_eq!(stream.received_count, 5);
    }

    #[test]
    fn key_update_advances_secrets_and_phase() {
        let keys = super::ApplicationKeys {
            client_secret: [1_u8; 32],
            server_secret: [2_u8; 32],
            client: super::derive_packet_keys(&[1_u8; 32], super::QUIC_V1).expect("client keys"),
            server: super::derive_packet_keys(&[2_u8; 32], super::QUIC_V1).expect("server keys"),
            client_phase: false,
            server_phase: false,
        };
        let next = super::next_application_keys(&keys, super::QUIC_V1).expect("next keys");
        assert!(next.client_phase);
        assert!(next.server_phase);
        assert_ne!(next.client.key, keys.client.key);
        assert_ne!(next.server.key, keys.server.key);
        assert_eq!(next.client.hp, keys.client.hp);
        assert_eq!(next.server.hp, keys.server.hp);
    }
}
