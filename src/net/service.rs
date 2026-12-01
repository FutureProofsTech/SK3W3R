//! Service-specific protocol inventory for plaintext application protocols.

use std::io::{self, Read, Write};

use crate::endpoint::Target;
use crate::entropy::Entropy;
use crate::net::https::{HttpsError, tls13_session_alpn_with_client_auth};
use crate::net::proxy::{ProxyConfig, ProxyError};
use crate::net::resolve::{ResolveError, resolve_target};
use crate::net::stream::{Deadline, DeadlineStream, NetError};
use crate::net::tls12::tls12_session_alpn_with_client_auth;
use crate::pki::TrustStore;
use sk3w3r_core::encoding::encode_hex_into;

const MQTT_CONNECT: u8 = 0x10;
const MQTT_CONNACK: u8 = 0x20;
const MQTT_PROTOCOL_LEVEL: u8 = 4;
const MAX_RESPONSE_BYTES: usize = 4_096;
const MAX_REMAINING_LENGTH_BYTES: usize = 4;

/// Application protocol inventory requested by the scanner.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
#[non_exhaustive]
pub enum ServiceKind {
    /// MQTT 3.1.1 plaintext `CONNECT`/`CONNACK`.
    Mqtt,
    /// MQTT 3.1.1 over TLS.
    MqttTls,
    /// AMQP 0-9-1 `connection.start`.
    Amqp,
    /// Kafka `ApiVersions` v0.
    Kafka,
    /// NATS `INFO`/`CONNECT`/`PING`.
    Nats,
    /// NATS with a TLS upgrade after `INFO`.
    NatsTls,
    /// STOMP `CONNECT`/`CONNECTED`.
    Stomp,
    /// STOMP over TLS.
    StompTls,
}

/// Transport used by a service probe.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
#[non_exhaustive]
pub enum ServiceTransport {
    /// Plain TCP.
    Tcp,
    /// TLS over TCP.
    Tls,
}

impl ServiceTransport {
    /// Returns the stable label.
    #[inline]
    #[must_use]
    pub const fn as_str(self) -> &'static str {
        match self {
            Self::Tcp => "tcp",
            Self::Tls => "tls",
        }
    }
}

/// Parsed MQTT `CONNACK`.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct MqttOutcome {
    protocol_level: u8,
    session_present: bool,
    return_code: u8,
}

impl MqttOutcome {
    /// Returns the negotiated MQTT protocol level.
    #[inline]
    #[must_use]
    pub const fn protocol_level(&self) -> u8 {
        self.protocol_level
    }

    /// Returns whether the broker resumed a session.
    #[inline]
    #[must_use]
    pub const fn session_present(&self) -> bool {
        self.session_present
    }

    /// Returns the `CONNACK` return code.
    #[inline]
    #[must_use]
    pub const fn return_code(&self) -> u8 {
        self.return_code
    }

    /// Returns the MQTT protocol name and level.
    #[inline]
    #[must_use]
    pub fn protocol_name(&self) -> String {
        match self.protocol_level {
            3 => "MQTT 3.1".to_owned(),
            4 => "MQTT 3.1.1".to_owned(),
            5 => "MQTT 5.0".to_owned(),
            level => format!("MQTT level {level}"),
        }
    }
}

/// Parsed AMQP 0-9-1 `connection.start`.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct AmqpOutcome {
    product: Option<String>,
    version: Option<String>,
    mechanisms: Vec<String>,
    locales: Vec<String>,
    class_id: u16,
    method_id: u16,
}

impl AmqpOutcome {
    /// Returns the broker product string.
    #[inline]
    #[must_use]
    pub fn product(&self) -> Option<&str> {
        self.product.as_deref()
    }

    /// Returns the broker version string.
    #[inline]
    #[must_use]
    pub fn version(&self) -> Option<&str> {
        self.version.as_deref()
    }

    /// Returns the offered SASL mechanisms.
    #[inline]
    #[must_use]
    pub fn mechanisms(&self) -> &[String] {
        &self.mechanisms
    }

    /// Returns the offered locales.
    #[inline]
    #[must_use]
    pub fn locales(&self) -> &[String] {
        &self.locales
    }

    /// Returns the method class identifier.
    #[inline]
    #[must_use]
    pub const fn class_id(&self) -> u16 {
        self.class_id
    }

    /// Returns the method identifier.
    #[inline]
    #[must_use]
    pub const fn method_id(&self) -> u16 {
        self.method_id
    }
}

/// One Kafka API version range.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct KafkaApiVersion {
    api_key: i16,
    min_version: i16,
    max_version: i16,
}

impl KafkaApiVersion {
    /// Returns the API key.
    #[inline]
    #[must_use]
    pub const fn api_key(&self) -> i16 {
        self.api_key
    }

    /// Returns the minimum supported version.
    #[inline]
    #[must_use]
    pub const fn min_version(&self) -> i16 {
        self.min_version
    }

    /// Returns the maximum supported version.
    #[inline]
    #[must_use]
    pub const fn max_version(&self) -> i16 {
        self.max_version
    }
}

/// Parsed Kafka `ApiVersions` v0 response.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct KafkaOutcome {
    correlation_id: i32,
    error_code: i16,
    api_versions: Vec<KafkaApiVersion>,
}

impl KafkaOutcome {
    /// Returns the correlation identifier.
    #[inline]
    #[must_use]
    pub const fn correlation_id(&self) -> i32 {
        self.correlation_id
    }

    /// Returns the response error code.
    #[inline]
    #[must_use]
    pub const fn error_code(&self) -> i16 {
        self.error_code
    }

    /// Returns the advertised API version ranges.
    #[inline]
    #[must_use]
    pub fn api_versions(&self) -> &[KafkaApiVersion] {
        &self.api_versions
    }

    /// Returns whether the broker advertises `ApiVersions` itself.
    #[inline]
    #[must_use]
    pub fn has_api_versions(&self) -> bool {
        self.api_versions
            .iter()
            .any(|version| version.api_key == 18)
    }
}

/// Parsed NATS `INFO`.
#[derive(Debug, Clone, PartialEq, Eq)]
#[allow(clippy::struct_excessive_bools)] // Independent NATS capability flags.
pub struct NatsInfo {
    server_id: Option<String>,
    server_name: Option<String>,
    version: Option<String>,
    proto: Option<u64>,
    auth_required: bool,
    tls_required: bool,
    tls_available: bool,
    jetstream: bool,
    max_payload: Option<u64>,
}

impl NatsInfo {
    /// Returns the server identifier.
    #[inline]
    #[must_use]
    pub fn server_id(&self) -> Option<&str> {
        self.server_id.as_deref()
    }

    /// Returns the server name.
    #[inline]
    #[must_use]
    pub fn server_name(&self) -> Option<&str> {
        self.server_name.as_deref()
    }

    /// Returns the server version.
    #[inline]
    #[must_use]
    pub fn version(&self) -> Option<&str> {
        self.version.as_deref()
    }

    /// Returns the protocol level.
    #[inline]
    #[must_use]
    pub const fn proto(&self) -> Option<u64> {
        self.proto
    }

    /// Returns whether authentication is required.
    #[inline]
    #[must_use]
    pub const fn auth_required(&self) -> bool {
        self.auth_required
    }

    /// Returns whether TLS is required.
    #[inline]
    #[must_use]
    pub const fn tls_required(&self) -> bool {
        self.tls_required
    }

    /// Returns whether TLS is available.
    #[inline]
    #[must_use]
    pub const fn tls_available(&self) -> bool {
        self.tls_available
    }

    /// Returns whether `JetStream` is enabled.
    #[inline]
    #[must_use]
    pub const fn jetstream(&self) -> bool {
        self.jetstream
    }

    /// Returns the maximum payload size.
    #[inline]
    #[must_use]
    pub const fn max_payload(&self) -> Option<u64> {
        self.max_payload
    }
}

/// Parsed NATS session.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct NatsOutcome {
    info: NatsInfo,
    authenticated: bool,
}

impl NatsOutcome {
    /// Returns the parsed `INFO`.
    #[inline]
    #[must_use]
    pub const fn info(&self) -> &NatsInfo {
        &self.info
    }

    /// Returns whether `PONG` was received.
    #[inline]
    #[must_use]
    pub const fn authenticated(&self) -> bool {
        self.authenticated
    }
}

/// Parsed STOMP `CONNECTED` or `ERROR`.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct StompOutcome {
    version: Option<String>,
    session: Option<String>,
    server: Option<String>,
    heart_beat: Option<String>,
    error_message: Option<String>,
}

impl StompOutcome {
    /// Returns the negotiated STOMP version.
    #[inline]
    #[must_use]
    pub fn version(&self) -> Option<&str> {
        self.version.as_deref()
    }

    /// Returns the session identifier.
    #[inline]
    #[must_use]
    pub fn session(&self) -> Option<&str> {
        self.session.as_deref()
    }

    /// Returns the server banner.
    #[inline]
    #[must_use]
    pub fn server(&self) -> Option<&str> {
        self.server.as_deref()
    }

    /// Returns the heartbeat header.
    #[inline]
    #[must_use]
    pub fn heart_beat(&self) -> Option<&str> {
        self.heart_beat.as_deref()
    }

    /// Returns the `ERROR` message when present.
    #[inline]
    #[must_use]
    pub fn error_message(&self) -> Option<&str> {
        self.error_message.as_deref()
    }
}

/// Protocol-specific service details.
#[derive(Debug, Clone, PartialEq, Eq)]
#[non_exhaustive]
pub enum ServiceDetails {
    /// MQTT broker response.
    Mqtt(MqttOutcome),
    /// AMQP broker response.
    Amqp(AmqpOutcome),
    /// Kafka broker response.
    Kafka(KafkaOutcome),
    /// NATS server information.
    Nats(NatsOutcome),
    /// STOMP server response.
    Stomp(StompOutcome),
}

/// Parsed service inventory.
#[derive(Debug, Clone, PartialEq, Eq)]
#[non_exhaustive]
pub struct ServiceOutcome {
    transport: ServiceTransport,
    details: ServiceDetails,
}

impl ServiceOutcome {
    /// Returns the service label.
    #[inline]
    #[must_use]
    pub const fn service(&self) -> &'static str {
        match self.details {
            ServiceDetails::Mqtt(_) => "mqtt",
            ServiceDetails::Amqp(_) => "amqp",
            ServiceDetails::Kafka(_) => "kafka",
            ServiceDetails::Nats(_) => "nats",
            ServiceDetails::Stomp(_) => "stomp",
        }
    }

    /// Returns the transport.
    #[inline]
    #[must_use]
    pub const fn transport(&self) -> ServiceTransport {
        self.transport
    }

    /// Returns the parsed details.
    #[inline]
    #[must_use]
    pub const fn details(&self) -> &ServiceDetails {
        &self.details
    }

    /// Returns the protocol version label when known.
    #[inline]
    #[must_use]
    pub fn protocol(&self) -> Option<String> {
        match &self.details {
            ServiceDetails::Mqtt(mqtt) => Some(mqtt.protocol_name()),
            ServiceDetails::Amqp(amqp) => Some(format!(
                "AMQP 0-9-1 class={} method={}",
                amqp.class_id, amqp.method_id
            )),
            ServiceDetails::Kafka(kafka) => Some(format!(
                "Kafka ApiVersions v0 ({} APIs)",
                kafka.api_versions.len()
            )),
            ServiceDetails::Nats(nats) => Some(
                nats.info
                    .version
                    .as_ref()
                    .map_or_else(|| "NATS".to_owned(), |version| format!("NATS {version}")),
            ),
            ServiceDetails::Stomp(stomp) => Some(
                stomp
                    .version
                    .as_ref()
                    .map_or_else(|| "STOMP".to_owned(), |version| format!("STOMP {version}")),
            ),
        }
    }

    /// Returns the protocol response code when one is defined.
    #[inline]
    #[must_use]
    pub fn code(&self) -> Option<u16> {
        match &self.details {
            ServiceDetails::Mqtt(mqtt) => Some(u16::from(mqtt.return_code())),
            ServiceDetails::Kafka(kafka) => u16::try_from(kafka.error_code).ok(),
            ServiceDetails::Amqp(_) | ServiceDetails::Nats(_) | ServiceDetails::Stomp(_) => None,
        }
    }

    /// Returns whether the service accepted the anonymous handshake.
    #[inline]
    #[must_use]
    pub const fn accepted(&self) -> bool {
        match &self.details {
            ServiceDetails::Mqtt(mqtt) => mqtt.return_code() == 0,
            ServiceDetails::Amqp(amqp) => amqp.class_id == 10 && amqp.method_id == 10,
            ServiceDetails::Kafka(kafka) => kafka.error_code == 0,
            ServiceDetails::Nats(nats) => nats.authenticated,
            ServiceDetails::Stomp(stomp) => stomp.version.is_some(),
        }
    }

    /// Returns a compact one-line summary for reports.
    #[inline]
    #[must_use]
    pub fn summary(&self) -> String {
        match &self.details {
            ServiceDetails::Mqtt(mqtt) => format!(
                "protocol={} code={} session_present={}",
                mqtt.protocol_name(),
                mqtt.return_code(),
                mqtt.session_present()
            ),
            ServiceDetails::Amqp(amqp) => format!(
                "class={} method={} product={} version={} mechanisms={}",
                amqp.class_id,
                amqp.method_id,
                amqp.product.as_deref().unwrap_or("-"),
                amqp.version.as_deref().unwrap_or("-"),
                amqp.mechanisms.join(",")
            ),
            ServiceDetails::Kafka(kafka) => format!(
                "correlation={} error={} apis={} api_versions_supported={}",
                kafka.correlation_id,
                kafka.error_code,
                kafka.api_versions.len(),
                kafka
                    .api_versions
                    .iter()
                    .any(|version| version.api_key == 18)
            ),
            ServiceDetails::Nats(nats) => format!(
                "server={} version={} proto={} auth_required={} tls_required={} tls_available={} jetstream={} authenticated={}",
                nats.info.server_name.as_deref().unwrap_or("-"),
                nats.info.version.as_deref().unwrap_or("-"),
                nats.info
                    .proto
                    .map_or_else(|| "-".to_owned(), |proto| proto.to_string()),
                nats.info.auth_required,
                nats.info.tls_required,
                nats.info.tls_available,
                nats.info.jetstream,
                nats.authenticated
            ),
            ServiceDetails::Stomp(stomp) => format!(
                "version={} session={} server={} heart_beat={} error={}",
                stomp.version.as_deref().unwrap_or("-"),
                stomp.session.as_deref().unwrap_or("-"),
                stomp.server.as_deref().unwrap_or("-"),
                stomp.heart_beat.as_deref().unwrap_or("-"),
                stomp.error_message.as_deref().unwrap_or("-")
            ),
        }
    }
}

/// Completed service probe of one target.
#[derive(Debug)]
#[non_exhaustive]
pub struct ServiceProbeResult {
    target: Target,
    address: std::net::SocketAddr,
    outcome: ServiceOutcome,
}

impl ServiceProbeResult {
    /// Returns the probed target.
    #[inline]
    #[must_use]
    pub const fn target(&self) -> &Target {
        &self.target
    }

    /// Returns the responder address.
    #[inline]
    #[must_use]
    pub const fn address(&self) -> std::net::SocketAddr {
        self.address
    }

    /// Returns the parsed service outcome.
    #[inline]
    #[must_use]
    pub const fn outcome(&self) -> &ServiceOutcome {
        &self.outcome
    }
}

/// Service probe failures.
#[derive(Debug)]
#[non_exhaustive]
pub enum ServiceError {
    /// Resolution or address policy failed.
    Resolve(ResolveError),
    /// TCP setup or I/O failed.
    Net(NetError),
    /// Proxy tunneling failed.
    Proxy(ProxyError),
    /// Entropy was unavailable.
    Entropy,
    /// The protocol response was malformed or truncated.
    Invalid,
    /// The response exceeded a size cap.
    TooLarge,
    /// TLS is required but no trust store was configured.
    TrustRequired,
    /// TLS setup or verification failed.
    Tls(HttpsError),
    /// The selected service has no implemented probe.
    Unsupported,
    /// Every address failed.
    AllAddressesFailed,
}

impl std::fmt::Display for ServiceError {
    #[inline]
    fn fmt(&self, formatter: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        match self {
            Self::Resolve(error) => write!(formatter, "service resolution failed: {error}"),
            Self::Net(error) => write!(formatter, "service I/O failed: {error}"),
            Self::Proxy(error) => write!(formatter, "service proxy failed: {error}"),
            Self::Entropy => formatter.write_str("service entropy unavailable"),
            Self::Invalid => formatter.write_str("invalid service response"),
            Self::TooLarge => formatter.write_str("service response exceeds a size cap"),
            Self::TrustRequired => {
                formatter.write_str("service TLS probe requires a configured trust store")
            }
            Self::Tls(error) => write!(formatter, "service TLS failed: {error}"),
            Self::Unsupported => formatter.write_str("unsupported service probe"),
            Self::AllAddressesFailed => formatter.write_str("all service addresses failed"),
        }
    }
}

impl std::error::Error for ServiceError {
    #[inline]
    fn source(&self) -> Option<&(dyn std::error::Error + 'static)> {
        match self {
            Self::Resolve(error) => Some(error),
            Self::Net(error) => Some(error),
            Self::Proxy(error) => Some(error),
            Self::Tls(error) => Some(error),
            _ => None,
        }
    }
}

impl From<ResolveError> for ServiceError {
    #[inline]
    fn from(error: ResolveError) -> Self {
        Self::Resolve(error)
    }
}

impl From<NetError> for ServiceError {
    #[inline]
    fn from(error: NetError) -> Self {
        Self::Net(error)
    }
}

impl From<ProxyError> for ServiceError {
    #[inline]
    fn from(error: ProxyError) -> Self {
        Self::Proxy(error)
    }
}

impl From<HttpsError> for ServiceError {
    #[inline]
    fn from(error: HttpsError) -> Self {
        Self::Tls(error)
    }
}

/// Probes one service target.
///
/// # Errors
///
/// Returns [`ServiceError`] for resolution, proxy, I/O, entropy, or malformed
/// protocol responses.
#[inline]
#[must_use = "the result must be handled"]
pub fn probe_service_target(
    target: &Target,
    proxy: Option<&ProxyConfig>,
    allow_private: bool,
    timeout: std::time::Duration,
    trust_store: Option<&TrustStore>,
    kind: ServiceKind,
) -> Result<ServiceProbeResult, ServiceError> {
    let addresses = resolve_target(target, allow_private)?;
    let deadline = Deadline::after(timeout).ok_or(ServiceError::Invalid)?;
    let mut entropy = Entropy::open().map_err(|_| ServiceError::Entropy)?;
    let mut last_error = None;
    for address in addresses {
        let result = match kind {
            ServiceKind::Mqtt => {
                let mut stream = connect_service(address, proxy, deadline)?;
                probe_mqtt(&mut stream, &mut entropy)
                    .map(|details| (ServiceTransport::Tcp, details))
            }
            ServiceKind::MqttTls => {
                let store = trust_store.ok_or(ServiceError::TrustRequired)?;
                probe_mqtt_tls(target, address, proxy, deadline, store, &mut entropy)
                    .map(|details| (ServiceTransport::Tls, details))
            }
            ServiceKind::Amqp => {
                let mut stream = connect_service(address, proxy, deadline)?;
                probe_amqp(&mut stream).map(|details| (ServiceTransport::Tcp, details))
            }
            ServiceKind::Kafka => {
                let mut stream = connect_service(address, proxy, deadline)?;
                probe_kafka(&mut stream).map(|details| (ServiceTransport::Tcp, details))
            }
            ServiceKind::Nats => {
                let mut stream = connect_service(address, proxy, deadline)?;
                probe_nats(&mut stream, false).map(|details| (ServiceTransport::Tcp, details))
            }
            ServiceKind::NatsTls => {
                let store = trust_store.ok_or(ServiceError::TrustRequired)?;
                probe_nats_tls(target, address, proxy, deadline, store, &mut entropy)
                    .map(|details| (ServiceTransport::Tls, details))
            }
            ServiceKind::Stomp => {
                let mut stream = connect_service(address, proxy, deadline)?;
                probe_stomp(&mut stream, target.host())
                    .map(|details| (ServiceTransport::Tcp, details))
            }
            ServiceKind::StompTls => {
                let store = trust_store.ok_or(ServiceError::TrustRequired)?;
                probe_stomp_tls(target, address, proxy, deadline, store, &mut entropy)
                    .map(|details| (ServiceTransport::Tls, details))
            }
        };
        match result {
            Ok((transport, details)) => {
                return Ok(ServiceProbeResult {
                    target: target.clone(),
                    address,
                    outcome: ServiceOutcome { transport, details },
                });
            }
            Err(error) => last_error = Some(error),
        }
    }
    last_error.map_or(Err(ServiceError::AllAddressesFailed), Err)
}

fn connect_service(
    address: std::net::SocketAddr,
    proxy: Option<&ProxyConfig>,
    deadline: Deadline,
) -> Result<DeadlineStream, ServiceError> {
    match proxy {
        Some(proxy) => Ok(proxy.tunnel(address, deadline)?),
        None => Ok(DeadlineStream::connect(address, deadline)?),
    }
}

fn probe_mqtt_tls(
    target: &Target,
    address: std::net::SocketAddr,
    proxy: Option<&ProxyConfig>,
    deadline: Deadline,
    trust_store: &TrustStore,
    entropy: &mut Entropy,
) -> Result<ServiceDetails, ServiceError> {
    let host = target.host();
    let mut stream = connect_service(address, proxy, deadline)?;
    match tls13_session_alpn_with_client_auth(&mut stream, host, trust_store, &[], None) {
        Ok(mut session) => probe_mqtt(&mut session, entropy),
        Err(HttpsError::Tls12Required | HttpsError::Alert(2, 70)) => {
            let mut fallback = connect_service(address, proxy, deadline)?;
            let mut session =
                tls12_session_alpn_with_client_auth(&mut fallback, host, trust_store, &[], None)?;
            probe_mqtt(&mut session, entropy)
        }
        Err(error) => Err(ServiceError::Tls(error)),
    }
}

fn probe_amqp<S: Read + Write>(stream: &mut S) -> Result<ServiceDetails, ServiceError> {
    stream.write_all(b"AMQP\x00\x00\x09\x01")?;
    stream.flush()?;
    let mut header = [0_u8; 7];
    stream.read_exact(&mut header)?;
    if header.get(..4) == Some(b"AMQP") {
        return Err(ServiceError::Unsupported);
    }
    if header[0] != 1 {
        return Err(ServiceError::Invalid);
    }
    let size = u32::from_be_bytes([header[3], header[4], header[5], header[6]]);
    let size = usize::try_from(size).map_err(|_| ServiceError::TooLarge)?;
    if size > 65_536 {
        return Err(ServiceError::TooLarge);
    }
    let mut payload = vec![0_u8; size];
    stream.read_exact(&mut payload)?;
    let mut frame_end = [0_u8; 1];
    stream.read_exact(&mut frame_end)?;
    if frame_end[0] != 0xce || payload.len() < 4 {
        return Err(ServiceError::Invalid);
    }
    let class_id = u16::from_be_bytes(
        payload
            .get(..2)
            .and_then(|value| value.try_into().ok())
            .ok_or(ServiceError::Invalid)?,
    );
    let method_id = u16::from_be_bytes(
        payload
            .get(2..4)
            .and_then(|value| value.try_into().ok())
            .ok_or(ServiceError::Invalid)?,
    );
    let mut reader = AmqpReader::new(payload.get(4..).ok_or(ServiceError::Invalid)?);
    let (product, version, mechanisms, locales) = if class_id == 10 && method_id == 10 {
        let _version_major = reader.u8()?;
        let _version_minor = reader.u8()?;
        let table = reader.table()?;
        let mut product = None;
        let mut version = None;
        for (key, value) in table {
            if key == "product" {
                product = Some(value);
            } else if key == "version" {
                version = Some(value);
            }
        }
        let mechanisms = reader
            .long_string()?
            .split(|byte: &u8| byte.is_ascii_whitespace() || *byte == b',')
            .filter(|value| !value.is_empty())
            .map(|value| String::from_utf8_lossy(value).into_owned())
            .collect();
        let locales = reader
            .long_string()?
            .split(|byte: &u8| byte.is_ascii_whitespace() || *byte == b',')
            .filter(|value| !value.is_empty())
            .map(|value| String::from_utf8_lossy(value).into_owned())
            .collect();
        (product, version, mechanisms, locales)
    } else {
        (None, None, Vec::new(), Vec::new())
    };
    Ok(ServiceDetails::Amqp(AmqpOutcome {
        product,
        version,
        mechanisms,
        locales,
        class_id,
        method_id,
    }))
}

struct AmqpReader<'a> {
    data: &'a [u8],
    position: usize,
}

impl<'a> AmqpReader<'a> {
    const fn new(data: &'a [u8]) -> Self {
        Self { data, position: 0 }
    }

    fn take(&mut self, length: usize) -> Result<&'a [u8], ServiceError> {
        let end = self
            .position
            .checked_add(length)
            .ok_or(ServiceError::TooLarge)?;
        let value = self
            .data
            .get(self.position..end)
            .ok_or(ServiceError::Invalid)?;
        self.position = end;
        Ok(value)
    }

    fn u8(&mut self) -> Result<u8, ServiceError> {
        Ok(*self.take(1)?.first().ok_or(ServiceError::Invalid)?)
    }

    fn u32(&mut self) -> Result<u32, ServiceError> {
        Ok(u32::from_be_bytes(
            self.take(4)?
                .try_into()
                .map_err(|_| ServiceError::Invalid)?,
        ))
    }

    fn short_string(&mut self) -> Result<String, ServiceError> {
        let length = usize::from(self.u8()?);
        Ok(String::from_utf8_lossy(self.take(length)?).into_owned())
    }

    fn long_string(&mut self) -> Result<Vec<u8>, ServiceError> {
        let length = usize::try_from(self.u32()?).map_err(|_| ServiceError::TooLarge)?;
        Ok(self.take(length)?.to_vec())
    }

    fn table(&mut self) -> Result<Vec<(String, String)>, ServiceError> {
        let length = usize::try_from(self.u32()?).map_err(|_| ServiceError::TooLarge)?;
        let end = self
            .position
            .checked_add(length)
            .ok_or(ServiceError::TooLarge)?;
        if end > self.data.len() {
            return Err(ServiceError::Invalid);
        }
        let mut entries = Vec::new();
        while self.position < end {
            let key = self.short_string()?;
            let kind = self.u8()?;
            let value = match kind {
                b'S' => {
                    let bytes = self.long_string()?;
                    String::from_utf8_lossy(&bytes).into_owned()
                }
                b't' => {
                    let value = self.u8()? != 0;
                    value.to_string()
                }
                b'I' | b'f' => {
                    let _ = self.take(4)?;
                    String::new()
                }
                b'l' | b'd' | b'T' => {
                    let _ = self.take(8)?;
                    String::new()
                }
                b'D' => {
                    let _ = self.take(5)?;
                    String::new()
                }
                b'F' => {
                    let nested = self.u32()?;
                    let nested = usize::try_from(nested).map_err(|_| ServiceError::TooLarge)?;
                    let _ = self.take(nested)?;
                    String::new()
                }
                b'A' | b'x' => {
                    let nested = self.u32()?;
                    let nested = usize::try_from(nested).map_err(|_| ServiceError::TooLarge)?;
                    let _ = self.take(nested)?;
                    String::new()
                }
                b'V' => String::new(),
                _ => return Err(ServiceError::Invalid),
            };
            entries.push((key, value));
        }
        Ok(entries)
    }
}

fn probe_kafka<S: Read + Write>(stream: &mut S) -> Result<ServiceDetails, ServiceError> {
    let client_id = b"sk3w3r";
    let mut request = Vec::with_capacity(17);
    request.extend_from_slice(&18_i16.to_be_bytes());
    request.extend_from_slice(&0_i16.to_be_bytes());
    request.extend_from_slice(&1_i32.to_be_bytes());
    request.extend_from_slice(
        &i16::try_from(client_id.len())
            .map_err(|_| ServiceError::TooLarge)?
            .to_be_bytes(),
    );
    request.extend_from_slice(client_id);
    let length = u32::try_from(request.len()).map_err(|_| ServiceError::TooLarge)?;
    stream.write_all(&length.to_be_bytes())?;
    stream.write_all(&request)?;
    stream.flush()?;
    let mut length = [0_u8; 4];
    stream.read_exact(&mut length)?;
    let length = usize::try_from(u32::from_be_bytes(length)).map_err(|_| ServiceError::TooLarge)?;
    if !(10..=1_048_576).contains(&length) {
        return Err(ServiceError::Invalid);
    }
    let mut response = vec![0_u8; length];
    stream.read_exact(&mut response)?;
    let mut reader = KafkaReader::new(&response);
    let correlation_id = reader.i32()?;
    let error_code = reader.i16()?;
    let count = reader.i32()?;
    if !(0..=10_000).contains(&count) {
        return Err(ServiceError::Invalid);
    }
    let mut api_versions =
        Vec::with_capacity(usize::try_from(count).map_err(|_| ServiceError::Invalid)?);
    for _ in 0..count {
        api_versions.push(KafkaApiVersion {
            api_key: reader.i16()?,
            min_version: reader.i16()?,
            max_version: reader.i16()?,
        });
    }
    Ok(ServiceDetails::Kafka(KafkaOutcome {
        correlation_id,
        error_code,
        api_versions,
    }))
}

struct KafkaReader<'a> {
    data: &'a [u8],
    position: usize,
}

impl<'a> KafkaReader<'a> {
    const fn new(data: &'a [u8]) -> Self {
        Self { data, position: 0 }
    }

    fn take(&mut self, length: usize) -> Result<&'a [u8], ServiceError> {
        let end = self
            .position
            .checked_add(length)
            .ok_or(ServiceError::TooLarge)?;
        let value = self
            .data
            .get(self.position..end)
            .ok_or(ServiceError::Invalid)?;
        self.position = end;
        Ok(value)
    }

    fn i16(&mut self) -> Result<i16, ServiceError> {
        Ok(i16::from_be_bytes(
            self.take(2)?
                .try_into()
                .map_err(|_| ServiceError::Invalid)?,
        ))
    }

    fn i32(&mut self) -> Result<i32, ServiceError> {
        Ok(i32::from_be_bytes(
            self.take(4)?
                .try_into()
                .map_err(|_| ServiceError::Invalid)?,
        ))
    }
}

fn probe_stomp<S: Read + Write>(
    stream: &mut S,
    host: &str,
) -> Result<ServiceDetails, ServiceError> {
    let frame = format!("CONNECT\naccept-version:1.2,1.1,1.0\nhost:{host}\nheart-beat:0,0\n\n\0");
    stream.write_all(frame.as_bytes())?;
    stream.flush()?;
    let response = read_until_nul(stream, 16_384)?;
    let text = String::from_utf8_lossy(&response);
    let mut lines = text.split('\n');
    let command = lines.next().unwrap_or_default().trim_end_matches('\r');
    let mut headers = Vec::new();
    for line in lines {
        let line = line.trim_end_matches('\r');
        if line.is_empty() {
            break;
        }
        if let Some((key, value)) = line.split_once(':') {
            headers.push((key.to_ascii_lowercase(), value.to_owned()));
        }
    }
    let header = |name: &str| {
        headers
            .iter()
            .find(|(key, _value)| key == name)
            .map(|(_key, value)| value.clone())
    };
    match command {
        "CONNECTED" => Ok(ServiceDetails::Stomp(StompOutcome {
            version: header("version"),
            session: header("session"),
            server: header("server"),
            heart_beat: header("heart-beat"),
            error_message: None,
        })),
        "ERROR" => Ok(ServiceDetails::Stomp(StompOutcome {
            version: None,
            session: None,
            server: header("server"),
            heart_beat: None,
            error_message: header("message"),
        })),
        _ => Err(ServiceError::Invalid),
    }
}

fn read_until_nul<S: Read>(stream: &mut S, limit: usize) -> Result<Vec<u8>, ServiceError> {
    let mut output = Vec::new();
    let mut byte = [0_u8; 1];
    for _ in 0..limit {
        stream.read_exact(&mut byte)?;
        if byte[0] == 0 {
            return Ok(output);
        }
        output.push(byte[0]);
    }
    Err(ServiceError::TooLarge)
}

fn probe_nats<S: Read + Write>(stream: &mut S, tls: bool) -> Result<ServiceDetails, ServiceError> {
    let line = read_nats_line(stream, 8_192)?;
    let info = parse_nats_info(&line)?;
    probe_nats_session(stream, tls, info)
}

fn probe_nats_session<S: Read + Write>(
    stream: &mut S,
    tls: bool,
    info: NatsInfo,
) -> Result<ServiceDetails, ServiceError> {
    let mut authenticated = false;
    if !info.tls_required || tls {
        let connect = format!(
            "CONNECT {{\"verbose\":false,\"pedantic\":false,\"tls_required\":{},\"name\":\"sk3w3r\",\"lang\":\"rust\",\"version\":\"{}\",\"protocol\":1}}\r\nPING\r\n",
            tls,
            env!("CARGO_PKG_VERSION")
        );
        stream.write_all(connect.as_bytes())?;
        stream.flush()?;
        for _ in 0..8 {
            let response = read_nats_line(stream, 4_096)?;
            if response == "PONG" {
                authenticated = true;
                break;
            }
            if response.starts_with("-ERR") {
                break;
            }
        }
    }
    Ok(ServiceDetails::Nats(NatsOutcome {
        info,
        authenticated,
    }))
}

fn read_nats_line<S: Read>(stream: &mut S, limit: usize) -> Result<String, ServiceError> {
    let mut output = Vec::new();
    let mut byte = [0_u8; 1];
    for _ in 0..limit {
        stream.read_exact(&mut byte)?;
        output.push(byte[0]);
        if byte[0] == b'\n' {
            let text = String::from_utf8_lossy(&output)
                .trim_end_matches('\n')
                .trim_end_matches('\r')
                .to_owned();
            return Ok(text);
        }
    }
    Err(ServiceError::TooLarge)
}

fn parse_nats_info(line: &str) -> Result<NatsInfo, ServiceError> {
    let payload = line.strip_prefix("INFO ").ok_or(ServiceError::Invalid)?;
    let value =
        crate::imports::json::parse(payload.as_bytes()).map_err(|_| ServiceError::Invalid)?;
    let string = |key: &str| {
        value
            .get(key)
            .and_then(crate::imports::json::JsonValue::as_str)
            .map(str::to_owned)
    };
    let number = |key: &str| {
        value
            .get(key)
            .and_then(crate::imports::json::JsonValue::as_u64)
    };
    let boolean = |key: &str| {
        value
            .get(key)
            .and_then(crate::imports::json::JsonValue::as_bool)
            .unwrap_or(false)
    };
    Ok(NatsInfo {
        server_id: string("server_id"),
        server_name: string("server_name"),
        version: string("version"),
        proto: number("proto"),
        auth_required: boolean("auth_required"),
        tls_required: boolean("tls_required"),
        tls_available: boolean("tls_available"),
        jetstream: boolean("jetstream"),
        max_payload: number("max_payload"),
    })
}

fn probe_stomp_tls(
    target: &Target,
    address: std::net::SocketAddr,
    proxy: Option<&ProxyConfig>,
    deadline: Deadline,
    trust_store: &TrustStore,
    _entropy: &mut Entropy,
) -> Result<ServiceDetails, ServiceError> {
    let host = target.host();
    let mut stream = connect_service(address, proxy, deadline)?;
    match tls13_session_alpn_with_client_auth(&mut stream, host, trust_store, &[], None) {
        Ok(mut session) => probe_stomp(&mut session, host),
        Err(HttpsError::Tls12Required | HttpsError::Alert(2, 70)) => {
            let mut fallback = connect_service(address, proxy, deadline)?;
            let mut session =
                tls12_session_alpn_with_client_auth(&mut fallback, host, trust_store, &[], None)?;
            probe_stomp(&mut session, host)
        }
        Err(error) => Err(ServiceError::Tls(error)),
    }
}

fn probe_nats_tls(
    target: &Target,
    address: std::net::SocketAddr,
    proxy: Option<&ProxyConfig>,
    deadline: Deadline,
    trust_store: &TrustStore,
    _entropy: &mut Entropy,
) -> Result<ServiceDetails, ServiceError> {
    let host = target.host();
    let mut stream = connect_service(address, proxy, deadline)?;
    let info_line = read_nats_line(&mut stream, 8_192)?;
    let info = parse_nats_info(&info_line)?;
    match tls13_session_alpn_with_client_auth(&mut stream, host, trust_store, &[], None) {
        Ok(mut session) => probe_nats_session(&mut session, true, info),
        Err(HttpsError::Tls12Required | HttpsError::Alert(2, 70)) => {
            let mut fallback = connect_service(address, proxy, deadline)?;
            let line = read_nats_line(&mut fallback, 8_192)?;
            let info = parse_nats_info(&line)?;
            let mut session =
                tls12_session_alpn_with_client_auth(&mut fallback, host, trust_store, &[], None)?;
            probe_nats_session(&mut session, true, info)
        }
        Err(error) => Err(ServiceError::Tls(error)),
    }
}

fn probe_mqtt<S: Read + Write>(
    stream: &mut S,
    entropy: &mut Entropy,
) -> Result<ServiceDetails, ServiceError> {
    let random: [u8; 8] = entropy.random_array().map_err(|_| ServiceError::Entropy)?;
    let mut client_id = String::from("sk3w3r-");
    let mut hex = [0_u8; 16];
    let written = encode_hex_into(&random, &mut hex).map_err(|_| ServiceError::Invalid)?;
    client_id.push_str(
        std::str::from_utf8(hex.get(..written).ok_or(ServiceError::Invalid)?)
            .map_err(|_| ServiceError::Invalid)?,
    );
    let client_bytes = client_id.as_bytes();
    let client_length = u16::try_from(client_bytes.len()).map_err(|_| ServiceError::TooLarge)?;
    let mut body = Vec::with_capacity(16_usize.saturating_add(client_bytes.len()));
    body.extend_from_slice(&7_u16.to_be_bytes());
    body.extend_from_slice(b"MQTT");
    body.push(MQTT_PROTOCOL_LEVEL);
    body.push(0x02);
    body.extend_from_slice(&60_u16.to_be_bytes());
    body.extend_from_slice(&client_length.to_be_bytes());
    body.extend_from_slice(client_bytes);
    let mut packet = vec![MQTT_CONNECT];
    write_varint(body.len(), &mut packet)?;
    packet.extend_from_slice(&body);
    stream.write_all(&packet)?;
    stream.flush()?;

    let mut fixed = [0_u8; 1];
    stream.read_exact(&mut fixed)?;
    if fixed[0] != MQTT_CONNACK {
        return Err(ServiceError::Invalid);
    }
    let remaining = read_varint(stream)?;
    if !(2..=MAX_RESPONSE_BYTES).contains(&remaining) {
        return Err(ServiceError::Invalid);
    }
    let mut response = vec![0_u8; remaining];
    stream.read_exact(&mut response)?;
    let ack_flags = *response.first().ok_or(ServiceError::Invalid)?;
    let return_code = *response.get(1).ok_or(ServiceError::Invalid)?;
    Ok(ServiceDetails::Mqtt(MqttOutcome {
        protocol_level: MQTT_PROTOCOL_LEVEL,
        session_present: ack_flags & 0x01 != 0,
        return_code,
    }))
}

fn write_varint(mut value: usize, output: &mut Vec<u8>) -> Result<(), ServiceError> {
    if value > 268_435_455 {
        return Err(ServiceError::TooLarge);
    }
    loop {
        let mut byte = u8::try_from(value % 128).map_err(|_| ServiceError::TooLarge)?;
        value /= 128;
        if value > 0 {
            byte |= 0x80;
        }
        output.push(byte);
        if value == 0 {
            return Ok(());
        }
    }
}

fn read_varint<S: Read>(stream: &mut S) -> Result<usize, ServiceError> {
    let mut value = 0_usize;
    let mut multiplier = 1_usize;
    for _ in 0..MAX_REMAINING_LENGTH_BYTES {
        let mut byte = [0_u8; 1];
        stream.read_exact(&mut byte)?;
        value = value
            .checked_add(usize::from(byte[0] & 0x7f).saturating_mul(multiplier))
            .ok_or(ServiceError::TooLarge)?;
        if byte[0] & 0x80 == 0 {
            return Ok(value);
        }
        multiplier = multiplier.checked_mul(128).ok_or(ServiceError::TooLarge)?;
    }
    Err(ServiceError::TooLarge)
}

impl From<io::Error> for ServiceError {
    #[inline]
    fn from(error: io::Error) -> Self {
        match error.kind() {
            io::ErrorKind::UnexpectedEof => Self::Invalid,
            _ => Self::Net(NetError::Io(error)),
        }
    }
}

impl From<ServiceError> for io::Error {
    #[inline]
    fn from(error: ServiceError) -> Self {
        Self::other(error)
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

    use super::{ServiceDetails, ServiceError, ServiceKind, probe_service_target};
    use crate::endpoint::Target;
    use std::io::{Read, Write};
    use std::net::TcpListener;
    use std::thread;
    use std::time::Duration;

    fn probe(port: u16) -> Result<super::ServiceProbeResult, ServiceError> {
        probe_with(port, ServiceKind::Mqtt)
    }

    fn probe_with(port: u16, kind: ServiceKind) -> Result<super::ServiceProbeResult, ServiceError> {
        let target = Target::parse(&format!("127.0.0.1:{port}")).expect("target");
        probe_service_target(&target, None, true, Duration::from_secs(2), None, kind)
    }

    fn serve_once(exchange: impl FnOnce(std::net::TcpStream) + Send + 'static) -> u16 {
        let listener = TcpListener::bind("127.0.0.1:0").expect("listener");
        let port = listener.local_addr().expect("address").port();
        thread::spawn(move || {
            let (stream, _) = listener.accept().expect("accept");
            exchange(stream);
        });
        port
    }

    #[test]
    fn mqtt_connack_is_parsed() {
        let listener = TcpListener::bind("127.0.0.1:0").expect("listener");
        let port = listener.local_addr().expect("address").port();
        let server = thread::spawn(move || {
            let (mut stream, _) = listener.accept().expect("accept");
            let mut kind = [0_u8; 1];
            stream.read_exact(&mut kind).expect("kind");
            assert_eq!(kind[0], 0x10);
            let mut length = 0_usize;
            let mut multiplier = 1_usize;
            loop {
                let mut byte = [0_u8; 1];
                stream.read_exact(&mut byte).expect("remaining");
                length = length
                    .checked_add(usize::from(byte[0] & 0x7f).saturating_mul(multiplier))
                    .expect("length");
                if byte[0] & 0x80 == 0 {
                    break;
                }
                multiplier = multiplier.checked_mul(128).expect("multiplier");
            }
            let mut body = vec![0_u8; length];
            stream.read_exact(&mut body).expect("body");
            assert_eq!(body.get(2..6), Some(b"MQTT".as_slice()));
            stream
                .write_all(&[0x20, 0x02, 0x01, 0x00])
                .expect("connack");
        });
        let result = probe(port).expect("probe");
        server.join().expect("server");
        assert_eq!(result.outcome().service(), "mqtt");
        assert_eq!(result.outcome().code(), Some(0));
        let ServiceDetails::Mqtt(mqtt) = result.outcome().details() else {
            panic!("mqtt details");
        };
        assert_eq!(mqtt.protocol_level(), 4);
        assert!(mqtt.session_present());
    }

    #[test]
    fn mqtt_rejected_connack_is_reported() {
        let listener = TcpListener::bind("127.0.0.1:0").expect("listener");
        let port = listener.local_addr().expect("address").port();
        let server = thread::spawn(move || {
            let (mut stream, _) = listener.accept().expect("accept");
            let mut packet = [0_u8; 128];
            let read = stream.read(&mut packet).expect("read");
            assert!(read > 0);
            stream
                .write_all(&[0x20, 0x02, 0x00, 0x05])
                .expect("connack");
        });
        let result = probe(port).expect("probe");
        server.join().expect("server");
        assert_eq!(result.outcome().code(), Some(5));
        assert!(!result.outcome().accepted());
    }

    #[test]
    fn amqp_connection_start_is_parsed() {
        let port = serve_once(|mut stream| {
            let mut header = [0_u8; 8];
            stream.read_exact(&mut header).expect("header");
            assert_eq!(&header, b"AMQP\x00\x00\x09\x01");
            let mut table = Vec::new();
            for (key, value) in [("product", "RabbitMQ"), ("version", "3.13.0")] {
                table.push(u8::try_from(key.len()).expect("key"));
                table.extend_from_slice(key.as_bytes());
                table.push(b'S');
                table.extend_from_slice(&u32::try_from(value.len()).expect("value").to_be_bytes());
                table.extend_from_slice(value.as_bytes());
            }
            let mut payload = Vec::new();
            payload.extend_from_slice(&10_u16.to_be_bytes());
            payload.extend_from_slice(&10_u16.to_be_bytes());
            payload.extend_from_slice(&[0, 9]);
            payload.extend_from_slice(
                &u32::try_from(table.len())
                    .expect("table length")
                    .to_be_bytes(),
            );
            payload.extend_from_slice(&table);
            payload.extend_from_slice(&u32::try_from(5).expect("len").to_be_bytes());
            payload.extend_from_slice(b"PLAIN");
            payload.extend_from_slice(&u32::try_from(5).expect("len").to_be_bytes());
            payload.extend_from_slice(b"en_US");
            let mut frame = vec![1, 0, 0];
            frame.extend_from_slice(
                &u32::try_from(payload.len())
                    .expect("payload length")
                    .to_be_bytes(),
            );
            frame.extend_from_slice(&payload);
            frame.push(0xce);
            stream.write_all(&frame).expect("frame");
        });
        let result = probe_with(port, ServiceKind::Amqp).expect("probe");
        assert_eq!(result.outcome().service(), "amqp");
        let ServiceDetails::Amqp(amqp) = result.outcome().details() else {
            panic!("amqp details");
        };
        assert_eq!(amqp.product(), Some("RabbitMQ"));
        assert_eq!(amqp.version(), Some("3.13.0"));
        assert_eq!(amqp.mechanisms(), ["PLAIN"]);
        assert!(result.outcome().accepted());
    }

    #[test]
    fn kafka_api_versions_is_parsed() {
        let port = serve_once(|mut stream| {
            let mut length = [0_u8; 4];
            stream.read_exact(&mut length).expect("length");
            let length = usize::try_from(u32::from_be_bytes(length)).expect("length");
            let mut request = vec![0_u8; length];
            stream.read_exact(&mut request).expect("request");
            assert_eq!(&request[..2], &18_i16.to_be_bytes());
            let mut body = Vec::new();
            body.extend_from_slice(&1_i32.to_be_bytes());
            body.extend_from_slice(&0_i16.to_be_bytes());
            body.extend_from_slice(&2_i32.to_be_bytes());
            body.extend_from_slice(&18_i16.to_be_bytes());
            body.extend_from_slice(&0_i16.to_be_bytes());
            body.extend_from_slice(&3_i16.to_be_bytes());
            body.extend_from_slice(&0_i16.to_be_bytes());
            body.extend_from_slice(&0_i16.to_be_bytes());
            body.extend_from_slice(&9_i16.to_be_bytes());
            stream
                .write_all(&u32::try_from(body.len()).expect("len").to_be_bytes())
                .expect("length");
            stream.write_all(&body).expect("body");
        });
        let result = probe_with(port, ServiceKind::Kafka).expect("probe");
        let ServiceDetails::Kafka(kafka) = result.outcome().details() else {
            panic!("kafka details");
        };
        assert_eq!(kafka.correlation_id(), 1);
        assert_eq!(kafka.error_code(), 0);
        assert_eq!(kafka.api_versions().len(), 2);
        assert!(kafka.has_api_versions());
    }

    #[test]
    fn nats_info_and_pong_are_parsed() {
        let port = serve_once(|mut stream| {
            stream
                .write_all(b"INFO {\"server_id\":\"id\",\"server_name\":\"n\",\"version\":\"2.10.0\",\"proto\":1,\"auth_required\":false,\"tls_required\":false,\"tls_available\":false,\"jetstream\":true}\r\n")
                .expect("info");
            let mut data = [0_u8; 512];
            let read = stream.read(&mut data).expect("connect");
            assert!(data[..read].starts_with(b"CONNECT "));
            stream.write_all(b"PONG\r\n").expect("pong");
        });
        let result = probe_with(port, ServiceKind::Nats).expect("probe");
        let ServiceDetails::Nats(nats) = result.outcome().details() else {
            panic!("nats details");
        };
        assert_eq!(nats.info().server_name(), Some("n"));
        assert_eq!(nats.info().version(), Some("2.10.0"));
        assert!(nats.info().jetstream());
        assert!(nats.authenticated());
    }

    #[test]
    fn stomp_connected_frame_is_parsed() {
        let port = serve_once(|mut stream| {
            let request = super::read_until_nul(&mut stream, 4_096).expect("connect");
            assert!(request.starts_with(b"CONNECT\n"));
            stream
                .write_all(b"CONNECTED\nversion:1.2\nsession:s1\nserver:test\nheart-beat:0,0\n\n\0")
                .expect("connected");
        });
        let result = probe_with(port, ServiceKind::Stomp).expect("probe");
        let ServiceDetails::Stomp(stomp) = result.outcome().details() else {
            panic!("stomp details");
        };
        assert_eq!(stomp.version(), Some("1.2"));
        assert_eq!(stomp.session(), Some("s1"));
        assert_eq!(stomp.server(), Some("test"));
        assert!(result.outcome().accepted());
    }

    #[test]
    fn mqtt_rejects_truncated_connack() {
        let listener = TcpListener::bind("127.0.0.1:0").expect("listener");
        let port = listener.local_addr().expect("address").port();
        let server = thread::spawn(move || {
            let (mut stream, _) = listener.accept().expect("accept");
            let mut packet = [0_u8; 128];
            let _ = stream.read(&mut packet).expect("read");
            stream.write_all(&[0x20, 0x02, 0x00]).expect("connack");
        });
        let result = probe(port);
        server.join().expect("server");
        assert!(matches!(result, Err(ServiceError::Invalid)));
    }
}
