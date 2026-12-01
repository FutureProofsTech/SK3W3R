//! Service port and banner fingerprint registry.

use crate::endpoint::Protocol;

/// One service fingerprint entry.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
#[non_exhaustive]
pub struct ServiceFingerprint {
    port: u16,
    protocol: Protocol,
    service: &'static str,
    banner_prefix: Option<&'static [u8]>,
}

impl ServiceFingerprint {
    /// Returns the default service port.
    #[inline]
    #[must_use]
    pub const fn port(&self) -> u16 {
        self.port
    }

    /// Returns the scanner protocol selected for this service.
    #[inline]
    #[must_use]
    pub const fn protocol(&self) -> Protocol {
        self.protocol
    }

    /// Returns the stable service label.
    #[inline]
    #[must_use]
    pub const fn service(&self) -> &'static str {
        self.service
    }

    /// Returns a banner prefix when the service has a textual greeting.
    #[inline]
    #[must_use]
    pub const fn banner_prefix(&self) -> Option<&'static [u8]> {
        self.banner_prefix
    }
}

const fn entry(
    port: u16,
    protocol: Protocol,
    service: &'static str,
    banner_prefix: Option<&'static [u8]>,
) -> ServiceFingerprint {
    ServiceFingerprint {
        port,
        protocol,
        service,
        banner_prefix,
    }
}

/// Known service fingerprints, ordered by port.
pub const SERVICE_FINGERPRINTS: &[ServiceFingerprint] = &[
    entry(22, Protocol::Ssh, "ssh", Some(b"SSH-")),
    entry(25, Protocol::Smtp, "smtp", Some(b"220 ")),
    entry(110, Protocol::Pop3, "pop3", Some(b"+OK")),
    entry(143, Protocol::Imap, "imap", Some(b"* OK")),
    entry(443, Protocol::Tls, "https", None),
    entry(465, Protocol::Smtps, "smtps", None),
    entry(587, Protocol::Smtp, "smtp-submission", Some(b"220 ")),
    entry(636, Protocol::Ldaps, "ldaps", None),
    entry(853, Protocol::Dot, "dot", None),
    entry(990, Protocol::Ftps, "ftps", Some(b"220 ")),
    entry(993, Protocol::Imaps, "imaps", None),
    entry(995, Protocol::Pop3s, "pop3s", None),
    entry(1883, Protocol::Mqtt, "mqtt", None),
    entry(3306, Protocol::Mysql, "mysql", None),
    entry(4222, Protocol::Nats, "nats", Some(b"INFO ")),
    entry(5672, Protocol::Amqp, "amqp", Some(b"AMQP")),
    entry(5671, Protocol::Amqps, "amqps", Some(b"AMQP")),
    entry(61613, Protocol::Stomp, "stomp", Some(b"CONNECTED")),
    entry(61614, Protocol::Stomps, "stomps", None),
    entry(8883, Protocol::Mqtts, "mqtts", None),
    entry(9092, Protocol::Kafka, "kafka", None),
    entry(9093, Protocol::Kafkas, "kafkas", None),
];

/// Returns the fingerprint registered for a default port.
#[inline]
#[allow(clippy::indexing_slicing)] // Bounded by the const slice length.
#[must_use]
pub const fn for_port(port: u16) -> Option<&'static ServiceFingerprint> {
    let mut index = 0_usize;
    while index < SERVICE_FINGERPRINTS.len() {
        let candidate = &SERVICE_FINGERPRINTS[index];
        if candidate.port == port {
            return Some(candidate);
        }
        index = index.saturating_add(1);
    }
    None
}

/// Returns the scanner protocol registered for a default port.
#[inline]
#[must_use]
pub const fn protocol_for_port(port: u16) -> Option<Protocol> {
    match for_port(port) {
        Some(fingerprint) => Some(fingerprint.protocol),
        None => None,
    }
}

/// Matches a textual service greeting against the registry.
#[inline]
#[must_use]
pub fn detect_banner(banner: &[u8]) -> Option<&'static ServiceFingerprint> {
    SERVICE_FINGERPRINTS.iter().find(|fingerprint| {
        fingerprint
            .banner_prefix
            .is_some_and(|prefix| banner.starts_with(prefix))
    })
}

#[cfg(test)]
mod tests {
    #![allow(
        clippy::arithmetic_side_effects,
        clippy::expect_used,
        clippy::indexing_slicing,
        clippy::panic
    )]

    use super::{detect_banner, protocol_for_port};
    use crate::endpoint::Protocol;

    #[test]
    fn ports_map_to_service_protocols() {
        assert_eq!(protocol_for_port(1883), Some(Protocol::Mqtt));
        assert_eq!(protocol_for_port(8883), Some(Protocol::Mqtts));
        assert_eq!(protocol_for_port(5672), Some(Protocol::Amqp));
        assert_eq!(protocol_for_port(9092), Some(Protocol::Kafka));
        assert_eq!(protocol_for_port(4222), Some(Protocol::Nats));
        assert_eq!(protocol_for_port(61613), Some(Protocol::Stomp));
        assert_eq!(protocol_for_port(61614), Some(Protocol::Stomps));
        assert_eq!(protocol_for_port(1), None);
    }

    #[test]
    fn banners_match_service_prefixes() {
        assert_eq!(
            detect_banner(b"INFO {\"server_id\":\"x\"}\r\n")
                .map(super::ServiceFingerprint::service),
            Some("nats")
        );
        assert_eq!(
            detect_banner(b"CONNECTED\nversion:1.2\n").map(super::ServiceFingerprint::service),
            Some("stomp")
        );
        assert_eq!(
            detect_banner(b"AMQP\x00\x00\x09\x01").map(super::ServiceFingerprint::service),
            Some("amqp")
        );
        assert_eq!(
            detect_banner(b"SSH-2.0-OpenSSH_9.8").map(super::ServiceFingerprint::service),
            Some("ssh")
        );
        assert_eq!(detect_banner(b"garbage"), None);
    }
}
