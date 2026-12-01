//! `WireGuard` configuration inventory.
//!
//! Private and preshared key values are never retained or reported. Only
//! presence and 32-byte validity are recorded.

use sk3w3r_core::encoding::base64;

use crate::risk::Severity;

/// Maximum `WireGuard` file size accepted by the CLI.
pub const MAX_WIREGUARD_FILE_BYTES: u64 = 4 * 1024 * 1024;
/// Maximum peers retained.
pub const MAX_WIREGUARD_PEERS: usize = 4_096;
/// Maximum addresses or `AllowedIPs` retained per section.
pub const MAX_WIREGUARD_LIST: usize = 256;

/// `WireGuard` audit failure.
#[derive(Debug)]
#[non_exhaustive]
pub enum WireGuardError {
    /// A retention cap was exceeded.
    LimitExceeded(&'static str),
}

impl std::fmt::Display for WireGuardError {
    #[inline]
    fn fmt(&self, formatter: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        match self {
            Self::LimitExceeded(what) => write!(formatter, "{what} limit exceeded"),
        }
    }
}

impl std::error::Error for WireGuardError {}

/// One `WireGuard` finding.
#[derive(Debug, Clone, PartialEq, Eq)]
#[non_exhaustive]
pub struct WireGuardFinding {
    code: &'static str,
    title: &'static str,
    severity: Severity,
    detail: String,
}

impl WireGuardFinding {
    /// Returns the stable finding code.
    #[inline]
    #[must_use]
    pub const fn code(&self) -> &'static str {
        self.code
    }

    /// Returns the short title.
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

    /// Returns the finding detail.
    #[inline]
    #[must_use]
    pub fn detail(&self) -> &str {
        &self.detail
    }
}

/// Parsed `[Interface]` section.
#[derive(Debug)]
#[non_exhaustive]
pub struct WireGuardInterface {
    private_key_present: bool,
    private_key_valid: bool,
    listen_port: Option<u16>,
    addresses: Vec<String>,
    dns: Vec<String>,
    mtu: Option<u16>,
}

impl WireGuardInterface {
    /// Returns `true` when a private key is present.
    #[inline]
    #[must_use]
    pub const fn private_key_present(&self) -> bool {
        self.private_key_present
    }

    /// Returns `true` when the private key has the required 32-byte length.
    #[inline]
    #[must_use]
    pub const fn private_key_valid(&self) -> bool {
        self.private_key_valid
    }

    /// Returns the listen port.
    #[inline]
    #[must_use]
    pub const fn listen_port(&self) -> Option<u16> {
        self.listen_port
    }

    /// Returns interface addresses.
    #[inline]
    #[must_use]
    pub fn addresses(&self) -> &[String] {
        &self.addresses
    }

    /// Returns DNS servers.
    #[inline]
    #[must_use]
    pub fn dns(&self) -> &[String] {
        &self.dns
    }

    /// Returns the MTU.
    #[inline]
    #[must_use]
    pub const fn mtu(&self) -> Option<u16> {
        self.mtu
    }
}

/// Parsed `[Peer]` section.
#[derive(Debug)]
#[non_exhaustive]
pub struct WireGuardPeer {
    public_key: Option<String>,
    public_key_valid: bool,
    preshared_key_present: bool,
    preshared_key_valid: bool,
    endpoint: Option<String>,
    allowed_ips: Vec<String>,
    persistent_keepalive: Option<u16>,
}

impl WireGuardPeer {
    /// Returns the peer public key.
    #[inline]
    #[must_use]
    pub fn public_key(&self) -> Option<&str> {
        self.public_key.as_deref()
    }

    /// Returns `true` when the public key is present and 32 bytes.
    #[inline]
    #[must_use]
    pub const fn public_key_valid(&self) -> bool {
        self.public_key_valid
    }

    /// Returns `true` when a preshared key is present.
    #[inline]
    #[must_use]
    pub const fn preshared_key_present(&self) -> bool {
        self.preshared_key_present
    }

    /// Returns `true` when the preshared key is 32 bytes.
    #[inline]
    #[must_use]
    pub const fn preshared_key_valid(&self) -> bool {
        self.preshared_key_valid
    }

    /// Returns the configured endpoint.
    #[inline]
    #[must_use]
    pub fn endpoint(&self) -> Option<&str> {
        self.endpoint.as_deref()
    }

    /// Returns `AllowedIPs` entries.
    #[inline]
    #[must_use]
    pub fn allowed_ips(&self) -> &[String] {
        &self.allowed_ips
    }

    /// Returns the persistent keepalive interval.
    #[inline]
    #[must_use]
    pub const fn persistent_keepalive(&self) -> Option<u16> {
        self.persistent_keepalive
    }
}

/// Parsed `WireGuard` configuration.
#[derive(Debug)]
#[non_exhaustive]
pub struct WireGuardConfig {
    interface: Option<WireGuardInterface>,
    peers: Vec<WireGuardPeer>,
    warnings: Vec<String>,
    findings: Vec<WireGuardFinding>,
}

impl WireGuardConfig {
    /// Returns the interface section.
    #[inline]
    #[must_use]
    pub const fn interface(&self) -> Option<&WireGuardInterface> {
        self.interface.as_ref()
    }

    /// Returns peer sections.
    #[inline]
    #[must_use]
    pub fn peers(&self) -> &[WireGuardPeer] {
        &self.peers
    }

    /// Returns non-fatal parse warnings.
    #[inline]
    #[must_use]
    pub fn warnings(&self) -> &[String] {
        &self.warnings
    }

    /// Returns configuration findings.
    #[inline]
    #[must_use]
    pub fn findings(&self) -> &[WireGuardFinding] {
        &self.findings
    }
}

/// Parses and audits one `WireGuard` configuration.
///
/// # Errors
///
/// Returns [`WireGuardError`] for a cap violation. Invalid keys and values are
/// represented as findings/warnings, not parser failures.
#[inline]
#[must_use = "the result must be handled"]
#[allow(clippy::too_many_lines)] // One explicit config-section state machine.
pub fn audit_wireguard_config(data: &[u8]) -> Result<WireGuardConfig, WireGuardError> {
    if data.len() > usize::try_from(MAX_WIREGUARD_FILE_BYTES).unwrap_or(usize::MAX) {
        return Err(WireGuardError::LimitExceeded("WireGuard file"));
    }
    let Ok(text) = std::str::from_utf8(data) else {
        return Err(WireGuardError::LimitExceeded("WireGuard text"));
    };
    let mut interface: Option<WireGuardInterface> = None;
    let mut peers: Vec<WireGuardPeer> = Vec::new();
    let mut warnings = Vec::new();
    let mut findings = Vec::new();
    let mut section = Section::None;
    for (index, raw) in text.lines().enumerate() {
        let line = raw.trim();
        if line.is_empty() || line.starts_with('#') || line.starts_with(';') {
            continue;
        }
        if line.starts_with('[') && line.ends_with(']') {
            let name = line
                .get(1..line.len().saturating_sub(1))
                .unwrap_or("")
                .trim()
                .to_ascii_lowercase();
            section = match name.as_str() {
                "interface" => {
                    if interface.is_some() {
                        warnings.push(format!(
                            "line {}: repeated [Interface] section",
                            index.checked_add(1).unwrap_or(index)
                        ));
                    }
                    interface = Some(WireGuardInterface {
                        private_key_present: false,
                        private_key_valid: false,
                        listen_port: None,
                        addresses: Vec::new(),
                        dns: Vec::new(),
                        mtu: None,
                    });
                    Section::Interface
                }
                "peer" => {
                    if peers.len() >= MAX_WIREGUARD_PEERS {
                        return Err(WireGuardError::LimitExceeded("WireGuard peer count"));
                    }
                    peers.push(WireGuardPeer {
                        public_key: None,
                        public_key_valid: false,
                        preshared_key_present: false,
                        preshared_key_valid: false,
                        endpoint: None,
                        allowed_ips: Vec::new(),
                        persistent_keepalive: None,
                    });
                    Section::Peer
                }
                _ => {
                    warnings.push(format!(
                        "line {}: unknown section",
                        index.checked_add(1).unwrap_or(index)
                    ));
                    Section::None
                }
            };
            continue;
        }
        let Some((key, value)) = line.split_once('=') else {
            warnings.push(format!(
                "line {}: missing '='",
                index.checked_add(1).unwrap_or(index)
            ));
            continue;
        };
        let key = key.trim().to_ascii_lowercase();
        let value = value.trim();
        match section {
            Section::Interface => {
                if let Some(interface) = interface.as_mut() {
                    match key.as_str() {
                        "privatekey" => {
                            interface.private_key_present = true;
                            interface.private_key_valid = valid_key(value);
                        }
                        "listenport" => interface.listen_port = parse_u16(value),
                        "address" => {
                            push_list(&key, value, &mut interface.addresses, &mut warnings);
                        }
                        "dns" => push_list(&key, value, &mut interface.dns, &mut warnings),
                        "mtu" => interface.mtu = parse_u16(value),
                        _ => {}
                    }
                }
            }
            Section::Peer => {
                if let Some(peer) = peers.last_mut() {
                    match key.as_str() {
                        "publickey" => {
                            peer.public_key = Some(value.to_owned());
                            peer.public_key_valid = valid_key(value);
                        }
                        "presharedkey" => {
                            peer.preshared_key_present = true;
                            peer.preshared_key_valid = valid_key(value);
                        }
                        "endpoint" => peer.endpoint = Some(value.to_owned()),
                        "allowedips" => {
                            push_list(&key, value, &mut peer.allowed_ips, &mut warnings);
                        }
                        "persistentkeepalive" => {
                            peer.persistent_keepalive = parse_u16(value);
                        }
                        _ => {}
                    }
                }
            }
            Section::None => {}
        }
    }

    if let Some(interface) = interface.as_ref() {
        if interface.private_key_present {
            add_finding(
                &mut findings,
                "wireguard_private_key_present",
                "WireGuard private key present",
                Severity::Info,
                "the interface contains a private key; its value is not reported".to_owned(),
            );
            if !interface.private_key_valid {
                add_finding(
                    &mut findings,
                    "wireguard_invalid_private_key",
                    "Invalid WireGuard private key",
                    Severity::High,
                    "the private key is not 32 base64-encoded bytes".to_owned(),
                );
            }
        } else {
            add_finding(
                &mut findings,
                "wireguard_missing_private_key",
                "WireGuard interface has no private key",
                Severity::Medium,
                "the [Interface] section does not define PrivateKey".to_owned(),
            );
        }
    }
    for (index, peer) in peers.iter().enumerate() {
        if peer.public_key.is_none() {
            add_finding(
                &mut findings,
                "wireguard_missing_public_key",
                "WireGuard peer has no public key",
                Severity::High,
                format!("peer {}", index.saturating_add(1)),
            );
        } else if !peer.public_key_valid {
            add_finding(
                &mut findings,
                "wireguard_invalid_public_key",
                "Invalid WireGuard public key",
                Severity::High,
                format!("peer {}", index.saturating_add(1)),
            );
        }
        if peer.preshared_key_present {
            add_finding(
                &mut findings,
                "wireguard_preshared_key_present",
                "WireGuard preshared key present",
                Severity::Info,
                "a peer contains a preshared key; its value is not reported".to_owned(),
            );
            if !peer.preshared_key_valid {
                add_finding(
                    &mut findings,
                    "wireguard_invalid_preshared_key",
                    "Invalid WireGuard preshared key",
                    Severity::High,
                    "the preshared key is not 32 base64-encoded bytes".to_owned(),
                );
            }
        }
    }
    if peers.is_empty() {
        add_finding(
            &mut findings,
            "wireguard_no_peers",
            "WireGuard configuration has no peers",
            Severity::Low,
            "the file contains no [Peer] section".to_owned(),
        );
    }

    Ok(WireGuardConfig {
        interface,
        peers,
        warnings,
        findings,
    })
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum Section {
    None,
    Interface,
    Peer,
}

fn valid_key(value: &str) -> bool {
    let mut output = [0_u8; 64];
    base64::decode_into(value.as_bytes(), &mut output).is_ok_and(|length| length == 32)
}

fn parse_u16(value: &str) -> Option<u16> {
    value.parse().ok()
}

fn push_list(key: &str, value: &str, list: &mut Vec<String>, warnings: &mut Vec<String>) {
    if list.len() >= MAX_WIREGUARD_LIST {
        warnings.push(format!("{key} list was truncated"));
        return;
    }
    for entry in value.split(',') {
        let entry = entry.trim();
        if entry.is_empty() {
            continue;
        }
        if list.len() >= MAX_WIREGUARD_LIST {
            warnings.push(format!("{key} list was truncated"));
            return;
        }
        list.push(entry.to_owned());
    }
}

fn add_finding(
    findings: &mut Vec<WireGuardFinding>,
    code: &'static str,
    title: &'static str,
    severity: Severity,
    detail: String,
) {
    if findings.iter().any(|finding| finding.code == code) {
        return;
    }
    findings.push(WireGuardFinding {
        code,
        title,
        severity,
        detail,
    });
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

    use super::audit_wireguard_config;

    const KEY: &str = "AAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAA=";
    const CONFIG: &str = "\
[Interface]
PrivateKey = AAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAA=
ListenPort = 51820
Address = 10.0.0.1/24
DNS = 1.1.1.1

[Peer]
PublicKey = AAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAA=
PresharedKey = AAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAA=
Endpoint = vpn.example.test:51820
AllowedIPs = 10.0.0.0/24, 192.168.0.0/16
PersistentKeepalive = 25
";

    #[test]
    fn inventories_interface_and_peers() {
        let config = audit_wireguard_config(CONFIG.as_bytes()).expect("config");
        let interface = config.interface().expect("interface");
        assert!(interface.private_key_present());
        assert!(interface.private_key_valid());
        assert_eq!(interface.listen_port(), Some(51_820));
        assert_eq!(interface.addresses(), &["10.0.0.1/24"]);
        assert_eq!(config.peers().len(), 1);
        let peer = &config.peers()[0];
        assert_eq!(peer.endpoint(), Some("vpn.example.test:51820"));
        assert_eq!(peer.allowed_ips().len(), 2);
        assert!(peer.public_key_valid());
        assert!(peer.preshared_key_present());
    }

    #[test]
    fn flags_invalid_keys() {
        let config =
            audit_wireguard_config(b"[Interface]\nPrivateKey = bad\n[Peer]\nPublicKey = bad\n")
                .expect("config");
        assert!(
            config
                .findings()
                .iter()
                .any(|finding| finding.code() == "wireguard_invalid_private_key")
        );
        assert!(
            config
                .findings()
                .iter()
                .any(|finding| finding.code() == "wireguard_invalid_public_key")
        );
        assert_eq!(KEY.len(), 44);
    }
}
