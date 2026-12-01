//! `WireGuard` configuration reports.

use std::fmt::Write as _;
use std::path::{Path, PathBuf};

use crate::report::json::{JsonValue, render as render_json};
use crate::sanitize::strip_terminal_controls;
use crate::wireguard::{WireGuardConfig, WireGuardFinding};

/// One `WireGuard` file and its audit.
#[derive(Debug)]
#[non_exhaustive]
pub struct WireGuardFileResult {
    path: PathBuf,
    config: WireGuardConfig,
}

impl WireGuardFileResult {
    /// Creates a `WireGuard` result.
    #[inline]
    #[must_use]
    pub const fn new(path: PathBuf, config: WireGuardConfig) -> Self {
        Self { path, config }
    }

    /// Returns the source path.
    #[inline]
    #[must_use]
    pub fn path(&self) -> &Path {
        &self.path
    }

    /// Returns the parsed configuration.
    #[inline]
    #[must_use]
    pub const fn config(&self) -> &WireGuardConfig {
        &self.config
    }
}

/// Renders `WireGuard` results as terminal text.
#[inline]
#[must_use]
pub fn render_text(results: &[WireGuardFileResult]) -> String {
    let mut output = String::new();
    for result in results {
        let path = clean(&result.path.display().to_string());
        let config = result.config();
        let _ = writeln!(
            output,
            "{path} interfaces={} peers={} warnings={} findings={}",
            usize::from(config.interface().is_some()),
            config.peers().len(),
            config.warnings().len(),
            config.findings().len()
        );
        if let Some(interface) = config.interface() {
            let _ = writeln!(
                output,
                "  interface private_key={} private_key_valid={} listen_port={} addresses={} dns={} mtu={}",
                if interface.private_key_present() {
                    "present"
                } else {
                    "absent"
                },
                if interface.private_key_valid() {
                    "yes"
                } else {
                    "no"
                },
                interface
                    .listen_port()
                    .map_or_else(|| "-".to_owned(), |port| port.to_string()),
                clean(&interface.addresses().join(",")),
                clean(&interface.dns().join(",")),
                interface
                    .mtu()
                    .map_or_else(|| "-".to_owned(), |mtu| mtu.to_string())
            );
        }
        for (index, peer) in config.peers().iter().enumerate() {
            let _ = writeln!(
                output,
                "  peer index={} public_key={} public_key_valid={} preshared_key={} endpoint={} allowed_ips={} keepalive={}",
                index.saturating_add(1),
                clean(peer.public_key().unwrap_or("-")),
                if peer.public_key_valid() { "yes" } else { "no" },
                if peer.preshared_key_present() {
                    "present"
                } else {
                    "absent"
                },
                clean(peer.endpoint().unwrap_or("-")),
                clean(&peer.allowed_ips().join(",")),
                peer.persistent_keepalive()
                    .map_or_else(|| "-".to_owned(), |value| value.to_string())
            );
        }
        for warning in config.warnings() {
            let _ = writeln!(output, "  warning: {}", clean(warning));
        }
        for finding in config.findings() {
            let _ = writeln!(
                output,
                "    [{}] {}: {}",
                finding.severity().as_str(),
                finding.code(),
                clean(finding.detail())
            );
        }
    }
    output
}

/// Renders `WireGuard` results as JSON.
#[inline]
#[must_use]
#[allow(clippy::too_many_lines)] // One complete `WireGuard` JSON projection.
pub fn render_json_report(results: &[WireGuardFileResult]) -> String {
    let entries = results
        .iter()
        .map(|result| {
            let config = result.config();
            let interface = config.interface().map_or(JsonValue::Null, |interface| {
                JsonValue::Object(vec![
                    (
                        "private_key_present".to_owned(),
                        JsonValue::Bool(interface.private_key_present()),
                    ),
                    (
                        "private_key_valid".to_owned(),
                        JsonValue::Bool(interface.private_key_valid()),
                    ),
                    (
                        "listen_port".to_owned(),
                        interface
                            .listen_port()
                            .map_or(JsonValue::Null, |port| JsonValue::Number(u64::from(port))),
                    ),
                    (
                        "addresses".to_owned(),
                        JsonValue::Array(
                            interface
                                .addresses()
                                .iter()
                                .map(|value| string(value))
                                .collect(),
                        ),
                    ),
                    (
                        "dns".to_owned(),
                        JsonValue::Array(
                            interface.dns().iter().map(|value| string(value)).collect(),
                        ),
                    ),
                    (
                        "mtu".to_owned(),
                        interface
                            .mtu()
                            .map_or(JsonValue::Null, |mtu| JsonValue::Number(u64::from(mtu))),
                    ),
                ])
            });
            JsonValue::Object(vec![
                (
                    "path".to_owned(),
                    string(&result.path.display().to_string()),
                ),
                ("interface".to_owned(), interface),
                (
                    "peers".to_owned(),
                    JsonValue::Array(
                        config
                            .peers()
                            .iter()
                            .map(|peer| {
                                JsonValue::Object(vec![
                                    (
                                        "public_key".to_owned(),
                                        string(peer.public_key().unwrap_or("-")),
                                    ),
                                    (
                                        "public_key_valid".to_owned(),
                                        JsonValue::Bool(peer.public_key_valid()),
                                    ),
                                    (
                                        "preshared_key_present".to_owned(),
                                        JsonValue::Bool(peer.preshared_key_present()),
                                    ),
                                    (
                                        "preshared_key_valid".to_owned(),
                                        JsonValue::Bool(peer.preshared_key_valid()),
                                    ),
                                    (
                                        "endpoint".to_owned(),
                                        string(peer.endpoint().unwrap_or("-")),
                                    ),
                                    (
                                        "allowed_ips".to_owned(),
                                        JsonValue::Array(
                                            peer.allowed_ips()
                                                .iter()
                                                .map(|value| string(value))
                                                .collect(),
                                        ),
                                    ),
                                    (
                                        "persistent_keepalive".to_owned(),
                                        peer.persistent_keepalive()
                                            .map_or(JsonValue::Null, |value| {
                                                JsonValue::Number(u64::from(value))
                                            }),
                                    ),
                                ])
                            })
                            .collect(),
                    ),
                ),
                (
                    "warnings".to_owned(),
                    JsonValue::Array(
                        config
                            .warnings()
                            .iter()
                            .map(|warning| string(warning))
                            .collect(),
                    ),
                ),
                (
                    "findings".to_owned(),
                    JsonValue::Array(config.findings().iter().map(finding_json).collect()),
                ),
            ])
        })
        .collect();

    render_json(&JsonValue::Array(entries))
}

fn finding_json(finding: &WireGuardFinding) -> JsonValue {
    JsonValue::Object(vec![
        ("code".to_owned(), string(finding.code())),
        ("severity".to_owned(), string(finding.severity().as_str())),
        ("title".to_owned(), string(finding.title())),
        ("detail".to_owned(), string(finding.detail())),
    ])
}

fn clean(value: &str) -> String {
    strip_terminal_controls(value)
}

fn string(value: &str) -> JsonValue {
    JsonValue::String(value.to_owned())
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

    use super::{WireGuardFileResult, render_json_report, render_text};
    use crate::wireguard::audit_wireguard_config;

    #[test]
    fn renders_wireguard_results() {
        let config = audit_wireguard_config(
            b"[Interface]\nPrivateKey = AAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAA=\n[Peer]\nPublicKey = AAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAA=\nEndpoint = vpn.test:51820\n",
        )
        .expect("config");
        let results = vec![WireGuardFileResult::new("wg0.conf".into(), config)];
        let text = render_text(&results);
        assert!(text.starts_with("wg0.conf interfaces=1 peers=1"));
        assert!(text.contains("private_key=present"));
        assert!(text.contains("endpoint=vpn.test:51820"));
        let json = render_json_report(&results);
        assert!(json.starts_with("[{\"path\":\"wg0.conf\""));
        assert!(json.contains("\"public_key_valid\":true"));
    }
}
