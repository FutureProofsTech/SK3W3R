//! Single-target SSH probing over the validated transport.

use std::net::SocketAddr;
use std::time::Duration;

use crate::endpoint::Target;
use crate::net::proxy::{ProxyConfig, ProxyError};
use crate::net::resolve::{ResolveError, resolve_target};
use crate::net::stream::{Deadline, DeadlineStream, NetError};
use crate::ssh::{self, SshError, SshOutcome};

/// Errors raised while connecting to and probing an SSH target.
#[derive(Debug)]
#[non_exhaustive]
pub enum SshTargetError {
    /// Resolution or address policy rejected the target.
    Resolve(ResolveError),
    /// Every connection attempt failed.
    Connect(NetError),
    /// The SSH probe failed after a connection was established.
    Ssh(SshError),
    /// Proxy tunneling failed.
    Proxy(ProxyError),
    /// No addresses remained to attempt.
    AllAddressesFailed,
}

impl std::fmt::Display for SshTargetError {
    #[inline]
    fn fmt(&self, formatter: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        match self {
            Self::Resolve(error) => write!(formatter, "SSH target resolution failed: {error}"),
            Self::Connect(error) => write!(formatter, "SSH target connection failed: {error}"),
            Self::Ssh(error) => write!(formatter, "SSH target probe failed: {error}"),
            Self::Proxy(error) => write!(formatter, "SSH target proxy failed: {error}"),
            Self::AllAddressesFailed => formatter.write_str("all SSH target addresses failed"),
        }
    }
}

impl std::error::Error for SshTargetError {
    #[inline]
    fn source(&self) -> Option<&(dyn std::error::Error + 'static)> {
        match self {
            Self::Resolve(error) => Some(error),
            Self::Connect(error) => Some(error),
            Self::Ssh(error) => Some(error),
            Self::Proxy(error) => Some(error),
            Self::AllAddressesFailed => None,
        }
    }
}

impl From<ResolveError> for SshTargetError {
    #[inline]
    fn from(error: ResolveError) -> Self {
        Self::Resolve(error)
    }
}

impl From<ProxyError> for SshTargetError {
    #[inline]
    fn from(error: ProxyError) -> Self {
        Self::Proxy(error)
    }
}

impl From<SshError> for SshTargetError {
    #[inline]
    fn from(error: SshError) -> Self {
        Self::Ssh(error)
    }
}

/// Completed SSH probe of one target.
#[derive(Debug)]
#[non_exhaustive]
pub struct SshProbeResult {
    target: Target,
    address: SocketAddr,
    outcome: SshOutcome,
}

impl SshProbeResult {
    /// Returns the probed target.
    #[inline]
    #[must_use]
    pub const fn target(&self) -> &Target {
        &self.target
    }

    /// Returns the address that accepted the connection.
    #[inline]
    #[must_use]
    pub const fn address(&self) -> SocketAddr {
        self.address
    }

    /// Returns the SSH inventory.
    #[inline]
    #[must_use]
    pub const fn outcome(&self) -> &SshOutcome {
        &self.outcome
    }
}

/// Resolves, connects, and inventories one SSH target.
///
/// # Errors
///
/// Returns [`SshTargetError`] for resolution, connection, or protocol
/// failures.
#[inline]
#[must_use = "the result must be handled"]
pub fn probe_ssh_target(
    target: &Target,
    proxy: Option<&ProxyConfig>,
    allow_private: bool,
    timeout: Duration,
) -> Result<SshProbeResult, SshTargetError> {
    let addresses = resolve_target(target, allow_private)?;
    let deadline = Deadline::after(timeout).ok_or(SshTargetError::Connect(NetError::Deadline))?;

    let mut last_error = None;
    for address in addresses {
        let connected = proxy.map_or_else(
            || DeadlineStream::connect(address, deadline).map_err(SshTargetError::Connect),
            |proxy| {
                proxy
                    .tunnel(address, deadline)
                    .map_err(SshTargetError::Proxy)
            },
        );
        match connected {
            Ok(mut stream) => {
                let outcome = ssh::probe(&mut stream)?;
                return Ok(SshProbeResult {
                    target: target.clone(),
                    address,
                    outcome,
                });
            }
            Err(error) => last_error = Some(error),
        }
    }

    last_error.map_or(Err(SshTargetError::AllAddressesFailed), Err)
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

    use super::probe_ssh_target;
    use crate::endpoint::{Protocol, Target};
    use std::io::{Read, Write};
    use std::net::TcpListener;
    use std::thread;
    use std::time::Duration;
    use std::vec::Vec;

    fn u32_bytes(value: usize) -> [u8; 4] {
        u32::try_from(value).expect("u32").to_be_bytes()
    }

    fn name_list(value: &str) -> Vec<u8> {
        let mut output = Vec::new();
        output.extend_from_slice(&u32_bytes(value.len()));
        output.extend_from_slice(value.as_bytes());
        output
    }

    fn kexinit_payload() -> Vec<u8> {
        let mut payload = vec![20];
        payload.extend_from_slice(&[0x22; 16]);
        payload.extend_from_slice(&name_list("mlkem768x25519-sha256,curve25519-sha256"));
        payload.extend_from_slice(&name_list("ssh-ed25519,rsa-sha2-512"));
        payload.extend_from_slice(&name_list("chacha20-poly1305@openssh.com"));
        payload.extend_from_slice(&name_list("chacha20-poly1305@openssh.com"));
        payload.extend_from_slice(&name_list("hmac-sha2-256"));
        payload.extend_from_slice(&name_list("hmac-sha2-256"));
        payload.extend_from_slice(&name_list("none"));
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
        output.extend_from_slice(&u32_bytes(packet_length));
        output.push(u8::try_from(padding).expect("padding"));
        output.extend_from_slice(payload);
        output.extend(std::iter::repeat_n(0_u8, padding));
        output
    }

    #[test]
    fn probes_local_ssh_endpoint() {
        let listener = TcpListener::bind("127.0.0.1:0").expect("listener");
        let address = listener.local_addr().expect("address");
        let response = packet(&kexinit_payload());
        let server = thread::spawn(move || {
            let (mut stream, _peer) = listener.accept().expect("accept");
            stream
                .write_all(b"SSH-2.0-OpenSSH_test\r\n")
                .expect("banner");
            let mut client_banner = [0_u8; 32];
            let count = stream.read(&mut client_banner).expect("read");
            assert!(count > 0);
            stream.write_all(&response).expect("packet");
        });

        let target = Target::parse(&format!("127.0.0.1:{}", address.port()))
            .expect("target")
            .with_protocol(Protocol::Ssh);
        let result =
            probe_ssh_target(&target, None, true, Duration::from_secs(2)).expect("ssh probe");

        assert_eq!(result.outcome().banner(), "SSH-2.0-OpenSSH_test");
        assert!(result.outcome().has_pqc_kex());
        assert_eq!(result.address().port(), address.port());

        server.join().expect("server");
    }

    #[test]
    fn rejects_blocked_ssh_targets() {
        let target = Target::parse("127.0.0.1:22")
            .expect("target")
            .with_protocol(Protocol::Ssh);
        assert!(matches!(
            probe_ssh_target(&target, None, false, Duration::from_secs(1)),
            Err(super::SshTargetError::Resolve(_))
        ));
    }
}
