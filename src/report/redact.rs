//! Bounded report redaction for host and path identifiers.
//!
//! Redaction replaces exact observed literals in rendered reports with stable
//! pseudonyms. It does not redact arbitrary free text or derived URLs unless
//! they contain one of the exact literals.

use std::path::Path;

use crate::report::id::stable_id;
use crate::scan::{ScanObservation, TargetScanResult};

/// Redaction mode.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
#[non_exhaustive]
pub enum RedactionMode {
    /// No redaction.
    None,
    /// Hosts, addresses, and certificate names.
    Hosts,
    /// Input filesystem paths.
    Paths,
    /// Hosts and paths.
    All,
}

impl RedactionMode {
    /// Parses a CLI mode.
    #[inline]
    #[must_use]
    pub fn parse(value: &str) -> Option<Self> {
        match value {
            "none" => Some(Self::None),
            "hosts" => Some(Self::Hosts),
            "paths" => Some(Self::Paths),
            "all" => Some(Self::All),
            _ => None,
        }
    }

    /// Returns the stable name.
    #[inline]
    #[must_use]
    pub const fn as_str(self) -> &'static str {
        match self {
            Self::None => "none",
            Self::Hosts => "hosts",
            Self::Paths => "paths",
            Self::All => "all",
        }
    }

    const fn hosts(self) -> bool {
        matches!(self, Self::Hosts | Self::All)
    }

    const fn paths(self) -> bool {
        matches!(self, Self::Paths | Self::All)
    }
}

/// Prepared redactor.
#[derive(Debug, Default)]
pub struct Redactor {
    replacements: Vec<(String, String)>,
}

impl Redactor {
    /// Builds a redactor from scan results and the current CLI arguments.
    #[inline]
    #[must_use]
    pub fn from_scan(mode: RedactionMode, results: &[TargetScanResult]) -> Self {
        let mut redactor = Self::default();
        if mode.hosts() {
            for result in results {
                redactor.push(result.target().host(), "host");
                redactor.push(&result.target().to_string(), "host");
                match result.result() {
                    Ok(ScanObservation::Tls(probe)) => {
                        redactor.push(&probe.address().to_string(), "addr");
                        redactor.certificates(probe.outcome().certificates());
                    }
                    Ok(ScanObservation::Ssh(probe)) => {
                        redactor.push(&probe.address().to_string(), "addr");
                    }
                    Ok(ScanObservation::Dns(probe)) => {
                        if let Some(address) = probe.address() {
                            redactor.push(&address.to_string(), "addr");
                        }
                    }
                    Ok(ScanObservation::Ike(probe)) => {
                        redactor.push(&probe.address().to_string(), "addr");
                    }
                    Ok(ScanObservation::Dtls(probe)) => {
                        redactor.push(&probe.address().to_string(), "addr");
                        redactor.certificates(probe.outcome().certificates());
                    }
                    Ok(ScanObservation::Quic(probe)) => {
                        redactor.push(&probe.address().to_string(), "addr");
                    }
                    Ok(ScanObservation::Service(probe)) => {
                        redactor.push(&probe.address().to_string(), "addr");
                    }
                    Err(_) => {}
                }
            }
        }
        if mode.paths() {
            redactor.cli_paths();
        }
        redactor.finish()
    }

    /// Builds a path-only redactor from the current CLI arguments.
    #[inline]
    #[must_use]
    pub fn from_cli_paths(mode: RedactionMode) -> Self {
        let mut redactor = Self::default();
        if mode.paths() {
            redactor.cli_paths();
        }
        redactor.finish()
    }

    /// Applies replacements to rendered content.
    #[inline]
    #[must_use]
    pub fn apply(&self, content: &str) -> String {
        let mut output = content.to_owned();
        for (value, replacement) in &self.replacements {
            if output.contains(value) {
                output = output.replace(value, replacement);
            }
        }
        output
    }

    fn push(&mut self, value: &str, kind: &str) {
        let value = value.trim();
        if value.len() < 3 || value.len() > 1_024 {
            return;
        }
        let replacement = format!("[redacted-{kind}:{}]", &stable_id(&[value])[..12]);
        if !self
            .replacements
            .iter()
            .any(|(existing, _)| existing == value)
        {
            self.replacements.push((value.to_owned(), replacement));
        }
    }

    fn certificates(&mut self, certificates: &[crate::probe::CertificateSummary]) {
        for certificate in certificates {
            if let Some(subject) = certificate.subject_cn() {
                self.push(subject, "name");
            }
            if let Some(issuer) = certificate.issuer_cn() {
                self.push(issuer, "name");
            }
            for name in certificate.san_dns() {
                self.push(name, "name");
            }
        }
    }

    fn cli_paths(&mut self) {
        for argument in std::env::args().skip(1) {
            if argument.starts_with('-') {
                continue;
            }
            let path = Path::new(&argument);
            if !path.exists() {
                continue;
            }
            self.push(&argument, "path");
            if let Ok(canonical) = path.canonicalize() {
                if let Some(canonical) = canonical.to_str() {
                    self.push(canonical, "path");
                }
            }
        }
    }

    fn finish(mut self) -> Self {
        self.replacements
            .sort_by_key(|(left, _)| core::cmp::Reverse(left.len()));
        self
    }
}

#[cfg(test)]
mod tests {
    use super::{RedactionMode, Redactor};

    #[test]
    fn replacements_are_stable_and_bounded() {
        let mut redactor = Redactor::default();
        redactor.push("example.com", "host");
        redactor.push("ab", "host");
        let redactor = redactor.finish();
        let first = redactor.apply("host=example.com and ab");
        let second = redactor.apply("host=example.com and ab");
        assert_eq!(first, second);
        assert!(!first.contains("example.com"));
        assert!(first.contains("[redacted-host:"));
        assert!(first.contains("ab"));
    }

    #[test]
    fn parses_modes() {
        assert_eq!(RedactionMode::parse("all"), Some(RedactionMode::All));
        assert_eq!(RedactionMode::parse("bogus"), None);
    }
}
