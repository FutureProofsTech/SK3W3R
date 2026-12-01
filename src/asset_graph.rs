//! Deterministic scan asset graphs, graph diff, and graph merge.
//!
//! Graphs connect endpoints, protocol sessions, algorithms, keys,
//! certificates, and findings. Nodes and edges are content-addressed so the
//! same scan input produces the same identifiers across emitters.

use std::collections::{BTreeMap, BTreeSet};

use sk3w3r_core::crypto::sha256::sha256;

use crate::endpoint::Target;
use crate::imports::cyclonedx::ImportedBom;
use crate::imports::json::{JsonError, JsonValue as InputJson, parse as parse_json};
use crate::net::dns_target::DnsProbeResult;
use crate::net::dtls::DtlsProbeResult;
use crate::net::ike::IkeProbeResult;
use crate::net::quic::QuicProbeResult;
use crate::net::ssh_target::SshProbeResult;
use crate::net::target_probe::TargetProbeResult;
use crate::probe::CertificateSummary;
use crate::report::json::{JsonValue, render as render_json};
use crate::risk::{self, RiskPolicy};
use crate::scan::{ScanObservation, TargetScanResult};

/// Graph schema identifier.
pub const GRAPH_SCHEMA: &str = "sk3w3r.asset-graph.v1";
/// Maximum nodes retained in one graph.
pub const MAX_GRAPH_NODES: usize = 100_000;
/// Maximum edges retained in one graph.
pub const MAX_GRAPH_EDGES: usize = 500_000;
/// Maximum attributes retained per node.
pub const MAX_GRAPH_ATTRIBUTES: usize = 64;
/// Maximum attribute value bytes.
pub const MAX_GRAPH_VALUE_BYTES: usize = 4_096;

/// Graph parse or construction error.
#[derive(Debug)]
#[non_exhaustive]
pub enum GraphError {
    /// JSON parsing failed.
    Json(JsonError),
    /// The document is not an asset graph.
    NotAssetGraph,
    /// A required field has the wrong shape.
    Invalid,
    /// A retention cap was exceeded.
    LimitExceeded(&'static str),
}

impl std::fmt::Display for GraphError {
    #[inline]
    fn fmt(&self, formatter: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        match self {
            Self::Json(error) => write!(formatter, "JSON error: {error}"),
            Self::NotAssetGraph => formatter.write_str("not an asset graph"),
            Self::Invalid => formatter.write_str("invalid asset graph"),
            Self::LimitExceeded(what) => write!(formatter, "{what} limit exceeded"),
        }
    }
}

impl std::error::Error for GraphError {
    #[inline]
    fn source(&self) -> Option<&(dyn std::error::Error + 'static)> {
        match self {
            Self::Json(error) => Some(error),
            _ => None,
        }
    }
}

impl From<JsonError> for GraphError {
    #[inline]
    fn from(error: JsonError) -> Self {
        Self::Json(error)
    }
}

/// One graph node.
#[derive(Debug, Clone, PartialEq, Eq)]
#[non_exhaustive]
pub struct Node {
    id: String,
    kind: String,
    label: String,
    attributes: BTreeMap<String, String>,
}

impl Node {
    /// Creates a node.
    #[inline]
    #[must_use]
    pub fn new(
        id: String,
        kind: &str,
        label: String,
        attributes: BTreeMap<String, String>,
    ) -> Self {
        Self {
            id,
            kind: kind.to_owned(),
            label,
            attributes,
        }
    }

    /// Returns the stable identifier.
    #[inline]
    #[must_use]
    pub fn id(&self) -> &str {
        &self.id
    }

    /// Returns the node kind.
    #[inline]
    #[must_use]
    pub fn kind(&self) -> &str {
        &self.kind
    }

    /// Returns the human-readable label.
    #[inline]
    #[must_use]
    pub fn label(&self) -> &str {
        &self.label
    }

    /// Returns node attributes.
    #[inline]
    #[must_use]
    pub const fn attributes(&self) -> &BTreeMap<String, String> {
        &self.attributes
    }
}

/// One directed graph edge.
#[derive(Debug, Clone, PartialEq, Eq, PartialOrd, Ord)]
#[non_exhaustive]
pub struct Edge {
    from: String,
    to: String,
    relation: String,
}

impl Edge {
    /// Creates an edge.
    #[inline]
    #[must_use]
    pub fn new(from: String, to: String, relation: &str) -> Self {
        Self {
            from,
            to,
            relation: relation.to_owned(),
        }
    }

    /// Returns the source node identifier.
    #[inline]
    #[must_use]
    pub fn from(&self) -> &str {
        &self.from
    }

    /// Returns the destination node identifier.
    #[inline]
    #[must_use]
    pub fn to(&self) -> &str {
        &self.to
    }

    /// Returns the relation name.
    #[inline]
    #[must_use]
    pub fn relation(&self) -> &str {
        &self.relation
    }
}

/// Deterministic asset graph.
#[derive(Debug, Clone, Default)]
#[non_exhaustive]
pub struct AssetGraph {
    nodes: BTreeMap<String, Node>,
    edges: BTreeSet<Edge>,
}

impl AssetGraph {
    /// Builds a graph from live scan results.
    #[inline]
    #[must_use]
    pub fn from_scan(results: &[TargetScanResult], policy: RiskPolicy, current_year: u32) -> Self {
        let mut graph = Self::default();
        for result in results {
            match result.result() {
                Ok(ScanObservation::Tls(probe)) => {
                    graph.add_tls(result.target(), probe, policy, current_year);
                }
                Ok(ScanObservation::Ssh(probe)) => {
                    graph.add_ssh(result.target(), probe, policy, current_year);
                }
                Ok(ScanObservation::Dns(probe)) => {
                    graph.add_dns(result.target(), probe, policy, current_year);
                }
                Ok(ScanObservation::Ike(probe)) => {
                    graph.add_ike(result.target(), probe, policy, current_year);
                }
                Ok(ScanObservation::Dtls(probe)) => {
                    graph.add_dtls(result.target(), probe, policy, current_year);
                }
                Ok(ScanObservation::Quic(probe)) => {
                    graph.add_quic(result.target(), probe, policy, current_year);
                }
                Ok(ScanObservation::Service(probe)) => {
                    graph.add_service(result.target(), probe, policy, current_year);
                }
                Err(error) => graph.add_error(result.target(), &error.to_string()),
            }
        }
        graph
    }

    /// Builds a component-only graph from an imported CBOM/SBOM.
    #[inline]
    #[must_use]
    pub fn from_bom(bom: &ImportedBom) -> Self {
        let mut graph = Self::default();
        for component in bom.components() {
            let id = format!(
                "component:{}",
                hash_id(&[component.bom_ref().unwrap_or_else(|| component.name())])
            );
            let mut attributes = BTreeMap::new();
            attributes.insert("name".to_owned(), component.name().to_owned());
            if let Some(kind) = component.component_type() {
                attributes.insert("component_type".to_owned(), kind.to_owned());
            }
            if let Some(asset) = component.asset_type() {
                attributes.insert("asset_type".to_owned(), asset.to_owned());
            }
            if let Some(oid) = component.oid() {
                attributes.insert("oid".to_owned(), oid.to_owned());
            }
            if let Some(algorithm) = component.algorithm() {
                if let Some(primitive) = algorithm.primitive() {
                    attributes.insert("primitive".to_owned(), primitive.to_owned());
                }
                if let Some(curve) = algorithm.curve() {
                    attributes.insert("curve".to_owned(), curve.to_owned());
                }
            }
            graph.add_node(Node::new(
                id,
                "component",
                component.name().to_owned(),
                attributes,
            ));
        }
        graph
    }

    /// Parses a graph JSON document.
    ///
    /// # Errors
    ///
    /// Returns [`GraphError`] for invalid JSON, schema, node/edge shapes, or cap
    /// violations.
    #[inline]
    #[must_use = "the result must be handled"]
    pub fn parse(data: &[u8]) -> Result<Self, GraphError> {
        let document = parse_json(data)?;
        if document.get("schema").and_then(InputJson::as_str) != Some(GRAPH_SCHEMA) {
            return Err(GraphError::NotAssetGraph);
        }
        let nodes = document
            .get("nodes")
            .and_then(InputJson::as_array)
            .ok_or(GraphError::Invalid)?;
        if nodes.len() > MAX_GRAPH_NODES {
            return Err(GraphError::LimitExceeded("asset graph node"));
        }
        let mut graph = Self::default();
        for node in nodes {
            let id = string_field(node, "id")?;
            let kind = string_field(node, "kind")?;
            let label = string_field(node, "label")?;
            let attributes = node
                .get("attributes")
                .and_then(InputJson::as_array)
                .ok_or(GraphError::Invalid)?;
            if attributes.len() > MAX_GRAPH_ATTRIBUTES {
                return Err(GraphError::LimitExceeded("asset graph attribute"));
            }
            let mut map = BTreeMap::new();
            for attribute in attributes {
                let name = string_field(attribute, "name")?;
                let value = string_field(attribute, "value")?;
                if map.insert(name.to_owned(), value.to_owned()).is_some() {
                    return Err(GraphError::Invalid);
                }
            }
            graph.add_node(Node::new(id.to_owned(), kind, label.to_owned(), map));
        }
        let edges = document
            .get("edges")
            .and_then(InputJson::as_array)
            .ok_or(GraphError::Invalid)?;
        if edges.len() > MAX_GRAPH_EDGES {
            return Err(GraphError::LimitExceeded("asset graph edge"));
        }
        for edge in edges {
            let from = string_field(edge, "from")?;
            let to = string_field(edge, "to")?;
            let relation = string_field(edge, "relation")?;
            if !graph.nodes.contains_key(from) || !graph.nodes.contains_key(to) {
                return Err(GraphError::Invalid);
            }
            graph
                .edges
                .insert(Edge::new(from.to_owned(), to.to_owned(), relation));
        }
        Ok(graph)
    }

    /// Returns nodes keyed by stable identifier.
    #[inline]
    #[must_use]
    pub const fn nodes(&self) -> &BTreeMap<String, Node> {
        &self.nodes
    }

    /// Returns edges.
    #[inline]
    #[must_use]
    pub const fn edges(&self) -> &BTreeSet<Edge> {
        &self.edges
    }

    /// Renders the graph as deterministic JSON.
    #[inline]
    #[must_use]
    pub fn to_json(&self) -> String {
        let nodes = self
            .nodes
            .values()
            .map(|node| {
                JsonValue::Object(vec![
                    ("id".to_owned(), string(node.id())),
                    ("kind".to_owned(), string(node.kind())),
                    ("label".to_owned(), string(node.label())),
                    (
                        "attributes".to_owned(),
                        JsonValue::Array(
                            node.attributes()
                                .iter()
                                .map(|(name, value)| {
                                    JsonValue::Object(vec![
                                        ("name".to_owned(), string(name)),
                                        ("value".to_owned(), string(value)),
                                    ])
                                })
                                .collect(),
                        ),
                    ),
                ])
            })
            .collect();
        let edges = self
            .edges
            .iter()
            .map(|edge| {
                JsonValue::Object(vec![
                    ("from".to_owned(), string(edge.from())),
                    ("to".to_owned(), string(edge.to())),
                    ("relation".to_owned(), string(edge.relation())),
                ])
            })
            .collect();
        render_json(&JsonValue::Object(vec![
            ("schema".to_owned(), string(GRAPH_SCHEMA)),
            ("generated_by".to_owned(), string("sk3w3r")),
            ("version".to_owned(), string(env!("CARGO_PKG_VERSION"))),
            ("nodes".to_owned(), JsonValue::Array(nodes)),
            ("edges".to_owned(), JsonValue::Array(edges)),
        ]))
    }

    /// Returns the graph diff against a newer graph.
    #[inline]
    #[must_use]
    pub fn diff(&self, new: &Self) -> GraphDiff {
        let added_nodes = new
            .nodes
            .values()
            .filter(|node| !self.nodes.contains_key(node.id()))
            .cloned()
            .collect();
        let removed_nodes = self
            .nodes
            .values()
            .filter(|node| !new.nodes.contains_key(node.id()))
            .cloned()
            .collect();
        let mut changed_nodes = Vec::new();
        let mut unchanged_nodes = 0_usize;
        for (id, old) in &self.nodes {
            let Some(updated) = new.nodes.get(id) else {
                continue;
            };
            if old == updated {
                unchanged_nodes = unchanged_nodes.saturating_add(1);
                continue;
            }
            let mut fields = Vec::new();
            if old.kind != updated.kind {
                fields.push(FieldChange::new(
                    "kind",
                    Some(old.kind.clone()),
                    Some(updated.kind.clone()),
                ));
            }
            if old.label != updated.label {
                fields.push(FieldChange::new(
                    "label",
                    Some(old.label.clone()),
                    Some(updated.label.clone()),
                ));
            }
            let keys = old
                .attributes
                .keys()
                .chain(updated.attributes.keys())
                .cloned()
                .collect::<BTreeSet<_>>();
            for key in keys {
                let before = old.attributes.get(&key).cloned();
                let after = updated.attributes.get(&key).cloned();
                if before != after {
                    fields.push(FieldChange::new(
                        &format!("attributes.{key}"),
                        before,
                        after,
                    ));
                }
            }
            changed_nodes.push(NodeChange::new(
                id.clone(),
                old.label.clone(),
                updated.label.clone(),
                fields,
            ));
        }
        let added_edges = new.edges.difference(&self.edges).cloned().collect();
        let removed_edges = self.edges.difference(&new.edges).cloned().collect();
        let unchanged_edges = self.edges.intersection(&new.edges).count();
        GraphDiff {
            added_nodes,
            removed_nodes,
            changed_nodes,
            added_edges,
            removed_edges,
            unchanged_nodes,
            unchanged_edges,
        }
    }

    fn add_node(&mut self, node: Node) {
        if self.nodes.len() >= MAX_GRAPH_NODES && !self.nodes.contains_key(node.id()) {
            return;
        }
        self.nodes.insert(node.id().to_owned(), node);
    }

    fn add_edge(&mut self, from: &str, to: &str, relation: &str) {
        if self.edges.len() >= MAX_GRAPH_EDGES {
            return;
        }
        self.edges
            .insert(Edge::new(from.to_owned(), to.to_owned(), relation));
    }

    fn add_endpoint(&mut self, target: &Target) -> String {
        let endpoint = format!(
            "endpoint:{}",
            hash_id(&[
                target.host(),
                &target.port().to_string(),
                target.protocol().as_str()
            ])
        );
        let mut attributes = BTreeMap::new();
        attributes.insert("host".to_owned(), target.host().to_owned());
        attributes.insert("port".to_owned(), target.port().to_string());
        attributes.insert("protocol".to_owned(), target.protocol().as_str().to_owned());
        attributes.insert("display".to_owned(), target.to_string());
        self.add_node(Node::new(
            endpoint.clone(),
            "endpoint",
            target.to_string(),
            attributes,
        ));
        endpoint
    }

    fn add_session(&mut self, endpoint: &str, target: &Target, protocol: &str) -> String {
        let session = format!(
            "session:{}",
            hash_id(&[endpoint, protocol, &target.port().to_string()])
        );
        self.add_node(Node::new(
            session.clone(),
            "session",
            format!("{protocol} {target}"),
            BTreeMap::new(),
        ));
        self.add_edge(endpoint, &session, "observes");
        session
    }

    fn add_algorithm(&mut self, session: &str, role: &str, label: &str, value: &str) -> String {
        let id = format!("algorithm:{}", hash_id(&[session, role, value]));
        let mut attributes = BTreeMap::new();
        attributes.insert("role".to_owned(), role.to_owned());
        attributes.insert("value".to_owned(), value.to_owned());
        self.add_node(Node::new(
            id.clone(),
            "algorithm",
            label.to_owned(),
            attributes,
        ));
        self.add_edge(session, &id, "negotiates");
        id
    }

    fn add_certificate(
        &mut self,
        session: &str,
        certificate: &CertificateSummary,
        index: usize,
        trusted: Option<bool>,
    ) -> (String, String) {
        let certificate_id = format!(
            "certificate:{}",
            hash_id(&[session, &index.to_string(), certificate.serial_hex()])
        );
        let mut attributes = BTreeMap::new();
        attributes.insert("serial".to_owned(), certificate.serial_hex().to_owned());
        if let Some(subject) = certificate.subject_cn() {
            attributes.insert("subject_cn".to_owned(), subject.to_owned());
        }
        if let Some(issuer) = certificate.issuer_cn() {
            attributes.insert("issuer_cn".to_owned(), issuer.to_owned());
        }
        if let Some(algorithm) = certificate.signature_algorithm() {
            attributes.insert("signature_algorithm".to_owned(), algorithm.to_owned());
        }
        if let Some(trusted) = trusted {
            attributes.insert("trusted".to_owned(), trusted.to_string());
        }
        attributes.insert("position".to_owned(), index.to_string());
        self.add_node(Node::new(
            certificate_id.clone(),
            "certificate",
            certificate.subject_cn().unwrap_or("certificate").to_owned(),
            attributes,
        ));
        self.add_edge(session, &certificate_id, "presents");
        let key_id = format!(
            "key:{}",
            hash_id_bytes(&[certificate_id.as_bytes(), certificate.der()])
        );
        let mut key_attributes = BTreeMap::new();
        if let Some(algorithm) = certificate.spki_algorithm() {
            key_attributes.insert("algorithm".to_owned(), algorithm.to_owned());
        }
        if let Some(bits) = certificate.spki_key_bits() {
            key_attributes.insert("bits".to_owned(), bits.to_string());
        }
        if let Some(curve) = certificate.spki_curve() {
            key_attributes.insert("curve".to_owned(), curve.to_owned());
        }
        if let Some(exponent) = certificate.rsa_exponent() {
            key_attributes.insert("rsa_exponent".to_owned(), exponent.to_string());
        }
        self.add_node(Node::new(
            key_id.clone(),
            "key",
            certificate.spki_algorithm().unwrap_or("key").to_owned(),
            key_attributes,
        ));
        self.add_edge(&certificate_id, &key_id, "binds");
        (certificate_id, key_id)
    }

    fn add_findings(
        &mut self,
        session: &str,
        algorithms: &[String],
        certificates: &[String],
        keys: &[String],
        findings: &[risk::Finding],
    ) {
        for finding in findings {
            let id = format!("finding:{}", hash_id(&[session, finding.code()]));
            let mut attributes = BTreeMap::new();
            attributes.insert("code".to_owned(), finding.code().to_owned());
            attributes.insert(
                "severity".to_owned(),
                finding.severity().as_str().to_owned(),
            );
            attributes.insert("title".to_owned(), finding.title().to_owned());
            attributes.insert("detail".to_owned(), finding.detail().to_owned());
            self.add_node(Node::new(
                id.clone(),
                "finding",
                finding.title().to_owned(),
                attributes,
            ));
            self.add_edge(session, &id, "reports");
            for algorithm in algorithms {
                self.add_edge(algorithm, &id, "evaluates");
            }
            if finding_is_certificate(finding.code()) {
                for certificate in certificates {
                    self.add_edge(certificate, &id, "evaluates");
                }
            }
            if finding_is_key(finding.code()) {
                for key in keys {
                    self.add_edge(key, &id, "evaluates");
                }
            }
        }
    }

    #[allow(clippy::too_many_lines)] // One TLS graph projection.
    fn add_tls(
        &mut self,
        target: &Target,
        probe: &TargetProbeResult,
        policy: RiskPolicy,
        current_year: u32,
    ) {
        let endpoint = self.add_endpoint(target);
        let session = self.add_session(&endpoint, target, "tls");
        let mut algorithms = Vec::new();
        if let Some(hello) = probe.outcome().server_hello() {
            algorithms.push(self.add_algorithm(
                &session,
                "tls-version",
                &format!("TLS 0x{:04x}", hello.selected_version().as_u16()),
                &format!("0x{:04x}", hello.selected_version().as_u16()),
            ));
            algorithms.push(self.add_algorithm(
                &session,
                "cipher-suite",
                &format!("cipher 0x{:04x}", hello.cipher_suite()),
                &format!("0x{:04x}", hello.cipher_suite()),
            ));
            if let Some(group) = hello.key_share_group() {
                algorithms.push(self.add_algorithm(
                    &session,
                    "key-exchange",
                    &format!("group 0x{group:04x}"),
                    &format!("0x{group:04x}"),
                ));
            }
            if let Some(alpn) = probe.outcome().alpn() {
                algorithms.push(self.add_algorithm(&session, "alpn", alpn, alpn));
            }
        }
        let mut certificates = Vec::new();
        let mut keys = Vec::new();
        for (index, certificate) in probe.outcome().certificates().iter().enumerate() {
            let (certificate_id, key_id) =
                self.add_certificate(&session, certificate, index, probe.trusted());
            certificates.push(certificate_id);
            keys.push(key_id);
        }
        if let Some(leaf) = probe.outcome().certificates().first() {
            if let Some(algorithm) = leaf.spki_algorithm() {
                algorithms.push(self.add_algorithm(
                    &session,
                    "authentication",
                    algorithm,
                    algorithm,
                ));
            }
        }
        let findings = risk::evaluate(probe, policy, current_year)
            .findings()
            .to_vec();
        self.add_findings(&session, &algorithms, &certificates, &keys, &findings);
    }

    fn add_ssh(
        &mut self,
        target: &Target,
        probe: &SshProbeResult,
        policy: RiskPolicy,
        current_year: u32,
    ) {
        let endpoint = self.add_endpoint(target);
        let session = self.add_session(&endpoint, target, "ssh");
        let outcome = probe.outcome();
        let mut algorithms = Vec::new();
        if let Some(kex) = outcome.kex_algorithm() {
            algorithms.push(self.add_algorithm(&session, "ssh-kex", kex, kex));
        }
        if let Some(host_key) = outcome.host_key_algorithms().first() {
            algorithms.push(self.add_algorithm(&session, "ssh-host-key", host_key, host_key));
        }
        if let Some(cipher) = outcome.encryption_client_to_server().first() {
            algorithms.push(self.add_algorithm(&session, "ssh-cipher", cipher, cipher));
        }
        if let Some(mac) = outcome.mac_client_to_server().first() {
            algorithms.push(self.add_algorithm(&session, "ssh-mac", mac, mac));
        }
        let findings = risk::evaluate_ssh(probe, policy, current_year)
            .findings()
            .to_vec();
        self.add_findings(&session, &algorithms, &[], &[], &findings);
    }

    fn add_dns(
        &mut self,
        target: &Target,
        probe: &DnsProbeResult,
        policy: RiskPolicy,
        current_year: u32,
    ) {
        let endpoint = self.add_endpoint(target);
        let session = self.add_session(&endpoint, target, "dns");
        let findings = risk::evaluate_dns(probe, policy, current_year)
            .findings()
            .to_vec();
        self.add_findings(&session, &[], &[], &[], &findings);
    }

    fn add_ike(
        &mut self,
        target: &Target,
        probe: &IkeProbeResult,
        policy: RiskPolicy,
        current_year: u32,
    ) {
        let endpoint = self.add_endpoint(target);
        let session = self.add_session(&endpoint, target, "ike");
        let mut algorithms = Vec::new();
        let outcome = probe.outcome();
        algorithms.push(self.add_algorithm(
            &session,
            "ike-version",
            &format!(
                "IKEv{}.{}",
                outcome.major_version(),
                outcome.minor_version()
            ),
            &format!("{}.{}", outcome.major_version(), outcome.minor_version()),
        ));
        let findings = risk::evaluate_ike(probe, policy, current_year)
            .findings()
            .to_vec();
        self.add_findings(&session, &algorithms, &[], &[], &findings);
    }

    fn add_dtls(
        &mut self,
        target: &Target,
        probe: &DtlsProbeResult,
        policy: RiskPolicy,
        current_year: u32,
    ) {
        let endpoint = self.add_endpoint(target);
        let session = self.add_session(&endpoint, target, "dtls");
        let outcome = probe.outcome();
        let mut algorithms = vec![self.add_algorithm(
            &session,
            "dtls-version",
            &format!("DTLS 0x{:04x}", outcome.version()),
            &format!("0x{:04x}", outcome.version()),
        )];
        algorithms.push(self.add_algorithm(
            &session,
            "cipher-suite",
            &format!("cipher 0x{:04x}", outcome.cipher_suite()),
            &format!("0x{:04x}", outcome.cipher_suite()),
        ));
        let mut certificates = Vec::new();
        let mut keys = Vec::new();
        if let Some(certificate) = outcome.certificates().first() {
            let (certificate_id, key_id) = self.add_certificate(&session, certificate, 0, None);
            certificates.push(certificate_id);
            keys.push(key_id);
        }
        let findings = risk::evaluate_dtls(probe, policy, current_year)
            .findings()
            .to_vec();
        self.add_findings(&session, &algorithms, &certificates, &keys, &findings);
    }

    fn add_quic(
        &mut self,
        target: &Target,
        probe: &QuicProbeResult,
        policy: RiskPolicy,
        current_year: u32,
    ) {
        let endpoint = self.add_endpoint(target);
        let session = self.add_session(&endpoint, target, "quic");
        let mut algorithms = Vec::new();
        for version in probe.outcome().versions() {
            let label = format!("QUIC 0x{version:08x}");
            algorithms.push(self.add_algorithm(
                &session,
                "quic-version",
                &label,
                &format!("0x{version:08x}"),
            ));
        }
        let findings = risk::evaluate_quic(probe, policy, current_year)
            .findings()
            .to_vec();
        self.add_findings(&session, &algorithms, &[], &[], &findings);
    }

    fn add_service(
        &mut self,
        target: &Target,
        probe: &crate::net::service::ServiceProbeResult,
        policy: RiskPolicy,
        current_year: u32,
    ) {
        let endpoint = self.add_endpoint(target);
        let session = self.add_session(&endpoint, target, probe.outcome().service());
        let mut algorithms = Vec::new();
        if let Some(protocol) = probe.outcome().protocol() {
            algorithms.push(self.add_algorithm(&session, "service-protocol", &protocol, &protocol));
        }
        let findings = risk::evaluate_service(probe, policy, current_year)
            .findings()
            .to_vec();
        self.add_findings(&session, &algorithms, &[], &[], &findings);
    }

    fn add_error(&mut self, target: &Target, detail: &str) {
        let endpoint = self.add_endpoint(target);
        let session = self.add_session(&endpoint, target, "error");
        let mut attributes = BTreeMap::new();
        attributes.insert("detail".to_owned(), detail.to_owned());
        let id = format!("error:{}", hash_id(&[&session, detail]));
        self.add_node(Node::new(
            id.clone(),
            "error",
            detail.to_owned(),
            attributes,
        ));
        self.add_edge(&session, &id, "reports");
    }
}

/// One changed field in a graph node.
#[derive(Debug, Clone, PartialEq, Eq)]
#[non_exhaustive]
pub struct FieldChange {
    field: String,
    old: Option<String>,
    new: Option<String>,
}

impl FieldChange {
    /// Creates a field change.
    #[inline]
    #[must_use]
    pub fn new(field: &str, old: Option<String>, new: Option<String>) -> Self {
        Self {
            field: field.to_owned(),
            old,
            new,
        }
    }

    /// Returns the field path.
    #[inline]
    #[must_use]
    pub fn field(&self) -> &str {
        &self.field
    }

    /// Returns the old value.
    #[inline]
    #[must_use]
    pub fn old(&self) -> Option<&str> {
        self.old.as_deref()
    }

    /// Returns the new value.
    #[inline]
    #[must_use]
    pub fn new_value(&self) -> Option<&str> {
        self.new.as_deref()
    }
}

/// One changed graph node.
#[derive(Debug, Clone, PartialEq, Eq)]
#[non_exhaustive]
pub struct NodeChange {
    id: String,
    old_label: String,
    new_label: String,
    fields: Vec<FieldChange>,
}

impl NodeChange {
    /// Creates a node change.
    #[inline]
    #[must_use]
    pub const fn new(
        id: String,
        old_label: String,
        new_label: String,
        fields: Vec<FieldChange>,
    ) -> Self {
        Self {
            id,
            old_label,
            new_label,
            fields,
        }
    }

    /// Returns the node identifier.
    #[inline]
    #[must_use]
    pub fn id(&self) -> &str {
        &self.id
    }

    /// Returns the old label.
    #[inline]
    #[must_use]
    pub fn old_label(&self) -> &str {
        &self.old_label
    }

    /// Returns the new label.
    #[inline]
    #[must_use]
    pub fn new_label(&self) -> &str {
        &self.new_label
    }

    /// Returns changed fields.
    #[inline]
    #[must_use]
    pub fn fields(&self) -> &[FieldChange] {
        &self.fields
    }
}

/// Drift between two asset graphs.
#[derive(Debug)]
#[non_exhaustive]
pub struct GraphDiff {
    added_nodes: Vec<Node>,
    removed_nodes: Vec<Node>,
    changed_nodes: Vec<NodeChange>,
    added_edges: Vec<Edge>,
    removed_edges: Vec<Edge>,
    unchanged_nodes: usize,
    unchanged_edges: usize,
}

impl GraphDiff {
    /// Returns added nodes.
    #[inline]
    #[must_use]
    pub fn added_nodes(&self) -> &[Node] {
        &self.added_nodes
    }

    /// Returns removed nodes.
    #[inline]
    #[must_use]
    pub fn removed_nodes(&self) -> &[Node] {
        &self.removed_nodes
    }

    /// Returns changed nodes.
    #[inline]
    #[must_use]
    pub fn changed_nodes(&self) -> &[NodeChange] {
        &self.changed_nodes
    }

    /// Returns added edges.
    #[inline]
    #[must_use]
    pub fn added_edges(&self) -> &[Edge] {
        &self.added_edges
    }

    /// Returns removed edges.
    #[inline]
    #[must_use]
    pub fn removed_edges(&self) -> &[Edge] {
        &self.removed_edges
    }

    /// Returns unchanged node count.
    #[inline]
    #[must_use]
    pub const fn unchanged_nodes(&self) -> usize {
        self.unchanged_nodes
    }

    /// Returns unchanged edge count.
    #[inline]
    #[must_use]
    pub const fn unchanged_edges(&self) -> usize {
        self.unchanged_edges
    }
}

/// Merged graph and merge statistics.
#[derive(Debug)]
#[non_exhaustive]
pub struct MergedGraph {
    graph: AssetGraph,
    inputs: usize,
    duplicate_nodes: usize,
    duplicate_edges: usize,
    conflicts: usize,
    warnings: Vec<String>,
}

impl MergedGraph {
    /// Returns the merged graph.
    #[inline]
    #[must_use]
    pub const fn graph(&self) -> &AssetGraph {
        &self.graph
    }

    /// Returns the input count.
    #[inline]
    #[must_use]
    pub const fn inputs(&self) -> usize {
        self.inputs
    }

    /// Returns duplicate node count.
    #[inline]
    #[must_use]
    pub const fn duplicate_nodes(&self) -> usize {
        self.duplicate_nodes
    }

    /// Returns duplicate edge count.
    #[inline]
    #[must_use]
    pub const fn duplicate_edges(&self) -> usize {
        self.duplicate_edges
    }

    /// Returns conflicting node count.
    #[inline]
    #[must_use]
    pub const fn conflicts(&self) -> usize {
        self.conflicts
    }

    /// Returns merge warnings.
    #[inline]
    #[must_use]
    pub fn warnings(&self) -> &[String] {
        &self.warnings
    }
}

/// Merges graphs deterministically, keeping the first conflicting node.
#[inline]
#[must_use]
pub fn merge(graphs: &[AssetGraph]) -> MergedGraph {
    let mut merged = AssetGraph::default();
    let mut duplicate_nodes = 0_usize;
    let mut duplicate_edges = 0_usize;
    let mut conflicts = 0_usize;
    let mut warnings = Vec::new();
    for graph in graphs {
        for (id, node) in &graph.nodes {
            if let Some(existing) = merged.nodes.get(id) {
                if existing == node {
                    duplicate_nodes = duplicate_nodes.saturating_add(1);
                } else {
                    conflicts = conflicts.saturating_add(1);
                    if warnings.len() < 256 {
                        warnings.push(format!("node conflict retained first: {id}"));
                    }
                }
                continue;
            }
            merged.add_node(node.clone());
        }
        for edge in &graph.edges {
            if !merged.edges.insert(edge.clone()) {
                duplicate_edges = duplicate_edges.saturating_add(1);
            }
        }
    }
    MergedGraph {
        graph: merged,
        inputs: graphs.len(),
        duplicate_nodes,
        duplicate_edges,
        conflicts,
        warnings,
    }
}

fn string_field<'a>(value: &'a InputJson, name: &str) -> Result<&'a str, GraphError> {
    let field = value
        .get(name)
        .and_then(InputJson::as_str)
        .ok_or(GraphError::Invalid)?;
    if field.is_empty() || field.len() > MAX_GRAPH_VALUE_BYTES {
        return Err(GraphError::Invalid);
    }
    Ok(field)
}

fn finding_is_certificate(code: &str) -> bool {
    [
        "cert",
        "trust",
        "revocation",
        "hostname",
        "chain",
        "policy",
        "expired",
        "signature",
        "ca",
    ]
    .iter()
    .any(|needle| code.contains(needle))
}

fn finding_is_key(code: &str) -> bool {
    ["key", "rsa", "dh", "group", "curve"]
        .iter()
        .any(|needle| code.contains(needle))
}

fn hash_id(parts: &[&str]) -> String {
    let byte_parts = parts.iter().map(|part| part.as_bytes()).collect::<Vec<_>>();
    hash_id_bytes(&byte_parts)
}

fn hash_id_bytes(parts: &[&[u8]]) -> String {
    let mut input = Vec::new();
    for part in parts {
        input.extend_from_slice(part);
        input.push(0);
    }
    let digest = sha256(&input);
    let mut output = String::with_capacity(32);
    for byte in digest.iter().take(16) {
        let _ = core::fmt::Write::write_fmt(&mut output, format_args!("{byte:02x}"));
    }
    output
}

fn string(value: &str) -> JsonValue {
    JsonValue::String(value.to_owned())
}

#[cfg(test)]
mod tests {
    #![allow(clippy::expect_used, clippy::panic, clippy::unwrap_used)]

    use std::collections::BTreeMap;

    use super::{AssetGraph, Edge, Node, merge};

    fn graph(ids: &[&str]) -> AssetGraph {
        let mut graph = AssetGraph::default();
        for id in ids {
            graph.add_node(Node::new(
                (*id).to_owned(),
                "endpoint",
                (*id).to_owned(),
                BTreeMap::new(),
            ));
        }
        graph
    }

    #[test]
    fn diff_and_merge_are_deterministic() {
        let old = graph(&["endpoint:a", "endpoint:b"]);
        let new = graph(&["endpoint:b", "endpoint:c"]);
        let diff = old.diff(&new);
        assert_eq!(diff.added_nodes().len(), 1);
        assert_eq!(diff.removed_nodes().len(), 1);
        assert_eq!(diff.unchanged_nodes(), 1);
        let merged = merge(&[old, new]);
        assert_eq!(merged.inputs(), 2);
        assert_eq!(merged.graph().nodes().len(), 3);
        assert_eq!(merged.duplicate_nodes(), 1);
        assert_eq!(merged.conflicts(), 0);
    }

    #[test]
    fn detects_node_conflicts() {
        let mut first = AssetGraph::default();
        first.add_node(Node::new(
            "endpoint:a".to_owned(),
            "endpoint",
            "one".to_owned(),
            BTreeMap::new(),
        ));
        let mut second = AssetGraph::default();
        second.add_node(Node::new(
            "endpoint:a".to_owned(),
            "endpoint",
            "two".to_owned(),
            BTreeMap::new(),
        ));
        let merged = merge(&[first, second]);
        assert_eq!(merged.conflicts(), 1);
        assert_eq!(merged.graph().nodes().len(), 1);
        assert!(
            merged
                .warnings()
                .first()
                .is_some_and(|warning| warning.contains("endpoint:a"))
        );
    }

    #[test]
    fn parses_and_renders_round_trip() {
        let mut graph = AssetGraph::default();
        graph.add_node(Node::new(
            "endpoint:a".to_owned(),
            "endpoint",
            "a".to_owned(),
            BTreeMap::new(),
        ));
        graph.add_node(Node::new(
            "session:b".to_owned(),
            "session",
            "b".to_owned(),
            BTreeMap::new(),
        ));
        graph.add_edge("endpoint:a", "session:b", "observes");
        let rendered = graph.to_json();
        let parsed = AssetGraph::parse(rendered.as_bytes()).expect("parse");
        assert_eq!(parsed.nodes(), graph.nodes());
        assert_eq!(parsed.edges(), graph.edges());
        assert!(parsed.edges().contains(&Edge::new(
            "endpoint:a".to_owned(),
            "session:b".to_owned(),
            "observes"
        )));
    }
}
