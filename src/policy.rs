//! Bounded certificate-policy set evaluation.
//!
//! This evaluates policy intersections, `anyPolicy`, mappings, and the
//! `requireExplicitPolicy`, `inhibitPolicyMapping`, and `inhibitAnyPolicy`
//! constraints over the supplied chain. Qualifiers are ignored because they do
//! not change policy validity.

use sk3w3r_core::x509::oid;

use crate::probe::CertificateSummary;

/// Maximum number of user-required policy OIDs.
pub const MAX_REQUIRED_POLICIES: usize = 8;
const MAX_POLICY_NODES: usize = 64;
const MAX_OID_COMPONENTS: usize = 32;
const MAX_OID_TEXT_BYTES: usize = 128;

/// Result of evaluating a chain's certificate policies.
#[allow(clippy::struct_excessive_bools)] // Independent result flags, not a state machine.
#[derive(Debug, Clone, PartialEq, Eq)]
#[non_exhaustive]
pub struct PolicyEvaluation {
    valid_policies: Vec<Vec<u8>>,
    required: Vec<Vec<u8>>,
    any_policy: bool,
    explicit_required: bool,
    required_satisfied: bool,
    has_policy_data: bool,
    node_count: usize,
    qualifier_count: usize,
    truncated: bool,
}

impl PolicyEvaluation {
    /// Returns policy OIDs valid at the leaf after intersection and mapping.
    #[inline]
    #[must_use]
    pub fn valid_policies(&self) -> &[Vec<u8>] {
        &self.valid_policies
    }

    /// Returns the user-required policy OIDs.
    #[inline]
    #[must_use]
    pub fn required(&self) -> &[Vec<u8>] {
        &self.required
    }

    /// Returns `true` when `anyPolicy` remained valid at the leaf.
    #[inline]
    #[must_use]
    pub const fn any_policy(&self) -> bool {
        self.any_policy
    }

    /// Returns `true` when explicit policy was required anywhere on the path.
    #[inline]
    #[must_use]
    pub const fn explicit_required(&self) -> bool {
        self.explicit_required
    }

    /// Returns `true` when every required policy is asserted by the leaf.
    #[inline]
    #[must_use]
    pub const fn required_satisfied(&self) -> bool {
        self.required_satisfied
    }

    /// Returns `true` when any policy information was present.
    #[inline]
    #[must_use]
    pub const fn has_policy_data(&self) -> bool {
        self.has_policy_data
    }

    /// Returns the number of policy-tree nodes at the leaf.
    #[inline]
    #[must_use]
    pub const fn node_count(&self) -> usize {
        self.node_count
    }

    /// Returns the number of qualifiers carried by leaf tree nodes.
    #[inline]
    #[must_use]
    pub const fn qualifier_count(&self) -> usize {
        self.qualifier_count
    }

    /// Returns `true` when a node cap truncated the tree.
    #[inline]
    #[must_use]
    pub const fn truncated(&self) -> bool {
        self.truncated
    }

    /// Returns `true` when policy processing does not invalidate the path.
    #[inline]
    #[must_use]
    pub fn acceptable(&self) -> bool {
        !self.truncated && (!self.explicit_required || !self.valid_policies.is_empty())
    }

    /// Returns `true` when policy processing and required policies pass.
    #[inline]
    #[must_use]
    pub fn ok(&self) -> bool {
        self.required_satisfied && self.acceptable()
    }
}

/// Evaluates certificate policies over a leaf-first chain.
///
/// Self-issued certificates are skipped for policy processing, matching the
/// RFC 5280 treatment of trust anchors. Required OIDs are checked against the
/// leaf's `certificatePolicies` extension.
#[inline]
#[must_use]
pub fn evaluate(certificates: &[CertificateSummary], required: &[Vec<u8>]) -> PolicyEvaluation {
    let mut nodes = vec![Node {
        policy: oid::ANY_POLICY.to_vec(),
        qualifiers: Vec::new(),
    }];
    let mut explicit_required = !required.is_empty();
    let mut any_allowed = true;
    let mut mapping_allowed = true;
    let mut has_policy_data = !required.is_empty();
    let mut truncated = false;

    for (depth, certificate) in certificates.iter().rev().enumerate() {
        if certificate.self_issued() && !certificate_has_policy_data(certificate) {
            continue;
        }
        let depth = u32::try_from(depth).unwrap_or(u32::MAX);
        if let Some(constraints) = certificate.policy_constraints() {
            has_policy_data = true;
            if constraints
                .require_explicit_policy()
                .is_some_and(|limit| depth >= limit)
            {
                explicit_required = true;
            }
            if constraints
                .inhibit_policy_mapping()
                .is_some_and(|limit| depth >= limit)
            {
                mapping_allowed = false;
            }
        }
        if certificate
            .inhibit_any_policy()
            .is_some_and(|limit| depth >= limit)
        {
            has_policy_data = true;
            any_allowed = false;
        }
        if certificate.certificate_policies().is_some()
            || !certificate.policy_mapping_pairs().is_empty()
        {
            has_policy_data = true;
        }
        let (next, level_truncated) =
            expand_level(&nodes, certificate, any_allowed, mapping_allowed);
        truncated |= level_truncated;
        if next.is_empty() {
            nodes.clear();
            break;
        }
        nodes = next;
    }

    if explicit_required
        && certificates
            .first()
            .is_some_and(|certificate| certificate.certificate_policies().is_none())
    {
        nodes.clear();
    }

    let mut valid_policies = Vec::new();
    let mut any_policy = false;
    let mut qualifier_count = 0_usize;
    for node in &nodes {
        if node.policy == oid::ANY_POLICY {
            any_policy = true;
        } else if !valid_policies.iter().any(|policy| policy == &node.policy) {
            valid_policies.push(node.policy.clone());
        }
        qualifier_count = qualifier_count.saturating_add(node.qualifiers.len());
    }

    PolicyEvaluation {
        valid_policies,
        required: required.to_vec(),
        any_policy,
        explicit_required,
        required_satisfied: required_satisfied(certificates, required),
        has_policy_data,
        node_count: nodes.len(),
        qualifier_count,
        truncated,
    }
}

struct Node {
    policy: Vec<u8>,
    qualifiers: Vec<super::probe::PolicyQualifierSummary>,
}

fn expand_level(
    nodes: &[Node],
    certificate: &CertificateSummary,
    any_allowed: bool,
    mapping_allowed: bool,
) -> (Vec<Node>, bool) {
    let Some(policies) = certificate.certificate_policies() else {
        return (Vec::new(), false);
    };
    let has_any = policies.has_any_policy() && any_allowed;
    let explicit: Vec<(usize, &[u8])> = policies
        .oids()
        .iter()
        .enumerate()
        .filter(|(_, policy)| policy.as_slice() != oid::ANY_POLICY)
        .map(|(index, policy)| (index, policy.as_slice()))
        .collect();
    let mut next = Vec::new();
    let mut truncated = false;

    for node in nodes {
        if node.policy == oid::ANY_POLICY {
            for (index, policy) in &explicit {
                push_node(
                    &mut next,
                    policy.to_vec(),
                    qualifiers_for(policies, *index),
                    &mut truncated,
                );
                if mapping_allowed {
                    for mapping in certificate.policy_mapping_pairs() {
                        if mapping.issuer() == *policy && mapping.subject() != oid::ANY_POLICY {
                            push_node(
                                &mut next,
                                mapping.subject().to_vec(),
                                qualifiers_for_oid(policies, mapping.subject()),
                                &mut truncated,
                            );
                        }
                    }
                }
            }
            if has_any {
                push_node(
                    &mut next,
                    oid::ANY_POLICY.to_vec(),
                    node.qualifiers.clone(),
                    &mut truncated,
                );
            }
            continue;
        }

        let mut mapped = false;
        if mapping_allowed {
            for mapping in certificate.policy_mapping_pairs() {
                if mapping.issuer() == node.policy.as_slice()
                    && mapping.subject() != oid::ANY_POLICY
                {
                    push_node(
                        &mut next,
                        mapping.subject().to_vec(),
                        qualifiers_for_oid(policies, mapping.subject()),
                        &mut truncated,
                    );
                    mapped = true;
                }
            }
        }
        if mapped {
            continue;
        }
        if let Some((index, _)) = explicit
            .iter()
            .find(|(_, policy)| *policy == node.policy.as_slice())
        {
            push_node(
                &mut next,
                node.policy.clone(),
                qualifiers_for(policies, *index),
                &mut truncated,
            );
        } else if has_any {
            push_node(
                &mut next,
                node.policy.clone(),
                node.qualifiers.clone(),
                &mut truncated,
            );
        }
    }

    (next, truncated)
}

fn push_node(
    nodes: &mut Vec<Node>,
    policy: Vec<u8>,
    qualifiers: Vec<super::probe::PolicyQualifierSummary>,
    truncated: &mut bool,
) {
    if nodes.len() >= MAX_POLICY_NODES {
        *truncated = true;
        return;
    }
    if nodes.iter().any(|node| node.policy == policy) {
        return;
    }
    nodes.push(Node { policy, qualifiers });
}

fn qualifiers_for(
    policies: &crate::probe::CertificatePoliciesSummary,
    index: usize,
) -> Vec<crate::probe::PolicyQualifierSummary> {
    policies
        .qualifiers()
        .get(index)
        .cloned()
        .unwrap_or_default()
}

fn qualifiers_for_oid(
    policies: &crate::probe::CertificatePoliciesSummary,
    oid_value: &[u8],
) -> Vec<crate::probe::PolicyQualifierSummary> {
    policies
        .oids()
        .iter()
        .position(|candidate| candidate.as_slice() == oid_value)
        .map_or_else(Vec::new, |index| qualifiers_for(policies, index))
}

fn certificate_has_policy_data(certificate: &CertificateSummary) -> bool {
    certificate.certificate_policies().is_some()
        || certificate.policy_constraints().is_some()
        || certificate.inhibit_any_policy().is_some()
        || !certificate.policy_mapping_pairs().is_empty()
}

fn required_satisfied(certificates: &[CertificateSummary], required: &[Vec<u8>]) -> bool {
    if required.is_empty() {
        return true;
    }
    certificates
        .first()
        .and_then(CertificateSummary::certificate_policies)
        .is_some_and(|policies| {
            required.iter().all(|policy| {
                policies.has_any_policy()
                    || policies.oids().iter().any(|candidate| candidate == policy)
            })
        })
}

/// Parses a dotted-decimal OID into DER content bytes.
///
/// # Errors
///
/// Returns `None` for malformed, oversized, or out-of-range OIDs.
#[inline]
#[must_use]
pub fn oid_to_der(text: &str) -> Option<Vec<u8>> {
    if text.is_empty() || text.len() > MAX_OID_TEXT_BYTES {
        return None;
    }
    let mut parts = text.split('.');
    let first = parse_component(parts.next()?)?;
    let second = parse_component(parts.next()?)?;
    if first > 2 || (first < 2 && second > 39) {
        return None;
    }
    let first_arc = first.checked_mul(40)?.checked_add(second)?;
    let mut output = Vec::new();
    encode_component(first_arc, &mut output)?;
    let mut count = 2_usize;
    for part in parts {
        if count >= MAX_OID_COMPONENTS {
            return None;
        }
        let component = parse_component(part)?;
        encode_component(component, &mut output)?;
        count = count.checked_add(1)?;
    }
    if count < 2 {
        return None;
    }
    Some(output)
}

fn parse_component(text: &str) -> Option<u64> {
    if text.is_empty() || !text.bytes().all(|byte| byte.is_ascii_digit()) {
        return None;
    }
    text.parse().ok()
}

fn encode_component(value: u64, output: &mut Vec<u8>) -> Option<()> {
    let mut bytes = Vec::new();
    let mut remaining = value;
    loop {
        bytes.push(u8::try_from(remaining & 0x7f).ok()?);
        remaining >>= 7;
        if remaining == 0 {
            break;
        }
    }
    let last = bytes.len().saturating_sub(1);
    for (index, byte) in bytes.iter().rev().enumerate() {
        let mut encoded = *byte;
        if index < last {
            encoded |= 0x80;
        }
        output.push(encoded);
    }
    Some(())
}

#[cfg(test)]
mod tests {
    #![allow(
        clippy::arithmetic_side_effects,
        clippy::expect_used,
        clippy::float_arithmetic,
        clippy::indexing_slicing,
        clippy::panic,
        clippy::unwrap_used
    )]

    use super::{evaluate, oid_to_der};
    use sk3w3r_core::x509::oid;

    #[test]
    fn encodes_known_oids() {
        assert_eq!(
            oid_to_der("1.2.840.113549.1.1.11").expect("oid"),
            oid::SHA256_WITH_RSA
        );
        assert_eq!(
            oid_to_der("2.5.29.32").expect("oid"),
            oid::CERTIFICATE_POLICIES
        );
        assert_eq!(oid_to_der("2.5.29.32.0").expect("oid"), oid::ANY_POLICY);
        assert!(oid_to_der("").is_none());
        assert!(oid_to_der("3.1").is_none());
        assert!(oid_to_der("1.40").is_none());
        assert!(oid_to_der("1..2").is_none());
        assert!(oid_to_der("1.2.x").is_none());
    }

    #[test]
    fn evaluates_policy_mapping_and_required_leaf_policies() {
        let leaf = crate::probe::CertificateSummary::from_der(include_bytes!(
            "../tests/fixtures/policy_leaf.der"
        ))
        .expect("leaf");
        let ca = crate::probe::CertificateSummary::from_der(include_bytes!(
            "../tests/fixtures/policy_ca.der"
        ))
        .expect("ca");
        let chain = [leaf, ca];

        let required = vec![vec![0x2a, 0x03, 0x05]];
        let evaluation = evaluate(&chain, &required);
        assert!(evaluation.has_policy_data());
        assert!(evaluation.required_satisfied());
        assert!(evaluation.ok());
        assert_eq!(evaluation.valid_policies(), &[vec![0x2a, 0x03, 0x05]]);

        let required = vec![vec![0x2a, 0x03, 0x04]];
        let evaluation = evaluate(&chain, &required);
        assert!(!evaluation.required_satisfied());
        assert!(!evaluation.ok());
    }

    #[test]
    fn any_policy_inhibit_and_explicit_require_edges() {
        let any_ca = crate::probe::CertificateSummary::from_der(include_bytes!(
            "../tests/fixtures/policy_any_ca.der"
        ))
        .expect("any ca");
        let any_leaf = crate::probe::CertificateSummary::from_der(include_bytes!(
            "../tests/fixtures/policy_any_leaf.der"
        ))
        .expect("any leaf");
        let evaluation = evaluate(&[any_leaf, any_ca], &[vec![0x2a, 0x03, 0x04]]);
        assert!(evaluation.ok());
        assert!(
            evaluation.any_policy()
                || evaluation
                    .valid_policies()
                    .contains(&vec![0x2a, 0x03, 0x04])
        );

        let inhibit_ca = crate::probe::CertificateSummary::from_der(include_bytes!(
            "../tests/fixtures/policy_inhibit_any_ca.der"
        ))
        .expect("inhibit ca");
        let any_only = crate::probe::CertificateSummary::from_der(include_bytes!(
            "../tests/fixtures/policy_any_only_leaf.der"
        ))
        .expect("any only leaf");
        let evaluation = evaluate(&[any_only, inhibit_ca], &[vec![0x2a, 0x03, 0x04]]);
        assert!(!evaluation.ok());

        let require_ca = crate::probe::CertificateSummary::from_der(include_bytes!(
            "../tests/fixtures/policy_require_ca.der"
        ))
        .expect("require ca");
        let empty_leaf = crate::probe::CertificateSummary::from_der(include_bytes!(
            "../tests/fixtures/policy_empty_leaf.der"
        ))
        .expect("empty leaf");
        let evaluation = evaluate(&[empty_leaf, require_ca], &[]);
        assert!(evaluation.explicit_required());
        assert!(!evaluation.acceptable());
    }

    #[test]
    fn evaluates_a_chain_without_policies() {
        let certificate = crate::probe::CertificateSummary::from_der(include_bytes!(
            "../tests/fixtures/leaf.der"
        ))
        .expect("certificate");
        let certificates = [certificate];
        let evaluation = evaluate(&certificates, &[]);
        assert!(!evaluation.has_policy_data());
        assert_eq!(evaluation.valid_policies().len(), 0);
        assert!(evaluation.ok());

        let required = vec![oid::ANY_POLICY.to_vec()];
        let evaluation = evaluate(&certificates, &required);
        assert!(evaluation.has_policy_data());
        assert!(!evaluation.required_satisfied());
        assert!(!evaluation.ok());
    }
}
