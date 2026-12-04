//! Per-session wire layout state: OPEN alternatives per direction, the
//! caller-scoped generation and the explicit peer relationship. This is the
//! one owner that derives the `LayoutContext` the wire parsers receive, for
//! captured messages and for BGP messages embedded in MRT and BMP records.
use crate::model::status::PeerRelationship;
use crate::wire::producer::{add, cap, identity, mul, Budget};
use crate::wire::{LayoutContext, OpenState};
use pcap_evidence_core::json::Json;
use pcap_evidence_core::{Error, Result};
use std::collections::{BTreeMap, BTreeSet};

#[derive(Clone, Debug, Eq, PartialEq)]
pub(crate) struct SessionScope {
    pub(crate) source_id: String,
    pub(crate) session: u64,
    pub(crate) capture: [u8; 32],
}

#[derive(Clone, Debug, Default, Eq, PartialEq)]
pub struct SessionState {
    pub(crate) generation: u64,
    pub(crate) opens: BTreeMap<u8, Vec<OpenState>>,
    pub(crate) scope: Option<SessionScope>,
    pub(crate) peer_relationship: PeerRelationship,
    pub(crate) peer_relationship_configured: bool,
}

impl SessionState {
    /// Configure RFC 7606 handling for attributes whose disposition depends on
    /// whether this is an internal or external peer. The default is `Unknown`.
    pub fn set_peer_relationship(&mut self, relationship: PeerRelationship) {
        self.peer_relationship = relationship;
        self.peer_relationship_configured = true;
    }

    /// Returns the explicitly configured peer relationship, or `Unknown`.
    pub fn peer_relationship(&self) -> PeerRelationship {
        self.peer_relationship
    }

    pub fn reset(&mut self) -> Result<()> {
        self.generation = self
            .generation
            .checked_add(1)
            .ok_or_else(|| Error::limit("bgp_generation"))?;
        self.opens.clear();
        Ok(())
    }
    /// Caller-visible generation counter, not an inferred endpoint epoch.
    pub fn generation(&self) -> u64 {
        self.generation
    }

    /// Compatibility helper for the advertised width, NOT negotiated width.
    /// Production parsing uses producer::width_evidence instead.
    pub(crate) fn asn_width(&self, direction: u8) -> usize {
        self.unambiguous_open(direction)
            .and_then(|open| open.four_octet_asn)
            .map_or(2, |_| 4)
    }

    /// Distinct source witnesses may repeat identical accepted wire content.
    /// Different complete OPEN bytes remain alternatives within this generation.
    pub(crate) fn unambiguous_open(&self, direction: u8) -> Option<&OpenState> {
        let opens = self.opens.get(&direction)?;
        let first = opens.first()?;
        opens
            .iter()
            .all(|open| !open.ambiguous && open.message_sha256 == first.message_sha256)
            .then_some(first)
    }
}

/// An offline grammar hypothesis requires one complete, unambiguous OPEN on
/// each side of the same source/session. It establishes no endpoint state.
pub(crate) fn layout_evidence(state: &SessionState, scoped: bool) -> (LayoutContext, &'static str) {
    let mut context = LayoutContext {
        peer_relationship: state.peer_relationship,
        peer_relationship_configured: state.peer_relationship_configured,
        ..LayoutContext::default()
    };
    let families = [(1u16, 1u8), (1, 2), (2, 1), (2, 2)];
    let unresolved = |context: &mut LayoutContext| {
        let mut observed = BTreeSet::new();
        for open in state.opens.values().flatten() {
            observed.extend(open.capabilities.add_path.keys().copied());
            if open.capabilities.add_path_malformed {
                observed.extend(families);
            }
        }
        for sender in [0, 1] {
            for (afi, safi) in &observed {
                context.unresolved_add_path.insert((sender, *afi, *safi));
            }
        }
    };
    if !scoped {
        return (context, "missing_scope");
    }
    if state.opens.keys().any(|direction| {
        state
            .unambiguous_open(*direction)
            .is_none_or(|open| !open.capabilities.valid)
    }) {
        unresolved(&mut context);
        return (context, "ambiguous_open_evidence");
    }
    let (Some(a), Some(b)) = (state.unambiguous_open(0), state.unambiguous_open(1)) else {
        unresolved(&mut context);
        return (context, "missing_open_evidence");
    };
    let (a, b) = (&a.capabilities, &b.capabilities);
    context.asn_width = if a.four_octet_asn.is_some() && b.four_octet_asn.is_some() {
        4
    } else {
        2
    };
    context.mp = a.mp.intersection(&b.mp).copied().collect();
    context.unsupported_ipv6_next_hop_layout =
        a.unsupported_ipv6_next_hop_layout || b.unsupported_ipv6_next_hop_layout;
    context.extended_messages = a.extended_messages && b.extended_messages;
    if b.extended_messages {
        context.extended_message_senders.insert(0);
    }
    if a.extended_messages {
        context.extended_message_senders.insert(1);
    }
    context.enhanced_refresh = a.enhanced_refresh && b.enhanced_refresh;
    if b.enhanced_refresh {
        context.enhanced_refresh_senders.insert(0);
    }
    if a.enhanced_refresh {
        context.enhanced_refresh_senders.insert(1);
    }
    let advertised: BTreeSet<_> = a
        .add_path
        .keys()
        .chain(b.add_path.keys())
        .copied()
        .collect();
    for (afi, safi) in advertised {
        let a_mode = a.add_path.get(&(afi, safi)).copied();
        let b_mode = b.add_path.get(&(afi, safi)).copied();
        match (a_mode, b_mode) {
            (Some(a), Some(b)) => {
                if a & 2 != 0 && b & 1 != 0 {
                    context.add_path.insert((0, afi, safi));
                }
                if b & 2 != 0 && a & 1 != 0 {
                    context.add_path.insert((1, afi, safi));
                }
            }
            // With two complete valid OPENs, absence is definite: the
            // sender/receiver pair cannot support ADD-PATH for this family.
            _ => {}
        }
    }
    let basis = if context.asn_width == 4 {
        "both_four_octet_advertisements"
    } else {
        "two_octet_bilateral_advertisements"
    };
    (context, basis)
}

pub(crate) fn session_json(state: &SessionState, scoped: bool) -> Json {
    let (context, basis) = layout_evidence(state, scoped);
    let width = context.asn_width;
    Json::object([
        ("schema", "pcap-evidence.bgp.producer-context.v1".into()),
        ("scope_bound", scoped.into()),
        (
            "asn_width",
            if width == 0 { Json::Null } else { width.into() },
        ),
        ("asn_width_basis", basis.into()),
        (
            "capability_layout",
            Json::object([
                (
                    "multiprotocol",
                    Json::array(context.mp.iter().map(|(afi, safi)| {
                        Json::object([("afi", (*afi).into()), ("safi", (*safi).into())])
                    })),
                ),
                (
                    "add_path",
                    Json::array(context.add_path.iter().map(|(direction, afi, safi)| {
                        Json::object([
                            ("direction", (*direction).into()),
                            ("afi", (*afi).into()),
                            ("safi", (*safi).into()),
                        ])
                    })),
                ),
                (
                    "unresolved_add_path",
                    Json::array(context.unresolved_add_path.iter().map(
                        |(direction, afi, safi)| {
                            Json::object([
                                ("direction", (*direction).into()),
                                ("afi", (*afi).into()),
                                ("safi", (*safi).into()),
                            ])
                        },
                    )),
                ),
                ("extended_messages", context.extended_messages.into()),
                (
                    "extended_message_senders",
                    Json::array(
                        context
                            .extended_message_senders
                            .iter()
                            .map(|direction| (*direction).into()),
                    ),
                ),
                ("enhanced_refresh", context.enhanced_refresh.into()),
                (
                    "enhanced_refresh_senders",
                    Json::array(
                        context
                            .enhanced_refresh_senders
                            .iter()
                            .map(|direction| (*direction).into()),
                    ),
                ),
                ("basis", basis.into()),
            ]),
        ),
        (
            "open_sides",
            if scoped {
                Json::array(state.opens.iter().map(|(direction, opens)| {
                    Json::object([
                        ("direction", (*direction).into()),
                        (
                            "advertised_asn_width",
                            if state.unambiguous_open(*direction).is_some() {
                                state.asn_width(*direction).into()
                            } else {
                                Json::Null
                            },
                        ),
                        (
                            "observations",
                            Json::array(opens.iter().map(|o| o.witness.value.clone())),
                        ),
                    ])
                }))
            } else {
                Json::Array(Vec::new())
            },
        ),
        ("negotiation_established", false.into()),
        ("endpoint_state_established", false.into()),
        ("source_authority_established", false.into()),
        ("causality_established", false.into()),
    ])
}

/// Recheck the retained session state under the caller's current limits.
pub(crate) fn retained_charge(budget: &mut Budget<'_>, state: &SessionState) -> Result<usize> {
    let limits = budget.limits();
    cap(state.opens.len(), limits.active, "bgp_producer_active")?;
    let mut bytes = 64usize;
    let mut nodes = 0usize;
    let mut refs = 0usize;
    let mut occurrences = 0usize;
    if let Some(scope) = &state.scope {
        identity(&scope.source_id, limits)?;
        bytes = add(bytes, scope.source_id.len())?;
    }
    for open in state.opens.values().flatten() {
        occurrences = add(occurrences, 1)?;
        nodes = add(nodes, open.witness.nodes)?;
        refs = add(refs, open.witness.references)?;
        // Include typed lookup structures as well as the immutable JSON witness.
        let lookups = add(
            mul(open.capabilities.mp.len(), 48)?,
            mul(open.capabilities.add_path.len(), 64)?,
        )?;
        bytes = add(bytes, add(add(open.witness.encoded_bytes, 256)?, lookups)?)?;
    }
    cap(occurrences, limits.elements, "bgp_producer_open_records")?;
    cap(nodes, limits.fields, "bgp_producer_fields")?;
    cap(refs, limits.spans, "bgp_producer_spans")?;
    cap(bytes, limits.retained_bytes, "bgp_producer_retained")?;
    budget.charge(mul(bytes, 4)?)?;
    Ok(bytes)
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::wire::producer::{CapabilitySet, OpenWitness};
    use pcap_evidence_core::sha256;

    #[test]
    fn bilateral_layout_requires_both_open_witnesses_and_directional_modes() {
        let make = |asn: u32, mode| OpenState {
            message_sha256: sha256::digest(&asn.to_be_bytes()),
            autonomous_system: 23_456, // AS_TRANS for the four-octet test values.
            four_octet_asn: Some(asn),
            capabilities: CapabilitySet {
                four_octet_asn: Some(asn),
                add_path: BTreeMap::from([((1, 1), mode)]),
                valid: true,
                ..CapabilitySet::default()
            },
            capability_issues: Vec::new(),
            ambiguous: false,
            capability_occurrences: Vec::new(),
            witness: OpenWitness {
                value: Json::Null,
                encoded_bytes: 0,
                nodes: 0,
                references: 0,
            },
        };
        let mut state = SessionState::default();
        state.opens.insert(0, vec![make(70000, 2)]);
        let (one, basis) = layout_evidence(&state, true);
        assert_eq!(basis, "missing_open_evidence");
        assert_eq!(one.asn_width, 0);
        assert!(one.unresolved_add_path.contains(&(0, 1, 1)));
        assert!(!one.unresolved_add_path.contains(&(0, 2, 1)));
        state.opens.insert(1, vec![make(80000, 1)]);
        let (both, basis) = layout_evidence(&state, true);
        assert_eq!(basis, "both_four_octet_advertisements");
        assert_eq!(both.asn_width, 4);
        assert!(both.add_path.contains(&(0, 1, 1)));
        assert!(!both.add_path.contains(&(1, 1, 1)));
        assert!(both.unresolved_add_path.is_empty());
    }
}
