//! Transactional captured producer. All source identities are caller labels;
//! advertisements and bounded layout interpretations are never negotiated truth.
use super::{
    parse_as_path, payload_sha256, pcap_evidence, AsPathSegment, AttributeRange, OpenState,
    PathAttributes, PcapMetadata, Prefix,
};
use crate::budget::{walk, JsonCharges, Meter};
use crate::model::message::CapabilityOccurrence;
use crate::model::source::readable_label;
use crate::model::status::Repetition;
use crate::render::claims;
use crate::render::route_evidence_v2 as render;
use pcap_evidence_core::depth::{bad, be16, be32, need, Limits};
use pcap_evidence_core::json::Integer;
use pcap_evidence_core::json::Json;
use pcap_evidence_core::provenance::EvidenceBytes;
use pcap_evidence_core::{sha256, Error, ErrorCode, Result};
use std::collections::{BTreeMap, BTreeSet};
use std::net::Ipv4Addr;

/// No OPEN payload is retained: unknown parameters/capabilities are hash-only.
#[derive(Clone, Debug, Eq, PartialEq)]
pub(crate) struct OpenWitness {
    pub(crate) value: Json,
    pub(crate) encoded_bytes: usize,
    pub(crate) nodes: usize,
    pub(crate) references: usize,
}

/// Parsed advertisements from one OPEN, never a negotiated endpoint state.
#[derive(Clone, Debug, Default, Eq, PartialEq)]
pub(crate) struct CapabilitySet {
    pub four_octet_asn: Option<u32>,
    pub mp: BTreeSet<(u16, u8)>,
    pub add_path: BTreeMap<(u16, u8), u8>,
    pub add_path_malformed: bool,
    pub extended_messages: bool,
    pub enhanced_refresh: bool,
    // Retain an unsupported layout modifier without interpreting its grammar.
    pub unsupported_ipv6_next_hop_layout: bool,
    pub valid: bool,
}

#[derive(Debug, Default)]
pub(crate) struct Size {
    nodes: usize,
    references: usize,
    encoded_bound: usize,
}

/// Conservative logical accounting. This is not an allocator or CPU sandbox.
pub(crate) struct Budget<'a> {
    limits: &'a Limits,
    work: Meter,
}
impl<'a> Budget<'a> {
    pub(crate) fn new(limits: &'a Limits) -> Self {
        Self {
            limits,
            work: Meter::with_overflow(limits.work, "bgp_producer_work", "bgp_producer_arithmetic"),
        }
    }
    pub(crate) fn limits(&self) -> &'a Limits {
        self.limits
    }
    pub(crate) fn charge(&mut self, amount: usize) -> Result<()> {
        self.work.charge(amount)
    }
    fn tree(&mut self, value: &Json) -> Result<Size> {
        let mut charges = Tree {
            budget: self,
            size: Size::default(),
        };
        walk(value, 1, &mut charges)?;
        Ok(charges.size)
    }
    pub(crate) fn encode(&mut self, value: &Json, max: usize) -> Result<(String, Size)> {
        let size = self.tree(value)?;
        // Reserve escaping, traversal and serialization work before encoding.
        self.charge(size.encoded_bound)?;
        Ok((value.encode_bounded(max)?, size))
    }
    pub(crate) fn routes(
        &mut self,
        count: usize,
        attrs: &PathAttributes,
        ranges: &[AttributeRange],
        shared_output: bool,
    ) -> Result<()> {
        cap(count, self.limits.elements, "bgp_producer_routes")?;
        let fields = if shared_output {
            render::shared_attributes(attrs)
        } else {
            render::attributes(attrs)
        };
        let (encoded, stats) = self.encode(&fields, self.limits.input_bytes)?;
        let mut nodes = add(stats.nodes, 12)?;
        let mut bytes = add(encoded.len(), 256)?;
        let mut values = attrs.as_path.len();
        for segment in &attrs.as_path {
            values = add(values, segment.values.len())?;
        }
        for n in [
            attrs.communities.len(),
            attrs.cluster_list.len(),
            attrs.mp_reach.len(),
            attrs.mp_unreach.len(),
            ranges.len(),
        ] {
            values = add(values, n)?;
        }
        cap(
            values,
            self.limits.elements,
            "bgp_producer_attribute_values",
        )?;
        for range in ranges {
            let compact;
            let value = if shared_output && matches!(range.code, 14 | 15) {
                compact = render::compact_mp_decoded(range.code, &range.value);
                &compact
            } else {
                &range.value
            };
            let (v, s) = self.encode(value, self.limits.input_bytes)?;
            nodes = add(nodes, add(s.nodes, 12)?)?;
            bytes = add(bytes, add(v.len(), 512)?)?;
            if let Some(raw) = &range.value_hex {
                nodes = add(nodes, 1)?;
                bytes = add(bytes, add(raw.len(), 2)?)?;
            }
        }
        if shared_output {
            // Shared-attribute v3 emits attributes and ranges once per UPDATE
            // and one compact entry per route (O(A + N) instead of O(A * N)).
            let total_nodes = add(nodes, mul(count, 24)?)?;
            let total_bytes = add(bytes, mul(count, 512)?)?;
            cap(total_nodes, self.limits.fields, "bgp_producer_route_fields")?;
            cap(
                total_bytes,
                self.limits.retained_bytes,
                "bgp_producer_route_retained",
            )?;
            self.charge(mul(total_bytes, 4)?)
        } else {
            // Bound per-route attribute replication BEFORE cloning typed records.
            cap(
                mul(nodes, add(count, 1)?)?,
                self.limits.fields,
                "bgp_producer_route_fields",
            )?;
            cap(
                mul(bytes, add(count, 1)?)?,
                self.limits.retained_bytes,
                "bgp_producer_route_retained",
            )?;
            self.charge(mul(mul(bytes, add(count, 1)?)?, 4)?)
        }
    }
}

/// The producer's charges for an output tree: depth, nodes, string size,
/// container width, duplicate keys, span references, an encoded-size bound of
/// 24 bytes per node and 6 per string or key byte, and traversal work.
struct Tree<'b, 'a> {
    budget: &'b mut Budget<'a>,
    size: Size,
}
impl JsonCharges for Tree<'_, '_> {
    type Error = Error;
    const UNIQUE_KEYS: bool = true;
    fn node(&mut self, value: &Json, depth: usize) -> Result<()> {
        let limits = self.budget.limits;
        cap(depth, limits.depth, "bgp_producer_depth")?;
        self.size.nodes = add(self.size.nodes, 1)?;
        cap(self.size.nodes, limits.fields, "bgp_producer_fields")?;
        self.budget.charge(1)?;
        self.size.encoded_bound = add(self.size.encoded_bound, 24)?;
        match value {
            Json::String(s) => {
                cap(s.len(), limits.input_bytes, "bgp_producer_string")?;
                self.budget.charge(s.len())?;
                self.size.encoded_bound = add(self.size.encoded_bound, mul(s.len(), 6)?)?;
            }
            Json::Array(items) => cap(items.len(), limits.fields, "bgp_producer_fields")?,
            Json::Object(items) => cap(items.len(), limits.fields, "bgp_producer_fields")?,
            _ => {}
        }
        Ok(())
    }
    fn member(&mut self, key: &'static str, value: &Json, fresh: bool) -> Result<()> {
        self.budget.charge(key.len())?;
        if !fresh {
            return Err(bad("bgp_producer_duplicate_key", 0, "duplicate output key"));
        }
        self.size.encoded_bound = add(self.size.encoded_bound, mul(key.len(), 6)?)?;
        if matches!(key, "spans" | "packets") {
            if let Json::Array(refs) = value {
                self.size.references = add(self.size.references, refs.len())?;
                cap(
                    self.size.references,
                    self.budget.limits.spans,
                    "bgp_producer_spans",
                )?;
            }
        }
        Ok(())
    }
}

pub(crate) fn add(a: usize, b: usize) -> Result<usize> {
    crate::util::checked_add(a, b, "bgp_producer_arithmetic")
}
pub(crate) fn mul(a: usize, b: usize) -> Result<usize> {
    a.checked_mul(b)
        .ok_or_else(|| Error::limit("bgp_producer_arithmetic"))
}
pub(crate) fn cap(value: usize, limit: usize, field: &'static str) -> Result<()> {
    if value > limit {
        Err(Error::limit(field))
    } else {
        Ok(())
    }
}
pub(crate) fn identity(value: &str, limits: &Limits) -> Result<()> {
    cap(
        value.len(),
        limits.input_bytes.min(1024),
        "bgp_producer_identity_bytes",
    )?;
    if !readable_label(value) {
        return Err(bad(
            "bgp_producer_identity",
            0,
            "nonempty control-free identity required",
        ));
    }
    Ok(())
}
fn metadata_json(m: &PcapMetadata) -> Json {
    Json::object([
        ("source_id", m.source_id.clone().into()),
        ("record_id", m.record_id.clone().into()),
        (
            "session",
            m.session.map_or(Json::Null, |s| s.to_string().into()),
        ),
        ("direction", m.direction.map_or(Json::Null, Json::from)),
        ("peer", m.peer.clone().map_or(Json::Null, Json::from)),
        ("local", m.local.clone().map_or(Json::Null, Json::from)),
        (
            "observed_at_ns",
            m.observed_at_ns
                .map_or(Json::Null, |n| n.to_string().into()),
        ),
    ])
}

fn tuple_range(start: usize, end: usize) -> Json {
    Json::object([("start", start.json()), ("end", end.json())])
}

/// Decode only grammars declared by this producer. The enclosing occurrence
/// always carries the original byte range and digest, including invalid data.
fn capability_value(code: u8, value: &[u8], start: usize) -> (Json, Json, &'static str) {
    let len = value.len();
    let invalid = |reason| (Json::Null, Json::from(false), reason);
    match code {
        1 if len == 4 => (
            Json::object([
                ("kind", "multiprotocol".into()),
                ("afi", u16::from_be_bytes([value[0], value[1]]).into()),
                ("reserved", value[2].into()),
                ("safi", value[3].into()),
                ("range", tuple_range(start, start + 4)),
            ]),
            true.into(),
            "valid",
        ),
        1 => invalid("invalid_length"),
        2 | 6 | 70 if len == 0 => (
            Json::object([(
                "kind",
                match code {
                    2 => "route_refresh",
                    6 => "extended_messages",
                    _ => "enhanced_route_refresh",
                }
                .into(),
            )]),
            true.into(),
            "valid",
        ),
        2 | 6 | 70 => invalid("invalid_length"),
        65 if len == 4 && value == [0, 0, 0, 0] => invalid("as_zero"),
        65 if len == 4 => (
            u32::from_be_bytes([value[0], value[1], value[2], value[3]]).into(),
            true.into(),
            "valid",
        ),
        65 => invalid("invalid_length"),
        64 if len >= 2 && (len - 2) % 4 == 0 => {
            let header = u16::from_be_bytes([value[0], value[1]]);
            let families = Json::array(value[2..].chunks_exact(4).enumerate().map(|(i, tuple)| {
                Json::object([
                    ("afi", u16::from_be_bytes([tuple[0], tuple[1]]).into()),
                    ("safi", tuple[2].into()),
                    ("flags", tuple[3].into()),
                    ("forwarding_state", (tuple[3] & 0x80 != 0).into()),
                    ("range", tuple_range(start + 2 + i * 4, start + 6 + i * 4)),
                ])
            }));
            (
                Json::object([
                    ("kind", "graceful_restart".into()),
                    ("restart_flags", ((header >> 12) as u8).into()),
                    ("restart_state", (header & 0x8000 != 0).into()),
                    ("restart_time_seconds", (header & 0x0fff).into()),
                    ("families", families),
                ]),
                true.into(),
                "valid",
            )
        }
        64 => invalid("invalid_length"),
        71 if len % 7 == 0 => {
            let families = Json::array(value.chunks_exact(7).enumerate().map(|(i, tuple)| {
                Json::object([
                    ("afi", u16::from_be_bytes([tuple[0], tuple[1]]).into()),
                    ("safi", tuple[2].into()),
                    ("flags", tuple[3].into()),
                    ("forwarding_state", (tuple[3] & 0x80 != 0).into()),
                    (
                        "stale_time_seconds",
                        ((u32::from(tuple[4]) << 16)
                            | (u32::from(tuple[5]) << 8)
                            | u32::from(tuple[6]))
                        .into(),
                    ),
                    ("range", tuple_range(start + i * 7, start + (i + 1) * 7)),
                ])
            }));
            (
                Json::object([
                    ("kind", "long_lived_graceful_restart".into()),
                    ("families", families),
                ]),
                true.into(),
                "valid",
            )
        }
        71 => invalid("invalid_length"),
        69 if len >= 4
            && len % 4 == 0
            && value
                .chunks_exact(4)
                .all(|tuple| (1..=3).contains(&tuple[3])) =>
        {
            let families = Json::array(value.chunks_exact(4).enumerate().map(|(i, tuple)| {
                Json::object([
                    ("afi", u16::from_be_bytes([tuple[0], tuple[1]]).into()),
                    ("safi", tuple[2].into()),
                    ("mode", tuple[3].into()),
                    ("receive", (tuple[3] & 1 != 0).into()),
                    ("send", (tuple[3] & 2 != 0).into()),
                    ("range", tuple_range(start + i * 4, start + (i + 1) * 4)),
                ])
            }));
            (
                Json::object([("kind", "add_path".into()), ("families", families)]),
                true.into(),
                "valid",
            )
        }
        69 if len == 0 || len % 4 != 0 => invalid("invalid_length"),
        69 => invalid("invalid_send_receive"),
        9 if len == 1 && value[0] <= 4 => (
            Json::object([("kind", "role".into()), ("role", value[0].into())]),
            true.into(),
            "valid",
        ),
        9 if len != 1 => invalid("invalid_length"),
        9 => invalid("unassigned_role_value"),
        _ => (Json::Null, Json::Null, "unknown_capability"),
    }
}

pub(crate) fn field(name: &'static str, start: usize, end: usize) -> Json {
    Json::object([
        ("name", name.into()),
        ("start", start.json()),
        ("end", end.json()),
    ])
}

/// Validate the common BGP message frame without introducing capture evidence.
/// The caller supplies only the capability-derived extended-message bound.
pub(crate) fn validate_message_frame(b: &[u8], extended_message: bool) -> Result<u8> {
    need(b, 19, "bgp_header")?;
    if b[..16] != [255; 16] {
        return Err(bad("bgp_marker", 0, "invalid marker"));
    }
    let length = usize::from(be16(b, 16)?);
    let message_type = b[18];
    let limit = if extended_message && !matches!(message_type, 1 | 4) {
        65535
    } else {
        4096
    };
    if !(19..=limit).contains(&length) {
        return Err(bad(
            "bgp_length",
            16,
            "length outside supported capability boundary",
        ));
    }
    need(b, length, "bgp_message")?;
    if b.len() != length {
        return Err(bad(
            "bgp_message",
            length,
            "expected exactly one framed message",
        ));
    }
    Ok(message_type)
}

pub(crate) fn parse_open(
    bytes: &EvidenceBytes,
    metadata: &PcapMetadata,
    limits: &Limits,
    budget: &mut Budget<'_>,
) -> Result<OpenState> {
    parse_open_body(
        bytes.data(),
        metadata_json(metadata),
        pcap_evidence(bytes),
        limits,
        budget,
    )
}

pub(crate) fn parse_open_imported(
    b: &[u8],
    source: Json,
    evidence: Json,
    limits: &Limits,
) -> Result<OpenState> {
    let mut budget = Budget::new(limits);
    parse_open_body(b, source, evidence, limits, &mut budget)
}

fn parse_open_body(
    b: &[u8],
    source: Json,
    evidence: Json,
    limits: &Limits,
    budget: &mut Budget<'_>,
) -> Result<OpenState> {
    need(b, 29, "bgp_open")?;
    if b[19] != 4 {
        return Err(bad("bgp_version", 19, "only BGP-4 is supported"));
    }
    let extended_options = b[28] != 0 && b.get(29) == Some(&255);
    let (parameters_start, parameters_length, parameter_header) = if extended_options {
        need(b, 32, "bgp_open_extended_options")?;
        (32, usize::from(be16(b, 30)?), 3)
    } else {
        (29, usize::from(b[28]), 2)
    };
    if parameters_start + parameters_length != b.len() {
        return Err(bad(
            "bgp_open_options",
            28,
            "optional extent does not fill OPEN",
        ));
    }
    let mut capabilities = Vec::new();
    let mut parameters = Vec::new();
    let mut occurrences = Vec::new();
    let mut capability_occurrences = Vec::new();
    let mut seen: BTreeMap<u8, BTreeSet<String>> = BTreeMap::new();
    let mut four = None;
    let mut ambiguous = false;
    let mut capability_set = CapabilitySet {
        valid: true,
        ..CapabilitySet::default()
    };
    let mut issues = Vec::new();
    let mut p = parameters_start;
    while p < b.len() {
        need(b, p + parameter_header, "bgp_open_parameter")?;
        let parameter_length = if extended_options {
            usize::from(be16(b, p + 1)?)
        } else {
            usize::from(b[p + 1])
        };
        let end = p + parameter_header + parameter_length;
        if end > b.len() {
            return Err(bad("bgp_open_parameter", p, "parameter exceeds OPEN"));
        }
        cap(
            parameters.len() + occurrences.len() + 1,
            limits.elements,
            "bgp_producer_parameters",
        )?;
        parameters.push(Json::object([
            ("type", b[p].into()),
            ("start", p.json()),
            ("end", end.json()),
            ("value_start", (p + parameter_header).json()),
            (
                "sha256",
                payload_sha256(&b[p + parameter_header..end]).into(),
            ),
            (
                "interpretation",
                if b[p] == 2 {
                    "capability_envelope"
                } else {
                    "unsupported_hash_only"
                }
                .into(),
            ),
        ]));
        if b[p] == 2 {
            let mut q = p + parameter_header;
            while q < end {
                if q + 2 > end {
                    return Err(bad(
                        "bgp_capability",
                        q,
                        "capability header exceeds parameter",
                    ));
                }
                let code = b[q];
                let length = usize::from(b[q + 1]);
                let value_start = q + 2;
                let value_end = value_start + length;
                if value_end > end {
                    return Err(bad("bgp_capability", q, "capability exceeds parameter"));
                }
                budget.charge(
                    occurrences
                        .len()
                        .saturating_mul(70)
                        .saturating_add(length.saturating_mul(16))
                        .saturating_add(256),
                )?;
                cap(
                    occurrences.len() + parameters.len() + 1,
                    limits.elements,
                    "bgp_producer_capabilities",
                )?;
                let hash = payload_sha256(&b[value_start..value_end]);
                let prior = seen.get(&code);
                let repetition = match prior {
                    None => Repetition::First,
                    Some(previous) if previous.len() == 1 && previous.contains(&hash) => {
                        Repetition::DuplicateIdentical
                    }
                    Some(_) => Repetition::Conflicting,
                };
                if prior.is_some() {
                    issues.push("duplicate_capability_code");
                }
                if repetition == Repetition::Conflicting {
                    issues.push("conflicting_capability_values");
                    if matches!(code, 6 | 9 | 65 | 69) {
                        ambiguous = true;
                    }
                }
                seen.entry(code).or_default().insert(hash.clone());
                let (value, valid, reason) =
                    capability_value(code, &b[value_start..value_end], value_start);
                if valid == Json::from(false) {
                    capability_set.valid = false;
                    ambiguous = true;
                    issues.push("invalid_declared_capability_retained");
                    if code == 69 {
                        capability_set.add_path_malformed = true;
                    }
                }
                if valid == Json::Null {
                    // Capability 77 can change IPv6 next-hop layout. Its
                    // unsupported bytes remain hash-only; do not select the
                    // RFC 2545 grammar in the presence of this advertisement.
                    if code == 77 {
                        capability_set.unsupported_ipv6_next_hop_layout = true;
                    }
                    issues.push("unsupported_capability_retained_by_hash");
                } else if valid == Json::from(true) {
                    match code {
                        1 => {
                            capability_set
                                .mp
                                .insert((be16(b, value_start)?, b[value_start + 3]));
                        }
                        6 => capability_set.extended_messages = true,
                        70 => capability_set.enhanced_refresh = true,
                        65 => {
                            let asn = be32(b, value_start)?;
                            if four.is_none() {
                                four = Some(asn);
                            }
                            capability_set.four_octet_asn = Some(asn);
                        }
                        69 => {
                            for tuple in b[value_start..value_end].chunks_exact(4) {
                                let family = (u16::from_be_bytes([tuple[0], tuple[1]]), tuple[2]);
                                if capability_set
                                    .add_path
                                    .insert(family, tuple[3])
                                    .is_some_and(|old| old != tuple[3])
                                {
                                    issues.push("conflicting_add_path_family");
                                    ambiguous = true;
                                }
                            }
                        }
                        _ => {}
                    }
                }
                capabilities.push(code);
                capability_occurrences.push(CapabilityOccurrence {
                    code,
                    sha256: hash.clone(),
                });
                occurrences.push(Json::object([
                    ("code", code.into()),
                    ("length", b[q + 1].into()),
                    ("start", q.json()),
                    ("end", value_end.json()),
                    ("value_start", value_start.json()),
                    ("value_end", value_end.json()),
                    ("parameter_start", p.json()),
                    ("parameter_end", end.json()),
                    ("sha256", hash.into()),
                    ("decoded", value),
                    ("valid", valid),
                    (
                        "invalid_reason",
                        if reason == "valid" || reason == "unknown_capability" {
                            Json::Null
                        } else {
                            reason.into()
                        },
                    ),
                    ("repetition", repetition.as_str().into()),
                    (
                        "interpretation",
                        if reason == "unknown_capability" {
                            "unsupported_hash_only"
                        } else if reason == "valid" {
                            "advertised_not_negotiated"
                        } else {
                            "invalid_retained_by_hash"
                        }
                        .into(),
                    ),
                ]));
                q = value_end;
            }
        } else {
            issues.push("unsupported_open_parameter_retained_by_hash");
        }
        p = end;
    }
    if seen.get(&65).is_some_and(|values| values.len() > 1) {
        four = None;
        capability_set.four_octet_asn = None;
    }
    if seen.contains_key(&71) && !seen.contains_key(&64) {
        issues.push("llgr_without_gr_disregarded");
    }
    let autonomous_system = be16(b, 20)?;
    let hold_time = be16(b, 22)?;
    if autonomous_system == 0 {
        issues.push("open_peer_as_zero");
        ambiguous = true;
    }
    if hold_time == 0 {
        issues.push("hold_time_zero");
    }
    if matches!(hold_time, 1 | 2) {
        issues.push("open_hold_time_invalid_for_base_subset");
        ambiguous = true;
    }
    if four.is_some_and(|asn| {
        if asn <= u32::from(u16::MAX) {
            asn != u32::from(autonomous_system)
        } else {
            autonomous_system != 23456
        }
    }) {
        issues.push("open_asn_fields_inconsistent");
        ambiguous = true;
    }
    cap(issues.len(), limits.elements, "bgp_producer_issues")?;
    let identifier_value = be32(b, 24)?;
    let identifier_address = Ipv4Addr::from(identifier_value);
    // RFC 6286 defines the identifier as an unsigned, nonzero 32-bit value.
    // Dotted display is retained; IP address classes do not constrain this ID.
    if identifier_value == 0 {
        return Err(bad(
            "bgp_identifier",
            24,
            "BGP Identifier must be a nonzero unsigned 32-bit value",
        ));
    }
    let identifier = identifier_address.to_string();
    let detail = claims::object!([
        ("version", 4u8.into()),
        ("autonomous_system", autonomous_system.into()),
        ("hold_time", hold_time.into()),
        ("identifier", identifier.clone().into()),
        ("four_octet_asn", four.map_or(Json::Null, Json::from)),
        (
            "capabilities",
            Json::array(capabilities.iter().map(|n| (*n).into())),
        ),
        ("extended_optional_parameters", extended_options.into()),
        (
            "field_ranges",
            Json::array([
                field("version", 19, 20),
                field("autonomous_system", 20, 22),
                field("hold_time", 22, 24),
                field("identifier", 24, 28),
                field("optional_length", 28, 29),
            ]),
        ),
        ("parameters", Json::Array(parameters)),
        ("capability_occurrences", Json::Array(occurrences)),
        ("ambiguous", ambiguous.into()),
        ..claims::OPEN_DETAIL,
    ]);
    let value = claims::object!([
        ("source", source),
        ("open", detail),
        ("evidence", evidence),
        ..claims::OPEN_WITNESS,
    ]);
    let (encoded, size) = budget.encode(&value, limits.input_bytes.min(limits.retained_bytes))?;
    Ok(OpenState {
        message_sha256: sha256::digest(b),
        autonomous_system,
        four_octet_asn: four,
        capabilities: capability_set,
        ambiguous,
        capability_issues: issues,
        capability_occurrences,
        witness: OpenWitness {
            value,
            encoded_bytes: encoded.len(),
            nodes: size.nodes,
            references: size.references,
        },
    })
}

pub(crate) fn repetition(
    ranges: &[AttributeRange],
    code: u8,
    flags: u8,
    digest: &str,
) -> Repetition {
    let mut found = false;
    for previous in ranges.iter().filter(|a| a.code == code) {
        found = true;
        if previous.flags != flags || previous.sha256 != digest {
            return Repetition::Conflicting;
        }
    }
    if found {
        Repetition::DuplicateIdentical
    } else {
        Repetition::First
    }
}
pub(crate) fn path_alternatives(
    b: &[u8],
    limits: &Limits,
) -> Result<(Vec<AsPathSegment>, Json, bool)> {
    let mut alternatives = Vec::new();
    let mut paths = Vec::new();
    let mut last_error = None;
    for width in [2usize, 4] {
        match parse_as_path(b, width, limits) {
            Ok(path) => {
                alternatives.push(Json::object([
                    ("asn_width", crate::render::asn_width(width)),
                    ("as_path", render::as_path(&path)),
                ]));
                paths.push(path);
            }
            Err(error) if error.code == ErrorCode::LimitExceeded => return Err(error),
            Err(error) => last_error = Some(error),
        }
    }
    if paths.is_empty() {
        return Err(last_error
            .unwrap_or_else(|| bad("bgp_as_path", 0, "no supported width interpretation")));
    }
    let ambiguous = paths.iter().any(|path| path != &paths[0]);
    // A singleton (or identical empty interpretations) supplies a byte-derived
    // value, not a claim that either width was negotiated. Conflicts publish none.
    let path = if ambiguous {
        Vec::new()
    } else {
        paths.remove(0)
    };
    Ok((
        path,
        claims::object!([
            ("interpretations", Json::Array(alternatives)),
            ..claims::AS_PATH_INTERPRETATIONS,
        ]),
        ambiguous,
    ))
}
pub(crate) fn attribute_value(code: u8, a: &PathAttributes) -> Json {
    match code {
        1 => a.origin.map_or(Json::Null, Json::from),
        2 | 17 => render::as_path(&a.as_path),
        3 => a.next_hop.clone().map_or(Json::Null, Json::from),
        4 => a.med.map_or(Json::Null, Json::from),
        5 => a.local_preference.map_or(Json::Null, Json::from),
        6 => true.into(),
        7 | 18 => a.aggregator.clone().map_or(Json::Null, Json::from),
        8 => Json::array(a.communities.iter().map(|n| (*n).into())),
        9 => a.originator_id.clone().map_or(Json::Null, Json::from),
        10 => Json::array(a.cluster_list.iter().cloned().map(Json::from)),
        14 => Json::object([
            (
                "next_hop",
                a.next_hop.clone().map_or(Json::Null, Json::from),
            ),
            (
                "prefixes",
                Json::array(a.mp_reach.iter().map(Prefix::<Vec<u8>>::json)),
            ),
        ]),
        15 => Json::array(a.mp_unreach.iter().map(Prefix::<Vec<u8>>::json)),
        _ => Json::Null,
    }
}
/// Summaries use the first effective occurrence; later duplicates remain in
/// `attribute_ranges` with their RFC 7606 disposition. Empty list summaries are
/// never an assertion of an empty path.
pub(crate) fn merge_attribute(
    a: &mut PathAttributes,
    value: PathAttributes,
    code: u8,
    duplicate: bool,
    codes: &BTreeSet<u8>,
    issues: &mut Vec<&'static str>,
) {
    // RFC 7606 discards later occurrences of ordinary attributes. The first
    // decoded value therefore remains the effective projection; duplicate
    // wire occurrences stay visible in `attribute_ranges`. MP_REACH/UNREACH
    // duplicates are handled as a session reset before this projection is used.
    if duplicate {
        return;
    }
    match code {
        1 => a.origin = value.origin,
        2 => a.as_path = value.as_path,
        3 | 14 => {
            let mixed = codes.contains(&3) && codes.contains(&14);
            a.next_hop = if mixed { None } else { value.next_hop };
            if mixed {
                issues.push("next_hop_family_context_unresolved");
            }
            a.mp_reach.extend(value.mp_reach);
        }
        4 => a.med = value.med,
        5 => a.local_preference = value.local_preference,
        7 => a.aggregator = value.aggregator,
        8 => a.communities = value.communities,
        9 => a.originator_id = value.originator_id,
        10 => a.cluster_list = value.cluster_list,
        15 => a.mp_unreach.extend(value.mp_unreach),
        _ => {}
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::util::value_at;
    use pcap_evidence_core::provenance::PacketId;

    #[test]
    fn declared_capability_values_keep_typed_ranges_and_invalid_evidence() {
        let (mp, valid, _) = capability_value(1, &[0, 2, 0x7f, 2], 41);
        assert_eq!(valid, Json::from(true));
        assert_eq!(value_at(&mp, "afi"), Some(&Json::from(2u16)));
        assert_eq!(value_at(&mp, "reserved"), Some(&Json::from(0x7fu8)));
        let (gr, valid, _) = capability_value(64, &[0x80, 0x3c, 0, 1, 1, 0x80], 50);
        assert_eq!(valid, Json::from(true));
        assert_eq!(
            value_at(&gr, "restart_time_seconds"),
            Some(&Json::from(60u16))
        );
        let (llgr, valid, _) = capability_value(71, &[0, 1, 1, 0x80, 1, 2, 3], 60);
        assert_eq!(valid, Json::from(true));
        assert_eq!(
            value_at(&llgr, "kind"),
            Some(&Json::from("long_lived_graceful_restart"))
        );
        let (paths, valid, _) = capability_value(69, &[0, 1, 1, 3], 70);
        assert_eq!(valid, Json::from(true));
        assert_eq!(value_at(&paths, "kind"), Some(&Json::from("add_path")));
        for (code, bytes, reason) in [
            (1, &[0, 1, 1][..], "invalid_length"),
            (69, &[0, 1, 1, 4][..], "invalid_send_receive"),
            (9, &[5][..], "unassigned_role_value"),
            (65, &[0, 0, 0, 0][..], "as_zero"),
        ] {
            let (decoded, valid, actual_reason) = capability_value(code, bytes, 80);
            assert_eq!(decoded, Json::Null);
            assert_eq!(valid, Json::from(false));
            assert_eq!(actual_reason, reason);
        }
        assert_eq!(capability_value(244, &[1, 2], 80).1, Json::Null);
    }

    #[test]
    fn extended_open_parameter_lengths_are_decoded_by_the_wire_marker() {
        let mut raw = vec![255; 16];
        raw.extend_from_slice(&[
            0, 37, 1, 4, 0, 1, 0, 90, 1, 2, 3, 4, 255, 255, 0, 5, 2, 0, 2, 2, 0,
        ]);
        let bytes = EvidenceBytes::from_packet(
            &raw,
            PacketId {
                capture: [3; 32],
                frame: 1,
                record_offset: 0,
            },
            0,
        );
        let metadata = PcapMetadata {
            source_id: "capture".into(),
            record_id: "open".into(),
            session: Some(1),
            direction: Some(0),
            observed_at_ns: None,
            peer: None,
            local: None,
        };
        let limits = Limits::default();
        let mut budget = Budget::new(&limits);
        let open = parse_open(&bytes, &metadata, &limits, &mut budget).unwrap();
        let detail = value_at(&open.witness.value, "open").unwrap();
        assert_eq!(
            value_at(detail, "extended_optional_parameters"),
            Some(&Json::from(true))
        );
        assert_eq!(
            value_at(detail, "capabilities"),
            Some(&Json::array([Json::from(2u8)]))
        );
    }

    #[test]
    fn output_node_depth_and_reference_accounting_have_independent_guards() {
        for which in 0..3 {
            let mut limits = Limits::default();
            let value = match which {
                0 => {
                    limits.fields = 2;
                    Json::array([0u8.into(), 1u8.into()])
                }
                1 => {
                    limits.depth = 1;
                    Json::array([0u8.into()])
                }
                _ => {
                    limits.spans = 1;
                    Json::object([("packets", Json::array([0u8.into(), 1u8.into()]))])
                }
            };
            assert_eq!(
                Budget::new(&limits).tree(&value).unwrap_err().code,
                ErrorCode::LimitExceeded
            );
        }
    }
}
