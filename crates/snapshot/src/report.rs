//! Deterministic JSON projections (`pcap-evidence.analysis.v2`,
//! `pcap-evidence.inspect.v2`). Never emits decryption-secret bytes.
//!
//! Every integer follows the output integer rule
//! ([`pcap_evidence_core::json::Integer`]): types of at most 32 bits are JSON
//! numbers, wider ones (frames, offsets, indexes, counts, budgets, times) are
//! decimal strings. Packets, spans and times use the encodings every v2 output
//! shares ([`pcap_evidence_core::provenance::packet_ref`],
//! [`pcap_evidence_core::provenance::span`], [`pcap_evidence_core::time::json`]);
//! errors are `{"code", "field"}` ([`Error::json`]).
use crate::correlate::MessageRef;
use crate::engine::{Analysis, ApplicationData, Disposition};
use pcap_evidence_core::capture::{CaptureIter, PacketMeta, ParseMode, RecordKind};
use pcap_evidence_core::claims::{members, Claims};
use pcap_evidence_core::json::Json as J;
use pcap_evidence_core::provenance::{EvidenceBytes, PacketId};
use pcap_evidence_core::sha256;
use pcap_evidence_core::tcp::StreamResult;
use pcap_evidence_core::time::Timestamp;
use pcap_evidence_core::wire::Endpoint;
use pcap_evidence_core::{Error, Limits, Result};
use pcap_evidence_protocols::dnp3::ProtocolIssue;
use pcap_evidence_protocols::transaction::Verdict;
mod projection;
use projection::{Output, Projection as P};

fn ids(packets: &[PacketId]) -> P<'_> {
    P::array(packets.iter().map(packet_id))
}
fn strings<'a>(values: &'a [&'static str]) -> P<'a> {
    P::array(values.iter().map(|s| J::from(*s)))
}
fn labels(values: &[String]) -> P<'_> {
    P::array(values.iter().map(|s| J::from(s.as_str())))
}
/// A scope's tunnel path, a field only when tunnel decoding found one.
fn tunnel_path<'a>(scope: &pcap_evidence_core::wire::Scope) -> Option<(&'static str, P<'a>)> {
    let path = scope.tunnel.v1_labels();
    (!path.is_empty()).then(|| {
        (
            "tunnel_path",
            J::array(path.into_iter().map(J::from)).into(),
        )
    })
}
fn optional_u32(value: Option<u32>) -> J {
    value.map_or(J::Null, J::from)
}
fn exact(value: Option<i128>) -> J {
    J::opt_int(value)
}
/// A capture direction. Directions are 0 or 1 by construction and are
/// rendered as numbers, as the stream renders its `u8` direction; any other
/// value is a bug, not output.
fn direction(value: usize) -> J {
    u8::try_from(value).map_or(J::Null, J::from)
}
fn ints<'a, T: pcap_evidence_core::json::Integer + 'a>(
    values: impl IntoIterator<Item = &'a T> + 'a,
) -> P<'a> {
    P::array(values.into_iter().map(|v| J::int(*v)))
}
fn reference(value: &MessageRef) -> J {
    J::object([
        ("application", J::int(value.application)),
        ("message", J::int(value.message)),
    ])
}
pub fn packet_id(id: &PacketId) -> J {
    // The document-level capture SHA scopes every nested packet reference.
    pcap_evidence_core::provenance::packet_ref(id)
}
pub fn error(error: &Error) -> J {
    error.json()
}
pub fn timestamp(time: Option<Timestamp>) -> J {
    pcap_evidence_core::time::json(time)
}
pub fn metadata(packet: &PacketMeta) -> J {
    J::object([
        ("frame", J::int(packet.frame)),
        ("section", packet.section.into()),
        ("interface", packet.interface.into()),
        ("link_type", packet.link_type.into()),
        ("captured_len", packet.captured_len.into()),
        ("original_len", packet.original_len.into()),
        ("data_offset_in_record", J::int(packet.data_offset)),
        ("timestamp", timestamp(packet.timestamp)),
    ])
}
fn endpoint(value: Endpoint) -> J {
    J::object([
        ("address", value.address.to_string().into()),
        ("port", value.port.into()),
    ])
}
/// The evidence object every v2 output shares
/// ([`pcap_evidence_core::provenance::Evidence::json`]), with the bytes as
/// `hex` when the payload is included.
fn evidence(bytes: &EvidenceBytes, include_payload: bool) -> P<'_> {
    let mut fields = vec![
        ("byte_length", J::int(bytes.len()).into()),
        (
            "reconstructed_sha256",
            sha256::hex(&sha256::digest(bytes.data())).into(),
        ),
        (
            "packets",
            P::array(bytes.packets().into_iter().map(|p| packet_id(&p))),
        ),
        (
            "spans",
            P::array(
                bytes
                    .spans()
                    .iter()
                    .map(pcap_evidence_core::provenance::span_json),
            ),
        ),
    ];
    if include_payload {
        fields.push(("hex", P::Hex(bytes.data())));
    }
    P::object(fields)
}
/// `syn` says whether the capture has the SYN of this direction. Only a caller that left out
/// earlier packets can know the start of the stream without it.
fn stream(value: &StreamResult, syn: bool, include_payload: bool) -> P<'_> {
    let declared = (value.anchored && !syn).then_some(("anchored_by_declared_start", true.into()));
    P::object(declared.into_iter().chain([
        ("base_sequence", optional_u32(value.base_sequence).into()),
        ("anchored_by_syn", (value.anchored && syn).into()),
        (
            "duplicate_observed_bytes",
            J::int(value.duplicate_observed_bytes).into(),
        ),
        (
            "chunks",
            P::array(value.chunks.iter().map(move |chunk| {
                P::object([
                    ("offset", chunk.offset.to_string().into()),
                    ("evidence", evidence(&chunk.bytes, include_payload)),
                ])
            })),
        ),
        (
            "gaps",
            P::array(value.gaps.iter().map(move |gap| {
                P::object([
                    ("start", gap.start.to_string().into()),
                    ("end", gap.end.to_string().into()),
                    ("reason", gap.reason.into()),
                ])
            })),
        ),
        (
            "conflicts",
            P::array(value.conflicts.iter().map(move |conflict| {
                P::object([
                    ("start", conflict.start.to_string().into()),
                    ("end", conflict.end.to_string().into()),
                    ("packets", ids(&conflict.packets)),
                ])
            })),
        ),
    ]))
}
fn issues(values: &[ProtocolIssue]) -> P<'_> {
    P::array(values.iter().map(move |issue| {
        P::object([
            ("code", issue.code.into()),
            ("stream_offset", issue.stream_offset.to_string().into()),
            ("packets", ids(&issue.packets)),
        ])
    }))
}
fn fragment_reference(value: &crate::correlate::FragmentRef) -> J {
    J::object([
        ("application", J::int(value.application)),
        ("fragment", J::int(value.fragment)),
    ])
}
fn confirmation_fragment(value: &crate::correlate::Dnp3ConfirmationFragment) -> P<'_> {
    let witness = &value.witness;
    let h = witness.header();
    P::object([
        ("reference", fragment_reference(&value.reference).into()),
        ("captured_direction", direction(value.direction).into()),
        ("source", witness.source().into()),
        ("destination", witness.destination().into()),
        ("link_dir", witness.link_direction().into()),
        ("raw_control", h.control().into()),
        ("function", h.function().into()),
        ("sequence", h.sequence().into()),
        ("con", h.confirm_requested().into()),
        ("uns", h.unsolicited().into()),
        ("fir", h.first().into()),
        ("fin", h.final_fragment().into()),
        // These small non-secret headers are always exact; object payload is
        // neither decoded nor copied by confirmation correlation.
        ("header", evidence(witness.header_bytes(), true)),
        ("packets", ids(witness.packets())),
        (
            "link_witnesses",
            P::array(witness.links().iter().map(move |link| {
                P::object([
                    ("frame", J::int(link.frame()).into()),
                    ("raw_control", link.control().into()),
                    ("header", evidence(link.header(), true)),
                    ("transport_control", link.transport_control().into()),
                    ("transport_header", evidence(link.transport_header(), true)),
                    ("frame_length", J::int(link.frame_length()).into()),
                    ("frame_sha256", sha256::hex(&link.frame_sha256()).into()),
                ])
            })),
        ),
    ])
}
fn confirmation_candidate(value: &crate::correlate::Dnp3ConfirmationCandidate) -> P<'_> {
    P::object(
        [
            ("flow", J::int(value.flow).into()),
            ("status", value.verdict.status().as_str().into()),
            ("reason", value.verdict.reason().into()),
            (
                "interpretation",
                "fragment_identifiers_not_receipt_or_causality".into(),
            ),
        ]
        .into_iter()
        .chain(members(CONFIRMATION_CANDIDATE).map(|(key, value)| (key, value.into())))
        .chain([
            (
                "confirms",
                P::array(value.confirms.iter().map(confirmation_fragment)),
            ),
            (
                "targets",
                P::array(value.targets.iter().map(confirmation_fragment)),
            ),
            (
                "excluded_targets",
                P::array(value.excluded_targets.iter().map(move |excluded| {
                    P::object([
                        ("reason", excluded.reason.into()),
                        ("fragment", confirmation_fragment(&excluded.fragment)),
                    ])
                })),
            ),
            (
                "unclassified_fragments",
                P::array(value.unclassified_fragments.iter().map(fragment_reference)),
            ),
            ("error", value.error.as_ref().map_or(J::Null, error).into()),
        ]),
    )
}
/// The fixed claims of a DNP3 confirmation candidate
/// ([`pcap_evidence_core::claims`]).
pub const CONFIRMATION_CANDIDATE: Claims = &[
    ("device_effect_established", false),
    ("acceptance_established", false),
    ("normative_conformance_certified", false),
];
fn bound_modbus_pair<'a>(
    value: &Analysis,
    t: &'a crate::correlate::Transaction,
) -> Option<&'a crate::correlate::ModbusPair> {
    let (verdict, pair) = t.modbus_pair.as_ref()?;
    let ([req], [rsp]) = (t.requests.as_slice(), t.responses.as_slice()) else {
        return None;
    };
    if t.protocol != "modbus"
        || t.verdict != *verdict
        || pair.refs != [*req, *rsp]
        || pair.capture != value.capture_sha256
        || pair.flow != t.flow
        || !value.flows().get(pair.flow).is_some_and(|f| {
            f.id == pair.flow
                && pair
                    .generation
                    .as_ref()
                    .is_some_and(|(generation, key)| *generation == f.generation && key == &f.key)
                // A loss without a place can be anywhere, also before a clean pair.
                && (*verdict != Verdict::Pair || f.missing().is_some())
        })
    {
        return None;
    }
    for ((r, binding), direction) in pair.refs.iter().zip(&pair.bindings).zip(pair.directions) {
        let app = value.applications().get(r.application)?;
        let ApplicationData::Modbus(data) = &app.data else {
            return None;
        };
        if app.direction != direction
            || app.protocol != "modbus"
            || t.flow != app.flow
            || !binding.matches(data.messages.get(r.message)?)
        {
            return None;
        }
    }
    Some(pair)
}

fn modbus_pair_fields(
    pair: &crate::correlate::ModbusPair,
    verdict: Verdict,
) -> Option<(&'static str, J)> {
    let [a, b] = &pair.summaries;
    let [req, rsp] = &pair.refs;
    match verdict {
        Verdict::Inconsistent => Some(("disagreeing_fields", a.disagreeing_fields(b)?)),
        verdict if verdict.is_pair() => Some((
            "read_mapping",
            a.read_mapping(b, verdict, reference(req), reference(rsp))?,
        )),
        _ => None,
    }
}
fn snapshot_fields(
    value: &Analysis,
    include_payload: bool,
) -> impl IntoIterator<Item = (&'static str, P<'_>)> {
    let config = value.config();
    let limits = &config.limits;
    [
        ("schema", "pcap-evidence.analysis.v2".into()),
        ("implementation_version", env!("CARGO_PKG_VERSION").into()),
        ("capture_sha256", sha256::hex(&value.capture_sha256).into()),
        ("capture_bytes", J::int(value.capture_bytes).into()),
        (
            "labels_sha256",
            value
                .labels_sha256
                .map_or(J::Null, |h| sha256::hex(&h).into())
                .into(),
        ),
        (
            "status",
            if value.has_diagnostics() {
                "analysis_with_diagnostics"
            } else {
                "no_diagnostics_in_supported_path"
            }
            .into(),
        ),
        (
            "attack_verdict",
            "not_performed_external_labels_are_claims".into(),
        ),
        (
            "config",
            P::object([
                ("parse_mode", config.parse_mode.as_str().into()),
                ("overlap_policy", config.overlap_policy.as_str().into()),
                ("checksum_policy", config.checksum_policy.as_str().into()),
                ("idle_timeout_ns", config.idle_timeout_ns.to_string().into()),
                (
                    "dnp3_ports",
                    P::array(config.dnp3_ports.iter().map(move |p| J::from(*p))),
                ),
                (
                    "modbus_ports",
                    P::array(config.modbus_ports.iter().map(move |p| J::from(*p))),
                ),
                (
                    "iec104_ports",
                    P::array(config.iec104_ports.iter().map(move |p| J::from(*p))),
                ),
                (
                    "limits",
                    P::object([
                        ("input_bytes", J::int(limits.max_input_bytes).into()),
                        ("block_bytes", J::int(limits.max_block_bytes).into()),
                        ("packet_bytes", J::int(limits.max_packet_bytes).into()),
                        ("records", J::int(limits.max_records).into()),
                        ("interfaces", J::int(limits.max_interfaces).into()),
                        ("options", J::int(limits.max_options).into()),
                        ("flows", J::int(limits.max_flows).into()),
                        ("segments_per_flow", J::int(limits.max_segments_per_flow).into()),
                        ("stream_span", J::int(limits.max_stream_span).into()),
                        ("retained_payload", J::int(limits.max_retained_payload).into()),
                        ("fragment_sets", J::int(limits.max_fragment_sets).into()),
                        ("fragments_per_set", J::int(limits.max_fragments_per_set).into()),
                        (
                            "fragment_frame_lifetime",
                            J::int(limits.fragment_frame_lifetime).into(),
                        ),
                        ("protocol_messages", J::int(limits.max_protocol_messages).into()),
                        ("application_bytes", J::int(limits.max_application_bytes).into()),
                        ("labels", J::int(limits.max_labels).into()),
                        ("correlation_checks", J::int(limits.max_correlation_checks).into()),
                    ]),
                ),
            ]
            .into_iter()
            // Only when tunnel decoding is configured.
            .chain(config.tunnels.map(|tunnels| {
                (
                    "tunnels",
                    P::object([
                        ("max_depth", J::int(tunnels.max_depth).into()),
                        ("max_contexts", J::int(tunnels.max_contexts).into()),
                    ]),
                )
            })),
            ),
        ),
        ("records", J::int(value.records).into()),
        ("metadata_records", J::int(value.metadata_records).into()),
        ("secret_blocks_redacted", J::int(value.secret_blocks).into()),
        (
            "packets",
            P::array(value.packets.iter().map(move |packet| {
                let assignment = match &packet.disposition {
                    Disposition::Tcp { flow, direction: d } => {
                        P::object([("flow", J::int(*flow).into()), ("direction", direction(*d).into())])
                    }
                    Disposition::Rejected { reason, error: e } => P::object([
                        ("reason", (*reason).into()),
                        ("error", e.as_ref().map_or(J::Null, error).into()),
                    ]),
                    Disposition::FragmentIncomplete { reason } => {
                        P::object([("reason", (*reason).into())])
                    }
                    Disposition::Ambiguous { flows } => {
                        P::object([("candidate_flows", ints(flows))])
                    }
                    Disposition::Metadata {
                        protocol,
                        supported,
                    } => P::object([
                        ("protocol", (*protocol).into()),
                        ("supported", (*supported).into()),
                    ]),
                    _ => J::Null.into(),
                };
                let mut fields = vec![
                    ("id", packet_id(&packet.id).into()),
                    ("metadata", metadata(&packet.metadata).into()),
                    ("packet_sha256", sha256::hex(&packet.packet_sha256).into()),
                    ("source", packet.source.map_or(J::Null, endpoint).into()),
                    (
                        "destination",
                        packet.destination.map_or(J::Null, endpoint).into(),
                    ),
                    (
                        "transport",
                        packet.transport.map_or(J::Null, J::from).into(),
                    ),
                    ("disposition", packet.disposition.as_str().into()),
                    ("assignment", assignment),
                    ("warnings", strings(&packet.warnings)),
                ];
                // Only with tunnel decoding (`config.tunnels`).
                if !packet.tunnel_path.is_empty() {
                    fields.push(("tunnel_path", labels(&packet.tunnel_path)));
                }
                // A tunnel candidate rejected on a datagram still delivered as UDP.
                if let Some(e) = &packet.tunnel_rejection {
                    fields.push(("tunnel_rejection", error(e).into()));
                }
                P::object(fields)
            })),
        ),
        (
            "flows",
            P::array(value.flows().iter().map(move |flow| {
                P::object([
                    ("id", J::int(flow.id).into()),
                    ("generation", J::int(flow.generation).into()),
                    (
                        "scope",
                        P::object([
                            ("section", flow.key.scope.section.into()),
                            ("interface", flow.key.scope.interface.into()),
                            (
                                "link_interface",
                                optional_u32(flow.key.scope.link_interface).into(),
                            ),
                            (
                                "vlans",
                                P::array(flow.key.scope.vlans.iter().map(move |v| J::from(*v))),
                            ),
                        ]
                        .into_iter()
                        .chain(tunnel_path(&flow.key.scope)),
                    ),
                    ),
                    ("endpoint_a", endpoint(flow.key.a).into()),
                    ("endpoint_b", endpoint(flow.key.b).into()),
                    (
                        "syn_sequences",
                        P::array(flow.syn.iter().map(move |v| optional_u32(*v))),
                    ),
                    ("closed", flow.closed.into()),
                    ("midstream", flow.midstream.into()),
                    ("first_unix_ns", exact(flow.first_ns).into()),
                    ("last_unix_ns", exact(flow.last_ns).into()),
                    ("packets", ids(&flow.packets)),
                    ("anomalies", strings(&flow.anomalies)),
                    (
                        "uncertain_payload_packet",
                        flow.uncertain_payload
                            .as_ref()
                            .map_or(J::Null, packet_id)
                            .into(),
                    ),
                    (
                        "reconstruction_errors",
                        P::array(flow.reconstruction_errors.iter().map(error)),
                    ),
                    (
                        "streams",
                        P::array(flow.streams.iter().zip(flow.syn).map(move |(s, syn)| {
                            s.as_ref().map_or(J::Null.into(), |s| {
                                stream(s, syn.is_some(), include_payload)
                            })
                        })),
                    ),
                ])
            })),
        ),
        (
            "applications",
            P::array(
                value
                    .applications()
                    .iter()
                    .enumerate()
                    .map(move |(index, application)| {
                        let data = match &application.data {
                            ApplicationData::Failed(e)
                            | ApplicationData::DecodeFailed { error: e, .. } => {
                                P::object([("error", error(e).into())])
                            }
                            ApplicationData::Dnp3(d) => dnp3_data(d, include_payload, limits),
                            ApplicationData::Modbus(m) => P::object([
                                ("issues", issues(&m.issues)),
                                (
                                    "messages",
                                    P::array(m.messages.iter().map(move |message| {
                                        P::object([
                                            (
                                                "stream_offset",
                                                message.stream_offset().to_string().into(),
                                            ),
                                            ("transaction", message.transaction().into()),
                                            ("unit", message.unit().into()),
                                            ("function", message.function().into()),
                                            ("role", message.role().as_str().into()),
                                            ("shape_valid", message.shape_valid().into()),
                                            (
                                                "semantics_supported",
                                                message.semantics_supported().into(),
                                            ),
                                            ("boundary_verified", message.boundary_verified().into()),
                                            ("raw", evidence(message.raw(), include_payload)),
                                            (
                                                "semantic_subset",
                                                pcap_evidence_protocols::modbus::fields::message_fields(
                                                    message,
                                                    pcap_evidence_protocols::report::Limits::from_capture(limits),
                                                )
                                                .into(),
                                            ),
                                        ])
                                    })),
                                ),
                            ]),
                            ApplicationData::Iec104(i) => iec104_data(i, include_payload, limits),
                        };
                        P::object([
                            ("id", J::int(index).into()),
                            ("flow", J::int(application.flow).into()),
                            ("direction", direction(application.direction).into()),
                            ("protocol", application.protocol.into()),
                            ("data", data),
                        ])
                    }),
            ),
        ),
        (
            "udp_applications",
            P::array(value.datagrams.iter().enumerate().map(move |(id, app)| {
                let data = match &app.data {
                    Ok(d) => dnp3_data(d, include_payload, limits),
                    Err(e) => P::object([("error", error(e).into())]),
                };
                P::object([
                    ("id", J::int(id).into()),
                    ("transport", "udp".into()),
                    ("protocol", "dnp3".into()),
                    ("selection", "configured_port".into()),
                    (
                        "reconstruction_scope",
                        "single_udp_datagram_no_cross_datagram_state".into(),
                    ),
                    (
                        "scope",
                        P::object([
                            ("section", app.scope.section.into()),
                            ("interface", app.scope.interface.into()),
                            (
                                "link_interface",
                                optional_u32(app.scope.link_interface).into(),
                            ),
                            (
                                "vlans",
                                P::array(app.scope.vlans.iter().map(move |v| J::from(*v))),
                            ),
                        ]
                        .into_iter()
                        .chain(tunnel_path(&app.scope)),
                    ),
                    ),
                    ("source", endpoint(app.source).into()),
                    ("destination", endpoint(app.destination).into()),
                    ("packets", ids(&app.packets)),
                    ("payload", evidence(&app.payload, include_payload)),
                    ("data", data),
                ])
            })),
        ),
        (
            "fragment_notices",
            P::array(
                value.fragment_notices.iter().map(move |n| {
                    P::object([("code", n.code.into()), ("packets", ids(&n.packets))])
                }),
            ),
        ),
        (
            "transaction_candidates",
            P::array(value.transactions.iter().filter_map(move |t| {
                let pair = bound_modbus_pair(value, t);
                let needs_binding = t.modbus_pair.is_some()
                    || (t.protocol == "modbus" && t.verdict.is_pair());
                if needs_binding && pair.is_none() {
                    return None;
                }
                let mut fields = vec![
                    ("protocol", t.protocol.into()),
                    ("flow", J::int(t.flow).into()),
                    ("requests", P::array(t.requests.iter().map(reference))),
                    ("responses", P::array(t.responses.iter().map(reference))),
                    ("status", t.verdict.status().as_str().into()),
                    ("reason", t.verdict.reason().into()),
                ];
                if !t.unclassified.is_empty() {
                    fields.push((
                        "unclassified_messages",
                        P::array(t.unclassified.iter().map(reference)),
                    ));
                }
                if !t.competing.is_empty() {
                    fields.push((
                        "competing_observations",
                        P::array(t.competing.iter().map(move |(app, kind, index)| {
                            P::object([("application", J::int(*app).into()), (*kind, J::int(*index).into())])
                        })),
                    ));
                }
                if let Some((key, field)) = pair.and_then(|p| modbus_pair_fields(p, t.verdict)) {
                    fields.push((key, field.into()));
                }
                Some(P::Object(fields))
            })),
        ),
        (
            "correlation_error",
            value
                .correlation_error
                .as_ref()
                .map_or(J::Null, error)
                .into(),
        ),
        (
            "dnp3_confirmation_candidates",
            P::array(
                value
                    .dnp3_confirmation_candidates
                    .iter()
                    .map(confirmation_candidate),
            ),
        ),
        (
            "dnp3_confirmation_error",
            value
                .dnp3_confirmation_error
                .as_ref()
                .map_or(J::Null, error)
                .into(),
        ),
        (
            "attempt_label_matches",
            P::array(value.attempt_matches.iter().map(move |m| {
                P::object([
                    ("attempt_id", m.attempt_id.clone().into()),
                    ("status", m.status.into()),
                    ("matched_packets", ids(&m.matched_packets)),
                    ("unresolved_time_packets", ids(&m.unresolved_time_packets)),
                    ("flows", ints(&m.flows)),
                    ("messages", P::array(m.messages.iter().map(reference))),
                ])
            })),
        ),
    ]
}

/// Collect the full JSON tree for callers that need to inspect or edit it.
pub fn analysis(value: &Analysis, include_payload: bool) -> J {
    P::object(snapshot_fields(value, include_payload)).into_json()
}

/// Bound collection for callers that translate evidence before encoding it.
pub fn bounded_analysis(value: &Analysis, limit: usize) -> Result<J> {
    let mut left = limit;
    let tree = P::object(snapshot_fields(value, false)).collect_bounded(&mut left)?;
    tree.encoded_len_bounded(limit)?;
    Ok(tree)
}

fn snapshot_output(value: &Analysis, include_payload: bool, limit: usize) -> Result<Output> {
    let mut out = Output {
        text: String::new(),
        limit,
    };
    out.push("{")?;
    out.fields(snapshot_fields(value, include_payload))?;
    Ok(out)
}

/// Encode the same fields as `analysis` within a byte limit including the newline.
pub fn snapshot_line(value: &Analysis, include_payload: bool, limit: usize) -> Result<String> {
    let mut out = snapshot_output(value, include_payload, limit)?;
    out.push("}\n")?;
    Ok(out.text)
}

/// Encode the CLI report without retaining the projected capture-wide JSON tree.
/// The limit includes protocol detection and the final newline.
pub fn analysis_line(value: &Analysis, include_payload: bool, limit: usize) -> Result<String> {
    let mut out = snapshot_output(value, include_payload, limit)?;
    out.push(",\"protocol_detection\":[")?;
    for (i, record) in crate::detection::flow_records(value).enumerate() {
        if i != 0 {
            out.push(",")?;
        }
        out.value(&record?)?;
    }
    out.push("]}\n")?;
    Ok(out.text)
}

pub fn inspect(source: &[u8], limits: Limits, mode: ParseMode, include_payload: bool) -> Result<J> {
    let mut records = Vec::new();
    for record in CaptureIter::new(source, limits, mode)? {
        let record = record?;
        let body = match record.kind() {
            RecordKind::Packet(p) => {
                let (_, bytes) = record.packet().ok_or_else(|| {
                    Error::new(
                        pcap_evidence_core::ErrorCode::Invariant,
                        record.offset(),
                        "packet",
                        "missing parsed packet",
                    )
                })?;
                let mut fields = vec![
                    ("kind", "packet".into()),
                    ("metadata", metadata(p)),
                    ("packet_sha256", sha256::hex(&sha256::digest(bytes)).into()),
                ];
                if include_payload {
                    fields.push(("packet_hex", sha256::hex(bytes).into()));
                }
                J::object(fields)
            }
            kind => J::object(std::iter::once(("kind", kind.as_str().into())).chain(kind.fields())),
        };
        records.push(J::object([
            ("offset", J::int(record.offset())),
            ("length", J::int(record.raw().len())),
            ("endian", record.endian().as_str().into()),
            ("body", body),
            (
                "options",
                J::array(
                    record.options().iter().map(|o| {
                        J::object([("code", o.code.into()), ("length", J::int(o.length))])
                    }),
                ),
            ),
            (
                "warnings",
                J::array(
                    record.warnings().iter().map(|w| {
                        J::object([("code", w.code.into()), ("offset", J::int(w.offset))])
                    }),
                ),
            ),
        ]));
    }
    Ok(J::object([
        ("schema", "pcap-evidence.inspect.v2".into()),
        (
            "capture_sha256",
            sha256::hex(&sha256::digest(source)).into(),
        ),
        ("capture_bytes", J::int(source.len())),
        ("records", J::Array(records)),
    ]))
}

fn dnp3_data<'a>(
    d: &'a pcap_evidence_protocols::dnp3::Dnp3Result,
    include_payload: bool,
    limits: &'a Limits,
) -> P<'a> {
    P::object([
        (
            "object_semantics",
            "bounded_source_bound_non_secure_subset".into(),
        ),
        ("issues", issues(d.issues())),
        (
            "rejected_link_ranges",
            P::array(d.rejected_link_ranges().iter().map(move |range| {
                P::object([
                    ("stream_offset", range.stream_offset().to_string().into()),
                    ("captured_length", J::int(range.raw().len()).into()),
                    (
                        "declared_length",
                        J::opt_int(range.declared_length()).into(),
                    ),
                    (
                        "status",
                        if range.incomplete() {
                            "incomplete"
                        } else {
                            "rejected"
                        }
                        .into(),
                    ),
                    ("reason", range.code().into()),
                    ("raw", evidence(range.raw(), false)),
                ])
            })),
        ),
        (
            "link_frames",
            P::array(d.frames().iter().map(move |frame| {
                P::object([
                    ("stream_offset", frame.stream_offset().to_string().into()),
                    ("control", frame.control().into()),
                    (
                        "control_semantics",
                        P::object([
                            ("direction_bit", frame.link_control().direction.into()),
                            ("primary", frame.link_control().primary.into()),
                            (
                                "fcb",
                                frame.link_control().fcb.map_or(J::Null, J::from).into(),
                            ),
                            (
                                "fcv",
                                frame.link_control().fcv.map_or(J::Null, J::from).into(),
                            ),
                            (
                                "dfc",
                                frame.link_control().dfc.map_or(J::Null, J::from).into(),
                            ),
                            (
                                "reserved",
                                frame
                                    .link_control()
                                    .reserved
                                    .map_or(J::Null, J::from)
                                    .into(),
                            ),
                            ("function", frame.link_control().function.into()),
                            ("function_name", frame.link_control().function_name.into()),
                        ]),
                    ),
                    ("source", frame.source().into()),
                    ("destination", frame.destination().into()),
                    ("broadcast", frame.broadcast().into()),
                    (
                        "destination_address_kind",
                        pcap_evidence_protocols::dnp3::workflow::address_kind(frame.destination())
                            .into(),
                    ),
                    (
                        "broadcast_confirm_policy",
                        pcap_evidence_protocols::dnp3::workflow::broadcast_confirm_policy(
                            frame.destination(),
                        )
                        .map_or(J::Null, J::from)
                        .into(),
                    ),
                    (
                        "link_workflow",
                        pcap_evidence_protocols::report::as_json(
                            pcap_evidence_protocols::dnp3::workflow::link(
                                frame.raw(),
                                pcap_evidence_protocols::report::Limits::from_capture(limits),
                            ),
                        )
                        .into(),
                    ),
                    ("raw", evidence(frame.raw(), false)),
                    ("user_data", evidence(frame.user_data(), include_payload)),
                ])
            })),
        ),
        (
            "application_fragments",
            P::array(d.fragments().iter().map(move |fragment| {
                P::object([
                    ("control", fragment.control().into()),
                    ("function", fragment.function().into()),
                    (
                        "function_name",
                        pcap_evidence_protocols::dnp3::function_code(fragment.function())
                            .as_str()
                            .into(),
                    ),
                    ("sequence", fragment.sequence().into()),
                    ("class", fragment.class().as_str().into()),
                    ("iin", fragment.iin().map_or(J::Null, J::from).into()),
                    ("first", fragment.first().into()),
                    ("final", fragment.final_fragment().into()),
                    (
                        "confirmation_requested",
                        fragment.confirmation_requested().into(),
                    ),
                    ("link_frames", ints(fragment.frames())),
                    ("raw", evidence(fragment.raw(), include_payload)),
                    (
                        "application_workflow",
                        pcap_evidence_protocols::report::as_json(
                            pcap_evidence_protocols::dnp3::workflow::application(
                                fragment.raw(),
                                pcap_evidence_protocols::report::Limits::from_capture(limits),
                            ),
                        )
                        .into(),
                    ),
                    (
                        "message_object_semantic_subset",
                        pcap_evidence_protocols::dnp3::objects::fragment_json(
                            fragment,
                            pcap_evidence_protocols::report::Limits::from_capture(limits),
                        )
                        .into(),
                    ),
                ])
            })),
        ),
        (
            "messages",
            P::array(d.messages().iter().map(move |message| {
                P::object([
                    ("source", message.source().into()),
                    ("destination", message.destination().into()),
                    ("function", message.function().into()),
                    (
                        "function_name",
                        pcap_evidence_protocols::dnp3::function_code(message.function())
                            .as_str()
                            .into(),
                    ),
                    ("first_sequence", message.first_sequence().into()),
                    ("class", message.class().as_str().into()),
                    ("complete", message.complete().into()),
                    ("fragments", ints(message.fragments())),
                    ("packets", ids(message.packets())),
                    ("objects", evidence(message.objects(), include_payload)),
                    (
                        "object_semantic_subset",
                        pcap_evidence_protocols::dnp3::objects::assembled_message_json(
                            message.objects(),
                            message.function(),
                            message.complete(),
                            pcap_evidence_protocols::report::Limits::from_capture(limits),
                        )
                        .into(),
                    ),
                ])
            })),
        ),
    ])
}

fn iec104_data<'a>(
    i: &'a pcap_evidence_protocols::iec104::Iec104Result,
    include_payload: bool,
    limits: &'a pcap_evidence_core::Limits,
) -> P<'a> {
    use pcap_evidence_protocols::iec104::{self, Control};
    P::object([
        (
            "issues",
            P::array(i.issues.iter().map(move |issue| {
                P::object([
                    ("code", issue.code.into()),
                    ("stream_offset", issue.stream_offset.to_string().into()),
                    (
                        "packets",
                        P::array(issue.raw.packets().into_iter().map(|p| packet_id(&p))),
                    ),
                ])
            })),
        ),
        (
            "messages",
            P::array(i.messages.iter().map(move |message| {
                let (send_seq, recv_seq, u_fn, u_fn_name) = match message.control() {
                    Control::I { send, receive } => (Some(send), Some(receive), None, None),
                    Control::S { receive } => (None, Some(receive), None, None),
                    Control::U { function } => (
                        None,
                        None,
                        Some(function),
                        Some(iec104::u_function_name(function)),
                    ),
                };
                let asdu = message.asdu();
                P::object([
                    ("stream_offset", message.stream_offset().to_string().into()),
                    ("format", message.format().into()),
                    ("send_sequence", send_seq.map_or(J::Null, J::from).into()),
                    ("receive_sequence", recv_seq.map_or(J::Null, J::from).into()),
                    ("u_function", u_fn.map_or(J::Null, J::from).into()),
                    ("u_function_name", u_fn_name.map_or(J::Null, J::from).into()),
                    ("type_id", asdu.map_or(J::Null, |a| a.type_id.into()).into()),
                    (
                        "type_name",
                        asdu.map_or(J::Null, |a| iec104::type_name(a.type_id).into())
                            .into(),
                    ),
                    ("cause", asdu.map_or(J::Null, |a| a.cause.into()).into()),
                    (
                        "cause_name",
                        asdu.map_or(J::Null, |a| iec104::cause_name(a.cause).into())
                            .into(),
                    ),
                    (
                        "negative_confirm",
                        asdu.map_or(J::Null, |a| a.negative_confirm.into()).into(),
                    ),
                    ("test", asdu.map_or(J::Null, |a| a.test.into()).into()),
                    (
                        "originator",
                        asdu.map_or(J::Null, |a| a.originator.into()).into(),
                    ),
                    (
                        "common_address",
                        asdu.map_or(J::Null, |a| a.common_address.into()).into(),
                    ),
                    (
                        "object_count",
                        asdu.map_or(J::Null, |a| a.object_count.into()).into(),
                    ),
                    (
                        "sequential",
                        asdu.map_or(J::Null, |a| a.sequential.into()).into(),
                    ),
                    ("class", message.class().as_str().into()),
                    ("boundary_verified", message.boundary_verified().into()),
                    ("raw", evidence(message.raw(), include_payload)),
                    (
                        "semantic_subset",
                        message
                            .semantic_subset(pcap_evidence_protocols::report::Limits::from_capture(
                                limits,
                            ))
                            .into(),
                    ),
                ])
            })),
        ),
    ])
}

#[cfg(test)]
mod claims_tests {
    #[test]
    fn every_claim_is_false_and_made_once_per_object() {
        assert!(pcap_evidence_core::claims::all_false_and_unique(&[
            super::CONFIRMATION_CANDIDATE
        ]));
    }
}
