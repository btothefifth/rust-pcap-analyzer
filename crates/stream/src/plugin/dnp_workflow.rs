//! DNP3 projections share the root evidence and workflow decoders. In particular,
//! fragment-local object bytes never masquerade as a complete application body.
use super::{
    builtin::{native_limits, one_stream},
    AnalyzerLimits, CorrelationHint, Output, Retained, Role,
};
use crate::{
    events::{Event, EventKind, EventSink, Evidence, EvidenceStatus},
    Error, Result,
};
use pcap_evidence_core::{json::Json, provenance::EvidenceBytes, Limits};
use pcap_evidence_protocols::dnp3;
use pcap_evidence_protocols::dnp3::workflow;
use pcap_evidence_protocols::{
    dnp3::{objects, workflow::FragmentWitness},
    report::{self as semantics},
    ProbeTransport,
};
use std::collections::BTreeMap;

/// A verified DNP3 application fragment retained for the streaming-only
/// confirmation projection. This is intentionally separate from
/// `MessageRecord`: generic `transaction.candidate` correlation must not gain
/// DNP3-specific semantics as the protocol grows.
#[derive(Clone, Debug)]
pub struct Dnp3StreamingConfirmationRecord {
    pub event: u64,
    pub session: u64,
    pub window: u64,
    pub generation: Option<usize>,
    pub direction: u8,
    pub source: u16,
    pub destination: u16,
    pub witness: FragmentWitness,
    pub raw: EvidenceBytes,
    pub ambiguous: bool,
    pub boundary_verified: bool,
}

/// Emits one confirmation-relevant fragment and retains it for the window's
/// confirmation projection. Datagrams are not paired.
fn confirmation_fragment(
    out: &mut Output<'_>,
    raw: &EvidenceBytes,
    witness: FragmentWitness,
    function_name: &'static str,
) -> Result<u64> {
    if out.context.transport != ProbeTransport::Tcp {
        return Ok(0);
    }
    if *out.remaining == 0 {
        return Err(Error::limit("plugin_events"));
    }
    if raw.len() > out.max_message_bytes || !raw.validate() {
        return Err(Error::limit("plugin_message"));
    }
    *out.remaining -= 1;
    let status = if out.context.ambiguous {
        EvidenceStatus::Ambiguous
    } else {
        EvidenceStatus::Observed
    };
    let mut event = Event::new(
        EventKind::Message,
        status,
        Json::object([
            ("projection", "dnp3_confirmation_fragment".into()),
            ("function_name", function_name.into()),
            ("function", witness.header().function().into()),
            ("sequence", witness.header().sequence().into()),
            (
                "unsolicited_namespace",
                witness.header().unsolicited().into(),
            ),
            ("source", witness.source().into()),
            ("destination", witness.destination().into()),
            ("link_direction", witness.link_direction().into()),
            ("scope", "one_stream_session_generation".into()),
        ]),
    );
    event.session = Some(out.context.session);
    event.direction = Some(out.context.direction);
    event.protocol = Some("dnp3".into());
    event.evidence = Evidence::bytes(raw);
    let id = out.emit(&event)?;
    let record = Dnp3StreamingConfirmationRecord {
        event: id,
        session: out.context.session,
        window: out.context.window,
        generation: out.context.generation,
        direction: out.context.direction,
        source: witness.source(),
        destination: witness.destination(),
        witness,
        raw: raw.clone(),
        ambiguous: out.context.ambiguous,
        boundary_verified: out.context.boundary_verified,
    };
    out.retain(vec![id], Box::new(record));
    Ok(id)
}

/// The DNP3 plugin's window-close projection over the fragments it retained.
pub(super) fn close_window(
    retained: &[&Retained],
    sink: &mut dyn EventSink,
    limits: &Limits,
) -> Result<()> {
    let mut records = Vec::with_capacity(retained.len());
    for item in retained {
        let (Some(record), [event]) = (
            item.state::<Dnp3StreamingConfirmationRecord>(),
            item.events(),
        ) else {
            return Err(Error::limit("dnp3_retained_state"));
        };
        records.push(Dnp3StreamingConfirmationRecord {
            event: *event,
            ..record.clone()
        });
    }
    correlate_dnp3_confirmations(&records, sink, limits.max_correlation_checks)
}

pub(super) fn decode(
    raw: &EvidenceBytes,
    at: i64,
    boundary: bool,
    out: &mut Output<'_>,
    limits: &AnalyzerLimits,
) -> Result<()> {
    let native = native_limits(limits);
    let semantic = semantics::Limits::from_capture(&native);
    let d = dnp3::decode(&one_stream(raw, at, boundary), &native)?;
    for issue in d.issues() {
        out.issue("dnp3", issue.code, raw)?;
    }
    for rejected in d.rejected_link_ranges() {
        if *out.remaining == 0 {
            return Err(Error::limit("plugin_events"));
        }
        *out.remaining -= 1;
        let mut event = Event::new(
            EventKind::ProtocolIssue,
            if rejected.incomplete() {
                EvidenceStatus::Incomplete
            } else {
                EvidenceStatus::Rejected
            },
            Json::object([
                ("reason", rejected.code().into()),
                ("layer", "link".into()),
                (
                    "declared_length",
                    rejected
                        .declared_length()
                        .map_or(Json::Null, |n| n.to_string().into()),
                ),
                (
                    "resynchronization",
                    "not_performed_within_failed_boundary".into(),
                ),
            ]),
        );
        event.session = Some(out.context.session);
        event.direction = Some(out.context.direction);
        event.protocol = Some("dnp3".into());
        event.evidence = Evidence::bytes(rejected.raw());
        event.stream_range = Some((
            rejected.stream_offset(),
            rejected
                .stream_offset()
                .checked_add(rejected.raw().len() as i64)
                .ok_or_else(|| Error::limit("stream_offset"))?,
        ));
        if let Err(error) = out.sink.emit(&event) {
            out.sink_failed = true;
            return Err(error);
        }
    }
    for frame in d.frames() {
        if *out.remaining == 0 {
            return Err(Error::limit("plugin_events"));
        }
        let decoded = workflow::link(frame.raw(), semantic.clone())?;
        let status = match decoded.status() {
            semantics::Status::DecodedSubset => {
                if out.context.ambiguous {
                    EvidenceStatus::Ambiguous
                } else {
                    EvidenceStatus::Observed
                }
            }
            semantics::Status::Incomplete => EvidenceStatus::Incomplete,
            semantics::Status::Unsupported => EvidenceStatus::Unsupported,
            semantics::Status::Rejected => EvidenceStatus::Rejected,
            semantics::Status::Limited => return Err(Error::limit("dnp3_link_semantics")),
        };
        *out.remaining -= 1;
        let mut event = Event::new(
            EventKind::Message,
            status,
            Json::object([
                ("layer", "link".into()),
                ("control", frame.control().into()),
                ("function_name", frame.link_control().function_name.into()),
                ("source", frame.source().into()),
                ("destination", frame.destination().into()),
                ("broadcast", frame.broadcast().into()),
                (
                    "destination_address_kind",
                    workflow::address_kind(frame.destination()).into(),
                ),
                (
                    "broadcast_confirm_policy",
                    workflow::broadcast_confirm_policy(frame.destination())
                        .map_or(Json::Null, Json::from),
                ),
                ("link_workflow", decoded.json()?),
            ]),
        );
        event.session = Some(out.context.session);
        event.direction = Some(out.context.direction);
        event.protocol = Some("dnp3".into());
        event.evidence = Evidence::bytes(frame.raw());
        event.stream_range = Some((
            frame.stream_offset(),
            frame
                .stream_offset()
                .checked_add(frame.raw().len() as i64)
                .ok_or_else(|| Error::limit("stream_offset"))?,
        ));
        if let Err(error) = out.sink.emit(&event) {
            out.sink_failed = true;
            return Err(error);
        }
    }
    let mut referenced = vec![false; d.fragments().len()];
    let mut verification_work = 0usize;
    if out.context.transport == ProbeTransport::Tcp {
        for (index, fragment) in d.fragments().iter().enumerate() {
            if !matches!(fragment.function(), 0 | 0x81 | 0x82) {
                continue;
            }
            match workflow::fragment_witness(&d, index, &native, &mut verification_work) {
                Ok(witness) => {
                    confirmation_fragment(
                        out,
                        fragment.raw(),
                        witness,
                        dnp3::function_code(fragment.function()).as_str(),
                    )?;
                }
                Err(error) if error.code == pcap_evidence_core::ErrorCode::LimitExceeded => {
                    return Err(error);
                }
                Err(error) => {
                    out.issue(
                        "dnp3",
                        format!("dnp3_confirmation_fragment_unverified:{}", error.field),
                        fragment.raw(),
                    )?;
                }
            }
        }
    }
    for (index, message) in d.messages().iter().enumerate() {
        let mut selected = EvidenceBytes::default();
        for &index in message.fragments() {
            referenced[index] = true;
            selected.append(d.fragments()[index].raw(), limits.max_buffer_bytes)?;
        }
        let role = match message.class() {
            dnp3::MessageClass::Request => Role::Request,
            dnp3::MessageClass::Response => Role::Response,
            _ => Role::Unknown,
        };
        let no_response = role == Role::Request
            && dnp3::FunctionCode::from_wire(message.function()).suppresses_response();
        let verified = workflow::message_direction(&d, index, &native, &mut verification_work);
        if verified
            .as_ref()
            .is_err_and(|e| e.code == pcap_evidence_core::ErrorCode::LimitExceeded)
        {
            return Err(Error::limit("dnp3_correlation_work"));
        }
        let pairing = if !message.complete() {
            "incomplete"
        } else if no_response {
            "no_response_expected"
        } else if role == Role::Unknown {
            "not_a_solicited_request_response"
        } else if out.context.transport == ProbeTransport::Udp {
            "datagram_pairing_not_enabled"
        } else if let Err(e) = &verified {
            e.field
        } else if out.context.direction > 1 {
            "capture_direction_unknown"
        } else {
            "eligible_identifier_candidate_only"
        };
        let hint = if pairing == "eligible_identifier_candidate_only" {
            let (controller, outstation) = if role == Role::Request {
                (message.source(), message.destination())
            } else {
                (message.destination(), message.source())
            };
            Some(CorrelationHint {
                key: format!("{controller}:{outstation}:{}", message.first_sequence()),
                role,
                compatibility: String::new(),
            })
        } else {
            None
        };
        out.message(
            "dnp3",
            &selected,
            None,
            Json::object([
                ("layer", "application_message".into()),
                ("source", message.source().into()),
                ("destination", message.destination().into()),
                ("function", message.function().into()),
                (
                    "function_name",
                    dnp3::function_code(message.function()).as_str().into(),
                ),
                ("sequence", message.first_sequence().into()),
                ("class", message.class().as_str().into()),
                ("complete", message.complete().into()),
                ("pairing_eligibility", pairing.into()),
                (
                    "object_semantics",
                    "bounded_source_bound_non_secure_subset".into(),
                ),
                (
                    "object_semantic_subset",
                    objects::assembled_message_json(
                        message.objects(),
                        message.function(),
                        message.complete(),
                        semantic.clone(),
                    ),
                ),
                (
                    "object_semantic_subsets",
                    Json::array(message.fragments().iter().map(|index| {
                        Json::object([
                            ("fragment_index", (*index).into()),
                            (
                                "object_fields",
                                objects::fragment_json(&d.fragments()[*index], semantic.clone()),
                            ),
                            (
                                "application_workflow",
                                semantics::as_json(workflow::application(
                                    d.fragments()[*index].raw(),
                                    semantic.clone(),
                                )),
                            ),
                        ])
                    })),
                ),
                (
                    "application_object_evidence",
                    Evidence::bytes(message.objects()).json(),
                ),
                (
                    "application_fragment_evidence",
                    Json::array(message.fragments().iter().map(|index| {
                        let fragment = &d.fragments()[*index];
                        Json::object([
                            ("fragment_index", (*index).into()),
                            ("control", fragment.control().into()),
                            ("function", fragment.function().into()),
                            ("sequence", fragment.sequence().into()),
                            ("first", fragment.first().into()),
                            ("final", fragment.final_fragment().into()),
                            ("objects", Evidence::bytes(fragment.objects()).json()),
                            ("raw", Evidence::bytes(fragment.raw()).json()),
                        ])
                    })),
                ),
                (
                    "transport_scope",
                    if out.context.transport == ProbeTransport::Udp {
                        "one_datagram"
                    } else {
                        "one_reconstruction_window"
                    }
                    .into(),
                ),
            ]),
            hint,
            message.complete(),
        )?;
    }
    for (index, fragment) in d.fragments().iter().enumerate() {
        if !referenced[index] {
            out.message(
                "dnp3",
                fragment.raw(),
                None,
                Json::object([
                    ("layer", "application_fragment".into()),
                    ("fragment_index", index.into()),
                    (
                        "reason",
                        "unmatched_or_conflicting_application_fragment".into(),
                    ),
                    (
                        "object_fields",
                        objects::fragment_json(fragment, semantic.clone()),
                    ),
                    (
                        "application_workflow",
                        semantics::as_json(workflow::application(fragment.raw(), semantic.clone())),
                    ),
                ]),
                None,
                false,
            )?;
        }
    }
    Ok(())
}

#[derive(Default)]
struct Dnp3ConfirmationGroup {
    confirms: Vec<Dnp3StreamingConfirmationRecord>,
    responses: Vec<Dnp3StreamingConfirmationRecord>,
}

type Dnp3ConfirmationKey = ([u8; 32], u64, u64, Option<usize>, u16, u16, u8, bool);

fn dnp3_confirmation_key(r: &Dnp3StreamingConfirmationRecord) -> Dnp3ConfirmationKey {
    let (source, destination) = if r.witness.header().function() == 0 {
        (r.source, r.destination)
    } else {
        (r.destination, r.source)
    };
    let capture = r
        .witness
        .packets()
        .first()
        .map_or([0; 32], |packet| packet.capture);
    (
        capture,
        r.session,
        r.window,
        r.generation,
        source,
        destination,
        r.witness.header().sequence(),
        r.witness.header().unsolicited(),
    )
}

fn dnp3_participant_json(r: &Dnp3StreamingConfirmationRecord) -> Json {
    Json::object([
        ("event", r.event.to_string().into()),
        ("session", r.session.to_string().into()),
        ("window", r.window.to_string().into()),
        (
            "generation",
            r.generation
                .map_or(Json::Null, |generation| generation.to_string().into()),
        ),
        ("direction", r.direction.into()),
        ("source", r.source.into()),
        ("destination", r.destination.into()),
        ("function", r.witness.header().function().into()),
        ("sequence", r.witness.header().sequence().into()),
        (
            "unsolicited_namespace",
            r.witness.header().unsolicited().into(),
        ),
        (
            "confirmation_requested",
            r.witness.header().confirm_requested().into(),
        ),
        ("link_direction", r.witness.link_direction().into()),
        ("ambiguous_context", r.ambiguous.into()),
        ("boundary_verified", r.boundary_verified.into()),
        ("evidence", Evidence::bytes(&r.raw).json()),
    ])
}

/// Emit a DNP3-specific projection without changing generic transaction
/// semantics. Pairing is limited to one active window, one session and one
/// TCP generation; no timestamp, port, order or endpoint-state heuristic is
/// used. The work estimate is charged before any candidate event is emitted,
/// so budget exhaustion cannot return a partial projection.
pub fn correlate_dnp3_confirmations(
    records: &[Dnp3StreamingConfirmationRecord],
    sink: &mut dyn EventSink,
    max_checks: usize,
) -> Result<()> {
    let mut required = records.len();
    let mut groups: BTreeMap<Dnp3ConfirmationKey, Dnp3ConfirmationGroup> = BTreeMap::new();
    for record in records {
        if !matches!(record.witness.header().function(), 0 | 0x81 | 0x82) {
            continue;
        }
        required = required
            .checked_add(1)
            .ok_or_else(|| Error::limit("dnp3_confirmation_checks"))?;
        let group = groups.entry(dnp3_confirmation_key(record)).or_default();
        if record.witness.header().function() == 0 {
            group.confirms.push(record.clone());
        } else {
            group.responses.push(record.clone());
        }
    }
    for group in groups.values() {
        required = required
            .checked_add(
                group
                    .confirms
                    .len()
                    .checked_mul(group.responses.len())
                    .ok_or_else(|| Error::limit("dnp3_confirmation_checks"))?,
            )
            .and_then(|n| n.checked_add(group.responses.len()))
            .ok_or_else(|| Error::limit("dnp3_confirmation_checks"))?;
    }
    if required > max_checks {
        return Err(Error::limit("dnp3_confirmation_checks"));
    }

    for (_, group) in groups {
        if group.confirms.is_empty() {
            continue;
        }
        let mut eligible = Vec::new();
        let mut excluded = Vec::new();
        for response in &group.responses {
            let reason = if !response.witness.header().confirm_requested() {
                "target_does_not_request_confirmation"
            } else if response.ambiguous {
                "ambiguous_stream_context"
            } else if !response.boundary_verified {
                "unverified_stream_boundary"
            } else if !group.confirms.iter().any(|confirm| {
                confirm.direction != response.direction
                    && confirm.witness.link_direction() != response.witness.link_direction()
            }) {
                "direction_evidence_not_jointly_compatible"
            } else {
                ""
            };
            if reason.is_empty() {
                eligible.push(response.clone());
            } else {
                excluded.push((response.clone(), reason));
            }
        }
        let ambiguous_context = group.confirms.iter().any(|r| r.ambiguous)
            || group.responses.iter().any(|r| r.ambiguous);
        let boundary_ok = group.confirms.iter().all(|r| r.boundary_verified)
            && eligible.iter().all(|r| r.boundary_verified);
        let (status, reason) = if ambiguous_context {
            (EvidenceStatus::Ambiguous, "ambiguous_stream_context")
        } else if group.confirms.len() > 1 {
            (
                EvidenceStatus::Ambiguous,
                "duplicate_or_reused_confirmation_identifier",
            )
        } else if eligible.is_empty() {
            (
                EvidenceStatus::Incomplete,
                "no_verified_response_fragment_matches_all_confirmation_fields",
            )
        } else if !boundary_ok {
            (EvidenceStatus::Ambiguous, "unverified_stream_boundary")
        } else if eligible.len() > 1 || !excluded.is_empty() {
            (
                EvidenceStatus::Ambiguous,
                "duplicate_or_reused_response_identifier",
            )
        } else {
            (
                EvidenceStatus::Candidate,
                "unique_verified_stream_fragment_identifiers_not_receipt_or_causality",
            )
        };
        let mut related = group.confirms.iter().map(|r| r.event).collect::<Vec<_>>();
        related.extend(group.responses.iter().map(|r| r.event));
        let mut packets = Vec::new();
        for r in group.confirms.iter().chain(group.responses.iter()) {
            packets.extend(r.witness.packets().iter().copied());
        }
        packets.sort();
        packets.dedup();
        let mut e = Event::new(
            EventKind::Dnp3Confirmation,
            status,
            Json::object([
                ("projection", "dnp3_confirmation_candidate".into()),
                ("reason", reason.into()),
                (
                    "scope",
                    "one_analysis_window_one_stream_session_one_tcp_generation".into(),
                ),
                (
                    "confirms",
                    Json::array(group.confirms.iter().map(dnp3_participant_json)),
                ),
                (
                    "targets",
                    Json::array(eligible.iter().map(dnp3_participant_json)),
                ),
                (
                    "excluded_targets",
                    Json::array(excluded.iter().map(|(r, reason)| {
                        Json::object([
                            ("reason", (*reason).into()),
                            ("participant", dnp3_participant_json(r)),
                        ])
                    })),
                ),
                ("generic_transaction_untouched", true.into()),
                ("source_binding", "capture_complete_required".into()),
            ]),
        );
        e.session = group.confirms.first().map(|r| r.session);
        e.protocol = Some("dnp3".into());
        e.related_events = related;
        e.evidence = Evidence::packets(packets);
        sink.emit(&e)?;
    }
    Ok(())
}

#[cfg(test)]
mod tests {
    use super::super::{
        correlate_dnp3_confirmations, Context, Dnp3StreamingConfirmationRecord,
        IdentifierCorrelator, MessageRecord, TransactionCorrelator,
    };
    use super::*;
    use crate::events::EventSink;
    use pcap_evidence_core::{provenance::PacketId, wire::Endpoint};
    use std::net::{IpAddr, Ipv4Addr};

    const VECTORS: &str = include_str!("../../../snapshot/tests/fixtures/dnp3_workflows.hex");
    const CONFIRMATION_VECTORS: &str =
        include_str!("../../../snapshot/tests/fixtures/dnp3_confirmations.hex");
    #[derive(Default)]
    struct Sink(Vec<Event>);
    impl EventSink for Sink {
        fn run_id(&self) -> &str {
            "dnp-workflow-test"
        }
        fn emit(&mut self, event: &Event) -> Result<u64> {
            self.0.push(event.clone());
            Ok(self.0.len() as u64)
        }
    }
    fn raw(names: &[&str]) -> EvidenceBytes {
        let mut bytes = EvidenceBytes::default();
        for (i, name) in names.iter().enumerate() {
            let hex = VECTORS
                .lines()
                .chain(CONFIRMATION_VECTORS.lines())
                .find(|s| s.split_whitespace().next() == Some(*name))
                .unwrap()
                .split_whitespace()
                .nth(1)
                .unwrap();
            let data: Vec<_> = (0..hex.len())
                .step_by(2)
                .map(|p| u8::from_str_radix(&hex[p..p + 2], 16).unwrap())
                .collect();
            bytes
                .append(
                    &EvidenceBytes::from_packet(
                        &data,
                        PacketId {
                            capture: [3; 32],
                            frame: i as u64 + 1,
                            record_offset: 100 * (i as u64 + 1),
                        },
                        54,
                    ),
                    65536,
                )
                .unwrap();
        }
        bytes
    }
    fn observe_with_projection(
        names: &[&str],
        direction: u8,
        sink: &mut Sink,
        records: &mut Vec<MessageRecord>,
        dnp3_confirmations: &mut Vec<Dnp3StreamingConfirmationRecord>,
    ) {
        let context = Context {
            session: 7,
            window: 1,
            generation: Some(1),
            direction,
            source: Endpoint {
                address: IpAddr::V4(Ipv4Addr::LOCALHOST),
                port: 20000,
            },
            destination: Endpoint {
                address: IpAddr::V4(Ipv4Addr::new(127, 0, 0, 2)),
                port: 40000,
            },
            transport: ProbeTransport::Tcp,
            ambiguous: false,
            boundary_verified: true,
        };
        let mut remaining = 1000;
        let native = pcap_evidence_core::Limits::default();
        let mut retained = Vec::new();
        let mut out = Output {
            context: &context,
            sink,
            records,
            remaining: &mut remaining,
            max_message_bytes: 65536,
            ports: &[],
            native: &native,
            retained: &mut retained,
            deferred: None,
            plugin: 0,
            pairing: &super::super::GenericPairing,
            sink_failed: false,
        };
        let limits = AnalyzerLimits {
            max_buffer_bytes: 65536,
            max_messages: 1000,
            max_work_bytes: 1048576,
        };
        decode(&raw(names), 0, true, &mut out, &limits).unwrap();
        for item in &retained {
            dnp3_confirmations.push(Dnp3StreamingConfirmationRecord {
                event: item.events()[0],
                ..item
                    .state::<Dnp3StreamingConfirmationRecord>()
                    .unwrap()
                    .clone()
            });
        }
    }

    fn observe(names: &[&str], direction: u8, sink: &mut Sink, records: &mut Vec<MessageRecord>) {
        let mut dnp3_confirmations = Vec::new();
        observe_with_projection(names, direction, sink, records, &mut dnp3_confirmations);
    }

    #[test]
    fn link_projection_keeps_reserved_status_source_spans_and_hash() {
        let mut sink = Sink::default();
        let mut records = Vec::new();
        observe(&["secondary_reserved"], 1, &mut sink, &mut records);
        let event = sink
            .0
            .iter()
            .find(|e| e.data.encode().contains("link_workflow"))
            .unwrap();
        assert_eq!(event.status, EvidenceStatus::Rejected);
        assert_eq!(
            event.evidence.byte_length,
            raw(&["secondary_reserved"]).len()
        );
        assert!(event.evidence.reconstructed_sha256.is_some());
        assert_eq!(event.evidence.spans[0].packet_start, 54);
        assert!(records.is_empty());
    }

    #[test]
    fn streaming_assembled_objects_equal_root_and_partial_regions_stay_incomplete() {
        let mut sink = Sink::default();
        let mut records = Vec::new();
        observe(
            &["application_first", "application_final"],
            1,
            &mut sink,
            &mut records,
        );
        let text = sink
            .0
            .iter()
            .find(|e| e.data.encode().contains("application_message"))
            .unwrap()
            .data
            .encode();
        assert!(text.contains("\"kind\":\"object_value\""));
        assert!(text.contains("dnp3_application_fragment_needs_assembly"));
        assert!(text.contains("application_object_evidence"));
        assert!(text.contains("application_fragment_evidence"));
        assert!(text.contains("\"objects\":{\"byte_length\""));
        assert_eq!(records.len(), 1);
    }

    #[test]
    fn candidate_pairs_require_opposite_direction_and_reuse_stays_ambiguous() {
        for reused in [false, true] {
            let mut sink = Sink::default();
            let mut records = Vec::new();
            let requests: &[&str] = if reused {
                &["class_scan_15", "class_scan_15"]
            } else {
                &["class_scan_15"]
            };
            observe(requests, 0, &mut sink, &mut records);
            observe(&["event_response_15"], 1, &mut sink, &mut records);
            IdentifierCorrelator
                .correlate(&records, &mut sink, 1000)
                .unwrap();
            let transaction = sink.0.last().unwrap();
            assert_eq!(transaction.kind, EventKind::Transaction);
            assert_eq!(
                transaction.status,
                if reused {
                    EvidenceStatus::Ambiguous
                } else {
                    EvidenceStatus::Candidate
                }
            );
        }
        let mut sink = Sink::default();
        let mut records = Vec::new();
        observe(&["class_scan_15"], 0, &mut sink, &mut records);
        observe(&["event_response_15"], 0, &mut sink, &mut records);
        IdentifierCorrelator
            .correlate(&records, &mut sink, 1000)
            .unwrap();
        assert_eq!(sink.0.last().unwrap().status, EvidenceStatus::Ambiguous);
    }

    #[test]
    fn dnp3_projection_is_separate_and_carries_both_participant_witnesses() {
        let mut sink = Sink::default();
        let mut records = Vec::new();
        let mut confirmations = Vec::new();
        observe_with_projection(
            &["solicited_confirm"],
            0,
            &mut sink,
            &mut records,
            &mut confirmations,
        );
        observe_with_projection(
            &["solicited_target"],
            1,
            &mut sink,
            &mut records,
            &mut confirmations,
        );
        correlate_dnp3_confirmations(&confirmations, &mut sink, 1000).unwrap();
        let event = sink
            .0
            .iter()
            .find(|e| e.kind == EventKind::Dnp3Confirmation)
            .expect("DNP3-specific projection");
        assert_eq!(event.status, EvidenceStatus::Candidate);
        let data = event.data.encode();
        assert!(data.contains("generic_transaction_untouched"));
        assert!(data.contains("\"confirms\":["));
        assert!(data.contains("\"targets\":["));
        assert!(data.contains("\"evidence\""));
        assert!(event.related_events.len() >= 2);
        assert!(!sink
            .0
            .iter()
            .any(|e| e.kind == EventKind::Transaction
                && e.data.encode().contains("dnp3_confirmation")));
    }

    #[test]
    fn dnp3_projection_retains_unmatched_ambiguous_and_scope_separated_evidence() {
        let mut sink = Sink::default();
        let mut records = Vec::new();
        let mut confirmations = Vec::new();
        observe_with_projection(
            &["solicited_confirm"],
            0,
            &mut sink,
            &mut records,
            &mut confirmations,
        );
        correlate_dnp3_confirmations(&confirmations, &mut sink, 1000).unwrap();
        let unmatched = sink
            .0
            .iter()
            .find(|e| e.kind == EventKind::Dnp3Confirmation)
            .unwrap();
        assert_eq!(unmatched.status, EvidenceStatus::Incomplete);
        assert!(unmatched.data.encode().contains("no_verified_response"));
        assert!(unmatched.data.encode().contains("\"targets\":[]"));

        let mut sink = Sink::default();
        let mut records = Vec::new();
        let mut confirmations = Vec::new();
        observe_with_projection(
            &["solicited_confirm"],
            0,
            &mut sink,
            &mut records,
            &mut confirmations,
        );
        observe_with_projection(
            &["solicited_target"],
            1,
            &mut sink,
            &mut records,
            &mut confirmations,
        );
        let mut duplicate = confirmations[1].clone();
        duplicate.event = duplicate.event.saturating_add(1000);
        confirmations.push(duplicate);
        correlate_dnp3_confirmations(&confirmations, &mut sink, 1000).unwrap();
        assert_eq!(
            sink.0
                .iter()
                .find(|e| e.kind == EventKind::Dnp3Confirmation)
                .unwrap()
                .status,
            EvidenceStatus::Ambiguous
        );

        let mut separated = confirmations[..2].to_vec();
        separated[1].session = separated[1].session.saturating_add(1);
        let before = sink.0.len();
        correlate_dnp3_confirmations(&separated, &mut sink, 1000).unwrap();
        assert_eq!(sink.0.len(), before + 1);
        assert!(sink.0[before..]
            .iter()
            .all(|event| event.kind == EventKind::Dnp3Confirmation
                && event.status == EvidenceStatus::Incomplete));
    }

    #[test]
    fn dnp3_projection_budget_failure_precedes_output() {
        let mut sink = Sink::default();
        let mut records = Vec::new();
        let mut confirmations = Vec::new();
        observe_with_projection(
            &["solicited_confirm"],
            0,
            &mut sink,
            &mut records,
            &mut confirmations,
        );
        let before = sink.0.len();
        assert!(correlate_dnp3_confirmations(&confirmations, &mut sink, 1).is_err());
        assert_eq!(sink.0.len(), before);
    }

    #[test]
    fn no_response_broadcast_and_confirms_do_not_generate_response_hints() {
        let mut sink = Sink::default();
        let mut records = Vec::new();
        observe(
            &["confirm_solicited", "no_response_control", "broadcast_fffd"],
            0,
            &mut sink,
            &mut records,
        );
        assert!(records.is_empty());
        assert!(sink
            .0
            .iter()
            .any(|e| e.data.encode().contains("non_individual_address")));
    }

    #[test]
    fn rejected_crc_has_exact_source_range_and_orphan_fragment_is_not_dropped() {
        let mut sink = Sink::default();
        let mut records = Vec::new();
        observe(
            &["bad_crc_nested_frame", "application_final"],
            1,
            &mut sink,
            &mut records,
        );
        assert!(sink.0.iter().any(|e| e.status == EvidenceStatus::Rejected
            && e.evidence.byte_length == raw(&["bad_crc_nested_frame"]).len()));
        assert!(sink.0.iter().any(|e| e
            .data
            .encode()
            .contains("unmatched_or_conflicting_application_fragment")));
        assert!(records.is_empty());
    }
}
