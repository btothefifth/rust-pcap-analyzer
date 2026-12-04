//! DNP3 projections share the root evidence and workflow decoders. In particular,
//! fragment-local object bytes never masquerade as a complete application body.
//! Transactions and confirmation candidates come from the one transaction
//! correlator ([`Dnp3Pairing`]) and the one DNP3 confirmation correlator
//! ([`Confirmations`]), which the snapshot engine also calls; here they run over
//! the TCP decodes of a closing analysis window.
use super::{
    builtin::{native_limits, one_stream},
    correlate::transaction_event,
    AnalyzerLimits, Output, Retained, Spent,
};
use crate::{
    config::StreamConfig,
    events::{Event, EventKind, EventSink, Evidence, EvidenceStatus},
    Error, ErrorCode, Result,
};
use pcap_evidence_core::{json::Json, provenance::EvidenceBytes, Limits};
use pcap_evidence_protocols::dnp3::{
    self,
    confirm::{
        ConfirmationInput, Confirmations, Dnp3ConfirmationCandidate, Dnp3ConfirmationFragment,
    },
    objects,
    pairing::{Dnp3Pairing, MessageAt},
    workflow::{self, FragmentWitness},
};
use pcap_evidence_protocols::transaction::{self, Budget, Input};
use pcap_evidence_protocols::{
    report::{self as semantics},
    Correlator, ProbeTransport,
};
use std::collections::BTreeMap;

/// One TCP decode of a window, retained for the confirmation correlator. The
/// correlator verifies every fragment of the decode again, so a fragment that
/// cannot be verified blocks its flow exactly as in the snapshot engine.
#[derive(Clone, Debug)]
struct Decoded {
    session: u64,
    window: u64,
    generation: Option<usize>,
    direction: u8,
    ambiguous: bool,
    /// `ambiguous` for a reason other than transport loss.
    ambiguous_beyond_loss: bool,
    boundary_verified: bool,
    transport_loss: bool,
    result: dnp3::Dnp3Result,
    /// Per fragment, the index in [`Retained::events`] of its fragment event.
    events: Vec<Option<usize>>,
    /// Per message, the index in [`Retained::events`] of its message event.
    messages: Vec<usize>,
}

fn retained_state(detail: &'static str) -> Error {
    Error::new(ErrorCode::Invariant, 0, "dnp3_retained_state", detail)
}

/// Emits one confirmation-relevant fragment of a TCP decode. Datagrams are not
/// paired.
fn confirmation_fragment(
    out: &mut Output<'_>,
    raw: &EvidenceBytes,
    witness: &FragmentWitness,
    function_name: &'static str,
) -> Result<u64> {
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
    out.emit(&event)
}

/// The DNP3 plugin's window-close projection: the transaction and the
/// confirmation correlators over the TCP decodes the window retained, under the
/// configured limits. One flow is one session, window and TCP generation. Every
/// transaction and candidate is computed before any event is emitted, so budget
/// exhaustion cannot leave a partial projection.
pub(super) fn close_window(
    retained: &[&Retained],
    sink: &mut dyn EventSink,
    config: &StreamConfig,
    spent: &mut Spent,
) -> Result<()> {
    let mut decoded = Vec::with_capacity(retained.len());
    for item in retained {
        let state = item
            .state::<Decoded>()
            .ok_or_else(|| retained_state("DNP3 state of another type"))?;
        decoded.push((state, item.events()));
    }
    let mut flows: BTreeMap<(u64, u64, Option<usize>), usize> = BTreeMap::new();
    for (d, _) in &decoded {
        flows
            .entry((d.session, d.window, d.generation))
            .or_default();
    }
    let mut sessions = Vec::with_capacity(flows.len());
    for (index, (key, flow)) in flows.iter_mut().enumerate() {
        *flow = index;
        sessions.push(key.0);
    }
    let inputs: Vec<_> = decoded
        .iter()
        .map(|(d, _)| ConfirmationInput {
            flow: flows[&(d.session, d.window, d.generation)],
            direction: usize::from(d.direction),
            protocol: "dnp3",
            dnp3: Some(&d.result),
            ambiguous: d.ambiguous,
            boundary_verified: d.boundary_verified,
        })
        .collect();
    // The decoder's application byte budget, so that a fragment the decoder
    // verified is verified again.
    let limits = Limits {
        max_application_bytes: config.max_plugin_bytes,
        ..config.base.limits.clone()
    };
    let mut events = transactions(&decoded, &flows, &sessions, &limits, spent)?;
    let candidates = Confirmations { limits: &limits }.correlate(&inputs)?;
    for candidate in &candidates {
        if !candidate.confirms.is_empty() {
            events.push(confirmation_event(candidate, &decoded)?);
        }
    }
    for event in &events {
        sink.emit(event)?;
    }
    Ok(())
}

/// The transaction events of a window's DNP3 messages.
fn transactions(
    decoded: &[(&Decoded, &[u64])],
    flows: &BTreeMap<(u64, u64, Option<usize>), usize>,
    sessions: &[u64],
    limits: &Limits,
    spent: &mut Spent,
) -> Result<Vec<Event>> {
    let mut inputs = Vec::new();
    for (d, ids) in decoded {
        for (index, event) in d.messages.iter().enumerate() {
            let reference = *ids
                .get(*event)
                .ok_or_else(|| retained_state("DNP3 message without a message event"))?;
            inputs.push(Input::<Dnp3Pairing, u64> {
                context: transaction::Context {
                    flow: flows[&(d.session, d.window, d.generation)],
                    direction: usize::from(d.direction),
                    // Transport loss does not keep DNP3 out of pairing: a pair
                    // on such a flow has an unverified boundary, and a missing
                    // side may lie in the lost bytes.
                    ambiguous: d.ambiguous_beyond_loss,
                    transport_loss: d.transport_loss,
                    boundary_verified: d.boundary_verified,
                },
                message: MessageAt {
                    result: &d.result,
                    index,
                },
                reference,
            });
        }
    }
    let mut budget = Budget::new(limits).with_spent(*spent);
    let transactions =
        transaction::correlate(&Dnp3Pairing, &inputs, &[], |event| *event, &mut budget)?;
    *spent = budget.spent();
    Ok(transactions
        .iter()
        .map(|t| transaction_event(sessions[t.flow], "dnp3", t.key.to_string(), t, Vec::new()))
        .collect())
}

fn confirmation_event(
    candidate: &Dnp3ConfirmationCandidate,
    decoded: &[(&Decoded, &[u64])],
) -> Result<Event> {
    let participant = |f: &Dnp3ConfirmationFragment| -> Result<(u64, Json)> {
        let (d, ids) = decoded[f.reference.application];
        let event = d
            .events
            .get(f.reference.fragment)
            .copied()
            .flatten()
            .and_then(|index| ids.get(index))
            .copied()
            .ok_or_else(|| retained_state("verified fragment without a fragment event"))?;
        let raw = d.result.fragments()[f.reference.fragment].raw();
        let header = f.witness.header();
        Ok((
            event,
            Json::object([
                ("event", event.to_string().into()),
                ("session", d.session.to_string().into()),
                ("window", d.window.to_string().into()),
                (
                    "generation",
                    d.generation
                        .map_or(Json::Null, |generation| generation.to_string().into()),
                ),
                ("direction", d.direction.into()),
                ("source", f.witness.source().into()),
                ("destination", f.witness.destination().into()),
                ("function", header.function().into()),
                ("sequence", header.sequence().into()),
                ("unsolicited_namespace", header.unsolicited().into()),
                ("confirmation_requested", header.confirm_requested().into()),
                ("link_direction", f.witness.link_direction().into()),
                ("ambiguous_context", d.ambiguous.into()),
                ("boundary_verified", d.boundary_verified.into()),
                ("evidence", Evidence::bytes(raw).json()),
            ]),
        ))
    };
    let (status, reason) = match candidate.status {
        "candidate_confirmation" => (
            EvidenceStatus::Candidate,
            "unique_verified_stream_fragment_identifiers_not_receipt_or_causality",
        ),
        "unmatched_confirmation" => (EvidenceStatus::Incomplete, candidate.reason),
        "ambiguous" => (EvidenceStatus::Ambiguous, candidate.reason),
        _ => return Err(retained_state("unclassified confirmation group")),
    };
    let mut related = Vec::new();
    let mut confirms = Vec::new();
    for f in &candidate.confirms {
        let (event, json) = participant(f)?;
        related.push(event);
        confirms.push(json);
    }
    // Responses in fragment order, whether or not they were excluded.
    let mut responses = Vec::new();
    let mut targets = Vec::new();
    for f in &candidate.targets {
        let (event, json) = participant(f)?;
        responses.push((f.reference, event));
        targets.push(json);
    }
    let mut excluded = Vec::new();
    for target in &candidate.excluded_targets {
        let (event, json) = participant(&target.fragment)?;
        responses.push((target.fragment.reference, event));
        excluded.push(Json::object([
            ("reason", target.reason.into()),
            ("participant", json),
        ]));
    }
    responses.sort();
    related.extend(responses.into_iter().map(|(_, event)| event));
    let mut packets = Vec::new();
    for f in candidate
        .confirms
        .iter()
        .chain(&candidate.targets)
        .chain(candidate.excluded_targets.iter().map(|t| &t.fragment))
    {
        packets.extend(f.witness.packets().iter().copied());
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
            ("confirms", Json::array(confirms)),
            ("targets", Json::array(targets)),
            ("excluded_targets", Json::array(excluded)),
            (
                "unverified_fragments",
                candidate.unclassified_fragments.len().into(),
            ),
            ("generic_transaction_untouched", true.into()),
            ("source_binding", "capture_complete_required".into()),
        ]),
    );
    e.session = Some(
        decoded[candidate.confirms[0].reference.application]
            .0
            .session,
    );
    e.protocol = Some("dnp3".into());
    e.related_events = related;
    e.evidence = Evidence::packets(packets);
    Ok(e)
}

pub(super) fn decode(
    raw: &EvidenceBytes,
    at: i64,
    boundary: bool,
    out: &mut Output<'_>,
    limits: &AnalyzerLimits,
) -> Result<()> {
    let native = native_limits(limits, out.native());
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
            out.fatal = true;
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
            out.fatal = true;
            return Err(error);
        }
    }
    let mut referenced = vec![false; d.fragments().len()];
    let mut verification_work = 0usize;
    let mut fragment_events = Vec::new();
    let mut message_events = Vec::new();
    let mut ids = Vec::new();
    if out.context.transport == ProbeTransport::Tcp {
        fragment_events = vec![None; d.fragments().len()];
        for (index, fragment) in d.fragments().iter().enumerate() {
            if !matches!(fragment.function(), 0 | 0x81 | 0x82) {
                continue;
            }
            match workflow::fragment_witness(&d, index, &native, &mut verification_work) {
                Ok(witness) => {
                    ids.push(confirmation_fragment(
                        out,
                        fragment.raw(),
                        &witness,
                        dnp3::function_code(fragment.function()).as_str(),
                    )?);
                    fragment_events[index] = Some(ids.len() - 1);
                }
                Err(error) if error.code == pcap_evidence_core::ErrorCode::LimitExceeded => {
                    return Err(out.abort(error));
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
        let class = message.class();
        let solicited = matches!(
            class,
            dnp3::MessageClass::Request | dnp3::MessageClass::Response
        );
        let no_response = class == dnp3::MessageClass::Request
            && dnp3::FunctionCode::from_wire(message.function()).suppresses_response();
        let verified = workflow::message_direction(&d, index, &native, &mut verification_work);
        if verified
            .as_ref()
            .is_err_and(|e| e.code == pcap_evidence_core::ErrorCode::LimitExceeded)
        {
            return Err(out.abort(Error::limit("dnp3_correlation_work")));
        }
        let pairing = if !message.complete() {
            "incomplete"
        } else if no_response {
            "no_response_expected"
        } else if !solicited {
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
        let id = out.message(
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
            None,
            message.complete(),
        )?;
        ids.push(id);
        message_events.push(ids.len() - 1);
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
    if out.context.transport == ProbeTransport::Tcp {
        let state = Decoded {
            session: out.context.session,
            window: out.context.window,
            generation: out.context.generation,
            direction: out.context.direction,
            ambiguous: out.context.ambiguous,
            ambiguous_beyond_loss: out.context.ambiguous_beyond_loss,
            boundary_verified: out.context.boundary_verified,
            transport_loss: out.context.transport_loss,
            result: d,
            events: fragment_events,
            messages: message_events,
        };
        out.retain(ids, Box::new(state));
    }
    Ok(())
}

#[cfg(test)]
mod tests {
    use super::super::{Context, MessageRecord};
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
        retained: &mut Vec<Retained>,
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
            ambiguous_beyond_loss: false,
            transport_loss: false,
            boundary_verified: true,
        };
        let mut remaining = 1000;
        let native = pcap_evidence_core::Limits::default();
        let mut out = Output {
            context: &context,
            sink,
            records,
            remaining: &mut remaining,
            max_message_bytes: 65536,
            ports: &[],
            native: &native,
            retained,
            deferred: None,
            plugin: 0,
            rules: &super::super::builtin::Builtin(super::super::builtin::Kind::Dnp3),
            fatal: false,
        };
        let limits = AnalyzerLimits {
            max_buffer_bytes: 65536,
            max_messages: 1000,
            max_work_bytes: 1048576,
        };
        decode(&raw(names), 0, true, &mut out, &limits).unwrap();
    }

    fn observe(names: &[&str], direction: u8, sink: &mut Sink, records: &mut Vec<MessageRecord>) {
        let mut retained = Vec::new();
        observe_with_projection(names, direction, sink, records, &mut retained);
    }

    /// The window-close projection with the decoder's limits and `max_checks`.
    fn project(retained: &[Retained], sink: &mut Sink, max_checks: usize) -> Result<()> {
        let mut config = StreamConfig {
            max_plugin_bytes: 65536,
            ..StreamConfig::default()
        };
        config.base.limits.max_correlation_checks = max_checks;
        let own: Vec<&Retained> = retained.iter().collect();
        close_window(&own, sink, &config, &mut Spent::default())
    }

    /// A copy of a retained decode, edited by `change`, whose events are renumbered.
    fn copy(item: &Retained, change: impl FnOnce(&mut Decoded)) -> Retained {
        let mut state = item.state::<Decoded>().unwrap().clone();
        change(&mut state);
        Retained {
            plugin: item.plugin,
            events: item
                .events()
                .iter()
                .map(|e| e.saturating_add(1000))
                .collect(),
            state: Box::new(state),
        }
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
        // DNP3 messages pair through the transaction correlator, not records:
        // the assembled message enters it as one response at window close.
        assert!(records.is_empty());
        let mut sink = Sink::default();
        let mut retained = Vec::new();
        observe_with_projection(
            &["application_first", "application_final"],
            1,
            &mut sink,
            &mut records,
            &mut retained,
        );
        let assembled: Vec<u64> = (1..)
            .zip(&sink.0)
            .filter(|(_, e)| {
                e.kind == EventKind::Message && e.data.encode().contains("application_message")
            })
            .map(|(id, _)| id)
            .collect();
        assert_eq!(assembled.len(), 1);
        let before = sink.0.len();
        project(&retained, &mut sink, 100_000).unwrap();
        let transactions: Vec<_> = sink.0[before..]
            .iter()
            .filter(|e| e.kind == EventKind::Transaction)
            .collect();
        assert_eq!(transactions.len(), 1);
        assert_eq!(transactions[0].related_events, assembled);
        let data = transactions[0].data.encode();
        assert!(data.contains("\"requests\":[]"));
        assert!(data.contains(&format!("\"responses\":[\"{}\"]", assembled[0])));
    }

    /// The transaction events of `requests` (direction 0) and `responses`
    /// (direction `response_direction`) at window close.
    fn transactions_of(
        requests: &[&str],
        responses: &[&str],
        response_direction: u8,
    ) -> Vec<Event> {
        let mut sink = Sink::default();
        let mut records = Vec::new();
        let mut retained = Vec::new();
        observe_with_projection(requests, 0, &mut sink, &mut records, &mut retained);
        observe_with_projection(
            responses,
            response_direction,
            &mut sink,
            &mut records,
            &mut retained,
        );
        assert!(records.is_empty());
        let before = sink.0.len();
        project(&retained, &mut sink, 100_000).unwrap();
        sink.0[before..]
            .iter()
            .filter(|e| e.kind == EventKind::Transaction)
            .cloned()
            .collect()
    }

    #[test]
    fn candidate_pairs_require_opposite_direction_and_reuse_stays_ambiguous() {
        for reused in [false, true] {
            let requests: &[&str] = if reused {
                &["class_scan_15", "class_scan_15"]
            } else {
                &["class_scan_15"]
            };
            let events = transactions_of(requests, &["event_response_15"], 1);
            assert_eq!(events.len(), 1);
            assert_eq!(
                events[0].status,
                if reused {
                    EvidenceStatus::Ambiguous
                } else {
                    EvidenceStatus::Candidate
                }
            );
            assert_eq!(events[0].related_events.len(), requests.len() + 1);
        }
        let events = transactions_of(&["class_scan_15"], &["event_response_15"], 0);
        assert_eq!(events.len(), 1);
        assert_eq!(events[0].status, EvidenceStatus::Ambiguous);
    }

    #[test]
    fn dnp3_projection_is_separate_and_carries_both_participant_witnesses() {
        let mut sink = Sink::default();
        let mut records = Vec::new();
        let mut retained = Vec::new();
        observe_with_projection(
            &["solicited_confirm"],
            0,
            &mut sink,
            &mut records,
            &mut retained,
        );
        observe_with_projection(
            &["solicited_target"],
            1,
            &mut sink,
            &mut records,
            &mut retained,
        );
        project(&retained, &mut sink, 100_000).unwrap();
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
        let mut retained = Vec::new();
        observe_with_projection(
            &["solicited_confirm"],
            0,
            &mut sink,
            &mut records,
            &mut retained,
        );
        project(&retained, &mut sink, 100_000).unwrap();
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
        let mut retained = Vec::new();
        observe_with_projection(
            &["solicited_confirm"],
            0,
            &mut sink,
            &mut records,
            &mut retained,
        );
        observe_with_projection(
            &["solicited_target"],
            1,
            &mut sink,
            &mut records,
            &mut retained,
        );
        let duplicate = copy(&retained[1], |_| {});
        retained.push(duplicate);
        project(&retained, &mut sink, 100_000).unwrap();
        assert_eq!(
            sink.0
                .iter()
                .find(|e| e.kind == EventKind::Dnp3Confirmation)
                .unwrap()
                .status,
            EvidenceStatus::Ambiguous
        );

        let separated = [
            copy(&retained[0], |_| {}),
            copy(&retained[1], |d| d.session = d.session.saturating_add(1)),
        ];
        let before = sink.0.len();
        project(&separated, &mut sink, 100_000).unwrap();
        let confirmations: Vec<_> = sink.0[before..]
            .iter()
            .filter(|event| event.kind == EventKind::Dnp3Confirmation)
            .collect();
        assert_eq!(confirmations.len(), 1);
        assert_eq!(confirmations[0].status, EvidenceStatus::Incomplete);
    }

    #[test]
    fn dnp3_projection_budget_failure_precedes_output() {
        let mut sink = Sink::default();
        let mut records = Vec::new();
        let mut retained = Vec::new();
        observe_with_projection(
            &["solicited_confirm"],
            0,
            &mut sink,
            &mut records,
            &mut retained,
        );
        let before = sink.0.len();
        assert!(project(&retained, &mut sink, 1).is_err());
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

    fn confirmation_events(sink: &Sink) -> Vec<&Event> {
        sink.0
            .iter()
            .filter(|e| e.kind == EventKind::Dnp3Confirmation)
            .collect()
    }

    #[test]
    fn dnp3_projection_unverifiable_fragment_blocks_its_flow_as_in_snapshot() {
        let mut sink = Sink::default();
        let mut records = Vec::new();
        let mut retained = Vec::new();
        observe_with_projection(
            &["solicited_confirm"],
            0,
            &mut sink,
            &mut records,
            &mut retained,
        );
        observe_with_projection(
            &["solicited_target"],
            1,
            &mut sink,
            &mut records,
            &mut retained,
        );
        observe_with_projection(
            &["broadcast_fffd"],
            0,
            &mut sink,
            &mut records,
            &mut retained,
        );
        project(&retained, &mut sink, 100_000).unwrap();
        let events = confirmation_events(&sink);
        assert_eq!(events.len(), 1);
        assert_eq!(events[0].status, EvidenceStatus::Ambiguous);
        let data = events[0].data.encode();
        assert!(data.contains("\"reason\":\"unverified_fragment_identifier_in_same_flow\""));
        assert!(data.contains("\"unverified_fragments\":1"));

        // The same fragment in another TCP generation does not block this one.
        let mut sink = Sink::default();
        let other = copy(&retained[2], |d| d.generation = Some(2));
        retained[2] = other;
        project(&retained, &mut sink, 100_000).unwrap();
        let events = confirmation_events(&sink);
        assert_eq!(events.len(), 1);
        assert_eq!(events[0].status, EvidenceStatus::Candidate);
        assert!(events[0]
            .data
            .encode()
            .contains("\"unverified_fragments\":0"));
    }

    #[test]
    fn dnp3_projection_context_rules_exclude_targets_and_qualify_the_group() {
        let mut sink = Sink::default();
        let mut records = Vec::new();
        let mut retained = Vec::new();
        observe_with_projection(
            &["solicited_confirm"],
            0,
            &mut sink,
            &mut records,
            &mut retained,
        );
        observe_with_projection(
            &["solicited_target"],
            1,
            &mut sink,
            &mut records,
            &mut retained,
        );
        let verdict = |retained: &[Retained]| {
            let mut sink = Sink::default();
            project(retained, &mut sink, 100_000).unwrap();
            let events = confirmation_events(&sink);
            assert_eq!(events.len(), 1);
            (events[0].status, events[0].data.encode())
        };

        let unbounded_target = [
            copy(&retained[0], |_| {}),
            copy(&retained[1], |d| d.boundary_verified = false),
        ];
        let (status, data) = verdict(&unbounded_target);
        assert_eq!(status, EvidenceStatus::Incomplete);
        assert!(data.contains(
            "\"reason\":\"no_verified_response_fragment_matches_all_confirmation_fields\""
        ));
        assert!(data.contains("\"excluded_targets\":[{\"reason\":\"unverified_stream_boundary\""));
        assert!(data.contains("\"targets\":[]"));

        let unbounded_confirm = [
            copy(&retained[0], |d| d.boundary_verified = false),
            copy(&retained[1], |_| {}),
        ];
        let (status, data) = verdict(&unbounded_confirm);
        assert_eq!(status, EvidenceStatus::Ambiguous);
        assert!(data.contains("\"reason\":\"unverified_stream_boundary\""));

        let ambiguous_target = [
            copy(&retained[0], |_| {}),
            copy(&retained[1], |d| d.ambiguous = true),
        ];
        let (status, data) = verdict(&ambiguous_target);
        assert_eq!(status, EvidenceStatus::Ambiguous);
        assert!(data.contains("\"reason\":\"ambiguous_stream_context\""));
        assert!(data.contains("\"targets\":[]"));
    }
}
