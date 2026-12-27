//! DNP3 projections share the root evidence and workflow decoders. In particular,
//! fragment-local object bytes never masquerade as a complete application body.
//! Transactions and confirmation candidates come from the one transaction
//! correlator ([`Dnp3Pairing`]) and the one DNP3 confirmation correlator
//! ([`confirm::confirmation_candidates`]), which the snapshot engine also
//! calls; here they run over the TCP decodes of a closing analysis window.
use super::{
    builtin::{native_limits, one_stream},
    correlate::transaction_event,
    AnalyzerLimits, IssueEvidence, Output, Retained, Spent,
};
use crate::{
    config::StreamConfig,
    events::{
        Dnp3Application, Dnp3Confirmation, Dnp3ConfirmationFragment, Dnp3FragmentEvidence,
        Dnp3FragmentSemantics, Dnp3Link, Dnp3Participant, Event, EventSink, Evidence,
        EvidenceStatus, IssueDetail, Message, ProtocolIssue, TransactionDetail,
    },
    Error, ErrorCode, Result,
};
use pcap_evidence_core::{
    provenance::{EvidenceBytes, PacketId},
    tcp::{Acknowledgement, Missing},
    Limits,
};
use pcap_evidence_protocols::dnp3::{
    self,
    confirm::{self, ConfirmationInput, Dnp3ConfirmationCandidate},
    objects,
    pairing::{Dnp3Pairing, MessageAt},
    workflow::{self, FragmentWitness},
};
use pcap_evidence_protocols::transaction::{self, Budget, Competitor, Input};
use pcap_evidence_protocols::{
    report::{self as semantics},
    ProbeTransport,
};
use std::collections::{BTreeMap, BTreeSet};
use std::sync::Arc;

/// One TCP decode of a window, retained for the confirmation correlator. The
/// correlator verifies every fragment of the decode again, so a fragment that
/// cannot be verified blocks its flow exactly as in the snapshot engine.
#[derive(Clone, Debug)]
struct Decoded {
    session: u64,
    window: u64,
    generation: Option<usize>,
    direction: u8,
    /// The context's ambiguity for a reason other than transport loss.
    ambiguous_beyond_loss: bool,
    /// The confirmation context rule, shared with the snapshot engine: the
    /// flow lost transport bytes in either direction, or more than one
    /// analyzer was selected. Clock anomalies are not confirmation inputs.
    confirmation_ambiguous: bool,
    boundary_verified: bool,
    anchored: bool,
    transport_loss: bool,
    goes_on: [bool; 2],
    acknowledgements: Arc<[Acknowledgement]>,
    missing: Option<Arc<Missing>>,
    result: dnp3::Dnp3Result,
    /// Per fragment, the index in [`Retained::events`] of its fragment event.
    events: Vec<Option<usize>>,
    /// Per message, the index in [`Retained::events`] of its message event.
    messages: Vec<usize>,
    /// Per unfinished transport fragment, the index in [`Retained::events`]
    /// of the issue event that reported its drop.
    unfinished: Vec<usize>,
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
        status,
        Message::Dnp3ConfirmationFragment(Dnp3ConfirmationFragment {
            function_name,
            function: witness.header().function(),
            sequence: witness.header().sequence(),
            unsolicited_namespace: witness.header().unsolicited(),
            source: witness.source(),
            destination: witness.destination(),
            link_direction: witness.link_direction(),
        }),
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
    // Flows where the analyzer failed, with the capture of each failed
    // chunk: the messages it did not decode are unknown, as in the snapshot
    // engine (a blanket competitor of the capture for transactions, an
    // ambiguous context for confirmations).
    let mut failed: BTreeMap<FlowKey, BTreeSet<Option<[u8; 32]>>> = BTreeMap::new();
    for item in retained {
        if let Some(state) = item.state::<Decoded>() {
            decoded.push((state, item.events()));
        } else if let Some(issue) = item.state::<IssueEvidence>() {
            let c = &issue.context;
            failed
                .entry((c.session, c.window, c.generation))
                .or_default()
                .insert(issue.capture);
        } else {
            return Err(retained_state("DNP3 state of another type"));
        }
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
            ambiguous: d.confirmation_ambiguous
                || failed.contains_key(&(d.session, d.window, d.generation)),
            boundary_verified: d.boundary_verified,
        })
        .collect();
    // The decoder's application byte budget, so that a fragment the decoder
    // verified is verified again.
    let limits = Limits {
        max_application_bytes: config.max_plugin_bytes,
        ..config.base.limits.clone()
    };
    let mut events = transactions(&decoded, &flows, &failed, &sessions, &limits, spent)?;
    let candidates = confirm::confirmation_candidates(&inputs, &limits, 0)?;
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

/// A flow: session, window and TCP generation.
type FlowKey = (u64, u64, Option<usize>);

/// The transaction events of a window's DNP3 messages.
fn transactions(
    decoded: &[(&Decoded, &[u64])],
    flows: &BTreeMap<(u64, u64, Option<usize>), usize>,
    failed: &BTreeMap<FlowKey, BTreeSet<Option<[u8; 32]>>>,
    sessions: &[u64],
    limits: &Limits,
    spent: &mut Spent,
) -> Result<Vec<Event>> {
    let mut inputs = Vec::new();
    // What each flow lost, with the bytes that nobody could read.
    let mut missing = BTreeMap::new();
    for (d, _) in decoded
        .iter()
        .filter(|(d, _)| !d.result.unread().is_empty())
    {
        let key = (d.session, d.window, d.generation);
        let entry = missing
            .entry(key)
            .or_insert((d.missing.as_deref(), [vec![], vec![]]));
        if let Some(unread) = entry.1.get_mut(usize::from(d.direction)) {
            unread.extend_from_slice(d.result.unread());
        }
    }
    let missing: BTreeMap<_, _> = missing
        .into_iter()
        .map(|(key, (missing, [a, b]))| {
            let missing = missing.cloned();
            (
                key,
                missing.map(|m| m.with_unread(0, &a).with_unread(1, &b)),
            )
        })
        .collect();
    for (d, ids) in decoded {
        let unread = missing.get(&(d.session, d.window, d.generation));
        let transport_loss = d.transport_loss || unread.is_some();
        let missing = unread.map_or(d.missing.as_deref(), Option::as_ref);
        for (index, event) in d.messages.iter().enumerate() {
            let reference = *ids
                .get(*event)
                .ok_or_else(|| retained_state("DNP3 message without a message event"))?;
            let direction = usize::from(d.direction);
            let message = MessageAt {
                result: &d.result,
                index,
            };
            let packets = d.result.messages()[index].packets().iter().copied();
            let acknowledged = transaction::acknowledged(packets, &d.acknowledgements);
            let next_unseen =
                transaction::next_unseen(message.place(), &d.acknowledgements, d.goes_on[0]);
            let missing = missing.zip(message.place()).and_then(|(missing, place)| {
                transaction::missing(missing, direction, place.end, acknowledged)
            });
            inputs.push(Input::<Dnp3Pairing, u64> {
                context: transaction::Context {
                    flow: flows[&(d.session, d.window, d.generation)],
                    direction,
                    // Transport loss does not keep DNP3 out of pairing: a pair
                    // on such a flow has an unverified boundary, and a missing
                    // side may lie in the lost bytes.
                    // A failed chunk whose bytes span captures blocks no
                    // one capture: the context is ambiguous instead.
                    ambiguous: d.ambiguous_beyond_loss
                        || failed
                            .get(&(d.session, d.window, d.generation))
                            .is_some_and(|captures| captures.contains(&None)),
                    order_uncertain: d.ambiguous_beyond_loss,
                    acknowledged,
                    // Datagrams have no generation, and no such number.
                    silent: d.generation.is_some() && acknowledged.is_none(),
                    missing,
                    transport_loss,
                    // A loss with a known place says nothing about what came before it.
                    boundary_verified: d.boundary_verified || d.anchored && missing == Some([0; 2]),
                    next_unseen,
                    goes_on: d.goes_on,
                },
                message,
                reference,
            });
        }
    }
    // A transport fragment dropped before its final segment competes with
    // the groups of its key, as in the snapshot engine.
    let mut competitors = Vec::new();
    for (d, ids) in decoded {
        for (fragment, index) in d.result.unfinished().iter().zip(&d.unfinished) {
            let event = *ids
                .get(*index)
                .ok_or_else(|| retained_state("unfinished fragment without an issue event"))?;
            competitors.push(Competitor {
                flow: flows[&(d.session, d.window, d.generation)],
                capture: fragment.capture,
                prefix: fragment.prefix.clone(),
                at: Some((usize::from(d.direction), fragment.start)),
                witness: Some(event),
            });
        }
    }
    for (key, captures) in failed {
        let Some(flow) = flows.get(key) else {
            continue;
        };
        for capture in captures.iter().flatten() {
            competitors.push(Competitor {
                flow: *flow,
                capture: *capture,
                prefix: String::new(),
                at: None,
                witness: None,
            });
        }
    }
    // Competing issues are charged as work, not messages (the stream
    // contract): the decoder caps messages per window and reports the units
    // past the cap as issues.
    let mut budget = Budget::competitors_as_work(limits).with_spent(*spent);
    let transactions = transaction::correlate(
        &Dnp3Pairing,
        &inputs,
        &competitors,
        |event| *event,
        &mut budget,
    )?;
    *spent = budget.spent();
    Ok(transactions
        .iter()
        .map(|t| {
            transaction_event(
                sessions[t.flow],
                "dnp3",
                t.key.to_string(),
                t,
                TransactionDetail::None,
            )
        })
        .collect())
}

fn confirmation_event(
    candidate: &Dnp3ConfirmationCandidate,
    decoded: &[(&Decoded, &[u64])],
) -> Result<Event> {
    let participant = |f: &confirm::Dnp3ConfirmationFragment| -> Result<(u64, Dnp3Participant)> {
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
            Dnp3Participant {
                event,
                session: d.session,
                window: d.window,
                generation: d.generation,
                direction: d.direction,
                source: f.witness.source(),
                destination: f.witness.destination(),
                function: header.function(),
                sequence: header.sequence(),
                unsolicited_namespace: header.unsolicited(),
                confirmation_requested: header.confirm_requested(),
                link_direction: f.witness.link_direction(),
                ambiguous_context: d.confirmation_ambiguous,
                boundary_verified: d.boundary_verified,
                evidence: Evidence::bytes(raw),
            },
        ))
    };
    // A group always has a confirm; an unverified fragment is a group's
    // ambiguity, never a group of its own.
    if matches!(
        candidate.verdict,
        confirm::ConfirmationVerdict::Unverified(_)
    ) {
        return Err(retained_state("unclassified confirmation group"));
    }
    let (status, reason) = (candidate.verdict.status(), candidate.verdict.reason());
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
        excluded.push((target.reason, json));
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
        status,
        Dnp3Confirmation {
            reason,
            confirms,
            targets,
            excluded_targets: excluded,
            unverified_fragments: candidate.unclassified_fragments.len(),
        },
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

/// The object and workflow projections of the decode's fragment `index`.
fn fragment_semantics(
    fragment: &dnp3::ApplicationFragment,
    index: usize,
    semantic: &semantics::Limits,
) -> Dnp3FragmentSemantics {
    Dnp3FragmentSemantics {
        fragment_index: index,
        object_fields: objects::fragment_json(fragment, semantic.clone()),
        application_workflow: semantics::as_json(workflow::application(
            fragment.raw(),
            semantic.clone(),
        )),
    }
}

/// The evidence of a DNP3 issue: the packets the decoder named for it, as in
/// the snapshot report, not every packet of the chunk. When the chunk bytes of
/// those packets are one contiguous range, the evidence is that range's bytes;
/// otherwise it is the packets alone.
fn issue_evidence(raw: &EvidenceBytes, packets: &[PacketId]) -> Result<Evidence> {
    let named: BTreeSet<&PacketId> = packets.iter().collect();
    let mut range: Option<std::ops::Range<usize>> = None;
    let mut contiguous = true;
    for span in raw
        .spans()
        .iter()
        .filter(|span| named.contains(&span.packet))
    {
        match &mut range {
            None => range = Some(span.start..span.end),
            Some(range) if range.end == span.start => range.end = span.end,
            Some(_) => contiguous = false,
        }
    }
    match range {
        Some(range) if contiguous => {
            let slice = raw.slice(range)?;
            if slice.packets() == Evidence::packets(packets.to_vec()).packets {
                return Ok(Evidence::bytes(&slice));
            }
            Ok(Evidence::packets(packets.to_vec()))
        }
        _ => Ok(Evidence::packets(packets.to_vec())),
    }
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
    let mut issue_events = Vec::with_capacity(d.issues().len());
    for issue in d.issues() {
        issue_events.push(out.issue_event_citing(
            "dnp3",
            issue.code,
            raw,
            || issue_evidence(raw, &issue.packets),
            Vec::new(),
        )?);
    }
    for rejected in d.rejected_link_ranges() {
        if *out.remaining == 0 {
            return Err(Error::limit("plugin_events"));
        }
        *out.remaining -= 1;
        let mut event = Event::new(
            if rejected.incomplete() {
                EvidenceStatus::Incomplete
            } else {
                EvidenceStatus::Rejected
            },
            ProtocolIssue {
                reason: rejected.code().into(),
                detail: IssueDetail::Dnp3Link {
                    declared_length: rejected.declared_length(),
                },
            },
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
            status,
            Message::Dnp3Link(Dnp3Link {
                control: frame.control(),
                function_name: frame.link_control().function_name,
                source: frame.source(),
                destination: frame.destination(),
                broadcast: frame.broadcast(),
                destination_address_kind: workflow::address_kind(frame.destination()),
                broadcast_confirm_policy: workflow::broadcast_confirm_policy(frame.destination()),
                link_workflow: decoded.json()?,
            }),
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
                    out.issue_with(
                        "dnp3",
                        "dnp3_confirmation_fragment_unverified",
                        fragment.raw(),
                        vec![("error", error.json())],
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
        let single_complete = message.complete() && message.fragments().len() == 1;
        let object_semantic_subset = objects::assembled_message_json(
            message.objects(),
            message.function(),
            message.complete(),
            semantic.clone(),
        );
        let application_object_evidence = Evidence::bytes(message.objects());
        let object_semantic_subsets = if single_complete {
            let index = message.fragments()[0];
            let fragment = &d.fragments()[index];
            vec![Dnp3FragmentSemantics {
                fragment_index: index,
                object_fields: object_semantic_subset.clone(),
                application_workflow: semantics::as_json(workflow::application(
                    fragment.raw(),
                    semantic.clone(),
                )),
            }]
        } else {
            message
                .fragments()
                .iter()
                .map(|index| fragment_semantics(&d.fragments()[*index], *index, &semantic))
                .collect()
        };
        let application_fragment_evidence = message
            .fragments()
            .iter()
            .map(|index| {
                let fragment = &d.fragments()[*index];
                Dnp3FragmentEvidence {
                    fragment_index: *index,
                    control: fragment.control(),
                    function: fragment.function(),
                    sequence: fragment.sequence(),
                    first: fragment.first(),
                    final_fragment: fragment.final_fragment(),
                    objects: if single_complete {
                        application_object_evidence.clone()
                    } else {
                        Evidence::bytes(fragment.objects())
                    },
                    raw: Evidence::bytes(fragment.raw()),
                }
            })
            .collect();
        let id = out.message(
            "dnp3",
            &selected,
            None,
            Message::Dnp3Application(Dnp3Application {
                source: message.source(),
                destination: message.destination(),
                function: message.function(),
                function_name: dnp3::function_code(message.function()).as_str(),
                sequence: message.first_sequence(),
                class: message.class().as_str(),
                complete: message.complete(),
                pairing_eligibility: pairing,
                object_semantic_subset,
                object_semantic_subsets,
                application_object_evidence,
                application_fragment_evidence,
                transport_scope: if out.context.transport == ProbeTransport::Udp {
                    "one_datagram"
                } else {
                    "one_reconstruction_window"
                },
            }),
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
                Message::Dnp3Fragment(fragment_semantics(fragment, index, &semantic)),
                None,
                false,
            )?;
        }
    }
    if out.context.transport == ProbeTransport::Tcp {
        let mut unfinished = Vec::with_capacity(d.unfinished().len());
        for fragment in d.unfinished() {
            let event = *issue_events
                .get(fragment.issue)
                .ok_or_else(|| retained_state("unfinished fragment without its issue"))?;
            ids.push(event);
            unfinished.push(ids.len() - 1);
        }
        let state = Decoded {
            session: out.context.session,
            window: out.context.window,
            generation: out.context.generation,
            direction: out.context.direction,
            ambiguous_beyond_loss: out.context.ambiguous_beyond_loss,
            confirmation_ambiguous: out.context.transport_loss || out.context.competing_analyzers,
            boundary_verified: out.context.boundary_verified,
            anchored: out.context.anchored,
            transport_loss: out.context.transport_loss,
            goes_on: out.context.goes_on,
            acknowledgements: out.context.acknowledgements.clone(),
            missing: out.context.missing.clone(),
            result: d,
            events: fragment_events,
            messages: message_events,
            unfinished,
        };
        out.retain(ids, Box::new(state));
    }
    Ok(())
}

#[cfg(test)]
mod tests {
    use super::super::{Context, MessageRecord};
    use super::*;
    use crate::events::{EventKind, EventSink};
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
        raw_after(0, names)
    }
    /// Each message in a packet of its own, after packet `last`.
    fn raw_after(last: u64, names: &[&str]) -> EvidenceBytes {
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
                            frame: last + i as u64 + 1,
                            record_offset: 100 * (last + i as u64 + 1),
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
        with_output(direction, sink, records, retained, |out, limits| {
            decode(&raw(names), 0, true, out, limits).unwrap();
        });
    }

    /// Runs `f` with the DNP3 plugin's output for one direction of flow 7/1/1.
    fn with_output(
        direction: u8,
        sink: &mut Sink,
        records: &mut Vec<MessageRecord>,
        retained: &mut Vec<Retained>,
        f: impl FnOnce(&mut Output<'_>, &AnalyzerLimits),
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
            competing_analyzers: false,
            untimed: false,
            acknowledgements: Default::default(),
            missing: None,
            transport_loss: false,
            goes_on: [false; 2],
            boundary_verified: true,
            anchored: true,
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
        f(&mut out, &limits);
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
            .find(|e| e.data_json().encode().contains("link_workflow"))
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
            .find(|e| e.data_json().encode().contains("application_message"))
            .unwrap()
            .data_json()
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
                e.kind() == EventKind::Message
                    && e.data_json().encode().contains("application_message")
            })
            .map(|(id, _)| id)
            .collect();
        assert_eq!(assembled.len(), 1);
        let before = sink.0.len();
        project(&retained, &mut sink, 100_000).unwrap();
        let transactions: Vec<_> = sink.0[before..]
            .iter()
            .filter(|e| e.kind() == EventKind::Transaction)
            .collect();
        assert_eq!(transactions.len(), 1);
        assert_eq!(transactions[0].related_events, assembled);
        let data = transactions[0].data_json().encode();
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
        let responses = raw_after(requests.len() as u64, responses);
        with_output(
            response_direction,
            &mut sink,
            &mut records,
            &mut retained,
            |out, limits| decode(&responses, 0, true, out, limits).unwrap(),
        );
        assert!(records.is_empty());
        let before = sink.0.len();
        project(&retained, &mut sink, 100_000).unwrap();
        sink.0[before..]
            .iter()
            .filter(|e| e.kind() == EventKind::Transaction)
            .cloned()
            .collect()
    }

    #[test]
    fn candidate_pairs_require_opposite_direction() {
        let events = transactions_of(&["class_scan_15"], &["event_response_15"], 1);
        assert_eq!(events.len(), 1);
        assert_eq!(events[0].status, EvidenceStatus::Candidate);
        assert_eq!(events[0].related_events.len(), 2);
        let events = transactions_of(&["class_scan_15"], &["event_response_15"], 0);
        assert_eq!(events.len(), 1);
        assert_eq!(events[0].status, EvidenceStatus::Ambiguous);
    }

    /// The response belongs to the request before it, but nothing shows that it does not answer
    /// the one before that.
    #[test]
    fn a_response_after_two_requests_with_its_number_is_a_candidate_of_the_last() {
        let requests = ["class_scan_15", "class_scan_15"];
        let events = transactions_of(&requests, &["event_response_15"], 1);
        let told: Vec<_> = events
            .iter()
            .map(|e| {
                let data = e.data_json().encode();
                let reason = data.split('"').nth(3).unwrap().to_owned();
                (e.status, reason, e.related_events.len())
            })
            .collect();
        assert_eq!(
            told,
            [
                (EvidenceStatus::Ambiguous, "identifier_reuse".into(), 1),
                (
                    EvidenceStatus::Candidate,
                    "matched_by_order_unverified_boundary".into(),
                    2
                ),
            ]
        );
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
            .find(|e| e.kind() == EventKind::Dnp3Confirmation)
            .expect("DNP3-specific projection");
        assert_eq!(event.status, EvidenceStatus::Candidate);
        let data = event.data_json().encode();
        assert!(data.contains("generic_transaction_untouched"));
        assert!(data.contains("\"confirms\":["));
        assert!(data.contains("\"targets\":["));
        assert!(data.contains("\"evidence\""));
        assert!(event.related_events.len() >= 2);
        assert!(!sink.0.iter().any(|e| e.kind() == EventKind::Transaction
            && e.data_json().encode().contains("dnp3_confirmation")));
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
            .find(|e| e.kind() == EventKind::Dnp3Confirmation)
            .unwrap();
        assert_eq!(unmatched.status, EvidenceStatus::Incomplete);
        assert!(unmatched
            .data_json()
            .encode()
            .contains("no_verified_response"));
        assert!(unmatched.data_json().encode().contains("\"targets\":[]"));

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
                .find(|e| e.kind() == EventKind::Dnp3Confirmation)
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
            .filter(|event| event.kind() == EventKind::Dnp3Confirmation)
            .collect();
        assert_eq!(confirmations.len(), 1);
        assert_eq!(confirmations[0].status, EvidenceStatus::Incomplete);
    }

    #[test]
    fn a_failed_analyzer_leaves_its_flow_ambiguous_as_in_snapshot() {
        for failed in [false, true] {
            let mut sink = Sink::default();
            let mut records = Vec::new();
            let mut retained = Vec::new();
            observe_with_projection(
                &["class_scan_15"],
                0,
                &mut sink,
                &mut records,
                &mut retained,
            );
            if failed {
                // The response direction's analyzer fails: its messages are unknown.
                with_output(1, &mut sink, &mut records, &mut retained, |out, _| {
                    let error = Error::new(ErrorCode::Invariant, 0, "dnp3_test", "failed");
                    out.error_issue("dnp3", &error, &raw(&["event_response_15"]))
                        .unwrap();
                });
            }
            let before = sink.0.len();
            project(&retained, &mut sink, 100_000).unwrap();
            let verdicts: Vec<String> = sink.0[before..]
                .iter()
                .filter(|e| e.kind() == EventKind::Transaction)
                .map(|e| e.data_json().encode())
                .collect();
            assert_eq!(verdicts.len(), 1);
            if failed {
                // As in the snapshot: the group is blocked by the failed
                // decode of its capture.
                assert!(
                    verdicts[0].contains("competing_observation"),
                    "{}",
                    verdicts[0]
                );
            } else {
                assert!(
                    verdicts[0].contains("response_not_observed"),
                    "{}",
                    verdicts[0]
                );
            }
        }
    }

    #[test]
    fn an_unfinished_response_fragment_competes_as_in_snapshot() {
        let mut sink = Sink::default();
        let mut records = Vec::new();
        let mut retained = Vec::new();
        observe_with_projection(
            &["class_scan_15"],
            0,
            &mut sink,
            &mut records,
            &mut retained,
        );
        // The outstation's response to sequence 15 starts (FIR) and never
        // finishes before the window ends.
        let wire = pcap_evidence_testkit::dnp3::link_frame(0x44, 1, 10, &[0x40, 0xcf, 0x81, 0, 0]);
        let partial = EvidenceBytes::from_packet(
            &wire,
            PacketId {
                capture: [3; 32],
                frame: 9,
                record_offset: 900,
            },
            54,
        );
        with_output(1, &mut sink, &mut records, &mut retained, |out, limits| {
            decode(&partial, 0, true, out, limits).unwrap();
        });
        let before = sink.0.len();
        project(&retained, &mut sink, 100_000).unwrap();
        let verdicts: Vec<String> = sink.0[before..]
            .iter()
            .filter(|e| e.kind() == EventKind::Transaction)
            .map(|e| e.data_json().encode())
            .collect();
        assert_eq!(verdicts.len(), 1);
        assert!(
            verdicts[0].contains("competing_observation"),
            "{}",
            verdicts[0]
        );
    }

    #[test]
    fn an_unfinished_fragment_issue_cites_only_its_own_packets() {
        // One chunk: an unrelated complete frame (packet 8), then the start of a
        // response that never finishes (packet 9). The issue for the unfinished
        // fragment cites packet 9 and its bytes, not packet 8.
        let mut sink = Sink::default();
        let mut records = Vec::new();
        let mut retained = Vec::new();
        let packet = |frame| PacketId {
            capture: [3; 32],
            frame,
            record_offset: frame * 100,
        };
        let mut chunk = EvidenceBytes::from_packet(raw(&["class_scan_15"]).data(), packet(8), 54);
        let wire = pcap_evidence_testkit::dnp3::link_frame(0x44, 1, 10, &[0x40, 0xcf, 0x81, 0, 0]);
        chunk
            .append(&EvidenceBytes::from_packet(&wire, packet(9), 54), 65536)
            .unwrap();
        with_output(1, &mut sink, &mut records, &mut retained, |out, limits| {
            decode(&chunk, 0, true, out, limits).unwrap();
        });
        let issues: Vec<_> = sink
            .0
            .iter()
            .filter(|e| e.kind() == EventKind::ProtocolIssue)
            .collect();
        assert!(!issues.is_empty());
        let unfinished = issues
            .iter()
            .find(|e| e.evidence.packets == vec![packet(9)])
            .expect("the unfinished fragment's issue cites its own packet");
        assert_eq!(unfinished.evidence.byte_length, wire.len());
        assert!(issues
            .iter()
            .all(|e| !e.evidence.packets.contains(&packet(8))));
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
            .any(|e| e.data_json().encode().contains("non_individual_address")));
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
            .data_json()
            .encode()
            .contains("unmatched_or_conflicting_application_fragment")));
        assert!(records.is_empty());
    }

    fn confirmation_events(sink: &Sink) -> Vec<&Event> {
        sink.0
            .iter()
            .filter(|e| e.kind() == EventKind::Dnp3Confirmation)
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
        let data = events[0].data_json().encode();
        assert!(data.contains("\"reason\":\"unverified_fragment_identifier_in_same_flow\""));
        assert!(data.contains("\"unverified_fragments\":\"1\""));

        // The same fragment in another TCP generation does not block this one.
        let mut sink = Sink::default();
        let other = copy(&retained[2], |d| d.generation = Some(2));
        retained[2] = other;
        project(&retained, &mut sink, 100_000).unwrap();
        let events = confirmation_events(&sink);
        assert_eq!(events.len(), 1);
        assert_eq!(events[0].status, EvidenceStatus::Candidate);
        assert!(events[0]
            .data_json()
            .encode()
            .contains("\"unverified_fragments\":\"0\""));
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
            (events[0].status, events[0].data_json().encode())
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
            copy(&retained[1], |d| d.confirmation_ambiguous = true),
        ];
        let (status, data) = verdict(&ambiguous_target);
        assert_eq!(status, EvidenceStatus::Ambiguous);
        assert!(data.contains("\"reason\":\"ambiguous_stream_context\""));
        assert!(data.contains("\"targets\":[]"));
    }
}
