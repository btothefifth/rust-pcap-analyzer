//! Conservative protocol candidate pairing and externally supplied attempt labels.
//! A candidate edge is NOT proof that an attack occurred or succeeded.
pub use dnp3_confirmations::{
    ConfirmationAmbiguity, ConfirmationInput, ConfirmationVerdict, Dnp3ConfirmationCandidate,
    Dnp3ConfirmationFragment, Dnp3ExcludedConfirmationTarget, FragmentRef,
};
use pcap_evidence_protocols::dnp3::confirm as dnp3_confirmations;

/// Where the stream-boundary evidence of DNP3 confirmation inputs comes from.
#[derive(Clone, Copy, Debug)]
pub enum BoundaryEvidence<'a> {
    /// Each application's reconstructed flow, by its `flow` index. An
    /// application without its flow has an unverified boundary and an
    /// ambiguous context, as one whose flow lost transport bytes.
    Flows(&'a [pcap_evidence_core::tcp::FlowResult]),
    /// The caller attests that every application starts at a verified stream
    /// boundary and that no flow lost transport bytes.
    AttestedByCaller,
}

/// Bounded, non-secure DNP3 confirmation candidates within caller-established
/// flows; see [`dnp3_confirmations::confirmation_candidates`] for the rules.
///
/// The confirmation context rule, shared with the stream engine: an input is
/// ambiguous when its flow lost transport bytes in either direction (a gap,
/// conflict, uncertain payload or reconstruction error), since a target or a
/// confirmer may lie in the lost bytes. Competing analyzer selections never
/// reach DNP3 decoding here. Capture timestamps and clock anomalies are not
/// confirmation inputs.
pub fn dnp3_confirmation_candidates(
    applications: &[ApplicationAnalysis],
    limits: &Limits,
    boundaries: BoundaryEvidence<'_>,
) -> Result<Vec<Dnp3ConfirmationCandidate>> {
    // The correlator charges one unit of work per application before anything
    // else; refuse here, with its error, before building an input per
    // application.
    if applications.len() > limits.max_correlation_checks {
        return Err(Error::limit("dnp3_confirmation_correlation_work"));
    }
    // A flow with a failed DNP3 direction has unknown messages: its context is
    // ambiguous, as for transport loss.
    let failed: BTreeSet<usize> = applications
        .iter()
        .filter(|a| {
            matches!(
                a.data,
                ApplicationData::DecodeFailed {
                    protocol: ProtocolId::Dnp3,
                    ..
                }
            )
        })
        .map(|a| a.flow)
        .collect();
    // Binding each application to its flow is correlation work too; the
    // correlator continues from what it cost.
    let mut spent = 0usize;
    let mut charge = |amount: usize| -> Result<()> {
        spent = spent
            .checked_add(amount)
            .filter(|n| *n <= limits.max_correlation_checks)
            .ok_or_else(|| Error::limit("dnp3_confirmation_correlation_work"))?;
        Ok(())
    };
    let inputs = applications
        .iter()
        .map(|application| {
            let (ambiguous, boundary_verified) = match boundaries {
                BoundaryEvidence::Flows(flows) => {
                    let flow = bound_flow(application, flows, &mut charge)?;
                    (
                        flow.is_none_or(FlowResult::has_transport_loss),
                        boundary_verified(application, flow),
                    )
                }
                BoundaryEvidence::AttestedByCaller => (false, true),
            };
            Ok(ConfirmationInput {
                flow: application.flow,
                direction: application.direction,
                protocol: application.protocol,
                dnp3: match &application.data {
                    ApplicationData::Dnp3(result) => Some(result),
                    _ => None,
                },
                ambiguous: ambiguous || failed.contains(&application.flow),
                // A confirmation can belong to a response before those of a replay.
                boundary_verified: boundary_verified
                    && !matches!(&application.data, ApplicationData::Dnp3(d) if d.resumed()),
            })
        })
        .collect::<Result<Vec<_>>>()?;
    dnp3_confirmations::confirmation_candidates(&inputs, limits, spent)
}

use crate::engine::{Analysis, ApplicationAnalysis, ApplicationData};
use pcap_evidence_core::provenance::PacketId;
use pcap_evidence_core::tcp::FlowResult;
use pcap_evidence_core::wire::Endpoint;
use pcap_evidence_core::{Error, ErrorCode, Limits, Result};
use pcap_evidence_protocols::dnp3::pairing::{Dnp3Pairing, MessageAt};
use pcap_evidence_protocols::iec104::pairing::Iec104Pairing;
use pcap_evidence_protocols::modbus::pairing::ModbusPairing;
pub use pcap_evidence_protocols::transaction::Verdict;
use pcap_evidence_protocols::transaction::{self, Budget, Competitor, Context, Input, Place};
use pcap_evidence_protocols::ProtocolId;
use std::collections::{BTreeMap, BTreeSet};
use std::net::IpAddr;

#[derive(Clone, Copy, Debug, Eq, PartialEq, Ord, PartialOrd)]
pub struct MessageRef {
    pub application: usize,
    pub message: usize,
}
#[derive(Clone, Debug)]
pub struct Transaction {
    pub protocol: &'static str,
    pub flow: usize,
    pub requests: Vec<MessageRef>,
    pub responses: Vec<MessageRef>,
    /// A single message whose role is unknown.
    pub unclassified: Vec<MessageRef>,
    /// The correlator's verdict; [`Verdict::status`] and [`Verdict::reason`]
    /// name it.
    pub verdict: Verdict,
    pub(crate) competing: Vec<(usize, &'static str, usize)>,
    pub(crate) modbus_pair: Option<(Verdict, ModbusPair)>,
}
#[derive(Clone, Debug)]
pub(crate) struct ModbusPair {
    pub capture: [u8; 32],
    pub flow: usize,
    pub generation: Option<(usize, pcap_evidence_core::tcp::FlowKey)>,
    pub refs: [MessageRef; 2],
    pub directions: [usize; 2],
    pub bindings: [pcap_evidence_protocols::modbus::MessageBinding; 2],
    pub summaries: [pcap_evidence_protocols::modbus::transaction::Summary; 2],
}
/// Group application observations by capture and caller-assigned flow. Reused
/// identifiers remain ambiguous. `engine::analyze` passes the reconstructed
/// flows; see [`BoundaryEvidence`] for what an application without its flow
/// is.
pub fn transactions(
    applications: &[ApplicationAnalysis],
    limits: &Limits,
    boundaries: BoundaryEvidence<'_>,
) -> Result<Vec<Transaction>> {
    transactions_with_flows(applications, limits, boundaries, &|_| [false; 2])
}

/// A competing observation: an application and the index of an issue or a
/// message in it.
type Witness = (usize, &'static str, usize);

/// The flow at `application.flow` when it is the application's own: every
/// packet the application's messages and fragments cite was reassembled into
/// that flow's stream in the application's direction. A flow supplied without
/// that binding (another capture's, another direction's) is no evidence about
/// the application, as a missing one is.
///
/// The check costs one unit of work per carried span and per span or packet
/// the application cites; `charge` receives that count before the packet sets
/// are built.
fn bound_flow<'f>(
    application: &ApplicationAnalysis,
    flows: &'f [FlowResult],
    charge: &mut dyn FnMut(usize) -> Result<()>,
) -> Result<Option<&'f FlowResult>> {
    let Some(flow) = flows.get(application.flow) else {
        return Ok(None);
    };
    let Some(stream) = flow
        .streams
        .get(application.direction)
        .and_then(Option::as_ref)
    else {
        return Ok(None);
    };
    let carried_count = stream.chunks.iter().fold(0usize, |n, chunk| {
        n.saturating_add(chunk.bytes.spans().len())
    });
    let cited_count = match &application.data {
        ApplicationData::Dnp3(result) => result
            .messages()
            .iter()
            .fold(0usize, |n, message| {
                n.saturating_add(message.packets().len())
            })
            .saturating_add(result.fragments().iter().fold(0usize, |n, fragment| {
                n.saturating_add(fragment.raw().spans().len())
            })),
        ApplicationData::Modbus(result) => result.messages.iter().fold(0usize, |n, message| {
            n.saturating_add(message.raw().spans().len())
        }),
        ApplicationData::Iec104(result) => result.messages.iter().fold(0usize, |n, message| {
            n.saturating_add(message.raw().spans().len())
        }),
        ApplicationData::Failed(_) | ApplicationData::DecodeFailed { .. } => 0,
    };
    charge(carried_count.saturating_add(cited_count))?;
    let carried: BTreeSet<PacketId> = stream
        .chunks
        .iter()
        .flat_map(|chunk| chunk.bytes.spans().iter().map(|span| span.packet))
        .collect();
    let cited: Vec<PacketId> = match &application.data {
        ApplicationData::Dnp3(result) => result
            .messages()
            .iter()
            .flat_map(|message| message.packets().iter().copied())
            .chain(
                result
                    .fragments()
                    .iter()
                    .flat_map(|fragment| fragment.raw().packets()),
            )
            .collect(),
        ApplicationData::Modbus(result) => result
            .messages
            .iter()
            .flat_map(|message| message.raw().packets())
            .collect(),
        ApplicationData::Iec104(result) => result
            .messages
            .iter()
            .flat_map(|message| message.raw().packets())
            .collect(),
        ApplicationData::Failed(_) | ApplicationData::DecodeFailed { .. } => Vec::new(),
    };
    Ok(cited
        .iter()
        .all(|packet| carried.contains(packet))
        .then_some(flow))
}

/// The stream engine's rule for a verified start boundary: a SYN anchor and no
/// gap, conflict or reconstruction error in the application's direction.
/// Without flows (the public entry points) transport is not checked.
fn boundary_verified(application: &ApplicationAnalysis, flow: Option<&FlowResult>) -> bool {
    // A missing or unbound flow is not evidence of a verified boundary.
    flow.is_some_and(|flow| {
        flow.reconstruction_errors.is_empty()
            && flow
                .streams
                .get(application.direction)
                .and_then(Option::as_ref)
                .is_some_and(|stream| {
                    stream.anchored && stream.gaps.is_empty() && stream.conflicts.is_empty()
                })
    })
}

/// The transactions of a capture: the one correlator
/// ([`pcap_evidence_protocols::transaction`]) over the DNP3 and the Modbus
/// messages of its TCP applications, sharing one budget. Single-message
/// transactions come first in application and message order, then the DNP3
/// and the Modbus groups. `goes_on` is [`Context::goes_on`] of a flow.
pub(crate) fn transactions_with_flows(
    applications: &[ApplicationAnalysis],
    limits: &Limits,
    boundaries: BoundaryEvidence<'_>,
    goes_on: &dyn Fn(&FlowResult) -> [bool; 2],
) -> Result<Vec<Transaction>> {
    let mut dnp3 = Vec::new();
    let mut modbus = Vec::new();
    let mut iec104 = Vec::new();
    let mut competitors = Vec::new();
    let mut dnp3_competitors = Vec::new();
    let mut iec104_competitors = Vec::new();
    // One budget for binding and correlation. Each application's own flow,
    // bound once.
    let mut budget = Budget::new(limits);
    let bound: Vec<Option<&FlowResult>> = match boundaries {
        BoundaryEvidence::Flows(flows) => applications
            .iter()
            .map(|application| {
                bound_flow(application, flows, &mut |amount| {
                    budget.charge(amount, "correlation_checks")
                })
            })
            .collect::<Result<_>>()?,
        BoundaryEvidence::AttestedByCaller => vec![None; applications.len()],
    };
    // Bytes that may be part of an unseen message can hold the missing side of any
    // transaction of their flow, in either direction, like lost bytes.
    let unread: BTreeSet<usize> = applications
        .iter()
        .filter(|a| matches!(&a.data, ApplicationData::Modbus(result) if result.unread.is_some()))
        .map(|a| a.flow)
        .collect();
    let mut unread_dnp3: BTreeMap<usize, [Vec<(i64, i64)>; 2]> = BTreeMap::new();
    for application in applications {
        let ApplicationData::Dnp3(result) = &application.data else {
            continue;
        };
        if !result.unread().is_empty() {
            let directions = unread_dnp3.entry(application.flow).or_default();
            if let Some(unread) = directions.get_mut(application.direction) {
                unread.extend_from_slice(result.unread());
            }
        }
    }
    for (ai, application) in applications.iter().enumerate() {
        let (boundary_verified, loss, anomalous, untimed) = match boundaries {
            BoundaryEvidence::Flows(_) => match bound[ai] {
                Some(flow) => (
                    boundary_verified(application, Some(flow)),
                    flow.has_transport_loss(),
                    // A capture clock reversal or an unavailable packet time.
                    !flow.anomalies.is_empty(),
                    flow.has_untimed_packet(),
                ),
                // Without its own flow, nothing about the transport is known:
                // the context is ambiguous and no boundary is verified.
                None => (false, false, true, true),
            },
            BoundaryEvidence::AttestedByCaller => (true, false, false, false),
        };
        let goes_on = bound[ai].map_or([false; 2], goes_on);
        let context = |protocol: ProtocolId, transport_loss: bool| Context {
            flow: application.flow,
            // A protocol label that disagrees with the data leaves the direction unknown.
            direction: if application.protocol == protocol.as_str() {
                application.direction
            } else {
                usize::MAX
            },
            // A flow anomaly leaves the message order open, as in the stream
            // engine. A unique Modbus identifier needs no order, so a clock that
            // ran backwards does not keep those messages from pairing.
            ambiguous: anomalous && (untimed || protocol != ProtocolId::Modbus),
            order_uncertain: anomalous,
            acknowledged: None,
            silent: false,
            missing: None,
            transport_loss,
            // The stream engine's rule: a SYN anchor and no gap, conflict or
            // reconstruction error. Modbus messages carry their own boundary.
            boundary_verified,
            next_unseen: false,
            goes_on,
        };
        let told = bound[ai].map_or(&[][..], |flow| &flow.acknowledgements);
        // Datagrams have no such number.
        let silent = |acknowledged: Option<i64>| bound[ai].is_some() && acknowledged.is_none();
        let missing = bound[ai].and_then(FlowResult::missing);
        // In DNP3 each frame has its place, so what could not be read has one too.
        let unread_dnp3 = unread_dnp3
            .get(&application.flow)
            .filter(|_| matches!(application.data, ApplicationData::Dnp3(_)));
        let loss = loss || unread_dnp3.is_some();
        let missing = match unread_dnp3 {
            Some([a, b]) => missing.map(|m| m.with_unread(0, a).with_unread(1, b)),
            None => missing,
        };
        // The start of the connection was seen, and its bytes agree.
        let begins = bound[ai].is_some_and(|flow| {
            let stream = flow.streams.get(application.direction);
            flow.reconstruction_errors.is_empty()
                && stream.is_some_and(|s| s.as_ref().is_some_and(|s| s.anchored))
        });
        // What the packets around a message say of its order.
        let ordered = |protocol, place: Option<Place>, packets: &mut dyn Iterator<Item = _>| {
            let context = context(protocol, loss);
            let direction = application.direction;
            let acknowledged = transaction::acknowledged(packets, told);
            let missing = place.zip(missing.as_ref()).and_then(|(place, missing)| {
                transaction::missing(missing, direction, place.end, acknowledged)
            });
            Context {
                acknowledged,
                silent: silent(acknowledged),
                missing,
                next_unseen: transaction::next_unseen(place, told, goes_on[0]),
                // A loss with a known place says nothing about what came before it.
                boundary_verified: context.boundary_verified || begins && missing == Some([0; 2]),
                ..context
            }
        };
        match &application.data {
            ApplicationData::Dnp3(result) => {
                for unfinished in result.unfinished() {
                    dnp3_competitors.push(Competitor {
                        flow: application.flow,
                        capture: unfinished.capture,
                        prefix: unfinished.prefix.clone(),
                        at: Some((application.direction, unfinished.start)),
                        witness: Some((ai, "issue", unfinished.issue)),
                    });
                }
                for (index, message) in result.messages().iter().enumerate() {
                    let at = MessageAt { result, index };
                    let mut packets = message.packets().iter().copied();
                    dnp3.push(Input {
                        context: ordered(ProtocolId::Dnp3, at.place(), &mut packets),
                        message: at,
                        reference: MessageRef {
                            application: ai,
                            message: index,
                        },
                    });
                }
            }
            ApplicationData::Modbus(result) => {
                for (capture, prefix, index) in &result.unfinished {
                    competitors.push(Competitor {
                        flow: application.flow,
                        capture: *capture,
                        prefix: prefix.clone(),
                        at: None,
                        witness: Some((ai, "issue", *index)),
                    });
                }
                let unread = unread.contains(&application.flow);
                let loss = loss || unread;
                // In a stream with a known start, bytes that cannot be read follow a gap.
                let placed = !unread
                    || bound[ai].is_some_and(|flow| {
                        flow.streams.iter().flatten().all(|stream| stream.anchored)
                    });
                for (mi, message) in result.messages.iter().enumerate() {
                    let acknowledged = message.acknowledged(told);
                    let lacks = missing
                        .as_ref()
                        .and_then(|missing| {
                            message.missing(missing, application.direction, acknowledged)
                        })
                        .filter(|missing| !unread || (placed && *missing == [0; 2]));
                    modbus.push(Input {
                        context: Context {
                            acknowledged,
                            silent: silent(acknowledged),
                            missing: lacks,
                            next_unseen: transaction::next_unseen(
                                message.place(),
                                told,
                                goes_on[0],
                            ),
                            ..context(ProtocolId::Modbus, loss)
                        },
                        message,
                        reference: MessageRef {
                            application: ai,
                            message: mi,
                        },
                    });
                }
            }
            ApplicationData::Iec104(result) => {
                for (capture, index) in &result.unfinished {
                    iec104_competitors.push(Competitor {
                        flow: application.flow,
                        capture: *capture,
                        prefix: String::new(),
                        at: result
                            .issues
                            .get(*index)
                            .map(|issue| (application.direction, issue.since)),
                        witness: Some((ai, "issue", *index)),
                    });
                }
                for (mi, message) in result.messages.iter().enumerate() {
                    let mut packets = message.raw().spans().iter().map(|span| span.packet);
                    iec104.push(Input {
                        context: ordered(ProtocolId::Iec104, message.place(), &mut packets),
                        message,
                        reference: MessageRef {
                            application: ai,
                            message: mi,
                        },
                    });
                }
            }
            // The failed direction's messages are unknown: no verdict of the
            // flow is supported (a blanket competitor of its capture).
            ApplicationData::DecodeFailed {
                protocol, capture, ..
            } => {
                let blanket = Competitor {
                    flow: application.flow,
                    capture: *capture,
                    prefix: String::new(),
                    at: None,
                    witness: None,
                };
                match protocol {
                    ProtocolId::Dnp3 => dnp3_competitors.push(blanket),
                    ProtocolId::Modbus => competitors.push(blanket),
                    ProtocolId::Iec104 => iec104_competitors.push(blanket),
                    _ => {}
                }
            }
            ApplicationData::Failed(_) => {}
        }
    }
    let witness = |r: &MessageRef| -> Witness { (r.application, "message", r.message) };
    let dnp3 =
        transaction::correlate(&Dnp3Pairing, &dnp3, &dnp3_competitors, witness, &mut budget)?;
    let modbus =
        transaction::correlate(&ModbusPairing, &modbus, &competitors, witness, &mut budget)?;
    let iec104 = transaction::correlate(
        &Iec104Pairing::over(&iec104),
        &iec104,
        &iec104_competitors,
        witness,
        &mut budget,
    )?;
    let mut singles = Vec::new();
    let mut groups = Vec::new();
    for transaction in dnp3 {
        let single = matches!(transaction.verdict, Verdict::Single(_));
        let output = Transaction {
            protocol: "dnp3",
            flow: transaction.flow,
            requests: transaction.requests,
            responses: transaction.responses,
            unclassified: transaction.unclassified,
            verdict: transaction.verdict,
            competing: transaction.competing,
            modbus_pair: None,
        };
        if single {
            singles.push(output);
        } else {
            groups.push(output);
        }
    }
    for transaction in modbus {
        let single = matches!(transaction.verdict, Verdict::Single(_));
        let modbus_pair = match (
            transaction.verdict,
            transaction.requests.as_slice(),
            transaction.responses.as_slice(),
        ) {
            (verdict, [request], [response])
                if verdict.is_pair() || verdict == Verdict::Inconsistent =>
            {
                modbus_pair(applications, &bound, transaction.flow, *request, *response)
                    .map(|pair| (transaction.verdict, pair))
            }
            _ => None,
        };
        let output = Transaction {
            protocol: "modbus",
            flow: transaction.flow,
            requests: transaction.requests,
            responses: transaction.responses,
            unclassified: transaction.unclassified,
            verdict: transaction.verdict,
            competing: transaction.competing,
            modbus_pair,
        };
        if single {
            singles.push(output);
        } else {
            groups.push(output);
        }
    }
    for transaction in iec104 {
        let single = matches!(transaction.verdict, Verdict::Single(_));
        let output = Transaction {
            protocol: "iec104",
            flow: transaction.flow,
            requests: transaction.requests,
            responses: transaction.responses,
            unclassified: transaction.unclassified,
            verdict: transaction.verdict,
            competing: transaction.competing,
            modbus_pair: None,
        };
        if single {
            singles.push(output);
        } else {
            groups.push(output);
        }
    }
    // Each protocol's singles are in input order; merged, they are in
    // application and message order.
    singles.sort_by_key(|t| {
        t.requests
            .first()
            .or(t.responses.first())
            .or(t.unclassified.first())
            .copied()
    });
    singles.extend(groups);
    Ok(singles)
}

/// The typed projection of a unique Modbus pair, when both PDUs have summaries.
fn modbus_pair(
    applications: &[ApplicationAnalysis],
    bound: &[Option<&FlowResult>],
    flow: usize,
    request: MessageRef,
    response: MessageRef,
) -> Option<ModbusPair> {
    let (ApplicationData::Modbus(a), ApplicationData::Modbus(b)) = (
        &applications[request.application].data,
        &applications[response.application].data,
    ) else {
        return None;
    };
    let (left, right) = pcap_evidence_protocols::modbus::pair_summaries(
        &a.messages[request.message],
        &b.messages[response.message],
    )?;
    Some(ModbusPair {
        capture: a.messages[request.message].raw().capture_scope()?,
        flow,
        // Only a flow bound to both sides' bytes names their generation.
        generation: bound[request.application]
            .zip(bound[response.application])
            .filter(|(a, b)| std::ptr::eq(*a, *b))
            .map(|(f, _)| (f.generation, f.key.clone())),
        refs: [request, response],
        directions: [
            applications[request.application].direction,
            applications[response.application].direction,
        ],
        bindings: [
            a.messages[request.message].binding(),
            b.messages[response.message].binding(),
        ],
        summaries: [left, right],
    })
}

pub const LABEL_HEADER: &str =
    "attempt_id\tstart_ns\tend_ns\tsrc_ip\tsrc_port\tdst_ip\tdst_port\ttransport";
#[derive(Clone, Debug)]
pub struct AttemptLabel {
    pub id: String,
    pub start_ns: i128,
    pub end_ns: i128,
    pub source: Endpoint,
    pub destination: Endpoint,
    pub transport: &'static str,
}
#[derive(Clone, Debug)]
pub struct AttemptMatch {
    pub attempt_id: String,
    pub status: &'static str,
    pub matched_packets: Vec<PacketId>,
    pub unresolved_time_packets: Vec<PacketId>,
    pub flows: Vec<usize>,
    pub messages: Vec<MessageRef>,
}
fn invalid(line: usize, detail: impl Into<String>) -> Error {
    Error::new(
        ErrorCode::InvalidLabel,
        0,
        "labels",
        format!("line {line}: {}", detail.into()),
    )
}
/// Strict version 1 TSV. Times are signed, exact Unix nanoseconds. Inclusive bounds.
/// Blank lines are allowed; wildcards, duplicate IDs and silent trimming are not.
pub fn parse_labels(input: &str, limits: &Limits) -> Result<Vec<AttemptLabel>> {
    if input.len() > limits.max_input_bytes {
        return Err(Error::limit("labels_bytes"));
    }
    let mut lines = input.lines();
    if lines.next() != Some(LABEL_HEADER) {
        return Err(invalid(1, "expected the exact v1 TSV header"));
    }
    let mut seen = BTreeSet::new();
    let mut labels = Vec::new();
    for (index, line) in lines.enumerate() {
        if line.is_empty() {
            continue;
        }
        if labels.len() >= limits.max_labels {
            return Err(Error::limit("labels"));
        }
        let fields: Vec<_> = line.split('\t').collect();
        if fields.len() != 8 {
            return Err(invalid(index + 2, "expected 8 fields"));
        }
        if fields[0].is_empty()
            || fields[0].len() > 256
            || fields[0].chars().any(char::is_control)
            || fields.iter().any(|field| field.trim() != *field)
        {
            return Err(invalid(
                index + 2,
                "empty/overlong ID, control character or surrounding whitespace",
            ));
        }
        if !seen.insert(fields[0].to_owned()) {
            return Err(invalid(index + 2, "duplicate attempt ID"));
        }
        let start_ns = fields[1]
            .parse::<i128>()
            .map_err(|_| invalid(index + 2, "invalid start_ns"))?;
        let end_ns = fields[2]
            .parse::<i128>()
            .map_err(|_| invalid(index + 2, "invalid end_ns"))?;
        if start_ns > end_ns {
            return Err(invalid(index + 2, "start_ns exceeds end_ns"));
        }
        let source = Endpoint {
            address: fields[3]
                .parse::<IpAddr>()
                .map_err(|_| invalid(index + 2, "invalid src_ip"))?,
            port: fields[4]
                .parse::<u16>()
                .map_err(|_| invalid(index + 2, "invalid src_port"))?,
        };
        let destination = Endpoint {
            address: fields[5]
                .parse::<IpAddr>()
                .map_err(|_| invalid(index + 2, "invalid dst_ip"))?,
            port: fields[6]
                .parse::<u16>()
                .map_err(|_| invalid(index + 2, "invalid dst_port"))?,
        };
        let transport = match fields[7] {
            "tcp" => "tcp",
            "udp" => "udp",
            _ => return Err(invalid(index + 2, "transport must be tcp or udp")),
        };
        labels.push(AttemptLabel {
            id: fields[0].to_owned(),
            start_ns,
            end_ns,
            source,
            destination,
            transport,
        });
    }
    Ok(labels)
}
fn tuple(
    source: Endpoint,
    destination: Endpoint,
    transport: &'static str,
) -> (Endpoint, Endpoint, &'static str) {
    if source <= destination {
        (source, destination, transport)
    } else {
        (destination, source, transport)
    }
}
pub fn match_attempts(analysis: &Analysis, labels: &[AttemptLabel]) -> Result<Vec<AttemptMatch>> {
    if labels.len() > analysis.config().limits.max_labels {
        return Err(Error::limit("labels"));
    }
    let mut packet_tuples = BTreeMap::<_, Vec<usize>>::new();
    for (index, packet) in analysis.packets.iter().enumerate() {
        if let (Some(source), Some(destination), Some(transport)) =
            (packet.source, packet.destination, packet.transport)
        {
            packet_tuples
                .entry(tuple(source, destination, transport))
                .or_default()
                .push(index);
        }
    }
    let mut packet_messages: BTreeMap<PacketId, Vec<MessageRef>> = BTreeMap::new();
    let mut checks = 0usize;
    let budget = analysis.config().limits.max_correlation_checks;
    for (ai, application) in analysis.applications().iter().enumerate() {
        let message_packets = application.data.message_packets();
        for (mi, ids) in message_packets.into_iter().enumerate() {
            for id in ids {
                checks += 1;
                if checks > budget {
                    return Err(Error::limit("correlation_checks"));
                }
                packet_messages.entry(id).or_default().push(MessageRef {
                    application: ai,
                    message: mi,
                });
            }
        }
    }
    let mut output = Vec::with_capacity(labels.len());
    for label in labels {
        let mut matched = Vec::new();
        let mut unresolved = Vec::new();
        let mut flows = BTreeSet::new();
        let mut messages = BTreeSet::new();
        if let Some(indices) =
            packet_tuples.get(&tuple(label.source, label.destination, label.transport))
        {
            for &index in indices {
                checks += 1;
                if checks > budget {
                    return Err(Error::limit("correlation_checks"));
                }
                let packet = &analysis.packets[index];
                match packet.metadata.timestamp.and_then(|t| t.unix_nanos().ok()) {
                    Some(time) if label.start_ns <= time && time <= label.end_ns => {
                        matched.push(packet.id);
                        if let crate::engine::Disposition::Tcp { flow, .. } = &packet.disposition {
                            flows.insert(*flow);
                        }
                        if let Some(references) = packet_messages.get(&packet.id) {
                            checks = checks
                                .checked_add(references.len())
                                .ok_or_else(|| Error::limit("correlation_checks"))?;
                            if checks > budget {
                                return Err(Error::limit("correlation_checks"));
                            }
                            messages.extend(references.iter().copied());
                        }
                    }
                    None => unresolved.push(packet.id),
                    _ => {}
                }
            }
        }
        let status = match (matched.is_empty(), unresolved.is_empty()) {
            (false, true) => "candidate_evidence_found",
            (false, false) => "candidates_and_unresolved_time",
            (true, false) => "insufficient_timestamp_evidence",
            (true, true) => "no_matching_evidence_in_supported_packets",
        };
        output.push(AttemptMatch {
            attempt_id: label.id.clone(),
            status,
            matched_packets: matched,
            unresolved_time_packets: unresolved,
            flows: flows.into_iter().collect(),
            messages: messages.into_iter().collect(),
        });
    }
    Ok(output)
}
/// Transactional application: invalid labels leave the analysis unchanged.
pub fn apply_labels(analysis: &mut Analysis, text: &str) -> Result<()> {
    let labels = parse_labels(text, &analysis.config().limits)?;
    let matches = match_attempts(analysis, &labels)?;
    analysis.attempt_matches = matches;
    analysis.labels_sha256 = Some(pcap_evidence_core::sha256::digest(text.as_bytes()));
    Ok(())
}
