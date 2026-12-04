//! Conservative protocol candidate pairing and externally supplied attempt labels.
//! A candidate edge is NOT proof that an attack occurred or succeeded.
pub use dnp3_confirmations::{
    ConfirmationInput, Dnp3ConfirmationCandidate, Dnp3ConfirmationFragment,
    Dnp3ExcludedConfirmationTarget, FragmentRef,
};
use pcap_evidence_protocols::dnp3::confirm as dnp3_confirmations;

/// Bounded, non-secure DNP3 confirmation candidates within caller-established
/// flows; see [`dnp3_confirmations::confirmation_candidates`] for the rules.
pub fn dnp3_confirmation_candidates(
    applications: &[ApplicationAnalysis],
    limits: &Limits,
) -> Result<Vec<Dnp3ConfirmationCandidate>> {
    let inputs: Vec<_> = applications
        .iter()
        .map(|application| ConfirmationInput {
            flow: application.flow,
            direction: application.direction,
            protocol: application.protocol,
            dnp3: match &application.data {
                ApplicationData::Dnp3(result) => Some(result),
                _ => None,
            },
        })
        .collect();
    pcap_evidence_protocols::Correlator::correlate(
        &dnp3_confirmations::Confirmations { limits },
        &inputs,
    )
}

use crate::engine::{Analysis, ApplicationAnalysis, ApplicationData};
use pcap_evidence_core::provenance::PacketId;
use pcap_evidence_core::wire::Endpoint;
use pcap_evidence_core::{Error, ErrorCode, Limits, Result};
use pcap_evidence_protocols::dnp3::MessageClass;
use pcap_evidence_protocols::modbus::Role;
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
    pub status: &'static str,
    pub reason: &'static str,
    pub(crate) competing: Vec<(usize, &'static str, usize)>,
    pub(crate) modbus_pair: Option<(&'static str, &'static str, ModbusPair)>,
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
#[derive(Default)]
struct Group {
    requests: Vec<MessageRef>,
    responses: Vec<MessageRef>,
    uncertain_boundary: bool,
}

/// Group application observations by capture and caller-assigned flow. Reused
/// identifiers remain ambiguous. Use `engine::analyze` for snapshot mappings
/// checked against transport generations, gaps and conflicts.
pub fn transactions(
    applications: &[ApplicationAnalysis],
    limits: &Limits,
) -> Result<Vec<Transaction>> {
    transactions_with_flows(applications, limits, &[])
}

pub(crate) fn transactions_with_flows(
    applications: &[ApplicationAnalysis],
    limits: &Limits,
    flows: &[pcap_evidence_core::tcp::FlowResult],
) -> Result<Vec<Transaction>> {
    // Protocol, capture, flow, controller address/unit, outstation address, sequence/tx ID, function.
    type Key = (&'static str, [u8; 32], usize, u16, u16, u16, u8);
    let mut groups: BTreeMap<Key, Group> = BTreeMap::new();
    let mut incomplete: BTreeMap<_, pcap_evidence_protocols::modbus::CompetingEvidence<_>> =
        BTreeMap::new();
    let mut failed_modbus_flows = BTreeSet::new();
    let mut output = Vec::new();
    let mut count = 0usize;
    let mut dnp_work = 0usize;
    for (ai, application) in applications.iter().enumerate() {
        match &application.data {
            ApplicationData::Dnp3(result) => {
                for (mi, message) in result.messages().iter().enumerate() {
                    count += 1;
                    if count > limits.max_protocol_messages {
                        return Err(Error::limit("correlation_messages"));
                    }
                    let reference = MessageRef {
                        application: ai,
                        message: mi,
                    };
                    let verified = if message.complete()
                        && application.direction <= 1
                        && application.protocol == "dnp3"
                    {
                        pcap_evidence_protocols::dnp3::workflow::message_direction(
                            result,
                            mi,
                            limits,
                            &mut dnp_work,
                        )
                    } else {
                        Err(Error::new(
                            ErrorCode::Truncated,
                            0,
                            "dnp3_pairing_incomplete_or_direction_unknown",
                            "not pairable",
                        ))
                    };
                    if verified
                        .as_ref()
                        .is_err_and(|e| e.code == ErrorCode::LimitExceeded)
                    {
                        return Err(Error::limit("dnp3_correlation_work"));
                    }
                    let no_response = message.class() == MessageClass::Request
                        && pcap_evidence_protocols::dnp3::FunctionCode::from_wire(
                            message.function(),
                        )
                        .suppresses_response();
                    if !message.complete()
                        || verified.is_err()
                        || no_response
                        || !matches!(
                            message.class(),
                            MessageClass::Request | MessageClass::Response
                        )
                    {
                        let (status, reason) = if !message.complete() {
                            ("incomplete", "application_fragments_missing")
                        } else if let Err(e) = verified {
                            ("unclassified", e.field)
                        } else if no_response {
                            (
                                "no_response_expected",
                                "captured_function_explicitly_suppresses_response",
                            )
                        } else {
                            match message.class() {
                                MessageClass::Unsolicited => ("unsolicited", "no_request_required"),
                                MessageClass::Confirm => (
                                    "confirmation",
                                    "fragment_confirmation_observed_pairing_not_implemented",
                                ),
                                _ => ("unclassified", "function_or_role_not_supported"),
                            }
                        };
                        output.push(Transaction {
                            modbus_pair: None,
                            competing: vec![],
                            protocol: "dnp3",
                            flow: application.flow,
                            requests: if message.class() == MessageClass::Request {
                                vec![reference]
                            } else {
                                Vec::new()
                            },
                            responses: if message.class() != MessageClass::Request {
                                vec![reference]
                            } else {
                                Vec::new()
                            },
                            status,
                            reason,
                        });
                        continue;
                    }
                    let (controller, outstation) = if message.class() == MessageClass::Request {
                        (message.source(), message.destination())
                    } else {
                        (message.destination(), message.source())
                    };
                    let group = groups
                        .entry((
                            "dnp3",
                            message.packets()[0].capture, // the verifier established one nonempty capture
                            application.flow,
                            controller,
                            outstation,
                            message.first_sequence() as u16,
                            0,
                        ))
                        .or_default();
                    if message.class() == MessageClass::Request {
                        group.requests.push(reference);
                    } else {
                        group.responses.push(reference);
                    }
                }
            }
            ApplicationData::Modbus(result) => {
                count = count
                    .checked_add(result.unfinished.len())
                    .filter(|n| *n <= limits.max_protocol_messages)
                    .ok_or_else(|| Error::limit("correlation_messages"))?;
                for (capture, prefix, index) in &result.unfinished {
                    incomplete
                        .entry((*capture, application.flow))
                        .or_default()
                        .record(prefix.clone(), (ai, "issue", *index));
                }
                let discontinuous = flows
                    .get(application.flow)
                    .is_some_and(pcap_evidence_core::tcp::FlowResult::has_transport_loss);
                for (mi, message) in result.messages.iter().enumerate() {
                    count += 1;
                    if count > limits.max_protocol_messages {
                        return Err(Error::limit("correlation_messages"));
                    }
                    let reference = MessageRef {
                        application: ai,
                        message: mi,
                    };
                    dnp_work = dnp_work
                        .checked_add(message.raw.spans().len())
                        .and_then(|work| work.checked_add(1))
                        .filter(|work| *work <= limits.max_correlation_checks)
                        .ok_or_else(|| Error::limit("transaction_capture_scope_work"))?;
                    let capture = message.raw.capture_scope();
                    let mbap_matches = message.mbap_matches_fields();
                    if discontinuous
                        || application.direction > 1
                        || application.protocol != "modbus"
                        || !mbap_matches
                        || capture.is_none()
                        || !message.pairable_pdu()
                    {
                        if let Some(capture) = capture {
                            incomplete
                                .entry((capture, application.flow))
                                .or_default()
                                .record(
                                    pcap_evidence_protocols::modbus::observation_prefix(
                                        message.raw.data(),
                                        message.role,
                                    ),
                                    (ai, "message", mi),
                                );
                        }
                        output.push(Transaction {
                            modbus_pair: None,
                            competing: vec![],
                            protocol: "modbus",
                            flow: application.flow,
                            requests: if message.role == Role::Request {
                                vec![reference]
                            } else {
                                Vec::new()
                            },
                            responses: if message.role != Role::Request {
                                vec![reference]
                            } else {
                                Vec::new()
                            },
                            status: "unclassified",
                            reason: if discontinuous {
                                "modbus_transport_discontinuity"
                            } else if capture.is_none() {
                                "modbus_transaction_capture_scope_invalid"
                            } else if !mbap_matches {
                                "modbus_mbap_metadata_mismatch"
                            } else {
                                "invalid_or_unsupported_pdu_shape_or_endpoint_role"
                            },
                        });
                        continue;
                    }
                    let group = groups
                        .entry((
                            "modbus",
                            capture.expect("capture scope was checked"),
                            application.flow,
                            message.unit as u16,
                            0,
                            message.transaction,
                            message.function & 0x7f,
                        ))
                        .or_default();
                    group.uncertain_boundary |= !message.boundary_verified;
                    if message.role == Role::Request {
                        group.requests.push(reference);
                    } else {
                        group.responses.push(reference);
                    }
                }
            }
            ApplicationData::ModbusFailed { capture, .. } => {
                failed_modbus_flows.insert((*capture, application.flow));
            }
            ApplicationData::Failed(_) => {}
        }
    }
    let mut reference_budget = limits.max_correlation_checks.saturating_sub(dnp_work);
    for ((protocol, capture, flow, unit, _, transaction, function), group) in groups {
        let witnesses = if protocol == "modbus" {
            let key = format!("{transaction}:{unit}:{function}");
            let exception =
                group
                    .responses
                    .iter()
                    .any(|r| match &applications[r.application].data {
                        ApplicationData::Modbus(result) => {
                            result.messages[r.message].function & 0x80 != 0
                        }
                        _ => false,
                    });
            match incomplete.get(&(capture, flow)) {
                Some(evidence) => evidence.witnesses(&key, exception, &mut reference_budget)?,
                None => Vec::new(),
            }
        } else {
            Vec::new()
        };
        let competing = !witnesses.is_empty()
            || (protocol == "modbus" && failed_modbus_flows.contains(&(capture, flow)));
        let mut pair = None;
        let inconsistent_modbus = if protocol == "modbus"
            && group.requests.len() == 1
            && group.responses.len() == 1
        {
            let request = &group.requests[0];
            let response = &group.responses[0];
            match (
                &applications[request.application].data,
                &applications[response.application].data,
            ) {
                (ApplicationData::Modbus(a), ApplicationData::Modbus(b)) => {
                    match pcap_evidence_protocols::modbus::pair_summaries(
                        &a.messages[request.message],
                        &b.messages[response.message],
                    ) {
                        Some((left, right)) => {
                            let agrees = left.agrees(&right);
                            pair = Some(ModbusPair {
                                capture,
                                flow,
                                generation: flows.get(flow).map(|f| (f.generation, f.key.clone())),
                                refs: [*request, *response],
                                directions: [
                                    applications[request.application].direction,
                                    applications[response.application].direction,
                                ],
                                bindings: [
                                    a.messages[request.message].binding(),
                                    b.messages[response.message].binding(),
                                ],
                                summaries: [left, right],
                            });
                            !agrees
                        }
                        None => true,
                    }
                }
                _ => false,
            }
        } else {
            false
        };
        let same_direction = group.requests.len() == 1
            && group.responses.len() == 1
            && applications[group.requests[0].application].direction
                == applications[group.responses[0].application].direction;
        let (status, reason) = match (group.requests.len(), group.responses.len()) {
            _ if competing => ("ambiguous", "competing_modbus_observation"),
            (2.., _) | (_, 2..) if protocol == "modbus" => (
                "ambiguous",
                "identifier_reuse_or_duplicate_application_messages",
            ),
            (1, 1) if same_direction => (
                "ambiguous",
                if protocol == "dnp3" {
                    "dnp3_request_response_capture_directions_not_opposite"
                } else {
                    "modbus_request_response_capture_directions_not_opposite"
                },
            ),
            (1, 1) if inconsistent_modbus => (
                "inconsistent_response",
                "request_response_pdu_fields_disagree",
            ),
            (1, 1) if group.uncertain_boundary => (
                "candidate_unverified_boundary",
                "midstream_mbap_alignment_not_independently_proven",
            ),
            (1, 1) => (
                "candidate_pair",
                "matching_protocol_identifiers_not_attack_proof",
            ),
            (0, _) => ("orphan_response", "request_not_observed"),
            (_, 0) => ("unanswered", "response_not_observed"),
            _ => (
                "ambiguous",
                "identifier_reuse_or_duplicate_application_messages",
            ),
        };
        output.push(Transaction {
            modbus_pair: match status {
                "candidate_pair" | "candidate_unverified_boundary" | "inconsistent_response" => {
                    pair.map(|pair| (status, reason, pair))
                }
                _ => None,
            },
            competing: witnesses,
            protocol,
            flow,
            requests: group.requests,
            responses: group.responses,
            status,
            reason,
        });
    }
    Ok(output)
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
        let message_packets: Vec<Vec<PacketId>> = match &application.data {
            ApplicationData::Dnp3(d) => d.messages().iter().map(|m| m.packets().to_vec()).collect(),
            ApplicationData::Modbus(m) => m.messages.iter().map(|m| m.raw.packets()).collect(),
            ApplicationData::Failed(_) | ApplicationData::ModbusFailed { .. } => Vec::new(),
        };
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
