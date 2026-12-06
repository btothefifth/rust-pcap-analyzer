//! Snapshot engine (`pcap_evidence::engine::analyze`) reduced to the shared view.
use super::view::*;
use pcap_evidence::{
    correlate::{Dnp3ConfirmationFragment, MessageRef as EngineRef},
    detection,
    engine::{self, Analysis, ApplicationData, Config, Disposition},
};
use pcap_evidence_core::{
    provenance::{EvidenceBytes, PacketId},
    sha256,
    tcp::FlowResult,
    wire::Endpoint,
    Error,
};
use pcap_evidence_protocols::{
    dnp3::{Dnp3Result, MessageClass},
    modbus,
};

fn peer(endpoint: Endpoint) -> Peer {
    Peer {
        address: endpoint.address,
        port: endpoint.port,
    }
}
fn frames(packets: &[PacketId]) -> Frames {
    packets.iter().map(|packet| packet.frame).collect()
}
fn error_kind(error: &Error) -> String {
    format!("{}({})", error.code.as_str(), error.field)
}
fn error_parts(error: &Error) -> (&'static str, &'static str) {
    (error.code.as_str(), error.field)
}
fn flow_id(flow: &FlowResult) -> FlowId {
    FlowId {
        section: flow.key.scope.section,
        interface: flow.key.scope.interface,
        link_interface: flow.key.scope.link_interface,
        vlans: flow.key.scope.vlans.clone(),
        tunnel_path: flow.key.scope.tunnel.v1_labels(),
        a: peer(flow.key.a),
        b: peer(flow.key.b),
        generation: flow.generation as u64,
    }
}
fn message_ref(direction: usize, raw: &EvidenceBytes) -> MessageRef {
    MessageRef {
        direction: direction as u8,
        first_byte: raw
            .spans()
            .first()
            .map(|span| (span.packet.frame, span.packet_start)),
        sha256: sha256::digest(raw.data()),
    }
}
fn put(facts: &mut Facts, facet: Facet, subject: Subject, value: Value) {
    let previous = facts.insert((facet, subject.clone()), value);
    assert!(
        previous.is_none(),
        "snapshot view: two {facet:?} facts for {subject:?}"
    );
}

pub(super) fn reduce(input: &[u8], config: &Config) -> Facts {
    let mut facts = Facts::new();
    let analysis = match engine::analyze(input, config.clone()) {
        Ok(analysis) => analysis,
        Err(error) => {
            let outcome = Outcome::Rejected {
                code: error.code,
                field: error.field,
            };
            put(
                &mut facts,
                Facet::Outcome,
                Subject::Capture,
                Value::Outcome(outcome),
            );
            return facts;
        }
    };
    let capture = Subject::Capture;
    put(
        &mut facts,
        Facet::Outcome,
        capture.clone(),
        Value::Outcome(Outcome::Accepted),
    );
    put(
        &mut facts,
        Facet::Source,
        capture.clone(),
        Value::Source(Source {
            bytes: analysis.capture_bytes as u64,
            sha256: analysis.capture_sha256,
        }),
    );
    put(
        &mut facts,
        Facet::Counts,
        capture.clone(),
        Value::Counts(Counts {
            records: analysis.records as u64,
            packets: analysis.packets.len() as u64,
            metadata_records: analysis.metadata_records as u64,
        }),
    );
    for (code, error) in [
        ("correlation", &analysis.correlation_error),
        ("dnp3_confirmation", &analysis.dnp3_confirmation_error),
    ] {
        if let Some(error) = error {
            add_name(
                &mut facts,
                Facet::CaptureDiagnostics,
                capture.clone(),
                format!("{code}:{}", error_kind(error)),
            );
        }
    }
    packets(&mut facts, &analysis);
    let flows: Vec<FlowId> = analysis.flows().iter().map(flow_id).collect();
    for (flow, id) in analysis.flows().iter().zip(&flows) {
        tcp_flow(&mut facts, flow, id, config);
    }
    applications(&mut facts, &analysis, &flows);
    for datagram in &analysis.datagrams {
        let scope = Scope::Udp(frames(&datagram.packets));
        put(
            &mut facts,
            Facet::UdpDatagram,
            Subject::Scope(scope.clone()),
            Value::Datagram(Datagram {
                source: peer(datagram.source),
                destination: peer(datagram.destination),
                length: datagram.payload.len(),
                sha256: sha256::digest(datagram.payload.data()),
            }),
        );
        // The snapshot engine decodes UDP as DNP3 when a configured port matches.
        add_name(
            &mut facts,
            Facet::Selection,
            Subject::Scope(scope.clone()),
            "dnp3",
        );
        match &datagram.data {
            Ok(result) => dnp3(&mut facts, &scope, result),
            Err(error) => issue(&mut facts, &scope, "dnp3", &error_kind(error)),
        }
    }
    transactions(&mut facts, &analysis, &flows);
    confirmations(&mut facts, &analysis, &flows);
    facts
}

fn packets(facts: &mut Facts, analysis: &Analysis) {
    if !analysis.packets.is_empty() {
        let source = analysis.capture_sha256;
        assert!(
            analysis.packets.iter().all(|p| p.id.capture == source),
            "snapshot view: a packet identifier is not bound to the capture hash"
        );
        put(
            facts,
            Facet::PacketNamespace,
            Subject::Capture,
            Value::PacketNamespace(PacketNamespace::SourceSha256),
        );
    }
    for packet in &analysis.packets {
        let frame = packet.id.frame;
        put(
            facts,
            Facet::Packet,
            Subject::Frame(frame),
            Value::Packet(Packet {
                record_offset: packet.id.record_offset,
                sha256: packet.packet_sha256,
            }),
        );
        for warning in &packet.warnings {
            observe(facts, frame, Observation::Diagnostic((*warning).to_owned()));
        }
        if let Some(error) = &packet.tunnel_rejection {
            let name = named(
                pcap_evidence_core::pipeline::DiagnosticKind::TunnelRejected.as_str(),
                Some(error_parts(error)),
            );
            observe(facts, frame, Observation::Diagnostic(name));
        }
        for hop in &packet.tunnel_path {
            observe(facts, frame, Observation::Tunnel(hop.clone()));
        }
        if let (Some(source), Some(destination)) = (packet.source, packet.destination) {
            let (source, destination) = (peer(source), peer(destination));
            observe(
                facts,
                frame,
                match packet.transport {
                    Some("tcp") => Observation::Tcp {
                        source,
                        destination,
                    },
                    Some("udp") => Observation::Udp {
                        source,
                        destination,
                    },
                    other => panic!("snapshot view: unknown transport {other:?}"),
                },
            );
        }
        let kind = match &packet.disposition {
            Disposition::Tcp { .. } | Disposition::Udp => continue,
            Disposition::Metadata {
                protocol,
                supported,
            } => {
                observe(
                    facts,
                    frame,
                    Observation::Metadata {
                        protocol: (*protocol).to_owned(),
                        supported: *supported,
                    },
                );
                continue;
            }
            Disposition::Rejected { reason, error } => {
                named(reason, error.as_ref().map(error_parts))
            }
            Disposition::FragmentIncomplete { reason } => (*reason).to_owned(),
            disposition @ Disposition::Ambiguous { .. } => disposition.as_str().to_owned(),
            Disposition::Pending | Disposition::FragmentPending => {
                panic!("snapshot view: nonterminal disposition in a finished analysis")
            }
        };
        observe(facts, frame, Observation::Diagnostic(kind));
    }
    for notice in &analysis.fragment_notices {
        for packet in &notice.packets {
            observe(
                facts,
                packet.frame,
                Observation::Diagnostic(notice.code.to_owned()),
            );
        }
    }
}

fn tcp_flow(facts: &mut Facts, flow: &FlowResult, id: &FlowId, config: &Config) {
    let subject = Subject::Flow(id.clone());
    put(
        facts,
        Facet::TcpFlow,
        subject.clone(),
        Value::TcpFlow(TcpFlow {
            closed: flow.closed,
            midstream: flow.midstream,
            first_ns: flow.first_ns,
            last_ns: flow.last_ns,
            uncertain_payload: flow.uncertain_payload.map(|packet| packet.frame),
        }),
    );
    put(
        facts,
        Facet::TcpPackets,
        subject,
        Value::Frames(frames(&flow.packets)),
    );
    // Flow-wide findings have no packet of their own in `FlowResult`. The stream engine
    // reports them against every packet of the flow; the view does the same here.
    let flow_wide = flow.anomalies.iter().map(|a| (*a).to_owned()).chain(
        flow.reconstruction_errors
            .iter()
            .map(|e| format!("stream_reconstruction:{}", error_kind(e))),
    );
    for kind in flow_wide {
        for packet in &flow.packets {
            observe(facts, packet.frame, Observation::Diagnostic(kind.clone()));
        }
    }
    let selection = detection::classify_flow(flow, config).expect("snapshot protocol selection");
    for (direction, stream) in flow.streams.iter().enumerate() {
        let Some(stream) = stream else { continue };
        let subject = Subject::Scope(Scope::Tcp(id.clone(), direction as u8));
        if !stream.chunks.is_empty() {
            let chunks = stream
                .chunks
                .iter()
                .map(|chunk| Chunk {
                    offset: chunk.offset,
                    length: chunk.bytes.len(),
                    sha256: sha256::digest(chunk.bytes.data()),
                    base_sequence: stream.base_sequence,
                    anchored_by_syn: stream.anchored_by_syn,
                    spans: chunk
                        .bytes
                        .spans()
                        .iter()
                        .map(|span| Span {
                            start: span.start,
                            end: span.end,
                            frame: span.packet.frame,
                            packet_start: span.packet_start,
                        })
                        .collect(),
                })
                .collect();
            put(
                facts,
                Facet::TcpChunks,
                subject.clone(),
                Value::Chunks(chunks),
            );
            // The engine applies the flow-wide selection to each direction with bytes.
            for protocol in &selection.matched {
                add_name(facts, Facet::Selection, subject.clone(), *protocol);
            }
        }
        if !stream.gaps.is_empty() {
            let gaps = stream
                .gaps
                .iter()
                .map(|gap| Gap {
                    start: gap.start,
                    end: gap.end,
                    reason: gap.reason.to_owned(),
                })
                .collect();
            put(facts, Facet::TcpGaps, subject.clone(), Value::Gaps(gaps));
        }
        if !stream.conflicts.is_empty() {
            let conflicts = stream
                .conflicts
                .iter()
                .map(|conflict| Conflict {
                    start: conflict.start,
                    end: conflict.end,
                    frames: frames(&conflict.packets),
                })
                .collect();
            put(
                facts,
                Facet::TcpConflicts,
                subject,
                Value::Conflicts(conflicts),
            );
        }
    }
}

fn issue(facts: &mut Facts, scope: &Scope, protocol: &str, kind: &str) {
    add_name(
        facts,
        Facet::ProtocolIssues,
        Subject::Scope(scope.clone()),
        format!("{protocol}:{kind}"),
    );
}

fn dnp3(facts: &mut Facts, scope: &Scope, result: &Dnp3Result) {
    let subject = Subject::Scope(scope.clone());
    if !result.frames().is_empty() {
        let links = result
            .frames()
            .iter()
            .map(|frame| Dnp3Link {
                offset: frame.stream_offset(),
                sha256: sha256::digest(frame.raw().data()),
                control: frame.control(),
                source: frame.source(),
                destination: frame.destination(),
            })
            .collect();
        put(
            facts,
            Facet::Dnp3Link,
            subject.clone(),
            Value::Dnp3Link(links),
        );
    }
    if !result.messages().is_empty() {
        let messages = result
            .messages()
            .iter()
            .map(|message| Dnp3Message {
                source: message.source(),
                destination: message.destination(),
                function: message.function(),
                sequence: message.first_sequence(),
                class: message.class().as_str().to_owned(),
                complete: message.complete(),
                objects_sha256: sha256::digest(message.objects().data()),
            })
            .collect();
        put(
            facts,
            Facet::Dnp3Messages,
            subject,
            Value::Dnp3Messages(messages),
        );
    }
    for code in result.issues().iter().map(|issue| issue.code).chain(
        result
            .rejected_link_ranges()
            .iter()
            .map(|range| range.code()),
    ) {
        issue(facts, scope, "dnp3", code);
    }
}

fn applications(facts: &mut Facts, analysis: &Analysis, flows: &[FlowId]) {
    for application in analysis.applications() {
        let scope = Scope::Tcp(flows[application.flow].clone(), application.direction as u8);
        match &application.data {
            ApplicationData::Dnp3(result) => dnp3(facts, &scope, result),
            ApplicationData::Modbus(result) => {
                if !result.messages.is_empty() {
                    let messages = result
                        .messages
                        .iter()
                        .map(|message| ModbusMessage {
                            offset: message.stream_offset(),
                            sha256: sha256::digest(message.raw().data()),
                            transaction: message.transaction(),
                            unit: message.unit(),
                            function: message.function(),
                            boundary_verified: message.boundary_verified(),
                        })
                        .collect();
                    put(
                        facts,
                        Facet::ModbusMessages,
                        Subject::Scope(scope.clone()),
                        Value::ModbusMessages(messages),
                    );
                    let roles = result
                        .messages
                        .iter()
                        .map(|message| match message.role() {
                            modbus::Role::Request => Role::Request,
                            modbus::Role::Response => Role::Response,
                            modbus::Role::Unknown => Role::Unknown,
                        })
                        .collect();
                    put(
                        facts,
                        Facet::ModbusRoles,
                        Subject::Scope(scope.clone()),
                        Value::Roles(roles),
                    );
                }
                for found in &result.issues {
                    issue(facts, &scope, "modbus", found.code);
                }
            }
            ApplicationData::Iec104(result) => {
                if !result.messages.is_empty() {
                    let messages = result
                        .messages
                        .iter()
                        .map(|message| {
                            let asdu = message.asdu();
                            Iec104Message {
                                offset: message.stream_offset(),
                                sha256: sha256::digest(message.raw().data()),
                                format: message.format().to_owned(),
                                type_id: asdu.map(|a| a.type_id),
                                cause: asdu.map(|a| a.cause),
                                common_address: asdu.map(|a| a.common_address),
                                class: message.class().as_str().to_owned(),
                                boundary_verified: message.boundary_verified(),
                            }
                        })
                        .collect();
                    put(
                        facts,
                        Facet::Iec104Messages,
                        Subject::Scope(scope.clone()),
                        Value::Iec104Messages(messages),
                    );
                }
                for found in &result.issues {
                    issue(facts, &scope, "iec104", found.code);
                }
            }
            ApplicationData::Failed(error) | ApplicationData::DecodeFailed { error, .. } => {
                issue(facts, &scope, application.protocol, &error_kind(error));
            }
        }
    }
}

/// Resolve an engine message reference to the pair key and the shared reference.
fn resolve(analysis: &Analysis, reference: &EngineRef) -> (String, MessageRef) {
    let application = &analysis.applications()[reference.application];
    match &application.data {
        ApplicationData::Modbus(result) => {
            let message = &result.messages[reference.message];
            (
                format!(
                    "{}:{}:{}",
                    message.transaction(),
                    message.unit(),
                    message.function() & 0x7f
                ),
                message_ref(application.direction, message.raw()),
            )
        }
        ApplicationData::Dnp3(result) => {
            let message = &result.messages()[reference.message];
            let (controller, outstation) = if message.class() == MessageClass::Request {
                (message.source(), message.destination())
            } else {
                (message.destination(), message.source())
            };
            let mut raw = Vec::new();
            for index in message.fragments() {
                raw.extend_from_slice(result.fragments()[*index].raw().data());
            }
            let first_byte = message
                .fragments()
                .first()
                .and_then(|index| result.fragments()[*index].raw().spans().first())
                .map(|span| (span.packet.frame, span.packet_start));
            (
                format!("{controller}:{outstation}:{}", message.first_sequence()),
                MessageRef {
                    direction: application.direction as u8,
                    first_byte,
                    sha256: sha256::digest(&raw),
                },
            )
        }
        ApplicationData::Iec104(result) => {
            let message = &result.messages[reference.message];
            (
                pcap_evidence_protocols::iec104::pairing::key_string(message),
                message_ref(application.direction, message.raw()),
            )
        }
        other => panic!("snapshot view: transaction refers to {other:?}"),
    }
}

fn transactions(facts: &mut Facts, analysis: &Analysis, flows: &[FlowId]) {
    for transaction in &analysis.transactions {
        let mut key = None;
        let mut side = |references: &[EngineRef]| -> Vec<MessageRef> {
            references
                .iter()
                .map(|reference| {
                    let (found, message) = resolve(analysis, reference);
                    key.get_or_insert(found);
                    message
                })
                .collect()
        };
        let requests = side(&transaction.requests);
        let responses = side(&transaction.responses);
        let unclassified = side(&transaction.unclassified);
        let facet = match transaction.protocol {
            "modbus" => Facet::ModbusPair,
            "dnp3" => Facet::Dnp3Pair,
            "iec104" => Facet::Iec104Pair,
            other => panic!("snapshot view: transaction protocol {other}"),
        };
        put(
            facts,
            facet,
            Subject::Pair {
                flow: flows[transaction.flow].clone(),
                key: key.expect("a transaction names at least one message"),
                requests,
                responses,
                unclassified,
            },
            Value::Verdict(Verdict {
                status: transaction.verdict.status().as_str().to_owned(),
                reason: transaction.verdict.reason().to_owned(),
            }),
        );
    }
}

fn confirmations(facts: &mut Facts, analysis: &Analysis, flows: &[FlowId]) {
    let participant = |fragment: &Dnp3ConfirmationFragment| {
        let application = &analysis.applications()[fragment.reference.application];
        let ApplicationData::Dnp3(result) = &application.data else {
            panic!("snapshot view: confirmation fragment outside a DNP3 application");
        };
        let header = fragment.witness.header();
        Participant {
            direction: fragment.direction as u8,
            source: fragment.witness.source(),
            destination: fragment.witness.destination(),
            function: header.function(),
            sequence: header.sequence(),
            unsolicited: header.unsolicited(),
            confirm_requested: header.confirm_requested(),
            link_direction: fragment.witness.link_direction(),
            sha256: sha256::digest(result.fragments()[fragment.reference.fragment].raw().data()),
        }
    };
    for candidate in &analysis.dnp3_confirmation_candidates {
        let flow = flows[candidate.flow].clone();
        let Some(first) = candidate.confirms.first() else {
            // A fragment that failed verification is reported as its own row.
            let key = (Facet::Dnp3UnverifiedFragments, Subject::Flow(flow));
            match facts.entry(key).or_insert_with(|| Value::List(Vec::new())) {
                Value::List(reasons) => {
                    reasons.push(candidate.verdict.reason().to_owned());
                    reasons.sort();
                }
                other => panic!("snapshot view: {other:?}"),
            }
            continue;
        };
        let sorted = |fragments: &[Dnp3ConfirmationFragment]| {
            let mut list: Vec<_> = fragments.iter().map(participant).collect();
            list.sort();
            list
        };
        let mut excluded: Vec<_> = candidate
            .excluded_targets
            .iter()
            .map(|target| (participant(&target.fragment), target.reason.to_owned()))
            .collect();
        excluded.sort();
        let subject = Subject::Confirmation {
            flow,
            source: first.witness.source(),
            destination: first.witness.destination(),
            sequence: first.witness.header().sequence(),
            unsolicited: first.witness.header().unsolicited(),
        };
        put(
            facts,
            Facet::Dnp3Confirmation,
            subject.clone(),
            Value::Confirmation(Confirmation {
                confirms: sorted(&candidate.confirms),
                targets: sorted(&candidate.targets),
                excluded,
                unclassified: candidate.unclassified_fragments.len(),
            }),
        );
        put(
            facts,
            Facet::Dnp3ConfirmationVerdict,
            subject,
            Value::Verdict(Verdict {
                status: candidate.verdict.status().as_str().to_owned(),
                reason: candidate.verdict.reason().to_owned(),
            }),
        );
    }
}
