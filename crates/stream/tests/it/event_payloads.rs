//! Each typed event payload renders the `pcap-evidence.event.v2` shape
//! (`docs/streaming/CONTRACT.md`). The expected trees are written out field by
//! field, from the construction the stream used before payloads were typed
//! with the v2 rules applied (wide integers as decimal strings, one timestamp,
//! errors as `{"code", "field"}`, codes instead of `Debug` text); every shape
//! is compared over values that reach each branch. The goldens pin the same
//! bytes end to end for the shapes their captures produce.
use pcap_evidence_core::{
    json::Json,
    provenance::{Evidence, EvidenceBytes, PacketId},
    sha256,
    tcp::OverlapPolicy,
    time::{Resolution, Timestamp},
    tunnel::{TunnelEndpoints, TunnelHop, TunnelPath},
    wire::{Endpoint, Scope},
};
use pcap_evidence_protocols::ProbeStrength;
use pcap_evidence_stream::{
    events::{
        Boundary, CaptureAborted, CaptureComplete, CaptureStart, Detection, DetectorResult,
        Diagnostic, DiagnosticDetail, Dnp3Application, Dnp3Confirmation, Dnp3ConfirmationFragment,
        Dnp3FragmentEvidence, Dnp3FragmentSemantics, Dnp3Link, Dnp3Participant, ExtensionRefusal,
        FlowEnd, FlowKey, FlowStart, IssueDetail, Message, Metadata, Modbus, Network,
        PacketObserved, Payload, ProtocolIssue, Reassembled, StreamChunk, StreamConflict,
        StreamGap, TlsRecord, Transaction, TransactionDetail, EXTENSION_NAMESPACES,
    },
    plugin::Role,
    CapturedPacket, Event, EventKind, EvidenceStatus, StreamConfig,
};
use std::net::IpAddr;

fn same(typed: impl Into<Payload>, old: Json) {
    let payload = typed.into();
    assert_eq!(
        payload.json().encode(),
        old.encode(),
        "{:?}",
        payload.kind()
    );
    // The rendering never uses an extension namespace.
    if let Json::Object(fields) = payload.json() {
        for (name, _) in fields {
            assert!(
                !EXTENSION_NAMESPACES.iter().any(|n| name.starts_with(n)),
                "{name}"
            );
        }
    }
}

fn ip(text: &str) -> IpAddr {
    text.parse().unwrap()
}
fn evidence(bytes: &[u8], frame: u64) -> Evidence {
    Evidence::bytes(&EvidenceBytes::from_packet(
        bytes,
        PacketId {
            capture: [1; 32],
            frame,
            record_offset: frame * 64,
        },
        14,
    ))
}
fn tunnel() -> TunnelPath {
    TunnelPath::from_hops(vec![
        TunnelHop::Mpls {
            labels: vec![16, 17],
        },
        TunnelHop::Gre {
            key: Some(7),
            outer: TunnelEndpoints::canonical(ip("192.0.2.9"), ip("192.0.2.1")),
        },
    ])
}
fn scope(link_interface: Option<u32>, vlans: Vec<u16>, tunnel: TunnelPath) -> Scope {
    Scope {
        section: 2,
        interface: 3,
        link_interface,
        vlans,
        tunnel,
    }
}
fn endpoint(text: &str, port: u16) -> Endpoint {
    Endpoint {
        address: ip(text),
        port,
    }
}

#[test]
fn capture_lifecycle_payloads_render_as_before() {
    let config = StreamConfig::default();
    let plugins = vec!["dnp3", "modbus"];
    same(
        CaptureStart {
            implementation: "pcap-evidence-stream/0.1.0",
            config: config.clone(),
            plugins: plugins.clone(),
        },
        Json::object([
            ("implementation", "pcap-evidence-stream/0.1.0".into()),
            ("config", config.json()),
            (
                "plugins",
                Json::array(plugins.clone().into_iter().map(Json::from)),
            ),
            ("source_sha256", Json::Null),
            ("provenance_binding", "run_id_until_successful_EOF".into()),
            (
                "reconstruction_scope",
                "bounded_active_windows_not_full_history".into(),
            ),
        ]),
    );
    let digest = sha256::digest(b"source");
    same(
        CaptureComplete {
            source_bytes: u64::MAX,
            source_sha256: digest,
            records: 3,
            packets: 2,
            events: (1 << 53) + 1,
            degraded_events: 4,
            windows: 5,
            peak_active_keys: 6,
            peak_retained_tcp_payload: 7,
        },
        Json::object([
            ("source_bytes", u64::MAX.to_string().into()),
            ("source_sha256", sha256::hex(&digest).into()),
            ("records", 3u64.to_string().into()),
            ("packets", 2u64.to_string().into()),
            ("events", ((1u64 << 53) + 1).to_string().into()),
            ("degraded_events", 4u64.to_string().into()),
            ("windows", 5u64.to_string().into()),
            ("peak_active_keys", "6".into()),
            ("peak_retained_tcp_payload", "7".into()),
            ("complete_container_read", true.into()),
            ("complete_protocol_history", false.into()),
        ]),
    );
    same(
        CaptureAborted {
            error: pcap_evidence_core::Error::limit("records"),
            consumed_bytes: 99,
            consumed_prefix_sha256: digest,
        },
        Json::object([
            (
                "error",
                Json::object([
                    ("code", "limit_exceeded".into()),
                    ("field", "records".into()),
                ]),
            ),
            ("consumed_bytes", 99u64.to_string().into()),
            ("consumed_prefix_sha256", sha256::hex(&digest).into()),
            ("complete_source_binding", false.into()),
        ]),
    );
    for secrets in [false, true] {
        same(
            Metadata {
                record_offset: 24,
                record_length: 28,
                kind: pcap_evidence_core::capture::RecordKind::Secrets {
                    secrets_type: 0x544c_534b,
                    secrets_len: 12,
                },
                record_sha256: digest,
                secrets_redacted: secrets,
            },
            Json::object([
                ("record_offset", 24u64.to_string().into()),
                ("record_length", 28usize.to_string().into()),
                ("kind", "secrets_redacted".into()),
                (
                    "detail",
                    Json::object([
                        ("secrets_type", 0x544c_534bu32.into()),
                        ("length", 12u32.into()),
                    ]),
                ),
                ("record_sha256", sha256::hex(&digest).into()),
                ("secrets_redacted", secrets.into()),
            ]),
        );
    }
    // Every decoded value reaches the event (the snapshot's inspect shows the
    // same projection).
    same(
        Metadata {
            record_offset: 0,
            record_length: 16,
            kind: pcap_evidence_core::capture::RecordKind::Custom {
                pen: 32473,
                copy_on_edit: true,
            },
            record_sha256: digest,
            secrets_redacted: false,
        },
        Json::object([
            ("record_offset", "0".into()),
            ("record_length", "16".into()),
            ("kind", "custom".into()),
            (
                "detail",
                Json::object([("pen", 32473u32.into()), ("copy_on_edit", true.into())]),
            ),
            ("record_sha256", sha256::hex(&digest).into()),
            ("secrets_redacted", false.into()),
        ]),
    );
    for (reason, window_id, last_frame) in [("eof", 1, 2), ("idle", u64::MAX, 0)] {
        same(
            Boundary {
                reason,
                window_id,
                last_frame,
            },
            Json::object([
                ("reason", reason.into()),
                ("window_id", window_id.to_string().into()),
                ("last_frame", last_frame.to_string().into()),
                ("cross_window_protocol_state_retained", false.into()),
                ("cross_window_retransmission_history_retained", false.into()),
                ("physical_connection_may_continue", true.into()),
            ]),
        );
    }
}

#[test]
fn packet_payloads_render_as_before() {
    let old = |exact: Option<i128>, timestamp: Option<Timestamp>, warnings: &[&'static str]| {
        let digest = sha256::digest(b"frame");
        let raw_time = timestamp.map_or(Json::Null, |t| {
            Json::object([
                ("ticks", t.ticks.to_string().into()),
                (
                    "resolution_code",
                    t.resolution.to_pcapng().map_or(Json::Null, Json::from),
                ),
                ("offset_seconds", t.offset_seconds.to_string().into()),
            ])
        });
        let time = Json::object([
            (
                "unix_ns",
                exact.map_or(Json::Null, |n| n.to_string().into()),
            ),
            ("raw", raw_time),
        ]);
        Json::object([
            ("frame", 9u64.to_string().into()),
            ("record_offset", 640u64.to_string().into()),
            ("data_offset", 656u64.to_string().into()),
            ("captured_length", 60u32.into()),
            ("original_length", 1514u32.into()),
            ("link_type", 1u32.into()),
            ("section", 0u32.into()),
            ("interface", 1u32.into()),
            ("timestamp", time),
            ("packet_sha256", sha256::hex(&digest).into()),
            (
                "warnings",
                Json::array(warnings.iter().map(|w| Json::from((*w).to_owned()))),
            ),
            ("snaplen_truncated", true.into()),
        ])
    };
    let typed = |timestamp, warnings: &[&'static str]| PacketObserved {
        frame: 9,
        record_offset: 640,
        data_offset: 656,
        captured_length: 60,
        original_length: 1514,
        link_type: 1,
        section: 0,
        interface: 1,
        raw_timestamp: timestamp,
        packet_sha256: sha256::digest(b"frame"),
        warnings: warnings.to_vec(),
        snaplen_truncated: true,
    };
    for (exact, timestamp, warnings) in [
        (None, None, &[][..]),
        (
            Some(-1_999_999_993i128),
            Some(Timestamp {
                ticks: 7,
                resolution: Resolution::Decimal(9),
                offset_seconds: -2,
            }),
            &["timestamp_resolution"][..],
        ),
        (
            None,
            // A resolution without a pcapng code renders null.
            Some(Timestamp {
                ticks: u64::MAX,
                resolution: Resolution::Binary(200),
                offset_seconds: 0,
            }),
            &["a", "b"][..],
        ),
    ] {
        same(typed(timestamp, warnings), old(exact, timestamp, warnings));
    }
}

#[test]
fn network_and_flow_payloads_render_as_before() {
    let link = Json::object([("protocol", "arp".into()), ("opcode", 1u16.into())]);
    same(Network::Link(link.clone()), link);
    same(
        Network::Tunnel {
            encapsulation: "gre".into(),
            source_ip: ip("2001:db8::1"),
            destination_ip: ip("192.0.2.1"),
        },
        Json::object([
            ("encapsulation", "gre".into()),
            ("source_ip", ip("2001:db8::1").to_string().into()),
            ("destination_ip", ip("192.0.2.1").to_string().into()),
        ]),
    );
    let metadata = Json::object([("type", 8u8.into())]);
    same(
        Network::TransportMetadata {
            source_ip: ip("192.0.2.1"),
            destination_ip: ip("192.0.2.2"),
            metadata: metadata.clone(),
        },
        Json::object([
            ("source_ip", ip("192.0.2.1").to_string().into()),
            ("destination_ip", ip("192.0.2.2").to_string().into()),
            ("metadata", metadata),
        ]),
    );
    let (source, destination) = (endpoint("192.0.2.1", 502), endpoint("::1", 40000));
    for (disposition, candidates) in [
        ("assigned", vec![]),
        ("ambiguous_generation", vec![3u64, u64::MAX]),
    ] {
        same(
            Network::Tcp {
                source,
                destination,
                disposition,
                candidate_sessions: candidates.clone(),
                window_id: 4,
            },
            Json::object([
                ("transport", "tcp".into()),
                ("source_ip", source.address.to_string().into()),
                ("source_port", source.port.into()),
                ("destination_ip", destination.address.to_string().into()),
                ("destination_port", destination.port.into()),
                ("disposition", disposition.into()),
                (
                    "candidate_sessions",
                    Json::array(candidates.iter().map(|id: &u64| id.to_string().into())),
                ),
                ("window_id", 4u64.to_string().into()),
            ]),
        );
    }
    same(
        Network::Udp {
            source,
            destination,
            window_id: 5,
        },
        Json::object([
            ("transport", "udp".into()),
            ("source_ip", source.address.to_string().into()),
            ("source_port", source.port.into()),
            ("destination_ip", destination.address.to_string().into()),
            ("destination_port", destination.port.into()),
            ("window_id", 5u64.to_string().into()),
            ("datagram_local", true.into()),
        ]),
    );
    for path in [TunnelPath::default(), tunnel()] {
        same(
            Reassembled {
                ip_protocol: 17,
                tunnel: path.clone(),
            },
            Json::object([
                ("ip_protocol", 17u8.into()),
                (
                    "tunnel_path",
                    Json::array(path.v1_labels().into_iter().map(Json::from)),
                ),
            ]),
        );
    }
    for (transport, scope) in [
        (6, scope(None, vec![], TunnelPath::default())),
        (17, scope(Some(4), vec![10, 20], tunnel())),
    ] {
        let (key, _) = FlowKey::canonical(scope.clone(), transport, destination, source);
        let (a, b) = (source.min(destination), source.max(destination));
        let old_key = Json::object([
            ("source_ip", a.address.to_string().into()),
            ("source_port", a.port.into()),
            ("destination_ip", b.address.to_string().into()),
            ("destination_port", b.port.into()),
            (
                "transport",
                if transport == 6 { "tcp" } else { "udp" }.into(),
            ),
            ("section", scope.section.into()),
            ("interface", scope.interface.into()),
            (
                "link_interface",
                scope.link_interface.map_or(Json::Null, Json::from),
            ),
            (
                "vlans",
                Json::array(scope.vlans.iter().copied().map(Json::from)),
            ),
            (
                "tunnel_path",
                Json::array(scope.tunnel.v1_labels().into_iter().map(Json::from)),
            ),
        ]);
        same(
            FlowStart {
                key,
                window_id: 8,
                identity_basis: "midstream_candidate",
            },
            Json::object([
                ("key", old_key),
                ("window_id", 8u64.to_string().into()),
                ("identity_basis", "midstream_candidate".into()),
                ("new_physical_connection_claimed", false.into()),
                ("cross_window_history_retained", false.into()),
            ]),
        );
    }
    for (first, last) in [(None, None), (Some(-5i128), Some(i128::MAX))] {
        same(
            FlowEnd::Tcp {
                reason: "eof",
                closed_observed: true,
                midstream: false,
                window_id: 2,
                local_generation: 3,
                first_timestamp_ns: first,
                last_timestamp_ns: last,
            },
            Json::object([
                ("reason", "eof".into()),
                ("closed_observed", true.into()),
                ("midstream", false.into()),
                ("window_id", 2u64.to_string().into()),
                ("local_generation", 3usize.to_string().into()),
                (
                    "first_timestamp_ns",
                    first.map_or(Json::Null, |n| n.to_string().into()),
                ),
                (
                    "last_timestamp_ns",
                    last.map_or(Json::Null, |n| n.to_string().into()),
                ),
            ]),
        );
    }
    same(
        FlowEnd::Udp {
            reason: "idle",
            window_id: 2,
        },
        Json::object([
            ("reason", "idle".into()),
            ("window_id", 2u64.to_string().into()),
            ("transport", "udp".into()),
        ]),
    );
}

#[test]
fn stream_and_detection_payloads_render_as_before() {
    for (base, payload) in [(None, None), (Some(u32::MAX), Some(b"\x00\xffab".to_vec()))] {
        same(
            StreamChunk {
                base_sequence: base,
                anchored_by_observed_syn: base.is_some(),
                payload: payload.clone(),
            },
            Json::object([
                ("base_sequence", base.map_or(Json::Null, Json::from)),
                ("anchored_by_observed_syn", base.is_some().into()),
                (
                    "payload_hex",
                    if let Some(bytes) = &payload {
                        sha256::hex(bytes).into()
                    } else {
                        Json::Null
                    },
                ),
            ]),
        );
    }
    same(
        StreamGap {
            reason: "missing_segment",
        },
        Json::object([("reason", "missing_segment".into())]),
    );
    for policy in [OverlapPolicy::RejectConflict, OverlapPolicy::FirstObserved] {
        same(
            StreamConflict { policy },
            Json::object([("policy", policy.as_str().into())]),
        );
    }
    let results = vec![
        DetectorResult::NoMatch { detector: "dns" },
        DetectorResult::NeedMore {
            detector: "tls",
            minimum_total: 5,
            probe_budget_exceeded: false,
        },
        DetectorResult::Match {
            protocol: "modbus",
            strength: ProbeStrength::HeaderStructure,
            examined_bytes: 8,
            reason: "mbap",
        },
    ];
    let observations = vec![
        Json::object([("detector", "dns".into()), ("result", "no_match".into())]),
        Json::object([
            ("detector", "tls".into()),
            ("result", "need_more".into()),
            ("minimum_total", "5".into()),
            ("probe_budget_exceeded", false.into()),
        ]),
        Json::object([
            ("detector", "modbus".into()),
            ("result", "match".into()),
            ("strength", ProbeStrength::HeaderStructure.as_str().into()),
            ("examined_bytes", "8".into()),
            ("reason", "mbap".into()),
        ]),
    ];
    same(
        Detection {
            results,
            selected: vec!["modbus", "dnp3"],
            selected_from_connection: vec!["modbus"],
            configured_port_fallback: true,
        },
        Json::object([
            ("results", Json::Array(observations)),
            (
                "selected",
                Json::array(["modbus", "dnp3"].into_iter().map(Json::from)),
            ),
            ("configured_port_fallback", true.into()),
            ("every_match_retained", true.into()),
            ("selected_from_connection", Json::array(["modbus".into()])),
        ]),
    );
    same(
        Diagnostic::new("snaplen_truncated_packet", DiagnosticDetail::None),
        Json::object([
            ("reason", "snaplen_truncated_packet".into()),
            ("error", Json::Null),
        ]),
    );
    same(
        Diagnostic::new("fragment_overlap", DiagnosticDetail::Layer("ip_fragments")),
        Json::object([
            ("reason", "fragment_overlap".into()),
            ("error", Json::Null),
            ("layer", "ip_fragments".into()),
        ]),
    );
    same(
        Diagnostic::new(
            "tcp_generation_payload_uncertain",
            DiagnosticDetail::Window {
                window: 3,
                generation: 1,
            },
        ),
        Json::object([
            ("reason", "tcp_generation_payload_uncertain".into()),
            ("error", Json::Null),
            ("window", "3".into()),
            ("generation", "1".into()),
        ]),
    );
}

#[test]
fn issue_and_transaction_payloads_render_as_before() {
    for fields in [vec![], vec![("cut_at", Json::from("gap_or_window_end"))]] {
        let mut data = vec![("reason", Json::from("truncated_modbus_adu".to_owned()))];
        data.extend(fields.clone());
        same(
            ProtocolIssue {
                reason: "truncated_modbus_adu".into(),
                detail: IssueDetail::Fields(fields),
            },
            Json::object(data),
        );
    }
    for declared in [None, Some(300usize)] {
        same(
            ProtocolIssue {
                reason: "dnp3_link_crc".into(),
                detail: IssueDetail::Dnp3Link {
                    declared_length: declared,
                },
            },
            Json::object([
                ("reason", "dnp3_link_crc".into()),
                ("layer", "link".into()),
                (
                    "declared_length",
                    declared.map_or(Json::Null, |n| n.to_string().into()),
                ),
                (
                    "resynchronization",
                    "not_performed_within_failed_boundary".into(),
                ),
            ]),
        );
    }
    let mapping = Json::object([("request", "4".into())]);
    for (unclassified, detail, fields) in [
        (vec![], TransactionDetail::None, vec![]),
        (
            vec![9u64],
            TransactionDetail::ReadMapping(mapping.clone()),
            vec![("read_mapping", mapping.clone())],
        ),
        (
            vec![],
            TransactionDetail::DisagreeingFields(Json::array([Json::from("unit")])),
            vec![("disagreeing_fields", Json::array([Json::from("unit")]))],
        ),
    ] {
        let (requests, responses) = (vec![4u64], vec![5u64, 6]);
        let mut data = vec![
            ("reason", "matching_identifiers_not_causality".into()),
            ("correlation_key", "1:2".to_owned().into()),
            (
                "requests",
                Json::array(requests.iter().map(|r| r.to_string().into())),
            ),
            (
                "responses",
                Json::array(responses.iter().map(|r| r.to_string().into())),
            ),
            ("scope", "bounded_analysis_window".into()),
        ];
        if !unclassified.is_empty() {
            data.push((
                "unclassified_messages",
                Json::array(unclassified.iter().map(|r| r.to_string().into())),
            ));
        }
        data.extend(fields);
        same(
            Transaction {
                reason: "matching_identifiers_not_causality",
                correlation_key: "1:2".into(),
                requests,
                responses,
                unclassified,
                detail,
            },
            Json::object(data),
        );
    }
}

fn participant(event: u64, generation: Option<usize>) -> (Dnp3Participant, Json) {
    let raw = evidence(b"\x05\x64", event);
    (
        Dnp3Participant {
            event,
            session: 2,
            window: 3,
            generation,
            direction: 1,
            source: 10,
            destination: 1,
            function: 0x81,
            sequence: 5,
            unsolicited_namespace: false,
            confirmation_requested: true,
            link_direction: true,
            ambiguous_context: false,
            boundary_verified: true,
            evidence: raw.clone(),
        },
        Json::object([
            ("event", event.to_string().into()),
            ("session", 2u64.to_string().into()),
            ("window", 3u64.to_string().into()),
            (
                "generation",
                generation.map_or(Json::Null, |generation| generation.to_string().into()),
            ),
            ("direction", 1u8.into()),
            ("source", 10u16.into()),
            ("destination", 1u16.into()),
            ("function", 0x81u8.into()),
            ("sequence", 5u8.into()),
            ("unsolicited_namespace", false.into()),
            ("confirmation_requested", true.into()),
            ("link_direction", true.into()),
            ("ambiguous_context", false.into()),
            ("boundary_verified", true.into()),
            ("evidence", raw.json()),
        ]),
    )
}

#[test]
fn dnp3_payloads_render_as_before() {
    let (confirm, confirm_json) = participant(4, Some(0));
    let (target, target_json) = participant(5, None);
    let (excluded, excluded_json) = participant(6, Some(1));
    same(
        Dnp3Confirmation {
            reason: "ambiguous_target",
            confirms: vec![confirm],
            targets: vec![target],
            excluded_targets: vec![("outside_scope", excluded)],
            unverified_fragments: 2,
        },
        Json::object([
            ("projection", "dnp3_confirmation_candidate".into()),
            ("reason", "ambiguous_target".into()),
            (
                "scope",
                "one_analysis_window_one_stream_session_one_tcp_generation".into(),
            ),
            ("confirms", Json::array([confirm_json])),
            ("targets", Json::array([target_json])),
            (
                "excluded_targets",
                Json::array([Json::object([
                    ("reason", "outside_scope".into()),
                    ("participant", excluded_json),
                ])]),
            ),
            ("unverified_fragments", "2".into()),
            ("generic_transaction_untouched", true.into()),
            ("source_binding", "capture_complete_required".into()),
        ]),
    );
    same(
        Message::Dnp3ConfirmationFragment(Dnp3ConfirmationFragment {
            function_name: "CONFIRM",
            function: 0,
            sequence: 3,
            unsolicited_namespace: true,
            source: 1,
            destination: 10,
            link_direction: false,
        }),
        Json::object([
            ("projection", "dnp3_confirmation_fragment".into()),
            ("function_name", "CONFIRM".into()),
            ("function", 0u8.into()),
            ("sequence", 3u8.into()),
            ("unsolicited_namespace", true.into()),
            ("source", 1u16.into()),
            ("destination", 10u16.into()),
            ("link_direction", false.into()),
            ("scope", "one_stream_session_generation".into()),
        ]),
    );
    let workflow = Json::object([("status", "decoded_subset".into())]);
    for policy in [None, Some("confirm_not_expected")] {
        same(
            Message::Dnp3Link(Dnp3Link {
                control: 0xc4,
                function_name: "UNCONFIRMED_USER_DATA",
                source: 1,
                destination: 0xffff,
                broadcast: true,
                destination_address_kind: "broadcast",
                broadcast_confirm_policy: policy,
                link_workflow: workflow.clone(),
            }),
            Json::object([
                ("layer", "link".into()),
                ("control", 0xc4u8.into()),
                ("function_name", "UNCONFIRMED_USER_DATA".into()),
                ("source", 1u16.into()),
                ("destination", 0xffffu16.into()),
                ("broadcast", true.into()),
                ("destination_address_kind", "broadcast".into()),
                (
                    "broadcast_confirm_policy",
                    policy.map_or(Json::Null, Json::from),
                ),
                ("link_workflow", workflow.clone()),
            ]),
        );
    }
    let semantics = |index: usize| Dnp3FragmentSemantics {
        fragment_index: index,
        object_fields: Json::object([("objects", Json::array([]))]),
        application_workflow: Json::object([("function", "READ".into())]),
    };
    let old_semantics = |index: usize| {
        Json::object([
            ("fragment_index", Json::int(index)),
            (
                "object_fields",
                Json::object([("objects", Json::array([]))]),
            ),
            (
                "application_workflow",
                Json::object([("function", "READ".into())]),
            ),
        ])
    };
    let fragment = |index: usize| {
        let (objects, raw) = (evidence(b"\x01\x02", 7), evidence(b"\xc0\x01\x01\x02", 7));
        (
            Dnp3FragmentEvidence {
                fragment_index: index,
                control: 0xc0,
                function: 1,
                sequence: 0,
                first: true,
                final_fragment: index == 1,
                objects: objects.clone(),
                raw: raw.clone(),
            },
            Json::object([
                ("fragment_index", Json::int(index)),
                ("control", 0xc0u8.into()),
                ("function", 1u8.into()),
                ("sequence", 0u8.into()),
                ("first", true.into()),
                ("final", (index == 1).into()),
                ("objects", objects.json()),
                ("raw", raw.json()),
            ]),
        )
    };
    let objects = evidence(b"\x01\x02\x03", 8);
    let subset = Json::object([("kind", "object_value".into())]);
    for (complete, transport_scope) in
        [(true, "one_reconstruction_window"), (false, "one_datagram")]
    {
        let fragments = [fragment(0), fragment(1)];
        same(
            Message::Dnp3Application(Dnp3Application {
                source: 1,
                destination: 10,
                function: 1,
                function_name: "READ",
                sequence: 0,
                class: "request",
                complete,
                pairing_eligibility: "eligible_identifier_candidate_only",
                object_semantic_subset: subset.clone(),
                object_semantic_subsets: vec![semantics(0), semantics(1)],
                application_object_evidence: objects.clone(),
                application_fragment_evidence: fragments.iter().map(|f| f.0.clone()).collect(),
                transport_scope,
            }),
            Json::object([
                ("layer", "application_message".into()),
                ("source", 1u16.into()),
                ("destination", 10u16.into()),
                ("function", 1u8.into()),
                ("function_name", "READ".into()),
                ("sequence", 0u8.into()),
                ("class", "request".into()),
                ("complete", complete.into()),
                (
                    "pairing_eligibility",
                    "eligible_identifier_candidate_only".into(),
                ),
                (
                    "object_semantics",
                    "bounded_source_bound_non_secure_subset".into(),
                ),
                ("object_semantic_subset", subset.clone()),
                (
                    "object_semantic_subsets",
                    Json::array([old_semantics(0), old_semantics(1)]),
                ),
                ("application_object_evidence", objects.json()),
                (
                    "application_fragment_evidence",
                    Json::array(fragments.iter().map(|f| f.1.clone())),
                ),
                ("transport_scope", transport_scope.into()),
            ]),
        );
    }
    same(
        Message::Dnp3Fragment(semantics(3)),
        Json::object([
            ("layer", "application_fragment".into()),
            ("fragment_index", "3".into()),
            (
                "reason",
                "unmatched_or_conflicting_application_fragment".into(),
            ),
            (
                "object_fields",
                Json::object([("objects", Json::array([]))]),
            ),
            (
                "application_workflow",
                Json::object([("function", "READ".into())]),
            ),
        ]),
    );
}

#[test]
fn modbus_tls_and_plugin_messages_render_as_before() {
    let subset = Json::object([("fields", Json::array([]))]);
    for role in [Role::Request, Role::Response, Role::Unknown] {
        same(
            Message::Modbus(Modbus {
                transaction_id: 0xbeef,
                unit: 255,
                function: 3,
                role,
                role_from_configuration: role != Role::Unknown,
                request_shape_valid: true,
                response_shape_valid: false,
                semantics_supported: true,
                boundary_verified: false,
                semantic_subset: subset.clone(),
            }),
            Json::object([
                ("transaction_id", 0xbeefu16.into()),
                ("unit", 255u8.into()),
                ("function", 3u8.into()),
                ("role", format!("{role:?}").to_ascii_lowercase().into()),
                ("role_from_configuration", (role != Role::Unknown).into()),
                ("request_shape_valid", true.into()),
                ("response_shape_valid", false.into()),
                ("semantics_supported", true.into()),
                ("boundary_verified", false.into()),
                ("semantic_subset", subset.clone()),
            ]),
        );
    }
    same(
        Message::TlsRecord(TlsRecord {
            record_type: 22,
            legacy_record_version: 0x0303,
            record_length: 512,
        }),
        Json::object([
            ("record_type", 22u8.into()),
            ("legacy_record_version", 0x0303u16.into()),
            ("record_length", 512u16.into()),
            ("decrypted", false.into()),
        ]),
    );
    let plugin = Json::object([("marker_version", "ECHOX01".into())]);
    same(Message::from(plugin.clone()), plugin);
}

#[test]
fn extensions_follow_the_data_and_never_shadow_it() {
    let mut event = Event::new(
        EvidenceStatus::Observed,
        StreamGap {
            reason: "missing_segment",
        },
    );
    assert_eq!(event.kind(), EventKind::StreamGap);
    event.extend("depth_b", 2u8.into()).unwrap();
    event.extend("product_a", 1u8.into()).unwrap();
    assert_eq!(
        event.data_json().encode(),
        r#"{"reason":"missing_segment","depth_b":2,"product_a":1}"#
    );
    assert_eq!(event.extension("product_a"), Some(&Json::Number(1)));
    assert_eq!(
        event.extend("depth_b", Json::Null),
        Err(ExtensionRefusal::Duplicate)
    );
    assert_eq!(
        event.extend("reason", Json::Null),
        Err(ExtensionRefusal::Namespace)
    );
    // Open-ended data keeps its own members, and must be an object.
    let mut open = Event::new(
        EvidenceStatus::Candidate,
        Message::Plugin(Json::object([("depth_x", Json::Null)])),
    );
    assert_eq!(
        open.extend("depth_x", Json::Null),
        Err(ExtensionRefusal::Duplicate)
    );
    let mut issue = Event::new(
        EvidenceStatus::Incomplete,
        ProtocolIssue {
            reason: "r".into(),
            detail: IssueDetail::Fields(vec![("depth_y", Json::Null)]),
        },
    );
    assert_eq!(
        issue.extend("depth_y", Json::Null),
        Err(ExtensionRefusal::Duplicate)
    );
    let mut scalar = Event::open(EventKind::Diagnostic, EvidenceStatus::Observed, Json::Null);
    assert_eq!(
        scalar.extend("depth_z", Json::Null),
        Err(ExtensionRefusal::NotAnObject)
    );
    assert_eq!(scalar.data_json(), Json::Null);
    assert_eq!(
        scalar.json("run", 1).unwrap().encode(),
        Event::open(EventKind::Diagnostic, EvidenceStatus::Observed, Json::Null)
            .json("run", 1)
            .unwrap()
            .encode()
    );
    // A link frame's data is open-ended too.
    let mut link = Event::new(
        EvidenceStatus::Candidate,
        Network::Link(Json::object([("depth_meta", false.into())])),
    );
    assert_eq!(
        link.extend("depth_meta", true.into()),
        Err(ExtensionRefusal::Duplicate)
    );
    let mut null_link = Event::new(EvidenceStatus::Candidate, Network::Link(Json::Null));
    assert_eq!(
        null_link.extend("depth_meta", true.into()),
        Err(ExtensionRefusal::NotAnObject)
    );
    // Data replaced after an extension is checked again when rendered.
    let mut replaced = Event::open(
        EventKind::Message,
        EvidenceStatus::Candidate,
        Json::object([("a", Json::Null)]),
    );
    replaced.extend("depth_x", Json::Null).unwrap();
    replaced.json("run", 1).unwrap();
    replaced.data = Payload::Open(EventKind::Message, Json::object([("depth_x", Json::Null)]));
    assert_eq!(
        replaced.json("run", 1).unwrap_err().code,
        pcap_evidence_core::ErrorCode::Invariant
    );
    replaced.data = Payload::Open(EventKind::Message, Json::Null);
    assert!(replaced.json("run", 1).is_err());
}

#[test]
fn a_captured_packet_is_bound_to_each_typed_field_of_its_event() {
    let bytes = b"captured";
    let id = PacketId {
        capture: [2; 32],
        frame: 3,
        record_offset: 300,
    };
    let timestamp = Timestamp {
        ticks: 42,
        resolution: Resolution::Decimal(9),
        offset_seconds: 0,
    };
    let packet = CapturedPacket::new(id, 1, 316, Some(timestamp), bytes);
    assert_eq!(packet.time(), Some(42));
    let payload = PacketObserved {
        frame: 3,
        record_offset: 300,
        data_offset: 316,
        captured_length: bytes.len() as u32,
        original_length: 1500,
        link_type: 1,
        section: 0,
        interface: 0,
        raw_timestamp: Some(timestamp),
        packet_sha256: sha256::digest(bytes),
        warnings: Vec::new(),
        snaplen_truncated: false,
    };
    let event = |payload: PacketObserved| {
        let mut e = Event::new(EvidenceStatus::Observed, payload);
        e.evidence = Evidence::packets(vec![id]);
        e
    };
    packet.check(&event(payload.clone())).unwrap();
    let changes: [fn(&mut PacketObserved); 9] = [
        |p| p.frame += 1,
        |p| p.record_offset += 1,
        |p| p.data_offset += 1,
        |p| p.link_type = 101,
        // The raw clock is bound too, not only its projection.
        |p| p.raw_timestamp.as_mut().unwrap().ticks += 1,
        |p| p.raw_timestamp.as_mut().unwrap().resolution = Resolution::Decimal(6),
        |p| p.raw_timestamp = None,
        |p| p.packet_sha256[0] ^= 1,
        |p| p.captured_length -= 1,
    ];
    for change in changes {
        let mut other = payload.clone();
        change(&mut other);
        let refused = packet.check(&event(other)).unwrap_err();
        assert_eq!(refused.code, pcap_evidence_core::ErrorCode::SourceMismatch);
    }
    // Data a plugin built is never a packet's event, whatever it renders.
    let mut open = Event::open(EventKind::Packet, EvidenceStatus::Observed, payload.json());
    open.evidence = Evidence::packets(vec![id]);
    assert!(packet.check(&open).is_err());
}
