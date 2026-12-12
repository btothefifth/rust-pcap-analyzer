//! Literal EtherNet/IP and CIP wire observations. Only enclosing lengths,
//! lower layers and checksums are constructed by the test harness.
use super::bounded_events::analyze;
use pcap_evidence_core::{
    provenance::{EvidenceBytes, PacketId},
    ErrorCode,
};
use pcap_evidence_product::{
    deep::{self, Context, Limits, Report, Status},
    output::EventFormat,
    protocols::Protocol::Enip,
};
use pcap_evidence_protocols::cip;
use pcap_evidence_testkit::{
    cli,
    hex::decode as hex,
    json::{self, Value},
    packet::{Ethernet, Ipv4, Udp, ETHERTYPE_IPV4},
    scratch, sha256, tiny_capture,
};

fn unit(command: u16, body: &[u8]) -> Vec<u8> {
    let mut b = vec![0; 24];
    b[..2].copy_from_slice(&command.to_le_bytes());
    b[2..4].copy_from_slice(&u16::try_from(body.len()).unwrap().to_le_bytes());
    b[12..20].copy_from_slice(b"context!");
    b.extend(body);
    b
}

fn rr(msg: &[u8]) -> Vec<u8> {
    let mut body = hex("00000000 0700 0200 00000000 b200");
    body.extend(u16::try_from(msg.len()).unwrap().to_le_bytes());
    body.extend(msg);
    unit(0x6f, &body)
}

fn depth(b: &[u8], l: &Limits) -> pcap_evidence_core::Result<Report> {
    let id = PacketId {
        capture: [7; 32],
        frame: 1,
        record_offset: 24,
    };
    deep::decode(
        "enip_cip",
        &EvidenceBytes::from_packet(b, id, 54),
        &Context::default(),
        l,
    )
}

fn both(b: &[u8]) -> (Value, Report) {
    let d = Enip.decode(b).unwrap();
    let r = depth(b, &Limits::default()).unwrap();
    let f = json::document(d.json().encode());
    assert!(!f.bool_at("endpoint_behavior_established"));
    assert!(!f.bool_at("payload_semantics_complete"));
    assert_eq!(
        f.str_at("fields.sender_context_sha256"),
        sha256::hex(b"context!")
    );
    for field in &r.fields {
        if let Some(product) = d.fields.iter().find(|f| f.name == field.name) {
            assert_eq!(product.value, field.value);
            assert_eq!(product.start..product.end, field.range);
        }
    }
    for encoded in [d.json().encode(), r.encode().unwrap()] {
        for secret in [
            "context!",
            "636f6e7465787421",
            "Room7",
            "526f6f6d37",
            "Tag1",
            "54616731",
            "deadbeef",
        ] {
            assert!(!encoded.contains(secret), "leaked {secret}");
        }
    }
    (f.at("fields").clone(), r)
}

fn service(bytes: &str) -> Value {
    let b = rr(&hex(bytes));
    let (f, r) = both(&b);
    assert_eq!(f.dec_at("timeout"), 7);
    let msg = f.at("cip_service_observations[0]");
    assert!(!msg.bool_at("device_effect_established"));
    let deep = r.fields.iter().find(|v| v.name == "cpf[1]").unwrap();
    assert_eq!(deep.range, 36..b.len());
    let deep = json::document(deep.value.encode());
    assert_eq!(deep.u64_at("data.service"), msg.u64_at("service"));
    if msg.has("path_segments") {
        assert_eq!(deep.at("data.path"), msg.at("path_segments"));
    }
    if msg.has("services") {
        assert_eq!(deep.at("data.services"), msg.at("services"));
    }
    msg.clone()
}

fn invalid(b: &[u8]) {
    assert_eq!(
        Enip.decode(b).unwrap_err().code,
        ErrorCode::ProtocolFraming,
        "{b:02x?}"
    );
    assert_eq!(
        depth(b, &Limits::default()).unwrap_err().code,
        ErrorCode::ProtocolFraming
    );
}

fn identity() -> Vec<u8> {
    unit(
        0x63,
        &hex("0100 0c00 2700 0100 0002 af12 c0000201 0000000000000000
        3412 7856 bc9a 0209 0302 deadbeef 05 526f6f6d37 03"),
    )
}

#[test]
fn register_unregister_and_encapsulation_rejection_do_not_assert_a_session() {
    let mut b = unit(0x65, &hex("0100 0000"));
    let (f, _) = both(&b);
    assert_eq!(f.str_at("command_name"), "RegisterSession");
    assert_eq!(f.str_at("session_role"), "register_request");
    assert_eq!(f.dec_at("protocol_version"), 1);
    assert_eq!(f.dec_at("options"), 0);
    b[4..8].copy_from_slice(&[0x78, 0x56, 0x34, 0x12]);
    let (f, _) = both(&b);
    assert_eq!(f.str_at("session_role"), "register_response");
    assert_eq!(f.dec_at("session_handle"), 0x12345678);
    let (f, _) = both(&unit(0x66, &[]));
    assert_eq!(f.str_at("session_role"), "unregister_request");
    for cmd in [0x65, 0x66, 0x6f, 0x70] {
        let mut error = unit(cmd, &[]);
        error[8] = 0x64;
        let (f, _) = both(&error);
        assert_eq!(
            f.str_at("encapsulation_status_name"),
            "invalid_session_handle"
        );
        assert!(!f.has("cip_service_observations"));
        assert!(!f.has("session_role"));
    }
    let (_, r) = both(&unit(0x65, &hex("0200 0100")));
    assert_eq!(r.notes[0].status, Status::Unsupported);
    invalid(&unit(0x65, &hex("0100 0000 00")));
    invalid(&unit(0x65, &hex("0100")));
    invalid(&unit(0x66, &[0]));
}

#[test]
fn identity_socket_is_network_order_while_device_properties_are_little_endian() {
    let b = identity();
    let (f, _) = both(&b);
    assert_eq!(f.str_at("discovery_role"), "response");
    let item = f.at("encapsulation_items[0]");
    assert_eq!(item.dec_at("start"), 26);
    assert_eq!(item.dec_at("end"), b.len() as u64);
    assert_eq!(item.u64_at("type"), 12);
    let data = item.at("data");
    assert_eq!(data.u64_at("socket.family"), 2);
    assert_eq!(data.u64_at("socket.port"), 44818);
    assert_eq!(
        data.str_at("socket.address_sha256"),
        sha256::hex(&[192, 0, 2, 1])
    );
    assert_eq!(data.u64_at("vendor_id"), 0x1234);
    assert_eq!(data.u64_at("device_type"), 0x5678);
    assert_eq!(data.u64_at("product_code"), 0x9abc);
    assert_eq!(data.u64_at("revision_minor"), 9);
    assert_eq!(data.u64_at("device_status"), 0x203);
    assert_eq!(data.str_at("product_name_sha256"), sha256::hex(b"Room7"));
    for end in 0..b.len() {
        assert!(Enip.decode(&b[..end]).is_err());
    }
    for at in [24, 28, 32, 40, 62] {
        let mut bad = b.clone();
        bad[at] ^= 1;
        invalid(&bad);
    }
}

#[test]
fn discovery_retains_unknown_items_but_does_not_assume_their_type() {
    let (f, _) = both(&unit(
        4,
        &hex("0100 0001 1400 0100 2001 436f6d6d756e69636174696f6e730000"),
    ));
    let data = f.at("encapsulation_items[0].data");
    assert!(data.bool_at("tcp_encapsulation"));
    assert!(data.bool_at("udp_class_0_or_1"));
    let (f, _) = both(&unit(0x64, &[0, 0]));
    assert_eq!(f.str_at("discovery_role"), "response");
    assert!(f.array_at("encapsulation_items").is_empty());
    let (f, r) = both(&unit(0x63, &hex("0100 8700 0400 deadbeef")));
    assert!(f.bool_at("encapsulation_items[0].data.opaque"));
    assert_eq!(r.notes[0].status, Status::Unsupported);
    invalid(&unit(4, &hex("0100 0001 0200 0100")));
    invalid(&unit(0x63, &hex("0000 00")));
}

#[test]
fn logical_segments_preserve_width_order_and_exact_message_extents() {
    let f = service("0e 06 2100 3412 2600 78563412 3003");
    assert_eq!(f.str_at("service_name"), "Get_Attribute_Single");
    assert_eq!(f.dec_at("start"), 40);
    assert_eq!(f.dec_at("service_data_start"), 54);
    assert_eq!(f.dec_at("path_segments[0].value"), 0x1234);
    assert_eq!(f.dec_at("path_segments[1].value"), 0x12345678);
    assert_eq!(f.dec_at("path_segments[1].start"), 46);
    assert_eq!(f.dec_at("path_segments[1].end"), 52);
    assert_eq!(f.str_at("path_segments[2].kind"), "attribute");
    let f = service("03 02 2001 2401 0300 0100 2301 0100");
    assert_eq!(f.str_at("service_name"), "Get_Attribute_List");
    assert_eq!(f.u64_at("attribute_ids[1]"), 0x123);
    assert_eq!(f.u64_at("attribute_ids[2]"), 1);
    let f = service("10 03 2001 2401 3003 deadbeef");
    assert_eq!(f.str_at("service_name"), "Set_Attribute_Single");
    assert_eq!(
        f.str_at("service_data_sha256"),
        sha256::hex(&hex("deadbeef"))
    );
    invalid(&rr(&hex("03 02 2001 2401 0300 0100 2301")));
}

#[test]
fn status_word_bounds_and_word_order_are_independent_of_encapsulation_status() {
    let f = service("8e 00 14 02 3412 cdab");
    assert_eq!(f.str_at("general_status_name"), "attribute_not_supported");
    assert_eq!(f.u64_at("general_status"), 20);
    assert_eq!(f.u64_at("additional_status[0]"), 0x1234);
    assert_eq!(f.u64_at("additional_status[1]"), 0xabcd);
    assert_eq!(f.dec_at("status_start"), 42);
    assert_eq!(f.dec_at("service_data_start"), 48);
    for malformed in [
        "8e 01 00 00",
        "8e 00 00 01 00",
        "8e 00 00",
        "0e 02 2001",
        "0e 01 2301",
        "0e 02 2101 0100",
        "0e 01 9100",
        "0e 02 9101 4101",
    ] {
        invalid(&rr(&hex(malformed)));
    }
}

#[test]
fn unbound_connected_data_and_unknown_interfaces_stay_opaque() {
    let b = unit(
        0x70,
        &hex("00000000 0000 0200 a1000400 78563412 b1000600 0100 8e000000"),
    );
    let (f, r) = both(&b);
    assert_eq!(
        f.u64_at("cpf_item_observations[0].data.connection_id"),
        0x12345678
    );
    assert!(f.bool_at("cpf_item_observations[1].data.opaque"));
    assert!(!f.bool_at("cpf_item_observations[1].data.connection_context_verified"));
    assert!(!f.has("cip_service_observations"));
    assert!(!r.encode().unwrap().contains("connected_sequence"));
    assert!(r.notes.iter().any(|n| n.status == Status::Unsupported));
    let mut b = rr(&hex("0e 03 2001 2401 3001"));
    b[24] = 1;
    let (f, r) = both(&b);
    assert!(!f.has("cip_messages"));
    assert_eq!(r.notes[0].code, "unsupported_enip_interface");
    invalid(&unit(0x6f, &hex("00000000 0000 0100 a1000300 010203")));
}

#[test]
fn multi_service_offsets_are_body_relative_and_children_share_the_direction() {
    let req = service("0a02 2002 2401 0200 0600 0e00 0e03 2001 2401 3001 0102 2001 2401");
    assert_eq!(req.dec_at("services[0].start"), 52);
    assert_eq!(req.dec_at("services[0].end"), 60);
    assert_eq!(req.dec_at("services[1].start"), 60);
    assert_eq!(req.str_at("services[1].service_name"), "Get_Attributes_All");
    let reply = service("8a00 1e00 0200 0600 0a00 8e000000 81000800");
    assert_eq!(
        reply.str_at("general_status_name"),
        "embedded_service_error"
    );
    assert_eq!(reply.u64_at("services[1].general_status"), 8);
    let failure = service("8a00 0800");
    assert!(!failure.has("services"));
    for malformed in [
        "8a00 0000 0000",
        "8a00 0000 0100 0600 0000 81000000",
        "8a00 0000 0100 0400 0100",
        "8a00 0000 0200 0600 0600 81000000",
        "8a00 0000 0200 0600 0e00 81000000",
    ] {
        invalid(&rr(&hex(malformed)));
    }
}

#[test]
fn connection_manager_dispatch_needs_the_exact_path_and_valid_embedded_extent() {
    let f = service("52 02 2006 2401 069c 0800 0e03 2001 2401 3001 0100 0100");
    assert_eq!(f.str_at("service_name"), "Unconnected_Send");
    assert_eq!(f.str_at("unconnected_send.route_path[0].kind"), "port");
    assert_eq!(f.dec_at("unconnected_send.embedded_message.start"), 50);
    let f = service("52 03 9104 54616731 0100 d4030000");
    assert!(!f.has("service_name"));
    assert!(!f.has("unconnected_send"));
    assert_eq!(
        f.str_at("path_segments[0].value.sha256"),
        sha256::hex(b"Tag1")
    );
    let f = service("54 02 2005 2401 deadbeef");
    assert!(!f.has("forward_open"));
    let f = service("0e 02 e001 2001");
    assert!(!f.bool_at("path_semantics_complete"));
    assert_eq!(f.array_at("path_segments").len(), 1);
    for malformed in [
        "52 02 2006 2401 069c 0300 010000 ff 0100 0100",
        "52 02 2006 2401 069c 0200 0100 0101 0100",
        "52 02 2006 2401 069c 0200 0100 0100 0100 0000",
        "52 02 2006 2401 069c 0400 8e000000 0100 0100",
    ] {
        invalid(&rr(&hex(malformed)));
    }
}

#[test]
fn forward_open_and_close_declarations_do_not_create_connection_bindings() {
    for (code, width) in [(0x54, 2), (0x5b, 4)] {
        let mut m = vec![code, 2, 0x20, 6, 0x24, 1];
        m.extend(hex(
            "069c 78563412 01000000 1234 0200 deadbeef 03000000 10270000",
        ));
        m.extend(vec![0; width]);
        m.extend(hex("204e0000"));
        m.extend(vec![0; width]);
        m.extend(hex("a3 02 2004 2401"));
        let (f, _) = both(&rr(&m));
        let open = f.at("cip_service_observations[0].forward_open");
        assert_eq!(open.u64_at("ot_connection_id"), 0x12345678);
        assert_eq!(open.u64_at("ot_rpi_us"), 10000);
        assert_eq!(open.u64_at("to_rpi_us"), 20000);
        assert_eq!(open.str_at("connection_path[0].kind"), "class");
        m.push(0);
        invalid(&rr(&m));
    }
    let f = service("4e02 2006 2401 069c 1234 0200 deadbeef 0200 2004 2401");
    assert_eq!(f.u64_at("forward_close.connection_serial"), 0x3412);
    let f = service("d4000000 78563412 01000000 1234 0200 deadbeef 10270000 204e0000 0000");
    assert!(!f.has("service_name"));
    assert_eq!(f.u64_at("forward_open_reply_candidate.ot_api_us"), 10000);
    let key = service("0e05 3404 3412 0100 0200 8305");
    assert_eq!(key.str_at("path_segments[0].kind"), "electronic_key");
    assert!(key.bool_at("path_segments[0].value.compatible"));
    assert_eq!(key.u64_at("path_segments[0].value.major_revision"), 3);
}

#[test]
fn nested_messages_share_element_work_depth_and_output_limits() {
    let b = hex("8a00 0000 0200 0600 0a00 8e000000 81000000");
    let exact = Limits {
        elements: 3,
        depth: 2,
        ..Limits::default()
    };
    cip::depth::message(&b, 0, &exact).unwrap();
    for l in [
        Limits {
            elements: 2,
            ..Limits::default()
        },
        Limits {
            depth: 1,
            ..Limits::default()
        },
        Limits {
            work: b.len(),
            ..Limits::default()
        },
        Limits {
            output_bytes: 12,
            ..Limits::default()
        },
    ] {
        assert_eq!(
            cip::depth::message(&b, 0, &l).unwrap_err().code,
            ErrorCode::LimitExceeded
        );
    }
    assert!(cip::depth::message(&b, usize::MAX, &exact).is_err());
    assert!(cip::depth::path(&[0x20, 1], usize::MAX, &exact).is_err());
}

fn udp(b: &[u8]) -> Vec<u8> {
    let source = [192, 0, 2, 1];
    let dest = [192, 0, 2, 2];
    let udp = Udp::new(44818, 49152).datagram_ipv4(source, dest, b);
    Ethernet::new(ETHERTYPE_IPV4).frame(&Ipv4::new(source, dest, 17).packet(&udp))
}

fn cli_messages(bytes: &[u8]) -> [Vec<Value>; 2] {
    let root = scratch!("enip-discovery");
    let file = root.join("discovery.pcap");
    let workspace = root.join("depth");
    assert!(bytes.len() < 1024);
    std::fs::write(&file, bytes).unwrap();
    let path = file.to_str().unwrap();
    let limits = ["--max-source-bytes", "1024", "--max-output-bytes", "262144"];
    let product = cli::run(
        env!("CARGO_BIN_EXE_pcap-product"),
        [
            "analyze",
            path,
            "--profile",
            "ics-core",
            "--max-packets",
            "5",
        ]
        .into_iter()
        .chain(limits),
    );
    product.expect_success();
    let depth = cli::run(
        env!("CARGO_BIN_EXE_pcap-depth"),
        [
            "analyze",
            path,
            "--workspace",
            workspace.to_str().unwrap(),
            "--max-index-bytes",
            "65536",
            "--max-bgp-journal-bytes",
            "65536",
        ]
        .into_iter()
        .chain(limits),
    );
    depth.expect_success();
    let events = std::fs::read(workspace.join("events.ndjson")).unwrap();
    [&product.stdout[..], &events[..]].map(|output| {
        assert!(!String::from_utf8_lossy(output).contains("526f6f6d37"));
        let messages: Vec<_> = json::lines(output)
            .into_iter()
            .filter(|r| {
                r.at("event.protocol").as_str() == Some("enip_cip")
                    && r.str_at("event.kind") == "protocol.message"
            })
            .collect();
        messages
    })
}

#[test]
fn udp_registry_emits_only_discovery_and_preserves_packet_spans_in_both_clis() {
    let bytes = tiny_capture::capture(&[
        udp(&unit(4, &[])),
        udp(&identity()),
        udp(&unit(0x64, &[0, 0])),
        udp(&unit(0x65, &hex("01000000"))),
        udp(&rr(&hex("0e03 2001 2401 3001"))),
    ]);
    for messages in cli_messages(&bytes) {
        let names: Vec<_> = messages
            .iter()
            .map(|r| r.str_at("event.data.fields.command_name"))
            .collect();
        assert_eq!(names, ["ListServices", "ListIdentity", "ListInterfaces"]);
        assert_eq!(messages[1].dec_at("event.evidence.spans[0].frame"), 2);
        assert_eq!(
            messages[1].dec_at("event.evidence.spans[0].packet_start"),
            42
        );
        assert_eq!(
            messages[1].str_at("event.evidence.reconstructed_sha256"),
            sha256::hex(&identity())
        );
    }
}

#[test]
fn split_path_and_following_tcp_unit_bind_to_different_packet_extents() {
    let request = rr(&hex("0e03 2001 2401 3001"));
    let register = unit(0x65, &hex("01000000"));
    let second = [&request[45..], &register].concat();
    let bytes = tiny_capture::capture(&[
        tiny_capture::tcp(false, 100, 0, 0x02, &[]),
        tiny_capture::tcp(false, 101, 0, 0x18, &request[..45]),
        tiny_capture::tcp(false, 146, 0, 0x18, &second),
    ]);
    for messages in cli_messages(&bytes) {
        assert_eq!(messages.len(), 2);
        let first = messages[0].at("event");
        let second = messages[1].at("event");
        assert_eq!(first.dec_at("evidence.spans[0].end"), 45);
        assert_eq!(first.dec_at("evidence.spans[1].frame"), 3);
        let instance = first.at("data.fields.cip_service_observations[0].path_segments[1]");
        assert_eq!(instance.dec_at("start"), 44);
        assert_eq!(instance.dec_at("end"), 46);
        assert_eq!(
            first.str_at("evidence.reconstructed_sha256"),
            sha256::hex(&request)
        );
        assert_eq!(second.dec_at("stream_range.start"), 48);
        assert_eq!(second.dec_at("evidence.spans[0].packet_start"), 57);
        assert_eq!(
            second.str_at("evidence.reconstructed_sha256"),
            sha256::hex(&register)
        );
    }
}

#[test]
fn fixed_path_and_envelope_limits_are_enforced_before_projection() {
    let ok = [0x20, 1].repeat(128);
    let limit = Limits::default();
    cip::depth::path(&ok, 0, &limit).unwrap();
    let over = [0x20, 1].repeat(129);
    assert_eq!(
        cip::depth::path(&over, 0, &limit).unwrap_err().field,
        "cip_path_segments"
    );
    let b = rr(&hex("0e03 2001 2401 3001"));
    for limit in [
        Limits {
            input_bytes: b.len() - 1,
            ..Limits::default()
        },
        Limits {
            fields: 2,
            ..Limits::default()
        },
        Limits {
            elements: 5,
            ..Limits::default()
        },
    ] {
        assert_eq!(
            depth(&b, &limit).unwrap_err().code,
            ErrorCode::LimitExceeded
        );
    }
    let mut wrong = b.clone();
    wrong[20] = 1;
    invalid(&wrong);
    let mut wrong = b.clone();
    wrong[38] += 1;
    let error = Enip.decode(&[wrong, b].concat()).unwrap_err();
    assert_eq!(error.code, ErrorCode::ProtocolFraming);
    assert_eq!(error.field, "cpf_item");
}

#[test]
fn fixed_service_bounds_leave_earlier_stream_evidence_intact() {
    let register = unit(0x65, &hex("0100 0000"));
    let path = [vec![0x0e, 129], [0x20, 1].repeat(129)].concat();
    let mut nested = hex("8e00 0000");
    for _ in 0..16 {
        nested = [hex("8a00 0000 0100 0400"), nested].concat();
    }
    for (message, reason) in [(path, "cip_path_segments"), (nested, "cip_service_depth")] {
        let over = rr(&message);
        let error = Enip.decode(&over).unwrap_err();
        assert_eq!(error.code, ErrorCode::ProtocolFraming);
        assert_eq!(error.field, reason);
        assert_eq!(
            depth(&over, &Limits::default()).unwrap_err().code,
            ErrorCode::LimitExceeded
        );
        let source = tiny_capture::capture(&[
            tiny_capture::tcp(false, 100, 0, 2, &[]),
            tiny_capture::tcp(false, 101, 0, 0x18, &[&register[..], &over].concat()),
        ]);
        let rows = json::lines(analyze(&source, "ics-core", EventFormat::Ndjson));
        let messages = json::where_str(&rows, "event.data.protocol", "enip_cip");
        assert_eq!(messages.len(), 1);
        assert_eq!(
            messages[0].str_at("event.evidence.reconstructed_sha256"),
            sha256::hex(&register)
        );
        let issues = json::where_str(&rows, "event.data.error.field", reason);
        assert_eq!(issues.len(), 1);
        assert_eq!(
            issues[0].str_at("event.data.error.code"),
            "protocol_framing"
        );
        assert_eq!(
            issues[0].str_at("event.evidence.reconstructed_sha256"),
            sha256::hex(&over)
        );
    }
}

#[test]
fn incompatible_cpf_pairing_never_promotes_a_message_router_payload() {
    let mut wrong_command = rr(&hex("0e 03 2001 2401 3001"));
    wrong_command[0] = 0x70;
    invalid(&wrong_command);
    invalid(&unit(0x6f, &hex("00000000 0000 0100 b2000200 0100")));
    invalid(&unit(
        0x6f,
        &hex("00000000 0000 0200 a1000400 00000000 b2000200 0100"),
    ));
}
