//! Independent, offline BACnet/IP witnesses. Only the enclosing BVLC length
//! and lower layers are generated. See docs/product/BACNET_FIELDS.md.
use pcap_evidence_core::{
    provenance::{EvidenceBytes, PacketId},
    sha256, ErrorCode,
};
use pcap_evidence_product::{
    deep::{self, Context, Limits, Report, Status},
    protocols::Protocol,
};
use pcap_evidence_testkit::{
    cli, json,
    packet::{Ethernet, Ipv4, Udp, ETHERTYPE_IPV4},
    scratch, tiny_capture,
};

fn unit(apdu: &[u8]) -> Vec<u8> {
    let mut b = vec![0x81, 10, 0, 0, 1, 0];
    b.extend(apdu);
    let len = u16::try_from(b.len()).unwrap();
    b[2..4].copy_from_slice(&len.to_be_bytes());
    b
}

fn depth(b: &[u8], limits: &Limits) -> pcap_evidence_core::Result<Report> {
    let id = PacketId {
        capture: [5; 32],
        frame: 4,
        record_offset: 91,
    };
    deep::decode(
        "bacnet_ip",
        &EvidenceBytes::from_packet(b, id, 42),
        &Context::default(),
        limits,
    )
}

fn fields(apdu: &[u8]) -> json::Value {
    let b = unit(apdu);
    let frame = Protocol::BacnetIp.decode(&b).unwrap();
    let report = depth(&b, &Limits::default()).unwrap();
    let document = json::document(frame.json().encode());
    assert!(!document.bool_at("endpoint_behavior_established"));
    let deep_json = json::document(report.encode().unwrap());
    assert!(!deep_json.bool_at("device_effect_established"));
    assert!(!deep_json.bool_at("normative_conformance_certified"));
    for f in &report.fields {
        if let Some(other) = frame.fields.iter().find(|other| other.name == f.name) {
            assert_eq!(other.value, f.value, "{}", f.name);
            assert_eq!(other.start..other.end, f.range, "{}", f.name);
        }
    }
    document.at("fields").clone()
}

fn rejected(apdu: &[u8]) {
    let b = unit(apdu);
    assert!(
        Protocol::BacnetIp.decode(&b).is_err(),
        "product accepted {apdu:02x?}"
    );
    assert!(
        depth(&b, &Limits::default()).is_err(),
        "depth accepted {apdu:02x?}"
    );
}

fn read_value(value: &[u8]) -> Vec<u8> {
    let mut apdu = vec![0x30, 0, 12, 0x0c, 0, 0, 0, 1, 0x19, 85, 0x3e];
    apdu.extend(value);
    apdu.push(0x3f);
    apdu
}

#[test]
fn discovery_checks_sequence_type_and_instance_bounds() {
    let all = fields(&[0x10, 8]);
    assert_eq!(all.str_at("service_name"), "Who-Is");
    assert!(!all.has("device_instance_low"));
    let bounds = fields(&[0x10, 8, 0x09, 0, 0x1b, 0x3f, 0xff, 0xff]);
    assert_eq!(bounds.dec_at("device_instance_low"), 0);
    assert_eq!(bounds.dec_at("device_instance_high"), 4_194_303);
    let iam = fields(&[
        0x10, 0, 0xc4, 2, 0x01, 2, 3, 0x22, 5, 0xc4, 0x91, 3, 0x22, 1, 4,
    ]);
    assert_eq!(iam.str_at("service_name"), "I-Am");
    assert_eq!(iam.str_at("object_type_name"), "device");
    assert_eq!(iam.dec_at("object_instance"), 66051);
    assert_eq!(iam.dec_at("maximum_apdu"), 1476);
    assert_eq!(iam.dec_at("segmentation_supported"), 3);
    assert_eq!(iam.dec_at("vendor_id"), 260);
    rejected(&[0x10, 8, 0x09, 1]);
    rejected(&[0x10, 8, 0x09, 1, 0x1b, 0x40, 0, 0]);
    rejected(&[0x10, 8, 0x0e, 0x0f, 0x19, 2]);
    rejected(&[0x10, 8, 0x08, 0x19, 2]);
    for (i, value) in [(3, 0), (8, 0), (10, 4)] {
        let mut iam = [0x10, 0, 0xc4, 2, 0, 0, 1, 0x21, 50, 0x91, 3, 0x21, 1];
        iam[i] = value;
        rejected(&iam);
    }
    rejected(&[0x10, 0, 0xc4, 2, 0, 0, 1, 0x21, 50, 0x91, 3, 0x23, 1, 0, 0]);
}

#[test]
fn read_property_real_matches_committee_example_and_original_octets() {
    // Understanding BACnet Encoding, section 5.2. Analog Input 1, Present_Value.
    let apdu = read_value(&[0x44, 0x42, 0x39, 0x99, 0x9a]);
    let f = fields(&apdu);
    assert_eq!(f.str_at("service_name"), "ReadProperty");
    assert_eq!(f.str_at("apdu_name"), "complex-ack");
    assert_eq!(f.str_at("object_type_name"), "analog-input");
    assert_eq!(f.dec_at("object_instance"), 1);
    assert_eq!(f.str_at("property_name"), "present-value");
    assert_eq!(f.str_at("property_value.type"), "real");
    assert_eq!(f.str_at("property_value.value"), "46.4");
    assert_eq!(f.str_at("property_value.bits"), "4239999a");
    let b = unit(&apdu);
    let report = depth(&b, &Limits::default()).unwrap();
    let range = report
        .fields
        .iter()
        .find(|f| f.name == "property_value")
        .unwrap()
        .range
        .clone();
    assert_eq!(range, 17..22);
    let evidence = report.evidence.slice(range).unwrap();
    assert_eq!(evidence.spans()[0].packet_start, 59);
    assert_eq!(evidence.data(), &[0x44, 0x42, 0x39, 0x99, 0x9a]);
    for end in 0..apdu.len() {
        rejected(&apdu[..end]);
    }
}

#[test]
fn read_request_handles_wide_identifiers_and_zero_array_index() {
    let f = fields(&[
        2, 3, 7, 12, 0x0c, 0x81, 0x40, 0, 0x42, 0x1c, 0x80, 1, 0, 0, 0x29, 0,
    ]);
    assert!(f.bool_at("segmented_response_accepted"));
    assert_eq!(f.dec_at("max_apdu_code"), 3);
    assert_eq!(f.dec_at("max_segments_code"), 0);
    assert_eq!(f.dec_at("object_type"), 517);
    assert_eq!(f.dec_at("object_instance"), 66);
    assert_eq!(f.dec_at("property_identifier"), 2_147_549_184);
    assert!(!f.has("object_type_name"));
    assert!(!f.has("property_name"));
    assert_eq!(f.dec_at("property_array_index"), 0);
    assert!(!f.has("property_value"));
}

#[test]
fn scalars_preserve_signedness_ieee_bits_and_object_components() {
    for (wire, kind, expected) in [
        (&[0x24, 255, 255, 255, 255][..], "unsigned", "4294967295"),
        (&[0x33, 255, 255, 0], "signed", "-256"),
        (&[0x92, 1, 0], "enumerated", "256"),
        (&[0x55, 8, 0xc0, 4, 0, 0, 0, 0, 0, 0], "double", "-2.5"),
        (&[0x44, 0x80, 0, 0, 0], "real", "-0"),
        (&[0x44, 0x7f, 0xc0, 0, 1], "real", "NaN"),
    ] {
        let f = fields(&read_value(wire));
        assert_eq!(f.str_at("property_value.type"), kind);
        assert_eq!(f.str_at("property_value.value"), expected);
        if expected == "NaN" {
            assert_eq!(f.str_at("property_value.bits"), "7fc00001");
        }
    }
    let id = fields(&read_value(&[0xc4, 0x00, 0xc0, 0, 21]));
    assert_eq!(id.dec_at("property_value.value.object_type"), 3);
    assert_eq!(id.dec_at("property_value.value.object_instance"), 21);
    assert!(fields(&read_value(&[0]))
        .at("property_value.value")
        .is_null());
    assert!(!fields(&read_value(&[0x10])).bool_at("property_value.value"));
    assert!(fields(&read_value(&[0x11])).bool_at("property_value.value"));
}

#[test]
fn write_priority_ack_errors_reject_and_abort_have_distinct_roles() {
    let write = fields(&[
        0, 5, 13, 15, 0x0c, 0x01, 0, 0, 7, 0x19, 85, 0x3e, 0x91, 1, 0x3f, 0x49, 7,
    ]);
    assert_eq!(write.str_at("service_name"), "WriteProperty");
    assert_eq!(write.dec_at("write_priority"), 7);
    let ack = fields(&[0x20, 13, 15]);
    assert_eq!(ack.str_at("apdu_name"), "simple-ack");
    assert_eq!(ack.dec_at("invoke_id"), 13);
    assert!(!ack.has("property_value"));
    for service in [12, 14, 15] {
        let error = fields(&[0x50, 13, service, 0x91, 2, 0x91, 32]);
        assert_eq!(error.str_at("apdu_name"), "error");
        assert_eq!(error.dec_at("error_class"), 2);
        assert_eq!(error.dec_at("error_code"), 32);
        assert_eq!(error.str_at("error_code_name"), "unknown-property");
        assert_eq!(error.str_at("error_class_name"), "property");
    }
    let reject = fields(&[0x60, 13, 4]);
    assert_eq!(reject.dec_at("reject_or_abort_reason"), 4);
    assert!(!reject.has("service_choice"));
    let abort = fields(&[0x71, 13, 5]);
    assert!(abort.bool_at("server"));
    assert_eq!(abort.dec_at("reject_or_abort_reason"), 5);
    let segment = fields(&[0x43, 13, 9, 1]);
    assert!(segment.bool_at("server"));
    assert!(segment.bool_at("negative_ack"));
    assert_eq!(segment.u64_at("segment.sequence"), 9);
}

#[test]
fn multiple_request_and_results_keep_order_duplicates_and_error_ranges() {
    let request = fields(&[
        0, 4, 2, 14, 0x0c, 0, 0, 0, 19, 0x1e, 9, 85, 9, 85, 0x19, 5, 0x1f, 0x0c, 2, 0, 0, 1, 0x1e,
        9, 76, 0x19, 0, 0x1f,
    ]);
    let specs = request.array_at("read_access_specifications");
    assert_eq!(specs.len(), 2);
    assert_eq!(specs[0].dec_at("properties[0].property_identifier"), 85);
    assert_eq!(specs[0].dec_at("properties[1].property_identifier"), 85);
    assert_eq!(specs[0].dec_at("properties[1].array_index"), 5);
    assert_eq!(
        specs[1].str_at("properties[0].property_name"),
        "object-list"
    );
    let response = [
        0x30, 2, 14, 0x0c, 0, 0, 0, 19, 0x1e, 0x29, 85, 0x4e, 0x44, 0x41, 0xa0, 0, 0, 0x4f, 0x29,
        85, 0x39, 5, 0x5e, 0x91, 2, 0x91, 42, 0x5f, 0x1f, 0x0c, 2, 0, 0, 1, 0x1e, 0x29, 76, 0x39,
        0, 0x4e, 0x21, 8, 0x4f, 0x1f,
    ];
    let results = fields(&response);
    let groups = results.array_at("read_access_results");
    let p = groups[0].array_at("properties");
    assert_eq!(p.len(), 2);
    assert_eq!(p[0].str_at("property_value.value"), "20");
    assert!(!p[0].has("error_code"));
    assert_eq!(p[1].dec_at("error_code"), 42);
    assert_eq!(p[1].str_at("error_code_name"), "invalid-array-index");
    assert!(!p[1].has("property_value"));
    let b = unit(&response);
    let bytes = |v: &json::Value| &b[v.dec_at("start") as usize..v.dec_at("end") as usize];
    assert_eq!(bytes(p[0].at("value_range")), &[0x44, 0x41, 0xa0, 0, 0]);
    assert_eq!(bytes(p[1].at("index_range")), &[5]);
    assert_eq!(bytes(p[1].at("error_code_range")), &[42]);
    assert_eq!(bytes(groups[1].at("object_range")), &[2, 0, 0, 1]);
    assert_eq!(groups[1].dec_at("properties[0].property_value.value"), 8);
}

#[test]
fn empty_optional_result_list_is_distinct_from_missing_result_choice() {
    // ASHRAE 135-2016 addendum bl, section 2, empty response for object 19.
    let f = fields(&[0x30, 2, 14, 0x0c, 0, 0, 0, 19, 0x1e, 0x1f]);
    assert!(f.array_at("read_access_results[0].properties").is_empty());
    rejected(&[0x30, 2, 14, 0x0c, 0, 0, 0, 19, 0x1e, 0x29, 85, 0x1f]);
    rejected(&[
        0x30, 2, 14, 0x0c, 0, 0, 0, 19, 0x1e, 0x29, 85, 0x5e, 0x91, 2, 0x5f, 0x1f,
    ]);
    rejected(&[0, 4, 2, 14, 0x0c, 0, 0, 0, 19, 0x1e, 0x1f]);
}

#[test]
fn malformed_shapes_and_fixed_headers_are_rejected_by_both_consumers() {
    for apdu in [
        &[0x14, 8][..],
        &[0x10, 0, 0xc4, 2, 0x3f, 255, 255, 0x21, 50, 0x91, 3, 0x21, 1],
        &[0, 6, 1, 12, 0x0c, 0, 0, 0, 1, 0x19, 85],
        &[0x3c, 1, 0, 1, 15],
        &[0x20, 1, 12],
        &[0x20, 1, 15, 0],
        &[0x30, 1, 15],
        &[0x34, 1, 12],
        &[0x40, 7, 0, 0],
        &[0x40, 7, 0, 128],
        &[0x40, 7, 0, 1, 0],
        &[0x50, 1, 12, 0x91, 2],
        &[0x50, 1, 12, 0x21, 2, 0x91, 31],
        &[0x60, 1, 1, 0],
        &[0x72, 1, 1],
        &[0, 0x80, 1, 12, 0x0c, 0, 0, 0, 1, 0x19, 85],
        &[0, 4, 1, 12, 0x0c, 0, 0, 0, 1, 0x19, 85, 0x49, 1],
        &[0, 4, 1, 12, 0x0c, 0, 0, 0, 1, 0x19, 85, 0x29, 0, 0x29, 1],
        &[0x30, 1, 12, 0x0c, 0, 0, 0, 1, 0x19, 85],
        &[
            0x30, 1, 12, 0x0c, 0, 0, 0, 1, 0x19, 85, 0x3e, 0, 0x3f, 0x49, 1,
        ],
        &[0x30, 1, 12, 0x0c, 0, 0, 0, 1, 0x19, 85, 0x39, 1],
    ] {
        rejected(apdu);
    }
    for malformed in [
        &[0x12][..],
        &[0x20],
        &[0x43, 1, 2, 3],
        &[0x55, 7, 0, 0, 0, 0, 0, 0, 0],
        &[0x70],
        &[0x81, 3],
        &[0x82, 8, 0],
        &[0xc3, 1, 2, 3],
        &[0x65, 255, 255, 255, 255, 255],
        &[0xfe, 255],
        &[0x5e, 0x4f],
    ] {
        rejected(&read_value(malformed));
    }
}

#[test]
fn privacy_applies_to_values_depth_tags_and_opaque_services() {
    let private = b"Zone-4";
    for header in [&[0x75, 7, 0][..], &[0x65, 6], &[0x9d, 6], &[0xe5, 6]] {
        let tagged = [header, &private[..]].concat();
        let b = unit(&read_value(&tagged));
        let frame = Protocol::BacnetIp.decode(&b).unwrap();
        let report = depth(&b, &Limits::default()).unwrap();
        assert!(frame.issues.contains(&"property_value_semantics_opaque"));
        assert_eq!(report.notes[0].status, Status::Unsupported);
        for encoded in [frame.json().encode(), report.encode().unwrap()] {
            assert!(!encoded.contains("Zone-4"));
            assert!(!encoded.contains("5a6f6e652d34"));
            assert!(encoded.contains("redacted"));
        }
    }
    // An unknown service's body is not required to be a BACnet tag list.
    let b = unit(&[0x10, 0xfe, 0xff, 0xff, 0xff]);
    let report = depth(&b, &Limits::default()).unwrap();
    assert_eq!(report.notes[0].status, Status::Unsupported);
    assert!(!report.fields.iter().any(|f| f.name == "service_tags"));
    let frame = Protocol::BacnetIp.decode(&b).unwrap();
    assert_eq!(frame.support, "metadata-only");
    assert!(frame
        .issues
        .contains(&"bacnet_service_and_object_semantics_opaque"));
}

#[test]
fn routed_segment_is_never_a_standalone_property() {
    let mut b = vec![
        0x81, 4, 0, 0, 192, 0, 2, 3, 0xba, 0xc0, 1, 0x28, 0, 2, 1, 0x15, 0, 1, 1, 1, 255, 0x3c, 42,
        0, 3, 12, 0x0c, 2,
    ];
    let n = b.len() as u16;
    b[2..4].copy_from_slice(&n.to_be_bytes());
    let frame = Protocol::BacnetIp.decode(&b).unwrap();
    assert_eq!(frame.support, "metadata-only");
    let report = depth(&b, &Limits::default()).unwrap();
    assert_eq!(report.notes[0].status, Status::Incomplete);
    assert_eq!(report.notes[0].range, 26..28);
    assert!(!report.fields.iter().any(|f| f.name == "object_instance"));
    let id = frame.fields.iter().find(|f| f.name == "invoke_id").unwrap();
    assert_eq!(&b[id.start..id.end], &[42]);
    let service = frame
        .fields
        .iter()
        .find(|f| f.name == "service_choice")
        .unwrap();
    assert_eq!(&b[service.start..service.end], &[12]);
}

fn fixed_bound(b: &[u8], reason: &str) {
    let framing = Protocol::BacnetIp.decode(b).unwrap_err();
    assert_eq!(framing.field, reason);
    assert_eq!(framing.code, ErrorCode::ProtocolFraming);
    let report = depth(b, &Limits::default()).unwrap_err();
    assert_eq!(report.field, reason);
    assert_eq!(report.code, ErrorCode::LimitExceeded);
}

#[test]
fn exact_tag_list_and_report_budgets_fail_explicitly() {
    let b = unit(&read_value(&[0x21, 4]));
    depth(
        &b,
        &Limits {
            elements: 5,
            depth: 2,
            ..Limits::default()
        },
    )
    .unwrap();
    for limits in [
        Limits {
            depth: 1,
            ..Limits::default()
        },
        Limits {
            elements: 4,
            ..Limits::default()
        },
        Limits {
            fields: 2,
            ..Limits::default()
        },
        Limits {
            work: 2,
            ..Limits::default()
        },
        Limits {
            input_bytes: b.len() - 1,
            ..Limits::default()
        },
        Limits {
            output_bytes: 2,
            ..Limits::default()
        },
    ] {
        assert_eq!(
            depth(&b, &limits).unwrap_err().code,
            ErrorCode::LimitExceeded
        );
    }
    for (good, bad, reason) in [
        (vec![0; 255], vec![0; 256], "bacnet_value_tags"),
        (
            [vec![0x1e; 15], vec![0], vec![0x1f; 15]].concat(),
            [vec![0x1e; 16], vec![0], vec![0x1f; 16]].concat(),
            "bacnet_value_depth",
        ),
    ] {
        fields(&read_value(&good));
        fixed_bound(&unit(&read_value(&bad)), reason);
    }
    fixed_bound(&unit(&read_value(&[0; 1021])), "bacnet_tags");
}

#[test]
fn multiple_access_limits_are_per_message_and_do_not_drop_the_tail() {
    let request = |groups: usize, entries: usize| {
        let mut apdu = vec![0, 4, 7, 14];
        for _ in 0..groups {
            apdu.extend([0x0c, 0, 0, 0, 1, 0x1e]);
            apdu.extend([9, 85].repeat(entries));
            apdu.push(0x1f);
        }
        unit(&apdu)
    };
    for (groups, entries) in [(64, 1), (2, 128)] {
        let b = request(groups, entries);
        Protocol::BacnetIp.decode(&b).unwrap();
        depth(&b, &Limits::default()).unwrap();
    }
    for (groups, entries, reason) in [
        (65, 1, "bacnet_access_objects"),
        (2, 129, "bacnet_access_properties"),
    ] {
        fixed_bound(&request(groups, entries), reason);
    }
}

#[test]
fn offline_capture_reaches_product_and_depth_events_with_the_same_spans() {
    let dir = scratch!("bacnet-fields");
    let source = dir.join("example.pcap");
    let workspace = dir.join("depth");
    let b = unit(&read_value(&[0x44, 0x42, 0x39, 0x99, 0x9a]));
    let src = [192, 0, 2, 1];
    let dst = [192, 0, 2, 2];
    let udp = Udp::new(47808, 49152).datagram_ipv4(src, dst, &b);
    let ip = Ipv4::new(src, dst, 17).packet(&udp);
    let frame = Ethernet::new(ETHERTYPE_IPV4).frame(&ip);
    let capture = tiny_capture::capture(&[frame]);
    assert!(capture.len() < 256);
    std::fs::write(&source, &capture).unwrap();
    let input = source.to_str().unwrap();
    let limits = ["--max-source-bytes", "256", "--max-output-bytes", "262144"];
    let product = cli::run(
        env!("CARGO_BIN_EXE_pcap-product"),
        [
            "analyze",
            input,
            "--profile",
            "ics-core",
            "--max-packets",
            "1",
        ]
        .into_iter()
        .chain(limits),
    );
    product.expect_success();
    let run = cli::run(
        env!("CARGO_BIN_EXE_pcap-depth"),
        [
            "analyze",
            input,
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
    run.expect_success();
    let depth = std::fs::read(workspace.join("events.ndjson")).unwrap();
    for (events, is_depth) in [(&product.stdout[..], false), (&depth[..], true)] {
        let rows = json::lines(events);
        let message = rows
            .iter()
            .find(|row| {
                row.at("event.protocol").as_str() == Some("bacnet_ip")
                    && row.str_at("event.kind") == "protocol.message"
            })
            .unwrap();
        assert_eq!(
            message.str_at("event.data.fields.property_value.value"),
            "46.4"
        );
        assert_eq!(message.dec_at("event.evidence.spans[0].packet_start"), 42);
        assert_eq!(message.dec_at("event.evidence.spans[0].frame"), 1);
        assert_eq!(
            message.str_at("event.evidence.reconstructed_sha256"),
            sha256::hex(&sha256::digest(&b))
        );
        if is_depth {
            let field = message
                .array_at("event.data.depth_observation.fields")
                .iter()
                .find(|field| field.str_at("name") == "property_value")
                .unwrap();
            assert_eq!(
                field.at("value"),
                message.at("event.data.fields.property_value")
            );
            assert_eq!(field.dec_at("start"), 17);
            assert_eq!(field.dec_at("end"), 22);
        }
    }
}

#[test]
fn status_flags_require_the_property_and_four_bits() {
    let mut response = read_value(&[0x82, 4, 0xa0]);
    assert_eq!(
        fields(&response).str_at("property_value.type"),
        "bit-string"
    );
    response[9] = 111;
    let f = fields(&response);
    assert_eq!(f.str_at("property_value.type"), "status-flags");
    assert!(f.bool_at("property_value.value.in_alarm"));
    assert!(!f.bool_at("property_value.value.fault"));
    assert!(f.bool_at("property_value.value.overridden"));
    assert!(!f.bool_at("property_value.value.out_of_service"));
    response[12] = 3;
    assert_eq!(
        fields(&response).str_at("property_value.type"),
        "bit-string"
    );
}

#[test]
fn complete_envelope_never_borrows_missing_tag_bytes_from_following_datagrams() {
    let mut b = unit(&read_value(&[0x65, 255, 0, 0, 0, 9, 0]));
    let reason = Protocol::BacnetIp.decode(&b).unwrap_err();
    assert_eq!(reason.code, ErrorCode::ProtocolFraming);
    assert_eq!(depth(&b, &Limits::default()).unwrap_err().code, reason.code);
    b.extend(unit(&[0x10, 8]));
    assert_eq!(
        Protocol::BacnetIp.decode(&b).unwrap_err().field,
        reason.field
    );
}

#[test]
fn extended_context_delimiters_preserve_wire_order_and_hide_contents() {
    let apdu = read_value(&[0xfe, 16, 0x09, 7, 0xff, 16]);
    let f = fields(&apdu);
    let trace = f.array_at("property_value_tags");
    assert_eq!(trace.len(), 3);
    assert!(trace[0].bool_at("opening"));
    assert_eq!(trace[0].u64_at("tag"), 16);
    assert_eq!(trace[0].dec_at("end"), 19);
    assert_eq!(trace[1].dec_at("value_start"), 20);
    assert_eq!(trace[2].dec_at("start"), 21);
    assert!(trace[2].bool_at("closing"));
    assert_eq!(f.str_at("property_value.type"), "context");
    let f = fields(&read_value(&[]));
    assert_eq!(f.str_at("property_value.type"), "sequence");
    assert!(!f.has("property_value.value"));
}
