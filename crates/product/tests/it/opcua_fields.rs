//! Literal OPC UA Binary examples consumed through the registry, the bounded
//! depth reader and the continuation reader. No endpoint or policy inference.
use pcap_evidence_core::{
    provenance::{EvidenceBytes, PacketId},
    ErrorCode, Result,
};
use pcap_evidence_product::{
    deep::{self, continuation::Parser, Context, Limits, Report, Status},
    protocols::Protocol::OpcUa,
};
use pcap_evidence_protocols::opcua;
use pcap_evidence_testkit::{
    cli,
    hex::decode as hex,
    json::{self, Value},
    scratch, sha256, tiny_capture,
};

const NONE: &[u8] = b"http://opcfoundation.org/UA/SecurityPolicy#None";
const URL: &[u8] = b"opc.tcp://example.invalid/West";
const REASON: &[u8] = b"West unavailable";
const OPTIONS: &str = "00000000 00800000 00000100 00002000 03000000";

fn chunk(prefix: &[u8; 4], body: &[u8]) -> Vec<u8> {
    let mut b = prefix.to_vec();
    b.extend(u32::try_from(body.len() + 8).unwrap().to_le_bytes());
    b.extend(body);
    b
}

fn string(b: &[u8]) -> Vec<u8> {
    let mut out = i32::try_from(b.len()).unwrap().to_le_bytes().to_vec();
    out.extend(b);
    out
}

fn hello(url: &[u8]) -> Vec<u8> {
    chunk(b"HELF", &[hex(OPTIONS), string(url)].concat())
}

fn evidence(b: &[u8], frame: u64) -> EvidenceBytes {
    EvidenceBytes::from_packet(
        b,
        PacketId {
            capture: [5; 32],
            frame,
            record_offset: frame * 256,
        },
        54,
    )
}

fn depth(b: &[u8], plain: bool, limits: &Limits) -> Result<Report> {
    deep::decode(
        "opcua_tcp",
        &evidence(b, 1),
        &Context {
            ua_security_none: plain,
            ..Context::default()
        },
        limits,
    )
}

fn field(report: &Report, name: &str) -> Value {
    let f = report.fields.iter().find(|f| f.name == name).unwrap();
    json::document(f.value.encode())
}

fn both(b: &[u8]) -> (Value, Report) {
    let d = OpcUa.decode(b).unwrap();
    let r = depth(b, false, &Limits::default()).unwrap();
    let json = json::document(d.json().encode());
    let f = json.at("fields");
    assert!(!json.bool_at("endpoint_behavior_established"));
    assert!(!json.bool_at("payload_semantics_complete"));
    assert_eq!(d.consumed, b.len());
    assert_eq!(f.dec_at("message_size"), b.len() as u64);
    assert_eq!(f.dec_at("chunk_type"), u64::from(b[3]));
    assert_eq!(d.fields.len(), r.fields.len());
    for value in &r.fields {
        let wire = d.fields.iter().find(|v| v.name == value.name).unwrap();
        assert_eq!(wire.start..wire.end, value.range);
        if value.name == "message_type" {
            assert_eq!(f.str_at(&value.name).as_bytes(), &b[..3]);
        } else if value.name.ends_with("_present") {
            assert_eq!(f.str_at(&value.name), value.value.encode());
        } else {
            assert_eq!(value.value, wire.value);
        }
    }
    for encoded in [d.json().encode(), r.encode().unwrap()] {
        for private in [
            "West",
            "57657374",
            "example.invalid",
            "decafbad",
            "deadbeef",
            "SecurityPolicy#",
        ] {
            assert!(
                !encoded.contains(private),
                "raw text or byte string in report"
            );
        }
    }
    (f.clone(), r)
}

fn malformed(b: &[u8]) {
    assert_eq!(
        OpcUa.decode(b).unwrap_err().code,
        ErrorCode::ProtocolFraming,
        "{b:02x?}"
    );
    assert_eq!(
        depth(b, false, &Limits::default()).unwrap_err().code,
        ErrorCode::ProtocolFraming
    );
}

#[test]
fn hello_and_ack_preserve_little_endian_limits_and_distinguish_null_from_empty() {
    for b in [hello(URL), chunk(b"ACKF", &hex(OPTIONS))] {
        let (f, r) = both(&b);
        assert_eq!(f.dec_at("protocol_version"), 0);
        assert_eq!(f.dec_at("receive_buffer"), 32768);
        assert_eq!(f.dec_at("send_buffer"), 65536);
        assert_eq!(f.dec_at("max_message"), 2097152);
        assert_eq!(f.dec_at("max_chunks"), 3);
        assert!(r.notes.is_empty());
        if f.str_at("message_type") == "HEL" {
            assert_eq!(f.str_at("endpoint_url_sha256"), sha256::hex(URL));
            assert_eq!(f.dec_at("endpoint_url_length"), URL.len() as u64);
            let hash = r
                .fields
                .iter()
                .find(|f| f.name == "endpoint_url_sha256")
                .unwrap();
            assert_eq!(hash.range, 32..b.len());
        } else {
            assert!(!f.has("endpoint_url_length"));
        }
    }
    let (empty, _) = both(&hello(&[]));
    assert_eq!(empty.dec_at("endpoint_url_length"), 0);
    assert_eq!(empty.str_at("endpoint_url_sha256"), sha256::hex(&[]));
    let (null, _) = both(&chunk(b"HELF", &[hex(OPTIONS), vec![255; 4]].concat()));
    assert_eq!(null.str_at("endpoint_url_length"), "-1");
    assert!(!null.has("endpoint_url_sha256"));
}

#[test]
fn reverse_hello_and_error_report_opaque_text_and_known_or_unknown_status() {
    let uri = b"urn:example.invalid:West";
    let (reverse, r) = both(&chunk(b"RHEF", &[string(uri), string(URL)].concat()));
    assert!(r.notes.is_empty());
    assert_eq!(reverse.str_at("server_uri_sha256"), sha256::hex(uri));
    assert_eq!(reverse.str_at("endpoint_url_sha256"), sha256::hex(URL));
    let (err, _) = both(&chunk(b"ERRF", &[hex("00008380"), string(REASON)].concat()));
    assert_eq!(err.dec_at("status"), 0x80830000);
    assert_eq!(err.str_at("status_severity"), "Bad");
    assert_eq!(err.str_at("status_name"), "BadTcpEndpointUrlInvalid");
    assert_eq!(err.str_at("reason_sha256"), sha256::hex(REASON));
    for (bits, name) in [(0, "Good"), (1, "Uncertain"), (2, "Bad"), (3, "Reserved")] {
        let mut b = hex("00001200 ffffffff");
        b[3] = bits << 6;
        let (unknown, _) = both(&chunk(b"ERRF", &b));
        assert_eq!(unknown.str_at("status_severity"), name);
        assert!(!unknown.has("status_name"));
        assert!(!unknown.has("reason_sha256"));
    }
}

#[test]
fn declared_transport_extent_is_authoritative_even_when_the_next_message_is_available() {
    let next = chunk(b"ACKF", &hex(OPTIONS));
    let first = hello(URL);
    let joined = [&first[..], &next].concat();
    assert_eq!(OpcUa.decode(&joined).unwrap().consumed, first.len());
    assert!(depth(&joined, false, &Limits::default()).is_err());
    for end in 0..first.len() {
        assert!(OpcUa.decode(&first[..end]).is_err());
        if end >= 8 {
            let short = chunk(b"HELF", &first[8..end]);
            malformed(&short);
            assert_eq!(
                OpcUa
                    .decode(&[short, next.clone()].concat())
                    .unwrap_err()
                    .code,
                ErrorCode::ProtocolFraming
            );
        }
    }
    for b in [
        chunk(b"ACKF", &[hex(OPTIONS), vec![0]].concat()),
        chunk(b"ACKC", &hex(OPTIONS)),
        chunk(b"HELF", &[hex(OPTIONS), hex("ffffffff 00")].concat()),
        chunk(b"ERRF", &hex("00008380 feffffff")),
        chunk(b"ERRF", &hex("00008380 ffffffff 00")),
        chunk(b"RHEF", &hex("00000000")),
        chunk(b"RHEF", &hex("00000000 00000000 00")),
        chunk(b"MSGB", &[0; 16]),
        chunk(b"CLOA", &[0; 16]),
        chunk(b"OPNC", &[0; 16]),
        chunk(b"MSGF", &[0; 7]),
        chunk(b"OPNF", &[0; 15]),
        hello(&[0xf0, 0x80, 0x80, 0x80]),
    ] {
        malformed(&b);
    }
}

#[test]
fn opaque_chunks_still_need_space_for_the_sequence_header() {
    for prefix in [b"MSGF", b"MSGC", b"MSGA", b"CLOF", b"OPNF"] {
        // Channel and token, or channel and three empty asymmetric fields.
        let header = if prefix == b"OPNF" { 16 } else { 8 };
        let body = [0; 24];
        for remaining in 0..8 {
            malformed(&chunk(prefix, &body[..header + remaining]));
        }
        let (_, r) = both(&chunk(prefix, &body[..header + 8]));
        protected(&r);
    }
}

#[test]
fn string_and_report_bounds_are_checked_before_observation() {
    both(&hello(&[b'x'; 4095]));
    malformed(&hello(&[b'x'; 4096]));
    both(&chunk(
        b"ERRF",
        &[vec![0; 4], string(&[b'x'; 4096])].concat(),
    ));
    malformed(&chunk(
        b"ERRF",
        &[vec![0; 4], string(&[b'x'; 4097])].concat(),
    ));
    let b = hello(URL);
    for l in [
        Limits {
            input_bytes: b.len() - 1,
            ..Limits::default()
        },
        Limits {
            fields: 4,
            ..Limits::default()
        },
        Limits {
            work: 40,
            ..Limits::default()
        },
        Limits {
            output_bytes: 48,
            ..Limits::default()
        },
    ] {
        assert_eq!(
            depth(&b, false, &l).unwrap_err().code,
            ErrorCode::LimitExceeded
        );
    }
}

fn request(id: u16, body: &str) -> Vec<u8> {
    // Namespace-zero FourByte encoding, null token, timestamp 0, handle
    // 17, no diagnostics or audit entry, 1000 ms timeout, null ExtensionObject.
    let mut bytes = vec![1, 0];
    bytes.extend(id.to_le_bytes());
    bytes.extend(hex(
        "0000 0000000000000000 11000000 00000000 ffffffff e8030000 000000",
    ));
    bytes.extend(hex(body));
    bytes
}

fn response(id: u16, body: &str) -> Vec<u8> {
    let mut bytes = vec![1, 0];
    bytes.extend(id.to_le_bytes());
    bytes.extend(hex("0000000000000000 11000000 00000000 00 00000000 000000"));
    bytes.extend(hex(body));
    bytes
}

fn message(flag: u8, seq: u8, body: &[u8]) -> Vec<u8> {
    let mut b = hex("78563412 21436587 00000000 07000000");
    b[8] = seq;
    b.extend(body);
    chunk(&[b'M', b'S', b'G', flag], &b)
}

fn open(uri: &[u8], cert: &[u8], thumb: &[u8]) -> Vec<u8> {
    let body = [
        hex("78563412"),
        string(uri),
        string(cert),
        string(thumb),
        hex("01000000 07000000"),
        request(446, "00000000 01000000 01000000 ffffffff 60ea0000"),
    ]
    .concat();
    chunk(b"OPNF", &body)
}

fn protected(r: &Report) {
    assert!(r.fields.iter().all(|f| !matches!(
        f.name.as_str(),
        "sequence_number" | "request_id" | "service"
    )));
    assert_eq!(r.notes.len(), 1);
    assert_eq!(r.notes[0].status, Status::Unsupported);
    assert_eq!(
        r.notes[0].code,
        "secure_payload_requires_explicit_crypto_context"
    );
}

#[test]
fn policy_none_needs_an_explicit_context_and_consistent_asymmetric_header() {
    let b = open(NONE, &[], &[]);
    let (f, r) = both(&b);
    protected(&r);
    assert_eq!(f.str_at("security_policy"), "none");
    assert_eq!(f.str_at("sender_certificate_present"), "false");
    assert_eq!(f.str_at("receiver_thumbprint_present"), "false");
    let r = depth(&b, true, &Limits::default()).unwrap();
    assert_eq!(field(&r, "sequence_number"), "1");
    assert_eq!(field(&r, "request_id"), "7");
    let service = field(&r, "service");
    assert!(service.any_member("value", "OpenSecureChannelRequest"));
    assert!(service.any_member("code", "service_body_outside_read_write_subset"));
    for b in [
        open(&[], &[], &[]),
        open(b"urn:West", &[], &[]),
        open(NONE, &hex("decafbad"), &[]),
        open(NONE, &[], &[0x91; 20]),
        open(&[b'x'; 255], &hex("deadbeef"), &[0x91; 20]),
    ] {
        let (_, r) = both(&b);
        protected(&r);
        protected(&depth(&b, true, &Limits::default()).unwrap());
    }
    for b in [
        open(&[b'x'; 256], &[], &[]),
        open(NONE, &[], &[1; 19]),
        open(NONE, &[], &[1; 21]),
    ] {
        malformed(&b);
    }
}

fn service(body: &[u8]) -> Report {
    let b = message(b'F', 1, body);
    let (f, r) = both(&b);
    protected(&r);
    assert_eq!(f.dec_at("channel_id"), 0x12345678);
    assert_eq!(f.dec_at("token_id"), 0x87654321);
    assert_eq!(r.notes[0].range, 16..b.len());
    let r = depth(&b, true, &Limits::default()).unwrap();
    let observed = field(&r, "service");
    let slice = evidence(&b, 1).slice(24..b.len()).unwrap();
    let report = opcua::depth::service(&slice, &Limits::default()).unwrap();
    assert_eq!(observed, json::document(report.encode().unwrap()));
    report
}

#[test]
fn bounded_read_and_write_retain_timing_attributes_type_bits_and_effect_limit() {
    let b = request(
        631,
        "0000000000405940 02000000 01000000 0102 3412 0d000000 ffffffff 0000 ffffffff",
    );
    let r = service(&b);
    assert!(r.notes.is_empty());
    assert_eq!(field(&r, "service_name"), "ReadRequest");
    assert_eq!(field(&r, "is_response").as_bool(), Some(false));
    assert_eq!(field(&r, "read_options").str_at("max_age_ms"), "101");
    assert_eq!(
        field(&r, "read_options").str_at("timestamps_to_return_name"),
        "Both"
    );
    let v = field(&r, "read[0]");
    assert_eq!(v.u64_at("node.namespace_index"), 2);
    assert_eq!(v.u64_at("node.identifier"), 0x1234);
    assert_eq!(v.str_at("attribute_name"), "Value");
    assert_eq!(v.u64_at("attribute"), 13);
    let b = request(673, "01000000 0102 3412 0d000000 ffffffff 01 06 d6ffffff");
    let r = service(&b);
    let v = field(&r, "write[0]");
    assert_eq!(v.u64_at("value.value.type"), 6);
    assert_eq!(v.str_at("value.value.value"), "-42");
    assert!(!v.bool_at("physical_effect_verified"));
    assert_eq!(field(&r, "service_name"), "WriteRequest");
}

#[test]
fn service_result_and_per_operation_status_are_independent() {
    let r = service(&response(676, "02000000 00000000 00003b80 ffffffff"));
    assert_eq!(
        field(&r, "service_header").str_at("service_result_name"),
        "Good"
    );
    assert_eq!(field(&r, "result[0].status_severity"), "Good");
    assert_eq!(field(&r, "result[1].status"), "2151350272");
    assert_eq!(field(&r, "result[1].status_name"), "BadNotWritable");
    let r = service(&response(
        634,
        "02000000 01 0a 0000bc41 02 80043480 00000000",
    ));
    assert_eq!(
        field(&r, "result[0]").str_at("value.value.float32_bits_le"),
        "0000bc41"
    );
    assert_eq!(
        field(&r, "result[1]").str_at("status_name"),
        "BadNodeIdUnknown"
    );
    assert_eq!(field(&r, "result[1]").u64_at("status"), 0x80340480);
    let mut fault = response(397, "");
    fault[16..20].copy_from_slice(&0x801f0000_u32.to_le_bytes());
    let report = service(&fault);
    assert!(report.notes.is_empty());
    assert_eq!(field(&report, "service_name"), "ServiceFault");
    assert_eq!(
        field(&report, "service_header").str_at("service_result_name"),
        "BadUserAccessDenied"
    );
}

fn browse_request() -> Vec<u8> {
    request(
        527,
        "0000 0000000000000000 00000000 40000000 01000000
        0055 02000000 0023 01 03000000 3f000000",
    )
}

fn browse_response() -> Vec<u8> {
    // 2 results. First has an opaque continuation point and one forward
    // reference to ns=2;i=4660. Second carries an error, no references.
    response(
        530,
        "02000000
        00000000 04000000 deadbeef 01000000
        0023 01 0102 3412 0200 04000000 57657374
        03 02000000 656e 04000000 57657374 02000000 003f
        00003480 ffffffff ffffffff
        00000000",
    )
}

#[test]
fn browse_preserves_result_ownership_order_and_redaction() {
    let r = service(&browse_request());
    assert_eq!(field(&r, "requested_max_references_per_node"), "64");
    let desc = field(&r, "browse[0]");
    assert_eq!(desc.u64_at("node.identifier"), 85);
    assert_eq!(desc.str_at("direction_name"), "Both");
    assert_eq!(desc.u64_at("reference_type.identifier"), 35);
    assert!(desc.bool_at("include_subtypes"));
    assert_eq!(desc.u64_at("result_mask"), 63);
    let b = browse_response();
    let r = service(&b);
    let encoded = r.encode().unwrap();
    for secret in [
        "West",
        "57657374",
        "deadbeef",
        &sha256::hex(&hex("deadbeef")),
    ] {
        assert!(!encoded.contains(secret));
    }
    assert_eq!(field(&r, "service_name"), "BrowseResponse");
    assert_eq!(field(&r, "results_count"), "2");
    let first = field(&r, "result[0]");
    assert!(first.bool_at("continuation_point_present"));
    assert_eq!(first.dec_at("references_count"), 1);
    let reference = field(&r, "result[0].reference[0]");
    assert_eq!(reference.u64_at("node.identifier"), 4660);
    assert_eq!(reference.u64_at("node.namespace_index"), 2);
    assert_eq!(reference.u64_at("type_definition.identifier"), 63);
    assert_eq!(
        reference.str_at("browse_name.name.sha256"),
        sha256::hex(b"West")
    );
    assert_eq!(
        reference.str_at("display_name.text.sha256"),
        sha256::hex(b"West")
    );
    let second = field(&r, "result[1]");
    assert_eq!(second.str_at("status_name"), "BadNodeIdUnknown");
    assert_eq!(second.str_at("references_count"), "-1");
    assert!(!second.bool_at("continuation_point_present"));
    let reference = r
        .fields
        .iter()
        .find(|f| f.name == "result[0].reference[0]")
        .unwrap();
    assert_eq!(reference.range, 48..b.len() - 16);
    assert_eq!(
        &b[reference.range.start..reference.range.start + 3],
        &[0, 35, 1]
    );
}

#[test]
fn service_limits_and_uninterpreted_tails_have_distinct_dispositions() {
    let mut b = browse_response();
    for end in 0..b.len() {
        assert!(
            opcua::depth::service(&evidence(&b[..end], 1), &Limits::default()).is_err(),
            "prefix {end}"
        );
    }
    let limited = Limits {
        elements: 4,
        ..Limits::default()
    };
    assert_eq!(
        opcua::depth::service(&evidence(&b, 1), &limited)
            .unwrap_err()
            .code,
        ErrorCode::LimitExceeded
    );
    b.push(0);
    let r = service(&b);
    assert_eq!(r.notes[0].code, "service_tail_uninterpreted");
    assert_eq!(r.notes[0].range, b.len() - 1..b.len());
    b[44..48].copy_from_slice(&(-2_i32).to_le_bytes());
    assert_eq!(
        opcua::depth::service(&evidence(&b, 1), &Limits::default())
            .unwrap_err()
            .code,
        ErrorCode::ProtocolFraming
    );
    let mut vendor = browse_request();
    vendor[1] = 6;
    assert_eq!(service(&vendor).notes[0].code, "vendor_service_encoding");
    assert_eq!(
        service(&hex("0100 ffff aa")).notes[0].code,
        "service_schema_not_implemented"
    );
}

#[test]
fn chunked_browse_keeps_the_two_source_spans_and_needs_a_plaintext_context() {
    let b = browse_request();
    let messages = [message(b'C', 1, &b[..2]), message(b'F', 2, &b[2..])];
    for none in [false, true] {
        let mut parser = Parser::new(
            "opcua_tcp",
            Limits::default(),
            Context {
                ua_security_none: none,
                ..Context::default()
            },
        )
        .unwrap();
        let mut out = Vec::new();
        let mut at = 0;
        for (i, msg) in messages.iter().enumerate() {
            parser
                .feed(at, &evidence(msg, i as u64 + 1), &mut |c| {
                    out.push(c);
                    Ok(())
                })
                .unwrap();
            at += msg.len() as i64;
        }
        if none {
            assert_eq!(out.len(), 1);
            let r = &out[0].report;
            assert_eq!(r.evidence.data(), b);
            assert_eq!(r.evidence.spans().len(), 2);
            assert_eq!(field(r, "service_name"), "BrowseRequest");
        } else {
            assert_eq!(out.len(), 2);
            for c in out {
                protected(&c.report);
            }
        }
    }
}

#[test]
fn ordinary_capture_paths_preserve_split_hello_and_never_assume_plaintext() {
    let first = hello(URL);
    let next = message(b'F', 1, &browse_request());
    let split = 34;
    let bytes = tiny_capture::capture(&[
        tiny_capture::tcp(false, 100, 0, 0x02, &[]),
        tiny_capture::tcp(false, 101, 0, 0x18, &first[..split]),
        tiny_capture::tcp(false, 135, 0, 0x18, &[&first[split..], &next].concat()),
    ]);
    let root = scratch!("opcua-split");
    let file = root.join("plain-header.pcap");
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
            "ics-full",
            "--max-packets",
            "3",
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
    for (is_depth, output) in [(false, &product.stdout[..]), (true, &events[..])] {
        let rendered = String::from_utf8_lossy(output);
        for raw in [
            "example.invalid",
            "West",
            "BrowseRequest",
            "sequence_number",
        ] {
            assert!(!rendered.contains(raw), "unexpected {raw}");
        }
        let messages: Vec<_> = json::lines(output)
            .into_iter()
            .filter(|row| {
                row.at("event.protocol").as_str() == Some("opcua_tcp")
                    && row.str_at("event.kind") == "protocol.message"
            })
            .collect();
        assert_eq!(messages.len(), 2);
        let a = messages[0].at("event");
        let b = messages[1].at("event");
        assert_eq!(
            a.str_at("data.fields.endpoint_url_sha256"),
            sha256::hex(URL)
        );
        assert_eq!(
            a.str_at("evidence.reconstructed_sha256"),
            sha256::hex(&first)
        );
        assert_eq!(a.dec_at("evidence.spans[0].frame"), 2);
        assert_eq!(a.dec_at("evidence.spans[1].frame"), 3);
        assert_eq!(b.dec_at("stream_range.start"), first.len() as u64);
        assert_eq!(
            b.dec_at("evidence.spans[0].packet_start"),
            (54 + first.len() - split) as u64
        );
        assert_eq!(
            b.str_at("evidence.reconstructed_sha256"),
            sha256::hex(&next)
        );
        assert_eq!(b.dec_at("data.fields.channel_id"), 0x12345678);
        assert!(!b.has("data.fields.request_id"));
        if is_depth {
            assert!(a
                .at("data.depth_observation")
                .any_member("value", sha256::hex(URL).as_str()));
            assert_eq!(
                b.str_at("data.depth_observation.notes[0].code"),
                "secure_payload_requires_explicit_crypto_context"
            );
        }
    }
}

#[test]
fn explicit_none_cannot_promote_a_browse_body_in_a_close_message() {
    let mut bytes = message(b'F', 1, &browse_request());
    bytes[..3].copy_from_slice(b"CLO");
    let report = depth(&bytes, true, &Limits::default()).unwrap();
    let nested = field(&report, "service");
    assert!(nested.any_member("code", "ua_service_message_type_mismatch"));
    assert!(!nested.any_member("value", "BrowseRequest"));
    assert!(!nested.any_member("name", "browse[0]"));
}

#[test]
fn invalid_limits_leave_the_chunk_available_for_retry() {
    let mut session = opcua::Session::default();
    let input = evidence(&hello(URL), 1);
    let bad = Limits {
        fields: 0,
        ..Limits::default()
    };
    let failed = session.observe_plaintext(1, 0, 0, &input, &bad);
    assert_eq!(failed.err().unwrap().field, "depth_configuration");
    let retried = session
        .observe_plaintext(1, 0, 0, &input, &Limits::default())
        .unwrap();
    assert!(retried.notes.is_empty());
    assert_eq!(
        retried.json(),
        depth(input.data(), true, &Limits::default())
            .unwrap()
            .json()
    );
}
