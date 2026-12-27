use super::*;
use pcap_evidence_index::{
    chain::{declaration::Declaration, Chain},
    IndexConfig,
};
use pcap_evidence_testkit::{
    capture::Pcap,
    json::{self, Value},
    packet::{Ethernet, Ipv4, Tcp, Udp, ETHERTYPE_IPV4},
    scratch::Scratch,
};
use std::fs;

fn limits() -> Limits {
    Limits {
        max_document_bytes: 16 << 10,
        max_projection_bytes: 64 << 10,
        max_documents: 8,
        max_members: 2,
        max_source_bytes: 4096,
        ..Default::default()
    }
}

fn input() -> (Declaration, IndexConfig) {
    let mut declaration = Declaration::from_json(include_str!(
        "../../../index/tests/fixtures/schema_samples/capture-chain.json"
    ))
    .unwrap();
    declaration.members[1].expected_sha256 = None;
    declaration.members[1].mappings[0].logical = 7;
    let mut cfg = IndexConfig::new(declaration.members[0].object.clone());
    cfg.max_source_bytes = 4096;
    cfg.max_work_bytes = 2 << 20;
    cfg.sort_memory_bytes = 128 << 10;
    cfg.max_metadata_records = 16;
    cfg.max_sessions = 8;
    (declaration, cfg)
}

fn capture(start: u32) -> Vec<u8> {
    let (a, b) = ([10, 0, 0, 1], [10, 0, 0, 2]);
    let udp = Udp::new(100, 200).datagram_ipv4(a, b, b"abc");
    let ip = Ipv4::new(a, b, 17).packet(&udp);
    let frame = Ethernet::new(ETHERTYPE_IPV4).frame(&ip);
    Pcap::new(1)
        .nanosecond()
        .packet(start, 1, &frame)
        .packet(start, 999, &frame)
        .bytes()
}

#[test]
fn standalone_keeps_the_exact_row_and_verifies_the_receipt_and_limits() {
    let root = Scratch::new("search-single");
    let path = root.join("one.pcap");
    fs::write(&path, capture(1)).unwrap();
    let dir = pcap_evidence_index::build(&path, &root, &input().1)
        .unwrap()
        .directory;
    let limits = limits();
    let docs = build_single(&dir, &limits).unwrap();
    let row = fs::read_to_string(dir.join(SESSIONS)).unwrap();
    let text = docs.values().next().unwrap();
    assert_eq!(
        Receipt::parse(text).unwrap().raw("session").unwrap(),
        row.trim_end()
    );
    let summary = summarize(&docs, &limits).unwrap();
    assert_eq!(summary[0].members, vec![0]);
    assert_eq!(summary[0].frame_count, 2);
    assert_eq!(summary[0].payload_bytes, 6);
    for (window, expected) in [
        ((1_000_000_010, 1_000_000_010), 0),
        ((1_000_000_011, 1_000_000_010), 0),
        ((1_000_000_010, 1_000_000_011), 1),
    ] {
        let filter = SessionFilter {
            time: Some(window),
            ..Default::default()
        };
        assert_eq!(
            summarize_matching(&docs, &limits, &filter).unwrap().len(),
            expected
        );
    }
    assert!(!summary[0].open);
    let json = json::document(summary[0].json().encode());
    assert_eq!(json.str_at("end_reason"), "capture_end");
    assert_eq!(json.str_at("first_timestamp_ns"), "1000000001");
    assert!(json.at("tcp_closed").is_null());
    for tiny in [
        Limits {
            max_document_bytes: text.len() - 1,
            ..limits
        },
        Limits {
            max_projection_bytes: text.len() + 63,
            ..limits
        },
        Limits {
            max_documents: 0,
            ..limits
        },
    ] {
        assert!(build_single(&dir, &tiny).is_err());
        assert!(summarize(&docs, &tiny).is_err());
    }
    let mut wrong = docs;
    let value = wrong.values_mut().next().unwrap();
    *value = value.replace("\"open\":false", "\"open\":true");
    assert!(summarize(&wrong, &limits).is_err());
    fs::write(dir.join(SESSIONS), row.replace("1000000001", "1000000002")).unwrap();
    assert!(build_single(&dir, &limits).is_err());
}

#[test]
fn a_new_visible_set_can_replace_a_gap_or_clock_closure_with_a_clean_continuation() {
    let limits = limits();
    let mut previous = None;
    for second in [None, Some(1), Some(203)] {
        let root = Scratch::new("search-chain");
        let (declaration, config) = input();
        let chain = Chain::open(&root, declaration, config).unwrap();
        let source = root.join("one.pcap");
        fs::write(&source, capture(202)).unwrap();
        assert!(chain.prepare(1, &source).unwrap().commit().unwrap());
        let first = chain.resolve(1, 1).unwrap();
        let mut docs = build(&first.directory, first.entry, &limits).unwrap();
        if let Some(prior) = &previous {
            assert_eq!(&docs, prior);
        }
        previous = Some(docs.clone());
        let session = summarize(&docs, &limits).unwrap().pop().unwrap();
        assert!(session.open);
        let id = session.identity;
        let worker = if let Some(second) = second {
            let path = root.join("two.pcap");
            fs::write(&path, capture(second)).unwrap();
            chain.prepare(2, &path).unwrap()
        } else {
            chain.prepare_gap(2, 1, 1).unwrap()
        };
        assert!(worker.commit().unwrap());
        let last = chain.resolve(1, 2).unwrap();
        let load =
            |times: &MemberTimes| build_with_times(&last.directory, last.entry, &limits, times);
        let mut next = load(&MemberTimes::new()).unwrap();
        assert!(summarize(&next, &limits).is_err(), "missing birth");
        if second == Some(203) {
            let carried = json::document(next.values().next().unwrap());
            assert!(carried.at("member_first_timestamp_ns").is_null());
            assert_eq!(carried.dec_at("frame_count"), 2);
            assert_eq!(carried.dec_at("session.packets.initiator"), 4);
            let times =
                MemberTimes::from([(id.clone(), (Some(203_000_000_001), Some(203_000_000_999)))]);
            let enriched = load(&times).unwrap();
            assert_eq!(enriched, load(&times).unwrap());
            assert_eq!(next.keys().next(), enriched.keys().next());
            let carried = json::document(enriched.values().next().unwrap());
            assert_eq!(
                carried.str_at("member_first_timestamp"),
                "1970-01-01T00:03:23.000000001Z"
            );
            assert_eq!(
                carried.str_at("first_timestamp"),
                "1970-01-01T00:03:22.000000001Z"
            );
            assert!(load(&MemberTimes::from([(id.clone(), (Some(0), Some(1)))])).is_err());
            next = enriched;
        }
        docs.extend(next);
        let sessions = summarize(&docs, &limits).unwrap();
        let old = sessions.iter().find(|s| s.identity == id).unwrap();
        if second == Some(203) {
            assert_eq!(sessions.len(), 1);
            assert_eq!(old.members, [1, 2]);
            assert!(old.open);
            assert_eq!(old.frame_count, 4);
            assert_eq!(old.payload_bytes, 12);
            assert_eq!(old.first_timestamp_ns, Some(202_000_000_001));
            assert_eq!(old.last_timestamp_ns, Some(203_000_000_999));
        } else {
            assert_eq!(old.members, [1]);
            assert!(!old.open);
            assert_eq!(old.frame_count, 2);
            assert_eq!(old.payload_bytes, 6);
            if second.is_none() {
                assert_eq!(sessions.len(), 1);
                assert_eq!(old.end_reason, "chain_gap");
            } else {
                assert_eq!(sessions.len(), 2);
                assert_eq!(old.end_reason, "chain_boundary");
                assert!(sessions.iter().any(|s| s.members == [2] && s.open));
            }
        }
    }
}

#[test]
fn a_silent_member_keeps_ledger_status_separate_from_tcp_close() {
    let limits = limits();
    let root = Scratch::new("search-silent");
    let (declaration, config) = input();
    let chain = Chain::open(&root, declaration, config).unwrap();
    let frame = |flags, sequence| {
        let (a, b) = ([10, 0, 0, 1], [10, 0, 0, 2]);
        let mut tcp = Tcp::new(100, 200);
        tcp.flags = flags;
        tcp.sequence = sequence;
        let ip = Ipv4::new(a, b, 6).packet(&tcp.segment_ipv4(a, b, b""));
        Ethernet::new(ETHERTYPE_IPV4).frame(&ip)
    };
    let tcp = Pcap::new(1)
        .packet(1, 0, &frame(0x02, 10))
        .packet(1, 1, &frame(0x04, 11))
        .bytes();
    let mut docs = Documents::new();
    for (member, bytes) in [(1, tcp), (2, capture(2))] {
        let path = root.write(&format!("input{member}.pcap"), bytes);
        assert!(chain.prepare(member, &path).unwrap().commit().unwrap());
        let source = chain.resolve(1, member).unwrap();
        docs.extend(build(&source.directory, source.entry, &limits).unwrap());
    }
    let sessions = summarize(&docs, &limits).unwrap();
    assert_eq!(sessions.len(), 2);
    let old = sessions.iter().find(|s| s.members == [1]).unwrap();
    assert!(old.open);
    assert_eq!(old.end_reason, "member_end");
    assert_eq!(old.tcp_closed, Some(true));
}

fn check_mapping(schema: &Value, mapping: &Value) {
    if let Some(choices) = schema.member("anyOf") {
        for choice in choices.as_array().unwrap() {
            if choice.str_at("type") != "null" {
                check_mapping(choice, mapping);
            }
        }
    } else if let Some(properties) = schema.member("properties") {
        for (name, schema) in properties.as_object().unwrap() {
            check_mapping(schema, mapping.at("properties").at(name));
        }
    } else if let Some(items) = schema.member("items") {
        check_mapping(items, mapping);
    } else {
        let kind = mapping.str_at("type");
        match schema.member("type").and_then(Value::as_str) {
            Some("integer") => assert!(matches!(kind, "integer" | "long")),
            Some("boolean") => assert_eq!(kind, "boolean"),
            _ => match schema.member("pattern").and_then(Value::as_str) {
                Some("^(0|[1-9][0-9]*)$" | "^[1-9][0-9]*$") => assert_eq!(kind, "unsigned_long"),
                Some("^(0|-?[1-9][0-9]*)$") => assert_eq!(kind, "long"),
                _ => assert!(matches!(kind, "keyword" | "ip")),
            },
        }
    }
}

#[test]
fn every_published_session_field_has_an_explicit_mapping() {
    let template = json::document(TEMPLATE);
    assert_eq!(template.u64_at("version"), 1);
    assert_eq!(template.str_at("template.mappings.dynamic"), "strict");
    let props = template.at("template.mappings.properties");
    for schema in [
        include_str!("../../../../docs/schemas/session-record.v1.schema.json"),
        include_str!("../../../../docs/schemas/session-segment.v1.schema.json"),
        include_str!("../../../../docs/schemas/session-closure.v1.schema.json"),
    ] {
        check_mapping(&json::document(schema), props.at("session"));
    }
    assert_eq!(props.str_at("frame_count.type"), "unsigned_long");
    for prefix in ["first", "last", "member_first", "member_last"] {
        assert_eq!(
            props.str_at(&format!("{prefix}_timestamp.type")),
            "date_nanos"
        );
    }
}
