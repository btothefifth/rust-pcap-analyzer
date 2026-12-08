use pcap_evidence_testkit::bgp::{
    as_path_segment, attribute, mrt, prefix, AS_PATH, AS_SEQUENCE, NEXT_HOP, ORIGIN,
};
use pcap_evidence_testkit::json::{self, Value};
use pcap_evidence_testkit::{cli, scratch};
use std::{fs, path::PathBuf};

fn mrt_record(seconds: u32, kind: u16, subtype: u16, body: &[u8]) -> Vec<u8> {
    mrt::record(seconds, kind, subtype, body)
}

fn mrt_fixture() -> Vec<u8> {
    let peer = mrt::peer_entry(mrt::PEER_AS4, [192, 0, 2, 2], &[203, 0, 113, 9], 65551);
    let table = mrt::peer_index_table([192, 0, 2, 1], b"v", &[peer]);
    let table = mrt_record(11, mrt::TABLE_DUMP_V2, mrt::PEER_INDEX_TABLE, &table);
    let attributes = [
        attribute(0x40, ORIGIN, &[0]),
        attribute(0x40, AS_PATH, &as_path_segment(AS_SEQUENCE, true, &[65551])),
        attribute(0x40, NEXT_HOP, &[192, 0, 2, 9]),
    ]
    .concat();
    let entry = mrt::rib_entry(0, 10, &attributes);
    let rib = mrt::rib(7, &prefix(24, &[203, 0, 113]), &[entry]);
    [
        table,
        mrt_record(12, mrt::TABLE_DUMP_V2, mrt::RIB_IPV4_UNICAST, &rib),
    ]
    .concat()
}

#[cfg(all(feature = "standard", feature = "binary"))]
use pcap_evidence_testkit::{
    bgp::{self, Open},
    capture::{Pcap, LINKTYPE_IPV4},
    hex,
    packet::{Ipv4, Tcp, PROTOCOL_TCP},
    sha256,
};

#[cfg(all(feature = "standard", feature = "binary"))]
fn bgp_message(kind: u8, body: &[u8]) -> Vec<u8> {
    bgp::message(kind, body)
}

#[cfg(all(feature = "standard", feature = "binary"))]
fn bgp_open(as16: u16, router_id: [u8; 4], capabilities: &[Vec<u8>]) -> Vec<u8> {
    Open::new(as16, router_id)
        .capabilities(&capabilities.concat())
        .message()
}

#[cfg(all(feature = "standard", feature = "binary"))]
fn bgp_update() -> Vec<u8> {
    let attributes = [
        attribute(0x40, ORIGIN, &[0]),
        attribute(
            0x40,
            AS_PATH,
            &as_path_segment(AS_SEQUENCE, true, &[70_000]),
        ),
        attribute(0x40, NEXT_HOP, &[192, 0, 2, 1]),
    ]
    .concat();
    bgp::update(&[], &attributes, &prefix(24, &[203, 0, 113]))
}

/// One direction of a TCP conversation: addresses and ports.
#[cfg(all(feature = "standard", feature = "binary"))]
struct Leg([u8; 4], [u8; 4], u16, u16);

#[cfg(all(feature = "standard", feature = "binary"))]
impl Leg {
    fn packet(
        &self,
        sequence: u32,
        acknowledgment: u32,
        flags: u8,
        identification: u16,
        payload: &[u8],
    ) -> Vec<u8> {
        let Self(source, destination, source_port, destination_port) = *self;
        let mut tcp = Tcp::new(source_port, destination_port);
        tcp.sequence = sequence;
        tcp.acknowledgment = acknowledgment;
        tcp.flags = flags;
        tcp.window = 65_535;
        let mut ip = Ipv4::new(source, destination, PROTOCOL_TCP);
        ip.identification = identification;
        ip.packet(&tcp.segment_ipv4(source, destination, payload))
    }
}

/// A raw-IPv4 capture with packet `n` at second `n + 1`.
#[cfg(all(feature = "standard", feature = "binary"))]
fn capture_one_per_second(packets: &[Vec<u8>]) -> Vec<u8> {
    Pcap::new(LINKTYPE_IPV4)
        .packets(packets, |index| (u32::try_from(index + 1).unwrap(), 0))
        .bytes()
}

/// Pins `output` under `tests/fixtures/schema_samples/`. Set
/// `UPDATE_SCHEMA_SAMPLES=1` to rewrite it after an intended output change.
#[cfg(all(feature = "standard", feature = "binary"))]
#[track_caller]
fn pin_sample(name: &str, output: &str) {
    let path = PathBuf::from(env!("CARGO_MANIFEST_DIR"))
        .join("tests/fixtures/schema_samples")
        .join(name);
    if std::env::var("UPDATE_SCHEMA_SAMPLES").as_deref() == Ok("1") {
        fs::create_dir_all(path.parent().unwrap()).unwrap();
        fs::write(&path, output).unwrap();
    }
    let pinned = fs::read_to_string(&path).unwrap_or_default();
    assert!(
        pinned == output,
        "{} differs from this output; rerun with UPDATE_SCHEMA_SAMPLES=1 if intended",
        path.display()
    );
}
/// A JSON integer or a decimal string holding one.
#[cfg(all(feature = "standard", feature = "binary"))]
#[track_caller]
fn int_at(value: &Value, path: &str) -> u64 {
    let found = value.at(path);
    // Every field read here is wide: a decimal string under the v2 rule.
    found
        .as_dec()
        .unwrap_or_else(|| panic!("{path} is not a decimal string: {found}"))
}

#[cfg(all(feature = "standard", feature = "binary"))]
fn capture_ordered_bgp_session() -> Vec<u8> {
    let left = [10, 0, 0, 1];
    let right = [10, 0, 0, 2];
    let left_port = 50_000;
    let right_port = 179;
    let four_octet = bgp::four_octet_as_capability(70_000);
    let left_open = bgp_open(23_456, [192, 0, 2, 1], std::slice::from_ref(&four_octet));
    let right_open = bgp_open(23_456, [192, 0, 2, 2], &[four_octet]);
    let update = bgp_update();
    let update_split = 23;
    let update_start = 1_001 + u32::try_from(left_open.len()).unwrap();
    let left_data_end = 1_001 + u32::try_from(left_open.len() + update.len()).unwrap();
    let right_data_end = 2_001 + u32::try_from(right_open.len()).unwrap();

    let packets = [
        Leg(left, right, left_port, right_port).packet(1_000, 0, 0x02, 1, &[]),
        Leg(right, left, right_port, left_port).packet(2_000, 1_001, 0x12, 2, &[]),
        Leg(left, right, left_port, right_port).packet(1_001, 2_001, 0x10, 3, &[]),
        Leg(left, right, left_port, right_port).packet(1_001, 2_001, 0x18, 4, &left_open),
        Leg(right, left, right_port, left_port).packet(
            2_001,
            1_001 + u32::try_from(left_open.len()).unwrap(),
            0x18,
            5,
            &right_open,
        ),
        Leg(left, right, left_port, right_port).packet(
            update_start + u32::try_from(update_split).unwrap(),
            right_data_end,
            0x18,
            6,
            &update[update_split..],
        ),
        // Capture the leading UPDATE segment after its successor. The TCP
        // reassembler must restore sequence order without causing the BGP
        // merger to regress to direction-by-direction event ordering.
        Leg(left, right, left_port, right_port).packet(
            update_start,
            right_data_end,
            0x18,
            7,
            &update[..update_split],
        ),
        Leg(left, right, left_port, right_port).packet(left_data_end, right_data_end, 0x11, 8, &[]),
        Leg(right, left, right_port, left_port).packet(
            right_data_end,
            left_data_end + 1,
            0x11,
            9,
            &[],
        ),
        Leg(left, right, left_port, right_port).packet(
            left_data_end + 1,
            right_data_end + 1,
            0x10,
            10,
            &[],
        ),
    ];
    capture_one_per_second(&packets)
}

#[test]
fn dnp3_pcap_depth_consumes_assembled_and_fragment_evidence() {
    let input =
        PathBuf::from(env!("CARGO_MANIFEST_DIR")).join("../snapshot/tests/fixtures/dnp3_tcp.pcap");
    let scratch = scratch!("pcap-depth-cli");
    let workspace = scratch.join("workspace");
    assert!(!workspace.exists(), "test workspace collision");

    let result = cli::run(
        env!("CARGO_BIN_EXE_pcap-depth"),
        [
            "analyze",
            input.to_str().expect("fixture path is UTF-8"),
            "--workspace",
            workspace.to_str().expect("workspace path is UTF-8"),
            "--format",
            "ndjson",
        ],
    );
    assert!(
        result.success(),
        "pcap-depth failed: {}",
        String::from_utf8_lossy(&result.stderr)
    );
    let events = fs::read_to_string(workspace.join("events.ndjson")).expect("events output");
    let events = json::lines(events);
    for member in [
        "depth_fragments",
        "depth_assembled",
        "application_object_evidence",
    ] {
        assert!(
            events
                .iter()
                .any(|event| !event.find_all(member).is_empty()),
            "no event has a {member:?} member"
        );
    }
}

// Each fixture traverses TCP reconstruction, the shallow framer, DeepSink,
// sealed persistence, and fresh CLI consumers. Wire bytes and expectations are
// independent of the deep reducer; the malformed attribute length and /33 are
// deliberate complete-message witnesses.
#[cfg(all(feature = "standard", feature = "binary"))]
fn capture_bgp_omission(mode: &str) -> Vec<u8> {
    let cap = bgp::four_octet_as_capability(70_000);
    let opens = [
        bgp_open(23_456, [192, 0, 2, 1], std::slice::from_ref(&cap)),
        bgp_open(23_456, [192, 0, 2, 2], &[cap]),
    ];
    let route = bgp_update();
    let withdrawal = bgp_message(2, &[0, 4, 24, 203, 0, 113, 0, 0]);
    let mut next_route = route.clone();
    *next_route.last_mut().unwrap() = 114;
    let bad = match mode {
        "framer" => bgp_message(2, &[0, 0, 0, 3, 0x40, 1, 1, 24, 203, 0, 113]),
        "header" => {
            let mut bad = route.clone();
            bad[0] = 0;
            bad
        }
        "deep" => {
            let mut bad = route.clone();
            let length = bad.len();
            bad[length - 4] = 33;
            bad
        }
        "valid" => route.clone(),
        _ => panic!("unknown fixture"),
    };
    let mut packets = Vec::new();
    for session in 0..2u8 {
        let left = [10, 0, session, 1];
        let right = [10, 0, session, 2];
        let port = 50_000 + u16::from(session);
        let mut add = |reverse: bool, sequence, acknowledgment, flags, payload: &[u8]| {
            packets.push(
                Leg(
                    if reverse { right } else { left },
                    if reverse { left } else { right },
                    if reverse { 179 } else { port },
                    if reverse { port } else { 179 },
                )
                .packet(sequence, acknowledgment, flags, 1, payload),
            );
        };
        add(false, 1000, 0, 0x02, &[]);
        add(true, 2000, 1001, 0x12, &[]);
        add(false, 1001, 2001, 0x10, &[]);
        add(false, 1001, 2001, 0x18, &opens[0]);
        let mut left_end = 1001 + opens[0].len() as u32;
        add(true, 2001, left_end, 0x18, &opens[1]);
        let mut right_end = 2001 + opens[1].len() as u32;
        add(false, left_end, right_end, 0x18, &route);
        if session == 0 && mode == "valid" {
            // Identical TCP retransmission must not duplicate a source message.
            add(false, left_end, right_end, 0x18, &route);
        }
        left_end += route.len() as u32;
        if session == 0 {
            let continuation = if mode == "deep" {
                &next_route
            } else {
                &withdrawal
            };
            let chunk = [bad.as_slice(), continuation.as_slice()].concat();
            add(false, left_end, right_end, 0x18, &chunk);
            left_end += chunk.len() as u32;
            // The untouched direction continues after the omitted/rejected
            // record. Its independent /24 cannot restore lost continuity.
            add(true, right_end, left_end, 0x18, &next_route);
            right_end += next_route.len() as u32;
        }
        add(false, left_end, right_end, 0x11, &[]);
        add(true, right_end, left_end + 1, 0x11, &[]);
        add(false, left_end + 1, right_end + 1, 0x10, &[]);
    }
    assert!(packets.len() <= 40);
    let capture = capture_one_per_second(&packets);
    assert!(capture.len() <= 10_000);
    capture
}

/// A captured BGP session whose UPDATE carries MP_REACH_NLRI for an
/// unsupported family (AFI 25): the decoder retains it as opaque route
/// evidence, which the captured store records as a decoded continuity gap.
#[cfg(all(feature = "standard", feature = "binary"))]
fn capture_bgp_continuity_gap() -> Vec<u8> {
    let cap = bgp::four_octet_as_capability(70_000);
    let opens = [
        bgp_open(23_456, [192, 0, 2, 1], std::slice::from_ref(&cap)),
        bgp_open(23_456, [192, 0, 2, 2], &[cap]),
    ];
    let gap = bgp::update(
        &[],
        &[
            attribute(0x40, ORIGIN, &[0]),
            attribute(
                0x40,
                AS_PATH,
                &as_path_segment(AS_SEQUENCE, true, &[70_000]),
            ),
            attribute(0x40, NEXT_HOP, &[192, 0, 2, 9]),
            attribute(0x80, 14, &[0, 25, 1, 4, 192, 0, 2, 9, 0, 24, 203, 0, 113]),
        ]
        .concat(),
        &[],
    );
    let (left, right, port) = ([10, 0, 0, 1], [10, 0, 0, 2], 50_000);
    let mut packets = Vec::new();
    let mut add = |reverse: bool, sequence, acknowledgment, flags, payload: &[u8]| {
        packets.push(
            Leg(
                if reverse { right } else { left },
                if reverse { left } else { right },
                if reverse { 179 } else { port },
                if reverse { port } else { 179 },
            )
            .packet(sequence, acknowledgment, flags, 1, payload),
        );
    };
    add(false, 1000, 0, 0x02, &[]);
    add(true, 2000, 1001, 0x12, &[]);
    add(false, 1001, 2001, 0x10, &[]);
    add(false, 1001, 2001, 0x18, &opens[0]);
    let left_end = 1001 + opens[0].len() as u32;
    add(true, 2001, left_end, 0x18, &opens[1]);
    let right_end = 2001 + opens[1].len() as u32;
    add(false, left_end, right_end, 0x18, &gap);
    let left_end = left_end + gap.len() as u32;
    add(false, left_end, right_end, 0x11, &[]);
    add(true, right_end, left_end + 1, 0x11, &[]);
    add(false, left_end + 1, right_end + 1, 0x10, &[]);
    capture_one_per_second(&packets)
}

/// The synthetic captures the golden cases read (`scripts/golden.py`) are
/// these builders' output: a session whose UPDATE header is corrupted (a BGP
/// continuity boundary) and one with a decoded continuity gap.
#[test]
#[cfg(all(feature = "standard", feature = "binary"))]
fn golden_bgp_capture_fixtures_match_their_builders() {
    for (name, capture) in [
        ("bgp_header_gap.pcap", capture_bgp_omission("header")),
        ("bgp_continuity_gap.pcap", capture_bgp_continuity_gap()),
    ] {
        let path = PathBuf::from(env!("CARGO_MANIFEST_DIR"))
            .join("tests/fixtures")
            .join(name);
        if std::env::var("UPDATE_SCHEMA_SAMPLES").as_deref() == Ok("1") {
            fs::write(&path, &capture).unwrap();
        }
        assert!(
            fs::read(&path).is_ok_and(|pinned| pinned == capture),
            "{} differs from its builder; rerun with UPDATE_SCHEMA_SAMPLES=1 if intended",
            path.display()
        );
    }
}

#[cfg(all(feature = "standard", feature = "binary"))]
fn assert_capture_bgp_omission(mode: &str) {
    let root = scratch!("pcap-depth-cli");
    let input = root.join("capture.pcap");
    let workspace = root.join("workspace");
    fs::write(&input, capture_bgp_omission(mode)).unwrap();
    let run = |args: &[&str]| {
        let output = cli::run(env!("CARGO_BIN_EXE_pcap-depth"), args);
        assert!(
            output.success(),
            "fixture {root:?}: {:?}: {}",
            args,
            String::from_utf8_lossy(&output.stderr)
        );
    };
    run(&[
        "analyze",
        input.to_str().unwrap(),
        "--workspace",
        workspace.to_str().unwrap(),
        "--max-index-bytes",
        "4096",
        "--max-output-bytes",
        "1000000",
        "--max-bgp-journal-bytes",
        "1000000",
    ]);
    let journal = workspace.join("bgp.journal");
    for operation in ["state", "query", "export", "policy"] {
        let output = root.join(format!("{operation}.json"));
        let mut args = vec![
            "bgp",
            operation,
            journal.to_str().unwrap(),
            "--output",
            output.to_str().unwrap(),
        ];
        let profile = root.join("policy.txt");
        if operation == "query" {
            args.extend(["--session", "1"]);
        }
        if operation == "policy" {
            fs::write(&profile, "schema=pcap-evidence.bgp.persisted-policy.v1\nprovenance=synthetic-capture\ncomparison_context=offline-capture\nmissing_local_preference=100\nmed_rule=skip\nage_rule=skip\n").unwrap();
            args.extend(["--policy-profile", profile.to_str().unwrap()]);
        }
        run(&args);
    }
    let rich = root.join("rich.json");
    run(&[
        "bgp",
        "query",
        journal.to_str().unwrap(),
        "--prefix",
        "203.0.113.0/24",
        "--output",
        rich.to_str().unwrap(),
    ]);
    let all = root.join("all.json");
    run(&[
        "bgp",
        "query",
        journal.to_str().unwrap(),
        "--afi",
        "1",
        "--output",
        all.to_str().unwrap(),
    ]);
    let load = |name: &str| json::document(fs::read(root.join(name)).unwrap());
    let events: Vec<Value> = json::lines(fs::read(workspace.join("events.ndjson")).unwrap())
        .into_iter()
        .map(|line| line.at("event").clone())
        .collect();
    assert!(!events
        .iter()
        .any(|e| e.to_string().contains("invalid_tcp_checksum_observed")));
    let messages: Vec<&Value> = events
        .iter()
        .filter(|e| e.member_is("protocol", "bgp") && e.str_at("kind") == "protocol.message")
        .collect();
    let pipeline_state = |e: &Value, name: &str| {
        e.get(&format!("data.depth_bgp_pipeline.state.{name}"))
            .cloned()
    };
    let prior: Vec<&&Value> = messages
        .iter()
        .filter(|e| {
            e.str_at("session") == "1"
                && pipeline_state(e, "active_routes").is_some_and(|v| v == json::dec(1))
        })
        .collect();
    assert!(
        !prior.is_empty(),
        "fixture did not reach a valid prior route"
    );
    let first_route = prior
        .iter()
        .find(|e| *e.at("data.depth_bgp_pipeline.state.route_entries") == json::dec(1))
        .unwrap();
    assert_eq!(
        first_route.at("data.depth_bgp_pipeline.state.gaps"),
        &json::dec(0)
    );
    // Later summaries replace earlier ones for the same session.
    let mut immediate = std::collections::BTreeMap::new();
    for e in &events {
        if let Some(summary) = e.at("data").member("depth_bgp_session_summary") {
            immediate.insert(e.str_at("session").to_string(), summary.clone());
        }
    }
    let state = load("state.json");
    let snapshots: std::collections::BTreeMap<String, Value> = state
        .array_at("sessions")
        .iter()
        .map(|s| (s.str_at("summary.session").to_string(), s.clone()))
        .collect();
    let query = load("query.json");
    assert_eq!(query.array_at("occurrences").len(), 1);
    assert_eq!(&query.array_at("occurrences")[0], &snapshots["1"]);
    let export: std::collections::BTreeMap<String, Value> =
        json::lines(fs::read(root.join("export.json")).unwrap())
            .into_iter()
            .filter(|s| s.member_is("schema", "pcap-evidence.bgp.session-snapshot.v2"))
            .map(|s| (s.str_at("summary.session").to_string(), s))
            .collect();
    assert_eq!(export, snapshots);
    for sid in ["1", "2"] {
        assert_eq!(
            &immediate[sid],
            snapshots[sid].at("summary"),
            "{mode}: immediate/replay summary mismatch"
        );
        assert_eq!(immediate[sid].at("generation"), &json::dec(0));
        assert!(!snapshots[sid].at("state.reset_records").truthy());
    }
    assert_eq!(immediate["2"].at("gaps"), &json::dec(0));
    assert_eq!(immediate["2"].at("active_routes"), &json::dec(1));
    assert_eq!(immediate["2"].at("route_entries"), &json::dec(1));
    let rich = load("rich.json");
    let all = load("all.json");
    let rows = all.array_at("routes");
    assert_eq!(rich.array_at("routes").len(), 2);
    assert!(
        rows.iter().all(|r| !r.at("native_current").truthy()),
        "END is historical, not selectable"
    );
    let original = rows
        .iter()
        .find(|r| r.str_at("session") == "1" && r.str_at("prefix") == "203.0.113.0/24")
        .unwrap();
    let witness = first_route.at("data.depth_bgp_pipeline.record_id");
    assert!(
        original
            .array_at("alternatives")
            .iter()
            .any(|v| v.array_at("witnesses").contains(witness)),
        "prior route witness lost"
    );
    assert!(rows.iter().all(|r| *r.at("generation") == json::dec(0)));
    // Every closed candidate is excluded by policy, even the unaffected Active history.
    let policy = load("policy.json");
    let policy_objects: Vec<&Value> = policy
        .descendants()
        .into_iter()
        .filter(|x| x.as_object().is_some())
        .collect();
    assert!(policy_objects
        .iter()
        .any(|x| x.member_is("schema", "pcap-evidence.bgp.policy-result.v2")));
    assert!(policy_objects
        .iter()
        .filter_map(|x| x.member("selected"))
        .all(Value::is_null));
    let summary = &immediate["1"];
    let session_one = |e: &&&Value| e.str_at("session") == "1";
    let state_text = |name: &str| state.str_at(name).to_string();
    if mode == "valid" {
        assert_eq!(summary.at("gaps"), &json::dec(0));
        assert_eq!(summary.at("withdrawn_routes"), &json::dec(1));
        assert_eq!(original.str_at("status"), "withdrawn");
        assert_eq!(
            messages.len(),
            9,
            "retransmission duplicated a framed message"
        );
    } else if mode == "framer" {
        assert_eq!(
            summary.at("gaps"),
            &json::dec(0),
            "recoverable attribute error invented a gap: {summary}"
        );
        assert_eq!(summary.at("withdrawn_routes"), &json::dec(1));
        assert_eq!(summary.at("active_routes"), &json::dec(1));
        assert_eq!(original.str_at("status"), "withdrawn");
        assert!(!events
            .iter()
            .any(|e| e.str_at("kind") == "protocol.issue" && e.member_is("protocol", "bgp")));
        let recovered: Vec<usize> = (0..messages.len())
            .filter(|&index| {
                let e = messages[index];
                e.str_at("session") == "1"
                    && e.get("data.depth_bgp.message_detail.update_disposition")
                        .is_some_and(|v| v == "treat_as_withdraw")
            })
            .collect();
        assert_eq!(recovered.len(), 1);
        let first = messages[recovered[0]];
        let following = messages[recovered[0] + 1];
        assert_eq!(following.str_at("session"), "1");
        assert_eq!(following.at("direction"), first.at("direction"));
        let expected = hex::decode("ffffffffffffffffffffffffffffffff001e020000000340010118cb0071");
        let successor = hex::decode("ffffffffffffffffffffffffffffffff001b02000418cb00710000");
        let capture = fs::read(root.join("capture.pcap")).unwrap();
        for (event, raw) in [(first, &expected), (following, &successor)] {
            let evidence = event.at("evidence");
            assert_eq!(evidence.str_at("reconstructed_sha256"), sha256::hex(raw));
            assert_eq!(int_at(evidence, "byte_length"), raw.len() as u64);
            assert_eq!(evidence.array_at("spans").len(), 1);
            let span = evidence.at("spans[0]");
            let offset =
                (int_at(span, "record_offset") + 16 + int_at(span, "packet_start")) as usize;
            assert_eq!(&capture[offset..offset + raw.len()], &raw[..]);
        }
        assert_eq!(
            first.at("evidence.spans[0].record_offset"),
            following.at("evidence.spans[0].record_offset")
        );
        assert_eq!(
            int_at(following, "evidence.spans[0].packet_start"),
            int_at(first, "evidence.spans[0].packet_start") + expected.len() as u64
        );
        // Sealed MESSAGE records retain each exact frame separately; no GAP is
        // invented for an attribute grammar error recoverable by the deep producer.
        let journal = fs::read(workspace.join("bgp.journal")).unwrap();
        let mut pos = 42;
        let source_length = u32::from_le_bytes(journal[pos..pos + 4].try_into().unwrap()) as usize;
        pos += 4 + source_length;
        let mut kinds = Vec::new();
        let mut bodies = Vec::new();
        while pos < journal.len() {
            let kind = journal[pos];
            let size = u64::from_le_bytes(journal[pos + 1..pos + 9].try_into().unwrap()) as usize;
            kinds.push(kind);
            let body = &journal[pos + 73..pos + 73 + size];
            if kind == 1 {
                bodies.push(body);
            }
            pos += 73 + size;
        }
        let count = |wanted: u8| kinds.iter().filter(|kind| **kind == wanted).count();
        assert!(count(2) == 0 && count(3) == 0 && count(1) == messages.len());
        assert!(count(4) == 2 && kinds.last() == Some(&255));
        let containing = |needle: &[u8]| {
            bodies
                .iter()
                .filter(|body| body.windows(needle.len()).any(|window| window == needle))
                .count()
        };
        assert_eq!(containing(&expected), 1);
        assert_eq!(containing(&successor), 1);
        assert_eq!(state_text("rejected_records"), "0");
        assert_eq!(state_text("boundaries"), "0");
        assert_eq!(
            messages.len(),
            9,
            "coalesced successor was omitted or duplicated"
        );
    } else {
        assert_eq!(
            summary.at("gaps"),
            &json::dec(1),
            "{mode}: one omission must produce one scoped gap: {summary}"
        );
        assert_eq!(summary.at("active_routes"), &json::dec(0));
        assert_eq!(summary.at("withdrawn_routes"), &json::dec(0));
        assert_eq!(summary.at("superseded_routes"), &json::dec(0));
        assert!(rows
            .iter()
            .filter(|r| r.str_at("session") == "1")
            .all(|r| r.str_at("status") == "unresolved"));
        assert!(
            original
                .array_at("alternatives")
                .iter()
                .all(|v| v.str_at("disposition") == "current"),
            "omission invented withdrawal or supersession"
        );
        let later: Vec<&&Value> = messages
            .iter()
            .filter(|e| {
                session_one(e) && pipeline_state(e, "gaps").is_some_and(|v| v == json::dec(1))
            })
            .collect();
        assert!(!later.is_empty());
        assert!(later
            .iter()
            .all(|e| *e.at("data.depth_bgp_pipeline.state.active_routes") == json::dec(0)));
        if mode == "header" {
            let issues: Vec<&Value> = events
                .iter()
                .filter(|e| e.str_at("kind") == "protocol.issue" && e.member_is("protocol", "bgp"))
                .collect();
            assert_eq!(issues.len(), 1);
            let issue = issues[0];
            assert_eq!(issue.str_at("session"), "1");
            assert!(!issue.at("direction").is_null());
            assert_eq!(
                issue.at("data.depth_bgp_boundary.generation"),
                &json::dec(0)
            );
            assert_eq!(
                issue.at("data.depth_bgp_boundary.previous_generation"),
                &json::dec(0)
            );
            // `tools/tests/test_product_schemas.py` validates this receipt
            // against `docs/schemas/bgp.pipeline-boundary.v2.schema.json`.
            pin_sample(
                "pipeline_boundary/header-gap.json",
                &format!("{}\n", issue.at("data.depth_bgp_boundary")),
            );
            let mut expected = hex::decode(
                "ffffffffffffffffffffffffffffffff002f020000001440010100400206020100011170400304c000020118cb0071",
            );
            expected[0] = 0;
            expected.extend(hex::decode(
                "ffffffffffffffffffffffffffffffff001b02000418cb00710000",
            ));
            assert_eq!(
                issue.str_at("evidence.reconstructed_sha256"),
                sha256::hex(&expected)
            );
            assert_eq!(int_at(issue, "evidence.byte_length"), expected.len() as u64);
            assert_eq!(
                messages.len(),
                7,
                "invalid common header unexpectedly resynchronized into successor"
            );
            assert_eq!(state_text("rejected_records"), "0");
            assert_eq!(state_text("boundaries"), "1");
        } else {
            let rejected: Vec<&&Value> = messages
                .iter()
                .filter(|e| {
                    e.get("data.depth_bgp_pipeline.status")
                        .is_some_and(|v| v == "rejected")
                })
                .collect();
            assert_eq!(rejected.len(), 1);
            assert_eq!(rejected[0].str_at("session"), "1");
            assert_eq!(state_text("rejected_records"), "1");
            assert_eq!(
                state_text("boundaries"),
                "0",
                "MESSAGE rejection must not add journal GAP"
            );
        }
    }
}

#[test]
#[cfg(all(feature = "standard", feature = "binary"))]
fn bgp_capture_attribute_recovery_preserves_successor_and_exact_replay() {
    assert_capture_bgp_omission("framer");
}

#[test]
#[cfg(all(feature = "standard", feature = "binary"))]
fn bgp_capture_bad_common_header_preserves_scoped_gap_without_resynchronization() {
    assert_capture_bgp_omission("header");
}

#[test]
#[cfg(all(feature = "standard", feature = "binary"))]
fn bgp_capture_deep_rejection_preserves_scoped_uncertainty_and_replay() {
    assert_capture_bgp_omission("deep");
}

#[test]
#[cfg(all(feature = "standard", feature = "binary"))]
fn bgp_capture_valid_withdrawal_and_retransmission_control() {
    assert_capture_bgp_omission("valid");
}

#[test]
#[cfg(all(feature = "standard", feature = "binary"))]
fn bgp_pcap_depth_emits_normalized_route_evidence() {
    let root = scratch!("pcap-depth-cli");
    let input = root.join("capture-ordered-bgp.pcap");
    let workspace = root.join("output");
    let capture = capture_ordered_bgp_session();
    let capture_sha256 = sha256::hex(&capture);
    fs::write(&input, capture).expect("write BGP capture");
    assert!(!workspace.exists(), "test workspace collision");

    let result = cli::run(
        env!("CARGO_BIN_EXE_pcap-depth"),
        [
            "analyze",
            input.to_str().expect("fixture path is UTF-8"),
            "--workspace",
            workspace.to_str().expect("workspace path is UTF-8"),
            "--format",
            "ndjson",
        ],
    );
    assert!(
        result.success(),
        "pcap-depth failed: {}",
        String::from_utf8_lossy(&result.stderr)
    );
    let events = fs::read_to_string(workspace.join("events.ndjson")).expect("events output");
    let event_values = json::lines(&events);
    assert!(!json::where_str(&event_values, "event.protocol", "bgp").is_empty());
    for path in [
        "event.data.depth_bgp",
        "event.data.depth_bgp_pipeline",
        "event.data.depth_bgp_session_summary",
    ] {
        assert!(
            event_values.iter().any(|event| event.has(path)),
            "no event has {path}"
        );
    }
    assert!(events.contains("pcap-evidence.bgp.pipeline-receipt.v2"));
    assert!(events.contains("pcap-evidence.bgp.session-summary.v2"));
    assert!(events.contains("event-sha256:"));
    assert!(events.contains("pcap-evidence.bgp.route-evidence.v2"));
    assert!(!json::where_str(
        &event_values,
        "event.data.depth_bgp.source_kind",
        "captured"
    )
    .is_empty());
    // A passive capture proves bilateral advertisements and observed ordering,
    // not endpoint negotiation truth. The UPDATE must nevertheless be decoded
    // only after both OPEN records have been observed in capture order.
    assert!(event_values.iter().any(|event| event
        .get("event.data.depth_bgp.negotiation_established")
        .is_some_and(|value| *value == false)));
    assert!(!json::where_str(
        &event_values,
        "event.data.depth_bgp.producer_context.capability_layout.basis",
        "both_four_octet_advertisements"
    )
    .is_empty());
    let summary = event_values
        .iter()
        .find_map(|event| event.get("event.data.depth_bgp_session_summary"))
        .expect("session summary event");
    assert_eq!(summary.dec_at("active_routes"), 1);
    assert_eq!(summary.dec_at("route_entries"), 1);
    assert_eq!(summary.dec_at("session_events"), 3);
    // A prefix object that opens with exactly these three members, in this order.
    let prefix_head = [
        ("address", Value::String("203.0.113.0".into())),
        ("afi", Value::Number("1".into())),
        ("length", Value::Number("24".into())),
    ];
    assert!(event_values
        .iter()
        .flat_map(|event| event.find_all("prefix"))
        .any(|prefix| prefix.as_object().is_some_and(|members| {
            members.len() >= prefix_head.len()
                && members.iter().zip(&prefix_head).all(
                    |((name, value), (expected_name, expected))| {
                        name == expected_name && value == expected
                    },
                )
        })));
    let effective_as_path = json::document(r#"[{"kind":2,"values":[70000]}]"#);
    assert!(event_values
        .iter()
        .flat_map(|event| event.find_all("effective_as_path"))
        .any(|path| *path == effective_as_path));
    // Objects in output order, across lines: the opposite-direction OPEN identifier
    // must come before the UPDATE's route prefix.
    let objects: Vec<&Value> = event_values
        .iter()
        .flat_map(|event| event.descendants())
        .collect();
    let reverse_open = objects
        .iter()
        .position(|value| value.member_is("identifier", "192.0.2.2"))
        .expect("opposite-direction OPEN evidence");
    let update = objects
        .iter()
        .position(|value| value.member_is("address", "203.0.113.0"))
        .expect("UPDATE evidence");
    assert!(
        reverse_open < update,
        "BGP stateful output must preserve cross-direction capture order"
    );
    assert!(!events.contains("invalid_tcp_checksum_observed"));

    let receipt = fs::read_to_string(workspace.join("receipt.json")).expect("depth receipt");
    assert!(receipt.contains("pcap-evidence.bgp.source-journal.v1"));
    assert!(json::document(&receipt).bool_at("bgp_journal.sealed"));
    assert!(receipt.contains(&capture_sha256));
    let journal = workspace.join("bgp.journal");
    assert!(journal.is_file());
    assert!(!workspace.join("bgp.journal.partial").exists());

    let state = root.join("bgp-state.json");
    let replay = cli::run(
        env!("CARGO_BIN_EXE_pcap-depth"),
        [
            "bgp",
            "state",
            journal.to_str().expect("journal path is UTF-8"),
            "--output",
            state.to_str().expect("state path is UTF-8"),
        ],
    );
    assert!(
        replay.success(),
        "BGP replay failed: {}",
        String::from_utf8_lossy(&replay.stderr)
    );
    let state_bytes = fs::read(&state).expect("persisted BGP state");
    let state_text = String::from_utf8(state_bytes.clone()).expect("state is UTF-8");
    assert!(state_text.contains("pcap-evidence.bgp.journal-replay.v2"));
    let state_value = json::document(&state_text);
    assert!(state_value.bool_at("fresh_process_reduction"));
    assert_eq!(state_value.dec_at("sessions[0].summary.active_routes"), 1);
    assert_eq!(
        state_value.str_at("sessions[0].state.routes[0].prefix.address"),
        "203.0.113.0"
    );
    assert_eq!(
        state_value.at("sessions[0].state.routes[0].versions[0].attributes.as_path[0].values"),
        &json::document("[70000]")
    );

    let query = root.join("bgp-session.json");
    let queried = cli::run(
        env!("CARGO_BIN_EXE_pcap-depth"),
        [
            "bgp",
            "query",
            journal.to_str().expect("journal path is UTF-8"),
            "--session",
            "1",
            "--output",
            query.to_str().expect("query path is UTF-8"),
        ],
    );
    assert!(
        queried.success(),
        "BGP query failed: {}",
        String::from_utf8_lossy(&queried.stderr)
    );
    let query_text = fs::read_to_string(&query).expect("BGP session query");
    assert!(query_text.contains("pcap-evidence.bgp.session-query.v2"));
    assert!(query_text.contains("pcap-evidence.bgp.session-snapshot.v2"));
    assert_eq!(
        json::document(&query_text).str_at("occurrences[0].state.routes[0].status"),
        "active"
    );

    let export = root.join("bgp-export.ndjson");
    let exported = cli::run(
        env!("CARGO_BIN_EXE_pcap-depth"),
        [
            "bgp",
            "export",
            journal.to_str().expect("journal path is UTF-8"),
            "--output",
            export.to_str().expect("export path is UTF-8"),
        ],
    );
    assert!(exported.success());
    let export_text = fs::read_to_string(&export).expect("BGP export");
    assert!(export_text.contains("pcap-evidence.bgp.export-header.v1"));
    assert!(export_text.contains("pcap-evidence.bgp.session-snapshot.v2"));

    let overwrite = cli::run(
        env!("CARGO_BIN_EXE_pcap-depth"),
        [
            "bgp",
            "state",
            journal.to_str().expect("journal path is UTF-8"),
            "--output",
            state.to_str().expect("state path is UTF-8"),
        ],
    );
    assert!(!overwrite.success());
    assert_eq!(
        fs::read(&state).expect("original state survives"),
        state_bytes
    );

    let limited_state = root.join("limited-state.json");
    let limited_output = cli::run(
        env!("CARGO_BIN_EXE_pcap-depth"),
        [
            "bgp",
            "state",
            journal.to_str().expect("journal path is UTF-8"),
            "--output",
            limited_state.to_str().expect("limited path is UTF-8"),
            "--max-output-bytes",
            "1",
        ],
    );
    assert!(!limited_output.success());
    assert!(!limited_state.exists());
    // A refused output leaves no temporary behind (`core::publish`).
    assert!(fs::read_dir(&root)
        .expect("list output directory")
        .all(|entry| !entry
            .expect("entry")
            .file_name()
            .to_string_lossy()
            .ends_with(".partial")));

    let limited_workspace = root.join("limited-journal");
    let limited_journal = cli::run(
        env!("CARGO_BIN_EXE_pcap-depth"),
        [
            "analyze",
            input.to_str().expect("fixture path is UTF-8"),
            "--workspace",
            limited_workspace
                .to_str()
                .expect("limited workspace path is UTF-8"),
            "--format",
            "ndjson",
            "--max-bgp-journal-bytes",
            "128",
        ],
    );
    assert!(!limited_journal.success());
    // An incomplete run publishes only its receipt; the events and the journal
    // stay behind as partial files.
    let receipt = fs::read_to_string(limited_workspace.join("receipt.json")).expect("receipt");
    assert!(receipt.contains(r#""status":"incomplete""#), "{receipt}");
    for name in ["events.ndjson", "bgp.journal"] {
        assert!(limited_workspace.join(format!("{name}.partial")).exists());
        assert!(!limited_workspace.join(name).exists());
    }
}

/// Named fix: `bgp import-mrt` and `bgp import-bmp` create the workspace only
/// after the input was accepted, so a rejected import leaves nothing behind
/// and the same command succeeds once the input is fixed.
#[test]
fn rejected_import_leaves_no_workspace_and_a_retry_succeeds() {
    let root = scratch!("pcap-depth-cli");
    for command in ["import-mrt", "import-bmp"] {
        let input = root.join(format!("{command}.source"));
        let workspace = root.join(format!("{command}.workspace"));
        let import = || {
            cli::run(
                env!("CARGO_BIN_EXE_pcap-depth"),
                [
                    "bgp",
                    command,
                    input.to_str().expect("source path is UTF-8"),
                    "--workspace",
                    workspace.to_str().expect("workspace path is UTF-8"),
                    "--source-id",
                    "collector-a",
                    "--checkpoint",
                    "dump-7",
                ],
            )
        };
        // Neither an MRT record nor a BMP message: rejected while parsing.
        fs::write(&input, [0xffu8; 64]).expect("write malformed source");
        let rejected = import();
        assert_eq!(rejected.code, Some(4), "{command}");
        assert!(!workspace.exists(), "{command} left a workspace behind");
        if command == "import-mrt" {
            fs::write(&input, mrt_fixture()).expect("write MRT source");
            let retried = import();
            assert!(
                retried.success(),
                "retry failed: {}",
                String::from_utf8_lossy(&retried.stderr)
            );
            assert!(workspace.join("bgp.mrt").is_file());
            assert!(workspace.join("receipt.json").is_file());
        }
    }
}

#[test]
fn bgp_mrt_cli_persists_replays_queries_and_exports_source_bound_candidates() {
    let root = scratch!("pcap-depth-cli");
    let input = root.join("collector.mrt");
    let workspace = root.join("imported");
    fs::write(&input, mrt_fixture()).expect("write MRT source");

    let imported = cli::run(
        env!("CARGO_BIN_EXE_pcap-depth"),
        [
            "bgp",
            "import-mrt",
            input.to_str().expect("MRT path is UTF-8"),
            "--workspace",
            workspace.to_str().expect("workspace path is UTF-8"),
            "--source-id",
            "collector-a",
            "--checkpoint",
            "dump-7",
        ],
    );
    assert!(
        imported.success(),
        "MRT import failed: {}",
        String::from_utf8_lossy(&imported.stderr)
    );
    let store = workspace.join("bgp.mrt");
    assert!(store.is_file());
    assert!(!workspace.join("bgp.mrt.partial").exists());
    let receipt = fs::read_to_string(workspace.join("receipt.json")).expect("MRT receipt");
    assert!(receipt.contains("pcap-evidence.bgp.mrt-import-receipt.v2"));
    let receipt_value = json::document(&receipt);
    assert_eq!(receipt_value.str_at("collector_candidates"), "1");
    assert!(!receipt_value.bool_at("source_authenticated"));

    let state = root.join("mrt-state.json");
    let replayed = cli::run(
        env!("CARGO_BIN_EXE_pcap-depth"),
        [
            "bgp",
            "state",
            store.to_str().expect("store path is UTF-8"),
            "--output",
            state.to_str().expect("state path is UTF-8"),
        ],
    );
    assert!(
        replayed.success(),
        "MRT replay failed: {}",
        String::from_utf8_lossy(&replayed.stderr)
    );
    let state_bytes = fs::read(&state).expect("MRT state output");
    let state_text = String::from_utf8(state_bytes.clone()).expect("MRT state is UTF-8");
    assert!(state_text.contains("pcap-evidence.bgp.mrt-replay.v6"));
    let state_value = json::document(&state_text);
    assert_eq!(
        state_value.str_at("collector_candidates[0].status"),
        "collector_candidate"
    );
    assert_eq!(
        state_value.str_at("candidate_state.outcomes[0].status"),
        "missing_scope"
    );
    assert_eq!(
        state_value.str_at("collector_candidates[0].prefix.address"),
        "203.0.113.0"
    );
    assert!(state_value
        .at("collector_candidates[0].direction")
        .is_null());
    assert!(!state_value.bool_at("endpoint_state_claimed"));

    let query = root.join("mrt-session.json");
    let queried = cli::run(
        env!("CARGO_BIN_EXE_pcap-depth"),
        [
            "bgp",
            "query",
            store.to_str().expect("store path is UTF-8"),
            "--session",
            "mrt:0:0",
            "--output",
            query.to_str().expect("query path is UTF-8"),
        ],
    );
    assert!(queried.success());
    let query_text = fs::read_to_string(&query).expect("MRT query output");
    assert!(query_text.contains("pcap-evidence.bgp.imported-session-query.v5"));
    assert!(query_text.contains("collector_candidate"));
    let query_value = json::document(&query_text);
    assert_eq!(query_value.str_at("observations[0].observation_index"), "0");
    assert!(!query_value.array_at("observations").is_empty());

    let export = root.join("mrt-export.ndjson");
    let exported = cli::run(
        env!("CARGO_BIN_EXE_pcap-depth"),
        [
            "bgp",
            "export",
            store.to_str().expect("store path is UTF-8"),
            "--output",
            export.to_str().expect("export path is UTF-8"),
        ],
    );
    assert!(exported.success());
    let export_text = fs::read_to_string(&export).expect("MRT export output");
    assert!(export_text.contains("pcap-evidence.bgp.export-header.v4"));
    let export_values = json::lines(&export_text);
    assert_eq!(export_values[0].str_at("source_kind"), "imported");
    assert!(export_text.contains("pcap-evidence.bgp.mrt-record-summary.v1"));
    assert!(export_text.contains("pcap-evidence.bgp.mrt-observation.v2"));
    assert!(export_text.contains("pcap-evidence.bgp.collector-candidate.v2"));
    // Exactly one member, and no string value, is called "normalized_observation".
    assert_eq!(
        export_values
            .iter()
            .map(|line| line.find_all("normalized_observation").len())
            .sum::<usize>(),
        1
    );
    assert!(!export_values
        .iter()
        .flat_map(Value::descendants)
        .any(|value| *value == "normalized_observation"));
    let export_lines: Vec<_> = export_text.lines().collect();
    assert_eq!(export_lines.len(), 6);
    assert!(export_lines[0].contains("pcap-evidence.bgp.export-header.v4"));
    assert!(export_lines[1].contains("pcap-evidence.bgp.adj-rib-in-candidate.v1"));
    assert!(export_values[1].array_at("entries").is_empty());
    assert!(export_values[1].array_at("end_of_rib").is_empty());
    assert!(!export_values[1].bool_at("endpoint_state_claimed"));

    let overwrite = cli::run(
        env!("CARGO_BIN_EXE_pcap-depth"),
        [
            "bgp",
            "state",
            store.to_str().expect("store path is UTF-8"),
            "--output",
            state.to_str().expect("state path is UTF-8"),
        ],
    );
    assert!(!overwrite.success());
    assert_eq!(
        fs::read(&state).expect("original MRT state survives"),
        state_bytes
    );

    let limited = root.join("limited-mrt-state.json");
    let limited_result = cli::run(
        env!("CARGO_BIN_EXE_pcap-depth"),
        [
            "bgp",
            "state",
            store.to_str().expect("store path is UTF-8"),
            "--output",
            limited.to_str().expect("limited path is UTF-8"),
            "--max-output-bytes",
            "1",
        ],
    );
    assert!(!limited_result.success());
    assert!(!limited.exists());
    // A refused output leaves no temporary behind (`core::publish`).
    assert!(fs::read_dir(&root)
        .expect("list output directory")
        .all(|entry| !entry
            .expect("entry")
            .file_name()
            .to_string_lossy()
            .ends_with(".partial")));

    let corrupt = root.join("corrupt.mrt-store");
    let mut corrupt_bytes = fs::read(&store).expect("read MRT store");
    corrupt_bytes[20] ^= 1;
    fs::write(&corrupt, corrupt_bytes).expect("write corrupt MRT store");
    let corrupt_output = root.join("corrupt-state.json");
    let rejected = cli::run(
        env!("CARGO_BIN_EXE_pcap-depth"),
        [
            "bgp",
            "state",
            corrupt.to_str().expect("corrupt path is UTF-8"),
            "--output",
            corrupt_output.to_str().expect("corrupt output is UTF-8"),
        ],
    );
    assert!(!rejected.success());
    assert!(!corrupt_output.exists());
}

// Ordinary PCAP admission, raw-span reconstruction, journal sealing and fresh
// query join. Capture clocks deliberately regress; they never order messages.
#[test]
#[cfg(all(feature = "standard", feature = "binary"))]
fn captured_bgp_metadata_survives_sealing_and_fresh_peer_query() {
    let root = scratch!("pcap-depth-cli");
    let input = root.join("capture.pcap");
    let workspace = root.join("workspace");
    let mut capture = capture_ordered_bgp_session();
    let seconds = [1u32, 2, 3, 40, 50, 9000, 7, 8000, 9000, 10000];
    let mut offset = 24;
    for time in seconds {
        capture[offset..offset + 4].copy_from_slice(&time.to_le_bytes());
        let captured = u32::from_le_bytes(capture[offset + 8..offset + 12].try_into().unwrap());
        offset += 16 + captured as usize;
    }
    assert_eq!(offset, capture.len());
    fs::write(&input, capture).unwrap();
    let run = |args: &[&str]| {
        let output = cli::run(env!("CARGO_BIN_EXE_pcap-depth"), args);
        assert!(
            output.success(),
            "{args:?}: {}",
            String::from_utf8_lossy(&output.stderr)
        );
    };
    run(&[
        "analyze",
        input.to_str().unwrap(),
        "--workspace",
        workspace.to_str().unwrap(),
        "--max-index-bytes",
        "4096",
        "--max-output-bytes",
        "1000000",
        "--max-bgp-journal-bytes",
        "1000000",
    ]);
    let journal = workspace.join("bgp.journal");
    assert!(journal.is_file());
    assert!(!workspace.join("bgp.journal.partial").exists());
    let state = root.join("state.json");
    run(&[
        "bgp",
        "state",
        journal.to_str().unwrap(),
        "--output",
        state.to_str().unwrap(),
    ]);
    for (peer, name) in [("10.0.0.1", "matching.json"), ("10.0.0.2", "opposite.json")] {
        let output = root.join(name);
        run(&[
            "bgp",
            "query",
            journal.to_str().unwrap(),
            "--prefix",
            "203.0.113.0/24",
            "--peer",
            peer,
            "--output",
            output.to_str().unwrap(),
        ]);
    }
    let events: Vec<Value> = json::lines(fs::read(workspace.join("events.ndjson")).unwrap())
        .into_iter()
        .map(|line| line.at("event").clone())
        .collect();
    let messages: Vec<&Value> = events
        .iter()
        .filter(|e| e.member_is("protocol", "bgp") && e.str_at("kind") == "protocol.message")
        .collect();
    assert_eq!(messages.len(), 3);
    for e in &messages {
        let n = e.at("data.depth_bgp");
        let m = e.at("data.depth_bgp_capture_metadata");
        assert_eq!(m.str_at("time_basis"), "latest_contributing_capture_frame");
        assert_eq!(m.at("time_available"), &true);
        assert_eq!(m.str_at("clock_calibration"), "unknown");
        assert!(m.at("clock_uncertainty_ns").is_null());
        assert_eq!(m.at("endpoints_available"), &true);
        let endpoints = if *e.at("direction") == 0u64 {
            ("10.0.0.1", "10.0.0.2")
        } else {
            ("10.0.0.2", "10.0.0.1")
        };
        assert_eq!((n.str_at("peer"), n.str_at("local")), endpoints);
        assert_eq!(n.at("endpoint_state_established"), &false);
        assert_eq!(n.at("causality_established"), &false);
    }
    let update = messages
        .iter()
        .find(|e| *e.at("data.depth_bgp.message_type") == 2u64)
        .unwrap();
    let frames: Vec<u64> = update
        .array_at("evidence.spans")
        .iter()
        .map(|s| int_at(s, "frame"))
        .collect();
    assert_eq!(frames, [7, 6]);
    assert_eq!(update.str_at("data.depth_bgp.observed_at_ns"), "7000000000");
    let load = |name: &str| json::document(fs::read(root.join(name)).unwrap());
    assert_eq!(load("state.json").at("fresh_process_reduction"), &true);
    let matching = load("matching.json");
    let rows = matching.array_at("routes");
    assert_eq!(rows.len(), 1);
    assert_eq!(rows[0].str_at("peer"), "10.0.0.1");
    assert_eq!(rows[0].at("direction"), &0u64);
    assert_eq!(rows[0].str_at("observed_at_ns"), "7000000000");
    assert!(load("opposite.json").array_at("routes").is_empty());
}

/// `sessions` BGP sessions one after another, each on its own port: both
/// OPENs, `keepalives` KEEPALIVE messages from the left side, then a close.
#[cfg(all(feature = "standard", feature = "binary"))]
fn capture_sequential_sessions(sessions: u16, keepalives: usize) -> Vec<u8> {
    let left = [10, 0, 0, 1];
    let right = [10, 0, 0, 2];
    let rp = 179;
    let left_open = bgp_open(65_001, [192, 0, 2, 1], &[]);
    let right_open = bgp_open(65_002, [192, 0, 2, 2], &[]);
    let keepalive = bgp_message(4, &[]);
    let mut packets = Vec::new();
    let mut id = 0u16;
    let mut next = || {
        id = id.wrapping_add(1);
        id
    };
    for session in 0..sessions {
        let lp = 40_000 + session;
        let mut l = 1_001u32;
        let mut r = 2_001u32;
        packets.push(Leg(left, right, lp, rp).packet(1_000, 0, 0x02, next(), &[]));
        packets.push(Leg(right, left, rp, lp).packet(2_000, l, 0x12, next(), &[]));
        packets.push(Leg(left, right, lp, rp).packet(l, r, 0x10, next(), &[]));
        packets.push(Leg(left, right, lp, rp).packet(l, r, 0x18, next(), &left_open));
        l += u32::try_from(left_open.len()).unwrap();
        packets.push(Leg(right, left, rp, lp).packet(r, l, 0x18, next(), &right_open));
        r += u32::try_from(right_open.len()).unwrap();
        let payload = keepalive.repeat(keepalives);
        packets.push(Leg(left, right, lp, rp).packet(l, r, 0x18, next(), &payload));
        l += u32::try_from(payload.len()).unwrap();
        packets.push(Leg(left, right, lp, rp).packet(l, r, 0x11, next(), &[]));
        packets.push(Leg(right, left, rp, lp).packet(r, l + 1, 0x11, next(), &[]));
        packets.push(Leg(left, right, lp, rp).packet(l + 1, r + 1, 0x10, next(), &[]));
    }
    capture_one_per_second(&packets)
}

/// `analyze` journals far more than the depth defaults retain, and every read
/// path must accept what it wrote. `bgp replay|state|export|query --session`
/// used to read a captured journal with the depth defaults (128 active
/// sessions, 16 MiB retained, 8 MiB work, a few thousand session events)
/// while `bgp query` without `--session` used the 64 MiB source profile, so
/// the same journal replayed through one command and was rejected by another.
#[cfg(all(feature = "standard", feature = "binary"))]
#[test]
fn every_journal_read_path_accepts_what_analyze_wrote() {
    const SESSIONS: u16 = 300;
    let root = scratch!("pcap-depth-cli");
    let input = root.join("keepalives.pcap");
    fs::write(&input, capture_sequential_sessions(SESSIONS, 4)).unwrap();
    let workspace = root.join("analysis");
    let depth = |args: &[&str]| cli::run(env!("CARGO_BIN_EXE_pcap-depth"), args);
    let analyzed = depth(&[
        "analyze",
        input.to_str().unwrap(),
        "--workspace",
        workspace.to_str().unwrap(),
    ]);
    assert!(
        analyzed.success(),
        "{}",
        String::from_utf8_lossy(&analyzed.stderr)
    );
    let journal = workspace.join("bgp.journal");
    for (name, extra) in [
        ("replay", &[][..]),
        ("state", &[][..]),
        ("export", &[][..]),
        ("query", &["--session", "1"][..]),
        ("query", &[][..]),
    ] {
        let output = root.join(format!("{name}-{}.json", extra.len()));
        let mut args = vec!["bgp", name, journal.to_str().unwrap()];
        args.extend_from_slice(extra);
        args.extend_from_slice(&["--output", output.to_str().unwrap()]);
        let result = depth(&args);
        assert!(
            result.success(),
            "bgp {name} {extra:?}: {}",
            String::from_utf8_lossy(&result.stderr)
        );
        assert!(output.is_file());
    }
}
