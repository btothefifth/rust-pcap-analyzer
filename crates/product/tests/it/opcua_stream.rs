//! Verify chunk assembly at the actual pcap-depth boundary, after TCP scheduling.
use pcap_evidence_testkit::{
    cli,
    hex::decode as hex,
    json::{self, Value},
    scratch, sha256, tiny_capture,
};

fn message(flag: u8, seq: u8, bytes: &[u8]) -> Vec<u8> {
    let mut b = hex("4d534700 00000000 78563412 21436587 00000000 07000000");
    b[3] = flag;
    b[16] = seq;
    b.extend(bytes);
    let length = u32::try_from(b.len()).unwrap();
    b[4..8].copy_from_slice(&length.to_le_bytes());
    b
}

fn analyze(first: &[u8], last: &[u8], reversed: bool) -> Vec<Value> {
    let mut packets = [
        tiny_capture::tcp(false, 100, 0, 2, &[]),
        tiny_capture::tcp(false, 101, 0, 0x18, first),
        tiny_capture::tcp(false, 101 + first.len() as u32, 0, 0x18, last),
    ];
    if reversed {
        packets.swap(1, 2);
    }
    let root = scratch!("ua-stream");
    let path = root.join("source.pcap");
    let workspace = root.join("run");
    std::fs::write(&path, tiny_capture::capture(&packets)).unwrap();
    let output = cli::run(
        env!("CARGO_BIN_EXE_pcap-depth"),
        [
            "analyze",
            path.to_str().unwrap(),
            "--workspace",
            workspace.to_str().unwrap(),
            "--max-source-bytes",
            "4096",
            "--max-output-bytes",
            "262144",
            "--max-index-bytes",
            "65536",
            "--max-bgp-journal-bytes",
            "65536",
            "--ua-security-none",
        ],
    );
    output.expect_success();
    let rows: Vec<_> = json::lines(std::fs::read(workspace.join("events.ndjson")).unwrap())
        .into_iter()
        .filter(|r| {
            r.at("event.protocol").as_str() == Some("opcua_tcp")
                && r.str_at("event.kind") == "protocol.message"
        })
        .map(|r| r.at("event.data.depth_observation").clone())
        .collect();
    assert_eq!(rows.len(), 2);
    rows
}

#[test]
fn depth_reassembles_a_split_node_id_and_checks_the_chunk_sequence() {
    let body = hex(
        "01000f02 0000 0000000000000000 11000000 00000000 ffffffff e8030000 000000
        0000 0000000000000000 00000000 40000000 01000000 0055 02000000 0023 01 03000000 3f000000",
    );
    let first = message(b'C', 1, &body[..2]);
    let rows = analyze(&first, &message(b'F', 2, &body[2..]), false);
    assert_eq!(rows[0].str_at("notes[0].code"), "message_continues");
    let r = &rows[1];
    assert!(r
        .array_at("fields")
        .iter()
        .any(|f| f.str_at("name") == "service_name" && f.str_at("value") == "BrowseRequest"));
    assert_eq!(
        r.str_at("evidence.reconstructed_sha256"),
        sha256::hex(&body)
    );
    assert_eq!(r.array_at("evidence.spans").len(), 2);
    let wrong = analyze(&first, &message(b'F', 3, &body[2..]), false);
    assert_eq!(wrong[1].str_at("error.field"), "ua_sequence");
}

#[test]
fn a_late_first_chunk_does_not_turn_the_earlier_tail_into_a_service() {
    let first = message(b'C', 1, &[1, 0]);
    let last = message(b'F', 2, &hex("0100ffff 0000"));
    let rows = analyze(&first, &last, true);
    assert_eq!(rows[0].str_at("notes[0].code"), "ua_stream_discontinuity");
    assert!(rows.iter().all(|r| r
        .array_at("fields")
        .iter()
        .all(|f| f.str_at("name") != "service")));
}

#[test]
fn maximum_endpoint_url_can_be_split_across_the_initial_probe() {
    use pcap_evidence_product::output::EventFormat;
    let mut wire = hex("48454c46 1f100000 00000000 00800000 00800000 00000000 00000000 ff0f0000");
    wire.extend([b'x'; 4095]);
    let src = tiny_capture::capture(&[
        tiny_capture::tcp(false, 100, 0, 2, &[]),
        tiny_capture::tcp(false, 101, 0, 0x18, &wire[..4096]),
        tiny_capture::tcp(false, 4197, 0, 0x18, &wire[4096..]),
    ]);
    let events = super::bounded_events::analyze(&src, "ics-full", EventFormat::Ndjson);
    let rows = json::lines(&events);
    let messages = json::where_str(&rows, "event.data.protocol", "opcua_tcp");
    assert_eq!(messages.len(), 1);
    assert_eq!(
        messages[0].str_at("event.data.fields.endpoint_url_sha256"),
        sha256::hex(&wire[32..])
    );
    assert_eq!(messages[0].array_at("event.evidence.spans").len(), 2);
}
