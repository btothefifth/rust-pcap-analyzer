//! DNP3 through the history consumer, over a checked-in semantic fixture.
use pcap_evidence_history::application::{analyze, Request};
use pcap_evidence_history::{analyze_file, query::History, Cancellation, Config};
use pcap_evidence_protocols::depth::Limits;
use pcap_evidence_testkit::{json, scratch, sha256};
use std::path::Path;
use std::sync::atomic::AtomicBool;

/// The response's two internal-indication octets straddle a TCP segment boundary:
/// IIN1 (0x90) ends frame 5's payload and IIN2 (0x08) starts frame 6's. At every page
/// size, including one that ends exactly at the segment boundary, the decoded field
/// cites one byte in each frame, and each citation resolves to that byte in the capture
/// file itself (a classic pcap record's data starts 16 bytes after its offset).
#[test]
fn history_dnp3_iin_split_across_segments_cites_a_byte_in_each_frame() {
    let source =
        Path::new(env!("CARGO_MANIFEST_DIR")).join("../../fixtures/semantics/dnp3_iin_split.pcap");
    let bytes = std::fs::read(&source).unwrap();
    let temp = scratch!("history-app-dnp3");
    let workspace = temp.join("history");
    analyze_file(
        &source,
        &workspace,
        Config::default(),
        &Cancellation::default(),
    )
    .unwrap();
    let mut history = History::open(&source, &workspace).unwrap();
    let generations = history.generations(None, 10).unwrap();
    assert_eq!(generations.len(), 1);
    for page_bytes in [1, 14, 65536] {
        let mut events = Vec::new();
        for direction in [0, 1] {
            let (start, end) = history
                .extent(generations[0], direction, 1_000)
                .unwrap()
                .unwrap();
            let request = Request {
                generation: generations[0],
                direction,
                start,
                end,
                page_bytes,
                max_output_bytes: 1024 * 1024,
                protocol: "dnp3".into(),
                ua_security_none: false,
            };
            let mut output = Vec::new();
            analyze(
                &mut history,
                &request,
                Limits::default(),
                &mut output,
                &AtomicBool::new(false),
            )
            .unwrap();
            events.extend(json::lines(output));
        }
        let iin: Vec<_> = events
            .iter()
            .flat_map(|e| e.descendants())
            .filter(|v| v.member_is("name", "iin"))
            .collect();
        assert_eq!(
            iin.len(),
            1,
            "page {page_bytes}: one decoded response carries iin"
        );
        let iin = iin[0];
        assert_eq!(iin.dec_at("value"), 0x0890);
        assert_eq!(iin.dec_at("range.start"), 2);
        assert_eq!(iin.dec_at("range.end"), 4);
        assert!(iin.member_is("basis", "direct_wire_field"));
        let cited: Vec<(u64, u8)> = iin
            .array_at("evidence.spans")
            .iter()
            .map(|s| {
                assert_eq!(s.dec_at("end") - s.dec_at("start"), 1);
                let at = s.dec_at("record_offset") + 16 + s.dec_at("packet_start");
                (s.dec_at("frame"), bytes[at as usize])
            })
            .collect();
        assert_eq!(cited, [(5, 0x90), (6, 0x08)], "page {page_bytes}");
        assert_eq!(
            iin.str_at("evidence.reconstructed_sha256"),
            sha256::hex(&[0x90, 0x08])
        );
    }
}
