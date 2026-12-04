//! Shared steps: a tiny capture, its sealed history, and the application consumer run over it.
use pcap_evidence_history::application::{analyze, Request};
use pcap_evidence_history::{analyze_file, query::History, Cancellation, Config, GenerationId};
use pcap_evidence_protocols::depth::Limits;
use pcap_evidence_testkit::scratch::Scratch;
use pcap_evidence_testkit::tiny_capture::{capture, tcp};
use pcap_evidence_testkit::{json, scratch};
use std::sync::atomic::AtomicBool;

pub(super) fn consume(
    protocol: &str,
    payload: &[u8],
    retained_bytes: usize,
    page_bytes: usize,
) -> (pcap_evidence_core::Result<()>, String) {
    consume_with_limits(
        protocol,
        payload,
        page_bytes,
        Limits {
            retained_bytes,
            ..Limits::default()
        },
    )
}

pub(super) fn consume_with_limits(
    protocol: &str,
    payload: &[u8],
    page_bytes: usize,
    limits: Limits,
) -> (pcap_evidence_core::Result<()>, String) {
    consume_packets(protocol, &[payload], page_bytes, limits)
}

pub(super) fn consume_packets(
    protocol: &str,
    pieces: &[&[u8]],
    page_bytes: usize,
    limits: Limits,
) -> (pcap_evidence_core::Result<()>, String) {
    let temp = scratch!("history-app");
    let mut frames = vec![tcp(false, 100, 0, 2, &[])];
    let mut length = 0;
    for &piece in pieces {
        frames.push(tcp(false, 101 + length as u32, 0, 0x18, piece));
        length += piece.len();
    }
    let source = temp.write("source.pcap", capture(&frames));
    let workspace = temp.join("history");
    analyze_file(
        &source,
        &workspace,
        Config::default(),
        &Cancellation::default(),
    )
    .unwrap();
    let mut history = History::open(&source, &workspace).unwrap();
    let generation = history.generations(None, 10).unwrap()[0];
    let request = Request {
        generation,
        direction: 0,
        start: 0,
        end: length as i64,
        page_bytes,
        max_output_bytes: 1024 * 1024,
        protocol: protocol.into(),
        ua_security_none: protocol == "opcua_tcp",
    };
    let mut output = Vec::new();
    let result = analyze(
        &mut history,
        &request,
        limits,
        &mut output,
        &AtomicBool::new(false),
    );
    (result, String::from_utf8(output).unwrap())
}

/// Whether some event's `data` object has every one of `members`.
pub(super) fn some_event_data_has(events: &[json::Value], members: &[(&str, &str)]) -> bool {
    events.iter().any(|event| {
        let data = event.at("event.data");
        members
            .iter()
            .all(|(name, value)| data.member_is(name, *value))
    })
}

pub(super) fn history_with_gap(config: Config) -> (Scratch, History, GenerationId) {
    let temp = scratch!("history-app");
    let source = temp.write(
        "source.pcap",
        capture(&[
            tcp(false, 100, 0, 2, &[]),
            tcp(false, 101, 0, 0x18, &[10, 20]),
            tcp(false, 105, 0, 0x18, &[0, 1, 0, 0, 0, 4, 1, 24, 0, 7]),
        ]),
    );
    let workspace = temp.join("history");
    analyze_file(&source, &workspace, config, &Cancellation::default()).unwrap();
    let mut history = History::open(&source, &workspace).unwrap();
    let generation = history.generations(None, 10).unwrap()[0];
    (temp, history, generation)
}
