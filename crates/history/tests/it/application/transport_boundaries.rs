//! Gaps and conflicting bytes in the selected range: one boundary event each, the same event
//! chain at every page size, and the query work limit applied to the whole selection.
use super::common::{history_with_gap, some_event_data_has};
use pcap_evidence_history::application::{analyze, Request};
use pcap_evidence_history::{
    analyze_file,
    query::{History, Page},
    Cancellation, Config,
};
use pcap_evidence_protocols::depth::Limits;
use pcap_evidence_testkit::tiny_capture::{capture, tcp};
use pcap_evidence_testkit::{json, scratch};
use std::sync::atomic::AtomicBool;

#[test]
fn a_sparse_selection_obeys_the_same_work_limit_at_any_page_size() {
    let temp = scratch!("history-app");
    let source = temp.write(
        "source.pcap",
        capture(&[tcp(false, 100, 0, 2, &[]), tcp(false, 101, 0, 0x18, b"abc")]),
    );
    let workspace = temp.join("history");
    let config = Config {
        max_query_work: 4096,
        ..Config::default()
    };
    analyze_file(&source, &workspace, config, &Cancellation::default()).unwrap();
    let mut history = History::open(&source, &workspace).unwrap();
    let generation = history.generations(None, 10).unwrap()[0];
    // A one-byte query before the only placement skips to its start. A
    // one-byte query after it covers the rest of the selected gap in one page.
    for (start, end, gap_end) in [(-4090, 3, 0), (3, 4099, 4099)] {
        let Page::Read(page) = history.evidence_page(generation, 0, start, end, 1).unwrap() else {
            panic!("a one-byte page fits the query budget");
        };
        assert_eq!(page.len(), 1);
        assert_eq!(
            (page[0].status.as_str(), page[0].start, page[0].end),
            ("gap", start, gap_end)
        );
    }
    for length in [4096, 4097] {
        let mut expected = None;
        for page_bytes in [1, 64, 4096] {
            let request = Request {
                generation,
                direction: 0,
                start: 3,
                end: 3 + length,
                page_bytes,
                max_output_bytes: 8192,
                protocol: "modbus".into(),
                ua_security_none: false,
            };
            let mut output = Vec::new();
            let result = analyze(
                &mut history,
                &request,
                Limits::default(),
                &mut output,
                &AtomicBool::new(false),
            );
            let report = String::from_utf8(output).unwrap();
            let events = json::lines(&report);
            if length == 4096 {
                result.unwrap();
                assert_eq!(
                    json::count_members(&events, "kind", "application.boundary"),
                    1
                );
                assert!(some_event_data_has(
                    &events,
                    &[("start", "3"), ("end", "4099")]
                ));
                assert!(report.contains("analysis.complete"));
            } else {
                assert_eq!(result.unwrap_err().field, "history_app_range_work");
                assert!(report.contains("analysis.aborted"));
                assert_eq!(events.last().unwrap().at("event.data.consumed_until"), "3");
            }
            assert_eq!(expected.get_or_insert_with(|| report.clone()), &report);
        }
    }
}

#[test]
fn mixed_sparse_pages_fit_the_work_limit_without_changing_the_event_chain() {
    let (_temp, mut history, generation) = history_with_gap(Config {
        max_query_work: 512,
        ..Config::default()
    });
    assert_eq!(
        history.range(generation, 0, 0, 512).unwrap_err().field,
        "query_work"
    );
    assert_eq!(
        history
            .evidence_range(generation, 0, 0, 512)
            .unwrap_err()
            .field,
        "query_work"
    );
    for (end, budget) in [(512, 512), (120, 127)] {
        history.config.max_query_work = budget;
        let mut reference = None;
        for page_bytes in [1, 16, 512] {
            let request = Request {
                generation,
                direction: 0,
                start: 0,
                end,
                page_bytes,
                max_output_bytes: 65536,
                protocol: "modbus".into(),
                ua_security_none: false,
            };
            let mut output = Vec::new();
            let result = analyze(
                &mut history,
                &request,
                Limits::default(),
                &mut output,
                &AtomicBool::new(false),
            );
            let events = String::from_utf8(output).unwrap();
            let parsed = json::lines(&events);
            if end == 512 {
                result.unwrap();
                assert_eq!(json::count_members(&parsed, "kind", "protocol.message"), 1);
                assert!(some_event_data_has(
                    &parsed,
                    &[("start", "14"), ("end", "512")]
                ));
                assert!(events.contains("analysis.complete"));
            } else {
                assert_eq!(result.unwrap_err().field, "query_work");
                assert_eq!(parsed.last().unwrap().at("event.data.consumed_until"), "0");
            }
            assert_eq!(reference.get_or_insert_with(|| events.clone()), &events);
        }
    }
}

#[test]
fn a_paged_gap_emits_one_boundary_with_the_discarded_prefix() {
    let (_temp, mut history, generation) = history_with_gap(Config::default());
    for end in [4, 14] {
        let mut request = Request {
            generation,
            direction: 0,
            start: 0,
            end,
            page_bytes: 14,
            max_output_bytes: 1024 * 1024,
            protocol: "modbus".into(),
            ua_security_none: false,
        };
        let mut expected = None;
        for page in [14, 1, 3] {
            request.page_bytes = page;
            let mut output = Vec::new();
            analyze(
                &mut history,
                &request,
                Limits::default(),
                &mut output,
                &AtomicBool::new(false),
            )
            .unwrap();
            let report = std::str::from_utf8(&output).unwrap();
            let events = json::lines(report);
            assert_eq!(
                json::count_members(&events, "kind", "application.boundary"),
                1
            );
            assert!(some_event_data_has(
                &events,
                &[("start", "2"), ("end", "4")]
            ));
            assert!(report.contains(&pcap_evidence_core::sha256::hex(
                &pcap_evidence_core::sha256::digest(&[10, 20])
            )));
            assert_eq!(report.contains("protocol.message"), end == 14);
            request.max_output_bytes = output.len() as u64;
            assert_eq!(expected.get_or_insert_with(|| output.clone()), &output);
            if end == 14 {
                // Leave room for the boundary and abort, but not the next message.
                let lines: Vec<_> = report.split_inclusive('\n').collect();
                let mut capped = request.clone();
                capped.max_output_bytes = (lines[0].len() + lines[1].len() + 1024) as u64;
                let mut partial = Vec::new();
                let error = analyze(
                    &mut history,
                    &capped,
                    Limits::default(),
                    &mut partial,
                    &AtomicBool::new(false),
                )
                .unwrap_err();
                assert_eq!(error.field, "history_app_output");
                let last = std::str::from_utf8(&partial)
                    .unwrap()
                    .lines()
                    .last()
                    .unwrap();
                let last = json::document(last);
                assert_eq!(last.at("event.sequence"), "3");
                assert_eq!(last.at("event.kind"), "analysis.aborted");
                assert_eq!(last.at("event.data.consumed_until"), "4");
            }
        }
    }
}

#[test]
fn partially_agreeing_observations_preserve_messages_across_pages_and_retries() {
    let temp = scratch!("history-app");
    let adu = [0, 1, 0, 0, 0, 4, 1, 24, 0, 7];
    let first = [adu.as_slice(), &[1, 2, 3], &adu].concat();
    let mut second = first.clone();
    second[10] = 4;
    second[12] = 5;
    let source = temp.write(
        "source.pcap",
        capture(&[
            tcp(false, 100, 0, 2, &[]),
            tcp(false, 101, 0, 0x18, &first),
            tcp(false, 101, 0, 0x18, &second),
        ]),
    );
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
    let end = first.len() as i64;
    let mut reference = None;
    for (page_bytes, intervals) in [(1, 64), (23, 64), (23, 2)] {
        history.config.max_query_intervals = intervals;
        if intervals == 2 {
            assert_eq!(
                history
                    .evidence_range(generation, 0, 0, end)
                    .unwrap_err()
                    .field,
                "query_evidence_references"
            );
        }
        let request = Request {
            generation,
            direction: 0,
            start: 0,
            end,
            page_bytes,
            max_output_bytes: 65536,
            protocol: "modbus".into(),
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
        let events = json::lines(&output);
        assert_eq!(json::count_members(&events, "kind", "protocol.message"), 2);
        for (a, b) in [("10", "11"), ("12", "13")] {
            assert!(some_event_data_has(
                &events,
                &[
                    ("start", a),
                    ("end", b),
                    ("transport_status", "conflicting_bytes")
                ]
            ));
        }
        assert_eq!(reference.get_or_insert_with(|| output.clone()), &output);
    }
}
