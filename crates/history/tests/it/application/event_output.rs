//! What reaches the event writer when the run is cancelled, the output limit is reached, or
//! a write fails.
use super::common::history_with_gap;
use pcap_evidence_history::application::{analyze, Request};
use pcap_evidence_history::Config;
use pcap_evidence_protocols::depth::Limits;
use pcap_evidence_testkit::json;
use std::sync::atomic::AtomicBool;

#[test]
fn cancellation_from_the_event_writer_aborts_at_the_published_prefix() {
    use std::io::{self, Write};
    use std::sync::atomic::Ordering;

    struct CancelOnEvent<'a> {
        flag: &'a AtomicBool,
        trigger: String,
        output: io::BufWriter<Vec<u8>>,
    }
    impl Write for CancelOnEvent<'_> {
        fn write(&mut self, line: &[u8]) -> io::Result<usize> {
            self.output.write_all(line)?;
            if std::str::from_utf8(line).unwrap().contains(&self.trigger) {
                self.flag.store(true, Ordering::Relaxed);
            }
            Ok(line.len())
        }
        fn flush(&mut self) -> io::Result<()> {
            self.output.flush()
        }
    }
    let (_temp, mut history, generation) = history_with_gap(Config::default());
    for (start, end, trigger, until) in [
        (4, 128, "protocol.message", 14),
        (4, 14, "protocol.message", 14),
        (4, 128, "application.boundary", 128),
        (0, 2, "application.incomplete", 2),
    ] {
        let request = Request {
            generation,
            direction: 0,
            start,
            end,
            page_bytes: 16,
            max_output_bytes: 65536,
            protocol: "modbus".into(),
            ua_security_none: false,
        };
        let cancel = AtomicBool::new(false);
        let mut writer = CancelOnEvent {
            flag: &cancel,
            trigger: format!(r#""kind":"{trigger}""#),
            output: io::BufWriter::with_capacity(1024, Vec::new()),
        };
        let result = analyze(
            &mut history,
            &request,
            Limits::default(),
            &mut writer,
            &cancel,
        );
        assert_eq!(result.unwrap_err().field, "history_app_cancelled");
        let events = std::str::from_utf8(writer.output.get_ref()).unwrap();
        let mut lines = events.lines().rev();
        let abort = json::document(lines.next().unwrap());
        assert_eq!(abort.at("event.kind"), "analysis.aborted");
        assert_eq!(
            abort.at("event.data.consumed_until"),
            until.to_string().as_str()
        );
        assert_eq!(
            json::document(lines.next().unwrap()).at("event.kind"),
            trigger
        );
        assert!(!events.contains("analysis.complete"));
    }
}

#[test]
fn completion_output_limit_flushes_accepted_events_to_the_underlying_writer() {
    let (_temp, mut history, generation) = history_with_gap(Config::default());
    let mut request = Request {
        generation,
        direction: 0,
        start: 0,
        end: 14,
        page_bytes: 14,
        max_output_bytes: 65536,
        protocol: "modbus".into(),
        ua_security_none: false,
    };
    let cancel = AtomicBool::new(false);
    let mut complete = Vec::new();
    analyze(
        &mut history,
        &request,
        Limits::default(),
        &mut complete,
        &cancel,
    )
    .unwrap();
    let chain = std::str::from_utf8(&complete).unwrap();
    let terminal = chain.lines().last().unwrap();
    assert_eq!(
        json::document(terminal).at("event.kind"),
        "analysis.complete"
    );
    let prefix_len = chain.len() - terminal.len() - 1;

    for cap in [prefix_len, complete.len() - 1, complete.len()] {
        request.max_output_bytes = cap as u64;
        let mut writer = std::io::BufWriter::with_capacity(2 * complete.len(), Vec::new());
        let result = analyze(
            &mut history,
            &request,
            Limits::default(),
            &mut writer,
            &cancel,
        );
        let expected = if cap == complete.len() {
            result.unwrap();
            &complete[..]
        } else {
            assert_eq!(result.unwrap_err().field, "history_app_output");
            &complete[..prefix_len]
        };
        assert!(writer.buffer().is_empty());
        assert_eq!(writer.get_ref().as_slice(), expected);
    }
}

#[test]
fn torn_event_stops_writes_and_flushes_the_accepted_prefix() {
    use std::io::{self, Write};

    struct FailOnce {
        at: usize,
        bytes: Vec<u8>,
        failed: bool,
        writes_after_error: usize,
        flushes: usize,
    }
    impl Write for FailOnce {
        fn write(&mut self, bytes: &[u8]) -> io::Result<usize> {
            if self.failed {
                self.writes_after_error += 1;
                return self.bytes.write(bytes);
            }
            let remaining = self.at - self.bytes.len();
            if remaining == 0 {
                self.failed = true;
                return Err(io::Error::other("injected write failure"));
            }
            self.bytes.write(&bytes[..bytes.len().min(remaining)])
        }

        fn flush(&mut self) -> io::Result<()> {
            self.flushes += 1;
            Ok(())
        }
    }

    let (_temp, mut history, generation) = history_with_gap(Config::default());
    let mut request = Request {
        generation,
        direction: 0,
        start: 0,
        end: 14,
        page_bytes: 14,
        max_output_bytes: 65536,
        protocol: "modbus".into(),
        ua_security_none: false,
    };
    for (range_end, cancelled) in [(14, false), (2, false), (14, true)] {
        request.end = range_end;
        request.max_output_bytes = 65536;
        let cancel = AtomicBool::new(cancelled);
        let mut reference = Vec::new();
        let outcome = analyze(
            &mut history,
            &request,
            Limits::default(),
            &mut reference,
            &cancel,
        );
        if cancelled {
            assert_eq!(outcome.unwrap_err().field, "history_app_cancelled");
        } else {
            outcome.unwrap();
        }
        let mut end = 0;
        for line in reference.split_inclusive(|&b| b == b'\n') {
            end += line.len();
            request.max_output_bytes = end as u64;
            // The full event fits the cap, but the sink fails partway through its digest.
            let mut sink = FailOnce {
                at: end - 32,
                bytes: Vec::new(),
                failed: false,
                writes_after_error: 0,
                flushes: 0,
            };
            let err = analyze(
                &mut history,
                &request,
                Limits::default(),
                &mut sink,
                &cancel,
            )
            .unwrap_err();
            assert_eq!(err.code, pcap_evidence_core::ErrorCode::Io);
            assert_eq!(err.detail, "injected write failure");
            assert_eq!(sink.writes_after_error, 0);
            assert_eq!(sink.bytes.as_slice(), &reference[..end - 32]);
            assert!(sink.bytes.len() as u64 <= request.max_output_bytes);
            assert_eq!(sink.flushes, 1);
        }
    }
}
