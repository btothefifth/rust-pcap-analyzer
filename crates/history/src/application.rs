//! Finalized disk history -> bounded stateful application interpretation.
//! Does not assert complete endpoint execution or repair an ambiguous transport.
use crate::generation::GenerationId;
use crate::query::{History, PieceStatus};
use pcap_evidence_core::{json::Json, sha256, Error, ErrorCode, Result};
use pcap_evidence_protocols::depth::{continuation::Parser, Context, Limits, Report};
use std::io::Write;
/// The claims of the `analysis.complete` event's data, in output order: what
/// a completed analysis does not establish. Every value is `false`.
const COMPLETE_CLAIMS: &[(&str, bool)] = &[("complete_endpoint_history_claimed", false)];

#[derive(Clone, Debug)]
pub struct Request {
    pub generation: GenerationId,
    pub direction: u8,
    pub start: i64,
    pub end: i64,
    pub page_bytes: usize,
    pub max_output_bytes: u64,
    pub protocol: String,
    pub ua_security_none: bool,
}
struct Boundary {
    start: i64,
    end: i64,
    status: PieceStatus,
    discarded: Report,
}

impl Boundary {
    fn emit(self, publish: &mut impl FnMut(&'static str, Json, i64) -> Result<()>) -> Result<()> {
        publish(
            "application.boundary",
            Json::object([
                ("start", self.start.to_string().into()),
                ("end", self.end.to_string().into()),
                ("transport_status", self.status.as_str().into()),
                ("report", self.discarded.json()),
            ]),
            self.end,
        )
    }
}

fn page_limit(error: &Error) -> bool {
    error.code == ErrorCode::LimitExceeded
        && matches!(
            error.field,
            "query_work"
                | "query_scan"
                | "query_intervals"
                | "query_evidence_references"
                | "report_bytes"
        )
}

pub fn analyze<W: Write>(
    history: &mut History,
    request: &Request,
    l: Limits,
    output: &mut W,
    cancel: &std::sync::atomic::AtomicBool,
) -> Result<()> {
    if request.start >= request.end
        || request.direction > 1
        || request.page_bytes == 0
        || request.page_bytes > history.config.max_query_bytes
    {
        return Err(Error::limit("history_application_request"));
    }
    let mut parser = Parser::new(
        &request.protocol,
        l.clone(),
        Context {
            ua_security_none: request.ua_security_none,
            ..Context::default()
        },
    )?;
    let capture_sha256 = history.identity.sha256;
    let mut seq = 0u64;
    let mut written = 0u64;
    let mut chain = [0u8; 32];
    let mut write_error: Option<Error> = None;
    let mut emit = |kind: &'static str, data: Json| -> Result<()> {
        // After a short write followed by an error the sink can end mid-record.
        // Even an abort marker would corrupt that line.
        if let Some(error) = &write_error {
            return Err(error.clone());
        }
        let next_seq = seq
            .checked_add(1)
            .ok_or_else(|| Error::limit("history_app_sequence"))?;
        let body = Json::object([
            ("schema", "pcap-evidence.history-app.v1".into()),
            ("sequence", next_seq.to_string().into()),
            ("kind", kind.into()),
            ("capture_sha256", sha256::hex(&capture_sha256).into()),
            ("generation", request.generation.to_string().into()),
            ("direction", request.direction.into()),
            ("data", data),
        ]);
        let raw = body.encode_bounded(l.output_bytes)?;
        let mut h = sha256::Sha256::new();
        h.update(b"pcap-evidence/history-app/v1\0");
        h.update(&chain);
        h.update(raw.as_bytes());
        let next = h.finalize();
        let line = Json::object([
            ("event", body),
            ("previous_sha256", sha256::hex(&chain).into()),
            ("event_sha256", sha256::hex(&next).into()),
        ])
        .encode_bounded_line(l.output_bytes)?;
        let next_written = written
            .checked_add(line.len() as u64)
            .filter(|n| *n <= request.max_output_bytes)
            .ok_or_else(|| Error::limit("history_app_output"))?;
        if let Err(e) = output.write_all(line.as_bytes()) {
            let error = Error::io(e);
            write_error = Some(error.clone());
            return Err(error);
        }
        seq = next_seq;
        written = next_written;
        chain = next;
        Ok(())
    };
    if let Err(error) = emit(
        "analysis.start",
        Json::object([
            ("source_range_start", request.start.to_string().into()),
            ("source_range_end", request.end.to_string().into()),
            ("protocol_hypothesis", request.protocol.clone().into()),
            ("input", "sealed_integrity_checked_history".into()),
            ("semantic_replay_verified", false.into()),
            ("page_boundaries_reset_protocol", false.into()),
        ]),
    ) {
        if write_error.is_some() {
            output.flush()?;
        }
        return Err(error);
    }
    let check_cancelled = || {
        if cancel.load(std::sync::atomic::Ordering::Relaxed) {
            Err(Error::limit("history_app_cancelled"))
        } else {
            Ok(())
        }
    };
    let mut completed_until = request.start;
    let mut publish = |kind, data, through| {
        check_cancelled()?;
        emit(kind, data)?;
        completed_until = through;
        check_cancelled()
    };
    let mut remaining_frames = l.elements;
    let mut at = request.start;
    let mut boundary: Option<Boundary> = None;
    let read_result = (|| -> Result<()> {
        check_cancelled()?;
        if request.start.abs_diff(request.end) > history.config.max_query_work {
            return Err(Error::limit("history_app_range_work"));
        }
        let mut page_bytes = request.page_bytes;
        while at < request.end {
            check_cancelled()?;
            let width = at.abs_diff(request.end).min(page_bytes as u64) as usize;
            let pieces = match history.evidence_page(
                request.generation,
                request.direction,
                at,
                request.end,
                width,
            ) {
                Ok(pieces) => pieces,
                Err(error) if width > 1 && page_limit(&error) => {
                    // A refused read produced no pieces. Keep the smaller size
                    // for later reads so a selection only pays for each retry once.
                    page_bytes = width / 2;
                    continue;
                }
                Err(error) => return Err(error),
            };
            for p in pieces {
                check_cancelled()?;
                at = p.end;
                if let Some(gap) = &mut boundary {
                    if p.bytes.is_none() && gap.end == p.start && gap.status == p.status {
                        gap.end = p.end;
                        continue;
                    }
                }
                if let Some(gap) = boundary.take() {
                    gap.emit(&mut publish)?;
                }
                if let Some(bytes) = p.bytes {
                    parser.feed_with_quota(
                        p.start,
                        &bytes,
                        &mut remaining_frames,
                        &mut |record| {
                            publish(
                                "protocol.message",
                                Json::object([
                                    (
                                        "available_at_frame",
                                        record.available_at_frame.to_string().into(),
                                    ),
                                    (
                                        "last_input_stream_start",
                                        record.stream_start.to_string().into(),
                                    ),
                                    (
                                        "last_input_stream_end",
                                        record.stream_end.to_string().into(),
                                    ),
                                    ("report", record.report.json()),
                                ]),
                                record.stream_end,
                            )
                        },
                    )?;
                } else {
                    boundary = Some(Boundary {
                        start: p.start,
                        end: p.end,
                        status: p.status,
                        discarded: parser.cut("transport_gap_conflict_or_ambiguous_placement")?,
                    });
                }
            }
        }
        Ok(())
    })();
    let result = (|| -> Result<()> {
        if let Some(gap) = boundary {
            gap.emit(&mut publish)?;
        }
        read_result?;
        check_cancelled()?;
        if let Some(report) = parser.finish()? {
            publish("application.incomplete", report.json(), request.end)?;
        }
        check_cancelled()
    })();
    let terminal = match result {
        Ok(()) => emit(
            "analysis.complete",
            Json::object(
                std::iter::once(("selected_range_consumed", true.into())).chain(
                    COMPLETE_CLAIMS
                        .iter()
                        .map(|&(key, value)| (key, Json::Bool(value))),
                ),
            ),
        ),
        Err(e) => {
            let _ = emit(
                "analysis.aborted",
                Json::object([
                    ("error", e.code.as_str().into()),
                    ("field", e.field.into()),
                    ("consumed_until", completed_until.to_string().into()),
                ]),
            );
            Err(e)
        }
    };
    output.flush()?;
    write_error.map_or(terminal, Err)
}

#[cfg(test)]
mod tests {
    use super::COMPLETE_CLAIMS;
    use pcap_evidence_testkit::json::{self, Value};
    use std::path::Path;

    /// Every `analysis.complete` event in the history-app goldens carries
    /// exactly the claims of [`COMPLETE_CLAIMS`], in order.
    #[test]
    fn completed_analyses_carry_exactly_the_claims_table() {
        fn files(dir: &Path, out: &mut Vec<std::path::PathBuf>) {
            for entry in std::fs::read_dir(dir).unwrap() {
                let path = entry.unwrap().path();
                if path.is_dir() {
                    files(&path, out);
                } else {
                    out.push(path);
                }
            }
        }
        let mut cases = Vec::new();
        files(
            &Path::new(env!("CARGO_MANIFEST_DIR")).join("../../golden/history-app"),
            &mut cases,
        );
        let mut completed = 0;
        for case in cases {
            let case = json::document(std::fs::read(&case).unwrap());
            let Some(output) = case.member("output").and_then(Value::as_str) else {
                continue;
            };
            for line in json::lines(output) {
                if line.str_at("event.kind") != "analysis.complete" {
                    continue;
                }
                completed += 1;
                let data = line.at("event.data").as_object().unwrap();
                let claims: Vec<(&str, Option<bool>)> = data
                    .iter()
                    .filter(|(key, _)| key != "selected_range_consumed")
                    .map(|(key, value)| (key.as_str(), value.as_bool()))
                    .collect();
                let expected: Vec<(&str, Option<bool>)> = COMPLETE_CLAIMS
                    .iter()
                    .map(|&(key, value)| (key, Some(value)))
                    .collect();
                assert_eq!(claims, expected);
            }
        }
        assert!(completed > 0, "no completed analysis in the goldens");
        assert!(COMPLETE_CLAIMS.iter().all(|(_, value)| !value));
    }
}
