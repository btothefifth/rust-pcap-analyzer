//! Replay just the visible prefix. A window closed here only belongs to this preview.
use super::recording::Recording;
use crate::{Args, EventFormat};
use pcap_evidence_core::{cli::usage, hex, json::Json, publish::ByteBudget, Error, Result};
use pcap_evidence_product::registry;
use pcap_evidence_stream::{
    events::validate_ndjson, runner::analyze_with_records, Event, EventKind, EventSink,
};
use std::{
    fs::{self, File},
    io::{self, BufReader, Read, Write},
};

pub(crate) fn show(args: &Args) -> Result<()> {
    if args.output.is_some()
        || args.format != EventFormat::Ndjson
        || args.overlay.register_map.is_some()
    {
        return Err(usage(
            "preview writes provisional NDJSON to stdout and does not accept overlays",
        ));
    }
    validate_ndjson(&args.run, args.c.max_event_bytes)?;
    let registry = registry::registry(&args.c, &args.profile)?;
    let path = args.path.join("capture.pcapng.partial");
    if args.path.join("receipt.json").try_exists()? || !fs::symlink_metadata(&path)?.is_file() {
        return Err(usage(
            "preview requires a regular uncommitted capture.pcapng.partial",
        ));
    }
    let input = File::open(path)?;
    let size = input.metadata()?.len();
    if size > args.c.max_source_bytes {
        return Err(Error::limit("preview_source_bytes"));
    }
    let mut output = Preview {
        run: &args.run,
        sequence: 0,
        scratch: String::new(),
        limit: args.c.max_event_bytes,
        writer: ByteBudget {
            inner: io::stdout().lock(),
            remaining: args.max_output,
        },
    };
    let mut source = Recording::new(io::sink());
    let summary = analyze_with_records(
        BufReader::new(input.take(size)),
        args.c.clone(),
        &registry,
        &mut args.product(&mut output),
        |record| source.record(record),
    )?;
    let statistics = source.finish(size)?;
    output.end(Json::object([
        ("source_bytes", Json::int(size)),
        ("source_sha256", hex::encode(&summary.source_sha256).into()),
        ("packets", Json::int(summary.packets)),
        ("events", Json::int(output.sequence)),
        ("statistics", statistics),
    ]))?;
    output.writer.flush()?;
    Ok(())
}

struct Preview<'a, W: Write> {
    run: &'a str,
    sequence: u64,
    scratch: String,
    limit: usize,
    writer: ByteBudget<W>,
}

impl<W: Write> Preview<'_, W> {
    fn end(&mut self, data: Json) -> Result<()> {
        let line = Json::object([
            ("schema", "pcap-evidence.live-preview.v1".into()),
            ("provisional", true.into()),
            ("kind", "preview.end".into()),
            ("data", data),
        ])
        .encode_bounded_line(self.limit)?;
        self.writer.write_all(line.as_bytes())?;
        Ok(())
    }
}

impl<W: Write> EventSink for Preview<'_, W> {
    fn run_id(&self) -> &str {
        self.run
    }
    fn emit(&mut self, event: &Event) -> Result<u64> {
        let seq = self
            .sequence
            .checked_add(1)
            .ok_or_else(|| Error::limit("event_sequence"))?;
        if !matches!(
            event.kind(),
            EventKind::CaptureComplete | EventKind::CaptureAborted
        ) {
            const PREFIX: &[u8] = br#"{"schema":"pcap-evidence.live-preview.v1","provisional":true,"kind":"preview.event","data":"#;
            const SUFFIX: &[u8] = b"}\n";
            let remaining = usize::try_from(self.writer.remaining).unwrap_or(usize::MAX);
            let limit = self
                .limit
                .min(remaining)
                .checked_sub(PREFIX.len() + SUFFIX.len())
                .ok_or_else(|| Error::limit("preview_output"))?;
            event.encode_into(self.run, seq, &mut self.scratch, limit)?;
            self.writer.write_all(PREFIX)?;
            self.writer.write_all(self.scratch.as_bytes())?;
            self.writer.write_all(SUFFIX)?;
            self.sequence = seq;
        }
        Ok(seq)
    }
}
