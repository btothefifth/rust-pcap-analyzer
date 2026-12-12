//! Record and analyze one finite local capture. Only receipt.json commits a run.
pub(super) mod preview;
mod provider;
mod recording;

use crate::{Args, EventFormat};
use pcap_evidence_core::{
    cli::usage,
    hex,
    json::Json,
    publish::{self, ByteBudget, Staged},
    Error, ErrorCode, Result,
};
use pcap_evidence_product::registry;
use pcap_evidence_stream::{runner::analyze_with_records, NdjsonSink};
use std::{
    fs::DirBuilder,
    io::{BufReader, BufWriter, LineWriter, Write},
};

pub(super) struct Options {
    allowed: bool,
    flush_records: bool,
    interface: String,
    seconds: u64,
    filter: Option<String>,
    all: bool,
    snaplen: u32,
    buffer_mib: u32,
}

impl Default for Options {
    fn default() -> Self {
        Self {
            allowed: false,
            flush_records: false,
            interface: String::new(),
            seconds: 0,
            filter: None,
            all: false,
            snaplen: 262144,
            buffer_mib: 4,
        }
    }
}

impl Options {
    pub(super) fn set(&mut self, flag: &str, value: &str) -> Result<()> {
        match flag {
            "--allow-live-capture" => self.allowed = true,
            "--interface" => self.interface = value.into(),
            "--filter" => self.filter = Some(value.into()),
            "--flush-records" => self.flush_records = true,
            "--all-packets" => self.all = true,
            "--duration" => self.seconds = value.parse().map_err(|_| usage("invalid duration"))?,
            "--snaplen" => self.snaplen = value.parse().map_err(|_| usage("invalid snaplen"))?,
            "--buffer-mib" => {
                self.buffer_mib = value.parse().map_err(|_| usage("invalid buffer size"))?
            }
            _ => return Err(usage("unknown live option")),
        }
        Ok(())
    }

    pub(super) fn validate(&self, args: &Args) -> Result<()> {
        pcap_evidence_stream::events::validate_ndjson(&args.run, args.c.max_event_bytes)?;
        if !self.allowed {
            return Err(usage("live requires --allow-live-capture"));
        }
        if !local_interface(&self.interface) {
            return Err(usage(
                "specify a single local --interface name or dumpcap index",
            ));
        }
        if self.all == self.filter.is_some()
            || self.filter.as_ref().is_some_and(|f| {
                f.trim().is_empty() || f.len() > 4096 || f.chars().any(char::is_control)
            })
        {
            return Err(usage(
                "choose --filter BPF (1 to 4096 bytes) or --all-packets",
            ));
        }
        if !(1..=86400).contains(&self.seconds)
            || !(1..=262144).contains(&self.snaplen)
            || !(1..=128).contains(&self.buffer_mib)
            || args.max_packets > i32::MAX as u64
        {
            return Err(usage("live requires --duration 1..86400, snaplen 1..262144, buffer 1..128 MiB, and at most 2147483647 packets"));
        }
        if args.output.is_some()
            || args.format != EventFormat::Ndjson
            || args.overlay.register_map.is_some()
        {
            return Err(usage("live writes PCAPNG and NDJSON under NEW_DIR; use analyze for separate outputs or register maps"));
        }
        Ok(())
    }

    pub(super) fn capture(&self, args: &Args) -> Result<()> {
        let registry = registry::registry(&args.c, &args.profile)?;
        let mut directory = DirBuilder::new();
        #[cfg(unix)]
        {
            use std::os::unix::fs::DirBuilderExt;
            directory.mode(0o700);
        }
        directory.create(&args.path).map_err(|e| {
            if e.kind() == std::io::ErrorKind::AlreadyExists {
                Error::new(
                    ErrorCode::OutputExists,
                    0,
                    "live_directory",
                    "live output must be a new directory",
                )
            } else {
                e.into()
            }
        })?;
        let mut files = Staged::new(&args.path)?;
        let mut capture = recording::Recording::new(BufWriter::with_capacity(
            if self.flush_records { 0 } else { 65536 },
            files.create("capture.pcapng")?,
        ));
        let output = ByteBudget {
            inner: LineWriter::new(files.create("events.ndjson")?),
            remaining: args.max_output,
        };
        let mut events = NdjsonSink::new(output, args.run.clone(), args.c.max_event_bytes)?;
        let mut product = args.product(&mut events);
        let provider = provider::start(self, args.max_packets)?;
        let summary = analyze_with_records(
            BufReader::with_capacity(65536, provider),
            args.c.clone(),
            &registry,
            &mut product,
            |record| capture.record(record),
        )?;
        let count = product.emitted;
        let stats = capture.finish(summary.source_bytes)?;
        let tip = events.chain_tip();
        let event_bytes = args.max_output - events.finish()?.remaining;
        let receipt = Json::object([
            ("schema", "pcap-evidence.live.v1".into()),
            ("provider", "dumpcap".into()),
            ("interface", self.interface.clone().into()),
            ("promiscuous_requested", false.into()),
            (
                "filter",
                self.filter.clone().map_or(Json::Null, Json::string),
            ),
            ("duration_limit_seconds", Json::int(self.seconds)),
            ("packet_limit", Json::int(args.max_packets)),
            ("source_byte_limit", Json::int(args.c.max_source_bytes)),
            ("event_byte_limit", Json::int(args.max_output)),
            ("requested_snaplen", self.snaplen.into()),
            ("requested_buffer_mib", self.buffer_mib.into()),
            ("profile", args.profile.clone().into()),
            ("run_id", args.run.clone().into()),
            ("source_sha256", hex::encode(&summary.source_sha256).into()),
            ("source_bytes", Json::int(summary.source_bytes)),
            ("packets", Json::int(summary.packets)),
            ("statistics", stats),
            ("events", Json::int(count)),
            ("events_bytes", Json::int(event_bytes)),
            ("last_event_sha256", hex::encode(&tip).into()),
            ("lossless_capture_established", false.into()),
        ])
        .encode_bounded_line(32768)?;
        files.write("receipt.json", receipt.as_bytes())?;
        files.publish()?;
        publish::sync_directory(
            args.path
                .parent()
                .filter(|d| !d.as_os_str().is_empty())
                .unwrap_or(std::path::Path::new(".")),
        )
        .map_err(|e| committed("parent directory sync", e))?;
        std::io::stdout()
            .lock()
            .write_all(receipt.as_bytes())
            .map_err(|e| committed("receipt on stdout", e))?;
        Ok(())
    }
}

fn committed(action: &str, error: impl std::fmt::Display) -> Error {
    Error::new(
        ErrorCode::Io,
        0,
        "output_committed",
        format!("live capture published, {action} failed: {error}"),
    )
}

fn local_interface(s: &str) -> bool {
    !s.is_empty()
        && s.len() <= 255
        && !s.starts_with(['-', '.'])
        && s.bytes()
            .all(|c| c.is_ascii_alphanumeric() || b"_.-".contains(&c))
        && (!s.bytes().all(|c| c.is_ascii_digit()) || s.parse::<u32>().is_ok_and(|n| n > 0))
}
