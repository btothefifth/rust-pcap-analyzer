//! Opt-in register interpretations are a bounded snapshot beside a completed
//! stream. Both consumers see exactly the same bytes. Without a map the source
//! remains incremental and no additional capture storage is allocated.
use crate::{Error, ErrorCode, Result};
use pcap_evidence_bundle::{
    mapped_capture,
    model::{Maps, MAX_MODEL_BYTES},
    render, MAX_BYTES,
};
use pcap_evidence_core::{cli::usage, publish::read_bounded, sha256};
use pcap_evidence_stream::{
    analyze_reader,
    events::{DiagnosticDetail, Payload},
    CapturedPacket, Event, EventSink, Registry, StreamConfig, Summary,
};
use std::{
    fs::File,
    io::{BufReader, Read},
    path::PathBuf,
};

#[derive(Default)]
pub struct Options {
    pub register_map: Option<PathBuf>,
    pub capture_point: Option<String>,
}

impl Options {
    pub fn validate(&self, config: &StreamConfig) -> Result<()> {
        if self.register_map.is_none() {
            if self.capture_point.is_some() {
                return Err(usage("--capture-point requires --register-map"));
            }
            return Ok(());
        }
        if self
            .capture_point
            .as_ref()
            .is_some_and(|s| s.is_empty() || s.len() > 4096)
        {
            return Err(usage("capture point must be 1 to 4096 bytes"));
        }
        // mapped_capture uses the default snapshot decoder settings. Output
        // format, payload display and budgets never select a different parser.
        let base = &config.base;
        let defaults = StreamConfig::default();
        if config.allow_port_hints
            || base.parse_mode != defaults.base.parse_mode
            || base.overlap_policy != defaults.base.overlap_policy
            || base.checksum_policy != defaults.base.checksum_policy
            || base.idle_timeout_ns != defaults.base.idle_timeout_ns
            || base.modbus_ports != defaults.base.modbus_ports
            || base.dnp3_ports != defaults.base.dnp3_ports
            || base.iec104_ports != defaults.base.iec104_ports
        {
            return Err(usage(
                "register maps require default decoding policies and ports",
            ));
        }
        Ok(())
    }

    pub fn source_limit(&self, max: u64) -> u64 {
        if self.register_map.is_some() {
            max.min(MAX_BYTES as u64)
        } else {
            max
        }
    }

    pub fn analyze(
        &self,
        file: File,
        config: StreamConfig,
        registry: &Registry,
        sink: &mut dyn EventSink,
    ) -> Result<(Summary, Option<String>)> {
        self.validate(&config)?;
        let Some(path) = &self.register_map else {
            return Ok((
                analyze_reader(BufReader::new(file), config, registry, sink)?,
                None,
            ));
        };
        let meta = path.metadata()?;
        if !meta.is_file() {
            return Err(usage("register map must be a regular file"));
        }
        if meta.len() > MAX_MODEL_BYTES as u64 {
            return Err(Error::limit("map_bytes"));
        }
        let raw = read_bounded(path, MAX_MODEL_BYTES)?;
        let maps = Maps::parse(
            std::str::from_utf8(&raw).map_err(|_| usage("register map must be UTF-8"))?,
        )?;
        let limit = self.source_limit(config.max_source_bytes);
        if file.metadata()?.len() > limit {
            return Err(Error::limit("source_bytes"));
        }
        let mut bytes = Vec::new();
        file.take(limit + 1).read_to_end(&mut bytes)?;
        if bytes.len() as u64 > limit {
            return Err(Error::limit("source_bytes"));
        }
        let mut observed = Observed { sink, cut: None };
        let summary = analyze_reader(
            BufReader::new(bytes.as_slice()),
            config,
            registry,
            &mut observed,
        )?;
        if summary.source_bytes != bytes.len() as u64
            || summary.source_sha256 != sha256::digest(&bytes)
        {
            return Err(Error::new(
                ErrorCode::SourceMismatch,
                0,
                "overlay_source",
                "snapshot differs from the completed stream",
            ));
        }
        if let Some(reason) = observed.cut {
            return Err(Error::new(
                ErrorCode::InvalidIndex,
                0,
                "overlay_boundary",
                reason,
            ));
        }
        let point = self.capture_point.as_deref().unwrap_or("local");
        let rows = mapped_capture(&bytes, None, true, &maps, point)?;
        Ok((summary, Some(render(rows)?)))
    }
}

/// An independent snapshot can bridge discarded history. Refuse its use on
/// an actual stream cut or dropped input, even if multiple windows were for
/// different endpoints. Separate windows closing normally at EOF are fine.
struct Observed<'a> {
    sink: &'a mut dyn EventSink,
    cut: Option<&'static str>,
}

impl EventSink for Observed<'_> {
    fn run_id(&self) -> &str {
        self.sink.run_id()
    }
    fn emit(&mut self, event: &Event) -> Result<u64> {
        let reason = match &event.data {
            Payload::Boundary(b) if b.reason != "eof" => Some(b.reason),
            Payload::Diagnostic(d)
                if matches!(d.detail, DiagnosticDetail::Layer("ip_fragments"))
                    || matches!(
                        d.reason,
                        "segment_or_fragment_provenance_exceeds_window_budget"
                            | "fragment_context_evicted"
                            | "fragment_context_reset"
                    ) =>
            {
                Some(d.reason)
            }
            _ => None,
        };
        self.cut = self.cut.or(reason);
        self.sink.emit(event)
    }
    fn emit_packet(&mut self, event: &Event, packet: &CapturedPacket<'_>) -> Result<u64> {
        self.sink.emit_packet(event, packet)
    }
}

/// An interpretations file spends the same output allowance as wire events.
pub fn check_budget(document: &str, remaining: u64) -> Result<()> {
    if document.len() as u64 > remaining {
        return Err(Error::limit("output_bytes"));
    }
    Ok(())
}
