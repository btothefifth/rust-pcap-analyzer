use pcap_evidence_core::{
    capture::{Interface, Record, RecordKind},
    json::Json,
    Error, ErrorCode, Result,
};
use std::io::{BufWriter, Write};

pub(super) struct Recording<W: Write> {
    raw: BufWriter<W>,
    interface: Option<Interface>,
    last_stats: Option<u64>,
    counters: [Option<u64>; 5],
    truncated: u64,
    bytes: u64,
}

impl<W: Write> Recording<W> {
    pub(super) fn new(writer: W) -> Self {
        Self {
            raw: BufWriter::with_capacity(65536, writer),
            interface: None,
            last_stats: None,
            counters: [None; 5],
            truncated: 0,
            bytes: 0,
        }
    }

    pub(super) fn record(&mut self, record: &Record<'_>) -> Result<()> {
        match record.kind() {
            RecordKind::Section { id: 0, .. } => (),
            RecordKind::Interface(interface) if interface.id == 0 => {
                self.interface = Some(interface.clone());
            }
            RecordKind::Packet(meta) if self.interface.is_some() => {
                self.truncated += u64::from(meta.captured_len < meta.original_len);
            }
            RecordKind::Statistics { interface: 0, .. } => {
                self.counters = counters(record)?;
                self.last_stats = Some(record.offset());
            }
            _ => {
                return Err(Error::new(
                    ErrorCode::InvalidLength,
                    record.offset(),
                    "live_source",
                    "expected one PCAPNG section with one local interface, packets and statistics",
                ))
            }
        }
        self.raw.write_all(record.raw())?;
        self.bytes += record.raw().len() as u64;
        Ok(())
    }

    pub(super) fn finish(mut self, size: u64) -> Result<Json> {
        let interface = self.interface.ok_or_else(|| {
            Error::new(
                ErrorCode::MissingInterface,
                0,
                "live_source",
                "dumpcap supplied no interface",
            )
        })?;
        if self.bytes != size {
            return Err(Error::new(
                ErrorCode::SourceMismatch,
                self.bytes,
                "live_source",
                "recorded length disagrees with consumed capture",
            ));
        }
        self.raw.flush()?;
        let [received, dropped, accepted, os_dropped, delivered] = self.counters;
        Ok(Json::object([
            ("link_type", interface.link_type.into()),
            ("snaplen", interface.snaplen.into()),
            ("truncated_packets", Json::int(self.truncated)),
            ("statistics_record_offset", Json::opt_int(self.last_stats)),
            ("isb_ifrecv", Json::opt_int(received)),
            ("isb_ifdrop", Json::opt_int(dropped)),
            ("isb_filteraccept", Json::opt_int(accepted)),
            ("isb_osdrop", Json::opt_int(os_dropped)),
            ("isb_usrdeliv", Json::opt_int(delivered)),
        ]))
    }
}

// PCAPNG ISB counters are cumulative snapshots. Missing values in the last
// block are unknown even when an earlier block supplied a value.
fn counters(record: &Record<'_>) -> Result<[Option<u64>; 5]> {
    let mut values = [None; 5];
    for option in record.options() {
        if !(4..=8).contains(&option.code) {
            continue;
        }
        let slot = &mut values[usize::from(option.code - 4)];
        let value = record
            .option_value(option)
            .filter(|v| v.len() == 8 && slot.is_none())
            .ok_or_else(|| {
                Error::new(
                    ErrorCode::InvalidOption,
                    record.offset(),
                    "live_statistics",
                    "duplicate or malformed interface counter",
                )
            })?;
        *slot = Some(record.endian().u64(value));
    }
    Ok(values)
}
