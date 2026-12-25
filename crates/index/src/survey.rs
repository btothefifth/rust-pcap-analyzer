//! What a sealed capture says about itself, from one pass over its records.
//!
//! A [declaration](crate::chain::declaration) names the interfaces of every
//! file before the index reads it. Whoever writes one for a recorder learns
//! them here, with the bytes the file had at that moment.
use crate::{Error, ErrorCode, IndexConfig, Result};
use pcap_evidence_core::capture::{CaptureReader, Format, HashReader, Record, RecordKind};
use pcap_evidence_core::hex;
use pcap_evidence_core::json::Json;
use std::fs::File;
use std::io;
use std::path::Path;

const IF_NAME: u16 = 2;
const ISB_IFRECV: u16 = 4;
const ISB_IFDROP: u16 = 5;
const ISB_OSDROP: u16 = 7;

struct Interface {
    section: u32,
    id: u32,
    link_type: u32,
    name: Option<String>,
    packets: u64,
    /// Received, dropped by the interface and dropped by the system, from the
    /// last statistics block. The recorder counts from the start of its run,
    /// which is not the start of this file.
    counters: [Option<u64>; 3],
}

impl Interface {
    fn json(&self) -> Json {
        let [received, dropped, os_dropped] = self.counters;
        Json::object([
            ("section", self.section.into()),
            ("interface", self.id.into()),
            ("link_type", self.link_type.into()),
            ("name", self.name.clone().map_or(Json::Null, Json::string)),
            ("packets", Json::int(self.packets)),
            ("isb_ifrecv", Json::opt_int(received)),
            ("isb_ifdrop", Json::opt_int(dropped)),
            ("isb_osdrop", Json::opt_int(os_dropped)),
        ])
    }
}

/// The name as a declaration has to repeat it.
fn name(record: &Record<'_>) -> Result<Option<String>> {
    let unusable = |message| {
        Error::new(
            ErrorCode::InvalidOption,
            record.offset(),
            "interface_name",
            message,
        )
    };
    let mut found = record.options().iter().filter(|o| o.code == IF_NAME);
    let Some(option) = found.next() else {
        return Ok(None);
    };
    if found.next().is_some() {
        return Err(unusable("an interface has two names"));
    }
    let bytes = record
        .option_value(option)
        .ok_or_else(|| unusable("the interface name is cut off"))?;
    let text = std::str::from_utf8(bytes).map_err(|_| unusable("the name is not UTF-8"))?;
    Ok(Some(text.to_owned()))
}

/// Only whole values count. A recorder that writes none reports nothing.
fn counters(record: &Record<'_>) -> [Option<u64>; 3] {
    [ISB_IFRECV, ISB_IFDROP, ISB_OSDROP].map(|code| {
        let option = record.options().iter().find(|o| o.code == code)?;
        let value = record.option_value(option).filter(|v| v.len() == 8)?;
        Some(record.endian().u64(value))
    })
}

/// Read a capture once and describe it. Only the reader's settings of the
/// configuration matter.
pub fn survey(source: &Path, config: &IndexConfig) -> Result<Json> {
    let reader = HashReader::new(File::open(source)?, config.max_source_bytes);
    let reader = io::BufReader::with_capacity(64 << 10, reader);
    let mut reader = CaptureReader::new(reader, config.reader_limits(), config.parse_mode)?;
    let mut format = None;
    let mut section = 0;
    let mut interfaces: Vec<Interface> = Vec::new();
    // Where the interfaces of the current section start.
    let mut start = 0;
    let (mut packets, mut cut, mut untimed) = (0u64, 0u64, 0u64);
    let mut span: Option<(i128, i128)> = None;
    let result = (|| -> Result<()> {
        while let Some(record) = reader.next_record()? {
            match record.kind() {
                RecordKind::LegacyHeader(h) => {
                    format = Some(Format::Pcap);
                    interfaces.push(Interface {
                        section: 0,
                        id: 0,
                        link_type: h.link_word & 0xffff,
                        name: None,
                        packets: 0,
                        counters: [None; 3],
                    });
                }
                RecordKind::Section { id, .. } => {
                    format = Some(Format::PcapNg);
                    section = *id;
                    start = interfaces.len();
                }
                RecordKind::Interface(i) => {
                    if interfaces.len() >= config.max_metadata_records {
                        return Err(Error::limit("survey_interfaces"));
                    }
                    interfaces.push(Interface {
                        section,
                        id: i.id,
                        link_type: i.link_type,
                        name: name(&record)?,
                        packets: 0,
                        counters: [None; 3],
                    });
                }
                RecordKind::Packet(meta) => {
                    packets += 1;
                    cut += u64::from(meta.captured_len < meta.original_len);
                    if let Some(i) = interfaces.get_mut(start + meta.interface as usize) {
                        i.packets += 1;
                    }
                    match meta.timestamp.and_then(|t| t.unix_nanos().ok()) {
                        None => untimed += 1,
                        Some(now) => {
                            let (first, last) = span.unwrap_or((now, now));
                            span = Some((first.min(now), last.max(now)));
                        }
                    }
                }
                RecordKind::Statistics { interface, .. } => {
                    if let Some(i) = interfaces.get_mut(start + *interface as usize) {
                        i.counters = counters(&record);
                    }
                }
                _ => {}
            }
        }
        Ok(())
    })();
    let read = reader.into_inner().into_inner();
    result.map_err(|e| read.cause(e))?;
    let bytes = read.bytes_read();
    Ok(Json::object([
        ("schema", "pcap-evidence.capture-survey.v1".into()),
        (
            "format",
            match format {
                Some(Format::Pcap) => "pcap".into(),
                Some(Format::PcapNg) => "pcapng".into(),
                None => Json::Null,
            },
        ),
        ("bytes", Json::int(bytes)),
        ("sha256", hex::encode(&read.finalize()).into()),
        ("packets", Json::int(packets)),
        ("packets_cut_by_snaplen", Json::int(cut)),
        ("packets_without_timestamp", Json::int(untimed)),
        ("first_timestamp_ns", Json::opt_int(span.map(|s| s.0))),
        ("last_timestamp_ns", Json::opt_int(span.map(|s| s.1))),
        (
            "interfaces",
            Json::array(interfaces.iter().map(Interface::json)),
        ),
    ]))
}
