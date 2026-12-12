//! A new capture preserves the physical clocks and lengths of the selected
//! packets. The manifest, not interface numbering here, determines replay scope.
use crate::{bad, retrieval::Packet, Limits};
use pcap_evidence_core::{
    capture::Endian,
    publish::ByteBudget,
    writer::{PcapNgWriter, PcapWriter},
    Error, ErrorCode, Result,
};
use std::collections::BTreeMap;

#[derive(Clone, Copy, Debug, Default, Eq, PartialEq)]
pub enum Format {
    #[default]
    PcapNg,
    Microseconds,
    Nanoseconds,
}

impl Format {
    pub fn parse(name: &str) -> Result<Self> {
        match name {
            "pcapng" => Ok(Self::PcapNg),
            "pcap-us" => Ok(Self::Microseconds),
            "pcap-ns" => Ok(Self::Nanoseconds),
            _ => Err(bad("export_format")),
        }
    }
    pub fn filename(self) -> &'static str {
        match self {
            Self::PcapNg => "session.pcapng",
            _ => "session.pcap",
        }
    }
    pub fn name(self) -> &'static str {
        match self {
            Self::PcapNg => "pcapng",
            Self::Microseconds => "pcap-us",
            Self::Nanoseconds => "pcap-ns",
        }
    }
}

pub(crate) fn encode(
    packets: &[&Packet],
    format: Format,
    limits: &Limits,
) -> Result<(Vec<u8>, Vec<u32>)> {
    // The writer targets a byte-budgeted Vec. The only possible I/O
    // rejection here is the configured byte ceiling.
    encode_capture(packets, format, limits).map_err(|e| {
        if e.code == ErrorCode::Io {
            Error::limit("export_bytes")
        } else {
            e
        }
    })
}

fn encode_capture(
    packets: &[&Packet],
    format: Format,
    limits: &Limits,
) -> Result<(Vec<u8>, Vec<u32>)> {
    let first = packets.first().ok_or_else(|| bad("session_empty"))?;
    if packets.len() > limits.max_packets {
        return Err(Error::limit("export_packets"));
    }
    let missing = packets
        .iter()
        .filter(|p| p.time.is_none())
        .map(|p| format!("{}:{}", p.member, p.entry.frame))
        .collect::<Vec<_>>();
    if !missing.is_empty() {
        return Err(Error::new(
            ErrorCode::InvalidTimestamp,
            0,
            "timestamp_absent",
            missing.join(","),
        ));
    }
    let bytes = ByteBudget {
        inner: Vec::new(),
        remaining: limits.max_bytes,
    };
    let mut output = Vec::with_capacity(packets.len());
    let link =
        |p: &Packet| u16::try_from(p.interface.link_type).map_err(|_| bad("export_link_type"));
    let timestamp = |p: &Packet| p.time.ok_or_else(|| bad("timestamp_absent"));
    let bytes = match format {
        Format::PcapNg => {
            let mut writer = PcapNgWriter::new(bytes, Endian::Little, Default::default())?;
            let mut ids = BTreeMap::new();
            for p in packets {
                let meta = &p.interface;
                let key = (p.member, meta.section, meta.interface);
                let time = timestamp(p)?;
                let id = match ids.get(&key) {
                    Some(&n) => n,
                    None => {
                        let id = writer.interface(
                            link(p)?,
                            meta.snaplen,
                            time.resolution,
                            time.offset_seconds,
                        )?;
                        ids.insert(key, id);
                        id
                    }
                };
                writer.packet(id, time, p.original_len, &p.data)?;
                output.push(id);
            }
            writer.finish()?
        }
        Format::Microseconds | Format::Nanoseconds => {
            if packets
                .iter()
                .any(|p| p.interface.link_type != first.interface.link_type)
            {
                return Err(bad("classic_link_types"));
            }
            let snaplen = packets
                .iter()
                .map(|p| {
                    if p.interface.snaplen == 0 {
                        u32::MAX
                    } else {
                        p.interface.snaplen
                    }
                })
                .max()
                .unwrap_or(0);
            let nanos = format == Format::Nanoseconds;
            let mut writer = PcapWriter::new(
                bytes,
                Endian::Little,
                nanos,
                link(first)?,
                snaplen,
                Default::default(),
            )?;
            for p in packets {
                let time = timestamp(p)?;
                time.legacy_parts(nanos).map_err(|e| {
                    Error::new(e.code, p.entry.frame, "classic_timestamp", e.detail)
                })?;
                writer.packet(time, p.original_len, &p.data)?;
                output.push(0);
            }
            writer.finish()?
        }
    };
    Ok((bytes.inner, output))
}
