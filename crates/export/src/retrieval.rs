//! Build a range plan from the committed index. Verify metadata and whole
//! records before allowing packet bytes to reach a writer or decoder.
#[cfg(test)]
mod tests;
use crate::{
    bad,
    source::{self, Location, Store},
    Digest, Limits,
};
use pcap_evidence_core::{
    capture::{Decode, Decoder, Endian, ParseMode},
    hex,
    json::Json,
    sha256,
    time::{Resolution, Timestamp},
    Error, Result,
};
use pcap_evidence_index::{
    range::{MetadataEntry, MetadataKind, PacketEntry, RangeIndex},
    ObjectIdentity,
};
use std::{collections::BTreeMap, ops::Range};

struct Block {
    length: u32,
    digest: Digest,
    field: &'static str,
}

struct Record {
    packet: PacketEntry,
    header: u64,
}

pub struct Plan {
    pub(crate) member: u32,
    pub(crate) object: ObjectIdentity,
    pub(crate) source: Digest,
    pub(crate) length: u64,
    pub(crate) location: Location,
    pub(crate) ranges: Vec<Range<u64>>,
    blocks: BTreeMap<u64, Block>,
    records: Vec<Record>,
    interfaces: BTreeMap<u32, MetadataEntry>,
}

#[derive(Default)]
pub struct Usage {
    pub packets: usize,
    pub ranges: usize,
    pub bytes: u64,
    pub overread_bytes: u64,
}

pub struct Packet {
    pub member: u32,
    pub entry: PacketEntry,
    pub interface: MetadataEntry,
    pub time: Option<Timestamp>,
    pub original_len: u32,
    pub data: Vec<u8>,
}

impl Plan {
    pub fn ranges(&self) -> &[Range<u64>] {
        &self.ranges
    }

    /// Frame ordinals must be unique and increasing. The caller shares one
    /// meter across every member of the export, including candidate fragments.
    pub fn build(
        store: &impl Store,
        member: u32,
        index: &mut RangeIndex,
        frames: impl IntoIterator<Item = u64>,
        limits: &Limits,
        used: &mut Usage,
    ) -> Result<Self> {
        let object = index.object().clone();
        if store.quarantined(&object)? {
            return Err(bad("source_quarantined"));
        }
        let location = store.locate(&object).map_err(|e| source::failed(0, e))?;
        let mut blocks = BTreeMap::new();
        let mut records = Vec::new();
        let mut interfaces = BTreeMap::new();
        let mut previous = 0;
        for frame in frames {
            if frame <= previous {
                return Err(bad("export_order"));
            }
            previous = frame;
            used.packets = used
                .packets
                .checked_add(1)
                .filter(|v| *v <= limits.max_packets)
                .ok_or_else(|| Error::limit("export_packets"))?;
            let packet = index.frame(frame)?.ok_or_else(|| bad("export_frame"))?;
            let context = index.interpreting_blocks(&packet)?;
            let header = context
                .first()
                .ok_or_else(|| bad("export_metadata"))?
                .0
                .record_offset;
            for (meta, field) in context {
                blocks.entry(meta.record_offset).or_insert(Block {
                    length: meta.record_length,
                    digest: meta.record_sha256,
                    field,
                });
                if matches!(
                    meta.kind,
                    MetadataKind::PcapHeader | MetadataKind::Interface
                ) {
                    interfaces
                        .entry(packet.block)
                        .or_insert_with(|| meta.clone());
                }
            }
            blocks.insert(
                packet.record_offset,
                Block {
                    length: packet.record_length,
                    digest: packet.record_sha256,
                    field: "record_sha256",
                },
            );
            records.push(Record { packet, header });
        }
        let mut ranges: Vec<Range<u64>> = Vec::new();
        for (&offset, b) in &blocks {
            let end = offset
                .checked_add(u64::from(b.length))
                .filter(|v| *v <= index.source_bytes())
                .ok_or_else(|| bad("export_offset"))?;
            let added = if let Some(last) = ranges
                .last_mut()
                .filter(|r| offset.saturating_sub(r.end) <= limits.coalesce_bytes)
            {
                let extra = end
                    .checked_sub(last.end)
                    .ok_or_else(|| bad("export_offset"))?;
                used.overread_bytes = used
                    .overread_bytes
                    .checked_add(offset.saturating_sub(last.end))
                    .ok_or_else(|| Error::limit("export_bytes"))?;
                last.end = end;
                extra
            } else {
                used.ranges = used
                    .ranges
                    .checked_add(1)
                    .filter(|v| *v <= limits.max_ranges)
                    .ok_or_else(|| Error::limit("export_ranges"))?;
                ranges.push(offset..end);
                end - offset
            };
            used.bytes = used
                .bytes
                .checked_add(added)
                .filter(|v| *v <= limits.max_bytes)
                .ok_or_else(|| Error::limit("export_bytes"))?;
        }
        Ok(Self {
            member,
            object,
            source: index.source_sha256(),
            length: index.source_bytes(),
            location,
            ranges,
            blocks,
            records,
            interfaces,
        })
    }

    pub fn json(&self) -> Json {
        Json::object([
            ("member", self.member.into()),
            ("object", self.object.json()),
            ("source_sha256", hex::encode(&self.source).into()),
            ("source_bytes", Json::int(self.length)),
            ("location", self.location.json()),
            (
                "ranges",
                Json::array(self.ranges.iter().map(|r| {
                    Json::object([("start", Json::int(r.start)), ("end", Json::int(r.end))])
                })),
            ),
            (
                "blocks",
                Json::array(self.blocks.iter().map(|(&at, b)| {
                    Json::object([
                        ("offset", Json::int(at)),
                        ("length", b.length.into()),
                        ("sha256", hex::encode(&b.digest).into()),
                        ("kind", b.field.into()),
                    ])
                })),
            ),
            (
                "packets",
                Json::array(self.records.iter().map(|r| {
                    Json::object([
                        ("frame", Json::int(r.packet.frame)),
                        ("offset", Json::int(r.packet.record_offset)),
                        ("header", Json::int(r.header)),
                        (
                            "interface",
                            Json::int(self.interfaces[&r.packet.block].record_offset),
                        ),
                    ])
                })),
            ),
        ])
    }

    pub fn fetch(&self, store: &impl Store) -> Result<Vec<Packet>> {
        if store.quarantined(&self.object)? {
            return Err(bad("source_quarantined"));
        }
        let mut packets = Vec::with_capacity(self.records.len());
        let mut records = self.records.iter();
        let mut headers = BTreeMap::new();
        for range in &self.ranges {
            let bytes = source::read(
                store,
                &self.object,
                &self.location,
                self.length,
                range.clone(),
            )?;
            for (&offset, block) in self.blocks.range(range.clone()) {
                let start =
                    usize::try_from(offset - range.start).map_err(|_| bad("export_offset"))?;
                let data = bytes
                    .get(start..)
                    .and_then(|d| d.get(..block.length as usize))
                    .ok_or_else(|| bad("export_offset"))?;
                if sha256::digest(data) != block.digest {
                    return Err(source::mismatch(
                        store,
                        &self.object,
                        offset,
                        "source_mismatch",
                        block.field,
                    ));
                }
                if block.field != "record_sha256" {
                    if offset == 0 || block.field == "section_block_sha256" {
                        let mut decoder = Decoder::new(Default::default(), ParseMode::Strict)?;
                        let Decode::Record(record) = decoder.decode(data, 0)? else {
                            return Err(bad("export_header"));
                        };
                        headers.insert(offset, record.endian());
                    }
                    continue;
                }
                let r = records
                    .next()
                    .filter(|r| r.packet.record_offset == offset)
                    .ok_or_else(|| bad("export_order"))?;
                let endian = *headers.get(&r.header).ok_or_else(|| bad("export_header"))?;
                packets.push(self.decode(r, endian, data)?);
            }
        }
        if packets.len() != self.records.len() {
            return Err(bad("export_records"));
        }
        Ok(packets)
    }

    fn decode(&self, record: &Record, endian: Endian, raw: &[u8]) -> Result<Packet> {
        let entry = record.packet.clone();
        let interface = self
            .interfaces
            .get(&entry.block)
            .ok_or_else(|| bad("export_interface"))?
            .clone();
        let resolution = interface
            .resolution
            .ok_or_else(|| bad("export_resolution"))?;
        let word = |i: usize| {
            raw.get(i..i + 4)
                .map(|b| endian.u32(b))
                .ok_or_else(|| bad("export_header"))
        };
        let (ticks, cap, original_len) = match (interface.kind, entry.data_offset) {
            (MetadataKind::PcapHeader, 16) => {
                let base = match resolution {
                    Resolution::Decimal(6) => 1_000_000,
                    Resolution::Decimal(9) => 1_000_000_000,
                    _ => return Err(bad("export_resolution")),
                };
                let frac = word(4)?;
                if frac >= base {
                    return Err(bad("export_timestamp"));
                }
                (
                    Some(u64::from(word(0)?) * u64::from(base) + u64::from(frac)),
                    word(8)?,
                    word(12)?,
                )
            }
            (MetadataKind::Interface, 28) => (
                Some((u64::from(word(12)?) << 32) | u64::from(word(16)?)),
                word(20)?,
                word(24)?,
            ),
            (MetadataKind::Interface, 12) => {
                let len = word(8)?;
                (
                    None,
                    if interface.snaplen == 0 {
                        len
                    } else {
                        interface.snaplen.min(len)
                    },
                    len,
                )
            }
            _ => return Err(bad("export_record")),
        };
        let time = ticks.map(|ticks| Timestamp {
            ticks,
            resolution,
            offset_seconds: interface.offset_seconds,
        });
        let data = raw
            .get(entry.data_offset as usize..)
            .and_then(|d| d.get(..cap as usize))
            .ok_or_else(|| bad("export_length"))?
            .to_vec();
        Ok(Packet {
            member: self.member,
            entry,
            interface,
            time,
            original_len,
            data,
        })
    }
}
