//! The sealed range index (`range-index.v1`): every record of one capture by
//! offset, length and SHA-256, with the metadata blocks that interpret them, so
//! that a byte-range read of any record can be verified on its own.
//!
//! Layout, every integer little-endian:
//!
//! ```text
//! magic "PCRIX001" | version u16 = 1
//! packet entries, 64 bytes each, in frame order:
//!   frame u64 | record_offset u64 | record_length u32 | data_offset u32 |
//!   block u32 | flags u32 (bit 0: the record has a timestamp) | record_sha256[32]
//! trailer:
//!   container u8 (1 pcap, 2 pcapng) | metadata count u32 | metadata entries |
//!   object store, key and version (u32 length + UTF-8 each) |
//!   source length u64 | source_sha256[32] | records u64
//! footer: trailer offset u64 | packet entries u64 | terminal[32]
//! ```
//!
//! `block` is the index of the metadata entry that interprets the packet: the
//! classic file header, or the PCAPNG interface description. A metadata entry
//! is `kind u8 | record_offset u64 | record_length u32 | record_sha256[32] |
//! section u32 | interface u32 | link_type u32 | snaplen u32 |
//! resolution kind u8 (0 none, 1 decimal, 2 binary) | resolution value u8 |
//! offset_seconds i64`, with zeros where a kind has no such field.
//!
//! `terminal = SHA-256("pcap-evidence.range-index.v1\0" || every preceding
//! byte)`: the seal rule of `core::sealed`, computed as the file is streamed.
//! The seal is tamper evidence for the index, not a signature.
use crate::config::{IndexCodec, IndexEncoder, ObjectIdentity};
use crate::sort::{Charged, DiskBudget};
use pcap_evidence_core::capture::{Format, Record, RecordKind};
use pcap_evidence_core::codec::Decoder;
use pcap_evidence_core::json::Json;
use pcap_evidence_core::sha256::{self, Sha256};
use pcap_evidence_core::time::Resolution;
use pcap_evidence_core::{hex, Error, ErrorCode, Result};
use std::collections::BTreeMap;
use std::fs::File;
use std::io::{BufReader, Read, Seek, SeekFrom};
use std::path::Path;

pub const MAGIC: &[u8; 8] = b"PCRIX001";
const VERSION: u16 = 1;
const DOMAIN: &[u8] = b"pcap-evidence.range-index.v1\0";
const HEADER_BYTES: u64 = 10;
pub const ENTRY_BYTES: u64 = 64;
const FOOTER_BYTES: u64 = 8 + 8 + 32;
const METADATA_BYTES: usize = 1 + 8 + 4 + 32 + 4 + 4 + 4 + 4 + 1 + 1 + 8;
const MAX_TEXT: usize = 4096;

/// One packet record.
#[derive(Clone, Debug, Eq, PartialEq)]
pub struct PacketEntry {
    pub frame: u64,
    pub record_offset: u64,
    pub record_length: u32,
    pub data_offset: u32,
    pub block: u32,
    pub timestamp: bool,
    pub record_sha256: [u8; 32],
}

/// One record that is not a packet: a header, section, interface or other block.
#[derive(Clone, Debug, Eq, PartialEq)]
pub struct MetadataEntry {
    pub kind: MetadataKind,
    pub record_offset: u64,
    pub record_length: u32,
    pub record_sha256: [u8; 32],
    pub section: u32,
    pub interface: u32,
    pub link_type: u32,
    pub snaplen: u32,
    pub resolution: Option<Resolution>,
    pub offset_seconds: i64,
}

#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum MetadataKind {
    PcapHeader = 1,
    Section = 2,
    Interface = 3,
    Other = 4,
}

impl MetadataKind {
    fn from_u8(value: u8) -> Result<Self> {
        Ok(match value {
            1 => Self::PcapHeader,
            2 => Self::Section,
            3 => Self::Interface,
            4 => Self::Other,
            _ => return Err(malformed("metadata_kind")),
        })
    }
    pub fn as_str(self) -> &'static str {
        match self {
            Self::PcapHeader => "pcap_header",
            Self::Section => "section",
            Self::Interface => "interface",
            Self::Other => "other",
        }
    }
}

/// Streams `range-index.v1` during the pass.
pub struct RangeWriter {
    out: Charged,
    seal: Sha256,
    entries: u64,
    metadata: Vec<MetadataEntry>,
    /// The interface description per (section, interface) in the current section.
    interfaces: BTreeMap<(u32, u32), u32>,
    pcap_header: Option<u32>,
    format: Option<Format>,
    max_metadata: usize,
}

impl RangeWriter {
    pub fn create(path: &Path, budget: &DiskBudget, max_metadata: usize) -> Result<Self> {
        let mut writer = Self {
            out: Charged::create(path, budget)?,
            seal: Sha256::new(),
            entries: 0,
            metadata: Vec::new(),
            interfaces: BTreeMap::new(),
            pcap_header: None,
            format: None,
            max_metadata,
        };
        writer.seal.update(DOMAIN);
        let mut header = MAGIC.to_vec();
        header.extend_from_slice(&VERSION.to_le_bytes());
        writer.put(&header)?;
        Ok(writer)
    }

    fn put(&mut self, bytes: &[u8]) -> Result<()> {
        self.seal.update(bytes);
        self.out.write_all(bytes)
    }

    pub fn record(&mut self, record: &Record<'_>) -> Result<()> {
        let raw = record.raw();
        let record_length =
            u32::try_from(raw.len()).map_err(|_| Error::limit("range_index_record_length"))?;
        let record_sha256 = sha256::digest(raw);
        let mut entry = MetadataEntry {
            kind: MetadataKind::Other,
            record_offset: record.offset(),
            record_length,
            record_sha256,
            section: 0,
            interface: 0,
            link_type: 0,
            snaplen: 0,
            resolution: None,
            offset_seconds: 0,
        };
        match record.kind() {
            RecordKind::Packet(meta) => {
                let block = match self.format {
                    Some(Format::Pcap) => self.pcap_header,
                    _ => self
                        .interfaces
                        .get(&(meta.section, meta.interface))
                        .copied(),
                }
                .ok_or_else(|| malformed("packet_without_interface"))?;
                let data_offset = u32::try_from(meta.data_offset)
                    .map_err(|_| Error::limit("range_index_data_offset"))?;
                let mut bytes = [0u8; ENTRY_BYTES as usize];
                bytes[..8].copy_from_slice(&meta.frame.to_le_bytes());
                bytes[8..16].copy_from_slice(&record.offset().to_le_bytes());
                bytes[16..20].copy_from_slice(&record_length.to_le_bytes());
                bytes[20..24].copy_from_slice(&data_offset.to_le_bytes());
                bytes[24..28].copy_from_slice(&block.to_le_bytes());
                bytes[28..32].copy_from_slice(&u32::from(meta.timestamp.is_some()).to_le_bytes());
                bytes[32..].copy_from_slice(&record_sha256);
                self.entries += 1;
                return self.put(&bytes);
            }
            RecordKind::LegacyHeader(h) => {
                self.format = Some(Format::Pcap);
                entry.kind = MetadataKind::PcapHeader;
                entry.link_type = h.link_word & 0x0fff_ffff;
                entry.snaplen = h.snaplen;
                entry.resolution = Some(Resolution::Decimal(if h.nanos { 9 } else { 6 }));
                self.pcap_header = Some(self.metadata.len() as u32);
            }
            RecordKind::Section { id, .. } => {
                self.format = Some(Format::PcapNg);
                entry.kind = MetadataKind::Section;
                entry.section = *id;
            }
            RecordKind::Interface(i) => {
                entry.kind = MetadataKind::Interface;
                entry.section = i.section;
                entry.interface = i.id;
                entry.link_type = i.link_type;
                entry.snaplen = i.snaplen;
                entry.resolution = Some(i.resolution);
                entry.offset_seconds = i.offset_seconds;
                self.interfaces
                    .insert((i.section, i.id), self.metadata.len() as u32);
            }
            _ => {}
        }
        if self.metadata.len() >= self.max_metadata {
            return Err(Error::limit("range_index_metadata_records"));
        }
        self.metadata.push(entry);
        Ok(())
    }

    pub fn packet_entries(&self) -> u64 {
        self.entries
    }

    /// Write the trailer and the seal. Returns the bytes written.
    pub fn finish(
        mut self,
        object: &ObjectIdentity,
        source_bytes: u64,
        source_sha256: &[u8; 32],
        records: u64,
    ) -> Result<u64> {
        let trailer_offset = HEADER_BYTES + self.entries * ENTRY_BYTES;
        let mut e = IndexEncoder::default();
        e.u8(match self.format {
            Some(Format::Pcap) => 1,
            Some(Format::PcapNg) => 2,
            None => 0,
        });
        e.u32(self.metadata.len() as u32);
        for m in &self.metadata {
            encode_metadata(m, &mut e);
        }
        object.encode(&mut e)?;
        e.u64(source_bytes);
        e.hash(source_sha256);
        e.u64(records);
        e.u64(trailer_offset);
        e.u64(self.entries);
        let t = e.0;
        self.put(&t)?;
        let terminal = self.seal.clone().finalize();
        self.out.write_all(&terminal)?;
        self.out.finish()
    }
}

fn encode_metadata(m: &MetadataEntry, e: &mut IndexEncoder) {
    e.u8(m.kind as u8);
    e.u64(m.record_offset);
    e.u32(m.record_length);
    e.hash(&m.record_sha256);
    for v in [m.section, m.interface, m.link_type, m.snaplen] {
        e.u32(v);
    }
    let (kind, value) = match m.resolution {
        None => (0, 0),
        Some(Resolution::Decimal(v)) => (1, v),
        Some(Resolution::Binary(v)) => (2, v),
    };
    e.u8(kind);
    e.u8(value);
    e.i64(m.offset_seconds);
}

fn malformed(field: &'static str) -> Error {
    Error::new(ErrorCode::InvalidIndex, 0, field, "malformed range index")
}

/// The source's bytes were read and hash differently: other bytes.
fn mismatch(field: &'static str, offset: u64) -> Error {
    Error::new(
        ErrorCode::SourceMismatch,
        offset,
        field,
        "the source bytes do not match the range index",
    )
}

/// The source ends before a block the range index names: it is shorter than
/// the source the index was written for.
fn short(field: &'static str, offset: u64) -> Error {
    Error::new(
        ErrorCode::Truncated,
        offset,
        field,
        "the source ends before the end of a record the range index names",
    )
}

/// The source could not be read: nothing is known about its bytes.
fn unavailable(field: &'static str, offset: u64, error: &std::io::Error) -> Error {
    Error::new(
        ErrorCode::Io,
        offset,
        field,
        format!("the source could not be read: {error}"),
    )
}

/// The packet entries printed at most by default.
pub const DEFAULT_PACKET_ENTRIES: u64 = 65_536;

/// Whether `offset + length` lies within a source of `source_bytes`.
fn within(offset: u64, length: u32, source_bytes: u64) -> bool {
    offset
        .checked_add(u64::from(length))
        .is_some_and(|end| end <= source_bytes)
}

/// One packet entry from its 64 bytes. Only flag bit 0 is defined.
fn decode_entry(b: &[u8]) -> Result<PacketEntry> {
    let u64_at = |at: usize| u64::from_le_bytes(b[at..at + 8].try_into().unwrap_or_default());
    let u32_at = |at: usize| u32::from_le_bytes(b[at..at + 4].try_into().unwrap_or_default());
    let flags = u32_at(28);
    if flags & !1 != 0 {
        return Err(malformed("range_index_flags"));
    }
    let mut record_sha256 = [0u8; 32];
    record_sha256.copy_from_slice(&b[32..64]);
    Ok(PacketEntry {
        frame: u64_at(0),
        record_offset: u64_at(8),
        record_length: u32_at(16),
        data_offset: u32_at(20),
        block: u32_at(24),
        timestamp: flags & 1 != 0,
        record_sha256,
    })
}

/// What the trailer says, read before the seal is known and trusted only
/// after it is.
struct Trailer {
    format: Option<Format>,
    metadata: Vec<MetadataEntry>,
    object: ObjectIdentity,
    source_bytes: u64,
    source_sha256: [u8; 32],
    records: u64,
    packets: u64,
    trailer_offset: u64,
    sections: Vec<usize>,
}

/// What every packet entry is checked against: the format, the metadata, the
/// metadata indices of PCAPNG sections in file order and the source length.
struct Context<'a> {
    format: Option<Format>,
    metadata: &'a [MetadataEntry],
    sections: &'a [usize],
    source_bytes: u64,
}

impl<'a> Context<'a> {
    /// The last section header before the packet supplies its byte order.
    fn section_at(&self, offset: u64) -> Option<&'a MetadataEntry> {
        let end = self
            .sections
            .partition_point(|&i| self.metadata[i].record_offset < offset);
        self.sections[..end].last().map(|&i| &self.metadata[i])
    }

    /// Check the entry at `index` on its own: entry `i` is frame `i + 1`; its
    /// record lies within the source, overlaps no metadata block and holds
    /// its packet-data offset; and its block is the format's interpreting
    /// block (the classic file header, or a PCAPNG interface description),
    /// ending before the record begins and, in PCAPNG, in the section the
    /// record is in.
    fn check(&self, index: u64, e: &PacketEntry) -> Result<()> {
        if index.checked_add(1) != Some(e.frame) {
            return Err(malformed("range_index_frame"));
        }
        if !within(e.record_offset, e.record_length, self.source_bytes) {
            return Err(malformed("range_index_record_extent"));
        }
        // Metadata ascends without overlap (`check_metadata`), so only the
        // blocks either side of the record can overlap it.
        let end = e.record_offset + u64::from(e.record_length);
        let next = self
            .metadata
            .partition_point(|m| m.record_offset < e.record_offset);
        let before = next
            .checked_sub(1)
            .and_then(|i| self.metadata.get(i))
            .map_or(0, |m| m.record_offset + u64::from(m.record_length));
        let after = self
            .metadata
            .get(next)
            .map_or(u64::MAX, |m| m.record_offset);
        if before > e.record_offset || after < end {
            return Err(malformed("range_index_record_order"));
        }
        if e.data_offset > e.record_length {
            return Err(malformed("range_index_data_offset"));
        }
        let interprets = match self.format {
            Some(Format::Pcap) => MetadataKind::PcapHeader,
            Some(Format::PcapNg) => MetadataKind::Interface,
            None => return Err(malformed("range_index_block")),
        };
        let block = match self.metadata.get(e.block as usize) {
            Some(b)
                if b.kind == interprets
                    && b.record_offset.saturating_add(u64::from(b.record_length))
                        <= e.record_offset =>
            {
                b
            }
            _ => return Err(malformed("range_index_block")),
        };
        if interprets == MetadataKind::Interface {
            match self.section_at(e.record_offset) {
                Some(section) if section.section == block.section => {}
                _ => return Err(malformed("range_index_section")),
            }
        }
        Ok(())
    }
}

/// Check the metadata against the format and the source: every block lies
/// within the source, the blocks ascend without overlap, classic headers
/// appear only in a classic capture and sections and interfaces only in
/// PCAPNG, each section number once, and each interface in the section before
/// it. Every record is a packet or a metadata entry. Returns the metadata indices
/// of section headers in file order.
fn check_metadata(t: &Trailer) -> Result<Vec<usize>> {
    let mut numbers = std::collections::BTreeSet::new();
    let mut sections = Vec::new();
    let mut current = None;
    let mut previous_end = 0u64;
    let pcapng = t.format == Some(Format::PcapNg);
    for (index, m) in t.metadata.iter().enumerate() {
        if !within(m.record_offset, m.record_length, t.source_bytes) {
            return Err(malformed("range_index_metadata_extent"));
        }
        if m.record_offset < previous_end {
            return Err(malformed("range_index_metadata_order"));
        }
        previous_end = m.record_offset + u64::from(m.record_length);
        match m.kind {
            MetadataKind::PcapHeader if t.format != Some(Format::Pcap) => {
                return Err(malformed("range_index_metadata_kind"));
            }
            MetadataKind::Section | MetadataKind::Interface if !pcapng => {
                return Err(malformed("range_index_metadata_kind"));
            }
            MetadataKind::Section => {
                if !numbers.insert(m.section) {
                    return Err(malformed("range_index_section"));
                }
                sections.push(index);
                current = Some(m.section);
            }
            MetadataKind::Interface => {
                if current != Some(m.section) {
                    return Err(malformed("range_index_section"));
                }
            }
            _ => {}
        }
    }
    if t.packets.checked_add(t.metadata.len() as u64) != Some(t.records) {
        return Err(malformed("range_index_records"));
    }
    Ok(sections)
}

/// A sealed range index, opened and checked.
#[derive(Debug)]
pub struct RangeIndex {
    file: File,
    format: Option<Format>,
    metadata: Vec<MetadataEntry>,
    object: ObjectIdentity,
    source_bytes: u64,
    source_sha256: [u8; 32],
    records: u64,
    packets: u64,
    sections: Vec<usize>,
}

impl RangeIndex {
    /// Open `path`, recompute its seal over every byte, and check what it
    /// says. Its trailer may list at most `max_metadata` non-packet records:
    /// the index is refused before its trailer is read when it could hold
    /// more. The trailer is read first and trusted only once the seal holds;
    /// the seal pass checks every packet entry as it hashes it (each on its
    /// own, as [`RangeIndex::entry`] does, and records ascending without
    /// overlap). Opening is one sequential read of the file and holds the
    /// metadata, the sections and a 64 KiB buffer. A correctly sealed
    /// index that contradicts itself is refused as `invalid_index`, its field
    /// naming what is wrong; a broken seal is reported before anything the
    /// sealed bytes say.
    pub fn open(path: &Path, max_metadata: usize) -> Result<Self> {
        Self::read_sealed(File::open(path)?, max_metadata, |_| Ok(()))
    }

    /// Validate the seal and also return the receipt's whole-file digest,
    /// including the terminal seal, from the very same sequential read.
    pub fn open_hashed(path: &Path, max_metadata: usize) -> Result<(Self, [u8; 32])> {
        let file = File::open(path)?;
        let serial = |file| {
            let mut digest = Sha256::new();
            let index = Self::read_sealed(file, max_metadata, |bytes| {
                digest.update(bytes);
                Ok(())
            })?;
            Ok((index, digest.finalize()))
        };
        if file.metadata()?.len() < 1 << 20 {
            return serial(file);
        }
        // Feed the two digests from identical bytes, even if the path changes.
        // One queued chunk bounds read-ahead. No worker is required for correctness.
        std::thread::scope(|scope| {
            let (send, receive) = std::sync::mpsc::sync_channel::<Box<[u8]>>(1);
            let worker = std::thread::Builder::new()
                .stack_size(512 << 10)
                .spawn_scoped(scope, move || {
                    let mut digest = Sha256::new();
                    for bytes in receive {
                        digest.update(&bytes);
                    }
                    digest.finalize()
                });
            let Ok(worker) = worker else {
                return serial(file);
            };
            let failed = || {
                Error::new(
                    ErrorCode::Io,
                    0,
                    "range_index_digest",
                    "digest worker stopped",
                )
            };
            let index = Self::read_sealed(file, max_metadata, |bytes| {
                send.send(bytes.into()).map_err(|_| failed())
            });
            drop(send);
            let hash = worker.join().map_err(|_| failed())?;
            Ok((index?, hash))
        })
    }

    fn read_sealed(
        mut file: File,
        max_metadata: usize,
        mut observe: impl FnMut(&[u8]) -> Result<()>,
    ) -> Result<Self> {
        let length = file.metadata()?.len();
        if length < HEADER_BYTES + FOOTER_BYTES {
            return Err(malformed("range_index_length"));
        }
        let mut header = [0u8; HEADER_BYTES as usize];
        file.read_exact(&mut header)?;
        if &header[..8] != MAGIC || header[8..] != VERSION.to_le_bytes() {
            return Err(Error::new(
                ErrorCode::BadMagic,
                0,
                "range_index_magic",
                "not a range-index.v1 file",
            ));
        }
        let trailer = read_trailer(&mut file, length, max_metadata);
        let mut seal = Sha256::new();
        seal.update(DOMAIN);
        seal.update(&header);
        observe(&header)?;
        file.seek(SeekFrom::Start(HEADER_BYTES))?;
        let entries_end = trailer.as_ref().map_or(HEADER_BYTES, |t| t.trailer_offset);
        // Whole entries per read while in the entries.
        let mut buffer = vec![0u8; 1024 * ENTRY_BYTES as usize];
        let mut position = HEADER_BYTES;
        let mut index = 0u64;
        let mut previous_end = 0u64;
        let mut invalid = None;
        while position < length - 32 {
            let end = if position < entries_end {
                entries_end
            } else {
                length - 32
            };
            let n = buffer.len().min((end - position) as usize);
            file.read_exact(&mut buffer[..n])?;
            observe(&buffer[..n])?;
            seal.update(&buffer[..n]);
            if let (Ok(t), true) = (&trailer, position < entries_end && invalid.is_none()) {
                let context = Context {
                    format: t.format,
                    metadata: &t.metadata,
                    sections: &t.sections,
                    source_bytes: t.source_bytes,
                };
                for bytes in buffer[..n].chunks_exact(ENTRY_BYTES as usize) {
                    let checked = decode_entry(bytes).and_then(|e| {
                        context.check(index, &e)?;
                        if e.record_offset < previous_end {
                            return Err(malformed("range_index_record_order"));
                        }
                        previous_end = e.record_offset + u64::from(e.record_length);
                        Ok(())
                    });
                    if let Err(e) = checked {
                        invalid = Some(Error {
                            offset: HEADER_BYTES + index * ENTRY_BYTES,
                            ..e
                        });
                        break;
                    }
                    index += 1;
                }
            }
            position += n as u64;
        }
        let mut terminal = [0u8; 32];
        file.read_exact(&mut terminal)?;
        observe(&terminal)?;
        if seal.finalize() != terminal || file.metadata()?.len() != length {
            return Err(Error::new(
                ErrorCode::InvalidIndex,
                length - 32,
                "range_index_seal",
                "the range index seal does not match its bytes",
            ));
        }
        let t = trailer?;
        if let Some(error) = invalid {
            return Err(error);
        }
        Ok(Self {
            file,
            format: t.format,
            metadata: t.metadata,
            object: t.object,
            source_bytes: t.source_bytes,
            source_sha256: t.source_sha256,
            records: t.records,
            packets: t.packets,
            sections: t.sections,
        })
    }

    pub fn format(&self) -> Option<Format> {
        self.format
    }

    pub fn metadata(&self) -> &[MetadataEntry] {
        &self.metadata
    }

    pub fn object(&self) -> &ObjectIdentity {
        &self.object
    }

    pub fn source_bytes(&self) -> u64 {
        self.source_bytes
    }

    pub fn source_sha256(&self) -> [u8; 32] {
        self.source_sha256
    }

    pub fn records(&self) -> u64 {
        self.records
    }

    pub fn packets(&self) -> u64 {
        self.packets
    }

    fn context(&self) -> Context<'_> {
        Context {
            format: self.format,
            metadata: &self.metadata,
            sections: &self.sections,
            source_bytes: self.source_bytes,
        }
    }

    /// The `index`th packet entry, in frame order, checked on its own as
    /// `open` checked it: its frame is `index + 1`, its record lies within the
    /// source clear of every metadata block and holds its packet-data offset,
    /// and its block interprets it from the record's own section.
    pub fn entry(&mut self, index: u64) -> Result<PacketEntry> {
        if index >= self.packets {
            return Err(malformed("range_index_entry"));
        }
        self.file
            .seek(SeekFrom::Start(HEADER_BYTES + index * ENTRY_BYTES))?;
        let mut b = [0u8; ENTRY_BYTES as usize];
        self.file.read_exact(&mut b)?;
        let entry = decode_entry(&b)?;
        self.context().check(index, &entry)?;
        Ok(entry)
    }

    /// Every packet entry's frame, in order, read sequentially. The iterator
    /// holds the index, so no other read of its file moves the position
    /// under it.
    pub fn packet_frames(&mut self) -> Result<impl Iterator<Item = Result<u64>> + '_> {
        self.file.seek(SeekFrom::Start(HEADER_BYTES))?;
        let mut reader = BufReader::with_capacity(64 << 10, &self.file);
        let mut left = self.packets;
        Ok(std::iter::from_fn(move || {
            if left == 0 {
                return None;
            }
            left -= 1;
            let mut entry = [0u8; ENTRY_BYTES as usize];
            Some(
                reader
                    .read_exact(&mut entry)
                    .map(|()| u64::from_le_bytes(entry[..8].try_into().unwrap_or_default()))
                    .map_err(Into::into),
            )
        }))
    }

    /// The entry for `frame`: entry `frame - 1`, since `open` checked that
    /// entry `i` is frame `i + 1`.
    pub fn frame(&mut self, frame: u64) -> Result<Option<PacketEntry>> {
        if frame == 0 || frame > self.packets {
            return Ok(None);
        }
        self.entry(frame - 1).map(Some)
    }

    /// Check that the supplied entry matches this index's row for its frame.
    /// Return the blocks that interpret the packet, outermost first: the
    /// classic file header; or the PCAPNG Section Header Block (its byte order
    /// and version) and the Interface Description Block (link type, snap
    /// length, time resolution and offset).
    pub fn interpreting_blocks(
        &mut self,
        entry: &PacketEntry,
    ) -> Result<Vec<(&MetadataEntry, &'static str)>> {
        if entry.frame == 0 || entry.frame > self.packets {
            return Err(malformed("range_index_frame"));
        }
        let ordinal = entry.frame - 1;
        if self.entry(ordinal)? != *entry {
            // Keep the specific diagnostic for structurally invalid edits.
            self.context().check(ordinal, entry)?;
            return Err(malformed("range_index_entry"));
        }
        let block = &self.metadata[entry.block as usize];
        let mut blocks = Vec::with_capacity(2);
        if block.kind == MetadataKind::Interface {
            let section = self
                .context()
                .section_at(entry.record_offset)
                .ok_or_else(|| malformed("range_index_section"))?;
            blocks.push((section, "section_block_sha256"));
        }
        blocks.push((block, "interpreting_block_sha256"));
        Ok(blocks)
    }

    /// Verify one packet record against `source`: the record's own bytes, and
    /// the bytes of every metadata block that interprets it. Only the bytes
    /// read are verified; this says nothing about the rest of the source.
    ///
    /// The complete entry must match the indexed row for this frame before
    /// any source reads (`invalid_index`). Each block is hashed through a
    /// 64 KiB buffer, whatever its declared length. The outcomes differ: a
    /// read that fails is `io` and says nothing about the bytes; a source that
    /// ends before a block's declared end is `truncated`, shorter than the
    /// source indexed; bytes that hash differently are `source_mismatch`. The
    /// field names the block: `section_block_sha256`,
    /// `interpreting_block_sha256` or `record_sha256`.
    pub fn verify_record<S: Read + Seek>(
        &mut self,
        source: &mut S,
        entry: &PacketEntry,
    ) -> Result<()> {
        let mut checks: Vec<_> = self
            .interpreting_blocks(entry)?
            .into_iter()
            .map(|(b, field)| (b.record_offset, b.record_length, &b.record_sha256, field))
            .collect();
        checks.push((
            entry.record_offset,
            entry.record_length,
            &entry.record_sha256,
            "record_sha256",
        ));
        let mut buffer = vec![0u8; 64 * 1024];
        for (offset, length, digest, field) in checks {
            source
                .seek(SeekFrom::Start(offset))
                .map_err(|e| unavailable(field, offset, &e))?;
            let mut hash = Sha256::new();
            let mut left = u64::from(length);
            while left > 0 {
                let want = buffer
                    .len()
                    .min(usize::try_from(left).unwrap_or(usize::MAX));
                match source.read(&mut buffer[..want]) {
                    Ok(0) => return Err(short(field, offset)),
                    Ok(n) => {
                        hash.update(&buffer[..n]);
                        left -= n as u64;
                    }
                    Err(e) if e.kind() == std::io::ErrorKind::Interrupted => {}
                    Err(e) => return Err(unavailable(field, offset, &e)),
                }
            }
            if hash.finalize() != *digest {
                return Err(mismatch(field, offset));
            }
        }
        Ok(())
    }

    /// The index as `pcap-evidence.range-index.v1` JSON, with the packet
    /// entries whose frames fall in `frames` (inclusive). A range holding more
    /// than `max_packets` entries is refused (`range_index_packet_entries`)
    /// before any is read, so the document holds at most that many entries
    /// and the metadata `open` was allowed.
    pub fn json(&mut self, frames: Option<(u64, u64)>, max_packets: u64) -> Result<Json> {
        let mut packets = Vec::new();
        if let Some((first, last)) = frames {
            let (first, last) = (first.max(1), last.min(self.packets));
            if first <= last {
                if last - first >= max_packets {
                    return Err(Error::limit("range_index_packet_entries"));
                }
                for frame in first..=last {
                    let e = self.entry(frame - 1)?;
                    packets.push(Json::object([
                        ("frame", Json::int(e.frame)),
                        ("record_offset", Json::int(e.record_offset)),
                        ("record_length", e.record_length.into()),
                        ("data_offset", e.data_offset.into()),
                        ("block", e.block.into()),
                        (
                            "timestamp",
                            if e.timestamp { "present" } else { "absent" }.into(),
                        ),
                        ("record_sha256", hex::encode(&e.record_sha256).into()),
                    ]));
                }
            }
        }
        Ok(Json::object([
            ("schema", "pcap-evidence.range-index.v1".into()),
            ("object", self.object.json()),
            (
                "source",
                Json::object([
                    ("bytes", Json::int(self.source_bytes)),
                    ("sha256", hex::encode(&self.source_sha256).into()),
                    (
                        "format",
                        match self.format {
                            Some(Format::Pcap) => "pcap".into(),
                            Some(Format::PcapNg) => "pcapng".into(),
                            None => Json::Null,
                        },
                    ),
                    ("records", Json::int(self.records)),
                    ("packets", Json::int(self.packets)),
                ]),
            ),
            (
                "metadata",
                Json::array(self.metadata.iter().map(|m| {
                    Json::object([
                        ("kind", m.kind.as_str().into()),
                        ("record_offset", Json::int(m.record_offset)),
                        ("record_length", m.record_length.into()),
                        ("record_sha256", hex::encode(&m.record_sha256).into()),
                        ("section", m.section.into()),
                        ("interface", m.interface.into()),
                        ("link_type", m.link_type.into()),
                        ("snaplen", m.snaplen.into()),
                        (
                            "resolution",
                            match m.resolution {
                                None => Json::Null,
                                Some(Resolution::Decimal(v)) => {
                                    Json::object([("base", 10u8.into()), ("exponent", v.into())])
                                }
                                Some(Resolution::Binary(v)) => {
                                    Json::object([("base", 2u8.into()), ("exponent", v.into())])
                                }
                            },
                        ),
                        ("offset_seconds", Json::int(m.offset_seconds)),
                    ])
                })),
            ),
            ("packets", Json::array(packets)),
        ]))
    }
}

/// Read the footer and the trailer of a range index `length` bytes long. The
/// trailer is refused before it is read when it could hold more than
/// `max_metadata` metadata entries. Nothing here is trusted until the seal
/// is checked.
fn read_trailer(file: &mut File, length: u64, max_metadata: usize) -> Result<Trailer> {
    file.seek(SeekFrom::Start(length - FOOTER_BYTES))?;
    let mut footer = [0u8; 16];
    file.read_exact(&mut footer)?;
    let trailer_offset = u64::from_le_bytes(footer[..8].try_into().unwrap_or_default());
    let packets = u64::from_le_bytes(footer[8..].try_into().unwrap_or_default());
    if packets
        .checked_mul(ENTRY_BYTES)
        .and_then(|n| n.checked_add(HEADER_BYTES))
        != Some(trailer_offset)
        || trailer_offset > length - FOOTER_BYTES
    {
        return Err(malformed("range_index_trailer_offset"));
    }
    // The format, the metadata count and entries, three texts, and the
    // source length, digest and record count.
    let most = max_metadata
        .checked_mul(METADATA_BYTES)
        .and_then(|n| n.checked_add(1 + 4 + 3 * (4 + MAX_TEXT) + 8 + 32 + 8))
        .ok_or_else(|| Error::limit("range_index_metadata_records"))?;
    if length - FOOTER_BYTES - trailer_offset > most as u64 {
        return Err(Error::limit("range_index_metadata_records"));
    }
    file.seek(SeekFrom::Start(trailer_offset))?;
    let mut trailer = vec![0u8; (length - FOOTER_BYTES - trailer_offset) as usize];
    file.read_exact(&mut trailer)?;
    let mut t = Decoder::<IndexCodec>::new(&trailer);
    let format = match t.u8()? {
        0 => None,
        1 => Some(Format::Pcap),
        2 => Some(Format::PcapNg),
        _ => return Err(malformed("range_index_container")),
    };
    let count = t.u32()? as usize;
    if count > trailer.len() / METADATA_BYTES {
        return Err(malformed("range_index_metadata_count"));
    }
    if count > max_metadata {
        return Err(Error::limit("range_index_metadata_records"));
    }
    let mut metadata = Vec::with_capacity(count);
    for _ in 0..count {
        let kind = MetadataKind::from_u8(t.u8()?)?;
        let record_offset = t.u64()?;
        let record_length = t.u32()?;
        let record_sha256 = t.hash()?;
        let (section, interface, link_type, snaplen) = (t.u32()?, t.u32()?, t.u32()?, t.u32()?);
        let resolution = match (t.u8()?, t.u8()?) {
            (0, _) => None,
            (1, v) => Some(Resolution::Decimal(v)),
            (2, v) => Some(Resolution::Binary(v)),
            _ => return Err(malformed("range_index_resolution")),
        };
        let offset_seconds = t.i64()?;
        metadata.push(MetadataEntry {
            kind,
            record_offset,
            record_length,
            record_sha256,
            section,
            interface,
            link_type,
            snaplen,
            resolution,
            offset_seconds,
        });
    }
    let object = ObjectIdentity {
        store: t.text(MAX_TEXT)?,
        key: t.text(MAX_TEXT)?,
        version: t.text(MAX_TEXT)?,
    };
    let source_bytes = t.u64()?;
    let source_sha256 = t.hash()?;
    let records = t.u64()?;
    t.finish()?;
    let mut trailer = Trailer {
        format,
        metadata,
        object,
        source_bytes,
        source_sha256,
        records,
        packets,
        trailer_offset,
        sections: Vec::new(),
    };
    trailer.sections = check_metadata(&trailer)?;
    Ok(trailer)
}
