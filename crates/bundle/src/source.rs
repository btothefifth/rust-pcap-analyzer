//! Preserve capture coordinates, even when the snapshot uses a replay's
//! synthetic interface numbers and frame order.
use super::*;
use pcap_evidence::engine::Config;
use pcap_evidence_core::capture::{CaptureIter, RecordKind};
use pcap_evidence_export::replay_input::Input;
use pcap_evidence_index::{range::RangeIndex, receipt::Receipt};
use std::path::PathBuf;
pub(super) type Ranges = BTreeMap<u32, PathBuf>;
pub(super) type Metadata = BTreeMap<u64, Vec<(u64, u32, Digest)>>;
pub(super) struct Packet<'a> {
    pub span: Span,
    pub bytes: &'a [u8],
    pub truncated: u32,
    pub instant: Option<String>,
}

pub(super) fn packets<'a>(
    bytes: &'a [u8],
    config: &Config,
    replay: Option<&Input>,
    ranges: &Ranges,
) -> Result<(Vec<Packet<'a>>, Metadata)> {
    let source_sha256 = hash(bytes);
    let mut packets = vec![];
    let mut metadata = Metadata::new();
    let mut header = None;
    let mut interfaces = BTreeMap::new();
    let mut current = None;
    let mut current_member = None;
    for row in CaptureIter::new(bytes, config.limits.clone(), config.parse_mode)? {
        let row = row?;
        let offset = row.offset();
        let length = u32::try_from(row.raw().len()).map_err(|_| bad("record_length"))?;
        let digest = hash(row.raw());
        let key = (offset, length, digest);
        let Some((meta, packet)) = row.packet() else {
            match row.kind() {
                RecordKind::LegacyHeader(_) | RecordKind::Section { .. } => {
                    header = Some(key);
                    interfaces.clear();
                }
                RecordKind::Interface(i) => {
                    interfaces.insert(i.id, key);
                }
                _ => {}
            }
            continue;
        };
        if packets.len() >= 65536 {
            return Err(Error::limit("bundle_packets"));
        }
        let begin = offset as usize + meta.data_offset;
        let mut span = Span {
            source_sha256,
            frame: meta.frame,
            member: 0,
            object: None,
            record_offset: offset,
            record_length: length,
            record_sha256: digest,
            data_offset: meta.data_offset as u32,
            packet_offset: 0,
            length: 0,
            bytes_sha256: [0; 32],
        };
        if let Some(input) = replay {
            let f = input
                .frames
                .get(packets.len())
                .ok_or_else(|| bad("replay_frame"))?;
            let (member, frame) = f.at;
            if f.physical != meta.interface {
                return Err(bad("export_interface"));
            }
            if current_member != Some(member) {
                current = Some(RangeIndex::open(
                    ranges.get(&member).ok_or_else(|| bad("range_index"))?,
                    65536,
                )?);
                current_member = Some(member);
            }
            let idx = current.as_mut().ok_or_else(|| bad("range_index"))?;
            let entry = idx.frame(frame)?.ok_or_else(|| bad("original_frame"))?;
            let raw = f.origin.encode();
            let origin = Receipt::parse(&raw)?;
            if origin.raw("object")? != idx.object().json().encode()
                || origin.string("source_sha256")? != name(&idx.source_sha256())
                || origin.string("record_offset")? != entry.record_offset.to_string()
                || origin.string("record_sha256")? != name(&entry.record_sha256)
                || origin.raw("data_offset")? != entry.data_offset.to_string()
                || u64::from(entry.data_offset) + u64::from(meta.captured_len)
                    > u64::from(entry.record_length)
            {
                return Err(bad("origin_mismatch"));
            }
            span = Span {
                source_sha256: idx.source_sha256(),
                frame,
                member,
                object: Some(idx.object().clone()),
                record_offset: entry.record_offset,
                record_length: entry.record_length,
                record_sha256: entry.record_sha256,
                data_offset: entry.data_offset,
                ..span
            };
        } else {
            metadata.insert(
                meta.frame,
                header
                    .into_iter()
                    .chain(interfaces.get(&meta.interface).copied())
                    .collect(),
            );
        }
        packets.push(Packet {
            span,
            bytes: &bytes[begin..begin + packet.len()],
            truncated: meta.original_len.saturating_sub(meta.captured_len),
            instant: meta
                .timestamp
                .as_ref()
                .and_then(|t| t.unix_nanos().ok())
                .map(|t| t.to_string()),
        });
    }
    if replay.is_some_and(|i| i.frames.len() != packets.len()) {
        return Err(bad("export_frames"));
    }
    Ok((packets, metadata))
}
