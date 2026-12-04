//! DNP3 transport function: one-octet FIR/FIN/sequence headers joining link user
//! data into application fragments, per link address pair. Any discontinuity
//! drops the partial fragment; nothing is bridged across bytes that did not join.
use super::{issue, Dnp3Result, FunctionCode, MessageClass, UnfinishedFragment};
use crate::provenance::EvidenceBytes;
use crate::{Error, Limits, Result};
use std::collections::BTreeMap;

/// Link (source, destination) addresses.
pub(super) type Key = (u16, u16);

struct Assembly {
    last_sequence: u8,
    seen_segments: BTreeMap<u8, Vec<u8>>,
    direction: bool,
    bytes: EvidenceBytes,
    frames: Vec<usize>,
}

/// A transport-complete application fragment: its bytes after the transport
/// headers and the indices of every link frame that carried them.
pub(super) struct Reassembled {
    pub bytes: EvidenceBytes,
    pub frames: Vec<usize>,
}

/// One link frame's nonempty user data, as offered to the transport function.
pub(super) struct Segment<'a> {
    pub key: Key,
    pub direction: bool,
    /// Index of the link frame that carried the segment.
    pub frame_id: usize,
    /// The transport header octet followed by the fragment bytes.
    pub data: &'a EvidenceBytes,
    /// Time reported with any issue this segment raises.
    pub at: i64,
}

/// Report the drop of `partial` (whose link addresses are `key`) as `code`
/// over `packets`, and record it as an unfinished fragment when its bytes came
/// from one capture. A partial whose first application octets name an
/// unsolicited response, a confirmation or a function outside the
/// request/response model answers no request, so it competes with nothing.
fn drop_partial(
    out: &mut Dnp3Result,
    key: Key,
    partial: &Assembly,
    code: &'static str,
    packets: Vec<crate::provenance::PacketId>,
    at: i64,
    limits: &Limits,
) -> Result<()> {
    let index = out.issues.len();
    issue(out, code, packets, at, limits)?;
    let Some(capture) = partial.bytes.capture_scope() else {
        return Ok(());
    };
    let (source, destination) = key;
    let prefix = match partial.bytes.data() {
        [control, function, ..] => {
            let unsolicited = control & 0x10 != 0;
            let (controller, outstation) =
                match FunctionCode::from_wire(*function).class(unsolicited) {
                    MessageClass::Request => (source, destination),
                    MessageClass::Response => (destination, source),
                    _ => return Ok(()),
                };
            format!("{controller}:{outstation}:{}", control & 0x0f)
        }
        _ => String::new(),
    };
    out.unfinished.push(UnfinishedFragment {
        capture,
        prefix,
        issue: index,
    });
    Ok(())
}

#[derive(Default)]
pub(super) struct Transport {
    assemblies: BTreeMap<Key, Assembly>,
}

impl Transport {
    pub(super) fn direction_changed(&self, key: Key, direction: bool) -> bool {
        self.assemblies
            .get(&key)
            .is_some_and(|p| p.direction != direction)
    }

    pub(super) fn remove(&mut self, key: Key) {
        self.assemblies.remove(&key);
    }

    /// Drop every partial fragment, reporting each with `code` at `at`.
    pub(super) fn interrupt_all(
        &mut self,
        out: &mut Dnp3Result,
        code: &'static str,
        at: i64,
        limits: &Limits,
    ) -> Result<()> {
        for (key, partial) in std::mem::take(&mut self.assemblies) {
            drop_partial(
                out,
                key,
                &partial,
                code,
                partial.bytes.packets(),
                at,
                limits,
            )?;
        }
        Ok(())
    }

    /// Partial fragments left when the contiguous bytes end.
    pub(super) fn finish(self, out: &mut Dnp3Result, at: i64, limits: &Limits) -> Result<()> {
        for (key, pending) in self.assemblies {
            drop_partial(
                out,
                key,
                &pending,
                "incomplete_dnp3_transport_at_gap_or_eof",
                pending.bytes.packets(),
                at,
                limits,
            )?;
        }
        Ok(())
    }

    /// Add one link frame's nonempty user data. `interrupt` runs wherever the
    /// segment breaks continuity for its key, after its issue is recorded, so
    /// the caller can drop dependent application state. Returns the fragment
    /// when this segment carries FIN.
    pub(super) fn push(
        &mut self,
        segment: Segment<'_>,
        out: &mut Dnp3Result,
        limits: &Limits,
        interrupt: &mut dyn FnMut(&mut Dnp3Result) -> Result<()>,
    ) -> Result<Option<Reassembled>> {
        let Segment {
            key,
            direction,
            frame_id,
            data,
            at,
        } = segment;
        let header = data.data()[0];
        let seq = header & 63;
        let first = header & 0x40 != 0;
        let last = header & 0x80 != 0;
        if let Some(previous) = self.assemblies.get_mut(&key) {
            if seq != ((previous.last_sequence + 1) & 63)
                && previous
                    .seen_segments
                    .get(&seq)
                    .is_some_and(|b| b.as_slice() == data.data())
            {
                if previous.frames.len() >= limits.max_protocol_messages {
                    return Err(Error::limit("dnp3_transport_frames"));
                }
                previous.frames.push(frame_id);
                let code = if previous.last_sequence == seq {
                    "duplicate_dnp3_transport_segment"
                } else {
                    "reordered_duplicate_dnp3_transport_segment"
                };
                issue(out, code, data.packets(), at, limits)?;
                return Ok(None);
            }
        }
        let conflicting = !first
            && self.assemblies.get(&key).is_some_and(|p| {
                seq != ((p.last_sequence + 1) & 63) && p.seen_segments.contains_key(&seq)
            });
        if conflicting {
            let old = self
                .assemblies
                .remove(&key)
                .ok_or_else(|| Error::limit("dnp3_state"))?;
            let mut packets = old.bytes.packets();
            packets.extend(data.packets());
            packets.sort();
            packets.dedup();
            drop_partial(
                out,
                key,
                &old,
                "conflicting_dnp3_transport_duplicate",
                packets,
                at,
                limits,
            )?;
            interrupt(out)?;
            return Ok(None);
        }
        if first {
            if let Some(old) = self.assemblies.remove(&key) {
                drop_partial(
                    out,
                    key,
                    &old,
                    "dnp3_transport_restart_before_fin",
                    old.bytes.packets(),
                    at,
                    limits,
                )?;
                interrupt(out)?;
            }

            if data.len() - 1 > limits.max_application_bytes {
                return Err(Error::limit("dnp3_application_bytes"));
            }
            self.assemblies.insert(
                key,
                Assembly {
                    last_sequence: seq,
                    seen_segments: BTreeMap::from([(seq, data.data().to_vec())]),
                    direction,
                    bytes: data.slice(1..data.len())?,
                    frames: vec![frame_id],
                },
            );
        } else {
            match self.assemblies.get_mut(&key) {
                None => {
                    issue(
                        out,
                        "orphan_dnp3_transport_segment",
                        data.packets(),
                        at,
                        limits,
                    )?;
                    interrupt(out)?;
                    return Ok(None);
                }
                Some(assembly) if seq != ((assembly.last_sequence + 1) & 63) => {
                    let old = self
                        .assemblies
                        .remove(&key)
                        .ok_or_else(|| Error::limit("dnp3_state"))?;
                    let mut ids = old.bytes.packets();
                    ids.extend(data.packets());
                    ids.sort();
                    ids.dedup();
                    drop_partial(
                        out,
                        key,
                        &old,
                        "dnp3_transport_sequence_gap_or_conflict",
                        ids,
                        at,
                        limits,
                    )?;
                    interrupt(out)?;
                    return Ok(None);
                }
                Some(assembly) => {
                    assembly
                        .bytes
                        .append(&data.slice(1..data.len())?, limits.max_application_bytes)?;
                    assembly.last_sequence = seq;
                    assembly.seen_segments.insert(seq, data.data().to_vec());
                    if assembly.frames.len() >= limits.max_protocol_messages {
                        return Err(Error::limit("dnp3_transport_frames"));
                    }
                    assembly.frames.push(frame_id);
                }
            }
        }
        if !last {
            return Ok(None);
        }
        let complete = self
            .assemblies
            .remove(&key)
            .ok_or_else(|| Error::limit("dnp3_state"))?;
        Ok(Some(Reassembled {
            bytes: complete.bytes,
            frames: complete.frames,
        }))
    }
}
