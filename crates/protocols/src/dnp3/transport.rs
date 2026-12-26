//! DNP3 transport function: one-octet FIR/FIN/sequence headers joining link user
//! data into application fragments, per link address pair. Any discontinuity
//! drops the partial fragment; nothing is bridged across bytes that did not join.
use super::{issue, Dnp3Result, FunctionCode, MessageClass, UnfinishedFragment};
use crate::provenance::EvidenceBytes;
use crate::{Error, Limits, Result};
use std::collections::BTreeMap;

/// The issue of a fragment whose last segments did not come before the bytes end.
pub(super) const ENDED: &str = "incomplete_dnp3_transport_at_gap_or_eof";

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
/// over `packets`, then record it as unfinished ([`record_unfinished`]).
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
    record_unfinished(out, key, partial, index)
}

/// Record a dropped partial fragment whose drop issue is `issue`, when it may
/// be the request or response another message's transaction lacks.
///
/// Its capture is the one capture of every link frame that carried it. Its
/// side follows the function code of its first application octets; with only
/// the application control octet the side and the orientation are unknown (a
/// competitor is recorded for both orientations), and with no application
/// octet the sequence is unknown too. Nothing is recorded for a fragment that
/// continues a multi-fragment message (its message is reported incomplete and
/// competes as such), nor for one that can answer or be answered by nothing in
/// the request/response model: an unsolicited response, a confirmation, a
/// request that suppresses its response or an unknown function.
fn record_unfinished(
    out: &mut Dnp3Result,
    key: Key,
    partial: &Assembly,
    issue: usize,
) -> Result<()> {
    let scopes = |frame: &usize| out.frames.get(*frame).and_then(|f| f.raw().capture_scope());
    let mut captures = partial.frames.iter().map(scopes);
    let capture = captures.next().flatten();
    let capture = capture.filter(|capture| captures.all(|other| other == Some(*capture)));
    let unread = |out: &mut Dnp3Result| partial.frames.iter().for_each(|f| out.leave_unread(*f));
    let Some(capture) = capture else {
        unread(out);
        return Ok(());
    };
    let (source, destination) = key;
    let (orientations, sequence, side) = match partial.bytes.data() {
        [] => (2, None, Side::Unknown),
        [control, rest @ ..] => {
            if control & 0x80 == 0 {
                unread(out);
                return Ok(());
            }
            let sequence = Some(control & 0x0f);
            match rest.first() {
                // An unsolicited response has its own sequence space.
                None if control & 0x10 != 0 => return Ok(()),
                None => (2, sequence, Side::Unknown),
                Some(function) => {
                    let function = FunctionCode::from_wire(*function);
                    match function.class(control & 0x10 != 0) {
                        MessageClass::Request if !function.suppresses_response() => {
                            (1, sequence, Side::Request)
                        }
                        MessageClass::Response => (1, sequence, Side::Response),
                        _ => return Ok(()),
                    }
                }
            }
        }
    };
    // A request travels from the controller; a response from the outstation.
    let (controller, outstation) = match side {
        Side::Response => (destination, source),
        _ => (source, destination),
    };
    let first = partial.frames.first().and_then(|&f| out.frames.get(f));
    let start = first.map_or(0, |frame| frame.stream_offset());
    let mut pairs = vec![(controller, outstation)];
    if orientations == 2 && controller != outstation {
        pairs.push((outstation, controller));
    }
    for (controller, outstation) in pairs {
        out.unfinished.push(UnfinishedFragment {
            capture,
            prefix: unfinished_prefix(controller, outstation, sequence, side),
            start,
            issue,
        });
    }
    Ok(())
}

/// The role an unfinished fragment would have had.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub(super) enum Side {
    Request,
    Response,
    Unknown,
}

/// The competing-evidence prefix of an unfinished fragment:
/// `controller:outstation:sequence|side`, with `*` for an unknown sequence.
pub(super) fn unfinished_prefix(
    controller: u16,
    outstation: u16,
    sequence: Option<u8>,
    side: Side,
) -> String {
    let sequence = sequence.map_or_else(|| "*".to_string(), |s| s.to_string());
    let side = match side {
        Side::Request => "request",
        Side::Response => "response",
        Side::Unknown => "unknown",
    };
    format!("{controller}:{outstation}:{sequence}|{side}")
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

    /// Drop the partial fragment of `key` after the link-layer issue at
    /// index `issue` interrupted it, recording it as unfinished.
    pub(super) fn abandon(&mut self, out: &mut Dnp3Result, key: Key, issue: usize) -> Result<()> {
        match self.assemblies.remove(&key) {
            Some(partial) => record_unfinished(out, key, &partial, issue),
            None => Ok(()),
        }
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
                ENDED,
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
            out.leave_unread(frame_id);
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
                    out.leave_unread(frame_id);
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
                    out.leave_unread(frame_id);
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
