//! Passive DNP3 framing and transport/application fragment reconstruction.
//! Raw object bytes remain authoritative; bounded semantic interpretation lives
//! in [`objects`] and [`workflow`] and never implies endpoint/device effects.
//!
//! [`decode`] runs three state machines over each contiguous stream chunk:
//! [`link`] frames and checks CRCs, `transport` joins segments into application
//! fragments, and [`app`] assembles fragments into messages.
pub mod app;
pub mod confirm;
pub(crate) mod continuation;
pub mod depth;
pub mod file;
pub(crate) mod file_object;
pub mod link;
pub mod objects;
pub mod opacity;
pub mod pairing;
pub mod probe;
mod transport;
pub mod workflow;

pub use app::{function_code, ApplicationFragment, ApplicationMessage, FunctionCode, MessageClass};
pub use link::{crc16_dnp, link_control, parse_link, LinkControl, LinkFrame, RejectedLinkRange};

use crate::continuity::{self, Start};
use crate::provenance::PacketId;
use crate::tcp::StreamResult;
use crate::{Error, ErrorCode, Limits, ProtocolId, Result};
use app::Applications;
use std::collections::BTreeSet;
use transport::{Segment, Transport};

#[derive(Clone, Debug)]
pub struct ProtocolIssue {
    pub code: &'static str,
    pub packets: Vec<PacketId>,
    pub stream_offset: i64,
}
/// Everything [`decode`] found in one stream. Fragments index `frames` and
/// messages index `fragments`; the indices are valid because only the decoder
/// builds a result (AD-5), so consumers do not re-derive them from raw bytes.
#[derive(Clone, Debug, Default)]
pub struct Dnp3Result {
    frames: Vec<LinkFrame>,
    fragments: Vec<ApplicationFragment>,
    messages: Vec<ApplicationMessage>,
    issues: Vec<ProtocolIssue>,
    rejected_link_ranges: Vec<RejectedLinkRange>,
    unfinished: Vec<UnfinishedFragment>,
    unread: Vec<(i64, i64)>,
    /// Those of them that a message can have which goes on after the last byte.
    open: Vec<(i64, i64)>,
    /// See [`Dnp3Result::after`].
    contested: BTreeSet<usize>,
    resumed: bool,
}

/// A transport fragment dropped before its final segment. It is not a message,
/// but it may be the request or response another message's transaction lacks,
/// so it competes with the groups of its key ([`pairing::Dnp3Pairing`]).
#[derive(Clone, Debug, Eq, PartialEq)]
pub struct UnfinishedFragment {
    /// The one capture its bytes came from.
    pub capture: [u8; 32],
    /// `controller:outstation:sequence|side`: `side` is `request`,
    /// `response` or `unknown` (the function was not observed; then one
    /// fragment is recorded under both orientations), and `sequence` is `*`
    /// when no application octet was observed.
    pub prefix: String,
    /// The offset in the stream where its first link frame starts.
    pub start: i64,
    /// Index of the issue that reported the drop in [`Dnp3Result::issues`].
    pub issue: usize,
}
impl Dnp3Result {
    /// The caller left out what the connection carried before `stream` begins (`resumes`) or
    /// after it ends (`continues`). Bytes that belong to a message cut off there are not lost.
    pub fn cut_by_caller(&mut self, stream: &StreamResult, resumes: bool, continues: bool) {
        let (Some(first), Some(last)) = (stream.chunks.first(), stream.chunks.last()) else {
            return;
        };
        if continues {
            let open = &self.open;
            for (_, end) in &mut self.unread {
                let cut = open.iter().find(|(_, last)| last == end);
                *end = cut.map_or(*end, |(start, _)| *start);
            }
            self.unread.retain(|(start, end)| start < end);
            let issues = &self.issues;
            self.unfinished.retain(|fragment| {
                let ended = issues[fragment.issue].code == transport::ENDED;
                fragment.start < last.offset || !ended
            });
        }
        if resumes {
            self.unread.sort_unstable();
            let damaged = &self.rejected_link_ranges;
            let mut to = first.offset;
            for (start, end) in &mut self.unread {
                if *start == to {
                    let inside = damaged.iter().map(RejectedLinkRange::stream_offset);
                    let inside = inside.filter(|at| (*start..*end).contains(at));
                    *start = inside.min().unwrap_or(*end);
                    to = *start;
                }
            }
            self.unread.retain(|(start, end)| start < end);
        }
    }

    /// The caller left out packets before `start`. Some requests in them have no response yet,
    /// so messages with their identifiers do not say which request a response belongs to.
    pub fn after(&mut self, start: &Start) {
        let other = start.protocol != ProtocolId::Dnp3;
        let messages = self.messages.iter().enumerate();
        let contested = messages.filter(|(_, message)| {
            let key = continuity::Key::Dnp3(pairing::Key::of(message));
            other || start.open.contains(&key)
        });
        self.contested = contested.map(|(index, _)| index).collect();
        self.resumed = true;
    }

    pub(crate) fn contested(&self, message: usize) -> bool {
        self.contested.contains(&message)
    }

    /// Whether the caller left out messages before the first one here.
    pub fn resumed(&self) -> bool {
        self.resumed
    }

    pub fn frames(&self) -> &[LinkFrame] {
        &self.frames
    }
    pub fn fragments(&self) -> &[ApplicationFragment] {
        &self.fragments
    }
    pub fn messages(&self) -> &[ApplicationMessage] {
        &self.messages
    }
    pub fn issues(&self) -> &[ProtocolIssue] {
        &self.issues
    }
    pub fn rejected_link_ranges(&self) -> &[RejectedLinkRange] {
        &self.rejected_link_ranges
    }
    /// Transport fragments dropped before their final segment, in drop order.
    pub fn unfinished(&self) -> &[UnfinishedFragment] {
        &self.unfinished
    }
    /// The parts of the stream that may belong to a message which this result does not
    /// name: damaged frames, bytes outside of frames, and frames that fit no message.
    pub fn unread(&self) -> &[(i64, i64)] {
        &self.unread
    }
    /// Counts the bytes of a frame as unread.
    fn leave_unread(&mut self, frame: usize) {
        if let Some(frame) = self.frames.get(frame) {
            let start = frame.stream_offset();
            self.unread.push((start, start + frame.raw().len() as i64));
        }
    }
}

fn issue(
    out: &mut Dnp3Result,
    code: &'static str,
    packets: Vec<PacketId>,
    at: i64,
    limits: &Limits,
) -> Result<()> {
    if out.issues.len() >= limits.max_protocol_messages {
        return Err(Error::limit("dnp3_issues"));
    }
    out.issues.push(ProtocolIssue {
        code,
        packets,
        stream_offset: at,
    });
    Ok(())
}

pub fn decode(stream: &StreamResult, limits: &Limits) -> Result<Dnp3Result> {
    limits.validate()?;
    let mut out = Dnp3Result::default();
    let mut rejected_bytes = 0usize;
    for chunk in &stream.chunks {
        let extent = i64::try_from(chunk.bytes.len()).map_err(|_| Error::limit("stream_offset"))?;
        chunk
            .offset
            .checked_add(extent)
            .ok_or_else(|| Error::limit("stream_offset"))?;
        if !chunk.bytes.validate() {
            return Err(Error::new(
                ErrorCode::Invariant,
                0,
                "provenance",
                "invalid DNP3 source spans",
            ));
        }

        let mut transport = Transport::default();
        let mut applications = Applications::default();
        let mut p = 0;
        let mut skipped = 0usize;
        out.open.clear();
        let (first_fragment, first_message) = (out.fragments.len(), out.messages.len());
        // None of these passes the end of the chunk.
        let unread = |range: std::ops::Range<usize>| {
            let at = |p| chunk.offset + p as i64;
            (at(range.start), at(range.end))
        };
        while p < chunk.bytes.len() {
            if chunk.bytes.data().get(p..p + 2) != Some(&[0x05, 0x64][..]) {
                skipped += 1;
                p += 1;
                continue;
            }
            let parsed = parse_link(&chunk.bytes, p, chunk.offset);
            let (frame, used) = match parsed {
                Ok(x) => x,
                Err(e) => {
                    // A CRC/framing failure invalidates pending transport state.
                    // Otherwise a later sequence could bridge bytes we did not trust.
                    transport.interrupt_all(
                        &mut out,
                        "transport_interrupted_by_bad_frame",
                        chunk.offset + p as i64,
                        limits,
                    )?;
                    applications.interrupt_all(&mut out, limits)?;
                    issue(
                        &mut out,
                        if e.code == ErrorCode::Checksum {
                            "dnp3_crc_failure"
                        } else {
                            "dnp3_invalid_or_truncated_frame"
                        },
                        chunk
                            .bytes
                            .slice(p..(p + 10).min(chunk.bytes.len()))?
                            .packets(),
                        chunk.offset + p as i64,
                        limits,
                    )?;
                    let tail = &chunk.bytes.data()[p..];
                    let declared_length = link::declared_length(tail);
                    let captured_length = declared_length.unwrap_or(tail.len()).min(tail.len());
                    rejected_bytes = rejected_bytes
                        .checked_add(captured_length)
                        .filter(|n| *n <= limits.max_application_bytes)
                        .ok_or_else(|| Error::limit("dnp3_rejected_link_bytes"))?;
                    if out.rejected_link_ranges.len() >= limits.max_protocol_messages {
                        return Err(Error::limit("dnp3_rejected_link_ranges"));
                    }
                    out.rejected_link_ranges.push(RejectedLinkRange {
                        stream_offset: chunk.offset + p as i64,
                        declared_length,
                        code: e.field,
                        incomplete: e.code == ErrorCode::Truncated,
                        raw: chunk.bytes.slice(p..p + captured_length)?,
                    });
                    if e.code == ErrorCode::Truncated {
                        out.open.push(unread(p..chunk.bytes.len()));
                    }
                    if let Some(declared) = declared_length {
                        // Never scan a corrupt frame body for a nested magic.
                        // A short declared frame consumes the rest of this chunk.
                        let rejected = declared.min(tail.len());
                        issue(
                            &mut out,
                            "dnp3_rejected_declared_link_range",
                            chunk.bytes.slice(p..p + rejected)?.packets(),
                            chunk.offset + p as i64,
                            limits,
                        )?;
                        out.unread.push(unread(p - skipped..p + rejected));
                        skipped = 0;
                        p += rejected;
                    } else {
                        // At a recognized but invalid boundary its end is unknown.
                        // Do not silently resynchronize within this stream chunk.
                        issue(
                            &mut out,
                            "dnp3_link_boundary_lost_no_resynchronization",
                            chunk.bytes.slice(p..chunk.bytes.len())?.packets(),
                            chunk.offset + p as i64,
                            limits,
                        )?;
                        out.unread.push(unread(p..chunk.bytes.len()));
                        break;
                    }
                    continue;
                }
            };
            if skipped > 0 {
                transport.interrupt_all(
                    &mut out,
                    "transport_interrupted_by_resynchronization",
                    chunk.offset + p as i64,
                    limits,
                )?;
                applications.interrupt_all(&mut out, limits)?;
                issue(
                    &mut out,
                    "dnp3_link_resynchronized",
                    chunk.bytes.slice(p - skipped..p)?.packets(),
                    chunk.offset + (p - skipped) as i64,
                    limits,
                )?;
                out.unread.push(unread(p - skipped..p));
                skipped = 0;
            }
            p += used;
            if out.frames.len() >= limits.max_protocol_messages {
                return Err(Error::limit("dnp3_frames"));
            }
            let key = (frame.source(), frame.destination());
            let at = frame.stream_offset();
            let frame_id = out.frames.len();
            let data = frame.user_data().clone();
            let control = frame.link_control();
            let primary_user_data = control.primary && [3, 4].contains(&control.function);
            if control.reserved == Some(true) {
                issue(
                    &mut out,
                    "dnp3_reserved_link_control_bit",
                    frame.raw().packets(),
                    at,
                    limits,
                )?;
            }
            if matches!(
                control.function_name,
                "primary_unknown" | "secondary_unknown"
            ) {
                issue(
                    &mut out,
                    "unsupported_dnp3_link_function",
                    frame.raw().packets(),
                    at,
                    limits,
                )?;
            }
            let link_issue = workflow::link_issue(
                frame.control(),
                frame.source(),
                frame.destination(),
                data.len(),
            );
            let link_packets = frame.raw().packets();
            out.frames.push(frame);
            if let Some((_, code)) = link_issue {
                let index = out.issues.len();
                issue(&mut out, code, link_packets, at, limits)?;
                if !data.is_empty() {
                    out.leave_unread(frame_id);
                }
                transport.abandon(&mut out, key, index)?;
                applications.interrupt(&mut out, key, limits)?;
                continue;
            }
            if data.is_empty() {
                continue;
            }
            if !primary_user_data {
                let index = out.issues.len();
                issue(
                    &mut out,
                    "unsupported_dnp3_link_function_with_data",
                    data.packets(),
                    at,
                    limits,
                )?;
                out.leave_unread(frame_id);
                transport.abandon(&mut out, key, index)?;
                applications.interrupt(&mut out, key, limits)?;
                continue;
            }
            let direction = control.direction;
            if transport.direction_changed(key, direction)
                || applications.direction_changed(key, direction)
            {
                let index = out.issues.len();
                issue(
                    &mut out,
                    "dnp3_link_direction_changed_within_assembly",
                    data.packets(),
                    at,
                    limits,
                )?;
                transport.abandon(&mut out, key, index)?;
                applications.interrupt(&mut out, key, limits)?;
            }
            let segment = Segment {
                key,
                direction,
                frame_id,
                data: &data,
                at,
            };
            let Some(complete) = transport.push(segment, &mut out, limits, &mut |out| {
                applications.interrupt(out, key, limits)
            })?
            else {
                continue;
            };
            let frames = complete.frames.clone();
            let frag =
                match app::app_fragment(complete.bytes.clone(), key.0, key.1, complete.frames) {
                    Ok(frag) => frag,
                    Err(_) => {
                        issue(
                            &mut out,
                            "invalid_dnp3_application_header",
                            complete.bytes.packets(),
                            at,
                            limits,
                        )?;
                        frames.iter().for_each(|frame| out.leave_unread(*frame));
                        applications.interrupt(&mut out, key, limits)?;
                        continue;
                    }
                };
            applications.push(&mut out, frag, direction, at, limits)?;
        }
        if skipped > 0 {
            issue(
                &mut out,
                "trailing_unframed_dnp3_bytes",
                chunk.bytes.slice(p - skipped..p)?.packets(),
                chunk.offset + (p - skipped) as i64,
                limits,
            )?;
            // The last one can be the first byte of a frame.
            if chunk.bytes.data()[p - 1] == 0x05 {
                out.open.push(unread(p - 1..p));
            }
            out.unread.push(unread(p - skipped..p));
        }
        let read = out.unread.len();
        transport.finish(&mut out, chunk.offset + chunk.bytes.len() as i64, limits)?;
        out.open.extend_from_slice(&out.unread[read..]);
        applications.finish(&mut out, limits)?;
        // The fragments that no message took.
        let messages = out.messages[first_message..].iter();
        let taken: BTreeSet<usize> = messages.flat_map(|m| m.fragments().to_vec()).collect();
        for index in (first_fragment..out.fragments.len()).filter(|i| !taken.contains(i)) {
            let frames = out.fragments[index].frames().to_vec();
            frames.iter().for_each(|frame| out.leave_unread(*frame));
        }
    }
    Ok(out)
}
