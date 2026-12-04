//! Disputed fragment sets: conflicting bytes or lengths quarantine a set.
use super::prefix::PrefixInspector;
use super::set::{
    append_pending, update_metadata, Assembly, Disputed, Mode, Part, ReassemblyStats,
};
use crate::provenance::{EvidenceBytes, PacketId};
use crate::wire::{Datagram, FragmentInfo};
use crate::{Error, Result};

pub(super) struct Quarantine {
    pub(super) code: &'static str,
    pub(super) bound: usize,
    // Only these arriving bytes would be stored on admission.
    pub(super) piece_len: usize,
}

impl<V> Assembly<V> {
    pub(super) fn quarantine_plan(
        &self,
        arrival: &Datagram,
        info: &FragmentInfo,
        end: usize,
        mode: Mode,
        stats: &mut ReassemblyStats,
    ) -> Option<Quarantine> {
        let conflict = self.conflict(arrival, info, end, stats);
        let (code, bound) = match self.disputed_at {
            Some(old) => (
                "fragment_set_quarantined",
                conflict.map_or(old, |(_, new)| old.min(new)),
            ),
            None => conflict?,
        };
        let stop = end.min(bound);
        let piece_len = if mode == Mode::Observing
            && self.next_inspection_len.is_some_and(|next| next <= bound)
            && stop > self.prefix.payload.len()
        {
            stop.saturating_sub(info.offset)
        } else {
            0
        };
        Some(Quarantine {
            code,
            bound,
            piece_len,
        })
    }

    pub(super) fn inspect_quarantine(
        &mut self,
        arrival: Datagram,
        info: &FragmentInfo,
        plan: Quarantine,
        admitted_packets: Option<Vec<PacketId>>,
        mode: Mode,
        inspector: &mut dyn PrefixInspector<V>,
    ) -> Result<Disputed<V>> {
        let retained = admitted_packets.is_some();
        let start = self.prefix.payload.len();
        let mut preview = None;
        if plan.piece_len > 0 && (retained || info.offset <= start) {
            let index = self.parts.partition_point(|part| part.start <= info.offset);
            let part = Part {
                start: info.offset,
                end: info.offset + plan.piece_len,
                more: info.more,
                pending: Some(arrival.payload.slice(0..plan.piece_len)?),
                preferred_spans: Vec::new(),
            };
            // Build just the newly contiguous suffix. A failed slice, reserve,
            // or append leaves the retained pieces and their charges intact.
            let mut suffix = EvidenceBytes::default();
            append_pending(
                &mut suffix,
                start,
                std::iter::once(&part).chain(&self.parts[index..]),
                plan.bound,
            )?;
            if retained {
                self.parts
                    .try_reserve(1)
                    .map_err(|_| Error::limit("fragment_state"))?;
                self.prefix.payload.append(&suffix, 65_535)?;
                self.parts.insert(index, part);
                for part in &mut self.parts[index..] {
                    if part.start >= self.prefix.payload.len() {
                        break;
                    }
                    if part.end <= self.prefix.payload.len() {
                        part.pending = None;
                    }
                }
                update_metadata(&mut self.prefix, &arrival, info);
            } else if !suffix.is_empty() {
                let mut candidate = self.prefix.clone();
                candidate.payload.append(&suffix, 65_535)?;
                update_metadata(&mut candidate, &arrival, info);
                preview = Some(candidate);
            }
        }
        self.disputed_at = Some(plan.bound);
        if let Some(packets) = admitted_packets {
            self.packets = packets;
        }
        let previous = self.verdict.take();
        let prefix = preview.as_mut().unwrap_or(&mut self.prefix);
        let length = prefix.payload.len();
        if length > start && self.next_inspection_len.is_some_and(|next| length >= next) {
            prefix.fragment = Some(FragmentInfo {
                id: info.id,
                offset: 0,
                more: true,
            });
            prefix.declared_payload_len = length + 1;
            let next = match mode {
                Mode::Observing => inspector.inspect_disputed(prefix, &self.packets),
                Mode::Replay => None,
            };
            if retained {
                self.next_inspection_len = next.map(|n| n.max(length + 1));
            }
        }
        Ok(Disputed {
            retracted: previous,
            packets: self.packets.clone(),
        })
    }

    fn conflict(
        &self,
        datagram: &Datagram,
        info: &FragmentInfo,
        end: usize,
        stats: &mut ReassemblyStats,
    ) -> Option<(&'static str, usize)> {
        if self
            .disputed_at
            .is_some_and(|bound| self.next_inspection_len.is_none_or(|next| next > bound))
        {
            return None;
        }
        // A fragment can violate more than one rule. V1 history records the
        // overlap verdict first, then a range violation, then a disputed end.
        let boundary = self
            .end
            .unwrap_or(65_535)
            .min(if info.more { 65_535 } else { end });
        let mut disagreement = None;
        for part in &self.parts {
            let start = info.offset.max(part.start);
            let stop = end.min(part.end).min(disagreement.unwrap_or(end));
            if start < stop {
                if datagram.ipv6 {
                    return Some(("ipv6_overlapping_fragments", start.min(boundary)));
                }
                let incoming = &datagram.payload.data()[start - info.offset..stop - info.offset];
                let retained =
                    &part.data(&self.prefix.payload)[start - part.start..stop - part.start];
                stats.overlap_comparisons += 1;
                if incoming != retained {
                    let first = incoming
                        .iter()
                        .zip(retained)
                        .position(|(a, b)| a != b)
                        .unwrap();
                    disagreement = Some(start + first);
                }
            }
        }
        if let Some(first) = disagreement {
            return Some(("conflicting_fragment_bytes", first.min(boundary)));
        }
        let terminal = if info.more { self.end } else { Some(end) };
        if let Some(total) = terminal {
            if end > total
                || (info.more && end == total)
                || self
                    .parts
                    .iter()
                    .any(|p| p.end > total || (p.more && p.end == total))
            {
                return Some(("fragment_outside_terminal_length", boundary));
            }
        }
        if !info.more && self.end.is_some_and(|total| total != end) {
            return Some(("conflicting_fragment_terminal_length", boundary));
        }
        None
    }
}
