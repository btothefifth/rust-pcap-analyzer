//! Fragment sets: admission, contiguous prefixes, completion and expiry.
use super::prefix::{set_prefix_extent, NoInspection, PrefixInspector};
use crate::provenance::{EvidenceBytes, PacketId, SourceSpan};
use crate::wire::{Checksum, ChecksumContext, Datagram, FragmentInfo, Scope};
use crate::{Error, Limits, Result};
use std::collections::{BTreeMap, BTreeSet};
use std::net::IpAddr;

#[derive(Clone, Debug, Eq, PartialEq, Ord, PartialOrd)]
pub(super) struct Key {
    scope: Scope,
    source: IpAddr,
    destination: IpAddr,
    protocol: u8,
    id: u32,
    ipv6: bool,
}
impl Key {
    pub(super) fn new(d: &Datagram, info: &FragmentInfo) -> Self {
        Self {
            scope: d.scope.clone(),
            source: d.source,
            destination: d.destination,
            protocol: if d.ipv6 { 0 } else { d.protocol },
            id: info.id,
            ipv6: d.ipv6,
        }
    }
}
pub(super) struct Part {
    pub(super) start: usize,
    pub(super) end: usize,
    pub(super) more: bool,
    // Dropped once the contiguous prefix owns these bytes.
    pub(super) pending: Option<EvidenceBytes>,
    // A lower-offset fragment can arrive after a higher-offset one has
    // supplied identical bytes. Its source spans win at final reconstruction.
    pub(super) preferred_spans: Vec<SourceSpan>,
}
impl Part {
    pub(super) fn data<'a>(&'a self, prefix: &'a EvidenceBytes) -> &'a [u8] {
        match &self.pending {
            Some(bytes) => bytes.data(),
            None => &prefix.data()[self.start..self.end],
        }
    }
}
pub(super) struct Assembly<V> {
    pub(super) verdict: Option<V>,
    pub(super) prefix: Datagram,
    pub(super) parts: Vec<Part>,
    pub(super) end: Option<usize>,
    pub(super) first_frame: u64,
    pub(super) packets: Vec<PacketId>,
    // Earliest disputed byte or terminal boundary. Quarantined sets only expose
    // evidence before this offset and never complete.
    pub(super) disputed_at: Option<usize>,
    // None once additional bytes cannot change the classification.
    pub(super) next_inspection_len: Option<usize>,
}
#[derive(Clone, Debug)]
pub struct FragmentNotice {
    pub code: &'static str,
    pub packets: Vec<PacketId>,
}
pub enum FragmentOutcome {
    Pending,
    Complete(Datagram, Vec<PacketId>),
    Rejected(FragmentNotice),
}

/// Whether a consumer classifies fragment prefixes. A caller uses one mode for
/// the whole life of a fragment set.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum Mode {
    /// No prefix consumer. Capacity refusals are reported before the arrival
    /// is classified (the v1 history journal ordering), and a quarantined set
    /// schedules no further inspection.
    Replay,
    /// A [`PrefixInspector`] classifies contiguous prefixes for loss attribution.
    Observing,
}

/// A fragment set entered, or stayed in, quarantine during one push.
pub struct Disputed<V> {
    /// The prefix verdict this dispute withdrew; present the first time only.
    pub retracted: Option<V>,
    /// Every packet the disputed set holds.
    pub packets: Vec<PacketId>,
}

/// The result of admitting one datagram. A dispute is reported even when the
/// outcome is an error, because the withdrawn verdict must still be retired.
pub struct Pushed<V> {
    pub outcome: Result<FragmentOutcome>,
    pub disputed: Option<Disputed<V>>,
}

/// Work counters a caller can read; they never affect results.
#[derive(Clone, Copy, Debug, Default, Eq, PartialEq)]
pub struct ReassemblyStats {
    /// Byte comparisons between an arriving fragment and a retained part.
    pub overlap_comparisons: u64,
}

pub struct FragmentReassembler<V = ()> {
    pub(super) sets: BTreeMap<Key, Assembly<V>>,
    pub(super) deadlines: BTreeSet<(u64, Key)>,
    pub(super) retained: usize,
    pub(super) limits: Limits,
    pub(super) stats: ReassemblyStats,
}
impl FragmentReassembler {
    pub fn new(limits: Limits) -> Self {
        Self::with_prefix_cache(limits)
    }
    pub fn push(&mut self, datagram: Datagram, frame: u64) -> Result<FragmentOutcome> {
        self.push_with_contributors(datagram, frame, &[])
    }
    /// Retain enclosing datagram contributors, including exact retransmissions
    /// that supplied no unique bytes to an inner fragment.
    pub fn push_with_contributors(
        &mut self,
        datagram: Datagram,
        frame: u64,
        ancestors: &[PacketId],
    ) -> Result<FragmentOutcome> {
        self.admit(datagram, frame, ancestors, Mode::Replay, &mut NoInspection)
            .outcome
    }
}

impl<V> FragmentReassembler<V> {
    pub fn with_prefix_cache(limits: Limits) -> Self {
        Self {
            sets: BTreeMap::new(),
            deadlines: BTreeSet::new(),
            retained: 0,
            limits,
            stats: ReassemblyStats::default(),
        }
    }
    pub fn stats(&self) -> ReassemblyStats {
        self.stats
    }
    pub fn expire(&mut self, frame: u64) -> Vec<FragmentNotice> {
        self.expire_with(frame, |notice, _| notice)
    }
    /// Return the last prefix decision along with each expired set's contributors.
    pub fn expire_with<T>(
        &mut self,
        frame: u64,
        mut retire: impl FnMut(FragmentNotice, Option<V>) -> T,
    ) -> Vec<T> {
        let mut notices = Vec::new();
        while self
            .deadlines
            .first()
            .is_some_and(|(deadline, _)| *deadline <= frame)
        {
            let Some((_, key)) = self.deadlines.pop_first() else {
                break;
            };
            if let Some(assembly) = self.remove(&key) {
                notices.push(retire(
                    FragmentNotice {
                        code: "fragment_expired",
                        packets: assembly.packets,
                    },
                    assembly.verdict,
                ));
            }
        }
        notices
    }
    fn remove(&mut self, key: &Key) -> Option<Assembly<V>> {
        let a = self.sets.remove(key)?;
        if let Some(deadline) = a
            .first_frame
            .checked_add(self.limits.fragment_frame_lifetime)
            .and_then(|n| n.checked_add(1))
        {
            self.deadlines.remove(&(deadline, key.clone()));
        }

        let size: usize = a.parts.iter().map(|p| p.end - p.start).sum();
        self.retained -= size;
        Some(a)
    }

    /// Admit one datagram. While observing, the inspector classifies the
    /// contiguous prefix at the scheduled length or when header metadata
    /// changes; an unchanged duplicate reuses the cached verdict. The caller
    /// must use the same inspector and policy throughout a fragment set.
    ///
    /// When the arriving fragment belongs to a quarantined set the result
    /// carries a [`Disputed`] report, whose first instance returns any cached
    /// verdict to retract. When the agreed prefix grows, the inspector sees it
    /// for loss attribution only.
    pub fn admit(
        &mut self,
        datagram: Datagram,
        frame: u64,
        ancestors: &[PacketId],
        mode: Mode,
        inspector: &mut dyn PrefixInspector<V>,
    ) -> Pushed<V> {
        let mut disputed = None;
        let outcome =
            self.admit_datagram(datagram, frame, ancestors, mode, inspector, &mut disputed);
        Pushed { outcome, disputed }
    }

    fn admit_datagram(
        &mut self,
        mut datagram: Datagram,
        frame: u64,
        ancestors: &[PacketId],
        mode: Mode,
        inspector: &mut dyn PrefixInspector<V>,
        disputed: &mut Option<Disputed<V>>,
    ) -> Result<FragmentOutcome> {
        self.limits.validate()?;
        datagram.require_complete()?;
        if ancestors.len() > self.limits.max_fragments_per_set {
            return Err(Error::limit("fragment_contributors"));
        }
        let mut ids = datagram.payload.packets();
        if !ancestors.is_empty() {
            ids.extend_from_slice(ancestors);
            ids.sort_unstable();
            ids.dedup();
        }
        let info = match datagram.fragment.clone() {
            Some(x) => x,
            None => {
                if ids.len() > self.limits.max_fragments_per_set {
                    return Err(Error::limit("fragment_contributors"));
                }
                return Ok(FragmentOutcome::Complete(datagram, ids));
            }
        };
        let key = Key::new(&datagram, &info);
        let end = info
            .offset
            .checked_add(datagram.payload.len())
            .ok_or_else(|| Error::limit("fragment_range"))?;
        if end > 65_535 || datagram.payload.is_empty() {
            return Ok(FragmentOutcome::Rejected(FragmentNotice {
                code: "invalid_fragment_range",
                packets: datagram.payload.packets(),
            }));
        }

        if !datagram.payload.validate() {
            return Err(crate::Error::new(
                crate::ErrorCode::Invariant,
                0,
                "provenance",
                "invalid fragment source spans",
            ));
        }
        let existing = self.sets.get(&key);
        let mut admitted_packets = existing.map_or_else(Vec::new, |set| set.packets.clone());
        admitted_packets.extend(ids);
        admitted_packets.sort();
        admitted_packets.dedup();
        let too_many = admitted_packets.len() > self.limits.max_fragments_per_set
            || existing.is_some_and(|set| set.parts.len() >= self.limits.max_fragments_per_set);
        // Plain replay journals capacity refusals before it classifies the
        // arrival. Keep that v1 ordering when no prefix consumer is attached.
        if mode == Mode::Replay && existing.is_none_or(|set| set.verdict.is_none()) {
            if too_many {
                return Err(Error::limit("fragments_per_set"));
            }
            if existing.is_none_or(|set| set.disputed_at.is_none())
                && datagram.payload.len() > self.limits.max_retained_payload - self.retained
            {
                return Err(Error::limit("fragment_payload"));
            }
        }
        let quarantine = existing
            .and_then(|set| set.quarantine_plan(&datagram, &info, end, mode, &mut self.stats));
        let charge = quarantine
            .as_ref()
            .map_or(datagram.payload.len(), |plan| plan.piece_len);
        let total = self
            .retained
            .checked_add(charge)
            .ok_or_else(|| Error::limit("fragment_payload"))?;
        let refusal = if too_many {
            Some("fragments_per_set")
        } else if total > self.limits.max_retained_payload {
            Some("fragment_payload")
        } else {
            None
        };

        if let Some(plan) = quarantine {
            let set = self.sets.get_mut(&key).expect("disputed set exists");
            let code = plan.code;
            let packets = refusal.is_none().then_some(admitted_packets);
            *disputed =
                Some(set.inspect_quarantine(datagram, &info, plan, packets, mode, inspector)?);
            if let Some(reason) = refusal {
                return Err(Error::limit(reason));
            }
            // Replay still records contributors, but has no prefix inspection
            // to schedule after this set has entered quarantine.
            if mode == Mode::Replay {
                set.next_inspection_len = None;
            }
            self.retained = total;
            return Ok(FragmentOutcome::Rejected(FragmentNotice {
                code,
                packets: set.packets.clone(),
            }));
        }
        if let Some(reason) = refusal {
            if let (Some(set), Mode::Observing) = (existing, mode) {
                if set.reusable_verdict(&datagram, &info).is_none() {
                    set.inspect_refused(datagram, &info, end, &admitted_packets, inspector)?;
                }
            }
            return Err(Error::limit(reason));
        }
        if !self.sets.contains_key(&key) {
            if self.sets.len() >= self.limits.max_fragment_sets {
                return Err(Error::limit("fragment_sets"));
            }

            // Copy fixed metadata, not a full payload that is immediately discarded.
            let prefix = with_payload(&datagram, EvidenceBytes::default());
            if let Some(deadline) = frame
                .checked_add(self.limits.fragment_frame_lifetime)
                .and_then(|n| n.checked_add(1))
            {
                self.deadlines.insert((deadline, key.clone()));
            }

            self.sets.insert(
                key.clone(),
                Assembly {
                    prefix,
                    parts: Vec::new(),
                    end: None,
                    first_frame: frame,
                    packets: Vec::new(),
                    disputed_at: None,
                    next_inspection_len: Some(1),
                    verdict: None,
                },
            );
        }
        let mut ready = false;
        {
            let set = self
                .sets
                .get_mut(&key)
                .ok_or_else(|| Error::limit("fragment_state"))?;
            set.packets = admitted_packets;
            let learned_end = !info.more && set.end.is_none();
            // Conflict checks above established equality on every overlap.
            let repeat = set.reusable_metadata(&datagram, &info);
            let previous_checksum = (set.prefix.ip_checksum, set.prefix.checksum_context);
            update_metadata(&mut set.prefix, &datagram, &info);
            let checksum_changed =
                previous_checksum != (set.prefix.ip_checksum, set.prefix.checksum_context);
            if !info.more {
                set.end = Some(end);
            }
            self.retained = total;
            let index = set.parts.partition_point(|part| part.start <= info.offset);
            let preferred_spans = if set
                .parts
                .get(index)
                .is_some_and(|next| next.start < end && next.start < set.prefix.payload.len())
            {
                datagram.payload.spans().to_vec()
            } else {
                Vec::new()
            };
            set.parts.insert(
                index,
                Part {
                    preferred_spans,
                    start: info.offset,
                    end,
                    more: info.more,
                    pending: Some(std::mem::take(&mut datagram.payload)),
                },
            );
            if let Err(error) = set.extend_prefix(index) {
                set.disputed_at = Some(0);
                *disputed = Some(Disputed {
                    retracted: set.verdict.take(),
                    packets: set.packets.clone(),
                });
                return Err(error);
            }
            let contiguous = set.prefix.payload.len();
            if let Some(total) = set.end {
                ready = contiguous == total;
                if ready {
                    let overhead = if key.ipv6 {
                        set.prefix.network_header_len.saturating_sub(48)
                    } else {
                        set.prefix.network_header_len
                    };
                    if total + overhead > 65_535 {
                        set.disputed_at = Some(0);
                        *disputed = Some(Disputed {
                            retracted: set.verdict.take(),
                            packets: set.packets.clone(),
                        });
                        return Ok(FragmentOutcome::Rejected(FragmentNotice {
                            code: "reassembled_ip_length_overflow",
                            packets: set.packets.clone(),
                        }));
                    }
                }
            }
            // The terminal fragment can establish a decisive length while a hole
            // remains. A new offset-zero witness can reuse a classification
            // only after the overlapping bytes and header metadata agree.
            let new_prefix = set
                .next_inspection_len
                .is_some_and(|next| contiguous >= next);
            if !ready
                && contiguous > 0
                && (new_prefix || learned_end || checksum_changed || (info.offset == 0 && !repeat))
            {
                if mode == Mode::Observing {
                    let prefix = &mut set.prefix;
                    set_prefix_extent(prefix, set.end);
                    let (next, verdict) = inspector.inspect(prefix, &set.packets);
                    set.next_inspection_len = next.map(|n| n.max(contiguous + 1));
                    set.verdict = verdict;
                } else {
                    set.next_inspection_len = Some(1);
                    set.verdict = None;
                }
            }
        }
        if !ready {
            return Ok(FragmentOutcome::Pending);
        }
        let mut set = self
            .remove(&key)
            .ok_or_else(|| Error::limit("fragment_state"))?;
        set.restore_overlap_sources()?;
        set.prefix.declared_payload_len = set.prefix.payload.len();
        set.prefix.fragment = None;
        Ok(FragmentOutcome::Complete(set.prefix, set.packets))
    }
    pub fn finish(self) -> Vec<FragmentNotice> {
        self.finish_with(|notice, _| notice)
    }
    /// Retire every remaining set and its prefix decision together.
    pub fn finish_with<T>(self, mut retire: impl FnMut(FragmentNotice, Option<V>) -> T) -> Vec<T> {
        self.sets
            .into_values()
            .map(|set| {
                retire(
                    FragmentNotice {
                        code: if set.disputed_at.is_some() {
                            "fragment_quarantine_at_eof"
                        } else {
                            "incomplete_fragment_set_at_eof"
                        },
                        packets: set.packets,
                    },
                    set.verdict,
                )
            })
            .collect()
    }
}

impl<V> Assembly<V> {
    fn restore_overlap_sources(&mut self) -> Result<()> {
        if !self.parts.iter().any(|p| !p.preferred_spans.is_empty()) {
            return Ok(());
        }
        let prefix = &self.prefix.payload;
        let mut joined = EvidenceBytes::default();
        for part in &self.parts {
            let start = joined.len();
            if start >= part.end {
                continue;
            }
            if part.preferred_spans.is_empty() {
                joined.append(&prefix.slice(start..part.end)?, 65_535)?;
                continue;
            }
            for span in &part.preferred_spans {
                let a = start.max(part.start + span.start);
                let b = part.start + span.end;
                if a < b {
                    let bytes = EvidenceBytes::from_packet(
                        &prefix.data()[a..b],
                        span.packet,
                        span.packet_start + (a - part.start - span.start),
                    );
                    joined.append(&bytes, 65_535)?;
                }
            }
        }
        self.prefix.payload = joined;
        Ok(())
    }

    fn extend_prefix(&mut self, index: usize) -> Result<()> {
        let prefix = &mut self.prefix.payload;
        for part in &mut self.parts[index..] {
            if part.start > prefix.len() {
                break;
            }
            if let Some(bytes) = part.pending.take() {
                append_contiguous(prefix, part.start, bytes)?;
            }
        }
        Ok(())
    }
}

fn with_payload(template: &Datagram, payload: EvidenceBytes) -> Datagram {
    Datagram {
        scope: template.scope.clone(),
        fragment: template.fragment.clone(),
        payload,
        ..*template
    }
}

pub(super) fn append_pending<'a>(
    prefix: &mut EvidenceBytes,
    base: usize,
    parts: impl IntoIterator<Item = &'a Part>,
    bound: usize,
) -> Result<()> {
    for part in parts {
        let start = base + prefix.len();
        if part.start > start || start >= bound {
            break;
        }
        let stop = part.end.min(bound);
        if stop > start {
            if let Some(bytes) = &part.pending {
                prefix.append(&bytes.slice(start - part.start..stop - part.start)?, 65_535)?;
            }
        }
    }
    Ok(())
}

pub(super) fn append_contiguous(
    prefix: &mut EvidenceBytes,
    start: usize,
    bytes: EvidenceBytes,
) -> Result<()> {
    if prefix.is_empty() {
        *prefix = bytes;
    } else if start == prefix.len() {
        prefix.append(&bytes, 65_535)?;
    } else if start + bytes.len() > prefix.len() {
        prefix.append(&bytes.slice(prefix.len() - start..bytes.len())?, 65_535)?;
    }
    Ok(())
}

pub(super) fn update_metadata(prefix: &mut Datagram, arrival: &Datagram, info: &FragmentInfo) {
    if info.offset == 0 {
        // RFC 8200 §4.5 gives the offset-zero fragment authority over Next Header.
        prefix.fragment = Some(info.clone());
        prefix.protocol = arrival.protocol;
        prefix.network_header_len = arrival.network_header_len;
    }
    if arrival.ip_checksum == Checksum::Invalid {
        prefix.ip_checksum = Checksum::Invalid;
    }
    if arrival.checksum_context == ChecksumContext::Unsupported {
        prefix.checksum_context = ChecksumContext::Unsupported;
    }
}
