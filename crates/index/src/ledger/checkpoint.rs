//! The ledger's portion of the chain checkpoint. Birth order recreates
//! generation order and the relative order of live tuple IDs. The idle
//! indexes, Community IDs and per-member statistics need no persisted copy.
mod key;
#[cfg(test)]
mod tests;

use super::*;
use crate::config::{IndexCodec, IndexEncoder};
type Decoder<'a> = pcap_evidence_core::codec::Decoder<'a, IndexCodec>;

/// The digests of a checkpoint are checked before it is decoded, so what is wrong here was written so.
fn invalid(d: &Decoder<'_>, detail: &'static str) -> Error {
    Error::new(
        ErrorCode::Invariant,
        d.position() as u64,
        "checkpoint_ledger",
        detail,
    )
}

impl Ledger {
    /// Whether the state has a last part, which only few have. Then its form is another one.
    pub(crate) fn encode_state(&self, e: &mut IndexEncoder) -> Result<bool> {
        e.u64(self.ordinal as u64);
        e.u64(self.sessions.len() as u64);
        for session in self.sessions() {
            let ident = (session.protocol, session.key.clone());
            let tuple = self
                .ids
                .get(&ident)
                .and_then(|id| self.tuples.get(id))
                .ok_or_else(|| invariant("tuple"))?;
            e.0.extend_from_slice(&scope_key(session.protocol, &session.key)?);
            if tuple.sessions.first() == Some(&session.birth_frame) {
                // Expiry uses unit completion times. A fragment's timestamp
                // can change a session's extrema without changing this timer.
                e.option_i128(tuple.last_ns);
            }
            session.encode(e)?;
        }
        e.u64(self.cut_order.len() as u64);
        for ident in self.cut_order.values() {
            e.0.extend_from_slice(&scope_key(ident.0, &ident.1)?);
            let cut = self.cut.get(ident);
            e.u64(cut.ok_or_else(|| invariant("predecessor"))?.birth);
        }
        Ok(self.encode_more(e))
    }

    /// What few chains have, after all else. Nothing stands there for the others.
    fn encode_more(&self, e: &mut IndexEncoder) -> bool {
        let mut told = Vec::new();
        for session in self.sessions() {
            let state = session.tcp.as_ref().map(GenerationState::told);
            for (side, sequence) in state.into_iter().flatten().enumerate() {
                told.extend(sequence.map(|n| (session.birth_frame, side, n)));
            }
        }
        let mut waiting: Vec<u64> = (self.tuples.values().filter(|tuple| tuple.set_back))
            .flat_map(|tuple| tuple.sessions.iter().copied())
            .collect();
        waiting.sort_unstable();
        if told.is_empty() && waiting.is_empty() {
            return false;
        }
        e.u64(told.len() as u64);
        for (birth, side, sequence) in told {
            e.u64(birth);
            e.u8(side as u8);
            e.u32(sequence);
        }
        e.u64(waiting.len() as u64);
        waiting.into_iter().for_each(|birth| e.u64(birth));
        true
    }

    fn decode_more(&mut self, d: &mut Decoder<'_>) -> Result<()> {
        let mut previous = None;
        let told = d.u64()?;
        for _ in 0..told {
            let at = (d.u64()?, usize::from(d.boolean()?));
            let sequence = d.u32()?;
            let session = self.sessions.get_mut(&at.0);
            let state = session.and_then(|s| s.tcp.as_mut());
            if previous.replace(at) >= Some(at)
                || !state.is_some_and(|state| state.restore_told(at.1, sequence))
            {
                return Err(invalid(d, "invalid acknowledged position"));
            }
        }
        let mut previous = None;
        let waiting = d.u64()?;
        for _ in 0..waiting {
            let birth = d.u64()?;
            let session = self.sessions.get(&birth);
            let state = session.and_then(|s| s.tcp.as_ref());
            let ident = session.map(|s| (s.protocol, s.key.clone()));
            let id = ident.and_then(|ident| self.ids.get(&ident));
            let tuple = id.and_then(|id| self.tuples.get_mut(id));
            let tuple = tuple.filter(|tuple| tuple.sessions == [birth]);
            let (Some(tuple), true) = (
                tuple.filter(|_| previous.replace(birth) < Some(birth)),
                state.is_some_and(GenerationState::endures),
            ) else {
                return Err(invalid(d, "invalid connection before a clock change"));
            };
            tuple.set_back = true;
        }
        if told == 0 && waiting == 0 {
            return Err(invalid(d, "empty last part"));
        }
        Ok(())
    }

    pub(crate) fn decode_state(
        d: &mut Decoder<'_>,
        c: &IndexConfig,
        through_frame: u64,
        more: bool,
    ) -> Result<Self> {
        let mut ledger = Self::new(c);
        let ordinal = d.u64()?;
        if ordinal > through_frame {
            return Err(invalid(d, "TCP ordinal beyond checkpoint"));
        }
        ledger.ordinal = usize::try_from(ordinal).map_err(|_| Error::limit("index_tcp_ordinal"))?;
        let count = d.u64()?;
        if count > c.max_sessions as u64 {
            return Err(Error::limit("index_sessions"));
        }
        let mut births = BTreeSet::new();
        let mut remaining = through_frame;
        let mut previous = 0;
        let mut tcp_generations = 0;
        for _ in 0..count {
            let (ident, ports) = key::read(d, c.max_tunnel_depth)?;
            let first = !ledger.ids.contains_key(&ident);
            let last_ns = if first { d.option_i128()? } else { None };
            let s = Session::decode(d, &ident, ports, &ledger, through_frame)?;
            if s.birth_frame <= previous
                || !births.insert(s.birth_frame)
                || (!first && (s.protocol != 6 || s.predecessor.is_some()))
                || s.predecessor.is_some_and(|p| !births.insert(p))
            {
                return Err(invalid(d, "duplicate or unordered birth"));
            }
            previous = s.birth_frame;
            remaining = remaining
                .checked_sub(s.packets[0] + s.packets[1])
                .ok_or_else(|| invalid(d, "more assigned packets than frames"))?;
            tcp_generations += u64::from(s.tcp.is_some());
            if tcp_generations > ordinal {
                return Err(invalid(d, "more generations than recorded TCP segments"));
            }
            let id = ledger.add_birth(&ident, s.birth_frame)?;
            ledger.touch(id, s.last_frame, last_ns)?;
            ledger.sessions.insert(s.birth_frame, s);
        }
        ledger.peak_sessions = ledger.sessions.len();
        for tuple in ledger.tuples.values() {
            let mut sessions = tuple.sessions.iter().map(|birth| &ledger.sessions[birth]);
            let valid = match tuple.last_ns {
                Some(t) => {
                    sessions.any(|s| s.first_ns.is_some_and(|f| f <= t) && Some(t) <= s.last_ns)
                }
                None => sessions.all(|s| s.packets_without_timestamp > 0),
            };
            if !valid {
                return Err(invalid(d, "idle time inconsistent with session timestamps"));
            }
        }
        let cuts = d.u64()?;
        if cuts > c.max_sessions as u64 {
            return Err(invalid(d, "too many predecessor links"));
        }
        for _ in 0..cuts {
            let (ident, _) = key::read(d, c.max_tunnel_depth)?;
            let birth = d.u64()?;
            if !(1..=through_frame).contains(&birth)
                || !births.insert(birth)
                || ledger.ids.contains_key(&ident)
                || !ledger.remember(ident, birth)
            {
                return Err(invalid(d, "invalid predecessor link"));
            }
        }
        if more {
            ledger.decode_more(d)?;
        }
        Ok(ledger)
    }
}

impl Session {
    fn encode(&self, e: &mut IndexEncoder) -> Result<()> {
        e.u64(self.birth_frame);
        e.u8(self.initiator as u8);
        for n in self.packets.into_iter().chain(self.bytes) {
            e.u64(n);
        }
        e.u64(self.packets_without_timestamp);
        e.u64(self.first_frame);
        e.u64(self.last_frame);
        e.option_i128(self.first_ns);
        e.option_i128(self.last_ns);
        // Frame numbers start at one. Zero denotes an absent reference.
        e.u64(self.predecessor.unwrap_or(0));
        if let Some(tcp) = &self.tcp {
            e.u64(self.ambiguous_frames);
            e.u64(self.ambiguous_first_frame.unwrap_or(0));
            e.u8(u8::from(self.late_syn_after_data));
            tcp.encode_checkpoint(e)?;
            for starts in self.provisional_starts.iter().flatten() {
                e.u32(starts.earliest);
                e.u32(starts.latest);
            }
        }
        self.probe.encode(e)
    }

    fn decode(
        d: &mut Decoder<'_>,
        ident: &(u8, FlowKey),
        ports: Ports,
        ledger: &Ledger,
        through_frame: u64,
    ) -> Result<Self> {
        let (protocol, key) = (ident.0, &ident.1);
        let birth_frame = d.u64()?;
        let initiator = usize::from(d.boolean()?);
        let packets = [d.u64()?, d.u64()?];
        let bytes = [d.u64()?, d.u64()?];
        let packets_without_timestamp = d.u64()?;
        let first_frame = d.u64()?;
        let last_frame = d.u64()?;
        let first_ns = d.option_i128()?;
        let last_ns = d.option_i128()?;
        let predecessor = d.u64()?;
        let total = packets[0]
            .checked_add(packets[1])
            .ok_or_else(|| invalid(d, "packet count overflow"))?;
        if !(1..=birth_frame).contains(&first_frame)
            || !(birth_frame..=through_frame).contains(&last_frame)
            || total > last_frame - first_frame + 1
            || packets[initiator] == 0
            || packets_without_timestamp > total
            || first_ns.is_some() != (packets_without_timestamp < total)
            || first_ns.is_some() != last_ns.is_some()
            || first_ns > last_ns
            || predecessor >= birth_frame
            || (0..2).any(|i| bytes[i] > packets[i].saturating_mul(u64::from(u32::MAX)))
        {
            return Err(invalid(d, "invalid session extent or counters"));
        }
        let (ambiguous_frames, ambiguous_first_frame, late_syn_after_data, tcp) = if protocol == 6 {
            let count = d.u64()?;
            let first = d.u64()?;
            if (count == 0) != (first == 0)
                || first > through_frame
                || count > through_frame - total
            {
                return Err(invalid(d, "invalid ambiguous frame count"));
            }
            let late = d.boolean()?;
            let state =
                GenerationState::decode_checkpoint(d, ledger.ordinal, ledger.max_provisional_fins)?;
            (count, (first != 0).then_some(first), late, Some(state))
        } else {
            (0, None, false, None)
        };
        let mut provisional_starts = [None; 2];
        if let Some(state) = tcp
            .as_ref()
            .filter(|_| ledger.rules.window == SequenceWindow::Anchor)
        {
            for (i, slot) in provisional_starts.iter_mut().enumerate() {
                if !state.syn_observed()[i] && state.extent_observed()[i] {
                    let starts = Starts {
                        earliest: d.u32()?,
                        latest: d.u32()?,
                    };
                    if i64::from(starts.latest.wrapping_sub(starts.earliest))
                        > 2 * ledger.rules.max_stream_span
                    {
                        return Err(invalid(
                            d,
                            "provisional TCP starts beyond both sides of the anchor",
                        ));
                    }
                    *slot = Some(starts);
                }
            }
        }
        let probe = ProbeState::decode(d, protocol, key, ledger.max_probe_bytes)?;
        Ok(Self {
            birth_frame,
            protocol,
            key: key.clone(),
            initiator,
            community_id: community_id(ledger.seed, key.a.address, key.b.address, protocol, ports),
            packets,
            bytes,
            first_ns,
            last_ns,
            packets_without_timestamp,
            first_frame,
            last_frame,
            ambiguous_frames,
            ambiguous_in_member: false,
            ambiguous_first_frame,
            tcp,
            probe,
            late_syn_after_data,
            provisional_starts,
            rotation_gap: false,
            rotation_pending: [false; 2],
            predecessor: (predecessor != 0).then_some(predecessor),
            end: End::CaptureEnd,
        })
    }
}
