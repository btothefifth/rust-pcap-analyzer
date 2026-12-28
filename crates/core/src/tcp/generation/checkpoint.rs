//! Persist the header state that drives ownership, independently of the
//! driver's tuple keys, ledger and outer checkpoint format.
use super::{further, Frontier, GenerationState, REVERSED, UNTIMED};
use crate::codec::{Decoder, Dialect, Encoder};
use crate::{Error, Result};

const ANOMALIES: [&str; 2] = [REVERSED, UNTIMED];

impl GenerationState {
    /// Write the v1 ownership state of one recorded generation.
    pub fn encode_checkpoint<D: Dialect>(&self, e: &mut Encoder<D>) -> Result<()> {
        e.u8(u8::from(self.midstream));
        for i in 0..2 {
            e.option_u32(self.syn[i]);
            e.u64(self.syn_sequence_len[i] as u64);
            e.option_u32(self.anchors[i]);
            e.option_u32(self.fin_next[i]);
            e.option_u32(self.payload_end[i]);
            e.u8(u8::from(self.frontier[i].is_some()));
            if let Some(f) = self.frontier[i] {
                e.u32(f.sequence);
                e.u64(f.advanced);
            }
            e.u64(self.provisional_fin_starts[i].len() as u64);
            for &seq in &self.provisional_fin_starts[i] {
                e.u32(seq);
            }
        }
        e.u8(u8::from(self.rst_seen));
        for at in [self.closed_at, self.first_payload_at] {
            e.u8(u8::from(at.is_some()));
            if let Some(ordinal) = at {
                e.u64(ordinal as u64);
            }
        }
        e.option_i128(self.first_ns);
        e.option_i128(self.last_ns);
        e.u8(self.anomalies.len() as u8);
        for anomaly in &self.anomalies {
            let id = ANOMALIES
                .iter()
                .position(|name| name == anomaly)
                .ok_or_else(|| D::malformed("tcp_generation", e.0.len(), "unknown anomaly"))?;
            e.u8(id as u8);
        }
        Ok(())
    }

    /// What the other side said of each direction. The v1 state does not have it.
    pub fn told(&self) -> [Option<u32>; 2] {
        self.told
    }

    /// Take it back. False if the generation cannot have it.
    pub fn restore_told(&mut self, direction: usize, sequence: u32) -> bool {
        let new = self.frontier[direction].is_none()
            && self.told[direction].is_none()
            && self.anchors[direction].is_none_or(|at| further(sequence, at));
        self.told[direction] = Some(sequence);
        new
    }

    /// Read v1 ownership state. Ordinals must precede the next segment.
    /// The provisional FIN budget applies across both directions together.
    pub fn decode_checkpoint<D: Dialect>(
        d: &mut Decoder<'_, D>,
        next_ordinal: usize,
        max_provisional_fins: usize,
    ) -> Result<Self> {
        let start = d.position();
        let invalid = || D::malformed("tcp_generation", start, "invalid TCP generation state");
        let mut s = Self::new(d.boolean()?);
        for i in 0..2 {
            s.syn[i] = d.option_u32()?;
            s.syn_sequence_len[i] = usize::try_from(d.u64()?).map_err(|_| invalid())?;
            s.anchors[i] = d.option_u32()?;
            s.fin_next[i] = d.option_u32()?;
            s.payload_end[i] = d.option_u32()?;
            if d.boolean()? {
                s.frontier[i] = Some(Frontier {
                    sequence: d.u32()?,
                    advanced: d.u64()?,
                });
            }
            let count = d.u64()?;
            if count > (max_provisional_fins - s.provisional_fins()) as u64 {
                return Err(Error::limit("index_tcp_provisional_fins"));
            }
            if count > next_ordinal as u64
                || (count != 0) != (s.syn[i].is_none() && s.fin_next[i].is_some())
                || s.syn[i].is_some() != (s.syn_sequence_len[i] != 0)
                || s.syn_sequence_len[i] > u32::MAX as usize
                || s.syn[i].is_some_and(|seq| s.anchors[i] != Some(seq.wrapping_add(1)))
                || s.frontier[i].is_some()
                    != (s.payload_end[i].is_some() || s.fin_next[i].is_some())
                || (s.frontier[i].is_some() && s.anchors[i].is_none())
            {
                return Err(invalid());
            }
            let starts = &mut s.provisional_fin_starts[i];
            for _ in 0..count {
                let seq = d.u32()?;
                if starts.last().is_some_and(|&last| seq <= last) {
                    return Err(invalid());
                }
                starts.insert(seq);
            }
        }
        s.rst_seen = d.boolean()?;
        for at in [&mut s.closed_at, &mut s.first_payload_at] {
            if d.boolean()? {
                let ordinal = d.u64()?;
                if ordinal >= next_ordinal as u64 {
                    return Err(invalid());
                }
                *at = Some(ordinal as usize);
            }
        }
        s.first_ns = d.option_i128()?;
        s.last_ns = d.option_i128()?;
        if next_ordinal == 0
            || s.anchors == [None; 2]
            || (!s.midstream && s.syn == [None; 2])
            || s.closed() != (s.rst_seen || s.fin_next.iter().all(Option::is_some))
            || s.first_payload_at.is_some() != s.payload_end.iter().any(Option::is_some)
            || s.first_ns.is_some() != s.last_ns.is_some()
            || s.first_ns > s.last_ns
        {
            return Err(invalid());
        }
        for _ in 0..d.u8()? {
            let name = ANOMALIES.get(usize::from(d.u8()?)).ok_or_else(invalid)?;
            if s.anomalies.contains(name) {
                return Err(invalid());
            }
            s.anomalies.push(name);
        }
        Ok(s)
    }
}
