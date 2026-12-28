//! Advisory classification of the first contiguous bytes in each direction.
//! Session ownership has already been decided when this code runs.
use crate::config::{IndexCodec, IndexEncoder};
use pcap_evidence_core::{
    codec::Decoder, json::Json, tcp::FlowKey, wire::TcpSegment, Error, ErrorCode, Result,
};
use pcap_evidence_protocols::{ProbeInput, ProbeResult, ProbeTransport, ProtocolId};

/// Largest input any built-in probe needs: a DNP3 link header, 250 user
/// bytes and sixteen block CRCs. Shorter probe budgets never allocate more.
pub(crate) const MAX_BYTES: usize = 292;

#[derive(Clone, Debug, Default)]
pub(crate) struct ProbeState {
    directions: [Prefix; 2],
}

#[derive(Clone, Debug, Default)]
enum Prefix {
    #[default]
    Start,
    Reading {
        origin: u32,
        bytes: Vec<u8>,
        matches: Vec<ProtocolId>,
    },
    Matched(Vec<ProtocolId>),
    Stopped(&'static str),
}

impl Prefix {
    fn decided(matches: Vec<ProtocolId>, reason: &'static str) -> Self {
        if matches.is_empty() {
            Self::Stopped(reason)
        } else {
            Self::Matched(matches)
        }
    }
}

impl ProbeState {
    pub(crate) fn tcp(&mut self, direction: usize, segment: &TcpSegment, limit: usize) {
        let prefix = &mut self.directions[direction];
        let seq = segment.data_sequence();
        if segment.syn() && matches!(prefix, Prefix::Start) {
            *prefix = Prefix::Reading {
                origin: seq,
                bytes: Vec::new(),
                matches: Vec::new(),
            };
        }
        let payload = segment.payload.data();
        if payload.is_empty() {
            return;
        }
        let Prefix::Reading {
            origin,
            bytes,
            matches,
        } = prefix
        else {
            if matches!(prefix, Prefix::Start) {
                *prefix = Prefix::Stopped("midstream");
            }
            return;
        };
        if segment.only_asks(*origin) {
            return;
        }
        let at = seq.wrapping_sub(*origin) as usize;
        let Some(tail) = bytes.get(at..) else {
            *prefix = Prefix::decided(std::mem::take(matches), "sequence_gap");
            return;
        };
        let shared = tail.len().min(payload.len());
        if tail[..shared] != payload[..shared] {
            *prefix = Prefix::Stopped("conflicting_prefix");
            return;
        }
        if shared == payload.len() {
            return;
        }
        let new = &payload[shared..];
        let take = new.len().min(limit - bytes.len());
        // A complete prefix in the first segment needs no retained buffer.
        let contiguous = if bytes.is_empty() {
            &new[..take]
        } else {
            bytes.extend_from_slice(&new[..take]);
            bytes.as_slice()
        };
        let input = ProbeInput {
            transport: ProbeTransport::Tcp,
            source_port: segment.source.port,
            destination_port: segment.destination.port,
            prefix: contiguous,
        };
        let (found, pending) = classify(input);
        if !pending || contiguous.len() == limit {
            *prefix = Prefix::decided(found, if pending { "probe_budget" } else { "no_match" });
            return;
        }
        *matches = found;
        if bytes.is_empty() {
            bytes.reserve_exact(limit);
            bytes.extend_from_slice(&new[..take]);
        }
    }

    pub(crate) fn udp(
        &mut self,
        direction: usize,
        source: u16,
        destination: u16,
        data: &[u8],
        limit: usize,
    ) {
        let prefix = &mut self.directions[direction];
        if !matches!(prefix, Prefix::Start) {
            return;
        }
        let input = ProbeInput {
            transport: ProbeTransport::Udp,
            source_port: source,
            destination_port: destination,
            prefix: &data[..limit.min(data.len())],
        };
        let (found, pending) = classify(input);
        *prefix = Prefix::decided(
            found,
            if !pending {
                "no_match"
            } else if data.len() >= limit {
                "probe_budget"
            } else {
                "short_datagram"
            },
        );
    }

    pub(crate) fn encode(&self, e: &mut IndexEncoder) -> Result<()> {
        for prefix in &self.directions {
            match prefix {
                Prefix::Start => e.u8(0),
                Prefix::Reading { origin, bytes, .. } => {
                    e.u8(1);
                    e.u32(*origin);
                    e.bytes(bytes)?;
                }
                Prefix::Matched(ids) => {
                    e.u8(2);
                    e.u8(ids.len() as u8);
                    for id in ids {
                        e.text(id.as_str())?;
                    }
                }
                Prefix::Stopped(reason) => {
                    e.u8(3);
                    e.text(reason)?;
                }
            }
        }
        Ok(())
    }

    /// Recompute tentative matches from the bounded prefix. A decided probe
    /// carries only the protocol names or stop reason, never its input.
    pub(crate) fn decode(
        d: &mut Decoder<'_, IndexCodec>,
        protocol: u8,
        key: &FlowKey,
        limit: usize,
    ) -> Result<Self> {
        let start = d.position();
        let invalid = || {
            Error::new(
                ErrorCode::InvalidIndex,
                start as u64,
                "checkpoint_probe",
                "invalid probe state",
            )
        };
        let mut state = Self::default();
        for (i, prefix) in state.directions.iter_mut().enumerate() {
            *prefix = match d.u8()? {
                0 => Prefix::Start,
                1 if protocol == 6 => {
                    let origin = d.u32()?;
                    let bytes = d.bytes(limit.saturating_sub(1))?;
                    let (source, destination) = if i == 0 {
                        (key.a, key.b)
                    } else {
                        (key.b, key.a)
                    };
                    let matches = if bytes.is_empty() {
                        Vec::new()
                    } else {
                        let (ids, pending) = classify(ProbeInput {
                            transport: ProbeTransport::Tcp,
                            source_port: source.port,
                            destination_port: destination.port,
                            prefix: bytes,
                        });
                        if !pending {
                            return Err(invalid());
                        }
                        ids
                    };
                    Prefix::Reading {
                        origin,
                        bytes: {
                            let mut prefix = Vec::with_capacity(limit);
                            prefix.extend_from_slice(bytes);
                            prefix
                        },
                        matches,
                    }
                }
                2 if matches!(protocol, 6 | 17) => {
                    let count = usize::from(d.u8()?);
                    if !(1..=ProtocolId::ALL.len()).contains(&count) {
                        return Err(invalid());
                    }
                    let mut ids = Vec::new();
                    for _ in 0..count {
                        let id = ProtocolId::from_name(&d.text(32)?).ok_or_else(invalid)?;
                        if ids.last().is_some_and(|&last| id <= last) {
                            return Err(invalid());
                        }
                        ids.push(id);
                    }
                    Prefix::Matched(ids)
                }
                3 if matches!(protocol, 6 | 17) => {
                    let reason = match d.text(32)?.as_str() {
                        "midstream" if protocol == 6 => "midstream",
                        "sequence_gap" if protocol == 6 => "sequence_gap",
                        "conflicting_prefix" if protocol == 6 => "conflicting_prefix",
                        "short_datagram" if protocol == 17 => "short_datagram",
                        "probe_budget" => "probe_budget",
                        "no_match" => "no_match",
                        _ => return Err(invalid()),
                    };
                    Prefix::Stopped(reason)
                }
                _ => return Err(invalid()),
            };
        }
        Ok(state)
    }

    pub(crate) fn json(&self, protocol: u8) -> Json {
        let mut matches = Vec::new();
        let mut reason = None;
        for prefix in &self.directions {
            match prefix {
                Prefix::Matched(ids) => matches.extend_from_slice(ids),
                Prefix::Stopped(why) => {
                    if reason.is_none() || reason == Some("no_match") {
                        reason = Some(*why);
                    }
                }
                Prefix::Reading {
                    bytes,
                    matches: ids,
                    ..
                } if !bytes.is_empty() => {
                    matches.extend_from_slice(ids);
                    reason = Some("incomplete_prefix");
                }
                _ => {}
            }
        }
        matches.sort_unstable();
        matches.dedup();
        let (status, why) = match matches.len() {
            0 if !matches!(protocol, 6 | 17) => ("unsupported", "transport"),
            0 if reason == Some("no_match") => ("unsupported", "no_match"),
            0 => ("undecided", reason.unwrap_or("no_payload")),
            1 => ("candidate", "prefix_match"),
            _ => ("ambiguous", "multiple_matches"),
        };
        Json::object([
            ("status", status.into()),
            ("reason", why.into()),
            (
                "candidates",
                Json::array(matches.into_iter().map(|id| id.as_str().into())),
            ),
        ])
    }
}

/// Wait for all plausible probes before declaring a unique match.
fn classify(input: ProbeInput<'_>) -> (Vec<ProtocolId>, bool) {
    let mut matches = Vec::new();
    let mut pending = false;
    for id in ProtocolId::ALL {
        match id.probe().probe(&input) {
            ProbeResult::NoMatch => {}
            ProbeResult::Match { .. } => matches.push(id),
            ProbeResult::NeedMore { .. } => pending = true,
        }
    }
    (matches, pending)
}
