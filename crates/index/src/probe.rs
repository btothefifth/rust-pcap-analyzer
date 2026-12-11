//! Advisory classification of the first contiguous bytes in each direction.
//! Session ownership has already been decided when this code runs.
use pcap_evidence_core::{json::Json, wire::TcpSegment};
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
