//! Choose the stream ranges each transaction's evidence has to carry.
//!
//! A bundle holds the ranges its own messages occupy, and every other range
//! which could still hide part of that exchange. Repeating the entire
//! connection would make a long poll grow with the square of its length.
use super::*;
use crate::{
    build::Edges,
    observed::{Layer, Range},
};
use pcap_evidence::{
    correlate::{MessageRef, Transaction},
    engine::{Analysis, ApplicationData},
};
use pcap_evidence_core::{provenance::EvidenceBytes, sealed, tcp::FlowResult};
use pcap_evidence_export::replay_input;
use pcap_evidence_index::config::IndexEncoder;
use pcap_evidence_protocols::modbus::{transaction_prefix, ModbusMessage};

/// The bytes of one message, which DNP3 can divide into fragments.
fn raw<'a>(a: &'a Analysis, r: &MessageRef) -> Result<Vec<&'a EvidenceBytes>> {
    match &a.applications()[r.application].data {
        ApplicationData::Modbus(m) => Ok(vec![m.messages[r.message].raw()]),
        ApplicationData::Dnp3(d) => {
            let fragments = d.messages()[r.message].fragments().iter();
            Ok(fragments.map(|&i| d.fragments()[i].raw()).collect())
        }
        _ => Err(bad("application")),
    }
}

fn messages<'a>(a: &'a Analysis, t: &Transaction) -> Result<Vec<&'a EvidenceBytes>> {
    let mut out = vec![];
    for r in t.requests.iter().chain(&t.responses).chain(&t.unclassified) {
        out.extend(raw(a, r)?);
    }
    Ok(out)
}

/// The first and the last frame that carry a message.
fn frames(raw: &[&EvidenceBytes]) -> (u64, u64) {
    let spans = raw.iter().flat_map(|bytes| bytes.spans());
    let frames = spans.map(|s| s.packet.frame);
    let first = frames.clone().min().unwrap_or(0);
    (first, frames.max().unwrap_or(0))
}

/// The messages of one candidate that a part of a longer session reports, as places in
/// the lists of its requests, responses and messages of unknown role.
pub(super) type Reported = [Vec<usize>; 3];

/// Neighboring parts share some packets, and together report every message once.
/// A request belongs to the part that owns its first packet. A response follows its
/// request to the part that owns this one, if that part shows the response. Its request
/// is the last one with the same identifier that it acknowledges, or without that
/// number the last one captured before it. If no part shows both, the response belongs
/// to the first part that shows the whole message, and so does one without a request.
/// All this holds also where two parts disagree on how the messages pair.
pub(super) fn reported(
    a: &Analysis,
    flow: &FlowResult,
    group: &[&Transaction],
    part: &replay_input::Part,
) -> Result<Vec<Reported>> {
    // Modbus messages with one identifier can form several candidates.
    let key = |ordinal: usize, t: &Transaction, raw: &[&EvidenceBytes]| match raw {
        [message] if t.protocol == "modbus" => transaction_prefix(message.data()),
        _ => ordinal.to_string(),
    };
    let modbus = |r: &MessageRef| match &a.applications()[r.application].data {
        ApplicationData::Modbus(m) => Some(&m.messages[r.message]),
        _ => None,
    };
    // The first frame of each request, and by the end of each in its stream.
    let mut requests = BTreeMap::<String, BTreeSet<u64>>::new();
    let mut ends = BTreeMap::<String, BTreeMap<i64, u64>>::new();
    for (ordinal, t) in group.iter().enumerate() {
        for r in &t.requests {
            let raw = raw(a, r)?;
            let key = key(ordinal, t, &raw);
            let first = frames(&raw).0;
            if let Some(end) = modbus(r).and_then(ModbusMessage::stream_end) {
                ends.entry(key.clone()).or_default().insert(end, first);
            }
            requests.entry(key).or_default().insert(first);
        }
    }
    // How far each direction got up to a frame. Only what both parts show counts, since
    // each has to find out what the other one knows. A direction without any bytes is still
    // where its stream begins.
    let reached = |frame: u64| {
        [0, 1].map(|direction| {
            let chunks = flow.streams[direction].iter().flat_map(|s| &s.chunks);
            let ends = chunks.flat_map(|chunk| {
                let spans = chunk.bytes.spans().iter();
                spans
                    .filter(|span| span.packet.frame <= frame)
                    .map(|span| chunk.offset + span.end as i64)
            });
            ends.max().unwrap_or(0)
        })
    };
    let (here, previously) = (reached(u64::MAX), reached(part.previous));
    let mine = |ordinal: usize, t: &Transaction, side: usize, r: &MessageRef| -> Result<bool> {
        let raw = raw(a, r)?;
        let (first, last) = frames(&raw);
        let shown_before = last <= part.previous;
        if side != 1 {
            return Ok(part.owned.contains(&first) || first < *part.owned.start() && !shown_before);
        }
        let told = modbus(r).and_then(|m| m.acknowledged(&flow.acknowledgements));
        // Whether the requests up to a place in their stream do not suffice, since the
        // response acknowledges more.
        let beyond = |reached: [i64; 2]| {
            let asking = 1 - a.applications()[r.application].direction;
            told.is_some_and(|to| to > reached[asking])
        };
        let key = key(ordinal, t, &raw);
        let request = match told {
            Some(to) => ends
                .get(&key)
                .and_then(|ends| Some(ends.range(..=to).next_back()?.1)),
            None => requests
                .get(&key)
                .and_then(|asked| asked.range(..=first).next_back()),
        };
        Ok(match request {
            Some(request) if !beyond(here) && part.owned.contains(request) => true,
            // The next part takes the response, unless it shows only the request.
            _ if beyond(here) || request.is_some_and(|n| n > part.owned.end()) => {
                part.next == 0 || first < part.next
            }
            _ => !shown_before || beyond(previously),
        })
    };
    let mut out = Vec::new();
    for (ordinal, t) in group.iter().enumerate() {
        let mut reported = Reported::default();
        let sides = [&t.requests, &t.responses, &t.unclassified];
        for (side, messages) in sides.into_iter().enumerate() {
            for (i, r) in messages.iter().enumerate() {
                if mine(ordinal, t, side, r)? {
                    reported[side].push(i);
                }
            }
        }
        out.push(reported);
    }
    Ok(out)
}

/// Sorted range indices for each candidate in `group`, then for bundles which
/// hold leftover ranges without a candidate. Every range of the flow belongs
/// to at least one of them.
pub(super) fn assign(
    a: &Analysis,
    layer: &Layer,
    group: &[&Transaction],
    edges: &Edges,
    owned: Option<&std::ops::RangeInclusive<u64>>,
) -> Result<Vec<Vec<usize>>> {
    let ranges = &layer.ranges;
    let mut scopes = vec![BTreeSet::new(); group.len()];
    let mut order = vec![];
    for (ordinal, t) in group.iter().enumerate() {
        let messages = messages(a, t)?;
        let first = messages
            .iter()
            .flat_map(|m| m.spans())
            .map(|s| s.packet.frame)
            .min();
        order.push((first, ordinal));
        for bytes in messages {
            scopes[ordinal].extend(layer.touched(bytes));
        }
    }
    order.sort_unstable();
    // The first and last candidate, in capture order, on each occupied range.
    let mut owners = vec![None::<(usize, usize)>; ranges.len()];
    for (rank, &(_, ordinal)) in order.iter().enumerate() {
        for &i in &scopes[ordinal] {
            let (first, _) = owners[i].unwrap_or((rank, rank));
            owners[i] = Some((first, rank));
        }
    }
    let mut leftover = vec![];
    // Each entry renders as an observation of at least this many bytes.
    let mut budget = MAX_OUTPUT / 64;
    for direction in 0..2 {
        let mut row = (0..ranges.len())
            .filter(|&i| ranges[i].direction == direction)
            .collect::<Vec<_>>();
        row.sort_by_key(|&i| ranges[i].offset);
        let mut after = vec![0; row.len()];
        let mut next = group.len().saturating_sub(1);
        for (slot, &i) in row.iter().enumerate().rev() {
            after[slot] = next;
            next = owners[i].map_or(next, |(first, _)| first);
        }
        let mut before = 0;
        for (slot, &i) in row.iter().enumerate() {
            let r = &ranges[i];
            if let Some((_, last)) = owners[i] {
                before = last;
                continue;
            }
            let ranks = if group.is_empty() {
                0..0
            } else if r.status != "observed" {
                // It can hide a message of the nearest candidate on either
                // side, or of any between them without one in this direction.
                before.min(after[slot])..before.max(after[slot]) + 1
            } else if edges.unframed(r).is_some() || group[0].protocol != "modbus" {
                let frame = r
                    .witnesses
                    .iter()
                    .filter_map(|id| layer.frames.get(id))
                    .min();
                let at = order.partition_point(|(first, _)| first.as_ref() <= frame);
                at.saturating_sub(1)..(at + 1).min(group.len())
            } else {
                0..0
            };
            if ranks.is_empty() {
                leftover.push(i);
                continue;
            }
            budget = budget
                .checked_sub(ranks.len())
                .ok_or_else(|| Error::limit("rendered_output_bytes"))?;
            for &(_, ordinal) in &order[ranks] {
                scopes[ordinal].insert(i);
            }
        }
    }
    leftover.sort_unstable();
    if let Some(owned) = owned {
        // The packets around a gap place it.
        let frame = |i: usize| {
            let ids = ranges.get(i)?.witnesses.iter();
            ids.filter_map(|id| layer.frames.get(id)).min()
        };
        leftover.retain(|&i| {
            [i, i + 1, i.wrapping_sub(1)]
                .into_iter()
                .filter(|&n| {
                    ranges
                        .get(n)
                        .is_some_and(|r| r.direction == ranges[i].direction)
                })
                .find_map(frame)
                .is_some_and(|f| owned.contains(f))
        });
    }
    let mut room = 0;
    for i in leftover {
        // Its witnesses and the derivation which reports it.
        let cost = ranges[i].witnesses.len() + 1;
        if room < cost {
            scopes.push(BTreeSet::new());
            room = 2048;
        }
        room -= cost;
        scopes.last_mut().expect("a leftover scope").insert(i);
    }
    // The neighbors of a gap establish its extent.
    for scope in &mut scopes {
        let gaps = scope.iter().filter(|&&i| ranges[i].status == "missing");
        let neighbors = gaps
            .flat_map(|&i| [(i, i.wrapping_sub(1)), (i, i + 1)])
            .filter(|&(i, n)| {
                ranges
                    .get(n)
                    .is_some_and(|r| r.direction == ranges[i].direction)
            })
            .map(|(_, n)| n)
            .collect::<Vec<_>>();
        scope.extend(neighbors);
    }
    Ok(scopes.into_iter().map(Vec::from_iter).collect())
}

/// Commit to every range of the flow. The correlator considered all of them,
/// including those outside a bundle's own scope.
pub(super) fn digest(ranges: &[Range]) -> Digest {
    let mut wire = IndexEncoder::default();
    for r in ranges {
        wire.u8(r.direction as u8);
        wire.u64(r.offset as u64);
        wire.u64(r.length as u64);
        wire.hash(&hash(r.status.as_bytes()));
        wire.u64(r.witnesses.len() as u64);
        for id in &r.witnesses {
            wire.hash(id);
        }
    }
    sealed::digest(&[b"pcap-evidence.flow-ranges.v1\0", &wire.0])
}
