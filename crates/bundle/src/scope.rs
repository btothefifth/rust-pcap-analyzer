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
    correlate::Transaction,
    engine::{Analysis, ApplicationData},
};
use pcap_evidence_core::{provenance::EvidenceBytes, sealed};
use pcap_evidence_index::config::IndexEncoder;

fn messages<'a>(a: &'a Analysis, t: &Transaction) -> Result<Vec<&'a EvidenceBytes>> {
    let mut out = vec![];
    for r in t.requests.iter().chain(&t.responses).chain(&t.unclassified) {
        match &a.applications()[r.application].data {
            ApplicationData::Modbus(m) => out.push(m.messages[r.message].raw()),
            ApplicationData::Dnp3(d) => out.extend(
                d.messages()[r.message]
                    .fragments()
                    .iter()
                    .map(|&i| d.fragments()[i].raw()),
            ),
            _ => return Err(bad("application")),
        }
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
