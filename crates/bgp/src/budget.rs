//! Logical retention and work accounting shared by the BGP owners. These are
//! bounded-model charges, not allocator, RSS or CPU-time guarantees.
use crate::util::checked_add;
use pcap_evidence_core::depth::{bad, Limits};
use pcap_evidence_core::{json::Json, Error, Result};
use std::collections::BTreeSet;

pub(crate) struct Work {
    pub(crate) used: usize,
    limit: usize,
}
impl Work {
    pub(crate) fn new(limit: usize) -> Self {
        Self { used: 0, limit }
    }
    pub(crate) fn charge(&mut self, n: usize) -> Result<()> {
        self.used = checked_add(self.used, n, "bgp_state_work")?;
        if self.used > self.limit {
            return Err(Error::limit("bgp_state_work"));
        }
        Ok(())
    }
}
pub(crate) struct Stats {
    pub(crate) nodes: usize,
}
pub(crate) fn tree_budget(value: &Json, limits: &Limits) -> Result<Stats> {
    fn visit(v: &Json, depth: usize, l: &Limits, nodes: &mut usize, work: &mut Work) -> Result<()> {
        if depth > l.depth {
            return Err(Error::limit("bgp_state_depth"));
        }
        *nodes = checked_add(*nodes, 1, "bgp_state_fields")?;
        if *nodes > l.fields {
            return Err(Error::limit("bgp_state_fields"));
        }
        work.charge(1)?;
        match v {
            Json::String(s) => {
                work.charge(s.len())?;
                if s.len() > l.input_bytes {
                    return Err(Error::limit("bgp_state_input"));
                }
            }
            Json::Array(items) => {
                if items.len() > l.fields {
                    return Err(Error::limit("bgp_state_fields"));
                }
                for item in items {
                    visit(item, depth + 1, l, nodes, work)?;
                }
            }
            Json::Object(items) => {
                if items.len() > l.fields {
                    return Err(Error::limit("bgp_state_fields"));
                }
                let mut keys = BTreeSet::new();
                for (key, item) in items {
                    work.charge(key.len())?;
                    if !keys.insert(*key) {
                        return Err(bad("bgp_state_duplicate_field", 0, "duplicate JSON key"));
                    }
                    visit(item, depth + 1, l, nodes, work)?;
                }
            }
            _ => {}
        }
        Ok(())
    }
    let mut nodes = 0;
    visit(value, 1, limits, &mut nodes, &mut Work::new(limits.work))?;
    Ok(Stats { nodes })
}

/// Retained JSON representation, including vector capacity and owned strings.
/// This logical accounting is not a process RSS or allocator guarantee.
pub(crate) fn json_memory(value: &Json) -> usize {
    fn heap(value: &Json) -> usize {
        match value {
            Json::String(s) => s.capacity(),
            Json::Array(v) => v
                .capacity()
                .saturating_mul(std::mem::size_of::<Json>())
                .saturating_add(v.iter().map(heap).sum::<usize>()),
            Json::Object(v) => v
                .capacity()
                .saturating_mul(std::mem::size_of::<(&str, Json)>())
                .saturating_add(v.iter().map(|(_, j)| heap(j)).sum::<usize>()),
            _ => 0,
        }
    }
    std::mem::size_of::<Json>().saturating_add(heap(value))
}
