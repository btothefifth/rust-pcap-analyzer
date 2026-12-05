//! Logical retention and work accounting shared by the BGP owners. These are
//! bounded-model charges, not allocator, RSS or CPU-time guarantees.
//!
//! Three things live here and nowhere else:
//!
//! - `Meter`, the one running total checked against a limit. Every owner
//!   keeps its own error field names and its own charge formulas.
//! - `walk`, the one traversal of a JSON tree for size accounting. An owner
//!   supplies a `JsonCharges` table that says what each node and member costs
//!   and which limit it raises; the walk only fixes the order of the calls.
//!   Every JSON charge in this crate (here and in the owners' tables in
//!   `wire::producer`, `rib::adj_rib_in`, `analysis`, `persisted` and
//!   `import::mrt`) is defined over a rendered document: the projection that
//!   is printed, journalled, sealed or retained as evidence, or a document
//!   read back from a journal or store. That is why these walkers take
//!   `&Json`: the pinned formulas count that document's nodes, keys, string
//!   bytes and allocation capacity, not a typed value's fields.
//! - [`Profile`], which derives every BGP limit struct from one source ceiling,
//!   and [`MAX_SOURCE_BYTES`], that ceiling.
use crate::import::bmp::container::BmpLimits;
use crate::import::mrt::container::MrtLimits;
use crate::persisted::evidence::EvidenceLimits;
use crate::store::mrt_stream::MrtStreamLimits;
use pcap_evidence_core::depth::{bad, Limits};
use pcap_evidence_core::{json::Json, Error, Result};
use std::collections::BTreeSet;
use std::convert::Infallible;

/// The largest MRT or BMP source, and the largest single MRT record, that is
/// held in memory. Every BGP check of that ceiling uses this constant.
pub const MAX_SOURCE_BYTES: usize = 64 * 1024 * 1024;

/// A count that a [`Meter`] can total.
pub(crate) trait Count: Copy + Ord + Default {
    fn checked_add(self, other: Self) -> Option<Self>;
}
impl Count for usize {
    fn checked_add(self, other: Self) -> Option<Self> {
        usize::checked_add(self, other)
    }
}
impl Count for u64 {
    fn checked_add(self, other: Self) -> Option<Self> {
        u64::checked_add(self, other)
    }
}

/// A running total and its limit. A charge that would overflow raises the
/// `overflow` field; a total above the limit raises `field`. A refused charge
/// leaves the total unchanged.
#[derive(Clone, Copy, Debug)]
pub(crate) struct Meter<N: Count = usize> {
    used: N,
    limit: N,
    field: &'static str,
    overflow: &'static str,
}
impl<N: Count> Meter<N> {
    /// Overflow and exceeding the limit raise the same field.
    pub(crate) fn new(limit: N, field: &'static str) -> Self {
        Self::with_overflow(limit, field, field)
    }
    pub(crate) fn with_overflow(limit: N, field: &'static str, overflow: &'static str) -> Self {
        Self {
            used: N::default(),
            limit,
            field,
            overflow,
        }
    }
    pub(crate) fn used(&self) -> N {
        self.used
    }
    pub(crate) fn limit(&self) -> N {
        self.limit
    }
    /// The total after `amount`, without charging it. Overflow is an error;
    /// the limit is not checked.
    pub(crate) fn total_after(&self, amount: N) -> Result<N> {
        self.used
            .checked_add(amount)
            .ok_or_else(|| Error::limit(self.overflow))
    }
    /// The total after `amount` when it overflows nothing and fits the limit.
    pub(crate) fn admits(&self, amount: N) -> Option<N> {
        self.used
            .checked_add(amount)
            .filter(|total| *total <= self.limit)
    }
    /// The error this meter raises for a total above its limit.
    pub(crate) fn exceeded(&self) -> Error {
        Error::limit(self.field)
    }
    /// Set the total to one already checked with [`Meter::admits`] or
    /// [`Meter::total_after`].
    pub(crate) fn settle(&mut self, total: N) {
        self.used = total;
    }
    pub(crate) fn charge(&mut self, amount: N) -> Result<()> {
        let total = self.total_after(amount)?;
        if total > self.limit {
            return Err(self.exceeded());
        }
        self.used = total;
        Ok(())
    }
    /// [`Meter::charge`] for a caller that reports this total under its own
    /// field, for both overflow and the limit.
    pub(crate) fn charge_as(&mut self, amount: N, field: &'static str) -> Result<()> {
        self.used = self
            .used
            .checked_add(amount)
            .filter(|total| *total <= self.limit)
            .ok_or_else(|| Error::limit(field))?;
        Ok(())
    }
}

/// One owner's charges for a JSON tree. [`walk`] calls [`JsonCharges::node`]
/// for every value before its children, and [`JsonCharges::member`] for every
/// object member before the member's value. `fresh` is false when the key
/// already occurred in the same object; it is computed only when
/// [`JsonCharges::UNIQUE_KEYS`] is set and is otherwise always true.
pub(crate) trait JsonCharges {
    type Error;
    const UNIQUE_KEYS: bool = false;
    fn node(&mut self, value: &Json, depth: usize) -> std::result::Result<(), Self::Error>;
    fn member(
        &mut self,
        _key: &'static str,
        _value: &Json,
        _fresh: bool,
    ) -> std::result::Result<(), Self::Error> {
        Ok(())
    }
}

/// The one pre-order walk over a JSON tree. `depth` is the depth of `value`;
/// each child is one deeper.
pub(crate) fn walk<C: JsonCharges>(
    value: &Json,
    depth: usize,
    charges: &mut C,
) -> std::result::Result<(), C::Error> {
    charges.node(value, depth)?;
    match value {
        Json::Array(items) => {
            for item in items {
                walk(item, depth + 1, charges)?;
            }
        }
        Json::Object(items) => {
            let mut keys = BTreeSet::new();
            for (key, item) in items {
                let fresh = !C::UNIQUE_KEYS || keys.insert(*key);
                charges.member(key, item, fresh)?;
                walk(item, depth + 1, charges)?;
            }
        }
        _ => {}
    }
    Ok(())
}

/// [`walk`] for a table that cannot fail.
pub(crate) fn total<C: JsonCharges<Error = Infallible>>(value: &Json, charges: &mut C) {
    match walk(value, 1, charges) {
        Ok(()) => {}
        Err(never) => match never {},
    }
}

/// Charges for a candidate-state or import JSON tree: depth, node count, string
/// size, container width, duplicate keys and traversal work.
struct StateTree<'a> {
    limits: &'a Limits,
    nodes: usize,
    work: Meter,
}
impl JsonCharges for StateTree<'_> {
    type Error = Error;
    const UNIQUE_KEYS: bool = true;
    fn node(&mut self, value: &Json, depth: usize) -> Result<()> {
        let l = self.limits;
        if depth > l.depth {
            return Err(Error::limit("bgp_state_depth"));
        }
        self.nodes = crate::util::checked_add(self.nodes, 1, "bgp_state_fields")?;
        if self.nodes > l.fields {
            return Err(Error::limit("bgp_state_fields"));
        }
        self.work.charge(1)?;
        match value {
            Json::String(s) => {
                self.work.charge(s.len())?;
                if s.len() > l.input_bytes {
                    return Err(Error::limit("bgp_state_input"));
                }
            }
            Json::Array(items) if items.len() > l.fields => {
                return Err(Error::limit("bgp_state_fields"))
            }
            Json::Object(items) if items.len() > l.fields => {
                return Err(Error::limit("bgp_state_fields"))
            }
            _ => {}
        }
        Ok(())
    }
    fn member(&mut self, key: &'static str, _: &Json, fresh: bool) -> Result<()> {
        self.work.charge(key.len())?;
        if !fresh {
            return Err(bad("bgp_state_duplicate_field", 0, "duplicate JSON key"));
        }
        Ok(())
    }
}

pub(crate) struct Stats {
    pub(crate) nodes: usize,
}
/// The candidate-state charge for a rendered or read-back route-evidence or
/// import-context document.
pub(crate) fn tree_budget(value: &Json, limits: &Limits) -> Result<Stats> {
    let mut charges = StateTree {
        limits,
        nodes: 0,
        work: Meter::new(limits.work, "bgp_state_work"),
    };
    walk(value, 1, &mut charges)?;
    Ok(Stats {
        nodes: charges.nodes,
    })
}

/// Retained JSON representation, including vector capacity and owned strings,
/// of a rendered document held as evidence. This logical accounting is not a
/// process RSS or allocator guarantee.
pub(crate) fn json_memory(value: &Json) -> usize {
    struct Retained(usize);
    impl JsonCharges for Retained {
        type Error = Infallible;
        fn node(&mut self, value: &Json, _: usize) -> std::result::Result<(), Infallible> {
            let own = match value {
                Json::String(s) => s.capacity(),
                Json::Array(v) => v.capacity().saturating_mul(std::mem::size_of::<Json>()),
                Json::Object(v) => v
                    .capacity()
                    .saturating_mul(std::mem::size_of::<(&str, Json)>()),
                _ => 0,
            };
            self.0 = self.0.saturating_add(own);
            Ok(())
        }
    }
    let mut retained = Retained(std::mem::size_of::<Json>());
    total(value, &mut retained);
    retained.0
}

/// The decoder field budget of [`Profile::state`], and the ceiling an explicit
/// per-record raise on the stream commands may reach.
pub(crate) const STATE_FIELDS: usize = 65_536;

/// Limits for one sealed-source run, derived from one source ceiling.
///
/// `source_bytes` bounds an MRT or BMP source held in memory; the MRT, BMP and
/// shared state limits scale from it. `stream` bounds the PCBMRT02 stream
/// commands, which never hold a whole source; the evidence export limits and
/// the per-record state limits derive from it.
#[derive(Clone, Debug)]
pub struct Profile {
    source_bytes: usize,
    pub stream: MrtStreamLimits,
}
impl Default for Profile {
    fn default() -> Self {
        Self {
            source_bytes: MAX_SOURCE_BYTES,
            stream: MrtStreamLimits {
                output_bytes: 64 * 1024 * 1024,
                ..MrtStreamLimits::default()
            },
        }
    }
}
impl Profile {
    /// The profile for sources of at most `maximum` bytes, or `None` when that
    /// is zero or above [`MAX_SOURCE_BYTES`].
    pub fn for_source(maximum: u64) -> Option<Self> {
        let source_bytes = usize::try_from(maximum).ok()?;
        (source_bytes != 0 && source_bytes <= MAX_SOURCE_BYTES).then(|| Self {
            source_bytes,
            ..Self::default()
        })
    }
    pub fn source_bytes(&self) -> usize {
        self.source_bytes
    }
    fn records(&self) -> usize {
        self.source_bytes
            .saturating_div(12)
            .saturating_add(1)
            .min(1_000_000)
    }
    fn entries(&self) -> usize {
        self.source_bytes
            .saturating_div(8)
            .saturating_add(1)
            .min(1_000_000)
    }
    /// MRT container limits.
    pub fn mrt(&self) -> Result<MrtLimits> {
        let input = self.source_bytes;
        let entries = self.entries();
        Ok(MrtLimits {
            input_bytes: input,
            records: self.records(),
            peers: entries,
            rib_entries: entries,
            prefix_bytes: 16,
            path_attributes: 65_535,
            retained_bytes: scaled(input, 8, 8 * 1024 * 1024, "bgp_mrt_retained")?,
            work: scaled(input, 32, 32 * 1024 * 1024, "bgp_mrt_work")?,
            output_bytes: scaled(input, 32, 16 * 1024 * 1024, "bgp_mrt_output")?,
        })
    }
    /// BMP container limits: the MRT limits read as BMP.
    pub fn bmp(&self) -> Result<BmpLimits> {
        Ok(bmp_from_mrt(&self.mrt()?))
    }
    /// Shared session, RIB and persisted-analysis limits.
    pub fn state(&self) -> Result<Limits> {
        let input = self.source_bytes;
        let entries = self.entries();
        let state = Limits {
            input_bytes: input.max(1024 * 1024),
            fields: STATE_FIELDS,
            elements: entries.max(1024),
            depth: 64,
            spans: self.records().max(4096),
            active: entries.clamp(128, 65_536),
            retained_bytes: scaled(input, 16, 16 * 1024 * 1024, "bgp_mrt_retained")?,
            work: scaled(input, 64, 32 * 1024 * 1024, "bgp_mrt_work")?,
            output_bytes: scaled(input, 32, 16 * 1024 * 1024, "bgp_mrt_output")?,
        };
        state.validate()?;
        Ok(state)
    }
    /// Evidence export limits that share the stream's source, store and work
    /// bounds and its output bound.
    pub fn evidence(&self) -> Result<EvidenceLimits> {
        Ok(EvidenceLimits {
            source_bytes: self.stream.source_bytes,
            store_bytes: self.stream.store_bytes,
            work: self.stream.work,
            output_bytes: usize::try_from(self.stream.output_bytes)
                .map_err(|_| Error::limit("bgp_evidence_configuration"))?,
            ..EvidenceLimits::default()
        })
    }
    /// Shared state limits for one PCBMRT02 record.
    pub fn stream_state(&self) -> Limits {
        Limits {
            input_bytes: self.stream.record_bytes,
            ..Limits::default()
        }
    }
}

/// BMP container limits with the same scale as `mrt`.
pub(crate) fn bmp_from_mrt(mrt: &MrtLimits) -> BmpLimits {
    BmpLimits {
        input_bytes: mrt.input_bytes,
        record_bytes: mrt.input_bytes.min(1024 * 1024),
        records: mrt.records,
        peers: mrt.peers,
        tlvs: mrt.rib_entries,
        retained_bytes: mrt.retained_bytes,
        work: mrt.work,
        output_bytes: mrt.output_bytes,
    }
}

fn scaled(value: usize, multiplier: usize, floor: usize, field: &'static str) -> Result<usize> {
    value
        .checked_mul(multiplier)
        .map(|value| value.max(floor))
        .ok_or_else(|| Error::limit(field))
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn a_refused_charge_leaves_the_total_and_names_its_field() {
        let mut meter = Meter::with_overflow(10usize, "cap", "overflow");
        meter.charge(10).unwrap();
        assert_eq!(meter.charge(1).unwrap_err().field, "cap");
        assert_eq!(meter.used(), 10);
        assert_eq!(meter.charge(usize::MAX).unwrap_err().field, "overflow");
        assert_eq!(meter.used(), 10);
        assert_eq!(meter.admits(0), Some(10));
        assert_eq!(meter.admits(1), None);
    }

    #[test]
    fn the_walk_visits_nodes_before_children_and_members_before_values() {
        struct Trace(Vec<String>);
        impl JsonCharges for Trace {
            type Error = Infallible;
            const UNIQUE_KEYS: bool = true;
            fn node(&mut self, value: &Json, depth: usize) -> std::result::Result<(), Infallible> {
                self.0.push(format!("{depth}:{}", value.encode()));
                Ok(())
            }
            fn member(
                &mut self,
                key: &'static str,
                _: &Json,
                fresh: bool,
            ) -> std::result::Result<(), Infallible> {
                self.0.push(format!("{key}:{fresh}"));
                Ok(())
            }
        }
        let value = Json::object([("a", Json::array([Json::Number(1)])), ("a", Json::Null)]);
        let mut trace = Trace(Vec::new());
        total(&value, &mut trace);
        assert_eq!(
            trace.0,
            [
                r#"1:{"a":[1],"a":null}"#,
                "a:true",
                "2:[1]",
                "3:1",
                "a:false",
                "2:null"
            ]
        );
    }

    #[test]
    fn the_default_profile_is_the_sixty_four_mebibyte_ceiling() {
        let profile = Profile::default();
        assert_eq!(profile.source_bytes(), MAX_SOURCE_BYTES);
        assert!(Profile::for_source(0).is_none());
        assert!(Profile::for_source(MAX_SOURCE_BYTES as u64 + 1).is_none());
        let state = profile.state().unwrap();
        assert_eq!(state.input_bytes, MAX_SOURCE_BYTES);
        assert_eq!(state.retained_bytes, 16 * MAX_SOURCE_BYTES);
        assert_eq!(state.work, 64 * MAX_SOURCE_BYTES);
        let mrt = profile.mrt().unwrap();
        assert_eq!(mrt.records, 1_000_000);
        assert_eq!(profile.bmp().unwrap().record_bytes, 1024 * 1024);
    }
}
