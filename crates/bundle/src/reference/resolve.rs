//! Validate the selected graph once, then check it in dependency order.
//! A failed request never hands the caller a partially resolved collection.
use super::*;
use crate::bad;

const REFERENCES: usize = 4096;
const INPUTS: usize = 16_384;
const DEPTH: usize = 32;
const BYTES: u64 = 64 * 1024 * 1024;
const RERUNS: usize = 256;

pub fn witnesses(count: usize) -> Result<()> {
    if count > 16 {
        return Err(Error::limit("witnesses_per_range"));
    }
    Ok(())
}

pub fn rendered(bytes: usize) -> Result<()> {
    if bytes > 16 * 1024 * 1024 {
        return Err(Error::limit("rendered_output_bytes"));
    }
    Ok(())
}

#[derive(Clone, Copy, Debug, PartialEq, Eq, PartialOrd, Ord)]
pub enum Basis {
    StoredBundle,
    SourceRecords,
    ReproducedDerivation,
}

impl Basis {
    pub fn as_str(self) -> &'static str {
        match self {
            Self::StoredBundle => "stored_bundle",
            Self::SourceRecords => "source_records",
            Self::ReproducedDerivation => "reproduced_derivation",
        }
    }

    pub fn parse(text: &str) -> Result<Self> {
        match text {
            "stored_bundle" => Ok(Self::StoredBundle),
            "source_records" => Ok(Self::SourceRecords),
            "reproduced_derivation" => Ok(Self::ReproducedDerivation),
            _ => Err(bad("basis")),
        }
    }
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Outcome {
    Verified,
    Contradicted(&'static str),
    Unavailable(&'static str),
}

impl Outcome {
    pub fn as_str(self) -> &'static str {
        match self {
            Self::Verified => "verified",
            Self::Contradicted(_) => "contradicted",
            Self::Unavailable(_) => "unavailable",
        }
    }

    pub fn reason(self) -> Option<&'static str> {
        match self {
            Self::Verified => None,
            Self::Contradicted(reason) | Self::Unavailable(reason) => Some(reason),
        }
    }

    pub fn json(self) -> Json {
        Json::object([
            ("outcome", self.as_str().into()),
            ("reason", self.reason().map_or(Json::Null, Json::from)),
        ])
    }

    // If a dependency could not be checked, the whole check is unavailable.
    // Within one category, retain the first reason in producer input order.
    fn combine(self, next: Self) -> Self {
        match (self, next) {
            (Self::Unavailable(_), _) => self,
            (_, Self::Unavailable(_)) => next,
            (Self::Contradicted(_), _) => self,
            _ => next,
        }
    }
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Reproduction {
    Output(Digest),
    Unavailable(&'static str),
}

pub trait Checks {
    /// Charge all source reads, including interpreting blocks, before I/O.
    fn source(&mut self, span: &Span, budget: &mut Budget) -> Result<Outcome>;
    /// Call Budget::producer_bytes exactly once before running a producer.
    /// Missing producers and models need no run.
    fn reproduce(&mut self, derived: &Derived, budget: &mut Budget) -> Result<Reproduction>;
}

#[derive(Default)]
pub struct Budget {
    source: u64,
    producer: u64,
    reruns: usize,
}

impl Budget {
    pub fn source_bytes(&mut self, count: u64) -> Result<()> {
        if count > BYTES - self.source {
            return Err(Error::limit("source_bytes_read"));
        }
        self.source += count;
        Ok(())
    }

    pub fn producer_bytes(&mut self, count: u64) -> Result<()> {
        if self.reruns >= RERUNS {
            return Err(Error::limit("derivation_reruns"));
        }
        if count > BYTES - self.producer {
            return Err(Error::limit("producer_input_bytes"));
        }
        self.producer += count;
        self.reruns += 1;
        Ok(())
    }
}

#[derive(Default)]
struct Plan {
    // None marks a path still in progress. A completed entry holds the
    // longest path BELOW that node even when reached again from a new root.
    depths: BTreeMap<Digest, Option<usize>>,
    order: Vec<Digest>,
    inputs: usize,
}

impl Plan {
    fn visit(&mut self, refs: &References, id: Digest, above: usize) -> Result<usize> {
        if above > DEPTH {
            return Err(Error::limit("reference_depth"));
        }
        if let Some(seen) = self.depths.get(&id) {
            let below = seen.ok_or_else(|| malformed("cycle"))?;
            if above + below > DEPTH {
                return Err(Error::limit("reference_depth"));
            }
            return Ok(below);
        }
        if self.depths.len() >= REFERENCES {
            return Err(Error::limit("references_per_request"));
        }
        let reference = refs
            .get(&id)
            .ok_or_else(|| malformed("missing_reference"))?;
        let inputs: &[Digest] = match reference {
            Reference::Span(_) => &[],
            Reference::Derived(d) => &d.inputs,
        };
        if inputs.len() > INPUTS - self.inputs {
            return Err(Error::limit("input_references_per_request"));
        }
        self.inputs += inputs.len();
        if reference.digest()? != id {
            return Err(malformed("digest_mismatch"));
        }
        self.depths.insert(id, None);
        let mut below = 0;
        for &input in inputs {
            below = below.max(1 + self.visit(refs, input, above + 1)?);
        }
        self.depths.insert(id, Some(below));
        self.order.push(id);
        Ok(below)
    }
}

#[derive(Default)]
struct Checked {
    source: Option<Outcome>,
    producer: Option<Outcome>,
}

impl Checked {
    fn derived(
        d: &Derived,
        memo: &BTreeMap<Digest, Checked>,
        reproduce: bool,
        checks: &mut impl Checks,
        budget: &mut Budget,
    ) -> Result<Self> {
        let source = d
            .inputs
            .iter()
            .filter_map(|id| memo[id].source)
            .reduce(Outcome::combine);
        let mut producer = d
            .inputs
            .iter()
            .filter_map(|id| memo[id].producer)
            .reduce(Outcome::combine);
        if reproduce && producer.is_none_or(|o| o == Outcome::Verified) {
            let prior = budget.reruns;
            producer = Some(match checks.reproduce(d, budget)? {
                Reproduction::Unavailable(reason) => Outcome::Unavailable(reason),
                Reproduction::Output(_) if budget.reruns != prior + 1 => {
                    return Err(bad("producer_budget"))
                }
                Reproduction::Output(digest) if digest == d.output_sha256 => Outcome::Verified,
                Reproduction::Output(_) => Outcome::Contradicted("output_sha256"),
            });
        }
        Ok(Self { source, producer })
    }

    fn result(&self, basis: Basis) -> Outcome {
        match basis {
            Basis::StoredBundle => Outcome::Verified,
            Basis::SourceRecords => self
                .source
                .unwrap_or(Outcome::Unavailable("no_source_records")),
            Basis::ReproducedDerivation => self
                .producer
                .unwrap_or(Outcome::Unavailable("no_derivation")),
        }
    }
}

pub type Results = BTreeMap<Digest, BTreeMap<Basis, Outcome>>;

/// Return only requested roots. Dependency results and all counters are
/// shared across those roots for this call and discarded on failure.
pub fn resolve(
    refs: &References,
    requested: &[Digest],
    bases: &[Basis],
    checks: &mut impl Checks,
) -> Result<Results> {
    let mut plan = Plan::default();
    for &id in requested {
        plan.visit(refs, id, 0)?;
    }
    let bases = if bases.is_empty() {
        &[Basis::StoredBundle]
    } else {
        bases
    };
    let source = bases.contains(&Basis::SourceRecords);
    let reproduce = bases.contains(&Basis::ReproducedDerivation);
    let mut memo = BTreeMap::new();
    let mut budget = Budget::default();
    for id in plan.order {
        let checked = match &refs[&id] {
            Reference::Span(s) => Checked {
                source: if source {
                    Some(checks.source(s, &mut budget)?)
                } else {
                    None
                },
                producer: None,
            },
            Reference::Derived(d) => Checked::derived(d, &memo, reproduce, checks, &mut budget)?,
        };
        memo.insert(id, checked);
    }
    let mut results = Results::new();
    for &id in requested {
        results.entry(id).or_insert_with(|| {
            bases
                .iter()
                .map(|&basis| (basis, memo[&id].result(basis)))
                .collect()
        });
    }
    Ok(results)
}
