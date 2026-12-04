# Bounded imported BGP evidence context

## Captured observations

Captured observations come from the producer specified in
[BGP_PRODUCER.md](BGP_PRODUCER.md). The capability and path-attribute
occurrence coordinates it adds are validated by state admission and excluded
from state and association path identity; their evidence is retained. Imported
normalizer bytes and the import, state and replay partition, clock, checkpoint
and boundary contracts are unchanged by it.

## Typed feed replay consumer

[BGP_REPLAY.md](BGP_REPLAY.md) defines an opt-in ordered envelope around this
existing context. It does not duplicate batch, schema/version, clock, provenance
or generation types. A feed declaration uses `ImportContext` with no direction
and an initial generation; per-record generation/direction/ranges stay in the
normalized record. Its full clock declaration is fixed for the feed. Changed
checkpoint/batch/declaration requires a fresh isolated sequence, not continuation.

Legacy imports remain readable by existing consumers but cannot enter replay
without full contextual identity. No adapter or source verification is added.
Exact replay does not reapply old effects; changed ordered records are retained
and quarantine candidate access. Native replay acceptance remains unrun here.

## Optional candidate association consumer

The distinct API in [BGP_ASSOCIATION.md](BGP_ASSOCIATION.md) consumes these
normalized records without changing their source kind, batch/hash/checkpoint,
source schema/version, session/generation, clock labels or provenance. Contextual
import clocks cannot be overridden at association time. Legacy records with no
immutable context remain explicitly unresolved rather than receiving a fabricated
batch or checkpoint. Different partitions remain different route witnesses.

The association namespace and comparison policy are explicit caller assertions,
not a source-specific adapter or an automatic cross-source join. Neither imported
nor captured evidence is preferred. Time labels and reported uncertainty never
establish packet order, clock accuracy, reachability, attack or causality.

## Ownership and API

`pcap_evidence_bgp::import::context` is an opt-in normalization seam, not a
feed adapter. It performs no I/O, network lookup, credential handling, packet
reconstruction, external-source preference, flow join or route selection.
The normalized envelope remains `pcap-evidence.bgp.route-evidence.v1`.

- `ImportContext` carries a required source ID, source-schema identity, optional
  version, `ObservationClock`, immutable `SourceBatch`, checkpoint ID, session,
  explicitly supplied generation, optional direction/peer/local and ordered
  `SourceRange` provenance. `validate`, `to_json` and `from_json` take `Limits`.
- `ObservationClock` has `Unknown`, `SourceLabel` or `IngestionLabel` policy,
  optional clock ID and optional reported uncertainty in nanoseconds. Unknown
  policy cannot assert an ID or accuracy. Missing uncertainty is null, not zero.
  A known policy does not require a known clock ID or a timestamp. Reported
  uncertainty, including explicit zero, is a caller label, not measurement.
- `SourceBatch` requires a nonempty batch ID, a lowercase 64-hex-digit SHA-256,
  or both. Its byte length is optional. All supplied identity components
  participate; neither hash nor batch ID authenticates a source. Unknown values
  are never wildcards matching known values.
- `SourceRange` is an ordered half-open source interval with an optional digest.
  It is not a packet span. Empty/inverted/out-of-batch ranges are rejected;
  duplicates, overlaps and reordered intervals remain in input order. Hashes
  describe asserted source identity; this API has no source bytes to verify them.
- `normalize_with_context(ImportedRouteObservation, ImportContext, &Limits)`
  validates both objects, including exact equality of their source/session/
  peer/local labels, and returns one route-evidence envelope. A record ID comes
  from the observation. Generation and direction must agree with the context.
- `normalize_boundary(ImportContext, GenerationBoundary, record_id,
  observed_at_ns, &Limits)` returns a route-free, caller-asserted boundary.
  `GenerationBoundary` contains a previous generation and a nonempty reason.
  The context must name exactly its checked successor and have no direction.
  This is not a BGP NOTIFICATION. It introduces no route or transaction.

Public context types are caller-owned data. Parsing/normalization methods bound
that data before retaining or serializing it. A consumer obtains validated,
immutable context through `candidate_state::Observation::import_context()` and its
boundary through `import_boundary()`; it cannot mutate a retained observation.

## Compatibility and output migration

`import::context::normalize_imported` keeps its signature and observation struct. It now
validates metadata, canonical IP-prefix input and bounded path collections
before allocating its normalized tree. New legacy output sets `generation`,
`direction`, `import_context`, `import_boundary` and wire `evidence` to null.
There is no invented source version, checkpoint, clock accuracy or generation.
The absence of the whole context means every context-specific field is unknown.

`Observation::from_normalized` continues to read older envelopes with no import
context fields and a generation-zero placeholder. That placeholder is treated
as unknown, not as captured generation evidence. Explicit legacy `ImportScope`
remains supported, with its previous behavior. It does not supply batch, version,
clock or checkpoint identity. It is unsuitable for mixing multiple unknown
batches; use the contextual API to establish isolation. Legacy contexts and
contextual partitions never merge.

Both captured and imported route envelopes gain additive `import_context` and
`import_boundary` fields. Captured values are always null; non-null import
metadata on captured evidence is rejected by the state consumer. Existing
captured decoding, capability handling, packet witnesses and reduction policy
are otherwise unchanged. The added null fields change encoded output/event
hashes. Strict schema consumers must allow these optional fields and nullable
imported generation; do not relabel or rehash previous producer artifacts.

No new CLI switch, automatic state reduction, streaming confirmation behavior,
UDP pairing, generic transaction or vendor adapter is introduced. Existing BGP
CLI output receives the normalization's additive null fields only. The separate
candidate-state schema remains v1 with additive `import_partition` on route and
session views, plus `reachability_established=false`. Public `CandidateRoute` and
`SessionView` gain this field; exhaustive external Rust literals need updating.
The old `Source`, `ImportedRouteObservation` and `ImportScope` shapes are retained.

## Reduction and replay contract

For contextual imports the session namespace is:

`(source kind, source ID, session, source schema/version, batch ID/hash/length,
checkpoint ID, peer/local labels)`.

The typed `ImportPartition` is exposed on each candidate route/session. Generation,
direction and exact prefix remain separate dimensions of active route state.
Captured and legacy input use a null partition and keep their existing semantics.
Different batches, changed hashes, changed checkpoint IDs or changed schema/
peer/local context are **distinct namespaces**. No preferred source wins, and a
withdrawal in one namespace cannot remove a route in another. A new checkpoint
starts an independent view; it does not infer that an older checkpoint was
withdrawn, completed or superseded. Old views remain explicitly partitioned.
Callers must not present their union as one authoritative RIB.

The first scoped record supplies an initial generation. Further new records in
that same partition must keep it. Only an explicit exact-successor boundary can
advance it and retire both directions. The reducer checks that the predecessor
exists, matches, and is not identity-conflicted. Missing, backward, skipped,
overflowing or cross-checkpoint predecessor transitions return a typed error
before mutation. A late new record cannot reopen an old generation. An observation
with unknown direction does not create or advance an active session.

Replay identity is `(source kind, source ID, session, import partition, record ID)`.
The full canonical record is compared, not just a digest. An identical replay
returns `IdenticalReplay` with no journal/counter/snapshot mutation, even after a
reset. Its old effects are not replayed. Record IDs must uniquely identify immutable
records within the partition; reassigning one to another direction, timestamp,
clock policy, provenance, path or other content produces identity conflict (or
an invalid-generation error if it violates the current boundary first).
Use distinct record IDs for different records and boundaries.

Conflicting record alternatives retain the existing conservative quarantine
policy, limited now to their partition. A suspect boundary cannot clear that
quarantine. Repetition is never a vote. Distinct records with conflicting path
attributes remain alternatives. Clocks do not choose partners, sort records,
select a generation or expire routes. State application is caller order only.

## Connecting the APIs

```rust
use pcap_evidence_bgp::import::context::normalize_with_context;
use pcap_evidence_bgp::model::source::ImportContext;
use pcap_evidence_bgp::rib::legacy::candidate_state::{ApplyOutcome, CandidateState, Observation};
use pcap_evidence_bgp::wire::ImportedRouteObservation;
use pcap_evidence_core::{depth::Limits, Result};

fn apply_import(
    input: ImportedRouteObservation,
    context: ImportContext,
    state: &mut CandidateState,
    limits: &Limits,
) -> Result<ApplyOutcome> {
    let normalized = normalize_with_context(input, context, limits)?;
    let observation = Observation::from_normalized(&normalized, None, limits)?;
    state.apply(observation)
}
```

Pass the output of `normalize_boundary` through the same constructor/application
seam before the next generation. Do not pass `ImportScope` alongside full context;
that would create two competing scope authorities and is rejected, even if equal.
These examples are API guidance; the Rust tests are the checked usage.

## Bounds and atomic failure

`pcap_evidence_core::depth::Limits` owns all bounds; there are no added quotas or dependencies.
Identity strings are nonempty, not whitespace-only, control-free and at most
`min(1024,input_bytes)` UTF-8 bytes. Hashes are exact lowercase SHA-256 text.
Metadata totals and typed path collections are preflighted before JSON creation.
`elements` caps variable route/path collections and provenance count;
`spans` also caps aggregate retained imported range references. `fields`, `depth`,
`input_bytes` and `work` bound tree nodes, nesting, strings and validation passes.
The completed normalizer JSON must fit both `input_bytes` and `output_bytes`.

Candidate admission rechecks context against the reducer's limits, even if its
observation was made under larger limits. Existing aggregate observation, route,
span, active-partition, retained-byte and per-apply work/output budgets remain in
force. Validation uses a fixed number of individually bounded traversals; logical
work units are not exact CPU instructions. Staging trees and clones can coexist;
these are not OS-enforced RSS or timing guarantees.

All normalizer failures return before publishing a value. State application
validates and stages its entire journal reduction/output before committing. Any
error, including malformed input, invalid transition or exhausted budget, leaves
the previous snapshot and evidence intact. Imported provenance stays in the
normalized journal and is never relabeled as wire `evidence`.

## Review of the accepted integration

This was not a clean review. The prior consumer's imported namespace lacked batch,
checkpoint, source schema/version and clock context; legacy normalization emitted
a placeholder generation and did not bound the direct imported API consistently.
This slice fills those gaps without changing captured route semantics. The
consumer also rejects optional top-level RIB, best-path, reachability, source-
authority or normative claims unless absent or false; its previous guard checked
only endpoint state and causality. Tests add
context validation, compatibility, immutable replay, changed partitions, explicit
boundaries, clock uncertainty, provenance retention and atomic failure.

The review preserves the accepted fixes for real payload digests, absent direction,
checked generation increments, duplicate-attribute diagnostics and attribute-local
multiprotocol parsing.

The producer now stages OPEN state and applies direct output/work/retention
accounting atomically, so those two earlier findings are repaired. At this
review checkpoint, the remaining findings included validation of arbitrary
captured metadata directions, complete two-sided capability/session
adjudication, standards-specific duplicate dispositions, reliable sink boundary
and generation forwarding before automatic state wiring, source authentication,
and actual imported-byte verification. Later producer work implements ordinary
duplicate and repeated-MP RFC 7606 dispositions; the other boundaries remain
separate and are not established by imported normalized data. The
reducer still checks normalized structure, not the truth of its producer's facts.
None of these is silently upgraded by a context hash, timestamp, checkpoint or
successful parser return.

## Focused tests and qualification

The Rust tests are in `crates/product/tests/it/bgp_import.rs`. The independent
`tools/tests/test_bgp_import_vectors.py` checks synthetic identity and
transition vectors; it does not execute Rust. Neither is platform/runtime,
live, scale, sustained-fuzz, secure or normative proof.
