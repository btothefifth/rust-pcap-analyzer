# Proposal: multi-sensor observation correlation

Design note for the draft pull request of the same name, which holds the
objectives and acceptance criteria. When the feature lands, its contract moves
into a new correlation contract under `docs/`, next to the session index
contract, and this file is deleted.

## What exists today

Nothing correlates observations across capture points. The rules that keep them
apart already exist.

- **Identity is per observation point.** Packet IDs are capture digest, 1-based
  ordinal and record offset; identical tuples on different observation
  interfaces never merge; correlation is many-to-many evidence, not attribution;
  no confidence number is invented
  ([ADR 0001](../adr/0001-evidence-policy.md) decisions 3, 7 and 8).
- **Clocks are never synchronized implicitly.** Time is
  `core::time::Timestamp` (ticks, resolution, signed seconds offset), whose
  module states that raw capture clocks are never synchronized or converted
  with floats; `unix_nanos` is exact or unavailable (decision 2).
- **The session identity includes the capture point** (on #6's branch,
  `crates/index`): `--capture-point` when given, else the object identity. The
  receipt names it; `session-record.v1` carries scope, endpoints, first and
  last exact times, `packets_without_timestamp` and a Community ID kept for
  correlation only.
- **The range index cannot match packets across sensors.** It hashes each
  whole record: record header with its timestamp, link header and packet. The
  same IP packet seen by two sensors has two timestamps, and often two link
  headers, so its record hashes differ.
- **Capture points are declared per chain** (#7, spec): a capture point
  identity, an epoch, ordered members, and a map from each member's section and
  interface to the capture point's logical interface. Stitching happens only
  inside one chain. Nothing declares how two capture points' clocks relate.
- **Duplicate witnesses are a within-stream idea** (#13, spec): an identical
  retransmission is a second witness for the same byte range of one direction's
  stream. It must not be reused for a copy of that packet seen by another sensor.
- **The cross-tool rule** (#15, #11, spec): Community ID plus capture point,
  scope and a time window, reporting every candidate.
- **Unknown time is not a non-match.** The snapshot label matcher reports
  `insufficient_timestamp_evidence` rather than no match
  (`crates/snapshot/src/correlate.rs`), and [LIMITATIONS](../LIMITATIONS.md)
  lists NAT, reused tuples and clock discontinuities among the things that
  prevent unique assignment.

## Inputs, all explicit and versioned

- **Capture points.** Each is its own committed chain (#7) with its own
  receipts and revision. Nothing is merged, and sensor-local identities do not
  change.
- **Investigation snapshot** (#18). A run names one snapshot: its explicit input
  revision set lists each capture point's chain revision, and it names the
  analysis and projection identities read (#21, #22, #23). One revision number
  cannot identify a run over several chains.
- **Clock model** (`clock-model.v1`, working id), per capture point: a
  reference capture point, an offset in exact signed nanoseconds, an
  uncertainty bound, a validity interval in that capture point's exact raw
  time, and an attributed basis (operator statement or a named synchronization
  record). Validity intervals are half-open, `[start, end)`, as in #14: an
  observation at exactly `end` belongs to the next interval. Absent, or no
  interval containing the observation's time, means `clock_unknown`, never zero
  offset.
- **Correlation profile** (`correlation-profile.v1`, working id): the capture
  points, the comparison basis, the time window, the candidate budget per
  observation, and any declared scope equivalence (for example, a trunk port's
  VLAN 10 at one sensor and the untagged access port at another). Without a
  declaration, scopes must match exactly.

## Comparison bases

What stays equal between two sensors depends on where they sit, so the basis is
stated per group.

| Basis | Compared | Holds across |
|---|---|---|
| `session` | transport, endpoints, Community ID, overlapping normalized time | routing |
| `transport_segment` | ports, TCP sequence, acknowledgement and flags (or UDP length), SHA-256 of the transport payload | routing (TTL and IP checksum change) |
| `ip_packet_exact` | the whole IP packet | one network segment |
| `transaction` | endpoints, protocol key (Modbus transaction ID, unit, function) and typed fields from #13 bundles | routing |

Every basis compares endpoints, so none survives address translation. NAT is not inferred: translated flows
have no candidate unless a later, declared mapping supplies one. Comparison
digests are computed at correlation time from records read by range and checked
against the range index first (as #8 does), so the index path is unchanged.

## Groups, not merges

The output is a separate projection (`sensor-correlation.v1`, working id). Each
group has an ID (a digest of its members, basis and profile), a basis, a status
and members. Each member names its capture point, chain revision and receipt
digest; its sensor-local reference (session identity, packet ID or transaction
ID); its raw timestamp; and its normalized comparison interval: raw time plus
offset, widened by the uncertainty of both clock models.

| Status | Meaning |
|---|---|
| `candidate` | exactly one counterpart within the window and budget; the basis agrees |
| `ambiguous` | several counterparts; all are listed |
| `contradictory` | the basis key agrees and the content differs; both are kept |
| `partial_visibility` | no counterpart at one sensor: `not_observed_in_covered_interval`, or `interval_not_covered` when that sensor's #22 `quality-view.v1` shows a gap, missing member, unknown time or a #8 coverage boundary that limits the basis there (below) |
| `no_candidate` | none within the window |
| `candidates_exceed_budget` | more than the budget; the first N in canonical order, and a statement that more exist |
| `clock_unknown` | no clock model valid at the observation's time; time-based bases are refused |
| `time_unresolved` | the observation has no exact time, so it cannot be placed in the window even under a valid clock model; the counterparts that agree on the basis key are listed, none is a `candidate`, and it is never `no_candidate` |

**Coverage boundaries by kind and basis.** A #8 boundary limits a basis by
what its kind implies. A `reconstruction-limiting` boundary implies unknown
missing bytes, so it gives `interval_not_covered` for every basis. A
`pairing-limiting` boundary implies no missing bytes; it only stops pairing
across it, so it gives `interval_not_covered` for the `transaction` basis
only. Under the other bases a missing counterpart there is
`not_observed_in_covered_interval`. An `informational` boundary limits no
basis.

- **Multiplicity is kept.** One packet seen once at sensor A and twice at
  sensor B is three observations in one group. Each sensor's own duplicates stay
  its #13 witnesses. Reconstruction histories are never joined, and no byte
  from one sensor fills a gap at another
  ([ADR 0001](../adr/0001-evidence-policy.md) decision 6).
- **Order only when intervals separate.** "Seen at A before B" is reported only
  when the normalized intervals do not overlap; otherwise `order_unknown`.
  Nothing states that one observation caused another.
- **A missing response at one sensor** is `partial_visibility`. That sensor's
  transaction keeps its own verdict (`incomplete` / `response_not_observed`);
  the other sensor's `candidate` pairing is not copied over.

## Versions and budgets

- **Projection key:** a digest of the investigation snapshot (#18), each
  capture point's receipt digests, the clock models, the profile and the
  implementation. A changed clock model, profile or snapshot (a late member
  under #7 gives a new input revision set) gives a new projection version;
  earlier ones stay resolvable, and a case (#19) pins one.
- **Cases.** A finding in a #19 case that cites a correlation group lists the
  `correlation` category in its case dependency closure: the `clock-model.v1`
  versions, the `correlation-profile.v1` and the `sensor-correlation.v1`
  result, each included or referenced. The case revision's retention pin
  covers all three, so a deleter keeps them and records
  `retained_pinned_by_case`. A closure that claims `reproducible_offline` or
  `reproducible_with_sources` while one of them is absent is refused with
  `closure_claim_unsupported`, naming `correlation`.
- **Release scope.** Multi-sensor correlation is an extension. The first local
  release works on one capture point at a time and needs none of this; its
  acceptance never runs a correlation, and this feature's qualification on real
  feeds is not a prerequisite for that release.
- **Budgets:** window width, candidates per observation, groups, state bytes,
  output bytes and wall time, each with a default next to its struct
  ([ADR 0003](../adr/0003-budgets.md)). A run-wide budget failure publishes
  nothing; the per-observation cap gives `candidates_exceed_budget`.

## Fixture

Synthetic, built with the `crates/testkit` builders: two capture points, each
its own chain, with declared clock models. Both see one Modbus/TCP connection;
sensor B's clock runs at a known offset with a stated uncertainty. Decoys and
edge cases:

- the same tuple reused at B outside the window (time);
- the same tuple at B inside the window on an undeclared VLAN (scope);
- two inside hosts translated to one outside address and port at different
  times (NAT and tuple reuse);
- the same tuple at B inside the window with one payload byte changed
  (`contradictory`);
- a response missing at B, once inside a covered interval, once inside a
  missing member, and once where B's quality rows carry a #8 boundary of each
  kind, each compared under the `transport_segment` and `transaction` bases: a
  `reconstruction-limiting` boundary gives `interval_not_covered` under both;
  a `pairing-limiting` one gives `interval_not_covered` under `transaction`
  and `not_observed_in_covered_interval` under `transport_segment`; an
  `informational` one gives `not_observed_in_covered_interval` under both;
- a packet without a timestamp at B under a valid clock model
  (`time_unresolved`);
- observations at exactly a clock model interval's `end` (the next interval's
  model, or `clock_unknown` when there is none) and one nanosecond before (the
  current model);
- a case citing a correlation group, with one clock model removed from a
  package that claims `reproducible_offline` (`closure_claim_unsupported`
  naming `correlation`), and a cleanup of superseded correlation versions that
  keeps the pinned result, its clock models and its profile and records
  `retained_pinned_by_case`;
- a packet duplicated at B; an observation just outside the offset's uncertainty;
  and a run with no clock model for B.

## Open decisions

1. **Where it runs:** at the same layer as #21–#23's projections (recommended).
2. **Default basis:** `transport_segment` for packets and `transaction` for
   application observations (recommended), with `session` for overviews.
3. **Clock references:** one reference capture point per profile, with
   uncertainties added (recommended), or pairwise offsets.
4. **NAT:** never inferred; a declared static mapping as a later input
   (recommended), or out of scope permanently.

## Risks

- A wrong clock model can make a wrong pair look right. Each group shows its
  clock basis, and tests place observations just inside and just outside the
  uncertainty.
- Candidate search grows with traffic density inside the window. Its cost is
  measured on the fixture and reported, not assumed.
