# Proposal: hybrid semantic transaction search

Design note for the draft pull request of the same name, which holds the
objectives and acceptance criteria. When the feature lands, its contract moves
into a search contract beside the index contract (`docs/search/CONTRACT.md`),
the view into [GUI](../product/GUI.md), and this file is deleted.

## What exists today

- **Decoded Modbus fields.** Each semantic-subset field has a typed value, a
  half-open range, packet offsets and a source-byte SHA-256
  ([semantics contract](../semantics/CONTRACT.md)). Written values have
  different field names by function (`crates/protocols/src/modbus/fields.rs`):
  FC6 has `address_zero_based` and `wire_value`; FC16 and FC23's write half
  have `register_u16` records whose `address_zero_based` is derived from the
  write start. A read response's `register_u16` records carry no address.
- **Pairing.** The one correlator (`crates/protocols/src/transaction.rs`)
  returns a `Verdict` with one status and reason vocabulary. A finalized FC1–4
  or FC23 read carries `read_mapping` with `starting_address_zero_based`. FC23's
  write half is not a transaction fact: `Pdu::ReadWrite` becomes `Summary::Read`
  (`modbus/transaction.rs`), so the write exists only in the request's fields.
- **A local event store.** `tools/evidence/index.py` projects an event chain
  into SQLite (`pcap-evidence.analytics.v1`), and the workbench pages it. Its
  `facts` table flattens each `protocol.message` into dotted text key/value
  pairs, at most 256 per message. That loses which value belongs to which
  field, and matching is exact text equality, so `address=100 AND value>2500`
  cannot be asked of it. `tools/evidence_tool.py index verify` re-runs the
  analyzer, rebuilds the projection and compares every table: the precedent
  for a rebuild check.
- **Session candidates.** #6's index (implemented on its branch) publishes
  header-only session records with scope, endpoints, times and
  `packets_without_timestamp`. It has **no application protocol probe**; its
  receipt lists `no_application_protocol_probe`. No session is known to be
  Modbus before replay.
- **Not present.** Register maps are library code only (`modbus::registers`;
  #14 adds the loader, scope and versions). No OpenSearch client exists, and
  the `deps` gate refuses third-party crates; #9 proposes an out-of-process
  adapter.

## Planning a query

| Tier | Source | Answers | Cannot answer |
|---|---|---|---|
| 1. Session index | #6 and #7 records | which sessions match scope, time, endpoints, transport | any application field |
| 2. Transaction projection | #20's committed `analysis-manifest.v1` results | typed predicates on evaluated sessions | sessions not replayed |
| 3. Replay | #8 export and replay, #13 evidence | the transaction and its bytes | anything outside the session |

A query is a plan over one investigation snapshot (#18): tier 1 picks
candidates by exact metadata from the snapshot's input revision set, tier 2
answers for those projected under the snapshot's analysis identity, and
`complete` mode asks #20 to replay the rest within budget (`available` mode
does not, and says so). A chain outside the snapshot is not searched.

- **Exact filters exclude:** capture scope, endpoints, transport, and time
  when a session's times are known.
- **Unknown time does not exclude.** A session with a null first or last
  timestamp, or `packets_without_timestamp` above zero, stays a candidate with
  time match `unknown` ([ADR 0001](../adr/0001-evidence-policy.md) decision 2).
- **A protocol filter never excludes on its own.** With no probe, every session
  of a transport that can carry the protocol is a candidate. When #6's probe
  exists, a positive result orders work first; a negative or undecided result
  is not a proven nonmatch. In `available` mode as in `complete` mode, a
  session whose probe result is undecided stays a candidate: it is evaluated
  if projected, and otherwise counted as `pending`. #6's design let a protocol
  filter skip `undecided` sessions unless asked; this planner never skips
  them.
- **A port rule is an explicit narrowing**, reported as `narrowed_by_port_rule`.

## The projection

`transaction-row.v1`: one row per testable Modbus item, built from committed
replay output.

- **Identity:** capture point, chain revision, session identity, analysis key
  (#20's job key: receipts, engine, profile and maps), correlation key, message
  event, item ordinal.
- **Operation:** `write` (FC6 request, FC16 request, FC23 write half) or `read`
  (FC3, FC4 and FC23 read responses), with `source_function`.
- **Device** (the logical observation scope from #8, server endpoint and unit
  ID, as #14's map scope), **space**
  (`holding_register` or `input_register`, by function), and **address** with
  its basis: `direct_wire_field`, `starting_address_plus_record_ordinal` or
  `pairing_read_mapping`.
- **Wire value:** the decoded u16, in one column whatever the field's name.
- **Pairing** status and reason; **time** as the request's first packet
  `unix_ns`, or null with the raw time; **evidence** as #13 `evidence-ref.v1`
  digests for the value and the address.

FC23 gives write rows at the write start, which need no pairing, and read rows
at the read start only through a pairing. A read row is never a write. A
response separated from its request by a `pairing-limiting` boundary (#8) is
unpaired, so its address is absent. The same endpoint and unit ID on two VLANs
or tunnel paths are two devices.
Map-derived values (#14) live in a separate table keyed by row ID and map
version; a map never rewrites a wire column.

A unit the decoder did not frame (a gap or conflict inside it) has no typed
field (#13), so it has no row. Its session's coverage record counts it as an
undecoded region with the layer-1 reason (`missing_capture_bytes`,
`conflicting_capture_bytes`).

**The transaction projection manifest.** #9's projection manifest is per
chain and describes session-search indices; it does not describe this
projection. The transaction projection has its own manifest
(`transaction-projection-manifest.v1`, working id), which states what a
physical copy holds:

- the investigation snapshot digest (#18);
- the analysis identity and the analysis options the rows were built under;
- its projection identity: `transaction-row.v1`'s schema version and the row
  builder's digest, as #18's snapshot lists it;
- per chain, the snapshot entry it covers and the #20 results, by key, whose
  rows it holds.

It is canonical and its SHA-256 is its identity, so rebuilding from the same
inputs gives the same manifest. Results and cursors name it. It is one
contract for both stores: the SQLite file in profile A and the OpenSearch
indices in profile B hold the same rows under the same manifest digest.

## Coverage, results and query semantics

`search-coverage.v1`, one record per (session, epoch, chain revision, analysis
key):
`projected`, `pending`, `stale`, or `unavailable` with a reason
(`source_quarantined`, `member_missing`, `replay_failed`, `budget_exhausted`),
plus its undecoded-region count.

`search-result.v1` names its investigation snapshot and the transaction
projection manifest it read, and returns rows and counts: `candidates`, `evaluated`,
`matched`, `pending`, `unavailable`, `stale_excluded`, `time_unknown`,
`evaluated_with_undecoded_regions` and `unknown_predicate`. Coverage is
`complete` only when every candidate was evaluated with no undecoded region;
otherwise `incomplete`, with every reason that applies.

- **Types.** The wire value compares as an unsigned 16-bit integer; a literal
  outside 0..65535 is refused (`query_literal_out_of_range`), not coerced.
  Integer map values compare as exact rationals; float map values as the
  binary64 value labelled `binary_float_with_rounding`.
- **Unknown is a third value.** A predicate on an absent value (no address on
  an unpaired read, no scaled value for NaN) is `unknown`: counted, not
  returned, not a nonmatch.
- **Order:** capture point, epoch, chain revision, session identity, the
  transaction's first frame, item ordinal. Time quality cannot reorder it.
- **Pages.** A cursor holds the last sort key and the digests of the query,
  the investigation snapshot and the transaction projection manifest. A
  cursor presented under another snapshot is refused (`snapshot_mismatch`,
  #18); one whose transaction projection manifest changed within the
  snapshot, for example after `complete` mode projected more sessions, is
  refused (`cursor_projection_changed`).
- **Budgets:** wall time, candidates, output rows, replay jobs and bytes.
  Exhaustion gives `incomplete` with `budget_exhausted` and the counts, never
  a smaller result reported as complete ([ADR 0003](../adr/0003-budgets.md)).

## Staleness, rebuild and profiles

- A new build, profile, map version or chain revision changes the analysis
  key. Rows under the old key become `stale` and leave results on newer
  snapshots; a query pinned to the older snapshot (from a #19 case) still
  resolves them, rebuilding the projection from pinned inputs if it was
  removed.
- The projection is disposable. Deleting and rebuilding it from #20's
  committed results gives the same row IDs and normalized results.
- A session's rows and coverage record publish together, with the
  transaction projection manifest that names them: one SQLite transaction in
  profile A, #9's staging index and alias marker swap in profile B. A failed
  build exposes nothing.
- **Retention.** The projection and its manifest are never pinned (#19):
  deleting them loses nothing a case needs. What #19's pins hold are its
  inputs: #6's receipts, #7's history pages and #20's results.
- **Profile A (mandatory).** Recommended store: a disposable, unpinned SQLite
  file per workspace (`search.v1`), leaving the pinned `analytics.v1` schema
  text untouched. Comparisons run in Python, whose integers are exact. #18's
  loopback route and command line call one function. No native test needs
  OpenSearch.
- **Profile B (optional).** The same rows as documents in a pinned local
  OpenSearch, through #9's adapter, which computes coverage itself, under the
  same transaction projection manifest. #9's own per-chain projection
  manifest still governs session search only.
- **Profile C (later).** Managed search behind qualified alias or manifest
  fencing.

## Risks

- With no probe, a Modbus query has every TCP session in scope as a
  candidate. Budgets make that explicit incompleteness; a probe changes the
  order of work, not the answer.
- A matched write is a request on the wire. Pairing says whether an echo was
  seen; neither says the device applied it.

## What the external sources say

- OpenSearch documents a Docker Compose setup for local development
  ([OpenSearch Docker](https://docs.opensearch.org/latest/install-and-configure/install-opensearch/docker/))
  and atomic alias operations with an explicit `must_exist`
  ([aliases API](https://docs.opensearch.org/latest/api-reference/alias/aliases-api/)).
  A local container is profile B evidence, not proof of a managed endpoint.
