# BGP sources

How BGP evidence enters the product from outside a capture, and how every
source is sealed and replayed: the normalized import context, the MRT and BMP
adapters, the three sealed stores (captured journal, MRT, BMP), the incremental
MRT record stream, and ordered feed replay. Captured decoding is in
[BGP_WIRE.md](BGP_WIRE.md); the reducers in [BGP_STATE.md](BGP_STATE.md).

Collector labels, checkpoints and hashes identify evidence. They never
authenticate a source or prove a feed is complete, and nothing here downloads
anything.

## Normalized import

`pcap_evidence_bgp::import::context` normalizes caller-supplied route
observations into `pcap-evidence.bgp.route-evidence.v2`. It does no I/O.

- `ImportContext` carries the source ID, source-schema identity and optional
  version, an `ObservationClock`, an immutable `SourceBatch`, a checkpoint ID, a
  session, an explicit generation, optional direction and peer/local labels, and
  ordered `SourceRange` provenance.
- `ObservationClock` is `Unknown`, `SourceLabel` or `IngestionLabel`, with an
  optional clock ID and optional reported uncertainty in nanoseconds. `Unknown`
  cannot assert an ID or an accuracy; missing uncertainty is null, not zero.
  Uncertainty is a caller label, not a measurement.
- `SourceBatch` needs a batch ID, a lowercase SHA-256, or both; its length is
  optional. Unknown values never match known ones.
- `SourceRange` is a half-open interval of the source with an optional digest.
  Empty, inverted or out-of-batch ranges are refused; overlaps stay in order.
- `normalize_with_context(observation, context, &Limits)` checks both and that
  their source, session and peer/local labels agree.
- `normalize_boundary(context, GenerationBoundary, record_id, observed_at_ns,
  &Limits)` returns a route-free boundary whose context names the exact
  successor of `GenerationBoundary`'s previous generation. It is not a
  NOTIFICATION.

The legacy `normalize_imported` sets `generation`, `direction`,
`import_context`, `import_boundary` and `evidence` to null. An old envelope's
generation-zero placeholder is read as unknown. Captured envelopes always carry
null import fields; non-null import metadata on captured evidence is refused.

For contextual imports the partition is `(source kind, source ID, session,
source schema/version, batch ID/hash/length, checkpoint, peer/local labels)`,
exposed as `ImportPartition` on candidate routes and sessions. Different
partitions never merge, and a withdrawal in one cannot remove a route in
another; a new checkpoint is an independent view, not a successor. The first
record sets the generation; only an exact-successor boundary advances it.
Missing, backward, skipped or cross-checkpoint transitions are typed errors
before any change. Replay identity adds the partition to the candidate-state
rule, and a conflicting record quarantines only its partition. Passing an
`ImportScope` together with a full context is refused.

```rust
use pcap_evidence_bgp::import::context::normalize_with_context;
use pcap_evidence_bgp::model::source::ImportContext;
use pcap_evidence_bgp::rib::candidate_state::{ApplyOutcome, CandidateState, Observation};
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

Labels are nonempty, non-whitespace, control-free UTF-8 of at most
`min(1024, input_bytes)` bytes. Every normalizer bound is checked before the
value is built; candidate admission rechecks context against the reducer's own
limits.

## MRT adapter

`crates/bgp/src/import/mrt/` parses an MRT byte slice
([RFC 6396 §2–4](https://www.rfc-editor.org/rfc/rfc6396.html), ADD-PATH RIBs
from [RFC 8050 §4–5](https://www.rfc-editor.org/rfc/rfc8050.html)) into one
`MrtBatch`, published only after every complete record has a typed or opaque
disposition. Each record keeps its offset, body length, type, subtype,
timestamp, ET microseconds and SHA-256 of header and body.

- **TABLE_DUMP_V2.** The peer table (subtype 1) keeps its peers, ASNs and ASN
  widths and scopes only the RIB series that immediately follows it; a new
  table replaces it and any other record ends it. Subtypes 2, 4 and 6 decode
  IPv4/IPv6 unicast. ADD-PATH RIBs (8–12) stay opaque. A malformed supported RIB
  or peer table fails the whole batch.
- **BGP4MP and BGP4MP_ET.** State and message subtypes keep addresses, ASNs, the
  subtype's ASN width, interface index and either the state numbers or the exact
  embedded message. A malformed preamble or empty payload stays opaque record
  evidence; a complete subtype/address header still recovers the continuity
  scope.
- `MrtBatch::normalize_rib_entry` converts only unambiguous ordinary RIB
  attributes into a contextual envelope with unknown direction. Unsupported or
  MRT-special attributes stay raw; a malformed AS_PATH inside a valid attribute
  becomes `unsupported_rib_entry` and the stream continues.
- An embedded UPDATE with a malformed final attribute envelope is
  `bgp4mp_update_rejected` and quarantines its session.

`MrtLimits` bounds input, records, peers, entries, prefixes, attributes,
retained bytes, work and output allocation; each is checked before the matching
allocation. Truncation, invalid indexes, contradictory lengths, overflow,
trailing partial headers, empty input and over-budget input fail with no result.

A rejected or quarantined BGP4MP record leaves a continuity cut on each affected
partition and generation, even before the first route. Later route evidence in
that generation stays unresolved until a valid reset. Valid route-free messages
and EOR create no cut. Replay archives keep a typed `source_events` sequence,
one container occurrence per record plus rows bound to the observations they
produced, and `GenerationBoundary` records which source occurrence caused a
decoder boundary.

## BMP adapter

`import::bmp::container` frames a file of concatenated BMP v3 messages
(`pcap-evidence.bgp.bmp-container.v2`,
[RFC 7854 §4–5](https://www.rfc-editor.org/rfc/rfc7854.html)); `import::bmp::replay`
feeds the reported context to the shared OPEN and UPDATE decoders. There is no
socket and no separate BGP decoder. Route Monitoring is a router's
state-compressed report, not a verbatim UPDATE history.

The common header is six bytes and only version 3 is accepted. Invalid framing,
trailing partial headers, empty input and exhausted budgets refuse the whole
batch. The 42-byte per-peer header keeps peer type, every flag bit,
distinguisher, address, ASN, BGP ID and timestamp. Peer types 0–2 are
supported. V selects the address layout, L pre/post-policy, A the AS_PATH width;
O ([RFC 8671](https://www.rfc-editor.org/rfc/rfc8671.html)) outbound streams
stay opaque, and Local-RIB peers (type 3,
[RFC 9069](https://www.rfc-editor.org/rfc/rfc9069.html)) cannot enter the base
decoder.

| Message | Behavior |
| --- | --- |
| 0 Route Monitoring | exactly one UPDATE, decoded under the reported context |
| 1 Statistics, 6 Route Mirroring | kept opaque |
| 2 Peer Down | reasons 1/3 need one NOTIFICATION, 2 two FSM bytes, 4/5 no data; others opaque |
| 3 Peer Up | local address and ports, sent and received OPENs, Peer Up TLVs |
| 4 Initiation | sysDescr and sysName TLVs |
| 5 Termination | needs a two-byte Reason TLV; closes the monitoring generation |
| unknown type | kept opaque; parsing continues at its declared end |

A malformed known message with sound framing becomes `malformed_known_record`;
an UPDATE the shared parser rejects is `quarantined_malformed_update` and gaps
its peer. Unknown TLVs keep code, range, order and digest; Peer Up and
Initiation TLV namespaces are separate
([RFC 9736](https://www.rfc-editor.org/rfc/rfc9736.html)).

- **Identity.** The peer key is type, distinguisher, address, ASN and BGP ID, so
  VRFs, sources and pre/post-policy streams never collapse. Sessions are
  `bmp:N:pre` and `bmp:N:post` in first-occurrence order.
- **Clocks.** Zero seconds and microseconds mean unavailable; microseconds over
  999999 quarantine semantic use. Clocks never reorder records.
- **OPEN context.** Peer Up's sent OPEN is direction 1 and received direction 0.
  They form a reported grammar hypothesis; missing or ambiguous advertisements
  quarantine dependent UPDATEs. The A flag sets AS_PATH width independently.
- **Generations.** A valid Peer Down closes only its peer's streams and advances
  its generation (reason 5 means monitoring stopped, not that the session went
  down). A new Peer Up starts a generation when earlier context existed.
  Termination closes monitoring; EOF is not a Peer Down.
- **Uncertainty.** A malformed context-changing record gaps its peer, or every
  tracked scope if the peer is unknown, and blocks the old OPEN context until a
  valid Peer Up; unknown Termination and Peer Down reasons do the same. None of
  these advances a generation. Invalidating events carry
  `detail.affected_scopes`, which session queries use.
- A native reset is forwarded only after the partition and session admitted a
  native event; an UPDATE with only an unsupported family stays journal
  evidence.

Default framing bounds: 8 MiB input (64 MiB maximum), 1 MiB per record, 4096
records, 256 peers, 4096 TLVs, 16 MiB retained, 32 MiB work and output. The final
retention charge (`retained_charge`) sums the source, events, candidate
journal, RIB and receipt once, before the store is created and on every replay.

## Stores and fresh replay

All three stores keep source bytes, not derived state. Every reader verifies the
store, re-parses the source and rebuilds every projection through the normal
decoders and reducers; a saved projection is never replay authority. The
stores are dependency-free and use explicit little-endian fields.

### Captured journal

`store::captured` (`PCBGP001`) binds the capture's SHA-256 namespace and source
label. Each record holds the previous record's digest and a SHA-256 over its
type, length, predecessor and body. Message records keep the exact BGP bytes,
direction, session and every packet span; gap, reset, flow-end and capture
boundary records keep the lifecycle. Only a terminal seal with the exact record
count is accepted. Readers refuse unknown kinds, changed digests, broken links,
truncation, trailing bytes, foreign spans and limit violations.

`store::captured::replay` feeds every record through a new
`CapturedSessionManager`. Rejected records stay counted. Native rejected
announcements are kept as typed occurrences bound to their observation and
journal witness; they never overwrite a candidate or imply a gap. Flow-end
history reports `native_current=false` and is excluded from current policy.

### MRT store

`store::mrt_blob` (`PCBMRT01`) holds the exact MRT bytes, their SHA-256, the
source and checkpoint labels and a terminal digest. Import parses, normalizes
and replays the whole batch before anything is written.

```sh
pcap-depth bgp import-mrt dump.mrt --workspace mrt-run \
  --source-id collector-a --checkpoint dump-a
```

This publishes `mrt-run/bgp.mrt` and `mrt-run/receipt.json` (`bgp import-bmp`
works the same way). The workspace is created only after the source has been
parsed, replayed and sealed, so a rejected source leaves nothing behind.
`--max-mrt-bytes` is at most 64 MiB; split larger sources at record boundaries
and import them as separate checkpoints. The source file is read as one
fixed-size snapshot that refuses a file which shrinks or grows during the read.

Fresh replay publishes `pcap-evidence.bgp.mrt-replay.v6`. Collector candidates
are compact summaries that reference the retained observation journal by
`observation_index` and `route_index`; `MrtReplayArchive::candidate_observation`
resolves a reference only after checking the observation digest, route fields,
source, checkpoint, record and entry coordinates, session, peer and time. A
numeric index or a supplied digest alone is never identity. Query and export
(v4) carry each referenced observation once, plus the BGP4MP candidates and
source-ordered events. Session query and export stream the native RIB without
building an archive-sized JSON tree, measuring each line exactly first.

The retention cap must admit both the final archive and its transient peak
before copying (pending observations and decoder sessions); a cap equal to the
final archive alone can refuse. TABLE_DUMP_V2 entries have `direction: null`,
stay `collector_candidate` and are `missing_scope` in the Adj-RIB-In: a
collector snapshot is not endpoint state. A RIB entry finds its peer table by
binary search over records in source order.

### BMP store

`store::bmp_blob` (`PCBBMP01`, `pcap-evidence.bgp.bmp-source-store.v2`) has the
same layout as the MRT store: labels, source length and hash, the original bytes
and a terminal digest, written only after parsing and full reduction succeed.
Replay (`pcap-evidence.bgp.bmp-replay.v2`) checks labels before hashing (a label
that is blank or holds a control character is `bmp_label`), then the extent,
digest and seal, and re-parses everything. The `bmp_rib` projection owns route
status; the candidate journal alone does not prove uninterrupted monitoring.

### Stored-source commands

`replay`, `state`, `query` and `export` recognize all three stores by magic:

```sh
pcap-depth bgp replay RUN/bgp.journal --output replay.json
pcap-depth bgp state mrt-run/bgp.mrt --output state.json
pcap-depth bgp query mrt-run/bgp.mrt --session mrt:0:0 --output peer.json
pcap-depth bgp export RUN/bgp.journal --output sessions.ndjson
```

For the captured journal, `replay` and `state` give the same document, `query`
returns every lifecycle of a reused session ID, and `export` writes a header and
one line per lifecycle. `--max-journal-bytes` bounds the input and
`--max-output-bytes` the output (both default to 1 GiB). Every reader replays
under the 64 MiB source profile shared by all three stores. Outputs are created
new and never overwrite; a refused output leaves no file. The peer relationship
and session context are replay options and must be given again each time.
Query, policy and analysis verbs are in [BGP_ANALYSIS.md](BGP_ANALYSIS.md).

### BGP4MP replay

BGP4MP messages go through the captured decoder's framing, OPEN, UPDATE and
normalizer, without manufacturing packet IDs or spans. Each observation carries
an `import_context` with the partition, session, generation, direction, clock,
batch identity and the embedded message's range and digest; each route's
occurrence carrier keeps the raw message prefix and suffix so the consumer can
rebuild the exact message digest.

Records replay in file order; timestamps never reorder them. State changes are
reported FSM evidence, checked against
[RFC 4271 §8](https://www.rfc-editor.org/rfc/rfc4271#section-8) edges, not
endpoint truth. An UPDATE becomes a route candidate only in a consistent
Established state with one unambiguous OPEN per direction and a shared
capability context; otherwise it is quarantined. Idle, and a failed
OpenSent-to-Active attempt, retire the OPEN context. The subtype's ADD-PATH bit
and ASN width select the grammar, and contradicting OPEN evidence quarantines
the message rather than changing the grammar.

**`--session-context mrt-subtype`.** A collector update file usually starts
mid-session, with no state change or OPEN, so under the default (`observed`)
every UPDATE of such a session is quarantined with
`update_without_known_established_state`. The opt-in mode decodes an UPDATE by
its subtype's declared grammar (AS4 subtypes four-octet AS_PATH, ADD-PATH
subtypes path identifiers; [RFC 8050 §2](https://www.rfc-editor.org/rfc/rfc8050.html))
only when *no* session evidence precedes it in the source: no state change,
OPEN, NOTIFICATION, decided reset, ambiguity or malformed-frame clearing, in any
generation. Later evidence does not revise earlier decodes. Such events carry
`capability_context_basis: "mrt_subtype_declared"` and the issue
`session_state_not_observed`. The mode is replay policy: the store does not
record it, so it must be repeated on every replay, and it is accepted only where
the output repeats each observation's issues (`replay`, `state`, `export`,
`query --session`, `changes`, `associate` with `--other-session-context`,
`--evidence full` query and policy, `chronology` and `window`). Captured and BMP
stores refuse it, and `import-mrt` always uses the default.

**ROUTE-REFRESH.** Subtype 0 is `decoded_route_refresh` in an Established state.
Subtypes 3–255 are kept with `ignored_unknown_route_refresh_subtype`
([RFC 7313 §5](https://www.rfc-editor.org/rfc/rfc7313.html#section-5)). BoRR (1)
and EoRR (2) additionally need the *receiving* direction's OPEN in the current
generation to advertise capability 70
([RFC 7313 §3.1, §4](https://www.rfc-editor.org/rfc/rfc7313.html#section-3.1));
otherwise they are quarantined with
`quarantined_route_refresh_capability_context` (or `..._fsm_state`), marking
continuity uncertain without inventing a withdrawal.

**Native RIB.** `MrtReplayArchive::bgp4mp_rib` is the canonical `AdjRibIn`: one
atomic record per admitted UPDATE; EOR marks only its family, direction,
generation and partition. `bgp4mp_adj_rib_in` in state and session query
exposes it, and policy and association decide currency from it. A reset checks
the source, checkpoint and exact predecessor, advances only its own partitions
and invents no withdrawal; a terminal Idle affects only its own peer.

**Malformed and ambiguous records.** A complete container with malformed BGP
bytes is sealed and replayed as a rejected event with exact ranges and digests,
and marks continuity uncertain only in its own partition. An identifiable
malformed frame clears that session's OPEN/FSM evidence without advancing its
generation. A malformed record whose header cannot name its scope is
`quarantined_coverage_unknown` and gaps every tracked scope of the
source/checkpoint. An unknown interface or ASN that fits several sessions is
`quarantined_ambiguous_session` with `detail.affected_scopes`; each affected
scope gets a gap. A precise session query includes such an event when its
session appears in `affected_scopes`.

`MrtBatch::bgp4mp_message_source_range` locates the embedded message for
message subtypes 1, 4 and 6–11; `verified_bgp4mp_message_source_range` also
binds the batch, record and message digests against the source bytes. These
are byte-consistency checks, not semantic validation.

## Ordered feed replay

`analysis::replay` is an I/O-free envelope that replays caller-adapted,
contextual imported records in declared order. Pages use
`pcap-evidence.bgp.replay-feed.v2`, receipts
`pcap-evidence.bgp.replay-receipt.v2` and association handoffs
`pcap-evidence.bgp.replay-association.v2`. Legacy imports and captured records
cannot enter it.

A `FeedReplay` owns one partition, declared by an `ImportContext` with no
direction whose generation is the initial one. Every page must carry the same
declaration, including the full clock; another checkpoint, batch or session
needs a new instance from ordinal zero. There is no persistence, cursor resume
or cross-checkpoint transfer: a caller rebuilds an instance by replaying its
retained prefix.

- `FeedRecord::from_normalized(ordinal, &Json, Coverage, &Limits)` freezes one
  record, which needs an immutable record ID, a full import context, and routes
  or a generation boundary. Members are held to the route-evidence schema
  (`bgp_state_schema`).
- `FeedEnvelope::new(context, Cursor, records, Completion, &Limits)` validates
  one contiguous page in the given order; nothing is sorted or manufactured.
- `FeedReplay::apply` stages the reduction on a clone and publishes only after
  every check and the exact output size pass; any error leaves records, cursor,
  receipt and state unchanged.
- `candidate_state()` is unavailable once the feed is quarantined.
  `association_receipt(&RouteContext, &Limits)` binds a `RouteBatch` to the
  replay context, witnesses, coverage and snapshot hash.

**Order and conflicts.** Ordinals are zero-based and contiguous; a record's
identity is its partition and record ID at its ordinal. A page may replay an
exact overlap of the retained prefix before extending it. Missing, changed or
skipped cursors and reordered identities fail. Exact replay is
`IdenticalReplay` and changes nothing. Different content at an existing ordinal
is kept as an alternative and quarantines the whole partition permanently; a
page with both a conflicting overlap and an extension is refused as a whole.
Page segmentation never changes the final receipt or state.

**Generations and completion.** Records must match the current generation;
only a `normalize_boundary` record naming the exact successor advances it.
`Completion::Final` seals exactly the accepted extent, after which only exact
replay and conflict evidence are possible. Final means the end of this declared
sequence, nothing more.

**Cursor.** With `H` SHA-256, `J` canonical compact JSON and `D` the bytes
`pcap-evidence/bgp/replay-prefix/v1` followed by NUL: the feed digest is
`H(J({schema, context}))`, prefix zero is `H(D || hex(feed_digest))`, and each
next prefix is `H(D || hex(previous) || J(record_wrapper))`, where the wrapper
holds the decimal-string ordinal, coverage and observation. After quarantine
the prefix cannot authorize an extension and the receipt's state digest and
current generation are null.

**Coverage.** Feed coverage meets the caller's: partial or quarantined feeds are
incomplete; in a final feed incomplete beats unknown beats complete. A final
empty feed yields no association candidate. Clock overrides are refused.

The encoder measures exact output length without rendering and reserves four
work units per serialized byte before rendering once. Byte and work limits are
inclusive: exactly the limit succeeds and one below fails.

## MRT record stream

The incremental path admits MRT sources beyond the whole-batch 64 MiB ceiling:
regular MRT input, a bounded record decoder, a sealed incremental store,
verified replay, ordered evidence, a manifest or window export, and attributed
external comparison. Every consumer keeps the original source identity,
offsets, dispositions and uncertainty. The owning sources are
`crates/bgp/src/store/mrt_stream.rs`, `crates/bgp/src/persisted/evidence.rs`,
`crates/bgp/src/cli/stream.rs`, `crates/bgp/src/cli/sequence.rs` and
`tools/research/bgp_compare.py`.

```sh
pcap-depth bgp import-mrt-stream input.mrt --workspace imported \
  --source-id collector-a --checkpoint checkpoint-a
pcap-depth bgp chronology imported/bgp.mrt-stream --workspace chronology \
  --with-store later/bgp.mrt-stream
pcap-depth bgp window imported/bgp.mrt-stream --workspace window \
  --asn 65001 --asn-role origin --time-basis mrt-record \
  --clock-source collector-a --start-ns 1000000000 --end-ns 2000000000
```

### Store and processing

`PCBMRT02` stores the exact original records. A header binds the labels and
admitted length; each frame binds ordinal, absolute source offset, raw length
and bytes through a domain-separated chain; a terminal footer binds the source
SHA-256, length, record count, final chain and seal. Verification rejects
truncation, growth, trailing bytes, discontinuity, duplication, reordering and
inconsistent identities. The whole-batch and incremental readers share one
record grammar, so the active peer table, ADD-PATH RIB series and canonical
BGP4MP context behave the same in both. A full verification pass precedes
replay, and replay verifies the source again before completing its receipt.

Memory admission covers the current record, the active peer table, the capped
session context and the current output row. Disk admission counts the input,
the framed store and partial output together.

**Workspaces.** Each command creates its workspace and refuses an existing one.
Import publishes `bgp.mrt-stream` and `receipt.json`; chronology and window
publish `evidence.ndjson`, `sequence.json` and `manifest.json`, with the
manifest published last. The `.partial` names are kept: after success they are
hard links sharing storage with the published files, and after a failure they
remain for inspection. Nothing in a workspace is deleted by the command.

**Limits.** `--max-source-bytes` (ceiling 8 GiB), `--max-store-bytes` (16 GiB),
`--max-record-bytes` (16 MiB, also bounding one normalized observation),
`--max-records` (ten million) and `--max-work`; exports also take
`--max-output-bytes` (default 64 MiB, ceiling 16 GiB; output is streamed, so
this bounds disk, not memory), `--max-rows` (default 1,000,000, up to
100,000,000) and `--max-record-fields` (default 4,096, up to 65,536). A replay
tracks up to 4,096 peer sessions.

**Evidence format.** `--evidence-format shared-v3` (the default) writes
`evidence-row.v5` rows whose `route-evidence.v3` observations record an
UPDATE's attributes once and refer to them from each route. `legacy-v2` repeats
them on every route (`route-evidence.v2`), so the field charge grows with route
count times attribute size, and writes `evidence-row.v3`, or `evidence-row.v4`
under per-field comparison. Candidate-state and feed-replay inputs accept only
`route-evidence.v2`.

### Sequence, chronology and windows

`pcap-evidence.bgp.source-sequence.v1` binds each entry's caller ordinal,
source identity, checkpoint label, store seal and predecessor digest. Sequence
order is the caller's inspection order: `--with-store` may repeat, in argument
order. Every source replays independently, and adjacency never proves wire
continuity. Relationship and `--session-context` options apply to every
selected source; rows decoded under `mrt-subtype` carry the
`mrt_subtype_declared` basis and the `session_state_not_observed` issue.
Chronology keeps record order, exact MRT seconds and microseconds, regressions,
opaque and rejected records and route-free events.

**Manifest.** Identity binds source identities and seals, the semantic profile,
relationship options, row count and digest, and coverage counts. Paths are
navigation hints, and read-buffer sizes do not change identity. Row anchors use
the whole-source identity, absolute record offset and digest, and entry
coordinates.

**Coverage.** Counts are per row, except `records`, `unknown_mrt_record_time`
and `timestamp_regressions`, which count distinct source records. Regressions
compare adjacent known MRT labels within one sequence entry. Diagnostic classes
read the first text-valued `parse_status`, `status` or `kind` (else `unknown`);
the substrings `opaque`, `reject`, `quarantin` and `unsupported` give
overlapping class counts that never establish reducer admission. Manifests
always include `coverage.quarantined`; a legacy manifest without it cannot
prove zero quarantine. Status witnesses are the source-order prefix of per-row
reasons (unknown selector time, unknown MRT time validity, unknown ASN, then an
abnormal status), one per abnormal row; `witnesses_truncated` counts every
reason omitted, including when the witness limit is zero.

**Selectors.** `--asn-role` is `origin` or `path-member` over the validated
effective path; origin needs a unique supported terminal origin, and AS_SET or
unresolved transitions stay unknown. `--time-basis` is `mrt-record`,
`rib-originated` or `observation`, with exact integer nanoseconds and a
half-open interval; no other clock substitutes for a missing one, and missing
or out-of-range BGP4MP_ET microseconds keep their raw values with unknown
numeric time. `--clock-source ID` selects one exact source;
`--clock-scope all-source-clocks` inspects every source's labels without
asserting they are synchronized. The API is `ClockScope::Source` or
`ClockScope::AllSourceClocks`, and the manifest binds `clock_scope_kind`. An
absent exact scope is refused. A window keeps every chronology row with its
selector disposition and a selection flag; rows from other clocks are marked
`outside_clock_scope`.

### External comparison

```sh
python3 -m tools.research.bgp_compare native chronology/evidence.ndjson \
  chronology/manifest.json --source-ordinal 0 --row-start 0 --row-count 100
python3 -m tools.research.bgp_compare compare native.json external.json
```

`pcap-evidence.bgp.interpretation.v1` is an attributed normalized document:
producer and adapter versions, source digest and length, normalization and
configuration identities, numeric source anchors, coverage and typed
dispositions, with ordered raw attribute occurrences. Each field is
`observed`, `unknown`, `incomplete` or `unsupported`; only observed fields with
complete coverage on both sides can agree or disagree. Commands in producer
metadata are never executed. The converter treats a status-free row as a RIB
candidate only for a `rib_entry` event whose observation carries
`message_type: 0` and normalized announcement, prefix and attribute evidence.

Native conversion verifies the complete export (up to 256 MiB and 1,000,000
rows) before publishing anything. One interpretation holds up to 8 MiB and
10,000 observations; a multi-source export needs `--source-ordinal`, and larger
sources are converted in explicit `--row-start`/`--row-count` partitions that
must lie within the source's rows. `native_partition` records the interval.
Corrupt rows outside the selected interval still prevent conversion. The
converter reconciles coverage counts and witnesses with the export;
`native_coverage_verification` is `complete`, or
`legacy_quarantine_unavailable` for an older payload without quarantine
coverage.

`pcap-evidence.bgp.differential.v1` compares only matching source identities,
normalization profiles and exact source ranges. Missing coverage is
`not_comparable`, rejected versus accepted is a disagreement, and the
differential records `consensus_used=false`; it never enters state admission.

**Per-field comparison.** `--comparison-fields per-field-v2` on chronology or
window adds a `route-field-availability.v1` declaration to each row and writes
`evidence-manifest.v2`; the default `legacy-v1` writes `evidence-manifest.v1`.
The converter must be given the same mode, and emits `interpretation.v2` under
normalization `bgp-source-fields-v2` and `differential.v2`, which compares
`route_actions` and `route_prefixes` by their own coverage even when the
legacy NLRI group is partial. Mixed v1 and v2 inputs are refused. Agreement on action and prefix is
not full route equality.

**Bundles.** `python3 -B -m tools.research bundle original.mrt native.json
external.json --specifications specifications.json --output disagreement.zip`
packs the source, both interpretations, the differential and the
first-disagreement witnesses; `verify-bundle` reruns the comparator. Sources
and members are limited to 32 MiB, JSON documents to 8 MiB and the archive to
96 MiB. A passing bundle shows reproducibility, not parser correctness or
collector authenticity.

## Tests

- `crates/product/tests/it/bgp_import.rs`: normalized import.
- `crates/product/tests/it/bgp_mrt.rs`,
  `crates/product/tests/it/bgp_mrt_bgp4mp_replay.rs`,
  `crates/product/tests/it/bgp_mrt_session_context.rs`,
  `crates/product/tests/it/bgp_imported_route_refresh.rs`: the MRT adapter,
  store and BGP4MP replay.
- `crates/product/tests/it/bgp_bmp.rs`: the BMP adapter and store.
- `crates/product/tests/it/bgp_replay.rs` and
  `crates/bgp/src/analysis/replay/accounting_tests.rs`: ordered feed replay.
- `crates/product/tests/it/bgp_mrt_stream.rs`,
  `crates/product/tests/it/bgp_stream_cli.rs`,
  `crates/product/tests/it/bgp_evidence.rs`,
  `crates/product/tests/it/bgp_comparison_fields.rs`,
  `crates/product/tests/it/bgp_mrt_scaling_contracts.rs`: the record stream,
  exports and limits.
- `tools/tests/test_bgp_import_vectors.py`, `tools/tests/test_bgp_mrt_vectors.py`,
  `tools/tests/test_bgp_bmp_vectors.py`, `tools/tests/test_bgp_replay_vectors.py`,
  `tools/tests/test_bgp_replay_accounting_vectors.py` and
  `tools/tests/test_bgp_compare_fields.py`: independent Python vectors and the
  comparison tool.
