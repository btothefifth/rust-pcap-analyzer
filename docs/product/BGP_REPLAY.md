# Bounded normalized BGP feed replay

## Replay serialization accounting and transactional publication

The replay-owned encoder now measures exact compact JSON length without first
rendering a document. The checked traversal counts punctuation, decimal `u64`
widths, UTF-8 bytes and JSON escapes, preserving the shared encoder's byte format.
Depth, node, string, duplicate-key, authority and provenance-reference checks
still run before canonicalization. A number's sizing loop reserves 20 logical
work units before inspecting its decimal width. Checked addition/multiplication
rejects overflow; no limit is increased or silently bypassed.

Before canonical cloning or rendering, the encoder reserves **four work units
per exact serialized byte**, retaining the prior serialization-cost model.
The existing shared `Json::encode_bounded` remains the sole JSON writer and
independently verifies the measured output size; it renders once. There is no
serialize-to-measure pass, and the canonical receipt tree is reused rather than
cloned a second time. Pure size/admission checks likewise use counting, not
throwaway JSON strings. These logical units are not a CPU-instruction, allocator,
RSS or hard-time guarantee. This repair does not introduce another JSON writer or
change the shared root JSON API.

Replay-owned work is carried through record/page checks, retained-record
preflight and staged receipt refresh instead of replenishing the encoder's
counter. Structural counts continue to describe the corresponding input or
retained-evidence view, rather than counting every validation pass as newly
retained evidence. Association-receipt counting and encoding share their replay
handoff guard, while aggregate route/note node and reference checks remain intact.
The imported validator, candidate reducer and association builder retain their
own existing limits and admission contracts; their internals and existing replay
adapter-work estimates are not redefined as exact instruction counts here.

A byte limit is inclusive: output of exactly that size succeeds when the other
budgets suffice; one byte below fails. Work reservation is also inclusive.
Some operations previously accepted by separate per-phase work counters may now
fail their combined replay-owned budget. This is an intentional fail-closed
accounting correction, not a schema or successful-output change. Do not increase
limits automatically, retry with a weaker policy, or treat a rejected envelope
as validated evidence.

`FeedReplay::apply` still works on a staged clone and replaces the caller's
instance only after receipt validation, size/work checks and outcome construction.
On any rejection, candidate journal, ordered records/alternatives, generation,
completion, quarantine, cursor commitments and receipt bytes stay unchanged.
Association handoffs remain read-only and are returned only after their complete
encoding passes. Exact replay is still a no-op; a work rejection cannot publish a
new replay receipt or reapply old effects. Finalization and conflict quarantine
retain their existing meanings and coverage restrictions. No timestamp, source
identity, batch/checkpoint, authority label, path or generation policy changes.

### Tests

`crates/bgp/src/analysis/replay/accounting_tests.rs` covers
fixed scalar work thresholds, cumulative reservations, every ASCII control escape,
UTF-8, integer widths, nested canonical output, exact output caps, one-below caps,
record application and replay, finalization, conflict quarantine, generation
failure after a valid first record, and read-only association receipts. Every
rejected mutation trial checks state/journal/cursor/receipt bytes, including the
historical candidate state in a quarantined instance. The tests retain the
existing independently specified feed/prefix commitment vectors.

`tools/tests/test_bgp_replay_accounting_vectors.py` checks the arithmetic and
encoding vectors independently with the Python standard library; it does not
execute the Rust code. Remaining open: native source verification, automatic
sink forwarding, source-specific adapters, full capability and AS4 replacement
semantics, and live, scale, fuzz, security and normative qualification.

## Captured observations

Captured observations come from the producer specified in
[BGP_PRODUCER.md](BGP_PRODUCER.md). The capability and path-attribute
occurrence coordinates it adds are validated by state admission and excluded
from state and association path identity; their evidence is retained. Imported
normalizer bytes and the import, state and replay partition, clock, checkpoint
and boundary contracts are unchanged by it.

`pcap_evidence_bgp::analysis::replay` is an opt-in, I/O-free replay seam over
caller-adapted normalized imported BGP evidence. It reuses the import context
(`import::context`), the candidate-state `Observation` and `CandidateState`
(`rib::legacy::candidate_state`) and the association `Coverage`. It does not
introduce another attribute parser, clock model, source adapter, or route selector.
The Python vectors check independent identity arithmetic; the Rust tests check
the behavior.

## Versions, ownership and declared scope

The typed page envelope is `pcap-evidence.bgp.replay-feed.v2`; replay receipts use
`pcap-evidence.bgp.replay-receipt.v2`; the association handoff receipt uses
`pcap-evidence.bgp.replay-association.v2`. The `.v1` schema identifier declares
this envelope version. Upstream source schema/version are not invented or copied
into a competing model: they remain in the existing `ImportContext`.

A replay instance owns exactly one immutable source/session/import partition.
Its declaration is the existing `ImportContext`, with `direction=None` and its
`generation` interpreted as the initial declared generation. Source ID, source
schema/optional version, immutable batch ID/hash/optional byte length, checkpoint,
session, peer/local, clock policy/ID/uncertainty and declaration provenance must
stay identical across pages. Per-record contexts retain their own generation,
direction and ordered source ranges. Record partition and full clock declaration
must match the feed. The full clock is fixed in this bounded implementation; varying a
clock or its uncertainty within a feed is rejected, not normalized away.

Another checkpoint, batch, hash, schema/version, session or declaration requires
an independent instance starting at ordinal zero. It is not a continuation or an
implicit withdrawal of another instance. Cross-checkpoint transfer, arbitrary
mid-sequence bootstrap, merging instances and persistence/loading are not
implemented. A caller can replay a retained prefix to rebuild an instance; a
plausible cursor alone cannot authorize omitted history. A partial feed starts
at its declared beginning, not at an unknown external offset.

Only normalized **contextual imported** records enter this seam. Legacy imports
with unknown batch/generation and captured records are not relabeled; they remain
usable through their existing APIs. Captured and contextual imported observations
still share the existing `pcap-evidence.bgp.route-evidence.v2` shape. Captured wire
verification, external-source verification, source adaptation, privacy/redaction,
and operational ingestion all remain caller responsibilities.

## Typed API

- `FeedRecord::from_normalized(ordinal, &Json, Coverage, &Limits)` validates and
  freezes the existing normalized envelope. It requires an immutable record ID,
  full import context, and either routes or a normalized generation boundary.
  Source identity, clocks, uncertainty, path attributes, prefix/action, issues
  and provenance are retained. Every member is held to its type in the
  route-evidence schema and the documents it nests: a member no writer
  renders, or a value outside its member's type or vocabulary, is refused
  (`bgp_state_schema`), so the replay documents carry only schema values.
  `observation()`, `coverage()`, `ordinal()` and `encode()` are read-only.
- `FeedEnvelope::new(ImportContext, Cursor, Vec<FeedRecord>, Completion, &Limits)`
  validates one contiguous page in supplied order. It does not sort timestamps
  or manufacture record identifiers, ordinals or a predecessor. Its canonical
  encoding is a publication representation, not a source-specific input format.
  Callers construct typed pages; there is no new arbitrary JSON/text parser.
- `FeedReplay::new(ImportContext, Limits)` creates an empty partial sequence and
  its initial cursor. `apply(&FeedEnvelope)` returns `ReplayOutcome` only after
  staged reduction, complete output sizing and all checks succeed. `records()`,
  `receipt()`, `cursor()`, `completion()` and `is_quarantined()` expose the state.
- `candidate_state()` returns an immutable view when the feed is not quarantined.
  That view retains the existing candidate-state semantics; it is not an RIB.
  After a changed ordered record, it returns a typed error rather than expose the
  original candidate as a selected winner. Evidence remains in the replay receipt.
- `association_receipt(&RouteContext, &Limits)` returns an immutable
  `AssociationReceipt` containing the existing `RouteBatch` and a receipt binding
  it to the replay context, full ordered witnesses, coverage and snapshot hash.
  Pass `routes()` to the existing `analysis::association::associate` with an explicit
  policy, and retain `encode()` alongside that result.

There is no implicit association namespace, flow mapping, comparable clock,
causal timing, new CLI flag, event projection, transaction or external ingestion.
The only change to an existing runtime type is `Clone` on `CandidateState` for
bounded staging. Its fields remain private; existing reduction behavior and
producer, import, association, streaming and DNP3 contracts are unchanged.

## Order, checkpoints, replay and conflict

Record ordinals are zero-based and contiguous. Record identity is the immutable
source/session/partition and record ID **at its declared ordinal**. A page may
start at any prefix already retained by the same instance and replay an exact
overlap before adding a contiguous suffix. Cursor fields must match that retained
prefix, including the feed-declaration digest. Missing, changed, skipped or
cross-partition cursors fail. Reversed/skipped ordinals fail before application.
Moving an existing record ID to another ordinal is an explicit reordered-identity
error, not a second observation with an inferred timestamp order.

Exact replay compares complete canonical record content, not a hash alone.
It returns `IdenticalReplay` and does not change the journal, counters, cursor,
receipt bytes or candidate-state bytes. This includes replay after an accepted
boundary or final marker. A previously unaccepted explicit `Final` marker is a
`Finalized` operation, not identical-envelope replay, even without new records;
it changes the replay receipt while leaving the candidate journal unchanged. JSON object-key order is canonicalized; record arrays,
source ranges, attributes and historical alternatives preserve their input order.
For one non-conflicting sequence, page segmentation and exact overlapping replay
do not change final receipt or state bytes. This is not order-independent state
reduction and does not sort observations by time.

Changed valid content, coverage or record ID at an existing ordinal is retained
as a full alternative with `Quarantined`. The whole replay partition becomes
unavailable for candidate/association access. The original journal index is only
a historical reference, not a winner. All alternatives remain visible; identical
replay of an alternative is also a no-op. A changed historical record is handled
before current-generation reduction, so it cannot revive an old route through a
reset. Quarantine cannot be cleared by repetition, a new boundary or a final marker.

A page containing both a conflicting overlap and an extension is rejected
atomically: the conflict cannot authorize the new suffix. Malformed/conflicting
boundary transitions and exhausted retention budgets also return errors without
partial publication. The rejected envelope remains caller-owned. Callers must
retain and report errors rather than continue using an old receipt as proof that
the rejected evidence was clean.

Different immutable records with differing path attributes still enter the
existing reducer as alternatives. Those are path conflicts, not ordered-record
identity conflicts. Neither imported origin, repetition, timestamp nor a numerical
path preference selects a winner. Unsupported prefixes remain retained and have
no active route effect; unknown fields are refused, not silently discarded.

## Explicit generation boundaries and completion

All initial route records must match the declaration's initial generation.
Subsequent new records must match the current generation. A boundary is produced
by the existing `import::context::normalize_boundary`: it names the current predecessor
and its checked exact successor, with no direction and a reason. The existing
reducer must also find that unambiguous predecessor in the same partition. No
missing, reversed, skipped or overflowing generation transition is guessed.
An unknown-direction observation does not create a predecessor that authorizes a
boundary. An accepted reset retires both directions under the existing rules.
Old exact replay never reapplies a retired announcement or withdrawal.

`Completion::Partial` says only that the declared sequence is not final.
`Completion::Final` seals exactly the accepted extent; a final marker cannot omit
an already retained tail. Empty partial/final pages are supported. Once final,
no new suffix is allowed, although exact replay and conflict evidence for existing
ordinals remain possible. A conflict never converts a partial feed to final.
Final means end of this declared sequence, not complete capture, all routes,
source verification, successful ingestion or endpoint state.

## Cursor and receipt identity

Let `H` be SHA-256 and `D` the byte string
`pcap-evidence/bgp/replay-prefix/v1` followed by one NUL byte. With canonical
compact JSON `J`:

- feed digest: `H(J({schema: FEED_SCHEMA, context: declaration}))`;
- prefix zero: `H(D || ASCII(lowercase_hex(feed_digest)))`;
- next prefix: `H(D || ASCII(lowercase_hex(previous_prefix)) || J(record_wrapper))`.

The wrapper contains decimal-string ordinal, coverage label and full normalized
observation. `Cursor` carries feed digest, next ordinal and prefix digest.
Published fixtures give independent expected values. Prefix commitments identify
the initially accepted sequence; they never adjudicate later conflicts. After
quarantine they cannot authorize extension, and the candidate-state digest in
receipts becomes null. The current generation is also null rather than selecting
one historical generation as current. Every original/alternative generation stays
in its normalized evidence. The complete receipt digest includes the alternatives.
Hashes identify bytes and detect substitution; they do not authenticate a source.

Every receipt preserves the declaration, current generation, next cursor,
completion, effective coverage and ordered original/alternative normalized records.
`state_observation` is a historical index into the owned reducer journal. Relevant
source/batch/checkpoint/generation/clock/provenance dimensions remain inside those
unchanged normalized records. Endpoint, RIB, best-path, reachability, attack,
causality, source-authority, source-verification and normative claims are false.

## Association coverage and receipts

The adapter conservatively meets caller-supplied coverage with feed coverage:
partial or quarantined sequences are incomplete; for final sequences any
incomplete record wins over unknown, and unknown wins over declared complete.
A final empty sequence has no route witnesses; vacuous declared-sequence coverage
does not make an association candidate. `Final` never upgrades an unknown record.
The effective coverage applies to the whole borrowed snapshot in this bounded
adapter. Per-record precision is retained in the receipt; a finer-grained
association coverage adapter is separate future work.

The existing association adapter retains inactive routes and boundary notes.
Their source evidence also consumes this adapter's retention/reference budgets.
Clock overrides are rejected, including for an empty feed. Quarantined feeds
return an error with the full replay receipt still available separately. For
non-quarantined feeds, namespace/flow context and comparison policy remain
explicit caller assertions, never equivalence inferred from similar labels.
Time labels remain signed labels, absent time remains null, and uncertainty
remains exactly as supplied. There is no time ordering, expiry or causal claim.

## Bounds and atomicity

All constructors and consumers take `pcap_evidence_core::depth::Limits`. The feed declaration
uses the existing import identity/hash/range bounds. Records/pages are validated
again under the replay instance's limits, even if constructed with larger ones.

| Limit | Replay meaning |
|---|---|
| `input_bytes` | Each normalized record, typed page and declaration; aggregate page encoding; association input receipt |
| `fields`, `depth` | Node and nesting bounds before canonical cloning; aggregate retained record validation and complete receipt tree |
| `elements` | Per-page and retained original/alternative records, ordinal extent and aggregate route records |
| `spans` | Aggregate declaration/record source references, including alternatives, and association route/boundary witnesses |
| `active` | Existing reducer partition/session bounds; one feed partition per replay instance |
| `retained_bytes` | Canonical record journal, cursor accounting, reducer logical storage and completed replay/association receipt |
| `work` | Logical validation, comparison, staged reduction and serialization passes before publication |
| `output_bytes` | Exact canonical page/record/receipt output sizes and existing state/association output bounds |

Preflight checks retained counts, nodes, references, bytes and work before
staging. The existing reducer applies only to a clone. Final serialization and
all remaining accounting finish before the clone is committed. An error leaves
the prior replay, state, cursor and receipt unchanged. No partial callback,
silent eviction, scope downgrade, guessed boundary or retry with weaker limits
is supplied. The caller must record the rejection rather than imply completeness.

Logical budgets are not allocator/RSS or CPU-time guarantees. Original inputs,
bounded staged clones, source views and encoded snapshots can coexist; callers
own aggregate budgets across independently constructed instances. `Clone` is not
an OS memory sandbox. Storage/load, arbitrary cursor resume and source-byte
verification are outside this implementation.

## Tests and open boundaries

The focused tests are `crates/product/tests/it/bgp_replay.rs` and
`crates/bgp/src/analysis/replay/accounting_tests.rs`.
`tools/tests/test_bgp_replay_vectors.py` independently checks declaration and
prefix hashes, record order, altered content and explicit-successor arithmetic;
agreement with those vectors does not prove the Rust code ran.

The replay wrapper does not supply captured direction validation, complete
capability/session adjudication, source verification or reliable production
boundary forwarding; those remain open. Live, scale, fuzz, external-corpus,
security and normative qualification need their own evidence.
