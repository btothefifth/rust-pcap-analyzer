# BGP route state

The offline reducers between normalized route evidence and the analysis
consumers: the candidate-state reducer, the session observer, the versioned
Adj-RIB-In, the policy evaluator, and the cross-source semantic route identity.
Evidence comes from [BGP_WIRE.md](BGP_WIRE.md) (captured) and
[BGP_SOURCES.md](BGP_SOURCES.md) (imported); the persisted consumers are in
[BGP_ANALYSIS.md](BGP_ANALYSIS.md).

None of these is an endpoint RIB, a best-path decision a router made, or a
speaker FSM. Source labels and hashes identify evidence; they do not
authenticate it.

## Candidate state

`rib::candidate_state::CandidateState` consumes the
`pcap-evidence.bgp.route-evidence.v2` value from `session::decode::decode_pcap`
or `import::context::normalize_imported` and publishes
`pcap-evidence.bgp.candidate-state.v2`, whose endpoint, RIB, best-path,
causality, source-authority and normative flags are false. It reduces MRT and
BMP replay, `FeedReplay` and association batches.

**Admission.** `Observation::from_normalized(&Json, Option<ImportScope>, &Limits)`
holds every member to [the route-evidence schema](../schemas/bgp.route-evidence.v2.schema.json)
and the documents it nests, and refuses anything else (`bgp_state_schema`);
`normalized()` is the document rebuilt from the checked values. It checks prefix
identity, span coverage and range bounds, and a supplied semantic identity
against the route key, the normalized attributes and its fingerprint. It does
**not** re-read packet bytes: callers supply source-verified producer output.
AS4_PATH (17) and AS4_AGGREGATOR (18) stay opaque to the identity sidecar, so a
route carrying them has ambiguous attributes.

**Scope.** `ImportScope { generation, direction }` asserts scope for an imported
observation; without it imported generation and direction stay unknown, and a
missing session is never synthesized. Supplying one for a captured record is an
error. `Observation::reset(Source, reason, evidence, &Limits)` is an explicit
caller boundary, labeled as not a wire NOTIFICATION: it needs a session, the
next generation, no direction and a reason, and resets only that source and
session.

**Application.** `CandidateState::new(Limits)`, `apply` and `apply_batch` own one
bounded journal; any error leaves the previous snapshot unchanged. Batches of
one kind (all contextual or all context-free) are validated and reduced once;
mixed batches use the sequential validator on a staged copy. `observations()`,
`outcomes()`, `sessions()`, `routes()` and `encode()` are read-only views;
`retained_bytes()` and `last_work()` are logical accounting, not RSS or CPU.

To feed captured decoding without committing decoder state early, stage the
decoder and commit it only after admission:

```rust
use pcap_evidence_bgp::rib::candidate_state::{ApplyOutcome, CandidateState, Observation};
use pcap_evidence_bgp::session::{decode::decode_pcap, layout::SessionState};
use pcap_evidence_bgp::wire::PcapMetadata;
use pcap_evidence_core::{depth::Limits, provenance::EvidenceBytes, Result};

fn apply_captured(
    bytes: &EvidenceBytes,
    metadata: PcapMetadata,
    decoder: &mut SessionState,
    candidates: &mut CandidateState,
    limits: &Limits,
) -> Result<ApplyOutcome> {
    let mut next_decoder = decoder.clone();
    let normalized = decode_pcap(bytes, metadata, &mut next_decoder, limits)?;
    let observation = Observation::from_normalized(&normalized, None, limits)?;
    let result = candidates.apply(observation)?;
    *decoder = next_decoder;
    Ok(result)
}
```

Use one `SessionState` per source and session. On a gap, window boundary, reset,
budget cut or source change, stop or establish a new scope before later records:
a generation number alone cannot reveal an omitted reset.

### Reduction rules

- The namespace is `(source kind, source ID, session)`; captured and imported,
  and distinct source IDs, never merge. A route key adds generation, direction,
  AFI, SAFI and the canonical prefix. IPv4/IPv6 unicast and multicast are
  supported; other families are kept with `unsupported_prefix_semantics` and
  cannot announce or withdraw. Host bits and invalid lengths are refused. A
  present ADD-PATH identifier is part of the key.
- Observations apply in **caller order**. A higher generation retires both
  directions of the previous one; a lower one is `late_generation`. Generations
  never wrap. A NOTIFICATION closes its generation in both directions without
  inventing a successor; later records in it are `closed_generation`. A reset
  must advance.
- An announcement adds a candidate. The same attributes from another record add
  a witness (`repeated_announcement`), not a vote; different attributes stay
  ordered alternatives (`conflicting_attributes`). Paths compare as canonical
  normalized objects; attribute offsets are not identity.
- A withdrawal removes only its exact key (`withdrawal_of_absent_candidate`
  otherwise). Both actions for one prefix in one record give
  `ambiguous_actions_in_record`. Duplicate attribute type codes mark the path
  ambiguous.

**Replay and conflicts.** Replay identity is source kind, source ID, session
and record ID, plus the exact packet locator for captured records (the depth
sink's record ID is a content hash, so equal messages in different packets are
different records). An identical observation returns `identical_replay` and
changes nothing. One record identity with different content keeps every
alternative and quarantines that source and session across its whole history
(`record_identity_conflict`); a new generation label does not clear it.

**Contextual imports.** Contextual namespaces add source schema, immutable
batch, checkpoint and peer/local identity, and need explicit successor
boundaries after the first generation; see
[BGP_SOURCES.md](BGP_SOURCES.md#normalized-import).

| `Limits` field | What it bounds here |
|---|---|
| `input_bytes` | one serialized envelope, reset evidence |
| `fields`, `depth` | JSON nodes, width and nesting per observation |
| `elements` | retained observations and route records, inactive ones included |
| `spans` | retained captured span and packet references |
| `active` | retained source/session generation markers; never evicted |
| `retained_bytes` | journal bytes plus the serialized snapshot |
| `work` | per call; a batch is charged as a whole |
| `output_bytes` | the exact encoded snapshot, checked before commit |

Exceeding a limit is an error that leaves the state unchanged, never partial
success or hidden eviction.

## Session observer

`SessionObserver` is bound to one immutable `SourcePartition` and session. Both
directions keep their OPEN alternatives and KEEPALIVE, UPDATE, NOTIFICATION,
ROUTE-REFRESH, EOR, graceful and LLGR stale witnesses. A bilateral capability
context exists only when each direction has exactly one unambiguous OPEN, and it
is a code-level intersection that cannot authorize AFI/SAFI, ADD-PATH or restart
grammar. `SourcePartition::from_import_context` derives the partition from the
validated batch and checkpoint; captured partitions are caller-supplied.

Only an explicit advancing reset starts a generation; a plain NOTIFICATION
closes one. The captured pipeline submits `ProtocolReset` only after the decoder
advanced exactly one generation. A gap records lost continuity that later
messages cannot repair. EOR clears that direction and family's stale marker. No
timer runs. Identical replay is inert; a changed record payload permanently
quarantines the partition and session.

## Adj-RIB-In

`rib::adj_rib_in::AdjRibIn` takes all route actions of one source record as one
atomic `Update` event. Candidates are keyed by source partition, session,
generation, direction, peer binding, AFI/SAFI, path-ID state and canonical
prefix. Per-key versions keep duplicate witnesses, replacements, withdrawals,
reannouncements, stale marks, EOR and superseded generations.

- Unknown direction has no route key; an unknown path ID or unsupported family
  is unresolved.
- EOR marks unrefreshed stale candidates `StaleAtEor`; only a fresh announcement
  reactivates one. A gap makes the generation unresolved.
- A changed record identity quarantines every generation of its session. A
  changed or missing peer binding makes the scope unresolved rather than opening
  a second key.
- Old events after a reset are inert history; a rejected record is listed
  separately and cannot erase a candidate.

`AdjRibIn` and `CandidateState` deliberately differ: the candidate state never
picks a winner by input order, keeps control messages as metadata and closes a
generation on NOTIFICATION. There is no conversion between them.

**Bounds.** `apply` stages only the entries an event can change, then admits the
event, versions, active entries, logical retention, output proxy and cumulative
work before publishing. Wide controls (gap, stale/EOR, peer mismatch, conflict)
may scan the entry map but never clone unrelated history. Retention uses typed
logical units: owned text `32 + 6 × UTF-8 bytes`, object or map node 256, child
sequence 64, sequence slot 32, scalar identity 8. `accounted_work()` is
cumulative admitted work. A prepared plan is bound to its reducer and revision,
and commit cannot fail except on allocator exhaustion. A repeatedly updated key
still copies its growing history; that cost is charged.

Inside the captured pipeline and the MRT and BMP archives, the reducer is built
with `for_embedded_projection`, which validates the caller's limits and then
sets the internal logical output limit to the caller's `retained_bytes`; the
archive or pipeline enforces the caller's real output limit on the bytes it
writes.

**Version origins.** `apply_with_origin` takes the digest of a checked
observation and stamps each appended or coalesced announcement with a
`NativeVersionOccurrence` (event index, observation SHA-256, route ordinal).
Plain `apply` leaves them empty; nothing recovers them later from labels or
attributes. Replaying an event with a new checked digest attaches the proof to
the original versions; the same event and digest is inert. Occurrences, bindings
and proof inventories are charged and count toward `elements`.

**Continuity effects.** `PreparedRibEvent::continuity_effect()` reports a newly
staged transition without copying history, and `continuity_affects_scope`
matches it:

| Transition | Affected scope |
| --- | --- |
| gap | source partition, session and generation |
| record-identity collision | source partition and session, every generation |
| peer-binding mismatch | source partition, session, generation and direction |
| reset | the predecessor generation |

Replays, historical input, already-tainted no-ops and ordinary updates produce
no effect.

## Policy

`analysis::policy::evaluate` needs a provenance-labeled configuration and a
comparison context, and compares active candidates of one partition, direction,
prefix and family; stale, rejected and unresolved ones are listed as excluded.
The ordered trace covers local preference, local origination, AS-path length,
origin, MED, eBGP/iBGP, IGP metric, age, router ID and neighbor address.

- Missing local preference uses only a configured fallback. MED compares only in
  the configured scope; a known absent MED is zero, unavailable MED is unknown;
  in `SameNeighborAs` mode different neighbor ASes skip MED.
- Age compares only when configured, with one clock ID.
- A missing input that the comparison reaches, incomparable families, ambiguous
  scope, a tie after the last step, or no configuration gives `unresolved`.
- Candidate IDs order the trace but never break a tie; every pair is compared in
  ID order, so input order cannot change the winner.

## Semantic route identity

`pcap-evidence.bgp.semantic-route-identity.v2` says when a captured UPDATE and
an imported route carry equal supported route semantics. A match links evidence;
it never merges partitions, deduplicates events, or implies contemporaneity,
acceptance or reachability.

| Field | Rule |
| --- | --- |
| `completeness` | `complete`, `incomplete` or `unresolved`; a successful parse alone is never `complete` |
| `fingerprint_sha256` | only when complete: SHA-256 of the schema string, a zero octet, the 8-octet big-endian payload length and the canonical payload |
| `canonical_payload` | null unless complete; `route_key` plus the eleven attributes `origin`, `as_path`, `next_hop`, `med`, `local_preference`, `aggregator`, `atomic_aggregate`, `communities`, `large_communities`, `originator_id`, `cluster_list` |
| `opaque_occurrence_fingerprints` | hashes of unsupported or unresolved occurrences, outside the fingerprint |
| `incompleteness_reasons` | sorted cause codes |

The consumer accepts only v2; a v1 identity is refused
(`bgp_state_semantic_identity`).

- Excluded from identity: offsets, packet ordinals, record indexes, timestamps,
  source IDs, checkpoints, source kind, attribute order, length encoding and the
  ADD-PATH identifier (which stays a source-scoped state key).
- Only announcements get a fingerprint. Unknown, unsupported, malformed,
  Partial, duplicate-MP or unresolved-context semantics never do.
- COMMUNITIES (RFC 1997) and LARGE_COMMUNITY (RFC 8092) are sets, as are members
  of AS_SET and AS_CONFED_SET; every other order is kept. A later RFC 7606
  duplicate does not change the identity.
- LOCAL_PREF, ORIGINATOR_ID and CLUSTER_LIST need a resolved peer relationship
  or a valid external-peer discard. Extended communities (16), AIGP (26) and
  OTC (35) are retained but incomplete. Only IPv4/IPv6 unicast (SAFI 1) NLRI is
  in the profile.
- RFC 6793: on NEW/NEW the transition attributes are discarded; on OLD/NEW the
  AS4_PATH suffix is merged after the leading AS_PATH and confederation
  segments, a longer AS4_PATH is ignored, and an AS_TRANS (23456) AGGREGATOR
  selects AS4_AGGREGATOR.

Capture, TABLE_DUMP_V2 and BGP4MP emit the same identity for the supported
subset. Unsupported RIB entries become `opaque_only` evidence and no candidate.
BGP4MP carries `pcap-evidence.bgp.imported-attribute-occurrences.v2`:
message-relative occurrences with raw `value_hex`, plus `message_prefix_hex` and
`message_suffix_hex`, which must rebuild the exact message digest, so dropping
an occurrence cannot promote a message to complete. The consumer re-decodes
these projections and recomputes AS4 values; it does not infer negotiated
grammar from byte shape. The generic `ImportedRouteObservation` adapter emits no
identity, because it keeps no complete occurrence inventory.

| Comparison | Result |
| --- | --- |
| same route, different offsets, sources, times or provenance | same fingerprint |
| different legal attribute order or length encoding | same fingerprint |
| any route key or supported value changes | different fingerprint |
| different ADD-PATH identifier only | same fingerprint, separate state keys |
| communities reordered or repeated | same fingerprint |
| unknown attribute, Partial bit, unresolved context, non-announcement | no fingerprint |

## Tests

`crates/product/tests/it/`: `bgp_state.rs` (with `crates/product/tests/fixtures/bgp_state.hex`, whose
arithmetic `tools/tests/test_bgp_state_vectors.py` checks independently),
`bgp_session_rib_policy.rs`, `bgp_pipeline.rs`, `bgp_semantic_parity.rs` and
`bgp_profile_properties.rs`.
