# BGP wire decoding and the captured pipeline

How captured BGP bytes become evidence: the bounded producer
(`pcap_evidence_bgp::session::decode::decode_pcap`), the atomic captured
pipeline and its multi-session manager, and the sealed source journal that
`pcap-depth analyze` publishes. Route state is in [BGP_STATE.md](BGP_STATE.md);
imported sources in [BGP_SOURCES.md](BGP_SOURCES.md).

Nothing here establishes negotiation, session establishment, source
authenticity or endpoint behavior. Every captured output keeps its endpoint,
RIB, best-path, reachability, attack, causality, source-authority, negotiation
and normative claims false.

## Producer

`decode_pcap(&EvidenceBytes, PcapMetadata, &mut SessionState, &Limits)` returns
a `pcap-evidence.bgp.route-evidence.v2` envelope for exactly one complete BGP
message.

**Metadata.** Source and record IDs, and peer/local labels when present, are
nonempty, non-whitespace, control-free UTF-8 of at most `min(1024, input_bytes)`
bytes. Direction is `None`, 0 or 1. Session is the caller's optional numeric
scope, not an endpoint identity. BGP bytes alone cannot establish the TCP
direction or the session; both are caller metadata.

**Binding.** A `SessionState` binds to `(source_id, session, capture)` when it
first retains scoped evidence; a different binding is a typed error, and a reset
does not permit rebinding. A missing direction cannot fill an OPEN slot. A
missing session cannot populate state: the output generation is null and
`producer_context.scope_bound` is false. A NOTIFICATION can close an explicitly
supplied session without a direction. Timestamps are labels; no clock, order or
accuracy is manufactured.

**Atomicity.** The producer stages the complete next state, checks the output's
structure, exact encoded size and retained-state accounting, and only then
replaces the caller's state. Any error leaves the state unchanged and returns no
output, including an OPEN that exhausts the output budget and a NOTIFICATION
whose generation would overflow.

| `Limits` field | What it bounds here |
|---|---|
| `input_bytes` | original bytes, metadata strings, intermediate encodings |
| `elements` | routes, OPEN/capability occurrences, typed path collections, issues |
| `fields`, `depth` | retained OPEN nodes, per-route replication, JSON nodes and depth |
| `spans` | packet/span references, including retained OPEN witnesses |
| `active` | retained OPEN direction slots; never evicted silently |
| `retained_bytes` | retained OPEN metadata, replicated route data, the encoded output |
| `work` | one counter for every scan, clone, parse, comparison and serialization |
| `output_bytes` | the exact encoded envelope, checked before the state commits |

The default depth budget is 32 (caller maximum 64). These are conservative
logical budgets, not RSS, CPU or throughput bounds.

**Framing.** The base message is 19 to 4096 bytes. Up to 65535 bytes is
admitted for a non-OPEN, non-KEEPALIVE message only when the *receiving* side
advertised extended messages (capability 6) in a complete, unambiguous pair of
OPENs. Attribute and capability headers never read past their enclosing block.

## OPEN advertisements, not negotiated authority

`producer_context` (`pcap-evidence.bgp.producer-context.v2`) keeps each
direction's OPEN in `open_sides`: metadata, summary, exact evidence spans and
hashes, and every parameter and capability occurrence with its code, length,
ranges, SHA-256, interpretation and repetition. `valid`/`invalid_reason`
distinguish typed valid, typed invalid and unknown occurrences. RFC 9072
extended optional parameters are decoded from the type-255 marker.

Typed capabilities: multiprotocol (1), route refresh (2), extended messages
(6), role (9), graceful restart (64), four-octet ASN (65), ADD-PATH (69),
enhanced route refresh (70) and LLGR (71). Unknown ones keep their code, range
and hash only.

- Identical duplicate capabilities stay separate evidence. Conflicting ASN, role
  or ADD-PATH advertisements select no grammar.
- A different OPEN in an already populated direction does not advance the
  generation or delete the other side: both are retained and the context becomes
  ambiguous. Only a reset or a scoped NOTIFICATION retires a generation.
  Re-presenting the exact same OPEN appends nothing.
- With one unambiguous OPEN per direction, both advertising four-octet ASN gives
  a four-byte layout; otherwise a complete bilateral pair gives two-byte.
  `capability_layout` also records bilateral multiprotocol families, directional
  ADD-PATH (sender's send mode and peer's receive mode for the same AFI/SAFI),
  per-sender extended-message eligibility and enhanced-refresh senders
  ([RFC 7313 §4](https://www.rfc-editor.org/rfc/rfc7313.html#section-4)).
- An ADD-PATH advertisement with missing, malformed or conflicting OPEN evidence
  leaves the affected NLRI opaque with range and hash.
- Without layout context the decoder keeps both valid AS_PATH interpretations;
  only a unique interpretation, or equal values from both, fills the summary.

## Path attributes and RFC 7606 dispositions

Every attribute occurrence is kept in order in `attribute_ranges`, per route and
once per UPDATE, so an UPDATE without prefixes keeps its attributes. Ranges are
relative to their own message; compose them with that message's `EvidenceBytes`
spans to find packet offsets.

- The first occurrence is the only semantic candidate. Later ordinary duplicates
  are kept with `discard_later_occurrence`; `repetition` says whether each is
  `duplicate_identical` or `conflicting`. A repeated MP_REACH or MP_UNREACH is a
  session reset.
- `update_disposition` is enforced: `treat_as_withdraw` turns every announcement
  in the UPDATE into a withdrawal; `session_reset` suppresses every route action
  and keeps the routes as opaque evidence. A malformed UPDATE with attributes but
  no reachable NLRI escalates to session reset.
- With consistent outer lengths, a short final attribute header or value overrun
  is treat-as-withdraw ([RFC 7606 §4](https://www.rfc-editor.org/rfc/rfc7606.html#section-4));
  `malformed_attribute_envelope` keeps the fragment. Wrong MP_REACH/MP_UNREACH
  flags, or an unparsed MP envelope, are session reset.
- COMMUNITIES, EXTENDED_COMMUNITIES and LARGE_COMMUNITY need nonzero, aligned
  values or are treat-as-withdraw. A malformed AS4_PATH is attribute discard.
  AS4_PATH/AS4_AGGREGATOR reconstruction follows RFC 6793 and reports its basis.
- MP route semantics need the bilateral AFI/SAFI capability; otherwise the
  occurrence stays visible and no route is emitted. A base NEXT_HOP and an
  MP_REACH next hop together leave the next-hop summary null.
- For an internal peer, an announcement without LOCAL_PREF sets
  `internal_local_pref_missing` and quarantines its route actions.

LOCAL_PREF (5), ORIGINATOR_ID (9) and CLUSTER_LIST (10) depend on the peer
relationship, which the caller supplies as `internal`, `external` or `unknown`
(default). It is never inferred from addresses, ASNs, ports or order.

| Relationship | Attribute 5/9/10 present | Route actions |
| --- | --- | --- |
| external, valid | kept, marked discarded for an external peer | continue without the attribute |
| internal, valid | kept with its typed value | continue |
| internal, malformed length | kept with validation evidence | treat-as-withdraw |
| unknown | kept, relationship unresolved | quarantined |
| unknown, none present | unknown context reported | not blocked |

A known reset stays effective whatever the relationship. Invalid flags follow the
flag error policy whatever the relationship.

**Continuity.** An accepted UPDATE with opaque route evidence (ADD-PATH
uncertainty, opaque MP layout, quarantined relationship or LOCAL_PREF evidence)
is a continuity gap: prior and later candidates in that generation become
unresolved, and no generation advances or withdrawal is invented. A conventional
empty UPDATE and a negotiated empty MP_UNREACH are End-of-RIB. A NOTIFICATION or
an UPDATE whose disposition is `session_reset` advances the generation, after
complete validation.

Path identity excludes `value_start`/`value_end` as well as the outer
coordinates, so the same path at a different packet offset is the same path.

## Captured pipeline

`pipeline::captured::CapturedSessionPipeline` joins the producer, the session
observer and the Adj-RIB-In reducer for one capture namespace, source label and
caller-assigned TCP session. In `pcap-depth` the namespace is the SHA-256 of the
whole capture, which identifies it without authenticating it.

`apply_message` checks provenance, decodes, derives session and route events and
prepares every change before publishing any. An ordinary UPDATE or KEEPALIVE
appends without copying earlier observer history; the reducer stages only the
entries it affects. Failed preparation leaves the wire generation, observer
journal and RIB journal unchanged. `ApplyReceipt` carries the evidence, its
observation digest, the session and RIB dispositions, whether a reset was
established, and the optional decoded continuity decision.

- `session_reset` advances decoder and observer by one generation and supersedes
  the predecessor generation's RIB candidates.
- `observe_gap` records a transport gap: existing and later candidates of the
  generation become unresolved; no successor generation.
- A framing issue in a known captured session records a gap scoped to that BGP
  session, linked to the capture event by its immutable event ID.
- `reset_generation` needs a distinct caller-observed transport boundary. Exact
  replay of a gap or reset is inert; a reused boundary identity with a changed
  meaning is quarantined.
- A changed immutable record identity is a conflict and permanently taints the
  pipeline; later records need a new source partition.
- Ambiguous attribute context becomes a rejected RIB record; unknown direction
  never forms an active route key.

`pipeline::manager::CapturedSessionManager` owns many sessions by caller
session ID, never evicts active state silently, isolates each pipeline and
returns lifecycle summaries.

## `pcap-depth analyze`

The streaming layer reconstructs TCP and frames BGP messages, emitting gaps and
conflicts before messages. Each direction is decoded in TCP sequence order and
completed events are merged by the latest capture record they draw on, so an
UPDATE is never applied before an earlier opposite-direction OPEN. Record IDs
come from the whole source-bound event, so equal UPDATE bytes at different
places stay distinct. Message events gain `depth_bgp_pipeline` and flow-end
events `depth_bgp_session_summary`; an unscoped message stays wire evidence.

A complete message the decoder rejects for a non-budget reason keeps its MESSAGE
record and applies one continuity gap, both immediately and on fresh replay.
Budget and preparation failures stop the run before the journal is published.

A successful run publishes a sealed, hash-chained source journal
(`bgp.journal`) with the exact message bytes, source spans, and gap, reset,
flow-end and capture-boundary records. Fresh replay rejects unsealed, truncated,
trailing, reordered or changed records and rebuilds every projection; see
[BGP_SOURCES.md](BGP_SOURCES.md#stores-and-fresh-replay). Flow-end history
reports `native_current=false`.

## Decoded continuity

`ApplyReceipt.continuity` (`DecodedContinuity`) carries the admitted decision's
scope, reason, native status, session status and `newly_applied`; route actions
are never copied into it. Fresh replay emits
`CapturedSourceEventKind::DecodedGap` or `DecodedReset` bound to the exact
observation index and SHA-256, with the journal ordinal, record hash, extent,
lifecycle and packet mappings (v2 spans). Such events use
`pcap-evidence.bgp.captured-source-event.v6`; other events use `v5`. A cached
replay keeps its original decision with `newly_applied=false`.

`VerifiedStore::captured_continuity_matches` binds the lifecycle and store
partition before the native scope match. A gap affects its session generation,
a reset its predecessor generation, an identity conflict the session across
generations, and a peer-binding quarantine one direction and generation. Valid
empty UPDATE and EOR create no decoded boundary. Every carrier copy is admitted
against the budgets before it is made.

## Tests

`crates/product/tests/it/`: `bgp_producer.rs` (with `crates/product/tests/fixtures/bgp_producer.hex`),
`bgp_wire_grammar/`, `bgp_attribute_context.rs`, `bgp_pipeline.rs`,
`bgp_manager.rs` and `pcap_depth_cli.rs`. Independent Python vectors that never
run the Rust decoder: `tools/tests/test_bgp_producer_vectors.py` and
`test_bgp_phase1_vectors.py`. Larger extended UPDATEs have framer and decoder
tests but no PCAP-level test yet.
