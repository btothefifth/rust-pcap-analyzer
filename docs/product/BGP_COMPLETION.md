# BGP completion contract

This is the offline BGP product contract: what the declared profile covers, how
the work divides, and what remains open. The [support matrix](#support-matrix)
lists each profile area with its owning code and tests. The local gates
(`python3 scripts/check.py full`) are the acceptance signal; [STATUS](../STATUS.md)
records what has been checked.

The contracts for each layer are:

- [BGP_WIRE](BGP_WIRE.md): the captured producer, OPEN and attribute grammar,
  RFC 7606 dispositions, the captured pipeline and decoded continuity.
- [BGP_STATE](BGP_STATE.md): candidate state, the session observer, the
  Adj-RIB-In reducer, best-path policy and semantic route identity.
- [BGP_SOURCES](BGP_SOURCES.md): normalized import, the MRT and BMP adapters,
  sealed stores, fresh replay, ordered feed replay and the MRT record stream.
- [BGP_ANALYSIS](BGP_ANALYSIS.md): query, policy, changes, expectations and
  association over sealed stores, and the association API.

## Completion definition

The target is a full declared offline profile, not a claim to understand every
past, experimental, vendor-private or future extension. Completion requires:

1. Core BGP-4 messages are framed and decoded from segmented or coalesced TCP
   evidence without reading past message or stream boundaries.
2. The declared extensions decode with capability-dependent grammar, exact
   provenance, deterministic output, bounded resources and explicit malformed
   dispositions.
3. Unknown or out-of-profile messages, capabilities, attributes, families and
   substructures stay source-bound opaque evidence, never discarded or guessed.
4. Sessions keep both directions, decide negotiated context only from bilateral
   evidence, and keep ambiguity for partial or one-sided captures.
5. Candidate state, Adj-RIB-In, best-path policy and endpoint truth are
   distinct types. A policy result is an explained candidate, never proof that
   a router installed a route.
6. Captured and imported evidence normalize to one route model while keeping
   source kind, partition, clock, checkpoint and trust boundaries.
7. The CLI can emit, persist, replay, query and associate the evidence, and
   every budget cut, gap, reset, conflict, quarantine, unsupported value and
   incomplete coverage stays visible.
8. Each claimed qualification (normative, fuzz, real corpus, scale,
   independent oracle) has its own evidence.

**Outside the profile:** reachability, causality, attack attribution, source
authenticity, router configuration and route installation; GR/LLGR expiry from
the host clock; BGPsec validation, decryption, active peering, injection and
live route control. No external analyzer, collector, hash or successful parse
is truth by itself. Schemas change only by explicit versioning.

## Declared semantic profile

Primary authority is the RFC text and current IANA registries.

| Surface | Required semantic coverage |
| --- | --- |
| Core | BGP-4 header, OPEN with RFC 6286 four-octet unsigned nonzero Identifier semantics, UPDATE, NOTIFICATION, KEEPALIVE, ROUTE-REFRESH, source-scoped finite-state observations, RFC 7606-style UPDATE error dispositions |
| Capabilities | multiprotocol, route refresh, enhanced route refresh, four-octet ASN, graceful restart, long-lived graceful restart, ADD-PATH, extended messages, extended OPEN optional parameters, role; unknown capabilities retained |
| NLRI | IPv4 and IPv6 unicast/multicast, capability-dependent ADD-PATH path identifiers, MP_REACH/MP_UNREACH next-hop and end-of-RIB evidence; unsupported AFI/SAFI payload retained without guessed prefix semantics |
| Core attributes | ORIGIN, AS_PATH, NEXT_HOP, MED, LOCAL_PREF, ATOMIC_AGGREGATE, AGGREGATOR, COMMUNITIES |
| Common extensions | ORIGINATOR_ID, CLUSTER_LIST, MP_REACH_NLRI, MP_UNREACH_NLRI, EXTENDED_COMMUNITIES, AS4_PATH, AS4_AGGREGATOR, AIGP, LARGE_COMMUNITY, OTC |
| AS semantics | two/four-octet layouts, AS_TRANS, AS4 reconstruction, confederation segment syntax, AS0 disposition, duplicate/conflicting alternatives |
| Refresh/restart | normal/enhanced route refresh markers, graceful-restart families/flags/timers, LLGR tuples, stale/EOR evidence without invented wall-clock expiry |
| Route state | per source/session/generation/direction/peer/AFI/SAFI/path-id Adj-RIB-In candidates, withdrawals, replacements, EOR/reset/stale transitions |
| Policy | deterministic, configurable best-path candidate evaluation with a complete ordered decision trace and unresolved result when required inputs are absent/ambiguous |
| External input | bounded MRT TABLE_DUMP_V2/BGP4MP and BMP v1 adapters; source record identity, peer context, clocks, checkpoint, source bytes/hash, and unsupported or malformed records remain explicit. BMP Route Monitoring is a reported, state-compressed view, not a verbatim endpoint UPDATE history. |

Supporting another family or attribute means its own semantic contract and
independent fixtures; registering a numeric code is not semantic support.

## Architecture

```text
TCP evidence / external record bytes
        |
        v
bounded message or adapter framing
        |
        v
wire occurrence evidence  -----> opaque unsupported occurrences
        |
        v
bilateral session observer -----> ambiguity / gap / reset evidence
        |
        v
normalized route events
        |
        +----> ordered replay and immutable receipts
        |
        v
Adj-RIB-In candidate reducer
        |
        v
optional policy evaluator -> Loc-RIB candidate + decision trace
        |
        +----> query/export/association
```

Wire parsing owns byte syntax; the session observer owns capability and
generation context; the RIB reducer owns replacement and withdrawal; policy owns
ranking; adapters own their container and source identity. No layer promotes a
weaker layer's label into endpoint authority.

Raw bytes stay in the adapters and sealed stores: the
[captured journal](../../crates/bgp/src/store/captured.rs), the
[MRT adapter](../../crates/bgp/src/import/mrt/mod.rs) and
[store](../../crates/bgp/src/store/mrt_blob/mod.rs), and the
[BMP adapter](../../crates/bgp/src/import/bmp/mod.rs) and
[store](../../crates/bgp/src/store/bmp_blob/mod.rs). Interpretation belongs to
the [wire decoder](../../crates/bgp/src/wire/mod.rs), the
[captured pipeline](../../crates/bgp/src/pipeline/mod.rs), the
[session observer](../../crates/bgp/src/session/mod.rs) and the
[route reducers](../../crates/bgp/src/rib/mod.rs). [Replay](../../crates/bgp/src/analysis/replay.rs),
the [persisted consumers](../../crates/bgp/src/persisted/mod.rs),
[policy](../../crates/bgp/src/analysis/policy.rs) and
[association](../../crates/bgp/src/analysis/association.rs) derive views from
admitted evidence. [`bgp_compare.py`](../../tools/research/bgp_compare.py) and
[`bundle.py`](../../tools/research/bundle.py) are research comparison tools,
not oracles.

## Support matrix

One row per declared profile area. `partial` means the listed code and tests
cover a bounded subset locally and the rest is open. No row is `qualified`,
which would need normative, fuzz, corpus and scale evidence the profile does
not yet have. The docs gate checks that every linked file exists.

| ID | Area | Feature | State | Code | Tests | Remaining |
| --- | --- | --- | --- | --- | --- | --- |
| BGP-S001 | core | bounded core message framing and OPEN UPDATE NOTIFICATION KEEPALIVE ROUTE-REFRESH occurrences, including RFC 6286 nonzero BGP Identifier value handling | partial | [`bgp/src/wire/producer.rs`](../../crates/bgp/src/wire/producer.rs)<br>[`bgp/src/wire/mod.rs`](../../crates/bgp/src/wire/mod.rs)<br>[`bgp/src/session/decode.rs`](../../crates/bgp/src/session/decode.rs)<br>[`protocols/src/it.rs`](../../crates/protocols/src/it.rs) | [`product/tests/it/bgp_producer.rs`](../../crates/product/tests/it/bgp_producer.rs)<br>[`tools/tests/test_bgp_producer_vectors.py`](../../tools/tests/test_bgp_producer_vectors.py)<br>[`product/tests/it/bgp_wire_grammar/message_framing.rs`](../../crates/product/tests/it/bgp_wire_grammar/message_framing.rs)<br>[`product/tests/it/bgp_wire_grammar/open_capabilities.rs`](../../crates/product/tests/it/bgp_wire_grammar/open_capabilities.rs) | Complete malformed-message disposition and declared-profile qualification. See https://www.rfc-editor.org/rfc/rfc6286.html#section-2. |
| BGP-S002 | capabilities | source-bound typed declared OPEN capability occurrences, bilateral MP and ADD-PATH grammar, and receiver-directional extended-message authority | partial | [`bgp/src/wire/producer.rs`](../../crates/bgp/src/wire/producer.rs)<br>[`bgp/src/session/layout.rs`](../../crates/bgp/src/session/layout.rs) | [`product/tests/it/bgp_producer.rs`](../../crates/product/tests/it/bgp_producer.rs)<br>[`product/tests/it/bgp_wire_grammar/open_capabilities.rs`](../../crates/product/tests/it/bgp_wire_grammar/open_capabilities.rs)<br>[`product/tests/it/bgp_wire_grammar/message_framing.rs`](../../crates/product/tests/it/bgp_wire_grammar/message_framing.rs)<br>[`tools/tests/test_bgp_phase1_vectors.py`](../../tools/tests/test_bgp_phase1_vectors.py) | Capability context is offline evidence, not endpoint negotiation. Complete declared capability grammar and independent profile qualification remain open. |
| BGP-S003 | nlri | IPv4 and selected MP prefix evidence with bilateral family capability, directional ADD-PATH layout, and path-ID-preserving candidate keys | partial | [`bgp/src/wire/mod.rs`](../../crates/bgp/src/wire/mod.rs) | [`product/tests/it/bgp_producer.rs`](../../crates/product/tests/it/bgp_producer.rs)<br>[`product/tests/it/bgp_wire_grammar/multiprotocol.rs`](../../crates/product/tests/it/bgp_wire_grammar/multiprotocol.rs)<br>[`product/tests/it/bgp_wire_grammar/open_capabilities.rs`](../../crates/product/tests/it/bgp_wire_grammar/open_capabilities.rs)<br>[`product/tests/it/bgp_state.rs`](../../crates/product/tests/it/bgp_state.rs) | specialized AFI/SAFI payloads, real-PCAP ADD-PATH/MP qualification, and endpoint route state remain opaque or unqualified |
| BGP-S004 | core_attributes | typed core attribute occurrences with flag, length, multiplicity, mandatory and enforced RFC 7606 offline route dispositions | partial | [`bgp/src/wire/mod.rs`](../../crates/bgp/src/wire/mod.rs) | [`product/tests/it/bgp_producer.rs`](../../crates/product/tests/it/bgp_producer.rs)<br>[`product/tests/it/bgp_wire_grammar/path_attributes.rs`](../../crates/product/tests/it/bgp_wire_grammar/path_attributes.rs) | full malformed-header recovery, real-PCAP disposition qualification, and actual endpoint action remain unqualified; protocol-reset disposition is wired only in the opt-in captured pipeline |
| BGP-S005 | common_extensions | route-reflector multiprotocol AS4 extended-community AIGP large-community and OTC occurrence decoding | partial | [`bgp/src/wire/mod.rs`](../../crates/bgp/src/wire/mod.rs) | [`product/tests/it/bgp_producer.rs`](../../crates/product/tests/it/bgp_producer.rs)<br>[`product/tests/it/bgp_wire_grammar/path_attributes.rs`](../../crates/product/tests/it/bgp_wire_grammar/path_attributes.rs)<br>[`product/tests/it/bgp_wire_grammar/multiprotocol.rs`](../../crates/product/tests/it/bgp_wire_grammar/multiprotocol.rs)<br>[`product/tests/it/bgp_wire_grammar/as4_reconstruction.rs`](../../crates/product/tests/it/bgp_wire_grammar/as4_reconstruction.rs) | specialized policy semantics, broad extension fixtures and qualification |
| BGP-S006 | as_semantics | two and four-octet AS_PATH with confederation syntax and source-bound AS4 transition reconstruction | partial | [`bgp/src/wire/mod.rs`](../../crates/bgp/src/wire/mod.rs)<br>[`bgp/src/wire/producer.rs`](../../crates/bgp/src/wire/producer.rs) | [`product/tests/it/bgp_producer.rs`](../../crates/product/tests/it/bgp_producer.rs)<br>[`product/tests/it/bgp_wire_grammar/as4_reconstruction.rs`](../../crates/product/tests/it/bgp_wire_grammar/as4_reconstruction.rs)<br>[`tools/tests/test_bgp_phase1_vectors.py`](../../tools/tests/test_bgp_phase1_vectors.py) | route-selection and endpoint use of reconstructed candidate are unqualified |
| BGP-S007 | refresh_restart | ROUTE-REFRESH occurrences, typed refresh and restart advertisements, and opt-in session EOR graceful and LLGR markers | partial | [`bgp/src/wire/producer.rs`](../../crates/bgp/src/wire/producer.rs)<br>[`bgp/src/rib/candidate_state.rs`](../../crates/bgp/src/rib/candidate_state.rs)<br>[`bgp/src/session/observer.rs`](../../crates/bgp/src/session/observer.rs)<br>[`bgp/src/pipeline/captured.rs`](../../crates/bgp/src/pipeline/captured.rs) | [`product/tests/it/bgp_producer.rs`](../../crates/product/tests/it/bgp_producer.rs)<br>[`product/tests/it/bgp_wire_grammar/open_capabilities.rs`](../../crates/product/tests/it/bgp_wire_grammar/open_capabilities.rs)<br>[`product/tests/it/bgp_state.rs`](../../crates/product/tests/it/bgp_state.rs)<br>[`product/tests/it/bgp_session_rib_policy.rs`](../../crates/product/tests/it/bgp_session_rib_policy.rs)<br>[`product/tests/it/bgp_pipeline.rs`](../../crates/product/tests/it/bgp_pipeline.rs) | Caller-clocked GR/LLGR timer assessment is design pending; no host wall-clock expiry is inferred. Complete enhanced refresh semantics and independent profile qualification remain open. |
| BGP-S008 | route_state | path-ID-aware capture reduction, source-ordered imported BGP4MP Adj-RIB-In, and peer/policy-stream-scoped BMP reported RIB candidates, with atomic records, EOR, generation boundaries, quarantine, and immutable source partitions | partial | [`bgp/src/rib/candidate_state.rs`](../../crates/bgp/src/rib/candidate_state.rs)<br>[`bgp/src/analysis/replay.rs`](../../crates/bgp/src/analysis/replay.rs)<br>[`bgp/src/session/observer.rs`](../../crates/bgp/src/session/observer.rs)<br>[`bgp/src/rib/adj_rib_in.rs`](../../crates/bgp/src/rib/adj_rib_in.rs)<br>[`bgp/src/pipeline/captured.rs`](../../crates/bgp/src/pipeline/captured.rs)<br>[`bgp/src/pipeline/manager.rs`](../../crates/bgp/src/pipeline/manager.rs)<br>[`bgp/src/store/rib_support.rs`](../../crates/bgp/src/store/rib_support.rs)<br>[`bgp/src/store/bmp_blob/mod.rs`](../../crates/bgp/src/store/bmp_blob/mod.rs)<br>[`bgp/src/persisted/mod.rs`](../../crates/bgp/src/persisted/mod.rs)<br>[`product/src/deep/sink.rs`](../../crates/product/src/deep/sink.rs) | [`product/tests/it/bgp_state.rs`](../../crates/product/tests/it/bgp_state.rs)<br>[`product/tests/it/bgp_replay.rs`](../../crates/product/tests/it/bgp_replay.rs)<br>[`product/tests/it/bgp_session_rib_policy.rs`](../../crates/product/tests/it/bgp_session_rib_policy.rs)<br>[`product/tests/it/bgp_pipeline.rs`](../../crates/product/tests/it/bgp_pipeline.rs)<br>[`product/tests/it/bgp_manager.rs`](../../crates/product/tests/it/bgp_manager.rs)<br>[`product/tests/it/pcap_depth_cli.rs`](../../crates/product/tests/it/pcap_depth_cli.rs)<br>[`product/tests/it/bgp_mrt_bgp4mp_replay.rs`](../../crates/product/tests/it/bgp_mrt_bgp4mp_replay.rs)<br>[`product/tests/it/bgp_bmp.rs`](../../crates/product/tests/it/bgp_bmp.rs)<br>[`product/tests/it/bgp_persisted_cli.rs`](../../crates/product/tests/it/bgp_persisted_cli.rs)<br>[`product/tests/it/bgp_persisted_evidence.rs`](../../crates/product/tests/it/bgp_persisted_evidence.rs)<br>[`tools/tests/test_bgp_persisted_evidence_schema_vectors.py`](../../tools/tests/test_bgp_persisted_evidence_schema_vectors.py) | Richer source-scoped finite-state observation remains open; router FSM state is outside the profile. Generation boundaries keep history and never fabricate withdrawals. Normative coverage, real-corpus parity and qualification remain open. |
| BGP-S009 | policy | deterministic explainable best-path candidate policy, strict persisted profile and exact filters, source-scoped decisions, and explicit absent-versus-unknown inputs | partial | [`bgp/src/analysis/policy.rs`](../../crates/bgp/src/analysis/policy.rs)<br>[`bgp/src/persisted/mod.rs`](../../crates/bgp/src/persisted/mod.rs)<br>[`bgp/src/persisted/query.rs`](../../crates/bgp/src/persisted/query.rs)<br>[`bgp/src/persisted/analysis.rs`](../../crates/bgp/src/persisted/analysis.rs)<br>[`bgp/src/cli/selectors.rs`](../../crates/bgp/src/cli/selectors.rs) | [`product/tests/it/bgp_session_rib_policy.rs`](../../crates/product/tests/it/bgp_session_rib_policy.rs)<br>[`product/tests/it/bgp_persisted_cli.rs`](../../crates/product/tests/it/bgp_persisted_cli.rs)<br>[`product/tests/it/bgp_persisted_selectors.rs`](../../crates/product/tests/it/bgp_persisted_selectors.rs)<br>[`product/tests/it/bgp_persisted_analysis.rs`](../../crates/product/tests/it/bgp_persisted_analysis.rs)<br>[`product/tests/it/bgp_imported_analysis/change_classification.rs`](../../crates/product/tests/it/bgp_imported_analysis/change_classification.rs)<br>[`product/tests/it/bgp_imported_analysis/continuity_boundaries.rs`](../../crates/product/tests/it/bgp_imported_analysis/continuity_boundaries.rs) | Selector-field coverage is not source coverage; missing time, boundaries or fields stay unknown rather than proving absence. Independent policy and normative qualification remain open. |
| BGP-S010 | external_input | source-partitioned normalized import with bounded MRT TABLE_DUMP_V2/BGP4MP and BMP v1 adapters, sealed source stores, and fresh replay | partial | [`bgp/src/model/source.rs`](../../crates/bgp/src/model/source.rs)<br>[`bgp/src/import/context.rs`](../../crates/bgp/src/import/context.rs)<br>[`bgp/src/analysis/replay.rs`](../../crates/bgp/src/analysis/replay.rs)<br>[`bgp/src/import/mrt/container.rs`](../../crates/bgp/src/import/mrt/container.rs)<br>[`bgp/src/store/mrt_blob/mod.rs`](../../crates/bgp/src/store/mrt_blob/mod.rs)<br>[`bgp/src/import/bmp/container.rs`](../../crates/bgp/src/import/bmp/container.rs)<br>[`bgp/src/import/bmp/replay.rs`](../../crates/bgp/src/import/bmp/replay.rs)<br>[`bgp/src/store/bmp_blob/mod.rs`](../../crates/bgp/src/store/bmp_blob/mod.rs) | [`product/tests/it/bgp_import.rs`](../../crates/product/tests/it/bgp_import.rs)<br>[`product/tests/it/bgp_replay.rs`](../../crates/product/tests/it/bgp_replay.rs)<br>[`product/tests/it/bgp_mrt.rs`](../../crates/product/tests/it/bgp_mrt.rs)<br>[`tools/tests/test_bgp_mrt_vectors.py`](../../tools/tests/test_bgp_mrt_vectors.py)<br>[`product/tests/it/bgp_mrt_bgp4mp_replay.rs`](../../crates/product/tests/it/bgp_mrt_bgp4mp_replay.rs)<br>[`product/tests/it/bgp_bmp.rs`](../../crates/product/tests/it/bgp_bmp.rs)<br>[`tools/tests/test_bgp_bmp_vectors.py`](../../tools/tests/test_bgp_bmp_vectors.py)<br>[`product/tests/it/pcap_depth_cli.rs`](../../crates/product/tests/it/pcap_depth_cli.rs) | Broader cross-source fixtures, sustained fuzzing, lawful real-corpus parity, scale/RSS and normative qualification remain open. Collector labels and hashes do not authenticate a source. |
| BGP-S011 | product_integration | captured, MRT and BMP evidence through bounded fresh-process replay and ordinary state/query/export/policy/association CLI consumers, with source-specific candidate reducers | partial | [`product/src/bin/pcap-depth.rs`](../../crates/product/src/bin/pcap-depth.rs)<br>[`bgp/src/cli/stored.rs`](../../crates/bgp/src/cli/stored.rs)<br>[`bgp/src/cli/replay.rs`](../../crates/bgp/src/cli/replay.rs)<br>[`product/src/deep/sink.rs`](../../crates/product/src/deep/sink.rs)<br>[`bgp/src/pipeline/captured.rs`](../../crates/bgp/src/pipeline/captured.rs)<br>[`bgp/src/pipeline/manager.rs`](../../crates/bgp/src/pipeline/manager.rs)<br>[`bgp/src/store/captured.rs`](../../crates/bgp/src/store/captured.rs)<br>[`bgp/src/store/mrt_blob/mod.rs`](../../crates/bgp/src/store/mrt_blob/mod.rs)<br>[`bgp/src/store/bmp_blob/mod.rs`](../../crates/bgp/src/store/bmp_blob/mod.rs)<br>[`bgp/src/persisted/mod.rs`](../../crates/bgp/src/persisted/mod.rs)<br>[`bgp/src/persisted/query.rs`](../../crates/bgp/src/persisted/query.rs)<br>[`bgp/src/persisted/analysis.rs`](../../crates/bgp/src/persisted/analysis.rs)<br>[`bgp/src/analysis/association.rs`](../../crates/bgp/src/analysis/association.rs)<br>[`bgp/src/cli/selectors.rs`](../../crates/bgp/src/cli/selectors.rs) | [`product/tests/it/pcap_depth_cli.rs`](../../crates/product/tests/it/pcap_depth_cli.rs)<br>[`product/tests/it/bgp_pipeline.rs`](../../crates/product/tests/it/bgp_pipeline.rs)<br>[`product/tests/it/bgp_manager.rs`](../../crates/product/tests/it/bgp_manager.rs)<br>[`product/tests/it/bgp_mrt_bgp4mp_replay.rs`](../../crates/product/tests/it/bgp_mrt_bgp4mp_replay.rs)<br>[`product/tests/it/bgp_bmp.rs`](../../crates/product/tests/it/bgp_bmp.rs)<br>[`product/tests/it/bgp_persisted_cli.rs`](../../crates/product/tests/it/bgp_persisted_cli.rs)<br>[`product/tests/it/bgp_persisted_selectors.rs`](../../crates/product/tests/it/bgp_persisted_selectors.rs)<br>[`product/tests/it/bgp_persisted_analysis.rs`](../../crates/product/tests/it/bgp_persisted_analysis.rs)<br>[`product/tests/it/bgp_persisted_evidence.rs`](../../crates/product/tests/it/bgp_persisted_evidence.rs)<br>[`tools/tests/test_bgp_persisted_evidence_schema_vectors.py`](../../tools/tests/test_bgp_persisted_evidence_schema_vectors.py)<br>[`product/tests/it/bgp_imported_analysis/profile_labels.rs`](../../crates/product/tests/it/bgp_imported_analysis/profile_labels.rs)<br>[`product/tests/it/bgp_imported_analysis/output_limits.rs`](../../crates/product/tests/it/bgp_imported_analysis/output_limits.rs)<br>[`product/tests/it/bgp_imported_analysis/continuity_boundaries.rs`](../../crates/product/tests/it/bgp_imported_analysis/continuity_boundaries.rs) | These are offline surfaces: version-origin references bind checked observation digests and route ordinals, not source authenticity or endpoint state. Scale and qualification remain open. |
| BGP-S012 | qualification | focused independent vectors, native tests, and warnings-denied Linux Clippy | partial | [`scripts/check.py`](../../scripts/check.py) | [`tools/tests/test_depth_cli_help.py`](../../tools/tests/test_depth_cli_help.py)<br>[`tools/tests/test_bgp_producer_vectors.py`](../../tools/tests/test_bgp_producer_vectors.py) | The CLI help test pins usage text from source and does not run the CLI. Sustained fuzzing, lawful real-corpus differential and minimization, representative scale/RSS, security review and complete normative coverage remain open. |
| BGP-S013 | stream_evidence | incremental MRT source admission, source-ordered checkpoint chronology, explicit ASN/time windows, stable evidence manifests, and bounded attributed external comparison | partial | [`product/src/bin/pcap-depth.rs`](../../crates/product/src/bin/pcap-depth.rs)<br>[`bgp/src/cli/import_mrt_stream.rs`](../../crates/bgp/src/cli/import_mrt_stream.rs)<br>[`bgp/src/cli/sequence.rs`](../../crates/bgp/src/cli/sequence.rs)<br>[`bgp/src/store/mrt_stream_visit.rs`](../../crates/bgp/src/store/mrt_stream_visit.rs)<br>[`bgp/src/store/mrt_stream.rs`](../../crates/bgp/src/store/mrt_stream.rs)<br>[`bgp/src/persisted/evidence.rs`](../../crates/bgp/src/persisted/evidence.rs)<br>[`tools/research/bgp_compare.py`](../../tools/research/bgp_compare.py) | [`product/tests/it/bgp_mrt_stream.rs`](../../crates/product/tests/it/bgp_mrt_stream.rs)<br>[`product/tests/it/bgp_evidence.rs`](../../crates/product/tests/it/bgp_evidence.rs)<br>[`product/tests/it/bgp_stream_cli.rs`](../../crates/product/tests/it/bgp_stream_cli.rs)<br>[`product/tests/it/bgp_comparison_fields.rs`](../../crates/product/tests/it/bgp_comparison_fields.rs)<br>[`tools/tests/test_bgp_compare_fields.py`](../../tools/tests/test_bgp_compare_fields.py) | Agreement on route action and prefix is not full route equality. No collector authenticity, endpoint-current routes or synchronized clocks are established. Independent review, real-corpus parity, sustained fuzzing, measured scale/RSS and normative coverage remain open. |

## Open boundaries

1. **Wire profile.** Complete malformed-message disposition and qualification
   of the whole declared profile.
2. **Finite-state observation.** Richer source-scoped transition observation
   where ordered records support it, without claiming router FSM state.
   Caller-clocked GR/LLGR timer assessment is design pending and must carry
   its clock basis, provenance and source-clock uncertainty.
3. **Relationship context.** MRT and BMP replay apply one caller-supplied peer
   relationship to the whole replay; per-session relationship maps are open.
4. **Resource accounting.** Reducer budgets are logical units. A repeatedly
   updated entry still copies its history (and is charged for it). Nothing
   bounds allocator use, RSS, CPU or throughput.
5. **Qualification.** Representative multi-collector corpus parity, normative
   coverage, sustained fuzzing and measured scale remain open.

## Test-design charter

Each semantic feature needs:

- a hand-built valid vector whose byte arithmetic is independent of Rust;
- truncation at every structural boundary;
- malformed length, flag and code cases and unsupported neighbours;
- duplicate, conflicting, reordered and partial-evidence cases;
- exact output, work and retention limits with atomic one-below failures;
- split and coalesced TCP evidence with exact packet provenance;
- state transition, replay, reset and corruption cases where they apply;
- a CLI, PCAP or import test at the outer boundary; and
- a deliberate mutation or equivalent proof that the test can fail.

Work from the cheapest check outward: fixture arithmetic, focused Rust tests,
producer-to-consumer joins, the full matrices, feature gates, fuzzing, then
real corpora and scale. A green downstream test cannot make up for a fixture
an earlier guard rejected.

## Concern register

| Concern | Counterexample | Required rule | Falsifier |
| --- | --- | --- | --- |
| false negotiation | only one OPEN direction advertises four-octet ASN | retain advertisement; negotiated context remains unknown | unilateral OPEN + 2/4-byte ambiguous AS_PATH |
| AS4 information loss | AS4_PATH longer or contains confed segment | apply exact reconstruction/discard rule and retain both originals | independent NEW/OLD vectors |
| duplicate attributes | ordinary path attribute repeated; MP_REACH/MP_UNREACH repeated | first ordinary occurrence is the only semantic candidate; later ones stay as discarded evidence; repeated MP attributes reset the session | equal/conflicting duplicates and repeated MP vectors |
| stale route resurrection | old UPDATE replayed after generation reset | historical evidence remains, effect is not reapplied | reset + old replay + new announce |
| policy overclaim | MED values from different neighboring ASes | same-neighbor mode skips MED; a reached unknown input stays unresolved | two paths differing only in MED scope |
| cross-source collapse | capture and MRT records share bytes/hash | source partitions remain immutable | equal route from two sources |
| resource amplification | one UPDATE replicates many large attribute trees | admit aggregate work/retention before cloning or publication | exact-limit and one-below route fanout |
| document drift | tests pass while docs describe repaired defects | touched contracts must agree with code | docs gate |

Earlier objective, implementation and receipt narratives are in the
[archive](../archive/2026/).
