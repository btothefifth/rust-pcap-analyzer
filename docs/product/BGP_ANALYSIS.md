# BGP analysis

The analysis commands are offline consumers of sealed stores: a captured
journal, an MRT store or a BMP store (see [BGP_SOURCES](BGP_SOURCES.md#stores-and-fresh-replay)).
Each command replays the store's raw records through bounded verification and
the native reducers of [BGP_STATE](BGP_STATE.md); serialized projection JSON is
refused as input. Stores are read in place. Each output is one create-new file,
written only after the complete encoding fits the output limit; an existing
file is never replaced. A valid seal shows byte integrity, not source
authenticity, router acceptance, installed routes or reachability.

```sh
pcap-depth bgp query STORE --output NEW_FILE --prefix 203.0.113.0/24 --afi 1 --safi 1
pcap-depth bgp policy STORE --policy-profile PROFILE --output NEW_FILE
pcap-depth bgp changes STORE --output NEW_FILE
pcap-depth bgp expectations STORE --profile PATH --output NEW_FILE
pcap-depth bgp associate STORE --with-store OTHER_STORE \
  --comparison-namespace explicit-analysis --clock-policy same-clock --output NEW_FILE
```

`replay`, `state` and `export` share the same argument handling, and `query
--session ID` with no other filter is the store's own session replay. Journal reads
default to at most 1 GiB (`--max-journal-bytes`) and output to 1 GiB
(`--max-output-bytes`). Flags are checked before any store I/O: duplicates,
incomplete selector groups, conflicting scope, noncanonical numbers, addresses
or CIDRs and reversed windows are usage errors. The owning sources are
`crates/bgp/src/persisted/` and `crates/bgp/src/cli/stored.rs`.

## Replay options

`--peer-relationship unknown|internal|external` sets the relationship for an
imported input's attribute interpretation. Omitted, the relationship is unknown
with `default_unknown` basis; given, including `unknown`, the basis is
`explicit_configuration`. Nothing infers it from ASN equality or labels.
Captured journals refuse it.

`--session-context observed|mrt-subtype` selects how an MRT store's BGP4MP
replay treats an UPDATE with no earlier session evidence (see
[BGP_SOURCES](BGP_SOURCES.md#bgp4mp-replay)). `mrt-subtype` is refused by
captured and BMP stores and by the summary outputs that do not carry
observation issues: `query` and `policy` without `--evidence full`, and
`expectations`.

## Query and policy

Query and policy accept the filters `--session`, `--prefix`, `--afi`,
`--safi`, `--peer`, `--source`, `--checkpoint` and `--status`. CIDRs must be
canonical with no host bits. No match yields an explicit empty array. Status is
one of `active`, `withdrawn`, `superseded`, `unresolved`, `rejected`,
`stale_graceful`, `stale_long_lived_graceful`, `stale_at_eor` or
`collector_candidate`.

**Evidence level.** Without selectors, output is the legacy wrapper:
`pcap-evidence.bgp.persisted-query.v3` and
`pcap-evidence.bgp.persisted-policy-result.v5`. `--evidence full`, or any
selector below, selects the full wrappers `persisted-query.v4` and
`persisted-policy-result.v6`; `--evidence legacy` with a selector is a usage
error. The library equivalents are `query_evidence`, `policy_evidence`,
`state_evidence` and `associate_evidence`.

| Selector | Meaning |
| --- | --- |
| `--prefix-mode` with `--prefix` | `exact`, `contains` or `contained-by`; families must agree |
| `--asn` with `--asn-role` | Nonzero u32 and `origin` or `path-member`, the same rule as stream windows |
| `--community` | `u16:u16` set membership |
| `--large-community` | Three u32 components, tuple membership |
| `--extended-community` | 16 lowercase hex digits; raw eight-byte membership, no semantics |
| `--next-hop` | IPv4 or IPv6 address in the validated next-hop set |
| `--partition`, `--generation` | Exact native partition and generation |
| `--direction`, `--lifecycle` | `0` or `1`, and captured lifecycle |
| `--path-id` | `absent`, `unknown` or a u32; no ADD-PATH inference |
| `--attribute-scope` | `current-effective` (default), `any-retained-version`, or query-only `observation-event` |
| `--version-index`, `--occurrence-id` | Retained version index and exact source occurrence |

Selectors form a conjunction, and attribute and time predicates must match the
same occurrence of one retained version. `current-effective` needs a current
native route with exactly one current version. `any-retained-version` reports
the matching version, attribute identity, disposition and occurrence in
`attribute_matches` without changing state. `observation-event` matches source
occurrences, including rejected announcements and withdrawals, into
`observation_matches` with an empty `routes` array and
`native_version_claimed=false`; it refuses `--status` and `--version-index`,
and policy refuses it. Origin matching needs a complete path ending in
AS_SEQUENCE; a terminal AS_SET, unresolved AS_TRANS or incomplete identity
stays uncertain. Confederation segments are not path members.

A reported-time window needs all of `--reported-clock-policy
source-label|ingestion-label`, `--reported-clock-id`, `--reported-clock-source`,
`--reported-start-ns` and `--reported-end-ns`, a half-open signed nanosecond
interval. A different clock excludes the row; a missing clock or time is
uncertainty.

`selector_coverage` reports matched, excluded and uncertain row counts, typed
uncertainty counts and up to 64 witnesses with an omitted count, labelled
`coverage_scope: "selector_fields"` and `source_coverage: "unknown"`. Missing
fields never become evidence of absence, and zero uncertain rows does not prove
the route population is complete.

**Rows.** Each row keeps source kind and ID, partition, session, generation,
direction, peer, family, path ID, checkpoint and clock, and every native
attribute version with its witnesses. TABLE_DUMP_V2 entries stay collector
candidates and never enter a captured Adj-RIB-In. A native rejection is its own
row with `status=rejected`, `native_current=false`, no accepted versions and a
`rejection` object (reason, record ID, observation digest and occurrence ID);
other rows have `rejection=null`. Repeated rejections stay distinct and never
replace an accepted route.

Captured END and CLEAR close a lifecycle: its entries stay historical with
`native_current=false`, which is not a withdrawal. A reused session label starts
a new lifecycle; rows keep `original_partition_id` and expose the
lifecycle-qualified `partition_id` and `captured_lifecycle`.

**Capture clock and labels.** A captured observation's `observed_at_ns` is the
timestamp of the highest capture-frame ordinal among its spans; a missing
timestamp on that frame stays missing. Direction zero labels flow endpoint `a`
as `peer` and `b` as `local`, direction one the reverse. Both are evidence
labels, not configuration.

### Policy profile

The profile is UTF-8 `key=value` lines with LF endings, no blank lines,
comments or escapes, and exactly these six headers:

```text
schema=pcap-evidence.bgp.persisted-policy.v1
provenance=explicit-configuration-witness
comparison_context=offline-router-analysis
missing_local_preference=100
med_rule=same_neighbor_as
age_rule=skip
```

`missing_local_preference` is a canonical u32 or `unknown`; `med_rule` is
`same_neighbor_as`, `compare_all`, `skip` or `unknown`; `age_rule` is
`same_clock`, `skip` or `unknown`. `unknown` is absent evidence: comparison
that reaches it is unresolved, and earlier conclusive steps keep their result.

Zero or more router inputs follow:

```text
router_input=capture-a|1|192.0.2.1|false|0|192.0.2.1|true|192.0.2.1
```

The fields are source ID, session ID, peer label, locally originated, IGP
metric, router ID, eBGP and neighbor address; each value may be `unknown`.
Source, session and peer select one exact scope, with no wildcards, and
duplicates are refused. Profiles are limited to 65,536 bytes, values to 4,096,
identities to 1,024 and router rows to 256.

Policy decides each original partition, direction and prefix separately and
returns every decision and alternative; there is no cross-partition winner. BMP
pre- and post-policy stages therefore decide separately. Wire attributes supply
path, origin, MED and LOCAL_PREF; the profile supplies router-local inputs. Age
comparison needs comparable clocks, and record order never stands in for
elapsed time. A historical `Active` row without current membership becomes
`Unresolved`; other statuses keep their exclusion reason. Results embed
`pcap-evidence.bgp.policy-result.v2` with the full ordered comparison trace;
the wrapper binds rows and decisions to the store receipt and terminal digest.

## Changes

`changes` (`pcap-evidence.bgp.changes.v3`) lists the source occurrences kept by
native replay in source order: announcements, withdrawals, OPEN and control
records, EOR, gaps, resets, rejected containers, END and CLEAR. Reported
timestamps never reorder them, and checkpoints stay separate partitions.

Repeated announcements stay distinct. Before and after compare the whole
attribute identity only when both sides have complete supported evidence; each
pair is an unchanged repeat, a complete change or an unresolved difference. A
newly applied gap, reset or session end breaks the comparison segment in its
native scope. Captured decoded continuity carries the source ordinal,
observation identity and native affected scope (see
[BGP_WIRE](BGP_WIRE.md#decoded-continuity)). Imported events carry
`native_continuity`, the effects the reducer newly admitted, and
`native_effect_classification` (`applied_native_gap`, `applied_native_reset`,
`applied_native_reset_and_gap` or `no_applied_native_effect`). Boundaries are
processed before output filters, and those relevant to a selected scope stay
visible under route or time filters. Nothing synthesizes a withdrawal; empty
UPDATEs and EOR alone do not create a gap.

Filters reuse the query's prefix, ASN, community, next-hop and reported-time
selectors. `--status`, `--version-index`, `--occurrence-id` and the
`current-effective` and `observation-event` scopes are refused;
`any-retained-version` is accepted.

## Expectations

`expectations` (`pcap-evidence.bgp.expectations.v3`) evaluates a caller profile
of expectations that at least one matching announcement exists in an exact
native scope. A later withdrawal does not erase the historical announcement.
`supported`, `contradicted` and `unresolved` describe that offline claim only.

```text
schema=pcap-evidence.bgp.expectation-profile.v2
provenance=explicit-caller-description
time_basis=source_occurrence_order
coverage=unknown
expectation=ID|present/absent|SOURCE|PARTITION|SESSION|GENERATION|DIRECTION|PEER|CHECKPOINT|LIFECYCLE|AFI|SAFI|PREFIX|PATH_ID|ASN|COMMUNITY|LARGE_COMMUNITY|EXTENDED_COMMUNITY|NEXT_HOP
```

The nineteen fields are: a unique ID; `present` or `absent`; source; native
partition (captured IDs end `:captured-lifecycle:N`); session; generation;
direction `0`, `1` or `absent`; peer; checkpoint (import only); lifecycle
(capture only); nonzero AFI and SAFI; canonical prefix; path ID or `absent`;
`origin:N`, `path_member:N` or `unknown`; standard community as a u32;
large community `A:B:C`; extended community as 16 lowercase hex digits; and
next-hop IP. Native `absent` means exact absence, never "any"; attribute
`unknown` means no predicate. Exactly one of checkpoint and lifecycle is
present.

Version 2 writes the source, session, peer and checkpoint fields as
`text:VALUE`, where everything except ASCII letters, digits, `-`, `.`, `_`
and `~` is `%HH` with uppercase hex, and escaping an unreserved byte is
refused; `none` means absence for peer and checkpoint. So `text:absent` is the
literal label `absent`, and `a|b%` is `text:a%7Cb%25`. Decoded labels are
nonempty, control-free and at most 1,024 bytes. Version 1 keeps its original
syntax, in which a bare `absent` cannot name a literal label. The result
records `profile_schema` and the SHA-256 of the profile bytes.

A matching announcement supports `present` and contradicts `absent`. Under
`coverage=unknown`, no match is unresolved. `coverage=caller_declared_complete`
allows an absence-dependent result only when the scope has observations and no
relevant incomplete, opaque or boundary evidence, and the result says it rests
on the caller's declaration; `verified_source_coverage` stays `unknown`. An
empty store does not prove absence, and a newly applied continuity effect stays
uncertainty for absence-dependent results.

## Association

`associate` compares two sealed stores. `--peer-relationship` applies to the
first store and `--other-peer-relationship` to the `--with-store` input;
likewise `--session-context` and `--other-session-context`. An omitted option
stays unknown rather than inheriting the other input's value, and the ordered
`stores` references record each value and basis. Captured inputs refuse these
overrides. `--other-*` options are accepted only by `associate`.

`--comparison-namespace` is a required caller mapping and does not rewrite
either store's own namespace. `--clock-policy same-clock` compares only equal
clock policies and IDs at zero label distance using all reported uncertainty;
a missing time or unknown clock is unresolved. `--clock-policy ignore` requires
`--clock-basis` and records it. Captured times carry the source label
`capture:<namespace hex>` with unknown uncertainty, which is not calibrated
time.

The output is `pcap-evidence.bgp.persisted-association.v3`, or
`persisted-association.v4` around a `pcap-evidence.bgp.association.v7` report
with `--evidence full`. It references each store by receipt, terminal digest,
replay options and namespace. Native statuses mark old or unresolved
observations non-current, including a BGP4MP gap after a malformed record.
Equal semantic fingerprints never merge source occurrences.

## Full evidence

Full rows add `version_occurrences`: for each accepted version, every exact
occurrence reference with record label, occurrence ID, observation digest,
route index, full native scope, lifecycle, journal ordinal and byte bounds,
namespace, checkpoint, clock, semantic identity and provenance. A record label
alone never resolves a version witness; scope, generation, lifecycle, route
key, attribute identity and attributes must all match. When the reducer stamped
an origin (see [BGP_STATE](BGP_STATE.md)), the version names its
`native_version_index` and `origin_binding`, and the reference is
`route-occurrence-reference.v4` with `native_origin`; observation-event and
collector references are v3 with no admission claim. Identical replay with a
new observation digest adds evidence to the existing version without changing
currency.

The full association report adds `semantic_relation` per association: `equal`
or `distinct` only between two complete identities of the same schema, else
`unavailable`. It never changes compatibility, currency or authority. Source
notes keep both inputs' bindings; `note_plane=normalized_observation` holds a
route-free observation and `note_plane=source_container_event` the original
archive event with its continuity cuts. OPEN, EOR, gap, reset, rejection, END
and CLEAR notes never invent routes or withdrawals.

Occurrence references, notes, provenance spans, retained storage, work and the
final output are admitted before anything is copied or published; the exact
output size is accepted and one byte less refused. The schemas are
[bgp.association.v7](../schemas/bgp.association.v7.schema.json),
[bgp.association](../schemas/bgp.association.schema.json) for v1 and v2, and
[bgp.route-occurrence-reference](../schemas/bgp.route-occurrence-reference.schema.json).

## Association API

`pcap_evidence_bgp::analysis::association` relates normalized BGP observations
to independently produced flow or security records under an explicit caller
policy. It is read-only and never applies observations to state. Reports use
`pcap-evidence.bgp.association.v5` with inputs in
`pcap-evidence.association-input.v4`; reports with a route-evidence side use
`association.v6` and `association-input.v3` side `route_evidence`. Every
endpoint, RIB, best-path, reachability, attack, causality, source-authority and
conformance claim in the output is false.

- `RouteEvidence::from_normalized(&Json, route_index, &RouteContext, &Limits)`
  validates through `candidate_state::Observation`; `from_observation` takes an
  existing observation. Routes keep their full envelope, index, attributes,
  ranges, hashes, identities and import context.
  `RouteEvidence::with_store_selection` attaches a native disposition and seal.
- `RouteContext` supplies a namespace, optional flow identity, optional clock
  labels and explicit coverage. It cannot override a contextual import's
  clock, generation, direction, checkpoint or batch, even with an equal value.
- `InternalEvidence::new(InternalInput, &Limits)` freezes a `Flow` or
  `Security` record with its `SourceIdentity`, `Dimensions`, `TimeLabel` and
  `Provenance`.
- `RouteBatch::new` bounds a set of observations;
  `RouteBatch::from_candidate_state` records the snapshot digest and keeps
  active routes, inactive and quarantined observations and boundary witnesses.
- `associate(&RouteBatch, &[InternalEvidence], &Policy, &Limits)` returns an
  `AssociationReport` only after all validation and budget checks pass; on
  error, nothing is returned and caller state is unchanged.

```rust
use pcap_evidence_bgp::analysis::association;
use pcap_evidence_bgp::rib::candidate_state::CandidateState;
use pcap_evidence_core::{depth::Limits, Result};

fn inspect_snapshot(
    state: &CandidateState,
    context: &association::RouteContext,
    internal: &[association::InternalEvidence],
    policy: &association::Policy,
    limits: &Limits,
) -> Result<association::AssociationReport> {
    let routes = association::RouteBatch::from_candidate_state(state, context, limits)?;
    association::associate(&routes, internal, policy, limits)
}
```

Missing session, direction, time, clock or uncertainty is never replaced with
a default. Namespaces are never inferred from identifiers, addresses or ports.

**Policy.** There is no `Policy::default()`: every call names a policy ID,
spatial rule, session, generation and flow rules (ignore or require equal),
direction rule (ignore, equal or opposite) and time policy. Namespace equality
is always required; a missing namespace is unresolved. Spatial rules are exact
canonical prefix equality or membership of an endpoint address in a prefix,
which says nothing about traversal or reachability. Other families and
dimensions stay unresolved.

**Time.** `TimePolicy::Ignore` needs a reason. `TimePolicy::Window` uses an
inclusive symmetric nanosecond window over clocks with the same known policy
and ID, or an explicit comparability assertion. `LabelDistance` uses only
`|t_route - t_internal|`. `AllReportedBounds` with distance `d`, uncertainties
`u` and `v` and window `w` keeps the range `max(0, d-u-v)` to `d+u+v`: inside
when the maximum is at most `w`, outside when the minimum exceeds `w`, and
`uncertain_window` otherwise. Arithmetic is 128-bit, and JSON carries decimal
strings.

**Outcomes.** Every route and internal pair is retained within the Cartesian
budget, and empty sides get `no_route_evidence` or `no_internal_evidence`. One
compatible pair without unresolved conditions is `compatible_candidate`;
missing dimensions, insufficient coverage, duplicates, changed content,
conflicting attributes, multiple partners and inactive records are unresolved;
known mismatches and pairs definitely outside the window are `incompatible`.
Identical entries appear once with an occurrence count and
`duplicate_identity`; different content under one record identity keeps every
alternative as `changed_content_conflict`. No majority, best path or
first-or-last rule picks a winner, so an empty winner list never proves
absence. Reversing input order gives identical output.

**Limits.** All entry points take `depth::Limits`: `input_bytes` per wrapper
and in aggregate, `fields` and `depth` for nodes and nesting, `elements` for
entries and worst-case pairs, `spans` for range references, `active` for
comparison keys, `retained_bytes` for logical storage and the encoded result,
`work`, and `output_bytes` for the exact encoded length. Identifiers are
nonempty, control-free and at most `min(1024, input_bytes)` bytes; hashes are
64 lowercase hex digits.

## Tests

- `crates/product/tests/it/bgp_persisted_cli.rs`,
  `crates/product/tests/it/bgp_persisted_selectors.rs`,
  `crates/product/tests/it/bgp_persisted_analysis.rs`: commands, selectors,
  policy, changes and expectations.
- `crates/product/tests/it/bgp_persisted_evidence.rs`: full evidence,
  occurrence references, semantic relation and output admission.
- `crates/product/tests/it/bgp_association.rs` and
  `tools/tests/test_bgp_association_vectors.py`: the association API and
  hand-calculated time and prefix vectors.
- `tools/tests/test_bgp_persisted_evidence_schema_vectors.py`: schema version and
  key-set rejection.
