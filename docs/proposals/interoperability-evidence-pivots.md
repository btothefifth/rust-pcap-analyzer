# Proposal: interoperability and evidence pivots

Design note for the draft pull request of the same name, which holds the
objectives and acceptance criteria. When the feature lands, its contract moves
into a new interoperability contract under `docs/`, linked from
[API](../API.md), and this file is deleted.

## What exists today

- **Community ID is implemented on #6's branch only.**
  `crates/index/src/community_id.rs` passes every vector in the published
  specification. `session-record.v1` carries `community_id`; the identity
  leaves it out and includes the capture point (`--capture-point`, else the
  object identity, echoed in the receipt). One five-tuple on two VLANs or two
  interfaces gives two sessions with equal Community IDs. `main` has none of it.
- **An external pivot exists, for one capture.** `pcap-evidence analyze
  --labels PATH` reads a strict v1 TSV of attempt labels (ID, inclusive
  nanosecond window, endpoints, transport) and returns candidate packets, flows
  and messages (`crates/snapshot/src/correlate.rs`,
  [API](../API.md#full-offline-analysis-and-labels)), with statuses such as
  `candidate_evidence_found` and `insufficient_timestamp_evidence`. It matches
  tuple and time only; VLAN, interface and capture point are not inputs. That
  is acceptable in one capture and wrong as a rule across scopes.
- **External views are attributed and never authoritative.**
  `pcap-evidence.interpretation.v1` (`tools/product/comparison.py`) names its
  producer, version, configuration digest and source SHA-256, and "cannot
  mutate core evidence". The workbench imports one through
  `/api/research/import` under the trust model
  `independent_engine_external_views_never_consensus`.
- **Parity work is planned, not built.** `tools/evidence/differential.py` runs
  Zeek but labels the result `execution_only`. #11 plans to compare saved Arkime
  exports, with Community ID, capture point and time window as an extra key.
  #15 plans the Zeek contract, requires proof for every field marked `exact` or
  `derivable`, and correlates by Community ID plus capture point, scope and a
  time window, reporting every candidate.
- **No stable link and no samples.** Workbench routes name a job and an event
  sequence, local to one analysis run. No Arkime or Zeek sample is checked in.

## Two directions, one rule

- **In:** an Arkime session, a Zeek log row or a SIEM event becomes an
  external observation and, where the rule allows, a link to local sessions.
- **Out:** selected typed transactions, session and coverage metadata, and
  case references leave as versioned files other tools can read.

Neither direction changes local evidence. The candidate rule below is shared
with #11's comparator and #15's harness, so the three cannot drift apart.

## External observations

`external-observation.v1` (working id), one per imported record:

- the origin: system (`arkime`, `zeek` or `generic`), its declared version, the
  export file's SHA-256 and the record's position in it;
- the external identifiers, verbatim: Arkime session ID and node, Zeek `uid` and
  log name, or a SIEM event ID;
- the sensor as the external system names it, and the local capture point it
  maps to through an operator-supplied, versioned sensor map;
- the time as written, and its exact parsed value with the stated precision.
  Nothing is rounded silently;
- tuple, transport and Community ID where present;
- every other field verbatim, each marked `mapped`, `unmapped` or `unsupported`.

An external observation is a claim by another system. The workbench shows it
next to the local decode, as research comparisons are shown today. It never
becomes a decoded field, a pairing or a packet fact: a Zeek `modbus.log`
function name sits beside the local transaction, not in place of it. Captures
an export refers to are imported through the workspace (#18) from its capture
root, never from a path written in the export.

## Candidate rule and outcomes

1. Candidates are committed `session-record.v1` records in the investigation
   snapshot's input revision set (#18) whose capture point is the mapped
   sensor.
2. Transport and the unordered endpoint pair must match. So must each other
   component of the session's packet scope (#8) that the record states: the
   logical interface (through the sensor map), the VLAN path and the tunnel
   path. A component the record omits is not compared, so sessions that differ
   only in it are all candidates (`ambiguous`). Community ID must match when
   both sides carry one; an equal tuple with another Community ID (usually
   another seed) is excluded as `community_id_disagrees`.
3. The external interval, widened by its stated precision and a declared
   tolerance, must overlap the session's first and last exact timestamps. A
   session without exact times stays a candidate marked `time_unresolved`, as
   the label matcher does.

| Outcome | Meaning |
|---|---|
| `linked` | exactly one candidate |
| `ambiguous` | more than one; every candidate is listed |
| `no_candidate` | with a reason: `sensor_unmapped`, `capture_not_imported`, `outside_snapshot`, `packets_not_retained`; never with candidates |
| `unsupported` | the external schema version or record type is not supported |

An unmapped sensor has no capture point, so rule 1 admits no session and the
outcome is `no_candidate` with `sensor_unmapped`. To help the operator map the
sensor, the result lists the sessions from every capture point that pass rules
2 and 3 in a separate `unscoped_suggestions` field. A suggestion is never a
candidate or a link, and it counts against the candidates-per-record budget.

Each link records its basis: the keys compared, the tolerance, and both raw
times with the normalization applied (#11's rule). The same Community ID on a
reused tuple at another time or on another sensor is excluded with its reason.
On another logical interface, VLAN path or tunnel path (none of them is in the
hash) it is excluded when the record states that component, and listed as
another candidate (`ambiguous`) when not. When an external record states
packet or byte counts that differ from the session's, the link says
`count_differs`; nothing is reconciled.

## Evidence export and pivot links

- **Export** (`evidence-export.v1`, working id): NDJSON with a header line
  (schema, investigation snapshot, case reference, profile digest, query),
  then #21's `transaction-row.v1` rows, session records, coverage (#21's
  `search-coverage.v1`, #22's `quality-view.v1`) and #13 reference digests.
  CSV is for flat fields only; a nested value refuses CSV, never flattens.
- **An export is not a case.** Its header states that it carries no case
  dependency closure (#19): it holds selected rows and references, not the
  pairing, map and coverage inputs needed to reproduce them. Reproduction goes
  through the referenced case package.
- **Round trip:** reading an export back reproduces every supported field
  exactly; a checked-in table lists each lost or unmapped field per format.
- **Third-party names:** Zeek or Arkime field names are used only for fields
  #15 or #11 established with real parity evidence. Fixture equality is not
  such evidence. Third-party equivalence (#11, #15 and this note) does not gate
  the first local release.
- **Links** (`evidence-link.v1`, working id): workspace or case, investigation
  snapshot (#18), and the identity of a session, transaction or evidence
  reference. One snapshot can name several chains, so a link never relies on a
  bare revision number.
  A link resolves only through committed receipts (#6, #7), sealed artifacts
  (range indexes, export manifests) and #20's committed analysis manifests.
  It never resolves through a search projection (#8, #9, #19), a file path or
  a URL, so deleting or rebuilding a projection changes no link. A link
  presented under another snapshot than its own is refused with
  `snapshot_mismatch` (#18). It is served on loopback with the existing token,
  Host and Origin checks.

## Fixtures

Synthetic and checked in; no third-party binary runs in the gate: an Arkime
session export in the saved `/api/sessions` JSON shape at the API version #11
pins; Zeek `conn.log` and `modbus.log` JSON rows with `community_id`, shaped by
#15's contract; #17's two-member chain; and one capture under a second
capture point.

Decoys share a Community ID with a linked record: a reused tuple later, another
sensor, another logical interface at the same capture point, another VLAN, and
another tunnel path. Each scope decoy is excluded when the external record
states that component and listed as `ambiguous` when it omits it. An unmapped
sensor gives `no_candidate` with `sensor_unmapped`, no candidates, and the
matching sessions in `unscoped_suggestions`. A pivot link made under one
snapshot and opened under another gives `snapshot_mismatch`, and every link
resolves the same with the search projections removed.

Edge cases: a record outside every imported member, unassigned frames, a
duplicated packet that makes counts differ, Zeek's fractional-second times
against nanosecond local times, an unknown external field, and a newer external
export version. As in #17, each decoy is excluded under the full rule and
included when only its excluding key is dropped.

## Open decisions

1. **Where import and correlation live:** Python standard library beside #11
   and #15 (recommended), or Rust beside the snapshot label matcher.
2. **Time tolerance:** none beyond the stated precision by default
   (recommended); an operator value is recorded in each link's basis.
3. **Unmapped sensors:** `no_candidate` with unlinked `unscoped_suggestions`
   from every capture point (recommended, and the rule above), or refuse the
   record.
4. **The `--labels` TSV:** keep it unchanged as a single-capture tool
   (recommended).

## What the external sources say

- Arkime can index session metadata only and skip saving PCAP
  ([1](https://arkime.com/index)), so an Arkime session can have no packets
  anywhere. That is `packets_not_retained`, not a mismatch.
- Arkime's API v7 page is a release candidate
  ([2](https://arkime.com/apiv7)); the importer records the API version of each
  export it reads.
- Zeek's base logs include `modbus.log` and `modbus_register_change.log`
  ([4](https://docs.zeek.org/en/current/reference/zeekscript/log-files.html)),
  and the ICSNPP-Modbus package adds Modbus detail
  ([3](https://packages.zeek.org/packages/view/c828dd70-9348-11eb-81e7-0a598146b5c6)).
  Which logs and fields exist depends on the deployment, so the importer takes
  its field list from #15's contract.
- Corelight appends Community ID to `conn.log` to pivot to packets
  ([7](https://corelight.com/platform/smart-pcap)). Community ID alone is a
  candidate key, never a link.
