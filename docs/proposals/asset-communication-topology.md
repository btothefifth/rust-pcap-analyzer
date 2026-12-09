# Proposal: asset identity and communication topology

Design note for the draft pull request of the same name, which holds the
objectives and acceptance criteria. When the feature lands, its contract moves
into [GUI](../product/GUI.md) and an annotations section of the product docs,
and this file is deleted.

## What exists today

No code builds nodes, edges or operator labels. The inputs exist:

- **Session records** (#6, implemented on its branch). Each has a canonical
  endpoint pair, `initiator` and `responder`, a scope (section, interface, link
  interface, VLANs, tunnel path), packets and payload bytes per direction, first
  and last exact times, and an identity bound to the capture point. The same
  five-tuple on two VLANs or interfaces is two sessions
  ([ADR 0001](../adr/0001-evidence-policy.md) decision 3). A Community ID is
  stored for correlation and is never part of an identity.
- **`initiator` is the first observed sender**, not a proven client: the
  ledger sets it to the direction of the unit that started the session
  (`crates/index/src/ledger.rs`). A TCP record with `midstream: false` shows
  that the generation began with an observed SYN, not who opened it: a normal
  handshake and a simultaneous open both give `syn_observed` true on both
  sides and `midstream: false`. Telling them apart needs replay: the history
  engine marks the second SYN of a simultaneous open
  `simultaneous_open_candidate`.
- **Typed observations.** Modbus messages carry the unit ID, and #21's
  projection carries the device (server endpoint and unit ID, #14's scope),
  function and space.
- **Topology claims are refused today.** The DNP3 workflow projection says
  `encoded_address_not_physical_topology`, and STP depth says
  `physical_topology_and_port_role_outcome_not_established`.
- **The workbench** lists `flow.start` events in its Flows & sessions view,
  and its SQLite projection keeps a `sessions` table (transport, source and
  destination address and port) for address filters. It draws its timeline
  as plain SVG from dependency-free modules (`desktop/web/timeline.mjs`). No
  graph view and no real-browser test exist ([GUI](../product/GUI.md)).

## Identities and edges

| Identity | Defined by | What it claims |
|---|---|---|
| Observed endpoint | capture point, logical observation scope (#8: interface mapped to the capture point, VLANs, tunnel path) and address | this address was seen in this scope |
| Service endpoint | an observed endpoint plus transport and port, and for Modbus the unit ID | this service was addressed in this scope |
| Asset candidate | an operator mapping that joins observed endpoints, with a validity interval | an operator assertion, never an observation |

An address alone never joins two scopes. A shared NAT address is one observed
endpoint per scope, whatever stands behind it; nothing splits it or joins it to
another without an operator mapping. An address reused over time stays one
observed endpoint; a mapping can bound its validity with a half-open
interval, as #14's map versions do.

A graph is computed over one investigation snapshot (#18): the sessions of its
input revision set, #21's rows under its analysis identity, and its annotation
revision. A chain outside the snapshot contributes nothing.

An edge connects two observed endpoints:

- **Key:** the snapshot entry (capture point, epoch, chain revision), scope,
  the unordered endpoint pair, transport, and a protocol label with its basis:
  `decoded` (from #21's projection) or `undecided`. A port is shown as a hint,
  never as the label.
- **Counts:** the exact contributing sessions, and packets per direction,
  under that snapshot. Drill-down returns those session identities, then
  #21's transaction rows, then #13's evidence, all under the same snapshot; a
  link opened under another snapshot is refused with `snapshot_mismatch`.
- **Direction:** each edge states `initiator_basis`. From #6's records alone
  every session gives `first_observed_sender`, and for TCP that holds for a
  normal handshake, a simultaneous open, a midstream start and a late SYN
  after data alike. A session gives `opening_syn` only when a replay (#20)
  shows, in the history engine's decisions, its generation starting at the
  initiator's SYN (`observed_syn_generation_boundary`) and no
  `simultaneous_open_candidate`. A midstream session never gives
  `opening_syn`. An edge whose sessions name the same initiator takes the
  weakest basis among them; an edge whose sessions name different initiators
  gives `unknown`.

## Operator annotations

`asset-annotations.v1` (working id) is a versioned operator file: names,
aliases, roles, and joins of observed endpoints into asset candidates. It is
read at one boundary module into typed values and stored in the workspace
(#18) as create-only revisions with digests. The annotation revision is part
of the investigation snapshot's analysis identity, so a rename gives a new
snapshot, and a case (#19) that pins its snapshot pins the annotation revision
with it.

- Labels sit beside the wire identity; they never replace an address, port or
  unit ID in any output.
- A rename is a new revision. A case view pinned to the earlier revision
  renders exactly as before, and rollback selects an earlier revision without
  deleting the later one.
- **Retention (#19).** An annotation revision that a retention pin holds,
  through a case revision or a pinned snapshot, cannot be deleted: deletion is
  refused with `pinned_by_case`. A case finding that shows a label, role or
  asset join lists the `annotations` category in its dependency closure, so an
  exported topology view travels with the revision it was drawn under.

## Filters and gaps

- Time ranges are half-open in exact nanoseconds. A session with unknown time
  is neither in nor out of a range: it is counted separately and listed on
  request.
- Filters on time, protocol, scope and device change nodes and edges by a
  stated rule, so the same filter on the same snapshot gives the same graph.
- Absence is not an edge claim. An endpoint with no session in a range that
  overlaps an unknown interval of #22's quality view shows "not observed,
  coverage unknown", never "disconnected".

## Budgets, layout, export and profiles

- **Budgets:** maximum nodes, edges and page size, each with one default.
  Top-N is ordered by session count descending, then edge ID; the rest is an
  explicit overflow row ("N more edges, M sessions"), never dropped silently.
- **Layout** is computed in the browser from the canonical order (for example
  columns by scope, rows by ID), so it is deterministic. Positions are not part
  of any canonical output. Only the visible, bounded subset is drawn, as SVG in
  a new dependency-free module beside `timeline.mjs`.
- **Export:** `topology-export.v1` (working id) holds nodes, edges, counts,
  the investigation snapshot digest (which fixes the revisions and the
  annotation revision), filters and overflow. The loopback route and
  #18's command line call one function, so their IDs and counts agree.
- **Projection identity.** The topology is a derived projection. Its schema
  version and builder digest are among the snapshot's projection identities
  (#18), and it records its own manifest with the snapshot digest and the
  analysis identity. It is never pinned (#19); a case carries what a finding
  cites, and the topology is rebuilt from pinned inputs when needed.
- **Large graph:** generated directly as synthetic session records (no
  capture), which tests budgets and top-N with a small disk footprint.
- **Profile A (mandatory):** the existing workbench plus the graph view, over
  a synthetic session catalog and the #21 projection.
- **Profile B:** nothing required; the same queries can read #9's documents.
- **Profile C (later):** the same graph query over cloud-backed projections,
  with query scope and tenancy constrained.

## Risks

- A graph invites reading absence as silence. The quality overlay and the
  "not observed" state exist for that reason.
- Operator joins can be wrong. They are annotations with revisions, and every
  view shows the wire identities they joined.
- Large graphs become unreadable before they become slow. Budgets keep the
  drawn subset small, and overflow rows say what was left out.
