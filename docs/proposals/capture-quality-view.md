# Proposal: capture quality and visibility view

Design note for the draft pull request of the same name, which holds the
objectives and acceptance criteria. When the feature lands, its contract moves
into a quality section of the product docs, the view into
[GUI](../product/GUI.md), and this file is deleted.

## What exists today

The diagnostics exist; nothing gathers them per capture point and revision.

- **Exact counts per capture** (#6, implemented on its branch). The receipt
  `pcap-evidence.ingest-receipt.v1` holds the source bytes, SHA-256, records
  and packets; frames assigned and unassigned; the five `sessions` counts
  (`records`, `peak_open`, `ledger_cuts`, `predecessor_links_forgotten` and
  `tcp_late_syn_after_data`); and its `limitations`. Before publishing, the
  run checks that every frame appears exactly once.
- **Why a frame is in no session** (#6). Each line of
  `unassigned-frames.ndjson` carries a reason and detail: a pipeline diagnostic
  (`core::pipeline::DiagnosticKind`, for example `link_decode_rejected`,
  `snaplen_truncated_packet`, `fragment_incomplete`), a tracker reason
  (`ambiguous_tcp_generation`, `closed_generation_requires_syn`,
  `sequence_outside_known_generations`, `conflicting_syn_for_generation`),
  `no_transport_unit`, or `fragment_set_open_at_member_end`.
- **Session records** (#6) carry `packets_without_timestamp`, null first or
  last times, `end.reason` (`idle_time`, `idle_frames`, `capture_end`,
  `ledger_cut`), and for TCP `midstream` and `anomalies` (for example
  `capture_clock_reversal`). The range index flags each record's timestamp.
- **What #6 does not emit per frame.** Its per-frame output is the
  disposition only: each frame is assigned to a session, or unassigned with
  its reason. It emits no per-frame timestamp (the range index holds a
  timestamp-present flag, not the time), no truncation for an assigned frame
  (`snaplen_truncated_packet` appears only as an unassigned frame's reason),
  and no per-frame clock reversal (`capture_clock_reversal` is a TCP session
  anomaly). Session records carry first and last times and session-level
  anomalies only.
- **Replay output** ([streaming contract](../streaming/CONTRACT.md)):
  `stream.gap` with a `stream_range` and reason `missing_capture_bytes`;
  `stream.conflict`; `coverage.boundary` with `eof`, `idle_frame_boundary`,
  `idle_time_boundary`, `active_state_budget`, `reconstruction_window_budget`
  or `tracker_admission_boundary`; `capture.complete` with `degraded_events`
  and `complete_protocol_history: false`; `capture.aborted`, which binds only
  the consumed prefix.
- **Gaps are measured between known edges only.** The assembler
  (`crates/core/src/tcp/assembler.rs`) emits a gap between a SYN anchor,
  observed segment edges or a FIN. Nothing before the first byte of an
  unanchored stream, or after the last byte of an unclosed one, is measured.
- **Chains** are proposals: #7's `chain_gap`, `late_member_outside_horizon`,
  `cut_by_budget` and chain revisions; #8's export manifest boundaries; #9's
  committed versus searchable states.
- **The workbench** has an Issues view (incomplete statuses first) and a
  Timeline that is a bounded first-10,000-packet page with an unknown-time
  count ([GUI](../product/GUI.md)).

Two limits matter for this feature:

- **The index is header-only.** It cannot see conflicting retransmitted bytes.
  Byte conflicts are known only for sessions that were replayed.
- **No provider counters are read.** The reader parses PCAPNG interface
  statistics blocks but decodes only their interface and timestamp
  (`RecordKind::Statistics` in `crates/core/src/capture.rs`); drop counters are
  not decoded. No NIC or mirror telemetry is read.

## Five kinds of quantity

| Kind | Examples | Rule |
|---|---|---|
| Exact counts | from #6's outputs: receipt counts, frames by unassigned reason, sessions by end reason and by anomaly, packets without a timestamp; from the per-frame pass: frames by time bin, truncated frames, clock reversals | reconciled exactly |
| Measured gaps | a TCP sequence gap with both edges observed | a length only where both edges establish it |
| Inferred loss | replay-scope evidence from the tracker's loss witnesses (`crates/core/src/tcp/loss.rs`): a record whose payload the snap length removed, transactions `transport_discontinuity` or `*_may_lie_in_transport_loss` | that loss may have occurred, with its witness; a length only when the witness states one (a record's original length does) |
| Unknown extents | a missing chain member, a midstream start, an unclosed end, a session never replayed | shown as unknown; never zero, never a length |
| Provider counters | capture-tool or mirror drop counters | their own scope and time precision; never added to observed counts |

A chain gap says a member is missing; how many packets it held is unknown.

## The per-frame pass

Per-frame time, snap-length truncation (captured length less than original
length) and clock reversal are not #6 outputs. The view reads them in one
sequential pass over the record headers of each member, located through its
range index: each packet entry gives the record offset, and its metadata entry
gives the time resolution, offset and snap length. Per packet record the pass
reads only the fixed header that holds the timestamp and the two lengths: 16
bytes for a classic PCAP record, 28 for an Enhanced Packet Block, 12 for a
Simple Packet Block (which has no timestamp). It reads the object version the
receipt binds and does not re-verify record digests.

This is a bounded read of the source, not an index output, and the view
states its cost: the records visited and the bytes read. With small records
and buffered reads the bytes read approach the source length, so the pass runs
under the view's own source byte budget and fails with that field rather than
publish a partial view. A clock reversal is a timed frame earlier than the
previous timed frame of the same member.

## The view

`quality-view.v1` covers exactly one entry of an investigation snapshot's
input revision set (#18); a snapshot with several chains has one view per
entry. Its rows come in two parts with separate keys:

- **Receipt-derived rows:** counts from #6's and #7's outputs and from the
  per-frame pass. Keyed by the snapshot entry (capture point, epoch,
  declaration header digest, chain revision, committed head, receipt-and-gap
  digest) and the view's projection identity (schema version and builder
  digest, #18). The receipts name the index implementation and profile.
- **Replay-derived rows:** gaps, conflicts, coverage boundaries and inferred
  loss from replay output. Keyed by the same entry and projection identity,
  plus the digest of the set of #20 analysis manifests used, which fixes the
  executables, profile and maps. A session with no manifest in that set gets
  `not_replayed` in place of each replay-derived row, never zero.

Replaying one more session changes only the replay-derived part. Each row is
(scope, time bin or `unknown_time`, metric, reason, count, `additive`, links):

- **Scopes:** capture point, chain member, packet scope (#8: the logical
  observation scope, that is the capture point and logical interface, plus
  VLANs and tunnel path, as in #6's session key), session. Each reason appears
  at the scopes where it is defined: `chain_gap` at chain and member scope,
  `snaplen_truncated_packet` from the per-frame pass at frame scope aggregated
  upward, `stream.conflict` at session scope for replayed sessions only, with
  the sessions not replayed counted beside it as `not_replayed`.
- **Links:** every count opens a bounded page of the frames, sessions or
  members behind it, and from there #13's evidence references.
- **Overlap:** one frame can carry several diagnostics, and a session with a
  gap can also be ledger-cut. Per-reason counts are exact; a sum across
  reasons is labelled `additive: false` and never shown as a total. Only the
  frame disposition is a partition: each frame is assigned to one session or
  unassigned with exactly one reason (#6), so those counts are `additive: true`
  and sum to the packet count. Diagnostics (truncation, unknown time, clock
  reversal, gaps, cuts) overlap the disposition and each other.
- **Boundaries:** each boundary row carries its #8 kind, so a reader sees
  whether a boundary limited reconstruction, pairing, or neither: a
  `member_boundary` is `informational`, a `midstream_start` is
  `pairing-limiting`, and a `chain_gap` or `cut_by_budget` is
  `reconstruction-limiting`.
- **Time:** bins are exact integer nanoseconds over the times the per-frame
  pass reads. A frame without an exact time is counted under `unknown_time`,
  the view's own category, and never binned. #6 has no reason name for it;
  its `inspect` prints `"timestamp": "absent"` for a record without one. A
  clock reversal is a row with its frames; frames are never reordered.

## Reconciliation

- **Packets.** Session packets plus unassigned frames equal the receipt's
  `source.packets`, per member and per chain revision.
- **Bytes.** The range index lists every record, packet and non-packet
  (`crates/index/src/range.rs`), each with its length. Packet record bytes
  plus non-packet record bytes equal the receipt's source bytes, and the view
  shows both parts.
- **Payload bytes** per direction are a separate measure and are not
  reconciled against record bytes, since headers differ.

## Revisions and context

- A late member gives #7's revision R+1, and R+1 gets a new view. R's view
  stays reproducible from R's receipts, and a diff lists the changed rows.
- Search (#21) and timeline (#24) results carry the digest of the quality view
  for each entry of their investigation snapshot (#18), and show only rows for
  their own packet scope: a gap on VLAN 10 does not mark VLAN 20.
- A quality view is never identified by a revision number alone: its key is a
  snapshot entry, so two chains at the same revision number never share a
  view.
- The view is derived and disposable. Rebuilding it from the same receipts,
  source and replay outputs gives the same bytes.
- **Cases (#19).** The view is a projection and is never pinned. A case
  carries the quality rows a finding cites as `coverage` members of its
  closure, with the view digest; deleting the view later changes nothing the
  case verifies.

## Budgets and profiles

Pages hold at most 200 rows, as the workbench's do. The number of time bins,
scopes and linked items per page has one default each. Exceeding a budget
fails with its field name; nothing is truncated silently
([ADR 0003](../adr/0003-budgets.md)). The default report carries counts,
reasons and references only, no payload bytes.

- **Profile A (mandatory):** computed offline from receipts, the per-frame
  pass and replay outputs; a JSON command and a workbench view; synthetic captures and
  injected receipt diagnostics; no NIC.
- **Profile B:** nothing required; the view can be published through #9's
  adapter like any other projection.
- **Profile C (later):** capture and mirror metrics as separately scoped
  observations with the provider's time precision. Measuring actual loss is
  qualified under #12 and #16.

## Risks

- A reader can still add counts across kinds. The view never prints such a
  total, and the JSON marks every non-additive set.
- Replay-scope reasons depend on which sessions were replayed. The view always
  states how many were not.
- "Unknown" is less satisfying than a number. Any estimate of true loss from an
  incomplete capture is out of scope.
