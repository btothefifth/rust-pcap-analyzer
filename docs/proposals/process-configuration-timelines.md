# Proposal: industrial process and configuration timelines

Design note for the draft pull request of the same name, which holds the
objectives and acceptance criteria. When the feature lands, its contract moves
into [MODBUS_TCP](../product/MODBUS_TCP.md) and the view into
[GUI](../product/GUI.md), and this file is deleted.

## What exists today

- **Wire facts** (`crates/protocols/src/modbus/fields.rs`): FC3 and FC4
  responses carry `register_u16` records with no address; FC6 carries
  `address_zero_based` and `wire_value` in `write_request` and
  `write_echo_response`; FC16 carries `write_multiple_request` with
  `register_u16` records at derived addresses, and its `write_echo_response`
  echoes only the start and quantity; FC23 carries `read_write_registers` and
  the written registers.
- **Pairing** (`crates/protocols/src/modbus/transaction.rs`). A register read
  pairs when the response's byte count is twice the requested quantity, and
  then carries `read_mapping`. A response with fewer registers is
  `inconsistent_response` and has no mapping. A write pairs only with an
  identical echo: for FC6 that includes the value; for FC16 only the start and
  quantity. FC23's summary is its read half alone.
- **Register meaning.** `modbus::registers` applies a `DeviceMap`
  (`register-model.v1`) as library code, and its report carries
  `physical_effect_verified: false` (`crates/protocols/src/claims.rs`). #14
  proposes the map file, device scope, two register spaces, half-open
  validity, FC23's write path, and the reasons `map_time_unknown`,
  `map_version_changed_within_transaction`, `no_map_version`,
  `map_scope_ambiguous` and `address_not_established`. The library already
  notes a field only partly inside the observed registers as incomplete
  (`model_field_not_fully_observed`) and gives it no value.
- **Time** is exact `(ticks, resolution, offset)`; `unix_ns` is null when the
  time is absent or not a whole number of nanoseconds
  ([ADR 0001](../adr/0001-evidence-policy.md) decision 2).
- **The workbench Timeline** is a packet-count bar chart over a bounded
  first-10,000-packet page ([GUI](../product/GUI.md)). No value chart exists.
- **DNP3 point maps** do not exist.

## Observations and interpretation

Each timeline row is one of these, and none implies the next:

| Kind | Source | Says | Does not say |
|---|---|---|---|
| `write_requested` | FC6, FC16 or FC23 write-half request fields | a request carried this value for this address | that the device accepted it |
| `write_acknowledged` | a paired echo (FC6: value; FC16: start and quantity) | a matching echo was observed | that the value took effect |
| `write_response_observed` | a paired FC23 normal response | the transaction was answered | a value echo; FC23 returns read data |
| `write_rejected` | a paired exception response | the device answered with this exception code | the device's state |
| `write_unconfirmed` | no response, or `response_may_lie_in_transport_loss` | no answer was observed | that none was sent |
| `value_reported` | a paired FC3, FC4 or FC23 read response | the device reported this value then | physical state |
| `change_observed` | comparable reported values before and after | the reported value changed | that a write caused it |

Every row keeps the raw wire words, register space and zero-based address, the
device scope, time with its basis, the pairing status, map identity and unit
when interpreted, coverage status, and #13 evidence references.

- Interpretations come from #14 unchanged, under its selection rules:
  - Scope first, then time. The most specific matching scope is chosen, and
    only its versions are searched, by the exact `unix_ns` of the request's
    first packet.
  - An expired specific map does not fall back to a less specific map that is
    valid then. The result is `no_map_version`, naming the specific scope.
  - A read response's values take the request's version only when the
    response's first packet has an exact `unix_ns` inside that version's
    interval. A timed request with an untimed response gives
    `map_time_unknown` for the response's values, unless the version is valid
    for all time. Written values depend only on the request's time.
  - Today's correlator never reaches that rule for a read response. A packet
    without an exact `unix_ns` is a flow anomaly (`packet_time_unavailable`),
    and both engines then judge every transaction in that flow
    `ambiguous_stream_context` (`crates/protocols/src/transaction.rs`). An
    untimed response therefore does not pair, and its values have no
    addresses (`address_not_established`). A written value still has its
    address from the request.
  - A field only partly inside the observed registers gets no value and is
    noted `model_field_not_fully_observed` over the observed octets. The
    fields wholly inside are interpreted.
- A value with a map reason is listed in a raw lane with that reason and is
  never plotted in engineering units.
- A new map version produces a new interpretation beside the old one, and
  #20's diff names it. Raw rows are byte-identical across map versions.
- Each row carries its exact time (ticks, resolution, offset) and basis, and
  `unix_ns` only when exact. A point's position on the axis is for display; its
  details and the export show the exact time.
- A unit the decoder did not frame (a gap or conflict inside it) has no typed
  value (#13). The timeline shows an undecoded marker with its layer-1 reason
  at the time of its first packet, or under unknown time.

## Chart rules

- **Series** are keyed by device scope, space, address, map version and unit.
  Different units, and incompatible map versions, are separate series on
  separate axes; a version change ends one series and starts another.
- **Requested and reported values are different series.** A setpoint request
  is never drawn as a measurement.
- **No invented samples.** Points are drawn as markers. A connector between two
  consecutive points of a series is optional, off by default, and never drawn
  across an unknown interval from #22, a chain gap, an undecoded marker or a
  time without coverage. There is no interpolation and no carry-forward.
- **Gaps are drawn.** Each #22 unknown interval and chain gap in a series'
  scope is drawn on the axis as a band with its reason. #8's coverage boundaries
  are drawn with their kind: an `informational` boundary does not break a
  series; a `reconstruction-limiting` or `pairing-limiting` one breaks it as a
  gap does.
- **Unknown time** rows are listed beside the chart, never placed on its axis.
- **Downsampling** keeps, per bin, the count, minimum, maximum, first and last
  points and a bounded page of the original row IDs. It never synthesizes a
  value.

## Configuration history

Per device scope, space and address, a write's status is one of `requested`,
`acknowledged`, `read_back` (a later `value_reported` at that address equals the
written raw value), `read_back_different`, or `unconfirmed`. A `read_back` or
`read_back_different` states the elapsed time since the write and every #22
unknown interval between the write and the readback.

A change is reported as observed only when a reported value before and after
exist for the same device scope, space, address and type, and both are raw
words or both interpreted under one map version. If an unknown interval lies
between them, the change states it. An acknowledgement alone never yields
`change_observed`.

## Pinned inputs

A timeline is built for one investigation snapshot (#18): its explicit input
revision set and the analysis and projection identities it names (#21's rows,
#22's quality view, the #14 map versions). The timeline's identity is a digest
of that snapshot, the implementation and the request: its query scope (device
scopes, register spaces, addresses and time range), its filters and its
downsampling parameters. It is never a bare revision number. Another snapshot,
or the same snapshot with another scope, filter or downsampling parameter,
gives another timeline; the earlier one stays resolvable. Page cursors and
point links carry the snapshot digest, and one presented under another
snapshot is refused with `snapshot_mismatch` (#18).

A #19 case that includes a timeline carries the case dependency closure behind
its points, in #19's categories, not only the selected field bytes:

- `cited_records`: the records holding the cited spans;
- `session_records`: every record of the session export the derivation read;
- `pairing`: the pairing of each transaction;
- `map`: the map versions applied, with their selection basis;
- `coverage`: the #22 coverage rows and #8 boundaries in the points' scope;
- `analysis`: the snapshot's analysis identity;
- `conflict`, when a point's value came from retransmitted bytes.

Without them a reviewer could verify the bytes but not reproduce a point or a
gap. A package whose manifest claims `reproducible_offline` or
`reproducible_with_sources` while one of these is absent is refused with
`closure_claim_unsupported`, naming the category.

## The fixture and profiles

`fixtures/semantics/modbus_setpoint_timeline.pcap` (new, built by
`scripts/make_semantic_fixtures.py`), with a versioned sample map: holding
register 100 is a u16 setpoint at 1/100 psi; input register 200 is a u16
pressure at 1/100 psi.

1. FC3 reads register 100: 2000 (20.00 psi).
2. FC6 writes 2500 (25.00 psi) to register 100; the echo follows.
3. FC4 reads register 200 periodically, on three TCP connections in turn. A
   capture gap removes several reads from the middle connection.
4. FC3 reads register 100 again: 2500.

Negative cases sit in the same chain: an unpaired FC3 response, a short read,
a conflicting retransmission of a value, records without timestamps, an FC23
with read start 100 and write start 7, and a request and response that fall in
two map versions. Records without timestamps sit in their own TCP connections,
so that their flow anomaly does not make the positive cases ambiguous.

The capture gap and the conflicting retransmission also sit in TCP connections
of their own. Modbus pairs nothing in a flow with transport loss: a gap, a
conflict, a reconstruction error or uncertain payload anywhere in the flow
makes each of its messages `transport_discontinuity` (`loss_blocks_pairing` in
`crates/protocols/src/modbus/pairing.rs`, `has_transport_loss` in
`crates/core/src/tcp/generation.rs`). So the reads on the gap's connection are
not paired or plotted, and the pressure series has points from the first and
third connections with the gap's band between them. The setpoint connection
(steps 1, 2 and 4) sends nothing during the gap, so its write is read back
across the gap with no loss in its own flow.

Map selection cases use their own sample maps, for device scopes the main map
does not cover:

- a timed FC3 request whose response has no timestamp: through the timeline,
  the read is `ambiguous_stream_context`, and the response's values are listed
  in the raw lane with `address_not_established`, uninterpreted and not
  plotted. The map selection step, given a paired read whose response has no
  exact `unix_ns`, returns `map_time_unknown`, and interprets the values when
  the version is valid for all time;
- a device-scoped map whose only version expired before the request, and a
  scope-spanning map valid at that time: `no_map_version` naming the device
  scope, and no value from the spanning map;
- a map with an f32 at holding registers 100–101 and u16 scalars at 102 and
  103, and a paired FC3 read of 101–103 (quantity 3, response byte count 6):
  the f32 gets no value and is noted `model_field_not_fully_observed` over
  register 101's octets; 102 and 103 are interpreted and plotted.

Pinned-input cases:

- a page cursor or point link made under one snapshot and presented under
  another: `snapshot_mismatch`, naming both snapshot digests;
- the same snapshot with another time range, filter or bin width: another
  timeline identity;
- a write read back across a #22 unknown interval: `read_back`, naming that
  interval and the elapsed time;
- a package that claims `reproducible_offline` with one map version removed:
  `closure_claim_unsupported` naming `map`.

- **Profile A (mandatory):** all data from checked-in synthetic captures and
  versioned sample maps; a JSON export, the workbench chart, and #19 case
  packages. No controller connection.
- **Profile C (later):** derived time-series projections in chosen storage,
  keeping exact timestamps, quality flags and evidence links.

## Risks

- A clean chart reads as ground truth. Markers by default, visible gaps, and
  separate series for requests are there to resist that.
- A wrong map gives wrong engineering values from correct bytes. Every point
  shows its map version and its raw value.

## What the external sources say

The roadmap notes that Nozomi Guardian tracks process variables over time
([Guardian process variables](https://technicaldocs.nozominetworks.com/guardian/latest/products/n2os/topics/process/c_n2os_process.html))
and that Zeek can log holding-register changes
([Zeek log files](https://docs.zeek.org/en/current/reference/zeekscript/log-files.html)).
The difference proposed here is that every point is reproducible from pinned
inputs and traceable to its original bytes.
