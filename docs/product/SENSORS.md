# Compare observations at independent capture points

A comparison keeps each receipt, packet ordinal, clock, session and transaction
verdict local to its capture point. A candidate means that two observations
agree under the chosen comparison. It establishes neither physical identity
nor causation. No stream receives bytes from another input.

## Run locally

Use the [workspace CLI](INVESTIGATOR.md) with two independently imported
chains or two captures with different declared capture points. Run `refresh`
after importing. The following Python example uses the same workspace API.
Replace the example names, bounds and offsets with supported operator statements.
The inputs and clocks are inline documents. No clock or profile field opens a file.

```python
status = workspace.call("status", {})
points = {item["capture_point"]: item["input"] for item in status["inputs"]}
profile = dict(
    schema="pcap-evidence.correlation-profile.v1",
    inputs=[points["A"], points["B"]], reference="A",
    basis="transport_segment", window_ns="1000", candidates=16,
    scope_equivalences=[],
)
clocks = [
    dict(schema="pcap-evidence.clock-model.v1", capture_point=name, reference="A",
         intervals=[dict(start_ns="0", end_ns="1800000000000000000",
                         offset_ns=offset, uncertainty_ns="20",
                         basis="operator statement for this synthetic example")])
    for name, offset in [("A", "0"), ("B", "-100")]
]
request = dict(snapshot=status["snapshot"], profile=profile, clocks=clocks)
result = workspace.call("correlate-sensors", request)
frozen = workspace.call("sensor-correlation", dict(version=result["version"]))
```

The CLI accepts the same JSON request. Use a snapshot digest from `refresh`
or `status`. A chain revision by itself cannot identify an investigation.
Select two to eight distinct named points. Each pair is compared separately.
The [profile](../schemas/correlation-profile.v1.schema.json) requires exact
session scope equality by default. To declare an equivalence, add one object
to `scope_equivalences` mapping point names to the complete observed scopes
from the members, including interface, VLAN list and tunnel path. No basis
translates endpoint addresses.

Each [clock](../schemas/clock-model.v1.schema.json) uses sorted, disjoint raw
nanosecond intervals `[start_ns, end_ns)`. The reference also requires an
explicit model with zero offset. Signed offsets are added to raw times.
Each side widens its own interval by its uncertainty. A separation greater
than the profile window excludes a match. Raw ticks, resolution (PCAPNG
encoding) and offset in seconds remain visible. A missing model or validity
gap yields `clock_unknown`. An observation without exact nanoseconds yields
`time_unresolved`. In either case key matches remain unresolved. Only
strictly separated intervals of two timed members establish order.

## Read the comparison

The [result](../schemas/sensor-correlation.v1.schema.json) binds the snapshot,
per-input receipt sets, quality view digests, profile, clocks, builder and
ordered groups. A change in available replay evidence can change the quality
digest. Earlier versions remain readable by digest.

- `session` compares scoped endpoints, transport, Community ID and time extent.
- `transport_segment` compares directed ports and addresses, TCP sequence,
  acknowledgement and flags or UDP length, then hashes the transport payload.
- `ip_packet_exact` uses the same key and hashes the whole IP datagram.
  Both packet bases support direct TCP and UDP over unfragmented IPv4 or
  IPv6 without extension headers. The reader checks each original record
  against the receipt-bound range index and checks the source digest.
- `transaction` compares Modbus transaction ID, unit and function, followed
  by role-specific typed fields from independent native evidence bundles.
  Each side retains its own pairing verdict. Use the member link with `open`
  to inspect the original bundle.

Check each input's `excluded` counts before interpreting absence. Unassigned
packets, unsupported packet layouts and sessions without a comparable
Modbus transaction have separate counts. A changed digest under the same
key gives `contradictory`. Several matches give `ambiguous` with per-pair
statuses. Groups with overlapping candidate sets can share members. Use
member IDs to count distinct observations. `candidates_exceed_budget`
shows a canonical prefix and sets `more`. An out-of-window key or unrelated
conversation gives `no_candidate`.

A missing role or packet within matching conversations can give
`partial_visibility`. Check `missing_at` and `visibility`. The
[quality view](QUALITY.md) limits coverage for reconstruction boundaries
under every basis and for pairing boundaries under transactions. Informational
boundaries impose no restriction. Missing members and gaps without precise
times conservatively limit coverage across the affected input or scope.
`not_observed_in_covered_interval` describes indexed observations within
the capture extent and available quality evidence. It cannot prove absence
on the wire or at an endpoint.

## Limits and cases

Optional request `limits` can lower the 24-hour `window_ns` maximum,
16 MiB canonical `output_bytes` or 2,000,000 `comparisons`. Defaults for
`groups`, `state_bytes` and `time_ms` are 4,096, 64 MiB and 60,000.
Their maxima are 16,384, 128 MiB and 120,000. State charges canonical
inputs, quality reports, observation data and match records. Interpreter
overhead and temporary native work use separate workspace limits.
Time checks are cooperative. Native calls have their own timeout.
Cancellation or run-wide exhaustion aborts before publication. The separate
profile cap is 1–256 candidates.

For a self-contained `case-export`, add
`"correlation":{"version":"…","group":"…"}` to a selection containing a
member link. For transactions select that member's bundle. The case
includes the group citation, result, profile and each clock model under
`correlation`. Verification checks their digests and selected link. Native
reproduction covers the selected sensor finding. The comparison remains a
frozen projection, with other sensors' original records referenced through
their own receipts. `delete-sensor-correlation` takes a version and records
`retained_pinned_by_case` for a held result. Local tests use synthetic
captures only. Real clock accuracy and throughput remain unqualified.
