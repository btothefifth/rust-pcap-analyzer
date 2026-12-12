# Compare saved Zeek-style records offline

The [contract](../../tools/tests/fixtures/schema_samples/zeek-contract.v1.json)
describes a synthetic JSON consumer. It has no reviewed deployment inventory.
All fields are classified as different or missing. The reader rejects any
positive mapping until deployment evidence can be checked. Agreement means
the selected values in two supplied records compare equal. It does not
qualify a field or establish Zeek equivalence.

## Run the example

From the repository root use an empty workspace directory for this example.

```sh
ws=$(mktemp -d)
investigate() {
    python3 -B -m tools.desktop.workspace --workspace "$ws" \
      --capture-root fixtures/semantics --bin-dir target/debug "$@"
}
investigate import '{"path":"modbus_fc23_split.pcap","capture_point":"local"}'
pin=$(investigate refresh | python3 -c 'import sys,json; print(json.load(sys.stdin)["snapshot"])')
investigate search-transactions "{\"snapshot\":\"$pin\",\"mode\":\"complete\"}"
python3 -B -m tools.compare_zeek --workspace "$ws" --snapshot "$pin"
python3 -B -m tools.compare_zeek --workspace "$ws" --snapshot "$pin" \
  --saved tools/tests/fixtures/zeek
```

The first command after search prints the [projection](../schemas/zeek-projection.v1.schema.json).
The second prints the [comparison](../schemas/zeek-comparison.v1.schema.json).
The saved example expects two agreements, one connection and one FC23 write.
These logs were constructed from synthetic native observations to test the
comparison logic. No Zeek binary, server or external process is invoked
by the comparison. The operator must close other workspace owners first.

## What the two logs mean

* Each final ledger entry yields one connection. A snapshot, input and
  session determine a local `uid`. Initiator and responder packet counts
  follow the ledger. Zeek can flip direction. The comparison reports
  disagreements and does not infer `conn_state`, `history` or `missed_bytes`.
* Default committed replays yield one Modbus row per observed register
  write request (FC6, FC16 or the write half of FC23). Repeated words
  share the request reference. The replay key and bundle digest point to
  native evidence. Connections without such a replay report pending coverage.
* The saved directory contains `run.json` with configuration and SHA-256
  digests of `conn.ndjson` and `modbus.ndjson`. This example uses a selected,
  enriched field set. It does not take an arbitrary stock Zeek log. The
  connection includes a string `capture_point`, packet `scope`, Community ID
  v1, `ts` and optional `duration` as JSON numbers in seconds. The reader
  rejects fractional nanoseconds. The saved Modbus log uses a numeric
  function and the same `uid` as its saved connection.
* The comparison matches Community ID, capture point, all supplied scope
  components and overlapping time intervals with inclusive `window_ns`
  tolerance. Unknown scope components permit suggestions only. A partial
  scope, uncertain timestamps, or multiple candidates in either direction
  prevents a positive match. No cross-tool comparison uses `uid`.
  Transaction IDs select candidates within matched connections. A reused
  identifier is ambiguous. Candidate keys identify native connection UIDs
  or Modbus request references.
* A run must match the contract configuration including checksum mode.
  The example declares `ignore_-C`. No deployment measurement exists for
  either mode. Native gap counts cannot substitute for Zeek missed bytes.
  The test keeps a synthetic UDP packet with an invalid checksum.

The comparison accepts up to 4,096 log rows, 64 KiB per line and 8 MiB
combined. Projection and comparison each bound output to 4,096 rows
and 8 MiB, with 100,000 connection comparisons and a cooperative 60 second
deadline per stage. The existing workspace limits bound input and replay
artifacts. Exceeding a limit fails the operation.

The deployment version, packages, scripts, filters, renamed and added fields,
joins, detection dispositions, timing tolerances and owner approval are
still needed. TSV, actual deployment proof, and Zeek connection-state and
retransmission heuristics remain outside this synthetic comparison.
