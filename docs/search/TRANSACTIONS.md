# Search register observations

Use a snapshot to ask which observed Modbus requests wrote a particular
value. A match establishes the bytes sent. It cannot establish a device's
state. For the single-file example below, use a fresh workspace and the
default workspace binaries built by the [offline demo](../product/INVESTIGATOR.md).

```bash
root=$(mktemp -d)
ws=(python3 -B -m tools.desktop.workspace --workspace "$root/ws"
    --capture-root fixtures/semantics --bin-dir "${CARGO_TARGET_DIR:-target}/debug")
"${ws[@]}" import '{"path":"modbus_transaction_search.pcap","capture_point":"local"}'
pin=$("${ws[@]}" refresh '{}' | python3 -c 'import json,sys;print(json.load(sys.stdin)["snapshot"])')
query='{"operation":"write","address":100,"value_gt":2500,"server":"192.0.2.2","server_port":502,"unit_id":1,"vlan":10}'
"${ws[@]}" search-transactions "{\"snapshot\":\"$pin\",\"mode\":\"complete\",\"where\":$query}" > "$root/page.json"
ref=$(python3 - "$root/page.json" <<'PY'
import json, sys
page = json.load(open(sys.argv[1]))
assert page["counts"]["matched"] == 3
assert page["counts"]["evaluated_with_undecoded_regions"] == 3
print(json.dumps(dict(snapshot=page["snapshot"],key=page["rows"][0]["analysis_key"])))
PY
)
"${ws[@]}" open-job "$ref" > "$root/evidence.json"
```

The three matches come from FC6, FC16 and the write half of FC23.
Two other sessions have missing and conflicting bytes. A third uses a port
that does not say which side is the server, so its messages have no known
role (`message_role_unknown`). All 14 sessions were evaluated. Coverage is still incomplete. Follow the row's
`value_reference` and `address_reference` in the verified replay bundles
to see how the item was decoded. A read with no usable request can have
a value and no address. See the [predicate reference](TRANSACTION_PREDICATES.md).

## Candidates and coverage

The workspace CLI and the authenticated desktop POST routes
`/api/workspace/search-transactions` and `/api/workspace/open-job` share one
service. Provide a snapshot and optionally these inputs.

- `selector` narrows the candidate list using the snapshot's session records.
  It accepts an input ID, a list of session IDs (`sessions`), exact packet
  `scope`, endpoint `tuple`, either endpoint's `port`, or half-open `time_ns`
  bounds as two decimal strings. Repeated segments of one session have
  cumulative counters. Unknown packet times keep the session eligible.
  A port selection sets `narrowed_by_port_rule`. Without one, every TCP port
  remains eligible regardless of the application probe.
- `relation` selects what `where` tests and what a row is. `items`
  (default) has one row per register or coil. `exchanges` has one row per
  request with its response, whatever the function, and one per response
  without a request. Use it to find an unanswered or rejected request, a
  diagnostic function, or which client spoke to a server.
- `where` tests individual rows. Conditions are evaluated after
  candidate selection. Interpretations have their own relation keyed by
  wire item and map version. They do not overwrite addresses or values.
- `available` (default) uses verified local results only. `complete` runs
  missing sessions within budget. A coverage record names each session,
  epoch, revision, analysis key and receipt set. Missing results are pending,
  older projections with different analysis keys are stale and failures
  carry a reason. Counts cover the query before paging. Missing predicate
  values are counted separately from undecoded regions. A rotated file that
  its chain declares and the workspace lacks appears in `missing_members`
  and keeps every answer over that chain incomplete.
- `limits` defaults to 512 candidates, 4096 output rows, 64 replay jobs,
  134217728 replay bytes and 60000 milliseconds. Its keys are `candidates`,
  `rows`, `replay_jobs`, `replay_bytes` and `time_ms`. A spent allowance
  yields incomplete coverage and identifies the exhausted dimension.
  Replay bytes cover newly committed manifests and their files. Time is
  checked between candidates and by the replay worker at its checkpoints.
  A session too large for one replay is `unavailable` with the reason
  `replay_limit`. The other sessions are still searched. That point is near
  2,500 single-register transactions in one connection.
- `page_size` defaults to 100 and is capped at 200. Pass `next_cursor` back
  as `cursor` with the same query. Order follows capture point, epoch,
  revision, session, first frame, item ordinal and row ID. A changed
  snapshot, projection manifest or session coverage requires a restart.
The cursor binds the available sessions, including changes after eviction.
Pass the cursor through unchanged.

## Storage and rebuilding

The local SQLite file `investigation/search.v1` is disposable. Each view
identifies the snapshot, analysis options and row builder. A transaction
commits the coverage, wire rows, exchanges, interpretations and manifest
together.
Cancellation rolls that transaction back. Complete replay artifacts can
survive and are verified before reuse. The database has a 256 MiB limit.
It retains up to eight projections and reclaims other views when half
the space is in use. A full database can return `retry` after clearing
other views. Rebuilding uses the original replay results.
With the workspace closed, deleting the projection leaves the receipts,
cases and results intact. Rerun the same selection to rebuild from those
inputs. A cursor remains valid when the rebuilt manifest and coverage match.

This is the local profile. The existing event analytics schema is unchanged.
No external search service is needed.
