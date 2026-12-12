# Communication topology

Open the graph in the investigator after refreshing the workspace. Every
edge describes captured communication. A missing edge cannot establish a
disconnection. An endpoint outside a selected interval can still have
unknown coverage. Follow the [quality view](QUALITY.md) for the input.

## Follow a session

After the [workspace example](INVESTIGATOR.md), export the graph from the
same pinned snapshot. Use the CLI with the desktop server stopped.

```bash
pin=$(python3 -c 'import json,sys;print(json.load(open(sys.argv[1]))["snapshot"])' "$demo/snapshot.json")
"${ws[@]}" topology "{\"snapshot\":\"$pin\"}" > "$demo/graph.json"
edge=$(python3 -c 'import json,sys;g=json.load(open(sys.argv[1]));print(json.dumps(dict(snapshot=g["snapshot"],edge=g["edges"][0]["link"])))' "$demo/graph.json")
"${ws[@]}" topology "$edge"
```

The authenticated workspace route accepts the same request at
`/api/workspace/topology`. The [export](../schemas/topology-export.v1.schema.json)
names the snapshot, builder, annotation revision and quality digests.
Use the edge link unchanged. It binds the filters and contributing session
and replay identities. A new replay can invalidate a link even under the
same snapshot. Reopen the graph if contributions change. Pass a returned
session link as `link` alongside `edge` for its available
[transaction rows](../search/TRANSACTIONS.md). Run the default replay job
for a session to obtain decoded fields and their evidence.

A node retains its observed address, capture point and packet scope.
Service identities also distinguish transport, port and decoded unit ID.
Direction counts describe packets. The default initiator is the first
observed sender. Only consistent [opening evidence](../history/OPENING.md)
can upgrade that to an opening SYN. Opposite initiators leave the aggregate
direction unknown. Neither direction proves a device role.

An observed Modbus function identifies the protocol even for exchanges
without register values. As in transaction search, `vlan` matches exactly
one tag (0–4095). Use `scope` to match a stacked VLAN.

Filter by `time_ns` (half-open), `scope`, `capture_point`, `vlan`,
`protocol` or `device`. Use `list_unknown` for untimed sessions. Edges
sort by descending session count and then ID. Check the overflow counts
before interpreting the visible subset. The default view shows at most
100 nodes and 100 edges. Each limit can rise to 500. Drill-down defaults
to 50 entries per page with a maximum of 200. Use `offset` to continue.
The graph accepts up to 65,536 indexed sessions.

## Operator annotations

Use `annotate` with the current snapshot and complete `labels` and
`assets` arrays. The service assigns the revision. See the
[annotation schema](../schemas/asset-annotations.v1.schema.json).
A label attaches names, roles and aliases to an observed endpoint. An
asset candidate lists endpoints and an explicit half-open validity interval
in nanoseconds. A shared address alone cannot identify a device behind NAT.

Read `annotations` under the returned snapshot. Refresh keeps this selection.
To change it, use `select-annotations` with the current snapshot
and a revision string. Revision `"0"` selects no labels. Each selection
preserves prior snapshot identities. A case can pin a revision and its
digest. The `delete-annotations` operation refuses pinned and current
revisions. Removing an unpinned revision can make older views unavailable.
