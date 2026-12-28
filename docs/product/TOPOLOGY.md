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
names the snapshot, builder, annotation revision and quality digests. If a [damaged or
unchecked capture](DEPLOYMENT.md#when-a-stored-file-is-damaged) is concerned, it has the layout
[`v2`](../schemas/topology-export.v2.schema.json), which says so and is otherwise the same.
Use the edge link unchanged. It binds the filters and contributing session
and replay identities. A new replay can invalidate a link even under the
same snapshot. Reopen the graph if contributions change. Pass a returned
session link as `link` alongside `edge` for its available
[transaction rows](../search/TRANSACTIONS.md). Protocols, units and rows are
known for sessions that a transaction search or a replay job has decoded. A
session that is divided has the rows of its decoded
[parts](../search/TRANSACTIONS.md#long-connections), whose number is in `parts`.

A node retains its observed address, capture point and packet scope.
Service identities also distinguish transport, port and decoded unit ID.
Direction counts describe packets. The default initiator is the first
observed sender. Only consistent [opening evidence](../history/OPENING.md)
can upgrade that to an opening SYN. A transaction search keeps that evidence, so it outlives
the replay result. A divided session has none. Opposite initiators leave the
aggregate direction unknown. Neither direction proves a device role.

An observed Modbus function identifies the protocol even for exchanges
without register values. As in transaction search, `vlan` matches exactly
one tag (0–4095). Use `scope` to match a stacked VLAN.

Filter by `time_ns` (half-open), `scope`, `capture_point`, `vlan`,
`protocol` or `device`. Use `list_unknown` for untimed sessions. Edges
sort by descending session count and then ID. Check the overflow counts
before interpreting the visible subset. The default view shows at most
100 nodes and 100 edges. Each limit can rise to 500. Drill-down defaults
to 50 entries per page with a maximum of 200. Use `offset` to continue.
A map has at most 65,536 sessions, counted [after the filters](#common-neighbors-and-two-hops).

## Name a device

In the desktop, choose **Device names → List devices**, enter a name and
optionally other names, and choose **Save name**. Clear the name to remove it.
Search and questions accept these names in any letter case.

`endpoints` lists the observed addresses of a snapshot with their capture point,
packet scope and session count. `services` holds the TCP ports on which another
address sent them the first observed packet. That does not show that they
answered. The request takes an optional `address`. It returns up to 500 rows and
the `total`. Named endpoints come first and are always included, and
`annotations` holds the current names.

```bash
"${ws[@]}" endpoints "{\"snapshot\":\"$pin\",\"address\":\"192.0.2.2\"}"
```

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
digest. The new names can include devices that are not in the captures any more, if they had a name
before. A device that never had one must be in the captures.

### Label sets

Every edit writes all names again as a new set, a file in `investigation/annotations/` of at most 1 MiB. These sets only grow: no
program and no `discard-snapshots` removes one, because nothing else has these names. For example, 40 edits of 1,000 names need about
11 MB, and each `verify-workspace` and backup reads all of it. List the sets, then name those to remove:

```bash
"${ws[@]}" annotation-sets '{}'
"${ws[@]}" remove-annotation-sets '{"revisions":["1","2"]}'
```

The list has the `bytes` of each set, how many `labels` and `assets` it has, up to five of its `names`, and whether its file is `damaged`.
`held_by` says what uses it: `snapshots` with their number, a `case` or `next_snapshot`, which is the one after the last snapshot was
discarded. A saved case that nobody can read (`damaged_case`) holds every set. If any chosen set is in use, nothing is removed
(`annotation_set_in_use`). To free one, first [discard its snapshots](INVESTIGATOR.md#free-space-from-old-snapshots). Removing cannot be
undone. The number of a removed set is never used again.

If there is no current snapshot, because the last one was discarded, choose the set of the next one with `"snapshot":null`:

```bash
"${ws[@]}" select-annotations '{"snapshot":null,"revision":"2"}'
```

A set that is lost or damaged [does not stop the workspace](DEPLOYMENT.md#what-a-workspace-goes-on-without).

## Common neighbors and two hops

Use the existing workspace command or authenticated `/api/workspace/graph-query`
route. With the example graph above, pick an observed endpoint as the start.

```bash
request=$(python3 -c 'import json,sys; g=json.load(open(sys.argv[1])); print(json.dumps(dict(schema="pcap-evidence.graph-query.v1", snapshot=g["snapshot"], operation="two_hop", start=g["edges"][0]["a"], filters={}, limits={"results":25})))' "$demo/graph.json")
"${ws[@]}" graph-query "$request"
```

The request requires `schema`, `snapshot`, `start` and `operation`. Set
`operation` to `common_neighbors` and add a distinct `target` endpoint ID to
find shared neighbors. Both IDs are observed endpoints. The optional
`filters` object accepts the same six topology filters. A device filter
applies to each edge before expansion. Every hop stays within its observed
capture point and packet scope. Different inputs at the same point and scope
can contribute separate edges, each with its own input and session link.

`two_hop` returns distinct endpoints reachable by a simple path of exactly
two edges, excluding the starting endpoint. An endpoint may also have a
direct edge. `common_neighbors` returns the distinct middle endpoints.
Each row carries the first witness path in lexical order by neighbor and
edge ID. Follow either `witnesses[].edge` through `topology` for all its
contributors, then supply the associated `link` to inspect a replay.
The traversal uses the full scoped graph, independent of display limits.

Each hop shows the first contributing session in membership order. The
timestamp is a recorded session boundary inside the window, or null when
neither boundary qualifies. Session overlap does not establish continuous
activity. Path order stays ambiguous. These are undirected associations,
with no assertion of a route or temporal sequence. `coverage` summarizes
gaps, unknown extents and replay omissions per input, even outside the
filter. If the [quality view](QUALITY.md#inputs-limits-and-evidence) of an input
exceeds its limits, its digest in `quality` is null. Then only missing files and
replays are known for that input, and lost packets are not. Consult `quality` for precise intervals. Verification covers the
pinned ledgers and available replay manifests. Use `evidence` for a
separate source-record and reproduction check.

| Optional limit | Default | Maximum |
| --- | ---: | ---: |
| `visited_edges` | 8,192 | 65,536 |
| `expansions` | 512 | 4,096 |
| `nodes` in the distinct result set | 4,096 | 16,384 |
| `results` returned | 100 | 500 |
| `time_ms` | 5,000 | 60,000 |

A result limit returns an exact `overflow` count. Other exhausted budgets
fail with `view_limit`. The deadline is cooperative between input checks,
grouping and expansion steps. An in-flight native call keeps its own timeout.
Session and document limits still apply. A map or a traversal has at most 65,536 sessions, and only
those count that the filters leave: with more, choose a period or a device. A session outside the period does not count, but if a file is missing,
its addresses stay in the map without edges, and these can be at most 131,072. The traversal holds one set of
result IDs and at most two edge iterators. It never stores the full path
cross product.

The workspace caches one in-memory view with both endpoint directions,
ordered edge membership and separate untimed observations. Each call
reopens the pin, checks the producers and rebuilds quality including replay
manifests. Snapshot, annotations, filters, ledger dependencies or quality
changes replace the view. A freshly replayed or evicted contributor can
invalidate an old link with `projection_changed`. Reopen the graph to get
the new membership. A builder mismatch requires `refresh`. Older pins and
evidence remain intact. Restarting the workspace discards the cache.

## Local comparison

```sh
mkdir -p out/portable-graph
timeout 180s prlimit --as=1073741824 -- python3 -B -m scripts.bench_graph --million > out/portable-graph/graph.json
timeout 120s prlimit --as=1073741824 -- python3 -B -m scripts.bench_graph_workspace --bin target/release --scratch out/portable-graph > out/portable-graph/workspace.json
```

The first command runs in memory. Omit `--million` for the smaller scales.
One Linux run with SQLite 3.46.1 and Python 3.14.4 interleaved four plans on
100 seeded starts per scale. Each result matched independent sets for the
distinct neighbors within one or two hops. All scales shared 20,000 unordered
pairs among 4,000 integers, including four busy entities. The two SQL joins
used the endpoint index for the second hop. No join order was forced.

| Occurrences | Ordinary join µs | Distinct neighbors first µs | Pair table µs | Packed adjacency µs | Pair break-even | Adjacency break-even |
| ---: | ---: | ---: | ---: | ---: | ---: | ---: |
| 20,000 | 40.0 | 39.5 | 40.9 | 6.8 | None | 277 |
| 60,000 | 142.5 | 66.6 | 42.6 | 8.5 | 297 | 171 |
| 1,000,000 | 24,603 | 584.5 | 66.6 | 18.1 | 98 | 104 |

Times are means. Break-even counts divide the build time by the mean saving
over the distinct-neighbors join and round up. Recurring full replacements
raise those thresholds. At the largest scale, charging one replacement took
the pair table from 98 to 229 queries and adjacency from 104 to 201. The pair
table added 454,656 SQLite bytes and adjacency used 460,756 Python bytes.
The million-row study runs outside desktop limits. It measures undirected
integer operations only. It cannot establish chronology or service latency.

The second command uses the real alpha fixture and workspace. Across four
paired requests, mean two-hop time was 7.72 ms rebuilding versus 6.96 ms
reusing a view. Grouping took 1.02 ms versus under 0.01 ms. Quality and
replay preparation still took about 3.8 ms. Eleven distinct windows each
required a rebuild. A replay through verified evidence took 228 ms. The
earlier display-only control returned eight edges and ten nodes in 7.1–11.2 ms
across eight calls. The two operations answer different questions. These
correlated local samples establish neither a tail latency nor a production
target. Keep the local index. No demonstrated variable-depth workload
justifies a graph server. See [retention costs](../search/COSTS.md) for
the replay experiment and rate assumptions.
