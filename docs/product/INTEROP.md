# Follow saved observations to local evidence

A [saved observation](../schemas/external-observation.v1.schema.json) is an
external claim. A link identifies local evidence worth checking. Neither an
external function name nor a packet count changes a local decode, transaction
verdict or evidence reference. The adapters read operator-selected files
offline. No stored value is opened as a path or URL.

## Local CLI example

Start at the checkout root with the debug binaries from the
[workspace walkthrough](INVESTIGATOR.md). This example uses only synthetic
fixtures. It imports a two-member chain, indexes one member at a second point,
then selects a session using a saved Zeek record. Keep the workspace directory
to reopen the links.

```bash
demo=$(mktemp -d)
ws=(python3 -B -m tools.desktop.workspace --workspace "$demo/workspace"
    --capture-root "$PWD" --bin-dir "${CARGO_TARGET_DIR:-target}/debug"
    --disk-bytes 536870912)
"${ws[@]}" import '{"path":"fixtures/rotated/modbus/chain.json"}'
"${ws[@]}" import '{"path":"fixtures/rotated/modbus/1.pcap","capture_point":"second"}'
"${ws[@]}" refresh > "$demo/snapshot.json"
request=$(python3 -B - "$demo" <<'PY'
import json, sys
pin = json.load(open(sys.argv[1]+"/snapshot.json"))["snapshot"]
folder = "tools/tests/fixtures/interop/"
print(json.dumps(dict(snapshot=pin, system="zeek", version="1", log="conn",
    path=folder+"conn.ndjson", sensor_map=json.load(open(folder+"map.json")))))
PY
)
"${ws[@]}" import-observations "$request" > "$demo/observations.json"
python3 -B - "$demo" <<'PY'
import json, pathlib, sys
root = pathlib.Path(sys.argv[1])
item, = json.loads((root/"observations.json").read_text())["observations"]
assert item["status"] == "linked"
candidate, = item["candidates"]
pin = item["snapshot"]
selector = dict(input=candidate["input"], sessions=[candidate["session"]])
(root/"pivot").write_text(json.dumps(dict(snapshot=pin, link=candidate["link"])))
(root/"search").write_text(json.dumps(dict(snapshot=pin, selector=selector, mode="complete")))
(root/"export").write_text(json.dumps(dict(snapshot=pin, format="ndjson", **selector)))
PY
"${ws[@]}" resolve-evidence-link "$(cat "$demo/pivot")" > "$demo/session.json"
"${ws[@]}" search-transactions "$(cat "$demo/search")" > "$demo/rows.json"
"${ws[@]}" evidence-export "$(cat "$demo/export")" > "$demo/receipt.json"
read_request=$(python3 -B - "$demo" <<'PY'
import json, sys
receipt = json.load(open(sys.argv[1]+"/receipt.json"))
print(json.dumps({k:receipt[k] for k in ("sha256","format")}))
PY
)
"${ws[@]}" read-evidence-export "$read_request" > "$demo/decoded.json"
```

The export receipt's `file` is relative to the workspace. It also gives the
file digest, format and row count. The reader checks this digest and the
ordered row digest before returning the decoded document. The guarded
loopback routes `/api/workspace/resolve-evidence-link` and
`/api/workspace/read-evidence-export` take the same requests. The
[desktop](INVESTIGATOR.md#compare-observations-in-the-desktop) also exposes
`import-observations` and `evidence-export`. Its forms support one external
sensor mapping at a time. Use the CLI for detailed interface mappings and
custom CSV field lists.

## Input contracts

- `system="arkime"`, `version="7"`, `log="sessions"` accepts saved JSON with
  a `data` array or a bare array. Supply `id`, `source.ip`, `source.port`,
  `destination.ip`, `destination.port`, `ipProtocol`, `firstPacket` and
  `lastPacket` in milliseconds. The adapter also reads nested endpoint
  objects. `node` names the sensor. See the
  [saved example](../../tools/tests/fixtures/interop/arkime.json).
- `system="zeek"`, `version="1"`, `log="conn"` or `"modbus"` accepts one
  JSON object per line. Version 1 names this adapter's saved-field contract.
  Each record supplies `uid`, `ts`, the two `id.orig_h` / `id.resp_h`
  addresses and `id.orig_p` / `id.resp_p` ports. Connection rows require
  `proto`. Modbus defaults to TCP. Use decimal seconds with at most nine
  fractional digits for `ts` and optional `duration`. Decimal number lexemes
  are retained as strings to preserve trailing zeros and precision.
- Supply a [sensor map](../schemas/sensor-map.v1.schema.json) with `bindings`
  from external names to local `capture_point`. A binding can constrain the
  `epoch` and `revision` or map `interfaces` from port names to logical
  integers. Use request `sensor` for records that omit a sensor. Supply
  `scope` or individual scope keys such as `interface`, `vlans` and
  `tunnel_path`. An empty path asserts an empty path. Omission leaves it
  unconstrained. Set `packets_retained` to false for a known metadata-only
  record. The importer never infers retention from a count.
- Results keep the source SHA-256 and one-based record position. Unknown
  fields stay visible as `unsupported`. Unknown adapter versions give an
  unsupported observation. A malformed supported file fails as a whole.

Matching uses TCP or UDP, both endpoints in either direction, point, stated
scope, Community ID when both sides have one, and overlap with the local
session's exact times. A time unit of N nanoseconds allows N−1 nanoseconds
of uncertainty plus optional nonnegative `tolerance_ns` (default zero, at
most one day). Locally untimed sessions carry `time_unresolved`.
`ambiguous` lists all candidates, and `count_differs` preserves differing
packet counts. Inspect `excluded` for scope, Community ID and time conflicts.
An unmapped sensor returns `no_candidate` with separate unlinked suggestions.
An explicit point or revision outside the snapshot can give `outside_snapshot`.
A record outside known coverage gives `capture_not_imported`.

## Evidence exchange and limits

Each [link](../schemas/evidence-link.v1.schema.json) binds the local workspace
location, snapshot, input, receipt set, session and basis. Moving the workspace
changes the location binding. Resolving a session performs a fresh verified
range export. Transaction and value-reference links require the committed
default replay manifest, verified original records and the pinned row builder.
A cache eviction can require a new replay. Search catalogs are dispensable.
Links carry integrity digests. They do not authenticate the external producer.

The [v1 export](../schemas/evidence-export.v1.schema.json) defaults to JSON.
NDJSON puts the header on line one and one row on each subsequent line.
The schema describes the assembled document. Filter by `input`, `sessions`
and `kinds` (session, transaction, coverage, quality). Chains use the latest
cumulative session segment. Transactions cover available verified Modbus
register rows. Coverage distinguishes pending sessions, so run a complete
transaction search first when needed. Quality covers the entire selected
input. Optional `cases` are local case-manifest digests under this snapshot.
Reproduction requires the [case package](../cases/PACKAGES.md). The export
carries no case dependency closure.

| Format | Selection and losses |
| --- | --- |
| JSON, NDJSON | All selected native fields, links, typed values and references. No external claims or raw packets. |
| CSV | Choose exactly one kind and an explicit `fields` list of scalar columns. All unselected fields and row links are omitted. Nested values fail. The first row carries the format ID and JSON metadata, the second lists columns, and each data cell contains a JSON scalar. |

The [field table](../../tools/tests/fixtures/interop/fields.json) enumerates
the CSV policy for each native schema. No third-party field equivalence is
claimed. Local tests use saved synthetic inputs. They do not qualify any
deployed sensor, Arkime or Zeek installation.

Optional `limits` lower the defaults of 8 MiB `file_bytes`, 4,096 `records`,
256 `candidates` per record including suggestions, 2,000,000 tuple-bucket
`comparisons`, 8,192 exported `rows` and 16 MiB `output_bytes`. Workspace
document, replay and disk limits still apply. A failed import publishes no
partial observations.
