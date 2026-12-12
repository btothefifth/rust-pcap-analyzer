# Portable evidence cases

A case preserves observations and the inputs behind a finding. The receiver
can check individual records and derived values without the sender's search
service. An independently supplied manifest digest can establish that the
receiver got the expected revision. The archive has no signature. A sender
who changes every input and recomputes every digest can produce a different,
internally consistent case.

## Send one session to a clean workspace

Follow the [offline demo](../product/INVESTIGATOR.md) through refresh. Keep
the same Bash variables. Stop the server before using the CLI. The example
uses the fixture oracle to identify the session in the result page.

```bash
pin=$(python3 -c 'import json,sys;print(json.load(open(sys.argv[1]))["snapshot"])' "$demo/snapshot.json")
"${ws[@]}" query "{\"snapshot\":\"$pin\"}" > "$demo/page.json"
request=$(python3 - "$demo/page.json" <<'PY'
import json, sys
page = json.load(open(sys.argv[1]))
target = json.load(open("fixtures/rotated/modbus/expected.json"))["sessions"]["target"]
row, = [r for r in page["sessions"] if r["identity"] == target["identity"]]
print(json.dumps(dict(snapshot=page["snapshot"], include_raw_bytes=True,
                      selections=[dict(link=row["link"])], note="Read across rotations")))
PY
)
"${ws[@]}" case-export "$request" > "$demo/case.json"
package=$(python3 -c 'import json,sys;print(json.load(open(sys.argv[1]))["file"])' "$demo/case.json")
cp "$demo/workspace/$package" "$demo/captures/received.zip"
python3 -B -m tools.desktop.workspace --workspace "$demo/receiver" \
  --capture-root "$demo/captures" --bin-dir "$bin" \
  case-import '{"path":"received.zip"}'
```

This example reports `integrity_only`. To check the revision, add
`expected_manifest_sha256` to the import request using a digest received
through a trusted channel. The receiver needs no search catalog. Only
installed local producers matching the recorded executable digests may
run. Supply `"reproduce":false` to check the records, the range indexes
and the stored derivations without launching a producer.

## Choose what to include

- The default `self_contained` mode requires `"include_raw_bytes":true`.
  Each finding stores a session PCAPNG, the session manifest, original
  records with their metadata, replay output, receipts, indexes and the
  transaction bundle. `full_sources` also includes whole objects for audit.
  A source version is bound as declared in its receipt.
- `references_only` excludes original record bytes. Supply an optional
  `sources` object at import, keyed by SHA-256 of the canonical object
  identity and valued by capture-root-relative file name. An unavailable
  source and a record with invalid bytes are reported separately.
- `selected_records` requires the same raw-byte acknowledgement. The receiver
  can verify the cited records but cannot reproduce a whole transaction
  from this slice. The [closure rules](CLOSURE.md) describe the distinction.
- Omitted payload still leaves sensitive values, addresses, timestamps, sizes
  and hashes. Declaring `"external":true` requires `"acknowledge_sharing":true`.
  Nothing is uploaded. Case operations run in the CLI or library only.

Each selection takes a result `link`, an optional original `query`, and a
`bundle_sha256` when multiple bundles match. Specify `citations` to restrict
the cited references and `register_map` to include a map from the capture
root. Verification checks the map bytes separately from the stored
interpretation and its wire references. A record coordinate gives its path
in the package, the export frame and the original version, frame and offset.

## Retain or revise

`case-verify` takes `manifest_sha256`. Pass the sender's `pin` as well to
check the local dependencies separately from the archive. `case-revise`
takes the digest and a new `note`. The resulting case links its predecessor
and preserves every observation member. A revision pins its inputs. Use
`pin` with a snapshot to hold inputs independently. A `release` request
names a pin and records the policy decision. A second holder still protects
the same bytes. Projections are rebuildable and do not participate in pins.
The workspace and retention journal require a trusted, exclusive local owner.

The stored ZIP format admits 512 entries, 64 MiB per entry and 128 MiB in
total, including headers. It accepts only the canonical order, metadata,
member names and lengths. The reader never extracts paths supplied by the
archive. Each export accepts up to 32 selections and reserves 256 MiB of
workspace space. `index_limit` defaults to 64 MiB per index. Smaller limits
can leave a finding dependent on the receiver's sources. The existing
research bundle has its own format and verifier.
