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

## In the desktop

Open a transaction, choose **Save this transaction as a case**, write a note and confirm that the
packets may be included. The panel shows the file below the workspace directory and the case digest.
Send the file, and tell the receiver the digest in another way.

**Saved cases** lists what the workspace has, the latest first. There you can

- check a case again. It says whether decoding the saved packets gives the same result, and whether
  this workspace still has what the case was made from,
- open the session that it cites, or go to its snapshot first,
- change the note, which makes a new version and keeps the old one,
- take in a case that somebody sent. Put the file below the capture directory, and enter the digest
  if you have it.

The desktop saves one transaction for each case, always with its packets. Use the
command line for several of them, for a case without packets, for selected citations, and for
sources that are not in the package. It cannot save a case for a session without a decoded transaction.

A case holds the connection of its transaction, or the part of a long connection that was decoded
together. With Modbus polls that is about 12 MB for each 1,000 packets, most of it the decoded
packets. If the packet index of a capture file has no more room, the case is saved without it. The
panel then says that the original capture files are needed to decode the packets again.

`case-list` gives the same list on the command line, 50 at a time with `offset`. It reads only the
manifest and the note of each case, and shows the first 20,000 characters of the note. A file in which
these are damaged has `damaged` instead, and the others are still listed. Put a copy of the case in
its place to use it again. Neither the panel nor `case-import` replaces a damaged file.

Through the desktop server, `case-verify` and `case-import` give the number of `packets` that were
checked. On the command line they give the coordinates of each packet.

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
  Nothing is uploaded.

Each selection takes a result `link`, and a `bundle_sha256` when multiple bundles
match. The session, and the part if the link names one, are looked up in the index
of the snapshot, however many sessions that has. A selection can also have a `query`,
the search that led to it. The form is that of a `query` request. A request of
`search-sessions` or `search-transactions` has that name under `operation` as well.
The desktop gives it by itself. The case keeps it as it was given, or `null`. It is a
note about the work and proves nothing: nobody checks that this search shows the session.

Specify `citations` to restrict
the cited references and `register_map` to include a map from the capture
root. Verification checks the map bytes separately from the stored
interpretation and its wire references. A record coordinate gives its path
in the package, the export frame and the original version, frame and offset.
With more than 128 records, the records of a finding are together in its member
`records.zip`, in the same format as the case. The path of a record continues
in that archive: `findings/0/records.zip/1/8`.

## Retain or revise

`case-verify` takes `manifest_sha256`. Pass the sender's `pin` as well to
check the local dependencies separately from the archive. `case-revise`
takes the digest and a new `note`. The resulting case links its predecessor
and preserves every observation member. A revision pins its inputs. Use
`pin` with a snapshot to hold inputs independently. A `release` request
names a pin and records the policy decision. A second holder still protects
the same bytes. Projections are rebuildable and do not participate in pins.
The workspace and retention journal require a trusted, exclusive local owner.

The journal keeps every pin and every release, and holds 64 MiB over the life of
a workspace. That is about 7,800 cases from a snapshot with one capture, or 265
from one with 60 separate captures. A rotated capture counts as one, whatever its
number of files. After that a new case is refused with `retention_limit`, and a
release makes no room. Continue in a new workspace.

The stored ZIP format admits 512 entries, 64 MiB per entry and 128 MiB in
total, including headers. It accepts only the canonical order, metadata,
member names and lengths. The reader never extracts paths supplied by the
archive. Each export accepts up to 32 selections and reserves 256 MiB of
workspace space, and more for one from a search if the workspace has it. `index_limit` defaults to 64 MiB per index. An index above it,
or for which the package has no more room, is left out. The finding then depends
on the receiver's sources, and its closure says so. The existing
research bundle has its own format and verifier.
