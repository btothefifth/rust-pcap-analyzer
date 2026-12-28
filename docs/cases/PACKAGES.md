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

Open a transaction, choose **Save as a case** and what the case has:

| Choice | What it has | What the receiver can and cannot check |
| --- | --- | --- |
| **Complete** | Every packet of the connection, or of the part of a long connection that was decoded together, with all of its transactions. | They can check the packets and decode them again, without the capture files and without a network. |
| **Only the packets of this transaction** | The packets that the result cites. If another transaction is in the same packet, it comes along. | They can check these packets. They cannot decode the connection again, so they rely on you for the values and for which reply belongs to which request. |
| **No packets** | The decoded values, and where the packets were. | They can see whether the file is intact. For anything more they need the capture files. |

**Show what would be saved** asks the server to put the case together without saving it. The same
code counts and later saves, so the two cannot differ. You see the number of packets, of
connections and of other transactions, the size, the packet indexes, the names of devices, how
sure it is that the reply belongs to the request, and the place of the file. You also see what a
case has beside the packets:

- **Notes of the recorder.** A PCAPNG file can say which computer and program recorded it, with which
  interfaces, addresses and capture filter, and can have comments. They stand in the blocks that
  somebody needs to read the packets, so every case with packets has them.
- **Other captures.** Every case names all captures of the snapshot, by their capture point and
  digests. One that was imported without a capture point is named by its file name, so import
  it with a point if that name should stay with you. The files that the packets of the case come from are
  always named.
- **What an alert or a comparison brings along.** It cannot be checked without the whole run that found it,
  and that has the addresses of all devices in it.

Then you confirm the content of the packets with the notes of the recorder, and the names of devices.
Write a note and choose **Save as a case**. If the contents are different by then, nothing is saved
and you look at them again.

A packet index lists every packet of its capture file by position, time and digest, also those of
other connections. It has none of their content. The case also has the whole register map.

The program sends nothing. Send the file yourself, and tell the receiver the digest in another way.

**Saved cases** lists what the workspace has, the latest first. There you can

- [check a case](#what-a-check-shows) again. It also says whether this workspace still has what the
  case was made from,
- open the session that it cites, or go to its snapshot first,
- change the note, which makes a new version and keeps the old one,
- take in a case that somebody sent. Put the file below the capture directory, and enter the digest
  if you have it.

The desktop saves one transaction for each case. Use the command line for several of them, for
selected citations, and for sources that are not in the package. It cannot save a case for a session
without a decoded transaction. A case that cites an alert or a comparison is always complete.

With Modbus polls a complete case has about 12 MB for each 1,000 packets, most of it the decoded
packets. If the packet index of a capture file has no more room, the case is saved without it. The
panel then says that the original capture files are needed to decode the packets again.

`case-list` gives the same list on the command line, 50 at a time with `offset`. It reads only the
manifest and the note of each case, and shows the first 20,000 characters of the note. A file in which
these are damaged has `damaged` instead, and the others are still listed. Put a copy of the case in
its place to use it again. Neither the panel nor `case-import` replaces a damaged file. A case of an
earlier version, which does not say how sure its pair of request and reply is, has `older`. This
version refuses to open it with `case_older_format`. Save the transaction again. The old file stays
where it is, and backups have it too.

Through the desktop server, `case-verify` and `case-import` give the number of `packets` that were
checked. On the command line they give the coordinates of each packet.

## What a check shows

These are four different statements. A case can pass the first and not the others.

| Statement | What it means |
| --- | --- |
| The checksums are intact | The files belong together. With the digest from the sender it is also the case that they meant. Without packets this is all that can be checked. |
| It was decoded again on this computer | The programs here made the same result from the saved packets. They run only if they are the ones that the case names. |
| It can be decoded again offline | The case has every packet and index for that. Nobody needs to have done it. |
| Who made it | Nothing in the file shows this. Anybody can make a case whose checks all pass. |

A case of a later [part](../search/TRANSACTIONS.md#long-connections) of a long connection does not have
the packets before it. Its link says under `start` what they showed: where the first messages begin and
which requests still waited. The certainty of its pairs rests on that, and only somebody with the capture
files can check it. A check gives such a finding `declared_start`: true, and the desktop says it too.

A check makes a [timeline](../product/PROCESS_TIMELINE.md) again from the packets of its case. If another version of the
program made it, the reasons of its rows can have other words. All else has to be the same: every row with its address, words,
time and status, the values, the changes and what is left out. Then `timeline_rebuilt` is false, and the desktop says so.
If anything else differs, the case is refused with `case_mismatch`.

If the devices listen on [other ports than usual](../product/INVESTIGATOR.md#devices-on-other-ports), the case names
them, and a check gives them as `declared_ports`. For Modbus they decide which end of a connection is the
device, so with a wrong port the case can call the client a device. The packets do not show that.

If the packets are there, a check also compares each value with the bytes at the position that the
case gives. That does not show that these bytes mean this value, or that a reply belongs to a
request. Decoding again does.

Each finding has `pairing`, with the `association` of its transaction (`verified`, `candidate`,
`ambiguous` or `none`), its `pairing_status` and its `pairing_reason`.
[How sure a reply is](../search/TRANSACTIONS.md#how-sure-a-reply-is) explains them. The preview, the
list and a check show it, and a check refuses a case whose `pairing` is not that of its evidence.

## Choose what to include

`case-preview` takes the same request as `case-export` and answers with the inventory, without
saving anything. It needs no acknowledgement. Give its `contents_sha256` to `case-export`, and the
case is refused with `case_changed` if it would have other contents. The digest covers everything
but the note. The desktop always gives it. The answer to `case-export` has the same inventory under
`contents`.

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
- `annotations` says which [names of devices](../product/TOPOLOGY.md#operator-annotations) a
  `self_contained` case has. The default `related` keeps those of the devices of its session, and of
  assets only those that were valid at the time of its packets. `none` and `all` are the others.
  The other modes never have names. An asset is kept as it is, with the digests of its other
  endpoints. When names are left out, the case has an
  [excerpt](../schemas/annotation-excerpt.v1.schema.json) with the number of them and the digest of
  the whole revision. The receiver can check that the snapshot used that revision, and that each name
  belongs to a device of the session. They cannot check that a name is in the revision. For that,
  use `all`. A [timeline case](../product/PROCESS_TIMELINE.md) always has the whole revision.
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
check the local dependencies separately from the archive.

`unchecked_inputs` in the manifest names the inputs of which nobody had read all captures
[as they were](../product/DEPLOYMENT.md#when-a-stored-file-is-damaged) when the case was made. The packets in the case are
those that were read for it. The statement stays, also after somebody has read the captures. `workspace` in the answer
to a `pin` says how that is now. Without the member there were none, or an earlier version made the case.

`case-revise`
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
