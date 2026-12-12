# Inspect a transaction across capture files

The [Modbus](../../fixtures/rotated/modbus/expected.json) and
[DNP3](../../fixtures/rotated/dnp3/expected.json) fixtures each split a field
between two files. Use the [workbench](GUI.md) to find each connection and
see the original bytes in both members.

## Create the offline workspace

Start in the checkout root with Bash, Python 3 and the Rust toolchain. The
example copies the small fixtures to a fresh directory. Keep the declaration
and its numbered members together. Each import path is relative to the
capture root.

```bash
cargo build --locked --offline --workspace --bins
demo=$(mktemp -d)
mkdir "$demo/captures"
cp -R fixtures/rotated/modbus fixtures/rotated/dnp3 "$demo/captures/"
bin="${CARGO_TARGET_DIR:-target}/debug"
ws=(python3 -B -m tools.desktop.workspace --workspace "$demo/workspace"
    --capture-root "$demo/captures" --bin-dir "$bin")
"${ws[@]}" init '{}'
"${ws[@]}" import '{"path":"modbus/chain.json"}'
"${ws[@]}" import '{"path":"dnp3/chain.json"}'
"${ws[@]}" refresh '{}' > "$demo/snapshot.json"
python3 -B -m tools.desktop.server --capture-root "$demo/captures" \
  --workspace "$demo/workspace" --engine "$bin/pcap-product" --disk-budget 1073741824
```

Open the local URL the server prints, including its private token. Choose
**Investigator**. The snapshot digest identifies the inputs used for this
view. Imports can add data while an open view keeps its snapshot. Choose
**Refresh snapshot** to include committed changes. The server holds the
workspace owner lock. Stop it with Ctrl+C before running another workspace
command on the same directory.

## Find each session

Use the following filters for **Search sessions**. Leave the additional
scope fields blank to select section 0 with no link index, VLANs or tunnels.
The start time is inclusive and the end time is exclusive.

| Filter | Modbus | DNP3 |
| --- | --- | --- |
| Endpoint A | `192.0.2.1:41000` | `192.0.2.1:41000` |
| Endpoint B | `192.0.2.2:502` | `192.0.2.2:20000` |
| Start, Unix ns | `1700000000000000000` | `1700000000000000000` |
| End, Unix ns | `1700000001000000000` | `1700000001000000000` |
| Logical interface | `7` | `7` |
| Transport | TCP | TCP |

Each search selects one session. Choose **Open session** and look under
**Decoded values**. Use **Next →** if the field is on a later page.

- Select the Modbus request's `read_start_zero_based` (43981, or `0xabcd`).
  The inspector marks `ab` in member 1 and `cd` in member 2.
- Select the DNP3 response's `iin` (2192, or `0x0890`). The two octets appear
  in wire order, `90` in member 1 and `08` in member 2.

Each witness shows the original object version, the frame within that
member, the record offset and the verification scope. `record_verified`
covers the selected records. A whole-object audit is a separate operation.
**Check references** offers a stored-bundle comparison, a check against
source records and reproduction of the derivation. Keep pending projections,
unassigned frames and undecoded regions in mind when interpreting a result.

## Repeat the checks

After building the binaries, run this test with Node available on the path.

```bash
python3 -B -m unittest tools.tests.test_investigator_demo
```

The test compares the CLI and authenticated loopback API across a workspace
restart. It checks the snapshot, both session identities and evidence
references. A DOM harness selects each field using the actual API response
and checks every highlighted byte against the fixture's expected answers.
This exercises synthetic local captures and the web controller. Browser
layout and external services are outside the test.

## Workspace lifetime and limits

`init` creates an empty offline workspace. The CLI and HTTP server share a
single owner lock. The service accepts one operation at a time and lets a
concurrent `cancel` interrupt copying or indexing. Keep source captures in a
separate directory. Import a single file with `{"path":"file.pcap"}` and
an optional `capture_point`. For a rotation, supply the declaration path.
Use `"gaps":[1]` only when the first file really is missing. Import the
declaration again after restoring it. A different file under an existing
object version is refused.

A successful import publishes one manifest pointer after staging and checking
the source copies, ledger and search projection. Importing the same input
again verifies the stored bytes and leaves the pointer alone. A refresh pins
one set of receipts, executable digests and search settings. A plain refresh
keeps the selected map and annotation revision. Supply a new `register_map`
path to replace the map or `{"register_map":null}` to clear it. Use
`select-annotations` with revision `"0"` to remove labels. Pass the returned
`snapshot` to `query` or `unassigned` and keep the same filters when using
`next_cursor` as `cursor`. Pass the snapshot and a result's `link` to
`open` or `replay`. The `evidence` operation also takes the
[bundle check request](../bundle/CONTRACT.md). A missing dependency or
changed executable prevents reopening under the old identity. Restore the
dependency, or refresh to work under the new executable identity.

The local profile allows 64 inputs, 64 members and 16 MiB of source per
import, with at most 100 results per page. It reserves 128 MiB for import,
64 MiB for session extraction and 32 MiB for refresh. Extending a rotation
copies its prior ledger, limited to 32 MiB. The investigation directory has
a default 1 GiB budget within the desktop's shared allowance. Disk admission
counts retained files and checks staged output during native operations and
before publication. These are logical limits. Native allocation between
checks can overshoot a reservation. Use a filesystem quota for a hard cap.
After a process crash, confirm no writer remains before removing an owner
marker. Preserve any unpublished generation for inspection. The application
will refuse to replace it on retry.
