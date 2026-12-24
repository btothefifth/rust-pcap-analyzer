# Trace a session across two capture files

The [Modbus fixture](../../fixtures/rotated/modbus/expected.json) splits a
read address across two files. A second connection uses a different VLAN.
Three other sessions differ in time, endpoint or transport. Run these
commands in Bash from the checkout root with Python 3 and the Rust toolchain.

```bash
cargo build --locked --offline --workspace --bins
export PATH="$PWD/target/debug:$PATH"
src="$PWD/fixtures/rotated/modbus"
work=$(mktemp -d)
base=("$src/chain.json" "$work/ledger" "$work/catalog")
limits=(--source-bytes 65536 --work-bytes 4194304 --sort-memory 131072
        --max-sessions 32 --projection-bytes 2097152 --documents 200)
pcap-search ingest "${base[@]}" "$src" "${limits[@]}" > "$work/all.json"
pcap-search query "${base[@]}" "${limits[@]}" \
  --scope '{"section":0,"interface":7,"link_interface":null,"vlans":[],"tunnel_path":[]}' \
  --time-ns 1700000000000000000 1700000001000000000 \
  --tuple 192.0.2.1:41000 192.0.2.2:502 --transport tcp > "$work/hit.json"
read -r id sequence pin < <(python3 - "$work/hit.json" <<'PY'
import json, sys
hit = json.load(open(sys.argv[1]))
session, = hit["sessions"]
print(session["identity"], hit["visibility_sequence"], hit["projection_manifest_sha256"])
PY
)
mkdir "$work/export"
pcap-search export-session "${base[@]}" "$id" "$work/export" \
  --pin "$sequence" "$pin" "${limits[@]}" > "$work/manifest.json"
pcap-session replay-session "$work/export" --snapshot "$pin" > "$work/replay.json"
python3 - "$work" <<'PY'
import json, pathlib, subprocess, sys
root = pathlib.Path(sys.argv[1])
manifest = json.loads((root / "manifest.json").read_text())
args = ["pcap-bundle", "build", root / "export", "--export",
        "--snapshot", manifest["snapshot_sha256"]]
for row in manifest["pins"]["receipts"]:
    index = root / "ledger" / "prepared" / row["receipt_sha256"] / "range-index.bin"
    args.extend(["--index", str(row["member"]), index])
bundle, = json.loads(subprocess.check_output(args, timeout=10))["bundles"]
refs = {r["sha256"]: r for r in bundle["references"]}
field, = [f for f in bundle["fields"] if f["name"] == "read_start_zero_based"]
print(field["value"], [refs[key] for key in field["witnesses"]])
PY
```

The result is 43981. In capture order, the high byte `ab` is at packet
offset 62 in member 1 frame 8. The low byte `cd` is at offset 54 in
member 2 frame 2. Physical interfaces 0 and 1 map to the same logical
interface 7. The first response word, 4660, spans frames 5 and 8 of the
second member. Pairing supplies its address. The write in the same request
has its own address, 7.

## What the test establishes

Run `python3 -B scripts/check.py quick`. The fixture generator verifies
original records and clocks with a separate Python reader. The tests check
all four filters, both directions of the exchange, register interpretations
and the DNP3 IIN value 2192. A citation establishes that its reference exists.
A false statement can cite the same bytes.

- The [search](../search/CONTRACT.md) pin fixes the visible receipts. A
  repaired chain can replace the current view while a previous pin still
  reproduces the old export. A changed selected record quarantines its
  version. Changes elsewhere require a whole-source audit.
- A leading missing member leaves a midstream session. The surviving segment
  describes its observed packets. The pinned manifest supplies the preceding
  gap. `View::follows_gap` checks that relationship. Replay reports the
  unknown extent and an undecoded request suffix. The response still decodes.
  It stays unpaired, because its request may lie in the missing bytes, and no
  read address is assigned.
  A ledger cut also stops reconstruction and pairing.
- The [long case](../../fixtures/rotated/long/expected.json) makes 114 and 78
  bytes of progress with a 32-byte sequence window. Logical session replay
  checks all messages and original packet references. A separate
  `pcap-stream` pass on the exported physical interfaces checks every field
  and records window limits at frames 5 and 13 and EOF at 9 and 15.
  Those are export ordinals.

These are small, offline examples. The [export contract](../export/CONTRACT.md)
describes scope, record verification and the limits of reconstruction.
