# Compare an Arkime query with local sessions

Save the answer of one Arkime session query. The command reports which of its
sessions agree with one local snapshot, which differ, and what only one side
has. It can also compare PCAPs that Arkime exported. It never contacts Arkime.

To look up single sessions and open their packets, [import the list](INTEROP.md)
instead. Both use the same readers and the same matching.

## Run the example

Run this from the root of the checkout, with the debug binaries of the
[workspace walkthrough](INVESTIGATOR.md). The session list is synthetic. It was
written to fit the capture, with one session too many and one wrong count.

```bash
demo=$(mktemp -d)
at=(--workspace "$demo/workspace" --capture-root "$PWD"
    --bin-dir "${CARGO_TARGET_DIR:-target}/debug")
python3 -B -m tools.desktop.workspace "${at[@]}" import \
  '{"path":"fixtures/rotated/modbus/chain.json"}'
pin=$(python3 -B -m tools.desktop.workspace "${at[@]}" refresh |
  python3 -c 'import json, sys; print(json.load(sys.stdin)["snapshot"])')
python3 -B -m tools.compare_arkime "${at[@]}" --snapshot "$pin" --capture-point local \
  --sessions tools/tests/fixtures/arkime/sessions.json \
  --query 'startTime=1700000000&stopTime=1700000060&length=100' --output "$demo/arkime.json"
```

It writes the full [report](../schemas/arkime-comparison.v1.schema.json) to
`arkime.json`. It writes a summary to `arkime.md` beside it and prints the same
text. Neither file may exist before.

```text
| Compared | Status | Count |
| --- | --- | ---: |
| Arkime records | different | 1 |
| Arkime records | matched | 5 |
| Arkime records | only_in_arkime | 1 |
| Local sessions | different | 1 |
| Local sessions | matched | 4 |
| Modbus fields | matched | 4 |
```

The capture and the Arkime sensor must see the same place in the network. Name
the local side with `--capture-point`. Use `--node` when the list holds several
Arkime nodes. `--tolerance-ns` accepts a difference between the two clocks.
Close the desktop first, because one process owns a workspace.

## Save the session list

Save the JSON reply of `/api/sessions` unchanged. Arkime leaves out VLANs and
Modbus unless you ask for them, so send these `fields`.

```text
ipProtocol,rootId,firstPacket,lastPacket,source.packets,destination.packets,
network.packets,network.vlan.id,modbus.unitid,modbus.funccode,
modbus.exccode,modbus.transactionid
```

- Give `startTime` and `stopTime` in epoch seconds, or `date=-1` for
  everything. A relative time does not tell what the answer should hold.
- Set `length` above the number of sessions. Arkime returns 100 by default.
- Leave out `expression` and `view` when you want to learn what Arkime lacks.
- Pass the query string you sent as `--query`. The command uses it to tell a
  missing session from one the query had no reason to return.

CSV is not read. It has no session IDs.

## Read the result

Every record and every local session is counted once.

| Status | Meaning |
| --- | --- |
| `matched` | Both sides have it, with the same packet counts and times. |
| `different` | Both sides have it, and `differences` lists both values. |
| `partial` | Arkime returned a part of it, and `reason` says why. |
| `only_in_arkime` | A local input has sessions from before the record to after it, and none fits. |
| `only_here` | The query had to return it and did not. |
| `not_comparable` | Nothing can be decided. `reason` says why. |

[The import guide](INTEROP.md#how-a-record-is-matched) describes the matching
and most reasons. These belong to the query.

| Reason | Meaning |
| --- | --- |
| `export_truncated` | The list is cut off by `length`. |
| `query_window` | The time window, with its `bounding`, does not have to return all of it. |
| `query_expression` | An `expression` or a `view` may have left it out. |
| `relative_window` | The query has no absolute time. |
| `earlier_segment_not_exported` | The records are later segments, and the first one is not in the list. |

Arkime saves a long connection as several linked records. They are added up and
compared with the local session as one. Both ends of a time window belong to
it. Arkime selects by the last packet unless `bounding` says otherwise.

**Modbus fields.** `unitid`, `funccode`, `exccode` and `transactionid` are
compared as sets over all records of a connection. Arkime keeps functions and
transaction IDs of requests, and exception codes of responses. DNP3 fields are
not compared.

## Compare packets

Export the PCAP of a session from Arkime, with all its segments. Add
`--pcap ID=FILE` for each, where `ID` is the Arkime `id` in the list.

Each packet is compared by its bytes, its original length and its time, as
often as it occurs. The local side is a fresh export that was checked against
the capture. When the two clocks have different ticks, both sides are cut to the
coarser one, and a match that needed this is `matched_after_normalization`.
`contained` means that every Arkime packet is here and more are, as for one
segment of several. The report lists the first 20 packets that do not agree.

A file that is missing, empty, cut off or no capture gives `not_comparable`
with a reason. The rest of the report is not affected.

## Limits

- The list may have 64 MiB and 50,000 records, and each PCAP 64 MiB and 65,536
  packets.
- A local session of more than about 16,000 packets is too large to export for a
  packet comparison and gives `limit_exceeded`.
- Modbus fields need a replay of each session that has them. A thousand
  transactions take about 6 seconds and 50 MB. Raise `--disk-bytes` above its
  default of 10 GiB for long captures.

## Checked against Arkime's own tests

Arkime's test suite holds 198 captures with the session documents it expects.
Of their 730 TCP and UDP sessions, 695 matched. In the one capture with Modbus,
every field that both sides state matched. The other 35 are these.

- Arkime opens GTP, Geneve and other tunnels that are one outer session here.
  Its inner sessions are then `only_in_arkime` and the outer one `only_here`.
  When both open a tunnel, the counts can differ.
- Arkime counts one packet for a reassembled IP datagram. Here each fragment
  counts.
- Arkime joins DHCP packets by their transaction, whatever their addresses.
- Arkime can turn a session around when the capture starts with an answer. A
  single packet is then counted for the other side.
- `several_sessions` or `outside_local_traffic`: overlapping connections with
  the same endpoints, and link types or tunnels not read here.

These captures and documents are not part of this repository. Arkime itself was
not run.

## Deployment decision

This is left for the owner.

- Which dashboard queries must give the same answer, and a run of each.
- An explanation for every difference those runs report.
- A bound on cost: the time from capture to search, CPU, memory, and storage
  per GiB, for both systems.
- A run on the live feed.
