# Compare Zeek logs with local sessions

Give the command a stock `conn.log`, and `modbus.log` when you have it. It
reports what agrees with one local snapshot, what differs, what only Zeek has
and what only the local sessions have. It starts no Zeek and changes no log.

To look up single records and open their packets, [import the log](INTEROP.md)
instead. Both use the same readers and the same matching.

## Run the example

Run this from the root of the checkout, with the debug binaries of the
[workspace walkthrough](INVESTIGATOR.md). The logs are synthetic. They were
written to fit the capture, with one connection too many and one wrong count.

```bash
demo=$(mktemp -d)
at=(--workspace "$demo/workspace" --capture-root "$PWD"
    --bin-dir "${CARGO_TARGET_DIR:-target}/debug")
python3 -B -m tools.desktop.workspace "${at[@]}" import \
  '{"path":"fixtures/rotated/modbus/chain.json"}'
pin=$(python3 -B -m tools.desktop.workspace "${at[@]}" refresh |
  python3 -c 'import json, sys; print(json.load(sys.stdin)["snapshot"])')
python3 -B -m tools.compare_zeek "${at[@]}" --snapshot "$pin" --capture-point local \
  --conn tools/tests/fixtures/zeek/conn.log \
  --modbus tools/tests/fixtures/zeek/modbus.log --output "$demo/zeek.json"
```

It writes the full [report](../schemas/zeek-comparison.v1.schema.json) to
`zeek.json`. It writes a summary to `zeek.md` beside it and prints the same
text. Neither file may exist before.

```text
| Compared | Status | Count |
| --- | --- | ---: |
| conn.log rows | different | 1 |
| conn.log rows | matched | 4 |
| conn.log rows | only_in_zeek | 1 |
| Local sessions | different | 1 |
| Local sessions | matched | 4 |
| modbus.log rows | matched | 4 |
| modbus.log rows | only_in_zeek | 1 |
| Local Modbus messages | matched | 4 |
```

The capture and the logs must come from the same place in the network. Name it
with `--capture-point`. `--tolerance-ns` accepts a difference between the two
clocks. Close the desktop first, because one process owns a workspace.

Zeek writes the `vlan` and `inner_vlan` columns only when its policy script
`protocols/conn/vlan-logging` is loaded. Load it when the same addresses occur
on several VLANs. Without it such rows can end as `several_sessions`.

## Read the result

Every row of a log and every local session or message is counted once.

| Status | Meaning |
| --- | --- |
| `matched` | Both sides have it, and every compared value agrees. |
| `different` | Both sides have it, and `differences` lists both values. |
| `only_in_zeek` | A local input has sessions from before the row to after it, and none fits. A message: its session is here and does not hold it. |
| `only_here` | The log covers that time and has no such row. |
| `not_comparable` | Nothing can be decided. `reason` says why. |

**Connections.** The packet counts and the first and last packet times are
compared, as [the import guide](INTEROP.md#how-a-record-is-matched) describes.
The reasons listed there apply here too.

**Modbus.** Zeek writes one row for a request and one for its response, for
reads and writes alike. Each row is compared with the local message of the same
direction and transaction ID. The unit, the function, and whether and why the
answer was an exception are compared. The report counts matched messages and
lists all others.

- Zeek logs a message when it is complete. The local time is that of its first
  packet. Up to one second between them is not a difference.
- Zeek writes some exceptions twice, first without their code. The first row
  gives `repeated_row`.
- `transaction_id_reused` means that several messages share an ID, and their
  times do not tell which is which.
- `unknown_name` means that the function or exception name is not in Zeek's own
  table for version 7.0.
- `no_modbus_decoded` means that the session holds no message we could read as
  Modbus. `protocol_ambiguous` means that it could also be another protocol by
  its ports. Other reasons for a whole session come from its replay, such as
  `limit_exceeded` or `workspace_disk_budget`.
- Older Zeek versions write no `tid`, `unit` or `pdu_type`. Their rows give
  `missing_field`.

## Before you trust `only_here`

- A log covers the time from its first row to its last. Local sessions outside
  that time give `outside_log_time`. A connection stays in the open log until
  it ends, so pass all the logs of the period joined into one file.
- Zeek reads Modbus on TCP port 502 unless its configuration adds ports. Local
  Modbus on another port is then `only_here`.
- Zeek drops packets with a wrong checksum unless it runs with `-C`. Local
  sessions keep them, which shows up as a different count.

## Limits

- One log may have 64 MiB and 50,000 rows. A larger one is refused.
- Each session with Modbus is replayed once and kept in the workspace. A
  thousand transactions take about 6 seconds and 50 MB. Raise `--disk-bytes`
  above its default of 10 GiB for long captures.
- A connection with more than about 2,000 transactions, or 600 in a rotation, is decoded in
  [parts](../search/TRANSACTIONS.md#long-connections),
  [several at a time](../search/TRANSACTIONS.md#several-at-a-time). A connection of 20,000
  reads of about 100 registers took one minute with `--decoders 8`.
- A message our own capture lost gives `missing_capture_bytes`. The other
  messages of that connection are still compared.

## Checked against Zeek's own tests

Zeek's test suite holds Modbus captures with the logs it expects. All 16
connections of the two captures with a `conn.log` matched. These are the
message rows with the same connection, direction, transaction ID, unit,
function and exception on both sides.

| Capture | Zeek rows | Same here |
| --- | ---: | ---: |
| Modbus and other traffic on port 502 | 12 | 12 |
| Register reads, fuzzed | 5 | 5 |
| Polling, with one connection of about 39,700 messages | 39,972 | 39,971 |
| Lost segments | 76 | 76 |
| Lost segments, larger | 83 | 83 |
| Refused functions, fuzzed | 19 | 10 |

- The missing row of the long capture is a lone request with function 7. Its session gives
  `no_framed_message`.
- In the last capture the fuzzer also changed TCP headers. Seven of the nine rows
  missing here come from segments whose sequence numbers fit no known connection.
  One message is longer than its captured bytes, and one is overlapped by a later
  segment with other bytes. Two messages are only here. The packets contain both.
- After a loss the local decoder continues at the next message its bytes
  support. A register block of very small numbers can look like one. Such a
  message has an unverified boundary, as every message after a loss does.

The published logs have their times removed. Where TShark could supply the
times, the command itself was run on the rows and gave the same result. These
captures and logs are not part of this repository. Zeek itself was not run.

## Left for the owner

These need a real deployment: its Zeek version, packages, scripts and renamed columns, its
detections, and a run on live traffic. `conn_state`, `history`, `missed_bytes`
and byte counts are Zeek's own judgements and are not compared.
