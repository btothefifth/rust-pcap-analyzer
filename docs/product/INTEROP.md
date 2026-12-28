# Follow Zeek and Arkime records to local evidence

Import a log Zeek wrote, or a session list saved from Arkime. Each record is
matched to the local sessions of one snapshot, with the values that agree and
the values that differ. A match has a link that opens the local packets.

An external record is a claim. Importing one changes no local decode, search
result or export. The files are read as saved. Nothing in them is opened as a
path or a URL, and no Zeek or Arkime is contacted.

To compare whole files in both directions and get a report, use the
[Zeek](ZEEK.md) and [Arkime](ARKIME.md) comparisons. They use the same readers
and the same matching.

## Try it

Run this from the root of the checkout, with the debug binaries of the
[workspace walkthrough](INVESTIGATOR.md). It uses synthetic fixtures only.

```bash
demo=$(mktemp -d)
ws=(python3 -B -m tools.desktop.workspace --workspace "$demo/workspace"
    --capture-root "$PWD" --bin-dir "${CARGO_TARGET_DIR:-target}/debug")
"${ws[@]}" import '{"path":"fixtures/rotated/modbus/chain.json"}'
pin=$("${ws[@]}" refresh | python3 -c 'import json, sys; print(json.load(sys.stdin)["snapshot"])')
"${ws[@]}" import-observations '{"snapshot":"'"$pin"'","system":"zeek",
  "path":"tools/tests/fixtures/zeek/conn.log","capture_point":"local"}' > "$demo/page.json"
python3 - "$demo" <<'PY'
import json, pathlib, sys
demo = pathlib.Path(sys.argv[1])
page = json.loads((demo / "page.json").read_text())
print(page["counts"])
row = page["observations"][0]
print(row["position"], row["status"], row["local"]["packets"], "packets")
link = row["candidates"][0]["link"]
request = dict(snapshot=page["snapshot"], link=link)
(demo / "open.json").write_text(json.dumps(request))
only = dict(input=link["input"], sessions=[link["session"]])
request = dict(only, snapshot=page["snapshot"], format="ndjson")
(demo / "export.json").write_text(json.dumps(request))
PY
"${ws[@]}" list-observations
"${ws[@]}" resolve-evidence-link "$(cat "$demo/open.json")" > "$demo/session.json"
"${ws[@]}" evidence-export "$(cat "$demo/export.json")"
```

The Python part prints this.

```text
{'different': 1, 'matched': 4, 'not_found': 1}
9 matched 10 packets
```

In the desktop, use **Investigator**, then **Saved observations and evidence
exports**. See [the desktop guide](INVESTIGATOR.md#compare-observations-in-the-desktop).

## What can be read

| `system` | File | Notes |
| --- | --- | --- |
| `zeek` | `conn.log`, as JSON lines or in the default tab-separated form | Compared on endpoints, VLANs, times and packet counts. |
| `zeek` | Any other log with `uid`, `ts` and the four `id.` columns, such as `dns.log` or `modbus.log` | One moment of a session. There is nothing to count, so `matched` means that one session was open at that time. |
| `arkime` | A saved reply of `/api/sessions`, or the list in its `data` | With or without `flatten=1`. Ask for the fields in [the Arkime guide](ARKIME.md#save-the-session-list). |

Decompress a rotated Zeek log first. The readers follow Zeek 7.0 and Arkime 7
as their sources write these files. They were checked against the expected
output in the test suites of [Zeek](ZEEK.md#checked-against-zeeks-own-tests) and
[Arkime](ARKIME.md#checked-against-arkimes-own-tests), and not against a live
installation of either.

The request takes `snapshot`, `path`, `system` and these options.

- `capture_point` names the local capture point that saw the same traffic. For
  a file imported without a name, give the object that `status` shows for it.
  Without a capture point, records only list local sessions with the same
  endpoints, and nothing is linked.
- `node` keeps the records of one Arkime node.
- `tolerance_ns` accepts a clock difference of up to one day. The default is 0.
- `limits` lowers any limit below.

## How a record is matched

A record and a session belong together when all of these hold.

- The transport is the same: TCP or UDP.
- Both endpoints are the same, in either direction.
- The VLAN tags are the same set, in any order. A record that names no VLAN is
  not restricted. VLAN 0 is ignored. Arkime makes one session of all packets
  between two endpoints and lists every tag it saw, so its record can also
  cover several local sessions which have these tags together.
- Their times overlap. Zeek times are read to one microsecond, whatever their
  number of digits. Arkime times are read to one millisecond.

Packet counts and the first and last packet times then decide between `matched`
and `different`. Both sides are kept in the result.

- Several records can describe one session, and one record several sessions.
  Either way they must follow each other in time, and their totals are
  compared. Arkime's linked segments all repeat the time of the first packet,
  so their shared `rootId` joins them. `group` and `group_records` show which
  records were taken together.
- When several sessions fit, one whose count and both times agree exactly is
  chosen. Otherwise nothing is chosen.
- Zeek leaves the closing packets of a TCP connection out of its duration. An
  earlier end with equal packet counts is not a difference.
- Packets that can belong to two local sessions, as after a quick reuse of a
  port, are counted as `ambiguous_packets`. So are packets between the same
  endpoints that fit no local session: they came after the connection closed,
  or their sequence number is far from its own. A count is a difference only
  when no share of them explains it.

Community ID, interfaces, tunnels, `history`, `conn_state` and `missed_bytes`
are kept with the record and not compared.

| Status | Meaning |
| --- | --- |
| `matched` | Every stated count and time agrees. |
| `different` | The sessions belong together, and `differences` lists what does not agree. |
| `not_found` | A local input at this capture point has sessions from before the record to after it, and none fits. |
| `not_comparable` | Nothing can be decided. `reason` says why. |

| Reason | Meaning |
| --- | --- |
| `missing_field`, `bad_text`, `bad_number`, `bad_address`, `bad_time` | The value of the column in `field` is absent or unusable. |
| `not_json`, `not_an_object`, `no_header`, `wrong_column_count`, `record_too_long` | The row itself cannot be read. |
| `unsupported_transport` | Neither TCP nor UDP. |
| `other_node` | Left out by `node`. |
| `capture_point_not_stated` | See `capture_point` above. |
| `capture_not_imported` | No input has this capture point. |
| `outside_snapshot` | The session was imported after this snapshot. Use a newer one. |
| `chain_member_missing` | A rotated capture lacks the file for this time. |
| `input_damaged` | A capture of this capture point is [damaged](DEPLOYMENT.md#when-a-stored-file-is-damaged). |
| `outside_local_traffic` | No local session covers this time. |
| `endpoints_not_found`, `other_capture_point`, `time_mismatch`, `vlan_mismatch` | The closest miss: no such endpoints here, only elsewhere, only at other times, or only on other VLANs. |
| `several_sessions`, `several_records` | More than one fits, and nothing settles which. |
| `session_already_matched` | Another record matches the only fitting session exactly. |
| `local_time_unknown` | Some local packets have no time. |

A bad row never stops the import. It keeps its position, which is the line
number in a Zeek log and the place in the list for Arkime. A file that is no
such log at all, such as a saved login page, is refused with
`unreadable_export` and nothing is saved.

## Reopen a saved import

Each import is saved once in the workspace as
`investigation/observations/<sha256>.ndjson`. The first line describes the
import and each later line holds one [observation](../schemas/external-observation.v1.schema.json).

- `list-observations` with `{}` lists the saved imports, newest first.
- `read-observations` takes the `sha256`, and optionally an `offset` and a
  `status`. It checks the digest of the file.

Both `import-observations` and `read-observations` return up to 200 records.
Continue at `next_offset`. The links of an import open only under its own
snapshot. An import does not say that a capture [was not read since it
changed](DEPLOYMENT.md#when-a-stored-file-is-damaged). `status` does, in `unchecked`.

## Links and exports

Each [link](../schemas/evidence-link.v1.schema.json) names the workspace, the
snapshot, the input, the session and the digest of the session record.
Opening one with `resolve-evidence-link` exports the packets again and checks
every record against its source. A changed link, or a link of another
workspace or snapshot, is refused. A link to a transaction or a value also
needs the replay that made it. If that result is gone, the workspace makes it again
and compares it with the first one. If only older programs can do that, the link is
refused with `pinned_executable_mismatch`. An export still has its transactions if a
search kept them, and otherwise lists the connection as `pending`.

A link proves where local evidence is. It does not prove who wrote the
external record.

`evidence-export` writes session, transaction, coverage and quality rows with
their links. It contains nothing from an external record. Filter it by `input`,
`sessions`, `kinds` and `time_ns`, the start and the end of a period as decimal
strings. A period keeps the sessions with packets in it and the transactions with
a request or a response in it. Whatever has no time stays, and a quality row
always describes the whole input.

Transactions appear for connections that a [transaction search](../search/TRANSACTIONS.md),
a [followed recorder](RECORDER.md#decode-in-advance) or a replay job has already decoded.
Run a complete search first when you need all of them. The coverage rows are those
of such a search, so a connection that is decoded in
[parts](../search/TRANSACTIONS.md#long-connections) has one for each part, and links to
its transactions name the `part`. The header counts the TCP connections under `decoding`.

| `decoding` | Meaning |
| --- | --- |
| `complete` | Decoded. |
| `incomplete` | Decoded, but bytes were lost or not understood. |
| `partial` | Only some parts of a long connection are decoded. |
| `pending` | Not decoded, so there are no transactions of it here. |
| `pending_modbus` | Those of `pending` that look like Modbus by their port or first bytes. |

A long connection without any sign of Modbus is `unavailable` in the coverage, with the reason
`no_modbus_sign`, unless `sessions` names it.
Name `kinds` without `quality` for a capture of more than 4,096 connections.
Optional `cases` are digests of [case packages](../cases/PACKAGES.md) of the
same snapshot. The export names them and does not contain them.

| Format | Contents |
| --- | --- |
| JSON, NDJSON | All fields and links of the [export schema](../schemas/evidence-export.v2.schema.json). NDJSON has the header on the first line. |
| CSV | One kind and the flat columns you list in `fields`. The first row holds the format and its metadata, the second the column names. Each cell is a JSON value, so text is quoted. Nested columns are refused. |

Beside each transaction `no_reply` says until when nobody replied, as in a
[search](../search/TRANSACTIONS.md#what-became-of-a-request), or null. In CSV these are the columns
`no_reply_until_ns`, `no_reply_until` and `no_reply_waited_ns`. `read-evidence-export` also reads exports of
version 1. Their rows keep the words of that time, in which `unanswered` can also mean that the connection had
not ended, and an outcome can rest on a reply that belongs to another request.

[This table](../../tools/tests/fixtures/interop/fields.json) lists the columns
CSV can carry for each record type.

## Limits

| Limit | Value | Notes |
| --- | --- | --- |
| `file_bytes` | 8 MiB | One import. Split a larger log by time. |
| `records` | 4,096 | One import. |
| `candidates` | 256 | Sessions listed per record. `session_count` has the full number. |
| `rows` | 8,192 | One evidence export. |
| `output_bytes` | 16 MiB | One saved file. The desktop accepts evidence exports of up to 8 MiB. |

A default evidence export of 900 short sessions fits the desktop limit, and one
of 1,800 the limit of the command line. A register value takes about 4 KB with its
links, so about 4,000 of them fit. Select one `input`, fewer `kinds` or a shorter period
for more. CSV without links holds 8,192. A request over a limit is refused with the
name of the limit, and saves nothing.
