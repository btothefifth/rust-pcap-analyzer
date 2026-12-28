# Search points of DNP3 and IEC 104 stations

DNP3 and IEC 104 connect a control center with *stations*, for example in substations and waterworks.
Each station has a number and a list of numbered *points*: switches, measured values, counters and
outputs. In DNP3 a point has a number for each kind of object. In IEC 104 it is called an information
object, and its number is unique in the station. A search over points has one row for each point that a message names, so it
answers questions such as: when did point 7 of station 10 report more than 80, who switched output 3, and
which commands did a station refuse?

A row says what one message carries. It does not show what a station did, or what a value means:
the capture has no names, units or scales of points.

## Search in the desktop

Open **Investigator → Find points of DNP3 and IEC 104 stations**. All fields are optional. **Device**, **TCP
port**, **From**, **Until**, **From and until are for**, **Reply match** and the messages about coverage work as in the
[register search](TRANSACTIONS.md#search-in-the-desktop).

- **Station number** is the address in the protocol, not the IP address. Several stations can be
  behind one IP address.
- **Message** tells reports, commands, selects, cancelled commands, replies and requests apart. A *select*
  reserves an output for the command that follows.
- **Point number** also finds requests for a range that includes the point.
- **Value** is the number in the message. An IEC 104 normalized value is shown as a share of the full range,
  from -1 to 1.
- **Quality** finds values that the station marks, such as `offline` or `overflow`. Values that come
  without such marks match neither choice.
- **Outcome** says what became of a request. **Rejected** means that the station answered with an
  error. For a DNP3 command that can be the state of a single point. Any other DNP3 error does not say which
  part of the request it is about, so all rows of the request are rejected. Values that come with such an error are not.

**Show evidence** opens the message with its packets and checks. If the station gave a time, the row shows it as
**Station time** beside the time of the packet. A station clock can be wrong, and IEC 104 does not say
its time zone.

## Search with the command

`"relation": "points"` selects these rows in `search-transactions`. This finds the inputs of station 2
that were on:

```bash
root=$(mktemp -d)
ws=(python3 -B -m tools.desktop.workspace --workspace "$root/ws"
    --capture-root fixtures/semantics --bin-dir "${CARGO_TARGET_DIR:-target}/debug")
"${ws[@]}" import '{"path":"dnp3_split_valid.pcap","capture_point":"local"}'
pin=$("${ws[@]}" refresh '{}' | python3 -c 'import json,sys;print(json.load(sys.stdin)["snapshot"])')
query='{"station":2,"operation":"report","kind":"binary_input","value_eq":"1"}'
"${ws[@]}" search-transactions \
  "{\"snapshot\":\"$pin\",\"mode\":\"complete\",\"relation\":\"points\",\"where\":$query}" > "$root/page.json"
python3 - "$root/page.json" <<'PY'
import json, sys
page = json.load(open(sys.argv[1]))
assert [row["point"] for row in page["rows"]] == [0, 2, 3, 6, 8, 9]
assert page["coverage"] == "complete"
PY
```

Selectors, modes, limits, pages, orders and evidence are those of the
[register search](TRANSACTIONS.md#candidates-and-coverage). The same decoded traffic answers both. So a
recorder that [decodes in advance](../product/RECORDER.md#decode-in-advance) needs only the ports, such as
`502`, `20000` and `2404`.

## Rows

`item` says what a row is about:

- `point`: one point, with or without a value.
- `range`: a request for several points or for a class of data. `point` and `last_point` are its ends, or
  null if the message does not say them.
- `message`: a message that names no point, such as a confirmation, a restart or a test of the connection.

An IEC 104 frame that only acknowledges others has no row. Each row has a member for everything in the
[schema](../schemas/point-row.v2.schema.json). Null means that the message does not have it. These need an
explanation:

| Member | Meaning |
| --- | --- |
| `station`, `partner` | The numbers of the station and of the other side. In DNP3 `partner` is the address of the control center, in IEC 104 the originator address. |
| `function` | The function code of DNP3, or the cause of transmission of IEC 104. For an IEC 104 frame that controls the link, with the type `U`, its control bits. |
| `type` | The encoding: `g30v2` is group 30, variation 2 of DNP3. A number is an IEC 104 type. |
| `operation` | `report`, `command`, `select`, `cancel`, `answer`, `read`, `write`, `confirm` or `other`. An `answer` repeats a command or replies to a request without a point. |
| `value`, `value_type` | An exact decimal number as text. `boolean` is 0 or 1. For a `control_code` it is the DNP3 code with its operation and trip or close bits. A float has the shortest text that gives the same bits. An infinite one or one that is no number has no value. The value of `octets` is only in the evidence. |
| `quality` | A list of the marks that are set. An empty list means that the station sent marks and none is a warning. Null means that this encoding has none. |
| `command_status` | The DNP3 state of a command, where 0 is accepted. A request has the one that its response says of the same point. If a request names a point more than once, the answers belong to the commands in their order. |
| `iin` | The internal indications of a DNP3 response, 16 bits about the whole station. The first of the two octets is the low one. |
| `device_time` | The time in the message, and on what it rests. `utc_ms` counts milliseconds since 1970. `common_time_ms` is a difference that was added to a time in the same message, and `relative_ms` one without such a time. `station_clock` and `minute_of_hour` are those of IEC 104, without a time zone. |
| `details` | What else the message says about the point, such as pulse times and qualifiers. |
| `outcome` | [What became of the request](TRANSACTIONS.md#what-became-of-a-request): `answered`, `rejected`, `candidate`, `open`, `unanswered`, `answered_later`, `no_response_expected`, `reported`, `no_request`, `asked_earlier`, `ambiguous` or `unresolved`. `rejected` is the `exception` of the register search. `reported` was sent without a request. `unresolved` also means that a response names a point more or less often than its request, with different states. |
| `reply` | What the reply says: `accepted`, `rejected`, or `unclear` if it names the point more or less often than the request. Null without a reply, and for what a station reports by itself. |

`association`, `framing` and the `pairing_` members say
[how sure it is](TRANSACTIONS.md#how-sure-a-reply-is) that a reply belongs to a request. The
[pairing rules](../streaming/CONTRACT.md#transactions) say how DNP3 and IEC 104 messages are matched. A
value in a report is what the station sent, whether or not its request is known. A command with the
association `candidate` has the outcome `candidate`, and `reply` says what the reply that fits it does.

## Conditions

The conditions follow the [rules of the register search](TRANSACTION_PREDICATES.md): a bare name or `_eq`,
`_ne`, `_lt`, `_le`, `_gt`, `_ge`, combined with `and`, `or` and `not`.

| Fields | Literal |
| --- | --- |
| `protocol` | `dnp3` or `iec104` |
| `role`, `item`, `kind`, `operation`, `outcome`, `reply`, `value_type`, `device_time_basis` | One of the names in the schema |
| `station`, `partner` | JSON integer from 0 through 65535 |
| `point`, `last_point` | JSON integer from 0 through 4294967295 |
| `covers` | The same. Matches a point, or a range that includes it. Equality only. |
| `value` | A number, or a decimal or rational string such as `"0.1"` or `"1/3"`. It is compared exactly. A `float32` that reads 0.1 is equal to `"0.1"`. |
| `type` | Text such as `"g30v2"`, `"45"` or `"U"`. Equality only. |
| `function`, `command_status` | JSON integer from 0 through 255 |
| `sequence` | JSON integer from 0 through 32767 |
| `quality` | One mark that is set, such as `"overflow"`. Equality only. |
| `flagged` | `true` for a value with any mark, `false` for one without. Values of an encoding without marks match neither. |
| `indication` | One of the internal indications that is set, such as `"device_restart"`. Equality only. |
| `device_time_invalid` | `true` if the station says that its time is not right |
| `source`, `destination`, `endpoint` | IP address. `endpoint` is either of the two. |
| `source_port`, `destination_port` | JSON integer from 0 through 65535 |
| `time_ns`, `request_time_ns`, `response_time_ns` | Signed decimal string in Unix nanoseconds. `time_ns` is that of the message itself. |
| `offset` | Where the bytes of the message begin in packet `first_frame`, the first captured one that has some: the number of the byte, counted from 0. If a later part of the message was captured before its beginning, both name that part. |
| `frame`, `first_frame`, `revision`, `flow`, `transaction`, `member`, `ordinal`, `session`, `epoch`, `analysis_key`, `capture_point`, `scope`, `vlan`, `vlans`, `interface`, `link_interface`, `section`, `tunnel_path`, `association`, `framing`, `pairing_status`, `pairing_reason` | As in the register search |

A row that lacks what a condition asks for does not meet it, and does not meet the opposite either:
neither `value_gt` nor `value_ne` finds a message without a value. Only `not` finds such rows. A time that
the capture lacks, and a float that is not a finite number, count as `unknown_predicate`.

## Coverage

A search is `incomplete` if a selected session has bytes that could hold more points. `reasons` says why:

| Reason | Meaning |
| --- | --- |
| `no_framed_message` | Bytes that belong to no message, for example a damaged frame, or one that the capture cuts off. |
| `application_fragments_missing` | A DNP3 message came in parts, and the last ones are missing. |
| `evidence_references` | One message has more values than one piece of evidence can hold. That is more than about 1,000. The first ones have rows. |
| `no_protocol_sign` | A connection too long for one replay looks like neither protocol by its port or first bytes. It was not decoded. Select it by `sessions`, or its port by `port`. |
| Any other name | What stopped the decoder in a message, such as a DNP3 object or an IEC 104 type that it does not know. The points before that place have rows. |

This is about the selected protocols only. Unread Modbus bytes do not make a search over points incomplete.
A connection too long for one replay that looks like Modbus is not decoded for it and not counted, unless the
request names its session or port.

- **Long connections** are [decoded in parts](TRANSACTIONS.md#long-connections). Every point is found once, and
  a reply that is certain in the whole connection is certain in its part too. There are exceptions:
  - After a lost packet all later parts have only candidates, as with Modbus.
  - A request to every station (IEC 104) and secure authentication (DNP3) can get any number of replies. A
    refusal can fit several IEC 104 requests. In later parts, exchanges with the same identifiers are only candidates.
  - A DNP3 answer larger than three parts, which is about 40,000 bytes, is cut. Its values can
    have two rows, and the reason is `application_fragments_missing`.
  - The other way round, a reply can be certain in its part and only a candidate in the whole connection. Then
    a contradiction lies in [another part](TRANSACTIONS.md#long-connections).
- **What is not decoded.** [DNP3 workflows](../DNP3_WORKFLOWS.md) lists the DNP3 objects that are. File
  contents, secure authentication and pattern controls are not. Of IEC 104, the types for files (120 to 127)
  and private ones are not.
- **Ports.** A connection on another port is decoded if its first bytes tell the protocol, or if the workspace
  [knows the port](../product/INVESTIGATOR.md#devices-on-other-ports).

## Compared with TShark

TShark is the command line of Wireshark, and decodes these protocols with other code. Each kind of
DNP3 and IEC 104 object that has rows was written to a capture once, and TShark 4.6.4 read it. The tests compare
station, point, type, function, value, quality and time with
[what it said](../../tools/tests/fixtures/tshark/points.json). They are the same but for these cases, in which the
rows follow the standard:

- TShark shows DNP3 deadbands (`g34`) as signed numbers.
- It does not show the marks `over_range` and `reference_error` of analog outputs (`g40`, `g42`).
- It reads only the first object of a header with `g43v1`.
- It shows no values of `g50v4`, `g52v1`, `g80v1` and `g102v1`, nor of the IEC 104 types 17 to 20, 38 to 40, 102, 104,
  106 and 113.

`python3 -B -m scripts.tshark_points` makes the record again with the installed TShark. The captures were
made for the test. Traffic of real stations was not compared.
