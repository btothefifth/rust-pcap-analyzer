# Compare one conversation at two sensors

Use this when two sensors recorded the same traffic and you want to know what
one of them holds and the other lacks. A `candidate` means that two sensors
hold the same bytes at times which can agree. It does not prove that both saw
one physical packet, and it says nothing about cause. Bytes from one sensor
never complete a stream from another.

## Try it

Start in the checkout root with Bash and the Rust toolchain. The example
records three register reads at two sensors. Sensor B runs 100 ns fast and
lacks the second response.

```bash
cargo build --locked --offline --workspace --bins
export demo=$(mktemp -d)
bin="${CARGO_TARGET_DIR:-target}/debug"
ws=(python3 -B -m tools.desktop.workspace --workspace "$demo/workspace"
    --capture-root "$demo/captures" --bin-dir "$bin")
python3 -B - <<'PY'
import os
from pathlib import Path
from tools.tests.captures import START, Plant

captures = Path(os.environ["demo"], "captures")
captures.mkdir()
for point, ahead, lost in (("A", 0, ()), ("B", 100, (1,))):
    plant = Plant(start=START + ahead).connect("plc")
    plant.read("plc", 100, 7).read("plc", 100, 8, lost=lost).read("plc", 100, 9)
    (captures / f"{point}.pcap").write_bytes(plant.pcap())
PY
"${ws[@]}" init '{}'
"${ws[@]}" import '{"path":"A.pcap","capture_point":"A"}'
"${ws[@]}" import '{"path":"B.pcap","capture_point":"B"}'
"${ws[@]}" refresh '{}'
"${ws[@]}" status '{}' > "$demo/status.json"
```

The request holds a snapshot, a profile and one clock model for each sensor.
All of them are inline documents. No field opens a file.

```bash
python3 -B - > "$demo/request.json" <<'PY'
import json, os
from pathlib import Path

status = json.loads(Path(os.environ["demo"], "status.json").read_bytes())
points = {row["capture_point"]: row["input"] for row in status["inputs"]}
profile = dict(
    schema="pcap-evidence.correlation-profile.v1",
    inputs=[points["A"], points["B"]], reference="A",
    basis="modbus_message", window_ns="1000", candidates=16,
    scope_equivalences=[],
)
clocks = [
    dict(schema="pcap-evidence.clock-model.v1", capture_point=point, reference="A",
         intervals=[dict(start_ns="0", end_ns="1800000000000000000",
                         offset_ns=offset, uncertainty_ns="20",
                         basis="operator statement for this example")])
    for point, offset in (("A", "0"), ("B", "-100"))
]
print(json.dumps(dict(snapshot=status["snapshot"], profile=profile, clocks=clocks)))
PY
"${ws[@]}" correlate-sensors "$(cat "$demo/request.json")" > "$demo/result.json"
python3 -B - <<'PY'
import json, os
from pathlib import Path

result = json.loads(Path(os.environ["demo"], "result.json").read_bytes())
print(result["statuses"])
for group in result["groups"]:
    if group["missing_at"]:
        print(group["key"], "missing at", group["missing_at"], group["visibility"])
PY
"${ws[@]}" sensor-correlations '{}'
```

It prints five `candidate` messages and one `partial_visibility`. The missing
message is the response with transaction ID 2 at B. In the desktop, use
**Compare capture points** in the [Investigator](INVESTIGATOR.md).

## Choose what to compare

Select two to eight inputs with different capture points. A chain counts as one
input. Each pair is compared separately. The `basis` in the
[profile](../schemas/correlation-profile.v1.schema.json) selects the unit.

| Basis | Two observations meet when these agree | Then these bytes decide |
| --- | --- | --- |
| `modbus_message` | Direction, transaction ID, unit and function. An exception meets the normal response. | The whole Modbus message, for every function |
| `transport_segment` | Direction, TCP sequence, acknowledgement, flags and length. For UDP, the payload itself. | The TCP or UDP payload |
| `ip_packet_exact` | The same as a segment | The whole IP packet. A router changes it. |
| `session` | Community ID | None. Only the extent in time is compared. |

Addresses, ports and the network scope must agree too. The scope is the
interface, VLANs and tunnel. If the sensors see one network on different
VLANs or interfaces, declare it in `scope_equivalences`. Each entry maps
capture points to scopes, such as `{"A": {…}, "B": {…}}`. Copy the scopes from
`inputs.<point>.scopes` in a result. Address translation is not supported.

The optional `selection` limits the work to one conversation, one time or both:

```json
{"tuple": ["192.0.2.1:42000", "192.0.2.2:502"],
 "time_ns": ["1700000000000000000", "1700000001000000000"]}
```

The time is reference time and excludes its end. Observations without a
reference time are always included. Next to a selected edge, a group of repeated
observations can be cut short.

## State the clocks

Each [clock model](../schemas/clock-model.v1.schema.json) lists intervals of raw
time `[start_ns, end_ns)` in order. `offset_ns` is added to the raw time to get
reference time. `uncertainty_ns` is how far that can be wrong either way. The
reference sensor needs a model too, with offset zero. The tool does not
estimate clocks. `basis` states why you believe the numbers.

Two observations can match when their time bounds are at most `window_ns` apart.
Time outside every interval is unknown. It is never treated as zero offset.
`order` names the earlier sensor only if the bounds are apart.

## Read the result

| Status | Meaning |
| --- | --- |
| `contradictory` | The key agrees and the bytes differ. |
| `partial_visibility` | One sensor has no match. It did record the conversation around this time. |
| `no_candidate` | One sensor has no match and did not record this conversation around this time. |
| `ambiguous` | Several observations could match. None is chosen. |
| `time_unresolved` | A packet has no exact time. |
| `clock_unknown` | No clock model covers the time. The bytes may agree or differ. |
| `candidate` | One observation at each sensor, with the same bytes. |

`counts` holds the true number at each sensor. `candidates` in the profile
only limits how many `members` are shown, and `more` tells when some are not.

If `missing_at` names a sensor, `visibility` says what its silence is worth:

- `not_observed_in_covered_interval`: its files span this time and nothing below
  applies. This is still no proof of absence on the wire, because a sensor can
  lose packets without reporting it.
- `interval_partly_covered`: it recorded this time with the limits listed in
  `visibility_reasons`.
- `interval_not_covered`: it is unknown whether it recorded this time.

| Reason | What limits the answer |
| --- | --- |
| `outside_capture` | Part of the time is before, after or between its files, or outside its clock model. |
| `uncompared_packets` | It holds packets here which could not be compared. See `excluded`. |
| `session_not_replayed` | Its session was too large or could not be replayed. |
| `other_copy_recorded` | It holds unmatched payload at the same place in the stream, or an unmatched datagram nearby. Receive offload, which joins segments, looks like this. |
| `nothing_matched_in_conversation` | It holds the conversation and nothing in it matched. Check the clocks, or compare by message. |
| `endpoints_in_other_scope` | It shows the same endpoints on another interface, VLAN or tunnel. |
| `drops_reported` | Its PCAPNG statistics report dropped packets. |
| `clock_unknown`, `time_unresolved` | The time cannot be placed. |

Each entry of `inputs` counts what was compared and what was not.
`unreplayed_sessions` names sessions that the rest was compared without.
`coverage` lists the reference time that the sensor's files span. `excluded`
counts what was left out, by reason:

- `unsupported_layout`: a fragment, a packet in a tunnel or an IPv6 extension
  header.
- `payload_without_modbus_message`: payload which completes no message, for
  example half a response.
- `message_beyond_selected_time`: a packet of a message which is only partly in
  the selected time.
- `non_tcp_session`: a session which the Modbus basis skips.
- Any other name says why a packet belongs to no session. A cut packet is
  `link_decode_rejected`.

## Pages, saved comparisons and limits

Groups come in pages of at most 100, one status to a page, in the order of the
status table. `pages` lists them. `correlate-sensors` returns the first page.
Read others with `sensor-correlation` and
`{"version":"…","page":2}`. The [version](../schemas/sensor-correlation.v1.schema.json)
is the digest of the result. `sensor-correlations` lists the saved ones, and
`delete-sensor-correlation` removes one by `version`.

A comparison stops with `correlation_limit` and saves nothing when it exceeds
200,000 compared packets, 120 seconds or 64 MiB of result. Choose one conversation or a
shorter time then. On one desktop computer with synthetic captures:

| Input at each of two sensors | Basis | Time | Result |
| --- | --- | --- | --- |
| 20,060 packets, 20 connections | `transport_segment` | 1.4 s | 29 MB |
| 40,060 packets, 20 connections | `transport_segment` | 2.8 s | 59 MB |
| 10,000 polls, 20 connections | `modbus_message` | 24 s | 35 MB |
| 3,000 polls, 1 connection | `modbus_message` | 6.5 s | 10 MB |

The size of the result was the first limit, at about 45,000 matched packets.
A connection of 3,000 single-register polls could be replayed and one of 4,000
could not. A time selection does not shorten a replay. Compare such a connection
with `transport_segment`.

## Cite a comparison in a case

Add `"correlation":{"version":"…","page":1,"group":"…"}` to a selection of
[`case-export`](../cases/PACKAGES.md). The group must contain the session
of the selection's `link`. For `modbus_message` it must also contain the cited
exchange: take the bundle from `open` whose `flow` and `transaction` equal
those of the member. The case then holds the page, the result, the profile and
the clock models. Deleting the comparison returns `retained_pinned_by_case`
while a case holds it. Verification checks these documents against each other.
It does not repeat the comparison, and the packets of the other sensor are only
referenced.

A session without a Modbus exchange cannot be cited, because a case needs one.

## What it cannot tell

- Within a file, coverage runs from the first packet to the last. A sensor that
  stalled in between looks covered. Between the files of a chain nothing is
  claimed.
- After a lost TCP segment the pairs of requests and responses in that connection
  are [not certain any more](../search/TRANSACTIONS.md#how-sure-a-reply-is). Messages are still compared, each
  with its own `pairing`.
- A device which rewrites sequence numbers prevents matches by segment.
  Compare by message.
- Packets in tunnels are not compared one by one. Sessions and Modbus messages
  in tunnels are.

- A comparison does not say that a capture [was not read since it
  changed](DEPLOYMENT.md#when-a-stored-file-is-damaged). `status` does, in `unchecked`.

The tests use synthetic captures. Real clock accuracy has not been measured.
