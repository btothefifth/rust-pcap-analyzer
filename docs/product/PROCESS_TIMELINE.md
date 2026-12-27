# Process values and configuration history

A change in a reported value establishes what the capture shows. It
cannot establish who changed a setting, whether a device applied a write,
or whether a physical process changed. A request, acknowledgement and
subsequent readback have separate observations and times. A readback
requires a read requested strictly after the write and answered at or
after that read request, with exact timestamps. An earlier outstanding
poll cannot consume the next readback. A readback can differ. A response to a combined read/write reports the response and its
read values. It does not independently echo the written value.

## Reproduce a setpoint change

Run in Bash from the checkout root. The synthetic capture contains a
register map in a companion file. The example uses a fresh workspace.

```bash
cargo build --locked --offline --workspace --bins
demo=$(mktemp -d)
ws=(python3 -B -m tools.desktop.workspace --workspace "$demo/workspace"
    --capture-root fixtures/semantics --bin-dir "${CARGO_TARGET_DIR:-target}/debug")
"${ws[@]}" import '{"path":"modbus_setpoint_timeline.pcap","capture_point":"local"}'
"${ws[@]}" refresh '{"register_map":"modbus_setpoint_timeline.map.json"}' > "$demo/snapshot.json"
pin=$(python3 -c 'import json,sys;print(json.load(open(sys.argv[1]))["snapshot"])' "$demo/snapshot.json")
query="{\"snapshot\":\"$pin\"}"
"${ws[@]}" timeline "$query" > "$demo/timeline.json"
"${ws[@]}" timeline-case "$query" > "$demo/package.json"
```

Inspect holding register 100. The capture shows a reading of 20 psi,
a write requesting 25 psi, an echo and a later report of 25 psi. Only
the two reported values establish a change. Compare the input register
200 pressure series across the intervening gap. The chart draws no
connectors and fills in no missing observations.

Open this workspace with the [desktop server](INVESTIGATOR.md) using the
same capture root and binaries. Select **Show timeline**. A point leads to
the replayed register bytes, the session and its [graph edge](TOPOLOGY.md).
The authenticated route `/api/workspace/timeline` accepts the CLI request.
A [timeline case](../cases/PACKAGES.md) carries the unpaged result and its
dependencies for verification on another machine. Live graph links are
workspace navigation and are omitted from that portable result. The case
command refuses a selection that cannot supply its complete dependencies.

## Select and interpret observations

Use an explicit snapshot. Each request runs or reuses up to 64 verified
default jobs. A TCP session takes one, and a session too long for one
replay takes one for each of its
[parts](../search/TRANSACTIONS.md#long-connections). Choose sessions with
`input`, `scope`, `server` and a half-open `time_ns` range of decimal
strings in `selector`. Only the parts that overlap that time are replayed.
In the desktop, enter the device and the times in UTC.

Replay admission allows 60 seconds and 128 MiB of combined result files
and manifests, and [several replays](../search/TRANSACTIONS.md#several-at-a-time)
run at a time. A failed replay stops the request. So does a selection of more
than 64 jobs (`timeline_limit`), and then a device or a shorter time helps.
A long session that nothing marks as Modbus is not replayed. `omitted`
names it (`no_modbus_sign`). It also names the sessions of DNP3 and IEC 104 (`not_modbus`), because a timeline
has only the values of Modbus. The [point search](../search/POINTS.md) has theirs. The selectors `unit_id`, `space` and `address` narrow
observations after replay. Use
`filters.functions` and `filters.kinds` to refine the visible rows.
The [report](../schemas/process-timeline.v1.schema.json) binds the
selection, bin width, job keys, quality inputs and builder to a snapshot. If a [damaged or
unchecked capture](DEPLOYMENT.md#when-a-stored-file-is-damaged) is concerned, it has the layout
[`v2`](../schemas/process-timeline.v2.schema.json), which says so and is otherwise the same.

- **Wire values** retain register words, source references and pairing
  status. Unpaired read values have no established address. Conflicting
  bytes produce an undecoded observation.
- **Interpretations** use the [versioned map](MODBUS_TCP.md) and keep
  its identity and selection status. Check the mapping and unit before
  comparing values. A version change within a transaction can prevent
  interpretation. Each series has its own device, field and map context.
- **Time** retains the original clock. Only exact Unix nanoseconds enter
  the time axis. The example uses PCAPNG under a `.pcap` filename to
  represent fractions of a nanosecond. The companion untimed capture
  exercises Simple Packet Blocks through direct bundle analysis. Session
  export cannot reproduce these blocks.
- **Continuity** comes from [quality rows](QUALITY.md). Changes and readbacks
  name intervening unknown intervals. A member boundary alone does not
  break continuity. One-second bins by default retain counts, extrema,
  first and last observations and links. Set `bin_ns` to change the width.
- **Captures with very many connections** can be too large for a [quality view](QUALITY.md#inputs-limits-and-evidence).
  The timeline then has only the intervals of its own connections and of missing files. Only the files with their
  packets are read for it, and these can have 1 GiB for each input. The entry in `inputs` names the `limit`. What is
  missing in other connections is not told. A `timeline-case` is still refused, because who checks it computes
  the whole view. With more than 65,536 connections altogether, `edges` is empty too.

## Values that are not verified

A reply [may belong to another request](../search/TRANSACTIONS.md#how-sure-a-reply-is) if something
before it is missing. The timeline shows it under other names:

| Verified | Not verified |
| --- | --- |
| `value_reported` | `value_candidate`. The word was sent, but maybe from another address. |
| `write_acknowledged`, `write_response_observed`, `write_rejected` | `write_reply_candidate`, with the first name in `candidate_for` |
| `change_observed` | `change_candidate` |
| `read_back`, `read_back_different` | `candidate_read_back`, `candidate_read_back_different` |

Values that are not verified have series of their own: `candidate_read`, and `candidate_write` for
requests. A change or a readback never compares one with a verified value. The two last rows of the table appear only with
`"candidates": true` in the request, or **Values not verified → Show apart and compare** in the
desktop. A request after a loss has the `framing` `candidate`, and only a candidate can be its
readback. The next verified value of that register is then no readback of the write before it
either, because the uncertain request may have changed it.

A write without a reply is `write_unconfirmed`, and `reason` says why. In a long connection
a reply can come so late that it is decoded in [another part](../search/TRANSACTIONS.md#long-connections).
If that part still shows the write, the timeline has the reply like any other. If not, the reason
is `response_in_a_later_part`, or `response_may_be_missing` if packets are missing or
several requests with the same number waited. `no_response_before_the_connection_ended` means that
the whole connection has no reply. `no_response_before_the_recording_ends` means that there is none
in what was recorded, and that the connection had not ended.

## Pages and limits

Use `timeline-page` with `page_size` from 1 through 200 and repeat the
request with the returned `next_cursor` as `cursor`. Pass a link from
`points` as `point` to `timeline-point` with the same query. Links and
cursors cannot cross snapshots. A changed selection or result requires
a new query. Defaults for `limits` are 4,096 rows, 512 series and
4,096 bins. A refusal names the exceeded limit. Paging bounds the reply
and does not enlarge the underlying observation budget.
