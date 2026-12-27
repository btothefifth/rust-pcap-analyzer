# Compare two times of Modbus traffic

The offline [workspace](INVESTIGATOR.md) compares Modbus/TCP traffic in two
windows of time at one capture point, for example yesterday and today. It
reports new clients, new functions, bursts of writes and values outside
their earlier range. A difference says what the captures show. It does not
say why it happened, who intended it or what the device did.

## Try the example

Two small synthetic captures show the same plant network a day apart. On
both days a panel polls a pressure and writes a setpoint. On the second day
another host writes a coil and mask-writes a register, the panel writes
three setpoints in a row, and one reading is high.

Run in Bash from the checkout root:

```bash
cargo build --locked --offline --workspace --bins
demo=$(mktemp -d)
ws=(python3 -B -m tools.desktop.workspace --workspace "$demo/workspace"
    --capture-root fixtures/semantics --bin-dir "${CARGO_TARGET_DIR:-target}/debug")
"${ws[@]}" import '{"path":"modbus_baseline_day1.pcap","capture_point":"plant"}'
"${ws[@]}" import '{"path":"modbus_baseline_day2.pcap","capture_point":"plant"}'
"${ws[@]}" refresh '{"register_map":"modbus_baseline.map.json"}' > "$demo/snapshot.json"
pin=$(python3 -c 'import json,sys;print(json.load(open(sys.argv[1]))["snapshot"])' "$demo/snapshot.json")
rules=$(cat fixtures/semantics/modbus_baseline.rules.json)
"${ws[@]}" baseline-run "{\"snapshot\":\"$pin\",\"rules\":$rules}" > "$demo/run.json"
python3 - "$demo/run.json" <<'PY'
import json, sys
for result in json.load(open(sys.argv[1]))["results"]:
    for item in result["bins"]:
        if item["outcome"] == "alert":
            first = item["evidence"][0]
            print(item["reason"], first["client"]["address"], "function", first["function"],
                  "observed", item["observed"], "baseline", result["baseline"])
PY
```

It prints five alerts:

```text
peer_not_in_baseline 192.0.2.9 function 5 observed 2 baseline 0
function_not_in_baseline 192.0.2.9 function 22 observed 1 baseline 0
function_not_in_baseline 192.0.2.9 function 5 observed 1 baseline 0
write_rate_above_threshold 192.0.2.1 function 6 observed 5 baseline 1
outside_baseline_range 192.0.2.1 function 4 observed {'maximum': '9', 'minimum': '43/10', 'readings': 3} baseline {'maximum': '22/5', 'minimum': '4', 'readings': 15}
```

Values are exact fractions: 43/10 is 4.3 bar. Now leave out the second host
and compare the two runs:

```bash
quiet=${rules//'"exclusions": []'/'"exclusions": [{"client": "192.0.2.9"}]'}
"${ws[@]}" baseline-run "{\"snapshot\":\"$pin\",\"rules\":$quiet}" > "$demo/quiet.json"
runs=$(python3 -c 'import json,sys;print(json.dumps(dict(zip(("old","new"),(json.load(open(p))["run"] for p in sys.argv[1:])))))' "$demo/run.json" "$demo/quiet.json")
"${ws[@]}" baseline-diff "$runs" > "$demo/diff.json"
python3 -c 'import json,sys;[print(c["change"], c["rule"]) for c in json.load(open(sys.argv[1]))["changes"]]' "$demo/diff.json"
```

The new client and both new functions are `removed`. The burst and the high
reading are `changed`, because their rules changed and the burst is now
three writes.

The [desktop](INVESTIGATOR.md) has the same comparison under **Compare
Modbus behavior**. It takes UTC times, or the rules file under **Custom rules**.

## Write rules

A [rules document](../schemas/baseline-rules.v1.schema.json) holds up to 16
rules. The [example](../../fixtures/semantics/modbus_baseline.rules.json) has one
of each kind:

| Rule | It alerts when |
| --- | --- |
| `new_peer` | A client address sent a request to a server and unit, and none in the baseline. |
| `new_function_code` | A server and unit got a request with a function that nobody used in the baseline. |
| `write_rate` | One bin has more write requests than the busiest baseline bin times `threshold`. |
| `process_range` | A reported value lies outside the lowest and highest baseline value. |

- The first three count every request, whatever its function, and whether the
  server answered, rejected or ignored it. Writes include coils, mask writes and
  the combined read and write.
- `process_range` uses values from paired responses that a register map
  interprets. Another map version or unit of measure starts a new comparison.
- `scope.capture_point` is the name given at import. Different points, VLANs,
  tunnels and interfaces are never mixed. Different files from one point are.
- `baseline` and `held_out` are windows in Unix nanoseconds. They include
  their start and exclude their end. Both consist of whole bins of `bin_ns`,
  counted from Unix time zero.
- `exclusions` leave out a `client` address, a `function` or an `interval`.
  The result counts what each one removed from each window. The first match counts.
- `minimum_coverage` is the share of baseline bins that must be covered for an
  alert, such as `{"numerator":3,"denominator":4}`. Without it, all must be.
- `certainty` says what to do with a connection of which part is missing, because packets were lost
  or it was open before the capture began. Its replies [could belong to other
  requests](../search/TRANSACTIONS.md#how-sure-a-reply-is), and a request after the missing part
  could be the middle of another message.
  - Without it, or with `"verified"`, a rule leaves them out and counts them in `skipped`, as
    `reply_not_verified` or `framing_not_verified`. Their bins are not covered for that register,
    or for that client and server. So an alert never rests on them.
  - With `"candidate"` they count. Every finding is then a `candidate_alert`, and a
    `process_range` result says how many of its values are `candidates`.

## What counts as covered

What was seen counts, however little of its bin was captured. What was not
seen counts only where the bin is covered.

A bin is covered when the captures of that point span all of it, and nothing
the comparison depends on may be missing from it. A file spans the time from
its first to its last packet, so a quiet minute inside a file is covered. These
things uncover a bin:

- lost or undecodable bytes in a Modbus connection of the same server, and for
  `new_peer` also of the same client;
- a frame cut before its connection could be named, or packets dropped by a live
  recording, since they could be anyone's;
- a connection that could not be evaluated;
- a packet with data that [belongs to no connection](../search/TRANSACTIONS.md#what-is-in-no-session), if it has a
  port of Modbus or an end that speaks Modbus somewhere in the files, or if nobody can tell (`unassigned_frame`). This
  happens when a device goes on after a reset. It uncovers the servers with this address and VLAN on every interface and in
  every tunnel, or all if it does not say.
  Encrypted Wi-Fi frames do not count, because nobody can read them;
- for `process_range`, a response without its request or a register without a map;
- a message that is not verified, unless the rule has the `certainty` `candidate`;
- for the two novelty rules, an excluded interval of the baseline.

Lost bytes in other services do not matter. Neither does a Modbus connection
without a recorded end. A [damaged capture](DEPLOYMENT.md#when-a-stored-file-is-damaged) may have had anything at any
time (`input_damaged`). A result does not say that a capture [was not read since it
changed](DEPLOYMENT.md#when-a-stored-file-is-damaged). `status` does. Each result lists its uncovered intervals and the reasons.

## Read a result

The [run](../schemas/anomaly-run.v2.schema.json) has one result per rule and key,
with one outcome per bin of the held-out window:

| Outcome | Meaning |
| --- | --- |
| `alert` | The condition is met, enough of the baseline is covered, and a second program read the connections that the rule compares again from the packets and found the same. |
| `candidate_alert` | The condition is met, but not all of these connections were read again, or the rule also uses what is not verified. |
| `no_alert` | The bin is covered and the condition is not met. |
| `partial_scope` | The condition is met but too little of the baseline is covered, or an observation without an exact time could change the answer. |
| `insufficient_data` | The bin or the whole baseline is not covered, has no value to compare, or lies where two files overlap. |
| `uninterpreted` | Readings exist, but none has a usable value. |

An alert names the client, server, unit, function and values. It keeps up to 16
transactions as links into the capture and the true count. Readings outside the
range come first.

A run compares the [rows](../search/TRANSACTIONS.md#rows-and-their-evidence) of a search, which one program made.
Before it calls anything an `alert`, it makes the evidence again of every connection, or part of one, that can have a message
with that key in the baseline or in that bin, and compares it with the rows. That is what the rule rests on: a new function is new only
if the whole baseline does not have it.

- `checked` of the run and of each finding has the number of `connections` that were read again, `of` how many. A connection
  that was not decoded, or of which nobody knows which side is the device, counts in `of` if it can have such a message.
- At most 256 connections are read again, which `limits.checks` can change, and that takes at most half of
  the time that is left. A finding beyond that is a `candidate_alert`. Compare a shorter time or fewer devices, or allow more.
  A connection that takes longer than that is read to its end, and the run does not fail because of it.
- If the evidence does not agree with the rows, the run stops with an error.
- The check does not cover `no_alert`, nor the list of packets that belong to no connection.

Read these lists before you trust a quiet result:

- `captures`: the time each file covers, and the frames that belong to no connection.
- `missing_files`: files that a capture chain declares and nobody imported, and
  files without packet times.
- `overlaps`: times that two files of one point both cover. A packet may be in both,
  so `write_rate` does not judge these bins.
- `not_evaluated`: Modbus connections that were not read, with times and a reason.
- `skipped`: observations each rule could not use, by reason.

## Import files so that coverage is right

- Import separate days as separate files, with the same `capture_point`.
- Import rotated files as one [capture chain](../index/CHAIN.md). As separate files
  they leave the time between the last packet of one and the first of the next
  uncovered.
- Do not merge captures with a pause between them. A merged file does not
  show the pause and counts as continuous.

## Compare runs and keep findings

`baseline-open` returns a stored run by its digest. `baseline-diff` compares two,
as above. Each change names the rule, key, bin and both outcomes. `removed` means the
condition was checked again and not met. An alert that could not be checked
again is `coverage_lost` or, if the bin or key is gone, `not_compared`. A run of an earlier version opens as it
was. Its alerts rest on rows alone, and the page says so.

A [case](../cases/PACKAGES.md) can cite an alert. The desktop does this under
**Review this alert in a case**. The case holds the run, its rules and the
cited transaction. Checking the other bins again needs the original snapshot.

`baseline-review` takes `manifest_sha256`, `alert` and a `label`: `useful`, `benign`,
`unknown` or `dismissed`. It makes a new case revision and adds one line below the
analyst's note. The run and the earlier revision do not change. A later
`case-revise` with a `note` replaces the whole note, including these lines.
`baseline-evict` deletes one run unless a case holds it.

## Limits

- Only Modbus/TCP on port 502, or on the [ports that the snapshot knows](INVESTIGATOR.md#devices-on-other-ports),
  has a known client and server. Connections on other ports that look like Modbus are listed in `not_evaluated`.
- A long connection is decoded in [parts](../search/TRANSACTIONS.md#long-connections), and
  only those within the two windows. A part that was not decoded uncovers its own time. An
  alert links to the part that holds the transaction.
- A connection that lost bytes keeps its pairs, but those after the loss are not verified. A
  response whose request was lost has no address, so its value is not compared.
- A connection that was open before the capture began has no verified pairs. If it stays open for
  days, ask for candidate alerts or import captures that contain its start.
- One run decodes for at most two minutes. The rest is listed as `replay_budget`. Run it
  again to continue, or decode the connections with a search first.
- A final segment that the capture lost, and that nothing after it reveals, is not detected.
- Files at one point are compared by time. A wrong capture clock is not detected.
- `limits` can lower the defaults: 1,024 `feature_keys`, 131,072 `bins` over all keys,
  4 MiB `state_bytes`, 1,024 `alerts`, 16 `evidence_links`, 16 MiB `output_bytes` and
  300,000 `time_ms`. A run that exceeds one, or is cancelled, stores nothing. Use wider
  bins if a run over many registers exceeds `bins` or `output_bytes`.
- The rules have been tried on synthetic captures only. How many alerts a real
  network produces has not been measured.
