# Ask what was written before a shutdown

There is one question: which writes did a device receive before a given
time? The answer lists every Modbus TCP write request in time order, says
what the device replied, and links each statement to its packets. Fixed rules
write it. No language model is involved and nothing leaves the machine.

## Ask in the desktop

Open **Investigator**, import a capture and choose **Refresh snapshot**.

1. Under **Device names**, choose **List devices** and give the device a name.
   You can skip this and use its IP address instead.
2. Under **What was written before a shutdown?**, enter the name or address
   and the shutdown time in UTC. Add a unit ID to ask about one unit.
3. Choose **Show writes**. If sessions are not decoded yet, the answer says how
   many. Choose **Decode and ask again**.
4. Choose **Show evidence** next to a write to see its request and reply bytes.

**Preview the data** shows the exact text the answer is built from. After a
preview, **Show writes** answers from that text only, or says that the evidence
has changed.

To look for reads, single values or other time ranges, use
[Find register activity](../search/TRANSACTIONS.md#search-in-the-desktop).

## Ask from the command line

Run this from the checkout root after building the binaries as in the
[offline demo](INVESTIGATOR.md). It imports a small checked-in capture and names
the device at `192.0.2.2`.

```bash
demo=$(mktemp -d)
bin="${CARGO_TARGET_DIR:-target}/debug"
ws=(python3 -B -m tools.desktop.workspace --workspace "$demo/workspace"
    --capture-root fixtures/semantics --bin-dir "$bin")
"${ws[@]}" import '{"path":"modbus_setpoint_timeline.pcap","capture_point":"local"}'
"${ws[@]}" refresh '{"register_map":"modbus_setpoint_timeline.map.json"}' > "$demo/snapshot.json"
pin=$(python3 -c 'import json,sys;print(json.load(open(sys.argv[1]))["snapshot"])' "$demo/snapshot.json")
"${ws[@]}" endpoints "{\"snapshot\":\"$pin\",\"address\":\"192.0.2.2\"}" > "$demo/endpoints.json"
python3 - "$demo/endpoints.json" <<'PY' > "$demo/labels.json"
import json, sys
found = json.load(open(sys.argv[1]))
node, = found["endpoints"]
label = dict(endpoint=node["endpoint"], name="PLC-1", roles=[], aliases=["pressure controller"])
print(json.dumps(dict(snapshot=found["snapshot"], labels=[label], assets=[])))
PY
"${ws[@]}" annotate "@$demo/labels.json" > "$demo/named.json"
```

A name belongs to a new snapshot, so use the one `annotate` returns. Decode the
sessions, then ask.

```bash
python3 - "$demo/named.json" <<'PY' > "$demo/request.json"
import json, sys
print(json.dumps(dict(
    snapshot=json.load(open(sys.argv[1]))["snapshot"],
    provider="builtin",
    question="Writes to the pressure controller before the shutdown",
    shutdown_ns="1700000015000000000",
)))
PY
pin=$(python3 -c 'import json,sys;print(json.load(open(sys.argv[1]))["snapshot"])' "$demo/request.json")
"${ws[@]}" search-transactions "{\"snapshot\":\"$pin\",\"mode\":\"complete\"}" > "$demo/search.json"
"${ws[@]}" question "@$demo/request.json" > "$demo/answer.json"
python3 -c 'import json,sys
for claim in json.load(open(sys.argv[1]))["claims"]: print(claim["text"])' "$demo/answer.json"
```

The last command prints five writes and how many there are. One of them was rejected
and one got no reply. After its time in UTC, each of these reads as follows. TIME is also one in UTC:

```text
192.0.2.1 asked 192.0.2.2 unit 1 to write 5 to holding register 7 (command 1/20 psi) (function 6). The device rejected it with exception 2 (illegal data address).
192.0.2.1 asked 192.0.2.2 unit 5 to write 3 to holding register 7 (command 3/100 psi) (function 6). No reply was recorded up to TIME, the end of the connection, 7.56 seconds later.
```

`question` never decodes a session itself. `shutdown_ns` is in Unix nanoseconds
and is not included in the range. The question must read
`Writes to NAME before the shutdown`. NAME is a name, another name or an IP
address, and must match exactly one device. A name that covers several
endpoints is ambiguous here. A name with a validity period covers only the
writes within it. `unit_id` is optional. Without a `provider` the operation is
off.

## Read the answer

The answer follows the [answer schema](../schemas/investigation-answer.v2.schema.json).

| Field | Meaning |
| --- | --- |
| `claims` | The claims, each with its citation, whether the evidence supports it, and its `statements` |
| `evidence` | Every listed write with its request, reply, values, references and packet positions |
| `query` | The search behind the answer. Run it again with `search-transactions` |
| `coverage` | Which sessions the search read and what is in no session, in the [search's own terms](../search/TRANSACTIONS.md#candidates-and-coverage) |
| `excluded` | Requests that the query passes over although they might be writes |
| `partial`, `reasons` | Whether anything is missing, and what |
| `omitted` | Listed writes which the provider did not report |

Each write request is one claim, however many registers it covers. Coils
(functions 5 and 15), masks (22) and combined reads and writes (23) are
included. No register map is needed. With one, a claim also gives the names
and scaled values.

A write is a request. An accepted request does not show what the device or the
plant did afterwards. A rejected request names the exception code. For a request
without a reply, the answer says up to when none was recorded, how long that was, and what came then: the
end of the connection or of the recording, or only the
[end of what was searched as one input](../search/TRANSACTIONS.md#what-became-of-a-request).

What was asked can be certain when the reply is not. So `statements` says for each thing how sure it is:

| `about` | What it says |
| --- | --- |
| `request` | What the client asked, and when |
| `reply` | What became of it |
| `count` | How many write requests the search found, and how many of them were checked |
| `search` | Whether there can be more |

| `outcome` | Meaning | On the page |
| --- | --- | --- |
| `verified` | A second program made the evidence again from the packets, and it says this | read again from the packets |
| `candidate` | Something suggests it. For a reply: it fits, but it [may belong to another request](../search/TRANSACTIONS.md#how-sure-a-reply-is) | not certain |
| `unknown` | Packets are missing, or two messages share a transaction ID, or the search did not see everything | not known |

The statement about the search is never `verified`, because no second program looks for more. An answer that was
saved before these statements existed has one label for each claim, and is shown and checked as it was.

`excluded` counts these requests and replies to the same address:

- `units`: writes to other units, when you asked about one.
- `functions`: functions that this product does not decode and that might
  change data, by function code. They make the answer partial.
- `reply_without_request`: replies to writes whose request was not captured.
- `request_time_unknown` and `outside_label_validity`: writes that cannot be
  placed before the shutdown, or that fall outside the name's validity period.

`partial` is true whenever a session was not decoded, bytes are missing, a
declared capture file is absent, a condition could not be tested or a limit
stopped the work. `capture_quality_unavailable` means that the capture is too large
for the [quality view](QUALITY.md#inputs-limits-and-evidence), so losses outside the
decoded sessions are not reported. The example answer is partial for two of these reasons. Two
sessions have missing or conflicting bytes, and three writes have no known time.
An answer with no writes means that none were found in the sessions it read.

## Save an answer to a case

`case-revise` adds an answer to a [case](../cases/PACKAGES.md) with the same
snapshot. It runs the question again and saves only an answer that is identical.
An edited answer is refused with `invalid_answer` or `answer_mismatch`. If a
session was decoded since, ask again and save the new answer. This example makes a
case from the first write and adds the answer.

```bash
python3 -B - "$demo" "$bin" <<'PY'
import json, sys
from pathlib import Path
from tools.desktop.workspace import Workspace

demo, bin_dir = map(Path, sys.argv[1:])
answer = json.loads((demo / "answer.json").read_bytes())
first, pin = answer["evidence"][0], answer["snapshot"]
ws = Workspace(demo / "workspace", Path("fixtures/semantics"), bin_dir)
sessions = ws.call("query", dict(snapshot=pin))["sessions"]
link, = [s["link"] for s in sessions if s["identity"] == first["session"]]
bundle, = [
    b["bundle_sha256"]
    for b in ws.call("open", dict(snapshot=pin, link=link))["bundles"]
    if first["references"]["request"] in {r["sha256"] for r in b["references"]}
]
case = ws.call("case-export", dict(snapshot=pin, include_raw_bytes=True,
                                   selections=[dict(link=link, bundle_sha256=bundle)]))
request = dict(manifest_sha256=case["manifest_sha256"], answer=answer)
(demo / "revise.json").write_text(json.dumps(request))
PY
"${ws[@]}" case-revise "@$demo/revise.json"
```

The answer becomes a note at `answer.json` in a new revision of the case. It is
marked as not authoritative and leaves the text note and findings alone. A
receiver can check that its statements follow from its own evidence. Checking
that evidence against packets needs the workspace, or a finding in the case for
the same transaction. The desktop does not save answers.

## Limits

An answer lists at most 200 writes, the latest before the shutdown. Earlier
ones are counted, and `earlier_writes_not_listed` makes the answer partial.
The evidence for a write takes about 1.8 KB. It may fill half of the smaller of
`context_bytes` and `output_bytes`, so long requests can lower the number of
listed writes. Lower any of these in `limits`:

| Limit | Default and maximum |
| --- | ---: |
| `calls` | 8 |
| `rows` | 200 |
| `context_bytes` | 2,097,152 |
| `output_bytes` | 1,048,576 |
| `time_ms`, checked between steps | 60,000 |

Only Modbus TCP is covered. A reply whose request was lost has no address. A
session too large to decode is left out and reported.
Diagnoses of the capture are summarized in `quality` and never take the place of
a write.

## Supply your own question adapter

This is an interface for a Python program that embeds the workspace. It can
replace the planning step, the completion step or both, for example with a
model. The product ships no such adapter. A request, the command line or the
desktop cannot load one, name a server or pass a key.

This example runs the built-in rules through that interface, with the variables
from above.

```bash
python3 -B - "$demo" "$bin" <<'PY'
import json, sys
from pathlib import Path
from tools.desktop.investigation.question import Builtin
from tools.desktop.investigation.question_provider import QuestionProvider
from tools.desktop.workspace import Workspace

demo, bin_dir = map(Path, sys.argv[1:])
request = json.loads((demo / "request.json").read_bytes())
adapter = QuestionProvider("example", plan=Builtin.plan, complete=Builtin.complete)
ws = Workspace(demo / "workspace", Path("fixtures/semantics"), bin_dir,
               question_provider=adapter)
selected = dict(request, provider="example")
preview = ws.call("question-preview", selected)
print(len(preview["context"]), "bytes to approve")
answer = ws.call("question", dict(selected, approved_sha256=preview["context_sha256"]))
print(len(answer["claims"]), "claims,", len(answer["omitted"]), "omitted")
PY
```

The name must match `[a-z][a-z0-9_.-]{0,63}` and cannot be `builtin` or `none`.
Both callbacks take and return UTF-8 JSON bytes.

1. `plan` receives `question`, `snapshot`, `shutdown_ns`, `unit_id` and `rows`.
   It returns an array of objects with `tool` and `arguments`, in this order:
   `resolve_device` with `name`, `query_transactions` with `operation` set to
   `write`, `before_ns` set to `shutdown_ns` and `rows`, then `get_evidence` and
   `quality_context`. Every `arguments` object includes `snapshot`. The
   workspace checks the scope and runs the tools itself.
2. `question-preview` stops there. It returns the `context` that `complete`
   would receive and its `context_sha256`. Show it to the person who decides.
3. `question` needs that digest as `approved_sha256`. The workspace gathers the
   evidence again and calls `complete` only if the digest is the same.
   Otherwise the reason is `preview_not_approved` or `context_changed`.
4. `complete` returns an object with `claims`. A `write` claim cites one evidence
   row and repeats its `write` object. A `count` claim cites the result. Anything
   else is `prose`, and prose is shown as unchecked.

The workspace writes every checked sentence from the evidence. If a claim
differs from its evidence, it is marked `contradicted` and the sentence shows
the evidence, not the claim. Writes that no supported claim reports are listed
in `omitted` and make the answer partial.

Faults are reported as `provider_unavailable` (raise `ProviderUnavailable` or an
`OSError`), `provider_timeout` (a `TimeoutError`), `provider_failed` (any other
exception) or `invalid_model_output`. The exception text is not included.

An adapter runs as trusted code inside the host. The workspace cannot interrupt
it, or see what it sends. `plan` runs before any approval and receives the
question, which can hold a device name. Set deadlines, size limits and rules for
handling data in the adapter. The [security notes](../../SECURITY.md) state what
the workspace guarantees.

An answer from an adapter has no `schema` field and cannot be saved to a case.
