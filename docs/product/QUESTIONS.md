# Offline questions about register writes

The optional `fake` provider recognizes one question form. Everything runs in
the workspace process. No model, provider URL, token or weights are needed.
Omitting `provider` disables the operation. Local servers and hosted providers
are unsupported.

## Try the timeline fixture

Use the [workspace CLI](INVESTIGATOR.md) with capture root
`fixtures/semantics`. Import `modbus_setpoint_timeline.pcap` with capture point
`local`. Refresh with `{"register_map":"modbus_setpoint_timeline.map.json"}`.
Use [topology](TOPOLOGY.md) to label the observed endpoint at `192.0.2.2`
with alias `pressure controller`. Use the resulting snapshot digest in
each subsequent call. Run [register search](../search/TRANSACTIONS.md)
with `mode` set to `complete` to prepare committed default replays.

Pass the same JSON to `question-preview` and `question`, replacing SNAPSHOT.
In the desktop, open **Investigator → Offline write questions** and enter
the question, cutoff and unit. Select **Preview offline context**, then
**Run fake provider**. A changed context requires a fresh preview.

```json
{
  "snapshot": "SNAPSHOT",
  "provider": "fake",
  "question": "Writes to the pressure controller before the shutdown",
  "shutdown_ns": "1700000015000000000",
  "unit_id": 1
}
```

The analyst supplies an exclusive Unix nanosecond bound. Unit 1 disambiguates
the fixture's multi-unit server. An unambiguous device can omit `unit_id`.
A name or alias must identify one annotation and endpoint. Matching uses
the observed capture point, packet scope, server address and port, and
units declared by the pinned register map. Map versions supply device
identities. Interpretation validity stays with the decoder. Asset validity
also constrains request time. An unresolved or ambiguous selection stops
the query. A query searches all TCP candidates and never starts a replay.

With all nine timeline sessions available, the example matches five items,
including one FC23 write. Two requests with unknown time cannot satisfy the
cutoff. A matched word is one item, so two words in one transaction count
twice. The count and partial flag refer to search coverage. A zero count
does not establish absence. Pairing statuses and reasons come verbatim
from the replay, including `paired` with `matching_identifiers_not_causality`.
No physical effect follows from these observations.

## Read the result

The [answer schema](../schemas/investigation-answer.v1.schema.json) records
the pinned investigation, query, result digest, tool decisions, coverage,
claims and their evidence. Use the displayed query with `search-transactions`
to edit and rerun it. The answer reads committed results independently of
the writable search cache. Adding or evicting replays can change coverage,
context and the answer under the same snapshot. Compare their digests.

Preview returns the exact UTF-8 context string passed to the in-process
completion step. Payload omission is not anonymization. Addresses, labels,
times, decoded values and short-range hashes may be sensitive. The call
trace records tool names, argument and result digests, and refusal reasons.
The application does not write a prompt or completion log.

Typed sentences are rendered from checked values. A stored-bundle verdict
compares a structured assertion with verified replay data or the search
count. A resolved citation alone establishes no truth about prose.
The internal checker also supports source record hashes and fresh bundle
reproduction for a committed result. Request failures have no outcome.
Unavailable dependencies and contradicted assertions are separate.
Opening an investigation still requires its workspace dependencies.
There is no question service over a detached references-only package.

Only the operator can save an answer. Pass `manifest_sha256` and the answer
object as `answer` to `case-revise` for a case at that snapshot. The new
revision holds one non-authoritative answer note at `answer.json`.
It preserves the text note and findings. Replacing an answer creates
another revision. Verification checks note integrity and structure only.
Retention holds the note bytes and follows no links from its claims.

## Bounds

Optional `limits` can lower the defaults of 8 calls, 200 rows per tool,
2 MiB of completion context, 1 MiB of model output across planning and
completion, and 60,000 ms checked between operations. A budget stop
marks the answer partial. Cancellation returns no answer. Replay requests
are disabled in both public operations. A test host can separately allow
a bounded number of pinned submissions. No model output changes policy.
