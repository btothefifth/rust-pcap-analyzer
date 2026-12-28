# Local replay jobs and cached results

A job names a replay request from an investigation snapshot. Two snapshots
can use one cached result when all inputs to that result agree. For example,
the next file of a rotation gives a new investigation snapshot. A session without
packets in that file keeps its receipts and analysis settings, and so its result.
The original and later requests each retain their own snapshot digest.

## Identity and stored files

The [replay envelope](../schemas/replay-job.v1.schema.json) records the
snapshot and the fail-only byte and time limits. These three values are
outside the result key. The key covers the session, the receipts and gap records of the
[files that its export follows from](../export/CONTRACT.md), the declaration header where
applicable, the packets of the part if the job covers only a
[part of a long session](../search/TRANSACTIONS.md#long-connections), the export
and analysis options, the profile, each engine role's executable
digest, and the maps. The key uses the binary encoding in
`tools/desktop/investigation/job_key.py`. Reopening by key and snapshot
checks that an envelope for that snapshot was submitted. The service uses
the current job's envelope when it belongs to that snapshot. For another
snapshot it selects the submitted envelope with the largest byte allowance.
This keeps a rejected small request from blocking access to an earlier result.
If the records are gone too, a request that adds the `session`, and the `part` if there
is one, still finds the result. The service derives the key from the snapshot again and
compares it. Every row of a search has these members.

The service owns these directories under the investigation root.

| Location | Purpose |
| --- | --- |
| `replay-jobs/<key>/<envelope-sha256>.json` | Immutable request, including its originating snapshot |
| `replay-jobs/<key>/state.json` | Atomically replaced state, attempt count and issue codes, with the digest of all these. While a result is made again, `expected_sha256` has the digest that it had |
| `replay-jobs/<key>/analysis-sha256` | Expected digest of the canonical analysis manifest, retained across cache eviction |
| `replay-work/` | Private staging directories for individual attempts |
| `results/<key>/` | One published result per key |
| `quarantine/` | Damaged entries kept for inspection |

The state and `analysis-sha256` have the same digest. If a few digits of one are others, that is damage of the
record and not another result, because the digests of two results differ in nearly all digits. The result itself then tells the right one. A
result is refused with `reproduction_mismatch` only if a record names quite another digest and none names its own.

The worker writes `export/manifest.json`, `export/session.pcapng`,
`replay.json`, `bundles.json` and, when used, `map.json`. The shared
export is bound to the replay key. The
[analysis manifest](../schemas/analysis-manifest.v1.schema.json) records
the SHA-256 and byte length of each file and the ordered boundaries that
session replay applied. A position consists of the original member and
member-local frame. Frame zero indicates the start of the member. The
boundary kind distinguishes informational observations from limits on
pairing or reconstruction. Before publication the runtime compares the
boundary list in both the export and replay documents and checks that the
replay names the SHA-256 of the exact export manifest bytes.

The runtime seals `analysis-manifest.json` last, then renames the whole
directory into place. The manifest uses compact, sorted UTF-8 JSON without a
final newline. It excludes attempt times, staging paths and job IDs. Two
workers racing to publish must use separate staging directories. The loser
verifies the winner and removes its own work.

A damaged file in `replay-jobs/<key>` goes to `quarantine/`, and the next run writes it again. The expected digest is in
the state too, so another result cannot take the place of the earlier one unless both records are damaged.

## Running, cancelling and recovering

One local service holds exclusive workspace ownership. Concurrent requests
for the same key attach to a pending attempt. The runtime defaults to one
worker and accepts a configured maximum of four. The caller must provide
isolated workers when enabling concurrency. The workspace also applies its
own admission and disk limits.

The runtime checks elapsed monotonic time across attempts once a worker
slot is granted. Native process polling and stage transitions check
cancellation, elapsed time and the logical size of the staging files.
The final byte check includes the analysis manifest. Equality with either
limit is allowed. Measurements are sampled, so a temporary excess can occur
between checks. A request with a smaller byte limit can fail to read a
larger valid cached entry without damaging that entry.

Cancellation of a queued request yields `cancelled`. A running request
moves through `cancelling`. A final check under the publication lock
prevents a cancellation accepted before the rename from publishing a
result. A completed result stays available if cancellation arrives later.
A worker exit or a transient I/O error permits two retries, each in fresh
staging under the original key. A record verification error, quarantined
source, malformed input or exhausted budget ends the request as `failed`.
A cache read refused by the caller's byte budget leaves the verified result
and saved replay settings intact. Search and timeline budgets apply only
to the current attempt.

Recovery runs under the workspace owner before new workers start. It removes
abandoned private attempts and reconciles the durable state.

| Last durable step | Recovery |
| --- | --- |
| Envelope only | Reconstruct the queued job |
| Export or replay output in staging | Mark the attempt interrupted, then retry within its attempt budget |
| Cancellation accepted | Mark the job cancelled |
| Result renamed | Verify the result before marking it complete |
| Complete, failed or cancelled | Leave terminal state alone |

## Checking and retaining a finding

Every result read checks the closed file inventory, lengths, hashes and
manifest identity. The workspace separately verifies original records and
recomputes derived digests. A successful cache read alone makes no claim of
reproduction. Reproduction requires a fresh run with the registered,
digest-matched executables and an identical analysis manifest, including
the digest of the replay output. A missing or changed executable gives
`reproduction_unavailable` with `pinned_executable_missing` or
`pinned_executable_mismatch`. The service never chooses a binary from a
cached result.

A failed integrity check moves the entry into quarantine and reports
`cache_entry_corrupt`. Rebuilding requires the same pinned executables,
even when a newer executable has the same name. If a required executable is
unavailable, the result carries both issues and returns no damaged bytes.
These checks assume a locally owned workspace. Replacing both cached data
and the trusted workspace state is outside their integrity guarantee.

Results are large: about 50 KB for one poll of one register. When an operation
needs room, the workspace removes the oldest results that the installed programs
can make again. If it holds too many files, it also removes the records of results
that are already gone, but not of jobs that are queued or interrupted. Without the
record, a result is made anew and there is no earlier digest to compare it with. The
bundle digest in a search row still has to match. The workspace keeps every
result that a case holds, and removes nothing if that would not free enough bytes.
A snapshot pin keeps the captures and indexes of the snapshot, from which the results
can be made again. It does not keep the results themselves. `open-job` makes a removed
result again and refuses it with `reproduction_mismatch` if it differs from the
first one. Links and evidence exports do the same.

A [transaction search](../search/TRANSACTIONS.md#rows-and-their-evidence) and decoding that
[follows a recorder](RECORDER.md) make no result at all. They keep the rows, with the digest that
the result will have, and what it says about lost bytes and services. `open-job` makes the result when
somebody opens a row, and compares both. The
[quality view](QUALITY.md#inputs-limits-and-evidence) and the [topology](TOPOLOGY.md) use them
there, whether the result is still there or not.

Eviction checks retention for the whole `replay_result` key. A case that holds
the result records `retained_pinned_by_case` and prevents eviction.
After the last holder's explicit `released_by_policy` action, eviction
can remove the result directory. It preserves the envelopes, expected
digest, receipts, range indexes and original object versions.

## Run and compare

Continue the [case walkthrough](../cases/PACKAGES.md) in the sender's
workspace. The workspace CLI accepts the same JSON requests as the desktop
investigation service. Use the link from a query under the selected snapshot.

```bash
job=$(python3 -c 'import json,sys; r=json.loads(sys.argv[1]); print(json.dumps(r["selections"][0]["link"]))' "$request")
selection=$(python3 -c 'import json,sys; link=json.loads(sys.argv[1]); print(json.dumps(dict(snapshot=link["snapshot"],link=link)))' "$job")
"${ws[@]}" run-job "$selection" > "$demo/job.json"
ref=$(python3 -c 'import json,sys; r=json.load(open(sys.argv[1])); assert r["state"]=="complete"; print(json.dumps(dict(snapshot=r["snapshot"],key=r["key"])))' "$demo/job.json")
"${ws[@]}" verify-job "$ref"
"${ws[@]}" open-job "$ref" > "$demo/analysis.json"
"${ws[@]}" diff-jobs "{\"old\":$ref,\"new\":$ref}" > "$demo/control.json"
```

For a second interpretation, refresh with `{"register_map":"map.json"}`
after putting that file under the capture root. Query the new snapshot
and run its selection. Pass its reference as `new` to
[compare the results](../replay/DIFF.md). A case selection can set
`analysis_key` to retain a result with the case.

Use `submit-job` to persist a queued request without running it. Start it
with `run-job` and the same selection. The optional Boolean flags are
`with_predecessors`, `include_ambiguous` and `payload_bytes_omitted`.
The optional `limits` object takes `max_bytes` and `timeout_ms`.
Use the key for `job-status`, `cancel-job` or `evict-job`.
After an interrupted run, call `recover-jobs` with an empty object.
