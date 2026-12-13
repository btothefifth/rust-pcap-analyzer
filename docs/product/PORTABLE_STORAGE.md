# Portable investigation storage

For a local investigation start with **Quick** to inspect a session or
**Progressive** to keep browsing while a complete decode runs. Choose
**Full · compact** for a smaller sealed analysis without a preliminary
session index. Existing installations still start in **Full · legacy**.
The [storage proposal](../proposals/portable-storage-and-query.md) sets
the qualification criteria. This guide records what was actually tested.

## Choose providers independently

Build the [desktop](GUI.md#start-the-desktop) with the release companion
binaries. Supply a trusted TOML file to the server or workspace CLI with
`--profile /private/local.toml`. Omitting it selects legacy events and
in-memory SQLite sessions.

```toml
[providers]
events = "progressive"
sessions = "sqlite"
```

The event choice sets the initial desktop selection for new analyses.
Changing it leaves saved jobs intact. The session choice controls searches
within an Investigator snapshot. Follow [session publication](../search/SESSION_QUERIES.md#select-a-session-provider)
to switch views and open the same evidence from another provider. Stop the
previous workspace owner before reopening. The [shared worker](SHARED.md)
uses its own deployment profiles and runs separately from the local UI.

| Workload | Recommendation | Evidence needed before broader use |
| --- | --- | --- |
| Offline packet inspection | Keep SQLite and use compact detail or progressive inspection explicitly. | Repeat on representative captures and supported filesystems before changing the compatibility default. |
| Repeated session lookup | Use in-memory SQLite for small pins and publish SQLite files to reuse across processes. | Measure verification time as well as engine time on the intended snapshots. |
| Sealed analytical history | Publish typed Parquet for DuckDB when space or grouped scans dominate. Keep exact detail and original capture bindings. | Price the extra copy and random access on the local workload. |
| Team investigation | Rehearse PostgreSQL state and session rows with immutable files or versioned objects. | Verify the actual identity boundary, recovery, concurrency, object retention, latency and rates at the deployment site. |
| Dedicated analytics or search | Keep ClickHouse and OpenSearch as separate synthetic trials. | Demonstrate a workload where the simpler choices miss a declared target. |
| Relationships | Keep the [scoped local graph](TOPOLOGY.md). | Measure repeated variable-depth queries before adding another server. |

## Follow the data

1. Quick and progressive jobs call the native indexer. They check record
   offsets, hashes and session ownership, then publish a preview manifest.
   The current preview admits sources up to 16 MiB and requires 128 MiB
   of worker allowance plus 112 MiB of headroom. Each ledger component
   and the replay report must also fit their own limits. Larger inputs can
   use the full worker subject to its separate budgets.
2. Select a frame to verify the original record and view 256-byte ranges.
   Use **Sessions**, **Follow native session** or **Unassigned** to inspect
   coverage. **Decode this session** exports and replays the selected
   records. It checks the source again and binds cached results to the
   snapshot, session, executable and limits. The reply previews up to 50
   transaction candidates and eight application records, with 256 KiB
   per collection. A session replay covers only those records.
3. Quick finishes after indexing. Progressive starts a full compact
   analysis after publishing the index. Pause at a progress boundary to
   request detail without competing with the decoder. Resume checks the
   source again. Cancelling preserves the published preview. Start a new
   job for another full attempt. A failed, cancelled or interrupted decode
   never establishes complete coverage.
4. The [worker](../../tools/desktop/worker.py) validates the event chain
   and source spans as it writes a temporary log. Each transaction publishes
   its blocks, locators, packet links, hot fields and protocol totals together.
   Live readers see a committed prefix. Their scan budget uses the original
   uncompressed event size. An uncommon field can still require reading
   up to 1,000 candidate events per request. Follow the continuation even
   when the page has zero matches. During progressive analysis the event
   table shows the sequence searched and the latest known committed count.
   As new batches arrive, choose **Next** or **Find next match**. The latter
   stops after 20 pages or four seconds between requests. **Stop search**
   keeps the current page.
5. The [compact archive](../../tools/desktop/compact.py) stores independent
   zlib level 1 blocks in SQLite. It avoids a second body table and the eager
   primitive fact index. Before removing the temporary log, the worker
   verifies the terminal source, synced log digest, block reconstruction
   and directory, records a projection digest and checkpoints the database.
   A failed checkpoint leaves a provisional run. Check the stage, error,
   committed counts and component peaks in the job status. The logical
   disk guard samples usage. It cannot enforce a filesystem quota.

Each event batch also commits its event count, packet count and log byte
position in SQLite. On restart, unexpected exit or forced cancellation,
the manager recovers that cursor including any committed WAL frames.
The last progress report can lag the committed prefix. A spool can include
additional lines. Neither establishes completion. Keep the entire job
directory together until verification and export finish.

For new jobs and activated migrations, each completed desktop read hashes
the checkpointed database against the job or selector proof. That covers
secondary indexes, skipped rows and totals. This adds a sequential file read
per request. Earlier compact jobs without a file digest require a full
block, projection and SQLite integrity check against their published seal.
A pending write journal blocks immutable reads. Verification of a completed
job leaves its SQLite file inventory unchanged. Live and interrupted jobs
still read the committed SQLite snapshot including the WAL.

## Backfill, verify and roll back

Close the desktop and back up the workspace. Keep the original capture at
the same relative path. Start with an existing complete legacy job. Use
a private export directory, a fresh output name and sufficient room for
both generations, recovery scratch, WAL and an uncompressed export.

```bash
set -euo pipefail
: "${WORKSPACE:?}" "${CAPTURES:?}" "${JOB_ID:?}" "${DISK_BYTES:?}" "${EXPORT:?}"
archive() {
  python3 -B -m tools.desktop.event_archive "$@" --workspace "$WORKSPACE" \
    --capture-root "$CAPTURES" --job "$JOB_ID" --disk-bytes "$DISK_BYTES"
}
archive status
archive backfill --batches 1
archive backfill
archive shadow
archive activate --revision 0
archive verify
archive export --out "$EXPORT"
cmp "$EXPORT" "$WORKSPACE/runs/$JOB_ID/events.ndjson"
archive rollback --revision 1
```

These revision numbers assume the first switch. Use the actual revision
from `status` after any retry. Backfill validates the committed prefix
against pinned inputs. Recovery after an unexpected checkpoint also
reprojects that prefix in a temporary database. Activation compares the
generations before publishing a selector. Readers already holding a
database keep their original generation. Rollback rechecks the retained
legacy copy. No cleanup operation removes either generation. If a process
dies while holding the owner marker, confirm that every owner has exited
and follow the workspace recovery procedure before retrying.

For a job created directly in compact mode, use `verify` and `export`.
Keep the capture, exported log and matching producer to rebuild a legacy
index. There is no older generation for the selector to restore. The
separate offline builder accepts an existing complete log and writes a
new SQLite file without touching any workspace selector.

```bash
timeout 120 python3 -B -m tools.desktop.event_build --log "$EXPORT" \
  --source "$CAPTURE" --out "$NEW_DB" --disk-bytes 805306368
```

Use a trusted directory with hard-link support and a new filename. The
offline builder can commit 8,192 events at once because it has no readers
waiting for progress. The desktop still commits after 64 events or
256 KiB, allowing a single larger admitted event in its own batch.

## Reproduce the measurements

Follow the [preflight](../proposals/portable-storage-and-query.md#local-checks-and-reproducible-starting-commands).
Build release binaries and configure the [browser test](GUI.md) prerequisites.
Provide the measured external bytes and reserve an additional 3 GiB.
The runner generates the fixed mixed capture, uses fresh workspaces, and
deletes only its temporary trials. Keep the JSON lines and stderr.

```bash
mkdir -p out
run=$(mktemp -d "$PWD/out/desktop-storage.XXXXXXXX")
timeout 450 python3 -B -m scripts.bench_desktop --browser --scratch "$run" \
  --external-bytes "${EXTERNAL_BYTES:?}" > "$run/results.jsonl" 2> "$run/desktop.log"
```

For the other controls see [block and Parquet comparisons](../search/CODECS.md),
[session trials](../search/SESSION_QUERIES.md), [graph experiments](TOPOLOGY.md#local-comparison),
[rate cards and retention](../search/COSTS.md) and [service replacement](SHARED.md#install-and-rehearse-locally).
Use the [local validation gates](../../CONTRIBUTING.md) for compatibility.

### Mixed-capture results

Linux x86-64, Python 3.14.4, SQLite 3.46.1 and headless Chrome 159 ran
the 1,093,848-byte fixture with 13,152 packets. The Rust `ics-full` run
produced 44,406 events. Each desktop trial used a fresh workspace. File
caches could be warm. MB below uses 1,000,000 bytes. Retained bytes come
from the logical workspace census. Peak covers the worker directory,
excluding the sibling selective replay cache and browser process.

| Mode | Retained MB | Ratio to input | Sampled worker peak MB | Observed outcome |
| --- | ---: | ---: | ---: | --- |
| Quick | 1.275 | 1.17× | — | Native index ready in 112 ms |
| Quick with one replay | 1.316 | 1.20× | — | Frame 1 selected 66 packets, 49 ms miss, 11 ms hit |
| Progressive with one replay | 33.941 | 31.03× | 124.695 | First selectable packet at 319 ms, complete in 10.97 s including pause |
| Full compact | 32.630 | 29.83× | 123.468 | Complete in 10.97 s, including 9.97 s in the worker |
| Full legacy desktop | 278.243 | — | 279.127 | Failed at the SQLite page cap after 40,450 committed events |

Both full desktop attempts used the original 768 MiB envelope. The
worker reserves separate allowances for the spool, database and checkpoint
overlap. The failure was `SQLITE_FULL` in projection. Increasing the
browser wait would leave that outcome unchanged. A separate 32 MiB
compact refusal reported `native_output_budget` with 9,064 committed
events. Cancelling during the initial pause kept the preview usable.

In a second browser pass, Quick opened at 308 ms. Progressive opened at
321 ms and exposed decoded packets while the worker was running. The
test traversed the session list, followed the selected session and
verified both completed archives after closing the server. The repeated
browser runs include rendering and polling. They are small samples on
one machine.

The standalone control used a fixed 32-character run ID. Its log was
90,795,874 bytes and its index 240,893,952 bytes. Comparing that pair
with the full compact workspace gives a 90.16% reduction excluding the
capture, or 89.87% including one identical capture in each. The two
desktop jobs use generated run IDs. The separate fixed-ID comparison
verified exact log bytes for every candidate and checked all 44,406
events against a full protocol statistics scan.

| Offline events per transaction | Checkpoint every N commits | Build s | SQLite MB |
| ---: | ---: | ---: | ---: |
| Legacy index | — | 8.705 | 240.894 |
| 64 | 1 | 8.813 | 32.784 |
| 128 | 1 | 6.278 | 32.350 |
| 128 | 4 | 4.553 | 32.350 |
| 1,000 | 1 | 3.347 | 32.260 |
| 4,096 | 1 | 2.966 | 32.244 |
| 8,192 | 1 | 3.006 | 32.252 |

The default offline batch narrowly missed the three-second target in
this trial. A prior prototype took 2.798 seconds. Treat three seconds as
an open repeatability target. The first missing-field page on the final
8,192-event layout took 7.32 ms versus 7.84 ms on the paired control.
Both scanned 1,000 candidates and returned the same continuation. Those
timings cover the store call with a fresh connection. Network and browser
time are additional.

The [rotation trials](ROTATION_REHEARSAL.md#paced-delivery-sweep) cover
late files, reader credit and restart. Neither these trials nor the
mixed capture qualify a production ingest rate, remote deployment,
arbitrary file size, or non-Linux platform. Repeat the commands with
representative local inputs and an agreed resource and latency envelope
before promoting a profile. The operator still owns identity, independent
backups, actual price inputs and deployment recovery tests.
