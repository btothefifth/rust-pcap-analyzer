# Event storage experiments

Run the [mixed capture](../proposals/portable-storage-and-query.md#mixed-capture-regression)
after disk preflight. Use a fresh scratch directory. The benchmark accepts
a completed canonical event chain up to 128 MiB, 100,000 events and 2 million
primitive fact attempts. The per-line limit is 8 MiB. It creates private
candidates sequentially and removes each after comparison. Budget 2 GB of
scratch including the input and reference log. Keep the raw receipt.

```sh
run=$(mktemp -d "$PWD/out/event-test.XXXXXXXX")
python3 -B -m scripts.bench generate "$run/mixed.pcap" --mib 1 --shape mixed
timeout 60s target/release/pcap-product analyze "$run/mixed.pcap" \
  --profile ics-full --format ndjson --run-id evalcompact \
  --max-source-bytes 1073741824 --max-output-bytes 134217728 > "$run/reference.ndjson"
timeout 180s prlimit --fsize=536870912 -- python3 -B -m scripts.bench_event_codecs \
  "$run/reference.ndjson" --scratch "$run" > "$run/codecs.json"
```

The comparison uses Python and SQLite. Optional imports enable extra
candidates. Preseed them locally or use an existing trusted environment.
For the measured run, `PYTHONPATH=out/query-work/packages` exposed DuckDB
1.5.6 alongside system MessagePack 1.1.2, LZ4 4.4.5+dfsg and Zstandard
0.25.0. Python 3.14.4 supplied zlib 1.3.1 and SQLite 3.46.1. The receipt
reports detected versions and missing imports. Module hashes identify
import entry points, or the interpreter for built-ins. They do not certify
the complete dependency tree. No experimental encoding is required by
the application.

The reference contained 44,406 events and 89,863,351 bytes. Its SHA-256 was
`58e2ad6913e771cdb8765133478cae7a84bd8f415b5281ce0e19ce33276e7651`.
The benchmark checks the chain and terminal count, then compares every
reconstructed line, including wrapper key order, source spans and newline.
Verification against original capture bytes remains a separate task for
the evidence reader. No experimental file becomes a workspace generation.

## Detail representations

Each row uses 100 uncached detail lookups including first, middle and
last events and 97 seeded random selections. File and OS caches stay warm.
Each compressed lookup reads and checks a whole independent frame and
returns the exact original line. The directory includes format, codec,
target, generation digest and locator, then a sequence, offset, lengths,
record count, SHA-256 and per-record lengths for each block. Prefix sums
recover the within-block offsets. A line larger than the target gets its
own frame. The direct offset baseline uses a packed 12-byte locator per
line. Directory and schema bytes are included.

| Representation | Target KiB | Decimal MB | Build ms | Median read µs |
| --- | ---: | ---: | ---: | ---: |
| Canonical log and offsets | – | 90.40 | 5.7 | 10 |
| zlib 1 | 64 | 10.81 | 215 | 92 |
| zlib 1 | 256 | 9.36 | 215 | 309 |
| zlib 6 | 256 | 6.70 | 468 | 255 |
| LZ4 0 | 256 | 11.79 | 68 | 68 |
| LZ4 9 | 256 | 8.95 | 457 | 77 |
| Zstandard 1 | 64 | 7.94 | 97 | 29 |
| Zstandard 1 | 256 | 5.80 | 57 | 78 |
| Zstandard 5 | 256 | 5.69 | 209 | 75 |
| Zstandard 1 | 1,024 | 5.19 | 69 | 208 |
| MessagePack with zlib 1 | 256 | 7.83 | 660 | 323 |
| Parquet with Zstandard | – | 5.94 | 1,337 | 3,187 |

The receipt includes all 18 codec configurations. Direct offsets charge
only directory construction over the existing log. MessagePack adds
487 ms of conversion to 173 ms of compression. Parquet uses one JSON
fragment column per top-level event field, sequence and wrapper digests,
an ordered field directory and 2,048-row groups. DuckDB refused the first
copy with 384 MB. The successful run used a 768 MB engine limit, one
thread and a 256 MB spill limit. Ordering by sequence in bounded windows
reproduced the original bytes. Parquet's point reads did not match the
compressed blocks on this workload. Zstandard level 1 at 256 KiB warrants
a separate writer trial. These isolated timings exclude ingest, projection,
publication and recovery. Keep the offline writer independent of optional
packages.

## SQLite ablations

All variants keep explicit non-null unique event keys, fixed-width sequence
sort keys, the same insertion order, 4 KiB pages, a 16 MiB page cache,
WAL with NORMAL synchronization, and commits after 64 events or 256 KiB.
They truncate the WAL every 32 commits and at completion. The experiment
reopens the file, verifies ordered logical results, refuses duplicate and
null keys, and measures point reads. It isolates the events table,
secondary indexes, optional primitive facts and their lookup index.
Every variant stores the same offsets and digest columns. The tables
below exclude the shared 89.86 MB log, packet, span and relation tables.
The full desktop writer has a different schema and durability schedule.

| Body | Facts | Event key | File MB | Overflow pages | Unused MB | Build s | Read µs |
| --- | --- | --- | ---: | ---: | ---: | ---: | ---: |
| Text | Yes | WITHOUT ROWID | 232.29 | 21,430 | 48.76 | 4.12 | 12.2 |
| Text | Yes | rowid | 208.77 | 10,272 | 24.92 | 3.49 | 9.5 |
| Offsets | Yes | WITHOUT ROWID | 113.94 | 0 | 12.69 | 3.33 | 16.4 |
| Text | No | WITHOUT ROWID | 135.62 | 21,430 | 37.75 | 0.92 | 9.0 |
| Offsets | No | WITHOUT ROWID | 17.27 | 0 | 1.68 | 0.61 | 18.2 |
| Offsets | No | rowid | 16.96 | 0 | 1.10 | 0.60 | 15.4 |
| JSONB | No | WITHOUT ROWID | 113.30 | 17,309 | 28.30 | 1.02 | 10.9 |

Removing duplicate text saved 118.35 MB. Removing eager facts independently
saved 96.67 MB. Switching to rowid saved 23.52 MB with wide rows and only
0.32 MB on compact rows. SQLite JSONB retained a second detailed
representation. The control WAL reached 131.58 MB and simultaneous
database, shared memory and WAL measured 336.77 MB at commit boundaries.
The equivalent offsets-only figures were 6.52 and 21.39 MB. The receipt
gives per-object `dbstat` rows including implicit indexes. Unused bytes
are already included in file size.

Dropping just the kind, protocol or session index from the compact
WITHOUT ROWID variant saved 2.41, 1.70 or 1.65 MB respectively. The first
50-row probes took 15.06, 1.80 and 8.15 ms respectively without those
indexes, versus 0.15, 0.10 and 0.10 ms with them. Keep those indexes for
now. The measurements are single local runs with correlated reads, no
tail-latency or cross-platform claim. Prevalidation and primitive extraction
are shared overhead outside each build, so the timings cannot establish
the end-to-end index target.
