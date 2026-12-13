# Measuring lag from a rotating recorder

Use this Linux rehearsal to compare an ordered consumer with one that
publishes several ready files together. It runs the real local
[chain](../index/CHAIN.md), [catalog](../search/CONTRACT.md) and
[replay](../export/CONTRACT.md) commands on a synthetic file feed.
There is no network connection or interface capture.

## Repeat the run

Build the release binaries in the repository root. Use an empty private
scratch directory on a filesystem that supports hard links. Set
`EXTERNAL_BYTES` to project storage outside the checkout and Cargo tree.
The preflight reserves 1 GiB. Each native process has a 15-second
deadline, 512 MiB address space and 16 MiB per-file limit. Each source
has a 256 KiB limit, each member build has 4 MiB for work and search
has a 2 MiB projection limit.

```sh
cargo build --release --locked --offline -p pcap-evidence-index -p pcap-evidence-search -p pcap-evidence-export
scratch=$(mktemp -d)
python3 -B -m scripts.bench_rotation --bin target/release --scratch "$scratch" --external-bytes "$EXTERNAL_BYTES"
rmdir "$scratch"
```

The JSON report includes executable and source hashes, times relative
to the first seal, summary statistics and a digest of the final session
rows. The runner removes its input, spool and catalog directories.

## Workload and checks

A writer thread flushes and syncs each numbered file, closes it and
renames it into the spool. Each of the 24 seals has one notification
in a bounded queue. The [first two captures](../../fixtures/rotated/modbus/chain.json)
contain a split Modbus FC23 exchange. Each subsequent file adds 512 DNS
packets across 16 continuing sessions. In total the source has 1,175,096
bytes and 11,286 packets.

One consumer extends the declaration, delivers immutable files through
hard links, ingests the available prefix and queries its pin in a fresh
process. The following schedules use identical input bytes.

- **Steady.** Wait 250 ms between writes and publish each seal.
- **Stressed.** Wait 20 ms between writes. Delay the consumer by 30 ms
  per member. Redeliver the fifth notification and require an unchanged
  view. Deliver member 9 before 8 and require that the cursor stops at 7.
  After 8 arrives, publish 8 and 9 together.
- **Batched.** Use the same delays and faults. Drain up to four ready
  notifications together without waiting for a full batch. Stop at each
  recovery checkpoint to exercise the same checks.
- **Incremental.** Use the batched schedule with `ingest --batch-members 4`.
  Import starting at the cursor and leave files beyond a hole alone.

All three stressed schedules stop at member 14 after `pcap-index chain`
commits evidence. A separate reader must still see the prior publication.
After a 200 ms pause a new `pcap-search sync` process recovers the committed
prefix. This models a restart at a known boundary. It does not measure
forced termination during a write or filesystem durability under power loss.

Every publication must match its pinned query, expected cursor and
cumulative packet count. After the queue drains, reopen the member-2
pin and export and replay its split read. Check the ten original packets,
address 43981, quantity 2 and both message references. Verify all chain
members against their sources and require identical final session rows
under all four schedules.

## Local measurements

The clock starts for each file at the spool rename and stops after
reading and decoding the pinned query. Full CLI startup, declaration
updates, source registration and earlier queued work count toward the
delay. The clock excludes generating the synthetic bytes, the final
export and the final chain audit. Pending files include work already
being processed. Files published together have individual seal times
and a common finish time. Drain time starts at the last seal.

Three repetitions on a shared Linux x86-64 host used release binaries
and fresh catalogs. Each repetition ran steady, stressed and batched in
that order. The table gives the median of each run statistic. The p95
within a run is the 23rd smallest of 24 lags.

| Schedule | Publications | Peak pending | p50 ms | p95 ms | Maximum ms | Drain ms | Restart to verified ms |
|---|---:|---:|---:|---:|---:|---:|---:|
| Steady | 24 | 3 | 491 | 715 | 738 | 225 | — |
| Stressed | 23 | 22 | 1,927 | 3,876 | 4,088 | 4,088 | 102 |
| Batched | 10 | 22 | 1,707 | 3,172 | 3,195 | 3,172 | 96 |

Restart time covers sync and the pinned read after the pause. All nine
runs returned the same 21 session rows. Every audit and earlier-pin
replay passed. The stressed serial run took 3.82 to 5.82 seconds to
drain, compared with 3.17 to 4.34 seconds when batching. Batching
reduced drain time in each repetition but left the peak queue at 22 or
23 files. Even steady p95 varied from 175 to 1,187 ms.

An additional four-schedule run checked the incremental path. It made ten
publications, reached 22 pending files and drained 3.15 seconds after the last
seal. Batched and stressed drained in 3.35 and 3.90 seconds in the same run.
The incremental restart took 104 ms. All four final session digests agreed.
One run establishes the handoff and recovery checks. The differences in lag
need repeated measurements at representative arrival rates.

Use a bounded spool, measure the oldest pending seal and stop claiming
freshness when the writer pulls ahead. Size retention from a local
arrival trace, an outage allowance and measured catch-up rates. These
small, short runs intentionally exercise process and publication
overhead. They cannot size a production recorder or establish a sustained
ingest rate.

## Follow a growing directory

Run one worker per ledger with the same index profile on every start.
Supply a valid nonempty declaration and replace it atomically as the chain
grows. A recorder seals each complete file by renaming it to `N.pcap`
on the same filesystem. Leave the files in place for evidence replay.
The consumer never opens a capture device or deletes a source.

```sh
pcap-search follow chain.json ledger catalog recordings --through 128 \
  --members 128 --queue-members 8 --batch-members 4 --poll-ms 250 --polls 600 \
  --source-bytes 262144 --work-bytes 4194304 --sort-memory 131072 \
  --metadata-records 1024 --max-sessions 4096 --documents 4096 --projection-bytes 8388608
```

Read each flushed line of `pcap-evidence.recorder-progress.v1`. `committed`
tracks the ledger. `published` tracks searchable members. Use the visibility
sequence and manifest digest together for pinned queries. After the initial
delivery, stop sealing new files above `admit_through`, the lesser of the
target and the publication watermark plus the queue size. A producer that
ignores this credit can still fill the disk. Provision its own finite
retention and pause policy. A slower reader of progress can stall the worker.

`window_sealed` counts files present within the declared credit window.
`window_ready` counts only the consecutive prefix. Missing files never imply
a gap. The oldest pending age uses filesystem modification times and may be
unknown. It cannot establish the time of sealing. The worker waits during a
repair switch and rejects a changed declaration prefix. Poll exhaustion
returns a limit error. The projection byte limit also bounds cumulative
progress output. Restart with the same paths and settings after resolving
an error. A ledger commit missing its source registration is recovered from
the spool only after checking the committed digest. Already published
members retain their existing visibility pins.

### Interrupted worker rehearsal

```sh
python3 -B -m scripts.bench_follow --bin target/release --scratch "$scratch" \
  --external-bytes "$EXTERNAL_BYTES" --members 128
```

The rehearsal reserves 2 GiB and allows 150 seconds per worker. It stops
between ledger and search publication, delivers file five before four,
checks published snapshots with another reader, kills and restarts the
worker, then verifies the ledger and replays the early pinned session.

A local release run used 64,534 packets in 128 files totaling 6,719,960
bytes. Both schedules reached the same session digest and peaked at eight
pending files. With 80 ms between deliveries the observed p95 time from
delivery to verified visibility was 898 ms. With no pacing it was 926 ms,
including the reader checks. The burst writer waited for credit 30 times.
This short synthetic run measures recovery and pressure under the tested
limits. It does not establish a sustainable production recording rate.

### Paced delivery sweep

Set a p95 target in milliseconds and supply up to 12 intervals, including
repeats. Zero exercises an unpaced burst. The reported fastest passing
interval is the smallest positive interval for which **every** repeat
met the target without waiting for queue credit. An empty qualifying set
gives null. The recorder sleeps between deliveries and also pays for writes
and declarations, so report measured bytes per second separately.

```sh
timeout 320 python3 -B -m scripts.bench_follow --bin target/release --scratch "$scratch" \
  --external-bytes "$EXTERNAL_BYTES" --members 32 --target-ms 1000 \
  --interval-ms 0 --interval-ms 40 --interval-ms 80 --interval-ms 160 \
  --interval-ms 240 --interval-ms 160 --interval-ms 80 --interval-ms 40 --interval-ms 240
```

A local run passed at 160 and 240 ms. At 160 ms the two p95 values were
249.8 ms each, with 307,595–308,977 verified bytes per second including
startup and restart. At 80 ms both trials exhausted queue credit and
peaked at 426,528 pending bytes across eight files. The burst also
reached that peak. All nine runs had the same final session digest.
This bounds the tested fixture and schedules. No rate between the tested
points was measured. The one-second threshold is a trial input.
