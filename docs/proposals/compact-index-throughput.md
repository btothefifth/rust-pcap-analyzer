# Proposal: measure the compact indexing path before committing to live rates

Design note for the draft pull request of the same name, which holds the
objectives and acceptance criteria. When the feature lands, the figures go into
[STATUS](../STATUS.md#measured) and this file is deleted.

## What the current figures say

From [STATUS](../STATUS.md#measured), on one core, with a synthetic mix of
Modbus/TCP, DNP3, IEC 104 and BGP sessions plus DNS:

| Path | MiB/s | Mbit/s | Cores for 1 Gbit/s sustained |
|---|---|---|---|
| `pcap-stream analyze`, full output | 1.3 to 1.4 | about 11 to 12 | about 85 to 92 |
| Traffic the stream engine only reassembles | 5 to 6 | about 42 to 50 | about 20 to 24 |

The core counts are arithmetic: 1 Gbit/s is about 119 MiB/s, divided by the
per-core rate, with no headroom. They are not measurements of a parallel
deployment.

The conclusion is that a session index cannot reassemble streams or decode every
field at capture rate on a modest machine. It has to work from headers, as the
session index (#6) does, and produce detail on demand. #6 holds no payload and
has no application protocol probe; if a probe prefix is added, it becomes one
more bound in the memory ceiling below. This feature measures whether that path
is fast enough, and fails the plan early if it is not.

`pcap-stream` writes about 79 output bytes per input byte. "Compact" here means
the index does not reassemble or decode; it does not promise output smaller than
input for every workload. The sealed-index proposal's range index spends 64
bytes on each packet record, and its session frame list another 8 bytes on each
assigned frame, before session records, unassigned frames and metadata. A
60-byte packet in a classic PCAP record takes 76 bytes of input and at least 72
bytes of index, so a capture of very small packets can index to about its own
size or more. `bench check` currently fails any command that "writes less than
it read", so the index command needs its own output rule: an upper bound per
input class, stated with that per-packet cost, not one fraction for every
workload. A universal "smaller than the input" rule would push the design to
drop evidence metadata.

For the synthetic gate the bound is a formula over counts the generator knows
for each fixture, using #6's layouts ([FORMAT](../FORMAT.md), once #6 lands):

- 64 bytes per packet entry and 71 per metadata entry in the range index, plus
  its header, footer and other trailer fields, which are fixed for a fixture's
  object identity;
- 8 bytes per assigned frame in the session frame list;
- a per-row allowance for each session row and each unassigned-frame row. These
  rows are NDJSON, and their length depends on scope depth and anomaly names,
  so `bench check` pins one allowance per fixture class, from that class's
  fixed scope shape;
- a fixed allowance for the receipt.

The run fails `bench check` when its published bytes exceed the formula. The
same counts are checked against the receipt, so a fixture whose sessions or
frames drift from what the generator intended fails before the size is judged.

## What disk use means

The benchmark records four figures, separately, for each input:

- **Final artifact size:** the bytes published (range index, session records,
  session frames, unassigned frames, receipt).
- **Temporary spill traffic:** bytes written to and read back from sort runs,
  which are deleted before publication.
- **Peak disk occupancy:** the most bytes held at once, outputs and runs
  together, as charged to the index's work-byte budget.
- **Amplification by workload:** final size per input byte and per packet,
  for each input class (small packets, large payloads, the mixed ICS capture).

One figure does not stand in for another. A small final artifact does not mean
small peak disk, and the sort's spill traffic is a cost even though nothing of
it is kept.

## What bounded memory means

A peak RSS that changes little between an 8 MiB and a 32 MiB input does not
prove that memory is bounded. The index's external sorts may buffer up to their
configured memory budget (64 MiB by default, split across the sorts) before
they spill, so RSS can legitimately grow across small inputs and still be
bounded. The evidence is:

- **A documented ceiling:** the sum of the bounds in #6's memory table
  (`docs/index/CONTRACT.md`, "Memory"), each at the run's setting:
  - the ledger, `--max-sessions` open sessions. A ledger entry has no fixed
    size: it depends on the session's scope (VLAN tags and tunnel hops), so the
    ceiling uses the largest entry the fixture's scope shape produces;
  - provisional FIN positions, `--tcp-provisional-fins` per TCP generation;
  - predecessor links kept after a ledger cut, at most `--max-sessions`;
  - fragment payload, `--fragment-bytes` across all tunnel contexts, and one
    frame-and-time entry per held fragment;
  - range-index metadata entries, `--metadata-records`;
  - sort memory, `--sort-memory` (64 MiB by default): a third to each of the
    three sorts, and later two thirds to the frame-partition check, which runs
    after the session sorts finish;
  - what the sort states outside its share: the 8 KiB buffer of each file
    written, 24 bytes per sort run on disk, and the one-time excess of an item
    larger than every earlier item of its sort;
  - the 64 KiB buffer of each file read in sequence.

  The RSS ceiling is that sum plus a process and allocator baseline: the peak
  RSS of the same binary and settings over a capture with no packets, measured
  on the same machine. Peak RSS of every run stays under the ceiling.
- **A plateau:** with budgets set small enough to saturate at MiB-sized inputs,
  peak RSS stops growing once the fixed buffers are full. The largest three
  inputs, each at least twice the one before, measure within 5% of the largest
  peak RSS of the three. The runs also prove the budgets were reached: the
  spill traffic recorded above is non-zero for each of the three sorts in each
  of those inputs, so a flat RSS is not a sort that never filled its share.
- **Long sessions bounded on their own:** an input where one session holds most
  of the packets, at increasing length, shows that per-session state does not
  grow with the session. Each run asserts that the long session is still one
  session record, that its frame list is exactly the frames the generator gave
  it, and that the ledger cut count is zero, so the measurement is of one long
  session and not of a session split by a budget.

## Two paths, two measurements

The index path (headers, ledger, packet rows, sort) and the replay path (export
one session, run the engines over it) are measured separately. The index path
is judged on sustained rate and memory. The replay path is judged on the time
from selecting a session to having its fields, as a function of the session's
size. A fast index does not excuse a slow drill-down, or the reverse.

## Local benchmark and endpoint measurement

- **Local, in the gate.** `scripts/bench.py` on small generated inputs, as today:
  rate, peak memory and output size for each path, with `bench check` guarding
  against regressions. It runs on every change, and stays cheap. The larger,
  repeated qualification runs belong to the portability and qualification work
  (#29); they do not gate local changes.
- **Endpoint, outside the gate.** One representative rotation chain, at a
  realistic member size, indexed through the actual object-store and search
  writer. It records sustained packets per second, the backlog of members
  waiting over time, and seal-to-searchable latency (p50, p95, maximum). It is
  recorded as endpoint evidence, separately from local checks.

## Capacity planning

Sealed files index independently, except that a rotation chain is serial:
member N+1 needs member N's checkpoint. Capacity is therefore per-core rate
times the number of chains indexed at once, bounded by the slowest chain's feed
rate. Core counts derived from a single-core figure are capacity planning, not
acceptance evidence. They become evidence only when a parallel run measures
them.

## Inputs this feature needs from the operator

- Sustained and peak feed rates per capture point (bytes and packets per second).
- The acceptable indexing lag (capture sealed to session searchable).
- The machine class indexing will run on.
- One representative chain (member size, rotation period, packet mix) for the
  endpoint measurement.

Without these, the feature still records figures, but it cannot decide.

## Local limits

Benchmark captures are generated in the bench scratch directory, sized in MiB,
and deleted afterwards. Their peak disk use is estimated before a run, as
AGENTS.md requires. No real capture is committed.

## Per-file time

A sealed member must finish within its execution environment's limit and the
lag target. Arkime rotates at `maxFileSizeG`, default 12 (GB), by size only
([Arkime settings](https://arkime.com/settings)). One such file takes about 32
to 38 minutes at 5 to 6 MiB/s, and about 2.3 to 2.5 hours at 1.3 to 1.4 MiB/s.
Lambda's timeout is at most 1,800 seconds
([Lambda timeout](https://docs.aws.amazon.com/lambda/latest/dg/configuration-timeout.html));
AWS Batch on Fargate has no such fixed cap and allows up to 200 GiB of ephemeral
storage ([Batch on Fargate](https://docs.aws.amazon.com/batch/latest/userguide/create-job-definition-Fargate.html)).
The go/no-go rule therefore has two conditions: capacity across chains, and
time per member.
