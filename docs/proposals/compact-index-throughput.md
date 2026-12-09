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
field at capture rate on a modest machine. It has to work from headers plus a
short probe prefix, as the index-driver proposal does, and produce detail on
demand. This feature measures whether that path is fast enough, and fails the
plan early if it is not.

`pcap-stream` writes about 79 output bytes per input byte. A compact index must
write far less than it reads. `bench check` currently fails any command that
"writes less than it read", so the index command needs its own output rule: an
upper bound, not a lower one.

## Parallelism

Sealed files index independently, one process per file, except that a rotation
chain is serial: member N+1 needs member N's carried-state checkpoint. Capacity
is therefore per-core rate times the number of chains indexed at once, bounded
by the slowest chain's feed rate. That arithmetic belongs in the go/no-go rule.

## Inputs this feature needs from the operator

- Sustained and peak feed rates per capture point (bytes and packets per second).
- The acceptable indexing lag (capture sealed to session searchable).
- The machine class indexing will run on.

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
