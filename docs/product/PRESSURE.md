# Session count, fragmentation and index memory

**Keep the session and fragment budgets explicit.** The small benchmark's
10 MiB RSS limit fits its particular workload. A ledger holding thousands of
distinct sessions can use more on the same number of packets. Measure memory
growth after filling the ledger and its predecessor history. See the
[index memory contract](../index/CONTRACT.md#memory).

## What changed

On the [64 MiB small input](../STATUS.md#local-sealed-file-indexing-and-session-replay),
glibc recorded 1,381,189,194 bytes of cumulative heap requests before the
allocation changes and 833,820,210 after, down 39.6%. Peak requested heap
went from 2,218,353 to 2,218,772 bytes. Those 883,112 packets produced
identical receipts on both builds, including the digests of all outputs.

GNU gprofng heap traces of 1,024-packet UDP cases pointed to four costs.

- Slicing a range backed by a single span grew a vector to four slots.
  The packet-local case now reserves one. A multi-packet slice still walks
  only the spans it touches.
- The index copied the contributing frame list into a second vector even
  when the walk had supplied that exact group in order. It can transfer
  the existing vector in this case.
- Each range entry allocated 64 bytes. The writer now uses a fixed-size
  stack array.
- Session serialization copied an intermediate string and formatted a
  fresh line per session. It now borrows the body bytes and reuses one
  line buffer. The disk budget still admits each complete line before
  writing it.

## Pressure cases

Each case indexes 8,192 complete UDP datagrams or, for more than 8,192
sessions, one datagram per session. Senders vary in round-robin order.
The fragment window counts heads sent before sending the matching tails.
Each fragment carries 16 bytes of IP payload. The two-fragment cases
therefore double the packet count. All frames must be assigned.

| Sessions | Fragment window | Total heap before (MiB) | Total heap after (MiB) | Peak heap after (MiB) | Median peak RSS after (KiB) |
|---:|---:|---:|---:|---:|---:|
| 1 | whole | 12.29 | 6.92 | 0.27 | 3,412 |
| 256 | whole | 15.50 | 9.52 | 0.72 | 3,944 |
| 4,096 | whole | 55.97 | 40.93 | 8.64 | 15,184 |
| 8,192 | whole | 109.23 | 84.52 | 10.48 | 16,872 |
| 16,384 | whole | 227.96 | 178.42 | 11.12 | 18,312 |
| 24,576 | whole | 346.02 | 271.64 | 11.12 | 17,952 |
| 1 | 1 | 26.68 | 24.00 | 0.40 | 3,524 |
| 1 | 512 | 37.28 | 34.59 | 1.32 | 4,448 |
| 4,096 | 512 | 80.98 | 68.62 | 9.72 | 16,512 |

The ledger has 4,096 slots. Each new tuple after saturation causes an
explicit cut, retaining up to 4,096 predecessor links. Peak heap still
grew 6.1% between 8,192 and 16,384 sessions. Between 16,384 and 24,576
it grew by 236 bytes, from 11,660,995 to 11,661,231. One run at the
first full ledger cannot establish a plateau.

At one session, moving from one to 512 outstanding fragment sets increased
the peak by about 946 KiB with only 8 KiB of outstanding payload. The heap
trace showed additional tree nodes in reassembly. Payload limits alone
cannot bound the whole process. The number of fragment sets, their
contributors and capture scope matter too.

## Reproduce

Run from the checkout on Linux with glibc's `libmemusage.so`, GNU time,
`timeout`, `prlimit` and a release `pcap-index`. Set `EXTERNAL_BYTES` to
the measured project storage outside the checkout and target tree.
The benchmark reserves 128 MiB of scratch headroom. Each child has a
30-second timeout and a 512 MiB address-space limit. Input, work files
and sort memory have 2, 64 and 2 MiB budgets respectively.

```sh
scratch=$(mktemp -d)
python3 -B -m scripts.bench_pressure --bin target/release --scratch "$scratch" --external-bytes "$EXTERNAL_BYTES"
rmdir "$scratch"
```

Each JSON line records the binary hash, settings, session and packet counts,
receipt hash, charged work peak, cumulative and peak heap bytes, and all
three RSS samples. The heap trial uses glibc instrumentation. Three fresh
uninstrumented processes supply the RSS peaks. Each trial must reproduce
the same receipt. Compare the receipt hash per shape across builds. All
nine matched in this Linux x86-64 run.

These workloads exercise valid synthetic IPv4 UDP on one interface.
TCP generations, deeper tunnel scopes and a site's traffic mix need
their own measurements. The measurements do not establish a process-wide
memory ceiling or a throughput improvement.
