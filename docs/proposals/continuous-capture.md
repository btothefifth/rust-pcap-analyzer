# Proposal: continuous capture with rotation, outage spooling and drop accounting

Design note for the draft pull request of the same name, which holds the
objectives and acceptance criteria. This feature is **deferred**: it is needed
only if the project takes over Arkime's capture role, and only after the compact
indexing figures and the parity run say that replacement is worth it. When it
lands, its contract moves into [FFI_LIVE](../product/FFI_LIVE.md) and this file
is deleted.

## What exists today

`crates/product/live/capture_linux.c` is an 83-line standalone C program
([FFI_LIVE](../product/FFI_LIVE.md)):

- AF_PACKET with kernel `SO_TIMESTAMPNS` and a bounded receive buffer;
- one nanosecond classic PCAP, bounded by `--max-packets` and `--max-bytes`,
  closed on SIGINT or SIGTERM;
- published through a temporary file and a hard link, never over an existing
  file, and discarded on a disk-limit or I/O failure;
- kernel drop counters read once at close, reported as unavailable rather than
  zero when the kernel does not provide them;
- no rotation, no upload, and "no claim of lossless live backpressure".

The `live-denial` gate compiles it with a socket that always fails and checks
that it exits 3 and writes nothing. No gate captures from a real NIC.

## Design sketch

- **Rotation.** Close the current file at a size or time bound and publish it
  exactly as today (fsync, link, no overwrite). Then write a rotation record next
  to it: capture point identity, sequence number, the previous file's SHA-256
  (a hash chain), first and last raw times, and kernel drop counters at open and
  at close. The rotation records are the `capture-chain.v1` declaration that the
  cross-capture session proposal consumes.
- **Spool.** Sealed files wait in a local spool with a byte bound. An uploader
  writes each one to the versioned object store through the adapter, checks the
  stored checksum and version, and only then deletes the local copy.
- **Outage.** When the spool is full, one declared policy applies:
  - stop capturing and exit with a status;
  - or keep capturing, drop whole rotation files, and record each dropped file
    as a gap in the chain (sequence number, time range, packet and byte counts).

  Nothing is lost without a record.
- **Drop accounting.** Per file: kernel drops, packets dropped by the spool
  policy, and files lost. A capture status output carries the running totals.
- **Crash.** A partial temporary file is never published. On restart, the next
  sequence number records a gap for the interval the crash lost.

## Language

Extending the C helper keeps `unsafe` out of the Rust workspace, where only the
FFI crate may use it. A Rust capture driver would need an ADR to allow `unsafe`
in a second crate. If feed rates need a memory-mapped ring (`TPACKET_V3`) or
fanout across cores, that decision comes with them.
