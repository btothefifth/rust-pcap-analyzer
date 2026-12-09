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
  (a hash chain), first and last raw times, and the kernel drop counters for
  the file's interval. The rotation records are the `capture-chain.v1` declaration that the
  cross-capture session proposal consumes.
- **Spool.** Sealed files wait in a local spool with a byte bound. An uploader
  writes each one through the object-store adapter's upload contract: a
  multipart upload with a full-object checksum, then the returned version and
  the store's checksum read back and bound to the file's SHA-256. Only then is
  the local copy deleted.
- **Outage.** When the spool is full, one declared policy applies:
  - stop capturing and exit with a status;
  - or keep capturing, drop whole rotation files, and record each dropped file
    as a gap in the chain (sequence number, time range, packet and byte counts).

  Nothing is lost without a record.
- **Loss records are bounded too.** A bounded spool does not bound the gap
  journal. Consecutive dropped files coalesce into one gap record (first and
  last sequence number, time range, summed counts), so the journal grows with
  the number of outages, not the number of files, and it has its own byte
  bound, reserved apart from the spool. When a loss record cannot be persisted
  (the journal bound is reached or the write fails), the helper stops capturing
  and exits with a named status. The loss is then covered by the restart rule
  below: a gap bounded by the last durably published packet, with counts
  unavailable. Capture never continues past a loss it could not record.
- **Drop accounting.** Per file: kernel drops, packets dropped by the spool
  policy, and files lost. A capture status output carries the running totals.
- **Kernel counters reset when read.** Reading `PACKET_STATISTICS` with
  `getsockopt` returns the counts since the previous read and resets them. The
  helper therefore reads them exactly once per rotation, at the boundary, and
  records that read as the closing file's interval. Nothing else may read them,
  or it would take counts from a file's interval. The first file's interval
  starts at socket open. The counter structure differs under `TPACKET_V3`; a
  ring changes the code, not the rule.
- **Crash.** A partial temporary file is never published. On restart, the next
  sequence number records a gap. Its interval is bounded, not exact: it runs
  from the last durably published packet's time to the first packet after
  restart, and the drop counters for that interval are unavailable.
- **Mirror loss precision.** Mirror skip metrics come from the cloud provider
  per metric period, not per packet or per file. A rotation record lists the
  metric periods that overlap its interval, with their values and the period
  length. It never apportions them to files as exact counts.

## Language

Extending the C helper keeps `unsafe` out of the Rust workspace, where only the
FFI crate may use it. A Rust capture driver would need an ADR to allow `unsafe`
in a second crate. If feed rates need a memory-mapped ring (`TPACKET_V3`) or
fanout across cores, that decision comes with them.

## What incumbents and cloud sources add

- **Arkime.** It rotates at `maxFileSizeG` (default 12) and by size only unless
  `maxFileTimeM` is set, wants free disk of at least ten times the maximum file
  size, and deletes PCAP (not session records) to keep `freeSpaceG` free
  ([settings](https://arkime.com/settings)). Its S3 writer compresses with zstd,
  uploads by multipart in parts of at least 5 MB, and an object cannot be
  downloaded until its upload completes ([S3](https://arkime.com/s3)). A time
  bound on rotation is what keeps search lag bounded.
- **Others.** Malcolm's capture rotates by `PCAP_ROTATE_MEGABYTES` and
  `PCAP_ROTATE_MINUTES`
  ([Malcolm config](https://cisagov.github.io/Malcolm/docs/malcolm-config.html)).
  Security Onion's Suricata writes PCAP for all traffic, alerts only or tagged
  traffic, under a total size cap, with optional lz4
  ([full packet capture](https://docs.securityonion.net/en/3/main/full-packet-capture/)).
- **Cloud mirroring as the source.** AWS drops mirrored traffic first when the
  source exceeds its bandwidth or packet-rate limits ("gives production traffic
  priority"), and per-flow mirroring above 2.5 Gbps is dropped outside placement
  groups. The loss appears only in CloudWatch `NetworkSkipMirrorIn`/`Out` and
  `NetworkPacketsSkipMirrorIn`/`Out`. Packets are truncated only for a standalone
  instance target when they exceed its MTU, and the source MTU must be 54 bytes
  below the target's for IPv4, 74 for IPv6
  ([limits](https://docs.aws.amazon.com/vpc/latest/mirroring/traffic-mirroring-network-limitations.html),
  [metrics](https://docs.aws.amazon.com/vpc/latest/mirroring/traffic-mirror-cloudwatch.html)).
  Kernel drop counters cannot see any of this. The rotation record has to carry
  the mirror skip counts for its interval, or coverage is overstated.
- **Unprivileged receive.** Zeek reads mirrored VXLAN from a UDP socket
  (`udp::0.0.0.0:4789:vxlan`) without `CAP_NET_RAW`
  ([Zeek with AWS Traffic Mirroring](https://zeek.org/2026/02/using-zeek-with-aws-traffic-mirroring-and-kafka/)).
  The same option here would avoid AF_PACKET and privileges for a mirror target.
  The analyzer already decodes VXLAN, but a UDP socket does not deliver the outer
  headers, so the files would record inner frames and the mirror identity would
  move out of the packets.
- **Decapsulated receive must keep observation scope.** The analyzer's flow
  scope includes the tunnel path (VNI and outer endpoints), so the same inner
  connection from two mirror sources is two flows. Inner frames alone lose
  that. One identity per file is enough only if the file holds one scope, and a
  listener can receive several mirror sources and VNIs at once. The receive
  path therefore either declares one logical observation scope (mirror source
  and VNI) per file and chain, and keeps packets from any other source out of
  that chain with a count, or preserves the scope per packet (for example one
  PCAPNG interface per mirror source and VNI). Identical inner tuples arriving
  from two mirror sources or VNIs must never land in one undistinguished
  stream.
- **Upload integrity.** A full-object checksum (CRC64NVME, CRC32 or CRC32C) on a
  multipart upload fails completion with `BadDigest` on mismatch
  ([multipart upload](https://docs.aws.amazon.com/AmazonS3/latest/userguide/mpuoverview.html)).
