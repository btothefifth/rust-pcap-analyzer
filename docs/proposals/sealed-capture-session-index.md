# Proposal: index one sealed capture into compact session records

Design note for the draft pull request of the same name, which holds the
objectives and acceptance criteria. When the feature lands, its contract moves
into the product docs and this file is deleted.

## What exists today

- **Flows are per window, not per connection.** `flow.start` carries a
  `window_id` and `cross_window_history_retained: false`, and an event's
  `session` is an analysis-window ID, documented as "NOT a claim that this is a
  unique TCP connection" (`crates/stream/src/events.rs`). A window closes after
  2,048 packets, 256 KiB of payload or 100,000 idle frames by default
  (`crates/stream/src/config.rs`), so one long connection becomes several flows
  inside a single capture. Session search needs one record per connection.
- **Packet identity is provisional until EOF.** A stream run's packet IDs carry a
  run namespace; `capture.complete` binds the run to the source SHA-256 and byte
  count ([streaming contract](../streaming/CONTRACT.md)).
- **The history engine** keeps TCP generations across in-memory evictions and
  separates reused tuples, but it binds one capture per workspace, reads the
  source twice, and journals the raw TCP bytes, so its disk use grows with the
  capture ([history contract](../history/CONTRACT.md)). That is too heavy to run
  on every capture just to build a search index.
- **The packet index** (`PCIDX001`, [FORMAT](../FORMAT.md)) maps frames to record
  offsets for one capture. Loading it verifies it by re-reading the whole source.
- **Drivers plug into one pipeline.** `core::pipeline` walks the layers; a driver
  supplies a `PacketObserver` and an `EvictionPolicy` and parses no headers itself
  ([ARCHITECTURE](../../ARCHITECTURE.md)).
- **Cost.** `pcap-stream analyze` with full output runs at 1.3 to 1.4 MiB/s on one
  core; traffic the engine only reassembles runs at 5 to 6 MiB/s
  ([STATUS](../STATUS.md#measured)). An index that reassembles and decodes every
  field inherits those rates.
- **Budgets.** Source size defaults to at most 1 GiB; a larger sealed capture
  needs an explicit flag ([ADR 0003](../adr/0003-budgets.md)).

## Design sketch

A fourth driver next to snapshot, stream and history: an index driver whose
`PacketObserver` keeps per-connection metadata and whose `EvictionPolicy` keeps
no payload beyond the protocol probe's prefix (at most `max_probe_bytes` per
direction, released once the probe decides).

The connection ledger uses the stream's active key (section, interface, SLL2
link interface, VLANs, tunnel path, transport, endpoints). Per connection it
holds a generation ordinal, per-direction sequence frontiers, SYN, FIN and RST
observations, first and last raw timestamps, packet and byte counts per
direction, the probe's selection and status, and the connection's frame list.
Apart from the frame list this is fixed-size state, so it outlives window cuts
without retaining payload. Generation rules follow
[ADR 0001](../adr/0001-evidence-policy.md) decision 5: a closed generation never
takes later payload, a new SYN starts a new generation, and a late packet that
fits neither is reported as unassigned.

Output is staged and published only after `capture.complete`, through the
no-overwrite publisher in `core::publish`, with the receipt as the last
(commit) name. An aborted run publishes nothing. The authority for later
retrieval is a sealed per-capture artifact (the session table plus the packet
index), whose digest the receipt names; search documents are a projection of it.

The receipt key is the declared object identity, the source SHA-256, the
configuration digest and the engine version. The configuration digest covers
every setting that changes output bytes, as the history engine's
`ReplayProfile` does.

Detail on demand reuses the existing stream, product and depth sinks over
exactly one session's packets, read by record offset from the same object
version.

## Risks

- A long-lived connection's frame list grows with the capture. Split it at a
  per-record bound into linked continuation records; never truncate.
- A capture that starts mid-connection gives the probe no prefix. Record the
  probe status as it is (`candidate`, `ambiguous`, `unsupported`).
- UDP sessions have no close. Their boundary is the existing idle rule in frames;
  a missing timestamp never creates a time expiry.

## What the external sources add

- **File sizes.** Arkime's capture rotates at `maxFileSizeG`, default 12 (GB),
  and by size only unless `maxFileTimeM` is set
  ([Arkime settings](https://arkime.com/settings)). The index's source budget
  defaults to 1 GiB, so files of that size need an explicit `--source-bytes`; the
  budget rule itself stays ([ADR 0003](../adr/0003-budgets.md)).
- **Compressed objects.** Arkime's S3 writer compresses PCAP with zstd by default
  before upload ([Arkime S3](https://arkime.com/s3)), and Security Onion's
  Suricata PCAP can be lz4-compressed
  ([full packet capture](https://docs.securityonion.net/en/3/main/full-packet-capture/)).
  The analyzer reads only uncompressed PCAP and PCAPNG and has no third-party
  dependencies, so a compressed capture needs decompressing before the index
  driver, outside the analyzer. Range export then needs an uncompressed copy or
  a block index.
- **Join key.** Malcolm links Zeek and Arkime records by Community ID
  (`network.community_id`) ([Malcolm and Arkime](https://cisagov.github.io/Malcolm/docs/arkime.html)),
  and Corelight appends it to `conn.log` to pivot to packets
  ([Smart PCAP](https://corelight.com/platform/smart-pcap)). A session record
  should carry it as a join key. Community ID leaves out VLANs, interfaces and
  tunnels, so it is never the record's identity.
- **Duplicate triggers.** S3 event notifications arrive at least once, can be
  duplicated and are not ordered
  ([S3 event notifications](https://docs.aws.amazon.com/AmazonS3/latest/userguide/notification-how-to-event-types-and-destinations.html)).
  The receipt key makes a duplicate run a verified no-op, including when two
  runs for the same key start together.
- **Closest analogue.** Arkime can "index only the session metadata (SPI data)
  and skip saving PCAP" ([Arkime](https://arkime.com/index)). This index does
  that, with every packet reference bound to a capture hash.
