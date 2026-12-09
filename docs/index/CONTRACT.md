# Session index contract

`pcap-index build` reads one sealed capture once and publishes compact session
records for it: one record per TCP generation, UDP, ICMP or SCTP session, the
frames of each, the frames that belong to none, and a range index that lets a
byte-range read of any record be verified on its own. The code is
`crates/index`; the binary layouts are in [FORMAT](../FORMAT.md#run-directory-v1-pcap-index).

The index decodes no application protocol and reassembles no stream. It walks
the layers with `core::pipeline` (link, VLAN, tunnels, IP, fragments, transport
header) and keeps a fixed amount of state per open session.

## Inputs

- **A versioned object.** `--object-store`, `--object-key` and
  `--object-version` name the exact bytes read. The index never fetches
  anything; the caller gives it a local path to those bytes.
- **Uncompressed PCAP or PCAPNG.** A gzip, zstd, lz4, bzip2 or xz file is
  refused by its magic (`bad_magic`, field `compressed_capture`). Supporting a
  compressed original is a separate decision.
- **Explicit budgets.** Every budget has a default and a flag; the defaults are
  in `pcap-index --help` and `IndexConfig::new`. A source longer than
  `--source-bytes` is refused before it is read.

## Memory

What a run holds at once, each bounded by a setting:

| Held | Bound |
| --- | --- |
| open sessions (fixed-size counts, endpoints, scope, and for TCP the header-only generation state with its deduplicated anomaly names) | `--max-sessions` |
| predecessor links kept after a ledger cut | `--max-sessions` |
| IP fragment payload the core holds for reassembly | `--fragment-bytes` across all contexts (each of the `--tunnel-contexts` gets an equal share), with the core's set and per-set limits |
| the frame numbers of fragments held, one map entry each | the same fragment limits: a held fragment carries at least one payload byte |
| buffered sort items (session frames, unassigned frames, ended sessions) | `--sort-memory`, shared by the three sorts; each spills to disk at its share |
| metadata entries of the range index | `--metadata-records` |

Disk is bounded by `--work-bytes`, which counts sort runs and every output
file together. There is no single byte budget for memory: the session bound is
a count, and a session's size depends on its scope (VLAN tags and tunnel hops).
The fragment payload is the largest bound by default (8 MiB) after the sorts
(64 MiB).

## What a run publishes

Under the root given on the command line:

| Path | What |
| --- | --- |
| `runs/<run>/range-index.bin` | every record by offset, length and SHA-256, sealed |
| `runs/<run>/sessions.ndjson` | `pcap-evidence.session-record.v1`, one line per session, by birth frame |
| `runs/<run>/session-frames.bin` | every session's frames, as little-endian `u64`s |
| `runs/<run>/unassigned-frames.ndjson` | `pcap-evidence.unassigned-frame.v1`, one line per frame in no session |
| `runs/<run>/receipt.json` | `pcap-evidence.ingest-receipt.v1`: every output's length and SHA-256, the source, the profile |
| `versions/<object>` | the source length and SHA-256 first indexed for the object version |
| `work/` | each run's scratch space, removed when the run ends |

`<run>` is a SHA-256 over the object identity, the implementation and the
profile: every setting that can change an output byte. It is known before the
source is read.

- **Every packet frame appears exactly once**, in one session's frames or as an
  unassigned frame. The run checks this before it publishes.
- **All or nothing.** The run writes its outputs into its own work directory
  and renames that directory to `runs/<run>` only after the source was read to
  the end and every output was written and synced. A run that fails at any
  point (a malformed record, a budget, an I/O error) publishes nothing and
  removes its work directory.
- **Idempotent.** When `runs/<run>` already exists, the run hashes the source,
  checks it against the published range index and the version binding, and
  prints the published receipt. Two runs that race publish once: the second
  rename fails, and the loser verifies the winner's directory the same way.
  The receipt is deterministic; it holds no time or run id.
- **One object version, one set of bytes.** The first run of an object version
  links `versions/<object>`; a later run, with any profile, whose bytes differ
  fails with `source_mismatch`, field `object_version`, and publishes nothing.

## Sessions

- **TCP.** A tuple's sessions are its generations, decided by
  `core::tcp::decide` over header-only `GenerationState`s: the same rules the
  stream and history engines use, including repeated and simultaneous opens,
  midstream starts, and ambiguity. A segment the tracker would not assign is an
  unassigned frame with the tracker's reason (for example
  `ambiguous_tcp_generation`). Tests compare the index's sessions with the
  tracker's flows packet by packet.
- **UDP, ICMP, ICMPv6 and SCTP.** One session per tuple at a time, keyed by
  ports. ICMP is keyed by the ports Community ID hashes it as: a message type
  and its counterpart's type, so an echo request and its reply are one
  session; a type without a counterpart is keyed by type and code, one way.
- **Scope.** The section, interface, SLL2 link interface, VLANs and tunnel path
  are part of the key. The same five-tuple on two VLANs or two interfaces is two
  sessions with the same Community ID and different identities.
- **Counts.** Packets and payload bytes per direction (TCP and UDP payload; the
  whole ICMP or SCTP message), first and last exact timestamps, and the packets
  without an exact timestamp (absent, as in a Simple Packet Block, or not a
  whole number of nanoseconds).
- **Fragments.** The core reassembles them per tunnel path in any order. A
  completed datagram assigns every contributing fragment. A set the core
  retires (incomplete, evicted, conflicting) leaves its fragments unassigned
  with the diagnostic as the reason and the fragment code as the detail; a set
  still open at the end of the capture leaves them unassigned as
  `fragment_set_open_at_member_end`.

## Identity

A session's identity is a SHA-256 over, in the index's canonical encoding
(little-endian integers, `u32`-length-prefixed byte strings):

1. the text `pcap-evidence.session-identity.v1`;
2. the capture point: `--capture-point` when given, else the object identity;
3. the epoch: the source SHA-256 (a lone capture is its own epoch);
4. the birth: member `0`, the member's source SHA-256, and the birth frame;
5. the scope key: transport protocol, section, interface, link interface,
   VLANs, tunnel hops (as `TunnelHop::encode` writes them) and the canonical
   endpoint pair.

Two sessions cannot share a birth frame, so an identity is unique within its
capture point and stable across re-runs over the same bytes. It needs the
source SHA-256, so no identity exists before the end of the capture: sessions
are named by birth frame during the pass and given identities when the outputs
are written. A Community ID is stored for correlation and is never part of an
identity; settings that only change it (the seed) leave identities unchanged.

## What ends a session

| Cutoff | Record | What may be claimed |
| --- | --- | --- |
| Idle by packet time (`--idle-ns`), both times exact | `end.reason: idle_time` | the next packet of the tuple starts a new session |
| Idle by frames (`--idle-frames`) | `end.reason: idle_frames` | the same; TCP tuples end this way too |
| End of the capture | `end.reason: capture_end` | the session may continue in a later capture |
| Ledger full, default `--ledger-full fail` | none | the run fails with `index_sessions` and publishes nothing |
| Ledger full, `--ledger-full cut` | the least recently seen tuple ends with `end.reason: ledger_cut` and the frame that needed room; a later session of the tuple names it as `possible_predecessor` | coverage of both is partial; the link is a possibility, not a claim |
| Work bytes, sort memory, metadata records, source bytes | none | the run fails with the budget's field and publishes nothing |

A tuple ends as a whole, never one generation at a time, so the generations the
tracker still considers are always in the ledger. A ledger cut keeps at most
`--max-sessions` predecessor links; an older cut is forgotten.

## Known limits

The receipt lists these under `limitations`:

- `tcp_late_syn_after_data_not_rechecked`: when a SYN arrives after data in its
  direction, the tracker re-checks that data against the SYN; the index keeps
  no data and cannot. The session records `tcp.late_syn_after_data: true` and
  the receipt counts them.
- `tcp_clock_reversal_not_reconciled`: a tuple that ended idle by time is
  gone; if packet time then runs backwards, the tracker could still find the
  old generation active, and the index starts a new one.
- `tcp_tuples_also_end_after_idle_frames`: the tracker has no frame idle rule.
- `ip_protocols_without_ports_unassigned`: IP protocols other than TCP, UDP,
  ICMP, ICMPv6 and SCTP are unassigned with `transport_rejected`; Community ID
  supports them, the walk does not deliver them as units.
- `no_application_protocol_probe`: sessions carry no application protocol.

Session records are capture-derived observations. They do not establish what
an endpoint did, and a session that ends at the end of a capture says nothing
about what followed.
