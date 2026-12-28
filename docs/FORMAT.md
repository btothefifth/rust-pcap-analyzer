# Implemented binary formats

This is an implementation guide, not a replacement for the pinned specifications in
`SOURCES.md`. Format support and semantic protocol support are different capabilities.

## Classic PCAP

File header: **24 bytes**. Offsets 0/4/6/8/12/16/20 contain magic(u32), major(u16),
minor(u16), reserved1(u32), reserved2(u32), snaplen(u32), link-type/flags(u32).
This implementation accepts version 2.4 and nonzero snaplen. Historical reserved
fields are retained in raw bytes, not interpreted as a mandatory timezone correction.

| Magic bytes on disk | Endian | Fractional timestamp unit |
|---|---|---|
| A1 B2 C3 D4 | big | microseconds |
| D4 C3 B2 A1 | little | microseconds |
| A1 B2 3C 4D | big | nanoseconds |
| 4D 3C B2 A1 | little | nanoseconds |

Each record is **16 bytes** of seconds(u32), fraction(u32), captured length(u32),
original length(u32), then exactly `captured_length` bytes. No inter-record padding.
The upper link-field flags are preserved; they do not become the LINKTYPE value.
Captured length, not claimed wire length, bounds accessible bytes.

## PCAPNG

A block contains type(u32), total length(u32), aligned body, and the same trailing
total length(u32). The total is at least 12, a multiple of four, and within configured
bounds. Leading/trailing lengths must agree. Each block's specific minimum is also
checked. Unknown block bodies are preserved.

A Section Header Block begins with endian-invariant bytes `0A 0D 0D 0A`. Inspect the
byte-order magic at offset 8 (`1A 2B 3C 4D` or its reverse) before interpreting its
length or remaining multibyte fields. This implementation accepts version 1.0.
A new section resets its interface namespace and endian state. A known section length
is checked against subsequent boundaries; -1 means unspecified.

IDBs implicitly number interfaces from zero **inside a section**. Each carries a
link type, snaplen and options. Snaplen zero in PCAPNG means no capture limit.
Interface `if_tsresol` defaults to decimal exponent 6. A zero high bit means
`10^-N` seconds per tick; a set high bit means `2^-N`, using the other seven bits.
`if_tsoffset` is a signed seconds offset. Packet timestamp high/low fields form
`(high << 32) | low`, not a seconds/fraction pair.

EPB (type6) body: interface(u32), time high(u32), time low(u32), captured length(u32),
original length(u32), packet bytes, four-byte alignment padding, options. PB(type2)
is the obsolete packet variant. SPB(type3) uses the first interface, has no timestamp,
and its captured size is constrained by original length and snaplen. Padding is
never returned as packet payload.

Options are code(u16), length(u16), value bytes and alignment padding. End-of-options
is code0/length0. Unknown codes and their raw values survive parsing. The library
validates framing but does not promise a typed semantic decoder for every registered
or vendor-specific option.

Metadata block families include Name Resolution(type4), Interface Statistics(type5),
Decryption Secrets(type0x0A), custom(type0x00000BAD), and do-not-copy custom
(type0x40000BAD). Raw capture copying preserves bytes exactly; that archival operation
is not semantic merging/editing of do-not-copy custom blocks. JSON never includes
embedded decryption-secret bytes.

## Exact clock conversion

The canonical value is `Timestamp { ticks: u64, resolution, offset_seconds: i64 }`.
Exact Unix nanosecond projection returns an integer only when no precision would be
lost and the value is representable. Fractional nanoseconds return `InexactTimestamp`;
the original raw operands remain usable. Binary-resolution tick1025 with exponent10,
for example, cannot be exactly expressed as integer nanoseconds.

Classic writing rejects negative or out-of-u32 seconds and sub-microsecond loss when
using the microsecond format. Reading does not use floats or a guessed clock offset.

## Sidecar v1: `PCIDX001`

All integer fields are little-endian. Header **56 bytes**:

| Offset | Bytes | Meaning |
|---|---|---|
| 0 | 8 | ASCII `PCIDX001` |
| 8 | 8 | source length |
| 16 | 32 | source SHA-256 |
| 48 | 8 | packet entry count |

Each entry is **64 bytes**:

| Offset | Bytes | Meaning |
|---|---|---|
| 0 | 8 | raw record offset in source |
| 8 | 4 | raw record length |
| 12 | 4 | packet-data offset relative to raw record |
| 16 | 4 | captured length |
| 20 | 4 | original length |
| 24 | 8 | 1-based packet ordinal |
| 32 | 4 | section ordinal |
| 36 | 4 | interface ordinal within section |
| 40 | 4 | link type |
| 44 | 1 | timestamp presence |
| 45 | 1 | encoded PCAPNG-style resolution |
| 46 | 2 | reserved zero |
| 48 | 8 | raw timestamp ticks |
| 56 | 8 | signed seconds offset (two's complement) |

Absent timestamps zero the final 20 bytes. A final **32-byte SHA-256** covers the
header and entries. Total length is `56 + 64*count + 32`.

Hashes are not authority. `VerifiedIndex::load` verifies the source hash and rebuilds
an index from the immutable source, then compares the complete canonical encoding.
An attacker cannot authorize an offset merely by rehashing a forged index. Loading
is intentionally O(source bytes); repeated lookup is direct after validation. Time
queries scan entries and separately return timestamps that cannot be resolved.

## Run directory v1: `pcap-index`

The files `pcap-index build` publishes; what they mean is in the
[index contract](index/CONTRACT.md). Every integer is little-endian.

### `range-index.bin` (`range-index.v1`)

| Part | Layout |
|---|---|
| header | ASCII `PCRIX001`, version `u16` = 1 |
| packet entries | one per packet record, in frame order, **64 bytes** each (below) |
| trailer | container `u8` (0 none, 1 pcap, 2 pcapng), metadata count `u32`, the metadata entries, the object store, key and version (each a `u32` length and UTF-8), source length `u64`, source SHA-256, record count `u64` |
| footer | trailer offset `u64`, packet entry count `u64`, terminal SHA-256 |

Packet entry:

| Offset | Bytes | Meaning |
|---|---|---|
| 0 | 8 | frame (1-based packet ordinal) |
| 8 | 8 | record offset in the source |
| 16 | 4 | record length, container framing included |
| 20 | 4 | packet-data offset within the record |
| 24 | 4 | metadata entry that interprets the record |
| 28 | 4 | flags; bit 0: the record has a timestamp |
| 32 | 32 | SHA-256 of the whole record |

Metadata entry, **71 bytes**: kind `u8` (1 classic header, 2 section header,
3 interface description, 4 any other block), record offset `u64`, record
length `u32`, record SHA-256, section `u32`, interface `u32`, link type `u32`,
snap length `u32`, resolution kind `u8` (0 none, 1 power of ten, 2 power of two)
and exponent `u8`, offset seconds `i64`. A field a kind lacks is zero.

The terminal is `SHA-256("pcap-evidence.range-index.v1\0" || every preceding
byte)`, the rule of `core::sealed`, computed as the file is written.
`RangeIndex::open` refuses an index whose trailer could hold more metadata
entries than the caller's bound (`range_index_metadata_records`) before reading
the trailer, then recomputes the seal over the whole file in one sequential
pass; nothing the file says is used unless the seal holds, and a broken seal is
reported first. A seal proves only that the file is the one its writer
sealed, so the same pass checks what the index says, and a correctly sealed
index that contradicts itself is refused as `invalid_index` with the field
that names the fault:

| Field | Refused when |
|---|---|
| `range_index_frame` | packet entry `i` is not frame `i + 1` (frames out of order, repeated or missing) |
| `range_index_record_extent` | a packet record does not lie within the source length |
| `range_index_record_order` | a packet record begins before the previous one ends, or overlaps a metadata block |
| `range_index_data_offset` | the packet-data offset lies past the record's end |
| `range_index_block` | the entry's metadata entry does not exist, is not the container's interpreting kind (classic header, or interface description), or does not end before the record begins |
| `range_index_flags` | a flag bit other than bit 0 is set |
| `range_index_metadata_extent` | a metadata block does not lie within the source length |
| `range_index_metadata_order` | a metadata block begins before the previous one ends |
| `range_index_metadata_kind` | a classic header in a PCAPNG index, or a section or interface in a classic one |
| `range_index_section` | a section number repeats, an interface does not belong to the section before it, or a PCAPNG packet's interface is not in the section the record is in |
| `range_index_records` | the record count is not the packet entries and metadata entries together |

Opening holds the metadata (within the caller's bound), the sections
and a 64 KiB read buffer, whatever the file's length. Keep the index file
immutable while it is open. `RangeIndex::entry` repeats the structural checks
on each requested row. Only opening the file verifies the seal and ordering
across all rows.

To verify one record, read its bytes and the bytes of every block that
interprets it from the source, and compare each digest
(`RangeIndex::verify_record`): for a classic capture the file header; for
PCAPNG the Section Header Block of the record's section (its byte order and
version) and the Interface Description Block (link type, snap length, time
resolution and offset). Before reading the capture, the verifier looks up
the frame and compares all fields of the supplied entry with its stored row.
A structurally valid entry that differs returns `invalid_index` with field
`range_index_entry`. Each block is hashed through a 64 KiB buffer, so a
declared length never sizes an allocation. Three outcomes are distinct, each
with the field of the block (`section_block_sha256`,
`interpreting_block_sha256`, `record_sha256`): a read that fails is `io` and
says nothing about the bytes; a source that ends before the block's declared
end is `truncated`, a source shorter than the one indexed; bytes that hash
differently are `source_mismatch`. A changed timestamp, length or packet byte
fails the record's digest; a changed byte order, link type or timestamp
resolution fails an interpreting block's digest even when no packet record
changed, and only for the records that block interprets. This verifies
records one at a time; it is not an audit of the whole source, which the
source SHA-256 is for. The seal is tamper evidence for the index file, not a
signature: whoever can rewrite the file can reseal it, so the receipt that
names its SHA-256 must come from a trusted place.

`pcap-index inspect` prints the entries of its `--frames` range and refuses a
range holding more than `--packet-entries` (default 65,536) with
`range_index_packet_entries` before reading any, so its output is bounded by
that and the metadata bound.

### `session-frames.bin`

The frames of every session, `u64` each, session after session in the order of
`sessions.ndjson`. A record's `frames.offset` and `frames.count` count entries,
not bytes. Each session's frames ascend. The file's length is eight times the
receipt's `frames.assigned`; the build checks that before it publishes.

Each session row includes `application_probe` with `status`, `reason` and
a deduplicated list of `candidates` in registry order. The
[index contract](index/CONTRACT.md#application-hints) defines these hints.

### `receipt.json`

One line: the receipt exactly as the core JSON encoder writes it (no
whitespace outside strings, members in schema order), then a newline. A reuse
compares each member it can restate with the encoding of the value it must
hold, so a receipt in any other form is refused. The `sessions` counts it
cannot restate must still be exactly `records`, `peak_open`, `ledger_cuts`,
`predecessor_links_forgotten` and `tcp_late_syn_after_data`, in that order,
each a decimal string.

### Canonical encoding

Run keys (the text `pcap-evidence.index-run.v1`, the format revision `u32`,
the object identity, the profile bytes), profiles, scope keys and identities
use the `core::codec` encoding:
integers little-endian at their width, byte strings and text as a `u32` length
followed by the bytes, an optional `u32` as a presence byte and the value,
endpoints and tunnel hops as `Endpoint::encode` and `TunnelHop::encode` write
them. Since format revision 4, the profile includes `max_probe_bytes` as a
`u64` immediately after `max_stream_span`. The profile contributes to the
run key. The probe budget does not enter a session identity.
Revision 5 keeps the sender first for one-way ICMP, corrects ownership
after half a TCP sequence turn and retains complete probe matches at cutoff.

## Capture chains v1

The [chain contract](index/CHAIN.md) describes the input and session
coordinates. The portable declaration consists of `PCCHN001`, canonical
JSON, then SHA-256 over `pcap-evidence.capture-chain.v1`, a NUL and the
preceding bytes. Header and entry digests use the index codec. A header with lines has the digest domain
`pcap-evidence.capture-chain.header.v2`, and after its interfaces the count of lines and for each its number, both sides,
the count of VLAN pairs, both stacks of each with a one-byte length, and the tolerance as a `u64`. A checkpoint of such a chain has
the last timestamp of each side after everything else. A checkpoint
uses the core sealed envelope with magic `PCCHAIN1`, version 1, domain
`pcap-evidence.chain-checkpoint.v1` followed by a NUL, context digest as
source ID and label `ledger`. The body is the length-prefixed context JSON,
frame base for the next member, optional last timestamp, live birth
coordinates and header ledger, in [codec order](../crates/index/src/ledger/checkpoint.rs).
A prepared marker holds the 32-byte receipt digest followed by the 32-byte
checkpoint digest. [Cursor pages](index/CURSOR.md) select committed receipts.

## Session export v1

A [manifest](schemas/session-export-manifest.v1.schema.json) commits one
classic PCAP or PCAPNG with a SHA-256 over the entire capture and one
origin per output packet. The [export contract](export/CONTRACT.md)
defines member numbering, replay scopes and byte-coordinate translation.
An export of a [part](export/CONTRACT.md#parts-of-a-long-session) of a session
carries the member `part`. If packets come from a declared line, the manifest has `lines`, and each of these packets a `line` with
its side and the VLAN stack that the line has in the place of its own.

## Analysis report additions

The versioned analysis report keeps TCP applications under `applications` and places
configured-port UDP DNP3 observations under `udp_applications`. Each UDP entry has
its own source/destination, scoped interface/VLAN identity, contributing packet IDs,
payload evidence spans and nested DNP3 result. The nested result may be incomplete or
diagnostic; a present entry is not a claim that a complete message was reconstructed.

UDP entries are datagram-local. The report never presents multiple UDP datagrams as
one reliable byte stream and does not create a cross-datagram transaction merely from
matching addresses or application sequences. Advisory protocol-probe results are
separate from this dispatch field and are not serialized as protocol authority.
