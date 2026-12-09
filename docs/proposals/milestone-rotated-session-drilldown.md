# Proposal: milestone, a session across two rotated captures, from search to bytes

Design note for the draft pull request of the same name, which holds the
objectives and acceptance criteria. When the milestone passes, the walkthrough
moves into the product docs and this file is deleted.

## Why this milestone

It proves the capability being replaced: find a session in search and export
exactly its packets. It also proves what this analyzer adds: click a decoded
field and land on the original bytes, in the original object versions, with any
uncertainty stated. It runs offline in the gate, on synthetic captures and the
filesystem object store with version IDs.

## The seed fixture already exists

`fixtures/semantics/modbus_fc23_split.pcap` (built by
`scripts/make_semantic_fixtures.py`, pinned by
`golden/stream/analyze/fixtures__semantics__modbus_fc23_split-pcap.json`) is a
Modbus/TCP connection on port 502: a handshake, then a function 23 (read/write
multiple registers) request and its response, each split across two segments:

| Frame | Bytes | Content |
|---|---|---|
| 4 | `002a0000000d0117ab` | MBAP header (transaction 42, length 13, unit 1), function `0x17`, first byte of the read start address |
| 5 | `cd000200070001029abc` | second byte of the read start address `0xabcd`, read quantity 2, write start 7, write quantity 1, byte count 2, write value `0x9abc` |
| 6 | `002a00000007011704` + `12` | response MBAP, function `0x17`, byte count 4, first byte of register `0x1234` |
| 7 | `345678` | second byte of `0x1234`, register `0x5678` |

The golden output already gives the request's evidence spans: message bytes
0–9 from frame 4 and 9–19 from frame 5, each at packet offset 54. Splitting the capture into two rotation members between
frames 4 and 5 makes the read start address straddle two objects, while the
first response register straddles two segments within one object. Those are the
two hardest provenance cases, in one connection.

`fixtures/semantics/dnp3_split_valid.pcap` gives the DNP3 counterpart: a
response whose link frame arrives tail first, then head, then an identical
retransmission of the head. Rotating between the tail and the head makes the
frame straddle two objects.

## Fixture plan

The fixture script gains a deterministic two-member chain per protocol, plus
decoys in the same members:

- the same 5-tuple on another VLAN;
- a reused tuple after a FIN/ACK close;
- an unrelated Modbus connection;
- DNS over UDP.

It also writes the expected answers: each session's packet list with object,
frame, record offset and packet SHA-256, and each tested field's source spans.
They are written as a JSON fixture and checked by the gate.
