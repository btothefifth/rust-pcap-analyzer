# Proposal: milestone, a session across two rotated captures, from search to bytes

Design note for the draft pull request of the same name, which holds the
objectives and acceptance criteria. This is the first integrated acceptance
milestone. When it passes, the walkthrough moves into the product docs and this
file is deleted.

## Why this milestone

It proves the capability being replaced: find a session in search and export
exactly its packets. It also proves what this analyzer adds: select a decoded
field and land on the original bytes, in the original object versions, with any
uncertainty stated. It runs offline in the gate, on synthetic captures and the
filesystem object store with version IDs.

It exercises both paths. The index path finds and stitches the session from
headers alone. The replay path exports that session's original records from
both members and runs the existing engines over them, which is where the
straddling field is decoded.

## The Modbus seed fixture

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

The golden output gives the request's evidence spans as message-relative bytes
0–9 from frame 4 and 9–19 from frame 5, each starting at packet offset 54.
Splitting the capture into two rotation members between frames 4 and 5 makes
the read start address straddle two objects, while the first response register
straddles two segments within member 2.

## A new DNP3 fixture

The existing DNP3 split fixtures do not give a cross-object field. In
`dnp3_split_valid.pcap`, frame 5 holds the response's whole application data,
including every decoded object value, and frames 6 and 7 each hold the same
10-byte link header. Rotating between them splits the link frame, but no decoded
field has bytes in both members.

The fixture script therefore gains an in-order DNP3 response whose link frame is
split between two TCP segments inside the application header's two-byte
internal indications (`iin`), a field the decoder already emits with a byte
range. The IIN bytes are non-zero and distinct, so each span's content is
checkable. Rotating between the two segments puts the first IIN byte in member 1
and the second in member 2. `dnp3_split_valid.pcap` stays in the field evidence
feature's tests, for the duplicate-witness case within one capture.

## Fixture plan

The fixture script writes a deterministic two-member chain per protocol, with
decoys in the same members, each placed so that it is excluded for one stated
reason:

| Decoy | Excluded by |
|---|---|
| the same 5-tuple on another VLAN | the query's capture scope (no VLAN) |
| the same tuple reused after a FIN/ACK close, strictly after the connection under test | the query's time window |
| an unrelated Modbus connection | the query's tuple |
| a UDP datagram with the connection's exact addresses and ports | the query's transport only |

It also writes the expected answers as a JSON fixture checked by the gate:
each session's identity inputs and packet list (object, frame, record offset,
record hash), and each tested field's spans.

## What the decoys prove

A decoy excluded for the wrong reason would pass a weaker test. So each
exclusion is checked twice: once excluded by the full query, and once included
when only its excluding filter is removed. The VLAN twin returns as a separate
session when the scope filter is dropped. The reused tuple returns as a second
session, with its own identity, when the time window is widened. The UDP decoy
shares the connection's addresses and ports, so it matches every filter except
transport, and returns only when the transport filter is dropped.

## What the evidence supports about missing bytes

A test asserts a missing extent only where both edges were observed: a sequence
gap between two observed segments of the same direction has a known length. A
stream that starts mid-connection (no SYN, as in the missing-member case) has
no observed anchor before its first byte, so nothing is asserted about how many
bytes came before it; the bundle says only that the earlier bytes were not
observed. The same holds after the last observed byte of an unclosed stream.

## Qualify the new fixture first

The new DNP3 fixture is built and checked before the features that use it. Its
first test runs both existing engines that decode DNP3 over TCP, the stream
engine (`pcap-stream analyze`) and the history engine with its application path
(`pcap-history`, `pcap-evidence-history-app`), on the unrotated capture and
pins their actual per-event output in goldens. Only fields those goldens show,
with their actual byte ranges, are used in later assertions.
