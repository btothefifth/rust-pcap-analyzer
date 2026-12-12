# Modbus/TCP parser profile

The core parser decodes the following functions from offline MBAP-framed
captures. The root report, streaming message events and single-direction
history reader use the same PDU grammar and field projections.

| Functions | Observed fields |
| --- | --- |
| 1–6, 15, 16 | Addresses, quantities, packed bits, register words and write echoes |
| 20, 21 | Ordered file subrecords, lengths, references and register data |
| 22, 23, 24 | Register masks, separate read/write ranges and FIFO words |
| 43/14 | Access category, conformity level, continuation ID and ordered object spans |

The wire sources are [Modbus Application Protocol V1.1b3, §6](https://www.modbus.org/file/secure/modbusprotocolspecification.pdf)
and the [TCP Messaging Implementation Guide V1.0b, §3.1.3](https://www.modbus.org/file/secure/messagingimplementationguide.pdf).
Addresses are zero-based. The [field and transaction contract](../semantics/CONTRACT.md)
describes pairing, source references and standalone responses. An exception
records a response. Captures alone cannot establish execution on a device.
Serial functions 7/8/11/12/17, RTU, CANopen MEI 13, built-in vendor maps and device
identification across pages remain outside this profile.

## Operator register maps

A register carries a 16-bit word. Its engineering meaning depends on the
device and the map in effect when the request was observed. Use a
[versioned map](../schemas/register-model.v2.schema.json) to add a separate
interpretation to the [transaction bundle](../bundle/CONTRACT.md). The
[example](../../crates/bundle/tests/fixtures/fc23-map.json) uses fictional
units to demonstrate the distinction between the read and write ranges.

```sh
map=crates/bundle/tests/fixtures/fc23-map.json
cap=fixtures/semantics/modbus_fc23_split.pcap
pcap-bundle validate-map "$map"
pcap-bundle build "$cap" --register-map "$map" --capture-point local
pcap-product analyze "$cap" --register-map "$map" --interpretations readings.json
pcap-depth analyze "$cap" --workspace example-depth --register-map "$map"
```

The example reads 4660 and 22136 at holding addresses 43981 and 43982.
The request also writes 39612 at address 7. Its write address comes directly
from the request. Only a paired read can assign the response addresses.
FC3 and FC23 reads use holding registers, FC4 uses input registers and
FC6, FC16 and FC23 writes use the request's holding range. An echo cannot
establish the physical value. Unpaired reads, inconsistent quantities and
ambiguous stream context leave the words visible with
`address_not_established`.

### Selecting a declaration

The loader accepts a UTF-8 document of at most 1 MiB with 1–256 versions.
The library's v1 field format retains its original meaning. A v2 declaration
includes the server address and port, unit ID, validity and both register
spaces. Use an empty array for an unused space. Declare the capture point
(default `local`), interface, ordered VLAN stack and tunnel path explicitly.
An empty stack matches an untagged or untunneled observation. The literal
`"*"` opens that component to all observations.

Selection chooses a matching scope whose fixed components include those
of every other match. Incomparable matches give `map_scope_ambiguous`.
Only then does it look up the version at the first contributing request
packet's time. Use `"all_time"` or a half-open interval with decimal Unix
nanosecond strings `start_unix_ns` and `end_unix_ns`. Overlapping versions
in one scope fail validation. No version at that instant gives
`no_map_version`, even if a less specific declaration would match.

A read also checks the first contributing response packet. A different
version gives `map_version_changed_within_transaction`. An expired version
without a successor gives `map_time_mismatch`. A required but missing time
gives `map_time_unknown`. Transport ambiguity can prevent address assignment
before this selection runs. Writes use only the request time.

### Conversions and verification

Addresses are zero-based. For each output word, `word_order` names the input
word by zero-based index, most significant output word first. Supply a
permutation for multiword fields. Set `swap_bytes_in_word` to reverse the
bytes within each word. The loader rejects duplicate names, overlapping
fields within a space, out-of-range addresses and zero denominators.
A partial field has references to the observed words and the reason
`model_field_not_fully_observed`. Complete adjacent fields remain usable.

Integer conversion evaluates raw × scale + offset with checked arithmetic
and emits a reduced rational. IEEE binary32 values widen to binary64 before
scaling. Nonfinite values keep their bits with no scaled value. Each result
records its model, version digest, matched declaration, times, field references
and conversion. Its derived reference binds the address basis and model to
the observation. Pass the same map and point to `pcap-bundle check`. Use
`--register-map-sha256 HEX` to pin the exact input file, including whitespace.
The per-version digest covers the normalized declaration.

The product and depth commands keep the wire event stream unchanged and
run a separate bounded snapshot over the same verified capture (up to
64 MiB). They require default ports and decoding policies, including the
120-second TCP idle timeout. The product refuses a sidecar across stream
cuts. The sidecar omits packet hex and shares the
output budget. Choose a new path for `--interpretations`. If publication
fails, completed wire output can remain. Depth puts `interpretations.json`
in the new workspace before publishing its receipt. Without a map, the
ordinary streaming path has no extra snapshot pass.

## Rust caller migration

The 0.2 root crate keeps the existing wire and report readers. Building a
message or a finalized pair from public flags alone cannot establish which
bytes supplied its cached fields. The implementation therefore changes Rust
struct construction and exhaustive enum matching. The checked single-frame
constructor, stream decoder and correlator are the supported entry points.
See the [source migration notes](../../CHANGELOG.md).

## Project intent

The project turns offline capture bytes into inspectable evidence. Source hashes,
record offsets, packet spans, exact timestamps, transport generations, uncertain
boundaries and resource limits must survive every derived interpretation. The
crates and the concerns each owns are described in
[ARCHITECTURE.md](../../ARCHITECTURE.md).

## Protocol coverage and sequencing

This is a planning inventory of current owners and meaningful gaps. The broad
registry and opt-in depth implementations have different coverage. Tests and
source determine each claimed subset. A listed family still needs an
edition-specific acceptance contract before promotion.

| Family | Existing implementation | Next depth boundary |
| --- | --- | --- |
| Modbus/TCP | Functions 1–6, 15–16, 20–24 and 43/14, exceptions and request-bound read mappings | Independent normative qualification and vendor-specific interpretation |
| Modbus/RTU | Roadmap scope, outside current TCP parser | Serial framing, CRC, timing provenance and transport adapter |
| DNP3 | Link/transport/application assembly, many objects, confirmations and Group 70 file candidates | Remaining object/qualifier coverage, secure semantics and independent qualification |
| BGP, MRT, BMP | Substantial parsers, sessions, sealed stores, route candidates, query/policy/export and comparison | Public IPv6 RIB and missing-OPEN evidence, additional semantic parity and caller-clocked restart assessment |
| BACnet/IP, MS/TP | BVLC, [MS/TP CRC and data frames](SERIAL_FIELDS.md), shared NPDU/APDU fields, selected BACnet/IP deep services and segmentation | Declared confirmed-service/object-property coverage and transaction lifecycle |
| EtherNet/IP/CIP | Encapsulation/CPF, EPATH and selected services, attributed I/O bindings | Negotiated connection lifecycle and explicit object/service coverage |
| MMS/ISO, S7 | BER, COTP continuation, constrained presentation/MMS and S7 fields | Association/context negotiation and specified application services |
| IEC-104 | APCI, selected ASDUs and bounded session observations | Full declared information-object and sequence/session profile |
| GOOSE, Sampled Values | BER/application fields and selected dataset/value observations | Configuration-bound dataset types, quality and sequence semantics |
| OPC UA | TCP/chunks, selected SecurityPolicy None structures and Read/Write fields | Type/namespace/service coverage and secure-channel contracts |
| HART-IP, FINS UDP/TCP, ADS, MELSEC | Headers, command envelopes and selected fields | Separate command schemas and response compatibility per family |
| C37.118 synchrophasor | [TCP/UDP envelope, CRC, time quality and CFG-1/2 device layouts](INDUSTRIAL_FIELDS.md) | CFG-3 and measurement decoding bound to a configuration revision |
| EtherCAT, PROFINET RT, POWERLINK | Link envelopes and bounded deep fields | Configuration-bound process data and acyclic services |
| IEEE 802.15.4/Zigbee | [Product MAC fields](SERIAL_FIELDS.md) and opt-in NWK, APS and ZCL interpretation | Fragmentation, cluster coverage and security-context contracts |
| STP | Config/TCN/RSTP fields plus bounded MSTP configuration/CIST fields and MSTI records in the shared product and depth reader | Edition-specific qualification and topology evidence |
| DNS, DHCP/DHCPv6 | Streaming message/header/options subsets | Record/option coverage and scoped transaction semantics |
| HTTP/1, TLS, QUIC, SMB2 | HTTP headers, TLS hello/record metadata, QUIC public headers and SMB2 headers | Separate message/session profiles with encrypted content availability explicit |
| SNMP | BER/PDU/varbind structure | Typed value coverage and scoped request/security context |
| FTP, POP3, IMAP, Telnet | Bounded control/command envelopes | Multiline/literal/negotiation state with privacy-aware fields |
| TFTP | Opcode/message framing | Negotiated transfer, block rollover and duplicate handling |
| SIP, RTP, PPTP | Signaling/header/control subsets | Dialog, stream and control-session-specific semantics |
| [NetFlow v9 and IPFIX](FLOW_FIELDS.md) | Per-datagram templates and selected typed records | Template lifetimes across datagrams and exporters |
| [PTP](TIMING_FIELDS.md) | Eight timing layouts and TLV headers | Other message types, profiles and clock relationships |
| [SocketCAN](SERIAL_FIELDS.md#socketcan) | Classic CAN and CAN FD metadata | Configuration-bound signal semantics |
| [SMTP](SMTP.md) | Cleartext greeting and selected reply metadata | Broader command state within the privacy boundary |

After Modbus, prioritize BACnet confirmed services, CIP connections and
ISO association/application services, each as its own parser. Keep BGP and DNP3
qualification work visible while these parser families advance. Reorder that
list when actual use, independent fixtures or a reproduced defect makes
another family more valuable.

## Continuation measurements

In a local debug build with Rust 1.85.1, one call to `Parser::feed` consumed
16, 32 or 64 coalesced 14-byte mask-write ADUs. A temporary counter at the
old buffer's tail slice recorded 1,680, 6,944 and 28,224 copied tail bytes.
Each surviving tail had one source span. That required 15, 31 and 63 span
copies and two nonempty vector allocations per tail. Discarding the consumed
prefix after each batch brought all three tail counts to zero. Feeding one
byte at a time also copied zero tail bytes in both versions. The test checks
packet offsets and compares the complete sequences of serialized-report hashes.

Elapsed time including report serialization for coalesced input was 13, 25 and
46 ms before and 13, 22 and 44 ms after in this run. The largest input was 896
bytes. Use these measurements to assess copying in this fixture. Process-wide
allocation totals and representative capture throughput remain unmeasured.

A second fixture gives every byte a different packet ID. The same 16, 32 and
64 ADUs emitted 224, 448 and 896 source spans in both coalesced and one-byte
feeds. Both the input slicer and the frame slicer carry the next span index.
The sequential operation checks that index directly. The 14- and 15-byte
buffer tests force multiple internal batches and check the same report hashes
and contributing packet offsets as a single batch.
Coalesced first runs took 17, 31 and 61 ms, and repeated runs in the same
process took 16, 32 and 61 ms on the same debug build. These timings include
report hashing and serialization.
