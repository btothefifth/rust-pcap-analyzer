# Product service fields and decoder versions

Read `decoder_version` on the actual event. The outer
[stream contract](../streaming/CONTRACT.md) remains `pcap-evidence.event.v2`.
The two nested carriers have distinct schemas so a reader never has to
treat an object as a scalar.

- [product-framing/2](../schemas/product-framing.v2.schema.json) retains
  the scalar field layout for the original families.
- [product-framing/3](../schemas/product-framing.v3.schema.json) permits
  structured fields for [BACnet](BACNET_FIELDS.md),
  [MS/TP and IEEE 802.15.4](SERIAL_FIELDS.md),
  [EtherNet/IP and CIP](CIP_FIELDS.md), [S7](S7_FIELDS.md), [COTP and MMS](ISO_FIELDS.md),
  [SNMP](SNMP_FIELDS.md), [NetFlow v9 and IPFIX](FLOW_FIELDS.md),
  [PTP timing messages](TIMING_FIELDS.md), [synchrophasors](INDUSTRIAL_FIELDS.md),
  [EtherCAT, PROFINET and STP](FIELDBUS_FIELDS.md), [GOOSE and sampled values](IEC61850_FIELDS.md),
  [MQTT and LLDP](MQTT_LLDP.md), [SIP](SIP.md), and [RTP and RTCP](RTP_FIELDS.md). For example, current CIP symbolic
  segments report their lengths and digests. A reader expecting symbol
  bytes must update its projection.

`pcap-product registry` reports the framing version under `framing_version`
and the maximum support level for each compiled family. Each message
reports its own `support` and `issues`. An opaque operation can yield only
metadata even in a family with typed services. `field_ranges` point into
the framed message, with zero-based starts and exclusive ends. Resolve
those ranges through the event's evidence spans. NDJSON and TLV carry
the same values.

The parser is shared by the native plugin and the public Rust
`Protocol::decode` facade. [Depth](DEPTH_CONTRACT.md) adds selected
interpretations under explicit context. Direct decoding accepts a supplied
protocol hypothesis. Stream detection additionally requires enough evidence
inside the configured probe budget, 4,096 bytes by default. Some protocols
identify a longer first unit by a structured prefix. Otherwise a unit must
fit the probe for selection. The separate frame cap is 65,536 bytes.

A datagram can match several protocols. For example, a DNS query with
transaction ID 3 can also satisfy the TFTP DATA header format. The stream
emits both candidates with `ambiguous` status. Match the protocol and
status together before using a field.

The [protocol matrix](../PROTOCOL_MATRIX.md) records decoder availability.
Neither a registry entry nor a successful regression fixture certifies
a protocol edition. Connected CIP still needs a binding, and BACnet segment
assembly does not establish a complete device model.

## Compare decoded fields

Build the workspace and run the comparison from the repository root.
The optional reference reader is TShark. The comparison was exercised
with version 4.6.4 on Linux.

```sh
cargo build --offline --locked --workspace --bins
mkdir -p out
python3 -B -m scripts.compare_protocols --product target/debug/pcap-product --scratch out
```

Each test gives the same generated capture to both readers. The harness
verifies the product event chain, packet count and source digest, checks
the expected message frames and compares the selected fields. One field
in one frame counts once, including a repeated list in wire order or a
string represented by its length and digest. A missing expected value
fails the run. Binary hashes, capture hashes and any forced TShark dispatch
rules appear in the JSON result. Forcing dispatch checks the values only,
leaving automatic detection in the reference reader untested.

| Profile group | Compared frame and field pairs |
| --- | ---: |
| NTP, DHCPv4, DHCPv6, QUIC | 26 |
| DNS, HTTP/1, TLS ClientHello | 28 |
| Modbus, DNP3 link, IEC 104 U format | 16 |
| C37.118 configuration, TFTP request | 15 |
| BACnet/IP, EtherNet/IP with CIP, OPC UA TCP | 174 |
| SIP, MQTT, SMB2, RTP with RTCP, LLDP | 47 |
| GOOSE, sampled values, PROFINET DCP, EtherCAT | 32 |
| STP, including rapid and multiple spanning tree | 52 |
| POWERLINK | 29 |
| COTP connection and S7 setup | 32 |
| MMS confirmed Read and Write over ISO presentation | 27 |
| BACnet MS/TP | 39 |
| IEEE 802.15.4 MAC with FCS (link 195) | 25 |
| [SocketCAN](SERIAL_FIELDS.md#socketcan) | 23 |
| [SMTP opening and replies](SMTP.md) | 3 |
| ICMPv6 Router and Neighbor Discovery, including Redirect | 32 |
| All eight supported PTP layouts, including requester identities and correction | 149 |
| IEEE 802.15.4 without a captured FCS | 23 |
| NetFlow v9, IPFIX, SNMP and BGP | 96 |
| HART-IP, FINS UDP, FINS TCP and ADS | 151 |
| FTP, POP3, IMAP, Telnet and PPTP | 30 |

The result includes `protocols_compared`, a sorted list of distinct
[protocol matrix](../PROTOCOL_MATRIX.md) names. The separate ICMPv6 transport
metadata comparison contributes field checks outside this registry count. Multiple samples of NTP
count once. RTCP is part of the RTP profile. The comparison tests selected
fields on the named interpretation. It allows concurrent interpretations,
such as command lines compatible with more than one text protocol.

The [source of the comparisons](../../scripts/compare_protocols.py) lists
the profiles. It runs separately from the portable acceptance suite, which
exercises the same product projections without requiring TShark. Decoder
agreement on these fields cannot establish full standards conformance.
