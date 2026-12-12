# Product service fields and decoder versions

Read `decoder_version` on the actual event. The outer
[stream contract](../streaming/CONTRACT.md) remains `pcap-evidence.event.v2`.
The two nested carriers have distinct schemas so a reader never has to
treat an object as a scalar.

- [product-framing/2](../schemas/product-framing.v2.schema.json) retains
  the scalar field layout for the original families.
- [product-framing/3](../schemas/product-framing.v3.schema.json) permits
  structured fields for [BACnet](BACNET_FIELDS.md),
  [EtherNet/IP and CIP](CIP_FIELDS.md), [S7](S7_FIELDS.md),
  [SNMP](SNMP_FIELDS.md), [NetFlow v9 and IPFIX](FLOW_FIELDS.md),
  and [MQTT and LLDP](MQTT_LLDP.md). For example, current CIP symbolic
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
