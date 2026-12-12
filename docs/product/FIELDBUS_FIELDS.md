# Industrial Ethernet and spanning-tree link fields

With the `industrial-full` feature, the product link hook emits
`network.observed` candidates for `ethercat` and `profinet_rt`.
Both use [product-framing/3](SERVICE_FIELDS.md), including cyclic RT.
The earlier scalar fields remain available. A record in an ordered
array has `start`, `end` and its own `field_ranges`. All positions are
zero-based relative to the start of the framed message, with exclusive
ends. Add the event span's `packet_start` to resolve these single-packet
fields through VLAN tags. Top-level numbers and offsets are decimal
strings. Nested wire integers use JSON numbers.

## EtherCAT

The parser checks the declared type-1 envelope, continuation bit and
working-counter extent before accepting a datagram. The original
`frame_length` excludes the two-byte header. `datagrams` counts the
ordered entries in `ethercat_datagrams`. Each entry records its command
and index, data length, reserved bits, circulating and continuation bits,
IRQ and little-endian working counter. The data begins ten bytes after
the entry starts and ends where the counter begins. The product fields
omit process data.

| Commands | Address fields |
| --- | --- |
| APRD, APWR, APRW, ARMW | Auto-increment position word and local offset |
| FPRD, FPWR, FPRW, FRMW | Configured station address or alias and local offset |
| BRD, BWR, BRW | Observed position word and broadcast offset |
| LRD, LWR, LRW | 32-bit logical address |
| NOP or unknown command | No inferred target |

A position word can change in transit. The counter alone cannot establish
which devices processed a command or whether a value changed. Reserved
length bits, unknown commands and counts outside 1–15 receive issues and
remain `metadata-only`. The parser refuses more than 128 datagrams.
Ethernet padding stays outside the declared length.

See [Beckhoff's frame and address tables](https://infosys.beckhoff.com/content/1033/tc3_io_intro/1257993099.html)
and [ESC datasheet section I, tables 3–7](https://download.beckhoff.com/download/document/io/ethercat-development-products/ethercat_esc_datasheet_sec1_technology_v2.5.pdf#page=28).

## PROFINET

The cyclic subset keeps its frame ID, cycle counter and status octets.
The cyclic device layout and padding still require external configuration.
The DCP subset uses the frame ID, service ID and service type together.
It reports the transaction ID and declared data length. Only Identify
requests supply a response delay factor.

| Frame ID | Service | Observations |
| --- | --- | --- |
| FEFC | Hello | Selected announcement blocks with block information |
| FEFD | Get | Two-byte request selectors in `dcp_selectors`, reply values or control errors in `dcp_blocks` |
| FEFD | Set | Qualifiers on selected request blocks, control response option, suboption and block error |
| FEFE | Identify request | All selector or a digest of a station or alias filter |
| FEFF | Identify response | Selected identity and address blocks with block information |

Supported information includes MAC address, IPv4 parameters, vendor and
device IDs, role, advertised option count, instance, OEM IDs and device
initiative. The parser hashes nonempty station names, aliases and vendor
text. A digest allows comparison and can reveal a guessable value.
Unknown service combinations and unsupported-service responses retain
header metadata. Unknown options retain their identifiers and extents.
A service can include both understood and opaque blocks. Read the issues
alongside the support level.

Each DCP data extent holds at most 128 selectors or blocks. Block lengths
exclude the four-byte block header and the alignment byte after odd-sized
values. The block range excludes alignment. The aggregate range includes
alignment. Nonzero alignment gets an issue. Ethernet padding cannot
complete a short body. No request pairing, accepted configuration, device
identity or process effect is established.

The [depth observer](DEPTH_CONTRACT.md) now uses the same DCP parser.
Its direct DCP output omits the former `raw` and `station_name_bytes`
members. Use `station_name_sha256` for comparison. Set requests use
`block_qualifier`, Get requests use `dcp_selector[n]`, and
`response_delay` appears only on Identify requests. The existing opt-in
EtherCAT depth view still includes its separate `payload_hex` field.

The [PROFI Interface Center service overview](https://profinews.com/2015/07/tech-tip-what-is-profinet-dcp/)
describes the service roles. Wire layouts were cross-checked against
[Apache PLC4X's PROFINET descriptions](https://apache.googlesource.com/plc4x/%2B/60ef1313a6c06b09a8fabb932e3ed077e79ceacd/protocols/profinet/src/main/resources/protocols/profinet/profinet.mspec)
and [Wireshark's DCP reader](https://github.com/wireshark/wireshark/blob/master/plugins/epan/profinet/packet-pn-dcp.c).
The [offline tests](../../crates/product/tests/it/fieldbus_fields.rs)
use synthetic units and in-memory Ethernet records. Edition review,
interoperability and live qualification remain open.

## POWERLINK

The `industrial-full` feature reads EtherType `0x88ab`. The scalar
[product-framing/2](SERVICE_FIELDS.md) fields include message type and
source and destination node numbers. Header-only observations identify
missing bodies explicitly. The shared reader follows
[EPSG DS 301 V1.5.1 §4.6.1.1](https://www.br-automation.com/downloads_br_productcatalogue/assets/EPSG_301_V-1-5-1_DS-c710608e.pdf#page=72).

- Start of Cycle retains flags, the raw NETTIME seconds and nanoseconds
  words and the 64-bit relative time slot. The nanoseconds word can carry
  a sign bit. Slot values do not establish synchronization.
- Poll requests and responses expose flags, PDO version and little-endian
  length. Responses also carry the advertised NMT state. The configured
  profile bounds a PDO at 1,490 bytes. The opt-in depth view retains
  `pdo_bytes` within that exact extent, excluding Ethernet trailers.
  The process mapping remains unknown.
- Start of Asynchronous exposes state, flags, requested service and target
  and EPL version. Asynchronous Send exposes the service ID. Service
  bodies, cyclic effects and endpoint behavior remain unverified.

## Spanning tree

The `standard` feature accepts STP configuration and topology change
notification, RSTP and MSTP BPDUs inside 802.3 LLC `42 42 03`. One reader
supplies product-framing/3 and depth. It bounds the BPDU by its enclosing
length, preserves the advertised identifiers and flags, and reports timer
ticks at 1/256 second resolution. The rapid and multiple profiles require
a zero version 1 length.

The MSTP layout follows the
[IEEE 802.1 working draft, clause 14](https://www.ieee802.org/1/files/public/docs2009/aq-seaman-merged-bpdu-encoding-0509.pdf#page=6).
Version 3 length covers 64 fixed bytes plus 0 to 64 complete 16-byte
instance advertisements. The profile supports configuration selector 0.
The CIST regional root and CIST bridge are separate identifiers. The
product hashes the complete 32-byte configuration name slot. The
advertised configuration digest remains unverified. `mst_instances` holds
ordered records with message-relative ranges, raw identifiers, flags,
costs, priorities and remaining hops. A zero count omits the array.
The reader describes advertisements only. It does not run bridge elections,
apply version fallback rules or establish the forwarding topology.
