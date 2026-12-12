# Industrial message fields

For UDP FINS on ports other than 9600, the detector requires a recognized
memory command (0101–0105) in addition to the routing header. This prevents
a generic response envelope from claiming unrelated QUIC bytes. Direct
decoding and the standard port retain unknown command observations.

The `ics-full` profile in `pcap-product` includes these decoders when built
with `industrial-full`. In a `protocol.message` event, read `data.fields`
together with `data.field_ranges`, `data.support` and `data.issues`. Fields
for FINS, ADS, MELSEC and HART use `product-framing/2`. Synchrophasors
use [product-framing/3](SERVICE_FIELDS.md) for their per-device array.
Top-level numbers are decimal strings. Nested device records use numeric
counts and Boolean flags. The command IDs below use hexadecimal except
for HART and ADS.

A range starts at zero in the reconstructed message and excludes its end.
Intersect it with `evidence.spans` to find the source packets. A field ending
in `_sha256` covers exactly the indicated bytes. Empty data has no digest
field. Repeated items keep their wire order in a digest over the group.
The decoder checks their structural bounds without choosing one as
representative. Digests can identify repeated data and offer no secrecy
for low-entropy values.

`implemented-partial` means this message has a supported body or status
layout. A header alone, an unsupported form or a response requiring a
request can remain `metadata-only`. An explicit issue records a missing
FINS client-node body, FINS memory request body or MELSEC batch body when
only the corresponding command header is present. This retains the framing
fixtures in the research catalog. Once an outer TCP frame is complete,
FINS, ADS, HART and MELSEC reject inconsistent body extents. Synchrophasor
configuration errors retain the CRC-checked header and identify the issue. A later
message cannot supply the missing bytes.

## Omron FINS

Both transports recover source and destination network, node and unit,
gateway count, service ID, request/response flags and the response end code.
For UDP, `command` is the FINS operation. For TCP, `command` is the wrapper
command and `fins_command` is the operation inside FRAME SEND. The TCP
decoder distinguishes node address exchange, frame send, error notification
and connection confirmation. The FINS frame limit is 2,012 bytes.

| Operation | Observations and checks |
| --- | --- |
| 0101 read | Area, word and bit address, element count and width. A normal response omits the area, so its data stays opaque. |
| 0102 write | Same address fields. The data length must match the count times the element width. Bit values are zero or one. |
| 0103 fill | A single two-byte fill pattern and a word count. |
| 0104 multiple read | Up to 167 items, with each response width derived from its own area code. A single item exposes its area and either the requested address or a value digest. |
| 0105 transfer | Source and target word areas and addresses with a shared count. |

The selected bit area codes are 02, 0A, 20–33 and E0–E8. Word codes are
50–68, 82, 89, 98, A0–B3 and BC. Other areas remain opaque. The decoder
checks bit positions and permits zero items. It does not check installed
banks, controller model, address availability or access rights. A nonzero
end code never supplies successful read or write data.

Sources include [Omron W421, sections 7-2 through 7-4](https://files.omron.eu/downloads/latest/manual/en/w421_cj1w-etn21_cs1w-etn21_ethernet_units_-_construction_of_applications_operation_manual_en.pdf?v=1)
and [Omron W342, sections 5-2 and 5-3-2 through 5-3-6](https://files.omron.eu/downloads/latest/manual/en/w342_cs_cj_cp_nsj_communications_commands_reference_manual_en.pdf?v=1).

## Beckhoff AMS/TCP and ADS

The six-part source and target Net IDs are logical addresses. Both ports,
the invoke ID and the AMS `error_code` are separate from the ADS `result`.
Only TCP state flags 4 and 5 select ADS request and response layouts.
An AMS error suppresses ADS interpretation. A nonzero ADS result leaves
any additional bytes opaque.

| Command | Observations and checks |
| --- | --- |
| 1, 4 and 5 | Device version, digest of the 16-byte name, ADS state and device state, control data extent and digest. |
| 2, 3 and 9 | Index group and offset, distinct read and write lengths, returned length and data digests. |
| 6 and 7 | Notification parameters or handle. The 16 reserved subscription bytes must be zero. Timing fields retain the wire integers. |
| 8 | Nested stamp and sample extents, including the notification stream length measured after the length field. A single stamp exposes raw FILETIME ticks and sample count. A single sample in that stamp also exposes its handle, size and data digest. |

The selected stream-length convention is a decoder constraint. The public
description says only that the length is in bytes. No symbol lookup,
subscription tracking, time conversion or device execution is inferred.
See [Beckhoff AMS Header and linked command tables](https://infosys.beckhoff.com/content/1033/tc3_ads_intro/115847307.html)
and [ADS Device Notification](https://infosys.beckhoff.com/content/1033/tc3_ads_intro/115883019.html).

## Mitsubishi MELSEC binary 3E

The routing fields distinguish `station_number` at byte 3 and
`multidrop_station` at byte 6. The original `station` field retains its byte
6 meaning. Batch read 0401 and write 1401 support subcommands 0000–0003.
The device number and code use either 3+1 or 4+2 bytes. Batch counts are
1–960 words or 1–7,168 bits. Packed bit writes place the first point in the
high nibble. The final low nibble is zero for an odd count.

Random read 0403 and write 1402 check word and double-word point counts,
entry widths and exact data extents. Random bit writes use individual
set/reset values. A single entry exposes its device number and code.
Normal responses omit the command and retain opaque data. Error responses
carry the responding station and echoed command pair. ASCII, 4E, extension
subcommands and controller-specific device maps are outside this subset.
See the [SLMP Reference Manual, chapters 4 and 5.2](https://dl.mitsubishielectric.com/dl/fa/document/manual/plc/sh080956eng/sh080956engn.pdf).

## HART-IP v1 over TCP

The decoder accepts request, response, publish and negative acknowledgement
(type 15) headers. It checks session initiation, close and keep-alive body
lengths. Session initiation exposes the primary master type and inactivity
timeout in milliseconds. NAK and nonzero outer status payloads remain opaque.

For a single ordinary short or long token-passing PDU, the decoder checks
direction, byte count and XOR, and retains addressing, command and response
status. Under the revision 7.1 command rules, only command 0 can reply to
a short address. Other short-address replies keep their status and an
opaque body with the issue `hart_short_response_command_unsupported`.
Command 31 exposes the extended command number when the body is available.
Data for unsupported commands, responses with a nonzero code and
unsupported token formats remain opaque.
The successful command subset covers revision 7 identity (0), primary
variable (1), current and percentage (2), and current with one through four
dynamic variables (3). Unit codes and 32-bit floating-point bit patterns
remain wire observations. No calibration or engineering conversion is applied.

The [FieldComm application analysis, sections 2.3 and 2.4](https://www.fieldcommgroup.org/sites/default/files/imce_files/technology/documents/HART_IP_%20Application_Communication_Analysis_r1.0.pdf)
has ambiguous prose about the inner count. The decoder excludes the check
byte, consistent with [FieldComm client examples](https://github.com/FieldCommGroup/WindowsHartIpClient)
and the [Siemens telegram description](https://docs.tia.siemens.cloud/r/simatic_et_200sp_manual_collection_zhcn_20/device-specific-information/i/o-modules/et-200sp-ha-ex-module/ex-aq-2xi-hart/hart-function/application/hart-protocol?contentId=~8KIBRAQ27_on7z8QawE6Q).
Other references include [TI's HART guide](https://www.ti.com/lit/an/slaaeh0/slaaeh0.pdf)
and a [public copy of the Universal Command Specification, revision 7.1, sections 6.1–6.4](https://studylib.net/doc/27835810/hcf-spec-127-7.1).

## IEEE C37.118 synchrophasor frames

The `c37118` product reader accepts framed TCP and UDP input. A
[common header](https://www.kth.se/social/files/54731346f276547b7696a428/Wide%2BArea%2BMonitoring%2C%2BControl%2Band%2BProtection.pdf)
observation requires the declared extent, a supported sync pattern and
the frame CRC. The reader retains the stream ID, frame type and version,
timestamp word and check word. For versions 1 and 2, it distinguishes
data, header, configuration and command frames. Unknown layouts keep
their envelope with an issue. Header text and opaque extensions are
represented by digests.

When a CFG-1 or CFG-2 frame is larger than the detection budget, the
probe checks the time base, device count, available device headers and
declared extent. Selection is provisional. The full reader checks the CRC
before it emits any configuration, including when TCP splits the frame.

For CFG-1 and CFG-2 the reader checks all device blocks against the
declared end before publishing the configuration. The `phasor_units`
array records station-name digests, device IDs, format flags, channel
counts, nominal frequency and configuration change counts. Each group of
16 digital channel labels shares one digital unit word. Each device has
ranges relative to byte zero of the frame. Resolve them using the message
evidence. The event also carries the time base and signed data rate.
An invalid extent or more than 64 devices leaves an envelope and an
issue. The reader does not partially apply a configuration.

The fraction count is in ticks. The time base is required to interpret
the interval. The decoder preserves leap-second flags and time quality.
It keeps data frames opaque because correct sample widths and scaling
depend on a matching configuration. CFG-3 content, cross-frame device
state and measurement accuracy are outside this profile. See the
[Wireshark protocol notes](https://wiki.wireshark.org/ieee-c37.118)
for reference reader scope.

## Verification scope

The [product tests](../../crates/product/tests/it/industrial_fields.rs)
use small synthetic messages and in-memory captures. They check malformed
neighbors, status separation, truncation and original packet coordinates
through the product profile. TCP fields can cross packet boundaries and
another message can follow in the same packet. The tests also check TLV
output when enabled. No device, live acquisition, interoperability or
formal conformance trial is implied. No request pairing or device effect
is established.
