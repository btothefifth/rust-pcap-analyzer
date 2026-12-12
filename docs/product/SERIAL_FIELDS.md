# BACnet MS/TP, IEEE 802.15.4 and SocketCAN fields

Start with the [capture link type](https://www.iana.org/assignments/pcap).
These readers take complete recorded frames. They never open a serial
device or radio. Use `pcap-product analyze` or `pcap-depth analyze` with
the default build. Each supplementary `network.observed` event covers
the complete link unit from offset zero. MS/TP and IEEE 802.15.4 use
`product-framing/3`. SocketCAN uses `product-framing/2`.

| Link type | Reader | Trailer |
| --- | --- | --- |
| 165 | `bacnet_mstp` | One header CRC and, for nonempty data, a two-octet data CRC |
| 195 | `ieee802154` | Two-octet frame check sequence (FCS) |
| 227 | `socketcan` | No recorded trailer |
| 230 | `ieee802154` | None |

The IP pipeline can independently log an unsupported link on these
packets. The link decoder runs on the captured bytes. A length discrepancy
between the captured and original packet prevents these readers from
treating the prefix as a whole frame. Packet evidence remains available.

## BACnet MS/TP

The reader checks the preamble, legacy frame type (0–7), source, declared
length up to 501 octets, header CRC and data CRC. It accepts one optional
`ff` pad octet. The numeric `data_crc` decodes the two CRC bytes low
octet first. TShark prints the two bytes in wire order.

Only nonempty Data Expecting Reply and Data Not Expecting Reply frames
enter the shared BACnet network reader. The NPDU identifies routing
addresses by length and digest, distinguishes network messages from APDUs
and can expose a disagreement in reply expectation. The
[property service subset](BACNET_FIELDS.md) is shared with BACnet/IP.
Offsets include the MS/TP preamble and exclude the trailer from application
values. Test payloads and unsupported network messages remain opaque.
Extended frame formats and cross-frame service reconstruction are outside
this reader. See ANSI/ASHRAE 135-2020 clauses 9.3 and 9.6 and the
[ASHRAE MS/TP addenda](https://bacnet.org/wp-content/uploads/sites/4/2022/08/Add-135-2012-an-at-au-av-aw-ax-az-Final.pdf#page=7).

## IEEE 802.15.4

The [classic MAC layout](https://docs.silabs.com/connect-stack/4.3.2/using-connect-v3x-with-ieee-802-15-4/03-frame-format)
covers 2003/2006 general frame headers with an explicit sequence octet,
short and extended addresses, and shared or independent PAN identifiers.
The maximum frame size is 127 octets including a two-octet FCS.
The decoder uses the recorded trailer convention. It never guesses from a
checksum match. Product addresses are unsigned little-endian wire values
rendered in decimal. A compressed source PAN has no independent field
range. Unsupported header layouts retain only available control metadata.
Protected payloads stay opaque.

For standalone depth input, `ieee802154` now requests the MAC header
alone. For standalone bytes, pass `--fcs` when the trailer is present.
Callers that used it as an alias for the Zigbee hypothesis should
use `zigbee`. The packet-level depth observation continues to attempt that
hypothesis on eligible MAC data. Its MAC addresses remain hex in wire order.
A short network header can leave a partial report with usable MAC fields.
The Rust `Protocol::Ieee802154.decode` entry point takes bytes without an
FCS. Use `layer::decode` with the capture link type when it is available.

## SocketCAN

The `socketcan` profile reads complete
[LINKTYPE_CAN_SOCKETCAN](https://github.com/the-tcpdump-group/tcpdump-htdocs/blob/master/linktypes/LINKTYPE_CAN_SOCKETCAN.html#L47-L170)
records (link type [227](https://www.iana.org/assignments/pcap)). The
`product-framing/2` observation covers the entire record, including padding.
Field ranges are relative to its first byte. A captured prefix cannot
establish a complete frame.

The shared eight-byte header starts with a big-endian identifier and flag
word. Classical CAN records span 8–16 bytes. The `can_id` uses 11 or 29
bits according to `extended`. A remote request has a `requested_length`
instead of a data length. For a length of eight, the optional `len8_dlc`
can carry a code from 9 to 15. An error record requires eight data bytes.
It reports an error class mask as metadata and leaves the details opaque.

CAN FD records span 8–72 bytes. The reader recognizes the FDF flag or
a complete 72-byte record, including older files with FDF clear. It
reports the recorded `fdf`, `bit_rate_switch` and `error_state_indicator`
bits. `data_length` counts bytes, up to 64. Both formats allow omitted
trailing padding. Invalid flag combinations and short data are rejected.

The CAN XL marker takes precedence over the size test. Only its flags
are reported after checking the record extent. Data, padding and higher
layers stay opaque. The capture header cannot establish bus activity,
sender identity or device state.

## Reproduce

Use the [reference comparison](SERVICE_FIELDS.md#compare-decoded-fields)
and the small files in `crates/product/tests/fixtures`. The MS/TP sample
includes Who-Is, ReadProperty and a complex acknowledgment with a REAL
value. The two radio captures hold the same MAC data and acknowledgment
with different trailer conventions. These observations describe the wire
and cannot establish endpoint state.
