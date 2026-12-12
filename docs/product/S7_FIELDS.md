# S7comm read and write observations

The `s7` decoder observes classic protocol ID 0x32 inside TPKT and ordinary
class-zero COTP data. A matching header, a PDU reference or a successful
wire status cannot establish the peer's identity, a request/response
pair, a PLC memory map or a device effect.

## Which fields to use

Product `protocol.message` events carry `product-framing/3`. The S7 header
fields include `rosctr`, `pdu_reference`, `parameter_length` and `data_length`.
The acknowledgement forms also carry `error_class` and `error_code`. A
nonzero header error leaves the body opaque. The decoder interprets
`function` only for a Job (1) or error-free Ack_Data (3) with parameters.

| Function | Job | Ack_Data |
| --- | --- | --- |
| 240, setup communication | Maximum outstanding jobs in each direction and `requested_pdu_length` | Corresponding reply fields and `negotiated_pdu_length` |
| 4, Read Var | S7ANY address per item | Return code and data descriptor per item |
| 5, Write Var | S7ANY address and data descriptor per item | One return code per item |

For functions 4 and 5, `data.fields.s7_items` has `item_count` elements in
wire order. Its zero-based `ordinal` relates the two sections of a Write
Var Job. The response carries no address. The decoder never borrows one
from nearby traffic.

* `address` records the variable specification's `transport_size`,
  `elements`, `element_bits`, `db_number`, `area` and `bit_address`.
  The last three address octets also give `byte_address` and `bit_offset`.
  `address_start` and `address_end` locate those three octets.
* `data` distinguishes a read reply's `return_code` from the reserved
  first octet in a write request. Its `transport_size` belongs to the
  data descriptor and uses a different code table from the address.
  `declared_length` and `length_unit` retain the wire count. Codes 3–5
  count bits rounded up to whole octets for storage. Codes 6, 7 and 9
  count bytes. A failed read item can carry code 0 and zero length
  (`none`). `value_bytes` and `value_sha256` describe the exact octets in
  `value_start..value_end`, including the empty value. No alignment octet
  contributes to the digest. A digest can reveal repeated values and is
  unsuitable for hiding low-entropy data.
* `result` locates a write reply's single `return_code`. Value 255 is
  the wire success indicator. Other values are retained numerically.

A product `start..end` range begins at byte zero of the TPKT and excludes
its end. Intersect it with `evidence.spans` to recover packet coordinates.
A data descriptor's range ends before any `alignment_byte`, which has its
own `alignment_offset`. Top-level numeric fields, offsets, sizes expressed
as indexes, ordinals and the existing `bit_address` are decimal strings.
Other narrow integers inside an item are JSON numbers.

The opt-in depth path uses the same grammar. It exposes individual
`item[i].address`, `item[i].data` and `item[i].return_code` fields. Its
offsets begin at the S7 protocol ID in the inner evidence, including
after COTP reassembly. Its data field covers any alignment octet and
retains the existing raw hex value. The product item omits raw data.

## Bounds and unsupported forms

Both parsers check parameter and data sections independently inside the
complete PDU. A variable list has 1–255 items and the depth element budget
can lower this ceiling. Each S7ANY specification has a ten-byte body.
The covered elementary types are BOOL through REAL (1–8) with nonzero
element counts, areas 0x81–0x87 and a sixteen-bit byte address plus a
three-bit offset. Write data must agree with the bit length implied by
the element count and width. Odd-sized data needs one pad byte between
items. A nonzero pad yields an ambiguity note. Missing bytes and extra
bytes within a recognized service fail its bounds checks.

Other syntaxes, areas, extended addresses, transport sizes and services
remain opaque with an issue. No partial item array is exported if an
unsupported item follows a supported one. ACK, Userdata, symbolic access,
timers, counters, S7comm Plus, engineering conversions and model-specific
access rules fall outside this service subset.

## Segmentation and evidence

TCP packet splits do not change a TPKT's byte offsets. The product stream
keeps one per-direction marker after a non-final ordinary data TPDU. Each
non-final TPDU receives `cotp_tsdu_continues`. The known final continuation
gets a `protocol.issue` with `cotp_segmented_tsdu_end_opaque` and its own
evidence, even when its bytes resemble an independent valid S7 PDU. The
following TSDU starts fresh. Expedited data stays independent. A transport
gap or connection boundary clears the marker. No decoder can identify a
missing earlier segment from the final TPDU alone. The direct, stateless
frame API assumes a complete TSDU on an ordinary final TPDU.

For a complete service observation across COTP segments, use the
continuation parser on ordered, gap-free history. It joins ordinary data
payloads, preserves their source spans and applies the configured input,
span, retained-byte, element, work and output limits. A rejected assembly
requires a cut. Empty non-final data is tolerated as an unfinished TSDU,
even though the transport procedure calls for nonempty data there.

## Evidence and scope

The transport references are [RFC 1006 section 6](https://datatracker.ietf.org/doc/html/rfc1006#section-6)
and [RFC 905 sections 6.3 and 13.7](https://datatracker.ietf.org/doc/html/rfc905).
The address subset follows the [Siemens S7-1200 system manual, tables 5-39 through 5-41](https://cache.industry.siemens.com/dl/files/221/107623221/att_69705/v1/s71200_system_manual_en-US_en-US.pdf#page=127).
The [Apache PLC4X S7 wire description](https://github.com/apache/plc4x/blob/develop/protocols/s7/src/main/resources/protocols/s7/s7.mspec)
is an independent public reference for the service shape, length units and
alignment. The [offline tests](../../crates/product/tests/it/s7_fields.rs)
use synthetic messages and small in-memory captures. These checks do not
establish normative qualification or interoperability with a specific PLC.
