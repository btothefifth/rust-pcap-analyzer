# BACnet/IP application fields

For a UDP capture, use the `ics-core` or `ics-full` product profile with the
`industrial` feature. The product event carries `data.fields` and
`data.field_ranges`. The depth command adds `data.depth_observation`.
Both call the same service grammar. An observation describes one captured
APDU. Invoke IDs alone do not establish a request/response match.

## Reading an observation

Start with `apdu_name`, `service_name`, `service_choice` and, where encoded,
`invoke_id`. The unconfirmed and confirmed service-number spaces differ.
For example, a ReadProperty ComplexACK naming Analog Input 1, property 85,
with application bytes `44 42 39 99 9a` yields these fields.

| Product field | Observed value |
| --- | --- |
| `object_type_name`, `object_instance` | `analog-input`, `1` |
| `property_name`, `property_identifier` | `present-value`, `85` |
| `property_value.type`, `property_value.value` | `real`, `46.4` |
| `property_value.bits` | `4239999a` |

The example uses the APDU in section 5.2 of the committee-hosted
[Understanding BACnet Encoding](https://bacnet.org/wp-content/uploads/sites/4/2022/08/Encoding.pdf#page=13).
The application tag identifies a REAL. Its engineering unit, configured
datatype, timeliness and physical meaning remain unknown.

All ranges are half-open and relative to the first BVLC octet. Map them
through the enclosing evidence spans before addressing a packet. In the
one-packet Ethernet/IPv4 regression the UDP payload starts at packet byte
42, so the value's `[17,22)` identifies packet bytes `[59,64)`. The range
includes the application tag. Numeric object and property ranges point to
the actual value octets. Both object components refer to the same four
octets, with a 10-bit type and a 22-bit instance.

## Service coverage

| APDU | Fields and checks |
| --- | --- |
| Who-Is | Both instance limits in order or neither. The 22-bit special value can appear in a [discovery range](https://bacnet.org/wp-content/uploads/sites/4/2022/08/Add-135-2016bz.pdf#page=7). |
| I-Am | Device object, instance, nonzero maximum APDU, segmentation code and 16-bit vendor ID. The [reserved instance](https://bacnet.org/wp-content/uploads/sites/4/2022/08/IC-135-2010-12.pdf) cannot identify a configured device. |
| ReadProperty request and ComplexACK | Object, property and optional array index, including zero. The ACK requires a constructed value. |
| WriteProperty request and SimpleACK | The request includes a value and optional priority 1–16. The ACK supplies no property or value. |
| ReadPropertyMultiple request and ComplexACK | `read_access_specifications` and `read_access_results` retain ordered object groups, repeated properties and per-property ranges. Each result has a value or an access error. The parser accepts the [empty OPTIONAL result list](https://bacnet.org/wp-content/uploads/sites/4/2022/08/Add-135-2016bl.pdf#page=5). |
| Error for those three confirmed services | Two application enumerations, `error_class` and `error_code`, with selected labels. |
| Reject, Abort and SegmentACK | Reason or sequence/window, including server and negative-ACK bits where present. No service choice is inferred. |

Confirmed requests expose `segmented_response_accepted`, `max_segments_code`
and `max_apdu_code`. Code 5 can indicate [1476 octets or more](https://bacnet.org/wp-content/uploads/sites/4/2022/08/Add-135-2016bj.pdf#page=59).
Unknown object, property and error IDs stay numeric. Property IDs accept
[up to 32 bits](https://bacnet.org/wp-content/uploads/sites/4/2022/08/Add-135-2016bk.pdf#page=4).

Depth keeps its existing single-property names `property_id`, `array_index`
and `priority`, plus discovery names `device_low`, `device_high`,
`device_instance` and `max_apdu`. Its `service_tags` describe supported
service bodies. Unsupported services remain opaque without guessing tag
structure. Segmented requests or ComplexACKs have an incomplete disposition.
The existing scoped segment assembler can expose a candidate tag sequence.
It does not promote that sequence to a service result.

## Values, privacy and limits

A single application value can be NULL, Boolean, unsigned, signed,
enumerated, REAL, DOUBLE or an object identifier. Numeric values use
decimal strings. Floating-point observations also retain exact big-endian
IEEE bits, including NaN payloads and signed zero. A four-bit string on
property 111 decodes as [Status_Flags](https://bacnet.org/wp-content/uploads/sites/4/2022/08/Add-135-2016br.pdf#page=8)
when the padding is zero. These are reported flags.

Text, octet strings, other bit strings, dates, times, private context data
and unrecognized encodings keep lengths and SHA-256 digests. Compound or
empty value containers remain opaque sequences. Single-property observations
also retain the ordered tag trace and digest of the complete inner encoding.
The generic depth tag view omits raw context and string bytes, including in
assembled tag trees. Hashes can reveal equality and low-entropy data may be
guessable. The original capture can still contain sensitive information.

The BVLC length bounds one unit. The default registry probe needs the
complete unit in its first 4,096 bytes to select BACnet/IP for a datagram.
The default limits allow 1,024 tags including delimiters and 32 parser
levels including the root. The single-property trace
allows 255 interior tags plus the outer close and 16 open levels including
the value wrapper. A multiple read admits at most 64 object groups and 256
properties across those groups. The product decoder reports a fixed bound
as a framing error. A failed probe cannot select that datagram. The depth
API reports exhausted tag and list budgets as `limit_exceeded` and also
applies the caller's input, work, spans, fields and output limits.
Structural errors include unexpected tag order, wrong scalar width,
mismatched delimiters, reserved header bits and trailing fixed-PDU bytes.

Run `cargo test --locked --offline -p pcap-evidence-product --test it bacnet`
for the offline regression vectors. They include a synthetic PCAP through
both CLIs. The public examples and these checks do not qualify a BACnet
implementation, verify the object catalog or demonstrate device effects.
[MS/TP](SERIAL_FIELDS.md) uses the same service reader behind a separate
frame decoder. BACnet/SC, IPv6 BVLC and service-level segment reconstruction are
outside this application subset.
