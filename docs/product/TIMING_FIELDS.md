# Precision timing and control observations

## PTP

Use `pcap-product analyze` with the standard feature. The reader recognizes
timing messages with zero SDO identifier in PTP v2.0 and v2.1. The first
three records of [the fixture](../../crates/product/tests/fixtures/ptp_timing.pcap)
show a UDP Sync, an Ethernet Sync and a UDP Announce. For the first
two, the seconds field spans bytes 34–39 of the PTP message. The
six-byte value is 4,294,967,298. The capture timestamp remains a separate
observation.

| Observation | Where it comes from |
| --- | --- |
| Sync, Delay_Req, Pdelay_Req, Pdelay_Resp | UDP destination port 319 or EtherType 0x88f7 |
| Follow_Up, Delay_Resp, Pdelay_Resp_Follow_Up, Announce | UDP destination port 320 or EtherType 0x88f7 |
| Timestamp | `timestamp_kind` identifies the field on the wire. Nanoseconds must be below 1,000,000,000. A zero field may be a placeholder. |
| Correction | Signed integer in units of 2⁻¹⁶ ns. The all-ones positive maximum gives `correction_status=unrepresentable` in place of a measured value. |
| Announce | The sender's port identity and advertised grandmaster identity stay separate. Clock quality, priority, UTC offset, steps removed and time source are reported as seen. |
| Suffix | Up to 64 even-length TLVs. Each records type, length, message-relative offsets and a digest over the value. Values stay opaque. |

Lengths and ranges start at the first message byte. Ethernet padding and the
optional two-byte [UDP/IPv6 checksum correction](https://www.rfc-editor.org/rfc/rfc7820#section-1)
are outside `messageLength`. The reader accepts an exact datagram or that
two-byte extension over IPv6. For direct Rust callers, `decode_datagram`
requires exact length and `decode_udp(bytes, true)` allows the IPv6 extension.

A port alone never establishes identity. This subset excludes nonzero
profiles, management, signaling, clock selection and measurement of offset,
delay or accuracy. No request and reply are inferred to be a synchronized
exchange. See [IEEE 1588](https://standards.ieee.org/ieee/1588/6825/),
clause 13, and the [LinuxPTP wire layouts](https://github.com/richardcochran/linuxptp/blob/master/msg.h).

## Terminal dimensions and control echoes

The extensions feature includes two TCP observations. Use `--profile it-full`
or `--profile ics-full` for these and the other optional command readers.

- A complete [Telnet NAWS](https://www.rfc-editor.org/rfc/rfc1073#section-2)
  subnegotiation carries a width and height. Zero means unspecified. Field
  ranges include the doubled IAC octets that encode a literal 255. A complete
  envelope with a wrong dimension count retains the command and a length
  issue. It cannot supply a partial size.
- [PPTP Echo](https://www.rfc-editor.org/rfc/rfc2637#section-2.5) requests
  and replies report a 32-bit identifier. Reply result and error codes are
  checked together with the reserved field. An inconsistent reply retains
  the wire values and an issue. The comparison exercises individual control
  messages. It does not establish connection setup or peer behavior.

These readers omit terminal contents. Each message's support and issues
describe its own interpretation. See the
[offline field checks](SERVICE_FIELDS.md#compare-decoded-fields).
