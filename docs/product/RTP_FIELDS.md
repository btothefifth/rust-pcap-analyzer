# RTP header and compound RTCP fields

The `rtp` UDP plugin runs in `it-full` and `ics-full` with the `extensions`
feature. In [product-framing/3](../schemas/product-framing.v3.schema.json),
read `fields.packet_kind` to distinguish `rtp` and `rtcp`. The public decoder
and the plugin use the same datagram parser. Both kinds report
`implemented-partial`. Every range is zero-based and end-exclusive,
relative to the UDP payload. The packet inspector can map the top-level
ranges to original capture records through the event evidence spans.

## Candidate selection

The probe checks version 2 and the RTP header extent, including all declared
CSRCs and the extension block. For a complete datagram, the probe and decoder
both check the final padding count. When the probe sees only a prefix, it
leaves padding to the decoder. The prefix may end in the middle of payload. With no negotiated payload profile, the parser reserves
second octets 192 through 223 for control, following the multiplexing range
in [RFC 5761 §4](https://www.rfc-editor.org/rfc/rfc5761.html#section-4).
This excludes marked data packets with payload types 64 through 95.

For control, the probe requires an unpadded sender or receiver report and
a complete SDES packet containing a nonempty CNAME item for that reporter.
Both must fit the probe prefix, 4,096 bytes by default. The full datagram
must consist entirely of supported, correctly bounded packets. A candidate
can still be unrelated traffic. No port, source identity or report is
authenticated. An invalid control datagram cannot fall back to media.

## RTP data

The fixed fields in [RFC 3550 §5](https://www.rfc-editor.org/rfc/rfc3550.html#section-5)
include version, padding and extension bits, CSRC count, marker, payload
type, sequence, RTP timestamp and SSRC. Header length includes contributing
sources and the entire extension. The ordered `rtp_csrcs` list gives each
four-byte `source_id` with its extent. The existing `payload_length` range
covers only the media bytes. It can be empty. When present,
`padding_length` points to the final count byte.

For [RFC 8285 §4](https://www.rfc-editor.org/rfc/rfc8285.html#section-4),
`rtp_extension_elements` gives the ID, length, start, value start and end
of each one-byte (0xBEDE) or two-byte (0x1000 through 0x100F) element.
In the one-byte form, a reserved ID 15 or ID 0 with a nonzero length
nibble ends extension parsing and leaves earlier elements visible. Both
produce an issue. Other profiles
retain the profile ID and word count and remain opaque. The decoder
withholds element values and media bytes. Codec mappings, SRTP
verification and sequence tracking are outside this profile.

## RTCP reports

[Compound packets](https://www.rfc-editor.org/rfc/rfc3550.html#section-6.1)
produce one event. `ssrc` is the first reporter. `rtcp_packet_count` and
`rtcp_report_block_count` count packets and reception reports separately.
`rtcp_packets` preserves wire order. Each entry carries its type, kind,
extent, wire length, unpadded body end and padding count. Padding is
permitted only on the last packet, in whole words.

- Sender reports (`sr`) carry a reporter SSRC at bytes 4–7 relative to the
  packet start. Five consecutive 32-bit fields beginning at byte 8 give NTP
  seconds, NTP fraction, RTP timestamp, sender packet count and octet count.
- Receiver reports (`rr`) carry the reporter SSRC without the sender fields.
  Both report kinds carry `report_blocks` with individual start and end
  offsets. The first block starts at packet offset 28 for SR or 8 for RR.
- Source descriptions (`sdes`) expose chunk boundaries, source IDs, item
  counts and the presence of a nonempty CNAME. The decoder withholds text.
- Goodbye (`bye`) exposes source IDs and any reason length. Application
  packets (`app`) expose the subtype, source ID and data length. The
  decoder withholds reason text, application names and application data.

[Reception reports](https://www.rfc-editor.org/rfc/rfc3550.html#section-6.4.1)
describe what the reporter stated. Duplicate reception can make cumulative
loss negative. The decoder preserves raw timestamp units and does not
derive network loss, round-trip time or clock synchronization.

| Bytes within each report block | Field | Unit |
| --- | --- | --- |
| 0–3 | `source_ssrc` | Reported source |
| 4 | `fraction_lost` | 1/256 |
| 5–7 | `cumulative_packets_lost` | Signed 24-bit count, decimal string |
| 8–11 | `extended_highest_sequence` | Sequence with cycle count |
| 12–15 | `interarrival_jitter` | RTP timestamp ticks |
| 16–19 | `last_sr` | Middle 32 bits of the NTP timestamp |
| 20–23 | `delay_since_last_sr` | 1/65,536 second |

The frame cap is 65,536 bytes. Per datagram, limits are 15 CSRCs, 64
extension elements, 32 RTCP packets, 128 report blocks and 256 combined
SDES chunks, SDES items and BYE sources. Overflow rejects the unit.
Reduced-size control, report extensions, feedback, extended reports,
encrypted control and cross-datagram correlation are outside this subset.
