# Passive DNS observations

The stream registry and all four product profiles use the same
[wire decoder](../../crates/protocols/src/dns/mod.rs). A UDP datagram carries
one message. A contiguous TCP run can carry several messages, each preceded
by its two-octet length. A message can cross packet boundaries. A gap or
window cut ends the run. See [RFC 7766 §§7–8](https://www.rfc-editor.org/rfc/rfc7766.html#section-7)
and the [stream event contract](CONTRACT.md).

## Reading a report

Select `protocol.message` events with `protocol` equal to `dns`. The
`data` object preserves the four-bit header `rcode`. Use `full_rcode`
for the twelve-bit result including the high octet from OPT. The raw
`flags`, opcode, response, truncation, authoritative answer, recursion
desired and available, authentic data and checking disabled fields describe
captured bits. The AD and CD bits do not establish validity.
`dnssec_validation` stays `not_performed`.
See [RFC 1035 §4.1](https://www.rfc-editor.org/rfc/rfc1035.html#section-4.1)
and [RFC 4035 §3](https://www.rfc-editor.org/rfc/rfc4035.html#section-3).

`qdcount`, `ancount`, `nscount` and `arcount` are the four wire counts.
`questions` and `records` follow their original order. A record includes
its section, owner name, numeric type and class, raw TTL, RDLENGTH and
`value`. The decoder requires exact lengths for the supported formats.

| Type | Reported value and wire rules |
| --- | --- |
| A, AAAA | Four or sixteen address octets for Internet class. Other classes stay opaque. See [RFC 1035 §3.4.1](https://www.rfc-editor.org/rfc/rfc1035.html#section-3.4.1) and [RFC 3596 §2](https://www.rfc-editor.org/rfc/rfc3596.html#section-2). |
| NS, CNAME, PTR, MX | One target name, preceded by a preference for MX. |
| SOA | Primary name, responsible mailbox name and five unsigned wire words for the serial, refresh, retry, expire and minimum. |
| TXT | One or more independent length-prefixed strings. Each has `text` for printable UTF-8 or `hex` otherwise. Empty strings are retained. TXT and names can contain sensitive information even with packet payload export off. See [RFC 1035 §3.3](https://www.rfc-editor.org/rfc/rfc1035.html#section-3.3). |
| SRV | Priority, weight, port and target. This subset checks [RFC 2782](https://www.rfc-editor.org/rfc/rfc2782.html) sender format and rejects a compressed target. Legacy senders described by [RFC 3597 §4](https://www.rfc-editor.org/rfc/rfc3597.html#section-4) can therefore fall outside the subset. |
| OPT | At most one additional record with a literal root owner. CLASS carries advertised UDP size. TTL contains extended RCODE, version and flags including DO. EDNS version zero options have checked codes, lengths, data hashes and ranges. Other versions have `options: null`. See [RFC 6891 §6](https://www.rfc-editor.org/rfc/rfc6891.html#section-6). |
| Other | RDATA length and SHA-256. These existing summaries are also retained on SOA, TXT, SRV and OPT. |

## Mapping a field to captured bytes

All ranges are half-open, relative to the first ID octet. The message
evidence and TCP `stream_range` exclude the TCP length prefix. The header
occupies `header_range`. A question or record occupies `wire_range`, and
a record's `rdata_range` covers exactly the on-wire RDATA. TXT string and
EDNS option ranges include their length or option headers.

For a compressed name, the first `name_ranges` entry covers the field at
its original position. Each later entry covers the suffix referenced by
the preceding pointer. MX, SOA and SRV use the corresponding field name
in `exchange_ranges`, `mname_ranges`, `rname_ranges` or `target_ranges`.
Intersect **each** range with the event's `evidence.spans`. For an
intersection starting at position `p`, the first selected packet byte is
`span.packet_start + p - span.start`. Continue in expansion order even when
packet frame numbers decrease. The [product test](../../crates/product/tests/it/dns_fields.rs)
reconstructs a compressed owner across out-of-order segments this way.

The decoder preserves letter case and escapes other octets outside
letters, digits, hyphen and underscore as backslash and three decimal
digits. A root is `.`. Pointers must refer to a previously decoded name
boundary. A label inside an opaque record cannot supply such a witness.
The [standalone name helper](../../crates/protocols/src/dns/name.rs)
lacks the full message's boundary history. It still checks backward
progress and size. See [RFC 1035 §§2.3.4 and 4.1.4](https://www.rfc-editor.org/rfc/rfc1035.html#section-4.1.4).

## Selection, failures and limits

The probe can recognize a complete message without a port hint. A standard
QUERY envelope with a single complete non-root IN question, nonzero QTYPE
and declared records can also select the analyzer when the first record
is malformed or the message extends beyond the probe budget. A structural
match alone establishes no DNS identity. An unrecognized prefix can remain
unselected, including an invalid first TCP length.

A malformed body at a known frame boundary gives a `protocol.issue`
scoped to that body. Following framed bodies remain eligible for decoding.
A short TCP length stops framing at the remaining tail. A cut through a
pending frame reports the retained bytes. Configured run limits still
abort analysis. A message's own fixed limits are 65,535 bytes, 512
questions and records combined, 63 octets per label, 255 expanded octets
per name including the root, 128 traversal steps per name, 4,096 pointer
follows per message and 1,024 TXT strings and EDNS options combined.
The [stream tests](../../crates/stream/tests/it/dns_fields.rs) check the
wire values, boundaries, errors and all TCP splits of a 169-byte example.

Only complete opcode-zero messages with one question supply a pairing
key. It combines ID, [ASCII-folded name](https://www.rfc-editor.org/rfc/rfc4343.html#section-3),
type and class under the stream's session and ambiguity rules. A TC
message or a [multi-question QUERY](https://www.rfc-editor.org/rfc/rfc9619.html#section-4)
is incomplete. The latter sets `invalid_question_count`. The stream's
2,048-byte key bound still applies. The reader does not infer cache
contents, resolver behavior, DNSSEC trust, mDNS semantics, update
outcomes or cross-window transfers. Empty ANY/NONE records in UPDATE
remain opaque per [RFC 2136 §§2.4–2.5](https://www.rfc-editor.org/rfc/rfc2136.html#section-2.4).
