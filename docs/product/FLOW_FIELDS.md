# NetFlow v9 and IPFIX observations

The standard product profiles read a single UDP datagram as `netflow9`
or `ipfix`. The [reader](../../crates/protocols/src/it/netflow.rs) uses
only bytes from that message. The source ID in NetFlow v9 and observation
domain ID in IPFIX describe the observed exporter context. No template,
record or sequence state survives a datagram. These observations establish
neither exporter identity nor completeness of exported traffic.

The UDP probe uses the version, fixed export header and first Set header.
It needs up to 24 octets for v9 or 20 for IPFIX regardless of record size.
A header-only IPFIX message can declare length 16 under
[RFC 7011 §2](https://www.rfc-editor.org/rfc/rfc7011.html#section-2).
The probe reports only a candidate. The full decoder checks declared lengths
and requires each Set to fit the datagram. IPFIX's declared length must
equal the datagram payload length.

## Reading a product message

Within `event.data`, the decoder version is `product-framing/3`. The
`support` member is `implemented-partial` if at least one Data Record
was framed and `metadata-only` otherwise. A record can have hidden fields.
The top-level numeric fields under `fields` are decimal strings. The two
protocols use their own header and sequence conventions.

| Fields | Wire meaning |
| --- | --- |
| `version`, `export_unix_seconds`, `sequence` | Header words. The v9 sequence counts export packets. IPFIX counts preceding Data Records. |
| `source_id`, `system_uptime`, `declared_record_count` | NetFlow v9 source, uptime in milliseconds, and claimed total of template, options template and data records. A mismatch is reported only when all Data Sets can be counted. |
| `observation_domain_id`, `message_length` | IPFIX observation domain and complete message length. |
| `flowset_count`, `template_count`, `options_template_count`, `withdrawal_count` | Set count and separate counts for ordinary definitions, options definitions and withdrawal controls. |
| `decoded_record_count`, `opaque_set_count` | Framed Data Records including options data, and Data Sets whose records could not be resolved. |

`fields.flow_sets` follows wire order. Each item gives a numeric `id`,
`kind`, `start` and `end`. All offsets are half-open and relative to
the beginning of the UDP payload. The Set range includes its four-byte
header and any padding.

- Template Sets contain `templates`. A definition identifies its ID,
  scope count, minimum record size and ordered field specifiers. Each
  specifier gives the ID, role, length, variable-length flag and range.
  Enterprise specifiers include the enterprise number. An IPFIX withdrawal
  reports `withdraw` or `withdraw_all` and `applied: false`.
  [RFC 7011 §8.4](https://www.rfc-editor.org/rfc/rfc7011.html#section-8.4)
  requires UDP collectors to ignore these controls.
- A decoded Data Set gives `template_start`, `template_end` and
  `records`. Each record includes an ordered `fields` array that preserves
  repeated IDs and separates flow, scope and option roles. Each field links
  to `specifier_start`. Its `start` includes the variable-length prefix
  when present. The value occupies `value_start` through `end`, excluding
  the end byte. To locate a value in a packet, intersect this interval with
  each evidence span and add the offset within that span to `packet_start`.
- A Data Set with status `missing_template`, `later_template`,
  `duplicate_template` or `ambiguous_padding` has no `records` member.
  A matching template must precede the data and be the only definition of
  its ID across ordinary and options templates in this message. The reader
  conservatively withholds data even for identical repeated definitions.
  No record width is inferred from a port, packet count or previous message.

## Visible values and limits

The [field allowlist](../../crates/protocols/src/it/netflow/values.rs)
covers selected accounting counters, protocol, port and TCP fields,
prefix lengths, interface indices, sampling parameters, IPFIX observation
domain and timestamps. Names distinguish uptime, Unix seconds and Unix
milliseconds. Numeric values are decimal strings. The reader preserves
reduced-width unsigned integers when permitted. Address values are visible
only within the documentation ranges in
[RFC 5737](https://www.rfc-editor.org/rfc/rfc5737.html),
[RFC 3849](https://www.rfc-editor.org/rfc/rfc3849.html) and
[RFC 9637](https://www.rfc-editor.org/rfc/rfc9637.html).
Other addresses, unknown fields, enterprise values, v9 scope values and
unsupported widths have `value_withheld: true`. The metadata includes no
raw opaque bytes or field hashes. Separate packet export can reveal them.

NetFlow v9 options use byte lengths for the scope and option specifiers.
This subset requires at least one of each. IPFIX options use field counts
and require at least one scope. IPFIX length 65535 selects one- or
three-octet variable framing. Zero-length variable values are supported.
Zero fixed widths are rejected. The reader requires zero padding and allows
up to three bytes after template records and v9 data. Unaligned Sets can
end at the declared boundary. A possible all-zero v9 record that could
also be alignment padding makes the Data Set opaque. IPFIX data padding
must be shorter than the smallest possible record.

Each datagram permits 256 Sets, 512 template records including withdrawals,
512 specifiers per definition, 1,024 total specifiers, 512 Data Records
and 2,048 data fields. An exceeded fixed bound or malformed extent produces
a framing error. The configured analyzer and output budgets remain separate.

See the [bounded tests](../../crates/product/tests/it/flow_fields.rs) for the
[RFC 7011 Appendix A](https://www.rfc-editor.org/rfc/rfc7011.html#appendix-A)
record and enterprise-scope examples, datagram isolation and source spans.
The wire references are [RFC 3954 §§5–8](https://www.rfc-editor.org/rfc/rfc3954.html#section-5),
[RFC 7011 §§3–8](https://www.rfc-editor.org/rfc/rfc7011.html#section-3) and
the [IANA IPFIX registry](https://www.iana.org/assignments/ipfix/ipfix.xhtml).
