# SNMP service fields

The `extensions` build includes the SNMP UDP decoder in the `it-full` and
`ics-full` profiles. It reads one definite-length BER envelope as a candidate
even on an unrelated port. The datagram analyzer emits a separate issue for
trailing bytes. `protocol.message` carries `product-framing/3`. Read
`data.fields` together with `data.support`, `data.issues` and
`data.field_ranges`.

When a complete envelope fits in the detector prefix (4,096 bytes by
default), it must pass the full decoder before selection. A longer
envelope can qualify from its definite length and version followed by a
complete community field and a version-compatible PDU tag, or by the v3
header and the security parameters tag. The reader still checks the
whole datagram before emitting any SNMP fields. A cut before this prefix
can leave a datagram unselected.

## Envelope and roles

The wire `version` is 0 for v1, 1 for v2c and 3 for v3. The community-based
versions export only `community_length` for the community field. A visible
PDU exposes `pdu_tag`, `pdu_type`, `pdu_role` and `confirmed_class`.
The last field says whether the PDU class calls for a response. It does
not establish that one was received.

| PDU | Role | Observations |
| --- | --- | --- |
| Get, GetNext and Set | Request | Signed `request_id`, controls and ordered bindings |
| GetBulk | Request | `request_id`, `non_repeaters` and `max_repetitions`. The latter two never drive allocation. |
| Response | Response | `error_status`, `error_name`, one-based `error_index` or zero and per-binding values or exceptions |
| v1 Trap | Notification | `enterprise_oid`, IPv4 `agent_address`, `generic_trap`, `specific_trap` and `time_ticks` in place of the three standard controls |
| Inform and v2 Trap | Notification | The first two items get `notification_field` when name, position and type match sysUpTime.0 and snmpTrapOID.0. Inform belongs to the confirmed class. |
| Report | Report | Visible standard PDU controls. v2c Report semantics remain unspecified and receive an issue. |

Standard controls include the two error fields even in PDUs where the
receiver ignores them. A nonzero error control outside a Response, an
inconsistent response index, a non-NULL retrieval binding, an exception
outside a Response or a missing notification prefix produces an issue.
The decoder never looks up an index in another message or assigns a
request to a response.

## SNMPv3

The outer header exposes `message_id`, `message_max_size`, `message_flags`,
`auth_flag`, `priv_flag`, `reportable_flag`, `security_model` and
`security_parameters_length`. The message ID and PDU request ID have
different scopes. Flags describe the observed header. Authentication and
security parameters are unverified.

The decoder checks the one-byte flag extent, the privacy/authentication
combination, numeric limits and the scoped-data choice. Nonzero reserved
bits and reportable/class mismatches receive issues. Encrypted data remains
`metadata-only` with `encrypted_pdu_length`, even if its bytes resemble
another valid message. A plaintext scoped PDU has `context_engine_id_length`
and `context_name_length` before the ordinary binding observations. Security
parameters and contexts stay opaque. No keys or security state are used.

## Bindings and provenance

A supported PDU has `implemented-partial` support. Its `snmp_varbinds`
array preserves the observed order, including duplicates, with
`varbind_count` elements. A zero-based `ordinal` identifies each item.
`oid` is a dotted numeric object identifier. `value_tag`, `value_type`
and `value_bytes` describe the BER value, including a zero-length NULL.
An exception is typed as `no_such_object`, `no_such_instance` or
`end_of_mib_view`. Exceptions have no numeric value.

`value` can contain a signed integer, Counter32, Gauge32/Unsigned32,
TimeTicks, Counter64, an IPv4 address or an object identifier. Numeric
values are decimal strings, including the full unsigned 64-bit range.
Gauge32 and Unsigned32 share a tag and stay indistinguishable. The tag
itself is a JSON number. Withholding markers are booleans. Ordinals and
offsets are decimal strings.

Ranges start at zero in the reconstructed message and exclude the end.
Intersect them with `evidence.spans` to locate packet octets. Item
`start..end` covers the full binding. `oid_start..oid_end` and
`value_start..value_end` identify content octets. `value_tag_offset`
locates the identifier before the length. A length field for an octet
string covers its complete BER element so an empty string retains a
source range.

## Privacy and limits

The decoder omits community, security parameter, context, encrypted,
OCTET STRING and Opaque contents, including per-field digests. A binding
uses `value_withheld` for omitted content. Some administrative table
indexes encode security names as OID components. For the SNMP target,
notification, view-based access and community modules under
`1.3.6.1.6.3.{12,13,16,18}`, and the user group under
`1.3.6.1.6.3.15.1.2`, both the binding name and value are withheld with
markers. OID references to these same branches are also withheld.

The original capture and whole-message evidence digest remain sensitive.
Other OIDs, including private enterprise indexes, can encode identifying
information. These field omissions provide no general anonymization.
There is no MIB lookup, peer authentication, decryption, device-state
inference or transaction reconstruction.

The shared BER reader bounds inputs at 65,536 bytes, allows up to four
definite length octets, and caps the tree at 1,024 elements with depth
below 17. High tags and indefinite forms are outside the subset. The
decoder checks integer signs and widths, tag-specific value sizes,
version-specific PDU shapes, and a local ceiling of 256 bindings. Object
identifiers allow up to 128 arcs with 32-bit components. Their first two
components share one base-128 subidentifier, so the maximum encoded size
is 635 bytes. Other callers retain the shared OID reader's 128-byte
default. Unknown binding syntaxes do not receive a service interpretation.

## Public references and evidence

* [RFC 1157](https://datatracker.ietf.org/doc/html/rfc1157) and
  [RFC 1901](https://datatracker.ietf.org/doc/html/rfc1901) define the two
  community envelopes and the distinct v1 Trap.
* [RFC 3411](https://datatracker.ietf.org/doc/html/rfc3411) and
  [RFC 3412 section 6](https://datatracker.ietf.org/doc/html/rfc3412#section-6)
  describe PDU classes and the SNMPv3 envelope.
* [RFC 3416 with verified erratum 2757](https://www.rfc-editor.org/rfc/inline-errata/rfc3416.html)
  gives the corrected signed request ID range and the operation grammar.
  [RFC 3418](https://datatracker.ietf.org/doc/html/rfc3418) defines the
  two standard notification objects.
* [RFC 2578 section 3.5](https://datatracker.ietf.org/doc/html/rfc2578#section-3.5),
  [RFC 3417 section 8](https://datatracker.ietf.org/doc/html/rfc3417#section-8)
  and [ITU-T X.690 section 8.3](https://www.itu.int/rec/T-REC-X.690-201508-S/en)
  cover OID sizes, BER forms and INTEGER representations.
* Administrative indexes are described in
  [RFC 3413](https://datatracker.ietf.org/doc/html/rfc3413),
  [RFC 3414](https://datatracker.ietf.org/doc/html/rfc3414),
  [RFC 3415](https://datatracker.ietf.org/doc/html/rfc3415)
  and [RFC 3584](https://datatracker.ietf.org/doc/html/rfc3584).

The [offline product tests](../../crates/product/tests/it/snmp_fields.rs)
use literal synthetic messages and bounded in-memory UDP captures. They
check both product profiles, packet coordinates, redaction and malformed
neighbors. No live traffic, device interaction or normative qualification
is implied.
