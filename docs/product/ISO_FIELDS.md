# COTP and MMS observations

The product reads one RFC 1006 TPKT at a time. In `ics-full` the `s7`
detector owns this framing, including control packets that carry no S7
application message. Read the actual message protocol, support and issues.
A fully encoded presentation value can produce a message labeled `mms`
on that same stream. The `industrial` feature also supports direct BER
MMS candidates in `ics-core` and `ics-full`.

## Transport controls

The control reader bounds each parameter by the COTP length indicator.
Connection Request and Confirm carry both references, class and option
bits. Disconnect Request includes a reason. Disconnect Confirm is outside
the class-zero subset and carries an explicit issue. Initial user data on
a connection packet remains opaque. A transport reference or selector alone
cannot establish an application association.

The ordered `cotp_parameters` array retains up to 64 entries. Each records
code, length and message-relative field ranges. On supported connections
C0 carries an exponent and the corresponding TPDU size in bytes. C1 is the
calling selector. C2 is the called selector for a request and the responding
selector for a confirmation. The product reports lengths and digests of
nonempty selectors. The opt-in depth view also retains the original
connection parameter bytes. Treat depth output as sensitive.

## Presentation and MMS

The reader distinguishes an observed context proposal from an established
association. It recognizes a narrow normal-mode proposal carrying abstract
syntax 1.0.9506.2.1 with BER transfer syntax. Acceptance, subsequent
renegotiation and ACSE state remain unknown.

The supported session data path requires Give Tokens followed by Data
Transfer and one fully encoded presentation data value. The value must
carry a positive one-octet context identifier, a single explicit ASN.1
value and a confirmed request or response. An explicit transfer syntax
must name BER. The reader records `presentation_context_unverified` even
if the capture also contains a proposal. The transport remains visible
when the presentation form is outside this subset.

For confirmed Read and Write, `invoke_id`, `mms_service` and
`mms_direction` describe the observed PDU. The following arrays in
[product-framing/3](SERVICE_FIELDS.md) retain wire order and offsets.

- `mms_variables` describes a list of variable specifications or a named
  list. Names are represented by length and digest. A named list does
  not supply a variable count.
- `mms_data` holds Write request values. Boolean values remain booleans.
  Signed and unsigned integer values are decimal strings. Selected string
  and opaque forms carry lengths and, when nonempty, digests.
- `mms_results` records access results or Write acknowledgments. Unknown
  data stays opaque without an inferred successful read.

Each list is bounded at 128 entries. A service label, a positive result or
an invoke ID alone cannot prove a matched exchange or a device effect.
The product leaves unsupported service bodies, alternate accesses and
modifiers uninterpreted. The direct BER framer uses definite lengths
and low tags. The depth profile also supports high tags and constructed
indefinite lengths within its BER limits.

Product field ranges are relative to the entire observed unit, including
the TPKT header when present. Nested depth reports have their own origins.
In depth output, a BER node with more than five levels of descendants
uses a flat `preorder` array. Each row keeps the tag, offsets, digest and
`child_count`. Read that many subtrees after a row to reconstruct its
children. This keeps nested reports inside the TLV nesting budget.
A direct MMS stream can resume after a rejected service inside an intact
BER envelope. When the envelope itself fails, that direction stops.

For a segmented transport service data unit, use `iso_cotp` continuation
on one direction of sealed history. It joins the payloads up to the end
marker, keeping the original packet spans. A final segment from a known
multi-segment unit cannot stand alone as a product service.

## References and checks

- [RFC 1006](https://www.rfc-editor.org/rfc/rfc1006.html) and
  [ITU-T X.224](https://www.itu.int/rec/T-REC-X.224-199511-I/en)
  describe transport class zero and the TPDU layouts.
- Wireshark publishes the
  [ISO 8823 presentation definitions](https://github.com/wireshark/wireshark/blob/master/epan/dissectors/asn1/pres/ISO8823-PRESENTATION.asn)
  and the [MMS module](https://github.com/wireshark/wireshark/blob/master/epan/dissectors/asn1/mms/mms.asn).
- The [offline comparison](SERVICE_FIELDS.md#compare-decoded-fields)
  uses separate S7 setup and MMS Read/Write conversations. The proposal
  in the MMS fixture lets the reference reader select the abstract syntax.
  The fixtures exercise wire parsing without simulating complete OSI
  association establishment.
