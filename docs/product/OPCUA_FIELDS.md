# OPC UA TCP fields

Use the `ics-full` profile with the `industrial-full` feature. Each
`opcua_tcp` event describes one observed UA TCP chunk. The product fields
are in `data.fields`, their half-open chunk-relative ranges in
`data.field_ranges`. The depth command adds `data.depth_observation`.
Follow the enclosing evidence spans when locating a field split across TCP
segments.

## Visible transport fields

| Message | Fields after the common header |
| --- | --- |
| HEL | Protocol version, receive and send buffer sizes, maximum message size, maximum chunk count, endpoint length and SHA-256 |
| ACK | The same five negotiation numbers. These are metadata for this direction only. |
| RHE | Server URI and endpoint length and SHA-256, in wire order |
| ERR | Raw StatusCode, severity, selected status names, reason length and SHA-256 |
| OPN | Channel ID, policy URI length, SHA-256 and class, sender certificate and receiver thumbprint lengths and presence |
| MSG, CLO | Channel ID and symmetric header token ID |

For example, an ERR with status octets `00 00 83 80` has
`status=2156068864`, `status_severity=Bad` and
`status_name=BadTcpEndpointUrlInvalid`. A missing name leaves the observed
status and severity intact. Service status and individual operation status
remain separate.

The shared reader follows [OPC 10000-6 §7.1.2](https://reference.opcfoundation.org/specs/OPC-10000-6/7.1.2.2)
and the [Secure Conversation header layout](https://reference.opcfoundation.org/specs/OPC-10000-6/6.7.2.2).
Product `message_type` is the three-letter code. The depth reader retains its
hex representation. `chunk_type` is the fourth octet in decimal. This
subset accepts C and A only on MSG and requires F elsewhere. The message
size includes the eight-byte prefix. A short inner length cannot consume
bytes from the next message. A trailing byte in a connection message is a
framing error.

Null strings carry length `-1` and no digest. For non-null UTF-8 strings,
the digest covers the octets after the signed length, including the empty
string when the length is zero. Depth now uses these fields in place of
raw `endpoint_url`, `reason` and `security_policy_uri`. Server URIs and
endpoints are limited to fewer than 4,096 content octets, reasons to 4,096,
and [policy URIs](https://reference.opcfoundation.org/specs/OPC-10000-6/6.7.2.3)
to 255. A present thumbprint occupies 20 octets. No certificate or
thumbprint contents are emitted. A digest may still allow correlation.

## Explicitly unsecured depth analysis

All channel chunks must fit the eight-byte sequence header following
the [security header](https://reference.opcfoundation.org/specs/OPC-10000-6/6.7.2).
The 4,096-byte default probe can select a longer initial chunk by its
typed envelope, including an HEL whose endpoint URL crosses the probe.
The framer still validates the entire declared chunk before emission.

The default context stops after the visible channel header, even if the
following bytes resemble a known request. The programmatic depth reader
and continuation parser need `Context.ua_security_none = true` to enter a
sequence header. An OPN also needs the exact standard None policy URI and
no sender certificate or receiver thumbprint. No decryption, trust decision
or automatic propagation of a policy to later chunks occurs. A contradictory
service and enclosing message type stays unsupported.

A caller supplying a complete unsecured service body directly to
`opcua::depth::service` is responsible for that provenance. The service's
field offsets begin at its encoding NodeId. An enclosing final chunk
provides a separate `service` range. For a continued message the existing
assembler retains the original spans and checks sequence and token continuity.

With `pcap-depth analyze --ua-security-none`, a continued MSG reports
`message_continues` followed on completion by a service report over the
assembled body. Headers stay in the individual product events. The reader
keeps directions, channels and requests separate. If events arrive out
of stream order, `ua_stream_discontinuity` withholds service interpretation
on that direction. Replay the adjudicated range through the history reader
for stream-order analysis. A rejected chunk, flow end or window boundary
never carries pending service bytes into another flow.

- Read and Write expose declared counts and selected [attribute names](https://github.com/OPCFoundation/UA-Nodeset/blob/latest/Schema/AttributeIds.csv).
  Read options preserve the original Double bits alongside a decimal
  millisecond value for finite MaxAge. Each Write remains a wire observation.
- [Browse](https://reference.opcfoundation.org/specs/OPC-10000-4/5.9.2.2)
  exposes the view, reference limit and ordered descriptions. Each
  `result[i]` covers its status, continuation-point presence and reference
  count. Each `result[i].reference[j]` has its own range and decodes the
  [reference description](https://reference.opcfoundation.org/specs/OPC-10000-4/7.29).
  Browse text, opaque identifiers and GUIDs use digests. The continuation
  point is skipped. No BrowseNext, address-space reconstruction or request
  matching is attempted.
- ServiceFault and CloseSecureChannel have a header only. OpenSecureChannel,
  CreateSession and ActivateSession expose the common header and leave the
  remaining body unsupported. Unknown [encoding IDs](https://github.com/OPCFoundation/UA-Nodeset/blob/latest/Schema/NodeIds.csv)
  stay unsupported. Numeric status values retain their qualifier bits.
  [Severity](https://reference.opcfoundation.org/specs/OPC-10000-4/7.38.1)
  uses the high two bits and [selected names](https://github.com/OPCFoundation/UA-Nodeset/blob/latest/Schema/StatusCode.csv)
  use the high 16 bits.
- Explicit service analysis can expose existing Read and Write identifiers,
  values and diagnostic strings. Treat these reports as sensitive.

Product framing accepts at most 65,536 bytes. The depth reader uses its
caller-supplied input, structure, field, work, provenance and output limits.
The default element limit is 1,024. Browse array counts are checked before
iteration and nested identifiers share the same element counter.

Run the synthetic consumers locally with
`cargo test --locked --offline -p pcap-evidence-product --test it -- opcua ua_`
and `cargo test --locked --offline -p pcap-evidence-history --test it -- application::opcua`.
These checks cover selected layouts, bounds and evidence handling. They do
not certify normative conformance, negotiated limits, endpoint behavior or
physical effects.
