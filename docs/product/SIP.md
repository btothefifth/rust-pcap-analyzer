# SIP message fields

The `extensions` feature adds cleartext SIP/2.0 observations to the
`it-full` and `ics-full` product profiles. A complete supported start line
can select the reader on any port. The probe checks complete header rows
available in its prefix. A candidate can still fail full decoding, for
example when the declared body is cut short.

## Message boundaries

The reader follows [RFC 3261 §18.3](https://www.rfc-editor.org/rfc/rfc3261.html#section-18.3)
for the two transports. TCP requires Content-Length, including an explicit
zero for an empty body. The stream reader can separate adjacent messages
and assemble one across segments. The direct `Protocol::Sip.decode` and
`it::sip` entry points apply this stream rule to the first message.

On UDP, `it::sip_datagram` takes one datagram. Without Content-Length, all
bytes after the header terminator belong to the body. An explicit length
bounds the body. A short body fails decoding. The product adapter reports
any excess bytes separately as `trailing_datagram_bytes_not_interpreted`
and never reads a second message from them.

## Evidence

The `product-framing/3` fields use half-open byte ranges relative to the
message. The enclosing event gives the original packet spans.

| Field | Meaning and source |
| --- | --- |
| `method` or `status` | Request method token or three response code digits. The supported response classes are 1 through 6. |
| `header_count` | Header rows after the start line. Its range includes the final blank line. |
| `content_length` | Decimal digits in the first Content-Length or compact `l` header, when present. |
| `body_length` | Number of body octets. Its range covers those octets and is empty for a zero-length body. |
| `cseq_number`, `cseq_method` | Separate number and method tokens. [CSeq](https://www.rfc-editor.org/rfc/rfc3261.html#section-8.1.1.5) must be below 2³¹. A request's CSeq method must match its start line exactly. |
| `call_id_sha256` | SHA-256 of the case-sensitive Call-ID or `i` value, excluding surrounding spaces and tabs. |
| `via_transport` | Uppercase transport from the first Via or `v` entry. The source is the original token. |

The reader accepts the existing request method set of INVITE, ACK,
OPTIONS, BYE, CANCEL, REGISTER, PRACK, SUBSCRIBE, NOTIFY, PUBLISH, INFO,
REFER, MESSAGE and UPDATE. CSeq uses that same set. It accepts the
[Call-ID word syntax](https://www.rfc-editor.org/rfc/rfc3261.html#section-25.1)
and rejects duplicate CSeq or Call-ID headers. For compatibility it
reports repeated equal Content-Length values with
`sip_repeated_content_length`. Conflicting values fail. Repetition is
outside the [singleton header rule](https://www.rfc-editor.org/rfc/rfc3261.html#section-7.3.1).

## Limits

Messages with CSeq or Call-ID report `implemented-partial`. Simpler
envelopes remain `metadata-only`. The reader does not require every
mandatory SIP header. It checks the request URI scheme and basic shape
only. The first Via must identify SIP/2.0 over UDP, TCP, TLS or SCTP
and start a sent-by value. Later entries and parameters are opaque.
The Via token describes the header and does not prove the captured
transport or any encrypted session.

The decoder accepts at most 65,536 input bytes, including at most
16,384 bytes through the header terminator, 128 header rows and 8,192
bytes per line before CRLF. It requires ASCII text lines at a known
start. TCP skips leading CRLF pairs as required by [RFC 3261 §7.5](https://www.rfc-editor.org/rfc/rfc3261.html#section-7.5).
The following message includes them in its evidence and reports
`leading_crlf_count`. They count against the header limit. UDP does
not skip them. Folded headers are outside this profile. Body bytes
may be binary. The reader does not pair transactions, reconstruct
dialogs, validate endpoints or interpret media.

Request targets, reason phrases, peer names, other header values and
body contents stay out of these fields. Call-ID digests permit matching
and can reveal predictable identifiers by comparison. The source capture
still contains all original bytes.
