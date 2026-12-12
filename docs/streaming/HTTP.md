# Passive HTTP/1 message boundaries

Select `protocol.message` events with `protocol` equal to
`http1`. The [wire reader](../../crates/protocols/src/http.rs)
follows HTTP/1.0 and HTTP/1.1 messages in one reconstructed TCP direction.
It starts at the first available byte of a contiguous run. A structural
match remains a candidate and does not establish that a capture began at a
message boundary. The [stream contract](CONTRACT.md) describes the probe,
transport ambiguity and window limits.

## Reading an observation

For `scope: framed_message`, the event's stream interval, source spans and
SHA-256 cover the start line, headers and every framed body byte. Each
reported range is half-open and relative to that event. Start lines and
selected field lines include CRLF. The header range includes the terminating
empty line. The following event starts at the first byte after this one
when the reader can establish a boundary.

| Body framing | Meaning |
| --- | --- |
| `none` | A request without a framing field or a bodyless response. The body interval is empty. |
| `content_length` | The body covers exactly the advertised number of octets. Repeated decimal lengths must agree, including comma lists. |
| `chunked` | The body wire interval includes chunk sizes, extensions, delimiters, the zero chunk and trailers. `body_octets` counts the data in nonzero chunks. `chunk_count` excludes the zero chunk. `trailer_range` starts after the zero line and includes the final empty line. |
| `ambiguous`, `method_unknown`, `close_delimited`, `incomplete` | Only the header can be reported. The body range and octet count are null. |

A `header_only` message remains incomplete and has a companion issue.
At a gap or window end, an incomplete body's issue covers the available
prefix of the message, including partial body bytes. A malformed field or
chunk produces a protocol issue covering the unconsumed run. The reader
never searches those bytes for a later request. The Rust
`stream::protocols::http_header` compatibility helper still reads a single
header and returns its consumed length.

The metadata excludes bodies, chunk extension values, trailer values,
response reason phrases, authorization fields and cookies. The header
allowlist is Host, Content-Type, Content-Length, Transfer-Encoding,
User-Agent and Server. The target omits query, fragment and semicolon
parameters. Targets containing `@` are replaced in full. A visible path,
host, or other retained header may still identify people or contain
sensitive information. Packet export is a separate option.

## Response context and stopping rules

The directional stream reader has no verified request-to-response mapping.
Informational, 204 and 304 responses end at the header. Where the choice
between HEAD, CONNECT and another method could alter the interpretation,
the stream emits `http_response_method_unknown` and stops. A caller
with independent evidence for the corresponding method can pass
`ResponseTo::Head`, `Connect` or `Other` to `http::frame`.
Close-delimited response completion cannot be established from a window.
The reader stops at CONNECT requests, successful CONNECT responses, a
possible 204 CONNECT response, upgrade, 101, close or nonpersistent HTTP/1.0.
Changing between request and response syntax within a direction raises
an issue. A gap starts an independent run. No state crosses a window.

## Scope and limits

- The strict profile requires CRLF lines and ASCII token field names. It
  rejects folded fields, bare controls, unsupported versions, invalid
  decimal lengths and arithmetic overflow. It checks wire framing only.
  It does not validate routing, Host requirements, URI semantics or
  endpoint acceptance.
- Transfer-Encoding must end with a single chunked coding. The reader
  also recognizes preceding gzip, compress and deflate tokens. No content
  is decompressed. Conflicting lengths, mixed Transfer-Encoding and
  Content-Length, unsupported codings and transfer coding on HTTP/1.0
  stop the run. Status codes 1xx and 204 with either length mechanism
  are treated as ambiguous.
- Each header and trailer section permits 64 KiB and 256 fields. The
  reader accepts up to 4,096 nonzero chunks, 8 KiB per size line and
  64 KiB across all size lines including extensions. It checks token and
  quoted extension syntax and rejects framing and routing fields in trailers.
  It records only the count and interval of trailers. The plugin's byte,
  work, event and output limits apply independently.

The [synthetic tests](../../crates/stream/tests/it/http_fields.rs)
exercise each of 278 interior TCP splits of three pipelined requests,
exact evidence reconstruction, response context, truncation and redaction.
Wire references include [RFC 9112 §§2–5](https://www.rfc-editor.org/rfc/rfc9112.html#section-2),
[message length rules](https://www.rfc-editor.org/rfc/rfc9112.html#section-6.3),
[chunked coding](https://www.rfc-editor.org/rfc/rfc9112.html#section-7.1)
and [RFC 9110 §6.5 on trailers](https://www.rfc-editor.org/rfc/rfc9110.html#section-6.5).
