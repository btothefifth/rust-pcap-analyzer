# Passive TLS hello metadata

In stream and product reports, select `protocol.message` events with
`protocol` equal to `tls`. The [decoder](../../crates/protocols/src/tls.rs)
observes TCP bytes without keys or decryption. It emits separate events
for a record and any visible hellos it carries. Counting both kinds
together will overcount records.

| Event data | What the reader observed |
| --- | --- |
| `record_type`, `legacy_record_version`, `record_length` | The five-octet record header. The length excludes that header. A record's version alone cannot establish the selected protocol version. |
| `handshake: client_hello` | Ordered cipher suites, compression methods, SNI, ALPN offers, supported versions and groups, EC point formats, signature and certificate signature schemes, and key share group IDs. An absent list stays empty. |
| `handshake: server_hello` | One cipher suite and compression method. `selected_version_source` identifies the legacy version field or the TLS 1.3 supported_versions extension. A visible legacy ALPN selection has exactly one name. TLS 1.3 server ALPN and SNI acknowledgement belong in EncryptedExtensions and are unavailable here. |
| `handshake: hello_retry_request` | The reserved random specified by [RFC 8446 §4.1.3](https://www.rfc-editor.org/rfc/rfc8446.html#section-4.1.3) distinguishes a retry. A requested group is reported separately from the group in a ServerHello. |

The client and server events describe individual wire observations.
The reader performs no transcript matching, certificate validation,
fingerprinting or verification of a completed negotiation. A structural
probe can select TLS without a port hint. A capture starting midstream
can lack the context to determine which bytes were protected.

## Evidence and privacy

Record evidence covers the complete record including its header. Handshake
evidence concatenates the observed handshake fragments, including the
four-byte handshake header and excluding every record header. A fragmented
handshake can therefore have noncontiguous source byte ranges and no
single `stream_range`. The event's `evidence.spans` link its reconstructed
bytes to the packets. See the [stream contract](CONTRACT.md).

The version and suite ranges and each extension's `wire_range` are
half-open offsets into that event's handshake bytes. Extension ranges
include the type and length. The Rust body helpers `tls_client_hello` and
`tls_server_hello` instead use offsets into the supplied bare body.
`extension_types` preserves unknown codes and their order, and
`extensions[].grease` identifies the reserved extension values from
[RFC 8701 §2](https://www.rfc-editor.org/rfc/rfc8701.html#section-2).

SNI and ALPN can contain sensitive values. The reader represents visible
names as UTF-8 `text` when possible, or `hex` for control or non-UTF-8
bytes. Hostname syntax and endpoint identity remain unverified. Only the
session ID length is reported. Randoms, session identifiers, tickets,
cookies, PSK contents, exchange bytes and unknown extension bodies are
omitted from the metadata. Enabling packet payload export separately can
expose original bytes.

## Limits

- The record probe accepts content types 20–24, version fields
  0x0300–0x0304 and lengths up to 18,432 bytes. Plaintext handshake
  fragments must contain 1–16,384 bytes. The handshake's 24-bit length
  must fit the configured plugin budget.
- Hello decoding checks vector lengths, repeated extensions, the 32-byte
  session ID limit and the different client, server and retry encodings.
  Each hello permits 256 extensions, 256 ALPN names and 256 client share
  groups. Each list of two-octet codes permits up to 4,096 bytes. Unknown
  extension semantics and group-specific exchange contents remain unchecked.
- A malformed complete hello produces an issue scoped to its handshake.
  Other bounded handshakes are skipped at their declared lengths. Partial
  handshakes at gaps, window cuts or intervening record types produce
  issues without joining the missing bytes.
- The reader continues reporting record headers after ChangeCipherSpec,
  Application Data or a TLS 1.3 ServerHello, but stops interpreting
  handshake bodies in that direction and contiguous run. This conservative
  boundary can miss a second cleartext hello after a compatibility-mode
  ChangeCipherSpec or early data. TLS 1.3 ServerHello must end at a record
  boundary. No state crosses a gap or a reconstruction window.

The [synthetic tests](../../crates/stream/tests/it/tls_fields.rs) cover
every TCP split of a three-record client offer and server selection,
coalescing, malformed lengths and metadata redaction. The wire references
are [RFC 5246 §§6–7](https://www.rfc-editor.org/rfc/rfc5246.html#section-6),
[RFC 8446 §§4–5](https://www.rfc-editor.org/rfc/rfc8446.html#section-4),
[RFC 6066 §3](https://www.rfc-editor.org/rfc/rfc6066.html#section-3),
[RFC 7301 §3](https://www.rfc-editor.org/rfc/rfc7301.html#section-3)
and [RFC 8422 §5](https://www.rfc-editor.org/rfc/rfc8422.html#section-5).
