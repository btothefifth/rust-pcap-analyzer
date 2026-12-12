# SMTP greeting and reply metadata

The product profiles `it-full` and `ics-full` include this TCP reader with
the `extensions` feature. Each direction needs a contiguous opening anchored
by its SYN and exactly one endpoint on TCP 25 or 587. A match describes the
observed bytes. It establishes neither service identity nor delivery.

The client opening must be a complete HELO or EHLO line with one ASCII
domain argument. The server opening must be a complete 220 greeting whose
first line begins with a domain and a separate SMTP or ESMTP token. This
extra marker distinguishes the greeting from a generic numeric reply, which
can also occur in FTP. Valid banners without the marker, address literals,
implicit TLS and nonstandard ports fall outside this profile. Detection
requires the opening to fit the configured probe prefix. The generic FTP
reader can also match a numeric status line. Matching interpretations
remain visible with their separate protocol names on the same bytes.

Each `product-framing/2` observation has `metadata-only` support. Field
ranges are half-open byte offsets within the observation.

| Field | Value | Source |
| --- | --- | --- |
| `command` | Uppercase greeting verb | First four bytes |
| `reply_code` | Three decimal digits | First line, bytes 0 through 2 |
| `reply_class` | Leading digit | First byte |
| `reply_line_count` | Number of lines, as a decimal string | Whole reply including the final CRLF |

A reply may span TCP segments. Continuation lines use a hyphen after the
same three digits. The last line ends after the code or has a space and
nonempty text. The reader accepts up to 32 lines per reply, each at most
512 bytes including CRLF. It emits only complete replies.

After the opening, the client reader accepts only further greetings. The
server reader accepts 221, 250, 421, 500–504, 550 and 554. A 221 or 421 ends
that direction. An unsupported command, another 220, a 3xx reply, a malformed
line or a gap stops interpretation in the affected direction. The reader does
not search later bytes for possible lines. The two directions are independent,
so server status observations can continue after the client reader stops.

Arguments, reply text, authentication, mailboxes, message data and TLS content
are absent from these fields. The original capture, evidence references and
any separately enabled raw payload output remain sensitive.

The wire references are [RFC 5321 §4.1.1.1](https://www.rfc-editor.org/rfc/rfc5321.html#section-4.1.1.1)
for greetings, [§4.2](https://www.rfc-editor.org/rfc/rfc5321.html#section-4.2)
for reply framing and [§4.5.3.1](https://www.rfc-editor.org/rfc/rfc5321.html#section-4.5.3.1)
for lengths. [RFC 6409 §3.1](https://www.rfc-editor.org/rfc/rfc6409.html#section-3.1)
describes submission on 587. [RFC 3207 §4](https://www.rfc-editor.org/rfc/rfc3207.html#section-4)
explains the later 220 at a TLS transition.
