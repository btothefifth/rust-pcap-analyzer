# Streaming evidence contract — candidate v2

This is the written contract for the streaming path. Passing the local gates is
not a claim of API stability, production qualification or real-world protocol
coverage. The remaining boundaries are recorded in `docs/STATUS.md`.

## Two analysis paths

The existing `pcap_evidence::engine::analyze(&[u8], Config)` remains the bounded
snapshot API. The sibling `pcap_evidence_stream::analyze_reader(Read, StreamConfig,
&Registry, &mut EventSink)` is the incremental path. It uses the existing validated
container decoder, provenance buffers, IP reassembler and TCP tracker rather than
inventing an unrelated interpretation of those layers.

The crate is a member of the one Cargo workspace. No crate of it has a third-party
dependency. The Python and SQLite tools read its output and are not part of the Rust
runtime.

## Memory, ordering and reconstruction windows

Packet and container metadata events are produced as records arrive. TCP chunks
and protocol messages are produced when a bounded active reconstruction window
is flushed. A slow sink blocks the producer; a sink error stops processing. There
is no unbounded internal event queue or final, capture-sized JSON tree.

Each packet event reaches the sink through `EventSink::emit_packet`, together
with the captured bytes the stream read, their source offset, link type, exact
time and the SHA-256 the event carries; every other event goes through `emit`.
The bytes are borrowed for that call only. A sink that decodes packets works
from them instead of reading the source again; the default `emit_packet` emits
the event and keeps nothing.

An active key includes capture section, capture interface, optional SLL2 link
interface index, VLANs, tunnel namespace,
transport and normalized endpoints. Within each key, the original TCP tracker
still distinguishes its conservative connection generations. A session ID names
an **analysis scope**, not an authenticated endpoint connection. A window ID names
retained reconstruction history. Neither can be assumed continuous across a cut.

Per-window packet references and payload, total retained TCP payload, active key
count, fragment state, tunnel contexts, detector prefix, plugin output and event
size have independent limits. Idle/pressure cuts emit `coverage.boundary`. Pending
fragments, unclosed flows, gaps, ambiguous assignments and rejected overlaps remain
observable. A missing timestamp is not zero and does not invent a time expiry.

The implementation discards reconstruction history at a window boundary. It does
not spool all TCP sequence history to disk, preserve cross-window messages, or
prove that a late retransmission is consistent with discarded bytes. The next
window is a new evidence scope; long-lived sessions can therefore have partial
application coverage. Raising input limits does not eliminate this tradeoff.

Logical payload limits are **not a hard process RSS guarantee**. Collection
capacity, provenance spans, packet references, plugin metadata, JSON trees and
allocator overhead consume additional memory. The driver preserves bounded
collections; trusted plugin code can still allocate or compute arbitrarily. Use
OS-level memory, CPU, disk and execution limits when processing untrusted captures.
Captures of 50 to 500 GB were never qualified. The [plan for that](../archive/2026/streaming/QUALIFICATION.md) was not run.

## Stable identities during one-pass input

A source SHA-256 is not known until EOF. Every event therefore carries a caller-
chosen `run_id`, a monotonic event sequence and packet ordinal/record-offset
references. The final `capture.complete` binds that run to `source_sha256` and
`source_bytes`. Events without a valid terminal record are provisional; a
`capture.aborted` record binds only the consumed prefix and does not certify the
complete capture.

Internally, the reused root `PacketId.capture` field contains a **provisional run
namespace hash** on this path. Native plugin implementers must NOT interpret it as
the capture SHA-256. Event serialization deliberately omits that field and exports
run-relative packet references instead. Do not mix these packet IDs into the
snapshot API's source-bound indices. The final event is the authoritative source
binding for the streaming run.

Run IDs must be unique in the consumer's namespace for distinct runs. Replaying a
run for deterministic verification intentionally reuses its run ID and config.
One integer rule holds for every v2 output, events and snapshot reports alike: a
value whose Rust type is 32 bits wide or narrower (ports, flags, link types,
lengths typed `u32`, directions, counts typed `u32`) is a JSON number; every
64-bit or wider value (`u64`, `i64`, `usize`, `i128`: frames, record and data
offsets, sequences, ids, sessions, byte extents, nanosecond timestamps, counters)
is a decimal string, because JSON consumers, the desktop JavaScript included,
cannot hold 64-bit integers exactly. The packet event's `timestamp` is
`{"unix_ns", "raw": {"ticks", "resolution_code", "offset_seconds"}}`: `unix_ns` is
null when the time is absent or not exactly representable in nanoseconds, and
`raw` is null when the record has no timestamp. A packet reference is
`{"frame", "record_offset"}` and an error is `{"code", "field"}`: the core error
code and the stable field label, never error text.

## Event envelope and byte representation

Each NDJSON line contains `event`, `previous_sha256`, and `event_sha256`. Event
fields are defined structurally by `docs/schemas/event.v2.schema.json` (its
`$defs/line` is the line). `schema` is `pcap-evidence.event.v2`. The callback API receives the typed `Event` before JSON
serialization; callback consumers need not parse text at all. `Event::data` is a
typed `Payload`, one variant per shape the stream emits, and `Event::kind()`
follows from it. Data a plugin supplies itself stays JSON: `Payload::Open`,
`Message::Plugin` (through `Output::message`) and the fields of `issue_with`. A
sink adds fields through `Event::extend`, only under the `depth_` and `product_`
namespaces, never over a field of the data, and only on object data; extensions
render after the data's own fields. `Event::data_json()` is the rendered `data`
member.

The first previous hash is 32 zero bytes. For every line:

```
SHA256("pcap-evidence/event/v2\0" bytes || previous_digest_32_bytes || exact_event_JSON_bytes)
```

The exact serializer output matters: reordering keys, altering whitespace or
normalizing number/string types changes the digest. The wrapper and trailing
newline are not included in that event's digest. Byte-preserving transport is
required; prefer CLI `--output` to legacy PowerShell text redirection.

A hash chain detects corruption and binds order. It does **not** authenticate the
producer or prevent an adversary from rewriting and rehashing the entire log.
Trusted-source semantic replay is required to validate derived analytics facts.

Statuses are `observed`, `candidate`, `ambiguous`, `incomplete`, `unsupported` and
`rejected`. They describe evidence interpretation, not calibrated probability,
attack classification, attribution, or successful device execution. A completed
container read can contain many incomplete/unsupported observations. In
particular, `capture.complete` explicitly sets `complete_protocol_history=false`.

Event kinds cover capture start/complete/abort/metadata, packet/network observation,
network reconstruction, flow start/end, stream chunks/gaps/conflicts, protocol
selection/messages/issues, generic transaction candidates, the separate
`dnp3.confirmation_candidate` projection, diagnostics and coverage cuts.
A `capture.metadata` event names its record `kind` and carries `detail`, the values
the container reader decoded for that kind (for example an interface's link type,
snap length and clock, a statistics block's interface and timestamp, a
decryption-secrets block's type and length, a custom block's id): the same values the
snapshot's `inspect.v2` prints for the record. `RecordKind::fields` in core is the
one source of both.
The DNP3 projection is TCP-only, source-bound and scoped to one capture/session/
window/generation; it retains exact fragment participant evidence and does not
change generic transaction events or pair separate UDP datagrams. Consumers
should retain events whose types they do not yet interpret. A future incompatible
contract must change the schema identifier; v2 is still a release-review
candidate, not a promised Rust ABI. v2 replaced v1 without a v1 writer: the
integer rule, the packet reference, span, timestamp and error encodings, and the
transaction and diagnostic vocabularies changed together.

The DNP3 projection and the snapshot report's DNP3 confirmation candidates come
from one correlator (`pcap_evidence_protocols::dnp3::confirm`) with one rule set.
A flow here is one session, window and TCP generation. A fragment in the flow that
cannot be verified blocks every group of the flow (`ambiguous`; the event's
`unverified_fragments` counts such fragments). A target from an ambiguous context
or without a verified start boundary is excluded, and a confirmation without a
verified boundary makes its group `ambiguous`, also when no target matches. Both
engines verify a start boundary the same way: a SYN anchor and no gap, conflict or
reconstruction error in that direction. Both engines apply one context rule: a
fragment's context is ambiguous when its flow lost transport bytes in either
direction (a target or a confirmer may lie in the lost bytes), or, in the stream
engine, when more than one analyzer was selected. Capture timestamps and clock
anomalies are not confirmation inputs. The snapshot crate's public helpers take
the boundary evidence explicitly (`correlate::BoundaryEvidence`): an application
without its reconstructed flow has no verified boundary and an ambiguous
context; only a caller that attests otherwise gets a verified one. A supplied
flow is the application's own only when every packet its messages and fragments
cite was reassembled into that flow's stream in the application's direction;
another flow at the same index (another capture's, the other direction) counts
as missing. Work and fragment budgets are the
configured `max_correlation_checks` and `max_protocol_messages`; the DNP3 decoder
also starts from the configured limits. Both engines render the typed verdict
(`ConfirmationVerdict`) through one table: a candidate is `candidate` with reason
`unique_verified_fragment_identifiers_not_receipt_or_causality`, an unmatched
confirmation is `incomplete`, each ambiguity is `ambiguous` with its own reason,
and an unverified fragment is `unsupported` with the failed check's field label.
An unverified fragment's `protocol.issue` carries the decoder's error object.

## Transactions

Transaction events and the snapshot report's `transaction_candidates` come from one
correlator (`pcap_evidence_protocols::transaction`). Each protocol states its rules once:
`Dnp3Pairing`, `ModbusPairing` and `Iec104Pairing` in `protocols`, and `RecordPairing` in this crate for
the message records of other plugins. The stream engine runs the correlator when an
analysis window closes; a flow is one session, window and TCP generation. The budgets are
the configured `max_correlation_checks` and `max_protocol_messages`, one allowance per
snapshot analysis and per stream window, shared by the record, DNP3 and Modbus
correlators in that order. Exhausting it aborts the capture; transaction events already
emitted for the window come from a correlator that finished within the budget. The stream
engine counts each competing protocol issue as one correlation check, not a message,
because its decoder caps messages per window and reports the units past that cap as issues.
Single-message transactions come first in input order, then the groups in key order; a
Modbus key orders numerically by unit, transaction identifier and function, not by its
rendered `transaction:unit:function` text.

- A Modbus role comes only from the configured Modbus port. Without one the role is
  unknown and the message does not pair; its one-message transaction lists it under
  `unclassified_messages`, not as a request or a response.
- A message that cannot enter pairing is a one-message transaction with a typed reason.
  When it was observed with a role and a key but kept out for a reason that leaves it a
  possible counterpart (incomplete, unverified, transport discontinuity, capture scope,
  ambiguous context), it competes with the group of that key in its
  flow and capture (in every capture when its own capture is unknown) if the group has a
  message it could answer: a group missing that side cannot be `unanswered`,
  `orphan_response` or missing a side in transport loss, and a request and response
  cannot be a unique pair; the group is `ambiguous` (`competing_observation`) and lists
  the message as competing. A DNP3 unsolicited response or confirmation, complete or
  not, has its own sequence space and competes with no request. A Modbus message bound
  to a capture competes through the MBAP prefix its bytes carry. A DNP3 transport
  fragment dropped before its final segment (a gap, a restart, a link error or the end
  of the bytes) competes, in both engines, with a group of its key that it could
  complete: as a request when the group has a response, as a response when it has a
  request, and under both orientations when only its application control octet was
  observed (its sequence is unknown too when no application octet was). A fragment of
  an unsolicited response, a confirmation, a request that suppresses its response, or
  one continuing a multi-fragment message (reported as an incomplete message instead)
  competes with nothing, and neither does one whose link frames span captures.
- A competing observation with a place in the stream counts from there on. The exchanges of a
  group that were complete before it stay as they are, which the acknowledgment numbers show. One
  without a place, such as Modbus bytes, competes with the whole group.
- A group that is listed in several transactions names with each at most 12 observations of
  each direction, those around its messages. Observations without a place are named with all of
  them. Where that would be out of proportion, the whole group is one transaction.
- A decoder that fails on one direction (a limit or an invariant) in the snapshot engine
  leaves that direction's messages unknown: every transaction group of its flow is
  `ambiguous` (`competing_observation`), and a DNP3 failure makes the flow's confirmation
  context ambiguous. The stream engine does the same for a DNP3 analyzer that fails
  with any other error mid-window (when the failed bytes span captures, the flow's
  context is ambiguous instead), and aborts the capture on a budget failure (below).
- A DNP3 message whose function is outside the request/response model (class unknown,
  such as Secure Authentication) has no role and is listed under `unclassified_messages`. The highest bit
  of the function says that it answers. So a request without another answer is
  `competing_observation` and not unanswered if such a message with its number follows. An exchange that
  is complete without that message stays as it is. An unknown function without the bit asks something. An
  answer after it can belong to it.
- An analyzer that exhausts a budget (a `LimitExceeded` error) aborts the capture. A
  budget failure is never a protocol issue, because the window's correlators would then
  judge the messages that decoded before it. Other analyzer errors remain protocol
  issues, including a message whose own content exceeds a decoder's fixed bound (more
  HTTP fields, TLS extensions or DNS records than the decoder reads, a correlation key
  over 2048 bytes) and a declared frame that cannot end within the plugin buffer
  (`application_frame_exceeds_plugin_bytes`, after which that stream's framing stops).
  One message never aborts a capture.
- DNP3 and Modbus pair on a flow with transport loss (a gap, a rejected overlap, uncertain
  payload ownership or a reconstruction error), including the messages before the loss.
  Bytes that the other side acknowledged and the capture does not hold are a gap too, also
  at the end of a stream or without any captured byte. Four things limit that. Bytes that
  the first 32 packets of a flow acknowledge may have been sent before the capture began, so
  they are not called lost when the start was not seen. The number in a reset counts only if
  the reset goes on where its sender had come to. An acknowledgment number that three
  later, lower ones contradict is ignored. Where a window or an export ends within a
  connection, its last 32 packets prove no gap, because what they acknowledge can follow.
  Such a pair has no verified boundary (`candidate_unverified_boundary`), because the lost
  bytes may hold another message with its identifiers. An unmatched request or response on
  such a flow is `incomplete` with `response_may_lie_in_transport_loss` or
  `request_may_lie_in_transport_loss`, never unanswered or orphaned. The same is said of a request
  at the begin of a capture without the start of the connection in two cases. The first captured byte of the
  other side comes later than the request acknowledges, so the capture lacks the bytes between them. Or
  the other side had acknowledged the request before it was captured, so it was sent once more, and the
  answer can have come before the capture. Other ambiguity keeps
  a message out of pairing as `ambiguous_stream_context`: a packet without an exact time in
  both engines, or more than one selected analyzer in the stream engine. A capture clock that
  ran backwards does not: what each packet acknowledges tells which message came first.
- A pair that would be verified has the reason `response_time_before_request`, and is a candidate, if the first packet
  of the response was captured more than a second before the first one of the request. The packets of one
  recorder are not so far out of order, also with two interfaces. So the clock was set back between them, or files are in the wrong
  order. A device that always begins with the same numbers can then have sent the response in another connection.
- A response acknowledges the bytes of its request. So one whose packets do not acknowledge
  a request cannot answer it, and one that does can, even if a capture that merges both
  directions holds the request later. A request and a response that are kept apart by this are
  listed with the reasons that apply to a message without its partner. Near the end of a
  window or an export, a response can acknowledge more than the captured requests, which is
  no gap there. It can answer a later request, so a pair with it is not a verified one, and
  with a reused identifier it stays `identifier_reuse`. If no packet of a response has an
  acknowledgment number, nothing shows what its sender had got, so a pair with it is not a verified one either.
  This and the next points cover Modbus, DNP3 and IEC 104, unless they name one of them.
- Messages which share their identifiers are paired by order (`matched_by_order`). Some Modbus
  clients send every request with one transaction identifier. DNP3 has 16 application sequence
  numbers, so the 17th request between two stations has that of the first. In IEC 104 a second
  command to the same object, with the same type and originator, cannot be told from the first by
  any number, and a second test frame of a station cannot either.
  Requests are ordered by their place in the stream, and a response follows the last request
  that it acknowledges. An exchange counts when every earlier request with the same
  identifiers has its response, and the next such message is the response to this one.
  Requests which overlap stay `identifier_reuse`, because a device can answer them in any order. But each of
  them needs a response of its own that fits it and comes after it. No message of the group is paired by order if
  that is not so, if a response does not fit its request, or if packet times of the flow reverse or are missing.
- More than 32 requests with the same identifiers that overlap are not compared with their responses. The
  pairs after them have the reason `matched_by_order_unverified_boundary`.
- From a request on that never gets a response, a request and the next response are a pair with
  the reason `matched_by_order_unverified_boundary`, if no other message with their identifiers
  comes between them and no second response follows. The device can have left out one
  response, or it answers one behind from then on. In that case each such pair has the
  response to the request before. The capture looks the same. Requests after the last response are
  unanswered. The others stay `identifier_reuse`. If one such pair does not fit, there is none.
- After a response too many, each response could be the second one to the request before. All
  pairs by order in the group then have that reason, also the earlier ones.
- Messages that stay `identifier_reuse`, or that compete with an observation, are listed in
  transactions of 8 to 12 messages. Where one ends says nothing about them: the partner of a
  message can be in the next one. The evidence for one transaction is bounded, and a
  connection can have any number of such messages.
- Nothing is paired by order if a loss has no known place: conflicting or uncertain payload,
  a reconstruction error, or Modbus bytes that could not be framed.
- DNP3 bytes that belong to no message the decoder can name count like lost ones, at their
  place: a damaged frame, bytes between frames, and fragments that fit no message. After a link header
  that cannot be read, these are all bytes up to the next gap.
- After a DNP3 loss with a known place, a request and the next response with its number are a pair
  as after a request without a response, if nothing is missing between them. The other side of
  any other message may lie in the lost bytes.
- In Modbus nothing but the order tells which of several requests with one identifier a response
  is to. So where the capture lacks bytes of the flow, Modbus messages are paired by order across
  the gap only if everything captured of the connection, with all its identifiers, agrees with a client
  that waits for each response before its next request. The acknowledgment number of each
  message tells which missing bytes its sender had got before it. Those between two messages
  have to be as many responses as requests between a request and a response or the other way
  round, one response more between two requests, and one less between two responses.
  Messages that do not pair, such as those with an unsupported function, count too. A
  request and the next response are an exchange when nothing is missing between them. The
  partner of any other message may lie in the lost bytes.
- How many messages the missing bytes can be follows from the sizes of the messages that the
  capture holds, and of the responses that its read requests ask for. If no number of these
  gives the missing bytes, any size that Modbus allows counts.
- If one Modbus message contradicts a client that waits, the exchanges with a reused identifier are
  paired by order up to the first missing byte. A later request and the next response are a pair
  as after a request without a response, if nothing is missing between them.
  If the contradiction is a response that does not fit its request, or one too many, all later ones
  are `identifier_reuse`, and without the start of the connection the earlier ones too. Then all
  responses may have been one behind from the start.
  A request too many, such as after a timeout, says nothing about the ones before it.
- On a flow with missing bytes and some Modbus transaction identifier that is used again, for any
  unit or function, a request and a response that are the only ones of their unit, identifier and
  function are an exchange if they follow each other as above. If the
  client does not wait, they are `identifier_reuse` when a request may be missing between
  them, because the response can belong to that one.
- A pair is verified if its capture has the start of the connection and every byte that was sent
  before both messages. A loss with a known place says nothing about the pairs before it. Those
  after it have the reason `candidate_unverified_boundary`, or
  `matched_by_order_unverified_boundary` if they were matched by order. So do all pairs without the start
  of the connection, and all of a flow with a loss that has no known place. A device that acknowledges each request and still
  answers one behind looks the same as long as nothing contradicts it, and each value would then
  belong to the request before. Each [part of a long connection](../search/TRANSACTIONS.md#long-connections)
  and each window is judged by its own messages. A contradiction in another one does not count.
- A window that ends within a connection does not show what comes next. A request without a
  response in it is `response_may_lie_in_another_flow`, and in a later window a response without a request
  is `request_may_lie_in_another_flow`. A window has at most 2,048 packets, or so many as `--window-packets` says.
  With a larger number fewer exchanges are cut. The last window of a connection ends with the
  capture or with the closing of the connection. A pause does not divide an open connection in either
  engine if the numbers of its bytes [go on](../index/CONTRACT.md#silence-of-a-tcp-connection). A request in the last window can be one that was sent again
  after its response. If nothing of the other side comes before it in that window, it is
  `response_may_lie_in_another_flow` too.
- Where a response has no acknowledgment number and was captured before the only request with
  its identifiers, it is not its answer if the start of the connection was not seen or the
  flow lost bytes.
- IEC 104 messages do not pair after lost bytes, because nothing in them shows that they are
  whole. Those before the first lost byte do. The message records of other plugins do not pair
  on such a flow at all. The transaction reason is `transport_discontinuity`.
- An IEC 104 confirmation repeats the objects of its command: their number, addresses, values and
  qualifiers. One that says something else is not its confirmation, and then none of the exchanges with
  that key are paired. The content of the types 103 and 106 is not compared, because the station
  answers with a time of its own.
- An IEC 104 refusal (causes 44 to 47) says all of the refused message but its cause. A connection
  can have refusals and requests to one object with other causes than activation, such as a
  deactivation or a read. All requests to that object then share one key (`any`), and their order decides
  which one was refused. A request that is no command, such as a read, is `function_or_role_not_supported`
  and competes with the others. A confirmation can be refused too, so it competes with the requests of its own
  sender. Without such messages, a refusal belongs to an activation. Both stations can command the same
  object, and the commands of one are never counted among those of the other.
- An IEC 104 request to the common address 65535 goes to every station, and each confirms it with
  its own address. It and the confirmations of its type and object compete with each other, because nothing says
  which stations there are. So do those of them that do not decode. A confirmation from the address 65535
  itself pairs.
- IEC 104 bytes that cannot be read compete with every later exchange of the flow. If the messages
  right before them did not decode, one of those can have a wrong length and hide others, so the
  competition starts there. A message that does not decode and ends with whole other messages is no
  message, but the issue `iec104_apdu_holds_others`. Each of them has to have the number that comes next, so
  that the content of a file or of a private type is not taken for messages. If one of the others is
  damaged as well, nothing shows that they are there, and a request can be called unanswered although
  they have its answer.
- A TCP keep-alive repeats the last byte that the other side has already acknowledged, and may have
  anything in its place. A single byte of this kind that differs is left out. It is no conflict. If
  the capture lacks the last byte, and it was sent in a packet of its own, nothing shows that the one in
  the keep-alive is another one. It is then used, and the last value of that message can be wrong.
- Both engines frame a contiguous run of Modbus bytes with one walker,
  `pcap_evidence_protocols::modbus::framing`. A message's `boundary_verified` flag describes
  the start of its run. Alignment is verified for a run starting at the observed SYN's first
  payload byte. A later gap leaves that alignment intact and starts a new, unverified run.
- A verified run is framed by its length fields. Its first invalid header, or the first length that
  goes past the end of the run and is not that of its function, ends its framing
  (`modbus_framing_lost`), and the unread rest competes with every transaction of the flow.
- An unverified run may start inside an ADU. The walker looks for one at every byte. It
  accepts a valid header with a supported function whose PDU fits its grammar, when the
  lengths from there lead through valid headers to another such ADU, to the end of the run
  or past eight headers. At the first byte of a run the lengths alone are enough, so a
  malformed or unsupported message there is still reported. A run without any fitting ADU is
  read from the first chain of three headers. The bytes passed over are reported once per
  region (`modbus_bytes_skipped`) and count as transport loss of the flow. So does a run
  whose first bytes only look like a header: a cut ADU, or one that does not fit its
  function. They may be register data of a message that began before the run.
- The stream engine selects protocols by content, and a chunk that starts inside a message, or with
  a damaged one, has nothing to match. When another chunk of the connection in the same window matches
  Modbus, DNP3 or IEC 104, those chunks are read as that protocol too, and their detection event names it in
  `selected_from_connection`. So a damaged answer is reported, and its request is not called
  unanswered. A connection without any matching chunk needs `--allow-port-hints`. Without it the
  stream engine makes no statement about such messages.
- With `--allow-port-hints`, a match on the configured port of a protocol decides for the whole
  connection, as in the snapshot engine. The bytes after a gap can begin inside a message and
  look like another protocol. A direction that begins with HTTP, TLS or SMB has named its protocol, and
  a later chunk that looks like another one decides nothing for the connection.
- Some Modbus requests also look like an IEC 104 message, those with a transaction
  identifier from 0x680A to 0x68FD. Four messages in a row usually settle it. Where they do
  not, the configured port decides, in the stream engine only with `--allow-port-hints`.
  Without that its transactions are `ambiguous_stream_context`.
- Modbus issues have the same names in both engines: `modbus_start_boundary_unverified`,
  `unsupported_modbus_function_or_role`, `invalid_modbus_pdu_shape`, `modbus_bytes_skipped`,
  `modbus_framing_lost`, `truncated_modbus_mbap` (fewer than seven bytes) and
  `truncated_modbus_adu`. A stream truncation adds `cut_at: "gap_or_window_end"`, because its
  runs also end at window boundaries.

Both engines render the typed verdict through one table,
`pcap_evidence_protocols::transaction::Verdict::{status, reason}`; the status is
from the shared status set (`core::status::EvidenceStatus`) and the reason is the
same in every engine and protocol. A Modbus `read_mapping` carries the verdict's
status and reason.

| Verdict | Status | Reason |
|---|---|---|
| pair | `candidate` | `matching_identifiers_not_causality` |
| pair, unverified boundary | `candidate` | `candidate_unverified_boundary` |
| pair by order | `candidate` | `matched_by_order` |
| pair by order, unverified boundary | `candidate` | `matched_by_order_unverified_boundary` |
| pair against the time | `candidate` | `response_time_before_request` |
| inconsistent | `rejected` | `inconsistent_response` |
| competing observation | `ambiguous` | `competing_observation` |
| identifier reuse | `ambiguous` | `identifier_reuse` |
| directions not opposite | `ambiguous` | `request_response_capture_directions_not_opposite` |
| unanswered | `incomplete` | `response_not_observed` |
| orphan | `incomplete` | `request_not_observed` |
| missing side in transport loss | `incomplete` | `{response,request}_may_lie_in_transport_loss` |
| missing side in another window | `incomplete` | `{response,request}_may_lie_in_another_flow` |
| missing side in a message of a wrong length | `incomplete` | `{response,request}_may_lie_in_unreadable_message` |
| application fragments missing (DNP3) | `incomplete` | `application_fragments_missing` |
| message incomplete | `incomplete` | `message_incomplete` |
| no response expected | `observed` | `captured_function_explicitly_suppresses_response` |
| unsolicited | `observed` | `no_request_required` |
| confirmation (DNP3) | `observed` | `fragment_confirmation_observed_pairing_not_implemented` |
| uncorrelated by the protocol's rules (IEC 104) | `observed` | `sequence_acknowledgement_not_correlated`, `activation_termination_not_correlated`, `interrogation_reply_not_correlated` |
| unverified | `unsupported` | the failed check's field label |
| unsupported function or role | `unsupported` | `function_or_role_not_supported` |
| unpairable shape or role | `unsupported` | `invalid_or_unsupported_pdu_shape_or_endpoint_role` |
| capture scope invalid | `unsupported` | `transaction_capture_scope_invalid` |
| transport discontinuity | `incomplete` | `transport_discontinuity` |
| ambiguous context | `ambiguous` | `ambiguous_stream_context` |

Packet diagnostics have one vocabulary too, `core::pipeline::DiagnosticKind::as_str`
(for example `timestamp_absent`, `timestamp_not_exact_nanoseconds`,
`snaplen_truncated_packet`, `link_decode_rejected`); a `diagnostic` event's `reason`
is that name or one of the stream's own, and its `error` is the decoder's error
object or null.

## Provenance and relations

`evidence.spans` maps a reconstructed half-open `[start,end)` interval to a source
packet at `packet_start`, identified by `frame` and `record_offset`. Selected byte
spans are ordered and contiguous where a reconstruction claims contiguous bytes.
`evidence.packets` can include additional contributors, such as ACKs or duplicates
that did not supply selected bytes. Empty spans are not fabricated byte evidence.
`reconstructed_sha256` hashes selected reconstructed bytes; it is null for events
that contain only references. `byte_length` is the selected byte extent.

`stream_range` is a signed, half-open range in one directional reconstruction.
`related_events` references already-emitted message/event sequence IDs. Transaction
candidates use those references rather than copying payloads. The analytics builder
propagates their packet associations, making transaction time queries meaningful.
Conflicting alternatives must not be laundered into a single apparently certain
byte sequence. Preserve the configured overlap policy and conflict evidence.

## Plugins

`ProtocolDetector` returns NoMatch, NeedMore, or a bounded structural match.
Every detector runs on the same allowed prefix; all simultaneous matches are
retained. Built-in detection does not primarily require standard ports. Optional
configured-port fallback is explicit and off by default in the streaming crate;
the snapshot compatibility path retains its reported fallback behavior.

`AnalyzerPlugin` constructs `StreamAnalyzer` or `DatagramAnalyzer` instances with
`AnalyzerLimits`. A stream analyzer accepts contiguous provenance-aware chunks;
`gap` is a mandatory reset/incomplete boundary. A datagram analyzer receives one
reassembled UDP datagram, never joined independent datagrams. `Output` enforces
message/event limits and routes provenance through the sink. The DNP3 projection
reuses CRC-verified fragment witnesses and rejects ambiguous flow context, gaps,
conflicts and unverified boundaries as candidates. `TransactionCorrelator`
is replaceable and sees bounded message records, not an unlimited capture graph; DNP3 and
Modbus correlate their own retained messages when the window closes (see Transactions).

Plugins must emit object-valued JSON metadata, preserve supplied byte provenance,
report unsupported/truncated semantics, propagate output errors and honor their
budgets. They must not perform I/O in detectors, infer authentication from a
signature, bridge gaps or hide competing detector matches. The API executes trusted
in-process Rust; it is NOT a plugin sandbox.

`pcap-stream --no-protocols` runs without any plugin. The streams, gaps and boundaries are the same
as with them. Each stream still gets its `protocol.detection` event, with the status `unsupported`
and without results, and `capture.start` has an empty `plugins` list. There are no messages and no
transactions.

The stream engine has plugins the snapshot report lacks
([HTTP/1](HTTP.md), [TLS](TLS.md), [DNS](DNS.md),
[QUIC, DHCP, DHCPv6, NTP](NETWORK_SERVICES.md) and [SMB2](SMB2.md)), and `pcap-product` adds more, such as IEC 104. The snapshot decodes DNP3 and Modbus only. A stream selection of such a
plugin has no snapshot counterpart, and neither has a protocol issue it raises. The
HTTP/1 detector accepts a status line or a request line that ends in `HTTP/1.0` or
`HTTP/1.1`, so a SIP request (`OPTIONS sip:x SIP/2.0`) is not selected as HTTP. A
request line that does not end within the probe window (`max_probe_bytes`, 4096 by
default) is not selected either.

UDP payload evidence: the stream engine reports every reconstructed UDP datagram with its
payload evidence. The snapshot report keeps a datagram's payload only when a port is a
configured DNP3 port, the one UDP protocol it decodes; other datagrams appear there only
as packet observations.

Tunnels: the stream engine always decodes link extensions and up to `max_tunnel_depth`
tunnels, with the fragment and retained-payload budgets shared by `max_tunnel_contexts`
reassembly contexts. The snapshot walk is the stream's by default (`Config::tunnels`,
depth 4 and 32 contexts; `--tunnel-depth N` sets the depth, `--tunnel-depth 0` decodes the
capture link straight to IP), except that its context with no tunnel path keeps the whole
fragment budget, so an untunnelled capture reassembles as under direct decoding; only the
tunnel contexts share it. Both engines inspect UDP for VXLAN or Geneve only on their
registered ports (4789, 6081). A UDP datagram
whose tunnel candidate was rejected is still delivered as UDP by both; the snapshot keeps
the rejection as a packet warning `tunnel_candidate_rejected:<reason>`.

The complete example `crates/stream/examples/custom_plugin.rs` registers an independent
UDP marker protocol without editing `runner.rs`. It is included in `--all-targets`
build/test gates. It demonstrates registration and provenance, not a production
network protocol. The current driver flushes bounded TCP windows into plugins;
a future continuously incremental/disksupported engine can reuse these traits but
must retain the same explicit history-boundary contract.

## Privacy and output ownership

Packet/stream payload export is off by default. Metadata can nevertheless contain
names, URLs, network identities, SNI, DHCP identifiers or sensitive application
information. Credential-bearing HTTP headers are omitted; this is not a universal
redaction system. PCAPNG decryption-secret bytes are not exported.

Normal CLI file output is no-clobber and uses a temporary file plus hard-link
publication in a trusted stable parent. A failed writer is not resumed. Hard-link
support is required; post-publication durability failures can leave an output
present. Inspect before retrying. Stdout/pipes can contain an incomplete prefix on
error and must not be accepted without successful final binding.

## Analytics verification

The Python SQLite projection adds time, tuple, session, protocol, application-
metadata and evidence relations without holding the whole log in RAM. The original
`.pcidx` format remains unchanged, with an added in-memory sorted time cache for
its verified immutable source snapshot.

Building the SQLite index validates the event chain and source packet claims but
sets `semantic_replay_verified=false`. `index verify` runs a trusted analyzer with
recorded config on the immutable source, rebuilds the projection, and compares all
canonical tables. Neither a file hash nor an index self-hash establishes semantic
correctness. Verification requires disk for a second log/database and a source
replay. Different plugin sets need an explicit compatible verifier; the provided
CLI verifier is for the built-in configuration surface, not arbitrary plugins.
