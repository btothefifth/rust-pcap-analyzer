# Search register observations

This guide is about Modbus. The points of DNP3 and IEC 104 stations have [one of their own](POINTS.md).

Use a snapshot to ask which observed Modbus requests wrote a particular
value. A match establishes the bytes sent. It cannot establish a device's
state. For the single-file example below, use a fresh workspace and the
default workspace binaries built by the [offline demo](../product/INVESTIGATOR.md).

```bash
root=$(mktemp -d)
ws=(python3 -B -m tools.desktop.workspace --workspace "$root/ws"
    --capture-root fixtures/semantics --bin-dir "${CARGO_TARGET_DIR:-target}/debug")
"${ws[@]}" import '{"path":"modbus_transaction_search.pcap","capture_point":"local"}'
pin=$("${ws[@]}" refresh '{}' | python3 -c 'import json,sys;print(json.load(sys.stdin)["snapshot"])')
query='{"operation":"write","address":100,"value_gt":2500,"server":"192.0.2.2","server_port":502,"unit_id":1,"vlan":10}'
"${ws[@]}" search-transactions "{\"snapshot\":\"$pin\",\"mode\":\"complete\",\"where\":$query}" > "$root/page.json"
ref=$(python3 - "$root/page.json" <<'PY'
import json, sys
page = json.load(open(sys.argv[1]))
assert page["counts"]["matched"] == 3
assert page["counts"]["evaluated_with_undecoded_regions"] == 3
print(json.dumps(dict(snapshot=page["snapshot"],key=page["rows"][0]["analysis_key"])))
PY
)
"${ws[@]}" open-job "$ref" > "$root/evidence.json"
```

The three matches come from FC6, FC16 and the write half of FC23.
Two other sessions have missing and conflicting bytes. A third uses a port
that does not say which side is the server, so its messages have no known
role (`message_role_unknown`). All 14 sessions were evaluated. Coverage is still incomplete. Follow the row's
`value_reference` and `address_reference` in the verified replay bundles
to see how the item was decoded. A read with no usable request can have
a value and no address. See the [predicate reference](TRANSACTION_PREDICATES.md).

Each `open-job` result holds a whole session. Add the row's `bundle_sha256` to
the request to get that one transaction. A busy connection can be too large for
the desktop's 8 MiB responses otherwise.

## Search in the desktop

Open **Investigator → Find register activity**. All fields are optional.

- **Look for** picks what a row is. **Register values** has one row per register
  or coil that was read or written, and can compare its value. **Requests and
  replies** has one row per request. It also covers rejected and unanswered
  requests, bit reads, mask writes and other functions.
- **Device** takes a [name](../product/TOPOLOGY.md#name-a-device) or an IP
  address. It matches the Modbus server.
- **TCP port** limits the search to connections with this port at either end. Give
  it if a device speaks Modbus on another port than 502. Its registers are found once the
  workspace [knows that port](../product/INVESTIGATOR.md#devices-on-other-ports).
- **Address** counts from 0. For requests it matches any request whose range
  includes the address. **Value** is the raw register value. Both also accept
  hexadecimal, such as `0x1f4`.
- **Outcome** says [what became of a request](#what-became-of-a-request). **No reply** finds those
  that nobody answered until their connection ended, and those that still waited when the recording did. Each
  row says until when, and how long nothing came.
- **Matched by order** marks a reply from a client that sends every request with
  one transaction ID. It is the first reply after its request. If packets are missing, or a
  request got no reply, the other exchanges are still matched, but the reply is not verified.
  The [pairing rules](../streaming/CONTRACT.md#transactions) say what this cannot rule out.
- **Reply not verified** marks a reply that [may belong to another
  request](#how-sure-a-reply-is). Then the row says what the reply does, and that it is not sure whose it
  is. The address of a value that was read is only possible too. The result says how many there
  are. **Reply match** shows only the verified ones, or only the others. Both leave out
  requests without a captured reply.
- **From** and **Until** are UTC times, written as the date and time in the empty
  fields show. The end is not included. **From and until are for** says which message they test:
  - **The message shown** is the request of a value that was written, and the reply with a value
    that was read. Under **Requests and replies** it is the request, or the reply where that has
    a row of its own. This is also the time at the start of each row. So a reply is found by
    its own time, even if its request came before the period or was not captured.
  - **Its request** and **Its reply** test that message, whatever the row shows. A row without it cannot be
    tested, and the page counts it. So is one of a long connection whose two messages were [decoded
    apart](#long-connections). The page says so. Search for the message shown to find each by its own time.

Rows are in time order, 25 per page. **Show evidence** opens the one transaction
with its packets and checks. A long connection is decoded in parts, and the page
counts those. Above the rows, the page says how many sessions or parts it
searched and what is missing: sessions not decoded, too large or damaged, lost
packets, absent capture files, or messages that a filter could not test. Choose
**Decode and search again** to decode waiting sessions. A long run stops at its
limit and keeps what it has done, so choose it again to continue. A large capture
can hold hours of decoding, so name a device and a time first. **Search as
sent** shows the request for use with the commands above.

## How sure a reply is

Modbus does not say which request a reply answers beyond a number that clients use again. So the
workspace keeps two facts of every row, and all screens, exports and rules use the same two.

| `association` | Meaning |
| --- | --- |
| `verified` | The capture has the start of the connection and everything that was sent before this reply. The reply answers this request, by its number or by the order of a client that waits for each reply. |
| `candidate` | It fits this request, but it could answer another one. Something before it is missing, another request with the same number got no reply or two, or its time is earlier than that of the request. |
| `ambiguous` | Several requests or replies fit, and none is chosen. |
| `none` | There is no reply, or a reply without its request. |

`pairing_reason` says why, in words that all programs share. One that does not know a reason refuses the row.

`framing` is `candidate` if packets before the message are missing. Then it is also not certain
that a message begins there, since the bytes could be the middle of a longer one.

- A candidate is shown and can be searched, and nothing else rests on it. The
  [timeline](../product/PROCESS_TIMELINE.md#values-that-are-not-verified) keeps its values apart
  and does not name it an acknowledgement. A [baseline](../product/BASELINES.md) leaves it out
  unless a rule asks for candidate alerts. An [answer](../product/QUESTIONS.md) marks it.
- Where a file of a rotation is missing, or a packet fits several connections, the connection is [cut](../export/CONTRACT.md#how-replay-treats-missing-observations). A request
  without a reply before the cut is `unresolved` and not `open`, as is a reply without its request after it.
  All later replies are candidates. The same holds if the clock was set back by more than a second from one file to
  the next, or two files are in the wrong order, unless the next packet of the connection has
  [exactly the next numbers](../index/CHAIN.md#a-clock-that-was-set-back).
- A reply that was captured more than a second before its request is a candidate (`response_time_before_request`), also if all
  numbers fit. The clock was set back between them, or files are in the wrong order. A device that begins each connection with
  the same numbers can have sent it in another one. The pairs before and after it are as certain as any other.
- A pause does not end a connection. A reply can come hours after its request, also in a later file, if the numbers of its
  bytes [go on where the connection was](../index/CONTRACT.md#silence-of-a-tcp-connection). If they go on after a hole, a
  packet is missing, and the later replies are candidates. If the program had to stop following a
  silent connection, the request is `open`, and `no_reply` says `not_followed`.
- After a lost packet all later replies in the connection are candidates, since the lost bytes may
  hold another request with the same number. The replies before it stay verified. If it is not known
  where bytes are missing, or two packets contradict each other, the whole connection has only candidates.
- A connection that was open before the capture began has no verified reply at all.
- Some clients send every request with one number. After a request without a reply, nobody can say
  whether the device left out that reply or is one reply behind from then on. So the request is
  `ambiguous`, and all later replies with that number are candidates for the request right before
  them. If the device is one behind, each of these values belongs to the request before.
  - Requests that overlap are not matched. If one of the replies does not fit its request, for
    example because it has another number of registers, none of them is matched. The same is so if replies
    to requests that overlap do not fit them one for one.
  - A client that always has several such requests under way looks the same once the capture ends or
    a reply is missing. Its candidates are then wrong.
- In a [long connection](#long-connections) the parts are decoded one by one. Each gets from the packets
  before it where its first message begins and which requests still wait for a reply. So its replies are
  as sure as if the connection had been decoded whole.
- Verified says what the capture shows. It does not show that a device applied a write.
- Verified by order rests on a device that answers each request at most once. Assume that two
  requests with one number wait at the same time, and the device answers the first one twice and the
  second one not until much later. Then the count is right, and the late reply is matched to
  the next request with that number. Nothing in the capture shows it. If there is one reply too many,
  no reply with that number is verified.

## What became of a request

`outcome` says no more than the capture shows, and `reply` says what the reply does, whichever request it
belongs to: `accepted`, `exception`, or null if there is none.

| `outcome` | Meaning |
| --- | --- |
| `answered`, `exception` | The reply is verified. It accepts the request, or rejects it. |
| `candidate` | There is a reply that fits, but it could answer another request. `reply` tells what it says. |
| `open` | There is no reply up to the end of what is recorded. Nothing is missing, and the connection had not ended. |
| `unanswered` | There is no reply, nothing is missing, and the connection ended after the request. |
| `no_response_expected` | The request asks for none. |
| `ambiguous`, `unresolved` | Several messages fit, or something is missing that could have the reply. |
| `answered_later`, `asked_earlier`, `no_request` | The other half is in another part of a [long connection](#long-connections), or not in the capture. |

- A connection ends when both sides closed it, or when one broke it off and no byte before that is missing.
  The end of a file, of a part or of the recording is no end, and neither is silence.
- Nothing is missing means nothing in the whole recording. One of these can have the other half of a message, and then
  the outcome is `unresolved`:
  - A missing file, also if it belongs to another [input](../product/RECORDER.md#limits) of the same recorder, or if somebody removed that input.
  - A time in which the [recorder stood still](../product/RECORDER.md#when-the-recorder-stood-still), if its files say more than that
    nothing came.
  - Another session between the same two ends that can be the same connection. That is so in two inputs of one recording,
    because a new input begins without the connections of the last one. It is also so if the clock was set back between the
    files of the two sessions, because then they can be in the wrong order.
- A later file can turn `open` into anything else. The snapshot of today keeps saying `open`.
- `no_reply` in a result says of each `open` or `unanswered` request of the page until when nobody replied
  (`until_ns`), how long that was (`waited_ns`), and what came then (`until`): `connection_end`, `recording_end`,
  or `not_followed`, if the index stopped following the connection there. If the clock was set back while the
  connection was open, `waited_ns` is null, because the times do not tell how long that was. `recording_end` is
  the time of the last packet by the last clock.
- To find all requests without a reply, ask for both words, as the desktop does.
- `unanswered` is a statement about the capture. It does not say that the device got the request. If the client
  breaks off the connection, a reply can still be on its way. It then belongs to no connection, and the search
  counts its packet under [`left_out`](#what-is-in-no-session) and is incomplete. A reset that does not say
  what its sender had got also hides that the capture lacks a reply just before it.
- A row of a reply keeps what its bytes say. If they refuse, its `outcome` is `exception`, whichever request that was.

## Candidates and coverage

The workspace CLI and the authenticated desktop POST routes
`/api/workspace/search-transactions` and `/api/workspace/open-job` share one
service. Provide a snapshot and optionally these inputs.

- `selector` narrows the candidate list using the snapshot's session records.
  It accepts an input ID, a `capture_point`, a list of session IDs
  (`sessions`), exact packet `scope`, endpoint `tuple`, either endpoint's
  `address` or `port`, or half-open `time_ns` bounds as two decimal strings.
  A session it leaves out does not count towards coverage. Repeated segments of one session have
  cumulative counters. Unknown packet times keep the session eligible.
  A port selection sets `narrowed_by_port_rule`. Without one, every TCP port
  remains eligible regardless of the application probe.
- `relation` selects what `where` tests and what a row is. `items`
  (default) has one row per register or coil. `exchanges` has one row per
  request with its response, whatever the function, and one per response
  without a request or with one that is [far before it](#long-connections). Use it to find an
  unanswered or rejected request, a diagnostic function, or which client spoke to a server.
  `points` has one row per [point of a DNP3 or IEC 104 message](POINTS.md).
- `where` tests individual rows. Conditions are evaluated after
  candidate selection. Interpretations have their own relation keyed by
  wire item and map version. They do not overwrite addresses or values.
- `available` (default) uses verified local results only. `complete` runs
  missing sessions within budget. A coverage record names each session,
  epoch, revision, analysis key and receipt set. Missing results are pending,
  older projections with different analysis keys are stale and failures
  carry a reason. The next file of a rotation makes only the sessions with
  packets in it pending, and of a long one only the parts at its end. Both modes report a decode that failed earlier as
  `unavailable`, and `complete` tries it again. Counts cover the query before paging. Missing predicate
  values are counted separately from undecoded regions. `counts.parts` says how
  many candidates are parts of long sessions.
- `missing_members` has the files that the recorder wrote and the workspace lacks, as far as they concern the
  search. That is so if one lies in the chosen time or next to it, or if a connection of the answer goes into it or
  comes out of it (`sessions`). If nobody can tell, it counts. Each has the `file` name and the `number` that
  the recorder gave it, and `member`, its place in the import. Any of them makes the answer incomplete.
- `recorder_pauses` is there only if a [recorder stood still](../product/RECORDER.md#when-the-recorder-stood-still) between two of
  its files and that concerns the search. That is so if it lies in `time_ns`, or anywhere if no time was chosen, or if a
  connection of the answer was open then. A search that names `sessions` hears only of those that concern them.
  Each has the times `from_ns` and `until_ns`, a file before it (`after_file`) and one after it (`before_file`), and the `input` of the
  second one. `because` says how it is known, and what else can look the same:
  - `stopped` is true if the recorder stopped for sure. Then the answer is incomplete with the reason `recorder_stopped`.
  - If it is false and `because` is `recorder_times`, somebody can have set the clock instead. The answer is
    incomplete with the reason `recorder_stopped_or_clock_set`.
  - With `longer_than_usual` a quiet network looks the same. The pause is then named only if it lies in the chosen time, and it changes no
    other word of the answer.
- `include_sessions` set to false leaves out the coverage records (`sessions` is then
  null). The counts and reasons stay. A search of thousands of sessions needs it, because
  a result holds at most 16 MiB, and 8 MiB through the desktop.
- `limits` defaults to 512 candidates, 4096 output rows, 64 replay jobs
  and 60000 milliseconds. Its keys are `candidates`,
  `rows`, `replay_jobs` and `time_ms`. A spent allowance
  yields incomplete coverage and identifies the exhausted dimension. If more
  rows match than `rows` allows, the first ones in the requested order are kept.
  Time is
  checked between candidates and by the replay worker at its checkpoints.
  A session or part too large for one replay is `unavailable` with the reason
  `replay_limit`. The others are still searched.
- `page_size` defaults to 100 and is capped at 200. Pass `next_cursor` back
  as `cursor` with the same query. A changed snapshot, projection manifest or
  session coverage requires a restart.
- `order` sorts all matches before paging. `session` (default) follows capture
  point, epoch, revision, session, first frame, item ordinal and row ID. A row ID names
  the message by the packet and the place of its first byte. It stays the same when later files
  come, when the connection is divided in another way and when a later version decodes it. Only a
  missing file that comes after its followers changes the IDs behind it, because the
  connection does not begin again there any more. `time` puts the oldest message first and
  `latest` the newest, by [`time_ns`](TRANSACTION_PREDICATES.md#fields-and-literals). Rows without a time come last.

The cursor binds the available sessions, including changes after eviction.
Pass the cursor through unchanged.

## What is in no session

A search reads the TCP sessions of a snapshot. The files can have more, and the chosen time can have
less. `left_out` says so for the same selection, and makes the answer incomplete if there is any of it:

- `packets` with data that belong to no session, though they could have messages this search is about.
  `packet_reasons` counts them by the [reason of the index](../index/CONTRACT.md), and `first_time_ns` and
  `last_time_ns` say when they were sent. Most often a device went on after a reset, a port was used again and
  the start of the new connection is not in the capture, or the recorder kept only the first bytes of each
  packet.
- `packets_not_examined`: a file has more than 200,000 packets or 256 MiB without a session, or they are of more
  than 65,536 conversations. Packets of protocols that never have such messages, for example PROFINET, GOOSE and IGMP, do not
  count towards this. If there are more than 20,000 of them, the first ones say what the others are.
- `files_not_examined`: the time of the search was over before it came to these files, or a file is not the one
  that was imported.
- `udp_sessions` that look like the protocol, by their port or their first bytes. If you chose their `port`,
  those that could be Modbus count too. If the other end has the port of a known service, such as DNS, a session does
  not count. A VXLAN or Geneve tunnel that this program could not read always does. Only TCP is decoded.
- `not_recorded`: stretches of at least one minute of `time_ns` in which none of the selected captures has a
  packet of a session or with data, or all of `time_ns` if it lies in such a stretch. An end that `time_ns`
  leaves open, by a number far outside of all captures, says nothing. If no capture belongs to the selection, this
  is all of `time_ns`, and both ends are `null` without one. If a capture has no times at all, or a file is one of
  `files_not_examined`, this is empty.

A packet counts if a port or an address is one of this search: the usual port of the protocol, one that
[was given to it](../product/INVESTIGATOR.md#devices-on-other-ports), the chosen `port`, or an end of a session
that looks like the protocol. Its ends are those inside of GRE, PPP in GRE, VXLAN, Geneve, MPLS, IP in IP and
authentication headers. It also counts if too little of it is there to see its ends, or if it is in a tunnel this
program cannot read, such as PPPoE and ERSPAN. A later fragment of a packet does not say what is in it. It gets the
ends of the last first fragment with its addresses and number, from the same interface and VLAN and within a minute,
and counts if there is none. Numbers repeat, so these can be those of another packet. ARP, ICMP and encrypted packets
do not count. A packet that was sent again after the end of its connection does, though nothing is missing then.

The reasons are `packets_without_session`, `udp_not_decoded` and `time_not_recorded`. What the recorder itself did
not get, for example because it was too slow, is in no file and so is not here. A capture that is
[damaged](../product/DEPLOYMENT.md#when-a-stored-file-is-damaged) is named in `damaged_inputs`, with the reason
`input_damaged`. The files of one
[rotation](../product/ROTATED_SESSION.md) count as one recording here, and so does a single file: a
quiet hour in it was recorded. Where the recorder stood still between two files, `recorder_pauses` says so. A timeline and the quality view do not have `left_out`. A [baseline](../product/BASELINES.md#what-counts-as-covered)
does not cover the times of those that can have a message of its server, and has each later fragment of that server
among them. The `scope` of the selector is not applied to packets without a session.

## Long connections

One replay holds about 2,000 polls of one register. A longer connection is divided
into [parts](../export/CONTRACT.md#parts-of-a-long-session) of about 600 polls of one
register, or 50 polls of 125 registers. In a rotation, such as the files of a recorder, a Modbus connection is divided
as soon as it has more in it than one part, because it is decoded again when it goes on in the next
file. Each part is one candidate with its own coverage
record, which names its first and last packet in `part`. A search with `time_ns`
decodes only the parts that can overlap that time. It returns every row of those parts. To
get only the rows of that time, also test `time_ns` in `where`, as the desktop does. A row tells `request_time_ns`
and `response_time_ns` only if one part has both messages. Otherwise a test of the other time is unknown, and
a wider `selector` finds no more rows.

- One helper decodes about 1,100 polls of one register a second, or 640 of 10 registers, and four about
  three times as many. See the [measurements](../STATUS.md#several-replays-at-a-time).
- Candidates that look like Modbus come first: port 502 or a [known other one](../product/INVESTIGATOR.md#devices-on-other-ports) at either end, or a first
  message that reads as Modbus. A long connection without either is most often a
  file transfer. It stays `unavailable` with the reason `no_modbus_sign` unless
  `selector` names its `port` or its session ID.
- Every message has one row, with the same ID as if the connection had been decoded whole. A part
  shows its own packets and at least 32 after them. A reply that comes later has a row of its own
  (`role` is `response`), and that of its request says `answered_later`. So a request is `open` or
  `unanswered` only if the whole connection has no reply to it, and `unanswered` also in a part that
  is long before the end.
  - If the part with the reply still shows the request, the row of the reply has everything:
    both times, the address and how sure the match is.
  - Otherwise its `outcome` is `asked_earlier`, and the addresses of its values are not known there.
  - If packets are missing, or several requests with the same number wait, nobody can say
    whether a request got a late reply. Its `outcome` is then `unresolved`. In the whole
    connection, or in a part that shows the other requests too, it can be `ambiguous`.
  - Count requests by `role: request`, or replies by a `reply` that is not null. Either way each one
    counts once.
- A part cannot see all of the connection. So these things can differ from decoding it whole:
  - Some replies are [not verified](#how-sure-a-reply-is) although they would be in the
    whole connection: those for which an earlier request with the same number still waits, and all
    of a part that begins inside a message, or where packets were captured in another order than
    they were sent. That happens if a connection has no quiet moment within 64 packets, for example
    because the device answers nothing for a while.
    [`start_unverified`](../export/CONTRACT.md#parts-of-a-long-session) says why a part has no known start.
  - The other way round, a reply can be verified in its part and only a candidate in the whole
    connection. This is so if the part ends before a loss whose place is not known, or before two
    packets that contradict each other. It is also so if a later request or reply with the same number makes the
    order unclear.
    Everything before the reply was captured, so it is right, but for one case: a device that replies twice to a
    request. The second reply looks like the one to the next request with the same number, until the part ends.
  - Matching by order rests on the messages of one part. A contradiction in another
    part does not show there.
  - A message sent again more than 32 packets later can be listed a second time,
    without a match. So can a request that a merged capture holds more than 32 packets
    after its answer. In a part without a known start, the `outcome` of this second row can be
    `open` or `unanswered`, although the first one has the reply.

## Several at a time

A search in the mode `complete`, a [baseline](../product/BASELINES.md) and
[decoding in advance](../product/RECORDER.md#decode-in-advance) use one helper program for
each processor core, and at most four. The desktop, `tools.desktop.workspace` and
`tools.desktop.follow` take another number with `--decoders N`, from 1 to 16. With 1
everything runs in the program itself.

- The answer is the same with any number. A helper only decodes what the search needs
  next, in a scratch directory. The search takes the rows in its own order and keeps them.
  If a helper fails, or if it runs another version of the program because the files were
  updated meanwhile, the search decodes that session or part itself.
- The default counts the cores that the program may run on. It does not know a limit on processor
  time, such as a container can have. Set the number there.
- Each helper takes 100 to 300 MB of memory for usual traffic, and up to a few GiB for the largest
  replays. It ends one minute after the last work, and at once when the search is cancelled
  or the program that started it ends.
- If a person asks for something while a recorder is decoded in advance, the helpers finish what they
  have begun, and the decoding takes it later. They stop if there is no space for both, or if a search
  has waited for them for a second. They also stop for everything but looking, searching and opening
  evidence, such as a refresh, a baseline or the removal of old data.
- Each result made ahead needs 144 MiB of the disk budget while the search runs. If there
  is less, fewer are made ahead or none. Old results make room for them, but rows do not.
- See the [measurements](../STATUS.md#several-replays-at-a-time).

## Rows and their evidence

The evidence of a message is every byte that says something about it, with its packet. For one poll of
one register it takes about 50 KB, and its packets take less than 200 bytes. So a search does not keep it:

| | A row | Its evidence |
| --- | --- | --- |
| Made | When a search or a recorder decodes the connection | When you open the row, save it in a case, or ask about it |
| By | One program, `pcap-bundle rows` | Two other programs. Python code that shares nothing with them checks it against the packets |
| Kept | In the index of the search | Until the workspace needs the room, or for as long as a case has it |

- A row names its evidence with a digest, although nobody has written that evidence yet. If what is made
  later has another digest or gives another row, it is refused with `reproduction_mismatch`, and nothing of
  it is kept. The other connections stay as they are.
- **A row in a list has not been checked by the second program.** That happens when you open it. A
  case, the timeline and each message that an [answer](../product/QUESTIONS.md) cites are made from the evidence
  and compared with the rows. So are the connections behind each `alert` of a [baseline](../product/BASELINES.md#read-a-result). A
  list, a count, a `candidate_alert`, and what the [quality view](../product/QUALITY.md) and the topology say about
  lost bytes and services are not.
- Evidence can only be made by the programs that a snapshot names. **After an update of the programs the
  rows of an earlier snapshot are still shown, but they no longer open** (`pinned_executable_mismatch`).
  If the new version has another format of rows, a search in that snapshot is refused as well (`projection_mismatch`).
  Refresh, and search in the new snapshot. Saved cases and pinned results do not depend on it.
- `verify-workspace` [makes the evidence of some rows again](../product/DEPLOYMENT.md#check-a-workspace) and compares.
- If `pcap-bundle rows` fails, the search takes the longer way through the evidence, and says what is wrong
  if that fails too.

## Storage and rebuilding

The local SQLite file `investigation/search.v1` is disposable. Each view
identifies the snapshot, analysis options and row builder. A transaction
commits the coverage, wire rows, exchanges, interpretations, findings for the
[quality view](../product/QUALITY.md) and manifest together.
Cancellation rolls that transaction back. The database has a 1 GiB limit.
It retains up to eight views and 16,384 results in each. The space holds
about 400,000 polls of 10 registers. Rows stay when their view is gone, because a later
snapshot can have the same ones. Only those of a connection that has gone on since are
dropped. A full database gives up its oldest entries. If the current
search needs all that is left, it stops with `projection_bytes` in `exhausted`.
If the workspace has no room for an operation even after it removed all replay results, it
removes `investigation/plans.v1` (see below) and then this file too.
Rebuilding decodes the captures again. A backup leaves the file out. Until a complete search has run
again, the quality view counts the connections as `not_replayed`, and `available` searches find nothing. If
the file is damaged, whoever finds that [makes it again](../product/DEPLOYMENT.md#what-needs-no-repair): only the rows
of one connection if it is clear that no others are wrong, and otherwise all of them. The connections are then
decoded again by the next complete search.

The file also keeps a short outline of the rows of each session or part: which devices,
addresses, functions and outcomes they have, and between which numbers their values and times
are. If that shows that no row can match, a search does not read the rows. The answer and its
counts are the same. So a rare event is found much faster than something that every part has.
See the [measurements](../STATUS.md#searching-decoded-traffic-again).
An outline has its own checksum and names the rows that it is of. If it is missing or does not
fit, the search reads the rows and makes it again. Rows that a search leaves out are not
checked for damage by it. The next search that reads them does that.

To divide a [long connection](#long-connections), a program reads all its packets. The file
`investigation/plans.v1` keeps the result, and where to go on. So after a new file only that file is read.
See the [measurements](../STATUS.md#dividing-a-long-connection-that-goes-on). This file is disposable too. It takes
at most 64 MiB, and the connections that have not changed for the longest time go first. An entry counts only for the same files, by
their receipts, and for the same native program. If it is missing or damaged, the packets are read again.
Evidence does not rest on it: before the first message of a long connection is opened or saved in a case, the
workspace reads all packets of that connection itself, once for as long as it is open.
`verify-workspace` [divides some connections again](../product/DEPLOYMENT.md#check-a-workspace) from their
first packet and compares.

With the workspace closed, deleting the projection leaves the receipts,
cases and results intact. Rerun the same selection to rebuild from those
inputs. A cursor remains valid when the rebuilt manifest and coverage match.

This is the local profile. The existing event analytics schema is unchanged.
No external search service is needed.
