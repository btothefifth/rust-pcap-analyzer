# Changelog

## Unreleased — workspace refactor and cleanup

- The [check of a recorder](docs/product/READINESS.md#run-the-check) compares every message and every point of Modbus, DNP3 and
  IEC 104 with a list of what was sent. Before, it did so for Modbus polls only, and had no IEC 104 traffic. It counts apart what is
  right, uncertain, falsely certain, wrong, missing, there twice and sent by nobody, and names the first ones. Each packet is
  also compared in time, lengths and bytes, and each session in packets and bytes. New are the profiles `dnp3`, `iec104` and `three-protocols`.
  With a real recorder TShark reads a sample of the files as a second reader, if it is installed.
  The receipt is `pcap-evidence.qualification-receipt.v3`: `polls` is gone from `offered` and `compared`, and `messages`, `points`, `records`,
  `sessions`, `packets_given_back`, `second_reader` and `because` are new. A real recorder without Modbus could be `passed` before.
  Now it is `not_qualified` at best, because nobody has a list of its sessions. The owner can name `dnp3_ports` and `iec104_ports`.
- That check notices [every wrong member](docs/product/READINESS.md#what-is-said-of-each-message) of a row and of a session, and a test fails if a
  schema gets one that nobody compares. The words `open`, `unanswered` and `unresolved` are not taken for one another. After a loss the
  search must still name a pair as possible if both halves are there. Messages are looked for in other connections too, in at most 5,000 of them. TShark must have compared nine
  tenths of what it can show, in all files of the sample. In a long run [a random sample](docs/product/READINESS.md#how-much-is-compared) of the messages is
  compared, and the receipt and the names of the checks say so. The lists of what was written are part of `--disk-budget`, and are compressed. New in the
  receipt are `messages_compared`, `certain_pairs`, `bytes_of_the_lists`, `points` in `offered` and more counts in `sessions`. `seconds_to_compare` says what took how long.
- That check takes no right answer for a fault any more, and lets fewer wrong ones pass. A lost file in which a connection said nothing divides it in two sessions, and
  after one the search may say `unanswered`, `open` or `unresolved`, as far as the packets show it. The packet that has a value is compared exactly, and in the
  profiles `dnp3`, `iec104` and `three-protocols` long messages come in several packets. Digests have to be there or not, have their form and belong to one thing only.
  [What is not checked](docs/product/READINESS.md#what-is-said-of-each-message) is listed. A message on a connection where nobody sent one has a check of its own, which says
  if only a part of these connections was asked. TShark is held against the ends, the times and all else that it shows, and a direction on which the two never agree is
  a difference. New in the receipt are `share_of_ids`, `directions`, `protocols_without_a_message` and `members_not_compared`. `SIGTERM` ends the check like Ctrl-C: all its programs stop
  and its folder goes. An unexpected error while it compares gives a receipt that is `failed`.
- The `offset` of a [point](docs/search/POINTS.md) names a byte of the packet in `first_frame`, also if a later part of the message was captured before its beginning. Before, it named one of another packet.
- If a power failure leaves `.owner.lock` in a workspace without content, the next command
  [takes the workspace over and tidies up](docs/product/DEPLOYMENT.md#recover-from-an-interrupted-run).
  Before, every command stopped with `workspace_busy` until the file was deleted by hand.
- One damaged file no longer stops the whole workspace. The [other captures](docs/product/DEPLOYMENT.md#when-a-stored-file-is-damaged)
  can be searched, new ones can be imported and recorders go on. `status` and the desktop say which capture is damaged, which
  files and times, and what to do. Each answer that lacks it names it in `damaged_inputs`, and a search is then incomplete with
  the reason `input_damaged`. Nothing can be removed as long as something is damaged.
- `repair-input`, or **Repair** in the desktop, brings a damaged capture back from its original and makes its index again. A
  file takes its place only if it has exactly the bytes from the import. If the original was moved, name the file, its folder or the
  `recorder.json` of its recorder.
- A capture that nobody has read as it is now is `unchecked` in `status`, and each answer that rests on it names it in
  `unchecked_inputs`. This is so for a while [after this update](docs/product/DEPLOYMENT.md#when-a-stored-file-is-damaged) and after
  a copy of a large workspace. Each request reads up to 256 MiB, and `verify-workspace` reads all.
- Damaged decoded rows, search catalogs, divisions of long connections, names of captures, records of replays and most records of
  snapshots are made again without help.
  Before, somebody had to delete them. `made_again` in `status` counts how often that was needed. A damaged note of the
  program counts as absent. A damaged register map stops only the evidence that is read with it, and not the workspace.
- If a capture contradicted its record once, its evidence stayed refused with `source_quarantined`, also after the right file was back.
  Now a check that finds the file right ends that, for example by `repair-input` or `verify-workspace`.
- If all inputs of a workspace were removed, its last snapshot can be discarded too. Before, a capture whose record was damaged could
  not be imported again if it was the only one.
- `discard-snapshots` no longer deletes labels. Every revision of them stays, and so do the register maps and the ports of
  devices. If the last snapshot goes, the next one has them again. Before, labels that no remaining snapshot had were lost for good.
- After an owner of a workspace was killed, a helper that was just starting could keep the workspace for a moment, and the next command
  stopped with `workspace_busy`. A helper now ends with its owner from its first moment, and the next command waits up to 5 seconds
  for what the owner started. Ctrl+C ends that wait.
- After this update, refresh the workspace once. Searches, the quality view, the topology, sensor comparisons and baselines of
  earlier snapshots ask for that (`projection_mismatch`). Pins and saved cases stay as they are.
- "No reply" now says until when. A request without a reply is `open` if the connection had not ended when the recording
  did, and `unanswered` only if both sides closed the connection after it or one broke it off, with nothing missing. A search
  gives until when nobody replied, and how long that was (`no_reply`). This also holds in the parts of a long connection:
  `later` of a part says if the connection ended while a request waited. If the recording goes on in a later group of files,
  the end is `group_end`, and not the end of the recording. Before, everything that the recording did not
  follow to an answer was `unanswered`, also at the end of a file that is still being written.
- A request is `unresolved` if anything shows that its reply can be missing or hidden: a later packet without data whose number
  is behind a gap, the packet with which the client closes or breaks off the connection, or a damaged message that others can
  lie in. The same holds before a reset whose number is not the one that was due, because the other side may have ignored it.
  Before, such a request could be `open`, `unanswered` or, for the reply, `no_request`.
- What a reply says and which request it belongs to are two statements. If a reply only fits, the `outcome` of the request is
  `candidate`, and the new `reply` says if it accepts or rejects, or is `unclear` if nobody can read what it says. Before, a request could be `rejected` or `answered` by a
  reply to another one. An answer to the question about writes says for the request, the reply, the number of
  writes and the search each how sure it is. A write that was seen is certain even if its reply is not. Before, one word stood
  for all, and the number was `verified` although nobody had checked that there are no more.
- An `alert` of a [baseline](docs/product/BASELINES.md#read-a-result) now rests on evidence that a second program made again: every
  connection that can have a message with its key, in the baseline and in its time. If there are more than 256, if the time is over,
  or if one of them was not decoded, the rest are `candidate_alert`, and `checked` says how many were read. Before, alerts rested on the rows of a search.
- A search names a missing file of a recorder only if it lies in the chosen time or next to it, or if a connection of the answer
  goes across it, and gives the name and the number of the recorder. Before, one missing file made every search in 1,024 files
  incomplete, with a number that counted from the start of the group.
- A search is `incomplete` if a missing file covers a part of its time. The files beside the gap tell which time that is, and
  if nobody knows, the file counts.
- A case with a timeline of another version of the program opens if this version finds the same rows, values, times and changes in
  its packets. Only the reasons of a row can have other words, and the desktop then says so (`timeline_rebuilt`). Before, no such case opened.
- All programs share one list of the reasons of a pair. One that meets an unknown reason refuses it. Before, every
  reason that did not end in a certain word counted as certain.
- **Formats.** New versions: `transaction-row.v2`, `modbus-exchange.v2`, `point-row.v2`, `search-result.v3` and `v4`,
  `evidence-export.v2`, `investigation-answer.v2`, `anomaly-run.v2`. These can have `damaged_inputs` and `unchecked_inputs`, except the
  last, which has a damaged capture among its missing files. A timeline and a topology keep their layout, and only one that has to name
  such a capture is a `process-timeline.v2` or a `topology-export.v2`. The names of messages and rows do not change, except those of DNP3 and IEC 104 points: `offset`, which is part of the name, is now the place of the first byte of the message. It was that of its first field, up to three bytes later. Rows are made again at the next
  search of a refreshed snapshot, and an earlier program does not read them. Cases, answers, exports and runs of an
  earlier version still open and keep their words. The folder `health/` in the workspace is new, and so are a digest in the notes on
  replays, recorders and the last cleanup, and the file `analysis-noted` beside the record of a replay. An earlier program does not need
  them, and its `verify-workspace` leaves `health/` out. If it writes on such a note, that is no damage.
  What was kept of the parts of long connections is made again.
- **Schemas that were widened in place.** Until the first release a schema may take more than before under its number, if it still
  takes [all that earlier versions wrote](docs/adr/0002-compatibility-at-versioned-boundaries.md):
  - `session-replay.v1` can have `connection_ends`. Without it nobody looked at how the connections ended.
  - `transaction-projection-manifest.v1` can have `schema_version` 2.
  - `case-manifest.v1`, `evidence-link.v1`, `investigation-answer.v1`, `anomaly-run.v1`, `process-timeline.v1`, `quality-view.v1`,
    `replay-job.v1`, `search-coverage.v1`, `session-export-manifest.v1`, `session-parts.v1` and `transaction-projection-manifest.v1` can
    say in `later` of a part that the connection was `closed` or `reset`.
  - `quality-view.v1` and `analysis-diff.v1` can have `unchecked_inputs`.
  - `workspace-manifest.v1` can have `settings`: the labels, maps and ports of the last snapshot if that was discarded.
- A device that connects again from the same port keeps its messages. Before, a new connection whose byte numbers
  started within about 4 million of the old ones was left out as a whole, if the old one had not been closed. Now
  [the numbers tell](docs/index/CONTRACT.md#two-connections-with-near-numbers) which connection a packet is of. Only one that both can
  have sent is left out, for example behind packets that the recording lost, and the search then says `incomplete`. If a device always
  starts with the same number and its old connection was not closed, its new messages are there and not certain. The first packets of a connection that are captured a second time hide nothing any more, and one byte that a
  client sends to see if the server is still there, before its first question, no longer makes a search `incomplete`. An attempt to
  connect that nobody answered or that was refused ends no connection. What was imported
  before stays as it was.
- A pause no longer ends a TCP connection. A station that is asked every five minutes has one session, and a reply is paired
  with its request also after hours, in a later file and after a restart, if the numbers of its bytes
  [go on where the connection was](docs/index/CONTRACT.md#silence-of-a-tcp-connection). Before, each pause of more than two minutes began
  a new session, the request was `unanswered`, the reply had `no_request`, and all later replies were candidates. If a packet is missing
  before or after the pause, that is now noticed. At most 16,384 silent connections stay open; the one that was silent longest makes
  room and is named by the next one. What was imported before stays as it was, and connections that are open now go on.
- A long recording slows the desktop down less. After a new file, the list of sessions and a search read only the sessions
  of that file, and not those of all files again. To see whether there is space for a request, the server counts the files
  of the workspace twice and not seven times.
- The evidence of a DNP3 or IEC 104 value opens again if the point reported both `0` and `-0`. Before, it failed with
  `reproduction_mismatch`, because two programs did not agree which of the two is the lower one.
- Fewer replies are called `verified` that may belong to another request. These are now candidates or `ambiguous`: replies
  after requests that overlapped, if the replies to those did not fit them one for one; replies in a part of a long
  connection, if an earlier part had such a reply; confirmations in IEC 104 after a message with the same
  identifiers that is no command but could be refused; replies whose packets acknowledge nothing; and replies to
  a second request of which the capture lacks only the last byte. Before, each could have the address of another
  request. See [how sure a reply is](docs/search/TRANSACTIONS.md#how-sure-a-reply-is).
- In a long connection a request is no longer called unanswered beside its reply, if the client sent
  it once more in one packet with an earlier one that was lost, if the capture has its packets in another order, or
  if a DNP3 message to another station went on around it.
- A request is no longer called unanswered if its reply can lie in a missing file of a rotation, or beyond another
  [cut in the connection](docs/export/CONTRACT.md#how-replay-treats-missing-observations). Its `outcome` is `unresolved`, as is
  that of a reply whose request can lie there. In a long connection this also holds for the parts before the cut,
  and the replies in the parts after it are candidates.
- If the network delivers a packet of the handshake once more in a later part of a long connection, the exchanges
  after it are no longer missing in a search. They still are if the connection was cut before that packet, or if the
  capture does not have the first handshake.
- Packets of others with a wrong time no longer end a connection. It [ends](docs/index/CONTRACT.md#what-ends-a-session)
  after two minutes without a packet of its own. Before, one packet of anybody with a time in the future ended all of them, and so did
  the first packet of the next file of a rotation if it was a little earlier than the last one of the file before. Replies whose packets
  have times out of order are paired as others are, by what they acknowledge.
- A baseline no longer calls a time [covered](docs/product/BASELINES.md#what-counts-as-covered) in which a device sent
  Modbus outside of every known connection, for example after a reset. Before, a rule could say that a write had never
  happened although it was in the file (`unassigned_frame`).
- The desktop and the status of a recorder say when [no file has come for much longer than
  usual](docs/product/RECORDER.md#when-no-file-comes-any-more) (`silent`), how old the newest file is
  (`newest_file_seconds`) and which one is still being written. Before, a recorder that had stopped was only **Up to date**.
- What stops a recorder is said more plainly. The desktop explains why files of a recorder that was started again
  stay out. If a workspace has too many files, `workspace_disk_budget` has `"limit":"entries"`, and says to remove inputs and
  snapshots. Before, it asked for more disk space, which does not help. With 64 inputs, `input_limit` no longer asks for a smaller input.
- A run of **Analyze** gives its space back as soon as it ends. Before, imports and searches could be refused with
  `workspace_disk_budget` until somebody looked at the run. **Saved runs** begins with the newest run. Before, the order
  was random, and with more than 100 runs the newest could be missing.
- A DNP3 message with a short list of other objects, such as a poll for one class of events, is no longer reported as an
  incomplete file transfer (`depth_file_transfer`).
- A search is no longer called complete if the files have packets it could not read. It now counts [what is in no
  session](docs/search/TRANSACTIONS.md#what-is-in-no-session): packets that went on after a reset or were cut by the
  recorder, and messages over UDP. It also names the times without a recording. A search has `left_out` for it, also
  in the `coverage` of an answer, and `completeness` has `capture`. A process timeline names the connections of DNP3
  and IEC 104, of which it has no values. Before, both were silent about all of this.
- A connection that is quiet for some seconds is no longer cut because others sent 100,000 packets meanwhile.
  It ends after [two minutes without a packet](docs/index/CONTRACT.md#what-ends-a-session), and the number of packets
  only counts where they have no time. Before, a device in a busy capture fell into many sessions, and only the
  first replies were verified. What was imported before stays divided as it was. A new workspace with the same
  captures has the connections whole. An [input of a recorder](docs/product/RECORDER.md#limits) that sees very many
  short connections now holds fewer of them, and `pcap-index` stops after more than 262,144 connections within two
  minutes unless `--max-sessions` is higher.
- A search, a baseline and a recorder that decodes in advance make their
  [rows with one native program](docs/search/TRANSACTIONS.md#rows-and-their-evidence) and no longer write the
  evidence of every message. A row still names its evidence with a digest. Who opens it gets the evidence, checked
  against the packets as before and compared with the row. So a list can show a row that no second
  program has checked yet. `verify-workspace` checks some of them each time (`rows_compared`). After an update of
  the programs, rows of earlier snapshots no longer open. Refresh and search again.
- If `investigation/search.v1` is damaged, the quality view, the topology and an evidence export stop with
  `invalid_projection`, as a search does. Before, they read the replay results of the search, which a search
  no longer leaves. A backup leaves the file out, so run a complete search after restoring.
- After a new file of a recorder, only that file is read to [divide a long
  connection](docs/search/TRANSACTIONS.md#storage-and-rebuilding) that goes on in it. Before, all its packets were read
  again, so each file took longer than the one before. What is needed to go on is in the disposable file
  `investigation/plans.v1`. `pcap-session parts` has `--checkpoint` and `--resume` for it, and `verify-workspace`
  checks some divisions each time (`plans_compared`).
- A backup no longer has the journal that a stopped program can leave of a file that a backup leaves out.
- `storage` says [what each kind of data takes on the disk](docs/product/INVESTIGATOR.md#see-what-takes-the-space),
  what it can be made again from, and when it goes. The files of a recorder no longer fill a workspace of
  1 GiB or more so far that nobody can save a case any more.
- When a workspace is nearly full, a follower takes fewer files at a time. What it has is still published and decoded,
  and `follow-status` says why the last step or the decoding stopped. A late file without room no longer slows
  down the import of new files or keeps them from being decoded. An operation that does not fit, whatever is
  dropped for it, no longer drops anything.
- A quality view with `active_flows` works for busy and long connections. Before, it failed with
  `quality_stream_failed` if one window had about 40 polls or 4,000 packets. `pcap-stream` has
  `--no-protocols` for it.
- DNP3 and IEC 104 exchanges that repeat an identifier are [told apart by their
  order](docs/streaming/CONTRACT.md#transactions), as those of Modbus are. DNP3 has only 16 numbers, and IEC 104
  commands and test frames have none. Before, every request of a DNP3 connection with more than 16 polls
  could be `identifier_reuse`, without its response. A lost packet no longer hides the IEC 104 pairs before it,
  and DNP3 pairs before it are no longer marked as unsure. A response that was sent before its request had
  arrived is not taken for its answer.
- A damaged DNP3 or IEC 104 message counts like a lost one. A request is no longer called unanswered if the
  answer can lie in bytes that nobody could read, and exchanges that were complete before these bytes stay
  certain. An IEC 104 confirmation has to repeat the values of its command, and those to a request to every station
  (65535) are not taken for the confirmation of another one. A refusal is no longer always taken for one of an
  activation, and a DNP3 answer of a kind that the decoder does not know is one.
- `pcap-stream` calls a request unanswered only if the capture shows it. If the window ends before the answer,
  the reason is `response_may_lie_in_another_flow`. If a capture without the start of a connection
  shows that it lacks the first answer, it is `response_may_lie_in_transport_loss`, as in the other programs.
- `pcap-stream` reads all of a connection as DNP3 or IEC 104 if a part of it shows that protocol, as it
  does for Modbus. So a damaged first answer is reported without `--allow-port-hints` too. With that option, it
  no longer reads the bytes after a gap as another protocol if the connection has shown the protocol of its port.
- The points of DNP3 and IEC 104 stations [can be searched](docs/search/POINTS.md) in the desktop and with
  `"relation": "points"`: reported values with their quality and the time of the station, commands and what became of them. Their
  messages have evidence with a reference for each field, as those of Modbus. IEC 104 set point commands (types 48
  to 50 and 61 to 63) say in `select` whether they only reserve the output. Before, this was the highest bit of `qualifier`.
- The parts of a long DNP3 or IEC 104 connection are [as certain](docs/search/POINTS.md#coverage) as the whole
  one, as those of Modbus are. `pcap-session parts` gives them a `start` and `later`, whose text begins with the name
  of the protocol. A part that would end inside a message, for example between the fragments of a DNP3 answer, goes
  on to its end. Before, all replies after the first part were only candidates. A connection just below the
  limit for one replay with many values could not be decoded at all. An earlier program does not read these
  texts, and the kept divisions of long connections (`investigation/plans.v1`) are made again once.
- The [timeline](docs/product/PROCESS_TIMELINE.md#select-and-interpret-observations) of a device no longer needs a quality
  view of the whole capture, which there is only up to 4,096 connections and 1 GiB. Without one it has the
  coverage of its own connections, and names the `limit` in `inputs`. The map of devices counts only the
  sessions that its filters leave against its limit of 65,536. Before, a larger workspace had no map for any period.
- [Decoding in advance](docs/product/RECORDER.md#decode-in-advance) gets on while people work. Before, each request
  of a person stopped the helper programs, and what they had begun was lost. If somebody asked every second,
  dense traffic was hardly decoded at all until they stopped.
- In a rotation, such as the files of a recorder, a Modbus connection is decoded in [parts](docs/search/TRANSACTIONS.md#long-connections)
  once it has more in it than one part, which is about 600 polls of one register. Before, this began at about 2,000. So
  less is decoded again after each new file, and a row opens faster. For connections between these sizes, a
  search takes more replays of its limit, a few late replies get [other rows](docs/search/TRANSACTIONS.md#long-connections),
  the topology names the packet that opened them only if they were opened whole, and a group of Modbus messages with
  sensors can no longer be cited from a part. A search in the mode `available` does not see a whole replay of one. A follower
  decodes what it has once more after the update. Without one, run a complete search.
- The [topology](docs/product/TOPOLOGY.md) knows who opened a connection also if the capture has its normal end. Before,
  `pcap-history` left the last acknowledgement of such a connection out, so the topology only named the first observed sender.
  The digests of a [history](docs/history/CONTRACT.md) with such a connection are different now. Build it again.
- A recorder's description can say how many of the newest files the workspace [keeps](docs/product/RECORDER.md#give-up-old-files-by-a-rule),
  with `keep_files`. Older inputs are then removed by themselves, but not if a case, a pin or a saved result cites
  a snapshot with them. The folder of the recorder is never touched. Without the field nothing changes. An earlier
  version refuses a description that has it.
- An operation that writes to the workspace also needs its space on the disk and not only in the disk budget. Before, a
  nearly full disk stopped it in the middle, and a search could note connections as `replay_failed` for good.
- After 4,096 discarded snapshots a workspace refused to discard any more. Now it remembers only the last 1,000. A
  follower also forgot its notes at each step if more than 4,096 files waited, for example since when they wait.
- A session of Modbus, DNP3 or IEC 104 that is too long to open whole [opens in
  parts](docs/product/INVESTIGATOR.md#open-a-long-session). Before, the page only said that it is too long. The new
  command `session-parts` lists them.
- The desktop lists [the packets of any session](docs/product/INVESTIGATOR.md#look-at-the-packets-of-a-session), a page at a time,
  and shows the bytes of each. Before, a session without Modbus, DNP3 or IEC 104 showed nothing. The new commands are
  `session-packets` of the workspace and `pcap-session packets`.
- **From** and **Until** in the [register search](docs/search/TRANSACTIONS.md#search-in-the-desktop) test the message that a row
  shows: the reply with a value that was read, and the request of a value that was written. Before, they always tested the request. So
  a reply without a captured request was never found with a period, and neither was one whose request came before
  it. A field chooses the request or the reply instead, also for points. A search has the condition `time_ns`,
  and the orders `time` and `latest` follow it.
- Devices that listen on [other ports than usual](docs/product/INVESTIGATOR.md#devices-on-other-ports) can be named:
  in the desktop beside **Refresh snapshot**, with `refresh` and `ports`, or in the `decode` of a recorder. Before, no
  register of a Modbus device on another port than 502 was found. `pcap-session` has `--modbus-port`, `--dnp3-port` and
  `--iec104-port`. Snapshots, exports and cases have the member `ports` only if the ports are unusual. Read
  those with this version or a later one: an earlier one goes by the usual ports without a word. The kept divisions of long connections are made again once.
- [Commands to analog outputs](docs/DNP3_WORKFLOWS.md#application-workflows) of DNP3 (Group 41) are decoded with
  their value. Before, only those to binary outputs were, and the rest of such a request was left as undecoded bytes.
  A write of an internal indication, a deadband, an attribute, a binary output, a number or text is decoded too, and
  so are the objects that a freeze or an assignment of classes names. The record `non_secure_time_write` is now
  `non_secure_write`.
- The search limit `replay_bytes` is gone, because a search keeps no replay results. A request with it gets
  `invalid_request`.
- A question about traffic that a recorder decoded in advance gets its answer. Before, it failed with
  `reproduction_mismatch`, because only the rows are left of such traffic.
- A search no longer fails with `invalid_request` for a whole snapshot if a long connection has packets
  near it that could belong to several connections. That happens if a part of an IP packet came without the
  others, or if the same ports were used again right after a reset. The quality view tells each such
  packet once, whatever the parts.
- If the rows of one connection do not fit its packets, a search says so with `replay_failed` and shows
  the rows of the others. Before, it showed none, and a recorder stopped its decoding.
- One request without a reply no longer hides what comes after it, if the client sends every request with
  one transaction ID. The later replies are shown as [candidates](docs/search/TRANSACTIONS.md#how-sure-a-reply-is)
  for the request right before them. Before, all of them were without a request, and with more than about
  130 polls that part of the connection was not decoded at all. The same holds after a reply too many and
  after lost packets.
- Messages with one transaction ID that cannot be matched are listed in groups of 8 to 12.
- Every message of a long connection has [one row](docs/search/TRANSACTIONS.md#long-connections). A request
  whose reply comes much later says `answered_later`, and no longer `unanswered`. The reply has a row
  of its own and no longer repeats the request, so requests are counted once in searches, baselines and
  answers. The timeline confirms such a write with its late reply.
- A row ID names the message by its first byte. It no longer changes with the division of the
  connection, with later files or with the version of the decoder. Rows are made again when they are
  first needed.
- A long quiet stretch in a connection that was open before the capture began no longer makes the search,
  the timeline and the quality view fail for the whole snapshot.
- The timeline and written answers say that a reply is unknown, and why, if several requests with one
  number waited for it. Before, they named missing packets, or said that there was no reply.
- `pcap-session parts` says in `later` which requests of a part got a response after it, and
  `--later` gives that to an export. Searches of requests can test `role`.
- [ADR 0007](docs/adr/0007-long-recordings.md) proposes how long recordings are decoded once, searched
  without limits on the number of connections, and removed by a policy.
  [ADR 0009](docs/adr/0009-storage-that-grows.md) proposes how their rows and sessions are stored. A small model
  tests its rules, and `scripts/storage_benchmark.py` compares layouts. Nothing of it is built.
- Replies in every part of a long connection can be
  [verified](docs/search/TRANSACTIONS.md#how-sure-a-reply-is), and after a lost packet the replies before
  it stay verified. Before, only the first part of a connection without any loss had verified replies.
  `pcap-session parts` says where the first message of each part begins and which requests still wait,
  `--start` gives that to an export, and the workspace refuses a start that is not the one of the planner.
- A TCP keep-alive that carries a byte of its own, as Windows sends it, is no longer taken for a
  contradiction. Before, one of them left no verified reply in its connection.
- A case can be saved from any session of a snapshot. Before, only the first 100 sessions worked.
- Before a case is saved, the desktop [shows what it would have](docs/cases/PACKAGES.md#in-the-desktop):
  packets, sessions, other transactions, indexes, names and size. You choose the whole connection, the
  packets of the transaction or no packets, and agree to packets and names separately. Names of other
  devices stay out unless you ask for them. It also shows what the recorder wrote beside the
  packets, the names of the other captures, and the other devices in the run of a cited alert. The new
  operation is `case-preview`.
- A case says how sure it is that a reply belongs to its request, and a check says
  [one by one](docs/cases/PACKAGES.md#what-a-check-shows) what it showed. Cases from before have to be saved
  again.
- Files in the capture root and in the source of a backup are
  [opened](docs/product/DEPLOYMENT.md#capture-folders-where-other-people-can-write) without following links or
  waiting at a pipe, also if somebody swaps them at the last moment. A backup checks its records once more
  in the copy.
- An object name [keeps its bytes](docs/adr/0006-rotation-store.md#one-name-one-content) for as long as an
  input, a snapshot or a saved case uses it. Other bytes under that name are refused, also under another
  capture point and after a restart or a restore. `discard-snapshots` frees names that nothing uses, and
  reports `freed_names` and `names_kept`.
- [What a recorder lost](docs/product/RECORDER.md#what-the-recorder-lost) is counted in the order of the
  recording, for each interface, with the losses of the interface and of the system apart. A late file no
  longer turns the number back, a restart of the recorder is shown, and "not reported" differs from 0.
- The packet counts of a followed recorder survive the loss of its notes and a restore. Files that were
  refused, changed or crashed a program stay in a bounded `history`.
- With several recorders, **Show the newest files** opens the current snapshot of the workspace whenever
  another one is on screen.
- The [recorder check](docs/product/READINESS.md#run-the-check) says `passed`, `failed` or
  `not_qualified`. Work that will never be done, missing or old samples and incomplete searches no longer
  pass. It compares every file, packet and synthetic Modbus poll with an independent list, and counts
  missing, doubled, wrong and uncertain ones separately. A run in which a recorder writes hardly any
  file is `not_qualified`. Receipts have a new format, `qualification-receipt.v2`, and never contain
  the text of an error.
- The qualification profile is validated as a whole, and has fields for Modbus ports and for dropped and
  cut packets.
- The [readiness page](docs/product/READINESS.md#gates) opens gate 0 again and says what is missing in
  gates 1 and 2. They were marked as passed too early.
- In the timeline, a request that may be the middle of another message has a series of its own
  (`candidate_write`). The next value of that register is then no longer called another value than the one
  that an earlier write asked for. A check of a case has `declared_start`, which says that the certainty of
  a later part of a long connection rests on what its sender says.
- A reply that may belong to another request is a [candidate](docs/search/TRANSACTIONS.md#how-sure-a-reply-is)
  everywhere. It is so if the start of its connection or some of its packets were not captured. Before,
  only the search said so. The timeline called such a reply an acknowledgement and compared its value
  with others, an answer called it verified, and a baseline alerted on it. Now the timeline keeps
  candidates apart, an answer marks them, and a baseline uses them only for a `candidate_alert`.
- Rows have the fields `association` and `framing`. They replace the filter `pairing_verified`. The counts
  `verified_pairs`, `candidate_pairs` and `ambiguous_pairs` replace `unverified_pairs`, and `certainty`
  replaces `verified_pairs` in a baseline rule.
- A search result says in [`completeness`](docs/search/TRANSACTION_PREDICATES.md#unknown-values-and-coverage)
  whether the search did all of its work, whether all traffic was decoded, whether each filter could be
  decided and whether each reply is verified.
- The quality view of a long connection no longer leaves out lost bytes of a part if a shorter range in the
  part before touches them.
- A transaction search does not read the rows of connections in which nothing can match. It knows
  that from a [short outline](docs/search/TRANSACTIONS.md#storage-and-rebuilding) of them, so one
  write among 800,000 values is found in 0.1 s instead of 2.7 s.
- The desktop [saves the open transaction as a case](docs/cases/PACKAGES.md#in-the-desktop), lists the
  saved ones, checks them, changes their notes and takes in cases from others. The new operation
  `case-list` does the first part on the command line.
- A case can hold a connection of more than about 500 packets. Its records are then in one member,
  `records.zip`. An index of packets for which the case has no room is left out, where the export
  failed before.
- A case from a capture without a capture point reads the register map with the point `local`, as the
  open session does. Before, a map for `local` did not apply in the case. Such a case with a map that
  was saved earlier no longer verifies.
- The verifier refuses a note that is not UTF-8 or above 64 KiB, and unknown fields in a finding.
- An import from a path that is not a regular file fails with `case_missing`, and no longer waits when
  it is a pipe.
- The [session list](docs/search/SESSION_QUERIES.md#where-and-how-a-session-was-seen) can be limited to
  a capture point, networks, an interface, a VLAN, tunnels, TCP signs such as a reset, or sessions that
  look like Modbus, DNP3 or IEC 104. Each row says where it was captured.
- [Is it ready for production?](docs/product/READINESS.md) has a decision for each use, what is done
  and what the owner of a network has to supply. `python3 -B -m scripts.qualify_recorder` follows a
  recorder, or makes traffic of seven kinds, and compares delays and completeness with
  [targets](docs/product/qualification.json).
- The desktop and a command [follow the files of a recorder](docs/product/RECORDER.md).
  Each finished file is imported, becomes searchable and can be decoded in advance. The
  status says which file is searchable, how long that takes, and which files are missing, damaged,
  late or changed. The desktop also says how old the status is and when the running step began.
  Searching for sessions goes on during an import.
- Requests wait for each other, up to 15 seconds and in the order in which they came. They used to be
  refused at once with `workspace_busy`, so two people or two browser tabs got in each other's way.
  A recorder's next step and people take turns.
- Opening one transaction no longer checks all others of its connection again.
- A transaction search, a baseline and decoding in advance make up to
  [four replays at a time](docs/search/TRANSACTIONS.md#several-at-a-time), each in a program of its
  own, and are about four times as fast with four. `--decoders` changes the number. Decoding in
  advance no longer writes a record of each replay that it drops again.
- The [quality view](docs/product/QUALITY.md), the [topology](docs/product/TOPOLOGY.md) and the
  [process timeline](docs/product/PROCESS_TIMELINE.md) cover connections that are too long for one
  replay, by the parts that a search decodes. The quality view counts the sessions that are
  `partly_replayed`. The timeline replays only the parts of the selected time, and names long
  connections without a sign of Modbus in `omitted` instead of failing.
- [Evidence exports](docs/product/INTEROP.md#links-and-exports) and the comparisons with
  [Zeek](docs/product/ZEEK.md) and [Arkime](docs/product/ARKIME.md) cover these connections too,
  and exports also what was decoded while following a recorder. An export takes a period and
  counts connections that are decoded in `partial`.
- The topology keeps what it knows about a connection after its replay result was removed,
  also who opened it.
- The timeline panel takes a device and times in UTC, and the topology panel times in UTC.
- `pcap-index survey` reads what a capture holds without indexing it.
- The state of a workspace names for each snapshot only what differs from the one before, so
  10,000 snapshots of a recorder take 2 MB instead of up to 35 MB, which was over the limit. A
  [workspace manifest](docs/schemas/workspace-manifest.v1.schema.json) of an earlier build cannot
  be read.
- `cancel` also reaches a request that still waits for an import.
- The [session list](docs/search/SESSION_QUERIES.md) can be limited to a period. It then also
  works in a snapshot with more than 65,536 sessions. Between about 20,000 and that number it
  used to fail with `session_index_failed`.
- A workspace may have 262,144 files and directories instead of 65,536.
- A [rotation](docs/adr/0006-rotation-store.md) that is imported file by file is
  stored once. Every import used to copy all earlier files and their index, so 32
  files took the space of 33 times their captures. They now take about twice their
  captures. An import no longer copies or indexes earlier files, and still takes
  [longer in a long rotation](docs/STATUS.md#a-rotation-imported-file-by-file). A
  rotation may have 1,024 files instead of 64, and the 1 GiB limit counts only the new
  ones.
- [`pcap-bundle --files`](docs/bundle/CONTRACT.md) takes the files of a long rotation as
  a list.
- A damaged search catalog of a rotation is reported by `verify-workspace` and made
  again by the next import.
- A full workspace can be cleaned up. Listing and discarding snapshots used to need free
  space themselves.
- An import no longer fails if a program that it started removes a scratch directory
  while the workspace is measured.
- A repeated transaction search no longer reads every replay result again for the
  [quality view](docs/product/QUALITY.md). With 160 decoded connections it takes 0.5 s
  instead of 2.5 s. The view, a citation of it and a saved answer stay valid after a result
  was removed to make room. For the next file of a rotation the view reads only that file.
- The next file of a rotation no longer makes every decoded connection pending. A
  [replay](docs/product/replay-jobs.md) is now identified by the files it follows from,
  so only connections with packets in the new file are decoded again, and of a long one
  only the last parts. Row IDs stay the same with it. Stored replays and timeline cases of earlier
  builds have other keys and have to be made again.
- An export reads and pins only the files that it follows from.
  [`--members`](docs/export/CONTRACT.md) names them. The manifest has `part.continues`
  instead of `part.session_packets`.
- A search row opens its evidence even after both the result and its record were
  removed to make room.
- `remove-inputs` leaves a capture or rotation out of later snapshots, so that its
  space can be freed. `verify-workspace` reads every stored file again and lists
  what is missing or changed.
- A rotation with a declared gap can be backed up, and so can one whose search
  catalog takes longer than 30 seconds to make again. Both backups used to fail.
- Building the search catalog and exporting a session no longer open the capture again
  for every range that they read. An import of a 33 MB file takes a third less time.
- `pcap-search` and `pcap-session` read a chain as it was at `--cursor-sequence`.
  [`ingest --committed`](docs/search/CONTRACT.md) names the search projection by the
  committed history alone, however many steps led to it.
- Discarding an old snapshot can no longer delete captures that a later one needs. That
  happened when the same recording was imported as a file and again as a verified
  recording. A workspace with a missing or damaged pointer, manifest or description is
  refused as it is, and nothing is removed from it.
- A [workspace](docs/product/INVESTIGATOR.md) whose owner was killed opens again without
  manual steps. What an unfinished import left is removed first, and `status` says so.
- The workspace directory and its files are closed to other users of the computer.
- Native programs stop when their output reaches its limit, and on Linux get at most
  4 GiB of address space. The time limit of a search covers all of its work.
- The [Investigator](docs/product/INVESTIGATOR.md) imports 1 GiB of captures and
  65,536 connections at a time, instead of 16 MiB. The packets are read once for
  the quality view, the topology and the timeline together.
- Transaction search, questions and baselines decode a long Modbus connection in
  [parts](docs/search/TRANSACTIONS.md#long-connections), and only the parts that can
  overlap the requested time. A connection of more than about 2,000 polls used to
  contribute nothing. `pcap-session parts` and `export-session --part` do the same on
  the command line.
- The workspace may use 10 GiB by default instead of 1 GiB. When it runs out of
  room it removes old [replay results](docs/product/replay-jobs.md#checking-and-retaining-a-finding)
  that no case or snapshot pin holds, and makes them again when they are opened.
- Sessions of more than about 110 polls open in the desktop, in pages. Before, they
  failed with `invalid_request`.
- A search or question that asks for the oldest or latest rows now keeps those when
  more match than it can hold. Before, it could keep others.
- Searches accept a TCP port and `include_sessions`, which leaves out the coverage
  record of every connection. The register search form has a port field.
- After a missing file in a rotation, searches with a `scope`, answers and the process
  timeline find the transactions of the later files. Before, they left them out and did
  not say so.
- A Modbus response is only [paired](docs/streaming/CONTRACT.md#transactions) with a request
  that it acknowledges. A client that keeps several requests open under one identifier used
  to get values of the wrong registers in a part of a long connection, or none at all. A
  capture that swapped a request with its response gives the pair.
- Bytes that the other side acknowledged and the capture does not hold are now a gap. A
  request whose response was lost at the end of a stream, or whose whole reply side was not
  captured, used to be listed as unanswered.
- A capture that holds the SYN of a connection after the SYN-ACK, for example one merged from
  two taps, no longer splits the connection. All its other packets used to belong to neither
  half, and a search called an empty answer `complete`.
- If a client uses its port again, packets after the end of the old connection now belong to
  the new one. Packets that could still belong to both make a search `incomplete` with
  [`ambiguous_excluded`](docs/search/TRANSACTION_PREDICATES.md). It used to leave them out and
  not say so.
- A Modbus connection that also looks like IEC 104 is decoded if the messages that follow or
  its port show what it is. `pcap-stream` looks at the port only with `--allow-port-hints`. A
  [part](docs/export/CONTRACT.md#parts-of-a-long-session) is decoded as what the start of its
  connection looks like. Such connections used to give no transactions, or some of their
  parts did.
- An [evidence export](docs/product/INTEROP.md) counts the connections that were not
  decoded or lack bytes, and the desktop shows both. Its header has the new member
  `decoding`, and the manifest of a part has `protocols` and `next_first_frame`. Files
  written before are refused, so export them again.
- Replay jobs that wait in the queue keep their request when space is freed.
- A capture with more than 4,096 connections has no quality view. Searches, answers
  and the topology say so and go on without it.
- Create a new Investigator workspace and import the captures again. A workspace
  made before these changes can no longer decode its connections.
- Transaction evidence now covers each transaction's own stream ranges and
  nearby losses. Its size grows with the number of transactions, no longer
  with their square, so a connection of about 2,000 polls can be replayed
  where 100 failed before.
- [Transaction search](docs/search/TRANSACTIONS.md) adds coil writes, the
  outcome of each request and an `exchanges` relation covering every Modbus
  function. A missing rotated file and messages of unknown role now make an
  answer incomplete.
- Added a [register search form](docs/search/TRANSACTIONS.md#search-in-the-desktop)
  and [device names](docs/product/TOPOLOGY.md) to the desktop.
- [Write questions](docs/product/QUESTIONS.md) now cover coils, mask writes and
  all units, state each reply and name what they leave out. Saving an answer
  to a case asks the question again and refuses a different answer. Question
  providers need the digest of the approved preview, and the built-in one is
  now named `builtin`.
- Transaction search accepts `order`, `covers`, `selector.address` and
  `selector.capture_point`. `open-job` can return one transaction. Workspace
  commands read a request from `@FILE` or standard input.
- [Backup and restore](docs/product/DEPLOYMENT.md#back-up-or-restore-an-offline-investigation)
  moved to `python3 -m tools.desktop.backup`. It refuses damaged evidence and
  names it, accepts any investigation the workspace accepts, and ships with
  the movable desktop.
- Added `snapshots` and `discard-snapshots` to free the space that old
  [investigation snapshots](docs/product/INVESTIGATOR.md#free-space-from-old-snapshots)
  keep. They replace `delete-annotations`, which could break an earlier view.
- A workspace left locked by a stopped process now says which file to check
  and delete. Ctrl+C, SIGTERM and a closed terminal release it.
- [Sensor comparison](docs/product/SENSORS.md) compares the bytes of raw Modbus
  messages, reports what each sensor's files cover, keeps true counts and saves
  results in pages. It accepts one conversation or time, and the desktop lists,
  reopens and cites results. The basis `transaction` is now `modbus_message`
  and the request has no `limits`. Compare again to replace saved results.
- Modbus survives a lost segment. Requests and responses of a connection that
  lost bytes are paired and keep their read addresses, with the reason
  `candidate_unverified_boundary`. After a gap, and in a capture that starts
  mid-connection, decoding continues at the next message the bytes support. The
  bytes passed over are reported as `modbus_bytes_skipped`. Both engines use one
  framer, and the stream engine reports an invalid header as
  `modbus_framing_lost` instead of `analyzer_rejected`. It also reads the chunks
  of a Modbus connection that start or end inside a message, which it used to
  leave out without qualifying the missing side.
- Modbus clients that send every request with one transaction identifier now get
  pairs. Where each response came before the next request, the two are matched
  by order, with the reason `matched_by_order`. Register search shows it. A lost packet
  does not change that for the [other exchanges](docs/streaming/CONTRACT.md#transactions) of
  a client that waits for each response. They have the reason
  `matched_by_order_unverified_boundary`.
- After a lost packet, a Modbus request and a response with the same identifiers are no
  longer paired if a client that repeats its identifiers may have sent another such request
  in the lost bytes. The value of one request could be shown for another before.
- A register search says how many replies were matched although packets or the start of the
  connection are missing, marks each and [can leave them out](docs/search/TRANSACTIONS.md). A
  `process_range` [baseline](docs/product/BASELINES.md) counts them and leaves them out with
  `"verified_pairs": true`.
- A capture clock that ran backwards no longer unpairs a whole Modbus connection.
- Transaction bundles report Modbus bytes that belong to no message even when
  their packet also carries one. Baselines and searches count them as undecoded.
- [Baselines](docs/product/BASELINES.md) count every Modbus request, compare
  separate files from one capture point and name the addresses, functions and
  values in each alert. Coverage follows the captured time and the losses that
  matter to each rule. Rules exclude a `client` address instead of a peer
  digest. Earlier rules and runs must be created again.
- [Imported observations](docs/product/INTEROP.md) read saved Zeek logs and
  Arkime session lists, match them to local sessions on endpoints, VLANs, times
  and packet counts, and say why a record has no match. The comparisons with
  [Arkime](docs/product/ARKIME.md) and [Zeek](docs/product/ZEEK.md) use the same
  matching, cover Modbus fields and messages, and account for the query window
  or the log's time. Earlier imported observations must be imported again.
- A Modbus connection whose client happens to use the DNP3 or IEC 104 port is
  decoded. A search that cannot decide between protocols is now incomplete.
- An exception response keeps its code for every Modbus function. Before, a
  refused diagnostic or vendor function had no exception and no outcome.
- A damaged migrated copy is quarantined under its own identity. Migrating to
  another verified copy makes the original readable again.
- Added [finite live capture](docs/product/LIVE_CAPTURE.md) through dumpcap,
  retaining PCAPNG, provisional events and a final replay receipt.
  Verify recordings with `python3 -m tools.product.live verify DIRECTORY`
  or [import them into Investigator](docs/product/LIVE_IMPORT.md).
- Added NTP, LLDP, IPFIX and MQTT, expanded DNS, HTTP/1, TLS, DHCP and QUIC
  and added typed industrial, SNMP and NetFlow fields. See the
  [versioned field carriers](docs/product/SERVICE_FIELDS.md) and
  [protocol profiles](docs/product/PROTOCOLS.md).
- Added SIP over UDP and expanded SIP streams, MQTT 5, RTP and RTCP,
  [SMB2](docs/streaming/SMB2.md), GOOSE, sampled values, EtherCAT and
  PROFINET. The [field guide](docs/product/SERVICE_FIELDS.md) explains
  the updated registry, nested schemas and offline TShark comparison.
- Added [synchrophasor](docs/product/INDUSTRIAL_FIELDS.md) configuration
  and time-quality fields on TCP and UDP, plus [TFTP](docs/product/TFTP.md)
  option parsing. Extended the offline comparison to 25 profiles.
- Combined range index verification during pinned selection and reduced
  resident sort slot sizes while retaining spill thresholds.
- Added [host question adapters](docs/product/QUESTIONS.md), a
  [movable desktop](docs/product/DEPLOYMENT.md), a [pilot kit](docs/product/PILOT.md)
  and an optional [service recovery exercise](docs/product/SERVICES.md).
- Added a [process timeline](docs/product/PROCESS_TIMELINE.md) for Modbus
  observations, register interpretations, readbacks and offline cases.
- Added [communication topology](docs/product/TOPOLOGY.md) with counts
  by direction, replay evidence and versioned operator annotations.
- Added [capture quality](docs/product/QUALITY.md) with reconciled frame
  counts, separate replay diagnostics and portable citations.
- Added [transaction search](docs/search/TRANSACTIONS.md) over verified replay
  results. Queries distinguish missing values, pending work and unobserved bytes.
- Added [versioned replay jobs](docs/product/replay-jobs.md) with verified
  cache reuse, recovery, retention and evidence-linked field comparisons.
- Added [portable evidence cases](docs/cases/PACKAGES.md), independent
  verification of stored observations, and retention pins for cases and
  investigation snapshots.
- Added an [offline workspace](docs/product/INVESTIGATOR.md). A search
  stays on the same receipts and executable versions across imports. Refresh
  explicitly to include new data.
- Added [a rotated-capture walkthrough](docs/product/ROTATED_SESSION.md) with
  exact scope, time, tuple and transport filters. Rust search summaries now
  include the session key and midstream flag. Exports preserve leading gaps.
- Added optional [Modbus register maps](docs/product/MODBUS_TCP.md#operator-register-maps)
  to the transaction view, product and depth commands. Wire fields keep
  their original values and references.
- Added [transaction evidence](docs/bundle/CONTRACT.md) and multi-packet
  field highlighting to the desktop, with independent record and replay checks.
- `pcap-search` [searches local capture chains](docs/search/CONTRACT.md).
  Pin a result to export the same records after repair or compaction.
- `pcap-session` [exports sessions and replays them](docs/export/CONTRACT.md)
  across capture rotations. It verifies each selected record, preserves
  physical clocks and traces reconstructed fields to their original files.
- `pcap-index` can [index a declared rotation](docs/index/CHAIN.md), resume
  from a sealed checkpoint, record missing members, repair a late arrival in
  a new revision and verify the chain against the original files.
- `pcap-index` (new crate `crates/index`) indexes one sealed capture into
  session records, a sealed range index and a receipt
  ([index contract](docs/index/CONTRACT.md)). To share code with it, the TCP
  tracker's ownership decision is `core::tcp::decide` over header-only
  `GenerationState`s; `HashReader` moved from the stream engine to
  `core::capture`; and the endpoint, address and tunnel hop encoders moved from
  the history model to `core::wire` and `core::tunnel`. No existing output
  changed (every golden case is identical). `core::tcp::OwnershipRules` gained
  a `SequenceWindow`: the tracker keeps measuring sequence plausibility from
  each generation's anchor, and the index measures it over each direction's
  extent, from its first byte to its advancing frontier, so a long connection
  stays one session and a late retransmission after a reused tuple is
  ambiguous rather than the later generation's. A reused run is verified
  file by file against its receipt, and the run key carries a format revision
  (now 5) instead of the package version. The index records advisory DNP3,
  Modbus and IEC 104 hints from bounded prefixes after assigning frames.
  Opposite one-way ICMP messages remain separate. Retransmissions halfway
  around TCP sequence space stay eligible for their original session.
  An object version whose binding was
  removed is not bound again while a published run indexes it; a reuse and
  every new directory are synced; each sort charges its buffer's allocated
  slots and the items beside a merge to its share; and a session record gives
  `ambiguous_first_frame`, where a search for its ambiguous frames starts.
  Opening a range index checks every entry against the index (frames in
  order, records and blocks within the source and apart, a block of the
  record's own section that can interpret it). Record verification compares
  the supplied entry with the stored frame before reading the capture. It
  streams each digest
  and reports an unreadable source (`io`), a short one (`truncated`) and
  other bytes (`source_mismatch`) apart; `pcap-index inspect` prints at most
  `--packet-entries` entries; and a damaged version binding is `invalid_index`,
  not a source mismatch.
- The hosted workflow parses again. Its pip command had an unquoted `: ` inside
  a plain scalar, which YAML reads as a mapping, so GitHub rejected the file and
  no job started on any push since the workflow was restored. The value is now
  quoted, and a new `workflows` gate (`scripts/check_workflows.py`, PyYAML,
  pinned in `scripts/requirements-dev.txt`) parses every workflow file and
  checks that each job has a trigger, a runner and steps that `uses` or `run`.
- A route-evidence document a caller hands the library
  (`Observation::from_normalized`, `RouteEvidence::from_normalized`,
  `FeedRecord::from_normalized`) is held to the typed shape of its schema
  files, nested documents included: a member or value outside them is refused,
  and the reader retains the document rebuilt from the checked values. So
  route evidence reaches candidate-state, association and replay output only
  as schema values. Other caller data those outputs carry (the evidence of a
  caller reset, internal association inputs and source-event witnesses) is
  outside this check.
  The check found one writer value the route-evidence and BMP event files did
  not describe (a malformed attribute envelope without a type code); the files
  now allow it.
- `CandidateState` is in `crates/bgp/src/rib/candidate_state/`, no longer
  under a `legacy` module: it is the reducer of MRT and BMP replay, feed replay
  and association selection, and its rules differ from `AdjRibIn` on purpose
  (a conflict instead of an input-order winner, control messages as metadata,
  NOTIFICATION closes a generation). The read-only `AdjRibIn` projection of a
  candidate state, which no command used, is removed.
- The depth sink ends only the sessions of the reconstruction window that
  closed. It used to reset every family's state at any window's boundary, so a
  flow whose window closed wiped the others' state: BGP messages lost their
  endpoints in three public captures (found by the tshark comparison).
  A window that opens more sessions than the element budget now fails with
  `depth_window_sessions` instead of resetting.
- An MRT stream replay (`bgp chronology`, `bgp window`) tracks up to 4,096
  peer sessions instead of 128; a RIPE RIS updates file failed at its 129th.
  Its per-session continuity contexts have the same bound: a synthetic file of
  1,100 peers used to stop with `bgp_mrt_continuity_contexts`.
  Exports admit up to 16 GiB of output (was 256 MiB), since they are written as
  they are produced.
- The library refuses the summary outputs of an MRT store replayed under
  `mrt-subtype` (`query` and `policy` without full evidence, and
  `expectations`), as the CLI already did: those rows do not repeat the
  `session_state_not_observed` issue, so they would drop the label.
- The streaming HTTP/1 detector requires an `HTTP/1.0` or `HTTP/1.1` version on
  the request or status line, so SIP (`crates/product/tests/fixtures/sip.pcap`)
  is no longer selected as HTTP.
- The snapshot engine decodes tunnels by default (`Config::tunnels`, depth 4;
  `--tunnel-depth 0` turns it off), so GRE is no longer an unsupported
  transport in its default walk. The stream engine already decoded up to four
  tunnels by default (`max_tunnel_depth`).
- Modbus messages have private fields; DNP3 Group 70 file objects have one
  parser (`protocols::dnp3::file_object`) for the semantic, depth and
  file-transfer readers.
- A stream DNP3 analyzer that fails mid-window blocks its flow's transactions
  (`competing_observation`) and makes its confirmations ambiguous, as in the
  snapshot engine.
- A DNP3 transport fragment dropped before its final segment competes with a
  transaction of its key that it could complete, in both engines.
- Binding an application to its reconstructed flow is correlation work: the
  snapshot correlator charges one unit per carried and cited span against
  `max_correlation_checks` before it builds the packet sets
  (`snapshot::correlate::bound_flow`).
- A stream DNP3 issue cites the packets the decoder named for it (and their
  bytes when they are one contiguous range), as the snapshot report does, not
  every packet of its chunk.
- `AdjRibIn` keeps one copy of each distinct path-attribute value and route
  scope, and each route refers to it. A RIB embedded in an import or a
  captured session follows its caller's retention limit (16 MiB by default)
  instead of a fixed 8 MiB output limit. Hashing and comparing a route's
  attributes count against the work limit, and routes that share one value
  share its lookup. This does not move the captured-session limit; see Not
  done.
- `bgp chronology` and `bgp window` write `bgp.route-evidence.v3` and
  `bgp.evidence-row.v5` by default, which record an UPDATE's attributes once
  instead of once per route (`--evidence-format legacy-v2` writes the earlier
  layout), and take `--max-rows`. The candidate-state and replay-feed
  documents still carry only `route-evidence.v2` and refuse a v3 observation.
  An MRT stream replay finds a session by an index, counts that index in its
  retained bytes, and no longer charges work in proportion to the retained
  session bytes for each row. On the RIPE RIS files in STATUS, every export that used to stop
  now completes: the updates file under the default context (335 MB of output
  in 3.8 s, where it stopped on `mrt_stream_work`), the same file under
  `--session-context mrt-subtype` (2.0 GB in 19 s, where it stopped at a
  234-route UPDATE) and the RIB prefix with `--max-rows 100000000` (3.7 GB in
  46 s, where it stopped on `bgp_evidence_rows`), each in under 10 MiB of
  memory.
- The stream engine encodes events directly into a reused buffer instead of
  building a JSON tree, SHA-256 has an unrolled round function and a one-block
  path, outputs are buffered, and a single-fragment DNP3 message reuses its
  decode. Outputs are byte-identical (the goldens did not change).
- The S7 framer reads the RFC 1006 COTP connection and disconnect TPDUs and
  non-S7 data TPDUs, so an S7 or MMS connection is recognised from its
  handshake, including CR and CC TPDUs that carry user data (kept opaque).
  The MMS depth decoder unwraps ISO 8327 session Connect and Accept user data,
  so an MMS Initiate decodes, and the CIP depth decoder decodes the request
  inside an Unconnected Send addressed to the Connection Manager; service 0x52
  on any other object (a Logix Read Tag Fragmented) stays undecoded. The
  tshark comparison found the first three.
- IEC 60870-5-104 is a core protocol like DNP3 and Modbus/TCP: the snapshot
  and stream engines decode its APCI and ASDUs (59 type identifiers), pair
  U-format and command activation messages, take `--iec104-port` (2404 by
  default) and are compared by the parity test. A command pairs only when its
  ASDU decodes completely, a first boundary counts as verified only at stream
  offset 0, and the stream engine applies `--application-bytes` per APDU. The
  ASDU decoder reads the single-command state from bit 0 only. The synthetic
  `fixtures/semantics/iec104_session.pcap` and `iec104_incomplete.pcap` cover
  it.
- One packet whose own content exceeds a decoder's fixed bound is a framing
  finding about that message, not an exhausted run budget, so it no longer
  aborts a stream run.
- IEC 104 transactions use IEC 104 keys and reasons rather than DNP3 and
  Modbus wording, and the IEC 104 depth budget fails the run instead of
  dropping every live session.
- MRT generation boundaries refuse a missing or out-of-range BGP4MP_ET
  microsecond value instead of reading it as zero.
- Journalled BGP identity labels follow the shared identity rule (no
  whitespace-only labels; peer and local labels are checked).
- BGP output spells enums from their vocabulary, never Rust `Debug` text.
- Every tool shares one exit table (0 done, 2 usage, 3 I/O or publication,
  4 rejected input) and one stderr error line.
- A gate run keeps its receipts in a directory of its own, so it never deletes
  another run's.
- Snapshot tunnel decoding refuses a configuration that leaves a tunnel context
  no retained payload.
- One panicking FFI call no longer disables every handle.
- MRT continuity no longer keeps a rollback copy: a refused update fails the
  whole replay, and replaced values are released at once.
- Imports, stream workspaces and `pcap-depth analyze` publish through one
  staged no-clobber publisher; a failed stream or depth run keeps its partial
  files for inspection.

## 0.2.0 — root Rust crate

Modbus/TCP message and transaction values now retain their parsed interpretations
and source bindings. Rust callers that previously constructed these values with
struct literals must migrate. Use `ModbusMessage::from_adu` for one complete
frame, `modbus::decode` for a stream, and `correlate::transactions` or
`engine::analyze` to finalize candidate pairs. `ModbusResult::default()` creates
an empty result. Exhaustive `ApplicationData` matches must handle
`ModbusFailed { capture, error }`. Read TCP generation results from
`TcpTracker::finish`; they now include the first uncertain payload witness and the packet IDs
excluded by a subsequently observed SYN in `outside_syn_span`. `wire::Datagram`
carries `declared_payload_len`, the IP payload length after decoded extensions.
For a complete datagram constructed by a caller, use the payload's byte length.
Read finalized snapshot observations through `Analysis::applications()` and transport
generations through `Analysis::flows()`. Read the producing configuration with `Analysis::config()`.
Callers editing observations can use `applications().to_vec()` and pass the
edited list to `correlate::transactions`. If a message’s transaction ID, unit,
or function disagrees with its captured ADU, correlation marks it unclassified
and uses the wire header to identify competing observations. Correlation checks
PDU shape and support against the current bytes and role, including after an
edit to `raw`.

The root crate is consumed through path dependencies within this repository and is unpublished.
The change affects Rust source compatibility. Captures, the v1 semantic report
and event formats, and the public legacy correlation-token reader retain their
existing formats. See the [Modbus field contract](docs/semantics/CONTRACT.md).

## Unreleased - bounded protocol depth and history consumer, 2026-09-20

Integrated the previously unvalidated depth draft as an opt-in product layer:
bounded DNP3 object, mapped Modbus, BACnet, CIP, IEC-104, IEC-61850, ISO/COTP/
MMS/S7, OPC UA, fieldbus and IEEE 802.15.4/Zigbee observations with explicit
unsupported/security boundaries; a packet-map/deep-event sink; the pcap-depth
CLI; typed source-verified history ranges and the history-app consumer; and an
optional explicitly authorized OPC UA symmetric transform.

Added direct conflict/gap/security/framing tests, warnings-denied Clippy fixes,
real PCAP/history smoke runs and the controlling DEPTH_CONTRACT.md. This does
not claim full protocol conformance, complete TCP replay, timing replay, secure
decryption, endpoint effects, representative-capture coverage, large-scale
performance or normative qualification.

## 0.1.0 — hardening follow-up, 2026-09-18

Added configured-port, datagram-local UDP DNP3 analysis with preserved packet
provenance; IPv6 fragment identity and offset-zero protocol handling; stricter
Modbus common-function shape and response consistency checks; bounded TCP, fragment
and protocol-state fixes; incremental checksum support; optimized provenance
slicing; advisory protocol probes; eight fuzz targets; and an independent synthetic
CLI hardening oracle.

The local Windows evidence now covers 128 executed native tests from 130 selectors,
including 37 focused hardening regressions, plus the 93-case compiled-CLI oracle.
The optional fuzz campaign remains unexecuted because this Windows host has no POSIX
libFuzzer worker and the pinned fuzz dependency is not cached offline. Real-world
captures, cross-platform CI observations, performance qualification, and security
review remain open.

## 0.1.0 — first working local baseline, 2026-09-16

Implemented offline capture readers/writers, exact clocks, packet and stream
reconstruction, DNP3/Modbus framing, provenance, transaction/attempt candidates,
source-verified indexing, JSON CLI and conservative filesystem publication.
Included synthetic fixtures, native tests, independent Python checks, semantic
mutation targets, fuzz harnesses and multi-platform CI configuration.

**Historical baseline validation:** the initial configured Windows gate passed with
Rust 1.85.1 and the native linker. Later hardening evidence is recorded above and
in `docs/archive/2026/VALIDATION.md`; no claims of equivalence to Arkime/Wireshark or success on
an external capture corpus are made.
