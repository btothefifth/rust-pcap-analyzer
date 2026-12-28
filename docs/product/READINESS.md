# Is it ready for production?

**Not yet.** On one Linux computer it can be tried next to a recorder that already runs, with a
copy of its files. Nobody has done that yet. Every result on this page comes from
synthetic traffic.

This page says for which use it is ready, what stands in the way, and what only the owner of a
network can supply. [Status](../STATUS.md) has the details of each part.

## Decision for each use

| Use | Decision | Why |
|---|---|---|
| Look into saved captures on one Linux computer | **Go**, to evaluate it | Checked by the local gate and against public captures. No independent security review. |
| Follow the finished files of a recorder on one Linux computer, next to the tools in use today | **Go for a trial** once the [questions](#what-the-owner-has-to-supply) about the recorder are answered | Works with synthetic traffic and with files that `dumpcap` wrote. Nothing was lost. Very dense Modbus is [decoded half a minute later, and a few requests are slow](#measured-with-synthetic-traffic). Rates and formats of the real network are unknown. |
| Rely on it instead of the tools in use today | **No go** | No real network, no agreed targets, no comparison with Arkime or Zeek on the same traffic, and no trial by its users. |
| Windows or macOS | **No go** | Never run there since the workspace changed. |
| A server for several people, or the cloud | **No go** | A prototype on one computer. Four people at the same time wait for each other. Sign-in, restoring the stored objects on their own, and failover are missing. |
| Capture without a recorder, live decoding, alerts, a language model | **Not started** | They wait for a decision after the trial. |

A trial needs little: the recorder stays as it is, and the follower only reads its folder. To
stop, end the program. Do not let it be the only copy of a capture.

## Gates

| Gate | Needed | State |
|---|---|---|
| 0. No data is lost | Cleaning up keeps what a later snapshot needs. A killed program is recovered. Files are private. One name never stands for two contents. | **Built and tested on Linux.** A later review found that a file could get the name of another one that an older snapshot still uses. That is refused now. |
| 1. History grows with the traffic | Each file is stored once and only new files are read. Old traffic can be removed by a rule. Backup, restore, upgrades and damaged files are tested. | **In part.** The first and the last work on Linux. The last part of a long connection is decoded again after each file and the stored results are up to 98 times as large as the captures. [A rule](RECORDER.md#give-up-old-files-by-a-rule) can remove the old files of a recorder. Where one input ends, connections are cut. |
| 2. Transactions are right | The same answer however a connection is divided. Every view says how sure it is and rests on verified pairs only. Long connections can be opened, and answers are fast enough. | **In part.** All views use the same [certainty](../search/TRANSACTIONS.md#how-sure-a-reply-is). A session of more than 16,384 packets [opens in parts](INVESTIGATOR.md#open-a-long-session), if it looks like Modbus, DNP3 or IEC 104. The packets of any other one [can be listed](INVESTIGATOR.md#look-at-the-packets-of-a-session). Requests are [fast enough](#measured-with-synthetic-traffic) for one person in the first minutes, and just miss a target after half an hour or with four people. |
| 3. A real network | The owner's recorder, traffic, targets, comparison and users. | **Blocked.** Needs the owner. |
| 4. A supported installation | Packages, updates, other systems, security review. | **Blocked** in part. Only Linux from a checkout or a staged folder. |
| 5. Live capture, alerts, models | A separate decision. | Not started. |

Passing the local gate is not the same as passing one of these. No gate is passed by a run of a
single kind of traffic, or by a proposal that nobody has agreed to.

## What is assumed until then

The work does not wait for the answers below. These are assumptions and not agreed requirements:

- **Recorder:** `dumpcap` with files that it closes one after the other, PCAP and PCAPNG. It stays
  as it is, and this program only reads.
- **Traffic:** office and plant traffic together, long and short connections, VLANs, tunnels, several
  recorders, and files that are late, damaged or missing. Modbus, DNP3 and IEC 104 should all be
  searchable, also on unusual ports.
- **Computer:** Linux x86-64 with a local NVMe disk, and also a modest one with 8 cores and 16 to 32
  GB of memory. The second was not measured yet.
- **Good enough:** the [targets](#run-the-check) below, one to four people at the same time, and
  decoding that is at most two files behind in 95 of 100 cases.
- **Comparison:** Arkime, Zeek and TShark in fixed versions, on the same public or synthetic captures.
- **Data:** synthetic traffic and public captures only.

## What the owner has to supply

The [qualification profile](qualification.json) has a field for each of these. All are empty
now, so every target is a proposal.

1. **The recorder.** Which program and version, PCAP or PCAPNG, how it shows that a file
   is finished, and what happens when a file is late or lost.
2. **The traffic.** Places where it is captured, VLANs and tunnels, protocols and ports. Average and
   busiest megabits and packets per second. Usual and largest size of a file, and how long one
   lasts. How many recorders at the same time.
3. **The computer.** System, processors, memory, disk and network.
4. **How long to keep** captures, their index and saved cases, and what the law asks for.
5. **What is good enough.** How soon a file must be searchable, how many people work at the same
   time, how much may be lost and how long a repair may take after a failure, who may see what, and
   the highest cost.
6. **For a comparison.** The Arkime searches and the Zeek logs that people rely on today.
7. **Some hours of approved traffic**, or permission to run the check below next to the recorder.

## Run the check

It starts the desktop server, follows a recorder and works like a person meanwhile: it lists
sessions, opens evidence and searches the last minute of a device. Then it compares what it
measured with the targets of the profile. `--scratch` needs room for twice the `--disk-budget`,
which is 20 GiB by default. The check makes a folder of its own there, and removes that at the end, also after Ctrl-C or when
it is told to end with `SIGTERM`. Then the server and all helpers have stopped, and there is no receipt. Only `SIGKILL` leaves them behind. The lists of what was written are part of
this budget. With synthetic traffic their size is estimated before the start, and a run whose lists would take more than half of the
budget does not start. A day of `dense-ot` has about 23 GB of them, one of `mixed` 15 GB and one of `three-protocols` 2 GB. With a real
recorder they get a tenth of the budget. The packets of a file that has no room in it any more are `not_compared`, and their checks `not_measured`.

With synthetic traffic, at twice the rate of the profile:

```bash
python3 -B -m scripts.qualify_recorder --bin target/release --scratch scratch \
  --profile mixed --seconds 300 --receipt mixed.json
```

With a real recorder, described as in [this guide](RECORDER.md#describe-the-recorder), for a day:

```bash
python3 -B -m scripts.qualify_recorder --bin target/release --scratch scratch \
  --capture-root captures --recorder line4/recorder.json --seconds 86400 --receipt line4.json
```

The receipt has counts, times and reasons. It has no address, file name or content, so it can be
shared when the captures cannot. A reason is always a word of these programs, and anything else is
written as `other`. The receipt names the build, the programs and the computer.

Its `outcome` is one of three words, and the command ends with status 0 only for the first:

| Outcome | Meaning |
|---|---|
| `passed` | Every check held, and every target was measured and met. |
| `failed` | A check did not hold, or a target was missed. |
| `not_qualified` | Nothing was wrong, but something could not be measured. |

A check or a target that does not concern the site is `not_applicable`. One that nobody could
measure is `not_measured`, and that is never a pass.

**`correctness`** does not depend on how fast the computer is:

- Each file is compared by name, length and SHA-256, and each packet by its number in the file, its time, its two
  lengths and the SHA-256 of all its bytes. The other side of the comparison is not the follower. It is the list of
  the program that wrote the synthetic traffic. For a real recorder the check reads each finished file once itself, with a
  reader of its own. Some packets, at most 300 pages of 100, are also asked for as
  [a person does](INVESTIGATOR.md#look-at-the-packets-of-a-session). `packets_given_back` says how many, and whether these were `all_pages`.
- Each packet must be in one session, and it must be the one it was sent in, or in none with a reason. Each session must have the packets
  and bytes that were sent, who began it, its first and last time, its TCP signs, whether it was closed, its capture point, VLANs and tunnel, and the
  protocol by which it is known. This also holds for names, web pages and file transfers.
- [Each message](#what-is-said-of-each-message) of Modbus, DNP3 and IEC 104 is looked for, with all its points, by the public search. In a long run it can be
  [a sample](#how-much-is-compared) of them, and then the checks have other names, such as `the_sample_of_messages_is_found`.
- If the check itself fails while it compares, there is still a receipt. Then `follower_errors` has the reason, and the outcome is `failed`.
- Nobody has a list of sessions and messages for a real recorder, so there these checks are `not_measured`. A real
  recorder can therefore not get further than `not_qualified`. [TShark](#a-second-reader-for-a-real-recorder) reads a sample of it.
- All work must be done at the end. A run also ends when the rest will never be done, for example
  because the room for decoded results is full. Then `left_undone` says what it is, and a check fails.
- A search must find everything, the second time too and with the same rows. One that stops at a limit
  of the desktop is incomplete, and so is one that was refused or not answered. An incomplete answer
  is not counted as a fast one.
- A file that is missing, refused, changed or late fails a check, and so does anything else that
  holds up the import or the decoding. If the names of the files have no number, nobody can say
  whether one is missing, so this is `not_measured`.

`because` names each check and target that kept the outcome from being `passed`.

**`performance`** and the **`targets`** are about time:

- A request without an answer counts as slower than all others, and so does an incomplete search.
  Only the requests that fail because the check itself has killed the server do not count. The receipt
  names them as `server_killed_on_purpose`.
- The wait for a file ends when a report first has that file. With synthetic traffic it begins when
  the writer gives the file its name. With a real recorder it begins with the last look into the folder
  before the file was there, which is a little too early and never too late. `waits_begin_with` says
  which. A file that never became searchable counts as slower than all others.
- Whether the program keeps up is `not_measured` if the reports of the follower stop for too long.
  That is more than a tenth of the second or of the last quarter of the run, or more than half of
  one of the others.
- A real recorder must finish files during the run, at least half as many as `traffic.file_seconds`
  says, and the run must be at least two files long. Otherwise `the_recorder_went_on` is
  `not_measured`, because files that were there before do not show that the program can follow.

### What is said of each message

The program that writes the synthetic traffic notes what it decides to send before it makes the bytes: who sends the message and when, the
file and the number of each of its packets, each point with its number, type, value, quality and time of the station, whether it is
refused, and which reply belongs to which request. No decoder of this project is asked. TShark reads the same traffic, and agrees.

Every member of every row is held against this list: also the units, addresses, ports, transaction numbers, the capture, the very packet that
has the value, and each word about the pair. A row must have all members of its schema. `epoch` and `revision` are held against the
manifest of the workspace. `analysis_key` and `part` have to be those that the search says it looked at, and each key has to stand for one part of one session.
A test fails if a schema gets a member that is not compared and not on the following list, which is `UNCHECKED` in `scripts/recorder_rows.py`.

**Not checked is whether these are the right ones**, because only the program makes them: the digests `id`, `reference`, `value_reference`,
`address_reference`, `start_reference`, `station_reference`, `function_reference`, `unit_reference`, `request_reference`,
`response_reference`, `pairing_reference` and `bundle_sha256`, and the numbers `flow`, `transaction` and `message`. The check asks of them
that they are there exactly when the list says so, that they have their form, and that the same one never stands for two points, messages or pairs that are
compared together, nor two of them for one. A wrong digest that belongs to nothing else is not noticed. No two rows of the whole
comparison may have the same `id`. After a million rows only a part of them is remembered for that, and `share_of_ids` says how large it is.

`compared` has the number of messages and of points for each protocol and each kind of message, such as `refused_command`:

| Word | Meaning | A fault |
|---|---|---|
| `right` | Found once, with all that was sent, and certain | no |
| `uncertain` | The same, but only possible, after a file that was lost on purpose. If both halves came and nothing is missing between them, the search must still name the right one as possible | no |
| `ambiguous` | Nobody can tell which reply belongs to it, and the search says so. For example two requests with the same number wait at once | no |
| `lost_on_purpose` | In a file that never came | no |
| `uncertain_without_a_reason` | Only possible, although nothing was lost before it on this connection, or less certain than that loss explains | yes |
| `falsely_certain` | A pair that is called certain and is another one, or that nobody can know. Also "no reply" if there was one | yes |
| `wrong_partner` | A pair that is called possible, with the reply of another request | yes |
| `wrong_value`, `wrong_quality`, `wrong_time` | Found, but it says something else than was sent | yes |
| `missing`, `duplicated`, `unexpected` | Not found, there more than once, or sent by nobody | yes |

A request without a reply is right only with the right word. It is `open` if its connection was not closed, `unanswered` if it was and nothing is missing
until then. If a file is missing until then, it is right to say `unresolved`. To say more is right only if the packets show it: the other side is seen again
after that file and had sent nothing in it, so the numbers of its bytes went on. A request can also be `unresolved` if a file was lost before
it and the other side was not seen since, because it can be a copy of one that was answered in that file. Any other of these words is a fault.

Two members can have one of several right words. For a pair that is certain the
search may give either of its two proofs, that the number was used once or that all earlier uses had their reply, because both
prove the same pair. For an `unresolved` message it may give any reason that it has for a missing request, or for a missing reply. Which of them it is
is not checked.

`certain_pairs` has for each protocol how many pairs must be certain, because nothing was lost before them, and how many are. More
is no fault. Fewer is one, and is counted at the message.

Web pages, file transfers and other connections are asked for messages too, and those of the three protocols for messages of the
other two. Whatever is found there is `unexpected`, with the kind `on_another_connection`, and fails `no_message_is_on_another_connection`. If there are more than
5,000 of these sessions, a random part of 5,000 is asked. Then the check has the name `no_message_is_in_the_sample_of_other_connections`, also if
every message that was sent was compared.

One that is missing and another one that is there twice are two faults. `differences` describes the first 20 faults, with the
protocol, the kind, the field, the number of the file and of the packet, and nothing of the content. The search must also give as many
rows as it counts.

The profiles `dnp3`, `iec104` and `three-protocols` have the messages of their protocols at a low rate. They lose
a file, send some late and damage one like `hard-rotation`. A message longer than 40 bytes comes in several packets, so that a run shows whether each row
names the packet of its value. Every second connection stays open at the end, with a request that has no reply:

| Protocol | Messages | Objects or types |
|---|---|---|
| Modbus | Functions 3, 4, 5, 6, 15, 16 and 23, and refused writes | Registers and coils |
| DNP3 | Polls of classes and points, events, unsolicited reports, confirmations, responses in two parts, selects, commands with and without a reply, refused commands and reads, setting the clock | `g1v2`, `g2v2`, `g10v2`, `g12v1`, `g20v1`, `g30v1`, `g30v5`, `g32v3`, `g32v7`, `g41v2`, `g41v3`, `g50v1`, `g60` |
| IEC 104 | Interrogation, spontaneous and cyclic reports, single and double commands and set points with confirmation and termination, refused commands, the clock, starting and testing the connection | 1, 9, 11, 13, 30, 31, 36, 45, 46, 50, 100, 103 |

The other objects and types [were compared with TShark](../search/POINTS.md#compared-with-tshark) only.

Let these three and `hard-rotation` run for 300 seconds. In a run of a minute the files that
wait for the lost one are still there in its last quarter, and `importing_keeps_up` and `decoding_keeps_up` take that for a program
that is too slow.

### How much is compared

To compare takes time of its own, which no target counts. `seconds_to_compare` says how long it was for `all`, for the `messages` and
for the packets that are asked for as a person does (`packets_given_back`). After a short run most of the time goes into these packets:
at most 300 pages, and each needs a program of its own, about 0.4 seconds on a busy computer. That is two minutes, however long the run
was. The messages take less after a short run and grow with it: 12 seconds after a minute of `three-protocols`, and 90 seconds for the 300,000 messages and
points of a sample after two minutes of `dense-ot`. These are single runs of a debug build, on a computer with a load of 30 to 40 on 32 threads.

A search is asked for one connection and one file at a time, so the memory that the comparison takes does not grow with the
length of a connection. The list of all sessions is held at once. If there are more messages and points than a check can look up in about the time of the run, it takes a random part of these
pieces. `messages_compared` says so:

| Member | Meaning |
|---|---|
| `sample` | `false` if every message was compared. Otherwise the checks speak of the sample only |
| `share` | The chance of each piece to be compared, from 0 to 1 |
| `pieces`, `of_pieces` | How many were compared, and how many there are. A piece is one connection in the time of one file |
| `seed` | Decides which. The same `--seed` with the same traffic takes the same pieces. Without the option it is a random number |
| `share_of_ids` | For how large a part of the rows it is known that no other one has the same `id` |
| `other_sessions`, `of_other_sessions` | In how many sessions a message was looked for that nobody sent there, and how many there are. At most 5,000 are asked |

Sessions, files and records are always compared as a whole.

### A second reader for a real recorder

If TShark is installed, it reads the first 5,000 packets of up to five finished files, spread over the run. Both ends, the VLANs, function,
station, points, values, quality, times and the place in the packet are compared field by field with the rows of the workspace. `second_reader` in the receipt says
which version it was, that this is a sample (`sample`), how large it was, how many messages and points `agree` or `differ`, in which field, and which ones only one of the
two has. `the_second_reader_agrees` is `failed` if there is any difference. Then one of the two is wrong, and somebody has to look which.

- `directions` counts each direction of each connection. One of which the two agree on no message is a difference, and so is one that only one of them has.
- TShark sees one file alone. What it cannot know is `not_compared`: the last message of a direction, which can go on in the next file, a packet that was sent
  again, and at most three messages after a gap, until both agree again.
- The check passes only if all files of the sample were read, and if at least nine tenths of the messages, of the points and of the directions of each protocol were
  compared. `share_compared` is the least of these shares. What TShark never shows is counted apart as `not_shown`. Otherwise it is `not_measured`.
- `protocols_without_a_message` names the protocols that the recorder is set up for and of which TShark saw no message in the sample. That is no fault, and nothing was compared of them.
- `members_not_compared` names the members of a row of which TShark says nothing: everything about the pair, such as `outcome`, `association` and `reply`, the time of
  the other half, the names that the program makes, such as `session` and the digests, `first_frame`, `value_type`, and `details` except for the select of
  IEC 104. Of `scope` only the VLANs are compared, and not the interface or the tunnel. For a message in several packets nobody asks which one has the value, only that it is one of them.
  `UNTOLD` in `scripts/recorder_reader.py` has the reasons.
- It is no list of what was sent, so the outcome stays `not_qualified`.
- Without TShark, or if it breaks off, the check is `not_measured`.

### What the owner can set

The check reads these fields of the [profile](qualification.json), and only keeps the others:

| Field of `owner` | Use |
|---|---|
| `traffic.file_seconds` | Needed for a real recorder. Without it nobody can say whether a file is searchable before the next one. |
| `traffic.modbus_ports`, `traffic.dnp3_ports`, `traffic.iec104_ports` | A list of ports each, if the `decode` in the description of the recorder does not name the protocol. With `not_applicable` for all three there is nothing to search for. For another port than 502, 20000 and 2404 the description needs a [`decode` that names the protocol](RECORDER.md#decode-in-advance), or the searches are incomplete and fail. |
| `service.seconds_until_searchable` | A target of its own. |
| `service.dropped_packets_per_million`, `service.cut_packets_per_million` | How many packets the recorder may lose, or keep only in part. A PCAP file does not say how many were lost, so then it is not known. A PCAPNG file has the losses since the recorder was started, so start it again before the check if it lost many before. |
| `service.people_at_the_same_time` | At least so many `--readers`. |

Answer each field with a value or with `not_applicable`. The receipt says `provisional` as long as one
is `null` or not there. A field with a wrong name or an impossible value is refused at the start.

The targets, all proposals:

| Target | At most |
|---|---:|
| List of sessions, 95 of 100 requests | 1 s |
| Open the evidence of a session or transaction | 2 s |
| Repeat a search for transactions of one device and minute | 3 s |
| From a finished file until it can be searched | as long as one file lasts |

There is no target yet for how soon a file is decoded, or for a search that is made for the first
time. The check only asks that the files that wait do not become more and more, and that the rest is
done soon after the end: within a twentieth of the run, or the time of one file if that is longer.

## Measured with synthetic traffic

These runs used an earlier form of the check, which compared every packet and every Modbus poll one by one, but neither the
values of DNP3 nor the sessions.
They were made on one Linux computer with 16 cores, 62 GB of memory and a local NVMe disk, with a release build and
four decoding helpers. Other programs used about 2 of its 32 processor threads meanwhile. Each run took 300 seconds, if
nothing else is said, and was made once. The [profile](qualification.json) describes the traffic.

**Nothing was missing, doubled or wrong in any run**, also with files that came late or damaged and a server that was
killed. `hard-rotation` loses files on purpose. Of its 11,960 polls, 1,160 were right and verified, 9,200 right and marked as
uncertain, and 1,600 were in the lost files, which the status named.

**It is fast enough for most of this traffic, but not for all.** The times are for 95 of 100 requests, and a miss
is bold:

| Traffic | Outcome | Packets per second | Mbit/s | File can be searched | Modbus is decoded, half / 95 of 100 files | Rest after the end | List of sessions | Open evidence | Repeat a search |
|---|---|---:|---:|---:|---:|---:|---:|---:|---:|
| `mixed`, plant network, twice its rate | `passed` | 2,456 | 21.2 | 3.1 s | 7 / 14 s | 6 s | 0.3 s | 1.6 s | 0.2 s |
| `mixed`, normal rate, 30 minutes | `failed` | 1,232 | 10.6 | 4.2 s | 9 / 25 s | 7 s | 0.7 s | **2.07 s** | 0.5 s |
| `dense-ot`, 1,000 polls a second | `passed` | 2,989 | 1.5 | 2.2 s | 20 / 33 s | 17 s | 0.1 s | 1.6 s | 0.5 s |
| `dense-ot`, with 12 helpers | `passed` | 2,990 | 1.5 | 2.6 s | 8 / 11 s | 8 s | 0.2 s | 1.8 s | 0.8 s |
| `dense-ot`, 500 polls a second | `failed` | 1,495 | 0.8 | 2.4 s | 14 / 23 s | **16 s** | 0.1 s | 1.5 s | 0.4 s |
| `long-polls`, twice its rate | `passed` | 399 | 0.2 | 2.4 s | 3 / 4 s | 2 s | 0.02 s | 1.1 s | 0.1 s |
| `hard-rotation`, late, missing and damaged files | `passed` | 742 | 2.6 | 17 s | 6 / 17 s | 2 s | 0.03 s | 0.4 s | 0.1 s |
| `people`, four at the same time | `failed` | 2,257 | 21.1 | 3.5 s | 6 / 11 s | 5 s | 0.9 s | **2.04 s** | 1.4 s |
| `people`, on 4 cores with 8 threads | `failed` | 2,257 | 21.1 | 3.3 s | 6 / 12 s | 5 s | 0.8 s | **2.2 s** | 1.5 s |
| `short-flows`, 59,801 sessions | `failed` | 1,594 | 0.8 | 3.9 s | | 2 s | **1.3 s** | 0.8 s | |
| `large-frames` | `failed` | 19,259 | 200 | 8.3 s | | 7 s | 0.03 s | **too large** | |

A file lasted 10 seconds, with `long-polls` 30 and with `hard-rotation` 5. The 17 seconds include
the wait for files that came late on purpose, so no target applies to them. "Rest after the end" is how long it took
until the status said that everything was done after the recorder had stopped. The check asks for the moment in which the last
file was decoded, which is up to some seconds earlier, and allows 15 seconds.

What this means:

- **Four helpers are just enough for dense traffic.** Both runs of `dense-ot` with four helpers were at the limit, and one of them
  was over it. In runs made just before, both were a little over it. With 12 helpers there is room, and
  all programs together then take 3.3 GB of memory and not 1.3.
- **Opening evidence** is at its limit of 2 seconds with four people, and after 30 minutes of recording. Most of that time
  the connection is decoded again.
- **A recording gets a little slower as it goes on**, because each file adds sessions to the list and files to the workspace.
  How it goes on after 30 minutes was not measured.
- **The list of sessions** is built again after each new file. With 60,000 sessions that takes over one second.
- **A connection with more than 16,384 packets does not open whole.** The check asks for that, so `large-frames` fails. In the desktop, connections of
  Modbus, DNP3 and IEC 104 open in parts, and of all others the packets can be listed.
- **The workspace is much larger than captures of small packets**: 3.6 GB for 71 MB with `dense-ot`, 98 times as large with
  `long-polls`, and 3.5 GB for 807 MB with `mixed`. The 30 minutes took 13.9 GB for 2.4 GB. Most of it can be made again, and the oldest
  is removed when room is needed.
- **Old captures are removed only if [a rule](RECORDER.md#give-up-old-files-by-a-rule) says so.** A day of `mixed` at its normal rate is 116 GB of
  captures. When the disk budget is used up, importing stops and says so until there is room again. Plan the
  budget for the length of a trial, or for the number of files to keep. No run here used the rule.

The [receipts](../archive/2026/qualification/README.md) have all numbers. Not measured: a slower or a
network disk, a computer with little memory, more than 30 minutes, and several recorders at the same time.

## What is done and what is not

The columns are separate on purpose. *Tested* means the local gate, *measured* means
synthetic traffic on one Linux host, and *outside* means a real network, another system
or an independent product.

| Objective | Built | Tested | Measured | Outside | Limits and where it is described |
|---|---|---|---|---|---|
| Cleaning up never deletes what is still needed | yes | yes | | no | [Free space](INVESTIGATOR.md#free-space-from-old-snapshots). `test_discard`, `test_workspace_recovery` |
| One name never stands for two contents, also in old snapshots, saved cases and backups | yes | yes | | no | [ADR 0006](../adr/0006-rotation-store.md#one-name-one-content). About [10,000 files of a recorder](RECORDER.md#limits) in one workspace. `test_object_identities` |
| What a recorder lost, in the order of the recording and for each interface | yes | yes | | no | [Guide](RECORDER.md#what-the-recorder-lost). Not tried with a real recorder that loses packets. `test_follow` |
| Recovery after a kill, private files, limits on time, output and memory | yes | yes | | no | The memory limit works on Linux only. |
| A rotation is stored once and read once | yes | yes | yes | no | [ADR 0006](../adr/0006-rotation-store.md). An import still takes a little longer for every file that is there. `test_rotation_store` |
| Automatic retention | part | yes | | no | A recorder's description can say how many files the workspace keeps. Pinned cases stay. Inputs that no recorder brought are removed by hand. [Rule](RECORDER.md#give-up-old-files-by-a-rule). `test_follow` |
| The same transactions however a connection is divided, in every view, export and comparison | yes | yes | yes | part | Every message has one row with a lasting name. A few pairs near an edge are less certain than in the whole, and a few before a loss are more certain. 576,000 random polls with losses, copies and wrong order had no false pair among the verified ones, in the whole or in parts. An export holds about 4,000 register values. The comparison with the log of one public Zeek capture agrees in 39,971 of 39,972 messages. `test_parts`, `test_long_views`, `crates/bundle/tests/it/truth.rs` |
| Pairs after lost bytes or a request without a response when a client reuses one identifier | yes | yes | yes | no | Such pairs are marked, and a filter hides them. They are right for clients that wait for each response. A device that is always one answer behind cannot be told from a normal one, and gets pairs with the request before. [Rules](../streaming/CONTRACT.md#transactions) |
| Results that later files do not make worthless | yes | yes | yes | no | [Replay jobs](replay-jobs.md). `test_replay_keys` |
| Repeated searches that read only what they need | yes | yes | yes | no | A new process reads all packet headers once for the quality view. |
| Find rare transactions without reading all of them | yes | yes | yes | no | Each connection or part has an outline of its rows. A question that every part can answer still reads all of them. [Results](../STATUS.md#searching-decoded-traffic-again). `test_row_outline` |
| Follow a recorder without help, with progress, delays and reasons | yes | yes | yes | no | [Guide](RECORDER.md). `test_follow` |
| A check of the whole chain that can fail | yes | yes | yes | no | [The check](#run-the-check) compares each file, packet and session, and each message and point of the three protocols, with a list of its own, in a long run a [sample](#how-much-is-compared) of the messages. With a real recorder there is no such list of messages, and TShark reads a sample. `test_qualify_recorder`, `test_recorder_ledger`, `test_recorder_sessions`, `test_recorder_messages`, `test_recorder_reader` |
| Decode with several processor cores | yes | yes | yes | no | A very dense network still talks faster. [Results](#measured-with-synthetic-traffic) |
| Sessions of a period, also with more than 65,536 | yes | yes | | no | [Session queries](../search/SESSION_QUERIES.md). `test_session_query` |
| Filters for capture point, interface, VLAN, network and TCP signs in the session list | yes | yes | | no | Groups only by endpoint, port, transport and close. [Session queries](../search/SESSION_QUERIES.md#where-and-how-a-session-was-seen). `test_session_query` |
| Save, list, check and pass on cases in the desktop | yes | yes | | no | One transaction in each, from any session, with or without packets. More of them need the [command line](../cases/PACKAGES.md#in-the-desktop). A session without decoded transactions cannot be a case. A workspace takes [some thousands of cases](../cases/PACKAGES.md#retain-or-revise) over its life. |
| Search for DNP3 and IEC 104 like for Modbus | yes | yes | | part | One row for each point, with value, quality, station time and outcome. The points of every kind of object agree with TShark. Replies in long connections are as certain as in short ones. The timeline, baselines and questions are for Modbus only. [Guide](../search/POINTS.md). `test_point_rows` |
| Arkime and Zeek | part | yes | | part | Compared with the expected output of their own tests, and with one public Zeek capture and its log. Both programs were run once, on 31 small captures, to [compare their sessions](OBSERVERS.md) with these. The searches, summaries and logs that people rely on were not compared. [Arkime](ARKIME.md), [Zeek](ZEEK.md) |
| Read parts of remote objects, sign-in, failover | no | | | | [Shared worker](SHARED.md) |
| Packages, updates, other systems | part | yes | | no | [Deployment](DEPLOYMENT.md) |
| Independent security review | no | | | no | [Security](../../SECURITY.md) |

## What to do next

[What is still open](OUTSTANDING.md) lists every known fault and limit. The largest steps without the
owner of a network, in this order:

1. Keep the state of a connection from one input to the next, so that it is not cut there. Store decoded values in less space.
2. Repeat the measurements above for a day, and on a computer with less memory and a slower disk.
3. Run Arkime, Zeek and TShark on the same captures.

With the owner: answer the questions above, run the check next to the recorder, and let two people
do the [pilot](PILOT.md) with approved captures. Only then decide about live capture and alerts.
