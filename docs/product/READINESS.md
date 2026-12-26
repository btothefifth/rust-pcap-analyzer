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
| Follow the finished files of a recorder on one Linux computer, next to the tools in use today | **Go for a trial** once the [questions](#what-the-owner-has-to-supply) about the recorder are answered | Works with synthetic traffic and with files that `dumpcap` wrote. Nothing was lost, but [some requests are slow and dense Modbus is decoded minutes later](#measured-with-synthetic-traffic). Rates and formats of the real network are unknown. |
| Rely on it instead of the tools in use today | **No go** | No real network, no agreed targets, no comparison with Arkime or Zeek on the same traffic, and no trial by its users. |
| Windows or macOS | **No go** | Never run there since the workspace changed. |
| A server for several people, or the cloud | **No go** | A prototype on one computer. Four people at the same time wait for each other. Sign-in, restoring the stored objects on their own, and failover are missing. |
| Capture without a recorder, live decoding, alerts, a language model | **Not started** | They wait for a decision after the trial. |

A trial needs little: the recorder stays as it is, and the follower only reads its folder. To
stop, end the program. Do not let it be the only copy of a capture.

## Gates

| Gate | Needed | State |
|---|---|---|
| 0. No data is lost | Cleaning up keeps what a later snapshot needs. A killed program is recovered. Files are private. One name never stands for two contents. | **Built and tested on Linux.** A later review found that a file could get the name of another one that an older snapshot still uses. That is refused now, and its fix still needs an independent review. |
| 1. History grows with the traffic | Each file is stored once and only new files are read. Old traffic can be removed by a rule. Backup, restore, upgrades and damaged files are tested. | **In part.** The first and the last work on Linux. A long connection is decoded again after each file, the stored results are up to 49 times as large as the captures, and nothing is removed by a rule. |
| 2. Transactions are right | The same answer however a connection is divided. Every view says how sure it is and rests on verified pairs only. Long connections can be opened, and answers are fast enough. | **In part.** All views use the same [certainty](../search/TRANSACTIONS.md#how-sure-a-reply-is). A session of more than 16,384 packets [opens in parts](INVESTIGATOR.md#open-a-long-session), if it looks like Modbus, DNP3 or IEC 104. The packets of any other one [can be listed](INVESTIGATOR.md#look-at-the-packets-of-a-session). Requests are [not fast enough](#measured-with-synthetic-traffic) while dense traffic is decoded. |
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
which is 20 GiB by default. Everything in it is removed at the end.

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

- Each file is compared by name, length and SHA-256, and each packet by its number in the file.
  The other side of the comparison is not the follower. It is the list of the program that wrote the
  synthetic traffic. For a real recorder the check reads each finished file once itself.
- Each synthetic Modbus poll is looked for with its addresses, identifiers, values and times. The
  receipt counts separately those that are missing, there twice, in a wrong pair, with a wrong value or
  uncertain. A poll in a file that was lost on purpose is `lost_on_purpose`, and only a connection
  that lost one may have uncertain polls after it.
- Nobody has such a list for a real recorder, so there these checks are `not_measured`. With Modbus
  a real recorder can therefore not get further than `not_qualified`.
- All work must be done at the end. A run also ends when the rest will never be done, for example
  because the room for decoded results is full. Then `left_undone` says what it is, and a check fails.
- A search must find everything, the second time too and with the same rows. One that stops at a limit
  of the desktop is incomplete, and so is one that was refused or not answered. An incomplete answer
  is not counted as a fast one.
- A file that is missing, refused, changed or late fails a check, and so does anything else that
  holds up the import or the decoding. If the names of the files have no number, nobody can say
  whether one is missing, so this is `not_measured`.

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

The check reads these fields of the [profile](qualification.json), and only keeps the others:

| Field of `owner` | Use |
|---|---|
| `traffic.file_seconds` | Needed for a real recorder. Without it nobody can say whether a file is searchable before the next one. |
| `traffic.modbus_ports` | A list of ports, if the description of the recorder has no `decode`. With `not_applicable` there is nothing to search for. For another port than 502 the description needs a [`decode` that names the protocol](RECORDER.md#decode-in-advance), or the searches are incomplete and fail. |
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

**These numbers come from an earlier version of the check, which could say `passed` for a run that
had failed.** It counted packets and transactions, and did not compare each one. The times stay
useful for a comparison. The words "passed" and "nothing was lost" need a new run with the check
described above. So far there are two short ones on the same computer:

| Traffic | Time | Outcome | Packets | Modbus polls |
|---|---:|---|---|---|
| `hard-rotation` | 120 s | `passed` | 81,276 of 81,276 compared and equal | Of 4,760, 1,160 right and verified, 3,200 right and uncertain, 400 in files that were lost on purpose. None missing, doubled or wrong. |
| `mixed` | 100 s | `failed` | equal | None missing, doubled or wrong. Decoding needed 11.2 s after the end, and 10 were allowed. |

The runs of the earlier version were made on one Linux computer with 16 cores, 62 GB of memory and a local NVMe disk, with a release build
and four decoding helpers. Each took 300 seconds, and the one of the plant network at its
normal rate 30 minutes. The [profile](qualification.json) describes the traffic. Only
`long-polls` and `hard-rotation` met all targets.

**No loss was seen.** The number of imported packets was that of the files that came, a search
afterwards counted as many Modbus requests as were in them, and the workspace was intact. That was
so in every run, also with files that came late or damaged and a server that was killed. The files
that never came were named.

**It is not always fast enough.** The times are for 95 of 100 requests, and a miss is bold:

| Traffic | Packets per second | Mbit/s | File can be searched | Modbus is decoded, half / 95 of 100 files | List of sessions | Open evidence | Repeat a search |
|---|---:|---:|---:|---:|---:|---:|---:|
| `mixed`, plant network, twice its rate | 2,456 | 21.2 | 4.3 s | 44 / 106 s, **falls behind** | 0.7 s | **3.8 s** | 2.6 s |
| `mixed`, normal rate, 30 minutes | 1,232 | 10.6 | 5.6 s | 66 / 171 s | **2.2 s** | **4.8 s** | **3.1 s** |
| `dense-ot`, 1,000 polls a second | 2,989 | 1.5 | 4.8 s | 284 / 384 s, **falls behind** | 0.8 s | **3.3 s** | 2.1 s |
| `dense-ot`, 500 polls a second | 1,495 | 0.8 | 3.6 s | 153 / 223 s, **falls behind** | 0.8 s | **2.9 s** | 1.9 s |
| `long-polls`, twice its rate | 399 | 0.2 | 2.4 s | 10 / 31 s | 0.4 s | 1.3 s | 0.1 s |
| `hard-rotation`, late, missing and damaged files | 742 | 2.6 | 21 s | 9 / 25 s | 0.04 s | 0.4 s | 0.1 s |
| `people`, four at the same time | 2,256 | 21.1 | 4.1 s, **falls behind** | 34 / 66 s, **falls behind** | 0.4 s | **6.4 s** | **7.0 s** |
| `short-flows`, 59,801 sessions | 1,594 | 0.8 | 3.9 s | | **2.2 s** | 0.4 s | |
| `large-frames` | 19,264 | 200 | 8.3 s | | 0.03 s | **too large** | |

A file lasted 10 seconds, with `long-polls` 30 and with `hard-rotation` 5. The 21 seconds include
the wait for files that came late on purpose, so no target applies to them.

What this means:

- **Decoding is the narrow place.** After the recorder had stopped, the four helpers worked off about
  850 polls of four registers a second. While it runs they manage less, because a connection that
  stays open is decoded again from its beginning after each file until it has about 2,000 polls.
  Files that wait are not lost. They can be searched by session at once, and by transaction later.
  With 12 helpers half of the files with 1,000 polls a second were decoded after 99 seconds instead
  of 284, but more and more still waited. How dense traffic goes on after five minutes was not measured.
- **The first list of sessions after a new file** reads all sessions again. That takes about one
  second for 30,000 when nothing else runs. The next lists take some hundredths of a second.
- **Opening evidence** is slow while connections are decoded, and when its stored result was
  removed to save space and has to be made again.
- **People and the recorder wait for each other**, because the server does one thing at a time and
  they take turns. With four people the last file could be searched 16 seconds after it was
  finished. The check allows 15, so it says that importing falls behind.
- **The first search** for transactions has no target. For 95 of 100 it took up to 6 seconds with four
  people, and up to 4.4 seconds with one.
- **A connection with more than 16,384 packets did not open** from the list of sessions. The answer
  was `limit_exceeded`. With `large-frames` that was every connection, and with `people` it was 4 of 196
  requests. Those of Modbus, DNP3 and IEC 104 now open in parts. The packets of the others can be listed.
- **The workspace is much larger than captures of small packets**: 3.5 GB for 71 MB with
  `dense-ot`, and 2.8 GB for 807 MB with `mixed`. The 30 minutes took 12.1 GB for 2.4 GB. Most of
  it can be made again, and the oldest is removed when room is needed.
- **Old captures are not removed by themselves.** A day of `mixed` at its normal rate is 116 GB of
  captures. When the disk budget is used up, importing stops and says so until somebody removes old
  inputs. Plan the budget for the length of a trial.

The [receipts](../archive/2026/qualification/README.md) have all numbers. Not measured: a slower or a
network disk, a smaller computer, more than 30 minutes, and several recorders at the same time.

## What is done and what is not

The columns are separate on purpose. *Tested* means the local gate, *measured* means
synthetic traffic on one Linux host, and *outside* means a real network, another system
or an independent product.

| Objective | Built | Tested | Measured | Outside | Limits and where it is described |
|---|---|---|---|---|---|
| Cleaning up never deletes what is still needed | yes | yes | | no | [Free space](INVESTIGATOR.md#free-space-from-old-snapshots). `test_discard`, `test_workspace_recovery` |
| One name never stands for two contents, also in old snapshots, saved cases and backups | yes | yes | | no | [ADR 0006](../adr/0006-rotation-store.md#one-name-one-content). About 64,000 files in one workspace. `test_object_identities` |
| What a recorder lost, in the order of the recording and for each interface | yes | yes | | no | [Guide](RECORDER.md#what-the-recorder-lost). Not tried with a real recorder that loses packets. `test_follow` |
| Recovery after a kill, private files, limits on time, output and memory | yes | yes | | no | An empty marker after a power cut is deleted by hand. The memory limit works on Linux only. |
| A rotation is stored once and read once | yes | yes | yes | no | [ADR 0006](../adr/0006-rotation-store.md). An import still takes a little longer for every file that is there. `test_rotation_store` |
| Automatic retention | no | | | | People remove old inputs and snapshots. Pinned cases stay. |
| The same transactions however a connection is divided, in every view, export and comparison | yes | yes | yes | part | Every message has one row with a lasting name. A few pairs near an edge are less certain than in the whole, and a few before a loss are more certain. 576,000 random polls with losses, copies and wrong order had no false pair among the verified ones, in the whole or in parts. An export holds about 4,000 register values. The comparison with the log of one public Zeek capture agrees in 39,971 of 39,972 messages. `test_parts`, `test_long_views`, `crates/bundle/tests/it/truth.rs` |
| Pairs after lost bytes or a request without a response when a client reuses one identifier | yes | yes | yes | no | Such pairs are marked, and a filter hides them. They are right for clients that wait for each response. A device that is always one answer behind cannot be told from a normal one, and gets pairs with the request before. [Rules](../streaming/CONTRACT.md#transactions) |
| Results that later files do not make worthless | yes | yes | yes | no | [Replay jobs](replay-jobs.md). `test_replay_keys` |
| Repeated searches that read only what they need | yes | yes | yes | no | A new process reads all packet headers once for the quality view. |
| Find rare transactions without reading all of them | yes | yes | yes | no | Each connection or part has an outline of its rows. A question that every part can answer still reads all of them. [Results](../STATUS.md#searching-decoded-traffic-again). `test_row_outline` |
| Follow a recorder without help, with progress, delays and reasons | yes | yes | yes | no | [Guide](RECORDER.md). `test_follow` |
| A check of the whole chain that can fail | yes | yes | yes | no | [The check](#run-the-check) compares each file, packet and synthetic poll with a list of its own. With a real recorder there is no such list for Modbus. `test_qualify_recorder`, `test_recorder_ledger` |
| Decode with several processor cores | yes | yes | yes | no | A very dense network still talks faster. [Results](#measured-with-synthetic-traffic) |
| Sessions of a period, also with more than 65,536 | yes | yes | | no | [Session queries](../search/SESSION_QUERIES.md). `test_session_query` |
| Filters for capture point, interface, VLAN, network and TCP signs in the session list | yes | yes | | no | Groups only by endpoint, port, transport and close. [Session queries](../search/SESSION_QUERIES.md#where-and-how-a-session-was-seen). `test_session_query` |
| Save, list, check and pass on cases in the desktop | yes | yes | | no | One transaction in each, from any session, with or without packets. More of them need the [command line](../cases/PACKAGES.md#in-the-desktop). A session without decoded transactions cannot be a case. A workspace takes [some thousands of cases](../cases/PACKAGES.md#retain-or-revise) over its life. |
| Search for DNP3 and IEC 104 like for Modbus | yes | yes | | part | One row for each point, with value, quality, station time and outcome. The points of every kind of object agree with TShark. Replies in long connections are as certain as in short ones. The timeline, baselines and questions are for Modbus only. [Guide](../search/POINTS.md). `test_point_rows` |
| Arkime and Zeek | part | yes | | part | Compared with the expected output of their own tests, and with one public Zeek capture and its log. Neither program was run. [Arkime](ARKIME.md), [Zeek](ZEEK.md) |
| Read parts of remote objects, sign-in, failover | no | | | | [Shared worker](SHARED.md) |
| Packages, updates, other systems | part | yes | | no | [Deployment](DEPLOYMENT.md) |
| Independent security review | no | | | no | [Security](../../SECURITY.md) |

## What to do next

[What is still open](OUTSTANDING.md) lists every known fault and limit. The largest steps without the
owner of a network, in this order:

1. Keep the state of a connection from one file to the next, so that nothing is decoded twice. Store decoded values in less space, and remove old ones by a rule.
2. Repeat the measurements above with the new check, also on a smaller computer and for longer.
3. Run Arkime, Zeek and TShark on the same captures.

With the owner: answer the questions above, run the check next to the recorder, and let two people
do the [pilot](PILOT.md) with approved captures. Only then decide about live capture and alerts.
