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
| Follow the finished files of a recorder on one Linux computer, next to the tools in use today | **Go for a trial** once the [questions](#what-the-owner-has-to-supply) about the recorder are answered | Works with synthetic traffic and with files that `dumpcap` wrote. Rates and formats of the real network are unknown. |
| Rely on it instead of the tools in use today | **No go** | No real network, no agreed targets, no comparison with Arkime or Zeek on the same traffic, and no trial by its users. |
| Windows or macOS | **No go** | Never run there since the workspace changed. |
| A server for several people, or the cloud | **No go** | A prototype on one computer. Sign-in, restoring the stored objects on their own, and failover are missing. |
| Capture without a recorder, live decoding, alerts, a language model | **Not started** | They wait for a decision after the trial. |

A trial needs little: the recorder stays as it is, and the follower only reads its folder. To
stop, end the program. Do not let it be the only copy of a capture.

## Gates

| Gate | Needed | State |
|---|---|---|
| 0. No data is lost | Cleaning up keeps what a later snapshot needs. A killed program is recovered. Files are private. | **Passed on Linux**, with an independent review. |
| 1. History grows with the traffic | Each file is stored once and only new files are read. Backup, restore and damaged files are tested. | **Passed on Linux**, with an independent review. Reading selected parts of remote objects is not done. |
| 2. Transactions are right | The same answer however a connection is divided, and every view uses it. | **Passed on Linux**, with an independent review. Some pairs after lost packets stay [uncertain](../streaming/CONTRACT.md#transactions) and are marked. |
| 3. A real network | The owner's recorder, traffic, targets, comparison and users. | **Blocked.** Needs the owner. |
| 4. A supported installation | Packages, updates, other systems, security review. | **Blocked** in part. Only Linux from a checkout or a staged folder. |
| 5. Live capture, alerts, models | A separate decision. | Not started. |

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
shared when the captures cannot. It names the build, the programs and the computer.

`passed` is true only if every check held and every target was measured and met:

- A request without an answer counts as slower than all others. A search that stops at one of its
  limits fails a check. They are those of the desktop.
- A file that is missing, refused, changed or late fails a check, and so does anything else that
  holds up the import or the decoding.
- With a real recorder, fill in `file_seconds` under `traffic` in the profile. Without it nobody can say
  whether a file is searchable before the next one, so that target is not measured. The check
  also compares `seconds_until_searchable` and `people_at_the_same_time` under `service`. It does
  not compare the other fields of `owner` with anything.
- With an empty field in `owner` the receipt says `provisional`.

Targets of version 1, all proposals:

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

Not measured yet.

## What is done and what is not

The columns are separate on purpose. *Tested* means the local gate, *measured* means
synthetic traffic on one Linux host, and *outside* means a real network, another system
or an independent product.

| Objective | Built | Tested | Measured | Outside | Limits and where it is described |
|---|---|---|---|---|---|
| Cleaning up never deletes what is still needed | yes | yes | | no | [Free space](INVESTIGATOR.md#free-space-from-old-snapshots). `test_discard`, `test_workspace_recovery` |
| Recovery after a kill, private files, limits on time, output and memory | yes | yes | | no | An empty marker after a power cut is deleted by hand. The memory limit works on Linux only. |
| A rotation is stored once and read once | yes | yes | yes | no | [ADR 0006](../adr/0006-rotation-store.md). An import still takes a little longer for every file that is there. `test_rotation_store` |
| Automatic retention | no | | | | People remove old inputs and snapshots. Pinned cases stay. |
| The same transactions however a connection is divided, in every view, export and comparison | yes | yes | yes | part | An export holds about 4,000 register values. The comparison with the log of one public Zeek capture agrees in 39,971 of 39,972 messages. `test_parts`, `test_long_views` |
| Pairs after lost bytes when a client reuses one identifier | yes | yes | yes | no | Only for clients that wait for each response. Such pairs are marked, and a filter hides them. A device that is always one answer behind cannot be told from a normal one. [Rules](../streaming/CONTRACT.md#transactions) |
| Results that later files do not make worthless | yes | yes | yes | no | [Replay jobs](replay-jobs.md). `test_replay_keys` |
| Repeated searches that read only what they need | yes | yes | yes | no | A new process reads all packet headers once for the quality view. |
| An index over single transactions | no | | | | Rows are stored for each connection, and a search reads those of the connections that it selects. |
| Follow a recorder without help, with progress, delays and reasons | yes | yes | yes | no | [Guide](RECORDER.md). `test_follow` |
| Decode with several processor cores | yes | yes | yes | no | A very dense network still talks faster. [Results](#measured-with-synthetic-traffic) |
| Sessions of a period, also with more than 65,536 | yes | yes | | no | [Session queries](../search/SESSION_QUERIES.md). `test_session_query` |
| Filters for sensor, interface, VLAN, network and TCP flags in the session list | no | | | | Endpoint, port, transport, size and time only. |
| Save and check cases in the desktop | part | yes | | no | One baseline or sensor finding. Other cases need the [command line](../cases/PACKAGES.md). |
| Search for DNP3 and IEC 104 like for Modbus | no | | | | Their fields are decoded and shown, not searched. |
| Arkime and Zeek | part | yes | | part | Compared with the expected output of their own tests, and with one public Zeek capture and its log. Neither program was run. [Arkime](ARKIME.md), [Zeek](ZEEK.md) |
| Read parts of remote objects, sign-in, failover | no | | | | [Shared worker](SHARED.md) |
| Packages, updates, other systems | part | yes | | no | [Deployment](DEPLOYMENT.md) |
| Independent security review | no | | | no | [Security](../../SECURITY.md) |

## What to do next

1. Answer the questions above, or run the check next to the recorder and share the receipt.
2. Let two people do the [pilot](PILOT.md) with approved captures.
3. Meanwhile, without the owner: more filters in the session list, all kinds of cases in the
   desktop, an index over single transactions, and search for DNP3 and IEC 104.
4. Only then decide about live capture and alerts.
