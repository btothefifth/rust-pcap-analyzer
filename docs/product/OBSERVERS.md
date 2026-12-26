# Comparing offline observers and choosing a capture path

## What we compared

We ran the release indexer, [Arkime Capture 7.0.0-rc2](https://github.com/arkime/arkime/releases/tag/v7.0.0-rc2)
and Zeek 9.0.2 on identical local inputs. We used Arkime's offline test
output and [Zeek's connection log](https://docs.zeek.org/en/current/logs/conn.html).
The [per-input counts and SHA-256 digests](observer-counts.csv) include
the disagreements. Each tool ran separately on each file.

| Inputs | Packets | Native sessions | Arkime documents | Zeek connections | Tuples with equal packet counts |
|---|---:|---:|---:|---:|---:|
| 22 local synthetic inputs | 13,599 | 256 | 255 | 255 | 246 of 250 |
| 9 public Zeek traces | 576 | 58 | 58 | 65 | 55 of 57 |
| Total | 14,175 | 314 | 313 | 320 | 301 of 307 |

One mixed file contributes 13,152 packets. The sample represents specific
protocols and boundary cases. It cannot establish a site's traffic mix,
capture loss, Viewer search latency, packet retrieval cost or sustained rate.
Keep the [Arkime deployment decision](ARKIME.md#deployment-decision) open.
A [comparison with Zeek logs](ZEEK.md) also needs the operator's scripts and
policy. Stock logs carry VLANs only when a policy script adds them.

Within **each file**, group by IP protocol and unordered address/port
endpoints. In the CSV, `keys` counts those groups. `counts` counts groups
with equal packet sums. `ids` counts groups where every Community ID
agrees with the independently computed v1 digest. Never merge native
sessions on that basis. Grouping deliberately loses VLAN and generation
distinctions so one can see how each tool splits the same traffic.

For the 299 groups with one row per tool (`single`), all 299 starts
agreed at Arkime's floored millisecond and within one microsecond of Zeek
(`start`). In 296 groups the ordered packet counts agreed (`vector`).
Native assigned 14,168 packets and recorded seven unassigned. Arkime
reported 14,167 and Zeek 14,172. These are sums of the tools' counters,
not a measurement of sensor drops.

### Fresh-process cost on the mixed input

Six trials per tool ran in all six tool orders with fresh outputs and
a warm file cache. Wall time includes startup. The columns show medians
apart from maximum RSS. Native wrote a durable index, Arkime emitted test
JSON without OpenSearch and Zeek wrote JSON logs. This measures the
cost of each stated operation on a 1,093,848-byte file. Do not rank
deployment throughput or retention cost from these different outputs.

| Operation | Wall ms | Maximum RSS KiB | Output KiB |
|---|---:|---:|---:|
| Native index build | 66.5 | 8,208 | 1,139 |
| Arkime Capture dry run | 61.4 | 66,448 | 379 |
| Zeek offline logs | 222.9 | 130,036 | 912 |

## What differed

- On the mixed capture, all three tools counted 13,152 packets across
  193 tuples. Arkime emitted four linked DNS documents for the native
  768-packet UDP session. Zeek reported one connection. All three
  identified 48 Modbus sessions. Arkime identified 48 BGP and 48 IEC
  104 sessions as well. Zeek's default service labels omitted both on
  this input. The native index marked 48 IEC 104 candidates. The index
  probe and a full protocol replay answer different questions.
- On the seven-packet split FC23 exchange all packet counts agreed.
  Arkime labeled it TCP, Zeek logged a Modbus request and response,
  and native replay mapped the read to address 43981 with quantity 2.
  On the public small Modbus trace all three identified 16 Modbus
  conversations. Both native snapshot and Zeek logged 32 messages.
- On that same public trace, 17 of 19 connections had different
  Community IDs in Zeek. The two IP addresses were identical. Hashing
  the lower port first reproduced native and Arkime results. Reversing
  the ports reproduced Zeek's values. Those are the only 17 disagreements
  in 307 groups. Keep mismatched IDs visible to reviewers. The
  [Community ID specification](https://github.com/corelight/community-id-spec)
  describes the ordering. A tuple comparison can explain a disagreement
  without overriding a rejected join.
- The six packet-total disagreements came from a retransmitted DNP3
  segment (Arkime counted six, the others seven), overlapping TCP
  generations (native left frame 7 unassigned), the two rotated
  industrial cases (three fewer packets in Arkime for each reused
  tuple with VLAN 42 traffic), fragmented IPv6 DNS (four native
  unassigned fragments) and port 502 reuse (two native frames
  following closure lacked a new SYN). Equal totals can also hide
  different boundaries. Zeek split the long DNS tuple into eight
  connections. On DNP3 over UDP Zeek reported 4/19 packets by direction
  where native and Arkime reported 19/4.
- A second Zeek pass with checksum validation enabled changed the small
  Modbus trace from 19 connections with 32 Modbus messages to 35
  connection rows with no Modbus messages. Zeek warned about possible
  checksum offload. Capture provenance must settle that question.

## Cross-check through Arkime Viewer and packet exports

A separate run used an empty, disposable OpenSearch 2.19.3 instance
and a loopback Arkime Viewer. Capture copied the mixed file into private
storage. We requested all sessions covering its ten-second selection
with a 1,000-row limit. The Viewer reported 196 total and 196 filtered
documents. The [saved-query comparator](ARKIME.md) found 192 individual
matches and one four-document split across 193 native sessions.

We fetched all 196 packet exports and combined the four linked DNS parts
in capture order. Native exports used the same source and a separate
record-verified manifest per session. Four batches of at most 60 sessions
kept repeated source verification within the comparator's input limit.
The checks covered every one of the 13,152 frames.

- All 193 packet multisets matched on content digest, original length and
  timestamp without rounding. A separate ordered comparison also matched
  all 193. The union with multiplicities matched the original input.
- Replaying the 48 Modbus exports yielded 2,016 messages matching Zeek
  on endpoints, role, transaction ID, unit and function with multiplicity.
  Native produced 1,008 read mappings. Arkime reported unit 1 and function
  3 on every one of these sessions.
- Across the 48 DNP3 exports, 1,008 Zeek rows agreed with native counts
  of 1,008 READ requests and 1,008 RESPONSE messages by endpoint and
  function, including the response indication bits. Native correlation
  retained 240 ambiguous groups due to sequence reuse, because it did not yet use the
  [order](../streaming/CONTRACT.md#transactions) of DNP3 messages. Field agreement
  does not establish a unique pairing.

To reproduce with a private test installation, use the mixed source
digest in the CSV. Set the TCP idle and save timeouts to 480 seconds,
UDP timeout to 60 seconds and maximum packets to 10,000. Use capture
copy mode and preserve the query's node, ID, root ID, endpoints, protocol,
Community ID, first and last times, and packet counts. Request the PCAP
for each document and compare each complete linked set with native
`pcap-session export-session` output. Keep a separate ordering check,
since the standard packet comparator compares multiplicities.

The sample exercises real storage and retrieval. It is too small for a
cost or latency decision. The Viewer and CLI performed different work
and the validation suite shared the host.

## Larger local comparison

The larger run used the same observer builds and a fresh loopback
OpenSearch instance. Generate the mixed file with `--mib 16`. Its
16,778,484 bytes have SHA-256
`7247a8d8b020edf5fdf00626fbc4d2e387c80aeaec198a6bf075c94883182d0e`.
Use a 17 MiB input limit, 210,000 packet limit and 128 MiB of index
work space. We checked this file with the buffered reader before the
subsequent allocation and filtered-query changes. With the revised reader
the index receipt and all six stored files matched the earlier run byte
for byte. The original and revised search programs also produced identical
pinned results across all sessions and each TCP and UDP selection.

All three observers counted **200,266 packets**. Grouping the packet
counts by Community ID gave identical totals for each of 961 groups.
Arkime stored 1,019 documents. We retrieved every document and joined
the 59 DNS parts by root ID in time order. We compared all 961 native
exports with those groups. The ordered lists of packet digests, original
lengths and exact timestamps matched, as did their union with the source.
A separate origin-manifest check covered 17 selected sessions including
DNS, totaling 14,758 packets, in batches of five or fewer.

On the 240 Modbus sessions, all 30,238 message keys agreed with Zeek.
Native replay produced 15,119 read mappings. For DNP3 both sides counted
30,238 messages with matching endpoint, request or response, function
and response indication values. Native kept 3,840 ambiguous groups.
These comparisons use the same fields and checksum policy as above.

| Local operation | Median | Nearest-rank p95 | Trials |
|---|---:|---:|---:|
| Build native single-file index | 483 ms | — | 3 |
| Write Zeek JSON logs | 554 ms | — | 3 |
| Read all pinned native sessions in a fresh process | 33 ms | 39 ms | 25 |
| Query all Arkime documents on the running Viewer | 54 ms | 84 ms | 25 |
| Native record-verified PCAPNG export per session | 91 ms | 110 ms | 961 |
| Viewer PCAP retrieval per document | 12 ms | 19 ms | 1,019 |

The single-file index occupied 15,508,614 bytes and the median Zeek
log set occupied 13,224,296 bytes. Maximum process RSS was 8,016 KiB
and 134,084 KiB respectively. The separate native chain ingest returned
a visible result in 1.01 s. Arkime Capture copy mode took 1.22 s and
the first complete Viewer response arrived at 1.33 s, including polling.
Both were single trials. The Viewer query selected the twenty seconds
from Unix time 1700000000 with a 2,000-document limit. The native
query used a single-member chain, its visibility pin and no filter.

The operations differ. Native export starts a process and checks the
source and records on each selection. Viewer is a persistent service
retrieving a stored document, and a document can cover part of a session.
Investigate amortizing repeated source checks for a batch of selections
against one immutable source. Preserve per-record verification. These
figures include neither a real recorder nor the cost of an operator's
database, replicas, retention or log policy.

## Repeating the comparison

Use the 16 capture files under `fixtures/semantics`, the topology fixture,
and all four directories under `fixtures/rotated`. For each rotation
append its numbered members in order with `mergecap -a -F pcap`. Also
convert the setpoint PCAPNG to classic PCAP with that tool. Compare the
resulting file on all three sides. This flattens interface metadata and
precision. Test chain continuity separately on the original files.
Generate the mixed input with `python3 -m scripts.bench generate mixed.pcap --mib 1`.

The nine public samples come from the [Zeek test traces](https://github.com/zeek/zeek/tree/v9.0.2/testing/btest/Traces).
The CSV prefixes their stems with `zeek_`. Use `dnp3/dnp3.pcap`,
`dnp3/dnp3_udp_read.pcap`, `dns/long-connection.pcap`, `http/get.pcap`,
`http/get_nosyn.pcap`, `ipv6-fragmented-dns.pcap`,
`modbus/modbusSmall.pcap`, `modbus/modbus-and-non-modbus-p502.pcap`
and `ntp/ntp.pcap`. Check every source digest before comparing.

Use a new directory per case with a local input of at most 2 MiB and
32,768 packets. Set CAPTURE and BIN to absolute paths. Use an isolated
Arkime configuration pointing to its distributed parsers, with one packet
thread, maxStreams 10000 and a private output directory. The local runs
used 25-second deadlines, a 64 MiB per-file cap and address-space bounds
of 512 MiB for native, 1536 MiB for Zeek and 3072 MiB for Arkime.

```sh
"$BIN/pcap-index" build "$CAPTURE" index --object-key sample --object-version v1 \
  --source-bytes 2097152 --max-sessions 4096 --work-bytes 33554432 \
  --sort-memory 2097152 --metadata-records 128 --fragment-bytes 65536 --tcp-provisional-fins 8
capture --dryrun --tests -q -c "$ARKIME_CONFIG" -n test -r "$CAPTURE" --packetcnt 32768 2>arkime.json
zeek -C -r "$CAPTURE" LogAscii::use_json=T policy/protocols/conn/community-id-logging policy/protocols/conn/vlan-logging
```

Read native `sessions.ndjson` and the receipt's assigned and unassigned
counts. For this Arkime version take each `sessions3[].body` and its
`header.index._id`. Preserve `rootId` when grouping linked records.
`--tests` is version-specific. [Dry run](https://arkime.com/settings)
bypasses database publication. Read Zeek `conn.log` and `modbus.log`
as JSON lines. Repeat Zeek in a separate directory without `-C` to
check policy sensitivity. The [Arkime](ARKIME.md) and [Zeek](ZEEK.md)
comparisons match single sessions and are separate from this offline count audit.

## Capture architecture

Zeek can [read a file or listen on an interface](https://docs.zeek.org/en/current/quickstart.html).
Its [event engine](https://docs.zeek.org/en/current/about/architecture.html)
turns packet, session and file analysis into events. Script handlers
choose what to log. Linux deployments can use
[AF_PACKET fanout](https://docs.zeek.org/en/current/cluster-setup.html)
to distribute flows among workers. Zeek's
[capture loss estimate](https://docs.zeek.org/en/current/scripts/policy/misc/capture-loss.zeek.html)
uses acknowledgements across gaps. A kernel socket drop counter measures
something different.

For a bounded observation, [pcap-product live](LIVE_CAPTURE.md) reads one
dumpcap source into the stream engine, writes a byte-identical recording,
and publishes its receipt after analysis. It delegates capture to a
local provider and uses compiled analyzers for the event handlers.
Provisional events arrive while the file is open. Search uses the sealed file.

The separate [Linux AF_PACKET writer](FFI_LIVE.md) requires
explicit opt-in, captures on one Ethernet interface, uses kernel timestamps,
enforces packet and file limits, and publishes one closed PCAP with a
drop summary. The local gate exercises permission denial only. It has no
continuous rotation, worker fanout or script runtime.

**For sustained feeds**, accept
closed files from an existing rotating recorder first. Bind each file to
a capture point, sequence, source digest, original clock and interface
metadata. Record filter, snap length and drop-counter availability with
the acquisition receipt. Feed ordered members to the existing
[chain and catalog](../search/CONTRACT.md), with explicit gaps, a bounded
queue and a backlog metric. Retain packets for replay. Publish derived
events to downstream consumers or correlate independent Zeek logs at
the same observation point. Keep kernel drops, inferred transport gaps
and missing files separate.

Treat continuous recording and live analysis as separate decisions.
Only take on rotation and outage spooling if an existing recorder cannot
satisfy the retention and delivery requirements. Track unindexed files
through restarts. A missing drop counter is unknown, never zero.

Before adding live workers, rehearse restart, duplicate delivery, a
missing rotation, clock reversal and a reader slower than the writer.
Measure the oldest unindexed file and seal-to-search p95 under the
intended rate. If one ordered consumer cannot keep up, shard independent
capture points first. Any later flow fanout needs explicit fragment
ownership, consistent bidirectional assignment and preserved packet
references across rotation.
