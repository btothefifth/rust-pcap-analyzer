# Record and analyze one local capture

Use `pcap-product live` for an authorized, finite observation on one local
capture source. It needs a trusted [dumpcap](https://www.wireshark.org/docs/man-pages/dumpcap.html)
on PATH and permission to use that source. It does not request a permission
change or promiscuous mode. Build the ordinary Rust binaries with
`cargo build --offline --locked --workspace --bins`. File analysis works
without a provider installed.

## Example

On an isolated Linux loopback interface with a local application using UDP
5353, record up to 1,000 packets in 30 seconds. Use a new output directory
under a private, writable parent on a filesystem that supports hard links.

```sh
target/debug/pcap-product live observation \
  --allow-live-capture --interface lo --filter 'udp port 5353' \
  --duration 30 --max-packets 1000 --max-source-bytes 8388608 \
  --max-output-bytes 16777216 --profile it-full
```

Choose exactly one of `--filter` (a capture filter in libpcap syntax) and
`--all-packets`. Use an interface name made of letters, digits, dots, dashes
and underscores, or a positive local index from `dumpcap -D`. Names cannot
start with a dash or dot. An index can change between runs. A single source,
such as Linux `any`, may aggregate several physical interfaces. Verify the
source before starting. The filter and selector are visible in the process
arguments and the receipt. The recording contains raw bytes even when the
event view omits content. Apply capture access and retention rules to the
entire directory.

| Option | Default | Meaning |
| --- | --- | --- |
| `--duration` | required | 1 to 86,400 seconds of recording |
| `--max-packets` | 100,000 | provider stop count and independent analyzer cap, 1 to 2,147,483,647 |
| `--snaplen` | 262,144 | requested bytes per packet, 1 to 262,144 |
| `--buffer-mib` | 4 | requested capture buffer, 1 to 128 MiB |
| `--max-source-bytes` | 1 GiB | all PCAPNG bytes including metadata |
| `--max-output-bytes` | 1 GiB | complete NDJSON lines including newlines |
| `--profile` | `ics-full` | same registry as file analysis |
| `--run-id` | `analysis` | event chain identifier, reused on replay |

Budget separately for source, events and a receipt capped at 32 KiB, plus
filesystem overhead. The first provider stop condition ends recording.
Hitting a byte limit during analysis fails the run. It does not seal a
truncated file. Disk latency and analysis can delay completion.

## Watch events in another terminal

While the recorder is running, follow its local event log from the first line.

```sh
python3 -B -m tools.product.live watch observation \
  --timeout-seconds 60 --max-packets 1000 --max-source-bytes 8388608 \
  --max-output-bytes 16777216 --max-view-bytes 16777216
```

The watcher only reads local files. Use a private recording directory that
stays stable after publication. Starting late includes earlier events. The
watcher waits for complete lines and follows the same file across publication.
It cannot close a quiet TCP window. Use `preview` for an earlier reading.

Each `pcap-evidence.live-watch.v1` JSON line with kind `watch.event` is
provisional, including the summary of `capture.complete`. Use `sequence`
and `event_sha256` to find the original event. The view includes its kind,
status, session, direction, known protocol name, first frame and packet
reference count. `timestamp_ns` is from a packet observation when available.
Unknown protocol names are null. The view omits payloads, arbitrary event
fields, the run ID, interface and capture filter.

Only `watch.verified` identifies a locally verified recording. The watcher
waits for receipt publication and removal of the recorder’s temporary
receipt link, runs the same checks as `verify` and compares the
observed event bytes and SHA-256 with the committed log. The marker
also carries the verified interface statistics. Null means unreported.
A zero count does not establish complete capture. A missing marker
or nonzero exit leaves the view unverified. Ctrl-C stops the watcher alone.
If publication leaves both receipt links in place, the watcher waits up
to its deadline. Check the recording with `verify` after the writer exits.

The default deadline is 60 seconds (range 1 to 86,400). It includes waiting,
reading and verification. Use a responsive output sink and an external
process timeout if an OS read or write could block. Source and event-log
size limits default to 1 GiB each and the packet limit to 100,000.
`--max-output-bytes` bounds the event log, read once while following and
again by verification. `--max-view-bytes` bounds stdout including the end
marker and defaults to 64 MiB. Exceeding a limit stops the watcher.
For example, a recording with many events per packet can reach the
view limit before reaching the packet cap. A provisional packet check
covers the recorded data, alignment padding and block trailer. Extra
packet options may only become evident at the next record or final
length check. Full verification includes those bytes.

## Select a protocol log

Use `--protocol` to follow the tags of interest while the recorder runs.
Repeat the option for a union. The viewer still checks every event, packet
and limit. The final marker always describes the **entire recording**, even
when no summaries matched. Gaps in displayed sequence numbers are expected.

```sh
python3 -B -m tools.product.live watch observation --protocol dns --protocol tls
```

After publication, use `log` to read the full decoded data for the selected
protocols. Run this in a private directory. Unlike the summary view, the log
can include sensitive values and arbitrary application fields.

```sh
python3 -B -m tools.product.live log observation --protocol dns --protocol tls \
  --max-source-bytes 8388608 --max-output-bytes 16777216 \
  --max-packets 1000 --max-view-bytes 8388608
```

Selection uses the exact top-level protocol tag, across event kinds.
An untagged detector decision or a protocol mentioned only in nested data
does not match. For example, a session can carry TCP or UDP in its endpoint
key without an event tagged `tcp` or `udp`. An empty selection cannot rule
out that traffic. Use [transport filters](DISPLAY_FILTERS.md) to inspect it.

The log contains the original NDJSON envelopes with their
sequence numbers, hashes, packet references and evidence states. It preserves
recording order across protocols. Keep the complete recording to resolve
references and verify the chain. A subset can omit intermediate links.

The command stages the selection in a temporary file while verifying the
recording. Budget up to `--max-view-bytes` of scratch space (default 64 MiB)
plus the selected output if saving it. Nothing goes to stdout until verification
succeeds. A write failure can leave a partial output. Check for a zero exit
and the summary on stderr with the selected count, length and SHA-256,
source SHA-256 and final event hash. An empty selection succeeds with zero
rows. The format remains the local event format. See [Zeek comparisons](ZEEK.md)
for the separate saved-log workflow.

## Inspect a quiet session

At the default packet cap of 100,000 and idle threshold of 100,000
frames, the recorder will finish before a connection can expire by
frame count alone. An idle cut needs **more** later frames than the
threshold. For example, with `--idle-frames 2`, three subsequent
unrelated frames can close a window. A smaller value may separate a
request from its response. There is no background timer.

For a short TCP exchange, the analyzer may hold the application events
until the TCP window closes. To inspect it sooner, add `--flush-records`
when starting `live`. In another terminal, repeat the profile, protocol and
window options you want to use for this reading.

```sh
target/debug/pcap-product preview observation --profile it-full \
  --max-packets 1000 --max-source-bytes 8388608 --max-output-bytes 16777216
```

`preview` opens the uncommitted `capture.pcapng.partial` read-only. It
takes the current file length once and replays that prefix in its own
process. Only this reader closes its windows at the end of the prefix.
Each invocation starts over, so use it on demand. The defaults are
16 MiB of input, 100,000 packets, 64 MiB of output and the `ics-full`
profile. The recorder's settings are independent. Flushing each record
bypasses a 64 KiB output buffer and can increase write overhead. It cannot
force the provider or OS to deliver packets sooner.

Every stdout line has schema `pcap-evidence.live-preview.v1` and
`provisional: true`. The `data` of a `preview.event` is the corresponding
analysis event, including its sequence number and packet spans. A successful
read ends with `preview.end` containing the prefix SHA-256, length, packet
and event counts and statistics seen so far. It never emits
`capture.complete`. A partial block, an empty source or a limit can fail
the read. Discard the result on any error or missing end marker and retry
once more records are available. The file can disappear at publication.

Even a successful preview can change. A second response can carry the same
transaction ID, or the provider can fail and discard the run. Keep preview
references within that single reading. Use the committed files for evidence,
indexing and replay.

## What a reader can trust

The provider owns the interface. Its PCAPNG stream enters the same record
reader, protocol registry and product sink as `analyze`. The reader copies
each accepted record to the recording file, preserving its original offsets
and timestamp resolution. A slow reader applies backpressure to the provider.
The OS or interface can still drop packets.

- Tail complete lines in `events.ndjson.partial` for a provisional view.
  Packet and datagram events can appear as the provider flushes data. TCP
  reconstruction and transaction finalization wait for a window boundary
  or end of input. `--idle-frames` uses subsequent records.
  `--idle-ns` checks capture time on later activity for that flow. Neither
  is a wall-clock wakeup for a quiet connection. Reducing
  `--window-packets` or `--window-bytes` can cut an exchange, which then has the reason
  [`response_may_lie_in_another_flow`](../streaming/CONTRACT.md#transactions).
- Only `receipt.json` commits the run. The provider must exit successfully,
  the analyzer must finish, and `capture.pcapng` and `events.ndjson` must
  publish first. One section, one interface and packet and interface
  statistics blocks are accepted. The receipt is also written to stdout.
  A final stdout or parent-sync error can occur after publication. Check
  for the marker before retrying.
- `source_sha256` identifies the entire PCAPNG. Check the event count,
  byte length, [event chain](../streaming/CONTRACT.md) and
  `last_event_sha256` before using the result. The chain and digests
  identify bytes. Source authenticity and endpoint behavior remain separate.
- `statistics` reports the observed link type, snap length and count of
  packets whose original length exceeded the stored length. The last
  [interface statistics block](https://www.ietf.org/archive/id/draft-ietf-opsawg-pcapng-05.html#section-4.6)
  supplies cumulative receive, drop, filter, OS drop and delivered counters.
  Missing values are null. Counts from different layers cannot be added
  to infer missing packets. Even zero reported drops cannot prove complete
  capture.
- Parser, provider and write failures stop publication. On a handled failure
  the parent stops and waits for its provider. It enforces a provider
  deadline ten seconds beyond the requested duration. An abrupt process
  termination may leave partial files or the provider running to its own
  stop condition. Isolate the process group when supervising it. Treat any
  directory without a receipt as incomplete, even if a terminal event exists.

## Verify, replay and search

Start with a stable directory. From the checkout, check its publication
marker and compare the PCAPNG records with the event stream under independent
read limits.

```sh
python3 -B -m tools.product.live verify observation \
  --max-packets 1000 --max-source-bytes 8388608 --max-output-bytes 16777216
```

The command checks the receipt schema, event chain, profile and run ID,
packet hashes and locations, interface clock and counters, and terminal
source binding. It verifies recorded bytes. It cannot recover the original
interface settings from the packet data, authenticate the capture, or
independently confirm the protocol interpretation. Successful verification
prints `local_bytes_verified` with the source digest and event totals. The
defaults allow 100,000 packets, 1 GiB of source and 1 GiB of events.

To check the analysis too, repeat all analysis settings, including profile, limits, run ID, ports and
checksum policy. The receipt records acquisition settings and the event
stream records analyzer configuration. Keep the original command for replay.

```sh
target/debug/pcap-product analyze observation/capture.pcapng \
  --max-packets 1000 --max-source-bytes 8388608 \
  --max-output-bytes 16777216 --profile it-full -o replay.ndjson
cmp observation/events.ndjson replay.ndjson
```

[Import the directory into Investigator](LIVE_IMPORT.md) to verify it as
part of import. That workflow accepts at most 16 MiB each of events and
source. When using standalone file tools, verify the directory first.
Passing only a PCAPNG path bypasses the live receipt check.

Use the committed recording as the source for [session indexing](../index/CONTRACT.md),
[search](../search/CONTRACT.md), opt-in [depth analysis](DEPTH_CONTRACT.md)
or register-map interpretation. Do not index a growing file. A live directory
is one observation. Long-running feeds still use an external rotating recorder
and [sealed member ingestion](OBSERVERS.md#capture-architecture). This
command does not provide Zeek scripts, worker fanout or automatic rotation.

## Local acceptance

The offline suite uses a private executable provider, including truncated
streams, both byte orders, late failure, output limits and cleanup. It never
opens an interface. To test the real provider on Linux, build both
`pcap-product` and `pcap-index` and run in a disposable network namespace
with only loopback enabled. This needs user namespaces, iproute2 and dumpcap.

```sh
mkdir -p out/loopback
timeout 26 unshare --user --map-root-user --net sh -ec '
  ip link set lo up
  python3 -B -m scripts.check_live --bin target/debug \
    --scratch out/loopback --allow-live-capture
'
```

The check follows DNS through the recorder and watcher, matches every
summary to the event sequence and hash, checks the interface statistics
and excludes a separate datagram. It then verifies a Modbus exchange
on local sockets. It takes a quiet preview before more UDP packets
advance the TCP window. It checks the preview against the final capture
prefix and confirms that the ordinary stream reports the exchange before
receipt publication. It also checks exact file replay and index reopening.
The result applies to those inputs and that provider. It does not measure
sustained deployment throughput or other operating systems.
