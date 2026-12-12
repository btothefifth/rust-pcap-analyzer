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

## Inspect a quiet session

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

Even a successful preview can change. A later request can reuse a transaction
ID, or the provider can fail and discard the run. Keep preview references
within that single reading. Use the committed files for evidence, indexing
and replay.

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
  `--window-packets` or `--window-bytes` can cut an exchange.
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

The check generates a local DNS observation, excludes a separate datagram,
then verifies a Modbus request and response on local sockets. It checks a quiet
preview before additional UDP packets advance the TCP window, verifies the
preview digest against the final capture prefix and checks the ordinary
event stream before the receipt, exact file replay and index reopening.
The result applies to those inputs and that provider. It does not measure
sustained deployment throughput or other operating systems.
