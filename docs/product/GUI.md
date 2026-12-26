# Local investigation workbench

## Start the desktop

`tools.desktop.server` owns selected capture/workspace roots and a small loopback
API. `tools.desktop.worker` runs analysis in a child process and incrementally
projects checked NDJSON events into SQLite. `desktop/web/` uses dependency-free
browser modules, bounded pagination and row virtualization. No npm installation
or build-time network request is needed to run this implementation.

Build all companion programs from the repository root. Choose separate directories for captures and workspace data.

```sh
cargo build --release --locked --workspace --bins
python3 -EBS -m tools.desktop.server --capture-root /captures --workspace /separate/workspace --engine target/release/pcap-product
```

On Windows use `py -3.11` or newer, Windows paths and `pcap-product.exe`.
Open the full private URL printed by the launcher. The [quick start](../../desktop/README.md)
includes a checked-in capture. The [deployment guide](DEPLOYMENT.md#stage-a-movable-desktop)
covers staging. A current browser supplies the window, font rendering,
clipboard and display integration on Windows, macOS, GNOME and Plasma.

Omit `--engine` to make only explicitly labeled Python container inspection
available. That mode supplies record/packet/clock inspection, not Rust protocol
analysis. Native failure never silently falls back. Add `--tshark /trusted/tshark`
only to authorize that local executable as a separately attributed comparison tool.

## Choose an inspection mode

**Full · legacy** keeps the original log and SQLite index. Choose
**Full · compact** to retain one detailed representation. **Quick · on demand**
opens a packet and session index, with a decode action on assigned frames.
**Progressive** also runs full decoding in the background. Choose
**Pause decoding** or **Resume decoding** at a progress update.
**Decoded packets** becomes available after the first committed events.
The [storage guide](PORTABLE_STORAGE.md) covers limits, measured storage,
provider selection, exact log export and rollback.

## Explore sessions across files

In **Investigator**, import captures or declarations and choose **Refresh
snapshot**. **Session explorer** starts with the most recent sessions.
Enter an endpoint IP, a port or both. When both are set they must belong
to the same endpoint. Choose a transport, a minimum frame count or a period in UTC and
press Enter in a field or choose **Search sessions**. The period takes the sessions
that were active in it, also those that began before. A snapshot with more than
65,536 sessions needs one, and the page says so.

Group by transport, responder port, address or TCP close state. Select a
group to inspect its sessions and **Back to groups** to return to that
page. Each bar shows the group's share of all these sessions.
The coverage strip counts the sessions of the snapshot or of the period. It reports
missing timestamps, and gaps across the full snapshot. A gap can hide traffic even
when the filter returns nothing.

Use **Open session** to check the source records and follow fields to
their bytes. The input identifier distinguishes identical traffic at
different capture points. **Exact capture scope** keeps the original
[tuple, time and interface workflow](INVESTIGATOR.md#find-each-session).
See the [query guide](../search/SESSION_QUERIES.md) for the desktop
limits and corresponding CLI requests.

## Inspect packets

The capture library shows up to 200 filenames per page. The filename filter
searches the listed page. For a subfolder, enter the relative path. Choose a
protocol profile and **Analyze**, or select a previous run from **Saved runs**, where the newest one comes first.
A run may use almost all of the free space of the workspace, so imports and searches in **Investigator** can fail with
`workspace_disk_budget` until it ends.
During processing use **Packets & events** to browse committed observations.
A completed run opens the packet list, field tree and hex/ASCII panes.
Check the engine label beside the file name. Container-only runs have no
network or protocol analysis. For a DNP3 frame with several messages,
select its application message to inspect object fields.

- Choose a traffic bar to limit the display to that time bin. Untimed frames
  remain available after **Clear time**. The time column shows seconds
  relative to the earliest known packet timestamp in the index.
- Apply one protocol such as `tcp` or `modbus` and optional terms separated
  by spaces. For example, `modbus ip:192.0.2.2 port:502` requires that address
  and port on the same endpoint. Use `src:` and `dst:` for directional IPs,
  `session:` for a session number or `frame:` for an exact ordinal.
  Terms refer to the same network observation and its linked messages.
- Each page returns up to 150 frames and examines up to 1,024. If no
  packet matches in this block, **Next packet page** continues the scan.
  The timeline covers the first 10,000 frames. Time filtering applies
  across packet pages.
- Use Up, Down, Home and End in the packet list. Select a decoded field to
  highlight its source bytes in this frame, or select a byte to find its
  field. Split values highlight only their local contribution. **Copy hex**
  copies the displayed page of up to 256 bytes. Treat that data as sensitive.
- For product messages and link observations such as LLDP, **Decoded
  fields** shows the decoder's support level, up to eight notes and values
  with bytes in this frame. Select a field to jump to its first page.
  If several fields share a byte, clicking it keeps the selected field
  when possible and otherwise picks the first match. Select the protocol
  name to restore all bytes contributed by this frame.
- The product field preview uses the complete event evidence. It checks up
  to 512 reported field ranges and displays up to 128 fields and 2,048
  intersections with this frame. Above 1,024 message spans in the same
  frame, byte selection for that message is unavailable. The inspector
  marks truncated values with an ellipsis. Expand **Structured event**
  for a larger JSON preview.
- **Follow session** replaces the filter with the session number.
  **Events** opens all related observations for the frame. The preview
  selects one network observation, up to eight messages and 128 fields per
  message. A frame with more than 256 network or message observations
  exceeds the page budget. Use **Packets & events** in that case.

## Desktop indexing and failures

The worker groups up to 64 events or 256 KiB of encoded log lines in a
SQLite transaction. A single larger event runs alone under the existing
event and disk limits. A progress update can close a batch earlier. Each
commit flushes the event log to the OS and checkpoints SQLite before
the next batch. The worker syncs the completed log and verifies the
source digest and packet count before reporting completion.

If indexing stops during a batch, the database exposes the last committed
prefix. Failure status reports the corresponding packet and event counts.
The log can extend beyond that point. Treat the entire run as provisional.

A Linux desktop trial used the [search workload](../search/CONTRACT.md#selective-query-cost)
with 245 UDP sources, 2,451 packets and 8,092 events. The input SHA-256 was
`d3d241f8ade3ec30c5e87dbaf4afe6155b15b8a45a359fee05d6bbdbb3f88ea2`.
With a 512 MiB worker budget and the release engine, one instrumented
comparison went from 8,237 explicit checkpoint calls to 133, and from
69.9 s to 2.55 s for the full job. The event log and ordered contents
of all nine SQLite tables matched. Filesystem latency and concurrent
builds affect these timings. The event and byte limits govern the
transaction size regardless of clock speed.

## Other views

Overview shows source/run identity, counts, binding status and scope. Packets/events
use 200-row maximum pages with a small virtualized DOM viewport. Flow, protocol,
transaction and issue views query the same structured event store. The issue view
starts at incomplete status; use the status filter to inspect ambiguous, rejected
or unsupported observations separately.

An event opens the evidence inspector: contributing frames, selected spans,
reconstructed hashes, parent/child relations and bounded raw packet hex. The packet
hash is checked before showing bytes. Reverse pivots return events with intersecting
selected source spans. They do not pretend to prove all downstream causal
relationships; uninstrumented or truncated relations remain unavailable.

Timeline aggregation is explicitly a bounded first-10,000-packet page with exact
integer time arithmetic and an unknown-time count. It is not a full-capture
histogram or proof of interactive performance on a billion packets. The backend
has a query instruction budget; an expensive query may return a resource error.

Research permits independently attributed local runs/imports, side-by-side semantic
field comparisons, first-divergence inspection, case search/audit and raw-witness ZIP
export. Importing an interpretation does not execute its declared command. A raw
capture export requires explicit acknowledgment. Catalog entries remain pending
qualification instead of being displayed as passing conformance.
Research receipts are browsed in bounded pages of at most 100 examined entries.
The pager exposes continuation and unreadable-receipt errors; selected comparison
options remain available while moving to another page. Job changes clear the
inspector and capture a new request generation. Event, packet, reverse-span,
research and status replies from an earlier job generation cannot update the
current workspace, and inspector actions retain the job that produced their event.

## Local security boundary

- Bind only to 127.0.0.1. The printed URL carries a random fragment token. API
  requests require a bearer token and validated Host/Origin. Static assets use
  restrictive CSP, no-store, nosniff, no-referrer and no framing.
- The server starts with explicit capture/workspace roots. Browser requests cannot
  provide arbitrary local executables, shell commands or capture paths outside that
  root. [Links are refused](DEPLOYMENT.md#capture-folders-where-other-people-can-write),
  also one that somebody puts there at the last moment. Original captures are not mutated.
- One active analysis job per workspace; subprocess output and request/response
  sizes are bounded. Cancellation targets the owned worker group on POSIX.
  Windows cancellation behavior still requires platform validation.
- The workspace is exclusive via `.owner.lock`. On Linux and macOS the lock of a
  killed process is taken over once the programs it started have ended too. See
  [recovery](DEPLOYMENT.md#recover-from-an-interrupted-run). Interrupted jobs
  retain partial/provisional state.
- On Linux and macOS only your user can open the workspace directory. An existing
  one is closed to other users when it is opened.
- The page loads nothing from other sites and the server opens no outgoing
  connection by default. A [startup profile](PORTABLE_STORAGE.md) can name a
  PostgreSQL server.
- No language model is included. Only a Python program that embeds the workspace
  can add a [question provider](QUESTIONS.md#supply-your-own-question-adapter).
  This server starts without one, and no request can select or load one.
- The SQLite projection is rebuildable, not the evidence authority. Completing an
  event hash chain and checking source bytes does not authenticate the producer or
  establish semantic replay. These statuses remain separate in the UI.

This is a trusted single-local-user workbench, not an Internet-facing multi-tenant
service or arbitrary plugin sandbox. Protect local workspaces and exported captures
as sensitive data. Do not place the token in a public issue or enable remote access.

## Testing boundary

`tools/tests/test_desktop_http.py` uses real loopback HTTP, real worker
processes, SQLite, source-byte inspection and bundle exports.
`desktop/web/model.test.mjs` tests exact integer and time handling and
virtual-range arithmetic. `desktop/web/app.test.mjs` drives the controller with
small DOM and transport doubles for two-job request races and two-page receipt
navigation. The local gate runs every `desktop/web/*.test.mjs`. The optional [investigation test](INVESTIGATOR.md) drives
Chrome against the local server. It checks narrow-screen layout, filters,
device names, register search, the question about writes, keyboard selection, split Modbus fields and both sides of the session pivot.
Set `PCAP_HEADED=1` for a visible test window. The headed run passed on
Linux KDE Plasma with Wayland. Windows, macOS and GNOME need native testing.

No Tauri wrapper, signed installer, native file association, full platform keyboard/
accessibility certification, or shipped Windows/Linux desktop package is claimed.

## Inspect transaction evidence

Select **Transactions** on a completed job. The server pins the source digest
and invokes the [bundle producer](../bundle/CONTRACT.md) beside the main
engine or at the trusted `--bundle-engine` path. Each selection shows its
bundle ID. Select a field to mark the exact byte ranges in all contributing
packets. The inspector distinguishes duplicate, conflicting and missing bytes.
A read address includes the pairing decision it depends on.

Start the server with `--register-map FILE` and optionally `--capture-point NAME`
to offer a trusted [Modbus register map](MODBUS_TCP.md#operator-register-maps).
Select **Apply register map** under **Transactions** to inspect readings,
their source words and the matched version. The selection pins the file
digest. Use **Remove register map** to return to wire evidence alone.

Authenticated HTTP tests send actual native output through the Node DOM
harness. There is no automated real-browser test for this view.

## Find register reads and writes

In **Investigator**, **Find register activity** searches the Modbus TCP traffic
of a snapshot by device, unit, address, value, outcome and time. It says what it
could not search and what to do about it. The
[register search guide](../search/TRANSACTIONS.md#search-in-the-desktop)
describes the form and the command behind it.

**Device names** gives an address a name that searches and questions accept.
Names are [operator annotations](TOPOLOGY.md#name-a-device), and saving one
moves the page to a new snapshot. The evidence stays the same.

**What was written before a shutdown?** lists the write requests a device
received before a time, each with its reply and its packets. Fixed rules on this
computer write the answer. The [question guide](QUESTIONS.md) explains what an
answer covers and leaves out.

## Visibility

Use [Capture quality and visibility](QUALITY.md) to inspect one input,
page through diagnoses and follow links to the associated sessions.

## Observed communication

The [graph view](TOPOLOGY.md) lists the sessions behind each visible edge.
A DOM harness checks selection and display limits. No real-browser test exists for the graph view.

## Process observations

The [process timeline](PROCESS_TIMELINE.md) links each plotted value to the
reported bytes and graph edge. A DOM harness exercises the controls.
No real-browser test exists for the chart.
