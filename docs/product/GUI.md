# Local investigation workbench

## Implementation, not a screenshot-only prototype

`tools.desktop.server` owns selected capture/workspace roots and a small loopback
API. `tools.desktop.worker` runs analysis in a child process and incrementally
projects checked NDJSON events into SQLite. `desktop/web/` uses dependency-free
browser modules, bounded pagination and row virtualization. No npm installation
or build-time network request is needed to run this implementation.

Start it from the repository root after `cargo build --release -p pcap-evidence-product -p pcap-evidence-bundle`:

```sh
python -m tools.desktop.server --capture-root /captures --workspace /separate/workspace --engine target/release/pcap-product
```

Omit `--engine` to make only explicitly labeled Python container inspection
available. That mode supplies record/packet/clock inspection, not Rust protocol
analysis. Native failure never silently falls back. Add `--tshark /trusted/tshark`
only to authorize that local executable as a separately attributed comparison tool.

## Views and behavior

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
  root. Symlink traversal is rejected. Original captures are not mutated.
- One active analysis job per workspace; subprocess output and request/response
  sizes are bounded. Cancellation targets the owned worker group on POSIX.
  Windows cancellation behavior still requires platform validation.
- The workspace is exclusive via `.owner.lock`. An abandoned lock is not silently
  removed. Confirm its owning process has exited and no server uses the workspace
  before deliberately removing it. Interrupted jobs retain partial/provisional state.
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
navigation. The optional [investigation test](INVESTIGATOR.md) drives
headless Chrome against the local server and checks narrow-screen layout.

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

## Register search

The [register search guide](../search/TRANSACTIONS.md) covers the offline command,
the desktop API, evidence links and incomplete results.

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
