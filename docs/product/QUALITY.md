# Capture quality and visibility

Open **Capture quality and visibility** in the investigation workspace and
select an input. Check the disposition before interpreting a count. Each
packet belongs to one session or has one unassigned reason. The disposition
rows at a single scope are additive. A truncated frame can also precede a
clock reversal or fall in a session that ended at a budget cut. Counting
those diagnoses together would double-count packets.

## Read one input offline

Use the workspace and binaries from the
[investigation example](INVESTIGATOR.md) after refresh. Stop the desktop
server before using the command line against the same workspace.

```bash
request=$(python3 - "$demo/snapshot.json" <<'PY'
import json, sys
print(json.dumps(dict(snapshot=json.load(open(sys.argv[1]))["snapshot"])))
PY
)
"${ws[@]}" query "$request" > "$demo/page.json"
quality=$(python3 - "$demo/page.json" <<'PY'
import json, sys
page = json.load(open(sys.argv[1]))
print(json.dumps(dict(snapshot=page["snapshot"],input=page["sessions"][0]["input"])))
PY
)
"${ws[@]}" quality "$quality" > "$demo/quality.json"
```

The authenticated workspace POST route `/api/workspace/quality` returns the
same [view](../schemas/quality-view.v1.schema.json). Each view covers one
snapshot entry. It names the capture point, epoch, chain revision, declaration
and verified prefix. Pass the returned `next_cursor` as `cursor` to continue.
Changing the view or selection invalidates the cursor. Filter rows by exact
`scope` or `session`. Compare revisions with `quality-diff` and two selections
named `old` and `new`. They must identify the same point and epoch.

## What the numbers mean

- **Exact counts** reconcile assigned and unassigned packets to the member
  receipt. Packet and non-packet record bytes reconcile to source bytes.
  Transport payload is separate. Links identify the members, frames and
  sessions behind a count. Frames keep their capture order. Clock reversals
  refer to the previous timed frame in that member. An unknown timestamp has
  its own category and cannot enter a time bin.
- **Measured gaps** have observed edges. A sequence gap can have a length.
  A conflicting observation can show two witnesses without establishing
  how many bytes differ.
- **Inferred loss** has a reason and witness. On a truncated record, the
  cut byte count comes from the original and retained lengths. Only when
  captured headers support the inference does the view attribute a payload
  cut to direct TCP over unfragmented IPv4 or IPv6.
- **Unknown extent** has no measured length. A missing member has an
  unknown packet count. An unanchored start, unclosed end or session with
  no replay cannot establish absence.
- **Provider counters** are unavailable. The view does not estimate how
  much traffic the capture system missed.

A member boundary is informational. Midstream starts can limit pairing.
Missing members and resource cuts limit reconstruction. Each boundary
names its kind. Compare items within the same packet scope. Register
search includes a digest for each input and attaches diagnostics only for
the corresponding selected scopes.

## Inputs, limits and evidence

The receipt component uses indexed record positions for a bounded read of
packet headers. On a cut it can read additional link, IP and TCP header
bytes. The report states records visited and bytes read by this pass.
Separate workspace dependency checks and replay reads are outside this
counter. The replay component names the manifests it verified. Running a
new job changes that component while keeping the receipt component stable.
To inspect a separate physical export stream, supply `active_flows` from 1
through 256. This runs the pinned streaming producer on verified exported
sessions. Its physical interfaces can differ from the logical interfaces
used in session replay. Its resource boundaries describe that run.

A page defaults to 200 rows and cannot exceed 200. Default `bin_ns` is
1000000000. The optional `limits` object accepts `source_bytes` (default
16777216), `bins`, `scopes` and `links` (each default 4096). The link limit
applies to a page. A refusal identifies the field. Select a smaller page
or adjust the limit. No view is stored on failure.

To cite a diagnosis in a self-contained [case](../cases/PACKAGES.md), add
`quality` to the session selection. Give it the default view's
`view_sha256` and a `rows` list of SHA-256 digests of canonical row JSON.
The writer checks the session and packet scope before embedding those
rows in the coverage dependency. The receiver can verify that attachment
without the sender's view. The package preserves the cited context. It
does not independently reconstruct the capture point's entire history.

New snapshots include this context in `search-result.v2`. Request
`"include_quality":false` for the original `search-result.v1` fields.
Snapshots created before quality support use the original format by default.
