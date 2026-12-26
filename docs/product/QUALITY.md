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
- **Provider counters** apply to one interface of a
  [verified live directory import](LIVE_IMPORT.md). The last PCAPNG
  interface statistics block supplies the cumulative readings. A missing
  counter is unknown even if an earlier block reported it. A reported zero
  cannot establish complete capture. Interface and OS drops may overlap.
  Keep them separate from one another and from inferred loss.

A member boundary is informational. Midstream starts can limit pairing.
Missing members and resource cuts limit reconstruction. Each boundary
names its kind. Compare items within the same packet scope. Register
search includes a digest for each input and attaches diagnostics only for
the corresponding selected scopes.

## Read provider counters

For a verified recording, inspect `receipt.members[0].live`. The section and
interface numbers are local to that member. Its `statistics` object includes
the byte offset of the last statistics block, interface drops (`isb_ifdrop`),
OS drops (`isb_osdrop`), received, filter-accepted and delivered counts.
The five counters use decimal strings or null. A null offset means no block
was present. `counter_status` is `reported` if any counter is present and
`unavailable` otherwise. Check each value separately.

The v1 top-level `provider_counters` field remains `unavailable` because the
view supplies no aggregate counter. Raw files and rotations have no live
member summary. Filtering rows by session or packet scope leaves the member
readings at their original interface scope. The view never assigns them to
a session or a time bin.

## Inputs, limits and evidence

The receipt component uses indexed record positions for a bounded read of
packet headers. On a cut it can read additional link, IP and TCP header
bytes. The report states records visited and bytes read by this pass.
Separate workspace dependency checks and replay reads are outside this
counter. For a verified recording, the workspace also hashes the complete
private source (up to 16 MiB) before returning the readings. The workspace
keeps the last packet header passes in memory, up to 8 million packets, and uses
one again after checking the SHA-256 of every source. For the next file of a
rotation it continues the last pass, so it reads only the headers of the new file. The
view is the same as after a full pass. It binds the
summary to the snapshot and the receipt component key.

The replay component names the manifests of the results that it covers. Running a
new job changes that component while keeping the receipt component stable. A
[transaction search](../search/TRANSACTIONS.md) keeps what each result says about lost
bytes and boundaries next to its rows. The view and the [topology](TOPOLOGY.md) use that
instead of reading the result again, and so they stay the same after a result was removed
to make room. It comes from the same program as the rows and
[is compared with the evidence](../search/TRANSACTIONS.md#rows-and-their-evidence) only when somebody opens
the whole result, makes a timeline or checks the workspace. A view with `active_flows` needs the packets of each session, and writes them
again if they are not there.

A session that is too long for one replay is covered by its decoded
[parts](../search/TRANSACTIONS.md#long-connections). It does not matter which search or
timeline decoded them, or for which snapshot. Its entries in `manifests` name their `part`.
Neighboring parts share some packets, and the view reports what they show once. Lost bytes
between two parts, or over several, are one row with the length of all of it, and each of its
`links` names the replay that shows the packet.

- `replay.replayed` counts the sessions whose parts cover all of it.
- `replay.partly_replayed` counts those of which some parts are decoded. The view shows what
  these say, and a row with the reason `partly_replayed` stands for the rest.
- `replay.not_replayed` counts sessions without any replay.
- All parts together may take a quarter of the view. The findings of a session that does
  not fit there are left out, with the reason `too_many_findings`.
- If one part holds other bytes than another for the same place, that conflict is not found.
- For a capture beyond the limits below, the topology only knows the parts of sessions that a
  search has divided.
- An exchange that is ambiguous in the whole connection can be matched in a part, and a
  request at the end of a part can lack its response. See the
  [differences](../search/TRANSACTIONS.md#long-connections).

To inspect a separate physical export stream, supply `active_flows` from 1
through 256. This runs the pinned streaming producer on verified exported
sessions. Its physical interfaces can differ from the logical interfaces
used in session replay. Its resource boundaries describe that run. Such a view needs 144 MiB of free
space in the workspace, and one without `active_flows` 64 MiB.

A page returns up to 200 rows. By default, the frame pass starts with
one-second bins. If it reaches the bin or document limit, it tries one-minute
bins, then one-hour bins. Check `receipt.bin_ns` for the width used. Set
`bin_ns` or `limits.bins` to disable retries.

The optional `limits` object defaults to 1 GiB for `source_bytes` across
all attempts and 4,096 each for `bins`, `scopes` and `links`. The view,
page and revision comparison each have a 16 MiB limit. A refusal names
the field that reached its limit.

Each connection counts as a scope. A capture with more than 4,096 connections or
1 GiB, counting all files of a rotation, is refused with `quality_limit` before its
packets are read, and so are a case of a timeline, a quality citation in a case and an
[evidence export](INTEROP.md#links-and-exports) that includes `quality`. Register search, questions and the
[topology](TOPOLOGY.md) go on without the view. A search result and an answer then
have an entry with `view_sha256` null and the limit in `limit`. The
[process timeline](PROCESS_TIMELINE.md#select-and-interpret-observations) reads the packets again, but keeps only what
they show of its own connections and which files are missing.

Counts cover the entire row. Dense time and disposition rows preview the
first four links. To verify `links_sha256`, hash the canonical JSON of
each link in order with SHA-256, without separators. The page link limit
can shorten the page or the first row.

When `link_count` exceeds the displayed length, choose **More links**.
API clients can repeat the request without `cursor` and add a `link_page`
object with the view's `view_sha256`, the row's `link_row` as `row`, and
the number of links already read as `offset`. Each request reads the sealed
source again. Advance by the number returned until you reach `link_count`.
Restart if the view changes.

To cite a diagnosis in a self-contained [case](../cases/PACKAGES.md), add
`quality` to the session selection. Give it the default view's
`view_sha256` and a `rows` list of SHA-256 digests of canonical row JSON.
Use `row_sha256` where supplied on a partial row or a link page.
The writer checks the session and packet scope before embedding those
rows in the coverage dependency. The receiver can verify that attachment
without the sender's view. The package preserves the cited context. It
does not independently reconstruct the capture point's entire history.

New snapshots include this context in `search-result.v2`. Request
`"include_quality":false` for the original `search-result.v1` fields.
Snapshots created before quality support use the original format by default.
