"""Build a reconciled visibility view from immutable receipts and verified replays."""

from collections import Counter
from pathlib import Path

from . import quality_frames, quality_headers, quality_replay
from .common import MAX_BYTES, MAX_DOC, Problem, canonical, check_cancel, checked, digest
from .repository import file_hash

SCHEMA = "pcap-evidence.quality-view.v1"
LINKS = 4096


def identity():
    sources = [
        Path(p)
        for p in (
            __file__,
            quality_frames.__file__,
            quality_headers.__file__,
            quality_replay.__file__,
        )
    ]
    return dict(schema_version=1, builder_sha256=digest({p.name: file_hash(p) for p in sources}))


def _require(ok, field):
    if not ok:
        raise Problem("invalid_request", field, "check_request")


def build(workspace, snapshot, data, *, limits=None, bin_ns=1_000_000_000, active_flows=None):
    limits = {} if limits is None else limits
    _require(
        isinstance(limits, dict)
        and not limits.keys() - {"source_bytes", "bins", "scopes", "links"},
        "limits",
    )
    for key, n in limits.items():
        _require(type(n) is int and 0 <= n <= (MAX_BYTES if key == "source_bytes" else 65536), key)
    _require(type(bin_ns) is int and 0 < bin_ns < 1 << 63, "bin_ns")
    spec = identity()
    if snapshot["projections"]["derived"].get("quality") != spec:
        raise Problem("projection_mismatch", "quality", "refresh")
    check_cancel(workspace.native.flag)
    frames = quality_frames.build(
        data,
        source_bytes=limits.get("source_bytes", MAX_BYTES),
        bin_ns=bin_ns,
        max_bins=limits.get("bins", 4096),
        max_scopes=limits.get("scopes", 4096),
    )
    check_cancel(workspace.native.flag)
    replay = quality_replay.build(workspace, snapshot, data, frames, active_flows=active_flows)
    receipt_key = digest(dict(entry=data["entry"], projection=spec, bin_ns=bin_ns))
    rows = frames.pop("rows") + replay.pop("rows")
    frames.pop("sessions")
    result = dict(
        schema=SCHEMA,
        entry=data["entry"],
        projection=spec,
        receipt=dict(frames, key=receipt_key),
        replay=replay,
        rows=rows,
        provider_counters="unavailable",
    )
    if len(canonical(result)) > MAX_DOC:
        quality_headers.limit("document_bytes", MAX_DOC)
    return result


def _selection(workspace, pin, name):
    snapshot, inputs = workspace.repo.open_snapshot(workspace.repo.load(), pin)
    if name is None and len(inputs) == 1:
        name = next(iter(inputs))
    if checked(name) not in inputs:
        raise Problem("snapshot_mismatch", "input", "reopen_under_snapshot")
    return snapshot, inputs[name], name


def page(workspace, request):
    _require(
        not request.keys()
        - {
            "snapshot",
            "input",
            "limits",
            "bin_ns",
            "active_flows",
            "cursor",
            "page_size",
            "scope",
            "session",
        },
        "quality",
    )
    pin = checked(request["snapshot"])
    snapshot, data, name = _selection(workspace, pin, request.get("input"))
    view = build(
        workspace,
        snapshot,
        data,
        **{k: request[k] for k in ("limits", "bin_ns", "active_flows") if k in request},
    )
    key = digest(view)
    limit = request.get("page_size", 200)
    _require(type(limit) is int and 1 <= limit <= 200, "page_size")
    selector = {k: request[k] for k in ("scope", "session") if k in request}
    rows = [
        row
        for row in view["rows"]
        if all(row["packet_scope" if k == "scope" else k] == v for k, v in selector.items())
    ]
    token = digest([pin, name, key, selector])
    start = 0
    if "cursor" in request:
        cursor = request["cursor"]
        if not isinstance(cursor, dict) or cursor.get("view") != token:
            raise Problem("quality_view_changed", "cursor", "restart_query")
        start = cursor.get("offset")
        _require(type(start) is int and 0 <= start < len(rows), "cursor")
    part = rows[start : start + limit]
    allowed = request.get("limits", {}).get("links", LINKS)
    if sum(len(row["links"]) for row in part) > allowed:
        quality_headers.limit("links", allowed)
    end = start + len(part)
    return dict(
        view,
        rows=part,
        snapshot=pin,
        input=name,
        view_sha256=key,
        total_rows=len(rows),
        next_cursor=dict(offset=end, view=token) if end < len(rows) else None,
    )


def compare(workspace, request):
    old, new = (request[k] for k in ("old", "new"))

    def load(ref):
        snap, data, _ = _selection(workspace, ref["snapshot"], ref.get("input"))
        return build(workspace, snap, data)

    a, b = load(old), load(new)
    if any(a["entry"][k] != b["entry"][k] for k in ("epoch", "capture_point")):
        raise Problem("snapshot_mismatch", "epoch", "select_same_chain")

    def difference(x, y):
        remaining = Counter(map(digest, y["rows"]))
        result = []
        for row in x["rows"]:
            key = digest(row)
            if remaining[key]:
                remaining[key] -= 1
            else:
                result.append(row)
        return result

    return dict(old=digest(a), new=digest(b), removed=difference(a, b), added=difference(b, a))


def context(workspace, snapshot, inputs, rows, selector):
    """Attach a digest per input and only diagnostics for a selected packet scope."""
    result = []
    for name, data in sorted(inputs.items()):
        scopes = {
            digest(row["scope"])
            for row in rows
            if row["epoch"] == data["entry"]["epoch"]
            and row["capture_point"] == data["entry"]["capture_point"]
        }
        if "scope" in selector and selector.get("input", name) == name:
            scopes.add(digest(selector["scope"]))
        view = build(workspace, snapshot, data)
        relevant = [
            r
            for r in view["rows"]
            if r["packet_scope"] is not None
            and digest(r["packet_scope"]) in scopes
            and r["metric"] not in ("time", "disposition")
        ]
        result.append(dict(input=name, view_sha256=digest(view), rows=relevant))
    return result


def citation(workspace, snapshot, data, session, selection):
    """Freeze only the requested, scoped rows in a case, without pinning the view."""
    _require(isinstance(selection, dict) and selection.keys() == {"view_sha256", "rows"}, "quality")
    view = build(workspace, snapshot, data)
    if checked(selection["view_sha256"]) != digest(view):
        raise Problem("quality_view_changed", "quality", "review_citations")
    chosen = selection["rows"]
    _require(isinstance(chosen, list) and 1 <= len(chosen) <= 200, "quality")
    requested = {checked(k) for k in chosen}
    from .semantic_search import sessions

    scope = sessions(data)[session]["scope"]
    rows = [
        r
        for r in view["rows"]
        if digest(r) in requested
        and r["session"] in (None, session)
        and r["packet_scope"] in (None, scope)
    ]
    _require(len(rows) == len(requested), "quality")
    return canonical(
        dict(
            view_sha256=selection["view_sha256"],
            entry=view["entry"],
            session=session,
            rows=rows,
            row_sha256=[digest(r) for r in rows],
        )
    )
