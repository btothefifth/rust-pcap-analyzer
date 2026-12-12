"""Build a reconciled visibility view from immutable receipts and verified replays."""

from collections import Counter
from pathlib import Path

from . import quality_frames, quality_headers, quality_replay
from .common import MAX_BYTES, MAX_DOC, Problem, canonical, check_cancel, checked, confined, digest
from .repository import file_hash, inspect_file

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


def build(
    workspace,
    snapshot,
    data,
    *,
    limits=None,
    bin_ns=None,
    active_flows=None,
    page=None,
    on_replay=None,
):
    limits = {} if limits is None else limits
    _require(
        isinstance(limits, dict)
        and not limits.keys() - {"source_bytes", "bins", "scopes", "links"},
        "limits",
    )
    for key, n in limits.items():
        _require(type(n) is int and 0 <= n <= (MAX_BYTES if key == "source_bytes" else 65536), key)
    automatic = bin_ns is None and "bins" not in limits
    bin_ns = 1_000_000_000 if bin_ns is None else bin_ns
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
        page=page,
        automatic=automatic,
        flag=workspace.native.flag,
    )
    bin_ns = frames["bin_ns"]
    check_cancel(workspace.native.flag)
    basis = dict(entry=data["entry"], projection=spec, bin_ns=bin_ns)
    if "live" in data:
        # The header pass skips statistics bodies. Check the whole stored source first.
        (member,) = frames["members"]
        source = member["source"]
        path = confined(data["directory"], "sources/0.pcap")
        if member["member"] != 0 or inspect_file(path, workspace.native.flag) != (
            source["bytes"],
            source["sha256"],
        ):
            raise Problem("source_mismatch", "stored_source", "restore_dependency")
        member["live"] = basis["live"] = data["live"]
    replay = quality_replay.build(
        workspace, snapshot, data, frames, active_flows=active_flows, on_replay=on_replay
    )
    receipt_key = digest(basis)
    rows = frames.pop("rows") + replay.pop("rows")
    for index, row in enumerate(rows):
        if "link_count" in row:
            row["link_row"] = index
    frames.pop("sessions")
    frames.pop("frame_times")
    result = dict(
        schema=SCHEMA,
        entry=data["entry"],
        projection=spec,
        receipt=dict(frames, key=receipt_key),
        replay=replay,
        rows=rows,
        provider_counters="unavailable",
    )
    return _bounded(result)


def _selection(workspace, pin, name):
    snapshot, inputs = workspace.repo.open_snapshot(workspace.repo.load(), pin)
    if name is None and len(inputs) == 1:
        name = next(iter(inputs))
    if checked(name) not in inputs:
        raise Problem("snapshot_mismatch", "input", "reopen_under_snapshot")
    return snapshot, inputs[name], name


def _witness_row(row, link_page):
    allowed = link_page.size
    start = link_page.offset
    total = row.get("link_count", len(row["links"]))
    _require(start < total, "link_page")
    if not allowed:
        quality_headers.limit("links", allowed)
    links = link_page.links if "link_count" in row else row["links"][start : start + allowed]
    _require(len(links) == min(allowed, total - start), "link_page")
    return dict(
        row,
        links=links,
        link_offset=start,
        link_count=total,
        link_row=link_page.row,
        row_sha256=digest(row),
    )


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
            "link_page",
            "page_size",
            "scope",
            "session",
        },
        "quality",
    )
    pin = checked(request["snapshot"])
    snapshot, data, name = _selection(workspace, pin, request.get("input"))
    limits = request.get("limits", {})
    _require(isinstance(limits, dict), "limits")
    allowed = limits.get("links", LINKS)
    link_page = None
    if "link_page" in request:
        spec = request["link_page"]
        _require(
            isinstance(spec, dict)
            and spec.keys() == {"view_sha256", "row", "offset"}
            and "cursor" not in request
            and all(type(spec[k]) is int and spec[k] >= 0 for k in ("offset", "row")),
            "link_page",
        )
        link_page = quality_frames.LinkPage(spec["row"], spec["offset"], allowed)
    if "bin_ns" in request:
        _require(type(request["bin_ns"]) is int, "bin_ns")
    view = build(
        workspace,
        snapshot,
        data,
        page=link_page,
        **{k: request[k] for k in ("limits", "bin_ns", "active_flows") if k in request},
    )
    key = digest(view)
    limit = request.get("page_size", 200)
    _require(type(limit) is int and 1 <= limit <= 200, "page_size")
    selector = {k: request[k] for k in ("scope", "session") if k in request}

    def matches(row):
        return all(row["packet_scope" if k == "scope" else k] == v for k, v in selector.items())

    if link_page:
        if spec["view_sha256"] != key:
            raise Problem("quality_view_changed", "link_page", "restart_query")
        _require(link_page.row < len(view["rows"]), "link_page")
        row = view["rows"][link_page.row]
        _require(matches(row), "link_page")
        witness = _witness_row(row, link_page)
        return _bounded(
            dict(
                view,
                rows=[witness],
                snapshot=pin,
                input=name,
                view_sha256=key,
                total_rows=1,
                next_cursor=None,
            )
        )
    rows = [(i, row) for i, row in enumerate(view["rows"]) if matches(row)]
    token = digest([pin, name, key, selector])
    start = 0
    if "cursor" in request:
        cursor = request["cursor"]
        if not isinstance(cursor, dict) or cursor.get("view") != token:
            raise Problem("quality_view_changed", "cursor", "restart_query")
        start = cursor.get("offset")
        _require(type(start) is int and 0 <= start < len(rows), "cursor")
    part = []
    for i, row in rows[start : start + limit]:
        if len(row["links"]) > allowed:
            if part:
                break
            if not allowed:
                quality_headers.limit("links", allowed)
            row = dict(
                row,
                link_count=row.get("link_count", len(row["links"])),
                links=row["links"][:allowed],
                link_row=i,
                row_sha256=digest(row),
            )
        part.append(row)
        allowed -= len(row["links"])
    end = start + len(part)
    return _bounded(
        dict(
            view,
            rows=part,
            snapshot=pin,
            input=name,
            view_sha256=key,
            total_rows=len(rows),
            next_cursor=dict(offset=end, view=token) if end < len(rows) else None,
        )
    )


def _bounded(result):
    if len(canonical(result)) > MAX_DOC:
        quality_headers.limit("document_bytes", MAX_DOC)
    return result


def compare(workspace, request):
    old, new = (request[k] for k in ("old", "new"))

    def load(ref):
        snap, data, _ = _selection(workspace, ref["snapshot"], ref.get("input"))
        return build(workspace, snap, data)

    a, b = load(old), load(new)
    if any(a["entry"][k] != b["entry"][k] for k in ("epoch", "capture_point")):
        raise Problem("snapshot_mismatch", "epoch", "select_same_chain")

    def content(row):
        return digest({k: v for k, v in row.items() if k != "link_row"})

    def difference(x, y):
        remaining = Counter(map(content, y["rows"]))
        result = []
        for row in x["rows"]:
            key = content(row)
            if remaining[key]:
                remaining[key] -= 1
            else:
                result.append(row)
        return result

    return _bounded(
        dict(old=digest(a), new=digest(b), removed=difference(a, b), added=difference(b, a))
    )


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
