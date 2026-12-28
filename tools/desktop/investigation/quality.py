"""Build a reconciled visibility view from immutable receipts and verified replays."""

from collections import Counter, OrderedDict
from contextlib import ExitStack, contextmanager, nullcontext
from functools import partial
from pathlib import Path

from . import (
    health,
    job_key,
    part_streams,
    quality_evidence,
    quality_frames,
    quality_headers,
    quality_replay,
    session_rows,
)
from .common import MAX_DOC, MAX_SOURCE, Problem, canonical, check_cancel, checked, confined, digest
from .repository import file_hash, inspect_file

SCHEMA = "pcap-evidence.quality-view.v1"
LINKS = 4096
SCOPES = 4096
_KEPT = 1 << 23  # packets
_FOLDS = 4  # rotations


def identity():
    sources = [
        Path(p)
        for p in (
            __file__,
            quality_frames.__file__,
            quality_headers.__file__,
            part_streams.__file__,
            quality_evidence.__file__,
            quality_replay.__file__,
        )
    ]
    return dict(schema_version=1, builder_sha256=digest({p.name: file_hash(p) for p in sources}))


def _require(ok, field):
    if not ok:
        raise Problem("invalid_request", field, "check_request")


class Passes:
    """The last header passes. One reads every packet, and nearly every view needs it again.
    The view of a rotation that has grown since continues the pass at its new files."""

    def __init__(self):
        self.kept = OrderedDict()
        self.folds = OrderedDict()

    def frames(self, data, flag, **options):
        # A view adds to its members and rows, so it gets copies of them.
        key = digest([data["entry"], data["objects"], data["dependencies"], options])
        packets, frames, error = self.kept.pop(key, (0, None, None))
        if (frames is None and error is None) or not self._unchanged(data["objects"], data, flag):
            try:
                frames = self._build(data, flag, options)
            except Problem as exc:
                if exc.code != "quality_limit":
                    raise
                error = exc
            else:
                packets = frames["totals"]["packets"]
        self.kept[key] = packets, frames, error
        while len(self.kept) > 1 and sum(row[0] for row in self.kept.values()) > _KEPT:
            self.kept.popitem(last=False)
        if error:
            raise Problem(error.code, error.artifact, error.action, **error.details)
        return dict(
            frames,
            members=[dict(member) for member in frames["members"]],
            rows=[dict(row) for row in frames["rows"]],
        )

    def _build(self, data, flag, options):
        entry = data["entry"]
        chain = digest([entry[k] for k in ("capture_point", "epoch", "header_sha256")] + [options])
        # Continuing uses it up, also if that fails.
        fold = self.folds.pop(chain, None)
        if fold and not (
            fold.precedes(data)
            and self._unchanged(data["objects"][: len(fold.members)], data, flag)
        ):
            fold = None
        frames, fold = quality_frames.extend(data, fold, page=None, flag=flag, **options)
        if fold and entry["header_sha256"] and frames["totals"]["packets"] <= _KEPT:
            self.folds[chain] = fold
            while len(self.folds) > _FOLDS:
                self.folds.popitem(last=False)
        return frames

    @staticmethod
    def _unchanged(objects, data, flag):
        """Whether the sources still hold what was read. Opening the snapshot checks the rest."""
        for item in objects:
            if item["status"] == "committed":
                path = confined(data["directory"], f"sources/{item['member']}.pcap")
                if inspect_file(path, flag) != (item["bytes"], item["sha256"]):
                    return False
        return True


@contextmanager
def searched(workspace, snapshot):
    """What searches kept, for a caller that is not a search. Nothing if other code made it. If
    the file is damaged, nobody can tell what was decoded, so it is refused by its name."""
    from . import semantic_search, transaction_store

    with ExitStack() as opened:
        kept = None
        if "transaction" in snapshot["projections"]["derived"]:
            root, options = workspace.repo.path, semantic_search.OPTIONS
            store = transaction_store.Store(root, snapshot, options)
            kept = opened.enter_context(store.reader())
        yield kept


def unavailable(workspace, snapshot, data, error, on_replay):
    """Stands for a view that exceeds a limit. Only missing files and replays are known. The
    capture can be very large, so long connections that no search has divided stay unknown."""
    if error.code != "quality_limit":
        raise error
    from . import semantic_search

    manifests, sessions = [], semantic_search.sessions(data)
    complete = partly = 0
    with searched(workspace, snapshot) as kept:
        readings = quality_replay.Readings(workspace, snapshot, data, kept=kept, divide=False)
        for session, row in sessions.items():
            found, covered = readings.of(session, row)
            complete += covered
            partly += bool(found) and not covered
            for reading in found:
                on_replay(session, reading, partial(readings.rows, reading))
                manifests.append([reading.job["key"], reading.manifest_sha256])
    rows = [
        quality_frames.row(
            "member",
            "boundary",
            "chain_gap",
            [dict(member=item["member"])],
            member=item["member"],
            quantity="extent_unknown",
        )
        for item in data["objects"]
        if item["status"] == "gap"
    ]
    return dict(
        entry=data["entry"],
        limit=error.artifact,
        bin_ns=1,
        replay=dict(
            manifests=manifests,
            partly_replayed=partly,
            not_replayed=len(sessions) - complete - partly,
        ),
        rows=rows,
    )


def replays(workspace, snapshot, data, sessions, told, on_replay):
    """Tell the replays of these sessions, except those with the keys that were told already."""
    options = dict(divide=False, told=told)
    with searched(workspace, snapshot) as kept:
        readings = quality_replay.Readings(workspace, snapshot, data, kept=kept, **options)
        for session, row in sessions.items():
            for reading in readings.of(session, row)[0]:
                on_replay(session, reading, partial(readings.rows, reading))


def focused(workspace, snapshot, data, jobs, error, **options):
    """Stands for a view that exceeds a limit, for whoever needs only the sessions of these
    replays: what the files with their packets show of them, and which files are missing."""
    if error.code != "quality_limit":
        raise error
    from . import semantic_search

    known = semantic_search.sessions(data)
    sessions, members = {}, set()
    for job in jobs:
        inputs = job["inputs"]
        sessions[inputs["session"]] = known[inputs["session"]]
        first, last = job_key.members(inputs)
        members.update(range(first, last + 1))
    flag = workspace.native.flag
    if "live" in data:
        _check_live(data, flag)
    frames = quality_frames.focus(data, sessions, members, flag)
    with searched(workspace, snapshot) as kept:
        replayed = quality_replay.build(workspace, snapshot, data, frames, kept=kept, **options)
    rows = frames["rows"] + replayed.pop("rows")
    bin_ns = frames["bin_ns"]
    return _bounded(
        dict(entry=data["entry"], limit=error.artifact, bin_ns=bin_ns, replay=replayed, rows=rows)
    )


def _check_live(data, flag):
    """The header pass skips statistics bodies. Check the whole stored source first."""
    (item,) = data["objects"]
    path = confined(data["directory"], "sources/0.pcap")
    if item["member"] != 0 or inspect_file(path, flag) != (item["bytes"], item["sha256"]):
        raise Problem("source_mismatch", "stored_source", "restore_dependency")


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
    kept=True,
    divided=None,
    divide=True,
):
    """`kept` may give the open store of a search. `divided` names the parts of long sessions to
    cover, by session. By default they are all that are decoded. Without `divide` a session that
    nobody has divided yet counts as not replayed."""
    limits = {} if limits is None else limits
    _require(
        isinstance(limits, dict)
        and not limits.keys() - {"source_bytes", "bins", "scopes", "links"},
        "limits",
    )
    for key, n in limits.items():
        _require(type(n) is int and 0 <= n <= (MAX_SOURCE if key == "source_bytes" else 65536), key)
    automatic = bin_ns is None and "bins" not in limits
    bin_ns = 1_000_000_000 if bin_ns is None else bin_ns
    _require(type(bin_ns) is int and 0 < bin_ns < 1 << 63, "bin_ns")
    spec = identity()
    if snapshot["projections"]["derived"].get("quality") != spec:
        raise Problem("projection_mismatch", "quality", "refresh")
    check_cancel(workspace.native.flag)
    passed = dict(
        source_bytes=limits.get("source_bytes", MAX_SOURCE),
        bin_ns=bin_ns,
        max_bins=limits.get("bins", 4096),
        max_scopes=limits.get("scopes", SCOPES),
        automatic=automatic,
    )
    from . import semantic_search

    # Each connection is a scope. Do not read all packets only to find too many.
    if len(semantic_search.sessions(data)) > passed["max_scopes"]:
        quality_headers.limit("scopes", passed["max_scopes"])
    flag = workspace.native.flag
    if page is None:
        frames = workspace.quality.frames(data, flag, **passed)
    else:
        frames = quality_frames.build(data, page=page, flag=flag, **passed)
    bin_ns = frames["bin_ns"]
    check_cancel(workspace.native.flag)
    basis = dict(entry=data["entry"], projection=spec, bin_ns=bin_ns)
    if "live" in data:
        _check_live(data, workspace.native.flag)
        (member,) = frames["members"]
        member["live"] = basis["live"] = data["live"]
    with searched(workspace, snapshot) if kept is True else nullcontext(kept) as kept:
        replay = quality_replay.build(
            workspace,
            snapshot,
            data,
            frames,
            active_flows=active_flows,
            on_replay=on_replay,
            kept=kept,
            divided=divided,
            divide=divide,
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
    snapshot, inputs = workspace.repo.open_snapshot(workspace.repo.load(), pin, partial=True)
    names = [*inputs, *inputs.damaged]
    if name is None and len(names) == 1:
        (name,) = names
    return snapshot, health.chosen(inputs, name), (inputs, name)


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
    snapshot, data, used = _selection(workspace, pin, request.get("input"))
    _, name = used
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
        found = dict(
            view,
            rows=[witness],
            snapshot=pin,
            input=name,
            view_sha256=key,
            total_rows=1,
            next_cursor=None,
        )
        return _bounded(health.resting(found, used))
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
    found = dict(
        view,
        rows=part,
        snapshot=pin,
        input=name,
        view_sha256=key,
        total_rows=len(rows),
        next_cursor=dict(offset=end, view=token) if end < len(rows) else None,
    )
    return _bounded(health.resting(found, used))


def _bounded(result):
    if len(canonical(result)) > MAX_DOC:
        quality_headers.limit("document_bytes", MAX_DOC)
    return result


def compare(workspace, request):
    old, new = (request[k] for k in ("old", "new"))

    def load(ref):
        snap, data, used = _selection(workspace, ref["snapshot"], ref.get("input"))
        return build(workspace, snap, data), used

    (a, before), (b, after) = load(old), load(new)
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

    found = dict(old=digest(a), new=digest(b), removed=difference(a, b), added=difference(b, a))
    return _bounded(health.resting(found, before, after))


def context(workspace, snapshot, inputs, rows, selector, *, kept=True):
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
        try:
            # A search must not divide more connections than it may reach.
            view = build(workspace, snapshot, data, kept=kept, divide=False)
        except Problem as error:
            if error.code != "quality_limit":
                raise
            result.append(dict(input=name, view_sha256=None, limit=error.artifact, rows=[]))
            continue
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
    scope = session_rows.session(data, session)["scope"]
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
