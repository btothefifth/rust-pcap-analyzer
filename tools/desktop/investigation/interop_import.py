"""Import saved Zeek or Arkime records, match them to local sessions, and reopen the result."""

import hashlib
from collections import Counter

from tools import saved_logs, session_match

from .case_writer import _file
from .common import MAX_DOC, Problem, canonical, checked, confined, need, parse
from .interop import link, publish

SCHEMA = "pcap-evidence.external-observation.v1"
FOLDER = "observations"
SUFFIX = ".ndjson"
PAGE = 200
PAGE_BYTES = 4 << 20
STATUSES = {"matched", "different", "not_found", "not_comparable"}


def _text(value, field):
    need(isinstance(value, str) and 0 < len(value) <= 256 and value.isprintable(), field)
    return value


def _point(value):
    """A declared name, or the object identity an import without a name gets."""
    if isinstance(value, dict):
        need(value.keys() == {"store", "key", "version"}, "capture_point")
        return {k: _text(v, "capture_point") for k, v in value.items()}
    return None if value is None else _text(value, "capture_point")


def _candidate(workspace, pin, session, linked):
    row = session.row
    return dict(
        session=row["identity"],
        input=session.input,
        capture_point=session.data["entry"]["capture_point"],
        scope=row["scope"],
        packets=sum(session.packets.values()),
        first_timestamp_ns=row["first_timestamp_ns"],
        last_timestamp_ns=row["last_timestamp_ns"],
        link=link(workspace, pin, session.input, session.data, row) if linked else None,
    )


def _observation(workspace, pin, row, result, near, group, limits):
    linked = result.reason != "capture_point_not_stated"
    return dict(
        {k: row[k] for k in ("position", "record", "used_fields", "claim", "field")},
        status=result.status,
        reason=result.reason,
        external=result.external,
        local=result.local,
        differences=result.differences,
        session_count=len(near),
        candidates=[
            _candidate(workspace, pin, s, linked) for s in near[: limits.max["candidates"]]
        ],
        group=group,
        group_records=len(result.pairs),
    )


def ingest(workspace, inputs, request, limits):
    fields = {"snapshot", "path", "system", "capture_point", "node", "tolerance_ns", "limits"}
    need(request.keys() <= fields, "request")
    system = request["system"]
    need(system in saved_logs.SYSTEMS, "system")
    tolerance = request.get("tolerance_ns", 0)
    need(type(tolerance) is int and 0 <= tolerance <= 86_400_000_000_000, "tolerance_ns")
    point = _point(request.get("capture_point"))
    node = request.get("node")
    need(node is None or (system == "arkime" and _text(node, "node")), "node")
    path = confined(workspace.capture_root, request["path"])
    need(path.is_file(), "path")
    with path.open("rb") as stream:
        raw = stream.read(limits.max["file_bytes"] + 1)
    limits.check("file_bytes", len(raw))
    try:
        _, found = saved_logs.read(system, raw)
    except ValueError as error:
        raise Problem("unreadable_export", system, "check_request", detail=str(error)) from error
    rows = []
    for row in found:
        limits.check("records", len(rows) + 1)
        rows.append(row)
    saved_logs.keep_node(rows, node)
    results = session_match.match(
        session_match.Sessions(inputs),
        rows,
        point,
        tolerance,
        session_match.outside(workspace, inputs),
    )
    decided = {}
    for result in results:
        group = rows[min(result.pairs)]["position"]
        for n, near in result.pairs.items():
            decided[n] = result, near, group
    observations = []
    for n, row in enumerate(rows):
        item = _observation(workspace, request["snapshot"], row, *decided[n], limits)
        limits.charge(item)
        observations.append(item)
    header = dict(
        schema=SCHEMA,
        snapshot=request["snapshot"],
        source=dict(system=system, path=request["path"], sha256=hashlib.sha256(raw).hexdigest()),
        capture_point=point,
        node=node,
        tolerance_ns=tolerance,
        counts=dict(Counter(o["status"] for o in observations)),
        records=len(observations),
    )
    body = b"".join(canonical(item) + b"\n" for item in [header, *observations])
    limits.check("output_bytes", len(body))
    receipt = publish(workspace, FOLDER, SUFFIX, body, limits)
    return dict(_page(header, observations, 0), **receipt)


def _page(header, observations, offset):
    """At most PAGE rows, and fewer when they are large."""
    page, size = [], 0
    for item in observations[offset : offset + PAGE]:
        size += len(canonical(item))
        if page and size > PAGE_BYTES:
            break
        page.append(item)
    end = offset + len(page)
    return dict(header, observations=page, next_offset=end if end < len(observations) else None)


def listing(workspace, request):
    """Saved imports, newest first. Only the first line of each is read."""
    need(request == {}, "request")
    found = []
    folder = workspace.repo.path / FOLDER
    if folder.is_dir():
        files = [p for p in folder.iterdir() if p.suffix == SUFFIX and p.is_file()]
        for path in sorted(files, key=lambda p: (-p.stat().st_mtime_ns, p.name)):
            with path.open("rb") as stream:
                header = parse(stream.readline(MAX_DOC), MAX_DOC)
            found.append(dict(header, sha256=checked(path.stem)))
    return dict(saved=found)


def reopen(workspace, request):
    """One page of a saved import, after checking the file against its digest."""
    need({"sha256"} <= request.keys() <= {"sha256", "offset", "status"}, "request")
    sha = checked(request["sha256"])
    offset = request.get("offset", 0)
    status = request.get("status")
    need(type(offset) is int and offset >= 0, "offset")
    need(status is None or status in STATUSES, "status")
    path = workspace.repo.path / FOLDER / (sha + SUFFIX)
    need(path.is_file(), "sha256")
    raw = _file(path, MAX_DOC)
    if hashlib.sha256(raw).hexdigest() != sha:
        raise Problem("identity_mismatch", "observations", "restore_dependency")
    header, *lines = raw.splitlines()
    observations = [parse(line, MAX_DOC) for line in lines]
    if status:
        observations = [o for o in observations if o["status"] == status]
    return dict(_page(parse(header, MAX_DOC), observations, offset), sha256=sha)
