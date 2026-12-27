"""Versioned local sensor comparisons, saved in pages, and their case citations."""

import os
import shutil
from collections import Counter
from itertools import groupby
from pathlib import Path
from tempfile import TemporaryDirectory

from . import closure, health, retention, sensor_groups, sensor_observations, snapshots
from .common import MIB, Problem, canonical, checked, digest, need, parse, read, seal, sync
from .repository import file_hash
from .sensor_groups import CLOCK, PROFILE, RESULT, Budget, Plan, exceeded

KINDS = {CLOCK: "clock_model", PROFILE: "correlation_profile", RESULT: "correlation_result"}
PAGE_GROUPS = 100
PAGE_BYTES = MIB
MAX_OUTPUT = 64 * MIB
LISTED = 100


def _builder():
    return digest(
        {
            p.name: file_hash(p)
            for p in map(Path, (__file__, sensor_groups.__file__, sensor_observations.__file__))
        }
    )


def _order(group):
    """Only two timed observations whose bounds are apart have an order."""
    if group.status in ("candidate", "contradictory"):
        ((a,), (b,)), (one, two) = group.sides, group.points
        if a.bounds[1] < b.bounds[0]:
            return dict(before=one, after=two)
        if b.bounds[1] < a.bounds[0]:
            return dict(before=two, after=one)
    return "order_unknown"


def _group(group, plan):
    """What a reader is shown. An unknown clock leaves no reference time to show."""
    unknown = group.status == "clock_unknown"
    key = next(row.key for side in group.sides for row in side)
    members = [
        dict(
            capture_point=point,
            session=row.session,
            packets=[p.show() for p in row.packets[:: max(1, len(row.packets) - 1)][:2]],
            packet_count=row.count,
            normalized=None
            if unknown or row.bounds is None
            else dict(
                start_ns=str(row.bounds[0]), end_ns=str(row.bounds[1]), intervals=row.intervals
            ),
            time_status=row.issue,
            content_sha256=row.content,
            **dict(row.detail),
        )
        for point, side in zip(group.points, group.sides, strict=True)
        for row in side[: plan.shown]
    ]
    body = dict(
        status=group.status,
        counts={p: len(side) for p, side in zip(group.points, group.sides, strict=True)},
        direction=key[1],
        key=dict(key[2]),
        members=members,
        more=any(len(side) > plan.shown for side in group.sides),
        order=_order(group),
        missing_at=group.missing,
        visibility=group.visibility,
        visibility_reasons=list(group.reasons),
    )
    return dict(body, id=digest(body))


def _session(session, bounds):
    return dict(
        conversation=session.conversation,
        transport=session.transport,
        endpoints=session.ends,
        scope=session.scope,
        normalized=bounds and dict(start_ns=str(bounds[0]), end_ns=str(bounds[1])),
    )


def _pages(groups, views, plan):
    """Cut groups of one status into pages which stand alone."""
    for status, part in groupby(groups, key=lambda group: group.status):
        rows, sessions, size = [], {}, 0
        for group in part:
            row = _group(group, plan)
            named = {(m["capture_point"], m["session"]) for m in row["members"]}
            length = len(canonical(row))
            if rows and (len(rows) == PAGE_GROUPS or size + length > PAGE_BYTES):
                yield dict(status=status, sessions=sessions, groups=rows)
                rows, sessions, size = [], {}, 0
            rows.append(row)
            size += length
            for point, identity in named:
                view = views[point]
                found = view.sessions[identity]
                # Without every clock, no group of this status has a reference time.
                bounds = None if status == "clock_unknown" else found.bounds
                sessions.setdefault(point, {})[identity] = _session(found, bounds)
        yield dict(status=status, sessions=sessions, groups=rows)


def _run(workspace, request, scratch):
    need(request.keys() == {"snapshot", "profile", "clocks"}, "request")
    repo = workspace.repo
    pin = checked(request["snapshot"])
    snapshot, inputs = repo.open_snapshot(repo.load(), pin, partial=True)
    entries = {k: v["entry"] for k, v in inputs.items()}
    try:
        plan = Plan(request["profile"], request["clocks"], entries)
    except Problem as problem:
        if problem.artifact != "inputs":
            raise
        raise health.otherwise(inputs, problem) from None
    if snapshots.executable_hashes(workspace.native.paths) != snapshot["analysis"]["executables"]:
        raise Problem("snapshot_dependency_missing", "analysis", "restore_dependency")
    budget = Budget(workspace.native.flag)
    views, evidence = {}, {}
    for key in plan.profile["inputs"]:
        point = entries[key]["capture_point"]
        views[point], evidence[point] = sensor_observations.collect(
            workspace, snapshot, key, inputs[key], plan, budget
        )
    groups = sensor_groups.compare(plan, views.values(), budget)
    pages, size = [], 0
    with (scratch / "pages").open("xb") as stream:
        for page in _pages(groups, views, plan):
            budget.check()
            raw = canonical(page)
            size += len(raw)
            if size > MAX_OUTPUT:
                exceeded("output_bytes", MAX_OUTPUT)
            stream.write(raw)
            row = dict(status=page["status"], groups=len(page["groups"]), bytes=len(raw))
            pages.append(dict(row, sha256=digest(page)))
        stream.flush()
        os.fsync(stream.fileno())
    result = dict(
        schema=RESULT,
        snapshot=pin,
        builder_sha256=_builder(),
        inputs=evidence,
        profile=plan.profile,
        clocks=plan.documents,
        statuses=dict(Counter(group.status for group in groups)),
        pages=pages,
    )
    seal(scratch / "result.json", result)
    return digest(result)


def _result(repo, version):
    result = read(repo.path / "correlations" / checked(version) / "result.json")
    if digest(result) != version or result["schema"] != RESULT:
        raise Problem("identity_mismatch", "correlation", "restore_dependency")
    return result


def _page(repo, version, number, result):
    """Page numbers start at 1. A comparison without observations has no page to read."""
    pages = result["pages"]
    need(type(number) is int and 1 <= number <= max(1, len(pages)), "page")
    if not pages:
        return dict(status=None, sessions={}, groups=[])
    row = pages[number - 1]
    path = repo.path / "correlations" / version / "pages"
    if not path.is_file():
        raise Problem("snapshot_dependency_missing", "correlation", "restore_dependency")
    with path.open("rb") as stream:
        stream.seek(sum(page["bytes"] for page in pages[: number - 1]))
        page = parse(stream.read(row["bytes"]))
    if digest(page) != row["sha256"]:
        raise Problem("identity_mismatch", "correlation", "restore_dependency")
    return page


def _open(repo, version, number=1):
    result = _result(repo, version)
    return dict(result, version=version, page=number, **_page(repo, version, number, result))


def _saved(repo, request):
    """The newest comparisons first, each with what tells it apart from the others."""
    need(request.keys() <= {"snapshot"}, "request")
    folder = repo.path / "correlations"
    paths = list(folder.iterdir()) if folder.is_dir() else []
    rows, other = [], 0
    for path in sorted(paths, key=lambda path: (-path.stat().st_mtime_ns, path.name)):
        result = _result(repo, path.name)
        if request.get("snapshot", result["snapshot"]) != result["snapshot"]:
            other += 1
            continue
        rows.append(
            dict(
                version=path.name,
                snapshot=result["snapshot"],
                capture_points=sorted(result["inputs"]),
                clocks=[doc["capture_point"] for doc in result["clocks"]],
                profile=result["profile"],
                statuses=result["statuses"],
            )
        )
    return dict(
        correlations=rows[:LISTED],
        total=len(rows),
        other_snapshots=other,
        snapshot=request.get("snapshot"),
    )


def _documents(result):
    return [result, result["profile"], *result["clocks"]]


def _delete(repo, version):
    result = _result(repo, version)
    decisions = retention.decisions(
        repo.path, [(KINDS[d["schema"]], digest(d)) for d in _documents(result)]
    )
    if decisions["correlation_result", version]["holders"]:
        return dict(
            outcome="retained_pinned_by_case",
            dependencies=[dict(kind=k, key=s, **d) for (k, s), d in sorted(decisions.items())],
        )
    shutil.rmtree(repo.path / "correlations" / version)
    sync(repo.path / "correlations")
    return dict(outcome="deleted", version=version)


def operate(workspace, op, request):
    repo = workspace.repo
    if op == "sensor-correlations":
        return _saved(repo, request)
    if op == "sensor-correlation":
        need({"version"} <= request.keys() <= {"version", "page"}, "request")
        return _open(repo, request["version"], request.get("page", 1))
    if op == "delete-sensor-correlation":
        need(request.keys() == {"version"}, "request")
        return _delete(repo, request["version"])
    need(op == "correlate-sensors", "request")
    directory = repo.path / "correlations"
    with TemporaryDirectory(dir=repo.path) as folder:
        staged = Path(folder) / "result"
        staged.mkdir()
        version = _run(workspace, request, staged)
        workspace.native.check_space()
        if not (directory / version).exists():
            directory.mkdir(exist_ok=True)
            os.rename(staged, directory / version)
            sync(directory)
    return _open(repo, version)


def _cited(result, page, link, group, bundle):
    """The group must hold the cited session, and for messages the cited exchange."""
    need(result["snapshot"] == link["snapshot"], "snapshot")
    need(digest(page) in {row["sha256"] for row in result["pages"]}, "correlation_page")
    points = {point for point, row in result["inputs"].items() if row["input"] == link["input"]}
    exchange = bundle["flow"], bundle["transaction"]
    messages = result["profile"]["basis"] == "modbus_message"
    need(
        any(
            member["session"] == link["session"]
            and member["capture_point"] in points
            # A part numbers its flows and transactions for itself.
            and (
                not messages
                or "part" not in link
                and (member["flow"], member["transaction"]) == exchange
            )
            for row in page["groups"]
            if row["id"] == checked(group)
            for member in row["members"]
        ),
        "correlation_group",
    )


def citation(repo, link, choice, bundle):
    need(isinstance(choice, dict) and choice.keys() == {"version", "page", "group"}, "correlation")
    result = _result(repo, choice["version"])
    page = _page(repo, choice["version"], choice["page"], result)
    _cited(result, page, link, choice["group"], bundle)
    ref = dict(version=choice["version"], group=choice["group"])
    return {digest(doc): canonical(doc) for doc in [ref, page, *_documents(result)]}


def verify_citation(files, claim, snapshot):
    """Resolve the group and every separately inventoried model, even after cache eviction."""
    from .casefile import document

    try:
        ids = claim["extensions"]["correlation"]
        docs = {sha: document(files, "attachments/" + checked(sha)) for sha in ids}
        (ref,) = (d for d in docs.values() if d.keys() == {"version", "group"})
        (page,) = (d for d in docs.values() if d.keys() == {"status", "sessions", "groups"})
        result = docs[ref["version"]]
        need(result["schema"] == RESULT, "correlation")
        _cited(result, page, claim["link"], ref["group"], document(files, "bundle.json"))
        entries = {row["input"]: row["entry"] for row in result["inputs"].values()}
        need(all(entry in snapshot["inputs"] for entry in entries.values()), "entry")
        Plan(result["profile"], result["clocks"], entries)
        need(set(ids) == {digest(doc) for doc in [ref, page, *_documents(result)]}, "correlation")
    except (ValueError, KeyError, TypeError, AttributeError):
        closure._unsupported({"correlation"})
