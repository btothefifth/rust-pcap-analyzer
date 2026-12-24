"""Run bounded default replays before computing a snapshot's process observations."""

import time

from . import (
    job_key,
    job_store,
    parts,
    quality,
    replay,
    semantic_search,
    snapshots,
    timeline,
    topology,
    topology_graph,
)
from .common import MAX_DOC, MAX_RESULT, Problem, canonical, check_cancel, checked

MAX_SESSIONS = 64
MAX_PAGE = 200


def _jobs(workspace, snapshot, inputs, selector):
    # Every row of a device lies in a connection to its address and port.
    source = {k: selector[k] for k in ("input", "scope", "time_ns") if k in selector}
    if "server" in selector:
        source.update(selector["server"])
    selected = semantic_search.candidates(inputs, source)
    if len(selected) > MAX_SESSIONS:
        timeline._limit("sessions", MAX_SESSIONS)
    service = workspace.replays
    deadline = time.monotonic_ns() + 60_000_000_000
    remaining = MAX_RESULT
    jobs = []
    for session, name, _, row in selected:
        check_cancel(workspace.native.flag)
        if not parts.fits(row):
            timeline._limit("session_bytes", parts.WHOLE)
        job = job_key.envelope(snapshot, inputs[name], session)
        limits = job["limits"].copy()
        millis = (deadline - time.monotonic_ns()) // 1_000_000
        if millis <= 0:
            timeline._limit("replay_ms", 60000)
        if remaining <= 0:
            timeline._limit("replay_bytes", MAX_RESULT)
        limits["timeout_ms"] = min(millis, limits["timeout_ms"])
        limits["max_bytes"] = min(remaining, limits["max_bytes"])
        state = service.jobs.run(job, limits=limits)
        if state["state"] != "complete":
            raise Problem("replay_unavailable", session, "inspect_job", reason=state.get("error"))
        manifest = service.jobs.load(job)
        remaining -= job_store.manifest_size(manifest)
        if remaining < 0:
            timeline._limit("replay_bytes", MAX_RESULT)
        jobs.append((name, job))
    return jobs


def _page(op, request, report, link):
    pin, key = report["snapshot"], report["key"]
    if link is not None and link["key"] != key:
        raise Problem("projection_changed", "timeline", "restart_query")
    if op == "timeline-point":
        for row in report["rows"]:
            if row["id"] == link["row"]:
                return dict(snapshot=pin, key=key, row=row)
        raise Problem("unknown_point", "timeline", "restart_query")
    size = request.get("page_size", 50)
    offset = link["offset"] if link else 0
    rows = report["rows"]
    timeline._require(type(offset) is int and 0 <= offset <= len(rows), "cursor")
    end = offset + size
    page = rows[offset:end]
    return dict(
        snapshot=pin,
        key=key,
        total=len(rows),
        rows=page,
        points=[dict(snapshot=pin, key=key, row=row["id"]) for row in page],
        next_cursor=dict(snapshot=pin, key=key, offset=end) if end < len(rows) else None,
    )


def operate(workspace, op, request):
    pin = checked(request["snapshot"])
    repo = workspace.repo
    snapshot, inputs = repo.open_snapshot(repo.load(), pin)
    specs = snapshot["projections"]["derived"]
    if specs.get("timeline") != timeline.identity():
        raise Problem("projection_mismatch", "timeline", "refresh")
    extra = {"timeline-page": {"cursor", "page_size"}, "timeline-point": {"point"}}.get(op, set())
    allowed = {"snapshot", "selector", "filters", "bin_ns", "limits"} | extra
    timeline._require(request.keys() <= allowed, "request")
    link = request.get("cursor") if op == "timeline-page" else request.get("point")
    if op == "timeline-point" or link is not None:
        field = "row" if op == "timeline-point" else "offset"
        timeline._require(
            isinstance(link, dict) and link.keys() == {"snapshot", "key", field}, "link"
        )
        snapshots.require_snapshot(pin, link["snapshot"], field)
    size = request.get("page_size", 50)
    if type(size) is not int or not 1 <= size <= MAX_PAGE:
        timeline._limit("page_size", MAX_PAGE)
    selector = request.get("selector", {})
    params = dict(
        selector=selector,
        filters=request.get("filters", {}),
        bin_ns=request.get("bin_ns", 1_000_000_000),
        limits=request.get("limits", {}),
    )
    timeline._validate(selector, params["filters"], params["bin_ns"], params["limits"], inputs)
    if workspace.replays is None:
        workspace.replays = replay.Replay(workspace)
    service = workspace.replays
    jobs = _jobs(workspace, snapshot, inputs, selector)
    # Read coverage only once every selected job has a committed result.
    graph = None
    if op == "timeline":
        if specs.get("topology") != topology_graph.identity():
            raise Problem("projection_mismatch", "topology", "refresh")
        graph = topology_graph.Graph(
            snapshot, inputs, service=service, annotations=topology.load(repo, snapshot)
        )
    views = {
        name: quality.build(
            workspace, snapshot, data, on_replay=graph.cache_projection if graph else None
        )
        for name, data in inputs.items()
    }
    results = ((name, service.read_result(job)) for name, job in jobs)
    report = timeline.build(snapshot, inputs, results, views, **params)
    if op == "timeline-case":
        from . import timeline_cases

        return timeline_cases.export(workspace, snapshot, inputs, report)
    if graph is None:
        return _page(op, request, report, link)
    graph.quality = views
    graph.render(dict(snapshot=pin))
    report["edges"] = {
        row["session"]: graph.session_edges[row["session"]] for row in report["rows"]
    }
    if len(canonical(report)) > MAX_DOC:
        timeline._limit("document_bytes", MAX_DOC)
    return report
