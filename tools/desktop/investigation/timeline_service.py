"""Run bounded replays before computing a snapshot's process observations."""

import time
from collections import defaultdict

from . import (
    health,
    helpers,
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

# A report that has to name what it lacks. See `health.told`.
LACKING = "pcap-evidence.process-timeline.v2"
MAX_REPLAYS = 64
REPLAY_MS = 60000
OTHERS = "dnp3", "iec104"
MAX_PAGE = 200


def _other(row):
    """Whether a connection has DNP3 or IEC 104. Its first message says more than its ports."""
    likely = {"modbus", *OTHERS}.intersection(row["application_probe"]["candidates"])
    if likely:
        return "modbus" not in likely
    return parts.suggests(row, OTHERS) and not parts.modbus(row)


def _jobs(workspace, snapshot, inputs, selector):
    """The replays of the selected connections, and those without a value for a timeline: the ones
    of another protocol, and long ones that are not Modbus as far as anybody can tell. A long one is
    divided, and only the parts that overlap the selected time are replayed."""
    # Every row of a device lies in a connection to its address and port.
    source = {k: selector[k] for k in ("input", "scope", "time_ns") if k in selector}
    if "server" in selector:
        source.update(selector["server"])
    selected, omitted = [], []
    for c in semantic_search.candidates(inputs, source):
        if _other(c.row):
            omitted.append(dict(input=c.input, session=c.session, reason="not_modbus"))
        else:
            selected.append(c)
    if len(selected) > MAX_REPLAYS:
        timeline._limit("sessions", MAX_REPLAYS)
    service = workspace.replays
    budget = semantic_search.Budget(
        dict(candidates=MAX_REPLAYS, replay_jobs=MAX_REPLAYS, time_ms=REPLAY_MS)
    )
    remaining = MAX_RESULT
    jobs = []

    def absent(unit):
        return not unit.reason and not (service.jobs.results / unit.job["key"]).exists()

    units = semantic_search.units(workspace, snapshot, inputs, selected, source, budget)
    with helpers.ahead(workspace, absent, budget, allowed=True, whole=True) as ahead:
        for unit, counted in ahead.over(units):
            check_cancel(workspace.native.flag)
            job = unit.job
            session = job["inputs"]["session"]
            if unit.reason == "no_modbus_sign":
                omitted.append(dict(input=unit.input, session=session, reason=unit.reason))
                continue
            if unit.reason:
                raise Problem("replay_unavailable", session, "inspect_job", reason=unit.reason)
            if not counted:
                timeline._limit("replays", MAX_REPLAYS)
            ahead.ready(job, budget.deadline / 1e9)
            limits = job["limits"].copy()
            millis = (budget.deadline - time.monotonic_ns()) // 1_000_000
            if millis <= 0:
                timeline._limit("replay_ms", REPLAY_MS)
            if remaining <= 0:
                timeline._limit("replay_bytes", MAX_RESULT)
            limits["timeout_ms"] = min(millis, limits["timeout_ms"])
            limits["max_bytes"] = min(remaining, limits["max_bytes"])
            state = service.run(job, limits)
            if state["state"] != "complete":
                raise Problem(
                    "replay_unavailable", session, "inspect_job", reason=state.get("error")
                )
            remaining -= job_store.manifest_size(service.jobs.load(job))
            if remaining < 0:
                timeline._limit("replay_bytes", MAX_RESULT)
            jobs.append((unit.input, job))
    return jobs, omitted


def _view(workspace, snapshot, data, jobs, on_replay, whole):
    """What limits the coverage of the selected connections. A capture can have too many others for
    a view of all of them."""
    divided = defaultdict(list)
    for job in jobs:
        if "part" in job["inputs"]:
            divided[job["inputs"]["session"]].append(job["inputs"]["part"])
    options = dict(on_replay=on_replay, divided=divided)
    try:
        return quality.build(workspace, snapshot, data, **options)
    except Problem as error:
        if whole:
            raise
        return quality.focused(workspace, snapshot, data, jobs, error, **options)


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
    snapshot, inputs = repo.open_snapshot(repo.load(), pin, partial=True)
    specs = snapshot["projections"]["derived"]
    if specs.get("timeline") != timeline.identity():
        raise Problem("projection_mismatch", "timeline", "refresh")
    extra = {"timeline-page": {"cursor", "page_size"}, "timeline-point": {"point"}}.get(op, set())
    allowed = {"snapshot", "selector", "filters", "bin_ns", "limits", "candidates"} | extra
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
        candidates=request.get("candidates", False),
    )
    if isinstance(selector, dict) and "input" in selector:
        health.chosen(inputs, selector["input"])
    timeline._validate(selector, params["filters"], params["bin_ns"], params["limits"], inputs)
    if op == "timeline-case" and (damaged := health.missed(inputs, selector)):
        # A case states that it has the whole timeline.
        raise health.refusal(damaged)
    if workspace.replays is None:
        workspace.replays = replay.Replay(workspace)
    service = workspace.replays
    jobs, omitted = _jobs(workspace, snapshot, inputs, selector)
    # Read coverage only once every selected job has a committed result.
    graph = None
    if op == "timeline":
        if specs.get("topology") != topology_graph.identity():
            raise Problem("projection_mismatch", "topology", "refresh")
        graph = topology_graph.Graph(
            snapshot, inputs, service=service, annotations=topology.load(repo, snapshot)
        )
    views = {
        name: _view(
            workspace,
            snapshot,
            data,
            [job for owner, job in jobs if owner == name],
            graph.cache_projection if graph else None,
            # A case keeps the whole view, so that others can check it.
            whole=op == "timeline-case",
        )
        for name, data in inputs.items()
    }
    results = ((name, service.opened(job)[1]) for name, job in jobs)
    report = timeline.build(snapshot, inputs, results, views, omitted=omitted, **params)
    if op == "timeline-case":
        from . import timeline_cases

        saved = timeline_cases.export(workspace, snapshot, inputs, report, views)
        return health.told(saved, inputs, selector)
    if graph is None:
        return health.told(_page(op, request, report, link), inputs, selector)
    graph.quality = views
    for name, data in inputs.items():
        # An edge names all that is known of the sessions between two addresses, of any time.
        shown = {job["inputs"]["session"] for owner, job in jobs if owner == name}
        if not shown:
            continue
        beside = topology_graph.beside(semantic_search.sessions(data), shown)
        told = {key for name in beside for key in graph.projections.get(name, ())}
        quality.replays(workspace, snapshot, data, beside, told, graph.cache_projection)
    report["edges"] = {}
    try:
        graph.render(dict(snapshot=pin))
    except Problem as error:
        # No device map can show all of them, so there is nothing to refer to.
        if error.code != "view_limit":
            raise
    else:
        for row in report["rows"]:
            report["edges"][row["session"]] = graph.session_edges[row["session"]]
    if len(canonical(report)) > MAX_DOC:
        timeline._limit("document_bytes", MAX_DOC)
    return health.told(report, inputs, selector, LACKING)
