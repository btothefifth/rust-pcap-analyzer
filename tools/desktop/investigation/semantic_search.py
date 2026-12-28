"""Search committed register items under one investigation snapshot."""

import math
import time
from collections import defaultdict
from ipaddress import ip_address
from types import SimpleNamespace
from typing import NamedTuple

from . import (
    health,
    helpers,
    job_key,
    left_out,
    parts,
    pauses,
    point_predicate,
    predicate,
    recorded,
    recordings,
    renewal,
    replay,
    row_outline,
    transaction_rows,
    transaction_store,
    views,
)
from .common import (
    MAX_DOC,
    RESULT_PEAK,
    Problem,
    canonical,
    check_cancel,
    checked,
    digest,
)
from .common import need as _need
from .session_rows import sessions

DEFAULTS = dict(candidates=512, rows=4096, replay_jobs=64, time_ms=60000)
MAXIMUM = dict(candidates=4096, rows=16384, replay_jobs=512, time_ms=120000)
# The session is intact but larger than one replay may be.
_LIMITED = (
    "document_bytes",
    "document_structure",
    "limit_exceeded",
    "native_timeout",
    "job_time_budget",
    "job_byte_budget",
)
_BUDGETS = ("job_time_budget", "job_byte_budget")
# These say something about the disk and nothing about the session.
PASSING = ("workspace_disk_budget", "workspace_io", "transient_io")
# Perhaps the files of the input are damaged.
DOUBTFUL = ("replay_failed", "source_quarantined", "member_missing")
OPTIONS = dict.fromkeys(job_key.FLAGS, False)
REQUEST = {
    "snapshot",
    "selector",
    "where",
    "mode",
    "limits",
    "page_size",
    "cursor",
    "include_quality",
    "include_sessions",
    "relation",
    "order",
}


class Candidate(NamedTuple):
    session: str
    input: str
    time_unknown: bool
    row: dict


class Unit(NamedTuple):
    """One replay of a search: a whole session or a part of a long one."""

    job: dict
    input: str
    data: dict
    time_unknown: bool
    part: parts.Part | None = None
    # Set for a session that is not replayed at all.
    reason: str | None = None


def _selected(inputs, selector):
    for key, data in sorted(inputs.items()):
        point = data["entry"]["capture_point"]
        if selector.get("input", key) == key and selector.get("capture_point", point) == point:
            yield key, data


def _need_selector(selector):
    _need(
        isinstance(selector, dict)
        and not selector.keys()
        - {"input", "capture_point", "sessions", "address", "port", "time_ns", "scope", "tuple"},
        "selector",
    )
    if "sessions" in selector:
        _need(isinstance(selector["sessions"], list), "sessions")
        for session in selector["sessions"]:
            checked(session)
    if "port" in selector:
        port = selector["port"]
        _need(type(port) is int and 0 <= port <= 65535, "port")


def candidates(inputs, selector, check=lambda: None, seen=None):
    """The selected TCP sessions. `seen` gets every session of the selected captures."""
    _need_selector(selector)
    if "input" in selector:
        health.chosen(inputs, selector["input"])
    chosen = set(selector["sessions"]) if "sessions" in selector else None
    port = selector.get("port")
    address = str(ip_address(selector["address"])) if "address" in selector else None
    timed = views.Filters(dict(selector, transport="tcp"))
    always = views.Filters(
        {**{k: v for k, v in selector.items() if k != "time_ns"}, "transport": "tcp"}
    )
    result = []
    for key, data in _selected(inputs, selector):
        check()
        for session, row in sessions(data).items():
            if seen:
                seen(key, session, row)
            if chosen is not None and session not in chosen:
                continue
            if port is not None and port not in (
                row["initiator"]["port"],
                row["responder"]["port"],
            ):
                continue
            if address is not None and address not in (
                row["initiator"]["address"],
                row["responder"]["address"],
            ):
                continue
            unknown = left_out.untimed(row)
            if (always if unknown else timed).matches(row):
                result.append(Candidate(session, key, unknown, row))
                if len(result) > views.MAX_ROWS:
                    raise Problem("view_limit", "candidates", "reduce_input")
    return sorted(result, key=lambda c: c[:3])


def divide(workspace, data, session, others, budget):
    """Divide a long session. Do the others that this search will reach at the same time,
    which is far quicker. None if the search ran out of time."""
    with workspace.native.until(math.inf if budget.patient else budget.deadline / 1e9):
        try:
            workspace.parts.plan(data, others)
        except Problem as error:
            # Each session then reports its own failure.
            if error.code == "import_cancelled":
                raise
        try:
            (found,) = workspace.parts.plan(data, [session])
        except Problem as error:
            if error.code == "native_timeout" and not budget.within_time():
                return None
            raise
    return found


def replay_of(snapshot, data, candidate, part=None):
    """The replay of a whole session or of a part."""
    if part is None or parts.is_whole(candidate.row, part.inputs()):
        job = job_key.envelope(snapshot, data, candidate.session)
        return Unit(job, candidate.input, data, candidate.time_unknown)
    job = job_key.envelope(snapshot, data, candidate.session, part=part.inputs())
    return Unit(job, candidate.input, data, part.untimed, part)


def units(workspace, snapshot, inputs, selected, selector, budget, protocols=("modbus",)):
    """The replays that cover the candidates, those which look like one of the protocols first.

    A long session without any sign of them is most often a file transfer. It is
    divided only if the request names it or its port."""
    window = views.Filters(selector).window
    named = "sessions" in selector or "port" in selector
    points = protocols != ("modbus",)
    unlike = "no_protocol_sign" if points else "no_modbus_sign"
    selected = sorted(selected, key=lambda c: not parts.suggests(c.row, protocols))
    ahead = defaultdict(list)
    # Each candidate takes at least one of those that the budget allows.
    for c in selected[: budget.left["candidates"]]:
        if not parts.fits(c.row) and (named or parts.suggests(c.row, protocols)):
            ahead[c.input].append(c.session)
    for c in selected:
        data = inputs[c.input]
        whole = replay_of(snapshot, data, c)
        if parts.fits(c.row):
            yield whole
        elif not (named or parts.suggests(c.row, protocols)):
            # A Modbus connection has none of the points, however long it is.
            if not (points and parts.modbus(c.row)):
                yield whole._replace(reason=unlike)
        elif not budget.left["candidates"] or not budget.within_time():
            yield whole  # The caller reports what the budget left out.
        else:
            try:
                division = divide(workspace, data, c.session, ahead.pop(c.input, ()), budget)
            except Problem as error:
                if error.code == "import_cancelled":
                    raise
                yield whole._replace(reason=why(error.code))
                continue
            if division is None:
                yield whole
                continue
            for part in division:
                if part.overlaps(window):
                    yield replay_of(snapshot, data, c, part)


def peak(request):
    """The bytes and files a search may add: the replay that it is making, and a record of each
    one that fails. It keeps no result."""
    limits = request.get("limits")
    jobs = limits.get("replay_jobs") if isinstance(limits, dict) else None
    if type(jobs) is not int or not 0 <= jobs <= MAXIMUM["replay_jobs"]:
        jobs = DEFAULTS["replay_jobs"]
    return RESULT_PEAK, 2048 + 12 * jobs


class Budget:
    def __init__(self, limits, patient=False):
        _need(isinstance(limits, dict) and not limits.keys() - DEFAULTS.keys(), "limits")
        self.left = DEFAULTS | limits
        for name, n in self.left.items():
            _need(type(n) is int and 0 <= n <= MAXIMUM[name], name)
        self.deadline = time.monotonic_ns() + 1_000_000 * self.left["time_ms"]
        # Whether something that began in time may finish later.
        self.patient = patient
        self.exhausted = set()

    def within_time(self):
        if time.monotonic_ns() > self.deadline:
            self.exhausted.add("time_ms")
            return False
        return True

    def charge(self, name, n=1):
        if n > self.left[name]:
            self.exhausted.add(name)
            return False
        self.left[name] -= n
        return True


def why(code):
    if code in _LIMITED:
        return "replay_limit"
    return code if code in ("source_quarantined", "member_missing") else "replay_failed"


def _refused(problem):
    """The reason if the rows of one connection do not fit its packets. The others have theirs."""
    if problem.code != "transaction_evidence_mismatch":
        raise problem
    return why(problem.code)


def given_up(service, key):
    """Why the last attempt failed for good. A budget set by one query is no such reason, and
    neither is a disk that was full."""
    try:
        state = service.jobs.state(key)
    except Problem:
        return None
    error = state.get("error")
    if state["state"] != "failed" or error in _BUDGETS or error in PASSING:
        return None
    return why(error)


class Filter:
    """The conditions of `where` on the rows of a result."""

    def __init__(self, where, relation):
        if relation == "points":
            self.match = point_predicate.compile_query(where)
            options = point_predicate.compile_options(where)
        else:
            self.match = predicate.compile_query(where, relation)
            options = predicate.compile_options(where)
        self.options = recordings.options(options)
        self.relation = relation
        self.rows, self.missing, self.protocols = row_outline.RELATIONS[relation]

    def nothing(self, service, tx, job, data):
        """A projection without its rows, if none can match and none has an unknown answer.
        That is known without reading them."""
        found = tx.without_match(job, data, self.relation, self.options)
        if found is None or not service.jobs.agrees(job["key"], found[0]):
            return None
        return {self.rows: [], "maps": [], self.missing: found[1]}

    def hits(self, projection):
        models = {item["row_id"]: item for item in projection["maps"]}
        hits = []
        unknown = 0
        for row in projection[self.rows]:
            interpretation = models.get(row["id"])
            outcome = self.match(row, interpretation)
            if outcome is True:
                hits.append((row, interpretation))
            elif outcome is None:
                unknown += 1
        return hits, unknown


def _cached(service, tx, job, data):
    """The projection of a result, unless a later result could differ from that one."""
    found = tx.get(job, data)
    if found is None or not service.jobs.agrees(job["key"], found[1]):
        return None
    return found[0]


def _tell_again(service, tx, job, budget):
    """The quality view needs more than the rows. An update can have dropped that, and only the
    packets tell it. Without the time for it the rows are still good."""
    if budget.left["replay_jobs"] < 1 or tx.full():
        return
    budget.charge("replay_jobs")
    made = service.ahead.rows(job, math.inf if budget.patient else budget.deadline / 1e9)
    if made and made[0] == tx.source(job):
        tx.keep(job, made[0], made[1][1])


def project(service, tx, job, data, budget, complete, where=None):
    """With `where` the projection can lack its rows, if that filter leaves out all of them."""
    key = job["key"]
    made = None
    whole = not complete or tx.told(job)
    if budget.patient:
        if whole and tx.holds(job, data):
            return "projected", None, None
        if refused := given_up(service, key):
            return "unavailable", None, refused
    if whole and where and (nothing := where.nothing(service, tx, job, data)):
        return "projected", nothing, None
    cached = _cached(service, tx, job, data)
    current = (service.jobs.results / key).is_dir()
    if current:
        # Verify a committed hit before exposing a direct open-job link.
        try:
            service.jobs.load(job)
        except Problem as exc:
            if exc.code != "cache_entry_corrupt":
                raise
            current = False
    if cached is not None:
        tx.sum_up_again(job, cached)
        if not whole:
            _tell_again(service, tx, job, budget)
        return "projected", cached, None
    if not current and not complete:
        refused = given_up(service, key)
        if refused:
            return "unavailable", None, refused
        return ("stale" if tx.stale(data, job) else "pending"), None, None
    if tx.full():
        budget.exhausted.add("projection_bytes")
        return "pending", None, None
    if not current:
        if not budget.charge("replay_jobs"):
            return "pending", None, None
        made = service.ahead.rows(job, math.inf if budget.patient else budget.deadline / 1e9)
        if made and not service.jobs.agrees(key, made[0]):
            made = None
        if made is None and not budget.patient and not budget.within_time():
            return "pending", None, None
    if not current and made is None:
        # The job records what is wrong.
        limits = job["limits"].copy()
        if not budget.patient:
            remaining_ms = max(1, (budget.deadline - time.monotonic_ns() + 999999) // 1000000)
            limits["timeout_ms"] = min(limits["timeout_ms"], remaining_ms)
        result = service.jobs.run(job, limits=limits)
        if result["state"] != "complete":
            # A search that was stopped says nothing about the session.
            check_cancel(service.workspace.native.flag)
            reason = result.get("error")
            if reason == "job_time_budget" and not budget.patient and not budget.within_time():
                return "pending", None, None
            if budget.patient and reason in PASSING:
                raise Problem(reason, "replay", "retry")
            return "unavailable", None, why(reason)
    if made is None:
        manifest, result = service.read_verified(job)
        try:
            rows = helpers.rows(service, job, result, service.jobs.results / key)
        except Problem as exc:
            return "unavailable", None, _refused(exc)
        made = digest(manifest), rows
        if not current:
            # Nothing was wrong. Whoever opens a row makes the result again.
            service.jobs.forget(key)
    if tx.source(job) not in (None, made[0]):
        # Two readings of the same packets, and one of them is wrong. The others are fine.
        return "unavailable", None, "replay_failed"
    return "projected", keep(tx, job, data, *made), None


def keep(tx, job, data, source, rows):
    """Put into the store what was read from the result with the digest `source`."""
    projection, findings, outline = rows
    coverage = predicate.coverage(
        job, "projected", entry=data["entry"], undecoded=projection["undecoded"]
    )
    tx.put(job, data, projection, coverage, source)
    tx.sum_up(job, outline)
    tx.keep(job, source, findings)
    return projection


def missing(service, tx, unit, budget):
    """Whether `project` will have to replay this if it may."""
    key = unit.job["key"]
    return (
        not unit.reason
        and not (tx.knows(unit.job) and tx.told(unit.job))
        and not (service.jobs.results / key).exists()
        and "projection_bytes" not in budget.exhausted
        and given_up(service, key) is None
    )


def _by_time(row, sign=1):
    """In the order of the messages that the rows are about. Rows without a time come last."""
    time = row["time_ns"] if "time_ns" in row else row[predicate.message_time(row)]
    return time is None, sign * int(time or 0), *transaction_rows.order(row)


_ORDERS = {
    "session": transaction_rows.order,
    "time": _by_time,
    "latest": lambda row: _by_time(row, -1),
}


def _first(hits, keep, order):
    """Sort, and keep no more than the limit. These are then the first rows of all."""
    hits.sort(key=lambda item: order(item[0]))
    del hits[keep:]


def _page(hits, limit, pin, manifest, query, cursor):
    start = 0
    if cursor is not None:
        _need(isinstance(cursor, dict), "cursor")
        if cursor.get("snapshot") != pin:
            raise Problem("snapshot_mismatch", "cursor", "restart_query")
        if cursor.get("manifest") != manifest:
            raise Problem("cursor_projection_changed", "cursor", "restart_query")
        _need(cursor.get("query") == query, "cursor")
        for position, (row, _) in enumerate(hits, 1):
            if row["id"] == cursor.get("after"):
                start = position
                break
        else:
            raise Problem("invalid_cursor", "cursor", "restart_query")
    page = hits[start : start + limit]
    next_cursor = None
    if start + limit < len(hits):
        next_cursor = dict(snapshot=pin, manifest=manifest, query=query, after=page[-1][0]["id"])
    return dict(
        rows=[r for r, _ in page],
        maps=[m for _, m in page if m is not None],
        next_cursor=next_cursor,
    )


def _committed(workspace, tx, data, job, manifests, where):
    """Read or rebuild a projection without writing one or submitting a job."""
    cached = where and tx and where.nothing(workspace.replays, tx, job, data)
    if not cached:
        cached = _cached(workspace.replays, tx, job, data) if tx else None
    if cached is not None:
        manifests.append((job["key"], tx.source(job)))
        return "projected", cached, None
    try:
        manifest, result = workspace.replays.read_verified(job)
    except Problem as error:
        if error.code == "cache_entry_missing":
            refused = given_up(workspace.replays, job["key"])
            return ("unavailable" if refused else "pending"), None, refused
        if error.code != "cache_entry_corrupt":
            raise
        return "unavailable", None, "replay_failed"
    try:
        projection = transaction_rows.build(result, data)
    except Problem as exc:
        return "unavailable", None, _refused(exc)
    manifests.append((job["key"], digest(manifest)))
    return "projected", projection, None


def search(workspace, request, *, read_only=False, observe=None):
    """`observe` sees every replay of the search with its projection, if it has one. So a caller
    can account for what `where` drops and for what was not decoded."""
    _need(not request.keys() - REQUEST, "query")
    budget = Budget(request.get("limits", {}))
    mode = request.get("mode", "available")
    _need(mode in ("available", "complete"), "mode")
    _need(not read_only or mode == "available", "mode")
    limit = request.get("page_size", 100)
    _need(type(limit) is int and 1 <= limit <= 200, "page_size")
    pin = checked(request["snapshot"])
    selector = request.get("selector", {})
    where = request.get("where", {})
    relation = request.get("relation", "items")
    _need(relation in row_outline.RELATIONS, "relation")
    order = request.get("order", "session")
    _need(order in ("session", "time", "latest"), "order")
    listed = request.get("include_sessions", True)
    _need(type(listed) is bool, "include_sessions")
    wanted = Filter(where, relation)
    # Who observes the search sees the rows that the filter leaves out as well.
    seen = None if observe else wanted
    query = digest(
        dict(
            selector=selector,
            where=where,
            mode=mode,
            limits=budget.left,
            relation=relation,
            # A cursor from when a row had the time of its request must not go on in this order.
            order=[order, 2],
        )
    )
    repo = workspace.repo
    snapshot, inputs = repo.open_snapshot(repo.load(), pin, partial=True)
    if snapshot["projections"]["derived"].get("transaction") != transaction_rows.identity():
        raise Problem("projection_mismatch", "transaction", "refresh")
    _need_selector(selector)
    beside = left_out.LeftOut(selector, wanted.protocols)
    times = recorded.Recorded(repo.path, selector)
    whole = recordings.Recordings(repo.path, inputs)

    def session(*told):
        beside.session(*told)
        times.session(*told)

    selected = candidates(inputs, selector, lambda: check_cancel(workspace.native.flag), session)
    damaged = health.missed(inputs, selector)
    if set(selector.get("sessions", ())) and not {*selector["sessions"]} - {
        c.session for c in selected
    }:
        damaged = []  # The others have all that was asked for.
    if read_only:
        workspace = SimpleNamespace(
            repo=repo,
            native=workspace.native,
            parts=workspace.parts.reader(),
            quality=workspace.quality,
            replays=replay.Replay(workspace, read_only=True),
        )
    elif workspace.replays is None:
        workspace.replays = replay.Replay(workspace)
    manifests = []
    store = transaction_store.Store(repo.path, snapshot, OPTIONS)
    details, outcomes, doubtful = [], [], set()
    detail_bytes = 0
    summary = predicate.Summary()
    hits, keep = [], budget.left["rows"]
    # The connections that the request names, or of which the answer says something, or could if
    # they were read.
    rows, concerned = {c.session: c.row for c in selected}, defaultdict(dict)
    for c in selected if "sessions" in selector else ():
        concerned[c.input][c.session] = c.row
    with (
        store.reader() if read_only else store.batch() as tx,
        helpers.ahead(
            workspace,
            lambda unit: missing(workspace.replays, tx, unit, budget),
            budget,
            allowed=mode == "complete",
        ) as ahead,
    ):
        replays = units(workspace, snapshot, inputs, selected, selector, budget, wanted.protocols)
        for unit, counted in ahead.over(replays):
            check_cancel(workspace.native.flag)
            job, data = unit.job, unit.data
            status, projection, reason = "pending", None, None
            if counted and budget.within_time():
                if unit.reason:
                    status, reason = "unavailable", unit.reason
                elif read_only:
                    status, projection, reason = _committed(
                        workspace, tx, data, job, manifests, seen
                    )
                else:
                    status, projection, reason = project(
                        workspace.replays,
                        tx,
                        job,
                        data,
                        budget,
                        mode == "complete",
                        seen,
                    )
            name = job["inputs"]["session"]
            if projection is not None:
                projection = whole.adjust(unit.input, name, projection)
            if observe:
                observe(unit, status, reason, projection)
            found, unknown = wanted.hits(projection) if projection is not None else ([], 0)
            budget.charge("rows", len(found))
            hits += found
            unread = projection is None and parts.suggests(rows[name], wanted.protocols)
            if found or unknown or unread:
                concerned[unit.input][name] = rows[name]
            if len(hits) > 2 * keep:
                _first(hits, keep, _ORDERS[order])
            covered = predicate.coverage(
                job,
                status,
                entry=data["entry"],
                reason=reason,
                undecoded=projection[wanted.missing] if projection else (),
                time_unknown=unit.time_unknown,
                matched=[row for row, _ in found],
                unknown_predicate=unknown,
            )
            summary.add(covered)
            outcomes.append((job["key"], status, reason))
            if reason in DOUBTFUL:
                doubtful.add(unit.input)
            if listed:
                details.append(covered)
                detail_bytes += len(canonical(covered))
                if detail_bytes > MAX_DOC:
                    raise Problem("view_limit", "coverage", "narrow_selection")
        _first(hits, keep, _ORDERS[order])
        if doubtful:
            repo.doubt(doubtful, workspace.native.flag)

        def in_time():
            check_cancel(workspace.native.flag)
            if not budget.within_time():
                raise left_out.Late

        chosen = list(_selected(inputs, selector))
        beside = beside.result(chosen, in_time)
        gaps = times.missing(chosen, concerned, whole.missing(concerned), inputs)
        still = whole.pauses(chosen, selector, concerned)
        budget.within_time()
        manifest = digest([pin, manifests] if read_only else tx.manifest())
        exhausted = sorted(budget.exhausted)
        page_manifest = [manifest, outcomes, exhausted]
        if damaged:
            page_manifest.append([row["input"] for row in damaged])
        page_manifest = digest(page_manifest)
        page = _page(hits, limit, pin, page_manifest, query, request.get("cursor"))
        result = dict(
            schema="pcap-evidence.search-result.v3",
            snapshot=pin,
            manifest=manifest,
            query=query,
            mode=mode,
            relation=relation,
            narrowed_by_port_rule="port" in selector,
            sessions=details if listed else None,
            exhausted=exhausted,
            missing_members=gaps,
            left_out=beside,
            **summary.result(
                exhausted=bool(exhausted),
                gaps=bool(gaps),
                damaged=bool(damaged),
                beside=left_out.reasons(beside).union(pauses.reasons(still)),
            ),
            no_reply=times.waited(chosen, page["rows"]),
            **page,
        )
        if damaged:
            result["damaged_inputs"] = damaged
        if still:
            result["recorder_pauses"] = still
        from . import quality

        with_quality = request.get(
            "include_quality", "quality" in snapshot["projections"]["derived"]
        )
        _need(type(with_quality) is bool, "include_quality")
        if with_quality:
            result["schema"] = "pcap-evidence.search-result.v4"
            result["quality"] = quality.context(
                workspace, snapshot, inputs, result["rows"], selector, kept=tx
            )
        if len(canonical(result)) > MAX_DOC:
            raise Problem("view_limit", "search-result", "reduce_input")
        workspace.native.check_space()
        check_cancel(workspace.native.flag)
    renewal.replaced(repo, store)
    return result
