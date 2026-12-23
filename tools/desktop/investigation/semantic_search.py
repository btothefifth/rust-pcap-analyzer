"""Search committed register items under one investigation snapshot."""

import time
from contextlib import nullcontext
from ipaddress import ip_address
from types import SimpleNamespace

from . import job_key, job_store, predicate, replay, transaction_rows, transaction_store, views
from .common import (
    MAX_DOC,
    MAX_RESULT,
    RESULT_PEAK,
    Problem,
    canonical,
    check_cancel,
    checked,
    digest,
)
from .common import need as _need

DEFAULTS = dict(candidates=512, rows=4096, replay_jobs=64, replay_bytes=MAX_RESULT, time_ms=60000)
MAXIMUM = dict(
    candidates=4096, rows=16384, replay_jobs=512, replay_bytes=2 * MAX_RESULT, time_ms=120000
)
# The session is intact but larger than one replay may be.
_LIMITED = (
    "document_bytes",
    "document_structure",
    "limit_exceeded",
    "native_timeout",
    "job_time_budget",
    "job_byte_budget",
)
OPTIONS = dict.fromkeys(job_key.FLAGS, False)


def sessions(data):
    """The last segment carries cumulative counters. A gap can only close a session."""
    result = {}
    chain = data["entry"]["header_sha256"] is not None
    schema = "pcap-evidence.session-segment.v1" if chain else "pcap-evidence.session-record.v1"
    for member in sorted(map(int, data["runs"])):
        if chain and data["projection"]["members"][member - 1]["status"] == "gap":
            continue
        for row in views._read_rows(data, member, "sessions", schema):
            result[row["identity"]] = row
            if len(result) > views.MAX_ROWS:
                raise Problem("view_limit", "sessions", "reduce_input")
    return result


def _selected(inputs, selector):
    for key, data in sorted(inputs.items()):
        point = data["entry"]["capture_point"]
        if selector.get("input", key) == key and selector.get("capture_point", point) == point:
            yield key, data


def missing_members(inputs, selector):
    """Rotated files a chain declares but the workspace lacks. No session can report these."""
    return [
        dict(input=key, member=int(row["member"]))
        for key, data in _selected(inputs, selector)
        if data["projection"] is not None
        for row in data["projection"]["members"]
        if row["status"] == "gap"
    ]


def candidates(inputs, selector):
    _need(
        isinstance(selector, dict)
        and not selector.keys()
        - {"input", "capture_point", "sessions", "address", "port", "time_ns", "scope", "tuple"},
        "selector",
    )
    if "input" in selector and checked(selector["input"]) not in inputs:
        raise Problem("snapshot_mismatch", "input", "reopen_under_snapshot")
    chosen = None
    if "sessions" in selector:
        _need(isinstance(selector["sessions"], list), "sessions")
        chosen = {checked(s) for s in selector["sessions"]}
    port = selector.get("port")
    if "port" in selector:
        _need(type(port) is int and 0 <= port <= 65535, "port")
    address = str(ip_address(selector["address"])) if "address" in selector else None
    timed = views.Filters(dict(selector, transport="tcp"))
    untimed = views.Filters(
        {**{k: v for k, v in selector.items() if k != "time_ns"}, "transport": "tcp"}
    )
    result = []
    for key, data in _selected(inputs, selector):
        for session, row in sessions(data).items():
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
            unknown = (
                bool(int(row["packets_without_timestamp"]))
                or row["first_timestamp_ns"] is None
                or row["last_timestamp_ns"] is None
            )
            if (untimed if unknown else timed).matches(row):
                result.append((session, key, unknown))
                if len(result) > views.MAX_ROWS:
                    raise Problem("view_limit", "candidates", "reduce_input")
    return sorted(result)


def peak(request):
    """Room for the results a complete search may retain and the one it is building."""
    limits = request.get("limits")
    n = limits.get("replay_bytes") if isinstance(limits, dict) else None
    return RESULT_PEAK + (n if type(n) is int and n >= 0 else DEFAULTS["replay_bytes"])


class Budget:
    def __init__(self, limits):
        _need(isinstance(limits, dict) and not limits.keys() - DEFAULTS.keys(), "limits")
        self.left = DEFAULTS | limits
        for name, n in self.left.items():
            _need(type(n) is int and 0 <= n <= MAXIMUM[name], name)
        self.deadline = time.monotonic_ns() + 1_000_000 * self.left["time_ms"]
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


def _reason(code):
    if code in _LIMITED:
        return "replay_limit"
    return code if code in ("source_quarantined", "member_missing") else "replay_failed"


def _refused(service, key):
    """Why the last attempt failed for good. A budget set by one query is no such reason."""
    try:
        state = service.jobs.state(key)
    except Problem:
        return None
    error = state.get("error")
    if state["state"] != "failed" or error in ("job_time_budget", "job_byte_budget"):
        return None
    return _reason(error)


def project(service, tx, job, data, budget, complete):
    key = job["key"]
    cached = tx.get(key)
    current = (service.jobs.results / key).is_dir()
    if current:
        # Verify a committed hit and bind its envelope to this snapshot before
        # exposing a direct open-job link, including after an unrelated import.
        try:
            service.jobs.load(job)
        except Problem as exc:
            if exc.code != "cache_entry_corrupt":
                raise
            current = False
        else:
            service.jobs.submit(job)
            if cached is not None:
                return "projected", cached, None
    if not current:
        if not complete:
            refused = _refused(service, key)
            if refused:
                return "unavailable", None, refused
            stale = tx.stale(data, job["inputs"]["session"], key)
            return ("stale" if stale else "pending"), None, None
        if not budget.charge("replay_jobs"):
            return "pending", None, None
        if not budget.left["replay_bytes"]:
            budget.exhausted.add("replay_bytes")
            return "pending", None, None
        limits = job["limits"].copy()
        limits["max_bytes"] = min(budget.left["replay_bytes"], limits["max_bytes"])
        remaining_ms = max(1, (budget.deadline - time.monotonic_ns() + 999999) // 1000000)
        limits["timeout_ms"] = min(limits["timeout_ms"], remaining_ms)
        result = service.jobs.run(job, limits=limits)
        if result["state"] != "complete":
            reason = result.get("error")
            if reason == "job_time_budget" and not budget.within_time():
                return "pending", None, None
            if reason == "job_byte_budget" and limits["max_bytes"] < job["limits"]["max_bytes"]:
                budget.exhausted.add("replay_bytes")
                return "pending", None, None
            return "unavailable", None, _reason(reason)
        manifest = service.jobs.load(job)
        size = job_store.manifest_size(manifest)
        if not budget.charge("replay_bytes", size):
            return "pending", None, None
    projection = transaction_rows.build(service.read_result(job), data)
    coverage = predicate.coverage(
        job, "projected", epoch=data["entry"]["epoch"], undecoded=projection["undecoded"]
    )
    tx.put(job, data, projection, coverage)
    return "projected", projection, None


def _match(projection, match, relation):
    models = {item["row_id"]: item for item in projection["maps"]}
    hits = []
    unknown = 0
    for row in projection["rows" if relation == "items" else "exchanges"]:
        interpretation = models.get(row["id"])
        outcome = match(row, interpretation)
        if outcome is True:
            hits.append((row, interpretation))
        elif outcome is None:
            unknown += 1
    return hits, unknown


def _by_time(row, sign=1):
    """Rows without a time follow all others."""
    time = row["request_time_ns"] or row["response_time_ns"]
    return time is None, sign * int(time or 0), *transaction_rows.order(row)


_ORDERS = {
    "session": transaction_rows.order,
    "time": _by_time,
    "latest": lambda row: _by_time(row, -1),
}


def _page(hits, limit, pin, manifest, query, cursor, order):
    hits.sort(key=lambda item: order(item[0]))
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


def _committed(workspace, data, job, manifests):
    """Rebuild from verified default results without opening SQLite or submitting a job."""
    try:
        manifest, result = workspace.replays.read_verified(job)
    except Problem as error:
        if error.code == "cache_entry_missing":
            refused = _refused(workspace.replays, job["key"])
            return ("unavailable" if refused else "pending"), None, refused
        if error.code != "cache_entry_corrupt":
            raise
        return "unavailable", None, "replay_failed"
    manifests.append((job["key"], digest(manifest)))
    return "projected", transaction_rows.build(result, data), None


def search(workspace, request, *, read_only=False, observe=None):
    """`observe` sees every evaluated projection, so a caller can account for what `where` drops."""
    _need(
        not request.keys()
        - {
            "snapshot",
            "selector",
            "where",
            "mode",
            "limits",
            "page_size",
            "cursor",
            "include_quality",
            "relation",
            "order",
        },
        "query",
    )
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
    _need(relation in ("items", "exchanges"), "relation")
    order = request.get("order", "session")
    _need(order in ("session", "time", "latest"), "order")
    match = predicate.compile_query(where, relation)
    query = digest(
        dict(
            selector=selector,
            where=where,
            mode=mode,
            limits=budget.left,
            relation=relation,
            order=order,
        )
    )
    repo = workspace.repo
    snapshot, inputs = repo.open_snapshot(repo.load(), pin)
    if snapshot["projections"]["derived"].get("transaction") != transaction_rows.identity():
        raise Problem("projection_mismatch", "transaction", "refresh")
    selected = candidates(inputs, selector)
    gaps = missing_members(inputs, selector)
    if read_only:
        workspace = SimpleNamespace(
            repo=repo, native=workspace.native, replays=replay.Replay(workspace, read_only=True)
        )
    elif workspace.replays is None:
        workspace.replays = replay.Replay(workspace)
    manifests = []
    batch = (
        nullcontext()
        if read_only
        else transaction_store.Store(repo.path, snapshot, OPTIONS).batch()
    )
    details = []
    detail_bytes = 0
    hits = []
    with batch as tx:
        for session, key, unknown_time in selected:
            check_cancel(workspace.native.flag)
            data = inputs[key]
            job = job_key.envelope(snapshot, data, session)
            status, projection, reason = "pending", None, None
            if budget.charge("candidates") and budget.within_time():
                if read_only:
                    status, projection, reason = _committed(workspace, data, job, manifests)
                else:
                    status, projection, reason = project(
                        workspace.replays, tx, job, data, budget, mode == "complete"
                    )
            if observe and projection is not None:
                observe(projection)
            found, unknown = (
                _match(projection, match, relation) if projection is not None else ([], 0)
            )
            for hit in found:
                if budget.charge("rows"):
                    hits.append(hit)
            details.append(
                predicate.coverage(
                    job,
                    status,
                    epoch=data["entry"]["epoch"],
                    reason=reason,
                    undecoded=projection["undecoded"] if projection else (),
                    time_unknown=unknown_time,
                    matched=len(found),
                    unknown_predicate=unknown,
                )
            )
            detail_bytes += len(canonical(details[-1]))
            if detail_bytes > MAX_DOC:
                raise Problem("view_limit", "coverage", "reduce_input")
        budget.within_time()
        manifest = digest([pin, manifests] if read_only else tx.manifest())
        exhausted = sorted(budget.exhausted)
        page_manifest = digest(
            [
                manifest,
                [(r["analysis_key"], r["status"], r["reason"]) for r in details],
                exhausted,
            ]
        )
        result = dict(
            schema="pcap-evidence.search-result.v1",
            snapshot=pin,
            manifest=manifest,
            query=query,
            mode=mode,
            relation=relation,
            narrowed_by_port_rule="port" in selector,
            sessions=details,
            exhausted=exhausted,
            missing_members=gaps,
            **predicate.summary(details, exhausted=bool(exhausted), gaps=bool(gaps)),
            **_page(hits, limit, pin, page_manifest, query, request.get("cursor"), _ORDERS[order]),
        )
        from . import quality

        with_quality = request.get(
            "include_quality", "quality" in snapshot["projections"]["derived"]
        )
        _need(type(with_quality) is bool, "include_quality")
        if with_quality:
            result["schema"] = "pcap-evidence.search-result.v2"
            result["quality"] = quality.context(
                workspace, snapshot, inputs, result["rows"], selector
            )
        if len(canonical(result)) > MAX_DOC:
            raise Problem("view_limit", "search-result", "reduce_input")
        workspace.native.check_space()
        check_cancel(workspace.native.flag)
    return result
