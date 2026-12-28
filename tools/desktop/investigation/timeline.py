"""Bounded process observations from a snapshot's verified session jobs and quality views."""

from pathlib import Path

from . import job_key, part_streams, snapshots, timeline_observations, timeline_series, views
from .common import MAX_DOC, Problem, canonical, checked, digest
from .repository import file_hash

SCHEMA = "pcap-evidence.process-timeline.v1"
DEFAULTS = dict(rows=4096, series=512, bins=4096)
KINDS = (
    "value_reported",
    "write_requested",
    "write_acknowledged",
    "write_response_observed",
    "write_rejected",
    "write_unconfirmed",
    "raw_value",
    "undecoded",
    "change_observed",
    # The reply may belong to another request, so all that rests on it is only possible.
    "value_candidate",
    "write_reply_candidate",
    "change_candidate",
)
_DERIVED = ("change_observed", "change_candidate")


def identity():
    files = (
        __file__,
        part_streams.__file__,
        timeline_observations.__file__,
        timeline_series.__file__,
    )
    return dict(
        schema_version=1, builder_sha256=digest({Path(p).name: file_hash(Path(p)) for p in files})
    )


def _require(ok, field):
    if not ok:
        raise Problem("invalid_request", field, "check_request")


def _limit(field, n):
    raise Problem("timeline_limit", field, "reduce_input", field=field, limit=n)


def _validate(selector, filters, width, limits, inputs):
    _require(type(width) is int and 0 < width < 1 << 63, "bin_ns")
    _require(isinstance(limits, dict) and not limits.keys() - DEFAULTS.keys(), "limits")
    for name, n in limits.items():
        _require(type(n) is int and 0 <= n <= 16384, name)
    _require(
        isinstance(selector, dict)
        and not selector.keys()
        - {"input", "scope", "server", "unit_id", "space", "address", "time_ns"},
        "selector",
    )
    if "input" in selector:
        _require(checked(selector["input"]) in inputs, "input")
    if "server" in selector:
        endpoint = selector["server"]
        _require(
            isinstance(endpoint, dict)
            and endpoint.keys() == {"address", "port"}
            and isinstance(endpoint["address"], str)
            and type(endpoint["port"]) is int
            and 0 <= endpoint["port"] <= 65535,
            "server",
        )
    if "space" in selector:
        _require(selector["space"] in ("input_register", "holding_register", "coil"), "space")
    for key, maximum in (("address", 65535), ("unit_id", 255)):
        if key in selector:
            _require(type(selector[key]) is int and 0 <= selector[key] <= maximum, key)
    _require(isinstance(filters, dict) and not filters.keys() - {"kinds", "functions"}, "filters")
    for key, allowed in (("kinds", KINDS), ("functions", (3, 4, 6, 16, 23))):
        if key in filters:
            values = filters[key]
            _require(
                isinstance(values, list)
                and 0 < len(values) <= len(allowed)
                and all(type(v) is type(allowed[0]) and v in allowed for v in values),
                key,
            )
    return views.Filters(selector).window


def _sort(row):
    time = row["time"]["unix_ns"]
    return (
        time is None,
        int(time or 0),
        KINDS.index(row["kind"]),
        row["session"],
        row["flow"],
        row["transaction"] or 0,
        row["address"] or 0,
        digest(_wire(row)),
        row["id"],
    )


def _match(row, selector, window, filters):
    for key, value in selector.items():
        if key == "time_ns":
            time = row["time"]["unix_ns"]
            if time is None or not window[0] <= int(time) < window[1]:
                return False
        elif (row["device"] if key in ("server", "unit_id") else row)[key] != value:
            return False
    return ("functions" not in filters or row["source_function"] in filters["functions"]) and (
        "kinds" not in filters or row["kind"] in filters["kinds"]
    )


def _wire(row):
    # No map, job, bundle or snapshot-derived digest may leak into this comparison.
    return {
        key: row[key]
        for key in (
            "device",
            "flow",
            "transaction",
            "reason",
            "space",
            "address",
            "transaction_id",
            "source_function",
            "session",
            "kind",
            "raw_words",
            "time",
            "association",
            "framing",
            "pairing_status",
            "pairing_reason",
        )
    }


def build(
    snapshot,
    inputs,
    results,
    quality,
    *,
    selector=None,
    filters=None,
    bin_ns=1_000_000_000,
    limits=None,
    candidates=False,
    omitted=(),
    projection=None,
):
    """Results are (input id, Replay.opened(job)[1]) pairs, one for each selected session or
    part of a long one. The parts of a session come in their order. `omitted` names long
    sessions that were left out. `candidates` also compares values whose reply is not verified.
    `projection` is what a saved report says of the program that made it, to compare it with."""
    _require(type(candidates) is bool, "candidates")
    pin = digest(snapshot)
    selector = {} if selector is None else selector
    filters = {} if filters is None else filters
    limits = {} if limits is None else limits
    window = _validate(selector, filters, bin_ns, limits, inputs)
    spec = projection or identity()
    if snapshot["projections"]["derived"].get("timeline", spec) != spec:
        raise Problem("projection_mismatch", "timeline", "refresh")
    request = dict(selector=selector, filters=filters, bin_ns=bin_ns, candidates=candidates)
    maximum = DEFAULTS | limits
    left = maximum.copy()

    def budget(field):
        if left[field] <= 0:
            _limit(field, maximum[field])
        left[field] -= 1

    stamps = {name: {} for name in inputs}
    bindings = []
    for name, data in sorted(inputs.items()):
        if data["entry"] not in snapshot["inputs"] or data["entry"] != quality[name]["entry"]:
            raise Problem("snapshot_mismatch", "quality", "reopen_under_snapshot")
        view = quality[name]
        binding = dict(input=name, entry=data["entry"], view_sha256=digest(view))
        if "limit" in view:
            # It covers only the connections of this timeline.
            binding["limit"] = view["limit"]
        bindings.append(binding)
    jobs = set()
    observed = []
    # The writes to which a reply is known. A later part of the connection can have it.
    replied = set()
    models = {}
    markers = []
    read_requests = {}
    # For each session where the last part began, and the unknown regions that parts showed.
    parts = {}
    remaining = MAX_DOC
    for name, result in results:
        snapshots.require_snapshot(pin, result["snapshot"], "timeline")
        _require(name in inputs and result["key"] not in jobs, "job")
        expected = job_key.envelope(
            snapshot,
            inputs[name],
            result["inputs"]["session"],
            part=result["inputs"].get("part"),
            members=job_key.members(result["inputs"]),
        )
        if result["key"] != expected["key"] or result["inputs"] != expected["inputs"]:
            raise Problem("snapshot_mismatch", "timeline", "select_default_job")
        jobs.add(result["key"])
        first = int(result["inputs"].get("part", {"first": "1"})["first"])
        begun, regions = parts.get(result["inputs"]["session"], (0, None))
        _require(begun < first, "job")
        regions = regions or part_streams.Regions()
        parts[result["inputs"]["session"]] = first, regions
        for row, model, requested_at in timeline_observations.observations(
            name, inputs[name], result, stamps[name], regions
        ):
            row["id"] = digest([pin, row["id"]])
            if model:
                model["row_id"] = row["id"]
            if row["kind"] == "undecoded":
                markers.append(row)
            if row["kind"].startswith("write_") and row["time"]["basis"].startswith("response"):
                replied.add(row["transaction_row_id"])
            remaining -= len(canonical(row)) + len(canonical(model))
            if remaining < 0:
                _limit("document_bytes", MAX_DOC)
            if _match(row, selector, window, {}):
                observed.append(row)
                if row["kind"] in ("value_reported", "value_candidate"):
                    read_requests[row["id"]] = requested_at
                if model is not None:
                    models[row["id"]] = model
    bands = []
    for name in sorted(inputs):
        if selector.get("input", name) != name:
            continue
        for band in timeline_series.bands(name, quality[name], stamps[name], markers):
            if "scope" in selector and band["scope"] not in (None, selector["scope"]):
                continue
            remaining -= len(canonical(band))
            if remaining < 0:
                _limit("document_bytes", MAX_DOC)
            bands.append(band)
    bands.sort(key=lambda b: b["id"])
    observed = [
        row
        for row in observed
        if row["kind"] != "write_unconfirmed" or row["transaction_row_id"] not in replied
    ]
    observed.sort(key=_sort)
    history = []
    changes = []
    for item in timeline_series.derive(observed, models, bands, read_requests, candidates):
        remaining -= len(canonical(item))
        if remaining < 0:
            _limit("document_bytes", MAX_DOC)
        (changes if "kind" in item else history).append(item)
    rows = []
    for row in sorted(observed + changes, key=_sort):
        if _match(row, selector, window, filters):
            budget("rows")
            rows.append(row)
    ids = {r["id"] for r in rows}
    for band in bands:
        if band["row_id"] not in ids:
            band["row_id"] = None
    history = [
        dict(h, events=[e for e in h["events"] if e["row"] in ids])
        for h in history
        if h["write"] in ids
    ]
    request_key = dict(
        schema=SCHEMA,
        snapshot=pin,
        inputs=bindings,
        projection=spec,
        request=request,
        jobs=sorted(jobs),
        omitted=sorted(omitted, key=canonical),
    )
    report = dict(
        **request_key,
        key=digest(request_key),
        rows=rows,
        history=history,
        bands=bands,
        wire=[_wire(r) for r in rows if r["kind"] not in _DERIVED],
        interpretations=[models[r["id"]] for r in rows if r["id"] in models],
        series=timeline_series.series(rows, models, bin_ns, budget),
        unknown_time=[r["id"] for r in rows if r["time"]["unix_ns"] is None],
    )
    if len(canonical(report)) > MAX_DOC:
        _limit("document_bytes", MAX_DOC)
    return report
