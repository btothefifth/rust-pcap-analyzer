"""What the captures of one point show about its Modbus servers, and what they may hide."""

import math
from collections import Counter, defaultdict
from typing import NamedTuple

from . import job_key, quality_frames, semantic_search, transaction_rows
from .common import MAX_BYTES, canonical, confined
from .quality_headers import Pass

# Replays name the client and the server of a conversation by this port alone.
PORT = 502
SAMPLE = 8


class Loss(NamedTuple):
    """Something in this time may be missing. None stands for an unknown time or any traffic."""

    reason: str
    start: int | None
    end: int | None
    scope: str | None = None
    ends: tuple = ()
    readings: bool = False  # Only the values of responses are affected.


class Point:
    """Requests and readings seen at one capture point, from every file that belongs to it."""

    def __init__(self):
        self.captures, self.missing, self.not_evaluated = [], [], []
        self.requests, self.readings = [], []
        self.skipped = []  # A reason and a time for each request nobody captured.
        self.losses = set()


def scope_key(scope):
    """A section number is a position in one file. It names no place on the network."""
    return {k: v for k, v in scope.items() if k != "section"}


def _nanoseconds(row, name):
    return None if row[name] is None else int(row[name])


def _ends(row, names=("initiator", "responder")):
    return tuple((row[k]["address"], row[k]["port"]) for k in names)


def _lose(point, reason, start, end, row, **options):
    scope = canonical(scope_key(row["scope"])).decode()
    names = ("client", "server") if "client" in row else ("initiator", "responder")
    point.losses.add(Loss(reason, start, end, scope, _ends(row, names), **options))


def _captures(data, name, sessions, point):
    """One entry per file, or per run of rotated files without a missing one."""
    interfaces = sorted({row["scope"]["interface"] for row in sessions.values()})
    scan = Pass(MAX_BYTES)
    current = None
    for obj in data["objects"]:
        key = obj["object"]["key"]
        if obj["member"]:
            # Rotated files often share one name.
            key += " " + obj["object"]["version"]
        if obj["status"] == "gap":
            current = None
            point.missing.append(dict(input=name, file=key, reason="chain_gap"))
            continue
        _, receipt, files = quality_frames._artifacts(data, obj)
        source = {k: v if k == "sha256" else int(v) for k, v in receipt["source"].items()}
        unassigned = {
            int(row["frame"]): row
            for row in quality_frames._lines(files["unassigned-frames.ndjson"], "unassigned-frame")
        }
        path = confined(data["directory"], f"sources/{obj['member']}.pcap")
        first = last = None
        for frame, _, time, cut, _ in scan.frames(
            path, files["range-index.bin"], source, obj["object"]
        ):
            if time is not None:
                first = time if first is None else min(first, time)
                last = time if last is None else max(last, time)
            if frame in unassigned:
                at = None if time is None else math.floor(time)
                if cut:
                    # Its bytes ended before a connection could be named: it may be anyone's.
                    point.losses.add(Loss("cut_frame", at, at))
                for session in unassigned[frame]["candidate_sessions"]:
                    if PORT in (port for _, port in _ends(sessions[session])):
                        _lose(point, "unassigned_frame", at, at, sessions[session])
        if first is None:
            point.missing.append(dict(input=name, file=key, reason="no_packet_time"))
            continue
        first, last = math.ceil(first), math.floor(last)
        if current is None:
            current = dict(
                input=name,
                files=[],
                interfaces=interfaces,
                first=first,
                last=last,
                unassigned={},
            )
            point.captures.append(current)
        current["files"].append(key)
        counts = Counter(current["unassigned"])
        counts.update(row["reason"] for row in unassigned.values())
        current["unassigned"] = dict(counts)
        current.update(first=min(current["first"], first), last=max(current["last"], last))
    drops = data.get("live", {}).get("statistics", {})
    if any(int(drops.get(k) or 0) for k in ("isb_ifdrop", "isb_osdrop")):
        point.losses.add(Loss("capture_drops", None, None))


def _selected(sessions, window):
    """TCP conversations in the window: those a replay can read, and those it cannot."""
    start, end = window
    readable, unknown_role = {}, {}
    for key, row in sessions.items():
        first, last = (_nanoseconds(row, f"{k}_timestamp_ns") for k in ("first", "last"))
        timed = first is not None and not int(row["packets_without_timestamp"])
        if row["transport"] != "tcp" or timed and (first >= end or last < start):
            continue
        if PORT in (port for _, port in _ends(row)):
            # A connection without payload carries no request.
            if any(map(int, row["payload_bytes"].values())):
                readable[key] = row
        elif "modbus" in row["application_probe"]["candidates"]:
            unknown_role[key] = row
    return readable, unknown_role


def _evidence(row, pin, name, written=(), value=None):
    return dict(
        link=dict(snapshot=pin, input=name, session=row["session"]),
        id=row["id"],
        analysis_key=row["analysis_key"],
        flow=row["flow"],
        transaction=row["transaction"],
        pairing_status=row["pairing_status"],
        references=sorted(
            {
                row[k]
                for k in (
                    "value_reference",
                    "function_reference",
                    "request_reference",
                    "response_reference",
                    "unit_reference",
                )
                if row.get(k)
            }
        ),
        time_ns=row["response_time_ns" if value is not None else "request_time_ns"],
        client=row["client"],
        server=row["server"],
        unit_id=row["unit_id"],
        function=row["source_function"],
        outcome=row["outcome"],
        exception_code=row["exception_code"],
        read=row.get("read"),
        write=row.get("write"),
        written=list(written[:SAMPLE]),
        value=value,
    )


def _observation(row, stamp, evidence, **extra):
    return dict(
        at=_nanoseconds(row, stamp),
        scope=scope_key(row["scope"]),
        server=row["server"],
        unit_id=row["unit_id"],
        client=evidence["client"]["address"],
        function=row["source_function"],
        evidence=evidence,
        **extra,
    )


def _message(row):
    return row["flow"], row["transaction"], canonical(row["message"])


def _requests(projection, pin, name, point):
    written = defaultdict(list)
    for row in projection["rows"]:
        if row["operation"] == "write":
            written[_message(row)].append(row["value"])
    for row in projection["exchanges"]:
        if row["role"] == "request":
            evidence = _evidence(row, pin, name, written[_message(row)])
            point.requests.append(
                _observation(row, "request_time_ns", evidence, write=row["write"] is not None)
            )
        elif row["outcome"] == "no_request":
            at = _nanoseconds(row, "response_time_ns")
            _lose(point, "request_not_observed", at, at, row)
            point.skipped.append(("request_not_observed", at))


def _readings(projection, pin, name, session, point):
    """Reported values under a register map. An unusable reading keeps its reason."""
    maps = {m["row_id"]: m for m in projection["maps"]}
    later_words = {ref for m in maps.values() for ref in m["field_references"][1:]}
    for row in projection["rows"]:
        if row["operation"] != "read" or row["value_reference"] in later_words:
            continue
        # A register row names its server. The other end of the connection asked.
        ends = [session["initiator"], session["responder"]]
        row = dict(row, client=ends[ends[0] == row["server"]])
        mapped = maps.get(row["id"])
        model = value = reason = None
        if row["pairing_status"] != "paired":
            reason = "response_not_paired"
            at = _nanoseconds(row, "response_time_ns")
            _lose(point, reason, at, at, row, readings=True)
        elif mapped is None:
            reason = "register_not_mapped"
        elif mapped["value"] is None:
            reason = mapped["reason"]
        else:
            value = mapped["value"]
            model = {k: mapped[k] for k in ("map_id", "map_sha256", "version", "name", "unit")}
        point.readings.append(
            _observation(
                row,
                "response_time_ns",
                _evidence(row, pin, name, value=value),
                space=row["space"],
                address=row["address"],
                model=model,
                value=value,
                reason=reason,
            )
        )


def _unreadable(result, session, point):
    """Bytes of a Modbus connection that no message accounts for."""
    clocks = {
        (p["id"]["member"], p["id"]["frame"]): p["metadata"]["timestamp"]["unix_ns"]
        for p in result["replay"]["analysis"]["packets"]
    }
    for bundle in result["bundles"]:
        refs = {r["sha256"]: r for r in bundle["references"]}
        for region in bundle["undecoded"]:
            times = [
                clocks[refs[ref]["member"], refs[ref]["frame"]]
                for ref in refs[region["reference"]]["inputs"]
                if "frame" in refs[ref]
            ]
            offsets = {bundle["observations"][i]["offset"] for i in region["ranges"]}
            if region["reason"] == "missing_capture_bytes" and "0" in offsets:
                # No packet bounds this gap on the left. It can start with the connection.
                times.append(session["first_timestamp_ns"])
            known = [int(t) for t in times if t is not None]
            start = end = None
            if times and len(known) == len(times):
                start, end = min(known), max(known)
            _lose(point, region["reason"], start, end, session)


def _skip(point, name, key, row, reason):
    first, last = (_nanoseconds(row, f"{k}_timestamp_ns") for k in ("first", "last"))
    if int(row["packets_without_timestamp"]):
        first = last = None
    _lose(point, reason, first, last, row)
    point.not_evaluated.append(
        dict(
            input=name,
            session=key,
            initiator=row["initiator"],
            responder=row["responder"],
            first_ns=row["first_timestamp_ns"],
            last_ns=row["last_timestamp_ns"],
            reason=reason,
        )
    )


def collect(workspace, pin, snapshot, inputs, window, budget):
    """Replay every Modbus connection of the window once and keep what the rules compare."""
    point = Point()
    jobs = {}
    for name, data in sorted(inputs.items()):
        budget.check()
        sessions = semantic_search.sessions(data)
        _captures(data, name, sessions, point)
        readable, unknown_role = _selected(sessions, window)
        for key, row in unknown_role.items():
            _skip(point, name, key, row, "message_role_unknown")
        for key, row in readable.items():
            job = job_key.envelope(snapshot, data, key)
            jobs[job["key"]] = job, data, name, row
    if not jobs:
        return point
    # Half of the time is left for reading the results. A later run finds them ready.
    maximum = semantic_search.MAXIMUM
    limits = dict(
        maximum,
        replay_bytes=semantic_search.DEFAULTS["replay_bytes"],
        time_ms=min(maximum["time_ms"], budget.remaining_ms() // 2),
    )
    found = semantic_search.search(
        workspace,
        dict(
            snapshot=pin,
            mode="complete",
            relation="exchanges",
            selector=dict(sessions=sorted(row["identity"] for _, _, _, row in jobs.values())),
            limits=limits,
            page_size=1,
            include_quality=False,
        ),
    )
    for record in found["sessions"]:
        budget.check()
        if record["analysis_key"] not in jobs:
            continue
        job, data, name, row = jobs[record["analysis_key"]]
        if record["status"] != "projected":
            _skip(point, name, row["identity"], row, record["reason"] or "replay_budget")
            continue
        _, result = workspace.replays.read_verified(job)
        projection = transaction_rows.build(result, data)
        _requests(projection, pin, name, point)
        _readings(projection, pin, name, row, point)
        _unreadable(result, row, point)
        for reason in ("message_role_unknown", "protocol_ambiguous"):
            if reason in projection["undecoded"]:
                _skip(point, name, row["identity"], row, reason)
    return point
