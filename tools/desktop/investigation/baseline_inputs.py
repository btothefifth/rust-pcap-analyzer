"""What the captures of one point show about its Modbus servers, and what they may hide."""

import math
from collections import Counter, defaultdict
from typing import NamedTuple

from . import quality_frames, semantic_search, service_ports, unassigned
from .common import MAX_SOURCE, canonical, confined
from .quality_headers import Pass

SAMPLE = 8


class Loss(NamedTuple):
    """Something in this time may be missing. None stands for an unknown time or any traffic."""

    reason: str
    start: int | None
    end: int | None
    scope: str | None = None
    ends: tuple = ()
    readings: bool = False  # Only the values of responses are affected.


class Read(NamedTuple):
    """A connection, or a part of a long one, that can have messages which count, and the times it
    is from."""

    key: str
    # None if it was not decoded, or if nobody knows who sent its messages.
    job: dict | None
    scope: str
    ends: tuple
    start: int | None
    end: int | None


class Point:
    """Requests and readings seen at one capture point, from every file that belongs to it."""

    def __init__(self):
        self.captures, self.missing, self.not_evaluated = [], [], []
        self.requests, self.readings = [], []
        self.read = []
        self.skipped = []  # A reason and a time for each request nobody captured.
        self.losses = set()
        # The times of the packets outside of all connections, by where they are from. The end of
        # a server is a port of Modbus, or was one in any of the files.
        self.outside = defaultdict(set)
        self.ports, self.ends = set(), set()

    def damaged(self, rows):
        """These inputs can have had anything at any time."""
        for row in rows:
            self.losses.add(Loss("input_damaged", None, None))
            name = row["files"][0]["file"]
            self.missing.append(dict(input=row["input"], file=name, reason="input_damaged"))

    def lost(self):
        """Those of :attr:`outside` that can have a message of Modbus."""
        for packet, times in self.outside.items():
            ports = {port for _, port in packet.ends}
            if None in ports or ports & self.ports or not self.ends.isdisjoint(packet.ends):
                yield packet, times


def scope_key(scope):
    """A section number is a position in one file. It names no place on the network."""
    return {k: v for k, v in scope.items() if k != "section"}


def _nanoseconds(row, name):
    return None if row[name] is None else int(row[name])


def _ends(row, names=("initiator", "responder")):
    return tuple((row[k]["address"], row[k]["port"]) for k in names)


def _known_role(row):
    """Replays name the client and the server of a conversation by the port alone."""
    return any(port in service_ports.of(row)["modbus"] for _, port in _ends(row))


def _unknown_role(row):
    """It reads as Modbus, but on another port."""
    return not _known_role(row) and "modbus" in row["application_probe"]["candidates"]


# Why a connection that was replayed can still have messages that nobody counted.
_UNDECODED = ("message_role_unknown", "protocol_ambiguous", "ambiguous_excluded")


def _place(row):
    """The scope and both ends of a row, for whoever looks for those of one server."""
    names = ("client", "server") if "client" in row else ("initiator", "responder")
    return canonical(scope_key(row["scope"])).decode(), _ends(row, names)


def _lose(point, reason, start, end, row, **options):
    point.losses.add(Loss(reason, start, end, *_place(row), **options))


def _times(row, part=None):
    """When the packets of a connection or of a part of it are from, if that is known of all."""
    if part:
        return (None, None) if part.untimed else (part.first_ns, part.last_ns)
    if int(row["packets_without_timestamp"]):
        return None, None
    return tuple(_nanoseconds(row, f"{k}_timestamp_ns") for k in ("first", "last"))


def _captures(data, name, sessions, point, check):
    """One entry per file, or per run of rotated files without a missing one."""
    interfaces = sorted({row["scope"]["interface"] for row in sessions.values()})
    scan = Pass(MAX_SOURCE)
    point.ports.update(service_ports.of(data)["modbus"])
    # Nobody knows which side is the server of these. Its port is no usual one.
    others = (row for row in sessions.values() if _unknown_role(row))
    point.ends.update(end for row in others for end in _ends(row))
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
        outside = {
            int(row["frame"]): row
            for row in quality_frames._lines(files["unassigned-frames.ndjson"], "unassigned-frame")
        }
        packets = unassigned.packets(data, obj["member"], outside, check)
        if packets is None:
            point.losses.add(Loss(unassigned.REASON, None, None))
            packets = {}
        path = confined(data["directory"], f"sources/{obj['member']}.pcap")
        first = last = None
        for frame, _, time, cut, _ in scan.frames(
            path, files["range-index.bin"], source, obj["object"]
        ):
            if time is not None:
                first = time if first is None else min(first, time)
                last = time if last is None else max(last, time)
            if frame in outside:
                at = None if time is None else math.floor(time)
                if cut:
                    # Its bytes ended before a connection could be named: it may be anyone's.
                    point.losses.add(Loss("cut_frame", at, at))
                elif frame in packets:
                    possible = [sessions[name] for name in outside[frame]["candidate_sessions"]]
                    likely = [s for s in possible if _known_role(s) or _unknown_role(s)]
                    for session in likely:
                        _lose(point, unassigned.REASON, at, at, session)
                    if not likely:
                        point.outside[packets[frame]].add(at)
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
        counts.update(row["reason"] for row in outside.values())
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
        if _known_role(row):
            # A connection without payload carries no request.
            if any(map(int, row["payload_bytes"].values())):
                readable[key] = row
        elif _unknown_role(row):
            unknown_role[key] = row
    return readable, unknown_role


def _evidence(row, link, written=(), value=None):
    return dict(
        link=link,
        id=row["id"],
        analysis_key=row["analysis_key"],
        flow=row["flow"],
        transaction=row["transaction"],
        association=row["association"],
        framing=row["framing"],
        pairing_status=row["pairing_status"],
        pairing_reason=row["pairing_reason"],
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
        reply=row["reply"],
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


def _requests(projection, link, point):
    written = defaultdict(list)
    for row in projection["rows"]:
        if row["operation"] == "write":
            written[_message(row)].append(row["value"])
    for row in projection["exchanges"]:
        if row["role"] == "request":
            evidence = _evidence(row, link, written[_message(row)])
            point.requests.append(
                _observation(
                    row,
                    "request_time_ns",
                    evidence,
                    write=row["write"] is not None,
                    verified=row["framing"] == "verified",
                )
            )
        # Another part of the connection counts the request that it knows of.
        elif row["pairing_reason"] == "request_not_observed" and row["outcome"] in (
            "no_request",
            "unresolved",
        ):
            at = _nanoseconds(row, "response_time_ns")
            _lose(point, "request_not_observed", at, at, row)
            point.skipped.append(("request_not_observed", at))


def _readings(projection, link, session, point):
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
                _evidence(row, link, value=value),
                space=row["space"],
                address=row["address"],
                model=model,
                value=value,
                reason=reason,
                verified=row["association"] == "verified",
            )
        )


def _unreadable(projection, session, point):
    """Bytes of a Modbus connection that no message accounts for."""
    for gap in projection["gaps"]:
        start, end = (_nanoseconds(gap, k) for k in ("start_ns", "end_ns"))
        _lose(point, gap["reason"], start, end, session)


class _Skipped:
    """Connections or parts of them that were not evaluated. Neighbors with one reason join."""

    def __init__(self, point):
        self.point = point
        self.rows = {}

    def add(self, name, row, reason, part=None):
        first, last = (_nanoseconds(row, f"{k}_timestamp_ns") for k in ("first", "last"))
        untimed = bool(int(row["packets_without_timestamp"]))
        if part:
            first, last, untimed = part.first_ns, part.last_ns, part.untimed
        key = name, row["identity"], reason
        spans = self.rows.setdefault(key, (row, []))[1]
        number = int(part.first) if part else 1
        if part and spans and spans[-1]["next"] == number:
            span = spans[-1]
            times = [t for t in (span["first"], span["last"], first, last) if t is not None]
            span["first"], span["last"] = min(times, default=None), max(times, default=None)
            span["untimed"] |= untimed
        else:
            span = dict(first=first, last=last, untimed=untimed)
            spans.append(span)
        span["next"] = int(part.last) + 1 if part else None

    def publish(self):
        for (name, session, reason), (row, spans) in self.rows.items():
            for span in spans:
                known = (None, None) if span["untimed"] else (span["first"], span["last"])
                _lose(self.point, reason, *known, row)
                self.point.not_evaluated.append(
                    dict(
                        input=name,
                        session=session,
                        initiator=row["initiator"],
                        responder=row["responder"],
                        first_ns=None if span["first"] is None else str(span["first"]),
                        last_ns=None if span["last"] is None else str(span["last"]),
                        reason=reason,
                    )
                )


def collect(workspace, pin, snapshot, inputs, window, budget):
    """Decode every Modbus connection of the window once and keep what the rules compare."""
    point = Point()
    skipped = _Skipped(point)
    chosen = {}
    for name, data in sorted(inputs.items()):
        budget.check()
        sessions = semantic_search.sessions(data)
        _captures(data, name, sessions, point, budget.check)
        readable, unknown_role = _selected(sessions, window)
        for key, row in unknown_role.items():
            skipped.add(name, row, "message_role_unknown")
            point.read.append(Read(f"{name} {key}", None, *_place(row), *_times(row)))
        chosen.update({(name, key): row for key, row in readable.items()})

    def observe(unit, status, reason, projection):
        budget.check()
        row = chosen.get((unit.input, unit.job["inputs"]["session"]))
        if row is None:
            return
        if projection is None:
            reasons = [reason or "replay_budget"]
        else:
            reasons = [reason for reason in _UNDECODED if reason in projection["undecoded"]]
        for reason in reasons:
            skipped.add(unit.input, row, reason, unit.part)
        job = None if reasons else unit.job
        point.read.append(Read(unit.job["key"], job, *_place(row), *_times(row, unit.part)))
        if projection is None:
            return
        link = dict(snapshot=pin, input=unit.input, session=row["identity"])
        if unit.part:
            link["part"] = unit.part.inputs()
        _requests(projection, link, point)
        _readings(projection, link, row, point)
        _unreadable(projection, row, point)

    if chosen:
        # A later run finds what this one decoded, and continues.
        maximum = semantic_search.MAXIMUM
        limits = dict(
            maximum,
            time_ms=min(maximum["time_ms"], budget.remaining_ms() // 2),
        )
        semantic_search.search(
            workspace,
            dict(
                snapshot=pin,
                mode="complete",
                relation="exchanges",
                selector=dict(
                    sessions=sorted({key for _, key in chosen}), time_ns=list(map(str, window))
                ),
                limits=limits,
                page_size=1,
                include_quality=False,
                include_sessions=False,
            ),
            observe=observe,
        )
    skipped.publish()
    return point
