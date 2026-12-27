"""Portable predicates and stable pages over one row per input and session."""

from __future__ import annotations

import ipaddress
from dataclasses import dataclass

from . import health, predicate
from .common import Problem, checked, digest, need
from .views import MAX_ROWS, PAGE_SIZE, Filters

FIELDS = (
    "input",
    "session",
    "scope_id",
    "transport",
    "initiator_ip",
    "initiator_port",
    "responder_ip",
    "responder_port",
    "frame_count",
    "payload_bytes",
    "first_ns",
    "last_ns",
    "tcp_closed",
)
NULLABLE = {"first_ns", "last_ns", "tcp_closed"}
NUMBERS = {
    "initiator_port": (0, 65535),
    "responder_port": (0, 65535),
    "frame_count": (0, 2**64 - 1),
    "payload_bytes": (0, 2**64 - 1),
    "first_ns": (-(2**127), 2**127 - 1),
    "last_ns": (-(2**127), 2**127 - 1),
}


def encode(field, value):
    """Ordered ASCII keys keep exact i128 times and u64 counts across engines."""
    need(field in FIELDS, "field")
    if field in NUMBERS:
        low, high = NUMBERS[field]
        if field.endswith("_port"):
            need(type(value) is int, field)
            n = value
        else:
            need(isinstance(value, str) and 1 <= len(value) <= 40, field)
            n = int(value)
            need(str(n) == value, field)
        need(low <= n <= high, field)
        return str(n - low).zfill(len(str(high - low)))
    if field.endswith("_ip"):
        need(isinstance(value, str) and "%" not in value, field)
        return str(ipaddress.ip_address(value))
    if field == "tcp_closed":
        need(type(value) is bool, field)
        return "1" if value else "0"
    if field == "transport":
        need(value in ("tcp", "udp", "icmp", "icmpv6", "sctp"), field)
        return value
    return checked(value)


def decode(field, key):
    if key is None:
        return None
    if field in NUMBERS:
        n = int(key) + NUMBERS[field][0]
        return n if field.endswith("_port") else str(n)
    if field == "tcp_closed":
        return key == "1"
    return key


def project(input_id, row, encode_key=encode):
    def total(name):
        return str(sum(int(row[name][side]) for side in ("initiator", "responder")))

    fields = dict(
        input=input_id,
        session=row["identity"],
        scope_id=digest(row["scope"]),
        transport=row["transport"],
        frame_count=total("packets"),
        payload_bytes=total("payload_bytes"),
        first_ns=row["first_timestamp_ns"],
        last_ns=row["last_timestamp_ns"],
        tcp_closed=row["tcp"] and row["tcp"]["closed"],
    )
    for side in ("initiator", "responder"):
        fields[side + "_ip"] = row[side]["address"]
        fields[side + "_port"] = row[side]["port"]
    return tuple(
        None if field in NULLABLE and fields[field] is None else encode_key(field, fields[field])
        for field in FIELDS
    )


TCP_SIGNS = ("syn_observed", "fin_observed", "reset_observed", "closed", "midstream")
APPLICATIONS = ("modbus", "dnp3", "iec104")


def described(point, row):
    """What a session record says about a session beyond the fields of a search."""
    tcp = row["tcp"] or {}
    return dict(
        capture_point=point,
        scope=row["scope"],
        application_candidates=row["application_probe"]["candidates"],
        tcp_signs=[k for k in TCP_SIGNS if _seen(tcp.get(k))],
    )


def _seen(sign):
    # Some signs are counted for each direction.
    return any(sign.values()) if isinstance(sign, dict) else bool(sign)


class Within:
    """Conditions on the session records themselves. The rest is not even read into the index."""

    CHECKS = dict(
        # An input that was imported without a name has its stored object instead.
        capture_point=lambda v: (
            isinstance(v, str) and 1 <= len(v) <= 1024 or isinstance(v, dict) and 1 <= len(v) <= 3
        ),
        networks=lambda v: isinstance(v, list) and 1 <= len(v) <= 16,
        interface=lambda v: type(v) is int and 0 <= v < 2**32,
        vlan=lambda v: v is None or type(v) is int and 0 <= v < 2**12,
        tunnel=lambda v: type(v) is bool,
        application=lambda v: v in APPLICATIONS,
        tcp=lambda v: (
            isinstance(v, dict)
            and v
            and not v.keys() - set(TCP_SIGNS)
            and all(type(x) is bool for x in v.values())
        ),
    )

    def __init__(self, request):
        need(isinstance(request, dict) and request, "within")
        need(not request.keys() - set(self.CHECKS), "within")
        for name, value in request.items():
            need(self.CHECKS[name](value), name)
        self.wanted = request
        self.key = digest(request)
        self.networks = []
        for text in request.get("networks", ()):
            need(isinstance(text, str) and len(text) <= 64 and "%" not in text, "networks")
            try:
                self.networks.append(ipaddress.ip_network(text, strict=False))
            except ValueError as exc:
                raise Problem("invalid_request", "networks", "check_request") from exc

    def __eq__(self, other):
        return isinstance(other, Within) and self.key == other.key

    __hash__ = None

    def inputs(self, inputs):
        point = self.wanted.get("capture_point")
        if point is None:
            return inputs
        chosen = {k: d for k, d in inputs.items() if d["entry"]["capture_point"] == point}
        damaged = health.missed(inputs, self.wanted)
        need(chosen or damaged, "capture_point")
        return health.Inputs(chosen, {row["input"]: row for row in damaged})

    def matches(self, row):
        wanted, scope = self.wanted, row["scope"]
        if "interface" in wanted and scope["interface"] != wanted["interface"]:
            return False
        if "vlan" in wanted:
            tag, tags = wanted["vlan"], scope["vlans"]
            if tags if tag is None else tag not in tags:
                return False
        if "tunnel" in wanted and bool(scope["tunnel_path"]) != wanted["tunnel"]:
            return False
        if "application" in wanted:
            if wanted["application"] not in row["application_probe"]["candidates"]:
                return False
        if "tcp" in wanted:
            # Only TCP has these signs, so nothing else has or lacks one.
            tcp = row["tcp"]
            if tcp is None or any(_seen(tcp[k]) != v for k, v in wanted["tcp"].items()):
                return False
        if self.networks:
            ends = [ipaddress.ip_address(row[k]["address"]) for k in ("initiator", "responder")]
            return any(end in network for end in ends for network in self.networks)
        return True


@dataclass(frozen=True)
class Atom:
    field: str
    op: str
    value: str | None

    @classmethod
    def parse(cls, field, op, value):
        if value is None:
            need(field in NULLABLE and op in ("eq", "ne"), field)
            return cls(field, op, None)
        need(op in ("eq", "ne") or field in NUMBERS, "comparison")
        return cls(field, op, encode(field, value))


@dataclass(frozen=True)
class Junction:
    op: str
    terms: tuple

    @classmethod
    def combine(cls, terms, *, either):
        if len(terms) == 1:
            return terms[0]
        return cls("or" if either else "and", tuple(terms))


@dataclass(frozen=True)
class Plan:
    snapshot: str
    expression: Atom | Junction
    group: str | None
    order: tuple[tuple[str, bool], ...]
    limit: int
    offset: int
    binding: str
    window: tuple[int, int] | None = None
    within: Within | None = None

    @classmethod
    def parse(cls, request):
        need(
            not request.keys()
            - {"snapshot", "time_ns", "within", "where", "group_by", "sort", "limit", "cursor"},
            "search-sessions",
        )
        snapshot = checked(request["snapshot"])
        window = Filters({k: request[k] for k in ("time_ns",) if k in request}).window
        within = Within(request["within"]) if "within" in request else None
        expr = predicate.compile_expression(
            request.get("where", {}), Atom.parse, Junction.combine, lambda x: Junction("not", (x,))
        )
        group = request.get("group_by")
        if "group_by" in request:
            need(group in FIELDS and "sort" not in request, "group_by")
        order = []
        if "sort" in request:
            item = request["sort"]
            need(
                isinstance(item, dict)
                and item.keys() == {"field", "direction"}
                and item["field"] in FIELDS
                and item["direction"] in ("asc", "desc"),
                "sort",
            )
            order.append((item["field"], item["direction"] == "desc"))
        if not group:
            for key in ("input", "session"):
                if not order or order[0][0] != key:
                    order.append((key, False))
        limit = request.get("limit", PAGE_SIZE)
        need(type(limit) is int and 1 <= limit <= PAGE_SIZE, "limit")
        binding = digest(
            ["sessions.v1", {k: v for k, v in request.items() if k not in ("limit", "cursor")}]
        )
        offset = 0
        if "cursor" in request:
            cursor = request["cursor"]
            if not isinstance(cursor, dict) or cursor.keys() != {"offset", "sha256"}:
                raise Problem("invalid_cursor", "cursor", "restart_query")
            offset = cursor["offset"]
            if (
                type(offset) is not int
                or not 1 <= offset < MAX_ROWS
                or cursor["sha256"] != digest([binding, offset])
            ):
                raise Problem("invalid_cursor", "cursor", "restart_query")
        return cls(snapshot, expr, group, tuple(order), limit, offset, binding, window, within)

    def page(self, rows, coverage):
        results = []
        for row in rows[: self.limit]:
            if self.group:
                results.append(dict(value=decode(self.group, row[0]), sessions=int(row[1])))
            else:
                item = {k: decode(k, v) for k, v in zip(FIELDS, row, strict=True)}
                item["link"] = dict(
                    snapshot=self.snapshot, input=item["input"], session=item["session"]
                )
                results.append(item)
        cursor = None
        if len(rows) > self.limit:
            next_offset = self.offset + self.limit
            cursor = dict(offset=next_offset, sha256=digest([self.binding, next_offset]))
        return dict(
            snapshot=self.snapshot,
            coverage=coverage,
            group_by=self.group,
            rows=results,
            next_cursor=cursor,
        )
