"""Portable predicates and stable pages over one row per input and session."""

from __future__ import annotations

import ipaddress
from dataclasses import dataclass

from . import predicate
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

    @classmethod
    def parse(cls, request):
        need(
            not request.keys()
            - {"snapshot", "time_ns", "where", "group_by", "sort", "limit", "cursor"},
            "search-sessions",
        )
        snapshot = checked(request["snapshot"])
        window = Filters({k: request[k] for k in ("time_ns",) if k in request}).window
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
        return cls(snapshot, expr, group, tuple(order), limit, offset, binding, window)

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
