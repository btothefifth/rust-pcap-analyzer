"""Typed predicates and coverage for one bounded transaction search."""

import copy
import math
import operator
import re
from collections import Counter
from fractions import Fraction
from ipaddress import ip_address

from .common import HEX, Problem, canonical

SCHEMA = "pcap-evidence.search-coverage.v1"
OPS = {
    "eq": operator.eq,
    "ne": operator.ne,
    "lt": operator.lt,
    "le": operator.le,
    "gt": operator.gt,
    "ge": operator.ge,
}
ENUM = {
    "operation": ("read", "write", "read_write", "other"),
    "role": ("request", "response"),
    "space": ("holding_register", "input_register", "coil", "discrete_input"),
    "outcome": (
        "answered",
        "exception",
        "candidate",
        "open",
        "unanswered",
        "answered_later",
        "no_response_expected",
        "no_request",
        "asked_earlier",
        "ambiguous",
        "unresolved",
    ),
    "reply": ("accepted", "exception", "unclear"),
    "address_basis": (
        "direct_wire_field",
        "starting_address_plus_record_ordinal",
        "pairing_read_mapping",
    ),
    "association": ("verified", "candidate", "ambiguous", "none"),
    "framing": ("verified", "candidate"),
    "pairing_status": ("paired", "unpaired", "ambiguous"),
    "map_conversion": ("exact_rational", "binary_float_with_rounding"),
    "map_status": ("interpreted", "unavailable"),
}
_LIMIT = {
    "value": 65535,
    "address": 65535,
    "starting_address": 65535,
    "flow": 2**32 - 1,
    "transaction": 2**32 - 1,
    "unit_id": 255,
    "source_function": 255,
    "exception_code": 255,
    "transaction_id": 65535,
    "server_port": 65535,
    "client_port": 65535,
    "covers": 65535,
    "section": 2**32 - 1,
    "interface": 2**32 - 1,
    "link_interface": 2**32 - 1,
    "member": 2**32 - 1,
    "ordinal": 2**32 - 1,
}
_DECIMAL = {
    *("time_ns", "request_time_ns", "response_time_ns"),
    *("revision", "frame", "first_frame"),
}
_NUMERIC = _LIMIT.keys() | _DECIMAL | {"map_value"}
_TEXT = {"pairing_reason", "map_id", "map_version", "map_name", "map_unit", "map_reason"}
_DIGEST = {"epoch", "session", "analysis_key", "map_sha256"}
SCOPE = {"section", "interface", "link_interface", "vlans", "tunnel_path"}
_UNAVAILABLE = {
    "source_quarantined",
    "member_missing",
    "replay_failed",
    "replay_limit",
    "no_modbus_sign",
    "no_protocol_sign",
    "budget_exhausted",
}
_RANGE = "query_literal_out_of_range"
# A request has no single value or item address. These fields test one item.
_ITEM = {
    "value",
    "address",
    "address_basis",
    "starting_address",
    "ordinal",
    "member",
    "frame",
} | {f"map_{k}" for k in ("id", "version", "sha256", "name", "unit", "reason", "value")}
_ITEM |= {"map_conversion", "map_status"}
_EXCHANGE = {"client", "client_port", "covers", "role"}


def need(ok, code="invalid_query"):
    if not ok:
        raise Problem(code, "predicate", "check_request")


def _text(value):
    need(isinstance(value, str) and 1 <= len(value.encode()) <= 4096)


def integer(value, maximum):
    need(type(value) is int)
    need(0 <= value <= maximum, _RANGE)


def _capture(value):
    if isinstance(value, dict):
        need(value.keys() == {"store", "key", "version"})
        for item in value.values():
            _text(item)
    else:
        _text(value)


def _server(value):
    need(isinstance(value, dict) and value.keys() == {"address", "port"})
    integer(value["port"], 65535)
    return dict(value, address=literal_of("server", value["address"]))


def _scope(value):
    need(isinstance(value, dict) and value.keys() == SCOPE)
    for field, item in value.items():
        if field != "link_interface" or item is not None:
            literal_of(field, item)


def amount(value):
    # A decimal string is exact. Only the floating-point branch rounds it to binary64.
    if type(value) is int:
        need(value.bit_length() <= 128, _RANGE)
        return Fraction(value)
    if type(value) is float:
        need(math.isfinite(value), _RANGE)
        return Fraction(str(value))
    need(isinstance(value, str) and len(value) <= 384)
    need(re.fullmatch(r"-?(0|[1-9][0-9]*)(/[1-9][0-9]*|\.[0-9]+)?", value))
    return Fraction(value)


def literal_of(field, value):
    if field in _LIMIT:
        integer(value, _LIMIT[field])
    elif field in _DECIMAL:
        need(isinstance(value, str) and re.fullmatch("-?(0|[1-9][0-9]{0,38})", value))
        n = int(value)
        need(str(n) == value)
        if field.endswith("_ns"):
            need(-(2**127) <= n < 2**127, _RANGE)
        else:
            need(0 < n < 2**64, _RANGE)
        return n
    elif field in ENUM:
        need(value in ENUM[field])
    elif field in _TEXT:
        _text(value)
    elif field in _DIGEST:
        need(isinstance(value, str) and HEX.fullmatch(value))
    elif field == "map_value":
        exact = amount(value)
        try:
            rounded = float(exact)
        except OverflowError:
            raise Problem(_RANGE, "predicate", "check_request") from None
        return exact, rounded
    elif field in ("server", "client"):
        need(isinstance(value, str) and "%" not in value)
        return str(ip_address(value))
    elif field == "capture_point":
        _capture(value)
    elif field == "vlan":
        integer(value, 4095)
        return [value]
    elif field in ("vlans", "tunnel_path"):
        need(isinstance(value, list) and len(value) <= (8 if field == "vlans" else 16))
        for item in value:
            if field == "vlans":
                integer(item, 4095)
            else:
                _text(item)
    elif field == "scope":
        _scope(value)
    elif field == "device":
        need(
            isinstance(value, dict)
            and value.keys() == {"capture_point", "scope", "server", "unit_id"}
        )
        _capture(value["capture_point"])
        _scope(value["scope"])
        value = dict(value, server=_server(value["server"]))
        integer(value["unit_id"], 255)
    else:
        need(False)
    return value


def message_time(row):
    """The field with the time of the message that a row is about: the one with the value that was
    read or written, or the one that an exchange stands for. The other one can be far from it."""
    asks = row["role"] == "request" if "role" in row else row["operation"] == "write"
    return "request_time_ns" if asks else "response_time_ns"


def _compare(field, op, literal):
    need(op in ("eq", "ne") or field in _NUMERIC and field != "covers")
    target = literal_of(field, literal)
    comparison = OPS[op]

    def evaluate(row, model):
        expected = target
        if field == "map_value":
            if model is None or model["value"] is None:
                return None
            if model["conversion"] == "exact_rational":
                expected = target[0]
                # Bound the spelling before Fraction can expand an exponent.
                raw = model["value"]
                if not isinstance(raw, str) or not re.fullmatch(
                    r"-?[0-9]{1,39}(/[1-9][0-9]{0,38})?", raw
                ):
                    raise Problem("invalid_projection", "map_value", "rebuild")
                value = Fraction(raw)
            elif model["conversion"] == "binary_float_with_rounding":
                expected = target[1]
                try:
                    value = float(model["value"])
                except (ValueError, TypeError, OverflowError) as exc:
                    raise Problem("invalid_projection", "map_value", "rebuild") from exc
                if not math.isfinite(value):
                    return None
            else:
                raise Problem("invalid_projection", "conversion", "rebuild")
        elif field.startswith("map_"):
            if model is None:
                return None
            value = model[field if field in ("map_id", "map_sha256") else field[4:]]
        elif field == "device":
            value = {k: row[k] for k in target}
        elif field == "covers":
            spans = [span for span in (row["read"], row["write"]) if span]
            if not spans and row["space"]:
                return None  # A reply alone does not say which addresses were asked for.
            return comparison(any(0 <= target - s["start"] < s["quantity"] for s in spans), True)
        elif field in SCOPE or field == "vlan":
            value = row["scope"]["vlans" if field == "vlan" else field]
        elif field in ("server", "server_port", "client", "client_port"):
            endpoint, _, part = field.partition("_")
            value = row[endpoint][part or "address"]
        elif field == "time_ns":
            value = row[message_time(row)]
        else:
            value = row[field]
        if value is None:
            return None
        if field in _DECIMAL:
            value = int(value)
        return comparison(value, expected)

    return evaluate


def combine(children, *, either):
    """A true disjunct or false conjunct decides even when another term is unknown."""

    def evaluate(row, model):
        unknown = False
        for child in children:
            result = child(row, model)
            if result is either:
                return either
            unknown |= result is None
        return None if unknown else not either

    return evaluate


def negate(child):
    def evaluate(row, model):
        result = child(row, model)
        return None if result is None else not result

    return evaluate


def compile_expression(filters, compare, combine, negate):
    """Compile before planning, including branches that can never match this data."""
    remaining = 64

    def parse(node, depth):
        nonlocal remaining
        need(depth <= 8 and isinstance(node, dict))
        remaining -= max(len(node), 1)
        need(remaining >= 0)
        children = []
        for name, value in node.items():
            need(isinstance(name, str))
            if name in ("and", "or"):
                need(isinstance(value, list) and 1 <= len(value) <= 64)
                children.append(
                    combine([parse(term, depth + 1) for term in value], either=name == "or")
                )
            elif name == "not":
                children.append(negate(parse(value, depth + 1)))
            else:
                field, _, op = name.rpartition("_")
                if op not in OPS or not field:
                    field, op = name, "eq"
                children.append(compare(field, op, value))
        return combine(children, either=False)

    try:
        need(len(canonical(filters)) <= 16384)
        return parse(copy.deepcopy(filters), 0)
    except Problem:
        raise
    except (TypeError, ValueError, RecursionError) as exc:
        raise Problem("invalid_query", "predicate", "check_request") from exc


def compile_query(filters, relation="items"):
    absent = _ITEM if relation == "exchanges" else _EXCHANGE

    def compare(field, op, literal):
        need(field not in absent)
        return _compare(field, op, literal)

    expression = compile_expression(filters, compare, combine, negate)

    def match(row, maps=()):
        if isinstance(maps, dict):
            maps = [maps]
        if maps and (len(maps) != 1 or maps[0]["row_id"] != row["id"]):
            raise Problem("invalid_projection", "map_join", "rebuild")
        return expression(row, maps[0] if maps else None)

    return match


# What a filter can give for a group of rows of which only the outline is known.
FAILS = frozenset((False,))
ANY = frozenset((True, False, None))
_MEMBERS = {
    "covers": ("read", "write", "space"),
    "device": ("capture_point", "scope", "server", "unit_id"),
    "server_port": ("server",),
    "client_port": ("client",),
    **dict.fromkeys(("vlan", *SCOPE), ("scope",)),
}


def _compare_options(field, op, literal):
    evaluate = _compare(field, op, literal)
    members = _MEMBERS.get(field, (field,))

    def options(exact, spans):
        if all(name in exact for name in members):
            return frozenset((evaluate(exact, None),))
        name = message_time(exact) if field == "time_ns" else field
        if name not in spans:
            return ANY
        low, high, absent = spans[name]
        found = {None} if absent else set()
        if low is not None:
            target, comparison = literal_of(field, literal), OPS[op]
            found |= {comparison(low, target), comparison(high, target)}
            if low < target < high:
                found |= {True, False}
        return frozenset(found)

    return options


def combine_options(children, *, either):
    def options(exact, spans):
        found = {not either}
        for child in children:
            more = child(exact, spans)
            found = {
                either if either in (a, b) else None if None in (a, b) else not either
                for a in found
                for b in more
            }
        return frozenset(found)

    return options


def negate_options(child):
    def options(exact, spans):
        return frozenset(None if a is None else not a for a in child(exact, spans))

    return options


def compile_options(filters):
    """Like `compile_query`, which has to accept the filter first. What it gives for a group is
    at least every result that a row of the group can have."""
    return compile_expression(filters, _compare_options, combine_options, negate_options)


# How many of the matched rows have a reply, by how sure it is that it is theirs.
PAIRS = {k + "_pairs": k for k in ("verified", "candidate", "ambiguous")}
# What a coverage record says of one query, and not of the result itself.
NEUTRAL = dict(matched=0, **dict.fromkeys(PAIRS, 0), unknown_predicate=0, time_unknown=False)


def coverage(
    job,
    status,
    *,
    entry,
    reason=None,
    undecoded=(),
    time_unknown=False,
    matched=(),
    unknown_predicate=0,
):
    """One candidate in this query, retaining receipt pins and every region reason."""
    if (
        status not in ("projected", "pending", "stale", "unavailable")
        or (reason not in _UNAVAILABLE if status == "unavailable" else reason is not None)
        or type(time_unknown) is not bool
        or type(unknown_predicate) is not int
        or unknown_predicate < 0
        or not isinstance(undecoded, (list, tuple))
        or any(not isinstance(s, str) or not s for s in undecoded)
        or status != "projected"
        and (undecoded or matched or unknown_predicate)
    ):
        raise Problem("invalid_projection", "coverage", "rebuild")
    inputs = job["inputs"]
    tally = Counter(row["association"] for row in matched)
    # A long session is searched in parts, each with its own record.
    part = {"part": inputs["part"]} if "part" in inputs else {}
    return dict(
        part,
        schema=SCHEMA,
        session=inputs["session"],
        epoch=entry["epoch"],
        revision=entry["revision"],
        analysis_key=job["key"],
        receipts=inputs["receipts"],
        gaps=inputs["gaps"],
        status=status,
        reason=reason,
        undecoded_count=len(undecoded),
        undecoded=list(undecoded),
        time_unknown=time_unknown,
        matched=len(matched),
        **{name: tally[association] for name, association in PAIRS.items()},
        unknown_predicate=unknown_predicate,
    )


class Summary:
    """Count each session or part once. The counts of matched and unknown ones, and of pairs,
    refer to items."""

    def __init__(self):
        self.counts = dict(
            candidates=0,
            parts=0,
            evaluated=0,
            matched=0,
            **dict.fromkeys(PAIRS, 0),
            pending=0,
            unavailable=0,
            stale_excluded=0,
            time_unknown=0,
            evaluated_with_undecoded_regions=0,
            unknown_predicate=0,
        )
        self.seen = set()
        self.reasons = set()

    def add(self, record):
        identity = tuple(record[k] for k in ("session", "epoch", "revision", "analysis_key"))
        if identity in self.seen:
            raise Problem("invalid_projection", "duplicate_coverage", "rebuild")
        self.seen.add(identity)
        counts, reasons = self.counts, self.reasons
        counts["candidates"] += 1
        counts["parts"] += "part" in record
        counts["time_unknown"] += record["time_unknown"]
        status = record["status"]
        if status == "projected":
            counts["evaluated"] += 1
            for name in ("matched", *PAIRS, "unknown_predicate"):
                counts[name] += record[name]
            if record["undecoded"]:
                counts["evaluated_with_undecoded_regions"] += 1
                reasons.update(record["undecoded"])
        elif status == "unavailable":
            counts["unavailable"] += 1
            reasons.add(record["reason"])
        else:
            label = "stale_excluded" if status == "stale" else "pending"
            counts[label] += 1
            reasons.add(label)

    def result(self, *, exhausted=False, gaps=False, damaged=False, beside=()):
        """`beside` are the reasons why the sessions are not all that was sent."""
        counts = self.counts
        reasons = self.reasons.union(beside, {"budget_exhausted"} if exhausted else ())
        if gaps:
            reasons.add("chain_member_missing")
        if damaged:
            reasons.add("input_damaged")
        # Five questions, because a search can do all of its work and still leave doubts.
        incomplete = dict(
            execution=exhausted or counts["pending"] or counts["stale_excluded"],
            decoding=gaps
            or damaged
            or counts["unavailable"]
            or counts["evaluated_with_undecoded_regions"],
            predicate=counts["unknown_predicate"],
            association=counts["candidate_pairs"] or counts["ambiguous_pairs"],
            capture=damaged or beside,
        )
        return dict(
            counts=dict(counts),
            completeness={k: "incomplete" if v else "complete" for k, v in incomplete.items()},
            coverage="incomplete" if reasons else "complete",
            reasons=sorted(reasons),
        )


def summary(records, *, exhausted=False, gaps=False):
    found = Summary()
    for record in records:
        found.add(record)
    return found.result(exhausted=exhausted, gaps=gaps)
