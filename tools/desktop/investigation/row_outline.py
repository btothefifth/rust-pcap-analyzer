"""A short outline of the rows of one result: which devices, addresses and outcomes they have,
and between which numbers their values and times are. It can show that no row meets a filter,
and then a search does not read the rows.

It has one group for all rows that agree in `EXACT`. `spans` are the lowest and the highest
number of a field in the group, and whether a row has none.
"""

import hashlib
from decimal import Decimal
from functools import cache
from operator import itemgetter
from pathlib import Path
from typing import NamedTuple

from . import point_rows, predicate
from .common import canonical

_BOTH = (
    "flow",
    "scope",
    "server",
    "unit_id",
    "operation",
    "space",
    "source_function",
    "outcome",
    "reply",
    "exception_code",
    "association",
    "framing",
    "pairing_status",
    "pairing_reason",
)
_TIMES = ("request_time_ns", "response_time_ns", "transaction_id")
_VALUES = ("value", "starting_address", *_TIMES)
_POINT = (
    *("flow", "scope", "source", "destination", "protocol", "role", "item", "station", "partner"),
    *("function", "type", "kind", "operation", "value_type", "outcome", "association", "framing"),
    *("pairing_status", "pairing_reason", "reply"),
)
_STATE = ("quality", "command_status", "iin")
_POINT_VALUES = (
    "last_point",
    "value",
    "sequence",
    "time_ns",
    "request_time_ns",
    "response_time_ns",
)
# These are numbers with a decimal point.
_DECIMAL = {"points": ("value",)}
# For each kind of row the fields of a group, one that divides it further, and the spans. The
# other ways are for a result with too many different addresses or states.
_WAYS = {
    "rows": (
        ((*_BOTH, "address_basis"), "address", _VALUES),
        ((*_BOTH, "address_basis"), None, ("address", *_VALUES)),
    ),
    "exchanges": (
        ((*_BOTH, "role", "client", "read", "write"), None, _TIMES),
        ((*_BOTH, "role", "client"), None, _TIMES),
    ),
    "points": (
        ((*_POINT, *_STATE), "point", _POINT_VALUES),
        ((*_POINT, *_STATE), None, ("point", *_POINT_VALUES)),
        (_POINT, None, ("point", *_POINT_VALUES)),
    ),
}


class Relation(NamedTuple):
    """What a search reads: a list of rows, the reasons why that list is not complete, and the
    protocols that it is about."""

    rows: str
    missing: str
    protocols: tuple


RELATIONS = {
    "items": Relation("rows", "undecoded", ("modbus",)),
    "exchanges": Relation("exchanges", "undecoded", ("modbus",)),
    "points": Relation("points", "unread", point_rows.PROTOCOLS),
}
# With more groups than this, reading them would take as long as reading the rows.
MAX_GROUPS = 256


@cache
def builder():
    return hashlib.sha256(Path(__file__).read_bytes()).hexdigest()


def _groups(items, exact, divided, spans, decimal=()):
    common = itemgetter(*exact)
    groups, count = {}, 0
    last = cells = None
    for item in items:
        same = common(item)
        # The rows of one message follow each other and agree in all of these.
        if same != last:
            last = same
            _, cells = groups.setdefault(canonical(same), (same, {}))
        key = item[divided] if divided else None
        cell = cells.get(key)
        if cell is None:
            count += 1
            if count > MAX_GROUPS:
                return None
            cell = cells[key] = [[None, None, False] for _ in spans]
        for name, span in zip(spans, cell, strict=True):
            number = item[name]
            if number is None:
                span[2] = True
                continue
            number = Decimal(number) if name in decimal else int(number)
            if span[0] is None:
                span[0] = span[1] = number
            elif number < span[0]:
                span[0] = number
            elif number > span[1]:
                span[1] = number
    return [
        dict(
            exact=dict(zip(exact, same, strict=True), **{divided: key} if divided else {}),
            spans={
                name: [*(_text(n) if name in decimal else n for n in span[:2]), span[2]]
                for name, span in zip(spans, cell, strict=True)
            },
        )
        for same, cells in groups.values()
        for key, cell in cells.items()
    ]


def _text(number):
    return None if number is None else f"{number:f}"


def build(projection):
    """None stands for a list of rows that are too different to have an outline."""
    found = {name: projection[name] for name in ("undecoded", "unread")}
    for kind, ways in _WAYS.items():
        for way in ways:
            found[kind] = _groups(projection[kind], *way, _DECIMAL.get(kind, ()))
            if found[kind] is not None:
                break
    return found


def rules_out(outline, relation, options, known):
    """Whether each row certainly fails a filter, and none lacks a value that it asks for.
    `options` is what `compile_options` made of it, and `known` has the fields that all rows of
    the result share."""
    groups = outline[RELATIONS[relation].rows]
    return groups is not None and all(
        options(known | group["exact"], group["spans"]) == predicate.FAILS for group in groups
    )
