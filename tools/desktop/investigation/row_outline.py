"""A short outline of the rows of one result: which devices, addresses and outcomes they have,
and between which numbers their values and times are. It can show that no row meets a filter,
and then a search does not read the rows.

It has one group for all rows that agree in `EXACT`. `spans` are the lowest and the highest
number of a field in the group, and whether a row has none.
"""

import hashlib
from functools import cache
from operator import itemgetter
from pathlib import Path

from . import predicate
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
    "exception_code",
    "association",
    "framing",
    "pairing_status",
    "pairing_reason",
)
_TIMES = ("request_time_ns", "response_time_ns", "transaction_id")
_VALUES = ("value", "starting_address", *_TIMES)
# For each kind of row the fields of a group, one that divides it further, and the spans. The
# second way is for a result with too many different addresses.
_WAYS = {
    "rows": (
        ((*_BOTH, "address_basis"), "address", _VALUES),
        ((*_BOTH, "address_basis"), None, ("address", *_VALUES)),
    ),
    "exchanges": (
        ((*_BOTH, "role", "client", "read", "write"), None, _TIMES),
        ((*_BOTH, "role", "client"), None, _TIMES),
    ),
}
# With more groups than this, reading them would take as long as reading the rows.
MAX_GROUPS = 256


@cache
def builder():
    return hashlib.sha256(Path(__file__).read_bytes()).hexdigest()


def _groups(items, exact, divided, spans):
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
            number = int(number)
            if span[0] is None:
                span[0] = span[1] = number
            elif number < span[0]:
                span[0] = number
            elif number > span[1]:
                span[1] = number
    return [
        dict(
            exact=dict(zip(exact, same, strict=True), **{divided: key} if divided else {}),
            spans=dict(zip(spans, cell, strict=True)),
        )
        for same, cells in groups.values()
        for key, cell in cells.items()
    ]


def build(projection):
    """None stands for a list of rows that are too different to have an outline."""
    found = dict(undecoded=projection["undecoded"])
    for kind, ways in _WAYS.items():
        for way in ways:
            found[kind] = _groups(projection[kind], *way)
            if found[kind] is not None:
                break
    return found


def rules_out(outline, relation, options, known):
    """Whether each row certainly fails a filter, and none lacks a value that it asks for.
    `options` is what `predicate.compile_options` made of it, and `known` has the fields that
    all rows of the result share."""
    groups = outline["rows" if relation == "items" else "exchanges"]
    return groups is not None and all(
        options(known | group["exact"], group["spans"]) == predicate.FAILS for group in groups
    )
