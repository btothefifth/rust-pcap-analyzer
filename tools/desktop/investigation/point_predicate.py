"""Conditions on the rows of DNP3 and IEC 104, which `point_rows` explains.

A message says only some of these things: a request has no value, and a frame that starts the
transfer has no station. A row that lacks what a condition asks for does not meet it. Unknown are
only a time that the capture does not have, and a floating-point number that is none.
"""

import re
from fractions import Fraction

from . import point_rows, predicate
from .predicate import OPS, need

# The bits of the internal indications, which each DNP3 response has.
INDICATIONS = {
    "all_stations": 0x0001,
    "class_1_events": 0x0002,
    "class_2_events": 0x0004,
    "class_3_events": 0x0008,
    "need_time": 0x0010,
    "local_control": 0x0020,
    "device_trouble": 0x0040,
    "device_restart": 0x0080,
    "function_not_supported": 0x0100,
    "object_unknown": 0x0200,
    "parameter_error": 0x0400,
    "event_buffer_overflow": 0x0800,
    "already_executing": 0x1000,
    "configuration_corrupt": 0x2000,
}
ENUM = {
    "protocol": point_rows.PROTOCOLS,
    "role": ("request", "response", "unknown"),
    "item": ("point", "range", "message"),
    "kind": point_rows.KINDS,
    "operation": point_rows.OPERATIONS,
    "value_type": point_rows.VALUE_TYPES,
    "quality": point_rows.QUALITY,
    "device_time_basis": point_rows.CLOCKS,
    "outcome": point_rows.OUTCOMES,
    "indication": tuple(INDICATIONS),
    **{k: predicate.ENUM[k] for k in ("association", "framing", "pairing_status")},
}
_LIMIT = {
    "station": 65535,
    "partner": 65535,
    "sequence": 32767,
    **dict.fromkeys(("function", "command_status"), 255),
    **dict.fromkeys(("source_port", "destination_port"), 65535),
    **dict.fromkeys(("point", "last_point", "covers", "offset", "ordinal"), 2**32 - 1),
    **dict.fromkeys(("flow", "transaction", "member"), 2**32 - 1),
}
_TIMES = ("time_ns", "request_time_ns", "response_time_ns")
_DECIMAL = {*_TIMES, "revision", "frame", "first_frame"}
_ORDERED = _LIMIT.keys() - {"covers"} | _DECIMAL | {"value"}
_FLAGS = ("flagged", "device_time_invalid")
_ENDS = ("source", "destination")
# What a condition means here as it does for the other rows.
_SAME = {
    *("epoch", "session", "analysis_key", "capture_point", "scope", "vlan", "pairing_reason"),
    *predicate.SCOPE,
}
_FLOATS = ("float32", "float64")


def _target(field, literal):
    if field in ENUM:
        need(literal in ENUM[field])
    elif field in _LIMIT:
        predicate.integer(literal, _LIMIT[field])
    elif field in _FLAGS:
        need(type(literal) is bool)
    elif field == "value":
        return predicate.amount(literal)
    elif field == "type":
        need(isinstance(literal, str) and re.fullmatch(r"g\d{1,3}v\d{1,3}|\d{1,3}|U", literal))
    elif field in (*_ENDS, "endpoint"):
        return predicate.literal_of("server", literal)
    elif field in _DECIMAL:
        return predicate.literal_of("request_time_ns" if field == "time_ns" else field, literal)
    else:
        need(field in _SAME)
        return predicate.literal_of(field, literal)
    return literal


def _read(field, row):
    """What the row has for a field that one comparison tests."""
    if field in _DECIMAL:
        return None if row[field] is None else int(row[field])
    if field == "value":
        return None if row[field] is None else Fraction(row[field])
    if field == "flagged":
        return None if row["quality"] is None else bool(row["quality"])
    if field == "vlan":
        return row["scope"]["vlans"]
    if field in predicate.SCOPE:
        return row["scope"][field]
    if field.startswith("device_time_"):
        return row["device_time"] and row["device_time"][field.removeprefix("device_time_")]
    end, _, part = field.partition("_")
    return row[end][part or "address"] if end in _ENDS else row[field]


def _lacks(field, row):
    """The answer for a row that does not have the field."""
    unknown = field in _SAME or field in _TIMES or field == "value" and row["value_type"] in _FLOATS
    return None if unknown else False


def _several(field, target):
    """Whether a row has the target among other things. None if it has no such list."""
    if field == "covers":
        members = ("point", "last_point")
        return (
            members,
            lambda row: (
                None if row["point"] is None else row["point"] <= target <= row["last_point"]
            ),
        )
    if field == "quality":
        return (
            "quality",
        ), lambda row: None if row["quality"] is None else target in row["quality"]
    if field == "indication":
        bit = INDICATIONS[target]
        return ("iin",), lambda row: None if row["iin"] is None else bool(row["iin"] & bit)
    if field == "endpoint":
        return _ENDS, lambda row: any(row[end]["address"] == target for end in _ENDS)
    return None


def compare(field, op, literal):
    return _compare(field, op, literal)[1]


def _compare(field, op, literal):
    """The members of a row that a condition reads, and the condition."""
    need(op in ("eq", "ne") or field in _ORDERED)
    target, comparison = _target(field, literal), OPS[op]
    if several := _several(field, target):
        members, has = several

        def evaluate(row, model=None):
            found = has(row)
            return False if found is None else comparison(found, True)

        return members, evaluate

    def evaluate(row, model=None):
        value = _read(field, row)
        return _lacks(field, row) if value is None else comparison(value, target)

    return _members(field), evaluate


def _members(field):
    if field == "flagged":
        return ("quality",)
    if field == "vlan" or field in predicate.SCOPE:
        return ("scope",)
    if field.startswith("device_time_"):
        return ("device_time",)
    if field == "value":
        return ("value", "value_type")
    end = field.partition("_")[0]
    return (end,) if end in _ENDS else (field,)


def compile_query(filters):
    expression = predicate.compile_expression(filters, compare, predicate.combine, predicate.negate)
    return lambda row, maps=None: expression(row, None)


def _options(field, op, literal):
    members, evaluate = _compare(field, op, literal)
    target, comparison = _target(field, literal), OPS[op]

    def options(exact, spans):
        if all(name in exact for name in members):
            return frozenset((evaluate(exact),))
        if field == "covers":
            low = exact["point"] if "point" in exact else spans["point"][0]
            high = spans["last_point"][1]
            within = low is not None and low <= target <= high
            # A row without points meets neither the condition nor its opposite.
            return frozenset((True, False)) if within or op == "ne" else frozenset((False,))
        if field not in spans or field == "value" and "value_type" not in exact:
            return predicate.ANY
        low, high, absent = spans[field]
        found = {_lacks(field, exact)} if absent else set()
        if low is not None:
            if field == "value":
                low, high = Fraction(low), Fraction(high)
            found |= {comparison(low, target), comparison(high, target)}
            if low < target < high:
                found |= {True, False}
        return frozenset(found)

    return options


def compile_options(filters):
    """Like `compile_query`, which has to accept the filter first, but for a group of rows. See
    `predicate.compile_options`."""
    return predicate.compile_expression(
        filters, _options, predicate.combine_options, predicate.negate_options
    )
