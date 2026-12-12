"""Shared correlation checks. A compatible pair is only a candidate."""

from tools.desktop.investigation.common import canonical


def mismatch(row, observed, window_ns):
    """Check the supplied dimensions. Callers decide if missing data disqualifies a pair."""
    if type(window_ns) is not int or window_ns < 0:
        raise ValueError("invalid time window")
    for field, reason in (
        ("community_id", "community_id_disagrees"),
        ("capture_point", "capture_point_mismatch"),
    ):
        if None not in (row.get(field), observed.get(field)) and row[field] != observed[field]:
            return reason
    for key, value in (observed.get("scope") or {}).items():
        if key not in row["scope"] or canonical(row["scope"][key]) != canonical(value):
            return "scope_mismatch"
    for left, right in ((row, observed), (observed, row)):
        first = left.get("first_timestamp_ns")
        last = right.get("last_timestamp_ns")
        if first is not None and last is not None and int(first) > int(last) + window_ns:
            return "time_mismatch"
    return None
