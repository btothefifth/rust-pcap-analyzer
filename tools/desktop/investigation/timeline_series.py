"""Only reported observations and requests with exact clocks can become plot points."""

from collections import defaultdict
from fractions import Fraction

from .common import digest


def _ns(row):
    return row["time"]["unix_ns"]


def _quality_edges(item, clocks, members):
    links = item["links"]
    stamps = [clocks.get((link.get("member"), link.get("frame"))) for link in links]
    times = [int(s["unix_ns"]) for s in stamps if s and s["unix_ns"] is not None]
    if times:
        return str(min(times)), str(max(times))
    n = links[0].get("member") if links else None
    if n is not None and item["reason"] in ("chain_gap", "member_boundary"):
        left = [t for m, (_, t) in members.items() if m < n]
        right = [t for m, (t, _) in members.items() if m >= n]
        return str(max(left)) if left else None, str(min(right)) if right else None
    return None, None


def bands(name, quality, clocks, markers):
    members = {}
    for (member, _), stamp in clocks.items():
        if stamp and stamp["unix_ns"] is not None:
            t = int(stamp["unix_ns"])
            lo, hi = members.get(member, (t, t))
            members[member] = (min(lo, t), max(hi, t))
    seen = set()
    for item in quality["rows"]:
        metric = item["metric"]
        if item["reason"] in ("not_replayed", "partly_replayed"):
            continue
        if item["scope"] == "session":
            if metric not in (
                "stream.gap",
                "stream.conflict",
                "coverage.boundary",
                "extent",
                "boundary",
                "inferred_loss",
            ):
                continue
        elif (
            item["scope"] != "member"
            or metric != "boundary"
            or item["reason"] not in ("chain_gap", "member_boundary")
        ):
            continue
        start, end = _quality_edges(item, clocks, members)
        band = dict(
            input=name,
            scope=item["packet_scope"],
            session=item["session"],
            reason=item["reason"],
            kind=item["kind"],
            from_ns=start,
            to_ns=end,
            breaks_series=item["kind"] != "informational",
        )
        key = digest(band)
        if key not in seen:
            seen.add(key)
            yield dict(band, id=key, quality_row_sha256=digest(item), row_id=None)
    for row in markers:
        if row["input"] != name:
            continue
        t = _ns(row)
        yield dict(
            input=name,
            id=digest(["undecoded", row["id"]]),
            scope=row["scope"],
            session=row["session"],
            reason=row["reason"],
            kind="reconstruction-limiting",
            from_ns=t,
            to_ns=t,
            breaks_series=True,
            quality_row_sha256=None,
            row_id=row["id"],
        )


def _between(bands, before, after):
    start, end = int(_ns(before)), int(_ns(after))
    return [
        b["id"]
        for b in bands
        if b["breaks_series"]
        and b["input"] == after["input"]
        and b["scope"] in (None, after["scope"])
        and b["from_ns"] is not None
        and b["to_ns"] is not None
        and int(b["from_ns"]) <= end
        and int(b["to_ns"]) >= start
    ]


def derive(rows, models, bands, read_requests):
    """Compare raw words only, and name both observations behind each change."""
    previous = {}
    writes = {}
    history = {}
    for row in rows:
        kind = row["kind"]
        if row["address"] is None:
            continue
        key = (digest(row["device"]), row["space"], row["address"])
        rid = row["id"]
        if kind == "write_requested":
            history[row["transaction_row_id"]] = dict(
                write=rid, events=[dict(row=rid, status="requested", elapsed_ns=None, intervals=[])]
            )
            if _ns(row) is not None:
                writes[key] = row
        elif kind == "value_reported" and _ns(row) is not None:
            before = previous.get(key)
            previous[key] = row
            if (
                before
                and before["raw_words"] != row["raw_words"]
                and int(_ns(before)) < int(_ns(row))
            ):
                change = dict(
                    row,
                    id=digest(["change", before["id"], rid]),
                    kind="change_observed",
                    status="change_observed",
                    previous=before["id"],
                    before=dict(row=before, interpretation=models.get(before["id"])),
                    intervals=_between(bands, before, row),
                )
                left, right = models.get(before["id"]), models.get(rid)
                if (
                    left
                    and right
                    and left["status"] == right["status"] == "interpreted"
                    and left["map_sha256"] == right["map_sha256"]
                ):
                    models[change["id"]] = dict(right, row_id=change["id"])
                yield change
            written = writes.get(key)
            requested = read_requests[rid]
            if (
                written
                and requested is not None
                and int(_ns(written)) < int(requested) <= int(_ns(row))
            ):
                status = (
                    "read_back"
                    if written["raw_words"] == row["raw_words"]
                    else "read_back_different"
                )
                history[written["transaction_row_id"]]["events"].append(
                    dict(
                        row=rid,
                        status=status,
                        elapsed_ns=str(int(_ns(row)) - int(_ns(written))),
                        intervals=_between(bands, written, row),
                    )
                )
                del writes[key]
    for row in rows:
        if row["kind"].startswith("write_") and row["kind"] != "write_requested":
            h = history.get(row["transaction_row_id"])
            if h:
                status = row["kind"].removeprefix("write_")
                h["events"].insert(
                    1, dict(row=row["id"], status=status, elapsed_ns=None, intervals=[])
                )
    yield from history.values()


def series(rows, models, width, budget):
    groups = {}
    bins = defaultdict(dict)
    values = {}
    for row in rows:
        rid = row["id"]
        model = models.get(rid)
        if row["kind"] not in ("write_requested", "value_reported") or _ns(row) is None:
            continue
        if not model or model["status"] != "interpreted" or model["value"] is None:
            continue
        meta = dict(
            device=row["device"],
            space=row["space"],
            address=row["address"],
            operation="read" if row["kind"] == "value_reported" else "write",
            map_id=model["map_id"],
            map_sha256=model["map_sha256"],
            version=model["version"],
            unit=model["unit"],
        )
        key = digest(meta)
        if key not in groups:
            budget("series")
            groups[key] = dict(meta, id=key, points=[], connectors=[], bins=[])
        group = groups[key]
        group["points"].append(rid)
        values[rid] = Fraction(model["value"])
        left = str(int(_ns(row)) // width * width)
        if left not in bins[key]:
            budget("bins")
            bucket = dict(start_ns=left, count=0, min=rid, max=rid, first=rid, last=rid, rows=[])
            bins[key][left] = bucket
            group["bins"].append(bucket)
        bucket = bins[key][left]
        bucket["count"] += 1
        bucket["rows"].append(rid)
        bucket["last"] = rid
        if values[rid] < values[bucket["min"]]:
            bucket["min"] = rid
        if values[rid] > values[bucket["max"]]:
            bucket["max"] = rid
    return list(groups.values())
