"""Slow reference for small, trusted native fixtures. Deliberately independent of query code."""

import hashlib
import ipaddress
import json
import operator
from collections import Counter

COMPARE = {name: getattr(operator, name) for name in ("lt", "le", "gt", "ge", "ne", "eq")}


def sha(value):
    data = json.dumps(value, separators=(",", ":"), ensure_ascii=False, sort_keys=True)
    return hashlib.sha256(data.encode()).hexdigest()


def latest_rows(inputs):
    latest = {}
    gaps = []
    for key, data in sorted(inputs.items()):
        for obj in data["objects"]:
            if obj["status"] == "gap":
                gaps.append(dict(input=key, member=obj["member"]))
        for n, run in sorted(data["runs"].items(), key=lambda x: int(x[0])):
            if dict(input=key, member=int(n)) in gaps:
                continue
            with (data["directory"] / run / "sessions.ndjson").open("rb") as ledger:
                for line in ledger:
                    row = json.loads(line)
                    latest[key, row["identity"]] = row
    return latest, gaps


def records(inputs):
    """What a page of the workspace has for each session beside the fields of a search."""
    result = {}
    for (key, session), item in latest_rows(inputs)[0].items():
        tcp, signs = item["tcp"], []
        for name in ("syn_observed", "fin_observed"):
            if tcp and (tcp[name]["initiator"] or tcp[name]["responder"]):
                signs.append(name)
        signs += [k for k in ("reset_observed", "closed", "midstream") if tcp and tcp[k]]
        result[key, session] = dict(
            capture_point=inputs[key]["entry"]["capture_point"],
            scope=item["scope"],
            application_candidates=item["application_probe"]["candidates"],
            tcp_signs=signs,
        )
    return result


def native_rows(inputs):
    latest, gaps = latest_rows(inputs)
    rows = []
    for (key, session), item in sorted(latest.items()):
        row = dict(
            input=key,
            session=session,
            scope_id=sha(item["scope"]),
            transport=item["transport"],
            first_ns=item["first_timestamp_ns"],
            last_ns=item["last_timestamp_ns"],
            tcp_closed=None if item["tcp"] is None else item["tcp"]["closed"],
        )
        for side in ("initiator", "responder"):
            row[side + "_ip"] = str(ipaddress.ip_address(item[side]["address"]))
            row[side + "_port"] = item[side]["port"]
        for field, source in (("frame_count", "packets"), ("payload_bytes", "payload_bytes")):
            row[field] = str(int(item[source]["initiator"]) + int(item[source]["responder"]))
        rows.append(row)
    return rows, dict(
        sessions=len(rows), untimed=sum(r["first_ns"] is None for r in rows), gaps=gaps
    )


def scalar(field, value):
    if value is None:
        return None
    if field in ("frame_count", "payload_bytes", "first_ns", "last_ns"):
        return int(value)
    if field.endswith("_ip"):
        return str(ipaddress.ip_address(value))
    return value


def truth(terms, any_of=False):
    if any_of in terms:
        return any_of
    return None if None in terms else not any_of


def match(row, predicate):
    """Evaluate valid public requests directly, with three truth values."""
    results = []
    for key, value in predicate.items():
        if key in ("and", "or"):
            results.append(truth([match(row, t) for t in value], key == "or"))
        elif key == "not":
            inner = match(row, value)
            results.append(None if inner is None else not inner)
        else:
            field, _, op = key.rpartition("_")
            if op not in COMPARE:
                field, op = key, "eq"
            actual = row[field]
            if value is None:
                results.append((actual is None) == (op == "eq"))
            elif actual is None:
                results.append(None)
            else:
                results.append(COMPARE[op](scalar(field, actual), scalar(field, value)))
    return truth(results)


def pages(request, rows, coverage, records=None):
    pin = request["snapshot"]
    matches = [r for r in rows if match(r, request.get("where", {})) is True]
    group = request.get("group_by")
    if group:
        counts = Counter(r[group] for r in matches)
        values = sorted(counts, key=lambda v: (v is None, scalar(group, v)))
        results = [dict(value=v, sessions=counts[v]) for v in values]
    else:
        matches.sort(key=lambda r: (r["input"], r["session"]))
        if "sort" in request:
            field = request["sort"]["field"]
            reverse = request["sort"]["direction"] == "desc"
            present = [r for r in matches if r[field] is not None]
            present.sort(key=lambda r: scalar(field, r[field]), reverse=reverse)
            matches = present + [r for r in matches if r[field] is None]
        results = [
            dict(
                r,
                link=dict(snapshot=pin, input=r["input"], session=r["session"]),
                **records[r["input"], r["session"]] if records else {},
            )
            for r in matches
        ]
    body = {k: v for k, v in request.items() if k not in ("limit", "cursor")}
    binding = sha(["sessions.v1", body])
    limit = request.get("limit", 100)
    for start in range(0, max(len(results), 1), limit):
        end = start + limit
        cursor = dict(offset=end, sha256=sha([binding, end])) if end < len(results) else None
        yield dict(
            snapshot=pin,
            group_by=group,
            coverage=coverage,
            rows=results[start:end],
            next_cursor=cursor,
        )
