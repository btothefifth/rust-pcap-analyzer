"""Compare saved Arkime v7 sessions with native segments. See docs/product/ARKIME.md."""

import argparse
import csv
import io
from collections import defaultdict
from ipaddress import ip_address
from pathlib import Path

from tools import arkime, arkime_packets
from tools.evidence.common import canonical, digest_hex, load_json
from tools.zeek_scope import mismatch

MAX_ROWS = 10000
MIB = 1 << 20


def _tuple(protocol, a, b):
    return (protocol, *sorted((str(ip_address(ip)), port) for ip, port in (a, b)))


def _segments(data, point):
    rows = {}
    for i, line in enumerate(io.BytesIO(data), 1):
        if i > MAX_ROWS:
            raise ValueError("native segment limit")
        s = load_json(line)
        if s["schema"] not in (
            "pcap-evidence.session-segment.v1",
            "pcap-evidence.session-record.v1",
        ):
            raise ValueError("expected bounded segment NDJSON")
        sid = s["identity"]
        digest_hex(sid)
        ends = [(s[k]["address"], s[k]["port"]) for k in ("initiator", "responder")]
        session = dict(
            identity=sid,
            capture_point=point,
            scope=s["scope"],
            community_id=s.get("community_id"),
            key=_tuple(s["protocol"], *ends),
        )
        if sid not in rows:
            rows[sid] = dict(session, members={}, first_timestamp_ns=None, last_timestamp_ns=None)
        row = rows[sid]
        if any(v != row[k] for k, v in session.items()) or s.get("member", 0) in row["members"]:
            raise ValueError("inconsistent or repeated segment")
        row["members"][s.get("member", 0)] = int(s["frames"]["count"])
        for name, select in (("first_timestamp_ns", min), ("last_timestamp_ns", max)):
            if s[name] is not None:
                n = int(s[name])
                row[name] = n if row[name] is None else select(n, row[name])
    return rows


def _external(data, csv_format):
    if not csv_format:
        yield from arkime.records(load_json(data))
        return
    table = csv.DictReader(io.StringIO(data.decode("utf-8-sig")))
    if not table.fieldnames or len(set(table.fieldnames)) != len(table.fieldnames):
        raise ValueError("missing or duplicate CSV column")
    for count, row in enumerate(table, 1):
        if count > MAX_ROWS:
            raise ValueError("session limit")
        if None in row or None in row.values():
            raise ValueError("inconsistent CSV columns")
        yield from arkime.records([{k: v for k, v in row.items() if v != ""}])


def _scope(item, query):
    scope = dict(query.get("scope", {}))
    row_scope = dict(item.get("scope", {}))
    if "vlan" in item:
        tag = item["vlan"]
        tags = [int(t) for t in (tag if isinstance(tag, list) else [tag])]
        if row_scope.get("vlans", tags) != tags:
            raise ValueError("inconsistent VLAN fields")
        row_scope["vlans"] = tags
    for k, v in row_scope.items():
        if k in scope and v != scope[k]:
            raise ValueError("inconsistent Arkime scope")
        scope[k] = v
    return dict(
        scope=scope,
        capture_point=item.get("capture_point", query["capture_point"]),
        community_id=item.get("network.community_id"),
    )


def _window(row, q):
    if "date" in q:
        return "unresolved_relative_time"
    first, last = row["first_timestamp_ns"], row["last_timestamp_ns"]
    if first is None or last is None:
        return "missing_time"
    start, stop = q["startTime"] * 10**9, q["stopTime"] * 10**9
    if first >= stop or last < start:
        return "outside_window"
    if q["strictly"]:
        inside = start <= first and last < stop
    elif q["bounding"] == "first":
        inside = start <= first < stop
    elif q["bounding"] == "last":
        inside = start <= last < stop
    else:
        return "check_bounding"
    return "only_here" if inside else "range_semantics"


def _fields(native, items):
    fields = {k for k in native if k.startswith(("modbus.", "dnp3."))}
    fields.update(k for item in items for k in item if k.startswith(("modbus.", "dnp3.")))
    results = []
    for name in sorted(fields):
        values = [item[name] for item in items if name in item]
        if name not in native or not values:
            status = "classification_difference"
        else:
            status = "matched" if all(v == native[name] for v in values) else "different"
        results.append(dict(field=name, status=status, native=native.get(name), arkime=values))
    return results


def _query(read, query):
    params = query["parameters"]
    if not isinstance(query["capture_point"], str) or not query["capture_point"]:
        raise ValueError("named capture point required")
    if "date" not in params and not (
        type(params.get("startTime")) is int
        and type(params.get("stopTime")) is int
        and params["startTime"] < params["stopTime"]
    ):
        raise ValueError("expected increasing absolute times")
    if (
        not {"expression", "fields", "length", "bounding", "strictly"} <= params.keys()
        or ("date" not in params and not {"startTime", "stopTime"} <= params.keys())
        or type(params["strictly"]) is not bool
    ):
        raise ValueError("incomplete query parameters")
    local = _segments(read(query["segments"]), query["capture_point"])
    by_key = defaultdict(list)
    for sid, row in local.items():
        if row["first_timestamp_ns"] is not None:
            by_key[row["key"], row["first_timestamp_ns"] // 1000000].append(sid)
    groups = defaultdict(list)
    seen = set()
    path = query["arkime"]
    for row in _external(read(path), path.lower().endswith(".csv")):
        if row["id"] in seen or len(seen) >= MAX_ROWS:
            raise ValueError("duplicate ID or session limit")
        seen.add(row["id"])
        groups[row.get("rootId") or row["id"]].append(row)
    edges = defaultdict(list)
    results = []
    cost = 0
    for group, items in groups.items():
        first = min(x["firstPacket"] for x in items)
        keys = {
            _tuple(
                x["ipProtocol"],
                (x["source.ip"], x["source.port"]),
                (x["destination.ip"], x["destination.port"]),
            )
            for x in items
        }
        if len(keys) != 1:
            raise ValueError("linked documents disagree on endpoints")
        key = next(iter(keys))
        scopes = [_scope(x, query) for x in items]
        starts = sorted({x["firstPacket"] for x in items})
        pools = []
        for stamp in starts:
            pool = by_key[key, stamp]
            cost += (len(pool) + 1) * len(items)
            if cost > 100000:
                raise ValueError("candidate budget")
            pools.append(
                [sid for sid in pool if all(not mismatch(local[sid], s, 0) for s in scopes)]
            )
        candidates = sorted({sid for bucket in pools for sid in bucket})
        ordered = [local[bucket[0]] for bucket in pools if len(bucket) == 1]
        merged = len(ordered) == len(pools) > 1 and all(
            a["last_timestamp_ns"] is not None
            and a["last_timestamp_ns"] < b["first_timestamp_ns"]
            and a["scope"] == b["scope"]
            for a, b in zip(ordered, ordered[1:], strict=False)
        )
        for sid in candidates:
            edges[sid].append(group)
        results.append(
            dict(
                root=group,
                documents=[x["id"] for x in items],
                candidates=candidates,
                arkime_first_ms=first,
                relationship=("merged" if merged else "unresolved" if not pools[0] else None),
            )
        )
    samples = dict(query.get("samples", {}))
    for result in results:
        candidates = result["candidates"]
        group = result["root"]
        relationship = result.pop("relationship")
        if not candidates:
            result["status"] = "only_in_arkime"
        elif any(len(edges[s]) > 1 for s in candidates):
            result["status"] = "unresolved"
        elif relationship:
            result["status"] = relationship
        elif len(candidates) > 1:
            result["status"] = "unresolved"
        else:
            sid = candidates[0]
            row = local[sid]
            items = groups[group]
            result.update(
                status="split" if len(items) > 1 else "matched",
                native_first_ns=str(row["first_timestamp_ns"]),
                members=sorted(row["members"]),
                fields=_fields(query.get("native_fields", {}).get(sid, {}), items),
            )
            if sid in samples:
                sample = samples.pop(sid)
                result["packets"] = (
                    dict(status="packets_unavailable", reason=sample["unavailable"])
                    if "unavailable" in sample
                    else arkime_packets.compare(read, sample, row)
                )
    for sid, row in local.items():
        if sid not in edges:
            results.append(dict(status=_window(row, params), identity=sid))
    if samples:
        raise ValueError("sample lacks a unique session match")
    return dict(
        parameters=params,
        capture_point=query["capture_point"],
        native_window="overlap_half_open",
        sessions=results,
    )


def compare(path):
    root = path.parent.resolve()
    remaining = 128 * MIB

    def read(name):
        nonlocal remaining
        file = (root / name).resolve()
        if not file.is_relative_to(root) or not file.is_file() or file.stat().st_size > remaining:
            raise ValueError("need local files within 128 MiB input limit")
        with file.open("rb") as stream:
            data = stream.read(remaining + 1)
        remaining -= len(data)
        if remaining < 0:
            raise ValueError("input limit")
        return data

    doc = load_json(read(path.name))
    if (
        doc["api_version"] != "7"
        or not 1 <= len(doc["queries"]) <= 100
        or not {
            "tcpTimeout",
            "udpTimeout",
            "tcpSaveTimeout",
            "maxPackets",
            "freeSpaceG",
            "s3ExpireDays",
            "metadataOnly",
            "rules",
        }
        <= doc["settings"].keys()
    ):
        raise ValueError("pin Arkime API 7, settings and queries")
    if doc.get("measurements") is not None and not isinstance(doc["measurements"], dict):
        raise ValueError("measurements must be an object")
    return dict(
        schema="pcap-evidence.arkime-comparison.v1",
        api_version="7",
        settings=doc["settings"],
        measurements=doc.get("measurements"),
        queries=[_query(read, q) for q in doc["queries"]],
    )


def main():
    p = argparse.ArgumentParser(description=__doc__)
    p.add_argument("spec", type=Path)
    try:
        data = canonical(compare(p.parse_args().spec))
        if len(data) > 16 * MIB:
            raise ValueError("report over 16 MiB")
    except (
        KeyError,
        AttributeError,
        RecursionError,
        TypeError,
        ValueError,
        OSError,
        csv.Error,
    ) as exc:
        p.error(str(exc))
    print(data.decode())


if __name__ == "__main__":
    main()
