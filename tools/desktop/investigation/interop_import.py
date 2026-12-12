"""Bounded saved metadata adapters and scope-aware session matching."""

import hashlib
import io
import re
from collections import Counter, defaultdict
from ipaddress import ip_address

from tools import arkime, zeek_scope
from tools.research.contract import decode_json
from tools.saved_logs import saved_log

from . import semantic_search, views
from .common import MAX_DOC, Problem, canonical, confined, digest, need
from .interop import link, publish

OBSERVATION = "pcap-evidence.external-observation.v1"
MAP = "pcap-evidence.sensor-map.v1"
SCOPE = {"interface", "section", "link_interface", "vlans", "tunnel_path"}
SHARED = SCOPE | {"scope", "community_id", "vlan", "sensor", "packets_retained"}
ARKIME = {
    "id",
    "node",
    "source.ip",
    "source.port",
    "destination.ip",
    "destination.port",
    "ipProtocol",
    "firstPacket",
    "lastPacket",
    "network.community_id",
    "network.packets",
}
ZEEK = {
    "uid",
    "id.orig_h",
    "id.orig_p",
    "id.resp_h",
    "id.resp_p",
    "proto",
    "ts",
    "duration",
    "orig_pkts",
    "resp_pkts",
}


def _text(value):
    need(isinstance(value, str) and 0 < len(value) <= 256 and value.isprintable(), "text")
    return value


def validate(mapping):
    need(
        isinstance(mapping, dict)
        and mapping.keys() == {"schema", "bindings"}
        and mapping["schema"] == MAP,
        "sensor_map",
    )
    bindings = mapping["bindings"]
    need(isinstance(bindings, dict) and len(bindings) <= 256, "bindings")
    for sensor, spec in bindings.items():
        _text(sensor)
        need(
            isinstance(spec, dict)
            and spec.keys() <= {"capture_point", "interfaces", "epoch", "revision"},
            "binding",
        )
        _text(spec["capture_point"])
        for k in ("epoch", "revision"):
            if k in spec:
                _text(spec[k])
        interfaces = spec.get("interfaces", {})
        need(
            isinstance(interfaces, dict)
            and all(type(v) is int and 0 <= v < 2**32 for v in interfaces.values()),
            "interfaces",
        )
    return bindings


def _seconds(value):
    text = str(value)
    need(re.fullmatch(r"(0|[1-9][0-9]{0,18})(\.[0-9]{1,9})?", text), "timestamp")
    seconds, _, fraction = text.partition(".")
    return int(seconds) * 10**9 + int(fraction.ljust(9, "0")), 10 ** (9 - len(fraction))


def _endpoint(addr, port):
    need(type(port) is int and 0 <= port <= 65535 and "%" not in _text(addr), "endpoint")
    return dict(address=str(ip_address(addr)), port=port)


def _scope(row, binding):
    inner = row.get("scope", {})
    need(isinstance(inner, dict) and inner.keys() <= SCOPE, "scope")
    result = {k: row[k] for k in SCOPE if k in row}
    need(
        all(k not in result or canonical(result[k]) == canonical(v) for k, v in inner.items()),
        "scope",
    )
    result.update(inner)
    if "vlan" in row:
        value = row["vlan"]
        need("vlans" not in result, "vlan")
        result["vlans"] = value if isinstance(value, list) else [value]
    if "interface" in result:
        interface = result["interface"]
        names = binding.get("interfaces", {})
        if names or isinstance(interface, str):
            if str(interface) not in names:
                return None
            result["interface"] = names[str(interface)]
    views._scope(
        dict(section=0, interface=0, link_interface=None, vlans=[], tunnel_path=[]) | result
    )
    return result


def observation(raw, origin, request, bindings, map_sha):
    ark = request["system"] == "arkime"
    supported = (ark and request["version"] == "7" and request["log"] == "sessions") or (
        request["system"] == "zeek"
        and request["version"] == "1"
        and request["log"] in ("conn", "modbus")
    )
    need(isinstance(raw, dict), "observation")
    mapped = (ARKIME if ark else ZEEK) | SHARED
    fields = {
        k: dict(value=v, status="unsupported" if not supported or k not in mapped else "mapped")
        for k, v in raw.items()
    }
    item = dict(
        schema=OBSERVATION,
        origin=origin,
        snapshot=request["snapshot"],
        fields=fields,
        candidates=[],
        unscoped_suggestions=[],
        excluded={},
        status="unsupported",
        reason="unsupported_format",
        claim="external",
        basis=None,
    )
    if not supported:
        return item
    if ark:
        row = next(arkime.records([raw]))
        sensor = row.get("node", row.get("sensor", request.get("sensor")))
        first, last = row["firstPacket"], row["lastPacket"]
        start, end, precision = first * 10**6, last * 10**6, 10**6
        times = dict(first=raw["firstPacket"], last=raw["lastPacket"])
        proto = {6: "tcp", 17: "udp"}.get(row["ipProtocol"])
        endpoints = [_endpoint(row[k + ".ip"], row[k + ".port"]) for k in ("source", "destination")]
        count = row.get("network.packets")
        community = row.get("network.community_id", row.get("community_id"))
    else:
        row = raw
        _text(row["uid"])
        sensor = row.get("sensor", request.get("sensor"))
        start, precision = _seconds(row["ts"])
        duration, step = _seconds(row["duration"]) if "duration" in row else (0, 0)
        end = start + duration
        precision = max(precision, step)
        times = dict(ts=row["ts"], duration=row.get("duration"))
        proto = row.get("proto", "tcp" if request["log"] == "modbus" else None)
        endpoints = [
            _endpoint(row["id." + side + "_h"], row["id." + side + "_p"])
            for side in ("orig", "resp")
        ]
        count = None
        if "orig_pkts" in row and "resp_pkts" in row:
            counts = [row[k] for k in ("orig_pkts", "resp_pkts")]
            need(all(type(n) is int and n >= 0 for n in counts), "count")
            count = sum(counts)
        community = row.get("community_id")
    if proto not in ("tcp", "udp"):
        return dict(item, reason="unsupported_transport")
    if community is not None:
        _text(community)
    need(count is None or (type(count) is int and count >= 0), "count")
    need(type(row.get("packets_retained", True)) is bool, "packets_retained")
    binding = bindings.get(_text(sensor), {}) if sensor is not None else {}
    scope = _scope(row, binding)
    if scope is None and not binding:
        partial = dict(row, scope=dict(row.get("scope", {})))
        partial.pop("interface", None)
        partial["scope"].pop("interface", None)
        scope = _scope(partial, binding)
    basis = dict(
        sensor=sensor,
        capture_point=binding.get("capture_point"),
        scope=scope,
        transport=proto,
        endpoints=sorted(endpoints, key=canonical),
        community_id=community,
        raw_time=times,
        first_timestamp_ns=str(start),
        last_timestamp_ns=str(end),
        precision_ns=str(precision),
        tolerance_ns=request.get("tolerance_ns", 0),
        packet_count=count,
        sensor_map_sha256=map_sha,
    )
    item.update(basis=basis, status="no_candidate", reason=None)
    if scope is None and binding:
        item["reason"] = "interface_unmapped"
    elif row.get("packets_retained") is False:
        item["reason"] = "packets_not_retained"
    return item


def _index(inputs):
    index = defaultdict(list)
    size = 0
    for key, data in sorted(inputs.items()):
        for _, row in sorted(semantic_search.sessions(data).items()):
            size += len(canonical(row))
            if size > MAX_DOC:
                raise Problem("interop_limit", "sessions", "reduce_input")
            endpoints = sorted([row["initiator"], row["responder"]], key=canonical)
            index[digest([row["transport"], endpoints])].append((key, row))
    return index


def _match(workspace, inputs, index, bindings, item, limits, known_point):
    if item["reason"]:
        return
    basis = item["basis"]
    binding = bindings.get(basis["sensor"], {})
    mapped = basis["capture_point"]
    valid = {
        k
        for k, v in inputs.items()
        if all(
            v["entry"][f] == binding[f]
            for f in ("capture_point", "epoch", "revision")
            if f in binding
        )
    }
    excluded = Counter()
    for key, row in index[digest([basis["transport"], basis["endpoints"]])]:
        limits.comparisons += 1
        limits.check("comparisons", limits.comparisons)
        if key not in valid:
            excluded[
                "outside_snapshot"
                if inputs[key]["entry"]["capture_point"] == mapped
                else "capture_point_mismatch"
            ] += 1
            continue
        data = inputs[key]
        point = data["entry"]["capture_point"]
        unknown = int(row["packets_without_timestamp"]) > 0 or any(
            row[f] is None for f in ("first_timestamp_ns", "last_timestamp_ns")
        )
        local = dict(row, capture_point=point)
        if unknown:
            local.update(first_timestamp_ns=None, last_timestamp_ns=None)
        reason = zeek_scope.mismatch(
            local, basis, int(basis["precision_ns"]) - 1 + basis["tolerance_ns"]
        )
        if reason:
            excluded[reason] += 1
            continue
        choices = item["candidates"] if mapped else item["unscoped_suggestions"]
        limits.check("candidates", len(choices) + 1)
        count = sum(map(int, row["packets"].values()))
        match = dict(
            session=row["identity"],
            input=key,
            capture_point=point,
            scope=row["scope"],
            first_timestamp_ns=row["first_timestamp_ns"],
            last_timestamp_ns=row["last_timestamp_ns"],
            time="time_unresolved" if unknown else "overlap",
            packets=count,
            count="not_stated"
            if basis["packet_count"] is None
            else "count_differs"
            if count != basis["packet_count"]
            else "same_count",
        )
        if mapped:
            match["link"] = link(
                workspace,
                item["snapshot"],
                key,
                data,
                row,
                dict(external=basis, origin=item["origin"], local=match.copy()),
            )
        choices.append(match)
    item["excluded"] = dict(excluded)
    if not mapped:
        item["reason"] = "sensor_unmapped"
    elif item["candidates"]:
        item["status"] = "linked" if len(item["candidates"]) == 1 else "ambiguous"
    elif not valid and known_point(mapped):
        item["reason"] = "outside_snapshot"
    elif excluded["community_id_disagrees"]:
        item["reason"] = "community_id_disagrees"
    else:
        item["reason"] = "capture_not_imported"


def _parse(raw):
    return saved_log(raw, MAX_DOC, str)


def ingest(workspace, inputs, request, limits):
    need(
        request.keys()
        <= {
            "snapshot",
            "path",
            "system",
            "version",
            "log",
            "sensor",
            "sensor_map",
            "tolerance_ns",
            "limits",
        },
        "request",
    )
    tolerance = request.get("tolerance_ns", 0)
    need(type(tolerance) is int and 0 <= tolerance <= 86_400_000_000_000, "tolerance_ns")
    bindings = validate(request["sensor_map"])
    source = confined(workspace.capture_root, request["path"])
    need(source.is_file(), "path")
    with source.open("rb") as stream:
        raw = stream.read(limits.max["file_bytes"] + 1)
    limits.check("file_bytes", len(raw))
    origin = {k: _text(request[k]) for k in ("system", "version", "log")}
    origin["sha256"] = hashlib.sha256(raw).hexdigest()
    if request["system"] == "arkime":
        obj = _parse(raw)
        rows = obj["data"] if isinstance(obj, dict) else obj
        need(isinstance(rows, list), "records")
    else:
        rows = (_parse(line) for line in io.BytesIO(raw) if line.strip())
    map_sha = digest(request["sensor_map"])
    current = None

    def known_point(point):
        nonlocal current
        if any(d["entry"]["capture_point"] == point for d in inputs.values()):
            return True
        if current is None:
            current = [
                workspace.repo.dataset(v)["entry"]["capture_point"]
                for v in workspace.repo.load()["inputs"].values()
            ]
        return point in current

    index = _index(inputs)
    results = []
    for n, row in enumerate(rows, 1):
        limits.check("records", n)
        item = observation(row, dict(origin, position=n), request, bindings, map_sha)
        _match(workspace, inputs, index, bindings, item, limits, known_point)
        limits.charge(item)
        results.append(item)
    need(results, "records")
    result = dict(
        snapshot=request["snapshot"], sensor_map=request["sensor_map"], observations=results
    )
    body = canonical(result)
    limits.check("output_bytes", len(body))
    decode_json(body, MAX_DOC)
    return dict(result, **publish(workspace, "observations", ".json", body, limits))
