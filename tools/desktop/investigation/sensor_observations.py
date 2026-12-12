"""Extract comparisons from verified local records and independently built Modbus bundles."""

import hashlib
import struct
from collections import Counter, defaultdict
from ipaddress import ip_address
from pathlib import Path
from tempfile import TemporaryDirectory

from tools.evidence.containers import Reader

from . import case_writer, drilldown, quality, quality_frames, quality_headers, replay
from .common import MAX_BYTES, Problem, canonical, digest
from .sensor_groups import normalize


def _verify(ok):
    if not ok:
        raise Problem("identity_mismatch", "sensor_record", "restore_dependency")


def _segment(packet, row, exact):
    """Hash only a complete, direct IP datagram or transport payload.

    The index decides membership, endpoints and scope. Decline layouts that
    would require reassembly, tunnel interpretation or guessing at cut bytes.
    """
    if row["scope"]["tunnel_path"]:
        return None
    raw = packet.data
    pos = {1: 14, 113: 16, 276: 20, 101: 0, 228: 0, 229: 0, 0: 4, 108: 4}.get(packet.link)
    if pos is None or len(raw) < pos + 20:
        return None
    if packet.link in (1, 113, 276):
        kind = raw[:2] if packet.link == 276 else raw[pos - 2 : pos]
        while kind in (b"\x81\x00", b"\x88\xa8", b"\x91\x00"):
            pos += 4
            kind = raw[pos - 2 : pos]
        if kind not in (b"\x08\x00", b"\x86\xdd"):
            return None
    ip = raw[pos:]
    if len(ip) >= 20 and ip[0] >> 4 == 4:
        size = 4 * (ip[0] & 15)
        end = int.from_bytes(ip[2:4], "big")
        if size < 20 or int.from_bytes(ip[6:8], "big") & 0xBFFF:
            return None
        proto, src, dst = ip[9], ip[12:16], ip[16:20]
    elif len(ip) >= 40 and ip[0] >> 4 == 6:
        size = 40
        end = 40 + int.from_bytes(ip[4:6], "big")
        proto, src, dst = ip[6], ip[8:24], ip[24:40]
    else:
        return None
    if end > len(ip) or proto not in (6, 17) or end < size + (20 if proto == 6 else 8):
        return None
    body = ip[size:end]
    ports = struct.unpack_from(">HH", body)
    endpoints = [
        dict(address=str(ip_address(addr)), port=port)
        for addr, port in zip((src, dst), ports, strict=True)
    ]
    pair = [row["initiator"], row["responder"]]
    _verify(proto == row["protocol"] and endpoints in (pair, pair[::-1]))
    if proto == 6:
        offset = (body[12] >> 4) * 4
        if not 20 <= offset <= len(body):
            return None
        seq, ack = struct.unpack_from(">II", body, 4)
        fields = dict(sequence=seq, acknowledgement=ack, flags=((body[12] & 1) << 8) + body[13])
    else:
        offset = 8
        length = int.from_bytes(body[4:6], "big")
        if not 8 <= length <= len(body):
            return None
        fields = dict(udp_length=length)
        body = body[:length]
    content = ip[:end] if exact else body[offset:]
    return dict(source=endpoints[0], destination=endpoints[1], **fields), hashlib.sha256(
        content
    ).hexdigest()


def _frames(data, budget):
    """The receipt pins both session assignment and range-index.v1."""
    for obj in data["objects"]:
        if obj["status"] == "gap":
            continue
        n = obj["member"]
        receipt, _, files = quality_frames._artifacts(data, obj)
        owner = {}
        for row in quality_frames._lines(
            files["sessions.ndjson"], "session-segment" if n else "session-record"
        ):
            start = int(row["frames"]["offset"])
            for offset in range(start, start + int(row["frames"]["count"])):
                (frame,) = struct.unpack_from("<Q", files["session-frames.bin"], offset * 8)
                owner[frame] = row
        path = data["directory"] / "sources" / f"{n}.pcap"
        total = hashlib.sha256()
        index = files["range-index.bin"]
        with path.open("rb") as stream:
            for record in Reader(stream, packet_limit=MAX_BYTES, interface_limit=16384).records():
                budget.check()
                total.update(record.raw)
                p = record.packet
                if p is None:
                    continue
                slot = quality_headers._PACKET
                frame, at, size, offset, _, _, sha = slot.unpack_from(
                    index, 10 + (p.frame - 1) * slot.size
                )
                _verify(
                    (frame, at, size, offset, sha)
                    == (
                        p.frame,
                        p.record_offset,
                        len(record.raw),
                        p.data_offset - p.record_offset,
                        hashlib.sha256(record.raw).digest(),
                    )
                )
                origin = dict(
                    member=n,
                    frame=str(frame),
                    record_offset=str(at),
                    record_sha256=sha.hex(),
                    source_sha256=obj["sha256"],
                    receipt_sha256=receipt,
                )
                meta = p.row()
                yield (
                    owner.get(frame),
                    p,
                    origin,
                    {
                        key: meta[key]
                        for key in ("ticks", "resolution", "offset_seconds", "timestamp_ns")
                    },
                )
        _verify(total.hexdigest() == obj["sha256"])


def _transactions(workspace, snapshot, data, session):
    # Produce the same bundle a case can cite, without mutating the replay cache.
    pin = digest(snapshot)
    with TemporaryDirectory(dir=workspace.repo.path) as folder:
        out = Path(folder) / "export"
        out.mkdir()
        manifest = drilldown.export(workspace.native, data, session, pin, out)
        indexes = {
            r["member"]: data["directory"] / data["runs"][str(r["member"])] / "range-index.bin"
            for r in manifest["pins"]["receipts"]
            if r["source_sha256"]
        }
        bundles = case_writer.build(
            workspace.native,
            out,
            pin,
            indexes,
            replay.model(workspace.repo, snapshot),
            point=data["entry"]["capture_point"],
        )
    for bundle in bundles:
        if bundle["protocol"] != "modbus":
            continue
        refs = {r["sha256"]: r for r in bundle["references"]}
        roles = defaultdict(list)
        origins = defaultdict(set)
        for field in bundle["fields"]:
            role = field["role"]
            if role in ("request", "response"):
                roles[role].append([field["name"], field["value"], field["status"]])
                for key in field["witnesses"]:
                    ref = refs[key]
                    origins[role].add((ref["member"], int(ref["frame"])))
        primary = roles.get("request") or roles.get("response") or []
        key = {
            name: value
            for name, value, status in primary
            if name in ("transaction_id", "unit_id", "function") and status == "observed"
        }
        if len(key) != 3 or not all(origins.get(role) for role in roles):
            continue
        yield key, {r: digest(v) for r, v in roles.items()}, origins, bundle


def collect(workspace, snapshot, key, data, basis, aliases, clock, budget):
    entry = data["entry"]
    point = entry["capture_point"]
    report = quality.build(workspace, snapshot, data)
    budget.retain(report)
    rows = []
    sessions = defaultdict(list)
    extents = []
    excluded = Counter()
    conversations = {}
    related = defaultdict(list)
    for row, packet, origin, stamp in _frames(data, budget):
        interval, _ = normalize(clock, [stamp])
        if interval:
            extents.extend([int(interval["start_ns"]), int(interval["end_ns"])])
        if not row:
            excluded["unassigned"] += 1
            continue
        fields = None
        if basis in ("ip_packet_exact", "transport_segment"):
            fields = _segment(packet, row, basis == "ip_packet_exact")
            if not fields:
                excluded["unsupported_or_incomplete_packet"] += 1
        budget.retain([origin, stamp, fields])
        sessions[row["identity"]].append((row, origin, stamp, fields))
    for session, items in sorted(sessions.items()):
        budget.check()
        s = items[-1][0]
        scope = s["scope"]
        scope_key = aliases.get((point, digest(scope)), digest(scope))
        endpoints = sorted([s["initiator"], s["responder"]], key=canonical)
        conversation = digest([scope_key, s["protocol"], endpoints])
        conversations[conversation] = scope
        related[conversation].append(session)
        base = dict(
            capture_point=point,
            epoch=entry["epoch"],
            revision=entry["revision"],
            receipts_sha256=entry["receipts_sha256"],
            link=dict(input=key, session=session, snapshot=digest(snapshot)),
            conversation=conversation,
            scope=scope,
            endpoints=endpoints,
            transport=s["transport"],
        )
        times = [item[2] for item in items]
        extent, _ = normalize(clock, times)

        def emit(origin, stamps, fields, content, *, base=base, extent=extent, **extra):
            aligned, issue = normalize(clock, stamps)
            member = dict(
                **base,
                origin=origin,
                raw=stamps,
                normalized=aligned,
                time_status=issue,
                session_interval=extent,
                key=fields,
                key_sha256=digest([base["conversation"], fields]),
                content_sha256=content,
                **extra,
            )
            member["id"] = digest(member)
            budget.retain(member)
            rows.append(member)

        if basis == "session":
            fields = dict(community_id=s["community_id"])
            emit(items[0][1], times, fields, digest(fields))
        elif basis == "transaction":
            if s["transport"] != "tcp":
                excluded["non_tcp_session"] += 1
                continue
            coordinates = {(o["member"], int(o["frame"])): (o, t) for _, o, t, _ in items}
            count = 0
            for fields, roles, origins, bundle in _transactions(workspace, snapshot, data, session):
                budget.check()
                count += 1
                witnesses = sorted(set.union(*origins.values()))
                origin = coordinates[witnesses[0]][0]
                raw = [coordinates[k][1] for k in witnesses]
                response, _ = normalize(
                    clock, [coordinates[k][1] for k in sorted(origins.get("response", ()))]
                )
                emit(
                    origin,
                    raw,
                    fields,
                    digest(roles),
                    roles=roles,
                    response_interval=response,
                    transaction=bundle["transaction"],
                    flow=bundle["flow"],
                    bundle_sha256=bundle["bundle_sha256"],
                    pairing=bundle["pairing"],
                    witnesses=[coordinates[k][0] for k in witnesses],
                )
            if count == 0:
                excluded["no_comparable_modbus_transaction"] += 1
        else:
            for _, origin, stamp, fields in items:
                if fields:
                    emit(origin, [stamp], *fields)
    rows.sort(key=lambda r: (r["origin"]["member"], int(r["origin"]["frame"]), r["id"]))
    evidence = dict(
        entry=entry,
        input=key,
        quality_sha256=digest(report),
        excluded=dict(excluded),
        observations=len(rows),
    )
    view = dict(
        rows=report["rows"],
        bin_ns=report["receipt"]["bin_ns"],
        extent=(min(extents), max(extents)) if extents else None,
        conversations=conversations,
        sessions=related,
    )
    return rows, view, evidence
