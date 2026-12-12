"""Bounded packet pages with frame-local links to native observations."""

import ipaddress
import re

from .store import decimal, read_db

SCAN = 1024
PAGE = 150


def _filters(text):
    if not isinstance(text, str) or len(text) > 256:
        raise ValueError("display filter exceeds 256 characters")
    result = {}
    for token in text.lower().split():
        key, sep, value = token.partition(":")
        if not sep:
            key, value = "proto", key
        if key in result:
            raise ValueError("use each display filter once")
        if key in {"ip", "src", "dst"}:
            value = str(ipaddress.ip_address(value))
        elif key in {"session", "frame", "port"}:
            value = decimal(value)
            if key == "port" and int(value) > 65535:
                raise ValueError("port outside 0–65535")
        elif key != "proto" or not re.fullmatch(r"[a-z0-9._-]{1,48}", value):
            raise ValueError("use a protocol, ip:, src:, dst:, port:, frame: or session:")
        result[key] = value
    return result


def _matches(f, network):
    if f.get("session") and f["session"] != network["session"]:
        return False
    for key, field in (("src", "source_ip"), ("dst", "destination_ip")):
        if key in f and f[key] != network[field]:
            return False
    if "ip" in f or "port" in f:
        return any(
            ("ip" not in f or f["ip"] == network[side + "_ip"])
            and ("port" not in f or f["port"] == str(network[side + "_port"]))
            for side in ("source", "destination")
        )
    return True


# Read narrow scalars even when the linked semantic record is several MiB.
_LINKS = """
SELECT e.seq,e.kind,e.protocol,e.session,
       json_extract(e.body,'$.data.transport'),
       json_extract(e.body,'$.data.source_ip'),json_extract(e.body,'$.data.source_port'),
       json_extract(e.body,'$.data.destination_ip'),json_extract(e.body,'$.data.destination_port'),
       json_extract(e.body,'$.data.role'),json_extract(e.body,'$.data.function'),
       json_extract(e.body,'$.data.transaction_id')
FROM event_packets ep JOIN events e ON e.seq=ep.seq
WHERE ep.frame=? AND e.kind IN ('network.observed','protocol.message')
ORDER BY e.seq_sort LIMIT 257
"""


def _describe(db, packet, f):
    frame, stamp, size, original, link, interface, section = packet
    observations = db.execute(_LINKS, (frame,)).fetchall()
    if len(observations) > 256:
        raise ValueError("frame exceeds the 256 observation limit")
    networks = []
    messages = []
    for seq, kind, protocol, session, transport, src, sp, dst, dp, role, func, tx in observations:
        if kind == "network.observed":
            networks.append(
                dict(
                    seq=seq,
                    session=session,
                    transport=transport,
                    source_ip=src,
                    source_port=sp,
                    destination_ip=dst,
                    destination_port=dp,
                )
            )
        else:
            messages.append(
                dict(
                    seq=seq,
                    protocol=protocol,
                    session=session,
                    role=role,
                    function=func,
                    transaction=tx,
                )
            )
    proto = f.get("proto")
    for net in networks or [None]:
        if net is None and f.keys() & {"session", "ip", "src", "dst", "port"}:
            continue
        if net and not _matches(f, net):
            continue
        linked = [m for m in messages if not net or m["session"] == net["session"]]
        if proto and proto != (net or {}).get("transport"):
            linked = [m for m in linked if m["protocol"] == proto]
            if not linked:
                continue
        return dict(
            frame=frame,
            ns=stamp,
            size=size,
            original=original,
            link=link,
            interface=interface,
            section=section,
            network=net,
            messages=linked[:8],
            message_count=len(linked),
            network_count=len(networks),
        )
    return None


def page(path, params):
    """The cursor advances over examined frames, even on an empty filtered page."""
    if set(params) - {"filter", "after", "start_ns", "end_ns"}:
        raise ValueError("unknown frame filter")
    f = _filters(params.get("filter", ""))
    after = decimal(params.get("after", "0"))
    where = "frame_sort > ?"
    args = [after.zfill(20)]
    if "frame" in f:
        where += " AND frame=?"
        args.append(f["frame"])
    bounds = {}
    for key in ("start_ns", "end_ns"):
        if key in params:
            if not re.fullmatch(r"-?[0-9]{1,39}", params[key]):
                raise ValueError("invalid time")
            bounds[key] = int(params[key])
    if len(bounds) == 2 and bounds["start_ns"] > bounds["end_ns"]:
        raise ValueError("inverted time range")

    with read_db(path) as db:
        db.execute("BEGIN")
        records = db.execute(
            "SELECT frame,timestamp_ns,caplen,original_length,link_type,interface,section "
            "FROM packets WHERE " + where + " ORDER BY frame_sort LIMIT ?",
            (*args, SCAN + 1),
        ).fetchall()
        first = db.execute(
            "SELECT timestamp_ns FROM packets WHERE ts_sort IS NOT NULL ORDER BY ts_sort LIMIT 1"
        ).fetchone()
        rows = []
        scanned = 0
        for packet in records[:SCAN]:
            after, ns = packet[:2]
            scanned += 1
            if bounds and (
                ns is None
                or ("start_ns" in bounds and int(ns) < bounds["start_ns"])
                or ("end_ns" in bounds and int(ns) > bounds["end_ns"])
            ):
                continue
            row = _describe(db, packet, f)
            if row:
                rows.append(row)
            if len(rows) == PAGE:
                break
    return dict(
        rows=rows,
        next=after,
        has_more=len(records) > scanned,
        scanned=scanned,
        first_ns=first[0] if first else None,
    )
