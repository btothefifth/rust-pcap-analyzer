"""Protocol statistics for a bounded prefix of committed desktop events."""

import json
import sqlite3
from collections import Counter, defaultdict

MAX_EVENTS = 20_000
MAX_LINKS = 20_000
MAX_PROTOCOLS = 100

# Scan the sequence index in order. Filtering by multiple kinds before LIMIT
# can make SQLite sort every matching event, even on a short page.
_EVENTS = """
SELECT seq,kind,protocol,
       CASE WHEN kind='protocol.detection' THEN json_extract(body,'$.data.selected') END,
       CASE WHEN kind='network.observed' AND protocol IS NULL
            THEN json_extract(body,'$.data.transport') END
FROM events ORDER BY seq_sort LIMIT ?
"""
_FRAMES = """
SELECT ep.frame,p.caplen FROM event_packets ep JOIN packets p ON p.frame=ep.frame
WHERE ep.seq=? LIMIT ?
"""


def _protocols(kind, protocol, selected, transport):
    if transport in ("tcp", "udp"):
        return {transport}
    if kind == "protocol.detection" and selected is not None:
        # Native detection events have no top-level protocol. Each selection,
        # including a configured port hint, is a candidate for this event.
        return set(json.loads(selected))
    if kind in ("protocol.message", "protocol.detection", "network.observed") and protocol:
        return {protocol}
    return set()


def protocol_statistics(db):
    """Use the caller's SQLite budget and include only whole events before a cut."""
    counts = defaultdict(Counter)
    frames = defaultdict(dict)
    scanned = 0
    remaining = MAX_LINKS
    partial = False
    try:
        for seq, kind, protocol, selected, transport in db.execute(_EVENTS, (MAX_EVENTS + 1,)):
            if scanned == MAX_EVENTS:
                partial = True
                break
            names = _protocols(kind, protocol, selected, transport)
            if names:
                if len(counts) + len(names - counts.keys()) > MAX_PROTOCOLS:
                    partial = True
                    break
                # Charge a shared frame once per candidate against the work
                # budget, even if another event already referenced that frame.
                limit = remaining // len(names)
                links = list(db.execute(_FRAMES, (seq, limit + 1)))
                if len(links) > limit:
                    partial = True
                    break
                remaining -= len(links) * len(names)
                for name in names:
                    counts[name][kind] += 1
                    frames[name].update((int(frame), size) for frame, size in links)
            scanned += 1
    except sqlite3.OperationalError as error:
        if error.sqlite_errorcode != sqlite3.SQLITE_INTERRUPT:
            raise
        partial = True

    rows = []
    for name, kinds in counts.items():
        packets = frames[name]
        rows.append(
            {
                "protocol": name,
                "messages": kinds["protocol.message"],
                "detections": kinds["protocol.detection"],
                "network": kinds["network.observed"],
                "frames": len(packets),
                "captured_bytes": sum(packets.values()),
                "first_frame": str(min(packets)) if packets else None,
                "last_frame": str(max(packets)) if packets else None,
            }
        )
    rows.sort(key=lambda row: (-row["frames"], row["protocol"]))
    return {"rows": rows, "scanned": scanned, "partial": partial}
