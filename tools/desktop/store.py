"""Bounded indexed queries used by both the browser UI and tests."""

from __future__ import annotations

import hashlib
import json
import operator
import re
import sqlite3
import threading
from contextlib import contextmanager
from dataclasses import dataclass
from pathlib import Path

from tools.evidence.common import InvalidEvidence, signed, time_key
from tools.evidence.index import SCHEMA

from . import archive_pin, compact, snapshots
from .observed_protocols import protocol_statistics

MAX_ROWS = 200
MAX_FIELD_SCAN = 1000
# Reserve the page metadata within the desktop's 8 MiB HTTP response budget.
MAX_FIELD_BYTES = (8 << 20) - 128
_ORDER = {"lt": operator.lt, "le": operator.le, "gt": operator.gt, "ge": operator.ge}


def initialize(path, *, archive=False):
    db = sqlite3.connect(path)
    db.execute("PRAGMA journal_mode=WAL")
    db.execute("PRAGMA synchronous=FULL")
    db.execute("PRAGMA foreign_keys=ON")
    db.execute("PRAGMA trusted_schema=OFF")
    db.execute("PRAGMA cache_size=-8192")
    db.execute("PRAGMA mmap_size=0")
    db.execute("PRAGMA temp_store=FILE")
    try:
        db.executescript("BEGIN;\n" + (compact.SCHEMA if archive else SCHEMA) + "\nCOMMIT;")
    except sqlite3.Error:
        db.close()
        raise
    return db


def connect(path, *, immutable=False):
    path = Path(path).resolve(strict=True)
    flags = "?mode=ro&immutable=1" if immutable else "?mode=ro"
    db = sqlite3.connect(path.as_uri() + flags, uri=True, timeout=1)
    db.execute("PRAGMA trusted_schema=OFF")
    db.setlimit(sqlite3.SQLITE_LIMIT_LENGTH, 32 << 20)
    db.execute("PRAGMA query_only=ON")
    db.execute("PRAGMA cache_size=-8192")
    _limit_work(db)
    return db


def _limit_work(db):
    """Give one query group a fixed SQLite VM instruction allowance."""
    steps = 0

    def budget():
        nonlocal steps
        steps += 1
        return steps > 3000

    db.set_progress_handler(budget, 1000)


class ArchiveReader:
    """One verified private image per manager. Live prefixes still use the WAL."""

    MAX_BYTES = 64 << 20

    def __init__(self):
        self.lock = threading.Lock()
        self.key = self.db = None

    def close(self):
        with self.lock:
            self._discard()

    def _discard(self):
        if self.db is not None:
            self.db.close()
            self.key = self.db = None

    def _key(self, path, proof):
        if proof is None:
            return None
        stamp = snapshots.identity(path)
        if stamp is None or stamp.size > self.MAX_BYTES:
            return None
        log = None
        if (
            not proof.get("database_sha256")
            and (proof.get("archive") or {}).get("format") != "desktop.events.v2"
        ):
            try:
                log = snapshots.identity(path.parent / "events.ndjson")
            except OSError:
                return None
            if log is None:
                return None
        return path, stamp, log, proof

    @contextmanager
    def open(self, path):
        proof = archive_pin.completed(path)
        key = self._key(path, proof)
        if key is None:
            with _open_file(path, proof) as db:
                yield db
            return
        with self.lock:
            if self._key(path, archive_pin.completed(path)) != key:
                raise InvalidEvidence("archive changed while waiting for reader")
            if self.key != key:
                self._discard()
                with _open_file(path, proof) as source:
                    source.set_progress_handler(None, 0)
                    self.db = snapshots.copy_database(source)
                self.db.setlimit(sqlite3.SQLITE_LIMIT_LENGTH, 32 << 20)
                try:
                    if self._key(path, archive_pin.completed(path)) != key:
                        raise InvalidEvidence("archive changed during admission")
                except BaseException:
                    self._discard()
                    raise
                self.key = key
            try:
                _limit_work(self.db)
                self.db.execute("BEGIN")
                yield self.db
            finally:
                self.db.set_progress_handler(None, 0)
                self.db.rollback()
                self.db.text_factory = str


@dataclass(frozen=True)
class ArchiveTarget:
    path: Path
    reader: ArchiveReader


@contextmanager
def read_db(path):
    if isinstance(path, ArchiveTarget):
        with path.reader.open(path.path) as db:
            yield db
        return
    path = Path(path)
    with _open_file(path, archive_pin.completed(path)) as db:
        yield db


@contextmanager
def _open_file(path, proof):
    db = connect(path) if proof is None else connect(path, immutable=True)
    try:
        db.execute("BEGIN")
        if proof is not None:
            db.set_progress_handler(None, 0)
            archive_pin.verify_read(db, path, proof)
            _limit_work(db)
        yield db
    finally:
        db.close()


def recover_prefix(folder):
    """Read the last committed batch, including any prefix still in the WAL."""
    path = folder / archive_pin.OLD
    if not path.exists():
        return {}
    with read_db(path) as db:
        row = db.execute("SELECT value FROM meta WHERE key='prefix'").fetchone()
        if row:
            prefix = json.loads(row[0])
            keys = ("events", "packets", "committed_log_bytes")
            if any(type(prefix.get(k)) is not int or prefix[k] < 0 for k in keys):
                raise InvalidEvidence("invalid committed prefix")
            return {k: str(prefix[k]) for k in keys}
        # Older jobs predate the transactional cursor. Their log may include
        # uncommitted lines, so only the database can supply the counts.
        events, packets = db.execute(
            "SELECT (SELECT count(*) FROM events), (SELECT count(*) FROM packets)"
        ).fetchone()
        return dict(events=str(events), packets=str(packets))


def decimal(value):
    if (
        not isinstance(value, str)
        or not value.isascii()
        or not value.isdecimal()
        or len(value) > 20
    ):
        raise ValueError("decimal cursor required")
    n = int(value)
    if not 0 <= n < 1 << 64:
        raise ValueError("cursor outside u64")
    return str(n)


def _field_predicate(filters):
    """Validate a single event.data path and its comparison before opening the index."""
    if "field" not in filters:
        if "op" in filters or "value" in filters:
            raise ValueError("field required for comparison")
        return None
    field = filters["field"]
    if (
        not isinstance(field, str)
        or len(field) > 128
        or not re.fullmatch(r"[A-Za-z0-9_-]+(?:\.[A-Za-z0-9_-]+){0,7}", field)
    ):
        raise ValueError("invalid event data field path")
    parts = [(p, int(p) if p.isdecimal() else None) for p in field.split(".")]
    op = filters.get("op", "exists")
    value = filters.get("value")
    if not isinstance(op, str) or op not in ("exists", "eq", "ne", "contains", *_ORDER):
        raise ValueError("unknown field comparison")
    if op == "exists":
        if "value" in filters:
            raise ValueError("exists takes no value")
    elif not isinstance(value, str) or len(value) > 128:
        raise ValueError("field value must be a string of at most 128 characters")
    if op in _ORDER:
        value = signed(value)

    def matches(item):
        for part, index in parts:
            if isinstance(item, dict) and part in item:
                item = item[part]
            elif isinstance(item, list) and index is not None and index < len(item):
                item = item[index]
            else:
                return False
        if op == "exists":
            return True
        if type(item) not in (str, int, bool):
            return False
        text = item if isinstance(item, str) else json.dumps(item)
        if op == "eq":
            return text == value
        if op == "ne":
            return text != value
        if op == "contains":
            return value in text
        # A heterogeneous field can contain non-numeric labels in other events.
        if len(text) > 40:
            return False
        try:
            return _ORDER[op](signed(text), value)
        except InvalidEvidence:
            return False

    return matches


def query(path, filters=None):
    """Page through indexed candidates, optionally filtering their event.data fields.

    Time bounds are inclusive and apply to a contributing packet. With a field,
    next advances past every examined candidate, including misses.
    has_more means more candidates remain, even when this page has no matches.
    """
    f = filters or {}
    allowed = {
        "after",
        "limit",
        "kind",
        "status",
        "protocol",
        "session",
        "frame",
        "ip",
        "port",
        "start_ns",
        "end_ns",
        "field",
        "op",
        "value",
    }
    if not isinstance(f, dict) or set(f) - allowed:
        raise ValueError("unknown filter")
    matches = _field_predicate(f)
    limit = f.get("limit", MAX_ROWS)
    if isinstance(limit, str):
        limit = int(limit)
    if type(limit) is not int or not 1 <= limit <= MAX_ROWS:
        raise ValueError("page size outside 1..200")
    sql = "SELECT e.body FROM events e WHERE e.seq_sort>?"
    args = [decimal(f.get("after", "0")).zfill(20)]
    for key in ("kind", "status", "protocol", "session"):
        value = f.get(key)
        if value:
            if not isinstance(value, str) or len(value) > 128:
                raise ValueError("filter size")
            sql += f" AND e.{key}=?"
            args.append(value)
    if f.get("frame"):
        sql += " AND EXISTS(SELECT 1 FROM event_packets ep WHERE ep.seq=e.seq AND ep.frame=?)"
        args.append(decimal(f["frame"]))
    address = port = None
    if f.get("ip"):
        import ipaddress

        address = str(ipaddress.ip_address(f["ip"]))
    if f.get("port") not in (None, ""):
        port = int(f["port"])
        if not 0 <= port <= 65535:
            raise ValueError("port range")
    if address is not None and port is not None:
        sql += (
            " AND EXISTS(SELECT 1 FROM sessions s WHERE s.session=e.session AND ((s.source_ip=? "
            "AND s.source_port=?) OR (s.destination_ip=? AND s.destination_port=?)))"
        )
        args.extend([address, port, address, port])
    elif address is not None:
        sql += (
            " AND EXISTS(SELECT 1 FROM sessions s WHERE s.session=e.session AND (s.source_ip=? OR "
            "s.destination_ip=?))"
        )
        args.extend([address, address])
    elif port is not None:
        sql += (
            " AND EXISTS(SELECT 1 FROM sessions s WHERE s.session=e.session AND (s.source_port=? "
            "OR s.destination_port=?))"
        )
        args.extend([port, port])
    time_conditions = []
    time_bounds = {}
    for key, op in (("start_ns", ">="), ("end_ns", "<=")):
        text = f.get(key)
        if text not in (None, ""):
            if not isinstance(text, str) or len(text) > 40:
                raise ValueError("time range")
            time_bounds[key] = time_key(text)
            time_conditions.append(f"p.ts_sort{op}?")
            args.append(time_bounds[key])
    if len(time_bounds) == 2 and time_bounds["start_ns"] > time_bounds["end_ns"]:
        raise ValueError("inverted time range")
    if time_conditions:
        sql += (
            " AND EXISTS(SELECT 1 FROM event_packets ep JOIN packets p ON ep.frame=p.frame"
            " WHERE ep.seq=e.seq AND " + " AND ".join(time_conditions) + ")"
        )
    sql += " ORDER BY e.seq_sort LIMIT ?"
    scan_limit = MAX_FIELD_SCAN if matches else limit
    args.append(scan_limit + 1)
    rows = []
    cursor = f.get("after", "0")
    scanned = 0
    remaining = MAX_FIELD_BYTES
    more = False
    with read_db(path) as db:
        reader = compact.Reader(db, max_inflated=272 << 20) if compact.enabled(db) else None
        hot = f.get("field") in compact.HOT
        if reader:
            sql = sql.replace("e.body", compact.LOCATOR + (",e." + f["field"] if hot else ""))
        else:
            db.text_factory = bytes  # Charge UTF-8 bytes before parsing the event.
        for row in db.execute(sql, args):
            # Leave the lookahead candidate for the next page.
            if len(rows) == limit or scanned == scan_limit:
                more = True
                break
            remaining -= row[4] if reader else len(row[0])
            if remaining < len(rows):  # Allow commas between returned events.
                if not scanned:
                    raise ValueError("event exceeds field scan byte budget")
                more = True
                break
            if reader and hot:
                value = {} if row[5] is None else {f["field"]: json.loads(row[5])}
                if not matches(value):
                    cursor = row[0]
                    scanned += 1
                    continue
            event = reader.event(row) if reader else json.loads(row[0])
            cursor = event["sequence"]
            scanned += 1
            if matches is None or matches(event.get("data")):
                rows.append(event)
    page = {"rows": rows, "has_more": more, "next": cursor, "limit": limit}
    if matches:
        page["scanned"] = scanned
    return page


def overview(path):
    with read_db(path) as db:
        first = db.execute(
            "SELECT timestamp_ns FROM packets WHERE ts_sort IS NOT NULL ORDER BY ts_sort LIMIT 1"
        ).fetchone()
        last = db.execute(
            "SELECT timestamp_ns FROM packets WHERE ts_sort IS NOT NULL ORDER BY ts_sort DESC "
            "LIMIT 1"
        ).fetchone()
        if compact.enabled(db):
            counts, statistics = compact.overview(db)
            return dict(
                protocol_statistics=statistics,
                totals_available=True,
                kinds=counts["kind"],
                states=counts["status"],
                protocols=counts["protocol"],
                first_ns=first[0] if first else None,
                last_ns=last[0] if last else None,
            )
        totals_available = True
        try:
            kinds = dict(db.execute("SELECT kind,COUNT(*) FROM events GROUP BY kind"))
            statuses = dict(db.execute("SELECT status,COUNT(*) FROM events GROUP BY status"))
            protocols = dict(
                db.execute(
                    "SELECT protocol,COUNT(*) FROM events WHERE protocol IS NOT NULL GROUP BY "
                    "protocol ORDER BY protocol LIMIT 100"
                )
            )
        except sqlite3.OperationalError as error:
            if error.sqlite_errorcode != sqlite3.SQLITE_INTERRUPT:
                raise
            kinds, statuses, protocols = {}, {}, {}
            totals_available = False
        # Reserve a separate, bounded pass over the same committed snapshot.
        _limit_work(db)
        statistics = protocol_statistics(db)
    return {
        "protocol_statistics": statistics,
        "totals_available": totals_available,
        "kinds": kinds,
        "states": statuses,
        "protocols": protocols,
        "first_ns": first[0] if first else None,
        "last_ns": last[0] if last else None,
    }


def detail(path, sequence):
    sequence = decimal(sequence)
    with read_db(path) as db:
        reader = compact.Reader(db, max_inflated=272 << 20) if compact.enabled(db) else None
        columns = compact.LOCATOR if reader else "e.body"
        row = db.execute(f"SELECT {columns} FROM events e WHERE seq=?", (sequence,)).fetchone()
        if row is None:
            raise ValueError("event not found")
        event = reader.event(row) if reader else json.loads(row[0])
        parents = [
            x[0]
            for x in db.execute("SELECT target FROM relations WHERE seq=? LIMIT 201", (sequence,))
        ]
        children = [
            x[0]
            for x in db.execute("SELECT seq FROM relations WHERE target=? LIMIT 201", (sequence,))
        ]
        spans = [
            dict(zip(("frame", "packet_start", "start", "end"), x, strict=True))
            for x in db.execute(
                (
                    "SELECT frame,packet_start,start,end FROM spans WHERE seq=? ORDER BY ordinal "
                    "LIMIT 257"
                ),
                (sequence,),
            )
        ]
    return {
        "event": event,
        "parents": parents[:200],
        "children": children[:200],
        "spans": spans[:256],
        "truncated": len(parents) > 200 or len(children) > 200 or len(spans) > 256,
    }


def packet_bytes(path, source, frame, start=0, count=256):
    frame = decimal(frame)
    if type(start) is not int or type(count) is not int or start < 0 or not 1 <= count <= 4096:
        raise ValueError("hex viewport bounds")
    with read_db(path) as db:
        row = db.execute(
            "SELECT data_offset,caplen,sha256 FROM packets WHERE frame=?", (frame,)
        ).fetchone()
    if row is None:
        raise ValueError("packet not found")
    offset, length, digest = row
    if length > 1024 * 1024 or start > length:
        raise ValueError("packet length/range budget")
    with Path(source).open("rb") as file:
        file.seek(int(offset))
        raw = file.read(length)
    if len(raw) != length or hashlib.sha256(raw).hexdigest() != digest:
        raise ValueError("packet/source changed; bytes not trusted")
    return {
        "frame": frame,
        "packet_start": str(start),
        "source_start": str(int(offset) + start),
        "captured_length": str(length),
        "hex": raw[start : start + count].hex(),
        "packet_sha256": digest,
        "packet_hash_checked": True,
    }


def reverse(path, frame, start, end, after="0"):
    frame = decimal(frame)
    after = decimal(after)
    if type(start) is not int or type(end) is not int or not 0 <= start < end <= 1024 * 1024:
        raise ValueError("source range")
    with read_db(path) as db:
        reader = compact.Reader(db, max_inflated=272 << 20) if compact.enabled(db) else None
        columns = compact.LOCATOR if reader else "e.body"
        rows = []
        remaining = MAX_FIELD_BYTES
        for row in db.execute(
            f"SELECT DISTINCT e.seq_sort,{columns} FROM spans s JOIN events e ON s.seq=e.seq "
            "WHERE s.frame=? AND s.packet_start<? AND s.packet_start+(s.end-s.start)>? "
            "AND e.seq_sort>? ORDER BY e.seq_sort LIMIT 201",
            (frame, end, start, after.zfill(20)),
        ):
            remaining -= row[5] if reader else len(row[1].encode())
            if len(rows) == 200 or remaining < len(rows):
                if not rows:
                    raise ValueError("event exceeds reverse byte budget")
                return {"rows": rows, "has_more": True}
            rows.append(reader.event(row[1:]) if reader else json.loads(row[1]))
    return {"rows": rows, "has_more": False}


def timeline(path, after="0", maximum=10000, bins=60):
    after = decimal(after)
    if not 1 <= maximum <= 10000 or not 1 <= bins <= 120:
        raise ValueError("timeline budget")
    with read_db(path) as db:
        rows = list(
            db.execute(
                (
                    "SELECT frame,timestamp_ns FROM packets WHERE frame_sort>? ORDER BY "
                    "frame_sort LIMIT ?"
                ),
                (after.zfill(20), maximum + 1),
            )
        )
    more = len(rows) > maximum
    rows = rows[:maximum]
    known = [int(t) for _, t in rows if t is not None]
    if not known:
        return {
            "buckets": [],
            "unknown": len(rows),
            "has_more": more,
            "next": rows[-1][0] if rows else after,
            "scope": "bounded_packet_page",
        }
    lo, hi = min(known), max(known)
    width = max(1, (hi - lo + bins) // bins)
    counts = [0] * bins
    for n in known:
        counts[min(bins - 1, (n - lo) // width)] += 1
    return {
        "buckets": [{"start_ns": str(lo + i * width), "count": n} for i, n in enumerate(counts)],
        "unknown": len(rows) - len(known),
        "has_more": more,
        "next": rows[-1][0] if rows else after,
        "scope": "bounded_packet_page",
        "clock_reversals_preserved_in_source": True,
    }
