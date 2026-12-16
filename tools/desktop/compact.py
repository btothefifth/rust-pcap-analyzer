"""Desktop event archive. Each committed transaction owns independently readable lines."""

import hashlib
import json
import zlib
from collections import Counter

from tools.evidence.common import InvalidEvidence, canonical
from tools.evidence.index import SCHEMA_TEMPLATE, check_schema

from .observed_protocols import MAX_PROTOCOLS, _protocols

VERSION = 2
WRAPPER = len(b'{"event":,"event_sha256":"","previous_sha256":""}\n') + 128
MAX_BLOCK = 8 << 20
# Each hot value is a canonical JSON scalar or container. SQL NULL denotes absence.
HOT = ("transport", "role", "function", "transaction_id")
SCHEMA = (
    SCHEMA_TEMPLATE.format(
        events="""
CREATE TABLE blocks(id INTEGER PRIMARY KEY, first_seq INTEGER, records INTEGER,
 raw_size INTEGER, digest BLOB, payload BLOB);
CREATE TABLE events(seq TEXT PRIMARY KEY, seq_sort TEXT NOT NULL UNIQUE,
 kind TEXT NOT NULL, status TEXT NOT NULL,session TEXT,direction INTEGER,protocol TEXT,
 block INTEGER REFERENCES blocks(id),
 pos INTEGER, size INTEGER, charge INTEGER,
 transport TEXT, role TEXT, function TEXT, transaction_id TEXT,
 source_ip TEXT,source_port INTEGER,destination_ip TEXT,destination_port INTEGER,
 selected TEXT) WITHOUT ROWID;
CREATE TABLE seen(protocol TEXT, frame INTEGER, PRIMARY KEY(protocol,frame)) WITHOUT ROWID;
CREATE TABLE totals(protocol TEXT PRIMARY KEY, messages INTEGER, detections INTEGER,
 network INTEGER, frames INTEGER, captured_bytes INTEGER, first_frame INTEGER,
 last_frame INTEGER) WITHOUT ROWID;
CREATE TABLE counts(category TEXT, name TEXT, total INTEGER,
 PRIMARY KEY(category,name)) WITHOUT ROWID;
""",
        facts="",
        fact_index="",
    )
    + f"""
CREATE INDEX event_status ON events(status,seq_sort);
PRAGMA user_version={VERSION};
"""
)
FIELDS = """
SELECT seq,kind,protocol,session,json_extract(transport,'$'),source_ip,source_port,
destination_ip,destination_port,json_extract(role,'$'),json_extract(function,'$'),
json_extract(transaction_id,'$') FROM events WHERE seq IN ({})
"""
LOCATOR = "e.seq,e.block,e.pos,e.size,e.charge"


def enabled(db):
    version = db.execute("PRAGMA user_version").fetchone()[0]
    if version not in (0, VERSION):
        raise InvalidEvidence("unknown event archive version")
    return version == VERSION


def _encode_block(first, records, raw, block):
    return first, records, len(raw), hashlib.sha256(raw).digest(), zlib.compress(raw, 1), block


class Writer:
    def __init__(self, db, chain):
        self.db = db
        self.chain = chain
        self.raw = bytearray()
        self.block = 1
        self.records = 0
        self.first = 1
        self.digest = hashlib.sha256()
        self.counts = Counter()
        self.names = set()
        self.pending = None

    def insert(self, e):
        data = e["data"]
        metadata = data.get("metadata")
        if not isinstance(metadata, dict):
            metadata = {}

        def port(side):
            value = data.get(side)
            return metadata.get(side) if value is None else value

        selected = data.get("selected") if e["kind"] == "protocol.detection" else None
        line = self.chain.line
        if len(self.raw) + len(line) > MAX_BLOCK:
            raise InvalidEvidence("archive block size")
        if not self.records:
            self.db.execute("INSERT INTO blocks(id) VALUES (?)", (self.block,))
        self.db.execute(
            "INSERT INTO events VALUES (?,?,?,?,?,?,?,?,?,?,?,?,?,?,?,?,?,?,?,?)",
            (
                e["sequence"],
                e["sequence"].zfill(20),
                e["kind"],
                e["status"],
                e.get("session"),
                e.get("direction"),
                e.get("protocol"),
                self.block,
                len(self.raw),
                len(line),
                self.chain.body_size,
                *(canonical(data[k]).decode() if k in data else None for k in HOT),
                data.get("source_ip"),
                port("source_port"),
                data.get("destination_ip"),
                port("destination_port"),
                canonical(selected).decode() if selected is not None else None,
            ),
        )
        self.digest.update(line)
        self.raw.extend(line)
        self.records += 1

    def observe(self, e, direct):
        kind, protocol, data = e["kind"], e.get("protocol"), e["data"]
        self.counts["kind", kind] += 1
        self.counts["status", e["status"]] += 1
        if protocol:
            self.counts["protocol", protocol] += 1
        if kind not in ("protocol.message", "protocol.detection", "network.observed"):
            return
        selected = data.get("selected") if kind == "protocol.detection" else None
        transport = (
            data.get("transport") if kind == "network.observed" and protocol is None else None
        )
        names = _protocols(
            kind, protocol, json.dumps(selected) if selected is not None else None, transport
        )
        self.names.update(names)
        if len(self.names) > MAX_PROTOCOLS:
            raise InvalidEvidence("protocol summary limit")
        for name in names:
            frames = size = 0
            first = last = None
            if direct is not None:
                links = ((frame, entry[2]) for frame, entry in direct.items())
            else:
                links = self.db.execute(
                    "SELECT ep.frame,p.caplen FROM event_packets ep JOIN packets p "
                    "ON p.frame=ep.frame WHERE ep.seq=?",
                    (e["sequence"],),
                )
            for frame, caplen in links:
                frame = int(frame)
                if self.db.execute(
                    "INSERT OR IGNORE INTO seen VALUES (?,?)", (name, frame)
                ).rowcount:
                    frames += 1
                    size += caplen
                    first = frame if first is None else min(frame, first)
                    last = frame if last is None else max(frame, last)
            self.db.execute(
                """INSERT INTO totals VALUES (?,?,?,?,?,?,?,?) ON CONFLICT DO UPDATE SET
                messages=messages+excluded.messages,detections=detections+excluded.detections,
                network=network+excluded.network,frames=frames+excluded.frames,
                captured_bytes=captured_bytes+excluded.captured_bytes,
                first_frame=coalesce(min(first_frame,excluded.first_frame),first_frame,excluded.first_frame),
                last_frame=coalesce(max(last_frame,excluded.last_frame),last_frame,excluded.last_frame)""",
                (
                    name,
                    kind == "protocol.message",
                    kind == "protocol.detection",
                    kind == "network.observed",
                    frames,
                    size,
                    first,
                    last,
                ),
            )

    def flush(self, executor=None):
        # Only private offline builds opt into one block of lookahead. SQLite
        # stays on this thread and a plain flush drains all work before commit.
        update = "UPDATE blocks SET first_seq=?,records=?,raw_size=?,digest=?,payload=? WHERE id=?"
        if self.pending is not None:
            self.db.execute(update, self.pending.result())
            self.pending = None
        if not self.records:
            return
        args = self.first, self.records, self.raw, self.block
        if executor is None:
            self.db.execute(update, _encode_block(*args))
        else:
            self.pending = executor.submit(_encode_block, *args)
        self.db.executemany(
            """INSERT INTO counts VALUES (?,?,?) ON CONFLICT DO UPDATE SET
            total=total+excluded.total""",
            ((k, n, v) for (k, n), v in self.counts.items()),
        )
        self.counts.clear()
        self.first += self.records
        self.block += 1
        self.raw = bytearray()
        self.records = 0

    def seal(self, check):
        self.flush()
        receipt = dict(
            format="desktop.events.v2",
            codec="zlib-1",
            projection_sha256=inventory(self.db, check),
            generation=self.chain.run_id,
            events=self.chain.count,
            terminal=self.chain.previous.hex(),
            log_sha256=self.digest.hexdigest(),
            source_sha256=self.chain.complete["data"]["source_sha256"],
            source_bytes=self.chain.complete["data"]["source_bytes"],
        )
        self.db.execute("INSERT INTO meta VALUES ('seal',?)", (canonical(receipt).decode(),))
        _verify_blocks(self.db, receipt, check, None)
        return receipt


def _inflate(payload, size, digest):
    if not 0 < size <= MAX_BLOCK or not payload or len(payload) > MAX_BLOCK + 65536:
        raise InvalidEvidence("invalid compressed block size")
    reader = zlib.decompressobj()
    try:
        raw = reader.decompress(payload, size + 1)
    except zlib.error as exc:
        raise InvalidEvidence("invalid compressed block") from exc
    if (
        len(raw) != size
        or not reader.eof
        or reader.unused_data
        or hashlib.sha256(raw).digest() != digest
    ):
        raise InvalidEvidence("corrupt event block")
    return raw


class Reader:
    def __init__(self, db, *, max_inflated=None):
        self.max_inflated = max_inflated
        self.db = db
        self.block = None
        self.reads = self.inflated = 0

    def event(self, row):
        seq, block, start, size, charge = row[:5]
        if self.block != block:
            entry = self.db.execute(
                "SELECT payload,raw_size,digest FROM blocks WHERE id=? AND length(payload)<=?",
                (block, MAX_BLOCK + 65536),
            ).fetchone()
            if not entry:
                raise InvalidEvidence("missing event block")
            if self.max_inflated is not None and self.inflated + entry[1] > self.max_inflated:
                raise InvalidEvidence("archive read budget")
            self.raw = _inflate(*entry)
            self.reads += 1
            self.inflated += len(self.raw)
            self.block = block
        end = start + size
        if (
            start < 0
            or size <= 0
            or end > len(self.raw)
            or self.raw[end - 1] != 10
            or (start and self.raw[start - 1] != 10)
        ):
            raise InvalidEvidence("event locator outside block")
        event = json.loads(self.raw[start:end])["event"]
        if event["sequence"] != seq or size - charge != WRAPPER:
            raise InvalidEvidence("event locator mismatch")
        return event


def read_seal(db):
    record = db.execute("SELECT value FROM meta WHERE key='seal'").fetchone()
    if not record:
        raise InvalidEvidence("unsealed event archive")
    seal = json.loads(record[0])
    if seal["format"] != "desktop.events.v2" or seal["codec"] != "zlib-1":
        raise InvalidEvidence("unsupported event archive")
    return seal


def verify(db, *, check=lambda: None, output=None):
    check_schema(db, SCHEMA)
    seal = read_seal(db)
    _verify_blocks(db, seal, check, output)
    if inventory(db, check) != seal["projection_sha256"]:
        raise InvalidEvidence("archive projection mismatch")
    return seal


def inventory(db, check=lambda: None):
    """Cover every materialized selector, relationship and summary in key order."""
    h = hashlib.sha256(b"desktop.events.projection.v2\0")
    for table in (
        "events",
        "packets",
        "event_packets",
        "sessions",
        "spans",
        "relations",
        "stream_constraints",
        "seen",
        "counts",
        "totals",
    ):
        h.update(table.encode() + b"\0")
        # All these tables are WITHOUT ROWID. Walk the primary B-tree without
        # any covering secondary index, in the declared primary key order.
        pk = sorted((r[5], r[1]) for r in db.execute(f"PRAGMA table_info({table})") if r[5])
        if not pk or any(not name.isidentifier() for _, name in pk):
            raise InvalidEvidence("archive table definition mismatch")
        order = ",".join(col for _, col in pk)
        cursor = db.execute(f"SELECT * FROM {table} ORDER BY {order}")
        while rows := cursor.fetchmany(128):
            check()
            h.update(canonical(rows))
    return h.hexdigest()


def _verify_blocks(db, seal, check, output):
    digest = hashlib.sha256()
    locators = iter(db.execute(f"SELECT {LOCATOR} FROM events e ORDER BY seq_sort"))
    seq = 1
    for expected, (block, first, count, payload, size, checksum) in enumerate(
        db.execute("SELECT id,first_seq,records,payload,raw_size,digest FROM blocks ORDER BY id"), 1
    ):
        check()
        if block != expected or first != seq or not 1 <= count <= 65536:
            raise InvalidEvidence("archive block order")
        raw = _inflate(payload, size, checksum)
        pos = 0
        for _ in range(count):
            end = raw.find(b"\n", pos) + 1
            row = next(locators, None)
            if (
                end <= pos
                or not row
                or row[:4] != (str(seq), block, pos, end - pos)
                or row[4] != end - pos - WRAPPER
            ):
                raise InvalidEvidence("archive directory mismatch")
            pos = end
            seq += 1
        if pos != size:
            raise InvalidEvidence("archive tail")
        digest.update(raw)
        if output is not None and output.write(raw) != len(raw):
            raise OSError("short archive write")
    if (
        next(locators, None)
        or seq - 1 != seal["events"]
        or digest.hexdigest() != seal["log_sha256"]
    ):
        raise InvalidEvidence("event archive digest mismatch")
    return seal


def overview(db):
    counts = {"kind": {}, "protocol": {}, "status": {}}
    for category, name, total in db.execute("SELECT * FROM counts"):
        counts[category][name] = total
    rows = [
        dict(
            zip(
                (
                    "protocol",
                    "messages",
                    "detections",
                    "network",
                    "frames",
                    "captured_bytes",
                    "first_frame",
                    "last_frame",
                ),
                row,
                strict=True,
            )
        )
        for row in db.execute(
            "SELECT protocol,messages,detections,network,frames,captured_bytes,"
            "CAST(first_frame AS TEXT),"
            "CAST(last_frame AS TEXT) FROM totals ORDER BY frames DESC,protocol"
        )
    ]
    return counts, dict(rows=rows, scanned=sum(counts["kind"].values()), partial=False)
