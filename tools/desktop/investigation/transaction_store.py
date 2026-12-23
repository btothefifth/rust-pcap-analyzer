"""Disposable SQLite projection. Only the committed replay results are authoritative."""

import sqlite3
from contextlib import closing, contextmanager
from copy import deepcopy

from . import job_key, predicate
from .common import MAX_REPLAY, Problem, canonical, checked, digest, parse
from .transaction_rows import EXCHANGE
from .transaction_rows import SCHEMA as ROW_SCHEMA

SCHEMA = "pcap-evidence.transaction-projection-manifest.v1"
MAX_BYTES = 256 << 20
MAX_SESSIONS = 16384
MAX_VIEWS = 8

# The manifest and session data share one SQLite commit. A writer may stage
# several sessions. Leaving the context with an exception discards them all.
_BEGIN = """
BEGIN IMMEDIATE;
CREATE TABLE IF NOT EXISTS manifests(
    view_id TEXT PRIMARY KEY, document BLOB NOT NULL
);
CREATE TABLE IF NOT EXISTS coverage(
    view_id TEXT, analysis_key TEXT, entry TEXT NOT NULL, chain_id TEXT NOT NULL,
    session TEXT NOT NULL, builder TEXT NOT NULL, document BLOB NOT NULL,
    projection_sha256 TEXT NOT NULL,
    PRIMARY KEY(view_id, analysis_key), UNIQUE(view_id, entry, session)
) WITHOUT ROWID;
CREATE INDEX IF NOT EXISTS previous ON coverage(chain_id, session);
CREATE TABLE IF NOT EXISTS wire(
    view_id TEXT, analysis_key TEXT, position INTEGER NOT NULL, id TEXT,
    operation TEXT NOT NULL, address INTEGER, value INTEGER NOT NULL, document BLOB NOT NULL,
    PRIMARY KEY(view_id, analysis_key, id), UNIQUE(view_id, analysis_key, position),
    FOREIGN KEY(view_id, analysis_key) REFERENCES coverage
) WITHOUT ROWID;
CREATE INDEX IF NOT EXISTS wire_items ON wire(view_id, analysis_key, operation, address, value);
CREATE TABLE IF NOT EXISTS exchanges(
    view_id TEXT, analysis_key TEXT, position INTEGER NOT NULL, id TEXT,
    source_function INTEGER NOT NULL, outcome TEXT NOT NULL, document BLOB NOT NULL,
    PRIMARY KEY(view_id, analysis_key, id), UNIQUE(view_id, analysis_key, position),
    FOREIGN KEY(view_id, analysis_key) REFERENCES coverage
) WITHOUT ROWID;
CREATE TABLE IF NOT EXISTS interpretations(
    view_id TEXT, analysis_key TEXT, position INTEGER NOT NULL, row_id TEXT,
    version TEXT, document BLOB NOT NULL,
    PRIMARY KEY(view_id, analysis_key, row_id, version), UNIQUE(view_id, analysis_key, position),
    FOREIGN KEY(view_id, analysis_key, row_id) REFERENCES wire
) WITHOUT ROWID;
"""


def _invalid():
    return Problem("invalid_projection", "search.v1", "rebuild")


def _require(ok):
    if not ok:
        raise _invalid()


def _bound(size, limit=MAX_REPLAY):
    if size > limit:
        raise Problem("view_limit", "search.v1", "reduce_input")


def _document(raw):
    try:
        value = parse(raw, MAX_REPLAY)
        _require(isinstance(value, dict) and canonical(value) == raw)
        return value
    except Problem:
        raise
    except (ValueError, TypeError) as exc:
        raise _invalid() from exc


def _chain(entry):
    return digest([entry["capture_point"], entry["epoch"]])


def _wire(row):
    for n in (row["value"], row["address"] if row["address"] is not None else 0):
        _require(type(n) is int and 0 <= n <= 65535)
    _require(row["operation"] in ("read", "write"))
    return checked(row["id"]), row["operation"], row["address"], row["value"]


def _exchange(row):
    _require(type(row["source_function"]) is int and isinstance(row["outcome"], str))
    return checked(row["id"]), row["source_function"], row["outcome"]


def _model(item):
    return checked(item["row_id"]), item["version"] or ""


def _content(projection, coverage):
    # Per-query counts and time filtering do not identify a physical projection.
    return digest(
        dict({k: projection[k] for k in ("rows", "exchanges", "maps")}, coverage=coverage)
    )


class Store:
    def __init__(self, root, snapshot, options):
        self.path = root / "search.v1"
        self.snapshot = deepcopy(snapshot)
        self.pin = digest(snapshot)
        _require(
            options.keys() == set(job_key.FLAGS) and all(type(v) is bool for v in options.values())
        )
        self.options = dict(options)
        self.spec = self.snapshot["projections"]["derived"].get("transaction")
        _require(self.spec and self.spec["schema_version"] == 1)
        self.builder = checked(self.spec["builder_sha256"])
        self.view = digest([self.pin, self.options])

    def _prune(self, db, keep):
        # Delete children first. Free pages can be reused without copying the database.
        others = db.execute(
            "SELECT view_id FROM manifests WHERE view_id != ? ORDER BY rowid DESC", (self.view,)
        ).fetchall()
        for table in ("interpretations", "wire", "exchanges", "coverage", "manifests"):
            db.executemany(f"DELETE FROM {table} WHERE view_id=?", others[keep:])

    @contextmanager
    def batch(self):
        if self.path.is_symlink():
            raise _invalid()
        try:
            with closing(sqlite3.connect(self.path, timeout=1, isolation_level=None)) as db:
                db.setlimit(sqlite3.SQLITE_LIMIT_LENGTH, MAX_REPLAY + (1 << 16))
                db.execute("PRAGMA trusted_schema=OFF")
                db.execute("PRAGMA foreign_keys=ON")
                db.execute("PRAGMA synchronous=FULL")
                db.execute("PRAGMA journal_mode=DELETE")
                page_size = db.execute("PRAGMA page_size").fetchone()[0]
                pages = db.execute(f"PRAGMA max_page_count={MAX_BYTES // page_size}").fetchone()[0]
                _bound(pages * page_size, MAX_BYTES)
                db.executescript(_BEGIN)
                tx = _Batch(db, self, pages)
                yield tx
                if tx.dirty:
                    db.execute(
                        "INSERT OR REPLACE INTO manifests VALUES (?,?)",
                        (self.view, canonical(tx.manifest())),
                    )
                db.commit()
        except sqlite3.Error as exc:
            if getattr(exc, "sqlite_errorcode", None) == sqlite3.SQLITE_FULL:
                # SQLITE_FULL may roll back the transaction, including its pruning.
                # Preserve the current projection and clear other disposable views
                # separately. The caller can retry without replaying committed jobs.
                with closing(sqlite3.connect(self.path, isolation_level=None)) as cleanup:
                    cleanup.execute("BEGIN IMMEDIATE")
                    removable = cleanup.execute(
                        "SELECT 1 FROM manifests WHERE view_id != ?", (self.view,)
                    ).fetchone()
                    if removable:
                        self._prune(cleanup, 0)
                    cleanup.commit()
                raise Problem(
                    "view_limit", "search.v1", "retry" if removable else "reduce_input"
                ) from exc
            raise _invalid() from exc


class _Batch:
    def __init__(self, db, store, pages):
        self.pages = pages
        self.db = db
        self.store = store
        self.view = store.view
        self.dirty = False
        row = db.execute("SELECT document FROM manifests WHERE view_id=?", (self.view,)).fetchone()
        current = self.manifest()
        if row:
            _require(canonical(current) == row[0])
        else:
            _require(not any(item["results"] for item in current["inputs"]))

    def manifest(self):
        """Same canonical document for any backend and any insertion order."""
        store = self.store
        entries = {digest(e): dict(entry=e, results=[]) for e in store.snapshot["inputs"]}
        result = self.db.execute(
            "SELECT entry,chain_id,builder,session,analysis_key,projection_sha256 "
            "FROM coverage WHERE view_id=? ORDER BY analysis_key",
            (self.view,),
        )
        for count, (entry, chain, builder, session, key, sha) in enumerate(result, 1):
            _bound(count, MAX_SESSIONS)
            _require(
                entry in entries
                and _chain(entries[entry]["entry"]) == chain
                and builder == store.builder
            )
            entries[entry]["results"].append(
                dict(session=checked(session), key=checked(key), projection_sha256=checked(sha))
            )
        manifest = dict(
            schema=SCHEMA,
            snapshot=store.pin,
            analysis=store.snapshot["analysis"],
            options=store.options,
            schema_version=1,
            builder_sha256=store.builder,
            inputs=list(entries.values()),
        )
        _bound(len(canonical(manifest)))
        return manifest

    def stale(self, data, session_id, key):
        """A different epoch at the same capture point is a separate source."""
        if self.db.execute(
            "SELECT 1 FROM coverage WHERE view_id=? AND analysis_key=?",
            (self.view, checked(key)),
        ).fetchone():
            return False
        return (
            self.db.execute(
                "SELECT 1 FROM coverage WHERE chain_id=? AND session=? "
                "AND (analysis_key!=? OR builder!=?) LIMIT 1",
                (_chain(data["entry"]), checked(session_id), checked(key), self.store.builder),
            ).fetchone()
            is not None
        )

    def get(self, key):
        pair = (self.view, checked(key))
        row = self.db.execute(
            "SELECT document,projection_sha256 FROM coverage WHERE view_id=? AND analysis_key=?",
            pair,
        ).fetchone()
        if row is None:
            return None
        coverage = _document(row[0])
        total = len(row[0])

        def read(sql, columns):
            nonlocal total
            items = []
            for pos, *stored, raw in self.db.execute(sql, pair):
                total += len(raw)
                _bound(total)
                doc = _document(raw)
                _require(pos == len(items) and tuple(stored) == columns(doc))
                items.append(doc)
            return items

        try:
            projection = dict(
                rows=read(
                    "SELECT position,id,operation,address,value,document FROM wire "
                    "WHERE view_id=? AND analysis_key=? ORDER BY position",
                    _wire,
                ),
                exchanges=read(
                    "SELECT position,id,source_function,outcome,document FROM exchanges "
                    "WHERE view_id=? AND analysis_key=? ORDER BY position",
                    _exchange,
                ),
                maps=read(
                    "SELECT position,row_id,version,document FROM interpretations "
                    "WHERE view_id=? AND analysis_key=? ORDER BY position",
                    _model,
                ),
                undecoded=coverage["undecoded"],
            )
            _require(_content(projection, coverage) == row[1])
            return projection
        except (KeyError, TypeError) as exc:
            raise _invalid() from exc

    def put(self, job, data, projection, coverage):
        # A caller may recover from an exhausted budget inside this query.
        # Keep even a caught failure from publishing any part of the session.
        self.db.execute("SAVEPOINT session")
        try:
            self._stage(job, data, projection, coverage)
        except Exception:
            if self.db.in_transaction:
                self.db.execute("ROLLBACK TO session")
                self.db.execute("RELEASE session")
            raise
        self.db.execute("RELEASE session")

    def _stage(self, job, data, projection, coverage):
        store = self.store
        session = job["inputs"]["session"]
        expected = job_key.envelope(
            store.snapshot, data, session, limits=job["limits"], **store.options
        )
        _require(canonical(expected) == canonical(job))
        entry = data["entry"]
        neutral = predicate.coverage(
            job, "projected", epoch=entry["epoch"], undecoded=projection["undecoded"]
        )
        _require(
            canonical(dict(coverage, matched=0, unknown_predicate=0, time_unknown=False))
            == canonical(neutral)
        )
        pair = (self.view, job["key"])
        previous = self.get(job["key"])
        if previous is not None:
            _require(canonical(previous) == canonical(projection))
            return
        if not self.dirty:
            used = (
                self.db.execute("PRAGMA page_count").fetchone()[0]
                - self.db.execute("PRAGMA freelist_count").fetchone()[0]
            )
            store._prune(self.db, 0 if used * 2 >= self.pages else MAX_VIEWS - 1)
        raw = canonical(neutral)
        total = len(raw)
        _bound(total)
        self.db.execute(
            "INSERT INTO coverage VALUES (?,?,?,?,?,?,?,?)",
            (
                *pair,
                digest(entry),
                _chain(entry),
                session,
                store.builder,
                raw,
                _content(projection, neutral),
            ),
        )

        def bind(row, schema):
            _require(
                row["schema"] == schema
                and row["analysis_key"] == job["key"]
                and row["session"] == session
                and all(row[k] == entry[k] for k in ("epoch", "capture_point", "revision"))
            )
            return canonical(row)

        for i, row in enumerate(projection["exchanges"]):
            raw = bind(row, EXCHANGE)
            total += len(raw)
            _bound(total)
            self.db.execute(
                "INSERT INTO exchanges VALUES (?,?,?,?,?,?,?)", (*pair, i, *_exchange(row), raw)
            )
        for i, row in enumerate(projection["rows"]):
            raw = bind(row, ROW_SCHEMA)
            total += len(raw)
            _bound(total)
            self.db.execute(
                "INSERT INTO wire VALUES (?,?,?,?,?,?,?,?)", (*pair, i, *_wire(row), raw)
            )
        for i, item in enumerate(projection["maps"]):
            raw = canonical(item)
            total += len(raw)
            _bound(total)
            self.db.execute(
                "INSERT INTO interpretations VALUES (?,?,?,?,?,?)", (*pair, i, *_model(item), raw)
            )
        self.dirty = True
