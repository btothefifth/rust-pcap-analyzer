"""Disposable SQLite projection. Only the committed replay results are authoritative."""

import hashlib
import json
import secrets
import sqlite3
import zlib
from collections import defaultdict
from contextlib import closing, contextmanager
from copy import deepcopy

from . import job_key, predicate, quality_evidence, row_outline, transaction_rows
from .common import HEX, MAX_REPLAY, Problem, canonical, checked, denied, digest, parse
from .point_rows import SCHEMA as POINT
from .transaction_rows import EXCHANGE
from .transaction_rows import SCHEMA as ROW_SCHEMA

SCHEMA = "pcap-evidence.transaction-projection-manifest.v1"
NAME = "search.v1"
MAX_BYTES = 1 << 30
MAX_RESULTS = 16384
MAX_VIEWS = 8
# Stop a search before its next projection could overfill the file.
ROOM = 8 << 20
_ROWS = ("rows", "exchanges", "replied", "points")
_LISTS = (*_ROWS, "maps", "gaps")

# The manifest and session data share one SQLite commit. A writer may stage
# several sessions. Leaving the context with an exception discards them all.
# Views of different snapshots share the projection of one replay key. The findings are
# what quality_evidence found in the same result, for the quality view and the topology. An
# outline is what row_outline says of the rows in the document with that digest.
_BEGIN = """
BEGIN IMMEDIATE;
CREATE TABLE IF NOT EXISTS manifests(
    view_id TEXT PRIMARY KEY, document BLOB NOT NULL
);
CREATE TABLE IF NOT EXISTS projections(
    analysis_key TEXT, builder TEXT, chain_id TEXT NOT NULL, session TEXT NOT NULL,
    part TEXT NOT NULL, result_sha256 TEXT NOT NULL, projection_sha256 TEXT NOT NULL,
    document BLOB NOT NULL, PRIMARY KEY(analysis_key, builder)
);
CREATE INDEX IF NOT EXISTS previous ON projections(chain_id, session, part);
CREATE TABLE IF NOT EXISTS latest(
    chain_id TEXT, session TEXT, round TEXT, analysis_key TEXT,
    PRIMARY KEY(chain_id, session, round, analysis_key)
) WITHOUT ROWID;
CREATE INDEX IF NOT EXISTS rounds ON latest(round);
CREATE TABLE IF NOT EXISTS coverage(
    view_id TEXT, analysis_key TEXT, builder TEXT NOT NULL, entry TEXT NOT NULL,
    PRIMARY KEY(view_id, analysis_key),
    FOREIGN KEY(analysis_key, builder) REFERENCES projections
) WITHOUT ROWID;
CREATE INDEX IF NOT EXISTS viewed ON coverage(analysis_key, builder);
CREATE TABLE IF NOT EXISTS findings(
    analysis_key TEXT PRIMARY KEY, builder TEXT NOT NULL, result_sha256 TEXT NOT NULL,
    findings_sha256 TEXT NOT NULL, document BLOB NOT NULL
);
CREATE TABLE IF NOT EXISTS outlines(
    analysis_key TEXT PRIMARY KEY, builder TEXT NOT NULL, projection_sha256 TEXT NOT NULL,
    outline_sha256 TEXT NOT NULL, document BLOB NOT NULL
);
"""
_BESIDE = ("findings", "outlines")


# A connection that goes on in the next file has a new result, and so has the last part of a
# long one. Nobody needs the shorter result once no view has it. Any other stays, because a
# later view can have the same one. Decoding in advance says which results its last round had,
# with '' for the round, and which ones the round has that is under way. Without that it is
# the last one that was made for a part that begins at the same packet.
_UNSEEN = """NOT EXISTS (
    SELECT 1 FROM coverage c
    WHERE c.analysis_key=projections.analysis_key AND c.builder=projections.builder
)"""
_LATEST = """
    SELECT 1 FROM latest n
    WHERE n.chain_id=projections.chain_id AND n.session=projections.session
"""
_NEWEST = f"EXISTS ({_LATEST} AND n.analysis_key=projections.analysis_key)"
_SUPERSEDED = f"""{_UNSEEN} AND (builder != ? OR CASE WHEN EXISTS ({_LATEST})
    THEN NOT {_NEWEST}
    ELSE EXISTS (
        SELECT 1 FROM projections n
        WHERE n.chain_id=projections.chain_id AND n.session=projections.session
        AND n.rowid > projections.rowid
        AND substr(n.part, 1, instr(n.part, ',"last"'))
            = substr(projections.part, 1, instr(projections.part, ',"last"'))
    ) END)
"""
_DROPPED = "PRAGMA application_id=1"


# These say that somebody else has the file, or something about the disk.
_ELSEWHERE = {
    sqlite3.SQLITE_BUSY,
    sqlite3.SQLITE_LOCKED,
    sqlite3.SQLITE_NOMEM,
    sqlite3.SQLITE_READONLY,
    sqlite3.SQLITE_PERM,
    sqlite3.SQLITE_AUTH,
    sqlite3.SQLITE_IOERR,
    sqlite3.SQLITE_FULL,
}


def _invalid(**details):
    return Problem("invalid_projection", "search.v1", "rebuild", **details)


def _failure(error):
    """What an error of SQLite says: that the file is damaged, or only that it cannot be used
    now. A file that ends too early gives an error of the disk."""
    code = getattr(error, "sqlite_errorcode", None) or 0
    if code & 0xFF in _ELSEWHERE and code != sqlite3.SQLITE_IOERR_SHORT_READ:
        return Problem("workspace_io", "search.v1", "retry", detail=error.sqlite_errorname)
    return _invalid()


def _require(ok):
    if not ok:
        raise _invalid()


def _need(ok, key):
    """The same for the rows of one replay key. Those of the others are good."""
    if not ok:
        raise _invalid(key=key)


def _bound(size, limit=MAX_REPLAY):
    if size > limit:
        raise Problem("view_limit", "search.v1", "reduce_input")


def _header(root, place):
    """One of the two numbers that SQLite keeps for an application at the start of a file."""
    try:
        with (root / NAME).open("rb") as stream:
            return int.from_bytes(stream.read(100)[place : place + 4])
    except FileNotFoundError:
        return 0


def identity(root):
    """The number that this file of results got when it was made. None if there is none. The
    file goes when its space is needed, and the next one has another number."""
    return _header(root, 60) or None


def dropped(root):
    """Whether results that the newest snapshot has ever had to make room for others."""
    return bool(_header(root, 68))


def _chain(entry):
    return digest([entry["capture_point"], entry["epoch"]])


def _part(job):
    part = job["inputs"].get("part")
    return canonical(part).decode() if part else ""


def _shorten(items):
    """Items of one message repeat most members. Keep what differs from the item before. This
    looks at every member of every item, so it calls nothing for them."""
    previous, missing = {}, object()
    for item in items:
        before = previous.get
        changed = {
            name: value
            for name, value in item.items()
            if (old := before(name, missing)) is not value
            # True and 1 are not the same.
            and (old != value or type(old) is not type(value))
        }
        if previous.keys() <= item.keys():
            yield [changed]
        else:
            yield [changed, [name for name in previous if name not in item]]
        previous = item


def _without_revision(item):
    item = item.copy()
    item.pop("revision", None)
    return item


def _restore(packed):
    item = {}
    for changed, *gone in packed:
        item = {**item, **changed}
        for name in gone[0] if gone else ():
            del item[name]
        yield item


def _document(projection, coverage):
    """Per-query counts and time filtering do not identify a physical projection. Neither does
    the version of the rotation: a later one has the same rows."""
    lists = {
        name: list(_shorten(map(_without_revision, items)))
        for name, items in ((name, projection[name]) for name in _LISTS)
    }
    lists["unread"] = projection["unread"]
    raw = canonical(lists | dict(coverage={k: v for k, v in coverage.items() if k != "revision"}))
    _bound(len(raw))
    return raw


def _forget(db, key):
    """Drop all that was made for one replay key. Return how many views had it."""
    gone = db.execute("DELETE FROM coverage WHERE analysis_key=?", (key,)).rowcount
    for table in ("projections", *_BESIDE):
        db.execute(f"DELETE FROM {table} WHERE analysis_key=?", (key,))
    return gone


def forget(root, key):
    """Drop the damaged rows of one replay key, so that the next search makes them again. Return
    whether that was possible."""
    try:
        with closing(sqlite3.connect(root / NAME, timeout=1, isolation_level=None)) as db:
            db.execute("PRAGMA synchronous=FULL")
            db.execute("BEGIN IMMEDIATE")
            _forget(db, checked(key))
            db.commit()
    except sqlite3.Error:
        return False
    return True


class Store:
    def __init__(self, root, snapshot, options):
        self.path = root / NAME
        self.snapshot = deepcopy(snapshot)
        self.pin = digest(snapshot)
        _require(
            options.keys() == set(job_key.FLAGS) and all(type(v) is bool for v in options.values())
        )
        self.options = dict(options)
        self.spec = self.snapshot["projections"]["derived"].get("transaction")
        # An earlier snapshot names the rows of an earlier program. They are found only by its
        # name, and nobody shows them as rows of this one.
        _require(self.spec)
        self.builder = checked(self.spec["builder_sha256"])
        self.view = digest([self.pin, self.options])
        self.renewed = 0

    def _prune(self, db, keep, *, everything=False):
        """Drop old views, and what was only for them. Or everything that this one lacks."""
        # Delete children first. Free pages can be reused without copying the database.
        others = db.execute(
            "SELECT view_id FROM manifests WHERE view_id != ? ORDER BY rowid DESC", (self.view,)
        ).fetchall()
        for table in ("coverage", "manifests"):
            db.executemany(f"DELETE FROM {table} WHERE view_id=?", others[keep:])
        if everything:
            newest = f"SELECT 1 FROM projections WHERE {_UNSEEN} AND {_NEWEST}"
            if db.execute(newest).fetchone():
                db.execute(_DROPPED)
            db.execute(f"DELETE FROM projections WHERE {_UNSEEN}")
        else:
            db.execute(f"DELETE FROM projections WHERE {_SUPERSEDED}", (self.builder,))
        for table in _BESIDE:
            db.execute(
                f"DELETE FROM {table} WHERE NOT EXISTS (SELECT 1 FROM projections p WHERE "
                f"p.analysis_key={table}.analysis_key)"
            )

    @contextmanager
    def reader(self):
        """The committed projections, or None without any that this version can read. No projection
        is written."""
        if self.path.is_symlink():
            raise _invalid()
        if not self.path.is_file():
            yield None
            return
        try:
            if self.path.with_name(self.path.name + "-journal").exists():
                # A search was killed. Only a writable connection can undo its changes.
                with closing(sqlite3.connect(self.path, timeout=1)) as db:
                    db.execute("SELECT count(*) FROM sqlite_master").fetchone()
            if not self.path.stat().st_size:
                # The first search never finished.
                yield None
                return
            uri = self.path.absolute().as_uri() + "?mode=ro"
            with closing(sqlite3.connect(uri, uri=True, timeout=1, isolation_level=None)) as db:
                db.execute("PRAGMA trusted_schema=OFF")
                db.execute("BEGIN")
                try:
                    kept = _Batch(db, self, 0)
                except Problem as problem:
                    if problem.code != "projection_mismatch":
                        raise
                    kept = None
                yield kept
        except sqlite3.Error as exc:
            raise _failure(exc) from exc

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
                if db.execute("PRAGMA user_version").fetchone() == (0,):
                    db.execute(f"PRAGMA user_version={1 + secrets.randbelow((1 << 31) - 1)}")
                tx = _Batch(db, self, pages)
                yield tx
                self.renewed = tx.renewed
                if tx.dirty:
                    db.execute(
                        "INSERT OR REPLACE INTO manifests VALUES (?,?)",
                        (self.view, canonical(tx.manifest())),
                    )
                    self._prune(db, MAX_VIEWS - 1)
                db.commit()
        except sqlite3.Error as exc:
            if getattr(exc, "sqlite_errorcode", None) == sqlite3.SQLITE_FULL:
                # SQLITE_FULL may roll back the transaction, including its pruning.
                # Preserve the current projection and clear other disposable views
                # separately. The caller can retry without replaying committed jobs.
                try:
                    with closing(sqlite3.connect(self.path, isolation_level=None)) as cleanup:
                        cleanup.execute("BEGIN IMMEDIATE")
                        removable = cleanup.execute(
                            "SELECT 1 FROM projections WHERE analysis_key NOT IN "
                            "(SELECT analysis_key FROM coverage WHERE view_id=?)",
                            (self.view,),
                        ).fetchone()
                        if removable:
                            self._prune(cleanup, 0, everything=True)
                        cleanup.commit()
                except sqlite3.Error:
                    # Not even the empty tables fit, so it is the disk that is full.
                    raise denied() from exc
                raise Problem(
                    "view_limit", "search.v1", "retry" if removable else "reduce_input"
                ) from exc
            raise _failure(exc) from exc


class _Batch:
    def __init__(self, db, store, pages):
        self.pages = pages
        self.db = db
        self.store = store
        self.view = store.view
        self.dirty = False
        # How many damaged projections this search has dropped.
        self.renewed = 0
        self.round = None
        self.used = set()
        self.divided = None
        self.oldest = None
        row = db.execute("SELECT document FROM manifests WHERE view_id=?", (self.view,)).fetchone()
        current = self.manifest()
        self.covered = sum(len(item["results"]) for item in current["inputs"])
        if not row:
            _require(not any(item["results"] for item in current["inputs"]))
        elif canonical(current) != row[0]:
            # Another version made this snapshot, and can have its own layout for it. That is no
            # damage, and the rows stay for that version.
            if store.spec != transaction_rows.identity():
                raise Problem("projection_mismatch", "transaction", "refresh")
            raise _invalid()

    def manifest(self):
        """Same canonical document for any backend and any insertion order."""
        store = self.store
        entries = {digest(e): dict(entry=e, results=[]) for e in store.snapshot["inputs"]}
        result = self.db.execute(
            "SELECT entry,chain_id,builder,session,part,analysis_key,projection_sha256 "
            "FROM coverage JOIN projections USING (analysis_key, builder) "
            "WHERE view_id=? ORDER BY analysis_key",
            (self.view,),
        )
        for count, (entry, chain, builder, session, part, key, sha) in enumerate(result, 1):
            _bound(count, MAX_RESULTS)
            _require(
                entry in entries
                and _chain(entries[entry]["entry"]) == chain
                and builder == store.builder
            )
            item = dict(session=checked(session), key=checked(key), projection_sha256=checked(sha))
            if part:
                item["part"] = parse(part.encode())
            entries[entry]["results"].append(item)
        manifest = dict(
            schema=SCHEMA,
            snapshot=store.pin,
            analysis=store.snapshot["analysis"],
            options=store.options,
            schema_version=2,
            builder_sha256=store.builder,
            inputs=list(entries.values()),
        )
        _bound(len(canonical(manifest)))
        return manifest

    def _used(self):
        (count,), (free,) = (
            self.db.execute(f"PRAGMA {name}").fetchone()
            for name in ("page_count", "freelist_count")
        )
        return count - free

    def _cramped(self):
        return self._used() + ROOM * self.pages // MAX_BYTES > self.pages

    def full(self):
        """Make room for another projection. Give up the oldest that this search does not use,
        and every other view with them. Return whether only those in use are left."""
        if self.covered >= MAX_RESULTS:
            self._uncover()
        if not self._cramped():
            return self.covered >= MAX_RESULTS
        self.store._prune(self.db, 0)
        self.divided = None
        # What the round under way has replaced goes before what is the newest still.
        replaced = f"""EXISTS ({_LATEST} AND n.round=?1) AND NOT EXISTS (
            {_LATEST} AND n.round=?1 AND n.analysis_key=projections.analysis_key)"""
        old = self.db.execute(
            f"SELECT rowid,analysis_key,{_NEWEST} AS newest FROM projections "
            f"ORDER BY newest,newest AND NOT ({replaced}),rowid",
            (self.round,),
        ).fetchall()
        for rowid, key, newest in old:
            if not self._cramped():
                break
            if key not in self.used:
                gone = self.db.execute(
                    "DELETE FROM coverage WHERE analysis_key=? AND builder=?",
                    (key, self.store.builder),
                )
                self.covered -= gone.rowcount
                self.db.execute("DELETE FROM projections WHERE rowid=?", (rowid,))
                for table in _BESIDE:
                    self.db.execute(f"DELETE FROM {table} WHERE analysis_key=?", (key,))
                self.dirty = True
                if newest:
                    self.db.execute(_DROPPED)
        return self._cramped() or self.covered >= MAX_RESULTS

    def some(self, most):
        """The replay keys of some projections of this view, chosen at random."""
        query = "SELECT analysis_key FROM coverage WHERE view_id=? ORDER BY random() LIMIT ?"
        return [checked(key) for (key,) in self.db.execute(query, (self.view, most))]

    def _covered(self, key):
        """Whether the projection of this key is part of the view."""
        return self.db.execute(
            "SELECT 1 FROM coverage WHERE view_id=? AND analysis_key=?", (self.view, checked(key))
        ).fetchone()

    def stale(self, data, job):
        """A different epoch at the same capture point is a separate source."""
        key = checked(job["key"])
        return (
            not self._covered(key)
            and self.db.execute(
                "SELECT 1 FROM projections WHERE chain_id=? AND session=? AND part=? "
                "AND (analysis_key!=? OR builder!=?) LIMIT 1",
                (
                    _chain(data["entry"]),
                    checked(job["inputs"]["session"]),
                    _part(job),
                    key,
                    self.store.builder,
                ),
            ).fetchone()
            is not None
        )

    def get(self, job, data):
        """The projection and the digest of the replay result it came from. A search that finds it
        damaged has none, and makes it again."""
        key = checked(job["key"])
        try:
            return self._get(key, job, data)
        except Problem as problem:
            if problem.code != "invalid_projection" or not self.pages:
                raise
        self.covered -= self._covered(key) is not None
        _forget(self.db, key)
        self.renewed += 1
        self.dirty = True
        self.divided = None
        return None

    def _get(self, key, job, data):
        row = self.db.execute(
            "SELECT chain_id,session,part,result_sha256,projection_sha256,document "
            "FROM projections WHERE analysis_key=? AND builder=?",
            (key, self.store.builder),
        ).fetchone()
        if row is None:
            _need(not self._covered(key), key)
            return None
        try:
            _need(row[:3] == (_chain(data["entry"]), job["inputs"]["session"], _part(job)), key)
            _need(HEX.fullmatch(row[3]), key)
            doc = self._unpack(row[5], row[4], key)
            projection = {name: list(_restore(doc[name])) for name in _LISTS}
            for item in (row for name in _ROWS for row in projection[name]):
                item["revision"] = data["entry"]["revision"]
            projection["undecoded"] = doc["coverage"]["undecoded"]
            projection["unread"] = doc["unread"]
        except Problem:
            raise
        except (KeyError, IndexError, TypeError, AttributeError, ValueError) as exc:
            raise _invalid(key=key) from exc
        self._cover(key, data["entry"])
        return projection, row[3]

    def without_match(self, job, data, relation, options):
        """The digest of the replay result, and which of its regions this kind of row leaves
        out, if its outline shows that no row can meet the filter. None if the rows have to be
        read."""
        source, rows = self._made(job)
        outline = self._outline(job, rows)
        entry, inputs = data["entry"], job["inputs"]
        known = {k: entry[k] for k in ("capture_point", "epoch", "revision")}
        known |= dict(session=inputs["session"], analysis_key=job["key"])
        if not outline or not row_outline.rules_out(outline, relation, options, known):
            return None
        self._cover(job["key"], entry)
        return source, outline[row_outline.RELATIONS[relation].missing]

    def holds(self, job, data):
        """Whether the projection is there, without reading it. The view then has it."""
        found = self.knows(job)
        if found:
            self._cover(job["key"], data["entry"])
        return found

    def knows(self, job):
        """Whether the projection is there, in this view or not."""
        key = checked(job["key"])
        query = "SELECT 1 FROM projections WHERE analysis_key=? AND builder=?"
        return bool(
            self._covered(key) or self.db.execute(query, (key, self.store.builder)).fetchone()
        )

    def begin(self, round, finished, inputs, mine):
        """Decode in advance for a round. What the round before had stays until this one has
        finished, because the status names its snapshot until then. The `finished` one is on
        record. `inputs` are those of the workspace, and `mine` those of the recorder. The key
        of a rotation is that of its chain."""
        self.round = round
        # Nothing is the newest of an input that is gone.
        marks = ",".join("?" for _ in inputs)
        self.db.execute(f"DELETE FROM latest WHERE chain_id NOT IN ({marks})", [*inputs])
        if finished is None:
            return
        if self.db.execute("SELECT 1 FROM latest WHERE round=? LIMIT 1", (finished,)).fetchone():
            self.db.execute(
                "DELETE FROM latest WHERE round='' AND EXISTS (SELECT 1 FROM latest n WHERE "
                "n.chain_id=latest.chain_id AND n.session=latest.session AND n.round=?)",
                (finished,),
            )
            self.db.execute("UPDATE latest SET round='' WHERE round=?", (finished,))
        # A round that was given up, because the maps or the programs changed.
        marks = ",".join("?" for _ in mine)
        self.db.execute(
            f"DELETE FROM latest WHERE round NOT IN ('',?) AND chain_id IN ({marks})",
            [round, *mine],
        )

    def settle(self, data, session, keys):
        """Say which results a session has in this round, whether they are there or not. Once
        it has finished, earlier ones of the session are of no use, unless a view has them."""
        place = _chain(data["entry"]), checked(session), self.round
        known = self.db.execute(
            "SELECT analysis_key FROM latest WHERE chain_id=? AND session=? AND round=?", place
        ).fetchall()
        if {key for (key,) in known} != set(keys):
            self.db.execute("DELETE FROM latest WHERE chain_id=? AND session=? AND round=?", place)
            self.db.executemany(
                "INSERT INTO latest VALUES (?,?,?,?)", [(*place, checked(key)) for key in keys]
            )

    def parts(self, session):
        """The parts of a long session that this view has. A session belongs to one input."""
        if self.divided is None:
            self.divided = defaultdict(list)
            rows = self.db.execute(
                "SELECT session,part FROM coverage JOIN projections USING (analysis_key, builder) "
                "WHERE view_id=? AND part!='' AND builder=?",
                (self.view, self.store.builder),
            )
            for owner, part in rows:
                self.divided[owner].append(parse(part.encode()))
        return self.divided.get(session, [])

    def _made(self, job):
        """The digests of the replay result that a projection came from, and of its own
        document."""
        query = "SELECT result_sha256,projection_sha256 FROM projections WHERE analysis_key=?"
        return self.db.execute(
            query + " AND builder=?", (checked(job["key"]), self.store.builder)
        ).fetchone() or (None, None)

    def source(self, job):
        """The digest of the replay result that a projection came from."""
        return self._made(job)[0]

    def place(self, key):
        """The session, and the part of it, that a replay key stands for. None without rows."""
        query = "SELECT session,part FROM projections WHERE analysis_key=? LIMIT 1"
        row = self.db.execute(query, (checked(key),)).fetchone()
        return row and (checked(row[0]), parse(row[1].encode()) if row[1] else None)

    def keep(self, job, result_sha256, findings):
        """Remember what a result says about lost bytes and services."""
        self._put_beside("findings", job, quality_evidence.builder(), result_sha256, findings)

    def findings(self, job):
        """The digest of the result and its findings, or None."""
        return self._beside("findings", job, quality_evidence.builder())

    def told(self, job):
        """Whether the findings of this version are there, or that there cannot be any."""
        query = "SELECT 1 FROM findings WHERE analysis_key=? AND builder=?"
        return bool(
            self.db.execute(query, (checked(job["key"]), quality_evidence.builder())).fetchone()
        )

    def sum_up(self, job, outline):
        """Remember the outline of the rows of a projection. Another program can have made
        other rows of the same result, so it is only good for exactly these."""
        self._put_beside("outlines", job, row_outline.builder(), self._made(job)[1], outline)

    def sum_up_again(self, job, projection):
        """Make the outline of rows that were read and have none, or one of other rows."""
        if self._outline(job, self._made(job)[1]) is None and not self._cramped():
            self.sum_up(job, row_outline.build(projection))

    def outline(self, job):
        """The digest of the rows and their outline, or None."""
        rows = self._made(job)[1]
        found = self._outline(job, rows)
        return found and (rows, found)

    def _outline(self, job, projection_sha256):
        try:
            found = self._beside("outlines", job, row_outline.builder())
        except Problem:
            return None  # The rows say the same, and the next search makes it from them.
        return found[1] if found and found[0] == projection_sha256 else None

    def _put_beside(self, table, job, builder, made_of, item):
        """It goes with its projection."""
        raw = canonical(item)
        _bound(len(raw))
        self.db.execute(
            f"INSERT OR REPLACE INTO {table} VALUES (?,?,?,?,?)",
            (
                checked(job["key"]),
                builder,
                checked(made_of),
                hashlib.sha256(raw).hexdigest(),
                zlib.compress(raw, 1),
            ),
        )

    def _beside(self, table, job, builder):
        """What is kept beside a projection. None if it is not there, or if the file is of an
        earlier version."""
        try:
            row = self.db.execute(
                f"SELECT * FROM {table} WHERE analysis_key=? AND builder=?",
                (checked(job["key"]), builder),
            ).fetchone()
        except sqlite3.OperationalError:
            return None
        return row and (row[2], self._unpack(row[4], row[3], job["key"]))

    @staticmethod
    def _unpack(document, sha, key):
        try:
            inflate = zlib.decompressobj()
            raw = inflate.decompress(document, MAX_REPLAY + 1)
            _bound(len(raw))
            _need(inflate.eof and not inflate.unused_data, key)
            _need(hashlib.sha256(raw).hexdigest() == sha, key)
            # These are the bytes that this module wrote, so their structure needs no check.
            return json.loads(raw)
        except Problem:
            raise
        except (TypeError, ValueError, RecursionError, zlib.error) as exc:
            raise _invalid(key=key) from exc

    def _cover(self, key, entry):
        self.used.add(key)
        if self.pages and not self._covered(key):
            if self.covered >= MAX_RESULTS:
                self._uncover()
            self.db.execute(
                "INSERT INTO coverage VALUES (?,?,?,?)",
                (self.view, key, self.store.builder, digest(entry)),
            )
            self.covered += 1
            self.dirty = True
            self.divided = None

    def _uncover(self):
        """Take the oldest result out of the view that this search does not use."""
        self.divided = None
        if self.oldest is None:
            rows = self.db.execute(
                "SELECT analysis_key FROM coverage JOIN projections USING (analysis_key, builder) "
                "WHERE view_id=? ORDER BY projections.rowid",
                (self.view,),
            )
            self.oldest = iter(rows.fetchall())
        for (key,) in self.oldest:
            if key not in self.used:
                gone = self.db.execute(
                    "DELETE FROM coverage WHERE view_id=? AND analysis_key=?", (self.view, key)
                )
                self.covered -= gone.rowcount
                if gone.rowcount:
                    return

    def put(self, job, data, projection, coverage, result_sha256):
        # A caller may recover from an exhausted budget inside this query.
        # Keep even a caught failure from publishing any part of the session.
        self.db.execute("SAVEPOINT session")
        try:
            self._stage(job, data, projection, coverage, result_sha256)
        except Exception:
            if self.db.in_transaction:
                self.db.execute("ROLLBACK TO session")
                self.db.execute("RELEASE session")
            raise
        self.db.execute("RELEASE session")

    def _stage(self, job, data, projection, coverage, result_sha256):
        store = self.store
        session = job["inputs"]["session"]
        expected = job_key.envelope(
            store.snapshot,
            data,
            session,
            part=job["inputs"].get("part"),
            limits=job["limits"],
            members=job_key.members(job["inputs"]),
            **store.options,
        )
        _require(canonical(expected) == canonical(job))
        entry = data["entry"]
        neutral = predicate.coverage(
            job, "projected", entry=entry, undecoded=projection["undecoded"]
        )
        _require(canonical(coverage | predicate.NEUTRAL) == canonical(neutral))
        for items, schema in (
            (projection["rows"], ROW_SCHEMA),
            (projection["exchanges"], EXCHANGE),
            (projection["points"], POINT),
        ):
            for row in items:
                _require(
                    row["schema"] == schema
                    and row["analysis_key"] == job["key"]
                    and row["session"] == session
                    and all(row[k] == entry[k] for k in ("epoch", "capture_point", "revision"))
                )
        for row in projection["rows"]:
            for n in (row["value"], row["address"] if row["address"] is not None else 0):
                _require(type(n) is int and 0 <= n <= 65535)
        _require(all(isinstance(reason, str) and reason for reason in projection["unread"]))
        raw = _document(projection, neutral)
        sha = hashlib.sha256(raw).hexdigest()
        previous = self.db.execute(
            "SELECT projection_sha256,result_sha256 FROM projections "
            "WHERE analysis_key=? AND builder=?",
            (job["key"], store.builder),
        ).fetchone()
        if previous is not None:
            _require(previous == (sha, checked(result_sha256)))
            self._cover(job["key"], entry)
            return
        self.db.execute(
            "INSERT INTO projections VALUES (?,?,?,?,?,?,?,?)",
            (
                job["key"],
                store.builder,
                _chain(entry),
                session,
                _part(job),
                checked(result_sha256),
                sha,
                zlib.compress(raw, 1),
            ),
        )
        self._cover(job["key"], entry)
