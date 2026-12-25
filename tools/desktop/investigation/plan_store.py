"""Disposable SQLite file with the newest division of each long connection, and with what the
planner needs to go on from there. A recording that grows by a file is then divided by reading
that file alone. Without this file the packets are read again, so nothing here ever fails."""

import hashlib
import json
import os
import sqlite3
import zlib
from contextlib import closing
from typing import NamedTuple

from .common import MAX_DOC, MIB, digest

NAME = "plans.v1"
MAX_BYTES = 64 * MIB
MAX_STATE = 16 * MIB  # STATE_BYTES of main.rs in pcap-evidence-export
_BEGIN = """
BEGIN IMMEDIATE;
CREATE TABLE IF NOT EXISTS plans(
    chain TEXT, session TEXT, program TEXT NOT NULL, basis TEXT NOT NULL,
    through INTEGER NOT NULL, packets INTEGER NOT NULL, sha256 TEXT NOT NULL,
    state_sha256 TEXT, state_bytes INTEGER, parts BLOB NOT NULL, state BLOB,
    PRIMARY KEY(chain, session)
);
"""
_COLUMNS = "program,basis,through,packets,state_sha256,state_bytes,sha256,parts"
_BROKEN = (sqlite3.SQLITE_CORRUPT, sqlite3.SQLITE_NOTADB)


class Plan(NamedTuple):
    """How a connection divides, after the files up to number `through`."""

    # The native program and its settings. Another one can divide in another way.
    program: str
    # Which files were read. The caller compares them with those it has.
    basis: str
    through: int
    packets: int
    # What the planner needs to go on, if that is not too large.
    state_sha256: str | None
    state_bytes: int | None
    # The rows of the planner.
    parts: list

    def digest(self, chain, session, parts):
        return digest([chain, session, *self[:-1], hashlib.sha256(parts).hexdigest()])


def plan(program, basis, through, packets, parts, state):
    held = (None, None) if state is None else (hashlib.sha256(state).hexdigest(), len(state))
    return Plan(program, basis, through, packets, *held, parts)


def _unpack(blob, limit):
    stream = zlib.decompressobj()
    raw = stream.decompress(blob, limit)
    if not stream.eof or stream.unused_data:
        raise ValueError("size")
    return raw


class Store:
    def __init__(self, root, *, limit=MAX_BYTES):
        self.path = root / NAME
        self.limit = limit

    def _connect(self, mode):
        uri = f"{self.path.absolute().as_uri()}?mode={mode}"
        db = sqlite3.connect(uri, uri=True, timeout=1, isolation_level=None)
        db.execute("PRAGMA trusted_schema=OFF")
        return closing(db)

    def _failed(self, error):
        """Another process can have the file at the moment. One that is damaged has to go. Return
        whether it did."""
        broken = getattr(error, "sqlite_errorcode", 0) & 0xFF in _BROKEN
        if broken:
            self.drop()
        return broken

    def drop(self):
        for name in (self.path, self.path.with_name(NAME + "-journal")):
            try:
                os.unlink(name)
            except OSError:
                pass

    def _read(self, query):
        """What a query says of the stored plans, or None if there are none."""
        if not self.path.is_file() or self.path.is_symlink():
            return None
        try:
            # A program that was stopped can have left changes to undo, which needs more than
            # the right to read.
            with self._connect("rw") as db:
                return query(db)
        except sqlite3.Error as error:
            self._failed(error)
            return None

    def get(self, chain, sessions):
        """The plan of each session that has one."""

        def query(db):
            found = ((session, self._one(db, chain, session)) for session in sessions)
            return {session: plan for session, plan in found if plan}

        return self._read(query) or {}

    def state(self, chain, session, plan):
        """What a run needs to go on from a plan. None if it is gone or damaged."""

        def query(db):
            return db.execute(
                "SELECT state FROM plans WHERE chain=? AND session=? AND state_sha256=?",
                (chain, session, plan.state_sha256),
            ).fetchone()

        try:
            (raw,) = self._read(query) or (None,)
            state = _unpack(raw, MAX_STATE)
        except (TypeError, ValueError, zlib.error):
            return None
        return state if hashlib.sha256(state).hexdigest() == plan.state_sha256 else None

    def some(self, chain, most):
        """Some of the connections that have a plan, chosen at random."""
        query = "SELECT session FROM plans WHERE chain=? ORDER BY random() LIMIT ?"
        rows = self._read(lambda db: db.execute(query, (chain, most)).fetchall())
        return [session for (session,) in rows or ()]

    @staticmethod
    def _one(db, chain, session, after=-1):
        row = db.execute(
            f"SELECT {_COLUMNS} FROM plans WHERE chain=? AND session=? AND through>?",
            (chain, session, after),
        ).fetchone()
        if row is None:
            return None
        *names, sha, parts = row
        try:
            raw = _unpack(parts, MAX_DOC)
            found = Plan(*names, json.loads(raw))
        except (TypeError, ValueError, zlib.error):
            return None
        return found if found.digest(chain, session, raw) == sha else None

    def put(self, chain, plans):
        """Keep new plans, each with its state. An older snapshot does not replace what a newer
        one had."""
        if self.path.is_symlink():
            return
        rows = []
        for session, (new, state) in plans.items():
            raw = json.dumps(new.parts, separators=(",", ":")).encode()
            state = None if state is None else zlib.compress(state, 1)
            names = new.digest(chain, session, raw), zlib.compress(raw, 1), state
            rows.append((chain, session, *new[:-1], *names))
        # A damaged file makes room for a new one.
        self._put(rows) or self._put(rows)

    def _put(self, rows):
        try:
            with self._connect("rwc") as db:
                size = db.execute("PRAGMA page_size").fetchone()[0]
                db.execute(f"PRAGMA max_page_count={self.limit // size}")
                # The file is not needed after a power failure.
                db.execute("PRAGMA synchronous=OFF")
                db.executescript(_BEGIN)
                columns = f"chain,session,{_COLUMNS},state"
                marks = ",".join("?" * len(rows[0]))
                insert = f"INSERT OR REPLACE INTO plans({columns}) VALUES ({marks})"
                self._make_room(db, sum(len(row[-2]) + len(row[-1] or b"") for row in rows))
                for row in rows:
                    chain, session, program, _, through, *_ = row
                    newer = self._one(db, chain, session, through)
                    if newer is None or newer.program != program:
                        db.execute(insert, row)
                db.commit()
        except sqlite3.Error as error:
            return not self._failed(error)
        return True

    def _make_room(self, db, size):
        """Drop the plans that nothing changed for the longest time."""
        sizes = "length(parts) + ifnull(length(state), 0)"
        held = db.execute(f"SELECT ifnull(sum({sizes}), 0) FROM plans").fetchone()[0]
        # A large value fills its last page only in part.
        excess = held + size - self.limit * 3 // 4
        for row, length in db.execute(f"SELECT rowid, {sizes} FROM plans ORDER BY rowid"):
            if excess <= 0:
                break
            db.execute("DELETE FROM plans WHERE rowid=?", (row,))
            excess -= length
