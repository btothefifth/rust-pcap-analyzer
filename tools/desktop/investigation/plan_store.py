"""Disposable SQLite file with the newest division of each long connection, and with what the
planner needs to go on from there. A recording that grows by a file is then divided by reading
that file alone. Without this file the packets are read again, so nothing here ever fails."""

import hashlib
import json
import os
import sqlite3
import zlib
from contextlib import closing
from functools import partial
from typing import NamedTuple

from .common import MAX_DOC, MIB, Problem, digest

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
# What a damaged row can cause, before its checksum tells that it is one.
_DAMAGED = (TypeError, ValueError, OverflowError, RecursionError, zlib.error, Problem)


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
    def __init__(self, root, *, limit=MAX_BYTES, writes=True):
        self.path = root / NAME
        self.limit = limit
        self.writes = writes
        # Whether the file or a plan in it was damaged, for whoever tells of it. The packets give
        # the plan again.
        self.damaged = False

    def _connect(self, mode):
        uri = f"{self.path.absolute().as_uri()}?mode={mode}"
        db = sqlite3.connect(uri, uri=True, timeout=1, isolation_level=None)
        db.execute("PRAGMA trusted_schema=OFF")
        # A damaged name must not hide the other rows. Its checksum tells.
        db.text_factory = partial(str, encoding="utf-8", errors="replace")
        return closing(db)

    def _failed(self, error):
        """Another process can have the file at the moment. One that is damaged has to go, once
        somebody comes who may write. Return whether it did."""
        broken = getattr(error, "sqlite_errorcode", 0) & 0xFF in _BROKEN
        if broken and self.writes:
            self.drop()
            self.damaged = True
        return broken and self.writes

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
            if raw is None:
                return None
            state = _unpack(raw, MAX_STATE)
            if hashlib.sha256(state).hexdigest() == plan.state_sha256:
                return state
        except _DAMAGED:
            pass
        self.damaged = True
        return None

    def sessions(self, chain):
        """The connections that have a plan, in no order."""
        query = "SELECT session FROM plans WHERE chain=? ORDER BY random()"
        rows = self._read(lambda db: db.execute(query, (chain,)).fetchall())
        return [session for (session,) in rows or () if isinstance(session, str)]

    def _one(self, db, chain, session, after=-1):
        row = db.execute(
            f"SELECT {_COLUMNS} FROM plans WHERE chain=? AND session=? AND through>?",
            (chain, session, after),
        ).fetchone()
        if row is None:
            return None
        *names, sha, parts = row
        try:
            raw = _unpack(parts, MAX_DOC)
            found = Plan(*names, ())
            if found.digest(chain, session, raw) == sha:
                return found._replace(parts=json.loads(raw))
        except _DAMAGED:
            pass
        self.damaged = True
        return None

    def put(self, chain, plans, count):
        """Keep new plans, each with its state, from a snapshot with `count` files. It does not
        replace what one with more files had. Any other plan that was there is of files that have
        changed, or the snapshot would have used it."""
        if self.path.is_symlink():
            return
        rows = []
        for session, (new, state) in plans.items():
            raw = json.dumps(new.parts, separators=(",", ":")).encode()
            state = None if state is None else zlib.compress(state, 1)
            names = new.digest(chain, session, raw), zlib.compress(raw, 1), state
            rows.append((chain, session, *new[:-1], *names))
        # A damaged file makes room for a new one.
        self._put(rows, count) or self._put(rows, count)

    def _put(self, rows, count):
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
                    chain, session, program, *_ = row
                    newer = self._one(db, chain, session, count)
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
