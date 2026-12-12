"""One replaceable, in-memory SQLite index per serialized workspace owner."""

import sqlite3
import weakref
from contextlib import closing
from copy import deepcopy
from functools import lru_cache

from . import semantic_search
from .common import Problem, check_cancel
from .session_query import FIELDS, MAX_ROWS, encode, project

INDEX_FIELDS = (
    "session",
    "transport",
    "initiator_ip",
    "responder_ip",
    "initiator_port",
    "responder_port",
    "first_ns",
    "last_ns",
)


def observations(inputs, flag):
    encode_key = lru_cache(maxsize=4096, typed=True)(encode)
    total = 0
    for key, data in sorted(inputs.items()):
        check_cancel(flag)
        for row in semantic_search.sessions(data).values():
            check_cancel(flag)
            total += 1
            if total > MAX_ROWS:
                raise Problem("view_limit", "sessions", "reduce_input")
            yield project(key, row, encode_key)


def build(db, rows):
    db.execute("PRAGMA temp_store=MEMORY")
    db.execute("PRAGMA page_size=4096")
    db.execute("PRAGMA max_page_count=8192")
    cols = ", ".join(f"{k} TEXT" for k in FIELDS)
    db.execute(f"CREATE TABLE sessions ({cols},PRIMARY KEY(input,session))")
    db.executemany(f"INSERT INTO sessions VALUES ({','.join('?' for _ in FIELDS)})", rows)
    for field in INDEX_FIELDS:
        keys = "session,input" if field == "session" else f"{field},input,session"
        db.execute(f"CREATE INDEX by_{field} ON sessions({keys})")
    db.commit()
    db.execute("PRAGMA query_only=ON")


class Index:
    def __init__(self, snapshot, inputs, flag):
        self.snapshot = snapshot
        self.db = sqlite3.connect(":memory:", check_same_thread=False)
        self.close = weakref.finalize(self, self.db.close)
        try:
            self.db.set_progress_handler(flag.is_set, 1000)
            build(self.db, observations(inputs, flag))
            count, untimed = self.db.execute(
                "SELECT COUNT(*),COUNT(*)-COUNT(first_ns) FROM sessions"
            ).fetchone()
            self.coverage = dict(
                sessions=count,
                untimed=untimed,
                gaps=[
                    dict(input=key, member=obj["member"])
                    for key, data in sorted(inputs.items())
                    for obj in data["objects"]
                    if obj["status"] == "gap"
                ],
            )
        except BaseException:
            self.close()
            raise

    def search(self, plan):
        if plan.snapshot != self.snapshot:
            raise Problem("snapshot_mismatch", "sessions", "reopen_under_snapshot")
        with closing(self.db.execute(*plan.sql())) as cursor:
            return plan.page(cursor.fetchall(), deepcopy(self.coverage))


def search(workspace, inputs, plan):
    flag = workspace.native.flag
    index = workspace.session_index
    check_cancel(flag)
    try:
        if index is None or index.snapshot != plan.snapshot:
            if index is not None:
                index.close()
                workspace.session_index = None
            index = Index(plan.snapshot, inputs, flag)
            workspace.session_index = index
        result = index.search(plan)
        check_cancel(flag)
        return result
    except sqlite3.Error as exc:
        check_cancel(flag)
        raise Problem("session_index_failed", "sessions", "rebuild") from exc
