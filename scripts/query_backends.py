"""Layouts for the bounded synthetic query workload, including the original controls."""

import csv
import queue
import sqlite3
import threading
import time
from contextlib import ExitStack, closing, contextmanager
from types import SimpleNamespace

from scripts.local_services import service
from tools.desktop.investigation import session_files, session_index, session_postgres
from tools.desktop.investigation.common import digest
from tools.desktop.investigation.session_query import FIELDS, Atom
from tools.desktop.investigation.session_services import ClickHouse, OpenSearch
from tools.desktop.investigation.session_sql import compile_sql

REMOTE = {
    "column": "column",
    "search": "search",
    "column-typed": "column",
    "search-seek": "search",
    "postgres": "postgres",
}
EMBEDDED = (
    "sqlite",
    "sqlite-scan",
    "sqlite-composite",
    "duckdb",
    "duckdb-native",
    "parquet",
    "parquet-time",
    "parquet-snappy",
    "parquet-plain",
    "parquet-lookup",
)


class Embedded(session_files.SQLReader):
    def explain(self, plan):
        sql, args = compile_sql(plan)
        if isinstance(self.db, sqlite3.Connection):
            return self.db.execute("EXPLAIN QUERY PLAN " + sql, args).fetchall()
        return self.db.execute("EXPLAIN ANALYZE " + sql, args).fetchall()

    def metrics(self):
        if isinstance(self.db, sqlite3.Connection):
            try:
                pages = self.db.execute(
                    "SELECT name,count(*),sum(pgsize),sum(payload),sum(unused) "
                    "FROM dbstat GROUP BY name ORDER BY name"
                ).fetchall()
            except sqlite3.OperationalError:
                pages = None
            return dict(sqlite_pages_payload_unused=pages)
        if self.path.suffix == ".parquet":
            return dict(
                parquet_columns=self.db.execute(
                    "SELECT row_group_id,path_in_schema,compression,encodings,"
                    "total_compressed_size,"
                    "total_uncompressed_size FROM parquet_metadata(?)",
                    [str(self.path)],
                ).fetchall()
            )
        return {}


class Lookup(Embedded):
    """Exact lookup via a narrow key/ordinal table, verified against the data on open."""

    def __init__(self, db, path, load):
        super().__init__(db, path)
        self.sidecar = path.with_suffix(".lookup")
        keys = db.execute("SELECT session, file_row_number FROM physical ORDER BY 2").fetchall()
        if load:
            with closing(sqlite3.connect(self.sidecar)) as side:
                side.execute(
                    "CREATE TABLE positions(id BLOB, pos INTEGER, PRIMARY KEY(id,pos)) "
                    "WITHOUT ROWID"
                )
                side.executemany("INSERT INTO positions VALUES (?,?)", keys)
                side.commit()
        self.uri = self.sidecar.as_uri() + "?mode=ro&immutable=1"
        with closing(sqlite3.connect(self.uri, uri=True)) as side:
            if side.execute("SELECT id,pos FROM positions ORDER BY pos").fetchall() != keys:
                raise ValueError("lookup mismatch")

    def run(self, plan):
        return self._execute(plan, explain=False)

    def explain(self, plan):
        return self._execute(plan, explain=True)

    def _execute(self, plan, *, explain):
        term = plan.expression
        if not (isinstance(term, Atom) and term.field == "session" and term.op == "eq"):
            return super().explain(plan) if explain else super().run(plan)
        lookup = "SELECT pos FROM positions WHERE id=?"
        key = (bytes.fromhex(term.value),)
        with closing(sqlite3.connect(self.uri, uri=True)) as side:
            if explain:
                positions = side.execute("EXPLAIN QUERY PLAN " + lookup, key).fetchall()
            pos = [r[0] for r in side.execute(lookup, key)]
        sql, params = compile_sql(plan)
        sql = sql.replace(
            "FROM sessions WHERE",
            "FROM sessions WHERE file_row_number IN (SELECT unnest(?::BIGINT[])) AND",
        )
        with closing(self.db.cursor()) as cur:
            prefix = "EXPLAIN ANALYZE " if explain else ""
            result = cur.execute(prefix + sql, [pos, *params]).fetchall()
        return dict(sqlite=positions, duckdb=result) if explain else result

    def size(self):
        return super().size() + self.sidecar.stat().st_size


@contextmanager
def embedded(name, root, rows):
    if name.startswith("sqlite"):
        path = root / "sessions.sqlite"
        db = (
            sqlite3.connect(path, check_same_thread=False)
            if rows is not None
            else sqlite3.connect(
                path.as_uri() + "?mode=ro&immutable=1", uri=True, check_same_thread=False
            )
        )
        with closing(db):
            if rows is not None:
                session_index.build(db, rows, indexes=name == "sqlite")
                if name == "sqlite-composite":
                    db.execute("PRAGMA query_only=OFF")
                    for key, columns in (
                        ("session", "session,input"),
                        ("transport", "transport,responder_port,input,session"),
                        ("initiator", "initiator_ip,initiator_port,first_ns,input,session"),
                        ("responder", "responder_ip,responder_port,first_ns,input,session"),
                    ):
                        db.execute(f"CREATE INDEX by_{key} ON sessions({columns})")
                    db.commit()
            db.execute("PRAGMA query_only=ON")
            yield Embedded(db, path)
        return
    if name == "duckdb-native":
        path = root / "sessions.duckdb"
        with session_files.duck_connection(path, read_only=rows is None) as db:
            if rows is not None:
                session_files.load_typed(db, rows)
                session_files.typed_view(db)
                db.execute("CHECKPOINT")
            yield Embedded(db, path)
        return
    path = root / "sessions.parquet"
    with session_files.duck_connection() as db:
        if name == "duckdb":
            if rows is not None:
                src = root / "rows.csv"
                with src.open("x", newline="") as out:
                    csv.writer(out).writerows(rows)
                db.read_csv(
                    str(src), header=False, columns=dict.fromkeys(FIELDS, "VARCHAR")
                ).write_parquet(str(path))
            db.read_parquet(str(path)).create_view("sessions")
        else:
            if rows is not None:
                session_files.load_typed(db, rows)
                opts = {
                    "parquet-time": dict(order="first_ns, input, session"),
                    "parquet-snappy": dict(compression="snappy"),
                    "parquet-plain": dict(compression="uncompressed"),
                }.get(name, {})
                session_files.write_parquet(db, path, **opts)
                db.execute("DROP TABLE typed")
            if name == "parquet-lookup":
                db.read_parquet(str(path), file_row_number=True).create_view("physical")
                mapping = session_files.columns(session_files.text_column)
                db.sql(f"SELECT {mapping},file_row_number FROM physical").create_view("sessions")
                yield Lookup(db, path, rows is not None)
                return
            session_files.typed_view(db, path)
        yield Embedded(db, path)


class ColumnBenchmark(ClickHouse):
    def metrics(self):
        return dict(
            parts=self.query(
                "SELECT active,count(*),sum(rows),sum(marks),sum(bytes_on_disk) FROM system.parts "
                "WHERE database='default' AND table=? GROUP BY active ORDER BY active",
                (self.name,),
            ),
            columns=self.query(
                "SELECT name,type,data_compressed_bytes,data_uncompressed_bytes,marks_bytes "
                "FROM system.columns WHERE database='default' AND table=? ORDER BY position",
                (self.name,),
            ),
            merges=int(
                self.command(
                    "SELECT count(*) FROM system.merges WHERE database='default' AND table=?",
                    (self.name,),
                )
            ),
        )


class SearchBenchmark(OpenSearch):
    profiles = None

    def search(self, req):
        if self.profiles is None:
            return super().search(req)
        data = super().search(dict(req, profile=True))
        self.profiles.append(data["profile"])
        return data

    def explain(self, plan):
        self.profiles = []
        try:
            self.run(plan)
            return self.profiles
        finally:
            self.profiles = None

    def metrics(self):
        return self.client.json("GET", self.base + "/_stats/segments,merge,refresh,docs,store")[1][
            "_all"
        ]["primaries"]


class PostgresBenchmark(session_postgres.Postgres):
    pool = None

    @contextmanager
    def readers(self, count):
        with ExitStack() as stack:
            readers = queue.SimpleQueue()
            for _ in range(count):
                conn = stack.enter_context(session_postgres.connection(self.client))
                conn.autocommit = True
                readers.put(session_postgres.Postgres(conn, *self.keys))
            self.pool = readers
            try:
                yield
            finally:
                self.pool = None

    def run(self, plan):
        if self.pool is None:
            return super().run(plan)
        reader = self.pool.get(timeout=5)
        try:
            return reader.run(plan)
        finally:
            self.pool.put(reader)

    def load(self, rows):
        before = self.db.execute("SELECT pg_current_wal_insert_lsn()").fetchone()[0]
        super().load(rows, threading.Event())
        self.db.commit()
        self.wal = int(
            self.db.execute(
                "SELECT pg_wal_lsn_diff(pg_current_wal_insert_lsn(), %s)", (before,)
            ).fetchone()[0]
        )

    def metrics(self):
        return dict(
            wal=self.wal,
            vacuum_ns=self.vacuum(),
            correlation=self.db.execute(
                "SELECT attname,correlation FROM pg_stats WHERE tablename=%s ORDER BY attname",
                (session_postgres.TABLE,),
            ).fetchall(),
            indexes=self.db.execute(
                "SELECT indexrelname, pg_relation_size(indexrelid) FROM pg_stat_user_indexes "
                "WHERE relname=%s ORDER BY 1",
                (session_postgres.TABLE,),
            ).fetchall(),
        )

    def vacuum(self):
        self.db.commit()
        self.db.autocommit = True
        start = time.perf_counter_ns()
        self.db.execute(f"VACUUM ANALYZE {session_postgres.TABLE}")
        return time.perf_counter_ns() - start


@contextmanager
def server(name, volume):
    service_name = REMOTE[name]
    with service(service_name, volume) as client:
        if name == "postgres":
            with session_postgres.connection(SimpleNamespace(dsn=client.dsn)) as db:
                engine = PostgresBenchmark(db, digest("workload"), digest("generation"))
                engine.client = client
                yield engine
        else:
            cls = ColumnBenchmark if service_name == "column" else SearchBenchmark
            yield cls(client, tuned=name != service_name)
