"""Shared, workspace-scoped session projections. A native snapshot owns each row."""

from contextlib import contextmanager

from .common import Problem, check_cancel, checked
from .session_query import FIELDS, MAX_ROWS, NULLABLE
from .session_sql import compile_sql

VERSION = "3.3.2"
TABLE = "pcap_sessions_v1"
COLUMNS = ", ".join(FIELDS)
DDL = (
    f"CREATE TABLE IF NOT EXISTS {TABLE} ("
    'workspace text COLLATE "C" NOT NULL, generation text COLLATE "C" NOT NULL, '
    + ", ".join(f'{k} text COLLATE "C"' + ("" if k in NULLABLE else " NOT NULL") for k in FIELDS)
    + ", PRIMARY KEY (workspace, generation, input, session))",
    f"CREATE INDEX IF NOT EXISTS {TABLE}_session ON {TABLE} "
    "(workspace, generation, session, input)",
    f"CREATE INDEX IF NOT EXISTS {TABLE}_endpoint ON {TABLE} "
    "(workspace, generation, transport, responder_port, first_ns, input, session) "
    "INCLUDE (last_ns)",
)
SOURCE = f"SELECT {COLUMNS} FROM {TABLE} WHERE workspace=%s AND generation=%s"


def driver():
    try:
        import psycopg
    except ImportError as exc:
        raise Problem("provider_unavailable", "postgres", "install_provider") from exc
    if psycopg.__version__ != VERSION:
        raise Problem("provider_version", "postgres", "install_provider", required=VERSION)
    return psycopg


@contextmanager
def connection(shared):
    if shared is None:
        raise Problem("provider_unavailable", "postgres", "configure_binding")
    psycopg = driver()
    try:
        with psycopg.connect(
            shared.dsn,
            connect_timeout=5,
            options="-c statement_timeout=15000 -c lock_timeout=5000",
        ) as conn:
            if conn.info.server_version // 10000 != 16:
                raise Problem("provider_version", "postgres", "configure_binding")
            yield conn
    except psycopg.Error as exc:
        raise Problem("session_index_failed", "postgres", "check_provider") from exc


class Postgres:
    def __init__(self, db, workspace, generation):
        self.db = db
        self.keys = checked(workspace), checked(generation)

    def ordered(self):
        return self.db.execute(
            SOURCE + f" ORDER BY input, session LIMIT {MAX_ROWS + 1}", self.keys
        ).fetchall()

    def statement(self, plan):
        sql, params = compile_sql(plan)
        return f"WITH sessions AS ({SOURCE}) " + sql.replace("?", "%s"), (*self.keys, *params)

    def run(self, plan):
        return self.db.execute(*self.statement(plan)).fetchall()

    def load(self, rows, flag):
        for statement in DDL:
            self.db.execute(statement)
        # Serialize identical publishers. A committed retry is read back before reuse.
        self.db.execute(
            "SELECT pg_advisory_xact_lock(hashtextextended(%s,0))", ("".join(self.keys),)
        )
        if not self.ordered():
            with (
                self.db.cursor() as cur,
                cur.copy(f"COPY {TABLE} (workspace,generation,{COLUMNS}) FROM STDIN") as stream,
            ):
                for pos, row in enumerate(rows):
                    if pos % 512 == 0:
                        check_cancel(flag)
                    stream.write_row((*self.keys, *row))
        if self.ordered() != sorted(rows):
            raise Problem("projection_mismatch", "sessions", "rebuild")
        check_cancel(flag)

    def size(self):
        return self.db.execute("SELECT pg_total_relation_size(%s)", (TABLE,)).fetchone()[0]

    def explain(self, plan):
        sql, params = self.statement(plan)
        return self.db.execute("EXPLAIN (ANALYZE, BUFFERS, FORMAT JSON) " + sql, params).fetchone()[
            0
        ]


@contextmanager
def reader(shared, generation, rows=None, flag=None):
    with connection(shared) as db:
        if rows is None:
            db.execute("SET TRANSACTION ISOLATION LEVEL REPEATABLE READ READ ONLY")
        engine = Postgres(db, shared.workspace, generation)
        if rows is not None:
            engine.load(rows, flag)
        yield engine
