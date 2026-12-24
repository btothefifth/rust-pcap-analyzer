"""Bounded file writers and read-only adapters for one session generation."""

import sqlite3
from contextlib import closing, contextmanager
from io import BytesIO
from pathlib import Path

from .. import snapshots
from .common import Problem, check_cancel
from .session_query import FIELDS, MAX_ROWS
from .session_sql import compile_sql

DUCK_VERSION = "1.5.6"
MAX_FILE = 160 << 20
DUCK_CONFIG = {
    "threads": 2,
    "memory_limit": "256MB",
    "max_temp_directory_size": "0B",
    "autoinstall_known_extensions": False,
    "autoload_known_extensions": False,
}
# The canonical time keys span the entire u128 range, beyond DECIMAL(38).
DIGESTS = {"input", "session", "scope_id"}
PORTS = {"initiator_port", "responder_port"}
COUNTS = {"frame_count", "payload_bytes"}


def duckdb_driver():
    try:
        import duckdb
    except ImportError as exc:
        raise Problem("provider_unavailable", "duckdb", "install_provider") from exc
    if duckdb.__version__ != DUCK_VERSION:
        raise Problem("provider_version", "duckdb", "install_provider", required=DUCK_VERSION)
    return duckdb


@contextmanager
def duck_connection(path=None, *, read_only=False):
    duckdb = duckdb_driver()
    try:
        with duckdb.connect(str(path or ":memory:"), config=DUCK_CONFIG, read_only=read_only) as db:
            yield db
    except duckdb.Error as exc:
        raise Problem("session_index_failed", "duckdb", "rebuild") from exc


def typed_column(field):
    if field in DIGESTS:
        return f"unhex({field})"
    if field in PORTS:
        return f"{field}::USMALLINT"
    if field in COUNTS:
        return f"{field}::UBIGINT"
    if field == "tcp_closed":
        return f"{field}::BOOLEAN"
    return field


def text_column(field):
    if field in DIGESTS:
        return f"lower(hex({field}))"
    if field in PORTS or field in COUNTS:
        return f"lpad({field}::VARCHAR,{5 if field in PORTS else 20},'0')"
    if field == "tcp_closed":
        return f"{field}::INTEGER::VARCHAR"
    return field


def columns(transform):
    return ", ".join(f"{transform(field)} AS {field}" for field in FIELDS)


def load_typed(db, rows, flag=None):
    """No staging CSV or inferred literal types. No single bind exceeds 512 rows."""
    unnest = ", ".join(f"unnest(?::VARCHAR[]) AS {key}" for key in FIELDS)
    select = f"SELECT {columns(typed_column)} FROM (SELECT {unnest})"
    db.execute(f"CREATE TABLE typed AS {select} LIMIT 0", [[] for _ in FIELDS])
    for start in range(0, len(rows), 512):
        if flag is not None:
            check_cancel(flag)
        db.execute(
            f"INSERT INTO typed {select}", list(zip(*rows[start : start + 512], strict=True))
        )


def write_parquet(
    db, path, *, order="transport, first_ns, input, session", compression="zstd", group_size=16384
):
    db.sql(f"SELECT * FROM typed ORDER BY {order}").write_parquet(
        str(path), compression=compression, row_group_size=group_size
    )


def typed_view(db, path=None):
    source = db.read_parquet(str(path), hive_partitioning=False) if path else db.table("typed")
    source.project(columns(text_column)).create_view("sessions")


class SQLReader:
    def __init__(self, db, path: Path | None):
        self.db, self.path = db, path

    def run(self, plan):
        statement = compile_sql(plan)
        with closing(self.db.cursor()) as cur:
            if isinstance(self.db, sqlite3.Connection):
                return cur.execute(*statement).fetchall()
            try:
                return cur.execute(*statement).fetchall()
            except duckdb_driver().Error as exc:
                raise Problem("session_index_failed", "duckdb", "rebuild") from exc

    def ordered(self):
        return self.db.execute(
            f"SELECT {', '.join(FIELDS)} FROM sessions ORDER BY input,session LIMIT {MAX_ROWS + 1}"
        ).fetchall()

    def size(self):
        return self.path.stat().st_size


def write(provider, path, rows, flag):
    if provider == "sqlite-file":
        from .session_index import build

        with closing(sqlite3.connect(path)) as db:
            db.set_progress_handler(flag.is_set, 1000)
            build(db, rows)
    else:
        with duck_connection() as db:
            load_typed(db, rows, flag)
            write_parquet(db, path)
    if path.stat().st_size > MAX_FILE:
        raise Problem("view_limit", "sessions", "reduce_input")


@contextmanager
def reader(provider, path, flag, *, private=False):
    if provider == "sqlite-file":
        with closing(
            sqlite3.connect(
                path.as_uri() + "?mode=ro&immutable=1", uri=True, check_same_thread=False
            )
        ) as db:
            db.set_progress_handler(flag.is_set, 1000)
            db.execute("PRAGMA trusted_schema=OFF")
            db.execute("PRAGMA temp_store=MEMORY")
            db.execute("PRAGMA query_only=ON")
            if db.execute("PRAGMA integrity_check").fetchone() != ("ok",):
                raise Problem("projection_mismatch", "sessions", "rebuild")
            if not private:
                yield SQLReader(db, path)
                return
            image = snapshots.copy_database(db)
        with closing(image):
            image.set_progress_handler(flag.is_set, 1000)
            image.execute("PRAGMA temp_store=MEMORY")
            yield SQLReader(image, path)
    else:
        # Keep the file and relation alive. A workspace path is never a DuckDB glob.
        with duck_connection() as db, path.open("rb") as stream:
            data = BytesIO(stream.read(MAX_FILE + 1)) if private else stream
            source = db.read_parquet(data, hive_partitioning=False)
            source.project(columns(text_column)).create_view("sessions")
            yield SQLReader(db, path)
