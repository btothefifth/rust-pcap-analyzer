"""Admission, publication and reuse of one pinned session view per workspace."""

import os
import sqlite3
import tempfile
import weakref
from contextlib import ExitStack, contextmanager
from copy import deepcopy
from functools import lru_cache
from pathlib import Path
from typing import Protocol

from .. import snapshots
from . import health, semantic_search, session_files, session_postgres
from .common import HEX, Problem, canonical, check_cancel, checked, digest, read, seal, sync
from .repository import file_hash
from .session_query import FIELDS, MAX_ROWS, Plan, described, encode, project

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


# Room for MAX_ROWS sessions with all indexes, about 2 KB for each.
PAGES = session_files.MAX_FILE // 4096


def selected(inputs, flag, window=None, within=None):
    """The sessions of a snapshot, or only those that were active in a period. One without a
    time could belong to any period."""
    total = 0
    for key, data in sorted(inputs.items()):
        check_cancel(flag)
        for row in semantic_search.sessions(data).values():
            check_cancel(flag)
            first, last = row["first_timestamp_ns"], row["last_timestamp_ns"]
            if window and None not in (first, last):
                if int(first) >= window[1] or int(last) < window[0]:
                    continue
            if within and not within.matches(row):
                continue
            total += 1
            if total > MAX_ROWS:
                raise Problem("view_limit", "sessions", "choose_period", limit=MAX_ROWS)
            yield key, row


def observations(inputs, flag):
    encode_key = lru_cache(maxsize=4096, typed=True)(encode)
    for key, row in selected(inputs, flag):
        yield project(key, row, encode_key)


def build(db, rows, *, indexes=True):
    db.execute("PRAGMA temp_store=MEMORY")
    db.execute("PRAGMA page_size=4096")
    db.execute(f"PRAGMA max_page_count={PAGES}")
    cols = ", ".join(f"{k} TEXT" for k in FIELDS)
    db.execute(f"CREATE TABLE sessions ({cols},PRIMARY KEY(input,session))")
    db.executemany(f"INSERT INTO sessions VALUES ({','.join('?' for _ in FIELDS)})", rows)
    for field in INDEX_FIELDS if indexes else ():
        keys = "session,input" if field == "session" else f"{field},input,session"
        db.execute(f"CREATE INDEX by_{field} ON sessions({keys})")
    db.commit()
    db.execute("PRAGMA query_only=ON")


class SessionReader(Protocol):
    def run(self, plan: Plan) -> list[tuple]: ...
    def ordered(self) -> list[tuple]: ...


LAYOUTS = {
    "sqlite": "sqlite.memory.v1",
    "sqlite-file": "sqlite.file.v1",
    "duckdb": f"duckdb.{session_files.DUCK_VERSION}.parquet.zstd.v1",
    "postgres": "postgres.16.v1",
    "clickhouse": "clickhouse.26.3.v1",
    "opensearch": "opensearch.2.19.3.v1",
}
FILES = {"sqlite-file": "sessions.sqlite", "duckdb": "sessions.parquet"}


def validate_provider(name):
    if not isinstance(name, str) or name not in LAYOUTS:
        raise Problem("unsupported_provider", "sessions", "configure_binding")
    if name == "duckdb":
        session_files.duckdb_driver()
    if name == "postgres":
        session_postgres.driver()
    if name in ("clickhouse", "opensearch"):
        from . import session_services

        session_services.address(name)
    return name


def bind(workspace):
    provider = workspace.session_provider
    if provider == "postgres" and workspace.shared is None:
        raise Problem("provider_unavailable", "postgres", "configure_binding")
    if provider in ("clickhouse", "opensearch"):
        from . import session_services

        workspace.session_port = session_services.address(provider)


def verify(reader: SessionReader, rows):
    for action in ("run", "ordered"):
        if not callable(getattr(reader, action, None)):
            raise Problem("provider_capability", action, "configure_binding")
    if reader.ordered() != rows:
        raise Problem("projection_mismatch", "sessions", "rebuild")


def manifest(provider, pin, inputs, rows):
    coverage = dict(
        sessions=len(rows),
        untimed=sum(row[FIELDS.index("first_ns")] is None for row in rows),
        gaps=[
            dict(input=key, member=obj["member"])
            for key, data in sorted(inputs.items())
            for obj in data["objects"]
            if obj["status"] == "gap"
        ],
    )
    return dict(
        schema="pcap-evidence.session-view.v1",
        snapshot=checked(pin),
        layout=LAYOUTS[provider],
        provider=provider,
        rows_sha256=digest(rows),
        coverage=coverage,
    )


def directory(workspace, pin):
    return workspace.repo.path / "session-views" / workspace.session_provider / checked(pin)


def inventory(provider, root, verified=None):
    expected = {"manifest.json"}
    if provider in FILES:
        expected.add(FILES[provider])
    if not root.is_dir():
        raise Problem("projection_unavailable", "sessions", "publish_sessions", provider=provider)
    if {p.name for p in root.iterdir()} != expected:
        raise Problem("projection_mismatch", "sessions", "rebuild")
    metadata = read(root / "manifest.json", 1 << 20)
    required = {"identity", "persistent", "generation"}
    if provider in FILES:
        required.add("file")
    identity = metadata.get("identity") if isinstance(metadata, dict) else None
    if (
        not isinstance(identity, dict)
        or metadata.keys() != required
        or metadata["persistent"] is not True
        or not isinstance(metadata["generation"], str)
        or not HEX.fullmatch(metadata["generation"])
        or (provider in FILES or provider == "postgres")
        and metadata["generation"] != digest(identity)
    ):
        raise Problem("projection_mismatch", "sessions", "rebuild")
    if provider in FILES:
        path = root / FILES[provider]
        size = path.stat().st_size
        if size > session_files.MAX_FILE:
            raise Problem("projection_mismatch", "sessions", "rebuild")
        if verified is None or snapshots.identity(path) != verified:
            if metadata.get("file") != dict(name=path.name, size=size, sha256=file_hash(path)):
                raise Problem("projection_mismatch", "sessions", "rebuild")
    return metadata


@contextmanager
def _reader(workspace, root, generation, rows=None, provider=None):
    provider, flag = provider or workspace.session_provider, workspace.native.flag
    with ExitStack() as stack:
        if provider == "sqlite":
            db = sqlite3.connect(":memory:", check_same_thread=False)
            stack.callback(db.close)
            db.set_progress_handler(flag.is_set, 1000)
            build(db, rows)
            yield session_files.SQLReader(db, None)
        elif provider in FILES:
            path = root / FILES[provider]
            if rows is not None:
                session_files.write(provider, path, rows, flag)
                with path.open("rb") as stream:
                    os.fsync(stream.fileno())
            with session_files.reader(provider, path, flag) as engine:
                yield engine
        elif provider == "postgres":
            with session_postgres.reader(workspace.shared, generation, rows, flag) as engine:
                yield engine
        else:
            from . import session_services

            engine = session_services.connect(provider, generation, workspace.session_port)
            if rows is not None:
                engine.load(rows)
            yield engine


def _validate(workspace, root, expected, rows, *, republish=False):
    metadata = inventory(workspace.session_provider, root)
    generation = checked(metadata.get("generation"))
    if metadata.get("identity") != expected:
        raise Problem("projection_mismatch", "sessions", "rebuild")
    if republish and workspace.session_provider == "postgres":
        # The local marker can outlive the service rows or move to another workspace.
        # COPY only into an empty scope. A conflicting or partial inventory is an error.
        with _reader(workspace, root, generation, rows) as engine:
            verify(engine, rows)
    with _reader(workspace, root, generation) as engine:
        verify(engine, rows)
    return metadata


def publish(workspace, inputs, pin):
    """One create-only directory per snapshot and provider. Never write on a read."""
    flag, provider = workspace.native.flag, workspace.session_provider
    rows = sorted(observations(inputs, flag))
    expected = manifest(provider, pin, inputs, rows)
    root = directory(workspace, pin)
    try:
        if provider == "sqlite":
            with _reader(workspace, root, None, rows) as engine:
                verify(engine, rows)
            return dict(identity=expected, generation=digest(expected), persistent=False)
        if root.exists():
            return _validate(workspace, root, expected, rows, republish=True)
        root.parent.mkdir(exist_ok=True, parents=True)
        with tempfile.TemporaryDirectory(dir=root.parent, prefix=".building-") as folder:
            stage = Path(folder)
            # Service tables have no transactional DDL. Isolate abandoned uploads.
            generation = digest(expected)
            if provider in ("clickhouse", "opensearch"):
                generation = digest([generation, stage.name])
            with _reader(workspace, stage, generation, rows) as engine:
                verify(engine, rows)
            metadata = dict(identity=expected, generation=generation, persistent=True)
            if provider in FILES:
                path = stage / FILES[provider]
                metadata["file"] = dict(
                    name=path.name, size=path.stat().st_size, sha256=file_hash(path)
                )
            seal(stage / "manifest.json", metadata)
            check_cancel(flag)
            _validate(workspace, stage, expected, rows)
            workspace.native.check_space()
            check_cancel(flag)
            stage.rename(root)
            sync(root.parent)
            return metadata
    except sqlite3.Error as exc:
        check_cancel(flag)
        raise Problem("session_index_failed", "sessions", "rebuild") from exc


def _provider(workspace, inputs):
    """A published view has the rows of all inputs, so nobody can check it without all of them.
    Then the others are searched in memory."""
    return "sqlite" if inputs.damaged else workspace.session_provider


class Index:
    def __init__(self, workspace, plan, inputs):
        self.snapshot = snapshot = plan.snapshot
        self.selection = plan.window, plan.within
        self.damaged = inputs.damaged.keys()
        self.provider = _provider(workspace, inputs)
        if any(self.selection) and self.provider != "sqlite":
            # The others hold a published view of the whole snapshot.
            name = "time_ns" if plan.window else "within"
            raise Problem("provider_capability", name, "configure_binding")
        if plan.within:
            inputs = plan.within.inputs(inputs)
        self.root = directory(workspace, snapshot)
        self.workspace = weakref.proxy(workspace)
        flag = workspace.native.flag
        self.reader = None
        self.metadata = None
        self.rows = None
        self.point = None
        self.stamp = None
        stack = ExitStack()
        self.close = weakref.finalize(self, stack.close)
        try:
            if self.provider in FILES:
                path = self.root / FILES[self.provider]
                if path.exists():
                    self.stamp = snapshots.identity(path)
            if self.provider != "sqlite":
                self.metadata = inventory(self.provider, self.root)
            rows = self.read(inputs, flag)
            identity = manifest(self.provider, snapshot, inputs, rows)
            self.coverage = identity["coverage"]
            if self.metadata and self.metadata["identity"] != identity:
                raise Problem("projection_mismatch", "sessions", "rebuild")
            if self.provider == "sqlite":
                adapter = _reader(self.workspace, self.root, None, rows, self.provider)
            elif self.provider in FILES:
                adapter = session_files.reader(
                    self.provider, path, flag, private=self.stamp is not None
                )
            else:
                self.rows = rows
                if self.provider == "opensearch":
                    from .session_services import PointInTime

                    self.point = PointInTime(workspace.session_port)
                    stack.callback(self.point.close)
                return
            self.reader = stack.enter_context(adapter)
            verify(self.reader, rows)
            if self.stamp is not None and snapshots.identity(path) != self.stamp:
                raise Problem("projection_mismatch", "sessions", "rebuild")
        except BaseException:
            self.close()
            raise

    def read(self, inputs, flag):
        """The rows of the index, and beside them what else the records say. Many records say
        the same, so it is kept once."""
        encode_key = lru_cache(maxsize=4096, typed=True)(encode)
        rows, self.records, same = [], {}, {}
        for key, row in selected(inputs, flag, *self.selection):
            rows.append(project(key, row, encode_key))
            more = described(inputs[key]["entry"]["capture_point"], row)
            self.records[key, row["identity"]] = same.setdefault(canonical(more), more)
        return sorted(rows)

    def answers(self, plan):
        return (plan.snapshot, (plan.window, plan.within)) == (self.snapshot, self.selection)

    def search(self, plan):
        if not self.answers(plan):
            raise Problem("snapshot_mismatch", "sessions", "reopen_under_snapshot")
        if self.metadata and inventory(self.provider, self.root, self.stamp) != self.metadata:
            raise Problem("projection_mismatch", "sessions", "rebuild")
        if self.reader is not None:
            result = self.reader.run(plan)
        else:
            # One repeatable-read transaction or one immutable service generation.
            with _reader(self.workspace, self.root, checked(self.metadata["generation"])) as reader:
                if self.point is None:
                    verify(reader, self.rows)
                    result = reader.run(plan)
                else:
                    with self.point.bind(reader) as fresh:
                        if fresh:
                            verify(reader, self.rows)
                        result = reader.run(plan)
        page = plan.page(result, deepcopy(self.coverage))
        if not plan.group:
            for row in page["rows"]:
                row.update(deepcopy(self.records[row["input"], row["session"]]))
        return page


def search(workspace, inputs, plan):
    flag = workspace.native.flag
    index = workspace.session_index
    check_cancel(flag)
    try:
        if (
            index is None
            or not index.answers(plan)
            or index.provider != _provider(workspace, inputs)
            or index.damaged != inputs.damaged.keys()
        ):
            if index is not None:
                index.close()
                workspace.session_index = None
            index = Index(workspace, plan, inputs)
            workspace.session_index = index
        result = index.search(plan)
        check_cancel(flag)
        return health.told(result, plan.within.inputs(inputs) if plan.within else inputs)
    except sqlite3.Error as exc:
        check_cancel(flag)
        raise Problem("session_index_failed", "sessions", "rebuild") from exc
