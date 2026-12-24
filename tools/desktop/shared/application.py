"""Trusted publisher and authenticated reader for a bounded, sealed shared workspace."""

from __future__ import annotations

import tempfile
import time
from contextlib import contextmanager
from pathlib import Path

from ..investigation import archive, case_writer, retention, snapshots, views
from ..investigation.common import MIB, Problem, check_cancel, confined, digest
from ..investigation.ingest import SEARCH_FLAGS
from ..investigation.repository import file_hash
from ..storage import census
from ..workspace import Workspace
from .generations import MAX_FILES, MAX_TOTAL, SCHEMA, Generations, validate_inventory
from .objects import sha, verify
from .state import database

READS = frozenset(
    (
        "status",
        "search-sessions",
        "query",
        "unassigned",
        "open",
        "evidence",
        "replay",
        "topology",
        "graph-query",
        "quality",
        "annotations",
        "verify-job",
        "case-verify",
    )
)
WRITES = frozenset(("case-export",))
MAX_REQUESTS = 256
MAX_READERS = 4


def inventory(ws, *, rebuild=False, schema=SCHEMA):
    """Caller owns the native workspace exclusively. Never carry path-bound search catalogs."""
    repo = ws.repo
    state = repo.load()
    if len(state["snapshots"]) > MAX_REQUESTS:
        raise Problem("service_work", "snapshots", "reduce_input")
    chain = retention.verified_chain(repo.path)
    files = census(repo.path, max_entries=MAX_FILES)
    verify(files.bytes <= MAX_TOTAL)
    # What an unfinished import left goes away later. A published file may not.
    unused = set(repo.unused(state))
    rows = []
    for path, size in sorted(files.files.items(), key=lambda item: item[0].as_posix()):
        name = path.relative_to(repo.path)
        if name.parts[0] == "work" and name.parts[2:3] == ("catalog",):
            continue
        if not unused.isdisjoint(path.parents):
            continue
        rows.append(dict(path=name.as_posix(), bytes=size, sha256=file_hash(path)))
    manifest = dict(
        schema=schema,
        snapshot=state["current_snapshot"],
        native_manifest=digest(state),
        native_revision=state["revision"],
        snapshot_bindings={pin: digest(inputs) for pin, inputs in state["snapshots"].items()},
        executables=snapshots.executable_hashes(ws.native.paths),
        files=rows,
    )
    if schema == SCHEMA:
        manifest["retention_chain"] = chain
    validate_inventory(manifest)
    seen = set()
    verify(state["inputs"] == state["snapshots"][state["current_snapshot"]])
    for key in state["snapshots"]:
        check_cancel(ws.native.flag)
        snapshot, datasets = repo.open_snapshot(state, key)
        for data in datasets.values():
            root = data["directory"]
            if root in seen:
                continue
            seen.add(root)
            for member in data["objects"]:
                if member["status"] == "committed":
                    capture = root / "sources" / f"{member['member']}.pcap"
                    verify(
                        capture.stat().st_size == member["bytes"]
                        and file_hash(capture) == member["sha256"]
                    )
            if data["projection"] and rebuild:
                ws.native(
                    "pcap-search",
                    "sync",
                    root / "chain.json",
                    root / "ledger",
                    root / "catalog",
                    root / "sources",
                    *SEARCH_FLAGS,
                )
            verify(views.matches_projection(ws.native, snapshot, data))
    return manifest


@contextmanager
def admission(state):
    """Session locks release on disconnect. Never wait in a transaction during service I/O."""
    with database(state.dsn) as db:
        for slot in range(MAX_READERS):
            (acquired,) = db.execute(
                "SELECT pg_try_advisory_lock(hashtextextended(%s,1))",
                (f"{state.workspace}:{slot}",),
            ).fetchone()
            if acquired:
                yield
                return
        raise Problem("workspace_busy", "workspace", "retry")


class SharedReader:
    def __init__(self, state, workspace, pin):
        self._state = state
        self._ws = workspace
        self.pin = pin
        self.snapshots = tuple(workspace.repo.load()["snapshots"])
        self.requests = 0
        self.deadline = time.monotonic() + 300

    def export(self, request, output):
        result = self.call("case-export", request)
        path = confined(self._ws.repo.path.parent, result.pop("file"))
        raw = case_writer._file(path, archive.MAX_PACKAGE)
        verify(sha(raw) == result["archive_sha256"])
        self._state.authorize("editor")
        archive.publish(output, raw)
        result.pop("pin")  # A scratch-only retention pin cannot outlive this reader.
        return result

    def call(self, operation, request):
        if operation not in READS | WRITES:
            raise Problem("invalid_operation", "shared", "check_request")
        self.requests += 1
        if self.requests > MAX_REQUESTS or time.monotonic() > self.deadline:
            raise Problem("service_work", "requests", "open_reader")
        role = "editor" if operation in WRITES else "reader"
        self._state.authorize(role)
        result = self._ws.call(operation, request)
        self._state.authorize(role)
        return result


@contextmanager
def open_reader(
    generations: Generations, scratch, binary, *, sessions="postgres", revision=None, shadow=None
):
    """Each operation uses a single published pin. Editors may validate an unpublished seal."""
    state = generations.state
    pin = generations.pin(revision, stage=shadow)
    with admission(state), tempfile.TemporaryDirectory(dir=scratch) as folder:
        root = Path(folder)
        ws = Workspace(
            root, root, binary, shared=state, session_provider=sessions, max_bytes=640 * MIB
        )
        with ws.reserve(MAX_TOTAL + 64 * MIB):
            generations.restore(pin, ws.repo.path, ws.native.flag)
            verify(inventory(ws, rebuild=True, schema=pin.inventory["schema"]) == pin.inventory)
            ws.native.check_space()
        try:
            yield SharedReader(state, ws, pin)
        finally:
            if ws.session_index is not None:
                ws.session_index.close()
