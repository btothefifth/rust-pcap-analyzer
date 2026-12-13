"""Offline desktop archive migration. One selector per immutable completed job."""

import argparse
import hashlib
import json
import os
import re
import sqlite3
import tempfile
from contextlib import closing
from pathlib import Path

from tools.evidence.common import InvalidEvidence, canonical, load_json, publish_new
from tools.evidence.index import TABLE_KEYS, ChainReader, _project, connect_read
from tools.research.contract import safe_file

from . import compact, store
from .quick import sha
from .resources import publish_state
from .storage import WorkspaceBudget
from .worker import BATCH_BYTES, BATCH_EVENTS, _checkpoint

NEW = "events.v2.sqlite"
OLD = "events.sqlite"
POINTER = "archive.json"


def selection(folder):
    pointer = folder / POINTER
    if not pointer.exists() and not pointer.is_symlink():
        return dict(active=OLD, previous=None, revision=0)
    if pointer.is_symlink() or pointer.stat().st_size > 65536:
        raise InvalidEvidence("archive pointer")
    record = load_json(pointer.read_bytes())
    if (
        not isinstance(record, dict)
        or set(record) != {"revision", "active", "previous", "proof"}
        or type(record["revision"]) is not int
        or record["revision"] < 1
        or (record["active"], record["previous"])
        != ((NEW, OLD) if record["revision"] % 2 else (OLD, NEW))
        or not isinstance(record["proof"], dict)
    ):
        raise InvalidEvidence("archive pointer target")
    return record


def current(folder):
    return folder / selection(folder)["active"]


def _legacy_identity(folder):
    # A completed job checkpoints its entire WAL. The main file alone cannot
    # attest a later commit that still lives in an uncheckpointed sidecar.
    path = folder / OLD
    wal = folder / (OLD + "-wal")
    if path.is_symlink() or wal.is_symlink() or (wal.exists() and wal.stat().st_size):
        raise InvalidEvidence("legacy rollback identity requires a checkpointed database")
    return sha(path)


def _checkpointed(db, writer, count, identity, *, paused):
    writer.flush()
    state = dict(
        identity=identity,
        events=writer.first - 1,
        frames=count,
        sha256=writer.digest.hexdigest(),
        block=writer.block,
    )
    if paused:
        state["projection"] = compact.inventory(db)
    db.execute("INSERT OR REPLACE INTO meta VALUES ('checkpoint',?)", (canonical(state).decode(),))
    db.commit()
    _checkpoint(db)


def _full(writer, chain):
    return writer.records and (
        writer.records >= BATCH_EVENTS or len(writer.raw) + len(chain.line) > BATCH_BYTES
    )


def _recover_projection(log, limit, events):
    """Re-derive hot fields and summaries only after an unplanned interruption.

    Digesting the growing projection at every batch would be quadratic. Use
    one bounded temporary copy of the committed prefix in the job directory.
    """
    with (
        tempfile.TemporaryDirectory(dir=log.parent) as root,
        closing(sqlite3.connect(Path(root) / "prefix.sqlite")) as db,
        log.open("rb") as stream,
    ):
        # This comparison is disposable. The real staging file retains its WAL.
        db.execute("PRAGMA journal_mode=OFF")
        db.execute("PRAGMA foreign_keys=ON")
        db.execute("PRAGMA trusted_schema=OFF")
        pages = limit // db.execute("PRAGMA page_size").fetchone()[0]
        db.execute(f"PRAGMA max_page_count={pages}")
        db.executescript(compact.SCHEMA)
        chain = ChainReader(stream)
        writer = compact.Writer(db, chain)
        count = 0
        for wrapper, event in chain:
            if _full(writer, chain):
                writer.flush()
            count, _ = _project(db, wrapper, event, None, None, count, projection=writer)
            if chain.count == events:
                writer.flush()
                return compact.inventory(db)
        raise InvalidEvidence("missing resume prefix")


def backfill(folder, source, limit, *, batches=None):
    """Resume only after validating the pinned prefix. Never edit a sealed generation."""
    path = folder / NEW
    log = folder / "events.ndjson"
    if limit < 256 << 10:
        raise InvalidEvidence("archive staging budget")
    if not log.is_file() or path.is_symlink():
        raise InvalidEvidence("legacy source required")
    identity = dict(
        source=sha(source), log=sha(log), legacy=_legacy_identity(folder), format=compact.VERSION
    )
    if batches is not None and batches < 1:
        raise ValueError("positive batch limit required")
    db = sqlite3.connect(path) if path.exists() else store.initialize(path, archive=True)
    with closing(db), source.open("rb") as capture, log.open("rb") as stream:
        db.execute("PRAGMA foreign_keys=ON")
        db.execute("PRAGMA trusted_schema=OFF")
        db.execute("PRAGMA cache_spill=OFF")
        db.execute("PRAGMA synchronous=FULL")
        db.setlimit(sqlite3.SQLITE_LIMIT_LENGTH, 32 << 20)
        pages = limit // db.execute("PRAGMA page_size").fetchone()[0]
        if db.execute(f"PRAGMA max_page_count={pages}").fetchone()[0] > pages:
            raise InvalidEvidence("archive staging budget")
        if not compact.enabled(db):
            raise InvalidEvidence("invalid staging file")
        if db.execute("SELECT 1 FROM meta WHERE key='seal'").fetchone():
            return shadow(folder, source)
        prior = db.execute("SELECT value FROM meta WHERE key='checkpoint'").fetchone()
        chain = ChainReader(stream)
        iterator = iter(chain)
        writer = compact.Writer(db, chain)
        count = 0
        if prior:
            proof = json.loads(prior[0])
            if proof["identity"] != identity:
                raise InvalidEvidence("migration dependency changed")
            projection = proof.get("projection") or _recover_projection(log, limit, proof["events"])
            if compact.inventory(db) != projection:
                raise InvalidEvidence("resume projection mismatch")
            # A process can stop between ordinary checkpoints. Independently
            # compare the persisted prefix to the still-pinned source chain.
            reader = compact.Reader(db)
            rows = db.execute(f"SELECT {compact.LOCATOR} FROM events e ORDER BY seq_sort")
            for _ in range(proof["events"]):
                item = next(iterator, None)
                row = next(rows, None)
                if not item or not row or canonical(reader.event(row)) != canonical(item[1]):
                    raise InvalidEvidence("resume event mismatch")
                writer.digest.update(chain.line)
            if (
                writer.digest.hexdigest() != proof["sha256"]
                or next(rows, None)
                or proof["frames"] != db.execute("SELECT count(*) FROM packets").fetchone()[0]
                or proof["block"] != db.execute("SELECT count(*)+1 FROM blocks").fetchone()[0]
            ):
                raise InvalidEvidence("resume digest")
            count = proof["frames"]
            writer.first = proof["events"] + 1
            writer.block = proof["block"]
            writer.names.update(row[0] for row in db.execute("SELECT protocol FROM totals"))
        size = source.stat().st_size
        for wrapper, event in iterator:
            if _full(writer, chain):
                _checkpointed(db, writer, count, identity, paused=batches == 1)
                if batches is not None:
                    batches -= 1
                    if not batches:
                        return dict(state="paused", committed=writer.first - 1)
            count, _ = _project(db, wrapper, event, capture, size, count, projection=writer)
        terminal = chain.complete["data"]
        if (
            terminal["source_bytes"] != str(size)
            or terminal["packets"] != str(count)
            or terminal["source_sha256"] != identity["source"]
            or sha(source) != identity["source"]
            or writer.digest.hexdigest() != identity["log"]
            or _legacy_identity(folder) != identity["legacy"]
        ):
            raise InvalidEvidence("backfill source mismatch")
        db.execute("DELETE FROM meta WHERE key='checkpoint'")
        writer.seal(lambda: None)
        db.commit()
        _checkpoint(db)
    return shadow(folder, source)


def _open(path):
    db = store.connect(path)
    db.set_progress_handler(None, 0)
    db.setlimit(sqlite3.SQLITE_LIMIT_LENGTH, 32 << 20)
    return db


def _check_job(folder, seal):
    with (folder / "state.json").open("rb") as stream:
        raw = stream.read(65537)
    if len(raw) > 65536:
        raise InvalidEvidence("archive status size")
    status = json.loads(raw)
    if (
        status["state"] != "complete"
        or status["id"] != seal["generation"]
        or status["source_sha256"] != seal["source_sha256"]
        or status["events"] != str(seal["events"])
        or (status.get("archive") is not None and status["archive"] != seal)
    ):
        raise InvalidEvidence("archive job mismatch")


def _legacy(folder, source, old, *, output=None, max_bytes=None):
    """Verify each original wrapper and all indexed event columns, including nonmatches."""
    log = folder / "events.ndjson"
    if max_bytes is not None and log.stat().st_size > max_bytes:
        raise InvalidEvidence("archive export budget")
    digest = hashlib.sha256()
    total = 0
    rows = old.execute("SELECT * FROM events ORDER BY seq_sort")
    with log.open("rb") as stream:
        chain = ChainReader(stream)
        for wrapper, event in chain:
            seq = event["sequence"]
            expected = (
                seq,
                seq.zfill(20),
                event["kind"],
                event["status"],
                event.get("session"),
                event.get("direction"),
                event.get("protocol"),
                wrapper["previous_sha256"],
                wrapper["event_sha256"],
                canonical(event).decode(),
            )
            if next(rows, None) != expected:
                raise InvalidEvidence("legacy projection mismatch")
            total += len(chain.line)
            if max_bytes is not None and total > max_bytes:
                raise InvalidEvidence("archive export budget")
            digest.update(chain.line)
            if output is not None and output.write(chain.line) != len(chain.line):
                raise OSError("short archive write")
    terminal = chain.complete["data"]
    if (
        next(rows, None)
        or terminal["source_sha256"] != sha(source)
        or terminal["source_bytes"] != str(source.stat().st_size)
        or terminal["packets"] != str(old.execute("SELECT count(*) FROM packets").fetchone()[0])
    ):
        raise InvalidEvidence("legacy source mismatch")
    seal = dict(
        format="desktop.events.v1",
        generation=chain.run_id,
        events=chain.count,
        terminal=chain.previous.hex(),
        log_sha256=digest.hexdigest(),
        source_sha256=terminal["source_sha256"],
        source_bytes=terminal["source_bytes"],
    )
    _check_job(folder, seal)
    return seal


def shadow(folder, source):
    identity = _legacy_identity(folder)
    with closing(_open(folder / NEW)) as db, closing(connect_read(folder / OLD)) as old:
        seal = compact.verify(db)
        legacy = _legacy(folder, source, old)
        if any(seal[field] != value for field, value in legacy.items() if field != "format"):
            raise InvalidEvidence("shadow source mismatch")
        reader = compact.Reader(db)
        reference = old.execute("SELECT body FROM events ORDER BY seq_sort")
        for row in db.execute(f"SELECT {compact.LOCATOR} FROM events e ORDER BY seq_sort"):
            expected = next(reference, None)
            if not expected or canonical(reader.event(row)).decode() != expected[0]:
                raise InvalidEvidence("shadow event mismatch")
        if next(reference, None):
            raise InvalidEvidence("missing shadow events")
        for table in (
            "packets",
            "event_packets",
            "sessions",
            "relations",
            "spans",
            "stream_constraints",
        ):
            sql = f"SELECT * FROM {table} ORDER BY {TABLE_KEYS[table]}"
            before = old.execute(sql)
            if any(row != next(before, None) for row in db.execute(sql)) or next(before, None):
                raise InvalidEvidence("shadow mismatch in " + table)
    if identity != _legacy_identity(folder):
        raise InvalidEvidence("legacy changed during verification")
    return dict(state="verified", archive=seal, legacy_sha256=identity)


def switch(folder, source, revision, *, rollback=False):
    prior = selection(folder)
    if prior["revision"] != revision:
        raise InvalidEvidence("stale archive revision")
    target = prior["previous"] if rollback else NEW
    if not target or prior["active"] == target:
        raise InvalidEvidence("invalid archive transition")
    if target == NEW:
        proof = shadow(folder, source)
    else:
        if _legacy_identity(folder) != prior["proof"]["legacy_sha256"]:
            raise InvalidEvidence("legacy rollback identity changed")
        with closing(connect_read(folder / OLD)) as db:
            proof = dict(archive=_legacy(folder, source, db))
    record = dict(active=target, previous=prior["active"], revision=revision + 1, proof=proof)
    publish_state(folder / POINTER, record)
    return record


def export(folder, source, destination=None, *, max_bytes):
    """Recheck the wrapper chain and binding before publishing a new exact export."""
    pin = selection(folder)
    path = folder / pin["active"]
    with closing(_open(path)) as db:
        is_archive = compact.enabled(db)
        if pin["revision"] and is_archive != (pin["active"] == NEW):
            raise InvalidEvidence("archive layout changed")
        if is_archive:
            total = db.execute("SELECT sum(raw_size) FROM blocks").fetchone()[0]
            if not total or not 0 < total <= max_bytes:
                raise InvalidEvidence("archive export budget")
        with tempfile.TemporaryDirectory(dir=destination.parent if destination else folder) as root:
            temp = Path(root) / "verified.ndjson"
            with temp.open("xb") as output:
                seal = (
                    compact.verify(db, output=output)
                    if is_archive
                    else _legacy(folder, source, db, output=output, max_bytes=max_bytes)
                )
                output.flush()
                os.fsync(output.fileno())
            _check_job(folder, seal)
            if pin["revision"] and seal != pin["proof"]["archive"]:
                raise InvalidEvidence("archive pin mismatch")
            with temp.open("rb") as stream:
                chain = ChainReader(stream)
                for _ in chain:
                    pass
                terminal = chain.complete["data"]
            if (
                chain.run_id != seal["generation"]
                or chain.previous.hex() != seal["terminal"]
                or terminal["source_sha256"] != seal["source_sha256"]
                or sha(source) != seal["source_sha256"]
                or str(source.stat().st_size) != terminal["source_bytes"]
                or terminal["source_bytes"] != seal["source_bytes"]
            ):
                raise InvalidEvidence("archive terminal mismatch")
            if destination:
                publish_new(temp, destination)
    return seal


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument(
        "operation",
        choices=("backfill", "verify", "export", "activate", "rollback", "shadow", "status"),
    )
    parser.add_argument("--workspace", type=Path, required=True)
    parser.add_argument("--capture-root", type=Path, required=True)
    parser.add_argument("--job", required=True)
    parser.add_argument("--disk-bytes", type=int, required=True)
    parser.add_argument("--revision", type=int)
    parser.add_argument("--batches", type=int)
    parser.add_argument("--out", type=Path)
    args = parser.parse_args()
    root = args.workspace.resolve(strict=True)
    if not re.fullmatch("[0-9a-f]{32}", args.job):
        parser.error("job ID required")
    folder = root / "runs" / args.job
    owner = root / ".owner.lock"
    # Windows cannot unlink an open marker. A failed acquisition owns no cleanup.
    with owner.open("x"):
        pass
    try:
        budget = WorkspaceBudget(root, args.disk_bytes)
        margin = budget.available() - (1 << 20)
        status = json.loads((folder / "state.json").read_bytes())
        if status["state"] != "complete" or status.get("layout") == "quick":
            raise InvalidEvidence("requires a completed evidence job")
        source = safe_file(
            args.capture_root.resolve(strict=True),
            json.loads((folder / "job.json").read_bytes())["source"],
        )
        if args.operation == "status":
            return selection(folder)
        if margin < 1 << 20:
            raise ValueError("insufficient workspace headroom")
        if args.operation == "backfill":
            # Already committed staging bytes count toward the same three-way allowance.
            stage = folder / NEW
            capacity = margin + (stage.stat().st_size if stage.is_file() else 0)
            return backfill(folder, source, capacity // 3, batches=args.batches)
        if args.operation == "shadow":
            return shadow(folder, source)
        if args.operation in ("activate", "rollback"):
            return switch(folder, source, args.revision, rollback=args.operation == "rollback")
        if args.operation == "export" and args.out is None:
            parser.error("--out required for export")
        return export(
            folder, source, args.out if args.operation == "export" else None, max_bytes=margin
        )
    finally:
        owner.unlink()


if __name__ == "__main__":
    print(json.dumps(main()))
