"""Bind a desktop read to the published job or migration proof."""

import hashlib
import json
import os
import stat
from itertools import zip_longest

from tools.evidence.common import InvalidEvidence, digest_file, load_json, unsigned
from tools.evidence.index import ChainReader, check_schema, event_links, packet_row, session_row

from . import compact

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


def job_status(folder):
    with (folder / "state.json").open("rb") as stream:
        raw = stream.read(65537)
    if len(raw) > 65536:
        raise InvalidEvidence("archive status size")
    return json.loads(raw)


def check_job(folder, seal, packets):
    status = job_status(folder)
    if (
        status["state"] != "complete"
        or status["id"] != seal["generation"]
        or status["source_sha256"] != seal["source_sha256"]
        or status.get("source_bytes") != seal["source_bytes"]
        or status.get("packets") != str(packets)
        or status["events"] != str(seal["events"])
        or (status.get("archive") is not None and status["archive"] != seal)
    ):
        raise InvalidEvidence("archive job mismatch")


def checkpointed(path):
    for suffix in ("-wal", "-journal"):
        journal = path.with_name(path.name + suffix)
        if (
            path.is_symlink()
            or journal.is_symlink()
            or (journal.exists() and journal.stat().st_size)
        ):
            raise InvalidEvidence("archive requires a checkpointed database")


def completed(path):
    """Standalone indexes and provisional prefixes have no desktop completion proof."""
    folder = path.parent
    if path.name not in (NEW, OLD) or not (
        (folder / "state.json").exists() or (folder / "job.json").exists()
    ):
        return None
    status = job_status(folder)
    if status["state"] != "complete":
        return None
    checkpointed(path)
    if path.name == NEW:
        pin = selection(folder)
        if pin["active"] != NEW:
            raise InvalidEvidence("archive pin mismatch")
        return dict(pin["proof"], job_status=status)
    # A retained legacy reader can still hold the original path after activation.
    if status.get("layout", "legacy") == "legacy":
        pin = selection(folder)
        if pin["revision"] and pin["active"] == OLD:
            return dict(pin["proof"], job_status=status)
    return status


def verify_read(db, path, proof):
    # Check all bytes, including secondary indexes that can hide nonmatches.
    # The workspace owner never writes a completed generation in place.
    digest = proof.get("database_sha256")
    if digest is not None:
        with path.open("rb") as file:
            if hashlib.file_digest(file, "sha256").hexdigest() != digest:
                raise InvalidEvidence("archive projection mismatch")
    expected = proof.get("archive")
    if not compact.enabled(db):
        if expected and expected["format"] != "desktop.events.v1":
            raise InvalidEvidence("archive layout mismatch")
        if digest is None:
            seal = verify_legacy(path.parent, db)
            if expected and expected != seal:
                raise InvalidEvidence("archive pin mismatch")
        else:
            check_schema(db)
            row = db.execute("SELECT body FROM events ORDER BY seq_sort DESC LIMIT 1").fetchone()
            if not row:
                raise InvalidEvidence("missing legacy completion")
            terminal = load_json(row[0])
            if terminal.get("kind") != "capture.complete":
                raise InvalidEvidence("missing legacy completion")
            data = terminal["data"]
            binding = dict(
                generation=terminal["run_id"],
                events=unsigned(data["events"]),
                source_bytes=data["source_bytes"],
                source_sha256=data["source_sha256"],
            )
            if expected and any(expected[k] != v for k, v in binding.items()):
                raise InvalidEvidence("archive pin mismatch")
            check_job(path.parent, binding, data["packets"])
        checkpointed(path)
        return
    if not expected:
        raise InvalidEvidence("missing archive proof")
    if digest is None:
        # Earlier jobs bound logical rows only. Check their physical indexes too.
        seal = compact.verify(db)
        if db.execute("PRAGMA integrity_check(1)").fetchone() != ("ok",):
            raise InvalidEvidence("archive index mismatch")
    else:
        check_schema(db, compact.SCHEMA)
        seal = compact.read_seal(db)
    if seal != expected:
        raise InvalidEvidence("archive pin mismatch")
    check_job(path.parent, seal, db.execute("SELECT count(*) FROM packets").fetchone()[0])
    checkpointed(path)


def _compare_rows(actual, expected, name):
    if any(a != b for a, b in zip_longest(actual, expected)):
        raise InvalidEvidence(f"legacy {name} mismatch")


def _check_links(db, event):
    seq = event["sequence"]
    refs, spans, related = event_links(event)
    parents = sorted(set(related))
    if any(not 1 <= unsigned(t) < int(seq) for t in parents):
        raise InvalidEvidence("invalid legacy relation")
    targets = db.execute("SELECT target FROM relations WHERE seq=? ORDER BY target", (seq,))
    _compare_rows(targets, ((t,) for t in parents), "relation")

    # Parents precede their children in the log, so their inherited links have
    # already been checked. UNION removes frames also cited by the child.
    frames = [p["frame"] for p in refs]
    if parents:
        expected = db.execute(
            "SELECT value FROM json_each(?) UNION SELECT ep.frame FROM relations r "
            "JOIN event_packets ep ON ep.seq=r.target WHERE r.seq=? ORDER BY 1",
            (json.dumps(frames), seq),
        )
    else:
        expected = ((f,) for f in sorted(frames))
    links = db.execute("SELECT frame FROM event_packets WHERE seq=? ORDER BY frame", (seq,))
    _compare_rows(links, expected, "frame link")

    actual_spans = db.execute("SELECT * FROM spans WHERE seq=? ORDER BY ordinal", (seq,))
    _compare_rows(
        actual_spans,
        (
            (
                seq,
                i,
                span["frame"],
                unsigned(span["packet_start"]),
                unsigned(span["start"]),
                unsigned(span["end"]),
            )
            for i, span in enumerate(spans)
        ),
        "span",
    )


def open_legacy_log(log):
    """Require a regular file at the job's own log path, including during migration."""
    try:
        info = log.lstat()
        if not stat.S_ISREG(info.st_mode):
            raise InvalidEvidence("Expected a regular events.ndjson in the job directory")
        flags = (
            os.O_RDONLY
            | getattr(os, "O_BINARY", 0)
            | getattr(os, "O_NOFOLLOW", 0)
            | getattr(os, "O_NONBLOCK", 0)
        )
        fd = os.open(log, flags)
        try:
            if not os.path.samestat(info, os.fstat(fd)):
                raise InvalidEvidence("events.ndjson changed while opening")
            return os.fdopen(fd, "rb")
        except BaseException:
            os.close(fd)
            raise
    except OSError as error:
        raise InvalidEvidence(
            "Cannot open events.ndjson. Restore the job log or rerun analysis."
        ) from error


def verify_legacy(folder, old, *, source=None, output=None, max_bytes=None):
    """Verify each original wrapper and all indexed event columns, including nonmatches."""
    check_schema(old)
    with open_legacy_log(folder / "events.ndjson") as stream:
        if max_bytes is not None and os.fstat(stream.fileno()).st_size > max_bytes:
            raise InvalidEvidence("archive export budget")
        try:
            return _verify_rows(folder, old, stream, source, output, max_bytes)
        except (KeyError, TypeError, AttributeError) as error:
            raise InvalidEvidence("invalid legacy event") from error


def _verify_rows(folder, old, stream, source, output, max_bytes):
    digest = hashlib.sha256()
    total = packets = sessions = 0
    packet_rows = old.execute("SELECT * FROM packets ORDER BY frame_sort")
    rows = old.execute("SELECT * FROM events ORDER BY seq_sort")
    chain = ChainReader(stream)
    for wrapper, event in chain:
        if not isinstance(event.get("data"), dict):
            raise InvalidEvidence("invalid legacy event data")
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
            chain.encoded.decode(),
        )
        if next(rows, None) != expected:
            raise InvalidEvidence("legacy projection mismatch")
        if event["kind"] == "packet.observed":
            if next(packet_rows, None) != packet_row(event["data"], packets):
                raise InvalidEvidence("legacy packet mismatch")
            packets += 1
        if event["kind"] == "flow.start":
            session = event["session"]
            row = old.execute("SELECT * FROM sessions WHERE session=?", (session,)).fetchone()
            if row != session_row(session, event["data"]):
                raise InvalidEvidence("legacy session mismatch")
            sessions += 1
        _check_links(old, event)
        total += len(chain.line)
        if max_bytes is not None and total > max_bytes:
            raise InvalidEvidence("archive export budget")
        digest.update(chain.line)
        if output is not None and output.write(chain.line) != len(chain.line):
            raise OSError("short archive write")
    terminal = chain.complete["data"]
    if (
        next(rows, None)
        or next(packet_rows, None)
        or terminal["packets"] != str(packets)
        or sessions != old.execute("SELECT count(*) FROM sessions").fetchone()[0]
    ):
        raise InvalidEvidence("legacy projection count mismatch")
    if (
        old.execute("PRAGMA integrity_check(1)").fetchone() != ("ok",)
        or old.execute("PRAGMA foreign_key_check").fetchone()
    ):
        raise InvalidEvidence("legacy index mismatch")
    if source is not None and (
        terminal["source_sha256"] != digest_file(source)
        or terminal["source_bytes"] != str(source.stat().st_size)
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
    check_job(folder, seal, packets)
    return seal
