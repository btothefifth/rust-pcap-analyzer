"""Bind a desktop read to the published job or migration proof."""

import hashlib
import json

from tools.evidence.common import InvalidEvidence, load_json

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


def check_job(folder, seal):
    status = job_status(folder)
    if (
        status["state"] != "complete"
        or status["id"] != seal["generation"]
        or status["source_sha256"] != seal["source_sha256"]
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
        return pin["proof"]
    # A retained legacy reader can still hold the original path after activation.
    if status.get("layout") == "legacy":
        pin = selection(folder)
        if pin["revision"] and pin["active"] == OLD:
            return pin["proof"]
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
        return
    if not expected:
        raise InvalidEvidence("missing archive proof")
    if digest is None:
        # Earlier jobs bound logical rows only. Check their physical indexes too.
        seal = compact.verify(db)
        if db.execute("PRAGMA integrity_check(1)").fetchone() != ("ok",):
            raise InvalidEvidence("archive index mismatch")
    else:
        seal = compact.read_seal(db)
    if seal != expected:
        raise InvalidEvidence("archive pin mismatch")
    check_job(path.parent, seal)
    checkpointed(path)
