"""Make again what is made from the rest of the workspace: the rows of searches, the plans of long
connections, the search documents of a rotation and the record of object names. If one of them is
damaged, the operation that finds it replaces only that one and begins again.

A file that is damaged again and again points to a disk or a program that is, so after some times
within an hour it is only reported. The notes in `health/` say what was made again and why."""

import os
import time
from contextlib import suppress
from pathlib import Path

from ..storage import UNREADABLE_ENTRY
from . import health, plan_store, snapshots, transaction_store, views
from .common import MIB, Problem, check_cancel, keep_notes, kept_notes, trouble

NAME = "made-again.json"
SCHEMA = "pcap-evidence.made-again.v1"
ROWS, PLANS, DOCUMENTS, NAMES = "rows", "plans", "search_documents", "names"
SNAPSHOTS, JOBS = "snapshots", "replay_records"
# In these folders everything is made again or is a note that the program can do without.
_MADE = ("results", "replay-jobs", "session-views", "replay-work")
_NOTES = (health.FOLDER, "recorders")
LAST = "last-recovery"
_STORES = {transaction_store.NAME: ROWS, plan_store.NAME: PLANS}
# An operation begins again at most so often, and one thing is made again so often in an hour.
AGAIN = 8
OFTEN, PERIOD = 6, 3600
_SHOWN = 20


def _path(repo):
    return repo.path / health.FOLDER / NAME


def report(repo):
    """What was made again: the latest first, each with how often and with the last reason."""
    found = kept_notes(_path(repo), SCHEMA)
    return found["rows"] if found else []


def note(repo, what, reason, key=None, error=None):
    """Add to the notes. `error` says that it could not be made again. Return whether it was
    not too often lately."""
    rows, now = report(repo), time.time()
    row = next((r for r in rows if (r["what"], r["input"]) == (what, key)), None)
    if row is None:
        row = dict(what=what, input=key, count=0, recent=[])
    else:
        rows.remove(row)
    recent = [when for when in row["recent"] if 0 <= now - when < PERIOD]
    allowed = len(recent) < OFTEN
    if allowed and error is None:
        recent.append(round(now, 3))
        row["count"] += 1
    row |= dict(reason=reason, error=error, last=round(now, 3), recent=recent)
    row["state"] = "intact" if allowed and error is None else health.REBUILDABLE
    with suppress(OSError, ValueError):
        _path(repo).parent.mkdir(exist_ok=True)
        keep_notes(_path(repo), dict(schema=SCHEMA, rows=[row, *rows][:_SHOWN]))
    return allowed


def _failed(repo, what, key):
    """Whether this could not be made again a short time ago."""
    row = next((r for r in report(repo) if (r["what"], r["input"]) == (what, key)), None)
    return bool(row and row["error"]) and time.time() - row["last"] < PERIOD / OFTEN


def _remove(repo, path):
    """Take one of the files out of the way. A directory in its place may be of somebody."""
    from .repository import set_aside

    if path.is_dir():
        set_aside(repo, path)
    else:
        path.unlink(missing_ok=True)


def _drop(repo, name):
    for path in (repo.path / (name + "-journal"), repo.path / name):
        _remove(repo, path)


def sweep(repo, plans):
    """Remove links and special files from the places of what can be made again, and whatever has
    the place of one of the two files. The store of the plans replaces a damaged plan by itself,
    so this only notes it."""
    from .repository import set_aside

    if plans.damaged:
        plans.damaged = False
        note(repo, PLANS, "content_changed")
    for name, what in _STORES.items():
        for path in (repo.path / name, repo.path / (name + "-journal")):
            if os.path.lexists(path) and (path.is_symlink() or not path.is_file()):
                if note(repo, what, "no_file"):
                    _drop(repo, name)
    for path, kind in repo.unsafe.items():
        path = Path(path)
        names = path.relative_to(repo.path).parts
        made = names[0] == "work" and names[2:3] == ("catalog",) or names[0] in _MADE
        if made and kind != UNREADABLE_ENTRY and os.path.lexists(path):
            set_aside(repo, path)
    clear(repo, repo.path / LAST)
    for name in _NOTES:
        folder = repo.path / name
        if os.path.lexists(folder) and not folder.is_dir():
            set_aside(repo, folder)
        for path in folder.iterdir() if folder.is_dir() else ():
            clear(repo, path)


def clear(repo, path):
    """Make the place of a note free, if something else than a file has it."""
    from .repository import set_aside

    if path.is_symlink() or os.path.lexists(path) and not path.is_file():
        set_aside(repo, path)


def rows(repo, problem):
    """Drop the rows of one connection, or the whole file if nobody can tell which are wrong or
    if there was another one lately. Who only reads finds one at a time, and there can be many."""
    key = problem.details.get("key")
    if not note(repo, ROWS, "content_changed" if key else "file_damaged"):
        return False
    again = any(row["what"] == ROWS and len(row["recent"]) > 1 for row in report(repo))
    if key is None or again or not transaction_store.forget(repo.path, key):
        _drop(repo, transaction_store.NAME)
    return True


def replaced(repo, store):
    """Note the rows of single connections that a search found damaged and made again."""
    if store.renewed:
        note(repo, ROWS, "content_changed")


def documents(workspace, records):
    """Make the search documents of these inputs again. Return whether that helped any."""
    made = False
    for key, data in records.items():
        if "step" not in data or _failed(workspace.repo, DOCUMENTS, key):
            continue
        if not note(workspace.repo, DOCUMENTS, "documents_damaged", key):
            continue
        size = sum(row["bytes"] for row in data["objects"])
        try:
            with workspace.reserve(max(64 * MIB, 2 * size)):
                views.rebuild(workspace.native, data)
                made = views.staged(workspace.native, data) or made
        except Problem as problem:
            check_cancel(workspace.native.flag)
            note(workspace.repo, DOCUMENTS, "documents_damaged", key, problem.as_dict())
    return made


def snapshot(workspace, manifest, pin):
    """Make the record of a snapshot again if it is damaged. Return whether that was done."""
    repo, path = workspace.repo, workspace.repo.path / SNAPSHOTS / pin
    if pin not in manifest["snapshots"]:
        return False
    with suppress(Problem, OSError):
        if not path.is_symlink() and repo.file_hash(path) == pin:
            return False
    if _failed(repo, SNAPSHOTS, pin):
        return False
    try:
        executables = snapshots.executable_hashes(workspace.native.paths)
        made, error = repo.recall(manifest, pin, executables, workspace.profile), None
    except (Problem, OSError) as problem:
        repo.check()
        made, error = False, trouble(problem) if isinstance(problem, OSError) else problem
    if not made:
        error = error or Problem("snapshot_dependency_missing", pin, "restore_backup")
    note(repo, SNAPSHOTS, "content_changed", pin, error and error.as_dict())
    return made


def renewed(workspace, problem):
    """Make again what an operation found damaged. Return whether it can begin again."""
    if problem.code == "invalid_projection" and problem.artifact == transaction_store.NAME:
        return rows(workspace.repo, problem)
    kind, _, pin = problem.details.get("record", "").partition("/")
    return kind == SNAPSHOTS and snapshot(workspace, workspace.repo.load(), pin)
