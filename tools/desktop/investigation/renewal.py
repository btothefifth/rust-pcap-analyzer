"""Make again what is made from the rest of the workspace: the rows of searches, the plans of long
connections, the search documents of a rotation and the record of object names. If one of them is
damaged, the operation that finds it replaces only that one and begins again.

A file that is damaged again and again points to a disk or a program that is, so after some times
within an hour it is only reported. The notes in `health/` say what was made again and why."""

import json
import os
import time
from contextlib import suppress
from pathlib import Path

from ..resources import publish_state
from . import health, plan_store, transaction_store, views
from .common import MIB, Problem, check_cancel

NAME = "made-again.json"
SCHEMA = "pcap-evidence.made-again.v1"
ROWS, PLANS, DOCUMENTS, NAMES = "rows", "plans", "search_documents", "names"
_STORES = {transaction_store.NAME: ROWS, plan_store.NAME: PLANS}
# An operation begins again at most so often, and one thing is made again so often in an hour.
AGAIN = 8
OFTEN, PERIOD = 6, 3600
_SHOWN = 20


def _path(repo):
    return repo.path / health.FOLDER / NAME


def report(repo):
    """What was made again: the latest first, each with how often and with the last reason."""
    try:
        found = json.loads(_path(repo).read_bytes())
        if found["schema"] == SCHEMA and isinstance(found["rows"], list):
            return found["rows"]
    except (OSError, ValueError, KeyError, TypeError):
        pass  # Nothing was, or the notes begin again.
    return []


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
        publish_state(_path(repo), dict(schema=SCHEMA, rows=[row, *rows][:_SHOWN]))
    return allowed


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
    if plans.damaged:
        plans.damaged = False
        note(repo, PLANS, "content_changed")
    for name, what in _STORES.items():
        for path in (repo.path / name, repo.path / (name + "-journal")):
            if os.path.lexists(path) and (path.is_symlink() or not path.is_file()):
                if note(repo, what, "no_file"):
                    _drop(repo, name)
    for path, kind in repo.unsafe.items():
        names = Path(path).relative_to(repo.path).parts
        if names[0] == "work" and names[2:3] == ("catalog",) and kind != "unreadable directory":
            Path(path).unlink(missing_ok=True)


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
    tried = {row["input"]: row for row in report(workspace.repo) if row["what"] == DOCUMENTS}
    for key, data in records.items():
        if "step" not in data:
            continue
        before = tried.get(key)
        if before and before["error"] and time.time() - before["last"] < PERIOD / OFTEN:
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


def renewed(workspace, problem):
    """Make again what an operation found damaged. Return whether it can begin again."""
    if problem.code == "invalid_projection" and problem.artifact == transaction_store.NAME:
        return rows(workspace.repo, problem)
    return False
