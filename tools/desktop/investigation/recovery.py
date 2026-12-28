"""Tidy a workspace whose owner was killed. Only what was never published goes.

The current pointer selects everything that counts, and one atomic rename replaces it. So a
killed process leaves either the old state or the new one, and perhaps files that neither
names. Nothing here decides between two states.
"""

import re
from datetime import UTC, datetime

from ..storage import loose
from . import health, jobs, renewal
from .common import Problem, keep_notes, kept_notes, sync
from .discard import remove_all

RECEIPT = renewal.LAST
SCHEMA = "pcap-evidence.workspace-recovery.v1"
_FIELDS = frozenset(
    (
        *("schema", "ended_process", "time", "imports", "removed", "bytes"),
        *("interrupted_replays", "refused"),
    )
)
# The names tempfile, publish_state and the session index give to what they stage.
_FOLDER = re.compile(r"tmp[a-z0-9_]{8}|\.building-[a-z0-9_]{8}")
STAGED = re.compile(r".+\.[0-9a-f]{32}\.next")


def _staged(root):
    """The scratch directories and unfinished files of operations that never returned."""
    found = []
    for folder in (root, root / "maps", *(root / "session-views").glob("*")):
        if folder.is_dir():
            found += (p for p in folder.iterdir() if p.is_dir() and _FOLDER.fullmatch(p.name))
    if (root / health.STAGE).is_dir():
        found += (root / health.STAGE).iterdir()
    inside = set(found)
    found += (
        path
        for path in loose(root).files
        if STAGED.fullmatch(path.name) and inside.isdisjoint(path.parents)
    )
    return sorted(found)


def _remove(path):
    size = loose(path).bytes if path.is_dir() else path.lstat().st_size
    remove_all(path)
    return size


def recover(repo, ended):
    """Return and keep a receipt. `ended` is the process that owned the workspace, or
    `storage.UNKNOWN`."""
    if not repo.path.is_dir():
        return None
    removed = []
    refused = None
    imports = files = size = 0
    try:
        state = repo.load()
        repo.reachable(state)
        scratch = _staged(repo.path) + repo.unused(state)
        imports, files, size = repo.rewind(state)
        repo.finish(state)
        removed = scratch
    except Problem as problem:
        # The published state is damaged. Leave everything that might help to repair it.
        refused = problem.as_dict()
    receipt = dict(
        schema=SCHEMA,
        ended_process=ended or None,
        time=datetime.now(UTC).isoformat(timespec="seconds"),
        imports=imports + sum(path.parent == repo.path / "work" for path in removed),
        removed=files + len(removed),
        bytes=size + sum(_remove(path) for path in removed if path.exists()),
        interrupted_replays=0,
        refused=refused,
    )
    if refused is None and (repo.path / "replay-jobs").is_dir():
        try:
            # The next search or request runs them again. Do not hold up the start for them.
            receipt["interrupted_replays"] = len(jobs.Jobs(repo.path, None).recover())
        except Problem as problem:
            receipt["refused"] = problem.as_dict()
    for path in {path.parent for path in removed}:
        if path.is_dir():  # Not one that was removed as well.
            sync(path)
    renewal.clear(repo, repo.path / RECEIPT)
    keep_notes(repo.path / RECEIPT, receipt)
    return receipt


def after(owner, repo):
    """Tidy up after a killed owner, before the first operation. If that is not possible, it
    stays due, and the next owner tries again."""
    if owner.ended is not None:
        receipt = recover(repo, owner.ended)
        if receipt is None or receipt["refused"] is None:
            owner.ended = None


def last(repo):
    """That receipt, if it can be read."""
    return kept_notes(repo.path / RECEIPT, SCHEMA, _earlier)


def _earlier(receipt):
    """Whether this can be one of an earlier version, which gave it no digest."""
    counts = [receipt.get(name) for name in ("imports", "removed", "bytes", "interrupted_replays")]
    return (
        receipt.keys() == _FIELDS
        and all(type(n) is int and n >= 0 for n in counts)
        and isinstance(receipt["time"], str)
        and isinstance(receipt["refused"], dict | None)
    )
