"""Say how much room each kind of data takes, what it can be made again from, and when it goes.

The names of the files decide the kind, so the report works for a damaged workspace too. It
reads none of them.
"""

import os
import shutil
import stat
from pathlib import Path

from ..storage import census
from .common import Problem

# In the order of the report. What each can be made again from: the recorder's own files if they
# are still there, our copy of the captures, or nothing. And when it goes: with the last snapshot
# that needs it, by itself as soon as something else needs the room, only by a person who removes
# that one thing, or at the end of the step that made it.
KINDS = dict(
    captures=("recorder", "discard-snapshots"),
    index=("captures", "discard-snapshots"),
    catalog=("index", "discard-snapshots"),
    rows=("captures", "for_room"),
    plans=("captures", "for_room"),
    evidence=("captures", "for_room"),
    damaged=("captures", "by_hand"),
    records=("nothing", "by_hand"),
    cases=("nothing", "by_hand"),
    scratch=("nothing", "after_step"),
    jobs=("recorder", "by_hand"),
    other=("nothing", "by_hand"),
)
_TOP = {
    "session-views": "catalog",
    "results": "evidence",
    "replay-jobs": "evidence",
    "quarantine": "damaged",
    "cases": "cases",
    "retention": "cases",
    "retention-head": "cases",
    "baselines": "cases",
    "correlations": "cases",
    "evidence-exports": "cases",
    "observations": "cases",
    "work": "index",
    "datasets": "records",
    "snapshots": "records",
    "manifests": "records",
    "identities": "records",
    "annotations": "records",
    "maps": "records",
    "recorders": "records",
    "current": "records",
    "last-recovery": "records",
    "replay-work": "scratch",
}
_STORES = {"search.v1": "rows", "plans.v1": "plans"}
_INPUT = {"sources": "captures", "catalog": "catalog"}


def kind(parts):
    """The kind of a file by its place in the workspace."""
    if parts[0] != "investigation":
        return "jobs" if parts[0] == "runs" else "other"
    if len(parts) == 1:
        return "records"
    name = parts[1]
    if name == "work" and len(parts) > 3:
        return _INPUT.get(parts[3], "index")
    # SQLite keeps its journal beside the file.
    store = _STORES.get(name.partition("-")[0])
    if name.startswith("tmp"):
        return "scratch"
    return store or _TOP.get(name, "other")


class _Sums:
    def __init__(self):
        self.files = self.entries = self.bytes = self.allocated = 0


def report(root, budget, limit):
    """The sums of all kinds. `allocated_bytes` is what the disk gives to files and
    directories, and one with several names counts once."""
    root = Path(root)
    sums = {name: _Sums() for name in KINDS}
    seen = set()
    start = len(os.path.join(root, ""))

    def note(path, info):
        one = sums[kind(Path(path[start:]).parts)]
        one.entries += 1
        if stat.S_ISREG(info.st_mode):
            one.files += 1
            one.bytes += info.st_size
        if info.st_nlink > 1 and not stat.S_ISDIR(info.st_mode):
            if (info.st_dev, info.st_ino) in seen:
                return
            seen.add((info.st_dev, info.st_ino))
        # Not every system counts blocks.
        one.allocated += getattr(info, "st_blocks", -(-info.st_size // 512)) * 512

    total = census(root, budget.max_entries, note)
    budget.highest = max(budget.highest, total.bytes)
    return dict(
        kinds=[
            dict(
                kind=name,
                files=one.files,
                entries=one.entries,
                bytes=one.bytes,
                allocated_bytes=one.allocated,
                made_again_from=KINDS[name][0],
                goes=KINDS[name][1],
            )
            for name, one in sums.items()
            if one.entries
        ],
        bytes=total.bytes,
        allocated_bytes=sum(one.allocated for one in sums.values()),
        entries=total.entries,
        # Since this program began, and only when it looked.
        highest_bytes=budget.highest,
        budget_bytes=budget.limit,
        investigation_budget_bytes=limit,
        entry_budget=budget.max_entries,
        disk_free_bytes=shutil.disk_usage(root).free,
    )


def operate(workspace, request):
    if request:
        raise Problem("invalid_request", "storage", "check_request")
    return report(workspace.budget.root, workspace.budget, workspace.limit)
