"""Say how much room each kind of data takes, what it can be made again from, and when it goes.

The names of the files decide the kind, so the report works for a damaged workspace too. It
reads only the records of replay results, which name the programs that can make them again.
"""

import os
import shutil
import stat
from collections import defaultdict
from pathlib import Path

from ..storage import OWNER, StorageDenied, survey
from . import job_store, recovery, snapshots
from .common import Problem

# In the order of the report. What these programs can make each again from: the original files if
# they are still there, our copies of them, or nothing. And when it goes: with the last snapshot
# that needs it, by itself as soon as something else needs the room, only by a person who removes
# that one thing, or at the end of the step that made it.
KINDS = dict(
    captures=("original_files", "discard-snapshots"),
    # It also says how the interfaces belong together, what is missing and what was counted.
    index=("nothing", "discard-snapshots"),
    catalog=("index", "discard-snapshots"),
    # Those of a snapshot of other programs only come back in a new snapshot.
    rows=("captures", "for_room"),
    plans=("captures", "for_room"),
    evidence=("captures", "for_room"),
    # Other versions of the programs made it. A snapshot of theirs may still open it.
    earlier_evidence=("nothing", "discard-snapshots"),
    damaged=("captures", "by_hand"),
    # Discarding a snapshot removes its record. Labels and maps are the work of people and stay,
    # until somebody removes a set of labels that nothing uses.
    records=("nothing", "stays"),
    cases=("nothing", "by_hand"),
    scratch=("nothing", "after_step"),
    jobs=("original_files", "by_hand"),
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
    "health": "records",
    "replay-work": "scratch",
    "repair": "scratch",
}
_STORES = {"search.v1": "rows", "plans.v1": "plans"}
_INPUT = {"sources": "captures", "catalog": "catalog"}
# What people brought into a run of the inspector, or made from it.
_THEIRS = ("research", "exports")


def kind(parts):
    """The kind of a file by its place in the workspace."""
    if recovery.STAGED.fullmatch(parts[-1]) or parts == (OWNER,):
        return "scratch"
    if parts[0] == "runs":
        return "cases" if parts[2:3] and parts[2] in _THEIRS else "jobs"
    if parts[0] == "selected":
        return "jobs"
    if parts[0] != "investigation":
        return "other"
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

    def add(self, other):
        for name, value in vars(other).items():
            setattr(self, name, getattr(self, name) + value)


def _earlier(root, results, paths):
    """Those of the results that other programs made than the installed ones."""
    try:
        executables = snapshots.executable_hashes(paths)
    except Problem:
        executables = {}
    jobs = root / "investigation/replay-jobs"
    return {key for key in results if not job_store.repeatable(jobs / key, executables)}


def report(root, budget, limit, paths):
    """The sums of all kinds. `allocated_bytes` is what the disk gives to files and
    directories, and one with several names counts once."""
    root = Path(root)
    sums = {name: _Sums() for name in KINDS}
    # Of the evidence apart, for each result and its records.
    evidence, results = defaultdict(_Sums), set()
    seen = set()
    start = len(os.path.join(root, ""))

    def note(path, info):
        parts = Path(path[start:]).parts
        name = kind(parts)
        one = sums[name]
        if name == "evidence" and len(parts) > 2:
            one = evidence[parts[2]]
            if parts[1] == "results":
                results.add(parts[2])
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

    total = survey(root, max_entries=budget.max_entries, note=note)
    budget.highest = max(budget.highest, total.bytes)
    # Only now it is sure that no link leads out of the workspace.
    earlier = _earlier(root, results, paths)
    for key, one in evidence.items():
        sums["earlier_evidence" if key in earlier else "evidence"].add(one)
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
        bytes=sum(one.bytes for one in sums.values()),
        allocated_bytes=sum(one.allocated for one in sums.values()),
        # A file that came or went meanwhile is in both or in neither.
        entries=sum(one.entries for one in sums.values()),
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
    budget = workspace.budget
    try:
        return report(budget.root, budget, workspace.limit, workspace.native.paths)
    except StorageDenied as error:
        raise Problem(
            "workspace_denied", "workspace", "inspect_workspace", detail=str(error)
        ) from error
