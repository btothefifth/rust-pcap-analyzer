"""Repair the damaged files of one input, from what is still there.

A capture comes back only from the original in the capture root, which nothing here writes to. The
index of a capture is made again from the copies in this workspace, step by step as the imports
made it. Everything is made apart, and a file takes its place only if it has exactly the digest that
the record of the input names. So no snapshot, no pin and no case can tell the difference. The
damaged file goes to `quarantine/`. What cannot be made again stays as it is, with the reason.

A repair that is killed leaves the input as damaged as it was, or less. The next one begins
again."""

import os
import shutil
from functools import partial

from ..resources import publish_state
from . import health, ingest, rotation
from .common import Problem, check_cancel, checked, digest, incoming, patience, sync
from .repository import Work, file_hash, inspect_file, set_aside, versions

OPERATIONS = {"repair-input"}
# How many files an answer names of each kind.
SHOWN = 200


def _stores(repo, state, key):
    """The newest version in each directory that belongs to an input."""
    mine = {
        version
        for inputs in (state["inputs"], *state["snapshots"].values())
        for name, version in inputs.items()
        if name == key
    }
    if not mine:
        raise Problem("input_missing", key, "list_inputs")
    found, lost = [], []
    for version in mine & set(versions(state)):
        try:
            repo.described(version)
            found.append(version)
        except (Problem, OSError):
            lost += repo.examined(key, version)[1]["files"]
    grown = repo.lineages(found)
    alone = sorted(set(found).difference(*grown))
    return [newest for newest, *_ in grown] + alone, lost


def _original(root, item, path):
    """Where the original of a capture may still be: beside the file of the import, or under the
    name that the workspace has for it."""
    n = item["member"]
    if path is not None:
        given = incoming(root, path)
        if given.is_dir():
            return given / "capture.pcapng"
        return given.parent / f"{n}.pcap" if n else given
    return incoming(root, item["object"]["key"])


class _Repair:
    def __init__(self, workspace, data, wrong, path):
        self.workspace, self.repo, self.data = workspace, workspace.repo, data
        self.directory, self.path = data["directory"], path
        self.stage = self.repo.path / health.STAGE / data["generation"]
        self.wrong = {row["file"]: row for row in wrong}
        self.objects = {
            f"sources/{row['member']}.pcap": row
            for row in data["objects"]
            if row["status"] == "committed"
        }
        self.restored, self.left = [], []

    def leave(self, name, reason):
        self.left.append(dict(self.wrong[name], why=reason))

    def run(self):
        """Repair what can be repaired."""
        self.ready = {}
        lost, index = [], []
        for name, row in self.wrong.items():
            if row["reason"] == "no_permission":
                self.leave(name, "check_permissions")
            elif name in self.objects:
                lost.append(name)
            elif name.startswith("ledger/") and name in self.data["dependencies"]:
                index.append(name)
            elif name in self.data["dependencies"]:
                self.leave(name, "restore_backup")
            elif not any(known.startswith(name + "/") for known in self._known()):
                set_aside(self.repo, self.directory / name)
                self.restored.append(name)
        sizes = {row["member"]: row["bytes"] for row in self.data["objects"]}
        work = Work(
            sum(self.objects[name]["bytes"] for name in lost),
            sum(sizes.values()) if index else 0,
            0,
            max(1, len(lost) + (len(sizes) if index else 0)),
        )
        self.workspace.admit(work, partial(self._make, lost, index))

    def _known(self):
        return self.objects.keys() | self.data["dependencies"].keys()

    def _make(self, lost, index):
        (self.stage / "sources").mkdir(parents=True)
        try:
            for name in lost:
                self._fetch(name)
            if index:
                self._index(index)
        finally:
            _clear(self.repo)

    def _fetch(self, name):
        """Take a capture from its original."""
        item, native = self.objects[name], self.workspace.native
        target = self.stage / name
        try:
            source = _original(self.workspace.capture_root, item, self.path)
            if not source.is_file():
                return self.leave(name, "original_missing")
            if source.stat().st_size != item["bytes"]:
                return self.leave(name, "original_changed")
            with target.open("xb") as out:
                same = inspect_file(source, native.flag, out) == (item["bytes"], item["sha256"])
        except (Problem, OSError) as error:
            check_cancel(native.flag)
            target.unlink(missing_ok=True)
            return self.leave(name, getattr(error, "code", "original_unreadable"))
        if not same:
            target.unlink()
            return self.leave(name, "original_changed")
        native.check_space()
        return self._place(name)

    def _place(self, name):
        """Put a file that was made or fetched into its place."""
        target = self.directory / name
        for folder in reversed(target.relative_to(self.repo.path / "work").parents):
            path = self.repo.path / "work" / folder
            if path.is_symlink() or not path.is_dir():
                if os.path.lexists(path):
                    set_aside(self.repo, path)
                path.mkdir()
                sync(path.parent)
        with (self.stage / name).open("rb") as made:
            os.fsync(made.fileno())
        if os.path.lexists(target):
            set_aside(self.repo, target)
        os.rename(self.stage / name, target)
        sync(target.parent)
        self.restored.append(name)

    def _index(self, names):
        """Make the files of the index again."""
        make = self._grown if "step" in self.data else self._single
        why = "other_bytes"  # The installed programs are others than those of the import.
        try:
            make(names)
        except Problem as problem:
            check_cancel(self.workspace.native.flag)
            if problem.code in ("workspace_disk_budget", "workspace_io"):
                raise
            why = problem.code
        for name in names:
            made = self.stage / name
            if made.is_file() and file_hash(made) == self.data["dependencies"][name]:
                self._place(name)
            else:
                self.leave(name, why)

    def _lend(self, objects):
        """Show the captures of these members to the programs. They only read them."""
        for item in objects:
            name = f"sources/{item['member']}.pcap"
            lent = self.stage / name
            if item["status"] != "committed":
                lent.unlink(missing_ok=True)
            elif not lent.exists():
                if any(row["file"] == name for row in self.left):
                    raise Problem("needs_capture", name, "supply_member")
                os.link(self.directory / name, lent)

    def _call(self, size, files):
        return partial(self.workspace.native, seconds=patience(size, files))

    def _single(self, names):
        """The index of a single capture."""
        if self.data["declaration"] != digest(None):
            # A rotation of the earlier layout was not made in steps.
            raise Problem("earlier_layout", names[0], "restore_backup")
        self._lend(self.data["objects"])
        point = self.data["entry"]["capture_point"]
        ingest.single(
            self._call(self.data["objects"][0]["bytes"], 1),
            self.stage,
            self.data["objects"],
            point if isinstance(point, str) else None,
        )

    def _grown(self, names):
        """The ledger of a rotation, from the first step that lacks something to the last one."""
        (self.stage / rotation.CATALOG).mkdir()
        missing, previous = set(names), None
        for version, step in rotation.history(self.data, self.repo._steps):
            mine = {name for name in step["files"] if name.startswith("ledger/")}
            if missing.isdisjoint(mine) and missing == set(names):
                # All before the first one is there. The programs write beside it, so copy it.
                for name in mine:
                    self._copy(name)
            else:
                self._step(version, step, previous)
                missing -= mine
            previous = version
            if not missing:
                return
            self.workspace.native.check_space()

    def _copy(self, name):
        target = self.stage / name
        target.parent.mkdir(parents=True, exist_ok=True)
        shutil.copyfile(self.directory / name, target)

    def _step(self, version, step, previous):
        self._lend(version["objects"])
        proposed = self.stage / rotation.PROPOSED
        publish_state(proposed, version["declared"], maximum=rotation._DECLARATION)
        size = sum(row["bytes"] for row in step["members"])
        call = self._call(size, len(step["members"]))
        ingest.advance(call, self.stage, proposed, version["objects"], previous, search=False)


def _clear(repo):
    """Remove what was staged. No other repair can run now."""
    shutil.rmtree(repo.path / health.STAGE, ignore_errors=True)


def operate(workspace, op, request):
    """Repair an input as far as that is possible, and say what is left."""
    if "input" not in request or request.keys() - {"input", "path"}:
        raise Problem("invalid_request", op, "check_request")
    repo, key = workspace.repo, checked(request["input"])
    path = request.get("path")
    if path is not None and not isinstance(path, str):
        raise Problem("invalid_request", "path", "check_request")
    found, lost = _stores(repo, repo.load(), key)
    _clear(repo)  # One that was killed left that.
    restored, left = [], [dict(row, why="restore_backup") for row in lost]
    for version in found:
        try:
            data = repo.dataset(version)
        except (Problem, OSError):
            left += [
                dict(row, why="restore_backup") for row in repo.examined(key, version)[1]["files"]
            ]
            continue
        repair(workspace, data, path, restored, left)
    repo.changed()
    # Said again by a look at what is there now.
    rows = [row for row in repo.damaged(repo.load()).values() if row["input"] == key]
    return dict(
        input=key,
        state=rows[0]["state"] if rows else health.INTACT,
        restored=restored[:SHOWN],
        restored_count=len(restored),
        left=left[:SHOWN],
        left_count=len(left),
        damaged_inputs=rows[:1],
    )


def repair(workspace, data, path, restored, left):
    check = partial(check_cancel, workspace.native.flag)
    wrong, _ = health.inspect(workspace.repo, data, check)
    if not wrong:
        return
    work = _Repair(workspace, data, wrong, path)
    try:
        work.run()
    finally:
        restored += work.restored
        left += work.left
    # A program had a second name for the captures, which changed what the system says of them.
    health.inspect(workspace.repo, data, check)
