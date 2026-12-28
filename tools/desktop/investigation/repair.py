"""Repair the damaged files of one input, from what is still there.

A capture comes back only from the original in the capture root, which nothing here writes to. The
index of a capture is made again from the copies in this workspace, step by step as the imports
made it. Everything is made apart, and a file takes its place only if it has exactly the digest that
the record of the input names. So no snapshot, no pin and no case can tell the difference. The
damaged file goes to `quarantine/`. What cannot be made again stays as it is, with the reason.

A folder that is a link leads to where somebody moved the files. Nothing is put there or beside
it, and the answer says where that is.

A repair that is killed leaves the input as damaged as it was, or less. The next one begins
again."""

import os
import shutil
from contextlib import closing
from functools import partial
from pathlib import Path, PurePosixPath

from ..resources import publish_state
from . import health, ingest, job_store, recorder, rotation
from .common import (
    Problem,
    check_cancel,
    checked,
    digest,
    incoming,
    patience,
    sync,
    trouble,
)
from .repository import Work, file_hash, inspect_file, set_aside, versions

OPERATIONS = {"repair-input"}
# What a recorder's folder has beside its files.
DESCRIPTION = "recorder.json"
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
            lost += [_left(row) for row in repo.examined(key, version)[1]["files"]]
    grown = repo.lineages(found)
    alone = sorted(set(found).difference(*grown))
    return [newest for newest, *_ in grown] + alone, lost


def _left(row, why=None):
    """A file that stays damaged, and what a person can do about it."""
    reasons = dict(
        no_permission="check_permissions", read_error="check_disk", unknown_record="update_program"
    )
    return dict(row, why=why or reasons.get(row["reason"], "restore_backup"))


class _Originals:
    """Where the original of a capture may still be: under the name that the workspace has for it,
    or where a person says that it is now. Only its digest decides whether it is the one."""

    def __init__(self, root, path, flag, alone=False):
        self.root, self.path, self.flag, self.alone = root, path, flag, alone
        # The digest of each file that was read in full, by its name and what the system says.
        self.known = {}
        # The recorder's names and its files by their place in them.
        self._others = None
        self._too_many = False

    def places(self, item):
        """The files that it can be, the likely ones first, each with whether it must be the one:
        it has the name of the original, or a person named it for this capture alone."""
        n, (_, _, own) = item["member"], item["object"]["key"].rpartition("/")
        if self.path is None:
            yield incoming(self.root, item["object"]["key"]), True
            return
        given = incoming(self.root, self.path)
        folder = given if given.is_dir() else given.parent
        if folder is not given and given.suffix.lower() != ".json":
            yield given, self.alone or given.name == own
        for name in (own, f"{n}.pcap", "capture.pcapng"):
            yield folder / name, name == own
        if self._others is None:
            self._others = self._recorded(given, folder)
        names, files = self._others
        if names is not None:
            for file in files.get(names.place(own), ()):
                yield file, False

    def _recorded(self, given, folder):
        """How a recorder names its files if its description is here, and the files that it has."""
        description = folder / DESCRIPTION if folder is given else given
        if description.suffix.lower() != ".json" or not description.is_file():
            return None, {}
        try:
            found = recorder.load(self.root, "/".join(description.names))
            places = {
                place.names: place
                for place in (
                    folder,
                    incoming(self.root, None if found.folder == "." else found.folder),
                )
            }
            files, count = {}, 0
            for place in places.values():
                with place.scandir() as entries:
                    for entry in entries:
                        check_cancel(self.flag)
                        count += 1
                        if count > recorder.MAX_FILES:
                            self._too_many = True
                            return None, {}
                        if (number := found.names.place(entry.name)) is not None:
                            files.setdefault(number, []).append(place / entry.name)
        except (Problem, OSError):
            check_cancel(self.flag)
            return None, {}
        return found.names, {
            n: sorted(row, key=lambda file: file.names) for n, row in files.items()
        }

    def fetch(self, item, target):
        """Copy the original to a place of our own. Return why that was not possible."""
        why = "original_missing"
        for place, named in self.places(item):
            if not place.is_file():
                continue
            info = place.stat()
            mark = place.names, *rotation.numbers(info)
            if info.st_size == item["bytes"] and self.known.get(mark) in (None, item["sha256"]):
                with closing(_Copy(target)) as out:
                    size, self.known[mark] = inspect_file(place, self.flag, out)
                if (size, self.known[mark]) == (item["bytes"], item["sha256"]):
                    return None
                target.unlink()
            if named:
                why = "original_changed"
        # It can be one of those that were too many to look at.
        return "recorder_files" if self._too_many and why == "original_missing" else why


class _NotWritten(Exception):
    """The disk of the workspace refused a copy, which says nothing about the original."""

    def __init__(self, reason):
        super().__init__(str(reason))
        self.reason = reason


class _Copy:
    def __init__(self, path):
        self.stream = self._do(path.open, "xb")

    def write(self, chunk):
        self._do(self.stream.write, chunk)

    def close(self):
        self._do(self.stream.close)

    @staticmethod
    def _do(act, *args):
        try:
            return act(*args)
        except OSError as error:
            raise _NotWritten(error) from error


class _Repair:
    def __init__(self, workspace, data, wrong, path):
        self.workspace, self.repo, self.data = workspace, workspace.repo, data
        self.directory = data["directory"]
        self.path = path
        self.stage = self.repo.path / health.STAGE / data["generation"]
        self.wrong = {row["file"]: row for row in wrong}
        self.objects = {
            f"sources/{row['member']}.pcap": row
            for row in data["objects"]
            if row["status"] == "committed"
        }
        self.restored, self.left = [], []

    def leave(self, name, reason=None):
        """Note a file that stays as it is. A second attempt with more room begins again."""
        self.left.append(_left(self.wrong[name], reason))

    def run(self):
        """Repair what can be repaired."""
        lost, index = [], []
        known = self._known()
        inside = known | {str(parent) for name in known for parent in PurePosixPath(name).parents}
        if moved := self._moved():
            self.left += [
                dict(_left(row, "folder_moved"), led_to=moved) for row in self.wrong.values()
            ]
            return
        for name, row in self.wrong.items():
            if row["reason"] == "no_permission":
                self.leave(name)
            elif name in self.objects:
                lost.append(name)
            elif name.startswith("ledger/") and name in self.data["dependencies"]:
                index.append(name)
            elif name in self.data["dependencies"]:
                self.leave(name)
            elif name not in inside:
                set_aside(self.repo, self.directory / name)
                self.restored.append(name)
        self.originals = _Originals(
            self.workspace.capture_root, self.path, self.workspace.native.flag, len(lost) == 1
        )
        sizes = {row["member"]: row["bytes"] for row in self.data["objects"]}
        work = Work(
            sum(self.objects[name]["bytes"] for name in lost),
            sum(sizes.values()) if index else 0,
            0,
            max(1, len(lost) + (len(sizes) if index else 0)),
        )
        self.before = [*self.left]
        self.workspace.admit(work, partial(self._make, lost, index))

    def _moved(self):
        """Where the first folder of this input leads that is a link. Somebody moved the files, and
        they may be fine there."""
        folders = {self.directory}
        for name in self._known():
            folders |= {self.directory / parent for parent in Path(name).parents}
        for folder in sorted(folders):
            if folder.is_symlink():
                return os.readlink(folder)
        return None

    def _known(self):
        return self.objects.keys() | self.data["dependencies"].keys()

    def _make(self, lost, index):
        (self.stage / "sources").mkdir(parents=True)
        # There can have been an attempt that had too little room.
        self.left = [*self.before]
        lost, index = ([n for n in names if n not in self.restored] for names in (lost, index))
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
            why = self.originals.fetch(item, target)
        except _NotWritten as error:
            raise trouble(error.reason) from error
        except (Problem, OSError) as error:
            check_cancel(native.flag)
            target.unlink(missing_ok=True)
            why = getattr(error, "code", "original_unreadable")
        if why:
            return self.leave(name, why)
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
    found, left = _stores(repo, repo.load(), key)
    _clear(repo)  # One that was killed left that.
    restored = []
    for version in found:
        try:
            data = repo.dataset(version)
        except (Problem, OSError):
            left += [_left(row) for row in repo.examined(key, version)[1]["files"]]
            continue
        repair(workspace, data, path, restored, left)
    if restored:
        job_store.forget_failures(repo.path)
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
    wrong = health.inspect(workspace.repo, data)
    if not wrong:
        return
    work = _Repair(workspace, data, wrong, path)
    try:
        work.run()
    finally:
        restored += work.restored
        left += work.left
    # A program had a second name for the captures, which changed what the system says of them. And
    # it uses those again that are sound.
    health.inspect(workspace.repo, data)
