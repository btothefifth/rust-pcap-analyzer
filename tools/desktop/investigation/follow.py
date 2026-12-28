"""Take in the files of a recorder as it finishes them. One call does one bounded step.

The published inputs say which files the workspace has and how many packets are in them, so a
step that was interrupted leaves nothing to repair here. What the state file adds are notes:
since when a file waits, what went wrong with files so far, and what is decoded. If they are
lost, a refused file is tried once more, the waiting time and the history start again, and the
results are looked up. The history says since when it goes back."""

import copy
import hashlib
import secrets
import shlex
import shutil
import time
from contextlib import contextmanager
from itertools import pairwise
from typing import NamedTuple

from ..resources import publish_state
from . import (
    decoding,
    discard,
    expiry,
    health,
    pauses,
    recorder_counts,
    renewal,
    repository,
    rotation,
    service_ports,
    silence,
    snapshots,
    transaction_store,
)
from . import recorder as recorders
from .common import (
    HEX,
    MAX_DOC,
    MAX_SOURCE,
    MIB,
    Problem,
    canonical,
    check_cancel,
    denied,
    digest,
    need,
    patience,
    read_notes,
    trouble,
)

STATE = "pcap-evidence.recorder-state.v1"
STATUS = "pcap-evidence.recorder-status.v1"
FOLDER = "recorders"
# What one step imports at most: so many files, and no further file after so many bytes.
FILES = 32
BYTES = 256 * MIB
# A program that dies on a file could do so for a passing reason, but not for ever.
ATTEMPTS = 3
# Look again after so many seconds whether the system lets a file be read now.
UNREADABLE = 60
DECODE_MS = 5000
# Look for new files this often meanwhile. They go first.
GLANCE_MS = 1000
# What one step adds to a declaration, which has a size limit, counting missing files.
ENTRIES = 256
DECLARED = 768 << 10
SHOWN = 20
LAGS = 1000
# Since when a file waits is noted for so many. No document can hold it for more than 4,096.
WAITING = 2048
# Of every kind of trouble the notes keep so many files. The rest are only counted.
TROUBLES = 100
_CRASHES = ("native_failure", "native_timeout")
# Native programs name the file as the cause of every error, but these say nothing about it.
_ELSEWHERE = ("io", "usage", "invalid_index", "output_exists", "invariant")
FULL = "workspace_disk_budget"
# If a program could not write and the disk has less than this left, that is taken for the reason.
FREE = 128 * MIB
_TOO_LARGE = ("import_bytes", "document_bytes", "document_structure", "late_member_outside_horizon")


class Input(NamedTuple):
    """One input of the workspace that holds files of this recorder, and their places."""

    key: str
    data: dict
    places: list
    # The report on its health, if it is damaged.
    damaged: dict | None = None


class Item(NamedTuple):
    place: object
    # None for a file that never came. One that was refused has a name and is lost too.
    name: str | None
    lost: bool = False


class Group(NamedTuple):
    """What goes into one input by one import."""

    into: Input | None
    header: dict
    # An item, its description of the interfaces and its survey, if it has one.
    rows: list


def _stop(reason, place, **details):
    return dict(reason=reason, place=place, **details)


def _view(row):
    return {k: v for k, v in row.items() if k not in ("signature", "programs", "since", "same")}


def _at_fault(problem):
    """Whether a problem says something about the file, so that trying again is of no use."""
    if problem.code in _TOO_LARGE:
        # Lists of the workspace have a digest for a name. They grow too large by themselves.
        return not HEX.fullmatch(str(problem.artifact))
    return problem.action == "replace_member" and problem.code not in _ELSEWHERE


def _some(rows):
    rows = list(rows)
    return dict(count=len(rows), first=rows[:SHOWN])


def _history():
    """What went wrong with files, also with those that have left the folder."""
    kinds = {kind: dict(count=0, files=[]) for kind in ("refused", "changed", "crashed")}
    return dict(since=time.time(), kinds=kinds)


def _past(history):
    """How often that was, and the latest ones."""
    return dict(since=history["since"]) | {
        kind: dict(count=kept["count"], latest=[_view(row) for row in kept["files"][-SHOWN:][::-1]])
        for kind, kept in history["kinds"].items()
    }


class Follower:
    def __init__(self, workspace, request):
        need(request.keys() == {"path"}, "request")
        self.workspace, self.repo = workspace, workspace.repo
        self.about = request["path"]
        self.recorder = recorders.load(workspace.capture_root, self.about)
        self.path = self.repo.path / FOLDER / f"{self.recorder.key}.json"
        self.executables = snapshots.executable_hashes(workspace.native.paths)
        self.programs = digest(self.executables)
        self.surveys = {}
        self.took = {}
        self.done = []
        # Whether this step decoded something.
        self.progress = False
        # Whether there was no room for something that every later file waits for.
        self.urgent = False
        self.state = dict(
            schema=STATE,
            waiting={},
            refused={},
            changed={},
            crashes={},
            history=_history(),
            # The round of decoding that is going on, and the last one that is finished.
            round=None,
            decoded=None,
            lags=[],
            batch=FILES,
            # Why the last step stopped, for those who only look.
            error=None,
            # What stopped the decoding when it was last tried: whether there was no room for
            # more results, or what else.
            decode_storage_full=False,
            decode_error=None,
            # When the recorder last gave a sign, and what the next one is told from.
            seen=None,
            # What the description no longer keeps.
            expired=expiry.notes(),
        )
        try:
            found = read_notes(self.path) if self.path.is_file() else {}
        except (Problem, ValueError):
            found = {}
        if isinstance(found, dict) and found.get("schema") == STATE:
            self.state |= {name: found[name] for name in self.state.keys() & found.keys()}
        numbered = self.recorder.names.numbered
        self.state["expired"] = expiry.notes(self.state["expired"], numbered)
        self.look()

    def look(self):
        """Compare the folder with the workspace."""
        self.manifest = self.repo.load()
        self.files = recorders.scan(self.workspace.capture_root, self.recorder)
        self.state["seen"] = silence.note(
            self.state["seen"], self.files, self.recorder, time.time()
        )
        self.others = {}
        self.inputs = self._inputs(self.manifest["inputs"])
        self.gaps, self.have = {}, {}
        for one in self.inputs:
            for n, (place, row) in enumerate(zip(one.places, one.data["objects"], strict=True), 1):
                (self.gaps if row["status"] == "gap" else self.have)[place] = one, n
        self._apart()
        self.claims = self._claims()
        self.ahead, self.late, self.ignored = self._sort()

    def _inputs(self, versions):
        found = []
        recorder = self.recorder
        for key, version in versions.items():
            data, report = self.repo.examined(key, version)
            declared = data and data.get("declared")
            if declared is None:
                if data is None or "step" in data:
                    self._unread(key, version, report)
                continue
            if declared["members"][0]["object"]["version"] != recorder.version:
                if recorder.since and data["entry"]["capture_point"] == recorder.point:
                    rows = (row for row in data["objects"] if row["status"] != "gap")
                    self.others |= {row["object"]["key"]: key for row in rows}
                continue
            header = declared["header"]
            places = [recorder.place(row["object"]) for row in declared["members"]]
            here = header["capture_point"] == recorder.point
            same = None not in places and header["epoch"] == recorder.epoch(places[0])
            if here != same:
                raise Problem("recorder_changed", "recorder", "name_new_recording", input=key)
            if here:
                broken = report["state"] != health.INTACT
                found.append(Input(key, data, places, report if broken else None))
        return sorted(found, key=lambda one: one.places[0])

    def _apart(self):
        """A new run begins after all files that the workspace has from the one before. Otherwise
        a file would be in both recordings."""
        for place, name in sorted(self.files.sealed.items()):
            key = self.recorder.object(name)["key"]
            if key in self.others and place not in self.have:
                details = dict(file=name, input=self.others[key])
                raise Problem("file_of_another_recording", "since", "choose_later_time", **details)

    def _unread(self, key, version, report):
        """An input whose record is damaged. If it can be one of this recorder, nobody knows
        which files the workspace has."""
        entry = self.repo.cited(self.manifest, key, version)
        if entry is None or entry["capture_point"] == self.recorder.point:
            raise health.refusal([report])

    def _claims(self):
        """The places that two files claim, also if one of them is only in the workspace now.
        Below the first place nothing is imported any more."""
        claims = dict(self.files.twice)
        for place, (one, n) in self.have.items():
            _, _, mine = one.data["objects"][n - 1]["object"]["key"].rpartition("/")
            name = self.files.sealed.get(place, mine)
            # A file that came late keeps the name that was made up for its gap. The rest of
            # a name that has only the number in it cannot differ.
            if name != mine and "*" in self.recorder.names.pattern and "*" not in mine:
                claims[place] = sorted([name, mine])
        first = self.inputs[0].places[0] if self.inputs else self.recorder.first
        return {p: names for p, names in claims.items() if first is None or p >= first}

    def _mixed(self):
        """Whether two files claim a place that is imported or was given up. The recorder was
        probably started again, so nobody can tell which other files belong together."""
        return bool(self.claims and self.inputs) and min(self.claims) <= self.inputs[-1].places[-1]

    def _sort(self):
        """The files that come after those in the workspace, those that fill a gap, and those
        that came too late for a place."""
        if self.inputs:
            last = self.inputs[-1].places[-1]
            after = {place for place in self.files.sealed if place > last}
        else:
            first = self.recorder.first
            after = {place for place in self.files.sealed if first is None or place >= first}
        late = sorted(place for place in self.files.sealed if place in self.gaps)
        known = after | self.have.keys() | self.gaps.keys()
        old = {place: [name] for place, name in self.files.sealed.items() if place not in known}
        # What was given up on purpose has not come too late. But a recorder that was started
        # again uses the same numbers.
        if (gone := self.state["expired"]["through"]) is not None:
            old |= {p: n for p, n in self.files.twice.items() if p <= gone and p not in known}
            seen = set(self.state["expired"]["seen"])
            old = {
                place: [n for n in names if place > gone or self._mark(n) not in seen]
                for place, names in old.items()
            }
        return sorted(after), late, [name for place in sorted(old) for name in old[place]]

    def _mark(self, name):
        """A short name for a file as it is now. None once it is gone."""
        found = self._signature(name)
        if found is None:
            return None
        return hashlib.sha256(f"{name}/{found[2]}/{found[3]}".encode()).hexdigest()[:12]

    def _late(self):
        """The late files that can be tried now."""
        if self._mixed():
            return []
        return [
            place
            for place in self.late
            if not self.gaps[place][0].damaged and not self._refused(self.files.sealed[place])
        ]

    def _signature(self, name):
        return recorders.signature(self.files.folder, name, self.recorder.sealed)

    def _refused(self, name):
        row = self.state["refused"].get(name)
        if row is None:
            return None
        # A file that came again and a new version of the programs are both worth a try.
        if row["programs"] != self.programs or row["signature"] != self._signature(name):
            del self.state["refused"][name]
            return None
        # What keeps the system from reading a file can pass without a change of the file.
        if row["error"] == "file_unreadable" and abs(time.time() - row["since"]) >= UNREADABLE:
            return None
        return row

    def _remember(self, kind, name, same, what, known=False):
        """Note a trouble for later. The same one with the same file counts once, however often
        the file is tried. `known` says so if its note may have gone already."""
        kept, now, same = self.state["history"]["kinds"][kind], time.time(), digest(same)
        for row in kept["files"]:
            if (row["file"], row["same"]) == (name, same):
                row |= dict(last=now, times=row["times"] + 1)
                return
        if known:
            return
        kept["count"] += 1
        kept["files"].append(dict(what, file=name, first=now, last=now, times=1, same=same))
        del kept["files"][:-TROUBLES]

    def _refuse(self, name, problem, signature):
        before, what = self.state["refused"].get(name), problem.as_dict()
        same = [signature, problem.code]
        known = before is not None and [before["signature"], before["error"]] == same
        self._remember("refused", name, same, what, known)
        self.state["refused"][name] = dict(
            file=name,
            **what,
            signature=signature,
            programs=self.programs,
            since=time.time(),
        )
        if before is None or before["error"] != problem.code:
            self.done.append(dict(refused=name, reason=problem.code))

    def _plan(self):
        """What comes next, in order, and what stops it after that."""
        items, stop = self._next()
        if all(item.lost for item in items) and self._full():
            items = []  # A new input takes its interfaces from a file.
        return items, stop

    def _full(self):
        """Whether the next file needs a new input."""
        if not self.inputs:
            return True
        last = self.inputs[-1]
        return (
            # Nothing can be added to it. The next files do not wait for its repair.
            last.damaged is not None
            or len(last.places) >= self.recorder.files_per_input
            or len(canonical(last.data["declared"])) > DECLARED
        )

    def _next(self):
        recorder, ahead = self.recorder, self.ahead
        items = []

        def lost(place, index, name=None, **why):
            """Whether enough files came after one to go on without it."""
            later = len(ahead) - index
            if recorder.missing_after is not None and later >= recorder.missing_after:
                items.append(Item(place, name, lost=True))
                return None
            if recorder.missing_after is None:
                # `N` is for a person to choose.
                why["command"] = self._command("go-on", "--after", "N")
            return _stop(
                "refused_file" if name else "missing_file",
                place,
                later_files=later,
                goes_on_after=recorder.missing_after,
                **why,
            )

        if self.inputs:
            last = self.inputs[-1].places[-1]
        elif recorder.first is not None:
            last = recorder.first - 1
        else:
            last = None
        claimed = min(self.claims, default=None)
        for index, place in enumerate(ahead):
            if claimed is not None and claimed < place:
                return items, self._claimed(claimed)
            if recorder.names.numbered and last is not None:
                if place - last - 1 > recorders.MAX_MISSING:
                    return items, _stop("numbers_jump", last + 1, next=place)
                for missing in range(last + 1, place):
                    if stop := lost(missing, index):
                        return items, stop
            name = self.files.sealed[place]
            if row := self._refused(name):
                if stop := lost(place, index + 1, name, file=_view(row)):
                    return items, stop
            else:
                items.append(Item(place, name))
                if sum(not item.lost for item in items) >= self.state["batch"]:
                    return items, None
            last = place
        # Nothing comes after it, so it says nothing about a file in between.
        return items, None if claimed is None else self._claimed(claimed)

    def _command(self, verb, *words):
        """What a person can run to change the description. Nobody else does."""
        root = self.workspace.capture_root.name
        command = ["python3", "-B", "-m", "tools.desktop.recording", verb, "--capture-root", root]
        return shlex.join([*command, *words, "--", self.about])

    def _new_run(self):
        """Where the recorder was started again, if files without a place and the times in the
        names show it: a later file has a lower number."""
        names, files = self.recorder.names, self.files
        both = *self.claims.values(), *files.twice.values()
        trouble = {*self.ignored, *(name for claimed in both for name in claimed)}
        if not trouble or not names.numbered:
            return None
        mine = {
            one.data["objects"][n - 1]["object"]["key"].rpartition("/")[2]
            for one, n in self.have.values()
        }
        there = {*files.sealed.values(), *trouble, files.writing} - {None}
        found = sorted((time, names.place(n), n) for n in there | mine if (time := names.time(n)))
        # If the workspace took a file from after the restart for one of this recording, a person
        # has to look. So the new run begins after all that it has. A clock that was set back
        # before that, as in autumn, does not matter then.
        last = max((time for time, _, name in found if name in mine), default="")
        for before, (since, place, _) in pairwise(found):
            if place <= before[1] and since > max(before[0], last):
                break
        else:
            return None
        begun = [name for time, _, name in found if time >= since]
        if trouble.isdisjoint(begun):
            return None
        return dict(
            first_file=begun[0],
            since=since,
            files=len(begun),
            command=self._command("new-run", "--since", since),
        )

    def _claimed(self, place):
        return _stop("two_files_one_number", place, files=self.claims[place])

    def _survey(self, name):
        """Read a file once and say what it holds. Refuse one that cannot be imported."""
        if name in self.surveys:
            return self.surveys[name]
        native, path = self.workspace.native, self.files.folder / name
        signature = self._signature(name)
        try:
            if signature is None:
                raise Problem("capture_missing", "member", "supply_member")
            size = signature[2]
            if size > MAX_SOURCE:
                raise Problem("import_bytes", "source", "reduce_input", limit=MAX_SOURCE)
            try:
                with path.held() as file:
                    with file.open() as stream:
                        stream.read(1)
                    found = native(
                        "pcap-index",
                        "survey",
                        file,
                        "--source-bytes",
                        str(MAX_SOURCE),
                        seconds=patience(size),
                    )
            except FileNotFoundError:
                raise Problem("capture_missing", "member", "supply_member") from None
            except OSError as error:
                raise recorders.unreadable("member", error) from error
            except Problem as problem:
                if problem.code != "io":
                    raise
                # A survey writes no file, so it can only be this one.
                raise recorders.unreadable("member") from problem
            expected = None
            if self.recorder.sealed == "sha256":
                expected = recorders.checksum(self.files.folder, name)
                if expected != found["sha256"]:
                    raise Problem("source_mismatch", "member", "replace_member", field="checksum")
            if not found["interfaces"]:
                raise Problem("no_interfaces", "member", "replace_member")
        except Problem as problem:
            if problem.code == "capture_missing":
                raise
            self._blame(name, problem, signature)
            return None
        self.surveys[name] = dict(found, signature=signature, expected=expected)
        return self.surveys[name]

    def _blame(self, name, problem, signature):
        """Refuse the file that a problem is about, or pass the problem on. The signature is
        that of the file which was read. The recorder can have written it again since."""
        if problem.code in _CRASHES:
            count = self.state["crashes"].get(name, 0) + 1
            self.state["crashes"][name] = count
            self._remember("crashed", name, [signature, problem.code], problem.as_dict())
            if count < ATTEMPTS:
                raise problem
        elif problem.code != "file_unreadable" and not _at_fault(problem):
            raise problem
        self.state["crashes"].pop(name, None)
        self._refuse(name, problem, signature)

    def _member(self, n, item, mappings, survey):
        name = item.name
        if item.lost:
            # The file that may fill the gap one day can have another name.
            name = self.recorder.names.name(item.place, self._example())
        return dict(
            sequence=n,
            object=self.recorder.object(name),
            expected_sha256=survey["expected"] if survey else None,
            mappings=mappings,
        )

    def _example(self):
        """Any name shows how many digits a number has."""
        for name in self.files.sealed.values():
            return name
        return self.inputs[-1].data["objects"][0]["object"]["key"].rpartition("/")[2]

    def _group(self, items, fresh):
        """The first of these that go into one input together. The next step takes the rest."""
        into = None if fresh or self._full() else self.inputs[-1]
        room = self.recorder.files_per_input
        if into:
            room -= len(into.places)
            header = into.data["declared"]["header"]
            known = into.data["declared"]["members"][-1]["mappings"]
        else:
            # A new input takes its interfaces from a file, even if so many are missing before
            # that one that it is for the next step.
            survey = self._survey(next(item.name for item in items if not item.lost))
            if survey is None:
                return None
            epoch = self.recorder.epoch(items[0].place)
            header = recorders.header(self.recorder.point, epoch, survey)
            known = recorders.mappings(header, survey)
        rows, size = [], 0
        for item in items[: min(room, ENTRIES)]:
            if item.lost:
                rows.append((item, known, None))
                continue
            try:
                survey = self._survey(item.name)
            except Problem:
                check_cancel(self.workspace.native.flag)
                if not size:
                    raise
                break  # Those before it do not wait for it.
            if survey is None:
                break
            mappings = recorders.mappings(header, survey)
            if mappings is None:
                # The recorder listens to something else now, which needs an input of its own.
                if into and not rows:
                    return self._group(items, True)
                break
            known = mappings
            rows.append((item, mappings, survey))
            size += int(survey["bytes"])
            if size >= BYTES:
                break
        return Group(into, header, rows) if rows else None

    def _take(self, items):
        """Import the first of these, as many as one input and one step can hold."""
        fresh = False
        while items:
            group = self._group(items, fresh)
            if group is None:
                return
            count = sum(not item.lost for item, _, _ in group.rows)
            try:
                self._add(group)
            except Problem as problem:
                crowded = problem.code == "import_sessions"
                full = problem.code == FULL
                about = crowded or full or problem.code in _CRASHES or _at_fault(problem)
                if not (about and count):
                    raise
                if crowded and group.into:
                    # The connections of the files before it fill this input.
                    fresh = True
                    continue
                if count == 1:
                    name = next(item.name for item, _, _ in group.rows if not item.lost)
                    signature = self.surveys[name]["signature"]
                    if crowded:
                        self._refuse(name, problem, signature)
                    else:
                        self._blame(name, problem, signature)
                    return
                # With fewer files either this passes or the one at fault is alone. They also
                # take less room.
                self.state["batch"] = max(1, count // 2)
                kept = [i for i, item in enumerate(items) if not item.lost][: self.state["batch"]]
                items = items[: kept[-1] + 1]
            else:
                self.state["batch"] = min(FILES, 2 * max(count, self.state["batch"]))
                return

    def _row(self, n, member, survey):
        """What `repository.collect` finds out about a file of an ordinary import."""
        return dict(
            member=n,
            object=member["object"],
            bytes=int(survey["bytes"]) if survey else 0,
            sha256=survey["sha256"] if survey else None,
            status="committed" if survey else "gap",
        )

    def _bring_back(self, key, objects):
        """Use an input again that somebody removed while an older snapshot still has it. New
        files go on from there, because both have the same store."""
        if key in self.manifest["inputs"]:
            return False
        data = self.repo.newest(self.manifest, key)
        if data is None:
            return False
        for old, new in zip(data["objects"], objects, strict=False):
            # A gap in either of them is no contradiction, and neither is the name that was
            # made up for one.
            if None not in (old["sha256"], new["sha256"]) and old["sha256"] != new["sha256"]:
                raise Problem("source_mismatch", "member", "replace_member", member=old["member"])
        _, seen = rotation.imported(self.repo, self.manifest, key)
        found = repository.Collected(key, data["declared"], data["objects"], {}, None, seen)
        with self._full_disk():
            self.workspace.admit(
                repository.Work(0, 0, 0, 1),
                lambda: repository.add(self.repo, self.repo.load(), found, self.workspace.native),
            )
        self.done.append(dict(returned=key))
        self.look()
        return True

    @contextmanager
    def _full_disk(self):
        """Say so if that is why something failed. A native program tells only that it could not
        write."""
        try:
            yield
        except OSError as error:
            if (problem := trouble(error)).code != FULL:
                raise
            raise problem from error
        except Problem as problem:
            if problem.code != "io" or shutil.disk_usage(self.repo.path).free >= FREE:
                raise
            raise denied() from problem

    def _commit(self, header, members, objects, files, names, again=()):
        """Return whether the input has these files now. Otherwise the next step tries again."""
        key = rotation.key(header)
        if self._bring_back(key, objects):
            return False
        _, seen = rotation.imported(self.repo, self.manifest, key)
        found = repository.Collected(
            key,
            dict(schema="pcap-evidence.capture-chain.v1", header=header, members=members),
            objects,
            files,
            None,
            seen | {str(n): rotation.signature(path) for n, path in files.items()},
            {n: recorder_counts.of(self.surveys[name]) for n, name in names.items()},
        )
        size = sum(objects[n - 1]["bytes"] for n in files)
        work = repository.Work(size, sum(again), 0, max(1, len(files)) + len(again))
        # A step that is killed during the import would forget since when the files wait.
        self._save()
        workspace = self.workspace
        started = time.monotonic()
        with self._full_disk():
            workspace.admit(
                work,
                lambda: repository.add(self.repo, self.repo.load(), found, workspace.native),
                followed=True,
            )
        self.took["import"] = self.took.get("import", 0) + time.monotonic() - started
        for name in names.values():
            self.state["refused"].pop(name, None)
            self.done.append(dict(imported=name, packets=self.surveys[name]["packets"]))
        self.look()
        return True

    def _add(self, group):
        old = group.into.data if group.into else None
        members = list(old["declared"]["members"]) if old else []
        objects = list(old["objects"]) if old else []
        files, names = {}, {}
        for item, mappings, survey in group.rows:
            n = len(members) + 1
            members.append(self._member(n, item, mappings, survey))
            objects.append(self._row(n, members[-1], survey))
            if survey:
                files[n], names[n] = self.files.folder / item.name, item.name
        if self._commit(group.header, members, objects, files, names):
            lost = [item.place for item, _, _ in group.rows if item.lost]
            self.done += [dict(given_up=place) for place in lost]

    def _fill(self, place):
        """Put a file that came late into its gap. The ledger decides whether it still can."""
        into, n = self.gaps[place]
        name = self.files.sealed[place]
        survey = self._survey(name)
        if survey is None:
            return
        declared = into.data["declared"]
        member = declared["members"][n - 1]
        if recorders.mappings(declared["header"], survey) != member["mappings"]:
            problem = Problem("other_interfaces", "member", "import_standalone", member=n)
            self._refuse(name, problem, survey["signature"])
            return
        objects = list(into.data["objects"])
        objects[n - 1] = self._row(n, member, survey)
        again = [row["bytes"] for row in objects[n:]]
        try:
            self._commit(
                declared["header"],
                declared["members"],
                objects,
                {n: self.files.folder / name},
                {n: name},
                again,
            )
        except Problem as problem:
            if problem.code == "import_sessions":
                # The connections of the other files leave it no room in this input.
                self._refuse(name, problem, survey["signature"])
            else:
                self._blame(name, problem, survey["signature"])

    def _recheck(self):
        """Find imported files that the recorder has written again. The workspace keeps what it
        has, because its evidence names those bytes."""
        changed = self.state["changed"]
        for one in self._sound():
            _, seen = rotation.imported(self.repo, self.manifest, one.key)
            fresh = {}
            for n, (place, row) in enumerate(zip(one.places, one.data["objects"], strict=True), 1):
                name = self.files.sealed.get(place)
                if name is None or row["status"] == "gap":
                    continue
                path = self.files.folder / name
                try:
                    now = rotation.signature(path)
                    if now == seen.get(str(n)) or now == changed.get(name):
                        continue
                    size, sha = path.stat().st_size, None
                    # A file of another size is another one, and it can be too large to read.
                    if size == row["bytes"]:
                        _, sha = repository.inspect_file(path, self.workspace.native.flag)
                except (OSError, Problem) as error:
                    if getattr(error, "code", None) == "import_cancelled":
                        raise
                    continue
                if sha == row["sha256"]:
                    fresh[str(n)] = now
                    changed.pop(name, None)
                else:
                    changed[name] = now
                    what = dict(bytes=size, imported_bytes=row["bytes"])
                    what |= dict(sha256=sha, imported_sha256=row["sha256"])
                    self._remember("changed", name, [size, sha], what)
            if fresh:
                rotation.remember(self.repo, one.key, seen | fresh)

    def _current(self):
        """Whether the current snapshot has every imported file and suits the programs."""
        pin = self.manifest["current_snapshot"]
        if not self._suits(pin):
            return False
        if self.manifest["snapshots"][pin] != self.repo.citable(self.manifest):
            return False
        return self._ports()[0] == self.repo.ports(self.manifest)

    def _ports(self):
        """Where devices listen: what the workspace knows, and what this recorder says. If they
        do not agree, the first counts and the second is why."""
        ports = self.repo.ports(self.manifest)
        try:
            return service_ports.joined(ports, self.recorder.protocols), None
        except Problem as problem:
            return ports, problem.as_dict()

    def _suits(self, pin):
        """Whether the programs can still open a snapshot."""
        if pin not in self.manifest["snapshots"]:
            return False
        snapshot = self.repo.record("snapshots", pin)
        made = snapshot["projections"]["derived"]
        return snapshot["analysis"] == self._analysis(snapshot) and all(
            made.get(name) == identity for name, identity in repository.derived().items()
        )

    def _analysis(self, snapshot):
        return self.workspace.analysis(snapshot, self.executables)

    def _publish(self):
        if not self.inputs or self._current():
            return
        started = time.monotonic()
        request = dict(ports=self._ports()[0])
        try:
            with self._full_disk():
                self.workspace.refresh(request)
        except Problem as problem:
            before = self.manifest["snapshots"].get(self.manifest["current_snapshot"], {})
            if problem.code != FULL or before.keys() <= self.manifest["inputs"].keys():
                raise
            # Only after this one can the snapshot with an input that was given up go.
            with self._full_disk():
                self.workspace.refresh(request, frees=True)
        self.took["refresh"] = time.monotonic() - started
        self.manifest = self.repo.load()

    def _note_waits(self):
        """Since when each file waits, by the clock of this computer. The times of the files
        say when the recorder wrote, which is not when they came."""
        now, before = time.time(), self.state["waiting"]
        known = [self.files.sealed[place] for place in sorted([*self.ahead, *self.late])]
        waiting = {name: before.get(name, now) for name in known[:WAITING]}
        known = set(known)
        gone = [name for name in before if name not in known]
        if self._current():
            for name in gone:
                if self.recorder.names.place(name) in self.have:
                    self.state["lags"].append(round(max(0.0, now - before[name]), 3))
            del self.state["lags"][:-LAGS]
        else:
            # They are imported, but no search finds them yet.
            waiting |= {name: before[name] for name in gone[-WAITING:]}
        self.state["waiting"] = waiting

    def _results(self):
        """What results the current snapshot asks for. None without a snapshot."""
        if (pin := self.manifest["current_snapshot"]) is None:
            return None
        analysis = self._analysis(self.repo.record("snapshots", pin))
        return decoding.results(self.repo.path, self.recorder.ports, analysis)

    def _record(self):
        """What the last finished round had, if the results are still there and are those that
        the description and the programs ask for now."""
        found = self.state["decoded"]
        return found if found and found["results"] == self._results() else None

    def _undecoded(self):
        record = self._record()
        return decoding.left(self._sound(), record["inputs"] if record else {})

    def _sound(self):
        """A damaged input is decoded once it is repaired."""
        return [one for one in self.inputs if not one.damaged]

    def _round(self):
        """The round to go on with. It keeps its snapshot, or it would never end."""
        now, results = self.state["round"], self._results()
        if now and now["results"] == results and self._suits(now["snapshot"]):
            return now
        self.state["round"] = None
        jobs, files = self._undecoded()
        if jobs:
            record = self._record()
            if record is None and self.state["decoded"]:
                # The new results can take the place of these. So they do not count any more,
                # also if the old maps or programs come back.
                self.state["decoded"] = None
                self._save()
            self.state["round"] = dict(
                id=secrets.token_hex(8),
                snapshot=self.manifest["current_snapshot"],
                through=self._through(self.inputs),
                results=results,
                inputs=decoding.covered(self._sound()),
                files=files,
                jobs=jobs,
                failed=record["failed"] if record else {},
            )
        return self.state["round"]

    def _decode(self):
        """Decode one snapshot after the other, as time allows."""
        if not self.recorder.ports:
            self.state |= dict(round=None, decoded=None)
            return
        if not self._current() or not (now := self._round()):
            return
        started = time.monotonic()
        self.took["decode"] = 0
        while now["jobs"]:
            if self.took["decode"] > DECODE_MS / 1000 or self.took["decode"] and self._awaited():
                return
            job, before = now["jobs"][0], self.state["decoded"]
            if any(one.damaged and one.key == job["input"] for one in self.inputs):
                now["jobs"].pop(0)
                now["inputs"].pop(job["input"], None)
                continue
            self.workspace.fruitless += 1
            try:
                with self.workspace.decoding(*decoding.peak()):
                    found = decoding.advance(
                        self.workspace,
                        now,
                        before and before["id"],
                        self.recorder.ports,
                        GLANCE_MS,
                        self.path.name,
                    )
            except Problem as problem:
                if renewal.renewed(self.workspace, problem):
                    return  # The next step makes the results again.
                raise
            if found.made or found.finished:
                self.workspace.fruitless = 0
                self.progress = True
            self.took["decode"] = time.monotonic() - started
            # The first results of all have made the file for them.
            now |= dict(failed=found.failed, results=self._results())
            job["after"] = found.after
            if found.problem:
                raise found.problem
            if found.full:
                self.state["decode_storage_full"] = True
                return
            if found.finished:
                now["jobs"].pop(0)
        self.state["round"] = None
        kept = ("id", "snapshot", "through", "results", "inputs", "failed")
        self.state["decoded"] = {name: now[name] for name in kept}
        self.done.append(dict(decoded=now["through"], files=now["files"]))

    def _awaited(self):
        """Whether another recorder waits, or this one finished a file since the step began."""
        if self.workspace.line:
            return True
        files = recorders.scan(self.workspace.capture_root, self.recorder)
        return not files.sealed.keys() <= self.files.sealed.keys()

    def _try_decoding(self):
        """What is wrong with the decoding does not hold up the next files."""
        self.state |= dict(decode_storage_full=False, decode_error=None)
        try:
            with self.workspace.giving_way():
                self._decode()
        except (Problem, OSError) as error:
            problem = error if isinstance(error, Problem) else trouble(error)
            if problem.code == "import_cancelled":
                raise
            if problem.code == FULL:
                self.state["decode_storage_full"] = True
            else:
                self.state["decode_error"] = problem.as_dict()

    def _expire(self):
        """Go on without the inputs that the description no longer keeps."""
        keep = self.recorder.keep_files
        if keep is None or not (due := expiry.due(self.inputs, keep)):
            return
        kept = self.state["expired"]
        before = copy.deepcopy(kept)
        expiry.give_up(kept, due)
        there = {place: [name] for place, name in self.files.sealed.items()} | self.files.twice
        old = {self._mark(n) for p, names in there.items() if p <= kept["through"] for n in names}
        self._see(old.intersection(kept["seen"]), due)
        # First the notes. Otherwise a program that is killed here takes these files for ones
        # that came too late.
        self._save()
        try:
            with self._full_disk():
                discard.remove(self.repo, self.repo.load(), [one.key for one in due])
        except Problem:
            self.state["expired"] = before
            raise
        self.done += [dict(expired=one.key, through=one.places[-1]) for one in due]
        self.look()

    def _see(self, before, inputs):
        """Note which files in the folder were given up. One that came for a gap and was not
        tried is none of them."""
        found = set(before)
        for one in inputs:
            for place, row in zip(one.places, one.data["objects"], strict=True):
                gap, (_, _, name) = row["status"] == "gap", row["object"]["key"].rpartition("/")
                # Only a pattern with `*` lets another file have the number. A name with one was
                # made up for a gap.
                if gap or "*" in name or "*" not in self.recorder.names.pattern:
                    name = self.files.sealed.get(place)
                if gap and name not in self.state["refused"]:
                    continue
                if name is not None:
                    found.add(self._mark(name))
        self.state["expired"]["seen"] = sorted(found - {None})

    def _past(self, key, version, inputs=None):
        """An input of this recorder that is past its time, although it is no input any more."""
        try:
            found = self._inputs({key: version})
        except Problem:
            return None  # The recording had another pattern or folder then.
        inputs = self.inputs if inputs is None else inputs
        if found and inputs and expiry.past(found[0], inputs, self.recorder.keep_files):
            return found[0]
        return None

    def _clean(self):
        """Free their space. A failure does not hold up the next files."""
        kept, before = self.state["expired"], self.state["expired"]["through"]
        if self.recorder.keep_files is None:
            # Nothing goes any more, also not by the rule of another recorder.
            kept |= dict(left={}, error=None)
            return
        failed = False

        def find(key, version):
            if (one := self._past(key, version)) and key not in kept["left"]:
                self._see(kept["seen"], [one])
            return one

        try:
            found = expiry.clean(self.workspace, self.path, self.state, find, urgent=self.urgent)
        except (Problem, OSError) as error:
            problem = error if isinstance(error, Problem) else trouble(error)
            if problem.code == "import_cancelled":
                raise
            kept["error"] = problem.as_dict()
            found, failed = None, True
        if found:
            self.done.append(found)
        if found or failed or kept["through"] != before:
            self.look()

    def step(self):
        """Import and publish, or else decode, so that a report of new files does not wait for
        their decoding. A late file goes first, because it changes how those after it go on."""
        self.path.parent.mkdir(parents=True, exist_ok=True)
        self.state["error"] = None
        try:
            self._note_waits()
            self._recheck()
            for work in (self._expire, self._import, self._publish):
                self._attempt(work)
            self._note_waits()
            # First, because decoding could take the last room.
            self._clean()
            if not self.done:
                self._try_decoding()
        except Problem as problem:
            if problem.code == "import_cancelled":
                raise
            self._fail(problem)
        except Exception as error:
            self.state["error"] = trouble(error).as_dict()
            raise
        finally:
            self._save()
        return self.report()

    def _attempt(self, work):
        """What fails here does not keep what is there from being searched, or old files from
        making room."""
        try:
            work()
        except Problem as problem:
            if problem.code == "import_cancelled":
                raise
            self.urgent |= problem.code == FULL
            self._fail(problem)

    def _fail(self, problem):
        """Tell the first error of a step."""
        self.state["error"] = self.state["error"] or problem.as_dict()

    def _import(self):
        for place in self._late():
            try:
                self._fill(place)
            except Problem as problem:
                if problem.code != FULL:
                    raise
                # It takes the room for all files after it. A new file takes less.
                self._fail(problem)
            if self.done:
                break
        else:
            self._take(self._plan()[0])

    def _save(self):
        # These say what to do with a file in the folder. The history keeps what is past.
        names = set(self.files.sealed.values())
        for field in ("waiting", "refused", "changed", "crashes"):
            self.state[field] = {k: v for k, v in self.state[field].items() if k in names}
        publish_state(self.path, self.state, maximum=MAX_DOC)

    def _through(self, inputs):
        """The last file up to which nothing is left out but what was given up."""
        return inputs[-1].places[-1] if inputs else None

    def _pending(self):
        names = [self.files.sealed[p] for p in (*self.ahead, *self.late)]
        names = [name for name in names if name not in self.state["refused"]]
        size = 0
        for name in names:
            found = self._signature(name)
            size += found[2] if found else 0
        since = [self.state["waiting"][n] for n in names if n in self.state["waiting"]]
        oldest = round(max(0.0, time.time() - min(since)), 3) if since else None
        return dict(files=len(names), bytes=size, oldest_seconds=oldest)

    def _pauses(self):
        """Where the recorder stood still, the last ones first."""
        places, figures = [], []
        for one in self.inputs:
            if places and self.recorder.names.numbered and one.places[0] != places[-1] + 1:
                # Somebody removed what was in between.
                places.append(None)
                figures.append(None)
            places += one.places
            figures += pauses.figures(one.data)
        found = pauses.between(figures)
        latest = found[: -SHOWN - 1 : -1]
        return dict(
            count=len(found),
            latest=[dict(place=places[one.file], **pauses.view(one)) for one in latest],
        )

    def report(self):
        items, stop = self._plan()
        error = self.state["error"]
        pin = self.manifest["current_snapshot"]
        searchable = self._inputs(self.manifest["snapshots"][pin]) if pin else []
        jobs, undecoded = self._undecoded() if self.recorder.ports else ([], None)
        record = self._record() if self.recorder.ports else None
        decoded = record if record and record["snapshot"] in self.manifest["snapshots"] else {}
        if record and not jobs and self._current():
            # Also after somebody removed old inputs or made another snapshot.
            decoded = dict(through=self._through(self.inputs), snapshot=pin)
        lags = sorted(self.state["lags"])
        expired = expiry.report(
            self.state["expired"],
            self.recorder.keep_files,
            self.inputs,
            self.repo,
            self.manifest,
            self._past,
        )
        more = bool(items or self._late() or self.inputs and not self._current())
        undecodable, full = self.state["decode_error"], self.state["decode_storage_full"]
        left = bool(jobs) and not full and not undecodable
        # That holds up neither the next files nor the decoding of what has a protocol.
        undecodable = undecodable or self._ports()[1]
        if error:
            # It need not stop everything. A late file without room does not hold up new ones.
            imported = any("decoded" not in row for row in self.done)
            again = more and imported or left and (imported or self.progress)
        else:
            again = more or left
        if error:
            condition = "failing"
        elif more:
            condition = "importing"
        elif stop:
            condition = "waiting"
        elif undecodable or expired and expired["error"]:
            condition = "failing"
        elif left:
            condition = "decoding"
        else:
            condition = "current"
        newest, silent = silence.said(self.state["seen"])
        if self.recorder.until is not None:
            silent = None  # Its files go on in another recording.
        counts = recorder_counts.totals(self.inputs, SHOWN)
        refused = [_view(row) for row in self.state["refused"].values()]
        refused += [
            dict(file=name, **Problem("file_name", "member", "rename_file").as_dict())
            for name in self.files.unusable
        ]
        return dict(
            schema=STATUS,
            recording=self.recorder.recording,
            capture_point=self.recorder.point,
            condition=condition,
            # Whether another step has something to do right now.
            more=again,
            stopped_by=stop,
            error=error,
            decode_error=undecodable,
            being_written=self.files.writing,
            newest_file_seconds=newest,
            # A hint that the recorder may have stopped, or nothing. It changes no condition.
            silent=silent,
            sealed_through=max(self.files.sealed, default=None),
            indexed_through=self._through(self.inputs),
            searchable_through=self._through(searchable),
            decoded_through=decoded.get("through"),
            pending=self._pending(),
            decode_pending=undecoded,
            not_decoded=_some(
                dict(session=session, reason=reason)
                for session, reason in (record["failed"] if record else {}).items()
            ),
            decode_storage_full=full,
            decoded_dropped=bool(self.recorder.ports) and transaction_store.dropped(self.repo.path),
            seconds_to_searchable=dict(
                files=len(lags),
                median=lags[len(lags) // 2] if lags else None,
                p95=lags[max(0, -(-len(lags) * 95 // 100) - 1)] if lags else None,
                longest=lags[-1] if lags else None,
            ),
            files=len(self.have),
            packets=counts.packets,
            packets_cut_by_snaplen=counts.cut,
            files_without_counts=counts.uncounted,
            packets_dropped_by_recorder=counts.dropped,
            missing=_some(sorted(self.gaps)),
            pauses=self._pauses(),
            refused=_some(refused),
            changed_after_import=_some(sorted(self.state["changed"])),
            too_late=_some(self.ignored),
            # A proposal. Somebody has to run its command.
            new_run=self._new_run(),
            history=_past(self.state["history"]),
            expired=expired,
            inputs=[one.key for one in self.inputs],
            damaged_inputs=[one.damaged for one in self.inputs if one.damaged],
            snapshot=pin,
            # A search of this one finds everything decoded. Later ones can have connections
            # that went on.
            decoded_snapshot=decoded.get("snapshot"),
            done=self.done,
            seconds={name: round(value, 3) for name, value in self.took.items()},
        )


def step(workspace, request):
    check_cancel(workspace.native.flag)
    return Follower(workspace, request).step()


def status(workspace, request):
    """The same report without doing anything."""
    return Follower(workspace, request).report()


OPERATIONS = {"follow": step, "follow-status": status}


def operate(workspace, op, request):
    return OPERATIONS[op](workspace, request)
