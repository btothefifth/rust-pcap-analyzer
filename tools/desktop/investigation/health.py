"""How sound the stored files of each input are, and what is wrong with them. Only this module
decides that.

Opening a snapshot looks at the name and size of every file, and hashes those of the index again
if the system reports a change since. A capture can be large, so it is read in full only at its
import, by `verify-workspace`, by a repair, when evidence that is opened contradicts it, and when
the system reports a change since the last of these. The notes in `health/` say when that was.
They belong to this copy of the workspace, so a backup does without them.

What is wrong stays with its input. The others can be used, and whoever would need the damaged one
is told so. Nothing here changes a stored file."""

import json
import os
import threading
import time
from contextlib import suppress

from ..resources import publish_state
from ..storage import census
from .common import MAX_DOC, MIB, Problem, checked, digest, named
from .rotation import numbers

FOLDER = "health"
# Where a repair makes files before they take their places.
STAGE = "repair"
SCHEMA = "pcap-evidence.input-health.v1"
INTACT = "intact"
MISSING, UNREADABLE, CORRUPT, INCOMPATIBLE = "missing", "unreadable", "corrupt", "incompatible"
REBUILDABLE = "rebuildable"
# An input is called after the worst of its files.
_WORST = (INCOMPATIBLE, CORRUPT, MISSING, UNREADABLE)
# How many files a report names. The rest are only counted.
SHOWN = 20
# So much is read at most to look at captures that changed, each time a snapshot is opened. After a
# restore or a move all of them look changed.
READ = 256 * MIB
# How many seconds an input that was found sound is not suspected again.
TRUSTED = 600
# What the programs say if the files of an input do not fit together.
SUSPICIOUS = (
    "source_mismatch",
    "source_quarantined",
    "member_missing",
    "invalid_index",
    "identity_mismatch",
    "snapshot_dependency_missing",
    "invalid_export",
)
_lock = threading.Lock()


class Inputs(dict):
    """The inputs of a snapshot that can be used, by name. `damaged` has a report on each other
    one, and whoever asks for one of these gets a refusal that says what is wrong with it."""

    def __init__(self, sound=(), damaged=()):
        super().__init__(sound)
        self.damaged = dict(damaged)

    def __missing__(self, key):
        if key in self.damaged:
            raise refusal([self.damaged[key]])
        raise KeyError(key)

    def copy(self):
        return Inputs(self, self.damaged)

    def missed(self, selector=None):
        """The reports on the damaged inputs that a selector asks for. A period does not exclude
        one, because nobody can read when its connections were."""
        selector = selector or {}
        rows = []
        for key, row in sorted(self.damaged.items()):
            point = row["capture_point"]  # Without its record nobody may know it.
            if selector.get("input", key) == key and (
                point is None or selector.get("capture_point", point) == point
            ):
                rows.append(row)
        return rows


def missed(inputs, selector=None):
    """The same for inputs that somebody chose, which may be a plain dictionary."""
    return inputs.missed(selector) if isinstance(inputs, Inputs) else []


def told(result, inputs, selector=None):
    """An answer, with the damaged inputs that it should have looked at."""
    rows = missed(inputs, selector)
    return dict(result, damaged_inputs=rows) if rows else result


def chosen(inputs, key):
    """The input that a request names."""
    if checked(key) not in inputs and key not in getattr(inputs, "damaged", ()):
        raise Problem("snapshot_mismatch", "input", "reopen_under_snapshot")
    return inputs[key]


def otherwise(inputs, problem):
    """The refusal of something that no input has. A damaged one may have it."""
    rows = missed(inputs)
    return refusal(rows) if rows else problem


def refusal(rows):
    """What a request is told that needs damaged inputs."""
    action = next((row["action"] for row in rows if row["action"] != "repair_input"), None)
    return Problem(
        "input_damaged",
        rows[0]["input"],
        action or "repair_input",
        damaged_inputs=[*rows],
    )


def _file(name, state, reason, member=None):
    row = dict(file=name, state=state, reason=reason)
    return row if member is None else dict(row, member=member)


def report(key, files, *, entry=None, data=None, span=None, checked=None):
    """What is said of an input, the same wherever it is said."""
    states = {row["state"] for row in files}
    state = next((state for state in _WORST if state in states), INTACT)
    records = any(row["file"].startswith(("datasets/", "steps/")) for row in files)
    action = "repair_input"
    if state == INTACT:
        action = None
    elif state == INCOMPATIBLE:
        action = "update_program"
    elif state == UNREADABLE and len(states) == 1:
        action = "check_disk"
    elif records:
        # They say what belongs to the input, and nothing else does.
        action = "restore_backup"
    return dict(
        input=key,
        capture_point=entry and entry["capture_point"],
        state=state,
        reason=files[0]["reason"] if files else None,
        action=action,
        files=files[:SHOWN],
        file_count=len(files),
        first_timestamp_ns=span and str(span[0]),
        last_timestamp_ns=span and str(span[1]),
        checked=checked,
    )


def _failure(error):
    """The state and the reason for a record or a file that cannot be read."""
    if isinstance(error, PermissionError):
        return UNREADABLE, "no_permission"
    if isinstance(error, FileNotFoundError):
        return MISSING, "file_missing"
    if isinstance(error, IsADirectoryError | NotADirectoryError):
        return CORRUPT, "no_file"
    if isinstance(error, OSError):
        return UNREADABLE, "read_error"
    code = getattr(error, "code", None)
    if code == "snapshot_dependency_missing":
        return MISSING, "file_missing"
    if code == "unknown_record":
        return INCOMPATIBLE, code
    return CORRUPT, "content_changed"


class _Files:
    """What the system says of the files in the directory of an input."""

    def __init__(self, directory):
        self.directory = os.fspath(directory)
        self.start = len(os.path.join(self.directory, ""))
        self.found, self.unsafe = {}, {}
        try:
            if os.path.islink(directory):
                raise NotADirectoryError
            census(directory, note=self._note, unsafe=self.unsafe)
        except OSError as error:
            self.unsafe[self.directory] = error

    def _note(self, path, info):
        self.found[path] = info

    def info(self, name):
        """None if it is not there, or no file."""
        info = self.found.get(os.path.join(self.directory, name))
        return info if info is not None and _regular(info) else None

    def name(self, path):
        return os.fspath(path)[self.start :].replace(os.sep, "/")

    def absent(self, name):
        """Why a file is not there."""
        path = os.path.join(self.directory, name)
        if path in self.found:
            return CORRUPT, "no_file"
        for place, kind in self.unsafe.items():
            if path == place or path.startswith(os.path.join(place, "")):
                if isinstance(kind, OSError):
                    return _failure(kind)
                if kind == "unreadable directory":
                    return UNREADABLE, "no_permission"
                return CORRUPT, "link" if kind == "link" else "no_file"
        return MISSING, "file_missing"

    def foreign(self):
        """What no program may follow in the parts that are not made from the others."""
        for path, kind in self.unsafe.items():
            name = self.name(path)
            if isinstance(kind, str) and name.partition("/")[0] != "catalog":
                yield name, kind


def _regular(info):
    return info.st_mode & 0o170000 == 0o100000


class Notes:
    """When the captures in a directory were last read in full, and what was wrong with them."""

    def __init__(self, repo, generation):
        self.path = repo.path / FOLDER / f"{generation}.json"
        self.captures, self.damaged = {}, {}
        with suppress(OSError, ValueError, TypeError, AttributeError, KeyError):
            if self.path.is_symlink() or self.path.stat().st_size > MAX_DOC:
                return
            found = json.loads(self.path.read_bytes())
            if found["schema"] == SCHEMA:
                self.captures = dict(found["captures"])
                self.damaged = dict(found["damaged"])

    def save(self):
        """Without the notes a capture is read again, so a failure here is none of the caller."""
        with suppress(OSError, ValueError):
            self.path.parent.mkdir(exist_ok=True)
            document = dict(schema=SCHEMA, captures=self.captures, damaged=self.damaged)
            publish_state(self.path, document, maximum=MAX_DOC)


def note(repo, generation, sound, damaged):
    """Add to the notes what was found out about some captures, by the number of each."""
    with _lock:
        notes = Notes(repo, generation)
        for n, signature in sound.items():
            notes.captures[str(n)] = [signature, round(time.time(), 3)]
            notes.damaged.pop(str(n), None)
        for n, (signature, reason) in damaged.items():
            notes.captures.pop(str(n), None)
            notes.damaged[str(n)] = [signature, reason]
        notes.save()


def imported(repo, data, before=None):
    """Note the captures that an import has just read and copied."""
    known = {row["member"]: row["sha256"] for row in before["objects"]} if before else {}
    sound = {}
    for row in data["objects"]:
        n = row["member"]
        if row["status"] == "committed" and known.get(n) != row["sha256"]:
            with suppress(OSError):
                sound[n] = numbers((data["directory"] / f"sources/{n}.pcap").stat())
    if sound:
        note(repo, data["generation"], sound, {})


def _captures(repo, data, files, *, everything=False, check=lambda: None):
    """What is wrong with the captures of an input, and when all of them were last read in full.
    With `everything` they are now. Otherwise only those are that changed since."""
    notes = Notes(repo, data["generation"])
    wrong, sound, damaged, left, times = [], {}, {}, READ, []
    for row in data["objects"]:
        if row["status"] != "committed":
            continue
        n, key, name = row["member"], str(row["member"]), f"sources/{row['member']}.pcap"
        info = files.info(name)
        if info is None:
            wrong.append(_file(name, *files.absent(name), n))
            continue
        if info.st_size != row["bytes"]:
            wrong.append(_file(name, CORRUPT, "size_changed", n))
            continue
        signature = numbers(info)
        known, when = notes.captures.get(key) or (None, None)
        bad, reason = notes.damaged.get(key) or (None, None)
        if not everything:
            if bad == signature:
                wrong.append(_file(name, CORRUPT, reason, n))
                continue
            if known == signature:
                times.append(when)
                continue
            if known is None and bad is None or info.st_size > left:
                # Nobody has read it here, or it is one of many that were moved.
                times.append(None)
                continue
        left -= info.st_size
        check()
        try:
            same = repo.hashed(data["directory"] / name, check) == row["sha256"]
        except OSError as error:
            wrong.append(_file(name, *_failure(error), n))
            continue
        if same:
            sound[n] = signature
            times.append(round(time.time(), 3))
        else:
            damaged[n] = signature, "content_changed"
            wrong.append(_file(name, CORRUPT, "content_changed", n))
    if sound or damaged:
        note(repo, data["generation"], sound, damaged)
    return wrong, None if wrong or None in times else min(times, default=None)


def _index(repo, data, files, fresh):
    """What is wrong with everything else that the record of the input names."""
    wrong = []
    owner = {run: int(n) for n, run in data["runs"].items()}
    for name, expected in data["dependencies"].items():
        member = owner.get(named(name).rpartition("/")[0])
        info = files.info(name)
        if info is None:
            wrong.append(_file(name, *files.absent(name), member))
            continue
        try:
            if fresh:
                same = expected == repo.hashed(data["directory"] / name)
            else:
                same = expected == repo.file_hash(os.path.join(files.directory, name), info)
        except OSError as error:
            wrong.append(_file(name, *_failure(error), member))
        else:
            if not same:
                wrong.append(_file(name, CORRUPT, "content_changed", member))
    for name, kind in files.foreign():
        if not any(row["file"] == name for row in wrong):
            wrong.append(_file(name, CORRUPT, "link" if kind == "link" else "no_file"))
    return wrong


def examine(repo, key, version, **options):
    """A version of an input, and the report on it. The version lacks what a damaged step says, and
    is None if its first record is damaged. `everything` in the options reads all files again."""
    try:
        described = repo.described(version)
    except (Problem, OSError) as error:
        name = f"datasets/{version}/descriptor.json"
        return None, report(key, [_file(name, *_failure(error))])
    files = _Files(described["directory"])
    try:
        data = repo.dataset(version)
    except (Problem, OSError) as error:
        name = getattr(error, "artifact", None) or files.name(error.filename)
        state = files.absent(name) if files.info(name) is None else _failure(error)
        return described, report(key, [_file(name, *state)], entry=described["entry"])
    return data, _report(repo, key, data, files, **options)


def _report(repo, key, data, files, **options):
    return summed(key, data, *_wrong(repo, data, files, **options))


def _wrong(repo, data, files, everything=False, **options):
    wrong, checked = _captures(repo, data, files, everything=everything, **options)
    return wrong + _index(repo, data, files, everything), checked


def inspect(repo, data, check=lambda: None):
    """Read all files of an input again, whatever is known of them. Return a row for each that is
    wrong, and when that was if none is."""
    return _wrong(repo, data, _Files(data["directory"]), everything=True, check=check)


def summed(key, data, wrong, checked=None):
    """The report on an input of which these files are wrong."""
    span = _span(data, wrong) if wrong else None
    return report(key, wrong, entry=data["entry"], span=span, checked=checked)


def vouch(repo, key, data, check):
    """Read captures that no note tells of, as many as one operation may. Return whether there are
    more, and the report if one of them is damaged."""
    known = Notes(repo, data["generation"]).captures.keys()
    some, size = [], 0
    for row in data["objects"]:
        if row["status"] != "committed" or str(row["member"]) in known:
            continue
        size += row["bytes"]
        if some and size > READ:
            break
        some.append(row)
    if not some:
        return False, None
    part = dict(data, objects=some)
    wrong, _ = _captures(repo, part, _Files(data["directory"]), everything=True, check=check)
    if wrong:
        return True, summed(key, data, wrong)
    return size > READ, None


def _span(data, wrong):
    """From when to when the affected files of a recording were, as far as their index says it."""
    from .session_rows import read

    members = {row.get("member") for row in wrong}
    if None in members:
        members |= {row["member"] for row in data["objects"] if row["status"] == "committed"}
    broken = {row["file"] for row in wrong}
    first, last = [], []
    for n in sorted(members - {None})[:SHOWN]:
        if f"{data['runs'].get(str(n))}/sessions.ndjson" in broken:
            return None
        try:
            rows = [
                (int(row["first_timestamp_ns"]), int(row["last_timestamp_ns"]))
                for row in read(data, n)
                if None not in (row["first_timestamp_ns"], row["last_timestamp_ns"])
            ]
        except (Problem, OSError, KeyError):
            return None
        first += [begin for begin, _ in rows]
        last += [end for _, end in rows]
    return (min(first), max(last)) if first else None


def lone_key(entry):
    """The name of an input, if its entry alone tells it."""
    point = entry["capture_point"]
    if entry["header_sha256"] is not None:
        return digest([point, entry["epoch"]])
    return None if isinstance(point, str) else digest([point, None])
