"""How sound the stored files of each input are, and what is wrong with them. Only this module
decides that.

Opening a snapshot looks at the name and size of every file, and hashes those of the index again
if the system reports a change since. A capture can be large, so it is read in full only at its
import, by `verify-workspace`, by a repair, when evidence that is opened contradicts it, and when
no note in `health/` says that it was read as it is now. These notes belong to this copy of the
workspace, so a backup does without them, and an earlier version wrote none. Damaged notes count
as none.

What is wrong stays with its input. The others can be used, and whoever would need the damaged one
is told so. A capture without such a note is `unchecked` until it was read, and whoever uses its
input is told that too. Nothing here changes a stored file."""

import os
import threading
import time
from collections import namedtuple
from contextlib import suppress

from ..storage import UNREADABLE_ENTRY, census
from . import job_store
from .common import MIB, Problem, checked, digest, keep_notes, kept_notes, named, read
from .rotation import numbers

FOLDER = "health"
# Where a repair makes files before they take their places.
STAGE = "repair"
SCHEMA = "pcap-evidence.input-health.v1"
INTACT = "intact"
MISSING, UNREADABLE, CORRUPT, INCOMPATIBLE = "missing", "unreadable", "corrupt", "incompatible"
REBUILDABLE = "rebuildable"
# What an answer can say beside its content. See `notices`.
NOTICES = frozenset(("damaged_inputs", "unchecked_inputs"))
# An input is called after the worst of its files.
_WORST = (INCOMPATIBLE, CORRUPT, MISSING, UNREADABLE)
# How many files a report names. The rest are only counted.
SHOWN = 20
# So much of the unchecked captures is read at most in one operation, but always one of them, or
# nobody would ever read a large one. After a restore or a move that is all of them.
READ = 256 * MIB
# How many seconds a complaint about an input that was found sound is not looked into again.
TRUSTED = 600
# What the programs say if bytes are not those that a record names. That is always looked into.
_OTHER_BYTES = ("source_mismatch", "source_quarantined")
# What they say if the files of an input do not fit together.
_CONFUSED = (
    "member_missing",
    "invalid_index",
    "identity_mismatch",
    "snapshot_dependency_missing",
    "invalid_export",
)
# These say the same of something that is no file of an input.
_ELSEWHERE = frozenset(
    (
        *("analysis", "executable", "register_map", "snapshot", "annotation_revision", "current"),
        *("member", "baseline", "case", "correlation", "sensor_record", "observations"),
        *("evidence_export", "evidence_link", "publication", "rows", "session.pcapng"),
    )
)
# Here the programs note captures that contradicted their records, and read none of these again.
_MARKS = "ledger/quarantine"
_lock = threading.Lock()


class Inputs(dict):
    """The inputs of a snapshot that can be used, by name. `damaged` has a report on each other
    one, and whoever asks for one of these gets a refusal that says what is wrong with it.
    `unchecked` says of which of the first some captures were not read as they are now."""

    def __init__(self, sound=(), damaged=(), unchecked=()):
        super().__init__(sound)
        self.damaged = dict(damaged)
        self.unchecked = dict(unchecked)

    def __missing__(self, key):
        if key in self.damaged:
            raise refusal([self.damaged[key]])
        raise KeyError(key)

    def copy(self):
        return Inputs(self, self.damaged, self.unchecked)

    def missed(self, selector=None):
        """The reports on the damaged inputs that a selector asks for. A period does not exclude
        one, because nobody can read when its connections were."""
        return _asked(self.damaged, selector)


def _asked(rows, selector):
    selector, found = selector or {}, []
    for key, row in sorted(rows.items()):
        point = row["capture_point"]  # Without its record nobody may know it.
        if selector.get("input", key) == key and (
            point is None or selector.get("capture_point", point) == point
        ):
            found.append(row)
    return found


def missed(inputs, selector=None):
    """The same for inputs that somebody chose, which may be a plain dictionary."""
    return inputs.missed(selector) if isinstance(inputs, Inputs) else []


def notices(inputs, selector=None):
    """What an answer has to say of the inputs that a selector asks for: the damaged ones, which
    it lacks, and those that it rests on although nobody has read all of them as they are now."""
    found = dict(damaged_inputs=missed(inputs, selector))
    if isinstance(inputs, Inputs):
        found["unchecked_inputs"] = _asked(inputs.unchecked, selector)
    return {name: rows for name, rows in found.items() if rows}


def only(inputs, chosen, selector):
    """Some of the inputs, with what is to say of all that a selector asks for."""
    said = notices(inputs, selector)
    rows = (said.get(name, ()) for name in ("damaged_inputs", "unchecked_inputs"))
    return Inputs(chosen, *({row["input"]: row for row in found} for found in rows))


def told(result, inputs, selector=None, schema=None):
    """An answer with these notices. `schema` is the version that has them, if an earlier one was
    there before them. An answer without any stays what it was."""
    found = notices(inputs, selector)
    return dict(result, **(dict(schema=schema) if found and schema else {}), **found)


def resting(result, *used):
    """An answer that rests on some inputs that a request names. Each is given as the inputs of its
    snapshot and its name. A damaged one was refused."""
    found = {key: inputs.unchecked[key] for inputs, key in used if key in inputs.unchecked}
    rows = [row for _, row in sorted(found.items())]
    return dict(result, unchecked_inputs=rows) if rows else result


def unread(inputs, names):
    """The same notice alone, for some inputs of one snapshot."""
    return resting({}, *((inputs, name) for name in names))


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


def suspicious(problem):
    """Whether a problem can come from the files of an input that were damaged unnoticed, and
    whether it says that the bytes are others than they were."""
    other = problem.code in _OTHER_BYTES
    concerned = (
        (other or problem.code in _CONFUSED)
        and problem.artifact not in _ELSEWHERE
        and "record" not in problem.details
        # Somebody asked for a connection that the input does not have.
        and problem.details.get("field") != "export_session_missing"
    )
    return concerned, concerned and other


def brief(report):
    """What is said of an input that can be used although not all of it was read."""
    return {name: report[name] for name in ("input", "capture_point", "unchecked")}


def sorted_out(rows):
    """What some reports say of their inputs, without these."""
    damaged = {row["input"]: row for row in rows if row["state"] != INTACT}
    others = (row for row in rows if row["unchecked"] and row["input"] not in damaged)
    return Inputs((), damaged, {row["input"]: brief(row) for row in others})


def _file(name, state, reason, member=None):
    row = dict(file=name, state=state, reason=reason)
    return row if member is None else dict(row, member=member)


def report(key, files, *, entry=None, span=None, checked=None, unchecked=0):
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
        # How many captures nobody has read as they are now, as far as the notes tell.
        unchecked=unchecked,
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
        while path not in self.unsafe:
            if len(path) <= len(self.directory):
                return MISSING, "file_missing"
            path = os.path.dirname(path)
        kind = self.unsafe[path]
        return _failure(kind) if isinstance(kind, OSError) else _unusable(kind)

    def foreign(self):
        """What no program may follow in the parts that are not made from the others, and why."""
        for path, kind in self.unsafe.items():
            name = self.name(path)
            # Without the whole directory no file is there, which says enough.
            if name and isinstance(kind, str) and name.partition("/")[0] != "catalog":
                yield name, *_unusable(kind)


def _unusable(kind):
    """The state and the reason for what a census could not follow."""
    if kind == UNREADABLE_ENTRY:
        return UNREADABLE, "no_permission"
    return CORRUPT, "link" if kind == "link" else "no_file"


def _regular(info):
    return info.st_mode & 0o170000 == 0o100000


class Notes:
    """When the captures of an input were last read in full, and what was wrong with them. All have
    the signature that the file had then."""

    def __init__(self, repo, data):
        # An earlier `verify-workspace` takes a file whose name is a digest for a record.
        self.path = repo.path / FOLDER / f"captures-{data['generation']}.json"
        self.captures, self.damaged = {}, {}
        if found := kept_notes(self.path, SCHEMA):
            self.captures, self.damaged = found["captures"], found["damaged"]

    def save(self):
        """Without the notes a capture is read again, so a failure here is none of the caller."""
        with suppress(OSError, ValueError):
            self.path.parent.mkdir(exist_ok=True)
            document = dict(schema=SCHEMA, captures=self.captures, damaged=self.damaged)
            keep_notes(self.path, document)


def _stored(data):
    return [row for row in data["objects"] if row["status"] == "committed"]


def note(repo, data, sound, damaged):
    """Add to the notes what was found out about some captures, by the number of each. The programs
    use a sound one again, whatever they noted about it."""
    if not sound and not damaged:
        return
    if _unmark(data, sound):
        job_store.forget_failures(repo.path)
        repo.changed()
    with _lock:
        notes = Notes(repo, data)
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
    for row in _stored(data):
        n = row["member"]
        if known.get(n) != row["sha256"]:
            with suppress(OSError):
                sound[n] = numbers((data["directory"] / f"sources/{n}.pcap").stat())
    note(repo, data, sound, {})


def marks(data):
    """What the programs noted about captures that contradicted their records."""
    folder = data["directory"] / _MARKS
    if folder.parent.is_symlink() or folder.is_symlink() or not folder.is_dir():
        return []
    return [path for path in folder.iterdir() if path.is_file() and not path.is_symlink()]


def _unmark(data, sound):
    """Remove the marks of captures that were found sound, and those of which nobody can tell whose
    they are. The programs mark a wrong capture again. Return whether there was any."""
    right = [None, *(row["object"] for row in _stored(data) if row["member"] in sound)]
    gone = [path for path in marks(data) if _marked(path) in right]
    for path in gone:
        path.unlink(missing_ok=True)
    return bool(gone)


def _marked(path):
    with suppress(Problem, OSError, ValueError, KeyError, TypeError):
        return read(path, MIB)["object"]
    return None


# When the oldest reading of the captures was, or None if not all of them were read as they are
# now. `unchecked` has the number of those that were not.
Reading = namedtuple("Reading", "checked unchecked")


def _captures(repo, data, files, *, everything=False):
    """What is wrong with the captures of an input, and when all of them were last read in full.
    With `everything` they are now. Otherwise only those are that nobody has read as they are, as
    many as one operation may."""
    notes = Notes(repo, data)
    wrong, sound, damaged, times, unchecked = [], {}, {}, [], 0
    try:
        for row in _stored(data):
            n, key, name = row["member"], str(row["member"]), f"sources/{row['member']}.pcap"
            info = files.info(name)
            if info is None:
                wrong.append(_file(name, *files.absent(name), n))
                continue
            if info.st_size != row["bytes"]:
                wrong.append(_file(name, CORRUPT, "size_changed", n))
                continue
            signature = numbers(info)
            if not everything:
                known, when = notes.captures.get(key, (None, None))
                bad, reason = notes.damaged.get(key, (None, None))
                if bad == signature:
                    wrong.append(_file(name, CORRUPT, reason, n))
                    continue
                if known == signature:
                    times.append(when)
                    continue
                if not repo.may_read(info.st_size):
                    unchecked += 1
                    continue
            try:
                same = repo.hashed(data["directory"] / name, repo.check) == row["sha256"]
            except OSError as error:
                wrong.append(_file(name, *_failure(error), n))
                continue
            if same:
                sound[n] = signature
                times.append(round(time.time(), 3))
            else:
                damaged[n] = signature, "content_changed"
                wrong.append(_file(name, CORRUPT, "content_changed", n))
    finally:
        # Also if somebody stops this, or the next operation would begin with the same ones.
        note(repo, data, sound, damaged)
    checked = None if wrong or unchecked else min(times, default=None)
    return wrong, Reading(checked, unchecked)


def _index(repo, data, files, fresh):
    """What is wrong with everything else that the record of the input names."""
    wrong = []
    owner = {run: int(n) for n, run in data["runs"].items()}
    for name, expected in data["dependencies"].items():
        repo.check()
        member = owner.get(named(name).rpartition("/")[0])
        info = files.info(name)
        if info is None:
            wrong.append(_file(name, *files.absent(name), member))
            continue
        try:
            if fresh:
                same = expected == repo.hashed(data["directory"] / name, repo.check)
            else:
                same = expected == repo.file_hash(os.path.join(files.directory, name), info)
        except OSError as error:
            wrong.append(_file(name, *_failure(error), member))
        else:
            if not same:
                wrong.append(_file(name, CORRUPT, "content_changed", member))
    return wrong


def examine(repo, key, version):
    """A version of an input, and the report on it. The version lacks what a damaged step says, and
    is None if its first record is damaged."""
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
    return data, summed(key, data, *_wrong(repo, data, files))


def _wrong(repo, data, files, everything=False):
    wrong, reading = _captures(repo, data, files, everything=everything)
    wrong += _index(repo, data, files, everything)
    known = {row["file"] for row in wrong}
    wrong += [_file(name, *why) for name, *why in files.foreign() if name not in known]
    return wrong, reading


def inspect(repo, data):
    """Read all files of an input again, whatever is known of them. Return a row for each that is
    wrong."""
    return _wrong(repo, data, _Files(data["directory"]), everything=True)[0]


def summed(key, data, wrong, reading=None):
    """The report on an input of which these files are wrong."""
    span = _span(data, wrong) if wrong else None
    return report(
        key, wrong, entry=data["entry"], span=span, **reading._asdict() if reading else {}
    )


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
