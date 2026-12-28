"""The folder a recorder writes its files to: their names, their order and which are complete.

A recorder cannot be asked. A description next to its files says how it names them and how
it shows that one is finished. Nothing here guesses that from times, sizes or silence."""

import errno
import os
import re
import stat
from datetime import datetime
from pathlib import PurePosixPath
from typing import NamedTuple

from . import rotation, service_ports
from .common import HEX, MAX_DATASETS, MAX_MEMBERS, Problem, digest, incoming, need, read

SCHEMA = "pcap-evidence.recorder.v1"
CHECKSUM = ".sha256"
SEALED = ("renamed", "next_file", CHECKSUM[1:])
MAX_FILES = 100_000
# A jump by more than this is a new way of counting and not that many lost files.
MAX_MISSING = MAX_MEMBERS
# So many of the last files say how often one comes.
RECENT = 11
_FIELDS = {"schema", "capture_point", "recording", "files", "sealed"}
_OPTIONS = dict(
    folder=None,
    first=None,
    since=None,
    until=None,
    missing_after=None,
    files_per_input=MAX_MEMBERS,
    keep_files=None,
    decode=(),
)
_NUMBER = "{n}"
# A time in a name, from the year to the second.
_TIME = re.compile(r"(?<![0-9])([0-9]{4})" + r"[-_.: T]?([0-9]{2})" * 5 + "(?![0-9])")


def _text(value, field, limit):
    need(isinstance(value, str) and 1 <= len(value.encode()) <= limit, field)
    need(value.isprintable(), field)
    return value


def _count(value, field, low, high):
    need(type(value) is int and low <= value <= high, field)
    return value


def when(digits):
    """The same 14 digits if they are a time, or None."""
    try:
        # It would read a month or a day of one digit too.
        datetime.strptime(digits, "%Y%m%d%H%M%S")
    except (TypeError, ValueError):
        return None
    return digits if len(digits) == 14 else None


class Names:
    """`{n}` stands for the number of a file and `*` for anything."""

    def __init__(self, pattern):
        _text(pattern, "files", 255)
        parts = re.split(r"(\{n\}|\*)", pattern)
        self.numbered = _NUMBER in parts
        need("/" not in pattern and "\\" not in pattern, "files")
        need(parts.count(_NUMBER) <= 1 and pattern.count("*") <= 4, "files")
        need(self.numbered or "*" in parts, "files")
        need(not pattern.endswith(CHECKSUM), "files")
        # Two of these side by side would read one name in more than one way.
        need("**" not in pattern and "{n}*" not in pattern and "*{n}" not in pattern, "files")
        self.pattern = pattern
        rules = {_NUMBER: r"([0-9]{1,15})", "*": ".*?"}
        self.rule = re.compile("".join(rules.get(p) or re.escape(p) for p in parts), re.DOTALL)
        rules = {_NUMBER: "[0-9]{1,15}", "*": "(.*?)"}
        self.free = re.compile("".join(rules.get(p) or re.escape(p) for p in parts), re.DOTALL)

    def place(self, name):
        """Where a file belongs: its number, or its name where names have the order."""
        found = None if name.endswith(CHECKSUM) else self.rule.fullmatch(name)
        if found is None:
            return None
        return int(found[1]) if self.numbered else name

    def time(self, name):
        """The time that a name says where the pattern has `*`, from the year to the second in 14
        digits, by the clock of the recorder. None if there is none."""
        found = self.free.fullmatch(name)
        for text in found.groups() if found else ():
            for digits in _TIME.findall(text):
                if (time := when("".join(digits))) is not None:
                    return time
        return None

    def name(self, place, like):
        """What a file that never came would be called, as far as the pattern says."""
        if not self.numbered:
            return place
        width = len(self.rule.fullmatch(like)[1])
        return self.pattern.replace(_NUMBER, f"{place:0{width}}")


class Recorder(NamedTuple):
    point: str
    recording: str
    names: Names
    # Relative to the capture root, as the identity of its files says it.
    folder: str
    sealed: str
    first: int | None
    # The files of this recording by the time in their names, from the first one to before the
    # second one. None for no limit.
    since: str | None
    until: str | None
    missing_after: int | None
    files_per_input: int
    # How many of the newest files the workspace keeps at least. None for all.
    keep_files: int | None
    # To decode in advance, and what it says of them: the ports of each protocol, or nothing.
    ports: tuple
    protocols: dict

    @property
    def key(self):
        return digest([SCHEMA, self.point, self.recording])

    def epoch(self, place):
        """One recording can take several inputs. Each has a name made from its first file, and
        from the pattern, which says what the place of a file is."""
        return digest([SCHEMA, "input", self.recording, self.names.pattern, place])

    @property
    def version(self):
        """The next recording may use the same names for other files. An import by hand says `v1`
        or what it likes."""
        return f"recorder {self.recording}"

    def object(self, name):
        return dict(store="local", key=f"{self.folder}/{name}", version=self.version)

    def covers(self, name):
        """Whether a file in the folder can be of this run of the recorder. One without a time
        stays with the first run, where it was before somebody described the next one."""
        if self.since is None and self.until is None:
            return True
        time = self.names.time(name)
        if time is None:
            return self.since is None
        return (self.since or "") <= time < (self.until or "A")

    def place(self, obj):
        """The place of an imported file, if it is one of this recorder."""
        folder, _, name = obj["key"].rpartition("/")
        if folder != self.folder or obj["version"] != self.version:
            return None
        return self.names.place(name)


def load(root, path):
    """Read a description. A wrong one refuses with the name of its field."""
    need(isinstance(path, str), "path")
    file = incoming(root, path)
    if not file.is_file():
        raise Problem("recorder_missing", "recorder", "supply_description")
    try:
        found = read(file, 65536)
    except Problem:
        raise
    except ValueError:
        found = None
    recorder = check(found, path)
    if found.get("folder") is not None:
        incoming(root, found["folder"])
    return recorder


def check(found, path):
    """What a description says. `path` is where it is, or will be."""
    need(isinstance(found, dict) and found.get("schema") == SCHEMA, "schema")
    need(_FIELDS <= found.keys() <= _FIELDS | _OPTIONS.keys(), "recorder")
    found = _OPTIONS | found
    names = Names(found["files"])
    need(found["sealed"] in SEALED, "sealed")
    folder = found["folder"]
    if folder is None:
        folder = PurePosixPath(path).parent.as_posix()
    else:
        folder = PurePosixPath(_text(folder, "folder", 1024)).as_posix()
    if found["first"] is not None:
        need(names.numbered, "first")
        _count(found["first"], "first", 0, 10**15 - 1)
    for field in ("since", "until"):
        if found[field] is not None:
            need("*" in names.pattern and when(found[field]) is not None, field)
    need(None in (found["since"], found["until"]) or found["since"] < found["until"], "until")
    if found["missing_after"] is not None:
        _count(found["missing_after"], "missing_after", 1, MAX_FILES)
    each = _count(found["files_per_input"], "files_per_input", 1, MAX_MEMBERS)
    if found["keep_files"] is not None:
        # The oldest input goes only when others have so many files. A workspace has room for so
        # many inputs, and importing stops there. Half of them are for files that never came,
        # inputs that began early, and other captures.
        _count(found["keep_files"], "keep_files", 1, 10**9)
        if found["keep_files"] > (most := MAX_DATASETS // 2 * each):
            raise Problem("invalid_request", "keep_files", "raise_files_per_input", limit=most)
    decode, protocols = found["decode"], {}
    if isinstance(decode, dict):
        try:
            service_ports.checked(decode)
        except Problem:
            need(False, "decode")
        protocols = {name: sorted(set(ports)) for name, ports in decode.items()}
        decode = [port for ports in protocols.values() for port in ports]
    need(isinstance(decode, list | tuple) and len(decode) <= 16, "decode")
    return Recorder(
        point=_text(found["capture_point"], "capture_point", 4096),
        recording=_text(found["recording"], "recording", 200),
        names=names,
        folder=folder,
        sealed=found["sealed"],
        first=found["first"],
        since=found["since"],
        until=found["until"],
        missing_after=found["missing_after"],
        files_per_input=each,
        keep_files=found["keep_files"],
        ports=tuple(sorted({_count(port, "decode", 1, 65535) for port in decode})),
        protocols=protocols,
    )


class Files(NamedTuple):
    """What the folder holds, by place. `twice` has the places that two files claim, and
    `unusable` the files whose names no document can hold. `changed` says when each file of the
    recorder came or changed, as the system of the folder noted it. `recent` has the names of the
    last ones and when each was written, as the file says it."""

    folder: object
    sealed: dict
    writing: str | None
    twice: dict
    unusable: list
    changed: list
    recent: dict


def last(written, place):
    """Those that come last in the order of the recorder, in that order."""
    return dict(sorted(written.items(), key=lambda one: place(one[0]))[-RECENT:])


def changes(info):
    """The times at which a file came or changed. Nobody can set them, unlike that in the file."""
    # On Windows the first one only says when it came.
    return [info.st_ctime] if os.name == "posix" else [info.st_ctime, info.st_mtime]


def unreadable(what, error=None):
    """The system does not let this program read something, for now or for good."""
    code = getattr(error, "errno", None)
    details = {} if code is None else dict(errno=errno.errorcode.get(code, code))
    return Problem("file_unreadable", what, "allow_reading", **details)


def scan(root, recorder):
    folder = incoming(root, None if recorder.folder == "." else recorder.folder)
    found, sums, twice, unusable, changed, written = {}, set(), {}, [], [], {}
    try:
        with folder.scandir() as entries:
            for count, entry in enumerate(entries):
                if count >= MAX_FILES:
                    raise Problem("recorder_files", "folder", "move_old_files", limit=MAX_FILES)
                # A link could lead out of the folder that the operator allowed.
                if not entry.is_file(follow_symlinks=False):
                    continue
                if entry.name.endswith(CHECKSUM):
                    sums.add(entry.name.removesuffix(CHECKSUM))
                place = recorder.names.place(entry.name)
                if place is None or not recorder.covers(entry.name):
                    continue
                try:
                    entry.name.encode()
                except UnicodeEncodeError:
                    unusable.append(os.fsencode(entry.name).decode(errors="backslashreplace"))
                    continue
                if place in found:
                    twice.setdefault(place, [found[place]]).append(entry.name)
                found[place] = entry.name
                try:
                    info = entry.stat(follow_symlinks=False)
                except OSError:
                    continue  # It has just left the folder.
                changed += changes(info)
                written[entry.name] = info.st_mtime
    except FileNotFoundError:
        raise Problem("recorder_missing", "folder", "supply_folder") from None
    except OSError as error:
        raise unreadable("folder", error) from error
    writing = None
    # With an end the recorder has begun another run, so all files of this one are finished.
    if recorder.sealed == "next_file" and found and recorder.until is None:
        writing = found.pop(max(found))
    elif recorder.sealed == "sha256":
        open_ = [place for place, name in found.items() if name not in sums]
        writing = found[max(open_)] if open_ else None
        for place in open_:
            del found[place]
    for place in twice:
        found.pop(place, None)
    twice = {place: sorted(names) for place, names in twice.items()}
    recent = last(written, recorder.names.place)
    return Files(folder, found, writing, twice, sorted(unusable), changed, recent)


def signature(folder, name, sealed):
    """What changes when the recorder writes the file again, or its checksum. None once the
    file is gone."""
    try:
        info = (folder / name).lstat()
        if not stat.S_ISREG(info.st_mode):
            return None
        found = rotation.numbers(info)
        if sealed == "sha256":
            # `checksum` refuses a link here. Its own numbers say when somebody puts it right.
            found += rotation.numbers((folder / (name + CHECKSUM)).lstat())
        return found
    except FileNotFoundError:
        return None


def checksum(folder, name):
    """The digest that the recorder gives for a file, in the format of `sha256sum`."""
    try:
        with (folder / (name + CHECKSUM)).open() as stream:
            word = stream.read(4096).split(maxsplit=1)
    except Problem:
        word = []  # A link, or no file at all.
    except OSError as error:
        raise unreadable("checksum", error) from error
    text = word[0].decode("ascii", "replace").lower() if word else ""
    if not HEX.fullmatch(text):
        raise Problem("invalid_checksum", "member", "replace_member", field="checksum")
    return text


def interfaces(survey):
    """The interfaces of a file in order, each with a name that finds it in the next file: what
    the recorder calls it, its link type, and which of those it is in its section."""
    seen = {}
    rows = []
    for row in survey["interfaces"]:
        kind = (row["name"], row["link_type"])
        nth = seen.setdefault((row["section"], *kind), 0)
        seen[(row["section"], *kind)] += 1
        rows.append((row["section"], row["interface"], (*kind, nth)))
    return rows


def header(point, epoch, survey):
    """Declare every interface of a file as one that goes on through the input."""
    kinds = list(dict.fromkeys(kind for _, _, kind in interfaces(survey)))
    return dict(
        capture_point=point,
        epoch=epoch,
        interfaces=[
            dict(id=n, link_type=link_type, name=name)
            for n, (name, link_type, _) in enumerate(kinds)
        ],
    )


def mappings(header, survey):
    """Say which declared interface each interface of a file is. None if one is not declared."""
    known, seen = {}, {}
    for row in header["interfaces"]:
        kind = (row["name"], row["link_type"])
        known[(*kind, seen.get(kind, 0))] = row["id"]
        seen[kind] = seen.get(kind, 0) + 1
    rows = [
        dict(section=section, interface=interface, logical=known.get(kind))
        for section, interface, kind in interfaces(survey)
    ]
    return None if any(row["logical"] is None for row in rows) else rows
