"""The folder a recorder writes its files to: their names, their order and which are complete.

A recorder cannot be asked. A description next to its files says how it names them and how
it shows that one is finished. Nothing here guesses that from times, sizes or silence."""

import errno
import math
import os
import re
import stat
from pathlib import PurePosixPath
from typing import NamedTuple

from . import rotation, service_ports
from .common import (
    HEX,
    MAX_DATASETS,
    MAX_MEMBERS,
    Problem,
    digest,
    incoming,
    kept_notes,
    need,
    read,
)

SCHEMA = "pcap-evidence.recorder.v1"
# What the workspace notes about a recorder.
NOTES = "pcap-evidence.recorder-state.v1"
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
    missing_after=None,
    files_per_input=MAX_MEMBERS,
    keep_files=None,
    decode=(),
)
_NUMBER = "{n}"


def _is(*types):
    def fits(value):
        finite = type(value) is not float or math.isfinite(value)
        return type(value) in types and finite

    return fits


def _count_from(least):
    return lambda value: type(value) is int and value >= least


def _any(value):
    return True


def _maybe(kind):
    return lambda value: value is None or kind(value)


def _rows(kind):
    return lambda value: isinstance(value, list) and all(map(kind, value))


def _each(kind):
    return lambda value: isinstance(value, dict) and all(map(kind, value.values()))


def _having(**kinds):
    return lambda value: (
        isinstance(value, dict)
        and all(name in value and kind(value[name]) for name, kind in kinds.items())
    )


def _after(value):
    """The connection that was looked at last, and the first packet of its part."""
    return (
        _rows(_maybe(_TEXT))(value)
        and len(value) == 2
        and value[0] is not None
        and (value[1] is None or value[1].isdecimal())
    )


_TEXT, _WHEN, _COUNT, _FLAG = _is(str), _is(int, float), _count_from(0), _is(bool)
_PROBLEM = _maybe(_having(error=_TEXT))
_TROUBLES = _having(
    count=_COUNT,
    files=_rows(_having(file=_TEXT, same=_TEXT, first=_WHEN, last=_WHEN, times=_COUNT)),
)
_ROUND = dict(
    id=_TEXT,
    snapshot=_TEXT,
    through=_maybe(_is(int, str)),
    results=_each(_any),
    inputs=_each(_having(files=_COUNT, gaps=_rows(_COUNT), receipts=_TEXT)),
    failed=_each(_TEXT),
)
# What an earlier version noted, which wrote no digest of it. A step relies on all of that. For the
# last two see `silence` and `expiry`.
_NOTED = dict(
    schema=_TEXT,
    waiting=_each(_WHEN),
    refused=_each(
        _having(file=_TEXT, error=_TEXT, signature=_any, programs=_TEXT, since=_WHEN),
    ),
    changed=_each(_any),
    crashes=_each(_COUNT),
    history=_having(
        since=_WHEN, kinds=_having(refused=_TROUBLES, changed=_TROUBLES, crashed=_TROUBLES)
    ),
    round=_maybe(
        _having(
            **_ROUND,
            files=_COUNT,
            jobs=_rows(_having(input=_TEXT, since=_COUNT, after=_maybe(_after))),
        )
    ),
    decoded=_maybe(_having(**_ROUND)),
    lags=_rows(_WHEN),
    batch=_count_from(1),
    error=_PROBLEM,
    decode_storage_full=_FLAG,
    decode_error=_PROBLEM,
    seen=_any,
    expired=_any,
)


def notes(path):
    """The notes about a recorder, or None if there are none that can be used."""
    return kept_notes(path, NOTES, _earlier)


def _earlier(found):
    return found.keys() <= _NOTED.keys() and all(_NOTED[k](v) for k, v in found.items())


def _text(value, field, limit):
    need(isinstance(value, str) and 1 <= len(value.encode()) <= limit, field)
    need(value.isprintable(), field)
    return value


def _count(value, field, low, high):
    need(type(value) is int and low <= value <= high, field)
    return value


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

    def place(self, name):
        """Where a file belongs: its number, or its name where names have the order."""
        found = None if name.endswith(CHECKSUM) else self.rule.fullmatch(name)
        if found is None:
            return None
        return int(found[1]) if self.numbered else name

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
    need(isinstance(found, dict) and found.get("schema") == SCHEMA, "schema")
    need(_FIELDS <= found.keys() <= _FIELDS | _OPTIONS.keys(), "recorder")
    found = _OPTIONS | found
    names = Names(found["files"])
    need(found["sealed"] in SEALED, "sealed")
    folder = found["folder"]
    if folder is None:
        folder = PurePosixPath(path).parent.as_posix()
    else:
        incoming(root, _text(folder, "folder", 1024))
        folder = PurePosixPath(folder).as_posix()
    if found["first"] is not None:
        need(names.numbered, "first")
        _count(found["first"], "first", 0, 10**15 - 1)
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
                if place is None:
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
    if recorder.sealed == "next_file" and found:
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
