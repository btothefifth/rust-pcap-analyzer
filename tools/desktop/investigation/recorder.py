"""The folder a recorder writes its files to: their names, their order and which are complete.

A recorder cannot be asked. A description next to its files says how it names them and how
it shows that one is finished. Nothing here guesses that from times, sizes or silence."""

import errno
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
# One that says which two interfaces, or files, are the two directions of one line.
LINE_SCHEMA = "pcap-evidence.recorder.v2"
# What the workspace notes about a recorder.
NOTES = "pcap-evidence.recorder-state.v1"
_NOTED = frozenset(
    (
        *("schema", "waiting", "refused", "changed", "crashes", "history", "round", "decoded"),
        *("lags", "batch", "error", "decode_storage_full", "decode_error", "seen", "expired"),
    )
)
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
_LINE = {"sides", "vlans", "tolerance_seconds"}
MAX_TOLERANCE = 3600
MAX_VLAN_PAIRS = 256
SLL2 = 276


def notes(path):
    """The notes about a recorder, or None if there are none that can be used."""
    return kept_notes(path, NOTES, _NOTED)


def _text(value, field, limit):
    need(isinstance(value, str) and 1 <= len(value.encode()) <= limit, field)
    need(value.isprintable(), field)
    return value


def _count(value, field, low, high):
    need(type(value) is int and low <= value <= high, field)
    return value


class Names:
    """`{n}` stands for the number of a file and `*` for anything. `{east|west}` stands for either
    word, where two recordings are the two sides of a line. Their files take turns."""

    def __init__(self, pattern):
        _text(pattern, "files", 255)
        parts = re.split(r"(\{n\}|\*|\{[^{}|]+\|[^{}|]+\})", pattern)
        self.numbered = _NUMBER in parts
        words = [part for part in parts if "|" in part]
        self.sides = tuple(words[0][1:-1].split("|")) if words else ()
        if words:
            need(len(words) == 1 and self.numbered and "*" not in parts, "files")
            need(self.sides[0] != self.sides[1], "files")
            # A side next to the number could take a digit of it.
            need("}{" not in pattern, "files")
        need("/" not in pattern and "\\" not in pattern, "files")
        need(parts.count(_NUMBER) <= 1 and pattern.count("*") <= 4, "files")
        need(self.numbered or "*" in parts, "files")
        need(not pattern.endswith(CHECKSUM), "files")
        # Two of these side by side would read one name in more than one way.
        need("**" not in pattern and "{n}*" not in pattern and "*{n}" not in pattern, "files")
        self.pattern = pattern
        rules = {_NUMBER: r"(?P<n>[0-9]{1,15})", "*": ".*?"}
        rules |= {word: "(?P<side>" + "|".join(map(re.escape, self.sides)) + ")" for word in words}
        self.rule = re.compile("".join(rules.get(p) or re.escape(p) for p in parts), re.DOTALL)

    def place(self, name):
        """Where a file belongs: its number, or its name where names have the order."""
        found = None if name.endswith(CHECKSUM) else self.rule.fullmatch(name)
        if found is None:
            return None
        if not self.numbered:
            return name
        if self.sides:
            return 2 * int(found["n"]) + self.sides.index(found["side"])
        return int(found["n"])

    def side(self, place):
        """Which side of the line a file is, where its name says it."""
        return place % 2 if self.sides else None

    def told(self, place):
        """A place as people know it."""
        return f"{place // 2} {self.sides[place % 2]}" if self.sides else place

    def number(self, place):
        """What the recorder counted, if there is a number in the name."""
        return (place // 2 if self.sides else place) if self.numbered else None

    def name(self, place, like):
        """What a file that never came would be called, as far as the pattern says."""
        if not self.numbered:
            return place
        width = len(self.rule.fullmatch(like)["n"])
        name = self.pattern
        if self.sides:
            place, side = divmod(place, 2)
            name = name.replace("{" + "|".join(self.sides) + "}", self.sides[side])
        return name.replace(_NUMBER, f"{place:0{width}}")


class Line(NamedTuple):
    """What the operator says of the two directions of one line."""

    # The words in the names of the files, or what the recorder calls its interfaces, or the
    # numbers that they have in a file.
    sides: tuple
    # Pairs of VLAN stacks that are the same network, one of each side.
    vlans: list
    tolerance_ns: int


def _line(found, names):
    need(isinstance(found, dict) and found.keys() == _LINE, "line")
    sides, vlans = found["sides"], found["vlans"]
    need(isinstance(sides, list) and len(sides) == 2 and sides[0] != sides[1], "line_sides")
    for side in sides:
        if type(side) is int:
            need(0 <= side < 4096, "line_sides")
        else:
            _text(side, "line_sides", 4096)
    need(not names.sides or names.sides == tuple(sides), "line_sides")
    need(isinstance(vlans, list) and len(vlans) <= MAX_VLAN_PAIRS, "line_vlans")
    seen = set(), set()
    for pair in vlans:
        need(isinstance(pair, list) and len(pair) == 2 and pair[0] != pair[1], "line_vlans")
        for known, stack in zip(seen, pair, strict=True):
            need(isinstance(stack, list) and len(stack) <= 8, "line_vlans")
            need(all(type(tag) is int and 0 <= tag <= 4095 for tag in stack), "line_vlans")
            # One stack cannot be two networks.
            need(tuple(stack) not in known, "line_vlans")
            known.add(tuple(stack))
    seconds = _count(found["tolerance_seconds"], "line_tolerance_seconds", 1, MAX_TOLERANCE)
    return Line(tuple(sides), vlans, seconds * 10**9)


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
    line: Line | None

    @property
    def key(self):
        return digest([SCHEMA, self.point, self.recording])

    def epoch(self, place):
        """One recording can take several inputs. Each has a name made from its first file, and
        from the pattern, which says what the place of a file is."""
        said = [SCHEMA, "input", self.recording, self.names.pattern, place]
        return digest(said if self.line is None else [*said, self.line])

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
    need(isinstance(found, dict) and found.get("schema") in (SCHEMA, LINE_SCHEMA), "schema")
    fields = _FIELDS | ({"line"} if found["schema"] == LINE_SCHEMA else set())
    need(fields <= found.keys() <= fields | _OPTIONS.keys(), "recorder")
    found = _OPTIONS | found
    names = Names(found["files"])
    line = _line(found["line"], names) if "line" in found else None
    need(line or not names.sides, "files")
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
    # The two halves of the same time have to be in one input.
    need(not names.sides or each % 2 == 0, "files_per_input")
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
        first=found["first"] if not names.sides or found["first"] is None else 2 * found["first"],
        missing_after=found["missing_after"],
        files_per_input=each,
        keep_files=found["keep_files"],
        ports=tuple(sorted({_count(port, "decode", 1, 65535) for port in decode})),
        protocols=protocols,
        line=line,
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
        # Two recordings write one each.
        newest = {recorder.names.side(place): place for place in sorted(found)}
        writing = ", ".join(found.pop(place) for place in newest.values())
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


def _declared(sides, kinds, line):
    """The line of these interfaces. Its number is the next one."""
    vlans, tolerance = line.vlans, str(line.tolerance_ns)
    return dict(id=len(kinds), sides=sides, vlans=vlans, tolerance_ns=tolerance)


def header(point, epoch, surveys, line=None):
    """Declare every interface of a file as one that goes on through the input. If two recordings
    are the two sides of a line, there is a file of each."""
    kinds = [list(dict.fromkeys(kind for _, _, kind in interfaces(one))) for one in surveys]
    lines = None
    if len(kinds) == 2:
        for side, found in zip(line.sides, kinds, strict=True):
            if len(found) != 1:
                raise Problem("line_side_unclear", "recorder", "correct_line", side=side)
        kinds = kinds[0] + kinds[1]
        lines = [_declared([0, 1], kinds, line)]
    else:
        [kinds] = kinds
        if line:
            lines = [_declared([_side(kinds, side) for side in line.sides], kinds, line)]
    if lines:
        links = {kinds[side][1] for side in lines[0]["sides"]}
        # Such an interface has the packets of several devices.
        if len(links) > 1 or SLL2 in links:
            raise Problem("line_link_types", "recorder", "correct_line")
    return dict(
        capture_point=point,
        epoch=epoch,
        interfaces=[
            dict(id=n, link_type=link_type, name=name)
            for n, (name, link_type, _) in enumerate(kinds)
        ],
    ) | ({"lines": lines} if lines else {})


def _side(kinds, side):
    """The interface that the operator means. Nobody guesses which one it is."""
    found = [
        n for n, (name, _, _) in enumerate(kinds) if side == (n if type(side) is int else name)
    ]
    if len(found) != 1:
        raise Problem("line_side_unclear", "recorder", "correct_line", side=side)
    return found[0]


def mappings(header, survey, side=None):
    """Say which declared interface each interface of a file is. None if one is not declared.
    `side` is that of a recording with one side of a line only."""
    if side is not None:
        row = header["interfaces"][side]
        rows = [
            dict(section=section, interface=interface, logical=side)
            for section, interface, kind in interfaces(survey)
            if kind == (row["name"], row["link_type"], 0)
        ]
        return rows if len(rows) == len(survey["interfaces"]) else None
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
