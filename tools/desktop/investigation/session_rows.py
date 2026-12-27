"""The sessions of an input, as the last of its files that names each one says it.

The files of a version never change, and a rotation only gets more of them. So the server keeps
what it read, and reads only the files that came since. Otherwise each new file of a recorder
would take longer than the one before."""

import marshal
import threading
from collections import OrderedDict, deque

from . import service_ports, views
from .common import MAX_SESSIONS, Problem

# Decoding can be this many files behind the newest without reading all of them again.
_BACK = 16
# How many rows are kept, of all inputs together. One takes 3 to 5 KB.
_ROOM = MAX_SESSIONS
_kept = OrderedDict()
_lock = threading.Lock()


def _files(data):
    """The files with sessions. A missing file only ends some, and those have their counters."""
    chain = data["entry"]["header_sha256"] is not None
    found = []
    for member in sorted(map(int, data["runs"])):
        if chain and data["projection"]["members"][member - 1]["status"] == "gap":
            continue
        run = data["runs"][str(member)]
        found.append((member, run, data["dependencies"].get(f"{run}/sessions.ndjson")))
    return found


def read(data, member):
    """The records of the sessions in one file."""
    chain = data["entry"]["header_sha256"] is not None
    schema = "pcap-evidence.session-segment.v1" if chain else "pcap-evidence.session-record.v1"
    return views._read_rows(data, member, "sessions", schema)


class _Sessions:
    def __init__(self):
        self.files = []
        self.rows = {}
        # What each of the last files replaced: a row, or None for a session that is new in it.
        self.replaced = deque()
        # How many rows all of this holds.
        self.size = 0
        self.same = {}

    def agrees(self, files):
        shared = min(len(files), len(self.files))
        return files[:shared] == self.files[:shared]

    def advance(self, data, files):
        for file in files[len(self.files) :]:
            replaced = {}
            for row in read(data, file[0]):
                name = row["identity"]
                replaced.setdefault(name, self.rows.get(name))
                self.rows[name] = row
                if len(self.rows) > views.MAX_ROWS:
                    raise Problem("view_limit", "sessions", "reduce_input")
            self.files.append(file)
            for name in replaced:
                self._share(self.rows[name])
            self.replaced.append(replaced)
            # Each session that is new adds a row, and each that is not keeps the one before.
            self.size += len(replaced)
            while len(self.replaced) > _BACK or self.replaced and self.size > _ROOM:
                self.size -= sum(row is not None for row in self.replaced.popleft().values())

    def _share(self, row):
        """Most values are the same in many rows, such as the scope. Keep each once."""
        if len(self.same) > 4096:
            self.same.clear()
        for name, value in row.items():
            if not isinstance(value, int):
                row[name] = self.same.setdefault(marshal.dumps(value, 0), value)

    def back(self, count):
        """The sessions as they were this many files before. None if that is too long ago."""
        if count > len(self.replaced):
            return None
        rows = self.rows.copy()
        for n in range(1, count + 1):
            for name, row in self.replaced[-n].items():
                if row is None:
                    del rows[name]
                else:
                    rows[name] = row
        return rows


def sessions(data):
    """All sessions of an input. Nobody may change the rows, because others get them too."""
    files, key = _files(data), str(data["directory"])
    with _lock:
        kept = _kept.pop(key, None)
        if kept is None or not kept.agrees(files):
            kept = _Sessions()
        kept.advance(data, files)
        _kept[key] = kept
        rows = kept.back(len(kept.files) - len(files))
        while sum(one.size for one in _kept.values()) > _ROOM:
            _kept.popitem(last=False)
    if rows is None:
        old = _Sessions()
        old.advance(data, files)
        rows = old.rows
    ports = service_ports.member(data.get("ports"))
    return {name: row | ports for name, row in rows.items()} if ports else rows


def session(data, name):
    """One session, or None. It is most often in one of the newest files."""
    for member, *_ in reversed(_files(data)):
        found = None
        for row in read(data, member):
            if row["identity"] == name:
                found = row
        if found:
            return found | service_ports.member(data.get("ports"))
    return None
