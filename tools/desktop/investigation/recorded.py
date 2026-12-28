"""From when to when was recorded: which missing files concern a search, and until when somebody
could have seen a reply."""

from . import recorder, views
from .common import Problem, canonical, digest
from .session_rows import sessions

CLOSURE = "pcap-evidence.session-closure.v1"
# So many connections are named for one missing file. The others are counted.
NAMED = 16
# The ledger still followed a connection with one of these ends when the recording ended.
_FOLLOWED = ("member_end", "capture_end")


def missing(data):
    """The numbers that the missing files have inside of an input."""
    if data["projection"] is None:
        return []
    return [int(r["member"]) for r in data["projection"]["members"] if r["status"] == "gap"]


def _over(row):
    return bool(row and row["tcp"] and all(row["tcp"]["fin_observed"].values()))


def cut(data, member):
    """The connections that were not closed when this missing file came. What they went on with is
    not known."""
    rows = views._read_rows(data, member, "sessions", CLOSURE)
    known = sessions(data)
    found = {row["identity"] for row in rows}
    return {name for name in found if not _over(known.get(name))}


def _pattern(path, data):
    """How the recorder numbers its files. It is only for people, so it may be unknown."""
    declared = data.get("declared")
    if declared is None:
        return None
    title, _, recording = declared["members"][0]["object"]["version"].partition(" ")
    point = data["entry"]["capture_point"]
    if title != "recorder" or not isinstance(point, str):
        return None
    try:
        key = digest([recorder.SCHEMA, point, recording])
        _, pattern = recorder.notes(path / "recorders" / f"{key}.json")["seen"]["of"]
        names = recorder.Names(pattern)
        first = names.place(declared["members"][0]["object"]["key"].rpartition("/")[2])
        made = digest([recorder.SCHEMA, "input", recording, pattern, first])
    except (OSError, Problem, ValueError, KeyError, TypeError):
        return None
    # What was said of a line is in the name of an input too, but not in the notes.
    lines = "lines" in declared["header"] and first is not None
    return names if lines or made == data["entry"]["epoch"] else None


class _Times:
    """The times of the packets in the files of an input, as its connections tell them."""

    def __init__(self):
        self.first, self.last = {}, {}
        # The files with packets whose time nobody knows.
        self.unknown = set()

    def add(self, row):
        # A file on its own has no number.
        born, seen = row.get("birth_member", 1), row.get("member", 1)
        first, last = row["first_timestamp_ns"], row["last_timestamp_ns"]
        if None in (first, last) or int(row["packets_without_timestamp"]):
            self.unknown.update((born, seen))
        if first is not None:
            self.first[born] = min(self.first.get(born, int(first)), int(first))
        if last is not None:
            self.last[seen] = max(self.last.get(seen, int(last)), int(last))

    def until(self, member=None):
        """The last packet before this file, or of all. A missing file ends every connection."""
        times = [t for n, t in self.last.items() if member is None or n < member]
        known = all(member is not None and n >= member for n in self.unknown)
        return max(times) if times and known else None

    def around(self, member):
        """The last packet before a missing file and the first one after it. None if there is
        none, or if nobody knows."""
        after = [t for n, t in self.first.items() if n > member]
        before, known = self.until(member), all(n < member for n in self.unknown)
        after = min(after) if after and known else None
        if None not in (before, after) and before > after:
            return None, None  # The clock was set.
        return before, after


class Recorded:
    """Sees each session of the selected captures, like `LeftOut`."""

    def __init__(self, path, selector):
        self.path = path
        self.named = "sessions" in selector
        self.window = views.Filters(selector).window
        self.times, self.inputs = {}, {}

    def session(self, key, session, row):
        self.times.setdefault(key, _Times()).add(row)

    def _over(self, key):
        return self.times.get(key) or _Times()

    def missing(self, inputs, found):
        """The missing files that lie in the chosen time or next to it, and those that a found
        connection goes into or comes out of. If that cannot be told, a file is one of them.
        `found` has the sessions of the search with their rows, by input."""
        result = []
        for key, data in inputs:
            gaps = missing(data)
            if not gaps:
                continue
            here = found.get(key, {})
            begun = {}
            for name, row in here.items():
                # Nobody saw it begin, so it began in the last missing file or before that.
                if row["coverage"] != "observed" or (row["tcp"] or {}).get("midstream"):
                    before = [n for n in gaps if n < row.get("birth_member", 1)]
                    if before:
                        begun.setdefault(before[-1], set()).add(name)
            names = _pattern(self.path, data)
            for member in gaps:
                before, after = self._over(key).around(member)
                across = here.keys() & cut(data, member) | begun.get(member, set())
                # Somebody who names connections asks for no other one that can be in the file.
                inside = not self.named and self._chosen(before, after)
                if not across and not inside:
                    continue
                file = data["objects"][member - 1]["object"]["key"].rpartition("/")[2]
                place = names and names.place(file)
                result.append(
                    dict(
                        input=key,
                        member=member,
                        file=file,
                        number=None if place is None else names.number(place),
                        after_ns=None if before is None else str(before),
                        before_ns=None if after is None else str(after),
                        in_time=inside,
                        sessions=sorted(across)[:NAMED],
                        session_count=len(across),
                    )
                )
        return result

    def _chosen(self, before, after):
        if self.window is None:
            return True
        start, end = self.window
        return (before is None or before <= end) and (after is None or after >= start)

    def waited(self, inputs, rows):
        """For each row without a reply until when somebody looked for one, why not longer, and
        how long nothing came. If a missing file can hold the reply, the row does not say that
        there is none."""
        by_origin = {
            canonical([data["entry"][k] for k in ("capture_point", "epoch")]): (key, data)
            for key, data in inputs
        }
        result = []
        for row in rows:
            if row["outcome"] not in ("open", "unanswered"):
                continue
            key, data = by_origin[canonical([row["capture_point"], row["epoch"]])]
            session = sessions(data)[row["session"]]
            until, why = session["last_timestamp_ns"], "connection_end"
            if row["outcome"] == "open":
                if session["end"]["reason"] in _FOLLOWED:
                    until, why = self._over(key).until(), "recording_end"
                else:
                    why = "not_followed"
            asked = row["request_time_ns"]
            waited = None if None in (until, asked) else int(until) - int(asked)
            result.append(
                dict(
                    row=row["id"],
                    outcome=row["outcome"],
                    until_ns=None if until is None else str(until),
                    until=why,
                    waited_ns=None if waited is None or waited < 0 else str(waited),
                )
            )
        return result
