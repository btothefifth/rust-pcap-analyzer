"""The files of a whole recording, which can be in several inputs, and what is missing between them.

The index looks at one input. It ends every connection at a missing file, so its rows say what can
be missing there. It does not know that the recorder stood still, that a file of another input is
missing, or that a connection goes on in another input. A request without a reply is `unresolved`
here if the reply can be in one of these places, and so is a reply without its request."""

import math
from bisect import bisect_left
from collections import defaultdict
from itertools import accumulate
from typing import NamedTuple

from . import basis, pauses, recorded, views
from .common import canonical
from .session_rows import sessions

# What a row says if the other half of it is nowhere, and the time that it is about.
_ALONE = {
    "open": "request_time_ns",
    "unanswered": "request_time_ns",
    "no_request": "response_time_ns",
}


def options(compiled):
    """The options of a filter for the outline of a result. The outline does not know what the whole
    recording says, so both words count."""

    def both(exact, spans):
        found = compiled(exact, spans)
        if exact["outcome"] in _ALONE:
            found |= compiled(exact | dict(outcome="unresolved"), spans)
        return found

    return both


class _Part(NamedTuple):
    """One input. The place of its first file in the recording is the one after `offset`."""

    key: str
    data: dict
    offset: int

    @property
    def end(self):
        return self.offset + len(self.data["objects"])


class _Seen(NamedTuple):
    """What is needed of a session to tell whether another one can be the same connection."""

    part: _Part
    name: str
    birth: int
    member: int
    first: int | None
    last: int | None
    midstream: bool
    over: bool


def _seen(part, row):
    return _Seen(
        part,
        row["identity"],
        row["birth_member"],
        row["member"],
        *(None if (t := row[f"{k}_timestamp_ns"]) is None else int(t) for k in ("first", "last")),
        row["tcp"]["midstream"],
        recorded.over(row),
    )


def _ends(row):
    ends = sorted((row[side]["address"], row[side]["port"]) for side in ("initiator", "responder"))
    return *ends, *row["scope"]["vlans"], *row["scope"]["tunnel_path"]


def _file(row):
    return row["object"]["key"].rpartition("/")[2]


def _not_after(first, second):
    """Whether one time is not after the other. It can be so if nobody knows one of them."""
    return None in (first, second) or first <= second


class _Recording:
    """Its files have the places from 1 on."""

    def __init__(self, inputs, names, *, alone=True):
        """`inputs` are in the order of the recorder. `alone` is false if there are others and
        nobody knows which of them come before this one."""
        self.parts, self.files, figures = [], [(None, None)], []
        # The missing files by place, with their input and their number in it.
        self.gaps = {}
        # Something can be missing after the first file of each of these and before the second.
        holes = [] if alone else [(0, 1)]
        for key, data in inputs:
            part = _Part(key, data, len(self.files) - 1)
            files = [_file(row) for row in data["objects"]]
            if self.parts and names.numbered:
                before = names.place(self.files[-1][1])
                if names.place(files[0]) != before + 1:
                    holes.append((part.offset, part.offset + 1))
            self.parts.append(part)
            self.files += [(key, file) for file in files]
            figures += pauses.figures(data)
            self.gaps |= {part.offset + n: (key, n) for n in recorded.missing(data)}
        if not alone:
            holes.append((part.end, part.end + 1))
        self.pauses = [
            one._replace(after=one.after + 1, file=one.file + 1) for one in pauses.between(figures)
        ]
        self.stops = [one for one in self.pauses if one.told]
        holes += [(n - 1, n + 1) for n in self.gaps]
        holes += [(one.after, one.file) for one in self.stops]
        holes.sort()
        self.after = [after for after, _ in holes]
        self.before = list(accumulate((before for _, before in holes), max))
        self.seen = None

    def _hole(self, start, end):
        """Whether something can be missing after the first of these files and before the other."""
        n = bisect_left(self.after, end)
        return n > 0 and self.before[n - 1] > start

    def _between(self, row):
        """The sessions of the whole recording between the same two ends."""
        if self.seen is None:
            self.seen = defaultdict(list)
            for part in self.parts:
                for one in sessions(part.data).values():
                    if one["tcp"]:
                        self.seen[_ends(one)].append(_seen(part, one))
        return self.seen[_ends(row)]

    def _elsewhere(self, part, row, outcome, member, time):
        """Whether another session can be the same connection and have the other half. In one input
        that is so only if the clock was set back between the two, because then the files can be
        in the wrong order. Otherwise the index has told already what belongs together."""
        back = recorded.set_back(part.data)
        if len(self.parts) == 1 and not back:
            return False
        mine = _seen(part, row)
        for one in self._between(row):
            if one.part is part:
                apart = any(one.member < n <= member or member < n <= one.birth for n in back)
                if one.name == mine.name or not apart:
                    continue
            if outcome == "no_request":
                # The other one came first, and had not ended.
                can = mine.midstream and (
                    not one.over
                    and one.part.offset < part.offset
                    or _not_after(one.first, time)
                    and (not one.over or _not_after(time, one.last))
                )
            else:
                can = one.midstream and (
                    outcome == "open"
                    and one.part.offset > part.offset
                    or _not_after(time, one.last)
                    and (outcome == "open" or _not_after(one.first, mine.last))
                )
            if can:
                return True
        return False

    def lost(self, part, row, outcome, member, time):
        """Whether the other half of a message in this file can be where nobody looked. If so, also
        the missing file and the known stop that are next to it, as far as there are any."""
        birth, last, place = (part.offset + n for n in (row["birth_member"], row["member"], member))
        if outcome == "no_request":
            start, end, near = -1 if row["tcp"]["midstream"] else birth, place, -1
        else:
            start, end, near = place, math.inf if outcome == "open" else last, 0
        if self._hole(start, end):
            gaps = [self.gaps[n] for n in sorted(self.gaps) if n - 1 < end and n + 1 > start]
            stops = [one for one in self.stops if one.after < end and one.file > start]
            return {found[near] for found in (gaps, stops) if found}
        return set() if self._elsewhere(part, row, outcome, member, time) else None

    def across(self, part, row):
        """The known stops in this input at which the session was open, or can have been: those
        between its files, the next one after them, and the last one before them."""
        birth, last = part.offset + row["birth_member"], part.offset + row["member"]
        told = [one for one in self.stops if one.after <= part.end and one.file > part.offset]
        found = [one for one in told if one.after < last and one.file > birth]
        if recorded.followed(row):
            found += [one for one in told if one.after >= last][:1]
        if (row["tcp"] or {}).get("midstream"):
            found += [one for one in told if one.file <= birth][-1:]
        return found


class Recordings:
    """All recordings of a snapshot."""

    def __init__(self, path, inputs):
        same = defaultdict(list)
        for key, data in inputs.items():
            if data["projection"] is not None:
                same[canonical(recorded.recording(key, data))].append((key, data))
        self.of = {}
        # For each session of which something is unresolved here: the missing files and the stops
        # that are the reason.
        self.why = defaultdict(set)
        for group in same.values():
            names = [recorded.pattern(path, data) for _, data in group]
            if len(group) == 1:
                found = [_Recording(group, None)]
            elif None in names:
                found = [_Recording([one], None, alone=False) for one in group]
            else:
                place = names[0].place
                group.sort(key=lambda one: place(_file(one[1]["objects"][0])))
                found = [_Recording(group, names[0])]
            for whole in found:
                self.of |= {part.key: (whole, part) for part in whole.parts}

    def adjust(self, key, session, projection):
        """The rows of a session, or of a part of it, with what the whole recording says. The rows
        that were given stay as they are."""
        if key not in self.of:
            return projection
        alone = {
            (row["outcome"], int(row["first_frame"]), row[_ALONE[row["outcome"]]])
            for name in ("rows", "exchanges", "points")
            for row in projection.get(name, ())
            if row["outcome"] in _ALONE
        }
        if not alone:
            return projection
        whole, part = self.of[key]
        row, alone = sessions(part.data)[session], sorted(alone, key=lambda one: one[:2])
        members = basis.places(part.data, session, [packet for _, packet, _ in alone])
        lost = set()
        for (outcome, packet, time), member in zip(alone, members, strict=True):
            time = None if time is None else int(time)
            why = whole.lost(part, row, outcome, member, time)
            if why is not None:
                lost.add((outcome, packet))
                self.why[session] |= why
        if not lost:
            return projection
        return projection | {
            name: [
                dict(row, outcome="unresolved")
                if (row["outcome"], int(row["first_frame"])) in lost
                else row
                for row in projection[name]
            ]
            for name in ("rows", "exchanges", "points")
            if name in projection
        }

    def missing(self, concerned):
        """The missing files that are the reason why something in a found session is unresolved: by
        input and number, with the names of these sessions."""
        found = defaultdict(set)
        for names in concerned.values():
            for name in names:
                for one in self.why.get(name, ()):
                    if not isinstance(one, pauses.Pause):
                        found[one].add(name)
        return found

    def pauses(self, chosen, selector, concerned):
        """Where a recorder stood still, as far as it concerns a search: in the chosen time, or
        while a connection was open of which the answer says something. Without a time a search is
        about all that was recorded, and a pause that is only likely is not named."""
        window, named = views.Filters(selector).window, "sessions" in selector
        chosen, result = {key for key, _ in chosen}, []
        for whole in {id(whole): whole for whole, _ in self.of.values()}.values():
            across = set()
            for part in whole.parts:
                for name, row in concerned.get(part.key, {}).items():
                    across.update(whole.across(part, row), self.why.get(name, ()))
            for one in whole.pauses:
                (first, before), (second, after) = whole.files[one.after], whole.files[one.file]
                if window is None:
                    inside = one.told
                else:
                    # A period ends before its last moment, and both ends of a pause have a packet.
                    start, end = window
                    inside = one.start is None or one.start + 1 < end and one.end > start
                inside = inside and not named and not chosen.isdisjoint((first, second))
                if inside or one in across:
                    files = dict(after_file=before, before_file=after)
                    result.append(dict(input=second, **files, **pauses.view(one)))
        return result
