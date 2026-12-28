"""A small model of who sees which rows, for the rules of docs/adr/0009-storage-that-grows.md.

There is no product code here and no disk. `truth` and `divide` say what is true: they look at all
files from the first one. `Catalog` and `Store` keep things as the ADR says. Each rule has a name in
`has`, so that a test can take it out. See test_storage_rules.py.
"""

from collections import defaultdict
from dataclasses import dataclass
from heapq import heapify, heappop, heappush
from typing import NamedTuple

GROUP = 4  # files in a storage group
PART = 3  # packets in a part of a connection, or one more
END = float("inf")


# --- What is true ---------------------------------------------------------------------------------


class Packet(NamedTuple):
    session: str
    kind: str  # `ask`, `reply` or `close`
    number: int
    time: int


class Row(NamedTuple):
    time: int
    member: int
    place: int
    session: str
    word: str
    ports: int  # Another analysis finds other rows in the same packets.


def truth(files, ports):
    """All rows, each with the file that made its word final. None if none has yet. A file is a
    tuple of packets, or None if it is missing."""
    found, waiting = {}, {}

    def say(row, word, final):
        found[row[:4]] = row._replace(word=word), final

    for member, packets in enumerate(files, 1):
        if packets is None:
            for row in waiting.values():
                say(row, "unresolved", member)
            waiting.clear()
        for place, (session, kind, number, time) in enumerate(packets or ()):
            row = Row(time, member, place, session, "", ports)
            if kind == "close":
                over = [name for name in waiting if name[0] == session]
            else:
                over = [(session, number)] if (session, number) in waiting else []
            for name in over:
                say(waiting.pop(name), "answered" if kind == "reply" else "unanswered", member)
            say(row, dict(ask="open", reply="reply", close="close")[kind], member)
            if kind == "ask":
                say(row, "open", None)
                waiting[session, number] = row
    return list(found.values())


class Part(NamedTuple):
    name: tuple
    session: str
    rows: tuple
    settled: int | None  # The file after which no later one changes it.


def group(member):
    return (member - 1) // GROUP


def divide(files, ports):
    """The parts of each connection, as the planner makes them. A reply after a full part still
    belongs to it, so a full part is not final before the next packet. The end of a group ends each
    part. The name is that of the replay: the files up to its last one, and what it says."""
    found = defaultdict(list)
    for row, final in truth(files, ports):
        parts = found[row.session]
        last = parts and parts[-1]
        if (
            not last
            or group(last[-1][0].member) != group(row.member)
            or len(last) > PART
            or len(last) == PART
            and row.word != "reply"
        ):
            parts.append([])
        parts[-1].append((row, final))
    result = defaultdict(list)
    for session, parts in found.items():
        for part, after in zip(parts, [*parts[1:], None], strict=True):
            rows, finals = zip(*part, strict=True)
            last = rows[-1]
            ends = (group(last.member) + 1) * GROUP + 1
            if after:
                ends = min(ends, after[0][0].member)
            elif last.word == "close":
                ends = last.member
            settled = max(ends, *finals) if None not in finals and ends <= len(files) else None
            result[session].append(Part((files[: last.member], rows), session, rows, settled))
    return result


class Figures(NamedTuple):
    """What the native index says of a connection."""

    packets: int
    member: int  # The last file with packets of it, or a missing one while it was open.
    closed: bool


def figures(files):
    found = {}
    for member, packets in enumerate(files, 1):
        if packets is None:
            for name, one in found.items():
                if not one.closed:
                    found[name] = one._replace(member=member)
        for packet in packets or ():
            count = found[packet.session].packets if packet.session in found else 0
            found[packet.session] = Figures(count + 1, member, packet.kind == "close")
    return found


# --- What is stored -------------------------------------------------------------------------------


@dataclass
class Result:
    """The rows of a part. It is in one file of rows, and `rows` is None once that is gone."""

    part: Part
    ports: int
    group: int
    number: int
    rows: tuple | None

    @property
    def file(self):
        return self.group, self.number // 5

    @property
    def low(self):
        return min(row.time for row in self.part.rows)

    @property
    def high(self):
        return max(row.time for row in self.part.rows)


@dataclass
class Period:
    """The marks at which a result counts. A result can have several."""

    result: Result
    since: float
    until: float
    settled: int | None


@dataclass
class State:
    session: str
    since: float
    until: float
    figures: Figures


def at(rows, mark):
    return [row for row in rows if row.since <= mark < row.until]


class Catalog:
    """The connections and results of one storage group. Each method is one commit."""

    def __init__(self, store, first, before=None):
        self.store, self.first = store, first
        self.last = 0  # The highest mark ever given.
        self.marks, self.heads = {}, {0: first - 1}
        self.states, self.periods, self.repairs = [], [], []
        # For an analysis and a state the time before which all rows are there. `END` if all are,
        # and nothing if nobody looked.
        self.work = {}
        # The connections that are open count from mark 0, which no snapshot has. They come from the
        # native index. What is not settled yet in the catalog before is decoded once more here, so
        # that no catalog names a file of another group.
        start = figures(store.steps[-1].files[: first - 1])
        self.states = [State(name, 0, END, one) for name, one in start.items() if not one.closed]
        if before is None:
            return
        here = max(before.heads)
        lowest = before.not_settled(here)
        if not store.has("a new group decodes again what was open"):
            lowest = defaultdict(lambda: END)
        for state in at(before.states, here):
            for (ports, *name), known in before.work.items():
                if name == [state.session, state.since] and not state.figures.closed:
                    self.work[ports, state.session, 0] = min(known, lowest[ports, state.session])

    def not_settled(self, mark):
        """The lowest time of results that can still change, by analysis and connection."""
        lowest = defaultdict(lambda: END)
        for one in at(self.periods, mark):
            if not one.settled:
                name = one.result.ports, one.result.part.session
                lowest[name] = min(lowest[name], one.result.low)
        return lowest

    def list(self, files, member, repair):
        """Take in what one step added: a file, a gap, or a late file for a gap."""
        before, now = max(self.heads), figures(files)
        self.last = mark = self.last + 1
        self.marks[files], self.heads[mark] = mark, len(files)
        if repair:
            self.repairs.append((mark, member))
        states = {state.session: state for state in at(self.states, before)}
        # With a repair also those that had only the gap. Their last line before it counts again.
        changed = {name for name, one in now.items() if one.member >= member}
        changed |= {name for name, one in states.items() if one.figures.member >= member}
        missing = defaultdict(lambda: END)
        for packet in files[member - 1] or ():
            missing[packet.session] = min(missing[packet.session], packet.time)
        ended = defaultdict(lambda: END)
        for one in at(self.periods, before):
            late = repair and one.settled and one.settled >= member
            late = late and self.store.has("a repair ends settled results")
            if one.result.part.session in changed and (not one.settled or late):
                one.until = mark
                name = one.result.ports, one.result.part.session
                ended[name] = min(ended[name], one.result.low)
        for name in changed:
            if state := states.get(name):
                state.until = mark
                for ports in {ports for ports, *other in self.work if other == [name, state.since]}:
                    known = self.work[ports, name, state.since]
                    self.work[ports, name, mark] = min(known, ended[ports, name], missing[name])
            self.states.append(State(name, mark, END, now[name]))

    def waits(self, mark, ports):
        """The connections of which rows are missing, and from which time on."""
        for state in at(self.states, mark):
            known = self.work.get((ports, state.session, state.since), -END)
            if known < END:
                yield state.session, known

    def decode(self, files, ports, session):
        """Decode a connection as one mark has it, which need not be the newest."""
        mark = self.marks[files]
        (state,) = (one for one in at(self.states, mark) if one.session == session)
        since = state.since if self.store.has("a result counts as long as its state") else mark
        for part in divide(files, ports)[session]:
            if part.settled and part.settled < self.first:
                continue  # An earlier group has it.
            if part.rows[0].member <= self.store.expired:
                continue
            until = state.until
            if part.settled:
                late = self.store.has("a late result ends at the repair that is there already")
                until = min(
                    (m for m, k in self.repairs if late and state.since < m and k <= part.settled),
                    default=END,
                )
            self._show(part, ports, since, until)
        self.work[ports, session, state.since] = END

    def _show(self, part, ports, since, until):
        """Let a result count in a period. One with this name is not decoded again."""
        same = [
            one
            for one in self.periods
            if one.result.ports == ports and one.result.part.name == part.name
        ]
        result = same[0].result if same else self.store.decoded(part, ports, group(self.first))
        new = Period(result, since, until, part.settled)
        repaired = {mark for mark, _ in self.repairs}
        for one in same:
            meets = one.since <= new.until and new.since <= one.until
            borders = {one.until, new.until} & {one.since, new.since}
            if meets and self.store.has("no period goes on over a repair"):
                meets = not borders & repaired
            if meets or not self.store.has("two periods with others between them stay two"):
                self.periods.remove(one)
                new.since, new.until = min(one.since, new.since), max(one.until, new.until)
                new.settled = new.settled or one.settled
        self.periods.append(new)

    def go_back(self, files):
        """Forget all marks after this one, because the store gave up their files."""
        here = self.marks.get(files, 0)
        self.marks = {name: mark for name, mark in self.marks.items() if mark <= here}
        self.heads = {mark: head for mark, head in self.heads.items() if mark <= here}
        self.repairs = [one for one in self.repairs if one[0] <= here]
        self.work = {name: known for name, known in self.work.items() if name[2] <= here}
        for rows in (self.states, self.periods):
            rows[:] = [one for one in rows if one.since <= here]
            for one in rows:
                if one.until > here and self.store.has("what ended later counts again"):
                    one.until = END
        for one in self.periods:
            late = one.settled and one.settled > self.heads[here]
            if late and self.store.has("what became final later is open again"):
                one.settled = None

    def forget(self, kept):
        """Remove what none of these marks sees, each with its analysis."""
        newest = max(self.heads)

        def seen(row, ports=None):
            return any(
                row.since <= mark < row.until and ports in (None, wanted) for mark, wanted in kept
            )

        self.periods = [one for one in self.periods if seen(one, one.result.ports)]
        states = {(one.session, one.since): one for one in self.states}
        self.work = {
            name: known for name, known in self.work.items() if seen(states[name[1:]], name[0])
        }
        self.states = [one for one in self.states if seen(one) or one.until > newest]


class Step(NamedTuple):
    """An import: all files after it, and the one that it brought. `repair` if that was missing."""

    files: tuple
    member: int
    repair: bool


class Snapshot(NamedTuple):
    ports: int
    steps: tuple  # For each group the files up to its end, or up to the last one of all.


class Store:
    """The groups of a recording, and the files of rows."""

    def __init__(self, without=None):
        self.without = without
        self.steps = []
        self.catalogs = {}
        self.expired = 0  # The last file that a rule removed.
        self.results, self.numbers = [], 0
        self.kept = {}  # Each snapshot, with the reference: the list of all its rows.

    def has(self, rule):
        return self.without != rule

    # Importing, and giving up.

    @property
    def files(self):
        return self.steps[-1].files

    def add(self, files, member, repair=False):
        """Publish a step. The catalog can take it in later."""
        self.steps.append(Step(files, member, repair))

    def catch_up(self):
        """List what is not listed, also in a catalog that was lost."""
        for step in self.steps:
            place = group(len(step.files))
            if place < group(self.expired + 1):
                continue
            if place not in self.catalogs:
                before = self.catalogs.get(place - 1)
                self.catalogs[place] = Catalog(self, place * GROUP + 1, before)
            if step.files not in self.catalogs[place].marks:
                self.catalogs[place].list(*step)

    def lose(self, place):
        """A catalog is damaged, or the budget has no room for it."""
        self.catalogs.pop(place, None)

    def snapshot(self, ports):
        ends = range(GROUP, len(self.files), GROUP)
        found = Snapshot(ports, (*(self.files[:n] for n in ends), self.files))
        self.kept[found] = [row for row, _ in truth(self.files, ports)]
        return found

    def discard(self, gone):
        for one in gone:
            del self.kept[one]
        needed = {step for one in self.kept for step in one.steps}
        while self.files not in needed:
            self.steps.pop()
        newest = group(len(self.files))
        self.catalogs = {place: one for place, one in self.catalogs.items() if place <= newest}
        if newest in self.catalogs:
            marks = self.catalogs[newest].marks
            there = [step.files for step in self.steps if step.files in marks]
            self.catalogs[newest].go_back(there[-1] if there else None)
        for place, catalog in self.catalogs.items():
            steps = [(one.steps[place], one.ports) for one in self.kept if len(one.steps) > place]
            catalog.forget([(catalog.marks[s], ports) for s, ports in steps if s in catalog.marks])

    # Decoding, and removing rows.

    def decoded(self, part, ports, place):
        for one in self.results:
            if (one.part.name, one.ports, one.group) == (part.name, ports, place) and one.rows:
                return one  # A file still has it, although the catalog lost it.
        self.numbers += 1
        result = Result(part, ports, place, self.numbers, part.rows)
        self.results.append(result)
        return result

    def decode(self, snapshot, choose):
        """Decode some of the connections that wait."""
        for place, step in enumerate(snapshot.steps):
            catalog = self.catalogs.get(place)
            if catalog and step in catalog.marks:
                for session, _ in list(catalog.waits(catalog.marks[step], snapshot.ports)):
                    if choose(session):
                        catalog.decode(step, snapshot.ports, session)

    def evict(self, file):
        """A file of rows goes. Its results stay in the catalog, without rows."""
        for one in self.results:
            if one.file == file:
                one.rows = None

    def bring_back(self, snapshot):
        """Decode again what is gone. It gets a new number and goes to the newest file."""
        for one in [one for one in self._results(snapshot) if one.rows is None]:
            self.numbers += 1
            one.rows, one.number = one.part.rows, self.numbers

    def expire(self):
        """The oldest group goes, with its catalog. Snapshots that have it stay."""
        self.expired += GROUP
        self.lose(group(self.expired))

    # Reading.

    def _groups(self, snapshot):
        """The catalog of each group that is not gone, and the mark of the snapshot in it. The mark
        is None if the step is not listed yet. Only the newest group has rows that can change."""
        for place in range(group(self.expired + 1), len(snapshot.steps)):
            catalog, step = self.catalogs.get(place), snapshot.steps[place]
            mark = catalog and catalog.marks.get(step)
            if catalog and mark is None and not self.has("a mark is found by its step"):
                mark = max(catalog.heads)
            newest = place == len(snapshot.steps) - 1
            if not self.has("the next group answers for what it was handed"):
                newest = True
            yield place, catalog, mark, newest

    def _results(self, snapshot):
        for _, catalog, mark, newest in self._groups(snapshot):
            for one in at(catalog.periods, mark) if mark is not None else ():
                mine = one.result.ports == snapshot.ports or not self.has("an analysis has its own")
                there = one.result.part.rows[0].member > self.expired
                if mine and there and (newest or one.settled):
                    yield one.result

    def connections(self, snapshot):
        """The list of connections. One that goes on is listed by the last group that has it."""
        return {
            state.session: state.figures
            for _, catalog, mark, newest in self._groups(snapshot)
            for state in at(catalog.states, mark)
            if newest or state.figures.closed
        }

    def missing(self, snapshot):
        """What the answer says beside the rows. Each item excuses some rows that are not shown."""
        found = []
        if self.expired:
            found.append(("expired", self.expired))
        lowest = END
        for place, catalog, mark, _ in self._groups(snapshot):
            if mark is None:
                # Its packets also decide about what the group before has left open.
                found += [("not listed", place), ("waits", None, lowest)]
                lowest = END
                continue
            found += [("waits", *one) for one in catalog.waits(mark, snapshot.ports)]
            ends = catalog.not_settled(mark).items()
            lowest = min((low for (ports, _), low in ends if ports == snapshot.ports), default=END)
        for one in self._results(snapshot):
            if one.rows is None and self.has("a result without rows says so"):
                found.append(("evicted", one.part.session, one.low, one.high, len(one.part.rows)))
        return found

    def rows(self, snapshot):
        return [row for one in self._results(snapshot) for row in one.rows or ()]


class Walk:
    """Pages of one snapshot, the newest row first, while others go on with the store."""

    def __init__(self, store, snapshot):
        self.store, self.snapshot = store, snapshot
        self.place = (END,)  # The highest key that was not looked at.
        self.began, self.whole = store.numbers, not store.missing(snapshot)
        self.catalogs = self._catalogs()
        self.shown, self.said = [], "more"

    def _catalogs(self):
        return [catalog for _, catalog, _, _ in self.store._groups(self.snapshot)]

    def page(self, work):
        """Look at so many results and rows. A page never ends where it began."""
        if self.catalogs != self._catalogs() and self.store.has("a walk ends with its catalog"):
            self.said = "begin again"
            return
        heap = []
        for one in self.store._results(self.snapshot):
            if one.rows is not None:
                heap.append((min((one.high, END), self.place), one.number, one))
        heap = [(tuple(-n for n in key), number, one) for key, number, one in heap]
        heapify(heap)
        begun = tuple(-n for n in self.place)
        while heap and (work > 0 or heap[0][0] <= begun):
            work -= 1
            _, number, one = heappop(heap)
            if isinstance(one, Row):
                self.shown.append(one)
                continue
            for row in one.rows:
                key = tuple(-n for n in row[:3])
                if key >= begun:
                    heappush(heap, (key, number, row))
        if heap:
            self.place = tuple(-n for n in heap[0][0])
            return
        later = any(one.number > self.began for one in self.store._results(self.snapshot))
        whole = not self.store.missing(self.snapshot)
        if self.store.has("a walk is as whole as at its first page"):
            whole = whole and self.whole
        if self.store.has("a walk notices what came since"):
            whole = whole and not later
        self.said = "complete" if whole else "not complete"
