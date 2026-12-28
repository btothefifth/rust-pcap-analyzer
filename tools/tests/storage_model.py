"""A small model of who sees which rows, for the rules of docs/adr/0009-storage-that-grows.md.

There is no product code here and no disk. `read` says what is true of some files, and `divide` is
the planner. `Catalog` and `Store` keep things as the ADR says, and read the files of one group at a
time. Each rule has a name in `has`, so that a test can take it out. See test_storage_rules.py.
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

    @property
    def name(self):
        return self[:4]


class Start(NamedTuple):
    """What waits before a file, by connection and number, and the connections of which nobody knows
    that any more."""

    waiting: tuple = ()
    unknown: frozenset = frozenset()


def read(files, ports, first=1, start=None):
    """The rows of these files by their names, each with the file that made its word final, or None
    if none has yet. And what waits after them. `first` is the number of the first file. The
    requests of `start` come back too, with what became of them. A missing file is None."""
    start = start or Start()
    found, waiting, unknown = {}, dict(start.waiting), set(start.unknown)

    def say(row, word, final):
        found[row.name] = row._replace(word=word), final

    for row in waiting.values():
        say(row, "open", None)
    for member, packets in enumerate(files, first):
        if packets is None:
            for row in waiting.values():
                say(row, "unresolved", member)
            waiting.clear()
            unknown.clear()  # Whatever waited, nobody can tell now.
        for place, (session, kind, number, time) in enumerate(packets or ()):
            row = Row(time, member, place, session, "", ports)
            word = kind
            if kind == "close":
                over = [name for name in waiting if name[0] == session]
                unknown.discard(session)
            else:
                over = [(session, number)] if (session, number) in waiting else []
                if kind == "reply" and not over:
                    word = "not known" if session in unknown else "stray"
            for name in over:
                say(waiting.pop(name), "answered" if kind == "reply" else "unanswered", member)
            say(row, word, member)
            if kind == "ask":
                say(row, "open", None)
                waiting[session, number] = row
    return found, Start(tuple(waiting.items()), frozenset(unknown))


def truth(files, ports):
    return [row for row, _ in read(files, ports)[0].values()]


class Figures(NamedTuple):
    """What the native index says of a connection. It carries this over to the next group."""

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


def lowest(files):
    """The lowest time of each connection in these files."""
    found = defaultdict(lambda: END)
    for packets in files:
        for packet in packets or ():
            found[packet.session] = min(found[packet.session], packet.time)
    return found


# --- The planner ----------------------------------------------------------------------------------


class Part(NamedTuple):
    """`name` is that of the replay. `settled` is the file after which no later one changes it."""

    name: tuple
    session: str
    rows: tuple
    settled: int | None

    @property
    def low(self):
        return min(row.time for row in self.rows)

    @property
    def high(self):
        return max(row.time for row in self.rows)


class Outcome(NamedTuple):
    """What became of a request that waited when the group began."""

    name: tuple  # Of the request, and the word.
    session: str
    word: str
    settled: int | None
    low: float = END  # It has no row here that could be missing.


def divide(files, ports, first, start, whole_name=True):
    """What the planner says of each connection of a group: its parts, and what became of requests
    from before. A reply after a full part still belongs to it, so a full part is not settled before
    the next packet. The name has the files up to the last one of the part, what waited at the start
    and what became later of its requests."""
    parts, result = defaultdict(list), defaultdict(list)
    for row, final in read(files, ports, first, start)[0].values():
        if row.member < first:
            result[row.session].append(Outcome((row.name, row.word), row.session, row.word, final))
            continue
        mine = parts[row.session]
        last = mine and mine[-1]
        full = last and len(last) >= PART + (row.word in ("reply", "stray", "not known"))
        if not last or full:
            mine.append([])
        mine[-1].append((row, final))
    for session, mine in parts.items():
        waited = tuple(one for one in start.waiting if one[0][0] == session)
        waited = waited, session in start.unknown
        for part, after in zip(mine, [*mine[1:], None], strict=True):
            rows, finals = zip(*part, strict=True)
            end = rows[-1].member
            later = tuple(
                (row.name, row.word)
                for row, final in part
                if final is None or final > end and whole_name
            )
            name = files[: end - first + 1], rows[0].name, waited, later
            over = after[0][0].member if after else end if rows[-1].word == "close" else None
            settled = None if over is None or None in finals else max(over, *finals)
            result[session].append(Part(name, session, rows, settled))
    return result


# --- What is stored -------------------------------------------------------------------------------


@dataclass
class Result:
    """A part that is planned. Its rows are in a file of its group, or not yet, or not any more."""

    part: Part
    ports: int
    group: int
    state: str = "waits"  # Or `there`, or `gone`.
    number: int = 0

    @property
    def file(self):
        return self.group, self.number // 5


@dataclass
class Period:
    """The marks at which a result or an outcome counts. One thing can have several."""

    what: Result | Outcome
    ports: int
    since: float
    until: float
    settled: int | None

    @property
    def plan(self):
        return self.what.part if isinstance(self.what, Result) else self.what


@dataclass
class State:
    session: str
    since: float
    until: float
    figures: Figures
    low: float  # The lowest time of its packets in this group.


def at(rows, mark):
    return [row for row in rows if row.since <= mark < row.until]


class Catalog:
    """The connections and planned parts of one storage group. Each method is one commit."""

    def __init__(self, store, base):
        self.store, self.base, self.first = store, base, len(base) + 1
        self.last = 0  # The highest mark ever given.
        self.marks = {}  # By the files up to it.
        self.periods, self.repairs = [], []
        # For an analysis and a state the time from which on its parts are not planned: `END` if
        # only what became of earlier requests is not known, None if all is planned. Nothing if
        # nobody looked.
        self.work = {}
        # The connections that are open count from mark 0, which no snapshot has.
        self.states = [
            State(name, 0, END, one, END) for name, one in figures(base).items() if not one.closed
        ]

    @property
    def newest(self):
        return max(self.marks.values(), default=0)

    def list(self, files, member, repair):
        """Take in what one step added: a file, a gap, or a late file for a gap."""
        before, now, mine = self.newest, figures(files), files[self.first - 1 :]
        self.last = self.marks[files] = mark = self.last + 1
        if repair:
            self.repairs.append((mark, member))
        states = {state.session: state for state in at(self.states, before)}
        # A gap changes each open connection. A repair also changes those that had only the gap.
        changed = {name for name, one in now.items() if one.member >= member}
        changed |= {name for name, one in states.items() if one.figures.member >= member}
        fresh, ended = lowest([files[member - 1]]), defaultdict(lambda: END)
        for one in at(self.periods, before):
            late = repair and one.settled and one.settled >= member
            late = late and self.store.has("a repair ends settled results")
            if one.plan.session in changed and (not one.settled or late):
                one.until = mark
                name = one.ports, one.plan.session
                ended[name] = min(ended[name], one.plan.low)
        lows = lowest(mine)
        for name in sorted(changed):  # So that a history is the same in each run.
            if state := states.get(name):
                state.until = mark
                for ports in {ports for ports, *other in self.work if other == [name, state.since]}:
                    known = self.work[ports, name, state.since]
                    known = END if known is None else known
                    self.work[ports, name, mark] = min(known, ended[ports, name], fresh[name])
            self.states.append(State(name, mark, END, now[name], lows[name]))

    def not_planned(self, mark, ports):
        """The connections to plan, and from which time on their rows are missing."""
        for state in at(self.states, mark):
            low = self.work.get((ports, state.session, state.since), state.low)
            if low is not None:
                yield state.session, low

    def plan(self, files, ports, session, start):
        """Plan a connection as one mark has it, which need not be the newest."""
        mark = self.marks[files]
        (state,) = (one for one in at(self.states, mark) if one.session == session)
        since = state.since if self.store.has("a result counts as long as its state") else mark
        whole_name = self.store.has("the name says what became of its requests")
        mine = files[self.first - 1 :]
        for one in divide(mine, ports, self.first, start, whole_name)[session]:
            until = state.until
            if one.settled:
                late = self.store.has("a late result ends at the repair that is there already")
                until = min(
                    (m for m, k in self.repairs if late and state.since < m and k <= one.settled),
                    default=END,
                )
            self._count(one, ports, since, until)
        self.work[ports, session, state.since] = None

    def _count(self, plan, ports, since, until):
        """Let a part or an outcome count in a period. One with this name is there only once."""
        same = [one for one in self.periods if (one.ports, one.plan.name) == (ports, plan.name)]
        if same:
            what = same[0].what
        elif isinstance(plan, Part):
            what = self.store.known(plan, ports, group(self.first))
        else:
            what = plan
        new = Period(what, ports, since, until, plan.settled)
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
        here = self.marks[files]
        self.marks = {name: mark for name, mark in self.marks.items() if mark <= here}
        self.repairs = [one for one in self.repairs if one[0] <= here]
        self.work = {name: known for name, known in self.work.items() if name[2] <= here}
        for rows in (self.states, self.periods):
            rows[:] = [one for one in rows if one.since <= here]
            for one in rows:
                if one.until > here and self.store.has("what ended later counts again"):
                    one.until = END
        for one in self.periods:
            late = one.settled and one.settled > len(files)
            if late and self.store.has("what became final later is open again"):
                one.settled = None

    def forget(self, kept):
        """Remove what none of these marks sees, each with its analysis. A mark that nobody has goes
        too, because the catalog could not go back to it any more."""
        newest = self.newest
        if self.store.has("a mark goes with what it saw"):
            marks = {newest, *(mark for mark, _ in kept)}
            self.marks = {name: mark for name, mark in self.marks.items() if mark in marks}

        def seen(row, ports=None):
            return any(
                row.since <= mark < row.until and ports in (None, wanted) for mark, wanted in kept
            )

        self.periods = [one for one in self.periods if seen(one, one.ports)]
        states = {(one.session, one.since): one for one in self.states}
        self.work = {
            name: known for name, known in self.work.items() if seen(states[name[1:]], name[0])
        }
        self.states = [one for one in self.states if seen(one) or one.until > newest]


def group(member):
    return (member - 1) // GROUP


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
        self.starts = {}  # By the files before a group and the analysis: what waited there.
        self.expired = 0  # The last file that a rule removed.
        self.results, self.numbers = [], 0  # What was decoded, and the highest number given.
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

    def snapshot(self, ports):
        ends = range(GROUP, len(self.files), GROUP)
        found = Snapshot(ports, (*(self.files[:n] for n in ends), self.files))
        self.kept[found] = truth(self.files, ports)
        return found

    def catch_up(self, most=END):
        """List what is not listed, also in a catalog that was lost. It can stop after some."""
        if self.has("a catalog looks for its marks in the store before it lists"):
            self._go_back()
        for n, step in enumerate(self.steps):
            place = group(len(step.files))
            if place < group(self.expired + 1) or most <= 0:
                continue
            if place not in self.catalogs:
                self.catalogs[place] = Catalog(self, step.files[: place * GROUP])
            if n > self._listed(self.catalogs[place]):
                self.catalogs[place].list(*step)
                most -= 1

    def _listed(self, catalog):
        """The place of the newest step that a catalog has. What comes before it is listed."""
        return max(
            (n for n, step in enumerate(self.steps) if step.files in catalog.marks), default=-1
        )

    def discard(self, gone, interrupted=False):
        """Snapshots go, and the store goes back to the newest step that is needed. The catalogs do
        not follow if the program is killed here, or if it is an earlier one that has none."""
        for one in gone:
            del self.kept[one]
        needed = {step for one in self.kept for step in one.steps}
        while self.files not in needed:
            self.steps.pop()
        if interrupted:
            return
        self._go_back()
        for place, catalog in self.catalogs.items():
            steps = [(one.steps[place], one.ports) for one in self.kept if len(one.steps) > place]
            catalog.forget([(catalog.marks[s], ports) for s, ports in steps if s in catalog.marks])

    def _go_back(self):
        """Each catalog goes back to the newest step that it shares with the store. Without one its
        group is gone, or is another one now, and the catalog goes too."""
        for place, catalog in list(self.catalogs.items()):
            newest = self._listed(catalog)
            if newest < 0:
                del self.catalogs[place]
            else:
                catalog.go_back(self.steps[newest].files)

    def lose(self, place):
        """A catalog is damaged, or the budget has no room for it."""
        self.catalogs.pop(place, None)

    def start(self, base, ports):
        """What waited before a group, from the group before. It is written before the group is
        planned, and never replaced."""
        if base and (base, ports) not in self.starts:
            if not self.has("nothing is planned before its start is known"):
                return Start()
            mine, before = base[-GROUP:], base[:-GROUP]
            if self._is_lost(base, ports):
                found = self._unknown(base)
            else:
                found = read(mine, ports, len(before) + 1, self.start(before, ports))[1]
                if not self.has("what is not known stays so in the next group"):
                    found = Start(found.waiting)
            self.starts[base, ports] = found
        return self.starts.get((base, ports), Start())

    def _is_lost(self, base, ports):
        """The group before is gone, and did not leave the start."""
        return 0 < len(base) <= self.expired and (base, ports) not in self.starts

    @staticmethod
    def _unknown(base):
        open_ = {name for name, one in figures(base).items() if not one.closed}
        return Start((), frozenset(open_))

    def expire(self):
        """The oldest group goes, with its catalog. Snapshots that have it stay."""
        gone = self.expired + GROUP
        if self.has("a group leaves its starts behind"):
            for ports in {one.ports for one in self.kept}:
                self.start(self.files[:gone], ports)
        self.expired = gone
        self.lose(group(gone))

    # Planning, decoding, and removing rows.

    def plan(self, snapshot, choose):
        """Plan some of the connections that have to be planned."""
        for _, catalog, mark, step in self._groups(snapshot):
            if mark is not None:
                start = self.start(catalog.base, snapshot.ports)
                for session, _ in list(catalog.not_planned(mark, snapshot.ports)):
                    if choose(session):
                        catalog.plan(step, snapshot.ports, session, start)

    def known(self, part, ports, place):
        for one in self.results:
            same = (one.part.name, one.ports, one.group) == (part.name, ports, place)
            if same and one.state == "there":
                return one  # A file still has it, although the catalog lost it.
        return Result(part, ports, place)

    def decode(self, snapshot, choose, state="waits"):
        """Decode some of the parts that wait, or that are gone. The rows go to the newest file."""
        for one in list(self._results(snapshot)):
            if one.state == state and choose(one.part.session):
                self.numbers += 1
                one.state, one.number = "there", self.numbers
                self.results.append(one)

    def bring_back(self, snapshot):
        self.decode(snapshot, lambda session: True, "gone")

    def pass_over(self, snapshot):
        """There is no room for these rows, because all others are newer."""
        for one in self._results(snapshot):
            if one.state == "waits":
                one.state = "gone"

    def evict(self, file):
        """A file of rows goes. Its parts stay in the catalog, without rows."""
        for one in self.results:
            if one.file == file:
                one.state = "gone"
        self.results = [one for one in self.results if one.file != file]

    # Reading.

    def _groups(self, snapshot):
        """The catalog of each group that is not gone, and the mark of the snapshot in it. The mark
        is None if the step is not listed yet."""
        for place in range(group(self.expired + 1), len(snapshot.steps)):
            catalog, step = self.catalogs.get(place), snapshot.steps[place]
            mark = catalog and catalog.marks.get(step)
            if catalog and mark is None and not self.has("a mark is found by its step"):
                mark = catalog.newest
            yield place, catalog, mark, step

    def _periods(self, snapshot, kind):
        for place, catalog, mark, _ in self._groups(snapshot):
            for one in at(catalog.periods, mark) if mark is not None else ():
                mine = one.ports == snapshot.ports or not self.has("an analysis has its own")
                if mine and isinstance(one.what, kind):
                    yield place, one.what

    def _results(self, snapshot):
        return [what for _, what in self._periods(snapshot, Result)]

    def _became(self, snapshot):
        """For each request that waited at a border the last group that knows it, and its word."""
        found = {}
        for place, what in self._periods(snapshot, Outcome):
            found[what.name[0]] = place, what.word
        return found

    def _word(self, row, snapshot, became):
        """A row with the word that a later group has for it, and the last file that this word
        knows of, or None if it is as good as the snapshot."""
        last = len(snapshot.steps) - 1
        if row.word != "open":
            return row, None
        place, word = group(row.member), "open"
        if self.has("a later group says what became of a request"):
            place, word = became.get(row.name, (place, word))
        old = word == "open" and place < last
        return row._replace(word=word), (place + 1) * GROUP if old else None

    def connections(self, snapshot):
        """The list of connections, and for each the last file that this knows of. The last group
        that is listed and has a connection says it."""
        found, last = {}, len(snapshot.steps) - 1
        for place, catalog, mark, _ in self._groups(snapshot):
            for state in at(catalog.states, mark) if mark is not None else ():
                old = not state.figures.closed and place < last
                found[state.session] = state.figures, (place + 1) * GROUP if old else None
        return found

    def missing(self, snapshot):
        """What the answer says beside the rows and the connections."""
        found, ports = [("expired", self.expired)] if self.expired else [], snapshot.ports
        for place, catalog, mark, _ in self._groups(snapshot):
            if mark is None:
                found.append(("not listed", place))
                continue
            for session, low in catalog.not_planned(mark, ports):
                if low < END:
                    found.append(("not planned", place, session, low))
            lost = self._is_lost(catalog.base, ports)
            start = self._unknown(catalog.base) if lost else self.starts.get((catalog.base, ports))
            for session in start.unknown if start else ():
                found.append(("not known what waited", place, session))
        became = self._became(snapshot)
        for one in self._results(snapshot):
            part = one.part
            if one.state != "there" and self.has("a part without rows says so"):
                found.append(
                    (one.state, one.group, part.session, part.low, part.high, len(part.rows))
                )
            for row in part.rows if one.state == "there" else ():
                if old := self._word(row, snapshot, became)[1]:
                    found.append(("as of", row.name, old))
        for session, (_, old) in self.connections(snapshot).items():
            if old:
                found.append(("as of", session, old))
        return found

    def rows(self, snapshot):
        became = self._became(snapshot)
        return [
            self._word(row, snapshot, became)[0]
            for one in self._results(snapshot)
            for row in one.part.rows
            if one.state == "there"
        ]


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
        became, results = self.store._became(self.snapshot), self.store._results(self.snapshot)
        heap = [
            (tuple(-n for n in min((one.part.high, END), self.place)), one.number, one)
            for one in results
            if one.state == "there"
        ]
        heapify(heap)
        begun = tuple(-n for n in self.place)
        while heap and (work > 0 or heap[0][0] <= begun):
            work -= 1
            _, number, one = heappop(heap)
            if isinstance(one, Row):
                self.shown.append(self.store._word(one, self.snapshot, became)[0])
                continue
            for row in one.part.rows:
                key = tuple(-n for n in row[:3])
                if key >= begun:
                    heappush(heap, (key, number, row))
        if heap:
            self.place = tuple(-n for n in heap[0][0])
            return
        whole = not self.store.missing(self.snapshot)
        if self.store.has("a walk is as whole as at its first page"):
            whole = whole and self.whole
        if self.store.has("a walk notices what came since"):
            whole = whole and all(one.number <= self.began for one in results)
        self.said = "complete" if whole else "not complete"
