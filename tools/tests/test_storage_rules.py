"""Try the rules of docs/adr/0009-storage-that-grows.md on the model of them.

Random histories import files, supply missing ones, change the ports, go back, plan and decode late,
remove rows, lose catalogs and stop halfway. After each step every snapshot is compared with the
list of all rows that was made with it. What it shows is true, each row is there once, and for every
other one it says why it is not there, without saying too much. Then each rule is taken out, to see
that this is noticed.
"""

import inspect
import random
import re
import unittest
from collections import Counter, defaultdict
from functools import lru_cache
from unittest import mock

from tools.tests import storage_model
from tools.tests.storage_model import (
    END,
    GROUP,
    Catalog,
    Packet,
    Snapshot,
    Store,
    Walk,
    at,
    figures,
    group,
    read,
    truth,
)

# --- The comparison -------------------------------------------------------------------------------


class Difference(Exception):
    pass


def need(ok, what):
    if not ok:
        raise Difference(what)


known_connections = lru_cache(None)(figures)


@lru_cache(None)
def known_rows(files, ports):
    return {row.name: row for row in truth(files, ports)}


def is_true(row, snapshot, missing):
    """Whether a row is right, or is said to be right up to an earlier file only."""
    files, ports = snapshot.steps[-1], snapshot.ports
    wanted = known_rows(files, ports).get(row.name)
    if row.word == "not known":
        said = ("not known what waited", group(row.member), row.session) in missing
        return said and wanted is not None and wanted.word in ("reply", "stray")
    return row == wanted or any(
        kind == "as of"
        and more[0] == row.name
        and row == known_rows(files[: more[1]], ports).get(row.name)
        for kind, *more in missing
    )


def compare(store):
    for snapshot in store.kept:
        missing = store.missing(snapshot)
        compare_rows(snapshot, store.rows(snapshot), missing)
        compare_connections(snapshot, store.connections(snapshot), missing)


def compare_rows(snapshot, shown, missing):
    wanted = known_rows(snapshot.steps[-1], snapshot.ports)
    names = {row.name for row in shown}
    need(len(shown) == len(names), "a row twice")
    need(all(is_true(row, snapshot, missing) for row in shown), "a wrong row")
    lost, there = defaultdict(list), {group(row.member) for row in shown}
    for name, row in wanted.items():
        if name not in names:
            lost[group(row.member), row.session].append(row.time)
    # Each item says neither too little nor too much. A range of time is not exact, so the number of
    # rows that are missing is compared too, for each connection in each group that is planned.
    counts, ranges, not_planned = Counter(), defaultdict(list), {}
    for kind, *more in missing:
        if kind == "expired":
            need(not there or min(there) > group(more[0]), "a row of a removed group")
            lost = {name: times for name, times in lost.items() if name[0] > group(more[0])}
        elif kind == "not listed":
            need(more[0] not in there, "it is listed")
            lost = {name: times for name, times in lost.items() if name[0] != more[0]}
        elif kind == "not planned":
            place, session, low = more
            not_planned[place, session] = low
        elif kind in ("waits", "gone"):
            place, session, low, high, count = more
            counts[place, session] += count
            ranges[place, session].append((low, high))
            times = lost.get((place, session), ())
            need(low in times and high in times, "a time is said to be missing that is there")
    for name in lost.keys() | counts.keys():
        times, since = lost.get(name, ()), not_planned.get(name, END)
        for time in times:
            known = time >= since or any(low <= time <= high for low, high in ranges[name])
            need(known, "nothing says it is missing")
        need(name in not_planned or len(times) == counts[name], "another number of rows is missing")
        need(len(times) >= counts[name], "too many rows are said to be missing")


def compare_connections(snapshot, shown, missing):
    files = snapshot.steps[-1]
    hidden = {more[0] for kind, *more in missing if kind == "not listed"}
    expired = max((group(more[0]) for kind, *more in missing if kind == "expired"), default=-1)
    for name, (one, old) in shown.items():
        need(one == known_connections(files[:old]).get(name), "a connection is not so")
        need(old is None or group(old) + 1 in hidden, "a later group knows more")
    for member, packets in enumerate(files, 1):
        if group(member) not in hidden and group(member) > expired:
            need({one.session for one in packets or ()} <= shown.keys(), "a connection is missing")


class Traffic:
    """Files with packets of some connections. Their clock jumps."""

    def __init__(self, choice):
        self.choice, self.sessions, self.count = choice, ["a", "b", "c"], 0

    def file(self):
        packets = []
        for _ in range(self.choice.randrange(6)):
            name = self.choice.choice(self.sessions)
            kind = self.choice.choice(("ask", "ask", "ask", "reply", "reply", "reply", "close"))
            if kind == "close":
                if self.choice.random() < 0.5:
                    continue
                self.count += 1
                self.sessions[self.sessions.index(name)] = f"{name[0]}{self.count}"
            packets.append(Packet(name, kind, self.choice.randrange(2), self.choice.randrange(100)))
        return tuple(packets)


def history(seed, without=None, steps=45, seen=None):
    """One random history. Refuse the first difference. Count what happened in `seen`."""
    choice, seen = random.Random(seed), Counter() if seen is None else seen
    store, traffic, walk = Store(without), Traffic(choice), None
    ports, late = 1, {}

    def some():
        share = choice.choice((0.5, 1))
        return lambda session: choice.random() < share

    def publish(files, member, repair=False):
        store.add(files, member, repair)
        store.snapshot(ports)

    publish((traffic.file(),), 1)
    busy = choice.random() < 0.5  # Then nearly all is planned and decoded at once.
    for _ in range(steps):
        if busy and choice.random() < 0.8:
            store.catch_up()
            compare(store)
            count_early(store, seen)
            store.plan(list(store.kept)[-1], lambda session: True)
            store.decode(list(store.kept)[-1], some())
        newest = list(store.kept)[-1]
        any_ = choice.choice(list(store.kept))
        first = group(len(store.files)) * GROUP + 1
        what = choice.choice(
            "file file file gap repair ports discard list list plan plan plan decode decode decode "
            "evict pass back expire lose".split()
        )
        if what == "file":
            publish((*store.files, traffic.file()), len(store.files) + 1)
        elif what == "gap":
            late[len(store.files) + 1] = traffic.file()
            publish((*store.files, None), len(store.files) + 1)
        elif what == "repair":
            gaps = [n for n in range(first, len(store.files) + 1) if store.files[n - 1] is None]
            if not gaps:
                continue
            n = choice.choice(gaps)
            publish((*store.files[: n - 1], late[n], *store.files[n:]), n, True)
        elif what == "ports":
            ports = 3 - ports
            if Snapshot(ports, newest.steps) not in store.kept:
                store.snapshot(ports)
        elif what == "discard":
            # Now and then the newest go, and the store goes back.
            kept = choice.randrange(1, len(store.kept) + 1) if choice.random() < 0.3 else None
            gone = [one for n, one in enumerate(store.kept) if choice.random() < 0.3]
            gone = [*store.kept][kept:] if kept else gone
            if len(gone) == len(store.kept) or choice.random() < 0.5:
                continue
            what = choice.choice(("discard", "discard, interrupted"))
            store.discard(gone, what != "discard")
        elif what == "list":
            store.catch_up(choice.choice((1, 2, END)))
        elif what == "plan":
            store.plan(any_, some())
        elif what == "decode":
            store.decode(any_, some())
        elif what == "evict" and store.results:
            store.evict(choice.choice(store.results).file)
        elif what == "pass" and choice.random() < 0.3:
            store.pass_over(any_)
        elif what == "back":
            store.bring_back(any_)
        elif what == "expire":
            # Its snapshots go first. The newest group stays.
            groups = group(store.expired + GROUP) + 2
            gone = [one for one in store.kept if len(one.steps) < groups]
            if len(gone) == len(store.kept):
                continue
            store.discard(gone)
            store.expire()
            for one in store.kept if store.expired == GROUP else ():
                kinds = {kind for kind, *_ in store.missing(one)}
                need("not known what waited" not in kinds, "a group took its start with it")
        elif what == "lose" and choice.random() < 0.5:
            store.lose(choice.randrange(group(len(store.files)) + 1))
        seen[what] += 1
        compare(store)
        if walk is None or walk.snapshot not in store.kept or walk.said != "more":
            walk, checked = Walk(store, choice.choice(list(store.kept))), 0
        walk.page(choice.randrange(1, 5))
        checked = check_walk(store, walk, checked, seen)
    finish(store)
    return seen


def check_walk(store, walk, checked, seen):
    """Check the rows of the last page, and what the walk says of itself."""
    missing = store.missing(walk.snapshot)
    need(all(is_true(row, walk.snapshot, missing) for row in walk.shown[checked:]), "a wrong walk")
    need(len({row.name for row in walk.shown}) == len(walk.shown), "a walk shows a row twice")
    if walk.said == "complete":
        need(set(walk.shown) == set(store.kept[walk.snapshot]), "a walk is not complete")
        seen["complete walks"] += 1
    return len(walk.shown)


def count_early(store, seen):
    """Whether a connection of which a part is planned says exactly from when on it waits."""
    snapshot = list(store.kept)[-1]
    there = {(group(row.member), row.session): row for row in store.rows(snapshot)}
    names = {row.name for row in store.rows(snapshot)}
    for kind, *more in store.missing(snapshot):
        if kind == "not planned" and tuple(more[:2]) in there:
            seen["planned in part"] += 1
            seen["planned in part, too early"] += not any(
                (group(row.member), row.session, row.time) == tuple(more) and row.name not in names
                for row in store.kept[snapshot]
            )


def check_total(seen):
    """If an earlier mark is planned late, a later one can say that rows wait which are there. This
    has to stay rare. A few histories do not show that."""
    early, all_ = seen["planned in part, too early"], seen["planned in part"]
    need(all_ < 20 or early < all_ / 4, "too much waits")


def finish(store):
    """Once all is planned and decoded, nothing is missing but what a rule removed."""
    store.catch_up()
    for snapshot in store.kept:
        store.plan(snapshot, lambda session: True)
        store.decode(snapshot, lambda session: True)
        store.bring_back(snapshot)
    compare(store)
    for snapshot in store.kept:
        kinds = {kind for kind, *_ in store.missing(snapshot)}
        allowed = {"expired", "not known what waited"} if store.expired else set()
        need(kinds <= allowed, "something is missing in the end")
        walk = Walk(store, snapshot)
        while walk.said == "more":
            walk.page(3)
        need(
            walk.said == ("not complete" if kinds else "complete"), "a walk hides that it is whole"
        )


# --- Histories made by hand -----------------------------------------------------------------------


def packets(text, first=0):
    """`a?1@50` is a request with number 1 on connection a at time 50, `a!1` its reply. Without a
    time each is one later than the one before."""
    found = []
    for word in text.split():
        word, _, time = word.partition("@")
        first = int(time) if time else first + 1
        kind = {"?": "ask", "!": "reply", "#": "close"}[word[1]]
        found.append(Packet(word[0], kind, int(word[2:] or 0), first))
    return tuple(found)


class Play:
    """A store that is compared after each step."""

    def __init__(self, without=None, ports=1):
        self.store, self.ports, self.seen = Store(without), ports, Counter()

    def _publish(self, files, member, repair=False):
        self.store.add(files, member, repair)
        self.store.catch_up()
        return self.look(self.store.snapshot(self.ports))

    def look(self, found=None):
        compare(self.store)
        return found

    def file(self, text):
        """The times go on from file to file."""
        before = self.store.files if self.store.steps else ()
        files = (*before, packets(text, 10 * len(before)))
        return self._publish(files, len(files))

    def gap(self):
        return self._publish((*self.store.files, None), len(self.store.files) + 1)

    def late(self, member, text):
        files = list(self.store.files)
        files[member - 1] = packets(text, 10 * member - 10)
        return self._publish(tuple(files), member, True)

    def decode(self, snapshot, sessions="abc"):
        self.store.plan(snapshot, lambda session: session in sessions)
        self.look()
        self.store.decode(snapshot, lambda session: session in sessions)
        self.look()

    def walk(self, snapshot, *between):
        """One page, then each of these with another page after it, and the rest."""
        walk, checked = Walk(self.store, snapshot), 0
        for change in (None, *between):
            if change:
                change()
                self.look()
            walk.page(2)
            checked = check_walk(self.store, walk, checked, self.seen)
        while walk.said == "more":
            walk.page(2)
            checked = check_walk(self.store, walk, checked, self.seen)
        return walk.said


def late_file(play):
    play.file("a?1 a!0 a!0")
    play.gap()
    play.decode(play.file("a?2"))  # The first part is final, because nobody can tell any more.
    play.late(2, "a!1")


def back_to_an_open_part(play):
    kept = play.file("a?0 a!0 a!1")
    play.decode(kept)
    newer = play.file("a?0")  # Now the first part is final.
    play.decode(newer)
    play.store.discard([newer])
    play.look()
    play.decode(play.file("a!1"))  # And now it has one packet more.


def final_sooner_after_a_repair(play):
    play.file("a?0 a!0 a!1")
    kept = play.gap()
    play.decode(kept)
    late = [play.file("a?2")]  # Here the part is final after file 3, and in the end after file 2.
    play.decode(late[0])
    late.append(play.late(2, "a?5"))
    play.decode(late[1])
    play.store.discard(late)
    play.look(kept)
    play.decode(play.file("a!1"))


def another_file_after_an_undo(play):
    """The program is killed after the store went back, and before the catalog did. An earlier
    program, which has no catalog, leaves the same behind."""
    play.decode(play.file("a?0"))
    second = play.file("a!0 a#")
    play.decode(second)
    play.store.discard([second], interrupted=True)
    play.look()
    play.decode(play.file("b?1"))


def the_same_file_after_an_undo(play):
    play.file("a?0")
    second = play.file("a!0")
    third = play.file("a?1")
    play.store.discard([second])
    play.store.discard([third], interrupted=True)
    play.file("a!0")
    play.decode(play.file("b?1"))
    play.look()


def the_first_group_goes(play):
    for text in ("a?0", "b?0", "b!0", "b?0", "a!0"):
        kept = play.file(text)
    play.store.discard([one for one in play.store.kept if one != kept])
    play.store.expire()
    play.decode(kept)
    need("not known what waited" not in {kind for kind, *_ in play.store.missing(kept)}, "lost")


def other_ports_after_the_first_group_went(play):
    for text in ("a?0", "", "", "", "a!1", "", "", "", "a!0"):
        kept = play.file(text)
    play.store.discard([one for one in play.store.kept if one != kept])
    play.store.expire()
    play.decode(play.store.snapshot(2))


def comes_back_behind_a_walk(play):
    one = play.file("a?0@90 b?0@50 c?0@10 c!0@9 c?1@8")
    play.decode(one)
    (middle,) = (one for one in play.store.results if one.part.session == "b")
    middle.number = 1000  # Alone in a file, as if it had been decoded later.
    file = middle.file
    play.walk(one, lambda: play.store.evict(file), lambda: play.store.bring_back(one))


def was_there_for_a_later_mark(play):
    one = play.file("a?0@90 a!0@91 b?0@9 b!0@8")
    play.decode(play.gap())
    play.decode(one, "b")
    play.walk(one, lambda: play.decode(one))


def loses_its_catalog(play):
    one = play.file("a?0@90 b?0@50 c?0@10 c!0@9 c?1@8")
    play.decode(one)

    def again():
        play.store.lose(0)
        play.store.catch_up()
        play.decode(one, "c")

    play.walk(one, again, lambda: play.decode(one))


# Rules whose use is so rare that random histories seldom show it.
EXAMPLES = {
    "a repair ends settled results": late_file,
    "what became final later is open again": back_to_an_open_part,
    "no period goes on over a repair": final_sooner_after_a_repair,
    "a catalog looks for its marks in the store before it lists": another_file_after_an_undo,
    "a mark goes with what it saw": the_same_file_after_an_undo,
    "a group leaves its starts behind": the_first_group_goes,
    "what is not known stays so in the next group": other_ports_after_the_first_group_went,
    "a walk notices what came since": comes_back_behind_a_walk,
    "a walk is as whole as at its first page": was_there_for_a_later_mark,
    "a walk ends with its catalog": loses_its_catalog,
}
OTHERS = (
    "a result counts as long as its state",
    "a late result ends at the repair that is there already",
    "two periods with others between them stay two",
    "what ended later counts again",
    "the name says what became of its requests",
    "a mark is found by its step",
    "nothing is planned before its start is known",
    "a later group says what became of a request",
    "an analysis has its own",
    "a part without rows says so",
)


# --- Models that say too much is missing ----------------------------------------------------------


def all_waits_from_its_first_message(catalog, mark, ports, right=Catalog.not_planned):
    lows = {state.session: state.low for state in at(catalog.states, mark)}
    return [(session, lows[session]) for session, _ in right(catalog, mark, ports)]


def one_part_excuses_its_connection(store, snapshot, right=Store.missing):
    return [
        (*one[:3], -END, END, one[5]) if one[0] in ("waits", "gone") else one
        for one in right(store, snapshot)
    ]


def a_group_is_listed_and_says_no(store, snapshot, right=Store.missing):
    return [*right(store, snapshot), ("not listed", len(snapshot.steps) - 1)]


def each_open_request_is_old(store, snapshot, right=Store.missing):
    files = len(snapshot.steps[-1])
    names = [row.name for row in store.rows(snapshot) if row.word == "open"]
    return [*right(store, snapshot), *(("as of", name, files) for name in names)]


def a_long_walk_is_never_complete(walk, work, right=Walk.page):
    right(walk, work)
    if walk.said == "complete" and len(walk.shown) > 5:
        walk.said = "not complete"


TOO_MUCH = (
    (Catalog, "not_planned", all_waits_from_its_first_message),
    (Store, "missing", one_part_excuses_its_connection),
    (Store, "missing", a_group_is_listed_and_says_no),
    (Store, "missing", each_open_request_is_old),
    (Walk, "page", a_long_walk_is_never_complete),
)


def histories(count, without=None):
    seen = Counter()
    for seed in range(count):
        history(seed, without, seen=seen)
    check_total(seen)
    return seen


class Rules(unittest.TestCase):
    def test_random_histories(self):
        seen = histories(400)
        # Each kind of step happened, and some walks had nothing to say but their rows.
        del seen["planned in part, too early"]
        self.assertEqual(len(seen), 16)
        self.assertGreater(min(seen.values()), 40, seen)

    def test_each_rule_is_needed(self):
        for rule, example in EXAMPLES.items():
            with self.subTest(rule=rule):
                example(Play())
                with self.assertRaises(Difference):
                    example(Play(rule))
        for rule in OTHERS:
            with self.subTest(rule=rule), self.assertRaises(Difference):
                histories(200, rule)

    def test_every_rule_is_tried(self):
        named = set(re.findall(r'has\(\s*"([^"]+)"', inspect.getsource(storage_model)))
        self.assertEqual(named, {*EXAMPLES, *OTHERS})

    def test_saying_that_too_much_is_missing_is_noticed(self):
        for owner, name, wrong in TOO_MUCH:
            with self.subTest(wrong=wrong.__name__), mock.patch.object(owner, name, wrong):
                with self.assertRaises(Difference):
                    histories(400)

    def test_each_group_is_read_alone(self):
        spans = []

        def watched(files, ports, *more):
            if more:  # Otherwise it is the reference, which reads all.
                spans.append(len(files))
            return read(files, ports, *more)

        with mock.patch.object(storage_model, "read", watched):
            histories(50)
        self.assertEqual(max(spans), GROUP)

    def test_histories_of_one_group(self):
        """Part one of the ADR has groups that know nothing of each other. So these come first."""
        with mock.patch.object(storage_model, "GROUP", 1000):
            seen = histories(200)
        self.assertEqual(seen["expire"], 0)
        self.assertGreater(seen["complete walks"], 40)

    def test_the_example_of_the_decision(self):
        """See the table in part 1 of the ADR."""
        play = Play()
        store = play.store

        def periods():
            return [
                (one.plan.rows[-1].word, one.since, one.until)
                for one in sorted(catalog.periods, key=lambda one: one.since)
                if one.plan.session == "a"
            ]

        one = play.file("a?1")
        catalog = store.catalogs[0]
        play.decode(one)
        two = play.gap()
        three = play.file("b?1")
        four = play.late(2, "b!1")
        play.decode(four)
        self.assertEqual(periods(), [("open", 1, 2), ("open", 4, END)])
        self.assertIn(("not planned", 0, "a", 1), store.missing(three))
        play.decode(three)
        self.assertEqual(periods(), [("open", 1, 2), ("unresolved", 2, 4), ("open", 4, END)])
        self.assertEqual(store.missing(two), [])
        store.discard([four])
        self.assertEqual(periods(), [("open", 1, 2), ("unresolved", 2, END)])
        play.file("b?1")
        self.assertEqual(catalog.last, 5)
        (gone,) = (one for one in store.results if one.part.rows[-1].word == "unresolved")
        store.evict(gone.file)
        self.assertIn(("gone", 0, "a", 1, 1, 1), store.missing(three))
        play.look()

    def test_a_request_and_its_reply_in_two_groups(self):
        """The row stays in its group. The next one says what became of it, and is asked again."""
        play = Play()
        for text in ("a?0", "", "", ""):
            four = play.file(text)
        play.decode(four)
        store, files = play.store, play.store.files
        store.add((*files, packets("a!0", 40)), 5)
        five = play.look(store.snapshot(1))
        (row,) = store.rows(five)
        self.assertEqual(row.word, "open")
        self.assertEqual(
            store.missing(five), [("not listed", 1), ("as of", row.name, 4), ("as of", "a", 4)]
        )
        store.catch_up()
        play.decode(five)
        self.assertEqual([row.word for row in store.rows(five)], ["answered", "reply"])
        self.assertEqual([row.word for row in store.rows(four)], ["open"])
        self.assertEqual([one.group for one in store.results], [0, 1])
        self.assertEqual(store.missing(five), [])

    def test_only_the_new_part_waits(self):
        """A connection that goes on does not take back what was decoded before. Once it is planned,
        a part that has only become final is there again."""
        play = Play()
        play.decode(play.file("a?1 a!1 a?2 a?1 a!1 a!2"))
        two = play.file("a?3@99")
        self.assertEqual(play.store.missing(two), [("not planned", 0, "a", 4)])
        self.assertEqual(len(play.store.rows(two)), 3)
        play.store.plan(two, lambda session: True)
        self.assertEqual(play.store.missing(two), [("waits", 0, "a", 99, 99, 1)])

    def test_an_undisturbed_walk_is_complete(self):
        play = Play()
        one = play.file("a?0@90 b?0@50 c?0@10 c!0@9 c?1@8")
        self.assertEqual(play.walk(one), "not complete")
        play.decode(one)
        self.assertEqual(play.walk(one), "complete")
        # What comes for later snapshots does not matter to it.
        self.assertEqual(play.walk(one, lambda: play.decode(play.file("a!0 b!0"))), "complete")


if __name__ == "__main__":
    unittest.main()
