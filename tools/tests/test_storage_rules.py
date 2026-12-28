"""Try the rules of docs/adr/0009-storage-that-grows.md on the model of them.

Random histories import files, supply missing ones, change the ports, go back, decode late, evict
rows and lose catalogs. After each step every snapshot is compared with the list of all rows that
was made with it: what it shows is true, each row is there once, and of every other one it says why
it is not there. Then each rule is taken out, to see that this is noticed.
"""

import inspect
import random
import re
import unittest
from collections import defaultdict

from tools.tests import storage_model
from tools.tests.storage_model import (
    END,
    GROUP,
    Packet,
    Snapshot,
    Store,
    Walk,
    figures,
    group,
)

# --- The comparison -------------------------------------------------------------------------------


class Difference(Exception):
    pass


def need(ok, what):
    if not ok:
        raise Difference(what)


def excused(row, missing):
    for kind, *more in missing:
        if (
            (kind == "expired" and row.member <= more[0])
            or (kind == "not listed" and group(row.member) == more[0])
            or (kind == "waits" and more[0] in (None, row.session) and row.time >= more[1])
            or (kind == "evicted" and row.session == more[0] and more[1] <= row.time <= more[2])
        ):
            return True
    return False


def compare(store):
    """Each snapshot against the list of all rows that was made with it."""
    for snapshot, wanted in store.kept.items():
        shown, missing = store.rows(snapshot), store.missing(snapshot)
        need(len(shown) == len(set(shown)), "a row twice")
        need(set(shown) <= set(wanted), "a wrong row")
        lost = [row for row in set(wanted) - set(shown) if not excused(row, missing)]
        need(not lost, "a row is missing and nothing says so")
        if not {kind for kind, *_ in missing} & {"expired", "not listed"}:
            known = figures(snapshot.steps[-1])
            need(store.connections(snapshot) == known, "another list of connections")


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


def history(seed, without=None, steps=45):
    """One random history. Refuse the first difference."""
    choice = random.Random(seed)
    store, traffic, walk = Store(without), Traffic(choice), None
    ports, late, seen = 1, {}, defaultdict(int)

    def some(share):
        return lambda session: choice.random() < share

    def publish(files, member, repair=False):
        store.add(files, member, repair)
        store.snapshot(ports)

    publish((traffic.file(),), 1)
    for _ in range(steps):
        newest = list(store.kept)[-1]
        any_ = choice.choice(list(store.kept))
        first = group(len(store.files)) * GROUP + 1
        what = choice.choice(
            "file file file gap repair ports discard list list decode decode decode evict back "
            "expire lose".split()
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
            store.discard(gone)
        elif what == "list":
            store.catch_up()
        elif what == "decode":
            store.decode(any_, some(choice.choice((0.5, 1))))
        elif what == "evict" and store.results:
            store.evict(choice.choice(store.results).file)
        elif what == "back":
            store.bring_back(any_)
        elif what == "expire":
            place = group(store.expired + GROUP)
            if choice.random() < 0.3 and all(len(one.steps) > place + 1 for one in store.kept):
                store.expire()
        elif what == "lose" and choice.random() < 0.5:
            store.lose(choice.randrange(group(len(store.files)) + 1))
        seen[what] += 1
        compare(store)
        if walk is None or walk.snapshot not in store.kept or walk.said != "more":
            walk = Walk(store, choice.choice(list(store.kept)))
        walk.page(choice.randrange(1, 5))
        need(len(walk.shown) == len(set(walk.shown)), "a walk shows a row twice")
        wanted = set(store.kept[walk.snapshot])
        need(set(walk.shown) <= wanted, "a walk shows a wrong row")
        if walk.said == "complete":
            need(set(walk.shown) == wanted, "a walk calls itself complete and is not")
            seen["complete walks"] += 1
    # Once all is decoded, nothing is missing but what a rule removed.
    store.catch_up()
    for snapshot in store.kept:
        store.decode(snapshot, lambda session: True)
        store.bring_back(snapshot)
    compare(store)
    for snapshot, wanted in store.kept.items():
        need({kind for kind, *_ in store.missing(snapshot)} <= {"expired"}, "something still waits")
        there = {row for row in wanted if row.member > store.expired}
        need(set(store.rows(snapshot)) == there, "something is missing in the end")
    return seen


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
        self.store, self.ports = Store(without), ports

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
        self.store.decode(snapshot, lambda session: session in sessions)
        self.look()

    def walk(self, snapshot, *between):
        """One page, then each of these with another page after it, and the rest."""
        walk = Walk(self.store, snapshot)
        walk.page(2)
        for change in between:
            change()
            self.look()
            walk.page(2)
        while walk.said == "more":
            walk.page(2)
        wanted = set(self.store.kept[snapshot])
        need(walk.said != "complete" or set(walk.shown) == wanted, "it is not complete")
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


def comes_back_behind_a_walk(play):
    one = play.file("a?0@90 b?0@50 c?0@10 c!0@9 c?1@8")
    play.decode(one)
    (middle,) = (r for r in play.store.results if r.part.session == "b")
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
    "a walk notices what came since": comes_back_behind_a_walk,
    "a walk is as whole as at its first page": was_there_for_a_later_mark,
    "a walk ends with its catalog": loses_its_catalog,
}
OTHERS = (
    "a result counts as long as its state",
    "a late result ends at the repair that is there already",
    "two periods with others between them stay two",
    "what ended later counts again",
    "a mark is found by its step",
    "a new group decodes again what was open",
    "the next group answers for what it was handed",
    "an analysis has its own",
    "a result without rows says so",
)


class Rules(unittest.TestCase):
    def test_random_histories(self):
        seen = defaultdict(int)
        for seed in range(400):
            with self.subTest(seed=seed):
                for name, count in history(seed).items():
                    seen[name] += count
        # Each kind of step happened, and some walks had nothing to say but their rows.
        self.assertEqual(len(seen), 12)
        self.assertGreater(min(seen.values()), 50, dict(seen))

    def test_each_rule_is_needed(self):
        for rule, example in EXAMPLES.items():
            with self.subTest(rule=rule):
                example(Play())
                with self.assertRaises(Difference):
                    example(Play(rule))
        for rule in OTHERS:
            with self.subTest(rule=rule), self.assertRaises(Difference):
                for seed in range(200):
                    history(seed, rule)

    def test_every_rule_is_tried(self):
        named = set(re.findall(r'has\(\s*"([^"]+)"', inspect.getsource(storage_model)))
        self.assertEqual(named, {*EXAMPLES, *OTHERS})

    def test_the_example_of_the_decision(self):
        """See the table in part 1 of the ADR."""
        play = Play()
        store = play.store

        def periods():
            return [
                (one.result.part.rows[-1].word, one.since, one.until)
                for one in sorted(catalog.periods, key=lambda one: one.since)
                if one.result.part.session == "a"
            ]

        one = play.file("a?1")
        catalog = store.catalogs[0]
        play.decode(one)
        two = play.gap()
        three = play.file("b?1")
        four = play.late(2, "b!1")
        play.decode(four)
        self.assertEqual(periods(), [("open", 1, 2), ("open", 4, END)])
        self.assertIn(("waits", "a", 1), store.missing(three))
        play.decode(three)
        self.assertEqual(periods(), [("open", 1, 2), ("unresolved", 2, 4), ("open", 4, END)])
        self.assertEqual(store.missing(two), [])
        store.discard([four])
        self.assertEqual(periods(), [("open", 1, 2), ("unresolved", 2, END)])
        play.file("b?1")
        self.assertEqual(catalog.last, 5)
        (gone,) = (r for r in store.results if r.rows and r.rows[-1].word == "unresolved")
        store.evict(gone.file)
        self.assertIn(("evicted", "a", 1, 1, 1), store.missing(three))
        play.look()

    def test_only_the_new_part_waits(self):
        """A connection that goes on does not take back what was decoded before."""
        play = Play()
        play.decode(play.file("a?1 a!1 a?2 a?1 a!1 a!2"))
        two = play.file("a?3@99")
        self.assertEqual(play.store.missing(two), [("waits", "a", 4)])
        self.assertEqual(len(play.store.rows(two)), 3)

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
