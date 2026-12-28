"""After a loss an answer is certain again only if the packets leave no other history. The truth is
what the client asked and the device said: poll N reads register N, whose value is 1000 + N."""

import os
import random
import struct
import unittest

from scripts.fixture_builder import modbus_adu
from tools.tests.captures import RST, Plant, Site
from tools.tests.test_parts import pages, rotated, small
from tools.tests.test_silence import files

SEEDS = int(os.environ.get("SEEDS", "8"))


def ask(n, tid=0):
    return modbus_adu(struct.pack(">BHH", 3, n, 1), tid)


def tell(n, tid=0):
    return modbus_adu(struct.pack(">BBH", 3, 2, 1000 + n), tid)


def talk(seed, polls=300):
    """A client that gives each request the same number, one of a few or the next one, and a device
    that is in time or always one answer behind, silent now and then, or answers in another order.
    The capture lacks some packets of one side or of both. Also returns which device it was."""
    rng = random.Random(seed)
    numbers, behind = rng.choice((1, 3, 65536)), rng.choice((0, 0, 1))
    silent, mixed = rng.choice((0, 0, 0.01)), rng.random() < 0.3
    sides, burst = rng.choice(((0,), (1,), (0, 1))), rng.choice((1, 1, 2))
    losses = {rng.randrange(10, polls) for _ in range(rng.choice((1, 1, 2)))}
    lost = {(n + more, side) for n in losses for side in sides for more in range(burst)}
    built, owed = Plant().connect("a"), []
    for n in range(polls):
        built.at(1 + n).send("a", 0, ask(n, n % numbers), lost=(n, 0) in lost)
        owed.append(n)
        while len(owed) > behind:
            which = owed.pop(rng.randrange(len(owed)) if mixed else 0)
            if rng.random() >= silent:
                built.send("a", 1, tell(which, which % numbers), lost=(n, 1) in lost)
    return built.close("a"), min(losses), behind


class CertainAgain(unittest.TestCase):
    def sure(self, *captures, gaps=False):
        """The polls whose answer is certain. Each must be the true one, and told once."""
        site = Site(self, {})
        rotated(site, *captures)
        site.pin = site.call("refresh", {})["snapshot"]
        rows = [row for row in pages(site) if row["association"] == "verified"]
        found = [(row["address"], int(row["value"])) for row in rows]
        self.assertEqual([row for row in found if row[1] != 1000 + row[0]], [])
        self.assertEqual(len(set(found)), len(found))
        asked = pages(site, relation="exchanges")
        sure = [row["read"]["start"] for row in asked if row["association"] == "verified"]
        self.assertEqual(sorted(sure), sorted(n for n, _ in found))
        return sorted(sure)

    def test_whatever_is_lost_no_wrong_answer_is_certain(self):
        """In thousands of connections that is a test in proof.rs. Here the same goes through files,
        parts and searches, and all of them have to say the same. `SEEDS` says how often."""
        again = after = 0
        for seed in range(SEEDS):
            built, first, behind = talk(seed)
            rng = random.Random(seed)
            cuts = sorted(rng.sample(range(1, len(built.records)), 2))
            with self.subTest(seed=seed):
                sure = self.sure(built)
                self.assertEqual(self.sure(*files(built, *cuts)), sure)
                with small(rng.randrange(33, 90)):
                    apart = self.sure(*files(built, *cuts))
                # A number that waits at the edge of a part is uncertain in all of it, and one of
                # this device's numbers waits at every edge.
                if not behind:
                    self.assertEqual(apart, sure)
                later = sum(n > first + 3 for n in sure)
                again += later > 0
                after += later
        print(f"{again} of {SEEDS} connections are certain again, {after} polls after a loss")
        self.assertGreater(3 * again, SEEDS)

    def test_a_late_answer_names_its_register_only_if_that_is_certain(self):
        """Some answers come after so many polls that an earlier part has the question. The part
        with the answer knows what was asked, unless packets are missing or an answer came twice."""
        named, unnamed = [0, 0], 0
        for seed in range(SEEDS):
            rng = random.Random(seed)
            numbers, trouble = rng.choice((70, 65536)), seed % 2 * 0.004
            built, owed = Plant().connect("a"), []
            for n in range(300):
                message = ask(n, n % numbers)
                built.at(1 + n).send("a", 0, message, lost=rng.random() < trouble)
                owed.append((n + rng.randrange(20, 60) * (rng.random() < 0.05), n))
                for due in sorted(one for one in owed if one[0] <= n):
                    owed.remove(due)
                    for _ in range(1 + (rng.random() < trouble)):
                        reply = tell(due[1], due[1] % numbers)
                        built.send("a", 1, reply, lost=rng.random() < trouble)
            site = Site(self, {("x.pcap", "local"): built})
            with small(40), self.subTest(seed=seed):
                rows = pages(site)
                alone = [row for row in rows if row["outcome"] == "asked_earlier"]
                for row in alone[:3]:
                    # The second program makes the rows of this one again, and compares them.
                    names = ("analysis_key", "bundle_sha256")
                    key, sha = (row[name] for name in names)
                    site.call("open-job", dict(snapshot=site.pin, key=key, bundle_sha256=sha))
                for row in alone:
                    if row["address_basis"] == "earlier_request":
                        self.assertEqual(int(row["value"]), 1000 + row["address"])
                        named[seed % 2] += 1
                    else:
                        self.assertIsNone(row["address"])
                        unnamed += 1
                        self.assertTrue(trouble)
        self.assertGreater(min(named), 2)
        self.assertGreater(unnamed, 0)

    def polls(self, count, *lost):
        """One poll after the other, always with the same number. The capture lacks these packets,
        counted from the first request."""
        built = Plant().connect("a")
        for n in range(count):
            built.at(1 + n)
            for side, message in enumerate((ask(n), tell(n))):
                built.send("a", side, message, lost=2 * n + side in lost)
        return built

    def test_a_loss_beside_an_edge_costs_what_it_costs_anywhere(self):
        """The parts have 50 packets, and the first three open the connection. So a loss of packet
        96 or 97 lies at the second edge. The second file begins there too."""
        for lost in ((96,), (97,), (96, 97), (97, 100)):
            built = self.polls(200, *lost)
            whole = self.sure(built)
            first = min(lost) // 2
            with self.subTest(lost=lost):
                self.assertEqual(whole[:first], list(range(first)))
                # It takes 64 later packets of a side until nobody waits for the missing one.
                again = max(lost) // 2 + 67
                self.assertEqual([n for n in whole if n >= again], list(range(again, 200)))
                with small(50):
                    self.assertEqual(self.sure(built), whole)
                    edge = 3 + min(lost)
                    self.assertEqual(self.sure(*files(built, edge)), whole)

    def test_after_a_packet_of_which_nobody_knows_the_connection_it_is_certain_again(self):
        """The client connects again with the same port and near numbers. Then a packet arrives
        that both connections can have sent, so either of them can lack it. The numbers of the
        next ones show that this one lacks nothing."""
        built = self.polls(5)
        late = built.records[-1]
        built.send("a", 1, flags=RST)
        built.connect("b", port=42000, sequence=(1040, 5040))
        for n in range(5, 200):
            for side, message in enumerate((ask(n), tell(n))):
                built.at(10 + n).send("b", side, message)
            if n == 14:
                built.records.append((built.now, *late[1:]))
        sure = self.sure(built)
        self.assertEqual(sure[:15], list(range(15)))
        # A part that shows the place is uncertain, whatever the packets say.
        self.assertEqual(sure[15:], list(range(215 - len(sure), 200)))
        self.assertGreater(len(sure), 130)
        with small(50):
            self.assertLessEqual({*range(150, 200)}, {*self.sure(built)})

    def test_a_missing_packet_that_comes_late_is_told_once(self):
        """If it comes while others wait for it, nothing is missing. If not, it comes to a place
        that nobody reads any more."""
        for side in (0, 1):
            for later in (20, 90):
                built = self.polls(200, 100 + side)
                state = built.connections["a"]["sequence"]
                now = [*state]
                # The numbers that it was sent with.
                state[:] = 1001 + 12 * 51, 5001 + 11 * (50 + side)
                at = 3 + 100 + 2 * later
                rest = built.records[at:]
                del built.records[at:]
                built.now = built.records[-1][0] + 1000
                built.send("a", side, (ask, tell)[side](50), repeat=True)
                built.records += rest
                state[:] = now
                sure = self.sure(built)
                with self.subTest(side=side, later=later):
                    expected = range(200) if later == 20 else range(150, 200)
                    self.assertEqual([n for n in expected if n not in sure], [])
