"""Stations that are asked rarely or answer late. TCP sets no limit for a pause, so neither does the
program: the truth here is the list of exchanges that the test made."""

import random
import unittest
from contextlib import nullcontext

from tools.tests.captures import SECOND, Plant, Site
from tools.tests.test_parts import pages, rotated, small

MINUTE = 60
HOUR = 60 * MINUTE


def rare(seed, polls=24):
    """A client that waits for each reply, and minutes or hours between the packets. Returns the
    capture and what each poll read, or None where no reply came. A second connection is busy."""
    rng = random.Random(seed)
    built = Plant().connect("a").connect("busy", client="192.0.2.9")
    said, now = [], 10
    for n in range(polls):
        value = 1000 + n if rng.randrange(6) else None
        built.at(now).exchange("a", f"0300{n:02x}0001", None)
        now += rng.choice((0.01, 1, 3 * MINUTE, 1.5 * HOUR))
        if value is not None:
            built.transactions -= 1
            built.at(now).exchange("a", None, f"0302{value:04x}")
        said.append((n, value))
        built.at(now + 1).read("busy", 900, n)
        now += 1 + rng.choice((1, 5 * MINUTE, 7 * HOUR))
    return built, said


def told(site):
    """What the searches say of the polls of the first connection: the register that each asked
    for, the value that came and how sure that is."""
    values = {row["address"]: int(row["value"]) for row in pages(site)}
    asked = [row for row in pages(site, relation="exchanges") if row["client"]["port"] == 42000]
    starts = (row["read"]["start"] for row in asked)
    return sorted((n, values.get(n), of_poll(row)) for n, row in zip(starts, asked, strict=True))


def of_poll(row):
    return row["association"] if row["association"] != "none" else row["outcome"]


def files(built, *cuts):
    """The packets of one capture in several files."""
    parts = []
    for start, end in zip((0, *cuts), (*cuts, None), strict=True):
        parts.append(Plant())
        parts[-1].records = built.records[start:end]
    return parts


class Silence(unittest.TestCase):
    def site(self, *captures):
        site = Site(self, {})
        rotated(site, *captures)
        site.pin = site.call("refresh", {})["snapshot"]
        return site

    def sessions(self, site):
        return len(site.call("query", dict(snapshot=site.pin))["sessions"])

    def test_every_exchange_is_found_whatever_the_pauses_and_the_files(self):
        for seed in range(4):
            built, said = rare(seed)
            expected = [(n, v, "open" if v is None else "verified") for n, v in said]
            self.assertGreater(built.records[-1][0] - built.records[0][0], 10 * HOUR * SECOND)
            rng = random.Random(seed)
            some = sorted(rng.sample(range(1, len(built.records)), 5))
            for cuts, limited in ((), False), ((), True), (some, False), (some, True):
                with self.subTest(seed=seed, cuts=cuts, limited=limited):
                    with small() if limited else nullcontext():
                        site = self.site(*files(built, *cuts))
                        self.assertEqual(told(site), expected)
                    self.assertEqual(self.sessions(site), 2)

    def test_a_packet_that_was_lost_before_a_pause_is_missed(self):
        """Nothing after it is certain, and all before it is."""
        built = Plant().connect("a")
        for n in range(6):
            built.at(1 + 300 * n).read("a", n, 1000 + n, lost=(1,) if n == 2 else ())
        site = self.site(built)
        self.assertEqual(self.sessions(site), 1)
        how = ["verified", "verified", "unresolved", "candidate", "candidate", "candidate"]
        values = [None if n == 2 else 1000 + n for n in range(6)]
        self.assertEqual(told(site), list(zip(range(6), values, how, strict=True)))

    def test_a_new_connection_after_a_pause_takes_nothing_of_the_old_one(self):
        """The same addresses and transaction numbers. The old request stays without a reply."""
        built = Plant().connect("a").exchange("a", "0300010001", None, tid=1)
        built.at(600).connect("a", port=42000, sequence=(90_000_000, 80_000_000))
        built.exchange("a", "0300020001", "03021234", tid=1)
        site = self.site(built)
        self.assertEqual(self.sessions(site), 2)
        # Nobody closed the old one. The program follows it to its last packet and no longer.
        self.assertEqual(told(site), [(1, None, "open"), (2, 0x1234, "verified")])
        (waited,) = site.search(relation="exchanges")["no_reply"]
        self.assertEqual((waited["outcome"], waited["until"]), ("open", "not_followed"))


if __name__ == "__main__":
    unittest.main()
