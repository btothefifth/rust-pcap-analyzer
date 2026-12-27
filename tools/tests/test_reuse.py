"""Connections that use the ports of an earlier one, and packets that arrive late or again. The
truth is the list of exchanges that the test made, and which connection made them."""

import itertools
import random
import unittest

from scripts import fixture_builder as build
from tools.tests.captures import ACK, FIN, RST, SECOND, SYN, Plant, Site
from tools.tests.test_parts import rotated
from tools.tests.test_silence import files, told


class Reuse(unittest.TestCase):
    def polls(self, built, said, count):
        for _ in range(count):
            said.append((len(said), 1000 + len(said)))
            built.read("a", *said[-1])

    def look(self, built, *cuts):
        """What a search tells: the exchanges, how sure they are, if anything is missing, and
        the number of connections."""
        site = Site(self, {})
        rotated(site, *files(built, *cuts))
        site.pin = site.call("refresh", {})["snapshot"]
        rows = told(site)
        coverage = site.search(relation="exchanges")["coverage"]
        sessions = site.call("query", dict(snapshot=site.pin))["sessions"]
        return [row[:2] for row in rows], {row[2] for row in rows}, coverage, len(sessions)

    def test_a_device_that_connects_again_keeps_all_its_messages(self):
        """Its numbers can start anywhere, also within those of the connection before, and that
        one can have ended without a packet that says so."""
        for seed in range(12):
            rng = random.Random(seed)
            built, said = Plant(), []
            starts, count = [1_000_000, 5_000_000], rng.randrange(2, 4)
            for n in range(count):
                built.connect("a", port=42000, sequence=tuple(starts))
                self.polls(built, said, rng.randrange(1, 9))
                came = built.connections["a"]["sequence"]
                if n + 1 < count and rng.randrange(2):
                    built.send("a", 1, flags=RST)
                starts = [
                    rng.choice((start + 5, came[side] - 1, came[side] + 1, came[side] + 3_000_000))
                    for side, start in enumerate(starts)
                ]
            for cuts in ((), sorted(rng.sample(range(1, len(built.records)), 2))):
                with self.subTest(seed=seed, cuts=cuts):
                    expected = said, {"verified"}, "complete", count
                    self.assertEqual(self.look(built, *cuts), expected)

    def test_first_packets_that_arrive_again_hide_nothing(self):
        """The recording has the opening of the connection, or it began later."""
        for whole, copies, before, after in itertools.product(
            (True, False), (1, 2), (0, 1000), (0, 1000)
        ):
            built, said = Plant().connect("a"), []
            self.polls(built, said, 3)
            opening = built.records[:3]
            if not whole:
                del built.records[:3]
            built.now += before * SECOND
            for _, raw, size in opening[:copies]:
                built.records.append((built.now, raw, size))
                built.now += 1_000_000
            built.now += after * SECOND
            self.polls(built, said, 4)
            with self.subTest(whole=whole, copies=copies, before=before, after=after):
                found, how, coverage, _ = self.look(built)
                sure = {"verified" if whole else "candidate"}
                self.assertEqual((found, how, coverage), (said, sure, "complete"))

    def test_a_late_packet_of_the_connection_before_is_in_neither(self):
        """The new connection can have sent it too. Its bytes answer nothing in either."""
        built, said = Plant().connect("a", port=42000), []
        self.polls(built, said, 5)
        late = built.records[-1]
        built.send("a", 1, flags=RST)
        built.connect("a", port=42000, sequence=(1005, 5005))
        self.polls(built, said, 6)
        built.records.append((built.now, *late[1:]))
        built.now += 1_000_000
        self.polls(built, said, 2)
        found, how, coverage, sessions = self.look(built)
        self.assertEqual((found, coverage, sessions), (said, "incomplete", 2))
        self.assertLessEqual(how, {"verified", "candidate"})

    def test_a_sign_of_life_before_the_first_question_is_nothing_that_is_missing(self):
        for byte in (b"\x00", b"\x01"):
            for answered in (True, False):
                built, said = Plant().connect("a"), []
                built.connections["a"]["sequence"][0] -= 1
                built.send("a", 0, byte, flags=ACK)
                if answered:
                    built.send("a", 1, flags=ACK)
                self.polls(built, said, 3)
                with self.subTest(byte=byte, answered=answered):
                    self.assertEqual(self.look(built), (said, {"verified"}, "complete", 1))

    def test_an_opening_that_nobody_accepts_ends_nothing(self):
        """The server answers it as the old connection, refuses it, or says nothing."""
        for answer, before, after in itertools.product(
            ("old", "refused", None), (0, 5000), (0, 5000)
        ):
            built, said = Plant().connect("a", port=42000), []
            self.polls(built, said, 2)
            said.append((2, 777))
            built.send("a", 0, build.modbus_adu(bytes.fromhex("0300020001"), 9, 1))
            numbers = built.connections["a"]["sequence"]
            built.now += before * SECOND
            built.connections["a"]["sequence"] = [700_000_000, 0]
            built.send("a", 0, flags=SYN)
            if answer == "refused":
                built.send("a", 1, flags=RST | ACK)
            built.connections["a"]["sequence"] = numbers
            if answer == "old":
                built.send("a", 1, flags=ACK)
            built.now += after * SECOND
            built.send("a", 1, build.modbus_adu(bytes.fromhex("0302") + (777).to_bytes(2), 9, 1))
            self.polls(built, said, 2)
            with self.subTest(answer=answer, before=before, after=after):
                found, how, coverage, _ = self.look(built)
                self.assertEqual((found, how, coverage), (said, {"verified"}, "complete"))

    def test_the_last_byte_of_a_connection_is_missed_with_and_without_its_end(self):
        """No message of a protocol that is decoded here ends one byte earlier. The byte number of
        the closing packet alone would not tell: it can be the one of a byte or of the end."""
        for last, end in itertools.product((True, False), ("seen", "lost", "acknowledged")):
            built, said = Plant().connect("a"), []
            self.polls(built, said, 2)
            built.send("a", 0, build.modbus_adu(bytes.fromhex("0300020001"), 9, 1))
            reply = build.modbus_adu(bytes.fromhex("030203ea"), 9, 1)
            built.send("a", 1, reply[:-1])
            built.send("a", 1, reply[-1:], lost=not last)
            built.send("a", 1, flags=FIN, lost=end != "seen")
            if end != "lost":
                built.send("a", 0, flags=ACK)
            with self.subTest(last=last, end=end):
                found, how, coverage, _ = self.look(built)
                if last:
                    said.append((2, 0x03EA))
                    self.assertEqual((found, how, coverage), (said, {"verified"}, "complete"))
                else:
                    said.append((2, None))
                    how.remove("ambiguous")
                    self.assertEqual((found, how, coverage), (said, {"verified"}, "incomplete"))


if __name__ == "__main__":
    unittest.main()
