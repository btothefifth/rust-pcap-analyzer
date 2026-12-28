"""Connections that use the ports of an earlier one, and packets that arrive late or again. The
truth is the list of exchanges that the test made, and which connection made them."""

import itertools
import random
import unittest

from scripts import fixture_builder as build
from tools.tests.captures import ACK, FIN, RST, SECOND, SYN, SYN_ACK, Plant, Site
from tools.tests.test_parts import pages, rotated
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

    def test_a_lost_packet_never_gives_an_answer_to_another_question(self):
        """The numbers of the new connection start where an earlier question and answer of the
        old one did, and the last question of that was not answered. If the recording then loses
        packets of the new one, the rest can look like more of the old one."""
        sure = asked = 0
        for seed in range(40):
            rng = random.Random(seed)
            built, polls = Plant(), rng.randrange(1, 8)
            built.connect("a", port=42000, sequence=(1000, 5000))
            if seed % 4 == 3:
                built.records.clear()
            for n in range(polls):
                built.read("a", n, 1000 + n, tid=n)
            built.exchange("a", f"03{polls:04x}0001", None, tid=polls)
            back = rng.randrange(polls + 1)
            starts = (1000 + 12 * back, 5000 + 11 * back)
            built.connect("a", port=42000, sequence=starts, handshake=False)
            built.send("a", 0, flags=SYN)
            built.send("a", 1, flags=SYN_ACK, lost=rng.random() < 0.3)
            built.send("a", 0, flags=ACK)
            for n in range(100, 100 + rng.randrange(3, 12)):
                lost = tuple(side for side in (0, 1) if rng.random() < 0.1)
                built.read("a", n, 1000 + n, tid=back + n - 100, lost=lost)
            site = Site(self, {})
            rotated(site, *files(built))
            site.pin = site.call("refresh", {})["snapshot"]
            verified = [
                (row["address"], int(row["value"]))
                for row in pages(site)
                if row["association"] == "verified"
            ]
            with self.subTest(seed=seed):
                self.assertEqual([row for row in verified if row[1] != 1000 + row[0]], [])
            sure += sum(row[0] < 100 for row in verified)
            asked += polls if seed % 4 != 3 else 0
        self.assertGreater(sure, asked // 2)

    def test_a_device_that_always_starts_with_the_same_numbers(self):
        """One side or both do, after the old connection was closed or without that, and packets
        get lost. What is not certain is not called so, and nothing is hidden without a word."""
        for seed in range(40):
            rng = random.Random(seed)
            built, said = Plant(), []
            closed, both = seed % 2, seed // 2 % 2
            for n in range(2):
                built.at(20 * n)
                server = 5000 if both else rng.choice((5030, 70_000, 900_000_000)) * n or 5000
                built.connect("a", port=42000, sequence=(1000, server), handshake=False)
                for side, flags in ((0, SYN), (1, SYN_ACK), (0, ACK)):
                    built.send("a", side, flags=flags, lost=n and rng.random() < 0.1)
                for tid in range(rng.randrange(1, 6)):
                    lost = tuple(side for side in (0, 1) if rng.random() < 0.15)
                    built.read("a", len(said), 1000 + len(said), tid=tid, lost=lost)
                    said.append(lost)
                if n == 0 and closed:
                    built.send("a", 1, flags=RST)
            site = Site(self, {})
            rotated(site, *files(built))
            site.pin = site.call("refresh", {})["snapshot"]
            rows = [
                (row["address"], int(row["value"]) - 1000, row["association"])
                for row in pages(site)
            ]
            with self.subTest(seed=seed):
                self.assertEqual([r for r in rows if r[2] == "verified" and r[0] != r[1]], [])
                came = {n for n, lost in enumerate(said) if 1 not in lost}
                if came - {row[1] for row in rows}:
                    coverage = site.search(relation="exchanges")["coverage"]
                    self.assertEqual(coverage, "incomplete")

    def test_first_packets_that_arrive_again_hide_nothing(self):
        """The recording has the opening of the connection, or it began later. An opening that
        was recorded and comes again much later is a new connection of a device that always
        begins with the same number."""
        for whole, copies, before, after in itertools.product(
            (True, False), (1, 2), (0, 1000), (0, 1000)
        ):
            if whole and before:
                continue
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

    def certain(self, built):
        """What is called certain, the values without a question, and if anything is missing."""
        site = Site(self, {})
        rotated(site, *files(built))
        site.pin = site.call("refresh", {})["snapshot"]
        coverage = site.search(relation="exchanges")["coverage"]
        rows = pages(site)
        sure = [(r["address"], int(r["value"])) for r in rows if r["association"] == "verified"]
        return sure, [int(row["value"]) for row in rows if row["address"] is None], coverage

    def test_a_new_connection_whose_first_packet_was_lost(self):
        """It goes on where the old one ended, and that one waits for an answer or not. The answer
        of the server can also be a late copy: the packets do not tell, so nothing after it is
        certain, and the search says that something is missing or shows an answer alone."""
        for waits, back, lost in itertools.product((0, 2), (0, 1), range(4)):
            built = Plant().connect("a", port=42000)
            for n in range(3):
                built.read("a", n, 1000 + n, tid=n)
            for n in range(3, 3 + waits):
                built.exchange("a", f"03{n:04x}0001", None, tid=n)
            client, server = built.connections["a"]["sequence"]
            if waits:
                client -= 12 * back
            built.now += 20 * SECOND
            built.connect("a", port=42000, sequence=(client - 1, server - 1), handshake=False)
            built.send("a", 0, flags=SYN, lost=True)
            built.send("a", 1, flags=SYN_ACK)
            built.send("a", 0, flags=ACK, lost=lost & 1)
            built.read("a", 100, 1100, tid=3, lost=(0, 1) if lost & 2 else (0,))
            for n in range(101, 104):
                built.read("a", n, 1000 + n, tid=n - 97)
            with self.subTest(waits=waits, back=back, lost=lost):
                sure, alone, coverage = self.certain(built)
                self.assertEqual([row for row in sure if row[1] != 1000 + row[0]], [])
                if alone != [1100]:
                    self.assertEqual(coverage, "incomplete")

    def test_an_opening_with_a_question_in_it(self):
        """The first packet can have data. A client that gets no answer sends it again, and a
        device that always starts with the same number begins a new connection with it."""
        ask = [build.modbus_adu(bytes.fromhex(f"03{n:04x}0001"), 0, 1) for n in (0, 100)]
        for again, answered in itertools.product((0.2, 20), (True, False)):
            built = Plant().connect("a", port=42000, handshake=False)
            built.send("a", 0, ask[0], flags=SYN)
            if again > 1:
                built.send("a", 1, flags=SYN_ACK)
                built.send("a", 0, flags=ACK)
                built.now += round(again * SECOND)
                built.connect("a", port=42000)
                built.send("a", 0, ask[1], lost=not answered)
                value = 1100
            else:
                built.now += round(again * SECOND)
                built.records.append((built.now, *built.records[0][1:]))
                built.send("a", 1, flags=SYN_ACK)
                built.send("a", 0, flags=ACK)
                value = 1000
            built.send("a", 1, build.modbus_adu(bytes.fromhex(f"0302{value:04x}"), 0, 1))
            for n in range(101, 104):
                built.read("a", n, 1000 + n)
            with self.subTest(again=again, answered=answered):
                sure, _, coverage = self.certain(built)
                self.assertEqual([row for row in sure if row[1] != 1000 + row[0]], [])
                if again < 1:
                    self.assertEqual((len(sure), coverage), (4, "complete"))
                else:
                    self.assertEqual(coverage, "incomplete")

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
