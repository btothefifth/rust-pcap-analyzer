"""The independent list of what a recorder wrote, and what counts as a difference from it."""

import hashlib
import json
import os
import struct
import tempfile
import time
import unittest
from argparse import Namespace
from pathlib import Path

from scripts import fixture_builder as build
from scripts import qualify_recorder, recorder_ledger, recorder_traffic
from scripts.recorder_ledger import File, Found, Held, Poll, Survey
from tools.desktop.investigation import recorder as recorders
from tools.tests.captures import SECOND, Plant, Site

BEGIN = 1_800_000_000 * SECOND


def described(**changed):
    common = dict(schema=recorders.SCHEMA, capture_point="tap", recording="a", files="{n}.pcap")
    return json.dumps(common | dict(sealed="renamed") | changed)


def block(kind, body):
    size = struct.pack("<I", 12 + len(body))
    return struct.pack("<I", kind) + size + body + size


def option(code, value):
    return struct.pack("<HH", code, len(value)) + value + bytes(-len(value) % 4)


class Reader(unittest.TestCase):
    def survey(self, raw):
        with tempfile.TemporaryDirectory() as folder:
            path = Path(folder, "a")
            path.write_bytes(raw)
            found = recorder_ledger.survey(path)
        self.assertEqual((found.bytes, found.sha256), (len(raw), hashlib.sha256(raw).hexdigest()))
        return found[2:]

    def test_a_classic_file(self):
        plant = Plant().connect("a").read("a", 100, 1)
        plant.send("a", 1, bytes(500), snap=100)
        raw = plant.pcap()
        self.assertEqual(self.survey(raw), (6, 1, None))
        for damaged in (raw[:-1], raw[:-100], raw[:30], b"", b"something else"):
            self.assertEqual(self.survey(damaged), (None, None, None))

    def test_a_next_generation_file(self):
        def statistics(*counts):
            options = b"".join(
                option(code, n.to_bytes(8, "little"))
                for code, n in zip((4, 5, 7), counts, strict=True)
            )
            return block(5, struct.pack("<III", 0, 0, 0) + options)

        packet = struct.pack("<IIIII", 0, 0, 0, 60, 1500) + bytes(60)
        interface = struct.pack("<HHI", 1, 0, 60)
        raw = b"".join(
            (
                block(0x0A0D0D0A, bytes.fromhex("4d3c2b1a01000000") + b"\xff" * 8),
                block(1, interface + option(2, b"eth0")),
                block(1, interface + option(2, b"eth0")),
                block(6, packet),
                statistics(10, 1, 2),
                block(3, struct.pack("<I", 60) + bytes(60)),
                block(3, struct.pack("<I", 61) + bytes(60)),
                # The counts go on, so they are not added to the ones before.
                statistics(20, 3, 4),
            )
        )
        self.assertEqual(self.survey(raw), (3, 2, (((1, b"eth0", 0), 3, 4),)))
        self.assertEqual(self.survey(raw[:-4]), (None, None, None))
        # Counts of an interface that the file does not have.
        unknown = block(5, struct.pack("<III", 2, 0, 0) + option(5, bytes(8)))
        self.assertEqual(self.survey(raw + unknown), (None, None, None))

    def test_what_a_recorder_lost(self):
        a, b = (1, b"eth0", 0), (1, b"eth0", 1)
        for name, files, lost in (
            ("nothing is said", [None, None], None),
            ("none", [[(a, 0, None)]], 0),
            ("the last word has all", [[(a, 3, None)], [(a, 9, None)]], 9),
            ("a file that says nothing", [[(a, 3, None)], None], 3),
            ("one packet can be in both", [[(a, 7, 4)]], 7),
            ("two interfaces", [[(a, 7, 4), (b, 1, None)]], 8),
            ("a restart", [[(a, 4000, 0)], [(a, 5000, 0)], [(a, 0, 0)]], 5000),
            ("two restarts", [[(a, 5, 0)], [(a, 2, 0)], [(a, 1, 1)]], 8),
            ("another count", [[(a, 5, None)], [(a, None, 2)]], 5),
            ("a restart in one file", [[(a, 5, None), (a, 1, None)]], 6),
        ):
            with self.subTest(name):
                files = {
                    n: File(Survey(1, "", 1, 0, found and tuple(found)), 0.0)
                    for n, found in enumerate(files)
                }
                self.assertEqual(recorder_ledger.dropped(files), lost)
                # Not the order in which they were read, but that of the recording.
                files = dict(sorted(files.items(), reverse=True)) | {99: File(None, 0.0)}
                self.assertEqual(recorder_ledger.dropped(files), lost)


class Folder(unittest.TestCase):
    def setUp(self):
        folder = tempfile.TemporaryDirectory()
        self.addCleanup(folder.cleanup)
        self.root = Path(folder.name)
        self.raw = Plant().connect("a").pcap()

    def inventory(self, *names, **changed):
        (self.root / "tap.json").write_text(described(**changed))
        found = recorder_ledger.Inventory(self.root, recorders.load(self.root, "tap.json"))
        found.start()
        self.write(*names)
        return found

    def write(self, *names):
        for name in names:
            (self.root / name).write_bytes(self.raw)

    def test_only_finished_files_count(self):
        for sealed, names, places in (
            ("renamed", ("1.pcap", "2.pcap", "3.part"), {1, 2}),
            ("next_file", ("1.pcap", "2.pcap"), {1}),
            ("sha256", ("1.pcap", "2.pcap", "1.pcap.sha256"), {1}),
        ):
            with self.subTest(sealed):
                for path in self.root.iterdir():
                    path.unlink()
                there, later = self.inventory(*names, sealed=sealed).files(time.monotonic() + 1)
                self.assertEqual((there.keys(), later), (places, set()))
                self.assertEqual({found.survey.packets for found in there.values()}, {3})

    def test_gaps_and_files_after_the_end(self):
        found = self.inventory("1.pcap", "4.pcap")
        found.look()
        end = time.monotonic()
        self.write("6.pcap")
        there, later = found.files(end)
        self.assertEqual((there.keys(), later, found.gaps()), ({1, 4}, {6}, 3))
        # A wait begins before the file was there, and never after.
        self.assertTrue(all(file.since <= found.seen[1] <= end for file in there.values()))

    def test_names_without_a_number_do_not_show_a_gap(self):
        found = self.inventory("a_0900.pcap", "a_1100.pcap", files="a_*.pcap")
        there, _ = found.files(time.monotonic() + 1)
        self.assertEqual((len(there), found.gaps()), (2, None))

    def test_files_that_were_there_before_did_not_come(self):
        found = self.inventory("1.pcap", "2.pcap")
        begin = time.monotonic()
        found.look()
        self.write("3.pcap")
        found.look(again=True)
        end = time.monotonic()
        self.write("4.pcap")
        found.files(end)
        self.assertEqual(found.came(begin, end), 1)

    def test_a_file_that_is_gone_was_not_read(self):
        found = self.inventory("1.pcap")
        found.names.put((2, "2.pcap"))
        found.since[2] = found.seen[2] = found.before
        there, _ = found.files(time.monotonic() + 1)
        self.assertIsNone(there[2].survey)


def survey(name, packets):
    return Survey(100, name, packets, 0, None)


class Files(unittest.TestCase):
    """The totals of each case here are right or look like it."""

    given = {n: File(survey(f"sha {n}", 5), 0.0) for n in (1, 2)}

    def compare(self, *held, given=None, **options):
        held = [Held(place, survey(sha, 5), list(frames)) for place, sha, frames in held]
        files, packets = recorder_ledger.compare_files(given or self.given, held, **options)
        return {k: n for counts in (files, packets) for k, n in counts.items() if n}

    def test_everything_once(self):
        found = self.compare((1, "sha 1", range(1, 6)), (2, "sha 2", (5, 4, 3, 2, 1)))
        self.assertEqual(found, dict(written=10, held=10))

    def test_one_packet_is_lost_and_another_doubled(self):
        found = self.compare((1, "sha 1", (1, 2, 2, 4, 5)), (2, "sha 2", range(1, 6)))
        self.assertEqual(found, dict(written=10, held=10, missing=1, repeated=1))

    def test_one_file_has_a_packet_of_the_other(self):
        found = self.compare((1, "sha 1", range(1, 7)), (2, "sha 2", range(1, 5)))
        self.assertEqual(found, dict(written=10, held=10, missing=1, unexpected=1))

    def test_one_file_twice_instead_of_two(self):
        files, packets = recorder_ledger.compare_files(
            self.given, [Held(1, survey("sha 1", 5), [1, 2, 3, 4, 5])] * 2
        )
        self.assertEqual((files["held"], files["missing"], files["duplicated"]), (2, 1, 1))
        self.assertEqual((packets["held"], packets["missing"]), (10, 5))
        # The same file under a number that the recorder never gave.
        found = self.compare((1, "sha 1", range(1, 6)), (3, "sha 2", range(1, 6)))
        self.assertEqual((found["duplicated"], found["unexpected"]), (1, 5))

    def test_other_bytes_under_the_same_name(self):
        files, _ = recorder_ledger.compare_files(
            self.given, [Held(n, survey("sha 1", 5), [1, 2, 3, 4, 5]) for n in (1, 2)]
        )
        self.assertEqual((files["held"], files["changed"]), (2, 1))

    def test_what_nobody_could_read_is_not_compared(self):
        given = {1: File(None, 0.0)}
        files, _ = recorder_ledger.compare_files(given, [Held(1, survey("sha 1", 5), [1] * 5)])
        self.assertEqual((files["unread"], files["changed"]), (1, 0))

    def test_a_wait_ends_with_the_file_itself(self):
        given = {1: File(survey("sha 1", 5), 20.0), 2: File(survey("sha 2", 5), 10.0)}
        # File 2 was there first. The highest number was then 2, and file 1 had not even come.
        found = recorder_ledger.waits(given, {(2, "sha 2"): 11.0, (1, "sha 1"): 23.0})
        self.assertEqual(found, ([3.0, 1.0], 0))
        # Nothing else than these bytes ends it.
        found = recorder_ledger.waits(given, {(2, "sha 2"): 11.0, (1, "sha 9"): 23.0})
        self.assertEqual(found, ([1.0], 1))


class Polls(unittest.TestCase):
    def setUp(self):
        self.polls = [self.poll(n) for n in range(4)]

    def poll(self, n):
        ends = "192.0.2.1", 42000, "192.0.2.2", 502
        return Poll(1000 * n, 1000 * n + 1, *ends, 1, n, 3, 100, (n, n + 1))

    def found(self, poll, **changed):
        return Found(poll.key, "answered", poll.response, poll.values, True)._replace(**changed)

    def compare(self, found, came=lambda _poll: (True, True)):
        counts = recorder_ledger.compare_polls([(p, *came(p)) for p in self.polls], found)
        self.assertEqual(counts.pop("asked"), 4)
        return {name: n for name, n in counts.items() if n}

    def test_each_kind_of_difference_has_its_own_count(self):
        first, second, *rest = map(self.found, self.polls)
        swapped = first._replace(response=second.response), second._replace(response=first.response)
        other = first._replace(key=(*first.key[:8], 1, first.key[9]))
        for name, found, expected in (
            ("right", [first, second], dict(right=4)),
            # Four were asked and four are found.
            ("compensated", [first, first], dict(right=3, missing=1, duplicated=1)),
            ("pairs", swapped, dict(right=2, wrong_pair=2)),
            ("value", [first, second._replace(values=(1, 3))], dict(right=3, wrong_value=1)),
            ("quantity", [other, second], dict(right=3, missing=1, unexpected=1)),
            (
                "uncertain",
                [first, second._replace(sure=False)],
                dict(right=3, uncertain=1, uncertain_without_a_loss=1),
            ),
        ):
            with self.subTest(name):
                self.assertEqual(self.compare([*found, *rest]), dict(answered=4) | expected)
        unanswered = first._replace(outcome="unanswered", response=None, values=())
        found = self.compare([unanswered, second, *rest])
        self.assertEqual(found, dict(answered=3, right=3, missing=1))

    def test_a_late_reply_has_a_row_of_its_own(self):
        first, *rest = map(self.found, self.polls)
        request = first._replace(outcome="answered_later", response=None, values=())
        self.assertEqual(self.compare([request, first, *rest]), dict(answered=4, right=4))
        wrong = first._replace(values=(9,))
        found = self.compare([request, wrong, *rest])
        self.assertEqual(found, dict(answered=4, right=3, wrong_value=1))
        self.assertEqual(self.compare([request, request, first, *rest])["duplicated"], 2)
        # The part with the reply can lack the request. Then nobody holds them together.
        key = (*first.key[:7], None, None, None)
        reply = first._replace(key=key, outcome="asked_earlier", values=())
        one = dict(answered=3, right=3, uncertain=1, uncertain_without_a_loss=1)
        self.assertEqual(self.compare([request, reply, *rest]), one)
        other = reply._replace(response=first.response + 1)
        self.assertEqual(self.compare([request, other, *rest]), one | dict(unexpected=1))

    def test_what_was_lost_on_purpose_is_told_apart(self):
        first, second, third, last = map(self.found, self.polls)
        third = third._replace(sure=False)

        def came(poll):
            return (poll.transaction != 1,) * 2

        found = self.compare([first, third, last], came)
        self.assertEqual(found, dict(answered=3, right=2, uncertain=1, lost_on_purpose=1))
        # A poll before the gap has no such excuse, and one that was lost cannot be there.
        found = self.compare([first._replace(sure=False), second, third, last], came)
        self.assertEqual(found["uncertain_without_a_loss"], 1)
        self.assertEqual(found["wrong_pair"], 1)

    def test_half_a_poll_at_the_edge_of_a_lost_file(self):
        first, _second, *rest = map(self.found, self.polls)
        poll = self.polls[1]
        alone = first._replace(
            key=(*poll[2:7], poll.transaction, 3, None, None, None),
            outcome="unresolved",
            response=poll.response,
        )
        found = self.compare([first, alone, *rest], lambda p: (p.transaction != 1, True))
        self.assertEqual(found, dict(answered=3, right=3, lost_on_purpose=1))

    def test_another_connection_has_no_excuse(self):
        self.polls[3] = self.polls[3]._replace(client_port=42001)
        *rest, _second, last = map(self.found, self.polls)
        last = last._replace(sure=False)
        found = self.compare([*rest, last], lambda p: (p.transaction != 2,) * 2)
        self.assertEqual(found["uncertain_without_a_loss"], 1)


class Followed(unittest.TestCase):
    """A real workspace that follows files, and the list of what was written."""

    def setUp(self):
        spec = [
            dict(kind="modbus", connections=2, per_second=10),
            dict(kind="short", connections=5, per_second=5),
        ]
        traffic = recorder_traffic.Traffic(dict(traffic=spec, vlans=[7]), 1, BEGIN)
        self.ends = [BEGIN + n * 2 * SECOND for n in (1, 2, 3)]
        self.raw = [traffic.until(end, last=end == self.ends[-1])[0] for end in self.ends]
        self.site = Site(self, {}, max_bytes=1 << 30)
        (self.site.sources / "tap.json").write_text(
            described(first=1, missing_after=1, decode=[502])
        )
        self.recorder = recorders.load(self.site.sources, "tap.json")
        self.ledger = self.site.root / "polls.jsonl"
        self.ledger.write_text("".join(json.dumps(poll) + "\n" for poll in traffic.polls()))
        self.given, self.searchable = {}, {}

    def write(self, *numbers):
        for n in numbers:
            path = self.site.sources / f"{n}.pcap"
            path.write_bytes(self.raw[n - 1])
            self.given[n] = File(recorder_ledger.survey(path), time.monotonic())

    def follow(self):
        for _ in range(30):
            report = self.site.workspace.follow(dict(path="tap.json"))
            if report["snapshot"]:
                self.searchable.setdefault(report["snapshot"], time.monotonic())
            if qualify_recorder.state(report):
                return report
        self.fail(report)

    def compare(self, report):
        repo = self.site.workspace.repo
        _, inputs = repo.open_snapshot(repo.load(), report["snapshot"])
        held = list(recorder_ledger.held(repo, inputs, self.recorder))
        return held, *recorder_ledger.compare_files(self.given, held)

    def found(self, report, lost=()):
        asked = recorder_ledger.asked(self.ledger, self.ends, lost)
        found, count, _ = recorder_ledger.search(
            self.site.workspace, report["decoded_snapshot"], asked, [502]
        )
        counts = recorder_ledger.compare_polls(asked, found)
        self.assertEqual(counts["answered"], count)
        return asked, found, {name: n for name, n in counts.items() if n}

    def test_a_file_that_comes_after_later_ones(self):
        self.write(1, 3)
        report = self.follow()
        self.assertEqual(report["searchable_through"], 3)
        _, _, counts = self.found(report, lost={2})
        self.assertNotIn("missing", counts)
        self.assertNotIn("unexpected", counts)
        self.assertGreater(counts["lost_on_purpose"], 0)
        time.sleep(0.05)
        self.write(2)
        report = self.follow()
        manifest = self.site.workspace.repo.load()
        arrived = recorder_ledger.arrivals(
            self.site.workspace.repo, manifest, self.recorder, self.searchable
        )
        waits, never = recorder_ledger.waits(self.given, arrived)
        self.assertEqual((len(waits), never), (3, 0))
        self.assertGreater(min(waits), 0)
        _, files, packets = self.compare(report)
        self.assertEqual((files["held"], files["missing"], packets["missing"]), (3, 0, 0))

        asked, found, counts = self.found(report)
        self.assertEqual(counts, dict(asked=len(asked), answered=len(asked), right=len(asked)))
        # The list is that of the writer, so another value in it is a difference.
        poll = asked[0][0]
        asked[0] = poll._replace(values=(9, 9, 9, 9)), True, True
        self.assertEqual(recorder_ledger.compare_polls(asked, found)["wrong_value"], 1)

    def test_the_files_and_packets_are_compared_one_by_one(self):
        self.write(1, 2, 3)
        held, files, packets = self.compare(self.follow())
        self.assertEqual((files["written"], files["held"]), (3, 3))
        self.assertEqual(packets["written"], packets["held"])
        self.assertEqual({one.place for one in held}, {1, 2, 3})
        for one in held:
            self.assertEqual(sorted(one.frames), list(range(1, one.survey.packets + 1)))
        # Now the last file has a record more at its end, and nobody imported that.
        with (self.site.sources / "3.pcap").open("ab") as capture:
            capture.write(struct.pack("<IIII", 0, 0, 1, 1) + b"a")
        path = self.site.sources / "3.pcap"
        self.given[3] = File(recorder_ledger.survey(path), 0.0)
        files, packets = recorder_ledger.compare_files(self.given, held)
        self.assertEqual((files["changed"], packets["missing"]), (1, 1))

    def test_more_packets_in_no_session_than_one_page_has(self):
        plant = Plant().connect("a")
        for n in range(250):
            plant.frame(build.ethernet(struct.pack("!I", n) + os.urandom(24), 0x0806))
        self.raw[0] = plant.pcap()
        self.write(1)
        report = self.follow()
        server = Namespace(ask=lambda operation, **request: self.site.call(operation, request))
        lists = qualify_recorder.counted(server, report["snapshot"])
        self.assertEqual(lists, dict(sessions=1, packets_in_sessions=3, packets_in_none=250))
        _, _, packets = self.compare(report)
        self.assertEqual((packets["held"], packets["missing"]), (253, 0))


if __name__ == "__main__":
    unittest.main()
