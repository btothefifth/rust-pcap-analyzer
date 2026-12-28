"""The independent list of what a recorder wrote, and what counts as a difference from it."""

import collections
import copy
import hashlib
import json
import os
import struct
import tempfile
import threading
import time
import unittest
from argparse import Namespace
from pathlib import Path
from unittest.mock import patch

from scripts import fixture_builder as build
from scripts import qualify_recorder, recorder_ledger, recorder_sessions, recorder_traffic
from scripts.recorder_book import RECORD, UNTIMED, Record
from scripts.recorder_ledger import File, Held, Survey
from scripts.recorder_wire import Wire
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


def follow(site, searchable=None):
    """Follow the recorder of a site until everything is imported and decoded."""
    for _ in range(30):
        report = site.workspace.follow(dict(path="tap.json"))
        if searchable is not None and report["snapshot"]:
            searchable.setdefault(report["snapshot"], time.monotonic())
        if qualify_recorder.state(report):
            return report
    raise AssertionError(report)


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

    def noted(self, raw):
        """The records of a file as the check reads them itself."""
        with tempfile.TemporaryDirectory() as folder:
            path, noted = Path(folder, "a"), []
            path.write_bytes(raw)
            recorder_ledger.survey(path, noted.append)
        found = [Record(*RECORD.unpack(one)) for one in noted]
        for one in found:
            told = raw[one.offset : one.offset + one.length]
            self.assertEqual(hashlib.sha256(told).digest(), one.sha256)
        return [(one.time, one.kept, one.size) for one in found]

    def test_the_records_of_a_file(self):
        plant = Plant(start=BEGIN).connect("a")
        plant.send("a", 1, bytes(500), snap=100)
        first, *_, last = self.noted(plant.pcap())
        self.assertEqual((first, last), ((BEGIN, 54, 54), (BEGIN + 3_000_000, 100, 554)))
        seconds = BEGIN // SECOND
        # The clock of a file has a unit, and of a PCAPNG file one for each interface.
        for magic, unit in (("a1b2c3d4", 1000), ("a1b23c4d", 1)):
            head = bytes.fromhex(magic) + struct.pack(">HHIIII", 2, 4, 0, 0, 99, 1)
            raw = head + struct.pack(">IIII", seconds, 7, 1, 2) + b"a"
            self.assertEqual(self.noted(raw), [(BEGIN + 7 * unit, 1, 2)])
        section = block(0x0A0D0D0A, bytes.fromhex("4d3c2b1a01000000") + b"\xff" * 8)
        interface = struct.pack("<HHI", 1, 0, 99)
        for name, options, steps, expected in (
            ("microseconds", b"", seconds * 10**6 + 7, BEGIN + 7000),
            ("nanoseconds", option(9, b"\x09"), BEGIN + 7, BEGIN + 7),
            ("a power of two", option(9, b"\x8a"), seconds * 1024 + 512, BEGIN + SECOND // 2),
            ("no whole nanosecond", option(9, b"\x8b"), seconds * 2048 + 1, UNTIMED),
            (
                "from another beginning",
                option(9, b"\x09") + option(14, struct.pack("<q", seconds)),
                7,
                BEGIN + 7,
            ),
        ):
            with self.subTest(name):
                packet = struct.pack("<IIIII", 0, steps >> 32, steps & 0xFFFFFFFF, 1, 2) + b"a"
                raw = section + block(1, interface + options) + block(6, packet + bytes(3))
                self.assertEqual(self.noted(raw), [(expected, 1, 2)])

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

    def test_the_lists_do_not_outgrow_their_room(self):
        """What has no list any more is not compared, and nobody says that it is right."""
        lists = self.root / "lists"
        lists.mkdir()
        (self.root / "tap.json").write_text(described())
        self.write("1.pcap", "2.pcap", "3.pcap")
        size = 3 * RECORD.size
        found = recorder_ledger.Inventory(
            self.root, recorders.load(self.root, "tap.json"), lists, 2 * size + 1
        )
        found.start()
        there, _ = found.files(time.monotonic() + 1)
        self.assertEqual({file.survey.packets for file in there.values()}, {3})
        self.assertEqual([found.records(n) is None for n in (1, 2, 3)], [False, False, True])
        self.assertEqual(sum(path.stat().st_size for path in lists.iterdir()), 2 * size)

    def test_a_file_that_is_larger_than_the_room(self):
        """It is read, and has no half of a list. One after it can still have a whole one."""
        lists = self.root / "lists"
        lists.mkdir()
        (self.root / "tap.json").write_text(described())
        self.write("1.pcap", "2.pcap")
        large = self.raw + self.raw[24:]
        (self.root / "1.pcap").write_bytes(large)
        room = 3 * RECORD.size
        recorder = recorders.load(self.root, "tap.json")
        found = recorder_ledger.Inventory(self.root, recorder, lists, room)
        found.start()
        there, _ = found.files(time.monotonic() + 1)
        self.assertEqual({n: file.survey.packets for n, file in there.items()}, {1: 6, 2: 3})
        self.assertIsNone(found.records(1))
        self.assertEqual(len([*found.records(2)]), 3)
        self.assertEqual([path.stat().st_size for path in lists.iterdir()], [room])

    def test_an_inventory_that_gives_up(self):
        """It ends with the file that it reads, and leaves the others alone."""
        reading, free, survey = threading.Event(), threading.Event(), recorder_ledger.survey

        def slow(path):
            reading.set()
            free.wait(10)
            return survey(path)

        with patch.object(recorder_ledger, "survey", slow):
            found = self.inventory()
            self.write("1.pcap", "2.pcap", "3.pcap")
            found.look()
            self.assertTrue(reading.wait(10))
            threading.Timer(0.2, free.set).start()
            found.give_up()
        self.assertFalse(found.is_alive())
        self.assertEqual(len(found.surveys), 1)
        found.give_up()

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


class Lists(unittest.TestCase):
    """Records and sessions, held against the list of the writer."""

    ENDS = {n: ("tcp", frozenset({("192.0.2.1", 42000 + n), ("192.0.2.2", 502)})) for n in (1, 2)}

    def setUp(self):
        self.written = [
            Record(24 + 100 * n, 100, BEGIN + n, 84, 90, 1 + n % 2, bytes([n]) * 32)
            for n in range(4)
        ]
        self.held = Held(
            *(1, survey("sha 1", 4), [1, 2, 3, 4]),
            [(n, r.offset, r.length, r.sha256) for n, r in enumerate(self.written, 1)],
            self.written[:],
            [self.ends(record) for record in self.written],
            collections.Counter(),
        )

    def ends(self, record):
        return self.ENDS[record.connection]

    def records(self, held, noted=lambda place: None):
        found = recorder_ledger.Records(noted, self.ENDS)
        found.add(held)
        return {name: n for name, n in found.counts.items() if n}

    def compare(self, held):
        return self.records(held, lambda place: iter(self.written))

    def test_every_record_as_it_was(self):
        self.assertEqual(self.compare(self.held), dict(compared=4))
        # Nobody has a list of this file, for example because the recorder removed it.
        self.assertEqual(self.records(self.held), dict(not_compared=4))

    def test_one_record_that_is_another(self):
        for name, change in (
            ("other_time", dict(time=BEGIN + 9)),
            ("other_time", dict(time=UNTIMED)),
            ("other_length", dict(kept=83)),
            ("other_length", dict(size=91)),
            ("other_bytes", dict(sha256=bytes(32))),
        ):
            with self.subTest(name, change=change):
                records = self.written[:]
                records[2] = records[2]._replace(**change)
                found = self.compare(self.held._replace(records=records))
                self.assertEqual(found, {"compared": 4, name: 1})

    def test_an_index_that_points_elsewhere(self):
        first, second, *rest = self.held.index
        n, at, length, sha = second
        for name, entries, wrong in (
            ("place", [first, (n, at + 1, length, sha)], dict(other_place=1)),
            ("length", [first, (n, at, length - 1, sha)], dict(other_place=1)),
            ("digest", [first, (n, at, length, first[3])], dict(other_bytes=1)),
            ("missing", [first], dict(other_place=1, other_bytes=1)),
            ("twice", [first, second, second], dict(other_place=1)),
            ("too many", [first, second, (5, *second[1:])], dict(other_place=1)),
            # One is lost and another one is there twice.
            ("both", [first, first], dict(other_place=2, other_bytes=1)),
        ):
            with self.subTest(name):
                found = self.compare(self.held._replace(index=[*entries, *rest]))
                self.assertEqual(found, dict(compared=4) | wrong)

    def test_a_packet_in_the_session_of_another(self):
        ends = self.held.ends[:]
        ends[0], ends[1] = ends[1], ends[0]
        found = self.compare(self.held._replace(ends=ends))
        self.assertEqual(found, dict(compared=4, other_session=2))
        # In no session is not in the wrong one. `compare_files` asks for the reason.
        found = self.compare(self.held._replace(ends=[None, *self.held.ends[1:]]))
        self.assertEqual(found, dict(compared=4))
        for reason, count in ((None, 1), ("fragment", 0)):
            held = self.held._replace(alone=collections.Counter({reason: 1}))
            _, packets = recorder_ledger.compare_files({1: File(survey("sha 1", 4), 0.0)}, [held])
            self.assertEqual(packets["without_a_reason"], count)


class Followed(unittest.TestCase):
    """A real workspace that follows files, and the list of what was written."""

    def setUp(self):
        spec = [
            dict(kind="modbus", connections=2, per_second=10),
            dict(kind="short", connections=5, per_second=5),
        ]
        traffic = recorder_traffic.Traffic(dict(traffic=spec, vlans=[7]), 1, BEGIN)
        self.raw, self.records, self.connections = [], {}, []
        for n in (1, 2, 3):
            self.raw.append(traffic.until(BEGIN + n * 2 * SECOND, last=n == 3)[0])
            self.records[n] = [*map(Record._make, RECORD.iter_unpack(traffic.records))]
            self.connections += traffic.ended
        self.site = Site(self, {}, max_bytes=1 << 30)
        (self.site.sources / "tap.json").write_text(
            described(first=1, missing_after=1, decode=[502])
        )
        self.recorder = recorders.load(self.site.sources, "tap.json")
        self.given, self.searchable = {}, {}

    def write(self, *numbers):
        for n in numbers:
            path = self.site.sources / f"{n}.pcap"
            path.write_bytes(self.raw[n - 1])
            self.given[n] = File(recorder_ledger.survey(path), time.monotonic())

    def follow(self):
        return follow(self.site, self.searchable)

    def compare(self, report):
        repo = self.site.workspace.repo
        _, inputs = repo.open_snapshot(repo.load(), report["snapshot"])
        held = list(recorder_ledger.held(repo, inputs, self.recorder))
        return held, *recorder_ledger.compare_files(self.given, held)

    def test_a_file_that_comes_after_later_ones(self):
        self.write(1, 3)
        report = self.follow()
        self.assertEqual(report["searchable_through"], 3)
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

    def test_the_records_and_sessions_are_those_of_the_writer(self):
        self.write(1, 2, 3)
        report = self.follow()
        held, _, _ = self.compare(report)
        ends = {one.number: (one.transport, frozenset(one.ends)) for one in self.connections}
        records = recorder_ledger.Records(self.records.get, ends)
        for one in held:
            records.add(one)
        total = sum(map(len, self.records.values()))
        self.assertEqual({k: n for k, n in records.counts.items() if n}, dict(compared=total))

        rows = qualify_recorder.every_session(self.site.call, report["snapshot"])
        site = recorder_sessions.Site(report["snapshot"], "tap", Wire(vlans=[7]).scope)
        found = recorder_sessions.compare(self.connections, rows, site)
        self.assertEqual((found["right"], found["held"]), (len(self.connections),) * 2)
        repo = self.site.workspace.repo
        _, inputs = repo.open_snapshot(repo.load(), report["snapshot"])
        places = recorder_ledger.places(inputs, self.recorder)

        def back(change=lambda operation, answer: answer):
            """What the public list of packets gives, with one thing changed."""

            def call(operation, request):
                return change(operation, copy.deepcopy(self.site.call(operation, request)))

            found = recorder_ledger.given_back(
                call, report["snapshot"], rows, places, self.records.get, ends
            )
            return {name: n for name, n in found.items() if n and name != "pages"}

        right = dict(all_pages=True, compared=total)
        self.assertEqual(back(), right)
        with patch.object(recorder_ledger, "PAGES", 3):
            some = back()
        self.assertNotIn("all_pages", some)
        self.assertLess(some["compared"], total)
        for name, value in (
            ("timestamp_ns", "1"),
            ("timestamp_ns", None),
            ("captured_bytes", 1),
            ("original_bytes", 1),
            ("record_sha256", "00"),
        ):
            wrong = dict(timestamp_ns="other_time", record_sha256="other_bytes")
            seen = []

            def change(_operation, answer, name=name, value=value, seen=seen):
                if not seen:
                    seen.append(answer["packets"][0].update({name: value}))
                return answer

            with self.subTest(name, value=value):
                self.assertEqual(back(change), right | {wrong.get(name, "other_length"): 1})

        def lose(_operation, answer):
            """The second packet is the first one again, and the last one is not there."""
            if len(answer["packets"]) > 8:
                answer["packets"][1] = answer["packets"][0]
                answer["packets"].pop()
            return answer

        found = back(lose)
        self.assertGreater(found["missing"], 0)
        self.assertEqual(found["repeated"], found["missing"])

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
