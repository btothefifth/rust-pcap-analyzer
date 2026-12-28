"""Follow a recorder: what counts as a finished file, what is missing, refused or late, and
how somebody else can use the workspace meanwhile."""

import errno
import hashlib
import io
import json
import os
import shutil
import signal
import sqlite3
import struct
import subprocess
import sys
import threading
import time
import unittest
from contextlib import closing, redirect_stderr
from unittest.mock import patch

from scripts import make_fixtures as pcapng
from scripts import recorder_ledger
from tools.desktop import backup
from tools.desktop import workspace as workspace_module
from tools.desktop.follow import Loop, Teller
from tools.desktop.investigation import (
    decoding,
    discard,
    drilldown,
    expiry,
    follow,
    helpers,
    integrity,
    parts,
    recorder,
    recorder_counts,
    repository,
    rotation,
    row_index,
    semantic_search,
    transaction_rows,
    transaction_store,
)
from tools.desktop.investigation.common import Problem, canonical
from tools.desktop.storage import StorageDenied, census
from tools.desktop.workspace import Workspace
from tools.tests import ROOT, stations
from tools.tests.captures import Plant, Site, register_map
from tools.tests.native import binary
from tools.tests.test_question import ask, endpoint, label
from tools.tests.test_rotation_store import declaration, recorded


def described(**changed):
    return (
        dict(
            schema=recorder.SCHEMA,
            capture_point="tap",
            recording="run-1",
            files="trace_{n}.pcap",
            sealed="renamed",
        )
        | changed
    )


def unsigned(path):
    """Notes as an earlier version wrote them: without a digest, so that a test can change them."""
    notes = json.loads(path.read_bytes())
    del notes["sha256"]
    return notes


class Following(unittest.TestCase):
    count = 6
    decoders = 1

    def setUp(self):
        self.raw = recorded(self.count)
        self.site = Site(self, {}, max_bytes=self.decoders << 30, decoders=self.decoders)
        self.repo = self.site.workspace.repo
        self.folder = self.site.sources / "line4"
        self.folder.mkdir()
        self.describe()

    def describe(self, **changed):
        (self.folder / "recorder.json").write_bytes(canonical(described(**changed)))

    def write(self, *numbers, pattern="trace_{:05}.pcap", raw=None):
        for n in numbers:
            path = self.folder / (pattern.format(n) + ".part")
            path.write_bytes(self.raw[n - 1] if raw is None else raw)
            path.rename(self.folder / pattern.format(n))

    def step(self, path=None):
        path = path or f"{self.folder.name}/recorder.json"
        return self.site.workspace.follow(dict(path=path))

    def drain(self, limit=20):
        done = []
        for _ in range(limit):
            report = self.step()
            done += report["done"]
            if not report["more"]:
                return report, done
        self.fail(report)

    def status(self):
        return self.site.call("follow-status", dict(path=f"{self.folder.name}/recorder.json"))

    def sessions(self, pin):
        return self.site.call("search-sessions", dict(snapshot=pin))

    def through(self, report):
        return tuple(report[k + "_through"] for k in ("sealed", "indexed", "searchable"))


class Files(Following):
    def test_each_finished_file_becomes_searchable_once(self):
        report = self.step()
        self.assertEqual((report["condition"], report["more"]), ("current", False))
        self.assertIsNone(report["snapshot"])
        self.write(1)
        report = self.step()
        self.assertEqual(self.through(report), (1, 1, 1))
        self.assertEqual(report["done"], [dict(imported="trace_00001.pcap", packets="46")])
        self.assertEqual(report["condition"], "current")
        first = report["snapshot"]
        packets = {row["session"]: int(row["frame_count"]) for row in self.rows(first)}

        self.write(2, 3)
        self.assertEqual(self.status()["pending"]["files"], 2)
        report = self.step()
        self.assertEqual(self.through(report), (3, 3, 3))
        self.assertEqual((report["files"], report["packets"]), (3, 126))
        self.assertEqual(report["seconds_to_searchable"]["files"], 3)
        # The connections go on, and the earlier snapshot still shows what it showed.
        grown = {row["session"]: int(row["frame_count"]) for row in self.rows(report["snapshot"])}
        self.assertEqual(grown.keys(), packets.keys())
        self.assertTrue(all(grown[key] > packets[key] for key in packets))
        self.assertEqual(
            {row["session"]: int(row["frame_count"]) for row in self.rows(first)}, packets
        )
        # Nothing to do leaves everything as it is.
        revision = self.site.call("status", {})["revision"]
        again = self.step()
        self.assertEqual((again["done"], again["snapshot"]), ([], report["snapshot"]))
        self.assertEqual(self.site.call("status", {})["revision"], revision)

    def rows(self, pin):
        return self.sessions(pin)["rows"]

    def test_the_result_is_that_of_an_ordinary_import(self):
        self.write(1, 2, 3, 4)
        report, _ = self.drain()
        (key,) = report["inputs"]
        data = self.repo.dataset(self.repo.load()["inputs"][key])
        other = Site(self, {})
        for n in range(1, 5):
            (other.sources / f"{n}.pcap").write_bytes(self.raw[n - 1])
        (other.sources / "chain.json").write_bytes(canonical(data["declared"]))
        other.call("import", dict(path="chain.json"))
        pin = other.call("refresh", {})["snapshot"]
        self.assertEqual(pin, report["snapshot"])
        self.assertEqual(
            canonical(other.call("search-sessions", dict(snapshot=pin))),
            canonical(self.sessions(pin)),
        )

    def test_the_recorder_may_remove_what_was_imported(self):
        self.write(1, 2)
        self.step()
        for path in self.folder.glob("*.pcap"):
            path.unlink()
        self.write(3)
        report = self.step()
        self.assertEqual(self.through(report), (3, 3, 3))
        self.assertEqual(report["missing"]["count"], 0)
        self.assertTrue(self.site.call("verify-workspace", {})["intact"])

    def test_an_unfinished_file_is_left_alone(self):
        for sealed, finished in (("next_file", 2), ("sha256", 1)):
            with self.subTest(sealed):
                self.describe(sealed=sealed, recording=sealed)
                self.write(1, 2, 3)
                text = hashlib.sha256(self.raw[0]).hexdigest() + "  trace_00001.pcap\n"
                (self.folder / "trace_00001.pcap.sha256").write_text(text)
                report = self.step()
                self.assertEqual(self.through(report), (finished,) * 3)
                self.assertEqual(report["being_written"], "trace_00003.pcap")

    def test_a_wrong_checksum_refuses_the_file_until_it_comes_again(self):
        self.describe(sealed="sha256")
        self.write(1)
        path = self.folder / "trace_00001.pcap.sha256"
        for text, reason in (("0" * 64, "source_mismatch"), ("none", "invalid_checksum")):
            path.write_text(text)
            report = self.step()
            (row,) = report["refused"]["first"]
            self.assertEqual((row["error"], row["file"]), (reason, "trace_00001.pcap"))
            self.assertEqual(report["condition"], "waiting")
            self.assertEqual(report["stopped_by"]["reason"], "refused_file")
        path.write_text(hashlib.sha256(self.raw[0]).hexdigest())
        report = self.step()
        self.assertEqual(self.through(report), (1, 1, 1))
        self.assertEqual(report["refused"]["count"], 0)
        (key,) = report["inputs"]
        data = self.repo.dataset(self.repo.load()["inputs"][key])
        self.assertEqual(
            data["declared"]["members"][0]["expected_sha256"],
            hashlib.sha256(self.raw[0]).hexdigest(),
        )

    def test_names_that_only_have_an_order(self):
        self.describe(files="trace-*.pcap", missing_after=1)
        self.write(1, 2, 4, pattern="trace-2026120{}T000000.pcap")
        report = self.step()
        self.assertEqual(report["searchable_through"], "trace-20261204T000000.pcap")
        self.assertEqual((report["missing"]["count"], report["files"]), (0, 3))
        # Nobody can tell that this one was missing, and its place is taken.
        self.write(3, pattern="trace-2026120{}T000000.pcap")
        report = self.step()
        self.assertEqual(report["too_late"]["first"], ["trace-20261203T000000.pcap"])
        self.assertEqual((report["files"], report["condition"]), (3, "current"))

    def test_other_files_and_links_are_not_captures(self):
        self.write(2)
        outside = self.site.root / "outside.pcap"
        outside.write_bytes(self.raw[0])
        (self.folder / "trace_00001.pcap").symlink_to(outside)
        (self.folder / "trace_00009.pcap").mkdir()
        (self.folder / "notes.txt").write_text("nothing")
        report = self.step()
        self.assertEqual((self.through(report), report["files"]), ((2, 2, 2), 1))


class Waits(Following):
    def test_only_so_many_waiting_files_are_noted(self):
        """No document can hold more, and one that nobody can read loses the other notes too."""
        self.write(1, 2, 3, 4, 5)
        with patch.object(follow, "WAITING", 2), patch.object(follow, "FILES", 1):
            for left in (4, 3, 2, 1, 0):
                report = self.step()
                self.assertEqual(report["pending"]["files"], left)
                (path,) = (self.repo.path / follow.FOLDER).iterdir()
                noted = json.loads(path.read_bytes())["waiting"]
                first = range(6 - left, 6)[:2]
                self.assertEqual(sorted(noted), [f"trace_{n:05}.pcap" for n in first])
        self.assertEqual(report["seconds_to_searchable"]["files"], 5)

    def test_files_that_come_before_others_take_their_place_in_the_notes(self):
        with patch.object(follow, "WAITING", 2):
            self.write(1)
            for numbers in ((5, 6), (3, 4)):
                self.write(*numbers)
                self.assertEqual(self.step()["condition"], "waiting")
                (path,) = (self.repo.path / follow.FOLDER).iterdir()
                noted = json.loads(path.read_bytes())["waiting"]
                self.assertEqual(sorted(noted), [f"trace_{n:05}.pcap" for n in numbers])


class Silence(Following):
    """Nobody tells the follower that the recorder has stopped, but its files show it."""

    count = 8

    def setUp(self):
        super().setUp()
        # When the system noted that a file came or changed. Nobody can set that.
        self.noted = {}
        change = patch.object(
            recorder, "changes", lambda info: [self.noted.get(info.st_ino, info.st_ctime)]
        )
        change.start()
        self.addCleanup(change.stop)

    def write(self, *numbers, ago=0, apart=60, copied=False, **options):
        """The last file was written so many seconds ago, and each other one so much earlier.
        Those that are copied came only now."""
        super().write(*numbers, **options)
        now = time.time()
        for back, n in enumerate(reversed(numbers)):
            path = self.folder / options.get("pattern", "trace_{:05}.pcap").format(n)
            written = now - ago - back * apart
            os.utime(path, (written, written))
            self.noted[path.stat().st_ino] = now if copied else written

    def at(self, seconds):
        """Work as if it were so many seconds later."""
        now = time.time() + seconds
        return patch.object(follow.time, "time", lambda: now)

    def quiet(self, report):
        """After how many seconds of silence, with files that came so far apart, if it says so."""
        self.assertIsNone(report["error"])
        self.assertIn(report["condition"], ("current", "waiting"))
        silent = report["silent"]
        return silent and (round(silent["seconds"], -1), round(silent["usual_seconds"]))

    def assert_quiet(self, report, *expected):
        """For files that were not all written at once. A slow computer takes a moment between."""
        for found, want in zip(self.quiet(report), expected, strict=True):
            self.assertAlmostEqual(found, want, delta=10)

    def test_a_recorder_that_has_stopped(self):
        self.write(1, 2, 3, 4, ago=1500)
        report = self.step()
        self.assertEqual((self.quiet(report), report["condition"]), ((1500, 60), "current"))
        self.assertAlmostEqual(report["newest_file_seconds"], 1500, delta=30)
        self.assertEqual(self.quiet(self.status()), (1500, 60))
        # The folder can be cleaned up as soon as the files are imported.
        for path in self.folder.glob("*.pcap"):
            path.unlink()
        self.assertEqual(self.quiet(self.step()), (1500, 60))
        self.write(5)
        report = self.step()
        self.assertEqual((self.quiet(report), report["searchable_through"]), (None, 5))
        self.assertLess(report["newest_file_seconds"], 30)

    def test_what_is_no_silence(self):
        self.assertIsNone(self.step()["newest_file_seconds"])
        for count, ago, apart, silent in (
            # Nobody knows what is usual.
            (2, 5000, 60, None),
            # Three times as long as usual, and not less than a minute.
            (3, 1500, 600, None),
            (3, 40, 1, None),
            (3, 80, 1, (80, 1)),
        ):
            with self.subTest(count=count, ago=ago, apart=apart):
                self.describe(recording=f"{count} {ago} {apart}")
                self.write(*range(1, count + 1), ago=ago, apart=apart)
                self.assertEqual(self.quiet(self.step()), silent)

    def test_the_file_that_is_being_written_counts(self):
        self.describe(sealed="next_file")
        self.write(1, 2, 3, 4, ago=1500)
        report = self.step()
        self.assertEqual(
            (self.quiet(report), report["being_written"]), ((1500, 60), "trace_00004.pcap")
        )
        self.write(4, ago=5)
        self.assertIsNone(self.quiet(self.step()))

    def test_files_that_say_another_time(self):
        """They come from a clock that is wrong, or are copies. It counts when they came."""
        self.assertIsNone(self.step()["newest_file_seconds"])
        year = 365 * 86400
        for ago in (year, -year):
            with self.subTest(ago=ago):
                self.describe(recording=str(ago))
                self.write(1, 2, 3, ago=ago, copied=True)
                self.assertLess(self.step()["newest_file_seconds"], 30)
                with self.at(1500):
                    self.assertEqual(self.quiet(self.step()), (1500, 60))
                    # A recorder that was started again counts from the beginning.
                    self.write(1, ago=ago + 1620, copied=True)
                    self.assertIsNone(self.quiet(self.step()))
                with self.at(3000):
                    self.assert_quiet(self.step(), 1500, 60)

    def test_any_new_or_changed_file_is_a_sign(self):
        """Also one that takes the place of another and says an earlier time than all of them."""
        with patch.object(recorder, "RECENT", 3):
            self.write(*range(3, 9), ago=1500)
            self.assertEqual(self.quiet(self.step()), (1500, 60))
            (self.folder / "trace_00005.pcap").unlink()
            self.assertEqual(self.quiet(self.step()), (1500, 60))
            for ago in (90_000, 91_000):
                with self.at(91_000 - ago):
                    self.write(1, ago=ago, copied=True)
                    self.assertIsNone(self.quiet(self.step()))

    def test_the_usual_time_is_that_of_the_last_files(self):
        """Not of those with the latest times. The clock of the recorder was ahead before."""
        with patch.object(recorder, "RECENT", 4):
            self.write(1, 2, 3, 4, ago=-86400, apart=900, copied=True)
            self.step()
            self.write(5, 6, 7, 8, apart=10)
            self.assertIsNone(self.quiet(self.step()))
            with self.at(600):
                self.assertEqual(self.quiet(self.step()), (600, 10))

    def test_the_folder_can_be_on_a_computer_with_another_clock(self):
        for ahead in (-3600, 300):
            with self.subTest(ahead=ahead):
                self.describe(recording=str(ahead))
                for path in self.folder.glob("*.pcap"):
                    path.unlink()
                for n in range(1, 8):
                    with self.at(60 * n):
                        self.write(n, ago=-ahead)
                        report = self.step()
                        if n > 1:
                            self.assertIsNone(self.quiet(report))
                for since in (200, 290, 310, 1500):
                    with self.at(60 * 7 + since):
                        self.assert_quiet(self.step(), since, 60)

    def test_the_clock_of_the_recorder_can_be_set_back(self):
        """Its last file goes on changing, but no time is later than all before."""
        self.describe(sealed="next_file")
        self.write(1, 2, 3)
        self.assertIsNone(self.quiet(self.step()))
        for since in (300, 360, 420):
            with self.at(since):
                self.write(3, ago=3600)
                self.assertIsNone(self.quiet(self.step()))
        with self.at(420 + 300):
            self.assertEqual(self.quiet(self.step())[0], 300)

    def test_the_usual_time_is_the_middle_one(self):
        for n, ago in enumerate((300, 210, 120, 30, 20, 10, 0), 1):
            self.write(n, ago=ago)
        with self.at(200):
            self.assertEqual(self.quiet(self.step()), (200, 50))

    def test_the_clock_of_this_computer_can_be_set_back(self):
        with self.at(7200):
            self.write(1, 2, 3)
            self.step()
        self.assertLess(self.step()["newest_file_seconds"], 30)
        with self.at(300):
            self.assertEqual(self.quiet(self.step()), (300, 60))
            self.write(4)
            self.assertIsNone(self.quiet(self.step()))
        with self.at(1500):
            self.assertEqual(self.quiet(self.step())[0], 1200)
        with self.at(1300):
            self.assertIsNone(self.quiet(self.step()))

    def test_files_that_leave_are_no_sign(self):
        self.write(*range(1, 7), ago=1500)
        with patch.object(recorder, "RECENT", 4):
            self.assertEqual(self.quiet(self.step()), (1500, 60))
            for n in (6, 5, 3):
                (self.folder / f"trace_{n:05}.pcap").unlink()
                self.assertEqual(self.quiet(self.step()), (1500, 60))

    def test_a_system_that_notes_no_time(self):
        """The next file in the order is a sign of its own."""
        self.write(1, 2, 3, ago=1500)
        self.step()
        self.write(4, ago=2000)
        self.assertIsNone(self.quiet(self.step()))

    def test_damaged_notes_begin_again(self):
        # The clock stands still, however long the steps take.
        with self.at(0):
            self._damaged_notes()

    def _damaged_notes(self):
        self.describe(files="*.pcap")
        self.write(1, 2, 3, ago=1500)
        self.step()
        (path,) = (self.repo.path / follow.FOLDER).iterdir()
        good = unsigned(path)
        for field, value in (
            ("at", "now"),
            ("at", True),
            ("at", None),
            ("at", 1e11),
            ("looked", None),
            ("changed", "3"),
            ("recent", []),
            ("recent", {}),
            ("recent", {"trace_00003.pcap": None}),
            ("recent", {"other": 1}),
            ("recent", {"@.pcap": 1}),
            ("of", None),
        ):
            with self.subTest(field=field, value=value):
                text = canonical(good | dict(seen=good["seen"] | {field: value}))
                # No document of this program can hold that name.
                path.write_bytes(text.replace(b"@", b"\\ud800"))
                self.assertEqual(self.quiet(self.step()), (1500, 60))
        for value in (None, [], {}, dict(at=1)):
            path.write_bytes(canonical(good | dict(seen=value)))
            self.assertEqual(self.quiet(self.step()), (1500, 60))

    def test_another_pattern_before_the_first_import(self):
        self.describe(sealed="sha256")
        self.write(1, 2, 3, ago=1500)
        self.assertEqual(self.quiet(self.step()), (1500, 60))
        self.describe(sealed="sha256", files="other_{n}.pcap")
        self.write(1, 2, pattern="other_{}.pcap")
        report = self.step()
        self.assertEqual((report["error"], report["being_written"]), (None, "other_2.pcap"))
        self.assertLess(report["newest_file_seconds"], 30)

    def test_a_recorder_that_stopped_while_nobody_looked(self):
        with self.at(-3000):
            self.write(1, 2, 3)
            self.step()
        self.write(4, 5, ago=1500)
        # Who only looks notes nothing, and still says the same each time.
        for report in (self.status(), self.status(), self.step(), self.step()):
            self.assertAlmostEqual(report["silent"]["seconds"], 1500, delta=30)

    def test_the_time_after_the_last_look_is_no_silence(self):
        """A step can take long, and the recorder can write files all that time."""
        self.write(1, 2, 3)
        follower = follow.Follower(self.site.workspace, dict(path="line4/recorder.json"))
        follower.look()
        with self.at(360):
            report = follower.report()
        self.assertIsNone(report["silent"])
        self.assertLess(report["newest_file_seconds"], 30)


class Gaps(Following):
    def test_a_missing_file_stops_the_rest_until_it_comes(self):
        self.write(1, 3, 4)
        report = self.step()
        self.assertEqual(self.through(report), (4, 1, 1))
        self.assertEqual(report["condition"], "waiting")
        self.assertEqual(
            report["stopped_by"],
            dict(reason="missing_file", place=2, later_files=2, goes_on_after=None),
        )
        self.assertEqual(report["pending"]["files"], 2)
        self.assertFalse(self.step()["done"])
        self.write(2)
        report = self.step()
        self.assertEqual((self.through(report), report["condition"]), ((4, 4, 4), "current"))
        self.assertEqual(report["missing"]["count"], 0)

    def test_a_file_that_was_given_up_can_still_come(self):
        self.describe(missing_after=2)
        self.write(1, 3)
        self.assertEqual(self.step()["condition"], "waiting")
        self.write(4)
        report = self.step()
        self.assertEqual((self.through(report), report["files"]), ((4, 4, 4), 3))
        self.assertEqual(report["missing"], dict(count=1, first=[2]))
        self.assertIn(dict(given_up=2), report["done"])
        cut = self.sessions(report["snapshot"])
        self.assertEqual([gap["member"] for gap in cut["coverage"]["gaps"]], [2])

        self.write(2)
        report, _ = self.drain()
        self.assertEqual((report["missing"]["count"], report["files"]), (0, 4))
        whole = Site(self, {})
        (whole.sources / "line4").mkdir()
        for path in self.folder.iterdir():
            (whole.sources / "line4" / path.name).write_bytes(path.read_bytes())
        other = whole.workspace.follow(dict(path="line4/recorder.json"))
        rows = [
            {row["session"]: row["frame_count"] for row in site.call(
                "search-sessions", dict(snapshot=pin))["rows"]}
            for site, pin in ((self.site, report["snapshot"]), (whole, other["snapshot"]))
        ]  # fmt: skip
        self.assertEqual(*rows)

    def test_a_late_file_outside_the_horizon_is_refused_once(self):
        self.describe(missing_after=1)
        self.write(1, 3)
        self.step()
        with patch.object(
            follow.repository,
            "add",
            side_effect=Problem(
                "late_member_outside_horizon", "member", "import_standalone", member=2
            ),
        ) as add:
            self.write(2)
            report = self.step()
            self.assertEqual(report["refused"]["first"][0]["action"], "import_standalone")
            self.assertEqual((report["condition"], report["more"]), ("current", False))
            self.step()
            add.assert_called_once()
        self.write(4)
        self.assertEqual(self.through(self.step()), (4, 4, 4))

    def test_a_damaged_file_does_not_hold_up_the_rest_for_ever(self):
        self.describe(missing_after=2)
        self.write(1, 3)
        self.write(2, raw=self.raw[1][:-7])
        report, _ = self.drain()
        self.assertEqual(report["stopped_by"]["reason"], "refused_file")
        (row,) = report["refused"]["first"]
        self.assertEqual((row["error"], row["file"]), ("truncated", "trace_00002.pcap"))
        with patch.object(follow.Follower, "_survey", side_effect=AssertionError) as survey:
            self.assertEqual(self.step()["condition"], "waiting")
            survey.assert_not_called()
        self.write(4)
        report, _ = self.drain()
        self.assertEqual((self.through(report), report["files"]), ((4, 4, 4), 3))
        self.assertEqual(report["missing"]["first"], [2])
        # The recorder sends it again, whole.
        self.write(2)
        report, _ = self.drain()
        self.assertEqual((report["files"], report["refused"]["count"]), (4, 0))

    def test_a_refused_file_can_come_again_under_another_name(self):
        self.describe(files="trace_{n}_*.pcap", missing_after=1)
        self.write(1, 3, pattern="trace_{}_a.pcap")
        self.write(2, raw=self.raw[1][:-7], pattern="trace_{}_a.pcap")
        report, _ = self.drain()
        self.assertEqual((report["files"], report["missing"]["first"]), (2, [2]))
        (self.folder / "trace_2_a.pcap").unlink()
        self.write(2, pattern="trace_{}_repaired.pcap")
        self.assertEqual(self.drain()[0]["files"], 3)
        self.write(4, pattern="trace_{}_a.pcap")
        report, _ = self.drain()
        self.assertEqual((self.through(report), report["condition"]), ((4, 4, 4), "current"))

    def test_two_files_with_one_number_are_not_put_in_an_order(self):
        self.describe(files="trace_{n}_*.pcap", missing_after=1)
        self.write(1, 2, 3, pattern="trace_{}_a.pcap")
        self.write(2, pattern="trace_{}_b.pcap")
        report = self.step()
        self.assertEqual(self.through(report), (3, 1, 1))
        self.assertEqual(
            report["stopped_by"],
            dict(
                reason="two_files_one_number",
                place=2,
                files=["trace_2_a.pcap", "trace_2_b.pcap"],
            ),
        )

    def claimed(self, place, *names):
        report = self.step()
        self.assertEqual(report["condition"], "waiting")
        found = dict(reason="two_files_one_number", place=place, files=list(names))
        self.assertEqual(report["stopped_by"], found)
        return report

    def test_a_recorder_that_was_started_again_is_noticed(self):
        """Its numbers begin again, so the files after those in the workspace could be of either
        run."""
        first, again = "trace_{}_a.pcap", "trace_{}_b.pcap"
        self.describe(files="trace_{n}_*.pcap", missing_after=1)
        self.write(1, 3, pattern=first)
        self.assertEqual(self.through(self.step()), (3, 3, 3))
        for n in range(1, 5):
            self.write(n, pattern=again)
            report = self.claimed(1, "trace_1_a.pcap", "trace_1_b.pcap")
            # Not even the gap takes a file of the other run.
            self.assertEqual((report["indexed_through"], report["missing"]["first"]), (3, [2]))
        # The recorder can also have removed its earlier files.
        (self.folder / "trace_1_a.pcap").unlink()
        self.claimed(1, "trace_1_a.pcap", "trace_1_b.pcap")
        for n in range(1, 5):
            (self.folder / again.format(n)).unlink()
        self.write(4, pattern=first)
        self.assertEqual(self.through(self.step()), (4, 4, 4))

    def test_two_runs_in_the_folder_from_the_beginning(self):
        self.describe(files="trace_{n}_*.pcap", missing_after=1)
        self.write(1, 2, 3, 4, pattern="trace_{}_a.pcap")
        self.write(1, 2, pattern="trace_{}_b.pcap")
        report = self.claimed(1, "trace_1_a.pcap", "trace_1_b.pcap")
        self.assertEqual(report["files"], 0)
        # Whoever says where to begin knows about those before.
        self.describe(files="trace_{n}_*.pcap", first=3)
        self.assertEqual(self.through(self.step()), (4, 4, 4))

    def test_a_long_run_of_missing_files(self):
        """More are missing than one step or one input takes."""
        first = "trace_{:05}.pcap"
        cases = (
            (dict(files_per_input=1), [1], 3, [2]),
            (dict(files_per_input=2), [1, 2], 6, [3, 4, 5]),
            (dict(first=1), [], 258, range(1, 258)),
            (dict(first=1, files_per_input=100), [], 258, range(1, 258)),
        )
        for case, (options, before, last, missing) in enumerate(cases):
            with self.subTest(options=options, last=last):
                self.describe(recording=f"run-{case}", missing_after=1, **options)
                for path in self.folder.glob("*.pcap"):
                    path.unlink()
                self.write(*before)
                self.drain()
                self.write(last, pattern=first, raw=self.raw[len(before)])
                report, _ = self.drain()
                self.assertEqual((report["condition"], report["stopped_by"]), ("current", None))
                self.assertEqual(report["searchable_through"], last)
                self.assertEqual(report["missing"]["count"], len(missing))
                self.assertEqual(report["missing"]["first"], list(missing)[: follow.SHOWN])
                self.assertGreater(len(self.sessions(report["snapshot"])["rows"]), 0)
                self.assertTrue(self.site.call("verify-workspace", {})["intact"])

    def test_a_jump_in_the_numbers_is_not_a_thousand_lost_files(self):
        self.describe(missing_after=1)
        self.write(1)
        self.write(5000, raw=self.raw[1])
        report = self.step()
        self.assertEqual(report["stopped_by"], dict(reason="numbers_jump", place=2, next=5000))
        self.assertEqual((report["condition"], report["indexed_through"]), ("waiting", 1))

    def test_the_first_number(self):
        self.write(3, 4)
        self.describe(first=2)
        report = self.step()
        self.assertEqual((report["stopped_by"]["place"], report["files"]), (2, 0))
        self.describe()
        report = self.step()
        self.assertEqual((self.through(report), report["condition"]), ((4, 4, 4), "current"))
        self.write(2)
        self.assertEqual(self.step()["too_late"]["first"], ["trace_00002.pcap"])


class Inputs(Following):
    def test_a_recording_continues_in_the_next_input(self):
        self.describe(files_per_input=2, missing_after=1)
        self.write(1, 2, 4, 5)
        report, done = self.drain()
        self.assertEqual((self.through(report), report["condition"]), ((5, 5, 5), "current"))
        self.assertEqual(len(report["inputs"]), 3)
        # The missing file starts the second input, so that it is on record.
        self.assertEqual(report["missing"]["first"], [3])
        self.assertIn(dict(given_up=3), done)
        self.write(6)
        report, _ = self.drain()
        self.assertEqual((len(report["inputs"]), report["files"]), (3, 5))
        self.write(3)
        report, _ = self.drain()
        self.assertEqual((report["missing"]["count"], report["files"]), (0, 6))

    def test_too_many_connections_for_one_input(self):
        add = repository.add
        limit = 3

        def crowded(repo, manifest, found, *rest):
            if len(found.objects) > limit:
                raise Problem("import_sessions", "source", "reduce_input", limit=1)
            return add(repo, manifest, found, *rest)

        with patch.object(follow.repository, "add", side_effect=crowded):
            self.write(1, 2)
            self.step()
            self.write(3, 4, 5, 6)
            report, _ = self.drain()
            self.assertEqual((self.through(report), report["files"]), ((6, 6, 6), 6))
            self.assertEqual(report["refused"]["count"], 0)
            self.assertGreater(len(report["inputs"]), 1)
            limit = 0
            self.describe(recording="run-2")
            report, _ = self.drain()
            self.assertEqual(report["refused"]["first"][0]["error"], "import_sessions")
            self.assertEqual(report["condition"], "waiting")

    def test_a_late_file_with_too_many_connections_does_not_hold_up_the_rest(self):
        add = repository.add

        def crowded(repo, manifest, found, *rest):
            if min(found.files) == 2:
                raise Problem("import_sessions", "source", "reduce_input", limit=1)
            return add(repo, manifest, found, *rest)

        self.describe(missing_after=1)
        self.write(1, 3)
        self.assertEqual(self.drain()[0]["missing"]["first"], [2])
        with patch.object(follow.repository, "add", side_effect=crowded):
            self.write(2, 4)
            report, _ = self.drain()
        self.assertEqual(self.through(report), (4, 4, 4))
        (row,) = report["refused"]["first"]
        self.assertEqual((row["file"], row["error"]), ("trace_00002.pcap", "import_sessions"))

    def test_a_new_interface_needs_a_new_input(self):
        raw = bytearray(self.raw[1])
        raw[20:24] = (101).to_bytes(4, "little")  # Raw IP. The packets make no sense then.
        self.describe(missing_after=1)
        self.write(1)
        self.write(2, raw=bytes(raw))
        self.write(3)
        report, _ = self.drain()
        self.assertEqual(report["searchable_through"], 3)
        self.assertEqual(len(report["inputs"]), 3 if report["files"] == 3 else 1)

    def test_two_recordings_may_use_the_same_names(self):
        self.write(1, 2)
        first, _ = self.drain()
        self.describe(recording="run-2")
        self.write(1, raw=self.raw[4])
        self.write(2, raw=self.raw[5])
        second, _ = self.drain()
        self.assertEqual(self.through(second), (2, 2, 2))
        self.assertNotEqual(first["inputs"], second["inputs"])
        self.assertEqual(len(self.repo.load()["inputs"]), 2)

    def test_a_changed_description_of_one_recording_is_refused(self):
        self.write(1)
        self.step()
        for changed in (dict(files="other_{n}.pcap"), dict(capture_point="another tap")):
            with self.subTest(changed):
                self.describe(**changed)
                with self.assertRaises(Problem) as caught:
                    self.step()
                self.assertEqual(caught.exception.code, "recorder_changed")

    def test_a_changed_pattern_does_not_import_the_files_again(self):
        names = ["trace_1_7.pcap", "trace_2_8.pcap", "trace_3_9.pcap"]
        for name, raw in zip(names, self.raw, strict=False):
            (self.folder / name).write_bytes(raw)
        self.describe(files="trace_{n}_*.pcap")
        self.assertEqual(self.step()["files"], 3)
        for pattern in ("trace_*_{n}.pcap", "trace_*.pcap", "trace_{n}_7.pcap", "trace_{n}_?.pcap"):
            with self.subTest(pattern=pattern):
                self.describe(files=pattern)
                with self.assertRaises(Problem) as caught:
                    self.step()
                self.assertEqual(caught.exception.code, "recorder_changed")
        self.assertEqual(len(self.repo.load()["inputs"]), 1)

    def test_an_import_by_hand_may_use_the_same_words(self):
        folder = self.site.sources / "hand"
        folder.mkdir()
        (folder / "1.pcap").write_bytes(self.raw[5])
        chain = declaration(1)
        chain["header"]["capture_point"] = "tap"
        chain["members"][0]["object"]["version"] = "run-1"
        (folder / "chain.json").write_bytes(canonical(chain))
        self.site.call("import", dict(path="hand/chain.json"))
        self.write(1)
        report = self.step()
        self.assertEqual((report["files"], len(report["inputs"])), (1, 1))
        self.assertEqual(len(self.repo.load()["inputs"]), 2)

    def test_a_file_that_changes_after_its_import(self):
        self.write(1, 2)
        self.step()
        os.utime(self.folder / "trace_00001.pcap", (1, 1))
        with patch.object(
            follow.repository, "inspect_file", wraps=repository.inspect_file
        ) as inspect:
            self.assertEqual(self.step()["changed_after_import"]["count"], 0)
            self.step()
            inspect.assert_called_once()
            self.write(2, raw=self.raw[2])
            for _ in range(2):
                report = self.step()
                self.assertEqual(report["changed_after_import"]["first"], ["trace_00002.pcap"])
            self.assertEqual(inspect.call_count, 2)
        # The next files do not depend on it.
        self.write(3)
        report = self.step()
        self.assertEqual((self.through(report), report["condition"]), ((3, 3, 3), "current"))

    def test_a_much_larger_file_in_place_of_an_imported_one(self):
        self.write(1)
        self.step()
        # Nothing is read of it, so it can be larger than any file that may be imported.
        with (self.folder / "trace_00001.pcap").open("wb") as file:
            file.truncate(5 << 30)
        with patch.object(follow.repository, "inspect_file") as inspect:
            for _ in range(2):
                self.assertEqual(self.step()["changed_after_import"]["count"], 1)
            inspect.assert_not_called()
        self.assertEqual(self.step()["history"]["changed"]["count"], 1)


class Trouble(Following):
    def test_a_full_workspace_is_reported_and_nothing_is_refused(self):
        self.write(1)
        denied = Problem("workspace_disk_budget", "workspace", "free_space_or_raise_budget")
        with patch.object(self.site.workspace, "admit", side_effect=denied):
            report = self.step()
        self.assertEqual((report["condition"], report["more"]), ("failing", False))
        self.assertEqual(report["error"]["error"], "workspace_disk_budget")
        self.assertEqual(report["refused"]["count"], 0)
        self.assertEqual(self.through(self.step()), (1, 1, 1))

    def test_too_many_inputs_are_no_fault_of_a_file(self):
        self.describe(files_per_input=1)
        self.write(1, 2)
        with patch.object(repository, "MAX_DATASETS", 1):
            self.assertEqual(self.step()["indexed_through"], 1)
            report = self.step()
        self.assertEqual((report["condition"], report["refused"]["count"]), ("failing", 0))
        self.assertEqual(
            report["error"], Problem("input_limit", "workspace", "remove_inputs", limit=1).as_dict()
        )

    def test_the_status_says_why_the_last_step_stopped(self):
        """Also to somebody who did not see its report."""
        self.describe(decode=[502])
        self.write(1)
        self.step()
        self.write(2)
        full, broken = OSError(errno.ENOSPC, "x"), OSError(errno.EIO, "x")
        for error, name in (
            (full, "workspace_disk_budget"),
            (StorageDenied("x"), "workspace_disk_budget"),
            (broken, "workspace_io"),
        ):
            with self.subTest(error=error):
                with patch.object(follow.Follower, "_import", side_effect=error):
                    with self.assertRaises(Problem) as caught:
                        self.step()
                self.assertEqual(caught.exception.code, name)
                report = self.status()
                self.assertEqual((report["condition"], report["error"]["error"]), ("failing", name))
        with patch.object(follow.Follower, "_import", side_effect=RuntimeError("private words")):
            with self.assertRaises(RuntimeError):
                self.step()
        self.assertEqual(self.status()["error"]["detail"], "RuntimeError")
        self.assertNotIn("private", json.dumps(self.status()))
        denied = Problem("workspace_disk_budget", "workspace", "free_space_or_raise_budget")
        damaged = Problem("invalid_projection", "search.v1", "rebuild")
        for problem, said in ((denied, (True, None)), (damaged, (False, damaged.as_dict()))):
            with self.subTest(problem=problem):
                with patch.object(follow.decoding, "advance", side_effect=problem):
                    self.drain()
                for report in (self.status(), self.status()):
                    found = report["decode_storage_full"], report["decode_error"]
                    self.assertEqual((found, report["more"]), (said, False))
        # What stopped the decoding is true until it is tried again.
        self.write(3)
        self.assertEqual(self.step()["decode_error"], damaged.as_dict())
        report = self.drain()[0]
        self.assertEqual((report["decode_error"], report["decoded_through"]), (None, 3))
        self.assertEqual(self.status()["decode_error"], None)

    def test_a_file_that_kills_the_program_is_tried_three_times(self):
        self.write(1, 2)
        native = self.site.workspace.native
        call = type(native).__call__

        def dies(this, role, *args, **options):
            if role == "pcap-index" and getattr(args[1], "name", "") == "trace_00002.pcap":
                raise Problem("native_failure", role, "reduce_input", signal=11)
            return call(this, role, *args, **options)

        with patch.object(type(native), "__call__", dies):
            conditions = [self.step()["condition"] for _ in range(4)]
        # The first step still imports the file before it.
        self.assertEqual(conditions, ["importing", "failing", "waiting", "waiting"])
        report = self.status()
        self.assertEqual(report["refused"]["first"][0]["signal"], 11)
        self.assertEqual(self.through(report), (2, 1, 1))

    @unittest.skipIf(not hasattr(os, "geteuid") or os.geteuid() == 0, "root reads everything")
    def test_an_unreadable_file_holds_up_only_those_after_it(self):
        self.write(1, 2, 3, 4)
        path = self.folder / "trace_00003.pcap"
        path.chmod(0)
        report = self.step()
        self.assertEqual((self.through(report), report["error"]), ((4, 2, 2), None))
        for _ in range(2):
            report = self.step()
            self.assertEqual((report["condition"], report["indexed_through"]), ("waiting", 2))
            (row,) = report["refused"]["first"]
            self.assertEqual((row["file"], row["error"]), (path.name, "file_unreadable"))
            self.assertEqual((row["errno"], row["action"]), ("EACCES", "allow_reading"))
        # Something else than the file can be in the way, so it is tried again without a change.
        with patch.object(follow, "UNREADABLE", 0):
            report = self.step()
            self.assertEqual((report["done"], report["refused"]["count"]), ([], 1))
        self.describe(missing_after=1)
        self.assertEqual(self.drain()[0]["missing"]["first"], [3])
        # Now it is late, and those that come next go on.
        with patch.object(follow, "UNREADABLE", 0):
            for n in (5, 6):
                self.write(n)
                self.step()
                report = self.step()
            self.assertEqual(report["indexed_through"], 6)
        path.chmod(0o600)
        report = self.drain()[0]
        self.assertEqual((report["missing"]["count"], report["refused"]["count"]), (0, 0))
        self.assertEqual((report["files"], report["condition"]), (6, "current"))

    @unittest.skipIf(not hasattr(os, "geteuid") or os.geteuid() == 0, "root reads everything")
    def test_an_unreadable_checksum_and_folder(self):
        self.describe(sealed="sha256")
        self.write(1)
        name = self.folder / "trace_00001.pcap"
        checksum = self.folder / (name.name + ".sha256")
        checksum.write_text(hashlib.sha256(self.raw[0]).hexdigest() + "  x\n")
        checksum.chmod(0)
        report = self.drain()[0]
        self.assertEqual(report["refused"]["first"][0]["error"], "file_unreadable")
        self.assertEqual(report["refused"]["first"][0]["artifact"], "checksum")
        checksum.chmod(0o600)
        self.assertEqual(self.drain()[0]["searchable_through"], 1)
        (self.site.sources / "recorder.json").write_bytes(
            canonical(described(folder="line4", sealed="sha256"))
        )
        self.folder.chmod(0o300)
        self.addCleanup(self.folder.chmod, 0o700)
        with self.assertRaises(Problem) as caught:
            self.step("recorder.json")
        self.assertEqual(caught.exception.as_dict()["error"], "file_unreadable")
        self.assertEqual(caught.exception.artifact, "folder")

    @unittest.skipUnless(sys.platform == "linux", "other systems refuse such a name")
    def test_a_name_that_no_document_can_hold(self):
        self.describe(files="trace_{n}_*.pcap")
        self.write(1, 3, pattern="trace_{}_a.pcap")
        with open(os.fsencode(self.folder) + b"/trace_2_\xff.pcap", "wb") as stream:
            stream.write(self.raw[1])
        report = self.drain()[0]
        self.assertEqual((report["indexed_through"], report["stopped_by"]["place"]), (1, 2))
        (row,) = report["refused"]["first"]
        self.assertEqual((row["file"], row["error"]), ("trace_2_\\xff.pcap", "file_name"))

    def test_a_file_that_was_replaced_while_it_was_read_is_tried_again(self):
        self.write(1)
        (self.folder / "trace_00001.pcap").write_bytes(self.raw[2])
        added = repository.add

        def add(*args):
            # The recorder writes it once more between the survey and the copy.
            self.write(1)
            return added(*args)

        with patch.object(follow.repository, "add", add):
            report = self.step()
        name = "trace_00001.pcap"
        self.assertEqual(report["done"], [dict(refused=name, reason="source_mismatch")])
        report = self.step()
        self.assertEqual((report["searchable_through"], report["refused"]["count"]), (1, 0))

    def test_a_list_of_the_workspace_that_is_too_long_is_no_fault_of_a_file(self):
        self.write(1)
        sealed = repository.seal

        def seal(path, doc, **options):
            if path.parent.name == "manifests":
                raise Problem("document_bytes", path.name, "reduce_input", limit=1)
            sealed(path, doc, **options)

        with patch.object(repository, "seal", seal):
            report = self.step()
        self.assertEqual((report["condition"], report["refused"]["count"]), ("failing", 0))
        self.assertEqual(self.step()["searchable_through"], 1)

    def test_a_step_that_was_killed_leaves_nothing_behind(self):
        self.write(1, 2)
        self.step()
        for n, name in ((3, "commit"), (4, "publish_snapshot")):
            self.write(n)
            workspace = Workspace(self.site.root / "workspace", self.site.sources, binary().parent)
            with (
                patch.object(repository.Repository, name, side_effect=KeyboardInterrupt),
                patch.object(repository.shutil, "rmtree"),
                patch.object(repository.rotation, "rewind"),
                self.assertRaises(KeyboardInterrupt),
            ):
                workspace.follow(dict(path="line4/recorder.json"))
            report = self.step()
            self.assertEqual((self.through(report), report["files"]), ((n, n, n), n))
            self.assertTrue(self.site.call("verify-workspace", {})["intact"])

    def test_the_notes_can_be_lost(self):
        self.write(1, 2)
        self.step()
        (path,) = (self.repo.path / follow.FOLDER).iterdir()
        for damage in (b"", b"{", b"[]", b'{"schema":"other"}'):
            path.write_bytes(damage)
            self.assertEqual(self.through(self.step()), (2, 2, 2))
        path.unlink()
        report = self.status()
        self.assertEqual((report["condition"], report["packets"]), ("current", 86))
        self.assertFalse(path.exists())
        self.assertIn(follow.FOLDER, integrity.UNCITED)
        self.assertIn(follow.FOLDER, backup.SKIPPED)

    def test_a_wrong_description_names_its_field(self):
        wrong = (
            ("schema", dict(schema="other")),
            ("recorder", dict(extra=1)),
            ("files", dict(files="trace.pcap")),
            ("files", dict(files="a/{n}.pcap")),
            ("files", dict(files="{n}*.pcap")),
            ("files", dict(files="{n}{n}.pcap")),
            ("files", dict(files="{n}.sha256")),
            ("sealed", dict(sealed="quiet")),
            ("first", dict(first=-1)),
            ("first", dict(files="*.pcap", first=1)),
            ("missing_after", dict(missing_after=0)),
            ("files_per_input", dict(files_per_input=2000)),
            ("keep_files", dict(keep_files=0)),
            ("keep_files", dict(keep_files="all")),
            ("decode", dict(decode=[0])),
            ("decode", dict(decode=dict(modbus=[0]))),
            ("decode", dict(decode=dict(modbus=[2404]))),
            ("decode", dict(decode=dict(modbus=[]))),
            ("decode", dict(decode=dict(modbus=5020))),
            ("decode", dict(decode=dict(modbus=list(range(1, 18))))),
            ("decode", dict(decode=dict(http=[80]))),
            ("capture_point", dict(capture_point="")),
            ("recording", dict(recording="a\nb")),
        )
        for field, changed in wrong:
            with self.subTest(changed), self.assertRaises(Problem) as caught:
                self.describe(**changed)
                self.step()
            self.assertEqual(caught.exception.artifact, field)
        self.describe(files_per_input=10, keep_files=320)
        self.step()
        with self.assertRaises(Problem) as caught:
            self.describe(files_per_input=10, keep_files=321)
            self.step()
        self.assertEqual(caught.exception.details["limit"], 320)
        self.describe(folder="../..")
        with self.assertRaises(Problem) as caught:
            self.step()
        self.assertEqual(caught.exception.code, "path_outside_root")
        self.describe(folder="elsewhere")
        with self.assertRaises(Problem) as caught:
            self.step()
        self.assertEqual(caught.exception.code, "recorder_missing")

    def test_the_description_may_lie_outside_the_folder(self):
        self.write(1)
        (self.site.sources / "line4.json").write_bytes(canonical(described(folder="line4")))
        report = self.step("line4.json")
        self.assertEqual(self.through(report), (1, 1, 1))
        # Both descriptions say the same.
        self.assertEqual(self.step()["done"], [])


class Removed(Following):
    """Somebody removes an input, while an older snapshot still has it."""

    def setUp(self):
        super().setUp()
        # Without any other input there could be no newer snapshot.
        (self.site.sources / "other.pcap").write_bytes(Plant().connect("a").pcap())
        self.site.call("import", dict(path="other.pcap", capture_point="roof"))

    def remove(self):
        self.site.call("remove-inputs", dict(inputs=self.status()["inputs"]))
        self.site.call("refresh", {})
        self.assertIsNone(self.status()["indexed_through"])

    def test_the_recorder_goes_on_where_it_was(self):
        self.write(1)
        before = self.drain()[0]
        self.remove()
        # The same file and a new one.
        self.write(2)
        report, done = self.drain()
        self.assertEqual(self.through(report), (2, 2, 2))
        self.assertEqual((report["inputs"], report["error"]), (before["inputs"], None))
        self.assertEqual(done[0], dict(returned=before["inputs"][0]))
        self.assertEqual([row.get("imported") for row in done[1:]], ["trace_00002.pcap"])
        self.assertEqual(len(list((self.repo.path / "work").iterdir())), 2)

    def test_it_had_more_files_than_one_step_takes(self):
        with patch.object(follow, "FILES", 2):
            self.write(1, 2, 3, 4, 5)
            before = self.drain()[0]
            self.remove()
            report, done = self.drain()
            self.assertEqual(done, [dict(returned=before["inputs"][0])])
            self.write(6)
            report = self.drain()[0]
        self.assertEqual(self.through(report), (6, 6, 6))
        self.assertEqual((report["refused"]["count"], report["files"]), (0, 6))

    def test_another_file_under_the_same_name_is_refused(self):
        self.write(1, 2)
        self.drain()
        self.remove()
        self.write(1, raw=self.raw[2])
        report = self.drain()[0]
        self.assertEqual(report["stopped_by"]["reason"], "refused_file")
        self.assertEqual(report["stopped_by"]["file"]["error"], "source_mismatch")
        self.write(1)
        report = self.drain()[0]
        self.assertEqual((self.through(report), report["refused"]["count"]), ((2, 2, 2), 0))

    def test_a_file_that_came_late_may_have_another_name(self):
        """Its gap got a name that was made up from the names of the others."""
        self.describe(first=9, missing_after=1)
        self.write(10, pattern="trace_{}.pcap", raw=self.raw[1])
        self.assertEqual(self.drain()[0]["missing"]["first"], [9])
        self.write(9, pattern="trace_{}.pcap", raw=self.raw[0])
        self.assertEqual(self.drain()[0]["missing"]["count"], 0)
        self.remove()
        report, done = self.drain()
        self.assertEqual((len(done), report["refused"]["count"]), (1, 0))
        self.assertEqual(self.through(report), (10, 10, 10))


class Expired(Following):
    """The description says how many files to keep."""

    count = 9

    def setUp(self):
        super().setUp()
        self.describe(files_per_input=2, keep_files=3)

    def later(self, seconds=expiry.GRACE + 1):
        """A step after so many seconds."""
        real = expiry.clock
        with patch.object(expiry, "clock", lambda: real() + seconds):
            return self.step()

    def stores(self):
        return len(list((self.repo.path / "work").iterdir()))

    def pins(self):
        return [row["snapshot"] for row in self.site.call("snapshots", {})["snapshots"]]

    def left(self, report):
        return [(row["first"], row["last"]) for row in report["expired"]["still_there"]]

    def test_only_whole_inputs_go_and_so_many_files_stay(self):
        kept = {}
        for n in range(1, 10):
            self.write(n)
            report = self.drain()[0]
            kept[n] = report["files"]
            self.assertEqual(self.through(report), (n, n, n))
            self.assertEqual(report["too_late"]["count"], 0)
        # A step looks at what is there before it takes in the next file.
        self.assertEqual(kept, {1: 1, 2: 2, 3: 3, 4: 4, 5: 5, 6: 4, 7: 5, 8: 4, 9: 5})
        found = report["expired"]
        self.assertEqual((found["inputs"], found["files"], found["through"]), (2, 4, 4))
        self.assertEqual(self.left(report), [(1, 2), (3, 4)])
        self.assertEqual(len(list(self.folder.glob("*.pcap"))), 9)

    def test_the_space_is_free_some_time_later(self):
        self.write(1, 2)
        first = self.drain()[0]["snapshot"]
        self.write(*range(3, 7))
        self.drain()
        report = self.drain()[0]
        self.assertEqual((self.left(report), self.stores()), ([(1, 2)], 3))
        # Somebody can still look at it.
        self.assertEqual(len(self.sessions(first)["rows"]), 2)
        self.assertEqual(self.later(expiry.GRACE - 10)["done"], [])
        size = self.site.call("storage", {})["bytes"]
        (done,) = self.later(expiry.GRACE + expiry.EVERY)["done"]
        self.assertGreater(done["freed_bytes"], 0)
        self.assertLess(self.site.call("storage", {})["bytes"], size)
        self.assertEqual(done["discarded"], 3)
        self.assertEqual((self.left(self.status()), self.stores()), ([], 2))
        self.assertEqual(len(self.pins()), 1)
        with self.assertRaises(Problem) as caught:
            self.sessions(first)
        self.assertEqual(caught.exception.code, "snapshot_discarded")
        self.assertEqual(len(list(self.folder.glob("*.pcap"))), 6)
        self.assertEqual(self.through(self.drain()[0]), (6, 6, 6))
        self.assertTrue(self.site.call("verify-workspace", {})["intact"])

    def test_what_something_cites_stays(self):
        self.write(1, 2)
        first = self.drain()[0]["snapshot"]
        pin = self.site.call("pin", dict(snapshot=first))["pin"]
        self.write(*range(3, 7))
        self.drain()
        self.drain()
        with patch.object(expiry.discard, "holders", wraps=expiry.discard.holders) as looked:
            for _ in range(2):
                self.later()
                (row,) = self.status()["expired"]["still_there"]
                self.assertEqual(row["held_by"], [dict(kind="pin", pin=pin)])
                self.assertEqual(len(self.sessions(first)["rows"]), 2)
        # Once to find out, and once to discard the others. The second step was too soon after it.
        self.assertEqual(looked.call_count, 2)
        self.site.call("release", dict(pin=pin))
        self.assertEqual(self.later(2 * expiry.GRACE)["done"][0]["discarded"], 1)
        self.assertEqual(self.left(self.status()), [])

    def test_no_rule_discards_the_last_snapshot(self):
        """A person took all inputs out. What the snapshot says is for them to give up."""
        self.write(*range(1, 7))
        self.drain()
        pin = self.drain()[0]["snapshot"]
        self.site.call("remove-inputs", dict(inputs=[*self.repo.load()["inputs"]]))
        for path in self.folder.glob("*.pcap"):
            path.unlink()
        for seconds in (expiry.GRACE + 1, 2 * expiry.GRACE, 3 * expiry.GRACE):
            self.later(seconds)
            self.assertEqual(self.repo.load()["inputs"], {})
            self.assertIn(pin, self.pins())
        self.assertEqual(self.repo.load()["current_snapshot"], pin)
        # Also if the notes say that an input of it was given up.
        state, kept = self.repo.load(), expiry.notes()
        ready = set(state["snapshots"][pin])
        kept["left"] = {key: dict(first=1, last=2, files=2, since=0, mark=0) for key in ready}
        chosen = expiry._choose(self.repo, state, kept, ready, set(), ready)
        self.assertNotIn(pin, chosen)
        for row in kept["left"].values():
            self.assertIn(dict(kind="current"), row["held_by"])

    def test_a_file_that_never_came_does_not_count(self):
        self.describe(files_per_input=2, keep_files=4, missing_after=1)
        self.write(1, 2, 3, 5, 6)
        report = self.drain()[0]
        self.assertEqual((report["missing"]["first"], self.through(report)), ([4], (6, 6, 6)))
        # Four numbers are newer than the first input, but only three files.
        self.assertEqual(self.drain()[0]["files"], 5)
        self.describe(files_per_input=2, keep_files=3, missing_after=1)
        # Whoever only looks sees what will go.
        for _ in range(2):
            (row,) = self.status()["expired"]["next"]
            self.assertEqual((row["first"], row["last"], row["files"]), (1, 2, 2))
        self.assertEqual(self.drain()[0]["files"], 3)

    def test_without_room_it_does_not_wait(self):
        self.write(*range(1, 7))
        self.drain()
        self.assertEqual(self.left(self.drain()[0]), [(1, 2)])
        self.write(7)
        denied = Problem(follow.FULL, "workspace", "free_space_or_raise_budget")
        with patch.object(self.site.workspace, "admit", side_effect=denied):
            report = self.step()
        self.assertEqual((report["condition"], report["more"]), ("failing", True))
        self.assertEqual((self.left(report), self.stores()), ([], 2))
        self.assertEqual(self.through(self.drain()[0]), (7, 7, 7))

    def notes(self):
        (path,) = (self.repo.path / follow.FOLDER).iterdir()
        return path

    def test_the_notes_can_be_lost(self):
        self.write(*range(1, 7))
        self.drain()
        self.drain()
        good = unsigned(self.notes())
        expired = good["expired"]
        row = next(iter(expired["left"].values()))
        broken = (
            None,
            None,
            {},
            dict(expired, through="b"),
            dict(expired, left={"a": 1}),
            dict(expired, left={"a": dict(row, mark="now")}),
            dict(expired, seen=[["a"]]),
            dict(expired, since=float("nan")),
            dict(expired, left={"a": dict(row, mark=float("inf"))}),
        )
        for n, wrong in enumerate(broken):
            with self.subTest(wrong):
                if n:
                    self.notes().write_text(json.dumps(dict(good, expired=wrong)))
                else:
                    self.notes().unlink()
                self.assertEqual(self.status()["too_late"]["first"], self.names(1, 2))
                # It finds the input in the snapshots that still have it, and knows its files.
                report = self.step()
                self.assertEqual((self.left(report), report["condition"]), ([(1, 2)], "current"))
                self.assertEqual(report["too_late"]["count"], 0)
        self.assertEqual(self.later()["done"][0]["discarded"], 3)
        self.assertEqual(self.step()["too_late"]["count"], 0)

    def test_the_notes_can_name_many_files(self):
        """More than a document may have names."""
        self.describe(first=1)
        for n in range(2, 4200):
            (self.folder / f"trace_{n}.pcap").write_bytes(b"")
        with patch.object(follow, "WAITING", 5000):
            self.assertEqual(self.step()["stopped_by"]["place"], 1)
            before = json.loads(self.notes().read_bytes())["waiting"]
            self.step()
        self.assertEqual(json.loads(self.notes().read_bytes())["waiting"], before)
        self.assertEqual(len(before), 4198)

    def names(self, *numbers):
        return [f"trace_{n:05}.pcap" for n in numbers]

    def test_lost_notes_find_every_input_that_went(self):
        self.write(*range(1, 7))
        self.drain()
        self.write(7, 8)
        self.drain()
        self.drain()
        self.assertEqual(self.left(self.status()), [(1, 2), (3, 4)])
        self.notes().unlink()
        report = self.step()
        self.assertEqual(sorted(self.left(report)), [(1, 2), (3, 4)])
        self.assertEqual((report["expired"]["through"], report["too_late"]["count"]), (4, 0))

    def test_the_notes_forget_files_that_left_the_folder(self):
        self.write(*range(1, 7))
        self.drain()
        self.drain()
        for name in self.names(1, 2):
            (self.folder / name).unlink()
        self.write(7, 8)
        self.drain()
        self.assertEqual(self.drain()[0]["expired"]["through"], 4)
        self.assertEqual(len(json.loads(self.notes().read_bytes())["expired"]["seen"]), 2)

    def ended(self, after):
        """The status after a program that was killed just before or after the removal."""
        self.write(*range(1, 7))
        self.drain()
        there, remove = [], discard.remove

        def killed(*request):
            if after:
                remove(*request)
            there.append(self.notes().read_bytes())
            raise KeyboardInterrupt

        stopped = patch.object(follow.discard, "remove", side_effect=killed)
        with stopped, self.assertRaises(KeyboardInterrupt):
            self.step()
        # A program that is really killed writes no notes after that.
        self.notes().write_bytes(*there)
        return self.status()

    def test_a_program_that_ends_after_the_removal_knows_of_it(self):
        report = self.ended(True)
        self.assertEqual((report["files"], report["too_late"]["count"]), (4, 0))
        self.assertEqual(self.left(report), [(1, 2)])
        self.assertEqual(self.through(self.drain()[0]), (6, 6, 6))

    def test_a_program_that_ends_before_the_removal_does_it_again(self):
        report = self.ended(False)
        self.assertEqual((report["files"], report["too_late"]["count"]), (6, 0))
        found = self.drain()[0]["expired"]
        self.assertEqual((found["inputs"], found["files"], found["through"]), (1, 2, 2))
        self.assertEqual(self.status()["files"], 4)

    def test_the_files_of_a_recorder_that_was_started_again_are_named(self):
        self.describe(files_per_input=2, keep_files=3, files="trace_{n}_*.pcap", missing_after=1)
        self.write(1, 2, 3, 5, 6, 7, pattern="trace_{:05}_a.pcap")
        (self.folder / "trace_00004_a.pcap").write_bytes(b"no capture")
        self.drain()
        self.write(8, pattern="trace_{:05}_a.pcap")
        report = self.drain()[0]
        self.assertEqual((report["expired"]["through"], report["refused"]["count"]), (4, 1))
        self.assertEqual(report["too_late"]["count"], 0)
        # One number comes a second time beside the old file, and one instead of it.
        (self.folder / "trace_00002_a.pcap").unlink()
        self.write(1, 2, pattern="trace_{:05}_b.pcap")
        for report in (self.status(), self.drain()[0]):
            self.assertEqual(
                report["too_late"]["first"], ["trace_00001_b.pcap", "trace_00002_b.pcap"]
            )
        # That stays so when the next input goes.
        self.write(9, pattern="trace_{:05}_a.pcap", raw=self.raw[0])
        self.drain()
        report = self.drain()[0]
        self.assertEqual(report["expired"]["through"], 6)
        self.assertEqual(report["too_late"]["count"], 2)

    def test_a_file_that_was_written_again_after_its_time_is_named(self):
        self.write(*range(1, 7))
        self.drain()
        self.drain()
        self.write(1, raw=self.raw[6])
        self.assertEqual(self.drain()[0]["too_late"]["first"], self.names(1))

    def test_a_late_file_for_an_input_that_goes_now_is_named(self):
        self.describe(files_per_input=2, keep_files=3, missing_after=1)
        self.write(1, 3, 4, 5, 6)
        self.assertEqual(self.drain()[0]["missing"]["first"], [2])
        self.write(2)
        report = self.drain()[0]
        self.assertEqual((report["expired"]["through"], report["files"]), (2, 4))
        self.assertEqual(report["too_late"]["first"], self.names(2))

    def test_a_capture_that_only_an_old_snapshot_has_stays(self):
        (self.site.sources / "other.pcap").write_bytes(self.raw[0])
        other = self.site.call("import", dict(path="other.pcap", capture_point="roof"))["input"]
        self.write(1)
        self.drain()
        self.write(2)
        last = self.drain()[0]["snapshot"]
        self.site.call("remove-inputs", dict(inputs=[other]))
        self.write(*range(3, 7))
        self.drain()
        self.drain()
        self.later()
        # Of all that had it only the last one is left. It says why.
        self.assertEqual(len(self.pins()), 2)
        self.assertIn(last, self.pins())
        (row,) = self.status()["expired"]["still_there"]
        self.assertEqual(row["held_by"], [dict(kind="only_here", input=other)])
        self.assertEqual(len(self.sessions(last)["rows"]), 4)
        self.site.call("discard-snapshots", dict(snapshots=[last]))
        self.later(2 * expiry.GRACE)
        self.assertEqual(self.left(self.status()), [])

    def other(self, *numbers, **changed):
        """Another recorder, and files of it."""
        folder = self.site.sources / "line5"
        folder.mkdir(exist_ok=True)
        found = canonical(described(recording="run-2", **changed))
        (folder / "recorder.json").write_bytes(found)
        for n in numbers:
            (folder / f"trace_{n}.pcap").write_bytes(self.raw[n - 1])

    def both(self, seconds=0):
        real = expiry.clock
        with patch.object(expiry, "clock", lambda: real() + seconds):
            return [self.step(f"{path}/recorder.json") for path in ("line4", "line5")]

    def test_two_recorders_do_not_hold_up_each_other(self):
        for n in range(1, 6):
            self.write(n)
            self.other(n, files_per_input=2, keep_files=3)
            self.both()
        # Both go before there is a new snapshot, so the last one of each is that of the other.
        failed = Problem("native_failure", "x", "retry")
        with patch.object(self.site.workspace, "refresh", side_effect=failed):
            self.both()
        self.both()
        self.both(expiry.GRACE + 1)
        self.assertEqual([self.left(report) for report in self.both()], [[], []])
        self.assertEqual(self.stores(), 4)

    def test_what_another_recorder_no_longer_gives_up_stays(self):
        for n in range(1, 6):
            self.write(n)
            self.other(n, files_per_input=2, keep_files=3)
            self.both()
        failed = Problem("native_failure", "x", "retry")
        with patch.object(self.site.workspace, "refresh", side_effect=failed):
            self.assertEqual(self.left(self.both()[1]), [(1, 2)])
        self.other(files_per_input=2)
        self.both()
        self.both(expiry.GRACE + 1)
        (row,) = self.status()["expired"]["still_there"]
        self.assertEqual([held["kind"] for held in row["held_by"]], ["only_here"])
        # Both first inputs are in it.
        self.assertEqual(self.stores(), 6)

    def test_the_rule_of_a_recorder_that_is_gone_does_not_count(self):
        for n in range(1, 6):
            self.write(n)
            self.other(n, files_per_input=2, keep_files=3)
            self.both()
        failed = Problem("native_failure", "x", "retry")
        with patch.object(self.site.workspace, "refresh", side_effect=failed):
            self.both()
        # The other one is not followed any more, so nobody knows what its description says.
        old = time.time() - expiry.ABANDONED - 1
        for path in (self.repo.path / follow.FOLDER).iterdir():
            os.utime(path, (old, old))
        self.drain()
        self.later()
        (row,) = self.status()["expired"]["still_there"]
        self.assertEqual([held["kind"] for held in row["held_by"]], ["only_here"])
        self.assertEqual(self.stores(), 6)

    def test_an_earlier_snapshot_with_less_of_an_input_does_not_count(self):
        self.other(1)
        self.step("line5/recorder.json")
        for n in range(1, 4):
            self.write(n)
            self.other(n + 1)
            self.both()
        found = self.repo.load()
        (grown,) = self.step("line5/recorder.json")["inputs"]
        whole = found["inputs"][grown]
        self.site.call("remove-inputs", dict(inputs=[grown]))
        self.write(*range(4, 7))
        self.drain()
        self.drain()
        self.later()
        left = self.repo.load()
        self.assertNotIn(grown, left["inputs"])
        self.assertIn(whole, [inputs.get(grown) for inputs in left["snapshots"].values()])
        (row,) = self.status()["expired"]["still_there"]
        self.assertEqual(row["held_by"], [dict(kind="only_here", input=grown)])
        stay = [inputs for inputs in left["snapshots"].values() if row["input"] in inputs]
        self.assertEqual(len(stay), 1)
        self.assertTrue(self.site.call("verify-workspace", {})["intact"])

    def test_the_decoding_of_a_recorder_that_is_gone_holds_nothing(self):
        self.write(*range(1, 7))
        first = self.drain()[0]["snapshot"]
        self.drain()
        path = self.notes()
        state = unsigned(path)
        none = dict.fromkeys(("results", "inputs", "failed"), {})
        state["round"] = dict(none, id="1", snapshot=first, through=6, files=6, jobs=[])
        other = path.with_name(f"{'a' * 64}.json")
        other.write_bytes(canonical(state))
        self.later()
        (row,) = self.status()["expired"]["still_there"]
        self.assertEqual(row["held_by"], [dict(kind="decoding")])
        self.assertIn(first, self.pins())
        old = time.time() - expiry.ABANDONED - 1
        os.utime(other, (old, old))
        self.later(2 * expiry.GRACE)
        self.assertNotIn(first, self.pins())

    def test_the_status_also_names_what_a_person_had_removed(self):
        self.describe(files_per_input=2)
        self.write(*range(1, 9))
        report = self.drain()[0]
        self.site.call("remove-inputs", dict(inputs=report["inputs"][:1]))
        self.drain()
        self.describe(files_per_input=2, keep_files=3)
        found = self.status()["expired"]["next"]
        self.assertEqual([(row["first"], row["last"]) for row in found], [(1, 2), (3, 4)])
        # Also one that comes after an input which goes now.
        self.describe(files_per_input=2)
        self.site.call("remove-inputs", dict(inputs=report["inputs"][2:3]))
        self.drain()
        self.write(9, raw=self.raw[0])
        self.drain()
        self.describe(files_per_input=2, keep_files=3)
        found = self.status()["expired"]["next"]
        self.assertEqual([(row["first"], row["last"]) for row in found], [(1, 2), (3, 4), (5, 6)])
        self.assertEqual(sorted(self.left(self.step())), [(1, 2), (3, 4), (5, 6)])
        self.assertEqual(self.status()["expired"]["next"], [])
        # A person can be faster than the rule.
        self.site.call("discard-snapshots", dict(snapshots=self.pins()[:-1]))
        self.assertEqual(self.left(self.status()), [])

    def test_an_error_does_not_outlive_its_reason(self):
        self.write(*range(1, 7))
        self.drain()
        self.drain()
        with patch.object(expiry.discard, "holders", side_effect=Problem("x", "y", "z")):
            self.assertEqual(self.later()["condition"], "failing")
        for pin in self.pins()[:-1]:
            self.site.call("pin", dict(snapshot=pin))
        self.assertEqual(self.later(2 * expiry.GRACE)["condition"], "current")

    def test_an_input_that_a_person_removed_too_early_stays(self):
        self.describe(files_per_input=2, keep_files=60)
        self.write(*range(1, 7))
        report = self.drain()[0]
        # Between two others, so nothing says that its time is over.
        self.site.call("remove-inputs", dict(inputs=report["inputs"][1:2]))
        self.drain()
        self.assertEqual(self.later()["done"], [])
        self.assertEqual((self.left(self.status()), self.stores()), ([], 3))
        # Also not if enough files are left, but not all of them are newer.
        self.describe(files_per_input=2, keep_files=3)
        self.assertEqual(self.later(2 * expiry.GRACE)["done"], [])
        self.assertEqual((self.left(self.status()), self.stores()), ([], 3))
        # The oldest one has only two newer files now.
        self.site.call("remove-inputs", dict(inputs=report["inputs"][:1]))
        self.drain()
        self.assertEqual(self.later()["done"], [])
        self.assertEqual((self.left(self.status()), self.stores()), ([], 3))

    def test_what_the_rule_would_keep_now_stays(self):
        self.write(*range(1, 7))
        self.drain()
        self.assertEqual(self.left(self.drain()[0]), [(1, 2)])
        self.describe(files_per_input=2, keep_files=5)
        self.assertEqual(self.later()["done"], [])
        self.assertEqual((self.left(self.status()), self.stores()), ([], 3))
        self.describe(files_per_input=2, keep_files=3)
        self.assertEqual(self.left(self.later(2 * expiry.GRACE)), [(1, 2)])
        # A person removes some that were newer.
        self.site.call("remove-inputs", dict(inputs=self.status()["inputs"][:1]))
        self.drain()
        self.assertEqual(self.later(4 * expiry.GRACE)["done"], [])
        self.assertEqual((self.left(self.status()), self.stores()), ([], 3))

    def test_a_person_can_remove_all_of_it(self):
        self.write(1, 2, 3)
        report = self.drain()[0]
        (self.site.sources / "other.pcap").write_bytes(self.raw[0])
        self.site.call("import", dict(path="other.pcap", capture_point="roof"))
        self.site.call("remove-inputs", dict(inputs=report["inputs"]))
        self.site.call("refresh", {})
        found = self.status()["expired"]
        self.assertEqual((found["next"], found["still_there"]), ([], []))
        # It comes back, as without the rule.
        self.assertEqual(self.drain()[0]["files"], 3)

    def test_other_recorders_and_captures_are_left_alone(self):
        (self.site.sources / "other.pcap").write_bytes(self.raw[0])
        self.site.call("import", dict(path="other.pcap", capture_point="roof"))
        self.write(*range(1, 7))
        self.drain()
        self.drain()
        self.later()
        inputs = self.site.call("status", {})["inputs"]
        self.assertEqual(len(inputs), 3)
        self.assertIn("roof", str(inputs))

    def test_a_reader_holds_it_up_only_for_a_while(self):
        self.write(*range(1, 7))
        self.drain()
        self.drain()
        workspace = self.site.workspace
        workspace.reading = 1
        with patch.object(expiry, "PATIENCE", 0.1):
            self.assertEqual(self.later()["done"], [])
        self.assertEqual((self.left(self.status()), workspace.alone), ([(1, 2)], False))
        workspace.reading = 0
        self.assertEqual(self.later(2 * expiry.GRACE)["done"][0]["discarded"], 3)

    def test_a_snapshot_that_is_being_decoded_stays(self):
        self.describe(files_per_input=2, keep_files=3, decode=[502])
        self.write(1, 2, 3)

        def unready(workspace, now, *_):
            return decoding.Progress(now["jobs"][0]["after"], now["failed"])

        decoded = self.drain()[0]["decoded_snapshot"]
        self.write(4)
        with patch.object(follow, "DECODE_MS", 0), patch.object(decoding, "advance", unready):
            self.step()
            busy = self.step()["snapshot"]
            for n in (5, 6):
                self.write(n)
                self.step()
            self.assertEqual(self.left(self.step()), [(1, 2)])
            self.assertEqual(self.later()["done"][0]["discarded"], 2)
            self.assertLessEqual({busy, decoded}, set(self.pins()))
            self.assertEqual(self.status()["decoded_snapshot"], decoded)
            # They go too if there is no room for the next file.
            before = self.pins()
            self.write(7)
            denied = Problem(follow.FULL, "workspace", "free_space_or_raise_budget")
            with patch.object(self.site.workspace, "admit", side_effect=denied):
                report = self.step()
            self.assertTrue({busy, decoded}.isdisjoint(self.pins()), before)
            self.assertIsNone(report["decoded_snapshot"])
        self.assertEqual(self.drain()[0]["decoded_through"], 7)

    def test_a_full_disk_is_noticed_whoever_says_so(self):
        self.write(*range(1, 7))
        self.drain()
        self.write(7)
        workspace, usage = self.site.workspace, shutil.disk_usage(self.site.root)
        native = Problem("io", "output", "retry")
        with patch.object(workspace, "admit", side_effect=native):
            # The disk has room, so it is something else and the wait goes on.
            self.assertEqual(self.step()["error"]["error"], "io")
            self.assertEqual(self.left(self.status()), [(1, 2)])
        for error in (native, OSError(errno.ENOSPC, "full")):
            with (
                self.subTest(error),
                patch.object(workspace, "admit", side_effect=error),
                patch.object(follow.shutil, "disk_usage", return_value=usage._replace(free=1000)),
            ):
                report = self.step()
                self.assertEqual(report["error"]["error"], follow.FULL)
                self.assertEqual((self.left(report), self.stores()), ([], 2))
        with patch.object(workspace, "admit", side_effect=PermissionError):
            with self.assertRaises(Problem) as caught:
                self.step()
        self.assertEqual(caught.exception.code, "workspace_io")
        self.assertEqual(self.through(self.drain()[0]), (7, 7, 7))

    def test_it_begins_nothing_that_the_disk_has_no_room_for(self):
        self.describe(files_per_input=2, keep_files=3, decode=[502])
        self.write(*range(1, 7))
        self.drain()
        self.write(7)
        usage = shutil.disk_usage(self.site.root)._replace(free=100 << 20)
        (self.site.sources / "other.pcap").write_bytes(self.raw[0])
        with patch.object(follow.shutil, "disk_usage", return_value=usage):
            report = self.step()
            self.assertEqual((report["error"]["error"], report["files"]), (follow.FULL, 4))
            self.assertEqual((self.left(report), self.stores()), ([], 2))
            with self.assertRaises(Problem) as caught:
                self.site.call("import", dict(path="other.pcap", capture_point="roof"))
            self.assertEqual(caught.exception.code, follow.FULL)
            # Stored results that can be made again go for it.
            self.assertEqual(self.site.workspace.short(usage.free + 1000, 0)[0], 1000)
        self.assertEqual(self.step()["indexed_through"], 7)
        self.assertEqual(self.step()["expired"]["through"], 4)
        with patch.object(follow.shutil, "disk_usage", return_value=usage):
            self.assertTrue(self.step()["decode_storage_full"])
        self.assertEqual(self.drain()[0]["decoded_through"], 7)

    def test_the_disk_is_full_before_the_first_result(self):
        self.describe(decode=[502])
        self.write(1)
        self.step()
        # Not even the empty tables fit.
        with patch.object(transaction_store, "MAX_BYTES", 8192):
            report = self.step()
        self.assertEqual((report["decode_storage_full"], report["decode_error"]), (True, None))
        self.assertEqual(self.drain()[0]["decoded_through"], 1)

    def test_old_files_go_although_decoding_fails(self):
        self.describe(files_per_input=2, keep_files=3, decode=[502])
        self.write(*range(1, 7))
        self.drain()
        self.drain()
        with patch.object(decoding, "advance", side_effect=OSError(errno.EIO, "broken")):
            self.write(7)
            self.step()
            self.step()
            self.assertEqual(self.step()["decode_error"]["error"], "workspace_io")
            self.assertGreater(self.later()["done"][0]["discarded"], 2)
        with patch.object(decoding, "advance", side_effect=OSError(errno.ENOSPC, "full")):
            self.assertTrue(self.step()["decode_storage_full"])

    def test_what_could_not_be_removed_is_not_counted(self):
        self.write(*range(1, 7))
        self.drain()
        with patch.object(discard, "remove", side_effect=OSError(errno.ENOSPC, "full")):
            for _ in range(2):
                report = self.step()
                self.assertEqual(report["error"]["error"], follow.FULL)
                found = report["expired"]
                self.assertEqual((found["inputs"], found["files"], found["through"]), (0, 0, None))
        found = self.step()["expired"]
        self.assertEqual((found["inputs"], found["files"], found["through"]), (1, 2, 2))

    def test_old_files_go_although_importing_fails(self):
        self.write(*range(1, 7))
        self.drain()
        self.write(7)
        limit = Problem("input_limit", "workspace", "reduce_input")
        # Without room on the disk another error is still what it is, and the first one counts.
        failed = Problem("native_failure", "x", "retry")
        usage = shutil.disk_usage(self.site.root)._replace(free=1000)
        with (
            patch.object(self.site.workspace, "admit", side_effect=limit),
            patch.object(self.site.workspace, "refresh", side_effect=failed),
            patch.object(follow.shutil, "disk_usage", return_value=usage),
        ):
            self.assertEqual(self.step()["error"]["error"], limit.code)
        with patch.object(self.site.workspace, "admit", side_effect=limit):
            report = self.step()
            self.assertEqual((report["error"]["error"], report["files"]), (limit.code, 4))
            self.assertEqual(len(self.sessions(report["snapshot"])["rows"]), 4)
            self.assertEqual(self.left(report), [(1, 2)])
            self.assertEqual(self.later()["done"][0]["discarded"], 3)
        self.assertEqual(self.through(self.drain()[0]), (7, 7, 7))

    def test_a_late_file_without_room_ends_no_wait(self):
        self.describe(files_per_input=2, keep_files=3, missing_after=1)
        self.write(1, 2, 3, 5, 6)
        self.drain()
        self.assertEqual(self.left(self.drain()[0]), [(1, 2)])
        self.write(4)
        denied = Problem(follow.FULL, "workspace", "free_space_or_raise_budget")
        with patch.object(self.site.workspace, "admit", side_effect=denied):
            report = self.step()
        self.assertEqual(report["error"]["error"], follow.FULL)
        self.assertEqual(self.left(report), [(1, 2)])

    def test_only_a_snapshot_that_frees_something_goes_beyond_the_budget(self):
        self.write(1)
        denied = Problem(follow.FULL, "workspace", "free_space_or_raise_budget")
        with patch.object(self.site.workspace, "refresh", side_effect=denied) as refresh:
            self.assertEqual(self.step()["error"]["error"], follow.FULL)
        self.assertEqual(refresh.call_count, 1)

    def test_the_wait_begins_when_the_input_is_not_shown_any_more(self):
        self.write(*range(1, 7))
        self.drain()
        shown = self.status()["snapshot"]
        denied = Problem("native_failure", "x", "retry")
        with patch.object(self.site.workspace, "refresh", side_effect=denied):
            self.assertEqual(self.step()["snapshot"], shown)
            self.later(expiry.GRACE)
        later = expiry.GRACE + expiry.EVERY + 1
        self.assertEqual(self.later(later)["snapshot"] == shown, False)
        self.assertIn(shown, self.pins())
        self.later(2 * expiry.GRACE)
        self.assertIn(shown, self.pins())
        # The computer was started again, so its clock begins at 0.
        self.later(-expiry.clock())
        self.assertIn(shown, self.pins())
        self.assertEqual(self.later()["done"][0]["discarded"], 3)

    def test_a_new_snapshot_has_room_if_old_ones_go_after_it(self):
        self.write(*range(1, 7))
        self.drain()
        workspace = self.site.workspace
        room = census(self.site.root / "workspace").bytes + (20 << 20)
        self.write(7)
        with patch.object(workspace.budget, "limit", room), patch.object(workspace, "limit", room):
            report = self.step()
            self.assertEqual(report["error"]["error"], follow.FULL)
            self.assertEqual((self.left(report), self.stores()), ([], 2))
            self.assertEqual(self.sessions(report["snapshot"])["coverage"]["sessions"], 4)
            self.assertEqual(self.through(report), (7, 6, 6))
        self.assertEqual(self.through(self.drain()[0]), (7, 7, 7))

    def test_a_file_that_cannot_be_deleted_is_tried_again(self):
        self.write(*range(1, 7))
        self.drain()
        self.drain()
        with patch.object(discard.shutil, "rmtree", side_effect=PermissionError):
            report = self.later()
        self.assertEqual(report["expired"]["error"]["error"], "workspace_io")
        self.assertEqual((report["condition"], self.stores()), ("failing", 3))
        # Too soon to look again, so the error stays.
        self.assertEqual(self.later(expiry.GRACE + 10)["condition"], "failing")
        report = self.later(2 * expiry.GRACE)
        self.assertEqual((report["condition"], self.stores()), ("current", 2))
        self.assertGreater(report["done"][0]["freed_bytes"], 0)
        self.assertEqual(self.later(3 * expiry.GRACE)["done"], [])

    def test_without_the_rule_its_last_failure_does_not_count(self):
        self.write(*range(1, 7))
        self.drain()
        self.drain()
        with patch.object(discard, "discard", side_effect=PermissionError):
            self.assertEqual(self.later()["condition"], "failing")
        self.describe(files_per_input=2)
        self.assertEqual(self.step()["condition"], "current")

    def test_a_failure_is_told_and_holds_up_nothing(self):
        self.write(*range(1, 7))
        self.drain()
        self.drain()
        broken = Problem("snapshot_dependency_missing", "receipts", "restore_dependency")
        with patch.object(expiry.discard, "discard", side_effect=broken):
            report = self.later()
        self.assertEqual(report["expired"]["error"]["error"], broken.code)
        self.assertEqual((report["condition"], report["error"]), ("failing", None))
        self.write(7)
        self.assertEqual(self.through(self.step()), (7, 7, 7))
        report = self.later(2 * expiry.GRACE)
        self.assertEqual((report["condition"], report["expired"]["error"]), ("current", None))

    def test_all_stays_without_a_word(self):
        self.describe(files_per_input=2)
        self.write(*range(1, 7))
        report = self.drain()[0]
        self.assertEqual((report["files"], self.later()["expired"]), (6, None))
        self.site.call("remove-inputs", dict(inputs=report["inputs"][:1]))
        self.drain()
        self.later()
        self.assertEqual((len(self.pins()), self.stores()), (4, 3))


def counted(n, *reports, packets=1):
    """A file of a recorder with several interfaces. Each report is a name, how many packets the
    interface dropped and how many the system did, where None says nothing."""
    interfaces = list(dict.fromkeys(name for name, *_ in reports))
    raw = pcapng.shb()
    for name in interfaces:
        options = pcapng.opt(2, name.encode()) + pcapng.opt(0, b"")
        raw += pcapng.block(1, struct.pack("<HHI", 1, 0, 65535) + options)
    frame = pcapng.eth(pcapng.ipv4(pcapng.udp(b"packet"), 17))
    for i in range(packets):
        raw += pcapng.epb(0, n * 1_000_000 + i, frame)
    for name, *said in reports:
        options = b"".join(
            pcapng.opt(code, struct.pack("<Q", value))
            for code, value in zip((5, 7), said, strict=True)
            if value is not None
        )
        body = struct.pack("<III", interfaces.index(name), 0, n) + options
        raw += pcapng.block(5, body + pcapng.opt(0, b""))
    return raw


class Counts(Following):
    """What the recorder says about its losses, and the totals of its files."""

    FIGURES = (
        "files",
        "packets",
        "packets_cut_by_snaplen",
        "files_without_counts",
        "packets_dropped_by_recorder",
    )

    def setUp(self):
        super().setUp()
        self.describe(files="trace_{n}.pcapng", missing_after=1)

    def take(self, n, *reports, **options):
        self.write(n, pattern="trace_{:05}.pcapng", raw=counted(n, *reports, **options))
        return self.drain()[0]

    def dropped(self, report):
        """The least that was lost, and what each interface said last and in which file."""
        found = report["packets_dropped_by_recorder"]
        # The recorder check counts for itself, from the files.
        there = {
            int(path.stem[-5:]): recorder_ledger.File(recorder_ledger.survey(path), None)
            for path in self.folder.glob("trace_*.pcapng")
        }
        if len(there) == report["files"]:
            self.assertEqual(recorder_ledger.dropped(there), found["packets"])
        return found["packets"], {
            row["interface"]: (row["ifdrop"], row["osdrop"], row["place"])
            for row in found["interfaces"]
        }

    def figures(self, report):
        return {name: report[name] for name in self.FIGURES}

    def test_a_file_that_comes_late_does_not_turn_the_count_back(self):
        self.take(1, ("eth1", 10, None))
        report = self.take(3, ("eth1", 30, None), packets=5)
        self.assertEqual(self.dropped(report), (30, {"eth1": (30, None, 3)}))
        report = self.take(2, ("eth1", 20, None), packets=3)
        self.assertEqual((report["files"], report["packets"]), (3, 9))
        self.assertEqual(self.dropped(report), (30, {"eth1": (30, None, 3)}))
        self.assertEqual(report["packets_dropped_by_recorder"]["restarts"]["count"], 0)

    def test_a_smaller_count_means_that_the_recorder_was_started_again(self):
        self.take(1, ("eth1", 30, 2), ("eth2", 5, None))
        self.take(3, ("eth1", 8, 9), ("eth2", 7, None))
        report = self.take(4, ("eth1", 9, 9), ("eth2", 7, None))
        restarts = report["packets_dropped_by_recorder"]["restarts"]
        fell = dict(interface="eth1", counter="ifdrop", before=30, after=8)
        self.assertEqual(restarts, dict(count=1, latest=[dict(place=3, fell=[fell])]))
        # 30 before it and 9 since then, and 7 at the other one, whose count went on.
        self.assertEqual(self.dropped(report), (46, {"eth1": (9, 9, 4), "eth2": (7, None, 4)}))
        # The file in between says that it was earlier.
        report = self.take(2, ("eth1", 4, 0), ("eth2", 6, None))
        restarts = report["packets_dropped_by_recorder"]["restarts"]
        self.assertEqual((restarts["count"], restarts["latest"][0]["place"]), (1, 2))
        self.assertEqual(
            {
                (row["counter"], row["before"], row["after"])
                for row in restarts["latest"][0]["fell"]
            },
            {("ifdrop", 30, 4), ("osdrop", 2, 0)},
        )
        self.assertEqual(self.dropped(report)[0], 46)

    def test_no_report_is_not_zero_and_the_two_counts_are_not_added(self):
        report = self.take(1, ("eth1", None, None), ("eth2", None, None))
        self.assertIsNone(report["packets_dropped_by_recorder"])
        report = self.take(2, ("eth1", 0, None), ("eth2", None, None))
        said = {"eth1": (0, None, 2), "eth2": (None, None, None)}
        self.assertEqual(self.dropped(report), (0, said))
        report = self.take(3, ("eth1", 5, 3), ("eth2", None, 1))
        self.assertEqual(self.dropped(report), (6, {"eth1": (5, 3, 3), "eth2": (None, 1, 3)}))
        # A file without a report takes nothing back, and says itself how old the last one is.
        report = self.take(4, ("eth1", None, None), ("eth2", None, 2))
        self.assertEqual(self.dropped(report), (7, {"eth1": (5, 3, 3), "eth2": (None, 2, 4)}))

    def test_the_totals_do_not_need_the_notes(self):
        with patch.object(follow.Follower, "_save"):
            self.take(1, ("eth1", 30, 1), packets=4)
        self.take(3, ("eth1", 2, 1), packets=2)
        # A new interface needs a new input, and the count goes on there.
        self.take(4, ("eth1", 6, 1), ("eth2", 1, None))
        expected = self.figures(self.take(2, ("eth1", 31, 1), packets=3))
        self.assertEqual((expected["files"], expected["packets"]), (4, 10))
        self.assertEqual(expected["packets_dropped_by_recorder"]["packets"], 31 + 6 + 1)
        (path,) = (self.repo.path / follow.FOLDER).iterdir()
        for damage in (None, b"", b"{", b'{"schema":"pcap-evidence.recorder-state.v1"}'):
            path.unlink() if damage is None else path.write_bytes(damage)
            fresh = Workspace(self.repo.path.parent, self.site.sources, binary().parent)
            report = fresh.call("follow", dict(path="line4/recorder.json"))
            self.assertEqual(self.figures(report), expected)
        # A backup leaves the notes out.
        copy = self.site.root / "copy"
        backup.transfer(self.repo.path.parent, copy, binary().parent)
        restored = Workspace(copy, self.site.sources, binary().parent)
        report = restored.call("follow-status", dict(path="line4/recorder.json"))
        self.assertEqual(self.figures(report), expected)
        self.assertTrue(restored.call("verify-workspace", {})["intact"])

    def test_files_without_counts_are_not_taken_for_empty_ones(self):
        """An earlier version did not keep the counts with the file."""
        add = repository.add

        def earlier(repo, manifest, found, *rest):
            return add(repo, manifest, found._replace(figures=None), *rest)

        with patch.object(repository, "add", earlier):
            report = self.take(1, ("eth1", 1, 1), packets=5)
        self.assertEqual((report["files"], report["packets"]), (1, 0))
        self.assertEqual(report["files_without_counts"], 1)
        self.assertIsNone(report["packets_dropped_by_recorder"])
        report = self.take(2, ("eth1", 2, 1), packets=3)
        self.assertEqual((report["packets"], report["files_without_counts"]), (3, 1))
        self.assertEqual(self.dropped(report)[0], 2)

    def test_a_sum_has_a_limit_of_restarts_that_it_shows(self):
        data = dict(
            declared=dict(header=dict(interfaces=[dict(id=0, link_type=1, name="eth1")])),
            objects=[dict(status="committed")] * 60,
            figures={
                n: dict(
                    packets="1",
                    cut="0",
                    interfaces=[
                        dict(section=0, name="eth1", link_type=1, nth=0, osdrop=None)
                        | dict(ifdrop=str(n % 2))
                    ],
                )
                for n in range(1, 61)
            },
        )
        found = recorder_counts.totals([follow.Input("key", data, list(range(1, 61)))], 20)
        restarts = found.dropped["restarts"]
        self.assertEqual((restarts["count"], len(restarts["latest"])), (30, 20))
        self.assertEqual([row["place"] for row in restarts["latest"][:2]], [60, 58])
        self.assertEqual((found.packets, found.dropped["packets"]), (60, 30))


class History(Following):
    """What went wrong stays in the report when the file has gone."""

    def past(self, report):
        return {
            kind: (kept["count"], [row["file"] for row in kept["latest"]])
            for kind, kept in report["history"].items()
            if kind != "since"
        }

    def test_a_trouble_stays_known_after_the_file_has_left(self):
        self.write(1)
        self.assertEqual(
            self.past(self.step()), dict(refused=(0, []), changed=(0, []), crashed=(0, []))
        )
        self.write(1, raw=self.raw[1])
        self.write(2, raw=b"no capture")
        report = self.step()
        expected = dict(
            refused=(1, ["trace_00002.pcap"]), changed=(1, ["trace_00001.pcap"]), crashed=(0, [])
        )
        self.assertEqual(self.past(report), expected)
        (refused,), (changed,) = (
            report["history"][kind]["latest"] for kind in ("refused", "changed")
        )
        self.assertEqual((refused["error"], refused["times"]), ("bad_magic", 1))
        self.assertEqual((changed["bytes"], changed["sha256"]), (len(self.raw[1]), None))
        self.assertEqual(changed["imported_sha256"], hashlib.sha256(self.raw[0]).hexdigest())
        self.assertLessEqual(report["history"]["since"], refused["first"])
        for name in ("trace_00001.pcap", "trace_00002.pcap"):
            (self.folder / name).unlink()
        report = self.step()
        self.assertEqual(
            (report["refused"]["count"], report["changed_after_import"]["count"]), (0, 0)
        )
        self.assertEqual(self.past(report), expected)
        fresh = Workspace(self.repo.path.parent, self.site.sources, binary().parent)
        self.assertEqual(
            self.past(fresh.call("follow", dict(path="line4/recorder.json"))), expected
        )

    def test_the_same_trouble_counts_once(self):
        self.write(1)
        self.step()
        self.write(1, raw=self.raw[1])
        self.write(2, raw=b"no capture")
        self.step()
        # Other programs try it again, and somebody touches the other one.
        (path,) = (self.repo.path / follow.FOLDER).iterdir()
        state = unsigned(path)
        state["refused"]["trace_00002.pcap"]["programs"] = "earlier"
        path.write_bytes(canonical(state))
        os.utime(self.folder / "trace_00001.pcap", (1, 1))
        report = self.step()
        once = dict(refused=1, changed=1, crashed=0)
        self.assertEqual({k: n for k, (n, _) in self.past(report).items()}, once)
        self.assertEqual(
            [report["history"][kind]["latest"][0]["times"] for kind in ("refused", "changed")],
            [2, 2],
        )
        # Another content is another trouble.
        self.write(2, raw=b"no capture either")
        self.assertEqual(self.past(self.step())["refused"], (2, ["trace_00002.pcap"] * 2))

    def test_many_troubles_are_counted_but_not_all_kept(self):
        with patch.object(follow, "TROUBLES", 3), patch.object(follow, "SHOWN", 2):
            for n in range(1, 6):
                self.write(1, raw=b"no capture %d" % n)
                report = self.step()
        self.assertEqual(report["history"]["refused"]["count"], 5)
        self.assertEqual(len(report["history"]["refused"]["latest"]), 2)
        (path,) = (self.repo.path / follow.FOLDER).iterdir()
        kept = json.loads(path.read_bytes())["history"]["kinds"]["refused"]
        self.assertEqual((kept["count"], len(kept["files"])), (5, 3))
        # An unreadable file is tried every minute, also when there is no room to note it.
        follower = follow.Follower(self.site.workspace, dict(path="line4/recorder.json"))
        with patch.object(follow, "TROUBLES", 1):
            for _ in range(3):
                for name in ("a", "b"):
                    follower._refuse(name, Problem("file_unreadable", "member", "retry"), [1])
        self.assertEqual(follower.state["history"]["kinds"]["refused"]["count"], 5 + 2)


class Decoding(Following):
    def ready(self, pin, **request):
        """Search everything in a snapshot without a replay."""
        with patch("tools.desktop.investigation.jobs.Jobs.run", side_effect=AssertionError):
            found = self.site.search(snapshot=pin, page_size=1, **request)
        # A gap in the files is no lack of decoding.
        missing = bool(found["missing_members"])
        self.assertEqual(found["coverage"], "incomplete" if missing else "complete")
        counts = found["counts"]
        self.assertEqual((counts["pending"], counts["unavailable"], found["exhausted"]), (0, 0, []))
        return counts["matched"]

    def begin(self):
        """Import what there is and begin to decode it, without getting anywhere."""

        def unready(workspace, now, *_):
            return decoding.Progress(now["jobs"][0]["after"], now["failed"])

        with (
            patch.object(follow, "DECODE_MS", 0),
            patch.object(follow.decoding, "advance", unready),
        ):
            self.assertEqual(self.step()["condition"], "decoding")
            return self.step()

    def test_files_that_come_during_a_round_wait_for_the_next(self):
        """Every file changes what an open connection decodes to. Following each of them would
        never get to the end of any."""
        self.describe(decode=[502])
        self.write(1)
        first = self.begin()["snapshot"]
        self.write(2, 3)
        report = self.begin()
        self.assertEqual((report["searchable_through"], report["decoded_through"]), (3, None))
        self.assertEqual((report["decode_pending"], report["decoded_snapshot"]), (3, None))
        report = self.step()
        self.assertEqual((report["decoded_through"], report["decode_pending"]), (1, 2))
        self.assertEqual(report["decoded_snapshot"], first)
        self.assertEqual(self.ready(first), 20)
        # The rounds after the first take only what came since.
        since = []

        def advance(workspace, now, *rest):
            since.append(now["jobs"][0]["since"])
            return advanced(workspace, now, *rest)

        advanced = decoding.advance
        with patch.object(follow.decoding, "advance", advance):
            report = self.step()
        self.assertEqual(since, [2])
        self.assertEqual((report["decoded_through"], report["decode_pending"]), (3, 0))
        self.assertEqual(report["decoded_snapshot"], report["snapshot"])
        self.assertEqual(self.ready(report["snapshot"]), 60)

    def test_a_round_whose_snapshot_is_gone_begins_again(self):
        self.describe(decode=[502])
        self.write(1)
        first = self.begin()["snapshot"]
        self.write(2)
        self.begin()
        self.site.call("discard-snapshots", dict(snapshots=[first]))
        self.assertEqual(self.status()["decode_pending"], 2)
        report, done = self.drain()
        self.assertEqual(done, [dict(decoded=2, files=2)])
        self.assertEqual(self.ready(report["snapshot"]), 40)

    def test_a_late_file_and_those_after_it_are_decoded(self):
        self.describe(decode=[502], missing_after=1, first=1)
        self.write(1, 3, 4)
        report, _ = self.drain()
        self.assertEqual((report["decoded_through"], report["missing"]["first"]), (4, [2]))
        self.write(2)
        report, _ = self.drain()
        self.assertEqual((report["decoded_through"], report["missing"]["count"]), (4, 0))
        self.assertEqual(self.ready(report["snapshot"]), 80)

    def test_a_decoded_file_is_searched_without_decoding_again(self):
        self.describe(decode=[502])
        self.write(1, 2)
        # Whoever looks at the new files does not wait for their decoding.
        report = self.step()
        self.assertEqual((report["searchable_through"], report["decoded_through"]), (2, None))
        self.assertEqual((report["condition"], report["more"]), ("decoding", True))
        report = self.step()
        self.assertEqual((report["decoded_through"], report["decode_pending"]), (2, 0))
        self.assertEqual(report["condition"], "current")
        self.assertEqual(self.ready(report["snapshot"]), 40)
        self.write(3)
        report, _ = self.drain()
        self.assertEqual((report["searchable_through"], report["decoded_through"]), (3, 3))

    def test_the_points_of_stations_are_decoded_too(self):
        plant = Plant().connect("a").read("a").close("a")
        for port, name, message in (
            (stations.DNP3, "b", stations.dnp3(129, stations.points(30, 2, 7, b"\1\2\0"))),
            (stations.IEC104, "c", stations.iec104(0, 0, 11, 3, stations.at(9) + b"\5\0\0")),
        ):
            plant.connect(name, service=port).send(name, 1, message)
            plant.close(name)
        self.raw = [plant.pcap()]
        self.describe(decode=[502, stations.DNP3, stations.IEC104])
        self.write(1)
        report, _ = self.drain()
        self.assertEqual((report["decoded_through"], report["not_decoded"]["count"]), (1, 0))
        self.assertEqual(self.ready(report["snapshot"]), 1)
        self.assertEqual(self.ready(report["snapshot"], relation="points"), 2)

    def test_a_recorder_says_which_protocol_a_port_has(self):
        plant = Plant().connect("a", service=5020).read("a").close("a")
        plant.connect("b", service=20100)
        plant.send("b", 1, stations.dnp3(129, stations.points(30, 2, 7, b"\1\2\0")))
        self.raw = [plant.close("b").pcap()] * 2
        self.describe(decode=[5020, 20100])
        self.write(1)
        before, _ = self.drain()
        question = dict(snapshot=before["snapshot"], mode="available", relation="items")
        found = self.site.call("search-transactions", question)
        self.assertEqual((found["coverage"], found["counts"]["matched"]), ("incomplete", 0))
        # Also of files that it has already.
        self.describe(decode=dict(modbus=[5020], dnp3=[20100]))
        report, _ = self.drain()
        self.assertNotEqual(report["snapshot"], before["snapshot"])
        self.assertEqual((report["decoded_through"], report["decode_pending"]), (1, 0))
        self.assertEqual(self.ready(report["snapshot"]), 1)
        self.assertEqual(self.ready(report["snapshot"], relation="points"), 1)
        ports = dict(modbus=[502, 5020], dnp3=[20000, 20100], iec104=[2404])
        self.assertEqual(self.site.call("status", {})["ports"], ports)
        self.assertEqual(self.drain()[0]["snapshot"], report["snapshot"])

    def test_a_long_connection_on_a_named_port_is_divided_as_a_search_divides_it(self):
        """The index has no sign of its protocol, because it was open when the capture began."""
        plant = Plant().connect("a", service=20100)
        plant.records.clear()
        for n in range(500):
            answer = stations.dnp3(129, stations.points(30, 2, 7, b"\1\2\0"), sequence=n % 16)
            plant.at(1 + n / 10).send("a", 1, answer)
        self.raw = [plant.pcap()]
        self.describe(decode=dict(dnp3=[20100]))
        self.write(1)
        report, _ = self.drain()
        self.assertEqual((report["decoded_through"], report["decode_pending"]), (1, 0))
        self.assertEqual(self.ready(report["snapshot"], relation="points"), 500)

    def test_two_that_do_not_agree_about_a_port_are_both_imported(self):
        self.describe(decode=dict(modbus=[5020]))
        self.write(1)
        first, _ = self.drain()
        self.describe(decode=dict(dnp3=[5020]))
        self.write(2)
        report = self.step()
        self.assertEqual(report["decode_error"]["error"], "port_of_two_protocols")
        # The next files do not wait for the correction.
        self.assertIsNone(report["error"])
        self.assertEqual((report["condition"], report["searchable_through"]), ("failing", 2))
        self.assertNotEqual(report["snapshot"], first["snapshot"])
        self.assertEqual(self.status()["snapshot"], report["snapshot"])
        # A person decides.
        self.site.call("refresh", dict(ports=dict(modbus=[502])))
        report, _ = self.drain()
        self.assertIsNone(report["decode_error"])
        ports = dict(modbus=[502], dnp3=[5020, 20000], iec104=[2404])
        self.assertEqual(self.site.call("status", {})["ports"], ports)

    def test_only_the_rows_stay_and_they_stay(self):
        """A connection that ended long ago is not decoded again in a later snapshot. The rows
        of one that goes on replace those of before."""
        plant = Plant().connect("a").connect("b", client="192.0.2.9").read("b").close("b")
        self.raw = []
        for _ in range(6):
            self.raw.append(plant.read("a", 100, 7).pcap())
            plant.records = []
        self.describe(decode=[502])
        with patch.object(transaction_store, "MAX_VIEWS", 2):
            for n in range(1, 7):
                self.write(n)
                report, _ = self.drain()
                self.assertEqual(report["decoded_through"], n)
                for name in ("results", "replay-jobs", "replay-work"):
                    self.assertEqual(list((self.repo.path / name).iterdir()), [])
        with closing(sqlite3.connect(self.repo.path / "search.v1")) as db:
            self.assertEqual(db.execute("SELECT count(*) FROM projections").fetchone(), (3,))
        request = dict(snapshot=report["snapshot"], mode="complete")
        with patch("tools.desktop.investigation.jobs.Jobs.run", side_effect=AssertionError):
            found = self.site.call("search-transactions", request)
        self.assertEqual((found["coverage"], len(found["rows"])), ("complete", 7))
        # Opening one of them makes its result again and compares it.
        row = found["rows"][0]
        request = dict(key=row["analysis_key"], session=row["session"])
        request |= dict(snapshot=report["snapshot"], bundle_sha256=row["bundle_sha256"])
        self.site.call("open-job", request)
        self.assertEqual(
            [path.name for path in (self.repo.path / "results").iterdir()], [row["analysis_key"]]
        )

    def test_a_question_about_it_gets_an_answer(self):
        """Nothing but rows is left of what was decoded in advance. The evidence for an answer is
        made again, and has to be that of these rows."""
        plant = Plant().connect("a").write("a", 100, 1).write("a", 100, 2).close("a")
        self.raw = [plant.pcap()]
        self.describe(decode=[502], capture_point="tap-0")
        self.write(1)
        self.site.pin = self.drain()[0]["snapshot"]
        label(
            self.site, dict(endpoint=endpoint(self.site, "tap-0"), name="PLC-1", aliases=["pump"])
        )
        results = self.repo.path / "results"
        self.assertEqual(list(results.iterdir()), [])
        answer = ask(self.site)
        told = [claim for claim in answer["claims"] if claim["kind"] == "write"]
        self.assertEqual([claim["outcome"] for claim in told], ["supported", "supported"])
        labels = {part["outcome"] for claim in told for part in claim["statements"]}
        self.assertEqual(labels, {"verified"})
        self.assertEqual(answer["coverage"]["coverage"], "complete")
        self.assertEqual(list(results.iterdir()), [])
        # Rows of another result are no evidence.
        with closing(sqlite3.connect(self.repo.path / "search.v1")) as db:
            db.execute("UPDATE projections SET result_sha256=?", ("0" * 64,))
            db.execute("UPDATE findings SET result_sha256=?", ("0" * 64,))
            db.commit()
        with self.assertRaises(Problem) as caught:
            ask(self.site)
        self.assertEqual(caught.exception.code, "reproduction_mismatch")

    def test_decoding_goes_on_where_it_stopped(self):
        self.describe(decode=[502])
        self.write(1, 2)
        with patch.object(follow, "DECODE_MS", 0), patch.object(follow, "GLANCE_MS", 0):
            for _ in range(2):
                report = self.step()
                self.assertEqual((report["condition"], report["more"]), ("decoding", True))
                self.assertEqual((report["decoded_through"], report["decode_pending"]), (None, 2))
        report, done = self.drain()
        self.assertEqual(report["decoded_through"], 2)
        self.assertEqual(done, [dict(decoded=2, files=2)])

    def test_a_new_file_does_not_wait_for_the_decoding(self):
        self.describe(decode=[502])
        self.write(1)
        self.step()
        glances = []

        def glance(workspace, now, finished, ports, milliseconds, *_):
            glances.append(milliseconds)
            if len(glances) == 4:
                self.write(2)
            return decoding.Progress(now["jobs"][0]["after"], now["failed"])

        with patch.object(follow.decoding, "advance", glance):
            report = self.step()
        self.assertEqual(glances, 4 * [1000])
        self.assertTrue(report["more"])
        self.assertEqual(self.step()["searchable_through"], 2)
        self.assertEqual(self.drain()[0]["decoded_through"], 2)

    def test_decoding_reads_and_tries_nothing_twice(self):
        self.describe(decode=[502])
        self.write(1)
        exported, tried = drilldown.export, []

        def export(call, data, session, *args, **options):
            # One of the two connections fails whenever it is tried.
            tried.append(session)
            if session == tried[0]:
                raise Problem("limit_exceeded", "session", "reduce_input")
            return exported(call, data, session, *args, **options)

        with patch("tools.desktop.investigation.drilldown.export", export):
            report = self.drain()[0]
        self.assertEqual(report["decoded_through"], 1)
        self.assertEqual(report["not_decoded"]["count"], 1)
        self.assertEqual(report["not_decoded"]["first"][0]["reason"], "replay_limit")
        # A lost record leads to another look at everything.
        (self.repo.path / "recorders").rename(self.site.root / "lost")
        with (
            patch("tools.desktop.investigation.jobs.Jobs.run", side_effect=AssertionError),
            patch("tools.desktop.investigation.transaction_store._Batch.get", side_effect=OSError),
        ):
            again = self.drain()[0]
        self.assertEqual((again["decoded_through"], again["condition"]), (1, "current"))
        self.assertEqual(again["not_decoded"], report["not_decoded"])
        # Somebody who asks for everything gets another attempt.
        self.assertEqual(self.site.search(snapshot=report["snapshot"])["counts"]["evaluated"], 2)

    def test_a_connection_whose_rows_are_refused_does_not_stop_the_decoding(self):
        self.describe(decode=[502])
        self.write(1)
        build, refused = transaction_rows.build, []

        def refuse(result, data):
            session = result["inputs"]["session"]
            refused[:] = refused or [session]
            if session == refused[0]:
                raise Problem("transaction_evidence_mismatch", "replay", "verify_job")
            return build(result, data)

        self.site.workspace.ahead = 0
        native = patch.object(row_index, "make", side_effect=Problem("native_failure", "", ""))
        with native, patch.object(transaction_rows, "build", refuse):
            report = self.drain()[0]
        self.assertEqual((report["decoded_through"], report["decode_error"]), (1, None))
        ((one,), count) = (report["not_decoded"][name] for name in ("first", "count"))
        self.assertEqual((one["session"], one["reason"], count), (refused[0], "replay_failed", 1))
        self.assertEqual(self.site.search(snapshot=report["snapshot"])["counts"]["evaluated"], 2)

    def test_a_connection_that_becomes_too_long_is_decoded_from_its_beginning(self):
        """Its parts are new results. Later each file also changes parts that end before it."""
        plant = Plant().connect("a")
        self.raw = []
        for n in range(8):
            for poll in range(10):
                plant.at(10 * n + poll).read("a", poll, n)
            self.raw.append(plant.pcap())
            plant.records = []
        self.describe(decode=[502])
        size = ("--part-packets", "20", "--part-payload-bytes", "100000")
        with patch.multiple(
            parts, SIZE=size, fits=lambda row: sum(map(int, row["packets"].values())) <= 90
        ):
            for n in range(1, 9):
                self.write(n)
                report, _ = self.drain()
                self.assertEqual(report["decoded_through"], n)
                # Each file holds ten polls.
                self.assertGreaterEqual(self.ready(report["snapshot"]), 10 * n)
            found = self.site.search(snapshot=report["snapshot"])
        self.assertEqual(found["counts"]["parts"], 9)

    def test_decoding_one_connection_at_a_time_gets_to_the_end(self):
        plant = Plant()
        for n in range(9):
            plant.connect(n, client=f"192.0.2.{n + 9}").read(n, n, n)
        self.describe(decode=[502])
        self.write(1, raw=plant.pcap())
        self.step()
        with (
            patch.object(follow, "DECODE_MS", 0),
            patch.object(follow, "GLANCE_MS", 0),
            patch.object(drilldown, "export", wraps=drilldown.export) as export,
        ):
            report, done = self.drain()
        self.assertEqual((report["decoded_through"], done), (1, [dict(decoded=1, files=1)]))
        self.assertEqual(export.call_count, 9)
        self.assertEqual(self.ready(report["snapshot"]), 9)

    def test_a_full_store_of_results_stops_the_decoding_only(self):
        self.describe(decode=[502])
        self.write(1)
        denied = Problem("workspace_disk_budget", "workspace", "free_space_or_raise_budget")
        full = decoding.Progress(None, {}, full=True)
        for outcome in (dict(return_value=full), dict(side_effect=denied)):
            with self.subTest(outcome=outcome):
                with patch.object(follow.decoding, "advance", **outcome):
                    report, _ = self.drain()
                self.assertTrue(report["decode_storage_full"])
                self.assertEqual((report["more"], report["searchable_through"]), (False, 1))
                self.assertEqual((report["error"], report["decoded_through"]), (None, None))
        self.assertEqual(self.drain()[0]["decoded_through"], 1)

    def test_too_little_space_for_decoding_is_no_failure_of_the_import(self):
        self.describe(decode=[502])
        self.site.workspace.limit = self.site.workspace.budget.limit = 190 << 20
        for n in (1, 2):
            self.write(n)
            report = self.drain()[0]
            self.assertEqual((report["condition"], report["error"]), ("current", None))
            self.assertEqual((report["searchable_through"], report["decoded_through"]), (n, None))
            self.assertTrue(report["decode_storage_full"])

    def test_the_status_says_when_results_made_room_for_newer_ones(self):
        plant = Plant()
        for n in range(40):
            plant.connect(n, client=f"192.0.2.{n + 9}").read(n, n, n)
        self.raw = [plant.pcap()]
        self.describe(decode=[502])
        self.write(1)
        limits = dict(MAX_BYTES=140_000, ROOM=40_000)
        with (
            patch.multiple("tools.desktop.investigation.transaction_store", **limits),
            patch.object(follow, "GLANCE_MS", 0),
        ):
            report = self.drain()[0]
        self.assertEqual((report["decoded_through"], report["decoded_dropped"]), (1, True))
        found = self.site.search(mode="available", snapshot=report["snapshot"])
        self.assertGreater(found["counts"]["pending"], 0)
        # The newest ones are there.
        self.assertGreater(found["counts"]["evaluated"], 0)

    def test_what_stops_the_decoding_does_not_hold_up_the_files(self):
        self.describe(decode=[502])
        self.write(1)
        broken = Problem("invalid_projection", "decoder_result", "rebuild")
        with patch.object(follow.decoding, "advance", side_effect=broken):
            self.step()
            report = self.step()
            self.assertEqual((report["condition"], report["more"]), ("failing", False))
            self.assertEqual(report["decode_error"]["error"], "invalid_projection")
            # An error of the import would make the next look wait longer each time.
            self.assertIsNone(report["error"])
            self.write(2)
            self.assertEqual(self.step()["searchable_through"], 2)
        report = self.drain()[0]
        self.assertEqual((report["decoded_through"], report["decode_error"]), (2, None))

    def ended(self, count):
        """A file with some connections that are still open, and files of another one."""
        plant = Plant()
        for n in range(count):
            plant.connect(n, client=f"192.0.2.{n + 9}").read(n, n, n)
        self.raw = [plant.pcap()]
        for n in range(1, 6):
            plant.records = []
            plant.at(100 * n).connect(f"other {n}", client="192.0.2.8").read(f"other {n}", 9, n)
            self.raw.append(plant.pcap())

    def test_a_missing_file_changes_connections_that_were_silent(self):
        self.ended(10)
        self.describe(decode=[502], missing_after=1)
        self.write(1)
        self.assertEqual(self.drain()[0]["decoded_through"], 1)
        self.write(3)
        report = self.drain()[0]
        self.assertEqual((report["missing"]["first"], report["decode_pending"]), ([2], 0))
        self.assertEqual(self.ready(report["snapshot"]), 11)
        # And again when it comes after all.
        self.write(2)
        report = self.drain()[0]
        self.assertEqual((report["missing"]["count"], report["decode_pending"]), (0, 0))
        self.assertEqual(self.ready(report["snapshot"]), 12)

    def test_results_of_silent_connections_outlast_the_views(self):
        """What the newest snapshot has must not make room for what an earlier one had."""
        self.ended(3)
        self.raw += self.raw[-1:] * 8
        with patch.object(transaction_store, "MAX_VIEWS", 2):
            for late in (False, True):
                with self.subTest(late=late):
                    self.describe(decode=[502], missing_after=1, recording=f"late {late}")
                    for path in self.folder.glob("*.pcap"):
                        path.unlink()
                    self.write(1)
                    before = self.drain()[0]["snapshot"]
                    for n in range(3, 10):
                        self.write(n)
                        report = self.drain()[0]
                        if late and n == 3:
                            self.write(2)
                            self.drain()
                        elif not late and n == 6:
                            # Somebody looks at the snapshot in which they were open.
                            self.site.search(snapshot=before)
                    self.assertEqual((report["decode_pending"], report["error"]), (0, None))
                    self.assertGreater(self.ready(report["snapshot"]), 3)

    def little(self):
        """Steps that get only a little further in a round."""
        return patch.multiple(follow, DECODE_MS=0, GLANCE_MS=0)

    def test_a_map_that_did_not_last_takes_no_results_away(self):
        """The round for it has put its results in the place of the others."""
        self.ended(5)
        self.describe(decode=[502])
        (self.site.sources / "map.json").write_bytes(canonical(register_map()))
        with patch.object(transaction_store, "MAX_VIEWS", 2):
            for n in range(1, 7):
                self.write(n)
                self.drain()
            self.site.call("refresh", dict(register_map="map.json"))
            with self.little():
                self.step()
                self.step()
            self.site.call("refresh", dict(register_map=None))
            self.assertEqual(self.status()["decode_pending"], 6)
            report = self.drain()[0]
            self.assertEqual((report["decoded_through"], report["decode_pending"]), (6, 0))
            self.assertEqual(self.ready(report["snapshot"]), 10)

    def test_a_round_that_begins_takes_nothing_from_the_one_before(self):
        """The status names the snapshot of the last finished round until the next one is."""
        plant = Plant()
        for n in range(5):
            plant.connect(n, client=f"192.0.2.{n + 9}").read(n, n, n)
        self.raw = [plant.pcap()]
        for n in range(1, 6):
            plant.records = []
            plant.at(10 * n).connect(f"other {n}", client="192.0.2.8").read(f"other {n}", 9, n)
            if n == 5:
                for name in range(5):
                    plant.read(name, name, 77)
            self.raw.append(plant.pcap())
        self.describe(decode=[502])
        with patch.object(transaction_store, "MAX_VIEWS", 2):
            for n in range(1, 6):
                self.write(n)
                self.drain()
            self.write(6)
            with self.little():
                for _ in range(4):
                    report = self.step()
            self.assertEqual((report["decoded_through"], report["decode_pending"]), (5, 1))
            self.assertNotEqual(report["decoded_snapshot"], report["snapshot"])
            self.assertEqual(self.ready(report["decoded_snapshot"]), 9)
            report = self.drain()[0]
            self.assertEqual(self.ready(report["snapshot"]), 15)

    def test_a_round_takes_nothing_from_another_recorder(self):
        """Its snapshot can be older than all that the other one imported."""
        self.ended(4)
        self.describe(decode=[502])
        self.write(1)
        self.step()
        with self.little():
            self.assertIsNone(self.step()["decoded_through"])
        mine, self.folder = self.folder, self.site.sources / "line5"
        self.folder.mkdir()
        self.describe(decode=[502], capture_point="roof")
        plant = Plant()
        raw = []
        for turn in range(6):
            for n in range(5):
                if turn == 0:
                    plant.connect(n, client=f"192.0.2.{n + 9}")
                if turn < 2:
                    plant.at(turn).read(n, n, n)
            plant.at(100 * turn + 2).connect(turn + 9, client="192.0.2.8").read(turn + 9, 9, turn)
            raw.append(plant.pcap())
            plant.records = []
        with patch.object(transaction_store, "MAX_VIEWS", 2):
            self.write(1, raw=raw[0])
            first = self.drain()[0]["snapshot"]
            self.write(2, raw=raw[1])
            self.drain()
            self.folder, other = mine, self.folder
            self.drain()
            # Somebody looks at the first snapshot, so its results are newer than the others.
            selector = dict(capture_point="roof")
            self.site.search(snapshot=first, selector=selector)
            self.folder = other
            for n in range(3, 7):
                self.write(n, raw=raw[n - 1])
                report = self.drain()[0]
        self.assertEqual((report["decoded_through"], report["decode_pending"]), (6, 0))
        self.assertEqual(self.ready(report["snapshot"]), 16 + 4)

    def test_an_input_that_comes_back_has_its_results(self):
        self.describe(decode=[502])
        self.write(1)
        before = self.drain()[0]
        mine, self.folder = self.folder, self.site.sources / "line5"
        self.folder.mkdir()
        self.describe(decode=[502], capture_point="roof")
        with patch.object(transaction_store, "MAX_VIEWS", 2):
            self.site.call("remove-inputs", dict(inputs=before["inputs"]))
            for n in range(1, 4):
                self.write(n)
                self.drain()
            self.folder = mine
            self.write(2)
            # The first of these brings the input back.
            self.assertEqual(self.step()["done"], [dict(returned=before["inputs"][0])])
            with self.little():
                for _ in range(2):
                    report = self.step()
            self.assertEqual((report["decoded_through"], report["decode_pending"]), (1, 1))
            self.assertEqual(report["decoded_snapshot"], before["snapshot"])
            self.assertEqual(self.ready(before["snapshot"]), 20)

    def test_decoding_gets_on_although_somebody_always_asks(self):
        self.ended(4)
        self.describe(decode=[502])
        self.write(1)
        self.step()
        workspace, project = self.site.workspace, semantic_search.project

        def asked(*args):
            """Somebody comes at the beginning of every replay."""
            with workspace.control:
                workspace.people = [None]
                if workspace.yields:
                    workspace._interrupt()
            return project(*args)

        steps = 0
        with patch.object(semantic_search, "project", asked):
            while (report := self.step())["decoded_through"] is None and steps < 40:
                workspace.people = []
                self.assertIsNone(report["decode_error"])
                steps += 1
        workspace.people = []
        self.assertEqual(report["decoded_through"], 1)
        # Each of the four connections needs one step after those that got nowhere. Helpers go on
        # meanwhile, so with them it can be fewer.
        if self.decoders == 1:
            self.assertGreaterEqual(steps, workspace_module.FRUITLESS)
        self.assertLessEqual(steps, 4 * (workspace_module.FRUITLESS + 1))
        self.assertEqual(self.ready(report["snapshot"]), 4)

    def long(self, files, polls, most):
        """One connection over several files, which is divided once it has more packets."""
        plant = Plant().connect("a")
        self.raw = []
        for n in range(files):
            for poll in range(polls):
                plant.at(10 * n + poll / 10).read("a", poll, n)
            self.raw.append(plant.pcap())
            plant.records = []
        self.describe(decode=[502])
        size = ("--part-packets", "20", "--part-payload-bytes", "100000")
        divided = patch.multiple(
            parts, SIZE=size, fits=lambda row: sum(map(int, row["packets"].values())) <= most
        )
        divided.start()
        self.addCleanup(divided.stop)

    def test_a_search_that_made_some_parts_leaves_the_rest_to_the_decoding(self):
        self.long(3, 40, 90)
        self.write(1)
        self.drain()
        self.write(2, 3)
        report = self.step()
        self.assertEqual((report["searchable_through"], report["decoded_through"]), (3, 1))
        rows = self.sessions(report["snapshot"])["rows"]
        end = int(rows[0]["last_ns"])
        found = self.site.search(
            snapshot=report["snapshot"], selector=dict(time_ns=[str(end - 10**9), str(end + 1)])
        )
        self.assertGreater(found["counts"]["evaluated"], 0)
        report = self.drain()[0]
        self.assertEqual(report["decoded_through"], 3)
        self.assertGreater(self.ready(report["snapshot"]), 100)

    def test_an_interruption_loses_neither_results_nor_failures(self):
        self.long(1, 90, 90)
        self.write(1)
        self.step()
        project, tried = semantic_search.project, []

        def interrupted(service, tx, job, *rest):
            tried.append(job["key"])
            if len(tried) == 3:
                service.ahead.forget(job)
                return "unavailable", None, "replay_limit"
            if len(tried) == 6:
                self.site.workspace.native.flag.set()
            return project(service, tx, job, *rest)

        with patch.object(semantic_search, "project", interrupted):
            with self.assertRaises(Problem) as caught:
                self.step()
            self.assertEqual(caught.exception.code, "import_cancelled")
            # Four are done, one failed, and the last one was stopped.
            self.assertEqual(self.status()["decoded_through"], None)
            report = self.drain()[0]
        self.assertLessEqual(len(tried), len(set(tried)) + 1)
        self.assertEqual((report["decoded_through"], report["not_decoded"]["count"]), (1, 1))
        found = self.site.search(mode="available", snapshot=report["snapshot"])
        self.assertEqual(found["counts"]["pending"], 1)

    def test_a_new_map_and_a_new_profile_need_new_results(self):
        self.ended(3)
        self.describe(decode=[502])
        self.write(1)
        self.drain()
        (self.site.sources / "map.json").write_bytes(canonical(register_map()))
        self.site.call("refresh", dict(register_map="map.json"))
        self.assertEqual(self.status()["decode_pending"], 1)
        self.write(2)
        report = self.drain()[0]
        self.assertEqual((report["decode_pending"], self.ready(report["snapshot"])), (0, 4))
        with patch.dict("tools.desktop.workspace.PROFILE", name="another"):
            self.assertIsNone(self.status()["decoded_through"])
            report = self.drain()[0]
            self.assertEqual((report["decode_pending"], self.ready(report["snapshot"])), (0, 4))

    def test_other_content_under_the_same_names_is_decoded(self):
        self.ended(4)
        self.describe(decode=[502], files_per_input=1)
        self.write(2, 3)
        before = self.drain()[0]
        self.site.call("remove-inputs", dict(inputs=before["inputs"][1:]))
        self.site.call("refresh", {})
        self.site.call("discard-snapshots", dict(snapshots=[before["snapshot"]]))
        self.write(3, raw=self.raw[0])
        report = self.drain()[0]
        self.assertEqual(report["inputs"], before["inputs"])
        self.assertEqual((report["decoded_through"], report["decode_pending"]), (3, 0))
        self.assertEqual(self.ready(report["snapshot"]), 5)

    def test_the_status_stays_right_when_old_inputs_are_removed(self):
        self.ended(2)
        self.describe(decode=[502], files_per_input=1)
        self.write(1, 2)
        report = self.drain()[0]
        old = report["snapshot"]
        self.site.call("remove-inputs", dict(inputs=report["inputs"][:1]))
        self.site.call("refresh", {})
        self.site.call("discard-snapshots", dict(snapshots=[old]))
        report = self.status()
        self.assertEqual((report["decoded_through"], report["decode_pending"]), (2, 0))
        self.assertEqual(report["decoded_snapshot"], report["snapshot"])
        self.assertEqual(self.ready(report["snapshot"]), 1)

    def test_opening_a_connection_does_not_hide_its_rows(self):
        self.ended(3)
        self.describe(decode=[502])
        self.write(1)
        report = self.drain()[0]
        row = self.site.search(snapshot=report["snapshot"])["rows"][0]
        jobs = self.site.workspace.replays.jobs
        link = dict(snapshot=report["snapshot"], session=row["session"], input=report["inputs"][0])
        job = self.site.call("submit-job", dict(snapshot=report["snapshot"], link=link))
        self.assertEqual(job["key"], row["analysis_key"])
        self.site.call("cancel-job", dict(key=job["key"]))
        self.assertIsNone(jobs.expected(job["key"]))
        self.assertEqual(self.ready(report["snapshot"]), 3)

    def test_what_was_not_decoded_before_is_not_forgotten(self):
        """Whatever becomes of the record of the last round and of its results."""
        self.ended(2)
        self.write(1, 2)
        self.drain()
        self.describe(decode=[502])
        # Decoding was asked for later.
        self.assertEqual(self.status()["decode_pending"], 2)
        self.write(3)
        report = self.drain()[0]
        self.assertEqual((report["decoded_through"], self.ready(report["snapshot"])), (3, 4))

        def lose_results():
            (self.repo.path / "search.v1").unlink()

        def lose_everything():
            lose_results()
            shutil.rmtree(self.repo.path / "recorders")

        def ask_for_another_port():
            self.describe(decode=[502, 503])

        def update():
            identity = dict(schema_version=2, builder_sha256="a" * 64)
            changed = patch("tools.desktop.investigation.transaction_rows.identity")
            changed.start().return_value = identity
            self.addCleanup(changed.stop)

        for lose in (lose_results, lose_everything, ask_for_another_port, update):
            with self.subTest(lose=lose.__name__):
                lose()
                report = self.status()
                self.assertEqual((report["decoded_through"], report["decode_pending"]), (None, 3))
                self.assertTrue(report["more"])
                report = self.drain()[0]
                self.assertEqual((report["decoded_through"], report["decode_pending"]), (3, 0))
                self.assertEqual(self.ready(report["snapshot"]), 4)

    def test_a_step_that_was_killed_after_its_import_is_decoded(self):
        self.ended(2)
        self.describe(decode=[502])
        self.write(1, 2)
        saved = follow.Follower._save

        def save(this):
            # Nothing more runs in a program that was killed.
            if this.done:
                raise KeyboardInterrupt
            saved(this)

        with (
            patch.object(follow.Follower, "_save", save),
            patch.object(follow.Follower, "_publish", side_effect=KeyboardInterrupt),
            self.assertRaises(KeyboardInterrupt),
        ):
            self.step()
        self.assertEqual(len(self.repo.load()["inputs"]), 1)
        self.write(3)
        report = self.drain()[0]
        self.assertEqual((report["decoded_through"], self.ready(report["snapshot"])), (3, 4))
        # The packets of the import that nobody reported count as well.
        self.assertEqual(report["packets"], sum(int(d["packets"]) for d in self.counts()))

    def counts(self):
        native = self.site.workspace.native
        return [native("pcap-index", "survey", path) for path in sorted(self.folder.glob("*.pcap"))]

    def test_a_full_disk_is_not_the_end_of_a_connection(self):
        self.describe(decode=[502])
        self.write(1)
        self.step()
        exported, tries = drilldown.export, []

        def export(*args, **options):
            tries.append(1)
            # Once for the rows, and once more to find out what is wrong.
            if len(tries) in (2, 3):
                raise OSError(errno.ENOSPC, "No space left on device")
            return exported(*args, **options)

        with patch("tools.desktop.investigation.drilldown.export", export):
            report = self.step()
            self.assertEqual((report["decoded_through"], report["decode_pending"]), (None, 1))
            self.assertTrue(report["decode_storage_full"])
            report = self.drain()[0]
        self.assertEqual((report["decoded_through"], report["not_decoded"]["count"]), (1, 0))
        # The first one was not made again.
        self.assertEqual(len(tries), 4)
        self.assertEqual(self.ready(report["snapshot"]), 20)

    def test_a_stop_leaves_no_results_behind(self):
        self.describe(decode=[502])
        self.write(1)
        self.step()
        native = self.site.workspace.native
        project, projected = semantic_search.project, []

        def stopped(*args):
            projected.append(1)
            if len(projected) == 2:
                native.flag.set()
            return project(*args)

        with (
            patch.object(semantic_search, "project", stopped),
            self.assertRaises(Problem) as caught,
        ):
            self.step()
        self.assertEqual(caught.exception.code, "import_cancelled")
        for name in ("results", "replay-work"):
            self.assertEqual(list((self.repo.path / name).glob("*")), [])
        if pool := self.site.workspace.helpers:
            self.assertEqual(pool.kept, {})
        self.assertEqual(self.drain()[0]["decoded_through"], 1)


class DecodingWithHelpers(Decoding):
    """The same, with several programs that decode."""

    decoders = 3
    # What fails there succeeds in a helper.
    test_decoding_reads_and_tries_nothing_twice = None
    test_a_connection_whose_rows_are_refused_does_not_stop_the_decoding = None
    test_a_full_disk_is_not_the_end_of_a_connection = None

    def test_what_helpers_have_finished_outlasts_an_interruption(self):
        self.ended(6)
        self.describe(decode=[502])
        self.write(1)
        self.step()
        workspace, project = self.site.workspace, semantic_search.project

        def asked(service, *rest):
            works = list(service.ahead.works.values())
            for work in works:
                self.assertTrue(work.done.wait(20))
            self.assertGreater(len(works), 1)
            workspace.native.flag.set()
            return project(service, *rest)

        with (
            patch.object(semantic_search, "project", asked),
            self.assertRaises(Problem) as caught,
        ):
            self.step()
        self.assertEqual(caught.exception.code, "import_cancelled")
        self.assertEqual(list((self.repo.path / "replay-work").iterdir()), [])
        with patch.object(semantic_search, "project", wraps=project) as projected:
            report = self.drain()[0]
        # On a busy computer a step can end early, and the next one asks for the same again.
        self.assertLess(len({call.args[2]["key"] for call in projected.call_args_list}), 6)
        self.assertEqual(self.ready(report["snapshot"]), 6)

    def interrupted(self):
        """A step that a person stopped while helpers were at work, which take their time. Return
        the snapshot, the keys of what they were asked for, and what lets them go on."""
        self.ended(12)
        self.describe(decode=[502])
        self.write(1)
        pin = self.step()["snapshot"]
        workspace, asked, go = self.site.workspace, [], threading.Event()
        project, ask = semantic_search.project, helpers._Helper._ask

        def slow(helper, work):
            asked.append(work.job["key"])
            if len(asked) <= self.decoders:
                while not go.wait(0.01) and not work.dropped:
                    pass
            return ask(helper, work)

        def stopping(*request):
            # However long it takes on a busy computer until all of them have begun.
            limit = time.monotonic() + 60
            while len(asked) < self.decoders and time.monotonic() < limit:
                time.sleep(0.01)
            self.assertEqual(len(asked), self.decoders, "not all helpers began")
            with workspace.control:
                self.assertTrue(workspace.yields)
                workspace._interrupt()
            return project(*request)

        patcher = patch.object(helpers._Helper, "_ask", slow)
        patcher.start()
        self.addCleanup(patcher.stop)
        self.addCleanup(go.set)
        # The step waits for the first of them, and a person stops it only while it does.
        waiting = patch.object(follow, "GLANCE_MS", 60_000)
        with patch.object(semantic_search, "project", stopping), waiting:
            report = self.step()
        self.assertIsNone(report["decoded_through"])
        self.assertIsNone(report["decode_error"])
        self.assertGreaterEqual(workspace.helpers.unfinished(), self.decoders)
        return pin, asked, go

    def test_the_helpers_go_on_beside_the_person_who_stopped_the_step(self):
        pin, asked, go = self.interrupted()
        pool = self.site.workspace.helpers
        going = dict(pool.kept)
        # What only reads does not stop them, and neither do the next files.
        self.assertEqual(len(self.sessions(pin)["rows"]), 12)
        self.assertEqual(self.site.call("quality", dict(snapshot=pin))["snapshot"], pin)
        self.assertEqual(pool.kept, going)
        go.set()
        report = self.drain()[0]
        self.assertEqual((report["decoded_through"], self.ready(report["snapshot"])), (1, 12))
        # Nobody made anything twice.
        self.assertEqual(sorted(asked), sorted(set(asked)))
        self.assertLessEqual(going.keys(), set(asked))
        self.assertEqual(pool.kept, {})
        self.assertEqual(list((self.repo.path / "replay-work").iterdir()), [])

    def test_a_search_takes_what_the_helpers_make_already(self):
        pin, asked, go = self.interrupted()
        go.set()
        found = self.site.search(snapshot=pin)
        self.assertEqual((found["counts"]["evaluated"], found["counts"]["pending"]), (12, 0))
        self.assertEqual(sorted(asked), sorted(set(asked)))

    def test_a_search_does_not_wait_long_for_the_decoding(self):
        """The helpers would never finish what they have begun."""
        pin, _, _ = self.interrupted()
        pool = self.site.workspace.helpers
        going = [work for work in pool.kept.values() if work.began]
        self.assertEqual(len(going), self.decoders)
        kept = {work.job["inputs"]["session"] for work in pool.kept.values()}
        others = [r["session"] for r in self.sessions(pin)["rows"] if r["session"] not in kept]
        for work in going:
            work.began = time.monotonic()
        started = time.monotonic()
        found = self.site.search(snapshot=pin, selector=dict(sessions=others))
        self.assertLess(time.monotonic() - started, helpers._LENIENT + 5)
        counts = found["counts"]
        self.assertEqual((counts["evaluated"], counts["pending"]), (len(others), 0))
        self.assertTrue(all(work.dropped for work in going))
        self.assertEqual(self.drain()[0]["decoded_through"], 1)

    def test_two_recorders_do_not_stop_each_others_helpers(self):
        _, asked, go = self.interrupted()
        going = dict(self.site.workspace.helpers.kept)
        mine, self.folder = self.folder, self.site.sources / "line5"
        self.folder.mkdir()
        self.describe(decode=[502], capture_point="roof")
        self.write(1)
        for _ in range(3):
            report = self.step()
        self.assertIsNone(report["decode_error"])
        kept = self.site.workspace.helpers.kept
        self.assertLessEqual(going.keys(), kept.keys())
        go.set()
        self.drain()
        self.folder = mine
        report = self.drain()[0]
        self.assertEqual((report["decoded_through"], self.ready(report["snapshot"])), (1, 24))
        self.assertEqual(len([key for key in asked if key in going]), len(going))

    def test_another_rule_for_the_parts_needs_new_results(self):
        self.describe(decode=[502])
        self.write(1)
        self.assertEqual(self.drain()[0]["decode_pending"], 0)
        with patch.object(parts, "RULE", "0" * 64):
            self.assertEqual(self.status()["decode_pending"], 1)

    def test_the_helpers_stop_for_what_changes_the_workspace(self):
        def refresh(pin):
            self.site.call("refresh", {})

        def fill(pin):
            """There is no room for an operation and for them."""
            workspace = self.site.workspace
            peak = workspace.limit, 1
            self.assertEqual(workspace._with_helpers(*peak), peak)

        def close(pin):
            self.site.workspace.close()

        pool = None
        for stop in (refresh, fill, close):
            with self.subTest(stop=stop.__name__):
                if pool:
                    self.setUp()
                pin, _, _ = self.interrupted()
                pool = self.site.workspace.helpers
                stages = [work.stage for work in pool.kept.values()]
                stop(pin)
                self.assertEqual((pool.kept, pool.unfinished()), ({}, 0))
                self.assertFalse([stage for stage in stages if stage.exists()])


class Together(Following):
    """Somebody works in the workspace while it follows a recorder."""

    def hold(self, name):
        """Run a step that stops in one of its phases until it is released."""
        inside, go = threading.Event(), threading.Event()
        original = getattr(follow.Follower, name)

        def held(this, *args):
            inside.set()
            if name == "_decode":
                # What a long replay does while it runs.
                while not go.wait(0.01):
                    follow.check_cancel(this.workspace.native.flag)
            go.wait(20)
            return original(this, *args)

        found = []
        patcher = patch.object(follow.Follower, name, held)
        patcher.start()

        def step():
            try:
                found.append(self.step())
            except Problem as problem:
                found.append(problem.code)

        thread = threading.Thread(target=step)
        thread.start()
        self.assertTrue(inside.wait(20))

        def release():
            go.set()
            thread.join(20)
            patcher.stop()
            return found[0]

        self.addCleanup(patcher.stop)
        self.addCleanup(go.set)
        return release

    def test_reading_goes_on_during_an_import(self):
        self.write(1)
        pin = self.step()["snapshot"]
        before = canonical(self.sessions(pin))
        self.write(2)
        release = self.hold("_take")
        self.assertEqual(canonical(self.sessions(pin)), before)
        self.assertTrue(self.site.call("status", {})["initialized"])
        self.assertEqual(self.status()["pending"]["files"], 1)
        # The person has nothing running, and the step is none of their business.
        self.assertEqual(self.site.call("cancel", {}), dict(requested=False))
        self.assertEqual(release()["searchable_through"], 2)

    def test_everything_else_waits_for_the_import(self):
        self.write(1)
        pin = self.step()["snapshot"]
        self.write(2)
        release = self.hold("_take")
        found = []
        waiting = threading.Thread(target=lambda: found.append(self.site.search(snapshot=pin)))
        waiting.start()
        deadline = time.monotonic() + 20
        while not self.site.workspace.people and time.monotonic() < deadline:
            time.sleep(0.01)
        self.assertEqual(release()["searchable_through"], 2)
        waiting.join(20)
        self.assertEqual(found[0]["counts"]["matched"], 20)

    def test_decoding_stops_for_anybody(self):
        self.describe(decode=[502])
        self.write(1)
        self.step()
        release = self.hold("_decode")
        pin = self.repo.load()["current_snapshot"]
        # This would wait for the held step for ever if that did not give way.
        self.assertEqual(self.site.search(snapshot=pin)["counts"]["matched"], 20)
        report = release()
        self.assertEqual((report["error"], report["condition"]), (None, "decoding"))
        self.assertEqual(self.drain()[0]["decoded_through"], 1)

    def test_somebody_who_waits_can_give_up(self):
        self.write(1)
        pin = self.step()["snapshot"]
        self.write(2)
        release = self.hold("_take")
        caught = []

        def ask():
            try:
                self.site.search(snapshot=pin)
            except Problem as problem:
                caught.append(problem.code)

        waiting = threading.Thread(target=ask)
        waiting.start()
        while not self.site.workspace.people:
            time.sleep(0.01)
        self.assertEqual(self.site.call("cancel", {}), dict(requested=True))
        waiting.join(20)
        self.assertEqual(caught, ["import_cancelled"])
        # The step does not notice.
        self.assertEqual(release()["searchable_through"], 2)
        self.assertEqual(self.site.search(snapshot=pin)["counts"]["matched"], 20)

    def test_two_recorders_take_turns(self):
        other = self.site.sources / "line5"
        other.mkdir()
        (other / "recorder.json").write_bytes(canonical(described(recording="other")))
        self.describe(decode=[502])
        self.write(1)
        self.step()
        glances, asked = [], []

        def glance(workspace, now, finished, ports, milliseconds, *_):
            """Decoding that never ends by itself."""
            glances.append(workspace.line[:])
            if not asked:
                asked.append(threading.Thread(target=self.step, args=("line5/recorder.json",)))
                asked[0].start()
            deadline = time.monotonic() + 20
            while not workspace.line and time.monotonic() < deadline:
                time.sleep(0.01)
            return decoding.Progress(now["jobs"][0]["after"], now["failed"])

        with (
            patch.object(follow.decoding, "advance", glance),
            patch.object(follow, "DECODE_MS", 9e9),
        ):
            self.assertEqual(self.step()["condition"], "decoding")
            asked[0].join(20)
        self.assertEqual(glances, [[]])
        self.assertFalse(asked[0].is_alive())
        self.assertEqual(self.site.workspace.line, [])

    def test_recorders_wait_in_line(self):
        self.write(1)
        workspace = self.site.workspace
        release = self.hold("_take")
        order, threads = [], []

        def follows(name):
            with workspace.control:
                workspace._line_up()
                order.append(name)

        for name in "abc":
            threads.append(threading.Thread(target=follows, args=name))
            threads[-1].start()
            while len(workspace.line) < len(threads):
                time.sleep(0.01)
        release()
        for thread in threads:
            thread.join(20)
        self.assertEqual(order, ["a", "b", "c"])

    def test_nobody_reads_what_a_step_removes(self):
        self.write(1)
        pin = self.step()["snapshot"]
        workspace, beside = self.site.workspace, self.site.workspace._beside()
        inside, go = threading.Event(), threading.Event()

        def read(*_):
            inside.set()
            go.wait(20)
            return dict(rows=[])

        def ask():
            thread = threading.Thread(target=self.sessions, args=[pin])
            thread.start()
            return thread

        # What a step that has the workspace looks like.
        workspace.active = workspace.background = True
        with patch.object(beside, "call", side_effect=read):
            one = ask()
            self.assertTrue(inside.wait(20))
            with workspace.removing(0.05) as alone:
                self.assertFalse(alone)
            began = time.monotonic()
            threading.Timer(0.2, go.set).start()
            with workspace.removing(30) as alone:
                self.assertTrue(alone)
                self.assertLess(time.monotonic() - began, 15)
                inside.clear()
                other = ask()
                self.assertFalse(inside.wait(0.3))
            self.assertTrue(inside.wait(20))
            for thread in (one, other):
                thread.join(20)
        self.assertEqual(workspace.reading, 0)
        # It frees space, so it needs none.
        with patch.object(workspace, "limit", 0), workspace.removing() as alone:
            self.assertTrue(alone)
        workspace.active = workspace.background = False

    def test_discarding_waits_for_a_reader(self):
        self.write(1)
        self.step()
        release = self.hold("_take")
        workspace = self.site.workspace
        with workspace.control:
            workspace.reading = 1
        release()
        done = threading.Event()
        thread = threading.Thread(
            target=lambda: (self.site.call("snapshots", {}), done.set()), daemon=True
        )
        thread.start()
        self.assertFalse(done.wait(0.3))
        with workspace.control:
            workspace.reading = 0
            workspace.control.notify_all()
        self.assertTrue(done.wait(20))

    def test_closing_ends_the_wait_and_the_step(self):
        self.write(1)
        release = self.hold("_take")
        caught = []

        def ask():
            try:
                self.site.call("refresh", {})
            except Problem as problem:
                caught.append(problem.code)

        waiting = threading.Thread(target=ask)
        waiting.start()
        while not self.site.workspace.people:
            time.sleep(0.01)
        self.site.workspace.shutdown()
        waiting.join(20)
        self.assertEqual(caught, ["workspace_closing"])
        self.assertEqual(release(), "import_cancelled")


class Loops(Following):
    def test_the_pause_after_each_outcome(self):
        reports = []

        def call(_):
            report = reports.pop(0)
            if isinstance(report, Exception):
                raise report
            return report

        idle = dict(error=None, more=False, done=[], seconds={}, condition="current")
        broken = idle | dict(error=dict(error="workspace_disk_budget"), condition="failing")
        told = []
        loop = Loop(call, "recorder.json", interval=1.0, tell=told.append)
        loop.pause = 1.0
        for report, pause in (
            (idle, 1.0),
            (idle | dict(more=True, done=[1]), 0.02),
            (idle | dict(more=True), 1.0),
            (idle | dict(more=True, seconds=dict(decode=1)), 0.02),
            (Problem("workspace_busy", "operation", "retry"), 0.2),
            (Problem("import_cancelled", "operation", "retry_import"), 0.2),
            (broken, 2.0),
            (Problem("recorder_missing", "recorder", "supply_description"), 4.0),
            (broken, 8.0),
            # It could not do everything, but something.
            (broken | dict(more=True, done=[1]), 0.02),
            (broken, 2.0),
            (broken | dict(more=True, seconds=dict(decode=1)), 0.02),
            (idle, 1.0),
        ):
            reports.append(report)
            self.assertEqual(loop.once(), pause, report)
        self.assertEqual(len(told), 11)
        loop.pause = 50.0
        reports.append(broken)
        self.assertEqual(loop.once(), 60.0)
        # A defect must not end the thread without a word.
        reports.append(RuntimeError("private words"))
        with redirect_stderr(io.StringIO()):
            self.assertEqual(loop.once(), 60.0)
        self.assertEqual(told[-1]["error"]["error"], "internal_error")
        self.assertNotIn("private", json.dumps(told[-1]))
        reports.append(Problem("workspace_closing", "workspace", "reopen_workspace"))
        loop.run()
        self.assertTrue(loop.stopped.is_set())

    def test_a_status_file_that_cannot_be_written_does_not_stop_the_work(self):
        out, report = io.BytesIO(), self.step()
        with redirect_stderr(io.StringIO()) as said:
            Teller(self.site.root / "missing" / "status.json", out)(report)
        self.assertIn("status file", said.getvalue())
        self.assertEqual(json.loads(out.getvalue())["condition"], "current")

    def command(self, *options):
        return [
            *(sys.executable, "-B", "-m", "tools.desktop.follow"),
            *("--workspace", self.site.root / "other", "--capture-root", self.site.sources),
            *("--bin-dir", binary().parent, "--interval", "0.1", *options),
            "line4/recorder.json",
        ]

    def test_the_command_runs_until_it_is_told_to_stop(self):
        self.write(1, 2)
        status = self.site.root / "status.json"
        once = subprocess.run(
            self.command("--once", "--status-file", status),
            cwd=ROOT,
            capture_output=True,
            timeout=60,
        )
        self.assertEqual((once.returncode, once.stderr), (0, b""))
        self.assertEqual(json.loads(status.read_bytes())["searchable_through"], 2)
        lines = [json.loads(line) for line in once.stdout.splitlines()]
        self.assertEqual(lines[-1]["condition"], "current")

        child = subprocess.Popen(
            self.command("--status-file", status), cwd=ROOT, stdout=subprocess.PIPE
        )
        try:
            self.assertEqual(json.loads(child.stdout.readline())["condition"], "current")
            self.write(3)
            self.assertEqual(
                json.loads(child.stdout.readline())["done"][0]["imported"], "trace_00003.pcap"
            )
            child.send_signal(signal.SIGTERM)
            self.assertEqual(child.wait(20), 0)
        finally:
            child.kill()
            child.stdout.close()
            child.wait()
        again = subprocess.run(self.command("--once"), cwd=ROOT, capture_output=True, timeout=60)
        self.assertEqual(json.loads(again.stdout.splitlines()[0])["done"], [])

    def test_a_stop_while_it_decodes_is_no_failure(self):
        plant = Plant()
        for n in range(400):
            plant.connect(n, client=f"192.0.{2 + n // 200}.{1 + n % 200}").read(n, n, n)
        self.write(1, raw=plant.pcap())
        self.describe(decode=[502])
        status = self.site.root / "status.json"
        child = subprocess.Popen(
            self.command("--status-file", status), cwd=ROOT, stdout=subprocess.PIPE
        )
        try:
            self.assertEqual(json.loads(child.stdout.readline())["condition"], "decoding")
            time.sleep(0.5)
            child.send_signal(signal.SIGTERM)
            self.assertEqual(child.wait(20), 0)
        finally:
            child.kill()
            child.stdout.close()
            child.wait()
        report = json.loads(status.read_bytes())
        self.assertEqual((report["condition"], report["error"]), ("decoding", None))
        self.assertEqual(report["decode_pending"], 1)


@unittest.skipUnless(shutil.which("dumpcap"), "needs dumpcap")
class Dumpcap(Following):
    count = 5

    def test_the_files_of_a_real_recorder(self):
        """It reads packets from a pipe, so this captures nothing and needs no rights."""
        self.describe(files="trace_{n}_*.pcapng", sealed="next_file")
        head, packets = self.raw[0][:24], [raw[24:] for raw in self.raw]
        command = [
            "dumpcap",
            "-q",
            "-i",
            "-",
            "-b",
            "packets:30",
            "-w",
            self.folder / "trace.pcapng",
        ]
        child = subprocess.Popen(command, stdin=subprocess.PIPE, stderr=subprocess.DEVNULL)
        try:
            child.stdin.write(head)
            for rows in packets:
                child.stdin.write(rows)
                child.stdin.flush()
                self.assertIsNone(self.step()["error"])
            child.stdin.close()
            self.assertEqual(child.wait(20), 0)
        finally:
            child.kill()
            child.wait()
        report, _ = self.drain()
        last = max(p.name for p in self.folder.glob("*.pcapng"))
        self.assertEqual(report["being_written"], last)
        self.assertEqual(self.through(report), (report["files"],) * 3)
        # The recorder has ended, so its last file is finished too.
        self.describe(files="trace_{n}_*.pcapng", sealed="renamed")
        report, _ = self.drain()
        self.assertIsNone(report["being_written"])
        self.assertEqual(report["missing"]["count"], 0)
        # Following gives what one capture of everything would have given.
        whole = Site(self, {("whole.pcap", None): head + b"".join(packets)})
        found = []
        for site, pin in ((self.site, report["snapshot"]), (whole, whole.pin)):
            result = site.search(snapshot=pin)
            self.assertEqual(result["coverage"], "complete")
            facts = ("request_time_ns", "response_time_ns", "address", "value", "outcome")
            found.append(sorted([str(row[k]) for k in facts] for row in result["rows"]))
        self.assertEqual(len(found[0]), 100)
        self.assertEqual(*found)


class Pattern(unittest.TestCase):
    def test_places(self):
        names = recorder.Names("trace_{n}_*.pcapng")
        self.assertEqual(names.place("trace_00012_20261224.pcapng"), 12)
        self.assertEqual(names.place("trace_7_.pcapng"), 7)
        for other in ("trace_a_1.pcapng", "xtrace_1_1.pcapng", "trace_1_1.pcapng.sha256"):
            self.assertIsNone(names.place(other))
        lost = names.name(3, "trace_00012_x.pcapng")
        self.assertEqual((lost, names.place(lost)), ("trace_00003_*.pcapng", 3))
        # A point in a name is a point.
        self.assertIsNone(recorder.Names("t{n}.pcap").place("t1xpcap"))

    def test_interfaces_keep_their_names(self):
        def survey(*rows):
            return dict(
                interfaces=[
                    dict(section=s, interface=i, link_type=link, name=name)
                    for s, i, link, name in rows
                ]
            )

        first = survey((0, 0, 1, "a"), (0, 1, 1, None), (0, 2, 1, None), (1, 0, 1, "a"))
        header = recorder.header("tap", "e", first)
        self.assertEqual(
            [(row["id"], row["name"]) for row in header["interfaces"]],
            [(0, "a"), (1, None), (2, None)],
        )

        def logical(*rows):
            found = recorder.mappings(header, survey(*rows))
            return found and [row["logical"] for row in found]

        self.assertEqual(logical((0, 0, 1, None), (0, 1, 1, "a"), (0, 2, 1, None)), [1, 0, 2])
        self.assertIsNone(logical((0, 0, 1, "b")))
        self.assertIsNone(logical((0, 0, 101, "a")))
        self.assertIsNone(logical((0, 0, 1, "a"), (0, 1, 1, "a")))
        self.assertEqual(rotation.key(header), rotation.key(dict(header, interfaces=[])))


if __name__ == "__main__":
    unittest.main()
