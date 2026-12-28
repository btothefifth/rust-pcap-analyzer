"""What a person can do about a recorder that was started again, or a file that does not come."""

import json
import shlex
import subprocess
import sys
import time
import unittest
from unittest.mock import patch

from tools.desktop import recording
from tools.desktop.investigation import follow, recorder
from tools.desktop.investigation.common import Problem
from tools.tests import ROOT
from tools.tests.test_follow import Following, described

OLD, NEW = "20300101{:02}0000", "20300102{:02}0000"


class Recording(Following):
    def files(self, times, *numbers):
        """Files whose names have a number and the hour in which they began."""
        for n in numbers:
            self.write(n, pattern="trace_{:05}_" + times.format(n) + ".pcap")

    def run_it(self, command, **changed):
        """Run what the status says as a person would, in the folder above the captures."""
        words = [changed.get(word, word) for word in shlex.split(command)]
        self.assertEqual(words[0], "python3")
        return subprocess.run(
            [sys.executable, *words[1:]],
            cwd=self.site.sources.parent,
            env=dict(PYTHONPATH=str(ROOT)),
            stdin=subprocess.DEVNULL,
            capture_output=True,
            text=True,
            check=False,
        )

    def about(self, name="recorder.json"):
        return json.loads((self.folder / name).read_bytes())

    def other(self, name):
        for _ in range(9):
            report = self.step(f"line4/{name}")
            if not report["more"]:
                return report
        self.fail(report)


class StartedAgain(Recording):
    PATTERN = "trace_{n}_*.pcap"

    def test_a_command_begins_a_new_recording_and_ends_the_old_one(self):
        """The first files of the old run are not in the workspace, so those of the new run come
        too late. Or they are, and then two files have one number."""
        for case, (first, sealed) in enumerate(((4, "renamed"), (1, "renamed"), (1, "next_file"))):
            with self.subTest(first=first, sealed=sealed):
                self.folder = self.site.sources / f"line{case}"
                self.folder.mkdir()
                self.describe(
                    files=self.PATTERN, sealed=sealed, recording=f"run-{case}", first=first
                )
                self.files(OLD, *range(first, 7))
                before = self.drain()[0]
                self.assertIsNone(before["new_run"])
                self.files(NEW, 1, 2)
                report = self.step()
                self.assertEqual(report["files"], before["files"])
                offer = report["new_run"]
                self.assertEqual(offer["first_file"], "trace_00001_20300102010000.pcap")
                self.assertEqual((offer["since"], offer["files"]), ("20300102010000", 2))
                # Nothing happens by itself.
                self.assertEqual(self.step()["done"], [])
                self.assertEqual([p.name for p in self.folder.glob("*.json")], ["recorder.json"])

                told = self.run_it(offer["command"])
                self.assertEqual((told.returncode, told.stderr), (0, ""))
                follow = f"line{case}/recorder-20300102010000.json"
                self.assertEqual(json.loads(told.stdout)["follow"], follow)
                report = self.drain()[0]
                # The old one is whole now, also its last file. Nothing said before that it was.
                self.assertEqual((report["condition"], report["files"]), ("current", 7 - first))
                self.assertEqual((report["too_late"]["count"], report["new_run"]), (0, None))
                report = self.step(follow)
                self.assertEqual(report["recording"], f"run-{case}-20300102010000")
                self.assertEqual(report["files"], 2 if sealed == "renamed" else 1)
                self.assertEqual(len(report["inputs"]), 1)
                # It can be run again, for example if it was killed between the two files.
                self.describe(
                    files=self.PATTERN, sealed=sealed, recording=f"run-{case}", first=first
                )
                self.assertEqual(self.run_it(offer["command"]).returncode, 0)

    def test_the_recorder_can_be_started_again_more_than_once(self):
        self.describe(files=self.PATTERN)
        self.files(OLD, 1, 2, 3)
        self.drain()
        self.files(NEW, 1, 2)
        self.files("20300103{:02}0000", 1)
        self.run_it(self.step()["new_run"]["command"])
        self.drain()
        report = self.step("line4/recorder-20300102010000.json")
        self.assertEqual(report["new_run"]["since"], "20300103010000")
        self.assertEqual(self.run_it(report["new_run"]["command"]).returncode, 0)
        self.assertEqual(self.about("recorder-20300102010000.json")["until"], "20300103010000")
        self.assertEqual(
            self.about("recorder-20300103010000.json")["recording"], "run-1-20300103010000"
        )
        for name, files in (
            ("recorder.json", 3),
            ("recorder-20300102010000.json", 2),
            ("recorder-20300103010000.json", 1),
        ):
            self.assertEqual(self.other(name)["files"], files)

    def test_a_late_file_belongs_to_the_run_of_its_time(self):
        self.describe(files=self.PATTERN, missing_after=1)
        self.files(OLD, 1, 2, 4)
        self.files(NEW, 1, 3)
        self.run_it(self.step()["new_run"]["command"])
        self.assertEqual(self.drain()[0]["missing"]["first"], [3])
        self.assertEqual(self.other("recorder-20300102010000.json")["missing"]["first"], [2])
        self.files(OLD, 3)
        self.assertEqual(self.drain()[0]["files"], 4)
        self.assertEqual(self.other("recorder-20300102010000.json")["missing"]["first"], [2])
        self.files(NEW, 2)
        self.assertEqual(self.other("recorder-20300102010000.json")["files"], 3)
        self.assertEqual(self.step()["files"], 4)

    def test_a_run_that_has_ended_is_not_missed(self):
        self.describe(files=self.PATTERN)
        self.files(OLD, 1, 2, 3)
        self.drain()
        later = time.time() + 3600
        with patch.object(follow.time, "time", lambda: later):
            self.assertIsNotNone(self.step()["silent"])
            self.describe(files=self.PATTERN, until="20300102000000")
            self.assertIsNone(self.step()["silent"])

    def test_nothing_is_offered_without_a_later_file_with_a_lower_number(self):
        self.describe(files=self.PATTERN, first=4)
        self.files(OLD, 4, 5, 6)
        self.drain()
        # They are only older.
        self.files(OLD, 1, 2)
        report = self.step()
        self.assertEqual((report["too_late"]["count"], report["new_run"]), (2, None))
        # The names say nothing about the time.
        self.write(3, pattern="trace_{:05}_b.pcap")
        report = self.step()
        self.assertEqual((report["too_late"]["count"], report["new_run"]), (3, None))

    def test_a_file_without_a_time_in_its_name_stays_with_the_old_run(self):
        self.describe(files=self.PATTERN)
        self.files(OLD, 1, 2)
        self.drain()
        self.files(NEW, 1, 2)
        command = self.step()["new_run"]["command"]
        self.write(3, pattern="trace_{:05}_x.pcap")
        self.assertEqual(self.run_it(command).returncode, 0)
        report = self.drain()[0]
        self.assertEqual((report["files"], report["stopped_by"]), (3, None))
        self.assertEqual(self.other("recorder-20300102010000.json")["files"], 2)
        # If it cannot be of the old run, that one says so.
        self.write(1, pattern="trace_{:05}_y.pcap")
        stop = self.drain()[0]["stopped_by"]
        self.assertEqual(stop["reason"], "two_files_one_number")
        self.assertIn("trace_00001_y.pcap", stop["files"])

    def test_a_new_run_takes_no_file_that_was_imported_already(self):
        self.describe(files=self.PATTERN, missing_after=1)
        self.files(OLD, 1, 2, 3)
        self.drain()
        self.files(NEW, 1)
        command = self.step()["new_run"]["command"].replace("20300102010000", "20300101030000")
        self.assertEqual(self.run_it(command).returncode, 0)
        for _ in range(2):
            with self.assertRaises(Problem) as caught:
                self.step("line4/recorder-20300101030000.json")
            problem = caught.exception.as_dict()
            self.assertEqual(problem["error"], "file_of_another_recording")
            self.assertEqual(problem["file"], "trace_00003_20300101030000.pcap")
            self.assertEqual([problem["input"]], self.step()["inputs"])
        # What another point saw is something else, also if the file is the same.
        about = self.about("recorder-20300101030000.json")
        (self.folder / "roof.json").write_text(
            json.dumps(about | dict(capture_point="roof", recording="roof"))
        )
        self.assertEqual(self.other("roof.json")["files"], 2)
        # An earlier version let both have it. The new one goes on.
        with patch.object(follow.Follower, "_apart"):
            self.assertEqual(self.other("recorder-20300101030000.json")["files"], 2)
        self.assertEqual(self.other("recorder-20300101030000.json")["files"], 2)

    def test_the_command_can_be_run_again_at_any_time(self):
        self.describe(files=self.PATTERN, missing_after=3)
        self.files(OLD, 1, 2)
        self.drain()
        self.files(NEW, 1)
        command = self.step()["new_run"]["command"]
        whole, written = self.about(), []

        def write(place, value, like):
            if written:
                raise OSError("no power")
            written.append(place)
            return keep(place, value, like)

        # Without an end the old recording has the new files too, and that is known. With an end
        # and no new description, nobody would have them.
        keep, words = recording._write, shlex.split(command)
        since = words[words.index("--since") + 1]
        with patch.object(recording, "_write", write), self.assertRaises(OSError):
            recording.new_run(self.site.sources, "line4/recorder.json", since)
        self.assertEqual([place.name for place in written], [f"recorder-{since}.json"])
        self.assertEqual(self.about(), whole)

        first = json.loads(self.run_it(command).stdout)
        self.assertEqual(self.about(), whole | dict(until=since))
        # Somebody changes the new one, which stays as it is.
        about = self.about(f"recorder-{since}.json") | dict(missing_after=9)
        (self.folder / f"recorder-{since}.json").write_text(json.dumps(about))
        again = self.run_it(command)
        self.assertEqual((again.returncode, again.stderr), (0, ""))
        self.assertEqual(json.loads(again.stdout), first | dict(changed=None))
        self.assertEqual(self.about(f"recorder-{since}.json"), about)
        self.assertEqual(self.about(), whole | dict(until=since))
        (self.folder / f"recorder-{since}.json").unlink()
        told = json.loads(self.run_it(command).stderr)
        self.assertEqual(told["error"], "recorder_missing")

    def test_the_hour_that_comes_twice_hides_no_later_restart(self):
        self.describe(files=self.PATTERN)
        for n, time_ in enumerate(("0100", "0230", "0200", "0300"), 1):
            self.write(n, pattern="trace_{:05}_20301027" + time_ + "00.pcap")
        # That hour alone is no restart.
        self.assertIsNone(self.drain()[0]["new_run"])
        self.files("20301028{:02}0000", 1, 2)
        offer = self.step()["new_run"]
        self.assertEqual((offer["since"], offer["files"]), ("20301028010000", 2))

    def test_nothing_is_offered_if_that_would_not_help(self):
        # The workspace took a file of the new run for one of the old one.
        self.describe(files=self.PATTERN)
        self.files(OLD, 1, 2)
        self.drain()
        self.files(NEW, 3)
        self.assertEqual(self.drain()[0]["files"], 3)
        self.files(NEW, 1, 2)
        report = self.step()
        self.assertEqual(report["stopped_by"]["reason"], "two_files_one_number")
        self.assertIsNone(report["new_run"])

    def test_an_old_file_is_no_reason_to_offer_a_new_run(self):
        self.describe(files=self.PATTERN, first=2)
        self.files(OLD, 2, 3)
        self.drain()
        # The fourth file is missing. What waits after it has another order in time, and nothing
        # else is wrong with it.
        self.files(OLD, 6)
        self.files(NEW, 5)
        self.files(OLD, 1)
        report = self.step()
        self.assertEqual(report["too_late"]["first"], ["trace_00001_20300101010000.pcap"])
        self.assertIsNone(report["new_run"])

    def test_a_description_that_is_there_stays(self):
        self.describe(files=self.PATTERN)
        self.files(OLD, 1, 2)
        self.drain()
        self.files(NEW, 1)
        command = self.step()["new_run"]["command"]
        there = self.folder / "recorder-20300102010000.json"
        there.write_text("{}")
        told = self.run_it(command)
        self.assertEqual(
            (told.returncode, json.loads(told.stderr)["error"]), (2, "description_exists")
        )
        self.assertEqual((there.read_text(), "until" in self.about()), ("{}", False))

    def test_a_time_in_a_name_is_read_only_where_the_pattern_leaves_it_open(self):
        names = recorder.Names("t20300101000000_{n}_*.pcap")
        for name, expected in (
            ("t20300101000000_7_20300102030405.pcap", "20300102030405"),
            ("t20300101000000_7_2030-01-02T03:04:05Z.pcap", "20300102030405"),
            ("t20300101000000_7_x_2030-01-02_03-04-05.pcap", "20300102030405"),
            ("t20300101000000_7_20301302030405.pcap", None),
            ("t20300101000000_7_120300102030405.pcap", None),
            ("t20300101000000_7_a.pcap", None),
        ):
            self.assertEqual(names.time(name), expected, name)
        for wrong in (
            dict(since="2030"),
            dict(since="20301301000000"),
            dict(until=20300101000000),
            dict(since="20300102000000", until="20300101000000"),
        ):
            with self.subTest(wrong), self.assertRaises(Problem):
                recorder.check(described(files=self.PATTERN, **wrong), "a.json")
        with self.assertRaises(Problem):
            recorder.check(described(since="20300101000000"), "a.json")


class GoOn(Recording):
    def test_the_command_goes_on_without_a_file(self):
        self.write(1, 3, 4)
        report = self.step()
        stop = report["stopped_by"]
        self.assertEqual((stop["reason"], stop["later_files"]), ("missing_file", 2))
        # Somebody has to choose the number.
        self.assertEqual(self.run_it(stop["command"]).returncode, 2)
        self.assertEqual(self.about(), described())
        told = self.run_it(stop["command"], N="2")
        self.assertEqual((told.returncode, told.stderr), (0, ""))
        self.assertEqual(self.about(), described(missing_after=2))
        report = self.drain()[0]
        self.assertEqual((report["files"], report["missing"]["first"]), (3, [2]))

    def test_a_refused_file_has_the_same_way_out(self):
        self.write(1, 3)
        (self.folder / "trace_00002.pcap").write_bytes(b"no capture")
        stop = self.drain()[0]["stopped_by"]
        self.assertEqual(stop["reason"], "refused_file")
        self.assertEqual(self.run_it(stop["command"], N="1").returncode, 0)
        self.assertEqual(self.drain()[0]["files"], 2)

    def test_a_wrong_number_changes_nothing(self):
        self.write(1, 3)
        command = self.step()["stopped_by"]["command"]
        for number in ("0", "-1", "1000000"):
            self.assertEqual(self.run_it(command, N=number).returncode, 2)
        self.assertEqual(self.about(), described())


del Following

if __name__ == "__main__":
    unittest.main()
