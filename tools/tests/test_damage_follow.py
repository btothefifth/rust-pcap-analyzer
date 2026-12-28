"""A recorder goes on while an input of the workspace is damaged, also if it is one of its own."""

import os
import shutil
from unittest.mock import patch

from tools.desktop.investigation import expiry, follow, transaction_store
from tools.desktop.investigation.common import Problem
from tools.tests.test_damage import DAMAGE, POSIX, flip, lone
from tools.tests.test_follow import Following


@POSIX
class Recorders(Following):
    count = 8

    def setUp(self):
        super().setUp()
        self.describe(files_per_input=3, decode=[502])
        elsewhere = patch.dict(os.environ, DAMAGE_ELSEWHERE=str(self.site.root / "elsewhere"))
        elsewhere.start()
        self.addCleanup(elsewhere.stop)
        (self.site.sources / "b.pcap").write_bytes(lone("192.0.2.20", 7))
        self.other = self.site.call("import", dict(path="b.pcap", capture_point="b"))["input"]

    def place(self, key):
        state = self.repo.load()
        return self.repo.described(state["inputs"][key])["directory"]

    def damage(self, key, name, damage=flip):
        path = self.place(key) / name
        good = path.read_bytes()
        damage(path)
        return path, good

    def recorded(self):
        return {path.name: path.read_bytes() for path in self.folder.iterdir()}

    def search(self, pin):
        return self.site.call(
            "search-transactions", dict(snapshot=pin, mode="complete", page_size=200)
        )

    def refused(self, operation, request):
        with self.assertRaises(Problem) as caught:
            self.site.call(operation, request)
        self.assertEqual(caught.exception.code, "input_damaged", caught.exception.as_dict())

    def repaired(self, key):
        found = self.site.call("repair-input", dict(input=key))
        self.assertEqual((found["state"], found["left"]), ("intact", []))

    def test_an_input_of_somebody_else_is_damaged(self):
        self.write(1)
        self.drain()
        for n, damage in enumerate(DAMAGE, 2):
            with self.subTest(damage=damage.__name__):
                self.damage(self.other, "sources/0.pcap", damage)
                self.write(n)
                report = self.drain()[0]
                self.assertEqual(self.through(report), (n, n, n))
                self.assertEqual((report["condition"], report["error"]), ("current", None))
                self.assertEqual((report["decoded_through"], report["decode_error"]), (n, None))
                self.assertEqual(report["damaged_inputs"], [])
                found = self.search(report["snapshot"])
                self.assertEqual([r["input"] for r in found["damaged_inputs"]], [self.other])
                self.repaired(self.other)
                self.assertEqual(self.search(report["snapshot"])["coverage"], "complete")

    def test_a_set_of_names_is_damaged(self):
        """The recorder goes on without it, and says which one is missing."""
        self.write(1)
        pin = self.drain()[0]["snapshot"]
        node = self.site.call("topology", dict(snapshot=pin))["nodes"][0]["id"]
        label = dict(name="Pump house", roles=[], aliases=[], endpoint=node)
        self.site.call("annotate", dict(snapshot=pin, labels=[label], assets=[]))
        self.write(2)
        report = self.drain()[0]
        self.assertNotIn("settings_left_out", report)
        path = self.repo.path / "annotations/1.json"
        good = path.read_bytes()
        flip(path)
        self.write(3)
        report = self.drain()[0]
        self.assertEqual(self.through(report), (3, 3, 3))
        lost = [dict(setting="annotation_revision", value="1", why="damaged")]
        self.assertEqual(report["settings_left_out"], lost)
        self.assertEqual(self.search(report["snapshot"])["coverage"], "complete")
        self.write(4)
        report = self.drain()[0]
        self.assertEqual(self.through(report), (4, 4, 4))
        self.assertEqual(report["settings_left_out"], lost)
        path.write_bytes(good)
        chosen = dict(snapshot=report["snapshot"], revision="1")
        pin = self.site.call("select-annotations", chosen)["snapshot"]
        names = self.site.call("annotations", dict(snapshot=pin))["annotations"]
        self.assertEqual(names["labels"][0]["name"], "Pump house")
        self.assertNotIn("settings_left_out", self.status())

    def test_the_report_names_captures_that_nobody_has_read(self):
        self.write(1)
        self.drain()
        shutil.rmtree(self.repo.path / "health")
        with patch.object(self.repo, "may_read", lambda size: False):
            (row,) = self.status()["unchecked_inputs"]
            self.assertEqual((row["capture_point"], row["unchecked"]), ("tap", 1))
        self.site.call("verify-workspace", {})
        self.assertNotIn("unchecked_inputs", self.status())

    def test_the_input_that_grows_is_damaged(self):
        self.write(1, 2)
        first = self.drain()[0]
        (key,) = first["inputs"]
        path, good = self.damage(key, "sources/2.pcap")
        self.write(3, 4)
        before = self.recorded()
        report = self.drain()[0]
        # The next files are searchable. They begin an input of their own.
        self.assertEqual(self.through(report), (4, 4, 4))
        self.assertEqual((report["condition"], len(report["inputs"])), ("current", 2))
        (damaged,) = report["damaged_inputs"]
        self.assertEqual((damaged["input"], damaged["files"][0]["member"]), (key, 2))
        found = self.search(report["snapshot"])
        self.assertEqual([r["input"] for r in found["damaged_inputs"]], [key])
        self.assertGreater(len(found["rows"]), 0)
        self.assertEqual(self.recorded(), before)
        # After the repair it has everything, and is decoded too.
        self.repaired(key)
        self.assertEqual(path.read_bytes(), good)
        report = self.drain()[0]
        self.assertEqual((report["damaged_inputs"], report["decode_pending"]), ([], 0))
        found = self.search(report["snapshot"])
        self.assertEqual(found["coverage"], "complete")
        # Nothing was imported twice.
        self.write(5)
        report = self.drain()[0]
        self.assertEqual((report["files"], len(report["inputs"])), (5, 2))

    def test_a_late_file_waits_for_the_repair_of_its_input(self):
        self.describe(files_per_input=3, decode=[502], missing_after=1)
        self.write(1, 3, 4, 5)
        report = self.drain()[0]
        self.assertEqual((report["missing"]["first"], len(report["inputs"])), ([2], 2))
        key = report["inputs"][0]
        self.damage(key, "sources/1.pcap")
        self.write(2, 6)
        report = self.drain()[0]
        self.assertEqual(self.through(report)[1:], (6, 6))
        self.assertEqual((report["error"], report["missing"]["count"]), (None, 1))
        self.repaired(key)
        report = self.drain()[0]
        self.assertEqual((report["files"], report["missing"]["count"]), (6, 0))

    def test_a_record_that_is_gone_stops_only_its_recorder(self):
        self.write(1)
        (key,) = self.drain()[0]["inputs"]
        version = self.repo.load()["inputs"][key]
        path = self.repo.path / "datasets" / version / "descriptor.json"
        good = path.read_bytes()
        path.unlink()
        self.write(2)
        with self.assertRaisesRegex(Problem, "input_damaged"):
            self.step()
        # Another recorder has another folder.
        folder = self.folder
        self.folder = self.site.sources / "line5"
        self.folder.mkdir()
        self.describe(capture_point="other", decode=[502])
        self.write(1, 2)
        report = self.drain()[0]
        self.assertEqual((report["condition"], report["searchable_through"]), ("current", 2))
        path.write_bytes(good)
        self.folder = folder
        report = self.drain()[0]
        self.assertEqual((report["error"], report["searchable_through"]), (None, 2))

    def test_nothing_is_removed_while_something_is_damaged(self):
        self.describe(files_per_input=2, keep_files=2)
        self.write(1, 2, 3)
        self.drain()
        self.damage(self.other, "sources/0.pcap")
        before = self.repo.load()["snapshots"]
        self.write(4, 5, 6)
        real = expiry.clock
        for hours in (1, 2, 3):
            later = hours * 3600 + expiry.GRACE
            with patch.object(expiry, "clock", lambda later=later: real() + later):
                report = self.drain()[0]
        self.assertEqual(self.through(report), (6, 6, 6))
        self.assertEqual(report["expired"]["error"]["error"], "input_damaged")
        self.assertLessEqual(before.keys(), self.repo.load()["snapshots"].keys())
        self.refused("discard-snapshots", dict(snapshots=[next(iter(before))]))
        self.repaired(self.other)
        with patch.object(expiry, "clock", lambda: real() + 5 * 3600 + expiry.GRACE):
            report = self.drain()[0]
        self.assertEqual((report["expired"]["error"], report["expired"]["through"]), (None, 4))
        self.assertFalse(before.keys() & self.repo.load()["snapshots"].keys())

    def test_the_record_of_an_input_that_was_given_up_is_damaged(self):
        self.describe(files_per_input=2, keep_files=2)
        self.write(1, 2)
        (key,) = self.drain()[0]["inputs"]
        version = self.repo.load()["inputs"][key]
        self.write(3, 4, 5)
        report = self.drain()[0]
        self.assertNotIn(key, report["inputs"])
        (self.repo.path / "datasets" / version / "descriptor.json").unlink()
        for notes in (self.repo.path / follow.FOLDER).iterdir():
            notes.unlink()  # So it asks every input whether it was one of its own.
        self.write(6)
        report = self.drain()[0]
        self.assertEqual((self.through(report), report["error"]), ((6, 6, 6), None))

    def test_damaged_rows_do_not_stop_the_decoding(self):
        self.write(1)
        self.drain()
        for n, content in enumerate((b"", b"no database" * 1000), 2):
            (self.repo.path / transaction_store.NAME).write_bytes(content)
            self.write(n)
            report = self.drain()[0]
            self.assertEqual((report["decoded_through"], report["decode_error"]), (n, None))
            found = self.search(report["snapshot"])
            self.assertEqual((found["coverage"], found["counts"]["pending"]), ("complete", 0))
