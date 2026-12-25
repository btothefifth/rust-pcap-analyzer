"""What each kind of data takes on the disk, and that a recorder leaves room for people."""

import os
import shutil
import subprocess
import tempfile
import unittest
from pathlib import Path

from scripts import demo, qualify
from tools.desktop import backup
from tools.desktop.investigation import usage
from tools.desktop.investigation.common import Problem
from tools.desktop.storage import census
from tools.tests.captures import Plant, open_all
from tools.tests.native import binary
from tools.tests.test_follow import Following


def by_kind(report):
    return {row["kind"]: row for row in report["kinds"]}


class Report(Following):
    def report(self):
        return self.site.call("storage", {})

    def check(self, report):
        """The sums are those of the whole workspace, as other programs count it."""
        root = self.site.workspace.budget.root
        everything = census(root)
        self.assertEqual(report["bytes"], everything.bytes)
        self.assertEqual(report["entries"], everything.entries)
        for name in ("bytes", "allocated_bytes", "entries"):
            self.assertEqual(sum(row[name] for row in report["kinds"]), report[name])
        self.assertEqual(sum(row["files"] for row in report["kinds"]), len(everything.names))
        if shutil.which("du"):
            # It counts the directory itself as well.
            said = int(subprocess.check_output(["du", "-s", "-B1", root]).split()[0])
            self.assertEqual(report["allocated_bytes"] + root.stat().st_blocks * 512, said)
        return by_kind(report)

    def test_the_kinds_add_up_to_the_disk(self):
        self.describe(decode=[502])
        plant = Plant()
        plant.connect("plc")
        for n in range(40):
            plant.read("plc", 100, n)
        self.write(1, raw=plant.pcap())
        self.drain()
        kinds = self.check(self.report())
        self.assertEqual(kinds["captures"]["bytes"], len(plant.pcap()))
        self.assertEqual(kinds["captures"]["files"], 1)
        self.assertEqual(kinds["rows"]["bytes"], (self.repo.path / "search.v1").stat().st_size)
        self.assertNotIn("other", kinds)
        self.assertEqual((kinds["scratch"]["files"], kinds["damaged"]["files"]), (0, 0))

        # Opening a message makes its evidence, and a case is there until somebody removes it.
        pin = self.status()["snapshot"]
        before = kinds.get("evidence", dict(bytes=0))["bytes"]
        found = self.site.call("search-transactions", dict(snapshot=pin, mode="complete"))
        open_all(self.site.call, found)
        kinds = self.check(self.report())
        self.assertGreater(kinds["evidence"]["bytes"], before + 100_000)

        # A file that nobody knows, and one with two names.
        (self.repo.path / "notes.txt").write_bytes(b"x" * 5000)
        os.link(self.repo.path / "notes.txt", self.repo.path / "again.txt")
        kinds = self.check(self.report())
        self.assertEqual((kinds["other"]["files"], kinds["other"]["bytes"]), (2, 10000))
        self.assertLess(kinds["other"]["allocated_bytes"], 10000)

    def test_it_says_how_full_the_workspace_was(self):
        filler = self.site.workspace.budget.root / "filler"
        with filler.open("wb") as file:
            file.truncate(300 << 20)
        self.assertGreaterEqual(self.report()["highest_bytes"], 300 << 20)
        filler.unlink()
        report = self.report()
        self.assertLess(report["bytes"], 1 << 20)
        self.assertGreaterEqual(report["highest_bytes"], 300 << 20)
        self.assertEqual(report["budget_bytes"], 1 << 30)
        self.assertGreater(report["disk_free_bytes"], 0)

    def test_it_takes_no_options(self):
        with self.assertRaises(Problem):
            self.site.call("storage", dict(kind="rows"))


class Everything(unittest.TestCase):
    def test_every_file_that_the_programs_write_has_a_kind(self):
        root = Path(tempfile.mkdtemp())
        self.addCleanup(shutil.rmtree, root)
        ws, request, _, _ = demo.demonstrate(root, binary().parent, qualify.extend)
        self.addCleanup(ws.close)
        ws.call("search-transactions", dict(snapshot=request["snapshot"], mode="complete"))
        report = ws.call("storage", {})
        self.assertEqual(
            {name for name, row in by_kind(report).items() if row["files"]},
            {"captures", "index", "catalog", "rows", "evidence", "records", "cases"},
        )
        # A backup leaves out only what can be made again, and nothing else.
        left_out = {
            usage.kind(("investigation", name))
            for name in backup.SKIPPED
            if name not in ("recorders", "last-recovery")
        }
        self.assertEqual(left_out, {"catalog", "scratch", "rows", "plans"})
        copied = {
            usage.kind(("investigation", *Path(row["path"]).parts))
            for row in backup.inventory(ws.repo)
        }
        self.assertEqual(copied, {"captures", "index", "evidence", "records", "cases"})


class Room(Following):
    def fill(self, left):
        """Leave so many bytes. The file takes no space on the disk."""
        budget = self.site.workspace.budget
        with (budget.root / "filler").open("wb") as file:
            file.truncate(budget.limit - census(budget.root).bytes - left)

    def test_a_recorder_leaves_room_to_search_and_to_save_a_case(self):
        self.write(1)
        pin = self.step()["snapshot"]
        self.fill(300 << 20)
        self.write(2)
        report = self.step()
        self.assertEqual(report["error"]["error"], "workspace_disk_budget")
        self.assertEqual(self.through(report), (2, 1, 1))
        link = self.site.call("search-sessions", dict(snapshot=pin))["rows"][0]["link"]
        bundle = self.site.call("open", dict(snapshot=pin, link=link))["bundles"][2]
        chosen = dict(link=link, bundle_sha256=bundle["bundle_sha256"])
        request = dict(snapshot=pin, selections=[chosen], include_raw_bytes=True)
        self.site.call("case-export", request)
        self.site.call("search-transactions", dict(snapshot=pin, mode="complete"))
        # A person may import a file into the same room.
        (self.site.sources / "one.pcap").write_bytes(self.raw[0])
        self.site.call("import", dict(path="one.pcap", capture_point="other"))
        self.fill(400 << 20)
        self.assertEqual(self.through(self.step()), (2, 2, 2))
