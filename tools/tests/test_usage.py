"""What each kind of data takes on the disk, and that a recorder leaves room for people."""

import json
import os
import re
import shutil
import subprocess
import sys
import tempfile
import unittest
from pathlib import Path
from unittest.mock import Mock, patch

from scripts import demo, qualify
from tools.desktop import backup
from tools.desktop import workspace as workspace_module
from tools.desktop.follow import Loop
from tools.desktop.investigation import job_store, snapshots, usage
from tools.desktop.investigation.common import Problem
from tools.desktop.storage import census, ownership
from tools.tests import ROOT
from tools.tests.captures import Plant, Site, open_all
from tools.tests.native import binary
from tools.tests.test_follow import Following

DAY = "0123456789abcdef" * 4
PLACES = """
runs/JOB/events.ndjson jobs
runs/JOB/job.json jobs
runs/JOB/research/ID/interpretation.json cases
runs/JOB/exports/evidence.zip cases
selected/KEY/analysis.z jobs
.owner.lock scratch
notes.txt other
investigation records
investigation/current records
investigation/current.0123456789abcdef0123456789abcdef.next scratch
investigation/work/ID/sources/1.pcap captures
investigation/work/ID/runs/packets.idx index
investigation/work/ID/steps/3.json index
investigation/work/ID/catalog/table catalog
investigation/session-views/ID/PIN/table catalog
investigation/search.v1 rows
investigation/search.v1-journal rows
investigation/plans.v1 plans
investigation/results/KEY/replay.json evidence
investigation/replay-jobs/KEY/state.json evidence
investigation/quarantine/KEY/replay.json damaged
investigation/datasets/ID records
investigation/snapshots/PIN records
investigation/manifests/ID records
investigation/identities/ID records
investigation/annotations/2.json records
investigation/maps/ID records
investigation/recorders/ID.json records
investigation/last-recovery records
investigation/cases/ID/case.json cases
investigation/retention/ID cases
investigation/retention-head cases
investigation/baselines/ID cases
investigation/observations/ID cases
investigation/correlations/ID cases
investigation/evidence-exports/ID cases
investigation/replay-work/KEY-1/replay.json scratch
investigation/tmpabcdefgh/file scratch
investigation/something other
"""
# How the document names what the report says.
FROM = dict(
    original_files="The original files, if they are still there",
    captures="The captures",
    index="The index",
    nothing="Nothing",
)
GOES = {
    "discard-snapshots": "With the last",
    "for_room": "When the room is needed",
    "by_hand": "When you",
    "after_step": "At the end of the step",
    "stays": "It stays",
}


def by_kind(report):
    return {row["kind"]: row for row in report["kinds"]}


def busy(polls=40):
    plant = Plant()
    plant.connect("plc")
    for n in range(polls):
        plant.read("plc", 100, n)
    return plant


class Kinds(unittest.TestCase):
    def test_the_place_of_a_file_says_what_it_is(self):
        for line in PLACES.split("\n")[1:-1]:
            path, name = line.split()
            self.assertEqual(usage.kind(Path(path).parts), name, path)

    def test_the_document_has_the_same_table(self):
        text = (ROOT / "docs/product/INVESTIGATOR.md").read_text()
        table = text.partition("## See what takes the space")[2].partition("\n## ")[0]
        rows = {}
        for names, _, made, goes in re.findall(
            r"^\| (`.+) \| (.+) \| (.+) \| (.+) \|$", table, re.M
        ):
            for name in re.findall("`(.+?)`", names):
                rows[name] = made, goes
        self.assertEqual(list(rows), list(usage.KINDS))
        for name, (made, goes) in usage.KINDS.items():
            self.assertTrue(rows[name][0].startswith(FROM[made]), (name, rows[name]))
            self.assertTrue(rows[name][1].startswith(GOES[goes]), (name, rows[name]))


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

    def decoded(self):
        """A recording with rows and with the evidence of one message."""
        self.describe(decode=[502])
        plant = busy()
        self.write(1, raw=plant.pcap())
        self.drain()
        return plant

    def opened(self):
        pin = self.status()["snapshot"]
        found = self.site.call("search-transactions", dict(snapshot=pin, mode="complete"))
        return open_all(self.site.call, found)

    def test_the_kinds_add_up_to_the_disk(self):
        plant = self.decoded()
        kinds = self.check(self.report())
        self.assertEqual(kinds["captures"]["bytes"], len(plant.pcap()))
        self.assertEqual(kinds["captures"]["files"], 1)
        self.assertEqual(kinds["rows"]["bytes"], (self.repo.path / "search.v1").stat().st_size)
        self.assertNotIn("other", kinds)
        self.assertEqual((kinds["scratch"]["files"], kinds["damaged"]["files"]), (0, 0))

        # Opening a message makes its evidence, and a case is there until somebody removes it.
        before = kinds.get("evidence", dict(bytes=0))["bytes"]
        self.opened()
        kinds = self.check(self.report())
        self.assertGreater(kinds["evidence"]["bytes"], before + 100_000)

        # A file that nobody knows, and one with two names.
        (self.repo.path / "notes.txt").write_bytes(b"x" * 5000)
        os.link(self.repo.path / "notes.txt", self.repo.path / "again.txt")
        kinds = self.check(self.report())
        self.assertEqual((kinds["other"]["files"], kinds["other"]["bytes"]), (2, 10000))
        self.assertLess(kinds["other"]["allocated_bytes"], 10000)

    def test_only_the_program_that_made_evidence_can_make_it_again(self):
        self.decoded()
        self.opened()
        whole = by_kind(self.report())
        self.assertNotIn("earlier_evidence", whole)
        paths = self.site.workspace.native.paths
        for others in (
            dict(return_value=snapshots.executable_hashes(paths) | {"pcap-session": DAY}),
            dict(side_effect=Problem("snapshot_dependency_missing", "executable", "check")),
        ):
            with patch.object(usage.snapshots, "executable_hashes", **others):
                kinds = self.check(self.report())
            one, rest = kinds["earlier_evidence"], kinds.get("evidence", dict(bytes=0))
            self.assertEqual(
                (one["made_again_from"], one["goes"]), ("nothing", "discard-snapshots")
            )
            self.assertEqual(one["bytes"] + rest["bytes"], whole["evidence"]["bytes"])
            self.assertLess(rest["bytes"], 1000)
        # Without its records nobody can say who made it.
        for path in (self.repo.path / "replay-jobs").glob("*/*.json"):
            path.write_bytes(b"{")
        self.assertGreater(by_kind(self.report())["earlier_evidence"]["bytes"], 100_000)

    def test_it_says_how_full_the_workspace_was(self):
        workspace, budget = self.site.workspace, self.site.workspace.budget
        self.step()
        filler = self.repo.path / "filler"

        def filled(look):
            budget.highest = 0
            with filler.open("wb") as file:
                file.truncate(300 << 20)
            look()
            filler.unlink()
            report = self.report()
            self.assertLess(report["bytes"], 1 << 20)
            self.assertGreaterEqual(report["highest_bytes"], 300 << 20)
            return report

        report = filled(self.report)
        self.assertEqual(report["budget_bytes"], 1 << 30)
        self.assertGreater(report["disk_free_bytes"], 0)
        # Also what is there only while an operation begins or runs.
        filled(lambda: budget.short(0, 0))
        with workspace.reserve(400 << 20):
            filled(workspace.native.check_space)

    def test_it_takes_no_options(self):
        with self.assertRaises(Problem):
            self.site.call("storage", dict(kind="rows"))

    def test_it_works_for_a_damaged_workspace(self):
        self.write(1)
        self.step()
        before = by_kind(self.report())
        self.repo.pointer.write_bytes(b"{")
        with self.assertRaises(Problem):
            self.site.call("status", {})
        after = by_kind(self.report())
        self.assertEqual(after["captures"], before["captures"])
        # Only what could lead out of the workspace stops it.
        (self.repo.path / "link").symlink_to("/")
        with self.assertRaises(Problem) as caught:
            self.report()
        problem = caught.exception.as_dict()
        self.assertEqual(problem["error"], "workspace_denied")
        self.assertIn("link in the workspace: investigation/link", problem["detail"])

    def command(self, operation):
        site = self.site
        command = [sys.executable, "-B", "-m", "tools.desktop.workspace"]
        command += ["--workspace", site.workspace.budget.root, "--capture-root", site.sources]
        command += ["--bin-dir", binary().parent, operation, "{}"]
        return subprocess.run(command, cwd=ROOT, capture_output=True, check=False)

    def test_it_works_beside_another_program(self):
        self.write(1)
        self.step()
        root = self.site.workspace.budget.root
        with ownership(root):
            self.assertEqual(self.command("status").returncode, 1)
            done = self.command("storage")
            self.assertEqual((done.returncode, done.stderr), (0, b""))
            report = json.loads(done.stdout)
            self.assertEqual(by_kind(report)["captures"]["files"], 1)
            # The mark of the owner is there, and it stays.
            self.assertEqual(by_kind(report)["scratch"]["files"], 1)
            self.assertEqual(self.command("status").returncode, 1)
        self.assertEqual(self.command("status").returncode, 0)

    def test_it_does_not_wait_for_a_step_of_the_recorder(self):
        workspace = self.site.workspace
        with workspace.control:
            workspace.active = workspace.background = True
        try:
            with patch.object(workspace_module, "PATIENCE", 0):
                self.report()
                with self.assertRaisesRegex(Problem, "workspace_busy"):
                    self.site.call("storage-of-something", {})
        finally:
            with workspace.control:
                workspace.active = workspace.background = False

    def test_whoever_may_read_may_ask(self):
        shared = self.site.workspace.shared = Mock()
        self.report()
        shared.authorize.assert_called_once_with("reader")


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
        self.assertEqual(left_out, {"catalog", "scratch", "rows", "plans", "records"})
        copied = {
            usage.kind(("investigation", *Path(row["path"]).parts))
            for row in backup.inventory(ws.repo)
        }
        self.assertEqual(copied, {"captures", "index", "evidence", "records", "cases"})


class Expendable(unittest.TestCase):
    """What is dropped for an operation, and that nothing is dropped for one that does not fit."""

    def setUp(self):
        captures = {(f"{n}.pcap", f"tap-{n}"): busy() for n in range(3)}
        self.site = Site(self, captures)
        self.workspace = self.site.workspace
        open_all(self.site.call, self.site.search())
        self.workspace.named = frozenset()
        self.path = self.workspace.repo.path
        self.results = sorted(
            (self.path / "results").iterdir(), key=lambda path: path.stat().st_mtime_ns
        )
        self.assertEqual(len(self.results), 3)
        self.rows = self.path / "search.v1"
        # As if somebody had divided a long connection.
        (self.path / "plans.v1").write_bytes(bytes(5000))

    def bytes(self):
        return sum(census(path).bytes for path in self.results)

    def room(self, more=0, further=-1000, spare=(0, 0), rows=True):
        """Ask for so much more than there is, and say what went."""
        before = census(self.path).files.keys()
        size, entries = self.workspace.short(0, 0)
        done = self.workspace._make_room(more - size, further - entries, rows, spare)
        gone = before - census(self.path).files.keys()
        return done, {usage.kind(("investigation", *p.relative_to(self.path).parts)) for p in gone}

    def left(self):
        return [path for path in self.results if path.exists()]

    def test_the_oldest_evidence_goes_first_and_only_as_much_as_needed(self):
        self.assertEqual(self.room(0), (True, set()))
        self.assertEqual(self.room(1), (True, {"evidence"}))
        self.assertEqual(self.left(), self.results[1:])

    def test_the_plans_go_before_the_rows(self):
        self.assertEqual(self.room(self.bytes() + 1, rows=False), (True, {"evidence", "plans"}))
        self.assertTrue(self.rows.exists())
        self.assertEqual(self.left(), [])
        self.assertEqual(self.room(1), (True, {"rows"}))

    def test_nothing_goes_for_what_does_not_fit_anyway(self):
        size = self.bytes() + 5000 + self.rows.stat().st_size
        self.assertEqual(self.room(size + 1), (False, set()))
        self.assertEqual(self.room(self.bytes() + 5001, rows=False), (False, set()))
        self.assertEqual(self.room(size), (True, {"evidence", "plans", "rows"}))

    def test_nothing_goes_for_too_many_files_anyway(self):
        names = ("results", "replay-jobs")
        entries = sum(census(self.path / name).entries for name in names)
        self.assertEqual(self.room(-1, entries + 3), (False, set()))
        self.assertEqual(len(self.left()), 3)
        self.assertEqual(self.room(-1, entries + 2), (True, {"evidence", "plans", "rows"}))
        self.assertEqual(self.left(), [])

    def test_the_records_of_results_that_go_are_counted(self):
        entries = census(self.path / "results").entries
        self.assertEqual(self.room(-1, entries), (True, {"evidence"}))
        jobs = list((self.path / "replay-jobs").iterdir())
        self.assertEqual((self.left(), len(jobs)), ([], 3))
        self.assertEqual(self.room(-1, 1), (True, {"evidence"}))
        self.assertEqual(len(list((self.path / "replay-jobs").iterdir())), 2)

    def test_what_can_go_counts_as_spare_room(self):
        size = self.bytes() + 5000 + self.rows.stat().st_size
        self.assertEqual(self.room(-7, spare=(size + 7, 0)), (True, set()))
        self.assertEqual(self.room(-7, spare=(size + 8, 0)), (False, set()))
        # Here some of it has to go, and then there is less to spare.
        self.assertEqual(self.room(1, spare=(size, 0)), (False, set()))
        self.assertEqual(self.room(1, spare=(size - 1, 0)), (True, {"evidence"}))
        self.assertEqual(self.left(), self.results[1:])

    def test_so_do_files(self):
        names = ("results", "replay-jobs")
        entries = sum(census(self.path / name).entries for name in names) + 2
        self.assertEqual(self.room(-1, -7, spare=(0, entries + 7)), (True, set()))
        self.assertEqual(self.room(-1, -7, spare=(0, entries + 8)), (False, set()))

    def test_what_others_made_or_the_request_names_stays(self):
        self.workspace.named = frozenset([self.results[0].name])
        path = next((self.path / "replay-jobs" / self.results[1].name).glob("*.json"))
        for path in (self.path / "replay-jobs" / self.results[1].name).glob("*.json"):
            path.write_bytes(b"{")
        self.assertEqual(self.room(1), (True, {"evidence"}))
        self.assertEqual(self.left(), self.results[:2])
        self.assertEqual(self.room(1), (True, {"plans"}))
        self.assertEqual(self.left(), self.results[:2])


class Room(Following):
    def fill(self, left):
        """Leave so many bytes. The file takes no space on the disk."""
        budget = self.site.workspace.budget
        filler = budget.root / "filler"
        filler.unlink(missing_ok=True)
        with filler.open("wb") as file:
            file.truncate(budget.limit - census(budget.root).bytes - left)

    def crowd(self, left):
        """Leave so many files and directories."""
        budget = self.site.workspace.budget
        budget.max_entries = census(budget.root).entries + left

    def refused(self, report):
        self.assertEqual(report["error"]["error"], "workspace_disk_budget")
        self.assertEqual((report["condition"], report["more"]), ("failing", False))

    def crowded(self, error):
        """More disk space does not help, and the advice says what does."""
        self.assertEqual(
            (error["error"], error["action"], error["limit"]),
            ("workspace_disk_budget", "remove_inputs_and_snapshots", "entries"),
        )

    def test_a_recorder_leaves_room_to_search_and_to_save_a_case(self):
        self.write(1)
        pin = self.step()["snapshot"]
        self.fill(300 << 20)
        self.write(2)
        report = self.step()
        self.refused(report)
        self.assertEqual(report["error"]["action"], "free_space_or_raise_budget")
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
        # Who only looks learns why it stopped, until it goes on.
        self.assertEqual(self.status()["error"], report["error"])
        self.refused(self.status())
        self.fill(400 << 20)
        self.assertEqual(self.through(self.step()), (2, 2, 2))
        self.assertIsNone(self.status()["error"])

    def test_it_leaves_room_for_files_too(self):
        self.write(1)
        self.step()
        self.write(2)
        self.crowd(4000)
        report = self.step()
        self.refused(report)
        self.crowded(report["error"])
        self.crowd(4200)
        self.assertEqual(self.through(self.step()), (2, 2, 2))

    def test_a_small_workspace_uses_all_of_its_space(self):
        self.site.workspace.budget.limit = self.site.workspace.limit = (1 << 30) - 1
        self.write(1)
        self.step()
        self.write(2)
        # There are too many files, also if a larger import would not find the bytes either.
        self.fill((128 << 20) + 1000)
        self.crowd(100)
        self.crowded(self.step()["error"])
        self.fill(200 << 20)
        self.crowd(2100)
        self.assertEqual(self.through(self.step()), (2, 2, 2))

    def test_the_limit_that_decoded_results_do_not_help(self):
        """Decoded results can go, so what they take does not count as missing."""
        self.write(1)
        pin = self.step()["snapshot"]
        found = self.site.call("search-transactions", dict(snapshot=pin, mode="complete"))
        open_all(self.site.call, found)
        workspace = self.site.workspace
        budget = workspace.budget
        # The record of one of them says nothing any more.
        damaged = min((self.repo.path / "replay-jobs").iterdir()) / "state.json"
        self.assertTrue(damaged.is_file())
        damaged.write_bytes(b"{}")
        for size, entries, limit in ((100, 2000, "entries"), (1 << 40, 1, None)):
            now = census(budget.root)
            now.entries = budget.max_entries + entries
            usage = now, budget.limit + size, now.entries
            with (
                self.subTest(limit=limit),
                patch.object(budget, "_usage", return_value=usage),
                self.assertRaises(Problem) as refused,
                workspace.reserve(0, 0),
            ):
                pass
            self.assertEqual(refused.exception.details.get("limit"), limit)

    def test_a_record_that_says_nothing_stays(self):
        """Somebody could still wait for this result. Nobody knows it."""
        self.write(1)
        pin = self.step()["snapshot"]
        found = self.site.call("search-transactions", dict(snapshot=pin, mode="complete"))
        open_all(self.site.call, found)
        store = job_store.Store(self.repo.path)
        key, *others = sorted(path.name for path in store.jobs.iterdir())
        store.evict(key)
        record = store.directory(key) / "state.json"
        ended = record.read_bytes()
        for damaged in (b"", b"[]", b"{}", b'{"state":[]}', b"\xff"):
            with self.subTest(damaged=damaged):
                record.write_bytes(damaged)
                self.assertFalse(store.reclaim(0, 1, {}, keep=others))
                self.assertEqual(record.read_bytes(), damaged)
        record.write_bytes(ended)
        self.assertTrue(store.reclaim(0, 1, {}, keep=others))
        self.assertFalse(record.parent.exists())

    def test_files_that_others_only_reserved_are_not_too_many(self):
        self.write(1)
        self.step()
        self.write(2)
        self.crowd(5000)
        budget = self.site.workspace.budget
        claim = budget.reserve(budget.root / "run", 0, entries=4000)
        report = self.step()
        self.refused(report)
        self.assertEqual(report["error"]["action"], "free_space_or_raise_budget")
        self.assertNotIn("limit", report["error"])
        claim.release()
        self.assertEqual(self.through(self.step()), (2, 2, 2))

    def test_what_is_decoded_stays_when_the_next_file_does_not_fit(self):
        self.describe(decode=[502])
        self.write(1, 2)
        report, _ = self.drain()
        self.assertEqual(report["decoded_through"], 2)
        pin = report["snapshot"]
        open_all(
            self.site.call,
            self.site.call("search-transactions", dict(snapshot=pin, mode="complete")),
        )
        before = by_kind(self.site.call("storage", {}))
        self.write(3)
        self.fill(200 << 20)
        for _ in range(2):
            self.refused(self.step())
        after = by_kind(self.site.call("storage", {}))
        self.assertEqual((after["rows"], after["evidence"]), (before["rows"], before["evidence"]))
        # The space for the file is there, and what is decoded counts as the rest.
        self.fill((384 << 20) - before["rows"]["bytes"] // 2)
        report = self.step()
        self.assertEqual(self.through(report), (3, 3, 3))
        self.assertFalse(report["decoded_dropped"])

    def test_a_full_workspace_still_publishes_and_decodes_what_it_has(self):
        self.describe(decode=[502])
        self.write(1, 2)
        workspace = self.site.workspace
        failed = Problem("native_timeout", "pcap-index", "retry")
        with patch.object(workspace, "refresh", side_effect=failed):
            report = self.step()
        self.assertEqual(self.through(report), (2, 2, None))
        self.write(3)
        denied = workspace_module.denied()
        with patch.object(workspace, "admit", side_effect=denied):
            report = self.step()
            self.refused(report)
            self.assertEqual(self.through(report), (3, 2, 2))
            self.assertEqual(report["decoded_through"], 2)

    def test_fewer_files_at_a_time_when_all_of_them_do_not_fit(self):
        workspace, admit, asked = self.site.workspace, self.site.workspace.admit, []

        def admits(work, ingest, **options):
            asked.append(work.files)
            if work.files > limit:
                raise workspace_module.denied()
            return admit(work, ingest, **options)

        self.write(1, 2, 3, 4, 5)
        with patch.object(workspace, "admit", admits):
            limit = 1
            report = self.step()
            self.assertEqual(
                (asked, report["indexed_through"], report["error"]), ([5, 2, 1], 1, None)
            )
            limit = 0
            asked.clear()
            self.refused(self.step())
            self.refused(self.step())
            self.assertEqual(asked, [2, 1, 1])
        self.assertEqual(self.through(self.drain()[0]), (5, 5, 5))

    def test_a_late_file_without_room_does_not_hold_up_new_ones(self):
        self.describe(missing_after=1)
        self.write(1, 3)
        report, _ = self.drain()
        self.assertEqual(report["missing"], dict(count=1, first=[2]))
        self.write(2, 4)
        workspace, admit = self.site.workspace, self.site.workspace.admit

        def admits(work, ingest, **options):
            if work.again:
                raise workspace_module.denied()
            return admit(work, ingest, **options)

        with patch.object(workspace, "admit", admits):
            report = self.step()
            self.assertEqual(report["error"]["error"], "workspace_disk_budget")
            self.assertEqual((self.through(report), report["missing"]["count"]), ((4, 4, 4), 1))
            self.describe(missing_after=1, decode=[502])
            told, waits = [], []
            path = f"{self.folder.name}/recorder.json"
            loop = Loop(workspace.follow, path, interval=1.0, tell=told.append)
            loop.pause = loop.interval
            for n in (5, 6, None, None, None):
                if n:
                    self.write(n)
                waits.append(loop.once())
            # It goes on at once as long as there is something to import or to decode.
            self.assertEqual(waits, [0.02, 0.02, 2.0, 4.0, 8.0])
            self.assertEqual([r["indexed_through"] for r in told], [5, 6, 6, 6, 6])
            self.assertEqual([r["decoded_through"] for r in told], [None, None, 6, 6, 6])
            self.assertEqual({r["error"]["error"] for r in told}, {"workspace_disk_budget"})
        report, _ = self.drain()
        self.assertEqual((report["error"], report["missing"]["count"]), (None, 0))
