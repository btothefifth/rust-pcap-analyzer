"""Replays of a growing rotation. A later file changes only what follows from it."""

import json
import random
import tempfile
import unittest
from contextlib import contextmanager
from pathlib import Path
from unittest.mock import patch

from tools.desktop.investigation import basis, drilldown, job_key
from tools.desktop.investigation.common import Problem
from tools.desktop.storage import census
from tools.tests.captures import Plant
from tools.tests.test_parts import small
from tools.tests.test_rotation_store import Rotation


def recorded():
    """`a` ends in file 1. `b` is in files 1, 2 and 4. `c` starts in file 3 and goes on."""
    plant, files, records = Plant(), [], []
    plant.connect("a", client="192.0.2.10").connect("b", client="192.0.2.11")
    for n, names in enumerate(("ab", "b", "c", "bc", "c"), 1):
        if n == 3:
            plant.connect("c", client="192.0.2.12")
        for name in names:
            for i in range(5):
                plant.read(name, 100 + i, 1000 * "abc".index(name) + 10 * n + i)
        if n == 1:
            plant.close("a")
        files.append(plant.pcap())
        records.append(plant.records)
        plant.records = []
    return files, records


def decoded():
    """Count the connections, or parts of them, whose packets a block decodes."""
    return patch.object(drilldown, "export", wraps=drilldown.export)


class Growing(Rotation):
    def setUp(self):
        super().setUp()
        self.raw, self.records = recorded()

    def named(self, pin, call=None):
        """The rows of each connection. Each reads values of its own thousand."""
        _, rows, _ = self.answers(pin, call)
        found = {}
        for row in rows:
            found.setdefault("abc"[row["value"] // 1000], []).append(row)
        return found

    def reopen(self, row, pin, **changed):
        request = dict(snapshot=pin, key=row["analysis_key"], session=row["session"])
        request |= {name: row[name] for name in ("part", "bundle_sha256") if name in row}
        return self.site.call("open-job", request | changed)

    def forget(self):
        """Take away every result, and then the recipes, as a full workspace does."""
        workspace = self.site.workspace
        workspace.named = frozenset()  # What the last request named is still protected.
        missing = workspace.budget.short(0, 0)
        jobs = self.repo.path / "replay-jobs"
        everything = sum(census(self.repo.path / name).entries for name in ("results", jobs.name))
        with self.repo.held():
            self.assertTrue(workspace._make_room(0, everything - missing[1]))
        self.assertEqual(list((self.repo.path / "results").iterdir()), [])
        self.assertEqual([path for path in jobs.iterdir() if path.is_dir()], [])


class Keys(Growing):
    def test_a_file_without_the_connection_changes_neither_key_nor_row(self):
        found, calls = {}, {}
        for n in range(1, 6):
            self.supply(n)
            pin = self.add(n)
            with decoded() as replay:
                found[n] = self.named(pin)
            calls[n] = replay.call_count
        # Only the connections with packets in the new file are decoded again.
        self.assertEqual(calls, {1: 2, 2: 1, 3: 1, 4: 2, 5: 1})

        for name, same in (("a", (1, 2, 3, 4, 5)), ("b", (2, 3)), ("b", (4, 5))):
            with self.subTest(connection=name, files=same):
                for n in same[1:]:
                    self.assertEqual(found[n][name], found[same[0]][name])
        for name, one, other in (("b", 1, 2), ("b", 3, 4), ("c", 4, 5)):
            with self.subTest(connection=name, files=(one, other)):
                before, after = found[one][name], found[other][name]
                self.assertNotEqual(before[0]["analysis_key"], after[0]["analysis_key"])
                # A message keeps its name when the connection goes on.
                for field in ("id", "value"):
                    now = [row[field] for row in after]
                    self.assertEqual(now[: len(before)], [row[field] for row in before])
                self.assertEqual(len({row["id"] for row in after}), len(after))

    def test_an_earlier_snapshot_reads_the_results_of_a_later_one(self):
        self.supply(1, 2, 3)
        first = self.add(1)
        last = self.add(3)
        expected = self.named(last)
        with decoded() as replay:
            found = self.named(first)
        self.assertEqual(replay.call_count, 1)  # `b` had fewer packets.
        self.assertEqual([r["id"] for r in found["a"]], [r["id"] for r in expected["a"]])
        # Both answers are the same in a new process.
        fresh = self.reopened().call
        self.assertEqual((self.named(first, fresh), self.named(last, fresh)), (found, expected))

    def test_a_late_file_changes_what_it_can_concern(self):
        self.supply(1, 3, 4)
        gap = self.add(4, gaps=[2])
        before = self.named(gap)
        self.supply(2)
        whole = self.named(self.add(4))
        self.assertEqual(self.named(gap), before)
        self.assertEqual([len(whole[name]) for name in "abc"], [5, 15, 10])
        for name in "abc":
            # The index of each later file follows from the one before it.
            keys = [{row["analysis_key"] for row in rows[name]} for rows in (before, whole)]
            self.assertFalse(keys[0] & keys[1])

    def test_a_long_connection_goes_on_after_a_lost_file(self):
        """Only its first parts look back to the lost file. In `b` that is not the last one."""
        plant = Plant().connect("a").connect("b", client="192.0.2.11")
        polls = dict(a=(10, 10, 150, 0), b=(10, 0, 0, 150))
        self.raw = []
        for n in range(4):
            plant.records = []
            for i in range(150):
                for name in "ab":
                    if i < polls[name][n]:
                        plant.read(name, i, i)
            self.raw.append(plant.pcap())
        self.supply(1, 3, 4)
        with small(60):
            found = self.site.call(
                "search-transactions",
                dict(snapshot=self.add(4, gaps=[2]), mode="complete", include_sessions=False),
            )
        self.assertEqual(found["counts"]["unavailable"], 0)
        self.assertEqual(found["counts"]["matched"], 10 + 150 + 10 + 150)
        self.assertGreater(found["counts"]["parts"], 8)

    def test_a_late_file_leaves_a_connection_that_had_ended(self):
        """The version of the rotation is not a part of what identifies a row."""
        plant = Plant().connect("a").read("a", 100, 7)
        self.raw = [plant.pcap()]
        for n in range(1, 4):
            plant.records = []
            # The last packet of a connection is hours old, so it is no longer followed.
            plant.at(10_000 * n).connect(str(n), client=f"192.0.2.2{n}").read(str(n), 100, n)
            self.raw.append(plant.pcap())
        self.supply(1, 2, 4)
        gap = self.add(4, gaps=[3])
        before = {row["value"]: row for row in self.answers(gap)[1]}
        self.supply(3)
        after = {row["value"]: row for row in self.answers(self.add(4))[1]}
        self.assertEqual((before.keys(), after.keys()), ({7, 1, 3}, {7, 1, 2, 3}))
        self.assertEqual((before[7]["revision"], after[7]["revision"]), ("1", "2"))
        self.assertEqual(dict(before[7], revision="2"), after[7])
        self.assertEqual(before[3]["id"], after[3]["id"])
        self.assertNotEqual(before[3]["analysis_key"], after[3]["analysis_key"])

    def test_the_key_names_the_files_that_the_export_read(self):
        self.supply(1, 2, 4, 5)
        self.add(5, gaps=[3])
        data = self.newest()
        call = self.site.workspace.native
        rows = self.site.call("query", dict(snapshot=self.site.pin))["sessions"]
        self.assertGreater(len(rows), 3)
        everything = (1, len(data["objects"]))
        for row in rows:
            for linked in (False, True):
                with self.subTest(row=row["members"], linked=linked), self.folder() as folder:
                    chosen = basis.members(data, row["identity"], linked=linked)
                    made = []
                    for name, members in (("needed", chosen), ("all", everything)):
                        out = folder / name
                        out.mkdir()
                        with patch.object(basis, "members", return_value=members):
                            try:
                                drilldown.export(
                                    call, data, row["identity"], "0" * 64, out, linked=linked
                                )
                            except Problem as problem:
                                self.assertEqual((name, problem.code), ("all", "identity_mismatch"))
                        made.append({p.name: p.read_bytes() for p in out.iterdir()})
                    # The other files change nothing in the export.
                    self.assertEqual(*made)
                    pins = json.loads(made[0]["manifest.json"])["pins"]["receipts"]
                    self.assertEqual(
                        [pin["member"] for pin in pins], list(range(chosen[0], chosen[1] + 1))
                    )

    @contextmanager
    def folder(self):
        with tempfile.TemporaryDirectory(dir=self.site.root) as folder:
            yield Path(folder)


class Parts(Rotation):
    """One long connection through all files."""

    def setUp(self):
        super().setUp()
        plant = Plant().connect("a")
        self.raw = []
        for n in range(self.count):
            for i in range(200):
                plant.read("a", 100, 200 * n + i)
            self.raw.append(plant.pcap())
            plant.records = []

    def test_a_part_needs_only_the_files_around_it(self):
        self.supply(1, 2, 3, 4, 5)
        data = {n: self.dataset(self.add(n)) for n in (4, 5)}
        (row,) = self.site.call("query", dict(snapshot=self.site.pin))["sessions"]
        session, total = row["identity"], row["frame_count"]
        total = int(total)
        self.assertEqual(total, 5 * 400 + 3)
        chosen = random.Random(3)
        places = [(1, 100), (total - 50, total), (403 - 128, 403 - 128), (404, 500)]
        places += [
            (first, min(total, first + chosen.randrange(300)))
            for first in (chosen.randrange(1, total) for _ in range(12))
        ]
        for first, last in places:
            part = dict(first=str(first), last=str(last))
            with self.subTest(part=(first, last)):
                needed = basis.members(data[5], session, part=part)
                # 403 packets in file 1 and 400 in each other one.
                low, high = max(first - basis.LOOK, 1), min(last + basis.LOOK + 1, total)
                files = [max(0, n - 4) // 400 + 1 for n in (low, high)]
                self.assertEqual(needed[1], files[1])
                self.assertIn(needed[0], (files[0], max(1, files[0] - 1)))
                with tempfile.TemporaryDirectory(dir=self.site.root) as folder:
                    # This compares the files with those that the export needed.
                    manifest = drilldown.export(
                        self.site.workspace.native,
                        data[5],
                        session,
                        "0" * 64,
                        Path(folder),
                        part=part,
                    )
                self.assertEqual(manifest["part"]["continues"], high < total)

    def dataset(self, pin):
        state = self.repo.load()
        (version,) = state["snapshots"][pin].values()
        return self.repo.dataset(version)

    def test_a_longer_rotation_decodes_only_its_new_parts(self):
        counts = {}
        for n in (3, 4, 5):
            self.supply(*range(1, n + 1))
            pin = self.add(n)
            with small(packets=100), decoded() as replay:
                request = dict(snapshot=pin, mode="complete", page_size=1)
                found = self.site.call("search-transactions", request)
            counts[n] = replay.call_count
            self.assertEqual((found["coverage"], found["counts"]["matched"]), ("complete", 200 * n))
        # 400 packets in each file make 4 parts. A part near the end of the last file before
        # could not see what follows it.
        self.assertGreaterEqual(counts[3], 12)
        self.assertLessEqual(max(counts[4], counts[5]), 7)


class Evidence(Growing):
    """A row finds its evidence again, whatever was removed to make room."""

    def test_a_row_opens_after_its_result_and_its_recipe_were_removed(self):
        self.supply(1, 2, 3)
        first = self.add(1)
        rows = self.named(first)["a"]
        self.add(3)
        opened = self.reopen(rows[0], first)
        self.forget()
        call = self.site.call
        self.site.call = self.reopened().call
        again = self.reopen(rows[0], first)
        self.site.call = call
        self.assertEqual(again, opened)
        self.assertEqual(again["bundles"][0]["bundle_sha256"], rows[0]["bundle_sha256"])
        # The coordinates name the packet in the original file.
        packets = {str(n): raw for n, (_, raw, _) in enumerate(self.records[0], 1)}
        for packet in again["bundles"][0]["packets"]:
            self.assertEqual((packet["member"], packet["hex"]), (1, packets[packet["frame"]].hex()))

        # The session and the part must be those of the result, whether it is there or not.
        other = self.named(first)["b"][0]["session"]
        wrong = [dict(session="0" * 64), dict(session=other), dict(part=dict(first="1", last="9"))]
        for removed in (False, True):
            if removed:
                self.forget()
            for change in wrong:
                with self.subTest(removed=removed, **change):
                    with self.assertRaises(Problem) as caught:
                        self.reopen(rows[0], first, **change)
                    self.assertEqual(caught.exception.action, "reopen_under_snapshot")
        # The rows know which session the key stands for. Without them nobody does.
        request = dict(snapshot=first, key=rows[0]["analysis_key"])
        self.assertIn(opened["bundles"][0], self.site.call("open-job", request)["bundles"])
        self.forget()
        (self.repo.path / "search.v1").unlink()
        with self.assertRaisesRegex(Problem, "job_missing"):
            self.site.call("open-job", request)

    def test_the_reason_why_evidence_does_not_open(self):
        self.supply(1, 2)
        first = self.add(1)
        row = self.named(first)["a"][0]
        second = self.add(2)
        later = self.named(second)["b"][0]
        self.forget()

        def refused(code, row, pin):
            with self.assertRaises(Problem) as caught:
                self.reopen(row, pin)
            self.assertEqual(caught.exception.code, code)

        # `b` had fewer packets then.
        refused("snapshot_mismatch", later, first)
        lost = self.store() / "sources/1.pcap"
        kept = lost.read_bytes()
        lost.unlink()
        self.site.call = self.reopened().call
        refused("snapshot_dependency_missing", row, first)
        lost.write_bytes(kept)
        self.assertEqual(self.reopen(row, first)["state"], "complete")
        self.forget()
        self.site.call("discard-snapshots", dict(snapshots=[first]))
        refused("snapshot_discarded", row, first)
        # The later snapshot has the same evidence.
        self.assertEqual(self.reopen(row, second)["state"], "complete")

    def test_discarding_a_snapshot_keeps_what_another_one_opens(self):
        self.supply(1, 2, 3)
        pins = {n: self.add(n) for n in (1, 2, 3)}
        rows = {n: self.named(pin) for n, pin in pins.items()}
        kept = {row["analysis_key"] for name in "abc" for row in rows[3][name]}
        gone = {row["analysis_key"] for row in rows[1]["b"]}
        for n, pin in pins.items():
            for first, *_ in rows[n].values():
                self.reopen(first, pin)
        results = self.repo.path / "results"
        self.assertEqual({path.name for path in results.iterdir()}, kept | gone)
        done = self.site.call("discard-snapshots", dict(snapshots=[pins[1], pins[2]]))
        self.assertEqual(done["replay_results"], len(gone))
        self.assertEqual({path.name for path in results.iterdir()}, kept)
        with decoded() as replay:
            self.assertEqual(self.named(pins[3]), rows[3])
        self.assertEqual(replay.call_count, 0)

    def test_a_request_names_the_files_and_not_the_version(self):
        self.supply(1, 2, 3)
        jobs = []
        for n in (1, 3):
            pin = self.add(n)
            state = self.repo.load()
            snapshot, inputs = self.repo.open_snapshot(state, pin)
            (data,) = inputs.values()
            session = self.named(pin)["a"][0]["session"]
            jobs.append(job_key.envelope(snapshot, data, session))
        self.assertEqual(jobs[0]["inputs"], jobs[1]["inputs"])
        self.assertEqual(jobs[0]["key"], jobs[1]["key"])
        self.assertNotEqual(jobs[0]["snapshot"], jobs[1]["snapshot"])
        self.assertEqual([row["member"] for row in jobs[1]["inputs"]["receipts"]], [1])


if __name__ == "__main__":
    unittest.main()
