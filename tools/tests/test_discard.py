"""Discard old snapshots of a growing investigation without losing what is still cited."""

import unittest
from unittest.mock import patch

from tools.desktop.investigation import discard, integrity, repository
from tools.desktop.investigation.common import Problem, canonical, digest, read
from tools.desktop.storage import census
from tools.schemas import Validator
from tools.tests import ROOT
from tools.tests.captures import Plant, Site, open_all, register, register_map


def polled(value, start=1_700_000_000):
    plant = Plant(start=start)
    plant.connect("a")
    plant.read("a", 100, value)
    plant.close("a")
    return plant


class Discard(unittest.TestCase):
    def setUp(self):
        self.site = Site(self, {("one.pcap", "tap"): polled(1)})
        self.call = self.site.call
        self.repo = self.site.workspace.repo
        self.first = self.site.pin
        self.second = self.grow("two.pcap", 2)

    def grow(self, name, value):
        (self.site.sources / name).write_bytes(polled(value).pcap())
        self.call("import", dict(path=name, capture_point="tap"))
        return self.call("refresh", {})["snapshot"]

    def refused(self, code, operation, request):
        with self.assertRaises(Problem) as caught:
            self.call(operation, request)
        self.assertEqual(caught.exception.code, code)
        return caught.exception

    def held(self):
        rows = self.call("snapshots", {})["snapshots"]
        return {row["snapshot"]: [holder["kind"] for holder in row["held_by"]] for row in rows}

    def test_it_forgets_the_oldest_of_so_many(self):
        """A document cannot name more than 4,096."""
        third = self.grow("three.pcap", 3)
        state = self.repo.load()
        state["discarded"] = {digest(n): int(n > 1) for n in range(1, 4096)}
        self.repo.commit(state)
        self.call("discard-snapshots", dict(snapshots=[self.first]))
        self.call("discard-snapshots", dict(snapshots=[self.second]))
        found = self.repo.load()["discarded"]
        self.assertEqual(len(found), discard.REMEMBERED)
        self.assertNotIn(digest(1), found)
        for pin in (self.first, self.second):
            self.refused("snapshot_discarded", "query", dict(snapshot=pin))
        self.assertEqual(self.held(), {third: ["current"]})

    def test_only_unused_snapshots_go_and_later_answers_are_unchanged(self):
        before = self.site.search()
        self.call("search-transactions", dict(snapshot=self.second, mode="complete"))
        expected = self.call("search-transactions", dict(snapshot=self.second))
        self.assertEqual(self.held(), {self.first: [], self.second: ["current"]})
        self.assertEqual(before["coverage"], "complete")

        result = self.call("discard-snapshots", dict(snapshots=[self.first]))
        self.assertEqual(result["discarded"], [self.first])
        self.assertEqual(result["replay_results"], 0)
        error = self.refused("snapshot_discarded", "query", dict(snapshot=self.first))
        self.assertEqual(error.details["revision"], self.repo.load()["revision"])
        self.assertEqual(self.held(), {self.second: ["current"]})
        self.assertEqual(self.call("search-transactions", dict(snapshot=self.second)), expected)
        self.assertEqual(integrity.damage(self.repo), [])
        state = self.repo.load()
        schema = Validator(read(ROOT / "docs/schemas/workspace-manifest.v1.schema.json"))
        self.assertEqual(schema.errors(repository.stored(state)), [])
        self.refused("snapshot_missing", "discard-snapshots", dict(snapshots=[self.first]))

    def test_results_only_old_snapshots_could_open_are_evicted(self):
        for snapshot in (self.first, self.second):
            open_all(self.call, self.site.search(snapshot=snapshot))
        (self.site.sources / "map.json").write_bytes(canonical(register_map(register("p", 100))))
        self.call("refresh", dict(register_map="map.json"))
        results = self.repo.path / "results"
        self.assertEqual(len(list(results.iterdir())), 2)
        old = self.call("discard-snapshots", dict(snapshots=[self.first, self.second]))
        self.assertEqual((old["generations"], old["replay_results"]), (0, 2))
        self.assertEqual(list(results.iterdir()), [])

    def test_snapshots_in_use_are_refused_with_the_reason(self):
        pin = self.call("pin", dict(snapshot=self.first))["pin"]
        for snapshot, holder in (
            (self.first, dict(kind="pin", pin=pin)),
            (self.second, dict(kind="current")),
        ):
            files = census(self.repo.path).files
            error = self.refused("snapshot_in_use", "discard-snapshots", dict(snapshots=[snapshot]))
            self.assertEqual(error.details["held_by"], [holder])
            self.assertEqual(census(self.repo.path).files, files)
        self.call("release", dict(pin=pin))
        self.call("discard-snapshots", dict(snapshots=[self.first]))

    def test_a_saved_result_keeps_its_snapshot(self):
        saved = self.repo.path / "correlations"
        saved.mkdir()
        (saved / "note.json").write_text(f'{{"snapshot":"{self.first}"}}')
        error = self.refused("snapshot_in_use", "discard-snapshots", dict(snapshots=[self.first]))
        self.assertEqual(
            error.details["held_by"], [dict(kind="saved_result", file="correlations/note.json")]
        )

    def test_an_interrupted_cleanup_is_finished_by_the_next_one(self):
        rotation = self.call("status", {})["inputs"]
        self.assertEqual(len(rotation), 2)
        stray = self.repo.path / "work" / ("a" * 64)
        stray.mkdir()
        (stray / "partial").write_bytes(bytes(1000))
        self.assertEqual(self.call("snapshots", {})["interrupted"], dict(generations=1, bytes=1000))
        with patch("shutil.rmtree", side_effect=OSError("stopped")):
            self.refused("workspace_io", "discard-snapshots", dict(snapshots=[self.first]))
        self.assertEqual(self.held(), {self.second: ["current"]})
        self.assertGreaterEqual(
            self.call("discard-snapshots", dict(snapshots=[]))["freed_bytes"], 1000
        )
        self.assertFalse(stray.exists())
        self.assertEqual(self.call("snapshots", {})["interrupted"]["generations"], 0)

    def test_a_damaged_version_refuses_the_cleanup_and_nothing_is_removed(self):
        """Without its description nobody can tell which captures a needed version uses."""
        stray = self.repo.path / "work" / ("a" * 64)
        stray.mkdir()
        current = self.repo.dataset(next(iter(self.repo.load()["inputs"].values())))
        descriptor = (
            self.repo.path
            / "datasets"
            / digest({k: v for k, v in current.items() if k != "directory"})
        )
        moved = self.site.root / "moved"
        for path in (descriptor / "descriptor.json", current["directory"]):
            with self.subTest(path=path.name):
                path.rename(moved)
                before = census(self.repo.path).files, self.repo.pointer.read_bytes()
                for request in ([], [self.first]):
                    self.refused(
                        "snapshot_dependency_missing",
                        "discard-snapshots",
                        dict(snapshots=request),
                    )
                self.assertEqual(
                    (census(self.repo.path).files, self.repo.pointer.read_bytes()), before
                )
                # The list still shows which snapshot has the damage.
                listed = self.call("snapshots", {})
                self.assertIsNone(listed["interrupted"])
                damaged = {
                    row["snapshot"]: [item["error"] for item in row.get("damage", [])]
                    for row in listed["snapshots"]
                }
                self.assertEqual(damaged[self.second], ["snapshot_dependency_missing"])
                moved.rename(path)
        self.assertNotIn("damage", str(self.call("snapshots", {})))
        # A damaged version that nothing needs stops no one.
        unneeded = self.repo.path / "datasets" / ("b" * 64)
        unneeded.mkdir()
        (unneeded / "descriptor.json").write_bytes(b"{")
        self.call("discard-snapshots", dict(snapshots=[]))
        self.assertFalse(stray.exists() or unneeded.exists())
        self.assertEqual(integrity.damage(self.repo), [])


if __name__ == "__main__":
    unittest.main()
