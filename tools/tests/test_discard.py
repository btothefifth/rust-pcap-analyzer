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
                        "input_damaged",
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
                    row["snapshot"]: [item["state"] for item in row.get("damage", [])]
                    for row in listed["snapshots"]
                }
                self.assertEqual(damaged[self.second], ["missing"])
                moved.rename(path)
        self.assertNotIn("damage", str(self.call("snapshots", {})))
        # A damaged version that nothing needs stops no one.
        unneeded = self.repo.path / "datasets" / ("b" * 64)
        unneeded.mkdir()
        (unneeded / "descriptor.json").write_bytes(b"{")
        self.call("discard-snapshots", dict(snapshots=[]))
        self.assertFalse(stray.exists() or unneeded.exists())
        self.assertEqual(integrity.damage(self.repo), [])


class LastSnapshot(unittest.TestCase):
    """What people wrote and chose is nowhere else, so it stays when the last snapshot goes."""

    PORTS = dict(modbus=[502, 1502], dnp3=[20000], iec104=[2404])

    def setUp(self):
        self.site = Site(self, {("one.pcap", "tap"): polled(1)})
        self.call = self.site.call
        self.repo = self.site.workspace.repo
        (self.site.sources / "map.json").write_bytes(canonical(register_map(register("p", 100))))
        self.call("refresh", dict(register_map="map.json", ports=self.PORTS))
        self.name("Old name")
        self.pin = self.name("Pump house")
        self.whole = self.site.search(snapshot=self.pin)
        self.assertGreater(len(self.whole["rows"]), 0)

    def name(self, name):
        pin = self.call("status", {})["snapshot"]
        node = self.call("topology", dict(snapshot=pin))["nodes"][0]["id"]
        label = dict(name=name, roles=[], aliases=[], endpoint=node)
        return self.call("annotate", dict(snapshot=pin, labels=[label], assets=[]))["snapshot"]

    def clear(self):
        if keys := [row["input"] for row in self.call("status", {})["inputs"]]:
            self.call("remove-inputs", dict(inputs=keys))
        pins = [row["snapshot"] for row in self.call("snapshots", {})["snapshots"]]
        return self.call("discard-snapshots", dict(snapshots=pins))

    def made(self, folder):
        return {p.name: p.read_bytes() for p in (self.repo.path / folder).iterdir()}

    def test_what_people_made_comes_into_the_next_one(self):
        before = [self.made(folder) for folder in ("annotations", "maps")]
        self.assertEqual(len([name for name in before[0] if name.endswith(".json")]), 2)
        for _ in range(2):
            found = self.clear()
            settings = self.repo.load()["settings"]
            self.assertEqual(found["settings"], settings)
            self.assertEqual(settings["annotation_revision"], "2")
            self.assertEqual(settings["ports"], self.PORTS)
            self.assertEqual(len(settings["maps"]), 1)
            schema = Validator(read(ROOT / "docs/schemas/workspace-manifest.v1.schema.json"))
            self.assertEqual(schema.errors(repository.stored(self.repo.load())), [])
            self.assertEqual([self.made(folder) for folder in ("annotations", "maps")], before)
            self.assertEqual(self.call("status", {})["ports"], self.PORTS)
            self.assertTrue(self.call("verify-workspace", {})["intact"])
            # A backup and the next cleanup have it too.
            self.call("discard-snapshots", dict(snapshots=[]))
            self.assertEqual(self.repo.load()["settings"], settings)
            self.call("import", dict(path="one.pcap", capture_point="tap"))
            # The same captures with the same settings are the same snapshot.
            self.assertEqual(self.call("refresh", {})["snapshot"], self.pin)
            self.assertNotIn("settings", self.repo.load())
            self.assertEqual(self.site.search(snapshot=self.pin), self.whole)
            self.assertIn("Pump house", str(self.call("topology", dict(snapshot=self.pin))))
        # An earlier set of names can still be chosen.
        old = self.call("select-annotations", dict(snapshot=self.pin, revision="1"))["snapshot"]
        self.assertIn("Old name", str(self.call("topology", dict(snapshot=old))))

    def test_a_check_names_what_the_next_one_needs(self):
        self.clear()
        for path in ("annotations/2.json", next((self.repo.path / "maps").iterdir())):
            path = self.repo.path / path
            good = path.read_bytes()
            path.unlink()
            items = [row["item"] for row in self.call("verify-workspace", {})["items"]]
            self.assertEqual(items, [path.relative_to(self.repo.path).as_posix()])
            path.write_bytes(good)
        self.assertTrue(self.call("verify-workspace", {})["intact"])

    def test_the_last_snapshot_stays_while_its_labels_are_damaged(self):
        """The next one could not be made. While this one is there, others can be chosen."""
        path = self.repo.path / "annotations/2.json"
        path.write_bytes(path.read_bytes()[:-1])
        with self.assertRaises(Problem):
            self.clear()
        self.assertEqual(self.repo.load()["current_snapshot"], self.pin)
        self.call("select-annotations", dict(snapshot=self.pin, revision="1"))
        self.assertEqual(self.clear()["settings"]["annotation_revision"], "1")

    def test_somebody_can_still_choose_something_else(self):
        self.clear()
        self.call("import", dict(path="one.pcap", capture_point="tap"))
        pin = self.call("refresh", dict(register_map=None, ports=None))["snapshot"]
        analysis = self.repo.record("snapshots", pin)["analysis"]
        self.assertEqual((analysis["maps"], analysis["annotation_revision"]), ([], "2"))
        self.assertNotIn("ports", analysis)

    def test_no_cleanup_removes_a_set_of_names(self):
        before = self.made("annotations")
        pins = [row["snapshot"] for row in self.call("snapshots", {})["snapshots"]]
        self.call("discard-snapshots", dict(snapshots=[pin for pin in pins if pin != self.pin]))
        self.assertEqual(self.made("annotations"), before)
        self.assertEqual(len(self.repo.load()["snapshots"]), 1)
        # A check reads those too that no snapshot names now.
        self.assertTrue(self.call("verify-workspace", {})["intact"])
        path = self.repo.path / "annotations/1.json"
        path.write_bytes(path.read_bytes().replace(b"Old name", b"Bad name"))
        items = [row["item"] for row in self.call("verify-workspace", {})["items"]]
        self.assertEqual(items, ["annotations/1.json"])

    def test_the_last_snapshot_stays_while_nobody_can_read_what_it_says(self):
        self.call("remove-inputs", dict(inputs=[self.call("status", {})["inputs"][0]["input"]]))
        pins = [row["snapshot"] for row in self.call("snapshots", {})["snapshots"]]
        path = self.repo.path / "snapshots" / self.pin
        good, state = path.read_bytes(), self.repo.load()
        path.write_bytes(b"{" + good[2:])
        with patch.object(repository.Repository, "recall", lambda *args: None):
            with self.assertRaises(Problem):
                self.call("discard-snapshots", dict(snapshots=pins))
        self.assertEqual(self.repo.load()["snapshots"], state["snapshots"])
        self.assertEqual(self.repo.load()["current_snapshot"], self.pin)
        path.write_bytes(good)
        self.assertEqual(self.clear()["settings"]["annotation_revision"], "2")


if __name__ == "__main__":
    unittest.main()
