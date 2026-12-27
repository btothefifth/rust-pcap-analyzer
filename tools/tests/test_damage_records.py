"""Damaged records of results, of a register map and of what else the program keeps beside the
captures. What is made from the captures is made again, and the rest concerns only its users."""

import os
import shutil
import unittest
from unittest.mock import patch

from tools.desktop.investigation import job_store, retention
from tools.desktop.investigation.common import Problem, canonical
from tools.desktop.storage import StorageDenied
from tools.desktop.workspace import Workspace
from tools.tests import stations
from tools.tests.captures import Plant, Site, register, register_map
from tools.tests.test_damage import DAMAGE, POSIX, Damaged, files, flip, lone, same, truncate
from tools.tests.test_damage_notes import bits
from tools.tests.test_rotation_store import declaration, recorded

FLAWS = (*DAMAGE, lambda path: path.write_bytes(b""), lambda path: path.write_bytes(b"[{}]"))


@POSIX
class Results(Damaged):
    """The result of a replay, and the records of it."""

    def setUp(self):
        super().setUp()
        workspace = self.reopened()
        self.request = dict(snapshot=self.pin, link=self.links[self.b])
        self.job = workspace.call("run-job", self.request)
        self.opened = workspace.call("open-job", self.named())
        workspace.close()
        shutil.rmtree(self.base)
        shutil.copytree(self.root, self.base)

    def named(self):
        return dict(snapshot=self.pin, key=self.job["key"], session=self.links[self.b]["session"])

    def works(self, workspace, kept):
        call = workspace.call
        for _ in range(2):
            self.assertEqual(self.search(call), self.whole)
        for _ in range(2):
            self.assertEqual(call("run-job", self.request)["state"], "complete")
            found = call("open-job", self.named())
            self.assertEqual(found["bundles"], self.opened["bundles"])
            self.assertEqual(found["manifest_sha256"], self.opened["manifest_sha256"])
        (workspace.repo.path / "search.v1").unlink()
        self.assertEqual(self.search(call), self.whole)
        now = files(self.root)
        for name in kept:
            if name.startswith(("work/", "datasets/", "snapshots/")) and same(name):
                self.assertEqual(now[name], kept[name], name)
        self.assertTrue(call("verify-workspace", {})["intact"])

    def records(self, root):
        key = self.job["key"]
        records = sorted((root / "investigation/replay-jobs" / key).iterdir())
        self.assertEqual(len(records), 3)
        result = root / "investigation/results" / key
        return [*records, *sorted(p for p in result.rglob("*") if p.is_file())]

    def test_each_damaged_record_is_made_again(self):
        for place in self.records(self.base):
            for damage in FLAWS:
                with self.subTest(file=place.name, damage=damage.__name__):
                    workspace = self.fresh()
                    kept = files(self.root)
                    damage(self.root / place.relative_to(self.base))
                    workspace = self.reopened()
                    self.works(workspace, kept)
                    workspace.close()

    def test_a_flipped_bit_in_a_record(self):
        workspace = self.fresh()
        for place in self.records(self.base)[:3]:
            path = self.root / place.relative_to(self.base)
            for n, raw in enumerate(bits(place.read_bytes(), place.name[-9:])):
                with self.subTest(file=place.name, raw=raw):
                    path.write_bytes(raw)
                    self.assertEqual(workspace.call("run-job", self.request)["state"], "complete")
                    found = workspace.call("open-job", self.named())
                    self.assertEqual(found["manifest_sha256"], self.opened["manifest_sha256"])
                    if n % 20 == 0:
                        self.assertEqual(self.search(workspace.call), self.whole)

    def test_status_tells_that_a_record_was_made_again(self):
        for path in self.records(self.root)[:3]:
            with self.subTest(file=path.name):
                workspace = self.fresh()
                truncate(path)
                workspace.call("run-job", self.request)
                (row,) = workspace.call("status", {})["made_again"]
                self.assertEqual((row["what"], row["state"]), ("replay_records", "intact"))
                workspace.close()

    def test_another_result_does_not_take_the_place_of_the_earlier_one(self):
        """Its record is damaged, but the state of the job still names the digest it had."""
        for begun in (False, True):
            with self.subTest(begun=begun):
                self.another(begun)

    def another(self, begun):
        workspace = self.fresh()
        anchor = next(p for p in self.records(self.root) if p.name == "analysis-sha256")
        shutil.rmtree(workspace.repo.path / "results" / self.job["key"])
        (workspace.repo.path / "search.v1").unlink()
        if begun:
            workspace.call("submit-job", self.request)
        flip(anchor)
        real = job_store.finish

        def other(stage, job, details):
            manifest = real(stage, job, details)
            manifest["files"][0]["sha256"] = "0" * 64
            return manifest

        with patch.object(job_store, "finish", other):
            state = None
            try:
                state = workspace.call("run-job", self.request)
            except Problem as problem:
                self.assertEqual(problem.code, "reproduction_mismatch")
            self.assertNotEqual(state and state["state"], "complete")
        self.assertEqual(workspace.call("run-job", self.request)["state"], "complete")
        workspace.close()

    def test_what_a_program_noted_of_a_damaged_capture_goes_with_the_damage(self):
        """The programs refuse a capture for ever once it contradicted its record."""
        for key in (self.d, self.a):
            for way in ("repair-input", "backup"):
                with self.subTest(key=key[:4], way=way):
                    good = self.fresh()
                    rows = good.call("query", dict(snapshot=self.pin, input=key))["sessions"]
                    links = [dict(snapshot=self.pin, link=row["link"]) for row in rows]
                    whole = [good.call("open", request) for request in links]
                    good.close()
                    workspace, path = self.unreported(key)
                    kept = (self.base / path.relative_to(self.root)).read_bytes()
                    codes = set()
                    for request in links:
                        try:
                            workspace.call("open", request)
                        except Problem as problem:
                            codes.add(problem.code)
                    self.assertEqual(codes, {"input_damaged"})
                    marks = path.parent.parent / "ledger/quarantine"
                    self.assertGreater(len(list(marks.iterdir())), 0)
                    if way == "backup":
                        path.write_bytes(kept)
                    else:
                        found = workspace.call("repair-input", dict(input=key))
                        self.assertEqual((found["state"], found["left"]), ("intact", []))
                    self.assertEqual([workspace.call("open", r) for r in links], whole)
                    self.assertEqual(self.search(workspace.call), self.whole)
                    self.assertTrue(workspace.call("verify-workspace", {})["intact"])
                    self.assertEqual([*marks.iterdir()] if marks.exists() else [], [])
                    workspace.close()


@POSIX
class Links(Damaged):
    """A link in the place of a file or a folder is not followed, and stops only what needs it."""

    PLACES = ("results", "replay-jobs", "cases", "maps", "retention", "identities", "snapshots")
    PLACES += ("health", "recorders", "session-views", "replay-work")

    def elsewhere(self):
        folder = self.site.root / "outside"
        shutil.rmtree(folder, ignore_errors=True)
        folder.mkdir()
        (folder / "kept").write_bytes(b"of somebody")
        return folder

    def test_a_link_in_a_folder_of_the_workspace(self):
        for name in self.PLACES:
            for target in ("folder", "file", "nowhere"):
                with self.subTest(folder=name, target=target):
                    self.fresh().close()
                    outside = self.elsewhere()
                    folder = self.root / "investigation" / name
                    folder.mkdir(exist_ok=True)
                    place = folder / ("0" * 64)
                    place.symlink_to(
                        dict(folder=outside, file=outside / "kept", nowhere=outside / "nothing")[
                            target
                        ]
                    )
                    workspace = self.reopened()
                    self.assertEqual(self.search(workspace.call), self.whole)
                    self.assertEqual(workspace.call("refresh", {})["snapshot"], self.pin)
                    workspace.call("open", dict(snapshot=self.pin, link=self.links[self.a]))
                    workspace.call("import", dict(path="c.pcap", capture_point="c"))
                    workspace.call("case-list", {})
                    report = workspace.call("verify-workspace", {})
                    if place.is_symlink():
                        self.assertFalse(report["intact"])
                        self.assertIn(
                            f"{name}/{place.name}", [row["item"] for row in report["items"]]
                        )
                    self.assertEqual([p.name for p in outside.iterdir()], ["kept"])
                    self.assertEqual((outside / "kept").read_bytes(), b"of somebody")
                    workspace.close()

    def test_nothing_is_discarded_while_a_pin_cannot_be_read(self):
        workspace = self.fresh()
        workspace.call("import", dict(path="c.pcap", capture_point="c"))
        workspace.call("refresh", {})
        events = [p for p in (workspace.repo.path / "retention").rglob("*") if p.is_file()]
        self.assertGreater(len(events), 0)
        for path in events:
            for damage in DAMAGE:
                with self.subTest(file=path.name, damage=damage.__name__):
                    kept = path.read_bytes()
                    damage(path)
                    again = None
                    try:
                        again = self.reopened()
                        with self.assertRaises(Problem):
                            again.call("discard-snapshots", dict(snapshots=[self.pin]))
                        again.close()
                    finally:
                        if path.is_dir() and not path.is_symlink():
                            shutil.rmtree(path)
                        path.unlink(missing_ok=True)
                        path.write_bytes(kept)
        self.assertIn(self.pin, workspace.repo.load()["snapshots"])

    def test_the_folders_that_say_which_captures_there_are(self):
        for name in ("manifests", "current"):
            with self.subTest(name=name):
                self.fresh().close()
                path = self.root / "investigation" / name
                path.rename(self.site.root / "moved")
                path.symlink_to(self.site.root / "moved")
                with self.assertRaisesRegex(StorageDenied, "link in the workspace"):
                    self.reopened()
                path.unlink()
                (self.site.root / "moved").rename(path)


@POSIX
class Maps(unittest.TestCase):
    """A register map says what the registers of Modbus devices mean."""

    def setUp(self):
        point = stations.points(30, 2, 7, b"\1\2\0")
        other = Plant().connect("x", service=20000)
        for n in range(3):
            other.at(1 + n).send("x", 1, stations.dnp3(129, point))
        captures = {("a.pcap", "a"): lone("192.0.2.20", 7), ("b.pcap", "b"): other.close("x")}
        self.site = Site(self, captures, model=register_map(register("p", 100)))
        elsewhere = patch.dict(os.environ, DAMAGE_ELSEWHERE=str(self.site.root / "elsewhere"))
        elsewhere.start()
        self.addCleanup(elsewhere.stop)
        self.call = self.site.call
        self.map = next((self.site.workspace.repo.path / "maps").iterdir())
        self.whole = self.site.search()

    def points(self):
        return {r["input"]: r["capture_point"] for r in self.call("status", {})["inputs"]}

    def reopened(self):
        self.site.workspace.close()
        bins = self.site.workspace.native.paths["pcap-index"].parent
        found = Workspace(
            self.site.root / "workspace", self.site.sources, bins, max_bytes=512 << 20
        )
        self.addCleanup(found.close)
        self.site.workspace = found
        return found.call

    def test_only_what_is_read_with_it_needs_it(self):
        good = self.map.read_bytes()
        rows = self.call("query", dict(snapshot=self.site.pin))["sessions"]
        row, other = sorted(rows, key=lambda row: self.points()[row["input"]])
        for damage in DAMAGE:
            with self.subTest(damage=damage.__name__):
                damage(self.map)
                call = self.reopened()
                found = call("query", dict(snapshot=self.site.pin))["sessions"]
                self.assertEqual(found, rows)
                call("open", dict(snapshot=self.site.pin, link=other["link"]))
                self.assertEqual(call("refresh", {})["snapshot"], self.site.pin)
                with self.assertRaises(Problem) as caught:
                    call("open", dict(snapshot=self.site.pin, link=row["link"]))
                self.assertEqual(
                    (caught.exception.artifact, caught.exception.action),
                    ("register_map", "restore_dependency"),
                )
                items = [r["item"] for r in call("verify-workspace", {})["items"]]
                self.assertIn(f"maps/{self.map.name}", items)
                # Who still has the map can choose it again, and all is as it was.
                chosen = call("refresh", dict(register_map="map.json"))
                self.assertEqual(chosen["snapshot"], self.site.pin)
                self.assertEqual(self.map.read_bytes(), good)
                call("open", dict(snapshot=self.site.pin, link=row["link"]))
                self.assertTrue(call("verify-workspace", {})["intact"])
                # Or it does without one.
                damage(self.map)
                call = self.reopened()
                bare = call("refresh", dict(register_map=None))["snapshot"]
                self.assertNotEqual(bare, self.site.pin)
                (again,) = call("query", dict(snapshot=bare, input=row["input"]))["sessions"]
                call("open", dict(snapshot=bare, link=again["link"]))
                call("refresh", dict(register_map="map.json"))


@POSIX
class LastInput(unittest.TestCase):
    """The only input of a workspace is damaged for good. It can go, and come again."""

    def test_the_way_out(self):
        for kind in ("capture", "rotation"):
            for pinned in (False, True):
                with self.subTest(kind=kind, pinned=pinned):
                    site = Site(self, {})
                    call, repo = site.call, site.workspace.repo
                    if kind == "capture":
                        (site.sources / "a.pcap").write_bytes(lone("192.0.2.20", 7))
                        request = dict(path="a.pcap", capture_point="a")
                    else:
                        for n, raw in enumerate(recorded(2), 1):
                            (site.sources / f"{n}.pcap").write_bytes(raw)
                        (site.sources / "chain.json").write_bytes(canonical(declaration(2)))
                        request = dict(path="chain.json")
                    key = call("import", request)["input"]
                    site.pin = call("refresh", {})["snapshot"]
                    whole = site.search()
                    pin = call("pin", dict(snapshot=site.pin))["pin"] if pinned else None
                    version = repo.load()["inputs"][key]
                    (repo.path / "datasets" / version / "descriptor.json").unlink()
                    with self.assertRaisesRegex(Problem, "input_damaged"):
                        call("import", request)
                    call("remove-inputs", dict(inputs=[key]))
                    if pinned:
                        with self.assertRaisesRegex(Problem, "snapshot_in_use"):
                            call("discard-snapshots", dict(snapshots=[site.pin]))
                        call("release", dict(pin=pin))
                    call("discard-snapshots", dict(snapshots=[site.pin]))
                    self.assertEqual(call("status", {})["inputs"], [])
                    self.assertIsNone(call("status", {})["snapshot"])
                    self.assertEqual(call("import", request)["input"], key)
                    self.assertEqual(call("refresh", {})["snapshot"], site.pin)
                    self.assertEqual(site.search(), whole)
                    self.assertTrue(call("verify-workspace", {})["intact"])


@POSIX
class Pins(Damaged):
    """A pin names every file that its snapshot rests on."""

    def test_a_new_pin_names_the_same_files_or_is_refused(self):
        workspace = self.fresh()
        call = workspace.call
        call("release", dict(pin=self.held["pin"]))
        self.held = call("pin", dict(snapshot=self.pin))
        call("release", dict(pin=self.held["pin"]))
        workspace.close()
        shutil.rmtree(self.base)
        shutil.copytree(self.root, self.base)
        whole = self.dependencies(self.fresh())
        for key in (self.a, self.d):
            for kind in ("capture", "sessions", "step", "descriptor"):
                workspace = self.fresh()
                rows = self.files(workspace.repo, key)
                if kind not in rows:
                    continue
                with self.subTest(key=key[:4], kind=kind):
                    rows[kind][0].unlink()
                    if kind == "descriptor":
                        # Nothing else says which files belong to the input.
                        self.refused(
                            workspace.call, "input_damaged", "pin", dict(snapshot=self.pin)
                        )
                        listed = workspace.call("snapshots", {})["snapshots"]
                        self.assertNotIn("pin", [h["kind"] for h in listed[0]["held_by"]])
                    else:
                        # Of a rotation it names the last step, whose digest stands for all.
                        self.assertEqual(self.dependencies(workspace), whole)
                workspace.close()

    def dependencies(self, workspace):
        found = workspace.call("pin", dict(snapshot=self.pin))
        ((_, event),) = [row for row in retention.active(workspace.repo.path)]
        self.assertEqual(found["pin"], workspace.call("pin", dict(snapshot=self.pin))["pin"])
        return event["dependencies"]


if __name__ == "__main__":
    unittest.main()
