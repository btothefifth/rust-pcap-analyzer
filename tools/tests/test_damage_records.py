"""Damaged records of results, of a register map and of what else the program keeps beside the
captures. What is made from the captures is made again, and the rest concerns only its users."""

import itertools
import json
import os
import shutil
import unittest
from collections import Counter
from pathlib import Path
from unittest.mock import patch

from tools.desktop.investigation import job_store, retention
from tools.desktop.investigation.common import Problem, canonical, kept_notes
from tools.desktop.storage import StorageDenied
from tools.desktop.workspace import Workspace
from tools.tests import stations
from tools.tests.captures import Plant, Site, register, register_map
from tools.tests.test_damage import DAMAGE, POSIX, Damaged, files, flip, lone, same, truncate
from tools.tests.test_damage_notes import bits
from tools.tests.test_rotation_store import declaration, recorded

# What is noted of a job: its recipe, its state, and the digest of its result.
RECORDS = 3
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
        self.assertEqual(len(records), RECORDS)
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
        for place in self.records(self.base)[:RECORDS]:
            path = self.root / place.relative_to(self.base)
            for n, raw in enumerate(bits(place.read_bytes(), place.name[-9:])):
                with self.subTest(file=place.name, raw=raw):
                    path.write_bytes(raw)
                    self.assertEqual(workspace.call("run-job", self.request)["state"], "complete")
                    found = workspace.call("open-job", self.named())
                    self.assertEqual(found["manifest_sha256"], self.opened["manifest_sha256"])
                    if n % 20 == 0:
                        self.assertEqual(self.search(workspace.call), self.whole)

    def test_two_damaged_records_of_a_sound_result(self):
        """One of them can still say something, and that can be wrong."""

        def other_digit(path):
            """Another digest, as far as anybody can tell from the file alone."""
            raw = path.read_text()
            at = raw.rfind(self.job["manifest_sha256"][:8])
            if at < 0:
                return flip(path)
            path.write_text(raw[:at] + ("1" if raw[at] == "0" else "0") + raw[at + 1 :])

        flaws = (other_digit, Path.unlink, truncate)
        records = [p.relative_to(self.base) for p in self.records(self.base)[:RECORDS]]
        workspace = self.fresh()
        good = {name: (self.root / name).read_bytes() for name in records}
        for one, other in itertools.combinations(records, 2):
            for first, second in itertools.product(flaws, flaws):
                with self.subTest(
                    one=one.name[:15],
                    first=first.__name__,
                    other=other.name,
                    second=second.__name__,
                ):
                    first(self.root / one)
                    second(self.root / other)
                    found = workspace.call("run-job", self.request)
                    self.assertEqual(found["state"], "complete")
                    self.assertEqual(found["manifest_sha256"], self.job["manifest_sha256"])
                    self.assertEqual(self.search(workspace.call), self.whole)
                    # The next damage would find one record fewer.
                    for name in records:
                        self.assertTrue((self.root / name).is_file(), name)
                    self.assertTrue(workspace.call("verify-workspace", {})["intact"])
                for name, raw in good.items():
                    (self.root / name).write_bytes(raw)

    def test_a_state_that_an_earlier_version_wrote_on_is_no_damage(self):
        """It keeps the digest that is in the file, which is of what the state was before."""
        workspace = self.fresh()
        path = next(p for p in self.records(self.root) if p.name == "state.json")
        good = json.loads(path.read_bytes())
        for name, change in (
            ("written on", dict(sha256="0" * 64)),
            ("without one", dict(sha256=None)),
            ("tried again", dict(sha256="0" * 64, attempts=1, issues=["job_time_budget"])),
        ):
            for lost in (False, True):
                with self.subTest(state=name, lost=lost):
                    state = {k: v for k, v in (good | change).items() if v is not None}
                    path.write_bytes(canonical(state))
                    if lost:
                        shutil.rmtree(workspace.repo.path / "results" / self.job["key"])
                    found = workspace.call("run-job", self.request)
                    self.assertEqual(found["state"], "complete")
                    self.assertEqual(found["manifest_sha256"], self.job["manifest_sha256"])
                    self.assertEqual(workspace.call("status", {})["made_again"], [])
                    report = workspace.call("verify-workspace", {})
                    self.assertEqual((report["intact"], report["items"]), (True, []))
        # The digest counts as soon as this program writes the state.
        self.assertIsNotNone(kept_notes(path))

    def test_such_a_state_is_not_believed_against_the_other_records(self):
        workspace = self.fresh()
        path = next(p for p in self.records(self.root) if p.name == "state.json")
        good = json.loads(path.read_bytes())
        for change in (
            dict(manifest_sha256="1" * 64),
            dict(envelope_sha256="1" * 64),
            dict(manifest_sha256=["1"]),
            dict(issues=[3]),
            dict(issues=None),
            dict(error=3),
            dict(attempts=-1),
            dict(state="done"),
            dict(other=1),
        ):
            for lost in (False, True):
                with self.subTest(change=change, lost=lost):
                    path.write_bytes(canonical(good | dict(sha256="0" * 64) | change))
                    if lost:
                        shutil.rmtree(workspace.repo.path / "results" / self.job["key"])
                    found = workspace.call("run-job", self.request)
                    self.assertEqual(found["manifest_sha256"], self.job["manifest_sha256"])
                    self.assertEqual(self.search(workspace.call), self.whole)
                    self.assertTrue(workspace.call("verify-workspace", {})["intact"])

    def test_no_damage_of_the_records_refuses_a_sound_result(self):
        """The state of a job and the anchor say which digest its result has. Each of them is
        undamaged, gone, cut short, or has another digit, also if an earlier version wrote the
        state and gave it no digest of its own. A result is refused only if a record names quite
        another one."""
        workspace = self.fresh()
        folder = workspace.repo.path / "replay-jobs" / self.job["key"]
        result = workspace.repo.path / "results" / self.job["key"]
        shutil.copytree(result, self.site.root / "result")
        sha = self.job["manifest_sha256"]
        state = (folder / "state.json").read_bytes()
        earlier = json.loads(state)
        del earlier["sha256"]

        def damaged(raw, place):
            at = raw.rfind(sha.encode()) + place
            digit = b"1" if raw[at : at + 1] == b"0" else b"0"
            return dict(sound=raw, gone=None, cut=raw[:-20], digit=raw[:at] + digit + raw[at + 1 :])

        anchors = damaged((folder / job_store.ANCHOR).read_bytes(), 9)
        states = {("sealed", name): raw for name, raw in damaged(state, 30).items()}
        states |= {("plain", name): raw for name, raw in damaged(canonical(earlier), 30).items()}
        # Whoever comes first finds it.
        calls = ("run-job", "search-transactions", "open-job", "verify-workspace")
        rows = itertools.product(states, anchors, (True, False))
        for n, ((form, one), other, there) in enumerate(rows):
            first = calls[(n + n // 8) % 4]
            with self.subTest(form=form, state=one, anchor=other, result=there, first=first):
                shutil.rmtree(result, ignore_errors=True)
                if there:
                    shutil.copytree(self.site.root / "result", result)
                for name, raw in (
                    ("state.json", states[form, one]),
                    (job_store.ANCHOR, anchors[other]),
                ):
                    (folder / name).unlink(missing_ok=True)
                    if raw is not None:
                        (folder / name).write_bytes(raw)
                if first == "verify-workspace":
                    self.assertTrue(workspace.call(first, {})["intact"])
                elif first == "open-job":
                    found = workspace.call(first, self.named())
                    self.assertEqual(found["bundles"], self.opened["bundles"])
                elif first == "search-transactions":
                    self.assertEqual(self.search(workspace.call), self.whole)
                found = workspace.call("run-job", self.request)
                self.assertEqual((found["state"], found["manifest_sha256"]), ("complete", sha))
                self.assertEqual(self.search(workspace.call), self.whole)
                self.assertEqual((folder / job_store.ANCHOR).read_bytes(), anchors["sound"])
                self.assertEqual(kept_notes(folder / "state.json")["manifest_sha256"], sha)
        self.assertTrue(workspace.call("verify-workspace", {})["intact"])

    def test_a_record_of_quite_another_result_counts_alone(self):
        """Damage does not change a digest into that of something else."""
        workspace = self.fresh()
        folder = workspace.repo.path / "replay-jobs" / self.job["key"]
        good = json.loads((folder / "state.json").read_bytes())
        del good["sha256"]
        for name, record in (
            (job_store.ANCHOR, dict(sha256="1" * 64)),
            ("state.json", dict(good, manifest_sha256="1" * 64)),
        ):
            with self.subTest(record=name):
                for path in (folder / "state.json", folder / job_store.ANCHOR):
                    path.unlink(missing_ok=True)
                shutil.rmtree(workspace.repo.path / "results" / self.job["key"], ignore_errors=True)
                (folder / name).write_bytes(canonical(record))
                with self.assertRaisesRegex(Problem, "reproduction_mismatch"):
                    found = workspace.call("run-job", self.request)
                    raise Problem(found["error"], "run-job", "retry")

    def test_a_result_that_contradicts_itself_does_not_count_more(self):
        workspace = self.fresh()
        folder = workspace.repo.path / "replay-jobs" / self.job["key"]
        (folder / "state.json").unlink()
        path = workspace.repo.path / "results" / self.job["key"] / job_store.MANIFEST
        path.write_bytes(path.read_bytes().replace(b'"boundaries":[', b'"boundaries":[3', 1))
        found = workspace.call("run-job", self.request)
        self.assertEqual(found["manifest_sha256"], self.job["manifest_sha256"])
        self.assertEqual(self.search(workspace.call), self.whole)

    def test_status_tells_that_a_record_was_made_again(self):
        for path in self.records(self.root)[:RECORDS]:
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

    def test_a_saved_case_needs_every_record_too(self):
        """Its pin has the same list, and nobody would ever complete a short one."""
        workspace = self.fresh()
        call = workspace.call
        link = self.links[self.b]
        bundle = call("open", dict(snapshot=self.pin, link=link))["bundles"][0]["bundle_sha256"]
        case = dict(
            snapshot=self.pin,
            include_raw_bytes=True,
            selections=[dict(link=link, bundle_sha256=bundle)],
        )
        workspace.close()
        pins = [self.without_a_record("case-export", case)]
        workspace = self.fresh()
        whole = workspace.call("case-export", case)
        self.assertEqual(whole["pin"], pins[0])
        kinds = Counter(kind for kind, _ in self.held_by(workspace, whole["pin"]))
        workspace.close()
        shutil.rmtree(self.base)
        shutil.copytree(self.root, self.base)
        pins.append(
            self.without_a_record(
                "case-revise", dict(manifest_sha256=whole["manifest_sha256"], note="Later")
            )
        )
        self.assertNotEqual(*pins)
        self.assertEqual(Counter(kind for kind, _ in self.last), kinds)

    def without_a_record(self, operation, request):
        """The operation is refused and leaves nothing. With the record it works. Return the pin."""
        workspace = self.fresh()
        path = self.files(workspace.repo, self.d)["descriptor"][0]
        raw = path.read_bytes()
        path.unlink()
        before = files(self.root)
        self.refused(workspace.call, "input_damaged", operation, request)
        after = files(self.root)
        for folder in ("cases/", "retention/"):
            self.assertEqual(*({n for n in names if folder in n} for names in (before, after)))
        path.write_bytes(raw)
        pin = workspace.call(operation, request)["pin"]
        self.last = self.held_by(workspace, pin)
        workspace.close()
        return pin

    def held_by(self, workspace, pin):
        rows = retention.record(workspace.repo.path, pin)["dependencies"]
        return [(row["kind"], row["key"]) for row in rows]

    def dependencies(self, workspace):
        found = workspace.call("pin", dict(snapshot=self.pin))
        ((_, event),) = [row for row in retention.active(workspace.repo.path)]
        self.assertEqual(found["pin"], workspace.call("pin", dict(snapshot=self.pin))["pin"])
        return event["dependencies"]


if __name__ == "__main__":
    unittest.main()
