"""Damage every kind of file in a workspace. The other inputs stay usable, every answer says what it
lacks, nothing is removed, and what can be made again is."""

import json
import os
import shutil
import signal
import sqlite3
import subprocess
import sys
import threading
import time
import unittest
from contextlib import closing
from pathlib import Path
from unittest.mock import patch

from tools.desktop.investigation import (
    health,
    renewal,
    repair,
    transaction_rows,
    transaction_store,
)
from tools.desktop.investigation.common import Problem, canonical, keep_notes, kept_notes
from tools.desktop.investigation.rotation import numbers
from tools.desktop.storage import StorageDenied, census
from tools.desktop.workspace import Workspace
from tools.schemas import Validator
from tools.tests import ROOT
from tools.tests.captures import Plant, Site
from tools.tests.test_baseline import rule_set
from tools.tests.test_parts import plant, small
from tools.tests.test_question import QUESTION
from tools.tests.test_rotation_store import declaration, recorded
from tools.tests.test_workspace_recovery import KILLED

POSIX = unittest.skipUnless(os.name == "posix", "links and signals of POSIX")


def lone(address, value):
    plant = Plant().connect("x", client=address)
    for n in range(4):
        plant.read("x", 100 + n, value)
    return plant.close("x").pcap()


def truncate(path):
    path.write_bytes(path.read_bytes()[:-3])


def flip(path):
    raw = bytearray(path.read_bytes())
    raw[len(raw) // 2] ^= 1
    path.write_bytes(raw)


def directory(path):
    path.unlink()
    path.mkdir()
    (path / "something").write_bytes(b"of somebody")


def link(path):
    raw = path.read_bytes()
    beside = Path(os.environ["DAMAGE_ELSEWHERE"])
    beside.write_bytes(raw)
    path.unlink()
    path.symlink_to(beside)


def half(path):
    path.write_bytes(path.read_bytes()[: path.stat().st_size // 2])


def header(path):
    path.write_bytes(bytes(100) + path.read_bytes()[100:])


DAMAGE = (truncate, flip, Path.unlink, directory, link)
# A search cannot read all of its rows after these.
WRONG = (flip, half, header)


class Damaged(unittest.TestCase):
    """A rotation of three files, imported one after the other, and two captures."""

    def setUp(self):
        self.site = Site(self, {})
        self.root, self.sources = self.site.workspace.budget.root, self.site.sources
        self.raw = recorded(3)
        for n, raw in enumerate(self.raw, 1):
            (self.sources / f"{n}.pcap").write_bytes(raw)
        (self.sources / "b.pcap").write_bytes(lone("192.0.2.20", 7))
        (self.sources / "c.pcap").write_bytes(lone("192.0.2.30", 8))
        (self.sources / "d.pcap").write_bytes(lone("192.0.2.40", 9))
        elsewhere = patch.dict(os.environ, DAMAGE_ELSEWHERE=str(self.site.root / "elsewhere"))
        elsewhere.start()
        self.addCleanup(elsewhere.stop)
        call = self.site.call
        for count in (1, 2, 3):
            (self.sources / "chain.json").write_bytes(canonical(declaration(count)))
            self.a = call("import", dict(path="chain.json"))["input"]
        self.d = call("import", dict(path="d.pcap", capture_point="d"))["input"]
        self.b = call("import", dict(path="b.pcap", capture_point="b"))["input"]
        self.pin = call("refresh", {})["snapshot"]
        self.held = call("pin", dict(snapshot=self.pin))
        self.whole = self.search(call)
        self.assertEqual(self.whole["coverage"], "complete")
        self.assertNotIn("damaged_inputs", self.whole)
        self.links = {
            row["input"]: row["link"] for row in call("query", dict(snapshot=self.pin))["sessions"]
        }
        self.site.workspace.close()
        self.base = self.site.root / "base"
        shutil.copytree(self.root, self.base)

    def search(self, call):
        return call("search-transactions", dict(snapshot=self.pin, mode="complete", page_size=200))

    def fresh(self):
        """The workspace as it was, opened by a new process as far as it can tell."""
        shutil.rmtree(self.root)
        shutil.copytree(self.base, self.root)
        return self.reopened()

    def reopened(self):
        bins = self.site.workspace.native.paths["pcap-index"].parent
        found = Workspace(self.root, self.sources, bins, max_bytes=512 << 20)
        self.addCleanup(found.close)
        return found

    def refused(self, call, code, operation, request):
        with self.assertRaises(Problem) as caught:
            call(operation, request)
        self.assertEqual(caught.exception.code, code, caught.exception.as_dict())
        return caught.exception.as_dict()

    def place(self, repo, key):
        state = repo.load()
        return repo.described(state["inputs"][key])["directory"]

    def files(self, repo, key):
        """One file of each kind that belongs to an input, and whether it can be made again."""
        directory, state = self.place(repo, key), repo.load()
        rows = {}
        if key == self.a:
            data = repo.dataset(state["inputs"][key])
            rows["capture"] = directory / "sources/2.pcap", True
            rows["step"] = directory / "steps/000002.json", False
            run = directory / data["runs"]["2"]
            rows["receipt"] = run / "member.json", True
            cursor = next(n for n in sorted(data["dependencies"]) if n.startswith("ledger/chains/"))
            rows["cursor"] = directory / cursor, True
        else:
            rows["capture"] = directory / "sources/0.pcap", True
            run = next((directory / "ledger/runs").iterdir())
            rows["receipt"] = run / "receipt.json", True
        rows["sessions"] = run / "sessions.ndjson", True
        rows["index"] = run / "range-index.bin", True
        version = state["inputs"][key]
        rows["descriptor"] = repo.path / "datasets" / version / "descriptor.json", False
        return rows

    def around(self, call, key, point):
        """Everything but the damaged input works, and everything says what it lacks."""
        rows = {row["input"]: row for row in call("status", {})["inputs"]}
        row = rows.pop(key)
        self.assertIn(row["state"], ("missing", "corrupt"))
        self.assertEqual(row["capture_point"], point)
        self.assertGreater(row["file_count"], 0)
        self.assertEqual({other["state"] for other in rows.values()}, {"intact"})
        self.assertNotIn(None, [other["checked"] for other in rows.values()])

        def lacks(found):
            (damaged,) = found["damaged_inputs"]
            self.assertEqual((damaged["input"], damaged["capture_point"]), (key, point))
            self.assertEqual(damaged["files"], row["files"])
            return found

        args = dict(snapshot=self.pin)
        found = lacks(self.search(call))
        self.assertEqual(
            (found["coverage"], "input_damaged" in found["reasons"]), ("incomplete", 1)
        )
        self.assertEqual(found["completeness"]["decoding"], "incomplete")
        sessions = {row["identity"] for row in lacks(call("query", args))["sessions"]}
        left = [row for row in self.whole["rows"] if row["session"] in sessions]
        self.assertEqual(found["rows"], left)
        self.assertGreater(len(left), 0)
        lacks(call("search-sessions", dict(snapshot=self.pin)))
        lacks(call("topology", dict(snapshot=self.pin)))
        lacks(call("endpoints", dict(snapshot=self.pin)))
        lacks(call("timeline", dict(snapshot=self.pin)))
        lacks(call("unassigned", dict(snapshot=self.pin)))
        # One that does not need it says nothing.
        alone = call("search-transactions", dict(snapshot=self.pin, selector=dict(input=self.b)))
        self.assertEqual(alone["coverage"], "complete")
        self.assertNotIn("damaged_inputs", alone)
        call("open", dict(snapshot=self.pin, link=self.links[self.b]))
        call("session-packets", dict(snapshot=self.pin, link=self.links[self.b]))
        call("quality", dict(snapshot=self.pin, input=self.b))
        # What names it is refused, and told why.
        for operation, request in (
            ("open", dict(link=self.links[key])),
            ("quality", dict(input=key)),
            ("query", dict(input=key)),
            ("search-transactions", dict(selector=dict(input=key))),
        ):
            error = self.refused(call, "input_damaged", operation, dict(request, snapshot=self.pin))
            lacks(error)
            self.assertEqual(error["artifact"], key)

    def goes_on(self, workspace):
        """Another import, a new snapshot and the pin, while nothing that was there goes."""
        call = workspace.call
        before = set(census(self.root, unsafe={}).files)
        state = workspace.repo.load()
        self.refused(call, "input_damaged", "discard-snapshots", dict(snapshots=[]))
        new = call("import", dict(path="c.pcap", capture_point="c"))["input"]
        later = call("refresh", {})
        self.assertEqual(len(later["damaged_inputs"]), 1)
        self.assertNotEqual(later["snapshot"], self.pin)
        found = call("query", dict(snapshot=later["snapshot"], input=new))
        self.assertEqual(len(found["sessions"]), 1)
        now = workspace.repo.load()
        self.assertEqual(now["snapshots"][self.pin], state["snapshots"][self.pin])
        self.assertLessEqual(state["inputs"].items(), now["inputs"].items())
        held = call("pin", dict(snapshot=self.pin))
        self.assertEqual(held["pin"], self.held["pin"])
        self.assertEqual(len(held["damaged_inputs"]), 1)
        # Notes and published states follow each other. The rest stays.
        gone = {
            path.relative_to(self.root / "investigation").parts[0]
            for path in before - set(census(self.root, unsafe={}).files)
        }
        self.assertLessEqual(gone, {"manifests", "identities"})

    def back(self, call):
        """All of it is as if nothing had been."""
        self.assertEqual({row["state"] for row in call("status", {})["inputs"]}, {"intact"})
        found = self.search(call)
        self.assertNotIn("damaged_inputs", found)
        self.assertEqual(found["coverage"], "complete")
        self.assertEqual(found["rows"], self.whole["rows"])
        self.assertEqual(call("pin", dict(snapshot=self.pin)), self.held)
        call("open", dict(snapshot=self.pin, link=self.links[self.a]))
        self.assertTrue(call("verify-workspace", {})["intact"])

    def unreported(self, key):
        """A capture with another byte, of which the system says that it is as it was. That can
        be, for example after a copy with its times."""
        workspace = self.fresh()
        path = self.files(workspace.repo, key)["capture"][0]
        flip(path)
        self.unnoticed(workspace.repo, path)
        return self.reopened(), path

    def unnoticed(self, repo, path):
        """Let the notes say that this capture is as it was when it was read."""
        note = repo.path / f"health/captures-{path.parent.parent.name}.json"
        found = kept_notes(note, health.SCHEMA)
        found["captures"][path.stem][0] = numbers(path.stat())
        keep_notes(note, found)


@POSIX
class Inputs(Damaged):
    def test_one_damaged_file_concerns_its_input_alone(self):
        for key, point in ((self.a, "tap"), (self.d, "d")):
            for kind in self.files(self.reopened().repo, key):
                for damage in DAMAGE:
                    with self.subTest(point=point, kind=kind, damage=damage.__name__):
                        workspace = self.fresh()
                        path, can = self.files(workspace.repo, key)[kind]
                        good = path.read_bytes()
                        damage(path)
                        workspace = self.reopened()
                        self.around(workspace.call, key, point)
                        self.goes_on(workspace)
                        found = workspace.call("repair-input", dict(input=key))
                        self.assertEqual(found["state"] == "intact", can, found)
                        self.assertEqual(found["left_count"] == 0, can)
                        if not can:
                            self.assertEqual(found["left"][0]["why"], "restore_backup")
                            self.assertEqual(found["damaged_inputs"][0]["action"], "restore_backup")
                            # The file from a backup is noticed without another word.
                            if path.is_dir() and not path.is_symlink():
                                shutil.rmtree(path)
                            path.unlink(missing_ok=True)
                            path.write_bytes(good)
                        self.assertEqual(path.read_bytes(), good)
                        self.assertFalse(path.is_symlink())
                        self.back(workspace.call)
                        workspace.close()

    def test_an_equal_size_change_that_nobody_reported_is_noticed_by_evidence(self):
        sessions = self.fresh().call("query", dict(snapshot=self.pin))["sessions"]
        for key, point in ((self.a, "tap"), (self.d, "d")):
            noticed = 0
            for session in (row for row in sessions if row["input"] == key):
                with self.subTest(point=point, session=session["identity"]):
                    request = dict(snapshot=self.pin, link=session["link"])
                    good = self.fresh().call("open", request)
                    workspace, path = self.unreported(key)
                    rows = {row["input"]: row for row in workspace.call("status", {})["inputs"]}
                    self.assertEqual(rows[key]["state"], "intact")
                    self.assertLess(rows[key]["checked"], time.time())
                    try:
                        # Each packet is compared. The other byte can be in one of another session.
                        self.assertEqual(workspace.call("open", request), good)
                        continue
                    except Problem as problem:
                        error = problem.as_dict()
                    noticed += 1
                    self.assertEqual(error["error"], "input_damaged")
                    (row,) = error["damaged_inputs"]
                    self.assertEqual((row["input"], row["reason"]), (key, "content_changed"))
                    self.assertEqual(row["files"][0]["file"], f"sources/{path.name}")
                    # From now on everything knows it.
                    self.around(self.reopened().call, key, point)
            self.assertEqual(noticed, 1)

    def test_a_full_check_finds_it_and_says_when_it_was(self):
        workspace = self.fresh()
        before = {r["input"]: r["checked"] for r in workspace.call("status", {})["inputs"]}
        self.assertTrue(workspace.call("verify-workspace", {})["intact"])
        rows = workspace.call("status", {})["inputs"]
        self.assertTrue(all(row["checked"] > before[row["input"]] for row in rows))
        path = self.files(workspace.repo, self.d)["capture"][0]
        flip(path)
        with patch.object(health.Notes, "save"):  # As if the change had no trace.
            self.assertFalse(workspace.call("verify-workspace", {})["intact"])
        self.assertFalse(workspace.call("verify-workspace", {})["intact"])
        self.around(self.reopened().call, self.d, "d")

    def test_a_copy_of_a_workspace_is_read_once(self):
        """All its files look changed, and that alone is no damage."""
        workspace = self.fresh()
        with patch.object(health, "READ", 0):
            # Whatever the limit is, each operation reads one of them.
            for left in range(len(self.raw) + 2, 0, -1):
                rows = workspace.call("status", {})["inputs"]
                self.assertEqual({row["state"] for row in rows}, {"intact"})
                self.assertEqual(sum(row["unchecked"] for row in rows), left - 1)
        self.assertNotIn(None, [row["checked"] for row in rows])


@POSIX
class Repairs(Damaged):
    """What a repair may do, and that it never puts other bytes into the place of the old ones."""

    def broken(self, key, *kinds, damage=Path.unlink):
        workspace = self.fresh()
        paths = self.files(workspace.repo, key)
        for kind in kinds:
            damage(paths[kind][0])
        workspace = self.reopened()
        rows = workspace.call("status", {})["inputs"]
        (row,) = [row for row in rows if row["state"] != "intact"]
        self.assertEqual((row["input"], row["file_count"]), (key, len(kinds)))
        return workspace

    def repair(self, workspace, key, *left, **request):
        before = self.originals()
        found = workspace.call("repair-input", dict(request, input=key))
        self.assertEqual(self.originals(), before)
        self.assertEqual([row["why"] for row in found["left"]], [*left])
        self.assertFalse((workspace.repo.path / "repair").exists())
        return found

    def originals(self):
        return {path.name: path.read_bytes() for path in self.sources.iterdir()}

    def test_everything_of_an_input_at_once(self):
        for key in (self.a, self.d):
            kinds = [kind for kind, row in self.files(self.fresh().repo, key).items() if row[1]]
            workspace = self.broken(key, *kinds)
            self.assertEqual(self.repair(workspace, key)["restored_count"], len(kinds))
            self.back(workspace.call)
            # Nothing is left to do, and that is no error.
            self.assertEqual(self.repair(workspace, key)["restored"], [])

    def test_a_capture_whose_original_is_gone_or_another_one(self):
        kept = (self.sources / "d.pcap").read_bytes()
        original = self.sources / "d.pcap"
        for why, act in (
            ("original_missing", original.unlink),
            ("original_changed", lambda: original.write_bytes(kept + b"x")),
            ("original_changed", lambda: original.write_bytes(kept[:-1] + b"x")),
        ):
            with self.subTest(why=why):
                workspace = self.broken(self.d, "capture", damage=flip)
                held = self.files(workspace.repo, self.d)["capture"][0].read_bytes()
                act()
                found = self.repair(workspace, self.d, why)
                self.assertEqual((found["state"], found["restored"]), ("corrupt", []))
                # What was there is still there.
                path = self.files(workspace.repo, self.d)["capture"][0]
                self.assertEqual(path.read_bytes(), held)
                self.around(workspace.call, self.d, "d")
                # The original can be somewhere else now.
                (self.sources / "moved.pcap").write_bytes(kept)
                self.repair(workspace, self.d, path="moved.pcap")
                self.back(workspace.call)
                original.write_bytes(kept)
        for path in ("../base/current", "/etc/passwd"):
            workspace = self.broken(self.d, "capture")
            (row,) = self.repair(workspace, self.d, "path_outside_root", path=path)["left"]
            self.assertEqual(row["file"], "sources/0.pcap")

    def test_an_index_needs_the_capture_first(self):
        for key, name in ((self.a, "2.pcap"), (self.d, "d.pcap")):
            workspace = self.broken(key, "capture", "sessions")
            original = self.sources / name
            kept = original.read_bytes()
            original.unlink()
            found = self.repair(workspace, key, "original_missing", "needs_capture")
            self.assertEqual(found["restored"], [])
            original.write_bytes(kept)
            self.assertEqual(self.repair(workspace, key)["restored_count"], 2)
            self.back(workspace.call)

    def test_programs_that_make_other_bytes_change_nothing(self):
        for key in (self.a, self.d):
            workspace = self.broken(key, "sessions", damage=truncate)
            path = self.files(workspace.repo, key)["sessions"][0]
            held = path.read_bytes()
            with patch.object(repair, "file_hash", lambda path: "0" * 64):
                found = self.repair(workspace, key, "other_bytes")
            self.assertEqual((found["state"], found["restored"]), ("corrupt", []))
            self.assertEqual(path.read_bytes(), held)
            self.repair(workspace, key)
            self.back(workspace.call)

    def test_a_request_that_names_nothing(self):
        call = self.fresh().call
        self.refused(call, "input_missing", "repair-input", dict(input="0" * 64))
        for request in ({}, dict(input=self.a, all=True), dict(input=self.a, path=3)):
            self.refused(call, "invalid_request", "repair-input", request)

    def test_a_repair_killed_at_any_step_can_be_repeated(self):
        for key, kinds in (
            (self.a, ("capture", "cursor", "sessions")),
            (self.d, ("capture", "index")),
        ):
            for step in STEPS:
                with self.subTest(key=key[:4], step=step):
                    workspace = self.broken(key, *kinds, damage=flip)
                    good = files(self.base)
                    workspace.close()
                    before = files(self.root)
                    done = self.program(step, dict(input=key))
                    self.assertEqual(done.returncode, -signal.SIGKILL, (step, done.stderr))
                    workspace = self.reopened()
                    now = files(self.root)
                    # Each file is the damaged one, is not there, or is the good one.
                    for name in before.keys() & good.keys() - {"current"}:
                        if same(name):
                            self.assertIn(now.get(name), (None, before[name], good[name]), name)
                    rows = workspace.call("status", {})["inputs"]
                    states = {row["input"]: row["state"] for row in rows}
                    self.assertEqual({states[self.b]}, {"intact"})
                    if states[key] != "intact":
                        self.around(workspace.call, key, "tap" if key == self.a else "d")
                    self.repair(workspace, key)
                    self.back(workspace.call)
                    workspace.close()

    def program(self, step, request):
        """Repair in a process of its own, which is killed at a step."""
        bins = self.site.workspace.native.paths["pcap-index"].parent
        command = [sys.executable, "-B", "-c", KILLED, step, "--workspace", self.root]
        command += ["--capture-root", self.sources, "--bin-dir", bins]
        command += ["repair-input", json.dumps(request)]
        return subprocess.run(command, cwd=ROOT, capture_output=True, timeout=60)

    def test_others_read_while_a_repair_runs(self):
        workspace = self.broken(self.a, "capture", "cursor", "sessions", damage=flip)
        lacking = self.search(workspace.call)
        answers, trouble, done = [], [], threading.Event()

        def read():
            while not done.is_set():
                try:
                    answers.append(self.search(workspace.call))
                    call = workspace.call
                    call("open", dict(snapshot=self.pin, link=self.links[self.b]))
                except Problem as problem:
                    trouble.append(problem.code)

        reader = threading.Thread(target=read)
        reader.start()
        try:
            while not answers:
                time.sleep(0.01)
            while True:
                try:
                    self.repair(workspace, self.a)
                    break
                except Problem as problem:
                    self.assertEqual(problem.code, "workspace_busy")
            count = len(answers)
            while len(answers) < count + 3:
                time.sleep(0.01)
        finally:
            done.set()
            reader.join()
        self.assertLessEqual(set(trouble), {"workspace_busy"})
        # Either it says that something is missing, or nothing is.
        for found in answers:
            self.assertIn(found["rows"], (lacking["rows"], self.whole["rows"]))
            whole = found["rows"] == self.whole["rows"]
            self.assertEqual(found["coverage"] == "complete", whole)
            self.assertEqual("damaged_inputs" in found, not whole)
        self.assertEqual(answers[-1]["rows"], self.whole["rows"])


STEPS = [
    f"{name}:{nth}:{when}"
    for name, count in (
        ("repair:_Repair._fetch", 1),
        ("repair:_Repair._place", 2),
        ("repair:set_aside", 2),
        ("repair:os.rename", 2),
        ("repair:sync", 1),
        ("common:Native.__call__", 1),
        ("health:inspect", 1),
        ("health:note", 1),
    )
    for nth in range(1, count + 1)
    for when in ("before", "after")
]


class Answers(Damaged):
    """Each kind of answer says what it lacks, in the layout that its schema tells."""

    def setUp(self):
        super().setUp()
        self.call = self.fresh().call
        ask = dict(snapshot=self.pin, link=self.links[self.b])
        bundle = self.call("open", ask)["bundles"][0]["bundle_sha256"]
        self.selection = dict(link=self.links[self.b], bundle_sha256=bundle)
        chosen = dict(snapshot=self.pin, selections=[self.selection], include_raw_bytes=True)
        self.case = self.call("case-export", chosen)
        workspace = self.reopened()
        flip(self.files(workspace.repo, self.d)["sessions"][0])
        self.repo, self.call = workspace.repo, workspace.call

    def lacks(self, operation, schema=None, **request):
        found = self.call(operation, dict(request, snapshot=self.pin))
        self.assertEqual([row["input"] for row in found["damaged_inputs"]], [self.d], operation)
        if schema:
            document = json.loads((ROOT / f"docs/schemas/{schema}.schema.json").read_bytes())
            self.assertEqual(Validator(document).errors(found), [], operation)
        return found

    def test_answers_name_the_damaged_input(self):
        self.lacks("search-transactions", "search-result.v4", mode="complete")
        self.lacks("search-transactions", "search-result.v3", include_quality=False)
        self.lacks("topology", "topology-export.v2")
        self.lacks("timeline", "process-timeline.v2")
        self.lacks("timeline-page")
        self.lacks("endpoints")
        self.lacks("pin")

    def test_a_question(self):
        request = dict(provider="builtin", shutdown_ns=str(1 << 62), question=QUESTION.format("a"))
        found = self.lacks("question", "investigation-answer.v2", **request)
        self.assertTrue(found["partial"])
        self.assertIn("input_damaged", found["reasons"])

    def test_an_export(self):
        receipt = self.call("evidence-export", dict(snapshot=self.pin, format="json"))
        found = self.call("read-evidence-export", dict(sha256=receipt["sha256"], format="json"))
        self.assertEqual([row["input"] for row in found["damaged_inputs"]], [self.d])
        document = json.loads((ROOT / "docs/schemas/evidence-export.v2.schema.json").read_bytes())
        self.assertEqual(Validator(document).errors(found), [])
        # One of a sound input has all of it.
        request = dict(snapshot=self.pin, format="json", input=self.b)
        receipt = self.call("evidence-export", request)
        found = self.call("read-evidence-export", dict(sha256=receipt["sha256"], format="json"))
        self.assertNotIn("damaged_inputs", found)

    def test_a_comparison_with_rules(self):
        request = dict(snapshot=self.pin, rules=rule_set("new_function_code", point="d"))
        found = self.call("baseline-run", request)
        document = json.loads((ROOT / "docs/schemas/anomaly-run.v2.schema.json").read_bytes())
        self.assertEqual(Validator(document).errors(found), [])
        (row,) = found["missing_files"]
        self.assertEqual(
            (row["input"], row["capture_point"], row["reason"]), (self.d, "d", "input_damaged")
        )
        # The result of the repaired input is another one.
        self.call("repair-input", dict(input=self.d))
        whole = self.call("baseline-run", request)
        self.assertEqual(whole["missing_files"], [])
        self.assertNotEqual((whole["key"], whole["run"]), (found["key"], found["run"]))
        self.assertEqual(self.call("baseline-open", dict(run=found["run"])), found)
        # The rules of another capture point need nothing of it.
        request = dict(request, rules=rule_set("new_function_code", point="b"))
        self.assertEqual(self.call("baseline-run", request)["missing_files"], [])

    def test_what_has_to_be_whole_is_refused(self):
        """A pin that is new, a published view and a case of a whole timeline."""
        for operation in ("publish-sessions", "timeline-case"):
            self.refused(self.call, "input_damaged", operation, dict(snapshot=self.pin))

    def test_cases(self):
        """One of a sound input can still be saved and checked, and none of the damaged one."""
        chosen = dict(snapshot=self.pin, selections=[self.selection], include_raw_bytes=True)
        self.assertTrue(self.call("case-export", chosen)["manifest_sha256"])
        checked = dict(manifest_sha256=self.case["manifest_sha256"])
        self.assertTrue(self.call("case-verify", checked)["findings"])
        broken = dict(self.selection, link=self.links[self.d])
        self.refused(self.call, "input_damaged", "case-export", dict(chosen, selections=[broken]))


@POSIX
class Records(Damaged):
    """What says which inputs there are is not made up again. Then nothing goes on."""

    def damaged(self, place, damages=DAMAGE, opens=False):
        for damage in damages:
            with self.subTest(damage=damage.__name__):
                workspace = self.fresh()
                path = place(workspace.repo)
                damage(path)
                before = files(self.root)
                if damage is link and not opens:
                    # The program does not even open such a workspace.
                    with self.assertRaisesRegex(StorageDenied, "link in the workspace"):
                        self.reopened()
                else:
                    yield self.reopened()
                # Only the last two states stay, as always.
                gone = before.keys() - files(self.root).keys()
                self.assertLessEqual({n.partition("/")[0] for n in gone}, {"manifests"})

    def snapshot(self, repo):
        return repo.path / "snapshots" / self.pin

    def test_the_record_of_a_snapshot_is_made_again(self):
        for damage in DAMAGE:
            with self.subTest(damage=damage.__name__):
                workspace = self.fresh()
                path = self.snapshot(workspace.repo)
                good = path.read_bytes()
                damage(path)
                workspace = self.reopened()
                self.assertEqual(self.search(workspace.call), self.whole)
                self.assertEqual(path.read_bytes(), good)
                (row,) = workspace.call("status", {})["made_again"]
                self.assertEqual(
                    (row["what"], row["input"], row["state"]), ("snapshots", self.pin, "intact")
                )
                self.assertEqual(workspace.call("refresh", {})["snapshot"], self.pin)
                self.back(workspace.call)

    def test_a_snapshot_that_nothing_else_tells_is_refused(self):
        """Nothing but the record itself says where the devices of this one listen."""
        workspace = self.fresh()
        ports = dict(modbus=[1502])
        self.pin = workspace.call("refresh", dict(ports=ports))["snapshot"]
        workspace.close()
        shutil.rmtree(self.base)
        shutil.copytree(self.root, self.base)
        for workspace in self.damaged(self.snapshot, opens=True):
            for operation, request in (
                ("search-transactions", dict(snapshot=self.pin)),
                ("query", dict(snapshot=self.pin)),
                ("pin", dict(snapshot=self.pin)),
                ("refresh", {}),
                ("discard-snapshots", dict(snapshots=[])),
            ):
                with self.assertRaises(Problem, msg=operation):
                    workspace.call(operation, request)
            # The captures themselves are sound, and more can come.
            status = workspace.call("status", {})
            self.assertEqual({row["state"] for row in status["inputs"]}, {"intact"})
            (row,) = status["made_again"]
            self.assertEqual((row["what"], row["state"]), ("snapshots", "rebuildable"))
            workspace.call("import", dict(path="c.pcap", capture_point="c"))
            self.assertFalse(workspace.call("verify-workspace", {})["intact"])

    def test_without_a_state_everything_is_refused(self):
        def published(repo):
            return repo.path / "manifests" / json.loads(repo.pointer.read_bytes())["manifest"]

        for place in (lambda repo: repo.pointer, published):
            for workspace in self.damaged(place):
                for operation, request in (
                    ("status", {}),
                    ("query", dict(snapshot=self.pin)),
                    ("import", dict(path="c.pcap", capture_point="c")),
                    ("refresh", {}),
                    ("repair-input", dict(input=self.a)),
                    ("discard-snapshots", dict(snapshots=[])),
                ):
                    with self.assertRaises(Problem, msg=operation):
                        workspace.call(operation, request)


@POSIX
class MadeAgain(Damaged):
    """What is made from the rest is made again by whoever finds it damaged."""

    def again(self, workspace, what, count=1):
        rows = {row["what"]: row for row in workspace.call("status", {})["made_again"]}
        self.assertEqual(rows.keys(), {what})
        self.assertEqual((rows[what]["count"], rows[what]["state"]), (count, "intact"))

    def test_the_rows_of_searches(self):
        for name in ("search.v1", "search.v1-journal"):
            for damage in (*DAMAGE, *((half, header) if name == "search.v1" else ())):
                with self.subTest(name=name, damage=damage.__name__):
                    workspace = self.fresh()
                    path = workspace.repo.path / name
                    if name.endswith("journal"):
                        path.write_bytes(b"\xd9\xd5\x05\xf9\x20\xa1\x63\xd7" + bytes(504))
                    kept = files(self.root)
                    damage(path)
                    workspace = self.reopened()
                    for _ in range(2):
                        self.assertEqual(self.search(workspace.call), self.whole)
                    if damage in (directory, link) or name == "search.v1" and damage in WRONG:
                        self.again(workspace, "rows")
                    self.assertEqual(
                        {n: raw for n, raw in files(self.root).items() if n in kept and same(n)},
                        {n: raw for n, raw in kept.items() if same(n)},
                    )

    def test_rows_that_are_damaged_again_and_again_are_reported(self):
        """This is the disk, or a program, and no reason to work for ever."""
        workspace = self.fresh()
        broken = Problem("invalid_projection", "search.v1", "rebuild")
        with patch.object(transaction_store.Store, "batch", side_effect=broken) as tried:
            for _ in range(3):
                self.refused(
                    workspace.call,
                    "invalid_projection",
                    "search-transactions",
                    dict(snapshot=self.pin),
                )
            self.assertEqual(tried.call_count, renewal.OFTEN + 3)
        (row,) = workspace.call("status", {})["made_again"]
        self.assertEqual((row["what"], row["state"]), ("rows", "rebuildable"))
        # Everything that needs no rows works, and the search as soon as the file stays sound.
        workspace.call("open", dict(snapshot=self.pin, link=self.links[self.b]))
        self.assertEqual(self.search(workspace.call), self.whole)

    def test_rows_that_somebody_else_uses_are_not_damaged(self):
        workspace = self.fresh()
        path = workspace.repo.path / "search.v1"
        with closing(sqlite3.connect(path)) as db:
            db.execute("BEGIN EXCLUSIVE")
            self.refused(
                workspace.call, "workspace_io", "search-transactions", dict(snapshot=self.pin)
            )
        self.assertEqual(workspace.call("status", {})["made_again"], [])
        self.assertEqual(self.search(workspace.call), self.whole)

    def test_rows_that_an_earlier_version_kept_are_not_damaged(self):
        """It can have its own layout for what one of its snapshots has."""
        workspace = self.fresh()
        builder = "a" * 64
        with patch.object(transaction_rows, "identity") as identity:
            identity.return_value = dict(schema_version=1, builder_sha256=builder)
            old = workspace.call("refresh", {})["snapshot"]
            self.assertNotEqual(old, self.pin)
            request = dict(snapshot=old, mode="complete", page_size=200)
            sessions = workspace.call("search-transactions", request)["sessions"]
        changed = 0
        with closing(sqlite3.connect(workspace.repo.path / "search.v1")) as db, db:
            for view, raw in db.execute("SELECT view_id,document FROM manifests").fetchall():
                kept = json.loads(raw)
                if kept["builder_sha256"] == builder:
                    row = canonical(dict(kept, schema_version=1)), view
                    db.execute("UPDATE manifests SET document=? WHERE view_id=?", row)
                    changed += 1
        self.assertEqual(changed, 1)
        self.pin = workspace.call("refresh", {})["snapshot"]
        whole = self.search(workspace.call)
        for row in sessions:
            named = dict(key=row["analysis_key"], session=row["session"])
            workspace.call("open-job", dict(named, snapshot=old))
        self.assertEqual(workspace.call("status", {})["made_again"], [])
        found = workspace.call(
            "search-transactions", dict(snapshot=self.pin, mode="available", page_size=200)
        )
        self.assertEqual((found["coverage"], found["rows"]), ("complete", whole["rows"]))
        self.assertTrue(workspace.call("verify-workspace", {})["intact"])

    def test_the_search_documents_of_a_rotation(self):
        workspace = self.fresh()
        catalog = self.place(workspace.repo, self.a) / "catalog"
        names = [p.relative_to(catalog) for p in sorted(catalog.rglob("*")) if p.is_file()]
        self.assertGreater(len(names), 1)
        request = dict(snapshot=self.pin, input=self.a)
        whole = workspace.call("query", request)
        for name in names:
            for damage in DAMAGE:
                with self.subTest(name=str(name), damage=damage.__name__):
                    workspace = self.fresh()
                    damage(self.place(workspace.repo, self.a) / "catalog" / name)
                    workspace = self.reopened()
                    self.assertEqual(workspace.call("query", request), whole)
                    rows = workspace.call("status", {})["inputs"]
                    self.assertEqual({row["state"] for row in rows}, {"intact"})
                    self.assertEqual(self.search(workspace.call), self.whole)

    def test_a_directory_in_the_place_of_a_catalog_file_does_not_stop_an_import(self):
        (self.sources / "4.pcap").write_bytes(recorded(4)[3])
        for name in ("chain.json", "recorder.json"):
            with self.subTest(name=name):
                workspace = self.fresh()
                directory(self.place(workspace.repo, self.a) / "catalog" / name)
                workspace = self.reopened()
                (self.sources / "chain.json").write_bytes(canonical(declaration(4)))
                workspace.call("import", dict(path="chain.json"))
                pin = workspace.call("refresh", {})["snapshot"]
                found = workspace.call("query", dict(snapshot=pin, input=self.a))
                self.assertEqual((len(found["sessions"]), found["pending"]), (2, []))

    def test_the_division_of_long_connections(self):
        workspace = self.fresh()
        (self.sources / "long.pcap").write_bytes(plant(120).pcap())
        with small(40):
            key = workspace.call("import", dict(path="long.pcap", capture_point="l"))["input"]
            pin = workspace.call("refresh", {})["snapshot"]
            request = dict(snapshot=pin, mode="complete", selector=dict(input=key), page_size=200)
            request["include_quality"] = False  # It is about the other captures too.
            whole = workspace.call("search-transactions", request)
            self.assertGreater(whole["counts"]["parts"], 1)
            workspace.close()
            path = workspace.repo.path / "plans.v1"
            kept = path.read_bytes()
            for damage in DAMAGE:
                with self.subTest(damage=damage.__name__):
                    damage(path)
                    (workspace.repo.path / "search.v1").unlink()
                    workspace = self.reopened()
                    self.assertEqual(workspace.call("search-transactions", request), whole)
                    rows = workspace.call("status", {})["made_again"]
                    if damage in (directory, link):
                        self.assertEqual({row["what"] for row in rows}, {"plans"})
                    self.assertTrue(path.is_file() and not path.is_symlink())
                    workspace.close()
                    shutil.rmtree(workspace.repo.path / "health", ignore_errors=True)
                    path.write_bytes(kept)


def files(root):
    return {
        path.relative_to(root / "investigation").as_posix(): path.read_bytes()
        for path in (root / "investigation").rglob("*")
        if path.is_file() and not path.is_symlink()
    }


def same(name):
    """Whether nobody may change this file while something else is made again."""
    return not name.startswith(("search.v1", "health/", "quarantine/"))


if __name__ == "__main__":
    unittest.main()
