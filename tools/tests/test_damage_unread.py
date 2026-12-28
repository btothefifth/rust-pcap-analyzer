"""What nobody has read is named, and what the programs noted about a capture that was damaged goes
once it is sound again."""

import json
import shutil
import time
import unittest
from unittest.mock import patch

from tools.desktop import backup
from tools.desktop.investigation import casefile, health, interop, session_rows
from tools.desktop.investigation.common import Problem, canonical, keep_notes, kept_notes
from tools.schemas import Validator
from tools.tests.captures import Site
from tools.tests.native import binary
from tools.tests.test_damage import POSIX, Damaged, truncate
from tools.tests.test_damage_notes import SCHEMAS
from tools.tests.test_question import CUTOFF, QUESTION
from tools.tests.test_rotation_store import declaration, recorded


def other_end(path):
    """Change the last byte, which is one of a packet."""
    raw = path.read_bytes()
    path.write_bytes(raw[:-1] + bytes([raw[-1] ^ 1]))


def nothing_more(repo):
    """As if an operation had read all that it may."""
    return patch.object(repo, "may_read", lambda size: False)


@POSIX
class Unread(Damaged):
    """No note says that a capture was read as it is now. That is no reason to call it sound."""

    def notes(self, repo, key):
        return repo.path / f"health/captures-{self.place(repo, key).name}.json"

    def lost(self, way):
        """A workspace whose notes on capture d do not say that it was read."""
        if way == "restored":
            self.fresh().close()
            copy = self.site.root / "copy"
            shutil.rmtree(copy, ignore_errors=True)
            backup.transfer(self.root, copy, binary().parent)
            shutil.rmtree(self.root)
            copy.rename(self.root)
            return self.reopened()
        workspace = self.fresh()
        workspace.call("status", {})  # The other ones are read.
        path = self.notes(workspace.repo, self.d)
        if way == "no folder":
            shutil.rmtree(path.parent)
        elif way == "no notes":
            path.unlink()
        elif way == "damaged notes":
            path.write_bytes(path.read_bytes()[:-9])
        else:
            found = kept_notes(path, health.SCHEMA)
            keep_notes(path, dict(schema=health.SCHEMA, captures={}, damaged=found["damaged"]))
        return workspace

    WAYS = ("restored", "no folder", "no notes", "damaged notes", "no row")

    def test_a_restored_backup_was_read(self):
        """Making it reads every capture, so what it says of them is true."""
        begun = time.time()
        rows = self.lost("restored").call("status", {})["inputs"]
        self.assertEqual({row["unchecked"] for row in rows}, {0})
        self.assertGreater(min(row["checked"] for row in rows), begun - 1)

    def test_a_capture_without_a_note_is_named_until_it_was_read(self):
        for way in self.WAYS[1:]:
            with self.subTest(way=way):
                workspace = self.lost(way)
                call = workspace.call
                with nothing_more(workspace.repo):
                    rows = {row["input"]: row for row in call("status", {})["inputs"]}
                    row = rows[self.d]
                    self.assertEqual((row["state"], row["checked"]), ("intact", None))
                    self.assertEqual(row["unchecked"], 1)
                    if way == "no folder":
                        self.assertEqual(rows[self.a]["unchecked"], len(self.raw))
                    found = self.search(call)
                    self.assertIn(self.d, [r["input"] for r in found["unchecked_inputs"]])
                    # All traffic was looked at. Whether the bytes are those of the import is
                    # another question.
                    self.assertEqual((found["coverage"], found["rows"]), self.complete())
                rows = {row["input"]: row for row in call("status", {})["inputs"]}
                self.assertEqual({row["unchecked"] for row in rows.values()}, {0})
                self.assertNotIn(None, [row["checked"] for row in rows.values()])
                self.assertNotIn("unchecked_inputs", self.search(call))
                workspace.close()

    def complete(self):
        return "complete", self.whole["rows"]

    def test_a_change_without_a_note_is_found_by_the_first_operation(self):
        for way in self.WAYS:
            with self.subTest(way=way):
                workspace = self.lost(way)
                other_end(self.files(workspace.repo, self.d)["capture"][0])
                found = self.search(workspace.call)
                self.assertEqual([r["input"] for r in found["damaged_inputs"]], [self.d])
                self.assertEqual(found["coverage"], "incomplete")
                workspace.close()

    def test_every_answer_that_rests_on_one_connection_names_it(self):
        workspace = self.fresh()
        call = workspace.call
        call("status", {})
        job = call("run-job", dict(snapshot=self.pin, link=self.links[self.d]))
        self.notes(workspace.repo, self.d).unlink()
        said = [dict(input=self.d, capture_point="d", unchecked=1)]
        link, other = self.links[self.d], self.links[self.b]
        named = dict(key=job["key"], session=link["session"])
        beside = dict(key=call("run-job", dict(snapshot=self.pin, link=other))["key"])
        self.notes(workspace.repo, self.d).unlink(missing_ok=True)
        bundles = call("open", dict(snapshot=self.pin, link=other))["bundles"]
        self.notes(workspace.repo, self.d).unlink(missing_ok=True)
        with nothing_more(workspace.repo):
            opened = call("open-job", dict(named, snapshot=self.pin))
            sha = opened["bundles"][0]["bundle_sha256"]
            chosen = dict(link=link, bundle_sha256=sha, analysis_key=job["key"])
            case = dict(selections=[chosen], mode="self_contained")
            asked = dict(question=QUESTION.format("d"), shutdown_ns=CUTOFF)
            _, inputs = workspace.repo.open_snapshot(workspace.repo.load(), self.pin)
            data = inputs[self.d]
            row = session_rows.session(data, link["session"])
            token = interop.link(workspace, self.pin, self.d, data, row)
            for operation, request, schema in (
                ("open", dict(link=link), None),
                ("replay", dict(link=link), None),
                ("session-parts", dict(link=link), None),
                ("session-packets", dict(link=link), None),
                ("run-job", dict(link=link), None),
                ("submit-job", dict(link=link), None),
                ("open-job", named, None),
                ("open-job", dict(named, bundle_sha256=sha), None),
                ("verify-job", named, None),
                ("quality", dict(input=self.d), "quality-view.v1"),
                ("resolve-evidence-link", dict(link=token), None),
                ("case-preview", case, None),
                ("case-export", dict(case, include_raw_bytes=True), None),
                ("question", dict(asked, provider="builtin"), "investigation-answer.v2"),
                ("question-preview", dict(asked, provider="builtin"), None),
            ):
                with self.subTest(operation=operation, names=sorted(request)):
                    found = call(operation, dict(request, snapshot=self.pin))
                    self.assertEqual(found["unchecked_inputs"], said)
                    if schema:
                        self.validated(schema, found)
            pins = (dict(beside, snapshot=self.pin), dict(named, snapshot=self.pin))
            for operation, old, new, schema in (
                ("diff-jobs", *pins, "analysis-diff.v1"),
                ("diff-jobs", *pins[::-1], "analysis-diff.v1"),
                (
                    "quality-diff",
                    *[dict(snapshot=self.pin, input=self.d)] * 2,
                    None,
                ),
            ):
                with self.subTest(operation=operation, old=old):
                    found = call(operation, dict(old=old, new=new))
                    self.assertEqual(found["unchecked_inputs"], said)
                    if schema:
                        self.validated(schema, found)
            # What rests on another one says nothing of it.
            for operation, request in (
                ("open", dict(link=other)),
                ("run-job", dict(link=other)),
                ("open-job", beside),
                ("session-packets", dict(link=other)),
                ("quality", dict(input=self.b)),
            ):
                with self.subTest(operation=operation, input="b"):
                    found = call(operation, dict(request, snapshot=self.pin))
                    self.assertNotIn("unchecked_inputs", found)
        self.assertEqual(call("open", dict(snapshot=self.pin, link=other))["bundles"], bundles)

    def test_a_saved_case_names_it_for_whoever_gets_the_file(self):
        workspace = self.fresh()
        call = workspace.call
        call("status", {})
        links = {key: self.links[key] for key in (self.b, self.d)}
        shas = {
            key: call("open", dict(snapshot=self.pin, link=link))["bundles"][0]["bundle_sha256"]
            for key, link in links.items()
        }
        self.notes(workspace.repo, self.d).unlink()
        said = [dict(input=self.d, capture_point="d", unchecked=1)]
        with nothing_more(workspace.repo):
            made = {}
            for key, link in links.items():
                chosen = [dict(link=link, bundle_sha256=shas[key])]
                request = dict(snapshot=self.pin, selections=chosen, include_raw_bytes=True)
                made[key] = call("case-export", request)
            made["timeline"] = call("timeline-case", dict(snapshot=self.pin))
            self.assertEqual(
                call("publish-sessions", dict(snapshot=self.pin))["unchecked_inputs"], said
            )
            for name, receipt in made.items():
                with self.subTest(case=name):
                    raw = (self.root / receipt["file"]).read_bytes()
                    _, manifest, _ = casefile.unpack(raw)
                    self.validated("case-manifest.v1", manifest)
                    asked = dict(manifest_sha256=receipt["manifest_sha256"], pin=receipt["pin"])
                    found = call("case-verify", asked)
                    for answer in (receipt, manifest, found, found["workspace"]):
                        if name == self.b:
                            self.assertNotIn("unchecked_inputs", answer)
                        else:
                            self.assertEqual(answer["unchecked_inputs"], said)
        call("verify-workspace", {})
        receipt = made[self.d]
        asked = dict(manifest_sha256=receipt["manifest_sha256"], pin=receipt["pin"])
        found = call("case-verify", asked)
        # The capture was read since. The case still says how it was made.
        self.assertEqual(found["unchecked_inputs"], said)
        self.assertNotIn("unchecked_inputs", found["workspace"])
        self.assertEqual(found["workspace"]["outcome"], "available")
        note = dict(manifest_sha256=receipt["manifest_sha256"], note="Seen")
        self.assertEqual(call("case-revise", note)["unchecked_inputs"], said)
        shutil.copy(self.root / receipt["file"], self.sources / "case.zip")
        other = Site(self, {})
        shutil.copy(self.root / receipt["file"], other.sources / "case.zip")
        found = other.call("case-import", dict(path="case.zip"))
        self.assertEqual(found["unchecked_inputs"], said)

    def test_a_case_that_says_it_wrongly_is_refused(self):
        workspace = self.fresh()
        link = self.links[self.b]
        opened = workspace.call("open", dict(snapshot=self.pin, link=link))
        chosen = [dict(link=link, bundle_sha256=opened["bundles"][0]["bundle_sha256"])]
        request = dict(snapshot=self.pin, selections=chosen, include_raw_bytes=True)
        receipt = workspace.call("case-export", request)
        _, manifest, files = casefile.unpack((self.root / receipt["file"]).read_bytes())
        row = dict(input=self.b, capture_point="b", unchecked=1)
        note = files["note.txt"]
        casefile.check(dict(manifest, unchecked_inputs=[row]), note)
        for rows in (
            *([], None, row, [None], [dict(row, unchecked=0)], [dict(row, unchecked=True)]),
            *([dict(row, input="b")], [dict(row, capture_point=None)], [dict(row, more=1)]),
        ):
            with self.subTest(rows=rows), self.assertRaises(Problem):
                casefile.check(dict(manifest, unchecked_inputs=rows), note)

    def validated(self, name, found):
        document = json.loads((SCHEMAS / f"{name}.schema.json").read_bytes())
        self.assertEqual(Validator(document).errors(found), [])


@POSIX
class Marks(Damaged):
    """The programs mark a capture that contradicted its record, and then refuse it unread."""

    def marks(self, repo, key):
        return sorted((self.place(repo, key) / "ledger/quarantine").glob("*"))

    def everything(self, call, key):
        """Open each connection of an input. Return the results and the codes of the refusals."""
        found, codes = [], set()
        for row in self.sessions[key]:
            try:
                found.append(call("open", dict(snapshot=self.pin, link=row["link"])))
            except Problem as problem:
                codes.add(problem.code)
        return found, codes

    def setUp(self):
        super().setUp()
        workspace = self.fresh()
        self.sessions = {}
        for row in workspace.call("query", dict(snapshot=self.pin))["sessions"]:
            self.sessions.setdefault(row["input"], []).append(row)
        self.good = {key: self.everything(workspace.call, key)[0] for key in (self.a, self.d)}
        workspace.close()

    def marked(self, key):
        """A capture that is sound and noted as read, and that the programs have marked."""
        workspace, path = self.unreported(key)
        good = (self.base / path.relative_to(self.root)).read_bytes()
        self.assertEqual(self.everything(workspace.call, key)[1], {"input_damaged"})
        self.assertGreater(len(self.marks(workspace.repo, key)), 0)
        path.write_bytes(good)
        self.unnoticed(workspace.repo, path)
        note = workspace.repo.path / f"health/captures-{path.parent.parent.name}.json"
        found = kept_notes(note, health.SCHEMA)
        self.assertEqual((found["damaged"], len(found["captures"])), ({}, self.count(key)))
        workspace.close()
        return self.reopened(), path

    def count(self, key):
        return len(self.raw) if key == self.a else 1

    def unnoticed(self, repo, path):
        """The notes know it as sound, with the numbers that it has now."""
        note = repo.path / f"health/captures-{path.parent.parent.name}.json"
        found = kept_notes(note, health.SCHEMA)
        found["damaged"].pop(path.stem, None)
        found["captures"][path.stem] = [health.numbers(path.stat()), 1.0]
        keep_notes(note, found)

    def test_a_check_and_a_repair_each_end_them(self):
        for key in (self.d, self.a):
            for operation, request in (
                ("verify-workspace", {}),
                ("repair-input", dict(input=key)),
            ):
                with self.subTest(operation=operation, key=key[:4]):
                    workspace, _ = self.marked(key)
                    # Nothing else may do it.
                    self.assertEqual(
                        {r["state"] for r in workspace.call("status", {})["inputs"]}, {"intact"}
                    )
                    self.assertGreater(len(self.marks(workspace.repo, key)), 0)
                    workspace.call(operation, request)
                    self.assertEqual(self.marks(workspace.repo, key), [])
                    with patch.object(health, "inspect", side_effect=AssertionError):
                        found = self.everything(workspace.call, key)
                    self.assertEqual(found, (self.good[key], set()))
                    self.assertEqual(self.search(workspace.call), self.whole)
                    workspace.close()

    def test_a_mark_that_nobody_can_read_ends_too(self):
        """The programs refuse a capture as soon as its mark is there, whatever is in it."""
        for damage in (truncate, lambda path: path.write_bytes(b"")):
            workspace, _ = self.marked(self.d)
            for path in self.marks(workspace.repo, self.d):
                damage(path)
            workspace.call("verify-workspace", {})
            self.assertEqual(self.marks(workspace.repo, self.d), [])
            with patch.object(health, "inspect", side_effect=AssertionError):
                found = self.everything(workspace.call, self.d)
            self.assertEqual(found, (self.good[self.d], set()))
            workspace.close()

    def test_a_job_that_they_made_fail_is_not_given_up(self):
        workspace, path = self.unreported(self.d)
        good = (self.base / path.relative_to(self.root)).read_bytes()
        shutil.rmtree(workspace.repo.path / "results", ignore_errors=True)
        request = dict(snapshot=self.pin, link=self.links[self.d])
        self.refused(workspace.call, "input_damaged", "run-job", request)
        path.write_bytes(good)
        self.unnoticed(workspace.repo, path)
        workspace.close()
        call = self.reopened().call
        found = call("search-transactions", dict(snapshot=self.pin, mode="available"))
        self.assertEqual({row["status"] for row in found["sessions"]}, {"pending"})
        self.assertEqual(self.search(call), self.whole)

    def test_a_refusal_of_a_sound_capture_is_looked_into_each_time(self):
        """The programs name a marked capture in other words than one with other bytes."""
        for key in (self.d, self.a):
            with self.subTest(key=key[:4]):
                self.fresh().close()
                workspace, path = self.unreported(key)
                good = (self.base / path.relative_to(self.root)).read_bytes()
                for _ in range(3):
                    self.assertEqual(self.everything(workspace.call, key)[1], {"input_damaged"})
                    self.assertGreater(len(self.marks(workspace.repo, key)), 0)
                    path.write_bytes(good)
                    self.unnoticed(workspace.repo, path)
                    # It is whole again, and nobody told the workspace.
                    self.assertEqual(self.everything(workspace.call, key), (self.good[key], set()))
                    other_end(path)
                    self.unnoticed(workspace.repo, path)
                workspace.close()


@POSIX
class Grown(unittest.TestCase):
    """A rotation has a version for each import, and all of them share the captures."""

    def test_the_marks_of_every_file_end_once_it_is_sound(self):
        for wrong in (1, 2, 3):
            for operation in ("verify-workspace", "repair-input"):
                with self.subTest(file=wrong, operation=operation):
                    self.once(wrong, operation)

    def once(self, wrong, operation):
        site = Site(self, {})
        call, repo = site.call, site.workspace.repo
        raw, pins = recorded(3), []
        for count in (1, 2, 3):
            (site.sources / f"{count}.pcap").write_bytes(raw[count - 1])
            (site.sources / "chain.json").write_bytes(canonical(declaration(count)))
            key = call("import", dict(path="chain.json"))["input"]
            pins.append(call("refresh", {})["snapshot"])
        self.assertEqual(len(repo.load()["snapshots"]), 3)
        directory = repo.described(repo.load()["inputs"][key])["directory"]
        folder = directory / "ledger/quarantine"
        folder.mkdir(exist_ok=True)
        rows = repo.dataset(repo.load()["inputs"][key])["objects"]
        for row in rows:
            # As the programs write them. What else may be in one is theirs.
            (folder / f"{row['member']:064x}").write_bytes(
                canonical(dict(object=row["object"], reason="source_mismatch"))
            )
        path = directory / f"sources/{wrong}.pcap"
        good = path.read_bytes()
        other_end(path)
        (site.sources / f"{wrong}.pcap").rename(site.root / "away")
        call(operation, dict(input=key) if operation == "repair-input" else {})
        # The others are sound. This one is not, and stays marked.
        self.assertEqual([p.name for p in folder.iterdir()], [f"{wrong:064x}"])
        path.write_bytes(good)
        call(operation, dict(input=key) if operation == "repair-input" else {})
        self.assertEqual([*folder.iterdir()], [])
        for pin in pins:
            for row in call("query", dict(snapshot=pin))["sessions"]:
                call("open", dict(snapshot=pin, link=row["link"]))


if __name__ == "__main__":
    unittest.main()
