"""What the program notes about the files of a workspace can be damaged too, and what it notes must
not hide a change of a capture."""

import json
import random
import shutil
import unittest
from unittest.mock import patch

from tools.desktop.investigation import (
    follow,
    health,
    recorder,
    recovery,
    renewal,
    repository,
    timeline_service,
    topology,
)
from tools.desktop.investigation.common import Problem, canonical, kept_notes
from tools.schemas import Validator
from tools.tests import ROOT
from tools.tests.captures import Site
from tools.tests.test_damage import POSIX, Damaged, flip, lone
from tools.tests.test_follow import Following, unsigned

SCHEMAS = ROOT / "docs/schemas"
SAMPLES = ROOT / "tools/tests/fixtures/schema_samples"
# So many damaged variants of each file are tried.
SAMPLE = 60


def bits(raw, seed):
    """Some of the variants of a file in which one bit is another one, always the same ones."""
    chosen = random.Random(seed)
    for bit in chosen.sample(range(len(raw) * 8), min(SAMPLE, len(raw) * 8)):
        other = bytearray(raw)
        other[bit // 8] ^= 1 << bit % 8
        yield bytes(other)


class Notes(unittest.TestCase):
    """Two captures, and every note that the program can have of them."""

    def setUp(self):
        captures = {
            (f"{point}.pcap", point): lone(f"192.0.2.{n}", n)
            for n, point in enumerate(("a", "b"), 20)
        }
        self.site = Site(self, captures)
        self.repo, self.call = self.site.workspace.repo, self.site.call
        self.whole = self.site.search()
        self.folder = self.repo.path / "health"

    def works(self):
        rows = self.call("status", {})["inputs"]
        self.assertEqual({row["state"] for row in rows}, {"intact"})
        self.assertEqual(self.site.search(), self.whole)
        self.assertEqual(self.call("refresh", {})["snapshot"], self.site.pin)
        self.assertEqual(len(self.call("snapshots", {})["snapshots"]), 1)
        for row in rows:
            self.assertEqual(self.call("repair-input", dict(input=row["input"]))["left"], [])

    def test_a_flipped_bit_in_a_note_is_no_reason_to_stop(self):
        renewal.note(self.repo, renewal.ROWS, "file_damaged")
        recovery.recover(self.repo, 1)
        paths = [*sorted(self.folder.iterdir()), self.repo.path / renewal.LAST]
        self.assertEqual(len(paths), 4)
        for path in paths:
            good = path.read_bytes()
            for n, raw in enumerate(bits(good, path.name)):
                with self.subTest(file=path.name[:9], raw=raw):
                    path.write_bytes(raw)
                    if path.name.startswith("captures-"):
                        # Nobody can tell what it said, so the capture is read again.
                        self.assertIsNone(kept_notes(path, health.SCHEMA))
                    rows = self.call("status", {})["inputs"]
                    self.assertEqual({row["state"] for row in rows}, {"intact"})
                    if n % 20 == 0:
                        self.works()
            path.write_bytes(good)

    def test_notes_of_another_form_count_as_none(self):
        """With the digest of their own bytes too, as if a program had written them."""
        for name, schema in (
            (renewal.NAME, renewal.SCHEMA),
            (next(self.folder.iterdir()).name, health.SCHEMA),
        ):
            for raw in (
                b"",
                b"[]",
                b"null",
                b'"x"',
                b"\xff",
                b"{" * 100_000,
                canonical(dict(schema=schema)),
                canonical(dict(schema=schema, rows=[{}])),
                canonical(dict(schema=schema, rows=3, captures=[], damaged=None)),
                canonical(dict(schema=schema, captures={"0": 3}, damaged={"0": [1, 2, 3]})),
            ):
                with self.subTest(name=name[:9], raw=raw[:60]):
                    (self.folder / name).write_bytes(raw)
                    self.works()

    def test_a_change_is_not_forgotten_with_the_notes(self):
        """A capture was damaged, and so were the notes that would say that it changed."""
        (key,) = [
            r["input"] for r in self.call("status", {})["inputs"] if r["capture_point"] == "a"
        ]
        directory = self.repo.described(self.repo.load()["inputs"][key])["directory"]
        flip(directory / "sources/0.pcap")
        flip(self.folder / f"captures-{directory.name}.json")
        rows = {row["input"]: row["state"] for row in self.call("status", {})["inputs"]}
        self.assertEqual(rows.pop(key), "corrupt")
        self.assertEqual([*rows.values()], ["intact"])


class Layouts(unittest.TestCase):
    """An answer of the earlier layout stays what it is, unless there is something to say."""

    def test_the_layouts_with_notices(self):
        files = [dict(file="sources/2.pcap", state="corrupt", reason="content_changed", member=2)]
        entry = dict(capture_point="tap")
        lost = health.report("1" * 64, files, entry=entry, span=(10**18, 10**18 + 5))
        rest = health.brief(health.report("2" * 64, [], entry=entry, unchecked=3))
        said = health.Inputs((), {"1" * 64: lost}, {"2" * 64: rest})
        for earlier, schema in (
            ("topology-export.v1", topology.LACKING),
            ("process-timeline.v1", timeline_service.LACKING),
        ):
            with self.subTest(schema=schema):
                whole = json.loads((SAMPLES / f"{earlier}.json").read_bytes())
                self.assertEqual(health.told(whole, health.Inputs(), None, schema), whole)
                found = health.told(whole, said, None, schema)
                name = schema.removeprefix("pcap-evidence.")
                sample = SAMPLES / f"{name}.json"
                self.assertEqual(canonical(found) + b"\n", sample.read_bytes())
                layout = Validator(json.loads((SCHEMAS / f"{name}.schema.json").read_bytes()))
                self.assertEqual(layout.errors(found), [])
                self.assertEqual(found["schema"], schema)
                # It never comes without a notice, and the earlier layout never has one.
                self.assertNotEqual(layout.errors(dict(whole, schema=schema)), [])
                before = Validator(json.loads((SCHEMAS / f"{earlier}.schema.json").read_bytes()))
                self.assertEqual(before.errors(whole), [])
                self.assertNotEqual(before.errors(dict(found, schema=whole["schema"])), [])


@POSIX
class RecorderNotes(Following):
    count = 3

    def test_a_flipped_bit_in_the_notes_of_a_recorder(self):
        self.describe(decode=[502])
        self.write(1)
        whole = self.drain()[0]
        self.assertEqual(self.through(whole), (1, 1, 1))
        paths = sorted((self.repo.path / follow.FOLDER).iterdir())
        self.assertGreater(len(paths), 0)
        for path in paths:
            good = path.read_bytes()
            for raw in bits(good, "recorder"):
                with self.subTest(file=path.name[:9], raw=raw):
                    path.write_bytes(raw)
                    report = self.step()
                    self.assertEqual((report["error"], report["decode_error"]), (None, None))
            path.write_bytes(good)
        self.write(2)
        self.assertEqual(self.through(self.drain()[0]), (2, 2, 2))

    def test_notes_of_an_earlier_version_that_are_damaged(self):
        """They have no digest, so each value is looked at before a step relies on it."""
        self.describe(decode=[502])
        self.write(1)
        self.drain()
        (self.folder / "trace_00002.pcap").write_bytes(b"no capture")
        self.assertEqual(self.step()["refused"]["count"], 1)
        (path,) = (self.repo.path / follow.FOLDER).iterdir()
        good = unsigned(path)
        decoded = good["decoded"]
        self.assertEqual(len(good["refused"]), 1)
        (key,) = decoded["inputs"]
        good |= dict(
            crashes={"trace_00002.pcap": 1},
            changed={"trace_00001.pcap": [1, 2, 3]},
            lags=[0.25, 1],
            waiting={"trace_00002.pcap": 1_700_000_000.5},
            round=dict(
                decoded,
                files=1,
                jobs=[dict(input=key, since=1, after=["0" * 64, "17"])],
            ),
        )
        path.write_bytes(canonical(good))
        self.assertIsNotNone(recorder.notes(path))
        self.assertIsNone(self.step()["error"])
        for name, value in good.items():
            if name in ("schema", "seen", "expired"):
                continue
            for number, wrong in enumerate(self.variants(value)):
                with self.subTest(name=name, wrong=str(wrong)[:200]):
                    path.write_bytes(canonical(good | {name: wrong}))
                    if recorder.notes(path) is None and number % 40:
                        continue  # The step begins new ones.
                    report = self.step()
                    self.assertEqual((report["error"], report["decode_error"]), (None, None))
                    self.assertEqual(self.through(report)[1], 1)

    def test_a_round_of_an_input_that_nobody_knows(self):
        """One digit is another one, and an earlier version wrote no digest of its notes."""
        self.describe(decode=[502])
        self.write(1)
        done = self.through(self.drain()[0])
        (path,) = (self.repo.path / follow.FOLDER).iterdir()
        good = unsigned(path)
        (key,) = good["decoded"]["inputs"]
        jobs = [dict(input=("1" if key[0] == "0" else "0") + key[1:], since=1, after=None)]
        path.write_bytes(canonical(good | dict(round=dict(good["decoded"], files=1, jobs=jobs))))
        self.assertIsNotNone(recorder.notes(path))
        self.assertEqual(self.through(self.drain()[0]), done)

    def variants(self, value):
        """The same document with another thing in one place at a time."""
        for other in (None, True, -1, "x", [], {}, [None], {"x": None}, 1.5):
            if type(other) is not type(value) or not other or not value:
                yield other
        if isinstance(value, dict):
            for name in value:
                yield {k: v for k, v in value.items() if k != name}
                for other in self.variants(value[name]):
                    yield value | {name: other}
        if isinstance(value, list):
            for n, one in enumerate(value):
                for other in self.variants(one):
                    yield [*value[:n], other, *value[n + 1 :]]

    def test_every_flipped_bit_of_the_punctuation(self):
        self.describe(decode=[502])
        self.write(1)
        self.drain()
        (path,) = (self.repo.path / follow.FOLDER).iterdir()
        good = canonical(unsigned(path))
        kept = 0
        for at in [n for n, byte in enumerate(good) if byte in b'{}[]",:']:
            for bit in range(8):
                raw = bytearray(good)
                raw[at] ^= 1 << bit
                path.write_bytes(raw)
                if recorder.notes(path) is None:
                    continue  # The step would begin new ones.
                kept += 1
                with self.subTest(at=at, bit=bit, around=bytes(raw[max(0, at - 20) : at + 20])):
                    report = self.step()
                    self.assertEqual((report["error"], report["decode_error"]), (None, None))
                    self.assertEqual(self.through(report)[0], 1)
        self.assertLess(kept, 100)


@POSIX
class Changes(Damaged):
    """A capture that changed is read again, or everything says that it was not."""

    def setUp(self):
        super().setUp()
        workspace = self.fresh()
        self.sessions = {}
        for row in workspace.call("query", dict(snapshot=self.pin))["sessions"]:
            self.sessions.setdefault(row["input"], []).append(row)
        workspace.close()

    def refusals(self, workspace, key):
        """Open each connection of an input."""
        errors = set()
        for session in self.sessions[key]:
            try:
                workspace.call("open", dict(snapshot=self.pin, link=session["link"]))
            except Problem as problem:
                errors.add(problem.code)
        return errors

    def rows(self, call):
        return {row["input"]: row for row in call("status", {})["inputs"]}

    def test_an_input_that_was_found_sound_can_be_damaged_a_moment_later(self):
        for key in (self.d, self.a):
            with self.subTest(key=key[:4]):
                workspace = self.fresh()
                wrong = dict(self.links[key], session="0" * 64)
                for _ in range(2):
                    with self.assertRaises(Problem) as caught:
                        workspace.call("open", dict(snapshot=self.pin, link=wrong))
                    self.assertNotEqual(caught.exception.code, "input_damaged")
                # As if it had been looked into and found sound for whatever reason.
                path = self.files(workspace.repo, key)["capture"][0]
                good = path.read_bytes()
                # Every byte of a packet is compared by whoever opens the connection with it.
                path.write_bytes(good[:-1] + bytes([good[-1] ^ 1]))
                self.unnoticed(workspace.repo, path)
                self.assertEqual(self.rows(workspace.call)[key]["state"], "intact")

                # The same words were looked into a moment ago, and then all files were sound.
                with patch.object(health, "inspect", lambda *args: []):
                    self.assertGreater(len(self.refusals(workspace, key)), 0)
                self.assertEqual(self.refusals(workspace, key), {"input_damaged"})
                self.assertEqual(self.rows(workspace.call)[key]["state"], "corrupt")
                self.assertEqual(self.search(workspace.call)["coverage"], "incomplete")
                workspace.close()

    def read(self, workspace):
        """Count the captures that are read while something is done."""
        real, names = workspace.repo.hashed, []

        def hashed(path, *args):
            if path.parent.name == "sources":
                names.append(path)
            return real(path, *args)

        return names, patch.object(workspace.repo, "hashed", hashed)

    def test_other_programs_are_no_reason_to_read_captures(self):
        workspace = self.fresh()
        with patch.object(workspace, "analysis", lambda *args: dict(executables={})):
            names, reads = self.read(workspace)
            with reads:
                self.rows(workspace.call)  # The copy itself is read once.
                del names[:]
                for _ in range(3):
                    with self.assertRaises(Problem) as caught:
                        workspace.call("query", dict(snapshot=self.pin))
                    self.assertEqual(caught.exception.artifact, "analysis")
                self.assertEqual(names, [])
            self.assertEqual(workspace.repo.trusted, {})

    def test_one_operation_reads_only_so_much(self):
        """After a copy all captures look changed, and nobody waits for all of them at once."""
        workspace = self.fresh()
        size = max(len(raw) for raw in self.raw)
        names, reads = self.read(workspace)
        with reads, patch.object(health, "READ", 2 * size):
            counts = []
            while not counts or counts[-1]:
                workspace.call("query", dict(snapshot=self.pin))
                counts.append(len(names))
                del names[:]
            self.assertEqual(sum(counts), len(self.raw) + 2)
            self.assertLess(max(counts), sum(counts))
            self.assertGreater(max(counts), 1)

    def test_somebody_can_stop_the_reading(self):
        workspace = self.fresh()
        names, reads = self.read(workspace)
        flag = workspace.native.flag
        hashed = repository.file_hash

        def stopped(path, check=lambda: None):
            if path.parent.name == "sources" and len(names) == 2:
                flag.set()
            return hashed(path, check)

        with reads, patch.object(repository, "file_hash", stopped):
            with self.assertRaises(Problem) as caught:
                workspace.call("status", {})
            self.assertEqual(caught.exception.code, "import_cancelled")
        self.assertEqual(len(names), 2)
        # The one that was read before is not read again.
        del names[:]
        with reads:
            self.rows(workspace.call)
        self.assertEqual(len(names), len(self.raw) + 1)

    def validated(self, name, found):
        document = json.loads((SCHEMAS / f"{name}.schema.json").read_bytes())
        self.assertEqual(Validator(document).errors(found), [])

    def again(self, path, change=lambda raw: raw):
        """Write a capture again, which the system reports as a change."""
        raw = path.read_bytes()
        path.unlink()
        path.write_bytes(change(raw))

    def test_a_large_capture_that_changed_is_not_called_intact_without_a_word(self):
        """It is larger than what is left of the reading that one operation does."""
        workspace = self.fresh()
        call = workspace.call
        self.rows(call)
        path = self.files(workspace.repo, self.d)["capture"][0]
        self.again(path)
        with patch.object(workspace.repo, "may_read", lambda size: False):
            row = self.rows(call)[self.d]
            self.assertEqual((row["state"], row["checked"], row["unchecked"]), ("intact", None, 1))
            said = [dict(input=self.d, capture_point="d", unchecked=1)]
            args = dict(snapshot=self.pin)
            for operation, schema, request in (
                ("query", None, {}),
                ("search-sessions", None, {}),
                ("search-transactions", "search-result.v4", dict(mode="complete")),
                ("search-transactions", "search-result.v3", dict(include_quality=False)),
                ("topology", "topology-export.v2", {}),
                ("timeline", "process-timeline.v2", {}),
                ("timeline-page", None, {}),
                ("endpoints", None, {}),
                ("unassigned", None, {}),
                ("pin", None, {}),
                ("refresh", None, None),
            ):
                with self.subTest(operation=operation, schema=schema):
                    request = {} if request is None else dict(args, **request)
                    found = call(operation, request)
                    self.assertEqual(found["unchecked_inputs"], said)
                    self.assertNotIn("damaged_inputs", found)
                    if schema:
                        self.validated(schema, found)
            receipt = call("evidence-export", dict(args, format="json"))
            self.assertEqual(receipt["unchecked_inputs"], said)
            found = call("read-evidence-export", dict(sha256=receipt["sha256"], format="json"))
            self.assertEqual(found["unchecked_inputs"], said)
            self.validated("evidence-export.v2", found)
            # What does not rest on it says nothing.
            alone = call("query", dict(args, input=self.b))
            self.assertNotIn("unchecked_inputs", alone)
        # The next operation that may read it knows.
        row = self.rows(call)[self.d]
        self.assertEqual((row["state"], row["unchecked"]), ("intact", 0))
        self.assertIsNotNone(row["checked"])

    def test_other_bytes_are_noticed_by_whatever_decodes_them(self):
        """Also if nobody has read the capture since it changed."""
        for operation, request in (
            ("timeline", {}),
            ("run-job", dict(link=self.links[self.d])),
            ("submit-job", dict(link=self.links[self.d])),
            ("open", dict(link=self.links[self.d])),
            ("search-transactions", dict(mode="complete")),
        ):
            with self.subTest(operation=operation):
                workspace = self.fresh()
                call = workspace.call
                self.rows(call)
                (workspace.repo.path / "search.v1").unlink()
                path = self.files(workspace.repo, self.d)["capture"][0]
                self.again(path, lambda raw: raw[:-1] + bytes([raw[-1] ^ 1]))
                with patch.object(workspace.repo, "may_read", lambda size: False):
                    try:
                        found = call(operation, dict(request, snapshot=self.pin))
                    except Problem as problem:
                        self.assertEqual(problem.code, "input_damaged")
                        found = problem.as_dict()
                    if operation == "submit-job":
                        # This only puts it into the queue.
                        found = self.refused(
                            call,
                            "input_damaged",
                            "open-job",
                            dict(key=found["key"], snapshot=self.pin),
                        )
                (row,) = found["damaged_inputs"]
                self.assertEqual((row["input"], row["reason"]), (self.d, "content_changed"))
                self.assertEqual(self.rows(call)[self.d]["state"], "corrupt")

    def test_a_sound_capture_that_changed_is_read_before_its_evidence_is_opened(self):
        workspace = self.fresh()
        call = workspace.call
        self.rows(call)
        path = self.files(workspace.repo, self.d)["capture"][0]
        shutil.copy2(path, self.site.root / "kept")
        path.unlink()
        shutil.copy2(self.site.root / "kept", path)
        names, reads = self.read(workspace)
        request = dict(snapshot=self.pin, link=self.links[self.d])
        with patch.object(health, "_captures", wraps=health._captures) as looked:
            with reads:
                call("open", request)
                call("open", request)
            self.assertGreater(looked.call_count, 0)
        self.assertEqual(names, [path])
        self.assertEqual(self.rows(call)[self.d]["unchecked"], 0)

    def test_status_tells_of_damage_that_only_an_earlier_snapshot_has(self):
        workspace = self.fresh()
        call = workspace.call
        call("remove-inputs", dict(inputs=[self.d]))
        call("refresh", {})
        self.assertEqual(call("status", {})["damaged_earlier"], [])
        path = self.repo_directory(workspace, self.d) / "sources/0.pcap"
        flip(path)
        status = call("status", {})
        self.assertNotIn(self.d, [row["input"] for row in status["inputs"]])
        (row,) = status["damaged_earlier"]
        self.assertEqual(
            (row["input"], row["capture_point"], row["state"]), (self.d, "d", "corrupt")
        )
        error = self.refused(call, "input_damaged", "discard-snapshots", dict(snapshots=[]))
        self.assertEqual([r["input"] for r in error["damaged_inputs"]], [row["input"]])
        self.assertEqual(call("repair-input", dict(input=self.d))["state"], "intact")
        self.assertEqual(call("status", {})["damaged_earlier"], [])
        call("discard-snapshots", dict(snapshots=[]))

    def repo_directory(self, workspace, key):
        state = workspace.repo.load()
        return workspace.repo.described(state["snapshots"][self.pin][key])["directory"]

    def test_the_cursor_of_a_query_stays_valid(self):
        """The input of the next page became damaged after this one."""
        workspace = self.fresh()
        call = workspace.call
        args = dict(snapshot=self.pin, limit=1)
        whole = []
        page = call("query", args)
        while True:
            whole += page["sessions"]
            if not page.get("next_cursor"):
                break
            page = call("query", dict(args, cursor=page["next_cursor"]))
        self.assertEqual(len(whole), 4)
        for n in range(1, 4):
            for key in (self.a, self.b, self.d):
                with self.subTest(page=n, damaged=key[:4]):
                    workspace = self.fresh()
                    call = workspace.call
                    seen, cursor = [], None
                    for _ in range(n):
                        page = call("query", dict(args, **(dict(cursor=cursor) if cursor else {})))
                        cursor = page["next_cursor"]
                        seen += page["sessions"]
                    flip(self.files(workspace.repo, key)["sessions"][0])
                    while cursor:
                        page = call("query", dict(args, cursor=cursor))
                        self.assertEqual([r["input"] for r in page["damaged_inputs"]], [key])
                        seen += page["sessions"]
                        cursor = page["next_cursor"]
                    left = [r for r in whole if r["input"] != key or r in seen[:n]]
                    self.assertEqual([r["identity"] for r in seen], [r["identity"] for r in left])

    def test_the_snapshot_tells_the_capture_point_of_an_input_without_a_record(self):
        workspace = self.fresh()
        for key, point in ((self.d, "d"), (self.a, "tap")):
            self.files(workspace.repo, key)["descriptor"][0].unlink()
            rows = self.search(workspace.call)["damaged_inputs"]
            self.assertIn((key, point), [(r["input"], r["capture_point"]) for r in rows])
            self.assertEqual(self.rows(workspace.call)[key]["capture_point"], point)


if __name__ == "__main__":
    unittest.main()
