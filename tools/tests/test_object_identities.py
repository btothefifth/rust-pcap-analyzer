"""One name of a capture means the same bytes for as long as anything here uses the name."""

import unittest
from unittest.mock import patch

from tools.desktop import backup
from tools.desktop.investigation import (
    casefile,
    identities,
    integrity,
    repository,
    rotation,
)
from tools.desktop.investigation.casefile import checksum
from tools.desktop.investigation.common import Problem, canonical, digest, read, seal
from tools.desktop.resources import publish_state
from tools.desktop.workspace import Workspace
from tools.schemas import Validator
from tools.tests import ROOT
from tools.tests.captures import Plant, Site
from tools.tests.test_rotation_store import HEADER, declaration


def polled(value):
    plant = Plant().connect("a")
    plant.read("a", 100, value)
    return plant.close("a").pcap()


ONE = dict(store="local", key="one.pcap", version="v1")
SCHEMA = ROOT / "docs/schemas/object-identities.v1.schema.json"


class Names(unittest.TestCase):
    """`one.pcap` was imported and refreshed, then removed. Only the first snapshot has it."""

    def setUp(self):
        self.site = Site(self, {("one.pcap", "tap"): polled(1)})
        self.first = self.site.pin
        self.repo = self.site.workspace.repo
        self.sources = self.site.sources

    def call(self, operation, request=None, site=None):
        return (site or self.site.workspace).call(operation, request or {})

    def reopened(self, root=None):
        return Workspace(
            root or self.site.workspace.budget.root,
            self.sources,
            self.site.workspace.native.paths["pcap-index"].parent,
        )

    def give_up(self, *names):
        """Remove every input, and go on with other captures in the next snapshot."""
        inputs = [row["input"] for row in self.call("status")["inputs"]]
        for name, value in names or (("two.pcap", 2),):
            (self.sources / name).write_bytes(polled(value))
            self.call("import", dict(path=name))
        self.call("remove-inputs", dict(inputs=inputs))
        return self.call("refresh")["snapshot"]

    def changed(self, name="one.pcap", value=9):
        (self.sources / name).write_bytes(polled(value))
        return dict(path=name, capture_point="other")

    def refused(self, request, code="source_mismatch", site=None, **details):
        """The import is refused and changes nothing."""
        repo = (site or self.site.workspace).repo
        before = repo.pointer.read_bytes()
        with self.assertRaises(Problem) as caught:
            self.call("import", request, site)
        self.assertEqual(caught.exception.code, code, caught.exception.as_dict())
        self.assertEqual(repo.pointer.read_bytes(), before)
        if code == "source_mismatch":
            details = dict(member=0, field="object_version") | details
        self.assertLessEqual(details.items(), caught.exception.details.items())
        return caught.exception

    def record(self, repo=None):
        repo = repo or self.repo
        (path,) = {repo.load()["identities"]} & {p.name for p in repo.path.glob("identities/*")}
        doc = read(repo.path / "identities" / path)
        self.assertEqual(Validator(read(SCHEMA)).errors(doc), [])
        return {row["object"]["key"]: row["sha256"] for row in doc["objects"]}

    def intact(self, repo=None):
        self.assertEqual(integrity.damage(repo or self.repo), [])

    def test_an_old_snapshot_keeps_the_bytes_of_a_removed_input(self):
        answer = self.call("query", dict(snapshot=self.first))
        self.give_up()
        request = self.changed()
        self.refused(request)
        self.refused(request, site=self.reopened())
        self.assertEqual(self.record().keys(), {"one.pcap", "two.pcap"})
        self.assertEqual(self.call("query", dict(snapshot=self.first)), answer)
        # The same bytes may have been seen at another point as well.
        (self.sources / "one.pcap").write_bytes(polled(1))
        self.assertTrue(self.call("import", request)["changed"])
        self.assertEqual(len(self.call("status")["inputs"]), 2)
        self.refused(self.changed())
        self.intact()

    def test_a_discard_gives_up_the_names_that_nothing_uses(self):
        self.give_up()
        request = self.changed()
        done = self.call("discard-snapshots", dict(snapshots=[self.first]))
        self.assertEqual((done["freed_names"], done["names_kept"]), (1, None))
        self.assertEqual(self.record().keys(), {"two.pcap"})
        self.assertTrue(self.call("import", request, self.reopened())["changed"])
        self.assertEqual(self.record()["one.pcap"], checksum(polled(9)))
        self.refused(self.changed(value=1))
        self.intact()

    def test_only_a_discard_gives_up_a_name(self):
        """An input that no snapshot ever had is gone at once, but its name is not."""
        (self.sources / "two.pcap").write_bytes(polled(2))
        key = self.call("import", dict(path="two.pcap"))["input"]
        self.call("remove-inputs", dict(inputs=[key]))
        self.refused(self.changed("two.pcap"))
        self.assertEqual(self.call("discard-snapshots", dict(snapshots=[]))["freed_names"], 1)
        self.assertEqual(self.call("discard-snapshots", dict(snapshots=[]))["freed_names"], 0)
        self.assertTrue(self.call("import", self.changed("two.pcap"))["changed"])

    def saved(self):
        """A case of the first snapshot whose pin was released."""
        (row,) = self.call("query", dict(snapshot=self.first))["sessions"]
        bundles = self.call("open", dict(snapshot=self.first, link=row["link"]))["bundles"]
        chosen = dict(link=row["link"], bundle_sha256=bundles[0]["bundle_sha256"])
        case = self.call(
            "case-export", dict(snapshot=self.first, selections=[chosen], include_raw_bytes=True)
        )
        self.give_up()
        self.call("release", dict(pin=case["pin"]))
        return self.repo.path / "cases" / (case["manifest_sha256"] + ".zip")

    def test_a_saved_case_keeps_a_name_after_its_snapshot_is_gone(self):
        path = self.saved()
        before = read(self.repo.path / "identities" / self.repo.load()["identities"])
        done = self.call("discard-snapshots", dict(snapshots=[self.first]))
        self.assertEqual((done["freed_names"], done["names_kept"]), (0, None))
        # The record goes on saying more than the case does.
        self.assertEqual(self.repo.record("identities", self.repo.load()["identities"]), before)
        self.refused(self.changed())
        # A workspace from before the record finds it in the case.
        self.forget_record()
        self.refused(self.changed(), site=self.reopened())
        # Without a readable case nobody can say which names are free.
        raw = path.read_bytes()
        path.write_bytes(raw[:-40])
        problem = self.refused(self.changed(), "case_unreadable", site=self.reopened())
        self.assertEqual(problem.artifact, f"cases/{path.name}")
        path.write_bytes(raw)
        (self.sources / "three.pcap").write_bytes(polled(3))
        self.call("import", dict(path="three.pcap"))
        self.assertEqual(self.record().keys(), {"one.pcap", "two.pcap", "three.pcap"})
        path.write_bytes(raw[:-40])
        done = self.call("discard-snapshots", dict(snapshots=[]))
        self.assertEqual(done["names_kept"]["error"], "case_unreadable")
        self.assertEqual(done["freed_names"], 0)
        self.refused(self.changed())
        path.unlink()
        self.assertEqual(self.call("discard-snapshots", dict(snapshots=[]))["freed_names"], 1)
        self.assertTrue(self.call("import", self.changed())["changed"])

    def test_a_case_from_another_workspace_names_the_captures_there(self):
        path = self.saved()
        _, manifest, _ = casefile.unpack(path.read_bytes())
        other = Site(self, {("two.pcap", None): polled(2)})
        (other.sources / "case.zip").write_bytes(path.read_bytes())
        other.call("case-import", dict(path="case.zip"))
        self.assertTrue(manifest["findings"])
        other.call("discard-snapshots", dict(snapshots=[]))
        (other.sources / "one.pcap").write_bytes(polled(9))
        self.assertTrue(other.call("import", dict(path="one.pcap"))["changed"])
        self.intact(other.workspace.repo)

    def test_an_import_does_not_read_what_is_kept(self):
        self.give_up()
        workspace = self.reopened()
        described = workspace.repo.described
        with (
            patch.object(identities, "gather", side_effect=AssertionError("read everything")),
            patch.object(workspace.repo, "described", side_effect=described) as looked,
        ):
            self.refused(self.changed(), site=workspace)
            self.assertEqual(looked.call_count, 0)

    def test_a_backup_keeps_the_names(self):
        self.give_up()
        copy = self.site.root / "copy"
        native = self.site.workspace.native.paths["pcap-index"].parent
        backup.transfer(self.site.workspace.budget.root, copy, native)
        restored = self.reopened(copy)
        self.refused(self.changed(), site=restored)
        self.assertEqual(self.record(restored.repo), self.record())
        self.intact(restored.repo)

    def forget_record(self):
        """Make this a workspace from before the record."""
        state = self.repo.load()
        del state["identities"]
        self.repo.commit(state)
        self.assertEqual(list(self.repo.path.glob("identities/*")), [])

    def test_a_workspace_from_before_the_record_gets_it_from_what_it_keeps(self):
        self.give_up()
        expected = self.record()
        self.forget_record()
        self.refused(self.changed())
        self.refused(self.changed(), site=self.reopened())
        self.assertNotIn("identities", self.repo.load())
        self.assertTrue(self.call("verify-workspace")["intact"])
        (self.sources / "three.pcap").write_bytes(polled(3))
        self.call("import", dict(path="three.pcap"), self.reopened())
        self.assertEqual(self.record(), expected | {"three.pcap": checksum(polled(3))})
        # A discard writes it too.
        self.forget_record()
        done = self.call("discard-snapshots", dict(snapshots=[]))
        self.assertEqual((done["freed_names"], done["names_kept"]), (0, None))
        self.assertEqual(self.record().keys(), {"one.pcap", "two.pcap", "three.pcap"})

    def test_a_record_that_an_older_program_left_behind_does_not_count(self):
        """It copies what it does not know of the state, and only the revision tells."""

        def published():
            return read(self.repo.path / "manifests" / read(self.repo.pointer)["manifest"])

        first = published()
        old = {field: first[field] for field in ("identities", "identities_revision")}
        record = self.repo.record("identities", old["identities"])
        self.give_up()
        self.give_up(("three.pcap", 3))
        expected = self.record()
        state = published() | old
        for folder, doc in (("manifests", state), ("identities", record)):
            seal(self.repo.path / folder / digest(doc), doc)
        publish_state(self.repo.pointer, dict(manifest=digest(state)))

        for name in ("one.pcap", "two.pcap"):
            self.refused(self.changed(name), site=self.reopened())
        self.assertTrue(self.call("verify-workspace")["intact"])
        (self.sources / "four.pcap").write_bytes(polled(4))
        self.call("import", dict(path="four.pcap"))
        self.assertEqual(self.record(), expected | {"four.pcap": checksum(polled(4))})
        self.assertEqual(len(list(self.repo.path.glob("identities/*"))), 1)
        self.intact()

    def test_two_contents_from_before_the_record_are_named_and_not_hidden(self):
        second = self.give_up()
        with patch.object(identities, "add", return_value=None):
            self.call("import", self.changed())
        third = self.call("refresh")["snapshot"]
        self.forget_record()
        (self.sources / "three.pcap").write_bytes(polled(3))
        request = dict(path="three.pcap")
        problem = self.refused(request, "object_conflict", site=self.reopened(), object=ONE)
        self.assertEqual(problem.action, "discard_snapshots")
        old, new = sorted(problem.details["contents"], key=lambda row: len(row["inputs"]))
        self.assertEqual((old["sha256"], new["sha256"]), tuple(map(checksum, map(polled, (1, 9)))))
        self.assertEqual((old["snapshots"], new["snapshots"]), ([self.first], [third]))
        self.assertEqual((old["inputs"], old["cases"]), ([], []))
        report = self.call("verify-workspace")
        self.assertEqual((report["intact"], report["damaged"]), (False, 1))
        self.assertEqual(report["items"][0]["error"], "object_conflict")
        # Everything else goes on, a backup too.
        for pin in (self.first, second, third):
            self.assertEqual(self.call("query", dict(snapshot=pin))["pending"], [])
        self.intact()
        done = self.call("discard-snapshots", dict(snapshots=[second]))
        self.assertEqual(done["names_kept"]["error"], "object_conflict")
        done = self.call("discard-snapshots", dict(snapshots=[self.first]))
        self.assertIsNone(done["names_kept"])
        self.assertTrue(self.call("import", request)["changed"])
        self.assertTrue(self.call("verify-workspace")["intact"])

    def test_a_lost_or_damaged_record_is_reported_and_made_again(self):
        self.give_up()
        key = self.repo.load()["identities"]
        path = self.repo.path / "identities" / key
        raw = path.read_bytes()
        for damaged in (None, raw[:-9], raw.replace(b'"bytes":', b'"bytes":1')):
            with self.subTest(damaged=damaged and len(damaged)):
                path.unlink()
                if damaged is not None:
                    path.write_bytes(damaged)
                (item,) = integrity.damage(self.repo)
                self.assertEqual(item["item"], f"identities/{key}")
                (self.sources / "three.pcap").write_bytes(polled(3))
                # An import that needs it makes exactly the same one again.
                site = self.reopened()
                self.refused(self.changed(), site=site)
                self.assertEqual(path.read_bytes(), raw)
                (row,) = self.call("status", {}, site)["made_again"]
                self.assertEqual((row["what"], row["state"]), ("names", "intact"))
                self.intact()

    def test_a_damaged_record_of_other_names_refuses_an_import(self):
        """What is kept does not give the same record again, so somebody has to decide."""
        self.give_up()
        state = self.repo.load()
        names = self.repo.identities(state).copy()
        other = dict(ONE, key="other.pcap")
        names[identities.name(other)] = dict(names[identities.name(ONE)], object=other)
        self.repo.commit(state, names)
        path = self.repo.path / "identities" / self.repo.load()["identities"]
        path.write_bytes(path.read_bytes()[:-9])
        (self.sources / "three.pcap").write_bytes(polled(3))
        self.refused(dict(path="three.pcap"), "identity_mismatch", site=self.reopened())
        done = self.call("discard-snapshots", dict(snapshots=[]))
        self.assertEqual((done["freed_names"], done["names_kept"]), (0, None))
        self.intact()

    def test_a_record_that_lacks_a_name_is_damage(self):
        self.give_up()
        state = self.repo.load()
        names = self.repo.identities(state).copy()
        names.pop(identities.name(ONE))
        self.repo.commit(state, names)
        (item,) = integrity.damage(self.repo)
        self.assertEqual((item["error"], item["object"]), ("identity_mismatch", ONE))
        self.call("discard-snapshots", dict(snapshots=[]))
        self.intact()

    def test_a_late_file_of_a_rotation_cannot_take_a_name(self):
        """The recording counts file 2 as missing. Another capture had its name before."""
        for n in (1, 3):
            (self.sources / f"{n}.pcap").write_bytes(polled(n))
        self.give_up(("2.pcap", 2))
        self.give_up(("two.pcap", 2))
        (self.sources / "chain.json").write_bytes(canonical(declaration(3)))
        (self.sources / "2.pcap").unlink()
        self.call("import", dict(path="chain.json", gaps=[2]))
        gap = self.call("refresh")["snapshot"]
        (self.sources / "2.pcap").write_bytes(polled(9))
        for site in (None, self.reopened()):
            self.refused(dict(path="chain.json"), site=site, member=2)
        # A gap says nothing about the bytes, so it takes no name either.
        self.assertEqual(self.record()["2.pcap"], checksum(polled(2)))
        (self.sources / "2.pcap").write_bytes(polled(2))
        self.assertTrue(self.call("import", dict(path="chain.json"))["changed"])
        self.assertEqual(self.call("query", dict(snapshot=gap))["pending"], [])
        self.intact()

    def test_two_files_of_one_import_cannot_share_a_name(self):
        found = declaration(2)
        found["members"][1]["object"] = found["members"][0]["object"]
        rows = [
            dict(member=n, object=row["object"], bytes=5, sha256=str(n) * 64, status="committed")
            for n, row in enumerate(found["members"], 1)
        ]
        collected = repository.Collected(rotation.key(HEADER), found, rows, {}, None, {})
        with self.assertRaisesRegex(Problem, "source_mismatch") as caught:
            repository._check(self.repo.load(), self.repo, collected)
        self.assertEqual(caught.exception.details["member"], 2)

    def test_the_sample_is_a_record(self):
        names = {}
        self.assertIsNone(identities.add(names, ONE, "a" * 64, 1234))
        live = dict(ONE, key="station/morning/capture.pcapng")
        self.assertIsNone(identities.add(names, live, "b" * 64, 5678, "c" * 64))
        self.assertIsNone(identities.add(names, dict(ONE, key="case.pcap"), "d" * 64))
        doc = identities.pack(names)
        path = ROOT / "tools/tests/fixtures/schema_samples/object-identities.v1.json"
        self.assertEqual(canonical(doc) + b"\n", path.read_bytes())
        self.assertEqual(Validator(read(SCHEMA)).errors(doc), [])
        self.assertEqual(identities.unpack(doc), names)
        # The same again changes nothing, and what was not known before is added.
        self.assertIsNone(identities.add(names, ONE, "a" * 64, live="e" * 64))
        self.assertEqual(names[identities.name(ONE)]["live_receipt"], "e" * 64)
        for said, field in (
            (("f" * 64, 1234), "object_version"),
            (("a" * 64, 1), "object_version"),
            (("a" * 64, 1234, "f" * 64), "live_receipt"),
        ):
            self.assertEqual(identities.add(names, ONE, *said), field)


if __name__ == "__main__":
    unittest.main()
