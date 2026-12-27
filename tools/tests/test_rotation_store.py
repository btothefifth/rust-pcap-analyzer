"""Import a rotation file by file. Earlier snapshots, space and time must not suffer from it."""

import json
import os
import shutil
import subprocess
import sys
import unittest
from pathlib import Path
from unittest.mock import Mock, patch

from tools.desktop import backup
from tools.desktop.investigation import (
    case_operations,
    integrity,
    quality_frames,
    quality_headers,
    recovery,
    repository,
    rotation,
    snapshots,
    views,
)
from tools.desktop.investigation import ingest as producers
from tools.desktop.investigation.common import MAX_MEMBERS, Problem, canonical, digest, read, seal
from tools.desktop.shared.application import inventory
from tools.desktop.shared.generations import check_lineage
from tools.desktop.storage import StorageDenied, census
from tools.desktop.workspace import Workspace
from tools.schemas import Validator
from tools.tests import ROOT
from tools.tests.captures import Plant, Site
from tools.tests.native import binary

HEADER = dict(capture_point="tap", epoch="ab" * 32, interfaces=[dict(id=0, link_type=1, name=None)])


def declaration(count, **changed):
    return dict(
        schema="pcap-evidence.capture-chain.v1",
        header=HEADER,
        members=[
            dict(
                sequence=n,
                object=dict(store="local", key=f"{n}.pcap", version="v1"),
                expected_sha256=changed.get(str(n)),
                mappings=[dict(section=0, interface=0, logical=0)],
            )
            for n in range(1, count + 1)
        ],
    )


def recorded(count, polls=20):
    """Two connections that go on through every file."""
    plant = Plant().connect("a", client="192.0.2.10").connect("b", client="192.0.2.11")
    files = []
    for n in range(count):
        for i in range(polls):
            plant.read("ab"[i % 2], 100 + i, n * polls + i)
        files.append(plant.pcap())
        plant.records = []
    return files


class Rotation(unittest.TestCase):
    count = 5

    def setUp(self):
        self.raw = recorded(self.count)
        self.site = Site(self, {})
        self.repo = self.site.workspace.repo

    def supply(self, *members, site=None):
        for n in members:
            ((site or self.site).sources / f"{n}.pcap").write_bytes(self.raw[n - 1])

    def declare(self, count, site=None, **changed):
        path = (site or self.site).sources / "chain.json"
        path.write_bytes(canonical(declaration(count, **changed)))

    def add(self, count, *, gaps=(), site=None):
        """Import the rotation up to one file and return the new snapshot."""
        site = site or self.site
        self.declare(count, site)
        options = dict(gaps=list(gaps)) if gaps else {}
        site.call("import", dict(path="chain.json", **options))
        site.pin = site.call("refresh", {})["snapshot"]
        return site.pin

    def refused(self, code, count=None, call=None, **options):
        if count is not None:
            self.declare(count)
        with self.assertRaises(Problem) as caught:
            (call or self.site.call)("import", dict(path="chain.json", **options))
        self.assertEqual(caught.exception.code, code, caught.exception.as_dict())
        return caught.exception.details

    def answers(self, pin, call=None):
        """What a snapshot says: the connections, the exchanges and one opened session."""
        call = call or self.site.call
        found = call("query", dict(snapshot=pin, limit=100))
        rows = call("search-transactions", dict(snapshot=pin, mode="complete", page_size=200))
        self.assertEqual(found["pending"], [])
        return found, rows["rows"], rows["coverage"]

    def reopened(self, root=None):
        return Workspace(
            root or self.site.workspace.budget.root,
            self.site.sources,
            self.site.workspace.native.paths["pcap-index"].parent,
        )

    def store(self):
        (directory,) = (self.repo.path / "work").iterdir()
        return directory

    def newest(self):
        rows = integrity.datasets(self.repo, self.repo.load())
        return max(rows, key=lambda row: row["step"])

    def durable(self):
        """The bytes of every stored file which is not made from the others."""
        return {
            path.relative_to(self.repo.path).as_posix(): path.read_bytes()
            for path in census(self.repo.path).files
            if path != self.repo.pointer
            and path.parent != self.repo.path
            and path.relative_to(self.repo.path).parts[0] in ("work", "datasets", "manifests")
            and path.relative_to(self.repo.path).parts[2:3] != ("catalog",)
        }

    def lasting(self):
        """The same without the states of the workspace, of which only the last two stay."""
        return {
            name: raw for name, raw in self.durable().items() if not name.startswith("manifests/")
        }

    def intact(self):
        self.assertEqual(integrity.damage(self.repo), [])
        self.assertEqual(self.repo.unfinished(self.repo.load()), [])


class Growth(Rotation):
    count = 9

    def test_an_import_stores_and_reads_only_what_is_new(self):
        before, sizes = {}, []
        copied = []
        original = rotation._copy

        def copy(source, target, *rest):
            copied.append(target.name)
            return original(source, target, *rest)

        for n in range(1, self.count + 1):
            self.supply(n)
            with patch.object(rotation, "_copy", copy):
                self.add(n)
            now = self.lasting()
            self.assertLessEqual(len(self.durable()) - len(now), 2)
            self.assertLessEqual(before.items(), now.items())
            self.assertEqual(len([name for name in now if name.endswith(".pcap")]), n)
            sizes.append(sum(map(len, now.values())))
            before = now
        self.assertEqual(copied, [f"{n}.pcap" for n in range(1, self.count + 1)])
        steps = [b - a for a, b in zip(sizes, sizes[1:], strict=False)]
        self.assertLess(max(steps), 1.05 * min(steps))
        self.intact()

    def test_every_snapshot_keeps_its_answers_and_equals_a_full_rebuild(self):
        found = {}
        for n in range(1, 6):
            self.supply(n)
            found[n] = self.add(n), self.answers(self.site.pin)
        fresh = self.reopened()
        for n, (pin, answers) in found.items():
            with self.subTest(files=n):
                self.assertEqual(self.answers(pin, fresh.call), answers)
                self.assertEqual((len(answers[1]), answers[2]), (20 * n, "complete"))
                whole = Site(self, {})
                self.supply(*range(1, n + 1), site=whole)
                # The same evidence has the same name, however it arrived.
                self.assertEqual(self.add(n, site=whole), pin)
                self.assertEqual(self.answers(pin, whole.call), answers)

    def test_a_shared_workspace_accepts_the_grown_store(self):
        self.supply(1, 2)
        self.add(1)
        prior = inventory(self.site.workspace)
        self.add(2)
        check_lineage(prior, inventory(self.site.workspace))
        # What a killed import left is not published.
        expected = inventory(self.site.workspace)
        (self.store() / "sources/3.pcap").write_bytes(b"partial")
        self.assertEqual(inventory(self.site.workspace), expected)


class Repair(Rotation):
    def test_a_late_file_changes_no_earlier_answer(self):
        self.supply(1, 3)
        gap = self.add(3, gaps=[2])
        before = self.answers(gap)
        # An exchange that could be in the missing file leaves the answer open.
        self.assertEqual((len(before[1]), before[2]), (40, "incomplete"))
        self.supply(2)
        repaired = self.add(3)
        self.supply(4)
        grown = self.add(4)
        fresh = self.reopened().call
        self.assertEqual(self.answers(gap, fresh), before)
        self.assertEqual(len(self.answers(repaired, fresh)[1]), 60)
        self.assertEqual(len(self.answers(grown, fresh)[1]), 80)
        self.intact()

        copy = self.site.root / "copy"
        binary = self.site.workspace.native.paths["pcap-index"].parent
        receipt = backup.transfer(self.site.workspace.budget.root, copy, binary)
        self.assertEqual(receipt["snapshots"], 3)
        restored = self.reopened(copy).call
        for pin in (gap, repaired, grown):
            self.assertEqual(self.answers(pin, restored), self.answers(pin, fresh))
        # The copy goes on growing by itself.
        self.supply(5)
        self.declare(5)
        restored("import", dict(path="chain.json"))
        self.assertEqual(len(self.answers(restored("refresh", {})["snapshot"], restored)[1]), 100)

    def test_a_missing_file_is_named_and_never_assumed_to_be_a_gap(self):
        self.supply(1)
        self.add(1)
        self.assertEqual(self.refused("chain_member_missing", 2)["member"], 2)
        self.supply(2)
        self.assertEqual(self.refused("member_present", 2, gaps=[2])["member"], 2)
        self.add(2)
        self.intact()


class Members(Rotation):
    def test_a_repeated_import_changes_nothing(self):
        self.supply(1, 2)
        self.add(2)
        before = census(self.repo.path).files, self.durable()
        for _ in range(2):
            self.assertFalse(self.site.call("import", dict(path="chain.json"))["changed"])
        os.utime(self.site.sources / "1.pcap")
        self.assertFalse(self.site.call("import", dict(path="chain.json"))["changed"])
        self.assertEqual((census(self.repo.path).files, self.durable()), before)

    def test_the_recorder_may_remove_an_imported_file_but_not_change_it(self):
        self.supply(1, 2, 3)
        self.add(2)
        path = self.site.sources / "1.pcap"
        changed = bytearray(self.raw[0])
        changed[-1] ^= 1
        info = path.stat()
        path.write_bytes(changed)
        # Neither the size nor the time of the last change gives it away.
        os.utime(path, ns=(info.st_atime_ns, info.st_mtime_ns))
        for count in (2, 3):
            details = self.refused("source_mismatch", count)
            self.assertEqual((details["member"], details["field"]), (1, "object_version"))
        path.unlink()
        self.assertEqual(len(self.answers(self.add(3))[1]), 60)
        self.intact()

    def test_a_refused_file_can_come_back_corrected(self):
        self.supply(1)
        pin = self.add(1)
        before = self.durable(), self.answers(pin)
        self.supply(3)
        for raw in (b"no capture", self.raw[1][:-7]):
            (self.site.sources / "2.pcap").write_bytes(raw)
            self.declare(3)
            with self.assertRaises(Problem) as caught:
                self.site.call("import", dict(path="chain.json"))
            self.assertEqual(caught.exception.details["member"], 2)
            self.assertEqual(self.durable(), before[0])
        self.supply(2)
        self.assertEqual(len(self.answers(self.add(3))[1]), 60)
        self.assertEqual(self.answers(pin), before[1])
        self.intact()

    def test_an_expected_digest_is_checked(self):
        self.supply(1, 2)
        self.add(1)
        self.declare(2, **{"2": "0" * 64})
        self.assertEqual(self.refused("source_mismatch")["field"], "source_sha256")
        self.assertFalse((self.store() / "sources/2.pcap").exists())


class Failure(Rotation):
    def test_a_failure_at_any_step_leaves_the_published_version(self):
        self.supply(1, 2)
        pin = self.add(1)
        before, answers = self.durable(), self.answers(pin)
        self.declare(2)
        for module, name in (
            (rotation, "_copy"),
            (producers, "advance"),
            (producers, "check_members"),
            (rotation, "seal"),
            (rotation, "sync"),
            (rotation.os, "replace"),
        ):
            for late in (False, True):
                original = getattr(module, name)

                def stop(*args, original=original, late=late, **options):
                    if late:
                        original(*args, **options)
                    raise OSError(28, "No space left on device")

                with self.subTest(step=name, late=late), patch.object(module, name, stop):
                    self.refused("workspace_disk_budget")
                self.assertEqual(self.durable(), before)
                self.assertEqual(self.answers(pin), answers)
        with patch.object(self.repo, "before_publish", side_effect=StorageDenied("full")):
            self.refused("workspace_disk_budget")
        kept = self.durable()
        # Only the state that was never published stays, as a record of the attempt.
        self.assertEqual(
            {name.partition("/")[0] for name in kept.keys() - before.keys()}, {"manifests"}
        )
        self.assertEqual(len(self.answers(self.add(2))[1]), 40)
        self.intact()

    def test_damage_is_found_and_nothing_is_removed(self):
        self.supply(1, 2, 3)
        self.add(1)
        pin = self.add(2)
        store = self.store()
        files = [
            store / "steps/000001.json",
            store / "steps/000002.json",
            store / "sources/1.pcap",
            next((store / "ledger/prepared").glob("*/sessions.ndjson")),
        ]
        for path in files:
            good = path.read_bytes()
            for bad in (None, b"", good[:-1] + b"?"):
                with self.subTest(path=path.name, bad=bad and bad[-1:]):
                    path.unlink() if bad is None else path.write_bytes(bad)
                    left = self.durable()
                    fresh = self.reopened()
                    self.assertNotEqual(integrity.damage(fresh.repo), [])
                    with self.assertRaises(Problem):
                        backup.transfer(
                            fresh.budget.root,
                            self.site.root / "copy",
                            fresh.native.paths["pcap-index"].parent,
                        )
                    found = fresh.call("query", dict(snapshot=pin))
                    self.assertEqual(found["sessions"], [])
                    (damaged,) = found["damaged_inputs"]
                    self.assertEqual(damaged["capture_point"], "tap")
                    self.assertEqual(damaged["state"], "missing" if bad is None else "corrupt")
                    self.assertTrue(damaged["files"][0]["file"].endswith(path.name))
                    self.declare(3)
                    with self.assertRaises(Problem) as caught:
                        fresh.call("import", dict(path="chain.json"))
                    self.assertEqual(caught.exception.code, "input_damaged")
                    self.assertEqual(self.durable(), left)
                path.write_bytes(good)
        self.assertEqual(len(self.answers(self.add(3), self.reopened().call)[1]), 60)

    def test_a_full_check_reads_what_was_checked_before(self):
        self.supply(1, 2)
        self.add(1)
        self.add(2)
        call = self.site.call
        found = call("verify-workspace", {})
        self.assertEqual((found["intact"], found["damaged"], found["items"]), (True, 0, []))
        everything = [
            path
            for path in census(self.store()).files
            if path.relative_to(self.store()).parts[0] != "catalog"
        ]
        self.assertEqual(found["files"], len(everything))
        self.assertEqual(found["bytes"], sum(path.stat().st_size for path in everything))
        # The size and times stay, so an ordinary command cannot see the change.
        path = self.store() / "sources/1.pcap"
        info = path.stat()
        raw = bytearray(path.read_bytes())
        raw[-1] ^= 1
        with path.open("r+b") as stream:
            stream.write(raw)
        os.utime(path, ns=(info.st_atime_ns, info.st_mtime_ns))
        found = call("verify-workspace", {})
        self.assertFalse(found["intact"])
        self.assertEqual([row["error"] for row in found["items"]], ["changed"])
        self.assertTrue(found["items"][0]["item"].endswith("sources/1.pcap"))
        # A scheduler sees it by the exit status.
        command = [sys.executable, "-B", "-m", "tools.desktop.workspace", "verify-workspace"]
        command += ["--workspace", self.site.root / "workspace"]
        command += ["--capture-root", self.site.sources, "--bin-dir", binary().parent]
        for good in (False, True):
            if good:
                raw[-1] ^= 1
                path.write_bytes(raw)
            done = subprocess.run(command, cwd=ROOT, capture_output=True, timeout=60)
            self.assertEqual((json.loads(done.stdout)["intact"], done.returncode), (good, not good))

    def test_a_long_rotation_has_no_quality_view_but_all_answers(self):
        self.supply(1, 2)
        self.add(1)
        pin = self.add(2)
        size = sum(len(self.raw[n]) for n in (0, 1))
        request = dict(snapshot=pin, mode="complete")
        expected = self.site.call("search-transactions", request)
        with (
            patch.object(quality_frames, "MAX_SOURCE", size - 1),
            patch.object(quality_headers.Pass, "frames", side_effect=AssertionError("read")),
        ):
            fresh = self.reopened()
            with self.assertRaises(Problem) as raised:
                fresh.call("quality", dict(snapshot=pin))
            found = fresh.call("search-transactions", request)
        problem = raised.exception
        self.assertEqual((problem.code, problem.artifact), ("quality_limit", "source_bytes"))
        self.assertEqual(found["rows"], expected["rows"])
        self.assertEqual([view["limit"] for view in found["quality"]], ["source_bytes"])
        schema = Validator(read(ROOT / "docs/schemas/search-result.v4.schema.json"))
        self.assertEqual(schema.errors(found), [])

    def test_schemas_allow_every_file_of_a_long_rotation(self):
        for name in ("replay-job.v1", "search-coverage.v1"):
            schema = read(ROOT / f"docs/schemas/{name}.schema.json")
            rows = schema["properties"].get("inputs", schema)["properties"]
            self.assertEqual([rows[k]["maxItems"] for k in ("receipts", "gaps")], [MAX_MEMBERS] * 2)
            self.assertEqual(schema["$defs"]["pin"]["properties"]["member"]["maximum"], MAX_MEMBERS)

    def test_the_catalog_is_made_again(self):
        self.supply(1, 2, 3)
        pins = [self.add(n) for n in (1, 2)]
        expected = [self.answers(pin) for pin in pins]
        path = self.store() / "catalog/chain.json"
        for bad in (
            b"",
            b"{}",
            canonical(declaration(1)),
            canonical(dict(declaration(2), header={})),
        ):
            path.write_bytes(bad)
            fresh = self.reopened().call
            self.assertEqual([self.answers(pin, fresh) for pin in pins], expected)
        shutil.rmtree(self.store() / "catalog")
        self.assertEqual(len(self.answers(self.add(3))[1]), 60)
        self.assertEqual([self.answers(pin) for pin in pins], expected)

    def test_a_backup_makes_the_shared_catalog_once_and_with_enough_time(self):
        self.supply(1, 2, 3)
        pins = [self.add(n) for n in (1, 2, 3)]
        expected = [self.answers(pin) for pin in pins]
        native = self.site.workspace.native
        copy = self.site.workspace.budget.root.parent / "copy"
        with patch.object(views, "restage", wraps=views.restage) as made:
            backup.transfer(
                self.site.workspace.budget.root, copy, native.paths["pcap-index"].parent
            )
        self.assertEqual(made.call_count, 1)
        fresh = self.reopened(copy).call
        self.assertEqual([self.answers(pin, fresh) for pin in pins], expected)

        data = self.newest()
        gib = [dict(row, bytes=1 << 30) for row in data["objects"]]
        with patch.object(views.rotation, "declare"):
            for objects, seconds in ((data["objects"], 30 + 3), (gib, 30 + 3 * 512 + 3)):
                call = Mock()
                views.restage(call, dict(data, objects=objects))
                self.assertEqual(call.call_args.kwargs["seconds"], seconds)


class Damage(Rotation):
    """What goes wrong between two imports must not lose or block anything."""

    def killed(self, count):
        """An import that stopped before it published, as a killed program leaves it."""
        self.declare(count)
        with (
            patch.object(rotation, "_append", side_effect=OSError("killed")),
            patch.object(rotation, "rewind"),
        ):
            self.refused("workspace_io")
        self.assertNotEqual(self.repo.unfinished(self.repo.load()), [])

    def test_damaged_search_documents_are_reported_and_made_again(self):
        self.supply(1, 2, 3)
        self.add(1)
        pin = self.add(2)
        expected = self.answers(pin)
        base = self.site.root / "base"
        root = self.site.workspace.budget.root
        shutil.copytree(root, base)
        catalog = self.store() / "catalog"
        document = max(catalog.glob("indices/*/*"), key=lambda path: path.stat().st_size)
        prepared = next(path for path in census(catalog / "objects/prepared").files)
        for path in (document, prepared, catalog / "objects/header"):
            good = path.read_bytes()
            changed = bytearray(good)
            changed[len(good) // 2] ^= 1
            for bad in (bytes(changed), good[:-1], b""):
                for count in (2, 3):
                    with self.subTest(path=path.name, size=len(bad), files=count):
                        path.write_bytes(bad)
                        call = self.reopened().call
                        found = call("verify-workspace", {})
                        self.assertEqual(
                            [row["error"] for row in found["items"]], ["projection_pending"]
                        )
                        # No answer is taken from the damaged ones. A search makes them again,
                        # and so does an import.
                        if searched := path != document:
                            self.assertEqual(self.answers(pin, call), expected)
                            (made,) = call("status", {})["made_again"]
                            self.assertEqual(
                                (made["what"], made["state"]), ("search_documents", "intact")
                            )
                        self.declare(count)
                        done = call("import", dict(path="chain.json"))
                        self.assertEqual(done["changed"], count == 3)
                        self.assertEqual(self.answers(pin, call), expected)
                        made = call("status", {})["made_again"]
                        self.assertEqual(bool(made), searched)
                        self.assertTrue(call("verify-workspace", {})["intact"])
                    shutil.rmtree(root)
                    shutil.copytree(base, root)

    def test_nothing_is_removed_while_published_files_are_missing(self):
        self.supply(1, 2, 3)
        first, second = self.add(1), self.add(2)
        self.killed(3)
        scratch = self.repo.path / "tmpab12cd_9"
        scratch.mkdir()
        lost = self.store() / "sources/1.pcap"
        kept = lost.read_bytes()
        lost.unlink()
        before = census(self.repo.path).files, self.repo.pointer.read_bytes()
        for chosen in ([], [first]):
            with self.assertRaises(Problem) as caught:
                self.reopened().call("discard-snapshots", dict(snapshots=chosen))
            missing = caught.exception.as_dict()
            self.assertEqual(missing["error"], "input_damaged")
            (damaged,) = missing["damaged_inputs"]
            self.assertEqual((damaged["state"], damaged["file_count"]), ("missing", 1))
            self.assertEqual(damaged["files"][0]["file"], "sources/1.pcap")
        rows = self.site.call("snapshots", {})["snapshots"]
        self.assertEqual(
            {row["snapshot"]: row["damage"] for row in rows}, {first: [damaged], second: [damaged]}
        )
        found = recovery.recover(self.repo, 1)
        self.assertEqual((found["refused"], found["removed"]), (missing, 0))
        (self.repo.path / recovery.RECEIPT).unlink()
        self.assertEqual((census(self.repo.path).files, self.repo.pointer.read_bytes()), before)
        self.assertTrue(scratch.is_dir())

        lost.write_bytes(kept)
        found = recovery.recover(self.repo, 1)
        self.assertIsNone(found["refused"])
        self.assertEqual(found["imports"], 1)
        self.assertFalse(scratch.exists())
        self.intact()

    def test_a_cleanup_that_is_killed_is_finished_by_the_next_one(self):
        self.supply(1)
        self.add(1)
        # A good capture, but the wrong one.
        (self.site.sources / "2.pcap").write_bytes(self.raw[2])
        self.killed(2)
        removed = []

        def one(remove):
            def run(path, *args, **options):
                if path.exists():
                    if len(removed) == rounds:
                        raise KeyboardInterrupt
                    removed.append(path.relative_to(self.store()).parts[0])
                return remove(path, *args, **options)

            return run

        for _ in range(100):
            rounds = len(removed) + 1
            try:
                with (
                    patch.object(shutil, "rmtree", one(shutil.rmtree)),
                    patch.object(Path, "unlink", one(Path.unlink)),
                ):
                    self.repo.rewind(self.repo.load())
                break
            except KeyboardInterrupt:
                # The last file that shows the import goes last of all.
                self.assertNotEqual(self.repo.unfinished(self.repo.load()), [])
        self.assertEqual(set(removed), {"catalog", "ledger", "sources", rotation.PROPOSED})
        self.assertGreater(len(removed), 10)
        self.assertIsNone(recovery.recover(self.repo, 1)["refused"])
        self.intact()
        self.supply(2)
        self.assertEqual(len(self.answers(self.add(2))[1]), 40)

    def test_a_discarded_file_leaves_the_search_documents_too(self):
        self.supply(1, 2, 3)
        first = self.add(1)
        catalog = self.store() / "catalog"
        names = set(census(catalog).files)
        self.add(3)
        self.site.call("remove-inputs", dict(inputs=[rotation.key(HEADER)]))
        (self.site.sources / "one.pcap").write_bytes(self.raw[4])
        self.site.call("import", dict(path="one.pcap"))
        current = self.site.call("refresh", {})["snapshot"]
        rows = self.site.call("snapshots", {})["snapshots"]
        gone = [row["snapshot"] for row in rows if row["snapshot"] not in (first, current)]
        self.site.call("discard-snapshots", dict(snapshots=gone))
        self.assertLessEqual(set(census(catalog).files), names)
        self.assertEqual(len(self.answers(first)[1]), 20)


class Room(Rotation):
    def test_a_late_file_reserves_room_for_the_files_it_changes(self):
        self.supply(1, 3, 4)
        self.add(4, gaps=[2])
        self.supply(2)
        self.declare(4)
        request = dict(path="chain.json")
        work = repository.size(self.repo, self.site.sources, request, 1 << 30)
        sizes = [len(raw) for raw in self.raw]
        self.assertEqual(work, (sizes[1], sizes[2] + sizes[3], 0, 3))
        self.add(4)
        self.assertEqual(
            repository.size(self.repo, self.site.sources, request, 1 << 30), (0, 0, 0, 0)
        )

    def test_a_full_workspace_can_still_be_cleaned_up(self):
        self.supply(1, 2, 3)
        first = self.add(1)
        self.add(2)
        budget = self.site.workspace.budget
        used = census(budget.root)
        with patch.object(budget, "max_entries", used.entries):
            self.refused("workspace_disk_budget", 3)
            self.site.call("discard-snapshots", dict(snapshots=[]))
        with patch.object(budget, "limit", 1), patch.object(self.site.workspace, "limit", 1):
            self.refused("workspace_disk_budget", 3)
            rows = self.site.call("snapshots", {})["snapshots"]
            self.assertIn(first, [row["snapshot"] for row in rows])
            self.site.call("discard-snapshots", dict(snapshots=[first]))
        self.assertEqual(len(self.answers(self.add(3))[1]), 60)
        self.intact()

    def test_a_pin_does_not_grow_with_the_rotation(self):
        self.supply(1, 2, 3)
        counts = set()
        for n in (1, 2, 3):
            pin = self.add(n)
            found = list(case_operations.dependencies(self.repo, pin))
            counts.add(len(found))
            for _, _, sha, path in found:
                self.assertEqual(self.repo.file_hash(path), sha)
        self.assertEqual(len(counts), 1)

    def test_a_link_in_the_place_of_a_capture_is_not_followed(self):
        """The name was checked before, and could have been replaced since."""
        self.supply(1)
        link = self.site.sources / "link.pcap"
        link.symlink_to(self.site.sources / "1.pcap")
        with self.assertRaisesRegex(Problem, "path_outside_root"):
            repository.inspect_file(link, None)

    def test_an_import_does_not_fail_over_its_note(self):
        self.supply(1)
        self.declare(1)
        publish = rotation.publish_state

        def full(path, *args, **options):
            if path.name == "recorder.json":
                raise OSError(28, "No space left on device")
            return publish(path, *args, **options)

        with patch.object(rotation, "publish_state", full):
            self.assertTrue(self.site.call("import", dict(path="chain.json"))["changed"])
        self.assertFalse(self.site.call("import", dict(path="chain.json"))["changed"])
        self.assertEqual(len(self.answers(self.add(1))[1]), 20)


class Long(Rotation):
    count = 260

    def setUp(self):
        self.raw = recorded(self.count, polls=2)
        self.site = Site(self, {})
        self.repo = self.site.workspace.repo

    def test_a_connection_through_hundreds_of_files_opens(self):
        self.supply(*range(1, self.count + 1))
        pin = self.add(self.count)
        row = self.site.call("query", dict(snapshot=pin))["sessions"][0]
        found = self.site.call("open", dict(snapshot=pin, link=row["link"]))
        self.assertEqual(len(row["members"]), self.count)
        self.assertEqual(len(found["bundles"]), self.count)


def earlier_layout(test, count, gaps=()):
    """Import a rotation as versions before the shared store did: one directory each time."""
    workspace, repo = test.site.workspace, test.repo
    repo.prepare()
    state = repo.load()
    found = declaration(count)
    key = rotation.key(HEADER)
    objects = [
        dict(
            member=n,
            object=row["object"],
            bytes=0 if n in gaps else len(test.raw[n - 1]),
            sha256=None if n in gaps else producers.hashlib.sha256(test.raw[n - 1]).hexdigest(),
            status="gap" if n in gaps else "committed",
        )
        for n, row in enumerate(found["members"], 1)
    ]
    old = state["inputs"].get(key)
    previous = repo.dataset(old) if old else None
    generation = digest([key, digest(found), objects, old])
    directory = repo.path / "work" / generation
    (directory / "sources").mkdir(parents=True)
    for n in range(1, count + 1):
        if n not in gaps:
            (directory / f"sources/{n}.pcap").write_bytes(test.raw[n - 1])
    if previous:
        shutil.copytree(previous["directory"] / "ledger", directory / "ledger")
    seal(directory / "chain.json", found)
    chain = (directory / "chain.json", directory / "ledger")

    def call(binary, operation, *args, **options):
        # Those versions published a view of the search documents and pinned it.
        args = [arg for arg in args if arg != "--committed"]
        view = workspace.native(binary, operation, *args, **options)
        if operation != "ingest":
            return view
        pin = [view["visibility_sequence"], view["projection_manifest_sha256"]]
        manifest = workspace.native(
            "pcap-search",
            "manifest",
            *chain,
            directory / "catalog",
            "--pin",
            *pin,
            *producers.SEARCH_FLAGS,
        )
        return dict(pin=pin, manifest=manifest)

    made = producers.advance(call, directory, chain[0], objects, previous)
    rows = [
        dict(entry=entry, declared=row, sha256=item["sha256"])
        for entry, row, item in zip(
            made["manifest"]["members"], found["members"], objects, strict=True
        )
    ]
    header = producers.check_members(directory, dict(HEADER), rows)
    data = dict(
        entry=snapshots.chain_entry(header, made["manifest"]),
        objects=objects,
        projection=made["manifest"],
        pin=made["pin"],
        runs={
            str(row["entry"]["member"]): "ledger/prepared/" + row["entry"]["receipt_sha256"]
            for row in rows
        },
        declaration=digest(found),
        generation=generation,
    )
    hashed = [directory / "chain.json", *census(directory / "ledger").files]
    data["dependencies"] = {
        path.relative_to(directory).as_posix(): repo.file_hash(path) for path in hashed
    }
    version = digest(data)
    (repo.path / "datasets" / version).mkdir()
    seal(repo.path / "datasets" / version / "descriptor.json", data)
    state["inputs"][key] = version
    repo.commit(state)
    return test.site.call("refresh", {})["snapshot"]


class Removal(Rotation):
    def space(self):
        return sum(len(raw) for name, raw in self.durable().items() if name.startswith("work/"))

    def test_a_rotation_can_be_given_up_and_taken_up_again(self):
        self.supply(1, 2, 3, 4)
        pins = {n: self.add(n) for n in (1, 2, 3)}
        (self.site.sources / "other.pcap").write_bytes(self.raw[4])
        self.site.call("import", dict(path="other.pcap"))
        answers = self.answers(pins[1])
        key = rotation.key(HEADER)
        call = self.site.call
        self.assertEqual(call("remove-inputs", dict(inputs=[key]))["removed"], [key])
        with self.assertRaisesRegex(Problem, "input_missing"):
            call("remove-inputs", dict(inputs=[key]))
        # Snapshots keep what they have, and a new one goes on without the rotation.
        self.assertEqual(self.answers(pins[1]), answers)
        call("refresh", {})
        full = self.space()
        self.assertEqual(len(list((self.repo.path / "work").iterdir())), 2)
        call("discard-snapshots", dict(snapshots=[pins[2], pins[3]]))
        self.assertLess(self.space(), 0.7 * full)
        self.assertEqual(self.answers(pins[1], self.reopened().call), answers)
        self.intact()
        # The rotation goes on from the version that is left, beside the other capture.
        self.assertEqual(len(self.answers(self.add(4))[1]), 80 + 20)
        self.assertEqual(self.answers(pins[1]), answers)
        self.intact()
        call("remove-inputs", dict(inputs=[key]))
        current = call("refresh", {})["snapshot"]
        rest = [row["snapshot"] for row in call("snapshots", {})["snapshots"]]
        rest.remove(current)
        call("discard-snapshots", dict(snapshots=rest))
        self.assertFalse((self.repo.path / "work" / rotation.place(self.repo, key).name).exists())
        self.store()
        self.intact()

    def test_the_same_files_come_back_without_a_copy(self):
        self.supply(1, 2)
        pin = self.add(2)
        (self.site.sources / "one.pcap").write_bytes(self.raw[2])
        single = self.site.call("import", dict(path="one.pcap"))["input"]
        both = self.site.call("refresh", {})["snapshot"]
        before = self.space()
        self.site.call("remove-inputs", dict(inputs=[single, rotation.key(HEADER)]))
        for path in ("one.pcap", "chain.json"):
            self.assertTrue(self.site.call("import", dict(path=path))["changed"])
            self.assertFalse(self.site.call("import", dict(path=path))["changed"])
        self.assertEqual(self.site.call("refresh", {})["snapshot"], both)
        self.assertEqual(self.space(), before)
        self.assertEqual(len(self.answers(pin)[1]), 40)
        self.intact()


class EarlierLayout(Rotation):
    def test_a_rotation_of_an_earlier_version_goes_on_in_one_store(self):
        for gaps in ((), (2,)):
            with self.subTest(gaps=gaps):
                self.setUp()
                old = {n: earlier_layout(self, n, gaps[: n - 1]) for n in (1, 2)}
                expected = {pin: self.answers(pin) for pin in old.values()}
                before = self.lasting()
                self.assertEqual(len(list((self.repo.path / "work").iterdir())), 2)
                self.supply(*range(1, 5))
                # The same files again, even if the recorder removed some, change nothing.
                (self.site.sources / "1.pcap").unlink()
                self.declare(2)
                request = dict(path="chain.json", **(dict(gaps=[2]) if gaps else {}))
                if gaps:
                    (self.site.sources / "2.pcap").unlink()
                self.assertFalse(self.site.call("import", request)["changed"])
                self.supply(2)
                for n in (3, 4):
                    pin = self.add(n)
                    self.assertEqual(len(self.answers(pin)[1]), 20 * n)
                    self.assertEqual(len(list((self.repo.path / "work").iterdir())), 3)
                fresh = self.reopened().call
                self.assertEqual({p: self.answers(p, fresh) for p in expected}, expected)
                self.assertLessEqual(before.items(), self.lasting().items())
                self.intact()
                # Without the old snapshots their directories go, and only those.
                self.site.call("discard-snapshots", dict(snapshots=list(old.values())))
                self.store()
                self.assertEqual(len(self.answers(pin)[1]), 80)
                self.intact()

    def test_an_unfinished_move_is_taken_back(self):
        pin = earlier_layout(self, 2)
        before, answers = self.durable(), self.answers(pin)
        self.supply(3)
        self.declare(3)
        with patch.object(rotation, "_append", side_effect=OSError("stopped")):
            self.refused("workspace_io")
        self.assertEqual(self.durable(), before)
        source = next((self.repo.path / "work").glob("*/sources/1.pcap"))
        good = source.read_bytes()
        source.write_bytes(good[:-1] + b"?")
        self.refused("input_damaged")
        source.write_bytes(good)
        self.assertEqual(self.durable(), before)
        self.assertEqual(self.answers(pin), answers)
        self.assertEqual(len(self.answers(self.add(3))[1]), 60)


if __name__ == "__main__":
    unittest.main()
