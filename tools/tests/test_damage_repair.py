"""What a repair finds, what it leaves as it is and why, and what an import does beside damage."""

import errno
import os
import unittest
from pathlib import Path
from unittest.mock import patch

from tools.desktop.investigation import recorder, repair
from tools.desktop.investigation.common import Problem, canonical
from tools.evidence.incoming import Incoming
from tools.tests.test_damage import POSIX, Damaged, flip
from tools.tests.test_follow import Following
from tools.tests.test_rotation_store import declaration, recorded

POSIX_ROOT = hasattr(os, "geteuid") and os.geteuid() == 0


@POSIX
class Moved(Following):
    """The files of a recorder have names of their own, also after somebody moved them."""

    count = 4

    def setUp(self):
        super().setUp()
        self.describe(files_per_input=3)
        self.write(1, 2, 3, 4)
        report = self.drain()[0]
        self.key = report["inputs"][0]
        version = self.repo.load()["inputs"][self.key]
        self.stored = self.repo.described(version)["directory"] / "sources/2.pcap"
        self.good = self.stored.read_bytes()
        self.archive = self.site.sources / "archive"

    def repaired(self, path, *left):
        self.stored.write_bytes(self.good[:-1] + b"x")
        before = files_of(self.site.sources)
        found = self.site.call("repair-input", dict(input=self.key, path=path))
        self.assertEqual([row["why"] for row in found["left"]], [*left])
        self.assertEqual(files_of(self.site.sources), before)
        if not left:
            self.assertEqual(self.stored.read_bytes(), self.good)

    def test_wherever_they_are_now(self):
        self.folder.rename(self.archive)
        self.repaired("archive")
        self.repaired("archive/recorder.json")
        self.repaired("archive/trace_00002.pcap")
        # The description can be elsewhere, or have gone. The names are still those they had.
        (self.archive / "recorder.json").unlink()
        self.repaired("archive")

    def test_another_name_for_the_same_number(self):
        self.folder.rename(self.archive)
        for path in sorted(self.archive.glob("trace_*.pcap")):
            path.rename(path.with_name(path.name.replace("trace_000", "trace_")))
        self.repaired("archive")
        self.repaired("archive/recorder.json")
        # A file is what it says, whatever it is called.
        (self.archive / "trace_02.pcap").rename(self.archive / "any name")
        self.repaired("archive/any name")
        self.repaired("archive", "original_missing")

    def test_a_description_that_names_another_folder(self):
        self.folder.rename(self.archive)
        (self.archive / "recorder.json").unlink()
        place = self.site.sources / "about"
        place.mkdir()
        self.folder = place
        self.describe(folder="archive", files_per_input=3)
        self.repaired("about/recorder.json")
        self.repaired("about")

    def test_only_the_digest_decides(self):
        self.folder.rename(self.archive)
        path = self.archive / "trace_00002.pcap"
        path.write_bytes(self.good[:-1] + b"y")
        self.repaired("archive", "original_changed")
        self.repaired("archive/trace_00002.pcap", "original_changed")
        self.repaired("archive/trace_00001.pcap", "original_changed")
        self.repaired("nowhere", "original_missing")

    def test_another_file_is_no_changed_original(self):
        """Only the name that the original had says that a file is the original."""
        self.folder.rename(self.archive)
        self.repaired("archive")
        (self.archive / "trace_00002.pcap").rename(self.site.root / "away.pcap")
        for name in ("capture.pcapng", "2.pcap", "trace_2.pcap"):
            path = self.archive / name
            path.write_bytes(self.good[:-1] + b"z")
            with self.subTest(name=name):
                self.repaired("archive", "original_missing")
                # Whoever names it for the one capture that is damaged hears of it.
                self.repaired(f"archive/{name}", "original_changed")
            path.unlink()

    def test_a_folder_with_very_many_files_is_read_once(self):
        self.folder.rename(self.archive)
        for n in range(1, 4):
            (self.archive / f"trace_0000{n}.pcap").rename(self.archive / f"trace_0{n}.pcap")
        stored = [self.stored.with_name(f"{n}.pcap") for n in (1, 2, 3)]
        good = [path.read_bytes() for path in stored]
        real, looked = Incoming.scandir, []

        def scandir(folder):
            looked.append(folder.names)
            return real(folder)

        for path in ("archive", "archive/recorder.json"):
            for stand in stored:
                stand.unlink()
            with self.subTest(path=path), patch.object(Incoming, "scandir", scandir):
                del looked[:]
                found = self.site.call("repair-input", dict(input=self.key, path=path))
            self.assertEqual((found["state"], found["restored_count"]), ("intact", 3))
            self.assertEqual([stand.read_bytes() for stand in stored], good)
            self.assertEqual(looked, [("archive",)])

    def test_looking_through_a_folder_can_be_stopped_and_has_a_limit(self):
        self.folder.rename(self.archive)
        (self.archive / "trace_00002.pcap").rename(self.archive / "trace_02.pcap")
        with patch.object(recorder, "MAX_FILES", 3):
            self.repaired("archive", "recorder_files")
        self.repaired("archive")
        self.stored.write_bytes(self.good[:-1] + b"x")
        flag, real, seen = self.site.workspace.native.flag, recorder.Names.place, []

        def place(names, name):
            seen.append(name)
            if len(seen) == 2:
                flag.set()
            return real(names, name)

        with patch.object(recorder.Names, "place", place):
            with self.assertRaises(Problem) as caught:
                self.site.call("repair-input", dict(input=self.key, path="archive"))
        self.assertEqual(caught.exception.code, "import_cancelled")
        self.assertEqual(len(seen), 2)
        self.repaired("archive")


def files_of(root):
    return {p.relative_to(root): p.read_bytes() for p in sorted(root.rglob("*")) if p.is_file()}


@POSIX
class Reasons(Damaged):
    """Each file that a repair leaves has the reason that is true."""

    def row(self, call, key):
        return next(row for row in call("status", {})["inputs"] if row["input"] == key)

    def test_the_disk_of_the_workspace_is_full(self):
        workspace = self.fresh()
        path = self.files(workspace.repo, self.d)["capture"][0]
        path.unlink()
        real = Path.open

        def full(self, *args, **options):
            stream = real(self, *args, **options)
            if "repair" in self.parts and args == ("xb",):
                return Full(stream)
            return stream

        with patch.object(Path, "open", full), self.assertRaises(Problem) as caught:
            workspace.call("repair-input", dict(input=self.d))
        self.assertEqual(caught.exception.code, "workspace_disk_budget")
        self.assertEqual(self.row(workspace.call, self.d)["state"], "missing")
        self.assertFalse((workspace.repo.path / "repair").exists())
        found = workspace.call("repair-input", dict(input=self.d))
        self.assertEqual((found["state"], found["left"]), ("intact", []))

    @unittest.skipIf(POSIX_ROOT, "this user may read everything")
    def test_files_that_nobody_may_read(self):
        for key in (self.d, self.a):
            for name in ("sources", "listed", "sources/file", "ledger", "descriptor", "steps"):
                workspace = self.fresh()
                rows = self.files(workspace.repo, key)
                path = dict(
                    sources=rows["capture"][0].parent,
                    ledger=rows["capture"][0].parent.parent / "ledger",
                    descriptor=rows["descriptor"][0],
                    steps=rows["capture"][0].parent.parent / "steps",
                )
                path["sources/file"] = rows["capture"][0]
                path["listed"] = path["sources"]  # Its names can be read, and nothing else.
                if not path[name].exists():
                    continue
                with self.subTest(key=key[:4], name=name):
                    mode = path[name].stat().st_mode
                    path[name].chmod(0o400 if name == "listed" else 0)
                    try:
                        workspace = self.reopened()
                        row = self.row(workspace.call, key)
                        self.assertEqual(
                            (row["state"], row["reason"], row["action"]),
                            ("unreadable", "no_permission", "check_disk"),
                        )
                        kept = [*self.root.rglob("quarantine/*")]
                        found = workspace.call("repair-input", dict(input=key))
                        self.assertEqual(found["restored"], [])
                        self.assertGreater(found["left_count"], 0)
                        self.assertEqual(
                            {left["why"] for left in found["left"]}, {"check_permissions"}
                        )
                        self.assertEqual(found["left_count"], row["file_count"])
                        self.assertEqual([*self.root.rglob("quarantine/*")], kept)
                        self.assertEqual(self.search(workspace.call)["coverage"], "incomplete")
                    finally:
                        path[name].chmod(mode)
                    self.back(workspace.call)
                workspace.close()

    def test_a_folder_that_somebody_moved_and_linked(self):
        """A repair would fill the disk that it was moved away from, and lose where it is."""
        for key in (self.a, self.d):
            for part in ("", "sources", "ledger"):
                with self.subTest(key=key[:4], part=part):
                    workspace = self.fresh()
                    path = self.place(workspace.repo, key) / part
                    away = self.site.root / "away"
                    path.rename(away)
                    path.symlink_to(away)
                    before = files_of(away)
                    workspace = self.reopened()
                    self.assertEqual(self.row(workspace.call, key)["state"], "corrupt")
                    found = workspace.call("repair-input", dict(input=key))
                    self.assertEqual((found["restored"], found["state"]), ([], "corrupt"))
                    self.assertEqual({r["why"] for r in found["left"]}, {"folder_moved"})
                    self.assertEqual({r["led_to"] for r in found["left"]}, {str(away)})
                    self.assertTrue(path.is_symlink())
                    self.assertEqual(files_of(away), before)
                    path.unlink()
                    away.rename(path)
                    self.back(workspace.call)
                    workspace.close()

    def test_a_link_that_is_put_aside_says_where_it_led(self):
        workspace = self.fresh()
        path = self.files(workspace.repo, self.d)["capture"][0]
        path.unlink()
        path.symlink_to("/somewhere/else.pcap")
        workspace = self.reopened()
        self.assertEqual(workspace.call("repair-input", dict(input=self.d))["left"], [])
        (note,) = (workspace.repo.path / "quarantine").iterdir()
        self.assertEqual(note.suffix, ".link")
        self.assertEqual(note.read_bytes(), b"/somewhere/else.pcap\n")
        self.back(workspace.call)

    def test_a_second_attempt_does_not_begin_from_the_first(self):
        """The first one ran out of space after it had put one file into its place."""
        for key in (self.d, self.a):
            with self.subTest(key=key[:4]):
                workspace = self.fresh()
                rows = self.files(workspace.repo, key)
                flip(rows["capture"][0])
                flip(rows["sessions"][0])
                real, calls = repair._Repair._index, []

                def index(self, names, calls=calls, real=real):
                    calls.append(names)
                    if len(calls) == 1:
                        raise Problem("workspace_disk_budget", "workspace", "free_workspace_space")
                    return real(self, names)

                with patch.object(repair._Repair, "_index", index):
                    found = workspace.call("repair-input", dict(input=key))
                self.assertEqual(len(calls), 2)
                self.assertEqual((found["restored_count"], found["left"]), (2, []))
                self.assertEqual(len(set(found["restored"])), 2)
                self.assertEqual(len([*(workspace.repo.path / "quarantine").iterdir()]), 2)
                self.back(workspace.call)
                workspace.close()

    def test_a_pipe_in_the_place_of_a_capture_is_one_file(self):
        for key in (self.d, self.a):
            workspace = self.fresh()
            path = self.files(workspace.repo, key)["capture"][0]
            path.unlink()
            os.mkfifo(path)
            workspace = self.reopened()
            row = self.row(workspace.call, key)
            self.assertEqual(
                (row["state"], row["reason"], row["file_count"]), ("corrupt", "no_file", 1)
            )
            found = workspace.call("repair-input", dict(input=key))
            self.assertEqual((found["restored_count"], found["left"]), (1, []))
            for aside in (workspace.repo.path / "quarantine").iterdir():
                aside.unlink()  # A copy for the next one cannot have it.
            self.back(workspace.call)
            workspace.close()


class Full:
    """A file on a disk without space."""

    def __init__(self, stream):
        self.stream = stream

    def write(self, chunk):
        raise OSError(errno.ENOSPC, os.strerror(errno.ENOSPC))

    def close(self):
        self.stream.close()


@POSIX
class Beside(Damaged):
    """While one input is damaged nothing is deleted, and the rest goes on."""

    def test_what_a_killed_import_left_is_put_aside(self):
        workspace = self.fresh()
        request = dict(path="c.pcap", capture_point="c")
        key = workspace.call("import", request)["input"]
        generation = self.place(workspace.repo, key).name
        workspace.close()
        workspace = self.fresh()
        flip(self.files(workspace.repo, self.d)["capture"][0])
        left = workspace.repo.path / "work" / generation
        (left / "sources").mkdir(parents=True)
        (left / "sources/0.pcap").write_bytes(b"half")
        self.assertEqual(workspace.call("import", request)["input"], key)
        (aside,) = (workspace.repo.path / "quarantine").iterdir()
        self.assertEqual((aside / "sources/0.pcap").read_bytes(), b"half")
        self.assertEqual(aside.name.partition("-")[0], generation)
        self.goes_on(workspace)

    def test_what_a_killed_step_of_a_rotation_left_is_put_aside(self):
        (self.sources / "4.pcap").write_bytes(recorded(4)[3])
        for name in ("sources/4.pcap", "steps/000004.json", "ledger/runs/other"):
            with self.subTest(name=name):
                (self.sources / "chain.json").write_bytes(canonical(declaration(4)))
                workspace = self.fresh()
                flip(self.files(workspace.repo, self.d)["capture"][0])
                left = self.place(workspace.repo, self.a) / name
                left.write_bytes(b"half")
                self.assertEqual(workspace.call("import", dict(path="chain.json"))["input"], self.a)
                (aside,) = (workspace.repo.path / "quarantine").iterdir()
                self.assertEqual(aside.read_bytes(), b"half")
                self.assertEqual(aside.name.rpartition("-")[0], left.name)
                pin = workspace.call("refresh", {})["snapshot"]
                rows = workspace.call("query", dict(snapshot=pin, input=self.a))["sessions"]
                self.assertEqual(len(rows), 2)
                workspace.close()

    def test_the_list_of_sessions_has_all_of_them_after_a_repair(self):
        workspace = self.fresh()
        call, request = workspace.call, dict(snapshot=self.pin)
        whole = call("search-sessions", request)
        self.assertEqual(len(whole["rows"]), 4)
        flip(self.files(workspace.repo, self.d)["sessions"][0])
        lacking = call("search-sessions", request)
        self.assertEqual(len(lacking["rows"]), 3)
        self.assertEqual([r["input"] for r in lacking["damaged_inputs"]], [self.d])
        call("repair-input", dict(input=self.d))
        self.assertEqual(call("search-sessions", request), whole)


if __name__ == "__main__":
    unittest.main()
