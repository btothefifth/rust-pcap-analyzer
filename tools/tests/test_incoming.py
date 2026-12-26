"""Somebody who can write in a shared folder changes it while the program reads from there."""

import os
import socket
import subprocess
import sys
import tempfile
import threading
import time
import unittest
from contextlib import contextmanager
from pathlib import Path
from types import SimpleNamespace
from unittest.mock import patch

from tools.desktop import backup, event_archive, store
from tools.desktop.investigation import archive, case_operations, integrity, recorder
from tools.desktop.investigation.casefile import checksum
from tools.desktop.investigation.common import canonical, digest
from tools.desktop.server import Manager
from tools.desktop.storage import census
from tools.evidence import incoming
from tools.evidence.common import InvalidEvidence
from tools.evidence.incoming import Incoming, received
from tools.tests import ROOT, test_live, test_workspace_live
from tools.tests.captures import Plant, Site, register_map
from tools.tests.external import conn, json_log
from tools.tests.native import binary, require_binary
from tools.tests.test_follow import described
from tools.tests.test_rotation_store import declaration

WAYS = ("pipe", "link", "folder")
SOON = 1.5
_watching = None


def _hook(event, args):
    if _watching is not None:
        _watching(event, args)


def opens(name):
    """Python is about to open a file of this name."""

    def moment(event, args):
        if event != "open" or not isinstance(args[0], (str, Path)):
            return False
        return os.fspath(args[0]).rpartition("/")[2] == name

    return moment


def starts(word):
    """A program is about to start with this argument."""
    return lambda event, args: event == "subprocess.Popen" and word in args[1]


@contextmanager
def swapped(path, other, way, moment=None):
    """Put a pipe or a link in the place of `path`, or a link in the place of its folder.

    That happens once, at the `moment`: each path was checked by then. A hook of the
    interpreter cannot be taken away again, so it stays and does nothing afterwards."""
    global _watching
    swap = SimpleNamespace(done=False, waited=False)
    moment = moment or opens(path.name)
    over = threading.Event()
    helpers = []

    def release():
        """A program that waits at the pipe gets its end here, and the test goes on. One that
        does not wait has closed the pipe long before."""
        if over.wait(SOON):
            return
        while not over.wait(0.1):
            try:
                os.close(os.open(path, os.O_WRONLY | os.O_NONBLOCK))
            except OSError:
                continue
            swap.waited = True

    def watch(event, args):
        if swap.done or not moment(event, args):
            return
        swap.done = True
        if way == "folder":
            path.parent.rename(path.parent.with_name("moved"))
            path.parent.symlink_to(other.parent)
            return
        path.rename(path.with_name(path.name + ".moved"))
        if way == "link":
            path.symlink_to(other)
            return
        os.mkfifo(path)
        helpers.append(threading.Thread(target=release))
        helpers[0].start()

    if swapped.hook is None:
        swapped.hook = sys.addaudithook(_hook) or True
    _watching = watch
    try:
        yield swap
    finally:
        _watching = None
        over.set()
        for helper in helpers:
            helper.join()


swapped.hook = None


def capture(server):
    return Plant().connect("a", server=server).read("a").pcap()


INSIDE, OUTSIDE = capture("192.0.2.2"), capture("198.51.100.9")


def fill(folder, files):
    for name, raw in files.items():
        (folder / name).parent.mkdir(parents=True, exist_ok=True)
        (folder / name).write_bytes(raw)


def stored(site):
    """The digests of the captures that a workspace has, or None."""
    repo = site.workspace.repo
    return {
        item["sha256"]
        for data in integrity.datasets(repo, repo.load())
        for item, _ in integrity.objects(data)
    } or None


@unittest.skipUnless(hasattr(os, "mkfifo"), "needs named pipes")
class Swaps(unittest.TestCase):
    """What lies outside the capture root is never read, and nobody waits at a pipe."""

    def attack(self, read, name, inside, outside, expected, *, captures=None, moment=None):
        """`read` gives what it took from `captures/shared`. A swap changes nothing in that, or
        it makes the program refuse."""
        for way in (None, *WAYS):
            with self.subTest(name=name, way=way):
                site = Site(self, captures or {})
                shared, elsewhere = site.sources / "shared", site.root / "elsewhere"
                fill(shared, inside)
                fill(elsewhere, outside)
                if way is None:
                    self.assertEqual(read(site), expected)
                    continue
                with swapped(shared / name, elsewhere / name, way, moment) as swap:
                    try:
                        found = read(site)
                    except (OSError, ValueError):
                        found = None
                self.assertTrue(swap.done, "the file was not opened")
                self.assertFalse(swap.waited, "somebody waited at the pipe")
                self.assertIn(found, (None, expected))

    def test_a_capture(self):
        def read(site):
            site.call("import", dict(path="shared/test.pcap"))
            return stored(site)

        files = [{"test.pcap": raw} for raw in (INSIDE, OUTSIDE)]
        self.attack(read, "test.pcap", *files, {checksum(INSIDE)})

    def test_a_member_of_a_rotation_and_its_list(self):
        def read(site):
            site.call("import", dict(path="shared/chain.json"))
            return stored(site)

        chain = canonical(declaration(1))
        files = [{"chain.json": chain, "1.pcap": raw} for raw in (INSIDE, OUTSIDE)]
        self.attack(read, "1.pcap", *files, {checksum(INSIDE)})
        # Here the list outside wants another capture, which is there too.
        files[0]["chain.json"] = canonical(declaration(1, **{"1": checksum(INSIDE)}))
        files[1]["chain.json"] = canonical(declaration(1, **{"1": checksum(OUTSIDE)}))
        self.attack(read, "chain.json", *files, {checksum(INSIDE)})

    def recording(self, data):
        """The files of a finished live recording."""
        root = Path(tempfile.mkdtemp(dir=self.enterContext(tempfile.TemporaryDirectory())))
        provider = root / "dumpcap"
        provider.write_text(f"#!{sys.executable}\n" + test_live.PROVIDER)
        provider.chmod(0o700)
        made = SimpleNamespace(
            root=root, directory=root / "made", product=require_binary(self, "pcap-product")
        )
        test_workspace_live.WorkspaceLive.record(made, data)
        return {"morning/" + path.name: path.read_bytes() for path in made.directory.iterdir()}

    def test_a_live_recording(self):
        def read(site):
            site.call("import", dict(path="shared/morning"))
            return stored(site)

        files = [
            self.recording(test_live.fixture()),
            self.recording(test_live.fixture(counters=((4, 7), (5, 3)))),
        ]
        expected = {checksum(files[0]["morning/capture.pcapng"])}
        self.assertNotEqual(expected, {checksum(files[1]["morning/capture.pcapng"])})
        for name in ("receipt.json", "capture.pcapng", "events.ndjson"):
            self.attack(read, "morning/" + name, *files, expected)

    def test_a_recorder(self):
        def step(site):
            site.workspace.follow(dict(path="shared/recorder.json"))
            return stored(site)

        name = "trace_00001.pcap"
        description = canonical(described())
        files = [{"recorder.json": description, name: raw} for raw in (INSIDE, OUTSIDE)]
        self.attack(step, name, *files, {checksum(INSIDE)})
        # The program that looks through the capture opens it later than this one.
        self.attack(step, name, *files, {checksum(INSIDE)}, moment=starts("survey"))

        files = [{"recorder.json": canonical(described(recording=n))} for n in ("in", "out")]
        self.attack(
            lambda site: recorder.load(site.sources, "shared/recorder.json").recording,
            "recorder.json",
            *files,
            "in",
        )

        # The checksum of the recorder is wrong, and the one outside is right.
        sums = dict(zip(("in", "out"), ("0" * 64, checksum(INSIDE)), strict=True))
        files = [
            {
                "recorder.json": canonical(described(sealed="sha256")),
                name: INSIDE,
                name + ".sha256": f"{value}  {name}\n".encode(),
            }
            for value in sums.values()
        ]
        self.attack(step, name + ".sha256", *files, None)

    def test_a_register_map(self):
        def read(site):
            made = site.call("refresh", dict(register_map="shared/map.json"))
            return made["analysis"]["maps"][0]["sha256"]

        files = [{"map.json": canonical(register_map(version=v))} for v in ("in", "out")]
        self.attack(
            read,
            "map.json",
            *files,
            checksum(files[0]["map.json"]),
            captures={("a.pcap", "tap"): INSIDE},
        )

    def test_an_attachment_of_a_case(self):
        def read(site):
            (row,) = site.call("query", dict(snapshot=site.pin))["sessions"]
            bundles = site.call("open", dict(snapshot=site.pin, link=row["link"]))["bundles"]
            selection = dict(
                link=row["link"],
                bundle_sha256=bundles[-1]["bundle_sha256"],
                attachments=dict(annotations=["shared/labels.json"]),
            )
            request = dict(snapshot=site.pin, selections=[selection], include_raw_bytes=True)
            saved = site.call("case-export", request)["manifest_sha256"]
            raw = (site.workspace.repo.path / "cases" / f"{saved}.zip").read_bytes()
            return {v for name, v in archive.decode(raw).items() if "/attachments/" in name}

        files = [{"labels.json": b'{"revision":"%s"}' % name} for name in (b"in", b"out")]
        self.attack(
            read,
            "labels.json",
            *files,
            {files[0]["labels.json"]},
            captures={("a.pcap", "tap"): INSIDE},
        )

    def test_a_case_and_the_captures_it_refers_to(self):
        cases = []
        for raw in (INSIDE, OUTSIDE):
            site = Site(self, {("a.pcap", "tap"): raw})
            (row,) = site.call("query", dict(snapshot=site.pin))["sessions"]
            bundles = site.call("open", dict(snapshot=site.pin, link=row["link"]))["bundles"]
            selection = dict(link=row["link"], bundle_sha256=bundles[-1]["bundle_sha256"])
            request = dict(snapshot=site.pin, selections=[selection], include_raw_bytes=True)
            key = site.call("case-export", request)["manifest_sha256"]
            cases.append((key, (site.workspace.repo.path / f"cases/{key}.zip").read_bytes()))
        self.attack(
            lambda site: site.call("case-import", dict(path="shared/a.zip"))["manifest_sha256"],
            "a.zip",
            *({"a.zip": raw} for _, raw in cases),
            cases[0][0],
        )

        def source(site):
            item = dict(store="local", key="a.pcap", version="v1")
            return case_operations._sources(site.sources, {digest(item): "shared/a.pcap"})(item)

        self.attack(source, "a.pcap", {"a.pcap": INSIDE}, {"a.pcap": OUTSIDE}, INSIDE)

    def test_the_log_of_another_program(self):
        def read(site):
            request = dict(path="shared/conn.log", system="zeek", capture_point="tap")
            return site.call("import-observations", dict(request, snapshot=site.pin))["records"]

        rows = [conn(f"C{n}", 42000, n) for n in range(2)]
        files = [{"conn.log": json_log(rows[:count])} for count in (1, 2)]
        self.attack(read, "conn.log", *files, 1, captures={("a.pcap", "tap"): INSIDE})

    def test_a_backup_to_restore(self):
        site = Site(self, {("a.pcap", "tap"): INSIDE})
        site.workspace.close()
        root, note = site.workspace.repo.path.parent, "investigation/quarantine/note"

        def files(root):
            found = (Path(path) for path in census(root).files)
            return {path.relative_to(root).as_posix(): path.read_bytes() for path in found}

        def restored(name):
            def read(site):
                copy = site.root / "copy"
                backup.transfer(site.sources / "shared", copy, binary().parent)
                return (copy / name).read_bytes()

            return read

        # Nothing in the workspace says what is in this one.
        fill(root, {note: b"in"})
        inside = files(root)
        self.attack(restored(note), note, inside, inside | {note: b"out"}, b"in")

        # An earlier state of the same workspace is whole too.
        site = Site(self, {("a.pcap", "tap"): INSIDE})
        root, current = site.workspace.repo.path.parent, "investigation/current"
        earlier = {current: site.workspace.repo.pointer.read_bytes()}
        fill(site.sources, {"b.pcap": OUTSIDE})
        site.call("import", dict(path="b.pcap", capture_point="tap"))
        site.workspace.close()
        inside = files(root)
        self.assertNotEqual(inside[current], earlier[current])
        self.attack(restored(current), current, inside, inside | earlier, inside[current])

    def test_a_capture_of_the_desktop(self):
        def finished(site):
            manager = Manager(site.sources, site.root / "desktop")
            self.addCleanup(manager.close)
            job = manager.start("shared/test.pcap", "container", "it-light")["id"]
            manager.children[job].wait(timeout=30)
            return manager, job

        def read(site):
            manager, job = finished(site)
            return manager.status(job).get("source_sha256")

        files = [{"test.pcap": raw} for raw in (INSIDE, OUTSIDE)]
        # The worker opens the capture after this program looked at it.
        moment = starts("tools.desktop.worker")
        self.attack(read, "test.pcap", *files, checksum(INSIDE), moment=moment)

        def armed(event, args):
            return armed.now and opens("test.pcap")(event, args)

        def packet(site):
            armed.now = False
            manager, job = finished(site)
            armed.now = True
            target = store.ArchiveTarget(event_archive.current(manager.path(job)), manager.archives)
            return store.packet_bytes(target, manager.source(job), "1")["hex"]

        self.attack(packet, "test.pcap", *files, INSIDE[40:][:54].hex(), moment=armed)


@unittest.skipUnless(hasattr(os, "mkfifo"), "needs named pipes")
class Opening(unittest.TestCase):
    def setUp(self):
        self.top = Path(self.enterContext(tempfile.TemporaryDirectory()))
        self.root = self.top / "root"
        fill(self.root, {"a/b/file": b"inside"})
        fill(self.top, {"other/b/file": b"outside", "other/file": b"outside"})

    def refused(self, reason, name):
        with self.assertRaisesRegex(InvalidEvidence, reason):
            Incoming(self.root, name).open()

    def both(self):
        """With `openat`, and as on a system that has none."""
        for openat in (True, False):
            with self.subTest(openat=openat), patch.object(incoming, "_OPENAT", openat):
                yield

    def test_a_name_leads_to_one_file_below_the_root(self):
        self.assertTrue(incoming._OPENAT)
        for _ in self.both():
            with Incoming(self.root, "a/b/file").open() as stream:
                self.assertEqual(stream.read(), b"inside")
            wrong = ("", ".", "..", "a/../a/b/file", "/etc/passwd", "a//b", "a/b/", "a\\b", "C:x")
            for name in (*wrong, "a/b\0", 7, b"a", "\ud800"):
                self.refused("path below", name)
            with self.assertRaises(FileNotFoundError):
                Incoming(self.root, "a/none/file").open()
            with self.assertRaises(NotADirectoryError):
                Incoming(self.root, "a/b/file/c").open()

    def test_no_link_is_followed_below_the_root(self):
        (self.root / "file").symlink_to(self.top / "other/file")
        (self.root / "near").symlink_to("a/b/file")
        (self.root / "lost").symlink_to("nowhere")
        (self.root / "c").symlink_to(self.top / "other")
        (self.root / "a/d").symlink_to("b")
        for _ in self.both():
            for name in ("file", "near", "lost", "c/b/file", "c/file", "a/d/file", "c"):
                self.refused("link", name)
                with self.assertRaises(InvalidEvidence):
                    Incoming(self.root, name).is_file()
            with self.assertRaises(InvalidEvidence), Incoming(self.root, "c").scandir():
                self.fail("the link was followed")
            # The folder that the operator chose can be one.
            chosen = self.top / "chosen"
            chosen.unlink(missing_ok=True)
            chosen.symlink_to(self.root)
            with Incoming(chosen, "a/b/file").open() as stream:
                self.assertEqual(stream.read(), b"inside")
            with Incoming(chosen, "a").scandir() as entries:
                self.assertEqual({entry.name for entry in entries}, {"b", "d"})

    def test_only_a_regular_file_is_opened_and_nobody_waits(self):
        os.mkfifo(self.root / "pipe")
        with socket.socket(socket.AF_UNIX) as local:
            local.bind(os.path.relpath(self.root / "socket"))
            for _ in self.both():
                started = time.monotonic()
                for name in ("pipe", "socket", "a"):
                    self.assertFalse(Incoming(self.root, name).is_file())
                    self.refused("regular file", name)
                self.assertLess(time.monotonic() - started, 5)

    def test_a_folder_that_is_swapped_on_the_way(self):
        for name in ("a", "b"):
            with self.subTest(name=name):
                fill(self.root, {f"swap-{name}/a/b/file": b"inside"})
                place = self.root / f"swap-{name}" / ("a" if name == "a" else "a/b")
                with swapped(place, self.top / "other", "link") as swap:
                    self.refused("link", f"swap-{name}/a/b/file")
                self.assertTrue(swap.done)

    def test_a_file_that_is_swapped_without_openat(self):
        with patch.object(incoming, "_OPENAT", False):
            for way in WAYS:
                with self.subTest(way=way):
                    fill(self.root, {way + "/file": b"inside"})
                    path = self.root / way / "file"
                    with swapped(path, self.top / "other/file", way) as swap:
                        self.refused("link|regular", way + "/file")
                    self.assertTrue(swap.done)
                    self.assertFalse(swap.waited)

    def test_an_open_file_stays_the_same_one(self):
        path = self.root / "a/b/file"
        with Incoming(self.root, "a/b/file").held() as file:
            path.unlink()
            path.symlink_to(self.top / "other/file")
            with file.open() as one, file.open() as two:
                self.assertEqual((one.read(2), two.read()), (b"in", b"inside"))
            self.assertEqual(file.stat().st_size, len(b"inside"))
            # Another program reads it through the descriptor that it gets.
            command = ["cat", os.fspath(file)]
            shown = subprocess.run(command, capture_output=True, pass_fds=file.fds, check=True)
            self.assertEqual(shown.stdout, b"inside")
            # Without that it finds none.
            shown = subprocess.run(command, capture_output=True, check=False)
            self.assertEqual((shown.returncode, shown.stdout), (1, b""))
            code = (
                "import sys; from tools.evidence.incoming import received\n"
                "with received(*sys.argv[1:]) as f, f.open() as s: print(f.name, s.read())"
            )
            command = [sys.executable, "-B", "-c", code, os.fspath(file), file.name]
            shown = subprocess.run(
                command, capture_output=True, pass_fds=file.fds, check=True, cwd=ROOT
            )
            self.assertEqual(shown.stdout, b"file b'inside'\n")
        with self.assertRaises(FileNotFoundError), received("/proc/self/fd/9999"):
            self.fail("this file was not passed on")

    def test_a_system_that_cannot_pass_an_open_file(self):
        """There another program gets the path. A file that is opened again has to be the same."""
        way = Incoming(self.root, "a/b/file")
        with patch.object(Path, "exists", return_value=False), way.held() as file:
            self.assertEqual((file.fds, os.fspath(file)), ((), str(self.root / "a/b/file")))
            with file.open() as stream:
                self.assertEqual(stream.read(), b"inside")
            (self.root / "a/b/file").rename(self.top / "first")
            fill(self.root, {"a/b/file": b"another"})
            with self.assertRaises(InvalidEvidence):
                file.open()

    def test_a_system_without_these_flags_can_still_import_it(self):
        code = """
import os, sys
for flag in ("O_NOFOLLOW", "O_DIRECTORY", "O_NONBLOCK", "O_CLOEXEC", "O_NOCTTY", "O_PATH"):
    delattr(os, flag)
os.supports_dir_fd = os.supports_follow_symlinks = set()
from tools.evidence.incoming import Incoming
with Incoming(sys.argv[1], "a/b/file").open() as stream:
    print(stream.read())
"""
        shown = subprocess.run(
            [sys.executable, "-B", "-c", code, self.root],
            capture_output=True,
            check=False,
            cwd=ROOT,
        )
        self.assertEqual((shown.stdout, shown.stderr), (b"b'inside'\n", b""))


if __name__ == "__main__":
    unittest.main()
