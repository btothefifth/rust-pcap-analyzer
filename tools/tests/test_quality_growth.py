"""The quality view of a growing rotation reads only new files and says the same as a full pass."""

import threading
from unittest.mock import patch

from tools.desktop.investigation import quality, quality_frames
from tools.desktop.investigation.common import MAX_SOURCE, Problem, canonical, digest
from tools.desktop.investigation.quality_headers import Pass
from tools.tests.captures import SECOND, Plant
from tools.tests.test_rotation_store import Rotation

OPTIONS = dict(
    source_bytes=MAX_SOURCE, bin_ns=SECOND, max_bins=4096, max_scopes=4096, automatic=True
)


def recorded():
    """Connections that go on, end, begin and stand still, and a clock that jumps."""
    plant = Plant().connect("a", client="192.0.2.10").connect("b", client="192.0.2.11")
    files = []

    def close():
        files.append(plant.pcap())
        plant.records = []

    for n in range(3):
        for i in range(4):
            plant.at(10 * n + i).read("ab"[i % 2], 100 + i, i)
        close()
    plant.at(400).close("a")
    plant.connect("c", client="192.0.2.12").read("c", 7, 7)
    close()
    plant.at(395).read("b", 1, 1)
    plant.send("c", 0, b"\x00\x01\x00\x00\x00\x06\x01\x03", snap=60)
    close()
    close()  # A file without packets.
    plant.at(9000).read("b", 2, 2)
    plant.close("b")
    close()
    plant.at(9100).close("c")
    close()
    return files


def outcome(call):
    try:
        return canonical(call())
    except Problem as error:
        return error.as_dict()


class QualityGrowth(Rotation):
    count = 8

    def setUp(self):
        with patch("tools.tests.test_rotation_store.recorded", lambda _: recorded()):
            super().setUp()
        self.data = []
        self.flag = threading.Event()

    def grow(self, *, gap=None):
        for n in range(1, self.count + 1):
            if n != gap:
                self.supply(n)
            pin = self.add(n, gaps=[gap] if gap and n >= gap else ())
            _, inputs = self.repo.open_snapshot(self.repo.load(), pin)
            self.data += inputs.values()

    def compare(self, **changed):
        """Every version in turn. Return how many of them had a view."""
        options = OPTIONS | changed
        passes, seen = quality.Passes(), []
        for data in self.data:
            seen.append(outcome(lambda d=data: passes.frames(d, self.flag, **options)))
            full = outcome(lambda d=data: quality_frames.build(d, flag=self.flag, **options))
            self.assertEqual(seen[-1], full, (len(seen), changed))
        # Continuing a pass must not change what it gave before.
        for data, before in zip(self.data, seen, strict=True):
            again = outcome(lambda d=data: passes.frames(d, self.flag, **options))
            self.assertEqual(again, before)
        return sum(isinstance(view, bytes) for view in seen)

    def test_the_view_does_not_depend_on_how_the_rotation_grew(self):
        self.grow()
        self.assertEqual(self.compare(), 8)
        # Wider bins take over at some file, and at last none is wide enough.
        self.assertEqual([self.compare(max_bins=n) for n in (1, 2, 5)], [6, 8, 8])
        self.assertEqual(self.compare(max_bins=10, automatic=False), 2)
        # The connection that goes on over the jump of the clock is one and not two.
        self.assertEqual(self.compare(max_scopes=11), 6)
        self.assertEqual(self.compare(source_bytes=600), 3)
        partly = 0
        for size in range(16000, 60000, 1500):
            # Also where only the rows about the ends of the sessions are too much.
            with patch.object(quality_frames, "MAX_DOC", size):
                partly += 0 < self.compare() < 8
        self.assertGreater(partly, 3)

    def test_a_missing_file_and_its_repair_are_read_again(self):
        self.grow(gap=4)
        self.compare()
        self.supply(4)
        pin = self.add(self.count)
        _, inputs = self.repo.open_snapshot(self.repo.load(), pin)
        self.data += inputs.values()
        self.assertEqual(self.compare(), 9)

    def test_only_new_files_are_read(self):
        self.grow()
        passes, read = quality.Passes(), []
        original = Pass.frames

        def frames(scan, path, *rest):
            read.append(int(path.stem))
            return original(scan, path, *rest)

        with patch.object(Pass, "frames", frames):
            for n in (1, 2, 5, 8):
                passes.frames(self.data[n - 1], self.flag, **OPTIONS)
            self.assertEqual(read, list(range(1, 9)))
            # An older version after a newer one, and a stored file that has changed.
            passes.frames(self.data[4], self.flag, **OPTIONS)
            self.assertEqual(len(read), 8)
            read.clear()
            passes = quality.Passes()
            passes.frames(self.data[6], self.flag, **OPTIONS)
            passes.frames(self.data[3], self.flag, **OPTIONS)
            self.assertEqual(read, [*range(1, 8), *range(1, 5)])
            with patch.object(quality.Passes, "_unchanged", return_value=False):
                passes.frames(self.data[7], self.flag, **OPTIONS)
            self.assertEqual(read[-8:], list(range(1, 9)))

    def test_a_cancelled_pass_starts_again(self):
        self.grow()
        passes = quality.Passes()
        passes.frames(self.data[2], self.flag, **OPTIONS)
        with (
            patch.object(quality_frames.Fold, "view", side_effect=KeyboardInterrupt),
            self.assertRaises(KeyboardInterrupt),
        ):
            passes.frames(self.data[5], self.flag, **OPTIONS)
        found = passes.frames(self.data[5], self.flag, **OPTIONS)
        full = quality_frames.build(self.data[5], flag=self.flag, **OPTIONS)
        self.assertEqual(digest(found), digest(full))


del Rotation
