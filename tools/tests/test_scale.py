"""Exercise the real scale harness on a small rotation and two full UDP buckets."""

import tempfile
import unittest
from pathlib import Path

from scripts import bench_scale
from tools.tests.native import binary


class Scale(unittest.TestCase):
    def test_pinned_search_and_replay_are_repeatable(self):
        with tempfile.TemporaryDirectory() as folder:
            source = Path(folder)
            count = 8202
            bench_scale.generate(source, count)
            trials = []
            for _ in range(3):
                with tempfile.TemporaryDirectory(dir=source) as run:
                    trials.append(bench_scale.trial(source, Path(run), binary().parent, count))
            self.assertEqual([t["sessions"] for t in trials], [4, 4, 4])
            for trial in trials:
                # Includes the wrapper, catalog and spill reads as well as the source.
                self.assertLess(trial["ingest"]["read_calls"], count)
                for phase in ("ingest", "first_search", "repeat_search"):
                    for key in ("user_seconds", "system_seconds"):
                        self.assertGreaterEqual(trial[phase][key], 0)
            times = bench_scale.summarize(trials)
            self.assertEqual(len(times), 7)
            self.assertEqual(
                times["first_export"]["p95_ns"],
                max(t["first_export"]["elapsed_ns"] for t in trials),
            )
            trials[1]["repeat_search"]["output_sha256"] = "0" * 64
            with self.assertRaisesRegex(ValueError, "repeat_search"):
                bench_scale.summarize(trials)

    def test_input_cap_before_file_creation(self):
        with tempfile.TemporaryDirectory() as folder:
            for n in (9, max(bench_scale.SIZES) + 1):
                with self.assertRaisesRegex(ValueError, "packet budget"):
                    bench_scale.generate(Path(folder), n)
            self.assertEqual(list(Path(folder).iterdir()), [])
