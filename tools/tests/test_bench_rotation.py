"""Check the seal-to-search timing and fault schedule independently of host speed."""

import json
import unittest
from queue import Queue

from scripts.bench_follow import fastest_paced
from scripts.bench_rotation import FIXTURE, MEMBERS, batches, check_origins, metrics


class RotationBench(unittest.TestCase):
    def test_export_rejects_reordered_or_relabelled_packet_origins(self):
        packets = json.loads((FIXTURE / "expected.json").read_bytes())["sessions"]["target"][
            "packets"
        ]
        origins = [
            {
                key: p[key]
                for key in (
                    "member",
                    "frame",
                    "section",
                    "interface",
                    "source_sha256",
                    "object",
                    "record_offset",
                    "data_offset",
                    "record_sha256",
                )
            }
            for p in packets
        ]
        rows = [{"origin": origin} for origin in origins]
        manifest = dict(verification="record_verified", packets=rows)
        check_origins(manifest, packets)
        rows.reverse()
        with self.assertRaisesRegex(ValueError, "packet origins"):
            check_origins(manifest, packets)
        rows.reverse()
        rows[2]["origin"]["record_sha256"] = "0" * 64
        with self.assertRaisesRegex(ValueError, "packet origins"):
            check_origins(manifest, packets)

    def test_members_share_a_publication_but_wait_from_individual_seals(self):
        tick = 1_000_000
        seals = [i * tick for i in range(20)]
        result = metrics(seals, [21 * tick] * 18 + [25 * tick, 30 * tick])
        self.assertEqual(result["peak_pending"], 20)
        self.assertEqual(result["drain_after_last_seal_ms"], 11)
        self.assertEqual(result["p95_ms"], 20)
        self.assertEqual(result["max_ms"], 21)
        self.assertEqual(metrics([0, 3], [2, 4])["peak_pending"], 1)
        with self.assertRaisesRegex(ValueError, "incomplete drain"):
            metrics([1, 2], [3])
        with self.assertRaisesRegex(ValueError, "before seal"):
            metrics([1, 3], [2, 2])

    def test_queue_bytes_and_pacing_include_late_delivery_and_all_repeats(self):
        stats = metrics([0, 9, 2, 6], [2, 15, 15, 6], [10, 5, 20, 100])
        self.assertEqual((stats["peak_pending"], stats["peak_pending_bytes"]), (2, 25))
        self.assertEqual(stats["elapsed_ns"], 15)
        trials = [
            dict(interval_ms=ms, p95_ms=lag, blocked_deliveries=pressure)
            for ms, lag, pressure in ((0, 5, 0), (10, 6, 1), (15, 10, 0), (15, 11, 0), (30, 10, 0))
        ]
        self.assertEqual(fastest_paced(trials, 10), 30)
        self.assertIsNone(fastest_paced(trials, 9))

    def test_catchup_cannot_skip_a_recovery_check(self):
        ready = Queue()
        for stamp in range(MEMBERS):
            ready.put(stamp)
        groups = [list(group) for group in batches(ready, [], MEMBERS, "batched")]
        self.assertEqual([n for group in groups for n in group], list(range(1, MEMBERS + 1)))
        self.assertEqual(max(map(len, groups)), 4)
        self.assertTrue({2, 5, 7, 9, 13, 14}.issubset({group[-1] for group in groups}))
        self.assertIn([8, 9], groups)
        self.assertIn([14], groups)
        for stamp in range(MEMBERS):
            ready.put(stamp)
        self.assertEqual(groups, [list(g) for g in batches(ready, [], MEMBERS, "incremental")])
