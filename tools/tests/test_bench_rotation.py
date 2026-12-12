"""Check the seal-to-search timing and fault schedule independently of host speed."""

import unittest
from queue import Queue

from scripts.bench_rotation import MEMBERS, batches, metrics


class RotationBench(unittest.TestCase):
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
