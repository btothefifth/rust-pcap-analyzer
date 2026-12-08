"""A gate run never deletes receipts that another run owns."""

import tempfile
import unittest
from pathlib import Path

from scripts import check


class ReceiptTests(unittest.TestCase):
    def test_a_quick_rerun_keeps_the_full_run_receipts(self):
        with tempfile.TemporaryDirectory() as directory:
            commit = Path(directory) / "abc"
            full, held = check.claim_receipts(commit, ["full"])
            (full / "summary.json").write_text("{}", encoding="utf-8")
            held.close()
            quick, held = check.claim_receipts(commit, ["quick"])
            held.close()
            self.assertNotEqual(quick, full)
            self.assertTrue((full / "summary.json").exists())

    def test_a_second_run_of_the_same_gates_waits_for_none_and_refuses(self):
        with tempfile.TemporaryDirectory() as directory:
            commit = Path(directory) / "abc"
            out, held = check.claim_receipts(commit, ["clippy", "golden"])
            (out / "clippy.log").write_text("running", encoding="utf-8")
            with self.assertRaises(SystemExit):
                check.claim_receipts(commit, ["clippy", "golden"])
            self.assertTrue((out / "clippy.log").exists())
            held.close()
            again, held = check.claim_receipts(commit, ["clippy", "golden"])
            held.close()
            self.assertEqual(again, out)
            self.assertFalse((out / "clippy.log").exists())


if __name__ == "__main__":
    unittest.main()
