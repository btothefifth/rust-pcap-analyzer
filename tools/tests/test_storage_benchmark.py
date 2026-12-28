"""The layouts that scripts/storage_benchmark.py compares have to give the same rows."""

import tempfile
import unittest
import warnings
from pathlib import Path

from scripts import storage_benchmark as benchmark
from tools.tests import native


class Layouts(unittest.TestCase):
    def test_all_give_the_same_pages(self):
        # The sketch never closes what it reads.
        warnings.simplefilter("ignore", ResourceWarning)
        binaries = native.require_binary(self, "pcap-session").parent
        with tempfile.TemporaryDirectory() as scratch:
            example = benchmark.examples(binaries, Path(scratch))
            wanted = {}
            for layout, make in benchmark.LAYOUTS.items():
                folder = Path(scratch) / layout.replace(" ", "-")
                folder.mkdir()
                # Ten results in a page, so that one of them was replaced.
                benchmark.write(make(folder, 200), 1000, example, 10)
                for question, (relation, where) in benchmark.QUESTIONS.items():
                    with self.subTest(layout=layout, question=question):
                        page, _ = make(folder, 0).page(relation, where, 100, None)
                        found = [(row["request_time_ns"], row.get("ordinal")) for row in page]
                        self.assertEqual(found, wanted.setdefault(question, found))
            self.assertEqual(len(wanted["newest, no filter"]), 100)


if __name__ == "__main__":
    unittest.main()
