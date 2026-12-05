"""The checked-in fuzz corpus covers every target and packs reproducibly.

The replay itself needs the fuzz binaries and runs in the gate (`fuzz-replay`).
"""

import tarfile
import tempfile
import unittest
from pathlib import Path
from unittest import mock

from scripts import fuzz_corpus
from scripts.fuzz_campaign import TARGETS


class FuzzCorpusTests(unittest.TestCase):
    def test_every_target_has_inputs_and_nothing_else_is_packed(self):
        with tarfile.open(fuzz_corpus.ARCHIVE, mode="r:gz") as archive:
            members = archive.getmembers()
        targets = {member.name.split("/", 1)[0] for member in members}
        self.assertEqual(targets, set(TARGETS))
        for member in members:
            self.assertTrue(member.isfile(), member.name)
            self.assertEqual(member.name.count("/"), 1, member.name)

    def test_repacking_the_unpacked_corpus_reproduces_the_archive(self):
        with tempfile.TemporaryDirectory() as directory:
            root = Path(directory)
            fuzz_corpus.unpack(root / "corpus")
            with mock.patch.object(fuzz_corpus, "ARCHIVE", root / "corpus.tar.gz"):
                fuzz_corpus.pack(root / "corpus")
            self.assertEqual(
                (root / "corpus.tar.gz").read_bytes(), fuzz_corpus.ARCHIVE.read_bytes()
            )


if __name__ == "__main__":
    unittest.main()
