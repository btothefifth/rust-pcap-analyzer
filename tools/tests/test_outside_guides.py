"""The examples in the Zeek, Arkime and import guides run and print what the guides show."""

import os
import re
import subprocess
import tempfile
import unittest

from tools.tests import ROOT
from tools.tests.native import binary


@unittest.skipIf(os.name == "nt", "the guides use bash")
class Guides(unittest.TestCase):
    def test_every_example_prints_what_its_guide_shows(self):
        folder = self.enterContext(tempfile.TemporaryDirectory())
        environment = dict(
            os.environ, TMPDIR=folder, CARGO_TARGET_DIR=str(binary("pcap-session").parents[1])
        )
        for name in ("INTEROP", "ZEEK", "ARKIME"):
            text = (ROOT / f"docs/product/{name}.md").read_text()
            (script,) = re.findall(r"```bash\n(.*?)```", text, re.S)
            shown = re.search(r"```text\n(.*?)```", text[text.index(script) :], re.S)[1]
            with self.subTest(guide=name):
                done = subprocess.run(
                    ["bash", "-euo", "pipefail", "-c", script],
                    cwd=ROOT,
                    env=environment,
                    capture_output=True,
                    text=True,
                    timeout=120,
                )
                self.assertEqual(done.returncode, 0, done.stderr)
                self.assertIn(shown, done.stdout)


if __name__ == "__main__":
    unittest.main()
