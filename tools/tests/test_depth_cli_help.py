"""The `pcap-depth` usage text names every BGP selector the BGP contracts document.

`pcap-depth --help` prints the usage error's detail. This check reads that
string from the source, without running the binary, and pins it.
"""

import hashlib
import unittest

from tools.tests import ROOT


class DepthCliHelpTests(unittest.TestCase):
    def test_cli_help_matches_the_reviewed_source_snapshot(self):
        source = (ROOT / "crates" / "product" / "src" / "bin" / "pcap-depth.rs").read_text(
            encoding="utf-8"
        )
        marker = 'Error::new(ErrorCode::Usage,0,"arguments","'
        self.assertEqual(source.count(marker), 1)
        start = source.index(marker) + len(marker)
        end = source.index('")', start)
        help_detail = source[start:end]
        self.assertEqual(
            hashlib.sha256(help_detail.encode("utf-8")).hexdigest(),
            "abc178f093531ad5c6659b27d22739d2d790442227cd52fcc98344f8d02514d9",
        )
        for selector in (
            "bgp query STORE",
            "--prefix-mode exact|contains|contained-by",
            "--attribute-scope current-effective|any-retained-version|observation-event",
            "--reported-start-ns I --reported-end-ns I",
            "bgp changes STORE",
            "bgp expectations STORE",
            "--comparison-fields legacy-v1|per-field-v2",
        ):
            self.assertIn(selector, help_detail)


if __name__ == "__main__":
    unittest.main()
