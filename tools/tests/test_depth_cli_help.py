"""The `pcap-depth` usage text is pinned and names a fixed list of BGP selectors.

`pcap-depth --help` prints the usage error's detail. This check reads that
string from the source, without running the binary, pins its hash and checks
the listed selectors. It does not read the BGP documents, so a selector the
documents add or drop is not compared against the usage text.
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
            "0458ef6b63898c134b1b667863f586d815cf7f28e27e5a7949881e587687ef3c",
        )
        for selector in (
            "bgp query STORE",
            "--prefix-mode exact|contains|contained-by",
            "--attribute-scope current-effective|any-retained-version|observation-event",
            "--reported-start-ns I --reported-end-ns I",
            "bgp changes STORE",
            "bgp expectations STORE",
            "--comparison-fields legacy-v1|per-field-v2",
            "--evidence-format shared-v3|legacy-v2",
            "--session-context observed|mrt-subtype",
            "--other-session-context observed|mrt-subtype",
            "--max-rows N",
            "--max-record-fields N",
        ):
            self.assertIn(selector, help_detail)


if __name__ == "__main__":
    unittest.main()
