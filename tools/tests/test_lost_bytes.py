"""Bytes that the capture lacks, as the other side acknowledged them."""

import unittest

from tools.desktop.investigation import semantic_search
from tools.tests.captures import ACK, FIN, RST, SECOND, SERVER, START, Plant, Site

MISSING = "missing_capture_bytes"


class LostBytes(unittest.TestCase):
    def site(self, built):
        return Site(self, {("x.pcap", "local"): built})

    def reproduction(self, site, row):
        """Export the evidence of an answered read as a case, and check the case."""
        found = dict(key=row["analysis_key"], bundle_sha256=row["bundle_sha256"])
        link = site.call("open-job", dict(found, snapshot=site.pin))["link"]
        shown = site.call("open", dict(snapshot=site.pin, link=link))["bundles"]
        values = (
            (bundle, [f["value"] for f in bundle["fields"] if f["name"] == "register_u16"])
            for bundle in shown
        )
        (bundle,) = (bundle for bundle, found in values if found == [row["value"]])
        self.assertEqual([region["reason"] for region in bundle["undecoded"]], [MISSING])
        selection = dict(link=link, bundle_sha256=bundle["bundle_sha256"])
        request = dict(snapshot=site.pin, include_raw_bytes=True, selections=[selection])
        case = site.call("case-export", request)
        digests = {name: case[name] for name in ("pin", "manifest_sha256")}
        return site.call("case-verify", digests)["findings"][0]["reproduction"]

    def test_one_side_of_a_connection_does_not_hide_the_others(self):
        for handshake in (True, False):
            built = Plant().connect("a").connect("b", server="192.0.2.9", handshake=handshake)
            for n in range(6):
                built.at(1 + n).read("a", n, 1000 + n).read("b", n, n, lost=(1,))
            with self.subTest(handshake=handshake):
                site = self.site(built)
                found = site.search(relation="exchanges")
                self.assertEqual(found["coverage"], "incomplete")
                outcomes = [(row["server"]["address"], row["outcome"]) for row in found["rows"]]
                expected = [(SERVER, "answered"), ("192.0.2.9", "unresolved")] * 6
                self.assertCountEqual(outcomes, expected)
                rows = site.call("quality", dict(snapshot=site.pin))["rows"]
                gaps = [row for row in rows if row["metric"] == "stream.gap"]
                self.assertEqual([row["reason"] for row in gaps], [MISSING])
                self.assertEqual(len(site.call("topology", dict(snapshot=site.pin))["edges"]), 2)
                request = dict(snapshot=site.pin, format="ndjson", kinds=["transaction"])
                written = site.call("evidence-export", request)
                self.assertEqual(
                    written["decoding"],
                    dict(complete=1, incomplete=1, partial=0, pending=0, pending_modbus=0),
                )

    def test_a_reset_tells_what_its_sender_had(self):
        for flags in (FIN | ACK, RST | ACK):
            built = Plant().connect("a")
            for n in range(4):
                built.at(1 + n).read("a", n, 1000 + n, lost=(1,) if n == 3 else ())
            built.send("a", 0, flags=flags)
            found = self.site(built).search(relation="exchanges")
            with self.subTest(flags=flags):
                self.assertEqual(found["reasons"], [MISSING])
                outcomes = [row["outcome"] for row in found["rows"]]
                self.assertEqual(outcomes, ["answered"] * 3 + ["unresolved"])

    def test_packets_of_two_possible_connections_are_not_passed_over(self):
        # The client uses its port again. A late copy of an old packet fits both connections if
        # their numbers are near.
        near, far = (1500, 5400), (90_000, 90_000)
        for sequence, late, coverage in (
            (far, False, "complete"),
            (near, False, "complete"),
            (near, True, "incomplete"),
        ):
            built = Plant().connect("a", port=42000)
            for n in range(200):
                built.at(1 + n).read("a", n, n)
            old = built.records[100]
            built.close("a").connect("b", port=42000, sequence=sequence)
            for n in range(5):
                built.at(300 + n).read("b", n, 7)
            if late:
                built.records.append((built.now, *old[1:]))
            found = self.site(built).search()
            with self.subTest(sequence=sequence, late=late):
                self.assertEqual(found["coverage"], coverage)
                left_out = coverage == "incomplete"
                reasons = ["ambiguous_excluded", "packets_without_session"]
                self.assertEqual(found["reasons"], reasons if left_out else [])
                self.assertEqual(found["counts"]["matched"], 205)

    def test_a_lost_end_lasts_to_the_last_packet(self):
        # The client goes on, but nothing that the server sent after the third answer.
        built = Plant().connect("a")
        for n in range(10):
            built.at(1 + n).read("a", n, 1000 + n, lost=(1,) if n >= 3 else ())
        site = self.site(built)
        seen = []
        semantic_search.search(
            site.workspace,
            dict(snapshot=site.pin, mode="complete", include_quality=False),
            observe=lambda unit, status, result, projection: seen.append(projection),
        )
        ((gap,),) = (projection["gaps"] for projection in seen)
        begins, ends = ((int(gap[name]) - START) / SECOND for name in ("start_ns", "end_ns"))
        self.assertEqual(gap["reason"], MISSING)
        self.assertEqual((int(begins), int(ends)), (3, 10))
        # The case with the last answer names the loss, and can be checked without us.
        rows = site.search(where=dict(value=1002))["rows"]
        self.assertEqual(self.reproduction(site, rows[0]), "reproduced")


if __name__ == "__main__":
    unittest.main()
