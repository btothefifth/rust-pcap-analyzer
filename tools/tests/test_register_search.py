"""What the desktop's register search needs: device names, addresses, time order and evidence."""

import unittest
from unittest.mock import patch

from tools.desktop.investigation import derivations, replay, row_index, topology, transaction_rows
from tools.desktop.investigation.common import Problem, canonical, read
from tools.tests import ROOT
from tools.tests.captures import CLIENT, SERVER, Plant, Site

QUERIES = ROOT / "tools/tests/fixtures/register_search_queries.json"


def values(result):
    return [row["value"] for row in result["rows"]]


class RegisterSearch(unittest.TestCase):
    def test_pages_follow_time_across_sessions_in_both_directions(self):
        plant = Plant().connect("a").connect("b")
        for second in range(6):
            plant.at(1 + second).write("ab"[second % 2], 100, second)
        found = Site(self, {("x.pcap", "local"): plant.close("a").close("b")})
        for order, expected in (("time", list(range(6))), ("latest", [5, 4, 3, 2, 1, 0])):
            seen, cursor = [], None
            found.search()
            while True:
                page = dict(cursor=cursor) if cursor else {}
                result = found.search("available", order=order, page_size=4, **page)
                seen += values(result)
                cursor = result["next_cursor"]
                if cursor is None:
                    break
            self.assertEqual(seen, expected)
        self.assertNotEqual(values(found.search("available")), list(range(6)))
        first = found.search("available", order="time", page_size=4)["next_cursor"]
        with self.assertRaisesRegex(Problem, "invalid_query|invalid_request"):
            found.search("available", order="latest", page_size=4, cursor=first)

    def test_a_late_reply_follows_what_was_written_before_it(self):
        plant = Plant().connect("a")
        plant.at(1).exchange("a", "0300640001", None, tid=80)
        plant.at(2).write("a", 100, 2)
        plant.at(3).exchange("a", None, "03020001", tid=80)
        plant.at(4).write("a", 100, 4)
        found = Site(self, {("x.pcap", "local"): plant.close("a")})
        found.search()
        for order, expected in (("time", [2, 1, 4]), ("latest", [4, 1, 2])):
            self.assertEqual(values(found.search("available", order=order)), expected)
        # Its row among the requests and replies is that of the request.
        rows = found.search("available", order="time", relation="exchanges")["rows"]
        self.assertEqual([row["operation"] for row in rows], ["read", "write", "write"])

    def test_a_request_is_found_by_any_address_it_covers(self):
        plant = Plant().connect("a")
        plant.read("a", 100, 1, 2, 3)
        plant.exchange("a", "0f0013000a02cd01", "0f0013000a")
        plant.exchange("a", "17006400010065000204000a000b", "17020005")
        plant.exchange("a", None, "0600080009")
        plant.exchange("a", "11", None)
        found = Site(self, {("x.pcap", "local"): plant.close("a")})

        def functions(**where):
            result = found.search(relation="exchanges", where=where)
            return [row["source_function"] for row in result["rows"]], result["counts"][
                "unknown_predicate"
            ]

        self.assertEqual(functions(covers=100), ([3, 23], 1))
        self.assertEqual(functions(covers=102), ([3, 23], 1))
        self.assertEqual(functions(covers=103), ([], 1))
        self.assertEqual(functions(covers=28), ([15], 1))
        self.assertEqual(functions(covers_ne=100), ([15, 17], 1))
        # A response without its request is a row of its own.
        self.assertEqual(functions(role="request"), ([3, 15, 23, 17], 0))
        self.assertEqual(functions(role="response"), ([6], 0))
        for request in (
            dict(relation="exchanges", where=dict(covers_ge=1)),
            dict(where=dict(covers=1)),
            dict(where=dict(role="request")),
            dict(relation="exchanges", where=dict(role="reply")),
        ):
            with self.assertRaisesRegex(Problem, "invalid_query"):
                found.search(**request)

    def test_a_client_that_repeats_one_transaction_id_is_searchable_by_address(self):
        def polls(*, lost=()):
            plant = Plant().connect("a")
            for second, value in enumerate((500, 500, 777, 777)):
                plant.at(1 + second)
                if second == 2:
                    plant.write("a", 100, value, tid=0)
                plant.read("a", 100, value, tid=0, lost=lost if second == 1 else ())
            return plant.close("a")

        found = Site(self, {("x.pcap", "local"): polls()}).search(where={"address": 100})
        self.assertEqual(values(found), [500, 500, 777, 777, 777])
        self.assertEqual(
            {(row["pairing_status"], row["pairing_reason"]) for row in found["rows"]},
            {
                ("paired", "matched_by_order"),
                ("paired", "matching_identifiers_not_causality"),
            },
        )
        # The client waits for each response, so a lost one leaves only its request without one.
        site = Site(self, {("x.pcap", "local"): polls(lost=(1,))})
        lossy = site.search(where={"address": 100})
        self.assertEqual(values(lossy), [500, 777, 777, 777])
        for result, verified, candidates in ((found, 5, 0), (lossy, 1, 3)):
            self.assertEqual(result["counts"]["verified_pairs"], verified)
            self.assertEqual(result["counts"]["candidate_pairs"], candidates)
            sure = "incomplete" if candidates else "complete"
            self.assertEqual(result["completeness"]["association"], sure)
        for association, count in (("verified", 1), ("candidate", 3), ("none", 0)):
            rows = site.search(where=dict(address=100, association=association))["rows"]
            self.assertEqual({row["association"] for row in rows}, {association} if rows else set())
            self.assertEqual(len(rows), count)
        with self.assertRaisesRegex(Problem, "invalid_query"):
            site.search(where=dict(association="yes"))
        self.assertEqual(
            {row["pairing_reason"] for row in lossy["rows"]},
            {
                "matched_by_order",
                "matched_by_order_unverified_boundary",
                "candidate_unverified_boundary",
            },
        )

    def test_a_lost_packet_does_not_hide_a_long_connection_with_one_transaction_id(self):
        plant = Plant().connect("a")
        for n in range(200):
            plant.read("a", 100, n, tid=0, lost=(n % 2,) if n in (30, 45) else ())
        found = Site(self, {("x.pcap", "local"): plant.close("a")})
        rows = [
            row
            for low in (0, 100)
            for row in found.search(where=dict(address=100, value_ge=low, value_lt=low + 100))[
                "rows"
            ]
        ]
        self.assertEqual(
            sorted(row["value"] for row in rows), [n for n in range(200) if n not in (30, 45)]
        )

    def test_a_device_narrows_the_sessions_searched(self):
        def poll(server):
            return Plant().connect("a", server=server).write("a", 100, 1).close("a")

        found = Site(
            self, {("x.pcap", "north"): poll(SERVER), ("y.pcap", "south"): poll("192.0.2.9")}
        )
        for selector, sessions in (
            ({}, 2),
            (dict(address=SERVER), 1),
            (dict(address=CLIENT), 2),
            (dict(address=CLIENT, capture_point="south"), 1),
            (dict(capture_point="west"), 0),
        ):
            result = found.search(selector=selector)
            self.assertEqual(result["counts"]["candidates"], sessions, selector)

    def test_a_replay_that_failed_is_not_reported_as_pending(self):
        plant = Plant().connect("a").write("a", 100, 1).close("a")
        found = Site(self, {("x.pcap", "local"): plant})
        self.assertEqual(found.search("available")["reasons"], ["pending"])
        for code, reason in (
            ("limit_exceeded", "replay_limit"),
            ("native_failure", "replay_failed"),
            # A slow machine may finish on the next attempt.
            ("job_time_budget", "pending"),
        ):
            with patch.object(replay.drilldown, "export", side_effect=Problem(code, "", "")):
                found.search()
            self.assertEqual(found.search("available")["reasons"], [reason])
        self.assertEqual(found.search()["coverage"], "complete")
        self.assertEqual(found.search("available")["coverage"], "complete")

    def test_a_connection_whose_rows_are_refused_does_not_hide_the_others(self):
        plant = Plant().connect("a").write("a", 100, 1).close("a")
        plant.connect("b", client="192.0.2.7").write("b", 100, 2).close("b")
        for ahead in (0, 1):
            with self.subTest(ahead=ahead):
                found = Site(self, {("x.pcap", "local"): plant})
                found.workspace.ahead = ahead
                build = transaction_rows.build

                def refuse(result, data, build=build):
                    made = build(result, data)
                    if made["rows"][0]["value"] == 1:
                        raise Problem("transaction_evidence_mismatch", "replay", "verify_job")
                    return made

                failed = Problem("native_failure", "", "")
                native = patch.object(row_index, "make", side_effect=failed)
                with native, patch.object(transaction_rows, "build", side_effect=refuse):
                    result = found.search()
                    read = found.search("available")
                for one in (result, read):
                    self.assertEqual([row["value"] for row in one["rows"]], [2])
                    self.assertEqual(one["counts"]["unavailable"], 1)
                    self.assertEqual(one["reasons"], ["replay_failed"])
                self.assertEqual(found.search()["coverage"], "complete")

    def test_one_transaction_opens_without_the_rest_of_its_connection(self):
        plant = Plant().connect("a")
        for n in range(20):
            plant.write("a", 100, n)
        found = Site(self, {("x.pcap", "local"): plant.close("a")})
        (row,) = found.search(where=dict(value=7))["rows"]
        request = dict(snapshot=found.pin, key=row["analysis_key"])
        whole = found.call("open-job", request)
        with patch.object(replay.derivations, "verify", wraps=derivations.verify) as verify:
            one = found.call("open-job", dict(request, bundle_sha256=row["bundle_sha256"]))
        self.assertEqual(verify.call_count, 1)
        (bundle,) = one["bundles"]
        self.assertIn(bundle, whole["bundles"])
        self.assertEqual(bundle["bundle_sha256"], row["bundle_sha256"])
        self.assertIn(row["value_reference"], [f["reference"] for f in bundle["fields"]])
        self.assertLess(20 * len(canonical(one)), 2 * len(canonical(whole)))
        with self.assertRaisesRegex(Problem, "invalid_request"):
            found.call("open-job", dict(request, bundle_sha256="c" * 64))

    def test_endpoints_can_be_listed_named_and_renamed(self):
        plant = Plant().connect("a").write("a", 100, 1).close("a")
        plant.connect("b", client="192.0.2.7").close("b")
        found = Site(self, {("x.pcap", "local"): plant})

        def listed(**request):
            return found.call("endpoints", dict(snapshot=found.pin, **request))

        view = listed()
        # Addresses which others contacted over TCP come first, since devices are among them.
        self.assertEqual(
            [(e["address"], e["sessions"], e["services"]) for e in view["endpoints"]],
            [(SERVER, 2, [502]), (CLIENT, 1, []), ("192.0.2.7", 1, [])],
        )
        self.assertEqual((view["total"], view["annotations"]), (3, None))
        device = view["endpoints"][0]["endpoint"]
        for revision, name in (("1", "PLC-1"), ("2", "Boiler")):
            label = dict(endpoint=device, name=name, aliases=["pump"], roles=[])
            request = dict(snapshot=found.pin, labels=[label], assets=[])
            found.pin = found.call("annotate", request)["snapshot"]
            held = listed()["annotations"]
            self.assertEqual((held["revision"], held["labels"]), (revision, [label]))
        with patch.object(topology, "LISTED", 1):
            self.assertEqual((listed()["total"], len(listed()["endpoints"])), (3, 1))
            (other,) = listed(address="192.0.2.7")["endpoints"]
            self.assertEqual(other["address"], "192.0.2.7")
            # A named device is listed however many there are, so its name can be used.
            asset = dict(id="a" * 64, name="HMI", aliases=[], roles=[], valid_from_ns="0")
            asset.update(valid_until_ns="1", endpoints=[other["endpoint"]])
            request = dict(snapshot=found.pin, labels=[label], assets=[asset])
            found.pin = found.call("annotate", request)["snapshot"]
            self.assertEqual(
                {e["address"] for e in listed()["endpoints"]}, {SERVER, other["address"]}
            )

    def test_searches_the_desktop_form_sends_find_what_they_describe(self):
        """desktop/web/register-search.test.mjs checks that the form sends these searches."""
        plant = Plant().connect("a").connect("b", server="192.0.2.9")
        plant.at(1).read("a", 100, 7)
        plant.at(2).write("a", 100, 2500)
        plant.at(3).write("b", 100, 9)
        plant.at(4).exchange("a", "16006500f20025", "16006500f20025")
        plant.at(5).exchange("a", "0100000008", "010155")
        plant.at(6).exchange("a", "060007000a", "8602")
        plant.at(7).exchange("a", "17006400010065000204000a000b", "17020005")
        # A reply one second after its request, one without its request, and none at all.
        plant.at(8).exchange("a", "0300640001", None, tid=80)
        plant.at(9).exchange("a", None, "0302000c", tid=80)
        plant.at(10).exchange("a", None, "0302000d", tid=100)
        plant.at(11).exchange("a", "0300640001", None, tid=110)
        found = Site(self, {("x.pcap", "local"): plant.close("a").close("b")})
        found.search()
        for case in read(QUERIES)["searches"]:
            with self.subTest(case["form"]):
                result = found.search("available", order="time", **case["sent"])
                self.assertEqual(
                    [r["transaction_id"] for r in result["rows"]], case["transactions"]
                )
                # Only a period for the other message leaves open what has none.
                unknown = result["counts"]["unknown_predicate"]
                self.assertTrue(not unknown or case["form"].get("time"), unknown)


if __name__ == "__main__":
    unittest.main()
