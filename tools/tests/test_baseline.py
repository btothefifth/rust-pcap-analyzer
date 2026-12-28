"""Baseline comparisons over real captures, and the exact edges of their rules."""

import hashlib
import itertools
import json
import re
import struct
import tempfile
import threading
import unittest
from copy import deepcopy
from ipaddress import ip_address
from pathlib import Path
from types import SimpleNamespace
from unittest.mock import patch

from scripts import baseline_fixture as guide
from scripts import timeline_fixture
from tools.desktop.investigation import (
    baseline,
    baseline_inputs,
    case_reader,
    casefile,
    helpers,
    replay,
    retention,
    semantic_search,
    unassigned,
)
from tools.desktop.investigation import baseline_rules as rules
from tools.desktop.investigation.common import Problem, canonical, digest, read
from tools.schemas import Validator
from tools.tests import ROOT
from tools.tests.captures import (
    ACK,
    RST,
    SECOND,
    START,
    Plant,
    Site,
    build,
    register,
    register_map,
)
from tools.tests.test_parts import late, small

SAMPLES = ROOT / "tools/tests/fixtures/schema_samples"
SEMANTICS = ROOT / "fixtures/semantics"
INTRUDER = "192.0.2.9"
OTHER = "192.0.2.5"


def rule(feature, baseline=(0, 4), held_out=(4, 5), *, width=1, point="local", **changes):
    """One rule. Windows and bins are in seconds after START."""

    def window(pair):
        return [str(START + round(n * SECOND)) for n in pair]

    return dict(
        dict(
            id=feature,
            version=1,
            feature=feature,
            scope=dict(capture_point=point, protocol="modbus"),
            baseline=window(baseline),
            held_out=window(held_out),
            bin_ns=round(width * SECOND),
            denominator="covered_bins",
            threshold=guide.THRESHOLDS[feature],
            exclusions=[],
        ),
        **changes,
    )


def rule_set(*features, **options):
    return dict(
        schema=rules.RULES, rules=[rule(f, **options) for f in features or guide.THRESHOLDS]
    )


def interval(start, end):
    return dict(interval=[str(START + round(n * SECOND)) for n in (start, end)])


def polling(plant=None, name="poll", during=None, **ends):
    """One read and one write a second from 0 to 6. `during` adds to second n + 0.5."""
    plant = plant or Plant()
    plant.at(0).connect(name, **ends)
    for second in range(6):
        plant.at(second + 0.1).read(name, 100, 2000 + second).write(name, 100, 2500)
        if second in (during or {}):
            during[second](plant.at(second + 0.5))
    plant.at(6).read(name, 100, 2000)
    return plant


def in_order(plant):
    plant.records.sort(key=lambda record: record[0])
    return plant


class Case(unittest.TestCase):
    validator = Validator(read(rules.SCHEMAS / "anomaly-run.v2.schema.json"))

    def compare(self, site, document=None, **options):
        document = document or rule_set()
        run = site.call("baseline-run", dict(snapshot=site.pin, rules=document, **options))
        self.assertEqual(self.validator.errors(run), [])
        return run

    def rows(self, run, feature, **key):
        found = [
            row
            for row in rules.comparisons(run)
            if row["rule"]["feature"] == feature
            and all(row["feature_key"].get(k) == v for k, v in key.items())
        ]
        self.assertTrue(found, (feature, key))
        return found

    def row(self, run, feature, **key):
        (found,) = self.rows(run, feature, **key)
        return found

    def outcome(self, run, feature, **key):
        row = self.row(run, feature, **key)
        return row["outcome"], row["reason"]

    def uncovered(self, row, window="baseline"):
        """Seconds after START and the reasons of each uncovered interval."""
        return [
            (*((int(u[k]) - START) / SECOND for k in ("start_ns", "end_ns")), *u["reasons"])
            for u in row["coverage"][window]["uncovered"]
        ]


class Observations(Case):
    def test_every_request_counts_whatever_its_function_or_its_answer(self):
        plant = polling()
        plant.at(0.5).connect("quiet", client="192.0.2.7")
        for second in range(4):
            plant.at(second + 0.5)
            plant.exchange("quiet", "0100000008", "0101ff").exchange("quiet", "0400640001", "8402")
        plant.at(4.5).read("quiet", 100, 2000).read("quiet", 100, 1, function=4)
        plant.connect("coil", client=INTRUDER).exchange("coil", "0500640000", None)
        plant.connect("mask", client="192.0.2.8").exchange("mask", "16006400f20025", "9602")
        plant.connect("ping", client="192.0.2.6").exchange("ping", "080000abcd", "080000abcd")
        run = self.compare(Site(self, {("a.pcap", "local"): in_order(plant)}))

        clients = {
            row["feature_key"]["client"]: row["outcome"] for row in self.rows(run, "new_peer")
        }
        known = dict.fromkeys(("192.0.2.1", "192.0.2.7"), "no_alert")
        new = dict.fromkeys((INTRUDER, "192.0.2.8", "192.0.2.6"), "alert")
        self.assertEqual(clients, known | new)
        functions = {
            row["feature_key"]["function"]: row["outcome"]
            for row in self.rows(run, "new_function_code")
        }
        # Function 4 was asked for in the baseline, though the server always rejected it.
        known = dict.fromkeys((1, 3, 4, 6), "no_alert")
        self.assertEqual(functions, known | dict.fromkeys((5, 8, 22), "alert"))
        rate = self.row(run, "write_rate")
        self.assertEqual((rate["baseline"], rate["observed"], rate["outcome"]), (1, 3, "alert"))
        self.assertEqual(run["skipped"][0]["reason"], "register_not_mapped")

    def test_a_request_with_a_late_reply_counts_once(self):
        found = []
        for size in (10_000, 33):
            document = rule_set(baseline=(0, 60), held_out=(60, 120), width=10)
            with small(size):
                run = self.compare(Site(self, {("a.pcap", "local"): late(25)}), document)
            found.append(
                [
                    (row["rule"]["feature"], canonical(row["feature_key"]), row["start_ns"])
                    + tuple(row.get(k) for k in ("baseline", "observed", "outcome", "reason"))
                    for row in rules.comparisons(run)
                ]
            )
        self.assertGreater(len(found[0]), 6)
        self.assertEqual(found[1], found[0])

    def test_an_alert_names_who_did_what_and_links_to_its_bytes(self):
        plant = polling()
        plant.at(4.5).connect("write", client=INTRUDER).write("write", 7, 11, 12, unit=3)
        site = Site(self, {("a.pcap", "local"): in_order(plant)}, model=register_map())
        run = self.compare(site)
        alert = self.row(run, "new_peer", client=INTRUDER)
        self.assertEqual(alert["reason"], "peer_not_in_baseline")
        server = dict(address="192.0.2.2", port=502)
        self.assertEqual(
            (alert["feature_key"]["server"], alert["feature_key"]["unit_id"]), (server, 3)
        )
        (evidence,) = alert["evidence"]
        expected = dict(
            server=server,
            client=dict(address=INTRUDER, port=42001),
            unit_id=3,
            function=16,
            outcome="answered",
            write=dict(start=7, quantity=2),
            read=None,
            written=[11, 12],
            time_ns=str(START + 4_503_000_000),
        )
        self.assertEqual({k: evidence[k] for k in expected}, expected)
        self.assertEqual(alert["clients"], [dict(address=INTRUDER, count=1)])
        # The panel's writes to unit 1 are no baseline for unit 3.
        self.assertEqual(self.row(run, "write_rate", unit_id=3)["baseline"], 0)
        for row in rules.comparisons(run):
            for item in row.get("evidence", ()):
                opened = site.call("open", dict(snapshot=site.pin, link=item["link"]))
                (bundle,) = [
                    b
                    for b in opened["bundles"]
                    if (int(b["flow"]), int(b["transaction"]))
                    == (item["flow"], item["transaction"])
                ]
                wire = {r["sha256"] for r in bundle["references"]}
                self.assertLessEqual(set(item["references"]), wire)
        self.assertNotRegex(canonical(run).decode(), r"attack|malicious|intent|suspicious")

    def test_a_burst_keeps_a_sample_of_its_evidence_and_the_true_count(self):
        plant = Plant().at(0).connect("poll")
        for second in range(4):
            plant.at(second + 0.1).read("poll", 100, 2000, 7).write("poll", 100, 1)
        plant.at(4.1)
        for _ in range(40):
            plant.write("poll", 100, 1)
        for _ in range(4):
            plant.read("poll", 100, *[2000] * 125)
        plant.read("poll", 100, 9000).read("poll", 101, 3).at(5).read("poll")
        model = register_map(register("level", 100), register("low", 101))
        run = self.compare(Site(self, {("a.pcap", "local"): plant}, model=model))
        rate = self.row(run, "write_rate")
        self.assertEqual((rate["outcome"], rate["observed"]), ("alert", 40))
        self.assertEqual((len(rate["evidence"]), rate["evidence_count"]), (16, 40))
        times = [int(e["time_ns"]) for e in rate["evidence"]]
        self.assertEqual(times, sorted(times))
        # The one reading above the range comes first, not the four before it.
        level = self.row(run, "process_range", address=100)
        self.assertEqual(
            level["observed"],
            dict(minimum="20", maximum="90", readings=5, candidates=0),
            level["reason"],
        )
        self.assertEqual([e["value"] for e in level["evidence"]], ["90", "20", "20", "20", "20"])
        low = self.row(run, "process_range", address=101)
        self.assertEqual((low["baseline"]["minimum"], low["outcome"]), ("7/100", "alert"))
        self.assertEqual([e["value"] for e in low["evidence"]], ["20"] * 4 + ["3/100"])

    def test_only_a_rule_that_asks_for_candidates_uses_what_is_not_verified(self):
        # The second connection was open before the capture. Its responses pair all the same.
        plant = Plant().at(0).connect("whole").connect("open", handshake=False)
        for second in range(5):
            plant.at(second + 0.1).read("whole", 100, 2000).read("open", 101, 3000)
        plant.at(5).read("whole")
        model = register_map(register("level", 100), register("low", 101))
        site = Site(self, {("a.pcap", "local"): plant}, model=model)

        def compare(**changes):
            run = self.compare(site, rule_set("process_range", **changes))
            omitted = {item["reason"]: item["count"] for item in run["skipped"]}
            found = {
                row["feature_key"]["address"]: row["baseline"]
                for row in self.rows(run, "process_range")
            }
            return found, omitted

        whole = dict(minimum="20", maximum="20", readings=4, candidates=0)
        for certainty in ({}, dict(certainty="verified")):
            self.assertEqual(compare(**certainty), ({100: whole}, {"reply_not_verified": 5}))
        found, omitted = compare(certainty="candidate")
        self.assertEqual(found[100], whole)
        self.assertEqual(found[101], dict(minimum="30", maximum="30", readings=4, candidates=4))
        self.assertEqual(omitted, {})
        with self.assertRaises(Problem) as refused:
            compare(certainty="likely")
        self.assertEqual(refused.exception.artifact, "rules")

    def test_what_is_not_verified_gives_no_alert_and_hides_others(self):
        # Both connections were open before the capture, and the new client came later.
        plant = Plant().at(0).connect("poll", handshake=False).read("poll", 100, 2000)
        for second in range(4):
            plant.at(second + 0.1).read("poll", 100, 2000)
        plant.at(4.1).connect("late", client=INTRUDER, handshake=False).read("late", 100, 9000)
        plant.write("late", 100, 1).at(6).read("poll", 100, 2000)
        site = Site(self, {("a.pcap", "local"): in_order(plant)}, model=register_map())
        sure = self.compare(site)
        self.assertNotIn("alert", {row["outcome"] for row in rules.comparisons(sure)})
        self.assertLessEqual(
            {"framing_not_verified", "reply_not_verified"}, {r["reason"] for r in sure["skipped"]}
        )
        run = self.compare(site, rule_set(certainty="candidate"))
        found = {
            row["rule"]["feature"]: row
            for row in rules.comparisons(run)
            if row["outcome"] == "candidate_alert"
        }
        self.assertEqual(found.keys(), guide.THRESHOLDS.keys())
        self.assertNotIn("alert", {row["outcome"] for row in rules.comparisons(run)})
        (evidence, *_) = found["process_range"]["evidence"]
        self.assertEqual((evidence["association"], evidence["framing"]), ("candidate",) * 2)
        self.assertEqual(evidence["pairing_reason"], "candidate_unverified_boundary")

    def test_a_client_that_is_only_uncertain_in_the_baseline_is_not_new(self):
        plant = polling()
        plant.at(1.5).connect("before", client=INTRUDER, handshake=False).read("before")
        plant.at(4.5).connect("after", client=INTRUDER).read("after")
        site = Site(self, {("a.pcap", "local"): in_order(plant)})
        row = self.row(self.compare(site), "new_peer", client=INTRUDER)
        self.assertEqual((row["outcome"], row["reason"]), ("partial_scope", "baseline_coverage"))
        self.assertEqual(self.uncovered(row), [(1, 2, "framing_not_verified")])

    def test_a_value_below_its_range_is_outside_it(self):
        plant = Plant().at(0).connect("poll")
        for second in range(6):
            plant.at(second + 0.1).read("poll", 100, 2000)
            if second == 4:
                plant.read("poll", 100, 1999)
        run = self.compare(Site(self, {("a.pcap", "local"): plant}, model=register_map()))
        row = self.row(run, "process_range")
        self.assertEqual((row["baseline"]["minimum"], row["outcome"]), ("20", "alert"))
        self.assertEqual(row["evidence"][0]["value"], "1999/100")

    def test_values_compare_only_under_one_map_version_and_unit(self):
        # The map changes 15 seconds after START. A counter spans two registers.
        plant = Plant().at(10).connect("poll")
        for second in range(11, 17):
            plant.at(second + 0.1).read("poll", 100, 100 if second < 15 else 900)
            plant.read("poll", 110, 0, second)
        plant.at(15.5).read("poll", 100, 900, unit=5).at(17).read("poll", 100, 900)
        site = Site(self, {("a.pcap", "local"): in_order(plant)}, model=timeline_fixture.model())
        run = self.compare(site, rule_set("process_range", baseline=(11, 15), held_out=(15, 16)))
        found = {
            (
                r["feature_key"]["unit_id"],
                r["feature_key"]["model"]["name"],
                r["feature_key"]["model"]["version"],
            ): r
            for r in rules.comparisons(run)
        }
        self.assertEqual(
            set(found),
            {(1, "setpoint", v) for v in "12"}
            | {(1, "counter", v) for v in "12"}
            | {(5, "setpoint", "1")},
        )
        self.assertEqual({r["outcome"] for r in found.values()}, {"insufficient_data"})
        self.assertEqual({r["reason"] for r in found.values()}, {"no_comparable_value"})
        # The second word of a counter belongs to it. It is no register without a map.
        self.assertEqual(run["skipped"], [])
        self.assertEqual(found[1, "counter", "1"]["baseline"]["readings"], 4)

    def test_readings_without_a_mapped_value_are_counted_and_never_compared(self):
        site = Site(self, {("a.pcap", "local"): polling()})
        run = self.compare(site, rule_set("process_range"))
        row = self.row(run, "process_range")
        self.assertEqual((row["outcome"], row["reason"]), ("uninterpreted", "no_usable_value"))
        self.assertEqual(self.uncovered(row), [(0, 4, "register_not_mapped")])
        self.assertEqual(
            run["skipped"], [dict(rule="process_range", reason="register_not_mapped", count=5)]
        )

    def test_a_request_without_an_exact_time_leaves_its_rules_undecided(self):
        capture = timeline_fixture.Capture()
        capture.start("poll")
        for second in range(6):
            capture.now = START + second * SECOND + 10**8
            capture.exchange("poll", f"w{second}", "06006409c4", "06006409c4", fine=second == 2)
        with patch.object(timeline_fixture, "CLIENT", bytes([192, 0, 2, 9])):
            capture.now = START + 4 * SECOND + 5 * 10**8
            capture.start("late")
            capture.exchange("late", "l", "06006409c4", "06006409c4")
        run = self.compare(Site(self, {("a.pcap", "local"): bytes(capture.raw)}))
        rate = self.row(run, "write_rate")
        self.assertEqual((rate["unknown_time"], rate["reason"]), (1, "unknown_time"))
        # Whenever it was sent, the panel's request keeps the panel known.
        self.assertEqual(self.row(run, "new_peer", client="192.0.2.1")["unknown_time"], 1)
        self.assertEqual(self.outcome(run, "new_peer", client="192.0.2.1")[0], "no_alert")


class Coverage(Case):
    def test_connections_of_other_services_and_open_ends_leave_coverage_alone(self):
        plant = polling()
        plant.at(1.5).connect("web", client=OTHER, server="192.0.2.80", service=80)
        plant.send("web", 0, b"GET / HTTP/1.0\r\n\r\n")
        plant.send("web", 1, b"not modbus", lost=True)
        plant.send("web", 1, b"either")
        plant.close("web")
        for n in range(70):
            plant.connect(f"empty{n}", client=OTHER)
        # No FIN ends this conversation, nor the polling one.
        plant.at(4.5).connect("new", client=INTRUDER).read("new")
        site = Site(self, {("a.pcap", "local"): in_order(plant)}, model=register_map())
        # Connections without a byte use up no replay.
        with patch.dict(semantic_search.MAXIMUM, replay_jobs=2):
            run = self.compare(site)
        self.assertEqual(self.outcome(run, "new_peer", client=INTRUDER)[0], "alert")
        self.assertEqual({r["denominator"] for r in rules.comparisons(run)}, {4})
        self.assertEqual(run["not_evaluated"], [])

    def test_a_bin_is_covered_by_captured_time_and_not_by_one_packet(self):
        plant = Plant().at(0.8).connect("poll")
        for second in (0.9, 3.5, 5.0):
            plant.at(second).read("poll")
        plant.at(4.5).connect("new", client=INTRUDER).read("new").at(5.2).read("new")
        site = Site(self, {("a.pcap", "local"): in_order(plant)})
        strict = self.compare(site, rule_set("new_peer", held_out=(4, 7)))
        first, second, third = self.rows(strict, "new_peer", client=INTRUDER)
        self.assertEqual(first["denominator"], 3)
        self.assertEqual(self.uncovered(first), [(0, 1, "partly_captured")])
        self.assertEqual(
            self.uncovered(first, "held_out"), [(5, 6, "partly_captured"), (6, 7, "not_captured")]
        )
        self.assertEqual(
            (first["outcome"], first["reason"]), ("partial_scope", "baseline_coverage")
        )
        self.assertEqual((third["outcome"], third["observed"]), ("insufficient_data", None))
        # What was seen stands, though its bin was captured in part.
        document = rule_set("new_peer", held_out=(4, 7))
        document["rules"][0]["minimum_coverage"] = dict(numerator=3, denominator=4)
        run = self.compare(site, document)
        outcomes = [r["outcome"] for r in self.rows(run, "new_peer", client=INTRUDER)]
        self.assertEqual(outcomes, ["alert", "alert", "insufficient_data"])
        # A peer already seen is known, however little of the baseline is covered.
        known = self.rows(strict, "new_peer", client="192.0.2.1")[0]
        self.assertEqual((known["observed"], known["outcome"]), (0, "no_alert"))
        (capture,) = run["captures"]
        self.assertEqual(capture["files"], ["a.pcap"])
        self.assertEqual(
            (int(capture["first_ns"]), int(capture["last_ns"])),
            (START + 800_000_000, START + 5_201_000_000),
        )

    def test_a_lost_segment_uncovers_only_what_it_may_have_carried(self):
        plant = polling(during={1: lambda p: p.read("poll", lost=(0,))})
        polling(plant, name="other", client=OTHER)
        polling(plant, name="elsewhere", client=OTHER, server="192.0.2.3")
        plant.records += polling(Plant(vlans=[20])).records
        plant.at(4.5).connect("new", client=INTRUDER)
        for function in (5, 22):
            plant.exchange("new", f"{function:02x}00640000" + "0000" * (function == 22), None)
        model = register_map()
        model["maps"] += register_map(server="192.0.2.3", identifier="b")["maps"]
        site = Site(self, {("a.pcap", "local"): in_order(plant)}, model=model)
        run = self.compare(site, rule_set(certainty="candidate"))

        def row(feature, server="192.0.2.2", vlans=(), **key):
            scope = dict(interface=0, link_interface=None, tunnel_path=[], vlans=list(vlans))
            server = dict(address=server, port=502)
            return self.row(run, feature, server=server, scope=scope, **key)

        # The packets on either side of it are a second apart.
        gap = [(1, 3, "missing_capture_bytes")]
        self.assertEqual(self.uncovered(row("new_peer", client="192.0.2.1")), gap)
        # Only the panel's own connection lost bytes. The new host was never seen before.
        new = row("new_peer", client=INTRUDER)
        self.assertEqual((self.uncovered(new), new["outcome"]), ([], "candidate_alert"))
        # After the loss it is not certain where a message of that connection begins.
        sure = self.row(
            self.compare(site),
            "new_peer",
            client="192.0.2.1",
            server=dict(address="192.0.2.2", port=502),
            scope=new["feature_key"]["scope"],
        )
        self.assertEqual(
            self.uncovered(sure),
            [
                (1, 2, "missing_capture_bytes"),
                (2, 3, "framing_not_verified", "missing_capture_bytes"),
                (3, 4, "framing_not_verified"),
            ],
        )
        # The lost request may have used any function of that server.
        coil = row("new_function_code", function=5)
        self.assertEqual((self.uncovered(coil), coil["outcome"]), (gap, "partial_scope"))
        self.assertEqual(self.uncovered(row("write_rate")), gap)
        # A value may be missing in those bins, and the answer to the lost request has
        # no address. The other bins show every value.
        values = row("process_range")
        self.assertEqual(
            self.uncovered(values),
            [
                (1, 2, "missing_capture_bytes", "response_not_paired"),
                (2, 3, "missing_capture_bytes"),
            ],
        )
        self.assertEqual(values["denominator"], 2)
        # Nothing was lost at the other server, nor in the other VLAN.
        for place in (dict(server="192.0.2.3"), dict(vlans=[20])):
            for feature in ("write_rate", "process_range"):
                self.assertEqual(row(feature, **place)["denominator"], 4)

    def test_bytes_that_no_message_explains_and_cut_frames_uncover_their_bins(self):
        plant = polling()
        plant.at(1.5).connect("noise", client=OTHER).send("noise", 0, b"\0\1\0\5noise")
        site = Site(self, {("noise.pcap", "local"): in_order(plant)})
        run = self.compare(site)
        noise = [(1, 2, "no_framed_message")]
        self.assertEqual(self.uncovered(self.row(run, "write_rate")), noise)
        self.assertEqual(self.uncovered(self.row(run, "new_peer", client="192.0.2.1")), [])
        # So do such bytes in the packet of a message that decodes.
        plant = polling()
        plant.at(1.5).connect("noise", client=OTHER)
        plant.send(
            "noise", 0, build.modbus_adu(bytes.fromhex("0500640000"), 9, 1) + b"\0\1\0\5noise"
        )
        run = self.compare(Site(self, {("noise.pcap", "local"): in_order(plant)}))
        self.assertEqual(self.uncovered(self.row(run, "write_rate")), noise)
        # A frame cut short before its connection is known may have been anyone's.
        plant = polling()
        plant.at(2.5).connect("cut", client=OTHER)
        plant.send("cut", 0, build.modbus_adu(bytes.fromhex("0500640000"), 9, 1), snap=54)
        run = self.compare(Site(self, {("cut.pcap", "local"): in_order(plant)}))
        for feature in ("new_peer", "new_function_code", "write_rate"):
            for row in self.rows(run, feature):
                self.assertEqual(self.uncovered(row), [(2, 3, "cut_frame")])

    def test_a_gap_before_the_first_byte_reaches_back_to_the_start_of_its_connection(self):
        plant = Plant().at(0).connect("poll").exchange("poll", "0500640000", None, lost=(0,))
        for second in range(2, 6):
            plant.at(second + 0.5).read("poll")
        site = Site(self, {("a.pcap", "local"): plant})
        run = self.compare(site, rule_set("write_rate", certainty="candidate"))
        self.assertEqual(
            self.uncovered(self.row(run, "write_rate")), [(0, 3, "missing_capture_bytes")]
        )

    def test_frames_in_no_connection_are_counted_and_uncover_the_ones_they_may_belong_to(self):
        # Both connections use one pair of ports and the same sequence numbers. After a loss, what
        # the second one sent can be of the first.
        for lost, rule, reasons in (
            ((), "closed_generation_requires_syn", ["unassigned_frame"]),
            ((0,), "ambiguous_tcp_generation", ["ambiguous_excluded", "unassigned_frame"]),
        ):
            plant = polling()
            plant.at(1.2).connect("first", client=OTHER, port=43000).read("first").close("first")
            plant.at(1.4).connect("second", client=OTHER, port=43000)
            plant.read("second", lost=lost).close("second")
            plant.at(1.8).read("second")
            with self.subTest(lost=lost):
                run = self.compare(Site(self, {("a.pcap", "local"): in_order(plant)}))
                row = self.row(run, "new_peer", client="192.0.2.1")
                self.assertEqual(self.uncovered(row), [])
                row = self.row(run, "write_rate")
                self.assertEqual(self.uncovered(row), [(1, 2, *reasons)])
                self.assertIn(rule, run["captures"][0]["unassigned"])

    def test_what_goes_on_after_a_reset_uncovers_its_server_and_no_other(self):
        plant = polling()
        plant.at(0.2).connect("other", client=OTHER, server="192.0.2.8").read("other")
        plant.at(1.2).send("other", 0, flags=RST)
        plant.at(2.5).write("other", 7, 1)
        # Other services do not matter.
        plant.at(3.1).connect("web", service=443).send("web", 0, flags=RST)
        plant.send("web", 0, b"later")
        site = Site(self, {("a.pcap", "local"): in_order(plant)})
        run = self.compare(site)
        for feature in ("new_peer", "write_rate"):
            for row in self.rows(run, feature):
                missing = [(2, 3, "unassigned_frame")]
                known = row["feature_key"]["server"]["address"] == "192.0.2.2"
                self.assertEqual(self.uncovered(row), [] if known else missing)
        # A search looks at a part of them. Nothing here depends on that.
        with patch.multiple(unassigned, PACKETS=0, FOREIGN=0, BYTES=0):
            again = self.compare(site)
        self.assertEqual(*(list(rules.comparisons(one)) for one in (again, run)))
        with patch.object(unassigned, "_checksum", return_value=None):
            for row in self.rows(self.compare(site), "write_rate"):
                self.assertEqual(self.uncovered(row), [(0, 4, "unassigned_frame")])

    def test_what_goes_on_after_a_reset_is_on_its_own_port_and_vlan(self):
        """The same two devices speak on another VLAN too, and a third one has an unusual port."""
        plant, tagged = Plant(), polling(Plant(vlans=[20]))
        plant.at(0).connect("poll").connect("odd", server="192.0.2.8", service=15020)
        for name, second in (("poll", 1.5), ("odd", 2.5)):
            plant.at(0.5).read(name).send(name, 0, flags=RST)
            plant.at(second).write(name, 7, 1)
        plant.records += tagged.records
        run = self.compare(Site(self, {("a.pcap", "local"): in_order(plant)}))
        for row in self.rows(run, "new_peer"):
            missing = [] if row["feature_key"]["scope"]["vlans"] else [(1, 2, "unassigned_frame")]
            self.assertEqual(self.uncovered(row), missing)
        # The rule for values names no server, so it is about each of them.
        found = self.uncovered(self.row(run, "process_range"))
        self.assertIn((1, 3, "register_not_mapped", "unassigned_frame"), found)

    def test_a_port_of_modbus_in_one_file_is_one_in_the_others(self):
        before, after = Plant(), polling()
        before.at(-1).connect("odd", server="192.0.2.8", service=15020).read("odd")
        after.at(0.1).connect("odd", server="192.0.2.8", service=15020).send("odd", 0, flags=RST)
        after.at(2.5).write("odd", 7, 1)
        files = {("a.pcap", "local"): before, ("b.pcap", "local"): in_order(after)}
        run = self.compare(Site(self, files))
        found = self.uncovered(self.row(run, "process_range"))
        self.assertIn((2, 3, "register_not_mapped", "unassigned_frame"), found)

    def test_a_packet_of_one_of_two_connections_counts_if_it_can_have_a_message(self):
        """Neither connection has data, and an earlier one shows that the server speaks Modbus."""
        for data in (False, True):
            plant = Plant().at(-1).connect("known", client=OTHER, service=15020)
            plant.read("known").close("known")
            for name, second in (("first", 1.2), ("second", 1.4)):
                plant.at(second).connect(name, port=43000, service=15020).close(name)
            if data:
                plant.at(4.5).exchange("second", "0600640001", None)
            else:
                plant.at(4.5).send("second", 0, flags=ACK)
            plant.at(6).frame(build.ethernet(bytes(40), 0x8892))
            run = self.compare(Site(self, {("a.pcap", "local"): plant}))
            for feature in ("new_peer", "write_rate"):
                found = self.uncovered(self.row(run, feature), "held_out")
                with self.subTest(data=data, feature=feature):
                    self.assertEqual(found, [(4, 5, "unassigned_frame")] if data else [])

    def test_a_tunnel_that_nobody_can_read_uncovers_every_vlan(self):
        """The first part of a divided packet ends before the frame in the tunnel begins."""
        plant = polling(Plant(vlans=[20]))
        ends = (ip_address(f"198.51.100.{n}").packed for n in (1, 2))
        source, target = ends
        raw = build.udp(bytes(8) + plant.records[-1][1], source, target, 41000, 4789)
        packet = build.ipv4(raw[:16], build.PROTOCOL_UDP, source, target, fragment=0x2000)
        plant.at(2.5).frame(build.ethernet(packet))
        run = self.compare(Site(self, {("a.pcap", "local"): in_order(plant)}))
        for row in self.rows(run, "new_peer"):
            self.assertEqual(self.uncovered(row), [(2, 3, "unassigned_frame")])

    def test_a_fragment_speaks_for_itself(self):
        """The first fragment before it has the same number, and is of another packet."""
        plant = Plant().at(0).connect("poll").read("poll").close("poll")
        ends = [ip_address(f"192.0.2.{n}").packed for n in (1, 2)]
        first = build.ipv4(build.tcp(bytes(12), *ends, 41000, 443, 1, 1, 24, window=1), 6, *ends)
        for second, field in ((1.5, 0x2000), (2.5, 9)):
            plant.at(second).frame(build.ethernet(first[:6] + field.to_bytes(2, "big") + first[8:]))
        plant.at(5).frame(build.ethernet(bytes(40), 0x8892))
        run = self.compare(Site(self, {("a.pcap", "local"): plant}))
        for row in self.rows(run, "new_peer"):
            self.assertEqual(self.uncovered(row), [(2, 3, "unassigned_frame")])

    def test_a_packet_that_nobody_can_read_uncovers_its_second(self):
        plant = polling()
        plant.at(1.5)
        for _ in range(3):
            plant.frame(build.ethernet(bytes(40), 0x8892))  # PROFINET has no such message.
        plant.at(2.5).frame(build.ethernet(bytes(40), 0x8864))
        run = self.compare(Site(self, {("a.pcap", "local"): in_order(plant)}))
        for feature in ("new_peer", "write_rate"):
            for row in self.rows(run, feature):
                self.assertEqual(self.uncovered(row), [(2, 3, "unassigned_frame")])

    def test_a_lost_packet_is_from_one_end_to_the_other(self):
        def lost(key, ends, vlans=(), times=(5,)):
            point = baseline_inputs.Point()
            point.ports = {502}
            point.outside[unassigned.Outside(ends, vlans)].update(times)
            budget = rules.Budget({}, threading.Event())
            windows = dict(baseline=("2", "6"), held_out=("8", "10"))
            return rules.Outside(dict(bin_ns=2, **windows), point, budget).of(key)

        known = ("192.0.2.9", 40000), ("192.0.2.2", 502)
        cut = tuple((address, None) for address, _ in known)
        for client, address, wanted in (
            ("192.0.2.9", "192.0.2.2", True),
            ("192.0.2.2", "192.0.2.2", False),
            ("192.0.2.1", "192.0.2.2", False),
            (None, "192.0.2.2", True),
            (None, "192.0.2.1", False),
        ):
            key = dict(server=dict(address=address, port=502), scope=dict(vlans=[7]))
            key |= dict(client=client) if client else {}
            for ends in (known, known[::-1], cut, cut[::-1]):
                with self.subTest(client=client, address=address, ends=ends):
                    self.assertEqual(lost(key, ends, (7,)), {4} if wanted else set())
                    self.assertEqual(lost(key, ends, None), {4} if wanted else set())
                    self.assertEqual(lost(key, ends), set())
            # Nobody knows whose it is, or when it was.
            self.assertEqual(lost(key, ((None, None),) * 2, None, (3, None)), {2, None})
        self.assertEqual(lost(dict(capture_point="tap"), known), {4})
        # Other times do not matter to the rule.
        self.assertEqual(lost(dict(capture_point="tap"), known, times=(1, 7, 8, 10)), {8})
        self.assertEqual(lost(key, (known[0], ("192.0.2.1", 443)), (7,)), set())

    def test_a_file_without_times_is_named_and_covers_nothing(self):
        raw = polling().pcap()
        site = Site(self, {("a.pcap", "local"): raw, ("empty.pcap", "local"): raw[:24]})
        run = self.compare(site)
        named = [(row["file"], row["reason"]) for row in run["missing_files"]]
        self.assertEqual(named, [("empty.pcap", "no_packet_time")])
        self.assertEqual([row["files"] for row in run["captures"]], [["a.pcap"]])

    def test_a_request_from_before_the_capture_is_counted_and_uncovers_its_bin(self):
        plant = Plant().at(0).connect("poll", handshake=False)
        plant.exchange("poll", None, "03020001")
        for second in range(6):
            plant.at(second + 0.5).read("poll")
        site = Site(self, {("a.pcap", "local"): plant})
        run = self.compare(site, rule_set("new_function_code", certainty="candidate"))
        row = self.row(run, "new_function_code")
        self.assertEqual(self.uncovered(row), [(0, 1, "request_not_observed")])
        self.assertEqual(
            run["skipped"], [dict(rule="new_function_code", reason="request_not_observed", count=1)]
        )

    def test_a_connection_too_large_to_replay_is_named_and_uncovers_its_own_time(self):
        plant = polling()
        plant.at(1.2).connect("busy", client=OTHER)
        for _ in range(60):
            plant.read("busy")
        plant.at(4.5).connect("new", client=INTRUDER).read("new")
        plant.connect("odd", client="192.0.2.6", service=1502).read("odd")
        plant.connect("both", client="192.0.2.7", port=502).read("both")
        site = Site(self, {("a.pcap", "local"): in_order(plant)})
        with patch.object(semantic_search.job_key, "MAX_RESULT", 1 << 20):
            run = self.compare(site)
        named = {
            (row["initiator"]["address"], row["responder"]["port"]): row["reason"]
            for row in run["not_evaluated"]
        }
        # Only one end on port 502 says which side is the server.
        roles = dict.fromkeys([("192.0.2.6", 1502), ("192.0.2.7", 502)], "message_role_unknown")
        self.assertEqual(named, {(OTHER, 502): "replay_limit", **roles})
        self.assertEqual(self.outcome(run, "new_peer", client=INTRUDER)[0], "alert")
        self.assertEqual(self.uncovered(self.row(run, "write_rate")), [(1, 2, "replay_limit")])
        # Nothing else was in the way, so a later run reads it.
        self.assertEqual(self.row(self.compare(site), "write_rate")["denominator"], 4)

    def test_a_run_that_spent_its_replay_budget_continues_when_repeated(self):
        plant = polling(polling(), name="other", client=OTHER)
        site = Site(self, {("a.pcap", "local"): in_order(plant)})
        with patch.dict(semantic_search.MAXIMUM, replay_jobs=1):
            first, second = (self.compare(site, rule_set("write_rate")) for _ in range(2))
        self.assertEqual([row["reason"] for row in first["not_evaluated"]], ["replay_budget"])
        self.assertEqual(self.row(first, "write_rate")["denominator"], 0)
        self.assertEqual(second["not_evaluated"], [])
        self.assertEqual(self.row(second, "write_rate")["denominator"], 4)
        diff = site.call("baseline-diff", dict(old=first["run"], new=second["run"]))
        self.assertEqual(diff["changed_inputs"], ["sources_sha256"])
        self.assertEqual([row["change"] for row in diff["changes"]], ["coverage_gained"])

    def test_a_rule_without_a_matching_request_reports_its_true_coverage(self):
        plant = Plant().at(0).connect("poll")
        for second in range(6):
            plant.at(second + 0.5).read("poll")
        site = Site(self, {("a.pcap", "local"): plant})
        row = self.row(self.compare(site, rule_set("write_rate")), "write_rate")
        self.assertEqual(row["feature_key"], dict(capture_point="local"))
        self.assertEqual((row["denominator"], row["baseline"], row["observed"]), (4, 0, 0))
        self.assertEqual(row["outcome"], "no_alert")

    def test_provider_drops_uncover_every_bin_of_a_live_recording(self):
        site = Site(self, {("a.pcap", "local"): polling()})
        repo = site.workspace.repo
        _, inputs = repo.open_snapshot(repo.load(), site.pin)
        ((name, data),) = inputs.items()
        for drops, reasons in ((None, set()), ("0", set()), ("3", {"capture_drops"})):
            live = dict(statistics=dict(isb_ifdrop=drops, isb_osdrop=None))
            point = baseline_inputs.Point()
            baseline_inputs._captures(
                dict(data, live=live),
                name,
                semantic_search.sessions(data),
                point,
                lambda: None,
            )
            self.assertEqual({loss.reason for loss in point.losses}, reasons)


class Checked(Case):
    """Whether what an alert rests on was read from the packets a second time."""

    def site(self):
        plant = polling(polling(), name="other", client=OTHER)
        plant.at(1.2).connect("else", server="192.0.2.7").read("else", 1, 1)
        plant.at(4.5).connect("new", client=INTRUDER).read("new", 100, 9000)
        return Site(self, {("a.pcap", "local"): in_order(plant)}, model=register_map())

    def alerts(self, run):
        return {
            row["rule"]["feature"]: (row["outcome"], *row["checked"].values())
            for row in rules.comparisons(run)
            if "alert" in row
        }

    def test_an_alert_was_read_a_second_time_with_all_that_could_contradict_it(self):
        site = self.site()
        again = replay.Replay.agree
        with patch.object(replay.Replay, "agree", autospec=True, side_effect=again) as read_again:
            run = self.compare(site)
        # Nobody but the new client itself can show that it was there before.
        expected = dict(new_peer=("alert", 1, 1), process_range=("alert", 3, 3))
        self.assertEqual(self.alerts(run), expected)
        # Each connection once, and none of another device.
        self.assertEqual((read_again.call_count, run["checked"]), (3, dict(connections=3, of=3)))

    def test_what_nobody_read_a_second_time_gives_candidates(self):
        site = self.site()
        for most, new, value in ((0, 0, 0), (1, 1, 1), (2, 1, 1), (3, 1, 3)):
            run = self.compare(site, limits=dict(checks=most))
            expected = dict(
                new_peer=("alert" if new else "candidate_alert", new, 1),
                process_range=("alert" if value == 3 else "candidate_alert", value, 3),
            )
            with self.subTest(most):
                self.assertEqual(self.alerts(run), expected)
                self.assertEqual(run["checked"], dict(connections=max(new, value), of=3))
        # Neither does a rule that asks for candidates.
        run = self.compare(site, rule_set("new_peer", certainty="candidate"))
        self.assertEqual(self.alerts(run), dict(new_peer=("candidate_alert", 1, 1)))

    def test_a_connection_that_was_never_decoded_leaves_a_candidate(self):
        """It can have the client in the baseline."""
        plant = polling()
        plant.at(1.2).connect("old", client=INTRUDER).read("old")
        plant.at(4.5).connect("new", client=INTRUDER).read("new")
        site = Site(self, {("a.pcap", "local"): in_order(plant)})
        document = rule_set("new_peer", minimum_coverage=dict(numerator=1, denominator=2))
        repo = site.workspace.repo
        ((_, data),) = repo.open_snapshot(repo.load(), site.pin)[1].items()
        sessions = semantic_search.sessions(data)
        old = plant.connections["old"]["ends"][0][1]
        units = semantic_search.units

        def last(*args):
            def is_old(unit):
                return sessions[unit.job["inputs"]["session"]]["initiator"]["port"] == old

            return iter(sorted(units(*args), key=is_old))

        with (
            patch.object(semantic_search, "units", last),
            patch.dict(semantic_search.MAXIMUM, replay_jobs=2),
        ):
            run = self.compare(site, document)
        self.assertEqual([row["reason"] for row in run["not_evaluated"]], ["replay_budget"])
        self.assertEqual(self.alerts(run), dict(new_peer=("candidate_alert", 1, 2)))
        self.assertEqual(run["checked"], dict(connections=1, of=2))

    def test_a_connection_whose_device_nobody_knows_leaves_a_candidate(self):
        """Both ends have the port of a device. It can have the client in the baseline."""
        plant = polling()
        plant.at(1.2).connect("both", client=INTRUDER, port=502).read("both")
        plant.at(4.5).connect("new", client=INTRUDER).read("new")
        document = rule_set("new_peer", minimum_coverage=dict(numerator=1, denominator=2))
        run = self.compare(Site(self, {("a.pcap", "local"): in_order(plant)}), document)
        self.assertEqual([row["reason"] for row in run["not_evaluated"]], ["message_role_unknown"])
        self.assertEqual(self.alerts(run), dict(new_peer=("candidate_alert", 1, 2)))

    def test_a_port_that_only_another_file_names_leaves_a_candidate(self):
        before, after = polling(), Plant()
        before.at(1.2).connect("old", client=INTRUDER, port=43000).read("old")
        after.at(4.5).connect("new", client=INTRUDER).read("new")
        files = {("a.pcap", "local"): in_order(before), ("b.pcap", "local"): after}
        known = baseline_inputs._known_role

        def named(row):
            return known(row) and row["initiator"]["port"] != 43000

        document = rule_set("new_peer", minimum_coverage=dict(numerator=1, denominator=2))
        with patch.object(baseline_inputs, "_known_role", named):
            run = self.compare(Site(self, files), document)
        self.assertEqual([row["reason"] for row in run["not_evaluated"]], ["message_role_unknown"])
        self.assertEqual(self.alerts(run), dict(new_peer=("candidate_alert", 1, 2)))

    def test_a_row_that_does_not_come_out_of_its_packets_again_gives_no_run(self):
        site = self.site()
        build = helpers.rows

        def other(*args):
            made, *others = build(*args)
            made["exchanges"][0]["client"]["address"] = "192.0.2.77"
            return made, *others

        self.compare(site)
        with (
            patch.object(helpers, "rows", other),
            self.assertRaisesRegex(Problem, "reproduction_mismatch"),
        ):
            self.compare(site)

    def test_a_run_from_before_nobody_checked_it_still_opens(self):
        folder = self.enterContext(tempfile.TemporaryDirectory())
        repo = SimpleNamespace(path=Path(folder))
        (repo.path / "baselines").mkdir()
        earlier = read(SAMPLES / "anomaly-run.v1.json")
        schema = Validator(read(rules.SCHEMAS / "anomaly-run.v1.schema.json"))
        self.assertEqual(schema.errors(earlier), [])
        (repo.path / "baselines" / earlier["run"]).write_bytes(canonical(earlier))
        self.assertEqual(baseline._load(repo, earlier["run"]), earlier)
        # Nobody can give it the name of a newer one.
        forged = dict(earlier, schema=rules.RUN)
        forged["run"] = digest({k: v for k, v in forged.items() if k != "run"})
        with self.assertRaises((Problem, KeyError)):
            baseline._check(forged, forged["run"])


class Files(Case):
    def test_two_days_from_one_point_compare_as_the_guide_shows(self):
        captures = {
            (path.name, "plant"): path.read_bytes()
            for path in sorted(SEMANTICS.glob("modbus_baseline_day?.pcap"))
        }
        document = read(SEMANTICS / "modbus_baseline.rules.json")
        site = Site(self, captures, model=guide.register_map())
        run = self.compare(site, document)
        alerts = [
            (row["reason"], row["clients"][0]["address"], row["baseline"], row["observed"])
            for row in rules.comparisons(run)
            if row["outcome"] == "alert"
        ]
        self.assertEqual(
            alerts,
            [
                ("peer_not_in_baseline", INTRUDER, 0, 2),
                ("function_not_in_baseline", INTRUDER, 0, 1),
                ("function_not_in_baseline", INTRUDER, 0, 1),
                ("write_rate_above_threshold", "192.0.2.1", 1, 5),
                (
                    "outside_baseline_range",
                    "192.0.2.1",
                    dict(minimum="4", maximum="22/5", readings=15, candidates=0),
                    dict(minimum="43/10", maximum="9", readings=3, candidates=0),
                ),
            ],
        )
        self.assertEqual({r["denominator"] for r in rules.comparisons(run)}, {5})
        others = {r["outcome"] for r in rules.comparisons(run) if "alert" not in r}
        self.assertEqual(others, {"no_alert"})
        self.assertEqual([c["files"] for c in run["captures"]], [[n] for n, _ in captures])
        # The checked-in example is this run. Only its digests depend on the build.
        golden = read(SAMPLES / "anomaly-run.v2.json")
        self.assertEqual(anonymous(golden), anonymous(run))
        self.assertEqual(self.validator.errors(golden), [])
        baseline._check(golden, golden["run"])
        self.assertEqual(read(SAMPLES / "baseline-rules.v1.json"), document)

    def test_files_that_overlap_are_disclosed_and_raise_no_write_alert(self):
        plant = polling(during={4: lambda p: p.write("poll", 100, 1).write("poll", 100, 1)})
        plant.at(4.7).connect("new", client=INTRUDER).read("new")
        site = Site(self, {("a.pcap", "local"): in_order(plant)})
        self.assertEqual(self.outcome(self.compare(site), "write_rate")[0], "alert")
        late = Plant()
        late.records = [record for record in plant.records if record[0] >= START + 4 * SECOND]
        site = Site(self, {("a.pcap", "local"): plant, ("late.pcap", "local"): late})
        # The second file begins within a connection.
        run = self.compare(site, rule_set(certainty="candidate"))
        (overlap,) = run["overlaps"]
        self.assertEqual((int(overlap["first_ns"]) - START) // SECOND, 4)
        rate = self.row(run, "write_rate")
        self.assertEqual((rate["reason"], rate["observed"]), ("overlapping_files", None))
        self.assertEqual(self.uncovered(rate, "held_out"), [(4, 5, "overlapping_files")])
        self.assertEqual(self.outcome(run, "new_peer", client=INTRUDER)[0], "candidate_alert")

    def test_another_point_or_vlan_is_no_baseline_for_this_one(self):
        def visits(plant, *seconds):
            for second in seconds:
                plant.at(second).connect(second, client=INTRUDER).read(second)
            return plant

        relay = visits(polling(), 1.5)
        tagged = visits(Plant(vlans=[20]), 2.5)
        local = visits(polling(), 4.5)
        local.records += tagged.records
        site = Site(
            self, {("a.pcap", "local"): in_order(local), ("b.pcap", "relay"): in_order(relay)}
        )
        run = self.compare(site)
        found = {
            tuple(row["feature_key"]["scope"]["vlans"]): row["outcome"]
            for row in self.rows(run, "new_peer", client=INTRUDER)
        }
        self.assertEqual(found, {(): "alert", (20,): "no_alert"})
        document = rule_set("new_peer", baseline=(1, 4), point="relay")
        row = self.row(self.compare(site, document), "new_peer", client=INTRUDER)
        self.assertEqual((row["baseline"], row["outcome"]), (1, "no_alert"))

    def test_a_rotation_is_one_capture_until_a_file_is_missing(self):
        whole = polling()
        whole.at(4.5).connect("new", client=INTRUDER).read("new")
        parts = [Plant() for _ in range(3)]
        for record in in_order(whole).records:
            second = (record[0] - START) / SECOND
            parts[0 if second < 1.6 else 1 if second < 2.4 else 2].records.append(record)
        for missing in (False, True):
            site = Site(self, {("b.pcap", "relay"): polling()})
            folder = site.sources / "rotation"
            folder.mkdir()
            chain = rotation([part.pcap() for part in parts])
            (folder / "chain.json").write_bytes(canonical(chain))
            for n, part in enumerate(parts, 1):
                if not missing or n != 2:
                    (folder / f"{n}.pcap").write_bytes(part.pcap())
            site.call("import", dict(path="rotation/chain.json", gaps=[2] if missing else []))
            site.pin = site.call("refresh", {})["snapshot"]
            run = self.compare(site)
            row = self.row(run, "new_peer", client=INTRUDER)
            if missing:
                gap = [(1, 2, "partly_captured"), (2, 3, "not_captured"), (3, 4, "partly_captured")]
                self.assertEqual([m["file"] for m in run["missing_files"]], ["tap.pcap v2"])
                self.assertEqual(self.uncovered(row), gap)
                self.assertEqual(row["outcome"], "partial_scope")
            else:
                self.assertEqual((row["outcome"], row["denominator"]), ("alert", 4))
                (capture,) = run["captures"]
                self.assertEqual(capture["files"], [f"tap.pcap v{n}" for n in (1, 2, 3)])


def anonymous(run):
    return json.loads(re.sub(r"[0-9a-f]{64}", "#", canonical(run).decode()))


def rotation(parts):
    """A capture-chain.v1 declaration for files of one interface at the point `local`."""

    def sized(data):
        return struct.pack("<I", len(data)) + data

    epoch = digest(len(parts))
    header = b"pcap-evidence.capture-chain.header.v1\0" + sized(b"local") + bytes.fromhex(epoch)
    members = []
    for n, raw in enumerate(parts, 1):
        source = hashlib.sha256(raw).digest()
        member = b"pcap-evidence.capture-chain.member.v1\0" + struct.pack("<I", n)
        member += b"".join(map(sized, (b"local", b"tap.pcap", f"v{n}".encode())))
        member += b"\1" + source + struct.pack("<IIII", 1, 0, 0, 7)
        members.append(
            dict(
                sequence=n,
                object=dict(store="local", key="tap.pcap", version=f"v{n}"),
                expected_sha256=source.hex(),
                mappings=[dict(section=0, interface=0, logical=7)],
                sha256=hashlib.sha256(member).hexdigest(),
            )
        )
    return dict(
        schema="pcap-evidence.capture-chain.v1",
        header=dict(
            capture_point="local",
            epoch=epoch,
            interfaces=[dict(id=7, link_type=1, name=None)],
            sha256=hashlib.sha256(header + struct.pack("<IIIB", 1, 7, 1, 0)).hexdigest(),
        ),
        members=members,
    )


class Runs(Case):
    @classmethod
    def setUpClass(cls):
        plant = polling()
        plant.at(2.5).connect("service", client=OTHER).read("service", 100, 2002)
        plant.at(4.5).connect("new", client=INTRUDER)
        plant.exchange("new", "0500640000", "0500640000").write("new", 100, 1)
        plant.at(4.7).connect("again", client=OTHER, port=43000).write("again", 100, 1)
        cls.site = Site(cls, {("a.pcap", "local"): in_order(plant)}, model=register_map())
        cls.run1 = cls.site.call("baseline-run", dict(snapshot=cls.site.pin, rules=rule_set()))

    addCleanup = classmethod(lambda cls, *args, **kw: cls.addClassCleanup(*args, **kw))

    def changed(self, feature, **changes):
        document = rule_set()
        for item in document["rules"]:
            if item["feature"] == feature:
                item.update(changes)
        return self.compare(self.site, document)

    def test_an_exclusion_counts_what_it_removed_from_each_window(self):
        run = self.changed("new_peer", exclusions=[dict(client=INTRUDER), dict(function=6)])
        row = self.row(run, "new_peer", client=INTRUDER)
        self.assertEqual((row["outcome"], row["observed"]), ("no_alert", 0))
        self.assertEqual(
            [(e["baseline"], e["held_out"]) for e in row["excluded"]], [(0, 2), (0, 0)]
        )
        row = self.row(run, "new_peer", client="192.0.2.1")
        self.assertEqual(
            [(e["baseline"], e["held_out"]) for e in row["excluded"]], [(0, 0), (4, 1)]
        )
        run = self.changed("write_rate", exclusions=[interval(4, 5)])
        row = self.row(run, "write_rate")
        self.assertEqual((row["outcome"], row["excluded"][0]["held_out"]), ("no_alert", 4))

    def test_a_peer_seen_only_in_an_excluded_interval_is_not_new(self):
        known = self.row(self.run1, "new_peer", client=OTHER)
        self.assertEqual((known["baseline"], known["outcome"]), (1, "no_alert"))
        for minimum in ({}, dict(minimum_coverage=dict(numerator=3, denominator=4))):
            run = self.changed("new_peer", exclusions=[interval(2, 3)], **minimum)
            row = self.row(run, "new_peer", client=OTHER)
            self.assertEqual(
                (row["outcome"], row["reason"]), ("partial_scope", "baseline_coverage")
            )
            self.assertEqual(self.uncovered(row), [(2, 3, "excluded_interval")])
            self.assertEqual(row["excluded"][0]["baseline"], 1)
        # With three of four bins required, a host never seen at all is still new.
        self.assertEqual(self.outcome(run, "new_peer", client=INTRUDER)[0], "alert")

    def test_a_diff_names_what_changed_and_never_reports_lost_coverage_as_removed(self):
        def diff(other):
            return self.site.call("baseline-diff", dict(old=self.run1["run"], new=other["run"]))

        def changes(result, rule):
            return {
                (row["feature_key"].get("client"), row["change"])
                for row in result["changes"]
                if row["rule"] == rule
            }

        self.assertEqual(diff(self.run1)["changes"], [])
        # The baseline now begins a second before the capture does.
        start = str(START - SECOND)
        lost = diff(self.changed("new_peer", baseline=[start, str(START + 4 * SECOND)]))
        self.assertEqual(changes(lost, "new_peer"), {(INTRUDER, "coverage_lost")})
        self.assertEqual(lost["changed_inputs"], ["rules_sha256"])
        (row,) = lost["changes"]
        self.assertEqual(row["feature_key"]["server"]["address"], "192.0.2.2")
        self.assertEqual(int(row["start_ns"]), START + 4 * SECOND)
        self.assertEqual((row["old"]["outcome"], row["new"]["outcome"]), ("alert", "partial_scope"))
        self.assertEqual((row["new"]["denominator"], row["new"]["baseline_bins"]), (4, 5))
        gone = diff(self.changed("new_peer", exclusions=[dict(client=INTRUDER)]))
        self.assertEqual(changes(gone, "new_peer"), {(INTRUDER, "removed")})
        window = [str(START + n * SECOND) for n in (5, 6)]
        moved = diff(self.changed("write_rate", held_out=window))
        self.assertEqual(changes(moved, "write_rate"), {(None, "not_compared")})
        self.assertIsNone(moved["changes"][0]["new"])
        back = self.site.call("baseline-diff", dict(old=gone["new"], new=gone["old"]))
        self.assertEqual(changes(back, "new_peer"), {(INTRUDER, "added")})
        wider = diff(self.changed("write_rate", threshold=dict(numerator=3, denominator=2)))
        self.assertEqual(changes(wider, "write_rate"), {(None, "changed")})

    def test_a_case_cites_an_alert_and_keeps_each_review_beside_the_note(self):
        call, repo = self.site.call, self.site.workspace.repo
        alert = self.row(self.run1, "write_rate")
        first = alert["evidence"][0]
        opened = call("open", dict(snapshot=self.site.pin, link=first["link"]))
        (bundle,) = [b for b in opened["bundles"] if int(b["transaction"]) == first["transaction"]]
        ref = dict(run=self.run1["run"], alert=alert["alert"])
        selection = dict(link=first["link"], bundle_sha256=bundle["bundle_sha256"], baseline=ref)
        # The whole run comes along, and with it the addresses of devices without any packet.
        seen = call("case-preview", dict(snapshot=self.site.pin, selections=[selection]))
        cited = seen["findings"][0]["cites"]["baseline"]
        expected = dict(documents=3, other_addresses=[OTHER, INTRUDER], other_sessions=2)
        self.assertEqual(cited, expected)
        note = "Pump 3 was in maintenance."
        receipt = call(
            "case-export",
            dict(snapshot=self.site.pin, selections=[selection], include_raw_bytes=True, note=note),
        )
        held = {
            (d["kind"], d["key"])
            for d in retention.record(repo.path, receipt["pin"])["dependencies"]
        }
        self.assertLessEqual(
            {("rule_set", digest(rule_set())), ("anomaly_run", digest(self.run1))}, held
        )
        self.assertEqual(
            call("baseline-evict", dict(run=ref["run"]))["outcome"], "retained_pinned_by_case"
        )
        other = dict(first["link"], snapshot=digest("other"))
        with self.assertRaisesRegex(Problem, "invalid_request"):
            baseline.citation(repo, other, ref, bundle)
        path = repo.path.parent / receipt["file"]
        raw = path.read_bytes()
        identity, manifest, files = casefile.unpack(raw)
        del files["findings/0/attachments/" + digest(rule_set())]
        _, tampered = casefile.encode(manifest, files)
        with self.assertRaisesRegex(Problem, "closure_claim_unsupported") as issue:
            case_reader.verify(tampered)
        self.assertIn("baseline", issue.exception.details["categories"])
        stored = repo.path / "baselines" / ref["run"]
        before = stored.read_bytes()
        current, lines = identity, [note]
        for label in ("useful", "benign", "unknown", "dismissed"):
            revised = call(
                "baseline-review",
                dict(manifest_sha256=current, alert=alert["alert"], label=label),
            )
            _, manifest, files = casefile.unpack((repo.path.parent / revised["file"]).read_bytes())
            self.assertEqual(manifest["previous"], current)
            current = revised["manifest_sha256"]
            lines.append(canonical(dict(alert=alert["alert"], review=label)).decode())
            self.assertEqual(files["note.txt"].decode().splitlines(), lines)
        self.assertEqual((path.read_bytes(), stored.read_bytes()), (raw, before))
        self.assertEqual(case_reader.verify(raw)["manifest_sha256"], identity)

    def test_a_run_is_repeatable_and_an_unpinned_one_can_be_evicted(self):
        self.assertEqual(self.compare(self.site), self.run1)
        self.assertEqual(self.site.call("baseline-open", dict(run=self.run1["run"])), self.run1)
        other = self.changed("write_rate", version=2)
        alerts = [
            {r["alert"] for r in rules.comparisons(run) if "alert" in r}
            for run in (self.run1, other)
        ]
        self.assertFalse(alerts[0] & alerts[1])
        self.assertEqual(
            self.site.call("baseline-evict", dict(run=other["run"]))["outcome"], "evicted"
        )
        with self.assertRaisesRegex(Problem, "snapshot_dependency_missing"):
            self.site.call("baseline-open", dict(run=other["run"]))

    def test_a_run_whose_parts_disagree_is_refused_though_its_digest_is_right(self):
        def sources(run):
            run["not_evaluated"].append(dict(reason="hidden"))

        def rule_text(run):
            for row in [*run["rules"]["rules"], *(r["rule"] for r in run["results"])]:
                row["bin_ns"] = 9

        def finding(run):
            next(b for r in run["results"] for b in r["bins"] if "alert" in b)["alert"] = "0" * 64

        def unread(run):
            next(b for r in run["results"] for b in r["bins"] if "alert" in b)["checked"]["of"] += 1

        def outcome(run):
            for row in run["results"]:
                for item in row["bins"]:
                    item["outcome"] = "no_alert"

        for change in (sources, rule_text, finding, unread, outcome):
            forged = deepcopy(self.run1)
            change(forged)
            forged["run"] = digest({k: v for k, v in forged.items() if k != "run"})
            with self.subTest(change=change.__name__), self.assertRaises(Problem):
                baseline._check(forged, forged["run"])

    def test_a_limit_or_a_cancellation_publishes_nothing(self):
        folder = self.site.workspace.repo.path / "baselines"
        before = set(folder.iterdir())
        for limit in ("feature_keys", "bins", "state_bytes", "alerts", "output_bytes", "time_ms"):
            with (
                self.subTest(limit=limit),
                self.assertRaisesRegex(Problem, "baseline_limit") as issue,
            ):
                self.compare(self.site, limits={limit: 0})
            self.assertEqual(issue.exception.artifact, limit)
        original = baseline.seal

        def cancel(path, run):
            original(path, run)
            self.assertTrue(self.site.call("cancel", {})["requested"])

        with (
            patch.object(baseline, "seal", side_effect=cancel),
            self.assertRaisesRegex(Problem, "import_cancelled"),
        ):
            self.compare(self.site, limits=dict(alerts=5))
        self.assertEqual(set(folder.iterdir()), before)

    def test_fewer_evidence_links_shorten_the_sample_and_not_the_run(self):
        run = self.compare(self.site, limits=dict(evidence_links=1))
        rate = self.row(run, "write_rate")
        self.assertEqual((len(rate["evidence"]), rate["evidence_count"]), (1, 4))
        self.assertEqual([c["count"] for c in rate["clients"]], [2])


class Rules(unittest.TestCase):
    """Edges that need exact times. The observations are written by hand."""

    def evaluate(self, feature, times, **changes):
        point = baseline_inputs.Point()
        point.captures.append(
            dict(input="a", files=["a"], interfaces=[0], first=START, last=START + 9 * SECOND)
        )
        for n, seconds in enumerate(times):
            point.requests.append(
                dict(
                    at=START + round(seconds * SECOND) if seconds < 9 else START + int(seconds),
                    scope=dict(interface=0, vlans=[]),
                    server=dict(address="192.0.2.2", port=502),
                    unit_id=1,
                    client="192.0.2.1",
                    function=6,
                    write=True,
                    verified=True,
                    evidence=dict(id=str(n)),
                )
            )
        document = dict(rules=[rule(feature, **changes)])
        budget = rules.Budget({}, threading.Event())
        (result,), _ = rules.evaluate(document, dict(local=point), budget)
        return result, [item["outcome"] for item in result["bins"]]

    def test_windows_include_their_start_and_exclude_their_end(self):
        last_ns = 1 / SECOND
        for times, baseline_count, observed in (
            ((0, 4), 1, 1),
            ((4 - last_ns, 4), 1, 1),
            ((4, 5 - last_ns), 0, 2),
            ((3, 5), 1, 0),
        ):
            result, _ = self.evaluate("new_peer", times)
            self.assertEqual(result["baseline"], baseline_count, times)
            self.assertEqual(result["bins"][0]["observed"], observed, times)

    def test_an_exclusion_counts_each_request_in_the_window_it_lies_in(self):
        result, _ = self.evaluate("new_peer", (3, 4, 5), exclusions=[dict(function=6)])
        (excluded,) = result["excluded"]
        self.assertEqual((excluded["baseline"], excluded["held_out"]), (1, 1))

    def test_an_excluded_interval_excludes_its_own_end(self):
        result, _ = self.evaluate("write_rate", (1, 1.5, 2, 4), exclusions=[interval(1, 2)])
        self.assertEqual(result["excluded"][0]["baseline"], 2)
        self.assertEqual(result["baseline"], 1)

    def test_a_write_rate_alerts_strictly_above_the_exact_threshold(self):
        base = (0.1, 0.2, 1.1, 2.1, 3.1)
        for count, outcome in ((3, "no_alert"), (4, "alert")):
            times = (*base, *(4 + n / 10 for n in range(count)))
            _, outcomes = self.evaluate(
                "write_rate", times, threshold=dict(numerator=3, denominator=2)
            )
            self.assertEqual(outcomes, [outcome])

    def test_the_last_nanosecond_of_a_bin_must_be_captured(self):
        for last, covered in ((4 * SECOND - 1, 4), (4 * SECOND - 2, 3)):
            point = baseline_inputs.Point()
            point.captures.append(
                dict(input="a", files=["a"], interfaces=[0], first=START, last=START + last)
            )
            chosen, budget = rule("new_peer"), rules.Budget({}, threading.Event())
            outside = rules.Outside(chosen, point, budget)
            counts, _, _ = rules.coverage(chosen, {}, point, (), outside, budget)
            self.assertEqual(counts["baseline"]["covered"], covered)

    def planned(self, clients, reads, **limits):
        """An alert for each client, and so many connections of each in the baseline."""
        scope = dict(interface=0, vlans=[])
        server = dict(address="192.0.2.2", port=502)
        chosen = rule("new_peer")
        results = [
            dict(
                rule=chosen,
                feature_key=dict(scope=scope, server=server, unit_id=1, client=f"client {n}"),
                bins=[dict(start_ns=str(START + 4 * SECOND), outcome="alert")],
            )
            for n in range(clients)
        ]
        point = baseline_inputs.Point()
        place = canonical(scope).decode()
        for n in range(clients * reads):
            ends = (f"client {n % clients}", 40000), (server["address"], server["port"])
            at = START + n % 4 * SECOND
            point.read.append(baseline_inputs.Read(f"{n:08}", str(n), place, ends, at, at))
        budget = rules.Budget(limits, threading.Event())
        return results, dict(local=point), budget

    def test_many_connections_and_keys_are_planned_in_time(self):
        results, points, budget = self.planned(1024, 20, checks=0, time_ms=20000)
        told = rules.check(results, points, self.fail, budget)
        self.assertEqual(told, dict(connections=0, of=20480))
        self.assertEqual({r["bins"][0]["checked"]["of"] for r in results}, {20})
        budget.flag.set()
        with self.assertRaisesRegex(Problem, "import_cancelled"):
            rules.check(*self.planned(1, 1)[:2], self.fail, budget)

    def test_planning_stops_when_the_time_is_over(self):
        """Each look at the clock takes a millisecond."""
        for clients, reads in ((1, 2000), (2000, 0)):
            clock = itertools.count(0, 1000000)
            with (
                self.subTest(clients=clients),
                patch.object(rules.time, "monotonic_ns", lambda clock=clock: next(clock)),
                self.assertRaisesRegex(Problem, "baseline_limit"),
            ):
                results, points, budget = self.planned(clients, reads, time_ms=1000)
                rules.check(results, points, self.fail, budget)

    def test_an_alert_that_cannot_be_certain_takes_no_place_of_another(self):
        results, points, budget = self.planned(2, 2, checks=3)
        read = points["local"].read
        read.append(read[0]._replace(key="unread", job=None))
        again = []
        rules.check(results, points, again.append, budget)
        self.assertEqual(again, ["1", "3"])
        outcomes = [result["bins"][0]["outcome"] for result in results]
        self.assertEqual(outcomes, ["candidate_alert", "alert"])

    def test_reading_again_takes_half_of_the_time_that_is_left(self):
        for each, count in ((60, 2), (1, 4), (5000, 1)):
            now = [0]
            read = []
            with patch.object(rules.time, "monotonic_ns", lambda now=now: now[0]):
                results, points, budget = self.planned(4, 1, time_ms=200)

                def again(job, now=now, each=each, read=read):
                    read.append(job)
                    now[0] += each * 1000000

                rules.check(results, points, again, budget)
                # However long one of them took, the run has the time that was promised to it.
                budget.check()
                self.assertGreaterEqual(budget.remaining_ms(), 100)
            with self.subTest(each):
                self.assertEqual(len(read), count)
                outcomes = [r["bins"][0]["outcome"] for r in results]
                self.assertEqual(
                    sorted(outcomes), ["alert"] * count + ["candidate_alert"] * (4 - count)
                )

    def test_a_rules_document_is_checked_before_anything_runs(self):
        document = rule_set()
        rules.validate(document)
        for field, value, name in (
            ("bin_ns", 0, "rules"),
            ("execute", "not data", "rules"),
            ("threshold", "outside_range", "threshold"),
            ("minimum_coverage", dict(numerator=5, denominator=4), "minimum_coverage"),
            ("held_out", ["0", "1"], "windows"),
            ("bin_ns", 3 * SECOND, "bin_alignment"),
            ("exclusions", [interval(2, 2)], "interval"),
            ("exclusions", [dict(client="pump")], "client"),
        ):
            bad = deepcopy(document)
            bad["rules"][0][field] = value
            with self.subTest(field=field), self.assertRaises(Problem) as issue:
                rules.validate(bad)
            self.assertEqual(issue.exception.artifact, name)
        with self.assertRaises(Problem) as issue:
            rules.validate(dict(document, rules=[document["rules"][0]] * 2))
        self.assertEqual(issue.exception.artifact, "rule_id")

    def test_budgets_stop_at_their_limit(self):
        for name, limit in rules.DEFAULTS.items():
            budget = rules.Budget({}, threading.Event())
            budget.charge(name, limit)
            with self.assertRaisesRegex(Problem, "baseline_limit") as issue:
                budget.charge(name)
            self.assertEqual(issue.exception.artifact, name)


if __name__ == "__main__":
    unittest.main()
