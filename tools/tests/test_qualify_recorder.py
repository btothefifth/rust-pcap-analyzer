"""The qualification of a recorder: its profiles, its traffic and one short run."""

import json
import tempfile
import time
import unittest
from argparse import Namespace
from collections import Counter, defaultdict
from pathlib import Path
from unittest.mock import Mock, patch

from scripts import qualify_recorder, recorder_traffic
from tools.desktop.investigation.recorder import SCHEMA
from tools.tests.captures import SECOND
from tools.tests.native import binary
from tools.tests.test_rotation_store import recorded

BEGIN = 1_800_000_000 * SECOND


class Contract(unittest.TestCase):
    def setUp(self):
        self.contract = qualify_recorder.load(qualify_recorder.PROFILES)

    def test_every_profile_can_be_made(self):
        for name, profile in self.contract["profiles"].items():
            with self.subTest(name):
                traffic = recorder_traffic.Traffic(profile, 1, BEGIN)
                raw, packets = traffic.until(BEGIN + 2 * SECOND)
                more, last = traffic.until(BEGIN + 3 * SECOND, last=True)
                self.assertGreater(packets, 0)
                self.assertGreater(last, 0)
                self.assertNotEqual(raw, more)

    def test_what_nobody_measured_is_not_met(self):
        rows = qualify_recorder.judge(self.contract["targets"], dict(open_p95_seconds=2))
        results = {row["target"]: row["result"] for row in rows}
        self.assertEqual(results.pop("open_p95_seconds"), "met")
        self.assertEqual(set(results.values()), {"not_measured"})
        (row,) = qualify_recorder.judge(dict(open_p95_seconds=1), dict(open_p95_seconds=2))
        self.assertEqual(row["result"], "missed")

    def test_a_target_is_met_only_by_requests_that_were_answered(self):
        found = qualify_recorder.percentiles([0.1] * 19, refused=1)
        self.assertEqual((found["count"], found["refused"], found["p95"]), (20, 1, 0.1))
        found = qualify_recorder.percentiles([0.1] * 18, refused=2)
        self.assertEqual((found["p50"], found["p95"], found["longest"]), (0.1, None, 0.1))
        self.assertIsNone(qualify_recorder.percentiles([], refused=3)["p50"])
        targets = dict(a=1, b=1, c=1)
        rows = qualify_recorder.judge(targets, dict(c=5), refused=["a"], without=["c"])
        results = [row["result"] for row in rows]
        self.assertEqual(results, ["missed", "not_measured", "not_applicable"])

    def test_what_the_owner_sets_is_a_target(self):
        self.assertEqual(qualify_recorder.agreed(self.contract), self.contract["targets"])
        self.contract["owner"]["service"]["seconds_until_searchable"] = 30
        targets = qualify_recorder.agreed(self.contract)
        self.assertEqual(targets["until_searchable_p95_seconds"], 30)

    def test_a_program_that_is_too_slow_is_noticed(self):
        """One file after the other is worked on for `slow` times as long as it lasted."""
        for slow, length, seconds in (
            (0.5, 10, 300),
            (0.9, 10, 1800),
            (0.8, 30, 300),
            (1.1, 10, 300),
            (1.3, 10, 120),
            (1.5, 30, 300),
            (4, 30, 120),
        ):
            with self.subTest(slow=slow, length=length, seconds=seconds):
                came = [length * n for n in range(1, seconds // length + 1)]
                done, at = [], 0
                for begin in came:
                    at = max(at, begin) + slow * length
                    done.append(at)
                rows = [
                    (t / 10, sum(a <= t / 10 for a in came) - sum(a <= t / 10 for a in done))
                    for t in range(10 * seconds)
                ]
                left = max(0, done[-1] - seconds)
                keeps_up = qualify_recorder.keeps_up(rows, 0, seconds, 1, left, length)
                self.assertEqual(keeps_up, slow < 1)
        self.assertFalse(qualify_recorder.keeps_up([], 0, 300, 1, None, 10))

    def test_the_end_needs_two_reports_that_say_so(self):
        report = dict(
            condition="current",
            more=False,
            error=None,
            files=1,
            searchable_through=1,
            decoded_through=None,
            pending=dict(files=0),
            decode_pending=None,
            decode_storage_full=False,
        )
        told, server = [0], Mock()
        server.ask = lambda operation: dict(
            recorders=[
                dict(report=report, seconds_since_report=time.monotonic() - told[0]),
            ]
        )
        watch = qualify_recorder.Watch(server)

        def look(at, **changed):
            told[0] = at
            report.update(changed)
            watch.look()
            return watch.settled(10)

        self.assertIsNone(look(9))
        self.assertIsNone(look(11))  # The step can have begun before the end.
        self.assertIsNone(look(11))  # The same report again.
        self.assertIsNone(look(13, more=True))
        self.assertIsNone(look(20, more=False))
        self.assertAlmostEqual(look(22), 20, places=2)
        self.assertIsNone(look(24, decode_pending=2))

    def test_a_search_that_lacks_something_says_what(self):
        asked = []

        def ask(operation, **request):
            asked.append(request)
            if operation == "search-sessions":
                return dict(rows=[dict(last_ns="90000000000", responder_ip="192.0.2.1")])
            return dict(rows=[], reasons=["budget_exhausted", "pending"], exhausted=["rows"])

        watch = Namespace(
            server=Namespace(ask=ask), report=dict(snapshot="a", decoded_snapshot="b")
        )
        times, incomplete = defaultdict(list), Counter()
        person = qualify_recorder.Person(watch, times, Counter(), incomplete, None)
        person.look(watch.report)
        self.assertEqual(incomplete, {"pending": 1, "budget_exhausted: rows": 1})
        self.assertEqual(len(times["repeated_search"]), 1)
        self.assertEqual(asked[-1]["limits"], dict(candidates=4096, rows=16384))


class Run(unittest.TestCase):
    def follow(self, *files, readers=1, **service):
        """Run the check next to the files of a recorder."""
        contract = qualify_recorder.load(qualify_recorder.PROFILES)
        contract["owner"] = dict(service=service, traffic=dict(file_seconds=60))
        with tempfile.TemporaryDirectory() as root:
            root = Path(root)
            captures = root / "captures"
            captures.mkdir()
            for n, raw in files:
                (captures / f"{n}.pcap").write_bytes(raw)
            described = dict(schema=SCHEMA, capture_point="tap", recording="a", files="{n}.pcap")
            (captures / "tap.json").write_text(json.dumps(described | dict(sealed="renamed")))
            args = Namespace(
                bin=binary().parent,
                profile=None,
                recorder="tap.json",
                capture_root=captures,
                factor=None,
                readers=readers,
                seconds=3,
                disk_budget=1 << 30,
                decoders=2,
            )
            return qualify_recorder.run(args, contract, root)

    def test_a_real_recorder_needs_no_writer(self):
        one, two = recorded(2)
        receipt = self.follow((1, one), (2, two), seconds_until_searchable=60)
        self.assertEqual((receipt["profile"], receipt["traffic"]), ("recorder", "recorder"))
        self.assertEqual(receipt["imported"]["files"], 2)
        self.assertIsNone(receipt["offered"])
        self.assertFalse(receipt["provisional"])
        # Nothing was decoded, so nobody could search for transactions.
        results = {row["target"]: row["result"] for row in receipt["targets"]}
        self.assertEqual(results.pop("repeated_search_p95_seconds"), "not_measured")
        self.assertEqual(set(results.values()), {"met"}, json.dumps(receipt))
        self.assertEqual([k for k, passed in receipt["checks"].items() if not passed], [])
        self.assertFalse(receipt["passed"])

    def test_what_is_wrong_with_a_recording_does_not_pass(self):
        one, two, three = recorded(3)
        for files, reason, wrong in (
            (((1, one), (3, three)), "missing_file", set()),
            (((1, one), (2, two[: len(two) // 2])), "refused_file", {"no_file_is_refused"}),
        ):
            with self.subTest(reason):
                receipt = self.follow(
                    *files, seconds_until_searchable=0.0001, people_at_the_same_time=2
                )
                self.assertEqual(receipt["imported"]["stopped_by"], reason)
                self.assertEqual(
                    {name for name, passed in receipt["checks"].items() if not passed},
                    {"nothing_holds_it_up", "as_many_people_as_agreed"} | wrong,
                    json.dumps(receipt),
                )
                results = {row["target"]: row["result"] for row in receipt["targets"]}
                self.assertEqual(results["until_searchable_p95_seconds"], "missed")

    def test_requests_that_are_refused_do_not_pass(self):
        def refuse(server, operation, **request):
            if operation != "recorders":
                raise qualify_recorder.Refused("workspace_busy")
            return ask(server, operation, **request)

        ask = qualify_recorder.Server.ask
        with patch.object(qualify_recorder.Server, "ask", refuse):
            receipt = self.follow((1, recorded(1)[0]))
        self.assertFalse(receipt["checks"]["every_packet_is_in_a_list"])
        results = {row["target"]: row["result"] for row in receipt["targets"]}
        self.assertEqual(results["session_page_p95_seconds"], "missed")
        self.assertFalse(receipt["passed"])

    def test_a_short_run_counts_every_packet(self):
        contract = qualify_recorder.load(qualify_recorder.PROFILES)
        contract["profiles"]["small"] = dict(
            file_seconds=1,
            readers=1,
            decode=True,
            vlans=[7],
            tunnel=True,
            split_bytes=600,
            kill=True,
            traffic=[
                dict(kind="modbus", connections=2, per_second=10),
                dict(kind="dnp3", connections=1, per_second=4),
                dict(kind="bulk", connections=1, per_second=5),
                dict(kind="short", connections=5, per_second=5),
            ],
        )
        args = Namespace(
            bin=binary().parent,
            profile="small",
            recorder=None,
            capture_root=None,
            factor=1,
            seconds=6,
            disk_budget=1 << 30,
            decoders=2,
        )
        with tempfile.TemporaryDirectory() as root:
            receipt = qualify_recorder.run(args, contract, Path(root))
        wrong = [name for name, passed in receipt["checks"].items() if not passed]
        # A slow machine may be late, and only that.
        late = {"the_writer_kept_time", "importing_keeps_up", "decoding_keeps_up"}
        self.assertLessEqual(set(wrong), late, json.dumps(receipt))
        self.assertTrue(receipt["checks"]["every_poll_is_found"])
        self.assertEqual(receipt["measured"]["polls_found"], receipt["offered"]["polls"])
        self.assertEqual(receipt["imported"]["packets"], receipt["offered"]["packets"])
        self.assertTrue(receipt["provisional"])
        self.assertEqual(receipt["traffic"], "synthetic")
        for secret in ("198.18.", "198.19.", "recorder.json", root):
            self.assertNotIn(secret, json.dumps(receipt))


if __name__ == "__main__":
    unittest.main()
