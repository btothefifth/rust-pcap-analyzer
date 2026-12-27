"""The qualification of a recorder: its profile, what does not pass, and short runs."""

import io
import json
import tempfile
import threading
import time
import unittest
from argparse import Namespace
from contextlib import redirect_stdout
from pathlib import Path
from unittest.mock import Mock, patch

from scripts import qualify_recorder, recorder_contract, recorder_ledger, recorder_traffic
from tools.desktop.investigation.common import Problem
from tools.tests.captures import SECOND
from tools.tests.native import binary
from tools.tests.test_recorder_ledger import described
from tools.tests.test_rotation_store import recorded

BEGIN = 1_800_000_000 * SECOND
# What an error can have in it, and what no receipt may have.
SECRETS = "/srv/plant7/line4.pcap", "10.7.7.7", "token=abc", "line4"
NOT_APPLICABLE = "not_applicable"


def answered(**changed):
    """An owner who has answered everything, and by default that it does not matter."""
    return {
        part: dict.fromkeys(fields, NOT_APPLICABLE) | changed.get(part, {})
        for part, fields in recorder_contract.OWNER.items()
    }


class Contract(unittest.TestCase):
    def setUp(self):
        self.contract = recorder_contract.load(qualify_recorder.PROFILES)

    def refused(self, change):
        contract = json.loads(json.dumps(self.contract))
        change(contract)
        with self.assertRaises(ValueError) as caught:
            recorder_contract.validate(contract)
        return str(caught.exception)

    def test_every_profile_can_be_made(self):
        for name, profile in self.contract["profiles"].items():
            with self.subTest(name):
                traffic = recorder_traffic.Traffic(profile, 1, BEGIN)
                raw, packets = traffic.until(BEGIN + 2 * SECOND)
                more, last = traffic.until(BEGIN + 3 * SECOND, last=True)
                self.assertGreater(packets, 0)
                self.assertGreater(last, 0)
                self.assertNotEqual(raw, more)
                asked = sum(s["kind"] == "modbus" for s in profile["traffic"])
                self.assertEqual(bool(traffic.polls()), bool(asked))
                self.assertEqual(traffic.polls(), [])

    def test_a_question_that_is_not_there_is_open(self):
        everything = len(recorder_contract.open_questions(self.contract))
        self.assertEqual(everything, sum(len(part) for part in recorder_contract.OWNER.values()))
        self.contract["owner"] = {}
        recorder_contract.validate(self.contract)
        self.assertEqual(len(recorder_contract.open_questions(self.contract)), everything)
        self.contract["owner"] = answered(service=dict(people_at_the_same_time=3))
        recorder_contract.validate(self.contract)
        self.assertEqual(recorder_contract.open_questions(self.contract), [])
        for change in (
            lambda owner: owner["service"].pop("seconds_to_recover"),
            lambda owner: owner["service"].update(seconds_to_recover=None),
        ):
            self.contract["owner"] = answered()
            change(self.contract["owner"])
            found = recorder_contract.open_questions(recorder_contract.validate(self.contract))
            self.assertEqual(found, ["service.seconds_to_recover"])

    def test_what_cannot_be_meant_is_refused(self):
        for part, name, *wrong in (
            ("service", "seconds_until_searchable", "30", 0, -1, True, [30], float("inf")),
            ("service", "people_at_the_same_time", 2.5, 0),
            ("service", "dropped_packets_per_million", -1, 2e6, "none"),
            ("traffic", "modbus_ports", 502, [], [0], [70000], ["502"]),
            ("traffic", "file_seconds", {}),
            ("recorder", "tool_and_version", 7, "", []),
        ):
            for value in wrong:
                with self.subTest(name, value=value):
                    text = self.refused(
                        lambda c, p=part, n=name, v=value: c["owner"][p].update({n: v})
                    )
                    self.assertEqual(text, f"owner.{part}.{name} cannot have this value")
        for change in (
            lambda c: c["owner"]["service"].update(seconds_til_searchable=30),
            lambda c: c["owner"].update(services={}),
            lambda c: c["targets"].pop("open_p95_seconds"),
            lambda c: c["targets"].update(open_p95_seconds=None),
            lambda c: c.pop("headroom"),
            lambda c: c["profiles"]["mixed"].update(file_seconds=0),
            lambda c: c["profiles"]["mixed"].update(late_evry=3),
            lambda c: c["profiles"]["mixed"]["traffic"].append(dict(kind="mms")),
            lambda c: c.update(schema="something"),
        ):
            self.refused(change)

    def test_what_the_owner_sets_is_a_target(self):
        self.assertEqual(recorder_contract.agreed(self.contract), self.contract["targets"])
        self.contract["owner"]["service"].update(
            seconds_until_searchable=30,
            dropped_packets_per_million=0,
            cut_packets_per_million=NOT_APPLICABLE,
        )
        targets = recorder_contract.agreed(recorder_contract.validate(self.contract))
        rows = qualify_recorder.judge(
            targets, dict(until_searchable_p95_seconds=31, dropped_packets_per_million=0)
        )
        results = {row["target"]: row["result"] for row in rows[-3:]}
        self.assertEqual(
            results,
            dict(
                until_searchable_p95_seconds="missed",
                dropped_packets_per_million="met",
                cut_packets_per_million=NOT_APPLICABLE,
            ),
        )

    def test_the_ports_of_modbus(self):
        recorder = Namespace(ports=(1502, 502), protocols={})
        self.assertEqual(qualify_recorder.modbus(recorder, self.contract), [1502, 502])
        recorder.protocols = dict(modbus=[1502], dnp3=[502])
        self.assertEqual(qualify_recorder.modbus(recorder, self.contract), [1502])
        recorder.protocols = dict(dnp3=[502, 1502])
        # That says nothing about Modbus.
        self.assertIsNone(qualify_recorder.modbus(recorder, self.contract))
        recorder.protocols = {}
        recorder.ports = ()
        self.assertIsNone(qualify_recorder.modbus(recorder, self.contract))
        for said, ports in (([10502], [10502]), (NOT_APPLICABLE, [])):
            self.contract["owner"]["traffic"]["modbus_ports"] = said
            self.assertEqual(qualify_recorder.modbus(recorder, self.contract), ports)


class Judgement(unittest.TestCase):
    def test_what_nobody_measured_is_not_met(self):
        targets = dict(a=1, b=1, c=1, d=1, e=NOT_APPLICABLE)
        rows = qualify_recorder.judge(targets, dict(c=5, d=1), refused=["a"], without=["c"])
        results = [row["result"] for row in rows]
        self.assertEqual(results, ["missed", "not_measured", NOT_APPLICABLE, "met", NOT_APPLICABLE])

    def test_a_target_is_met_only_by_requests_that_were_answered(self):
        found = qualify_recorder.percentiles([0.1] * 19, 1)
        self.assertEqual((found["count"], found["refused"], found["p95"]), (20, 1, 0.1))
        found = qualify_recorder.percentiles([0.1] * 18, 2)
        self.assertEqual((found["p50"], found["p95"], found["longest"]), (0.1, None, 0.1))
        self.assertIsNone(qualify_recorder.percentiles([], 3)["p50"])
        # A file that never came is slower than each that came.
        found = qualify_recorder.percentiles([1, 2], 1, "never")
        self.assertEqual((found["count"], found["never"], found["p95"]), (3, 1, None))

    def test_only_what_is_known_and_good_passes(self):
        met, missed, unknown = ([dict(result=r)] for r in ("met", "missed", "not_measured"))
        for expected, correct, timely, targets in (
            ("passed", dict(a=True, b=NOT_APPLICABLE), dict(c=True), met),
            ("not_qualified", dict(a=None), dict(c=True), met),
            ("not_qualified", dict(a=True), dict(c=None), met),
            ("not_qualified", dict(a=True), dict(c=True), unknown),
            ("failed", dict(a=False, b=None), dict(c=True), met),
            ("failed", dict(a=True), dict(c=False), unknown),
            ("failed", dict(a=True), dict(c=True), missed),
        ):
            with self.subTest(expected, correct=correct, timely=timely):
                words = qualify_recorder.told(correct), qualify_recorder.told(timely)
                self.assertEqual(qualify_recorder.outcome(*words, targets), expected)

    def test_only_a_pass_ends_with_status_zero(self):
        for found, status in (("passed", 0), ("failed", 1), ("not_qualified", 1)):
            with tempfile.TemporaryDirectory() as scratch, redirect_stdout(io.StringIO()):
                given = ["", "--bin", ".", "--scratch", scratch, "--profile", "mixed"]
                given += ["--disk-budget", "1"]
                with (
                    patch.object(qualify_recorder.sys, "argv", given),
                    patch.object(qualify_recorder, "run", return_value=dict(outcome=found)),
                ):
                    self.assertEqual(qualify_recorder.main(), status)

    def test_a_run_that_breaks_off_leaves_no_receipt_of_an_earlier_one(self):
        with tempfile.TemporaryDirectory() as scratch:
            receipt = Path(scratch) / "receipt.json"
            receipt.write_text('{"outcome": "passed"}')
            given = ["", "--bin", ".", "--scratch", scratch, "--profile", "mixed"]
            given += ["--disk-budget", "1", "--receipt", str(receipt)]
            with (
                patch.object(qualify_recorder.sys, "argv", given),
                patch.object(qualify_recorder, "run", side_effect=RuntimeError),
                self.assertRaises(RuntimeError),
            ):
                qualify_recorder.main()
            self.assertFalse(receipt.exists())

    def site(self, ports):
        return Namespace(ports=ports, synthetic=False, profile={})

    def complete(self, ports=(502,), found=None, polls=None, **imported):
        """The checks that do not pass, if everything else is right."""
        waits = dict(searchable=([1.0], 0))
        files = dict.fromkeys(("missing", "changed", "duplicated", "unexpected", "unread"), 0)
        packets = dict.fromkeys(("missing", "repeated", "unexpected"), 0)
        found = dict(
            files=files | (found or {}),
            packets=packets,
            stored=dict(files=1, packets=9),
            waits=waits,
        )
        written = Namespace(polls=polls)
        imported = dict(files=1, packets=9, packets_in_sessions=8, packets_in_none=1) | imported
        checks = qualify_recorder.complete(self.site(list(ports)), written, found, imported)
        return {name: value for name, value in checks.items() if value is not True}

    def test_a_negative_wait_fails(self):
        files, packets = recorder_ledger.compare_files({}, [])
        found = dict(files=files, packets=packets, stored=dict(files=0, packets=0))
        found["waits"] = dict(searchable=([1.0, -9.0], 0))
        checks = qualify_recorder.complete(
            self.site([]), Namespace(polls=None), found, dict(files=0, packets=0)
        )
        self.assertIs(checks.pop("no_wait_is_negative"), False)
        self.assertEqual({*checks.values()}, {True, NOT_APPLICABLE})

    def test_without_a_list_nobody_can_say(self):
        polls = {
            *("every_poll_is_found", "every_poll_is_right", "every_uncertain_poll_has_a_reason"),
            "the_search_counts_the_same",
        }
        self.assertEqual(self.complete(), dict.fromkeys(polls))
        self.assertEqual(self.complete(ports=()), dict.fromkeys(polls, NOT_APPLICABLE))
        # There is a list, and nothing was decoded to compare with it.
        self.assertEqual(self.complete(polls=[]), dict.fromkeys(polls, False))
        unread = self.complete(ports=(), found=dict(unread=1))
        self.assertIsNone(unread["every_file_is_imported"])
        self.assertIsNone(unread["every_packet_is_indexed_once"])
        changed = self.complete(ports=(), found=dict(unread=1, changed=1))
        self.assertIs(changed["every_file_is_imported"], False)

    def test_what_a_recorder_lost_is_known_or_not(self):
        def lost(dropped, *cut):
            files = {
                n: recorder_ledger.File(recorder_ledger.Survey(1, "", 10, c, None), 0.0)
                for n, c in enumerate(cut)
            }
            offered = dict(packets=10 * len(cut))
            found = qualify_recorder.lost_by_recorder(
                self.site([]), Namespace(files=files), offered, dropped
            )
            return [(row["known"], row["packets"], row["per_million"]) for row in found.values()]

        self.assertEqual(lost(None, 0, 1), [(False, None, None), (True, 1, 50000.0)])
        self.assertEqual(lost(5, 0, None), [(True, 5, 200000.0), (False, None, None)])
        self.assertEqual(lost(0, 0), [(True, 0, 0.0)] * 2)


class Samples(unittest.TestCase):
    """The backlog of a run, and whether it says that the program keeps up."""

    def keeps_up(self, rows, left=1):
        return qualify_recorder.keeps_up(rows, 0, 100, 1, left, 10)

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
                self.assertIs(keeps_up, slow < 1)

    def test_a_backlog_that_never_shrinks(self):
        self.assertIs(self.keeps_up([(n, 3) for n in range(100)]), False)
        self.assertIs(self.keeps_up([(n, 3 - n % 2) for n in range(100)]), True)
        self.assertIs(self.keeps_up([(n, 0) for n in range(100)]), True)
        # Whatever the samples say, it was never finished.
        self.assertIs(self.keeps_up([(n, 0) for n in range(100)], left=None), False)

    def test_too_few_samples_say_nothing(self):
        every = [(n, 0) for n in range(100)]
        for name, rows in (
            ("none", []),
            ("none in the second quarter", [row for row in every if not 25 <= row[0] < 50]),
            ("none in the last quarter", every[:75]),
            ("none in the first quarter", every[25:]),
            ("none in the third quarter", every[:50] + every[75:]),
            ("only a few in the last quarter", every[:90]),
        ):
            with self.subTest(name):
                self.assertIsNone(self.keeps_up(rows))
        self.assertIs(self.keeps_up([row for row in every if row[0] != 80]), True)
        # A program needs a moment to start, and to come back after it was killed.
        begun = [row for row in every if row[0] >= 8 and not 50 <= row[0] < 58]
        self.assertIs(self.keeps_up(begun), True)

    def test_a_recorder_that_stood_still(self):
        for came, seconds, file_seconds, expected in (
            (0, 30, 4, None),
            (3, 30, 4, None),
            (4, 30, 4, True),
            (1, 5, 4, None),  # Too short to say anything.
            (9, 30, None, None),
        ):
            self.assertIs(qualify_recorder.went_on(came, seconds, file_seconds), expected)


def report(**changed):
    """What the follower says when everything is done."""
    return (
        dict(
            condition="current",
            more=False,
            error=None,
            files=3,
            snapshot="a",
            decoded_snapshot="a",
            pending=dict(files=0),
            decode_pending=0,
            decode_storage_full=False,
            decoded_dropped=None,
            not_decoded=dict(count=0),
            refused=dict(count=0),
            missing=dict(count=0),
        )
        | changed
    )


class Settling(unittest.TestCase):
    def setUp(self):
        self.report, self.now, self.told = report(), 0, 0
        server = Mock()
        server.ask = lambda operation: dict(
            recorders=[dict(report=self.report, seconds_since_report=self.now - self.told)]
        )
        self.watch = qualify_recorder.Watch(server)

    def look(self, at, *, told=None, **changed):
        self.now, self.told = at, at if told is None else told
        self.report = self.report | changed
        with patch.object(qualify_recorder.time, "monotonic", return_value=at):
            self.watch.look()
        return self.watch.settled(10)

    def test_the_end_needs_two_reports_that_say_so(self):
        self.assertIsNone(self.look(9))
        self.assertIsNone(self.look(11))  # The step can have begun before the end.
        self.assertIsNone(self.look(12, told=11))  # The same report again.
        self.assertIsNone(self.look(13, more=True))
        self.assertIsNone(self.look(20, more=False))
        self.assertEqual(self.look(22), ("complete", 20))
        self.assertIsNone(self.look(24, decode_pending=2))

    def test_work_that_nobody_will_do_ends_a_run_and_is_told(self):
        for left, changed in (
            (
                dict(files_not_decoded=9, decode_storage_full=True),
                dict(decode_pending=9, decode_storage_full=True),
            ),
            (dict(decoded_results_dropped=True), dict(decoded_dropped=dict(count=1))),
            (dict(connections_not_decoded=2), dict(not_decoded=dict(count=2))),
            (dict(files_refused=1), dict(refused=dict(count=1))),
            (dict(files_waiting=1), dict(condition="waiting", pending=dict(files=1))),
        ):
            with self.subTest(left):
                self.setUp()
                self.look(11, **changed)
                self.assertEqual(self.look(13), ("partial", 11))
                self.assertEqual(qualify_recorder.unfinished(self.report), left)

    def test_work_that_goes_on(self):
        for changed in (
            dict(decode_pending=9),
            dict(more=True),
            dict(error=dict(error="budget")),
            dict(condition="importing"),
            dict(condition="failing"),
        ):
            self.assertIsNone(qualify_recorder.state(report(**changed)), changed)

    def test_an_old_report_is_no_sample(self):
        for at in range(1, 40):
            self.look(at, told=1)
        self.assertEqual([row[0] for row in self.watch.behind], list(range(1, 12)))
        # Nobody can say from those that a program kept up.
        self.assertIsNone(qualify_recorder.keeps_up(self.watch.behind, 0, 40, 1, 1, 10))

    def test_how_old_a_report_may_be(self):
        for file_seconds, most in ((None, 10), (2, 10), (30, 30), (3600, 60)):
            watch = qualify_recorder.Watch(self.watch.server, file_seconds)
            self.assertEqual(watch.stale, most)

    def test_a_snapshot_counts_from_when_it_was_first_named(self):
        self.look(1, snapshot="a", decoded_snapshot=None)
        self.look(3, snapshot="b", decoded_snapshot="a")
        self.look(5)
        self.assertEqual(self.watch.searchable, dict(a=1, b=3))
        self.assertEqual(self.watch.decoded, dict(a=3))


class Searching(unittest.TestCase):
    def person(self, *answers, ports=(1502,), **changed):
        """Somebody who gets these answers to the searches."""
        self.asked, answers = [], iter(answers)

        def ask(operation, **request):
            self.asked.append((operation, request))
            if operation == "search-sessions":
                row = dict(last_ns="90000000000", responder_ip="192.0.2.1", link="x")
                return dict(rows=[row])
            if operation != "search-transactions":
                return {}
            return dict(rows=[], reasons=[], exhausted=[], counts={}) | next(answers)

        self.server = Namespace(ask=ask, kills=0)
        watch = Namespace(server=self.server, report=report(**changed))
        person = qualify_recorder.Person(watch, ports, True, threading.Event())
        person.look(watch.report)
        return person

    def test_a_search_without_an_answer_is_not_complete(self):
        site, times = Namespace(ports=[1502]), dict(repeated_search=[1.0])
        for name in ("search", "repeated_search"):
            refused = {(name, "workspace_busy"): 1}
            self.assertIs(qualify_recorder.searches(site, times, {}, refused), False)
        refused = {("open", "workspace_busy"): 1, ("search", qualify_recorder.ON_PURPOSE): 2}
        self.assertIs(qualify_recorder.searches(site, times, {}, refused), True)

    def test_every_request_without_an_answer_counts(self):
        refused = {
            ("open", "limit_exceeded"): 25,
            ("open", "workspace_busy"): 1,
            ("search", "unreachable"): 2,
            ("search", qualify_recorder.ON_PURPOSE): 3,
        }
        self.assertEqual(qualify_recorder.unanswered(refused), dict(open=26, search=2))

    def test_a_request_that_fails_because_the_check_killed_the_server(self):
        person = self.person({}, {})
        for before, after, reason in (
            (0, 0, "unreachable"),
            (0, 1, qualify_recorder.ON_PURPOSE),  # Killed meanwhile.
            (1, 1, qualify_recorder.ON_PURPOSE),  # Not back yet.
            (1, 2, qualify_recorder.ON_PURPOSE),
            (2, 2, "unreachable"),
        ):

            def ask(_operation, *, after=after):
                self.server.kills = after
                raise ConnectionRefusedError

            self.server.kills, self.server.ask = before, ask
            person.refused.clear()
            person.timed("open", "open")
            self.assertEqual(person.refused, {("open", reason): 1})

    def test_both_searches_must_have_everything(self):
        lacks = dict(reasons=["budget_exhausted", "pending"], exhausted=["rows"])
        both = "budget_exhausted: rows", "pending"
        for name, answers, times, incomplete in (
            ("both", ({}, {}), dict(search=1, repeated_search=1), []),
            ("the first", (lacks, {}), dict(repeated_search=1), [("search", w) for w in both]),
            (
                "the second",
                ({}, lacks),
                dict(search=1),
                [("repeated_search", why) for why in both],
            ),
            (
                "other rows",
                (dict(counts=dict(matched=1)), dict(counts=dict(matched=2))),
                dict(search=1),
                [("repeated_search", "other_rows")],
            ),
        ):
            with self.subTest(name):
                person = self.person(*answers)
                timed = {k: len(v) for k, v in person.times.items() if "search" in k}
                self.assertEqual(timed, times)
                self.assertEqual(sorted(person.incomplete), sorted(incomplete))
                site = Namespace(ports=[1502])
                passed = qualify_recorder.searches(site, person.times, person.incomplete, {})
                self.assertIs(passed, not incomplete)

    def test_a_gap_is_an_excuse_only_if_something_was_lost(self):
        gap = dict(reasons=["chain_member_missing"])
        self.assertEqual(len(self.person(gap, gap).incomplete), 2)
        for lost in (
            dict(missing=dict(count=1)),
            dict(packets_dropped_by_recorder=dict(packets=3)),
        ):
            self.assertFalse(self.person(gap, gap, **lost).incomplete)

    def test_the_port_is_that_of_the_site(self):
        self.person({}, {})
        self.assertEqual(self.asked[1][1]["where"], dict(responder_port=1502))
        self.assertEqual(self.asked[-1][1]["selector"]["port"], 1502)
        self.assertEqual(self.asked[-1][1]["limits"], dict(candidates=4096, rows=16384))

    def test_a_site_without_modbus_has_nothing_to_search_for(self):
        self.person(ports=())
        self.assertEqual([operation for operation, _ in self.asked], ["search-sessions", "open"])
        for ports, target, check in (
            ([], NOT_APPLICABLE, NOT_APPLICABLE),
            (None, "not_measured", None),
        ):
            site = Namespace(ports=ports, profile={}, synthetic=False)
            (row,) = qualify_recorder.judge(
                dict(repeated_search_p95_seconds=3), {}, without=qualify_recorder.inapplicable(site)
            )
            self.assertEqual(row["result"], target)
            found = qualify_recorder.searches(site, dict(repeated_search=[]), {}, {})
            self.assertIs(found, check)


class Words(unittest.TestCase):
    def test_only_the_words_of_the_programs_are_told(self):
        for word in ("workspace_busy", "chain_member_missing", "missing_file", "budget_exhausted"):
            self.assertEqual(qualify_recorder.reason(word), word)
        for text in (*SECRETS, None, 7, ["workspace_busy"], "workspace_busy 10.7.7.7"):
            self.assertEqual(qualify_recorder.reason(text), "other")

    def test_an_answer_that_is_no_success_is_refused(self):
        server = qualify_recorder.Server.__new__(qualify_recorder.Server)
        server.port, server.token = 1, "abc"
        for status, answer, expected in (
            (400, dict(error="workspace_busy", action="retry"), "workspace_busy"),
            (404, dict(error=SECRETS[0]), "other"),
            (500, {}, "other"),
        ):
            response = Mock(status=status)
            response.read.return_value = json.dumps(answer)
            with patch.object(qualify_recorder.http.client, "HTTPConnection") as connection:
                connection.return_value.getresponse.return_value = response
                with self.assertRaises(qualify_recorder.Refused) as caught:
                    server.ask("status")
            self.assertEqual(str(caught.exception), expected)


class Run(unittest.TestCase):
    # A slow computer may be late, and only that.
    TIMING = {"the_writer_kept_time", "importing_keeps_up", "decoding_keeps_up"}

    def not_passed(self, receipt):
        good = {"passed", NOT_APPLICABLE}
        return {name: v for name, v in receipt["correctness"].items() if v not in good}

    def follow(self, *files, during=(), readers=1, owner=None):
        """Run the check next to the files of a recorder. Some of them come during the run."""
        contract = recorder_contract.load(qualify_recorder.PROFILES)
        contract["owner"] = owner or dict(traffic=dict(file_seconds=60))
        recorder_contract.validate(contract)
        with tempfile.TemporaryDirectory() as root:
            root = Path(root)
            captures = root / "captures"
            captures.mkdir()
            for n, raw in files:
                (captures / f"{n}.pcap").write_bytes(raw)
            (captures / "tap.json").write_text(described())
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
            start = qualify_recorder.Server.start

            def record():
                for n, raw in during:
                    time.sleep(0.3)
                    (captures / "new").write_bytes(raw)
                    (captures / "new").rename(captures / f"{n}.pcap")

            def started(server):
                start(server)
                threading.Thread(target=record).start()

            with patch.object(qualify_recorder.Server, "start", started):
                return qualify_recorder.run(args, contract, root)

    def test_a_real_recorder_without_modbus_can_pass(self):
        spec = [dict(kind="short", connections=5, per_second=5)]
        traffic = recorder_traffic.Traffic(dict(traffic=spec), 1, BEGIN)
        files = [(n, traffic.until(BEGIN + 2 * n * SECOND, last=n == 4)[0]) for n in range(1, 5)]
        owner = answered(
            traffic=dict(file_seconds=1),
            service=dict(seconds_until_searchable=60, cut_packets_per_million=0),
        )
        receipt = self.follow(*files[:2], during=files[2:], owner=owner)
        text = json.dumps(receipt)
        self.assertEqual((receipt["profile"], receipt["traffic"]), ("recorder", "recorder"))
        self.assertEqual(receipt["offered"]["counted_by"], "this_check")
        self.assertEqual((receipt["offered"]["files"], receipt["imported"]["files"]), (4, 4))
        self.assertEqual(receipt["offered"]["files_during_the_run"], 2)
        self.assertEqual(receipt["performance"]["the_recorder_went_on"], "passed")
        self.assertEqual(receipt["offered"]["packets"], receipt["compared"]["packets"]["held"])
        self.assertEqual(self.not_passed(receipt), {}, text)
        self.assertFalse(receipt["provisional"])
        results = {row["target"]: row["result"] for row in receipt["targets"]}
        self.assertEqual(results["repeated_search_p95_seconds"], NOT_APPLICABLE)
        self.assertEqual(results["cut_packets_per_million"], "met")
        # A classic file says nothing about packets that the recorder dropped.
        self.assertFalse(receipt["lost_by_the_recorder"]["dropped"]["known"])
        if {*receipt["performance"].values(), *results.values()} <= {
            *("passed", "met", NOT_APPLICABLE),
        }:
            self.assertEqual(receipt["outcome"], "passed")

    def test_what_nobody_can_compare_does_not_pass(self):
        one, two = recorded(2)
        receipt = self.follow((1, one), (2, two), owner=dict(traffic=dict(file_seconds=1)))
        self.assertEqual({*self.not_passed(receipt).values()}, {"not_measured"})
        self.assertEqual(receipt["correctness"]["every_poll_is_found"], "not_measured")
        # Both files were there before, so nobody saw how the program follows a recorder.
        self.assertEqual(receipt["performance"]["the_recorder_went_on"], "not_measured")
        late = {*receipt["performance"].values(), *(r["result"] for r in receipt["targets"])}
        # A slow computer can also be late.
        slow = late & {"failed", "missed"}
        self.assertEqual(receipt["outcome"], "failed" if slow else "not_qualified")
        self.assertTrue(receipt["provisional"])

    def test_what_is_wrong_with_a_recording_does_not_pass(self):
        one, two, three = recorded(3)
        owner = answered(
            traffic=dict(file_seconds=60),
            service=dict(seconds_until_searchable=0.0001, people_at_the_same_time=2),
        )
        for files, reason, wrong in (
            (((1, one), (3, three)), "missing_file", {"no_file_is_missing"}),
            (
                ((1, one), (2, two[: len(two) // 2])),
                "refused_file",
                {"no_file_is_refused"},
            ),
        ):
            with self.subTest(reason):
                receipt = self.follow(*files, owner=owner)
                text = json.dumps(receipt)
                self.assertEqual(receipt["imported"]["stopped_by"], reason)
                found = self.not_passed(receipt)
                always = {"nothing_holds_it_up", "nothing_is_left_undone"}
                self.assertLessEqual(always | wrong, found.keys(), text)
                # It ended although not everything was done.
                self.assertNotIn("everything_is_finished", found)
                self.assertEqual(receipt["performance"]["as_many_people_as_agreed"], "failed")
                results = {row["target"]: row["result"] for row in receipt["targets"]}
                self.assertEqual(results["until_searchable_p95_seconds"], "missed")
                self.assertEqual(receipt["measured"]["seconds_until_searchable"]["never"], 1)
                self.assertEqual(receipt["outcome"], "failed")

    def test_no_error_brings_a_secret_into_the_receipt(self):
        ask = qualify_recorder.Server.ask
        path, address, token, name = SECRETS

        def disturbed(server, operation, **request):
            if operation != "recorders":
                raise qualify_recorder.Refused(path)
            answer = ask(server, operation, **request)
            for row in answer["recorders"]:
                if row["report"] and row["report"].get("files") is not None:
                    row["report"] |= dict(
                        stopped_by=dict(reason=address, place=name),
                        decode_error=dict(error=token),
                    )
                    if int(time.monotonic() * 2) % 2:
                        row["report"]["error"] = dict(error=path)
            return answer

        def broken(*_arguments):
            raise Problem(path, address, token)

        with (
            patch.object(qualify_recorder.Server, "ask", disturbed),
            patch.object(recorder_ledger, "held", broken),
            patch.object(qualify_recorder, "DRAIN", 3),
        ):
            receipt = self.follow((1, recorded(1)[0]))
        text = json.dumps(receipt)
        for secret in (*SECRETS, "tap.json", "1.pcap", "192.0.2."):
            self.assertNotIn(secret, text)
        self.assertIn("session_page: other", receipt["refused_requests"])
        self.assertEqual(receipt["imported"]["stopped_by"], "other")
        self.assertGreater(receipt["follower_errors"]["other"], 0)
        # And each of them keeps the run from passing.
        self.assertEqual(receipt["correctness"]["every_packet_is_in_a_list"], "failed")
        self.assertEqual(receipt["correctness"]["every_file_is_imported"], "failed")
        results = {row["target"]: row["result"] for row in receipt["targets"]}
        self.assertEqual(results["session_page_p95_seconds"], "missed")
        self.assertEqual(receipt["outcome"], "failed")

    def test_a_short_run_finds_everything_that_was_written(self):
        contract = recorder_contract.load(qualify_recorder.PROFILES)
        contract["profiles"]["small"] = dict(
            about="A little of everything.",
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
        recorder_contract.validate(contract)
        args = Namespace(
            bin=binary().parent,
            profile="small",
            recorder=None,
            capture_root=None,
            factor=1,
            disk_budget=1 << 30,
            decoders=2,
        )
        # On a busy computer nobody may get as far as a second search in the first of these times.
        for seconds in (6, 30, 90):
            args.seconds = seconds
            with tempfile.TemporaryDirectory() as root:
                receipt = qualify_recorder.run(args, contract, Path(root))
            if receipt["correctness"]["every_search_is_complete"] != "not_measured":
                break
            # Only that may need a longer time. Anything else that is wrong is wrong now.
            open_ones = self.not_passed(receipt)
            self.assertEqual(open_ones, {"every_search_is_complete": "not_measured"})
        text = json.dumps(receipt)
        self.assertEqual(self.not_passed(receipt), {}, text)
        self.assertEqual(receipt["performance"].keys(), self.TIMING)
        polls = receipt["compared"]["polls"]
        self.assertEqual((polls["asked"], polls["right"]), (receipt["offered"]["polls"],) * 2)
        self.assertGreater(polls["asked"], 0)
        packets = receipt["compared"]["packets"]
        self.assertEqual(
            (packets["written"], packets["held"]), (receipt["offered"]["packets"],) * 2
        )
        self.assertEqual(receipt["left_undone"], {})
        self.assertTrue(receipt["provisional"])
        self.assertEqual(receipt["traffic"], "synthetic")
        for secret in ("198.18.", "198.19.", "198.51.", "recorder.json", ".pcap", root):
            self.assertNotIn(secret, text)


if __name__ == "__main__":
    unittest.main()
