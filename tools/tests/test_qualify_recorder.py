"""The qualification of a recorder: its profile, what does not pass, and short runs."""

import contextlib
import io
import json
import os
import signal
import subprocess
import sys
import tempfile
import threading
import time
import unittest
from argparse import Namespace
from contextlib import redirect_stdout
from pathlib import Path
from unittest.mock import Mock, patch

from scripts import (
    qualify_recorder,
    recorder_claims,
    recorder_contract,
    recorder_ledger,
    recorder_messages,
    recorder_reader,
    recorder_sessions,
    recorder_traffic,
)
from tools.desktop.investigation.common import Problem
from tools.tests.captures import SECOND
from tools.tests.native import binary
from tools.tests.test_recorder_ledger import described
from tools.tests.test_rotation_store import recorded

BEGIN = 1_800_000_000 * SECOND
# What an error can have in it, and what no receipt may have.
SECRETS = "/srv/plant7/line4.pcap", "10.7.7.7", "token=abc", "line4"
NOT_APPLICABLE = "not_applicable"
PORTS = {502: "modbus", 20000: "dnp3", 2404: "iec104"}


def answered(**changed):
    """An owner who has answered everything, and by default that it does not matter."""
    return {
        part: dict.fromkeys(fields, NOT_APPLICABLE) | changed.get(part, {})
        for part, fields in recorder_contract.OWNER.items()
    }


def site(ports, **profile):
    """What is known about a real recorder with these ports."""
    return qualify_recorder.Site(False, None, "tap.json", None, 1, None, ports, profile)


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
                # Every protocol of the profile has messages in the list of the writer.
                spoken = set(recorder_traffic.services(profile).values())
                self.assertEqual({one.protocol for _, one in traffic.messages}, spoken)

    def test_the_profiles_of_the_three_protocols(self):
        spoken = {
            name: set(recorder_traffic.services(self.contract["profiles"][name]).values())
            for name in ("dnp3", "iec104", "three-protocols")
        }
        self.assertEqual(spoken["dnp3"], {"dnp3"})
        self.assertEqual(spoken["iec104"], {"iec104"})
        self.assertEqual(spoken["three-protocols"], {"modbus", "dnp3", "iec104"})
        for name in spoken:
            for fault in recorder_contract.FAULTS:
                expected = self.contract["profiles"]["hard-rotation"][fault]
                self.assertEqual(self.contract["profiles"][name][fault], expected)

    def test_values_that_are_not_in_the_first_packet_of_their_message(self):
        """Otherwise a run does not show whether a row names the packet of its value."""
        for name in ("dnp3", "iec104", "three-protocols"):
            profile = self.contract["profiles"][name]
            traffic = recorder_traffic.Traffic(profile, 1, BEGIN)
            traffic.until(BEGIN + 10 * SECOND, last=True)
            found = {
                message.protocol
                for _, message in traffic.messages
                if any(point.place != message.begin for point in message.points)
            }
            self.assertEqual(found, {*recorder_traffic.services(profile).values()}, name)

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
            ("traffic", "dnp3_ports", 20000, []),
            ("traffic", "iec104_ports", "2404", [2404.0]),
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

    def test_the_protocol_of_each_port(self):
        def services(ports=(), **protocols):
            recorder = Namespace(ports=ports, protocols=protocols)
            return qualify_recorder.services(recorder, self.contract)

        owner = self.contract["owner"]["traffic"]
        # A list of ports says nothing about them, and each protocol has a usual one.
        usual = {502: "modbus", 1502: "modbus", 2404: "iec104", 20000: "dnp3"}
        self.assertEqual(services((502, 1502, 2404, 20000)), usual)
        self.assertEqual(services((1,), modbus=[1502], dnp3=[502]), {1502: "modbus", 502: "dnp3"})
        self.assertEqual(services((1,), dnp3=[502, 1502]), {502: "dnp3", 1502: "dnp3"})
        self.assertIsNone(services())
        owner["dnp3_ports"] = [20001]
        self.assertEqual(services(), {20001: "dnp3"})
        self.assertEqual(services((20001, 502)), {20001: "dnp3", 502: "modbus"})
        self.assertEqual(services((1,), dnp3=[20002]), {20002: "dnp3"})
        owner.update(dnp3_ports=NOT_APPLICABLE, modbus_ports=NOT_APPLICABLE)
        # Nobody said anything about the third one yet.
        self.assertIsNone(services())
        owner["iec104_ports"] = NOT_APPLICABLE
        self.assertEqual(services(), {})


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
        met, missed, unknown = (
            [dict(target="t", result=result)] for result in ("met", "missed", "not_measured")
        )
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
                found, because = qualify_recorder.outcome(*words, targets)
                self.assertEqual((found, bool(because)), (expected, expected != "passed"))
        targets = [dict(target="t", result="missed")]
        words = dict(a="failed", b="not_measured", c="passed"), dict(d="failed")
        found = qualify_recorder.outcome(*words, targets)
        self.assertEqual(found, ("failed", ["a", "d", "t"]))
        self.assertEqual(
            qualify_recorder.outcome(dict(b="not_measured"), {}, []), ("not_qualified", ["b"])
        )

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

    MESSAGES = (
        *("every_message_is_found", "every_message_is_right", "nothing_is_falsely_certain"),
        *("every_doubt_has_a_reason", "the_search_counts_the_same"),
        "no_message_is_on_another_connection",
    )
    SESSIONS = "every_packet_is_in_its_own_session", "every_session_is_as_it_was_sent"
    SECOND = "the_second_reader_agrees"

    def complete(self, ports=PORTS, book=None, second=None, tally=None, why=(), **changed):
        """The checks that do not pass, if everything else is right. `changed` has other counts
        of what was compared."""
        zero = {
            "files": ("missing", "changed", "duplicated", "unexpected", "unread"),
            "packets": ("missing", "repeated", "unexpected", "without_a_reason"),
            "records": (
                *("other_place", "other_bytes", "other_time", "other_length"),
                *("other_session", "not_compared"),
            ),
            "packets_given_back": (
                *("missing", "repeated", "other_bytes", "other_time", "other_length"),
                *("other_session", "not_compared"),
            ),
            "sessions": recorder_sessions.FAULTS,
        }
        self.assertLessEqual(changed.keys(), zero.keys() | {"stored"})
        found = dict(
            compared={
                name: dict.fromkeys(names, 0) | changed.get(name, {})
                for name, names in zero.items()
            },
            stored=dict(files=1, packets=9),
            waits=dict(searchable=([1.0], 0)),
            second=second,
            tally=tally,
            search=Namespace(counted=1, given=1),
            why=list(why),
        )
        imported = dict(files=1, packets=9, packets_in_sessions=8, packets_in_none=1)
        checks = qualify_recorder.complete(site(ports), Namespace(book=book), found, imported)
        return {name: value for name, value in checks.items() if value is not True}

    def test_a_negative_wait_fails(self):
        compared = dict(files=None, packets=None)
        found = dict(compared=compared, stored=dict(files=0, packets=0))
        found |= dict(second=None, waits=dict(searchable=([1.0, -9.0], 0)))
        checks = qualify_recorder.complete(
            site({}), Namespace(book=None), found, dict(files=0, packets=0)
        )
        self.assertIs(checks["no_wait_is_negative"], False)

    def test_without_a_list_nobody_can_say(self):
        unknown = dict.fromkeys((*self.MESSAGES, *self.SESSIONS))
        silent = dict.fromkeys((*self.MESSAGES, self.SECOND), NOT_APPLICABLE)
        self.assertEqual(self.complete(), unknown | {self.SECOND: None})
        # Another reader says something about a sample, and it is no list.
        self.assertEqual(self.complete(second=True), unknown)
        self.assertEqual(self.complete(second=False), unknown | {self.SECOND: False})
        # Also without these protocols nobody has a list of the sessions.
        without = self.complete(ports={})
        self.assertEqual(without, dict.fromkeys(self.SESSIONS) | silent)
        # There is a list, and nothing was decoded to compare with it.
        found = self.complete(book=self)
        expected = dict.fromkeys(self.MESSAGES, False) | {self.SECOND: NOT_APPLICABLE}
        self.assertEqual(found, expected)
        unread = self.complete(ports={}, files=dict(unread=1))
        self.assertIsNone(unread["every_file_is_imported"])
        self.assertIsNone(unread["every_packet_is_indexed_once"])
        changed = self.complete(ports={}, files=dict(unread=1, changed=1))
        self.assertIs(changed["every_file_is_imported"], False)
        for name, check in (
            ("records", "every_record_is_as_it_was"),
            ("packets_given_back", "packets_are_given_back_as_they_were"),
        ):
            self.assertIsNone(self.complete(ports={}, **{name: dict(not_compared=1)})[check])

    def test_a_part_of_the_other_connections_is_not_all_of_them(self):
        """How many messages were compared says nothing about where else somebody looked."""
        every, some = Judgement.MESSAGES[-1], "no_message_is_in_the_sample_of_other_connections"
        for asked, name, absent in ((9, every, some), (5, some, every)):
            for sample in (False, True):
                for wrong in (False, True):
                    tally = recorder_messages.Tally()
                    tally.add(tally.messages, ("dnp3", "read"), "right")
                    tally.compared.update(sample=sample, other_sessions=asked, of_other_sessions=9)
                    if wrong:
                        kind = "dnp3", recorder_messages.ELSEWHERE
                        tally.add(tally.messages, kind, "unexpected")
                    found = dict(tally=tally, search=Namespace(counted=1, given=1), why=[])
                    checks = qualify_recorder.understood(site(PORTS), Mock(book=self), found)
                    with self.subTest(asked=asked, sample=sample, wrong=wrong):
                        self.assertIs(checks[name], not wrong)
                        self.assertNotIn(absent, checks)
                        others = {check for check, passed in checks.items() if passed is False}
                        self.assertEqual(others, {name} if wrong else set())

    def test_each_count_fails_the_check_with_its_name(self):
        right = recorder_messages.Tally()
        right.add(right.messages, ("dnp3", "read"), "right")
        always = {self.SECOND: NOT_APPLICABLE}
        self.assertEqual(self.complete(book=self, tally=right), always)
        for part, count, check in (
            ("files", "missing", "every_file_is_imported"),
            ("packets", "repeated", "every_packet_is_indexed_once"),
            ("packets", "without_a_reason", "every_packet_in_no_session_has_a_reason"),
            ("records", "other_place", "every_record_is_as_it_was"),
            ("records", "other_bytes", "every_record_is_as_it_was"),
            ("records", "other_time", "every_record_is_as_it_was"),
            ("records", "other_length", "every_record_is_as_it_was"),
            ("records", "other_session", "every_packet_is_in_its_own_session"),
            ("packets_given_back", "missing", "packets_are_given_back_as_they_were"),
            ("packets_given_back", "repeated", "packets_are_given_back_as_they_were"),
            ("packets_given_back", "other_bytes", "packets_are_given_back_as_they_were"),
            ("packets_given_back", "other_session", "every_packet_is_in_its_own_session"),
            *(
                ("sessions", fault, "every_session_is_as_it_was_sent")
                for fault in recorder_sessions.FAULTS
            ),
        ):
            with self.subTest(part, count=count):
                found = self.complete(book=self, tally=right, **{part: {count: 1}})
                self.assertEqual(found, always | {check: False})
        for verdict in recorder_claims.VERDICTS:
            check = (
                dict.fromkeys(("missing", "duplicated", "unexpected"), "every_message_is_found")
                | dict.fromkeys(
                    ("wrong_value", "wrong_quality", "wrong_time", "wrong_partner"),
                    "every_message_is_right",
                )
                | dict(falsely_certain="nothing_is_falsely_certain")
                | dict(uncertain_without_a_reason="every_doubt_has_a_reason")
            ).get(verdict)
            for part in ("messages", "points"):
                with self.subTest(verdict, part=part):
                    tally = recorder_messages.Tally()
                    tally.add(getattr(tally, part), ("dnp3", "read"), verdict)
                    found = self.complete(book=self, tally=tally)
                    self.assertEqual(found, always | ({check: False} if check else {}))
        found = self.complete(book=self, tally=right, why=["pending"])
        self.assertEqual(found, always | dict(every_message_is_found=False))
        # Of a sample it says so in the name of each check.
        right.compared["sample"] = True
        found = self.complete(book=self, tally=right, why=["pending"])
        self.assertEqual(found, always | dict(the_sample_of_messages_is_found=False))
        # Without a single message nobody knows anything.
        found = self.complete(book=self, tally=recorder_messages.Tally())
        self.assertEqual(found, always | dict.fromkeys(self.MESSAGES[:-1]))

    def test_what_a_recorder_lost_is_known_or_not(self):
        def lost(dropped, *cut):
            files = {
                n: recorder_ledger.File(recorder_ledger.Survey(1, "", 10, c, None), 0.0)
                for n, c in enumerate(cut)
            }
            offered = dict(packets=10 * len(cut))
            found = qualify_recorder.lost_by_recorder(
                site({}), Namespace(files=files), offered, dropped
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
    def person(self, *answers, ports={1502: "modbus"}, **changed):  # noqa: B006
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
        times = dict(repeated_search=[1.0])
        for name in ("search", "repeated_search"):
            refused = {(name, "workspace_busy"): 1}
            self.assertIs(qualify_recorder.searches(site(PORTS), times, {}, refused), False)
        refused = {("open", "workspace_busy"): 1, ("search", qualify_recorder.ON_PURPOSE): 2}
        self.assertIs(qualify_recorder.searches(site(PORTS), times, {}, refused), True)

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
                passed = qualify_recorder.searches(site(PORTS), person.times, person.incomplete, {})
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

    def test_the_search_is_one_of_the_protocol(self):
        for port, protocol in PORTS.items():
            self.person({}, {}, ports={port: protocol})
            request = self.asked[-1][1]
            relation = "items" if protocol == "modbus" else "points"
            # A report has no request, so its own time counts.
            name = "request_time_ns" if protocol == "modbus" else "time_ns"
            self.assertEqual(request["relation"], relation)
            self.assertEqual(request["where"].keys(), {name + "_ge", name + "_lt"})

    def test_a_person_goes_through_all_ports(self):
        person = self.person({}, {}, *[{}] * 6, ports=PORTS)
        for _ in range(3):
            person.look(person.watch.report)
        ports = [r["selector"]["port"] for name, r in self.asked if name == "search-transactions"]
        self.assertEqual(set(ports), PORTS.keys())

    def test_a_site_without_these_protocols_has_nothing_to_search_for(self):
        self.person(ports={})
        self.assertEqual([operation for operation, _ in self.asked], ["search-sessions", "open"])
        for ports, target, check in (
            ({}, NOT_APPLICABLE, NOT_APPLICABLE),
            (None, "not_measured", None),
        ):
            (row,) = qualify_recorder.judge(
                *(dict(repeated_search_p95_seconds=3), {}),
                without=qualify_recorder.inapplicable(site(ports)),
            )
            self.assertEqual(row["result"], target)
            found = qualify_recorder.searches(site(ports), dict(repeated_search=[]), {}, {})
            self.assertIs(found, check)


class Killed(unittest.TestCase):
    def server(self, *said):
        """A server that says this at each start, and then an address."""
        server = qualify_recorder.Server.__new__(qualify_recorder.Server)
        server.process, server.kills = Mock(), 0
        server.start = Mock(side_effect=[*map(RuntimeError, said), None])
        return server

    def test_a_program_that_still_runs_keeps_the_workspace_for_a_while(self):
        server = self.server("storage.WorkspaceBusy: in use", "storage.WorkspaceBusy: in use")
        server.kill()
        self.assertEqual((server.start.call_count, server.kills), (3, 2))
        self.assertGreater(server.away, 0.3)
        with self.assertRaises(RuntimeError):
            self.server("something else").kill()
        with patch.object(qualify_recorder, "PATIENCE", 0), self.assertRaises(RuntimeError):
            self.server(*["storage.WorkspaceBusy: in use"] * 3).kill()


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


class Lists(unittest.TestCase):
    """The lists of what was written are part of the disk budget."""

    profile = dict(
        file_seconds=2,
        traffic=[
            dict(kind="modbus-varied", connections=2, per_second=20),
            dict(kind="iec104-varied", connections=1, per_second=10),
            dict(kind="short", connections=5, per_second=5),
        ],
    )

    def test_their_size_is_known_before_the_start(self):
        with tempfile.TemporaryDirectory() as root:
            root = Path(root)
            (root / "files").mkdir()
            with (
                patch.object(recorder_traffic.time, "monotonic", return_value=0.0),
                patch.object(recorder_traffic.time, "sleep"),
            ):
                recorder_traffic.write(root / "files", root / "w.jsonl", self.profile, 1, 20)
            size = sum(path.stat().st_size for path in (root / "book").iterdir())
        told = recorder_traffic.size_of_lists(self.profile, 1, 20)
        self.assertTrue(0.8 * size < told < 1.5 * size, (told, size))

    def test_a_run_whose_lists_have_no_room_does_not_start(self):
        need = recorder_traffic.size_of_lists(self.profile, 2, 500)
        room = qualify_recorder.room_for_lists(self.profile, 2, 500, 2 * need)
        self.assertEqual(room, need)
        with self.assertRaisesRegex(SystemExit, "disk-budget"):
            qualify_recorder.room_for_lists(self.profile, 2, 500, 2 * need - 2)
        args = Namespace(factor=2, seconds=500, disk_budget=need)
        place = Namespace(profile=self.profile)
        with (
            patch.object(qualify_recorder, "prepare", return_value=place),
            patch.object(qualify_recorder, "Server") as server,
            self.assertRaises(SystemExit),
        ):
            qualify_recorder.run(args, dict(headroom=2), Path("nowhere"))
        server.assert_not_called()

    def test_the_lists_of_a_real_recorder_get_a_part(self):
        self.assertEqual(qualify_recorder.room_for_lists(None, 1, 60, 1000), 100)

    def test_the_workspace_gets_what_the_lists_leave(self):
        """Both together have no more than the budget."""
        need = recorder_traffic.size_of_lists(self.profile, 1, 60)
        real = Mock(synthetic=False, profile={}, captures=Path("nowhere"), readers=1)
        made = Mock(synthetic=True, profile=self.profile, readers=1)
        for place, budget, room in ((made, 10 * need, need), (real, 1000, 100)):
            with (
                self.subTest(synthetic=place.synthetic),
                tempfile.TemporaryDirectory() as root,
                patch.object(qualify_recorder, "prepare", return_value=place),
                patch.object(recorder_ledger, "Inventory") as inventory,
                patch.object(qualify_recorder, "Server", side_effect=RuntimeError) as server,
                self.assertRaises(RuntimeError),
            ):
                args = Namespace(factor=1, seconds=60, disk_budget=budget, bin=Path(), decoders=1)
                qualify_recorder.run(args, dict(headroom=1), Path(root))
            self.assertEqual(server.call_args.args[4], budget - room)
            if not place.synthetic:
                self.assertEqual(inventory.call_args.args[-1], room)
                inventory.return_value.give_up.assert_called_once_with()


class Ended(unittest.TestCase):
    """The check as a program that somebody ends."""

    def programs(self, folder):
        """The processes that name this folder, without this one."""
        found = []
        for each in Path("/proc").iterdir():
            if each.name.isdecimal() and int(each.name) != os.getpid():
                with contextlib.suppress(OSError):
                    if folder.encode() in (each / "cmdline").read_bytes():
                        found.append(each.name)
        return found

    @unittest.skipUnless(Path("/proc/self/cmdline").exists(), "this system does not list programs")
    def test_whoever_ends_it_finds_nothing_left(self):
        for number in (signal.SIGTERM, signal.SIGHUP, signal.SIGINT):
            with self.subTest(number), tempfile.TemporaryDirectory() as scratch:
                other = Path(scratch) / "of_somebody_else" / "file"
                other.parent.mkdir()
                other.write_text("mine")
                receipt = Path(scratch) / "receipt.json"
                command = [sys.executable, "-B", "-m", "scripts.qualify_recorder"]
                command += ["--bin", str(binary().parent), "--scratch", scratch]
                command += ["--profile", "dnp3", "--seconds", "60", "--disk-budget", str(1 << 28)]
                # After `nohup` this test ignores a signal, and its programs would do that too.
                before = signal.signal(number, signal.SIG_DFL)
                try:
                    process = subprocess.Popen(
                        [*command, "--receipt", str(receipt)],
                        **dict(cwd=qualify_recorder.ROOT, stdin=subprocess.DEVNULL),
                        **dict.fromkeys(("stdout", "stderr"), subprocess.DEVNULL),
                    )
                finally:
                    signal.signal(number, before)
                try:
                    until = time.monotonic() + 100
                    # The first file is there, so the server and the writer are at work.
                    while not [*Path(scratch).glob("recorder-*/captures/*.pcap")]:
                        self.assertIsNone(process.poll())
                        self.assertLess(time.monotonic(), until)
                        time.sleep(0.1)
                    self.assertGreater(len(self.programs(scratch)), 1)
                    process.send_signal(number)
                    status = process.wait(100)
                finally:
                    process.kill()
                    process.wait()
                self.assertEqual(self.programs(scratch), [])
                self.assertIn(status, {128 + number, -number})
                self.assertEqual([*Path(scratch).iterdir()], [other.parent])
                self.assertEqual(other.read_text(), "mine")


class Run(unittest.TestCase):
    # A slow computer may be late, and only that.
    TIMING = {"the_writer_kept_time", "importing_keeps_up", "decoding_keeps_up"}

    def not_passed(self, receipt):
        good = {"passed", NOT_APPLICABLE}
        return {name: v for name, v in receipt["correctness"].items() if v not in good}

    def follow(self, *files, during=(), readers=1, owner=None, decode=()):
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
            (captures / "tap.json").write_text(described(decode=decode))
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
                seed=None,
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

    def test_a_real_recorder_never_passes_without_a_list(self):
        """Not even without one of the three protocols, and with everything that can be compared
        as it should be."""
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
        open_ones = dict.fromkeys(Judgement.SESSIONS, "not_measured")
        self.assertEqual(self.not_passed(receipt), open_ones, text)
        self.assertFalse(receipt["provisional"])
        # What the check read itself is a list of the records.
        compared = receipt["compared"]
        for name in ("records", "packets_given_back"):
            self.assertEqual(compared[name]["compared"], receipt["offered"]["packets"])
        self.assertTrue(compared["packets_given_back"]["all_pages"])
        self.assertIsNone(receipt["second_reader"])
        results = {row["target"]: row["result"] for row in receipt["targets"]}
        self.assertEqual(results["repeated_search_p95_seconds"], NOT_APPLICABLE)
        self.assertEqual(results["cut_packets_per_million"], "met")
        # A classic file says nothing about packets that the recorder dropped.
        self.assertFalse(receipt["lost_by_the_recorder"]["dropped"]["known"])
        if {*receipt["performance"].values(), *results.values()} <= {
            *("passed", "met", NOT_APPLICABLE),
        }:
            self.assertEqual(receipt["outcome"], "not_qualified")
            self.assertEqual({*receipt["because"]}, {*Judgement.SESSIONS})

    def test_another_reader_of_a_real_recorder(self):
        """TShark reads a sample. Without it nobody says anything about the messages."""
        kinds = "modbus-varied", "dnp3-varied", "iec104-varied"
        spec = [dict(kind=kind, connections=1, per_second=8) for kind in kinds]
        traffic = recorder_traffic.Traffic(dict(traffic=spec), 1, BEGIN)
        files = [(n, traffic.until(BEGIN + 2 * n * SECOND, last=n == 2)[0]) for n in (1, 2)]
        check, decode = Judgement.SECOND, sorted(PORTS)
        with patch.object(recorder_reader, "installed", return_value=False):
            receipt = self.follow(*files, decode=decode)
        self.assertIsNone(receipt["second_reader"])
        self.assertEqual(receipt["correctness"][check], "not_measured")
        self.assertIn(check, receipt["because"])
        if not recorder_reader.installed():
            self.skipTest("there is no TShark here")
        receipt = self.follow(*files, decode=decode)
        second = receipt["second_reader"]
        self.assertRegex(second["reader"], r"^TShark \d+\.\d+")
        self.assertIs(second["sample"], True)
        self.assertEqual((second["files"], second["of_files"]), (2, 2))
        self.assertEqual((second["differences"], second["why"]), ([], []))
        self.assertGreaterEqual(second["share_compared"], second["least_share"])
        self.assertEqual(second["compared"].keys(), {*PORTS.values()})
        self.assertEqual(second["protocols_without_a_message"], [])
        self.assertIn("outcome", second["members_not_compared"])
        self.assertEqual(receipt["correctness"][check], "passed")
        # That is no list of what was sent.
        self.assertEqual(receipt["correctness"]["every_message_is_found"], "not_measured")
        self.assertNotEqual(receipt["outcome"], "passed")

    def test_a_workspace_that_breaks_the_check(self):
        """Nobody knows what a wrong row can do. The run still says that it did not pass."""
        for error in (AttributeError, RecursionError, ZeroDivisionError):
            with self.subTest(error), patch.object(qualify_recorder, "audit", side_effect=error):
                receipt = self.follow(*enumerate(recorded(2), 1))
            self.assertEqual(receipt["outcome"], "failed")
            self.assertEqual(receipt["correctness"]["no_program_broke_off"], "failed")
            self.assertEqual(receipt["follower_errors"], dict(internal_error=1))

    def test_what_nobody_can_compare_does_not_pass(self):
        one, two = recorded(2)
        receipt = self.follow((1, one), (2, two), owner=dict(traffic=dict(file_seconds=1)))
        self.assertEqual({*self.not_passed(receipt).values()}, {"not_measured"})
        self.assertEqual(receipt["correctness"]["every_message_is_found"], "not_measured")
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
            file_seconds=2,
            readers=1,
            decode=True,
            vlans=[7],
            tunnel=True,
            split_bytes=600,
            segment_bytes=40,
            kill=True,
            traffic=[
                dict(kind="modbus", connections=1, per_second=10),
                dict(kind="dnp3-varied", connections=1, per_second=4),
                dict(kind="iec104-varied", connections=1, per_second=4),
                dict(kind="office", connections=2, per_second=2),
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
            seed=1,
        )
        # On a busy computer no file may be decoded in time for a search. The later tries have
        # files that come less often, and not only more of them.
        for seconds, file_seconds in ((8, 2), (30, 6), (90, 18)):
            args.seconds = seconds
            contract["profiles"]["small"]["file_seconds"] = file_seconds
            with (
                tempfile.TemporaryDirectory() as root,
                # Each page takes a program of its own.
                patch.object(recorder_ledger, "PAGES", 30),
            ):
                receipt = qualify_recorder.run(args, contract, Path(root))
            if receipt["correctness"]["every_search_is_complete"] != "not_measured":
                break
            # Only that may need a longer time. Anything else that is wrong is wrong now.
            open_ones = self.not_passed(receipt)
            self.assertEqual(open_ones, {"every_search_is_complete": "not_measured"})
        text = json.dumps(receipt)
        self.assertEqual(self.not_passed(receipt), {}, text)
        self.assertEqual(receipt["performance"].keys(), self.TIMING)
        messages = receipt["compared"]["messages"]
        self.assertEqual(messages.keys(), {*PORTS.values()})
        counts = [kind for kinds in messages.values() for kind in kinds.values()]
        self.assertLessEqual({name for each in counts for name in each}, {"right", "ambiguous"})
        self.assertEqual(sum(sum(e.values()) for e in counts), receipt["offered"]["messages"])
        # A short run needs no sample, and the budget has room for the lists.
        compared = receipt["compared"]["messages_compared"]
        self.assertEqual((compared["sample"], compared["share"]), (False, 1))
        self.assertEqual((compared["pieces"], compared["seed"]), (compared["of_pieces"], 1))
        for pairs in receipt["compared"]["certain_pairs"].values():
            self.assertGreaterEqual(pairs["found"], pairs["at_least"])
        self.assertLess(receipt["offered"]["bytes_of_the_lists"], args.disk_budget // 2)
        sessions = receipt["compared"]["sessions"]
        self.assertEqual(sessions["written"], sessions["right"])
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
