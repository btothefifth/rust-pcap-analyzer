"""What a search says about missing files, and until when somebody could have seen a reply."""

import json
import struct
import unittest
from unittest.mock import patch

from scripts import fixture_builder as build
from scripts import make_fixtures as pcapng
from tools.desktop.investigation import pauses, recorded, recorder, recorder_counts, recordings
from tools.desktop.investigation.common import canonical
from tools.schemas import Validator
from tools.tests import ROOT, test_question
from tools.tests.captures import ACK, RST, SECOND, START, Plant, Site

SCHEMA = Validator(json.loads((ROOT / "docs/schemas/search-result.v3.schema.json").read_bytes()))
# So many seconds are in one file.
LONG = 10


def files(plant):
    """One capture as the files of a recorder that takes a new one every ten seconds."""
    last = (plant.records[-1][0] - START) // (LONG * SECOND) + 1
    found = {n: Plant() for n in range(1, last + 1)}
    for record in plant.records:
        found[(record[0] - START) // (LONG * SECOND) + 1].records.append(record)
    return found


class Recording(unittest.TestCase):
    def follow(self, parts, *missing, each=100):
        """A workspace with these files of a recorder, which begins to count at 7."""
        self.site = Site(self, {})
        folder = self.site.sources / "line4"
        folder.mkdir()
        about = dict(
            schema=recorder.SCHEMA,
            capture_point="tap",
            recording="run-1",
            files="trace_{n}.pcap",
            sealed="renamed",
            missing_after=1,
            files_per_input=each,
        )
        (folder / "recorder.json").write_bytes(canonical(about))
        for n, part in parts.items():
            if n not in missing:
                (folder / f"trace_{n + 6:05}.pcap").write_bytes(part.pcap())
        for _ in range(20):
            report = self.site.workspace.follow(dict(path="line4/recorder.json"))
            if not report["more"]:
                break
        self.site.pin = report["snapshot"]
        # Decode everything once. The questions below only read.
        self.site.search()

    def ask(self, *seconds, **request):
        selector = request.pop("selector", {})
        if seconds:
            selector = selector | dict(time_ns=[str(START + round(n * SECOND)) for n in seconds])
        request = dict(relation="exchanges", include_quality=False) | request
        found = self.site.search("available", selector=selector, **request)
        self.assertEqual(SCHEMA.errors(found), [])
        return found

    def gaps(self, *seconds, **request):
        found = self.ask(*seconds, **request)
        self.assertEqual("chain_member_missing" in found["reasons"], bool(found["missing_members"]))
        return [
            (gap["number"], gap["file"], gap["in_time"], gap["session_count"])
            for gap in found["missing_members"]
        ]


def set_back(parts, first, seconds):
    """The clock of the recorder was set back before this file."""
    for n in range(first, max(parts) + 1):
        parts[n].records = [(t - seconds * SECOND, *rest) for t, *rest in parts[n].records]
    return parts


def seconds(value):
    return None if value is None else (int(value) - START) / SECOND


def plant():
    """`old` ends before the third file is lost. `long` goes on through it, and `new` begins when
    it is over."""
    built = Plant().connect("old").at(1).read("old").at(2).close("old")
    built.at(3).connect("long")
    for n in range(4, 58, 2):
        built.at(n).read("long")
    built.at(45).connect("new")
    for n in (46, 48, 56):
        built.at(n + 0.5).read("new")
    return built


class MissingFiles(Recording):
    def test_only_a_file_that_concerns_the_question_is_named(self):
        self.follow(files(plant()), 3)
        lost = 9, "trace_00009.pcap"
        self.assertEqual(self.gaps(), [(*lost, True, 2)])
        # In the chosen time, and next to it.
        self.assertEqual(self.gaps(21, 25), [(*lost, True, 0)])
        # The connection that the file cuts is in both answers. Before the file it was open when
        # the file came, and after it nobody saw it begin.
        self.assertEqual(self.gaps(4, 12), [(*lost, False, 1)])
        self.assertEqual(self.gaps(50, 55, where=dict(client_port=42001)), [(*lost, False, 1)])
        # Neither a time long before it nor a connection that has nothing to do with it.
        self.assertEqual(self.gaps(0, 2.5), [])
        self.assertEqual(self.gaps(50, 55, where=dict(client_port=42002)), [])

    def test_a_connection_that_is_named_has_only_its_own_missing_files(self):
        self.follow(files(plant()), 3)
        rows = self.ask()["rows"]
        by_port = {}
        for row in rows:
            by_port.setdefault(row["client"]["port"], set()).add(row["session"])
        for port, count in ((42000, 0), (42001, 1), (42002, 0)):
            for session in by_port[port]:
                with self.subTest(port):
                    found = self.ask(selector=dict(sessions=[session]))
                    gaps = found["missing_members"]
                    self.assertEqual([g["session_count"] for g in gaps], [1] * count)
                    self.assertEqual([g["sessions"] for g in gaps], [[session]] * count)

    def test_a_request_can_be_in_the_missing_file_however_late_the_reply_is(self):
        """The connection is seen for the first time in the second file after the missing one."""
        for file in 3, 4:
            built = Plant().connect("busy").connect("late", handshake=False)
            for n in range(1, 58, 2):
                built.at(n).read("busy")
            built.at(25).exchange("late", "0300640001", None, tid=77)
            built.at(file * 10 + 5).exchange("late", None, "03021234", tid=77)
            built.at(file * 10 + 6).read("late")
            built.records.sort()
            with self.subTest(file=file + 1):
                self.follow(files(built), 3)
                rows = self.ask(where=dict(client_port=42001))["rows"]
                self.assertEqual(rows[0]["outcome"], "unresolved")

    def test_the_number_is_that_of_the_recorder_also_in_a_later_group(self):
        self.follow(files(plant()), 5, each=3)
        self.assertEqual(len({row["epoch"] for row in self.ask()["rows"]}), 2)
        ((number, file, inside, _),) = self.gaps()
        self.assertEqual((number, file, inside), (11, "trace_00011.pcap", True))
        (gap,) = self.ask()["missing_members"]
        self.assertEqual(gap["member"], 2)
        # The last packet before the file, and the first one after it.
        self.assertLess(int(gap["after_ns"]), START + 40 * SECOND)
        self.assertEqual(int(gap["before_ns"]), START + 50 * SECOND)

    def test_a_file_counts_if_nobody_knows_its_time(self):
        """The clock of the recorder was set back in the last file, so the file could be from any
        time."""
        parts = files(plant())
        self.follow(parts, 3)
        self.assertEqual(self.gaps(0, 2.5), [])
        parts[4].records = [(t - 100 * SECOND, *rest) for t, *rest in parts[4].records]
        self.follow(parts, 3)
        ((number, _, inside, _),) = self.gaps(0, 2.5)
        self.assertEqual((number, inside), (9, True))


class NoReply(Recording):
    def told(self, **request):
        found = self.ask(**request)
        rows = {row["id"]: row for row in found["rows"]}
        return {
            rows[item["row"]]["read"]["start"]: (
                item["outcome"],
                item["until"],
                round((int(item["until_ns"]) - START) / SECOND, 1),
                round(int(item["waited_ns"]) / SECOND, 1),
            )
            for item in found["no_reply"]
        }

    def asked(self, plant, name, at, address):
        plant.at(at).exchange(name, f"03{address:04x}0001", None)

    def test_a_search_says_until_when_nobody_replied(self):
        built = Plant()
        for n, name in enumerate(("closed", "reset", "silent", "busy")):
            built.connect(name)
            self.asked(built, name, 1 + n, n)
        built.at(20).close("closed")
        built.at(25).send("reset", 1, flags=RST)
        built.at(38).read("busy", 100, 1)
        self.follow(files(built))
        self.assertEqual(
            self.told(),
            {
                0: ("unanswered", "connection_end", 20.0, 19.0),
                1: ("unanswered", "connection_end", 25.0, 23.0),
                # Nothing more of it came, but the recorder still looked.
                2: ("open", "recording_end", 38.0, 35.0),
                3: ("open", "recording_end", 38.0, 34.0),
            },
        )
        both = {"or": [dict(outcome="open"), dict(outcome="unanswered")]}
        self.assertEqual(self.told(where=both), self.told())
        self.assertEqual(set(self.told(where=dict(outcome="open"))), {2, 3})

    def test_a_reply_after_the_client_broke_off_is_counted_and_belongs_to_nothing(self):
        built = Plant().connect("a").read("a").exchange("a", "0300640001", None)
        built.send("a", 0, flags=RST)
        built.exchange("a", None, "03020007", tid=2)
        found = Site(self, {("a.pcap", "local"): built}).search(relation="exchanges")
        self.assertEqual([row["outcome"] for row in found["rows"]], ["answered", "unanswered"])
        self.assertEqual(found["no_reply"][0]["until"], "connection_end")
        self.assertEqual(found["left_out"]["packets"], 1)
        self.assertEqual(found["reasons"], ["packets_without_session"])

    def test_what_a_reset_shows_to_be_missing_can_be_the_reply(self):
        """Its number, or what it says that its sender had got."""
        for side, flags in ((0, RST | ACK), (1, RST), (1, RST | ACK)):
            built = Plant().connect("a").read("a").read("a", lost=(1,))
            built.send("a", side, flags=flags)
            with self.subTest(side=side, flags=flags):
                found = Site(self, {("a.pcap", "local"): built}).search(relation="exchanges")
                self.assertEqual(
                    [row["outcome"] for row in found["rows"]], ["answered", "unresolved"]
                )

    def test_nobody_looked_for_a_reply_in_a_missing_file(self):
        built = Plant().connect("a").at(1).read("a", 100, 1)
        self.asked(built, "a", 5, 7)
        built.at(12).connect("b").read("b", 100, 1).at(19).read("b", 100, 3)
        built.at(35).read("b", 100, 2)
        self.follow(files(built), 3)
        (row,) = self.ask(where=dict(covers=7))["rows"]
        self.assertEqual(row["outcome"], "unresolved")
        self.assertEqual(self.told(), {})


class ClockSetBack(Recording):
    def asked(self, **request):
        found = self.ask(**request)
        rows = [
            (row["outcome"], seconds(row["request_time_ns"]), seconds(row["response_time_ns"]))
            for row in found["rows"]
        ]
        waited = [(seconds(r["until_ns"]), r["waited_ns"]) for r in found["no_reply"]]
        return rows, waited

    def test_a_reply_belongs_to_its_request_if_nothing_is_missing_between(self):
        reply = build.modbus_adu(bytes.fromhex("03021234"), 7, 1)
        for lost in (False, True):
            built = Plant().connect("a").at(12).exchange("a", "0300640001", None, tid=7)
            built.at(25).send("a", 1, reply, lost=lost)
            built.at(27).exchange("a", "0300640001", None, tid=8)
            with self.subTest(lost=lost):
                self.follow(set_back(files(built), 3, 20))
                rows, waited = self.asked()
                if lost:
                    # The next packet is not exactly the next one, so the reply can be missing.
                    self.assertEqual(rows, [("unresolved", 7, None), ("unresolved", 12, None)])
                else:
                    # Both times are those of their packets. Files in the wrong order would look
                    # the same, so the pair is not certain.
                    self.assertEqual(rows, [("candidate", 12, 5), ("open", 7, None)])
                    (pair,) = self.ask(where=dict(outcome="candidate"))["rows"]
                    self.assertEqual(pair["pairing_reason"], "response_time_before_request")
                    # The connection has times of both clocks, so nobody can tell how long.
                    self.assertEqual(waited, [(None, None)])

    def test_the_end_of_the_recording_is_told_by_the_new_clock(self):
        built = Plant().connect("a").at(15).read("a").at(16).close("a")
        built.at(21).connect("b").exchange("b", "0300640001", None).at(28).connect("c")
        self.follow(set_back(files(built), 3, 20))
        rows, waited = self.asked(where=dict(client_port=42001))
        self.assertEqual([row[0] for row in rows], ["open"])
        # The last packet came at 28, which the clock then called 8. Before it was set back it
        # had been 16.
        self.assertEqual(waited, [(8.002, "6999000000")])

    def test_files_in_the_wrong_order_give_no_certain_pair_across_them(self):
        """Every request in the last second of a file has its reply in the next one."""
        built = Plant().connect("a")
        for n in range(4):
            built.at(10 * n + 5).read("a", 1, n)
            built.at(10 * n + 9).exchange("a", "0300640001", None, tid=77)
            built.at(10 * n + 11).exchange("a", None, f"03020{n}00", tid=77)
        parts = files(built)
        self.follow({1: parts[1], 2: parts[3], 3: parts[2], 4: parts[4]})
        rows, _ = self.asked()
        sure = [row for row in rows if row[0] == "answered"]
        self.assertTrue(sure)
        for _, request, response in sure:
            self.assertLess(request, response)
            self.assertLess(response, request + 3)

    def test_equal_start_numbers_in_the_wrong_order_make_no_certain_value(self):
        """Every connection of this client begins with the same numbers. The file with a request
        for register 2 came before an older one with the value of register 1."""
        older, later = Plant(), Plant()
        older.connect("a").at(5).exchange("a", "0300010001", "03020001", tid=77)
        older.records = older.records[-1:]
        later.at(14).connect("a").exchange("a", "0300020001", None, tid=77)
        self.follow({1: later, 2: older})
        rows = self.ask()["rows"]
        self.assertEqual([row["outcome"] for row in rows], ["candidate"])
        self.assertEqual(rows[0]["pairing_reason"], "response_time_before_request")


class Said(Plant):
    """A file in which the recorder says when it began and ended, and how much it lost so far."""

    def __init__(self, records, times=(), lost=None):
        super().__init__()
        self.records = records
        self.times, self.lost = times, lost

    def pcap(self):
        raw = pcapng.shb() + pcapng.idb(1, 65535, 9)
        for time, frame, _ in self.records:
            raw += pcapng.epb(0, time, frame)
        options = b"".join(
            pcapng.opt(code, struct.pack("<II", at >> 32, at & 0xFFFFFFFF))
            for code, at in zip((2, 3), self.times, strict=False)
        )
        if self.lost is not None:
            options += pcapng.opt(5, struct.pack("<Q", self.lost))
        return raw + pcapng.block(5, bytes(12) + options + pcapng.opt(0, b""))


class Pauses(Recording):
    HOUR = 3600

    def parts(self):
        """Eight files of steady traffic, with an hour between the fourth and the fifth."""
        built = Plant().connect("a")
        for n in range(1, 80):
            built.at(n).read("a")
        return set_back(files(built), 5, -self.HOUR)

    def told(self, *times):
        found = self.ask(*times)
        rows = [
            (r["after_file"], r["before_file"], seconds(r["from_ns"]), seconds(r["until_ns"]))
            + (r["stopped"], r["because"])
            for r in found.get("recorder_pauses", [])
        ]
        return rows, found["coverage"], found["reasons"]

    def test_a_time_in_a_likely_pause_is_named_and_no_more(self):
        self.follow(self.parts())
        rows, *coverage = self.told(600, 1200)
        ((after, before, start, end, *what),) = rows
        self.assertEqual((after, before), ("trace_00010.pcap", "trace_00011.pcap"))
        self.assertAlmostEqual(start, 39, places=1)
        self.assertAlmostEqual(end, self.HOUR + 40, places=1)
        self.assertEqual(what, [False, "longer_than_usual"])
        self.assertEqual(coverage, ["complete", []])
        # It touches these, but not those.
        self.assertEqual(len(self.told(30, 50)[0]), 1)
        self.assertEqual(self.told(0, 30)[0], [])
        self.assertEqual(self.told(self.HOUR + 45, self.HOUR + 60)[0], [])
        self.assertEqual(self.told()[0], [])
        status = self.site.call("follow-status", dict(path="line4/recorder.json"))["pauses"]
        self.assertEqual((status["count"], status["latest"][0]["place"]), (1, 11))

    def test_a_search_in_a_known_stop_is_not_complete(self):
        parts, begun = self.parts(), START
        again = START + (self.HOUR + 35) * SECOND
        times = {
            n: (again if n > 4 else begun, part.records[-1][0] + SECOND // 2)
            for n, part in parts.items()
        }
        by_time = {n: Said(part.records, times[n]) for n, part in parts.items()}
        by_count = {n: Said(part.records, lost=n if n < 5 else 2) for n, part in parts.items()}
        by_both = {n: Said(part.records, times[n], n if n < 5 else 2) for n, part in parts.items()}
        # Only the count shows that nobody has just set the clock.
        maybe, surely = "recorder_stopped_or_clock_set", "recorder_stopped"
        for name, files_, because, stopped, reason, start, end in (
            ("times", by_time, "recorder_times", False, maybe, 39.5, self.HOUR + 35),
            ("count", by_count, "counts_fell", True, surely, 39, self.HOUR + 40),
            ("both", by_both, "recorder_times", True, surely, 39.5, self.HOUR + 35),
        ):
            with self.subTest(name):
                self.follow(files_)
                rows, *coverage = self.told(600, 1200)
                ((_, _, first, last, *what),) = rows
                self.assertAlmostEqual(first, start, places=1)
                self.assertAlmostEqual(last, end, places=1)
                self.assertEqual(what, [stopped, because])
                self.assertEqual(coverage, ["incomplete", [reason]])
                # The same without a time, and in another one if the connection goes across it.
                self.assertEqual(self.told(), (rows, *coverage))
                self.assertEqual(self.told(0, 30), (rows, *coverage))
                none = self.ask(0, 30, where=dict(client_port=9))
                self.assertEqual((none["coverage"], none["reasons"]), ("complete", []))
                # A write in this time would be missing in the answer too.
                pump = dict(endpoint=test_question.endpoint(self.site, "tap"), name="pump")
                test_question.label(self.site, pump)
                cutoff = str(START + 1200 * SECOND)
                answer = test_question.ask(self.site, shutdown_ns=cutoff)
                self.assertEqual(test_question.valid(answer), [])
                self.assertEqual(answer["coverage"]["recorder_pauses"][0]["because"], because)
                self.assertIn("incomplete_coverage", answer["reasons"])


WORDS = ("answered", "open", "unanswered", "no_request", "unresolved")


class BetweenFiles(Recording):
    """What became of a request if the reply can be where the connection was not looked at."""

    def setUp(self):
        self.built = Plant().connect("busy", port=50000)

    def files(self, until=58):
        """The files of what was built, with other traffic in all of them."""
        for n in range(1, until, 4):
            self.built.at(n).read("busy")
        self.built.records.sort()
        return files(self.built)

    def ask_register(self, name, at, address=7):
        self.built.at(at).exchange(name, f"03{address:04x}0001", None, tid=77)

    def reply(self, name, at):
        self.built.at(at).exchange(name, None, "03021234", tid=77)

    def became(self, **request):
        """The outcomes by client port. A search for one word finds the same rows. By then it can
        use the outline of each result."""

        def rows(**where):
            found = self.ask(where={"not": dict(client_port=50000)} | where, **request)
            return [(row["client"]["port"], row["outcome"]) for row in found["rows"]]

        found = rows()
        for word in WORDS:
            self.assertEqual(rows(outcome=word), [row for row in found if row[1] == word])
        return dict(found)

    def stopped(self, after=2, **more):
        """The recorder was started again after this file."""
        parts = self.files()
        said = {n: Said(p.records, lost=n if n <= after else 0) for n, p in parts.items()}
        self.follow(said, **more)

    def plant(self):
        """The recorder is started again at 20."""
        built = self.built
        for name in ("silent", "reset", "over", "later"):
            built.at(1).connect(name)
        for name in ("reply", "early"):
            built.connect(name, handshake=False)
        built.at(31).connect("new")
        self.ask_register("silent", 15)
        self.ask_register("reset", 15)
        built.at(35).send("reset", 0, flags=RST)
        self.reply("reply", 35)
        # These have nothing to do with it.
        self.ask_register("over", 12)
        built.at(14).close("over")
        self.ask_register("later", 35)
        self.reply("early", 15)
        self.reply("new", 35)
        names = "silent", "reset", "over", "later", "reply", "early", "new"
        return {name: built.connections[name]["ends"][0][1] for name in names}

    def test_a_known_stop_can_have_the_other_half(self):
        ports = self.plant()
        lost = "unresolved"
        expected = dict(silent=lost, reset=lost, reply=lost)
        expected |= dict(over="unanswered", later="open", early="no_request", new="no_request")
        # In one input, and between two of them.
        for each in (100, 2):
            with self.subTest(each=each):
                self.stopped(each=each)
                self.assertEqual(self.became(), {ports[k]: v for k, v in expected.items()})
                found = self.ask()
                (pause,) = found["recorder_pauses"]
                self.assertEqual(
                    [pause[k] for k in ("after_file", "before_file", "stopped")],
                    ["trace_00008.pcap", "trace_00009.pcap", True],
                )
                self.assertIn("recorder_stopped", found["reasons"])
                self.assertEqual(
                    {row["outcome"] for row in found["no_reply"]}, {"open", "unanswered"}
                )
                # Somebody who names a connection hears only of what concerns it.
                for name, count in (("silent", 1), ("reply", 1), ("over", 0)):
                    (session,) = {
                        r["session"] for r in found["rows"] if r["client"]["port"] == ports[name]
                    }
                    one = self.ask(selector=dict(sessions=[session]))
                    self.assertEqual(len(one.get("recorder_pauses", [])), count, name)

    def test_a_connection_that_was_open_is_told_of_the_nearest_stops(self):
        """Everything it sent has its other half, but more of it can be missing."""
        built = self.built.at(5).connect("before").read("before")
        built.connect("after", handshake=False).at(45).read("after")
        self.ask_register("before", 6)
        self.reply("after", 46)
        built.connect("closed").at(7).read("closed").close("closed")
        parts = self.files()
        said = {n: Said(p.records, lost=9 - n) for n, p in parts.items()}
        for each in (100, 2):
            self.follow(said, each=each)
            for port, places in ((42001, [(7, 8)]), (42002, [(10, 11), (11, 12)]), (42003, [])):
                rows = self.ask(where=dict(client_port=port))["rows"]
                found = self.ask(selector=dict(sessions=[rows[0]["session"]]))
                named = [
                    tuple(int(p[k][6:11]) for k in ("after_file", "before_file"))
                    for p in found.get("recorder_pauses", [])
                ]
                self.assertEqual(named, places)

    def test_a_connection_without_a_question_was_open_too(self):
        self.built.at(5).connect("before").read("before")
        self.built.connect("after", handshake=False).at(45).read("after")
        self.stopped()
        for port in (42001, 42002):
            (row,) = self.ask(where=dict(client_port=port))["rows"]
            found = self.ask(selector=dict(sessions=[row["session"]]))
            self.assertEqual(len(found["recorder_pauses"]), 1)

    def test_without_a_stop_nothing_is_missing(self):
        ports = self.plant()
        self.follow(self.files())
        words = dict(silent="open", reset="unanswered", over="unanswered", later="open")
        words |= dict(reply="no_request", early="no_request", new="no_request")
        self.assertEqual(self.became(), {ports[k]: v for k, v in words.items()})
        self.assertNotIn("recorder_pauses", self.ask())

    def test_a_pause_that_is_only_likely_changes_no_outcome(self):
        self.built.at(1).connect("a")
        self.ask_register("a", 15)
        self.follow(set_back(self.files(118), 3, -3600))
        self.assertEqual(self.became(), {42001: "open"})
        found = self.ask(30, 3000)
        self.assertEqual([p["stopped"] for p in found["recorder_pauses"]], [False])

    def test_a_missing_file_counts_also_in_another_input(self):
        for name in ("before", "after"):
            self.built.connect(name, handshake=False)
        self.ask_register("before", 5)
        self.ask_register("after", 15)
        self.reply("after", 45)
        self.follow(self.files(), 2, each=2)
        self.assertEqual(set(self.became().values()), {"unresolved"})
        self.follow(self.files(), 4, each=2)
        self.assertEqual(set(self.became().values()), {"unresolved"})
        # A search that is only about another input says why.
        for row in self.ask(where={"not": dict(client_port=50000)})["rows"]:
            found = self.ask(selector=dict(sessions=[row["session"]], capture_point="tap"))
            (gap,) = found["missing_members"]
            self.assertEqual((gap["file"], gap["in_time"]), ("trace_00010.pcap", False))
            self.assertEqual(gap["sessions"], [row["session"]])
        inputs = self.site.call("follow-status", dict(path="line4/recorder.json"))["inputs"]
        (gap,) = self.ask(selector=dict(input=inputs[2]))["missing_members"]
        self.assertEqual((gap["input"], gap["in_time"]), (inputs[1], False))

    def test_a_search_of_one_input_names_only_the_stops_that_concern_it(self):
        self.built.at(1).connect("a")
        self.ask_register("a", 5)
        self.stopped(after=5, each=2)
        inputs = self.site.call("follow-status", dict(path="line4/recorder.json"))["inputs"]
        counts = []
        for name in inputs:
            for port in (42001, 50000):
                chosen = dict(selector=dict(input=name), where=dict(client_port=port))
                found = self.ask(**chosen)
                counts.append(len(found.get("recorder_pauses", [])))
                self.assertEqual(found["coverage"] == "complete", not counts[-1])
        # The first one has the request that nobody answered, and the last one the stop.
        self.assertEqual(counts, [1, 0, 0, 0, 1, 1])

    def test_a_connection_that_goes_on_in_the_next_input_can_have_its_reply_there(self):
        for name in ("split", "alone"):
            self.built.at(1).connect(name)
            self.ask_register(name, 18)
        self.reply("split", 21)
        self.follow(self.files(), each=2)
        found = self.ask(where={"not": dict(client_port=50000)})
        said = sorted((r["client"]["port"], r["role"], r["outcome"]) for r in found["rows"])
        self.assertEqual(
            said,
            [
                (42001, "request", "unresolved"),
                (42001, "response", "unresolved"),
                (42002, "request", "open"),
            ],
        )

    def test_an_input_that_somebody_removed_can_have_the_other_half(self):
        self.built.at(1).connect("a")
        self.ask_register("a", 5)
        self.follow(self.files(), each=2)
        self.assertEqual(self.became(), {42001: "open"})
        status = self.site.call("follow-status", dict(path="line4/recorder.json"))
        self.site.call("remove-inputs", dict(inputs=status["inputs"][1:2]))
        self.site.pin = self.site.call("refresh", {})["snapshot"]
        self.assertEqual(self.became(), {42001: "unresolved"})

    def test_nobody_knows_the_order_of_the_inputs_without_the_notes(self):
        self.built.at(1).connect("a").connect("b", handshake=False)
        self.ask_register("a", 5)
        self.reply("b", 5)
        self.follow(self.files(), each=2)
        for note in (self.site.workspace.repo.path / "recorders").glob("*.json"):
            note.unlink()
        self.assertEqual(self.became(), {42001: "unresolved", 42002: "unresolved"})

    def test_files_in_the_wrong_order_leave_no_request_without_its_reply(self):
        for orders in ((3, 2, 1), (2, 1, 3), (3, 1, 2)):
            with self.subTest(orders):
                self.setUp()
                self.built.at(1).connect("a", handshake=False)
                self.ask_register("a", 18)
                self.reply("a", 21)
                parts = self.files(28)
                self.follow({n: parts[old] for n, old in enumerate(orders, 1)})
                rows = self.ask(where={"not": dict(client_port=50000)})["rows"]
                self.assertLessEqual({r["outcome"] for r in rows}, {"unresolved", "answered"})

    def test_an_answer_and_an_export_say_the_same_as_the_search(self):
        built = self.built.at(1).connect("a")
        built.at(15).exchange("a", "060064002a", None, tid=77)
        self.stopped()
        where = dict(operation="write")
        ((row, *more),) = (self.ask(where=where)["rows"],)
        self.assertEqual((row["outcome"], more), ("unresolved", []))
        test_question.label(
            self.site, dict(endpoint=test_question.endpoint(self.site, "tap"), name="pump")
        )
        answer = test_question.ask(self.site)
        self.assertEqual([item["write"]["outcome"] for item in answer["evidence"]], ["unresolved"])
        self.assertEqual(test_question.sure(answer), [("verified", "unknown")])
        pin = self.site.pin
        request = dict(snapshot=pin, format="json", kinds=["transaction"])
        file = self.site.call("evidence-export", request)["file"]
        said = json.loads((self.site.workspace.repo.path.parent / file).read_bytes())
        said = [r for r in said["rows"] if r["record"]["operation"] == "write"]
        self.assertEqual([r["record"]["outcome"] for r in said], ["unresolved"])
        found = self.site.call(
            "resolve-evidence-link", dict(snapshot=self.site.pin, link=said[0]["link"])
        )
        self.assertEqual(found["value"]["outcome"], "unresolved")


class SameConnection(unittest.TestCase):
    """Whether two sessions between the same ends can be one connection, so that the one has the
    reply to a request in the other."""

    def session(self, name, files, times, *, midstream=True, over=False, port=2):
        first, last = files
        ends = [dict(address=f"192.0.2.{n}", port=n) for n in (1, port)]
        return dict(
            identity=name,
            birth_member=first,
            member=last,
            first_timestamp_ns=None if times is None else str(times[0]),
            last_timestamp_ns=None if times is None else str(times[1]),
            initiator=ends[0],
            responder=ends[1],
            scope=dict(vlans=[], tunnel_path=[]),
            tcp=dict(midstream=midstream, fin_observed=dict(initiator=over, responder=over)),
        )

    def lost(self, inputs, asked, outcome, time, back=()):
        """The inputs have two files each. `asked` is in the last file of its session."""
        key = next(key for key, rows in inputs.items() if asked in rows)
        data = {}
        for n, name in enumerate(inputs):
            files = [dict(object=dict(key=f"line/{2 * n + i}"), status="committed") for i in (1, 2)]
            members = [dict(member=i, status="committed") for i in (1, 2)]
            data[name] = dict(objects=files, projection=dict(members=members), name=name)

        def rows(one):
            return {row["identity"]: row for row in inputs[one["name"]]}

        with (
            patch.object(recordings, "sessions", rows),
            patch.object(recorded, "set_back", lambda d: list(back)),
        ):
            whole = recordings._Recording([*data.items()], recorder.Names("{n}"))
            (part,) = [part for part in whole.parts if part.key == key]
            return whole.lost(part, asked, outcome, asked["member"], time) is not None

    def test_in_two_inputs(self):
        one = self.session
        for name, expected, first, second, asked, outcome, time in (
            ("goes on", True, {}, {}, 0, "open", 15),
            ("another device", False, {}, dict(port=3), 0, "open", 15),
            ("began anew", False, {}, dict(midstream=False), 0, "open", 15),
            ("had ended", False, {}, {}, 0, "unanswered", 15),
            ("ended while the other went on", True, {}, dict(times=(18, 40)), 0, "unanswered", 15),
            ("ended before", False, {}, dict(times=(18, 40)), 0, "unanswered", 45),
            ("asked before", True, {}, {}, 1, "no_request", 35),
            ("asked before by another clock", True, dict(times=(50, 60)), {}, 1, "no_request", 35),
            ("asked in one that ended", False, dict(over=True), {}, 1, "no_request", 35),
            ("ended later", True, dict(over=True, times=(10, 40)), {}, 1, "no_request", 35),
            ("began here", False, {}, dict(midstream=False), 1, "no_request", 35),
            ("replied earlier", False, {}, {}, 1, "open", 35),
            ("in the wrong order", True, dict(times=(10, 36)), {}, 1, "open", 35),
            ("asked later", False, {}, {}, 0, "no_request", 15),
            ("asked in the wrong order", True, {}, dict(times=(12, 40)), 0, "no_request", 15),
            ("nobody knows when", True, dict(times=None), {}, 1, "open", 35),
        ):
            sessions = [
                one("a", (1, 2), **dict(times=(10, 20)) | first),
                one("b", (1, 2), **dict(times=(30, 40)) | second),
            ]
            with self.subTest(name):
                inputs = {"A": sessions[:1], "B": sessions[1:]}
                self.assertEqual(self.lost(inputs, sessions[asked], outcome, time), expected)

    def test_in_one_input_only_if_the_clock_was_set_back_between_them(self):
        # The file with the reply is the first one, and has a later time.
        sessions = [self.session("a", (1, 1), (30, 40)), self.session("b", (2, 2), (10, 20))]
        for back, asked, outcome, time, expected in (
            ([2], 1, "open", 15, True),
            ([2], 0, "no_request", 35, True),
            ([2], 0, "no_request", 5, False),
            ([2], 1, "open", 45, False),
            ([], 1, "open", 15, False),
            ([1], 1, "open", 15, False),
        ):
            with self.subTest(back=back, outcome=outcome, time=time):
                found = self.lost({"A": sessions}, sessions[asked], outcome, time, back)
                self.assertEqual(found, expected)


class Quiet(unittest.TestCase):
    """What the files alone say. Each is the seconds of its first and of its last packet."""

    def found(self, *spans, **more):
        """The file after each pause, and whether the recorder stopped for sure."""
        return [(one.file, one.stopped) for one in self.pauses(*spans, **more)]

    def pauses(self, *spans, **more):
        rows = []
        for span in spans:
            if span is None:
                rows.append(None)
                continue
            first, last = (str(n * SECOND) for n in span) if span else (None, None)
            rows.append(dict(packets="2" if span else "0", interfaces=[], first_ns=first))
            rows[-1] |= dict(last_ns=last, began_ns=None, ended_ns=None)
        for n, said in more.get("said", {}).items():
            rows[n] |= said
        return pauses.between(rows)

    def test_a_pause_differs_from_what_is_usual_nearby(self):
        hours = [(3600 * n, 3600 * n + 3590) for n in range(12)]
        later = [(a + 2 * 3600, b + 2 * 3600) for a, b in hours[6:]]
        self.assertEqual(self.found(*hours), [])
        self.assertEqual(self.found(*hours[:6], *later), [(6, False)])
        # A file that is not there is named as such, and an empty one shows a recorder that went on.
        self.assertEqual(self.found(*hours[:6], None, *later), [])
        self.assertEqual(self.found(*hours[:6], (), *later), [])

    def test_a_quiet_network_is_no_pause(self):
        # One packet in every file, or in some.
        self.assertEqual(self.found(*((3600 * n, 3600 * n) for n in range(9))), [])
        some = [0, 1, 5, 6, 7, 12, 13, 20, 24, 25, 26]
        self.assertEqual(self.found(*((600 * n, 600 * n + 1) for n in some)), [])
        # A file is full after so many packets, and there are more of them by day.
        full = [
            (0, 90),
            (91, 180),
            (190, 260),
            (270, 900),
            (1000, 4000),
            (9000, 9100),
            (9101, 9200),
        ]
        self.assertEqual(self.found(*full), [])
        # Two files say nothing about what is usual.
        self.assertEqual(self.found((0, 60), (9000, 9060)), [])

    def test_the_clock_that_was_set_back_is_no_pause(self):
        files_ = [(60 * n, 60 * n + 59) for n in range(8)]
        self.assertEqual(self.found(*files_[4:], *files_[:4]), [])

    def test_a_time_counts_only_if_each_interface_says_it(self):
        def kept(*interfaces):
            header = dict(name=None, link_type=1, isb_ifdrop=None, isb_osdrop=None)
            rows = [
                header | dict(section=0, interface=0, isb_starttime_ns=begun, isb_endtime_ns=ended)
                for begun, ended in interfaces
            ]
            survey = dict(interfaces=rows, packets="1", packets_cut_by_snaplen="0")
            survey |= dict(first_timestamp_ns="7", last_timestamp_ns="7")
            found = recorder_counts.of(survey | dict(packets_without_timestamp="0"))
            return found["began_ns"], found["ended_ns"]

        self.assertEqual(kept(("5", "9"), ("10", "8")), ("5", "9"))
        self.assertEqual(kept(("5", "9"), (None, "8")), (None, "9"))
        self.assertEqual(kept(("5", None), ("6", "8")), ("5", None))

    def test_a_recorder_that_goes_on_tells_no_stop(self):
        files_ = [(60 * n, 60 * n + 59) for n in range(4)]

        def said(*times):
            return {
                n: dict(began_ns=str(a * SECOND), ended_ns=str(b * SECOND))
                for n, (a, b) in enumerate(times)
            }

        # The times of each file, and those of the whole run.
        each = said((0, 60), (60, 120), (120, 180), (180, 240))
        self.assertEqual(self.found(*files_, said=each), [])
        whole = said((0, 60), (0, 120), (0, 180), (0, 240))
        self.assertEqual(self.found(*files_, said=whole), [])
        # A short stop, also between files without a packet.
        short = said((0, 60), (0, 115), (118, 180), (118, 240))
        cut = [(0, 59), (60, 114), (119, 179), (180, 239)]
        self.assertEqual(self.found(*cut, said=short), [(2, False)])
        self.assertEqual(self.found((), (), (), (), said=short), [(2, False)])
        # A recorder needs a moment to begin a file.
        (pause,) = self.pauses(*cut, said=short)
        self.assertEqual((pause.start, pause.end), (115 * SECOND, 118 * SECOND))
        quick = said((0, 60), (0, 115), (116, 180), (116, 240))
        self.assertEqual(self.found(*cut, said=quick), [])

    def test_one_pause_does_not_hide_another_one(self):
        """Three of 30 steps last an hour."""
        times, now = [], 0
        for n in range(30):
            now += 3600 if n in (10, 15, 20) else 0
            times.append((now, now + 9))
            now += 10
        self.assertEqual(self.found(*times), [(10, False), (15, False), (20, False)])
        # The files of a recorder that changes them on the hour, off for two hours twice.
        hours = [(3600 * n, 3600 * n + 3590) for n in range(24) if n not in (6, 7, 12, 13)]
        self.assertEqual(self.found(*hours), [(6, False), (10, False)])
        # Ten minutes are enough, but a minute is not.
        ten = [(a + 600 * (n > 9), b + 600 * (n > 9)) for n, (a, b) in enumerate(self.short())]
        self.assertEqual(self.found(*ten), [(10, False)])
        short = [(a - a // 3600 * 3590 if a >= 3600 else a, 0) for a, _ in times]
        self.assertEqual(self.found(*((a, a + 9) for a, _ in short)), [])

    def short(self):
        return [(10 * n, 10 * n + 9) for n in range(20)]

    def counted(self, *counts, **more):
        """Files of a minute that follow each other, with this count of lost packets in each."""
        said = {
            n: dict(
                interfaces=[
                    dict(name="e", link_type=1, nth=0, ifdrop=one, osdrop=other)
                    for one, other in (count if isinstance(count, list) else [(count, None)])
                ]
            )
            for n, count in enumerate(counts)
            if count is not None
        }
        spans = more.get("spans", [(60 * n, 60 * n + 59) for n in range(len(counts))])
        return [
            (one.after, one.file, one.stopped, one.start, one.end)
            for one in self.pauses(*spans, said=said)
        ]

    def test_a_count_that_fell_tells_also_if_files_between_have_none(self):
        """A recorder that is killed leaves its last file without a count."""
        self.assertEqual(self.counted(1, 2, 3, 3, 4), [])
        self.assertEqual(self.counted(1, 2, 3, None, 0), [(2, 4, True, 179 * SECOND, 240 * SECOND)])
        # Two starts, and one between files without a packet.
        self.assertEqual(
            [row[:2] for row in self.counted(5, 0, 4, None, None, 1)], [(0, 1), (2, 5)]
        )
        spans = [(0, 59), (), (), (180, 239)]
        ((*places, stopped, start, end),) = self.counted(1, 5, 0, 0, spans=spans)
        self.assertEqual((places, stopped, start, end), ([1, 2], True, 59 * SECOND, 180 * SECOND))
        # Of two counts one is told later, and that is the same start. And the last file with a
        # higher count is the nearest one.
        said = [([(5, 5)], [(0, None)], [(None, 1)]), ([(5, 5)], [(None, 6)], [(0, 0)])]
        self.assertEqual(
            [[row[:2] for row in self.counted(*one)] for one in said], [[(0, 1)], [(1, 2)]]
        )
        # A start inside of a file is not between two of them.
        sections = [(7, None), (0, None)]
        self.assertEqual(self.counted(5, sections, 3), [])
        self.assertEqual([row[:2] for row in self.counted(9, sections)], [(0, 1)])
        # The file between is missing, or nobody kept anything of it.
        spans = [(0, 59), None, (120, 179)]
        self.assertEqual(self.counted(5, None, 0, spans=spans)[0][:3], (0, 2, True))
        # The clock was set back as well, so nobody knows when that was.
        spans = [(600, 659), (0, 59)]
        self.assertEqual(self.counted(5, 0, spans=spans), [(0, 1, True, None, None)])


if __name__ == "__main__":
    unittest.main()
