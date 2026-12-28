"""What a search says about missing files, and until when somebody could have seen a reply."""

import json
import unittest

from scripts import fixture_builder as build
from tools.desktop.investigation import recorder
from tools.desktop.investigation.common import canonical
from tools.schemas import Validator
from tools.tests import ROOT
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


if __name__ == "__main__":
    unittest.main()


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
