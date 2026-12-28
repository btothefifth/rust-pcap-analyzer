"""A connection that is too long for one replay is decoded in parts with the same results."""

import random
import struct
import unittest
from collections import Counter
from contextlib import nullcontext
from copy import deepcopy
from dataclasses import replace
from ipaddress import ip_address
from unittest.mock import Mock, patch

from scripts import fixture_builder as build
from scripts.fixture_builder import modbus_adu
from tools.desktop.investigation import drilldown, parts, predicate, semantic_search
from tools.desktop.investigation.common import Problem, canonical, read
from tools.schemas import Validator
from tools.tests import ROOT, stations
from tools.tests.captures import ACK, SECOND, START, SYN, SYN_ACK, Plant, Site, open_all

# What a part cannot change. Its analysis has its own key, bundles and references.
SAME = """session member frame first_frame ordinal operation space address starting_address value
    transaction_id source_function client server unit_id outcome exception_code read write scope
    association framing pairing_status
    request_time_ns response_time_ns request_clock response_clock""".split()


def small(packets=40):
    """Divide every connection with more packets than this."""
    size = ("--part-packets", str(packets), "--part-payload-bytes", "100000")
    return patch.multiple(
        parts, SIZE=size, fits=lambda row: sum(map(int, row["packets"].values())) <= packets
    )


def content(result):
    """The rows without what a part cannot know. A request that waits while later ones have the
    same identifier is ambiguous in the whole connection. A part that shows none of the later
    ones calls it unresolved."""
    rows = [{k: row[k] for k in SAME if k in row} for row in result["rows"]]
    for row in rows:
        if row.get("outcome") in ("ambiguous", "unresolved"):
            row |= dict.fromkeys(("outcome", "association", "pairing_status"), "open")
    return list(map(canonical, rows))


def plant(polls=60, port=502):
    """Every second one poll, of one client."""
    built = Plant().connect("a", service=port)
    for n in range(polls):
        built.at(1 + n).read("a", 100, 1000 + n)
    return built.close("a")


def mixed(seed):
    """Reads and writes, some rejected, some unanswered, some with a repeated identifier."""
    rng = random.Random(seed)
    built = Plant().connect("a").connect("b")
    for n in range(rng.randrange(60, 120)):
        built.at(1 + n)
        name = rng.choice("aab")
        tid = rng.choice((None, None, None, 7))
        words = [rng.randrange(65536) for _ in range(rng.randrange(1, 5))]
        kind = rng.randrange(6)
        if kind < 2:
            built.read(name, rng.randrange(200), *words, tid=tid, unit=rng.randrange(1, 3))
        elif kind == 2:
            built.write(name, rng.randrange(200), *words, tid=tid)
        elif kind == 3:
            built.exchange(name, "0300640001", "8302", tid=tid)
        elif kind == 4:
            built.exchange(name, "0600640001", None, tid=tid)
        else:
            built.exchange(name, "0f0013000a02cd01", "0f0013000a", tid=tid)
    return built.close("a").close("b")


def overlapping(seed):
    """A client that does not wait and repeats its identifiers. Some answers come long
    after their request, and some twice."""
    rng = random.Random(seed)
    built = Plant().connect("a")
    owed = []
    for n in range(150):
        built.at(1 + n)
        tid = n % rng.choice((16, 40))
        built.send("a", 0, modbus_adu(struct.pack(">BHH", 3, n, 1), tid))
        reply = modbus_adu(struct.pack(">BBH", 3, 2, 1000 + n), tid)
        owed.append((n + rng.choice((0, 0, 0, 1, 2, 30)), reply))
        if rng.randrange(20) == 0:
            owed.append((n, reply))
        for due in sorted(item for item in owed if item[0] <= n):
            built.send("a", 1, due[1])
            owed.remove(due)
    return built.close("a")


def late(by, polls=120):
    """A client that does not wait. Some replies come `by` polls later and some never. Every
    fourth request is a write."""
    built = Plant().connect("a")
    owed = []
    for n in range(polls):
        built.at(1 + n)
        ask, tell = struct.pack(">BHH", 3, n, 1), struct.pack(">BBH", 3, 2, 1000 + n)
        if n % 4 == 1:
            ask = tell = struct.pack(">BHH", 6, n, n)
        if n % 40 in (13, 34):
            tell = bytes([ask[0] | 0x80, 2])
        built.send("a", 0, modbus_adu(ask, n))
        if n % 10 != 9:
            owed.append((n + by * (n % 7 == 6), modbus_adu(tell, n)))
        for due in sorted(item for item in owed if item[0] <= n):
            built.send("a", 1, due[1])
            owed.remove(due)
    for _, reply in owed:
        built.send("a", 1, reply)
    return built.close("a")


def shifted(polls, side, by, tid=None):
    """One poll after the other. The capture holds each packet of this side after `by` more
    packets of the connection."""
    built = Plant().connect("a")
    for n in range(polls):
        built.at(1 + n).read("a", n, 1000 + n, tid=tid)
    packets = built.records
    sides = [0, 1, 0] + [0, 1] * polls
    order = sorted(range(len(packets)), key=lambda i: i + (by + 0.5) * (sides[i] == side))
    built.records = [(time, *packets[i][1:]) for (time, *_), i in zip(packets, order, strict=True)]
    return built


def pages(site, **options):
    found = site.search(page_size=200, **options)
    rows = found["rows"]
    while found["next_cursor"]:
        found = site.search(page_size=200, cursor=found["next_cursor"], **options)
        rows += found["rows"]
    return rows


class Parts(unittest.TestCase):
    def test_every_message_appears_once_whatever_the_parts_make_of_it(self):
        for seed in range(4):
            captures = {("x.pcap", "local"): overlapping(seed)}
            whole, split = Site(self, captures), Site(self, captures)
            for size in (33, 47, 64):
                with self.subTest(seed=seed, size=size), small(size):
                    items, found = (
                        Counter((row["frame"], row["value"]) for row in rows)
                        for rows in map(pages, (whole, split))
                    )
                    self.assertEqual(found, items)
                    # An answer that came too late for the part with its request is in
                    # the next one, once.
                    rows = pages(split, relation="exchanges")
                    answers = Counter(row["response_time_ns"] for row in rows)
                    del answers[None]
                    self.assertEqual(set(answers.values()), {1})
                    asked = {row["request_time_ns"] for row in rows} - {None}
                    self.assertEqual(len(asked), 150)

    def test_a_message_has_one_row_with_one_name_in_every_division(self):
        apart = Counter()
        for by in (1, 20, 45):
            captures = {("x.pcap", "local"): late(by)}
            whole, split = Site(self, captures), Site(self, captures)
            asked = {row["id"]: row for row in pages(whole, relation="exchanges")}
            items = {row["id"]: row for row in pages(whole)}
            self.assertEqual(
                Counter(row["outcome"] for row in asked.values()),
                dict(answered=102, exception=6, unanswered=12),
            )
            self.assertEqual((len(asked), len(items)), (120, 30 + 81))
            for size in (33, 47, 80):
                with self.subTest(by=by, size=size), small(size):
                    rows = pages(split, relation="exchanges")
                    self.assertEqual(len({row["id"] for row in rows}), len(rows))
                    requests = {row["id"]: row for row in rows if row["role"] == "request"}
                    self.assertEqual(requests.keys(), asked.keys())
                    replies = Counter(row["response_time_ns"] for row in rows)
                    del replies[None]
                    self.assertEqual(
                        replies,
                        Counter(
                            r["response_time_ns"] for r in asked.values() if r["response_time_ns"]
                        ),
                    )
                    for uid, row in requests.items():
                        want = asked[uid]["outcome"]
                        if row["outcome"] == "answered_later":
                            self.assertIn(want, ("answered", "exception"))
                            apart["requests"] += 1
                        else:
                            self.assertEqual(row["outcome"], want)
                    alone = [row for row in rows if row["role"] == "response"]
                    apart.update(row["outcome"] for row in alone)
                    where = dict(relation="exchanges", where=dict(role="response"))
                    self.assertEqual(pages(split, **where), alone)
                    found = pages(split)
                    self.assertEqual({row["id"] for row in found}, items.keys())
                    self.assertEqual(len(found), len(items))
                    for row in found:
                        want = items[row["id"]]
                        self.assertEqual(row["value"], want["value"])
                        self.assertIn(row["address"], (want["address"], None))
        self.assertEqual(apart.keys(), {"requests", "answered", "exception", "asked_earlier"})
        self.assertEqual(apart.total(), 2 * apart["requests"])
        self.assertGreater(apart["requests"], 30)

    def test_one_silent_poll_does_not_hide_what_comes_after_it(self):
        """The client sends every request with one identifier. After a request without a reply
        nobody knows which request a reply answers, but the values are there and say so."""
        for registers in (1, 125):
            built = Plant().connect("a")
            for n in range(200):
                built.at(1 + n)
                if n == 40:
                    built.exchange("a", f"03{n:04x}{registers:04x}", None, tid=0)
                else:
                    built.read("a", n, *[1000 + n] * registers, tid=0)
            captures = {("x.pcap", "local"): built.close("a")}
            for size in (33, 90, 1000):
                with self.subTest(registers=registers, size=size), small(size):
                    site = Site(self, captures)
                    found = site.search(relation="exchanges", page_size=200)
                    self.assertEqual(
                        found["counts"]["evaluated"],
                        found["counts"]["candidates"],
                        found["reasons"],
                    )
                    rows = [
                        (row["read"]["start"], row["association"], row["outcome"])
                        for row in found["rows"]
                    ]
                    self.assertEqual(
                        rows,
                        [(n, "verified", "answered") for n in range(40)]
                        + [(40, "ambiguous", "ambiguous")]
                        + [(n, "candidate", "candidate") for n in range(41, 200)],
                    )
                    where = dict(address=150, value=1150)
                    self.assertEqual(site.search(where=where)["counts"]["matched"], 1)

    def test_a_request_is_not_called_unanswered_if_packets_beside_its_part_are_missing(self):
        """The second connection loses one packet with a reply, long before its end."""
        built = Plant().connect("a").connect("b")
        for n in range(120):
            built.at(1 + n)
            for name in "ab":
                lost = (1,) if (name, n) == ("b", 70) else ()
                answer = None if n % 20 == 3 else "0302000a"
                built.exchange(name, "0300640001", answer, lost=lost)
        site = Site(self, {("x.pcap", "local"): built.close("a").close("b")})
        with small():
            rows = pages(site, relation="exchanges")
        found = []
        for port in (42000, 42001):
            mine = [
                row for row in rows if (row["client"]["port"], row["role"]) == (port, "request")
            ]
            mine.sort(key=lambda row: int(row["request_time_ns"]))
            self.assertEqual(len(mine), 120)
            outcomes = enumerate(row["outcome"] for row in mine)
            found.append({n: outcome for n, outcome in outcomes if outcome != "answered"})
        self.assertEqual(found[0], dict.fromkeys(range(3, 120, 20), "unanswered"))
        # The lost bytes can hold the reply to any request that waited then. The last part shows
        # everything after its requests, and the end of the connection.
        waited = dict.fromkeys((3, 23, 43, 63, 70, 83), "unresolved")
        after = dict.fromkeys(range(71, 120), "candidate")
        self.assertEqual(found[1], after | waited | {103: "unanswered"})

    def test_answers_captured_before_their_requests_are_paired_once(self):
        # A tap that merges both directions can swap a request with its quick answer.
        built = Plant().connect("a")
        for n in range(120):
            asked = modbus_adu(struct.pack(">BHH", 3, 100 + n, 1), n)
            built.at(1 + n).send("a", 0, asked, lost=True)
            built.send("a", 1, modbus_adu(struct.pack(">BBH", 3, 2, n), n))
            built.send("a", 0, asked, repeat=True)
        captures = {("x.pcap", "local"): built.close("a")}
        whole, split = Site(self, captures), Site(self, captures)
        for size in (33, 47, 64):
            for relation in ("items", "exchanges"):
                with self.subTest(size=size, relation=relation), small(size):
                    rows = pages(split, relation=relation)
                    self.assertEqual({row["outcome"] for row in rows}, {"answered"})
                    expected = pages(whole, relation=relation)
                    self.assertEqual(content(dict(rows=rows)), content(dict(rows=expected)))

    def test_answers_captured_before_their_requests_stay_with_them_at_an_edge(self):
        # The identifiers come round again, so an earlier request has the same one.
        for ids, swapped, size in ((16, 15, 30), (20, 40, 40)):
            built = Plant().connect("a")
            for n in range(60):
                built.at(1 + n).read("a", n, 1000 + n, tid=n % ids)
                if n == swapped:
                    built.records[-2:] = [
                        (time, *record[1:])
                        for (time, *_), record in zip(
                            built.records[-2:], reversed(built.records[-2:]), strict=True
                        )
                    ]
            captures = {("x.pcap", "local"): built}
            whole, split = Site(self, captures), Site(self, captures)
            with self.subTest(ids=ids), small(size):
                rows = pages(split, relation="exchanges")
                expected = pages(whole, relation="exchanges")
                self.assertEqual(content(dict(rows=rows)), content(dict(rows=expected)))
                self.assertEqual({row["outcome"] for row in rows}, {"answered"})

    def test_an_answer_belongs_to_the_request_that_it_acknowledges(self):
        # Every request is captured before the answer to the previous one.
        site = Site(self, {("x.pcap", "local"): shifted(80, side=1, by=1, tid=0)})
        for packets in (1000, 40, 33):
            with self.subTest(packets=packets), small(packets):
                values = {(row["address"], row["value"]) for row in pages(site)}
                self.assertEqual(values, {(n, 1000 + n) for n in range(80)})

    def test_a_client_that_is_recorded_late_keeps_every_answer(self):
        # Merged from two taps. A part holds 32 packets around its own, and more than that
        # can lie between an answer and its request.
        for by in (21, 41, 61):
            site = Site(self, {("x.pcap", "local"): shifted(150, side=0, by=by)})
            for packets in (40, 100):
                with self.subTest(by=by, packets=packets), small(packets):
                    values = Counter((row["address"], row["value"]) for row in pages(site))
                    self.assertEqual(values, {(n, 1000 + n): 1 for n in range(150)})

    def test_a_request_captured_after_a_later_one_keeps_its_answer(self):
        built = Plant().connect("a")
        for n in range(60):
            built.at(1 + n).read("a", n, 1000 + n)
        late = len(built.records) - 20
        times = [time for time, *_ in built.records[late : late + 4]]
        built.records[late : late + 4] = [
            (time, *built.records[late + i][1:])
            for time, i in zip(times, (1, 2, 0, 3), strict=True)
        ]
        with small():
            found = Site(self, {("x.pcap", "local"): built}).search(
                relation="exchanges", page_size=200
            )
        self.assertEqual([row["outcome"] for row in found["rows"]], ["answered"] * 60)
        self.assertEqual(found["coverage"], "complete")

    def test_a_handshake_that_is_captured_again_begins_no_connection(self):
        # The network can deliver any packet once more, but not much later. The part with it
        # lacks the first one.
        for again in ((0,), (1,), (0, 1)):
            built = Plant().connect("a")
            for n in range(60):
                built.at(0.01 * (1 + n)).read("a", n, 1000 + n)
            place = len(built.records) * 2 // 3
            time = built.records[place][0]
            built.records[place:place] = [(time, *built.records[n][1:]) for n in again]
            captures = {("x.pcap", "local"): built}
            whole, split = Site(self, captures), Site(self, captures)
            expected = whole.search(relation="exchanges", page_size=200)
            with self.subTest(again=again), small():
                found = split.search(relation="exchanges", page_size=200)
                self.assertEqual({row["outcome"] for row in found["rows"]}, {"answered"})
                self.assertEqual(found["coverage"], "complete")
                self.assertEqual(content(found), content(expected))
                self.assertEqual(len(found["rows"]), 60)

    def test_the_same_opening_much_later_leaves_nothing_certain_behind_it(self):
        # It can be a copy, or a device that began anew and always starts with one number.
        built = plant()
        place = len(built.records) * 2 // 3
        again = built.records[place][0]
        built.records.insert(place, (again, *built.records[0][1:]))
        site = Site(self, {("x.pcap", "local"): built})
        with small():
            found = site.search(relation="exchanges", page_size=200)
        certain = "matching_identifiers_not_causality"
        sure = [row for row in found["rows"] if row["pairing_reason"] == certain]
        self.assertTrue(0 < len(sure) < 60)
        self.assertTrue(all(int(row["request_time_ns"]) <= again for row in sure))
        self.assertEqual(found["coverage"], "incomplete")

    def test_a_handshake_that_is_captured_again_shows_that_the_connection_goes_on(self):
        # Neither pause is long enough to end a connection, but both together are.
        built = Plant().connect("a")
        for n in range(60):
            built.at(1 + n).read("a", 100, 1000 + n)
        last = built.at(150).exchange("a", "0300640001", None).records[1]
        built.records.append((START + 240 * SECOND, *last[1:]))
        built.at(330).send("a", 1, modbus_adu(bytes.fromhex("03020007"), built.transactions))
        site = Site(self, {("x.pcap", "local"): built})
        with small():
            found = site.search(relation="exchanges", page_size=200)
        self.assertEqual({row["outcome"] for row in found["rows"]}, {"answered"})
        self.assertEqual((found["coverage"], len(found["rows"])), ("complete", 61))

    def test_the_first_packet_of_a_connection_can_come_late_and_have_a_write(self):
        built = Plant().connect("a", handshake=False)
        ask = modbus_adu(bytes.fromhex("060045000a"), 1)
        built.send("a", 0, ask, flags=SYN)
        first = built.records.pop()
        built.send("a", 1, flags=SYN_ACK)
        for n in range(100):
            built.at(1 + n).send("a", 0, flags=ACK)
        built.records.append((built.now, *first[1:]))
        captures = {("x.pcap", "local"): built}
        whole, split = Site(self, captures), Site(self, captures)
        expected = whole.search()
        with small():
            found = split.search()
        for result in (expected, found):
            self.assertEqual([(r["address"], r["value"]) for r in result["rows"]], [(0x45, 10)])

    def test_after_a_packet_of_which_nobody_knows_the_connection_all_is_uncertain(self):
        # The client connects again from the same port with near numbers, and the first connection
        # still goes on. A packet that arrives again can be of both, and so can the next question.
        built = Plant().connect("a")
        for n in range(90):
            built.at(1 + n).read("a", n, 1000 + n)
            if n == 9:
                built.connect("b", port=42000, sequence=(1050, 5050))
                built.exchange("b", "0300640001", None)
                built.records.append((built.now, *built.records[3 + 2 * 5][1:]))
        captures = {("x.pcap", "local"): built}
        whole, split = Site(self, captures), Site(self, captures)
        expected = whole.search(relation="exchanges", page_size=200)
        with small():
            found = split.search(relation="exchanges", page_size=200)
        for result in (expected, found):
            certain = Counter(row["association"] for row in result["rows"])
            self.assertEqual(certain, dict(verified=10, candidate=79, none=2))

    def test_a_part_knows_that_answers_are_missing_beside_it(self):
        # The tap loses the server's side for many polls. No part shows both ends of that.
        built = Plant().connect("a")
        for n in range(200):
            lost = (1,) if 40 <= n < 160 else ()
            built.at(1 + n).read("a", n, 1000 + n, lost=lost)
        captures = {("x.pcap", "local"): built.close("a")}
        whole, split = Site(self, captures), Site(self, captures)
        expected = whole.search(relation="exchanges", page_size=200)
        with small():
            found = split.search(relation="exchanges", page_size=200)
        for result in (expected, found):
            self.assertEqual(result["coverage"], "incomplete")
            self.assertEqual(
                Counter((row["outcome"], row["pairing_status"]) for row in result["rows"]),
                {
                    ("answered", "paired"): 40,
                    # A reply after the loss could belong to an earlier request.
                    ("candidate", "paired"): 40,
                    ("unresolved", "unpaired"): 120,
                },
            )

    def test_every_part_is_read_as_the_protocol_of_its_connection(self):
        # Identifiers from 0x680A on look like the start of an IEC 104 frame.
        built = Plant().connect("a")
        for n in range(150):
            built.at(1 + n).read("a", n, 1000 + n, tid=26600 + n)
        captures = {("x.pcap", "local"): built.close("a")}
        for size in (20, 60):
            with self.subTest(size=size), small(size):
                found = Site(self, captures).search(page_size=200)
                self.assertEqual((found["coverage"], len(found["rows"])), ("complete", 150))

    def test_a_part_that_begins_within_a_message_does_not_look_empty(self):
        # Both ends send every message in two segments on a port without a known protocol.
        built = Plant().connect("a", service=5020)
        for n in range(150):
            built.at(1 + n)
            asked = modbus_adu(struct.pack(">BHH", 3, n + 1, 1), n + 1)
            reply = modbus_adu(struct.pack(">BBH", 3, 2, 1000 + n), n)
            for side, raw in ((0, asked[:7]), (1, reply[:7]), (0, asked[7:]), (1, reply[7:])):
                built.send("a", side, raw)
        captures = {("x.pcap", "local"): built}
        when = [str(START + n * SECOND) for n in (70, 90)]
        for size in (60, 61):
            with self.subTest(size=size), small(size):
                found = Site(self, captures).search(selector=dict(port=5020, time_ns=when))
                self.assertEqual(found["coverage"], "incomplete")

    def test_parts_give_the_same_rows_as_the_whole_connection(self):
        for seed in range(6):
            captures = {("x.pcap", "local"): mixed(seed)}
            whole = Site(self, captures)
            split = Site(self, captures)
            for relation in ("items", "exchanges"):
                with self.subTest(seed=seed, relation=relation):
                    expected = whole.search(relation=relation, page_size=200)
                    with small(20 + 7 * seed):
                        found = split.search(relation=relation, page_size=200)
                    self.assertTrue(expected["rows"])
                    self.assertEqual(content(found), content(expected))
                    self.assertEqual(found["coverage"], expected["coverage"])
                    self.assertGreater(len(found["sessions"]), len(expected["sessions"]))
                    self.assertEqual(
                        len({row["id"] for row in found["rows"]}), len(expected["rows"])
                    )

    def test_a_search_of_a_short_time_decodes_only_its_parts(self):
        site = Site(self, {("x.pcap", "local"): plant()})
        window = [str(START + 20 * SECOND), str(START + 22 * SECOND)]
        where = dict(request_time_ns_ge=window[0], request_time_ns_lt=window[1])
        with small():
            everything = site.search("available")
            found = site.search(selector=dict(time_ns=window), where=where)
            self.assertEqual([row["value"] for row in found["rows"]], [1019, 1020])
            self.assertEqual(found["coverage"], "complete")
            self.assertLess(found["counts"]["candidates"], everything["counts"]["candidates"])
            # A second search continues with the parts that are still missing.
            rest = site.search("available")
        self.assertEqual(rest["counts"]["evaluated"], found["counts"]["evaluated"])
        self.assertEqual(rest["counts"]["candidates"], everything["counts"]["candidates"])

    def test_a_period_finds_the_messages_in_it_however_a_connection_is_divided(self):
        def jumps(seed):
            """Replies that come late, and a clock that is set forward and back."""
            rng, built = random.Random(seed), late(5)
            shift, records = 0, []
            for time, *rest in built.records:
                shift += rng.choice([0] * 30 + [-7, 9]) * SECOND
                records.append((time + shift, *rest))
            built.records = records
            return built

        # A part with a message knows the time of the other one only if it has that as well.
        fields = ("time_ns", "request_time_ns", "response_time_ns")
        across = 0
        for capture in (late(5), jumps(1), jumps(2)):
            site = Site(self, {("x.pcap", "local"): capture})
            for relation in ("items", "exchanges"):
                with small():
                    rows = pages(site, relation=relation)
                for start in range(20, 120, 9):
                    window = [START + start * SECOND, START + (start + 6) * SECOND]
                    for field in fields:
                        where = {field + "_ge": str(window[0]), field + "_lt": str(window[1])}
                        with small():
                            found = pages(
                                site,
                                relation=relation,
                                selector=dict(time_ns=[*map(str, window)]),
                                where=where,
                            )

                        def within(row, field=field, window=window):
                            time = row[predicate.message_time(row) if field == "time_ns" else field]
                            return time is not None and window[0] <= int(time) < window[1]

                        want = {row["id"] for row in rows if within(row)}
                        self.assertEqual({row["id"] for row in found}, want, (relation, where))
                        across += sum(
                            field == "time_ns" and row["request_time_ns"] < str(window[0])
                            for row in found
                            if row["request_time_ns"]
                        )
        self.assertGreater(across, 10)

    def test_the_evidence_of_a_part_opens_and_becomes_a_case(self):
        site = Site(self, {("x.pcap", "local"): plant()})
        with small():
            row = site.search(where=dict(value=1055))["rows"][0]
        opened = site.call(
            "open-job",
            dict(snapshot=site.pin, key=row["analysis_key"], bundle_sha256=row["bundle_sha256"]),
        )
        link = opened["link"]
        self.assertEqual(link["session"], row["session"])
        self.assertGreater(int(link["part"]["first"]), 1)
        self.assertTrue(int(link["part"]["first"]) <= int(row["first_frame"]))
        self.assertTrue(int(row["first_frame"]) <= int(link["part"]["last"]))
        checked = site.call(
            "evidence",
            dict(
                snapshot=site.pin,
                link=link,
                analysis_key=row["analysis_key"],
                bundle_sha256=row["bundle_sha256"],
                references=[row["value_reference"]],
            ),
        )
        self.assertEqual(checked["link"], link)
        shown = site.call("open", dict(snapshot=site.pin, link=link))
        bundle = next(
            b
            for b in shown["bundles"]
            if any(f["value"] == 1055 for f in b["fields"] if f["name"] == "register_u16")
        )
        case = site.call(
            "case-export",
            dict(
                snapshot=site.pin,
                include_raw_bytes=True,
                selections=[
                    dict(
                        link=link,
                        bundle_sha256=bundle["bundle_sha256"],
                        analysis_key=row["analysis_key"],
                    )
                ],
            ),
        )
        proof = site.call(
            "case-verify", dict(pin=case["pin"], manifest_sha256=case["manifest_sha256"])
        )
        self.assertEqual(proof["findings"][0]["reproduction"], "reproduced")

    def test_a_part_is_as_certain_as_the_connection_only_with_the_start_of_the_planner(self):
        """A replay cannot check what a start says about packets that it does not have. A wrong one
        would turn a reply to another request into the verified reply."""
        site = Site(self, {("x.pcap", "local"): plant()})
        with small():
            found = site.search()
            self.assertEqual(found["counts"]["verified_pairs"], 60)
            row = found["rows"][-1]
            good = row["part"]
            self.assertRegex(good["start"], "^[0-9]+,[0-9]+$")
            self.assertEqual(good["later"], "none")
            (name,) = site.workspace.repo.load()["inputs"]
            link = dict(snapshot=site.pin, session=row["session"], input=name)
            first, second = good["start"].split(",")
            for wrong in (
                dict(start=f"{second},{first}"),
                dict(start=good["start"] + ",1:1:3"),
                dict(start="1,1"),
                dict(later="7"),
                dict(later="?7"),
            ):
                forged = dict(link, part=good | wrong)
                selection = dict(link=forged, bundle_sha256=row["bundle_sha256"])
                for call, request in (
                    ("run-job", dict(link=forged)),
                    ("open", dict(link=forged)),
                    ("replay", dict(link=forged)),
                    ("open-job", dict(key=row["analysis_key"], **forged)),
                    ("case-export", dict(include_raw_bytes=True, selections=[selection])),
                ):
                    with self.subTest(wrong, call=call), self.assertRaises(Problem) as told:
                        site.call(call, dict(request, snapshot=site.pin))
                    self.assertEqual(told.exception.code, "snapshot_mismatch")
            # Without a start the same packets are only as good as before.
            weak = {k: good[k] for k in ("first", "last")}
            bundles = site.call("open", dict(snapshot=site.pin, link=dict(link, part=weak)))
        reasons = {bundle["pairing"]["reason"] for bundle in bundles["bundles"]}
        self.assertEqual(reasons, {"candidate_unverified_boundary"})

    def test_a_session_that_is_too_long_opens_in_parts(self):
        built = plant(100)
        # A file transfer, which would have very many parts with nothing in them.
        built.connect("b", service=8443)
        for _ in range(60):
            built.send("b", 0, b"\x17\x03\x03" + bytes(97))
        client, server = ip_address("192.0.2.1").packed, ip_address("192.0.2.2").packed
        datagram = build.udp(modbus_adu(b"\3\0\0\0\1", 1), client, server, 41000, 503)
        built.frame(build.ethernet(build.ipv4(datagram, build.PROTOCOL_UDP, client, server)))
        site = Site(self, {("x.pcap", "local"): built.close("b")})
        rows = {
            row["responder_port"]: row
            for row in site.call("search-sessions", dict(snapshot=site.pin))["rows"]
        }

        def listed(port=502, **place):
            link = rows[port]["link"]
            return site.call("session-parts", dict(snapshot=site.pin, link=link, **place))

        with small(), patch.object(parts, "LISTED", 3):
            first = listed()
            self.assertEqual((first["total"], first["offset"], first["next_offset"]), (6, 0, 3))
            self.assertEqual((first["packets"], first["reason"]), ("206", None))
            last = listed(offset=3)
            self.assertEqual((last["offset"], last["next_offset"]), (3, None))
            every = first["parts"] + last["parts"]
            values, end = [], 0
            for one in every:
                self.assertEqual(int(one["link"]["part"]["first"]), end + 1)
                end = int(one["link"]["part"]["last"])
                shown = site.call("open", dict(snapshot=site.pin, link=one["link"]))
                self.assertEqual(shown["link"], one["link"])
                values += [
                    field["value"]
                    for bundle in shown["bundles"]
                    for field in bundle["fields"]
                    if field["name"] == "register_u16"
                ]
            self.assertEqual(end, 206)
            self.assertEqual(sorted(set(values)), list(range(1000, 1100)))
            # The part with a time shows it, and is not one that only has it in its margin.
            ends = [int(one["last_timestamp_ns"]) for one in every]
            begins = [int(one["first_timestamp_ns"]) for one in every]
            self.assertEqual(begins[0], START)
            for last, first in zip(ends[:-1], begins[1:], strict=True):
                self.assertLess(last, first)
            for time in range(START, ends[-1] + 2, 7 * SECOND // 2):
                wanted = sum(end < time for end in ends)
                self.assertEqual(listed(from_ns=str(time))["offset"], wanted)
            for n, second in enumerate(range(1, 101, 20)):
                offset = listed(from_ns=str(START + second * SECOND))["offset"]
                shown = site.call("open", dict(snapshot=site.pin, link=every[offset]["link"]))
                own = every[offset]["link"]["part"]
                poll = 4 + 2 * (second - 1)
                self.assertIn(poll, range(int(own["first"]), int(own["last"]) + 1))
                self.assertTrue(any(b["fields"] for b in shown["bundles"]), n)
            later = str(ends[-1] + 1)
            self.assertEqual(listed(from_ns=later)["parts"], [])
            self.assertEqual(listed(from_ns="-1")["offset"], 0)
            other = listed(8443)
            self.assertEqual((other["reason"], other["parts"]), ("no_protocol_sign", []))
            self.assertEqual((listed(503)["reason"], listed(503)["parts"]), ("not_tcp", []))
            link = rows[502]["link"]
            for wrong in (
                dict(offset=7),
                dict(offset=-1),
                dict(offset=True),
                dict(from_ns=5),
                dict(from_ns="soon"),
                dict(offset=0, from_ns="5"),
                dict(limit=5),
                dict(link=every[0]["link"]),
                dict(link=dict(link, session="0" * 64)),
                dict(link=dict(link, input="0" * 64)),
                dict(link=dict(link, snapshot="0" * 64)),
            ):
                request = dict(dict(snapshot=site.pin, link=link), **wrong)
                with self.subTest(wrong), self.assertRaises(Problem) as told:
                    site.call("session-parts", request)
                expected = "snapshot_mismatch" if "part" not in str(wrong) else "invalid_request"
                expected = expected if "link" in wrong else "invalid_request"
                self.assertEqual(told.exception.code, expected)
            with patch.object(site.workspace.parts, "plan") as plan:
                for wrong in (dict(offset="0"), dict(offset=-1), dict(from_ns="soon")):
                    with self.assertRaises(Problem):
                        listed(**wrong)
                plan.assert_not_called()
            with patch.object(site.workspace, "shared", Mock()) as shared:
                listed()
                shared.authorize.assert_called_with("reader")
        # One that is short is one part, and that is the session itself.
        site = Site(self, {("x.pcap", "local"): plant(5)})
        (row,) = site.call("search-sessions", dict(snapshot=site.pin))["rows"]
        whole = site.call("session-parts", dict(snapshot=site.pin, link=row["link"]))
        self.assertEqual([one["link"] for one in whole["parts"]], [row["link"]])

    def test_parts_with_other_protocols_and_without_times(self):
        for service in (stations.DNP3, stations.IEC104):
            built = stations.wild(random.Random(3), exchanges=80)
            site = Site(self, {("x.pcap", "local"): built})
            rows = site.call(
                "search-sessions", dict(snapshot=site.pin, where=dict(responder_port=service))
            )["rows"]
            with self.subTest(service), small(20):
                link = max(rows, key=lambda row: int(row["frame_count"]))["link"]
                page = site.call("session-parts", dict(snapshot=site.pin, link=link))
                self.assertGreater(page["total"], 2)
        site = Site(self, {("x.pcap", "local"): plant(100)})
        (row,) = site.call("search-sessions", dict(snapshot=site.pin))["rows"]
        with small():
            request = dict(snapshot=site.pin, link=row["link"], from_ns=str(START + 1000 * SECOND))
            self.assertEqual(site.call("session-parts", request)["offset"], 6)
            (known,) = site.workspace.parts.known.values()
            # A packet without a time says nothing, but of a part without any nobody knows more.
            known[1] = replace(known[1], untimed=True)
            self.assertEqual(site.call("session-parts", request)["offset"], 6)
            known[2] = replace(known[2], own_ns=(None, None))
            page = site.call("session-parts", request)
            self.assertEqual((page["offset"], page["parts"][0]["last_timestamp_ns"]), (2, None))

    def test_a_search_leaves_no_results_and_each_row_opens(self):
        site = Site(self, {("x.pcap", "local"): plant()})
        results = site.workspace.repo.path / "results"
        with small():
            found = site.search(page_size=200)
            self.assertEqual((found["coverage"], found["exhausted"]), ("complete", []))
            self.assertEqual([row["value"] for row in found["rows"]], list(range(1000, 1060)))
            self.assertEqual(list(results.glob("*")), [])
            gone = found["rows"][30]
            # Nothing is decoded again to search, only to open the evidence.
            self.assertEqual(site.search("available", page_size=200)["rows"], found["rows"])
            opened = site.call("open-job", dict(snapshot=site.pin, key=gone["analysis_key"]))
            self.assertEqual(opened["state"], "complete")
            self.assertIn(gone["bundle_sha256"], [b["bundle_sha256"] for b in opened["bundles"]])
            # Nor after a refresh, which starts a new snapshot over the same captures.
            newer = site.call("refresh", dict(register_map=None))["snapshot"]
            again = site.search("available", snapshot=newer, page_size=200)
        self.assertEqual(content(again), content(found))
        # There is one job, for the row that was opened.
        jobs = [path.name for path in results.parent.glob("replay-jobs/*") if path.is_dir()]
        self.assertEqual(jobs, [gone["analysis_key"]])

    def test_long_connections_are_divided_together(self):
        built = plant()
        for name in "bc":
            built.at(200).connect(name)
            for n in range(60):
                built.at(201 + n).read(name, 100, 2000 + n)
        site = Site(self, {("x.pcap", "local"): built})
        divide = drilldown.parts
        calls = []

        def recorded(call, data, sessions, *options, **members):
            calls.append(len(sessions))
            if len(sessions) in broken:
                raise Problem("source_quarantined", "pcap-session", "restore_dependency")
            return divide(call, data, sessions, *options, **members)

        with small(), patch.object(drilldown, "parts", recorded):
            # A failure of all together says nothing about each one.
            broken = {3}
            found = site.search(page_size=200)
            self.assertEqual((found["coverage"], calls), ("complete", [3, 1, 1, 1]))
            # Every division is known now.
            self.assertEqual(site.search(page_size=200)["rows"], found["rows"])
            self.assertEqual(len(calls), 4)
            for broken, expected in ((set(), [3]), ({1, 3}, [3, 1, 1, 1])):
                calls.clear()
                site.workspace.parts.known.clear()
                site.workspace.parts.store.drop()
                again = site.search("available", page_size=200)
                self.assertEqual(calls, expected)
                self.assertEqual(again["rows"], [] if broken else found["rows"])
            self.assertEqual({s["reason"] for s in again["sessions"]}, {"source_quarantined"})

    def test_a_search_divides_no_more_connections_than_it_may_reach(self):
        built = plant()
        for name in "bcd":
            built.at(200).connect(name)
            for n in range(60):
                built.at(201 + n).read(name, 100, 2000 + n)
        site = Site(self, {("x.pcap", "local"): built})
        divide = drilldown.parts
        calls = []

        def recorded(call, data, sessions, *options, **members):
            calls.append(len(sessions))
            return divide(call, data, sessions, *options, **members)

        with small(), patch.object(drilldown, "parts", recorded):
            found = site.search(limits=dict(candidates=1), page_size=200)
        self.assertEqual((found["coverage"], calls), ("incomplete", [1]))

    def test_a_long_transfer_is_only_divided_when_the_search_names_it(self):
        built = Plant().connect("bulk", service=443)
        for n in range(60):
            built.at(1 + n).send("bulk", 1, b"\xee" * 200)
        site = Site(self, {("x.pcap", "local"): built.close("bulk")})
        with small():
            found = site.search()
            self.assertEqual([s["reason"] for s in found["sessions"]], ["no_modbus_sign"])
            self.assertEqual(
                (found["coverage"], found["reasons"]), ("incomplete", ["no_modbus_sign"])
            )
            for selector in (dict(port=443), dict(sessions=[found["sessions"][0]["session"]])):
                named = site.search(selector=selector)
                self.assertGreater(named["counts"]["evaluated"], 1)

    def test_results_with_parts_match_their_schemas(self):
        site = Site(self, {("x.pcap", "local"): plant()})
        with small():
            found = open_all(site.call, site.search(include_quality=False))
        result = Validator(read(ROOT / "docs/schemas/search-result.v3.schema.json"))
        self.assertEqual(result.errors(found), [])
        self.assertEqual(found["counts"]["parts"], len(found["sessions"]))
        coverage = Validator(read(ROOT / "docs/schemas/search-coverage.v1.schema.json"))
        job = Validator(read(ROOT / "docs/schemas/replay-job.v1.schema.json"))
        expected = 1
        for record in found["sessions"]:
            self.assertEqual(coverage.errors(record), [])
            self.assertEqual(int(record["part"]["first"]), expected)
            expected = int(record["part"]["last"]) + 1
            envelope = site.workspace.replays.jobs.envelope(record["analysis_key"], site.pin)
            self.assertEqual(job.errors(envelope), [])
            self.assertEqual(envelope["inputs"]["part"], record["part"])
        evidence = Validator(read(ROOT / "docs/schemas/transaction-evidence.v1.schema.json"))
        manifest = Validator(read(ROOT / "docs/schemas/session-export-manifest.v1.schema.json"))
        for path in (site.workspace.repo.path / "results").iterdir():
            self.assertEqual(manifest.errors(read(path / "export/manifest.json")), [])
            bundles = read(path / "bundles.json")
            self.assertTrue(bundles)
            for bundle in bundles:
                self.assertEqual(evidence.errors(bundle), [])
                self.assertEqual(
                    bundle["reported"].keys(), {"requests", "responses", "unclassified"}
                )

    def test_an_export_from_before_says_nothing_of_the_packets_before_its_part(self):
        part = dict(first="5", last="9", first_frame="1", last_frame="5")
        named = dict(first="5", last="9")
        self.assertEqual(drilldown.owned(dict(part=part)), named)
        self.assertEqual(drilldown.owned(dict(part=dict(part, start=None))), named)
        known = dict(start="1,2", later="none")
        self.assertEqual(drilldown.owned(dict(part=part | known)), named | known)
        self.assertIsNone(drilldown.owned({}))

    def test_a_part_takes_one_session_alone(self):
        site = Site(self, {("x.pcap", "local"): plant(5)})
        session = site.search()["sessions"][0]["session"]
        (name,) = site.workspace.repo.load()["inputs"]
        link = dict(snapshot=site.pin, session=session, input=name)
        whole = dict(first="1", last="9")
        for part, flags in (
            (whole, dict(with_predecessors=True)),
            (whole, dict(include_ambiguous=True)),
            (dict(first="2", last="1"), {}),
            (dict(first="0", last="1"), {}),
            (dict(first=1, last=9), {}),
            (dict(first="1"), {}),
            ("1-9", {}),
            (dict(first="2", last="9", start=None), {}),
            (dict(first="2", last="9", start="01,2"), {}),
            (dict(first="2", last="9", start="1,2 --format pcap"), {}),
        ):
            with self.subTest(part=part, flags=flags), self.assertRaises(Problem):
                site.call("run-job", dict(snapshot=site.pin, link=dict(link, part=part), **flags))
        state = site.call("run-job", dict(snapshot=site.pin, link=dict(link, part=whole)))
        self.assertEqual(state["state"], "complete")


class Fits(unittest.TestCase):
    def test_a_byte_of_some_protocols_can_have_several_values(self):
        def fits(port, payload, kind="record"):
            ends = dict(initiator=dict(port=40000), responder=dict(port=port))
            ends["schema"] = f"pcap-evidence.session-{kind}.v1"
            sums = {k: dict(a=str(n)) for k, n in (("packets", 100), ("payload_bytes", payload))}
            return parts.fits(dict(ends, application_probe=dict(candidates=[]), **sums))

        for port, most, recorded in (
            (80, parts.WHOLE, parts.WHOLE),
            (502, parts.WHOLE, parts.PAYLOAD),
            (2404, parts.WHOLE // 5, parts.WHOLE // 5),
            (20000, parts.WHOLE // 17, parts.WHOLE // 17),
        ):
            for kind, size in (("record", most), ("segment", recorded)):
                with self.subTest(port=port, kind=kind):
                    self.assertTrue(fits(port, size - 1000, kind))
                    self.assertFalse(fits(port, size + 1000, kind))

    def test_the_estimate_covers_what_a_replay_writes(self):
        """A connection just below the limit still replays, whatever its registers."""
        for count in (1, 10, 125):
            built = Plant().connect("a")
            for n in range(60):
                built.at(1 + n).read("a", 100, *[(n * 77 + k) % 65536 for k in range(count)])
            site = Site(self, {("x.pcap", "local"): built.close("a")})
            found = open_all(site.call, site.search(page_size=1))
            path = site.workspace.repo.path / "results" / found["sessions"][0]["analysis_key"]
            _, inputs = site.workspace.repo.open_snapshot(site.workspace.repo.load(), site.pin)
            (data,) = inputs.values()
            (row,) = semantic_search.sessions(data).values()
            packets, payload = (
                sum(map(int, row[k].values())) for k in ("packets", "payload_bytes")
            )
            with self.subTest(registers=count):
                self.assertLess(
                    (path / "bundles.json").stat().st_size, parts._BUNDLE * payload + 65536
                )
                self.assertLess(
                    (path / "replay.json").stat().st_size,
                    parts._REPLAY * payload + parts._PACKET * packets + 65536,
                )


def rotated(site, *files):
    """Import the files of one rotation. None stands for one which is missing."""
    members = []
    for n, built in enumerate(files, 1):
        if built:
            (site.sources / f"{n}.pcap").write_bytes(built.pcap())
        members.append(
            dict(
                sequence=n,
                object=dict(store="local", key=f"{n}.pcap", version="v1"),
                expected_sha256=None,
                mappings=[dict(section=0, interface=0, logical=0)],
            )
        )
    header = dict(
        capture_point="tap", epoch="ab" * 32, interfaces=[dict(id=0, link_type=1, name=None)]
    )
    chain = dict(schema="pcap-evidence.capture-chain.v1", header=header, members=members)
    (site.sources / "chain.json").write_bytes(canonical(chain))
    gaps = [n for n, built in enumerate(files, 1) if not built]
    return site.call("import", dict(path="chain.json", gaps=gaps))["input"]


class Rotated(unittest.TestCase):
    def test_nobody_says_what_a_missing_file_holds(self):
        """The first file ends after a request of the first client, the second one after the
        next. The device never replies to one request of the second client."""
        built = Plant().connect("a").connect("b", client="192.0.2.9")
        for n in range(8):
            built.at(1 + n).read("a", n, 1000 + n)
            built.exchange("b", "0300010001", None if n == 1 else "03020001")
        files = [Plant() for _ in range(3)]
        for file, start, end in zip(files, (0, 18, 22), (18, 22, None), strict=True):
            file.records = built.records[start:end]
        for missing in (False, True):
            site = Site(self, {})
            rotated(site, files[0], None if missing else files[1], files[2])
            site.pin = site.call("refresh", {})["snapshot"]
            rows = pages(site, relation="exchanges")
            found = Counter((row["client"]["port"], row["role"], row["outcome"]) for row in rows)
            expected = {
                (42000, "request", "answered"): 8,
                (42001, "request", "answered"): 7,
                (42001, "request", "open"): 1,
            }
            if missing:
                expected = {
                    (42000, "request", "answered"): 3,
                    (42000, "request", "unresolved"): 1,
                    (42000, "response", "unresolved"): 1,
                    # Nobody saw these go on after the missing file.
                    (42000, "request", "candidate"): 3,
                    (42001, "request", "answered"): 2,
                    (42001, "request", "unresolved"): 1,
                    (42001, "request", "candidate"): 4,
                }
            with self.subTest(missing=missing):
                self.assertEqual(found, expected)

    def test_a_part_knows_that_its_connection_ends_where_something_is_missing(self):
        """The first request gets its reply after a missing file, or after the clock was set
        back. Only then the numbers of the reply can show that nothing is missing."""
        built = Plant().connect("a").exchange("a", "0300640001", None)
        for n in range(80):
            built.at(1 + n).read("a", n, 1000 + n)
        reply = modbus_adu(bytes.fromhex("03020007"), 1)

        def after(seconds, *, lost=0):
            plant = Plant()
            plant.connections = deepcopy(built.connections)
            plant.connections["a"]["sequence"][1] += lost
            plant.at(seconds).send("a", 1, reply)
            return plant

        severed = dict(answered=80, unresolved=2)
        for files, expected in (
            ((built, None, after(200)), severed),
            ((built, after(-500, lost=12)), severed),
            ((built, after(-500)), dict(answered=80, answered_later=1, asked_earlier=1)),
        ):
            for later in (False, True):
                site = Site(self, {})
                with self.subTest(expected=expected, files=len(files), later=later), small():
                    if later:
                        rotated(site, built)
                        site.pin = site.call("refresh", {})["snapshot"]
                        rows = pages(site, relation="exchanges")
                        found = Counter(row["outcome"] for row in rows)
                        self.assertEqual(found, dict(answered=80, open=1))
                    rotated(site, *files)
                    site.pin = site.call("refresh", {})["snapshot"]
                    rows = pages(site, relation="exchanges")
                    found = Counter(row["outcome"] for row in rows)
                    self.assertEqual(found, expected)

    def test_a_wrong_time_is_no_end_of_a_connection(self):
        """Some packets of others are from the future, also at the end of the first file."""
        built = Plant().connect("a")
        for n in range(80):
            built.at(1 + n).read("a", n, 1000 + n)
            if n in (20, 40):
                for _ in range(n // 20):
                    built.at(5000).frame(build.ethernet(bytes(40), 0x8892))
        files = Plant(), Plant()
        # Between a request and its response.
        files[0].records, files[1].records = built.records[:128], built.records[128:]
        files[0].at(5000).frame(build.ethernet(bytes(40), 0x8892))
        for limited in (False, True):
            site = Site(self, {})
            rotated(site, *files)
            site.pin = site.call("refresh", {})["snapshot"]
            with self.subTest(limited=limited), small() if limited else nullcontext():
                rows = pages(site, relation="exchanges")
                found = Counter((row["association"], row["outcome"]) for row in rows)
                self.assertEqual(found, {("verified", "answered"): 80})
            sessions = site.call("query", dict(snapshot=site.pin))["sessions"]
            self.assertEqual(len(sessions), 1)

    def test_what_was_opened_whole_counts_for_all_of_it(self):
        """Between the two limits a search divides one that a person can still open whole."""
        built = Plant().connect("a")
        for n in range(1000):
            built.at(1 + n / 100).read("a", 100, n)
        site = Site(self, {})
        data = rotated(site, built.close("a"))
        request = dict(snapshot=site.call("refresh", {})["snapshot"])

        def seen():
            (edge,) = site.call("topology", dict(request))["edges"]
            replay = site.call("quality", dict(request, input=data))["replay"]
            return edge["protocol"], edge["initiator_basis"], replay["replayed"]

        self.assertEqual(seen(), ("undecided", "first_observed_sender", 0))
        (session,) = site.call("query", dict(request))["sessions"]
        repo = site.workspace.repo
        ((row,),) = (
            semantic_search.sessions(item).values()
            for item in repo.open_snapshot(repo.load(), request["snapshot"])[1].values()
        )
        self.assertFalse(parts.fits(row))
        job = site.call("run-job", dict(request, link=session["link"]))
        self.assertEqual(job["state"], "complete", job)
        self.assertEqual(seen(), ("modbus", "opening_syn", 1))


if __name__ == "__main__":
    unittest.main()
