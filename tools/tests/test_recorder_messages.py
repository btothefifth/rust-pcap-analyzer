"""The comparison of the messages of a workspace with those that were sent, and whether it notices
each thing that can be wrong. A real workspace gives the answers, and each test changes one."""

import collections
import copy
import json
import unittest
from pathlib import Path
from unittest import mock

from scripts import qualify_recorder, recorder_book, recorder_ledger, recorder_messages
from scripts.recorder_book import Connection, Message, Point
from scripts.recorder_messages import FAULTS, Said, Seen, SeenPoint
from scripts.recorder_stations import PORTS
from scripts.recorder_traffic import Traffic
from tools.desktop.investigation import recorder as recorders
from tools.tests.captures import SECOND, Site
from tools.tests.test_recorder_ledger import described, follow

BEGIN = 1_800_000_000 * SECOND
SERVICES = {port: name for name, port in PORTS.items()}
KINDS = dict(
    modbus={"read", "write", "refused_write", "exchange"},
    dnp3={
        *("class_poll", "read", "events", "unsolicited", "confirmation", "fragments", "clock"),
        *("command", "refused_command", "refused_read"),
    },
    iec104={
        *("link", "interrogation", "spontaneous", "cyclic", "command", "refused_command"),
        "clock",
    },
)
# A place, a value and a time that nobody sent.
OTHER = str(BEGIN + 7)
NOTHING = recorder_messages.Lost()


def booked(folder, traffic, files, seconds):
    """Write some files of traffic, and the lists of the writer next to them."""
    folder.mkdir()
    rows, raw = [], {}
    with (folder / "messages").open("w") as said, (folder / "connections").open("w") as ends:
        for n in range(1, files + 1):
            until = BEGIN + n * seconds * SECOND
            raw[n], _ = traffic.until(until, last=n == files)
            said.writelines(map(recorder_book.line, traffic.messages))
            ends.writelines(json.dumps(one) + "\n" for one in traffic.ended)
            (folder / f"{n}.records").write_bytes(traffic.records)
            rows.append(dict(file=n, until_ns=until, fault=None))
    return raw, rows, recorder_book.Written(folder)


class Answers:
    """What a workspace said to each request of a comparison, with one thing changed."""

    def __init__(self, call):
        self.call, self.known = call, {}
        # The rows that come in the place of one.
        self.changed = {}

    def __call__(self, operation, request):
        key = operation, json.dumps(request, sort_keys=True)
        if key not in self.known:
            self.known[key] = self.call(operation, request)
        page = self.known[key]
        if operation != "search-transactions" or not self.changed:
            return page
        rows = [new for row in page["rows"] for new in self.changed.get(row["id"], [row])]
        return page | dict(rows=rows)

    def rows(self):
        pages = [page for (name, _), page in self.known.items() if name == "search-transactions"]
        return {row["id"]: row for page in pages for row in page["rows"]}


class Recorded(unittest.TestCase):
    """Three files, of which the second one never came."""

    LOST = frozenset({2})

    @classmethod
    def setUpClass(cls):
        spec = [
            dict(kind="modbus-varied", connections=2, per_second=12),
            dict(kind="dnp3-varied", connections=2, per_second=12),
            dict(kind="dnp3", connections=1, per_second=2),
            dict(kind="iec104-varied", connections=2, per_second=12),
        ]
        site = Site(mock.Mock(addCleanup=cls.addClassCleanup), {}, max_bytes=1 << 30)
        (site.sources / "tap.json").write_text(
            described(first=1, missing_after=1, decode=sorted(SERVICES))
        )
        raw, rows, cls.book = booked(
            site.root / "book", Traffic(dict(traffic=spec), 1, BEGIN), 3, 7
        )
        for n, data in raw.items():
            if n not in cls.LOST:
                (site.sources / f"{n}.pcap").write_bytes(data)
            else:
                rows[n - 1]["fault"] = "missing"
        cls.gone = recorder_messages.lost(rows)
        report = follow(site)
        cls.snapshot = report["decoded_snapshot"]
        repo = site.workspace.repo
        _, inputs = repo.open_snapshot(repo.load(), cls.snapshot)
        recorder = recorders.load(site.sources, "tap.json")
        cls.numbers = recorder_ledger.places(inputs, recorder)
        cls.answers = Answers(site.call)
        cls.tally, cls.search = cls.compare()
        cls.rows = cls.answers.rows()
        cls.messages = [
            message for one in cls.book.connections for message in cls.book.messages(one.number)
        ]
        cls.ends = {one.number: one.ends for one in cls.book.connections}
        cls.by_time = collections.defaultdict(list)
        for row in cls.rows.values():
            for source, time in cls.sides(row):
                cls.by_time[source, time].append(row)

    @staticmethod
    def sides(row):
        """The messages that a row tells of: who sent each, and when."""
        if "protocol" in row:
            return [((row["source"]["address"], row["source"]["port"]), row["time_ns"])]
        found = []
        for side in ("request", "response"):
            time = row[side + "_time_ns"]
            # A row of one register does not name the client. No other message has its time.
            if time is not None:
                found.append((None, time))
        return found

    @classmethod
    def compare(cls):
        return recorder_messages.compare(
            *(cls.answers, cls.snapshot, SERVICES, cls.book, cls.gone),
            lambda row: (cls.numbers[row["epoch"], row["member"]], int(row["frame"])),
        )

    def of(self, message):
        """The rows of a message."""
        source = None
        if message.protocol != "modbus":
            source = tuple(self.ends[message.connection][message.side])
        return self.by_time[source, str(message.time)]

    def faults(self, changed):
        """What the comparison says after some rows were replaced: the verdicts by the protocol
        and the kind of the message."""
        self.answers.changed = changed
        try:
            tally, search = self.compare()
        finally:
            self.answers.changed = {}
        found = collections.defaultdict(set)
        for counts in (tally.messages, tally.points):
            for name, each in counts.items():
                found[name] |= {verdict for verdict in FAULTS if each[verdict]}
        site = mock.Mock(silent=False, ports=SERVICES)
        checks = qualify_recorder.understood(
            site, mock.Mock(book=self.book), dict(tally=tally, search=search, why=[])
        )
        wrong = {name for name, passed in checks.items() if passed is False}
        # Only the pages are changed here and not their totals. That has a test of its own.
        wrong.discard("the_search_counts_the_same")
        self.assertEqual(bool(wrong), any(found.values()))
        self.assertLessEqual(len(tally.differences), recorder_messages.SHOWN)
        return {name: verdicts for name, verdicts in found.items() if verdicts}, tally, wrong

    def certain(self, protocol, kind, wanted=lambda message, rows: True):
        """A message of a kind that is certain, with its rows. A report has no pair that could be
        certain."""
        alone = "reported", "no_response_expected"
        for message in self.messages:
            if (message.protocol, message.kind) != (protocol, kind) or message.ambiguous:
                continue
            rows = self.of(message)
            sure = all(
                r["framing"] == "verified"
                and (r["association"] == "verified" or r["outcome"] in alone)
                for r in rows
            )
            if rows and sure and wanted(message, rows):
                return message, rows
        return None, []

    def every_kind(self):
        for protocol, kinds in KINDS.items():
            for kind in sorted(kinds):
                yield protocol, kind

    def named(self, tally, message, verdict):
        """A difference says which packet it is about. A row of Modbus is that of two messages."""
        both = [message]
        if message.protocol == "modbus":
            pair = message.connection, message.number
            both += [one for one in self.messages if (one.connection, one.answers) == pair]
        told = {
            (d["protocol"], d["kind"], d["verdict"], d["file"], d["packet"])
            for d in tally.differences
        }
        wanted = {(one.protocol, one.kind, verdict, *one.packets[0]) for one in both}
        self.assertTrue(told & wanted, told)


class Workspace(Recorded):
    def test_a_workspace_that_is_right(self):
        faults, tally, wrong = self.faults({})
        self.assertEqual((faults, wrong, tally.differences), ({}, set(), []))
        self.assertEqual(self.search.counted, self.search.given)
        for protocol, kinds in KINDS.items():
            seen = {kind for name, kind in tally.messages if name == protocol}
            self.assertEqual(seen, kinds | {"unclear"})
        # Something of each kind is certain, and there is something that cannot be.
        for name, counts in tally.messages.items():
            self.assertGreater(counts["ambiguous" if name[1] == "unclear" else "right"], 0, name)
        for verdict in ("uncertain", "lost_on_purpose"):
            self.assertGreater(tally.count(verdict), 0)
        total = sum(sum(counts.values()) for counts in tally.messages.values())
        self.assertEqual(total, len(self.messages))

    def test_a_message_that_is_not_there(self):
        for protocol, kind in self.every_kind():
            with self.subTest(protocol=protocol, kind=kind):
                message, rows = self.certain(protocol, kind)
                faults, tally, wrong = self.faults({row["id"]: [] for row in rows})
                self.assertEqual(faults, {(protocol, kind): {"missing"}})
                self.assertEqual(wrong, {"every_message_is_found"})
                self.named(tally, message, "missing")
                # Its points are counted for themselves, and do not stand for it.
                self.assertTrue(tally.messages[protocol, kind]["missing"])

    def test_a_message_that_is_there_twice(self):
        for protocol, kind in self.every_kind():
            with self.subTest(protocol=protocol, kind=kind):
                message, rows = self.certain(protocol, kind)
                faults, tally, wrong = self.faults({row["id"]: [row, row] for row in rows})
                self.assertEqual(faults, {(protocol, kind): {"duplicated"}})
                self.assertEqual(wrong, {"every_message_is_found"})
                self.named(tally, message, "duplicated")
                # Its points are counted for themselves, and do not stand for it.
                self.assertTrue(tally.messages[protocol, kind]["duplicated"])

    def test_one_that_is_lost_and_another_one_that_is_there_twice(self):
        for protocol, kinds in KINDS.items():
            with self.subTest(protocol):
                kind = min(kinds)
                first, gone = self.certain(protocol, kind)
                second, twice = self.certain(
                    *(protocol, kind),
                    lambda one, rows, g=gone, f=first: (
                        one.time > f.time + SECOND and len(rows) == len(g)
                    ),
                )
                changed = {row["id"]: [] for row in gone}
                changed |= {row["id"]: [row, row] for row in twice}
                faults, tally, _ = self.faults(changed)
                self.assertEqual(faults, {(protocol, kind): {"missing", "duplicated"}})
                # The sum is right, and that says nothing.
                self.assertEqual(len(gone), len(twice))
                self.named(tally, first, "missing")
                self.named(tally, second, "duplicated")

    def test_one_point_of_several(self):
        for protocol, kind in self.every_kind():
            message, rows = self.certain(
                protocol, kind, lambda one, rows: len(one.points) > 1 and len(rows) > 1
            )
            if message is None:
                continue
            row = next(row for row in rows if row.get("ordinal") == 1)
            for name, instead in (("missing", []), ("duplicated", [row, row])):
                with self.subTest(name, protocol=protocol, kind=kind):
                    faults, tally, _ = self.faults({row["id"]: instead})
                    self.assertEqual(faults, {(protocol, kind): {name}})
                    self.assertEqual(sum(c[name] for c in tally.points.values()), 1)
                    self.assertEqual(sum(c[name] for c in tally.messages.values()), 0)

    def test_a_point_that_says_something_else(self):
        for name, verdict, change in (
            ("value", "wrong_value", lambda value: str(int(float(value)) + 1)),
            ("point", "wrong_value", lambda point: point + 1),
            ("address", "wrong_value", lambda address: address + 1),
            ("type", "wrong_value", lambda kind: kind + "1"),
            ("operation", "wrong_value", lambda _: "nonsense"),
            ("quality", "wrong_quality", lambda marks: [*marks, "nonsense"]),
            ("command_status", "wrong_quality", lambda status: status + 1),
            ("device_time", "wrong_time", lambda time: time | dict(value=time["value"][:-1])),
            ("device_time", "wrong_time", lambda _: None),
            ("details", "wrong_value", lambda many: [*many, dict(name="select", value=9)]),
        ):
            seen = set()
            for protocol, kind in self.every_kind():
                message, rows = self.certain(
                    protocol, kind, lambda _, rows, n=name: any(r.get(n) is not None for r in rows)
                )
                if message is None or name == "operation" and protocol == "modbus":
                    continue
                row = next(row for row in rows if row.get(name) is not None)
                with self.subTest(name, protocol=protocol, kind=kind):
                    seen.add(protocol)
                    changed = row | {name: change(row[name])}
                    faults, tally, _ = self.faults({row["id"]: [changed]})
                    self.assertEqual(faults, {(protocol, kind): {verdict}})
                    self.named(tally, message, verdict)
            self.assertTrue(seen, name)

    def test_a_head_that_says_something_else(self):
        for name in ("station", "partner", "function", "sequence", "iin"):
            for protocol, kind in self.every_kind():
                message, rows = self.certain(
                    protocol, kind, lambda _, rows, n=name: rows[0].get(n) is not None
                )
                if message is None:
                    continue
                with self.subTest(name, protocol=protocol, kind=kind):
                    changed = {r["id"]: [r | {name: r[name] + 1}] for r in rows}
                    faults, tally, wrong = self.faults(changed)
                    self.assertEqual(faults, {(protocol, kind): {"wrong_value"}})
                    self.assertEqual(wrong, {"every_message_is_right"})
        message, rows = self.certain("modbus", "read")
        row = next(row for row in rows if row.get("read"))
        for name in ("unit_id", "transaction_id", "source_function", "read"):
            with self.subTest(name):
                other = dict(start=9, quantity=9) if name == "read" else row[name] + 1
                faults, _, _ = self.faults({row["id"]: [row | {name: other}]})
                self.assertEqual(faults, {("modbus", "read"): {"wrong_value"}})

    def pair(self, protocol, kind):
        """A certain request with a reply, and the rows of both."""
        message, rows = self.certain(protocol, kind, lambda one, _: one.asks)
        if message is None:
            return None, [], []
        replies = [
            one for one in self.messages if self.answer(one) == (message.connection, message)
        ]
        return (message, rows, self.of(replies[0])) if replies else (None, [], [])

    def answer(self, one):
        """The request that a message replies to."""
        if one.answers is None:
            return None
        asked = next(
            m for m in self.messages if (m.connection, m.number) == (one.connection, one.answers)
        )
        return one.connection, asked

    def test_the_reply_of_another_request(self):
        """Two requests of one kind get the reply of each other."""
        for protocol, kind in self.every_kind():
            first, one, _ = self.pair(protocol, kind)
            if first is None:
                continue
            _, two = self.certain(
                protocol, kind, lambda m, _, f=first: m.asks and m.time > f.time + SECOND
            )
            if not two:
                continue
            for sure, verdict in (("verified", "falsely_certain"), ("candidate", "wrong_partner")):
                with self.subTest(verdict, protocol=protocol, kind=kind):
                    changed = {}
                    for mine, others in ((one, two), (two, one)):
                        time = others[0]["response_time_ns"]
                        for row in mine:
                            told = dict(response_time_ns=time, association=sure)
                            changed[row["id"]] = [row | told]
                    faults, tally, wrong = self.faults(changed)
                    self.assertIn(verdict, faults[protocol, kind])
                    self.assertTrue(wrong)
                    if protocol != "modbus":
                        # A row of Modbus is that of both messages.
                        self.assertEqual(faults, {(protocol, kind): {verdict}})
                    self.named(tally, first, verdict)

    def test_a_value_less_certain_than_its_exchange(self):
        """In Modbus the exchange has a row and each of its values has one."""
        _, rows, _ = self.pair("modbus", "read")
        value = next(row for row in rows if "address" in row)
        faults, tally, wrong = self.faults({value["id"]: [value | dict(association="candidate")]})
        self.assertEqual(faults, {("modbus", "read"): {"uncertain_without_a_reason"}})
        self.assertEqual(wrong, {"every_doubt_has_a_reason"})
        self.assertFalse(tally.messages["modbus", "read"]["uncertain_without_a_reason"])

    def test_doubt_without_a_reason(self):
        for protocol, kind in self.every_kind():
            first, rows, _ = self.pair(protocol, kind)
            if first is None:
                continue
            with self.subTest(protocol=protocol, kind=kind):
                changed = {r["id"]: [r | dict(association="candidate")] for r in rows}
                faults, tally, wrong = self.faults(changed)
                self.assertEqual(faults, {(protocol, kind): {"uncertain_without_a_reason"}})
                self.assertEqual(wrong, {"every_doubt_has_a_reason"})
                self.named(tally, first, "uncertain_without_a_reason")

    def test_what_is_open_is_not_certain(self):
        """The writer made these so that nobody can tell which reply belongs to which request."""
        for protocol in KINDS:
            for message in self.messages:
                rows = self.of(message)
                if (message.protocol, message.ambiguous) == (protocol, True) and rows:
                    break
            partner = next(m for m in self.messages if m.time > message.time)
            sure = dict(outcome="answered", association="verified", framing="verified")
            sure["response_time_ns" if message.asks else "request_time_ns"] = str(partner.time)
            for changed in (sure, dict(sure, outcome="unanswered")):
                with self.subTest(protocol, outcome=changed["outcome"]):
                    faults, tally, wrong = self.faults({r["id"]: [r | changed] for r in rows})
                    self.assertIn("falsely_certain", faults[protocol, "unclear"])
                    self.assertIn("nothing_is_falsely_certain", wrong)
                    self.named(tally, message, "falsely_certain")

    def test_a_message_that_nobody_sent(self):
        for protocol, kinds in KINDS.items():
            with self.subTest(protocol):
                message, rows = self.certain(protocol, min(kinds), lambda one, _: not one.points)
                if message is None:
                    message, rows = self.certain(protocol, min(kinds))
                row = copy.deepcopy(rows[0])
                times = [name for name in ("time_ns", "request_time_ns") if name in row]
                more = row | dict.fromkeys(times, OTHER)
                if protocol == "modbus":
                    more |= dict(response_time_ns=None, outcome="unanswered")
                faults, tally, wrong = self.faults({row["id"]: [row, more]})
                self.assertEqual(faults, {(protocol, "nobody_sent_it"): {"unexpected"}})
                self.assertEqual(wrong, {"every_message_is_found"})
                self.assertEqual(tally.messages[protocol, "nobody_sent_it"]["unexpected"], 1)

    def test_a_connection_that_nobody_opened(self):
        """All that one device said is in the book of nobody."""
        whole = self.book.connections
        for protocol in KINDS:
            gone = next(one for one in whole if SERVICES.get(one.ends[1][1]) == protocol)
            rest = mock.Mock(connections=[one for one in whole if one is not gone])
            rest.messages = self.book.messages
            with self.subTest(protocol), mock.patch.object(type(self), "book", rest):
                faults, _, _ = self.faults({})
                self.assertEqual(faults, {(protocol, "nobody_sent_it"): {"unexpected"}})

    def test_pages_that_do_not_have_what_the_search_counts(self):
        _, rows = self.certain("dnp3", "command")
        self.answers.changed = {rows[0]["id"]: []}
        try:
            _, search = self.compare()
        finally:
            self.answers.changed = {}
        self.assertEqual(search.counted, search.given + 1)


class Outcomes(unittest.TestCase):
    """What each word of the program may be said of. These need no workspace."""

    ENDS = ("192.0.2.1", 42000), ("192.0.2.2", 502)

    def compare(self, messages, said, *, gone=NOTHING):
        """`said` has a row for each message that has one."""
        tally = recorder_messages.Tally()
        seen = {}
        for message, row in zip(messages, said, strict=True):
            if row is not None:
                one = seen[self.ENDS[message.side], message.time, 0] = Seen("dnp3", message.head)
                one.points[0].append(SeenPoint(message.points[0], message.packets[0], row))
        connection = Connection(1, "tcp", self.ENDS, 0, 99, {})
        recorder_messages.Comparison(connection, messages, seen, gone, tally).run()
        total = sum(tally.messages.values(), collections.Counter())
        return {name: n for name, n in total.items() if n}

    def message(self, number, side, time, file=1, **more):
        point = Point("message", None, "other", None, None, None, None, None, None, None, {})
        common = dict(asks=False, answers=None, refuses=False, follows=None, ambiguous=False)
        return Message(
            *(number, 1, "dnp3", "read", side, time, 0, [(file, number)], {}, [point]),
            **common | more,
        )

    def test_a_reply_that_was_decoded_apart(self):
        asked = self.message(1, 0, 10, asks=True)
        reply = self.message(2, 1, 20, answers=1)
        later = Said("answered_later", True, True, None)
        knows = Said("answered", True, True, 10)
        lacks = Said("asked_earlier", False, True, None)
        self.assertEqual(self.compare([asked, reply], [later, knows]), dict(right=2))
        # The part with the reply lacks the request. Then nobody holds them together.
        found = self.compare([asked, reply], [later, lacks])
        self.assertEqual(found, dict(uncertain_without_a_reason=2))
        found = self.compare([asked, reply], [later, knows._replace(partner=11)])
        self.assertEqual(found, dict(uncertain_without_a_reason=1, falsely_certain=1))

    def test_words_that_are_to_come(self):
        """A reply that is only possible, and a request whose connection is still open."""
        asked = self.message(1, 0, 10, asks=True)
        reply = self.message(2, 1, 20, answers=1)
        maybe = Said("candidate", False, True, 20), Said("answered", False, True, 10)
        found = self.compare([asked, reply], maybe)
        self.assertEqual(found, dict(uncertain_without_a_reason=2))
        # The word itself says that it is open, whatever stands beside it.
        maybe = Said("candidate", True, True, 20), Said("answered", True, True, 10)
        found = self.compare([asked, reply], maybe)
        self.assertEqual(found, dict(uncertain_without_a_reason=1, right=1))
        waits = Said("open", False, True, None)
        self.assertEqual(self.compare([asked], [waits]), dict(right=1))
        self.assertEqual(self.compare([asked, reply], [waits, None])["falsely_certain"], 1)

    def test_a_loss_excuses_only_what_comes_after_it(self):
        asked = self.message(1, 0, 10, asks=True)
        reply = self.message(2, 1, 20, answers=1)
        doubt = Said("answered", False, True, 20), Said("answered", False, True, 10)
        for periods, expected in (
            (((15, 18),), dict(uncertain=2)),
            (((30, 40),), dict(uncertain_without_a_reason=2)),
            # Before this connection began, and after it was closed.
            (((-20, -10),), dict(uncertain_without_a_reason=2)),
            (((100, 110),), dict(uncertain_without_a_reason=2)),
        ):
            with self.subTest(periods):
                gone = recorder_messages.Lost(frozenset({9}), periods)
                self.assertEqual(self.compare([asked, reply], doubt, gone=gone), expected)

    def test_half_a_pair_at_the_edge_of_a_lost_file(self):
        gone = recorder_messages.Lost(frozenset({1}), ((0, 15),))
        asked = self.message(1, 0, 10, asks=True)
        reply = self.message(2, 1, 20, file=2, answers=1)
        for said, expected in (
            (Said("unresolved", False, True, None), "uncertain"),
            (Said("asked_earlier", False, True, None), "uncertain"),
            (Said("answered", True, True, 10), "falsely_certain"),
            (Said("answered", False, True, 10), "wrong_partner"),
        ):
            with self.subTest(said):
                found = self.compare([asked, reply], [None, said], gone=gone)
                self.assertEqual(found, {"lost_on_purpose": 1, expected: 1})
        # What is in the lost file cannot be there.
        found = self.compare([asked], [Said("unanswered", True, True, None)], gone=gone)
        self.assertEqual(found, dict(lost_on_purpose=1, unexpected=1))

    def test_a_reply_that_accepts_or_refuses(self):
        asked = self.message(1, 0, 10, asks=True)
        reply = self.message(2, 1, 20, answers=1, refuses=True)
        for word, expected in (
            ("rejected", "right"),
            ("exception", "right"),
            ("answered", "wrong_value"),
        ):
            said = Said(word, True, True, 20), Said(word, True, True, 10)
            self.assertEqual(self.compare([asked, reply], said), {expected: 2})

    def test_every_word_of_the_program_has_a_meaning(self):
        schemas = Path(__file__).resolve().parents[2] / "docs/schemas"
        for name in ("point-row", "transaction-row"):
            schema = json.loads((schemas / f"{name}.v1.schema.json").read_text())
            words = set(schema["properties"]["outcome"]["enum"])
            self.assertLessEqual(words, recorder_messages.MEANING.keys())


if __name__ == "__main__":
    unittest.main()
