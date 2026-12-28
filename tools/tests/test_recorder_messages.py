"""The comparison of the messages of a workspace with those that were sent, and whether it notices
each thing that can be wrong. A real workspace gives the answers, and each test changes one."""

import collections
import copy
import json
import random
import unittest
from pathlib import Path
from unittest import mock

from scripts import (
    qualify_recorder,
    recorder_book,
    recorder_claims,
    recorder_ledger,
    recorder_messages,
    recorder_names,
    recorder_rows,
    recorder_sessions,
)
from scripts.recorder_book import FIN, RST, Connection, Message, Partner, Share
from scripts.recorder_claims import FAULTS, Lost, Pair, judge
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
NOTHING = Lost()


def booked(folder, traffic, files, seconds):
    """Write some files of traffic, and the lists of the writer next to them."""
    folder.mkdir()
    rows, raw = [], {}
    with (folder / "connections").open("w") as ends:
        for n in range(1, files + 1):
            until = BEGIN + n * seconds * SECOND
            raw[n], _ = traffic.until(until, last=n == files)
            recorder_book.note(folder, traffic.messages)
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

    def call_as_known(self, operation, request):
        key = operation, json.dumps(request, sort_keys=True)
        if key not in self.known:
            self.known[key] = self.call(operation, request)
        return self.known[key]

    def __call__(self, operation, request):
        page = self.call_as_known(operation, request)
        if operation != "search-transactions" or not self.changed:
            return page
        rows = [new for row in page["rows"] for new in self.changed.get(row["id"], [row])]
        return page | dict(rows=rows)

    def rows(self):
        pages = [page for (name, _), page in self.known.items() if name == "search-transactions"]
        return {row["id"]: row for page in pages for row in page["rows"]}


class Recording:
    """Files of synthetic traffic that a workspace followed, and what it says of them. `lost` are
    the numbers of those that never came."""

    def __init__(self, test, profile, files, seconds, lost=()):
        site = Site(test, {}, max_bytes=1 << 30)
        (site.sources / "tap.json").write_text(
            described(first=1, missing_after=1, decode=sorted(SERVICES))
        )
        traffic = Traffic(profile, 1, BEGIN)
        raw, rows, self.book = booked(site.root / "book", traffic, files, seconds)
        for n, data in raw.items():
            if n not in lost:
                (site.sources / f"{n}.pcap").write_bytes(data)
            else:
                rows[n - 1]["fault"] = "missing"
        self.gone, self.times = recorder_claims.lost(rows), recorder_messages.periods(rows)
        self.snapshot = follow(site)["decoded_snapshot"]
        repo = site.workspace.repo
        _, inputs = repo.open_snapshot(repo.load(), self.snapshot)
        recorder = recorders.load(site.sources, "tap.json")
        self.numbers = recorder_ledger.places(inputs, recorder)
        self.answers = Answers(site.call)
        self.site = recorder_sessions.Site(
            *(self.snapshot, "tap", traffic.wire.scope, recorder_sessions.versions(inputs))
        )
        self.sessions = qualify_recorder.every_session(site.call, self.snapshot)

    def compare(self, call=None, **options):
        search = recorder_messages.Search(call or self.answers, self.snapshot)
        tally = recorder_messages.compare(
            *(search, self.sessions, self.site, self.book, self.times, self.gone),
            lambda row: qualify_recorder.located(self.numbers, row),
            **options,
        )
        return tally, search

    def every_message(self):
        for file in self.times:
            for messages in self.book.messages(file).values():
                yield from messages


class Recorded(unittest.TestCase):
    """Three files, of which the second one never came."""

    LOST = frozenset({2})
    SPEC = (
        dict(kind="modbus-varied", connections=2, per_second=12),
        dict(kind="dnp3-varied", connections=2, per_second=12),
        dict(kind="dnp3", connections=1, per_second=2),
        dict(kind="iec104-varied", connections=2, per_second=12),
    )

    # A message can need several packets.
    PROFILE = dict(traffic=SPEC, segment_bytes=40)

    @classmethod
    def setUpClass(cls):
        test = mock.Mock(addCleanup=cls.addClassCleanup)
        cls.recording = found = Recording(test, cls.PROFILE, 3, 7, cls.LOST)
        cls.book, cls.gone, cls.times = found.book, found.gone, found.times
        cls.snapshot, cls.numbers, cls.answers = found.snapshot, found.numbers, found.answers
        cls.site, cls.sessions = found.site, found.sessions
        cls.count = sum(1 + len(m.points) for m in cls.every_message())
        cls.tally, cls.search = cls.compare()
        cls.rows = cls.answers.rows()
        cls.messages = sorted(cls.every_message(), key=lambda one: (one.connection, one.number))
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
    def every_message(cls):
        return cls.recording.every_message()

    @classmethod
    def compare(cls, call=None, **options):
        cls.recording.book = cls.book
        return cls.recording.compare(call, **options)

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
        wanted = {(one.protocol, one.kind, verdict, *one.begin) for one in both}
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
                if message.protocol == protocol and message.ambiguous and rows:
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
                faults, tally, wrong = self.faults({})
                self.assertEqual(faults, {(protocol, recorder_messages.ELSEWHERE): {"unexpected"}})
                self.assertEqual(wrong, {"no_message_is_on_another_connection"})
                self.assertEqual(tally.elsewhere, tally.count("unexpected"))

    def test_pages_that_do_not_have_what_the_search_counts(self):
        _, rows = self.certain("dnp3", "command")
        self.answers.changed = {rows[0]["id"]: []}
        try:
            _, search = self.compare()
        finally:
            self.answers.changed = {}
        self.assertEqual(search.counted, search.given + 1)


class Members(Recorded):
    """Each member of each row, and whether a wrong one is noticed."""

    SCHEMAS = dict(
        points="point-row.v2", items="transaction-row.v2", exchanges="modbus-exchange.v2"
    )

    def of_relation(self, relation):
        return [row for row in self.rows.values() if recorder_rows.relation(row) == relation]

    def test_every_member_is_compared_or_has_a_reason(self):
        """A member that is new in a schema makes this fail, until somebody decides."""
        folder = Path(__file__).resolve().parents[2] / "docs/schemas"
        for relation, name in self.SCHEMAS.items():
            schema = json.loads((folder / f"{name}.schema.json").read_text())
            compared = {*recorder_rows.MEMBERS[relation], *recorder_rows.PAIRING}
            compared |= {*recorder_rows.LOOKED}
            if relation != "exchanges":
                compared |= {*recorder_rows.PLACE}
            with self.subTest(relation):
                self.assertFalse(compared & recorder_rows.UNCHECKED.keys())
                members = schema["properties"].keys()
                self.assertEqual(members, compared | members & recorder_rows.UNCHECKED.keys())
                for row in self.of_relation(relation):
                    self.assertLessEqual(row.keys(), members)
        everywhere = {name for one in self.SCHEMAS for row in self.of_relation(one) for name in row}
        self.assertLessEqual(recorder_rows.UNCHECKED.keys(), everywhere)
        self.assertTrue(all(recorder_rows.UNCHECKED.values()))

    def test_every_word_of_the_program_is_known(self):
        words = {*recorder_claims.FORMS, *(word for word, _, _ in recorder_claims.ALONE.values())}
        folder = Path(__file__).resolve().parents[2] / "docs/schemas"
        for name in self.SCHEMAS.values():
            schema = json.loads((folder / f"{name}.schema.json").read_text())
            self.assertLessEqual({*schema["properties"]["outcome"]["enum"]}, words)

    def test_a_member_that_is_wrong_in_every_row(self):
        """One row that differs from the others is easier to notice than all of them. The digests
        only have to be the same in the rows of one message."""
        for relation in self.SCHEMAS:
            rows = self.of_relation(relation)
            for name in rows[0].keys() - recorder_rows.UNCHECKED.keys():
                with self.subTest(relation, name=name):
                    changed = {row["id"]: [row | {name: another(row[name], name)}] for row in rows}
                    faults, _, _ = self.faults(changed)
                    self.assertTrue(faults)

    def test_a_member_that_is_wrong_in_one_row(self):
        chance = random.Random(1)
        for relation in self.SCHEMAS:
            rows = self.of_relation(relation)
            for name in rows[0].keys() - recorder_rows.UNCHECKED.keys():
                row = chance.choice(rows)
                with self.subTest(relation, name=name, row=row):
                    changed = {row["id"]: [row | {name: another(row[name], name)}]}
                    faults, _, _ = self.faults(changed)
                    self.assertTrue(faults)

    def test_a_name_of_the_program_that_is_wrong_in_every_row(self):
        """Nobody knows the right one. But one that is not there, that has another form, or that
        stands for everything at once is wrong."""
        for relation, names in recorder_rows.NAMED.items():
            rows = self.of_relation(relation)
            for name in sorted(names):
                known = next(row[name] for row in rows if row[name] is not None)
                for what, wrong in (
                    ("none", lambda row, n=name: row | {n: None}),
                    ("left out", lambda row, n=name: {k: v for k, v in row.items() if k != n}),
                    ("another form", lambda row, n=name: row | {n: "nonsense"}),
                    ("the same", lambda row, n=name, k=known: row | {n: row[n] and k}),
                ):
                    if (name, what) == ("flow", "the same"):
                        continue  # That is how it has to be.
                    if name == "id" and what != "the same":
                        continue  # See the test below.
                    with self.subTest(relation, name=name, what=what):
                        faults, tally, _ = self.faults({row["id"]: [wrong(row)] for row in rows})
                        self.assertTrue(faults)
                        self.assertIn(name, {each["field"] for each in tally.differences})

    def test_a_name_of_the_program_that_belongs_to_another_row(self):
        chance = random.Random(2)
        for relation, names in recorder_rows.NAMED.items():
            rows = self.of_relation(relation)
            for name in sorted(names - {"flow"}):
                # Within one analysis, because each counts for itself.
                row = chance.choice([one for one in rows if one[name] and not self.unclear(one)])
                others = [
                    one[name]
                    for one in rows
                    if one["analysis_key"] == row["analysis_key"] and one[name] != row[name]
                    if one[name] and not self.unclear(one)
                ]
                with self.subTest(relation, name=name):
                    faults, _, _ = self.faults({row["id"]: [row | {name: chance.choice(others)}]})
                    self.assertTrue(faults)

    @staticmethod
    def unclear(row):
        return row["outcome"] == "ambiguous"

    def test_a_member_that_is_left_out_or_new(self):
        for relation in self.SCHEMAS:
            rows = self.of_relation(relation)
            # Another one is missing in each row.
            names, changed = sorted(rows[0].keys() - {"id"}), {}
            for name, row in zip(names, rows, strict=False):
                kept = {key: value for key, value in row.items() if key != name}
                changed[row["id"]] = [kept]
            with self.subTest(relation), mock.patch.object(recorder_messages, "SHOWN", 10**6):
                _, tally, _ = self.faults(changed)
                self.assertEqual(len(changed), len(names))
                left_out = [each["field"] for each in tally.differences if each["kind"] == "any"]
                self.assertEqual(sorted(left_out), names)
            row = rows[0]
            faults, _, _ = self.faults({row["id"]: [row | dict(news=1)]})
            self.assertEqual({v for each in faults.values() for v in each}, {"wrong_value"})

    def test_two_rows_of_different_files_with_one_name(self):
        """They are never in the memory at the same time."""
        for relation in self.SCHEMAS:
            rows = sorted(self.of_relation(relation), key=self.time)
            first, last = rows[0], rows[-1]
            with self.subTest(relation):
                faults, tally, _ = self.faults({last["id"]: [last | dict(id=first["id"])]})
                self.assertEqual({v for each in faults.values() for v in each}, {"wrong_value"})
                self.assertEqual({each["field"] for each in tally.differences}, {"id"})

    @staticmethod
    def time(row):
        return int(row["request_time_ns"] or row["response_time_ns"])

    def test_a_row_that_does_not_say_of_which_message_it_is(self):
        """It is one that nobody sent, and does not stop the comparison."""
        nobody = dict(request_time_ns=None, response_time_ns=None)
        for relation, changes in dict(
            points=[dict(time_ns=None), dict(ordinal=None), dict(ordinal=-1), dict(ordinal="0")],
            items=[nobody, dict(ordinal=None)],
            exchanges=[nobody],
        ).items():
            row = self.of_relation(relation)[0]
            for change in changes:
                with self.subTest(relation, change=change):
                    faults, tally, _ = self.faults({row["id"]: [row | change]})
                    self.assertEqual(tally.count("unexpected"), 1 + (relation != "exchanges"))
                    self.assertTrue(any("missing" in each for each in faults.values()))
                    # Beside the right one it is one too many.
                    more = dict(row | change, id="0" * 64)
                    faults, tally, _ = self.faults({row["id"]: [row, more]})
                    self.assertEqual({v for each in faults.values() for v in each}, {"unexpected"})

    def test_what_comes_twice_in_more_than_the_memory_holds(self):
        once = recorder_names.Once(100)
        self.assertFalse(any(once.again(str(n)) for n in range(100)))
        self.assertEqual(once.share, 1)
        self.assertTrue(all(once.again(str(n)) for n in range(100)))
        self.assertFalse(any(once.again(str(n)) for n in range(100, 10_000)))
        self.assertLessEqual(len(once.known), 100)
        self.assertLess(once.share, 1 / 64)
        # Of all that come again it finds as large a part as it says.
        found = sum(once.again(str(n)) for n in range(10_000))
        self.assertEqual(found, len(once.known))
        self.assertGreater(found, 0)

    def test_the_version_that_a_row_names_is_that_of_the_list(self):
        """Not only what the search says of itself."""
        for name in ("epoch", "revision"):
            changed = {row["id"]: [row | {name: another(row[name])}] for row in self.rows.values()}

            def call(operation, request, n=name, new=changed):
                page = self.answers.call_as_known(operation, request)
                if operation != "search-transactions":
                    return page
                looked = [one | {n: another(one[n])} for one in page["sessions"]]
                rows = [new[row["id"]][0] for row in page["rows"]]
                return page | dict(rows=rows, sessions=looked)

            with self.subTest(name):
                tally, _ = self.compare(call=call)
                self.assertTrue(tally.count("wrong_value"))

    def test_the_place_of_each_value(self):
        """The packet that has the value, and not only one of those of the message."""
        seen = set()
        for message in self.messages:
            for ordinal, point in enumerate(message.points):
                if point.place in (message.begin, None):
                    continue
                rows = [row for row in self.of(message) if row.get("ordinal") == ordinal]
                if message.protocol in seen or not rows:
                    continue
                seen.add(message.protocol)
                for row in rows:
                    wrong = dict(member=row["member"], frame=str(int(row["frame"]) - 1))
                    faults, tally, _ = self.faults({row["id"]: [row | wrong]})
                    self.assertTrue(faults)
                    self.assertIn("frame", {each["field"] for each in tally.differences})
        self.assertEqual(seen, {*KINDS})

    def test_words_that_are_not_the_same(self):
        """All rows of a kind get another word that once counted as equal, or as an excuse."""

        def of(**wanted):
            return lambda row: all(row.get(name) == value for name, value in wanted.items())

        for wanted, new in (
            (of(outcome="unanswered"), dict(outcome="open")),
            (of(outcome="unanswered"), dict(association="verified")),
            (of(outcome="answered", role="request"), dict(outcome="answered_later")),
            (of(outcome="answered", role="response"), dict(outcome="asked_earlier")),
            (of(outcome="exception"), dict(outcome="rejected")),
            (of(outcome="rejected"), dict(outcome="exception")),
            (of(outcome="ambiguous"), dict(outcome="unresolved")),
            (of(outcome="reported"), dict(outcome="no_response_expected")),
            (of(outcome="no_response_expected"), dict(outcome="reported")),
            (of(outcome="reported"), dict(association="verified")),
            (of(outcome="reported"), dict(reply="accepted")),
            (of(outcome="candidate"), dict(outcome="unresolved", association="none")),
        ):
            with self.subTest(new, wanted=wanted):
                rows = [row for row in self.rows.values() if wanted(row)]
                self.assertTrue(rows)
                faults, _, _ = self.faults({row["id"]: [row | new] for row in rows})
                self.assertTrue(faults)

    def test_a_program_that_is_less_certain_than_now(self):
        """After a loss nobody can be certain, but the two halves of a pair are there."""
        less = dict(outcome="unresolved", association="none", pairing_status="unpaired")
        less |= dict(pairing_reason="transport_discontinuity")
        changed = {}
        for number, message in enumerate(self.messages, 1000):
            rows = self.of(message)
            if message.protocol == "modbus" or not message.partner or message.ambiguous:
                continue
            if any(row["association"] != "candidate" for row in rows):
                continue
            other = "response" if message.asks else "request"
            gone = {f"{other}_time_ns": None, f"{other}_reference": None}
            gone |= dict(command_status=None, reply=None) if message.asks else {}
            # A message without another half has names of its own.
            gone |= dict.fromkeys(("bundle_sha256", "pairing_reference"), f"{number:064x}")
            changed |= {r["id"]: [r | less | gone | dict(transaction=number)] for r in rows}
        faults, _, wrong = self.faults(changed)
        self.assertEqual(set().union(*faults.values()), {"uncertain_without_a_reason"})
        self.assertEqual(wrong, {"every_doubt_has_a_reason"})

    def test_a_message_on_a_connection_that_speaks_something_else(self):
        """The search is asked for all of them, and not only for those on the three ports."""
        for relation in ("points", "items", "exchanges"):
            other = next(
                one["session"]
                for one in self.sessions
                if one["transport"] == "tcp"
                and relation
                not in recorder_rows.RELATIONS.get(SERVICES.get(one["responder_port"]), ())
            )
            row = self.of_relation(relation)[0] | dict(session=other)

            def invent(operation, request, row=row, relation=relation, other=other):
                page = self.answers.call_as_known(operation, request)
                if request["relation"] == relation and other in request["selector"]["sessions"]:
                    return page | dict(rows=[*page["rows"], row])
                return page

            with self.subTest(relation):
                tally, search = self.compare(call=invent)
                self.assertEqual(tally.count("unexpected"), 1)
                self.assertEqual(search.given, search.counted + 1)


def another(value, name=""):
    """Something else of the same form."""
    if name.endswith("_ns") and value is None:
        return "1"
    if name == "details":
        return [*value, dict(name="nonsense", value=1)]
    if isinstance(value, bool):
        return not value
    if isinstance(value, int):
        return value + 1
    if isinstance(value, str):
        return str(int(value) + 1) if value.isdigit() else value[:-1] + chr(ord(value[-1]) ^ 1)
    if isinstance(value, list):
        return value[:-1] if value else ["nonsense"]
    if isinstance(value, dict):
        name = max(value)
        return value | {name: another(value[name])}
    return "nonsense"


def broken(rows, chance):
    """A random fault in these rows: what it is, and the rows that come in the place of others."""
    row = chance.choice(rows)
    like = [one for one in rows if one.keys() == row.keys()]
    name = chance.choice(sorted(row.keys() - recorder_rows.UNCHECKED.keys()))
    kind = chance.choice(("one", "all", "missing", "double", "swap", "value"))
    if kind == "one":
        return (kind, name), {row["id"]: [row | {name: another(row[name], name)}]}
    if kind == "all":
        some = [one for one in like if one["outcome"] == row["outcome"]]
        return (kind, name), {one["id"]: [one | {name: another(one[name], name)}] for one in some}
    if kind == "double":
        return (kind,), {row["id"]: [row, row]}
    if kind == "value":
        # What another row says there.
        others = [one[name] for one in like if one[name] != row[name]]
        if others:
            return (kind, name), {row["id"]: [row | {name: chance.choice(others)}]}
    others = [one for one in like if one["id"] != row["id"]]
    if kind == "missing" or not others:
        return ("missing",), {row["id"]: []}
    other = chance.choice(others)
    # Each has the names of the other one, and all the rest of its own.
    names = {name: row[name] for name in ("id", "session", "time_ns") if name in row}
    theirs = {name: other[name] for name in names}
    if {**names, "id": 0} == {**theirs, "id": 0}:
        return ("missing",), {row["id"]: []}
    return (kind,), {row["id"]: [row | theirs], other["id"]: [other | names]}


def allowed(rows, what, changed):
    """The one thing that may be another one: how the program proved a pair, or why it could not.
    `rows` has each by its name."""
    if what[-1] != "pairing_reason":
        return False
    words = [form.reasons for form in recorder_claims.FORMS.values() if form.reasons]
    words += [recorder_claims._doubts(asks) for asks in (True, False)]
    return all(
        any({rows[old]["pairing_reason"], new["pairing_reason"]} <= each for each in words)
        for old, (new,) in changed.items()
    )


class Mutations(Recorded):
    """Random faults in the answers of a workspace. Whatever is not noticed is a blind spot of the
    comparison."""

    ROUNDS = 150

    def test_each_random_fault_is_noticed(self):
        for seed in range(self.ROUNDS):
            what, changed = broken([*self.rows.values()], random.Random(seed))
            if allowed(self.rows, what, changed):
                continue
            with self.subTest(seed=seed, what=what):
                self.assertTrue(self.faults(changed)[0])


class Pieces(Recorded):
    """A long recording is compared piece by piece, or a part of it."""

    def test_small_pieces_say_the_same_as_large_ones(self):
        whole = self.compare()[0].told()
        with mock.patch.object(recorder_messages, "WINDOW", 5):
            tally, search = self.compare()
        self.assertEqual(tally.told(), whole)
        self.assertGreater(len(self.answers.known), 100)
        self.assertGreaterEqual(search.given, self.search.given)

    def test_no_more_than_one_file_is_in_the_memory(self):
        """The lists of a file are read once, and the search is never asked for more rows than a
        piece has."""
        asked = []

        def call(operation, request):
            asked.append(request)
            return self.answers.call_as_known(operation, request)

        with (
            mock.patch.object(recorder_messages, "WINDOW", 50),
            mock.patch.object(self.book, "messages", side_effect=self.book.messages) as read,
        ):
            self.compare(call=call)
        self.assertEqual([one.args for one in read.call_args_list], [(1,), (2,), (3,)])
        # Each looks at one connection, because the search reads each one again for every page.
        ours = [one for one in asked if one["where"]]
        self.assertTrue(ours)
        for one in ours:
            of = {self.owner[name] for name in one["selector"]["sessions"]}
            self.assertEqual(len(of), 1)

    @property
    def owner(self):
        held, _, _ = recorder_sessions.match(self.book.connections, self.sessions, self.gone.files)
        return {one.row["session"]: one.connection.number for one in held}

    def test_a_sample_says_that_it_is_one(self):
        with mock.patch.multiple(recorder_messages, AT_LEAST=1000, PER_SECOND=0):
            some = {seed: self.compare(seed=seed, rows=self.count)[0] for seed in (1, 2, 1)}
            again = self.compare(seed=1, rows=self.count)[0]
        for tally in some.values():
            told = tally.told()["messages_compared"]
            self.assertIs(told["sample"], True)
            self.assertLess(told["share"], 1)
            self.assertLess(0, told["pieces"])
            self.assertLess(told["pieces"], told["of_pieces"])
            self.assertEqual(tally.count(*FAULTS), 0)
            self.assertLess(tally.count("right"), self.tally.count("right"))
            checks = qualify_recorder.understood(
                mock.Mock(silent=False, ports=SERVICES),
                mock.Mock(book=self.book),
                dict(tally=tally, search=self.search, why=[]),
            )
            self.assertFalse([name for name in checks if name.startswith("every_message")])
            # A search in the other connections takes less, and was not cut.
            self.assertIn("no_message_is_on_another_connection", checks)
            self.assertEqual({*checks.values()}, {True, "not_applicable"})
        self.assertEqual(some[1].told(), again.told())
        self.assertNotEqual(some[1].told(), some[2].told())
        # A fault in the sample is one.
        self.answers.changed = {row["id"]: [] for row in self.rows.values()}
        try:
            with mock.patch.multiple(recorder_messages, AT_LEAST=1000, PER_SECOND=0):
                self.assertTrue(self.compare(seed=1, rows=self.count)[0].count("missing"))
        finally:
            self.answers.changed = {}

    def test_a_part_of_the_other_connections(self):
        """The messages are all compared, and the other connections are not all asked."""
        with mock.patch.object(recorder_messages, "OTHERS", 2):
            tally, search = self.compare()
        self.assertFalse(tally.compared["sample"])
        self.assertEqual(tally.compared["other_sessions"], 2)
        self.assertGreater(tally.compared["of_other_sessions"], 2)
        checks = qualify_recorder.understood(
            mock.Mock(silent=False, ports=SERVICES),
            mock.Mock(book=self.book),
            dict(tally=tally, search=search, why=[]),
        )
        self.assertIs(checks["every_message_is_found"], True)
        self.assertNotIn("no_message_is_on_another_connection", checks)
        self.assertIs(checks["no_message_is_in_the_sample_of_other_connections"], True)

    def test_how_much_is_compared(self):
        """All of a short run, and of a long one no more than its time allows."""
        for rows, pieces, seconds, whole in (
            (100_000, 100, 60, True),
            (5000 * 86400, 432_000, 86400, False),
            (500 * 86400, 86400, 86400, True),
        ):
            sample = recorder_messages.Sample(1, rows, pieces, seconds)
            self.assertEqual(sample.whole, whole)
            cost = sample.share * (rows + recorder_messages.PIECE * pieces)
            most = max(recorder_messages.AT_LEAST, recorder_messages.PER_SECOND * seconds)
            self.assertLessEqual(cost, most + 1)
        chosen = [n for n in range(10_000) if sample.number(n, 1) < 0.25]
        self.assertAlmostEqual(len(chosen) / 10_000, 0.25, delta=0.02)


class Claims(unittest.TestCase):
    """What each word of the program may be said of. These need no workspace.

    A file has the packets of ten nanoseconds. The connection begins in the second one, and ends in
    the eighth. The request is in the third one, and its reply in the fifth."""

    ENDS = ("192.0.2.1", 42000), ("192.0.2.2", 20000)
    ASKED, TOLD = 25, 45
    # For a word, what stands beside it.
    SURE = dict(association="verified", pairing_status="paired", pairing_reason="matched_by_order")
    MAYBE = dict(
        association="candidate",
        pairing_status="paired",
        pairing_reason="matched_by_order_unverified_boundary",
    )
    NONE = dict(association="none", pairing_status="unpaired")

    @staticmethod
    def lost(*files):
        return Lost(files, tuple((10 * n - 10, 10 * n) for n in files))

    def pair(self, *, reply=True, end=8, refuses=False, quiet=(), heard=24, silent=(), **more):
        """A connection, a request and its reply. Nobody sent anything in the `silent` files, and
        the station no bytes in the `quiet` ones."""
        head = dict(function=1)
        asked = Partner(1, 0, self.ASKED, 0, 3, (3, 1), [(3, 1)], head, False)
        told = Partner(2, 1, self.TOLD, 0, 4, (5, 1), [(5, 1)], head, refuses)
        both = (
            Message(
                *(one.number, 1, "dnp3", "read", one.side, one.time, one.offset, one.packets),
                *(head, []),
                **dict(asks=one is asked, partner=other, refuses=one.refuses, heard=heard) | more,
                **dict(nth=one.nth, begin=one.begin),
            )
            for one, other in ((asked, told if reply else None), (told, asked))
        )
        files = {
            n: Share(
                *([1, 1], [9, 0 if n in quiet else 9], 10 * n - 9, 10 * n - 1, 0),
                [FIN, FIN] if n == end else [0, 0],
            )
            for n in range(2, 9)
            if n not in silent
        }
        connection = Connection(1, "tcp", self.ENDS, 11, end and 10 * end - 1, files)
        return connection, *both

    def judge(self, message, connection, word, *, gone=NOTHING, other=None, position=None, **row):
        asking = message.asks
        beside = {
            **dict.fromkeys(("answered", "rejected"), self.SURE),
            "candidate": self.MAYBE,
            "ambiguous": dict(
                association="ambiguous",
                pairing_status="ambiguous",
                pairing_reason="identifier_reuse",
            ),
            **dict.fromkeys(
                ("unanswered", "open", "answered_later"),
                self.NONE | dict(pairing_reason="response_not_observed"),
            ),
            **dict.fromkeys(
                ("asked_earlier", "no_request"),
                self.NONE | dict(pairing_reason="request_not_observed"),
            ),
            "unresolved": self.NONE | dict(pairing_reason="transport_discontinuity"),
        }[word]
        paired = beside["pairing_status"] == "paired"
        told = dict(
            protocol="dnp3",
            role="request" if asking else "response",
            outcome=word,
            framing="verified",
            request_time_ns=str(self.ASKED) if asking or paired else None,
            response_time_ns=str(self.TOLD) if not asking or paired else None,
            reply="accepted" if not asking or paired else None,
        )
        if word == "rejected":
            told["reply"] = "rejected"
        pair = Pair(message, connection, gone, False, other, position)
        return judge(pair, told | beside | row)

    def test_a_pair(self):
        connection, asked, told = self.pair()
        for message in (asked, told):
            name = "response_time_ns" if message.asks else "request_time_ns"
            for word, row, expected in (
                ("answered", {}, "right"),
                ("candidate", {}, "uncertain_without_a_reason"),
                ("answered", dict(association="candidate"), "uncertain_without_a_reason"),
                ("answered", dict(framing="candidate"), "uncertain_without_a_reason"),
                ("ambiguous", {}, "uncertain_without_a_reason"),
                ("unresolved", {}, "uncertain_without_a_reason"),
                ("answered", {name: "11"}, "falsely_certain"),
                ("candidate", {name: "11"}, "wrong_partner"),
                ("rejected", {}, "wrong_value"),
                ("answered", dict(reply="rejected"), "wrong_value"),
                ("answered", dict(reply=None), "wrong_value"),
                ("answered", dict(pairing_status="unpaired"), "wrong_value"),
                ("answered", dict(pairing_reason="identifier_reuse"), "wrong_value"),
                ("unanswered", {}, "falsely_certain"),
                ("open", {}, "falsely_certain"),
                ("no_request", {}, "falsely_certain"),
                # Both halves are in one part, or there are no parts at all.
                ("answered_later", {}, "falsely_certain"),
                ("asked_earlier", {}, "falsely_certain"),
            ):
                with self.subTest(word, asks=message.asks, row=row):
                    self.assertEqual(self.judge(message, connection, word, **row)[0], expected)

    def test_a_reply_that_accepts_or_refuses(self):
        connection, asked, told = self.pair(refuses=True)
        for message in (asked, told):
            self.assertEqual(self.judge(message, connection, "rejected")[0], "right")
            self.assertEqual(self.judge(message, connection, "answered")[0], "wrong_value")
        # A reply that is only possible keeps its own word, and the request does not get it.
        doubt = dict(self.MAYBE, gone=self.lost(2))
        self.assertEqual(self.judge(told, connection, "rejected", **doubt)[0], "uncertain")
        found = self.judge(asked, connection, "candidate", gone=self.lost(2), reply="rejected")
        self.assertEqual(found[0], "uncertain")

    def test_a_reply_that_was_decoded_apart(self):
        """The two rows are in two parts of a long connection."""
        connection, asked, told = self.pair()
        first, second = dict(first="1", last="3"), dict(first="4", last="9")
        times = dict(request_time_ns=str(self.ASKED), response_time_ns=str(self.TOLD))
        knows = self.SURE | dict(outcome="answered", framing="verified") | times
        lacks = self.NONE | dict(outcome="asked_earlier", framing="verified")
        lacks |= times | dict(request_time_ns=None)
        for part, position, other, expected in (
            (first, 4, knows, "right"),
            # The part with the reply lacks the request. Then nobody holds them together.
            (first, 4, lacks, "uncertain_without_a_reason"),
            (first, 4, None, "uncertain_without_a_reason"),
            (first, 4, knows | dict(request_time_ns="11"), "uncertain_without_a_reason"),
            # The reply is in this part.
            (dict(first="1", last="4"), 4, knows, "falsely_certain"),
        ):
            with self.subTest(part=part, other=other):
                more = dict(part=part, position=position, other=other)
                found = self.judge(asked, connection, "answered_later", **more)
                self.assertEqual(found[0], expected)
        more = dict(part=second, position=3, other=knows)
        self.assertEqual(self.judge(told, connection, "asked_earlier", **more)[0], "right")
        self.assertEqual(
            self.judge(told, connection, "answered_later", **more)[0], "falsely_certain"
        )

    def test_a_loss_excuses_only_what_comes_after_it(self):
        connection, *both = self.pair()
        for file, expected in (
            (4, "uncertain"),
            (2, "uncertain"),
            (6, "uncertain_without_a_reason"),
            # Before this connection began, and after it was closed.
            (1, "uncertain_without_a_reason"),
            (9, "uncertain_without_a_reason"),
        ):
            for message in both:
                with self.subTest(lost=file, asks=message.asks):
                    gone = self.lost(file)
                    found = self.judge(message, connection, "candidate", gone=gone)
                    self.assertEqual(found[0], expected)
                    # A proof can make it certain again, and a wrong pair is never excused.
                    found = self.judge(message, connection, "answered", gone=gone)
                    self.assertEqual(found[0], "right")
                    name = "response_time_ns" if message.asks else "request_time_ns"
                    found = self.judge(message, connection, "answered", gone=gone, **{name: "9"})
                    self.assertEqual(found[0], "falsely_certain")

    def test_the_least_that_has_to_be_said_after_a_loss(self):
        """Both halves are there. Only a loss between them hides that they can belong together."""
        connection, *both = self.pair()
        for message in both:
            for file, expected in ((2, "uncertain_without_a_reason"), (4, "uncertain")):
                found = self.judge(message, connection, "unresolved", gone=self.lost(file))
                self.assertEqual(found[0], expected)
            # A DNP3 frame says itself where it begins.
            row = dict(framing="candidate", gone=self.lost(2))
            found = self.judge(message, connection, "candidate", **row)
            self.assertEqual(found[0], "uncertain_without_a_reason")

    def test_nobody_answers(self):
        """Only the end of the connection says that no reply comes any more. If a file is missing
        until then, the packets behind it have to show that the station sent nothing in it."""
        none, right = "uncertain_without_a_reason", "right"
        maybe, false, other = "uncertain", "falsely_certain", "wrong_value"
        spoke, still = {}, dict(quiet=(4,))
        for name, lost, about, unresolved, unanswered, still_open in (
            ("nothing is lost", (), spoke, none, right, other),
            ("nothing is lost, and it goes on", (), dict(end=None), none, other, right),
            ("the station spoke in it", (4,), spoke, maybe, false, false),
            ("it spoke in it, and goes on", (4,), dict(end=None), maybe, false, false),
            ("it sent nothing in it", (4,), still, maybe, right, other),
            ("nothing in it, and it goes on", (4,), dict(end=None, **still), maybe, other, right),
            ("nobody spoke in it", (4,), dict(silent=(4,)), maybe, right, other),
            # Nobody has seen the station after that file, so nobody knows.
            (
                "nothing comes after it",
                (4, 5, 6, 7, 8),
                dict(quiet=range(4, 9)),
                maybe,
                false,
                false,
            ),
            ("only one of two", (4, 6), dict(quiet=(6,)), maybe, false, false),
            ("two quiet ones", (4, 6), dict(quiet=(4, 6)), maybe, right, other),
            # The request itself could be a copy of one that has its reply in the lost file. The
            # station was seen in between, or not.
            ("before the request", (2,), spoke, none, right, other),
            ("and it was not heard since", (2,), dict(heard=15), maybe, right, other),
            ("nor ever", (2,), dict(heard=None), maybe, right, other),
            ("before the connection", (1,), dict(heard=None), none, right, other),
            ("after the end", (9,), spoke, none, right, other),
        ):
            connection, asked, _ = self.pair(reply=False, **about)
            for word, expected in (
                ("unresolved", unresolved),
                ("unanswered", unanswered),
                ("open", still_open),
                ("answered", false),
                ("candidate", "wrong_partner"),
                ("answered_later", false),
            ):
                with self.subTest(name, word=word):
                    found = self.judge(asked, connection, word, gone=self.lost(*lost))
                    self.assertEqual(found[0], expected)

    def test_what_ends_a_connection(self):
        """One side can say that it sends no more, and still get a reply."""
        connection, asked, _ = self.pair(reply=False, end=None)
        for flags, ended in (([FIN, 0], None), ([0, FIN], None), ([0, RST], 7), ([RST, 0], 7)):
            files = connection.files | {7: connection.files[7]._replace(flags=flags)}
            this = connection._replace(files=files)
            with self.subTest(flags=flags):
                self.assertEqual(this.ended, ended)
                word = "open" if ended is None else "unanswered"
                self.assertEqual(self.judge(asked, this, word)[0], "right")
        # Each side says it for itself, and not at the same time.
        halves = {
            n: connection.files[n]._replace(flags=f) for n, f in ((4, [FIN, 0]), (6, [0, FIN]))
        }
        self.assertEqual(connection._replace(files=connection.files | halves).ended, 6)

    def test_half_a_pair_at_the_edge_of_a_lost_file(self):
        connection, _, told = self.pair()
        for word, expected in (
            ("unresolved", "uncertain"),
            ("asked_earlier", "falsely_certain"),
            ("no_request", "falsely_certain"),
            ("answered", "falsely_certain"),
            ("candidate", "wrong_partner"),
        ):
            with self.subTest(word):
                found = self.judge(told, connection, word, gone=self.lost(3))
                self.assertEqual(found[0], expected)

    def test_what_nobody_can_tell_apart(self):
        connection, asked, _ = self.pair(ambiguous=[45, 47])
        for word, row, expected in (
            ("ambiguous", {}, "ambiguous"),
            ("ambiguous", dict(association="none"), "wrong_value"),
            ("candidate", {}, "ambiguous"),
            ("candidate", dict(response_time_ns="47"), "ambiguous"),
            ("candidate", dict(response_time_ns="48"), "falsely_certain"),
            ("answered", {}, "falsely_certain"),
            ("unanswered", {}, "falsely_certain"),
            ("unresolved", {}, "uncertain_without_a_reason"),
            # The others can be missing before it or after it, but not after the end.
            ("unresolved", dict(gone=self.lost(4)), "uncertain"),
            ("unresolved", dict(gone=self.lost(6)), "uncertain"),
            ("unresolved", dict(gone=self.lost(2)), "uncertain"),
            ("unresolved", dict(gone=self.lost(9)), "uncertain_without_a_reason"),
        ):
            with self.subTest(word, row=row):
                self.assertEqual(self.judge(asked, connection, word, **row)[0], expected)

    def test_the_reason_of_a_doubt(self):
        """Only words that the program has for the missing half of this message."""
        connection, *both = self.pair()
        for message in both:
            mine, theirs = ("response", "request") if message.asks else ("request", "response")
            for reason, right in (
                ("transport_discontinuity", True),
                ("message_incomplete", True),
                (mine + "_may_lie_in_another_flow", True),
                (mine + "_may_lie_in_transport_loss", True),
                (mine + "_may_lie_in_unreadable_message", True),
                (mine + "_not_observed", True),
                (theirs + "_not_observed", False),
                (theirs + "_may_lie_in_another_flow", False),
                ("matched_by_order", False),
                ("nonsense", False),
                (None, False),
            ):
                with self.subTest(reason, asks=message.asks):
                    row = dict(pairing_reason=reason, gone=self.lost(4))
                    found = self.judge(message, connection, "unresolved", **row)
                    wrong = "wrong_value", "pairing_reason"
                    self.assertEqual(found, ("uncertain", None) if right else wrong)


if __name__ == "__main__":
    unittest.main()
