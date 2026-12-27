"""What the messages of DNP3 and IEC 104 say, against another decoder and against messages that
were made by hand."""

import json
import random
import struct
import unittest
from collections import Counter
from datetime import UTC, datetime
from fractions import Fraction
from hashlib import sha256

from scripts import tshark_points
from scripts.fixture_builder import dnp3_frame
from tools.desktop.investigation import point_predicate, semantic_search
from tools.desktop.investigation.common import Problem, canonical
from tools.schemas import Validator
from tools.tests import ROOT, stations, test_row_index
from tools.tests.captures import Plant, Site
from tools.tests.test_parts import small
from tools.tests.test_transaction_rows import stable

SEEDS = range(4)
RECORD = json.loads(tshark_points.RECORD.read_bytes())
SCHEMA = Validator(json.loads((ROOT / "docs/schemas/point-row.v2.schema.json").read_bytes()))
COVERAGE = Validator(
    json.loads((ROOT / "docs/schemas/search-coverage.v1.schema.json").read_bytes())
)
FIXTURES = ROOT / "tools/tests/fixtures"
SAMPLE = FIXTURES / "schema_samples/point-row.v2.json"


def rows(site, **request):
    """All rows of the points that a search finds."""
    found, cursor = [], {}
    while cursor is not None:
        page = site.search(relation="points", page_size=200, **request, **cursor)
        found += page["rows"]
        cursor = page["next_cursor"] and dict(cursor=page["next_cursor"])
    return found


# TShark's words for the marks of DNP3. It also says when a point is online.
MARKS = {
    "Offline": "offline",
    "Restart": "restart",
    "Comm Fail": "comm_lost",
    "Remote Force": "remote_forced",
    "Local Force": "local_forced",
    "Chatter Filter": "chatter_filter",
    "Roll-over": "rollover",
    "Discontinuity": "discontinuity",
    "Over-Range": "over_range",
    "Reference Check": "reference_error",
}


def same_number(row, told):
    """Whether TShark's text stands for the value. It writes 9 digits of a short float."""
    form, value = row["value_type"], row["value"]
    if form in ("float32", "float64"):
        size = ">f" if form == "float32" else ">d"
        return struct.pack(size, float(value)) == struct.pack(size, float(told))
    if form == "normalized":
        return abs(Fraction(value) - Fraction(told)) < Fraction(1, 10**8)
    if form == "boolean":
        return value == {"True": "1", "False": "0"}.get(told, told)
    if told.startswith("0x"):
        # The bytes of a bit string, of which the first one has the lowest bits.
        return int(value) == int.from_bytes(bytes.fromhex(told[2:]), "little")
    if row["type"] in ("g34v1", "g34v2"):
        # This number has no sign, but TShark reads one.
        return int(value) == int(told) % 2 ** (16 * int(row["type"][-1]))
    return value == told


def milliseconds(text):
    moment = datetime.fromisoformat(text) - datetime(1970, 1, 1, tzinfo=UTC)
    return str(round(moment.total_seconds() * 1000))


class Reference(unittest.TestCase):
    """TShark read the same captures. `scripts.tshark_points` made the record of that."""

    def read(self, protocol):
        raw = tshark_points.capture(protocol)
        self.assertEqual(sha256(raw).hexdigest(), RECORD[f"{protocol}_capture_sha256"])
        site = Site(self, {("x.pcap", "local"): raw})
        found = {}
        for row in rows(site):
            self.assertEqual((SCHEMA.errors(row), row["protocol"]), ([], protocol))
            if row["item"] == "point":
                place = int(row["frame"]), row["type"], row["point"]
                self.assertNotIn(place, found)
                found[place] = row
        return found

    def test_every_kind_of_dnp3(self):
        found, base = self.read("dnp3"), None
        for told in RECORD["dnp3"]:
            with self.subTest(told=told):
                if told["type"] in ("g50v1", "g51v1") and told["point"] == 0:
                    # A time without a number of its own, for which TShark shows 0.
                    told = dict(told, point=None)
                row = found.pop((told["frame"], told["type"], told["point"]))
                if row["kind"] == "time" and told["value"] is not None:
                    delay = dict(name="time_delay", value=int(told["value"]))
                    self.assertEqual((row["value"], row["details"]), (None, [delay]))
                elif row["type"] == "g80v1":
                    pass  # TShark shows one bit of an octet for all eight.
                elif told["value"] is not None:
                    self.assertTrue(same_number(row, told["value"]), row["value"])
                else:
                    self.assertIn(row["kind"], ("time", "octets"))
                marks = told["quality"] and [MARKS[m] for m in told["quality"] if m != "Online"]
                quality = row["quality"]
                if row["kind"] == "analog_output":
                    # TShark has no name for these two marks of an output.
                    quality = [m for m in quality if m not in ("over_range", "reference_error")]
                self.assertEqual(quality, marks)
                if row["role"] == "response":
                    # TShark leaves out the highest bit, which has no meaning.
                    status = row["command_status"]
                    self.assertEqual(None if status is None else str(status & 127), told["status"])
                when, basis = row["device_time"], None
                if told["time"]:
                    basis = "utc_ms"
                    self.assertEqual(when["value"], milliseconds(told["time"]))
                    if row["type"] == "g51v1":
                        base = int(when["value"])
                elif told["after"]:
                    basis = "common_time_ms"
                    after = Fraction(told["after"]) * 1000
                    self.assertEqual(int(when["value"]), base + after)
                elif told["type"] == "g50v4":
                    basis = when["basis"]  # TShark does not know this object.
                self.assertEqual(when and when["basis"], basis)
        self.assertEqual(list(found), [])

    def test_every_kind_of_iec_104(self):
        found = self.read("iec104")
        for told in RECORD["iec104"]:
            with self.subTest(told=told):
                row = found.pop((told["frame"], told["type"], told["point"]))
                if told["value"] is None:
                    self.assertIsNone(row["value"])
                else:
                    self.assertTrue(same_number(row, told["value"]), row["value"])
                self.assertEqual(
                    [row[k] for k in ("function", "station", "partner")],
                    [told[k] for k in ("cause", "station", "partner")],
                )
                self.assertEqual(row["quality"], told["quality"])
                select = dict(name="select", value=True) in row["details"]
                self.assertEqual(select or row["operation"] == "select", bool(told["select"]))
                self.assertEqual(select, bool(told["select"]) and row["role"] == "response")
                self.clock(row["device_time"], told)
        # TShark shows these types as bytes, or not at all.
        self.assertEqual(
            sorted({kind for _, kind, _ in found}, key=int),
            ["17", "18", "19", "20", "38", "39", "40", "102", "104", "106", "113"],
        )

    def clock(self, time, told):
        if told["time"] is None:
            return self.assertIsNone(time)
        ms, minute, *date = told["time"]
        text = f"{minute:02}:{ms // 1000:02}.{ms % 1000:03}"
        if date:
            hour, day, month, year = date
            text = f"20{year}-{month:02}-{day:02}T{hour:02}:{text}"
        basis = "station_clock" if date else "minute_of_hour"
        self.assertEqual((time["basis"], time["invalid"]), (basis, told["invalid"]))
        # Random bytes are not always a time.
        self.assertEqual(time["value"], text if ms < 60000 and minute < 60 else None)


def talk(service, *messages, **options):
    """A connection of messages from the control center, side 0, and the station, side 1."""
    built = Plant().connect("a", service=service, **options)
    for n, (side, message) in enumerate(messages):
        built.at(1 + n)
        for at in range(0, len(message), 1400):
            built.send("a", side, message[at : at + 1400])
    return built.close("a")


def said(row, *names):
    return tuple(row[name] for name in names)


WAYS = ("bit", "cut", "noise", "lost")
PLACE = ("role", "type", "kind", "operation", "item", "point", "last_point")
VALUE = ("value", "value_type", "quality")
READ = stations.dnp3(1, stations.EVERYTHING, sequence=1)
DNP3 = (
    (0, READ),
    (
        1,
        stations.dnp3(
            129,
            stations.points(1, 2, 0, b"\x81", b"\x05")
            + stations.points(30, 5, 7, b"\1" + struct.pack("<f", 1.1))
            + stations.points(20, 1, 3, b"\x21" + struct.pack("<I", 4_000_000_000)),
            sequence=1,
            iin=0x8000,
        ),
    ),
    (0, stations.dnp3(3, stations.crob(5, 3), sequence=2)),
    (1, stations.dnp3(129, stations.crob(5, 3), sequence=2)),
    (0, stations.dnp3(4, stations.crob(5, 3), sequence=3)),
    (1, stations.dnp3(129, stations.crob(5, 3, 4), sequence=3)),
    (0, stations.dnp3(1, bytes((30, 0, 0, 2, 9)), sequence=4)),
    (1, stations.dnp3(129, sequence=4, iin=0x0200)),
    (0, stations.dnp3(6, stations.crob(6, 0x41), sequence=5)),
    (1, stations.dnp3(130, stations.points(2, 1, 8, b"\x81"), sequence=0)),
    (0, stations.dnp3(1, bytes((30, 0, 6)), sequence=6)),
)
CROB = "g12v1", "binary_command"
DNP3_ROWS = [
    ("request", "g60v2", "class", "read", "range", None, None),
    ("request", "g60v3", "class", "read", "range", None, None),
    ("request", "g60v4", "class", "read", "range", None, None),
    ("request", "g60v1", "class", "read", "range", None, None),
    ("response", "g1v2", "binary_input", "report", "point", 0, 0),
    ("response", "g1v2", "binary_input", "report", "point", 1, 1),
    ("response", "g30v5", "analog_input", "report", "point", 7, 7),
    ("response", "g20v1", "counter", "report", "point", 3, 3),
    ("request", *CROB, "select", "point", 5, 5),
    ("response", *CROB, "answer", "point", 5, 5),
    ("request", *CROB, "command", "point", 5, 5),
    ("response", *CROB, "answer", "point", 5, 5),
    ("request", "g30v0", "analog_input", "read", "range", 2, 9),
    ("response", None, "message", "answer", "message", None, None),
    ("request", *CROB, "command", "point", 6, 6),
    ("response", "g2v1", "binary_input", "report", "point", 8, 8),
    ("request", "g30v0", "analog_input", "read", "range", None, None),
]
DNP3_VALUES = {
    4: ("1", "boolean", []),
    5: ("0", "boolean", ["comm_lost"]),
    6: ("1.1", "float32", []),
    7: ("4000000000", "unsigned", ["rollover"]),
    **{n: ("3", "control_code", None) for n in (8, 9, 10, 11)},
    14: ("65", "control_code", None),
    15: ("1", "boolean", []),
}
VERIFIED = "answered", "verified"
DNP3_OUTCOMES = [
    *[VERIFIED] * 10,
    *[("rejected", "verified")] * 4,
    ("no_response_expected", "none"),
    ("reported", "none"),
    ("unanswered", "none"),
]


def reports(kind, *objects, cause=3, **options):
    """What an IEC 104 station tells by itself."""
    body = b"".join(objects)
    return lambda n: stations.iec104(n, 0, kind, cause, body, count=len(objects), **options)


# Types that TShark does not read, with what one object of them says.
UNREAD_BY_TSHARK = (
    (17, b"\x82\x10\x27\x34\x12\5", ("protection", "2", "unsigned", ["invalid"])),
    (18, b"\x05\x90\x10\x27\x34\x12\5", ("protection", "5", "unsigned", ["blocked", "invalid"])),
    (19, b"\x06\x40\x10\x27\x34\x12\5", ("protection", "6", "unsigned", ["not_topical"])),
    (20, b"\x01\x80\0\0\x20", ("binary_input", "32769", "unsigned", ["substituted"])),
    (38, b"\x01\x10\x27" + stations.cp56(1, 2, 3, 4, 5, 26), ("protection", "1", "unsigned", [])),
)


class HandMade(unittest.TestCase):
    """Conversations in which it is known what each message says."""

    def rows(self, built, **request):
        site = Site(self, {("x.pcap", "local"): built})
        found = rows(site, order="time", **request)
        # The evidence gives the same rows as the native program.
        test_row_index.Rows.compare(self, site)
        for row in found:
            self.assertEqual(SCHEMA.errors(row), [])
        return found

    def test_what_dnp3_stations_and_centers_say(self):
        found = self.rows(talk(stations.DNP3, *DNP3))
        self.assertEqual([said(row, *PLACE) for row in found], DNP3_ROWS)
        nothing = (None, None, None)
        for n, row in enumerate(found):
            with self.subTest(n=n):
                self.assertEqual(said(row, *VALUE), DNP3_VALUES.get(n, nothing))
                self.assertEqual(said(row, "outcome", "association"), DNP3_OUTCOMES[n])
                self.assertEqual(said(row, "station", "partner"), (10, 1))
        # A request has the status that the station gave to the same point.
        self.assertEqual([row["command_status"] for row in found[8:12]], [0, 0, 4, 4])
        self.assertIsNone(found[14]["command_status"])
        self.assertEqual({row["iin"] for row in found[4:8]}, {0x8000})
        self.assertEqual((found[13]["iin"], found[0]["iin"]), (0x0200, None))
        # The answer to a read says when the station answered.
        times = [said(row, "request_time_ns", "response_time_ns") for row in found[:8]]
        self.assertEqual(len(set(times)), 1)
        self.assertLess(int(times[0][0]), int(times[0][1]))

    def test_a_point_that_a_command_names_twice(self):
        both = lambda *states: b"".join(stations.crob(5, 3, state) for state in states)  # noqa: E731
        yes, no, open_ = ("answered", 0), ("rejected", 4), ("unresolved", None)
        for asked, told, expected in (
            (2, (4, 4), [no, no]),
            # Each command has its own answer, in the same order.
            (2, (0, 4), [yes, no]),
            (2, (4, 0), [no, yes]),
            # One answer for both, or two for one.
            (2, (4,), [no, no]),
            (2, (0,), [yes, yes]),
            (1, (4, 4), [no]),
            (3, (4, 4), [no] * 3),
            # Nobody can say which of the commands it was.
            (1, (0, 4), [open_]),
            (3, (0, 4), [open_] * 3),
            (2, (), [("answered", None)] * 2),
        ):
            messages = [(0, stations.dnp3(5, both(*[0] * asked), sequence=1))]
            messages.append((1, stations.dnp3(129, both(*told), sequence=1)))
            with self.subTest(asked=asked, told=told):
                found = self.rows(talk(stations.DNP3, *messages), where=dict(role="request"))
                self.assertEqual([said(r, "outcome", "command_status") for r in found], expected)

    def test_a_value_beside_an_error_is_not_refused(self):
        asked = stations.EVERYTHING + bytes((30, 5, 0x17, 1, 99))
        value = stations.points(30, 2, 4, b"\1\7\0")
        for function, objects, told, expected in (
            (1, asked, value, ["rejected"] * 5 + ["answered"]),
            (1, asked, b"", ["rejected"] * 6),
            (5, stations.crob(5, 3), stations.crob(5, 3), ["rejected"] * 2),
        ):
            messages = [(0, stations.dnp3(function, objects, sequence=1))]
            messages.append((1, stations.dnp3(129, told, sequence=1, iin=0x0200)))
            with self.subTest(function=function, told=told):
                found = self.rows(talk(stations.DNP3, *messages))
                self.assertEqual([row["outcome"] for row in found], expected)

    def test_a_zero_can_have_a_sign(self):
        for form, short in ((">f", (30, 5)), (">d", (30, 6))):
            for number, text in ((0.0, "0"), (-0.0, "-0")):
                value = stations.points(*short, 1, b"\1" + struct.pack(form, number)[::-1])
                (row,) = self.rows(talk(stations.DNP3, (1, stations.dnp3(129, value))))
                self.assertEqual(row["value"], text)
                self.assertIs(point_predicate.compile_query(dict(value=0))(row), True)

    def test_the_sample_of_the_schema(self):
        site = Site(self, {("a.pcap", "local"): talk(stations.DNP3, *DNP3)})
        snapshot, inputs = site.workspace.repo.open_snapshot(site.workspace.repo.load(), site.pin)
        (data,) = inputs.values()
        (session,) = semantic_search.sessions(data)
        folder = site.root / "stable"
        made = stable(site.workspace, snapshot, data, session, folder)["points"]
        (row,) = [row for row in made if row["value"] == "1.1"]
        self.assertEqual(SAMPLE.read_bytes(), canonical(row) + b"\n")
        self.assertEqual(SCHEMA.errors(row), [])

    def test_another_port_changes_nothing_that_is_said(self):
        usual = self.rows(talk(stations.DNP3, *DNP3))
        other = self.rows(talk(4000, *DNP3))
        names = (*PLACE, *VALUE, "outcome", "association", "station", "partner")
        self.assertEqual([said(r, *names) for r in other], [said(r, *names) for r in usual])

    def test_what_iec_104_stations_and_centers_say(self):
        one, two = stations.at(5), stations.at(700)
        built = talk(
            stations.IEC104,
            (0, stations.control(0x07)),
            (1, stations.control(0x0B)),
            (0, stations.iec104(0, 0, 100, 6, stations.at(0) + b"\x14", station=9, origin=3)),
            (1, stations.iec104(0, 1, 100, 7, stations.at(0) + b"\x14", station=9, origin=3)),
            (1, stations.iec104(1, 1, 1, 20, one + b"\1\0\x81", station=9, count=3, sequence=True)),
            (1, stations.iec104(2, 1, 9, 3, two + struct.pack("<hB", -16384, 0x10), station=9)),
            (0, stations.acknowledge(3)),
            (0, stations.iec104(1, 3, 45, 6, one + b"\x81", station=9)),
            (1, stations.iec104(3, 2, 45, 7, one + b"\x81", station=9)),
            (0, stations.iec104(2, 4, 45, 6, one + b"\x01", station=9)),
            (1, stations.iec104(4, 3, 45, 0x47, one + b"\x01", station=9)),
            (0, stations.iec104(3, 5, 50, 6, two + struct.pack("<fB", 1e10, 0x80), station=9)),
            (0, stations.iec104(4, 5, 50, 8, two + struct.pack("<fB", 1e10, 0), station=9)),
            (1, stations.iec104(5, 5, 100, 10, stations.at(0) + b"\x14", station=9)),
        )
        single, float32 = ("45", "binary_command"), ("50", "analog_command")
        self.assertEqual(
            [said(row, *PLACE[:4], "point", *VALUE, "outcome") for row in self.rows(built)],
            [
                ("request", "U", "link", "other", None, None, None, None, "answered"),
                ("response", "U", "link", "answer", None, None, None, None, "answered"),
                ("request", "100", "interrogation", "read", 0, None, None, None, "answered"),
                ("response", "100", "interrogation", "answer", 0, None, None, None, "answered"),
                ("response", "1", "binary_input", "report", 5, "1", "boolean", [], "reported"),
                ("response", "1", "binary_input", "report", 6, "0", "boolean", [], "reported"),
                *[
                    (
                        "response",
                        "1",
                        "binary_input",
                        "report",
                        7,
                        "1",
                        "boolean",
                        ["invalid"],
                        "reported",
                    )
                ],
                *[
                    (
                        "response",
                        "9",
                        "analog_input",
                        "report",
                        700,
                        "-0.5",
                        "normalized",
                        ["blocked"],
                        "reported",
                    )
                ],
                ("request", *single, "select", 5, "1", "boolean", None, "answered"),
                ("response", *single, "answer", 5, "1", "boolean", None, "answered"),
                ("request", *single, "command", 5, "1", "boolean", None, "rejected"),
                ("response", *single, "answer", 5, "1", "boolean", None, "rejected"),
                ("request", *float32, "select", 700, "10000000000", "float32", None, "unanswered"),
                ("request", *float32, "cancel", 700, "10000000000", "float32", None, "unanswered"),
                ("response", "100", "interrogation", "answer", 0, None, None, None, "reported"),
            ],
        )

    def test_types_that_the_other_decoder_does_not_read(self):
        messages = [(0, stations.control(0x07)), (1, stations.control(0x0B))]
        for n, (kind, value, _) in enumerate(UNREAD_BY_TSHARK):
            messages.append((1, reports(kind, stations.at(5) + value)(n)))
        found = self.rows(talk(stations.IEC104, *messages))[2:]
        for row, (kind, _, expected) in zip(found, UNREAD_BY_TSHARK, strict=True):
            with self.subTest(kind=kind):
                self.assertEqual((row["type"], said(row, "kind", *VALUE)), (str(kind), expected))


class Conditions(unittest.TestCase):
    """What a condition means for a row that has or lacks the member."""

    def setUp(self):
        self.row = json.loads(SAMPLE.read_bytes())

    def check(self, answers, **changes):
        row = self.row | changes
        for where, expected in answers:
            with self.subTest(where=where, **changes):
                self.assertIs(point_predicate.compile_query(where)(row), expected)

    def test_values_are_compared_exactly(self):
        long = "0." + "0" * 40 + "1"
        self.check(
            [
                (dict(value="1.1"), True),
                (dict(value=1.1), True),
                (dict(value_gt="1.09999999999999999999"), True),
                (dict(value_lt=2), True),
                (dict(value_ge=1), True),
                (dict(value_ne="1.10"), False),
            ]
        )
        self.check([(dict(value=long), True), (dict(value_gt=0), True)], value=long)
        self.check([(dict(value="18446744073709551615"), True)], value="18446744073709551615")

    def test_a_row_that_lacks_what_is_asked_for(self):
        # A request has no value, so no condition on one finds it, and that is certain.
        lacking = dict(value=None, value_type=None, quality=None, point=None, last_point=None)
        self.check(
            [
                (dict(value=1), False),
                (dict(value_ne=1), False),
                (dict(quality="invalid"), False),
                (dict(quality_ne="invalid"), False),
                (dict(flagged=False), False),
                (dict(covers=7), False),
                (dict(point_ne=7), False),
                (dict(device_time_basis="utc_ms"), False),
                ({"not": dict(value=1)}, True),
            ],
            **lacking,
        )
        # Bits that stand for no number, and a packet without a time, leave the answer open.
        self.check([(dict(value_gt=1), None), (dict(value_ne=1), None)], value=None)
        self.check([(dict(time_ns_gt="5"), None)], time_ns=None)

    def test_marks_and_indications(self):
        self.check(
            [
                (dict(flagged=True), False),
                (dict(quality="comm_lost"), False),
                (dict(quality_ne="comm_lost"), True),
                (dict(indication="configuration_corrupt"), False),
                (dict(indication="device_restart"), False),
            ]
        )
        self.check(
            [
                (dict(flagged=True), True),
                (dict(quality="comm_lost"), True),
                (dict(indication="device_restart"), True),
                (dict(indication="class_1_events"), True),
                (dict(indication="all_stations"), False),
            ],
            quality=["offline", "comm_lost"],
            iin=0x0082,
        )

    def test_ends_and_scope(self):
        client, server = "192.0.2.1", "192.0.2.2"
        self.check(
            [
                (dict(source=server, source_port=20000), True),
                (dict(source=client), False),
                (dict(endpoint=client), True),
                (dict(endpoint_ne=client), False),
                (dict(endpoint="192.0.2.3"), False),
                (dict(vlans=[]), True),
                (dict(vlan=5), False),
                (dict(capture_point="local"), True),
            ]
        )

    def test_conditions_that_have_no_meaning_here(self):
        for where in (
            dict(address=1),
            dict(unit_id=1),
            dict(value="abc"),
            dict(value=True),
            dict(value=float("nan")),
            dict(station=65536),
            dict(function=256),
            dict(kind="holding_register"),
            dict(kind_gt="counter"),
            dict(covers_gt=1),
            dict(quality="bad"),
            dict(quality=["invalid"]),
            dict(type="g1"),
            dict(flagged=1),
            dict(time_ns=5),
            dict(source="example.org"),
            dict(map_value_gt=1),
        ):
            with self.subTest(where=where), self.assertRaises(Problem):
                point_predicate.compile_query(where)

    def test_the_words_of_the_schema_and_of_the_conditions_are_the_same(self):
        schema = json.loads((ROOT / "docs/schemas/point-row.v2.schema.json").read_bytes())
        for name in ("protocol", "role", "item", "kind", "operation", "outcome", "association"):
            words = schema["properties"][name]["enum"]
            self.assertCountEqual(words, point_predicate.ENUM[name], name)
        (words,) = [e["items"]["enum"] for e in schema["properties"]["quality"]["anyOf"][:1]]
        self.assertCountEqual(words, point_predicate.ENUM["quality"])


class Rows(unittest.TestCase):
    """The native program makes the rows that the evidence gives. See `test_row_index`."""

    def compare(self, built):
        site = Site(self, {("x.pcap", "local"): built})
        site.search("available", relation="points")
        found = test_row_index.Rows.compare(self, site)
        for row in rows(site):
            self.assertEqual(SCHEMA.errors(row), [])
        return found

    def test_connections_with_everything_wrong(self):
        for seed in SEEDS:
            with self.subTest(seed=seed):
                self.assertGreater(self.compare(stations.wild(random.Random(seed))), 200)

    def test_connections_in_parts(self):
        with small(40):
            self.assertGreater(self.compare(stations.wild(random.Random(9))), 200)

    def test_a_reply_in_a_later_part(self):
        """The request is not called unanswered."""
        ask, tell = stations.points(30, 2, 7, b"\1\2\0"), stations.at(5) + b"\1"
        one = Plant().connect("a", service=stations.DNP3)
        two = Plant().connect("a", service=stations.IEC104)
        for n in range(70):
            sequence = 15 if n in (0, 69) else n % 14
            if n < 69:
                one.at(1 + n).send("a", 0, stations.dnp3(1, stations.EVERYTHING, sequence=sequence))
            if n:
                one.at(1.5 + n).send("a", 1, stations.dnp3(129, ask, sequence=sequence))
            report = stations.at(7) + struct.pack("<fB", n, 0)
            two.at(1 + n)
            if n == 0:
                two.send("a", 0, stations.iec104(0, 0, 45, 6, tell))
            message = (45, 7, tell) if n == 69 else (13, 3, report)
            two.send("a", 1, stations.iec104(n, 1, *message))
        for built, where in ((one, dict(sequence=15)), (two, dict(type="45"))):
            with self.subTest(where=where), small(20):
                self.compare(built)
                found = rows(Site(self, {("a.pcap", "x"): built}), where=where)
                *asked, answer = [row["outcome"] for row in found]
                self.assertEqual(set(asked), {"answered_later"})
                self.assertIn(answer, ("asked_earlier", "answered"))

    def test_a_point_with_both_zeros(self):
        """Both are the lowest and the highest value. The first one counts."""
        for numbers in ((0.0, -0.0), (-0.0, 0.0), (0.0, -0.0, 1.5), (-0.0, 0.0, -1.5)):
            values = [struct.pack("<f", number) for number in numbers]
            dnp3 = [
                (1, stations.dnp3(129, stations.points(30, 5, 1, b"\1" + value), sequence=n))
                for n, value in enumerate(values)
            ]
            iec104 = [
                (1, stations.iec104(n, 0, 13, 3, stations.at(1) + value + b"\0"))
                for n, value in enumerate(values)
            ]
            for port, messages in ((stations.DNP3, dnp3), (stations.IEC104, iec104)):
                with self.subTest(numbers=numbers, port=port):
                    self.assertEqual(self.compare(talk(port, *messages)), len(numbers))

    def test_every_kind(self):
        for protocol in tshark_points.CAPTURES:
            self.assertGreater(self.compare(tshark_points.capture(protocol)), 150)


class Searches(unittest.TestCase):
    def test_conditions_on_both_protocols(self):
        ask = stations.dnp3(4, stations.crob(5, 3), sequence=3)
        told = [reports(13, stations.at(7) + struct.pack("<fB", n, 0))(n) for n in range(5)]
        captures = {
            ("a.pcap", "roof"): talk(stations.DNP3, *DNP3),
            ("b.pcap", "roof"): talk(stations.IEC104, *((1, message) for message in told)),
            ("c.pcap", "roof"): talk(stations.DNP3, (0, ask), client="192.0.2.9"),
        }
        site = Site(self, captures)
        for where, count in (
            ({}, 23),
            (dict(protocol="iec104"), 5),
            (dict(value_gt="2.5"), 9),
            (dict(value_gt="2.5", value_type_ne="control_code"), 3),
            (dict(value_gt="2.5", type="13"), 2),
            (dict(protocol="iec104", value_ne=3), 4),
            (dict(point=7, station=1), 5),
            (dict(point=7), 6),
            # A request for a range of points covers them.
            (dict(covers=7), 7),
            (dict(covers=1), 1),
            (dict(kind="binary_command", operation="command"), 3),
            (dict(outcome="rejected", role="request"), 2),
            (dict(quality="comm_lost"), 1),
            (dict(indication="object_unknown"), 1),
            (dict(endpoint="192.0.2.9"), 1),
            (dict(source="192.0.2.9", destination_port=stations.DNP3), 1),
            ({"not": dict(protocol="dnp3")}, 5),
        ):
            with self.subTest(where=where):
                page = site.search(relation="points", where=where)
                self.assertEqual((page["counts"]["matched"], page["coverage"]), (count, "complete"))
        # A search for Modbus does not count them as Modbus, and the other way round.
        page = site.search()
        self.assertEqual((page["rows"], page["coverage"]), ([], "complete"))

    def test_searches_the_desktop_form_sends_find_what_they_describe(self):
        """desktop/web/point-search.test.mjs checks that the form sends these searches."""
        built = Plant().connect("dnp3", service=stations.DNP3)
        built.connect("iec104", service=stations.IEC104, server="192.0.2.9")
        value = stations.at(700) + struct.pack("<hB", -16384, 0x10)
        select, command = (stations.at(5) + bytes((state,)) for state in (0x81, 1))
        iec104 = (
            (0, stations.control(0x07)),
            (1, stations.control(0x0B)),
            (1, stations.iec104(0, 0, 9, 3, value, station=9)),
            (0, stations.iec104(0, 1, 45, 6, select, station=9)),
            (1, stations.iec104(1, 1, 45, 7, select, station=9)),
            (0, stations.iec104(1, 2, 45, 6, command, station=9)),
            (1, stations.iec104(2, 2, 45, 0x47, command, station=9)),
        )
        for n, (side, message) in enumerate(DNP3):
            built.at(1 + n / 2).send("dnp3", side, message)
        for n, (side, message) in enumerate(iec104):
            built.at(1.1 + n).send("iec104", side, message)
        site = Site(self, {("x.pcap", "local"): built.close("dnp3").close("iec104")})
        site.search()
        for case in json.loads((FIXTURES / "point_search_queries.json").read_bytes())["searches"]:
            with self.subTest(case["form"]):
                page = site.search("available", order="time", **case["sent"])
                self.assertEqual([int(row["frame"]) for row in page["rows"]], case["frames"])

    def test_a_row_opens_its_evidence_and_goes_into_a_case(self):
        site = Site(self, {("a.pcap", "roof"): talk(stations.DNP3, *DNP3)})
        (row,) = site.search(relation="points", where=dict(value="1.1"))["rows"]
        place = dict(snapshot=site.pin, key=row["analysis_key"], bundle_sha256=row["bundle_sha256"])
        opened = site.call("open-job", place)
        (bundle,) = opened["bundles"]
        self.assertEqual(bundle["bundle_sha256"], row["bundle_sha256"])
        (field,) = [item for item in bundle["fields"] if item["reference"] == row["reference"]]
        self.assertEqual(field["value"], struct.pack(">f", 1.1).hex())
        references = {item["sha256"] for item in bundle["references"]}
        for name in ("", "station_", "function_", "request_", "response_"):
            self.assertIn(row[name + "reference"], references)
        (data,) = site.workspace.repo.load()["inputs"]
        chosen = dict(
            link=dict(snapshot=site.pin, input=data, session=row["session"]),
            analysis_key=row["analysis_key"],
            bundle_sha256=row["bundle_sha256"],
        )
        case = dict(snapshot=site.pin, selections=[chosen], include_raw_bytes=True)
        made = site.call("case-export", case)
        other = Site(self, {})
        raw = (site.workspace.repo.path.parent / made["file"]).read_bytes()
        (other.sources / "case.zip").write_bytes(raw)
        received = other.call(
            "case-import",
            dict(path="case.zip", expected_manifest_sha256=made["manifest_sha256"]),
        )
        self.assertEqual(received["manifest"], "expected_digest_matched")

    def test_a_wrong_row_does_not_open(self):
        def wrong(found):
            for row in found.projection["points"]:
                row["station"] += 1

        site = Site(self, {("a.pcap", "roof"): talk(stations.DNP3, *DNP3)})
        with test_row_index.telling(wrong):
            row = site.search(relation="points")["rows"][0]
        for more in ({}, dict(bundle_sha256=row["bundle_sha256"])):
            with self.assertRaises(Problem) as caught:
                site.call("open-job", dict(snapshot=site.pin, key=row["analysis_key"], **more))
            self.assertEqual(caught.exception.code, "reproduction_mismatch")

    def test_a_row_whose_ends_do_not_meet_a_condition_can_be_between_them(self):
        for op, first, found in (
            ("eq", 3, {True, False}),
            ("ne", 3, {True, False}),
            ("eq", 6, {False}),
            ("ne", 6, {True}),
        ):
            with self.subTest(op=op, first=first):
                options = point_predicate._options("point", op, 5)
                self.assertEqual(options({}, dict(point=(first, 7, False))), found)

    def test_what_nobody_could_read_makes_a_search_incomplete(self):
        good = stations.points(30, 2, 0, b"\1\7\0")
        unknown = bytes((200, 1, 0, 0, 0)) + b"abc"
        for objects, reasons in (
            (good, []),
            (good + unknown, ["dnp3_group_variation_outside_subset"]),
        ):
            answer = stations.dnp3(129, objects, sequence=1)
            site = Site(self, {("a.pcap", "x"): talk(stations.DNP3, (0, READ), (1, answer))})
            page = site.search(relation="points", where=dict(kind="analog_input"))
            self.assertEqual((page["counts"]["matched"], page["reasons"]), (1, reasons))
            self.assertEqual(page["coverage"], "incomplete" if reasons else "complete")
            # That says nothing about Modbus.
            self.assertEqual(site.search()["coverage"], "complete")

    def test_a_message_that_ends_too_early_or_never_makes_a_search_incomplete(self):
        def told(*objects, **options):
            return stations.frames(stations.fragment(129, *objects, **options), asking=False)

        one, two = (stations.points(30, 2, n, b"\1\7\0") for n in range(2))
        first = told(one, sequence=1, final=False)
        middle = told(two, sequence=2, first=False, final=False)
        long = stations.dnp3(129, stations.points(30, 2, 0, *[b"\1\7\0"] * 150), sequence=1)
        # A state of the link that both sides ask for and tell belongs to no message.
        ask, tell = (
            dnp3_frame(b"", 1 + 9 * n, 10 - 9 * n, code) for n, code in ((0, 0xC9), (1, 11))
        )
        command = stations.iec104(0, 0, 45, 6, stations.at(5) + b"\1")
        promised = command[:7] + bytes((5,)) + command[8:]
        other = stations.iec104(1, 0, 45, 6, stations.at(6) + b"\1")
        held = bytes((0x68, command[1] + len(other))) + command[2:] + other
        dnp3, iec104 = stations.DNP3, stations.IEC104
        for service, messages, reasons in (
            (dnp3, ((0, READ), (1, first), (1, told(two, sequence=2, first=False))), []),
            (dnp3, ((0, READ), (1, first)), ["dnp3_workflow_requires_complete_message"]),
            (dnp3, ((0, READ), (1, first), (1, middle)), ["application_fragments_missing"]),
            (dnp3, ((0, READ), (1, long[:292])), ["no_framed_message"]),
            (dnp3, ((0, ask), (1, tell), (0, READ)), []),
            (dnp3, ((0, ask), (1, tell)), []),
            (iec104, ((0, command), (0, other)), []),
            (iec104, ((0, promised),), ["asdu_address"]),
            (iec104, ((0, held),), ["no_framed_message"]),
        ):
            site = Site(self, {("a.pcap", "x"): talk(service, *messages)})
            page = site.search(relation="points")
            with self.subTest(reasons=reasons, messages=len(messages)):
                self.assertEqual(page["reasons"], reasons)
                self.assertEqual(page["coverage"], "incomplete" if reasons else "complete")

    def test_a_search_that_says_it_is_complete_has_every_point(self):
        """One message of each connection is damaged in a way that the protocol can show."""
        names = ("role", "station", *PLACE[1:], "function", *VALUE, "device_time", "details")
        shown = {}
        for seed in range(36):
            rng = random.Random(seed)
            dnp3 = seed % 2 == 0
            messages = list(DNP3) if dnp3 else self.commands_and_reports(rng)
            service = stations.DNP3 if dnp3 else stations.IEC104
            n = rng.randrange(len(messages))
            way = WAYS[seed // 2 % 4]
            found = {}
            for damaged in (False, True):
                built = Plant().connect("a", service=service)
                for i, (side, raw) in enumerate(messages):
                    here = damaged and i == n
                    if here and way != "lost":
                        raw = self.damage(rng, raw, way, dnp3)
                    built.at(1 + i).send("a", side, raw, lost=here and way == "lost")
                site = Site(self, {("x.pcap", "l"): built.close("a")})
                told = [str(said(row, *names)) for row in rows(site)]
                found[damaged] = site.search(relation="points")["coverage"], Counter(told)
            (whole, sent), (claimed, got) = found[False], found[True]
            with self.subTest(seed=seed, way=way):
                self.assertEqual(whole, "complete")
                if claimed == "complete":
                    self.assertEqual(sent - got, Counter())
                shown[way, claimed] = shown.get((way, claimed), 0) + 1
        # Bits of an IEC 104 message can change without a trace, but not those chosen here.
        self.assertEqual({way for way, claimed in shown if claimed == "incomplete"}, {*WAYS})

    @staticmethod
    def commands_and_reports(rng):
        messages = [(0, stations.control(0x07)), (1, stations.control(0x0B))]
        for n in range(6):
            value = stations.at(n) + struct.pack("<fB", rng.random(), 0)
            messages.append((1, reports(13, value, stations.at(n + 9) + value[3:])(2 * n)))
            command = stations.at(n) + b"\1"
            messages.append((0, stations.iec104(n, 2 * n + 1, 45, 6, command)))
            messages.append((1, stations.iec104(2 * n + 1, n + 1, 45, 7, command)))
        return messages

    @staticmethod
    def damage(rng, raw, way, dnp3):
        if way == "bit":
            # DNP3 has check sums. In IEC 104 only its form shows that something is wrong: the
            # first byte, the length and how many objects there are.
            place = rng.randrange(len(raw)) if dnp3 else rng.choice([0, 1, 7][: len(raw) // 4])
            bit = rng.randrange(7)
            return raw[:place] + bytes((raw[place] ^ 1 << bit,)) + raw[place + 1 :]
        if way == "cut":
            place = rng.randrange(1, len(raw))
            return rng.choice([raw[:place], raw[place:]])
        noise = rng.randbytes(rng.randrange(1, 20))
        return rng.choice([noise + raw, raw + noise])

    def test_a_message_with_more_values_than_evidence_can_hold(self):
        for count, whole in ((1000, True), (2000, False)):
            values = b"".join(struct.pack("<h", n) for n in range(count))
            objects = bytes((30, 4, 1)) + struct.pack("<HH", 0, count - 1) + values
            answer = stations.dnp3(129, objects, sequence=1)
            site = Site(self, {("a.pcap", "x"): talk(stations.DNP3, (0, READ), (1, answer))})
            found = rows(site, where=dict(kind="analog_input"))
            self.assertEqual([row["value"] for row in found], list(map(str, range(len(found)))))
            page = site.search(relation="points")
            with self.subTest(count=count):
                if whole:
                    self.assertEqual((len(found), page["reasons"]), (count, []))
                else:
                    self.assertGreater(len(found), 1000)
                    self.assertEqual(page["reasons"], ["evidence_references"])

    def test_a_connection_in_parts_has_every_point_once(self):
        built = Plant()
        for name, service, write in (
            ("a", stations.DNP3, stations.wild_dnp3),
            ("b", stations.IEC104, stations.wild_iec104),
        ):
            write(random.Random(1), built.connect(name, service=service), name, 150, 0)
        captures = {("a.pcap", "x"): built.close("a").close("b")}

        def places():
            return Counter(
                (row["frame"], row["offset"], row["kind"], row["point"], row["value"])
                for row in rows(Site(self, captures))
            )

        whole = places()
        self.assertGreater(len(whole), 300)
        with small(60):
            self.assertEqual(places(), whole)

    def test_the_start_byte_within_a_value_does_not_hide_messages(self):
        """Each report has two packets, and the second one begins with the byte 0x68. The control
        center acknowledges between them, so that nothing else is under way there."""
        built = Plant().connect("a", service=stations.IEC104)
        for n in range(80):
            value = struct.pack("<H", n) + b"\x68\x41\x00"
            report = stations.iec104(n, 0, 13, 3, stations.at(7) + value)
            built.at(1 + n).send("a", 1, report[:-3])
            built.send("a", 0, stations.acknowledge(n))
            built.send("a", 1, report[-3:])
        captures = {("a.pcap", "x"): built.close("a")}
        for size in (8, 11, 20):
            with self.subTest(size=size), small(size):
                site = Site(self, captures)
                self.assertEqual(len(rows(site)), 80)
                self.assertEqual(site.search(relation="points")["reasons"], [])

    def test_one_station_does_not_confirm_for_all(self):
        """What the whole connection cannot decide, no part of it may call certain."""
        ask = stations.at(0) + b"\x14"
        for again in (False, True):
            built, sent = Plant().connect("a", service=stations.IEC104), [0, 0]

            def send(side, *message, sent=sent, built=built, **options):
                data = stations.iec104(sent[side], sent[1 - side], *message, **options)
                built.at(1 + sum(sent)).send("a", side, data)
                sent[side] += 1

            send(0, 100, 6, ask, station=0xFFFF)
            send(1, 100, 7, ask, station=2)
            for n in range(100):
                send(1, 13, 3, stations.at(7) + struct.pack("<fB", n, 0), station=2)
            if again:
                send(0, 100, 6, ask, station=1)
            send(1, 100, 7, ask, station=1)
            for n in range(20):
                send(1, 13, 3, stations.at(7) + struct.pack("<fB", n, 0), station=2)
            captures = {("a.pcap", "x"): built.close("a")}
            for size in (20, 40):
                with self.subTest(again=again, size=size), small(size):
                    found = rows(Site(self, captures), where=dict(type="100"))
                    self.assertEqual(len(found), 3 + again)
                    self.assertGreater(Rows.compare(self, built), 100)
                    for row in found:
                        self.assertNotEqual(row["association"], "verified")
                        self.assertNotIn(row["outcome"], ("no_request", "unanswered"))

    def test_a_number_that_an_unanswered_dnp3_request_had_proves_nothing(self):
        """The answer could be a late one to the first request, which is in an earlier part."""
        built = Plant().connect("a", service=stations.DNP3)
        value = stations.points(30, 2, 7, b"\1\2\0")
        for n in range(62):
            sequence = 5 if n in (0, 61) else 6 + n % 9
            ask = stations.dnp3(1, stations.EVERYTHING, sequence=sequence)
            built.at(1 + n).send("a", 0, ask)
            if n:
                built.send("a", 1, stations.dnp3(129, value, sequence=sequence))
        captures = {("a.pcap", "x"): built.close("a")}
        for size in (20, 40, 500):
            with self.subTest(size=size), small(size):
                found = rows(Site(self, captures))
                sure = Counter((row["sequence"] == 5, row["association"]) for row in found)
                self.assertEqual(sure[True, "verified"], 0)
                self.assertEqual(sure[True, "candidate"], 5)
                self.assertEqual(sure[False, "verified"], len(found) - 9)

    def answers(self, polls, fragments):
        """Answers of so many fragments, each with ten values and in a packet of its own."""
        built, sequence = Plant().connect("a", service=stations.DNP3), 0
        for poll in range(polls):
            built.at(1 + poll).send(
                "a", 0, stations.dnp3(1, stations.EVERYTHING, sequence=sequence)
            )
            for n in range(fragments):
                first = 10 * n
                values = b"".join(struct.pack("<h", 1000 * poll + first + i) for i in range(10))
                objects = bytes((30, 4, 1)) + struct.pack("<HH", first, first + 9) + values
                ends = dict(first=n == 0, final=n == fragments - 1)
                body = stations.fragment(129, objects, sequence=sequence, flags=0x20, **ends)
                built.send("a", 1, stations.frames(body, asking=False))
                built.send("a", 0, stations.dnp3(0, sequence=sequence))
                sequence += 1
        return Site(self, {("a.pcap", "x"): built.close("a")})

    def test_an_answer_longer_than_a_part(self):
        def said(site):
            keep = ("frame", "offset", "kind", "point", "value", "outcome", "association")
            return Counter(tuple(row[k] for k in keep) for row in rows(site))

        whole = said(self.answers(3, 25))
        self.assertEqual(sum(row[2] == "analog_input" for row in whole), 750)
        self.assertEqual(
            {row[5:] for row in whole if row[3] is not None}, {("answered", "verified")}
        )
        # It has 50 packets, and a part can grow to three times its size for it.
        with small(20):
            site = self.answers(3, 25)
            self.assertEqual(said(site), whole)
            page = site.search(relation="points")
            self.assertEqual(page["reasons"], [])
            self.assertGreater(page["counts"]["evaluated"], 1)
        # Nobody can read a half of one that is still longer. The search says so.
        with small(10):
            site = self.answers(3, 125)
            values = [row for row in rows(site) if row["kind"] == "analog_input"]
            self.assertTrue(values)
            self.assertEqual({row["outcome"] for row in values}, {"unresolved"})
            page = site.search(relation="points")
            self.assertEqual(page["coverage"], "incomplete")
            self.assertIn("application_fragments_missing", page["reasons"])

    def test_a_long_connection_without_a_sign_of_these_protocols(self):
        built = Plant().connect("a", service=4000).connect("b", service=stations.DNP3)
        for _ in range(30):
            built.send("a", 1, bytes(100))
            built.send("b", 1, bytes(100))
        with small(20):
            site = Site(self, {("a.pcap", "x"): built.close("a").close("b")})
            page = site.search(relation="points")
            unread = [s for s in page["sessions"] if s["reason"] == "no_protocol_sign"]
            # The port of the other one is a sign.
            self.assertEqual((len(unread), page["counts"]["unavailable"]), (1, 1))
            self.assertEqual(COVERAGE.errors(unread[0]), [])
            named = site.search(relation="points", selector=dict(port=4000))
            self.assertEqual(named["counts"]["unavailable"], 0)

    def test_a_long_modbus_connection_has_no_points(self):
        built = Plant().connect("m").connect("d", service=stations.DNP3)
        for n in range(30):
            built.read("m", 100, n)
        for side, message in DNP3[:2]:
            built.send("d", side, message)
        captures = {("a.pcap", "x"): built.close("m").close("d")}
        whole = Site(self, captures).search(relation="points")
        with small(20):
            site = Site(self, captures)
            page = site.search(relation="points")
            self.assertEqual((page["coverage"], page["reasons"]), ("complete", []))
            self.assertEqual([r["id"] for r in page["rows"]], [r["id"] for r in whole["rows"]])
            self.assertEqual(len(page["sessions"]), 1)
            named = site.search(relation="points", selector=dict(port=502))
            self.assertEqual((named["coverage"], named["rows"]), ("complete", []))
            self.assertGreater(len(named["sessions"]), 1)


if __name__ == "__main__":
    unittest.main()
