"""TShark as a second reader: what it is given, and whether a difference is noticed."""

import copy
import unittest
from pathlib import Path
from unittest import mock

from scripts import recorder_ledger, recorder_messages, recorder_reader, tshark_points
from scripts.recorder_reader import Agreement, Message, Rows, Second, Way
from scripts.recorder_stations import PORTS
from scripts.recorder_traffic import Traffic
from tools.desktop.investigation import recorder as recorders
from tools.tests.captures import SECOND, Site
from tools.tests.test_recorder_ledger import described, follow

BEGIN = 1_800_000_000 * SECOND
SERVICES = {port: name for name, port in PORTS.items()}


class Sample(unittest.TestCase):
    def test_a_few_files_from_the_first_to_the_last(self):
        self.assertEqual(recorder_reader.sample([3, 1, 2]), {1, 2, 3})
        self.assertEqual(recorder_reader.sample(range(1, 101)), {1, 25, 50, 75, 100})
        self.assertEqual(recorder_reader.sample([]), set())

    def test_what_was_compared_decides(self):
        for names, expected in (
            ([], None),
            (["not_compared"], None),
            (["agree", "not_compared"], True),
            (["agree", "differ"], False),
            (["agree", "only_tshark"], False),
            (["agree", "only_workspace"], False),
        ):
            agreement = Agreement()
            for name in names:
                agreement.add("dnp3", "messages", (1, 2), name)
            self.assertIs(agreement.verdict(), expected, names)

    def test_a_difference_does_not_name_a_file(self):
        for places, place, expected in (
            ([7, 9], 9, 9),
            (["line4-a.pcap", "line4-b.pcap"], "line4-b.pcap", 2),
        ):
            agreement = Agreement(places)
            agreement.add("dnp3", "messages", (place, 5), "differ", ["value"])
            (told,) = agreement.differences
            self.assertEqual((told["file"], told["packet"]), (expected, 5))

    def test_a_reader_that_breaks_off_compared_nothing(self):
        broken = mock.Mock(version=lambda: "TShark 1.2.3")
        broken.packets.side_effect = recorder_reader.subprocess.TimeoutExpired("tshark", 1)
        record = recorder_ledger.Record(0, 4, BEGIN, 4, 4, 0, b"")
        one = mock.Mock(place=1, records=[record], source=Path(__file__))
        second = Second([1], SERVICES, broken)
        second.file(None, one, None)
        self.assertEqual((second.told()["files"], second.told()["why"]), (0, ["tshark_failed"]))
        self.assertIsNone(second.agreement.verdict())


class Edges(unittest.TestCase):
    """What TShark cannot know, because it sees one file only."""

    WAY = Way("iec104", ("192.0.2.2", 2404), ("192.0.2.1", 42000))

    def verdicts(self, told, ours, *, first=None, gaps=()):
        """`told` are the times of messages that TShark has, and `ours` those of the rows."""
        second = Second([1], SERVICES, mock.Mock())
        rows = Rows(None, {}, None, 0, 0)
        head = dict(function=3)
        for time in ours:
            rows.messages["iec104", self.WAY.source, time].append((head, []))
        messages = [Message(self.WAY, time, (time,), head, [], True) for time in told]
        first = {} if first is None else {self.WAY: first}
        packets = mock.Mock(messages=messages, first=first, gaps=set(gaps))
        second._compare(packets, rows, 1, 0, 99)
        return dict(second.agreement.counts["iec104", "messages"])

    def test_the_last_message_can_end_in_the_next_file(self):
        self.assertEqual(self.verdicts([1, 2], [1, 2, 3]), dict(agree=2, not_compared=1))
        self.assertEqual(self.verdicts([1, 3], [1, 2, 3]), dict(agree=2, only_workspace=1))

    def test_a_connection_that_did_not_begin_here(self):
        self.assertEqual(self.verdicts([1, 2, 3], [2, 3]), dict(agree=2, only_tshark=1))
        # Its first packet is not the beginning of a message. TShark takes it for one.
        self.assertEqual(self.verdicts([1, 2, 3], [2, 3], first=1), dict(agree=2, not_compared=1))
        # Something later has no such excuse.
        self.assertEqual(self.verdicts([1, 2, 3], [1, 3], first=1), dict(agree=2, only_tshark=1))

    def test_a_gap(self):
        found = self.verdicts([1, 3], [1, 2, 3], gaps=[self.WAY])
        self.assertEqual(found, dict(agree=2, not_compared=1))


@unittest.skipUnless(recorder_reader.installed(), "there is no TShark here")
class Compared(unittest.TestCase):
    """Three files that a workspace followed, and TShark on the second one alone."""

    @classmethod
    def setUpClass(cls):
        kinds = ("modbus-varied", "dnp3-varied", "iec104-varied")
        spec = [dict(kind=kind, connections=2, per_second=12) for kind in kinds]
        spec.append(dict(kind="office", connections=2, per_second=2))
        traffic = Traffic(dict(traffic=spec), 1, BEGIN)
        site = Site(mock.Mock(addCleanup=cls.addClassCleanup), {}, max_bytes=1 << 30)
        (site.sources / "tap.json").write_text(described(first=1, decode=sorted(SERVICES)))
        for n in (1, 2, 3):
            raw, _ = traffic.until(BEGIN + n * 5 * SECOND, last=n == 3)
            (site.sources / f"{n}.pcap").write_bytes(raw)
        cls.snapshot = follow(site)["decoded_snapshot"]
        repo, recorder = site.workspace.repo, recorders.load(site.sources, "tap.json")
        _, inputs = repo.open_snapshot(repo.load(), cls.snapshot)
        cls.numbers = recorder_ledger.places(inputs, recorder)
        cls.held = {one.place: one for one in recorder_ledger.held(repo, inputs, recorder)}
        cls.call, cls.pages = staticmethod(site.call), {}

    def ask(self, operation, request):
        key = repr(request)
        if key not in self.pages:
            self.pages[key] = self.call(operation, request)
        page = copy.deepcopy(self.pages[key])
        rows = [new for row in page["rows"] for new in self.change(row)]
        return page | dict(rows=rows)

    def compare(self, change=lambda row: [row]):
        """Change some of the rows, and compare the second file."""
        self.change = change
        with tshark_points.Reader(recorder_reader.SECONDS) as reader:
            second = Second([2], SERVICES, reader)
            second.file(
                recorder_messages.Search(self.ask, self.snapshot),
                self.held[2],
                lambda row: (self.numbers[row["epoch"], row["member"]], int(row["frame"])),
            )
        return second

    def test_two_readers_say_the_same(self):
        second = self.compare()
        self.assertEqual(second.agreement.differences, [])
        self.assertIs(second.agreement.verdict(), True)
        for protocol in PORTS:
            self.assertGreater(second.agreement.counts[protocol, "messages"]["agree"], 50)
        for protocol in ("dnp3", "iec104"):
            self.assertGreater(second.agreement.counts[protocol, "points"]["agree"], 50)

    def test_only_the_beginning_of_a_large_file_is_read(self):
        with mock.patch.object(recorder_reader, "PACKETS", 100):
            second = self.compare()
        self.assertEqual(second.told()["packets"], 100)
        self.assertIs(second.agreement.verdict(), True, second.agreement.differences)

    def test_each_field_that_is_another(self):
        """One row is changed, and the comparison names the field and the packet."""
        within = range(BEGIN + 6 * SECOND, BEGIN + 9 * SECOND)

        def changed(protocol, wanted, **new):
            done = []

            def change(row):
                time = row.get("time_ns") or row["request_time_ns"]
                spoken = row.get("protocol", "modbus")
                if done or spoken != protocol or int(time or 0) not in within or not wanted(row):
                    return [row]
                done.append(row)
                told = {name: value(row[name]) for name, value in new.items()}
                return [row | told]

            return change

        def point(row):
            return row["item"] == "point" and row["value"] and row["role"] == "response"

        def marked(row):
            return point(row) and row["quality"] is not None

        def asking(row):
            return row.get("read") and row["outcome"] == "answered"

        def register(row):
            return "value" in row and row["operation"] == "read"

        for protocol, wanted, field, value in (
            ("dnp3", point, "value", lambda text: str(float(text) + 1)),
            ("dnp3", marked, "quality", lambda marks: [*marks, "nonsense"]),
            ("dnp3", point, "device_time", lambda _: dict(basis="utc_ms", value="1")),
            ("iec104", point, "value", lambda text: str(float(text) + 1)),
            ("iec104", marked, "quality", lambda marks: [*marks, "nonsense"]),
            ("iec104", point, "station", lambda n: n + 1),
            ("iec104", point, "function", lambda n: n + 1),
            ("modbus", asking, "unit_id", lambda n: n + 1),
            ("modbus", asking, "read", lambda span: span | dict(quantity=99)),
            ("modbus", register, "value", lambda n: n + 1),
        ):
            with self.subTest(protocol, field=field):
                names = dict(unit_id="unit", read="span")
                agreement = self.compare(changed(protocol, wanted, **{field: value})).agreement
                self.assertIs(agreement.verdict(), False)
                fields = {name for each in agreement.differences for name in each["fields"]}
                self.assertEqual(fields, {names.get(field, field)})
                self.assertEqual({d["protocol"] for d in agreement.differences}, {protocol})
                self.assertEqual({d["file"] for d in agreement.differences}, {2})

    def test_a_row_too_few_or_too_many(self):
        within = range(BEGIN + 6 * SECOND, BEGIN + 9 * SECOND)
        for protocol in ("dnp3", "iec104"):
            for rows, name in ((0, "only_tshark"), (2, "only_workspace")):
                done = []

                def change(row, rows=rows, protocol=protocol, done=done):
                    right = row.get("protocol") == protocol and int(row["time_ns"]) in within
                    if done or not right or row["item"] != "point" or row["operation"] == "read":
                        return [row]
                    done.append(row)
                    return [row] * rows

                with self.subTest(protocol, name=name):
                    agreement = self.compare(change).agreement
                    self.assertEqual(agreement.counts[protocol, "points"][name], 1)
                    self.assertIs(agreement.verdict(), False)


if __name__ == "__main__":
    unittest.main()
