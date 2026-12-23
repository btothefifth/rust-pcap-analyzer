"""A saved Arkime session list, and PCAPs Arkime exported, against native sessions."""

import io
import json
import struct
import unittest
from contextlib import redirect_stderr, redirect_stdout
from fractions import Fraction
from ipaddress import ip_address

from scripts import fixture_builder as build
from tools import arkime_packets, compare_arkime
from tools import comparison_report as shared
from tools.tests import ROOT
from tools.tests.captures import CLIENT, SECOND, SERVER, START, Plant, Site
from tools.tests.external import answer, documented, session, stable, validate
from tools.tests.native import binary

SESSIONS = ROOT / "tools/tests/fixtures/arkime/sessions.json"
SAMPLE = ROOT / "tools/tests/fixtures/schema_samples/arkime-comparison.v1.json"
WHOLE = "date=-1"
NOW = START // SECOND


def poll(plant, name, port, exchanges=2):
    plant.connect(name, port=port)
    for _ in range(exchanges):
        plant.read(name)
    return plant.close(name)


def ping(plant):
    ends = [ip_address(a).packed for a in (CLIENT, SERVER)]
    plant.frame(build.ethernet(build.ipv4(bytes.fromhex("0800f7ff00000000"), 1, *ends)))


class Arkime(unittest.TestCase):
    def compared(self, site, *documents, query=WHOLE, total=None, **options):
        path = site.sources / "sessions.json"
        path.write_bytes(answer(*documents, total=total))
        local = shared.Local(site.workspace, site.pin, "tap")
        report, page = compare_arkime.compare(local, path, query, **options)
        validate(self, report)
        return report, page

    def brief(self, report):
        """Every row: the records, then the status and the reason or the fields which differ."""
        return [
            (
                row["records"],
                row["status"],
                row["reason"] or [d["field"] for d in row["differences"]],
            )
            for row in report["sessions"]
        ]


class Windows(Arkime):
    """What an export should hold depends on the query which made it."""

    def setUp(self):
        # Ten packets in each connection, from 0 to 9 ms and from 60.000 to 60.009 s.
        plant = poll(Plant(), "a", 41000)
        self.site = Site(self, {("a.pcap", "tap"): poll(plant.at(60), "b", 41001)})

    def missing(self, query, **options):
        """What is said of the two local sessions when Arkime returned neither."""
        report, _ = self.compared(self.site, query=query, **options)
        return [reason or status for _, status, reason in self.brief(report)]

    def test_a_session_is_missing_only_when_the_query_had_to_return_it(self):
        until, after = (
            f"startTime={NOW}&stopTime={NOW + 60}",
            f"startTime={NOW + 1}&stopTime={NOW + 90}",
        )
        here, window = "only_here", "query_window"
        for query, expected in {
            WHOLE: [here, here],
            until + "&segments=all": [here, here],
            # Arkime uses the last packet unless told otherwise.
            until: [here, window],
            until + "&bounding=nonsense": [here, window],
            until + "&bounding=first": [here, here],
            until + "&bounding=either": [here, here],
            until + "&bounding=both": [here, window],
            until + "&strictly=true&bounding=first": [here, window],
            until + "&bounding=database": [window, window],
            after: [window, here],
            f"startTime={NOW}&stopTime={NOW + 1}&bounding=either": [here, window],
            # These hide sessions for a reason the times cannot show.
            "": ["relative_window"] * 2,
            "date=24": ["relative_window"] * 2,
            WHOLE + "&expression=port%3D%3D502": ["query_expression"] * 2,
            WHOLE + "&expression=host==a?date=24": ["query_expression"] * 2,
            WHOLE + "&view=plant": ["query_expression"] * 2,
        }.items():
            with self.subTest(query=query):
                self.assertEqual(self.missing(query), expected)
                self.assertEqual(self.missing("/api/sessions?" + query), expected)

    def test_both_ends_of_the_window_belong_to_it(self):
        plant = Plant().connect("a", port=41000, handshake=False)
        plant.send("a", 0, b"x")
        site = Site(self, {("a.pcap", "tap"): plant})
        for edges, expected in {
            (0, 1): "only_here",
            (-1, 0): "only_here",
            (1, 2): "query_window",
        }.items():
            query = f"startTime={NOW + edges[0]}&stopTime={NOW + edges[1]}"
            with self.subTest(edges=edges):
                report, _ = self.compared(site, query=query)
                ((_, status, reason),) = self.brief(report)
                self.assertEqual(reason or status, expected)

    def test_an_export_cut_off_by_its_length_leaves_nothing_missing(self):
        row = session("3@a", 41000, 0, 9, (6, 4))
        report, page = self.compared(self.site, row, total=2)
        self.assertEqual(
            self.brief(report), [([1], "matched", []), ([], "not_comparable", "export_truncated")]
        )
        self.assertIn("The export is cut off. Arkime had 2 matching sessions.", page)
        # A saved list without a total is cut off when it is as long as the query allowed.
        local = shared.Local(self.site.workspace, self.site.pin, "tap")
        path = self.site.root / "bare.json"
        path.write_text(json.dumps([row]))
        for length, truncated in {1: True, 2: False}.items():
            report, _ = compare_arkime.compare(local, path, f"{WHOLE}&length={length}")
            self.assertEqual((report["truncated"], report["records_filtered"]), (truncated, None))

    def test_only_one_node_can_be_compared(self):
        rows = [
            session("3@a", 41000, 0, 9, (6, 4)),
            session("3@b", 41000, 0, 9, (1, 1), node="far"),
        ]
        report, _ = self.compared(self.site, *rows, node="sensor")
        self.assertEqual(
            self.brief(report),
            [([1], "matched", []), ([2], "not_comparable", "other_node"), ([], "only_here", [])],
        )


class Segments(Arkime):
    def setUp(self):
        """One connection of 60 packets, one each second."""
        plant = Plant().connect("a", port=41000)
        for n in range(57):
            plant.at(3 + n).send("a", n % 2, b"x")
        plant.records = [(START + n * SECOND, *r[1:]) for n, r in enumerate(plant.records)]
        self.site = Site(self, {("a.pcap", "tap"): plant})

    def part(self, name, first, last, **extra):
        count = last - first + 1
        row = session(name, 41000, first * 1000, last * 1000, (count, 0), rootId="3@a", **extra)
        row["source"]["packets"] = row["destination"]["packets"] = -1
        return row

    def outcome(self, *documents, **options):
        return self.brief(self.compared(self.site, *documents, **options)[0])

    def test_segments_together_match_one_session(self):
        rows = [self.part("3@a", 0, 29), self.part("3@b", 30, 59)]
        self.assertEqual(self.outcome(*rows), [([1, 2], "matched", [])])

    def test_segments_outside_the_window_or_the_export_leave_a_part(self):
        later = [self.part("3@b", 20, 39), self.part("3@c", 40, 59)]
        window = f"startTime={NOW + 25}&stopTime={NOW + 90}"
        self.assertEqual(
            self.outcome(*later, query=window),
            [([1, 2], "partial", "earlier_segment_not_exported")],
        )
        first = self.part("3@a", 0, 29)
        self.assertEqual(
            self.outcome(first, query=f"startTime={NOW}&stopTime={NOW + 30}"),
            [([1], "partial", "query_window")],
        )
        self.assertEqual(self.outcome(first, total=2), [([1], "partial", "export_truncated")])

    def test_a_second_record_for_a_matched_session_does_not_change_its_status(self):
        whole = self.part("3@a", 0, 59)
        odd = dict(self.part("3@b", 10, 20), rootId="3@b")
        report, _ = self.compared(self.site, whole, odd)
        self.assertEqual(
            self.brief(report),
            [([1], "matched", []), ([2], "not_comparable", "session_already_matched")],
        )
        self.assertEqual(report["counts"]["sessions"], dict(matched=1))

    def test_a_part_the_query_does_not_explain_is_a_difference(self):
        first = self.part("3@a", 0, 29)
        self.assertEqual(
            self.outcome(first), [([1], "different", ["packets", "last_timestamp_ns"])]
        )
        # More packets than the whole local session has are never a part of it.
        more = dict(session("3@a", 41000, 0, 29_000, (50, 40)), rootId="3@a")
        self.assertEqual(self.outcome(more, total=2)[0][1], "different")


class Fields(Arkime):
    def test_modbus_fields_are_compared_as_sets_over_all_segments(self):
        plant = Plant().connect("a", port=41000).read("a", 1, 2).write("a", 5, 9)
        site = Site(self, {("a.pcap", "tap"): plant.exchange("a", "0300ff0001", "8302")})
        halves = [
            session(
                "3@a", 41000, 0, 4, (3, 2), modbus=dict(unitid=[1], funccode=3, transactionid=[1])
            ),
            session(
                "3@b",
                41000,
                5,
                8,
                (2, 2),
                modbus=dict(funccode=[6, 3], transactionid=[3, 2], exccode=2),
            ),
        ]
        report, _ = self.compared(site, *halves)
        self.assertEqual(self.brief(report), [([1, 2], "matched", [])])
        self.assertEqual(report["modbus"], dict(counts=dict(matched=4), rows=[]))
        # Arkime writes the numbers of some lists as text.
        halves[1]["modbus"].update(funccode=["6", "3"], transactionid=["3", "2"])
        self.assertEqual(self.compared(site, *halves)[0]["modbus"], report["modbus"])
        halves[1]["modbus"] = {"funccode": [6, 3, 43], "transactionid": [3]}
        report, page = self.compared(site, *halves)
        found = {
            row["field"]: (row["status"], row["reason"], row["differences"])
            for row in report["modbus"]["rows"]
        }
        extra = dict(field="modbus.funccode", external=[43], local=[])
        lacking = dict(field="modbus.transactionid", external=[], local=[2])
        self.assertEqual(
            found,
            {
                "modbus.funccode": ("different", None, [extra]),
                "modbus.transactionid": ("different", None, [lacking]),
                "modbus.exccode": ("not_comparable", "not_stated", []),
            },
        )
        self.assertIn("modbus.funccode 43 there, nothing more here", page)

    def test_modbus_we_could_not_decode_is_not_a_difference(self):
        plant = Plant().connect("a", port=41000).read("a", lost=(0,)).read("a")
        site = Site(self, {("a.pcap", "tap"): plant})
        fields = dict(funccode=[3], transactionid=[1, 2])
        report, _ = self.compared(site, session("3@a", 41000, 0, 6, (4, 3), modbus=fields))
        rows = {r["field"]: r["status"] for r in report["modbus"]["rows"]}
        self.assertEqual(rows["modbus.transactionid"], "not_comparable")
        self.assertNotIn("different", rows.values())

    def test_a_record_we_cannot_read_and_other_transports_are_counted(self):
        plant = poll(Plant(), "a", 41000)
        ping(plant)
        site = Site(self, {("a.pcap", "tap"): plant})
        icmp = session("3@i", 0, 10, 10, (1, 0), ends=dict(service=0), ipProtocol=1)
        broken = {k: v for k, v in session("3@x", 1, 0, 1).items() if k != "destination"}
        report, _ = self.compared(site, icmp, broken, session("3@a", 41000, 0, 9, (6, 4)))
        self.assertEqual(
            self.brief(report),
            [
                ([1], "not_comparable", "unsupported_transport"),
                ([2], "not_comparable", "missing_field"),
                ([3], "matched", []),
                ([], "not_comparable", "unsupported_transport"),
            ],
        )
        self.assertEqual(report["counts"]["records"], dict(matched=1, not_comparable=2))


class Packets(Arkime):
    def setUp(self):
        self.plant = poll(Plant(start=START + 123), "a", 41000)
        self.site = Site(self, {("a.pcap", "tap"): self.plant})
        self.row = session("3@a", 41000, 0, 9, (6, 4))

    def pcap(self, records, *, micro=False, base=0):
        """The classic file Arkime writes. `records` holds time, bytes and original length."""
        scale = 1000 if micro else 1
        raw = struct.pack("<IHHIIII", 0xA1B2C3D4 if micro else 0xA1B23C4D, 2, 4, 0, 0, 65535, 1)
        for time, data, size in records:
            seconds, rest = divmod(time + base, SECOND)
            raw += struct.pack("<IIII", seconds, rest // scale, len(data), size) + data
        return raw

    def samples(self, **files):
        """The packet results for files of session 3@a, by name."""
        pcaps = []
        for name, raw in files.items():
            path = self.site.root / name
            if raw is not None:
                path.write_bytes(raw)
            pcaps.append(("3@a", path))
        report, _ = self.compared(self.site, self.row, pcaps=pcaps)
        self.assertEqual(self.brief(report), [([1], "matched", [])])
        return {row["file"]: row for row in report["packets"]}

    def test_packets_are_compared_as_multisets(self):
        records = self.plant.records
        time, data, size = records[4]
        changed = [*records[:4], (time, data[:-1] + b"\xff", size), *records[5:]]
        found = self.samples(
            same=self.pcap(records),
            micro=self.pcap(records, micro=True),
            part=self.pcap(records[:6]),
            twice=self.pcap([*records, records[4]]),
            changed=self.pcap(changed),
            length=self.pcap([*records[:4], (time, data, size + 1), *records[5:]]),
            later=self.pcap(records, base=1),
        )
        unmatched = {
            name: tuple(row["differences"][0][side] for side in ("external", "local"))
            for name, row in found.items()
            if row["differences"]
        }
        self.assertEqual(
            {name: row["status"] for name, row in found.items()},
            dict(
                same="matched",
                micro="matched_after_normalization",
                part="contained",
                twice="different",
                changed="different",
                length="different",
                later="different",
            ),
        )
        self.assertEqual(
            unmatched,
            dict(part=(0, 4), twice=(1, 0), changed=(1, 1), length=(1, 1), later=(10, 10)),
        )
        self.assertEqual(found["micro"]["clock_seconds"], "1/1000000")
        ((packet),) = found["twice"]["unequal"]
        self.assertEqual((packet["local"], packet["arkime"]), (1, 2))
        self.assertEqual(packet["timestamp_ns"], str(time))

    def test_a_time_offset_of_the_file_is_applied(self):
        """PCAPNG option 14 shifts every time of an interface by whole seconds."""

        def capture(offset):
            options = build.pcapng_option(9, b"\x09")
            options += build.pcapng_option(14, struct.pack("<q", offset)) + bytes(4)
            raw = build.pcapng_section_header()
            raw += build.pcapng_block(1, struct.pack("<HHI", 1, 0, 65535) + options)
            for time, data, size in self.plant.records:
                ticks = time - 100 * SECOND
                head = struct.pack("<IIIII", 0, ticks >> 32, ticks & 0xFFFFFFFF, len(data), size)
                raw += build.pcapng_block(6, head + build.pad32(data))
            return raw

        found = self.samples(right=capture(100), wrong=capture(99))
        self.assertEqual(
            {name: row["status"] for name, row in found.items()},
            dict(right="matched", wrong="different"),
        )

    def test_a_file_we_cannot_use_gives_its_reason_and_the_report_goes_on(self):
        records = self.plant.records
        found = self.samples(
            empty=b"",
            page=b"<html>Not found</html>",
            header=self.pcap([]),
            cut=self.pcap(records)[:-3],
            absent=None,
            good=self.pcap(records),
        )
        self.assertEqual(
            {name: row["reason"] for name, row in found.items()},
            dict(
                empty="not_a_capture",
                page="not_a_capture",
                header="no_packets",
                cut="not_a_capture",
                absent="unreadable_file",
                good=None,
            ),
        )
        nowhere = session("3@b", 41009, 0, 9)
        path = self.site.root / "good"
        report, _ = self.compared(self.site, nowhere, pcaps=[("3@b", path), ("3@z", path)])
        self.assertEqual(
            [(r["id"], r["status"], r["reason"]) for r in report["packets"]],
            [
                ("3@b", "not_comparable", "endpoints_not_found"),
                ("3@z", "not_comparable", "unknown_id"),
            ],
        )

    def test_a_large_sample_lists_only_the_first_unequal_packets(self):
        rows = [(f"{n:064x}", 60, Fraction(n), Fraction(1)) for n in range(5000)]
        found = arkime_packets.compare(rows, [(f"{1:064x}", 60, *r[2:]) for r in rows])
        self.assertEqual(
            found["differences"][0], dict(field="unmatched_packets", external=4999, local=4999)
        )
        self.assertEqual(len(found["unequal"]), 20)


class Example(unittest.TestCase):
    def test_the_documented_example_and_its_pinned_report(self):
        site = documented(self)
        output = site.root / "arkime.json"
        command = f"--workspace {site.root / 'workspace'} --capture-root {site.sources}"
        command += f" --bin-dir {binary().parent} --snapshot {site.pin} --capture-point local"
        command += f" --sessions {SESSIONS} --output {output} --query"
        query = f"startTime={NOW}&stopTime={NOW + 60}&length=100"
        sample = f"3@231114-dddd={ROOT / 'fixtures/rotated/modbus/2.pcap'}"
        printed, failed = io.StringIO(), io.StringIO()
        with redirect_stdout(printed), redirect_stderr(failed):
            code = compare_arkime.main([*command.split(), query, "--pcap", sample])
        self.assertEqual(code, 0, failed.getvalue())
        report = json.loads(output.read_bytes())
        self.assertEqual(stable(report) + b"\n", SAMPLE.read_bytes())
        self.assertEqual(printed.getvalue(), output.with_suffix(".md").read_text())
        for line in ("| Arkime records | matched | 5 |", "| Modbus fields | matched | 4 |"):
            self.assertIn(line, printed.getvalue())


if __name__ == "__main__":
    unittest.main()
