"""Stock conn.log and modbus.log against native sessions and their decoded messages."""

import io
import json
import unittest
from contextlib import redirect_stderr, redirect_stdout

from tools import compare_zeek
from tools import comparison_report as shared
from tools.tests import ROOT
from tools.tests.captures import Plant, Site
from tools.tests.external import conn, documented, json_log, modbus, stable, table_log, validate
from tools.tests.native import binary
from tools.tests.test_parts import small

LOGS = ROOT / "tools/tests/fixtures/zeek"
SAMPLE = ROOT / "tools/tests/fixtures/schema_samples/zeek-comparison.v1.json"
READ, WRITE = "READ_HOLDING_REGISTERS", "WRITE_SINGLE_REGISTER"


def both(uid, port, first, tid, func, *, answered=1, **extra):
    """The two rows of one exchange. The response comes `answered` milliseconds later."""
    last = first + answered
    return [
        modbus(uid, port, first, tid, func),
        modbus(uid, port, last, tid, func, "RESP", **extra),
    ]


class Zeek(unittest.TestCase):
    def compared(self, site, rows, messages=None, *, tolerance=0, table=False):
        """The report on these rows, its summary, and the listed Modbus rows in brief."""
        paths = []
        for name, found in (("conn", rows), ("modbus", messages)):
            if found is not None:
                path = site.sources / f"{name}.log"
                path.write_bytes(table_log(name, found) if table else json_log(found))
                paths.append(path)
        local = shared.Local(site.workspace, site.pin, "tap", tolerance)
        report, page = compare_zeek.compare(local, *paths)
        validate(self, report)
        listed = [
            (
                row["records"],
                row["status"],
                row["reason"] or row["field"] or [d["field"] for d in row["differences"]],
            )
            for row in (report["modbus"] or dict(rows=[]))["rows"]
        ]
        return report, page, listed

    def test_reads_writes_and_exceptions_agree_with_zeek(self):
        plant = Plant().connect("a", port=41000).read("a", 1, 2).write("a", 5, 9)
        plant.exchange("a", "0300ff0001", "8302").exchange("a", "0500ff0000", "0500ff0000")
        site = Site(self, {("a.pcap", "tap"): plant.close("a")})
        rows = [conn("C1", 41000, 0, "0.013", (8, 6))]
        messages = [
            *both("C1", 41000, 3, 1, READ),
            *both("C1", 41000, 5, 2, WRITE),
            modbus("C1", 41000, 7, 3, READ),
            modbus(
                "C1", 41000, 8, 3, READ + "_EXCEPTION", "RESP", exception="ILLEGAL_DATA_ADDRESS"
            ),
            *both("C1", 41000, 9, 4, "WRITE_SINGLE_COIL"),
        ]
        for table in (False, True):
            report, page, listed = self.compared(site, rows, messages, table=table)
            self.assertEqual(listed, [])
            self.assertEqual(
                report["modbus"]["counts"], dict(records=dict(matched=8), messages=dict(matched=8))
            )
            self.assertEqual([r["status"] for r in report["sessions"]], ["matched"])
        self.assertIn("| modbus.log rows | matched | 8 |", page)
        self.assertNotIn("to look at", page)

    def test_each_wrong_value_of_a_message_is_named(self):
        plant = Plant().connect("a", port=41000)
        for _ in range(4):
            plant.read("a")
        site = Site(self, {("a.pcap", "tap"): plant.exchange("a", "0300ff0001", "8302")})
        rows = [
            both(
                "C1",
                41000,
                3 + 2 * n,
                n + 1,
                READ,
                exception="ILLEGAL_FUNCTION" if n == 4 else None,
            )
            for n in range(5)
        ]
        rows[0][0]["func"] = "READ_INPUT_REGISTERS"
        rows[1][1]["unit"] = 9
        rows[2][0]["ts"] = "1700000009.5"
        rows[3][0]["func"] = READ + "_EXCEPTION"
        rows[4][1]["func"] = READ + "_EXCEPTION"
        report, page, listed = self.compared(site, [], sum(rows, []))
        self.assertEqual(
            sorted(listed),
            [
                # The local message which record 5 should have named.
                ([], "only_here", []),
                ([1], "different", ["function"]),
                ([4], "different", ["unit_id"]),
                ([5], "not_comparable", "time_mismatch"),
                ([7], "different", ["exception"]),
                ([10], "different", ["exception_code"]),
            ],
        )
        self.assertIn("modbus.log record 4, session", page)
        self.assertIn("unit_id 9 there, 1 here", page)

    def test_a_message_is_paired_by_time_and_a_reused_transaction_id_is_not_guessed(self):
        plant = Plant().connect("a", port=41000)
        for at in (1, 2, 4.5):
            plant.at(at).read("a", tid=7)
        site = Site(self, {("a.pcap", "tap"): plant})
        rows = [both("C1", 41000, at, 7, READ) for at in (1000, 2000, 4500)]
        conns = [conn("C1", 41000, 0, "4.501", (6, 3))]
        report, _, listed = self.compared(site, conns, sum(rows, []))
        self.assertEqual((listed, report["modbus"]["counts"]["records"]), ([], dict(matched=6)))
        # One missing row does not shift the others.
        _, _, listed = self.compared(site, conns, rows[0] + rows[2])
        self.assertEqual(listed, [([], "only_here", [])] * 2)
        # Zeek logs a request in several segments when its last one arrives.
        rows[1][0]["ts"] = rows[1][1]["ts"]
        _, _, listed = self.compared(site, conns, sum(rows, []))
        self.assertEqual(listed, [])
        # Far from every local message with this ID, a row could be any of the two left.
        rows[1][0]["ts"] = rows[1][1]["ts"] = "1700000003.9"
        del rows[2][0]
        _, _, listed = self.compared(site, conns, sum(rows, []))
        self.assertEqual(
            sorted(listed),
            [
                ([], "not_comparable", "transaction_id_reused"),
                ([], "not_comparable", "transaction_id_reused"),
                ([3], "not_comparable", "transaction_id_reused"),
                ([4], "different", ["timestamp_ns"]),
            ],
        )

    def test_rows_zeek_writes_twice_or_we_cannot_read_are_listed_with_their_reason(self):
        plant = Plant().connect("a", port=41000).exchange("a", "0300ff0001", "8302")
        site = Site(self, {("a.pcap", "tap"): plant})
        name = READ + "_EXCEPTION"
        rows = [
            modbus("C1", 41000, 3, 1, READ),
            modbus("C1", 41000, 4, 1, "unknown-131", "RESP"),
            modbus("C1", 41000, 4, 1, name, "RESP", exception="ILLEGAL_DATA_ADDRESS"),
            modbus("C1", 41000, 4, 1, "SOMETHING_NEW"),
            {k: v for k, v in modbus("C1", 41000, 4, 1, READ).items() if k != "pdu_type"},
            modbus("C1", 41000, 3, 9, READ),
            modbus("C2", 41999, 3, 1, READ),
            dict(modbus("C1", 41000, 3, 1, READ), uid=None),
        ]
        report, _, listed = self.compared(site, [conn("C1", 41000, 0, "0.004", (3, 2))], rows)
        self.assertEqual(
            sorted(listed),
            [
                ([2], "not_comparable", "repeated_row"),
                ([4], "not_comparable", "unknown_name"),
                ([5], "not_comparable", "missing_field"),
                ([6], "only_in_zeek", []),
                ([7], "only_in_zeek", "endpoints_not_found"),
                ([8], "not_comparable", "missing_field"),
            ],
        )
        counts = report["modbus"]["counts"]
        self.assertEqual(sum(counts["records"].values()), len(rows))
        self.assertEqual(counts["messages"], dict(matched=2))

    def test_a_message_we_lost_is_not_called_missing_and_the_others_still_compare(self):
        plant = Plant().connect("a", port=41000).read("a").read("a", lost=(0,))
        plant.exchange("a", "0300ff0001", "8302").read("a")
        site = Site(self, {("a.pcap", "tap"): plant})
        rows = sum((both("C1", 41000, 3 + 2 * n, n + 1, READ) for n in range(4)), [])
        rows[5].update(func=READ + "_EXCEPTION", exception="ILLEGAL_DATA_ADDRESS")
        report, _, listed = self.compared(site, [conn("C1", 41000, 0, "0.010", (7, 5))], rows)
        self.assertEqual(listed, [([3], "not_comparable", "missing_capture_bytes")])
        counts = report["modbus"]["counts"]
        self.assertEqual(counts["records"], dict(matched=7, not_comparable=1))

    def test_a_connection_too_long_for_one_replay_is_compared_whole(self):
        plant, rows = Plant().connect("a", port=41000), []
        for n in range(60):
            plant.at(1 + n).read("a", lost=(0,) if n == 30 else ())
            rows += both("C1", 41000, 1000 * (1 + n), n + 1, READ)
        rows[20].update(func=WRITE)
        site = Site(self, {("a.pcap", "tap"): plant.close("a")})
        with small(40):
            report, _, listed = self.compared(site, [conn("C1", 41000, 0, "60.0", (63, 61))], rows)
            replays = list(site.workspace.replays.jobs.results.iterdir())
        self.assertGreater(len(replays), 2)
        self.assertEqual(
            listed,
            [([21], "different", ["function"]), ([61], "not_comparable", "missing_capture_bytes")],
        )
        self.assertEqual(
            report["modbus"]["counts"]["records"],
            dict(matched=118, different=1, not_comparable=1),
        )

    def test_a_session_we_did_not_read_as_modbus_makes_no_claim_about_its_messages(self):
        # Port 20000 is set for DNP3 and 5020 for nothing. The other one carries no data here.
        unclear = Plant().connect("a", port=20000, service=5020).read("a")
        silent = Plant().connect("a", port=20000).close("a")
        for plant, service, reason in (
            (unclear, 5020, "protocol_ambiguous"),
            (silent, 502, "no_modbus_decoded"),
        ):
            site = Site(self, {("a.pcap", "tap"): plant})
            rows = both("C1", 20000, 3, 1, READ)
            _, _, listed = self.compared(
                site, [], [dict(r, **{"id.resp_p": service}) for r in rows]
            )
            with self.subTest(reason=reason):
                self.assertEqual({row[1:] for row in listed}, {("not_comparable", reason)})

    def test_the_connection_row_settles_which_vlan_a_message_belongs_to(self):
        plant = Plant()
        for vlan, count in ((10, 1), (20, 2)):
            plant.at(0).vlans = (vlan,)
            plant.connect(vlan, port=41000)
            for n in range(count):
                plant.read(vlan, function=3 if vlan == 10 else 4, tid=n + 1)
        plant.records.sort(key=lambda record: record[0])
        site = Site(self, {("a.pcap", "tap"): plant})
        conns = [
            conn("C1", 41000, 0, "0.004", (3, 2), vlan=10),
            conn("C2", 41000, 0, "0.006", (4, 3), vlan=20),
        ]
        rows = both("C2", 41000, 3, 1, "READ_INPUT_REGISTERS")
        rows += both("C2", 41000, 5, 2, "READ_INPUT_REGISTERS") + both("C1", 41000, 3, 1, READ)
        report, _, listed = self.compared(site, conns, rows)
        self.assertEqual((listed, report["modbus"]["counts"]["records"]), ([], dict(matched=6)))
        _, _, listed = self.compared(site, conns[:0], rows[:1])
        self.assertIn(([1], "not_comparable", "several_sessions"), listed)

    def test_what_the_logs_do_not_cover_is_not_called_missing(self):
        plant = Plant().connect("a", port=41000).read("a").at(5).connect("b", port=41001).read("b")
        plant.at(20).connect("c", port=41002).read("c")
        site = Site(self, {("a.pcap", "tap"): plant})
        rows = [conn("C1", 41000, 0, "0.004", (3, 2)), conn("C9", 41009, 6000, "0.5")]
        report, page, listed = self.compared(site, rows, both("C1", 41000, 3, 1, READ))
        self.assertEqual(
            report["counts"],
            dict(
                records=dict(matched=1, only_in_zeek=1),
                sessions=dict(matched=1, only_here=1, not_comparable=1),
            ),
        )
        self.assertIn("| conn.log | not_comparable | outside_log_time | 1 |", page)
        self.assertEqual(listed, [([], "not_comparable", "outside_log_time")] * 4)

    def test_the_documented_example_and_its_pinned_report(self):
        site = documented(self)
        output = site.root / "zeek.json"
        command = f"--workspace {site.root / 'workspace'} --capture-root {site.sources}"
        command += f" --bin-dir {binary().parent} --snapshot {site.pin} --capture-point local"
        command += f" --conn {LOGS / 'conn.log'} --modbus {LOGS / 'modbus.log'} --output {output}"
        printed, failed = io.StringIO(), io.StringIO()
        with redirect_stdout(printed), redirect_stderr(failed):
            self.assertEqual(compare_zeek.main(command.split()), 0, failed.getvalue())
        report = json.loads(output.read_bytes())
        self.assertEqual(stable(report) + b"\n", SAMPLE.read_bytes())
        self.assertEqual(printed.getvalue(), output.with_suffix(".md").read_text())
        for line in ("| conn.log rows | matched | 4 |", "| modbus.log rows | only_in_zeek | 1 |"):
            self.assertIn(line, printed.getvalue())
        # Nothing is overwritten, and a workspace in use is left alone.
        with redirect_stderr(failed):
            self.assertEqual(compare_zeek.main(command.split()), 1)
            self.assertIn("must name a new", failed.getvalue())
            elsewhere = command.replace("--capture-point local", "--capture-point tap")
            again = elsewhere.replace("zeek.json", "again.json").split()
            self.assertEqual(compare_zeek.main(again), 1)
            self.assertIn('no input has the capture point tap, only "local"', failed.getvalue())
            (site.root / "workspace/.owner.lock").touch()
            again = command.replace("zeek.json", "again.json").split()
            self.assertEqual(compare_zeek.main(again), 1)
        self.assertIn("in use", failed.getvalue())
        self.assertFalse((site.root / "again.json").exists())


if __name__ == "__main__":
    unittest.main()
