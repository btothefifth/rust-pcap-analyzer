"""Session-level accounting, logical semantics and snapshot lifetime."""

import json
import shutil
import sqlite3
import tempfile
import unittest
from contextlib import closing
from pathlib import Path

from tools.desktop.investigation import session_index
from tools.desktop.investigation.common import Problem
from tools.desktop.investigation.session_query import FIELDS, Plan, encode
from tools.desktop.investigation.session_sql import compile_sql
from tools.desktop.workspace import Workspace
from tools.tests import ROOT
from tools.tests.native import binary


class Sessions(unittest.TestCase):
    def setUp(self):
        self.root = Path(self.enterContext(tempfile.TemporaryDirectory()))
        self.src = self.root / "src"
        shutil.copytree(ROOT / "fixtures/rotated/modbus", self.src)
        self.ws = Workspace(self.root / "ws", self.src, binary().parent, max_bytes=512 << 20)
        self.call = self.ws.call
        self.call("init", {})

    def pin(self, **kwargs):
        self.call("import", dict(path="chain.json", **kwargs))
        return self.call("refresh", {})["snapshot"]

    def search(self, snap, **options):
        return self.call("search-sessions", dict(snapshot=snap, **options))

    def test_two_capture_points_native_counts_and_session_links(self):
        self.pin()
        shutil.copy(ROOT / "fixtures/semantics/modbus_fc23_split.pcap", self.src / "one.pcap")
        for point in ("left", "right"):
            self.call("import", dict(path="one.pcap", capture_point=point))
        pin = self.call("refresh", {})["snapshot"]
        original = self.call("query", dict(snapshot=pin))["sessions"]
        page = self.search(pin)
        self.assertEqual(page["coverage"], dict(sessions=7, untimed=0, gaps=[]))

        def counts(row):
            return (row["link"], row["frame_count"], row["payload_bytes"])

        self.assertCountEqual([counts(r) for r in page["rows"]], [counts(r) for r in original])
        self.assertEqual(
            self.search(pin, group_by="transport")["rows"],
            [dict(value="tcp", sessions=6), dict(value="udp", sessions=1)],
        )
        target = json.loads((self.src / "expected.json").read_bytes())["sessions"]["target"]
        (hit,) = self.search(pin, where=dict(session=target["identity"]))["rows"]
        self.assertEqual(int(hit["frame_count"]), len(target["packets"]))
        opened = self.call("open", dict(snapshot=pin, link=hit["link"]))
        self.assertTrue(opened["bundles"])

    def test_logic_nulls_and_bound_pages(self):
        pin = self.pin()
        where = {
            "not": {"tcp_closed": True},
            "or": [{"initiator_port": 41000}, {"responder_port": 502}],
        }
        full = self.search(pin, where=where)["rows"]
        self.assertTrue(full)
        self.assertTrue(all(row["tcp_closed"] is False for row in full))
        (missing,) = self.search(pin, where=dict(tcp_closed=None))["rows"]
        self.assertEqual(missing["transport"], "udp")
        sort = dict(field="frame_count", direction="desc")
        first = self.search(pin, limit=2, sort=sort)
        cursor = first["next_cursor"]
        rest = self.search(pin, cursor=cursor, sort=sort, limit=3)
        self.assertIsNone(rest["next_cursor"])
        ordered = first["rows"] + rest["rows"]
        self.assertEqual(
            ordered,
            sorted(
                self.search(pin)["rows"],
                key=lambda x: (-int(x["frame_count"]), x["input"], x["session"]),
            ),
        )
        for options in (
            dict(sort=dict(field="frame_count", direction="asc")),
            dict(group_by="transport"),
            dict(sort=sort, where={"transport": "tcp"}),
        ):
            with self.assertRaisesRegex(Problem, "invalid_cursor"):
                self.search(pin, cursor=cursor, **options)
        for bad in (
            dict(limit=True),
            dict(limit=101),
            dict(where={"or": [{}, {"undeclared": 1}]}),
            dict(where=dict(frame_count_gt=1)),
            dict(where=dict(first_ns="01")),
            dict(where=dict(initiator_port=False)),
            dict(where=dict(initiator_port=65536)),
            dict(where=dict(tcp_closed="false")),
            dict(sort=sort, group_by="transport"),
            dict(group_by="transport;DROP TABLE sessions"),
            dict(where={"not": {"or": []}}),
        ):
            with self.assertRaises(Problem):
                self.search(pin, **bad)

    def test_group_cursor_and_coverage_survive_reopen_and_client_edits(self):
        pin = self.pin()
        first = self.search(pin, group_by="transport", limit=1)
        self.assertEqual(first["rows"], [dict(value="tcp", sessions=4)])
        first["coverage"]["gaps"].append({"member": 9})
        self.assertEqual(self.search(pin)["coverage"]["gaps"], [])
        resumed = Workspace(self.root / "ws", self.src, binary().parent, max_bytes=512 << 20)
        last = resumed.call(
            "search-sessions",
            dict(snapshot=pin, group_by="transport", cursor=first["next_cursor"]),
        )
        self.assertEqual(last["rows"], [dict(value="udp", sessions=1)])
        self.assertIsNone(last["next_cursor"])
        self.assertEqual(
            self.search(pin, where={"tcp_closed_ne": None})["rows"],
            self.search(pin, where={"transport": "tcp"})["rows"],
        )

    def test_native_sessions_match_general_decoder_and_recheck_bytes_after_open(self):
        pin = self.pin()
        repo = self.ws.repo
        _, inputs = repo.open_snapshot(repo.load(), pin)
        flag = self.ws.native.flag
        key, data = next(iter(inputs.items()))
        native = list(session_index.observations(inputs, flag))
        fallback = list(session_index.observations({key: dict(data, dependencies={})}, flag))
        self.assertEqual(native, fallback)
        self.assertEqual(len(native), 5)
        path = data["directory"] / data["runs"]["1"] / "sessions.ndjson"
        original = path.read_bytes()
        changed = original.replace(b'"tcp"', b'"udp"', 1)
        self.assertNotEqual(original, changed)
        path.write_bytes(changed)
        with self.assertRaisesRegex(Problem, "identity_mismatch"):
            list(session_index.observations(inputs, flag))

    def test_repair_preserves_old_counts_and_warm_query_rechecks_receipts(self):
        last = self.src / "2.pcap"
        data = last.read_bytes()
        last.unlink()
        old = self.pin(gaps=[2])
        early = self.search(old, limit=1)
        self.assertEqual(early["coverage"]["gaps"][0]["member"], 2)
        last.write_bytes(data)
        new = self.pin()
        self.assertFalse(self.search(new)["coverage"]["gaps"])
        with self.assertRaisesRegex(Problem, "invalid_cursor"):
            self.search(new, cursor=early["next_cursor"])
        self.assertEqual(early, self.search(old, limit=1))
        repo = self.ws.repo
        _, inputs = repo.open_snapshot(repo.load(), old)
        dataset = next(iter(inputs.values()))
        path = dataset["directory"] / next(iter(dataset["dependencies"]))
        path.write_bytes(path.read_bytes() + b"x")
        with self.assertRaisesRegex(Problem, "identity_mismatch"):
            self.search(old)


class ExactNumbers(unittest.TestCase):
    def test_time_count_order_and_unknown_negation(self):
        sid = "a" * 64
        rows = []
        for i, (stamp, count) in enumerate(
            ((None, 2**64 - 1), (-(2**127), 10), (-1, 9), (2**127 - 1, 0))
        ):
            row = dict.fromkeys(FIELDS)
            row.update(
                input=sid,
                session=f"{i:064x}",
                first_ns=None if stamp is None else encode("first_ns", str(stamp)),
                frame_count=encode("frame_count", str(count)),
            )
            rows.append(tuple(row.values()))
        with closing(sqlite3.connect(":memory:")) as db:
            session_index.build(db, rows)

            def result(**opts):
                plan = Plan.parse(dict(snapshot=sid, **opts))
                return plan.page(db.execute(*compile_sql(plan)).fetchall(), {})["rows"]

            sort = dict(field="first_ns", direction="asc")
            self.assertEqual(
                [r["first_ns"] for r in result(sort=sort)],
                [str(-(2**127)), "-1", str(2**127 - 1), None],
            )
            self.assertEqual(
                [
                    r["frame_count"]
                    for r in result(
                        where={"not": {"first_ns_ge": "0"}},
                        sort=dict(field="frame_count", direction="asc"),
                    )
                ],
                ["9", "10"],
            )
            self.assertEqual(
                result(where=dict(frame_count_gt=str(2**63)), group_by="first_ns"),
                [dict(value=None, sessions=1)],
            )
